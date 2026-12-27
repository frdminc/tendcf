#!/usr/bin/env python3
"""Pure-stdlib Stage 9 read-only `monitor` SQL diagnostic views over Stage 7's
SQLite audit index (`master-implementation-plan-2026-12-10.md` §3 Phase 3 Stage 9,
Paper 4 Semantic Spacetime).

Runs cleanly under `python3 -I -S` with zero third-party, compiler, or plugin
imports, and passes `tools/device_boundary_lint.py`.

Core invariants:
  1. **Read-only diagnostic access (monitor never drives enforcement):**
     Opens Stage 7's SQLite index strictly via read-only URI (`?mode=ro`,
     plus `&immutable=1` only when a cleanly-closed WAL-header database has
     zero on-disk `-wal`/`-shm`/`-journal` sidecars) with
     `PRAGMA query_only = ON`. When a WAL-header database has mismatched or
     uninitialized sidecars (such as a `-wal` file without `-shm`, an empty
     `-shm`, or an orphan `-shm`), stages a pinned private `0o700` read-only
     snapshot copy of the main DB plus any `-wal`/`-journal` sidecar
     (omitting `-shm`) so SQLite never creates sidecars in the source
     directory. Never creates, modifies, checkpoints, or deletes the main
     database or `-wal` file (works against a `0o444` database, with or
     without `-wal`, inside a `0o555` directory with identical sha256 and
     mtime before and after). Note: when an active WAL writer holds an
     already-existing `-wal` and non-empty `-shm`, SQLite's direct `?mode=ro`
     reader updates reader read-marks inside the existing `-shm` shared-memory
     index per standard SQLite WAL reader semantics without touching the main
     DB or `-wal`.
  2. **Fail closed:**
     Refuses missing, unreadable, symlinked (leaf, ancestor, or sidecar),
     non-regular, empty, truncated, corrupt, or schema-mismatched databases
     with typed `MonitorError` subclasses.
  3. **Domain invariants preserved verbatim:**
     - `D16(c)`: `promise_outcomes` rows with `blocked_by_interlock IS NOT NULL`
       are reported separately and NEVER counted as promise errors or failures.
     - `R3d`: `domain_coverage_rows` with `extra_scan != 'complete'` strictly
       preserve `NULL` (`None`) for `extra_entries`, `two_writers`, and
       `unmet_absence` — never fabricating `0` at row or aggregate level.
     - Stage 7 §3.3: `release_decision` <-> `consent_decision` joins execute
       strictly via `consent_witnesses` cryptographic digest binding within
       the same `(host, src)` stream — never by timestamps or mutable prose.
     - Paper 4 Semantic Spacetime: display-only 5-value halt classification
       (`self-clearing | needs-reconverge | needs-owner | needs-release | integrity`)
       carried as read-only diagnostic metadata only; never actuates or emits
       inline remediation.
"""

from __future__ import annotations

import argparse
import contextlib
import datetime
import errno
import importlib.util
import json
import os
import re
import sqlite3
import stat
import sys
import tempfile
from pathlib import Path
from typing import Any, Iterator, Mapping, Sequence


def _load_security_primitives() -> Any:
    mod_name = "_tendcf_security_primitives"
    existing = sys.modules.get(mod_name)
    if existing is not None:
        return existing
    sibling = Path(__file__).resolve().with_name("_security_primitives.py")
    st = os.lstat(sibling)
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise RuntimeError(f"refusing symlink or non-regular sibling: {sibling}")
    spec = importlib.util.spec_from_file_location(mod_name, sibling)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"unable to load sibling module {sibling}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[mod_name] = mod
    try:
        spec.loader.exec_module(mod)
    except BaseException:
        sys.modules.pop(mod_name, None)
        raise
    return mod


_SP = _load_security_primitives()

# ---------------------------------------------------------------------------
# Typed fail-closed error hierarchy
# ---------------------------------------------------------------------------


class MonitorError(Exception):
    """Base error for Stage 9 read-only monitor diagnostic views."""


class MonitorPathError(MonitorError):
    """Missing, unreadable, symlinked, or non-regular database or sidecar path."""


class MonitorSchemaError(MonitorError):
    """Unsupported Stage 7 schema_version, missing metadata, or missing table/column."""


class MonitorCorruptionError(MonitorError):
    """Empty, non-SQLite, corrupt, R3d-violating, or concurrently mutated database."""


class MonitorInputError(MonitorError):
    """Invalid caller query parameter (timestamp, pagination, threshold, or filter)."""


# ---------------------------------------------------------------------------
# Constants and Stage 7 SQLite schema contract
# ---------------------------------------------------------------------------

SUPPORTED_INDEX_SCHEMA_VERSION = "1"
SQLITE_HEADER_MAGIC = b"SQLite format 3\x00"
SQLITE_HEADER_MIN_BYTES = 100
MAX_SAFE_INT = (1 << 53) - 1
DEFAULT_LAG_THRESHOLD_SECONDS = 3600
DEFAULT_SUMMARY_ITEM_LIMIT = 100
_BUSY_TIMEOUT_MS = 5000

VALID_SCOPES: frozenset[str] = frozenset({"device", "fleet"})
VALID_EXTRA_SCAN: frozenset[str] = frozenset({"complete", "incomplete", "not-run"})
VALID_HALT_CLASSES: tuple[str, ...] = (
    "self-clearing",
    "needs-reconverge",
    "needs-owner",
    "needs-release",
    "integrity",
)

REQUIRED_META_KEYS: frozenset[str] = frozenset(
    {"schema_version", "scope", "pinned_host", "pinned_src"}
)

REQUIRED_TABLES: frozenset[str] = frozenset(
    {
        "index_meta",
        "streams",
        "audit_events",
        "release_decisions",
        "consent_decisions",
        "promise_outcomes",
        "heartbeats",
        "lifecycle_events",
        "consent_witnesses",
        "domain_coverage_rows",
        "device_convergence_rows",
    }
)

REQUIRED_TABLE_COLUMNS: dict[str, frozenset[str]] = {
    "index_meta": frozenset({"key", "value"}),
    "streams": frozenset(
        {
            "host",
            "src",
            "first_seq",
            "last_seq",
            "tip_h",
            "last_ts",
            "boot_id",
            "quarantine_count",
            "event_count",
        }
    ),
    "release_decisions": frozenset(
        {
            "host",
            "src",
            "seq",
            "h",
            "ts",
            "release",
            "release_sha256",
            "goal_sha256",
            "projection_sha256",
            "verdict",
            "validator_version",
        }
    ),
    "consent_decisions": frozenset(
        {
            "host",
            "src",
            "seq",
            "h",
            "ts",
            "verdict",
            "key_id",
            "decided_at",
            "decision_sha256",
            "ceremony_class",
            "grant_id",
        }
    ),
    "consent_witnesses": frozenset(
        {
            "host",
            "src",
            "decision_sha256",
            "schema_version",
            "sig_alg",
            "record_kind",
            "target_key_id",
            "signer_key_id",
            "verdict",
            "ceremony_class",
            "grant_id",
            "proposed_sha256",
            "baseline_sha256",
            "briefing_sha256",
            "target_key_verified",
            "signature_verified",
        }
    ),
    "promise_outcomes": frozenset(
        {
            "host",
            "src",
            "seq",
            "h",
            "ts",
            "release",
            "domain",
            "bundle",
            "entry",
            "mode",
            "outcome",
            "blocked_by_interlock",
        }
    ),
    "heartbeats": frozenset(
        {
            "host",
            "src",
            "seq",
            "h",
            "ts",
            "running_release",
            "goal_sha256",
            "projection_sha256",
            "converged",
            "unshipped_count",
        }
    ),
    "domain_coverage_rows": frozenset(
        {
            "host",
            "release",
            "recorded_at",
            "recorded_at_utc",
            "domain",
            "managed",
            "not_yet_migrated",
            "deliberately_unmanaged",
            "extra_scan",
            "extra_entries",
            "two_writers",
            "unmet_absence",
            "row_sha256",
        }
    ),
    "device_convergence_rows": frozenset(
        {
            "host",
            "release",
            "recorded_at",
            "recorded_at_utc",
            "converged_release",
            "converged_at",
            "complete",
            "schema_ceiling",
            "validator_version",
            "row_sha256",
        }
    ),
}

_DARWIN_OS_ROOT_SYMLINKS: dict[str, str] = {
    "/var": "private/var",
    "/tmp": "private/tmp",
    "/etc": "private/etc",
}

RFC3339_TS_RE = re.compile(
    r"^([0-9]{4})-(0[1-9]|1[0-2])-(0[1-9]|[12][0-9]|3[01])"
    r"T([01][0-9]|2[0-3]):([0-5][0-9]):([0-5][0-9])"
    r"(?:\.([0-9]{1,9}))?(Z|[+-](?:[01][0-9]|2[0-3]):[0-5][0-9])\Z"
)

# ---------------------------------------------------------------------------
# Plain-SQL diagnostic view definitions (strictly read-only SELECT queries)
# ---------------------------------------------------------------------------


def _sql_norm_utc_ts(col: str) -> str:
    """Return a pure-SQL expression normalizing a Stage 7 UTC `Z` RFC 3339
    timestamp (optional 1..9 fractional digits) to fixed 9-digit nanosecond
    precision (`YYYY-MM-DDTHH:MM:SS.nnnnnnnnnZ`) so SQLite ordering and
    MIN/MAX comparisons are strictly chronological without Python UDFs.
    """
    return (
        f"(substr({col}, 1, 19) || '.' || "
        f"substr(CASE WHEN substr({col}, 20, 1) = '.' "
        f"THEN substr({col}, 21, length({col}) - 21) ELSE '' END || '000000000', 1, 9) || 'Z')"
    )


_SQL_NORM_TS = _sql_norm_utc_ts("ts")
_SQL_NORM_LAST_TS = _sql_norm_utc_ts("last_ts")

SQL_FLEET_CONVERGENCE_STATUS = f"""
WITH all_devices AS (
    SELECT host FROM streams
    UNION
    SELECT host FROM device_convergence_rows
    UNION
    SELECT host FROM heartbeats
    UNION
    SELECT host FROM release_decisions
    UNION
    SELECT host FROM domain_coverage_rows
),
latest_conv AS (
    SELECT
        host,
        release AS report_release,
        recorded_at,
        recorded_at_utc,
        converged_release,
        converged_at,
        complete,
        schema_ceiling,
        validator_version,
        row_sha256,
        ROW_NUMBER() OVER (
            PARTITION BY host
            ORDER BY recorded_at_utc DESC, row_sha256 DESC
        ) AS rn
    FROM device_convergence_rows
),
latest_hb AS (
    SELECT
        host,
        src,
        ts AS heartbeat_ts,
        running_release,
        converged AS heartbeat_converged,
        unshipped_count,
        ROW_NUMBER() OVER (
            PARTITION BY host
            ORDER BY {_SQL_NORM_TS} DESC, seq DESC, src ASC
        ) AS rn
    FROM heartbeats
),
latest_pass_rd AS (
    SELECT
        host,
        release AS latest_pass_release,
        ts AS latest_pass_ts,
        ROW_NUMBER() OVER (
            PARTITION BY host
            ORDER BY {_SQL_NORM_TS} DESC, seq DESC, src ASC
        ) AS rn
    FROM release_decisions
    WHERE verdict = 'pass'
),
stream_agg AS (
    SELECT
        host,
        COUNT(*) AS stream_count,
        SUM(event_count) AS total_events,
        SUM(quarantine_count) AS quarantine_count,
        substr(MAX({_SQL_NORM_LAST_TS} || '|' || last_ts), 32) AS last_event_ts
    FROM streams
    GROUP BY host
)
SELECT
    d.host AS device,
    lc.report_release,
    lc.recorded_at,
    lc.recorded_at_utc,
    lc.converged_release,
    lc.converged_at,
    lc.complete,
    lc.schema_ceiling,
    lc.validator_version,
    lh.running_release AS heartbeat_release,
    lh.heartbeat_ts,
    lh.heartbeat_converged,
    lh.unshipped_count,
    lr.latest_pass_release,
    lr.latest_pass_ts,
    COALESCE(sa.stream_count, 0) AS stream_count,
    COALESCE(sa.total_events, 0) AS total_events,
    COALESCE(sa.quarantine_count, 0) AS quarantine_count,
    sa.last_event_ts
FROM all_devices d
LEFT JOIN latest_conv lc ON lc.host = d.host AND lc.rn = 1
LEFT JOIN latest_hb lh ON lh.host = d.host AND lh.rn = 1
LEFT JOIN latest_pass_rd lr ON lr.host = d.host AND lr.rn = 1
LEFT JOIN stream_agg sa ON sa.host = d.host
""".strip()

SQL_FAILING_AND_BLOCKED_PROMISES = f"""
SELECT
    host AS device,
    domain,
    bundle,
    outcome,
    COUNT(*) AS total_count,
    SUM(CASE WHEN blocked_by_interlock IS NULL AND outcome = 'error' THEN 1 ELSE 0 END) AS error_count,
    SUM(CASE WHEN blocked_by_interlock IS NULL AND mode = 'audit' AND outcome = 'noncompliant' THEN 1 ELSE 0 END) AS noncompliant_count,
    SUM(CASE WHEN blocked_by_interlock IS NOT NULL THEN 1 ELSE 0 END) AS blocked_by_interlock_count,
    COUNT(DISTINCT entry) AS distinct_entries,
    GROUP_CONCAT(DISTINCT blocked_by_interlock) AS interlocks_csv,
    substr(MIN({_SQL_NORM_TS} || '|' || ts), 32) AS first_seen_at,
    substr(MAX({_SQL_NORM_TS} || '|' || ts), 32) AS last_seen_at
FROM promise_outcomes
WHERE (
    blocked_by_interlock IS NOT NULL
    OR outcome = 'error'
    OR (mode = 'audit' AND outcome = 'noncompliant')
)
GROUP BY host, domain, bundle, outcome
ORDER BY host ASC, domain ASC, bundle ASC, outcome ASC
""".strip()

SQL_COVERAGE_BURNDOWN = """
WITH ranked AS (
    SELECT
        host AS device,
        release,
        recorded_at,
        recorded_at_utc,
        domain,
        managed,
        not_yet_migrated,
        deliberately_unmanaged,
        extra_scan,
        CASE WHEN extra_scan = 'complete' THEN extra_entries ELSE NULL END AS extra_entries,
        CASE WHEN extra_scan = 'complete' THEN two_writers ELSE NULL END AS two_writers,
        CASE WHEN extra_scan = 'complete' THEN unmet_absence ELSE NULL END AS unmet_absence,
        row_sha256,
        ROW_NUMBER() OVER (
            PARTITION BY host, domain
            ORDER BY recorded_at_utc DESC, row_sha256 DESC
        ) AS rn
    FROM domain_coverage_rows
)
SELECT
    device,
    domain,
    release,
    recorded_at,
    recorded_at_utc,
    managed,
    not_yet_migrated,
    deliberately_unmanaged,
    extra_scan,
    extra_entries,
    two_writers,
    unmet_absence
FROM ranked
WHERE rn = 1
ORDER BY device ASC, domain ASC
""".strip()

SQL_CONSENT_AND_REFUSAL_TRAIL = """
WITH witnessed_consents AS (
    SELECT
        cd.host,
        cd.src,
        cd.seq AS consent_seq,
        cd.ts AS consent_ts,
        cd.verdict AS consent_verdict,
        cd.key_id,
        cd.decided_at,
        cd.decision_sha256,
        cd.ceremony_class,
        cd.grant_id,
        cw.record_kind,
        cw.proposed_sha256,
        cw.target_key_verified,
        cw.signature_verified,
        ROW_NUMBER() OVER (
            PARTITION BY cd.host, cd.src, cw.proposed_sha256
            ORDER BY cd.seq DESC
        ) AS rn,
        COUNT(*) OVER (
            PARTITION BY cd.host, cd.src, cw.proposed_sha256
        ) AS consent_count,
        MIN(cw.target_key_verified) OVER (
            PARTITION BY cd.host, cd.src, cw.proposed_sha256
        ) AS all_target_bound
    FROM consent_decisions cd
    INNER JOIN consent_witnesses cw
        ON cw.host = cd.host
       AND cw.src = cd.src
       AND cw.decision_sha256 = cd.decision_sha256
),
latest_consent AS (
    SELECT * FROM witnessed_consents WHERE rn = 1
),
release_conflicts AS (
    SELECT
        host,
        src,
        release
    FROM release_decisions
    GROUP BY host, src, release
    HAVING COUNT(DISTINCT release_sha256 || '|' || goal_sha256 || '|' || projection_sha256) > 1
)
SELECT
    rd.host AS device,
    rd.src,
    rd.seq AS release_seq,
    rd.ts,
    rd.release,
    rd.release_sha256,
    rd.goal_sha256,
    rd.projection_sha256,
    rd.verdict AS release_verdict,
    rd.validator_version,
    CASE WHEN rc.release IS NOT NULL THEN 1 ELSE 0 END AS release_digest_conflict,
    COALESCE(lc.consent_count, 0) AS consent_count,
    lc.consent_seq AS latest_consent_seq,
    lc.consent_verdict AS latest_consent_verdict,
    lc.decided_at AS latest_decided_at,
    lc.ceremony_class AS latest_ceremony_class,
    lc.key_id AS latest_key_id,
    lc.grant_id AS latest_grant_id,
    lc.record_kind AS latest_record_kind,
    lc.decision_sha256 AS latest_decision_sha256,
    COALESCE(lc.all_target_bound, 0) AS all_target_bound,
    COALESCE(lc.signature_verified, 0) AS signature_verified
FROM release_decisions rd
LEFT JOIN latest_consent lc
    ON lc.host = rd.host
   AND lc.src = rd.src
   AND lc.proposed_sha256 = rd.goal_sha256
LEFT JOIN release_conflicts rc
    ON rc.host = rd.host
   AND rc.src = rd.src
   AND rc.release = rd.release
ORDER BY rd.host ASC, rd.src ASC, rd.seq ASC
""".strip()

SQL_UNWITNESSED_CONSENTS = """
SELECT
    cd.host AS device,
    cd.src,
    cd.seq AS consent_seq,
    cd.ts,
    cd.verdict,
    cd.key_id,
    cd.decided_at,
    cd.decision_sha256,
    cd.ceremony_class,
    cd.grant_id
FROM consent_decisions cd
LEFT JOIN consent_witnesses cw
    ON cw.host = cd.host
   AND cw.src = cd.src
   AND cw.decision_sha256 = cd.decision_sha256
WHERE cw.decision_sha256 IS NULL
ORDER BY cd.host ASC, cd.src ASC, cd.seq ASC
""".strip()

DIAGNOSTIC_VIEW_SQL: dict[str, str] = {
    "fleet_convergence_status": SQL_FLEET_CONVERGENCE_STATUS,
    "failing_and_blocked_promises": SQL_FAILING_AND_BLOCKED_PROMISES,
    "coverage_burndown": SQL_COVERAGE_BURNDOWN,
    "consent_and_refusal_trail": SQL_CONSENT_AND_REFUSAL_TRAIL,
    "unwitnessed_consents": SQL_UNWITNESSED_CONSENTS,
}

# ---------------------------------------------------------------------------
# Validation and helper utilities
# ---------------------------------------------------------------------------


_is_exact_int = _SP.is_exact_int


def _validate_nonneg_int(val: Any, *, field: str) -> int:
    if not _is_exact_int(val) or val < 0 or val > MAX_SAFE_INT:
        raise MonitorInputError(f"{field} must be a non-negative integer")
    return int(val)


def _validate_pagination(limit: int | None, offset: int) -> tuple[int | None, int]:
    if limit is not None:
        _validate_nonneg_int(limit, field="limit")
    _validate_nonneg_int(offset, field="offset")
    return limit, offset


def _limit_offset_clause(limit: int | None, offset: int) -> tuple[str, list[Any]]:
    if limit is not None:
        return "LIMIT ? OFFSET ?", [limit, offset]
    if offset > 0:
        return "LIMIT -1 OFFSET ?", [offset]
    return "", []


def _parse_rfc3339_utc(ts: Any, *, field: str, error_cls: type[MonitorError] = MonitorInputError) -> tuple[str, datetime.datetime]:
    """Validate RFC 3339 timestamp (up to 9 fractional digits) and convert to UTC datetime."""
    if not isinstance(ts, str):
        raise error_cls(f"{field} must be an RFC 3339 string")
    match = RFC3339_TS_RE.match(ts)
    if not match:
        raise error_cls(f"{field} is not a valid RFC 3339 timestamp: {ts!r}")
    year, month, day, hour, minute, second = (int(match.group(i)) for i in range(1, 7))
    frac = match.group(7) or ""
    tz_str = match.group(8)
    if tz_str == "Z":
        tz = datetime.timezone.utc
    else:
        sign = 1 if tz_str[0] == "+" else -1
        tz_h = int(tz_str[1:3])
        tz_m = int(tz_str[4:6])
        tz = datetime.timezone(datetime.timedelta(hours=sign * tz_h, minutes=sign * tz_m))
    micros = int(frac.ljust(6, "0")[:6]) if frac else 0
    try:
        dt_utc = datetime.datetime(
            year, month, day, hour, minute, second, micros, tzinfo=tz
        ).astimezone(datetime.timezone.utc)
    except (ValueError, OverflowError) as exc:
        raise error_cls(f"{field} has invalid calendar date or timezone offset: {ts!r}") from exc
    return ts, dt_utc


def _resolve_now_utc(now_utc: str | None) -> tuple[str, datetime.datetime]:
    if now_utc is None:
        dt = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0)
        return dt.strftime("%Y-%m-%dT%H:%M:%SZ"), dt
    raw, dt = _parse_rfc3339_utc(now_utc, field="now_utc", error_cls=MonitorInputError)
    return raw, dt


def _check_ancestors_no_symlinks(abs_path: Path) -> None:
    """Verify every ancestor component of `abs_path` is a real non-symlink directory."""
    parts = abs_path.parts
    if not parts or parts[0] != "/":
        raise MonitorPathError(f"database path must be absolute: {abs_path}")
    cur = Path("/")
    for comp in parts[1:-1]:
        if comp in ("", ".", ".."):
            raise MonitorPathError(f"unnormalized path component in database path: {abs_path}")
        cur = cur / comp
        try:
            st = os.lstat(cur)
        except FileNotFoundError:
            raise MonitorPathError(f"database parent directory missing: {cur}") from None
        except OSError as exc:
            raise MonitorPathError(f"cannot stat ancestor directory {cur}: {exc}") from exc
        if stat.S_ISLNK(st.st_mode):
            if sys.platform == "darwin" and str(cur) in _DARWIN_OS_ROOT_SYMLINKS:
                if os.readlink(cur) == _DARWIN_OS_ROOT_SYMLINKS[str(cur)]:
                    continue
            raise MonitorPathError(f"refusing symlinked ancestor directory: {cur}")
        if not stat.S_ISDIR(st.st_mode):
            raise MonitorPathError(f"ancestor path is not a directory: {cur}")


def _normalize_db_path(db_path: str | os.PathLike[str]) -> Path:
    raw = os.fspath(db_path)
    if not isinstance(raw, str) or not raw or "\x00" in raw:
        raise MonitorPathError("database path must be a non-empty string without NUL bytes")
    p = Path(raw)
    if any(part == ".." for part in p.parts):
        raise MonitorPathError(f"refusing parent-traversal component '..' in database path: {raw!r}")
    return p if p.is_absolute() else (Path.cwd() / p)


_SNAPSHOT_COPY_CHUNK = 1024 * 1024  # 1 MiB


def _inspect_sidecars_in_dir(
    dir_fd: int, leaf_name: str, db_path: Path
) -> tuple[os.stat_result | None, os.stat_result | None, os.stat_result | None]:
    """Inspect `-wal`, `-shm`, `-journal` sidecars via `dir_fd`, refusing symlinks or non-regular files."""
    stats_out: list[os.stat_result | None] = []
    for suffix in ("-wal", "-shm", "-journal"):
        sc_name = leaf_name + suffix
        try:
            st = os.lstat(sc_name, dir_fd=dir_fd)
        except FileNotFoundError:
            stats_out.append(None)
            continue
        except OSError as exc:
            raise MonitorPathError(f"cannot stat SQLite sidecar {db_path.parent / sc_name}: {exc}") from exc
        if stat.S_ISLNK(st.st_mode):
            raise MonitorPathError(f"refusing symlinked SQLite sidecar: {db_path.parent / sc_name}")
        if not stat.S_ISREG(st.st_mode):
            raise MonitorPathError(f"refusing non-regular SQLite sidecar: {db_path.parent / sc_name}")
        stats_out.append(st)
    return stats_out[0], stats_out[1], stats_out[2]


def _copy_fd_to_private_file(src_fd: int, dst_path: Path) -> os.stat_result:
    """Copy bytes from pinned `src_fd` (via pread from offset 0) to a new 0600 file."""
    dst_flags = (
        os.O_WRONLY
        | os.O_CREAT
        | os.O_EXCL
        | os.O_NOFOLLOW
        | getattr(os, "O_CLOEXEC", 0)
    )
    try:
        out_fd = os.open(str(dst_path), dst_flags, 0o600)
    except OSError as exc:
        raise MonitorPathError(f"cannot create private snapshot file {dst_path}: {exc}") from exc
    try:
        offset = 0
        while True:
            chunk = os.pread(src_fd, _SNAPSHOT_COPY_CHUNK, offset)
            if not chunk:
                break
            view = memoryview(chunk)
            written = 0
            while written < len(view):
                n = os.write(out_fd, view[written:])
                if n <= 0:
                    raise MonitorPathError(f"short write while staging private snapshot file {dst_path}")
                written += n
            offset += len(chunk)
        return os.fstat(out_fd)
    except OSError as exc:
        raise MonitorPathError(f"error copying into private snapshot file {dst_path}: {exc}") from exc
    finally:
        os.close(out_fd)


def _classify_trail_status(
    *,
    release_verdict: str,
    latest_consent_verdict: str | None,
) -> tuple[str, str | None]:
    """Classify a `release_decision` <-> witnessed `consent_decision` join row.

    Returns `(trail_status, anomaly)`:
      - `revoked`: latest witnessed consent verdict is `withdraw`
      - `refused`: `release_verdict == 'refused'` or latest witnessed consent is `reject`
      - `held`: `release_verdict == 'fail'` (validator rejected/held release)
      - `pending_unconsented`: `release_verdict == 'pass'` with no witnessed consent
      - `consented`: `release_verdict == 'pass'` with latest witnessed consent `accept`
    """
    anomaly: str | None = None
    if latest_consent_verdict == "withdraw":
        if release_verdict == "pass":
            anomaly = "pass_with_withdrawn_consent"
        return "revoked", anomaly
    if latest_consent_verdict == "reject":
        if release_verdict == "pass":
            anomaly = "pass_with_rejected_consent"
        return "refused", anomaly
    if release_verdict == "refused":
        return "refused", None
    if release_verdict == "fail":
        return "held", None
    if release_verdict == "pass":
        if latest_consent_verdict == "accept":
            return "consented", None
        return "pending_unconsented", None
    return "held", f"unknown_release_verdict:{release_verdict}"


def _derive_display_halt_class(
    *,
    release_digest_conflicts: int,
    unlinked_promise_count: int,
    quarantine_total: int,
    consent_anomalies: int,
    held_releases: int,
    stale_release_devices: int,
    pending_unconsented: int,
    refused_releases: int,
    revoked_releases: int,
    blocked_by_interlock_count: int,
    complete_two_writers_total: int = 0,
    error_count: int,
    noncompliant_count: int,
    incomplete_devices: int,
    stale_age_devices: int,
    clock_skew_devices: int = 0,
    no_convergence_report_devices: int,
    complete_extra_entries_total: int = 0,
    complete_unmet_absence_total: int = 0,
    unshipped_events_total: int,
    incomplete_extra_scan_rows: int,
) -> str | None:
    """Derive Paper 4 Semantic Spacetime display-only halt enum (or None if healthy).

    Closed 5-value enum:
      `integrity` > `needs-release` > `needs-owner` > `needs-reconverge` > `self-clearing`
    Strictly display-only metadata — never drives enforcement or inline remediation.
    """
    if (
        release_digest_conflicts > 0
        or unlinked_promise_count > 0
        or quarantine_total > 0
        or consent_anomalies > 0
    ):
        return "integrity"
    if held_releases > 0 or stale_release_devices > 0:
        return "needs-release"
    if (
        pending_unconsented > 0
        or refused_releases > 0
        or revoked_releases > 0
        or blocked_by_interlock_count > 0
        or complete_two_writers_total > 0
    ):
        return "needs-owner"
    if (
        error_count > 0
        or noncompliant_count > 0
        or incomplete_devices > 0
        or stale_age_devices > 0
        or clock_skew_devices > 0
        or no_convergence_report_devices > 0
        or complete_extra_entries_total > 0
        or complete_unmet_absence_total > 0
    ):
        return "needs-reconverge"
    if unshipped_events_total > 0 or incomplete_extra_scan_rows > 0:
        return "self-clearing"
    return None


# ---------------------------------------------------------------------------
# Read-only Stage 9 MonitorViews handle
# ---------------------------------------------------------------------------


class MonitorViews:
    """Strictly read-only diagnostic view reader over a Stage 7 SQLite audit index."""

    def __init__(self, db_path: str | os.PathLike[str]) -> None:
        self.db_path = _normalize_db_path(db_path)
        self._conn: sqlite3.Connection | None = None
        self._snapshot_dir: tempfile.TemporaryDirectory[str] | None = None
        self._in_read_tx = False
        self._immutable = False
        self._db_fingerprint: tuple[int, int, int, int] | None = None
        self._meta: dict[str, str] = {}
        self._open_and_validate()

    @property
    def index_meta(self) -> dict[str, str]:
        return dict(self._meta)

    @property
    def is_immutable_mode(self) -> bool:
        return self._immutable

    @property
    def is_snapshot_mode(self) -> bool:
        return self._snapshot_dir is not None

    def _stage_private_wal_snapshot(
        self,
        *,
        dfd: int,
        leaf: str,
        abs_db: Path,
        main_fd: int,
        st_main: os.stat_result,
        file_flags: int,
        st_wal: os.stat_result | None,
        st_journal: os.stat_result | None,
    ) -> tuple[Path, tuple[int, int]]:
        """Copy pinned main DB plus any `-wal`/`-journal` (omitting `-shm`) into a private 0700 temp dir.

        Prevents SQLite from creating or mutating `-shm`/`-wal` sidecars in the live source
        directory (and allows reading WAL DBs missing `-shm` inside `0o555` read-only dirs)
        while preserving all committed WAL frames and rejecting concurrent mid-copy mutation.
        """
        tmp_dir = tempfile.TemporaryDirectory(prefix=".tendcf-monitor-")
        self._snapshot_dir = tmp_dir
        snap_root = Path(tmp_dir.name)
        os.chmod(snap_root, 0o700)
        snap_db = snap_root / "snapshot.sqlite"

        st_snap_main = _copy_fd_to_private_file(main_fd, snap_db)

        for suffix, expected_st in (("-wal", st_wal), ("-journal", st_journal)):
            if expected_st is None:
                continue
            sc_name = leaf + suffix
            sc_path = abs_db.parent / sc_name
            try:
                sfd = os.open(sc_name, file_flags, dir_fd=dfd)
            except FileNotFoundError:
                raise MonitorCorruptionError(
                    f"SQLite sidecar {sc_name} disappeared concurrently during snapshot; retry"
                ) from None
            except OSError as exc:
                if exc.errno == errno.ELOOP:
                    raise MonitorPathError(f"refusing symlinked SQLite sidecar: {sc_path}") from exc
                raise MonitorPathError(
                    f"cannot open SQLite sidecar for reading: {sc_path}: {exc}"
                ) from exc
            try:
                st_sfd = os.fstat(sfd)
                if not stat.S_ISREG(st_sfd.st_mode):
                    raise MonitorPathError(f"refusing non-regular SQLite sidecar: {sc_path}")
                if (st_sfd.st_dev, st_sfd.st_ino) != (expected_st.st_dev, expected_st.st_ino):
                    raise MonitorCorruptionError(
                        f"SQLite sidecar {sc_name} replaced concurrently during snapshot; retry"
                    )
                _copy_fd_to_private_file(sfd, snap_root / f"snapshot.sqlite{suffix}")
                st_sfd_after = os.fstat(sfd)
                try:
                    st_sc_after = os.lstat(sc_name, dir_fd=dfd)
                except OSError as exc:
                    raise MonitorCorruptionError(
                        f"SQLite sidecar {sc_name} vanished during snapshot; retry"
                    ) from exc
                sc_fp = (st_sfd.st_dev, st_sfd.st_ino, st_sfd.st_size, st_sfd.st_mtime_ns)
                if (
                    stat.S_ISLNK(st_sc_after.st_mode)
                    or (
                        st_sfd_after.st_dev,
                        st_sfd_after.st_ino,
                        st_sfd_after.st_size,
                        st_sfd_after.st_mtime_ns,
                    )
                    != sc_fp
                    or (
                        st_sc_after.st_dev,
                        st_sc_after.st_ino,
                        st_sc_after.st_size,
                        st_sc_after.st_mtime_ns,
                    )
                    != sc_fp
                ):
                    raise MonitorCorruptionError(
                        f"SQLite sidecar {sc_name} mutated concurrently during snapshot; retry"
                    )
            finally:
                os.close(sfd)

        # Re-verify main DB did not mutate during snapshot staging and no absent sidecar appeared.
        st_main_fd_after = os.fstat(main_fd)
        try:
            st_main_after = os.lstat(leaf, dir_fd=dfd)
        except OSError as exc:
            raise MonitorCorruptionError(
                f"SQLite database {abs_db} vanished during snapshot; retry"
            ) from exc
        orig_fp = (st_main.st_dev, st_main.st_ino, st_main.st_size, st_main.st_mtime_ns)
        if (
            stat.S_ISLNK(st_main_after.st_mode)
            or (
                st_main_fd_after.st_dev,
                st_main_fd_after.st_ino,
                st_main_fd_after.st_size,
                st_main_fd_after.st_mtime_ns,
            )
            != orig_fp
            or (
                st_main_after.st_dev,
                st_main_after.st_ino,
                st_main_after.st_size,
                st_main_after.st_mtime_ns,
            )
            != orig_fp
        ):
            raise MonitorCorruptionError(
                f"SQLite database {abs_db} mutated concurrently during snapshot; retry"
            )
        if st_wal is None or st_journal is None:
            st_wal_after, _, st_journal_after = _inspect_sidecars_in_dir(dfd, leaf, abs_db)
            if (st_wal is None and st_wal_after is not None) or (
                st_journal is None and st_journal_after is not None
            ):
                raise MonitorCorruptionError(
                    f"SQLite sidecar appeared concurrently during snapshot of {abs_db}; retry"
                )

        return snap_db, (st_snap_main.st_dev, st_snap_main.st_ino)

    def _open_and_validate(self) -> None:
        abs_db = self.db_path
        _check_ancestors_no_symlinks(abs_db)

        parent = abs_db.parent
        leaf = abs_db.name
        if not leaf or "/" in leaf or leaf in (".", ".."):
            raise MonitorPathError(f"unsafe database filename: {leaf!r}")

        try:
            st_parent = os.lstat(parent)
        except FileNotFoundError:
            raise MonitorPathError(f"database parent directory not found: {parent}") from None
        except OSError as exc:
            raise MonitorPathError(f"cannot stat parent directory {parent}: {exc}") from exc
        if stat.S_ISLNK(st_parent.st_mode) or not stat.S_ISDIR(st_parent.st_mode):
            raise MonitorPathError(f"refusing symlink or non-directory parent: {parent}")

        dir_flags = os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_CLOEXEC", 0)
        try:
            dfd = os.open(str(parent), dir_flags)
        except OSError as exc:
            if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                raise MonitorPathError(f"refusing symlink or non-directory parent: {parent}") from exc
            raise MonitorPathError(f"cannot open parent directory {parent}: {exc}") from exc

        try:
            st_dfd = os.fstat(dfd)
            if not stat.S_ISDIR(st_dfd.st_mode) or (st_dfd.st_dev, st_dfd.st_ino) != (
                st_parent.st_dev,
                st_parent.st_ino,
            ):
                raise MonitorPathError(f"parent directory identity changed during open: {parent}")

            try:
                st_leaf = os.lstat(leaf, dir_fd=dfd)
            except FileNotFoundError:
                raise MonitorPathError(f"SQLite index database not found: {abs_db}") from None
            except OSError as exc:
                raise MonitorPathError(f"cannot stat database {abs_db}: {exc}") from exc

            if stat.S_ISLNK(st_leaf.st_mode):
                raise MonitorPathError(f"refusing symlinked SQLite database: {abs_db}")
            if not stat.S_ISREG(st_leaf.st_mode):
                raise MonitorPathError(f"refusing non-regular SQLite database path: {abs_db}")

            file_flags = (
                os.O_RDONLY
                | os.O_NOFOLLOW
                | getattr(os, "O_NONBLOCK", 0)
                | getattr(os, "O_CLOEXEC", 0)
            )
            try:
                ffd = os.open(leaf, file_flags, dir_fd=dfd)
            except OSError as exc:
                if exc.errno == errno.ELOOP:
                    raise MonitorPathError(f"refusing symlinked SQLite database: {abs_db}") from exc
                raise MonitorPathError(f"cannot open SQLite database for reading: {abs_db}: {exc}") from exc

            snapshot_db: Path | None = None
            snapshot_id: tuple[int, int] | None = None
            try:
                try:
                    st_fd = os.fstat(ffd)
                    if not stat.S_ISREG(st_fd.st_mode):
                        raise MonitorPathError(f"opened database descriptor is not a regular file: {abs_db}")
                    if (st_fd.st_dev, st_fd.st_ino) != (st_leaf.st_dev, st_leaf.st_ino):
                        raise MonitorPathError(f"database identity changed during open: {abs_db}")
                    if st_fd.st_size == 0:
                        raise MonitorCorruptionError(f"SQLite index database is empty (0 bytes): {abs_db}")
                    hdr = os.pread(ffd, SQLITE_HEADER_MIN_BYTES, 0)

                    if len(hdr) < SQLITE_HEADER_MIN_BYTES or hdr[:16] != SQLITE_HEADER_MAGIC:
                        raise MonitorCorruptionError(f"file is not a valid SQLite database: {abs_db}")

                    st_wal, st_shm, st_journal = _inspect_sidecars_in_dir(dfd, leaf, abs_db)
                    has_wal = st_wal is not None
                    has_shm = st_shm is not None
                    has_journal = st_journal is not None
                    is_wal_header = hdr[18:20] == b"\x02\x02"
                    self._db_fingerprint = (st_fd.st_dev, st_fd.st_ino, st_fd.st_size, st_fd.st_mtime_ns)

                    # Read-only URI open with ZERO sidecar creation in the source dir:
                    # - Cleanly closed WAL DB (zero sidecars): direct `?mode=ro&immutable=1`.
                    # - Active WAL DB with BOTH `-wal` and non-empty `-shm` (no `-journal`):
                    #   direct `?mode=ro` (sees live WAL commits; SQLite updates reader read-marks
                    #   inside the existing `-shm` mmap without touching the main DB or `-wal`).
                    # - WAL DB with mismatched/uninitialized sidecars (`-wal` without `-shm`,
                    #   empty 0-byte `-shm`, orphan `-shm` without `-wal`, or `-journal` on WAL):
                    #   stage a pinned private `0o700` temp snapshot (omitting `-shm`) so SQLite
                    #   never creates `-shm`/`-wal` in the source directory, works inside `0o555`
                    #   read-only dirs, and preserves all committed WAL frames.
                    # - Non-WAL (DELETE-mode) DB: direct `?mode=ro`.
                    if is_wal_header and not (has_wal or has_shm or has_journal):
                        uri = abs_db.as_uri() + "?mode=ro&immutable=1"
                        self._immutable = True
                    elif (
                        is_wal_header
                        and has_wal
                        and st_shm is not None
                        and st_shm.st_size > 0
                        and not has_journal
                    ):
                        uri = abs_db.as_uri() + "?mode=ro"
                        self._immutable = False
                    elif is_wal_header:
                        snapshot_db, snapshot_id = self._stage_private_wal_snapshot(
                            dfd=dfd,
                            leaf=leaf,
                            abs_db=abs_db,
                            main_fd=ffd,
                            st_main=st_fd,
                            file_flags=file_flags,
                            st_wal=st_wal,
                            st_journal=st_journal,
                        )
                        if has_wal or has_journal:
                            uri = snapshot_db.as_uri() + "?mode=ro"
                        else:
                            uri = snapshot_db.as_uri() + "?mode=ro&immutable=1"
                        self._immutable = False
                    else:
                        uri = abs_db.as_uri() + "?mode=ro"
                        self._immutable = False
                finally:
                    os.close(ffd)

                try:
                    conn = sqlite3.connect(uri, uri=True, isolation_level=None, timeout=5.0)
                except sqlite3.DatabaseError as exc:
                    raise MonitorCorruptionError(
                        f"unable to open SQLite database read-only ({abs_db}): {exc}"
                    ) from exc

                conn.row_factory = sqlite3.Row
                self._conn = conn
                conn.execute(f"PRAGMA busy_timeout = {_BUSY_TIMEOUT_MS}")
                conn.execute("PRAGMA query_only = ON")
                if snapshot_db is not None and snapshot_id is not None:
                    self._verify_snapshot_identity(snapshot_db, snapshot_id)
                else:
                    self._verify_connected_identity(dfd, leaf, (st_fd.st_dev, st_fd.st_ino))
                self._validate_schema_and_integrity()
            except BaseException:
                self.close()
                raise
        finally:
            os.close(dfd)

    def _verify_snapshot_identity(
        self, snapshot_db: Path, expected_id: tuple[int, int]
    ) -> None:
        assert self._conn is not None
        rows = self._conn.execute("PRAGMA database_list").fetchall()
        main_file = ""
        for r in rows:
            if r["name"] == "main":
                main_file = str(r["file"] or "")
                break
        if not main_file:
            raise MonitorPathError(f"SQLite did not attach staged snapshot database for {self.db_path}")
        try:
            st_snap = os.lstat(snapshot_db)
            st_attached = os.lstat(main_file)
        except OSError as exc:
            raise MonitorPathError(f"unable to verify attached snapshot database identity: {exc}") from exc
        if stat.S_ISLNK(st_snap.st_mode) or stat.S_ISLNK(st_attached.st_mode):
            raise MonitorPathError(f"refusing symlinked snapshot database: {self.db_path}")
        if (st_snap.st_dev, st_snap.st_ino) != expected_id or (
            st_attached.st_dev,
            st_attached.st_ino,
        ) != expected_id:
            raise MonitorPathError(f"staged snapshot database inode mismatch: {self.db_path}")

    def _verify_connected_identity(
        self, dir_fd: int, leaf_name: str, expected_id: tuple[int, int]
    ) -> None:
        assert self._conn is not None
        rows = self._conn.execute("PRAGMA database_list").fetchall()
        main_file = ""
        for r in rows:
            if r["name"] == "main":
                main_file = str(r["file"] or "")
                break
        if not main_file:
            raise MonitorPathError(f"SQLite did not attach an on-disk main database for {self.db_path}")
        try:
            st_now = os.lstat(leaf_name, dir_fd=dir_fd)
            st_attached = os.lstat(main_file)
        except OSError as exc:
            raise MonitorPathError(f"unable to verify attached SQLite database identity: {exc}") from exc
        if stat.S_ISLNK(st_now.st_mode) or stat.S_ISLNK(st_attached.st_mode):
            raise MonitorPathError(f"refusing symlinked SQLite database detected post-open: {self.db_path}")
        if (st_now.st_dev, st_now.st_ino) != expected_id or (
            st_attached.st_dev,
            st_attached.st_ino,
        ) != expected_id:
            raise MonitorPathError(f"SQLite database inode changed during open (TOCTOU): {self.db_path}")

    def _verify_immutable_unchanged(self) -> None:
        """Fail closed if a database opened with `immutable=1` changed concurrently."""
        if not self._immutable or self._db_fingerprint is None:
            return
        try:
            st = os.lstat(self.db_path)
        except OSError as exc:
            raise MonitorCorruptionError(
                f"database vanished or became inaccessible during read: {self.db_path}: {exc}"
            ) from exc
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
            raise MonitorPathError(f"database replaced by symlink or non-regular file: {self.db_path}")
        cur_fp = (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns)
        if cur_fp != self._db_fingerprint:
            raise MonitorCorruptionError(
                f"database changed concurrently during immutable read; reopen monitor: {self.db_path}"
            )
        for suffix in ("-wal", "-journal"):
            sidecar = self.db_path.parent / (self.db_path.name + suffix)
            try:
                os.lstat(sidecar)
            except FileNotFoundError:
                continue
            except OSError as exc:
                raise MonitorPathError(f"cannot stat sidecar {sidecar}: {exc}") from exc
            raise MonitorCorruptionError(
                f"SQLite sidecar {sidecar.name} appeared concurrently during immutable read; reopen monitor"
            )

    def _validate_schema_and_integrity(self) -> None:
        assert self._conn is not None
        try:
            with self._read_snapshot():
                qc_rows = self._conn.execute("PRAGMA quick_check(1)").fetchall()
                if len(qc_rows) != 1 or str(qc_rows[0][0]).lower() != "ok":
                    detail = ", ".join(str(r[0]) for r in qc_rows) if qc_rows else "empty quick_check"
                    raise MonitorCorruptionError(
                        f"SQLite integrity quick_check failed ({self.db_path}): {detail}"
                    )

                tables = {
                    str(r["name"])
                    for r in self._conn.execute(
                        "SELECT name FROM sqlite_master WHERE type = 'table'"
                    ).fetchall()
                }
                if "index_meta" not in tables:
                    raise MonitorSchemaError(
                        f"not a Stage 7 audit index: missing index_meta table ({self.db_path})"
                    )

                meta_rows = {
                    str(r["key"]): str(r["value"])
                    for r in self._conn.execute("SELECT key, value FROM index_meta").fetchall()
                }
                missing_meta = REQUIRED_META_KEYS - set(meta_rows.keys())
                if missing_meta:
                    raise MonitorSchemaError(
                        f"Stage 7 index_meta missing required key(s): {sorted(missing_meta)}"
                    )
                schema_ver = meta_rows.get("schema_version")
                if schema_ver != SUPPORTED_INDEX_SCHEMA_VERSION:
                    raise MonitorSchemaError(
                        f"unsupported Stage 7 index schema_version {schema_ver!r} "
                        f"(expected {SUPPORTED_INDEX_SCHEMA_VERSION!r})"
                    )
                scope = meta_rows.get("scope")
                if scope not in VALID_SCOPES:
                    raise MonitorSchemaError(f"invalid Stage 7 index scope {scope!r}")

                missing_tables = REQUIRED_TABLES - tables
                if missing_tables:
                    raise MonitorSchemaError(
                        f"Stage 7 audit index missing required table(s): {sorted(missing_tables)}"
                    )

                for tbl, req_cols in sorted(REQUIRED_TABLE_COLUMNS.items()):
                    actual_cols = {
                        str(r["name"])
                        for r in self._conn.execute(f"PRAGMA table_info({tbl})").fetchall()
                    }
                    missing_cols = req_cols - actual_cols
                    if missing_cols:
                        raise MonitorSchemaError(
                            f"Stage 7 table {tbl!r} missing required column(s): {sorted(missing_cols)}"
                        )

                for tbl in sorted(REQUIRED_TABLES):
                    self._conn.execute(f"SELECT 1 FROM {tbl} LIMIT 1").fetchone()

                # Verify R3d structural integrity on domain_coverage_rows:
                # extra_scan == 'complete' requires all three counters;
                # extra_scan in ('incomplete', 'not-run') forbids all three.
                bad_cov = self._conn.execute(
                    """
                    SELECT host, domain, extra_scan
                    FROM domain_coverage_rows
                    WHERE extra_scan NOT IN ('complete', 'incomplete', 'not-run')
                       OR (
                           extra_scan = 'complete'
                           AND (extra_entries IS NULL OR two_writers IS NULL OR unmet_absence IS NULL)
                       )
                       OR (
                           extra_scan != 'complete'
                           AND (extra_entries IS NOT NULL OR two_writers IS NOT NULL OR unmet_absence IS NOT NULL)
                       )
                    LIMIT 1
                    """
                ).fetchone()
                if bad_cov is not None:
                    raise MonitorCorruptionError(
                        f"domain_coverage_rows violates R3d extra_scan contract for "
                        f"device={bad_cov['host']!r}, domain={bad_cov['domain']!r}, "
                        f"extra_scan={bad_cov['extra_scan']!r}"
                    )

                self._meta = meta_rows
        except MonitorError:
            raise
        except sqlite3.DatabaseError as exc:
            raise MonitorCorruptionError(
                f"corrupt or unreadable Stage 7 SQLite database ({self.db_path}): {exc}"
            ) from exc

    def close(self) -> None:
        try:
            if self._conn is not None:
                try:
                    self._conn.close()
                finally:
                    self._conn = None
        finally:
            if self._snapshot_dir is not None:
                try:
                    self._snapshot_dir.cleanup()
                finally:
                    self._snapshot_dir = None

    def __enter__(self) -> MonitorViews:
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    def _require_open(self) -> sqlite3.Connection:
        if self._conn is None:
            raise MonitorError("MonitorViews connection is closed")
        return self._conn

    @contextlib.contextmanager
    def _read_snapshot(self) -> Iterator[None]:
        """Run one or more read-only queries against a single consistent SQLite snapshot."""
        conn = self._require_open()
        if self._in_read_tx or conn.in_transaction:
            yield
            return
        self._verify_immutable_unchanged()
        conn.execute("BEGIN DEFERRED")
        self._in_read_tx = True
        try:
            yield
            self._verify_immutable_unchanged()
        except sqlite3.DatabaseError as exc:
            raise MonitorCorruptionError(
                f"SQLite read error against {self.db_path}: {exc}"
            ) from exc
        finally:
            self._in_read_tx = False
            if conn.in_transaction:
                conn.execute("ROLLBACK")

    # -----------------------------------------------------------------------
    # View 1: fleet_convergence_status
    # -----------------------------------------------------------------------

    def fleet_convergence_status(
        self,
        *,
        now_utc: str | None = None,
        lag_threshold_seconds: int = DEFAULT_LAG_THRESHOLD_SECONDS,
        target_release: str | None = None,
        device: str | None = None,
        limit: int | None = None,
        offset: int = 0,
    ) -> dict[str, Any]:
        """Per-device latest converged release, completeness, schema_ceiling, age, and lag status."""
        now_str, now_dt = _resolve_now_utc(now_utc)
        threshold = _validate_nonneg_int(lag_threshold_seconds, field="lag_threshold_seconds")
        limit, offset = _validate_pagination(limit, offset)
        if target_release is not None and (not isinstance(target_release, str) or not target_release):
            raise MonitorInputError("target_release must be a non-empty string")
        if device is not None and (not isinstance(device, str) or not device):
            raise MonitorInputError("device must be a non-empty string")

        conn = self._require_open()
        where_sql = "WHERE d.host = ?" if device is not None else ""
        filter_params: list[Any] = [device] if device is not None else []

        with self._read_snapshot():
            rows = conn.execute(
                f"""
                {SQL_FLEET_CONVERGENCE_STATUS}
                {where_sql}
                ORDER BY d.host ASC
                """,
                filter_params,
            ).fetchall()

        total_devices = len(rows)
        all_devices_out: list[dict[str, Any]] = []
        counts = {
            "converged": 0,
            "lagging": 0,
            "incomplete": 0,
            "no_convergence_report": 0,
            "stale_release": 0,
            "stale_age": 0,
            "clock_skew": 0,
        }
        ceilings: list[int] = []

        for r in rows:
            has_conv = r["converged_release"] is not None
            complete = bool(r["complete"]) if has_conv else None
            schema_ceiling = int(r["schema_ceiling"]) if r["schema_ceiling"] is not None else None
            if schema_ceiling is not None:
                ceilings.append(schema_ceiling)

            conv_age_sec: int | None = None
            report_age_sec: int | None = None
            clock_skew = False
            lag_reasons: list[str] = []

            if has_conv:
                _, conv_dt = _parse_rfc3339_utc(
                    r["converged_at"],
                    field="device_convergence_rows.converged_at",
                    error_cls=MonitorCorruptionError,
                )
                conv_age_sec = int((now_dt - conv_dt).total_seconds())
                if r["recorded_at_utc"] is not None:
                    _, rec_dt = _parse_rfc3339_utc(
                        r["recorded_at_utc"],
                        field="device_convergence_rows.recorded_at_utc",
                        error_cls=MonitorCorruptionError,
                    )
                    report_age_sec = int((now_dt - rec_dt).total_seconds())

                if not complete:
                    lag_reasons.append("incomplete")
                if target_release is not None and r["converged_release"] != target_release:
                    lag_reasons.append("stale_release")
                if conv_age_sec > threshold:
                    lag_reasons.append("stale_age")
                if conv_age_sec < 0 or (report_age_sec is not None and report_age_sec < 0):
                    clock_skew = True
                    lag_reasons.append("clock_skew")

                if not complete:
                    lag_status = "incomplete"
                elif target_release is not None and r["converged_release"] != target_release:
                    lag_status = "stale_release"
                elif conv_age_sec > threshold:
                    lag_status = "stale_age"
                elif clock_skew:
                    lag_status = "clock_skew"
                else:
                    lag_status = "converged"
            else:
                lag_reasons.append("no_convergence_report")
                lag_status = "no_convergence_report"

            is_lagging = bool(lag_reasons)
            if is_lagging:
                counts["lagging"] += 1
            if lag_status == "converged":
                counts["converged"] += 1
            elif lag_status == "incomplete":
                counts["incomplete"] += 1
            elif lag_status == "no_convergence_report":
                counts["no_convergence_report"] += 1
            elif lag_status == "stale_release":
                counts["stale_release"] += 1
            elif lag_status == "stale_age":
                counts["stale_age"] += 1
            elif lag_status == "clock_skew":
                counts["clock_skew"] += 1

            item: dict[str, Any] = {
                "device": r["device"],
                "converged_release": r["converged_release"],
                "report_release": r["report_release"],
                "converged_at": r["converged_at"],
                "recorded_at": r["recorded_at"],
                "complete": complete,
                "schema_ceiling": schema_ceiling,
                "validator_version": r["validator_version"],
                "convergence_age_seconds": conv_age_sec,
                "report_age_seconds": report_age_sec,
                "clock_skew": clock_skew,
                "is_lagging": is_lagging,
                "lag_status": lag_status,
                "lag_reasons": lag_reasons,
                "heartbeat_release": r["heartbeat_release"],
                "heartbeat_ts": r["heartbeat_ts"],
                "heartbeat_converged": (
                    bool(r["heartbeat_converged"]) if r["heartbeat_converged"] is not None else None
                ),
                "unshipped_count": (
                    int(r["unshipped_count"]) if r["unshipped_count"] is not None else None
                ),
                "latest_pass_release": r["latest_pass_release"],
                "latest_pass_ts": r["latest_pass_ts"],
                "stream_count": int(r["stream_count"]),
                "total_events": int(r["total_events"]),
                "quarantine_count": int(r["quarantine_count"]),
                "last_event_ts": r["last_event_ts"],
            }
            all_devices_out.append(item)

        if limit is not None:
            devices_out = all_devices_out[offset : offset + limit]
        else:
            devices_out = all_devices_out[offset:]

        return {
            "view": "fleet_convergence_status",
            "now_utc": now_str,
            "lag_threshold_seconds": threshold,
            "target_release": target_release,
            "total_devices": total_devices,
            "returned_devices": len(devices_out),
            "truncated": total_devices > (offset + len(devices_out)),
            "counts": counts,
            "min_schema_ceiling": min(ceilings) if ceilings else None,
            "max_schema_ceiling": max(ceilings) if ceilings else None,
            "devices": devices_out,
        }

    # -----------------------------------------------------------------------
    # View 2: failing_and_blocked_promises (D16(c))
    # -----------------------------------------------------------------------

    def failing_and_blocked_promises(
        self,
        *,
        device: str | None = None,
        domain: str | None = None,
        bundle: str | None = None,
        release: str | None = None,
        limit: int | None = None,
        offset: int = 0,
    ) -> dict[str, Any]:
        """Unkept/failed/interlock-blocked promise summary grouped by (device, domain, bundle, outcome).

        Strictly honors D16(c): rows with `blocked_by_interlock IS NOT NULL` are
        counted exclusively under `blocked_by_interlock_count` and NEVER under
        `error_count`, `noncompliant_count`, or `unkept_count`.
        """
        limit, offset = _validate_pagination(limit, offset)
        clauses: list[str] = [
            "(blocked_by_interlock IS NOT NULL OR outcome = 'error' OR (mode = 'audit' AND outcome = 'noncompliant'))"
        ]
        params: list[Any] = []
        for col, val, name in (
            ("host", device, "device"),
            ("domain", domain, "domain"),
            ("bundle", bundle, "bundle"),
            ("release", release, "release"),
        ):
            if val is not None:
                if not isinstance(val, str) or not val:
                    raise MonitorInputError(f"{name} must be a non-empty string")
                clauses.append(f"{col} = ?")
                params.append(val)

        where_sql = " AND ".join(clauses)
        page_sql, page_params = _limit_offset_clause(limit, offset)
        conn = self._require_open()

        with self._read_snapshot():
            rows = conn.execute(
                f"""
                SELECT
                    host AS device,
                    domain,
                    bundle,
                    outcome,
                    COUNT(*) AS total_count,
                    SUM(CASE WHEN blocked_by_interlock IS NULL AND outcome = 'error' THEN 1 ELSE 0 END) AS error_count,
                    SUM(CASE WHEN blocked_by_interlock IS NULL AND mode = 'audit' AND outcome = 'noncompliant' THEN 1 ELSE 0 END) AS noncompliant_count,
                    SUM(CASE WHEN blocked_by_interlock IS NOT NULL THEN 1 ELSE 0 END) AS blocked_by_interlock_count,
                    COUNT(DISTINCT entry) AS distinct_entries,
                    GROUP_CONCAT(DISTINCT blocked_by_interlock) AS interlocks_csv,
                    substr(MIN({_SQL_NORM_TS} || '|' || ts), 32) AS first_seen_at,
                    substr(MAX({_SQL_NORM_TS} || '|' || ts), 32) AS last_seen_at
                FROM promise_outcomes
                WHERE {where_sql}
                GROUP BY host, domain, bundle, outcome
                ORDER BY host ASC, domain ASC, bundle ASC, outcome ASC
                {page_sql}
                """,
                [*params, *page_params],
            ).fetchall()

            totals_row = conn.execute(
                f"""
                SELECT
                    COUNT(*) AS total_matching_events,
                    COALESCE(SUM(CASE WHEN blocked_by_interlock IS NULL AND outcome = 'error' THEN 1 ELSE 0 END), 0) AS error_count,
                    COALESCE(SUM(CASE WHEN blocked_by_interlock IS NULL AND mode = 'audit' AND outcome = 'noncompliant' THEN 1 ELSE 0 END), 0) AS noncompliant_count,
                    COALESCE(SUM(CASE WHEN blocked_by_interlock IS NOT NULL THEN 1 ELSE 0 END), 0) AS blocked_by_interlock_count
                FROM promise_outcomes
                WHERE {where_sql}
                """,
                params,
            ).fetchone()

            group_count_row = conn.execute(
                f"""
                SELECT COUNT(*) FROM (
                    SELECT 1
                    FROM promise_outcomes
                    WHERE {where_sql}
                    GROUP BY host, domain, bundle, outcome
                )
                """,
                params,
            ).fetchone()

        groups_out: list[dict[str, Any]] = []
        for r in rows:
            err_cnt = int(r["error_count"] or 0)
            nc_cnt = int(r["noncompliant_count"] or 0)
            blk_cnt = int(r["blocked_by_interlock_count"] or 0)
            unkept_cnt = err_cnt + nc_cnt
            raw_csv = r["interlocks_csv"]
            interlocks = sorted(s for s in str(raw_csv).split(",") if s) if raw_csv else []

            if blk_cnt > 0 and unkept_cnt == 0:
                category = "blocked_by_interlock"
            elif err_cnt > 0 and blk_cnt == 0 and nc_cnt == 0:
                category = "error"
            elif nc_cnt > 0 and blk_cnt == 0 and err_cnt == 0:
                category = "noncompliant"
            elif err_cnt > 0 and blk_cnt > 0:
                category = "mixed_error_and_blocked"
            else:
                category = "mixed_unkept_and_blocked"

            groups_out.append(
                {
                    "device": r["device"],
                    "domain": r["domain"],
                    "bundle": r["bundle"],
                    "outcome": r["outcome"],
                    "category": category,
                    "total_count": int(r["total_count"]),
                    "error_count": err_cnt,
                    "noncompliant_count": nc_cnt,
                    "unkept_count": unkept_cnt,
                    "blocked_by_interlock_count": blk_cnt,
                    "interlocks": interlocks,
                    "distinct_entries": int(r["distinct_entries"]),
                    "first_seen_at": r["first_seen_at"],
                    "last_seen_at": r["last_seen_at"],
                }
            )

        total_groups = int(group_count_row[0]) if group_count_row is not None else 0
        tot_err = int(totals_row["error_count"]) if totals_row is not None else 0
        tot_nc = int(totals_row["noncompliant_count"]) if totals_row is not None else 0
        tot_blk = int(totals_row["blocked_by_interlock_count"]) if totals_row is not None else 0
        tot_matching = int(totals_row["total_matching_events"]) if totals_row is not None else 0

        return {
            "view": "failing_and_blocked_promises",
            "total_groups": total_groups,
            "returned_groups": len(groups_out),
            "truncated": total_groups > (offset + len(groups_out)),
            "totals": {
                "total_matching_events": tot_matching,
                "error_count": tot_err,
                "noncompliant_count": tot_nc,
                "unkept_count": tot_err + tot_nc,
                "blocked_by_interlock_count": tot_blk,
            },
            "groups": groups_out,
        }

    # -----------------------------------------------------------------------
    # View 3: coverage_burndown (R3d)
    # -----------------------------------------------------------------------

    def coverage_burndown(
        self,
        *,
        device: str | None = None,
        domain: str | None = None,
        release: str | None = None,
        limit: int | None = None,
        offset: int = 0,
    ) -> dict[str, Any]:
        """Latest per-(device, domain) coverage burndown summary.

        Strictly preserves `R3d`:
          - `not_yet_migrated` (backlog) and `deliberately_unmanaged` (permanent)
            are never added together.
          - When `extra_scan != 'complete'`, `extra_entries`, `two_writers`, and
            `unmet_absence` stay strictly `None` (JSON `null`) — never `0`.
          - Fleet-wide aggregate `extra_entries`, `two_writers`, and `unmet_absence`
            are reported ONLY when ALL latest `(device, domain)` rows have
            `extra_scan == 'complete'` (otherwise `None`, never a partial sum or `0`).
        """
        limit, offset = _validate_pagination(limit, offset)
        clauses: list[str] = []
        params: list[Any] = []
        for col, val, name in (
            ("host", device, "device"),
            ("domain", domain, "domain"),
            ("release", release, "release"),
        ):
            if val is not None:
                if not isinstance(val, str) or not val:
                    raise MonitorInputError(f"{name} must be a non-empty string")
                clauses.append(f"{col} = ?")
                params.append(val)

        inner_where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        page_sql, page_params = _limit_offset_clause(limit, offset)
        conn = self._require_open()

        ranked_cte = f"""
        WITH ranked AS (
            SELECT
                host AS device,
                release,
                recorded_at,
                recorded_at_utc,
                domain,
                managed,
                not_yet_migrated,
                deliberately_unmanaged,
                extra_scan,
                CASE WHEN extra_scan = 'complete' THEN extra_entries ELSE NULL END AS extra_entries,
                CASE WHEN extra_scan = 'complete' THEN two_writers ELSE NULL END AS two_writers,
                CASE WHEN extra_scan = 'complete' THEN unmet_absence ELSE NULL END AS unmet_absence,
                row_sha256,
                ROW_NUMBER() OVER (
                    PARTITION BY host, domain
                    ORDER BY recorded_at_utc DESC, row_sha256 DESC
                ) AS rn
            FROM domain_coverage_rows
            {inner_where}
        )
        """

        with self._read_snapshot():
            rows = conn.execute(
                f"""
                {ranked_cte}
                SELECT
                    device,
                    domain,
                    release,
                    recorded_at,
                    recorded_at_utc,
                    managed,
                    not_yet_migrated,
                    deliberately_unmanaged,
                    extra_scan,
                    extra_entries,
                    two_writers,
                    unmet_absence
                FROM ranked
                WHERE rn = 1
                ORDER BY device ASC, domain ASC
                {page_sql}
                """,
                [*params, *page_params],
            ).fetchall()

            agg = conn.execute(
                f"""
                {ranked_cte}
                SELECT
                    COUNT(*) AS pair_count,
                    COALESCE(SUM(managed), 0) AS managed_sum,
                    COALESCE(SUM(not_yet_migrated), 0) AS not_yet_migrated_sum,
                    COALESCE(SUM(deliberately_unmanaged), 0) AS deliberately_unmanaged_sum,
                    COALESCE(SUM(CASE WHEN extra_scan = 'complete' THEN 1 ELSE 0 END), 0) AS scan_complete_cnt,
                    COALESCE(SUM(CASE WHEN extra_scan = 'incomplete' THEN 1 ELSE 0 END), 0) AS scan_incomplete_cnt,
                    COALESCE(SUM(CASE WHEN extra_scan = 'not-run' THEN 1 ELSE 0 END), 0) AS scan_not_run_cnt,
                    SUM(CASE WHEN extra_scan = 'complete' THEN extra_entries ELSE NULL END) AS extra_entries_sum,
                    SUM(CASE WHEN extra_scan = 'complete' THEN two_writers ELSE NULL END) AS two_writers_sum,
                    SUM(CASE WHEN extra_scan = 'complete' THEN unmet_absence ELSE NULL END) AS unmet_absence_sum
                FROM ranked
                WHERE rn = 1
                """,
                params,
            ).fetchone()

        rows_out: list[dict[str, Any]] = []
        for r in rows:
            managed = int(r["managed"])
            backlog = int(r["not_yet_migrated"])
            delib = int(r["deliberately_unmanaged"])
            denom = managed + backlog
            managed_ratio = round(managed / denom, 4) if denom > 0 else None
            scan = str(r["extra_scan"])
            is_complete = scan == "complete"
            rows_out.append(
                {
                    "device": r["device"],
                    "domain": r["domain"],
                    "release": r["release"],
                    "recorded_at": r["recorded_at"],
                    "managed": managed,
                    "not_yet_migrated": backlog,
                    "deliberately_unmanaged": delib,
                    "managed_ratio": managed_ratio,
                    "extra_scan": scan,
                    "extra_entries": int(r["extra_entries"]) if is_complete else None,
                    "two_writers": int(r["two_writers"]) if is_complete else None,
                    "unmet_absence": int(r["unmet_absence"]) if is_complete else None,
                }
            )

        pair_count = int(agg["pair_count"]) if agg is not None else 0
        complete_cnt = int(agg["scan_complete_cnt"]) if agg is not None else 0
        incomplete_cnt = int(agg["scan_incomplete_cnt"]) if agg is not None else 0
        not_run_cnt = int(agg["scan_not_run_cnt"]) if agg is not None else 0
        all_complete = pair_count > 0 and complete_cnt == pair_count

        managed_total = int(agg["managed_sum"]) if agg is not None else 0
        backlog_total = int(agg["not_yet_migrated_sum"]) if agg is not None else 0
        delib_total = int(agg["deliberately_unmanaged_sum"]) if agg is not None else 0
        tot_denom = managed_total + backlog_total

        return {
            "view": "coverage_burndown",
            "total_pairs": pair_count,
            "returned_pairs": len(rows_out),
            "truncated": pair_count > (offset + len(rows_out)),
            "totals": {
                "managed": managed_total,
                "not_yet_migrated": backlog_total,
                "deliberately_unmanaged": delib_total,
                "managed_ratio": round(managed_total / tot_denom, 4) if tot_denom > 0 else None,
                "extra_scan_counts": {
                    "complete": complete_cnt,
                    "incomplete": incomplete_cnt,
                    "not-run": not_run_cnt,
                },
                "all_scans_complete": all_complete,
                "extra_entries": (
                    int(agg["extra_entries_sum"])
                    if (all_complete and agg is not None and agg["extra_entries_sum"] is not None)
                    else None
                ),
                "two_writers": (
                    int(agg["two_writers_sum"])
                    if (all_complete and agg is not None and agg["two_writers_sum"] is not None)
                    else None
                ),
                "unmet_absence": (
                    int(agg["unmet_absence_sum"])
                    if (all_complete and agg is not None and agg["unmet_absence_sum"] is not None)
                    else None
                ),
            },
            "rows": rows_out,
        }

    # -----------------------------------------------------------------------
    # View 4: consent_and_refusal_trail
    # -----------------------------------------------------------------------

    def consent_and_refusal_trail(
        self,
        *,
        device: str | None = None,
        release: str | None = None,
        include_consented: bool = True,
        limit: int | None = None,
        offset: int = 0,
    ) -> dict[str, Any]:
        """Joined `release_decision` <-> `consent_decision` audit summary.

        Joins strictly via Stage 7 `consent_witnesses` cryptographic digest
        correlation (`proposed_sha256 == goal_sha256` on the same `(host, src)`
        stream). Surfaces refusals, validator holds (`fail`), revocations
        (`withdraw`), pending/unconsented `pass` releases, digest-conflict
        equivocations, and unwitnessed `consent_decisions` honestly.
        """
        limit, offset = _validate_pagination(limit, offset)
        if not isinstance(include_consented, bool):
            raise MonitorInputError("include_consented must be a boolean")

        rd_clauses: list[str] = []
        rd_params: list[Any] = []
        unwit_clauses: list[str] = ["cw.decision_sha256 IS NULL"]
        unwit_params: list[Any] = []

        if device is not None:
            if not isinstance(device, str) or not device:
                raise MonitorInputError("device must be a non-empty string")
            rd_clauses.append("rd.host = ?")
            rd_params.append(device)
            unwit_clauses.append("cd.host = ?")
            unwit_params.append(device)
        if release is not None:
            if not isinstance(release, str) or not release:
                raise MonitorInputError("release must be a non-empty string")
            rd_clauses.append("rd.release = ?")
            rd_params.append(release)

        rd_where = f"WHERE {' AND '.join(rd_clauses)}" if rd_clauses else ""
        actionable_filter = ""
        if not include_consented:
            actionable_filter = (
                "WHERE NOT (release_verdict = 'pass' AND latest_consent_verdict IS 'accept')"
            )

        page_sql, page_params = _limit_offset_clause(limit, offset)
        conn = self._require_open()

        base_trail_cte = f"""
        WITH witnessed_consents AS (
            SELECT
                cd.host,
                cd.src,
                cd.seq AS consent_seq,
                cd.ts AS consent_ts,
                cd.verdict AS consent_verdict,
                cd.key_id,
                cd.decided_at,
                cd.decision_sha256,
                cd.ceremony_class,
                cd.grant_id,
                cw.record_kind,
                cw.proposed_sha256,
                cw.target_key_verified,
                cw.signature_verified,
                ROW_NUMBER() OVER (
                    PARTITION BY cd.host, cd.src, cw.proposed_sha256
                    ORDER BY cd.seq DESC
                ) AS rn,
                COUNT(*) OVER (
                    PARTITION BY cd.host, cd.src, cw.proposed_sha256
                ) AS consent_count,
                MIN(cw.target_key_verified) OVER (
                    PARTITION BY cd.host, cd.src, cw.proposed_sha256
                ) AS all_target_bound
            FROM consent_decisions cd
            INNER JOIN consent_witnesses cw
                ON cw.host = cd.host
               AND cw.src = cd.src
               AND cw.decision_sha256 = cd.decision_sha256
        ),
        latest_consent AS (
            SELECT * FROM witnessed_consents WHERE rn = 1
        ),
        release_conflicts AS (
            SELECT host, src, release
            FROM release_decisions
            GROUP BY host, src, release
            HAVING COUNT(DISTINCT release_sha256 || '|' || goal_sha256 || '|' || projection_sha256) > 1
        ),
        joined AS (
            SELECT
                rd.host AS device,
                rd.src,
                rd.seq AS release_seq,
                rd.ts,
                rd.release,
                rd.release_sha256,
                rd.goal_sha256,
                rd.projection_sha256,
                rd.verdict AS release_verdict,
                rd.validator_version,
                CASE WHEN rc.release IS NOT NULL THEN 1 ELSE 0 END AS release_digest_conflict,
                COALESCE(lc.consent_count, 0) AS consent_count,
                lc.consent_seq AS latest_consent_seq,
                lc.consent_verdict AS latest_consent_verdict,
                lc.decided_at AS latest_decided_at,
                lc.ceremony_class AS latest_ceremony_class,
                lc.key_id AS latest_key_id,
                lc.grant_id AS latest_grant_id,
                lc.record_kind AS latest_record_kind,
                lc.decision_sha256 AS latest_decision_sha256,
                COALESCE(lc.all_target_bound, 0) AS all_target_bound,
                COALESCE(lc.signature_verified, 0) AS signature_verified
            FROM release_decisions rd
            LEFT JOIN latest_consent lc
                ON lc.host = rd.host
               AND lc.src = rd.src
               AND lc.proposed_sha256 = rd.goal_sha256
            LEFT JOIN release_conflicts rc
                ON rc.host = rd.host
               AND rc.src = rd.src
               AND rc.release = rd.release
            {rd_where}
        )
        """

        with self._read_snapshot():
            rows = conn.execute(
                f"""
                {base_trail_cte}
                SELECT * FROM joined
                {actionable_filter}
                ORDER BY device ASC, src ASC, release_seq ASC
                {page_sql}
                """,
                [*rd_params, *page_params],
            ).fetchall()

            agg = conn.execute(
                f"""
                {base_trail_cte}
                SELECT
                    COUNT(*) AS total_releases,
                    COALESCE(SUM(CASE WHEN latest_consent_verdict = 'withdraw' THEN 1 ELSE 0 END), 0) AS revoked_cnt,
                    COALESCE(SUM(CASE WHEN latest_consent_verdict IS NOT 'withdraw' AND (release_verdict = 'refused' OR latest_consent_verdict = 'reject') THEN 1 ELSE 0 END), 0) AS refused_cnt,
                    COALESCE(SUM(CASE WHEN latest_consent_verdict IS NOT 'withdraw' AND latest_consent_verdict IS NOT 'reject' AND release_verdict = 'fail' THEN 1 ELSE 0 END), 0) AS held_cnt,
                    COALESCE(SUM(CASE WHEN release_verdict = 'pass' AND latest_consent_verdict IS NULL THEN 1 ELSE 0 END), 0) AS pending_unconsented_cnt,
                    COALESCE(SUM(CASE WHEN release_verdict = 'pass' AND latest_consent_verdict = 'accept' THEN 1 ELSE 0 END), 0) AS consented_cnt,
                    COALESCE(SUM(CASE WHEN release_verdict = 'pass' AND latest_consent_verdict IN ('reject', 'withdraw') THEN 1 ELSE 0 END), 0) AS anomaly_cnt,
                    COALESCE(SUM(release_digest_conflict), 0) AS conflict_rows_cnt
                FROM joined
                """,
                rd_params,
            ).fetchone()

            filtered_total_row = conn.execute(
                f"""
                {base_trail_cte}
                SELECT COUNT(*) FROM joined {actionable_filter}
                """,
                rd_params,
            ).fetchone()

            unwit_rows = conn.execute(
                f"""
                SELECT
                    cd.host AS device,
                    cd.src,
                    cd.seq AS consent_seq,
                    cd.ts,
                    cd.verdict,
                    cd.key_id,
                    cd.decided_at,
                    cd.decision_sha256,
                    cd.ceremony_class,
                    cd.grant_id
                FROM consent_decisions cd
                LEFT JOIN consent_witnesses cw
                    ON cw.host = cd.host
                   AND cw.src = cd.src
                   AND cw.decision_sha256 = cd.decision_sha256
                WHERE {' AND '.join(unwit_clauses)}
                ORDER BY cd.host ASC, cd.src ASC, cd.seq ASC
                {page_sql}
                """,
                [*unwit_params, *page_params],
            ).fetchall()

            unwit_agg = conn.execute(
                f"""
                SELECT
                    COUNT(*) AS total_unwit,
                    COALESCE(SUM(CASE WHEN cd.verdict = 'accept' THEN 1 ELSE 0 END), 0) AS accept_cnt,
                    COALESCE(SUM(CASE WHEN cd.verdict = 'reject' THEN 1 ELSE 0 END), 0) AS reject_cnt,
                    COALESCE(SUM(CASE WHEN cd.verdict = 'withdraw' THEN 1 ELSE 0 END), 0) AS withdraw_cnt
                FROM consent_decisions cd
                LEFT JOIN consent_witnesses cw
                    ON cw.host = cd.host
                   AND cw.src = cd.src
                   AND cw.decision_sha256 = cd.decision_sha256
                WHERE {' AND '.join(unwit_clauses)}
                """,
                unwit_params,
            ).fetchone()

        releases_out: list[dict[str, Any]] = []
        for r in rows:
            rel_verdict = str(r["release_verdict"])
            cons_verdict = r["latest_consent_verdict"]
            trail_status, anomaly = _classify_trail_status(
                release_verdict=rel_verdict,
                latest_consent_verdict=cons_verdict,
            )
            c_count = int(r["consent_count"])
            if c_count == 0:
                consent_verification = "unwitnessed"
            elif bool(r["all_target_bound"]):
                consent_verification = "digest_correlated_target_bound"
            else:
                consent_verification = "digest_correlated_target_unbound"

            entry: dict[str, Any] = {
                "device": r["device"],
                "src": r["src"],
                "release_seq": int(r["release_seq"]),
                "ts": r["ts"],
                "release": r["release"],
                "release_sha256": r["release_sha256"],
                "goal_sha256": r["goal_sha256"],
                "projection_sha256": r["projection_sha256"],
                "release_verdict": rel_verdict,
                "trail_status": trail_status,
                "anomaly": anomaly,
                "release_digest_conflict": bool(r["release_digest_conflict"]),
                "consent_count": c_count,
                "consent_verification": consent_verification,
                "latest_consent_seq": (
                    int(r["latest_consent_seq"]) if r["latest_consent_seq"] is not None else None
                ),
                "latest_consent_verdict": cons_verdict,
                "latest_decided_at": r["latest_decided_at"],
                "latest_ceremony_class": r["latest_ceremony_class"],
                "latest_key_id": r["latest_key_id"],
                "latest_grant_id": r["latest_grant_id"],
                "latest_record_kind": r["latest_record_kind"],
                "latest_decision_sha256": r["latest_decision_sha256"],
                "signature_verified": bool(r["signature_verified"]),
            }
            if r["validator_version"] is not None:
                entry["validator_version"] = r["validator_version"]
            releases_out.append(entry)

        unwit_out: list[dict[str, Any]] = []
        for u in unwit_rows:
            u_item: dict[str, Any] = {
                "device": u["device"],
                "src": u["src"],
                "consent_seq": int(u["consent_seq"]),
                "ts": u["ts"],
                "verdict": u["verdict"],
                "key_id": u["key_id"],
                "decided_at": u["decided_at"],
                "decision_sha256": u["decision_sha256"],
                "ceremony_class": u["ceremony_class"],
            }
            if u["grant_id"] is not None:
                u_item["grant_id"] = u["grant_id"]
            unwit_out.append(u_item)

        filtered_total = int(filtered_total_row[0]) if filtered_total_row is not None else 0
        total_unwit = int(unwit_agg["total_unwit"]) if unwit_agg is not None else 0

        return {
            "view": "consent_and_refusal_trail",
            "include_consented": include_consented,
            "total_matching_releases": filtered_total,
            "returned_releases": len(releases_out),
            "releases_truncated": filtered_total > (offset + len(releases_out)),
            "total_unwitnessed_consents": total_unwit,
            "returned_unwitnessed_consents": len(unwit_out),
            "unwitnessed_consents_truncated": total_unwit > (offset + len(unwit_out)),
            "counts": {
                "total_releases": int(agg["total_releases"]) if agg is not None else 0,
                "consented": int(agg["consented_cnt"]) if agg is not None else 0,
                "refused": int(agg["refused_cnt"]) if agg is not None else 0,
                "held": int(agg["held_cnt"]) if agg is not None else 0,
                "revoked": int(agg["revoked_cnt"]) if agg is not None else 0,
                "pending_unconsented": int(agg["pending_unconsented_cnt"]) if agg is not None else 0,
                "consent_anomalies": int(agg["anomaly_cnt"]) if agg is not None else 0,
                "release_digest_conflicts": int(agg["conflict_rows_cnt"]) if agg is not None else 0,
                "unwitnessed_consents": total_unwit,
                "unwitnessed_accepts": int(unwit_agg["accept_cnt"]) if unwit_agg is not None else 0,
                "unwitnessed_rejects": int(unwit_agg["reject_cnt"]) if unwit_agg is not None else 0,
                "unwitnessed_withdraws": int(unwit_agg["withdraw_cnt"]) if unwit_agg is not None else 0,
            },
            "releases": releases_out,
            "unwitnessed_consents": unwit_out,
        }

    # -----------------------------------------------------------------------
    # View 5: fleet_health_summary (single consistent read snapshot)
    # -----------------------------------------------------------------------

    def fleet_health_summary(
        self,
        *,
        now_utc: str | None = None,
        lag_threshold_seconds: int = DEFAULT_LAG_THRESHOLD_SECONDS,
        target_release: str | None = None,
        device: str | None = None,
        item_limit: int = DEFAULT_SUMMARY_ITEM_LIMIT,
    ) -> dict[str, Any]:
        """Compact aggregate JSON report combining all Stage 9 diagnostic views in one snapshot."""
        now_str, _ = _resolve_now_utc(now_utc)
        threshold = _validate_nonneg_int(lag_threshold_seconds, field="lag_threshold_seconds")
        cap = _validate_nonneg_int(item_limit, field="item_limit")
        if device is not None and (not isinstance(device, str) or not device):
            raise MonitorInputError("device must be a non-empty string")
        if target_release is not None and (not isinstance(target_release, str) or not target_release):
            raise MonitorInputError("target_release must be a non-empty string")

        conn = self._require_open()
        dev_where = "WHERE host = ?" if device is not None else ""
        dev_params: list[Any] = [device] if device is not None else []
        po_dev_extra = "AND po.host = ?" if device is not None else ""

        with self._read_snapshot():
            conv_full = self.fleet_convergence_status(
                now_utc=now_str,
                lag_threshold_seconds=threshold,
                target_release=target_release,
                device=device,
                limit=None,
                offset=0,
            )
            promises = self.failing_and_blocked_promises(
                device=device,
                limit=cap,
                offset=0,
            )
            coverage = self.coverage_burndown(
                device=device,
                limit=cap,
                offset=0,
            )
            consent = self.consent_and_refusal_trail(
                device=device,
                include_consented=False,
                limit=cap,
                offset=0,
            )

            stream_row = conn.execute(
                f"""
                SELECT
                    COUNT(*) AS stream_count,
                    COALESCE(SUM(event_count), 0) AS total_events,
                    COALESCE(SUM(quarantine_count), 0) AS quarantine_total
                FROM streams
                {dev_where}
                """,
                dev_params,
            ).fetchone()

            unlinked_row = conn.execute(
                f"""
                SELECT COUNT(*)
                FROM promise_outcomes po
                WHERE COALESCE(
                    (
                        SELECT rd.verdict
                        FROM release_decisions rd
                        WHERE rd.host = po.host
                          AND rd.src = po.src
                          AND rd.release = po.release
                          AND rd.seq < po.seq
                        ORDER BY rd.seq DESC
                        LIMIT 1
                    ),
                    ''
                ) != 'pass'
                {po_dev_extra}
                """,
                dev_params,
            ).fetchone()

            conflict_stamps_row = conn.execute(
                f"""
                SELECT COUNT(*) FROM (
                    SELECT host, src, release
                    FROM release_decisions
                    {dev_where}
                    GROUP BY host, src, release
                    HAVING COUNT(DISTINCT release_sha256 || '|' || goal_sha256 || '|' || projection_sha256) > 1
                )
                """,
                dev_params,
            ).fetchone()

            complete_drift_row = conn.execute(
                f"""
                WITH ranked_cov AS (
                    SELECT
                        extra_scan,
                        extra_entries,
                        two_writers,
                        unmet_absence,
                        ROW_NUMBER() OVER (
                            PARTITION BY host, domain
                            ORDER BY recorded_at_utc DESC, row_sha256 DESC
                        ) AS rn
                    FROM domain_coverage_rows
                    {dev_where}
                )
                SELECT
                    COALESCE(SUM(CASE WHEN extra_scan = 'complete' THEN two_writers ELSE 0 END), 0) AS two_writers_sum,
                    COALESCE(SUM(CASE WHEN extra_scan = 'complete' THEN extra_entries ELSE 0 END), 0) AS extra_entries_sum,
                    COALESCE(SUM(CASE WHEN extra_scan = 'complete' THEN unmet_absence ELSE 0 END), 0) AS unmet_absence_sum
                FROM ranked_cov
                WHERE rn = 1
                """,
                dev_params,
            ).fetchone()

        conv_devices_all = conv_full["devices"]
        unshipped_total = sum(
            int(d["unshipped_count"])
            for d in conv_devices_all
            if d["unshipped_count"] is not None
        )
        clock_skew_devices = sum(1 for d in conv_devices_all if d["clock_skew"])
        conv_devices_bounded = conv_devices_all[:cap]
        conv_truncated = len(conv_devices_all) > len(conv_devices_bounded)

        stream_count = int(stream_row["stream_count"]) if stream_row is not None else 0
        total_events = int(stream_row["total_events"]) if stream_row is not None else 0
        quarantine_total = int(stream_row["quarantine_total"]) if stream_row is not None else 0
        unlinked_promises = int(unlinked_row[0]) if unlinked_row is not None else 0
        conflict_stamps = int(conflict_stamps_row[0]) if conflict_stamps_row is not None else 0
        complete_two_writers_total = (
            int(complete_drift_row["two_writers_sum"]) if complete_drift_row is not None else 0
        )
        complete_extra_entries_total = (
            int(complete_drift_row["extra_entries_sum"]) if complete_drift_row is not None else 0
        )
        complete_unmet_absence_total = (
            int(complete_drift_row["unmet_absence_sum"]) if complete_drift_row is not None else 0
        )

        conv_counts = conv_full["counts"]
        prom_totals = promises["totals"]
        cov_totals = coverage["totals"]
        cons_counts = consent["counts"]

        display_halt_class = _derive_display_halt_class(
            release_digest_conflicts=conflict_stamps,
            unlinked_promise_count=unlinked_promises,
            quarantine_total=quarantine_total,
            consent_anomalies=cons_counts["consent_anomalies"],
            held_releases=cons_counts["held"],
            stale_release_devices=conv_counts["stale_release"],
            pending_unconsented=cons_counts["pending_unconsented"],
            refused_releases=cons_counts["refused"] + cons_counts["unwitnessed_rejects"],
            revoked_releases=cons_counts["revoked"] + cons_counts["unwitnessed_withdraws"],
            blocked_by_interlock_count=prom_totals["blocked_by_interlock_count"],
            complete_two_writers_total=complete_two_writers_total,
            error_count=prom_totals["error_count"],
            noncompliant_count=prom_totals["noncompliant_count"],
            incomplete_devices=conv_counts["incomplete"],
            stale_age_devices=conv_counts["stale_age"],
            clock_skew_devices=clock_skew_devices,
            no_convergence_report_devices=conv_counts["no_convergence_report"],
            complete_extra_entries_total=complete_extra_entries_total,
            complete_unmet_absence_total=complete_unmet_absence_total,
            unshipped_events_total=unshipped_total,
            incomplete_extra_scan_rows=cov_totals["extra_scan_counts"]["incomplete"],
        )

        meta_out: dict[str, Any] = {
            "index_schema_version": self._meta.get("schema_version"),
            "index_scope": self._meta.get("scope"),
        }
        if self._meta.get("pinned_host"):
            meta_out["pinned_host"] = self._meta["pinned_host"]
        if self._meta.get("pinned_src"):
            meta_out["pinned_src"] = self._meta["pinned_src"]

        return {
            "view": "fleet_health_summary",
            "monitor_read_only": True,
            "index": meta_out,
            "now_utc": now_str,
            "lag_threshold_seconds": threshold,
            "target_release": target_release,
            "item_limit": cap,
            "display_halt_class": display_halt_class,
            "streams": {
                "stream_count": stream_count,
                "total_events": total_events,
                "quarantine_total": quarantine_total,
                "unshipped_events_total": unshipped_total,
            },
            "fleet_convergence": {
                "total_devices": conv_full["total_devices"],
                "counts": conv_counts,
                "min_schema_ceiling": conv_full["min_schema_ceiling"],
                "max_schema_ceiling": conv_full["max_schema_ceiling"],
                "truncated": conv_truncated,
                "devices": conv_devices_bounded,
            },
            "promises": {
                "total_groups": promises["total_groups"],
                "unlinked_promise_count": unlinked_promises,
                "totals": prom_totals,
                "truncated": promises["truncated"],
                "groups": promises["groups"],
            },
            "coverage": {
                "total_pairs": coverage["total_pairs"],
                "totals": cov_totals,
                "truncated": coverage["truncated"],
                "rows": coverage["rows"],
            },
            "consent_and_refusals": {
                "ambiguous_release_stamp_count": conflict_stamps,
                "counts": cons_counts,
                "actionable_releases_truncated": consent["releases_truncated"],
                "actionable_releases": consent["releases"],
                "unwitnessed_consents_truncated": consent["unwitnessed_consents_truncated"],
                "unwitnessed_consents": consent["unwitnessed_consents"],
            },
        }


# ---------------------------------------------------------------------------
# Convenience one-shot query functions
# ---------------------------------------------------------------------------


def fleet_convergence_status(
    db_path: str | os.PathLike[str],
    *,
    now_utc: str | None = None,
    lag_threshold_seconds: int = DEFAULT_LAG_THRESHOLD_SECONDS,
    target_release: str | None = None,
    device: str | None = None,
    limit: int | None = None,
    offset: int = 0,
) -> dict[str, Any]:
    with MonitorViews(db_path) as mon:
        return mon.fleet_convergence_status(
            now_utc=now_utc,
            lag_threshold_seconds=lag_threshold_seconds,
            target_release=target_release,
            device=device,
            limit=limit,
            offset=offset,
        )


def failing_and_blocked_promises(
    db_path: str | os.PathLike[str],
    *,
    device: str | None = None,
    domain: str | None = None,
    bundle: str | None = None,
    release: str | None = None,
    limit: int | None = None,
    offset: int = 0,
) -> dict[str, Any]:
    with MonitorViews(db_path) as mon:
        return mon.failing_and_blocked_promises(
            device=device,
            domain=domain,
            bundle=bundle,
            release=release,
            limit=limit,
            offset=offset,
        )


def coverage_burndown(
    db_path: str | os.PathLike[str],
    *,
    device: str | None = None,
    domain: str | None = None,
    release: str | None = None,
    limit: int | None = None,
    offset: int = 0,
) -> dict[str, Any]:
    with MonitorViews(db_path) as mon:
        return mon.coverage_burndown(
            device=device,
            domain=domain,
            release=release,
            limit=limit,
            offset=offset,
        )


def consent_and_refusal_trail(
    db_path: str | os.PathLike[str],
    *,
    device: str | None = None,
    release: str | None = None,
    include_consented: bool = True,
    limit: int | None = None,
    offset: int = 0,
) -> dict[str, Any]:
    with MonitorViews(db_path) as mon:
        return mon.consent_and_refusal_trail(
            device=device,
            release=release,
            include_consented=include_consented,
            limit=limit,
            offset=offset,
        )


def fleet_health_summary(
    db_path: str | os.PathLike[str],
    *,
    now_utc: str | None = None,
    lag_threshold_seconds: int = DEFAULT_LAG_THRESHOLD_SECONDS,
    target_release: str | None = None,
    device: str | None = None,
    item_limit: int = DEFAULT_SUMMARY_ITEM_LIMIT,
) -> dict[str, Any]:
    with MonitorViews(db_path) as mon:
        return mon.fleet_health_summary(
            now_utc=now_utc,
            lag_threshold_seconds=lag_threshold_seconds,
            target_release=target_release,
            device=device,
            item_limit=item_limit,
        )


# ---------------------------------------------------------------------------
# Deterministic JSON and plain-text table formatters
# ---------------------------------------------------------------------------


def format_json(payload: Mapping[str, Any]) -> str:
    return json.dumps(payload, sort_keys=True, indent=2, ensure_ascii=True)


def _sanitize_terminal_text(text: str) -> str:
    """Escape C0, DEL, C1, and BiDi format control characters for safe terminal table output."""
    out: list[str] = []
    for ch in text:
        cp = ord(ch)
        if cp < 0x20 or cp == 0x7F or (0x80 <= cp <= 0x9F):
            out.append(f"\\x{cp:02x}")
        elif (0x202A <= cp <= 0x202E) or (0x2066 <= cp <= 0x2069) or cp in (0x200E, 0x200F):
            out.append(f"\\u{cp:04x}")
        else:
            out.append(ch)
    return "".join(out)


def _cell(val: Any) -> str:
    if val is None:
        return "NULL"
    if isinstance(val, bool):
        return "true" if val else "false"
    if isinstance(val, list):
        return ",".join(_sanitize_terminal_text(str(x)) for x in val) if val else "-"
    return _sanitize_terminal_text(str(val))


def _render_ascii_table(headers: Sequence[str], rows: Sequence[Sequence[Any]]) -> str:
    str_rows = [[_cell(v) for v in row] for row in rows]
    widths = [len(h) for h in headers]
    for sr in str_rows:
        for i, cell in enumerate(sr):
            if len(cell) > widths[i]:
                widths[i] = len(cell)
    fmt = "  ".join(f"{{:<{w}}}" for w in widths)
    lines = [
        fmt.format(*headers).rstrip(),
        fmt.format(*("-" * w for w in widths)).rstrip(),
    ]
    if not str_rows:
        lines.append("(no rows)")
    else:
        for sr in str_rows:
            lines.append(fmt.format(*sr).rstrip())
    return "\n".join(lines)


def format_table(view_name: str, data: Mapping[str, Any]) -> str:
    if view_name == "convergence":
        headers = (
            "DEVICE",
            "CONVERGED_RELEASE",
            "COMPLETE",
            "SCHEMA_CEILING",
            "AGE_S",
            "LAG_STATUS",
        )
        rows = [
            (
                d["device"],
                d["converged_release"],
                d["complete"],
                d["schema_ceiling"],
                d["convergence_age_seconds"],
                d["lag_status"],
            )
            for d in data["devices"]
        ]
        c = data["counts"]
        footer = (
            f"now_utc={data['now_utc']} threshold_s={data['lag_threshold_seconds']} "
            f"total={data['total_devices']} converged={c['converged']} lagging={c['lagging']} "
            f"incomplete={c['incomplete']} stale_release={c['stale_release']} "
            f"stale_age={c['stale_age']} clock_skew={c['clock_skew']} "
            f"no_report={c['no_convergence_report']}"
        )
        return f"{_render_ascii_table(headers, rows)}\n{footer}"

    if view_name == "promises":
        headers = (
            "DEVICE",
            "DOMAIN",
            "BUNDLE",
            "OUTCOME",
            "CATEGORY",
            "ERRORS",
            "NONCOMPLIANT",
            "BLOCKED",
            "INTERLOCKS",
        )
        rows = [
            (
                g["device"],
                g["domain"],
                g["bundle"],
                g["outcome"],
                g["category"],
                g["error_count"],
                g["noncompliant_count"],
                g["blocked_by_interlock_count"],
                g["interlocks"],
            )
            for g in data["groups"]
        ]
        t = data["totals"]
        footer = (
            f"groups={data['total_groups']} errors={t['error_count']} "
            f"noncompliant={t['noncompliant_count']} unkept={t['unkept_count']} "
            f"blocked_by_interlock={t['blocked_by_interlock_count']}"
        )
        return f"{_render_ascii_table(headers, rows)}\n{footer}"

    if view_name == "coverage":
        headers = (
            "DEVICE",
            "DOMAIN",
            "RELEASE",
            "MANAGED",
            "NOT_YET_MIGRATED",
            "DELIBERATELY_UNMANAGED",
            "EXTRA_SCAN",
            "EXTRA_ENTRIES",
            "TWO_WRITERS",
            "UNMET_ABSENCE",
        )
        rows = [
            (
                r["device"],
                r["domain"],
                r["release"],
                r["managed"],
                r["not_yet_migrated"],
                r["deliberately_unmanaged"],
                r["extra_scan"],
                r["extra_entries"],
                r["two_writers"],
                r["unmet_absence"],
            )
            for r in data["rows"]
        ]
        t = data["totals"]
        footer = (
            f"pairs={data['total_pairs']} managed={t['managed']} "
            f"not_yet_migrated={t['not_yet_migrated']} "
            f"deliberately_unmanaged={t['deliberately_unmanaged']} "
            f"all_scans_complete={_cell(t['all_scans_complete'])} "
            f"extra_entries={_cell(t['extra_entries'])} "
            f"two_writers={_cell(t['two_writers'])} "
            f"unmet_absence={_cell(t['unmet_absence'])}"
        )
        return f"{_render_ascii_table(headers, rows)}\n{footer}"

    if view_name == "consent":
        headers = (
            "DEVICE",
            "SRC",
            "SEQ",
            "RELEASE",
            "REL_VERDICT",
            "CONSENT_VERDICT",
            "TRAIL_STATUS",
            "VERIFICATION",
            "CONFLICT",
        )
        rows = [
            (
                r["device"],
                r["src"],
                r["release_seq"],
                r["release"],
                r["release_verdict"],
                r["latest_consent_verdict"],
                r["trail_status"],
                r["consent_verification"],
                r["release_digest_conflict"],
            )
            for r in data["releases"]
        ]
        c = data["counts"]
        footer = (
            f"releases={c['total_releases']} consented={c['consented']} "
            f"refused={c['refused']} held={c['held']} revoked={c['revoked']} "
            f"pending_unconsented={c['pending_unconsented']} "
            f"unwitnessed_consents={c['unwitnessed_consents']}"
        )
        return f"{_render_ascii_table(headers, rows)}\n{footer}"

    if view_name == "summary":
        idx = data["index"]
        st = data["streams"]
        fc = data["fleet_convergence"]
        pr = data["promises"]
        cv = data["coverage"]
        cs = data["consent_and_refusals"]
        summary_rows = [
            ("index_scope", idx.get("index_scope")),
            ("index_schema_version", idx.get("index_schema_version")),
            ("now_utc", data["now_utc"]),
            ("display_halt_class", data["display_halt_class"] or "healthy"),
            ("streams", st["stream_count"]),
            ("total_events", st["total_events"]),
            ("quarantine_total", st["quarantine_total"]),
            ("devices_total", fc["total_devices"]),
            ("devices_converged", fc["counts"]["converged"]),
            ("devices_lagging", fc["counts"]["lagging"]),
            ("min_schema_ceiling", fc["min_schema_ceiling"]),
            ("max_schema_ceiling", fc["max_schema_ceiling"]),
            ("promise_errors", pr["totals"]["error_count"]),
            ("promise_noncompliant", pr["totals"]["noncompliant_count"]),
            ("promise_blocked_by_interlock", pr["totals"]["blocked_by_interlock_count"]),
            ("promise_unlinked", pr["unlinked_promise_count"]),
            ("coverage_managed", cv["totals"]["managed"]),
            ("coverage_not_yet_migrated", cv["totals"]["not_yet_migrated"]),
            ("coverage_deliberately_unmanaged", cv["totals"]["deliberately_unmanaged"]),
            ("coverage_all_scans_complete", cv["totals"]["all_scans_complete"]),
            ("coverage_extra_entries", cv["totals"]["extra_entries"]),
            ("coverage_two_writers", cv["totals"]["two_writers"]),
            ("coverage_unmet_absence", cv["totals"]["unmet_absence"]),
            ("consent_total_releases", cs["counts"]["total_releases"]),
            ("consent_consented", cs["counts"]["consented"]),
            ("consent_refused", cs["counts"]["refused"]),
            ("consent_held", cs["counts"]["held"]),
            ("consent_revoked", cs["counts"]["revoked"]),
            ("consent_pending_unconsented", cs["counts"]["pending_unconsented"]),
            ("consent_unwitnessed", cs["counts"]["unwitnessed_consents"]),
            ("release_digest_conflicts", cs["ambiguous_release_stamp_count"]),
        ]
        return _render_ascii_table(("METRIC", "VALUE"), summary_rows)

    raise MonitorInputError(f"unsupported view name for table formatting: {view_name!r}")


# ---------------------------------------------------------------------------
# CLI entrypoint
# ---------------------------------------------------------------------------


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="monitor_views.py",
        description="Read-only Stage 9 monitor diagnostic SQL views over Stage 7 SQLite audit index.",
    )
    parser.add_argument("--db", required=True, help="Path to Stage 7 SQLite audit index database")

    common = argparse.ArgumentParser(add_help=False)
    common.add_argument(
        "--format",
        choices=("json", "table"),
        default="json",
        help="Output format (default: json)",
    )
    common.add_argument("--device", default=None, help="Filter by device/host name")

    sub = parser.add_subparsers(dest="command", required=True)

    p_sum = sub.add_parser(
        "summary",
        parents=[common],
        help="Compact aggregate fleet_health_summary combining all views",
    )
    p_sum.add_argument("--now-utc", default=None, help="Explicit RFC 3339 UTC timestamp for lag evaluation")
    p_sum.add_argument(
        "--lag-threshold-seconds",
        type=int,
        default=DEFAULT_LAG_THRESHOLD_SECONDS,
        help=f"Maximum convergence age in seconds before lagging (default: {DEFAULT_LAG_THRESHOLD_SECONDS})",
    )
    p_sum.add_argument("--target-release", default=None, help="Expected fleet target release stamp")
    p_sum.add_argument(
        "--item-limit",
        type=int,
        default=DEFAULT_SUMMARY_ITEM_LIMIT,
        help=f"Maximum detail rows per section in summary (default: {DEFAULT_SUMMARY_ITEM_LIMIT})",
    )

    p_conv = sub.add_parser(
        "convergence",
        parents=[common],
        help="Per-device fleet_convergence_status view",
    )
    p_conv.add_argument("--now-utc", default=None, help="Explicit RFC 3339 UTC timestamp for lag evaluation")
    p_conv.add_argument(
        "--lag-threshold-seconds",
        type=int,
        default=DEFAULT_LAG_THRESHOLD_SECONDS,
        help=f"Maximum convergence age in seconds before lagging (default: {DEFAULT_LAG_THRESHOLD_SECONDS})",
    )
    p_conv.add_argument("--target-release", default=None, help="Expected fleet target release stamp")
    p_conv.add_argument("--limit", type=int, default=None, help="Maximum rows to return")
    p_conv.add_argument("--offset", type=int, default=0, help="Pagination offset")

    p_prom = sub.add_parser(
        "promises",
        parents=[common],
        help="failing_and_blocked_promises summary view (D16(c))",
    )
    p_prom.add_argument("--domain", default=None, help="Filter by domain")
    p_prom.add_argument("--bundle", default=None, help="Filter by bundle")
    p_prom.add_argument("--release", default=None, help="Filter by release stamp")
    p_prom.add_argument("--limit", type=int, default=None, help="Maximum groups to return")
    p_prom.add_argument("--offset", type=int, default=0, help="Pagination offset")

    p_cov = sub.add_parser(
        "coverage",
        parents=[common],
        help="coverage_burndown view (R3d NULL-preserving)",
    )
    p_cov.add_argument("--domain", default=None, help="Filter by domain")
    p_cov.add_argument("--release", default=None, help="Filter by release stamp")
    p_cov.add_argument("--limit", type=int, default=None, help="Maximum (device, domain) rows to return")
    p_cov.add_argument("--offset", type=int, default=0, help="Pagination offset")

    p_cons = sub.add_parser(
        "consent",
        parents=[common],
        help="consent_and_refusal_trail view",
    )
    p_cons.add_argument("--release", default=None, help="Filter by release stamp")
    p_cons.add_argument(
        "--only-actionable",
        action="store_true",
        help="Exclude consented pass releases; show only refusals, holds, revocations, and pending releases",
    )
    p_cons.add_argument("--limit", type=int, default=None, help="Maximum rows to return")
    p_cons.add_argument("--offset", type=int, default=0, help="Pagination offset")

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    try:
        with MonitorViews(args.db) as mon:
            if args.command == "summary":
                result = mon.fleet_health_summary(
                    now_utc=args.now_utc,
                    lag_threshold_seconds=args.lag_threshold_seconds,
                    target_release=args.target_release,
                    device=args.device,
                    item_limit=args.item_limit,
                )
            elif args.command == "convergence":
                result = mon.fleet_convergence_status(
                    now_utc=args.now_utc,
                    lag_threshold_seconds=args.lag_threshold_seconds,
                    target_release=args.target_release,
                    device=args.device,
                    limit=args.limit,
                    offset=args.offset,
                )
            elif args.command == "promises":
                result = mon.failing_and_blocked_promises(
                    device=args.device,
                    domain=args.domain,
                    bundle=args.bundle,
                    release=args.release,
                    limit=args.limit,
                    offset=args.offset,
                )
            elif args.command == "coverage":
                result = mon.coverage_burndown(
                    device=args.device,
                    domain=args.domain,
                    release=args.release,
                    limit=args.limit,
                    offset=args.offset,
                )
            elif args.command == "consent":
                result = mon.consent_and_refusal_trail(
                    device=args.device,
                    release=args.release,
                    include_consented=not args.only_actionable,
                    limit=args.limit,
                    offset=args.offset,
                )
            else:
                raise MonitorInputError(f"unknown subcommand: {args.command!r}")

        if args.format == "json":
            print(format_json(result))
        else:
            print(format_table(args.command, result))
        return 0
    except MonitorError as exc:
        print(f"monitor_views: ERROR ({type(exc).__name__}): {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
