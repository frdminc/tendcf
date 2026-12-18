#!/usr/bin/env python3
"""Pure-stdlib Stage 7 authenticated release-identity event join and rebuildable
SQLite audit index (issue #219).

Runs under `python3 -I -S` with zero third-party packages, depending solely on
the Python standard library (`sqlite3`, `json`, `hashlib`, `pathlib`, etc.) and
sibling `tools/audit_log.py`. Passes `tools/device_boundary_lint.py`.

Implements `docs/architecture/stage7-event-join-sqlite.md` (`D18`, `D45`,
Smaller 6 REVISED):
  - Device JSONL (`append-ledger/v1` via `tools/audit_log.py`) is the sole
    durable authority; SQLite is a 100% disposable, rebuildable index.
  - Supports both per-device (`scope="device"`, pinned to one `(host, src)`)
    and fleet-wide (`scope="fleet"`, multi-host `log-archive`) SQLite indexes.
  - Verifies every JSONL stream via `tools/audit_log.py` (all 5 `append-ledger/v1`
    layers: parse, schema, contract/canonical JCS + redaction, self-hash, and
    contiguous single-stream chain) BEFORE opening any SQLite write transaction.
    Commits atomically per verified stream (or entire fleet batch) so zero
    partial or unverified rows can leak into SQLite on failure.
  - Authenticated release-identity event joins linking `release_decision`,
    `consent_decision` (cryptographically via verified `approval-record`
    `decision_sha256 -> proposed_sha256 == goal_sha256` witnesses, zero schema
    bump), `promise_outcome` (strict stream-scoped chain-order join with
    equivocation/ambiguity and non-pass detection), `heartbeat`, and optional
    `domain_coverage` / `device_convergence` report rows — never trusting
    mutable prose.
  - Idempotent duplicate delivery, offline spool disconnect/reconnect resume,
    fork/truncation refusal, and atomic `rebuild(...)` with query-equivalent
    output to incremental ingestion.
"""

from __future__ import annotations

import argparse
import contextlib
import dataclasses
import datetime
import errno
import fcntl
import hashlib
import importlib.util
import json
import os
import re
import secrets
import sqlite3
import stat
import sys
from pathlib import Path
from typing import Any, Iterator, Mapping, Sequence


# ---------------------------------------------------------------------------
# Exceptions
# ---------------------------------------------------------------------------

class AuditIndexError(Exception):
    """Base error for Stage 7 SQLite audit indexing and event joins."""


class IndexVerificationError(AuditIndexError):
    """Input JSONL, envelope, hash chain, witness, or report row failed verification."""


class IndexScopeError(AuditIndexError):
    """Index scope violation (e.g. wrong `(host, src)` for a per-device index)."""


class IndexConflictError(AuditIndexError):
    """Fork, equivocation, stream truncation, or conflicting record detected."""


class IndexFileSecurityError(AuditIndexError):
    """Unsafe path, symlink, FIFO, device, or permission violation."""


# ---------------------------------------------------------------------------
# Safe sibling loader for `tools/audit_log.py` (no sys.path mutation)
# ---------------------------------------------------------------------------

def _load_audit_log_module() -> Any:
    mod_name = "_tendcf_audit_log_sibling"
    existing = sys.modules.get(mod_name)
    if existing is not None:
        return existing
    sibling = Path(__file__).resolve().with_name("audit_log.py")
    try:
        st = os.lstat(sibling)
    except OSError as exc:
        raise IndexFileSecurityError(f"missing sibling audit_log.py at {sibling}") from exc
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise IndexFileSecurityError(f"refusing symlink or non-regular sibling: {sibling}")
    spec = importlib.util.spec_from_file_location(mod_name, sibling)
    if spec is None or spec.loader is None:
        raise IndexFileSecurityError(f"unable to load sibling module {sibling}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[mod_name] = mod
    try:
        spec.loader.exec_module(mod)
    except BaseException:
        sys.modules.pop(mod_name, None)
        raise
    return mod


audit_log = _load_audit_log_module()


# ---------------------------------------------------------------------------
# Constants and regexes
# ---------------------------------------------------------------------------

INDEX_SCHEMA_VERSION = "1"
VALID_SCOPES = frozenset({"device", "fleet"})
VALID_CEREMONY_CLASSES = frozenset({"ordinary", "privileged", "baseline"})
VALID_CONSENT_VERDICTS = frozenset({"accept", "reject", "withdraw"})
VALID_WITNESS_KINDS = frozenset({"per-change", "standing-application"})
VALID_EXTRA_SCAN = frozenset({"complete", "incomplete", "not-run"})

RFC3339_TS_RE = re.compile(
    r"^([0-9]{4})-(0[1-9]|1[0-2])-(0[1-9]|[12][0-9]|3[01])"
    r"T([01][0-9]|2[0-3]):([0-5][0-9]):([0-5][0-9])"
    r"(?:\.([0-9]{1,9}))?(Z|[+-](?:[01][0-9]|2[0-3]):[0-5][0-9])\Z"
)

_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS index_meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS streams (
    host TEXT NOT NULL,
    src TEXT NOT NULL,
    first_seq INTEGER NOT NULL,
    last_seq INTEGER NOT NULL,
    tip_h TEXT NOT NULL,
    last_ts TEXT NOT NULL,
    boot_id TEXT NOT NULL,
    quarantine_count INTEGER NOT NULL DEFAULT 0,
    event_count INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (host, src)
);

CREATE TABLE IF NOT EXISTS audit_events (
    host TEXT NOT NULL,
    src TEXT NOT NULL,
    seq INTEGER NOT NULL,
    v INTEGER NOT NULL,
    boot_id TEXT NOT NULL,
    ts TEXT NOT NULL,
    mono_ms INTEGER NOT NULL,
    prev TEXT NOT NULL,
    event_type TEXT NOT NULL,
    h TEXT NOT NULL,
    canonical_sha256 TEXT NOT NULL,
    data_json TEXT NOT NULL,
    PRIMARY KEY (host, src, seq),
    UNIQUE (host, src, h)
);

CREATE INDEX IF NOT EXISTS idx_audit_events_type
    ON audit_events (host, src, event_type, seq);

CREATE TABLE IF NOT EXISTS release_decisions (
    host TEXT NOT NULL,
    src TEXT NOT NULL,
    seq INTEGER NOT NULL,
    h TEXT NOT NULL,
    ts TEXT NOT NULL,
    release TEXT NOT NULL,
    release_sha256 TEXT NOT NULL,
    goal_sha256 TEXT NOT NULL,
    projection_sha256 TEXT NOT NULL,
    verdict TEXT NOT NULL,
    validator_version TEXT,
    PRIMARY KEY (host, src, seq),
    FOREIGN KEY (host, src, seq) REFERENCES audit_events (host, src, seq) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_release_decisions_release
    ON release_decisions (host, src, release, seq);
CREATE INDEX IF NOT EXISTS idx_release_decisions_goal
    ON release_decisions (host, src, goal_sha256, seq);

CREATE TABLE IF NOT EXISTS consent_decisions (
    host TEXT NOT NULL,
    src TEXT NOT NULL,
    seq INTEGER NOT NULL,
    h TEXT NOT NULL,
    ts TEXT NOT NULL,
    verdict TEXT NOT NULL,
    key_id TEXT NOT NULL,
    decided_at TEXT NOT NULL,
    decision_sha256 TEXT NOT NULL,
    ceremony_class TEXT NOT NULL,
    grant_id TEXT,
    PRIMARY KEY (host, src, seq),
    FOREIGN KEY (host, src, seq) REFERENCES audit_events (host, src, seq) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_consent_decisions_digest
    ON consent_decisions (host, src, decision_sha256, seq);

CREATE TABLE IF NOT EXISTS promise_outcomes (
    host TEXT NOT NULL,
    src TEXT NOT NULL,
    seq INTEGER NOT NULL,
    h TEXT NOT NULL,
    ts TEXT NOT NULL,
    release TEXT NOT NULL,
    domain TEXT NOT NULL,
    bundle TEXT NOT NULL,
    entry TEXT NOT NULL,
    mode TEXT NOT NULL,
    outcome TEXT NOT NULL,
    blocked_by_interlock TEXT,
    PRIMARY KEY (host, src, seq),
    FOREIGN KEY (host, src, seq) REFERENCES audit_events (host, src, seq) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_promise_outcomes_release
    ON promise_outcomes (host, src, release, seq);

CREATE TABLE IF NOT EXISTS heartbeats (
    host TEXT NOT NULL,
    src TEXT NOT NULL,
    seq INTEGER NOT NULL,
    h TEXT NOT NULL,
    ts TEXT NOT NULL,
    running_release TEXT NOT NULL,
    goal_sha256 TEXT NOT NULL,
    projection_sha256 TEXT NOT NULL,
    converged INTEGER NOT NULL,
    unshipped_count INTEGER,
    PRIMARY KEY (host, src, seq),
    FOREIGN KEY (host, src, seq) REFERENCES audit_events (host, src, seq) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_heartbeats_release_digests
    ON heartbeats (host, src, running_release, goal_sha256, projection_sha256, seq);

CREATE TABLE IF NOT EXISTS lifecycle_events (
    host TEXT NOT NULL,
    src TEXT NOT NULL,
    seq INTEGER NOT NULL,
    h TEXT NOT NULL,
    ts TEXT NOT NULL,
    action TEXT NOT NULL,
    release TEXT NOT NULL,
    prefix_sha256 TEXT,
    policy_sha256 TEXT,
    projector_sha256 TEXT,
    PRIMARY KEY (host, src, seq),
    FOREIGN KEY (host, src, seq) REFERENCES audit_events (host, src, seq) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS consent_witnesses (
    host TEXT NOT NULL,
    src TEXT NOT NULL,
    decision_sha256 TEXT NOT NULL,
    record_kind TEXT NOT NULL,
    target_key_id TEXT NOT NULL,
    signer_key_id TEXT NOT NULL,
    verdict TEXT NOT NULL,
    ceremony_class TEXT NOT NULL,
    grant_id TEXT,
    proposed_sha256 TEXT NOT NULL,
    baseline_sha256 TEXT,
    PRIMARY KEY (host, src, decision_sha256)
);

CREATE INDEX IF NOT EXISTS idx_consent_witnesses_proposed
    ON consent_witnesses (host, src, proposed_sha256, decision_sha256);

CREATE TABLE IF NOT EXISTS domain_coverage_rows (
    host TEXT NOT NULL,
    release TEXT NOT NULL,
    recorded_at TEXT NOT NULL,
    recorded_at_utc TEXT NOT NULL,
    domain TEXT NOT NULL,
    managed INTEGER NOT NULL,
    not_yet_migrated INTEGER NOT NULL,
    deliberately_unmanaged INTEGER NOT NULL,
    extra_scan TEXT NOT NULL,
    extra_entries INTEGER,
    two_writers INTEGER,
    unmet_absence INTEGER,
    row_sha256 TEXT NOT NULL,
    PRIMARY KEY (host, row_sha256)
);

CREATE INDEX IF NOT EXISTS idx_domain_coverage_host_release
    ON domain_coverage_rows (host, release, domain, recorded_at_utc);

CREATE TABLE IF NOT EXISTS device_convergence_rows (
    host TEXT NOT NULL,
    release TEXT NOT NULL,
    recorded_at TEXT NOT NULL,
    recorded_at_utc TEXT NOT NULL,
    converged_release TEXT NOT NULL,
    converged_at TEXT NOT NULL,
    complete INTEGER NOT NULL,
    schema_ceiling INTEGER NOT NULL,
    validator_version TEXT,
    row_sha256 TEXT NOT NULL,
    PRIMARY KEY (host, row_sha256)
);

CREATE INDEX IF NOT EXISTS idx_device_convergence_host_release
    ON device_convergence_rows (host, release, recorded_at_utc);
"""


# ---------------------------------------------------------------------------
# Result dataclasses
# ---------------------------------------------------------------------------

@dataclasses.dataclass(frozen=True)
class IngestResult:
    host: str
    src: str
    total_verified: int
    inserted: int
    duplicates: int
    last_seq: int
    tip_h: str | None
    quarantine_count: int = 0


@dataclasses.dataclass(frozen=True)
class FleetIngestResult:
    streams_processed: int
    total_verified: int
    inserted: int
    duplicates: int
    streams: tuple[IngestResult, ...]


@dataclasses.dataclass(frozen=True)
class WitnessIngestResult:
    host: str
    src: str
    decision_sha256: str
    proposed_sha256: str
    inserted: int
    duplicates: int


@dataclasses.dataclass(frozen=True)
class ReportRowIngestResult:
    inserted: int
    duplicates: int
    domain_coverage_count: int
    device_convergence_count: int


@dataclasses.dataclass(frozen=True)
class RebuildResult:
    db_path: str
    scope: str
    streams_processed: int
    total_events: int
    witnesses_loaded: int
    report_rows_loaded: int


# ---------------------------------------------------------------------------
# Validation & filesystem safety helpers
# ---------------------------------------------------------------------------

def _sha256_prefixed(data: bytes) -> str:
    return f"sha256:{hashlib.sha256(data).hexdigest()}"


def _is_exact_int(val: Any) -> bool:
    return type(val) is int


def _validate_rfc3339_timestamp(val: Any, *, field: str) -> tuple[str, str]:
    """Validate an RFC 3339 timestamp and return `(raw_ts, normalized_utc_ns_key)`.

    The normalized key is fixed-width UTC with 9 fractional nanosecond digits
    (`YYYY-MM-DDTHH:MM:SS.NNNNNNNNNZ`) so SQLite lexicographic ordering matches
    exact chronological instant order across whole seconds, fractional seconds,
    and arbitrary `±HH:MM` offsets.
    """
    if not isinstance(val, str):
        raise IndexVerificationError(f"{field} must be a string")
    m = RFC3339_TS_RE.match(val)
    if not m:
        raise IndexVerificationError(f"{field} is not a valid RFC 3339 timestamp")
    year, month, day, hour, minute, second = (int(m.group(i)) for i in range(1, 7))
    frac = m.group(7) or ""
    tz_str = m.group(8)
    if tz_str == "Z":
        tz = datetime.timezone.utc
    else:
        sign = 1 if tz_str[0] == "+" else -1
        tz_h = int(tz_str[1:3])
        tz_m = int(tz_str[4:6])
        tz = datetime.timezone(datetime.timedelta(hours=sign * tz_h, minutes=sign * tz_m))
    try:
        dt_utc = datetime.datetime(
            year, month, day, hour, minute, second, tzinfo=tz
        ).astimezone(datetime.timezone.utc)
    except ValueError as exc:
        raise IndexVerificationError(f"{field} has a non-existent calendar date") from exc
    ns_str = frac.ljust(9, "0")[:9]
    utc_key = (
        f"{dt_utc.year:04d}-{dt_utc.month:02d}-{dt_utc.day:02d}"
        f"T{dt_utc.hour:02d}:{dt_utc.minute:02d}:{dt_utc.second:02d}.{ns_str}Z"
    )
    return val, utc_key


def _validate_host(host: str, *, field: str = "host") -> str:
    try:
        return audit_log._require_regex(host, audit_log.HOST_NAME_RE, field)
    except audit_log.AuditError as exc:
        raise IndexVerificationError(str(exc)) from exc


def _validate_src(src: str, *, field: str = "src") -> str:
    try:
        return audit_log._require_regex(src, audit_log.SRC_RE, field)
    except audit_log.AuditError as exc:
        raise IndexVerificationError(str(exc)) from exc


def _ensure_safe_parent_dir(db_path: Path) -> Path:
    """Verify ancestors have no symlinks and create missing parent components privately."""
    abs_db = db_path if db_path.is_absolute() else (Path.cwd() / db_path)
    if any(part in ("..", "") for part in abs_db.parts[1:]):
        raise IndexFileSecurityError(f"unnormalized database path: {db_path}")

    parent = abs_db.parent
    if not parent.exists() and not parent.is_symlink():
        # Walk down from the deepest existing ancestor, creating missing dirs with 0o700.
        missing_parts: list[str] = []
        cur = parent
        while not cur.exists() and not cur.is_symlink():
            if cur.parent == cur:
                break
            missing_parts.append(cur.name)
            cur = cur.parent
        try:
            audit_log._check_ancestors_no_symlinks(cur / "leaf")
        except audit_log.AuditFileSecurityError as exc:
            raise IndexFileSecurityError(str(exc)) from exc
        st_base = os.lstat(cur)
        if stat.S_ISLNK(st_base.st_mode) or not stat.S_ISDIR(st_base.st_mode):
            raise IndexFileSecurityError(f"ancestor is symlink or non-directory: {cur}")
        for comp in reversed(missing_parts):
            cur = cur / comp
            try:
                os.mkdir(cur, 0o700)
            except FileExistsError:
                pass
            st_c = os.lstat(cur)
            if stat.S_ISLNK(st_c.st_mode) or not stat.S_ISDIR(st_c.st_mode):
                raise IndexFileSecurityError(f"parent component is symlink or non-directory: {cur}")
            if st_c.st_uid == os.geteuid():
                os.chmod(cur, 0o700)
    try:
        audit_log._check_ancestors_no_symlinks(abs_db)
    except audit_log.AuditFileSecurityError as exc:
        raise IndexFileSecurityError(str(exc)) from exc
    st_parent = os.lstat(abs_db.parent)
    if stat.S_ISLNK(st_parent.st_mode) or not stat.S_ISDIR(st_parent.st_mode):
        raise IndexFileSecurityError(f"database parent is symlink or non-directory: {abs_db.parent}")

    for candidate in (
        abs_db,
        Path(f"{abs_db}-wal"),
        Path(f"{abs_db}-shm"),
        Path(f"{abs_db}-journal"),
    ):
        try:
            st_f = os.lstat(candidate)
        except FileNotFoundError:
            continue
        if stat.S_ISLNK(st_f.st_mode) or not stat.S_ISREG(st_f.st_mode):
            raise IndexFileSecurityError(f"refusing symlink or non-regular SQLite path: {candidate}")

    return abs_db


def _fsync_file_path(path: Path) -> None:
    flags = os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
    fd = os.open(str(path), flags)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _open_db_lock_fd(db_path: Path) -> int:
    lock_name = f".{db_path.name}.lock"
    try:
        with audit_log._open_dir_fd(db_path.parent, require_private=False) as dfd:
            fd, _ = audit_log._open_regular_in_dir(
                dfd, lock_name, os.O_RDWR | os.O_CREAT, mode=0o600
            )
    except audit_log.AuditFileSecurityError as exc:
        raise IndexFileSecurityError(str(exc)) from exc
    try:
        st = os.fstat(fd)
        if st.st_uid == os.geteuid() and stat.S_IMODE(st.st_mode) != 0o600:
            os.fchmod(fd, 0o600)
    except BaseException:
        os.close(fd)
        raise
    return fd


def _acquire_shared_db_lock(db_path: Path) -> int:
    """Acquire a shared lifetime advisory lock coordinating with `rebuild()`."""
    fd = _open_db_lock_fd(db_path)
    try:
        fcntl.flock(fd, fcntl.LOCK_SH)
        return fd
    except BaseException:
        os.close(fd)
        raise


def _release_db_lock(fd: int) -> None:
    try:
        fcntl.flock(fd, fcntl.LOCK_UN)
    finally:
        os.close(fd)


@contextlib.contextmanager
def _exclusive_db_lock(db_path: Path, *, nonblocking: bool = True) -> Iterator[None]:
    fd = _open_db_lock_fd(db_path)
    try:
        flags = fcntl.LOCK_EX | (fcntl.LOCK_NB if nonblocking else 0)
        try:
            fcntl.flock(fd, flags)
        except OSError as exc:
            if nonblocking and exc.errno in (errno.EAGAIN, errno.EWOULDBLOCK):
                raise IndexConflictError(
                    f"cannot rebuild {db_path} while another AuditIndex connection or rebuild is active"
                ) from exc
            raise
        try:
            yield
        finally:
            fcntl.flock(fd, fcntl.LOCK_UN)
    finally:
        os.close(fd)


# ---------------------------------------------------------------------------
# Fail-closed JSONL / spool / sink stream verification (delegating to audit_log)
# ---------------------------------------------------------------------------

def verify_jsonl_file(
    path: Path,
    *,
    expected_host: str | None = None,
    expected_src: str | None = None,
) -> tuple[str, str, list[tuple[dict[str, Any], bytes]]]:
    """Verify a single audit JSONL file against all 5 `append-ledger/v1` layers.

    Raises `IndexVerificationError` or `IndexFileSecurityError` on any invalid
    UTF-8, malformed/non-canonical JSON, redaction violation, hash mismatch,
    broken `prev`/seq chain, or host/src mismatch.
    """
    if expected_host is not None:
        _validate_host(expected_host, field="expected_host")
    if expected_src is not None:
        _validate_src(expected_src, field="expected_src")

    p = Path(path)
    abs_p = p if p.is_absolute() else (Path.cwd() / p)
    try:
        with audit_log._open_dir_fd(abs_p.parent, require_private=False) as dfd:
            records = audit_log._load_jsonl_records_in_dir(
                dfd,
                abs_p.name,
                expected_host=expected_host,
                expected_src=expected_src,
            )
    except audit_log.AuditFileSecurityError as exc:
        raise IndexFileSecurityError(str(exc)) from exc
    except FileNotFoundError as exc:
        raise IndexVerificationError(f"audit JSONL file not found: {abs_p}") from exc
    except (audit_log.AuditError, OSError) as exc:
        raise IndexVerificationError(f"audit JSONL verification failed ({abs_p.name}): {exc}") from exc

    if not records:
        if expected_host is None or expected_src is None:
            raise IndexVerificationError(f"empty audit JSONL stream with unknown host/src: {abs_p}")
        return expected_host, expected_src, []

    findings = audit_log.verify_chain_records(
        [rec for rec, _ in records],
        expected_host=expected_host,
        expected_src=expected_src,
    )
    if findings:
        first = findings[0]
        raise IndexVerificationError(
            f"chain verification failed ({first.code} at seq={first.seq}): {first.detail}"
        )

    stream_host = records[0][0]["host"]
    stream_src = records[0][0]["src"]
    return stream_host, stream_src, records


def verify_spool_dir(
    spool_dir: Path,
    *,
    expected_host: str | None = None,
    expected_src: str | None = None,
) -> tuple[str, str, list[tuple[dict[str, Any], bytes]]]:
    """Verify a local `AuditSpool` directory (`audit.jsonl` + optional `cursor.json`)."""
    if expected_host is not None:
        _validate_host(expected_host, field="expected_host")
    if expected_src is not None:
        _validate_src(expected_src, field="expected_src")

    sdir = Path(spool_dir)
    abs_dir = sdir if sdir.is_absolute() else (Path.cwd() / sdir)
    try:
        with audit_log._open_dir_fd(abs_dir, require_private=False) as dfd:
            with audit_log._shared_lock_if_present(dfd, ".spool.lock"):
                cursor_obj: dict[str, Any] | None = None
                try:
                    os.lstat("cursor.json", dir_fd=dfd)
                    has_cursor = True
                except FileNotFoundError:
                    has_cursor = False
                if has_cursor:
                    raw = audit_log._read_small_regular_in_dir(
                        dfd, "cursor.json", max_bytes=audit_log.MAX_LINE_BYTES
                    )
                    cursor_obj = audit_log.strict_json_loads(raw.rstrip(b"\n"))
                    c_host = cursor_obj.get("host")
                    c_src = cursor_obj.get("src")
                    if not isinstance(c_host, str) or not isinstance(c_src, str):
                        raise IndexVerificationError("cursor.json missing host/src")
                    _validate_host(c_host, field="cursor.host")
                    _validate_src(c_src, field="cursor.src")
                    if expected_host is not None and c_host != expected_host:
                        raise IndexVerificationError("cursor.json host mismatch")
                    if expected_src is not None and c_src != expected_src:
                        raise IndexVerificationError("cursor.json src mismatch")
                    expected_host = c_host
                    expected_src = c_src

                try:
                    os.lstat("audit.jsonl", dir_fd=dfd)
                    has_log = True
                except FileNotFoundError:
                    has_log = False

                if not has_log:
                    if cursor_obj is not None and _is_exact_int(cursor_obj.get("local_seq")) and cursor_obj["local_seq"] > 0:
                        raise IndexVerificationError(
                            f"spool audit.jsonl missing while cursor expects local_seq={cursor_obj['local_seq']}"
                        )
                    if expected_host is None or expected_src is None:
                        raise IndexVerificationError(f"empty spool with unknown host/src: {abs_dir}")
                    return expected_host, expected_src, []

                records = audit_log._load_jsonl_records_in_dir(
                    dfd,
                    "audit.jsonl",
                    expected_host=expected_host,
                    expected_src=expected_src,
                )
    except audit_log.AuditFileSecurityError as exc:
        raise IndexFileSecurityError(str(exc)) from exc
    except IndexVerificationError:
        raise
    except FileNotFoundError as exc:
        raise IndexVerificationError(f"spool directory not found: {abs_dir}") from exc
    except (audit_log.AuditError, OSError) as exc:
        raise IndexVerificationError(f"spool verification failed ({abs_dir}): {exc}") from exc

    findings = audit_log.verify_chain_records(
        [rec for rec, _ in records],
        expected_host=expected_host,
        expected_src=expected_src,
    )
    if findings:
        first = findings[0]
        raise IndexVerificationError(
            f"spool chain verification failed ({first.code} at seq={first.seq}): {first.detail}"
        )

    if cursor_obj is not None:
        local_seq = cursor_obj.get("local_seq")
        local_h = cursor_obj.get("local_h")
        acked_seq = cursor_obj.get("acked_seq")
        acked_h = cursor_obj.get("acked_h")
        if (
            not _is_exact_int(local_seq)
            or local_seq < 0
            or not _is_exact_int(acked_seq)
            or acked_seq < 0
            or acked_seq > local_seq
        ):
            raise IndexVerificationError("cursor.json invalid sequence watermarks")
        by_seq = {rec["seq"]: rec for rec, _ in records}
        actual_max = len(records)
        if actual_max < local_seq:
            raise IndexVerificationError(
                f"spool audit.jsonl truncated: max_seq={actual_max} < cursor local_seq={local_seq}"
            )
        if local_seq > 0:
            rec_loc = by_seq.get(local_seq)
            if rec_loc is None or not audit_log._safe_digest_equal(rec_loc["h"], local_h):
                raise IndexVerificationError(
                    f"spool audit.jsonl hash mismatch at cursor local_seq={local_seq}"
                )
        if acked_seq > 0:
            rec_ack = by_seq.get(acked_seq)
            if rec_ack is None or not audit_log._safe_digest_equal(rec_ack["h"], acked_h):
                raise IndexVerificationError(
                    f"spool audit.jsonl hash mismatch at cursor acked_seq={acked_seq}"
                )

    if not records:
        if expected_host is None or expected_src is None:
            raise IndexVerificationError(f"empty spool with unknown host/src: {abs_dir}")
        return expected_host, expected_src, []

    return records[0][0]["host"], records[0][0]["src"], records


def verify_sink_stream_dir(
    stream_dir: Path,
    *,
    expected_host: str | None = None,
    expected_src: str | None = None,
    fail_on_quarantine: bool = False,
) -> tuple[str, str, list[tuple[dict[str, Any], bytes]], int]:
    """Verify an append-only sink stream directory (`<sink_root>/<host>/<src>/`)."""
    if expected_host is not None:
        _validate_host(expected_host, field="expected_host")
    if expected_src is not None:
        _validate_src(expected_src, field="expected_src")

    sdir = Path(stream_dir)
    abs_dir = sdir if sdir.is_absolute() else (Path.cwd() / sdir)
    try:
        with audit_log._open_dir_fd(abs_dir, require_private=False) as sdfd:
            with audit_log._shared_lock_if_present(sdfd, ".sink.lock"):
                quarantine_count = audit_log._count_lines_streaming_in_dir(sdfd, "quarantine.jsonl")
                if fail_on_quarantine and quarantine_count > 0:
                    raise IndexVerificationError(
                        f"sink stream has {quarantine_count} quarantined record(s)"
                    )

                st_obj: dict[str, Any] | None = None
                try:
                    os.lstat("state.json", dir_fd=sdfd)
                    has_state = True
                except FileNotFoundError:
                    has_state = False
                if has_state:
                    raw = audit_log._read_small_regular_in_dir(
                        sdfd, "state.json", max_bytes=audit_log.MAX_LINE_BYTES
                    )
                    st_obj = audit_log.strict_json_loads(raw.rstrip(b"\n"))
                    s_host = st_obj.get("host")
                    s_src = st_obj.get("src")
                    if not isinstance(s_host, str) or not isinstance(s_src, str):
                        raise IndexVerificationError("sink state.json missing host/src")
                    _validate_host(s_host, field="state.host")
                    _validate_src(s_src, field="state.src")
                    if expected_host is not None and s_host != expected_host:
                        raise IndexVerificationError("sink state.json host mismatch")
                    if expected_src is not None and s_src != expected_src:
                        raise IndexVerificationError("sink state.json src mismatch")
                    expected_host = s_host
                    expected_src = s_src

                recovered_partials = audit_log._load_recovered_partials_in_dir(sdfd, st_obj)
                records, _ = audit_log._load_sink_committed_records_in_dir(
                    sdfd,
                    expected_host=expected_host,
                    expected_src=expected_src,
                    recovered_partials=recovered_partials,
                    allow_unterminated_tail=False,
                )
    except audit_log.AuditFileSecurityError as exc:
        raise IndexFileSecurityError(str(exc)) from exc
    except IndexVerificationError:
        raise
    except FileNotFoundError as exc:
        raise IndexVerificationError(f"sink stream directory not found: {abs_dir}") from exc
    except (audit_log.AuditError, OSError) as exc:
        raise IndexVerificationError(f"sink stream verification failed ({abs_dir}): {exc}") from exc

    findings = audit_log.verify_chain_records(
        [rec for rec, _ in records],
        expected_host=expected_host,
        expected_src=expected_src,
    )
    if findings:
        first = findings[0]
        raise IndexVerificationError(
            f"sink chain verification failed ({first.code} at seq={first.seq}): {first.detail}"
        )

    if st_obj is not None:
        st_seq = st_obj.get("last_seq")
        st_h = st_obj.get("last_h")
        if not _is_exact_int(st_seq) or st_seq < 0:
            raise IndexVerificationError("sink state.json invalid last_seq")
        by_seq = {rec["seq"]: rec for rec, _ in records}
        committed_max = max(by_seq.keys(), default=0)
        if committed_max < st_seq:
            raise IndexVerificationError(
                f"sink committed log truncated: seq={committed_max} < state last_seq={st_seq}"
            )
        if st_seq > 0:
            rec_at = by_seq.get(st_seq)
            if rec_at is None or not audit_log._safe_digest_equal(rec_at["h"], st_h):
                raise IndexVerificationError(
                    f"sink state.json hash disagrees with committed seq {st_seq}"
                )

    if not records:
        if expected_host is None or expected_src is None:
            raise IndexVerificationError(f"empty sink stream with unknown host/src: {abs_dir}")
        return expected_host, expected_src, [], quarantine_count

    return records[0][0]["host"], records[0][0]["src"], records, quarantine_count


def discover_fleet_sink_streams(sink_root: Path) -> list[tuple[str, str, Path]]:
    """Safely discover `<sink_root>/<host>/<src>` directories without following symlinks."""
    root = Path(sink_root)
    abs_root = root if root.is_absolute() else (Path.cwd() / root)
    streams: list[tuple[str, str, Path]] = []
    try:
        with audit_log._open_dir_fd(abs_root, require_private=False) as rdfd:
            for host_name in sorted(os.listdir(rdfd)):
                if host_name.startswith("."):
                    continue
                st_h = os.lstat(host_name, dir_fd=rdfd)
                if stat.S_ISLNK(st_h.st_mode):
                    raise IndexFileSecurityError(f"refusing symlinked host dir in sink root: {host_name}")
                if not stat.S_ISDIR(st_h.st_mode):
                    continue
                _validate_host(host_name, field="sink_root.host")
                host_path = abs_root / host_name
                with audit_log._open_dir_fd(host_path, require_private=False) as hdfd:
                    for src_name in sorted(os.listdir(hdfd)):
                        if src_name.startswith("."):
                            continue
                        st_s = os.lstat(src_name, dir_fd=hdfd)
                        if stat.S_ISLNK(st_s.st_mode):
                            raise IndexFileSecurityError(
                                f"refusing symlinked src dir in sink root: {host_name}/{src_name}"
                            )
                        if not stat.S_ISDIR(st_s.st_mode):
                            continue
                        _validate_src(src_name, field="sink_root.src")
                        streams.append((host_name, src_name, host_path / src_name))
    except audit_log.AuditFileSecurityError as exc:
        raise IndexFileSecurityError(str(exc)) from exc
    except FileNotFoundError as exc:
        raise IndexVerificationError(f"sink root not found: {abs_root}") from exc
    except OSError as exc:
        raise IndexVerificationError(f"cannot inspect sink root {abs_root}: {exc}") from exc
    return streams


# ---------------------------------------------------------------------------
# Approval-record witness and report-row validators (zero schema/ bump)
# ---------------------------------------------------------------------------

def _parse_and_validate_approval_witness(
    record_input: bytes | str | Mapping[str, Any],
    *,
    expected_target_key_id: str | None = None,
) -> dict[str, Any]:
    """Validate an approval-record document and extract its cryptographic witness tuple.

    Never stores or trusts `refused` prose annotations; binds solely via
    `decision_sha256 = sha256(jcs(record))` and `proposed_sha256`.
    """
    if isinstance(record_input, (bytes, str)):
        try:
            obj = audit_log.strict_json_loads(record_input)
        except audit_log.AuditError as exc:
            raise IndexVerificationError(f"invalid approval record JSON: {exc}") from exc
    elif isinstance(record_input, Mapping):
        obj = dict(record_input)
    else:
        raise IndexVerificationError("approval record must be bytes, str, or mapping")

    record_kind = obj.get("record_kind")
    if record_kind not in VALID_WITNESS_KINDS:
        raise IndexVerificationError(
            f"approval witness requires record_kind in {sorted(VALID_WITNESS_KINDS)}, got {record_kind!r}"
        )

    try:
        target_key_id = audit_log._require_regex(obj.get("host"), audit_log.KEY_ID_RE, "approval.host")
        signer_key_id = audit_log._require_regex(obj.get("signer"), audit_log.KEY_ID_RE, "approval.signer")
        proposed_sha256 = audit_log._require_regex(
            obj.get("proposed_sha256"), audit_log.SHA256_RE, "approval.proposed_sha256"
        )
        ceremony_class = audit_log._require_enum(
            obj.get("ceremony_class"), VALID_CEREMONY_CLASSES, "approval.ceremony_class"
        )
    except audit_log.AuditError as exc:
        raise IndexVerificationError(str(exc)) from exc

    if expected_target_key_id is not None and target_key_id != expected_target_key_id:
        raise IndexVerificationError("approval record target key_id does not match expected host key")

    baseline_sha256: str | None = None
    if "baseline_sha256" in obj:
        try:
            baseline_sha256 = audit_log._require_regex(
                obj["baseline_sha256"], audit_log.SHA256_RE, "approval.baseline_sha256"
            )
        except audit_log.AuditError as exc:
            raise IndexVerificationError(str(exc)) from exc

    grant_id: str | None = None
    if record_kind == "per-change":
        if "grant_id" in obj:
            raise IndexVerificationError("per-change approval record must not contain grant_id")
        try:
            verdict = audit_log._require_enum(
                obj.get("verdict"), VALID_CONSENT_VERDICTS, "approval.verdict"
            )
        except audit_log.AuditError as exc:
            raise IndexVerificationError(str(exc)) from exc
    else:
        # standing-application carries no verdict key; it authorizes acceptance under grant_id.
        if "verdict" in obj:
            raise IndexVerificationError("standing-application approval record must not contain verdict")
        verdict = "accept"
        try:
            grant_id = audit_log._require_regex(
                obj.get("grant_id"), audit_log.GRANT_ID_RE, "approval.grant_id"
            )
        except audit_log.AuditError as exc:
            raise IndexVerificationError(str(exc)) from exc

    try:
        canonical_bytes = audit_log.jcs_dumps(obj)
    except audit_log.AuditError as exc:
        raise IndexVerificationError(f"approval record JCS canonicalization failed: {exc}") from exc

    decision_sha256 = _sha256_prefixed(canonical_bytes)
    return {
        "decision_sha256": decision_sha256,
        "record_kind": record_kind,
        "target_key_id": target_key_id,
        "signer_key_id": signer_key_id,
        "verdict": verdict,
        "ceremony_class": ceremony_class,
        "grant_id": grant_id,
        "proposed_sha256": proposed_sha256,
        "baseline_sha256": baseline_sha256,
    }


def _validate_report_row(obj: dict[str, Any], *, expected_host: str | None = None) -> tuple[str, dict[str, Any]]:
    """Strictly validate one `domain_coverage` or `device_convergence` row per `schema/report-row.schema.json`.

    Refuses unchained `promise_outcome` report rows (which carry mutable `message`
    prose); `promise_outcome` MUST come from verified hash-chained audit envelopes.
    """
    row_type = obj.get("row_type")
    if row_type == "promise_outcome":
        raise IndexVerificationError(
            "unchained report-row promise_outcome is refused; promise_outcome must come from verified audit envelopes"
        )
    if row_type not in ("domain_coverage", "device_convergence"):
        raise IndexVerificationError(f"unsupported report row_type: {row_type!r}")

    device = _validate_host(obj.get("device"), field="report_row.device")
    if expected_host is not None and device != expected_host:
        raise IndexVerificationError("report row device does not match expected host")
    recorded_at, recorded_at_utc = _validate_rfc3339_timestamp(
        obj.get("recorded_at"), field="report_row.recorded_at"
    )
    try:
        release = audit_log._require_regex(obj.get("release"), audit_log.RELEASE_STAMP_RE, "report_row.release")
    except audit_log.AuditError as exc:
        raise IndexVerificationError(str(exc)) from exc

    if row_type == "domain_coverage":
        allowed = frozenset(
            {
                "row_type",
                "device",
                "recorded_at",
                "release",
                "domain",
                "managed",
                "not_yet_migrated",
                "deliberately_unmanaged",
                "extra_scan",
                "extra_entries",
                "two_writers",
                "unmet_absence",
            }
        )
        required = frozenset(
            {
                "row_type",
                "device",
                "recorded_at",
                "release",
                "domain",
                "managed",
                "not_yet_migrated",
                "deliberately_unmanaged",
                "extra_scan",
            }
        )
        extra = set(obj.keys()) - allowed
        missing = required - set(obj.keys())
        if extra or missing:
            raise IndexVerificationError("domain_coverage row keys do not match schema/report-row.schema.json")
        try:
            domain = audit_log._require_regex(obj["domain"], audit_log.IDENTIFIER_RE, "domain_coverage.domain")
            extra_scan = audit_log._require_enum(obj["extra_scan"], VALID_EXTRA_SCAN, "domain_coverage.extra_scan")
        except audit_log.AuditError as exc:
            raise IndexVerificationError(str(exc)) from exc
        for fld in ("managed", "not_yet_migrated", "deliberately_unmanaged"):
            val = obj[fld]
            if not _is_exact_int(val) or val < 0 or val > audit_log.MAX_SAFE_INT:
                raise IndexVerificationError(f"domain_coverage.{fld} must be a non-negative integer")
        extra_fields = ("extra_entries", "two_writers", "unmet_absence")
        if extra_scan == "complete":
            for fld in extra_fields:
                if fld not in obj:
                    raise IndexVerificationError(f"domain_coverage.{fld} is required when extra_scan == 'complete'")
                val = obj[fld]
                if not _is_exact_int(val) or val < 0 or val > audit_log.MAX_SAFE_INT:
                    raise IndexVerificationError(f"domain_coverage.{fld} must be a non-negative integer")
            extra_entries = obj["extra_entries"]
            two_writers = obj["two_writers"]
            unmet_absence = obj["unmet_absence"]
        else:
            for fld in extra_fields:
                if fld in obj:
                    raise IndexVerificationError(
                        f"domain_coverage.{fld} is forbidden when extra_scan == {extra_scan!r}"
                    )
            extra_entries = None
            two_writers = None
            unmet_absence = None
        row_sha256 = _sha256_prefixed(audit_log.jcs_dumps(obj))
        return "domain_coverage", {
            "host": device,
            "release": release,
            "recorded_at": recorded_at,
            "recorded_at_utc": recorded_at_utc,
            "domain": domain,
            "managed": obj["managed"],
            "not_yet_migrated": obj["not_yet_migrated"],
            "deliberately_unmanaged": obj["deliberately_unmanaged"],
            "extra_scan": extra_scan,
            "extra_entries": extra_entries,
            "two_writers": two_writers,
            "unmet_absence": unmet_absence,
            "row_sha256": row_sha256,
        }

    # device_convergence
    allowed = frozenset(
        {
            "row_type",
            "device",
            "recorded_at",
            "release",
            "converged_release",
            "converged_at",
            "complete",
            "schema_ceiling",
            "validator_version",
        }
    )
    required = frozenset(
        {
            "row_type",
            "device",
            "recorded_at",
            "release",
            "converged_release",
            "converged_at",
            "complete",
            "schema_ceiling",
        }
    )
    extra = set(obj.keys()) - allowed
    missing = required - set(obj.keys())
    if extra or missing:
        raise IndexVerificationError("device_convergence row keys do not match schema/report-row.schema.json")
    try:
        converged_release = audit_log._require_regex(
            obj["converged_release"], audit_log.RELEASE_STAMP_RE, "device_convergence.converged_release"
        )
    except audit_log.AuditError as exc:
        raise IndexVerificationError(str(exc)) from exc
    converged_at, _ = _validate_rfc3339_timestamp(
        obj["converged_at"], field="device_convergence.converged_at"
    )
    if type(obj["complete"]) is not bool:
        raise IndexVerificationError("device_convergence.complete must be a boolean")
    schema_ceiling = obj["schema_ceiling"]
    if not _is_exact_int(schema_ceiling) or schema_ceiling < 1 or schema_ceiling > audit_log.MAX_SAFE_INT:
        raise IndexVerificationError("device_convergence.schema_ceiling must be an integer >= 1")
    validator_version: str | None = None
    if "validator_version" in obj:
        try:
            validator_version = audit_log._require_regex(
                obj["validator_version"], audit_log.RELEASE_STAMP_RE, "device_convergence.validator_version"
            )
        except audit_log.AuditError as exc:
            raise IndexVerificationError(str(exc)) from exc
    row_sha256 = _sha256_prefixed(audit_log.jcs_dumps(obj))
    return "device_convergence", {
        "host": device,
        "release": release,
        "recorded_at": recorded_at,
        "recorded_at_utc": recorded_at_utc,
        "converged_release": converged_release,
        "converged_at": converged_at,
        "complete": 1 if obj["complete"] else 0,
        "schema_ceiling": schema_ceiling,
        "validator_version": validator_version,
        "row_sha256": row_sha256,
    }


# ---------------------------------------------------------------------------
# Rebuildable SQLite AuditIndex
# ---------------------------------------------------------------------------

class AuditIndex:
    """Rebuildable per-device or fleet-wide SQLite index over verified JSONL streams."""

    def __init__(
        self,
        db_path: Path,
        *,
        scope: str = "fleet",
        host: str | None = None,
        src: str | None = None,
        journal_mode: str = "WAL",
    ) -> None:
        if scope not in VALID_SCOPES:
            raise IndexScopeError(f"scope must be one of {sorted(VALID_SCOPES)}, got {scope!r}")
        if scope == "device":
            if host is None:
                raise IndexScopeError("device-scope index requires explicit host")
            pinned_host: str | None = _validate_host(host, field="host")
            pinned_src: str | None = _validate_src(
                src if src is not None else audit_log.DEFAULT_SRC, field="src"
            )
        else:
            if host is not None or src is not None:
                raise IndexScopeError("fleet-scope index must not pin host or src")
            pinned_host = None
            pinned_src = None

        self.db_path = _ensure_safe_parent_dir(Path(db_path))
        self.scope = scope
        self.pinned_host = pinned_host
        self.pinned_src = pinned_src
        self._journal_mode = journal_mode
        self._lock_fd: int | None = _acquire_shared_db_lock(self.db_path)

        try:
            existed = self.db_path.exists()
            self._conn = sqlite3.connect(str(self.db_path), isolation_level=None, timeout=5.0)
            self._conn.row_factory = sqlite3.Row
        except BaseException:
            if self._lock_fd is not None:
                _release_db_lock(self._lock_fd)
                self._lock_fd = None
            raise

        try:
            self._conn.execute("PRAGMA foreign_keys = ON")
            self._conn.execute("PRAGMA busy_timeout = 5000")
            if journal_mode == "DELETE":
                self._conn.execute("PRAGMA journal_mode = DELETE")
            else:
                self._conn.execute("PRAGMA journal_mode = WAL")
            self._conn.execute("PRAGMA synchronous = FULL")
            if not existed:
                try:
                    os.chmod(self.db_path, 0o600)
                except OSError:
                    pass
            self._init_or_verify_meta()
        except BaseException:
            self.close()
            raise

    def close(self) -> None:
        try:
            self._conn.close()
        finally:
            if self._lock_fd is not None:
                fd = self._lock_fd
                self._lock_fd = None
                _release_db_lock(fd)

    def __enter__(self) -> AuditIndex:
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    def _init_or_verify_meta(self) -> None:
        self._conn.executescript(_SCHEMA_SQL)
        self._conn.execute("BEGIN IMMEDIATE")
        try:
            rows = {
                row["key"]: row["value"]
                for row in self._conn.execute("SELECT key, value FROM index_meta").fetchall()
            }
            if not rows:
                meta = {
                    "schema_version": INDEX_SCHEMA_VERSION,
                    "scope": self.scope,
                    "pinned_host": self.pinned_host or "",
                    "pinned_src": self.pinned_src or "",
                }
                self._conn.executemany(
                    "INSERT INTO index_meta (key, value) VALUES (?, ?)",
                    sorted(meta.items()),
                )
            else:
                if rows.get("schema_version") != INDEX_SCHEMA_VERSION:
                    raise IndexScopeError(
                        f"unsupported index schema_version {rows.get('schema_version')!r}"
                    )
                if rows.get("scope") != self.scope:
                    raise IndexScopeError(
                        f"index scope mismatch: DB is {rows.get('scope')!r}, requested {self.scope!r}"
                    )
                if (rows.get("pinned_host") or None) != self.pinned_host or (
                    rows.get("pinned_src") or None
                ) != self.pinned_src:
                    raise IndexScopeError(
                        "index pinned (host, src) mismatch with existing SQLite database"
                    )
            self._conn.execute("COMMIT")
        except BaseException:
            if self._conn.in_transaction:
                self._conn.execute("ROLLBACK")
            raise

    def _enforce_scope(self, host: str, src: str) -> None:
        if self.scope == "device" and (host != self.pinned_host or src != self.pinned_src):
            raise IndexScopeError(
                f"per-device index pinned to ({self.pinned_host}, {self.pinned_src}) "
                f"refuses stream ({host}, {src})"
            )

    def _check_consent_against_witness(
        self,
        *,
        host: str,
        src: str,
        decision_sha256: str,
        key_id: str,
        verdict: str,
        ceremony_class: str,
        grant_id: str | None,
    ) -> None:
        row = self._conn.execute(
            """
            SELECT signer_key_id, verdict, ceremony_class, grant_id
            FROM consent_witnesses
            WHERE host = ? AND src = ? AND decision_sha256 = ?
            """,
            (host, src, decision_sha256),
        ).fetchone()
        if row is None:
            return
        if (
            row["signer_key_id"] != key_id
            or row["verdict"] != verdict
            or row["ceremony_class"] != ceremony_class
            or row["grant_id"] != grant_id
        ):
            raise IndexVerificationError(
                f"consent_decision disagrees with stored approval witness for {decision_sha256}"
            )

    def _insert_verified_stream_in_tx(
        self,
        *,
        host: str,
        src: str,
        records: list[tuple[dict[str, Any], bytes]],
        quarantine_count: int = 0,
    ) -> IngestResult:
        self._enforce_scope(host, src)

        existing_stream = self._conn.execute(
            "SELECT first_seq, last_seq, tip_h, quarantine_count FROM streams WHERE host = ? AND src = ?",
            (host, src),
        ).fetchone()

        if not records:
            if existing_stream is not None and existing_stream["last_seq"] > 0:
                raise IndexConflictError(
                    f"stream ({host}, {src}) truncated to 0 records (indexed last_seq={existing_stream['last_seq']})"
                )
            return IngestResult(
                host=host,
                src=src,
                total_verified=0,
                inserted=0,
                duplicates=0,
                last_seq=0,
                tip_h=None,
                quarantine_count=quarantine_count,
            )

        existing_last_seq = int(existing_stream["last_seq"]) if existing_stream is not None else 0
        existing_tip_h = str(existing_stream["tip_h"]) if existing_stream is not None else audit_log.GENESIS_PREV
        incoming_max_seq = records[-1][0]["seq"]

        if existing_last_seq > 0 and incoming_max_seq < existing_last_seq:
            raise IndexConflictError(
                f"stream ({host}, {src}) truncated: incoming max_seq={incoming_max_seq} < indexed last_seq={existing_last_seq}"
            )

        inserted = 0
        duplicates = 0

        for rec, raw_line in records:
            seq = rec["seq"]
            canon_sha = _sha256_prefixed(raw_line)
            if seq <= existing_last_seq:
                stored = self._conn.execute(
                    "SELECT h, canonical_sha256 FROM audit_events WHERE host = ? AND src = ? AND seq = ?",
                    (host, src, seq),
                ).fetchone()
                if stored is None:
                    raise IndexConflictError(
                        f"indexed stream ({host}, {src}) missing seq {seq} <= last_seq {existing_last_seq}"
                    )
                if not audit_log._safe_digest_equal(stored["h"], rec["h"]) or not audit_log._safe_digest_equal(
                    stored["canonical_sha256"], canon_sha
                ):
                    raise IndexConflictError(
                        f"fork/equivocation detected on ({host}, {src}) at seq {seq}"
                    )
                duplicates += 1
                continue

            if seq == existing_last_seq + 1 and existing_last_seq > 0:
                if not audit_log._safe_digest_equal(rec["prev"], existing_tip_h):
                    raise IndexConflictError(
                        f"broken continuation prev hash on ({host}, {src}) at seq {seq}"
                    )

            data = rec["data"]
            etype = rec["type"]
            if etype == "consent_decision":
                self._check_consent_against_witness(
                    host=host,
                    src=src,
                    decision_sha256=data["decision_sha256"],
                    key_id=data["key_id"],
                    verdict=data["verdict"],
                    ceremony_class=data["ceremony_class"],
                    grant_id=data.get("grant_id"),
                )

            data_json = audit_log.jcs_dumps(data).decode("utf-8")
            self._conn.execute(
                """
                INSERT INTO audit_events (
                    host, src, seq, v, boot_id, ts, mono_ms, prev,
                    event_type, h, canonical_sha256, data_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    host,
                    src,
                    seq,
                    rec["v"],
                    rec["boot_id"],
                    rec["ts"],
                    rec["mono_ms"],
                    rec["prev"],
                    etype,
                    rec["h"],
                    canon_sha,
                    data_json,
                ),
            )

            if etype == "release_decision":
                self._conn.execute(
                    """
                    INSERT INTO release_decisions (
                        host, src, seq, h, ts, release, release_sha256,
                        goal_sha256, projection_sha256, verdict, validator_version
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        host,
                        src,
                        seq,
                        rec["h"],
                        rec["ts"],
                        data["release"],
                        data["release_sha256"],
                        data["goal_sha256"],
                        data["projection_sha256"],
                        data["verdict"],
                        data.get("validator_version"),
                    ),
                )
            elif etype == "consent_decision":
                self._conn.execute(
                    """
                    INSERT INTO consent_decisions (
                        host, src, seq, h, ts, verdict, key_id,
                        decided_at, decision_sha256, ceremony_class, grant_id
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        host,
                        src,
                        seq,
                        rec["h"],
                        rec["ts"],
                        data["verdict"],
                        data["key_id"],
                        data["decided_at"],
                        data["decision_sha256"],
                        data["ceremony_class"],
                        data.get("grant_id"),
                    ),
                )
            elif etype == "promise_outcome":
                self._conn.execute(
                    """
                    INSERT INTO promise_outcomes (
                        host, src, seq, h, ts, release, domain,
                        bundle, entry, mode, outcome, blocked_by_interlock
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        host,
                        src,
                        seq,
                        rec["h"],
                        rec["ts"],
                        data["release"],
                        data["domain"],
                        data["bundle"],
                        data["entry"],
                        data["mode"],
                        data["outcome"],
                        data.get("blocked_by_interlock"),
                    ),
                )
            elif etype == "heartbeat":
                self._conn.execute(
                    """
                    INSERT INTO heartbeats (
                        host, src, seq, h, ts, running_release,
                        goal_sha256, projection_sha256, converged, unshipped_count
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        host,
                        src,
                        seq,
                        rec["h"],
                        rec["ts"],
                        data["running_release"],
                        data["goal_sha256"],
                        data["projection_sha256"],
                        1 if data["converged"] else 0,
                        data.get("unshipped_count"),
                    ),
                )
            elif etype == "lifecycle":
                self._conn.execute(
                    """
                    INSERT INTO lifecycle_events (
                        host, src, seq, h, ts, action, release,
                        prefix_sha256, policy_sha256, projector_sha256
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        host,
                        src,
                        seq,
                        rec["h"],
                        rec["ts"],
                        data["action"],
                        data["release"],
                        data.get("prefix_sha256"),
                        data.get("policy_sha256"),
                        data.get("projector_sha256"),
                    ),
                )

            inserted += 1

        tail = records[-1][0]
        effective_q = max(
            quarantine_count,
            int(existing_stream["quarantine_count"]) if existing_stream is not None else 0,
        )
        self._conn.execute(
            """
            INSERT INTO streams (
                host, src, first_seq, last_seq, tip_h, last_ts, boot_id, quarantine_count, event_count
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT (host, src) DO UPDATE SET
                last_seq = excluded.last_seq,
                tip_h = excluded.tip_h,
                last_ts = excluded.last_ts,
                boot_id = excluded.boot_id,
                quarantine_count = excluded.quarantine_count,
                event_count = excluded.event_count
            """,
            (
                host,
                src,
                records[0][0]["seq"],
                tail["seq"],
                tail["h"],
                tail["ts"],
                tail["boot_id"],
                effective_q,
                len(records),
            ),
        )
        return IngestResult(
            host=host,
            src=src,
            total_verified=len(records),
            inserted=inserted,
            duplicates=duplicates,
            last_seq=tail["seq"],
            tip_h=tail["h"],
            quarantine_count=effective_q,
        )

    def _commit_verified_streams(
        self,
        streams: Sequence[tuple[str, str, list[tuple[dict[str, Any], bytes]], int]],
    ) -> list[IngestResult]:
        # Pre-check scope before starting transaction so invalid scopes fail immediately.
        for host, src, _, _ in streams:
            self._enforce_scope(host, src)

        results: list[IngestResult] = []
        self._conn.execute("BEGIN IMMEDIATE")
        try:
            for host, src, records, q_count in streams:
                results.append(
                    self._insert_verified_stream_in_tx(
                        host=host,
                        src=src,
                        records=records,
                        quarantine_count=q_count,
                    )
                )
            self._conn.execute("COMMIT")
            return results
        except BaseException:
            if self._conn.in_transaction:
                self._conn.execute("ROLLBACK")
            raise

    # ------------------------------------------------------------------
    # Public ingestion APIs (all verify before write & commit atomically)
    # ------------------------------------------------------------------

    def ingest_jsonl_file(
        self,
        path: Path,
        *,
        expected_host: str | None = None,
        expected_src: str | None = None,
    ) -> IngestResult:
        eff_host = expected_host if expected_host is not None else self.pinned_host
        eff_src = expected_src if expected_src is not None else self.pinned_src
        host, src, records = verify_jsonl_file(
            Path(path), expected_host=eff_host, expected_src=eff_src
        )
        return self._commit_verified_streams([(host, src, records, 0)])[0]

    def ingest_spool(
        self,
        spool_dir: Path,
        *,
        expected_host: str | None = None,
        expected_src: str | None = None,
    ) -> IngestResult:
        eff_host = expected_host if expected_host is not None else self.pinned_host
        eff_src = expected_src if expected_src is not None else self.pinned_src
        host, src, records = verify_spool_dir(
            Path(spool_dir), expected_host=eff_host, expected_src=eff_src
        )
        return self._commit_verified_streams([(host, src, records, 0)])[0]

    def ingest_sink_stream(
        self,
        stream_dir: Path,
        *,
        expected_host: str | None = None,
        expected_src: str | None = None,
        fail_on_quarantine: bool = False,
    ) -> IngestResult:
        eff_host = expected_host if expected_host is not None else self.pinned_host
        eff_src = expected_src if expected_src is not None else self.pinned_src
        host, src, records, q_count = verify_sink_stream_dir(
            Path(stream_dir),
            expected_host=eff_host,
            expected_src=eff_src,
            fail_on_quarantine=fail_on_quarantine,
        )
        return self._commit_verified_streams([(host, src, records, q_count)])[0]

    def ingest_sink_root(
        self,
        sink_root: Path,
        *,
        fail_on_quarantine: bool = False,
    ) -> FleetIngestResult:
        discovered = discover_fleet_sink_streams(Path(sink_root))
        verified: list[tuple[str, str, list[tuple[dict[str, Any], bytes]], int]] = []
        # Verify EVERY stream before opening any SQLite write transaction.
        for host_name, src_name, stream_dir in discovered:
            self._enforce_scope(host_name, src_name)
            host, src, records, q_count = verify_sink_stream_dir(
                stream_dir,
                expected_host=host_name,
                expected_src=src_name,
                fail_on_quarantine=fail_on_quarantine,
            )
            verified.append((host, src, records, q_count))

        results = self._commit_verified_streams(verified)
        return FleetIngestResult(
            streams_processed=len(results),
            total_verified=sum(r.total_verified for r in results),
            inserted=sum(r.inserted for r in results),
            duplicates=sum(r.duplicates for r in results),
            streams=tuple(results),
        )

    def ingest_approval_record(
        self,
        record_input: bytes | str | Mapping[str, Any],
        *,
        host: str,
        src: str = audit_log.DEFAULT_SRC,
        expected_target_key_id: str | None = None,
    ) -> WitnessIngestResult:
        host = _validate_host(host, field="host")
        src = _validate_src(src, field="src")
        self._enforce_scope(host, src)
        witness = _parse_and_validate_approval_witness(
            record_input, expected_target_key_id=expected_target_key_id
        )
        return self._commit_verified_witnesses(host=host, src=src, witnesses=[witness])[0]

    def ingest_approval_records_file(
        self,
        path: Path,
        *,
        host: str,
        src: str = audit_log.DEFAULT_SRC,
        expected_target_key_id: str | None = None,
    ) -> list[WitnessIngestResult]:
        """Ingest one JSON approval-record file or a JSONL file of approval records."""
        host = _validate_host(host, field="host")
        src = _validate_src(src, field="src")
        self._enforce_scope(host, src)

        p = Path(path)
        abs_p = p if p.is_absolute() else (Path.cwd() / p)
        try:
            with audit_log._open_dir_fd(abs_p.parent, require_private=False) as dfd:
                raw_all = audit_log._read_small_regular_in_dir(
                    dfd, abs_p.name, max_bytes=audit_log.MAX_BATCH_BYTES
                )
        except audit_log.AuditFileSecurityError as exc:
            raise IndexFileSecurityError(str(exc)) from exc
        except FileNotFoundError as exc:
            raise IndexVerificationError(f"approval record file not found: {abs_p}") from exc
        except (audit_log.AuditError, OSError) as exc:
            raise IndexVerificationError(f"cannot read approval record file: {exc}") from exc

        stripped = raw_all.strip()
        if not stripped:
            raise IndexVerificationError(f"empty approval record file: {abs_p}")

        witnesses: list[dict[str, Any]] = []
        # Try single JSON object first (supports pretty-printed JSON); fall back to JSONL.
        single_obj: dict[str, Any] | None = None
        try:
            single_obj = audit_log.strict_json_loads(stripped)
        except audit_log.AuditError:
            single_obj = None

        if single_obj is not None:
            witnesses.append(
                _parse_and_validate_approval_witness(
                    single_obj, expected_target_key_id=expected_target_key_id
                )
            )
        else:
            lines = raw_all.split(b"\n")
            if raw_all.endswith(b"\n"):
                lines = lines[:-1]
            for idx, line in enumerate(lines, start=1):
                if not line:
                    raise IndexVerificationError(f"blank line in approval JSONL at line {idx}")
                witnesses.append(
                    _parse_and_validate_approval_witness(
                        line, expected_target_key_id=expected_target_key_id
                    )
                )

        return self._commit_verified_witnesses(host=host, src=src, witnesses=witnesses)

    def _commit_verified_witnesses(
        self,
        *,
        host: str,
        src: str,
        witnesses: Sequence[dict[str, Any]],
    ) -> list[WitnessIngestResult]:
        results: list[WitnessIngestResult] = []
        self._conn.execute("BEGIN IMMEDIATE")
        try:
            for w in witnesses:
                # Cross-check against any already-indexed consent_decisions for this digest.
                cd_rows = self._conn.execute(
                    """
                    SELECT key_id, verdict, ceremony_class, grant_id
                    FROM consent_decisions
                    WHERE host = ? AND src = ? AND decision_sha256 = ?
                    """,
                    (host, src, w["decision_sha256"]),
                ).fetchall()
                for cd in cd_rows:
                    if (
                        cd["key_id"] != w["signer_key_id"]
                        or cd["verdict"] != w["verdict"]
                        or cd["ceremony_class"] != w["ceremony_class"]
                        or cd["grant_id"] != w["grant_id"]
                    ):
                        raise IndexVerificationError(
                            f"approval witness {w['decision_sha256']} disagrees with indexed consent_decision"
                        )

                existing = self._conn.execute(
                    """
                    SELECT record_kind, target_key_id, signer_key_id, verdict,
                           ceremony_class, grant_id, proposed_sha256, baseline_sha256
                    FROM consent_witnesses
                    WHERE host = ? AND src = ? AND decision_sha256 = ?
                    """,
                    (host, src, w["decision_sha256"]),
                ).fetchone()
                if existing is not None:
                    for key in (
                        "record_kind",
                        "target_key_id",
                        "signer_key_id",
                        "verdict",
                        "ceremony_class",
                        "grant_id",
                        "proposed_sha256",
                        "baseline_sha256",
                    ):
                        if existing[key] != w[key]:
                            raise IndexConflictError(
                                f"conflicting consent witness for {w['decision_sha256']} field {key}"
                            )
                    results.append(
                        WitnessIngestResult(
                            host=host,
                            src=src,
                            decision_sha256=w["decision_sha256"],
                            proposed_sha256=w["proposed_sha256"],
                            inserted=0,
                            duplicates=1,
                        )
                    )
                    continue

                self._conn.execute(
                    """
                    INSERT INTO consent_witnesses (
                        host, src, decision_sha256, record_kind, target_key_id,
                        signer_key_id, verdict, ceremony_class, grant_id,
                        proposed_sha256, baseline_sha256
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        host,
                        src,
                        w["decision_sha256"],
                        w["record_kind"],
                        w["target_key_id"],
                        w["signer_key_id"],
                        w["verdict"],
                        w["ceremony_class"],
                        w["grant_id"],
                        w["proposed_sha256"],
                        w["baseline_sha256"],
                    ),
                )
                results.append(
                    WitnessIngestResult(
                        host=host,
                        src=src,
                        decision_sha256=w["decision_sha256"],
                        proposed_sha256=w["proposed_sha256"],
                        inserted=1,
                        duplicates=0,
                    )
                )
            self._conn.execute("COMMIT")
            return results
        except BaseException:
            if self._conn.in_transaction:
                self._conn.execute("ROLLBACK")
            raise

    def ingest_report_rows_file(
        self,
        path: Path,
        *,
        expected_host: str | None = None,
    ) -> ReportRowIngestResult:
        """Ingest verified `domain_coverage` and `device_convergence` JSONL rows."""
        eff_host = expected_host if expected_host is not None else self.pinned_host
        if eff_host is not None:
            _validate_host(eff_host, field="expected_host")

        p = Path(path)
        abs_p = p if p.is_absolute() else (Path.cwd() / p)
        parsed_rows: list[tuple[str, dict[str, Any]]] = []
        try:
            with audit_log._open_dir_fd(abs_p.parent, require_private=False) as dfd:
                for _, line, _, _ in audit_log._iter_regular_lines_in_dir(
                    dfd, abs_p.name, allow_unterminated_tail=False
                ):
                    obj = audit_log.strict_json_loads(line)
                    kind, validated = _validate_report_row(obj, expected_host=eff_host)
                    if self.scope == "device" and validated["host"] != self.pinned_host:
                        raise IndexScopeError(
                            f"per-device index pinned to {self.pinned_host} refuses report row for {validated['host']}"
                        )
                    parsed_rows.append((kind, validated))
        except audit_log.AuditFileSecurityError as exc:
            raise IndexFileSecurityError(str(exc)) from exc
        except (IndexVerificationError, IndexScopeError):
            raise
        except FileNotFoundError as exc:
            raise IndexVerificationError(f"report rows file not found: {abs_p}") from exc
        except (audit_log.AuditError, OSError) as exc:
            raise IndexVerificationError(f"report rows verification failed: {exc}") from exc

        inserted = 0
        duplicates = 0
        cov_count = 0
        conv_count = 0

        self._conn.execute("BEGIN IMMEDIATE")
        try:
            for kind, row in parsed_rows:
                if kind == "domain_coverage":
                    cur = self._conn.execute(
                        """
                        INSERT OR IGNORE INTO domain_coverage_rows (
                            host, release, recorded_at, recorded_at_utc, domain, managed,
                            not_yet_migrated, deliberately_unmanaged, extra_scan,
                            extra_entries, two_writers, unmet_absence, row_sha256
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            row["host"],
                            row["release"],
                            row["recorded_at"],
                            row["recorded_at_utc"],
                            row["domain"],
                            row["managed"],
                            row["not_yet_migrated"],
                            row["deliberately_unmanaged"],
                            row["extra_scan"],
                            row["extra_entries"],
                            row["two_writers"],
                            row["unmet_absence"],
                            row["row_sha256"],
                        ),
                    )
                    if cur.rowcount == 1:
                        inserted += 1
                        cov_count += 1
                    else:
                        duplicates += 1
                else:
                    cur = self._conn.execute(
                        """
                        INSERT OR IGNORE INTO device_convergence_rows (
                            host, release, recorded_at, recorded_at_utc, converged_release,
                            converged_at, complete, schema_ceiling,
                            validator_version, row_sha256
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            row["host"],
                            row["release"],
                            row["recorded_at"],
                            row["recorded_at_utc"],
                            row["converged_release"],
                            row["converged_at"],
                            row["complete"],
                            row["schema_ceiling"],
                            row["validator_version"],
                            row["row_sha256"],
                        ),
                    )
                    if cur.rowcount == 1:
                        inserted += 1
                        conv_count += 1
                    else:
                        duplicates += 1
            self._conn.execute("COMMIT")
        except BaseException:
            if self._conn.in_transaction:
                self._conn.execute("ROLLBACK")
            raise

        return ReportRowIngestResult(
            inserted=inserted,
            duplicates=duplicates,
            domain_coverage_count=cov_count,
            device_convergence_count=conv_count,
        )

    # ------------------------------------------------------------------
    # Authenticated release-identity event-join queries
    # ------------------------------------------------------------------

    def _conflicting_release_stamps(self) -> set[tuple[str, str, str]]:
        rows = self._conn.execute(
            """
            SELECT host, src, release
            FROM release_decisions
            GROUP BY host, src, release
            HAVING COUNT(DISTINCT release_sha256 || '|' || goal_sha256 || '|' || projection_sha256) > 1
            """
        ).fetchall()
        return {(r["host"], r["src"], r["release"]) for r in rows}

    def _linked_consents_for_goal(self, host: str, src: str, goal_sha256: str) -> tuple[str, list[dict[str, Any]]]:
        rows = self._conn.execute(
            """
            SELECT cd.seq, cd.h, cd.ts, cd.verdict, cd.key_id, cd.decided_at,
                   cd.decision_sha256, cd.ceremony_class, cd.grant_id,
                   cw.record_kind, cw.target_key_id, cw.baseline_sha256, cw.proposed_sha256
            FROM consent_decisions cd
            INNER JOIN consent_witnesses cw
                ON cw.host = cd.host
               AND cw.src = cd.src
               AND cw.decision_sha256 = cd.decision_sha256
            WHERE cd.host = ?
              AND cd.src = ?
              AND cw.proposed_sha256 = ?
            ORDER BY cd.seq ASC
            """,
            (host, src, goal_sha256),
        ).fetchall()
        consents: list[dict[str, Any]] = []
        for r in rows:
            item: dict[str, Any] = {
                "consent_seq": r["seq"],
                "consent_h": r["h"],
                "ts": r["ts"],
                "verdict": r["verdict"],
                "key_id": r["key_id"],
                "decided_at": r["decided_at"],
                "decision_sha256": r["decision_sha256"],
                "ceremony_class": r["ceremony_class"],
                "record_kind": r["record_kind"],
                "target_key_id": r["target_key_id"],
                "proposed_sha256": r["proposed_sha256"],
                "link_mode": "cryptographic_witness",
            }
            if r["grant_id"] is not None:
                item["grant_id"] = r["grant_id"]
            if r["baseline_sha256"] is not None:
                item["baseline_sha256"] = r["baseline_sha256"]
            consents.append(item)
        if not consents:
            return "unwitnessed", []
        latest_verdict = consents[-1]["verdict"]
        status_map = {"accept": "accepted", "reject": "rejected", "withdraw": "withdrawn"}
        return status_map[latest_verdict], consents

    def _latest_heartbeat_for_release(
        self, host: str, src: str, release: str, goal_sha256: str, projection_sha256: str
    ) -> dict[str, Any] | None:
        r = self._conn.execute(
            """
            SELECT seq, h, ts, running_release, goal_sha256, projection_sha256, converged, unshipped_count
            FROM heartbeats
            WHERE host = ? AND src = ?
              AND running_release = ?
              AND goal_sha256 = ?
              AND projection_sha256 = ?
            ORDER BY seq DESC
            LIMIT 1
            """,
            (host, src, release, goal_sha256, projection_sha256),
        ).fetchone()
        if r is None:
            return None
        out: dict[str, Any] = {
            "seq": r["seq"],
            "h": r["h"],
            "ts": r["ts"],
            "running_release": r["running_release"],
            "goal_sha256": r["goal_sha256"],
            "projection_sha256": r["projection_sha256"],
            "converged": bool(r["converged"]),
        }
        if r["unshipped_count"] is not None:
            out["unshipped_count"] = r["unshipped_count"]
        return out

    def _latest_domain_coverage_for_release(self, host: str, release: str) -> list[dict[str, Any]]:
        rows = self._conn.execute(
            """
            SELECT domain, recorded_at, managed, not_yet_migrated, deliberately_unmanaged,
                   extra_scan, extra_entries, two_writers, unmet_absence, row_sha256
            FROM domain_coverage_rows
            WHERE host = ? AND release = ?
            ORDER BY domain ASC, recorded_at_utc DESC, row_sha256 DESC
            """,
            (host, release),
        ).fetchall()
        latest_by_domain: dict[str, dict[str, Any]] = {}
        for r in rows:
            dom = r["domain"]
            if dom in latest_by_domain:
                continue
            item: dict[str, Any] = {
                "domain": dom,
                "recorded_at": r["recorded_at"],
                "managed": r["managed"],
                "not_yet_migrated": r["not_yet_migrated"],
                "deliberately_unmanaged": r["deliberately_unmanaged"],
                "extra_scan": r["extra_scan"],
                "row_sha256": r["row_sha256"],
            }
            if r["extra_scan"] == "complete":
                item["extra_entries"] = r["extra_entries"]
                item["two_writers"] = r["two_writers"]
                item["unmet_absence"] = r["unmet_absence"]
            latest_by_domain[dom] = item
        return [latest_by_domain[d] for d in sorted(latest_by_domain)]

    def _latest_device_convergence_for_release(self, host: str, release: str) -> dict[str, Any] | None:
        r = self._conn.execute(
            """
            SELECT recorded_at, converged_release, converged_at, complete,
                   schema_ceiling, validator_version, row_sha256
            FROM device_convergence_rows
            WHERE host = ? AND release = ?
            ORDER BY recorded_at_utc DESC, row_sha256 DESC
            LIMIT 1
            """,
            (host, release),
        ).fetchone()
        if r is None:
            return None
        out: dict[str, Any] = {
            "recorded_at": r["recorded_at"],
            "converged_release": r["converged_release"],
            "converged_at": r["converged_at"],
            "complete": bool(r["complete"]),
            "schema_ceiling": r["schema_ceiling"],
            "row_sha256": r["row_sha256"],
        }
        if r["validator_version"] is not None:
            out["validator_version"] = r["validator_version"]
        return out

    def query_release_joins(
        self,
        *,
        host: str | None = None,
        src: str | None = None,
        release: str | None = None,
        goal_sha256: str | None = None,
        verdict: str | None = None,
    ) -> list[dict[str, Any]]:
        """Join `release_decision`, `consent_decision`, `promise_outcome`, `heartbeat`, and report rows."""
        clauses: list[str] = []
        params: list[Any] = []
        if host is not None:
            clauses.append("host = ?")
            params.append(host)
        if src is not None:
            clauses.append("src = ?")
            params.append(src)
        if release is not None:
            clauses.append("release = ?")
            params.append(release)
        if goal_sha256 is not None:
            clauses.append("goal_sha256 = ?")
            params.append(goal_sha256)
        if verdict is not None:
            clauses.append("verdict = ?")
            params.append(verdict)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""

        rd_rows = self._conn.execute(
            f"""
            SELECT host, src, seq, h, ts, release, release_sha256,
                   goal_sha256, projection_sha256, verdict, validator_version
            FROM release_decisions
            {where}
            ORDER BY host ASC, src ASC, seq ASC
            """,
            params,
        ).fetchall()

        conflicts = self._conflicting_release_stamps()
        results: list[dict[str, Any]] = []

        for rd in rd_rows:
            h_name = rd["host"]
            s_name = rd["src"]
            r_seq = rd["seq"]
            r_stamp = rd["release"]
            r_conflict = (h_name, s_name, r_stamp) in conflicts

            # Upper chain bound: next release_decision for the same (host, src, release), if any.
            next_rd = self._conn.execute(
                """
                SELECT seq FROM release_decisions
                WHERE host = ? AND src = ? AND release = ? AND seq > ?
                ORDER BY seq ASC
                LIMIT 1
                """,
                (h_name, s_name, r_stamp, r_seq),
            ).fetchone()

            if next_rd is not None:
                po_rows = self._conn.execute(
                    """
                    SELECT seq, h, ts, release, domain, bundle, entry, mode, outcome, blocked_by_interlock
                    FROM promise_outcomes
                    WHERE host = ? AND src = ? AND release = ? AND seq > ? AND seq < ?
                    ORDER BY seq ASC
                    """,
                    (h_name, s_name, r_stamp, r_seq, next_rd["seq"]),
                ).fetchall()
            else:
                po_rows = self._conn.execute(
                    """
                    SELECT seq, h, ts, release, domain, bundle, entry, mode, outcome, blocked_by_interlock
                    FROM promise_outcomes
                    WHERE host = ? AND src = ? AND release = ? AND seq > ?
                    ORDER BY seq ASC
                    """,
                    (h_name, s_name, r_stamp, r_seq),
                ).fetchall()

            if rd["verdict"] != "pass":
                po_link_status = "linked_non_pass"
            elif r_conflict:
                po_link_status = "linked_pass_ambiguous_stamp"
            else:
                po_link_status = "linked_pass"

            outcomes: list[dict[str, Any]] = []
            by_outcome: dict[str, int] = {}
            blocked_count = 0
            for po in po_rows:
                item: dict[str, Any] = {
                    "promise_seq": po["seq"],
                    "promise_h": po["h"],
                    "ts": po["ts"],
                    "domain": po["domain"],
                    "bundle": po["bundle"],
                    "entry": po["entry"],
                    "mode": po["mode"],
                    "outcome": po["outcome"],
                    "link_status": po_link_status,
                }
                if po["blocked_by_interlock"] is not None:
                    item["blocked_by_interlock"] = po["blocked_by_interlock"]
                    blocked_count += 1
                by_outcome[po["outcome"]] = by_outcome.get(po["outcome"], 0) + 1
                outcomes.append(item)

            consent_status, consents = self._linked_consents_for_goal(h_name, s_name, rd["goal_sha256"])
            latest_hb = self._latest_heartbeat_for_release(
                h_name, s_name, r_stamp, rd["goal_sha256"], rd["projection_sha256"]
            )
            cov_rows = self._latest_domain_coverage_for_release(h_name, r_stamp)
            conv_row = self._latest_device_convergence_for_release(h_name, r_stamp)

            entry: dict[str, Any] = {
                "host": h_name,
                "src": s_name,
                "release_seq": r_seq,
                "release_h": rd["h"],
                "ts": rd["ts"],
                "release": r_stamp,
                "release_sha256": rd["release_sha256"],
                "goal_sha256": rd["goal_sha256"],
                "projection_sha256": rd["projection_sha256"],
                "verdict": rd["verdict"],
                "release_digest_conflict": r_conflict,
                "consent_status": consent_status,
                "consent_decisions": consents,
                "promise_outcomes": outcomes,
                "promise_summary": {
                    "total": len(outcomes),
                    "by_outcome": dict(sorted(by_outcome.items())),
                    "blocked_by_interlock_count": blocked_count,
                },
                "latest_heartbeat": latest_hb,
                "domain_coverage": cov_rows,
                "device_convergence": conv_row,
            }
            if rd["validator_version"] is not None:
                entry["validator_version"] = rd["validator_version"]
            results.append(entry)

        return results

    def query_promise_joins(
        self,
        *,
        host: str | None = None,
        src: str | None = None,
        release: str | None = None,
        domain: str | None = None,
        outcome: str | None = None,
    ) -> list[dict[str, Any]]:
        """Join every verified `promise_outcome` to its preceding `release_decision` & witnessed `consent_decision`."""
        clauses: list[str] = []
        params: list[Any] = []
        if host is not None:
            clauses.append("host = ?")
            params.append(host)
        if src is not None:
            clauses.append("src = ?")
            params.append(src)
        if release is not None:
            clauses.append("release = ?")
            params.append(release)
        if domain is not None:
            clauses.append("domain = ?")
            params.append(domain)
        if outcome is not None:
            clauses.append("outcome = ?")
            params.append(outcome)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""

        po_rows = self._conn.execute(
            f"""
            SELECT host, src, seq, h, ts, release, domain, bundle, entry,
                   mode, outcome, blocked_by_interlock
            FROM promise_outcomes
            {where}
            ORDER BY host ASC, src ASC, seq ASC
            """,
            params,
        ).fetchall()

        conflicts = self._conflicting_release_stamps()
        out: list[dict[str, Any]] = []

        for po in po_rows:
            h_name = po["host"]
            s_name = po["src"]
            r_stamp = po["release"]
            rd = self._conn.execute(
                """
                SELECT seq, h, ts, release, release_sha256, goal_sha256,
                       projection_sha256, verdict, validator_version
                FROM release_decisions
                WHERE host = ? AND src = ? AND release = ? AND seq < ?
                ORDER BY seq DESC
                LIMIT 1
                """,
                (h_name, s_name, r_stamp, po["seq"]),
            ).fetchone()

            if rd is None:
                link_status = "unlinked_no_release_decision"
                rd_dict = None
                consent_status = "unlinked"
                consents: list[dict[str, Any]] = []
            else:
                r_conflict = (h_name, s_name, r_stamp) in conflicts
                if rd["verdict"] != "pass":
                    link_status = "linked_non_pass"
                elif r_conflict:
                    link_status = "linked_pass_ambiguous_stamp"
                else:
                    link_status = "linked_pass"
                rd_dict = {
                    "release_seq": rd["seq"],
                    "release_h": rd["h"],
                    "ts": rd["ts"],
                    "release": rd["release"],
                    "release_sha256": rd["release_sha256"],
                    "goal_sha256": rd["goal_sha256"],
                    "projection_sha256": rd["projection_sha256"],
                    "verdict": rd["verdict"],
                    "release_digest_conflict": r_conflict,
                }
                if rd["validator_version"] is not None:
                    rd_dict["validator_version"] = rd["validator_version"]
                consent_status, consents = self._linked_consents_for_goal(h_name, s_name, rd["goal_sha256"])

            row: dict[str, Any] = {
                "host": h_name,
                "src": s_name,
                "promise_seq": po["seq"],
                "promise_h": po["h"],
                "ts": po["ts"],
                "release": r_stamp,
                "domain": po["domain"],
                "bundle": po["bundle"],
                "entry": po["entry"],
                "mode": po["mode"],
                "outcome": po["outcome"],
                "link_status": link_status,
                "consent_status": consent_status,
                "release_decision": rd_dict,
                "consent_decisions": consents,
            }
            if po["blocked_by_interlock"] is not None:
                row["blocked_by_interlock"] = po["blocked_by_interlock"]
            out.append(row)

        return out

    def query_unlinked_events(
        self,
        *,
        host: str | None = None,
        src: str | None = None,
    ) -> dict[str, list[dict[str, Any]]]:
        """Return diagnostic anomalies: unlinked/non-pass promise outcomes, unwitnessed consents, ambiguous stamps."""
        promise_joins = self.query_promise_joins(host=host, src=src)
        unlinked_promises = [
            p for p in promise_joins if p["link_status"] in ("unlinked_no_release_decision", "linked_non_pass")
        ]

        clauses: list[str] = []
        params: list[Any] = []
        if host is not None:
            clauses.append("cd.host = ?")
            params.append(host)
        if src is not None:
            clauses.append("cd.src = ?")
            params.append(src)
        where_extra = f"AND {' AND '.join(clauses)}" if clauses else ""

        unwit_rows = self._conn.execute(
            f"""
            SELECT cd.host, cd.src, cd.seq, cd.h, cd.ts, cd.verdict, cd.key_id,
                   cd.decided_at, cd.decision_sha256, cd.ceremony_class, cd.grant_id
            FROM consent_decisions cd
            LEFT JOIN consent_witnesses cw
                ON cw.host = cd.host
               AND cw.src = cd.src
               AND cw.decision_sha256 = cd.decision_sha256
            WHERE cw.decision_sha256 IS NULL {where_extra}
            ORDER BY cd.host ASC, cd.src ASC, cd.seq ASC
            """,
            params,
        ).fetchall()

        unwitnessed_consents: list[dict[str, Any]] = []
        for r in unwit_rows:
            item: dict[str, Any] = {
                "host": r["host"],
                "src": r["src"],
                "consent_seq": r["seq"],
                "consent_h": r["h"],
                "ts": r["ts"],
                "verdict": r["verdict"],
                "key_id": r["key_id"],
                "decided_at": r["decided_at"],
                "decision_sha256": r["decision_sha256"],
                "ceremony_class": r["ceremony_class"],
            }
            if r["grant_id"] is not None:
                item["grant_id"] = r["grant_id"]
            unwitnessed_consents.append(item)

        ambiguous: list[dict[str, Any]] = []
        for h_name, s_name, r_stamp in sorted(self._conflicting_release_stamps()):
            if host is not None and h_name != host:
                continue
            if src is not None and s_name != src:
                continue
            digests = self._conn.execute(
                """
                SELECT DISTINCT release_sha256, goal_sha256, projection_sha256
                FROM release_decisions
                WHERE host = ? AND src = ? AND release = ?
                ORDER BY release_sha256 ASC, goal_sha256 ASC, projection_sha256 ASC
                """,
                (h_name, s_name, r_stamp),
            ).fetchall()
            ambiguous.append(
                {
                    "host": h_name,
                    "src": s_name,
                    "release": r_stamp,
                    "distinct_digests": [
                        {
                            "release_sha256": d["release_sha256"],
                            "goal_sha256": d["goal_sha256"],
                            "projection_sha256": d["projection_sha256"],
                        }
                        for d in digests
                    ],
                }
            )

        return {
            "unlinked_promise_outcomes": unlinked_promises,
            "unwitnessed_consent_decisions": unwitnessed_consents,
            "ambiguous_release_stamps": ambiguous,
        }

    def query_fleet_status(
        self,
        *,
        host: str | None = None,
        src: str | None = None,
    ) -> list[dict[str, Any]]:
        """Return deterministic per-stream summary for a device or fleet index."""
        clauses: list[str] = []
        params: list[Any] = []
        if host is not None:
            clauses.append("host = ?")
            params.append(host)
        if src is not None:
            clauses.append("src = ?")
            params.append(src)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""

        rows = self._conn.execute(
            f"""
            SELECT host, src, first_seq, last_seq, tip_h, last_ts,
                   boot_id, quarantine_count, event_count
            FROM streams
            {where}
            ORDER BY host ASC, src ASC
            """,
            params,
        ).fetchall()

        conflicts = self._conflicting_release_stamps()
        out: list[dict[str, Any]] = []
        for s in rows:
            h_name = s["host"]
            s_name = s["src"]
            latest_rd = self._conn.execute(
                """
                SELECT seq, h, ts, release, release_sha256, goal_sha256,
                       projection_sha256, verdict, validator_version
                FROM release_decisions
                WHERE host = ? AND src = ?
                ORDER BY seq DESC
                LIMIT 1
                """,
                (h_name, s_name),
            ).fetchone()
            latest_hb = self._conn.execute(
                """
                SELECT seq, h, ts, running_release, goal_sha256,
                       projection_sha256, converged, unshipped_count
                FROM heartbeats
                WHERE host = ? AND src = ?
                ORDER BY seq DESC
                LIMIT 1
                """,
                (h_name, s_name),
            ).fetchone()
            latest_conv = self._conn.execute(
                """
                SELECT release, recorded_at, converged_release, converged_at,
                       complete, schema_ceiling, validator_version, row_sha256
                FROM device_convergence_rows
                WHERE host = ?
                ORDER BY recorded_at_utc DESC, row_sha256 DESC
                LIMIT 1
                """,
                (h_name,),
            ).fetchone()

            unlinked = self.query_unlinked_events(host=h_name, src=s_name)
            ambig_count = sum(1 for h2, s2, _ in conflicts if h2 == h_name and s2 == s_name)

            rd_dict: dict[str, Any] | None = None
            if latest_rd is not None:
                rd_dict = {
                    "seq": latest_rd["seq"],
                    "h": latest_rd["h"],
                    "ts": latest_rd["ts"],
                    "release": latest_rd["release"],
                    "release_sha256": latest_rd["release_sha256"],
                    "goal_sha256": latest_rd["goal_sha256"],
                    "projection_sha256": latest_rd["projection_sha256"],
                    "verdict": latest_rd["verdict"],
                }
                if latest_rd["validator_version"] is not None:
                    rd_dict["validator_version"] = latest_rd["validator_version"]

            hb_dict: dict[str, Any] | None = None
            if latest_hb is not None:
                hb_dict = {
                    "seq": latest_hb["seq"],
                    "h": latest_hb["h"],
                    "ts": latest_hb["ts"],
                    "running_release": latest_hb["running_release"],
                    "goal_sha256": latest_hb["goal_sha256"],
                    "projection_sha256": latest_hb["projection_sha256"],
                    "converged": bool(latest_hb["converged"]),
                }
                if latest_hb["unshipped_count"] is not None:
                    hb_dict["unshipped_count"] = latest_hb["unshipped_count"]

            conv_dict: dict[str, Any] | None = None
            if latest_conv is not None:
                conv_dict = {
                    "release": latest_conv["release"],
                    "recorded_at": latest_conv["recorded_at"],
                    "converged_release": latest_conv["converged_release"],
                    "converged_at": latest_conv["converged_at"],
                    "complete": bool(latest_conv["complete"]),
                    "schema_ceiling": latest_conv["schema_ceiling"],
                    "row_sha256": latest_conv["row_sha256"],
                }
                if latest_conv["validator_version"] is not None:
                    conv_dict["validator_version"] = latest_conv["validator_version"]

            out.append(
                {
                    "host": h_name,
                    "src": s_name,
                    "first_seq": s["first_seq"],
                    "last_seq": s["last_seq"],
                    "tip_h": s["tip_h"],
                    "last_ts": s["last_ts"],
                    "boot_id": s["boot_id"],
                    "event_count": s["event_count"],
                    "quarantine_count": s["quarantine_count"],
                    "latest_release_decision": rd_dict,
                    "latest_heartbeat": hb_dict,
                    "latest_device_convergence": conv_dict,
                    "unlinked_promise_count": len(unlinked["unlinked_promise_outcomes"]),
                    "unwitnessed_consent_count": len(unlinked["unwitnessed_consent_decisions"]),
                    "ambiguous_release_count": ambig_count,
                }
            )
        return out

    def export_canonical_snapshot(self) -> dict[str, Any]:
        """Export a deterministic full snapshot of indexed state for rebuild equivalence checks."""
        meta = {
            r["key"]: r["value"]
            for r in self._conn.execute("SELECT key, value FROM index_meta ORDER BY key ASC").fetchall()
        }
        events = [
            dict(r)
            for r in self._conn.execute(
                """
                SELECT host, src, seq, v, boot_id, ts, mono_ms, prev,
                       event_type, h, canonical_sha256, data_json
                FROM audit_events
                ORDER BY host ASC, src ASC, seq ASC
                """
            ).fetchall()
        ]
        witnesses = [
            dict(r)
            for r in self._conn.execute(
                """
                SELECT host, src, decision_sha256, record_kind, target_key_id,
                       signer_key_id, verdict, ceremony_class, grant_id,
                       proposed_sha256, baseline_sha256
                FROM consent_witnesses
                ORDER BY host ASC, src ASC, decision_sha256 ASC
                """
            ).fetchall()
        ]
        coverage = [
            dict(r)
            for r in self._conn.execute(
                """
                SELECT host, release, recorded_at, domain, managed,
                       not_yet_migrated, deliberately_unmanaged, extra_scan,
                       extra_entries, two_writers, unmet_absence, row_sha256
                FROM domain_coverage_rows
                ORDER BY host ASC, release ASC, domain ASC, recorded_at_utc ASC, row_sha256 ASC
                """
            ).fetchall()
        ]
        convergence = [
            dict(r)
            for r in self._conn.execute(
                """
                SELECT host, release, recorded_at, converged_release, converged_at,
                       complete, schema_ceiling, validator_version, row_sha256
                FROM device_convergence_rows
                ORDER BY host ASC, release ASC, recorded_at_utc ASC, row_sha256 ASC
                """
            ).fetchall()
        ]
        return {
            "meta": meta,
            "fleet_status": self.query_fleet_status(),
            "release_joins": self.query_release_joins(),
            "promise_joins": self.query_promise_joins(),
            "unlinked": self.query_unlinked_events(),
            "audit_events": events,
            "consent_witnesses": witnesses,
            "domain_coverage_rows": coverage,
            "device_convergence_rows": convergence,
        }


# ---------------------------------------------------------------------------
# Atomic full delete-and-rebuild helper
# ---------------------------------------------------------------------------

def rebuild(
    db_path: Path,
    *,
    scope: str = "fleet",
    host: str | None = None,
    src: str | None = None,
    jsonl_files: Sequence[Path] = (),
    spool_dirs: Sequence[Path] = (),
    sink_stream_dirs: Sequence[Path] = (),
    sink_roots: Sequence[Path] = (),
    approval_record_files: Sequence[tuple[str, str, Path]] = (),
    report_row_files: Sequence[Path] = (),
    fail_on_quarantine: bool = False,
) -> RebuildResult:
    """Atomically construct a fresh SQLite index from scratch solely from verified JSONL sources.

    Builds into a private `0600` sibling temporary file (`journal_mode=DELETE`
    so there are zero orphaned WAL sidecars), `fsync`s the file, atomically
    swaps it into `db_path` under a non-blocking exclusive advisory lock
    (refusing with `IndexConflictError` if any `AuditIndex` connection is open
    on `db_path`), clears any stale `<db>-wal`/`<db>-shm` sidecars, and
    `fsync`s the parent directory. If any source fails verification, leaves any
    pre-existing `db_path` untouched.
    """
    abs_db = _ensure_safe_parent_dir(Path(db_path))
    tmp_name = f".{abs_db.name}.rebuild.{os.getpid()}.{secrets.token_hex(8)}"
    tmp_path = abs_db.parent / tmp_name
    tmp_lock = abs_db.parent / f".{tmp_name}.lock"

    def _cleanup_tmp() -> None:
        for cand in (
            tmp_path,
            tmp_lock,
            Path(f"{tmp_path}-wal"),
            Path(f"{tmp_path}-shm"),
            Path(f"{tmp_path}-journal"),
        ):
            try:
                os.unlink(cand)
            except FileNotFoundError:
                pass

    total_events = 0
    witnesses_loaded = 0
    report_rows_loaded = 0
    streams_seen: set[tuple[str, str]] = set()

    try:
        with AuditIndex(
            tmp_path,
            scope=scope,
            host=host,
            src=src,
            journal_mode="DELETE",
        ) as idx:
            for jpath in jsonl_files:
                res = idx.ingest_jsonl_file(Path(jpath))
                if res.total_verified > 0:
                    streams_seen.add((res.host, res.src))
                total_events += res.inserted

            for spdir in spool_dirs:
                res = idx.ingest_spool(Path(spdir))
                if res.total_verified > 0:
                    streams_seen.add((res.host, res.src))
                total_events += res.inserted

            for ssdir in sink_stream_dirs:
                res = idx.ingest_sink_stream(Path(ssdir), fail_on_quarantine=fail_on_quarantine)
                if res.total_verified > 0:
                    streams_seen.add((res.host, res.src))
                total_events += res.inserted

            for sroot in sink_roots:
                fres = idx.ingest_sink_root(Path(sroot), fail_on_quarantine=fail_on_quarantine)
                for sr in fres.streams:
                    if sr.total_verified > 0:
                        streams_seen.add((sr.host, sr.src))
                total_events += fres.inserted

            for w_host, w_src, w_path in approval_record_files:
                w_res = idx.ingest_approval_records_file(Path(w_path), host=w_host, src=w_src)
                witnesses_loaded += sum(item.inserted for item in w_res)

            for rpath in report_row_files:
                r_res = idx.ingest_report_rows_file(Path(rpath))
                report_rows_loaded += r_res.inserted

        os.chmod(tmp_path, 0o600)
        _fsync_file_path(tmp_path)

        with _exclusive_db_lock(abs_db, nonblocking=True):
            # Re-verify target is not a symlink right before atomic replace.
            for candidate in (abs_db, Path(f"{abs_db}-wal"), Path(f"{abs_db}-shm")):
                try:
                    st_c = os.lstat(candidate)
                except FileNotFoundError:
                    continue
                if stat.S_ISLNK(st_c.st_mode) or not stat.S_ISREG(st_c.st_mode):
                    raise IndexFileSecurityError(f"refusing symlink or non-regular SQLite path: {candidate}")

            os.replace(tmp_path, abs_db)
            for sidecar in (Path(f"{abs_db}-wal"), Path(f"{abs_db}-shm")):
                try:
                    os.unlink(sidecar)
                except FileNotFoundError:
                    pass
            audit_log._fsync_dir_path(abs_db.parent)
    except BaseException:
        _cleanup_tmp()
        raise
    else:
        try:
            os.unlink(tmp_lock)
        except FileNotFoundError:
            pass

    return RebuildResult(
        db_path=str(abs_db),
        scope=scope,
        streams_processed=len(streams_seen),
        total_events=total_events,
        witnesses_loaded=witnesses_loaded,
        report_rows_loaded=report_rows_loaded,
    )


# ---------------------------------------------------------------------------
# CLI helpers and entrypoint (`python3 -I -S tools/audit_index.py ...`)
# ---------------------------------------------------------------------------

def _parse_approval_spec(spec: str, *, default_host: str | None, default_src: str) -> tuple[str, str, Path]:
    """Parse `host:src:path`, `host:path`, or `path` (when default_host is set)."""
    parts = spec.split(":", 2)
    if len(parts) == 3:
        return parts[0], parts[1], Path(parts[2])
    if len(parts) == 2:
        return parts[0], default_src, Path(parts[1])
    if default_host is not None:
        return default_host, default_src, Path(spec)
    raise IndexVerificationError(
        "approval record spec must be 'host:src:path' or 'host:path' (or provide --host)"
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="tendcf Stage 7 authenticated release-identity event join and rebuildable SQLite audit index"
    )
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_ing = sub.add_parser("ingest", help="verify and ingest JSONL streams, witnesses, or report rows into SQLite")
    p_ing.add_argument("--db", type=Path, required=True)
    p_ing.add_argument("--scope", choices=("device", "fleet"), default="fleet")
    p_ing.add_argument("--host", default=None)
    p_ing.add_argument("--src", default=None)
    p_ing.add_argument("--jsonl", type=Path, action="append", default=[])
    p_ing.add_argument("--spool-dir", type=Path, action="append", default=[])
    p_ing.add_argument("--sink-stream-dir", type=Path, action="append", default=[])
    p_ing.add_argument("--sink-root", type=Path, action="append", default=[])
    p_ing.add_argument(
        "--approval-records",
        action="append",
        default=[],
        help="approval record JSON/JSONL file ('host:src:path', 'host:path', or 'path' with --host)",
    )
    p_ing.add_argument("--report-rows", type=Path, action="append", default=[])
    p_ing.add_argument("--fail-on-quarantine", action="store_true")

    p_reb = sub.add_parser("rebuild", help="atomically rebuild SQLite index from scratch from verified JSONL sources")
    p_reb.add_argument("--db", type=Path, required=True)
    p_reb.add_argument("--scope", choices=("device", "fleet"), default="fleet")
    p_reb.add_argument("--host", default=None)
    p_reb.add_argument("--src", default=None)
    p_reb.add_argument("--jsonl", type=Path, action="append", default=[])
    p_reb.add_argument("--spool-dir", type=Path, action="append", default=[])
    p_reb.add_argument("--sink-stream-dir", type=Path, action="append", default=[])
    p_reb.add_argument("--sink-root", type=Path, action="append", default=[])
    p_reb.add_argument("--approval-records", action="append", default=[])
    p_reb.add_argument("--report-rows", type=Path, action="append", default=[])
    p_reb.add_argument("--fail-on-quarantine", action="store_true")

    p_jq = sub.add_parser("query-joins", help="query authenticated release-identity event joins")
    p_jq.add_argument("--db", type=Path, required=True)
    p_jq.add_argument("--scope", choices=("device", "fleet"), default="fleet")
    p_jq.add_argument("--pinned-host", default=None)
    p_jq.add_argument("--pinned-src", default=None)
    p_jq.add_argument("--mode", choices=("release", "promise", "unlinked"), default="release")
    p_jq.add_argument("--host", default=None)
    p_jq.add_argument("--src", default=None)
    p_jq.add_argument("--release", default=None)
    p_jq.add_argument("--goal-sha256", default=None)
    p_jq.add_argument("--verdict", default=None)
    p_jq.add_argument("--domain", default=None)
    p_jq.add_argument("--outcome", default=None)

    p_st = sub.add_parser("status", help="show per-device or fleet index status")
    p_st.add_argument("--db", type=Path, required=True)
    p_st.add_argument("--scope", choices=("device", "fleet"), default="fleet")
    p_st.add_argument("--pinned-host", default=None)
    p_st.add_argument("--pinned-src", default=None)
    p_st.add_argument("--host", default=None)
    p_st.add_argument("--src", default=None)

    args = parser.parse_args(argv)
    try:
        if args.cmd == "ingest":
            idx_host = args.host if args.scope == "device" else None
            idx_src = args.src if args.scope == "device" else None
            default_src = args.src if args.src is not None else audit_log.DEFAULT_SRC
            summary: dict[str, Any] = {
                "ok": True,
                "streams": [],
                "witnesses": [],
                "report_rows": [],
            }
            with AuditIndex(args.db, scope=args.scope, host=idx_host, src=idx_src) as idx:
                for jpath in args.jsonl:
                    res = idx.ingest_jsonl_file(jpath, expected_host=args.host, expected_src=args.src)
                    summary["streams"].append(dataclasses.asdict(res))
                for spdir in args.spool_dir:
                    res = idx.ingest_spool(spdir, expected_host=args.host, expected_src=args.src)
                    summary["streams"].append(dataclasses.asdict(res))
                for ssdir in args.sink_stream_dir:
                    res = idx.ingest_sink_stream(
                        ssdir,
                        expected_host=args.host,
                        expected_src=args.src,
                        fail_on_quarantine=args.fail_on_quarantine,
                    )
                    summary["streams"].append(dataclasses.asdict(res))
                for sroot in args.sink_root:
                    fres = idx.ingest_sink_root(sroot, fail_on_quarantine=args.fail_on_quarantine)
                    summary["streams"].extend(dataclasses.asdict(sr) for sr in fres.streams)
                for spec in args.approval_records:
                    w_host, w_src, w_path = _parse_approval_spec(
                        spec, default_host=args.host, default_src=default_src
                    )
                    w_res = idx.ingest_approval_records_file(w_path, host=w_host, src=w_src)
                    summary["witnesses"].extend(dataclasses.asdict(item) for item in w_res)
                for rpath in args.report_rows:
                    r_res = idx.ingest_report_rows_file(rpath, expected_host=args.host)
                    summary["report_rows"].append(dataclasses.asdict(r_res))
            print(json.dumps(summary, sort_keys=True))
            return 0

        if args.cmd == "rebuild":
            idx_host = args.host if args.scope == "device" else None
            idx_src = args.src if args.scope == "device" else None
            default_src = args.src if args.src is not None else audit_log.DEFAULT_SRC
            witness_specs = [
                _parse_approval_spec(spec, default_host=args.host, default_src=default_src)
                for spec in args.approval_records
            ]
            r_res = rebuild(
                args.db,
                scope=args.scope,
                host=idx_host,
                src=idx_src,
                jsonl_files=args.jsonl,
                spool_dirs=args.spool_dir,
                sink_stream_dirs=args.sink_stream_dir,
                sink_roots=args.sink_root,
                approval_record_files=witness_specs,
                report_row_files=args.report_rows,
                fail_on_quarantine=args.fail_on_quarantine,
            )
            print(json.dumps({"ok": True, **dataclasses.asdict(r_res)}, sort_keys=True))
            return 0

        if args.cmd == "query-joins":
            if not args.db.exists():
                raise IndexVerificationError(f"SQLite index database not found: {args.db}")
            idx_host = args.pinned_host if args.scope == "device" else None
            idx_src = args.pinned_src if args.scope == "device" else None
            with AuditIndex(args.db, scope=args.scope, host=idx_host, src=idx_src) as idx:
                if args.mode == "release":
                    out: Any = idx.query_release_joins(
                        host=args.host,
                        src=args.src,
                        release=args.release,
                        goal_sha256=args.goal_sha256,
                        verdict=args.verdict,
                    )
                elif args.mode == "promise":
                    out = idx.query_promise_joins(
                        host=args.host,
                        src=args.src,
                        release=args.release,
                        domain=args.domain,
                        outcome=args.outcome,
                    )
                else:
                    out = idx.query_unlinked_events(host=args.host, src=args.src)
            print(json.dumps(out, sort_keys=True))
            return 0

        if args.cmd == "status":
            if not args.db.exists():
                raise IndexVerificationError(f"SQLite index database not found: {args.db}")
            idx_host = args.pinned_host if args.scope == "device" else None
            idx_src = args.pinned_src if args.scope == "device" else None
            with AuditIndex(args.db, scope=args.scope, host=idx_host, src=idx_src) as idx:
                out = idx.query_fleet_status(host=args.host, src=args.src)
            print(json.dumps(out, sort_keys=True))
            return 0
    except (AuditIndexError, audit_log.AuditError, sqlite3.Error, OSError, ValueError) as exc:
        print(f"audit-index: error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
