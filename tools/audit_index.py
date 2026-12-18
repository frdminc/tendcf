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
  - Captures spool/sink snapshot bounds under a short shared lock (`LOCK_SH`),
    streams verification line-by-line in bounded memory across all 5
    `append-ledger/v1` layers through a private `0600` staging database, and
    commits atomically per verified batch so zero unverified or partial rows
    ever enter the live SQLite index.
  - Enforces private storage (`0700` owner-matched parent, `0600` single-link
    files created exclusively via `O_CREAT | O_EXCL` under pinned `dir_fd`),
    disjoint rebuild destinations, strict existing-DB validation before any
    writes, and single-snapshot `BEGIN DEFERRED` read transactions.
  - Joins `release_decision`, `consent_decision` (via schema-validated v11
    `approval-record` digest correlation with explicit distinction from
    upstream Ed25519 signature/trust-root verification and optional target-key
    binding), `promise_outcome`, `heartbeat`, and optional `domain_coverage` /
    `device_convergence` report rows — never trusting mutable prose.
  - Serializes `rebuild(...)` under an exclusive destination lock from before
    source capture through atomic publication, cleanly retiring any prior
    journal generation (`-wal`, `-shm`, `-journal`) before `os.replace`.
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
import tempfile
import unicodedata
from pathlib import Path
from typing import Any, Callable, Iterator, Mapping, Sequence


# ---------------------------------------------------------------------------
# Exceptions
# ---------------------------------------------------------------------------

class AuditIndexError(Exception):
    """Base error for Stage 7 SQLite audit indexing and event joins."""


class IndexVerificationError(AuditIndexError):
    """Input JSONL, envelope, hash chain, witness, report row, or DB failed verification."""


class IndexScopeError(AuditIndexError):
    """Index scope, read-only mode, or schema version mismatch."""


class IndexConflictError(AuditIndexError):
    """Fork, equivocation, stream truncation, lock conflict, or conflicting record."""


class IndexFileSecurityError(AuditIndexError):
    """Unsafe path, overlap, symlink, hardlink, FIFO, device, or permission violation."""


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
# Constants, schemas, and regexes
# ---------------------------------------------------------------------------

INDEX_SCHEMA_VERSION = "1"
SQLITE_HEADER_MAGIC = b"SQLite format 3\x00"
STREAM_CHUNK_SIZE = 256
DEFAULT_MAX_OUTCOMES_PER_RELEASE = 256
DEFAULT_MAX_CONSENTS_PER_RELEASE = 64
DEFAULT_MAX_CONFLICT_DIGESTS = 64
_RETIRE_BUSY_TIMEOUT_MS = 5000

VALID_SCOPES = frozenset({"device", "fleet"})
VALID_JOURNAL_MODES = frozenset({"WAL", "DELETE"})
VALID_CEREMONY_CLASSES = frozenset({"ordinary", "privileged", "baseline"})
VALID_CONSENT_VERDICTS = frozenset({"accept", "reject", "withdraw"})
VALID_WITNESS_KINDS = frozenset({"per-change", "standing-application"})
VALID_EXTRA_SCAN = frozenset({"complete", "incomplete", "not-run"})

APPROVAL_SCHEMA_VERSION = 11
APPROVAL_SIG_ALGS = frozenset({"ed25519"})
NONCE_RE = re.compile(r"^[!-~]{22,128}\Z")

_APPROVAL_COMMON_KEYS = frozenset(
    {"schema_version", "record_kind", "host", "signer", "sig_alg", "signature"}
)
_APPROVAL_PER_CHANGE_REQUIRED = _APPROVAL_COMMON_KEYS | frozenset(
    {"proposed_sha256", "nonce", "approval_seq", "verdict", "ceremony_class"}
)
_APPROVAL_PER_CHANGE_ALLOWED = _APPROVAL_PER_CHANGE_REQUIRED | frozenset(
    {"baseline_sha256", "briefing_sha256", "refused"}
)
_APPROVAL_STANDING_APP_REQUIRED = _APPROVAL_COMMON_KEYS | frozenset(
    {
        "grant_id",
        "generation",
        "application_seq",
        "enrollment_nonce",
        "baseline_sha256",
        "proposed_sha256",
        "ceremony_class",
    }
)

RFC3339_TS_RE = re.compile(
    r"^([0-9]{4})-(0[1-9]|1[0-2])-(0[1-9]|[12][0-9]|3[01])"
    r"T([01][0-9]|2[0-3]):([0-5][0-9]):([0-5][0-9])"
    r"(?:\.([0-9]{1,9}))?(Z|[+-](?:[01][0-9]|2[0-3]):[0-5][0-9])\Z"
)

REQUIRED_META_KEYS = frozenset({"schema_version", "scope", "pinned_host", "pinned_src"})

REQUIRED_TABLES = frozenset(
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

REQUIRED_WITNESS_COLUMNS = frozenset(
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
)

_PROJECTION_TABLES_BY_EVENT_TYPE: tuple[tuple[str, str], ...] = (
    ("release_decision", "release_decisions"),
    ("consent_decision", "consent_decisions"),
    ("promise_outcome", "promise_outcomes"),
    ("heartbeat", "heartbeats"),
    ("lifecycle", "lifecycle_events"),
)
_PROJECTION_TABLE_MAP: dict[str, str] = dict(_PROJECTION_TABLES_BY_EVENT_TYPE)

_PROJECTION_CONSISTENCY_SPECS: tuple[tuple[str, str, str], ...] = (
    (
        "release_decision",
        "release_decisions",
        """
        p.h IS NOT ae.h
        OR p.ts IS NOT ae.ts
        OR p.release IS NOT json_extract(ae.data_json, '$.release')
        OR p.release_sha256 IS NOT json_extract(ae.data_json, '$.release_sha256')
        OR p.goal_sha256 IS NOT json_extract(ae.data_json, '$.goal_sha256')
        OR p.projection_sha256 IS NOT json_extract(ae.data_json, '$.projection_sha256')
        OR p.verdict IS NOT json_extract(ae.data_json, '$.verdict')
        OR p.validator_version IS NOT json_extract(ae.data_json, '$.validator_version')
        """,
    ),
    (
        "consent_decision",
        "consent_decisions",
        """
        p.h IS NOT ae.h
        OR p.ts IS NOT ae.ts
        OR p.verdict IS NOT json_extract(ae.data_json, '$.verdict')
        OR p.key_id IS NOT json_extract(ae.data_json, '$.key_id')
        OR p.decided_at IS NOT json_extract(ae.data_json, '$.decided_at')
        OR p.decision_sha256 IS NOT json_extract(ae.data_json, '$.decision_sha256')
        OR p.ceremony_class IS NOT json_extract(ae.data_json, '$.ceremony_class')
        OR p.grant_id IS NOT json_extract(ae.data_json, '$.grant_id')
        """,
    ),
    (
        "promise_outcome",
        "promise_outcomes",
        """
        p.h IS NOT ae.h
        OR p.ts IS NOT ae.ts
        OR p.release IS NOT json_extract(ae.data_json, '$.release')
        OR p.domain IS NOT json_extract(ae.data_json, '$.domain')
        OR p.bundle IS NOT json_extract(ae.data_json, '$.bundle')
        OR p.entry IS NOT json_extract(ae.data_json, '$.entry')
        OR p.mode IS NOT json_extract(ae.data_json, '$.mode')
        OR p.outcome IS NOT json_extract(ae.data_json, '$.outcome')
        OR p.blocked_by_interlock IS NOT json_extract(ae.data_json, '$.blocked_by_interlock')
        """,
    ),
    (
        "heartbeat",
        "heartbeats",
        """
        p.h IS NOT ae.h
        OR p.ts IS NOT ae.ts
        OR p.running_release IS NOT json_extract(ae.data_json, '$.running_release')
        OR p.goal_sha256 IS NOT json_extract(ae.data_json, '$.goal_sha256')
        OR p.projection_sha256 IS NOT json_extract(ae.data_json, '$.projection_sha256')
        OR p.converged IS NOT (
            CASE
                WHEN json_type(ae.data_json, '$.converged') = 'true' THEN 1
                WHEN json_type(ae.data_json, '$.converged') = 'false' THEN 0
                ELSE NULL
            END
        )
        OR p.unshipped_count IS NOT json_extract(ae.data_json, '$.unshipped_count')
        """,
    ),
    (
        "lifecycle",
        "lifecycle_events",
        """
        p.h IS NOT ae.h
        OR p.ts IS NOT ae.ts
        OR p.action IS NOT json_extract(ae.data_json, '$.action')
        OR p.release IS NOT json_extract(ae.data_json, '$.release')
        OR p.prefix_sha256 IS NOT json_extract(ae.data_json, '$.prefix_sha256')
        OR p.policy_sha256 IS NOT json_extract(ae.data_json, '$.policy_sha256')
        OR p.projector_sha256 IS NOT json_extract(ae.data_json, '$.projector_sha256')
        """,
    ),
)


def _expected_projection_row(
    etype: str, *, h: str, ts: str, data: dict[str, Any]
) -> tuple[str, tuple[str, ...], tuple[Any, ...]] | None:
    """Return `(table, non_pk_columns, expected_values)` for an authenticated event's projection row."""
    if etype == "release_decision":
        return (
            "release_decisions",
            (
                "h",
                "ts",
                "release",
                "release_sha256",
                "goal_sha256",
                "projection_sha256",
                "verdict",
                "validator_version",
            ),
            (
                h,
                ts,
                data["release"],
                data["release_sha256"],
                data["goal_sha256"],
                data["projection_sha256"],
                data["verdict"],
                data.get("validator_version"),
            ),
        )
    if etype == "consent_decision":
        return (
            "consent_decisions",
            (
                "h",
                "ts",
                "verdict",
                "key_id",
                "decided_at",
                "decision_sha256",
                "ceremony_class",
                "grant_id",
            ),
            (
                h,
                ts,
                data["verdict"],
                data["key_id"],
                data["decided_at"],
                data["decision_sha256"],
                data["ceremony_class"],
                data.get("grant_id"),
            ),
        )
    if etype == "promise_outcome":
        return (
            "promise_outcomes",
            (
                "h",
                "ts",
                "release",
                "domain",
                "bundle",
                "entry",
                "mode",
                "outcome",
                "blocked_by_interlock",
            ),
            (
                h,
                ts,
                data["release"],
                data["domain"],
                data["bundle"],
                data["entry"],
                data["mode"],
                data["outcome"],
                data.get("blocked_by_interlock"),
            ),
        )
    if etype == "heartbeat":
        return (
            "heartbeats",
            (
                "h",
                "ts",
                "running_release",
                "goal_sha256",
                "projection_sha256",
                "converged",
                "unshipped_count",
            ),
            (
                h,
                ts,
                data["running_release"],
                data["goal_sha256"],
                data["projection_sha256"],
                1 if data["converged"] else 0,
                data.get("unshipped_count"),
            ),
        )
    if etype == "lifecycle":
        return (
            "lifecycle_events",
            (
                "h",
                "ts",
                "action",
                "release",
                "prefix_sha256",
                "policy_sha256",
                "projector_sha256",
            ),
            (
                h,
                ts,
                data["action"],
                data["release"],
                data.get("prefix_sha256"),
                data.get("policy_sha256"),
                data.get("projector_sha256"),
            ),
        )
    return None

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
    schema_version INTEGER NOT NULL,
    sig_alg TEXT NOT NULL,
    record_kind TEXT NOT NULL,
    target_key_id TEXT NOT NULL,
    signer_key_id TEXT NOT NULL,
    verdict TEXT NOT NULL,
    ceremony_class TEXT NOT NULL,
    grant_id TEXT,
    proposed_sha256 TEXT NOT NULL,
    baseline_sha256 TEXT,
    briefing_sha256 TEXT,
    target_key_verified INTEGER NOT NULL DEFAULT 0,
    signature_verified INTEGER NOT NULL DEFAULT 0,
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
    ON domain_coverage_rows (host, release, domain, recorded_at_utc DESC, row_sha256 DESC);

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

_STAGING_EVENTS_SQL = """
CREATE TABLE staged_streams (
    stream_ord INTEGER PRIMARY KEY AUTOINCREMENT,
    host TEXT NOT NULL,
    src TEXT NOT NULL,
    first_seq INTEGER NOT NULL,
    last_seq INTEGER NOT NULL,
    tip_h TEXT NOT NULL,
    last_ts TEXT NOT NULL,
    boot_id TEXT NOT NULL,
    quarantine_count INTEGER NOT NULL,
    event_count INTEGER NOT NULL
);

CREATE TABLE staged_events (
    stream_ord INTEGER NOT NULL,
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
    PRIMARY KEY (stream_ord, seq)
);
"""

_STAGING_REPORT_ROWS_SQL = """
CREATE TABLE staged_report_rows (
    ord INTEGER PRIMARY KEY AUTOINCREMENT,
    kind TEXT NOT NULL,
    row_json TEXT NOT NULL
);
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
    target_key_bound: bool = False
    signature_verified: bool = False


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


@dataclasses.dataclass
class _StreamMeta:
    host: str | None = None
    src: str | None = None
    quarantine_count: int = 0
    first_seq: int = 0
    last_seq: int = 0
    tip_h: str = audit_log.GENESIS_PREV
    last_ts: str = ""
    boot_id: str = ""
    event_count: int = 0


# ---------------------------------------------------------------------------
# Validation, pagination, and filesystem security helpers
# ---------------------------------------------------------------------------

def _sha256_prefixed(data: bytes) -> str:
    return f"sha256:{hashlib.sha256(data).hexdigest()}"


def _is_exact_int(val: Any) -> bool:
    return type(val) is int


def _validate_pagination(limit: int | None, offset: int) -> tuple[int | None, int]:
    if limit is not None:
        if not _is_exact_int(limit) or limit < 0 or limit > audit_log.MAX_SAFE_INT:
            raise IndexVerificationError("limit must be a non-negative integer")
    if not _is_exact_int(offset) or offset < 0 or offset > audit_log.MAX_SAFE_INT:
        raise IndexVerificationError("offset must be a non-negative integer")
    return limit, offset


def _limit_offset_clause(limit: int | None, offset: int) -> tuple[str, list[Any]]:
    if limit is not None:
        return "LIMIT ? OFFSET ?", [limit, offset]
    if offset > 0:
        return "LIMIT -1 OFFSET ?", [offset]
    return "", []


def _check_nfc_tree(node: Any, field: str) -> None:
    stack: list[tuple[str, Any]] = [(field, node)]
    while stack:
        cur_path, cur = stack.pop()
        if isinstance(cur, dict):
            for k, v in cur.items():
                if not isinstance(k, str):
                    raise IndexVerificationError(f"{cur_path} key must be a string")
                if not unicodedata.is_normalized("NFC", k):
                    raise IndexVerificationError(f"{cur_path}.{k} key is not Unicode NFC-normalized")
                stack.append((f"{cur_path}.{k}", v))
        elif isinstance(cur, list):
            for idx, v in enumerate(cur):
                stack.append((f"{cur_path}[{idx}]", v))
        elif isinstance(cur, str):
            try:
                cur.encode("utf-8")
            except UnicodeEncodeError as exc:
                raise IndexVerificationError(f"{cur_path} contains lone surrogate") from exc
            if not unicodedata.is_normalized("NFC", cur):
                raise IndexVerificationError(f"{cur_path} is not Unicode NFC-normalized")


def _validate_rfc3339_timestamp(val: Any, *, field: str) -> tuple[str, str]:
    """Validate an RFC 3339 timestamp and return `(raw_ts, normalized_utc_ns_key)`."""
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
    except (ValueError, OverflowError) as exc:
        raise IndexVerificationError(
            f"{field} has a non-existent or out-of-range calendar date/offset"
        ) from exc
    ns_str = frac.ljust(9, "0")[:9]
    utc_key = (
        f"{dt_utc.year:04d}-{dt_utc.month:02d}-{dt_utc.day:02d}"
        f"T{dt_utc.hour:02d}:{dt_utc.minute:02d}:{dt_utc.second:02d}.{ns_str}Z"
    )
    return val, utc_key


def _validate_host(host: Any, *, field: str = "host") -> str:
    try:
        return audit_log._require_regex(host, audit_log.HOST_NAME_RE, field)
    except audit_log.AuditError as exc:
        raise IndexVerificationError(str(exc)) from exc


def _validate_src(src: Any, *, field: str = "src") -> str:
    try:
        return audit_log._require_regex(src, audit_log.SRC_RE, field)
    except audit_log.AuditError as exc:
        raise IndexVerificationError(str(exc)) from exc


def _validate_key_id(key_id: Any, *, field: str = "key_id") -> str:
    try:
        return audit_log._require_regex(key_id, audit_log.KEY_ID_RE, field)
    except audit_log.AuditError as exc:
        raise IndexVerificationError(str(exc)) from exc


def _normalize_abs_path(path: Path) -> Path:
    p = Path(path)
    abs_p = p if p.is_absolute() else (Path.cwd() / p)
    parts = abs_p.parts
    if not parts or parts[0] != "/" or any(part in ("..", ".", "") for part in parts[1:]):
        raise IndexFileSecurityError(f"unnormalized path: {path}")
    return abs_p


def _verify_private_regular_stat(st: os.stat_result, label: str) -> None:
    if not stat.S_ISREG(st.st_mode):
        raise IndexFileSecurityError(f"refusing non-regular file: {label}")
    if st.st_uid != os.geteuid():
        raise IndexFileSecurityError(
            f"file {label} is owned by uid {st.st_uid}, expected euid {os.geteuid()}"
        )
    mode_bits = stat.S_IMODE(st.st_mode)
    if mode_bits & 0o6177:
        raise IndexFileSecurityError(
            f"file {label} has unsafe permissions ({oct(mode_bits)}; require 0600 private non-executable)"
        )
    if st.st_nlink != 1:
        raise IndexFileSecurityError(
            f"file {label} must have a single directory link (st_nlink={st.st_nlink})"
        )


def _sqlite_sidecar_names(db_name: str) -> tuple[str, str, str]:
    return (f"{db_name}-wal", f"{db_name}-shm", f"{db_name}-journal")


def _refuse_orphan_sidecars_in_dir(dir_fd: int, db_name: str, abs_db: Path) -> None:
    """Refuse any pre-existing SQLite sidecar (`-wal`, `-shm`, `-journal`) when the main DB is absent."""
    for sname in _sqlite_sidecar_names(db_name):
        try:
            os.lstat(sname, dir_fd=dir_fd)
        except FileNotFoundError:
            continue
        raise IndexFileSecurityError(
            f"refusing unexpected orphan SQLite sidecar {sname} beside absent database {abs_db}"
        )


def _unlink_verified_private_sidecars_in_dir(dir_fd: int, db_name: str) -> None:
    """Unlink any existing SQLite sidecars via pinned `dir_fd`, refusing symlinks/non-private files."""
    for sname in _sqlite_sidecar_names(db_name):
        try:
            st_s = os.lstat(sname, dir_fd=dir_fd)
        except FileNotFoundError:
            continue
        if stat.S_ISLNK(st_s.st_mode):
            raise IndexFileSecurityError(f"refusing symlinked SQLite sidecar: {sname}")
        _verify_private_regular_stat(st_s, sname)
        try:
            os.unlink(sname, dir_fd=dir_fd)
        except FileNotFoundError:
            pass


def _verify_existing_sidecars_in_dir(dir_fd: int, db_name: str) -> None:
    for sname in _sqlite_sidecar_names(db_name):
        try:
            fd, _ = audit_log._open_regular_in_dir(dir_fd, sname, os.O_RDONLY)
        except FileNotFoundError:
            continue
        except audit_log.AuditFileSecurityError as exc:
            raise IndexFileSecurityError(str(exc)) from exc
        try:
            st = os.fstat(fd)
            _verify_private_regular_stat(st, sname)
        finally:
            os.close(fd)


def _tighten_and_verify_sidecars_in_dir(dir_fd: int, db_name: str) -> None:
    """Enforce `0600` (failing closed on chmod error) and verify identity on any SQLite sidecars."""
    for sname in _sqlite_sidecar_names(db_name):
        try:
            fd, _ = audit_log._open_regular_in_dir(dir_fd, sname, os.O_RDONLY)
        except FileNotFoundError:
            continue
        except audit_log.AuditFileSecurityError as exc:
            raise IndexFileSecurityError(str(exc)) from exc
        try:
            st = os.fstat(fd)
            if st.st_uid != os.geteuid():
                raise IndexFileSecurityError(
                    f"sidecar {sname} is owned by uid {st.st_uid}, expected euid {os.geteuid()}"
                )
            if st.st_nlink != 1:
                raise IndexFileSecurityError(
                    f"sidecar {sname} must have link count 1 (found {st.st_nlink})"
                )
            if stat.S_IMODE(st.st_mode) != 0o600:
                try:
                    os.fchmod(fd, 0o600)
                except OSError as exc:
                    raise IndexFileSecurityError(
                        f"cannot enforce 0600 permissions on SQLite sidecar {sname}: {exc}"
                    ) from exc
                st = os.fstat(fd)
            _verify_private_regular_stat(st, sname)
        finally:
            os.close(fd)


def _ensure_safe_parent_dir(db_path: Path, *, create_missing: bool) -> Path:
    """Verify ancestors have no symlinks, optionally create missing parents privately (`0700`),
    and require the final parent directory to be owned by `euid` with private `0700` mode.
    """
    abs_db = _normalize_abs_path(db_path)
    parent = abs_db.parent

    if not parent.exists() and not parent.is_symlink():
        if not create_missing:
            raise IndexVerificationError(f"SQLite index database not found: {abs_db}")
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
            created = False
            try:
                os.mkdir(cur, 0o700)
                created = True
            except FileExistsError:
                pass
            st_c = os.lstat(cur)
            if stat.S_ISLNK(st_c.st_mode) or not stat.S_ISDIR(st_c.st_mode):
                raise IndexFileSecurityError(f"parent component is symlink or non-directory: {cur}")
            if created:
                try:
                    os.chmod(cur, 0o700)
                except OSError as exc:
                    raise IndexFileSecurityError(
                        f"cannot enforce 0700 permissions on created directory {cur}: {exc}"
                    ) from exc
                audit_log._fsync_dir_path(cur.parent)
                st_c = os.lstat(cur)
            try:
                audit_log._verify_private_dir_mode(st_c, cur)
            except audit_log.AuditFileSecurityError as exc:
                raise IndexFileSecurityError(str(exc)) from exc

    try:
        with audit_log._open_dir_fd(parent, require_private=True):
            pass
    except FileNotFoundError as exc:
        raise IndexVerificationError(f"SQLite index database not found: {abs_db}") from exc
    except audit_log.AuditFileSecurityError as exc:
        raise IndexFileSecurityError(str(exc)) from exc

    return abs_db


def _create_exclusive_private_file_pinned_in_dir(
    dir_fd: int, name: str, *, mode: int = 0o600
) -> tuple[int, os.stat_result]:
    """Create a new regular file exclusively (`O_CREAT | O_EXCL | O_NOFOLLOW`) at `0600`
    and return a live `O_RDONLY | O_NOFOLLOW | O_CLOEXEC` pin descriptor keeping its inode allocated.
    """
    if not name or "/" in name or name in (".", "..") or "\x00" in name:
        raise IndexFileSecurityError(f"unsafe leaf filename: {name!r}")
    rw_flags = (
        os.O_RDWR
        | os.O_CREAT
        | os.O_EXCL
        | os.O_NOFOLLOW
        | getattr(os, "O_CLOEXEC", 0)
    )
    try:
        fd_rw = os.open(name, rw_flags, mode, dir_fd=dir_fd)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise IndexFileSecurityError(f"refusing symlink: {name}") from exc
        raise
    pin_fd: int | None = None
    created_ok = False
    st_rw: os.stat_result | None = None
    try:
        try:
            os.fchmod(fd_rw, mode)
        except OSError as exc:
            raise IndexFileSecurityError(
                f"cannot enforce {oct(mode)} permissions on {name}: {exc}"
            ) from exc
        st_rw = os.fstat(fd_rw)
        _verify_private_regular_stat(st_rw, name)
        ro_flags = os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
        try:
            pin_fd = os.open(name, ro_flags, dir_fd=dir_fd)
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise IndexFileSecurityError(f"refusing symlink: {name}") from exc
            raise
        st_pin = os.fstat(pin_fd)
        _verify_private_regular_stat(st_pin, name)
        if (st_pin.st_dev, st_pin.st_ino) != (st_rw.st_dev, st_rw.st_ino):
            raise IndexFileSecurityError(f"newly created file identity changed before pin: {name}")
        created_ok = True
        return pin_fd, st_pin
    finally:
        if not created_ok:
            if st_rw is not None:
                try:
                    st_cur = os.lstat(name, dir_fd=dir_fd)
                except OSError:
                    st_cur = None
                if (
                    st_cur is not None
                    and not stat.S_ISLNK(st_cur.st_mode)
                    and stat.S_ISREG(st_cur.st_mode)
                    and (st_cur.st_dev, st_cur.st_ino) == (st_rw.st_dev, st_rw.st_ino)
                ):
                    try:
                        os.unlink(name, dir_fd=dir_fd)
                    except OSError:
                        pass
            if pin_fd is not None:
                os.close(pin_fd)
        os.close(fd_rw)


def _verify_pinned_leaf_in_dir(
    dir_fd: int, name: str, pin_fd: int, *, label: str
) -> os.stat_result:
    """Verify `name` inside `dir_fd` still refers to the exact live-pinned private inode."""
    st_pin = os.fstat(pin_fd)
    _verify_private_regular_stat(st_pin, label)
    try:
        st_cur = os.lstat(name, dir_fd=dir_fd)
    except FileNotFoundError as exc:
        raise IndexFileSecurityError(f"pinned file disappeared: {label}") from exc
    if stat.S_ISLNK(st_cur.st_mode):
        raise IndexFileSecurityError(f"pinned file replaced with symlink: {label}")
    _verify_private_regular_stat(st_cur, label)
    if (st_cur.st_dev, st_cur.st_ino) != (st_pin.st_dev, st_pin.st_ino):
        raise IndexFileSecurityError(f"pinned file identity changed (TOCTOU): {label}")
    return st_cur


def _leaf_matches_pin_in_dir(dir_fd: int, name: str, pin_fd: int) -> bool:
    """Return True iff `name` inside `dir_fd` still matches the live-pinned private regular inode."""
    try:
        st_pin = os.fstat(pin_fd)
        _verify_private_regular_stat(st_pin, name)
        st_cur = os.lstat(name, dir_fd=dir_fd)
        if stat.S_ISLNK(st_cur.st_mode):
            return False
        _verify_private_regular_stat(st_cur, name)
        return (st_cur.st_dev, st_cur.st_ino) == (st_pin.st_dev, st_pin.st_ino)
    except (OSError, IndexFileSecurityError):
        return False


def _cleanup_pinned_file_only_in_dir(
    dir_fd: int,
    name: str,
    pin_fd: int | None,
) -> None:
    """Unlink a staging/temp leaf ONLY if its directory entry still matches live `pin_fd`.

    Never unlinks any sidecar (`-wal`, `-shm`, `-journal`): staging and rebuild temp DBs run
    with non-file journal modes (`OFF` / `MEMORY`) so SQLite never creates on-disk sidecars
    for them; any sidecar present beside them is foreign/unowned and MUST be preserved.
    """
    if pin_fd is None:
        return
    if not _leaf_matches_pin_in_dir(dir_fd, name, pin_fd):
        return
    try:
        os.unlink(name, dir_fd=dir_fd)
    except FileNotFoundError:
        return


def _fsync_pinned_file_in_dir(
    dir_fd: int, name: str, pin_fd: int, *, enforce_mode: int | None = None
) -> os.stat_result:
    """Verify `pin_fd` matches `name` in `dir_fd`, optionally enforce mode on `pin_fd`, and fsync it."""
    _verify_pinned_leaf_in_dir(dir_fd, name, pin_fd, label=name)
    if enforce_mode is not None:
        try:
            os.fchmod(pin_fd, enforce_mode)
        except OSError as exc:
            raise IndexFileSecurityError(
                f"cannot enforce {oct(enforce_mode)} permissions on {name}: {exc}"
            ) from exc
    st = os.fstat(pin_fd)
    _verify_private_regular_stat(st, name)
    os.fsync(pin_fd)
    return _verify_pinned_leaf_in_dir(dir_fd, name, pin_fd, label=name)


def _open_db_lock_fd(db_path: Path) -> int:
    """Open or exclusively create the private `0600` lock file inside a verified private `0700` dir."""
    lock_name = f".{db_path.name}.lock"
    try:
        with audit_log._open_dir_fd(db_path.parent, require_private=True) as dfd:
            for _ in range(2):
                try:
                    fd, _ = audit_log._open_regular_in_dir(dfd, lock_name, os.O_RDWR)
                except FileNotFoundError:
                    flags = (
                        os.O_RDWR
                        | os.O_CREAT
                        | os.O_EXCL
                        | os.O_NOFOLLOW
                        | getattr(os, "O_CLOEXEC", 0)
                    )
                    try:
                        fd = os.open(lock_name, flags, 0o600, dir_fd=dfd)
                    except FileExistsError:
                        continue
                    try:
                        try:
                            os.fchmod(fd, 0o600)
                        except OSError as exc:
                            raise IndexFileSecurityError(
                                f"cannot enforce 0600 permissions on lock file {lock_name}: {exc}"
                            ) from exc
                        st = os.fstat(fd)
                        _verify_private_regular_stat(st, lock_name)
                        audit_log._fsync_dir_fd(dfd)
                        return fd
                    except BaseException:
                        os.close(fd)
                        try:
                            os.unlink(lock_name, dir_fd=dfd)
                        except OSError:
                            pass
                        raise
                else:
                    try:
                        st = os.fstat(fd)
                        _verify_private_regular_stat(st, lock_name)
                        return fd
                    except BaseException:
                        os.close(fd)
                        raise
            raise IndexFileSecurityError(f"unable to open stable lock file {lock_name}")
    except audit_log.AuditFileSecurityError as exc:
        raise IndexFileSecurityError(str(exc)) from exc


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


def _read_existing_db_header_in_dir(dir_fd: int, name: str) -> tuple[os.stat_result, bytes]:
    """Verify existing regular DB file security and read its 16-byte header without modification."""
    try:
        fd, _ = audit_log._open_regular_in_dir(dir_fd, name, os.O_RDONLY)
    except audit_log.AuditFileSecurityError as exc:
        raise IndexFileSecurityError(str(exc)) from exc
    try:
        st = os.fstat(fd)
        _verify_private_regular_stat(st, name)
        hdr = os.read(fd, len(SQLITE_HEADER_MAGIC))
        return st, hdr
    finally:
        os.close(fd)


def _verify_connected_db_identity(
    conn: sqlite3.Connection,
    abs_db: Path,
    dir_fd: int,
    expected_parent_id: tuple[int, int],
    expected_db_id: tuple[int, int],
) -> None:
    """Confirm SQLite opened the exact pinned `(dev, ino)` with no ancestor/leaf swap."""
    try:
        audit_log._check_ancestors_no_symlinks(abs_db)
    except audit_log.AuditFileSecurityError as exc:
        raise IndexFileSecurityError(str(exc)) from exc
    st_parent_now = os.lstat(abs_db.parent)
    if (
        stat.S_ISLNK(st_parent_now.st_mode)
        or not stat.S_ISDIR(st_parent_now.st_mode)
        or (st_parent_now.st_dev, st_parent_now.st_ino) != expected_parent_id
    ):
        raise IndexFileSecurityError(f"database parent directory identity changed during open: {abs_db.parent}")
    try:
        st_leaf = os.lstat(abs_db.name, dir_fd=dir_fd)
    except FileNotFoundError as exc:
        raise IndexFileSecurityError(f"database file disappeared during open: {abs_db}") from exc
    if stat.S_ISLNK(st_leaf.st_mode):
        raise IndexFileSecurityError(f"database file swapped to symlink during open: {abs_db}")
    _verify_private_regular_stat(st_leaf, abs_db.name)
    if (st_leaf.st_dev, st_leaf.st_ino) != expected_db_id:
        raise IndexFileSecurityError(f"database file identity changed during open (TOCTOU): {abs_db}")

    db_rows = conn.execute("PRAGMA database_list").fetchall()
    main_file: str | None = None
    for row in db_rows:
        if row[1] == "main":
            main_file = row[2]
            break
    if not main_file:
        raise IndexFileSecurityError(f"SQLite main database path unavailable for {abs_db}")
    st_opened = os.lstat(main_file)
    if stat.S_ISLNK(st_opened.st_mode) or (st_opened.st_dev, st_opened.st_ino) != expected_db_id:
        raise IndexFileSecurityError(
            f"SQLite opened unexpected file identity for {abs_db} (possible path swap)"
        )


def _is_positive_tendcf_audit_index_conn(conn: sqlite3.Connection) -> tuple[bool, str]:
    """Positively identify a tendcf Stage 7 SQLite audit index without writing."""
    tables = {
        r[0]
        for r in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'").fetchall()
    }
    if "index_meta" not in tables:
        return False, "lacking index_meta table"
    missing_tables = REQUIRED_TABLES - tables
    if missing_tables:
        return False, f"lacking required audit index table(s): {sorted(missing_tables)}"
    meta_cols = {r[1] for r in conn.execute("PRAGMA table_info(index_meta)").fetchall()}
    if not {"key", "value"}.issubset(meta_cols):
        return False, "index_meta schema does not match tendcf audit index"
    witness_cols = {r[1] for r in conn.execute("PRAGMA table_info(consent_witnesses)").fetchall()}
    if not REQUIRED_WITNESS_COLUMNS.issubset(witness_cols):
        return False, "consent_witnesses schema does not match tendcf audit index"

    meta_rows = conn.execute("SELECT key, value FROM index_meta").fetchall()
    meta: dict[str, Any] = {}
    for k, v in meta_rows:
        if not isinstance(k, str) or not isinstance(v, str):
            return False, "non-string index_meta entry"
        meta[k] = v

    missing_meta = REQUIRED_META_KEYS - set(meta.keys())
    if missing_meta:
        return False, f"index_meta missing required key(s): {sorted(missing_meta)}"
    if meta.get("schema_version") != INDEX_SCHEMA_VERSION:
        return False, f"unexpected schema_version {meta.get('schema_version')!r}"
    db_scope = meta.get("scope")
    if db_scope not in VALID_SCOPES:
        return False, f"unexpected scope {db_scope!r}"
    pinned_host = meta.get("pinned_host", "")
    pinned_src = meta.get("pinned_src", "")
    if db_scope == "fleet":
        if pinned_host != "" or pinned_src != "":
            return False, "fleet scope carries unexpected host/src pin metadata"
    else:
        if not audit_log.HOST_NAME_RE.match(pinned_host) or not audit_log.SRC_RE.match(pinned_src):
            return False, "device scope has invalid pinned_host or pinned_src metadata"
    return True, ""


def _copy_fd_to_private_file(src_fd: int, dst_path: Path) -> None:
    """Stream bytes from an open read-only FD into a new private `0600` file via `pread`."""
    flags = (
        os.O_WRONLY
        | os.O_CREAT
        | os.O_EXCL
        | os.O_NOFOLLOW
        | getattr(os, "O_CLOEXEC", 0)
    )
    dst_fd = os.open(str(dst_path), flags, 0o600)
    try:
        os.fchmod(dst_fd, 0o600)
        offset = 0
        while True:
            chunk = os.pread(src_fd, 65536, offset)
            if not chunk:
                break
            offset += len(chunk)
            written = 0
            while written < len(chunk):
                written += os.write(dst_fd, chunk[written:])
    finally:
        os.close(dst_fd)


def _probe_isolated_db_copy_in_dir(
    dfd: int,
    abs_db: Path,
    main_pin_fd: int,
    *,
    copy_wal: bool,
    copy_journal: bool,
) -> tuple[bool, str]:
    """Validate the latest committed SQLite view on an isolated private copy without mutating sources.

    Copies the pinned main DB plus any `-wal` / `-journal` files (omitting `-shm` so SQLite
    reconstructs the WAL index fresh from committed `-wal` frames) into a private `0700`
    temporary directory and inspects the recovered committed view.
    """
    with tempfile.TemporaryDirectory(prefix=".tendcf-probe-") as tmp_dir:
        probe_dir = Path(tmp_dir)
        os.chmod(probe_dir, 0o700)
        probe_db = probe_dir / "probe.sqlite3"
        _copy_fd_to_private_file(main_pin_fd, probe_db)

        for suffix, do_copy in (("-wal", copy_wal), ("-journal", copy_journal)):
            if not do_copy:
                continue
            sname = f"{abs_db.name}{suffix}"
            try:
                sfd, _ = audit_log._open_regular_in_dir(dfd, sname, os.O_RDONLY)
            except FileNotFoundError as exc:
                raise IndexFileSecurityError(
                    f"SQLite sidecar {sname} disappeared concurrently during probe of {abs_db}"
                ) from exc
            except audit_log.AuditFileSecurityError as exc:
                raise IndexFileSecurityError(str(exc)) from exc
            try:
                st_s = os.fstat(sfd)
                _verify_private_regular_stat(st_s, sname)
                _copy_fd_to_private_file(sfd, probe_dir / f"probe.sqlite3{suffix}")
            finally:
                os.close(sfd)

        conn = sqlite3.connect(probe_db.as_uri() + "?mode=rw", uri=True, isolation_level=None, timeout=5.0)
        try:
            return _is_positive_tendcf_audit_index_conn(conn)
        finally:
            conn.close()


def _check_existing_replaceable_audit_index_in_dir(
    dfd: int, abs_db: Path, *, keep_pin_fd: bool = False
) -> tuple[int | None, tuple[int, int] | None]:
    """Under a pinned private `dir_fd`, verify `abs_db` is absent (with zero orphan sidecars)
    or is positively a private, single-link tendcf audit index in its latest committed view.

    Returns `(None, None)` if `abs_db` does not exist. When `abs_db` exists and is valid,
    returns `(pin_fd, (st_dev, st_ino))` if `keep_pin_fd=True` (caller owns and must close `pin_fd`),
    or `(None, (st_dev, st_ino))` if `keep_pin_fd=False`.
    """
    st_parent = os.fstat(dfd)
    try:
        pin_fd, _ = audit_log._open_regular_in_dir(dfd, abs_db.name, os.O_RDONLY)
    except FileNotFoundError:
        _refuse_orphan_sidecars_in_dir(dfd, abs_db.name, abs_db)
        return None, None
    except audit_log.AuditFileSecurityError as exc:
        raise IndexFileSecurityError(str(exc)) from exc

    hand_off_pin = False
    try:
        st_db = os.fstat(pin_fd)
        _verify_private_regular_stat(st_db, abs_db.name)
        hdr = os.pread(pin_fd, len(SQLITE_HEADER_MAGIC), 0)

        if st_db.st_size == 0:
            raise IndexFileSecurityError(
                f"refusing to overwrite empty 0-byte existing file (remove it or choose a separate index path): {abs_db}"
            )
        if hdr != SQLITE_HEADER_MAGIC:
            raise IndexFileSecurityError(
                f"refusing to overwrite unrelated non-SQLite existing file: {abs_db}"
            )
        _verify_existing_sidecars_in_dir(dfd, abs_db.name)

        def _sidecar_exists(suffix: str) -> bool:
            try:
                os.lstat(f"{abs_db.name}{suffix}", dir_fd=dfd)
                return True
            except FileNotFoundError:
                return False

        wal_exists = _sidecar_exists("-wal")
        journal_exists = _sidecar_exists("-journal")

        def _probe_immutable_main() -> tuple[bool, str]:
            conn = sqlite3.connect(
                abs_db.as_uri() + "?mode=ro&immutable=1",
                uri=True,
                isolation_level=None,
                timeout=5.0,
            )
            try:
                _verify_connected_db_identity(
                    conn,
                    abs_db,
                    dfd,
                    (st_parent.st_dev, st_parent.st_ino),
                    (st_db.st_dev, st_db.st_ino),
                )
                return _is_positive_tendcf_audit_index_conn(conn)
            finally:
                conn.close()

        try:
            if wal_exists or journal_exists:
                # Never trust `immutable=1` on a stale checkpointed main file when `-wal` or
                # `-journal` exists: validate the latest committed view on an isolated copy.
                is_valid, reason = _probe_isolated_db_copy_in_dir(
                    dfd,
                    abs_db,
                    pin_fd,
                    copy_wal=wal_exists,
                    copy_journal=journal_exists,
                )
            else:
                is_valid, reason = _probe_immutable_main()
                # Re-check in case a `-wal` or `-journal` appeared concurrently during the probe.
                wal_after = _sidecar_exists("-wal")
                journal_after = _sidecar_exists("-journal")
                if wal_after or journal_after:
                    _verify_existing_sidecars_in_dir(dfd, abs_db.name)
                    is_valid, reason = _probe_isolated_db_copy_in_dir(
                        dfd,
                        abs_db,
                        pin_fd,
                        copy_wal=wal_after,
                        copy_journal=journal_after,
                    )
        except sqlite3.DatabaseError as exc:
            raise IndexFileSecurityError(
                f"refusing to overwrite unreadable/unrelated existing file {abs_db}: {exc}"
            ) from exc

        _verify_pinned_leaf_in_dir(dfd, abs_db.name, pin_fd, label=str(abs_db))

        if not is_valid:
            raise IndexFileSecurityError(
                f"refusing to overwrite non-audit-index SQLite database ({reason}): {abs_db}"
            )
        db_id = (st_db.st_dev, st_db.st_ino)
        if keep_pin_fd:
            hand_off_pin = True
            return pin_fd, db_id
        return None, db_id
    finally:
        if not hand_off_pin:
            os.close(pin_fd)


def _check_existing_replaceable_audit_index(abs_db: Path) -> tuple[int, int] | None:
    """If `abs_db` exists, verify it is a private, single-link SQLite tendcf audit index.

    Refuses orphan sidecars when `abs_db` is absent and refuses unrelated files
    (JSONL, text, 0-byte files, non-tendcf SQLite DBs, WAL-shadowed unrelated DBs)
    byte-for-byte before any lock, temp file, or write occurs.
    """
    parent = abs_db.parent
    if not parent.exists() and not parent.is_symlink():
        return None
    try:
        with audit_log._open_dir_fd(parent, require_private=True) as dfd:
            _, db_id = _check_existing_replaceable_audit_index_in_dir(dfd, abs_db, keep_pin_fd=False)
            return db_id
    except audit_log.AuditFileSecurityError as exc:
        raise IndexFileSecurityError(str(exc)) from exc


def _collect_rebuild_source_sets(
    *,
    jsonl_files: Sequence[Path],
    spool_dirs: Sequence[Path],
    sink_stream_dirs: Sequence[Path],
    sink_roots: Sequence[Path],
    approval_record_files: Sequence[tuple[str, str, Path] | tuple[str, str, Path, str | None]],
    report_row_files: Sequence[Path],
) -> tuple[set[Path], set[Path], set[tuple[int, int]], set[tuple[int, int]]]:
    """Collect normalized paths and `(st_dev, st_ino)` identities of all rebuild inputs."""
    file_paths: set[Path] = set()
    dir_paths: set[Path] = set()
    file_inodes: set[tuple[int, int]] = set()
    dir_inodes: set[tuple[int, int]] = set()

    def _record_file(p: Path) -> None:
        ap = _normalize_abs_path(p)
        file_paths.add(ap)
        for stat_fn in (os.lstat, os.stat):
            try:
                st = stat_fn(ap)
                file_inodes.add((st.st_dev, st.st_ino))
            except OSError:
                pass

    def _record_dir_tree(d: Path, *, implied_names: Sequence[str] = (), max_depth: int = 3) -> None:
        ad = _normalize_abs_path(d)
        dir_paths.add(ad)
        for stat_fn in (os.lstat, os.stat):
            try:
                st = stat_fn(ad)
                if stat.S_ISDIR(st.st_mode):
                    dir_inodes.add((st.st_dev, st.st_ino))
                else:
                    file_inodes.add((st.st_dev, st.st_ino))
            except OSError:
                pass
        for name in implied_names:
            _record_file(ad / name)
        if max_depth <= 0:
            return
        try:
            st_d = os.lstat(ad)
        except OSError:
            return
        if stat.S_ISLNK(st_d.st_mode) or not stat.S_ISDIR(st_d.st_mode):
            return
        try:
            entries = sorted(os.listdir(ad))
        except OSError:
            return
        for name in entries:
            child = ad / name
            try:
                st_c = os.lstat(child)
            except OSError:
                file_paths.add(child)
                continue
            if stat.S_ISDIR(st_c.st_mode) and not stat.S_ISLNK(st_c.st_mode):
                _record_dir_tree(child, max_depth=max_depth - 1)
            else:
                _record_file(child)

    for p in jsonl_files:
        _record_file(Path(p))
    for spec in approval_record_files:
        _record_file(Path(spec[2]))
    for p in report_row_files:
        _record_file(Path(p))
    for sd in spool_dirs:
        _record_dir_tree(Path(sd), implied_names=("audit.jsonl", "cursor.json", ".spool.lock"), max_depth=1)
    for ssd in sink_stream_dirs:
        _record_dir_tree(
            Path(ssd),
            implied_names=("state.json", "quarantine.jsonl", ".sink.lock"),
            max_depth=2,
        )
    for sr in sink_roots:
        _record_dir_tree(Path(sr), max_depth=3)

    return file_paths, dir_paths, file_inodes, dir_inodes


def _validate_rebuild_destination_disjoint(
    abs_db: Path,
    *,
    jsonl_files: Sequence[Path],
    spool_dirs: Sequence[Path],
    sink_stream_dirs: Sequence[Path],
    sink_roots: Sequence[Path],
    approval_record_files: Sequence[tuple[str, str, Path] | tuple[str, str, Path, str | None]],
    report_row_files: Sequence[Path],
) -> None:
    """Refuse any destination DB, sidecar, or lock path that overlaps any input file or directory."""
    src_files, src_dirs, src_file_inos, src_dir_inos = _collect_rebuild_source_sets(
        jsonl_files=jsonl_files,
        spool_dirs=spool_dirs,
        sink_stream_dirs=sink_stream_dirs,
        sink_roots=sink_roots,
        approval_record_files=approval_record_files,
        report_row_files=report_row_files,
    )

    dst_candidates = (
        abs_db,
        Path(f"{abs_db}-wal"),
        Path(f"{abs_db}-shm"),
        Path(f"{abs_db}-journal"),
        abs_db.parent / f".{abs_db.name}.lock",
    )

    # Refuse placing the index inside any authoritative spool/sink directory tree.
    cur_anc = abs_db.parent
    while True:
        if cur_anc in src_dirs:
            raise IndexFileSecurityError(
                f"rebuild destination {abs_db} resides inside authoritative source directory {cur_anc}"
            )
        try:
            st_a = os.lstat(cur_anc)
            if (st_a.st_dev, st_a.st_ino) in src_dir_inos:
                raise IndexFileSecurityError(
                    f"rebuild destination {abs_db} resides inside authoritative source directory {cur_anc}"
                )
        except OSError:
            pass
        if cur_anc.parent == cur_anc:
            break
        cur_anc = cur_anc.parent

    for cand in dst_candidates:
        if cand in src_files or cand in src_dirs:
            raise IndexFileSecurityError(
                f"rebuild destination/sidecar {cand} overlaps authoritative input source"
            )
        try:
            st_c = os.lstat(cand)
        except OSError:
            continue
        cid = (st_c.st_dev, st_c.st_ino)
        if cid in src_file_inos or cid in src_dir_inos:
            raise IndexFileSecurityError(
                f"rebuild destination/sidecar {cand} shares inode with authoritative input source"
            )


# ---------------------------------------------------------------------------
# Bounded-memory streaming JSONL / spool / sink verification
# ---------------------------------------------------------------------------

def _iter_bounded_fd_lines(
    fd: int,
    name: str,
    *,
    max_bytes_to_read: int,
    max_line_bytes: int = audit_log.MAX_LINE_BYTES,
) -> Iterator[tuple[int, bytes, int]]:
    """Stream `(lineno, line_bytes_without_nl, end_offset)` strictly from `[0, max_bytes_to_read)`.

    Uses O(1) memory (~128 KiB buffer) regardless of file size and never reads
    past `max_bytes_to_read`, so concurrent `O_APPEND` writes do not perturb a
    captured snapshot.
    """
    os.lseek(fd, 0, os.SEEK_SET)
    buf = bytearray()
    total_read = 0
    pos = 0
    lineno = 0

    while total_read < max_bytes_to_read:
        want = min(65536, max_bytes_to_read - total_read)
        chunk = os.read(fd, want)
        if not chunk:
            raise IndexVerificationError(
                f"{name} truncated during streaming read (expected {max_bytes_to_read} bytes, got {total_read})"
            )
        total_read += len(chunk)
        buf.extend(chunk)

        start = 0
        while True:
            nl = buf.find(b"\n", start)
            if nl == -1:
                break
            line = bytes(buf[start:nl])
            lineno += 1
            pos += (nl - start) + 1
            start = nl + 1
            if len(line) > max_line_bytes:
                raise IndexVerificationError(f"{name}:{lineno} exceeds {max_line_bytes} bytes")
            if not line:
                raise IndexVerificationError(f"blank line at {name}:{lineno}")
            yield (lineno, line, pos)

        if start > 0:
            del buf[:start]
        if len(buf) > max_line_bytes + 1:
            raise IndexVerificationError(f"{name}:{lineno + 1} exceeds {max_line_bytes} bytes")

    if buf:
        raise IndexVerificationError(
            f"unterminated trailing line at {name}:{lineno + 1} (possible partial write)"
        )


def _count_nonempty_lines_bounded(fd: int, name: str, max_bytes_to_read: int) -> int:
    """Count non-empty lines strictly within `[0, max_bytes_to_read)` in O(1) memory."""
    os.lseek(fd, 0, os.SEEK_SET)
    count = 0
    total_read = 0
    saw_data = False
    while total_read < max_bytes_to_read:
        chunk = os.read(fd, min(65536, max_bytes_to_read - total_read))
        if not chunk:
            raise IndexVerificationError(f"{name} truncated during quarantine line count")
        total_read += len(chunk)
        parts = chunk.split(b"\n")
        for part in parts[:-1]:
            if part or saw_data:
                count += 1
            saw_data = False
        if parts[-1]:
            saw_data = True
    if saw_data:
        count += 1
    return count


def _validate_cursor_metadata(
    cursor_obj: dict[str, Any],
    *,
    expected_host: str | None,
    expected_src: str | None,
) -> tuple[str, str]:
    """Validate every spool `cursor.json` watermark field (matching `audit_log.py:1486-1511`)."""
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

    for key in ("local_seq", "acked_seq"):
        val = cursor_obj.get(key)
        if not _is_exact_int(val) or val < 0 or val > audit_log.MAX_SAFE_INT:
            raise IndexVerificationError(f"cursor.json invalid {key}")
    for key in ("local_h", "acked_h"):
        val = cursor_obj.get(key)
        if not isinstance(val, str) or not audit_log.SHA256_RE.match(val):
            raise IndexVerificationError(f"cursor.json invalid {key}")
    for key in ("local_offset", "acked_offset"):
        if key in cursor_obj:
            val = cursor_obj[key]
            if not _is_exact_int(val) or val < 0 or val > audit_log.MAX_SAFE_INT:
                raise IndexVerificationError(f"cursor.json invalid {key}")

    local_seq = cursor_obj["local_seq"]
    acked_seq = cursor_obj["acked_seq"]
    if acked_seq > local_seq:
        raise IndexVerificationError("cursor.json acked_seq exceeds local_seq")
    if "local_offset" in cursor_obj and "acked_offset" in cursor_obj:
        if cursor_obj["acked_offset"] > cursor_obj["local_offset"]:
            raise IndexVerificationError("cursor.json acked_offset exceeds local_offset")

    if local_seq == 0:
        if cursor_obj["local_h"] != audit_log.GENESIS_PREV:
            raise IndexVerificationError("cursor.json local_seq 0 must use genesis hash")
        if cursor_obj.get("local_offset", 0) != 0:
            raise IndexVerificationError("cursor.json local_seq 0 must have local_offset 0")
    else:
        if cursor_obj["local_h"] == audit_log.GENESIS_PREV:
            raise IndexVerificationError("cursor.json positive local_seq cannot use genesis hash")
        if "local_offset" in cursor_obj and cursor_obj["local_offset"] == 0:
            raise IndexVerificationError("cursor.json positive local_seq cannot have local_offset 0")

    if acked_seq == 0:
        if cursor_obj["acked_h"] != audit_log.GENESIS_PREV:
            raise IndexVerificationError("cursor.json acked_seq 0 must use genesis hash")
        if cursor_obj.get("acked_offset", 0) != 0:
            raise IndexVerificationError("cursor.json acked_seq 0 must have acked_offset 0")
    else:
        if cursor_obj["acked_h"] == audit_log.GENESIS_PREV:
            raise IndexVerificationError("cursor.json positive acked_seq cannot use genesis hash")
        if "acked_offset" in cursor_obj and cursor_obj["acked_offset"] == 0:
            raise IndexVerificationError("cursor.json positive acked_seq cannot have acked_offset 0")

    return c_host, c_src


def _validate_sink_state_metadata(
    st_obj: dict[str, Any],
    *,
    expected_host: str | None,
    expected_src: str | None,
) -> tuple[str, str]:
    """Validate every sink `state.json` watermark field (including `last_seq == 0` genesis hash)."""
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

    st_seq = st_obj.get("last_seq")
    if not _is_exact_int(st_seq) or st_seq < 0 or st_seq > audit_log.MAX_SAFE_INT:
        raise IndexVerificationError("sink state.json invalid last_seq")
    st_h = st_obj.get("last_h")
    if not isinstance(st_h, str) or not audit_log.SHA256_RE.match(st_h):
        raise IndexVerificationError("sink state.json invalid last_h")
    if st_seq == 0 and st_h != audit_log.GENESIS_PREV:
        raise IndexVerificationError("sink state.json last_seq 0 must use genesis hash")
    if st_seq > 0 and st_h == audit_log.GENESIS_PREV:
        raise IndexVerificationError("sink state.json positive last_seq cannot use genesis hash")
    return s_host, s_src


def _iter_verified_jsonl_file(
    path: Path,
    *,
    expected_host: str | None = None,
    expected_src: str | None = None,
    meta_out: _StreamMeta | None = None,
) -> Iterator[tuple[dict[str, Any], bytes]]:
    """Stream-verify a single audit JSONL file across all 5 `append-ledger/v1` layers in O(1) RAM."""
    if expected_host is not None:
        _validate_host(expected_host, field="expected_host")
    if expected_src is not None:
        _validate_src(expected_src, field="expected_src")

    abs_p = _normalize_abs_path(path)
    meta = meta_out if meta_out is not None else _StreamMeta()
    pinned_host = expected_host
    pinned_src = expected_src
    expected_seq = 1
    expected_prev = audit_log.GENESIS_PREV

    try:
        with audit_log._open_dir_fd(abs_p.parent, require_private=False) as dfd:
            fd, _ = audit_log._open_regular_in_dir(dfd, abs_p.name, os.O_RDONLY)
            try:
                snap_size = os.fstat(fd).st_size
                for lineno, line, _ in _iter_bounded_fd_lines(
                    fd, abs_p.name, max_bytes_to_read=snap_size
                ):
                    obj = audit_log.strict_json_loads(line)
                    audit_log.validate_envelope(
                        obj,
                        expected_host=pinned_host,
                        expected_src=pinned_src,
                        verify_hash=True,
                    )
                    canonical = audit_log.jcs_dumps(obj)
                    if line != canonical:
                        raise IndexVerificationError(
                            f"non-canonical JCS bytes at {abs_p.name}:{lineno}"
                        )
                    if pinned_host is None:
                        pinned_host = obj["host"]
                    if pinned_src is None:
                        pinned_src = obj["src"]
                    if obj["seq"] != expected_seq:
                        raise IndexVerificationError(
                            f"chain verification failed (CHAIN_SEQ_GAP at seq={obj['seq']}): expected seq {expected_seq}"
                        )
                    if not audit_log._safe_digest_equal(obj["prev"], expected_prev):
                        raise IndexVerificationError(
                            f"chain verification failed (CHAIN_PREV_MISMATCH at seq={obj['seq']}): prev hash mismatch"
                        )
                    expected_seq += 1
                    expected_prev = obj["h"]
                    if meta.first_seq == 0:
                        meta.first_seq = obj["seq"]
                    meta.last_seq = obj["seq"]
                    meta.tip_h = obj["h"]
                    meta.last_ts = obj["ts"]
                    meta.boot_id = obj["boot_id"]
                    meta.event_count += 1
                    yield (obj, line)
            finally:
                os.close(fd)
    except audit_log.AuditFileSecurityError as exc:
        raise IndexFileSecurityError(str(exc)) from exc
    except (IndexVerificationError, IndexFileSecurityError):
        raise
    except FileNotFoundError as exc:
        raise IndexVerificationError(f"audit JSONL file not found: {abs_p}") from exc
    except (audit_log.AuditError, OSError) as exc:
        raise IndexVerificationError(f"audit JSONL verification failed ({abs_p.name}): {exc}") from exc

    if meta.event_count == 0 and (pinned_host is None or pinned_src is None):
        raise IndexVerificationError(f"empty audit JSONL stream with unknown host/src: {abs_p}")
    meta.host = pinned_host
    meta.src = pinned_src


def _iter_verified_spool_dir(
    spool_dir: Path,
    *,
    expected_host: str | None = None,
    expected_src: str | None = None,
    meta_out: _StreamMeta | None = None,
    _after_lock_release_hook: Callable[[], None] | None = None,
) -> Iterator[tuple[dict[str, Any], bytes]]:
    """Capture spool cursor + byte-length snapshot under a short shared lock, then stream-verify unlocked."""
    if expected_host is not None:
        _validate_host(expected_host, field="expected_host")
    if expected_src is not None:
        _validate_src(expected_src, field="expected_src")

    abs_dir = _normalize_abs_path(spool_dir)
    meta = meta_out if meta_out is not None else _StreamMeta()
    cursor_obj: dict[str, Any] | None = None
    log_fd: int | None = None
    snapshot_size = 0
    pinned_host = expected_host
    pinned_src = expected_src

    try:
        with audit_log._open_dir_fd(abs_dir, require_private=False) as dfd:
            # SHORT LOCK PHASE: read small cursor.json + capture open fd & snapshot size ONLY.
            with audit_log._shared_lock_if_present(dfd, ".spool.lock"):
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
                    pinned_host, pinned_src = _validate_cursor_metadata(
                        cursor_obj, expected_host=pinned_host, expected_src=pinned_src
                    )

                try:
                    log_fd, _ = audit_log._open_regular_in_dir(dfd, "audit.jsonl", os.O_RDONLY)
                except FileNotFoundError:
                    log_fd = None
                else:
                    snapshot_size = os.fstat(log_fd).st_size
    except audit_log.AuditFileSecurityError as exc:
        if log_fd is not None:
            os.close(log_fd)
        raise IndexFileSecurityError(str(exc)) from exc
    except (IndexVerificationError, IndexFileSecurityError):
        if log_fd is not None:
            os.close(log_fd)
        raise
    except FileNotFoundError as exc:
        if log_fd is not None:
            os.close(log_fd)
        raise IndexVerificationError(f"spool directory not found: {abs_dir}") from exc
    except (audit_log.AuditError, OSError) as exc:
        if log_fd is not None:
            os.close(log_fd)
        raise IndexVerificationError(f"spool verification failed ({abs_dir}): {exc}") from exc

    # UNLOCKED STREAMING VERIFICATION PHASE (concurrent AuditSpool.append is unblocked).
    try:
        if _after_lock_release_hook is not None:
            _after_lock_release_hook()

        if log_fd is None:
            if cursor_obj is not None and cursor_obj["local_seq"] > 0:
                raise IndexVerificationError(
                    f"spool audit.jsonl missing while cursor expects local_seq={cursor_obj['local_seq']}"
                )
            if pinned_host is None or pinned_src is None:
                raise IndexVerificationError(f"empty spool with unknown host/src: {abs_dir}")
            meta.host = pinned_host
            meta.src = pinned_src
            return

        if cursor_obj is not None and "local_offset" in cursor_obj:
            if snapshot_size < cursor_obj["local_offset"]:
                raise IndexVerificationError(
                    f"spool audit.jsonl truncated: size={snapshot_size} < cursor local_offset={cursor_obj['local_offset']}"
                )

        expected_seq = 1
        expected_prev = audit_log.GENESIS_PREV
        matched_local = cursor_obj is None or cursor_obj["local_seq"] == 0
        matched_acked = cursor_obj is None or cursor_obj["acked_seq"] == 0

        for lineno, line, end_off in _iter_bounded_fd_lines(
            log_fd, "audit.jsonl", max_bytes_to_read=snapshot_size
        ):
            obj = audit_log.strict_json_loads(line)
            audit_log.validate_envelope(
                obj,
                expected_host=pinned_host,
                expected_src=pinned_src,
                verify_hash=True,
            )
            canonical = audit_log.jcs_dumps(obj)
            if line != canonical:
                raise IndexVerificationError(f"non-canonical JCS bytes at audit.jsonl:{lineno}")
            if pinned_host is None:
                pinned_host = obj["host"]
            if pinned_src is None:
                pinned_src = obj["src"]
            if obj["seq"] != expected_seq:
                raise IndexVerificationError(
                    f"spool chain verification failed (CHAIN_SEQ_GAP at seq={obj['seq']}): expected seq {expected_seq}"
                )
            if not audit_log._safe_digest_equal(obj["prev"], expected_prev):
                raise IndexVerificationError(
                    f"spool chain verification failed (CHAIN_PREV_MISMATCH at seq={obj['seq']}): prev hash mismatch"
                )
            if cursor_obj is not None:
                if obj["seq"] == cursor_obj["local_seq"]:
                    if not audit_log._safe_digest_equal(obj["h"], cursor_obj["local_h"]):
                        raise IndexVerificationError(
                            f"spool audit.jsonl hash mismatch at cursor local_seq={cursor_obj['local_seq']}"
                        )
                    if "local_offset" in cursor_obj and end_off != cursor_obj["local_offset"]:
                        raise IndexVerificationError(
                            f"spool audit.jsonl offset mismatch at cursor local_seq={cursor_obj['local_seq']}"
                        )
                    matched_local = True
                if obj["seq"] == cursor_obj["acked_seq"]:
                    if not audit_log._safe_digest_equal(obj["h"], cursor_obj["acked_h"]):
                        raise IndexVerificationError(
                            f"spool audit.jsonl hash mismatch at cursor acked_seq={cursor_obj['acked_seq']}"
                        )
                    if "acked_offset" in cursor_obj and end_off != cursor_obj["acked_offset"]:
                        raise IndexVerificationError(
                            f"spool audit.jsonl offset mismatch at cursor acked_seq={cursor_obj['acked_seq']}"
                        )
                    matched_acked = True
            expected_seq += 1
            expected_prev = obj["h"]
            if meta.first_seq == 0:
                meta.first_seq = obj["seq"]
            meta.last_seq = obj["seq"]
            meta.tip_h = obj["h"]
            meta.last_ts = obj["ts"]
            meta.boot_id = obj["boot_id"]
            meta.event_count += 1
            yield (obj, line)

        if cursor_obj is not None:
            actual_max = expected_seq - 1
            if actual_max < cursor_obj["local_seq"]:
                raise IndexVerificationError(
                    f"spool audit.jsonl truncated: max_seq={actual_max} < cursor local_seq={cursor_obj['local_seq']}"
                )
            if not matched_local:
                raise IndexVerificationError(
                    f"spool audit.jsonl missing cursor local_seq={cursor_obj['local_seq']}"
                )
            if not matched_acked:
                raise IndexVerificationError(
                    f"spool audit.jsonl missing cursor acked_seq={cursor_obj['acked_seq']}"
                )

        if meta.event_count == 0 and (pinned_host is None or pinned_src is None):
            raise IndexVerificationError(f"empty spool with unknown host/src: {abs_dir}")
        meta.host = pinned_host
        meta.src = pinned_src
    except audit_log.AuditFileSecurityError as exc:
        raise IndexFileSecurityError(str(exc)) from exc
    except (IndexVerificationError, IndexFileSecurityError):
        raise
    except (audit_log.AuditError, OSError) as exc:
        raise IndexVerificationError(f"spool verification failed ({abs_dir}): {exc}") from exc
    finally:
        if log_fd is not None:
            os.close(log_fd)


def _read_and_verify_partial_pin_in_dir(
    rp_dfd: int,
    name: str,
    expected_key: tuple[str, int],
    legacy_for_day: Mapping[int, tuple[str, int]],
) -> tuple[str, int]:
    """Read and validate one atomic `recovered_partials/` pin file without retaining others."""
    try:
        raw = audit_log._read_small_regular_in_dir(rp_dfd, name, max_bytes=4096)
        key, val = audit_log._parse_recovered_partial_item(
            audit_log.strict_json_loads(raw.rstrip(b"\n"))
        )
    except audit_log.AuditValidationError as exc:
        raise IndexVerificationError(
            f"{audit_log.RECOVERED_PARTIALS_DIR}/{name} corrupt: {exc}"
        ) from exc
    if key != expected_key:
        raise IndexVerificationError(
            f"{audit_log.RECOVERED_PARTIALS_DIR}/{name} disagrees with payload key {key[0]}:{key[1]}"
        )
    legacy_val = legacy_for_day.get(key[1])
    if legacy_val is not None and legacy_val != val:
        raise IndexVerificationError(
            f"conflicting recovered_partials pin for {key[0]}:{key[1]}"
        )
    return val


def _iter_verified_sink_stream_dir(
    stream_dir: Path,
    *,
    expected_host: str | None = None,
    expected_src: str | None = None,
    fail_on_quarantine: bool = False,
    meta_out: _StreamMeta | None = None,
    _after_lock_release_hook: Callable[[], None] | None = None,
) -> Iterator[tuple[dict[str, Any], bytes]]:
    """Capture sink metadata and append-only day-file bounds under a short shared lock, then stream-verify."""
    if expected_host is not None:
        _validate_host(expected_host, field="expected_host")
    if expected_src is not None:
        _validate_src(expected_src, field="expected_src")

    abs_dir = _normalize_abs_path(stream_dir)
    meta = meta_out if meta_out is not None else _StreamMeta()
    pinned_host = expected_host
    pinned_src = expected_src
    st_obj: dict[str, Any] | None = None
    legacy_partials_by_day: dict[str, dict[int, tuple[str, int]]] = {}
    quarantine_snap: tuple[int, int, int] | None = None
    day_snaps: list[tuple[str, int, int, int]] = []

    try:
        with audit_log._open_dir_fd(abs_dir, require_private=False) as sdfd:
            # SHORT LOCK PHASE: read bounded state.json (<= 64 KiB) and lstat day/quarantine bounds ONLY.
            # Zero recovered_partials/ or event-file content I/O runs under `.sink.lock`.
            with audit_log._shared_lock_if_present(sdfd, ".sink.lock"):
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
                    pinned_host, pinned_src = _validate_sink_state_metadata(
                        st_obj, expected_host=pinned_host, expected_src=pinned_src
                    )
                    if st_obj.get("recovered_partials") is not None:
                        raw_list = st_obj["recovered_partials"]
                        if not isinstance(raw_list, list):
                            raise IndexVerificationError("sink state.json invalid recovered_partials")
                        for item in raw_list:
                            (p_day, p_line), p_val = audit_log._parse_recovered_partial_item(item)
                            day_map = legacy_partials_by_day.setdefault(p_day, {})
                            if p_line in day_map and day_map[p_line] != p_val:
                                raise IndexVerificationError(
                                    f"conflicting recovered_partials pin for {p_day}:{p_line}"
                                )
                            day_map[p_line] = p_val

                try:
                    q_st = os.lstat("quarantine.jsonl", dir_fd=sdfd)
                except FileNotFoundError:
                    quarantine_snap = None
                else:
                    if stat.S_ISLNK(q_st.st_mode) or not stat.S_ISREG(q_st.st_mode):
                        raise IndexFileSecurityError("refusing non-regular or symlinked quarantine.jsonl")
                    quarantine_snap = (q_st.st_dev, q_st.st_ino, q_st.st_size)

                for day_name in audit_log._iter_sink_day_names(sdfd):
                    d_st = os.lstat(day_name, dir_fd=sdfd)
                    if stat.S_ISLNK(d_st.st_mode) or not stat.S_ISREG(d_st.st_mode):
                        raise IndexFileSecurityError(f"sink daily log is symlink or non-regular: {day_name}")
                    day_snaps.append((day_name, d_st.st_dev, d_st.st_ino, d_st.st_size))

            # UNLOCKED STREAMING VERIFICATION PHASE (reopening each day file and reading pins lazily).
            if _after_lock_release_hook is not None:
                _after_lock_release_hook()

            quarantine_count = 0
            if quarantine_snap is not None:
                q_dev, q_ino, q_size = quarantine_snap
                q_fd, _ = audit_log._open_regular_in_dir(sdfd, "quarantine.jsonl", os.O_RDONLY)
                try:
                    q_fstat = os.fstat(q_fd)
                    if (q_fstat.st_dev, q_fstat.st_ino) != (q_dev, q_ino) or q_fstat.st_size < q_size:
                        raise IndexVerificationError("sink quarantine.jsonl changed unexpectedly during verification")
                    quarantine_count = _count_nonempty_lines_bounded(q_fd, "quarantine.jsonl", q_size)
                finally:
                    os.close(q_fd)
            meta.quarantine_count = quarantine_count
            if fail_on_quarantine and quarantine_count > 0:
                raise IndexVerificationError(
                    f"sink stream has {quarantine_count} quarantined record(s)"
                )

            day_snap_names = {d[0] for d in day_snaps}
            pin_files_by_day: dict[str, list[tuple[int, str]]] = {}
            rp_dfd = audit_log._open_child_dir_fd(
                sdfd, audit_log.RECOVERED_PARTIALS_DIR, create=False, require_private=False
            )
            try:
                if rp_dfd is not None:
                    for name in os.listdir(rp_dfd):
                        is_tmp = bool(audit_log.RECOVERED_PARTIAL_TMP_RE.match(name))
                        try:
                            st_pin = os.lstat(name, dir_fd=rp_dfd)
                        except FileNotFoundError:
                            if is_tmp:
                                continue
                            raise
                        if stat.S_ISLNK(st_pin.st_mode) or not stat.S_ISREG(st_pin.st_mode):
                            raise IndexFileSecurityError(
                                f"{audit_log.RECOVERED_PARTIALS_DIR}/{name} is symlink or non-regular"
                            )
                        if is_tmp:
                            continue
                        m_pin = audit_log.RECOVERED_PARTIAL_FILE_RE.match(name)
                        if not m_pin:
                            raise IndexVerificationError(
                                f"unexpected file in {audit_log.RECOVERED_PARTIALS_DIR}: {name}"
                            )
                        p_day = m_pin.group(1)
                        p_line = int(m_pin.group(2))
                        if p_day in day_snap_names:
                            pin_files_by_day.setdefault(p_day, []).append((p_line, name))
                        else:
                            # Validate off-snapshot pin immediately in O(1) memory and discard.
                            _read_and_verify_partial_pin_in_dir(
                                rp_dfd,
                                name,
                                (p_day, p_line),
                                legacy_partials_by_day.get(p_day, {}),
                            )

                expected_seq = 1
                expected_prev = audit_log.GENESIS_PREV
                matched_state = st_obj is None or st_obj["last_seq"] == 0

                for day_name, exp_dev, exp_ino, snap_size in day_snaps:
                    day_legacy = legacy_partials_by_day.pop(day_name, {})
                    day_pin_files = pin_files_by_day.pop(day_name, [])
                    day_pin_files.sort(key=lambda item: item[0])
                    pin_idx = 0
                    dfd_file, _ = audit_log._open_regular_in_dir(sdfd, day_name, os.O_RDONLY)
                    try:
                        fst = os.fstat(dfd_file)
                        if (fst.st_dev, fst.st_ino) != (exp_dev, exp_ino) or fst.st_size < snap_size:
                            raise IndexVerificationError(
                                f"sink daily log {day_name} changed or truncated during verification"
                            )
                        for lineno, line, _ in _iter_bounded_fd_lines(
                            dfd_file, day_name, max_bytes_to_read=snap_size
                        ):
                            partial_spec: tuple[str, int] | None = day_legacy.get(lineno)
                            while pin_idx < len(day_pin_files) and day_pin_files[pin_idx][0] < lineno:
                                p_line_skip, p_name_skip = day_pin_files[pin_idx]
                                assert rp_dfd is not None
                                _read_and_verify_partial_pin_in_dir(
                                    rp_dfd, p_name_skip, (day_name, p_line_skip), day_legacy
                                )
                                pin_idx += 1
                            if pin_idx < len(day_pin_files) and day_pin_files[pin_idx][0] == lineno:
                                p_line_cur, p_name_cur = day_pin_files[pin_idx]
                                assert rp_dfd is not None
                                pin_val = _read_and_verify_partial_pin_in_dir(
                                    rp_dfd, p_name_cur, (day_name, p_line_cur), day_legacy
                                )
                                partial_spec = pin_val
                                pin_idx += 1
                            if partial_spec is not None:
                                exp_sha, exp_len = partial_spec
                                act_sha = _sha256_prefixed(line)
                                if len(line) != exp_len or not audit_log._safe_digest_equal(act_sha, exp_sha):
                                    raise IndexVerificationError(
                                        f"sink recovered partial line at {day_name}:{lineno} was modified"
                                    )
                                continue
                            obj = audit_log.strict_json_loads(line)
                            audit_log.validate_envelope(
                                obj,
                                expected_host=pinned_host,
                                expected_src=pinned_src,
                                verify_hash=True,
                            )
                            canonical = audit_log.jcs_dumps(obj)
                            if line != canonical:
                                raise IndexVerificationError(
                                    f"non-canonical JCS bytes at {day_name}:{lineno}"
                                )
                            if pinned_host is None:
                                pinned_host = obj["host"]
                            if pinned_src is None:
                                pinned_src = obj["src"]
                            if obj["seq"] != expected_seq:
                                raise IndexVerificationError(
                                    f"sink chain verification failed (CHAIN_SEQ_GAP at seq={obj['seq']}): expected seq {expected_seq}"
                                )
                            if not audit_log._safe_digest_equal(obj["prev"], expected_prev):
                                raise IndexVerificationError(
                                    f"sink chain verification failed (CHAIN_PREV_MISMATCH at seq={obj['seq']}): prev hash mismatch"
                                )
                            if st_obj is not None and obj["seq"] == st_obj["last_seq"]:
                                if not audit_log._safe_digest_equal(obj["h"], st_obj["last_h"]):
                                    raise IndexVerificationError(
                                        f"sink state.json hash disagrees with committed seq {st_obj['last_seq']}"
                                    )
                                matched_state = True
                            expected_seq += 1
                            expected_prev = obj["h"]
                            if meta.first_seq == 0:
                                meta.first_seq = obj["seq"]
                            meta.last_seq = obj["seq"]
                            meta.tip_h = obj["h"]
                            meta.last_ts = obj["ts"]
                            meta.boot_id = obj["boot_id"]
                            meta.event_count += 1
                            yield (obj, line)
                    finally:
                        os.close(dfd_file)
                    # Validate any remaining pins for this day (e.g., lines beyond snapshot) in O(1) memory.
                    while pin_idx < len(day_pin_files):
                        p_line_rem, p_name_rem = day_pin_files[pin_idx]
                        assert rp_dfd is not None
                        _read_and_verify_partial_pin_in_dir(
                            rp_dfd, p_name_rem, (day_name, p_line_rem), day_legacy
                        )
                        pin_idx += 1
            finally:
                if rp_dfd is not None:
                    os.close(rp_dfd)

            if st_obj is not None:
                committed_max = expected_seq - 1
                if committed_max < st_obj["last_seq"]:
                    raise IndexVerificationError(
                        f"sink committed log truncated: seq={committed_max} < state last_seq={st_obj['last_seq']}"
                    )
                if not matched_state:
                    raise IndexVerificationError(
                        f"sink state.json hash disagrees with committed seq {st_obj['last_seq']}"
                    )

            if meta.event_count == 0 and (pinned_host is None or pinned_src is None):
                raise IndexVerificationError(f"empty sink stream with unknown host/src: {abs_dir}")
            meta.host = pinned_host
            meta.src = pinned_src
    except audit_log.AuditFileSecurityError as exc:
        raise IndexFileSecurityError(str(exc)) from exc
    except (IndexVerificationError, IndexFileSecurityError):
        raise
    except FileNotFoundError as exc:
        raise IndexVerificationError(f"sink stream directory not found: {abs_dir}") from exc
    except (audit_log.AuditError, OSError) as exc:
        raise IndexVerificationError(f"sink stream verification failed ({abs_dir}): {exc}") from exc


def verify_jsonl_file(
    path: Path,
    *,
    expected_host: str | None = None,
    expected_src: str | None = None,
) -> tuple[str, str, list[tuple[dict[str, Any], bytes]]]:
    """Verify a single audit JSONL file against all 5 `append-ledger/v1` layers."""
    meta = _StreamMeta()
    records = list(
        _iter_verified_jsonl_file(
            path, expected_host=expected_host, expected_src=expected_src, meta_out=meta
        )
    )
    assert meta.host is not None and meta.src is not None
    return meta.host, meta.src, records


def verify_spool_dir(
    spool_dir: Path,
    *,
    expected_host: str | None = None,
    expected_src: str | None = None,
) -> tuple[str, str, list[tuple[dict[str, Any], bytes]]]:
    """Verify a local `AuditSpool` directory (`audit.jsonl` + optional `cursor.json`)."""
    meta = _StreamMeta()
    records = list(
        _iter_verified_spool_dir(
            spool_dir, expected_host=expected_host, expected_src=expected_src, meta_out=meta
        )
    )
    assert meta.host is not None and meta.src is not None
    return meta.host, meta.src, records


def verify_sink_stream_dir(
    stream_dir: Path,
    *,
    expected_host: str | None = None,
    expected_src: str | None = None,
    fail_on_quarantine: bool = False,
) -> tuple[str, str, list[tuple[dict[str, Any], bytes]], int]:
    """Verify an append-only sink stream directory (`<sink_root>/<host>/<src>/`)."""
    meta = _StreamMeta()
    records = list(
        _iter_verified_sink_stream_dir(
            stream_dir,
            expected_host=expected_host,
            expected_src=expected_src,
            fail_on_quarantine=fail_on_quarantine,
            meta_out=meta,
        )
    )
    assert meta.host is not None and meta.src is not None
    return meta.host, meta.src, records, meta.quarantine_count


def discover_fleet_sink_streams(sink_root: Path) -> list[tuple[str, str, Path]]:
    """Safely discover `<sink_root>/<host>/<src>` directories without following symlinks."""
    abs_root = _normalize_abs_path(sink_root)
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
# Approval-record witness and report-row validators (frozen v11 contract)
# ---------------------------------------------------------------------------

def _parse_and_validate_approval_witness(
    record_input: bytes | str | Mapping[str, Any],
    *,
    expected_target_key_id: str | None = None,
) -> dict[str, Any]:
    """Strictly validate an approval-record document against frozen `schema/approval-record.schema.json` (v11).

    Extracts its digest-correlation witness tuple (`decision_sha256 = sha256(jcs(record))`).
    Never stores or trusts `refused` prose annotations, and explicitly marks
    `signature_verified = False` (Stage 7 performs schema + digest correlation and
    optional target-key binding, not Ed25519 signature or trust-root verification).
    """
    if expected_target_key_id is not None:
        _validate_key_id(expected_target_key_id, field="expected_target_key_id")

    if isinstance(record_input, (bytes, str)):
        try:
            obj = audit_log.strict_json_loads(record_input)
        except audit_log.AuditError as exc:
            raise IndexVerificationError(f"invalid approval record JSON: {exc}") from exc
    elif isinstance(record_input, Mapping):
        obj = dict(record_input)
    else:
        raise IndexVerificationError("approval record must be bytes, str, or mapping")

    if not isinstance(obj, dict):
        raise IndexVerificationError("approval record root must be a JSON object")

    _check_nfc_tree(obj, "approval")

    schema_version = obj.get("schema_version")
    if not _is_exact_int(schema_version) or schema_version != APPROVAL_SCHEMA_VERSION:
        raise IndexVerificationError(
            f"approval.schema_version must be {APPROVAL_SCHEMA_VERSION}, got {schema_version!r}"
        )

    record_kind = obj.get("record_kind")
    if not isinstance(record_kind, str) or record_kind not in VALID_WITNESS_KINDS:
        raise IndexVerificationError(
            f"approval witness requires record_kind in {sorted(VALID_WITNESS_KINDS)}, got {record_kind!r}"
        )

    sig_alg = obj.get("sig_alg")
    if not isinstance(sig_alg, str) or sig_alg not in APPROVAL_SIG_ALGS:
        raise IndexVerificationError(
            f"approval.sig_alg must be one of {sorted(APPROVAL_SIG_ALGS)}, got {sig_alg!r}"
        )

    signature = obj.get("signature")
    if not isinstance(signature, str) or len(signature) < 1:
        raise IndexVerificationError("approval.signature must be a non-empty string")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in signature):
        raise IndexVerificationError("approval.signature must not contain control characters")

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

    if not signer_key_id.startswith(f"{sig_alg}:"):
        raise IndexVerificationError("approval.signer key type does not match approval.sig_alg")
    if signer_key_id == target_key_id:
        raise IndexVerificationError("approval.signer must not equal target host key")

    if expected_target_key_id is not None and target_key_id != expected_target_key_id:
        raise IndexVerificationError("approval record target key_id does not match expected host key")

    actual_keys = set(obj.keys())
    baseline_sha256: str | None = None
    briefing_sha256: str | None = None
    grant_id: str | None = None

    if record_kind == "per-change":
        extra = actual_keys - _APPROVAL_PER_CHANGE_ALLOWED
        if extra:
            raise IndexVerificationError(
                f"per-change approval record contains disallowed field(s): {sorted(extra)}"
            )
        missing = _APPROVAL_PER_CHANGE_REQUIRED - actual_keys
        if missing:
            raise IndexVerificationError(
                f"per-change approval record missing required field(s): {sorted(missing)}"
            )

        nonce = obj["nonce"]
        if not isinstance(nonce, str) or not NONCE_RE.match(nonce):
            raise IndexVerificationError("per-change approval.nonce must be 22..128 printable ASCII chars")

        approval_seq = obj["approval_seq"]
        if not _is_exact_int(approval_seq) or approval_seq < 0 or approval_seq > audit_log.MAX_SAFE_INT:
            raise IndexVerificationError("per-change approval.approval_seq must be an exact integer in [0, 2^53-1]")

        try:
            verdict = audit_log._require_enum(
                obj["verdict"], VALID_CONSENT_VERDICTS, "approval.verdict"
            )
        except audit_log.AuditError as exc:
            raise IndexVerificationError(str(exc)) from exc

        if "baseline_sha256" in obj:
            try:
                baseline_sha256 = audit_log._require_regex(
                    obj["baseline_sha256"], audit_log.SHA256_RE, "approval.baseline_sha256"
                )
            except audit_log.AuditError as exc:
                raise IndexVerificationError(str(exc)) from exc

        if "briefing_sha256" in obj:
            try:
                briefing_sha256 = audit_log._require_regex(
                    obj["briefing_sha256"], audit_log.SHA256_RE, "approval.briefing_sha256"
                )
            except audit_log.AuditError as exc:
                raise IndexVerificationError(str(exc)) from exc
        elif verdict == "accept" and ceremony_class in ("privileged", "baseline"):
            raise IndexVerificationError(
                f"per-change {ceremony_class} accept requires briefing_sha256 (schema v11 O-2)"
            )

        if verdict == "reject":
            if "refused" not in obj:
                raise IndexVerificationError("per-change reject requires non-empty refused annotation array")
            refused = obj["refused"]
            if not isinstance(refused, list) or len(refused) < 1 or not all(isinstance(x, str) for x in refused):
                raise IndexVerificationError("per-change approval.refused must be a non-empty array of strings")
        elif "refused" in obj:
            raise IndexVerificationError(
                f"per-change approval with verdict={verdict!r} must not contain refused"
            )
    else:
        extra = actual_keys - _APPROVAL_STANDING_APP_REQUIRED
        if extra:
            raise IndexVerificationError(
                f"standing-application approval record contains disallowed field(s): {sorted(extra)}"
            )
        missing = _APPROVAL_STANDING_APP_REQUIRED - actual_keys
        if missing:
            raise IndexVerificationError(
                f"standing-application approval record missing required field(s): {sorted(missing)}"
            )

        try:
            grant_id = audit_log._require_regex(
                obj["grant_id"], audit_log.GRANT_ID_RE, "approval.grant_id"
            )
            baseline_sha256 = audit_log._require_regex(
                obj["baseline_sha256"], audit_log.SHA256_RE, "approval.baseline_sha256"
            )
        except audit_log.AuditError as exc:
            raise IndexVerificationError(str(exc)) from exc

        generation = obj["generation"]
        if not _is_exact_int(generation) or generation < 1 or generation > audit_log.MAX_SAFE_INT:
            raise IndexVerificationError("standing-application approval.generation must be an exact integer >= 1")

        application_seq = obj["application_seq"]
        if not _is_exact_int(application_seq) or application_seq < 1 or application_seq > audit_log.MAX_SAFE_INT:
            raise IndexVerificationError(
                "standing-application approval.application_seq must be an exact integer >= 1"
            )

        enrollment_nonce = obj["enrollment_nonce"]
        if not isinstance(enrollment_nonce, str) or not NONCE_RE.match(enrollment_nonce):
            raise IndexVerificationError(
                "standing-application approval.enrollment_nonce must be 22..128 printable ASCII chars"
            )

        verdict = "accept"

    try:
        canonical_bytes = audit_log.jcs_dumps(obj)
    except audit_log.AuditError as exc:
        raise IndexVerificationError(f"approval record JCS canonicalization failed: {exc}") from exc

    decision_sha256 = _sha256_prefixed(canonical_bytes)
    return {
        "decision_sha256": decision_sha256,
        "schema_version": schema_version,
        "sig_alg": sig_alg,
        "record_kind": record_kind,
        "target_key_id": target_key_id,
        "signer_key_id": signer_key_id,
        "verdict": verdict,
        "ceremony_class": ceremony_class,
        "grant_id": grant_id,
        "proposed_sha256": proposed_sha256,
        "baseline_sha256": baseline_sha256,
        "briefing_sha256": briefing_sha256,
        "target_key_verified": 1 if expected_target_key_id is not None else 0,
        "signature_verified": 0,
    }


def _validate_report_row(obj: dict[str, Any], *, expected_host: str | None = None) -> tuple[str, dict[str, Any]]:
    """Strictly validate one `domain_coverage` or `device_convergence` row per `schema/report-row.schema.json`."""
    row_type = obj.get("row_type")
    if not isinstance(row_type, str):
        raise IndexVerificationError(f"report row_type must be a string, got {type(row_type).__name__}")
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
# Private ephemeral SQLite staging helper (bounded-memory atomic verification)
# ---------------------------------------------------------------------------

@dataclasses.dataclass(frozen=True)
class _StagingHandle:
    conn: sqlite3.Connection
    verify: Callable[[], None]


@contextlib.contextmanager
def _private_staging_db(parent_dir: Path, prefix: str, schema_sql: str) -> Iterator[_StagingHandle]:
    """Create a private `0600` ephemeral SQLite staging file via `dir_fd` + `O_EXCL`, pin its inode
    with a live read-only FD across its lifetime, run in `PRAGMA journal_mode = OFF` (zero on-disk
    sidecars created), refuse any unexpected sibling sidecars, and unlink only the pinned leaf on exit.
    """
    stage_name = f".{prefix}.stage.{os.getpid()}.{secrets.token_hex(8)}"
    stage_path = parent_dir / stage_name
    conn: sqlite3.Connection | None = None
    stage_id: tuple[int, int] | None = None
    stage_pin_fd: int | None = None
    try:
        with audit_log._open_dir_fd(parent_dir, require_private=True) as dfd:
            st_parent = os.fstat(dfd)
            parent_id = (st_parent.st_dev, st_parent.st_ino)
            try:
                _refuse_orphan_sidecars_in_dir(dfd, stage_name, stage_path)
                stage_pin_fd, st_stage = _create_exclusive_private_file_pinned_in_dir(
                    dfd, stage_name, mode=0o600
                )
                stage_id = (st_stage.st_dev, st_stage.st_ino)
                _refuse_orphan_sidecars_in_dir(dfd, stage_name, stage_path)
                conn = sqlite3.connect(stage_path.as_uri() + "?mode=rw", uri=True, isolation_level=None)
                conn.row_factory = sqlite3.Row

                def _verify_stage() -> None:
                    assert conn is not None and stage_id is not None and stage_pin_fd is not None
                    _verify_pinned_leaf_in_dir(dfd, stage_name, stage_pin_fd, label=stage_name)
                    _verify_connected_db_identity(conn, stage_path, dfd, parent_id, stage_id)
                    _refuse_orphan_sidecars_in_dir(dfd, stage_name, stage_path)

                _verify_stage()
                conn.execute("PRAGMA journal_mode = OFF")
                conn.execute("PRAGMA synchronous = OFF")
                _verify_stage()
                conn.executescript(schema_sql)
                _verify_stage()
                yield _StagingHandle(conn=conn, verify=_verify_stage)
            finally:
                try:
                    if conn is not None:
                        try:
                            conn.close()
                        except Exception:  # noqa: BLE001  Best-effort close during staging cleanup.
                            pass
                    _cleanup_pinned_file_only_in_dir(dfd, stage_name, stage_pin_fd)
                finally:
                    if stage_pin_fd is not None:
                        os.close(stage_pin_fd)
                        stage_pin_fd = None
    except audit_log.AuditFileSecurityError as exc:
        raise IndexFileSecurityError(str(exc)) from exc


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
        create: bool | None = None,
        read_only: bool = False,
        _stream_direct: bool = False,
        _skip_lock: bool = False,
        _keep_pin_fd: bool = False,
        _in_memory_journal: bool = False,
    ) -> None:
        if scope not in VALID_SCOPES:
            raise IndexScopeError(f"scope must be one of {sorted(VALID_SCOPES)}, got {scope!r}")
        if journal_mode not in VALID_JOURNAL_MODES:
            raise IndexScopeError(
                f"journal_mode must be one of {sorted(VALID_JOURNAL_MODES)}, got {journal_mode!r}"
            )
        eff_create = (not read_only) if create is None else bool(create)
        if read_only and eff_create:
            raise IndexScopeError("read_only AuditIndex cannot create a new database")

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

        self.db_path = _ensure_safe_parent_dir(Path(db_path), create_missing=eff_create)
        self.scope = scope
        self.pinned_host = pinned_host
        self.pinned_src = pinned_src
        self.read_only = read_only
        self._journal_mode = journal_mode
        self._in_memory_journal = _in_memory_journal
        self._stream_direct = _stream_direct
        self._in_read_tx = False
        self._lock_fd: int | None = None
        self._pin_fd: int | None = None
        self._db_id: tuple[int, int] | None = None
        self._validated_data_version: int | None = None

        # Pre-flight validation before creating any lock file on `create=False` / existing damaged files.
        existed_preflight = False
        try:
            with audit_log._open_dir_fd(self.db_path.parent, require_private=True) as dfd:
                try:
                    st_pre, hdr_pre = _read_existing_db_header_in_dir(dfd, self.db_path.name)
                except FileNotFoundError:
                    if not eff_create:
                        raise IndexVerificationError(
                            f"SQLite index database not found: {self.db_path}"
                        ) from None
                else:
                    existed_preflight = True
                    if st_pre.st_size == 0:
                        raise IndexVerificationError(
                            f"existing SQLite index file is empty (0 bytes); delete and rebuild: {self.db_path}"
                        )
                    if hdr_pre != SQLITE_HEADER_MAGIC:
                        raise IndexVerificationError(
                            f"existing file is not a valid SQLite audit index (rebuild required): {self.db_path}"
                        )
                    _verify_existing_sidecars_in_dir(dfd, self.db_path.name)
        except audit_log.AuditFileSecurityError as exc:
            raise IndexFileSecurityError(str(exc)) from exc

        held_ex_for_create = False
        if not _skip_lock:
            if eff_create and not existed_preflight:
                fd = _open_db_lock_fd(self.db_path)
                try:
                    fcntl.flock(fd, fcntl.LOCK_EX)
                except BaseException:
                    os.close(fd)
                    raise
                self._lock_fd = fd
                held_ex_for_create = True
            else:
                self._lock_fd = _acquire_shared_db_lock(self.db_path)

        self._conn: sqlite3.Connection | None = None
        try:
            with audit_log._open_dir_fd(self.db_path.parent, require_private=True) as dfd:
                st_parent = os.fstat(dfd)
                parent_id = (st_parent.st_dev, st_parent.st_ino)
                create_pin_fd: int | None = None
                init_succeeded = False
                try:
                    try:
                        st_db, hdr = _read_existing_db_header_in_dir(dfd, self.db_path.name)
                        existed = True
                    except FileNotFoundError:
                        existed = False
                        if not eff_create:
                            raise IndexVerificationError(
                                f"SQLite index database not found: {self.db_path}"
                            ) from None
                        # Refuse unexpected orphan sidecars beside a brand-new DB target.
                        _refuse_orphan_sidecars_in_dir(dfd, self.db_path.name, self.db_path)
                        create_pin_fd, st_db = _create_exclusive_private_file_pinned_in_dir(
                            dfd, self.db_path.name, mode=0o600
                        )
                        audit_log._fsync_dir_fd(dfd)
                        hdr = b""

                    db_id = (st_db.st_dev, st_db.st_ino)
                    self._db_id = db_id
                    if existed:
                        if st_db.st_size == 0:
                            raise IndexVerificationError(
                                f"existing SQLite index file is empty (0 bytes); delete and rebuild: {self.db_path}"
                            )
                        if hdr != SQLITE_HEADER_MAGIC:
                            raise IndexVerificationError(
                                f"existing file is not a valid SQLite audit index (rebuild required): {self.db_path}"
                            )
                        _verify_existing_sidecars_in_dir(dfd, self.db_path.name)
                        uri = self.db_path.as_uri() + ("?mode=ro" if read_only else "?mode=rw")
                    else:
                        _refuse_orphan_sidecars_in_dir(dfd, self.db_path.name, self.db_path)
                        uri = self.db_path.as_uri() + "?mode=rw"

                    conn = sqlite3.connect(uri, uri=True, isolation_level=None, timeout=5.0)
                    conn.row_factory = sqlite3.Row
                    self._conn = conn
                    if create_pin_fd is not None:
                        _verify_pinned_leaf_in_dir(dfd, self.db_path.name, create_pin_fd, label=str(self.db_path))
                    _verify_connected_db_identity(conn, self.db_path, dfd, parent_id, db_id)

                    if existed:
                        self._validate_existing_db()
                        conn.execute("PRAGMA foreign_keys = ON")
                        conn.execute("PRAGMA busy_timeout = 5000")
                        if read_only:
                            conn.execute("PRAGMA query_only = ON")
                        else:
                            cur_jm_row = conn.execute("PRAGMA journal_mode").fetchone()
                            cur_jm = str(cur_jm_row[0]).upper() if cur_jm_row else ""
                            if cur_jm != journal_mode:
                                conn.execute(f"PRAGMA journal_mode = {journal_mode}")
                            conn.execute("PRAGMA synchronous = FULL")
                            _tighten_and_verify_sidecars_in_dir(dfd, self.db_path.name)
                        init_succeeded = True
                    else:
                        conn.execute("PRAGMA foreign_keys = ON")
                        conn.execute("PRAGMA busy_timeout = 5000")
                        _refuse_orphan_sidecars_in_dir(dfd, self.db_path.name, self.db_path)
                        if _in_memory_journal:
                            conn.execute("PRAGMA journal_mode = MEMORY")
                        else:
                            conn.execute(f"PRAGMA journal_mode = {journal_mode}")
                        conn.execute("PRAGMA synchronous = FULL")
                        if _in_memory_journal:
                            _refuse_orphan_sidecars_in_dir(dfd, self.db_path.name, self.db_path)
                        self._initialize_new_db()
                        if _in_memory_journal:
                            _refuse_orphan_sidecars_in_dir(dfd, self.db_path.name, self.db_path)
                        else:
                            _tighten_and_verify_sidecars_in_dir(dfd, self.db_path.name)
                        if _keep_pin_fd and create_pin_fd is not None:
                            self._pin_fd = create_pin_fd
                            create_pin_fd = None
                        init_succeeded = True
                finally:
                    if create_pin_fd is not None:
                        try:
                            if not init_succeeded:
                                if self._conn is not None:
                                    try:
                                        self._conn.close()
                                    finally:
                                        self._conn = None
                                _cleanup_pinned_file_only_in_dir(dfd, self.db_path.name, create_pin_fd)
                        finally:
                            os.close(create_pin_fd)
            if held_ex_for_create and self._lock_fd is not None:
                fcntl.flock(self._lock_fd, fcntl.LOCK_SH)
        except audit_log.AuditFileSecurityError as exc:
            self.close()
            raise IndexFileSecurityError(str(exc)) from exc
        except BaseException:
            self.close()
            raise

    def close(self) -> None:
        try:
            if self._conn is not None:
                try:
                    self._conn.close()
                finally:
                    self._conn = None
        finally:
            try:
                if self._pin_fd is not None:
                    pfd = self._pin_fd
                    self._pin_fd = None
                    os.close(pfd)
            finally:
                if self._lock_fd is not None:
                    fd = self._lock_fd
                    self._lock_fd = None
                    _release_db_lock(fd)

    def __enter__(self) -> AuditIndex:
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    @contextlib.contextmanager
    def _read_snapshot(self) -> Iterator[None]:
        """Execute an outer query, status, or export against one consistent SQLite snapshot."""
        assert self._conn is not None
        if self._in_read_tx or self._conn.in_transaction:
            yield
            return
        self._conn.execute("BEGIN DEFERRED")
        self._in_read_tx = True
        try:
            dv_row = self._conn.execute("PRAGMA data_version").fetchone()
            cur_dv = int(dv_row[0]) if dv_row is not None else None
            if cur_dv is None or cur_dv != self._validated_data_version:
                self._verify_projection_consistency_in_tx()
                self._validated_data_version = cur_dv
            yield
        finally:
            self._in_read_tx = False
            if self._conn.in_transaction:
                self._conn.execute("ROLLBACK")

    def _require_writable(self) -> None:
        if self.read_only:
            raise IndexScopeError("cannot modify a read-only AuditIndex")

    def _refuse_foreign_sidecars_if_in_memory(self) -> None:
        if not self._in_memory_journal:
            return
        try:
            with audit_log._open_dir_fd(self.db_path.parent, require_private=True) as dfd:
                _refuse_orphan_sidecars_in_dir(dfd, self.db_path.name, self.db_path)
        except audit_log.AuditFileSecurityError as exc:
            raise IndexFileSecurityError(str(exc)) from exc

    def _verify_projection_consistency_in_tx(self) -> None:
        """Verify 1:1 row and full typed payload consistency between `audit_events`, projection tables, and `streams`."""
        assert self._conn is not None
        try:
            bad_json = self._conn.execute(
                """
                SELECT host, src, seq
                FROM audit_events
                WHERE NOT json_valid(data_json)
                LIMIT 1
                """
            ).fetchone()
            if bad_json is not None:
                raise IndexVerificationError(
                    f"damaged SQLite index: audit_events ({bad_json['host']}, "
                    f"{bad_json['src']}, seq={bad_json['seq']}) contains invalid data_json (rebuild required)"
                )

            for etype, proj_tbl, mismatch_expr in _PROJECTION_CONSISTENCY_SPECS:
                missing_proj = self._conn.execute(
                    f"""
                    SELECT ae.host, ae.src, ae.seq
                    FROM audit_events ae
                    LEFT JOIN {proj_tbl} p
                        ON p.host = ae.host AND p.src = ae.src AND p.seq = ae.seq
                    WHERE ae.event_type = ?
                      AND (p.seq IS NULL OR ({mismatch_expr}))
                    LIMIT 1
                    """,
                    (etype,),
                ).fetchone()
                if missing_proj is not None:
                    raise IndexVerificationError(
                        f"damaged SQLite index: audit_events ({missing_proj['host']}, "
                        f"{missing_proj['src']}, seq={missing_proj['seq']}) missing or "
                        f"mismatched {proj_tbl} projection row (rebuild required)"
                    )
                orphan_proj = self._conn.execute(
                    f"""
                    SELECT p.host, p.src, p.seq
                    FROM {proj_tbl} p
                    LEFT JOIN audit_events ae
                        ON ae.host = p.host AND ae.src = p.src AND ae.seq = p.seq
                    WHERE ae.seq IS NULL OR ae.event_type != ? OR ({mismatch_expr})
                    LIMIT 1
                    """,
                    (etype,),
                ).fetchone()
                if orphan_proj is not None:
                    raise IndexVerificationError(
                        f"damaged SQLite index: {proj_tbl} ({orphan_proj['host']}, "
                        f"{orphan_proj['src']}, seq={orphan_proj['seq']}) disagrees with "
                        f"audit_events (rebuild required)"
                    )

            bad_stream = self._conn.execute(
                """
                SELECT ae.host, ae.src
                FROM audit_events ae
                LEFT JOIN streams s
                    ON s.host = ae.host AND s.src = ae.src
                GROUP BY ae.host, ae.src
                HAVING s.host IS NULL
                    OR COUNT(*) != s.event_count
                    OR MAX(ae.seq) != s.last_seq
                    OR MIN(ae.seq) != s.first_seq
                LIMIT 1
                """
            ).fetchone()
            if bad_stream is not None:
                raise IndexVerificationError(
                    f"damaged SQLite index: streams metadata disagrees with audit_events "
                    f"for ({bad_stream['host']}, {bad_stream['src']}) (rebuild required)"
                )
            bad_stream_tip = self._conn.execute(
                """
                SELECT s.host, s.src
                FROM streams s
                LEFT JOIN audit_events ae
                    ON ae.host = s.host AND ae.src = s.src AND ae.seq = s.last_seq
                WHERE s.last_seq > 0
                  AND (
                      ae.seq IS NULL
                      OR ae.h IS NOT s.tip_h
                      OR ae.ts IS NOT s.last_ts
                      OR ae.boot_id IS NOT s.boot_id
                  )
                LIMIT 1
                """
            ).fetchone()
            if bad_stream_tip is not None:
                raise IndexVerificationError(
                    f"damaged SQLite index: streams tip metadata disagrees with audit_events "
                    f"for ({bad_stream_tip['host']}, {bad_stream_tip['src']}) (rebuild required)"
                )
            orphan_stream = self._conn.execute(
                """
                SELECT s.host, s.src
                FROM streams s
                LEFT JOIN audit_events ae
                    ON ae.host = s.host AND ae.src = s.src
                WHERE (s.event_count > 0 OR s.last_seq > 0) AND ae.seq IS NULL
                LIMIT 1
                """
            ).fetchone()
            if orphan_stream is not None:
                raise IndexVerificationError(
                    f"damaged SQLite index: streams row ({orphan_stream['host']}, "
                    f"{orphan_stream['src']}) has no matching audit_events rows (rebuild required)"
                )
        except sqlite3.DatabaseError as exc:
            raise IndexVerificationError(
                f"damaged SQLite index during projection consistency check (rebuild required): {exc}"
            ) from exc

    def _refuse_unexpected_journal_on_new_db(self) -> None:
        if self._in_memory_journal:
            self._refuse_foreign_sidecars_if_in_memory()
            return
        try:
            with audit_log._open_dir_fd(self.db_path.parent, require_private=True) as dfd:
                jname = self.db_path.name + "-journal"
                try:
                    os.lstat(jname, dir_fd=dfd)
                except FileNotFoundError:
                    return
                raise IndexFileSecurityError(
                    f"refusing to open or initialize SQLite index beside unexpected foreign journal {self.db_path.parent / jname}"
                )
        except audit_log.AuditFileSecurityError as exc:
            raise IndexFileSecurityError(str(exc)) from exc

    def _initialize_new_db(self) -> None:
        assert self._conn is not None
        self._refuse_unexpected_journal_on_new_db()
        self._conn.executescript(_SCHEMA_SQL)
        self._refuse_unexpected_journal_on_new_db()
        self._conn.execute("BEGIN IMMEDIATE")
        try:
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
            self._conn.execute("COMMIT")
        except BaseException:
            if self._conn.in_transaction:
                self._conn.execute("ROLLBACK")
            raise
        dv_row = self._conn.execute("PRAGMA data_version").fetchone()
        self._validated_data_version = int(dv_row[0]) if dv_row is not None else None

    def _validate_existing_db(self) -> None:
        """Strictly validate existing DB metadata and all required tables before any mutation."""
        assert self._conn is not None
        self._conn.execute("PRAGMA busy_timeout = 5000")
        self._conn.execute("PRAGMA query_only = ON")
        try:
            self._conn.execute("BEGIN DEFERRED")
            try:
                tables = {
                    row["name"]
                    for row in self._conn.execute(
                        "SELECT name FROM sqlite_master WHERE type = 'table'"
                    ).fetchall()
                }
                if "index_meta" not in tables:
                    raise IndexVerificationError(
                        "damaged SQLite index: missing index_meta table (rebuild required)"
                    )
                rows = {
                    row["key"]: row["value"]
                    for row in self._conn.execute("SELECT key, value FROM index_meta").fetchall()
                }
                missing_meta = REQUIRED_META_KEYS - set(rows.keys())
                if missing_meta:
                    raise IndexVerificationError(
                        f"damaged SQLite index: index_meta missing key(s) {sorted(missing_meta)} (rebuild required)"
                    )
                if rows.get("schema_version") != INDEX_SCHEMA_VERSION:
                    raise IndexScopeError(
                        f"unsupported index schema_version {rows.get('schema_version')!r} (rebuild required)"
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
                missing_tables = REQUIRED_TABLES - tables
                if missing_tables:
                    raise IndexVerificationError(
                        f"damaged SQLite index: missing required table(s) {sorted(missing_tables)} (rebuild required)"
                    )
                witness_cols = {
                    row["name"]
                    for row in self._conn.execute("PRAGMA table_info(consent_witnesses)").fetchall()
                }
                if not REQUIRED_WITNESS_COLUMNS.issubset(witness_cols):
                    raise IndexVerificationError(
                        "damaged or outdated consent_witnesses schema (rebuild required)"
                    )
                # Touch each required table's root page to catch truncated/corrupt B-trees immediately.
                for tbl in sorted(REQUIRED_TABLES):
                    self._conn.execute(f"SELECT 1 FROM {tbl} LIMIT 1").fetchone()
                # Verify 1:1 consistency between audit_events, typed projection tables, and streams.
                self._verify_projection_consistency_in_tx()
                dv_row = self._conn.execute("PRAGMA data_version").fetchone()
                self._validated_data_version = int(dv_row[0]) if dv_row is not None else None
            finally:
                if self._conn.in_transaction:
                    self._conn.execute("ROLLBACK")
        except (IndexVerificationError, IndexScopeError):
            raise
        except sqlite3.DatabaseError as exc:
            raise IndexVerificationError(
                f"corrupt or truncated SQLite index (rebuild required): {exc}"
            ) from exc
        finally:
            if not self.read_only:
                self._conn.execute("PRAGMA query_only = OFF")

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
        assert self._conn is not None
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

    def _insert_one_verified_event_in_tx(
        self,
        *,
        host: str,
        src: str,
        seq: int,
        v: int,
        boot_id: str,
        ts: str,
        mono_ms: int,
        prev: str,
        etype: str,
        h: str,
        canon_sha: str,
        data_json: str,
        data: dict[str, Any],
        existing_last_seq: int,
        existing_tip_h: str,
    ) -> bool:
        """Insert one verified event or verify duplicate match. Returns True if inserted, False if duplicate."""
        assert self._conn is not None
        if seq <= existing_last_seq:
            stored = self._conn.execute(
                """
                SELECT h, canonical_sha256, event_type, v, boot_id, ts, mono_ms, prev, data_json
                FROM audit_events
                WHERE host = ? AND src = ? AND seq = ?
                """,
                (host, src, seq),
            ).fetchone()
            if stored is None:
                raise IndexConflictError(
                    f"indexed stream ({host}, {src}) missing seq {seq} <= last_seq {existing_last_seq}"
                )
            if not audit_log._safe_digest_equal(stored["h"], h) or not audit_log._safe_digest_equal(
                stored["canonical_sha256"], canon_sha
            ):
                raise IndexConflictError(
                    f"fork/equivocation detected on ({host}, {src}) at seq {seq}"
                )
            if (
                stored["event_type"] != etype
                or stored["v"] != v
                or type(stored["v"]) is not int
                or stored["boot_id"] != boot_id
                or stored["ts"] != ts
                or stored["mono_ms"] != mono_ms
                or type(stored["mono_ms"]) is not int
                or stored["prev"] != prev
                or stored["data_json"] != data_json
            ):
                raise IndexVerificationError(
                    f"damaged SQLite index: stored audit_events row disagrees "
                    f"with verified {etype!r} on ({host}, {src}, seq={seq}) (rebuild required)"
                )
            expected_proj = _expected_projection_row(etype, h=h, ts=ts, data=data)
            if expected_proj is not None:
                proj_tbl, proj_cols, expected_vals = expected_proj
                cols_sql = ", ".join(proj_cols)
                proj_row = self._conn.execute(
                    f"SELECT {cols_sql} FROM {proj_tbl} WHERE host = ? AND src = ? AND seq = ?",
                    (host, src, seq),
                ).fetchone()
                if proj_row is None:
                    raise IndexVerificationError(
                        f"damaged SQLite index: replayed event ({host}, {src}, seq={seq}) "
                        f"missing {proj_tbl} projection row (rebuild required)"
                    )
                for col_name, exp_val in zip(proj_cols, expected_vals, strict=True):
                    act_val = proj_row[col_name]
                    if type(act_val) is not type(exp_val) or act_val != exp_val:
                        raise IndexVerificationError(
                            f"damaged SQLite index: replayed event ({host}, {src}, seq={seq}) "
                            f"mismatched {proj_tbl}.{col_name} projection column (rebuild required)"
                        )
            return False

        if seq == existing_last_seq + 1 and existing_last_seq > 0:
            if not audit_log._safe_digest_equal(prev, existing_tip_h):
                raise IndexConflictError(
                    f"broken continuation prev hash on ({host}, {src}) at seq {seq}"
                )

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

        self._conn.execute(
            """
            INSERT INTO audit_events (
                host, src, seq, v, boot_id, ts, mono_ms, prev,
                event_type, h, canonical_sha256, data_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (host, src, seq, v, boot_id, ts, mono_ms, prev, etype, h, canon_sha, data_json),
        )

        expected_proj = _expected_projection_row(etype, h=h, ts=ts, data=data)
        if expected_proj is not None:
            proj_tbl, proj_cols, proj_vals = expected_proj
            all_cols = ("host", "src", "seq", *proj_cols)
            placeholders = ", ".join("?" for _ in all_cols)
            self._conn.execute(
                f"INSERT INTO {proj_tbl} ({', '.join(all_cols)}) VALUES ({placeholders})",
                (host, src, seq, *proj_vals),
            )
        return True

    def _upsert_stream_row_in_tx(
        self,
        *,
        host: str,
        src: str,
        meta: _StreamMeta,
        existing_stream: sqlite3.Row | None,
    ) -> int:
        """Persist stream metadata, including zero-event quarantine-only streams."""
        assert self._conn is not None
        effective_q = max(
            meta.quarantine_count,
            int(existing_stream["quarantine_count"]) if existing_stream is not None else 0,
        )
        if meta.event_count == 0:
            if existing_stream is not None and existing_stream["last_seq"] > 0:
                raise IndexConflictError(
                    f"stream ({host}, {src}) truncated to 0 records (indexed last_seq={existing_stream['last_seq']})"
                )
            if effective_q > 0 or existing_stream is not None:
                self._conn.execute(
                    """
                    INSERT INTO streams (
                        host, src, first_seq, last_seq, tip_h, last_ts, boot_id, quarantine_count, event_count
                    ) VALUES (?, ?, 0, 0, ?, '', '', ?, 0)
                    ON CONFLICT (host, src) DO UPDATE SET
                        quarantine_count = excluded.quarantine_count
                    """,
                    (host, src, audit_log.GENESIS_PREV, effective_q),
                )
            return effective_q

        self._conn.execute(
            """
            INSERT INTO streams (
                host, src, first_seq, last_seq, tip_h, last_ts, boot_id, quarantine_count, event_count
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT (host, src) DO UPDATE SET
                first_seq = CASE WHEN streams.first_seq = 0 THEN excluded.first_seq ELSE streams.first_seq END,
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
                meta.first_seq,
                meta.last_seq,
                meta.tip_h,
                meta.last_ts,
                meta.boot_id,
                effective_q,
                meta.event_count,
            ),
        )
        return effective_q

    def _ingest_verified_stream_sources(
        self,
        stream_factories: Sequence[Callable[[_StreamMeta], Iterator[tuple[dict[str, Any], bytes]]]],
    ) -> list[IngestResult]:
        """Verify all stream sources in bounded memory through private staging, then commit atomically."""
        self._require_writable()
        assert self._conn is not None

        if self._stream_direct:
            # Used exclusively on the private throwaway temp DB inside `rebuild()`.
            results: list[IngestResult] = []
            self._refuse_foreign_sidecars_if_in_memory()
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                for factory in stream_factories:
                    meta = _StreamMeta()
                    existing_stream: sqlite3.Row | None = None
                    existing_last_seq = 0
                    existing_tip_h = audit_log.GENESIS_PREV
                    checked_stream = False
                    inserted = 0
                    duplicates = 0

                    for rec, raw_line in factory(meta):
                        h_name = rec["host"]
                        s_name = rec["src"]
                        if not checked_stream:
                            self._enforce_scope(h_name, s_name)
                            existing_stream = self._conn.execute(
                                "SELECT first_seq, last_seq, tip_h, quarantine_count FROM streams WHERE host = ? AND src = ?",
                                (h_name, s_name),
                            ).fetchone()
                            if existing_stream is not None:
                                existing_last_seq = int(existing_stream["last_seq"])
                                existing_tip_h = str(existing_stream["tip_h"])
                            checked_stream = True
                        canon_sha = _sha256_prefixed(raw_line)
                        data = rec["data"]
                        data_json = audit_log.jcs_dumps(data).decode("utf-8")
                        did_ins = self._insert_one_verified_event_in_tx(
                            host=h_name,
                            src=s_name,
                            seq=rec["seq"],
                            v=rec["v"],
                            boot_id=rec["boot_id"],
                            ts=rec["ts"],
                            mono_ms=rec["mono_ms"],
                            prev=rec["prev"],
                            etype=rec["type"],
                            h=rec["h"],
                            canon_sha=canon_sha,
                            data_json=data_json,
                            data=data,
                            existing_last_seq=existing_last_seq,
                            existing_tip_h=existing_tip_h,
                        )
                        if did_ins:
                            inserted += 1
                        else:
                            duplicates += 1

                    assert meta.host is not None and meta.src is not None
                    self._enforce_scope(meta.host, meta.src)
                    if not checked_stream:
                        existing_stream = self._conn.execute(
                            "SELECT first_seq, last_seq, tip_h, quarantine_count FROM streams WHERE host = ? AND src = ?",
                            (meta.host, meta.src),
                        ).fetchone()
                        if existing_stream is not None:
                            existing_last_seq = int(existing_stream["last_seq"])
                    if existing_last_seq > 0 and meta.last_seq < existing_last_seq:
                        raise IndexConflictError(
                            f"stream ({meta.host}, {meta.src}) truncated: incoming max_seq={meta.last_seq} < indexed last_seq={existing_last_seq}"
                        )
                    eff_q = self._upsert_stream_row_in_tx(
                        host=meta.host,
                        src=meta.src,
                        meta=meta,
                        existing_stream=existing_stream,
                    )
                    results.append(
                        IngestResult(
                            host=meta.host,
                            src=meta.src,
                            total_verified=meta.event_count,
                            inserted=inserted,
                            duplicates=duplicates,
                            last_seq=meta.last_seq,
                            tip_h=meta.tip_h if meta.last_seq > 0 else None,
                            quarantine_count=eff_q,
                        )
                    )
                self._conn.execute("COMMIT")
                return results
            except BaseException:
                if self._conn.in_transaction:
                    self._conn.execute("ROLLBACK")
                raise

        # Live DB path: verify EVERY stream into a private 0600 staging DB first (zero live DB write lock).
        with _private_staging_db(self.db_path.parent, self.db_path.name, _STAGING_EVENTS_SQL) as stage:
            sconn = stage.conn
            for factory in stream_factories:
                meta = _StreamMeta()
                cur = sconn.execute(
                    """
                    INSERT INTO staged_streams (
                        host, src, first_seq, last_seq, tip_h, last_ts, boot_id, quarantine_count, event_count
                    ) VALUES ('', '', 0, 0, ?, '', '', 0, 0)
                    """,
                    (audit_log.GENESIS_PREV,),
                )
                stream_ord = cur.lastrowid
                batch: list[tuple[Any, ...]] = []
                for rec, raw_line in factory(meta):
                    self._enforce_scope(rec["host"], rec["src"])
                    batch.append(
                        (
                            stream_ord,
                            rec["seq"],
                            rec["v"],
                            rec["boot_id"],
                            rec["ts"],
                            rec["mono_ms"],
                            rec["prev"],
                            rec["type"],
                            rec["h"],
                            _sha256_prefixed(raw_line),
                            audit_log.jcs_dumps(rec["data"]).decode("utf-8"),
                        )
                    )
                    if len(batch) >= STREAM_CHUNK_SIZE:
                        sconn.executemany(
                            """
                            INSERT INTO staged_events (
                                stream_ord, seq, v, boot_id, ts, mono_ms, prev,
                                event_type, h, canonical_sha256, data_json
                            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                            """,
                            batch,
                        )
                        batch.clear()
                if batch:
                    sconn.executemany(
                        """
                        INSERT INTO staged_events (
                            stream_ord, seq, v, boot_id, ts, mono_ms, prev,
                            event_type, h, canonical_sha256, data_json
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        batch,
                    )
                    batch.clear()

                assert meta.host is not None and meta.src is not None
                self._enforce_scope(meta.host, meta.src)
                sconn.execute(
                    """
                    UPDATE staged_streams
                    SET host = ?, src = ?, first_seq = ?, last_seq = ?, tip_h = ?,
                        last_ts = ?, boot_id = ?, quarantine_count = ?, event_count = ?
                    WHERE stream_ord = ?
                    """,
                    (
                        meta.host,
                        meta.src,
                        meta.first_seq,
                        meta.last_seq,
                        meta.tip_h,
                        meta.last_ts,
                        meta.boot_id,
                        meta.quarantine_count,
                        meta.event_count,
                        stream_ord,
                    ),
                )

            # All streams passed 100% verification; re-verify staging identity before live commit.
            stage.verify()
            results = []
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                s_rows = sconn.execute(
                    """
                    SELECT stream_ord, host, src, first_seq, last_seq, tip_h,
                           last_ts, boot_id, quarantine_count, event_count
                    FROM staged_streams
                    ORDER BY stream_ord ASC
                    """
                ).fetchall()
                for srow in s_rows:
                    host = srow["host"]
                    src = srow["src"]
                    self._enforce_scope(host, src)
                    existing_stream = self._conn.execute(
                        "SELECT first_seq, last_seq, tip_h, quarantine_count FROM streams WHERE host = ? AND src = ?",
                        (host, src),
                    ).fetchone()
                    existing_last_seq = int(existing_stream["last_seq"]) if existing_stream is not None else 0
                    existing_tip_h = (
                        str(existing_stream["tip_h"]) if existing_stream is not None else audit_log.GENESIS_PREV
                    )
                    meta = _StreamMeta(
                        host=host,
                        src=src,
                        quarantine_count=int(srow["quarantine_count"]),
                        first_seq=int(srow["first_seq"]),
                        last_seq=int(srow["last_seq"]),
                        tip_h=str(srow["tip_h"]),
                        last_ts=str(srow["last_ts"]),
                        boot_id=str(srow["boot_id"]),
                        event_count=int(srow["event_count"]),
                    )
                    if existing_last_seq > 0 and meta.last_seq < existing_last_seq:
                        raise IndexConflictError(
                            f"stream ({host}, {src}) truncated: incoming max_seq={meta.last_seq} < indexed last_seq={existing_last_seq}"
                        )
                    inserted = 0
                    duplicates = 0
                    ev_cur = sconn.execute(
                        """
                        SELECT seq, v, boot_id, ts, mono_ms, prev, event_type,
                               h, canonical_sha256, data_json
                        FROM staged_events
                        WHERE stream_ord = ?
                        ORDER BY seq ASC
                        """,
                        (srow["stream_ord"],),
                    )
                    while True:
                        chunk = ev_cur.fetchmany(STREAM_CHUNK_SIZE)
                        if not chunk:
                            break
                        for er in chunk:
                            data = json.loads(er["data_json"])
                            did_ins = self._insert_one_verified_event_in_tx(
                                host=host,
                                src=src,
                                seq=er["seq"],
                                v=er["v"],
                                boot_id=er["boot_id"],
                                ts=er["ts"],
                                mono_ms=er["mono_ms"],
                                prev=er["prev"],
                                etype=er["event_type"],
                                h=er["h"],
                                canon_sha=er["canonical_sha256"],
                                data_json=er["data_json"],
                                data=data,
                                existing_last_seq=existing_last_seq,
                                existing_tip_h=existing_tip_h,
                            )
                            if did_ins:
                                inserted += 1
                            else:
                                duplicates += 1

                    eff_q = self._upsert_stream_row_in_tx(
                        host=host,
                        src=src,
                        meta=meta,
                        existing_stream=existing_stream,
                    )
                    results.append(
                        IngestResult(
                            host=host,
                            src=src,
                            total_verified=meta.event_count,
                            inserted=inserted,
                            duplicates=duplicates,
                            last_seq=meta.last_seq,
                            tip_h=meta.tip_h if meta.last_seq > 0 else None,
                            quarantine_count=eff_q,
                        )
                    )
                self._conn.execute("COMMIT")
                return results
            except BaseException:
                if self._conn.in_transaction:
                    self._conn.execute("ROLLBACK")
                raise

    # ------------------------------------------------------------------
    # Public ingestion APIs (all stream-verify before write & commit atomically)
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
        target = Path(path)
        return self._ingest_verified_stream_sources(
            [
                lambda meta: _iter_verified_jsonl_file(
                    target, expected_host=eff_host, expected_src=eff_src, meta_out=meta
                )
            ]
        )[0]

    def ingest_spool(
        self,
        spool_dir: Path,
        *,
        expected_host: str | None = None,
        expected_src: str | None = None,
        _after_lock_release_hook: Callable[[], None] | None = None,
    ) -> IngestResult:
        eff_host = expected_host if expected_host is not None else self.pinned_host
        eff_src = expected_src if expected_src is not None else self.pinned_src
        target = Path(spool_dir)
        return self._ingest_verified_stream_sources(
            [
                lambda meta: _iter_verified_spool_dir(
                    target,
                    expected_host=eff_host,
                    expected_src=eff_src,
                    meta_out=meta,
                    _after_lock_release_hook=_after_lock_release_hook,
                )
            ]
        )[0]

    def ingest_sink_stream(
        self,
        stream_dir: Path,
        *,
        expected_host: str | None = None,
        expected_src: str | None = None,
        fail_on_quarantine: bool = False,
        _after_lock_release_hook: Callable[[], None] | None = None,
    ) -> IngestResult:
        eff_host = expected_host if expected_host is not None else self.pinned_host
        eff_src = expected_src if expected_src is not None else self.pinned_src
        target = Path(stream_dir)
        return self._ingest_verified_stream_sources(
            [
                lambda meta: _iter_verified_sink_stream_dir(
                    target,
                    expected_host=eff_host,
                    expected_src=eff_src,
                    fail_on_quarantine=fail_on_quarantine,
                    meta_out=meta,
                    _after_lock_release_hook=_after_lock_release_hook,
                )
            ]
        )[0]

    def ingest_sink_root(
        self,
        sink_root: Path,
        *,
        fail_on_quarantine: bool = False,
    ) -> FleetIngestResult:
        self._require_writable()
        discovered = discover_fleet_sink_streams(Path(sink_root))
        factories: list[Callable[[_StreamMeta], Iterator[tuple[dict[str, Any], bytes]]]] = []
        for host_name, src_name, stream_dir in discovered:
            self._enforce_scope(host_name, src_name)

            def _make_factory(
                sdir: Path = stream_dir, h: str = host_name, s: str = src_name
            ) -> Callable[[_StreamMeta], Iterator[tuple[dict[str, Any], bytes]]]:
                return lambda meta: _iter_verified_sink_stream_dir(
                    sdir,
                    expected_host=h,
                    expected_src=s,
                    fail_on_quarantine=fail_on_quarantine,
                    meta_out=meta,
                )

            factories.append(_make_factory())

        results = self._ingest_verified_stream_sources(factories)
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
        self._require_writable()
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
        self._require_writable()
        host = _validate_host(host, field="host")
        src = _validate_src(src, field="src")
        self._enforce_scope(host, src)

        abs_p = _normalize_abs_path(path)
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
        assert self._conn is not None
        results: list[WitnessIngestResult] = []
        self._refuse_foreign_sidecars_if_in_memory()
        self._conn.execute("BEGIN IMMEDIATE")
        try:
            for w in witnesses:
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
                    SELECT schema_version, sig_alg, record_kind, target_key_id, signer_key_id,
                           verdict, ceremony_class, grant_id, proposed_sha256, baseline_sha256,
                           briefing_sha256, target_key_verified, signature_verified
                    FROM consent_witnesses
                    WHERE host = ? AND src = ? AND decision_sha256 = ?
                    """,
                    (host, src, w["decision_sha256"]),
                ).fetchone()
                if existing is not None:
                    for key in (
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
                    ):
                        if existing[key] != w[key]:
                            raise IndexConflictError(
                                f"conflicting consent witness for {w['decision_sha256']} field {key}"
                            )
                    eff_target_verified = max(int(existing["target_key_verified"]), int(w["target_key_verified"]))
                    if eff_target_verified != int(existing["target_key_verified"]):
                        self._conn.execute(
                            """
                            UPDATE consent_witnesses
                            SET target_key_verified = ?
                            WHERE host = ? AND src = ? AND decision_sha256 = ?
                            """,
                            (eff_target_verified, host, src, w["decision_sha256"]),
                        )
                    results.append(
                        WitnessIngestResult(
                            host=host,
                            src=src,
                            decision_sha256=w["decision_sha256"],
                            proposed_sha256=w["proposed_sha256"],
                            inserted=0,
                            duplicates=1,
                            target_key_bound=bool(eff_target_verified),
                            signature_verified=bool(existing["signature_verified"]),
                        )
                    )
                    continue

                self._conn.execute(
                    """
                    INSERT INTO consent_witnesses (
                        host, src, decision_sha256, schema_version, sig_alg, record_kind,
                        target_key_id, signer_key_id, verdict, ceremony_class, grant_id,
                        proposed_sha256, baseline_sha256, briefing_sha256,
                        target_key_verified, signature_verified
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        host,
                        src,
                        w["decision_sha256"],
                        w["schema_version"],
                        w["sig_alg"],
                        w["record_kind"],
                        w["target_key_id"],
                        w["signer_key_id"],
                        w["verdict"],
                        w["ceremony_class"],
                        w["grant_id"],
                        w["proposed_sha256"],
                        w["baseline_sha256"],
                        w["briefing_sha256"],
                        w["target_key_verified"],
                        w["signature_verified"],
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
                        target_key_bound=bool(w["target_key_verified"]),
                        signature_verified=bool(w["signature_verified"]),
                    )
                )
            self._conn.execute("COMMIT")
            return results
        except BaseException:
            if self._conn.in_transaction:
                self._conn.execute("ROLLBACK")
            raise

    def _insert_one_report_row_in_tx(self, kind: str, row: dict[str, Any]) -> tuple[int, int, int, int]:
        assert self._conn is not None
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
            return (1, 0, 1, 0) if cur.rowcount == 1 else (0, 1, 0, 0)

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
        return (1, 0, 0, 1) if cur.rowcount == 1 else (0, 1, 0, 0)

    def ingest_report_rows_file(
        self,
        path: Path,
        *,
        expected_host: str | None = None,
    ) -> ReportRowIngestResult:
        """Stream-verify `domain_coverage` and `device_convergence` JSONL rows through private staging."""
        self._require_writable()
        assert self._conn is not None
        eff_host = expected_host if expected_host is not None else self.pinned_host
        if eff_host is not None:
            _validate_host(eff_host, field="expected_host")

        abs_p = _normalize_abs_path(path)

        def _iter_validated_rows() -> Iterator[tuple[str, dict[str, Any]]]:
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
                        yield kind, validated
            except audit_log.AuditFileSecurityError as exc:
                raise IndexFileSecurityError(str(exc)) from exc
            except (IndexVerificationError, IndexScopeError, IndexFileSecurityError):
                raise
            except FileNotFoundError as exc:
                raise IndexVerificationError(f"report rows file not found: {abs_p}") from exc
            except (audit_log.AuditError, OSError) as exc:
                raise IndexVerificationError(f"report rows verification failed: {exc}") from exc

        inserted = 0
        duplicates = 0
        cov_count = 0
        conv_count = 0

        if self._stream_direct:
            self._refuse_foreign_sidecars_if_in_memory()
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                for kind, row in _iter_validated_rows():
                    ins, dup, cov, conv = self._insert_one_report_row_in_tx(kind, row)
                    inserted += ins
                    duplicates += dup
                    cov_count += cov
                    conv_count += conv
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

        with _private_staging_db(
            self.db_path.parent, self.db_path.name, _STAGING_REPORT_ROWS_SQL
        ) as stage:
            sconn = stage.conn
            batch: list[tuple[str, str]] = []
            for kind, row in _iter_validated_rows():
                batch.append((kind, json.dumps(row, separators=(",", ":"))))
                if len(batch) >= STREAM_CHUNK_SIZE:
                    sconn.executemany(
                        "INSERT INTO staged_report_rows (kind, row_json) VALUES (?, ?)", batch
                    )
                    batch.clear()
            if batch:
                sconn.executemany(
                    "INSERT INTO staged_report_rows (kind, row_json) VALUES (?, ?)", batch
                )
                batch.clear()

            stage.verify()
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                cur = sconn.execute("SELECT kind, row_json FROM staged_report_rows ORDER BY ord ASC")
                while True:
                    chunk = cur.fetchmany(STREAM_CHUNK_SIZE)
                    if not chunk:
                        break
                    for sr in chunk:
                        ins, dup, cov, conv = self._insert_one_report_row_in_tx(
                            sr["kind"], json.loads(sr["row_json"])
                        )
                        inserted += ins
                        duplicates += dup
                        cov_count += cov
                        conv_count += conv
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
    # Authenticated release-identity event-join queries (single-snapshot)
    # ------------------------------------------------------------------

    def _query_conflicting_release_stamps_page(
        self,
        *,
        host: str | None = None,
        src: str | None = None,
        limit: int | None = None,
        offset: int = 0,
    ) -> list[tuple[str, str, str]]:
        """Return bounded, SQL-filtered, SQL-paginated conflicting `(host, src, release)` stamps."""
        assert self._conn is not None
        clauses: list[str] = []
        params: list[Any] = []
        if host is not None:
            clauses.append("host = ?")
            params.append(host)
        if src is not None:
            clauses.append("src = ?")
            params.append(src)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        page_sql, page_params = _limit_offset_clause(limit, offset)
        rows = self._conn.execute(
            f"""
            SELECT host, src, release
            FROM release_decisions
            {where}
            GROUP BY host, src, release
            HAVING COUNT(DISTINCT release_sha256 || '|' || goal_sha256 || '|' || projection_sha256) > 1
            ORDER BY host ASC, src ASC, release ASC
            {page_sql}
            """,
            [*params, *page_params],
        ).fetchall()
        return [(r["host"], r["src"], r["release"]) for r in rows]

    def _conflicting_release_stamps(
        self,
        *,
        host: str | None = None,
        src: str | None = None,
        keys: Sequence[tuple[str, str, str]] | set[tuple[str, str, str]] | None = None,
        limit: int | None = None,
        offset: int = 0,
    ) -> set[tuple[str, str, str]]:
        """Check release-digest conflicts scoped strictly to `keys` (current page) or SQL filters/page."""
        assert self._conn is not None
        if keys is not None:
            out: set[tuple[str, str, str]] = set()
            for h_name, s_name, r_stamp in sorted(set(keys)):
                row = self._conn.execute(
                    """
                    SELECT 1
                    FROM release_decisions
                    WHERE host = ? AND src = ? AND release = ?
                    GROUP BY host, src, release
                    HAVING COUNT(DISTINCT release_sha256 || '|' || goal_sha256 || '|' || projection_sha256) > 1
                    LIMIT 1
                    """,
                    (h_name, s_name, r_stamp),
                ).fetchone()
                if row is not None:
                    out.add((h_name, s_name, r_stamp))
            return out
        return set(
            self._query_conflicting_release_stamps_page(
                host=host, src=src, limit=limit, offset=offset
            )
        )

    def _linked_consents_for_goal(
        self,
        host: str,
        src: str,
        goal_sha256: str,
        *,
        consent_limit: int | None = DEFAULT_MAX_CONSENTS_PER_RELEASE,
    ) -> tuple[str, str, list[dict[str, Any]], int, bool]:
        assert self._conn is not None
        agg = self._conn.execute(
            """
            SELECT COUNT(*) AS cnt,
                   MIN(cw.target_key_verified) AS min_target_bound
            FROM consent_decisions cd
            INNER JOIN consent_witnesses cw
                ON cw.host = cd.host
               AND cw.src = cd.src
               AND cw.decision_sha256 = cd.decision_sha256
            WHERE cd.host = ?
              AND cd.src = ?
              AND cw.proposed_sha256 = ?
            """,
            (host, src, goal_sha256),
        ).fetchone()
        total_consents = int(agg["cnt"]) if agg is not None else 0
        if total_consents == 0:
            return "unwitnessed", "unwitnessed", [], 0, False

        all_target_bound = bool(agg["min_target_bound"])
        latest_row = self._conn.execute(
            """
            SELECT cd.verdict
            FROM consent_decisions cd
            INNER JOIN consent_witnesses cw
                ON cw.host = cd.host
               AND cw.src = cd.src
               AND cw.decision_sha256 = cd.decision_sha256
            WHERE cd.host = ?
              AND cd.src = ?
              AND cw.proposed_sha256 = ?
            ORDER BY cd.seq DESC
            LIMIT 1
            """,
            (host, src, goal_sha256),
        ).fetchone()
        assert latest_row is not None
        latest_verdict = latest_row["verdict"]

        if consent_limit == 0:
            rows: list[sqlite3.Row] = []
        elif consent_limit is not None:
            rows = self._conn.execute(
                """
                SELECT cd.seq, cd.h, cd.ts, cd.verdict, cd.key_id, cd.decided_at,
                       cd.decision_sha256, cd.ceremony_class, cd.grant_id,
                       cw.schema_version, cw.sig_alg, cw.record_kind, cw.target_key_id,
                       cw.baseline_sha256, cw.proposed_sha256, cw.briefing_sha256,
                       cw.target_key_verified, cw.signature_verified
                FROM consent_decisions cd
                INNER JOIN consent_witnesses cw
                    ON cw.host = cd.host
                   AND cw.src = cd.src
                   AND cw.decision_sha256 = cd.decision_sha256
                WHERE cd.host = ?
                  AND cd.src = ?
                  AND cw.proposed_sha256 = ?
                ORDER BY cd.seq ASC
                LIMIT ?
                """,
                (host, src, goal_sha256, consent_limit),
            ).fetchall()
        else:
            rows = self._conn.execute(
                """
                SELECT cd.seq, cd.h, cd.ts, cd.verdict, cd.key_id, cd.decided_at,
                       cd.decision_sha256, cd.ceremony_class, cd.grant_id,
                       cw.schema_version, cw.sig_alg, cw.record_kind, cw.target_key_id,
                       cw.baseline_sha256, cw.proposed_sha256, cw.briefing_sha256,
                       cw.target_key_verified, cw.signature_verified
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
            target_bound = bool(r["target_key_verified"])
            item: dict[str, Any] = {
                "consent_seq": r["seq"],
                "consent_h": r["h"],
                "ts": r["ts"],
                "verdict": r["verdict"],
                "key_id": r["key_id"],
                "decided_at": r["decided_at"],
                "decision_sha256": r["decision_sha256"],
                "ceremony_class": r["ceremony_class"],
                "schema_version": r["schema_version"],
                "sig_alg": r["sig_alg"],
                "record_kind": r["record_kind"],
                "target_key_id": r["target_key_id"],
                "proposed_sha256": r["proposed_sha256"],
                "link_mode": "digest_witness",
                "digest_correlated": True,
                "schema_validated": True,
                "target_key_bound": target_bound,
                "signature_verified": bool(r["signature_verified"]),
                "evidence_authority": "envelope_digest_correlation",
            }
            if r["grant_id"] is not None:
                item["grant_id"] = r["grant_id"]
            if r["baseline_sha256"] is not None:
                item["baseline_sha256"] = r["baseline_sha256"]
            if r["briefing_sha256"] is not None:
                item["briefing_sha256"] = r["briefing_sha256"]
            consents.append(item)

        status_map = {"accept": "accepted", "reject": "rejected", "withdraw": "withdrawn"}
        verif = (
            "digest_correlated_target_bound"
            if all_target_bound
            else "digest_correlated_target_unbound"
        )
        return status_map[latest_verdict], verif, consents, total_consents, total_consents > len(consents)

    def _latest_heartbeat_for_release(
        self, host: str, src: str, release: str, goal_sha256: str, projection_sha256: str
    ) -> dict[str, Any] | None:
        assert self._conn is not None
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
        """Select only the latest coverage row per domain directly in SQL via window ranking."""
        assert self._conn is not None
        rows = self._conn.execute(
            """
            SELECT domain, recorded_at, managed, not_yet_migrated, deliberately_unmanaged,
                   extra_scan, extra_entries, two_writers, unmet_absence, row_sha256
            FROM (
                SELECT domain, recorded_at, managed, not_yet_migrated, deliberately_unmanaged,
                       extra_scan, extra_entries, two_writers, unmet_absence, row_sha256,
                       ROW_NUMBER() OVER (
                           PARTITION BY domain
                           ORDER BY recorded_at_utc DESC, row_sha256 DESC
                       ) AS rn
                FROM domain_coverage_rows
                WHERE host = ? AND release = ?
            )
            WHERE rn = 1
            ORDER BY domain ASC
            """,
            (host, release),
        ).fetchall()
        out: list[dict[str, Any]] = []
        for r in rows:
            item: dict[str, Any] = {
                "domain": r["domain"],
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
            out.append(item)
        return out

    def _latest_device_convergence_for_release(self, host: str, release: str) -> dict[str, Any] | None:
        assert self._conn is not None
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
        limit: int | None = None,
        offset: int = 0,
        outcome_limit: int | None = DEFAULT_MAX_OUTCOMES_PER_RELEASE,
        consent_limit: int | None = DEFAULT_MAX_CONSENTS_PER_RELEASE,
    ) -> list[dict[str, Any]]:
        """Join `release_decision`, `consent_decision`, `promise_outcome`, `heartbeat`, and report rows."""
        limit, offset = _validate_pagination(limit, offset)
        if outcome_limit is not None and (
            not _is_exact_int(outcome_limit)
            or outcome_limit < 0
            or outcome_limit > audit_log.MAX_SAFE_INT
        ):
            raise IndexVerificationError("outcome_limit must be a non-negative integer")
        if consent_limit is not None and (
            not _is_exact_int(consent_limit)
            or consent_limit < 0
            or consent_limit > audit_log.MAX_SAFE_INT
        ):
            raise IndexVerificationError("consent_limit must be a non-negative integer")
        assert self._conn is not None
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
        page_sql, page_params = _limit_offset_clause(limit, offset)

        with self._read_snapshot():
            rd_rows = self._conn.execute(
                f"""
                SELECT host, src, seq, h, ts, release, release_sha256,
                       goal_sha256, projection_sha256, verdict, validator_version
                FROM release_decisions
                {where}
                ORDER BY host ASC, src ASC, seq ASC
                {page_sql}
                """,
                [*params, *page_params],
            ).fetchall()

            page_keys = {(rd["host"], rd["src"], rd["release"]) for rd in rd_rows}
            conflicts = self._conflicting_release_stamps(keys=page_keys)
            results: list[dict[str, Any]] = []

            for rd in rd_rows:
                h_name = rd["host"]
                s_name = rd["src"]
                r_seq = rd["seq"]
                r_stamp = rd["release"]
                r_conflict = (h_name, s_name, r_stamp) in conflicts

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
                    po_range_where = "host = ? AND src = ? AND release = ? AND seq > ? AND seq < ?"
                    po_range_params: list[Any] = [h_name, s_name, r_stamp, r_seq, next_rd["seq"]]
                else:
                    po_range_where = "host = ? AND src = ? AND release = ? AND seq > ?"
                    po_range_params = [h_name, s_name, r_stamp, r_seq]

                # Compute full exact summary in SQL (never materializing unbounded outcomes into Python).
                sum_rows = self._conn.execute(
                    f"""
                    SELECT outcome,
                           COUNT(*) AS cnt,
                           SUM(CASE WHEN blocked_by_interlock IS NOT NULL THEN 1 ELSE 0 END) AS blocked_cnt
                    FROM promise_outcomes
                    WHERE {po_range_where}
                    GROUP BY outcome
                    ORDER BY outcome ASC
                    """,
                    po_range_params,
                ).fetchall()
                by_outcome: dict[str, int] = {}
                total_outcomes = 0
                blocked_count = 0
                for sr in sum_rows:
                    cnt = int(sr["cnt"])
                    by_outcome[sr["outcome"]] = cnt
                    total_outcomes += cnt
                    blocked_count += int(sr["blocked_cnt"] or 0)

                if outcome_limit == 0:
                    po_rows: list[sqlite3.Row] = []
                elif outcome_limit is not None:
                    po_rows = self._conn.execute(
                        f"""
                        SELECT seq, h, ts, release, domain, bundle, entry, mode, outcome, blocked_by_interlock
                        FROM promise_outcomes
                        WHERE {po_range_where}
                        ORDER BY seq ASC
                        LIMIT ?
                        """,
                        [*po_range_params, outcome_limit],
                    ).fetchall()
                else:
                    po_rows = self._conn.execute(
                        f"""
                        SELECT seq, h, ts, release, domain, bundle, entry, mode, outcome, blocked_by_interlock
                        FROM promise_outcomes
                        WHERE {po_range_where}
                        ORDER BY seq ASC
                        """,
                        po_range_params,
                    ).fetchall()

                if rd["verdict"] != "pass":
                    po_link_status = "linked_non_pass"
                elif r_conflict:
                    po_link_status = "linked_pass_ambiguous_stamp"
                else:
                    po_link_status = "linked_pass"

                outcomes: list[dict[str, Any]] = []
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
                    outcomes.append(item)

                (
                    consent_status,
                    consent_verification,
                    consents,
                    consent_count,
                    consents_truncated,
                ) = self._linked_consents_for_goal(
                    h_name, s_name, rd["goal_sha256"], consent_limit=consent_limit
                )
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
                    "consent_verification": consent_verification,
                    "consent_decisions": consents,
                    "consent_count": consent_count,
                    "consents_truncated": consents_truncated,
                    "consent_decisions_limit": consent_limit,
                    "promise_outcomes": outcomes,
                    "promise_outcomes_truncated": total_outcomes > len(outcomes),
                    "promise_outcomes_limit": outcome_limit,
                    "promise_summary": {
                        "total": total_outcomes,
                        "by_outcome": by_outcome,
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

    def _hydrate_promise_row(
        self,
        po: sqlite3.Row,
        conflicts: set[tuple[str, str, str]],
        *,
        include_consents: bool = True,
        consent_limit: int | None = DEFAULT_MAX_CONSENTS_PER_RELEASE,
    ) -> dict[str, Any]:
        assert self._conn is not None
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
            consent_verification = "unlinked"
            consents: list[dict[str, Any]] = []
            consent_count = 0
            consents_truncated = False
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
            if include_consents:
                (
                    consent_status,
                    consent_verification,
                    consents,
                    consent_count,
                    consents_truncated,
                ) = self._linked_consents_for_goal(
                    h_name, s_name, rd["goal_sha256"], consent_limit=consent_limit
                )
            else:
                consent_status, consent_verification, consents = "unwitnessed", "unwitnessed", []
                consent_count = 0
                consents_truncated = False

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
            "consent_verification": consent_verification,
            "release_decision": rd_dict,
            "consent_decisions": consents,
            "consent_count": consent_count,
            "consents_truncated": consents_truncated,
            "consent_decisions_limit": consent_limit,
        }
        if po["blocked_by_interlock"] is not None:
            row["blocked_by_interlock"] = po["blocked_by_interlock"]
        return row

    def query_promise_joins(
        self,
        *,
        host: str | None = None,
        src: str | None = None,
        release: str | None = None,
        domain: str | None = None,
        outcome: str | None = None,
        limit: int | None = None,
        offset: int = 0,
        consent_limit: int | None = DEFAULT_MAX_CONSENTS_PER_RELEASE,
    ) -> list[dict[str, Any]]:
        """Join verified `promise_outcome` rows to their preceding `release_decision` & witnessed consents."""
        limit, offset = _validate_pagination(limit, offset)
        if consent_limit is not None and (
            not _is_exact_int(consent_limit)
            or consent_limit < 0
            or consent_limit > audit_log.MAX_SAFE_INT
        ):
            raise IndexVerificationError("consent_limit must be a non-negative integer")
        assert self._conn is not None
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
        page_sql, page_params = _limit_offset_clause(limit, offset)

        with self._read_snapshot():
            po_rows = self._conn.execute(
                f"""
                SELECT host, src, seq, h, ts, release, domain, bundle, entry,
                       mode, outcome, blocked_by_interlock
                FROM promise_outcomes
                {where}
                ORDER BY host ASC, src ASC, seq ASC
                {page_sql}
                """,
                [*params, *page_params],
            ).fetchall()

            page_keys = {(po["host"], po["src"], po["release"]) for po in po_rows}
            conflicts = self._conflicting_release_stamps(keys=page_keys)
            return [
                self._hydrate_promise_row(
                    po, conflicts, include_consents=True, consent_limit=consent_limit
                )
                for po in po_rows
            ]

    def query_unlinked_events(
        self,
        *,
        host: str | None = None,
        src: str | None = None,
        limit: int | None = None,
        offset: int = 0,
        consent_limit: int | None = DEFAULT_MAX_CONSENTS_PER_RELEASE,
        conflict_digest_limit: int | None = DEFAULT_MAX_CONFLICT_DIGESTS,
    ) -> dict[str, list[dict[str, Any]]]:
        """Return diagnostic anomalies directly via SQL (never materializing passing promise joins)."""
        limit, offset = _validate_pagination(limit, offset)
        if consent_limit is not None and (
            not _is_exact_int(consent_limit)
            or consent_limit < 0
            or consent_limit > audit_log.MAX_SAFE_INT
        ):
            raise IndexVerificationError("consent_limit must be a non-negative integer")
        if conflict_digest_limit is not None and (
            not _is_exact_int(conflict_digest_limit)
            or conflict_digest_limit < 0
            or conflict_digest_limit > audit_log.MAX_SAFE_INT
        ):
            raise IndexVerificationError("conflict_digest_limit must be a non-negative integer")
        assert self._conn is not None
        page_sql, page_params = _limit_offset_clause(limit, offset)

        po_clauses: list[str] = [
            """COALESCE(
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
            ) != 'pass'"""
        ]
        po_params: list[Any] = []
        cd_clauses: list[str] = []
        cd_params: list[Any] = []
        if host is not None:
            po_clauses.append("po.host = ?")
            po_params.append(host)
            cd_clauses.append("cd.host = ?")
            cd_params.append(host)
        if src is not None:
            po_clauses.append("po.src = ?")
            po_params.append(src)
            cd_clauses.append("cd.src = ?")
            cd_params.append(src)
        where_cd_extra = f"AND {' AND '.join(cd_clauses)}" if cd_clauses else ""

        with self._read_snapshot():
            unlinked_po_rows = self._conn.execute(
                f"""
                SELECT po.host, po.src, po.seq, po.h, po.ts, po.release, po.domain,
                       po.bundle, po.entry, po.mode, po.outcome, po.blocked_by_interlock
                FROM promise_outcomes po
                WHERE {' AND '.join(po_clauses)}
                ORDER BY po.host ASC, po.src ASC, po.seq ASC
                {page_sql}
                """,
                [*po_params, *page_params],
            ).fetchall()
            po_keys = {(po["host"], po["src"], po["release"]) for po in unlinked_po_rows}
            conflicts = self._conflicting_release_stamps(keys=po_keys)
            unlinked_promises = [
                self._hydrate_promise_row(
                    po, conflicts, include_consents=True, consent_limit=consent_limit
                )
                for po in unlinked_po_rows
            ]

            unwit_rows = self._conn.execute(
                f"""
                SELECT cd.host, cd.src, cd.seq, cd.h, cd.ts, cd.verdict, cd.key_id,
                       cd.decided_at, cd.decision_sha256, cd.ceremony_class, cd.grant_id
                FROM consent_decisions cd
                LEFT JOIN consent_witnesses cw
                    ON cw.host = cd.host
                   AND cw.src = cd.src
                   AND cw.decision_sha256 = cd.decision_sha256
                WHERE cw.decision_sha256 IS NULL {where_cd_extra}
                ORDER BY cd.host ASC, cd.src ASC, cd.seq ASC
                {page_sql}
                """,
                [*cd_params, *page_params],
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

            filtered_conflicts = self._query_conflicting_release_stamps_page(
                host=host, src=src, limit=limit, offset=offset
            )

            ambiguous: list[dict[str, Any]] = []
            for h_name, s_name, r_stamp in filtered_conflicts:
                total_distinct_digests = int(
                    self._conn.execute(
                        """
                        SELECT COUNT(*) FROM (
                            SELECT DISTINCT release_sha256, goal_sha256, projection_sha256
                            FROM release_decisions
                            WHERE host = ? AND src = ? AND release = ?
                        )
                        """,
                        (h_name, s_name, r_stamp),
                    ).fetchone()[0]
                )
                if conflict_digest_limit == 0:
                    digests: list[sqlite3.Row] = []
                elif conflict_digest_limit is not None:
                    digests = self._conn.execute(
                        """
                        SELECT DISTINCT release_sha256, goal_sha256, projection_sha256
                        FROM release_decisions
                        WHERE host = ? AND src = ? AND release = ?
                        ORDER BY release_sha256 ASC, goal_sha256 ASC, projection_sha256 ASC
                        LIMIT ?
                        """,
                        (h_name, s_name, r_stamp, conflict_digest_limit),
                    ).fetchall()
                else:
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
                        "total_distinct_digests": total_distinct_digests,
                        "digests_truncated": total_distinct_digests > len(digests),
                        "distinct_digests_limit": conflict_digest_limit,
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
        limit: int | None = None,
        offset: int = 0,
    ) -> list[dict[str, Any]]:
        """Return deterministic per-stream summary using SQL aggregates in one consistent snapshot."""
        limit, offset = _validate_pagination(limit, offset)
        assert self._conn is not None
        clauses: list[str] = []
        params: list[Any] = []
        if host is not None:
            clauses.append("host = ?")
            params.append(host)
        if src is not None:
            clauses.append("src = ?")
            params.append(src)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        page_sql, page_params = _limit_offset_clause(limit, offset)

        with self._read_snapshot():
            rows = self._conn.execute(
                f"""
                SELECT host, src, first_seq, last_seq, tip_h, last_ts,
                       boot_id, quarantine_count, event_count
                FROM streams
                {where}
                ORDER BY host ASC, src ASC
                {page_sql}
                """,
                [*params, *page_params],
            ).fetchall()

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

                # Pure SQL aggregates (O(1) Python memory; never materializes promise/consent histories).
                unlinked_promise_count = int(
                    self._conn.execute(
                        """
                        SELECT COUNT(*)
                        FROM promise_outcomes po
                        WHERE po.host = ? AND po.src = ?
                          AND COALESCE(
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
                        """,
                        (h_name, s_name),
                    ).fetchone()[0]
                )
                unwitnessed_consent_count = int(
                    self._conn.execute(
                        """
                        SELECT COUNT(*)
                        FROM consent_decisions cd
                        LEFT JOIN consent_witnesses cw
                            ON cw.host = cd.host
                           AND cw.src = cd.src
                           AND cw.decision_sha256 = cd.decision_sha256
                        WHERE cd.host = ? AND cd.src = ?
                          AND cw.decision_sha256 IS NULL
                        """,
                        (h_name, s_name),
                    ).fetchone()[0]
                )
                ambig_count = int(
                    self._conn.execute(
                        """
                        SELECT COUNT(*) FROM (
                            SELECT release
                            FROM release_decisions
                            WHERE host = ? AND src = ?
                            GROUP BY release
                            HAVING COUNT(DISTINCT release_sha256 || '|' || goal_sha256 || '|' || projection_sha256) > 1
                        )
                        """,
                        (h_name, s_name),
                    ).fetchone()[0]
                )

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

                has_events = int(s["last_seq"]) > 0
                out.append(
                    {
                        "host": h_name,
                        "src": s_name,
                        "first_seq": s["first_seq"],
                        "last_seq": s["last_seq"],
                        "tip_h": s["tip_h"] if has_events else None,
                        "last_ts": s["last_ts"] if has_events else None,
                        "boot_id": s["boot_id"] if has_events else None,
                        "event_count": s["event_count"],
                        "quarantine_count": s["quarantine_count"],
                        "latest_release_decision": rd_dict,
                        "latest_heartbeat": hb_dict,
                        "latest_device_convergence": conv_dict,
                        "unlinked_promise_count": unlinked_promise_count,
                        "unwitnessed_consent_count": unwitnessed_consent_count,
                        "ambiguous_release_count": ambig_count,
                    }
                )
            return out

    def export_canonical_snapshot(self) -> dict[str, Any]:
        """Export a deterministic full snapshot of indexed state in one consistent read transaction."""
        assert self._conn is not None
        with self._read_snapshot():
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
                    SELECT host, src, decision_sha256, schema_version, sig_alg, record_kind,
                           target_key_id, signer_key_id, verdict, ceremony_class, grant_id,
                           proposed_sha256, baseline_sha256, briefing_sha256,
                           target_key_verified, signature_verified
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
                "release_joins": self.query_release_joins(outcome_limit=None, consent_limit=None),
                "promise_joins": self.query_promise_joins(consent_limit=None),
                "unlinked": self.query_unlinked_events(
                    consent_limit=None, conflict_digest_limit=None
                ),
                "audit_events": events,
                "consent_witnesses": witnesses,
                "domain_coverage_rows": coverage,
                "device_convergence_rows": convergence,
            }


# ---------------------------------------------------------------------------
# Atomic serialized full delete-and-rebuild helper
# ---------------------------------------------------------------------------

def _verify_publication_identities_in_dir(
    dir_fd: int,
    abs_db: Path,
    *,
    parent_id: tuple[int, int],
    tmp_name: str,
    tmp_pin_fd: int,
    old_pin_fd: int | None,
    refuse_dest_sidecars: bool = False,
) -> None:
    """Verify ancestor, parent, live-pinned staging leaf, and live-pinned destination leaf identities."""
    try:
        audit_log._check_ancestors_no_symlinks(abs_db)
    except audit_log.AuditFileSecurityError as exc:
        raise IndexFileSecurityError(str(exc)) from exc
    st_parent_now = os.lstat(abs_db.parent)
    if (
        stat.S_ISLNK(st_parent_now.st_mode)
        or not stat.S_ISDIR(st_parent_now.st_mode)
        or (st_parent_now.st_dev, st_parent_now.st_ino) != parent_id
    ):
        raise IndexFileSecurityError(
            f"database parent directory identity changed before publication: {abs_db.parent}"
        )

    _verify_pinned_leaf_in_dir(dir_fd, tmp_name, tmp_pin_fd, label=tmp_name)
    _refuse_orphan_sidecars_in_dir(dir_fd, tmp_name, abs_db.parent / tmp_name)

    if old_pin_fd is None:
        try:
            os.lstat(abs_db.name, dir_fd=dir_fd)
        except FileNotFoundError:
            pass
        else:
            raise IndexFileSecurityError(
                f"unexpected file appeared at rebuild destination before publication: {abs_db}"
            )
    else:
        _verify_pinned_leaf_in_dir(dir_fd, abs_db.name, old_pin_fd, label=str(abs_db))

    if refuse_dest_sidecars:
        _refuse_orphan_sidecars_in_dir(dir_fd, abs_db.name, abs_db)


def _retire_previous_journals_in_dir(
    dir_fd: int,
    abs_db: Path,
    *,
    old_pin_fd: int | None,
) -> None:
    """Under exclusive lock, checkpoint/detach any prior DB journal generation BEFORE `os.replace`.

    Never unlinks orphan sidecars when the destination DB is absent, and never deletes
    sidecars if WAL checkpointing or `PRAGMA journal_mode = DELETE` detachment fails.
    """
    db_name = abs_db.name
    if old_pin_fd is None:
        try:
            os.lstat(db_name, dir_fd=dir_fd)
        except FileNotFoundError:
            _refuse_orphan_sidecars_in_dir(dir_fd, db_name, abs_db)
            return
        raise IndexFileSecurityError(
            f"unexpected file appeared at rebuild destination before journal retirement: {abs_db}"
        )

    st_old = _verify_pinned_leaf_in_dir(dir_fd, db_name, old_pin_fd, label=str(abs_db))
    expected_old_id = (st_old.st_dev, st_old.st_ino)
    hdr_old = os.pread(old_pin_fd, len(SQLITE_HEADER_MAGIC), 0)
    if hdr_old != SQLITE_HEADER_MAGIC:
        raise IndexFileSecurityError(
            f"refusing to retire journals on non-SQLite file: {abs_db}"
        )
    _verify_existing_sidecars_in_dir(dir_fd, db_name)

    # Reconfirm positive tendcf audit-index identity on the latest committed view BEFORE
    # opening ?mode=rw or touching any journal/WAL sidecars (catches in-place mutations by
    # external non-cooperating writers during rebuild).
    _check_existing_replaceable_audit_index_in_dir(dir_fd, abs_db, keep_pin_fd=False)
    _verify_pinned_leaf_in_dir(dir_fd, db_name, old_pin_fd, label=str(abs_db))

    st_parent = os.fstat(dir_fd)
    old_conn = sqlite3.connect(
        abs_db.as_uri() + "?mode=rw",
        uri=True,
        isolation_level=None,
        timeout=_RETIRE_BUSY_TIMEOUT_MS / 1000.0,
    )
    try:
        _verify_connected_db_identity(
            old_conn,
            abs_db,
            dir_fd,
            (st_parent.st_dev, st_parent.st_ino),
            expected_old_id,
        )
        old_conn.execute(f"PRAGMA busy_timeout = {int(_RETIRE_BUSY_TIMEOUT_MS)}")
        try:
            ckpt = old_conn.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()
            if ckpt is None or len(ckpt) < 3:
                raise IndexConflictError(
                    f"SQLite WAL checkpoint returned unexpected result for {abs_db}: {ckpt!r}"
                )
            busy, log_frames, ckpt_frames = int(ckpt[0]), int(ckpt[1]), int(ckpt[2])
            if busy != 0 or log_frames != ckpt_frames:
                raise IndexConflictError(
                    f"cannot retire previous WAL journal for {abs_db}: "
                    f"checkpoint incomplete (busy={busy}, log={log_frames}, checkpointed={ckpt_frames})"
                )
            jm_row = old_conn.execute("PRAGMA journal_mode = DELETE").fetchone()
            jm_val = str(jm_row[0]).lower() if jm_row is not None and len(jm_row) >= 1 else ""
            if jm_val != "delete":
                raise IndexConflictError(
                    f"cannot detach journal mode for {abs_db}: PRAGMA journal_mode=DELETE returned {jm_val!r}"
                )
        except sqlite3.OperationalError as exc:
            raise IndexConflictError(
                f"cannot retire previous SQLite journal for {abs_db}: {exc}"
            ) from exc
        except sqlite3.DatabaseError as exc:
            raise IndexVerificationError(
                f"cannot recover previous SQLite journal for {abs_db}; refusing to delete sidecars: {exc}"
            ) from exc
    finally:
        old_conn.close()

    # Re-verify destination identity against live pin FD after detachment before unlinking residual sidecars.
    _verify_pinned_leaf_in_dir(dir_fd, db_name, old_pin_fd, label=str(abs_db))

    # Remove any residual private sidecars AFTER recovery & detachment succeeded, BEFORE os.replace.
    _unlink_verified_private_sidecars_in_dir(dir_fd, db_name)
    audit_log._fsync_dir_fd(dir_fd)

    # Confirm zero stale sidecars remain before publishing the replacement DB.
    for sname in _sqlite_sidecar_names(db_name):
        try:
            os.lstat(sname, dir_fd=dir_fd)
        except FileNotFoundError:
            continue
        raise IndexConflictError(
            f"unable to retire previous SQLite sidecar {sname} before rebuild publication"
        )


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
    approval_record_files: Sequence[tuple[str, str, Path] | tuple[str, str, Path, str | None]] = (),
    report_row_files: Sequence[Path] = (),
    host_key_ids: Mapping[str, str] | None = None,
    fail_on_quarantine: bool = False,
    _publication_hook: Callable[[str], None] | None = None,
) -> RebuildResult:
    """Atomically construct a fresh SQLite index from scratch solely from verified JSONL sources.

    Serializes against concurrent writers and rebuilds by acquiring the exclusive
    destination lock BEFORE source capture, refuses any destination overlapping
    an input file/directory or unrelated existing regular file before writing
    anything, streams verified records directly into a private `0600` `DELETE`-mode
    temp database, cleanly retires any previous journal generation (`-wal`, `-shm`,
    `-journal`) before `os.replace` via pinned `dir_fd`, and `fsync`s the parent dir.
    """
    if scope not in VALID_SCOPES:
        raise IndexScopeError(f"scope must be one of {sorted(VALID_SCOPES)}, got {scope!r}")
    if scope == "device":
        if host is None:
            raise IndexScopeError("device-scope index requires explicit host")
        _validate_host(host, field="host")
        if src is not None:
            _validate_src(src, field="src")
    elif host is not None or src is not None:
        raise IndexScopeError("fleet-scope index must not pin host or src")

    if not any(
        (jsonl_files, spool_dirs, sink_stream_dirs, sink_roots, approval_record_files, report_row_files)
    ):
        raise IndexVerificationError("rebuild requires at least one input source")

    validated_host_keys: dict[str, str] = {}
    if host_key_ids is not None:
        for k_host, k_id in host_key_ids.items():
            validated_host_keys[_validate_host(k_host, field="host_key_ids.host")] = _validate_key_id(
                k_id, field="host_key_ids.key_id"
            )

    normalized_witness_specs: list[tuple[str, str, Path, str | None]] = []
    for spec in approval_record_files:
        if len(spec) == 3:
            w_host, w_src, w_path = spec
            explicit_key = None
        elif len(spec) == 4:
            w_host, w_src, w_path, explicit_key = spec
        else:
            raise IndexVerificationError("approval_record_files entry must be 3-tuple or 4-tuple")
        w_host = _validate_host(w_host, field="approval_record_files.host")
        w_src = _validate_src(w_src, field="approval_record_files.src")
        mapped_key = validated_host_keys.get(w_host)
        if explicit_key is not None:
            explicit_key = _validate_key_id(explicit_key, field="approval_record_files.expected_target_key_id")
            if mapped_key is not None and mapped_key != explicit_key:
                raise IndexVerificationError(
                    f"conflicting expected_target_key_id for host {w_host}"
                )
            eff_key: str | None = explicit_key
        else:
            eff_key = mapped_key
        normalized_witness_specs.append((w_host, w_src, Path(w_path), eff_key))

    abs_db = _normalize_abs_path(db_path)

    # Pre-flight checks BEFORE creating any directory, lock file, or temporary file.
    _validate_rebuild_destination_disjoint(
        abs_db,
        jsonl_files=jsonl_files,
        spool_dirs=spool_dirs,
        sink_stream_dirs=sink_stream_dirs,
        sink_roots=sink_roots,
        approval_record_files=normalized_witness_specs,
        report_row_files=report_row_files,
    )
    _check_existing_replaceable_audit_index(abs_db)
    abs_db = _ensure_safe_parent_dir(abs_db, create_missing=True)

    tmp_name = f".{abs_db.name}.rebuild.{os.getpid()}.{secrets.token_hex(8)}"
    tmp_path = abs_db.parent / tmp_name

    total_events = 0
    witnesses_loaded = 0
    report_rows_loaded = 0
    streams_seen: set[tuple[str, str]] = set()

    # Serialize rebuild against writers and other rebuilds from BEFORE source capture through publication.
    with _exclusive_db_lock(abs_db, nonblocking=True):
        try:
            with audit_log._open_dir_fd(abs_db.parent, require_private=True) as dfd:
                st_parent = os.fstat(dfd)
                parent_id = (st_parent.st_dev, st_parent.st_ino)

                # Re-verify disjointness and pin exact existing destination inode under exclusive lock.
                _validate_rebuild_destination_disjoint(
                    abs_db,
                    jsonl_files=jsonl_files,
                    spool_dirs=spool_dirs,
                    sink_stream_dirs=sink_stream_dirs,
                    sink_roots=sink_roots,
                    approval_record_files=normalized_witness_specs,
                    report_row_files=report_row_files,
                )
                old_pin_fd, _ = _check_existing_replaceable_audit_index_in_dir(
                    dfd, abs_db, keep_pin_fd=True
                )
                tmp_pin_fd: int | None = None
                replaced = False
                try:
                    try:
                        with AuditIndex(
                            tmp_path,
                            scope=scope,
                            host=host,
                            src=src,
                            journal_mode="DELETE",
                            create=True,
                            _stream_direct=True,
                            _skip_lock=True,
                            _keep_pin_fd=True,
                            _in_memory_journal=True,
                        ) as idx:
                            assert idx._db_id is not None and idx._conn is not None
                            assert idx._pin_fd is not None
                            tmp_pin_fd = idx._pin_fd
                            idx._pin_fd = None
                            tmp_db_id = idx._db_id
                            for jpath in jsonl_files:
                                res = idx.ingest_jsonl_file(Path(jpath))
                                if res.total_verified > 0 or res.quarantine_count > 0:
                                    streams_seen.add((res.host, res.src))
                                total_events += res.inserted

                            for spdir in spool_dirs:
                                res = idx.ingest_spool(Path(spdir))
                                if res.total_verified > 0 or res.quarantine_count > 0:
                                    streams_seen.add((res.host, res.src))
                                total_events += res.inserted

                            for ssdir in sink_stream_dirs:
                                res = idx.ingest_sink_stream(
                                    Path(ssdir), fail_on_quarantine=fail_on_quarantine
                                )
                                if res.total_verified > 0 or res.quarantine_count > 0:
                                    streams_seen.add((res.host, res.src))
                                total_events += res.inserted

                            for sroot in sink_roots:
                                fres = idx.ingest_sink_root(
                                    Path(sroot), fail_on_quarantine=fail_on_quarantine
                                )
                                for sr in fres.streams:
                                    if sr.total_verified > 0 or sr.quarantine_count > 0:
                                        streams_seen.add((sr.host, sr.src))
                                total_events += fres.inserted

                            for w_host, w_src, w_path, exp_key in normalized_witness_specs:
                                w_res = idx.ingest_approval_records_file(
                                    w_path,
                                    host=w_host,
                                    src=w_src,
                                    expected_target_key_id=exp_key,
                                )
                                witnesses_loaded += sum(item.inserted for item in w_res)

                            for rpath in report_row_files:
                                r_res = idx.ingest_report_rows_file(Path(rpath))
                                report_rows_loaded += r_res.inserted

                            _verify_pinned_leaf_in_dir(dfd, tmp_name, tmp_pin_fd, label=tmp_name)
                            _verify_connected_db_identity(idx._conn, tmp_path, dfd, parent_id, tmp_db_id)
                            _refuse_orphan_sidecars_in_dir(dfd, tmp_name, tmp_path)

                        assert tmp_pin_fd is not None
                        _fsync_pinned_file_in_dir(dfd, tmp_name, tmp_pin_fd, enforce_mode=0o600)
                        _refuse_orphan_sidecars_in_dir(dfd, tmp_name, tmp_path)

                        if _publication_hook is not None:
                            _publication_hook("after_build")

                        # Verify parent, live-pinned staging leaf, and live-pinned destination leaf BEFORE touching prior journals.
                        _verify_publication_identities_in_dir(
                            dfd,
                            abs_db,
                            parent_id=parent_id,
                            tmp_name=tmp_name,
                            tmp_pin_fd=tmp_pin_fd,
                            old_pin_fd=old_pin_fd,
                        )

                        # Atomically retire the prior DB's journal generation BEFORE replacing main DB.
                        _retire_previous_journals_in_dir(dfd, abs_db, old_pin_fd=old_pin_fd)

                        if _publication_hook is not None:
                            _publication_hook("after_retire_journals")

                        # Final ancestor, parent, live-pinned staging leaf, live-pinned destination leaf,
                        # post-retirement destination sidecar refusal, and committed-view check immediately
                        # before replace (repeating parent, both pins, and temp/dest sidecar checks after
                        # the committed-view probe so no swap window opens before os.replace).
                        _verify_publication_identities_in_dir(
                            dfd,
                            abs_db,
                            parent_id=parent_id,
                            tmp_name=tmp_name,
                            tmp_pin_fd=tmp_pin_fd,
                            old_pin_fd=old_pin_fd,
                            refuse_dest_sidecars=True,
                        )
                        if old_pin_fd is not None:
                            _check_existing_replaceable_audit_index_in_dir(
                                dfd, abs_db, keep_pin_fd=False
                            )
                            _verify_publication_identities_in_dir(
                                dfd,
                                abs_db,
                                parent_id=parent_id,
                                tmp_name=tmp_name,
                                tmp_pin_fd=tmp_pin_fd,
                                old_pin_fd=old_pin_fd,
                                refuse_dest_sidecars=True,
                            )

                        os.replace(tmp_name, abs_db.name, src_dir_fd=dfd, dst_dir_fd=dfd)
                        replaced = True

                        if _publication_hook is not None:
                            _publication_hook("after_replace")

                        audit_log._fsync_dir_fd(dfd)
                    except BaseException:
                        if not replaced:
                            _cleanup_pinned_file_only_in_dir(dfd, tmp_name, tmp_pin_fd)
                        raise
                finally:
                    if tmp_pin_fd is not None:
                        os.close(tmp_pin_fd)
                    if old_pin_fd is not None:
                        os.close(old_pin_fd)
        except audit_log.AuditFileSecurityError as exc:
            raise IndexFileSecurityError(str(exc)) from exc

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


def _parse_host_key_ids(
    specs: Sequence[str], *, default_host: str | None
) -> dict[str, str]:
    """Parse `--host-key-id` entries (`host=ed25519:<64hex>` or bare `ed25519:<64hex>` with `--host`)."""
    out: dict[str, str] = {}
    for spec in specs:
        if "=" in spec:
            h_raw, k_raw = spec.split("=", 1)
        elif default_host is not None:
            h_raw, k_raw = default_host, spec
        else:
            raise IndexVerificationError(
                "--host-key-id must be 'host=ed25519:<64hex>' (or provide --host)"
            )
        h_name = _validate_host(h_raw, field="host-key-id.host")
        k_id = _validate_key_id(k_raw, field="host-key-id.key_id")
        if h_name in out and out[h_name] != k_id:
            raise IndexVerificationError(f"conflicting --host-key-id entries for host {h_name}")
        out[h_name] = k_id
    return out


def _validate_cli_scope_pins(
    scope: str, pinned_host: str | None, pinned_src: str | None
) -> None:
    """Reject `--pinned-host` / `--pinned-src` when `--scope fleet` is requested."""
    if scope == "fleet" and (pinned_host is not None or pinned_src is not None):
        bad_flags: list[str] = []
        if pinned_host is not None:
            bad_flags.append("--pinned-host")
        if pinned_src is not None:
            bad_flags.append("--pinned-src")
        raise IndexScopeError(
            f"{', '.join(bad_flags)} cannot be used with --scope fleet "
            "(use --host/--src to filter or --scope device)"
        )


def _validate_query_join_filters(args: argparse.Namespace) -> None:
    """Reject unsupported CLI filter combinations instead of silently ignoring them."""
    unsupported_by_mode: dict[str, tuple[tuple[str, str], ...]] = {
        "release": (
            ("domain", "--domain"),
            ("outcome", "--outcome"),
            ("conflict_digest_limit", "--conflict-digest-limit"),
        ),
        "promise": (
            ("goal_sha256", "--goal-sha256"),
            ("verdict", "--verdict"),
            ("outcome_limit", "--outcome-limit"),
            ("conflict_digest_limit", "--conflict-digest-limit"),
        ),
        "unlinked": (
            ("release", "--release"),
            ("goal_sha256", "--goal-sha256"),
            ("verdict", "--verdict"),
            ("domain", "--domain"),
            ("outcome", "--outcome"),
            ("outcome_limit", "--outcome-limit"),
        ),
    }
    bad_flags = [
        flag
        for attr, flag in unsupported_by_mode[args.mode]
        if getattr(args, attr) is not None
    ]
    if bad_flags:
        raise IndexVerificationError(
            f"filter(s) {', '.join(bad_flags)} are not supported with --mode {args.mode}"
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
    p_ing.add_argument(
        "--host-key-id",
        action="append",
        default=[],
        help="expected target key binding ('host=ed25519:<64hex>', or 'ed25519:<64hex>' with --host)",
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
    p_reb.add_argument(
        "--host-key-id",
        action="append",
        default=[],
        help="expected target key binding ('host=ed25519:<64hex>', or 'ed25519:<64hex>' with --host)",
    )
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
    p_jq.add_argument("--limit", type=int, default=None)
    p_jq.add_argument("--offset", type=int, default=0)
    p_jq.add_argument(
        "--outcome-limit",
        type=int,
        default=None,
        help="max embedded promise_outcomes per release in --mode release (default: 256)",
    )
    p_jq.add_argument(
        "--consent-limit",
        type=int,
        default=None,
        help="max embedded consent_decisions per release/promise (default: 64)",
    )
    p_jq.add_argument(
        "--conflict-digest-limit",
        type=int,
        default=None,
        help="max embedded distinct_digests per ambiguous release stamp in --mode unlinked (default: 64)",
    )

    p_st = sub.add_parser("status", help="show per-device or fleet index status")
    p_st.add_argument("--db", type=Path, required=True)
    p_st.add_argument("--scope", choices=("device", "fleet"), default="fleet")
    p_st.add_argument("--pinned-host", default=None)
    p_st.add_argument("--pinned-src", default=None)
    p_st.add_argument("--host", default=None)
    p_st.add_argument("--src", default=None)
    p_st.add_argument("--limit", type=int, default=None)
    p_st.add_argument("--offset", type=int, default=0)

    args = parser.parse_args(argv)
    try:
        if args.cmd == "ingest":
            idx_host = args.host if args.scope == "device" else None
            idx_src = args.src if args.scope == "device" else None
            default_src = args.src if args.src is not None else audit_log.DEFAULT_SRC
            host_key_ids = _parse_host_key_ids(args.host_key_id, default_host=args.host)
            summary: dict[str, Any] = {
                "ok": True,
                "streams": [],
                "witnesses": [],
                "report_rows": [],
            }
            with AuditIndex(args.db, scope=args.scope, host=idx_host, src=idx_src, create=True) as idx:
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
                    w_res = idx.ingest_approval_records_file(
                        w_path,
                        host=w_host,
                        src=w_src,
                        expected_target_key_id=host_key_ids.get(w_host),
                    )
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
            host_key_ids = _parse_host_key_ids(args.host_key_id, default_host=args.host)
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
                host_key_ids=host_key_ids,
                fail_on_quarantine=args.fail_on_quarantine,
            )
            print(json.dumps({"ok": True, **dataclasses.asdict(r_res)}, sort_keys=True))
            return 0

        if args.cmd == "query-joins":
            _validate_cli_scope_pins(args.scope, args.pinned_host, args.pinned_src)
            _validate_query_join_filters(args)
            _validate_pagination(args.limit, args.offset)
            with AuditIndex(
                args.db,
                scope=args.scope,
                host=args.pinned_host,
                src=args.pinned_src,
                create=False,
                read_only=True,
            ) as idx:
                eff_consent_limit = (
                    args.consent_limit
                    if args.consent_limit is not None
                    else DEFAULT_MAX_CONSENTS_PER_RELEASE
                )
                if args.mode == "release":
                    eff_outcome_limit = (
                        args.outcome_limit
                        if args.outcome_limit is not None
                        else DEFAULT_MAX_OUTCOMES_PER_RELEASE
                    )
                    out: Any = idx.query_release_joins(
                        host=args.host,
                        src=args.src,
                        release=args.release,
                        goal_sha256=args.goal_sha256,
                        verdict=args.verdict,
                        limit=args.limit,
                        offset=args.offset,
                        outcome_limit=eff_outcome_limit,
                        consent_limit=eff_consent_limit,
                    )
                elif args.mode == "promise":
                    out = idx.query_promise_joins(
                        host=args.host,
                        src=args.src,
                        release=args.release,
                        domain=args.domain,
                        outcome=args.outcome,
                        limit=args.limit,
                        offset=args.offset,
                        consent_limit=eff_consent_limit,
                    )
                else:
                    eff_conflict_digest_limit = (
                        args.conflict_digest_limit
                        if args.conflict_digest_limit is not None
                        else DEFAULT_MAX_CONFLICT_DIGESTS
                    )
                    out = idx.query_unlinked_events(
                        host=args.host,
                        src=args.src,
                        limit=args.limit,
                        offset=args.offset,
                        consent_limit=eff_consent_limit,
                        conflict_digest_limit=eff_conflict_digest_limit,
                    )
            print(json.dumps(out, sort_keys=True))
            return 0

        if args.cmd == "status":
            _validate_cli_scope_pins(args.scope, args.pinned_host, args.pinned_src)
            _validate_pagination(args.limit, args.offset)
            with AuditIndex(
                args.db,
                scope=args.scope,
                host=args.pinned_host,
                src=args.pinned_src,
                create=False,
                read_only=True,
            ) as idx:
                out = idx.query_fleet_status(
                    host=args.host,
                    src=args.src,
                    limit=args.limit,
                    offset=args.offset,
                )
            print(json.dumps(out, sort_keys=True))
            return 0
    except (AuditIndexError, audit_log.AuditError, sqlite3.Error, OSError, ValueError) as exc:
        print(f"audit-index: error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
