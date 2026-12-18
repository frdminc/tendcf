#!/usr/bin/env python3
"""Pure-stdlib reference enforcement engine for tendcf v9 approval records (issue #76).

Runs under `python3 -I -S` with zero third-party packages, matching
`tools/projector.py`'s bare-host stdlib guarantee.

Implements:
  - Strict JSON parsing (duplicate-key rejection, NaN/Infinity rejection, NFC check),
    type-preserving JCS equality (`jcs_equal`), and RFC 8785 JCS canonicalization
    reused directly from `tools/projector.py`.
  - Pure-stdlib RFC 8032 Ed25519 public-input verification with strict canonical
    encodings (`0 <= S < L`, canonical public key `A` and `R` with `y < p` and
    `(x == 0 && sign == 1)` rejected, small-order `A` and small-order `R` rejected,
    exact cofactorless equation `[S]B == R + [k]A`). Non-constant-time signing
    helpers live exclusively in `tests/approval/_ed25519_test_signer.py`.
  - Crash-safe two-phase durable `ReplayStore` storing generation-versioned
    immutable state files (`replay-store.v<gen>.json`) written via full-loop
    `os.write` + `fsync` + `os.replace` + dir `fsync` BEFORE advancing an
    explicit, independently protected `RollbackAnchor` storing
    `(store_generation, store_sha256)`, with re-entrant thread + advisory `flock`
    locking and authoritative persisted applied baseline.
  - Device-side authoritative goal-diff computation (`compute_authoritative_diff`),
    strict diff validation, confirmed hold-window display with monotonic clock
    validation and boot-epoch binding, microsecond-accurate non-reversible expiry
    tracking, and full enforcement for `per-change`, `standing-enrollment`
    (active, Option B zero-write redelivery, and terminal revocation), and
    `standing-application` covering all 26 items of frdminc/tendcf#76,
    PR #75 R4 #1-#5, and the 2026-11-26 operator rulings.
"""

from __future__ import annotations

import base64
import contextlib
import contextvars
import copy
import dataclasses
import datetime
import errno
import fcntl
import hashlib
import hmac
import importlib.util
import json
import math
import os
import re
import secrets
import stat
import sys
import tempfile
import threading
import unicodedata
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Callable, Collection, Iterator, Mapping


# ---------------------------------------------------------------------------
# Load tools/projector.py for shared pure-stdlib RFC 8785 JCS canonicalization
# ---------------------------------------------------------------------------

def _load_projector_module() -> Any:
    proj_path = Path(__file__).resolve().with_name("projector.py")
    spec = importlib.util.spec_from_file_location("_tendcf_projector_jcs", proj_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"unable to load projector module at {proj_path}")
    mod = importlib.util.module_from_spec(spec)
    # Register in sys.modules BEFORE exec_module (required on Python 3.14+ for
    # annotations / dataclasses lookup; clean up on failure).
    sys.modules[spec.name] = mod
    try:
        spec.loader.exec_module(mod)
    except BaseException:
        sys.modules.pop(spec.name, None)
        raise
    return mod


_PROJECTOR = _load_projector_module()


_V11_CONTRACT_CACHE: Any | None = None
V11_USER_KINDS = frozenset({"artifact-tree", "file", "symlink", "link-writer"})


def _get_v11_contract() -> Any:
    """Lazily load sibling `v11_contract.py` ONLY when Schema v11 operations run.

    Keeps the v9 import closure self-contained so legacy 4-file verifier bundles
    (without `v11_contract.py`) continue to import and enforce v9 cleanly while
    failing closed if v11 is invoked without the sibling module (PR #159 Astra M4).
    """
    global _V11_CONTRACT_CACHE
    if _V11_CONTRACT_CACHE is not None:
        return _V11_CONTRACT_CACHE
    mod_name = "_tendcf_v11_contract"
    existing = sys.modules.get(mod_name)
    if existing is not None:
        _V11_CONTRACT_CACHE = existing
        return existing
    v11_path = Path(__file__).resolve().with_name("v11_contract.py")
    if not v11_path.is_file():
        raise MalformedRecordError(
            "missing_v11_contract",
            f"v11_contract.py not found alongside approval_enforce.py at {v11_path}",
        )
    spec = importlib.util.spec_from_file_location(mod_name, v11_path)
    if spec is None or spec.loader is None:
        raise MalformedRecordError(
            "missing_v11_contract",
            f"unable to load v11_contract module at {v11_path}",
        )
    mod = importlib.util.module_from_spec(spec)
    sys.modules[mod_name] = mod
    try:
        spec.loader.exec_module(mod)
    except BaseException:
        sys.modules.pop(mod_name, None)
        raise
    _V11_CONTRACT_CACHE = mod
    return mod


# ---------------------------------------------------------------------------
# Constants and compiled patterns
# ---------------------------------------------------------------------------

SUPPORTED_SCHEMA_VERSION = 11
SUPPORTED_SCHEMA_VERSIONS = frozenset({9, 11})
# Explicit historical baseline versions allowed in upward version_bump migrations.
# Reserved Schema v10 (Android profile/agent-id) is deliberately excluded so v10
# cannot be smuggled in as either a baseline or proposed goal version (PR #161 M1).
LEGACY_MIGRATION_BASE_VERSIONS = frozenset({1, 2, 3, 4, 5, 6, 7, 8, 9})
LATEST_SCHEMA_VERSION = 11
MAX_SAFE_INT = 2**53 - 1  # 9007199254740991 (RFC 8785 IEEE-754 exact int ceiling)
TRUST_DOMAIN = "device-trust"
ALLOWED_STANDING_DEVICE_TRUST_KINDS = frozenset({"supervisor"})

SUPPORTED_SIG_ALGS = frozenset({"ed25519"})
RECORD_KINDS = frozenset({"per-change", "standing-enrollment", "standing-application"})
CEREMONY_CLASSES = ("ordinary", "privileged", "baseline")
CEREMONY_RANK: dict[str, int] = {"ordinary": 1, "privileged": 2, "baseline": 3}
STANDING_MODES = frozenset(
    {"standing-approval", "hold-window", "wait-for-user", "standing-refusal"}
)
MODE_RESTRICTIVENESS: dict[str, int] = {
    "standing-approval": 1,
    "hold-window": 2,
    "wait-for-user": 3,
    "standing-refusal": 4,
}
VERDICTS = frozenset({"accept", "reject", "withdraw"})
GRANT_STATES = frozenset({"active", "revoked"})

GOAL_COVERAGE_VALUES = frozenset(
    {"comprehensive", "not-yet-migrated", "deliberately-unmanaged"}
)
DIFF_COVERAGE_VALUES = GOAL_COVERAGE_VALUES | frozenset({"undeclared"})

KEY_ID_RE = re.compile(r"^ed25519:[0-9a-f]{64}\Z")
ED25519_SIG_RE = re.compile(r"^ed25519-sig:[0-9a-f]{128}\Z")
SHA256_RE = re.compile(r"^sha256:[0-9a-f]{64}\Z")
RAW_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}\Z")
ACTUATION_ID_RE = re.compile(r"^[0-9a-f]{32}\Z")
GRANT_ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,62}\Z")
NONCE_RE = re.compile(r"^[!-~]{22,128}\Z")
UTC_TS_RE = re.compile(
    r"^([0-9]{4})-(0[1-9]|1[0-2])-(0[1-9]|[12][0-9]|3[01])"
    r"T([01][0-9]|2[0-3]):([0-5][0-9]):([0-5][0-9])Z\Z"
)
INTERNAL_UTC_TS_RE = re.compile(
    r"^([0-9]{4})-(0[1-9]|1[0-2])-(0[1-9]|[12][0-9]|3[01])"
    r"T([01][0-9]|2[0-3]):([0-5][0-9]):([0-5][0-9])(?:\.([0-9]{6}))?Z\Z"
)
STORE_VERSION_FILE_RE = re.compile(r"^replay-store\.v([0-9]+)\.json\Z")

_COMMON_KEYS = frozenset(
    {"schema_version", "record_kind", "host", "signer", "sig_alg", "signature"}
)
_PER_CHANGE_ALLOWED = _COMMON_KEYS | frozenset(
    {
        "baseline_sha256",
        "proposed_sha256",
        "nonce",
        "approval_seq",
        "briefing_sha256",
        "verdict",
        "refused",
        "ceremony_class",
    }
)
_ENROLLMENT_REVOKED_ALLOWED = _COMMON_KEYS | frozenset(
    {"grant_id", "generation", "grant_state"}
)
_ENROLLMENT_ACTIVE_ALLOWED = _ENROLLMENT_REVOKED_ALLOWED | frozenset(
    {
        "nonce",
        "mode",
        "hold_seconds",
        "covered_signers",
        "class",
        "developer_mode",
        "not_after",
    }
)
_APPLICATION_ALLOWED = _COMMON_KEYS | frozenset(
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
_DIFF_ALLOWED_KEYS = frozenset(
    {
        "schema_version",
        "host",
        "baseline_sha256",
        "proposed_sha256",
        "version_bump",
        "hunks",
        "coverage_changes",
    }
)


# ---------------------------------------------------------------------------
# Typed exceptions & results
# ---------------------------------------------------------------------------

class EnforcementError(Exception):
    """Base refusal error carrying a machine-readable code and local detail."""

    def __init__(self, code: str, message: str, **details: Any) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message
        self.details = details


class StoreRollbackError(EnforcementError):
    """Rollback, store loss, corruption, partial restore, or voided store."""


class ClockRollbackError(EnforcementError):
    """UTC or monotonic clock moved backward, non-finite, or crossed boot epoch."""


class MalformedRecordError(EnforcementError):
    """JSON syntax, duplicate key, non-NFC, schema, or schema_version violation."""


class SignatureError(EnforcementError):
    """Algorithm/prefix mismatch or invalid/non-canonical Ed25519 signature."""


class TrustRootError(EnforcementError):
    """Trust root violation (host key trusted, missing/wrong baseline signer role)."""


class NonceError(EnforcementError):
    """Missing, reused, scope-mismatched, or invalid ceremony/enrollment nonce."""


class ReplayError(EnforcementError):
    """Replay, stale generation/seq, equivocation, tombstone, or persisted reject."""


class ScopeError(EnforcementError):
    """Target host, hash, carve-out, class, migration, expiry, hold, or mode refusal."""


@dataclasses.dataclass(frozen=True)
class EnrollmentReceipt:
    """External delivery receipt — identical shape for initial accept and Option B redelivery."""

    status: str
    host: str
    grant_id: str
    generation: int
    grant_state: str


@dataclasses.dataclass(frozen=True)
class ApplicationResult:
    decision: str  # "applied" | "held" | "parked"
    host: str
    grant_id: str
    generation: int
    application_seq: int
    proposed_sha256: str
    effective_mode: str
    hold_seconds: int | None = None
    hold_id: str | None = None


@dataclasses.dataclass(frozen=True)
class PerChangeResult:
    decision: str  # "applied" | "rejected" | "withdrawn"
    host: str
    proposed_sha256: str
    approval_seq: int | None
    cancelled_holds: tuple[str, ...] = ()


# ---------------------------------------------------------------------------
# Strict JSON parsing, NFC validation, and JCS canonicalization / equality
# ---------------------------------------------------------------------------

def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"non-JSON constant {token!r} is forbidden")


def _check_nfc(node: Any, path: str = "") -> None:
    """Verify every key and string value is Unicode NFC-normalized."""
    stack: list[tuple[str, Any]] = [(path, node)]
    while stack:
        cur_path, cur = stack.pop()
        if isinstance(cur, dict):
            for k, v in cur.items():
                here = f"{cur_path}/{k}"
                if not unicodedata.is_normalized("NFC", k):
                    raise MalformedRecordError(
                        "non_nfc_string", f"{here} (key) is not NFC-normalized"
                    )
                stack.append((here, v))
        elif isinstance(cur, list):
            for idx, v in enumerate(cur):
                stack.append((f"{cur_path}/{idx}", v))
        elif isinstance(cur, str):
            if not unicodedata.is_normalized("NFC", cur):
                raise MalformedRecordError(
                    "non_nfc_string", f"{cur_path or '<root>'} is not NFC-normalized"
                )


def parse_strict_json(raw: bytes | str) -> Any:
    """Parse JSON strictly: reject duplicate keys, NaN/Infinity, bad UTF-8, and non-NFC."""
    if isinstance(raw, bytes):
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise MalformedRecordError("invalid_utf8", f"not valid UTF-8: {exc}") from exc
    elif isinstance(raw, str):
        text = raw
    else:
        raise MalformedRecordError("invalid_input", "raw input must be bytes or str")

    try:
        doc = json.loads(
            text,
            object_pairs_hook=_PROJECTOR._reject_duplicate_keys,
            parse_constant=_reject_json_constant,
        )
    except json.JSONDecodeError as exc:
        raise MalformedRecordError("invalid_json", f"JSON parse error: {exc}") from exc
    except (ValueError, RecursionError) as exc:
        raise MalformedRecordError("duplicate_or_invalid_json", str(exc)) from exc

    _check_nfc(doc)
    return doc


def jcs_dumps(obj: Any) -> bytes:
    """Return RFC 8785 JCS canonical UTF-8 bytes using projector.py's pure-stdlib encoder."""
    try:
        return _PROJECTOR._stdlib_jcs_dumps(obj)
    except (ValueError, TypeError, OverflowError) as exc:
        raise MalformedRecordError("jcs_unrepresentable", str(exc)) from exc


def jcs_equal(a: Any, b: Any) -> bool:
    """Type-preserving JSON equality via canonical RFC 8785 JCS bytes.

    Unlike Python `==`, this never aliases `True == 1` or `False == 0`.
    """
    return hmac.compare_digest(jcs_dumps(a), jcs_dumps(b))


def canonical_sha256(doc: Any) -> str:
    """Return `sha256:<64 hex>` digest of the RFC 8785 JCS canonical bytes of `doc`."""
    return "sha256:" + hashlib.sha256(jcs_dumps(doc)).hexdigest()


def signing_payload_bytes(record: dict[str, Any]) -> bytes:
    """Return canonical JCS bytes of `record` with top-level `signature` removed (C-5)."""
    unsigned = {k: v for k, v in record.items() if k != "signature"}
    return jcs_dumps(unsigned)


def _is_exact_int(value: Any) -> bool:
    return type(value) is int


def _is_exact_bool(value: Any) -> bool:
    return type(value) is bool


# ---------------------------------------------------------------------------
# Pure-stdlib RFC 8032 Ed25519 Verification (public inputs only, Item 11)
# ---------------------------------------------------------------------------

ED25519_P = 2**255 - 19
ED25519_L = 2**252 + 27742317777372353535851937790883648493
ED25519_D = (-121665 * pow(121666, ED25519_P - 2, ED25519_P)) % ED25519_P
_SQRT_M1 = pow(2, (ED25519_P - 1) // 4, ED25519_P)

# Extended homogeneous coordinates (X, Y, Z, T) on -x^2 + y^2 = 1 + d*x^2*y^2
_Point = tuple[int, int, int, int]
_NEUTRAL_POINT: _Point = (0, 1, 1, 0)


def _ed25519_recover_x(y: int, sign: int) -> int | None:
    """RFC 8032 §5.1.3 strict canonical x-coordinate recovery."""
    if y < 0 or y >= ED25519_P:
        return None
    u = (y * y - 1) % ED25519_P
    v = (ED25519_D * y * y + 1) % ED25519_P
    v3 = pow(v, 3, ED25519_P)
    v7 = (v3 * v3 % ED25519_P) * v % ED25519_P
    x = (
        (u * v3 % ED25519_P)
        * pow((u * v7) % ED25519_P, (ED25519_P - 5) // 8, ED25519_P)
    ) % ED25519_P
    vx2 = (v * x * x) % ED25519_P
    if vx2 == u:
        pass
    elif vx2 == (-u) % ED25519_P:
        x = (x * _SQRT_M1) % ED25519_P
    else:
        return None
    if x == 0 and sign == 1:
        # Non-canonical encoding of x = 0 with sign bit 1 MUST be rejected.
        return None
    if (x & 1) != sign:
        x = ED25519_P - x
    return x


def ed25519_decompress_point(encoded: bytes) -> _Point | None:
    """Strictly decode a 32-byte canonical Edwards25519 point (RFC 8032 §5.1.3)."""
    if not isinstance(encoded, (bytes, bytearray)) or len(encoded) != 32:
        return None
    val = int.from_bytes(encoded, "little")
    sign = val >> 255
    y = val & ((1 << 255) - 1)
    if y >= ED25519_P:
        return None
    x = _ed25519_recover_x(y, sign)
    if x is None:
        return None
    return (x, y, 1, (x * y) % ED25519_P)


def _point_add(p1: _Point, p2: _Point) -> _Point:
    """RFC 8032 §5.1.4 unified extended-coordinate addition for a = -1."""
    x1, y1, z1, t1 = p1
    x2, y2, z2, t2 = p2
    a = ((y1 - x1) * (y2 - x2)) % ED25519_P
    b = ((y1 + x1) * (y2 + x2)) % ED25519_P
    c = (2 * t1 * t2 * ED25519_D) % ED25519_P
    d = (2 * z1 * z2) % ED25519_P
    e = (b - a) % ED25519_P
    f = (d - c) % ED25519_P
    g = (d + c) % ED25519_P
    h = (b + a) % ED25519_P
    return (
        (e * f) % ED25519_P,
        (g * h) % ED25519_P,
        (f * g) % ED25519_P,
        (e * h) % ED25519_P,
    )


def _point_mul(scalar: int, pt: _Point) -> _Point:
    """Scalar multiplication over public inputs (verification only)."""
    acc = _NEUTRAL_POINT
    cur = pt
    k = scalar
    while k > 0:
        if k & 1:
            acc = _point_add(acc, cur)
        cur = _point_add(cur, cur)
        k >>= 1
    return acc


def _point_equal(p1: _Point, p2: _Point) -> bool:
    if (p1[0] * p2[2] - p2[0] * p1[2]) % ED25519_P != 0:
        return False
    if (p1[1] * p2[2] - p2[1] * p1[2]) % ED25519_P != 0:
        return False
    return True


_BASE_Y = (4 * pow(5, ED25519_P - 2, ED25519_P)) % ED25519_P
_BASE_X = _ed25519_recover_x(_BASE_Y, 0)
assert _BASE_X is not None
_BASE_POINT: _Point = (_BASE_X, _BASE_Y, 1, (_BASE_X * _BASE_Y) % ED25519_P)


def verify_ed25519(pubkey_bytes: bytes, msg_bytes: bytes, sig_bytes: bytes) -> bool:
    """Strictly verify RFC 8032 pure Ed25519 signature with canonical encodings.

    Enforces (aligned with libsodium / `ed25519-dalek::verify_strict`):
      - `len(pubkey_bytes) == 32`, `len(sig_bytes) == 64`
      - `0 <= S < L` (non-malleable scalar)
      - Canonical public key `A` (`y < p`, reject `x == 0 && sign == 1`)
      - Reject small-order public key `A` (`[8]A == O`)
      - Canonical `R` (`y < p`, reject `x == 0 && sign == 1`)
      - Reject small-order `R` (`[8]R == O`)
      - Exact cofactorless equation `[S]B == R + [k]A`
    """
    if (
        not isinstance(pubkey_bytes, (bytes, bytearray))
        or not isinstance(msg_bytes, (bytes, bytearray))
        or not isinstance(sig_bytes, (bytes, bytearray))
    ):
        return False
    if len(pubkey_bytes) != 32 or len(sig_bytes) != 64:
        return False

    r_bytes = bytes(sig_bytes[:32])
    s = int.from_bytes(sig_bytes[32:], "little")
    if s >= ED25519_L:
        return False

    pt_a = ed25519_decompress_point(bytes(pubkey_bytes))
    if pt_a is None:
        return False
    if _point_equal(_point_mul(8, pt_a), _NEUTRAL_POINT):
        return False

    pt_r = ed25519_decompress_point(r_bytes)
    if pt_r is None:
        return False
    if _point_equal(_point_mul(8, pt_r), _NEUTRAL_POINT):
        return False

    k = (
        int.from_bytes(
            hashlib.sha512(r_bytes + bytes(pubkey_bytes) + bytes(msg_bytes)).digest(),
            "little",
        )
        % ED25519_L
    )
    lhs = _point_mul(s, _BASE_POINT)
    rhs = _point_add(pt_r, _point_mul(k, pt_a))
    return _point_equal(lhs, rhs)


def key_id_from_pubkey(pubkey_bytes: bytes) -> str:
    if len(pubkey_bytes) != 32:
        raise ValueError("Ed25519 public key must be 32 bytes")
    return "ed25519:" + pubkey_bytes.hex()


def verify_record_signature(record: dict[str, Any]) -> None:
    """Verify X-trust-06 algorithm binding and strict canonical pure Ed25519 signature."""
    sig_alg = record.get("sig_alg")
    signer = record.get("signer")
    signature = record.get("signature")

    if not isinstance(sig_alg, str) or sig_alg not in SUPPORTED_SIG_ALGS:
        raise SignatureError("unsupported_sig_alg", f"unsupported sig_alg {sig_alg!r}")
    if not isinstance(signer, str) or not isinstance(signature, str):
        raise SignatureError("malformed_signature_fields", "signer and signature must be strings")

    if sig_alg == "ed25519":
        if not KEY_ID_RE.match(signer):
            raise SignatureError(
                "sig_alg_signer_mismatch",
                f"signer {signer!r} does not match sig_alg 'ed25519' prefix/format",
            )
        if not ED25519_SIG_RE.match(signature):
            raise SignatureError(
                "sig_alg_signature_mismatch",
                "signature does not match 'ed25519-sig:<128 lowercase hex>'",
            )
        pubkey_bytes = bytes.fromhex(signer.split(":", 1)[1])
        sig_bytes = bytes.fromhex(signature.split(":", 1)[1])
        payload = signing_payload_bytes(record)
        if not verify_ed25519(pubkey_bytes, payload, sig_bytes):
            raise SignatureError(
                "invalid_signature",
                "RFC 8032 canonical Ed25519 signature verification failed",
            )
    else:
        raise SignatureError("unsupported_sig_alg", f"unsupported sig_alg {sig_alg!r}")


# ---------------------------------------------------------------------------
# Strict UTC timestamp & monotonic clock helpers (Items 17 & 18)
# ---------------------------------------------------------------------------

def parse_utc_timestamp(value: Any, *, field: str = "not_after") -> datetime.datetime:
    """Strictly parse `YYYY-MM-DDTHH:MM:SSZ` with real calendar validation.

    Refuses fractional seconds, numeric offsets, trailing newlines, and
    impossible dates (e.g. Feb 30 or Feb 29 on a non-leap year). No maximum
    horizon cap is imposed (operator ruling 2026-11-26, Item 17).
    """
    if not isinstance(value, str):
        raise MalformedRecordError("invalid_timestamp", f"{field} must be a string")
    match = UTC_TS_RE.match(value)
    if match is None:
        raise MalformedRecordError(
            "invalid_timestamp_format",
            f"{field} {value!r} is not YYYY-MM-DDTHH:MM:SSZ",
        )
    year, month, day, hour, minute, second = (int(g) for g in match.groups())
    try:
        return datetime.datetime(
            year, month, day, hour, minute, second, tzinfo=datetime.timezone.utc
        )
    except ValueError as exc:
        raise MalformedRecordError(
            "impossible_calendar_date",
            f"{field} {value!r} is not a valid calendar date: {exc}",
        ) from exc


def _parse_internal_utc_timestamp(value: Any, *, field: str = "last_seen_utc") -> datetime.datetime:
    """Parse internal store UTC timestamps preserving optional 6-digit microseconds."""
    if not isinstance(value, str):
        raise MalformedRecordError("invalid_timestamp", f"{field} must be a string")
    match = INTERNAL_UTC_TS_RE.match(value)
    if match is None:
        raise MalformedRecordError(
            "invalid_timestamp_format",
            f"{field} {value!r} is not a valid internal UTC timestamp",
        )
    year, month, day, hour, minute, second = (int(match.group(i)) for i in range(1, 7))
    micro = int(match.group(7)) if match.group(7) is not None else 0
    try:
        return datetime.datetime(
            year, month, day, hour, minute, second, micro, tzinfo=datetime.timezone.utc
        )
    except ValueError as exc:
        raise MalformedRecordError(
            "impossible_calendar_date",
            f"{field} {value!r} is not a valid calendar date: {exc}",
        ) from exc


def format_utc_timestamp(dt: datetime.datetime) -> str:
    """Format UTC datetime preserving microsecond precision when non-zero."""
    if dt.tzinfo is None:
        raise ValueError("datetime must be timezone-aware UTC")
    utc = dt.astimezone(datetime.timezone.utc)
    if utc.microsecond:
        return utc.strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    return utc.strftime("%Y-%m-%dT%H:%M:%SZ")


def _coerce_utc(now_utc: datetime.datetime | str) -> datetime.datetime:
    """Coerce UTC observation without truncating microseconds."""
    if isinstance(now_utc, str):
        return _parse_internal_utc_timestamp(now_utc, field="now_utc")
    if isinstance(now_utc, datetime.datetime):
        if now_utc.tzinfo is None:
            raise ValueError("now_utc must be timezone-aware")
        return now_utc.astimezone(datetime.timezone.utc)
    raise TypeError("now_utc must be a timezone-aware datetime or UTC ISO string")


def _coerce_mono(now_mono: Any) -> float:
    """Validate finite, non-negative, non-boolean monotonic timestamp (Item 18)."""
    if isinstance(now_mono, bool) or not isinstance(now_mono, (int, float)):
        raise ClockRollbackError(
            "invalid_monotonic_time",
            f"now_mono must be a finite non-negative number, got {type(now_mono).__name__}",
        )
    val = float(now_mono)
    if not math.isfinite(val) or val < 0.0:
        raise ClockRollbackError(
            "invalid_monotonic_time",
            f"now_mono must be finite and >= 0, got {now_mono!r}",
        )
    return val


def _validate_boot_epoch(boot_epoch: Any) -> str:
    if not isinstance(boot_epoch, str) or not boot_epoch or "\n" in boot_epoch:
        raise ClockRollbackError(
            "invalid_boot_epoch",
            "boot_epoch must be a non-empty single-line string",
        )
    _check_nfc(boot_epoch, "boot_epoch")
    return boot_epoch


# ---------------------------------------------------------------------------
# Structural validation matching schema/approval-record.schema.json (v9)
# ---------------------------------------------------------------------------

def validate_approval_record_shape(record: Any) -> dict[str, Any]:
    """Validate an approval record against supported schema rules (v9 or v11)."""
    if not isinstance(record, dict):
        raise MalformedRecordError("not_object", "approval record must be a JSON object")

    schema_version = record.get("schema_version")
    if not _is_exact_int(schema_version) or schema_version not in SUPPORTED_SCHEMA_VERSIONS:
        raise MalformedRecordError(
            "unsupported_schema_version",
            f"schema_version must be in {sorted(SUPPORTED_SCHEMA_VERSIONS)}, got {schema_version!r}",
        )
    if schema_version == 11:
        rep_err = _get_v11_contract().check_v11_repertoire_and_nfc(record)
        if rep_err is not None:
            raise MalformedRecordError(rep_err[0], rep_err[1])

    missing_common = _COMMON_KEYS - set(record)
    if missing_common:
        raise MalformedRecordError(
            "missing_required_fields",
            f"missing required common fields: {sorted(missing_common)}",
        )

    kind = record["record_kind"]
    if not isinstance(kind, str) or kind not in RECORD_KINDS:
        raise MalformedRecordError("invalid_record_kind", f"invalid record_kind {kind!r}")

    if not isinstance(record["host"], str) or not KEY_ID_RE.match(record["host"]):
        raise MalformedRecordError("invalid_host", f"invalid host key_id {record['host']!r}")
    if not isinstance(record["signer"], str) or not record["signer"]:
        raise MalformedRecordError("invalid_signer", "signer must be a non-empty string")
    if not isinstance(record["sig_alg"], str) or not record["sig_alg"]:
        raise MalformedRecordError("invalid_sig_alg", "sig_alg must be a non-empty string")
    if not isinstance(record["signature"], str) or not record["signature"]:
        raise MalformedRecordError("invalid_signature_str", "signature must be a non-empty string")

    if kind == "per-change":
        extra = set(record) - _PER_CHANGE_ALLOWED
        if extra:
            raise MalformedRecordError("unexpected_fields", f"unexpected fields: {sorted(extra)}")
        required = {"proposed_sha256", "nonce", "approval_seq", "verdict", "ceremony_class"}
        missing = required - set(record)
        if missing:
            raise MalformedRecordError("missing_required_fields", f"missing: {sorted(missing)}")
        if "baseline_sha256" in record:
            if not isinstance(record["baseline_sha256"], str) or not SHA256_RE.match(
                record["baseline_sha256"]
            ):
                raise MalformedRecordError("invalid_baseline_sha256", "invalid baseline_sha256")
        if not isinstance(record["proposed_sha256"], str) or not SHA256_RE.match(
            record["proposed_sha256"]
        ):
            raise MalformedRecordError("invalid_proposed_sha256", "invalid proposed_sha256")
        if "briefing_sha256" in record:
            if not isinstance(record["briefing_sha256"], str) or not SHA256_RE.match(
                record["briefing_sha256"]
            ):
                raise MalformedRecordError("invalid_briefing_sha256", "invalid briefing_sha256")
        if not isinstance(record["nonce"], str) or not NONCE_RE.match(record["nonce"]):
            raise MalformedRecordError("invalid_nonce", "invalid nonce format/length")
        seq = record["approval_seq"]
        if not _is_exact_int(seq) or seq < 0 or seq > MAX_SAFE_INT:
            raise MalformedRecordError("invalid_approval_seq", "approval_seq out of range")
        verdict = record["verdict"]
        if not isinstance(verdict, str) or verdict not in VERDICTS:
            raise MalformedRecordError("invalid_verdict", f"invalid verdict {verdict!r}")
        if verdict == "reject":
            refused = record.get("refused")
            if (
                not isinstance(refused, list)
                or not refused
                or not all(isinstance(x, str) for x in refused)
            ):
                raise MalformedRecordError(
                    "invalid_refused", "verdict 'reject' requires non-empty string list 'refused'"
                )
        elif "refused" in record:
            raise MalformedRecordError(
                "unexpected_refused", "'refused' is only permitted when verdict is 'reject'"
            )
        cc = record["ceremony_class"]
        if not isinstance(cc, str) or cc not in CEREMONY_CLASSES:
            raise MalformedRecordError("invalid_ceremony_class", f"invalid ceremony_class {cc!r}")
        if schema_version == 11 and verdict == "accept" and cc in ("privileged", "baseline"):
            if "briefing_sha256" not in record:
                raise MalformedRecordError(
                    "missing_briefing_sha256",
                    f"v11 per-change accept at ceremony_class {cc!r} requires briefing_sha256 (O-2)",
                )

    elif kind == "standing-enrollment":
        grant_state = record.get("grant_state")
        if not isinstance(grant_state, str) or grant_state not in GRANT_STATES:
            raise MalformedRecordError("invalid_grant_state", f"invalid grant_state {grant_state!r}")
        grant_id = record.get("grant_id")
        if not isinstance(grant_id, str) or not GRANT_ID_RE.match(grant_id):
            raise MalformedRecordError("invalid_grant_id", f"invalid grant_id {grant_id!r}")
        gen = record.get("generation")
        if not _is_exact_int(gen) or gen < 1 or gen > MAX_SAFE_INT:
            raise MalformedRecordError("invalid_generation", "generation out of range")

        if grant_state == "revoked":
            extra = set(record) - _ENROLLMENT_REVOKED_ALLOWED
            if extra:
                raise MalformedRecordError(
                    "unexpected_revocation_fields",
                    f"revocation forbids fields: {sorted(extra)}",
                )
        else:  # active
            extra = set(record) - _ENROLLMENT_ACTIVE_ALLOWED
            if extra:
                raise MalformedRecordError("unexpected_fields", f"unexpected fields: {sorted(extra)}")
            required = {
                "grant_id",
                "generation",
                "grant_state",
                "nonce",
                "mode",
                "covered_signers",
                "class",
                "developer_mode",
            }
            missing = required - set(record)
            if missing:
                raise MalformedRecordError("missing_required_fields", f"missing: {sorted(missing)}")
            if not isinstance(record["nonce"], str) or not NONCE_RE.match(record["nonce"]):
                raise MalformedRecordError("invalid_nonce", "invalid enrollment nonce")
            mode = record["mode"]
            if not isinstance(mode, str) or mode not in STANDING_MODES:
                raise MalformedRecordError("invalid_mode", f"invalid mode {mode!r}")
            if mode == "hold-window":
                hs = record.get("hold_seconds")
                if not _is_exact_int(hs) or hs < 1 or hs > MAX_SAFE_INT:
                    raise MalformedRecordError(
                        "invalid_hold_seconds", "hold-window requires valid hold_seconds"
                    )
            elif "hold_seconds" in record:
                raise MalformedRecordError(
                    "unexpected_hold_seconds", "hold_seconds is only allowed for mode hold-window"
                )
            covered = record["covered_signers"]
            if (
                not isinstance(covered, list)
                or not covered
                or not all(isinstance(k, str) and KEY_ID_RE.match(k) for k in covered)
            ):
                raise MalformedRecordError(
                    "invalid_covered_signers", "covered_signers must be non-empty list of key_ids"
                )
            if len(set(covered)) != len(covered):
                raise MalformedRecordError(
                    "duplicate_covered_signers", "covered_signers must not contain duplicates"
                )
            if covered != sorted(covered):
                raise MalformedRecordError(
                    "unsorted_covered_signers",
                    "covered_signers must be in ascending byte order",
                )
            grant_class = record["class"]
            if not isinstance(grant_class, str) or grant_class not in CEREMONY_CLASSES:
                raise MalformedRecordError("invalid_class", f"invalid class {grant_class!r}")
            dev_mode = record["developer_mode"]
            if not _is_exact_bool(dev_mode):
                raise MalformedRecordError("invalid_developer_mode", "developer_mode must be bool")
            if dev_mode and grant_class != "ordinary":
                raise MalformedRecordError(
                    "developer_mode_non_ordinary",
                    "developer_mode: true is permitted only for class 'ordinary' (R6)",
                )
            needs_not_after = mode in ("standing-approval", "hold-window") or dev_mode
            if needs_not_after and "not_after" not in record:
                raise MalformedRecordError(
                    "missing_not_after",
                    "not_after is required for standing-approval, hold-window, and developer_mode",
                )
            if "not_after" in record:
                parse_utc_timestamp(record["not_after"], field="not_after")

    elif kind == "standing-application":
        extra = set(record) - _APPLICATION_ALLOWED
        if extra:
            raise MalformedRecordError("unexpected_fields", f"unexpected fields: {sorted(extra)}")
        required = {
            "grant_id",
            "generation",
            "application_seq",
            "enrollment_nonce",
            "baseline_sha256",
            "proposed_sha256",
            "ceremony_class",
        }
        missing = required - set(record)
        if missing:
            raise MalformedRecordError("missing_required_fields", f"missing: {sorted(missing)}")
        if not isinstance(record["grant_id"], str) or not GRANT_ID_RE.match(record["grant_id"]):
            raise MalformedRecordError("invalid_grant_id", "invalid grant_id")
        gen = record["generation"]
        if not _is_exact_int(gen) or gen < 1 or gen > MAX_SAFE_INT:
            raise MalformedRecordError("invalid_generation", "generation out of range")
        aseq = record["application_seq"]
        if not _is_exact_int(aseq) or aseq < 1 or aseq > MAX_SAFE_INT:
            raise MalformedRecordError("invalid_application_seq", "application_seq out of range")
        if not isinstance(record["enrollment_nonce"], str) or not NONCE_RE.match(
            record["enrollment_nonce"]
        ):
            raise MalformedRecordError("invalid_enrollment_nonce", "invalid enrollment_nonce")
        if not isinstance(record["baseline_sha256"], str) or not SHA256_RE.match(
            record["baseline_sha256"]
        ):
            raise MalformedRecordError("invalid_baseline_sha256", "invalid baseline_sha256")
        if not isinstance(record["proposed_sha256"], str) or not SHA256_RE.match(
            record["proposed_sha256"]
        ):
            raise MalformedRecordError("invalid_proposed_sha256", "invalid proposed_sha256")
        cc = record["ceremony_class"]
        if not isinstance(cc, str) or cc not in CEREMONY_CLASSES:
            raise MalformedRecordError("invalid_ceremony_class", f"invalid ceremony_class {cc!r}")

    return record


# ---------------------------------------------------------------------------
# Crash-safe two-phase durable ReplayStore & independent RollbackAnchor (Item 1)
# ---------------------------------------------------------------------------

@dataclasses.dataclass(frozen=True)
class AnchorState:
    store_generation: int
    store_sha256: str


class RollbackAnchor:
    """Abstract monotonic anchor stored outside the replay store rollback domain."""

    supports_nonblocking_lock: bool = False

    def read(self) -> AnchorState | None:
        raise NotImplementedError

    def write(self, state: AnchorState) -> None:
        raise NotImplementedError

    def try_locked(self) -> contextlib.AbstractContextManager[None]:
        """Optional nonblocking lock context manager (R26 M4); raises StoreRollbackError('anchor_lock_timeout', ...) if contended."""
        raise NotImplementedError

    try_locked._is_abstract_rollback_anchor_try_locked = True  # type: ignore[attr-defined]


class InMemoryRollbackAnchor(RollbackAnchor):
    """In-memory hardware-counter/Keystore stand-in for hermetic tests."""

    def __init__(self, initial: AnchorState | None = None) -> None:
        self._state = initial

    def read(self) -> AnchorState | None:
        return self._state

    def write(self, state: AnchorState) -> None:
        self._state = state


class FullfsyncTracker:
    """Per-call tally of `F_FULLFSYNC` -> `os.fsync` downgrades (Issue #151 item 6, Round 2).

    A tracker only counts downgrades observed while it is the active scope on the *current* thread/context
    (`contextvars`), so consecutive calls never inherit one another's result and concurrent threads never cross-count.
    Nested scopes also credit every enclosing scope.
    """

    __slots__ = ("count", "_parent")

    def __init__(self, parent: "FullfsyncTracker | None" = None) -> None:
        self.count = 0
        self._parent = parent

    @property
    def downgraded(self) -> bool:
        return self.count > 0

    def record(self) -> None:
        node: FullfsyncTracker | None = self
        while node is not None:
            node.count += 1
            node = node._parent


_FULLFSYNC_TRACKER: contextvars.ContextVar["FullfsyncTracker | None"] = contextvars.ContextVar(
    "tendcf_fullfsync_tracker", default=None
)


@contextmanager
def fullfsync_tracking() -> Iterator[FullfsyncTracker]:
    """Scope in which durable-fsync downgrades are tallied for *this call only* (thread/context local)."""
    tracker = FullfsyncTracker(_FULLFSYNC_TRACKER.get())
    token = _FULLFSYNC_TRACKER.set(tracker)
    try:
        yield tracker
    finally:
        _FULLFSYNC_TRACKER.reset(token)


def fullfsync_downgrade_count() -> int:
    """Downgrades observed in the active `fullfsync_tracking()` scope (0 outside any scope)."""
    tracker = _FULLFSYNC_TRACKER.get()
    return tracker.count if tracker is not None else 0


def fullfsync_downgraded() -> bool:
    """True iff the active `fullfsync_tracking()` scope observed an `F_FULLFSYNC` -> `os.fsync` fallback.

    Surfaced as `fullfsync_downgraded` in the device `status` / `run` reports so an operator can see that durability on
    the volume was weaker than the requested full flush during *that call*; it never changes any decision.
    """
    return fullfsync_downgrade_count() > 0


_FULLFSYNC_TOLERATED_ERRNOS = (
    errno.ENOTSUP,
    getattr(errno, "EOPNOTSUPP", errno.ENOTSUP),
    errno.EINVAL,
    errno.ENOTTY,
)


def _record_fullfsync_downgrade() -> None:
    tracker = _FULLFSYNC_TRACKER.get()
    if tracker is not None:
        tracker.record()


def probe_fullfsync_fd(fd: int) -> bool:
    """Strictly read-only `F_FULLFSYNC` capability probe on an already-open (possibly `O_RDONLY`) fd.

    Returns True iff a full flush was accepted. On platforms without `F_FULLFSYNC` returns True (nothing to downgrade).
    Any `OSError` (the tolerated `ENOTSUP`/`EOPNOTSUPP`/`EINVAL`/`ENOTTY` set, or any other failure of this diagnostic)
    is recorded as a downgrade for the active tracker and returns False: the probe writes nothing and never raises.
    """
    fullsync = getattr(fcntl, "F_FULLFSYNC", None)
    if fullsync is None:
        return True
    try:
        fcntl.fcntl(fd, fullsync)
    except OSError:
        _record_fullfsync_downgrade()
        return False
    return True


def _durable_fsync_fd(fd: int) -> None:
    """Flush file or directory state to durable storage (`os.fsync` + Darwin `F_FULLFSYNC`).

    An `F_FULLFSYNC` that the volume does not support (`ENOTSUP`/`EOPNOTSUPP`/`EINVAL`/`ENOTTY`) is tolerated but
    counted in the active `fullfsync_tracking()` scope, never silently dropped (Issue #151 item 6 / PR #155 R1 L4).
    """
    os.fsync(fd)
    fullsync = getattr(fcntl, "F_FULLFSYNC", None)
    if fullsync is not None:
        try:
            fcntl.fcntl(fd, fullsync)
        except OSError as exc:
            if exc.errno not in _FULLFSYNC_TOLERATED_ERRNOS:
                raise
            _record_fullfsync_downgrade()


def _atomic_write_file(
    path: Path,
    data: bytes,
    *,
    before_replace_hook: Callable[[], None] | None = None,
) -> None:
    """Atomically write all bytes via short-write loop + fsync + os.replace + dir fsync."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(dir=str(path.parent), prefix=f".{path.name}.tmp-")
    tmp_path = Path(tmp_name)
    try:
        try:
            view = memoryview(data)
            while view:
                written = os.write(fd, view)
                if written <= 0:
                    raise OSError("short write")
                view = view[written:]
            _durable_fsync_fd(fd)
        finally:
            os.close(fd)
        if before_replace_hook is not None:
            before_replace_hook()
        os.replace(tmp_path, path)
        dir_fd = os.open(str(path.parent), os.O_RDONLY)
        try:
            _durable_fsync_fd(dir_fd)
        finally:
            os.close(dir_fd)
    except BaseException:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def _atomic_write_file_at_dfd(
    dir_fd: int,
    fname: str,
    data: bytes,
    *,
    mode: int = 0o600,
    before_replace_hook: Callable[[], None] | None = None,
) -> None:
    """Atomically write all bytes strictly relative to pinned `dir_fd` (`O_CREAT|O_EXCL|O_NOFOLLOW`, `fsync`, `os.replace`, dir `fsync`; R25 H3)."""
    if not fname or fname in (".", "..") or "/" in fname or "\x00" in fname:
        raise ValueError(f"invalid target filename: {fname!r}")
    tmp_name = f".{fname}.tmp-{os.getpid()}-{secrets.token_hex(8)}"
    wflags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    fd = os.open(tmp_name, wflags, mode, dir_fd=dir_fd)
    try:
        try:
            os.fchmod(fd, mode)
            view = memoryview(data)
            while view:
                written = os.write(fd, view)
                if written <= 0:
                    raise OSError("short write")
                view = view[written:]
            _durable_fsync_fd(fd)
        finally:
            os.close(fd)
        if before_replace_hook is not None:
            before_replace_hook()
        os.replace(tmp_name, fname, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
        _durable_fsync_fd(dir_fd)
    except BaseException:
        try:
            os.unlink(tmp_name, dir_fd=dir_fd)
        except OSError:
            pass
        raise


MAX_ANCHOR_FILE_BYTES = 65536
MAX_STORE_FILE_BYTES = 16 * 1024 * 1024
MAX_OUTSTANDING_NONCES = 256
DEFAULT_NONCE_TTL_SECONDS = 86400
MAX_NONCE_TTL_SECONDS = 366 * 86400
# Default dedicated revocation headroom is 1/16 of the store cap (1 MiB of the 16 MiB cap).
REVOCATION_HEADROOM_DIVISOR = 16


def _open_dir_fd_nofollow(directory: Path, *, require_owned: bool = True, require_private: bool = False) -> int:
    flags = (
        os.O_RDONLY
        | getattr(os, "O_DIRECTORY", 0)
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    dfd = os.open(os.fspath(directory), flags)
    try:
        st = os.fstat(dfd)
        if not stat.S_ISDIR(st.st_mode):
            raise OSError(f"{directory} is not a directory")
        if require_owned and st.st_uid != os.geteuid():
            raise OSError(f"{directory} owned by uid {st.st_uid} != expected uid {os.geteuid()}")
        if require_private and (st.st_mode & 0o077):
            raise OSError(f"{directory} has unsafe permissions 0o{stat.S_IMODE(st.st_mode):o}")
        return dfd
    except BaseException:
        os.close(dfd)
        raise


def _read_regular_file_at(
    dir_fd: int,
    name: str,
    *,
    max_bytes: int,
    label: str,
    require_owned: bool = True,
    require_private: bool = False,
) -> bytes:
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    fd = os.open(name, flags, dir_fd=dir_fd)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise OSError(f"{label} is not a regular file")
        if require_owned and st.st_uid != os.geteuid():
            raise OSError(f"{label} owned by uid {st.st_uid} != expected uid {os.geteuid()}")
        if require_private and (st.st_mode & 0o077):
            raise OSError(f"{label} has unsafe permissions 0o{stat.S_IMODE(st.st_mode):o}")
        if st.st_size > max_bytes:
            raise OSError(f"{label} size {st.st_size} exceeds cap {max_bytes}")
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, min(65536, max_bytes - total + 1))
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise OSError(f"{label} exceeds cap {max_bytes}")
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        os.close(fd)


class FileRollbackAnchor(RollbackAnchor):
    """File-backed monotonic rollback anchor for simulation (separate rollback domain)."""

    def __init__(self, path: Path | str, *, require_private: bool = False) -> None:
        self.path = Path(path)
        self.require_private = bool(require_private)

    def read(self) -> AnchorState | None:
        if not self.require_private:
            if not os.path.lexists(os.fspath(self.path)):
                return None
        try:
            if self.require_private:
                # Same pinned no-follow walk `write()` uses (existing-only): `read()` and `write()` can never resolve
                # a different directory (e.g. through `symlink/..`). A missing ancestor means "no anchor yet".
                try:
                    pfd = _open_or_create_private_dir_fd(self.path.parent, create=False)
                except FileNotFoundError:
                    return None
            else:
                pfd = _open_dir_fd_nofollow(self.path.parent, require_owned=True, require_private=False)
            try:
                raw = _read_regular_file_at(
                    pfd,
                    self.path.name,
                    max_bytes=MAX_ANCHOR_FILE_BYTES,
                    label="rollback anchor",
                    require_owned=True,
                    require_private=self.require_private,
                )
            finally:
                os.close(pfd)
            doc = parse_strict_json(raw)
        except FileNotFoundError:
            return None
        except (OSError, MalformedRecordError) as exc:
            raise StoreRollbackError(
                "anchor_corrupt", f"rollback anchor unreadable/corrupt: {exc}"
            ) from exc
        if (
            not isinstance(doc, dict)
            or set(doc) != {"store_generation", "store_sha256"}
            or not _is_exact_int(doc.get("store_generation"))
            or doc["store_generation"] < 0
            or doc["store_generation"] > MAX_SAFE_INT
            or not isinstance(doc.get("store_sha256"), str)
            or not RAW_SHA256_HEX_RE.match(doc["store_sha256"])
        ):
            raise StoreRollbackError("anchor_corrupt", "rollback anchor has invalid shape")
        return AnchorState(
            store_generation=doc["store_generation"],
            store_sha256=doc["store_sha256"],
        )

    def write(self, state: AnchorState) -> None:
        if (
            not _is_exact_int(state.store_generation)
            or state.store_generation < 0
            or state.store_generation > MAX_SAFE_INT
            or not isinstance(state.store_sha256, str)
            or not RAW_SHA256_HEX_RE.match(state.store_sha256)
        ):
            raise ValueError("invalid AnchorState")
        payload = jcs_dumps(
            {
                "store_generation": state.store_generation,
                "store_sha256": state.store_sha256,
            }
        )
        if not self.require_private:
            _atomic_write_file(self.path, payload)
            return
        try:
            pfd = _open_or_create_private_dir_fd(self.path.parent)
        except OSError as exc:
            raise StoreRollbackError(
                "anchor_parent_unsafe",
                f"rollback anchor parent {self.path.parent} refused (require_private): {exc}",
            ) from exc
        try:
            _atomic_write_file_at_dfd(pfd, self.path.name, payload, mode=0o600)
        finally:
            os.close(pfd)


# Darwin keeps a few well-known top-level aliases (`/var -> private/var`, `/tmp -> private/tmp`, `/etc -> private/etc`).
# They are the ONLY symlinks the private-parent walk follows, and only at that exact path with that exact target.
_DARWIN_TOP_LEVEL_ALIASES: dict[str, str] = {
    "/var": "private/var",
    "/tmp": "private/tmp",
    "/etc": "private/etc",
}


def _open_or_create_private_dir_fd(
    directory: Path, *, os_aliases: Mapping[str, str] | None = None, create: bool = True
) -> int:
    """Open `directory` as an owned, private (`0o700`) dir fd, creating missing parents, via a no-follow walk from `/`.

    Issue #151 item 2 (Round 2 hardening). Every component is opened component-by-component with
    `O_DIRECTORY|O_NOFOLLOW` relative to the previous pinned fd, so there is no check-then-open window and no
    intermediate (existing or missing-descendant) symlink is ever followed. The only exception is the exact Darwin OS
    alias table (`/var`, `/tmp`, `/etc` -> `private/...`, root-owned, exact target, directly under `/`).

    - Pre-existing ancestors must be a directory owned by root or the effective user and not group/world-writable
      unless sticky (so `/tmp` and `/dev/shm` keep working); `/` itself is the trusted root (writability only).
    - The pre-existing final directory is never chmod-ed: it must be owned by the effective user with no `0o077` bit.
    - A directory created here is `mkdir(0o700)`; its pinned fd is `fstat`-checked (directory, owned by the effective
      user) BEFORE `fchmod(0o700)` and then re-checked for `(mode & 0o077) == 0`.
    - With `create=True` the containing directory of EVERY effective-user-owned component on the walk is `fsync`ed on
      every call (not only when this call created the entry), so a retry after a failed flush, or an overlapping
      creator that won the `mkdir` race, still establishes ancestor durability before success is reported.
    - `create=False` is the existing-only variant used by `FileRollbackAnchor.read()`: same walk, never creates or
      fsyncs, raises `FileNotFoundError` for a missing component.
    - Any `..` component is refused BEFORE any normalisation (lexical collapsing of `symlink/..` would name a
      different directory than the kernel resolves).
    - Any refusal raises `OSError` (callers map it to `anchor_parent_unsafe`); no fd is leaked or double-closed.
    """
    aliases = (_DARWIN_TOP_LEVEL_ALIASES if sys.platform == "darwin" else {}) if os_aliases is None else os_aliases
    euid = os.geteuid()
    raw_dir = os.fspath(directory)
    if "\x00" in raw_dir:
        raise OSError("path contains a NUL byte")
    if not raw_dir.startswith("/"):
        raw_dir = os.getcwd() + "/" + raw_dir
    if ".." in raw_dir.split("/"):
        raise OSError(f"{directory} contains a '..' component; refusing to normalise it")
    directory = Path(raw_dir)
    dir_flags = (
        os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    )
    root_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_CLOEXEC", 0)
    parts = [p for p in os.fspath(directory).split("/") if p and p != "."]
    cur_fd = os.open("/", root_flags)
    try:
        st = os.fstat(cur_fd)
        if not stat.S_ISDIR(st.st_mode) or ((st.st_mode & 0o022) and not (st.st_mode & stat.S_ISVTX)):
            raise OSError("root directory is not a trusted non-writable directory")
        walked = ""  # canonical path of cur_fd, built only from components opened without following symlinks
        alias_hops = 0
        while parts:
            name = parts.pop(0)
            is_final = not parts
            created = False
            try:
                nxt_fd = os.open(name, dir_flags, dir_fd=cur_fd)
            except FileNotFoundError:
                if not create:
                    raise
                try:
                    os.mkdir(name, 0o700, dir_fd=cur_fd)
                    created = True
                except FileExistsError:
                    pass  # lost a race: re-open and verify below, never chmod a directory we did not create
                nxt_fd = os.open(name, dir_flags, dir_fd=cur_fd)
            except OSError as exc:
                if exc.errno not in (errno.ELOOP, errno.ENOTDIR, getattr(errno, "EMLINK", -1)):
                    raise
                lst = os.lstat(name, dir_fd=cur_fd)
                if not stat.S_ISLNK(lst.st_mode):
                    raise OSError(f"{walked}/{name} is not a directory") from exc
                full = f"{walked}/{name}"
                target = os.readlink(name, dir_fd=cur_fd)
                if (
                    alias_hops != 0
                    or aliases.get(full) != target
                    or lst.st_uid not in (0, euid)
                ):
                    raise OSError(f"{full} is a symlink; refusing to follow it") from exc
                alias_hops += 1
                parts = [p for p in target.split("/") if p] + parts
                continue
            try:
                nst = os.fstat(nxt_fd)
                if not stat.S_ISDIR(nst.st_mode):
                    raise OSError(f"{walked}/{name} is not a directory")
                if created:
                    if nst.st_uid != euid:
                        raise OSError(f"{walked}/{name} created but owned by uid {nst.st_uid} != {euid}")
                    os.fchmod(nxt_fd, 0o700)
                    nst = os.fstat(nxt_fd)
                    if nst.st_uid != euid or (nst.st_mode & 0o077):
                        raise OSError(f"{walked}/{name} is not an owned private directory")
                elif is_final:
                    if nst.st_uid != euid:
                        raise OSError(f"{walked}/{name} owned by uid {nst.st_uid} != expected uid {euid}")
                    if nst.st_mode & 0o077:
                        raise OSError(f"{walked}/{name} has unsafe permissions 0o{stat.S_IMODE(nst.st_mode):o}")
                else:
                    if nst.st_uid not in (0, euid):
                        raise OSError(f"ancestor {walked}/{name} owned by untrusted uid {nst.st_uid}")
                    if (nst.st_mode & 0o022) and not (nst.st_mode & stat.S_ISVTX):
                        raise OSError(f"ancestor {walked}/{name} is group/world-writable and not sticky")
                if create and nst.st_uid == euid:
                    # Flush the containing directory on EVERY write, not only on the mkdir-success path: a failed
                    # earlier flush leaves the entry visible, and a retry must still make it durable before success.
                    _durable_fsync_fd(cur_fd)
            except BaseException:
                os.close(nxt_fd)
                raise
            old_fd = cur_fd
            cur_fd = nxt_fd
            os.close(old_fd)
            walked = f"{walked}/{name}"
        st = os.fstat(cur_fd)
        if not stat.S_ISDIR(st.st_mode) or st.st_uid != euid or (st.st_mode & 0o077):
            raise OSError(f"{directory} is not an owned private directory")
        return cur_fd
    except BaseException:
        os.close(cur_fd)
        raise


def _fresh_store_state(
    host: str,
    *,
    store_generation: int = 0,
    applied_baseline_goal: dict[str, Any] | None = None,
    applied_hwm: dict[str, Any] | None = None,
    applied_v11_tombstone_context_sha256: str | None = None,
    applied_prior_goal_sha256: str | None = None,
    consumed_recovery_nonces: Collection[str] = (),
) -> dict[str, Any]:
    base_copy = copy.deepcopy(applied_baseline_goal) if applied_baseline_goal is not None else None
    base_sha = canonical_sha256(base_copy) if base_copy is not None else None
    doc: dict[str, Any] = {
        "store_version": 2,
        "host": host,
        "store_generation": store_generation,
        "voided": False,
        "void_reason": None,
        "approval_seq": -1,
        "last_seen_utc": None,
        "applied_baseline_goal": base_copy,
        "applied_baseline_sha256": base_sha,
        "pending_actuation": None,
        "persisted_rejects": {},
        "outstanding_nonces": {},
        "grants": {},
        "pending_holds": {},
    }
    if applied_hwm is not None:
        doc["applied_hwm"] = copy.deepcopy(applied_hwm)
    if applied_v11_tombstone_context_sha256 is not None:
        doc["applied_v11_tombstone_context_sha256"] = applied_v11_tombstone_context_sha256
        doc["applied_prior_goal_sha256"] = applied_prior_goal_sha256
    if consumed_recovery_nonces:
        doc["consumed_recovery_nonces"] = list(consumed_recovery_nonces)
    return doc


def _validate_store_shape(doc: Any, expected_host: str) -> dict[str, Any]:
    if not isinstance(doc, dict):
        raise StoreRollbackError("store_corrupt", "replay store root is not a JSON object")
    required = {
        "store_version",
        "host",
        "store_generation",
        "voided",
        "void_reason",
        "approval_seq",
        "last_seen_utc",
        "applied_baseline_goal",
        "applied_baseline_sha256",
        "pending_actuation",
        "persisted_rejects",
        "outstanding_nonces",
        "grants",
        "pending_holds",
    }
    optional = {
        "applied_hwm",
        "applied_v11_tombstone_context_sha256",
        "applied_prior_goal_sha256",
        "consumed_recovery_nonces",
        "pending_legacy_vetoes",
    }
    if not required.issubset(set(doc)) or not set(doc).issubset(required | optional):
        raise StoreRollbackError(
            "store_corrupt",
            f"replay store keys mismatch: missing={sorted(required - set(doc))}, extra={sorted(set(doc) - (required | optional))}",
        )
    if "applied_hwm" in doc and doc["applied_hwm"] is not None and not isinstance(doc["applied_hwm"], dict):
        raise StoreRollbackError("store_corrupt", "invalid applied_hwm")
    for v11_k in ("applied_v11_tombstone_context_sha256", "applied_prior_goal_sha256"):
        if v11_k in doc and doc[v11_k] is not None:
            if not isinstance(doc[v11_k], str) or not RAW_SHA256_HEX_RE.match(doc[v11_k]):
                raise StoreRollbackError("store_corrupt", f"invalid {v11_k}")
    if "consumed_recovery_nonces" in doc:
        crn = doc["consumed_recovery_nonces"]
        if not isinstance(crn, list) or not all(isinstance(x, str) and NONCE_RE.match(x) for x in crn):
            raise StoreRollbackError("store_corrupt", "invalid consumed_recovery_nonces")
    if "pending_legacy_vetoes" in doc:
        plv = doc["pending_legacy_vetoes"]
        if not isinstance(plv, dict):
            raise StoreRollbackError("store_corrupt", "invalid pending_legacy_vetoes")
        for psha, fam_map in plv.items():
            if not isinstance(psha, str) or not SHA256_RE.match(psha) or not isinstance(fam_map, dict) or not fam_map:
                raise StoreRollbackError("store_corrupt", "invalid pending_legacy_vetoes entry")
            for fam, vrec in fam_map.items():
                if (
                    fam not in ("v9", "v11")
                    or not isinstance(vrec, dict)
                    or set(vrec) != {"recorded_utc", "refused", "signer"}
                    or not isinstance(vrec["recorded_utc"], str)
                    or not isinstance(vrec["refused"], list)
                    or not all(isinstance(r, str) for r in vrec["refused"])
                    or not isinstance(vrec["signer"], str)
                ):
                    raise StoreRollbackError("store_corrupt", "invalid pending_legacy_vetoes family record")
                try:
                    _parse_internal_utc_timestamp(vrec["recorded_utc"], field="pending_legacy_vetoes.recorded_utc")
                except MalformedRecordError as exc:
                    raise StoreRollbackError("store_corrupt", f"invalid pending_legacy_vetoes timestamp: {exc}") from exc
    if not _is_exact_int(doc["store_version"]) or doc["store_version"] != 2:
        raise StoreRollbackError(
            "store_corrupt", f"unsupported store_version {doc['store_version']!r}"
        )
    if doc["host"] != expected_host:
        raise StoreRollbackError("store_host_mismatch", "replay store belongs to a different host")
    if (
        not _is_exact_int(doc["store_generation"])
        or doc["store_generation"] < 0
        or doc["store_generation"] > MAX_SAFE_INT
    ):
        raise StoreRollbackError("store_corrupt", "invalid store_generation")
    if not _is_exact_bool(doc["voided"]):
        raise StoreRollbackError("store_corrupt", "invalid voided flag")
    if doc["void_reason"] is not None and not isinstance(doc["void_reason"], str):
        raise StoreRollbackError("store_corrupt", "invalid void_reason")
    if (
        not _is_exact_int(doc["approval_seq"])
        or doc["approval_seq"] < -1
        or doc["approval_seq"] > MAX_SAFE_INT
    ):
        raise StoreRollbackError("store_corrupt", "invalid approval_seq")
    if doc["last_seen_utc"] is not None:
        try:
            _parse_internal_utc_timestamp(doc["last_seen_utc"], field="last_seen_utc")
        except MalformedRecordError as exc:
            raise StoreRollbackError("store_corrupt", f"invalid last_seen_utc: {exc}") from exc
    base_goal = doc["applied_baseline_goal"]
    base_sha = doc["applied_baseline_sha256"]
    if base_goal is None:
        if base_sha is not None:
            raise StoreRollbackError(
                "store_corrupt", "applied_baseline_sha256 set without applied_baseline_goal"
            )
    else:
        if not isinstance(base_goal, dict) or not isinstance(base_sha, str) or not SHA256_RE.match(base_sha):
            raise StoreRollbackError("store_corrupt", "invalid applied_baseline_goal/sha256")
        if not hmac.compare_digest(canonical_sha256(base_goal), base_sha):
            raise StoreRollbackError(
                "store_corrupt", "applied_baseline_sha256 does not match applied_baseline_goal"
            )
    pa = doc["pending_actuation"]
    if pa is not None:
        pa_base_keys = {"actuation_id", "proposed_sha256", "proposed_goal", "baseline_sha256"}
        if (
            not isinstance(pa, dict)
            or (set(pa) != pa_base_keys and set(pa) != (pa_base_keys | {"device_tx"}))
            or ("device_tx" in pa and not isinstance(pa["device_tx"], dict))
            or not isinstance(pa["actuation_id"], str)
            or not ACTUATION_ID_RE.match(pa["actuation_id"])
            or not isinstance(pa["proposed_sha256"], str)
            or not SHA256_RE.match(pa["proposed_sha256"])
            or not isinstance(pa["proposed_goal"], dict)
            or (
                pa["baseline_sha256"] is not None
                and (
                    not isinstance(pa["baseline_sha256"], str)
                    or not SHA256_RE.match(pa["baseline_sha256"])
                )
            )
            or not hmac.compare_digest(canonical_sha256(pa["proposed_goal"]), pa["proposed_sha256"])
        ):
            raise StoreRollbackError("store_corrupt", "invalid pending_actuation record")
    for dict_key in ("persisted_rejects", "outstanding_nonces", "grants", "pending_holds"):
        if not isinstance(doc[dict_key], dict):
            raise StoreRollbackError("store_corrupt", f"store field {dict_key!r} is not an object")
    return doc


class ReplayStore:
    """Serialized, crash-safe, two-phase rollback-protected replay store per host.

    Requires an explicit `anchor: RollbackAnchor` from an independent rollback
    domain (no default adjacent file in `store_dir`). Use `ReplayStore.provision()`
    to initialize a brand-new store; opening an unprovisioned or missing store
    fails closed.
    """

    def __init__(
        self,
        store_dir: Path | str,
        host: str,
        *,
        anchor: RollbackAnchor,
        require_private: bool = False,
        max_store_bytes: int = MAX_STORE_FILE_BYTES,
        revocation_headroom_bytes: int | None = None,
    ) -> None:
        if not isinstance(host, str) or not KEY_ID_RE.match(host):
            raise ValueError(f"invalid host key_id: {host!r}")
        if not (
            isinstance(anchor, RollbackAnchor)
            or (callable(getattr(anchor, "read", None)) and callable(getattr(anchor, "write", None)))
        ):
            raise TypeError(
                "ReplayStore requires an explicit RollbackAnchor from an independent rollback domain"
            )
        if not _is_exact_int(max_store_bytes) or max_store_bytes < 512 or max_store_bytes > MAX_STORE_FILE_BYTES:
            raise ValueError(f"max_store_bytes must be in 512..{MAX_STORE_FILE_BYTES}")
        # Issue #151 item 3: ordinary writes stop `revocation_headroom_bytes` short of the DoS cap so that
        # terminal revocations (and the fail-closed void) can still be recorded cleanly near the cap.
        if revocation_headroom_bytes is None:
            revocation_headroom_bytes = max_store_bytes // REVOCATION_HEADROOM_DIVISOR
        if (
            not _is_exact_int(revocation_headroom_bytes)
            or revocation_headroom_bytes < 0
            or revocation_headroom_bytes > max_store_bytes // 2
        ):
            raise ValueError(f"revocation_headroom_bytes must be an integer in 0..{max_store_bytes // 2}")
        self.revocation_headroom_bytes = revocation_headroom_bytes
        self.store_dir = Path(store_dir)
        if isinstance(anchor, FileRollbackAnchor):
            # Fail closed on resolution failure and reject store_dir itself or any resolved descendant!
            store_resolved = self.store_dir.resolve(strict=False)
            anchor_resolved = anchor.path.resolve(strict=False)
            if anchor_resolved == store_resolved or anchor_resolved.is_relative_to(store_resolved):
                raise ValueError(
                    "FileRollbackAnchor must live outside store_dir (cannot be store_dir or any descendant)"
                )
        self.lock_path = self.store_dir / "replay-store.lock"
        self.host = host
        self.anchor = anchor
        self.require_private = bool(require_private)
        self.max_store_bytes = max_store_bytes
        self._thread_lock = threading.RLock()
        self._lock_depth: int = 0
        self._lock_fd: int | None = None
        self._lock_dir_fd: int | None = None
        self._lock_dir_st: os.stat_result | None = None
        self._in_actuation_tx: bool = False
        self.write_count: int = 0
        self.nonce_consume_count: int = 0
        self._seen_nonces_memory: set[str] = set()

    @classmethod
    def provision(
        cls,
        store_dir: Path | str,
        host: str,
        *,
        anchor: RollbackAnchor,
        baseline_goal: dict[str, Any] | None = None,
        applied_hwm: dict[str, Any] | None = None,
        applied_v11_tombstone_context_sha256: str | None = None,
        applied_prior_goal_sha256: str | None = None,
        require_private: bool = False,
        max_store_bytes: int = MAX_STORE_FILE_BYTES,
        revocation_headroom_bytes: int | None = None,
        before_anchor_hook: Callable[[], None] | None = None,
    ) -> "ReplayStore":
        """Explicitly provision a brand-new replay store and anchor."""
        baseline_snap = copy.deepcopy(baseline_goal) if baseline_goal is not None else None
        store = cls(
            store_dir,
            host,
            anchor=anchor,
            require_private=require_private,
            max_store_bytes=max_store_bytes,
            revocation_headroom_bytes=revocation_headroom_bytes,
        )
        if baseline_snap is not None:
            validate_goal_file_basics(baseline_snap, host)
        with store.locked():
            if store.anchor.read() is not None:
                raise StoreRollbackError(
                    "already_provisioned",
                    "cannot provision store while rollback anchor already exists",
                )
            if store._list_version_files():
                raise StoreRollbackError(
                    "already_provisioned",
                    "cannot provision store while versioned store files already exist",
                )
            initial = _fresh_store_state(
                host,
                store_generation=0,
                applied_baseline_goal=baseline_snap,
                applied_hwm=applied_hwm,
                applied_v11_tombstone_context_sha256=applied_v11_tombstone_context_sha256,
                applied_prior_goal_sha256=applied_prior_goal_sha256,
            )
            store._two_phase_commit_unlocked(
                initial,
                before_anchor_hook=before_anchor_hook,
                count_write=False,
            )
        return store

    def version_path(self, generation: int) -> Path:
        return self.store_dir / f"replay-store.v{generation}.json"

    def _list_version_files(self) -> list[Path]:
        if self._lock_dir_fd is not None:
            dfd = self._lock_dir_fd
            owns_dfd = False
        else:
            if not os.path.lexists(os.fspath(self.store_dir)):
                return []
            try:
                dfd = _open_dir_fd_nofollow(
                    self.store_dir, require_owned=True, require_private=self.require_private
                )
            except OSError as exc:
                raise StoreRollbackError("store_unreadable", f"store_dir unsafe/unreadable: {exc}") from exc
            owns_dfd = True
        try:
            names = sorted(os.listdir(dfd))
            out: list[Path] = []
            for name in names:
                if not STORE_VERSION_FILE_RE.match(name):
                    continue
                try:
                    st = os.lstat(name, dir_fd=dfd)
                except OSError:
                    continue
                if stat.S_ISREG(st.st_mode) or stat.S_ISLNK(st.st_mode) or stat.S_ISFIFO(st.st_mode):
                    out.append(self.store_dir / name)
            return out
        finally:
            if owns_dfd:
                os.close(dfd)

    def _assert_locked_store_dir_unchanged(self) -> None:
        """Verify live `store_dir` still refers to the exact directory locked by `self.locked()` (R26 H1)."""
        if self._lock_dir_fd is None or self._lock_dir_st is None:
            return
        try:
            live_st = os.stat(os.fspath(self.store_dir))
        except OSError as exc:
            raise StoreRollbackError(
                "anchor_state_changed",
                f"replay-store directory unavailable after lock acquisition: {exc}",
            ) from exc
        if live_st.st_dev != self._lock_dir_st.st_dev or live_st.st_ino != self._lock_dir_st.st_ino:
            raise StoreRollbackError(
                "anchor_state_changed",
                "replay-store directory volume changed after lock acquisition; refusing commit",
            )
        if self._lock_fd is not None:
            try:
                lock_st = os.fstat(self._lock_fd)
                cur_lock_st = os.lstat("replay-store.lock", dir_fd=self._lock_dir_fd)
            except OSError as exc:
                raise StoreRollbackError(
                    "anchor_state_changed",
                    f"replay-store.lock missing or unreadable on locked store_dir: {exc}",
                ) from exc
            if cur_lock_st.st_dev != lock_st.st_dev or cur_lock_st.st_ino != lock_st.st_ino:
                raise StoreRollbackError(
                    "anchor_state_changed",
                    "held replay-store.lock no longer matches locked store_dir; refusing commit",
                )

    @property
    def current_store_path(self) -> Path | None:
        anchor_state = self.anchor.read()
        if anchor_state is None:
            return None
        return self.version_path(anchor_state.store_generation)

    @contextmanager
    def locked(self, *, create_if_missing: bool = True, nonblocking: bool = False) -> Iterator[None]:
        """Re-entrant in-process RLock + cross-process advisory flock retaining pinned `store_dir` fd (R26 H1 + M3)."""
        if create_if_missing and not os.path.lexists(os.fspath(self.store_dir)):
            self.store_dir.mkdir(parents=True, mode=0o700, exist_ok=True)
        if nonblocking:
            if not self._thread_lock.acquire(blocking=False):
                raise StoreRollbackError(
                    "store_lock_busy",
                    "replay-store in-process lock is held by another thread",
                )
        else:
            self._thread_lock.acquire()
        try:
            if self._lock_depth == 0:
                try:
                    dfd = _open_dir_fd_nofollow(
                        self.store_dir, require_owned=True, require_private=self.require_private
                    )
                except OSError as exc:
                    raise StoreRollbackError(
                        "store_lock_unsafe", f"store_dir unsafe before lock: {exc}"
                    ) from exc
                lock_flags = (
                    (os.O_CREAT if create_if_missing else 0)
                    | os.O_RDWR
                    | getattr(os, "O_NOFOLLOW", 0)
                    | getattr(os, "O_NONBLOCK", 0)
                    | getattr(os, "O_CLOEXEC", 0)
                )
                try:
                    dfd_st = os.fstat(dfd)
                    try:
                        lock_fd = (
                            os.open("replay-store.lock", lock_flags, 0o600, dir_fd=dfd)
                            if create_if_missing
                            else os.open("replay-store.lock", lock_flags, dir_fd=dfd)
                        )
                    except FileNotFoundError as exc:
                        raise StoreRollbackError(
                            "store_lock_missing", f"replay-store.lock missing: {exc}"
                        ) from exc
                    except OSError as exc:
                        raise StoreRollbackError(
                            "store_lock_unsafe", f"cannot safely open replay-store.lock: {exc}"
                        ) from exc
                    try:
                        st = os.fstat(lock_fd)
                        if not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid():
                            raise StoreRollbackError(
                                "store_lock_unsafe",
                                "replay-store.lock must be a regular file owned by current user",
                            )
                        if self.require_private and (st.st_mode & 0o077):
                            raise StoreRollbackError(
                                "store_lock_unsafe",
                                f"replay-store.lock has unsafe permissions 0o{stat.S_IMODE(st.st_mode):o}",
                            )
                        if create_if_missing:
                            os.fchmod(lock_fd, 0o600)
                        if nonblocking:
                            try:
                                fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                            except BlockingIOError as exc:
                                raise StoreRollbackError(
                                    "store_lock_busy", "replay-store.lock is held by another operation"
                                ) from exc
                            except OSError as exc:
                                if exc.errno in (errno.EAGAIN, errno.EWOULDBLOCK):
                                    raise StoreRollbackError(
                                        "store_lock_busy", "replay-store.lock is held by another operation"
                                    ) from exc
                                raise StoreRollbackError(
                                    "store_lock_unsafe", f"flock failed on replay-store.lock: {exc}"
                                ) from exc
                        else:
                            fcntl.flock(lock_fd, fcntl.LOCK_EX)
                    except BaseException:
                        os.close(lock_fd)
                        raise
                except BaseException:
                    os.close(dfd)
                    raise
                self._lock_fd = lock_fd
                self._lock_dir_fd = dfd
                self._lock_dir_st = dfd_st
            self._lock_depth += 1
            try:
                yield
            finally:
                self._lock_depth -= 1
                if self._lock_depth == 0:
                    fd = self._lock_fd
                    dfd_held = self._lock_dir_fd
                    self._lock_fd = None
                    self._lock_dir_fd = None
                    self._lock_dir_st = None
                    try:
                        if fd is not None:
                            try:
                                fcntl.flock(fd, fcntl.LOCK_UN)
                            finally:
                                os.close(fd)
                    finally:
                        if dfd_held is not None:
                            os.close(dfd_held)
        finally:
            self._thread_lock.release()

    def _fail_closed_void_unlocked(
        self,
        reason: str,
        *,
        anchor_gen: int = 0,
    ) -> None:
        """Void all standing grants, holds, and nonces from a clean state.

        SECURITY (Neon F3 / Adversary C4): NEVER copies any field from an
        unauthenticated / SHA-256-failed store file into the voided state or
        anchor. Starts strictly from a clean `_fresh_store_state` at
        `anchor_gen + 1` with `voided = True`.
        """
        next_gen = max(0, anchor_gen) + 1
        voided_state = _fresh_store_state(self.host, store_generation=next_gen)
        voided_state["voided"] = True
        voided_state["void_reason"] = reason
        self._two_phase_commit_unlocked(voided_state, count_write=True, is_void=True)

    def _should_publish_fail_closed_void(self) -> bool:
        """Return True iff this store is authorized to publish a global fail-closed void to `self.anchor` (R22 H2 + R21 H2)."""
        fn = getattr(self.anchor, "allows_fail_closed_void", None)
        if callable(fn):
            return bool(fn())
        return True

    def load_verified_unlocked(self, *, allow_voided: bool = False) -> dict[str, Any]:
        """Load the anchored store generation and verify exact SHA-256; fail closed on mismatch."""
        anchor_state = self.anchor.read()
        if anchor_state is None:
            if self._list_version_files():
                if self._should_publish_fail_closed_void():
                    self._fail_closed_void_unlocked(
                        "rollback anchor missing while store files exist", anchor_gen=0
                    )
                    raise StoreRollbackError(
                        "anchor_missing",
                        "rollback anchor missing while store exists; all standing grants voided",
                    )
                raise StoreRollbackError(
                    "anchor_missing",
                    "rollback anchor missing while store exists (local refusal only; shared anchor was not voided)",
                )
            raise StoreRollbackError(
                "store_unprovisioned",
                "replay store is not provisioned (missing both anchor and store files)",
            )

        # R26 H1 + M2 + R25 H1 + M1: Read the anchored generation leaf ONCE relative to the lock-pinned
        # directory fd (when held). Reserve durable voiding for confirmed absence (`FileNotFoundError`) or
        # metadata/integrity errors; transient OS I/O errors and inconclusive witness reads MUST propagate
        # without voiding healthy grants or cancelling an active recovery challenge!
        target_path = self.version_path(anchor_state.store_generation)
        try:
            if self._lock_dir_fd is not None:
                dfd = self._lock_dir_fd
                owns_dfd = False
            else:
                dfd = _open_dir_fd_nofollow(
                    self.store_dir, require_owned=True, require_private=self.require_private
                )
                owns_dfd = True
            try:
                raw = _read_regular_file_at(
                    dfd,
                    target_path.name,
                    max_bytes=self.max_store_bytes,
                    label=target_path.name,
                    require_owned=True,
                    require_private=self.require_private,
                )
            finally:
                if owns_dfd:
                    os.close(dfd)
        except FileNotFoundError as exc:
            # R26 M2: Atomically check directory_loss_void, generation stability, and caller authority in ONE
            # locked witness read (propagating any inconclusive witness read error without voiding!).
            decision_fn = getattr(self.anchor, "check_missing_leaf_void_decision", None)
            if callable(decision_fn):
                decision = decision_fn(observed_generation=anchor_state.store_generation)
                if decision == "already_directory_loss_void":
                    raise StoreRollbackError(
                        "store_missing_rollback",
                        "anchored replay store already recorded directory-loss void; complete owner recovery without re-voiding",
                    ) from exc
                if decision == "generation_changed":
                    raise StoreRollbackError(
                        "anchor_state_changed",
                        "rollback anchor generation changed during missing-leaf check; refusing secondary void",
                    ) from exc
                if decision == "allow_void":
                    self._fail_closed_void_unlocked(
                        "store file missing for anchored generation (store loss or directory rollback)",
                        anchor_gen=anchor_state.store_generation,
                    )
                    raise StoreRollbackError(
                        "store_missing_rollback",
                        "anchored replay store file missing; all standing grants and nonces voided",
                    ) from exc
                raise StoreRollbackError(
                    "store_missing_rollback",
                    "anchored replay store file missing (local refusal only: state directory is not the anchor's active authority; shared anchor was not voided)",
                ) from exc
            dir_loss_fn = getattr(self.anchor, "is_directory_loss_void_active", None)
            if callable(dir_loss_fn) and bool(dir_loss_fn()):
                raise StoreRollbackError(
                    "store_missing_rollback",
                    "anchored replay store already recorded directory-loss void; complete owner recovery without re-voiding",
                ) from exc
            if self._should_publish_fail_closed_void():
                self._fail_closed_void_unlocked(
                    "store file missing for anchored generation (store loss or directory rollback)",
                    anchor_gen=anchor_state.store_generation,
                )
                raise StoreRollbackError(
                    "store_missing_rollback",
                    "anchored replay store file missing; all standing grants and nonces voided",
                ) from exc
            raise StoreRollbackError(
                "store_missing_rollback",
                "anchored replay store file missing (local refusal only: state directory is not the anchor's active authority; shared anchor was not voided)",
            ) from exc
        except OSError as exc:
            is_transient_io = exc.errno is not None and exc.errno not in (
                errno.ENOENT,
                errno.ELOOP,
                errno.EISDIR,
                errno.ENOTDIR,
            )
            if is_transient_io:
                raise StoreRollbackError(
                    "store_unreadable",
                    f"transient I/O error reading {target_path.name}: {exc} (shared anchor was not voided)",
                ) from exc
            if self._should_publish_fail_closed_void():
                self._fail_closed_void_unlocked(
                    f"store unreadable: {exc}", anchor_gen=anchor_state.store_generation
                )
                raise StoreRollbackError(
                    "store_unreadable", f"{exc}; all standing grants and nonces voided"
                ) from exc
            raise StoreRollbackError(
                "store_unreadable",
                f"{exc} (local refusal only: state directory is not the anchor's active authority; shared anchor was not voided)",
            ) from exc

        # Authenticate bytes BEFORE parsing or trusting any field!
        actual_sha = hashlib.sha256(raw).hexdigest()
        if not hmac.compare_digest(actual_sha, anchor_state.store_sha256):
            if self._should_publish_fail_closed_void():
                self._fail_closed_void_unlocked(
                    "store digest mismatch vs rollback anchor",
                    anchor_gen=anchor_state.store_generation,
                )
                raise StoreRollbackError(
                    "store_rollback_detected",
                    "replay store digest does not match rollback anchor; all standing grants and nonces voided",
                )
            raise StoreRollbackError(
                "store_rollback_detected",
                "replay store digest does not match rollback anchor (local refusal only: state directory is not the anchor's active authority; shared anchor was not voided)",
            )

        try:
            doc = parse_strict_json(raw)
            doc = _validate_store_shape(doc, self.host)
        except (MalformedRecordError, StoreRollbackError) as exc:
            if self._should_publish_fail_closed_void():
                self._fail_closed_void_unlocked(
                    f"store corrupt: {exc}", anchor_gen=anchor_state.store_generation
                )
                raise StoreRollbackError(
                    "store_corrupt",
                    f"replay store corrupted/invalid: {exc}; all standing grants and nonces voided",
                ) from exc
            raise StoreRollbackError(
                "store_corrupt",
                f"replay store corrupted/invalid: {exc} (local refusal only: state directory is not the anchor's active authority; shared anchor was not voided)",
            ) from exc

        if doc["store_generation"] != anchor_state.store_generation:
            if self._should_publish_fail_closed_void():
                self._fail_closed_void_unlocked(
                    "store generation mismatch vs rollback anchor",
                    anchor_gen=anchor_state.store_generation,
                )
                raise StoreRollbackError(
                    "store_rollback_detected",
                    "replay store generation does not match rollback anchor; all standing grants voided",
                )
            raise StoreRollbackError(
                "store_rollback_detected",
                "replay store generation does not match rollback anchor (local refusal only: state directory is not the anchor's active authority; shared anchor was not voided)",
            )

        if doc["voided"] and not allow_voided:
            raise StoreRollbackError(
                "store_voided",
                f"replay store is voided ({doc['void_reason']}); fresh owner recovery required",
            )

        return doc

    def _cleanup_old_generations_at_dfd(self, dfd: int, keep_generation: int) -> None:
        """Unlink older `replay-store.v*.json` files strictly relative to pinned `dfd` (R25 H3)."""
        keep_name = self.version_path(keep_generation).name
        try:
            names = list(os.listdir(dfd))
        except OSError:
            return
        removed = False
        for name in names:
            if name != keep_name and STORE_VERSION_FILE_RE.match(name):
                try:
                    os.unlink(name, dir_fd=dfd)
                    removed = True
                except OSError:
                    pass
        if removed:
            try:
                _durable_fsync_fd(dfd)
            except OSError:
                pass

    def _cleanup_old_generations_unlocked(self, keep_generation: int) -> None:
        try:
            dfd = _open_dir_fd_nofollow(
                self.store_dir, require_owned=True, require_private=self.require_private
            )
        except OSError:
            return
        try:
            self._cleanup_old_generations_at_dfd(dfd, keep_generation)
        finally:
            os.close(dfd)

    def _two_phase_commit_unlocked(
        self,
        state: dict[str, Any],
        *,
        before_replace_hook: Callable[[], None] | None = None,
        before_anchor_hook: Callable[[], None] | None = None,
        after_commit_hook: Callable[[], None] | None = None,
        count_write: bool = True,
        is_void: bool = False,
        revocation: bool = False,
    ) -> None:
        """Crash-safe two-phase commit holding ONE pinned `store_dir` fd from candidate write through cleanup (R25 H3).

        Size cap (Issue #151 item 3): ordinary writes are refused above `max_store_bytes -
        revocation_headroom_bytes`; terminal revocations and authenticated owner vetoes/rejections
        (`revocation=True`) and the fail-closed void (`is_void=True`) may use the reserved headroom up to the full
        `max_store_bytes` DoS cap.

        Phase 1: Atomically write & fsync immutable `replay-store.v<gen>.json` relative to pinned `sfd`.
        Phase 2: Advance independent `RollbackAnchor` to `(gen, sha256)` — this is the single atomic commit point.
        Cleanup: Best-effort dir-fd-relative unlink of older `v<old>.json` files on that same `sfd`.
        """
        raw = jcs_dumps(state)
        write_cap = (
            self.max_store_bytes
            if (revocation or is_void)
            else self.max_store_bytes - self.revocation_headroom_bytes
        )
        if len(raw) > write_cap:
            raise StoreRollbackError(
                "store_size_cap_exceeded",
                f"serialized replay store size {len(raw)} exceeds write cap {write_cap} "
                f"(read cap {self.max_store_bytes}; {self.revocation_headroom_bytes} bytes reserved for terminal revocations and owner vetoes/rejections)",
            )
        digest = hashlib.sha256(raw).hexdigest()
        gen = state["store_generation"]
        target = self.version_path(gen)

        if self._lock_dir_fd is not None:
            # R26 H1: Retain the exact lock-matched `store_dir` fd from lock acquisition through candidate write,
            # anchor commit, and old-generation cleanup; verify mount stability BEFORE writing any candidate!
            self._assert_locked_store_dir_unchanged()
            sfd = self._lock_dir_fd
            owns_sfd = False
        else:
            self.store_dir.mkdir(parents=True, mode=0o700, exist_ok=True)
            try:
                sfd = _open_dir_fd_nofollow(
                    self.store_dir, require_owned=True, require_private=self.require_private
                )
            except OSError as exc:
                raise StoreRollbackError("store_unreadable", f"store_dir unsafe for commit: {exc}") from exc
            owns_sfd = True
        try:
            pre_cand_fn = getattr(self.anchor, "verify_before_candidate_write", None)
            if callable(pre_cand_fn):
                pre_cand_fn(store_dfd=sfd)
            _atomic_write_file_at_dfd(
                sfd,
                target.name,
                raw,
                mode=0o600,
                before_replace_hook=before_replace_hook,
            )
            if before_anchor_hook is not None:
                before_anchor_hook()
            anchor_state = AnchorState(store_generation=gen, store_sha256=digest)
            bind_fn = getattr(self.anchor, "bind_caller_store_dfd", None)
            bind_ctx = bind_fn(sfd) if callable(bind_fn) else contextlib.nullcontext()
            with bind_ctx:
                if is_void and callable(getattr(self.anchor, "write_void", None)):
                    self.anchor.write_void(anchor_state)
                else:
                    self.anchor.write(anchor_state)
            if count_write:
                self.write_count += 1
            if after_commit_hook is not None:
                after_commit_hook()
            self._cleanup_old_generations_at_dfd(sfd, gen)
        finally:
            if owns_sfd:
                os.close(sfd)

    def commit_unlocked(
        self,
        state: dict[str, Any],
        *,
        before_replace_hook: Callable[[], None] | None = None,
        before_anchor_hook: Callable[[], None] | None = None,
        after_commit_hook: Callable[[], None] | None = None,
        revocation: bool = False,
    ) -> None:
        """Commit `state` as generation + 1.

        `revocation=True` is reserved for authenticated terminal grant revocations and authenticated owner
        vetoes/rejections (hold-window veto, per-change reject, promotion of a preserved legacy veto): these only
        ever cancel authority, so they may use the headroom reserved below the full `max_store_bytes` cap.
        """
        if self._in_actuation_tx:
            raise ReplayError(
                "nested_mutation_during_actuation",
                "nested store mutations are forbidden while an actuation callback is running",
            )
        expected_gen = state["store_generation"]
        current_anchor = self.anchor.read()
        if current_anchor is None or current_anchor.store_generation != expected_gen:
            raise StoreRollbackError(
                "anchor_generation_conflict",
                f"anchor generation mismatch before commit (expected {expected_gen}, "
                f"got {current_anchor.store_generation if current_anchor else None})",
            )
        state["store_generation"] = expected_gen + 1
        self._two_phase_commit_unlocked(
            state,
            before_replace_hook=before_replace_hook,
            before_anchor_hook=before_anchor_hook,
            after_commit_hook=after_commit_hook,
            count_write=True,
            revocation=revocation,
        )

    def inspect_readonly(self, *, allow_voided: bool = True, require_private: bool | None = None) -> dict[str, Any]:
        """Strictly non-mutating integrity inspection (never creates locks, voids state, or writes anchor)."""
        req_priv = self.require_private if require_private is None else bool(require_private)
        anchor_state = self.anchor.read()
        if anchor_state is None:
            if self._list_version_files():
                raise StoreRollbackError(
                    "anchor_missing",
                    "rollback anchor missing while store exists (read-only inspection; state untouched)",
                )
            raise StoreRollbackError(
                "store_unprovisioned",
                "replay store is not provisioned (missing both anchor and store files)",
            )

        target_name = self.version_path(anchor_state.store_generation).name
        try:
            dfd = _open_dir_fd_nofollow(self.store_dir, require_owned=True, require_private=req_priv)
            try:
                raw = _read_regular_file_at(
                    dfd,
                    target_name,
                    max_bytes=self.max_store_bytes,
                    label=target_name,
                    require_owned=True,
                    require_private=req_priv,
                )
            finally:
                os.close(dfd)
        except FileNotFoundError as exc:
            raise StoreRollbackError(
                "store_missing_rollback",
                "anchored replay store file missing (read-only inspection; state untouched)",
            ) from exc
        except OSError as exc:
            raise StoreRollbackError("store_unreadable", str(exc)) from exc

        actual_sha = hashlib.sha256(raw).hexdigest()
        if not hmac.compare_digest(actual_sha, anchor_state.store_sha256):
            raise StoreRollbackError(
                "store_rollback_detected",
                "replay store digest does not match rollback anchor (read-only inspection; state untouched)",
            )
        try:
            doc = parse_strict_json(raw)
            doc = _validate_store_shape(doc, self.host)
        except (MalformedRecordError, StoreRollbackError) as exc:
            raise StoreRollbackError(
                "store_corrupt", f"replay store corrupted/invalid: {exc}"
            ) from exc
        if doc["store_generation"] != anchor_state.store_generation:
            raise StoreRollbackError(
                "store_rollback_detected",
                "replay store generation does not match rollback anchor (read-only inspection; state untouched)",
            )
        if doc["voided"] and not allow_voided:
            raise StoreRollbackError(
                "store_voided",
                f"replay store is voided ({doc['void_reason']}); fresh owner recovery required",
            )
        return copy.deepcopy(doc)

    def snapshot(self, *, allow_voided: bool = True) -> dict[str, Any]:
        """Return a deep copy of the verified store state for read-only inspection."""
        with self.locked():
            return copy.deepcopy(self.load_verified_unlocked(allow_voided=allow_voided))

    def recover_after_store_loss(
        self,
        *,
        baseline_goal: dict[str, Any] | None = None,
    ) -> None:
        """Owner-initiated recovery after rollback/store-loss voiding.

        Clears `voided`, leaves all standing grants empty and all old nonces
        cleared, and restores the authoritative applied baseline supplied by the
        owner recovery ceremony (if provided).
        """
        baseline_snap = copy.deepcopy(baseline_goal) if baseline_goal is not None else None
        if baseline_snap is not None:
            validate_goal_file_basics(baseline_snap, self.host)
        with self.locked():
            state = self.load_verified_unlocked(allow_voided=True)
            if state.get("pending_actuation") is not None:
                raise ReplayError(
                    "pending_actuation_unreconciled",
                    "cannot run recover_after_store_loss while pending_actuation is unreconciled",
                )
            if not state.get("voided"):
                raise ReplayError(
                    "store_not_voided",
                    "recover_after_store_loss is only permitted on a voided store",
                )
            state["voided"] = False
            state["void_reason"] = None
            state["pending_actuation"] = None
            state["outstanding_nonces"] = {}
            state["pending_holds"] = {}
            state["grants"] = {
                gid: g for gid, g in state["grants"].items() if g.get("tombstoned") is True
            }
            if baseline_snap is not None:
                state["applied_baseline_goal"] = copy.deepcopy(baseline_snap)
                state["applied_baseline_sha256"] = canonical_sha256(baseline_snap)
            self.commit_unlocked(state)


# ---------------------------------------------------------------------------
# Goal-file validation, authoritative diff computation, carve-out & migrations
# ---------------------------------------------------------------------------

def validate_trust_root_no_host_key(goal_file: dict[str, Any], host: str) -> None:
    """Enforce Item 10: the device's own host key is never an advisor-key."""
    if not isinstance(goal_file, dict):
        raise TrustRootError("invalid_goal_file", "goal file must be a JSON object")
    domains = goal_file.get("domains")
    if not isinstance(domains, dict):
        return
    dt = domains.get(TRUST_DOMAIN)
    if not isinstance(dt, dict):
        return
    entries = dt.get("entries")
    if not isinstance(entries, dict):
        return
    advisor = entries.get("advisor-key")
    if isinstance(advisor, dict) and host in advisor:
        raise TrustRootError(
            "host_key_in_trust_root",
            "device's own host key must never appear as a device-trust advisor-key (Item 10)",
        )


def validate_goal_file_basics(
    goal_file: Any,
    host: str,
    *,
    allow_legacy_below_supported: bool = False,
) -> None:
    """Validate goal-file NFC, closed keys, host, schema_version, coverages, kinds, and Item 10 ban."""
    if not isinstance(goal_file, dict):
        raise MalformedRecordError("invalid_goal_file", "goal file must be a JSON object")
    _check_nfc(goal_file)
    if goal_file.get("host") != host:
        raise ScopeError(
            "goal_host_mismatch",
            f"goal file host {goal_file.get('host')!r} != device host {host!r}",
        )
    if set(goal_file) != {"schema_version", "host", "domains"}:
        raise MalformedRecordError(
            "unexpected_goal_fields",
            f"goal file must have exact keys schema_version, host, domains; got {sorted(goal_file)}",
        )
    sv = goal_file["schema_version"]
    if not _is_exact_int(sv) or sv < 1 or sv > MAX_SAFE_INT:
        raise MalformedRecordError(
            "invalid_goal_schema_version", f"invalid goal schema_version {sv!r}"
        )
    if sv not in SUPPORTED_SCHEMA_VERSIONS:
        if not (allow_legacy_below_supported and sv in LEGACY_MIGRATION_BASE_VERSIONS):
            raise MalformedRecordError(
                "unsupported_goal_schema_version",
                f"goal schema_version must be in {sorted(SUPPORTED_SCHEMA_VERSIONS)}, got {sv!r}",
            )
    domains = goal_file["domains"]
    if not isinstance(domains, dict):
        raise MalformedRecordError("invalid_goal_domains", "goal file domains must be an object")
    for dom_name, dom_obj in domains.items():
        if not isinstance(dom_name, str) or not isinstance(dom_obj, dict):
            raise MalformedRecordError("invalid_goal_domain", f"domain {dom_name!r} must be an object")
        extra_dom_keys = set(dom_obj) - {"coverage", "entries"}
        if extra_dom_keys:
            raise MalformedRecordError(
                "unexpected_domain_fields",
                f"domain {dom_name!r} has unexpected keys: {sorted(extra_dom_keys)}",
            )
        cov = dom_obj.get("coverage")
        if not isinstance(cov, str) or cov not in GOAL_COVERAGE_VALUES:
            raise MalformedRecordError(
                "invalid_coverage_value",
                f"domain {dom_name!r} has invalid coverage {cov!r}",
            )
        if "entries" in dom_obj:
            entries = dom_obj["entries"]
            if cov == "deliberately-unmanaged":
                raise MalformedRecordError(
                    "entries_in_unmanaged_domain",
                    f"deliberately-unmanaged domain {dom_name!r} must not carry entries",
                )
            if not isinstance(entries, dict) or not entries:
                raise MalformedRecordError(
                    "invalid_domain_entries",
                    f"domain {dom_name!r} entries must be a non-empty object",
                )
            for kind_name, ids in entries.items():
                if not isinstance(kind_name, str) or not isinstance(ids, dict) or not ids:
                    raise MalformedRecordError(
                        "invalid_kind_bucket",
                        f"domain {dom_name!r} kind {kind_name!r} must be a non-empty object",
                    )
                if sv < 11 and dom_name != TRUST_DOMAIN and kind_name in V11_USER_KINDS:
                    raise MalformedRecordError(
                        "v11_kind_in_v9_goal",
                        f"goal schema_version {sv} forbids v11 kind {kind_name!r} in domain {dom_name!r} (PR #159 Astra H5)",
                    )
                for eid, body in ids.items():
                    if not isinstance(eid, str) or not isinstance(body, dict):
                        raise MalformedRecordError(
                            "invalid_entry_body",
                            f"{dom_name}/{kind_name}/{eid} must be a JSON object",
                        )
    validate_trust_root_no_host_key(goal_file, host)
    if sv >= 11:
        v11_errors = _get_v11_contract().validate_v11_goal_structure(goal_file)
        if v11_errors:
            code, msg = v11_errors[0]
            raise MalformedRecordError(code, msg)


def extract_baseline_roles(baseline_goal: dict[str, Any], host: str) -> dict[str, str]:
    """Extract active (`state == 'present'`) advisor-key roles from applied baseline only."""
    validate_trust_root_no_host_key(baseline_goal, host)
    try:
        advisor = baseline_goal["domains"][TRUST_DOMAIN]["entries"]["advisor-key"]
    except (KeyError, TypeError) as exc:
        raise TrustRootError(
            "missing_trust_root",
            "baseline goal file has no readable device-trust/advisor-key map",
        ) from exc
    if not isinstance(advisor, dict):
        raise TrustRootError("invalid_trust_root", "advisor-key map is not an object")

    roles: dict[str, str] = {}
    for key_id, entry in advisor.items():
        if not isinstance(entry, dict):
            continue
        if entry.get("state") == "present":
            role = entry.get("role")
            if role in ("owner", "covered-signer"):
                roles[key_id] = role
    return roles


def derive_hunk_class(domain: str, kind: str) -> str:
    """Derive ceremony class for a single hunk."""
    return "privileged" if domain == TRUST_DOMAIN else "ordinary"


def derive_coverage_change_class(old: str, new: str) -> str:
    """Derive ceremony class for a single validated domain coverage transition (§4.3)."""
    if (
        not isinstance(old, str)
        or not isinstance(new, str)
        or old not in DIFF_COVERAGE_VALUES
        or new not in DIFF_COVERAGE_VALUES
    ):
        raise MalformedRecordError(
            "invalid_coverage_value",
            f"coverage transition ({old!r} -> {new!r}) outside closed enum",
        )
    if "deliberately-unmanaged" in (old, new):
        return "privileged"
    if old == "comprehensive" and new != "comprehensive":
        return "privileged"
    return "ordinary"


def compute_authoritative_diff(
    baseline_goal: dict[str, Any],
    proposed_goal: dict[str, Any],
    host: str,
) -> dict[str, Any]:
    """Compute the authoritative device-side goal diff between baseline and proposed."""
    validate_goal_file_basics(baseline_goal, host, allow_legacy_below_supported=True)
    validate_goal_file_basics(proposed_goal, host, allow_legacy_below_supported=True)

    base_hash = canonical_sha256(baseline_goal)
    prop_hash = canonical_sha256(proposed_goal)
    if hmac.compare_digest(base_hash, prop_hash):
        raise ScopeError("empty_diff", "baseline and proposed goal files are identical")

    old_ver = baseline_goal["schema_version"]
    new_ver = proposed_goal["schema_version"]
    diff_schema_ver = 11 if (old_ver >= 11 or new_ver >= 11) else 9
    if new_ver < old_ver:
        raise ScopeError(
            "downward_version_bump",
            f"refusing downward schema_version {old_ver} -> {new_ver}",
        )
    if new_ver not in SUPPORTED_SCHEMA_VERSIONS:
        raise MalformedRecordError(
            "unsupported_goal_schema_version",
            f"proposed goal schema_version must be in {sorted(SUPPORTED_SCHEMA_VERSIONS)}, got {new_ver!r}",
        )
    if new_ver > old_ver:
        return {
            "schema_version": diff_schema_ver,
            "host": host,
            "baseline_sha256": base_hash,
            "proposed_sha256": prop_hash,
            "version_bump": {"old": old_ver, "new": new_ver},
        }

    # Same schema_version: reject any top-level header difference outside `domains`.
    base_extra = {k: v for k, v in baseline_goal.items() if k != "domains"}
    prop_extra = {k: v for k, v in proposed_goal.items() if k != "domains"}
    if not jcs_equal(base_extra, prop_extra):
        raise ScopeError(
            "unsupported_header_change",
            "goal files differ in header fields outside schema_version and domains",
        )

    base_domains: dict[str, Any] = baseline_goal["domains"]
    prop_domains: dict[str, Any] = proposed_goal["domains"]

    coverage_changes: dict[str, dict[str, str]] = {}
    hunks: dict[str, dict[str, dict[str, dict[str, Any]]]] = {}

    for dom_name in sorted(set(base_domains) | set(prop_domains)):
        old_dom = base_domains.get(dom_name)
        new_dom = prop_domains.get(dom_name)
        old_cov = old_dom["coverage"] if old_dom is not None else "undeclared"
        new_cov = new_dom["coverage"] if new_dom is not None else "undeclared"
        if old_cov != new_cov:
            coverage_changes[dom_name] = {"old": old_cov, "new": new_cov}

        # Reject domain-level keys outside {"coverage", "entries"} that changed.
        if old_dom is not None and new_dom is not None:
            od_meta = {k: v for k, v in old_dom.items() if k not in ("coverage", "entries")}
            nd_meta = {k: v for k, v in new_dom.items() if k not in ("coverage", "entries")}
            if not jcs_equal(od_meta, nd_meta):
                raise ScopeError(
                    "unsupported_domain_change",
                    f"domain {dom_name!r} differs in non-entry metadata",
                )

        old_entries = (old_dom or {}).get("entries") or {}
        new_entries = (new_dom or {}).get("entries") or {}
        dom_hunks: dict[str, dict[str, dict[str, Any]]] = {}
        for kind_name in sorted(set(old_entries) | set(new_entries)):
            old_bucket = old_entries.get(kind_name) or {}
            new_bucket = new_entries.get(kind_name) or {}
            kind_hunks: dict[str, dict[str, Any]] = {}
            for eid in sorted(set(old_bucket) | set(new_bucket)):
                in_old = eid in old_bucket
                in_new = eid in new_bucket
                if in_old and in_new:
                    if not jcs_equal(old_bucket[eid], new_bucket[eid]):
                        kind_hunks[eid] = {
                            "old": copy.deepcopy(old_bucket[eid]),
                            "new": copy.deepcopy(new_bucket[eid]),
                        }
                elif in_new:
                    kind_hunks[eid] = {"new": copy.deepcopy(new_bucket[eid])}
                else:
                    kind_hunks[eid] = {"old": copy.deepcopy(old_bucket[eid])}
            if kind_hunks:
                dom_hunks[kind_name] = kind_hunks
        if dom_hunks:
            hunks[dom_name] = dom_hunks

    diff: dict[str, Any] = {
        "schema_version": diff_schema_ver,
        "host": host,
        "baseline_sha256": base_hash,
        "proposed_sha256": prop_hash,
    }
    if coverage_changes:
        diff["coverage_changes"] = coverage_changes
    if hunks:
        diff["hunks"] = hunks
    if not coverage_changes and not hunks:
        raise ScopeError("empty_diff", "no representable diff between baseline and proposed")
    reconstructed = _apply_validated_diff_to_baseline(baseline_goal, diff)
    if not hmac.compare_digest(canonical_sha256(reconstructed), prop_hash):
        raise ScopeError(
            "diff_reconstruct_mismatch",
            "authoritative diff does not reproduce proposed goal file byte-for-byte",
        )
    return diff


def _validate_diff_structure(diff: Any) -> int:
    """Validate `diff` structural shape and return its `schema_version` (9 or 11)."""
    if not isinstance(diff, dict):
        raise MalformedRecordError("invalid_diff", "goal diff must be an object")

    extra_keys = set(diff) - _DIFF_ALLOWED_KEYS
    if extra_keys:
        raise MalformedRecordError("unexpected_diff_fields", f"unexpected diff keys: {sorted(extra_keys)}")

    sv = diff.get("schema_version")
    if not _is_exact_int(sv) or sv not in SUPPORTED_SCHEMA_VERSIONS:
        raise MalformedRecordError(
            "invalid_diff_schema_version",
            f"diff schema_version must be in {sorted(SUPPORTED_SCHEMA_VERSIONS)}, got {sv!r}",
        )
    if sv == 11:
        rep_err = _get_v11_contract().check_v11_repertoire_and_nfc(diff)
        if rep_err is not None:
            raise MalformedRecordError(rep_err[0], rep_err[1])
    if not isinstance(diff.get("host"), str) or not KEY_ID_RE.match(diff["host"]):
        raise MalformedRecordError("invalid_diff_host", "diff host must be a valid key_id")
    if not isinstance(diff.get("baseline_sha256"), str) or not SHA256_RE.match(
        diff["baseline_sha256"]
    ):
        raise MalformedRecordError("invalid_diff_baseline_sha256", "invalid diff baseline_sha256")
    if not isinstance(diff.get("proposed_sha256"), str) or not SHA256_RE.match(
        diff["proposed_sha256"]
    ):
        raise MalformedRecordError("invalid_diff_proposed_sha256", "invalid diff proposed_sha256")

    has_bump = "version_bump" in diff
    has_hunks = "hunks" in diff
    has_cov = "coverage_changes" in diff

    if has_bump:
        if has_hunks or has_cov:
            raise ScopeError(
                "migration_not_empty",
                "version_bump diff must carry neither hunks nor coverage_changes",
            )
        bump = diff["version_bump"]
        if not isinstance(bump, dict) or set(bump) != {"old", "new"}:
            raise MalformedRecordError(
                "invalid_version_bump", "version_bump must be an object with exact keys old, new"
            )
        old_v, new_v = bump["old"], bump["new"]
        if (
            not _is_exact_int(old_v)
            or not _is_exact_int(new_v)
            or old_v < 1
            or new_v < 1
            or old_v > MAX_SAFE_INT
            or new_v > MAX_SAFE_INT
        ):
            raise MalformedRecordError(
                "invalid_version_bump", "version_bump old/new must be positive safe ints"
            )
        if new_v <= old_v:
            raise ScopeError(
                "downward_version_bump",
                f"refusing version_bump with new ({new_v}) <= old ({old_v})",
            )
        if hmac.compare_digest(diff["baseline_sha256"], diff["proposed_sha256"]):
            raise ScopeError("empty_diff", "diff baseline_sha256 equals proposed_sha256")
        return sv

    if hmac.compare_digest(diff["baseline_sha256"], diff["proposed_sha256"]):
        raise ScopeError("empty_diff", "diff baseline_sha256 equals proposed_sha256")

    if not has_hunks and not has_cov:
        raise MalformedRecordError(
            "empty_diff", "goal diff has no version_bump, hunks, or coverage_changes"
        )

    if has_hunks:
        hunks = diff["hunks"]
        if not isinstance(hunks, dict) or not hunks:
            raise MalformedRecordError("invalid_hunks", "hunks must be a non-empty object")
        for domain_name, kinds in hunks.items():
            if not isinstance(domain_name, str) or not isinstance(kinds, dict) or not kinds:
                raise MalformedRecordError("invalid_hunks", f"hunks/{domain_name!r} must be non-empty object")
            for kind_name, ids in kinds.items():
                if not isinstance(kind_name, str) or not isinstance(ids, dict) or not ids:
                    raise MalformedRecordError(
                        "invalid_hunks", f"hunks/{domain_name}/{kind_name!r} must be non-empty object"
                    )
                for entry_id, hunk in ids.items():
                    if (
                        not isinstance(entry_id, str)
                        or not isinstance(hunk, dict)
                        or not hunk
                        or not set(hunk).issubset({"old", "new"})
                    ):
                        raise MalformedRecordError(
                            "invalid_hunk",
                            f"hunk {domain_name}/{kind_name}/{entry_id!r} must have non-empty subset of old/new",
                        )
                    if "old" in hunk and not isinstance(hunk["old"], dict):
                        raise MalformedRecordError(
                            "invalid_hunk_old",
                            f"hunk {domain_name}/{kind_name}/{entry_id} old must be a JSON object",
                        )
                    if "new" in hunk and not isinstance(hunk["new"], dict):
                        raise MalformedRecordError(
                            "invalid_hunk_new",
                            f"hunk {domain_name}/{kind_name}/{entry_id} new must be a JSON object",
                        )
                    if "old" in hunk and "new" in hunk and jcs_equal(hunk["old"], hunk["new"]):
                        raise ScopeError(
                            "noop_hunk",
                            f"hunk {domain_name}/{kind_name}/{entry_id} has identical old and new",
                        )

    if has_cov:
        cov = diff["coverage_changes"]
        if not isinstance(cov, dict) or not cov:
            raise MalformedRecordError(
                "invalid_coverage_changes", "coverage_changes must be a non-empty object"
            )
        for domain_name, change in cov.items():
            if (
                not isinstance(domain_name, str)
                or not isinstance(change, dict)
                or set(change) != {"old", "new"}
            ):
                raise MalformedRecordError(
                    "invalid_coverage_change",
                    f"coverage_changes/{domain_name!r} must have exact keys old, new",
                )
            old_c, new_c = change["old"], change["new"]
            derive_coverage_change_class(old_c, new_c)
            if old_c == new_c:
                raise ScopeError(
                    "noop_coverage_change",
                    f"coverage_changes/{domain_name} states identical old and new",
                )

    return sv


def analyze_diff_classes(
    diff: dict[str, Any],
    *,
    baseline_goal: dict[str, Any] | None = None,
    proposed_goal: dict[str, Any] | None = None,
    pw_dir_resolver: Callable[[str], str | None] | None = None,
    extra_state_dirs: Collection[str] = (),
) -> tuple[str, set[str]]:
    """Validate `diff` strictly and return `(overall_derived_class, per_item_classes)`.

    Always run BEFORE `verify_diff_matches_goals()` so malformed diffs raise
    `MalformedRecordError` rather than `KeyError`/`TypeError`. For Schema v11
    non-migration diffs, `baseline_goal` and `proposed_goal` are required (G-1
    `artifact-tree` privilege propagation inspects both sides) and fail closed
    if omitted.
    """
    sv = _validate_diff_structure(diff)
    if "version_bump" in diff:
        return "baseline", {"baseline"}

    if sv >= 11 and (baseline_goal is None or proposed_goal is None):
        raise ScopeError(
            "missing_v11_goals_for_derivation",
            "v11 ceremony derivation requires both baseline_goal and proposed_goal (G-1)",
        )

    per_item: set[str] = set()
    if "hunks" in diff:
        for domain_name, kinds in diff["hunks"].items():
            for kind_name, ids in kinds.items():
                for entry_id, hunk in ids.items():
                    if sv >= 11:
                        assert baseline_goal is not None and proposed_goal is not None
                        v11c = _get_v11_contract()
                        eff_resolver = (
                            pw_dir_resolver if pw_dir_resolver is not None else v11c.default_os_pw_dir_resolver
                        )
                        per_item.add(
                            v11c.derive_v11_hunk_class(
                                domain_name,
                                kind_name,
                                entry_id,
                                hunk.get("old"),
                                hunk.get("new"),
                                baseline_goal,
                                proposed_goal,
                                pw_dir_resolver=eff_resolver,
                                extra_state_dirs=extra_state_dirs,
                            )
                        )
                    else:
                        per_item.add(derive_hunk_class(domain_name, kind_name))

    if "coverage_changes" in diff:
        for change in diff["coverage_changes"].values():
            per_item.add(derive_coverage_change_class(change["old"], change["new"]))

    if not per_item:
        raise MalformedRecordError(
            "empty_diff", "goal diff has no version_bump, hunks, or coverage_changes"
        )

    overall = "privileged" if "privileged" in per_item else "ordinary"
    return overall, per_item


def check_standing_carve_out(
    diff: dict[str, Any],
    *,
    touches_replay_store: bool = False,
    baseline_goal: dict[str, Any] | None = None,
    proposed_goal: dict[str, Any] | None = None,
    pw_dir_resolver: Callable[[str], str | None] | None = None,
    extra_state_dirs: Collection[str] = (),
) -> None:
    """Enforce R1/R7 default-deny carve-out over `device-trust`, replay state, and v11 surfaces."""
    if touches_replay_store:
        raise ScopeError(
            "carve_out_replay_store",
            "standing grants never cover changes touching or resetting grant replay state (R1)",
        )
    cov = diff.get("coverage_changes") or {}
    if TRUST_DOMAIN in cov:
        raise ScopeError(
            "carve_out_device_trust",
            "standing grants never cover device-trust coverage changes (R1/R7)",
        )
    trust_hunks = (diff.get("hunks") or {}).get(TRUST_DOMAIN)
    if isinstance(trust_hunks, dict):
        for kind_name in sorted(trust_hunks):
            if kind_name not in ALLOWED_STANDING_DEVICE_TRUST_KINDS:
                raise ScopeError(
                    "carve_out_device_trust",
                    f"standing grants never cover device-trust/{kind_name} (R1/R7 default-deny)",
                )

    diff_sv = diff.get("schema_version")
    if isinstance(diff_sv, int) and not isinstance(diff_sv, bool) and diff_sv >= 11 and "version_bump" not in diff:
        if baseline_goal is None or proposed_goal is None:
            raise ScopeError(
                "missing_v11_goals_for_carveout",
                "v11 R1 standing-grant carve-out check requires both baseline_goal and proposed_goal",
            )
        v11c = _get_v11_contract()
        eff_resolver = pw_dir_resolver if pw_dir_resolver is not None else v11c.default_os_pw_dir_resolver
        for domain_name, kinds in (diff.get("hunks") or {}).items():
            for kind_name, ids in kinds.items():
                for entry_id, hunk in ids.items():
                    if v11c.is_v11_r1_carved_out(
                        domain_name,
                        kind_name,
                        entry_id,
                        hunk.get("old"),
                        hunk.get("new"),
                        baseline_goal,
                        proposed_goal,
                        pw_dir_resolver=eff_resolver,
                        extra_state_dirs=extra_state_dirs,
                    ):
                        raise ScopeError(
                            "carve_out_v11_r1",
                            f"standing grants never cover v11 R1-carved-out hunk {domain_name}/{kind_name}/{entry_id!r}",
                        )


def _apply_validated_diff_to_baseline(
    baseline_goal: dict[str, Any],
    diff: dict[str, Any],
) -> dict[str, Any]:
    """Apply a pre-validated non-migration diff to `baseline_goal` and return resulting goal."""
    result = copy.deepcopy(baseline_goal)
    baseline_domains = baseline_goal.get("domains") or {}
    domains = result.setdefault("domains", {})

    for domain_name, kinds in (diff.get("hunks") or {}).items():
        domain = domains.setdefault(domain_name, {})
        entries = domain.setdefault("entries", {})
        for kind_name, ids in kinds.items():
            bucket = entries.setdefault(kind_name, {})
            for entry_id, hunk in ids.items():
                if "old" in hunk:
                    if entry_id not in bucket or not jcs_equal(bucket[entry_id], hunk["old"]):
                        raise ScopeError(
                            "hunk_old_mismatch",
                            f"hunk {domain_name}/{kind_name}/{entry_id} old != baseline entry",
                        )
                elif entry_id in bucket:
                    raise ScopeError(
                        "hunk_add_exists",
                        f"hunk {domain_name}/{kind_name}/{entry_id} adds an existing entry",
                    )
                if "new" in hunk:
                    bucket[entry_id] = copy.deepcopy(hunk["new"])
                else:
                    bucket.pop(entry_id, None)
            if not bucket:
                del entries[kind_name]
        if not entries:
            del domain["entries"]

    for domain_name, change in (diff.get("coverage_changes") or {}).items():
        actual_old = (baseline_domains.get(domain_name) or {}).get("coverage", "undeclared")
        if actual_old != change["old"]:
            raise ScopeError(
                "coverage_old_mismatch",
                f"coverage_changes/{domain_name} claims old={change['old']!r}, baseline has {actual_old!r}",
            )
        if change["new"] == "undeclared":
            leftover = (domains.get(domain_name) or {}).get("entries") or {}
            if leftover:
                raise ScopeError(
                    "coverage_retreat_nonempty",
                    f"coverage_changes/{domain_name} retreats to undeclared while entries remain",
                )
            domains.pop(domain_name, None)
        else:
            dom_obj = domains.setdefault(domain_name, {})
            dom_obj["coverage"] = change["new"]

    # Post-apply domain invariants (matching schema_lint.py:2527-2534):
    for domain_name, dom_obj in domains.items():
        cov = dom_obj.get("coverage")
        if not isinstance(cov, str) or cov not in GOAL_COVERAGE_VALUES:
            raise ScopeError(
                "domain_missing_coverage",
                f"domain {domain_name!r} lacks valid coverage after applying diff",
            )
        if cov == "deliberately-unmanaged" and dom_obj.get("entries"):
            raise ScopeError(
                "entries_in_unmanaged_domain",
                f"deliberately-unmanaged domain {domain_name!r} retains entries after applying diff",
            )

    return result


def verify_diff_matches_goals(
    baseline_goal: dict[str, Any],
    proposed_goal: dict[str, Any],
    diff: dict[str, Any],
    host: str,
) -> None:
    """Validate `diff` structurally, verify host/hashes, and prove exact application to baseline."""
    # Always run structural validation BEFORE traversing diff!
    _validate_diff_structure(diff)
    validate_goal_file_basics(baseline_goal, host, allow_legacy_below_supported=True)
    validate_goal_file_basics(proposed_goal, host, allow_legacy_below_supported=True)

    if diff["host"] != host:
        raise ScopeError("diff_host_mismatch", "diff host does not match device host")

    actual_base_hash = canonical_sha256(baseline_goal)
    actual_prop_hash = canonical_sha256(proposed_goal)
    if not hmac.compare_digest(diff["baseline_sha256"], actual_base_hash):
        raise ReplayError("diff_baseline_hash_mismatch", "diff baseline_sha256 != baseline hash")
    if not hmac.compare_digest(diff["proposed_sha256"], actual_prop_hash):
        raise ScopeError("diff_proposed_hash_mismatch", "diff proposed_sha256 != proposed hash")

    if "version_bump" in diff:
        bump = diff["version_bump"]
        if baseline_goal["schema_version"] != bump["old"]:
            raise ScopeError(
                "version_bump_old_mismatch",
                "baseline schema_version does not match version_bump.old",
            )
        if proposed_goal["schema_version"] != bump["new"]:
            raise ScopeError(
                "version_bump_new_mismatch",
                "proposed schema_version does not match version_bump.new",
            )
        return

    applied = _apply_validated_diff_to_baseline(baseline_goal, diff)
    if not hmac.compare_digest(canonical_sha256(applied), actual_prop_hash):
        raise ScopeError(
            "diff_apply_mismatch",
            "applying diff to baseline does not reproduce proposed goal file",
        )


def check_standing_migration_invariants(
    baseline_goal: dict[str, Any],
    proposed_goal: dict[str, Any],
    *,
    migrate_fn: Callable[[dict[str, Any], int], dict[str, Any]] | None = None,
    device_trust_comparable: bool = False,
) -> None:
    """Enforce Item 15 on `baseline`-class standing-application migrations.

    Fail-closed default (Codex #10): requires BOTH explicit
    `device_trust_comparable=True` AND a recognized `migrate_fn` proving
    type-preserving JCS equality of `device-trust` under one schema.
    """
    if not device_trust_comparable or migrate_fn is None:
        raise ScopeError(
            "migration_device_trust_incomparable",
            "baseline standing migration requires explicit migrate_fn and device_trust_comparable=True (Item 15)",
        )

    base_dt = (baseline_goal.get("domains") or {}).get(TRUST_DOMAIN)
    prop_dt = (proposed_goal.get("domains") or {}).get(TRUST_DOMAIN)
    if not isinstance(base_dt, dict) or not isinstance(prop_dt, dict):
        raise ScopeError(
            "migration_device_trust_incomparable",
            "missing device-trust in baseline or proposed goal file",
        )

    target_version = proposed_goal.get("schema_version")
    try:
        migrated = migrate_fn(copy.deepcopy(baseline_goal), target_version)
    except Exception as exc:
        raise ScopeError(
            "migration_failed",
            f"migrate() failed; cannot verify device-trust preservation: {exc}",
        ) from exc
    if not isinstance(migrated, dict):
        raise ScopeError("migration_failed", "migrate() did not return a goal-file object")
    mig_dt = (migrated.get("domains") or {}).get(TRUST_DOMAIN)
    if not isinstance(mig_dt, dict):
        raise ScopeError("migration_failed", "migrated goal file lacks device-trust")

    # Type-preserving JCS equality prevents Python True==1 / False==0 smuggling (Adversary C2)!
    if not jcs_equal(mig_dt, base_dt) or not jcs_equal(mig_dt, prop_dt):
        raise ScopeError(
            "migration_mutated_device_trust",
            "migration alters device-trust content (including defaults/types); requires per-change owner record",
        )
    # schema/goal-diff.schema.json:29: a standalone version_bump is valid ONLY when the baseline
    # rendered at `new` differs from the baseline in `schema_version` only; any added/changed
    # content (even outside device-trust) requires a per-change re-adoption!
    base_without_ver = {k: v for k, v in baseline_goal.items() if k != "schema_version"}
    migrated_without_ver = {k: v for k, v in migrated.items() if k != "schema_version"}
    if not jcs_equal(base_without_ver, migrated_without_ver):
        raise ScopeError(
            "migration_adds_or_changes_content",
            "standing migration may only change schema_version; content additions/changes require re-adoption",
        )
    if not hmac.compare_digest(canonical_sha256(migrated), canonical_sha256(proposed_goal)):
        raise ScopeError(
            "migration_content_mismatch",
            "proposed goal file differs from migrated baseline",
        )
    # PR #159 Astra H5: a standing version_bump from <11 to >=11 MUST NOT activate any
    # dormant v11 user kinds stored in an older baseline (would bypass per-change R1 consent).
    old_ver = baseline_goal.get("schema_version")
    new_ver = proposed_goal.get("schema_version")
    if isinstance(old_ver, int) and isinstance(new_ver, int) and old_ver < 11 <= new_ver:
        for dom_name, dom_obj in (proposed_goal.get("domains") or {}).items():
            if dom_name == TRUST_DOMAIN or not isinstance(dom_obj, dict):
                continue
            entries = dom_obj.get("entries")
            if isinstance(entries, dict):
                for kind_name in entries:
                    if kind_name in V11_USER_KINDS:
                        raise ScopeError(
                            "migration_activates_v11_content",
                            f"standing version_bump cannot activate pre-existing dormant v11 kind "
                            f"{dom_name}/{kind_name!r}; requires per-change owner re-adoption",
                        )


# ---------------------------------------------------------------------------
# R9 enrollment briefing rendering (Item 16)
# ---------------------------------------------------------------------------

def render_enrollment_briefing(enrollment: dict[str, Any]) -> str:
    """Render the owner ceremony briefing with mandatory R9 root-equivalent disclosure."""
    validate_approval_record_shape(enrollment)
    if enrollment["record_kind"] != "standing-enrollment" or enrollment["grant_state"] != "active":
        raise MalformedRecordError(
            "not_active_enrollment",
            "render_enrollment_briefing expects an active standing-enrollment record",
        )
    lines = [
        "=== tendcf Standing Grant Enrollment Ceremony ===",
        f"Host:            {enrollment['host']}",
        f"Grant ID:        {enrollment['grant_id']} (generation {enrollment['generation']})",
        f"Mode:            {enrollment['mode']}",
        f"Class:           {enrollment['class']}",
        f"Developer mode:  {enrollment['developer_mode']}",
        f"Covered signers: {', '.join(enrollment['covered_signers'])}",
        f"Hold seconds:    {enrollment.get('hold_seconds', 'n/a')}",
        f"Expires (UTC):   {enrollment.get('not_after', 'until revoked')}",
        "",
        "SECURITY DISCLOSURE (R9 — Root-Equivalent Authority):",
        "  - This standing grant delegates root-equivalent authority to its covered",
        "    signers: covered service and interlock changes run as root.",
        "  - Grant standing authority ONLY to a signer you would trust with root.",
        "  - Revocation or expiry stops ONLY future applications and pending holds;",
        "    it NEVER undoes code or state an earlier application already installed.",
        "  - Because that authority is root-equivalent, a covered signer can also,",
        "    through the code it installs, alter the trust root, the replay store,",
        "    the validator, and the clock. The R1/R7 carve-out and revocation bind",
        "    the approval path, not already-installed root code.",
    ]
    if enrollment["developer_mode"]:
        lines.extend(
            [
                "",
                "DEVELOPER MODE NOTICE (R6):",
                "  - Developer mode enrolls covered signers for THIS host and THIS grant",
                "    only (even if absent from the baseline trust root). A persistent",
                "    developer-mode indicator will remain visible while this grant is active.",
            ]
        )
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Cryptographic device nonce generation (Item 12)
# ---------------------------------------------------------------------------

def generate_device_nonce(num_bytes: int = 24) -> str:
    """Generate a cryptographic random device nonce with >= 128 bits of entropy.

    Uses `os.urandom` exclusively (never a counter, never derived from replay
    store state). Default 24 bytes = 192 bits -> 32 printable ASCII chars.
    """
    if not _is_exact_int(num_bytes) or num_bytes < 16:
        raise ValueError("device nonce requires an exact integer >= 16 bytes (128 bits)")
    token = base64.urlsafe_b64encode(os.urandom(num_bytes)).rstrip(b"=").decode("ascii")
    if not NONCE_RE.match(token):
        raise RuntimeError("generated nonce failed schema alphabet check")
    return token


# ---------------------------------------------------------------------------
# ApprovalEnforcer — complete serialized stateful enforcement engine
# ---------------------------------------------------------------------------

def _check_record_goal_version_alignment(
    record_sv: int,
    baseline_goal: dict[str, Any] | None,
    proposed_goal: dict[str, Any] | None,
    *,
    held_schema_version: int | None = None,
) -> None:
    """Prevent cross-version downgrade (e.g. a v9 record bypassing v11 O-2 briefing_sha256)."""
    base_sv = baseline_goal.get("schema_version") if isinstance(baseline_goal, dict) else None
    prop_sv = proposed_goal.get("schema_version") if isinstance(proposed_goal, dict) else None
    # PR #159 Astra M1: stored held_schema_version is authoritative over any supplied proposal version.
    if held_schema_version is not None:
        if prop_sv is not None and prop_sv != held_schema_version:
            raise ScopeError(
                "schema_version_family_mismatch",
                f"proposed_goal schema_version {prop_sv!r} disagrees with held schema_version {held_schema_version!r}",
            )
        eff_prop_sv: int | None = held_schema_version
    else:
        eff_prop_sv = prop_sv
    target_sv = eff_prop_sv if eff_prop_sv is not None else base_sv
    if (
        (isinstance(base_sv, int) and base_sv >= 11)
        or (isinstance(eff_prop_sv, int) and eff_prop_sv >= 11)
    ) and record_sv < 11:
        raise ScopeError(
            "schema_version_family_mismatch",
            f"v11 goal state requires a v11 approval record, got schema_version={record_sv!r}",
        )
    if record_sv >= 11 and isinstance(target_sv, int) and target_sv < 11:
        raise ScopeError(
            "schema_version_family_mismatch",
            f"v11 approval record cannot govern non-v11 target goal schema_version={target_sv!r}",
        )


class ApprovalEnforcer:
    """Reference enforcement engine for tendcf v9/v11 consent records on one host.

    Reads and updates the authoritative applied baseline strictly through the
    rollback-protected `ReplayStore` under `self.store.locked()` so independent
    instances sharing one store never diverge or suffer pre-lock TOCTOU races.
    """

    def __init__(
        self,
        host: str,
        store: ReplayStore,
        *,
        apply_callback: Callable[[dict[str, Any]], None] | None = None,
        clock_fn: Callable[[], datetime.datetime] | None = None,
        pw_dir_resolver: Callable[[str], str | None] | None = None,
        extra_state_dirs: Collection[str] = (),
    ) -> None:
        if not isinstance(host, str) or not KEY_ID_RE.match(host):
            raise ValueError(f"invalid host key_id: {host!r}")
        if store.host != host:
            raise ValueError("ReplayStore host does not match ApprovalEnforcer host")
        self.host = host
        self.store = store
        self._apply_callback = apply_callback
        self._clock_fn = clock_fn or (lambda: datetime.datetime.now(datetime.timezone.utc))
        self._pw_dir_resolver: Callable[[str], str | None] | None = pw_dir_resolver
        state_dirs: list[str] = [str(d) for d in extra_state_dirs if isinstance(d, str) and d]
        store_dir = getattr(store, "store_dir", None)
        if store_dir is not None:
            raw_sd = str(store_dir)
            if raw_sd:
                state_dirs.append(raw_sd)
            try:
                real_sd = os.path.realpath(raw_sd)
                if real_sd and real_sd not in state_dirs:
                    state_dirs.append(real_sd)
            except OSError:
                pass
        self._extra_state_dirs: tuple[str, ...] = tuple(dict.fromkeys(state_dirs))
        # Diagnostic counters (used by tests to assert Option B zero side effects).
        self.prompt_count: int = 0
        self.actuation_count: int = 0

    @property
    def baseline_goal(self) -> dict[str, Any] | None:
        """Authoritative applied baseline goal file read from the protected store."""
        return self.store.snapshot(allow_voided=True)["applied_baseline_goal"]

    def _check_utc_clock_monotonic(
        self, state: dict[str, Any], now_dt: datetime.datetime
    ) -> None:
        last_str = state.get("last_seen_utc")
        if last_str is not None:
            last_dt = _parse_internal_utc_timestamp(last_str, field="last_seen_utc")
            if now_dt < last_dt:
                raise ClockRollbackError(
                    "utc_clock_rollback",
                    f"UTC clock moved backward: now {format_utc_timestamp(now_dt)} < last_seen {last_str}",
                )

    def _advance_utc_clock(self, state: dict[str, Any], now_dt: datetime.datetime) -> None:
        self._check_utc_clock_monotonic(state, now_dt)
        state["last_seen_utc"] = format_utc_timestamp(now_dt)

    @staticmethod
    def _is_expired(not_after_str: str | None, now_dt: datetime.datetime) -> bool:
        if not_after_str is None:
            return False
        expiry_dt = parse_utc_timestamp(not_after_str, field="not_after")
        return now_dt > expiry_dt

    def _record_observed_expiry_unlocked(
        self, state: dict[str, Any], now_dt: datetime.datetime
    ) -> None:
        """Durably advance `last_seen_utc` on expiry refusal so expiry cannot reverse (Codex #7)."""
        self._advance_utc_clock(state, now_dt)
        self.store.commit_unlocked(state)

    def _required_enrollment_ceremony_rank(self, grant_class: str, developer_mode: bool) -> int:
        base = CEREMONY_RANK[grant_class]
        if developer_mode:
            return max(base, CEREMONY_RANK["privileged"])
        return base

    def _ensure_no_pending_actuation(self, state: dict[str, Any]) -> None:
        if self.store._in_actuation_tx:
            raise ReplayError(
                "nested_mutation_during_actuation",
                "nested enforcer mutation is forbidden inside an actuation callback",
            )
        if state.get("pending_actuation") is not None:
            raise ReplayError(
                "pending_actuation_unreconciled",
                "unreconciled pending actuation exists; call reconcile_pending_actuation() first",
            )

    @staticmethod
    def _new_pending_actuation(
        proposed_sha256: str,
        proposed_goal: dict[str, Any],
        baseline_sha256: str | None,
        *,
        device_tx: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        pa: dict[str, Any] = {
            "actuation_id": secrets.token_hex(16),
            "proposed_sha256": proposed_sha256,
            "proposed_goal": copy.deepcopy(proposed_goal),
            "baseline_sha256": baseline_sha256,
        }
        if device_tx is not None:
            pa["device_tx"] = copy.deepcopy(device_tx)
        return pa

    def run_metadata_refresh_actuation(
        self,
        *,
        proposed_goal: dict[str, Any],
        device_tx: dict[str, Any],
        now_utc: datetime.datetime | str,
        before_apply_hook: Callable[[], None] | None = None,
        before_publish_hook: Callable[[], None] | None = None,
    ) -> str:
        """Execute an anchored metadata-only refresh/fleet-advance transaction for unchanged host content (H3)."""
        goal_copy = copy.deepcopy(proposed_goal)
        tx_copy = copy.deepcopy(device_tx)
        now_dt = _coerce_utc(now_utc)
        validate_goal_file_basics(goal_copy, self.host)
        goal_sha = canonical_sha256(goal_copy)
        with self.store.locked():
            state = self.store.load_verified_unlocked()
            self._ensure_no_pending_actuation(state)
            self._check_utc_clock_monotonic(state, now_dt)
            cur_base_sha = state.get("applied_baseline_sha256")
            if cur_base_sha is None or not hmac.compare_digest(cur_base_sha, goal_sha):
                raise ReplayError(
                    "baseline_sha256_mismatch",
                    "metadata refresh goal does not match approved baseline",
                )
            pa = self._new_pending_actuation(goal_sha, goal_copy, cur_base_sha, device_tx=tx_copy)
            state["pending_actuation"] = pa
            self._advance_utc_clock(state, now_dt)
            self.store.commit_unlocked(state)
            self._actuate_and_publish_baseline_unlocked(
                goal_copy,
                goal_sha,
                before_apply_hook=before_apply_hook,
                before_publish_hook=before_publish_hook,
            )
            return pa["actuation_id"]

    def _actuate_and_publish_baseline_unlocked(
        self,
        proposed_goal: dict[str, Any],
        proposed_sha256: str,
        *,
        before_apply_hook: Callable[[], None] | None = None,
        before_publish_hook: Callable[[], None] | None = None,
    ) -> None:
        """Actuate `proposed_goal` and publish baseline ONLY after callback confirmation (Codex R2/R3; R2-H2).

        Caller has ALREADY durably committed the pre-actuation replay reservation
        together with `pending_actuation` intent before invoking this method.
        - Nested mutations from inside `_apply_callback` are forbidden while
          non-expired read-only calls (`store.snapshot()`, non-expired
          `developer_mode_indicator_active()`) remain allowed.
        - Any exception from `before_apply_hook`, `_apply_callback`, or
          `before_publish_hook` leaves `pending_actuation` durably persisted on
          disk (Codex R3 #1 / Macroscope 4709558270) because a callback failure
          cannot prove the device was left unchanged; subsequent mutating calls
          fail closed until `reconcile_pending_actuation(actuation_id, ...)`
          resolves the exact intent instance.
        """
        if before_apply_hook is not None:
            before_apply_hook()

        self.store._in_actuation_tx = True
        try:
            if self._apply_callback is not None:
                self._apply_callback(copy.deepcopy(proposed_goal))
        finally:
            self.store._in_actuation_tx = False

        # Reload fresh state after callback, publish confirmed baseline (+ full HWM & v11 tombstone pin if present), clear pending_actuation.
        fresh = self.store.load_verified_unlocked()
        pa_cur = fresh.get("pending_actuation")
        if isinstance(pa_cur, dict) and isinstance(pa_cur.get("device_tx"), dict):
            dtx_cur = pa_cur["device_tx"]
            if isinstance(dtx_cur.get("next_hwm"), dict):
                fresh["applied_hwm"] = copy.deepcopy(dtx_cur["next_hwm"])
            if isinstance(dtx_cur.get("v11_tombstone_context_sha256"), str):
                fresh["applied_v11_tombstone_context_sha256"] = dtx_cur["v11_tombstone_context_sha256"]
                fresh["applied_prior_goal_sha256"] = dtx_cur.get("prior_goal_sha256")
            elif isinstance(proposed_goal, dict) and int(proposed_goal.get("schema_version", 0)) < 11:
                fresh.pop("applied_v11_tombstone_context_sha256", None)
                fresh.pop("applied_prior_goal_sha256", None)
        fresh["applied_baseline_goal"] = copy.deepcopy(proposed_goal)
        fresh["applied_baseline_sha256"] = proposed_sha256
        fresh["pending_actuation"] = None
        fresh["pending_holds"].pop(proposed_sha256, None)
        self.store.commit_unlocked(fresh, before_replace_hook=before_publish_hook)
        self.actuation_count += 1

    def reconcile_pending_actuation(
        self, actuation_id: str, *, applied_on_device: bool
    ) -> dict[str, Any]:
        """Reconcile a specific crash/error-interrupted actuation intent against real device state (Codex R2 #1, R3 #3)."""
        if not isinstance(actuation_id, str) or not ACTUATION_ID_RE.match(actuation_id):
            raise MalformedRecordError(
                "invalid_actuation_id", "actuation_id must be a 32-char lowercase hex string"
            )
        if not _is_exact_bool(applied_on_device):
            raise MalformedRecordError(
                "invalid_reconcile_flag", "applied_on_device must be an exact bool"
            )
        with self.store.locked():
            if self.store._in_actuation_tx:
                raise ReplayError(
                    "nested_mutation_during_actuation",
                    "cannot reconcile pending_actuation from inside an active actuation callback",
                )
            state = self.store.load_verified_unlocked()
            pa = state.get("pending_actuation")
            if pa is None:
                raise ReplayError("no_pending_actuation", "no pending actuation to reconcile")
            if not hmac.compare_digest(pa["actuation_id"], actuation_id):
                raise ReplayError(
                    "actuation_id_mismatch",
                    "reconciliation actuation_id does not match current pending_actuation intent",
                )
            if applied_on_device:
                if isinstance(pa.get("device_tx"), dict):
                    dtx_rec = pa["device_tx"]
                    if isinstance(dtx_rec.get("next_hwm"), dict):
                        state["applied_hwm"] = copy.deepcopy(dtx_rec["next_hwm"])
                    if isinstance(dtx_rec.get("v11_tombstone_context_sha256"), str):
                        state["applied_v11_tombstone_context_sha256"] = dtx_rec["v11_tombstone_context_sha256"]
                        state["applied_prior_goal_sha256"] = dtx_rec.get("prior_goal_sha256")
                    elif isinstance(pa.get("proposed_goal"), dict) and int(pa["proposed_goal"].get("schema_version", 0)) < 11:
                        state.pop("applied_v11_tombstone_context_sha256", None)
                        state.pop("applied_prior_goal_sha256", None)
                state["applied_baseline_goal"] = copy.deepcopy(pa["proposed_goal"])
                state["applied_baseline_sha256"] = pa["proposed_sha256"]
                state["pending_holds"].pop(pa["proposed_sha256"], None)
                state["pending_actuation"] = None
                self.store.commit_unlocked(state)
                self.actuation_count += 1
                return {
                    "status": "promoted",
                    "actuation_id": actuation_id,
                    "applied_baseline_sha256": state["applied_baseline_sha256"],
                }
            state["pending_actuation"] = None
            self.store.commit_unlocked(state)
            return {
                "status": "aborted",
                "actuation_id": actuation_id,
                "applied_baseline_sha256": state["applied_baseline_sha256"],
            }

    # ------------------------------------------------------------------
    # Ceremony nonce issuance (Items 2, 12, 22, PR #75 R4 #3 & #5)
    # ------------------------------------------------------------------

    @staticmethod
    def validate_enrollment_nonce_request(
        *,
        host: str,
        grant_id: str,
        mode: str,
        covered_signers: list[str],
        grant_class: str,
        developer_mode: bool,
        ceremony_level: str,
        hold_seconds: int | None = None,
        not_after: str | None = None,
        baseline_goal: dict[str, Any] | None = None,
        now_utc: datetime.datetime | str | None = None,
    ) -> None:
        """Validate standing-enrollment scope & ceremony parameters BEFORE any state mutation/provisioning (M7)."""
        if not isinstance(grant_id, str) or not GRANT_ID_RE.match(grant_id):
            raise MalformedRecordError("invalid_grant_id", f"invalid grant_id {grant_id!r}")
        if mode not in STANDING_MODES:
            raise MalformedRecordError("invalid_mode", f"invalid mode {mode!r}")
        if grant_class not in CEREMONY_CLASSES:
            raise MalformedRecordError("invalid_class", f"invalid grant_class {grant_class!r}")
        if ceremony_level not in CEREMONY_CLASSES:
            raise MalformedRecordError(
                "invalid_ceremony_level", f"invalid ceremony_level {ceremony_level!r}"
            )
        if not _is_exact_bool(developer_mode):
            raise MalformedRecordError("invalid_developer_mode", "developer_mode must be bool")
        if mode == "hold-window":
            if not _is_exact_int(hold_seconds) or hold_seconds < 1 or hold_seconds > MAX_SAFE_INT:
                raise MalformedRecordError(
                    "invalid_hold_seconds",
                    "hold-window requires exact integer hold_seconds in 1..2^53-1",
                )
        elif hold_seconds is not None:
            raise MalformedRecordError(
                "unexpected_hold_seconds", "hold_seconds is only allowed for hold-window"
            )
        if (
            not isinstance(covered_signers, list)
            or not covered_signers
            or not all(isinstance(k, str) and KEY_ID_RE.match(k) for k in covered_signers)
            or len(set(covered_signers)) != len(covered_signers)
            or covered_signers != sorted(covered_signers)
        ):
            raise MalformedRecordError(
                "invalid_covered_signers",
                "covered_signers must be a non-empty ascending unique list of key_ids",
            )
        if host in covered_signers:
            raise TrustRootError("host_key_in_covered_signers", "device host key may never be a covered signer")
        if not_after is not None:
            parse_utc_timestamp(not_after, field="not_after")
            if now_utc is not None and ApprovalEnforcer._is_expired(not_after, _coerce_utc(now_utc)):
                raise ScopeError("enrollment_expired", f"requested not_after {not_after!r} is already expired")
        if mode in ("standing-approval", "hold-window") and not_after is None:
            raise ScopeError("missing_not_after", f"mode {mode!r} requires not_after (R4)")
        if developer_mode:
            if grant_class != "ordinary":
                raise ScopeError("developer_mode_class_invalid", "developer_mode is limited to ordinary class (R6)")
            if not_after is None:
                raise ScopeError("developer_mode_missing_not_after", "developer_mode requires not_after (R6)")
        req_rank = max(CEREMONY_RANK[grant_class], CEREMONY_RANK["privileged"] if developer_mode else 0)
        if CEREMONY_RANK[ceremony_level] < req_rank:
            raise ScopeError(
                "insufficient_ceremony_level",
                f"ceremony_level {ceremony_level!r} below required rank for class={grant_class!r} developer_mode={developer_mode}",
            )
        if baseline_goal is not None:
            roles = extract_baseline_roles(baseline_goal, host)
            if not any(r == "owner" for r in roles.values()):
                raise TrustRootError("ownerless_baseline", "baseline goal has no owner advisor-key")
            for cs in covered_signers:
                if roles.get(cs) == "owner":
                    raise TrustRootError("owner_in_covered_signers", f"owner key {cs!r} cannot be a covered signer")
                if not developer_mode and roles.get(cs) != "covered-signer":
                    raise TrustRootError(
                        "covered_signer_not_in_trust_root",
                        f"non-developer covered signer {cs!r} must have role 'covered-signer' in baseline",
                    )

    @staticmethod
    def _validate_nonce_ttl_seconds(ttl_seconds: Any) -> int:
        if not _is_exact_int(ttl_seconds) or ttl_seconds < 1 or ttl_seconds > MAX_NONCE_TTL_SECONDS:
            raise MalformedRecordError(
                "invalid_nonce_ttl",
                f"nonce_ttl_seconds must be an exact integer in 1..{MAX_NONCE_TTL_SECONDS}",
            )
        return ttl_seconds

    @staticmethod
    def _nonce_expiry_timestamp(issued_dt: datetime.datetime, ttl_seconds: int) -> str:
        """`issued_dt + ttl_seconds` as a canonical timestamp; a clock too close to `datetime.max` is a domain error."""
        try:
            return format_utc_timestamp(issued_dt + datetime.timedelta(seconds=ttl_seconds))
        except (OverflowError, ValueError) as exc:
            raise MalformedRecordError(
                "invalid_nonce_ttl",
                f"nonce expiry (issued {issued_dt!r} + {ttl_seconds}s) is outside the representable timestamp range",
            ) from exc

    @staticmethod
    def _nonce_deadline(entry: dict[str, Any], *, cap_ttl_seconds: int | None = None) -> datetime.datetime | None:
        """Effective deadline of an outstanding nonce, or None when it is undated/malformed (treated as expired).

        Issue #151 item 4 (Round 2): a nonce with a persisted `expires_at` is bound to exactly that deadline across
        reloads. A legacy entry without `expires_at` always uses `issued_at + DEFAULT_NONCE_TTL_SECONDS`, never the
        TTL of whichever call happens to be inspecting it. An explicit administrative `cap_ttl_seconds`
        (`invalidate_outstanding_nonces`) can only tighten: `min(deadline, issued_at + cap_ttl_seconds)`.
        """
        issued_raw = entry.get("issued_at")
        # R5 M3: Undated legacy nonce entries are treated as expired so they can never wedge or bypass expiry!
        if not isinstance(issued_raw, str):
            return None
        try:
            issued_dt = _parse_internal_utc_timestamp(issued_raw, field="issued_at")
            if "expires_at" in entry:
                # A present-but-malformed persisted deadline fails closed (expired), never falls back.
                expires_raw = entry["expires_at"]
                if not isinstance(expires_raw, str):
                    return None
                deadline = _parse_internal_utc_timestamp(expires_raw, field="expires_at")
            else:
                deadline = issued_dt + datetime.timedelta(seconds=DEFAULT_NONCE_TTL_SECONDS)
        except (MalformedRecordError, OverflowError):
            return None
        if cap_ttl_seconds is not None:
            try:
                deadline = min(deadline, issued_dt + datetime.timedelta(seconds=cap_ttl_seconds))
            except OverflowError:
                # `issued_at + cap` is past `datetime.max`, so it can never be earlier than a representable deadline:
                # a looser cap must not turn a live nonce into an expired one.
                pass
        return deadline

    @staticmethod
    def _is_nonce_expired(
        entry: dict[str, Any],
        now_dt: datetime.datetime,
        *,
        cap_ttl_seconds: int | None = None,
    ) -> bool:
        """True iff the outstanding nonce `entry` is past its deadline (see `_nonce_deadline`)."""
        deadline = ApprovalEnforcer._nonce_deadline(entry, cap_ttl_seconds=cap_ttl_seconds)
        return deadline is None or now_dt > deadline

    @staticmethod
    def _clear_pending_legacy_veto_unlocked(state: dict[str, Any], proposed_sha256: str) -> bool:
        plv = state.get("pending_legacy_vetoes")
        if isinstance(plv, dict) and proposed_sha256 in plv:
            del plv[proposed_sha256]
            if not plv:
                state.pop("pending_legacy_vetoes", None)
            return True
        return False

    def _resolve_pending_legacy_veto_unlocked(
        self,
        state: dict[str, Any],
        proposed_sha256: str,
        proposed_goal: dict[str, Any],
        now_dt: datetime.datetime,
    ) -> bool:
        """Resolve any deferred authenticated legacy-hold veto against hash-bound `proposed_goal`.

        If a preserved owner veto matches the proposal's true schema family, promotes it
        durably to `persisted_rejects`, prunes any matching hold, commits, and returns True.
        If only a wrong-family veto existed, discards it and returns False.
        """
        plv = state.get("pending_legacy_vetoes")
        if not isinstance(plv, dict) or proposed_sha256 not in plv:
            return False
        fam_map = plv.pop(proposed_sha256)
        if not plv:
            state.pop("pending_legacy_vetoes", None)
        prop_sv = proposed_goal.get("schema_version")
        prop_family = "v11" if (_is_exact_int(prop_sv) and prop_sv >= 11) else "v9"
        matched = fam_map.get(prop_family) if isinstance(fam_map, dict) else None
        if matched is not None:
            state["persisted_rejects"][proposed_sha256] = dict(matched)
            state["pending_holds"].pop(proposed_sha256, None)
            self._advance_utc_clock(state, now_dt)
            # An authenticated owner veto may use the reserved headroom (it only ever cancels, never extends authority).
            self.store.commit_unlocked(state, revocation=True)
            return True
        return False

    @classmethod
    def _prune_expired_nonces_unlocked(
        cls,
        state: dict[str, Any],
        now_dt: datetime.datetime,
        *,
        cap_ttl_seconds: int | None = None,
    ) -> int:
        out = state["outstanding_nonces"]
        expired_keys = [
            k
            for k, v in out.items()
            if isinstance(v, dict) and cls._is_nonce_expired(v, now_dt, cap_ttl_seconds=cap_ttl_seconds)
        ]
        for k in expired_keys:
            del out[k]
        return len(expired_keys)

    def invalidate_outstanding_nonces(
        self,
        *,
        nonce: str | None = None,
        before_utc: datetime.datetime | str | None = None,
        all_nonces: bool = False,
        now_utc: datetime.datetime | str | None = None,
        ttl_seconds: int | None = None,
    ) -> int:
        """Safely invalidate abandoned outstanding nonces so they can never be used again (R4 M3).

        With `now_utc`, nonces past their persisted `expires_at` (or, for legacy entries, past
        `issued_at + DEFAULT_NONCE_TTL_SECONDS`) are removed. An explicit `ttl_seconds` additionally
        tightens every nonce to at most `issued_at + ttl_seconds`: nonces already past that deadline are removed
        (with `now_utc`) and every surviving nonce whose stored deadline is later has its tightened `expires_at`
        persisted, so the tightened deadline outlives this call. Deadlines are never extended.
        """
        if ttl_seconds is not None:
            self._validate_nonce_ttl_seconds(ttl_seconds)
        if not all_nonces and nonce is None and before_utc is None and now_utc is None:
            raise MalformedRecordError(
                "invalid_prune_request",
                "invalidate_outstanding_nonces requires nonce, before_utc, now_utc, or all_nonces=True",
            )
        before_dt = _coerce_utc(before_utc) if before_utc is not None else None
        now_dt = _coerce_utc(now_utc) if now_utc is not None else None
        with self.store.locked():
            state = self.store.load_verified_unlocked()
            self._ensure_no_pending_actuation(state)
            if now_dt is not None:
                self._check_utc_clock_monotonic(state, now_dt)
            out = state["outstanding_nonces"]
            removed = 0
            if all_nonces:
                removed = len(out)
                out.clear()
            else:
                if nonce is not None:
                    for k in list(out.keys()):
                        if hmac.compare_digest(k.encode("utf-8"), nonce.encode("utf-8")):
                            del out[k]
                            removed += 1
                            break
                if before_dt is not None:
                    for k in list(out.keys()):
                        entry = out.get(k)
                        issued_raw = entry.get("issued_at") if isinstance(entry, dict) else None
                        if isinstance(issued_raw, str):
                            try:
                                if _parse_internal_utc_timestamp(issued_raw, field="issued_at") < before_dt:
                                    del out[k]
                                    removed += 1
                            except MalformedRecordError:
                                del out[k]
                                removed += 1
                if now_dt is not None:
                    removed += self._prune_expired_nonces_unlocked(state, now_dt, cap_ttl_seconds=ttl_seconds)
            tightened = 0
            if ttl_seconds is not None:
                for entry in out.values():
                    if not isinstance(entry, dict):
                        continue
                    existing = self._nonce_deadline(entry)
                    capped = self._nonce_deadline(entry, cap_ttl_seconds=ttl_seconds)
                    if existing is None or capped is None or capped >= existing:
                        continue
                    entry["expires_at"] = format_utc_timestamp(capped)
                    tightened += 1
            if removed > 0 or tightened > 0:
                if now_dt is not None:
                    self._advance_utc_clock(state, now_dt)
                self.store.commit_unlocked(state)
            return removed

    def issue_enrollment_nonce(
        self,
        *,
        grant_id: str,
        mode: str,
        covered_signers: list[str],
        grant_class: str,
        developer_mode: bool,
        ceremony_level: str,
        hold_seconds: int | None = None,
        not_after: str | None = None,
        now_utc: datetime.datetime | str | None = None,
        nonce_ttl_seconds: int = DEFAULT_NONCE_TTL_SECONDS,
    ) -> str:
        """Issue and durably bind a >=128-bit single-use nonce for an owner enrollment ceremony."""
        if not isinstance(grant_id, str) or not GRANT_ID_RE.match(grant_id):
            raise MalformedRecordError("invalid_grant_id", f"invalid grant_id {grant_id!r}")
        if mode not in STANDING_MODES:
            raise MalformedRecordError("invalid_mode", f"invalid mode {mode!r}")
        if grant_class not in CEREMONY_CLASSES:
            raise MalformedRecordError("invalid_class", f"invalid grant_class {grant_class!r}")
        if ceremony_level not in CEREMONY_CLASSES:
            raise MalformedRecordError(
                "invalid_ceremony_level", f"invalid ceremony_level {ceremony_level!r}"
            )
        if not _is_exact_bool(developer_mode):
            raise MalformedRecordError("invalid_developer_mode", "developer_mode must be bool")
        if mode == "hold-window":
            if not _is_exact_int(hold_seconds) or hold_seconds < 1 or hold_seconds > MAX_SAFE_INT:
                raise MalformedRecordError(
                    "invalid_hold_seconds",
                    "hold-window requires exact integer hold_seconds in 1..2^53-1",
                )
        elif hold_seconds is not None:
            raise MalformedRecordError(
                "unexpected_hold_seconds", "hold_seconds is only allowed for hold-window"
            )
        if (
            not isinstance(covered_signers, list)
            or not covered_signers
            or not all(isinstance(k, str) and KEY_ID_RE.match(k) for k in covered_signers)
            or len(set(covered_signers)) != len(covered_signers)
            or covered_signers != sorted(covered_signers)
        ):
            raise MalformedRecordError(
                "invalid_covered_signers",
                "covered_signers must be a non-empty ascending unique list of key_ids",
            )
        if not_after is not None:
            parse_utc_timestamp(not_after, field="not_after")
        self._validate_nonce_ttl_seconds(nonce_ttl_seconds)

        with self.store.locked():
            state = self.store.load_verified_unlocked()
            self._ensure_no_pending_actuation(state)
            # R6 M3: Sample trusted clock on default calls, check monotonic floor, prune expired nonces, and persist floor!
            effective_dt = _coerce_utc(now_utc) if now_utc is not None else _coerce_utc(self._clock_fn())
            self._check_utc_clock_monotonic(state, effective_dt)
            self._prune_expired_nonces_unlocked(state, effective_dt)
            expires_at = self._nonce_expiry_timestamp(effective_dt, nonce_ttl_seconds)
            if len(state["outstanding_nonces"]) >= MAX_OUTSTANDING_NONCES:
                raise ReplayError(
                    "too_many_outstanding_nonces",
                    f"outstanding_nonces reached cap {MAX_OUTSTANDING_NONCES}; consume or prune before issuing new nonces",
                )
            self._advance_utc_clock(state, effective_dt)
            nonce = generate_device_nonce()
            while nonce in state["outstanding_nonces"] or nonce in self.store._seen_nonces_memory:
                nonce = generate_device_nonce()
            self.store._seen_nonces_memory.add(nonce)
            entry: dict[str, Any] = {
                "record_kind": "standing-enrollment",
                "host": self.host,
                "grant_id": grant_id,
                "mode": mode,
                "covered_signers": list(covered_signers),
                "class": grant_class,
                "developer_mode": developer_mode,
                "hold_seconds": hold_seconds,
                "not_after": not_after,
                "ceremony_level": ceremony_level,
                "issued_at": format_utc_timestamp(effective_dt),
                "expires_at": expires_at,
            }
            state["outstanding_nonces"][nonce] = entry
            self.store.commit_unlocked(state)
            return nonce

    def issue_per_change_nonce(
        self,
        *,
        proposed_sha256: str,
        ceremony_class: str,
        now_utc: datetime.datetime | str | None = None,
        release_binding: dict[str, Any] | None = None,
        nonce_ttl_seconds: int = DEFAULT_NONCE_TTL_SECONDS,
    ) -> str:
        """Issue and durably bind a >=128-bit single-use nonce for a per-change ceremony."""
        if not isinstance(proposed_sha256, str) or not SHA256_RE.match(proposed_sha256):
            raise MalformedRecordError("invalid_proposed_sha256", "invalid proposed_sha256")
        if ceremony_class not in CEREMONY_CLASSES:
            raise MalformedRecordError("invalid_ceremony_class", f"invalid class {ceremony_class!r}")
        if release_binding is not None and not isinstance(release_binding, dict):
            raise MalformedRecordError("invalid_release_binding", "release_binding must be a dict")
        self._validate_nonce_ttl_seconds(nonce_ttl_seconds)

        with self.store.locked():
            state = self.store.load_verified_unlocked()
            self._ensure_no_pending_actuation(state)
            # R6 M3: Sample trusted clock on default calls, check monotonic floor, prune expired nonces, and persist floor!
            effective_dt = _coerce_utc(now_utc) if now_utc is not None else _coerce_utc(self._clock_fn())
            self._check_utc_clock_monotonic(state, effective_dt)
            self._prune_expired_nonces_unlocked(state, effective_dt)
            expires_at = self._nonce_expiry_timestamp(effective_dt, nonce_ttl_seconds)
            if len(state["outstanding_nonces"]) >= MAX_OUTSTANDING_NONCES:
                raise ReplayError(
                    "too_many_outstanding_nonces",
                    f"outstanding_nonces reached cap {MAX_OUTSTANDING_NONCES}; consume or prune before issuing new nonces",
                )
            self._advance_utc_clock(state, effective_dt)
            nonce = generate_device_nonce()
            while nonce in state["outstanding_nonces"] or nonce in self.store._seen_nonces_memory:
                nonce = generate_device_nonce()
            self.store._seen_nonces_memory.add(nonce)
            entry: dict[str, Any] = {
                "record_kind": "per-change",
                "host": self.host,
                "proposed_sha256": proposed_sha256,
                "ceremony_class": ceremony_class,
                "issued_at": format_utc_timestamp(effective_dt),
                "expires_at": expires_at,
            }
            if release_binding is not None:
                entry["release_binding"] = copy.deepcopy(release_binding)
            state["outstanding_nonces"][nonce] = entry
            self.store.commit_unlocked(state)
            return nonce

    # ------------------------------------------------------------------
    # Persistent developer-mode indicator (Item 9, R6)
    # ------------------------------------------------------------------

    def developer_mode_indicator_active(self, now_utc: datetime.datetime | str) -> bool:
        """True iff at least one active, unexpired developer-mode grant exists on this host.

        Codex R2 #3: if any active grant is observed expired at `now_utc`,
        durably advances `last_seen_utc` (unless running read-only inside an
        actuation callback) so a backward clock cannot resurrect the grant.
        """
        now_dt = _coerce_utc(now_utc)
        with self.store.locked():
            try:
                state = self.store.load_verified_unlocked(allow_voided=True)
            except StoreRollbackError:
                return False
            if state["voided"]:
                return False
            self._check_utc_clock_monotonic(state, now_dt)
            prev_last_str = state.get("last_seen_utc")
            prev_last_dt = (
                _parse_internal_utc_timestamp(prev_last_str, field="last_seen_utc")
                if prev_last_str is not None
                else None
            )
            indicator_on = False
            observed_expired = False
            for grant in state["grants"].values():
                if grant.get("grant_state") != "active" or grant.get("tombstoned"):
                    continue
                scope = grant.get("scope") or {}
                expired = self._is_expired(scope.get("not_after"), now_dt)
                if expired:
                    observed_expired = True
                    continue
                if scope.get("developer_mode") is True:
                    indicator_on = True
            if observed_expired and self.store._in_actuation_tx:
                raise ReplayError(
                    "expiry_observation_during_actuation",
                    "cannot expose observed grant expiry during an actuation callback without persisting watermark",
                )
            should_advance = prev_last_dt is None or now_dt > prev_last_dt
            if self.store._in_actuation_tx:
                if should_advance:
                    raise ReplayError(
                        "time_advance_during_actuation",
                        "cannot expose unpersisted forward UTC observation during actuation callback",
                    )
            elif observed_expired or should_advance:
                self._record_observed_expiry_unlocked(state, now_dt)
            return indicator_on

    # ------------------------------------------------------------------
    # Standing enrollment & terminal revocation (Items 1, 2, 6, 7, 8-11, 20, 22)
    # ------------------------------------------------------------------

    def process_enrollment(
        self,
        raw_record: bytes | str,
        *,
        now_utc: datetime.datetime | str,
        before_replace_hook: Callable[[], None] | None = None,
        before_anchor_hook: Callable[[], None] | None = None,
        after_commit_hook: Callable[[], None] | None = None,
    ) -> EnrollmentReceipt:
        """Process a `standing-enrollment` (active enrollment, Option B redelivery, or revocation)."""
        now_dt = _coerce_utc(now_utc)
        # Stateless checks outside lock: strict parse, schema shape, host, host!=signer, signature.
        doc = parse_strict_json(raw_record)
        record = validate_approval_record_shape(doc)
        if record["record_kind"] != "standing-enrollment":
            raise MalformedRecordError(
                "wrong_record_kind",
                f"expected standing-enrollment, got {record['record_kind']!r}",
            )
        if record["host"] != self.host:
            raise ScopeError("wrong_host", f"record host {record['host']!r} != {self.host!r}")
        if record["signer"] == self.host:
            raise TrustRootError("host_key_as_signer", "device host key may never sign records")
        verify_record_signature(record)

        grant_id = record["grant_id"]
        generation = record["generation"]
        grant_state = record["grant_state"]

        # ALL stateful checks (store integrity, clock, baseline roles, revocations,
        # Option B equality, nonce consumption) run strictly inside self.store.locked()!
        with self.store.locked():
            state = self.store.load_verified_unlocked()
            self._ensure_no_pending_actuation(state)
            self._check_utc_clock_monotonic(state, now_dt)

            baseline_goal = state["applied_baseline_goal"]
            if baseline_goal is None:
                raise TrustRootError(
                    "no_applied_baseline",
                    "standing-enrollment requires an applied baseline trust root",
                )
            roles = extract_baseline_roles(baseline_goal, self.host)
            if roles.get(record["signer"]) != "owner":
                raise TrustRootError(
                    "signer_not_owner",
                    f"standing-enrollment requires baseline owner role; got {roles.get(record['signer'])!r}",
                )
            # PR #159 Astra M2: enforce family alignment BEFORE revocation tombstone or active enrollment writes.
            _check_record_goal_version_alignment(record["schema_version"], baseline_goal, None)

            if grant_state == "revoked":
                # Item 7 + PR #75 R4 #1: terminal revocation at ANY generation,
                # wins equivocation, accepted for unseen grant_id, owner sig only,
                # nonce-less, ends any pending hold.
                existing = state["grants"].get(grant_id)
                prev_mark = existing["application_seq_mark"] if existing else 0
                prev_gen = existing["generation"] if existing else 0
                state["grants"][grant_id] = {
                    "generation": max(prev_gen, generation),
                    "grant_state": "revoked",
                    "tombstoned": True,
                    "active_payload_jcs_b64": None,
                    "enrollment_nonce": None,
                    "scope": None,
                    "application_seq_mark": prev_mark,
                }
                for prop_hash in [
                    h for h, hold in state["pending_holds"].items() if hold.get("grant_id") == grant_id
                ]:
                    del state["pending_holds"][prop_hash]

                self._advance_utc_clock(state, now_dt)
                self.store.commit_unlocked(
                    state,
                    before_replace_hook=before_replace_hook,
                    before_anchor_hook=before_anchor_hook,
                    after_commit_hook=after_commit_hook,
                    revocation=True,
                )
                return EnrollmentReceipt(
                    status="accepted",
                    host=self.host,
                    grant_id=grant_id,
                    generation=generation,
                    grant_state="revoked",
                )

            # Active enrollment: check expiry (durably advance last_seen_utc so expiry cannot reverse).
            if self._is_expired(record.get("not_after"), now_dt):
                self._record_observed_expiry_unlocked(state, now_dt)
                raise ScopeError("enrollment_expired", "active enrollment is already expired")

            existing = state["grants"].get(grant_id)

            # Item 7 + PR #75 R4 #1: Tombstone is terminal forever.
            if existing is not None and (
                existing.get("tombstoned") is True or existing.get("grant_state") == "revoked"
            ):
                raise ReplayError(
                    "grant_tombstoned",
                    f"grant_id {grant_id!r} is permanently revoked (terminal tombstone)",
                )

            incoming_payload_bytes = signing_payload_bytes(record)

            # Item 6 (Astra Option B, operator ruling 2026-11-26):
            # Verified identical redelivery at generation == stored returns identical
            # receipt with ZERO writes, ZERO mutations, ZERO prompts, ZERO actuation.
            if existing is not None and generation == existing["generation"]:
                if existing.get("grant_state") != "active":
                    raise ReplayError(
                        "grant_not_active",
                        f"grant_id {grant_id!r} at generation {generation} is not live active",
                    )
                stored_b64 = existing.get("active_payload_jcs_b64")
                if not isinstance(stored_b64, str) or not stored_b64:
                    raise ReplayError(
                        "missing_stored_payload",
                        "stored canonical enrollment bytes missing; failing closed on equal generation",
                    )
                try:
                    stored_payload_bytes = base64.b64decode(stored_b64.encode("ascii"), validate=True)
                except Exception as exc:
                    raise ReplayError(
                        "corrupt_stored_payload",
                        f"stored canonical enrollment bytes corrupt: {exc}",
                    ) from exc

                if hmac.compare_digest(incoming_payload_bytes, stored_payload_bytes):
                    return EnrollmentReceipt(
                        status="accepted",
                        host=self.host,
                        grant_id=grant_id,
                        generation=generation,
                        grant_state="active",
                    )
                raise ReplayError(
                    "enrollment_equivocation",
                    f"conflicting active enrollment bytes at stored generation {generation}",
                )

            # Item 20: stale generation (< stored) refused.
            if existing is not None and generation < existing["generation"]:
                raise ReplayError(
                    "stale_generation",
                    f"active enrollment generation {generation} <= stored {existing['generation']}",
                )

            # Validate covered_signers trust rules against current baseline inside lock.
            dev_mode = record["developer_mode"]
            for cs in record["covered_signers"]:
                if cs == self.host:
                    raise TrustRootError(
                        "host_key_in_covered_signers",
                        "device host key may never appear in covered_signers (Item 10)",
                    )
                if roles.get(cs) == "owner":
                    raise TrustRootError(
                        "owner_in_covered_signers",
                        "an owner key may never be listed in covered_signers (even in developer mode)",
                    )
                if not dev_mode and roles.get(cs) != "covered-signer":
                    raise TrustRootError(
                        "untrusted_covered_signer",
                        f"covered signer {cs!r} is not a baseline covered-signer entry",
                    )

            # Item 2 & Item 22 (R3, R6, PR #75 R4 #3):
            nonce = record["nonce"]
            matched_nonce_key: str | None = None
            for k in state["outstanding_nonces"]:
                if hmac.compare_digest(k.encode("utf-8"), nonce.encode("utf-8")):
                    matched_nonce_key = k
                    break
            if matched_nonce_key is None:
                raise NonceError(
                    "unknown_or_consumed_nonce",
                    "enrollment nonce is not an outstanding device-issued ceremony nonce",
                )

            bound = state["outstanding_nonces"][matched_nonce_key]
            if isinstance(bound, dict) and self._is_nonce_expired(bound, now_dt):
                del state["outstanding_nonces"][matched_nonce_key]
                self._advance_utc_clock(state, now_dt)
                self.store.commit_unlocked(state)
                raise NonceError("nonce_expired", "enrollment ceremony nonce has expired")
            if bound.get("record_kind") != "standing-enrollment" or bound.get("host") != self.host:
                raise NonceError(
                    "nonce_scope_mismatch",
                    "nonce was not issued for a standing-enrollment on this host",
                )

            # Compare full shown scope via type-preserving JCS equality (prevents True == 1).
            expected_scope = {
                "grant_id": grant_id,
                "mode": record["mode"],
                "covered_signers": record["covered_signers"],
                "class": record["class"],
                "developer_mode": dev_mode,
                "hold_seconds": record.get("hold_seconds"),
                "not_after": record.get("not_after"),
            }
            for field_name, field_val in expected_scope.items():
                if not jcs_equal(bound.get(field_name), field_val):
                    raise NonceError(
                        "nonce_scope_mismatch",
                        f"enrollment {field_name!r} does not match ceremony-shown scope",
                    )

            ceremony_level = bound.get("ceremony_level")
            if ceremony_level not in CEREMONY_RANK:
                raise NonceError("invalid_ceremony_level", "missing ceremony level on nonce")
            required_rank = self._required_enrollment_ceremony_rank(record["class"], dev_mode)
            if CEREMONY_RANK[ceremony_level] < required_rank:
                raise NonceError(
                    "insufficient_ceremony_level",
                    f"ceremony level {ceremony_level!r} insufficient for class={record['class']!r}, "
                    f"developer_mode={dev_mode}",
                )

            # Atomic install: consume nonce once, preserve application_seq_mark across generations,
            # and prune stranded old-generation pending holds belonging to this grant_id (Neon F9).
            del state["outstanding_nonces"][matched_nonce_key]
            prev_mark = existing["application_seq_mark"] if existing else 0
            for prop_hash in [
                h for h, hold in state["pending_holds"].items() if hold.get("grant_id") == grant_id
            ]:
                del state["pending_holds"][prop_hash]

            state["grants"][grant_id] = {
                "generation": generation,
                "grant_state": "active",
                "tombstoned": False,
                "active_payload_jcs_b64": base64.b64encode(incoming_payload_bytes).decode("ascii"),
                "enrollment_nonce": nonce,
                "scope": {
                    "mode": record["mode"],
                    "covered_signers": list(record["covered_signers"]),
                    "class": record["class"],
                    "developer_mode": dev_mode,
                    "hold_seconds": record.get("hold_seconds"),
                    "not_after": record.get("not_after"),
                },
                "application_seq_mark": prev_mark,
            }

            self._advance_utc_clock(state, now_dt)
            self.store.commit_unlocked(
                state,
                before_replace_hook=before_replace_hook,
                before_anchor_hook=before_anchor_hook,
                after_commit_hook=after_commit_hook,
            )
            self.store.nonce_consume_count += 1

            return EnrollmentReceipt(
                status="accepted",
                host=self.host,
                grant_id=grant_id,
                generation=generation,
                grant_state="active",
            )

    # ------------------------------------------------------------------
    # Precedence helper (Item 19)
    # ------------------------------------------------------------------

    def _resolve_covering_precedence(
        self,
        state: dict[str, Any],
        *,
        signer: str,
        derived_class: str,
        now_dt: datetime.datetime,
        roles: dict[str, str],
    ) -> tuple[str, int | None, bool]:
        """Evaluate every active, unexpired grant covering `(signer, derived_class)`.

        Returns `(effective_mode, longest_hold, observed_expired)` where
        `observed_expired` is True if ANY active grant on the host was observed
        past its `not_after` at `now_dt` (Codex R2 #3).
        """
        winning_mode: str | None = None
        winning_rank = 0
        longest_hold: int | None = None
        observed_expired = False

        for grant in state["grants"].values():
            if grant.get("grant_state") != "active" or grant.get("tombstoned"):
                continue
            scope = grant.get("scope") or {}
            if self._is_expired(scope.get("not_after"), now_dt):
                observed_expired = True
                continue
            if scope.get("class") != derived_class:
                continue
            if signer not in (scope.get("covered_signers") or []):
                continue
            mode = scope.get("mode")
            if mode not in MODE_RESTRICTIVENESS:
                continue
            if not scope.get("developer_mode") and mode in ("standing-approval", "hold-window"):
                if roles.get(signer) != "covered-signer":
                    continue
            rank = MODE_RESTRICTIVENESS[mode]
            if rank > winning_rank:
                winning_rank = rank
                winning_mode = mode
                longest_hold = scope.get("hold_seconds") if mode == "hold-window" else None
            elif rank == winning_rank and mode == "hold-window":
                hs = scope.get("hold_seconds")
                if longest_hold is None or (hs is not None and hs > longest_hold):
                    longest_hold = hs

        if winning_mode is None:
            if observed_expired:
                self._record_observed_expiry_unlocked(state, now_dt)
            raise ScopeError("no_covering_grant", "no active unexpired grant covers this application")
        return winning_mode, longest_hold, observed_expired

    # ------------------------------------------------------------------
    # Standing application intake, hold display confirm & hold completion
    # ------------------------------------------------------------------

    def process_standing_application(
        self,
        raw_record: bytes | str,
        *,
        proposed_goal: dict[str, Any],
        diff: dict[str, Any] | None = None,
        now_utc: datetime.datetime | str,
        now_mono: float | None = None,
        boot_epoch: str | None = None,
        display_confirmed: bool = False,
        is_readoption: bool = False,
        touches_replay_store: bool = False,
        migrate_fn: Callable[[dict[str, Any], int], dict[str, Any]] | None = None,
        device_trust_comparable: bool = False,
        device_tx: dict[str, Any] | None = None,
        display_binding: dict[str, Any] | None = None,
        before_replace_hook: Callable[[], None] | None = None,
        before_anchor_hook: Callable[[], None] | None = None,
        before_apply_hook: Callable[[], None] | None = None,
        before_publish_hook: Callable[[], None] | None = None,
        pre_commit_gate: Callable[[bool], datetime.datetime | str | None] | None = None,
    ) -> ApplicationResult:
        """Validate and execute/hold/park a `standing-application`.

        Item 26 + PR #75 R4 #2: EVERY check passes BEFORE `application_seq` is
        persisted. Snapshots caller-owned `proposed_goal` and `diff` at entry
        (Codex R2 #5). All baseline/role/diff/store checks run strictly inside
        `self.store.locked()` (zero TOCTOU).
        """
        proposed_goal = copy.deepcopy(proposed_goal)
        diff = copy.deepcopy(diff) if diff is not None else None

        now_dt = _coerce_utc(now_utc)
        if now_mono is not None:
            validated_mono: float | None = _coerce_mono(now_mono)
        else:
            validated_mono = None
        if display_confirmed:
            if validated_mono is None:
                raise ClockRollbackError(
                    "missing_monotonic_time",
                    "display_confirmed=True requires finite non-negative now_mono",
                )
            validated_epoch: str | None = _validate_boot_epoch(boot_epoch)
        else:
            validated_epoch = _validate_boot_epoch(boot_epoch) if boot_epoch is not None else None

        # Pure stateless checks outside lock.
        doc = parse_strict_json(raw_record)
        record = validate_approval_record_shape(doc)
        if record["record_kind"] != "standing-application":
            raise MalformedRecordError(
                "wrong_record_kind",
                f"expected standing-application, got {record['record_kind']!r}",
            )
        if record["host"] != self.host:
            raise ScopeError("wrong_host", f"record host {record['host']!r} != {self.host!r}")
        if record["signer"] == self.host:
            raise TrustRootError("host_key_as_signer", "device host key may never sign records")
        validate_goal_file_basics(proposed_goal, self.host, allow_legacy_below_supported=True)
        verify_record_signature(record)

        if is_readoption:
            raise ScopeError(
                "readoption_disallowed",
                "re-adoption is never permitted via standing-application (Item 15)",
            )

        actual_proposed_hash = canonical_sha256(proposed_goal)
        if not hmac.compare_digest(record["proposed_sha256"], actual_proposed_hash):
            raise ScopeError(
                "proposed_sha256_mismatch",
                "application proposed_sha256 does not match proposed goal file (Item 25)",
            )

        signer = record["signer"]
        grant_id = record["grant_id"]
        generation = record["generation"]
        app_seq = record["application_seq"]

        # ALL stateful checks run atomically inside self.store.locked().
        with self.store.locked():
            state = self.store.load_verified_unlocked()
            self._ensure_no_pending_actuation(state)
            self._check_utc_clock_monotonic(state, now_dt)

            baseline_goal = state["applied_baseline_goal"]
            if baseline_goal is None:
                raise ReplayError(
                    "first_adoption_disallowed",
                    "first adoption is never permitted via standing-application (Item 4)",
                )
            current_baseline_hash = state["applied_baseline_sha256"]
            assert current_baseline_hash is not None
            if not hmac.compare_digest(record["baseline_sha256"], current_baseline_hash):
                raise ReplayError(
                    "baseline_sha256_mismatch",
                    "application baseline_sha256 does not match currently applied baseline (Item 4)",
                )
            _check_record_goal_version_alignment(record["schema_version"], baseline_goal, proposed_goal)

            # Validate caller-supplied preview diff (if any) BEFORE traversal, and verify
            # exact JCS match against the device-computed authoritative diff!
            if diff is not None:
                analyze_diff_classes(
                    diff,
                    baseline_goal=baseline_goal,
                    proposed_goal=proposed_goal,
                    pw_dir_resolver=self._pw_dir_resolver,
                    extra_state_dirs=self._extra_state_dirs,
                )
                verify_diff_matches_goals(baseline_goal, proposed_goal, diff, self.host)
            auth_diff = compute_authoritative_diff(baseline_goal, proposed_goal, self.host)
            if diff is not None and not jcs_equal(diff, auth_diff):
                raise ScopeError(
                    "diff_authoritative_mismatch",
                    "caller diff does not match device-computed authoritative diff",
                )

            # Item 13 (R1/R7) + v11 R1 carve-out: default-deny carve-out over device-trust, replay store, and v11 surfaces.
            check_standing_carve_out(
                auth_diff,
                touches_replay_store=touches_replay_store,
                baseline_goal=baseline_goal,
                proposed_goal=proposed_goal,
                pw_dir_resolver=self._pw_dir_resolver,
                extra_state_dirs=self._extra_state_dirs,
            )

            # Item 14 + PR #75 R4 #4 + Item 15 + Item 23:
            overall_class, per_item_classes = analyze_diff_classes(
                auth_diff,
                baseline_goal=baseline_goal,
                proposed_goal=proposed_goal,
                pw_dir_resolver=self._pw_dir_resolver,
                extra_state_dirs=self._extra_state_dirs,
            )
            if len(per_item_classes) != 1:
                raise ScopeError(
                    "mixed_class_application",
                    f"standing-application refuses mixed-class diff: {sorted(per_item_classes)}",
                )
            derived_class = next(iter(per_item_classes))
            assert derived_class == overall_class
            if record["ceremony_class"] != derived_class:
                raise ScopeError(
                    "ceremony_class_mismatch",
                    f"asserted ceremony_class {record['ceremony_class']!r} != derived {derived_class!r}",
                )

            if "version_bump" in auth_diff:
                check_standing_migration_invariants(
                    baseline_goal,
                    proposed_goal,
                    migrate_fn=migrate_fn,
                    device_trust_comparable=device_trust_comparable,
                )

            # Item 8: baseline trust root roles inside lock.
            roles = extract_baseline_roles(baseline_goal, self.host)
            if roles.get(signer) == "owner":
                raise TrustRootError(
                    "owner_cannot_sign_application",
                    "an owner key may never sign a standing-application (even in developer mode)",
                )

            # Item 19: persisted DC-2 reject (including resolved legacy-hold owner veto) wins over every grant!
            if (
                actual_proposed_hash in state["persisted_rejects"]
                or self._resolve_pending_legacy_veto_unlocked(
                    state, actual_proposed_hash, proposed_goal, now_dt
                )
            ):
                raise ReplayError(
                    "persisted_reject_active",
                    "proposed_sha256 has a persisted DC-2 owner reject (wins over all grants)",
                )

            grant = state["grants"].get(grant_id)
            if grant is None:
                raise ReplayError("unknown_grant", f"grant_id {grant_id!r} is not enrolled")
            if grant.get("tombstoned") is True or grant.get("grant_state") != "active":
                raise ReplayError("grant_revoked", f"grant_id {grant_id!r} is revoked/inactive")

            if generation != grant["generation"]:
                raise ReplayError(
                    "generation_mismatch",
                    f"application generation {generation} != stored active {grant['generation']}",
                )

            stored_enonce = grant.get("enrollment_nonce")
            if not isinstance(stored_enonce, str) or not hmac.compare_digest(
                record["enrollment_nonce"].encode("utf-8"), stored_enonce.encode("utf-8")
            ):
                raise NonceError(
                    "enrollment_nonce_mismatch",
                    "application enrollment_nonce does not match stored active enrollment (R10)",
                )

            scope = grant["scope"]
            # Item 17 + Codex #7: record observed expiry durably so backward UTC clock cannot reverse it!
            if self._is_expired(scope.get("not_after"), now_dt):
                self._record_observed_expiry_unlocked(state, now_dt)
                raise ScopeError("grant_expired", f"grant_id {grant_id!r} has expired")

            if scope["class"] != derived_class:
                raise ScopeError(
                    "grant_class_mismatch",
                    f"grant class {scope['class']!r} != derived class {derived_class!r}",
                )

            if signer not in scope["covered_signers"]:
                raise ScopeError(
                    "signer_not_covered",
                    f"signer {signer!r} is not in grant {grant_id!r}'s covered_signers",
                )

            if not scope["developer_mode"] and roles.get(signer) != "covered-signer":
                raise TrustRootError(
                    "signer_not_covered_signer_role",
                    f"signer {signer!r} is not a baseline covered-signer (non-developer grant)",
                )

            effective_mode, effective_hold_seconds, observed_expired = self._resolve_covering_precedence(
                state,
                signer=signer,
                derived_class=derived_class,
                now_dt=now_dt,
                roles=roles,
            )

            if effective_mode == "standing-refusal":
                if observed_expired:
                    self._record_observed_expiry_unlocked(state, now_dt)
                raise ScopeError(
                    "standing_refusal",
                    "a covering active standing-refusal grant refuses this change",
                )

            # Adversary M2: refuse overwriting an existing pending hold BEFORE burning mark!
            if effective_mode == "hold-window" and actual_proposed_hash in state["pending_holds"]:
                if observed_expired:
                    self._record_observed_expiry_unlocked(state, now_dt)
                raise ReplayError(
                    "duplicate_pending_hold",
                    "a pending hold already exists for this proposed_sha256",
                )

            # Item 5 & Item 26: check application_seq AFTER every other check!
            stored_mark = grant["application_seq_mark"]
            if app_seq <= stored_mark:
                if observed_expired:
                    self._record_observed_expiry_unlocked(state, now_dt)
                raise ReplayError(
                    "stale_application_seq",
                    f"application_seq {app_seq} <= stored mark {stored_mark}",
                )

            if effective_mode == "wait-for-user":
                if observed_expired:
                    self._record_observed_expiry_unlocked(state, now_dt)
                return ApplicationResult(
                    decision="parked",
                    host=self.host,
                    grant_id=grant_id,
                    generation=generation,
                    application_seq=app_seq,
                    proposed_sha256=actual_proposed_hash,
                    effective_mode="wait-for-user",
                )

            if pre_commit_gate is not None:
                if observed_expired:
                    # Preserve observed expiry of any covering grant durably BEFORE the gate can halt,
                    # without mutating application_seq_mark, pending_holds, or pending_actuation.
                    self._record_observed_expiry_unlocked(state, now_dt)
                resamp_post = pre_commit_gate(observed_expired)
                if resamp_post is not None:
                    resamp_dt = _coerce_utc(resamp_post)
                    self._check_utc_clock_monotonic(state, resamp_dt)
                    if resamp_dt > now_dt:
                        now_dt = resamp_dt
                        if self._is_expired(scope.get("not_after"), now_dt):
                            self._record_observed_expiry_unlocked(state, now_dt)
                            raise ScopeError("grant_expired", f"grant_id {grant_id!r} expired during pre-commit wait")
                        effective_mode, effective_hold_seconds, obs_exp2 = self._resolve_covering_precedence(
                            state,
                            signer=signer,
                            derived_class=derived_class,
                            now_dt=now_dt,
                            roles=roles,
                        )
                        if effective_mode == "standing-refusal":
                            if obs_exp2:
                                self._record_observed_expiry_unlocked(state, now_dt)
                            raise ScopeError(
                                "standing_refusal",
                                "a covering active standing-refusal grant refuses this change",
                            )
                        if effective_mode == "hold-window" and actual_proposed_hash in state["pending_holds"]:
                            if obs_exp2:
                                self._record_observed_expiry_unlocked(state, now_dt)
                            raise ReplayError(
                                "duplicate_pending_hold",
                                "a pending hold already exists for this proposed_sha256",
                            )
                        if effective_mode == "wait-for-user":
                            if obs_exp2:
                                self._record_observed_expiry_unlocked(state, now_dt)
                            return ApplicationResult(
                                decision="parked",
                                host=self.host,
                                grant_id=grant_id,
                                generation=generation,
                                application_seq=app_seq,
                                proposed_sha256=actual_proposed_hash,
                                effective_mode="wait-for-user",
                            )

            # Persist application_seq durably BEFORE actuation or starting hold (Item 5).
            grant["application_seq_mark"] = app_seq
            self._advance_utc_clock(state, now_dt)

            if effective_mode == "hold-window":
                assert effective_hold_seconds is not None
                hold_id = f"{grant_id}:{generation}:{app_seq}"
                hold_entry: dict[str, Any] = {
                    "hold_id": hold_id,
                    "grant_id": grant_id,
                    "generation": generation,
                    "enrollment_nonce": stored_enonce,
                    "signer": signer,
                    "ceremony_class": derived_class,
                    "baseline_sha256": current_baseline_hash,
                    "proposed_sha256": actual_proposed_hash,
                    "proposed_schema_version": proposed_goal["schema_version"],
                    "displayed": bool(display_confirmed),
                    "first_shown_mono": validated_mono if display_confirmed else None,
                    "boot_epoch": validated_epoch if display_confirmed else None,
                    "hold_seconds": effective_hold_seconds,
                    "application_seq": app_seq,
                }
                if display_confirmed and display_binding is not None:
                    bound_copy = copy.deepcopy(display_binding)
                    bound_copy["hold_id"] = hold_id
                    hold_entry["display_binding"] = bound_copy
                state["pending_holds"][actual_proposed_hash] = hold_entry
                self.store.commit_unlocked(
                    state,
                    before_replace_hook=before_replace_hook,
                    before_anchor_hook=before_anchor_hook,
                )
                if display_confirmed:
                    self.prompt_count += 1
                return ApplicationResult(
                    decision="held",
                    host=self.host,
                    grant_id=grant_id,
                    generation=generation,
                    application_seq=app_seq,
                    proposed_sha256=actual_proposed_hash,
                    effective_mode="hold-window",
                    hold_seconds=effective_hold_seconds,
                    hold_id=hold_id,
                )

            # effective_mode == "standing-approval":
            # Phase A: durably persist replay reservation + pending_actuation intent BEFORE actuation.
            state["pending_actuation"] = self._new_pending_actuation(
                actual_proposed_hash, proposed_goal, current_baseline_hash, device_tx=device_tx
            )
            self.store.commit_unlocked(
                state,
                before_replace_hook=before_replace_hook,
                before_anchor_hook=before_anchor_hook,
            )
            # Phase B & C: invoke callback and publish new authoritative baseline ONLY on success.
            self._actuate_and_publish_baseline_unlocked(
                proposed_goal,
                actual_proposed_hash,
                before_apply_hook=before_apply_hook,
                before_publish_hook=before_publish_hook,
            )
            return ApplicationResult(
                decision="applied",
                host=self.host,
                grant_id=grant_id,
                generation=generation,
                application_seq=app_seq,
                proposed_sha256=actual_proposed_hash,
                effective_mode="standing-approval",
            )

    def confirm_hold_displayed(
        self,
        proposed_sha256: str,
        *,
        now_mono: float,
        boot_epoch: str,
        expected_hold_id: str | None = None,
        display_binding: dict[str, Any] | None = None,
    ) -> str:
        """Record trusted UI display confirmation to start a hold window's monotonic timer (Codex #6 + R4 H4)."""
        mono = _coerce_mono(now_mono)
        epoch = _validate_boot_epoch(boot_epoch)
        if display_binding is not None:
            if not isinstance(display_binding, dict):
                raise MalformedRecordError("invalid_display_binding", "display_binding must be a dict")
            if not isinstance(expected_hold_id, str) or not expected_hold_id:
                raise MalformedRecordError(
                    "missing_hold_id",
                    "display_binding requires explicit expected_hold_id to prevent replacement-hold confusion",
                )
        with self.store.locked():
            state = self.store.load_verified_unlocked()
            self._ensure_no_pending_actuation(state)
            hold = state["pending_holds"].get(proposed_sha256)
            if hold is None:
                raise ReplayError(
                    "no_pending_hold",
                    f"no pending hold exists for {proposed_sha256!r}",
                )
            if expected_hold_id is not None and hold.get("hold_id") != expected_hold_id:
                raise ReplayError(
                    "hold_id_mismatch",
                    f"pending hold_id {hold.get('hold_id')!r} != expected {expected_hold_id!r}",
                )
            # Allow re-display after a reboot (boot_epoch change), refuse duplicate confirm on same epoch.
            if hold.get("displayed") is True and hold.get("boot_epoch") == epoch:
                raise ReplayError(
                    "hold_already_displayed",
                    f"hold for {proposed_sha256!r} already confirmed displayed in epoch {epoch!r}",
                )
            hold["displayed"] = True
            hold["first_shown_mono"] = mono
            hold["boot_epoch"] = epoch
            if display_binding is not None:
                bound_copy = copy.deepcopy(display_binding)
                bound_copy["hold_id"] = hold["hold_id"]
                hold["display_binding"] = bound_copy
            else:
                hold.pop("display_binding", None)
            self.store.commit_unlocked(state)
            self.prompt_count += 1
            return str(hold["hold_id"])

    def complete_hold_window(
        self,
        proposed_sha256: str,
        *,
        proposed_goal: dict[str, Any],
        diff: dict[str, Any] | None = None,
        now_utc: datetime.datetime | str,
        now_mono: float,
        boot_epoch: str,
        touches_replay_store: bool = False,
        migrate_fn: Callable[[dict[str, Any], int], dict[str, Any]] | None = None,
        device_trust_comparable: bool = False,
        device_tx: dict[str, Any] | None = None,
        expected_hold_id: str | None = None,
        expected_display_binding: dict[str, Any] | None = None,
        before_apply_hook: Callable[[], None] | None = None,
        before_publish_hook: Callable[[], None] | None = None,
        pre_commit_gate: Callable[[bool], datetime.datetime | str | None] | None = None,
    ) -> ApplicationResult:
        """Complete a confirmed hold window after monotonic elapsed time, re-evaluating EVERY check."""
        proposed_goal = copy.deepcopy(proposed_goal)
        diff = copy.deepcopy(diff) if diff is not None else None

        now_dt = _coerce_utc(now_utc)
        mono = _coerce_mono(now_mono)
        epoch = _validate_boot_epoch(boot_epoch)
        validate_goal_file_basics(proposed_goal, self.host)

        with self.store.locked():
            state = self.store.load_verified_unlocked()
            self._ensure_no_pending_actuation(state)
            self._check_utc_clock_monotonic(state, now_dt)

            hold = state["pending_holds"].get(proposed_sha256)
            if hold is None:
                raise ReplayError(
                    "no_pending_hold",
                    f"no pending hold exists for {proposed_sha256!r} (cancelled, revoked, or absent)",
                )
            if expected_hold_id is not None and hold.get("hold_id") != expected_hold_id:
                raise ReplayError(
                    "hold_id_mismatch",
                    f"pending hold_id {hold.get('hold_id')!r} != expected {expected_hold_id!r}",
                )

            def prune_dead_hold_and_commit() -> None:
                state["pending_holds"].pop(proposed_sha256, None)
                self._advance_utc_clock(state, now_dt)
                self.store.commit_unlocked(state)

            # Codex #6: display MUST be confirmed before hold can ever complete!
            if (
                hold.get("displayed") is not True
                or hold.get("first_shown_mono") is None
                or hold.get("boot_epoch") is None
            ):
                raise ScopeError(
                    "hold_display_unconfirmed",
                    "hold window cannot complete before trusted UI display confirmation",
                )

            # Codex #6 & Macroscope 4709254027: reset display state on reboot so UI can re-show cleanly!
            if hold["boot_epoch"] != epoch:
                prev_epoch = hold["boot_epoch"]
                hold["displayed"] = False
                hold["first_shown_mono"] = None
                hold["boot_epoch"] = None
                hold.pop("display_binding", None)
                self._advance_utc_clock(state, now_dt)
                self.store.commit_unlocked(state)
                raise ClockRollbackError(
                    "monotonic_boot_epoch_mismatch",
                    f"boot_epoch changed during hold ({prev_epoch!r} -> {epoch!r}); display reset, re-show required",
                )

            if expected_display_binding is not None:
                stored_binding = hold.get("display_binding")
                exp_bound = copy.deepcopy(expected_display_binding)
                exp_bound["hold_id"] = hold["hold_id"]
                if not isinstance(stored_binding, dict) or not jcs_equal(stored_binding, exp_bound):
                    raise ScopeError(
                        "hold_display_mismatch",
                        "held release identity or briefing digest does not match the displayed hold acknowledgment",
                    )

            first_shown = _coerce_mono(hold["first_shown_mono"])
            if mono < first_shown:
                raise ClockRollbackError(
                    "monotonic_clock_rollback",
                    f"monotonic clock moved backward: {mono} < {first_shown}",
                )

            # Re-evaluate EVERY check at apply time (Items 17 & 18):
            if proposed_sha256 in state["persisted_rejects"]:
                prune_dead_hold_and_commit()
                raise ReplayError(
                    "persisted_reject_active",
                    "pending hold stopped by persisted DC-2 reject",
                )

            actual_prop_hash = canonical_sha256(proposed_goal)
            if not hmac.compare_digest(actual_prop_hash, proposed_sha256):
                raise ScopeError(
                    "proposed_sha256_mismatch",
                    "proposed goal file does not match held proposed_sha256 (Item 25)",
                )

            # PR #159 Astra R4 M1: resolve any preserved legacy-hold veto against hash-bound
            # proposed_goal BEFORE pruning the legacy hold so a matching owner veto promotes
            # durably to persisted_rejects and blocks any future fresh standing intake!
            if self._resolve_pending_legacy_veto_unlocked(state, proposed_sha256, proposed_goal, now_dt):
                raise ReplayError(
                    "persisted_reject_active",
                    "pending hold stopped by persisted DC-2 reject",
                )

            # PR #159 Astra R3 M2: pre-v11 legacy holds without stored proposed_schema_version
            # are invalidated on upgrade and MUST NEVER auto-complete.
            if not _is_exact_int(hold.get("proposed_schema_version")):
                prune_dead_hold_and_commit()
                raise ScopeError(
                    "legacy_hold_requires_fresh_intake",
                    "pre-v11 pending hold lacks stored proposed_schema_version; invalidated on upgrade and requires fresh intake",
                )

            baseline_goal = state["applied_baseline_goal"]
            current_baseline_hash = state["applied_baseline_sha256"]
            if baseline_goal is None or current_baseline_hash is None:
                prune_dead_hold_and_commit()
                raise ReplayError("no_applied_baseline", "no applied baseline for hold completion")
            if not hmac.compare_digest(hold["baseline_sha256"], current_baseline_hash):
                prune_dead_hold_and_commit()
                raise ReplayError(
                    "baseline_changed_during_hold",
                    "applied baseline changed while change was held (Item 4 / Item 18)",
                )

            if diff is not None:
                analyze_diff_classes(
                    diff,
                    baseline_goal=baseline_goal,
                    proposed_goal=proposed_goal,
                    pw_dir_resolver=self._pw_dir_resolver,
                    extra_state_dirs=self._extra_state_dirs,
                )
                verify_diff_matches_goals(baseline_goal, proposed_goal, diff, self.host)
            auth_diff = compute_authoritative_diff(baseline_goal, proposed_goal, self.host)
            if diff is not None and not jcs_equal(diff, auth_diff):
                raise ScopeError(
                    "diff_authoritative_mismatch",
                    "caller diff does not match device-computed authoritative diff",
                )
            check_standing_carve_out(
                auth_diff,
                touches_replay_store=touches_replay_store,
                baseline_goal=baseline_goal,
                proposed_goal=proposed_goal,
                pw_dir_resolver=self._pw_dir_resolver,
                extra_state_dirs=self._extra_state_dirs,
            )
            overall_class, per_item_classes = analyze_diff_classes(
                auth_diff,
                baseline_goal=baseline_goal,
                proposed_goal=proposed_goal,
                pw_dir_resolver=self._pw_dir_resolver,
                extra_state_dirs=self._extra_state_dirs,
            )
            if len(per_item_classes) != 1 or overall_class != hold["ceremony_class"]:
                raise ScopeError("class_mismatch_at_hold_apply", "diff class no longer matches hold")
            if "version_bump" in auth_diff:
                check_standing_migration_invariants(
                    baseline_goal,
                    proposed_goal,
                    migrate_fn=migrate_fn,
                    device_trust_comparable=device_trust_comparable,
                )

            grant_id = hold["grant_id"]
            grant = state["grants"].get(grant_id)
            if grant is None or grant.get("tombstoned") or grant.get("grant_state") != "active":
                prune_dead_hold_and_commit()
                raise ReplayError(
                    "grant_inactive_at_hold_apply",
                    f"grant {grant_id!r} is no longer active at hold completion",
                )
            if grant["generation"] != hold["generation"]:
                prune_dead_hold_and_commit()
                raise ReplayError(
                    "generation_changed_during_hold",
                    "grant generation changed while change was held",
                )
            if not hmac.compare_digest(
                str(grant.get("enrollment_nonce") or "").encode("utf-8"),
                str(hold["enrollment_nonce"]).encode("utf-8"),
            ):
                prune_dead_hold_and_commit()
                raise NonceError(
                    "enrollment_nonce_changed_during_hold",
                    "grant enrollment_nonce changed while change was held (R10 / Item 18)",
                )

            scope = grant["scope"]
            # Codex #7: prune dead hold AND durably record observed post-expiry UTC!
            if self._is_expired(scope.get("not_after"), now_dt):
                prune_dead_hold_and_commit()
                raise ScopeError(
                    "grant_expired_at_hold_apply",
                    f"grant {grant_id!r} expired before hold completion (Item 17)",
                )

            roles = extract_baseline_roles(baseline_goal, self.host)
            signer = hold["signer"]
            if roles.get(signer) == "owner":
                prune_dead_hold_and_commit()
                raise TrustRootError("owner_cannot_sign_application", "signer became owner")
            if signer not in scope["covered_signers"]:
                prune_dead_hold_and_commit()
                raise ScopeError("signer_removed_from_grant", "signer no longer covered")
            if not scope["developer_mode"] and roles.get(signer) != "covered-signer":
                prune_dead_hold_and_commit()
                raise TrustRootError(
                    "signer_role_revoked_during_hold",
                    "signer lost baseline covered-signer role during hold",
                )

            effective_mode, effective_hold_seconds, observed_expired = self._resolve_covering_precedence(
                state,
                signer=signer,
                derived_class=hold["ceremony_class"],
                now_dt=now_dt,
                roles=roles,
            )
            if effective_mode == "standing-refusal":
                prune_dead_hold_and_commit()
                raise ScopeError(
                    "standing_refusal_at_hold_apply",
                    "a covering standing-refusal grant now refuses this held change",
                )
            if effective_mode == "wait-for-user":
                if observed_expired:
                    self._record_observed_expiry_unlocked(state, now_dt)
                return ApplicationResult(
                    decision="parked",
                    host=self.host,
                    grant_id=grant_id,
                    generation=hold["generation"],
                    application_seq=hold["application_seq"],
                    proposed_sha256=proposed_sha256,
                    effective_mode="wait-for-user",
                )

            required_hold = max(
                int(hold["hold_seconds"]),
                int(effective_hold_seconds) if effective_hold_seconds is not None else 0,
            )
            elapsed = mono - first_shown
            # Defense in depth against NaN: require `elapsed >= required_hold` explicitly!
            if not (elapsed >= required_hold):
                if observed_expired:
                    self._record_observed_expiry_unlocked(state, now_dt)
                raise ScopeError(
                    "hold_window_not_elapsed",
                    f"hold window elapsed {elapsed:.3f}s < required {required_hold}s",
                )

            if pre_commit_gate is not None:
                if observed_expired:
                    # Preserve observed expiry of any covering grant durably BEFORE the gate can halt,
                    # without mutating pending_holds or pending_actuation.
                    self._record_observed_expiry_unlocked(state, now_dt)
                resamp_post = pre_commit_gate(observed_expired)
                if resamp_post is not None:
                    resamp_dt = _coerce_utc(resamp_post)
                    self._check_utc_clock_monotonic(state, resamp_dt)
                    if resamp_dt > now_dt:
                        now_dt = resamp_dt
                        if self._is_expired(scope.get("not_after"), now_dt):
                            prune_dead_hold_and_commit()
                            raise ScopeError(
                                "grant_expired_at_hold_apply",
                                f"grant {grant_id!r} expired during pre-commit wait (Item 17)",
                            )
                        effective_mode, effective_hold_seconds, obs_exp2 = self._resolve_covering_precedence(
                            state,
                            signer=signer,
                            derived_class=hold["ceremony_class"],
                            now_dt=now_dt,
                            roles=roles,
                        )
                        if effective_mode == "standing-refusal":
                            prune_dead_hold_and_commit()
                            raise ScopeError(
                                "standing_refusal_at_hold_apply",
                                "a covering standing-refusal grant now refuses this held change",
                            )
                        if effective_mode == "wait-for-user":
                            if obs_exp2:
                                self._record_observed_expiry_unlocked(state, now_dt)
                            return ApplicationResult(
                                decision="parked",
                                host=self.host,
                                grant_id=grant_id,
                                generation=hold["generation"],
                                application_seq=hold["application_seq"],
                                proposed_sha256=proposed_sha256,
                                effective_mode="wait-for-user",
                            )
                        required_hold = max(
                            int(hold["hold_seconds"]),
                            int(effective_hold_seconds) if effective_hold_seconds is not None else 0,
                        )
                        if not (elapsed >= required_hold):
                            if obs_exp2:
                                self._record_observed_expiry_unlocked(state, now_dt)
                            raise ScopeError(
                                "hold_window_not_elapsed",
                                f"hold window elapsed {elapsed:.3f}s < required {required_hold}s",
                            )

            # Phase A: remove pending hold, record pending_actuation & UTC durably BEFORE actuating.
            del state["pending_holds"][proposed_sha256]
            state["pending_actuation"] = self._new_pending_actuation(
                proposed_sha256, proposed_goal, current_baseline_hash, device_tx=device_tx
            )
            self._advance_utc_clock(state, now_dt)
            self.store.commit_unlocked(state)

            # Phase B & C: actuate & publish new baseline only on callback success.
            self._actuate_and_publish_baseline_unlocked(
                proposed_goal,
                proposed_sha256,
                before_apply_hook=before_apply_hook,
                before_publish_hook=before_publish_hook,
            )
            return ApplicationResult(
                decision="applied",
                host=self.host,
                grant_id=grant_id,
                generation=hold["generation"],
                application_seq=hold["application_seq"],
                proposed_sha256=proposed_sha256,
                effective_mode="hold-window",
                hold_seconds=required_hold,
                hold_id=hold["hold_id"],
            )

    # ------------------------------------------------------------------
    # Per-change owner record evaluation (Items 4, 8, 10, 11, 15, 18, 19, 23-26)
    # ------------------------------------------------------------------

    def process_per_change(
        self,
        raw_record: bytes | str,
        *,
        proposed_goal: dict[str, Any] | None = None,
        diff: dict[str, Any] | None = None,
        now_utc: datetime.datetime | str,
        bootstrap_owner_keys: Collection[str] | None = None,
        is_readoption: bool = False,
        expected_briefing_sha256: str | None = None,
        device_tx: dict[str, Any] | None = None,
        before_replace_hook: Callable[[], None] | None = None,
        before_anchor_hook: Callable[[], None] | None = None,
        before_apply_hook: Callable[[], None] | None = None,
        before_publish_hook: Callable[[], None] | None = None,
    ) -> PerChangeResult:
        """Process an owner `per-change` approval/reject/withdraw record.

        Hardened invariants:
          - Snapshots caller-owned `proposed_goal` and `diff` at entry (Codex R2 #5).
          - All baseline/role/diff/store checks run strictly inside `self.store.locked()`.
          - `verdict == "accept"` ALWAYS requires `proposed_goal is not None`.
          - First adoption (`baseline_goal is None`) requires an explicit non-empty
            `bootstrap_owner_keys` authority (never trusts proposed goal alone).
          - Every adoption/accept checks `proposed_goal["host"] == self.host`,
            `validate_trust_root_no_host_key`, and anti-downgrade `new >= old`
            (and `new > old` on migrations, 2026-11-26 ruling Item 15).
          - Never falls back to `record["ceremony_class"]`; derives class
            authoritatively from `(baseline_goal, proposed_goal)` or verified `diff`
            (requiring `proposed_goal` for non-hold `version_bump` reject/withdraw).
          - Narrow hold-window override reject (Item 18): owner `per-change` `reject`
            naming `(host, proposed_sha256)` stops a pending hold immediately and
            persists as a DC-2 reject regardless of `ceremony_class`, `nonce`, or
            `approval_seq`.
        """
        proposed_goal = copy.deepcopy(proposed_goal) if proposed_goal is not None else None
        diff = copy.deepcopy(diff) if diff is not None else None

        now_dt = _coerce_utc(now_utc)
        # Pure stateless checks outside lock.
        doc = parse_strict_json(raw_record)
        record = validate_approval_record_shape(doc)
        if record["record_kind"] != "per-change":
            raise MalformedRecordError(
                "wrong_record_kind",
                f"expected per-change, got {record['record_kind']!r}",
            )
        if record["host"] != self.host:
            raise ScopeError("wrong_host", f"record host {record['host']!r} != {self.host!r}")
        if record["signer"] == self.host:
            raise TrustRootError("host_key_as_signer", "device host key may never sign records")
        if proposed_goal is not None:
            validate_goal_file_basics(proposed_goal, self.host, allow_legacy_below_supported=True)
        verify_record_signature(record)

        proposed_sha256 = record["proposed_sha256"]
        verdict = record["verdict"]

        # Codex #4 / Neon F4 / Macroscope 4708874692: accept requires proposed_goal BEFORE state mutation!
        if verdict == "accept" and proposed_goal is None:
            raise MalformedRecordError(
                "missing_proposed_goal", "per-change verdict 'accept' requires proposed_goal"
            )

        with self.store.locked():
            state = self.store.load_verified_unlocked()
            self._ensure_no_pending_actuation(state)
            self._check_utc_clock_monotonic(state, now_dt)

            baseline_goal = state["applied_baseline_goal"]
            is_first_adoption = baseline_goal is None

            # Item 8 & Codex #5: owner role check strictly inside lock!
            if is_first_adoption:
                if proposed_goal is None:
                    raise MalformedRecordError(
                        "missing_proposed_goal", "first adoption requires proposed_goal"
                    )
                if "baseline_sha256" in record:
                    raise ScopeError(
                        "unexpected_baseline_sha256",
                        "first adoption has no prior baseline_sha256",
                    )
                if not bootstrap_owner_keys:
                    raise TrustRootError(
                        "missing_bootstrap_authority",
                        "first adoption requires independently established bootstrap_owner_keys",
                    )
                boot_set = set(bootstrap_owner_keys)
                if self.host in boot_set:
                    raise TrustRootError(
                        "host_key_in_trust_root",
                        "device host key may never be a bootstrap owner (Item 10)",
                    )
                proposed_roles = extract_baseline_roles(proposed_goal, self.host)
                if (
                    record["signer"] not in boot_set
                    or proposed_roles.get(record["signer"]) != "owner"
                ):
                    raise TrustRootError(
                        "signer_not_owner",
                        "first adoption signer must be an authorized bootstrap owner present as owner in proposed trust root",
                    )
            else:
                try:
                    roles = extract_baseline_roles(baseline_goal, self.host)
                except TrustRootError as exc:
                    if exc.code == "missing_trust_root":
                        roles = {}
                    else:
                        raise
                has_baseline_owner = any(r == "owner" for r in roles.values())
                if has_baseline_owner:
                    if roles.get(record["signer"]) != "owner":
                        raise TrustRootError(
                            "signer_not_owner",
                            f"per-change record requires baseline owner role; got {roles.get(record['signer'])!r}",
                        )
                else:
                    # Legacy ownerless Step 6 operator baseline transition: requires explicit
                    # baseline re-adoption signed by an independently configured bootstrap owner
                    # who is also established as owner in the proposed trust root.
                    if not is_readoption:
                        raise TrustRootError(
                            "ownerless_baseline",
                            "baseline has no owner advisor-key; explicit bootstrap re-adoption required",
                        )
                    if proposed_goal is None:
                        raise MalformedRecordError(
                            "missing_proposed_goal",
                            "ownerless baseline re-adoption requires proposed_goal",
                        )
                    if not bootstrap_owner_keys:
                        raise TrustRootError(
                            "missing_bootstrap_authority",
                            "ownerless baseline re-adoption requires independently established bootstrap_owner_keys",
                        )
                    boot_set = set(bootstrap_owner_keys)
                    if self.host in boot_set:
                        raise TrustRootError(
                            "host_key_in_trust_root",
                            "device host key may never be a bootstrap owner (Item 10)",
                        )
                    proposed_roles = extract_baseline_roles(proposed_goal, self.host)
                    if (
                        record["signer"] not in boot_set
                        or proposed_roles.get(record["signer"]) != "owner"
                    ):
                        raise TrustRootError(
                            "signer_not_owner",
                            "ownerless baseline re-adoption signer must be an authorized bootstrap owner present as owner in proposed trust root",
                        )

            # PR #159 Astra M1: verify hash binding of any supplied proposed_goal BEFORE
            # pending-hold rejection or version alignment so an unrelated document can never override a hold's family.
            if proposed_goal is not None:
                actual_prop_hash = canonical_sha256(proposed_goal)
                if not hmac.compare_digest(proposed_sha256, actual_prop_hash):
                    raise ScopeError(
                        "proposed_sha256_mismatch",
                        "per-change proposed_sha256 does not match proposed goal file (Item 25)",
                    )

            # Narrow Item 18 hold-window override reject!
            # PR #159 Astra M1/M2: check family alignment against baseline AND authoritative held proposal BEFORE any mutation.
            if verdict == "reject" and proposed_sha256 in state["pending_holds"]:
                pending_hold = state["pending_holds"][proposed_sha256]
                held_sv = pending_hold.get("proposed_schema_version")
                base_sv = baseline_goal.get("schema_version") if isinstance(baseline_goal, dict) else None
                if held_sv is None:
                    if proposed_goal is not None:
                        held_sv = proposed_goal.get("schema_version")
                    elif isinstance(base_sv, int) and base_sv < 11:
                        # PR #159 Astra R4 M1 + R5 L1: preserve authenticated owner's family-scoped
                        # veto durably until hash-bound bytes resolve the proposal's true family;
                        # redelivery of equivalent signer/refused evidence is idempotent (zero writes).
                        rec_family = "v11" if record["schema_version"] >= 11 else "v9"
                        plv = state.setdefault("pending_legacy_vetoes", {})
                        fam_map = plv.setdefault(proposed_sha256, {})
                        existing_veto = fam_map.get(rec_family)
                        refused_list = list(record["refused"])
                        if not (
                            isinstance(existing_veto, dict)
                            and existing_veto.get("signer") == record["signer"]
                            and existing_veto.get("refused") == refused_list
                        ):
                            fam_map[rec_family] = {
                                "recorded_utc": format_utc_timestamp(now_dt),
                                "refused": refused_list,
                                "signer": record["signer"],
                            }
                            self._advance_utc_clock(state, now_dt)
                            self.store.commit_unlocked(
                                state,
                                before_replace_hook=before_replace_hook,
                                before_anchor_hook=before_anchor_hook,
                                revocation=True,  # authenticated owner veto: may use the reserved headroom
                            )
                        raise MalformedRecordError(
                            "held_proposal_version_ambiguous",
                            "pending hold lacks stored proposed_schema_version; veto preserved pending hash-bound proposal resolution",
                        )
                _check_record_goal_version_alignment(
                    record["schema_version"],
                    baseline_goal,
                    proposed_goal,
                    held_schema_version=held_sv,
                )
                hold = state["pending_holds"].pop(proposed_sha256)
                self._clear_pending_legacy_veto_unlocked(state, proposed_sha256)
                state["persisted_rejects"][proposed_sha256] = {
                    "recorded_utc": format_utc_timestamp(now_dt),
                    "refused": list(record["refused"]),
                    "signer": record["signer"],
                }
                self._advance_utc_clock(state, now_dt)
                self.store.commit_unlocked(
                    state,
                    before_replace_hook=before_replace_hook,
                    before_anchor_hook=before_anchor_hook,
                    revocation=True,  # authenticated owner hold-window veto: may use the reserved headroom
                )
                return PerChangeResult(
                    decision="rejected",
                    host=self.host,
                    proposed_sha256=proposed_sha256,
                    approval_seq=None,
                    cancelled_holds=(hold["hold_id"],),
                )

            # Standard DC-2 per-change checks (ALL pass BEFORE persisting approval_seq!).
            diff_vb = diff.get("version_bump") if isinstance(diff, dict) else None
            diff_target_sv = (
                diff_vb.get("new")
                if isinstance(diff_vb, dict) and type(diff_vb.get("new")) is int
                else None
            )
            _check_record_goal_version_alignment(
                record["schema_version"],
                baseline_goal,
                proposed_goal,
                held_schema_version=diff_target_sv if proposed_goal is None else None,
            )
            if expected_briefing_sha256 is not None:
                if not isinstance(expected_briefing_sha256, str) or not SHA256_RE.match(expected_briefing_sha256):
                    raise MalformedRecordError(
                        "invalid_expected_briefing_sha256",
                        f"expected_briefing_sha256 must be sha256:<64-hex>, got {expected_briefing_sha256!r}",
                    )
                rec_briefing = record.get("briefing_sha256")
                if verdict == "accept" or rec_briefing is not None:
                    if not isinstance(rec_briefing, str) or not hmac.compare_digest(
                        rec_briefing, expected_briefing_sha256
                    ):
                        raise ScopeError(
                            "briefing_sha256_mismatch",
                            "per-change briefing_sha256 does not match device-rendered briefing digest (O-2)",
                        )

            if is_first_adoption:
                assert proposed_goal is not None
                if proposed_goal["schema_version"] not in SUPPORTED_SCHEMA_VERSIONS:
                    raise MalformedRecordError(
                        "unsupported_goal_schema_version",
                        f"first adoption schema_version must be in {sorted(SUPPORTED_SCHEMA_VERSIONS)}, got {proposed_goal['schema_version']!r}",
                    )
                derived_class = "baseline"
            elif is_readoption:
                assert baseline_goal is not None
                if "baseline_sha256" not in record:
                    raise ScopeError(
                        "missing_baseline_sha256",
                        "re-adoption over an existing baseline requires baseline_sha256",
                    )
                current_base_hash = state["applied_baseline_sha256"]
                assert current_base_hash is not None
                if not hmac.compare_digest(record["baseline_sha256"], current_base_hash):
                    raise ReplayError(
                        "baseline_sha256_mismatch",
                        "per-change baseline_sha256 does not match applied baseline",
                    )
                if proposed_goal is None:
                    raise MalformedRecordError(
                        "readoption_requires_proposal",
                        "non-hold per-change re-adoption requires proposed_goal to verify anti-downgrade and exact hash",
                    )
                # Enforce anti-downgrade even on re-adoption (Codex #4 / Macroscope 4708874598).
                if proposed_goal["schema_version"] < baseline_goal["schema_version"]:
                    raise ScopeError(
                        "downward_version_bump",
                        f"refusing downward schema_version {baseline_goal['schema_version']} -> "
                        f"{proposed_goal['schema_version']} during re-adoption",
                    )
                if proposed_goal["schema_version"] not in SUPPORTED_SCHEMA_VERSIONS:
                    raise MalformedRecordError(
                        "unsupported_goal_schema_version",
                        f"re-adoption schema_version must be in {sorted(SUPPORTED_SCHEMA_VERSIONS)}, got {proposed_goal['schema_version']!r}",
                    )
                derived_class = "baseline"
            else:
                assert baseline_goal is not None
                if "baseline_sha256" not in record:
                    raise ScopeError(
                        "missing_baseline_sha256",
                        "non-first-adoption per-change record requires baseline_sha256",
                    )
                current_base_hash = state["applied_baseline_sha256"]
                assert current_base_hash is not None
                if not hmac.compare_digest(record["baseline_sha256"], current_base_hash):
                    raise ReplayError(
                        "baseline_sha256_mismatch",
                        "per-change baseline_sha256 does not match applied baseline",
                    )

                if proposed_goal is not None:
                    if diff is not None:
                        analyze_diff_classes(
                            diff,
                            baseline_goal=baseline_goal,
                            proposed_goal=proposed_goal,
                            pw_dir_resolver=self._pw_dir_resolver,
                            extra_state_dirs=self._extra_state_dirs,
                        )
                        verify_diff_matches_goals(baseline_goal, proposed_goal, diff, self.host)
                    auth_diff = compute_authoritative_diff(baseline_goal, proposed_goal, self.host)
                    if diff is not None and not jcs_equal(diff, auth_diff):
                        raise ScopeError(
                            "diff_authoritative_mismatch",
                            "caller diff does not match device-computed authoritative diff",
                        )
                    # Adversary C5: version_bump alone must differ in schema_version ONLY!
                    if "version_bump" in auth_diff:
                        base_body = {k: v for k, v in baseline_goal.items() if k != "schema_version"}
                        prop_body = {k: v for k, v in proposed_goal.items() if k != "schema_version"}
                        if not jcs_equal(base_body, prop_body):
                            raise ScopeError(
                                "migration_not_version_only",
                                "version_bump alters content beyond schema_version; requires is_readoption=True",
                            )
                    derived_class, _ = analyze_diff_classes(
                        auth_diff,
                        baseline_goal=baseline_goal,
                        proposed_goal=proposed_goal,
                        pw_dir_resolver=self._pw_dir_resolver,
                        extra_state_dirs=self._extra_state_dirs,
                    )
                else:
                    # reject / withdraw without proposed_goal: MUST supply verified diff (never trust record!).
                    if diff is None:
                        raise MalformedRecordError(
                            "missing_diff_or_proposal",
                            "non-hold per-change record requires proposed_goal or verified diff to derive ceremony_class",
                        )
                    _validate_diff_structure(diff)
                    if diff["host"] != self.host:
                        raise ScopeError("diff_host_mismatch", "diff host does not match device host")
                    if not hmac.compare_digest(diff["baseline_sha256"], current_base_hash):
                        raise ReplayError("diff_baseline_hash_mismatch", "diff baseline_sha256 != baseline hash")
                    if not hmac.compare_digest(diff["proposed_sha256"], proposed_sha256):
                        raise ScopeError("diff_proposed_hash_mismatch", "diff proposed_sha256 != record proposed_sha256")
                    if "version_bump" in diff:
                        # Codex R2 #6 / Adversary R2-L1 #1: require proposed_goal for version_bump
                        # reject/withdraw so migration content & hashes are verified authoritatively.
                        raise MalformedRecordError(
                            "version_bump_requires_proposal",
                            "non-hold per-change reject/withdraw with version_bump requires proposed_goal",
                        )
                    applied = _apply_validated_diff_to_baseline(baseline_goal, diff)
                    if not hmac.compare_digest(canonical_sha256(applied), proposed_sha256):
                        raise ScopeError(
                            "diff_apply_mismatch",
                            "applying diff to baseline does not match record proposed_sha256",
                        )
                    validate_goal_file_basics(applied, self.host)
                    # PR #159 Astra M1 / Fable L2: bind caller diff envelope (including schema_version)
                    # to the reconstructed authoritative diff BEFORE deriving ceremony class!
                    auth_diff = compute_authoritative_diff(baseline_goal, applied, self.host)
                    if not jcs_equal(diff, auth_diff):
                        raise ScopeError(
                            "diff_authoritative_mismatch",
                            "caller diff does not match reconstructed authoritative diff (including schema_version)",
                        )
                    derived_class, _ = analyze_diff_classes(
                        auth_diff,
                        baseline_goal=baseline_goal,
                        proposed_goal=applied,
                        pw_dir_resolver=self._pw_dir_resolver,
                        extra_state_dirs=self._extra_state_dirs,
                    )

            # Item 23: asserted ceremony_class must equal derived class exactly.
            if record["ceremony_class"] != derived_class:
                raise ScopeError(
                    "ceremony_class_mismatch",
                    f"asserted ceremony_class {record['ceremony_class']!r} != derived {derived_class!r}",
                )

            # PR #159 Fable M2 (O-2): non-optional device-rendered briefing binding for v11 privileged/baseline accept!
            if (
                record["schema_version"] >= 11
                and verdict == "accept"
                and derived_class in ("privileged", "baseline")
                and expected_briefing_sha256 is None
            ):
                raise ScopeError(
                    "missing_expected_briefing_sha256",
                    f"v11 per-change accept at ceremony_class {derived_class!r} requires expected_briefing_sha256 (O-2)",
                )

            # PR #75 R4 #5: per-change nonce bound to (host, proposed_sha256, ceremony_class).
            nonce = record["nonce"]
            matched_nonce_key: str | None = None
            for k in state["outstanding_nonces"]:
                if hmac.compare_digest(k.encode("utf-8"), nonce.encode("utf-8")):
                    matched_nonce_key = k
                    break
            if matched_nonce_key is None:
                raise NonceError(
                    "unknown_or_consumed_nonce",
                    "per-change nonce is not an outstanding device-issued nonce",
                )
            bound = state["outstanding_nonces"][matched_nonce_key]
            if isinstance(bound, dict) and self._is_nonce_expired(bound, now_dt):
                del state["outstanding_nonces"][matched_nonce_key]
                self._advance_utc_clock(state, now_dt)
                self.store.commit_unlocked(state)
                raise NonceError("nonce_expired", "per-change ceremony nonce has expired")
            if (
                bound.get("record_kind") != "per-change"
                or bound.get("host") != self.host
                or bound.get("proposed_sha256") != proposed_sha256
                or bound.get("ceremony_class") != derived_class
            ):
                raise NonceError(
                    "nonce_scope_mismatch",
                    "per-change nonce does not match (host, proposed_sha256, ceremony_class)",
                )

            # DC-2 monotonic approval_seq check (AFTER every other check!).
            seq = record["approval_seq"]
            if seq <= state["approval_seq"]:
                raise ReplayError(
                    "stale_approval_seq",
                    f"approval_seq {seq} <= stored {state['approval_seq']}",
                )

            # Consume nonce & persist approval_seq durably BEFORE actuation.
            del state["outstanding_nonces"][matched_nonce_key]
            state["approval_seq"] = seq
            cancelled_holds: list[str] = []

            if verdict == "reject":
                if proposed_sha256 in state["pending_holds"]:
                    cancelled_holds.append(state["pending_holds"].pop(proposed_sha256)["hold_id"])
                self._clear_pending_legacy_veto_unlocked(state, proposed_sha256)
                state["persisted_rejects"][proposed_sha256] = {
                    "recorded_utc": format_utc_timestamp(now_dt),
                    "refused": list(record["refused"]),
                    "signer": record["signer"],
                }
                self._advance_utc_clock(state, now_dt)
                self.store.commit_unlocked(
                    state,
                    before_replace_hook=before_replace_hook,
                    before_anchor_hook=before_anchor_hook,
                    revocation=True,  # authenticated owner per-change reject: may use the reserved headroom
                )
                self.store.nonce_consume_count += 1
                return PerChangeResult(
                    decision="rejected",
                    host=self.host,
                    proposed_sha256=proposed_sha256,
                    approval_seq=seq,
                    cancelled_holds=tuple(cancelled_holds),
                )

            if verdict == "withdraw":
                self._advance_utc_clock(state, now_dt)
                self.store.commit_unlocked(
                    state,
                    before_replace_hook=before_replace_hook,
                    before_anchor_hook=before_anchor_hook,
                )
                self.store.nonce_consume_count += 1
                return PerChangeResult(
                    decision="withdrawn",
                    host=self.host,
                    proposed_sha256=proposed_sha256,
                    approval_seq=seq,
                )

            # verdict == "accept":
            assert proposed_goal is not None
            state["persisted_rejects"].pop(proposed_sha256, None)
            self._clear_pending_legacy_veto_unlocked(state, proposed_sha256)
            if proposed_sha256 in state["pending_holds"]:
                cancelled_holds.append(state["pending_holds"].pop(proposed_sha256)["hold_id"])
            state["pending_actuation"] = self._new_pending_actuation(
                proposed_sha256, proposed_goal, state["applied_baseline_sha256"], device_tx=device_tx
            )
            self._advance_utc_clock(state, now_dt)
            # Phase A: commit replay reservation + pending_actuation intent BEFORE actuation.
            self.store.commit_unlocked(
                state,
                before_replace_hook=before_replace_hook,
                before_anchor_hook=before_anchor_hook,
            )
            self.store.nonce_consume_count += 1

            # Phase B & C: actuate & publish confirmed baseline only on callback success.
            self._actuate_and_publish_baseline_unlocked(
                proposed_goal,
                proposed_sha256,
                before_apply_hook=before_apply_hook,
                before_publish_hook=before_publish_hook,
            )
            return PerChangeResult(
                decision="applied",
                host=self.host,
                proposed_sha256=proposed_sha256,
                approval_seq=seq,
                cancelled_holds=tuple(cancelled_holds),
            )


__all__ = [
    "ALLOWED_STANDING_DEVICE_TRUST_KINDS",
    "AnchorState",
    "ApplicationResult",
    "ApprovalEnforcer",
    "CEREMONY_CLASSES",
    "CEREMONY_RANK",
    "ClockRollbackError",
    "DIFF_COVERAGE_VALUES",
    "ED25519_D",
    "ED25519_L",
    "ED25519_P",
    "EnforcementError",
    "EnrollmentReceipt",
    "FileRollbackAnchor",
    "GOAL_COVERAGE_VALUES",
    "InMemoryRollbackAnchor",
    "LATEST_SCHEMA_VERSION",
    "MAX_SAFE_INT",
    "MalformedRecordError",
    "NonceError",
    "PerChangeResult",
    "ReplayError",
    "ReplayStore",
    "RollbackAnchor",
    "SUPPORTED_SCHEMA_VERSION",
    "SUPPORTED_SCHEMA_VERSIONS",
    "ScopeError",
    "SignatureError",
    "StoreRollbackError",
    "TRUST_DOMAIN",
    "TrustRootError",
    "analyze_diff_classes",
    "canonical_sha256",
    "check_standing_carve_out",
    "check_standing_migration_invariants",
    "compute_authoritative_diff",
    "derive_coverage_change_class",
    "derive_hunk_class",
    "ed25519_decompress_point",
    "extract_baseline_roles",
    "format_utc_timestamp",
    "generate_device_nonce",
    "jcs_dumps",
    "jcs_equal",
    "key_id_from_pubkey",
    "parse_strict_json",
    "parse_utc_timestamp",
    "render_enrollment_briefing",
    "signing_payload_bytes",
    "validate_approval_record_shape",
    "validate_goal_file_basics",
    "validate_trust_root_no_host_key",
    "verify_diff_matches_goals",
    "verify_ed25519",
    "verify_record_signature",
]
