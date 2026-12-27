#!/usr/bin/env python3
"""Pure-stdlib Stage 16 `consented`-tier admission webhook & advisor slot adapter (§11, D39, DC-5, D42).

Runs under `python3 -I -S -W error` with zero third-party packages and zero imports
from `compiler/`, `plugins/`, `contrib/`, or `tendcf` (enforced by
`tools/device_boundary_lint.py`).

Implements `docs/architecture/architecture-DEFINITIVE-v3.md` §11 (`D39`, `DC-5`),
§9.1 (device-computed diff & nonce/hash binding), §9.3 (all-or-nothing `accept`),
and `D42` (restrictive emergency revocation without local yes when advisor is down):

  1. `AdmissionOffer`: offers ONLY the canonical device-computed diff digests
     (`goal_diff_sha256`, `baseline_goal_sha256`, `proposed_goal_sha256`),
     `host_id`, `device_nonce`, `expires_utc`, `operation_kind` (`install` |
     `revocation`), and optional bounded canonical `briefing_sha256`. NEVER
     includes author prose or private host secrets.
  2. `AdvisorTransport` (`UnixSocketAdvisorTransport`, `CallableAdvisorTransport`):
     strictly local-only pluggable transport with `0o700` directory checks,
     symlink refusal, fail-closed peer-UID verification (Linux `SO_PEERCRED` /
     macOS `LOCAL_PEERCRED`; fails closed when `require_peercred=True` on any
     unsupported platform), strict monotonic wall-clock timeout, and streaming
     `max_response_bytes` cap (zero remote HTTP / SSRF surface).
  3. Strict `DC-5` (`accept | reject | withdraw`) signed response verification:
     strict RFC 8032 canonical Ed25519 verification over domain-separated RFC 8785
     JCS bytes (`tendcf-advisor-slot-v1\\x00` + response payload minus `signature`)
     against the device's enrolled `advisor`-role key registry (bridged from
     Schema v11 `covered-signer` keys per Design A / 2026-12-18 Hold (b) so an
     AI advisor daemon never holds an `owner` key; refusing `owner`, unenrolled,
     revoked, wrong-host, forbidden proposer/release, and device host keys).
  4. All-or-nothing `§9.3`: `accept` MUST NOT carry partial/selective hunk lists;
     `reject` MAY carry bounded `rejected_hunks` annotations; `withdraw` cleanly
     halts without applying or marking accepted.
  5. Fail-closed availability & timeout (`§11`, `D42`): any timeout, unavailable
     socket, EOF, oversized payload, malformed/duplicate-key JSON, binding error,
     or signature failure fails closed as `decision="deny"` for `install`. Expired
     or excessive-TTL offers ALWAYS fail closed as `decision="deny"` on every path
     (including `revocation`). Only when `operation_kind == "revocation"`, the
     offer itself is fresh and within `MAX_OFFER_TTL_SECONDS`, AND the caller
     explicitly passes `caller_asserted_restrictive_revocation=True` does an
     advisor failure return `reason_code="advisor_unavailable_revocation_permitted"`
     with an explicitly unverified caller-asserted handoff that `tendcf-validate`
     MUST independently recompute from the device-computed `goal_diff`.
  6. Never authorizes directly: every `AdvisorVerdict` structurally enforces
     `authorizes_apply is False` and `enforcement_authority == "tendcf-validate"`.
     The device executor (`tendcf-validate`) remains the sole enforcement authority
     (including Design A `standing-enrollment`, `SafeguardPolicy`, and `R1`/`R7`
     owner-only carve-outs).
"""

from __future__ import annotations

import argparse
import dataclasses
import datetime
import hashlib
import hmac
import importlib.util
import json
import math
import os
import re
import secrets
import socket
import stat
import struct
import sys
import time
import unicodedata
from pathlib import Path
from typing import Any, Callable, Mapping, Protocol, Sequence


# ---------------------------------------------------------------------------
# Load sibling pure-stdlib tools (zero sys.path mutation, device-boundary clean)
# ---------------------------------------------------------------------------


def _load_sibling_tool(module_name: str, filename: str) -> Any:
    existing = sys.modules.get(module_name)
    if existing is not None:
        return existing
    tool_path = Path(__file__).resolve().with_name(filename)
    spec = importlib.util.spec_from_file_location(module_name, tool_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"unable to load sibling tool {tool_path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = mod
    try:
        spec.loader.exec_module(mod)
    except BaseException:
        sys.modules.pop(module_name, None)
        raise
    return mod


_TUF = _load_sibling_tool("_advisor_slot_tuf", "tuf_release.py")
_APPROVAL = _TUF._APPROVAL
_SP = _load_sibling_tool("_tendcf_security_primitives", "_security_primitives.py")


# ---------------------------------------------------------------------------
# Protocol constants, bounds, and compiled patterns
# ---------------------------------------------------------------------------

PROTOCOL_VERSION = "tendcf-advisor-slot/v1"
SIGNATURE_DOMAIN_PREFIX = b"tendcf-advisor-slot-v1\x00"
ENFORCEMENT_AUTHORITY = "tendcf-validate"
ENROLLED_ADVISOR_ROLE = "advisor"

VALID_OPERATION_KINDS = frozenset({"install", "revocation"})
VALID_VERDICTS = frozenset({"accept", "reject", "withdraw"})
VALID_DECISIONS = frozenset({"accept", "reject", "withdraw", "deny", "revocation_permitted"})
VALID_REASON_CODES = frozenset(
    {
        "advisor_accepted",
        "advisor_rejected",
        "advisor_withdrawn",
        "advisor_invalid_response",
        "advisor_signature_invalid",
        "advisor_timeout",
        "advisor_unavailable",
        "advisor_offer_expired",
        "advisor_offer_ttl_exceeded",
        "advisor_unavailable_revocation_permitted",
    }
)
CLI_EXIT_CODES: Mapping[str, int] = {
    "accept": 0,
    "deny": 1,
    "reject": 3,
    "withdraw": 4,
    "revocation_permitted": 5,
}
VALID_SIG_ALGS = frozenset({"ed25519"})
VALID_KEY_STATES = frozenset({"present", "absent", "revoked"})

DEFAULT_TIMEOUT_SECONDS = 5.0
MAX_TIMEOUT_SECONDS = 60.0
MAX_OFFER_TTL_SECONDS = 3600
DEFAULT_MAX_RESPONSE_BYTES = 65536
HARD_MAX_RESPONSE_BYTES = 1024 * 1024
MAX_OFFER_BYTES = 65536
MAX_BRIEFING_BYTES = 1024 * 1024
MAX_REGISTRY_BYTES = 1024 * 1024
MAX_REJECTED_HUNKS = 256
MAX_HUNK_PATH_LEN = 256
MAX_REASON_LEN = 256
MAX_DETAIL_LEN = 512

# macOS / BSD LOCAL_PEERCRED (struct xucred in <sys/ucred.h>: cr_version, cr_uid, cr_ngroups, cr_groups[16])
_DARWIN_SOL_LOCAL = 0
_DARWIN_LOCAL_PEERCRED = 1
_DARWIN_XUCRED_VERSION = 0
_DARWIN_XUCRED_NGROUPS = 16
_DARWIN_XUCRED_FMT = "=IIh2x16I"

SHA256_RE = re.compile(r"^sha256:[0-9a-f]{64}\Z")
NONCE_RE = re.compile(r"^[!-~]{22,128}\Z")
KEY_ID_RE = re.compile(r"^ed25519:[0-9a-f]{64}\Z")
ED25519_SIG_RE = re.compile(r"^ed25519-sig:[0-9a-f]{128}\Z")

_OFFER_REQUIRED_KEYS = frozenset(
    {
        "protocol_version",
        "operation_kind",
        "host_id",
        "baseline_goal_sha256",
        "proposed_goal_sha256",
        "goal_diff_sha256",
        "device_nonce",
        "expires_utc",
    }
)
_OFFER_ALLOWED_KEYS = _OFFER_REQUIRED_KEYS | frozenset({"briefing_sha256"})

_RESPONSE_REQUIRED_KEYS = frozenset(
    {
        "protocol_version",
        "operation_kind",
        "host_id",
        "baseline_goal_sha256",
        "proposed_goal_sha256",
        "goal_diff_sha256",
        "device_nonce",
        "verdict",
        "issued_utc",
        "expires_utc",
        "signer",
        "sig_alg",
        "signature",
    }
)
_RESPONSE_OPTIONAL_COMMON_KEYS = frozenset({"briefing_sha256", "reason"})
_RESPONSE_ACCEPT_ALLOWED_KEYS = _RESPONSE_REQUIRED_KEYS | _RESPONSE_OPTIONAL_COMMON_KEYS
_RESPONSE_WITHDRAW_ALLOWED_KEYS = _RESPONSE_REQUIRED_KEYS | _RESPONSE_OPTIONAL_COMMON_KEYS
_RESPONSE_REJECT_ALLOWED_KEYS = (
    _RESPONSE_REQUIRED_KEYS | _RESPONSE_OPTIONAL_COMMON_KEYS | frozenset({"rejected_hunks"})
)

# Explicit partial-accept field names rejected with a dedicated §9.3 diagnostic.
FORBIDDEN_PARTIAL_ACCEPT_FIELDS = frozenset(
    {
        "accepted_hunks",
        "rejected_hunks",
        "selected_hunks",
        "partial_hunks",
        "partial_accept",
        "refused",
        "hunks",
    }
)


# ---------------------------------------------------------------------------
# Exceptions
# ---------------------------------------------------------------------------


class AdvisorSlotError(Exception):
    """Base error for the Stage 16 advisor-slot admission webhook adapter."""


class AdvisorOfferError(AdvisorSlotError):
    """Invalid or unsafe admission offer construction / parsing."""


class AdvisorTransportError(AdvisorSlotError):
    """Local advisor transport error."""


class AdvisorTimeoutError(AdvisorTransportError):
    """Advisor failed to respond within the strict wall-clock timeout."""


class AdvisorUnavailableError(AdvisorTransportError):
    """Advisor socket missing, unreachable, insecure, peer-UID rejected, or EOF."""


class AdvisorResponseOversizedError(AdvisorTransportError):
    """Advisor response exceeded strict `max_response_bytes` cap."""


# ---------------------------------------------------------------------------
# Strict JSON, JCS, timestamp, and input validation helpers
# ---------------------------------------------------------------------------


def jcs_bytes(obj: Any) -> bytes:
    """Serialize `obj` as canonical RFC 8785 JCS UTF-8 bytes."""
    return bytes(_TUF.jcs_bytes(obj))


def canonical_sha256(obj: Any) -> str:
    """Return `sha256:<64hex>` over the canonical RFC 8785 JCS bytes of `obj`."""
    return _SP.canonical_sha256(obj, jcs_bytes)


def sha256_prefixed(data: bytes) -> str:
    """Return `sha256:<64hex>` over raw bytes."""
    if not isinstance(data, (bytes, bytearray)):
        raise TypeError("data must be bytes")
    return "sha256:" + hashlib.sha256(data).hexdigest()


def generate_device_nonce() -> str:
    """Generate a fresh >=256-bit cryptographic device nonce matching DC-2 (`NONCE_RE`)."""
    nonce = secrets.token_urlsafe(32)
    if not NONCE_RE.match(nonce):  # pragma: no cover - defensive invariant
        raise RuntimeError("generated nonce failed NONCE_RE")
    return nonce


def _validate_exact_bool(value: Any, *, field: str) -> bool:
    if type(value) is not bool:
        raise ValueError(f"{field} must be a strict bool, got {type(value).__name__}")
    return value


def _validate_exact_int(
    value: Any, *, field: str, minimum: int, maximum: int
) -> int:
    if type(value) is not int or value < minimum or value > maximum:
        raise ValueError(f"{field} must be an integer in [{minimum}, {maximum}], got {value!r}")
    return value


def _validate_timeout(timeout_seconds: Any) -> float:
    if type(timeout_seconds) is bool or not isinstance(timeout_seconds, (int, float)):
        raise ValueError(f"timeout_seconds must be a finite number, got {timeout_seconds!r}")
    val = float(timeout_seconds)
    if not math.isfinite(val) or val <= 0.0 or val > MAX_TIMEOUT_SECONDS:
        raise ValueError(
            f"timeout_seconds must be in (0, {MAX_TIMEOUT_SECONDS}], got {timeout_seconds!r}"
        )
    return val


def _validate_sha256(value: Any, *, field: str) -> str:
    if not isinstance(value, str) or not SHA256_RE.match(value):
        raise ValueError(f"{field} must match sha256:<64 lowercase hex>, got {value!r}")
    return value


def _validate_nonce(value: Any, *, field: str = "device_nonce") -> str:
    if not isinstance(value, str) or not NONCE_RE.match(value):
        raise ValueError(f"{field} must be 22..128 printable ASCII chars without whitespace")
    return value


def _validate_canonical_key_id(value: Any, *, field: str) -> bytes:
    """Validate `ed25519:<64hex>` and reject non-canonical or small-order Ed25519 points."""
    try:
        return bytes(_TUF.parse_ed25519_keyid(value, label=field))
    except _TUF.TufReleaseError as exc:
        raise ValueError(str(exc)) from exc


def _parse_utc(value: Any, *, field: str) -> datetime.datetime:
    """Strictly parse `YYYY-MM-DDTHH:MM:SSZ` with real calendar validation."""
    try:
        return _TUF.parse_utc_timestamp(value, label=field)
    except _TUF.TufReleaseError as exc:
        raise ValueError(str(exc)) from exc


def _coerce_now_utc(now_utc: datetime.datetime | str | None) -> datetime.datetime:
    if now_utc is None:
        return datetime.datetime.now(datetime.timezone.utc)
    if isinstance(now_utc, str):
        return _parse_utc(now_utc, field="now_utc")
    if isinstance(now_utc, datetime.datetime):
        if now_utc.tzinfo is None:
            raise ValueError("now_utc datetime must be timezone-aware UTC")
        return now_utc.astimezone(datetime.timezone.utc)
    raise ValueError("now_utc must be a timezone-aware datetime, UTC ISO string, or None")


def _check_nfc_recursive(node: Any, path: str = "") -> None:
    stack: list[tuple[str, Any]] = [(path, node)]
    while stack:
        cur_path, cur = stack.pop()
        if isinstance(cur, dict):
            for k, v in cur.items():
                here = f"{cur_path}/{k}"
                if not unicodedata.is_normalized("NFC", k):
                    raise ValueError(f"JSON key {here!r} is not NFC-normalized")
                stack.append((here, v))
        elif isinstance(cur, list):
            for idx, v in enumerate(cur):
                stack.append((f"{cur_path}/{idx}", v))
        elif isinstance(cur, str):
            if not unicodedata.is_normalized("NFC", cur):
                raise ValueError(f"JSON string at {cur_path or '<root>'} is not NFC-normalized")


_FORBIDDEN_UNICODE_CATEGORIES = frozenset({"Cc", "Cf", "Zl", "Zp", "Cs", "Co"})


def _has_control_chars(text: str) -> bool:
    for ch in text:
        code = ord(ch)
        if code < 0x20 or code == 0x7F or unicodedata.category(ch) in _FORBIDDEN_UNICODE_CATEGORIES:
            return True
    return False


def _sanitize_detail(detail: str) -> str:
    cleaned = "".join("?" if _has_control_chars(ch) else ch for ch in str(detail))
    if len(cleaned) > MAX_DETAIL_LEN:
        return cleaned[: MAX_DETAIL_LEN - 3] + "..."
    return cleaned


def parse_strict_json_object(
    raw: bytes | str,
    *,
    max_bytes: int,
    label: str,
) -> dict[str, Any]:
    """Parse a JSON object strictly: bounded bytes, UTF-8, no dup keys, no floats/NaN/Inf, NFC."""
    if isinstance(raw, (bytes, bytearray)):
        raw_bytes = bytes(raw)
        if len(raw_bytes) == 0:
            raise ValueError(f"{label} is empty")
        if len(raw_bytes) > max_bytes:
            raise ValueError(f"{label} size {len(raw_bytes)} exceeds max {max_bytes} bytes")
        try:
            text = raw_bytes.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ValueError(f"{label} is not valid UTF-8: {exc}") from exc
    elif isinstance(raw, str):
        encoded_len = len(raw.encode("utf-8"))
        if encoded_len == 0:
            raise ValueError(f"{label} is empty")
        if encoded_len > max_bytes:
            raise ValueError(f"{label} size {encoded_len} exceeds max {max_bytes} bytes")
        text = raw
    else:
        raise ValueError(f"{label} must be bytes or str")

    def _no_dup_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for k, v in pairs:
            if k in out:
                raise ValueError(f"{label} contains duplicate JSON key {k!r}")
            out[k] = v
        return out

    def _reject_constant(token: str) -> Any:
        raise ValueError(f"{label} contains forbidden JSON constant {token!r}")

    def _reject_float(token: str) -> Any:
        raise ValueError(f"{label} contains forbidden floating-point number {token!r}")

    try:
        doc = json.loads(
            text,
            object_pairs_hook=_no_dup_pairs,
            parse_constant=_reject_constant,
            parse_float=_reject_float,
        )
    except ValueError:
        raise
    except (json.JSONDecodeError, RecursionError) as exc:
        raise ValueError(f"{label} is not valid JSON: {exc}") from exc

    if not isinstance(doc, dict):
        raise ValueError(f"{label} top-level JSON value must be an object")

    _check_nfc_recursive(doc)
    return doc


# ---------------------------------------------------------------------------
# Enrolled Advisor Key Registry
# ---------------------------------------------------------------------------


@dataclasses.dataclass(frozen=True)
class EnrolledAdvisorKey:
    """One enrolled key entry in the device's local advisor-slot key registry.

    Every enrolled key MUST be bound to an explicit canonical `host_id` (M7);
    unscoped cross-host advisor keys are rejected fail-closed.
    """

    key_id: str
    host_id: str
    role: str = ENROLLED_ADVISOR_ROLE
    state: str = "present"

    def __post_init__(self) -> None:
        _validate_canonical_key_id(self.key_id, field="enrolled key_id")
        if self.host_id is None:
            raise ValueError("enrolled key host_id is required (unscoped keys are forbidden)")
        _validate_canonical_key_id(self.host_id, field="enrolled key host_id")
        if self.key_id == self.host_id:
            raise ValueError(
                "device's own host_id must never be enrolled as an advisor key (Item 10)"
            )
        if not isinstance(self.role, str) or not self.role or _has_control_chars(self.role):
            raise ValueError(f"invalid enrolled key role {self.role!r}")
        if not unicodedata.is_normalized("NFC", self.role):
            raise ValueError("enrolled key role must be NFC-normalized")
        if not isinstance(self.state, str) or self.state not in VALID_KEY_STATES:
            raise ValueError(
                f"enrolled key state must be in {sorted(VALID_KEY_STATES)}, got {self.state!r}"
            )


class AdvisorKeyRegistry:
    """Immutable registry of enrolled device keys for advisor-slot signature verification."""

    def __init__(self, keys: Sequence[EnrolledAdvisorKey]) -> None:
        by_id: dict[str, EnrolledAdvisorKey] = {}
        for entry in keys:
            if not isinstance(entry, EnrolledAdvisorKey):
                raise TypeError("keys must contain EnrolledAdvisorKey instances")
            if entry.key_id in by_id:
                raise ValueError(f"duplicate enrolled key_id {entry.key_id!r}")
            by_id[entry.key_id] = entry
        self._keys: dict[str, EnrolledAdvisorKey] = by_id

    def lookup(self, key_id: str) -> EnrolledAdvisorKey | None:
        return self._keys.get(key_id)

    def all_keys(self) -> tuple[EnrolledAdvisorKey, ...]:
        return tuple(self._keys.values())

    @classmethod
    def from_dict(cls, doc: Mapping[str, Any]) -> AdvisorKeyRegistry:
        if not isinstance(doc, Mapping):
            raise ValueError("key registry document must be an object")
        extra_top = set(doc) - {"keys"}
        if extra_top:
            raise ValueError(f"unexpected top-level key registry fields: {sorted(extra_top)}")
        raw_keys = doc.get("keys")
        if not isinstance(raw_keys, list):
            raise ValueError("key registry 'keys' must be a list")
        entries: list[EnrolledAdvisorKey] = []
        allowed_item_keys = {"key_id", "role", "state", "host_id"}
        for idx, item in enumerate(raw_keys):
            if not isinstance(item, Mapping):
                raise ValueError(f"keys[{idx}] must be an object")
            extra = set(item) - allowed_item_keys
            if extra:
                raise ValueError(f"keys[{idx}] has unexpected fields: {sorted(extra)}")
            if "key_id" not in item:
                raise ValueError(f"keys[{idx}] missing required 'key_id'")
            if "host_id" not in item or item["host_id"] is None:
                raise ValueError(f"keys[{idx}] missing required 'host_id'")
            entries.append(
                EnrolledAdvisorKey(
                    key_id=item["key_id"],
                    host_id=item["host_id"],
                    role=item.get("role", ENROLLED_ADVISOR_ROLE),
                    state=item.get("state", "present"),
                )
            )
        return cls(entries)

    @classmethod
    def from_json_file(cls, path: Path) -> AdvisorKeyRegistry:
        try:
            raw = _TUF.read_regular_file_nofollow(
                Path(path), max_bytes=MAX_REGISTRY_BYTES, label="advisor key registry"
            )
        except _TUF.TufReleaseError as exc:
            raise ValueError(str(exc)) from exc
        doc = parse_strict_json_object(
            raw, max_bytes=MAX_REGISTRY_BYTES, label="advisor key registry"
        )
        return cls.from_dict(doc)

    @classmethod
    def from_baseline_goal_file(
        cls,
        baseline_goal: Mapping[str, Any],
        host_id: str,
        *,
        expected_baseline_sha256: str | None = None,
    ) -> AdvisorKeyRegistry:
        """Bridge enrolled `device-trust/advisor-key` entries from an applied baseline goal file.

        Per Design A (2026-12-18 operator ruling, AGENTS.md hold (b), map §12 item 9),
        delegated AI decisions use ONLY a distinct, revocable owner-enrolled AI
        `covered-signer` key — an AI daemon must NEVER hold an `owner` key. Accordingly:
          - Maps `covered-signer` keys in `device-trust/advisor-key` to `role="advisor"`
            bound to `host_id` (downstream `tendcf-validate` enforces `standing-enrollment`,
            `SafeguardPolicy`, and `R1`/`R7` owner-only carve-outs).
          - Keeps `owner`-role keys under `role="owner"` so AI advisor-slot verification
            refuses them (preserving strict owner/AI key separation).
          - Retains `absent` entries as revoked tombstones and fails closed if the
            device's own `host_id` appears in `advisor-key` (Item 10).
          - When `expected_baseline_sha256` is supplied, verifies
            `canonical_sha256(baseline_goal) == expected_baseline_sha256` fail-closed (B3).
        """
        _validate_canonical_key_id(host_id, field="host_id")
        if not isinstance(baseline_goal, Mapping):
            raise ValueError("baseline_goal must be an object")
        if baseline_goal.get("host") != host_id:
            raise ValueError("baseline_goal host does not match host_id")
        if expected_baseline_sha256 is not None:
            _validate_sha256(expected_baseline_sha256, field="expected_baseline_sha256")
            actual_sha256 = canonical_sha256(baseline_goal)
            if not hmac.compare_digest(actual_sha256, expected_baseline_sha256):
                raise ValueError(
                    "baseline_goal canonical digest does not match expected_baseline_sha256"
                )
        try:
            advisor_map = baseline_goal["domains"]["device-trust"]["entries"]["advisor-key"]
        except (KeyError, TypeError) as exc:
            raise ValueError("baseline_goal missing domains/device-trust/entries/advisor-key") from exc
        if not isinstance(advisor_map, Mapping) or not advisor_map:
            raise ValueError("baseline_goal advisor-key map must be a non-empty object")

        entries: list[EnrolledAdvisorKey] = []
        for key_id, meta in advisor_map.items():
            if key_id == host_id:
                raise ValueError(
                    "baseline_goal device-trust/advisor-key must never contain host_id (Item 10)"
                )
            if not isinstance(meta, Mapping):
                raise ValueError(f"advisor-key entry {key_id!r} must be an object")
            state = meta.get("state")
            goal_role = meta.get("role")
            if state not in ("present", "absent"):
                raise ValueError(f"advisor-key entry {key_id!r} has invalid state {state!r}")
            if goal_role not in ("owner", "covered-signer"):
                raise ValueError(f"advisor-key entry {key_id!r} has invalid role {goal_role!r}")
            mapped_role = ENROLLED_ADVISOR_ROLE if goal_role == "covered-signer" else goal_role
            entries.append(
                EnrolledAdvisorKey(
                    key_id=key_id,
                    host_id=host_id,
                    role=mapped_role,
                    state=state,
                )
            )
        return cls(entries)


# ---------------------------------------------------------------------------
# Admission Offer (§11 / §9.1 — canonical digests only, zero author prose/secrets)
# ---------------------------------------------------------------------------


@dataclasses.dataclass(frozen=True)
class AdmissionOffer:
    """Canonical admission offer sent from the device to the local advisor slot.

    Contains ONLY canonical device-computed digests, host identity, single-use
    device nonce, expiry, operation kind, and optional canonical briefing digest.
    NEVER carries author prose or private host secrets.
    """

    host_id: str
    baseline_goal_sha256: str
    proposed_goal_sha256: str
    goal_diff_sha256: str
    device_nonce: str
    expires_utc: str
    operation_kind: str = "install"
    briefing_sha256: str | None = None
    require_briefing: bool = False
    protocol_version: str = PROTOCOL_VERSION

    def __post_init__(self) -> None:
        if self.protocol_version != PROTOCOL_VERSION:
            raise AdvisorOfferError(
                f"unsupported protocol_version {self.protocol_version!r}, expected {PROTOCOL_VERSION!r}"
            )
        if not isinstance(self.operation_kind, str) or self.operation_kind not in VALID_OPERATION_KINDS:
            raise AdvisorOfferError(
                f"operation_kind must be in {sorted(VALID_OPERATION_KINDS)}, got {self.operation_kind!r}"
            )
        try:
            _validate_canonical_key_id(self.host_id, field="host_id")
            _validate_sha256(self.baseline_goal_sha256, field="baseline_goal_sha256")
            _validate_sha256(self.proposed_goal_sha256, field="proposed_goal_sha256")
            _validate_sha256(self.goal_diff_sha256, field="goal_diff_sha256")
            _validate_nonce(self.device_nonce, field="device_nonce")
            _parse_utc(self.expires_utc, field="expires_utc")
            _validate_exact_bool(self.require_briefing, field="require_briefing")
            if self.briefing_sha256 is not None:
                _validate_sha256(self.briefing_sha256, field="briefing_sha256")
            elif self.require_briefing:
                raise ValueError("require_briefing=True requires a non-None briefing_sha256")
        except ValueError as exc:
            raise AdvisorOfferError(str(exc)) from exc

    def to_wire_dict(self) -> dict[str, Any]:
        """Return closed canonical wire dict (zero author prose, zero secrets)."""
        payload: dict[str, Any] = {
            "protocol_version": self.protocol_version,
            "operation_kind": self.operation_kind,
            "host_id": self.host_id,
            "baseline_goal_sha256": self.baseline_goal_sha256,
            "proposed_goal_sha256": self.proposed_goal_sha256,
            "goal_diff_sha256": self.goal_diff_sha256,
            "device_nonce": self.device_nonce,
            "expires_utc": self.expires_utc,
        }
        if self.briefing_sha256 is not None:
            payload["briefing_sha256"] = self.briefing_sha256
        return payload

    def to_wire_bytes(self) -> bytes:
        """Return canonical RFC 8785 JCS UTF-8 wire bytes bounded by `MAX_OFFER_BYTES`."""
        raw = jcs_bytes(self.to_wire_dict())
        if len(raw) > MAX_OFFER_BYTES:
            raise AdvisorOfferError(f"offer wire size {len(raw)} exceeds max {MAX_OFFER_BYTES}")
        return raw

    @classmethod
    def from_wire_dict(
        cls,
        doc: Mapping[str, Any],
        *,
        require_briefing: bool = False,
    ) -> AdmissionOffer:
        if not isinstance(doc, Mapping):
            raise AdvisorOfferError("offer document must be a JSON object")
        _validate_exact_bool(require_briefing, field="require_briefing")
        extra = set(doc) - _OFFER_ALLOWED_KEYS
        if extra:
            raise AdvisorOfferError(
                f"offer contains forbidden/unexpected fields (no prose or secrets permitted): {sorted(extra)}"
            )
        missing = _OFFER_REQUIRED_KEYS - set(doc)
        if missing:
            raise AdvisorOfferError(f"offer missing required fields: {sorted(missing)}")
        return cls(
            protocol_version=doc["protocol_version"],
            operation_kind=doc["operation_kind"],
            host_id=doc["host_id"],
            baseline_goal_sha256=doc["baseline_goal_sha256"],
            proposed_goal_sha256=doc["proposed_goal_sha256"],
            goal_diff_sha256=doc["goal_diff_sha256"],
            device_nonce=doc["device_nonce"],
            expires_utc=doc["expires_utc"],
            briefing_sha256=doc.get("briefing_sha256"),
            require_briefing=require_briefing,
        )

    @classmethod
    def from_wire_bytes(
        cls,
        raw: bytes | str,
        *,
        require_briefing: bool = False,
    ) -> AdmissionOffer:
        try:
            doc = parse_strict_json_object(raw, max_bytes=MAX_OFFER_BYTES, label="admission offer")
        except ValueError as exc:
            raise AdvisorOfferError(str(exc)) from exc
        return cls.from_wire_dict(doc, require_briefing=require_briefing)

    @classmethod
    def from_device_artifacts(
        cls,
        *,
        baseline_goal: Mapping[str, Any],
        proposed_goal: Mapping[str, Any],
        goal_diff: Mapping[str, Any],
        host_id: str,
        expires_utc: str,
        now_utc: datetime.datetime | str | None = None,
        device_nonce: str | None = None,
        operation_kind: str = "install",
        briefing_bytes: bytes | None = None,
        require_briefing: bool = False,
    ) -> AdmissionOffer:
        """Build an `AdmissionOffer` directly from verified device-computed objects."""
        if not isinstance(baseline_goal, Mapping):
            raise AdvisorOfferError("baseline_goal must be an object")
        if not isinstance(proposed_goal, Mapping):
            raise AdvisorOfferError("proposed_goal must be an object")
        if not isinstance(goal_diff, Mapping):
            raise AdvisorOfferError("goal_diff must be an object")

        if baseline_goal.get("host") != host_id:
            raise AdvisorOfferError("baseline_goal host does not match host_id")
        if proposed_goal.get("host") != host_id:
            raise AdvisorOfferError("proposed_goal host does not match host_id")
        if goal_diff.get("host") != host_id:
            raise AdvisorOfferError("goal_diff host does not match host_id")

        if now_utc is not None:
            now_dt = _coerce_now_utc(now_utc)
            exp_dt = _parse_utc(expires_utc, field="expires_utc")
            if exp_dt <= now_dt:
                raise AdvisorOfferError(
                    f"expires_utc {expires_utc} must be strictly in the future relative to now_utc"
                )
            if (exp_dt - now_dt) > datetime.timedelta(seconds=MAX_OFFER_TTL_SECONDS):
                raise AdvisorOfferError(
                    f"expires_utc exceeds MAX_OFFER_TTL_SECONDS ({MAX_OFFER_TTL_SECONDS}s)"
                )

        base_hash = canonical_sha256(baseline_goal)
        prop_hash = canonical_sha256(proposed_goal)
        if goal_diff.get("baseline_sha256") != base_hash:
            raise AdvisorOfferError("goal_diff baseline_sha256 does not match baseline_goal digest")
        if goal_diff.get("proposed_sha256") != prop_hash:
            raise AdvisorOfferError("goal_diff proposed_sha256 does not match proposed_goal digest")
        diff_hash = canonical_sha256(goal_diff)

        briefing_hash: str | None = None
        if briefing_bytes is not None:
            if not isinstance(briefing_bytes, (bytes, bytearray)):
                raise AdvisorOfferError("briefing_bytes must be bytes")
            raw_b = bytes(briefing_bytes)
            if len(raw_b) == 0 or len(raw_b) > MAX_BRIEFING_BYTES:
                raise AdvisorOfferError(
                    f"briefing_bytes size {len(raw_b)} outside (0, {MAX_BRIEFING_BYTES}]"
                )
            try:
                briefing_text = raw_b.decode("utf-8")
            except UnicodeDecodeError as exc:
                raise AdvisorOfferError(f"briefing_bytes must be valid UTF-8: {exc}") from exc
            if not unicodedata.is_normalized("NFC", briefing_text):
                raise AdvisorOfferError("briefing_bytes must be NFC-normalized UTF-8")
            briefing_hash = sha256_prefixed(raw_b)

        nonce = device_nonce if device_nonce is not None else generate_device_nonce()
        return cls(
            host_id=host_id,
            baseline_goal_sha256=base_hash,
            proposed_goal_sha256=prop_hash,
            goal_diff_sha256=diff_hash,
            device_nonce=nonce,
            expires_utc=expires_utc,
            operation_kind=operation_kind,
            briefing_sha256=briefing_hash,
            require_briefing=require_briefing,
        )


# ---------------------------------------------------------------------------
# Verdict / Handoff Result (§11 — never authorizes apply directly!)
# ---------------------------------------------------------------------------


@dataclasses.dataclass(frozen=True)
class AdvisorVerdict:
    """Verified outcome of an advisor-slot consultation or response verification.

    ARCHITECTURAL INVARIANT (§11): The advisor slot NEVER authorizes applying a
    goal file directly. `authorizes_apply` is structurally pinned to `False`, and
    `enforcement_authority` is pinned to `"tendcf-validate"`. Any candidate
    approval handoff payload MUST still pass full executor validation (trust root,
    DC-2 nonce/replay store, ceremony class derivation, R1/R7 carve-outs).
    """

    decision: str
    reason_code: str
    detail: str
    host_id: str
    operation_kind: str
    baseline_goal_sha256: str
    proposed_goal_sha256: str
    goal_diff_sha256: str
    device_nonce: str
    briefing_sha256: str | None = None
    signer: str | None = None
    sig_alg: str | None = None
    issued_utc: str | None = None
    expires_utc: str | None = None
    rejected_hunks: tuple[str, ...] = ()
    reason: str | None = None
    response_sha256: str | None = None
    authorizes_apply: bool = False
    enforcement_authority: str = ENFORCEMENT_AUTHORITY
    executor_handoff: Mapping[str, Any] | None = None

    def __post_init__(self) -> None:
        if self.decision not in VALID_DECISIONS:
            raise ValueError(f"invalid decision {self.decision!r}")
        if self.reason_code not in VALID_REASON_CODES:
            raise ValueError(f"invalid reason_code {self.reason_code!r}")
        object.__setattr__(self, "detail", _sanitize_detail(self.detail))
        if self.authorizes_apply is not False:
            raise ValueError(
                "advisor slot NEVER authorizes apply directly (§11); authorizes_apply must be False"
            )
        if self.enforcement_authority != ENFORCEMENT_AUTHORITY:
            raise ValueError(
                f"enforcement_authority must remain {ENFORCEMENT_AUTHORITY!r} (§11)"
            )

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "decision": self.decision,
            "reason_code": self.reason_code,
            "detail": self.detail,
            "host_id": self.host_id,
            "operation_kind": self.operation_kind,
            "baseline_goal_sha256": self.baseline_goal_sha256,
            "proposed_goal_sha256": self.proposed_goal_sha256,
            "goal_diff_sha256": self.goal_diff_sha256,
            "device_nonce": self.device_nonce,
            "authorizes_apply": False,
            "enforcement_authority": self.enforcement_authority,
        }
        if self.briefing_sha256 is not None:
            out["briefing_sha256"] = self.briefing_sha256
        if self.signer is not None:
            out["signer"] = self.signer
        if self.sig_alg is not None:
            out["sig_alg"] = self.sig_alg
        if self.issued_utc is not None:
            out["issued_utc"] = self.issued_utc
        if self.expires_utc is not None:
            out["expires_utc"] = self.expires_utc
        if self.rejected_hunks:
            out["rejected_hunks"] = list(self.rejected_hunks)
        if self.reason is not None:
            out["reason"] = self.reason
        if self.response_sha256 is not None:
            out["response_sha256"] = self.response_sha256
        if self.executor_handoff is not None:
            out["executor_handoff"] = dict(self.executor_handoff)
        return out


# ---------------------------------------------------------------------------
# Signing payload & DC-5 Response Verification
# ---------------------------------------------------------------------------


def response_signing_payload(response_without_signature: Mapping[str, Any]) -> bytes:
    """Return domain-separated canonical RFC 8785 JCS signing bytes (`tendcf-advisor-slot-v1\\x00`)."""
    if not isinstance(response_without_signature, Mapping):
        raise ValueError("response payload must be a mapping")
    unsigned = {k: v for k, v in response_without_signature.items() if k != "signature"}
    return SIGNATURE_DOMAIN_PREFIX + jcs_bytes(unsigned)


def _deny_verdict(
    offer: AdmissionOffer,
    *,
    reason_code: str,
    detail: str,
) -> AdvisorVerdict:
    """Return an unconditional fail-closed `deny` verdict (never permits revocation bypass)."""
    return AdvisorVerdict(
        decision="deny",
        reason_code=reason_code,
        detail=_sanitize_detail(detail),
        host_id=offer.host_id,
        operation_kind=offer.operation_kind,
        baseline_goal_sha256=offer.baseline_goal_sha256,
        proposed_goal_sha256=offer.proposed_goal_sha256,
        goal_diff_sha256=offer.goal_diff_sha256,
        device_nonce=offer.device_nonce,
        briefing_sha256=offer.briefing_sha256,
        authorizes_apply=False,
        enforcement_authority=ENFORCEMENT_AUTHORITY,
        executor_handoff=None,
    )


def _failure_verdict(
    offer: AdmissionOffer,
    *,
    reason_code: str,
    detail: str,
    caller_asserted_restrictive_revocation: bool,
) -> AdvisorVerdict:
    """Apply §11 / D42 fail-closed semantics for installs and caller-asserted restrictive revocations.

    Note (B4): `advisor_slot` does NOT verify restrictive-only diff semantics itself.
    When `operation_kind == "revocation"` and `caller_asserted_restrictive_revocation is True`
    (for a fresh, TTL-valid offer), the emitted handoff explicitly records
    `restrictive_revocation_verified_by_slot: False` and
    `status: "unverified_caller_asserted_revocation_executor_must_recompute"` so
    `tendcf-validate` MUST independently recompute restrictive-only semantics from the
    device-computed `goal_diff` before applying.
    """
    safe_detail = _sanitize_detail(detail)
    if (
        offer.operation_kind == "revocation"
        and type(caller_asserted_restrictive_revocation) is bool
        and caller_asserted_restrictive_revocation is True
    ):
        handoff: dict[str, Any] = {
            "handoff_kind": "advisor-slot-revocation-bypass/v1",
            "authorizes_apply": False,
            "enforcement_authority": ENFORCEMENT_AUTHORITY,
            "host": offer.host_id,
            "operation_kind": "revocation",
            "baseline_sha256": offer.baseline_goal_sha256,
            "proposed_sha256": offer.proposed_goal_sha256,
            "goal_diff_sha256": offer.goal_diff_sha256,
            "nonce": offer.device_nonce,
            "caller_asserted_restrictive_revocation": True,
            "restrictive_revocation_verified_by_slot": False,
            "underlying_failure_code": reason_code,
            "status": "unverified_caller_asserted_revocation_executor_must_recompute",
        }
        return AdvisorVerdict(
            decision="revocation_permitted",
            reason_code="advisor_unavailable_revocation_permitted",
            detail=(
                f"D42 caller-asserted restrictive revocation handoff while advisor failed "
                f"({reason_code}; executor MUST recompute restrictive diff)"
            ),
            host_id=offer.host_id,
            operation_kind=offer.operation_kind,
            baseline_goal_sha256=offer.baseline_goal_sha256,
            proposed_goal_sha256=offer.proposed_goal_sha256,
            goal_diff_sha256=offer.goal_diff_sha256,
            device_nonce=offer.device_nonce,
            briefing_sha256=offer.briefing_sha256,
            authorizes_apply=False,
            enforcement_authority=ENFORCEMENT_AUTHORITY,
            executor_handoff=handoff,
        )

    return _deny_verdict(offer, reason_code=reason_code, detail=safe_detail)


def _validate_rejected_hunks(raw_hunks: Any) -> tuple[str, ...]:
    if not isinstance(raw_hunks, list):
        raise ValueError("rejected_hunks must be a JSON array of non-empty strings")
    if len(raw_hunks) == 0:
        raise ValueError("rejected_hunks must be omitted when empty (non-empty list required)")
    if len(raw_hunks) > MAX_REJECTED_HUNKS:
        raise ValueError(
            f"rejected_hunks count {len(raw_hunks)} exceeds maximum {MAX_REJECTED_HUNKS}"
        )
    seen: set[str] = set()
    cleaned: list[str] = []
    for idx, item in enumerate(raw_hunks):
        if not isinstance(item, str):
            raise ValueError(f"rejected_hunks[{idx}] must be a string")
        if len(item) == 0 or len(item) > MAX_HUNK_PATH_LEN:
            raise ValueError(
                f"rejected_hunks[{idx}] length {len(item)} outside [1, {MAX_HUNK_PATH_LEN}]"
            )
        if _has_control_chars(item) or item.strip() != item:
            raise ValueError(
                f"rejected_hunks[{idx}] contains control characters or leading/trailing whitespace"
            )
        if item in seen:
            raise ValueError(f"rejected_hunks contains duplicate entry {item!r}")
        seen.add(item)
        cleaned.append(item)
    return tuple(cleaned)


def _validate_optional_reason(raw_reason: Any) -> str:
    if not isinstance(raw_reason, str):
        raise ValueError("reason must be a string")
    if len(raw_reason) == 0 or len(raw_reason) > MAX_REASON_LEN:
        raise ValueError(f"reason length {len(raw_reason)} outside [1, {MAX_REASON_LEN}]")
    if _has_control_chars(raw_reason):
        raise ValueError("reason must be single-line printable text without control characters")
    return raw_reason


def _normalize_forbidden_signers(
    forbidden_signers: Sequence[str] | frozenset[str] | None,
) -> tuple[str, ...]:
    if not forbidden_signers:
        return ()
    if isinstance(forbidden_signers, (str, bytes)):
        raise ValueError("forbidden_signers must be a sequence/set of canonical key IDs, not a bare string")
    out: list[str] = []
    for key_id in forbidden_signers:
        _validate_canonical_key_id(key_id, field="forbidden_signer")
        out.append(key_id)
    return tuple(out)


def verify_advisor_response(
    raw_response: bytes | str,
    offer: AdmissionOffer,
    key_registry: AdvisorKeyRegistry,
    *,
    now_utc: datetime.datetime | str | None = None,
    max_response_bytes: int = DEFAULT_MAX_RESPONSE_BYTES,
    caller_asserted_restrictive_revocation: bool = False,
    forbidden_signers: Sequence[str] | frozenset[str] = (),
) -> AdvisorVerdict:
    """Strictly verify a signed DC-5 advisor response against `offer` and `key_registry`.

    Fail-closed on every error: expired/over-TTL offer (always `deny`, even for
    revocations), malformed/oversized/duplicate-key JSON, unknown fields, §9.3
    partial-accept attempts, unenrolled/revoked/wrong-role/wrong-host keys,
    host-key or forbidden proposer/release signer misuse, invalid RFC 8032 Ed25519
    signatures, offer hash/nonce/briefing mismatches, and response freshness violations.
    """
    if not isinstance(offer, AdmissionOffer):
        raise TypeError("offer must be an AdmissionOffer")
    if not isinstance(key_registry, AdvisorKeyRegistry):
        raise TypeError("key_registry must be an AdvisorKeyRegistry")
    _validate_exact_int(
        max_response_bytes,
        field="max_response_bytes",
        minimum=1,
        maximum=HARD_MAX_RESPONSE_BYTES,
    )
    normalized_forbidden = _normalize_forbidden_signers(forbidden_signers)
    now_dt = _coerce_now_utc(now_utc)
    offer_expires_dt = _parse_utc(offer.expires_utc, field="offer.expires_utc")

    # B4 / M6: An expired or over-TTL offer is a dead/invalid offer and MUST fail closed
    # as `deny` on EVERY path (including `operation_kind == "revocation"`).
    if now_dt >= offer_expires_dt:
        return _deny_verdict(
            offer,
            reason_code="advisor_offer_expired",
            detail=f"admission offer expired at {offer.expires_utc}",
        )
    if (offer_expires_dt - now_dt) > datetime.timedelta(seconds=MAX_OFFER_TTL_SECONDS):
        return _deny_verdict(
            offer,
            reason_code="advisor_offer_ttl_exceeded",
            detail=f"admission offer expires_utc exceeds MAX_OFFER_TTL_SECONDS ({MAX_OFFER_TTL_SECONDS}s)",
        )

    def _fail(reason_code: str, detail: str) -> AdvisorVerdict:
        return _failure_verdict(
            offer,
            reason_code=reason_code,
            detail=detail,
            caller_asserted_restrictive_revocation=caller_asserted_restrictive_revocation,
        )

    # 1. Strict bounded JSON parse (UTF-8, duplicate keys, floats/NaN/Inf, NFC).
    try:
        doc = parse_strict_json_object(
            raw_response, max_bytes=max_response_bytes, label="advisor response"
        )
    except ValueError as exc:
        return _fail("advisor_invalid_response", str(exc))

    # 2. Structural validation & explicit §9.3 all-or-nothing accept check.
    verdict = doc.get("verdict")
    if not isinstance(verdict, str) or verdict not in VALID_VERDICTS:
        return _fail(
            "advisor_invalid_response",
            f"verdict must be one of {sorted(VALID_VERDICTS)}",
        )

    if verdict == "accept":
        partial_keys = sorted(set(doc) & FORBIDDEN_PARTIAL_ACCEPT_FIELDS)
        if partial_keys:
            return _fail(
                "advisor_invalid_response",
                f"§9.3 all-or-nothing violation: accept MUST NOT include partial/hunk fields {partial_keys}",
            )
        allowed_keys = _RESPONSE_ACCEPT_ALLOWED_KEYS
    elif verdict == "reject":
        allowed_keys = _RESPONSE_REJECT_ALLOWED_KEYS
    else:
        allowed_keys = _RESPONSE_WITHDRAW_ALLOWED_KEYS

    extra_keys = sorted(set(doc) - allowed_keys)
    if extra_keys:
        return _fail(
            "advisor_invalid_response",
            f"unexpected fields in {verdict} response ({len(extra_keys)} field(s))",
        )

    missing_keys = sorted(_RESPONSE_REQUIRED_KEYS - set(doc))
    if missing_keys:
        return _fail(
            "advisor_invalid_response",
            f"missing required fields in advisor response: {missing_keys}",
        )

    if doc["protocol_version"] != PROTOCOL_VERSION:
        return _fail(
            "advisor_invalid_response",
            f"unsupported protocol_version (expected {PROTOCOL_VERSION})",
        )

    if not isinstance(doc["operation_kind"], str) or doc["operation_kind"] not in VALID_OPERATION_KINDS:
        return _fail(
            "advisor_invalid_response",
            f"invalid operation_kind (expected one of {sorted(VALID_OPERATION_KINDS)})",
        )

    rejected_hunks: tuple[str, ...] = ()
    if "rejected_hunks" in doc:
        try:
            rejected_hunks = _validate_rejected_hunks(doc["rejected_hunks"])
        except ValueError as exc:
            return _fail("advisor_invalid_response", str(exc))

    reason_text: str | None = None
    if "reason" in doc:
        try:
            reason_text = _validate_optional_reason(doc["reason"])
        except ValueError as exc:
            return _fail("advisor_invalid_response", str(exc))

    # Validate timestamp formats before cryptographic verification.
    try:
        issued_dt = _parse_utc(doc["issued_utc"], field="issued_utc")
        expires_dt = _parse_utc(doc["expires_utc"], field="expires_utc")
    except ValueError as exc:
        return _fail("advisor_invalid_response", str(exc))

    # Validate hash/nonce/host field shapes.
    try:
        _validate_canonical_key_id(doc["host_id"], field="response.host_id")
        _validate_sha256(doc["baseline_goal_sha256"], field="response.baseline_goal_sha256")
        _validate_sha256(doc["proposed_goal_sha256"], field="response.proposed_goal_sha256")
        _validate_sha256(doc["goal_diff_sha256"], field="response.goal_diff_sha256")
        _validate_nonce(doc["device_nonce"], field="response.device_nonce")
        if "briefing_sha256" in doc:
            _validate_sha256(doc["briefing_sha256"], field="response.briefing_sha256")
    except ValueError as exc:
        return _fail("advisor_invalid_response", str(exc))

    # 3. X-trust-06 algorithm binding, enrolled advisor key lookup, and RFC 8032 Ed25519 verification.
    sig_alg = doc["sig_alg"]
    signer = doc["signer"]
    signature = doc["signature"]

    if not isinstance(sig_alg, str) or sig_alg not in VALID_SIG_ALGS:
        return _fail("advisor_signature_invalid", "unsupported sig_alg")

    try:
        signer_pub_bytes = _validate_canonical_key_id(signer, field="signer")
    except ValueError as exc:
        return _fail("advisor_signature_invalid", str(exc))

    try:
        sig_bytes = _TUF.parse_ed25519_sig(signature, label="signature")
    except _TUF.TufReleaseError as exc:
        return _fail("advisor_signature_invalid", str(exc))

    if hmac.compare_digest(signer, offer.host_id):
        return _fail(
            "advisor_signature_invalid",
            "device's own host_id key is forbidden from signing advisor responses (Item 10)",
        )

    if any(hmac.compare_digest(signer, fs) for fs in normalized_forbidden):
        return _fail(
            "advisor_signature_invalid",
            "signer matches a forbidden proposer/release key (Hold (b) / X-safety-06 separation)",
        )

    enrolled = key_registry.lookup(signer)
    if enrolled is None:
        return _fail(
            "advisor_signature_invalid",
            "signer is not enrolled in device advisor key registry",
        )
    if enrolled.state != "present":
        return _fail(
            "advisor_signature_invalid",
            f"enrolled advisor key is revoked/inactive (state={enrolled.state})",
        )
    if enrolled.role != ENROLLED_ADVISOR_ROLE:
        return _fail(
            "advisor_signature_invalid",
            f"enrolled key has mismatched role {enrolled.role!r} (required {ENROLLED_ADVISOR_ROLE!r})",
        )
    if not hmac.compare_digest(enrolled.host_id, offer.host_id):
        return _fail(
            "advisor_signature_invalid",
            "enrolled advisor key is scoped to a different host_id",
        )

    try:
        signing_bytes = response_signing_payload(doc)
    except ValueError as exc:
        return _fail("advisor_invalid_response", f"unable to canonicalize response: {exc}")

    if not _APPROVAL.verify_ed25519(signer_pub_bytes, signing_bytes, sig_bytes):
        return _fail(
            "advisor_signature_invalid",
            "strict RFC 8032 canonical Ed25519 signature verification failed",
        )

    # 4. Exact binding to offer fields (§9.1 / DC-5).
    binding_checks = (
        ("host_id", doc["host_id"], offer.host_id),
        ("operation_kind", doc["operation_kind"], offer.operation_kind),
        ("baseline_goal_sha256", doc["baseline_goal_sha256"], offer.baseline_goal_sha256),
        ("proposed_goal_sha256", doc["proposed_goal_sha256"], offer.proposed_goal_sha256),
        ("goal_diff_sha256", doc["goal_diff_sha256"], offer.goal_diff_sha256),
        ("device_nonce", doc["device_nonce"], offer.device_nonce),
    )
    for field_name, got_val, expected_val in binding_checks:
        if not hmac.compare_digest(got_val, expected_val):
            return _fail(
                "advisor_invalid_response",
                f"{field_name} mismatch between advisor response and admission offer",
            )

    resp_briefing = doc.get("briefing_sha256")
    if offer.briefing_sha256 is not None or offer.require_briefing:
        if resp_briefing is None or offer.briefing_sha256 is None:
            return _fail(
                "advisor_invalid_response",
                "response missing required briefing_sha256 binding",
            )
        if not hmac.compare_digest(resp_briefing, offer.briefing_sha256):
            return _fail(
                "advisor_invalid_response",
                "briefing_sha256 mismatch between advisor response and admission offer",
            )
    elif resp_briefing is not None:
        return _fail(
            "advisor_invalid_response",
            "response supplied unexpected briefing_sha256 not present in admission offer",
        )

    # 5. Freshness checks: issued_utc <= now_utc < expires_utc <= offer.expires_utc.
    if issued_dt >= expires_dt:
        return _fail(
            "advisor_invalid_response",
            "response issued_utc must be strictly earlier than expires_utc",
        )
    if now_dt >= offer_expires_dt:
        return _fail(
            "advisor_invalid_response",
            f"admission offer expired at {offer.expires_utc}",
        )
    if issued_dt > now_dt:
        return _fail(
            "advisor_invalid_response",
            f"response issued_utc {doc['issued_utc']} is in the future relative to now_utc",
        )
    if now_dt >= expires_dt:
        return _fail(
            "advisor_invalid_response",
            f"advisor response expired at {doc['expires_utc']}",
        )
    if expires_dt > offer_expires_dt:
        return _fail(
            "advisor_invalid_response",
            f"response expires_utc {doc['expires_utc']} exceeds offer expires_utc {offer.expires_utc}",
        )

    # 6. Build verified AdvisorVerdict & non-authorizing executor handoff payload.
    resp_sha256 = canonical_sha256(doc)
    if verdict == "accept":
        handoff: dict[str, Any] = {
            "handoff_kind": "advisor-slot-candidate/v1",
            "status": "candidate_unverified_by_executor",
            "authorizes_apply": False,
            "enforcement_authority": ENFORCEMENT_AUTHORITY,
            "host": offer.host_id,
            "operation_kind": offer.operation_kind,
            "baseline_sha256": offer.baseline_goal_sha256,
            "proposed_sha256": offer.proposed_goal_sha256,
            "goal_diff_sha256": offer.goal_diff_sha256,
            "nonce": offer.device_nonce,
            "verdict": "accept",
            "all_or_nothing": True,
            "advisor_signer": signer,
            "advisor_sig_alg": sig_alg,
            "advisor_response_sha256": resp_sha256,
            "issued_utc": doc["issued_utc"],
            "expires_utc": doc["expires_utc"],
        }
        if offer.briefing_sha256 is not None:
            handoff["briefing_sha256"] = offer.briefing_sha256
        return AdvisorVerdict(
            decision="accept",
            reason_code="advisor_accepted",
            detail="signed DC-5 all-or-nothing accept verified; handoff requires tendcf-validate enforcement",
            host_id=offer.host_id,
            operation_kind=offer.operation_kind,
            baseline_goal_sha256=offer.baseline_goal_sha256,
            proposed_goal_sha256=offer.proposed_goal_sha256,
            goal_diff_sha256=offer.goal_diff_sha256,
            device_nonce=offer.device_nonce,
            briefing_sha256=offer.briefing_sha256,
            signer=signer,
            sig_alg=sig_alg,
            issued_utc=doc["issued_utc"],
            expires_utc=doc["expires_utc"],
            reason=reason_text,
            response_sha256=resp_sha256,
            authorizes_apply=False,
            enforcement_authority=ENFORCEMENT_AUTHORITY,
            executor_handoff=handoff,
        )

    if verdict == "reject":
        reject_handoff: dict[str, Any] = {
            "handoff_kind": "advisor-slot-candidate/v1",
            "status": "candidate_reject_for_executor",
            "authorizes_apply": False,
            "enforcement_authority": ENFORCEMENT_AUTHORITY,
            "host": offer.host_id,
            "operation_kind": offer.operation_kind,
            "baseline_sha256": offer.baseline_goal_sha256,
            "proposed_sha256": offer.proposed_goal_sha256,
            "goal_diff_sha256": offer.goal_diff_sha256,
            "nonce": offer.device_nonce,
            "verdict": "reject",
            "advisor_signer": signer,
            "advisor_sig_alg": sig_alg,
            "advisor_response_sha256": resp_sha256,
            "issued_utc": doc["issued_utc"],
            "expires_utc": doc["expires_utc"],
        }
        if rejected_hunks:
            reject_handoff["rejected_hunks"] = list(rejected_hunks)
        if offer.briefing_sha256 is not None:
            reject_handoff["briefing_sha256"] = offer.briefing_sha256
        return AdvisorVerdict(
            decision="reject",
            reason_code="advisor_rejected",
            detail=(
                f"signed DC-5 reject verified ({len(rejected_hunks)} annotated hunk(s)); "
                "whole proposal refused (§9.3)"
                if rejected_hunks
                else "signed DC-5 reject verified; whole proposal refused (§9.3)"
            ),
            host_id=offer.host_id,
            operation_kind=offer.operation_kind,
            baseline_goal_sha256=offer.baseline_goal_sha256,
            proposed_goal_sha256=offer.proposed_goal_sha256,
            goal_diff_sha256=offer.goal_diff_sha256,
            device_nonce=offer.device_nonce,
            briefing_sha256=offer.briefing_sha256,
            signer=signer,
            sig_alg=sig_alg,
            issued_utc=doc["issued_utc"],
            expires_utc=doc["expires_utc"],
            rejected_hunks=rejected_hunks,
            reason=reason_text,
            response_sha256=resp_sha256,
            authorizes_apply=False,
            enforcement_authority=ENFORCEMENT_AUTHORITY,
            executor_handoff=reject_handoff,
        )

    # verdict == "withdraw": cleanly halts without applying and without marking accepted.
    return AdvisorVerdict(
        decision="withdraw",
        reason_code="advisor_withdrawn",
        detail="signed DC-5 withdraw verified; halted without applying or marking accepted",
        host_id=offer.host_id,
        operation_kind=offer.operation_kind,
        baseline_goal_sha256=offer.baseline_goal_sha256,
        proposed_goal_sha256=offer.proposed_goal_sha256,
        goal_diff_sha256=offer.goal_diff_sha256,
        device_nonce=offer.device_nonce,
        briefing_sha256=offer.briefing_sha256,
        signer=signer,
        sig_alg=sig_alg,
        issued_utc=doc["issued_utc"],
        expires_utc=doc["expires_utc"],
        reason=reason_text,
        response_sha256=resp_sha256,
        authorizes_apply=False,
        enforcement_authority=ENFORCEMENT_AUTHORITY,
        executor_handoff=None,
    )


# ---------------------------------------------------------------------------
# Pluggable Local Advisor Transport (zero remote HTTP / SSRF)
# ---------------------------------------------------------------------------


class AdvisorTransport(Protocol):
    """Local transport delivering canonical `AdmissionOffer` bytes and returning signed response bytes."""

    def send_offer(
        self,
        offer_bytes: bytes,
        *,
        timeout_seconds: float,
        max_response_bytes: int,
    ) -> bytes: ...


class CallableAdvisorTransport:
    """In-process / hermetic test advisor transport wrapping a callable `bytes -> bytes`."""

    def __init__(self, handler: Callable[[bytes], bytes]) -> None:
        if not callable(handler):
            raise TypeError("handler must be callable")
        self._handler = handler

    def send_offer(
        self,
        offer_bytes: bytes,
        *,
        timeout_seconds: float,
        max_response_bytes: int,
    ) -> bytes:
        _validate_timeout(timeout_seconds)
        _validate_exact_int(
            max_response_bytes,
            field="max_response_bytes",
            minimum=1,
            maximum=HARD_MAX_RESPONSE_BYTES,
        )
        if not isinstance(offer_bytes, (bytes, bytearray)) or len(offer_bytes) > MAX_OFFER_BYTES:
            raise AdvisorUnavailableError("invalid or oversized offer bytes")

        start = time.monotonic()
        try:
            raw = self._handler(bytes(offer_bytes))
        except AdvisorTransportError:
            raise
        except TimeoutError as exc:
            raise AdvisorTimeoutError(f"advisor callable timed out: {exc}") from exc
        except (ConnectionError, FileNotFoundError, PermissionError, OSError) as exc:
            raise AdvisorUnavailableError(f"advisor callable unavailable: {exc}") from exc

        elapsed = time.monotonic() - start
        if elapsed > timeout_seconds:
            raise AdvisorTimeoutError(
                f"advisor callable exceeded timeout ({elapsed:.3f}s > {timeout_seconds:.3f}s)"
            )
        if not isinstance(raw, (bytes, bytearray)):
            raise AdvisorUnavailableError(
                f"advisor callable returned non-bytes type {type(raw).__name__}"
            )
        resp = bytes(raw)
        if len(resp) == 0:
            raise AdvisorUnavailableError("advisor returned empty EOF response")
        if len(resp) > max_response_bytes:
            raise AdvisorResponseOversizedError(
                f"advisor response size {len(resp)} exceeds max {max_response_bytes} bytes"
            )
        return resp


def _verify_darwin_local_peercred(
    sock: socket.socket,
    *,
    expected_uid: int,
    expected_gid: int | None,
) -> tuple[int, int, int]:
    """Verify peer UID (and optional GID) via macOS `LOCAL_PEERCRED` (`struct xucred`)."""
    expected_size = struct.calcsize(_DARWIN_XUCRED_FMT)
    try:
        raw = sock.getsockopt(_DARWIN_SOL_LOCAL, _DARWIN_LOCAL_PEERCRED, expected_size)
    except OSError as exc:
        raise AdvisorUnavailableError(f"LOCAL_PEERCRED verification failed: {exc}") from exc
    if len(raw) != expected_size:
        raise AdvisorUnavailableError("LOCAL_PEERCRED returned unexpected xucred struct size")
    unpacked = struct.unpack(_DARWIN_XUCRED_FMT, raw)
    cr_version = unpacked[0]
    cr_uid = unpacked[1]
    cr_ngroups = unpacked[2]
    cr_groups = unpacked[3:]
    if cr_version != _DARWIN_XUCRED_VERSION:
        raise AdvisorUnavailableError(
            f"LOCAL_PEERCRED returned unexpected cr_version {cr_version} (expected {_DARWIN_XUCRED_VERSION})"
        )
    if cr_uid != expected_uid:
        raise AdvisorUnavailableError(
            f"advisor socket peer UID {cr_uid} does not match expected UID {expected_uid}"
        )
    if cr_ngroups < 0 or cr_ngroups > _DARWIN_XUCRED_NGROUPS:
        raise AdvisorUnavailableError(
            f"LOCAL_PEERCRED returned invalid cr_ngroups {cr_ngroups}"
        )
    peer_gid = cr_groups[0] if cr_ngroups >= 1 else -1
    if expected_gid is not None:
        if cr_ngroups < 1 or peer_gid != expected_gid:
            raise AdvisorUnavailableError(
                f"advisor socket peer GID {peer_gid} does not match expected GID {expected_gid}"
            )
    return (-1, cr_uid, peer_gid)


def _verify_peercred(
    sock: socket.socket,
    *,
    expected_uid: int,
    expected_gid: int | None,
) -> tuple[int, int, int]:
    """Fail-closed peer credential verification (Linux `SO_PEERCRED` or macOS `LOCAL_PEERCRED`).

    Never returns None silently: if the platform supports neither mechanism, raises
    `AdvisorUnavailableError` so `require_peercred=True` ALWAYS fails closed (B2).
    """
    so_peercred = getattr(socket, "SO_PEERCRED", None)
    if so_peercred is not None:
        try:
            raw = sock.getsockopt(socket.SOL_SOCKET, so_peercred, struct.calcsize("iII"))
        except OSError as exc:
            raise AdvisorUnavailableError(f"SO_PEERCRED verification failed: {exc}") from exc
        if len(raw) != struct.calcsize("iII"):
            raise AdvisorUnavailableError("SO_PEERCRED returned unexpected credential struct size")
        peer_pid, peer_uid, peer_gid = struct.unpack("iII", raw)
        if peer_uid != expected_uid:
            raise AdvisorUnavailableError(
                f"advisor socket peer UID {peer_uid} does not match expected UID {expected_uid}"
            )
        if expected_gid is not None and peer_gid != expected_gid:
            raise AdvisorUnavailableError(
                f"advisor socket peer GID {peer_gid} does not match expected GID {expected_gid}"
            )
        return (peer_pid, peer_uid, peer_gid)

    if sys.platform == "darwin":
        return _verify_darwin_local_peercred(
            sock, expected_uid=expected_uid, expected_gid=expected_gid
        )

    raise AdvisorUnavailableError(
        f"peer credential verification unavailable on platform {sys.platform!r} (require_peercred=True)"
    )


def _verify_linux_peercred(
    sock: socket.socket,
    *,
    expected_uid: int,
    expected_gid: int | None,
) -> tuple[int, int, int]:
    """Backward-compatible wrapper around fail-closed `_verify_peercred`."""
    return _verify_peercred(sock, expected_uid=expected_uid, expected_gid=expected_gid)


class UnixSocketAdvisorTransport:
    """Strict local-only `AF_UNIX` stream socket transport for the `consented` advisor slot.

    Enforces:
      - Absolute, NUL-free local socket path (zero remote HTTP / SSRF).
      - Parent directory is a real non-symlink directory owned by `expected_uid` with
        mode `0o700` (when `require_dir_mode_0700=True`, default).
      - Socket inode is a real non-symlink `S_ISSOCK` owned by `expected_uid` with
        no group/other access bits (`(mode & 0o077) == 0`).
      - Fail-closed peer-UID verification (Linux `SO_PEERCRED` or macOS `LOCAL_PEERCRED`)
        after connect; fails closed on unsupported platforms when `require_peercred=True`.
      - Monotonic wall-clock `timeout_seconds` across connect, send, and all recv calls.
      - Streaming `max_response_bytes` cap so oversized responses abort immediately.
    """

    def __init__(
        self,
        socket_path: str | os.PathLike[str],
        *,
        expected_uid: int | None = None,
        expected_gid: int | None = None,
        require_dir_mode_0700: bool = True,
        require_peercred: bool = True,
    ) -> None:
        raw_path = os.fspath(socket_path)
        if not isinstance(raw_path, str) or not raw_path or "\x00" in raw_path:
            raise ValueError("socket_path must be a non-empty path without NUL bytes")
        p = Path(raw_path)
        if not p.is_absolute():
            raise ValueError(f"socket_path must be an absolute path, got {raw_path!r}")
        _validate_exact_bool(require_dir_mode_0700, field="require_dir_mode_0700")
        _validate_exact_bool(require_peercred, field="require_peercred")
        self._socket_path = p
        self._expected_uid = (
            os.geteuid()
            if expected_uid is None
            else _validate_exact_int(
                expected_uid, field="expected_uid", minimum=0, maximum=0xFFFFFFFF
            )
        )
        self._expected_gid = (
            None
            if expected_gid is None
            else _validate_exact_int(
                expected_gid, field="expected_gid", minimum=0, maximum=0xFFFFFFFF
            )
        )
        self._require_dir_mode_0700 = require_dir_mode_0700
        self._require_peercred = require_peercred

    @property
    def socket_path(self) -> Path:
        return self._socket_path

    def _check_socket_permissions(self) -> None:
        parent = self._socket_path.parent
        try:
            dir_st = os.lstat(os.fspath(parent))
        except OSError as exc:
            raise AdvisorUnavailableError(
                f"advisor socket directory {parent} unavailable: {exc}"
            ) from exc
        if stat.S_ISLNK(dir_st.st_mode) or not stat.S_ISDIR(dir_st.st_mode):
            raise AdvisorUnavailableError(
                f"advisor socket parent {parent} must be a real non-symlink directory"
            )
        if dir_st.st_uid != self._expected_uid:
            raise AdvisorUnavailableError(
                f"advisor socket parent {parent} owned by UID {dir_st.st_uid}, expected {self._expected_uid}"
            )
        dir_mode = stat.S_IMODE(dir_st.st_mode)
        if self._require_dir_mode_0700 and dir_mode != 0o700:
            raise AdvisorUnavailableError(
                f"advisor socket parent {parent} mode {oct(dir_mode)} must be 0o700"
            )
        if dir_mode & 0o077:
            raise AdvisorUnavailableError(
                f"advisor socket parent {parent} mode {oct(dir_mode)} must not grant group/other access"
            )

        try:
            sock_st = os.lstat(os.fspath(self._socket_path))
        except OSError as exc:
            raise AdvisorUnavailableError(
                f"advisor socket {self._socket_path} unavailable: {exc}"
            ) from exc
        if stat.S_ISLNK(sock_st.st_mode):
            raise AdvisorUnavailableError(
                f"advisor socket {self._socket_path} must not be a symlink"
            )
        if not stat.S_ISSOCK(sock_st.st_mode):
            raise AdvisorUnavailableError(
                f"advisor path {self._socket_path} is not a Unix domain socket"
            )
        if sock_st.st_uid != self._expected_uid:
            raise AdvisorUnavailableError(
                f"advisor socket {self._socket_path} owned by UID {sock_st.st_uid}, expected {self._expected_uid}"
            )
        sock_mode = stat.S_IMODE(sock_st.st_mode)
        if sock_mode & 0o077:
            raise AdvisorUnavailableError(
                f"advisor socket {self._socket_path} mode {oct(sock_mode)} must not grant group/other access"
            )

    def send_offer(
        self,
        offer_bytes: bytes,
        *,
        timeout_seconds: float,
        max_response_bytes: int,
    ) -> bytes:
        timeout = _validate_timeout(timeout_seconds)
        _validate_exact_int(
            max_response_bytes,
            field="max_response_bytes",
            minimum=1,
            maximum=HARD_MAX_RESPONSE_BYTES,
        )
        if not isinstance(offer_bytes, (bytes, bytearray)) or len(offer_bytes) == 0:
            raise AdvisorUnavailableError("offer_bytes must be non-empty bytes")
        if len(offer_bytes) > MAX_OFFER_BYTES:
            raise AdvisorUnavailableError(
                f"offer_bytes size {len(offer_bytes)} exceeds max {MAX_OFFER_BYTES}"
            )

        self._check_socket_permissions()
        deadline = time.monotonic() + timeout

        def _remaining() -> float:
            rem = deadline - time.monotonic()
            if rem <= 0.0:
                raise AdvisorTimeoutError(
                    f"advisor socket exceeded timeout ({timeout:.3f}s)"
                )
            return rem

        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
            try:
                sock.settimeout(_remaining())
                sock.connect(os.fspath(self._socket_path))
            except AdvisorTimeoutError:
                raise
            except TimeoutError as exc:
                raise AdvisorTimeoutError(f"advisor socket connect timed out: {exc}") from exc
            except OSError as exc:
                raise AdvisorUnavailableError(
                    f"advisor socket connect failed ({self._socket_path}): {exc}"
                ) from exc

            if self._require_peercred:
                _verify_peercred(
                    sock,
                    expected_uid=self._expected_uid,
                    expected_gid=self._expected_gid,
                )

            payload = bytes(offer_bytes) + b"\n"
            view = memoryview(payload)
            sent = 0
            try:
                while sent < len(view):
                    sock.settimeout(_remaining())
                    n = sock.send(view[sent:])
                    if n <= 0:
                        raise AdvisorUnavailableError("advisor socket closed during send")
                    sent += n
                try:
                    sock.shutdown(socket.SHUT_WR)
                except OSError:
                    # Peer may already have closed/shutdown; recv loop handles EOF cleanly.
                    pass
            except AdvisorTransportError:
                raise
            except TimeoutError as exc:
                raise AdvisorTimeoutError(f"advisor socket send timed out: {exc}") from exc
            except OSError as exc:
                raise AdvisorUnavailableError(f"advisor socket send failed: {exc}") from exc

            chunks: list[bytes] = []
            total = 0
            try:
                while True:
                    sock.settimeout(_remaining())
                    read_cap = min(4096, max_response_bytes - total + 1)
                    buf = sock.recv(read_cap)
                    if not buf:
                        break
                    total += len(buf)
                    if total > max_response_bytes:
                        raise AdvisorResponseOversizedError(
                            f"advisor response exceeded max_response_bytes ({max_response_bytes})"
                        )
                    chunks.append(buf)
            except AdvisorTransportError:
                raise
            except TimeoutError as exc:
                raise AdvisorTimeoutError(f"advisor socket read timed out: {exc}") from exc
            except OSError as exc:
                raise AdvisorUnavailableError(f"advisor socket read failed: {exc}") from exc

        data = b"".join(chunks)
        if len(data) == 0:
            raise AdvisorUnavailableError("advisor closed socket without response (EOF)")
        return data


# ---------------------------------------------------------------------------
# Advisor Slot Client Orchestrator
# ---------------------------------------------------------------------------


class AdvisorSlotClient:
    """High-level fail-closed `consented`-tier admission webhook client.

    Sends a canonical `AdmissionOffer` over a local `AdvisorTransport`, verifies
    the signed `DC-5` response against `AdvisorKeyRegistry`, and returns an
    `AdvisorVerdict` whose `authorizes_apply` is ALWAYS `False`.
    """

    def __init__(
        self,
        transport: AdvisorTransport,
        key_registry: AdvisorKeyRegistry,
        *,
        timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
        max_response_bytes: int = DEFAULT_MAX_RESPONSE_BYTES,
    ) -> None:
        if not isinstance(key_registry, AdvisorKeyRegistry):
            raise TypeError("key_registry must be an AdvisorKeyRegistry")
        self._transport = transport
        self._key_registry = key_registry
        self._timeout_seconds = _validate_timeout(timeout_seconds)
        self._max_response_bytes = _validate_exact_int(
            max_response_bytes,
            field="max_response_bytes",
            minimum=1,
            maximum=HARD_MAX_RESPONSE_BYTES,
        )

    def consult(
        self,
        offer: AdmissionOffer,
        *,
        now_utc: datetime.datetime | str | None = None,
        caller_asserted_restrictive_revocation: bool = False,
        forbidden_signers: Sequence[str] | frozenset[str] = (),
    ) -> AdvisorVerdict:
        """Consult the local advisor slot and verify the signed response fail-closed."""
        if not isinstance(offer, AdmissionOffer):
            raise TypeError("offer must be an AdmissionOffer")
        normalized_forbidden = _normalize_forbidden_signers(forbidden_signers)
        explicit_now_dt = _coerce_now_utc(now_utc) if now_utc is not None else None
        start_now_dt = explicit_now_dt if explicit_now_dt is not None else _coerce_now_utc(None)
        offer_expires_dt = _parse_utc(offer.expires_utc, field="offer.expires_utc")
        # B4 / M6: Expired or over-TTL offers ALWAYS fail closed as `deny` (never revocation_permitted).
        if start_now_dt >= offer_expires_dt:
            return _deny_verdict(
                offer,
                reason_code="advisor_offer_expired",
                detail=f"admission offer already expired at {offer.expires_utc}",
            )
        if (offer_expires_dt - start_now_dt) > datetime.timedelta(seconds=MAX_OFFER_TTL_SECONDS):
            return _deny_verdict(
                offer,
                reason_code="advisor_offer_ttl_exceeded",
                detail=f"admission offer expires_utc exceeds MAX_OFFER_TTL_SECONDS ({MAX_OFFER_TTL_SECONDS}s)",
            )

        def _transport_fail(reason_code: str, detail: str) -> AdvisorVerdict:
            # R2 N1: Re-read clock after transport failure when now_utc was omitted so an offer
            # that expired while the transport stalled/failed ALWAYS returns `deny` (`advisor_offer_expired`),
            # never emitting a D42 revocation handoff for a dead nonce.
            post_now_dt = explicit_now_dt if explicit_now_dt is not None else _coerce_now_utc(None)
            if post_now_dt >= offer_expires_dt:
                return _deny_verdict(
                    offer,
                    reason_code="advisor_offer_expired",
                    detail=f"admission offer expired at {offer.expires_utc} during transport failure ({reason_code})",
                )
            return _failure_verdict(
                offer,
                reason_code=reason_code,
                detail=detail,
                caller_asserted_restrictive_revocation=caller_asserted_restrictive_revocation,
            )

        offer_bytes = offer.to_wire_bytes()
        try:
            raw_response = self._transport.send_offer(
                offer_bytes,
                timeout_seconds=self._timeout_seconds,
                max_response_bytes=self._max_response_bytes,
            )
        except AdvisorTimeoutError as exc:
            return _transport_fail("advisor_timeout", str(exc))
        except AdvisorResponseOversizedError as exc:
            return _transport_fail("advisor_invalid_response", str(exc))
        except AdvisorUnavailableError as exc:
            return _transport_fail("advisor_unavailable", str(exc))
        except AdvisorTransportError as exc:
            return _transport_fail("advisor_unavailable", str(exc))

        return verify_advisor_response(
            raw_response,
            offer,
            self._key_registry,
            now_utc=explicit_now_dt,
            max_response_bytes=self._max_response_bytes,
            caller_asserted_restrictive_revocation=caller_asserted_restrictive_revocation,
            forbidden_signers=normalized_forbidden,
        )


# ---------------------------------------------------------------------------
# Pure-stdlib CLI (`python3 -I -S tools/advisor_slot.py verify-response ...`)
# ---------------------------------------------------------------------------


def _load_registry_for_cli(
    keys_path: Path,
    *,
    from_goal_file: bool,
    host_id: str,
    expected_baseline_sha256: str,
    allow_unanchored_key_file: bool = False,
) -> AdvisorKeyRegistry:
    if from_goal_file:
        try:
            raw = _TUF.read_regular_file_nofollow(
                keys_path, max_bytes=MAX_REGISTRY_BYTES, label="baseline goal file"
            )
        except _TUF.TufReleaseError as exc:
            raise ValueError(str(exc)) from exc
        doc = parse_strict_json_object(
            raw, max_bytes=MAX_REGISTRY_BYTES, label="baseline goal file"
        )
        return AdvisorKeyRegistry.from_baseline_goal_file(
            doc, host_id, expected_baseline_sha256=expected_baseline_sha256
        )
    if not allow_unanchored_key_file:
        raise ValueError(
            "flat JSON --keys registry is unanchored to offer.baseline_goal_sha256; "
            "use --keys-from-goal-file (or pass --allow-unanchored-key-file for testing only)"
        )
    return AdvisorKeyRegistry.from_json_file(keys_path)


def _read_bounded_response_file(path: Path, *, max_bytes: int) -> bytes:
    """Safely open a regular non-symlink response file and read up to `max_bytes + 1` bytes."""
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    fd = os.open(os.fspath(path), flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"advisor response {path} must be a regular file")
        chunks: list[bytes] = []
        total = 0
        cap = max_bytes + 1
        while total < cap:
            buf = os.read(fd, min(65536, cap - total))
            if not buf:
                break
            chunks.append(buf)
            total += len(buf)
        return b"".join(chunks)
    finally:
        os.close(fd)


def _cmd_verify_response(args: argparse.Namespace) -> int:
    try:
        offer_raw = _TUF.read_regular_file_nofollow(
            Path(args.offer), max_bytes=MAX_OFFER_BYTES, label="admission offer"
        )
        offer = AdmissionOffer.from_wire_bytes(
            offer_raw, require_briefing=bool(args.require_briefing)
        )
        registry = _load_registry_for_cli(
            Path(args.keys),
            from_goal_file=bool(args.keys_from_goal_file),
            host_id=offer.host_id,
            expected_baseline_sha256=offer.baseline_goal_sha256,
            allow_unanchored_key_file=bool(args.allow_unanchored_key_file),
        )
        forbidden = _normalize_forbidden_signers(args.forbidden_signer)
        max_bytes = _validate_exact_int(
            args.max_response_bytes,
            field="max_response_bytes",
            minimum=1,
            maximum=HARD_MAX_RESPONSE_BYTES,
        )
        now_dt = _coerce_now_utc(args.now_utc)
        resp_raw = _read_bounded_response_file(Path(args.response), max_bytes=max_bytes)
    except (ValueError, AdvisorSlotError, _TUF.TufReleaseError, OSError) as exc:
        print(f"advisor-slot: ERROR: {exc}", file=sys.stderr)
        return 2

    verdict = verify_advisor_response(
        resp_raw,
        offer,
        registry,
        now_utc=now_dt,
        max_response_bytes=max_bytes,
        caller_asserted_restrictive_revocation=bool(args.caller_asserted_restrictive_revocation),
        forbidden_signers=forbidden,
    )
    print(json.dumps(verdict.to_dict(), sort_keys=True, indent=2))
    return CLI_EXIT_CODES[verdict.decision]


def _cmd_consult_socket(args: argparse.Namespace) -> int:
    try:
        offer_raw = _TUF.read_regular_file_nofollow(
            Path(args.offer), max_bytes=MAX_OFFER_BYTES, label="admission offer"
        )
        offer = AdmissionOffer.from_wire_bytes(
            offer_raw, require_briefing=bool(args.require_briefing)
        )
        registry = _load_registry_for_cli(
            Path(args.keys),
            from_goal_file=bool(args.keys_from_goal_file),
            host_id=offer.host_id,
            expected_baseline_sha256=offer.baseline_goal_sha256,
            allow_unanchored_key_file=bool(args.allow_unanchored_key_file),
        )
        forbidden = _normalize_forbidden_signers(args.forbidden_signer)
        explicit_now_dt = _coerce_now_utc(args.now_utc) if args.now_utc is not None else None
        transport = UnixSocketAdvisorTransport(
            Path(args.socket),
            require_dir_mode_0700=not bool(args.allow_non_0700_dir),
        )
        client = AdvisorSlotClient(
            transport,
            registry,
            timeout_seconds=args.timeout,
            max_response_bytes=args.max_response_bytes,
        )
    except (ValueError, AdvisorSlotError, _TUF.TufReleaseError, OSError) as exc:
        print(f"advisor-slot: ERROR: {exc}", file=sys.stderr)
        return 2

    verdict = client.consult(
        offer,
        now_utc=explicit_now_dt,
        caller_asserted_restrictive_revocation=bool(args.caller_asserted_restrictive_revocation),
        forbidden_signers=forbidden,
    )
    print(json.dumps(verdict.to_dict(), sort_keys=True, indent=2))
    return CLI_EXIT_CODES[verdict.decision]


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="advisor_slot.py",
        description=(
            "Stage 16 consented-tier admission webhook & advisor slot adapter (§11, D39, DC-5, D42). "
            "Exit codes: 0=accept, 1=deny, 2=setup/input error, 3=reject, 4=withdraw, "
            "5=revocation_permitted (unverified caller-asserted D42 handoff; executor must recompute)."
        ),
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_verify = sub.add_parser(
        "verify-response",
        help="Verify a signed DC-5 advisor response JSON file against an admission offer and enrolled keys.",
    )
    p_verify.add_argument("--offer", required=True, help="Path to canonical admission offer JSON")
    p_verify.add_argument("--response", required=True, help="Path to signed advisor response JSON")
    p_verify.add_argument("--keys", required=True, help="Path to baseline goal file or key registry JSON")
    p_verify.add_argument(
        "--keys-from-goal-file",
        action="store_true",
        help="Load enrolled covered-signer keys from applied baseline goal file (digest-bound to offer)",
    )
    p_verify.add_argument(
        "--allow-unanchored-key-file",
        action="store_true",
        help="Allow flat JSON --keys registry not bound to offer.baseline_goal_sha256 (testing only)",
    )
    p_verify.add_argument(
        "--forbidden-signer",
        action="append",
        default=[],
        help="Canonical ed25519:... key ID forbidden from signing advisor responses (e.g. proposer/release key; repeatable)",
    )
    p_verify.add_argument(
        "--now-utc",
        default=None,
        help="Explicit UTC timestamp YYYY-MM-DDTHH:MM:SSZ (defaults to current UTC clock)",
    )
    p_verify.add_argument(
        "--require-briefing",
        action="store_true",
        help="Require briefing_sha256 to be present in both offer and signed response",
    )
    p_verify.add_argument(
        "--caller-asserted-restrictive-revocation",
        action="store_true",
        help="Caller asserts D42 restrictive revocation-only update (unverified; tendcf-validate MUST recompute)",
    )
    p_verify.add_argument(
        "--max-response-bytes",
        type=int,
        default=DEFAULT_MAX_RESPONSE_BYTES,
        help=f"Maximum response payload bytes (default {DEFAULT_MAX_RESPONSE_BYTES})",
    )
    p_verify.set_defaults(func=_cmd_verify_response)

    p_sock = sub.add_parser(
        "consult-socket",
        help="Send a canonical admission offer to a local Unix domain socket advisor and verify its response.",
    )
    p_sock.add_argument("--socket", required=True, help="Absolute path to local advisor Unix socket")
    p_sock.add_argument("--offer", required=True, help="Path to canonical admission offer JSON")
    p_sock.add_argument("--keys", required=True, help="Path to baseline goal file or key registry JSON")
    p_sock.add_argument(
        "--keys-from-goal-file",
        action="store_true",
        help="Load enrolled covered-signer keys from applied baseline goal file (digest-bound to offer)",
    )
    p_sock.add_argument(
        "--allow-unanchored-key-file",
        action="store_true",
        help="Allow flat JSON --keys registry not bound to offer.baseline_goal_sha256 (testing only)",
    )
    p_sock.add_argument(
        "--forbidden-signer",
        action="append",
        default=[],
        help="Canonical ed25519:... key ID forbidden from signing advisor responses (e.g. proposer/release key; repeatable)",
    )
    p_sock.add_argument(
        "--timeout",
        type=float,
        default=DEFAULT_TIMEOUT_SECONDS,
        help=f"Wall-clock timeout in seconds (default {DEFAULT_TIMEOUT_SECONDS})",
    )
    p_sock.add_argument(
        "--max-response-bytes",
        type=int,
        default=DEFAULT_MAX_RESPONSE_BYTES,
        help=f"Maximum response payload bytes (default {DEFAULT_MAX_RESPONSE_BYTES})",
    )
    p_sock.add_argument(
        "--now-utc",
        default=None,
        help="Explicit UTC timestamp YYYY-MM-DDTHH:MM:SSZ (defaults to current UTC clock)",
    )
    p_sock.add_argument(
        "--require-briefing",
        action="store_true",
        help="Require briefing_sha256 to be present in both offer and signed response",
    )
    p_sock.add_argument(
        "--caller-asserted-restrictive-revocation",
        action="store_true",
        help="Caller asserts D42 restrictive revocation-only update (unverified; tendcf-validate MUST recompute)",
    )
    p_sock.add_argument(
        "--allow-non-0700-dir",
        action="store_true",
        help="Relax exact 0o700 check on parent dir (still forbids group/other access bits)",
    )
    p_sock.set_defaults(func=_cmd_consult_socket)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    sys.exit(main())
