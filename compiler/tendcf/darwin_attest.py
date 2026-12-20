"""Stage 10 nix-darwin Slice 4 isolated builder attestation and activation receipt verifier.

Public-input verification ONLY (no private-key signing code lives in production
compiler modules; test fixtures use ``tests/approval/_ed25519_test_signer.py``).

Enforces the Slice 4 trust-design contract in
``docs/architecture/nix-darwin-slice4-attestation.md``:

* Canonical RFC 8785 JCS domain-separated Ed25519 signature verification via
  ``tendcf.ed25519_verify`` (strict RFC 8032: ``0 <= S < L``, canonical
  non-small-order ``A`` and ``R``, cofactorless ``[S]B == R + [k]A``).
* Strict JSON parsing rejecting duplicate keys, ``NaN``/``Infinity``, unknown
  fields, floats/booleans where exact integers are required, non-NFC Unicode,
  control characters, and malformed UTC timestamps.
* Binding against an enrolled trusted builder keyring and an expected Slice 2
  ``darwin_target.py`` preview/plan (or explicit ``ExpectedBinding``).
* Hard fail-closed enforcement of D3 (``cf_execd_enabled=False``), D1
  (``root_reevaluation_allowed=False``), and the Homebrew cask exclusion
  boundary (``casks_excluded_from_closure=True``; unattested casks are never
  elevated to attested status).
* Post-activation receipt evaluation (``activated`` | ``interrupted`` |
  ``rolled_back`` | ``refused``) that refuses to certify success unless the
  generation ID, activated store path, closure NAR digest, and post-check
  managed-state verdict (``clean``) all match the verified attestation.

Local format counters (``ATTESTATION_VERSION``, ``RECEIPT_VERSION``,
``KEYRING_VERSION``) are compiler/CLI contract versions, NOT ``schema_version``
bumps under ``schema/``.
"""

from __future__ import annotations

import argparse
import contextvars
import datetime
import hashlib
import hmac
import json
import math
import re
import sys
import unicodedata
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import rfc8785

from .darwin_target import (
    CASK_RE,
    CONFIGURATION_RE,
    HOMEBREW_CLEANUP_INERT,
    MAX_ITEMS,
    MAX_JSON_BYTES,
    PLAN_FORMAT,
    SHA256_RE,
    SYSTEMS,
    TARGET_ID_RE,
    DarwinTargetError,
    canonical_bytes,
    read_file_bytes,
    typed_value,
)
from .ed25519_verify import (
    Ed25519VerificationError,
    parse_ed25519_public_key,
    parse_ed25519_signature,
    signing_payload_jcs_bytes,
    verify_ed25519_raw,
)

ATTESTATION_VERSION = 1
RECEIPT_VERSION = 1
KEYRING_VERSION = 1

ATTESTATION_KIND = "tendcf.darwin-builder-closure-attestation"
RECEIPT_KIND = "tendcf.darwin-activation-receipt"
ATTESTATION_DOMAIN_PREFIX = b"tendcf.darwin-builder-attestation.v1\n"

MAX_ATTESTATION_BYTES = 256 * 1024
MAX_RECEIPT_BYTES = 256 * 1024
MAX_KEYRING_BYTES = 64 * 1024
MAX_PLAN_BYTES = MAX_JSON_BYTES
MAX_JSON_DEPTH = 16
MAX_CLOSURE_PATH_COUNT = 1_000_000
MAX_BUILDERS = 64
MAX_KEYS_PER_BUILDER = 16
MAX_RESIDUAL_NOTES = 64
MAX_NOTE_CHARS = 256
MAX_REFUSAL_REASON_CHARS = 256
DEFAULT_MAX_ATTESTATION_TTL_SECONDS = 7 * 86400
DEFAULT_MAX_CLOCK_FUTURE_SKEW_SECONDS = 60

BUILDER_ID_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,62}\Z")
# Nix base32 alphabet excludes e, o, u, t; store path is single component under /nix/store/.
DARWIN_STORE_PATH_RE = re.compile(
    r"^/nix/store/[0-9a-df-np-sv-z]{32}-darwin-system(?:-[A-Za-z0-9][A-Za-z0-9._+-]{0,127})?\Z"
)
_RFC3339_UTC_RE = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z\Z")

RECEIPT_STATUSES = ("activated", "interrupted", "rolled_back", "refused")
MANAGED_STATE_VERDICTS = ("clean", "drifted", "unverified")
INTERRUPTION_STAGES = (
    "profile-updated-pre-activation",
    "mid-activation",
    "post-check-failed",
)

_ATTESTATION_TOP_KEYS = frozenset(
    {
        "attestation_kind",
        "attestation_version",
        "sig_alg",
        "builder_id",
        "builder_key_id",
        "issued_utc",
        "expires_utc",
        "host_id",
        "system_arch",
        "darwin_configuration_attr",
        "flake_tree_sha256",
        "flake_lock_sha256",
        "evaluation_sha256",
        "darwin_system_store_path",
        "closure_nar_sha256",
        "closure_path_count",
        "cf_execd_enabled",
        "root_reevaluation_allowed",
        "homebrew_boundary",
        "signature",
    }
)
_HOMEBREW_BOUNDARY_KEYS = frozenset({"casks_excluded_from_closure", "unattested_casks"})
_HOMEBREW_ELEVATION_HINTS = ("attested", "elevat", "include", "closure", "verified")

_RECEIPT_REQUIRED_KEYS = frozenset(
    {
        "receipt_kind",
        "receipt_version",
        "status",
        "host_id",
        "system_arch",
        "darwin_configuration_attr",
        "attestation_sha256",
        "recorded_utc",
        "build_succeeded",
        "cf_execd_enabled",
        "root_reevaluation_performed",
        "profile_generation_id",
        "previous_generation_id",
        "repeat_activation",
        "activated_store_path",
        "observed_closure_nar_sha256",
        "managed_state_verdict",
        "homebrew_casks_attested",
    }
)
_RECEIPT_OPTIONAL_KEYS = frozenset({"rollback", "interruption_stage", "refusal_reason"})
_ROLLBACK_REQUIRED_KEYS = frozenset(
    {
        "target_generation_id",
        "failed_generation_id",
        "target_store_path",
        "target_closure_nar_sha256",
    }
)
_ROLLBACK_OPTIONAL_KEYS = frozenset({"residual_notes"})


class DarwinAttestationError(ValueError):
    """Fail-closed Slice 4 builder attestation, keyring, or receipt parsing/verification error."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"[{code}] {message}")
        self.code = code
        self.message = message


@dataclass(frozen=True)
class AttestationDiagnostic:
    code: str
    message: str

    def to_dict(self) -> dict[str, str]:
        return {"code": self.code, "message": self.message}


@dataclass(frozen=True)
class HomebrewBoundary:
    casks_excluded_from_closure: bool
    unattested_casks: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "casks_excluded_from_closure": self.casks_excluded_from_closure,
            "unattested_casks": list(self.unattested_casks),
        }


@dataclass(frozen=True)
class BuilderClosureAttestation:
    attestation_kind: str
    attestation_version: int
    sig_alg: str
    builder_id: str
    builder_key_id: str
    issued_utc: str
    expires_utc: str
    host_id: str
    system_arch: str
    darwin_configuration_attr: str
    flake_tree_sha256: str
    flake_lock_sha256: str
    evaluation_sha256: str
    darwin_system_store_path: str
    closure_nar_sha256: str
    closure_path_count: int
    cf_execd_enabled: bool
    root_reevaluation_allowed: bool
    homebrew_boundary: HomebrewBoundary
    signature: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "attestation_kind": self.attestation_kind,
            "attestation_version": self.attestation_version,
            "sig_alg": self.sig_alg,
            "builder_id": self.builder_id,
            "builder_key_id": self.builder_key_id,
            "issued_utc": self.issued_utc,
            "expires_utc": self.expires_utc,
            "host_id": self.host_id,
            "system_arch": self.system_arch,
            "darwin_configuration_attr": self.darwin_configuration_attr,
            "flake_tree_sha256": self.flake_tree_sha256,
            "flake_lock_sha256": self.flake_lock_sha256,
            "evaluation_sha256": self.evaluation_sha256,
            "darwin_system_store_path": self.darwin_system_store_path,
            "closure_nar_sha256": self.closure_nar_sha256,
            "closure_path_count": self.closure_path_count,
            "cf_execd_enabled": self.cf_execd_enabled,
            "root_reevaluation_allowed": self.root_reevaluation_allowed,
            "homebrew_boundary": self.homebrew_boundary.to_dict(),
            "signature": self.signature,
        }


@dataclass(frozen=True)
class ExpectedBinding:
    """Explicit expected target/flake/closure parameters when verifying an attestation.

    Note (F2): Standalone ``ExpectedBinding`` without a Slice 2 ``expected_plan`` is
    non-approval-grade because it does not carry the Slice 2 ``launchd_ownership == "checked"``
    single-writer check.
    """

    host_id: str
    system_arch: str
    darwin_configuration_attr: str
    flake_tree_sha256: str
    flake_lock_sha256: str
    evaluation_sha256: str | None = None
    darwin_system_store_path: str | None = None
    closure_nar_sha256: str | None = None
    unattested_casks: tuple[str, ...] | None = None


_VERIFIED_TOKEN = object()
_ALLOW_VERIFIED_CONSTRUCTION: contextvars.ContextVar[bool] = contextvars.ContextVar(
    "_tendcf_allow_verified_attestation_construction", default=False
)


@dataclass(frozen=True)
class VerifiedAttestation:
    """Proof-carrying wrapper returned ONLY after ``verify_builder_attestation`` succeeds."""

    attestation: BuilderClosureAttestation
    attestation_sha256: str
    verified_at_utc: str
    plan_binding_sha256: str | None = None
    _token: object = field(default=None, init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        if not _ALLOW_VERIFIED_CONSTRUCTION.get():
            raise DarwinAttestationError(
                "attestation-unverified",
                "VerifiedAttestation can only be constructed by verify_builder_attestation",
            )
        object.__setattr__(self, "_token", _VERIFIED_TOKEN)

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": "verified",
            "attestation_version": self.attestation.attestation_version,
            "attestation_kind": self.attestation.attestation_kind,
            "attestation_sha256": self.attestation_sha256,
            "verified_at_utc": self.verified_at_utc,
            "plan_binding_sha256": self.plan_binding_sha256,
            "builder_id": self.attestation.builder_id,
            "builder_key_id": self.attestation.builder_key_id,
            "host_id": self.attestation.host_id,
            "system_arch": self.attestation.system_arch,
            "darwin_configuration_attr": self.attestation.darwin_configuration_attr,
            "flake_tree_sha256": self.attestation.flake_tree_sha256,
            "flake_lock_sha256": self.attestation.flake_lock_sha256,
            "evaluation_sha256": self.attestation.evaluation_sha256,
            "darwin_system_store_path": self.attestation.darwin_system_store_path,
            "closure_nar_sha256": self.attestation.closure_nar_sha256,
            "closure_path_count": self.attestation.closure_path_count,
            "cf_execd_enabled": self.attestation.cf_execd_enabled,
            "root_reevaluation_allowed": self.attestation.root_reevaluation_allowed,
            "homebrew_boundary": self.attestation.homebrew_boundary.to_dict(),
        }


@dataclass(frozen=True)
class RollbackEvidence:
    target_generation_id: int
    failed_generation_id: int
    target_store_path: str
    target_closure_nar_sha256: str
    residual_notes: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "target_generation_id": self.target_generation_id,
            "failed_generation_id": self.failed_generation_id,
            "target_store_path": self.target_store_path,
            "target_closure_nar_sha256": self.target_closure_nar_sha256,
        }
        if self.residual_notes:
            out["residual_notes"] = list(self.residual_notes)
        return out


@dataclass(frozen=True)
class ActivationReceipt:
    receipt_kind: str
    receipt_version: int
    status: str
    host_id: str
    system_arch: str
    darwin_configuration_attr: str
    attestation_sha256: str
    recorded_utc: str
    build_succeeded: bool
    cf_execd_enabled: bool
    root_reevaluation_performed: bool
    profile_generation_id: int | None
    previous_generation_id: int
    repeat_activation: bool
    activated_store_path: str | None
    observed_closure_nar_sha256: str | None
    managed_state_verdict: str
    homebrew_casks_attested: bool
    rollback: RollbackEvidence | None = None
    interruption_stage: str | None = None
    refusal_reason: str | None = None


@dataclass(frozen=True)
class ReceiptEvaluation:
    """Outcome of verifying a post-activation receipt against a ``VerifiedAttestation``."""

    status: str
    certified_success: bool
    rollback_verified: bool
    requires_recovery: bool
    profile_ahead_of_live_state: bool
    host_id: str
    attestation_sha256: str
    profile_generation_id: int | None
    previous_generation_id: int
    activated_store_path: str | None
    observed_closure_nar_sha256: str | None
    managed_state_verdict: str
    repeat_activation: bool
    interruption_stage: str | None = None
    refusal_reason: str | None = None
    rollback: RollbackEvidence | None = None
    diagnostics: tuple[AttestationDiagnostic, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "receipt_version": RECEIPT_VERSION,
            "status": self.status,
            "certified_success": self.certified_success,
            "rollback_verified": self.rollback_verified,
            "requires_recovery": self.requires_recovery,
            "profile_ahead_of_live_state": self.profile_ahead_of_live_state,
            "host_id": self.host_id,
            "attestation_sha256": self.attestation_sha256,
            "profile_generation_id": self.profile_generation_id,
            "previous_generation_id": self.previous_generation_id,
            "activated_store_path": self.activated_store_path,
            "observed_closure_nar_sha256": self.observed_closure_nar_sha256,
            "managed_state_verdict": self.managed_state_verdict,
            "repeat_activation": self.repeat_activation,
            "diagnostics": [d.to_dict() for d in self.diagnostics],
        }
        if self.interruption_stage is not None:
            out["interruption_stage"] = self.interruption_stage
        if self.refusal_reason is not None:
            out["refusal_reason"] = self.refusal_reason
        if self.rollback is not None:
            out["rollback"] = self.rollback.to_dict()
        return out


# --------------------------------------------------------------------------- #
# strict JSON & primitive validation


def _reject_constant(token: str) -> Any:
    raise DarwinAttestationError("json-malformed", f"non-finite JSON constant {token!r} is refused")


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise DarwinAttestationError("json-duplicate-key", f"duplicate JSON key {key!r} is refused")
        out[key] = value
    return out


def _check_json_structure(value: Any, *, depth: int, label: str) -> None:
    if depth > MAX_JSON_DEPTH:
        raise DarwinAttestationError("json-depth-exceeded", f"{label}: JSON nesting exceeds {MAX_JSON_DEPTH}")
    if isinstance(value, str):
        try:
            value.encode("utf-8")
        except UnicodeEncodeError as exc:
            raise DarwinAttestationError("json-malformed", f"{label}: invalid Unicode scalar: {exc}") from exc
        if unicodedata.normalize("NFC", value) != value:
            raise DarwinAttestationError("json-non-nfc", f"{label}: non-NFC Unicode string is refused")
        if any(unicodedata.category(ch).startswith("C") for ch in value):
            raise DarwinAttestationError("json-control-char", f"{label}: control characters in strings are refused")
        return
    if isinstance(value, dict):
        for k, v in value.items():
            if not isinstance(k, str):
                raise DarwinAttestationError("json-malformed", f"{label}: non-string object key")
            _check_json_structure(k, depth=depth + 1, label=label)
            _check_json_structure(v, depth=depth + 1, label=label)
        return
    if isinstance(value, float):
        if not math.isfinite(value):
            raise DarwinAttestationError("json-malformed", f"{label}: non-finite float {value!r} is refused")
        return
    if isinstance(value, list):
        for item in value:
            _check_json_structure(item, depth=depth + 1, label=label)


def parse_strict_json_object(
    raw: bytes | Mapping[str, Any],
    *,
    label: str,
    max_bytes: int = MAX_ATTESTATION_BYTES,
) -> dict[str, Any]:
    """Strict UTF-8 JSON object parser: no BOM, no NUL, no duplicate keys, no NaN/Infinity, NFC only."""
    if isinstance(raw, Mapping):
        doc = dict(raw)
        _check_json_structure(doc, depth=0, label=label)
        return doc
    if not isinstance(raw, (bytes, bytearray)):
        raise DarwinAttestationError("json-malformed", f"{label}: expected JSON bytes or mapping")
    raw_b = bytes(raw)
    if len(raw_b) > max_bytes:
        raise DarwinAttestationError("json-too-large", f"{label}: size {len(raw_b)} exceeds {max_bytes} bytes")
    if raw_b.startswith(b"\xef\xbb\xbf"):
        raise DarwinAttestationError("json-malformed", f"{label}: UTF-8 BOM is refused")
    if b"\x00" in raw_b:
        raise DarwinAttestationError("json-control-char", f"{label}: NUL byte is refused")
    try:
        text = raw_b.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise DarwinAttestationError("json-malformed", f"{label}: invalid UTF-8: {exc}") from exc
    try:
        parsed = json.loads(
            text,
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=_reject_constant,
        )
    except DarwinAttestationError:
        raise
    except (ValueError, RecursionError) as exc:
        raise DarwinAttestationError("json-malformed", f"{label}: invalid JSON: {exc}") from exc
    if not isinstance(parsed, dict):
        raise DarwinAttestationError("json-malformed", f"{label}: root must be a JSON object")
    _check_json_structure(parsed, depth=0, label=label)
    return parsed


def _require_exact_int(value: Any, *, field: str, minimum: int, maximum: int) -> int:
    if type(value) is not int:
        raise DarwinAttestationError("field-type-error", f"{field} must be an exact integer, got {type(value).__name__}")
    if value < minimum or value > maximum:
        raise DarwinAttestationError(
            "field-range-error", f"{field} must be between {minimum} and {maximum}, got {value}"
        )
    return value


def _require_exact_bool(value: Any, *, field: str) -> bool:
    if type(value) is not bool:
        raise DarwinAttestationError("field-type-error", f"{field} must be a boolean, got {type(value).__name__}")
    return value


def _require_pattern(value: Any, pattern: re.Pattern[str], *, field: str, code: str = "field-invalid") -> str:
    if type(value) is not str or not pattern.match(value):
        raise DarwinAttestationError(code, f"{field} has invalid value {value!r}")
    return value


def validate_darwin_store_path(value: Any, *, field: str = "darwin_system_store_path") -> str:
    """Strictly validate ``/nix/store/<32-nixbase32>-darwin-system[-<label>]`` with zero traversal/control chars."""
    if type(value) is not str:
        raise DarwinAttestationError("store-path-invalid", f"{field} must be a string")
    if ".." in value or any(ch.isspace() for ch in value) or not value.isascii():
        raise DarwinAttestationError(
            "store-path-invalid", f"{field} contains forbidden traversal, whitespace, or non-ASCII characters"
        )
    if not DARWIN_STORE_PATH_RE.match(value):
        raise DarwinAttestationError(
            "store-path-invalid",
            f"{field} must match strict /nix/store/<32-nixbase32>-darwin-system[-<label>] format, got {value!r}",
        )
    return value


def _parse_utc_timestamp(value: Any, *, field: str) -> datetime.datetime:
    if type(value) is not str or not _RFC3339_UTC_RE.match(value):
        raise DarwinAttestationError("timestamp-invalid", f"{field}: expected RFC 3339 UTC YYYY-MM-DDTHH:MM:SSZ")
    try:
        return datetime.datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=datetime.timezone.utc)
    except ValueError as exc:
        raise DarwinAttestationError("timestamp-invalid", f"{field}: invalid calendar date {value!r}: {exc}") from exc


def _normalize_now_utc(now_utc: datetime.datetime | str) -> datetime.datetime:
    if isinstance(now_utc, str):
        return _parse_utc_timestamp(now_utc, field="now_utc")
    if isinstance(now_utc, datetime.datetime):
        if now_utc.tzinfo is None or now_utc.utcoffset() is None:
            raise DarwinAttestationError("timestamp-invalid", "now_utc must be timezone-aware UTC")
        return now_utc.astimezone(datetime.timezone.utc)
    raise DarwinAttestationError("timestamp-invalid", "now_utc must be a timezone-aware datetime or RFC 3339 UTC string")


def _ct_equal_ascii(left: str, right: str) -> bool:
    if not (left.isascii() and right.isascii()):
        return False
    return hmac.compare_digest(left.encode("ascii"), right.encode("ascii"))


# --------------------------------------------------------------------------- #
# domain-separated canonical signing payload & keyring


def attestation_signing_payload(doc: Mapping[str, Any]) -> bytes:
    """Return the exact domain-separated RFC 8785 JCS bytes signed by an isolated builder.

    Format: ``b"tendcf.darwin-builder-attestation.v1\\n" || RFC8785_JCS(doc_without_signature)``.
    """
    if not isinstance(doc, Mapping):
        raise DarwinAttestationError("attestation-malformed", "attestation document must be a mapping")
    try:
        jcs = signing_payload_jcs_bytes(doc)
    except Ed25519VerificationError as exc:
        raise DarwinAttestationError("attestation-malformed", str(exc)) from exc
    return ATTESTATION_DOMAIN_PREFIX + jcs


def canonical_attestation_sha256(doc: Mapping[str, Any]) -> str:
    """Return SHA-256 hex digest of canonical RFC 8785 JCS bytes of a full signed attestation."""
    try:
        return hashlib.sha256(rfc8785.dumps(dict(doc))).hexdigest()
    except Exception as exc:  # noqa: BLE001
        raise DarwinAttestationError("attestation-malformed", f"cannot canonicalize attestation: {exc}") from exc


def normalize_trusted_builder_keys(
    trusted_builder_keys: Mapping[str, str | Sequence[str]],
) -> dict[str, tuple[str, ...]]:
    """Validate and normalize a ``builder_id -> key_id(s)`` keyring fail-closed."""
    if not isinstance(trusted_builder_keys, Mapping) or not trusted_builder_keys:
        raise DarwinAttestationError("keyring-empty", "trusted_builder_keys must enroll at least one builder")
    if len(trusted_builder_keys) > MAX_BUILDERS:
        raise DarwinAttestationError("keyring-malformed", f"trusted_builder_keys exceeds {MAX_BUILDERS} builders")

    out: dict[str, tuple[str, ...]] = {}
    global_seen: dict[str, str] = {}
    for builder_id, raw_keys in trusted_builder_keys.items():
        _require_pattern(builder_id, BUILDER_ID_RE, field="keyring.builder_id", code="keyring-malformed")
        if isinstance(raw_keys, str):
            key_list: list[Any] = [raw_keys]
        elif isinstance(raw_keys, Sequence) and not isinstance(raw_keys, (bytes, bytearray)):
            key_list = list(raw_keys)
        else:
            raise DarwinAttestationError(
                "keyring-malformed", f"builder {builder_id!r} keys must be a key string or sequence of key strings"
            )
        if not key_list or len(key_list) > MAX_KEYS_PER_BUILDER:
            raise DarwinAttestationError(
                "keyring-malformed",
                f"builder {builder_id!r} must have between 1 and {MAX_KEYS_PER_BUILDER} enrolled keys",
            )
        seen: set[str] = set()
        validated: list[str] = []
        for key_id in key_list:
            try:
                parse_ed25519_public_key(key_id, label=f"keyring[{builder_id}]")
            except Ed25519VerificationError as exc:
                raise DarwinAttestationError("keyring-malformed", str(exc)) from exc
            assert isinstance(key_id, str)
            if key_id in seen:
                raise DarwinAttestationError(
                    "keyring-malformed", f"builder {builder_id!r} lists duplicate key {key_id!r}"
                )
            if key_id in global_seen:
                raise DarwinAttestationError(
                    "keyring-duplicate-key",
                    f"key {key_id!r} is enrolled under multiple builders ({global_seen[key_id]!r} and {builder_id!r})",
                )
            seen.add(key_id)
            global_seen[key_id] = builder_id
            validated.append(key_id)
        out[builder_id] = tuple(validated)
    return out


def parse_builder_keyring(raw: bytes | Mapping[str, Any]) -> dict[str, tuple[str, ...]]:
    """Parse a strict JSON builder keyring document (``keyring_version == 1``)."""
    doc = parse_strict_json_object(raw, label="builder keyring", max_bytes=MAX_KEYRING_BYTES)
    required = {"keyring_version", "builders"}
    if set(doc.keys()) != required:
        raise DarwinAttestationError(
            "keyring-malformed",
            f"builder keyring must have exact keys {sorted(required)}, got {sorted(doc.keys())}",
        )
    version = _require_exact_int(doc["keyring_version"], field="keyring_version", minimum=1, maximum=KEYRING_VERSION)
    if version != KEYRING_VERSION:
        raise DarwinAttestationError("keyring-malformed", f"unsupported keyring_version {version}")
    builders = doc["builders"]
    if not isinstance(builders, dict):
        raise DarwinAttestationError("keyring-malformed", "keyring.builders must be a JSON object")
    return normalize_trusted_builder_keys(builders)


# --------------------------------------------------------------------------- #
# attestation parsing & verification


def _parse_homebrew_boundary(raw_hb: Any) -> HomebrewBoundary:
    if not isinstance(raw_hb, dict):
        raise DarwinAttestationError("attestation-malformed", "homebrew_boundary must be a JSON object")
    extra = sorted(set(raw_hb.keys()) - _HOMEBREW_BOUNDARY_KEYS)
    if extra:
        for key in extra:
            lowered = key.lower()
            if any(hint in lowered for hint in _HOMEBREW_ELEVATION_HINTS):
                raise DarwinAttestationError(
                    "homebrew-cask-elevation-refused",
                    f"homebrew_boundary contains forbidden cask-elevation key {key!r}; "
                    "Homebrew casks can never be elevated to attested closure status",
                )
        raise DarwinAttestationError(
            "attestation-malformed", f"homebrew_boundary has unexpected keys: {', '.join(extra)}"
        )
    missing = sorted(_HOMEBREW_BOUNDARY_KEYS - set(raw_hb.keys()))
    if missing:
        raise DarwinAttestationError(
            "attestation-malformed", f"homebrew_boundary missing required keys: {', '.join(missing)}"
        )
    excluded = _require_exact_bool(
        raw_hb["casks_excluded_from_closure"], field="homebrew_boundary.casks_excluded_from_closure"
    )
    if excluded is not True:
        raise DarwinAttestationError(
            "homebrew-cask-elevation-refused",
            "homebrew_boundary.casks_excluded_from_closure must be true; "
            "Homebrew casks are unattested and never part of the attested Nix closure",
        )
    raw_casks = raw_hb["unattested_casks"]
    if not isinstance(raw_casks, list):
        raise DarwinAttestationError("attestation-malformed", "homebrew_boundary.unattested_casks must be a list")
    if len(raw_casks) > MAX_ITEMS["homebrew.casks"]:
        raise DarwinAttestationError(
            "attestation-malformed",
            f"homebrew_boundary.unattested_casks exceeds {MAX_ITEMS['homebrew.casks']} entries",
        )
    casks: list[str] = []
    seen: set[str] = set()
    for entry in raw_casks:
        token = _require_pattern(entry, CASK_RE, field="homebrew_boundary.unattested_casks[]")
        if token in seen:
            raise DarwinAttestationError(
                "attestation-malformed", f"homebrew_boundary.unattested_casks contains duplicate cask {token!r}"
            )
        seen.add(token)
        casks.append(token)
    if casks != sorted(casks):
        raise DarwinAttestationError(
            "attestation-malformed", "homebrew_boundary.unattested_casks must be strictly sorted"
        )
    return HomebrewBoundary(casks_excluded_from_closure=True, unattested_casks=tuple(casks))


def parse_builder_attestation(raw: bytes | Mapping[str, Any]) -> tuple[BuilderClosureAttestation, dict[str, Any]]:
    """Strictly parse and structurally validate a ``BuilderClosureAttestation`` (without signature check)."""
    doc = parse_strict_json_object(raw, label="builder attestation", max_bytes=MAX_ATTESTATION_BYTES)

    # Check domain kind first so cross-domain payloads are reported with a specific code.
    kind = doc.get("attestation_kind")
    if type(kind) is not str or not _ct_equal_ascii(kind, ATTESTATION_KIND):
        raise DarwinAttestationError(
            "cross-domain-payload",
            f"attestation_kind {kind!r} does not match expected {ATTESTATION_KIND!r}",
        )

    missing = sorted(_ATTESTATION_TOP_KEYS - set(doc.keys()))
    if missing:
        raise DarwinAttestationError(
            "attestation-malformed", f"attestation missing required keys: {', '.join(missing)}"
        )
    extra = sorted(set(doc.keys()) - _ATTESTATION_TOP_KEYS)
    if extra:
        raise DarwinAttestationError(
            "attestation-malformed", f"attestation has unexpected keys: {', '.join(extra)}"
        )

    version = _require_exact_int(
        doc["attestation_version"],
        field="attestation_version",
        minimum=ATTESTATION_VERSION,
        maximum=ATTESTATION_VERSION,
    )
    sig_alg = doc["sig_alg"]
    if sig_alg != "ed25519":
        raise DarwinAttestationError("unsupported-sig-alg", f"sig_alg must be 'ed25519', got {sig_alg!r}")

    builder_id = _require_pattern(doc["builder_id"], BUILDER_ID_RE, field="builder_id")
    builder_key_id = doc["builder_key_id"]
    try:
        parse_ed25519_public_key(builder_key_id, label="builder_key_id")
    except Ed25519VerificationError as exc:
        raise DarwinAttestationError("signature-invalid", str(exc)) from exc
    assert isinstance(builder_key_id, str)

    issued_utc = doc["issued_utc"]
    expires_utc = doc["expires_utc"]
    _parse_utc_timestamp(issued_utc, field="issued_utc")
    _parse_utc_timestamp(expires_utc, field="expires_utc")

    host_id = _require_pattern(doc["host_id"], TARGET_ID_RE, field="host_id")
    system_arch = doc["system_arch"]
    if type(system_arch) is not str or system_arch not in SYSTEMS:
        raise DarwinAttestationError("system-arch-invalid", f"system_arch must be one of {list(SYSTEMS)}")
    darwin_configuration_attr = _require_pattern(
        doc["darwin_configuration_attr"], CONFIGURATION_RE, field="darwin_configuration_attr"
    )
    flake_tree_sha256 = _require_pattern(doc["flake_tree_sha256"], SHA256_RE, field="flake_tree_sha256")
    flake_lock_sha256 = _require_pattern(doc["flake_lock_sha256"], SHA256_RE, field="flake_lock_sha256")
    evaluation_sha256 = _require_pattern(doc["evaluation_sha256"], SHA256_RE, field="evaluation_sha256")
    darwin_system_store_path = validate_darwin_store_path(doc["darwin_system_store_path"])
    closure_nar_sha256 = _require_pattern(doc["closure_nar_sha256"], SHA256_RE, field="closure_nar_sha256")
    closure_path_count = _require_exact_int(
        doc["closure_path_count"], field="closure_path_count", minimum=1, maximum=MAX_CLOSURE_PATH_COUNT
    )

    cf_execd_enabled = _require_exact_bool(doc["cf_execd_enabled"], field="cf_execd_enabled")
    if cf_execd_enabled is not False:
        raise DarwinAttestationError(
            "cf-execd-violation",
            "cf_execd_enabled must be false under the Darwin-only D3/D1 exception (cf-execd stays OFF)",
        )
    root_reevaluation_allowed = _require_exact_bool(
        doc["root_reevaluation_allowed"], field="root_reevaluation_allowed"
    )
    if root_reevaluation_allowed is not False:
        raise DarwinAttestationError(
            "root-reevaluation-violation",
            "root_reevaluation_allowed must be false; target Mac must activate exact closure without root flake eval",
        )

    homebrew_boundary = _parse_homebrew_boundary(doc["homebrew_boundary"])

    signature = doc["signature"]
    try:
        parse_ed25519_signature(signature, label="attestation signature")
    except Ed25519VerificationError as exc:
        raise DarwinAttestationError("signature-invalid", str(exc)) from exc
    assert isinstance(signature, str)

    att = BuilderClosureAttestation(
        attestation_kind=kind,
        attestation_version=version,
        sig_alg="ed25519",
        builder_id=builder_id,
        builder_key_id=builder_key_id,
        issued_utc=issued_utc,
        expires_utc=expires_utc,
        host_id=host_id,
        system_arch=system_arch,
        darwin_configuration_attr=darwin_configuration_attr,
        flake_tree_sha256=flake_tree_sha256,
        flake_lock_sha256=flake_lock_sha256,
        evaluation_sha256=evaluation_sha256,
        darwin_system_store_path=darwin_system_store_path,
        closure_nar_sha256=closure_nar_sha256,
        closure_path_count=closure_path_count,
        cf_execd_enabled=False,
        root_reevaluation_allowed=False,
        homebrew_boundary=homebrew_boundary,
        signature=signature,
    )
    return att, doc


def _validate_expected_binding(expected: ExpectedBinding) -> None:
    _require_pattern(expected.host_id, TARGET_ID_RE, field="expected_binding.host_id")
    if expected.system_arch not in SYSTEMS:
        raise DarwinAttestationError(
            "system-arch-invalid", f"expected_binding.system_arch must be one of {list(SYSTEMS)}"
        )
    _require_pattern(
        expected.darwin_configuration_attr, CONFIGURATION_RE, field="expected_binding.darwin_configuration_attr"
    )
    _require_pattern(expected.flake_tree_sha256, SHA256_RE, field="expected_binding.flake_tree_sha256")
    _require_pattern(expected.flake_lock_sha256, SHA256_RE, field="expected_binding.flake_lock_sha256")
    if expected.evaluation_sha256 is not None:
        _require_pattern(expected.evaluation_sha256, SHA256_RE, field="expected_binding.evaluation_sha256")
    if expected.darwin_system_store_path is not None:
        validate_darwin_store_path(expected.darwin_system_store_path, field="expected_binding.darwin_system_store_path")
    if expected.closure_nar_sha256 is not None:
        _require_pattern(expected.closure_nar_sha256, SHA256_RE, field="expected_binding.closure_nar_sha256")
    if expected.unattested_casks is not None:
        for cask in expected.unattested_casks:
            _require_pattern(cask, CASK_RE, field="expected_binding.unattested_casks[]")


def _extract_plan_binding(expected_plan: Mapping[str, Any]) -> tuple[ExpectedBinding, str]:
    if not isinstance(expected_plan, Mapping):
        raise DarwinAttestationError("plan-invalid", "expected_plan must be a mapping")
    if expected_plan.get("plan_format") != PLAN_FORMAT or expected_plan.get("kind") != "tendcf.darwin-target-plan":
        raise DarwinAttestationError("plan-invalid", "expected_plan is not a Slice 2 tendcf.darwin-target-plan v1")
    if expected_plan.get("status") != "preview":
        raise DarwinAttestationError(
            "plan-refused", f"expected_plan status is {expected_plan.get('status')!r}; cannot verify against refused plan"
        )
    # F2 (#262 item 2): Approval-grade plan verification requires single-writer launchd ownership check.
    if expected_plan.get("launchd_ownership") != "checked":
        raise DarwinAttestationError(
            "launchd-ownership-not-checked",
            f"expected_plan launchd_ownership is {expected_plan.get('launchd_ownership')!r}; "
            "'checked' against site launchd-writers is required (2026-12-19 #262 Mode 1 single-writer invariant)",
        )
    binding = expected_plan.get("binding")
    if not isinstance(binding, Mapping):
        raise DarwinAttestationError("plan-invalid", "expected_plan is missing a binding object")
    expected_binding_keys = frozenset(
        {
            "binding_sha256",
            "target_id",
            "system",
            "darwin_configuration",
            "flake_source_tree",
            "flake_lock_sha256",
            "system_closure",
            "evaluation_sha256",
        }
    )
    extra_binding_keys = sorted(set(binding.keys()) - expected_binding_keys)
    if extra_binding_keys:
        raise DarwinAttestationError(
            "plan-invalid", f"expected_plan.binding has unexpected keys: {', '.join(extra_binding_keys)}"
        )
    binding_sha = _require_pattern(binding.get("binding_sha256"), SHA256_RE, field="plan.binding.binding_sha256")
    target_id = _require_pattern(binding.get("target_id"), TARGET_ID_RE, field="plan.binding.target_id")
    system_arch = binding.get("system")
    if type(system_arch) is not str or system_arch not in SYSTEMS:
        raise DarwinAttestationError("system-arch-invalid", f"plan.binding.system must be one of {list(SYSTEMS)}")
    darwin_configuration = _require_pattern(
        binding.get("darwin_configuration"), CONFIGURATION_RE, field="plan.binding.darwin_configuration"
    )
    source_tree = binding.get("flake_source_tree")
    if type(source_tree) is not str or not SHA256_RE.match(source_tree):
        raise DarwinAttestationError(
            "plan-tree-not-sha256",
            "expected_plan.binding.flake_source_tree must be a 64-char SHA-256 Git tree digest for Slice 4 attestation",
        )
    lock_sha = _require_pattern(
        binding.get("flake_lock_sha256"), SHA256_RE, field="plan.binding.flake_lock_sha256"
    )
    system_closure = validate_darwin_store_path(
        binding.get("system_closure"), field="plan.binding.system_closure"
    )
    eval_sha = _require_pattern(
        binding.get("evaluation_sha256"), SHA256_RE, field="plan.binding.evaluation_sha256"
    )

    # F1: Recompute Slice 2 binding_sha256 from the 7 canonical binding fields and fail closed on mismatch!
    recomputed_binding_payload = {
        "target_id": target_id,
        "system": system_arch,
        "darwin_configuration": darwin_configuration,
        "flake_source_tree": source_tree,
        "flake_lock_sha256": lock_sha,
        "system_closure": system_closure,
        "evaluation_sha256": eval_sha,
    }
    recomputed_binding_sha = hashlib.sha256(rfc8785.dumps(recomputed_binding_payload)).hexdigest()
    if not _ct_equal_ascii(binding_sha, recomputed_binding_sha):
        raise DarwinAttestationError(
            "plan-binding-digest-mismatch",
            f"expected_plan.binding.binding_sha256 {binding_sha} does not match recomputed digest "
            f"{recomputed_binding_sha}",
        )

    evaluation = expected_plan.get("evaluation")
    summary = evaluation.get("summary") if isinstance(evaluation, Mapping) else None
    if not isinstance(summary, Mapping):
        raise DarwinAttestationError("plan-invalid", "expected_plan is missing evaluation.summary")
    summary_sha = evaluation.get("summary_sha256")
    if summary_sha is None:
        raise DarwinAttestationError("plan-invalid", "expected_plan.evaluation.summary_sha256 is required")
    _require_pattern(summary_sha, SHA256_RE, field="plan.evaluation.summary_sha256")
    if not _ct_equal_ascii(summary_sha, eval_sha):
        raise DarwinAttestationError(
            "plan-binding-digest-mismatch",
            "expected_plan.evaluation.summary_sha256 does not match plan.binding.evaluation_sha256",
        )

    # L4: Require explicit inert homebrew_on_activation when present (and fail closed if missing/non-inert).
    hb_act = summary.get("homebrew_on_activation")
    if not isinstance(hb_act, Mapping):
        raise DarwinAttestationError(
            "homebrew-activation-not-inert",
            "expected_plan evaluation.summary.homebrew_on_activation must be present with inert settings",
        )
    if (
        hb_act.get("auto_update") is not False
        or hb_act.get("upgrade") is not False
        or hb_act.get("cleanup") != HOMEBREW_CLEANUP_INERT
    ):
        raise DarwinAttestationError(
            "homebrew-activation-not-inert",
            "expected_plan homebrew_on_activation must keep auto_update=false, upgrade=false, cleanup='none'",
        )

    families = summary.get("families")
    raw_casks = families.get("homebrew.casks") if isinstance(families, Mapping) else None
    if not isinstance(raw_casks, list):
        raise DarwinAttestationError("plan-invalid", "expected_plan is missing evaluation.summary.families.homebrew.casks")
    cask_names: list[str] = []
    seen_casks: set[str] = set()
    for item in raw_casks:
        if not isinstance(item, Mapping) or type(item.get("name")) is not str:
            raise DarwinAttestationError("plan-invalid", "expected_plan homebrew.casks entry missing name")
        cname = _require_pattern(item["name"], CASK_RE, field="plan.homebrew.casks[].name")
        if cname in seen_casks:
            raise DarwinAttestationError(
                "plan-duplicate-cask", f"expected_plan homebrew.casks contains duplicate cask {cname!r}"
            )
        seen_casks.add(cname)
        cask_names.append(cname)

    # N2: Recompute evaluation_sha256 from evaluation.summary using Slice 2's typed-v1 digest input
    # so the human-readable summary (launchd.agents, system.defaults, homebrew_on_activation, etc.)
    # is cryptographically authenticated against the builder-signed evaluation_sha256!
    assert isinstance(families, Mapping)
    try:
        typed_families: dict[str, Any] = {}
        for fam_name, fam_items in families.items():
            if not isinstance(fam_name, str) or not isinstance(fam_items, list):
                raise DarwinAttestationError("plan-invalid", "expected_plan evaluation.summary.families entry malformed")
            if fam_name in ("system.defaults", "system.keyboard"):
                typed_list = []
                for item in fam_items:
                    if not isinstance(item, Mapping) or "value" not in item:
                        raise DarwinAttestationError(
                            "plan-invalid", f"expected_plan evaluation.summary.families.{fam_name} entry missing value"
                        )
                    typed_list.append({**item, "value": typed_value(item["value"])})
                typed_families[fam_name] = typed_list
            else:
                typed_families[fam_name] = fam_items
        digest_input = {
            **summary,
            "families": typed_families,
            "value_encoding": "typed-v1",
        }
        recomputed_eval_sha = hashlib.sha256(canonical_bytes(digest_input)).hexdigest()
    except DarwinAttestationError:
        raise
    except Exception as exc:
        raise DarwinAttestationError(
            "plan-evaluation-digest-mismatch",
            f"unable to compute canonical typed-v1 evaluation digest from plan summary: {exc}",
        ) from exc
    if not _ct_equal_ascii(recomputed_eval_sha, eval_sha):
        raise DarwinAttestationError(
            "plan-evaluation-digest-mismatch",
            f"expected_plan evaluation.summary digest {recomputed_eval_sha} does not match "
            f"plan.binding.evaluation_sha256 {eval_sha}",
        )

    expected = ExpectedBinding(
        host_id=target_id,
        system_arch=system_arch,
        darwin_configuration_attr=darwin_configuration,
        flake_tree_sha256=source_tree,
        flake_lock_sha256=lock_sha,
        evaluation_sha256=eval_sha,
        darwin_system_store_path=system_closure,
        unattested_casks=tuple(sorted(cask_names)),
    )
    _validate_expected_binding(expected)
    return expected, recomputed_binding_sha


def _check_binding_match(att: BuilderClosureAttestation, expected: ExpectedBinding) -> None:
    if not _ct_equal_ascii(att.host_id, expected.host_id):
        raise DarwinAttestationError(
            "wrong-host-id",
            f"attestation host_id {att.host_id!r} does not match expected {expected.host_id!r}",
        )
    if not _ct_equal_ascii(att.system_arch, expected.system_arch):
        raise DarwinAttestationError(
            "wrong-system-arch",
            f"attestation system_arch {att.system_arch!r} does not match expected {expected.system_arch!r}",
        )
    if not _ct_equal_ascii(att.darwin_configuration_attr, expected.darwin_configuration_attr):
        raise DarwinAttestationError(
            "wrong-configuration-attr",
            f"attestation darwin_configuration_attr {att.darwin_configuration_attr!r} "
            f"does not match expected {expected.darwin_configuration_attr!r}",
        )
    if not _ct_equal_ascii(att.flake_tree_sha256, expected.flake_tree_sha256):
        raise DarwinAttestationError(
            "flake-tree-mismatch",
            f"attestation flake_tree_sha256 {att.flake_tree_sha256} does not match expected {expected.flake_tree_sha256}",
        )
    if not _ct_equal_ascii(att.flake_lock_sha256, expected.flake_lock_sha256):
        raise DarwinAttestationError(
            "flake-lock-mismatch",
            f"attestation flake_lock_sha256 {att.flake_lock_sha256} does not match expected {expected.flake_lock_sha256}",
        )
    if expected.evaluation_sha256 is not None and not _ct_equal_ascii(
        att.evaluation_sha256, expected.evaluation_sha256
    ):
        raise DarwinAttestationError(
            "evaluation-digest-mismatch",
            f"attestation evaluation_sha256 {att.evaluation_sha256} does not match expected {expected.evaluation_sha256}",
        )
    if expected.darwin_system_store_path is not None and not _ct_equal_ascii(
        att.darwin_system_store_path, expected.darwin_system_store_path
    ):
        raise DarwinAttestationError(
            "store-path-mismatch",
            f"attestation darwin_system_store_path {att.darwin_system_store_path!r} "
            f"does not match expected {expected.darwin_system_store_path!r}",
        )
    if expected.closure_nar_sha256 is not None and not _ct_equal_ascii(
        att.closure_nar_sha256, expected.closure_nar_sha256
    ):
        raise DarwinAttestationError(
            "closure-nar-mismatch",
            f"attestation closure_nar_sha256 {att.closure_nar_sha256} "
            f"does not match expected {expected.closure_nar_sha256}",
        )
    if expected.unattested_casks is not None:
        exp_casks = tuple(sorted(set(expected.unattested_casks)))
        if att.homebrew_boundary.unattested_casks != exp_casks:
            raise DarwinAttestationError(
                "homebrew-boundary-mismatch",
                f"attestation homebrew_boundary.unattested_casks {list(att.homebrew_boundary.unattested_casks)!r} "
                f"does not match expected {list(exp_casks)!r}",
            )


def verify_builder_attestation(
    attestation_input: bytes | Mapping[str, Any],
    *,
    trusted_builder_keys: Mapping[str, str | Sequence[str]],
    now_utc: datetime.datetime | str,
    expected_plan: Mapping[str, Any] | None = None,
    expected_binding: ExpectedBinding | None = None,
    expected_closure_nar_sha256: str | None = None,
    cf_execd_enabled: bool = False,
    root_reevaluation: bool = False,
    max_ttl_seconds: int = DEFAULT_MAX_ATTESTATION_TTL_SECONDS,
    max_future_skew_seconds: int = DEFAULT_MAX_CLOCK_FUTURE_SKEW_SECONDS,
) -> VerifiedAttestation:
    """Verify a signed ``BuilderClosureAttestation`` fail-closed.

    Requires at least one of ``expected_plan`` (Slice 2 ``darwin_target.build_plan``)
    or ``expected_binding`` so verification is never unbound.
    """
    if type(cf_execd_enabled) is not bool or cf_execd_enabled:
        raise DarwinAttestationError(
            "cf-execd-violation",
            "cf_execd_enabled=True is refused; cf-execd must remain OFF on nix-darwin targets (D3/D1)",
        )
    if type(root_reevaluation) is not bool or root_reevaluation:
        raise DarwinAttestationError(
            "root-reevaluation-violation",
            "root_reevaluation=True is refused; exact-closure activation must not re-evaluate flakes as root",
        )
    _require_exact_int(max_ttl_seconds, field="max_ttl_seconds", minimum=1, maximum=30 * 86400)
    _require_exact_int(max_future_skew_seconds, field="max_future_skew_seconds", minimum=0, maximum=3600)
    if expected_plan is None and expected_binding is None:
        raise DarwinAttestationError(
            "binding-required", "verify_builder_attestation requires expected_plan and/or expected_binding"
        )

    now_dt = _normalize_now_utc(now_utc)
    keyring = normalize_trusted_builder_keys(trusted_builder_keys)

    # Parse and validate attestation fields first.
    att, raw_doc = parse_builder_attestation(attestation_input)

    # Check enrolled builder key authorization BEFORE signature verification (fail-closed on rogue keys).
    enrolled_keys = keyring.get(att.builder_id)
    if not enrolled_keys or not any(_ct_equal_ascii(att.builder_key_id, k) for k in enrolled_keys):
        raise DarwinAttestationError(
            "key-not-trusted",
            f"builder_key_id {att.builder_key_id!r} is not enrolled in trusted_builder_keys for builder {att.builder_id!r}",
        )

    # Verify strict RFC 8032 Ed25519 signature over domain-separated RFC 8785 JCS bytes.
    payload = attestation_signing_payload(raw_doc)
    try:
        pub_bytes = parse_ed25519_public_key(att.builder_key_id, label="builder_key_id")
        sig_bytes = parse_ed25519_signature(att.signature, label="attestation signature")
    except Ed25519VerificationError as exc:
        raise DarwinAttestationError("signature-invalid", str(exc)) from exc
    if not verify_ed25519_raw(pub_bytes, payload, sig_bytes):
        raise DarwinAttestationError(
            "signature-invalid",
            f"strict RFC 8032 Ed25519 verification failed for builder {att.builder_id!r}",
        )

    # Verify timestamp window [issued_utc, expires_utc) and bounded TTL.
    issued_dt = _parse_utc_timestamp(att.issued_utc, field="issued_utc")
    expires_dt = _parse_utc_timestamp(att.expires_utc, field="expires_utc")
    ttl_seconds = (expires_dt - issued_dt).total_seconds()
    if ttl_seconds <= 0:
        raise DarwinAttestationError(
            "timestamp-invalid",
            f"expires_utc {att.expires_utc!r} must be strictly after issued_utc {att.issued_utc!r}",
        )
    if ttl_seconds > max_ttl_seconds:
        raise DarwinAttestationError(
            "attestation-ttl-exceeded",
            f"attestation validity window {int(ttl_seconds)}s exceeds maximum {max_ttl_seconds}s",
        )
    future_skew = (issued_dt - now_dt).total_seconds()
    if future_skew > max_future_skew_seconds:
        raise DarwinAttestationError(
            "attestation-future-issued",
            f"attestation issued_utc {att.issued_utc!r} is {int(future_skew)}s ahead of now_utc",
        )
    if now_dt >= expires_dt:
        raise DarwinAttestationError(
            "attestation-expired",
            f"attestation expired at {att.expires_utc!r} (now_utc={now_dt.strftime('%Y-%m-%dT%H:%M:%SZ')!r})",
        )

    # Verify binding against expected Slice 2 plan and/or explicit ExpectedBinding.
    plan_binding_sha: str | None = None
    if expected_plan is not None:
        plan_expected, plan_binding_sha = _extract_plan_binding(expected_plan)
        _check_binding_match(att, plan_expected)
    if expected_binding is not None:
        _validate_expected_binding(expected_binding)
        _check_binding_match(att, expected_binding)
    if expected_closure_nar_sha256 is not None:
        exp_nar = _require_pattern(expected_closure_nar_sha256, SHA256_RE, field="expected_closure_nar_sha256")
        if not _ct_equal_ascii(att.closure_nar_sha256, exp_nar):
            raise DarwinAttestationError(
                "closure-nar-mismatch",
                f"attestation closure_nar_sha256 {att.closure_nar_sha256} does not match expected {exp_nar}",
            )

    tok = _ALLOW_VERIFIED_CONSTRUCTION.set(True)
    try:
        return VerifiedAttestation(
            attestation=att,
            attestation_sha256=canonical_attestation_sha256(raw_doc),
            verified_at_utc=now_dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
            plan_binding_sha256=plan_binding_sha,
        )
    finally:
        _ALLOW_VERIFIED_CONSTRUCTION.reset(tok)


# --------------------------------------------------------------------------- #
# post-activation receipt parsing & evaluation


def _parse_rollback_evidence(raw_rb: Any) -> RollbackEvidence:
    if not isinstance(raw_rb, dict):
        raise DarwinAttestationError("receipt-malformed", "rollback must be a JSON object")
    missing = sorted(_ROLLBACK_REQUIRED_KEYS - set(raw_rb.keys()))
    if missing:
        raise DarwinAttestationError("receipt-malformed", f"rollback missing required keys: {', '.join(missing)}")
    extra = sorted(set(raw_rb.keys()) - _ROLLBACK_REQUIRED_KEYS - _ROLLBACK_OPTIONAL_KEYS)
    if extra:
        raise DarwinAttestationError("receipt-malformed", f"rollback has unexpected keys: {', '.join(extra)}")
    target_gen = _require_exact_int(
        raw_rb["target_generation_id"], field="rollback.target_generation_id", minimum=1, maximum=2**31 - 1
    )
    failed_gen = _require_exact_int(
        raw_rb["failed_generation_id"], field="rollback.failed_generation_id", minimum=1, maximum=2**31 - 1
    )
    target_store = validate_darwin_store_path(raw_rb["target_store_path"], field="rollback.target_store_path")
    target_nar = _require_pattern(
        raw_rb["target_closure_nar_sha256"], SHA256_RE, field="rollback.target_closure_nar_sha256"
    )
    notes: list[str] = []
    if "residual_notes" in raw_rb:
        raw_notes = raw_rb["residual_notes"]
        if not isinstance(raw_notes, list) or len(raw_notes) > MAX_RESIDUAL_NOTES:
            raise DarwinAttestationError(
                "receipt-malformed", f"rollback.residual_notes must be a list of at most {MAX_RESIDUAL_NOTES} strings"
            )
        for note in raw_notes:
            if type(note) is not str or not note.strip() or len(note) > MAX_NOTE_CHARS:
                raise DarwinAttestationError(
                    "receipt-malformed", f"rollback.residual_notes entry must be a 1..{MAX_NOTE_CHARS} char string"
                )
            notes.append(note)
    return RollbackEvidence(
        target_generation_id=target_gen,
        failed_generation_id=failed_gen,
        target_store_path=target_store,
        target_closure_nar_sha256=target_nar,
        residual_notes=tuple(notes),
    )


def parse_activation_receipt(raw: bytes | Mapping[str, Any]) -> ActivationReceipt:
    """Strictly parse and structurally validate an ``ActivationReceipt``."""
    doc = parse_strict_json_object(raw, label="activation receipt", max_bytes=MAX_RECEIPT_BYTES)
    kind = doc.get("receipt_kind")
    if type(kind) is not str or not _ct_equal_ascii(kind, RECEIPT_KIND):
        raise DarwinAttestationError(
            "cross-domain-payload", f"receipt_kind {kind!r} does not match expected {RECEIPT_KIND!r}"
        )
    missing = sorted(_RECEIPT_REQUIRED_KEYS - set(doc.keys()))
    if missing:
        raise DarwinAttestationError("receipt-malformed", f"receipt missing required keys: {', '.join(missing)}")
    extra = sorted(set(doc.keys()) - _RECEIPT_REQUIRED_KEYS - _RECEIPT_OPTIONAL_KEYS)
    if extra:
        raise DarwinAttestationError("receipt-malformed", f"receipt has unexpected keys: {', '.join(extra)}")

    version = _require_exact_int(
        doc["receipt_version"], field="receipt_version", minimum=RECEIPT_VERSION, maximum=RECEIPT_VERSION
    )
    status = doc["status"]
    if type(status) is not str or status not in RECEIPT_STATUSES:
        raise DarwinAttestationError("receipt-malformed", f"status must be one of {list(RECEIPT_STATUSES)}")

    host_id = _require_pattern(doc["host_id"], TARGET_ID_RE, field="receipt.host_id")
    system_arch = doc["system_arch"]
    if type(system_arch) is not str or system_arch not in SYSTEMS:
        raise DarwinAttestationError("receipt-malformed", f"receipt.system_arch must be one of {list(SYSTEMS)}")
    darwin_configuration_attr = _require_pattern(
        doc["darwin_configuration_attr"], CONFIGURATION_RE, field="receipt.darwin_configuration_attr"
    )
    attestation_sha256 = _require_pattern(doc["attestation_sha256"], SHA256_RE, field="receipt.attestation_sha256")
    recorded_utc = doc["recorded_utc"]
    _parse_utc_timestamp(recorded_utc, field="receipt.recorded_utc")

    build_succeeded = _require_exact_bool(doc["build_succeeded"], field="receipt.build_succeeded")
    cf_execd_enabled = _require_exact_bool(doc["cf_execd_enabled"], field="receipt.cf_execd_enabled")
    root_reevaluation_performed = _require_exact_bool(
        doc["root_reevaluation_performed"], field="receipt.root_reevaluation_performed"
    )
    previous_generation_id = _require_exact_int(
        doc["previous_generation_id"], field="receipt.previous_generation_id", minimum=0, maximum=2**31 - 1
    )
    raw_gen = doc["profile_generation_id"]
    if raw_gen is None:
        if status != "refused":
            raise DarwinAttestationError(
                "receipt-malformed", f"profile_generation_id may be null only when status='refused', not {status!r}"
            )
        profile_generation_id: int | None = None
    else:
        min_gen = 1 if status in ("activated", "rolled_back") else 0
        profile_generation_id = _require_exact_int(
            raw_gen, field="receipt.profile_generation_id", minimum=min_gen, maximum=2**31 - 1
        )

    repeat_activation = _require_exact_bool(doc["repeat_activation"], field="receipt.repeat_activation")

    raw_store = doc["activated_store_path"]
    if raw_store is None:
        if status not in ("refused", "interrupted"):
            raise DarwinAttestationError(
                "receipt-malformed", f"activated_store_path is required when status={status!r}"
            )
        activated_store_path: str | None = None
    else:
        activated_store_path = validate_darwin_store_path(raw_store, field="receipt.activated_store_path")

    raw_nar = doc["observed_closure_nar_sha256"]
    if raw_nar is None:
        if status not in ("refused", "interrupted"):
            raise DarwinAttestationError(
                "receipt-malformed", f"observed_closure_nar_sha256 is required when status={status!r}"
            )
        observed_closure_nar_sha256: str | None = None
    else:
        observed_closure_nar_sha256 = _require_pattern(
            raw_nar, SHA256_RE, field="receipt.observed_closure_nar_sha256"
        )

    managed_state_verdict = doc["managed_state_verdict"]
    if type(managed_state_verdict) is not str or managed_state_verdict not in MANAGED_STATE_VERDICTS:
        raise DarwinAttestationError(
            "receipt-malformed", f"managed_state_verdict must be one of {list(MANAGED_STATE_VERDICTS)}"
        )
    homebrew_casks_attested = _require_exact_bool(
        doc["homebrew_casks_attested"], field="receipt.homebrew_casks_attested"
    )

    rollback: RollbackEvidence | None = None
    if status == "rolled_back":
        if "rollback" not in doc:
            raise DarwinAttestationError("receipt-malformed", "status='rolled_back' requires a rollback object")
        rollback = _parse_rollback_evidence(doc["rollback"])
    elif "rollback" in doc:
        raise DarwinAttestationError("receipt-malformed", f"rollback object is forbidden when status={status!r}")

    interruption_stage: str | None = None
    if status == "interrupted":
        stage = doc.get("interruption_stage")
        if type(stage) is not str or stage not in INTERRUPTION_STAGES:
            raise DarwinAttestationError(
                "receipt-malformed",
                f"status='interrupted' requires interruption_stage in {list(INTERRUPTION_STAGES)}",
            )
        interruption_stage = stage
    elif "interruption_stage" in doc:
        raise DarwinAttestationError("receipt-malformed", f"interruption_stage is forbidden when status={status!r}")

    refusal_reason: str | None = None
    if status == "refused":
        reason = doc.get("refusal_reason")
        if type(reason) is not str or not reason.strip() or len(reason) > MAX_REFUSAL_REASON_CHARS:
            raise DarwinAttestationError(
                "receipt-malformed",
                f"status='refused' requires a non-empty refusal_reason (<= {MAX_REFUSAL_REASON_CHARS} chars)",
            )
        refusal_reason = reason
    elif "refusal_reason" in doc:
        raise DarwinAttestationError("receipt-malformed", f"refusal_reason is forbidden when status={status!r}")

    return ActivationReceipt(
        receipt_kind=kind,
        receipt_version=version,
        status=status,
        host_id=host_id,
        system_arch=system_arch,
        darwin_configuration_attr=darwin_configuration_attr,
        attestation_sha256=attestation_sha256,
        recorded_utc=recorded_utc,
        build_succeeded=build_succeeded,
        cf_execd_enabled=cf_execd_enabled,
        root_reevaluation_performed=root_reevaluation_performed,
        profile_generation_id=profile_generation_id,
        previous_generation_id=previous_generation_id,
        repeat_activation=repeat_activation,
        activated_store_path=activated_store_path,
        observed_closure_nar_sha256=observed_closure_nar_sha256,
        managed_state_verdict=managed_state_verdict,
        homebrew_casks_attested=homebrew_casks_attested,
        rollback=rollback,
        interruption_stage=interruption_stage,
        refusal_reason=refusal_reason,
    )


def evaluate_activation_receipt(
    receipt_input: bytes | Mapping[str, Any],
    *,
    verified_attestation: VerifiedAttestation,
    expected_generation_id: int | None = None,
    min_generation_id: int | None = None,
    expected_previous_store_path: str | None = None,
    expected_rollback_store_path: str | None = None,
    expected_rollback_closure_nar_sha256: str | None = None,
    now_utc: datetime.datetime | str | None = None,
    max_future_skew_seconds: int = DEFAULT_MAX_CLOCK_FUTURE_SKEW_SECONDS,
) -> ReceiptEvaluation:
    """Evaluate a post-activation receipt against a cryptographically verified attestation.

    Certifies ``certified_success=True`` ONLY when ``status == "activated"`` AND
    ``build_succeeded=True``, generation ID, activated store path, closure NAR digest,
    and post-check ``managed_state_verdict == "clean"`` ALL match the verified
    attestation with ``cf_execd_enabled=False``, ``root_reevaluation_performed=False``,
    and ``homebrew_casks_attested=False``.

    ``now_utc`` defaults to the current UTC clock when omitted so receipt
    future-timestamp skew bounds (``max_future_skew_seconds``) are always enforced
    fail-closed while preserving explicit ``now_utc`` injection for deterministic tests.
    """
    if not isinstance(verified_attestation, VerifiedAttestation):
        raise DarwinAttestationError(
            "attestation-unverified",
            "evaluate_activation_receipt requires a VerifiedAttestation from verify_builder_attestation",
        )
    if expected_generation_id is not None:
        _require_exact_int(expected_generation_id, field="expected_generation_id", minimum=1, maximum=2**31 - 1)
    if min_generation_id is not None:
        _require_exact_int(min_generation_id, field="min_generation_id", minimum=1, maximum=2**31 - 1)
    if expected_previous_store_path is not None:
        validate_darwin_store_path(expected_previous_store_path, field="expected_previous_store_path")
    if expected_rollback_store_path is not None:
        validate_darwin_store_path(expected_rollback_store_path, field="expected_rollback_store_path")
    if expected_rollback_closure_nar_sha256 is not None:
        _require_pattern(
            expected_rollback_closure_nar_sha256, SHA256_RE, field="expected_rollback_closure_nar_sha256"
        )
    _require_exact_int(max_future_skew_seconds, field="max_future_skew_seconds", minimum=0, maximum=3600)
    now_dt = (
        datetime.datetime.now(datetime.timezone.utc) if now_utc is None else _normalize_now_utc(now_utc)
    )

    receipt = parse_activation_receipt(receipt_input)
    att = verified_attestation.attestation
    diags: list[AttestationDiagnostic] = []

    def add_diag(code: str, message: str) -> None:
        diags.append(AttestationDiagnostic(code=code, message=message))

    # Universal identity, binding, and policy guards.
    if not _ct_equal_ascii(receipt.host_id, att.host_id):
        add_diag("wrong-host-id", f"receipt host_id {receipt.host_id!r} != attestation {att.host_id!r}")
    if not _ct_equal_ascii(receipt.system_arch, att.system_arch):
        add_diag("wrong-system-arch", f"receipt system_arch {receipt.system_arch!r} != attestation {att.system_arch!r}")
    if not _ct_equal_ascii(receipt.darwin_configuration_attr, att.darwin_configuration_attr):
        add_diag(
            "wrong-configuration-attr",
            f"receipt darwin_configuration_attr {receipt.darwin_configuration_attr!r} != "
            f"attestation {att.darwin_configuration_attr!r}",
        )
    if not _ct_equal_ascii(receipt.attestation_sha256, verified_attestation.attestation_sha256):
        add_diag(
            "attestation-digest-mismatch",
            f"receipt attestation_sha256 {receipt.attestation_sha256} != verified {verified_attestation.attestation_sha256}",
        )
    if receipt.cf_execd_enabled:
        add_diag("cf-execd-violation", "receipt reports cf_execd_enabled=true; cf-execd must stay OFF")
    if receipt.root_reevaluation_performed:
        add_diag(
            "root-reevaluation-violation",
            "receipt reports root_reevaluation_performed=true; exact-closure activation forbids root flake eval",
        )
    if receipt.homebrew_casks_attested:
        add_diag(
            "homebrew-cask-elevation-refused",
            "receipt claims homebrew_casks_attested=true; Homebrew casks are never attested",
        )

    recorded_dt = _parse_utc_timestamp(receipt.recorded_utc, field="receipt.recorded_utc")
    issued_dt = _parse_utc_timestamp(att.issued_utc, field="attestation.issued_utc")
    expires_dt = _parse_utc_timestamp(att.expires_utc, field="attestation.expires_utc")
    if recorded_dt < issued_dt:
        add_diag(
            "receipt-predates-attestation",
            f"receipt recorded_utc {receipt.recorded_utc!r} predates attestation issued_utc {att.issued_utc!r}",
        )
    if recorded_dt >= expires_dt:
        add_diag(
            "receipt-after-attestation-expiry",
            f"receipt recorded_utc {receipt.recorded_utc!r} is at/after attestation expires_utc {att.expires_utc!r}",
        )
    if (recorded_dt - now_dt).total_seconds() > max_future_skew_seconds:
        add_diag(
            "receipt-future-timestamp",
            f"receipt recorded_utc {receipt.recorded_utc!r} is ahead of now_utc beyond {max_future_skew_seconds}s",
        )

    profile_ahead = (
        receipt.profile_generation_id is not None
        and receipt.profile_generation_id > receipt.previous_generation_id
        and receipt.managed_state_verdict != "clean"
    )
    policy_mutated_host = receipt.cf_execd_enabled or receipt.root_reevaluation_performed

    if receipt.status == "activated":
        if not receipt.build_succeeded:
            add_diag("build-failed", "cannot certify activation success when build_succeeded=false")
        wrong_store_path = receipt.activated_store_path is None or not _ct_equal_ascii(
            receipt.activated_store_path, att.darwin_system_store_path
        )
        if wrong_store_path:
            add_diag(
                "store-path-mismatch",
                f"activated_store_path {receipt.activated_store_path!r} != attested {att.darwin_system_store_path!r}",
            )
        wrong_nar = receipt.observed_closure_nar_sha256 is None or not _ct_equal_ascii(
            receipt.observed_closure_nar_sha256, att.closure_nar_sha256
        )
        if wrong_nar:
            add_diag(
                "closure-nar-mismatch",
                f"observed_closure_nar_sha256 {receipt.observed_closure_nar_sha256!r} != "
                f"attested {att.closure_nar_sha256!r}",
            )
        if receipt.managed_state_verdict != "clean":
            add_diag(
                "managed-state-not-clean",
                f"post-activation managed_state_verdict is {receipt.managed_state_verdict!r}; 'clean' is required",
            )
        assert receipt.profile_generation_id is not None
        # F3: Offline unauthenticated receipts require caller-owned generation anchoring
        # (min_generation_id or expected_generation_id) so a replayed/self-reported receipt
        # cannot self-certify without caller state.
        if expected_generation_id is None and min_generation_id is None:
            add_diag(
                "missing-generation-anchor",
                "certifying an unauthenticated activation receipt requires caller-supplied "
                "expected_generation_id or min_generation_id",
            )
        if expected_generation_id is not None and receipt.profile_generation_id != expected_generation_id:
            add_diag(
                "generation-mismatch",
                f"profile_generation_id {receipt.profile_generation_id} != expected {expected_generation_id}",
            )
        if min_generation_id is not None and receipt.profile_generation_id < min_generation_id:
            add_diag(
                "stale-generation",
                f"profile_generation_id {receipt.profile_generation_id} < min_generation_id {min_generation_id}",
            )
        if receipt.repeat_activation:
            if receipt.profile_generation_id < receipt.previous_generation_id:
                add_diag(
                    "stale-generation",
                    f"repeat activation generation {receipt.profile_generation_id} regressed below "
                    f"previous_generation_id {receipt.previous_generation_id}",
                )
            if expected_previous_store_path is None:
                add_diag(
                    "missing-previous-store-path-anchor",
                    "repeat_activation=true requires caller-supplied expected_previous_store_path "
                    "to prove same-closure repeat activation",
                )
            elif not _ct_equal_ascii(expected_previous_store_path, att.darwin_system_store_path):
                add_diag(
                    "repeat-activation-closure-changed",
                    f"repeat_activation=true requires previous store path {expected_previous_store_path!r} "
                    f"to equal attested {att.darwin_system_store_path!r}",
                )
        else:
            if receipt.profile_generation_id <= receipt.previous_generation_id:
                add_diag(
                    "stale-generation",
                    f"fresh activation generation {receipt.profile_generation_id} did not advance past "
                    f"previous_generation_id {receipt.previous_generation_id}",
                )

        if not diags:
            return ReceiptEvaluation(
                status="activated",
                certified_success=True,
                rollback_verified=False,
                requires_recovery=False,
                profile_ahead_of_live_state=False,
                host_id=receipt.host_id,
                attestation_sha256=receipt.attestation_sha256,
                profile_generation_id=receipt.profile_generation_id,
                previous_generation_id=receipt.previous_generation_id,
                activated_store_path=receipt.activated_store_path,
                observed_closure_nar_sha256=receipt.observed_closure_nar_sha256,
                managed_state_verdict=receipt.managed_state_verdict,
                repeat_activation=receipt.repeat_activation,
                diagnostics=(),
            )
        # F4: Report requires_recovery=True whenever the receipt shows a non-attested active closure,
        # cf-execd enabled, root re-evaluation, or profile ahead of live state.
        activated_needs_recovery = (
            profile_ahead
            or policy_mutated_host
            or wrong_store_path
            or wrong_nar
            or receipt.managed_state_verdict != "clean"
        )
        return ReceiptEvaluation(
            status="refused",
            certified_success=False,
            rollback_verified=False,
            requires_recovery=activated_needs_recovery,
            profile_ahead_of_live_state=profile_ahead,
            host_id=receipt.host_id,
            attestation_sha256=receipt.attestation_sha256,
            profile_generation_id=receipt.profile_generation_id,
            previous_generation_id=receipt.previous_generation_id,
            activated_store_path=receipt.activated_store_path,
            observed_closure_nar_sha256=receipt.observed_closure_nar_sha256,
            managed_state_verdict=receipt.managed_state_verdict,
            repeat_activation=receipt.repeat_activation,
            diagnostics=tuple(diags),
        )

    if receipt.status == "interrupted":
        outcome = "refused" if diags else "interrupted"
        return ReceiptEvaluation(
            status=outcome,
            certified_success=False,
            rollback_verified=False,
            requires_recovery=True,
            profile_ahead_of_live_state=profile_ahead,
            host_id=receipt.host_id,
            attestation_sha256=receipt.attestation_sha256,
            profile_generation_id=receipt.profile_generation_id,
            previous_generation_id=receipt.previous_generation_id,
            activated_store_path=receipt.activated_store_path,
            observed_closure_nar_sha256=receipt.observed_closure_nar_sha256,
            managed_state_verdict=receipt.managed_state_verdict,
            repeat_activation=receipt.repeat_activation,
            interruption_stage=receipt.interruption_stage,
            diagnostics=tuple(diags),
        )

    if receipt.status == "rolled_back":
        assert receipt.rollback is not None
        assert receipt.profile_generation_id is not None
        rb = receipt.rollback
        if expected_rollback_store_path is None or expected_rollback_closure_nar_sha256 is None:
            add_diag(
                "missing-rollback-anchor",
                "status='rolled_back' requires caller-supplied expected_rollback_store_path and "
                "expected_rollback_closure_nar_sha256; offline receipts cannot self-certify rollback",
            )
        if expected_generation_id is not None and rb.target_generation_id != expected_generation_id:
            add_diag(
                "rollback-generation-mismatch",
                f"rollback target_generation_id {rb.target_generation_id} != expected {expected_generation_id}",
            )
        if rb.target_generation_id >= rb.failed_generation_id:
            add_diag(
                "rollback-not-backward",
                f"rollback target_generation_id {rb.target_generation_id} must be < failed_generation_id {rb.failed_generation_id}",
            )
        if receipt.profile_generation_id != rb.target_generation_id:
            add_diag(
                "rollback-generation-mismatch",
                f"active profile_generation_id {receipt.profile_generation_id} != rollback target {rb.target_generation_id}",
            )
        if receipt.activated_store_path is None or not _ct_equal_ascii(
            receipt.activated_store_path, rb.target_store_path
        ):
            add_diag(
                "rollback-store-path-mismatch",
                f"activated_store_path {receipt.activated_store_path!r} != rollback target {rb.target_store_path!r}",
            )
        if receipt.observed_closure_nar_sha256 is None or not _ct_equal_ascii(
            receipt.observed_closure_nar_sha256, rb.target_closure_nar_sha256
        ):
            add_diag(
                "rollback-nar-mismatch",
                f"observed_closure_nar_sha256 {receipt.observed_closure_nar_sha256!r} != "
                f"rollback target {rb.target_closure_nar_sha256!r}",
            )
        if expected_rollback_store_path is not None and not _ct_equal_ascii(
            rb.target_store_path, expected_rollback_store_path
        ):
            add_diag(
                "rollback-store-path-mismatch",
                f"rollback target_store_path {rb.target_store_path!r} != expected {expected_rollback_store_path!r}",
            )
        if expected_rollback_closure_nar_sha256 is not None and not _ct_equal_ascii(
            rb.target_closure_nar_sha256, expected_rollback_closure_nar_sha256
        ):
            add_diag(
                "rollback-nar-mismatch",
                f"rollback target_closure_nar_sha256 {rb.target_closure_nar_sha256!r} != "
                f"expected {expected_rollback_closure_nar_sha256!r}",
            )
        if receipt.managed_state_verdict != "clean":
            add_diag(
                "rollback-unverified",
                f"post-rollback managed_state_verdict is {receipt.managed_state_verdict!r}; 'clean' is required",
            )

        if not diags:
            return ReceiptEvaluation(
                status="rolled_back",
                certified_success=False,
                rollback_verified=True,
                requires_recovery=False,
                profile_ahead_of_live_state=False,
                host_id=receipt.host_id,
                attestation_sha256=receipt.attestation_sha256,
                profile_generation_id=receipt.profile_generation_id,
                previous_generation_id=receipt.previous_generation_id,
                activated_store_path=receipt.activated_store_path,
                observed_closure_nar_sha256=receipt.observed_closure_nar_sha256,
                managed_state_verdict=receipt.managed_state_verdict,
                repeat_activation=receipt.repeat_activation,
                rollback=rb,
                diagnostics=(),
            )
        return ReceiptEvaluation(
            status="refused",
            certified_success=False,
            rollback_verified=False,
            requires_recovery=True,
            profile_ahead_of_live_state=profile_ahead,
            host_id=receipt.host_id,
            attestation_sha256=receipt.attestation_sha256,
            profile_generation_id=receipt.profile_generation_id,
            previous_generation_id=receipt.previous_generation_id,
            activated_store_path=receipt.activated_store_path,
            observed_closure_nar_sha256=receipt.observed_closure_nar_sha256,
            managed_state_verdict=receipt.managed_state_verdict,
            repeat_activation=receipt.repeat_activation,
            rollback=rb,
            diagnostics=tuple(diags),
        )

    # status == "refused": F4 requires_recovery=True if profile mutated or policy invariant violated!
    refused_mutated_profile = (
        receipt.profile_generation_id is not None
        and receipt.profile_generation_id != receipt.previous_generation_id
    )
    if refused_mutated_profile:
        add_diag(
            "refused-receipt-mutated-profile",
            f"refused receipt reports mutated profile_generation_id {receipt.profile_generation_id} "
            f"(previous {receipt.previous_generation_id}); REFUSED must mean zero host mutation",
        )
    return ReceiptEvaluation(
        status="refused",
        certified_success=False,
        rollback_verified=False,
        requires_recovery=(profile_ahead or policy_mutated_host or refused_mutated_profile),
        profile_ahead_of_live_state=profile_ahead,
        host_id=receipt.host_id,
        attestation_sha256=receipt.attestation_sha256,
        profile_generation_id=receipt.profile_generation_id,
        previous_generation_id=receipt.previous_generation_id,
        activated_store_path=receipt.activated_store_path,
        observed_closure_nar_sha256=receipt.observed_closure_nar_sha256,
        managed_state_verdict=receipt.managed_state_verdict,
        repeat_activation=receipt.repeat_activation,
        refusal_reason=receipt.refusal_reason,
        diagnostics=tuple(diags),
    )


# --------------------------------------------------------------------------- #
# CLI: python -m tendcf.darwin_attest


def _add_common_binding_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--attestation", required=True, help="path to signed BuilderClosureAttestation JSON")
    parser.add_argument("--keyring", required=True, help="path to trusted builder keyring JSON (keyring_version=1)")
    parser.add_argument("--plan", default=None, help="path to Slice 2 darwin_target plan JSON")
    parser.add_argument("--host-id", default=None, help="expected target host_id")
    parser.add_argument("--system-arch", default=None, help="expected system_arch (aarch64-darwin|x86_64-darwin)")
    parser.add_argument("--darwin-configuration", default=None, help="expected darwin_configuration_attr")
    parser.add_argument("--flake-tree-sha256", default=None, help="expected 64-hex flake tree SHA-256")
    parser.add_argument("--flake-lock-sha256", default=None, help="expected 64-hex flake.lock SHA-256")
    parser.add_argument("--evaluation-sha256", default=None, help="expected 64-hex Slice 2 evaluation summary SHA-256")
    parser.add_argument("--store-path", default=None, help="expected /nix/store/...-darwin-system-... path")
    parser.add_argument("--closure-nar-sha256", default=None, help="expected 64-hex closure NAR SHA-256")
    parser.add_argument(
        "--now-utc",
        default=None,
        help="explicit verification UTC timestamp YYYY-MM-DDTHH:MM:SSZ (defaults to current UTC)",
    )
    parser.add_argument(
        "--cf-execd-enabled",
        action="store_true",
        help="declare cf-execd enabled (always refused fail-closed under D3/D1)",
    )
    parser.add_argument(
        "--root-reevaluation",
        action="store_true",
        help="declare root flake re-evaluation requested (always refused fail-closed under D1)",
    )


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m tendcf.darwin_attest",
        description="Stage 10 nix-darwin Slice 4 builder attestation and activation receipt verifier.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_att = sub.add_parser("verify-attestation", help="verify a signed BuilderClosureAttestation")
    _add_common_binding_args(p_att)

    p_rec = sub.add_parser("verify-receipt", help="verify an activation receipt against a signed attestation")
    _add_common_binding_args(p_rec)
    p_rec.add_argument("--receipt", required=True, help="path to post-activation receipt JSON")
    p_rec.add_argument("--expected-generation-id", type=int, default=None, help="expected active profile generation ID")
    p_rec.add_argument("--min-generation-id", type=int, default=None, help="minimum acceptable profile generation ID")
    p_rec.add_argument("--expected-previous-store-path", default=None, help="previous store path for repeat activation")
    p_rec.add_argument("--expected-rollback-store-path", default=None, help="expected rollback target store path")
    p_rec.add_argument(
        "--expected-rollback-closure-nar-sha256", default=None, help="expected rollback target closure NAR SHA-256"
    )
    p_rec.add_argument(
        "--allow-verified-rollback",
        action="store_true",
        help="exit 0 when receipt proves a verified clean rollback (default requires certified forward activation)",
    )
    return parser


def _build_expected_binding_from_args(args: argparse.Namespace) -> ExpectedBinding | None:
    explicit_fields = (
        args.host_id,
        args.system_arch,
        args.darwin_configuration,
        args.flake_tree_sha256,
        args.flake_lock_sha256,
    )
    if all(v is None for v in explicit_fields):
        if args.store_path is not None and args.plan is None:
            raise DarwinAttestationError(
                "binding-incomplete",
                "--store-path requires --plan or all five explicit binding flags "
                "(--host-id, --system-arch, --darwin-configuration, --flake-tree-sha256, --flake-lock-sha256)",
            )
        return None
    if any(v is None for v in explicit_fields):
        raise DarwinAttestationError(
            "binding-incomplete",
            "explicit binding requires all five flags: --host-id, --system-arch, "
            "--darwin-configuration, --flake-tree-sha256, --flake-lock-sha256",
        )
    return ExpectedBinding(
        host_id=args.host_id,
        system_arch=args.system_arch,
        darwin_configuration_attr=args.darwin_configuration,
        flake_tree_sha256=args.flake_tree_sha256,
        flake_lock_sha256=args.flake_lock_sha256,
        evaluation_sha256=args.evaluation_sha256,
        darwin_system_store_path=args.store_path,
        closure_nar_sha256=args.closure_nar_sha256,
    )


def _emit_json(data: Mapping[str, Any]) -> None:
    sys.stdout.write(json.dumps(data, indent=2, sort_keys=True) + "\n")


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entry point: exit 0 verified/certified, 1 refused (parse/validation/policy/crypto), 2 I/O or usage error."""
    parser = _build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)

    try:
        att_bytes = read_file_bytes(Path(args.attestation), label="attestation", max_bytes=MAX_ATTESTATION_BYTES)
        keyring_bytes = read_file_bytes(Path(args.keyring), label="keyring", max_bytes=MAX_KEYRING_BYTES)
        plan_bytes: bytes | None = None
        if args.plan is not None:
            plan_bytes = read_file_bytes(Path(args.plan), label="plan", max_bytes=MAX_PLAN_BYTES)
        receipt_bytes: bytes | None = None
        if args.command == "verify-receipt":
            receipt_bytes = read_file_bytes(Path(args.receipt), label="receipt", max_bytes=MAX_RECEIPT_BYTES)
    except (DarwinTargetError, OSError) as exc:
        _emit_json({"status": "error", "code": "io-error", "message": str(exc)})
        return 2

    now_val: datetime.datetime | str = (
        args.now_utc if args.now_utc is not None else datetime.datetime.now(datetime.timezone.utc)
    )

    try:
        plan_obj: dict[str, Any] | None = (
            parse_strict_json_object(plan_bytes, label="plan", max_bytes=MAX_PLAN_BYTES)
            if plan_bytes is not None
            else None
        )
        keyring = parse_builder_keyring(keyring_bytes)
        expected_binding = _build_expected_binding_from_args(args)
        verified = verify_builder_attestation(
            att_bytes,
            trusted_builder_keys=keyring,
            now_utc=now_val,
            expected_plan=plan_obj,
            expected_binding=expected_binding,
            expected_closure_nar_sha256=args.closure_nar_sha256,
            cf_execd_enabled=bool(args.cf_execd_enabled),
            root_reevaluation=bool(args.root_reevaluation),
        )
        if args.store_path is not None and expected_binding is None:
            exp_store = validate_darwin_store_path(args.store_path, field="--store-path")
            if not _ct_equal_ascii(verified.attestation.darwin_system_store_path, exp_store):
                raise DarwinAttestationError(
                    "store-path-mismatch",
                    f"attestation darwin_system_store_path {verified.attestation.darwin_system_store_path!r} "
                    f"does not match --store-path {exp_store!r}",
                )
        if args.command == "verify-attestation":
            _emit_json(verified.to_dict())
            return 0

        assert receipt_bytes is not None
        evaluation = evaluate_activation_receipt(
            receipt_bytes,
            verified_attestation=verified,
            expected_generation_id=args.expected_generation_id,
            min_generation_id=args.min_generation_id,
            expected_previous_store_path=args.expected_previous_store_path,
            expected_rollback_store_path=args.expected_rollback_store_path,
            expected_rollback_closure_nar_sha256=args.expected_rollback_closure_nar_sha256,
            now_utc=now_val,
        )
        _emit_json(evaluation.to_dict())
        if evaluation.certified_success:
            return 0
        if args.allow_verified_rollback and evaluation.rollback_verified:
            return 0
        return 1
    except DarwinAttestationError as exc:
        _emit_json({"status": "refused", "code": exc.code, "message": exc.message})
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
