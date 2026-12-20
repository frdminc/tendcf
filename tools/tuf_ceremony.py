#!/usr/bin/env python3
"""Pure-stdlib TUF first-run bootstrap ceremony, root rotation, and D42 verifier (Stages 15-16).

Runs under `python3 -I -S -W error` with zero third-party dependencies and zero imports from
`compiler/`, `plugins/`, `contrib/`, or `tendcf` (enforced by `tools/device_boundary_lint.py`).

Implements `docs/architecture/stage15-tuf-ceremony-runbook.md` and
`docs/architecture/architecture-DEFINITIVE-v3.md` §9.11, §10, §14.4, D41, and D42:
  - Deterministic root fingerprint (`compute_root_fingerprint`): exact SHA-256 hex digest of
    canonical RFC 8785 JCS `root.json` bytes, grouped full SHA-256 display, and a
    domain-separated 128-bit + 16-bit self-checksummed Short Authentication String (SAS).
  - First-run trust-root enrollment (`bootstrap_trust_root`, D41): forbids TOFU on `consented`
    devices (and by default on all tiers), verifies expected fingerprint in constant time
    (`hmac.compare_digest`) without echoing untrusted candidate identity on mismatch, enforces
    the offline-root quorum floor (`roles.root.threshold >= min_root_threshold`, default `2`,
    with `< 2` forbidden on `consented`), enforces root/emergency key disjointness (§9.11),
    verifies `root.roles.root.threshold` distinct Ed25519 signatures, enforces
    `expires > now_utc`, and atomically writes `0o600` `ceremony-receipt.json` and `root.json`
    (with `root.json` committed last) into a private `0o700` directory only after all checks pass.
  - Chained root rotation verification (`verify_root_rotation`): preserves the offline-root
    quorum floor (`roles.root.threshold >= min_root_threshold`, default `2`) on BOTH `current`
    and `next` roots, enforces `next.version == current.version + 1` (rejecting rollbacks,
    equal versions, and gaps), `next.expires > now_utc`, and threshold signatures from BOTH
    `current` and `next` root key sets with no duplicate key IDs.
  - D42 emergency restrictive metadata verification (`verify_emergency_restriction`): enforces
    full root rotation plus a structural proof that `next` adds ZERO new keys or roles, lowers
    ZERO thresholds, never extends expiry, and performs at least one strict tightening action
    (revoking a role/key, raising a threshold, or tightening expiry).
"""

from __future__ import annotations

import argparse
import dataclasses
import datetime
import errno
import hashlib
import hmac
import importlib.util
import json
import os
import re
import secrets
import stat
import sys
from pathlib import Path
from typing import Any, Mapping, Sequence


def _load_sibling_tool(module_name: str, filename: str) -> Any:
    tool_path = Path(__file__).resolve().with_name(filename)
    spec = importlib.util.spec_from_file_location(module_name, tool_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"unable to load sibling tool {tool_path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    try:
        spec.loader.exec_module(mod)
    except BaseException:
        sys.modules.pop(spec.name, None)
        raise
    return mod


_TUF = _load_sibling_tool("_tuf_ceremony_release", "tuf_release.py")

CEREMONY_RECEIPT_SCHEMA_VERSION = 1
DEFAULT_MIN_ROOT_THRESHOLD = 2
TRUST_TIERS = frozenset({"consented", "managed", "operator"})
SAS_DOMAIN_PREFIX = b"tendcf-tuf-root-sas-v1\x00"
SAS_CHECK_DOMAIN_PREFIX = b"tendcf-tuf-root-sas-check-v1\x00"
SAS_PREFIX = "TENDCF-ROOT-v1:"
MAX_FINGERPRINT_FILE_BYTES = 512

RAW_SHA256_FLEX_RE = re.compile(r"^(?:sha256:)?([0-9a-fA-F]{64})\Z")
GROUPED_SHA256_RE = re.compile(r"^([0-9a-fA-F]{4}(?:-[0-9a-fA-F]{4}){15})\Z")
SAS_RE = re.compile(
    r"^TENDCF-ROOT-v1:([0-9a-fA-F]{4}(?:-[0-9a-fA-F]{4}){7}):([0-9a-fA-F]{4})\Z"
)

_O_DIR_NOFOLLOW = (
    os.O_RDONLY
    | getattr(os, "O_DIRECTORY", 0)
    | getattr(os, "O_NOFOLLOW", 0)
    | getattr(os, "O_CLOEXEC", 0)
)


class TufCeremonyError(ValueError):
    """Fail-closed error raised during TUF ceremony, bootstrap, rotation, or D42 checks."""

    def __init__(self, message: str, *, code: str = "ceremony_refused") -> None:
        super().__init__(f"REFUSED [{code}]: {message}")
        self.code = code
        self.detail = message


@dataclasses.dataclass(frozen=True)
class RootFingerprint:
    """Deterministic fingerprint bundle computed strictly from canonical RFC 8785 JCS root bytes."""

    version: int
    expires_utc: str
    root_threshold: int
    root_keyids: tuple[str, ...]
    sha256: str
    sha256_prefixed: str
    signed_sha256: str
    grouped_sha256: str
    sas: str
    byte_length: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "byte_length": self.byte_length,
            "expires_utc": self.expires_utc,
            "grouped_sha256": self.grouped_sha256,
            "root_keyids": list(self.root_keyids),
            "root_threshold": self.root_threshold,
            "sas": self.sas,
            "sha256": self.sha256,
            "sha256_prefixed": self.sha256_prefixed,
            "signed_sha256": self.signed_sha256,
            "version": self.version,
        }


@dataclasses.dataclass(frozen=True)
class BootstrapReceipt:
    """Result and durable receipt record for a completed D41 first-run trust-root bootstrap."""

    root_path: Path
    receipt_path: Path
    trust_tier: str
    enrolled_at_utc: str
    fingerprint: RootFingerprint
    fingerprint_verified: bool
    fingerprint_mode: str
    verified_signers: tuple[str, ...]
    min_root_threshold: int = DEFAULT_MIN_ROOT_THRESHOLD

    def to_receipt_dict(self) -> dict[str, Any]:
        return {
            "ceremony_type": "first_run_bootstrap",
            "enrolled_at_utc": self.enrolled_at_utc,
            "fingerprint_mode": self.fingerprint_mode,
            "fingerprint_verified": self.fingerprint_verified,
            "min_root_threshold": self.min_root_threshold,
            "root_expires_utc": self.fingerprint.expires_utc,
            "root_grouped_sha256": self.fingerprint.grouped_sha256,
            "root_keyids": list(self.fingerprint.root_keyids),
            "root_sas": self.fingerprint.sas,
            "root_sha256": self.fingerprint.sha256,
            "root_signed_sha256": self.fingerprint.signed_sha256,
            "root_threshold": self.fingerprint.root_threshold,
            "root_version": self.fingerprint.version,
            "schema_version": CEREMONY_RECEIPT_SCHEMA_VERSION,
            "trust_tier": self.trust_tier,
            "verified_signers": list(self.verified_signers),
        }


@dataclasses.dataclass(frozen=True)
class RotationVerdict:
    """Verified chained root rotation verdict (`vN -> vN+1`)."""

    current_version: int
    next_version: int
    current_sha256: str
    next_sha256: str
    next_expires_utc: str
    verified_by_current_signers: tuple[str, ...]
    verified_by_next_signers: tuple[str, ...]
    current_root: Any
    next_root: Any

    def to_dict(self) -> dict[str, Any]:
        return {
            "current_sha256": self.current_sha256,
            "current_version": self.current_version,
            "next_expires_utc": self.next_expires_utc,
            "next_sha256": self.next_sha256,
            "next_version": self.next_version,
            "verified_by_current_signers": list(self.verified_by_current_signers),
            "verified_by_next_signers": list(self.verified_by_next_signers),
        }


@dataclasses.dataclass(frozen=True)
class RestrictionDelta:
    """Structural delta proved by D42 emergency restrictive metadata verification."""

    removed_roles: tuple[str, ...]
    removed_role_keys: Mapping[str, tuple[str, ...]]
    raised_thresholds: Mapping[str, tuple[int, int]]
    removed_key_entries: tuple[str, ...]
    expiry_tightened: bool
    previous_expires_utc: str
    next_expires_utc: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "expiry_tightened": self.expiry_tightened,
            "next_expires_utc": self.next_expires_utc,
            "previous_expires_utc": self.previous_expires_utc,
            "raised_thresholds": {
                role: {"from": old_t, "to": new_t}
                for role, (old_t, new_t) in sorted(self.raised_thresholds.items())
            },
            "removed_key_entries": list(self.removed_key_entries),
            "removed_role_keys": {
                role: list(kids) for role, kids in sorted(self.removed_role_keys.items())
            },
            "removed_roles": list(self.removed_roles),
        }


@dataclasses.dataclass(frozen=True)
class RestrictionVerdict:
    """Verified D42 emergency restrictive metadata verdict (never authorizes new installs)."""

    rotation: RotationVerdict
    delta: RestrictionDelta
    strictly_restrictive: bool
    requires_owner_consent: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "delta": self.delta.to_dict(),
            "requires_owner_consent": self.requires_owner_consent,
            "rotation": self.rotation.to_dict(),
            "strictly_restrictive": self.strictly_restrictive,
        }


# ---------------------------------------------------------------------------
# Timestamp, fingerprint, and parsing helpers
# ---------------------------------------------------------------------------


def _coerce_now_utc(now_utc: datetime.datetime | str | None) -> datetime.datetime:
    if now_utc is None:
        return datetime.datetime.now(datetime.timezone.utc)
    if isinstance(now_utc, str):
        try:
            return _TUF.parse_utc_timestamp(now_utc, label="now_utc")
        except _TUF.TufReleaseError as exc:
            raise TufCeremonyError(str(exc), code="invalid_timestamp") from exc
    if isinstance(now_utc, datetime.datetime):
        if now_utc.tzinfo is None or now_utc.utcoffset() is None:
            raise TufCeremonyError(
                "now_utc must be timezone-aware (UTC)", code="invalid_timestamp"
            )
        return now_utc.astimezone(datetime.timezone.utc)
    raise TufCeremonyError(
        f"now_utc must be a UTC datetime, RFC 3339 string, or None (got {type(now_utc).__name__})",
        code="invalid_timestamp",
    )


def _format_hex_groups(hex_str: str, *, group_size: int = 4) -> str:
    upper = hex_str.upper()
    return "-".join(upper[i : i + group_size] for i in range(0, len(upper), group_size))


def _compute_sas_from_sha256_bytes(digest_bytes: bytes) -> str:
    """Derive domain-separated 128-bit SAS + 16-bit self-check group from 32-byte SHA-256."""
    sas_body = hashlib.sha256(SAS_DOMAIN_PREFIX + digest_bytes).digest()[:16]
    sas_check = hashlib.sha256(SAS_CHECK_DOMAIN_PREFIX + sas_body).digest()[:2].hex().upper()
    groups = _format_hex_groups(sas_body.hex(), group_size=4)
    return f"{SAS_PREFIX}{groups}:{sas_check}"


def _parse_root_or_raise(root_bytes: Any, *, label: str) -> tuple[dict[str, Any], list[dict[str, Any]], Any]:
    if not isinstance(root_bytes, (bytes, bytearray)):
        raise TufCeremonyError(
            f"{label} must be raw canonical UTF-8 bytes (got {type(root_bytes).__name__})",
            code="invalid_root",
        )
    try:
        return _TUF._parse_root_structure(bytes(root_bytes), label=label)
    except _TUF.TufReleaseError as exc:
        msg = str(exc)
        if "duplicate keyid" in msg:
            raise TufCeremonyError(msg, code="duplicate_signature_keyid") from exc
        raise TufCeremonyError(msg, code="invalid_root") from exc


def _parse_expected_fingerprint(expected: str) -> tuple[str, str]:
    """Parse and strictly validate an expected root fingerprint into `(mode, normalized_value)`.

    Accepted exact formats (zero truncation, zero whitespace tolerance):
      - Raw or `sha256:`-prefixed 64-hex SHA-256 -> `("sha256", "<64 lower hex>")`
      - Grouped full 256-bit SHA-256 (`16` groups of `4` hex separated by `-`) -> `("sha256", "<64 lower hex>")`
      - Checksummed SAS (`TENDCF-ROOT-v1:<8x4 hex>:<4 hex check>`) -> `("sas", "TENDCF-ROOT-v1:<8x4 UPPER>:<4 UPPER>")`
    """
    if not isinstance(expected, str) or not expected:
        raise TufCeremonyError(
            "expected_fingerprint must be a non-empty string",
            code="invalid_fingerprint_format",
        )
    m_raw = RAW_SHA256_FLEX_RE.match(expected)
    if m_raw is not None:
        return "sha256", m_raw.group(1).lower()

    m_grp = GROUPED_SHA256_RE.match(expected)
    if m_grp is not None:
        return "sha256", m_grp.group(1).replace("-", "").lower()

    m_sas = SAS_RE.match(expected)
    if m_sas is not None:
        body_hex = m_sas.group(1).replace("-", "").upper()
        provided_check = m_sas.group(2).upper()
        body_bytes = bytes.fromhex(body_hex)
        expected_check = hashlib.sha256(SAS_CHECK_DOMAIN_PREFIX + body_bytes).digest()[:2].hex().upper()
        if not hmac.compare_digest(provided_check, expected_check):
            raise TufCeremonyError(
                "expected_fingerprint SAS checksum group failed verification (check for transcription typo)",
                code="invalid_fingerprint_format",
            )
        canonical_sas = f"{SAS_PREFIX}{_format_hex_groups(body_hex, group_size=4)}:{expected_check}"
        return "sas", canonical_sas

    raise TufCeremonyError(
        "expected_fingerprint must be a full 64-hex SHA-256 (optional 'sha256:' prefix or 16x4 grouped hex) "
        "or a full checksummed SAS ('TENDCF-ROOT-v1:<8x4 hex>:<4 hex>')",
        code="invalid_fingerprint_format",
    )


def _validate_min_root_threshold(
    min_root_threshold: Any,
    *,
    trust_tier: str | None = None,
) -> int:
    if (
        isinstance(min_root_threshold, bool)
        or not isinstance(min_root_threshold, int)
        or min_root_threshold < 1
    ):
        raise TufCeremonyError(
            f"min_root_threshold must be an integer >= 1 (got {min_root_threshold!r})",
            code="root_quorum_floor_violated",
        )
    if trust_tier == "consented" and min_root_threshold < DEFAULT_MIN_ROOT_THRESHOLD:
        raise TufCeremonyError(
            f"min_root_threshold={min_root_threshold} is forbidden on consented devices: "
            f"offline-root quorum floor requires threshold >= {DEFAULT_MIN_ROOT_THRESHOLD} (§9.11)",
            code="root_quorum_floor_violated",
        )
    return min_root_threshold


def _check_root_quorum_floor(
    root_role: Any,
    *,
    min_root_threshold: int,
    label: str,
    version: int,
) -> None:
    if root_role.threshold < min_root_threshold:
        raise TufCeremonyError(
            f"{label} v{version} declares roles.root.threshold={root_role.threshold} "
            f"(of {len(root_role.keyids)} key(s)), below required offline-root quorum floor "
            f"{min_root_threshold} (§9.11)",
            code="root_quorum_floor_violated",
        )


def _check_root_emergency_disjoint(verified_root: Any, *, label: str) -> None:
    """Refuse any overlap between offline `roles.root` keys and `roles.emergency` keys (§9.11)."""
    emergency_role = verified_root.roles.get("emergency")
    if emergency_role is None:
        return
    overlap = sorted(set(verified_root.roles["root"].keyids) & set(emergency_role.keyids))
    if overlap:
        raise TufCeremonyError(
            f"{label} v{verified_root.version} shares key(s) {overlap!r} between offline "
            "roles.root and roles.emergency; root keys must stay disjoint from online and "
            "emergency roles (§9.11)",
            code="root_emergency_key_overlap",
        )


def compute_root_fingerprint(
    root_bytes: bytes,
    *,
    verify_signatures: bool = False,
    min_root_threshold: int = DEFAULT_MIN_ROOT_THRESHOLD,
) -> RootFingerprint:
    """Compute exact SHA-256 + grouped SHA-256 + checksummed SAS from canonical RFC 8785 JCS root bytes."""
    min_thresh = _validate_min_root_threshold(min_root_threshold)
    signed, sigs, verified = _parse_root_or_raise(root_bytes, label="root.json")
    if verify_signatures:
        _check_root_emergency_disjoint(verified, label="root.json")
        _check_root_quorum_floor(
            verified.roles["root"],
            min_root_threshold=min_thresh,
            label="root.json",
            version=verified.version,
        )
        try:
            _TUF.verify_role_signatures(
                "root",
                signed,
                sigs,
                keys=verified.keys,
                role_spec=verified.roles["root"],
                label="root.json",
            )
        except _TUF.TufReleaseError as exc:
            raise TufCeremonyError(str(exc), code="threshold_not_met") from exc

    raw = verified.raw_bytes
    digest_bytes = hashlib.sha256(raw).digest()
    sha256_hex = digest_bytes.hex()
    signed_sha = _TUF.sha256_hex(_TUF.jcs_bytes(signed))
    return RootFingerprint(
        version=verified.version,
        expires_utc=_TUF.format_utc_timestamp(verified.expires),
        root_threshold=verified.roles["root"].threshold,
        root_keyids=tuple(sorted(verified.roles["root"].keyids)),
        sha256=sha256_hex,
        sha256_prefixed=f"sha256:{sha256_hex}",
        signed_sha256=signed_sha,
        grouped_sha256=_format_hex_groups(sha256_hex, group_size=4),
        sas=_compute_sas_from_sha256_bytes(digest_bytes),
        byte_length=len(raw),
    )


# ---------------------------------------------------------------------------
# Private directory & atomic file-write helpers
# ---------------------------------------------------------------------------


def _ensure_private_out_dir_dfd(out_dir: Path) -> int:
    """Create (if absent) and open `out_dir` safely as a private `0o700` owned directory fd."""
    if not isinstance(out_dir, Path):
        out_dir = Path(out_dir)
    raw_path = os.fspath(out_dir)
    if not raw_path or "\x00" in raw_path:
        raise TufCeremonyError("invalid out_dir path", code="filesystem_error")

    # Refuse symlinked out_dir leaf before creating or opening.
    try:
        st_l = os.lstat(raw_path)
    except FileNotFoundError:
        st_l = None
    except OSError as exc:
        raise TufCeremonyError(f"cannot inspect out_dir {out_dir}: {exc}", code="filesystem_error") from exc

    if st_l is not None:
        if stat.S_ISLNK(st_l.st_mode):
            raise TufCeremonyError(f"out_dir {out_dir} must not be a symlink", code="filesystem_error")
        if not stat.S_ISDIR(st_l.st_mode):
            raise TufCeremonyError(f"out_dir {out_dir} exists and is not a directory", code="filesystem_error")
    else:
        try:
            missing_ancestors: list[Path] = []
            cur_parent = out_dir.parent
            while not cur_parent.exists():
                missing_ancestors.append(cur_parent)
                next_parent = cur_parent.parent
                if next_parent == cur_parent:
                    break
                cur_parent = next_parent
            for anc in reversed(missing_ancestors):
                try:
                    os.mkdir(os.fspath(anc), 0o700)
                except FileExistsError:
                    continue
                os.chmod(os.fspath(anc), 0o700)
            os.mkdir(raw_path, 0o700)
        except OSError as exc:
            raise TufCeremonyError(f"cannot create out_dir {out_dir}: {exc}", code="filesystem_error") from exc

    try:
        dfd = os.open(raw_path, _O_DIR_NOFOLLOW)
    except OSError as exc:
        raise TufCeremonyError(f"cannot safely open out_dir {out_dir}: {exc}", code="filesystem_error") from exc

    try:
        st = os.fstat(dfd)
        if not stat.S_ISDIR(st.st_mode):
            raise TufCeremonyError(f"out_dir {out_dir} is not a directory", code="filesystem_error")
        if hasattr(os, "geteuid") and st.st_uid != os.geteuid():
            raise TufCeremonyError(f"out_dir {out_dir} must be owned by current UID", code="filesystem_error")
        if st.st_mode & 0o022:
            raise TufCeremonyError(
                f"out_dir {out_dir} has group/world write bits ({oct(st.st_mode & 0o777)}); refusing",
                code="filesystem_error",
            )
        os.fchmod(dfd, 0o700)
        return dfd
    except BaseException:
        os.close(dfd)
        raise


def _check_target_slot_at_dfd(dfd: int, filename: str, *, overwrite: bool) -> None:
    try:
        st = os.lstat(filename, dir_fd=dfd)
    except FileNotFoundError:
        return
    except OSError as exc:
        raise TufCeremonyError(f"cannot stat existing {filename}: {exc}", code="filesystem_error") from exc
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise TufCeremonyError(
            f"existing {filename} is not a regular non-symlink file",
            code="filesystem_error",
        )
    if not overwrite:
        raise TufCeremonyError(
            f"trust-root artifact {filename} already exists (pass overwrite=True to replace explicitly)",
            code="filesystem_error",
        )
    if hasattr(os, "geteuid") and st.st_uid != os.geteuid():
        raise TufCeremonyError(f"existing {filename} is not owned by current UID", code="filesystem_error")
    if st.st_nlink != 1:
        raise TufCeremonyError(
            f"existing {filename} has multiple hard links (st_nlink={st.st_nlink}); refusing overwrite",
            code="filesystem_error",
        )


def _stage_private_file_at_dfd(dfd: int, name: str, data: bytes) -> str:
    tmp_name = f".{name}.tmp-{os.getpid()}-{secrets.token_hex(6)}"
    wflags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    fd = os.open(tmp_name, wflags, 0o600, dir_fd=dfd)
    try:
        os.fchmod(fd, 0o600)
        view = memoryview(data)
        off = 0
        while off < len(view):
            n = os.write(fd, view[off:])
            if n <= 0:
                raise OSError(errno.EIO, "short write returning 0 bytes")
            off += n
        _TUF._durable_fsync_fd(fd)
    except BaseException:
        try:
            os.close(fd)
        finally:
            try:
                os.unlink(tmp_name, dir_fd=dfd)
            except OSError:
                pass
        raise
    os.close(fd)
    return tmp_name


# ---------------------------------------------------------------------------
# D41 First-Run Trust-Root Bootstrap
# ---------------------------------------------------------------------------


def bootstrap_trust_root(
    root_bytes: bytes,
    *,
    expected_fingerprint: str | None,
    trust_tier: str = "consented",
    now_utc: datetime.datetime | str | None = None,
    out_dir: Path,
    allow_unverified_tofu: bool = False,
    overwrite: bool = False,
    min_root_threshold: int = DEFAULT_MIN_ROOT_THRESHOLD,
) -> BootstrapReceipt:
    """Enroll a first-run TUF trust root with mandatory D41 out-of-band fingerprint confirmation.

    Fails closed BEFORE creating `out_dir` or writing any file if:
      - `trust_tier` is unknown or `allow_unverified_tofu=True` on `consented`,
      - `min_root_threshold` is invalid (`< 1`) or `< 2` on `consented` devices (§9.11),
      - `expected_fingerprint` is missing/empty (TOFU forbidden on `consented` and strict default),
      - `expected_fingerprint` fails format or SAS checksum validation,
      - `root_bytes` is non-canonical RFC 8785 JCS or structurally invalid,
      - `expected_fingerprint` fails constant-time comparison against computed root fingerprint
        (without echoing the untrusted candidate SHA-256 or SAS),
      - `root.roles.root.threshold < min_root_threshold` (default `2`, refusing 1-of-1/1-of-n roots),
      - `root.json` self-signatures do not satisfy `root.roles.root.threshold` (rejecting duplicates),
      - `now_utc >= root.expires`.
    """
    if not isinstance(trust_tier, str) or trust_tier not in TRUST_TIERS:
        raise TufCeremonyError(
            f"trust_tier must be one of {sorted(TRUST_TIERS)} (got {trust_tier!r})",
            code="invalid_trust_tier",
        )
    if not isinstance(allow_unverified_tofu, bool):
        raise TufCeremonyError(
            "allow_unverified_tofu must be a boolean",
            code="tofu_forbidden",
        )
    if not isinstance(overwrite, bool):
        raise TufCeremonyError("overwrite must be a boolean", code="filesystem_error")

    min_thresh = _validate_min_root_threshold(min_root_threshold, trust_tier=trust_tier)
    now_dt = _coerce_now_utc(now_utc)

    # D41: TOFU is strictly forbidden on consented devices under ALL flags.
    if trust_tier == "consented" and allow_unverified_tofu:
        raise TufCeremonyError(
            "TOFU is strictly forbidden on consented devices (D41); out-of-band fingerprint is mandatory",
            code="tofu_forbidden",
        )

    has_expected = isinstance(expected_fingerprint, str) and len(expected_fingerprint) > 0
    if expected_fingerprint is not None and not isinstance(expected_fingerprint, str):
        raise TufCeremonyError(
            f"expected_fingerprint must be a string or None (got {type(expected_fingerprint).__name__})",
            code="invalid_fingerprint_format",
        )

    if not has_expected:
        if trust_tier == "consented" or not allow_unverified_tofu:
            raise TufCeremonyError(
                f"missing expected_fingerprint for trust_tier={trust_tier!r}: "
                "TOFU is forbidden on consented devices and strict default mode (D41)",
                code="tofu_forbidden",
            )
        fp_mode = "tofu_non_consented"
        fp_target = ""
    else:
        assert expected_fingerprint is not None
        fp_mode, fp_target = _parse_expected_fingerprint(expected_fingerprint)

    # Validate canonical RFC 8785 JCS root structure and compute deterministic fingerprint.
    signed, sigs, verified_root = _parse_root_or_raise(root_bytes, label="bootstrap root.json")
    fp = compute_root_fingerprint(verified_root.raw_bytes, verify_signatures=False)

    # Constant-time fingerprint verification BEFORE quorum/signature acceptance or any disk I/O.
    # Never echo the untrusted candidate SHA-256 or SAS on mismatch (D41 anti-TOFU-steering).
    if has_expected:
        actual = fp.sha256 if fp_mode == "sha256" else fp.sas
        if not hmac.compare_digest(fp_target, actual):
            raise TufCeremonyError(
                f"root fingerprint mismatch ({fp_mode}): candidate root.json does not match "
                "the expected out-of-band fingerprint; untrusted candidate fingerprint withheld "
                "(D41: verify via an independent out-of-band channel)",
                code="fingerprint_mismatch",
            )

    # Enforce root/emergency key disjointness and offline-root quorum floor BEFORE trusting self-signatures (§9.11).
    _check_root_emergency_disjoint(verified_root, label="bootstrap root.json")
    _check_root_quorum_floor(
        verified_root.roles["root"],
        min_root_threshold=min_thresh,
        label="bootstrap root.json",
        version=verified_root.version,
    )

    # Verify root self-signatures satisfy root.roles.root.threshold (distinct Ed25519 keys).
    try:
        verified_signers = _TUF.verify_role_signatures(
            "root",
            signed,
            sigs,
            keys=verified_root.keys,
            role_spec=verified_root.roles["root"],
            label="bootstrap root.json",
        )
    except _TUF.TufReleaseError as exc:
        raise TufCeremonyError(str(exc), code="threshold_not_met") from exc

    # Verify root is not expired at enrollment time.
    if now_dt >= verified_root.expires:
        raise TufCeremonyError(
            f"bootstrap root.json v{verified_root.version} expired at "
            f"{_TUF.format_utc_timestamp(verified_root.expires)} (now={_TUF.format_utc_timestamp(now_dt)})",
            code="root_expired",
        )

    out_path = Path(out_dir)
    root_path = out_path / "root.json"
    receipt_path = out_path / "ceremony-receipt.json"
    receipt = BootstrapReceipt(
        root_path=root_path,
        receipt_path=receipt_path,
        trust_tier=trust_tier,
        enrolled_at_utc=_TUF.format_utc_timestamp(now_dt),
        fingerprint=fp,
        fingerprint_verified=has_expected,
        fingerprint_mode=fp_mode,
        verified_signers=tuple(sorted(verified_signers)),
        min_root_threshold=min_thresh,
    )
    receipt_bytes = _TUF.jcs_bytes(receipt.to_receipt_dict())

    # All cryptographic and policy checks passed; perform atomic 0o700/0o600 writes.
    # Commit `ceremony-receipt.json` BEFORE `root.json` so `root.json` is the final commit point:
    # if any `os.replace` fails, the pinned `root.json` is NEVER left modified on a REFUSED result.
    dfd = _ensure_private_out_dir_dfd(out_path)
    tmp_root: str | None = None
    tmp_receipt: str | None = None
    prior_receipt_bytes: bytes | None = None
    had_prior_receipt = False
    receipt_replaced = False
    try:
        _check_target_slot_at_dfd(dfd, "root.json", overwrite=overwrite)
        _check_target_slot_at_dfd(dfd, "ceremony-receipt.json", overwrite=overwrite)
        if overwrite:
            rflags = (
                os.O_RDONLY
                | getattr(os, "O_NOFOLLOW", 0)
                | getattr(os, "O_NONBLOCK", 0)
                | getattr(os, "O_CLOEXEC", 0)
            )
            try:
                rfd = os.open("ceremony-receipt.json", rflags, dir_fd=dfd)
            except FileNotFoundError:
                rfd = -1
            if rfd >= 0:
                try:
                    rst = os.fstat(rfd)
                    if stat.S_ISREG(rst.st_mode) and rst.st_size <= _TUF.MAX_METADATA_BYTES:
                        chunks: list[bytes] = []
                        total = 0
                        while True:
                            chunk = os.read(rfd, 65536)
                            if not chunk:
                                break
                            total += len(chunk)
                            if total > _TUF.MAX_METADATA_BYTES:
                                break
                            chunks.append(chunk)
                        if total <= _TUF.MAX_METADATA_BYTES:
                            prior_receipt_bytes = b"".join(chunks)
                            had_prior_receipt = True
                finally:
                    os.close(rfd)

        tmp_root = _stage_private_file_at_dfd(dfd, "root.json", verified_root.raw_bytes)
        tmp_receipt = _stage_private_file_at_dfd(dfd, "ceremony-receipt.json", receipt_bytes)
        os.replace(tmp_receipt, "ceremony-receipt.json", src_dir_fd=dfd, dst_dir_fd=dfd)
        tmp_receipt = None
        receipt_replaced = True
        os.replace(tmp_root, "root.json", src_dir_fd=dfd, dst_dir_fd=dfd)
        tmp_root = None
        _TUF._durable_fsync_dir_fd(dfd)
    except TufCeremonyError:
        for leftover in (tmp_root, tmp_receipt):
            if leftover is not None:
                try:
                    os.unlink(leftover, dir_fd=dfd)
                except OSError:
                    pass
        raise
    except OSError as exc:
        for leftover in (tmp_root, tmp_receipt):
            if leftover is not None:
                try:
                    os.unlink(leftover, dir_fd=dfd)
                except OSError:
                    pass
        if receipt_replaced and tmp_root is not None:
            # `root.json` was never modified; best-effort restore/remove non-authoritative receipt.
            if had_prior_receipt and prior_receipt_bytes is not None:
                restore_tmp: str | None = None
                try:
                    restore_tmp = _stage_private_file_at_dfd(dfd, "ceremony-receipt.json", prior_receipt_bytes)
                    os.replace(restore_tmp, "ceremony-receipt.json", src_dir_fd=dfd, dst_dir_fd=dfd)
                    restore_tmp = None
                except OSError:
                    if restore_tmp is not None:
                        try:
                            os.unlink(restore_tmp, dir_fd=dfd)
                        except OSError:
                            pass
            else:
                try:
                    os.unlink("ceremony-receipt.json", dir_fd=dfd)
                except OSError:
                    pass
        raise TufCeremonyError(
            f"failed to durably write trust-root files in {out_path}: {exc}",
            code="filesystem_error",
        ) from exc
    finally:
        os.close(dfd)

    return receipt


# ---------------------------------------------------------------------------
# Chained Root Rotation (`vN -> vN+1`) Verification
# ---------------------------------------------------------------------------


def verify_root_rotation(
    current_root_bytes: bytes,
    next_root_bytes: bytes,
    *,
    now_utc: datetime.datetime | str | None = None,
    min_root_threshold: int = DEFAULT_MIN_ROOT_THRESHOLD,
) -> RotationVerdict:
    """Verify a single TUF chained root rotation `vN -> vN+1` (TUF Spec §5.3).

    Enforces:
      - Canonical RFC 8785 JCS and strict root structure on BOTH `current` and `next`,
      - Offline-root quorum floor (`roles.root.threshold >= min_root_threshold`, default `2`) on
        BOTH `current` and `next` roots (§9.11),
      - `current` itself meets its own root threshold (valid trust anchor),
      - `next.version == current.version + 1` (rejects rollbacks, equal version, and gaps),
      - `next.expires > now_utc` (freeze/expiry protection),
      - `next` is signed by `>= current.roles['root'].threshold` distinct keys from `current`
        AND `>= next.roles['root'].threshold` distinct keys from `next` (no duplicate key IDs).
    """
    min_thresh = _validate_min_root_threshold(min_root_threshold)
    now_dt = _coerce_now_utc(now_utc)

    cur_signed, cur_sigs, cur_root = _parse_root_or_raise(
        current_root_bytes, label="current root.json"
    )
    _check_root_emergency_disjoint(cur_root, label="current root.json")
    _check_root_quorum_floor(
        cur_root.roles["root"],
        min_root_threshold=min_thresh,
        label="current root.json",
        version=cur_root.version,
    )
    try:
        _TUF.verify_role_signatures(
            "root",
            cur_signed,
            cur_sigs,
            keys=cur_root.keys,
            role_spec=cur_root.roles["root"],
            label="current root.json",
        )
    except _TUF.TufReleaseError as exc:
        raise TufCeremonyError(str(exc), code="threshold_not_met") from exc

    nxt_signed, nxt_sigs, nxt_root = _parse_root_or_raise(
        next_root_bytes, label="next root.json"
    )

    expected_version = cur_root.version + 1
    if nxt_root.version != expected_version:
        raise TufCeremonyError(
            f"next root.json version v{nxt_root.version} must equal current version + 1 "
            f"(expected v{expected_version}; rollbacks, equal versions, and gaps are refused)",
            code="invalid_version_transition",
        )

    if now_dt >= nxt_root.expires:
        raise TufCeremonyError(
            f"next root.json v{nxt_root.version} expired at "
            f"{_TUF.format_utc_timestamp(nxt_root.expires)} (now={_TUF.format_utc_timestamp(now_dt)})",
            code="root_expired",
        )

    _check_root_emergency_disjoint(nxt_root, label="next root.json")
    _check_root_quorum_floor(
        nxt_root.roles["root"],
        min_root_threshold=min_thresh,
        label="next root.json",
        version=nxt_root.version,
    )

    try:
        cur_signers = _TUF.verify_role_signatures(
            "root",
            nxt_signed,
            nxt_sigs,
            keys=cur_root.keys,
            role_spec=cur_root.roles["root"],
            label=f"next root.json v{nxt_root.version} (against prior root v{cur_root.version})",
        )
    except _TUF.TufReleaseError as exc:
        raise TufCeremonyError(str(exc), code="rotation_quorum_failed") from exc

    try:
        nxt_signers = _TUF.verify_role_signatures(
            "root",
            nxt_signed,
            nxt_sigs,
            keys=nxt_root.keys,
            role_spec=nxt_root.roles["root"],
            label=f"next root.json v{nxt_root.version} (against new root v{nxt_root.version})",
        )
    except _TUF.TufReleaseError as exc:
        raise TufCeremonyError(str(exc), code="rotation_quorum_failed") from exc

    return RotationVerdict(
        current_version=cur_root.version,
        next_version=nxt_root.version,
        current_sha256=cur_root.sha256,
        next_sha256=nxt_root.sha256,
        next_expires_utc=_TUF.format_utc_timestamp(nxt_root.expires),
        verified_by_current_signers=tuple(sorted(cur_signers)),
        verified_by_next_signers=tuple(sorted(nxt_signers)),
        current_root=cur_root,
        next_root=nxt_root,
    )


# ---------------------------------------------------------------------------
# D42 Emergency Restrictive Metadata Invariant Verification
# ---------------------------------------------------------------------------


def verify_emergency_restriction(
    current_root_bytes: bytes,
    next_root_bytes: bytes,
    *,
    now_utc: datetime.datetime | str | None = None,
    min_root_threshold: int = DEFAULT_MIN_ROOT_THRESHOLD,
) -> RestrictionVerdict:
    """Verify D42 emergency restrictive metadata transition (`current -> next`).

    Proves structurally that `next` can NEVER authorize a new install, widen privileges,
    or add new signing authority without owner consent:
      1. Passes full `verify_root_rotation(current_root_bytes, next_root_bytes, now_utc=now_utc,
         min_root_threshold=min_root_threshold)`.
      2. Adds ZERO new keys to `root.keys` and ZERO new roles to `root.roles`.
      3. For every role present in `next.roles`:
         - `set(next.roles[r].keyids) <= set(current.roles[r].keyids)` (no new or reassigned key),
         - `next.roles[r].threshold >= current.roles[r].threshold` (no threshold relaxation).
      4. `next.expires <= current.expires` (validity window is never extended).
      5. Performs at least ONE strict tightening action (removes a role, removes >= 1 key from
         a role, raises >= 1 role threshold, or strictly shortens expiry); no-op fails closed.
    """
    rotation = verify_root_rotation(
        current_root_bytes,
        next_root_bytes,
        now_utc=now_utc,
        min_root_threshold=min_root_threshold,
    )
    cur = rotation.current_root
    nxt = rotation.next_root

    added_top_keys = sorted(set(nxt.keys.keys()) - set(cur.keys.keys()))
    if added_top_keys:
        raise TufCeremonyError(
            f"emergency restriction cannot add new key(s) {added_top_keys!r} "
            "(D42: non-restrictive change requires owner consent)",
            code="non_restrictive_change_requires_consent",
        )

    added_roles = sorted(set(nxt.roles.keys()) - set(cur.roles.keys()))
    if added_roles:
        raise TufCeremonyError(
            f"emergency restriction cannot add role(s) {added_roles!r} "
            "(D42: non-restrictive change requires owner consent)",
            code="non_restrictive_change_requires_consent",
        )

    removed_roles = tuple(sorted(set(cur.roles.keys()) - set(nxt.roles.keys())))
    removed_role_keys: dict[str, tuple[str, ...]] = {}
    raised_thresholds: dict[str, tuple[int, int]] = {}

    for role_name in sorted(nxt.roles.keys()):
        cur_spec = cur.roles[role_name]
        nxt_spec = nxt.roles[role_name]
        cur_kids = set(cur_spec.keyids)
        nxt_kids = set(nxt_spec.keyids)

        added_for_role = sorted(nxt_kids - cur_kids)
        if added_for_role:
            raise TufCeremonyError(
                f"emergency restriction cannot add key(s) {added_for_role!r} to role {role_name!r} "
                "(D42: non-restrictive change requires owner consent)",
                code="non_restrictive_change_requires_consent",
            )
        if nxt_spec.threshold < cur_spec.threshold:
            raise TufCeremonyError(
                f"emergency restriction cannot lower threshold for role {role_name!r} "
                f"({cur_spec.threshold} -> {nxt_spec.threshold}) "
                "(D42: non-restrictive change requires owner consent)",
                code="non_restrictive_change_requires_consent",
            )

        removed_for_role = tuple(sorted(cur_kids - nxt_kids))
        if removed_for_role:
            removed_role_keys[role_name] = removed_for_role
        if nxt_spec.threshold > cur_spec.threshold:
            raised_thresholds[role_name] = (cur_spec.threshold, nxt_spec.threshold)

    if nxt.expires > cur.expires:
        raise TufCeremonyError(
            f"emergency restriction cannot extend root expiry "
            f"({_TUF.format_utc_timestamp(cur.expires)} -> {_TUF.format_utc_timestamp(nxt.expires)}) "
            "(D42: non-restrictive change requires owner consent)",
            code="non_restrictive_change_requires_consent",
        )

    expiry_tightened = nxt.expires < cur.expires
    removed_key_entries = tuple(sorted(set(cur.keys.keys()) - set(nxt.keys.keys())))
    has_strict_tightening = bool(
        removed_roles or removed_role_keys or raised_thresholds or expiry_tightened
    )
    if not has_strict_tightening:
        raise TufCeremonyError(
            "emergency restriction is a no-op (no role removed, no role key revoked, "
            "no threshold raised, and expiry unchanged)",
            code="no_op_emergency_restriction",
        )

    delta = RestrictionDelta(
        removed_roles=removed_roles,
        removed_role_keys=removed_role_keys,
        raised_thresholds=raised_thresholds,
        removed_key_entries=removed_key_entries,
        expiry_tightened=expiry_tightened,
        previous_expires_utc=_TUF.format_utc_timestamp(cur.expires),
        next_expires_utc=_TUF.format_utc_timestamp(nxt.expires),
    )
    return RestrictionVerdict(
        rotation=rotation,
        delta=delta,
        strictly_restrictive=True,
        requires_owner_consent=False,
    )


# ---------------------------------------------------------------------------
# Standalone CLI (`python3 -I -S tools/tuf_ceremony.py ...`)
# ---------------------------------------------------------------------------


def _read_metadata_file(path: Path, *, label: str) -> bytes:
    try:
        return _TUF.read_regular_file_nofollow(
            path, max_bytes=_TUF.MAX_METADATA_BYTES, label=label
        )
    except _TUF.TufReleaseError as exc:
        raise TufCeremonyError(str(exc), code="filesystem_error") from exc


def _read_fingerprint_file(path: Path) -> str:
    try:
        raw = _TUF.read_regular_file_nofollow(
            path, max_bytes=MAX_FINGERPRINT_FILE_BYTES, label="--expected-fingerprint-file"
        )
    except _TUF.TufReleaseError as exc:
        raise TufCeremonyError(str(exc), code="filesystem_error") from exc
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise TufCeremonyError(
            f"--expected-fingerprint-file is not valid UTF-8: {exc}",
            code="invalid_fingerprint_format",
        ) from exc
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    if len(lines) != 1:
        raise TufCeremonyError(
            f"--expected-fingerprint-file must contain exactly one non-empty fingerprint line (got {len(lines)})",
            code="invalid_fingerprint_format",
        )
    return lines[0]


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="tuf_ceremony.py",
        description=(
            "Pure-stdlib TUF first-run bootstrap ceremony (D41), root rotation, "
            "and emergency restrictive metadata verifier (D42)."
        ),
    )
    sub = p.add_subparsers(dest="cmd", required=True)

    fp_p = sub.add_parser(
        "fingerprint",
        help="Compute deterministic SHA-256 and checksummed SAS fingerprint for canonical root.json.",
    )
    fp_p.add_argument("--root", type=Path, required=True, help="Path to canonical root.json.")
    fp_p.add_argument(
        "--verify-signatures",
        action="store_true",
        help="Also verify offline-root quorum floor and root self-signatures.",
    )
    fp_p.add_argument(
        "--min-root-threshold",
        type=int,
        default=DEFAULT_MIN_ROOT_THRESHOLD,
        help=(
            f"Minimum required roles.root.threshold when --verify-signatures is set "
            f"(default: {DEFAULT_MIN_ROOT_THRESHOLD})."
        ),
    )
    fp_p.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON output.")

    bs_p = sub.add_parser(
        "bootstrap",
        help="Enroll a first-run trust root with D41 out-of-band fingerprint confirmation.",
    )
    bs_p.add_argument("--root", type=Path, required=True, help="Candidate canonical root.json.")
    fp_group = bs_p.add_mutually_exclusive_group()
    fp_group.add_argument(
        "--expected-fingerprint",
        default=None,
        help="Out-of-band SHA-256 (raw, sha256:, or 16x4 grouped) or checksummed SAS.",
    )
    fp_group.add_argument(
        "--expected-fingerprint-file",
        type=Path,
        default=None,
        help="Regular file containing a single expected root fingerprint line (machine-assisted DC-20 compare).",
    )
    bs_p.add_argument(
        "--trust-tier",
        choices=sorted(TRUST_TIERS),
        default="consented",
        help="Device trust tier (default: consented; TOFU is always refused on consented).",
    )
    bs_p.add_argument(
        "--allow-unverified-tofu",
        action="store_true",
        help="Explicit opt-in for non-consented lab bootstrap only (always refused for consented).",
    )
    bs_p.add_argument(
        "--min-root-threshold",
        type=int,
        default=DEFAULT_MIN_ROOT_THRESHOLD,
        help=(
            f"Minimum required roles.root.threshold (default: {DEFAULT_MIN_ROOT_THRESHOLD}; "
            "values < 2 are forbidden on consented devices)."
        ),
    )
    bs_p.add_argument("--now", default=None, help="Override UTC RFC 3339 timestamp (testing).")
    bs_p.add_argument(
        "--out-dir",
        type=Path,
        required=True,
        help="Private destination directory (0700) for pinned root.json and ceremony-receipt.json.",
    )
    bs_p.add_argument(
        "--overwrite",
        action="store_true",
        help="Explicitly allow replacing an existing regular root.json and receipt.",
    )
    bs_p.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON output.")

    rot_p = sub.add_parser(
        "verify-rotation",
        help="Verify chained TUF root rotation vN -> vN+1 (dual threshold signatures).",
    )
    rot_p.add_argument("--current-root", type=Path, required=True, help="Pinned current root.json (vN).")
    rot_p.add_argument("--next-root", type=Path, required=True, help="Candidate next root.json (vN+1).")
    rot_p.add_argument(
        "--min-root-threshold",
        type=int,
        default=DEFAULT_MIN_ROOT_THRESHOLD,
        help=(
            f"Minimum required roles.root.threshold on both current and next roots "
            f"(default: {DEFAULT_MIN_ROOT_THRESHOLD})."
        ),
    )
    rot_p.add_argument("--now", default=None, help="Override UTC RFC 3339 timestamp (testing).")
    rot_p.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON output.")

    em_p = sub.add_parser(
        "verify-emergency-restriction",
        help="Verify D42 strictly restrictive emergency root rotation (no new keys, no lowered thresholds).",
    )
    em_p.add_argument("--current-root", type=Path, required=True, help="Pinned current root.json (vN).")
    em_p.add_argument("--next-root", type=Path, required=True, help="Candidate restrictive root.json (vN+1).")
    em_p.add_argument(
        "--min-root-threshold",
        type=int,
        default=DEFAULT_MIN_ROOT_THRESHOLD,
        help=(
            f"Minimum required roles.root.threshold on both current and next roots "
            f"(default: {DEFAULT_MIN_ROOT_THRESHOLD})."
        ),
    )
    em_p.add_argument("--now", default=None, help="Override UTC RFC 3339 timestamp (testing).")
    em_p.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON output.")

    return p


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    try:
        if args.cmd == "fingerprint":
            raw = _read_metadata_file(args.root, label="--root")
            fp = compute_root_fingerprint(
                raw,
                verify_signatures=args.verify_signatures,
                min_root_threshold=args.min_root_threshold,
            )
            payload: dict[str, Any] = {"ok": True, **fp.to_dict()}
            if args.as_json:
                sys.stdout.write(json.dumps(payload, indent=2, sort_keys=True) + "\n")
            else:
                sys.stdout.write(
                    f"root v{fp.version} (threshold {fp.root_threshold}-of-{len(fp.root_keyids)}, "
                    f"expires {fp.expires_utc})\n"
                    f"  sha256:  {fp.sha256_prefixed}\n"
                    f"  grouped: {fp.grouped_sha256}\n"
                    f"  sas:     {fp.sas}\n"
                )
            return 0

        if args.cmd == "bootstrap":
            raw = _read_metadata_file(args.root, label="--root")
            expected = (
                _read_fingerprint_file(args.expected_fingerprint_file)
                if args.expected_fingerprint_file is not None
                else args.expected_fingerprint
            )
            receipt = bootstrap_trust_root(
                raw,
                expected_fingerprint=expected,
                trust_tier=args.trust_tier,
                now_utc=args.now,
                out_dir=args.out_dir,
                allow_unverified_tofu=args.allow_unverified_tofu,
                overwrite=args.overwrite,
                min_root_threshold=args.min_root_threshold,
            )
            payload = {
                "ok": True,
                "receipt": receipt.to_receipt_dict(),
                "receipt_path": os.fspath(receipt.receipt_path),
                "root_path": os.fspath(receipt.root_path),
            }
            if args.as_json:
                sys.stdout.write(json.dumps(payload, indent=2, sort_keys=True) + "\n")
            else:
                sys.stdout.write(
                    f"tuf-ceremony: bootstrapped root v{receipt.fingerprint.version} "
                    f"(tier={receipt.trust_tier}, mode={receipt.fingerprint_mode}, "
                    f"sas={receipt.fingerprint.sas}) -> {receipt.root_path}\n"
                )
            return 0

        if args.cmd == "verify-rotation":
            cur_raw = _read_metadata_file(args.current_root, label="--current-root")
            nxt_raw = _read_metadata_file(args.next_root, label="--next-root")
            verdict = verify_root_rotation(
                cur_raw,
                nxt_raw,
                now_utc=args.now,
                min_root_threshold=args.min_root_threshold,
            )
            payload = {"ok": True, **verdict.to_dict()}
            if args.as_json:
                sys.stdout.write(json.dumps(payload, indent=2, sort_keys=True) + "\n")
            else:
                sys.stdout.write(
                    f"tuf-ceremony: verified root rotation v{verdict.current_version} -> "
                    f"v{verdict.next_version} (expires {verdict.next_expires_utc})\n"
                )
            return 0

        if args.cmd == "verify-emergency-restriction":
            cur_raw = _read_metadata_file(args.current_root, label="--current-root")
            nxt_raw = _read_metadata_file(args.next_root, label="--next-root")
            verdict = verify_emergency_restriction(
                cur_raw,
                nxt_raw,
                now_utc=args.now,
                min_root_threshold=args.min_root_threshold,
            )
            payload = {"ok": True, **verdict.to_dict()}
            if args.as_json:
                sys.stdout.write(json.dumps(payload, indent=2, sort_keys=True) + "\n")
            else:
                sys.stdout.write(
                    f"tuf-ceremony: verified D42 emergency restriction v{verdict.rotation.current_version} -> "
                    f"v{verdict.rotation.next_version} (strictly_restrictive=true, requires_owner_consent=false)\n"
                )
            return 0

        return 2
    except TufCeremonyError as exc:
        if getattr(args, "as_json", False):
            err_payload = {"code": exc.code, "error": exc.detail, "ok": False}
            sys.stdout.write(json.dumps(err_payload, indent=2, sort_keys=True) + "\n")
        sys.stderr.write(f"{exc}\n")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
