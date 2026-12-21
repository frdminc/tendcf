#!/usr/bin/env python3
"""Pure-stdlib Stage 9 peer pull & content-check handshake verifier (D50, §9.11, §13 Stage 9).

Runs under `python3 -I -S -W error` with zero third-party dependencies and zero
imports from `compiler/`, `plugins/`, `contrib/`, or `tendcf` (enforced by
`tools/device_boundary_lint.py`).

Implements the Stage 9 peer-pull delivery and content-check handshake boundary:
  - D50 core invariant ("Delivery never authorizes"): transport authentication
    and `PeerPolicy` allowlists decide ONLY which peers we fetch bytes from;
    they NEVER authorize applying a release, NEVER grant or synthesize owner
    consent (`E4`), NEVER advance durable `hwm.json`, and NEVER write live
    committed state or `host_specific.json`.
  - TUF delivery content-check handshake reusing `tools/tuf_release.py` primitives
    at an explicit UTC timestamp (`now_utc`): canonical RFC 8785 JCS, Ed25519
    threshold signatures, N->N+1 root rotation chains, freeze/expiry checks,
    emergency revocation, read-only local anti-rollback/equivocation floor,
    monotonic staging-channel anti-regression floor, pinned `host_id` (+ optional
    `host_key`) binding, `policy-tree.tar` pin binding, and Schema v11
    content-addressed blob/tree verification.
    NOTE (D50 3-of-4 scope, F6): `peer_pull.py` verifies 3 of D50's 4 checks
    (signed by trusted keys, fresh, names this device/target) and intentionally
    does NOT perform the 4th check (owner approval record verification). That
    enforcement stays strictly in `tools/tendcf_validate.py`; `status="staged"`
    and `verify-bundle` success mean delivery-only candidate verification, NEVER
    "handshake complete / authorized to apply".
  - Pluggable `PeerSource` transport protocol with safe local transports
    (`DirectoryPeerSource` using step-by-step `O_NOFOLLOW`/`O_DIRECTORY` +
    regular-file/single-link/size-cap checks, and `TarBundlePeerSource` using
    strict USTAR validation) plus ordered multi-peer failover.
  - L6-clean sanitized `PeerAttempt` diagnostics: fixed typed error codes and
    bounded opaque templates only (zero raw peer payload bytes, zero raw
    exception echoes, zero leaked paths/secrets).
  - Atomic private candidate staging (`0o700` dirs, `0o600` files, `fsync`)
    with deterministic JSON `PullResult` receipts and zero leftover temporary
    directories on any failure path.
"""

from __future__ import annotations

import argparse
import contextlib
import dataclasses
import datetime
import errno
import fcntl
import hmac
import importlib.util
import io
import json
import os
import re
import secrets
import shutil
import stat
import sys
import tarfile
import tempfile
from pathlib import Path
from typing import Any, Iterator, Mapping, Protocol, Sequence


# ---------------------------------------------------------------------------
# Safe sibling loader for `tools/tuf_release.py` (no sys.path mutation)
# ---------------------------------------------------------------------------


def _load_tuf_sibling() -> Any:
    mod_name = "_peer_pull_tuf_release"
    existing = sys.modules.get(mod_name)
    if existing is not None:
        return existing
    sibling = Path(__file__).resolve().with_name("tuf_release.py")
    try:
        st = os.lstat(os.fspath(sibling))
    except OSError as exc:
        raise RuntimeError(f"missing sibling tuf_release.py at {sibling}") from exc
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise RuntimeError(f"refusing symlink or non-regular sibling {sibling}")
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


_TUF = _load_tuf_sibling()


# ---------------------------------------------------------------------------
# Constants, bounds, and closed L6 error-code taxonomy
# ---------------------------------------------------------------------------

RECEIPT_SCHEMA_VERSION = 1
CANDIDATE_RECEIPT_NAME = "pull-receipt.json"
CANDIDATES_SUBDIR_NAME = "candidates"
LATEST_LINK_NAME = "latest"
STAGING_LOCK_NAME = ".staging.lock"

DEFAULT_MAX_BUNDLE_BYTES = 64 * 1024 * 1024
HARD_MAX_BUNDLE_BYTES = 256 * 1024 * 1024
DEFAULT_MAX_FILES = 256
HARD_MAX_FILES = 4096
DEFAULT_MAX_METADATA_BYTES: int = _TUF.MAX_METADATA_BYTES
DEFAULT_MAX_ROOT_ROTATION_STEPS = 64
MAX_RECEIPT_BYTES = 1024 * 1024
MAX_DIAGNOSTIC_LEN = 200

EXIT_OK = 0
EXIT_REFUSED = 1
EXIT_USAGE = 2

HOST_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z")
PEER_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:@-]{0,127}\Z")
FINGERPRINT_RE = re.compile(r"^(?:ed25519|sha256):[0-9a-f]{64}\Z")
ROOT_UPDATE_NAME_RE = re.compile(r"^([1-9][0-9]{0,9})\.root\.json\Z")
CANDIDATE_DIR_NAME_RE = re.compile(r"^v[1-9][0-9]{0,17}-[0-9a-f]{16}(?:-ts[1-9][0-9]{0,17}-[0-9a-f]{8}(?:-[0-9a-f]{8})?)?\Z")

METADATA_FILENAMES = frozenset({"timestamp.json", "snapshot.json", "targets.json"})
LIVE_STATE_SENTINELS = frozenset(
    {
        "hwm.json",
        "host_specific.json",
        "device-config.json",
        "trusted-root.json",
        "current",
    }
)
SUPPORTED_GOAL_SCHEMA_VERSIONS = frozenset({9, 11})

PEER_ERROR_CODES = frozenset(
    {
        "staged",
        "up_to_date",
        "policy_error",
        "peer_not_allowed",
        "peer_fingerprint_mismatch",
        "peer_unreachable",
        "peer_io_error",
        "unsafe_path",
        "symlink_refused",
        "hardlink_refused",
        "non_regular_file",
        "bundle_size_cap_exceeded",
        "file_count_cap_exceeded",
        "metadata_invalid",
        "signature_invalid",
        "metadata_expired",
        "rollback_detected",
        "equivocation_detected",
        "version_revoked",
        "root_chain_invalid",
        "host_target_missing",
        "host_key_mismatch",
        "policy_tree_pin_mismatch",
        "target_hash_mismatch",
        "target_length_mismatch",
        "goal_invalid",
        "schema_version_above_ceiling",
        "tar_unsafe",
        "staging_error",
    }
)

_O_DIR_NOFOLLOW = (
    os.O_RDONLY
    | getattr(os, "O_DIRECTORY", 0)
    | getattr(os, "O_NOFOLLOW", 0)
    | getattr(os, "O_CLOEXEC", 0)
)
_O_FILE_NOFOLLOW = (
    os.O_RDONLY
    | getattr(os, "O_NOFOLLOW", 0)
    | getattr(os, "O_NONBLOCK", 0)
    | getattr(os, "O_CLOEXEC", 0)
)


# ---------------------------------------------------------------------------
# Exceptions & L6 diagnostic sanitizer
# ---------------------------------------------------------------------------


def _sanitize_diagnostic(text: str, *, max_len: int = MAX_DIAGNOSTIC_LEN) -> str:
    """Enforce bounded ASCII-printable L6 diagnostic strings (zero raw untrusted payloads)."""
    cleaned = "".join(ch if 0x20 <= ord(ch) <= 0x7E else " " for ch in text)
    collapsed = " ".join(cleaned.split())
    if len(collapsed) > max_len:
        return collapsed[: max_len - 3] + "..."
    return collapsed


class PeerPullError(ValueError):
    """Fail-closed per-peer delivery or content-check handshake refusal."""

    def __init__(self, code: str, safe_detail: str) -> None:
        if code not in PEER_ERROR_CODES:
            code = "metadata_invalid"
        self.code = code
        self.safe_detail = _sanitize_diagnostic(safe_detail)
        super().__init__(f"{self.code}: {self.safe_detail}")


class PeerPolicyError(PeerPullError):
    """Fail-closed local configuration, policy, or staging boundary error (never fails over)."""

    def __init__(self, safe_detail: str, *, code: str = "policy_error") -> None:
        super().__init__(code, safe_detail)


# ---------------------------------------------------------------------------
# Strict validators for local inputs & bundle paths
# ---------------------------------------------------------------------------


def validate_host_id(host_id: Any) -> str:
    if not isinstance(host_id, str) or not HOST_ID_RE.match(host_id) or host_id in (".", ".."):
        raise PeerPolicyError("invalid host_id format")
    return host_id


def validate_peer_id(peer_id: Any, *, as_policy_error: bool = False) -> str:
    if not isinstance(peer_id, str) or not PEER_ID_RE.match(peer_id) or peer_id in (".", ".."):
        if as_policy_error:
            raise PeerPolicyError("invalid peer_id format")
        raise PeerPullError("peer_not_allowed", "invalid peer identifier")
    return peer_id


def validate_fingerprint(fp: Any, *, as_policy_error: bool = False) -> str:
    if not isinstance(fp, str) or not FINGERPRINT_RE.match(fp):
        if as_policy_error:
            raise PeerPolicyError("invalid peer transport fingerprint format")
        raise PeerPullError("peer_fingerprint_mismatch", "invalid transport fingerprint format")
    return fp


def _validate_positive_int_cap(val: Any, *, label: str, minimum: int, maximum: int) -> int:
    if isinstance(val, bool) or not isinstance(val, int) or val < minimum or val > maximum:
        raise PeerPolicyError(f"{label} must be an integer in [{minimum}, {maximum}]")
    return val


def _validate_nonneg_int(val: Any, *, label: str, maximum: int = _TUF.MAX_SAFE_INT) -> int:
    if isinstance(val, bool) or not isinstance(val, int) or val < 0 or val > maximum:
        raise PeerPolicyError(f"{label} must be an integer in [0, {maximum}]")
    return val


def normalize_utc_now(now_utc: datetime.datetime | str) -> datetime.datetime:
    """Require an explicit UTC timestamp (no implicit wall-clock drift surprises)."""
    if isinstance(now_utc, str):
        try:
            return _TUF.parse_utc_timestamp(now_utc, label="now_utc")
        except _TUF.TufReleaseError as exc:
            raise PeerPolicyError("invalid now_utc timestamp (expected RFC 3339 UTC)") from exc
    if not isinstance(now_utc, datetime.datetime):
        raise PeerPolicyError("now_utc must be an aware UTC datetime or RFC 3339 UTC string")
    if now_utc.tzinfo is None or now_utc.utcoffset() is None:
        raise PeerPolicyError("now_utc must be timezone-aware UTC (naive datetimes refused)")
    return now_utc.astimezone(datetime.timezone.utc)


def _validate_bundle_rel_path(rel_path: Any) -> tuple[str, ...]:
    """Validate that `rel_path` is a canonical, traversal-free TUF bundle path."""
    if not isinstance(rel_path, str) or not rel_path:
        raise PeerPullError("unsafe_path", "empty bundle path refused")
    if rel_path.startswith("/") or "\\" in rel_path or "\x00" in rel_path:
        raise PeerPullError("unsafe_path", "absolute or malformed bundle path refused")
    parts = rel_path.split("/")
    for part in parts:
        if not part or part in (".", ".."):
            raise PeerPullError("unsafe_path", "path traversal component refused")
    if (
        rel_path not in METADATA_FILENAMES
        and ROOT_UPDATE_NAME_RE.match(rel_path) is None
        and _TUF.TARGET_PATH_RE.match(rel_path) is None
    ):
        raise PeerPullError("unsafe_path", "disallowed bundle relative path refused")
    return tuple(parts)


# ---------------------------------------------------------------------------
# Data models: LocalStateFloor, PeerPolicy, PeerAttempt, VerifiedBundle, PullResult
# ---------------------------------------------------------------------------


@dataclasses.dataclass(frozen=True)
class LocalStateFloor:
    """Read-only local anti-rollback floor. NEVER mutated by `peer_pull.py` (D50)."""

    hwm: Any | None = None  # _TUF.HighWaterMarkState | None
    min_root_version: int = 0
    min_timestamp_version: int = 0
    min_snapshot_version: int = 0
    min_targets_version: int = 0
    min_release_version: int = 0
    hwm_path: Path | None = None

    def __post_init__(self) -> None:
        if self.hwm is not None and not isinstance(self.hwm, _TUF.HighWaterMarkState):
            to_dict = getattr(self.hwm, "to_dict", None)
            if not callable(to_dict):
                raise PeerPolicyError("LocalStateFloor.hwm must be HighWaterMarkState or None")
            try:
                normalized = _TUF.HighWaterMarkState.from_bytes(_TUF.jcs_bytes(to_dict()))
            except (ValueError, TypeError, _TUF.TufReleaseError) as exc:
                raise PeerPolicyError("LocalStateFloor.hwm is not a valid HighWaterMarkState") from exc
            object.__setattr__(self, "hwm", normalized)
        _validate_nonneg_int(self.min_root_version, label="min_root_version")
        _validate_nonneg_int(self.min_timestamp_version, label="min_timestamp_version")
        _validate_nonneg_int(self.min_snapshot_version, label="min_snapshot_version")
        _validate_nonneg_int(self.min_targets_version, label="min_targets_version")
        _validate_nonneg_int(self.min_release_version, label="min_release_version")

    @classmethod
    def from_hwm_path(
        cls,
        hwm_path: Path | None,
        *,
        min_release_version: int = 0,
    ) -> "LocalStateFloor":
        """Load local `hwm.json` strictly read-only (`O_NOFOLLOW`, never creates lock or state files)."""
        _validate_nonneg_int(min_release_version, label="min_release_version")
        if hwm_path is None:
            return cls(hwm=None, min_release_version=min_release_version, hwm_path=None)
        resolved_path = Path(hwm_path)
        try:
            st = os.lstat(os.fspath(resolved_path))
        except FileNotFoundError:
            return cls(hwm=None, min_release_version=min_release_version, hwm_path=resolved_path)
        except OSError as exc:
            raise PeerPolicyError("unable to stat read-only local hwm file") from exc
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
            raise PeerPolicyError("local hwm path must be a regular non-symlink file")
        try:
            raw = _TUF.read_regular_file_nofollow(resolved_path, max_bytes=65536, label="local hwm.json")
            hwm = _TUF.HighWaterMarkState.from_bytes(raw)
        except _TUF.TufReleaseError as exc:
            raise PeerPolicyError("corrupt or invalid local hwm.json") from exc
        return cls(hwm=hwm, min_release_version=min_release_version, hwm_path=resolved_path)


@dataclasses.dataclass(frozen=True)
class PeerPolicy:
    """Transport-level peer admission policy & resource caps (D50: NEVER grants content trust)."""

    allowed_peer_ids: frozenset[str] | None = None
    pinned_fingerprints: Mapping[str, str] = dataclasses.field(default_factory=dict)
    require_allowlist: bool = False
    require_fingerprint: bool = False
    max_bundle_bytes: int = DEFAULT_MAX_BUNDLE_BYTES
    max_files: int = DEFAULT_MAX_FILES
    max_metadata_bytes: int = DEFAULT_MAX_METADATA_BYTES
    max_root_rotation_steps: int = DEFAULT_MAX_ROOT_ROTATION_STEPS

    def __post_init__(self) -> None:
        if not isinstance(self.require_allowlist, bool):
            raise PeerPolicyError("require_allowlist must be boolean")
        if not isinstance(self.require_fingerprint, bool):
            raise PeerPolicyError("require_fingerprint must be boolean")
        if self.allowed_peer_ids is not None:
            if not isinstance(self.allowed_peer_ids, (set, frozenset)):
                raise PeerPolicyError("allowed_peer_ids must be a set or frozenset")
            for pid in self.allowed_peer_ids:
                validate_peer_id(pid, as_policy_error=True)
        elif self.require_allowlist:
            raise PeerPolicyError("require_allowlist=True requires explicit allowed_peer_ids")
        if not isinstance(self.pinned_fingerprints, Mapping):
            raise PeerPolicyError("pinned_fingerprints must be a mapping")
        for pid, fp in self.pinned_fingerprints.items():
            validate_peer_id(pid, as_policy_error=True)
            validate_fingerprint(fp, as_policy_error=True)
        _validate_positive_int_cap(
            self.max_bundle_bytes,
            label="max_bundle_bytes",
            minimum=1024,
            maximum=HARD_MAX_BUNDLE_BYTES,
        )
        _validate_positive_int_cap(
            self.max_files,
            label="max_files",
            minimum=5,
            maximum=HARD_MAX_FILES,
        )
        _validate_positive_int_cap(
            self.max_metadata_bytes,
            label="max_metadata_bytes",
            minimum=1024,
            maximum=_TUF.MAX_METADATA_BYTES,
        )
        _validate_positive_int_cap(
            self.max_root_rotation_steps,
            label="max_root_rotation_steps",
            minimum=1,
            maximum=256,
        )

    def check_peer(self, peer_id: str, transport_fingerprint: str | None) -> None:
        """Enforce transport-only peer allowlist & fingerprint pinning (orthogonal to TUF trust)."""
        pid = validate_peer_id(peer_id)
        if self.allowed_peer_ids is not None and pid not in self.allowed_peer_ids:
            raise PeerPullError("peer_not_allowed", f"peer {pid} is not in transport allowlist")
        expected_fp = self.pinned_fingerprints.get(pid)
        if expected_fp is not None or self.require_fingerprint:
            if expected_fp is None or transport_fingerprint is None:
                raise PeerPullError(
                    "peer_fingerprint_mismatch",
                    f"peer {pid} missing required pinned transport fingerprint",
                )
            actual_fp = validate_fingerprint(transport_fingerprint)
            if not hmac.compare_digest(actual_fp, expected_fp):
                raise PeerPullError(
                    "peer_fingerprint_mismatch",
                    f"peer {pid} transport fingerprint mismatch",
                )


@dataclasses.dataclass(frozen=True)
class PeerAttempt:
    """L6-clean sanitized diagnostic record for a single peer pull attempt."""

    peer_id: str
    outcome: str  # "staged" | "up-to-date" | "rejected" | "error"
    code: str
    reason: str
    bytes_fetched: int = 0
    files_fetched: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "peer_id": self.peer_id,
            "outcome": self.outcome,
            "code": self.code,
            "reason": self.reason,
            "bytes_fetched": self.bytes_fetched,
            "files_fetched": self.files_fetched,
        }


@dataclasses.dataclass(frozen=True)
class VerifiedBundle:
    """In-memory cryptographically verified candidate bundle for one pinned host."""

    peer_id: str
    host_id: str
    host_key: str
    schema_version: int
    root_version: int
    root_sha256: str
    timestamp_version: int
    timestamp_sha256: str
    snapshot_version: int
    snapshot_sha256: str
    targets_version: int
    targets_sha256: str
    release_version: int
    goal_target_path: str
    goal_sha256: str
    policy_tree_sha256: str
    required_content_targets: tuple[str, ...]
    target_digests: Mapping[str, str]
    verified_at: str
    files: Mapping[str, bytes]
    bytes_fetched: int
    files_fetched: int

    def metadata_digests(self) -> dict[str, str]:
        return {
            "root": f"sha256:{self.root_sha256}",
            "timestamp": f"sha256:{self.timestamp_sha256}",
            "snapshot": f"sha256:{self.snapshot_sha256}",
            "targets": f"sha256:{self.targets_sha256}",
        }

    def to_summary_dict(self) -> dict[str, Any]:
        return {
            "schema_version": RECEIPT_SCHEMA_VERSION,
            "ok": True,
            "delivery_only": True,
            "peer_id": self.peer_id,
            "host_id": self.host_id,
            "host_key": self.host_key,
            "goal_schema_version": self.schema_version,
            "release_version": self.release_version,
            "root_version": self.root_version,
            "snapshot_version": self.snapshot_version,
            "timestamp_version": self.timestamp_version,
            "metadata_digests": self.metadata_digests(),
            "goal_target_path": self.goal_target_path,
            "required_content_targets": list(self.required_content_targets),
            "target_digests": {k: self.target_digests[k] for k in sorted(self.target_digests)},
            "verified_at": self.verified_at,
        }


@dataclasses.dataclass(frozen=True)
class PullResult:
    """Deterministic Stage 9 peer-pull receipt (`D50`: delivery only, zero consent/approval flags)."""

    status: str  # "staged" | "up-to-date" | "failed"
    host_id: str
    host_key: str | None
    peer_id: str | None
    staged_dir: str | None
    receipt_path: str | None
    release_version: int | None
    root_version: int | None
    snapshot_version: int | None
    timestamp_version: int | None
    metadata_digests: Mapping[str, str]
    target_digests: Mapping[str, str]
    goal_target_path: str | None
    required_content_targets: tuple[str, ...]
    verified_at: str
    attempts: tuple[PeerAttempt, ...]
    delivery_only: bool = True

    def __post_init__(self) -> None:
        if self.status not in ("staged", "up-to-date", "failed"):
            raise PeerPolicyError("invalid PullResult status")
        if self.delivery_only is not True:
            raise PeerPolicyError("D50 invariant violated: PullResult.delivery_only must always be True")

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": RECEIPT_SCHEMA_VERSION,
            "status": self.status,
            "delivery_only": True,
            "host_id": self.host_id,
            "host_key": self.host_key,
            "peer_id": self.peer_id,
            "staged_dir": self.staged_dir,
            "receipt_path": self.receipt_path,
            "release_version": self.release_version,
            "root_version": self.root_version,
            "snapshot_version": self.snapshot_version,
            "timestamp_version": self.timestamp_version,
            "metadata_digests": {k: self.metadata_digests[k] for k in sorted(self.metadata_digests)},
            "target_digests": {k: self.target_digests[k] for k in sorted(self.target_digests)},
            "goal_target_path": self.goal_target_path,
            "required_content_targets": list(self.required_content_targets),
            "verified_at": self.verified_at,
            "attempts": [a.to_dict() for a in self.attempts],
        }


# ---------------------------------------------------------------------------
# Pluggable PeerSource protocol & safe local transports
# ---------------------------------------------------------------------------


class PeerSource(Protocol):
    """Transport abstraction for Stage 9 peer release mirrors (directory, tar, future HTTP/SSH/LAN)."""

    @property
    def peer_id(self) -> str: ...

    @property
    def transport_fingerprint(self) -> str | None: ...

    def list_root_updates(self) -> Sequence[str]:
        """Return candidate `<N>.root.json` filenames offered by this peer."""
        ...

    def fetch_file(self, rel_path: str, *, max_bytes: int) -> bytes:
        """Fetch raw bytes for canonical bundle path `rel_path`, failing closed above `max_bytes`."""
        ...


def _open_dir_nofollow(path: Path) -> int:
    try:
        return os.open(os.fspath(path), _O_DIR_NOFOLLOW)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise PeerPullError("symlink_refused", "peer mirror directory is a symlink") from exc
        if exc.errno == errno.ENOTDIR:
            raise PeerPullError("non_regular_file", "peer mirror path is not a directory") from exc
        if exc.errno in (errno.ENOENT, errno.EACCES, errno.EPERM):
            raise PeerPullError("peer_unreachable", "peer mirror directory unreachable") from exc
        raise PeerPullError("peer_io_error", "cannot open peer mirror directory") from exc


def _read_regular_single_link_in_dfd(root_dfd: int, parts: Sequence[str], *, max_bytes: int) -> bytes:
    """Traverse `parts` from `root_dfd` via `O_NOFOLLOW | O_DIRECTORY`, refusing symlinks/hardlinks/FIFOs."""
    if not parts:
        raise PeerPullError("unsafe_path", "empty file path refused")
    cur_fd = os.dup(root_dfd)
    try:
        for comp in parts[:-1]:
            try:
                nxt_fd = os.open(comp, _O_DIR_NOFOLLOW, dir_fd=cur_fd)
            except OSError as exc:
                if exc.errno == errno.ELOOP:
                    raise PeerPullError("symlink_refused", "symlink component refused in peer mirror") from exc
                if exc.errno == errno.ENOTDIR:
                    raise PeerPullError("non_regular_file", "non-directory component in peer mirror") from exc
                if exc.errno == errno.ENOENT:
                    raise PeerPullError("peer_io_error", "missing bundle file in peer mirror") from exc
                raise PeerPullError("peer_io_error", "cannot traverse peer mirror directory") from exc
            os.close(cur_fd)
            cur_fd = nxt_fd

        try:
            leaf_fd = os.open(parts[-1], _O_FILE_NOFOLLOW, dir_fd=cur_fd)
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise PeerPullError("symlink_refused", "symlink target refused in peer mirror") from exc
            if exc.errno == errno.ENOENT:
                raise PeerPullError("peer_io_error", "missing bundle file in peer mirror") from exc
            if exc.errno == errno.EISDIR:
                raise PeerPullError("non_regular_file", "directory where regular bundle file expected") from exc
            raise PeerPullError("peer_io_error", "cannot open bundle file in peer mirror") from exc

        try:
            st = os.fstat(leaf_fd)
            if not stat.S_ISREG(st.st_mode):
                raise PeerPullError("non_regular_file", "non-regular file refused in peer mirror")
            if st.st_nlink != 1:
                raise PeerPullError("hardlink_refused", "hardlinked file refused in peer mirror")
            if st.st_size > max_bytes:
                raise PeerPullError("bundle_size_cap_exceeded", "peer file exceeds byte size cap")
            chunks: list[bytes] = []
            total = 0
            while True:
                buf = os.read(leaf_fd, 65536)
                if not buf:
                    break
                total += len(buf)
                if total > max_bytes:
                    raise PeerPullError(
                        "bundle_size_cap_exceeded",
                        "peer file exceeded byte size cap while reading",
                    )
                chunks.append(buf)
            return b"".join(chunks)
        finally:
            os.close(leaf_fd)
    finally:
        os.close(cur_fd)


class DirectoryPeerSource:
    """Safe local directory-mirror `PeerSource` enforcing `O_NOFOLLOW`, `S_ISREG`, and `st_nlink == 1`."""

    def __init__(
        self,
        peer_id: str,
        root_dir: Path,
        *,
        transport_fingerprint: str | None = None,
    ) -> None:
        self._peer_id = validate_peer_id(peer_id, as_policy_error=True)
        self._root_dir = Path(root_dir)
        self._fingerprint = (
            validate_fingerprint(transport_fingerprint, as_policy_error=True)
            if transport_fingerprint is not None
            else None
        )

    @property
    def peer_id(self) -> str:
        return self._peer_id

    @property
    def transport_fingerprint(self) -> str | None:
        return self._fingerprint

    def list_root_updates(self) -> tuple[str, ...]:
        dfd = _open_dir_nofollow(self._root_dir)
        try:
            try:
                names = os.listdir(dfd)
            except OSError as exc:
                raise PeerPullError("peer_io_error", "cannot list peer mirror directory") from exc
            updates = [n for n in names if ROOT_UPDATE_NAME_RE.match(n) is not None]
            updates.sort(key=lambda n: int(n.split(".", 1)[0]))
            return tuple(updates)
        finally:
            os.close(dfd)

    def fetch_file(self, rel_path: str, *, max_bytes: int) -> bytes:
        if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes < 0:
            raise PeerPullError("bundle_size_cap_exceeded", "invalid negative byte cap")
        parts = _validate_bundle_rel_path(rel_path)
        dfd = _open_dir_nofollow(self._root_dir)
        try:
            return _read_regular_single_link_in_dfd(dfd, parts, max_bytes=max_bytes)
        finally:
            os.close(dfd)


def _prescan_raw_ustar_headers(
    raw_bytes: bytes,
    *,
    max_headers: int,
    max_total_payload: int,
    allow_dirs: bool = False,
) -> None:
    """Walk raw 512-byte POSIX tar header blocks BEFORE `tarfile` sees them (F3 / Astra M1 parity).

    Rejects GNU longname/longlink/sparse (`L`/`K`/`S`), PAX (`x`/`g`), symlinks (`2`),
    hardlinks (`1`), device/fifo (`3`/`4`/`6`), legacy NUL typeflag, binary base-256 sizes,
    bad checksums, truncated archives, non-zero post-EOF data, or header counts > `max_headers`
    before `tarfile.TarInfo._proc_*` can recursively process extension headers.
    """
    n = len(raw_bytes)
    if n < 512 or (n % 512) != 0:
        raise PeerPullError("tar_unsafe", "peer tar size is not a non-empty multiple of 512-byte blocks")
    allowed_types = (b"0", b"5") if allow_dirs else (b"0",)
    zero_block = b"\x00" * 512
    off = 0
    headers = 0
    total_payload = 0
    saw_eof = False
    while off < n:
        blk = raw_bytes[off : off + 512]
        if blk == zero_block:
            rem = off + 512
            while rem < n:
                if raw_bytes[rem : rem + 512] != zero_block:
                    raise PeerPullError("tar_unsafe", "peer tar contains non-zero trailing data after EOF")
                rem += 512
            saw_eof = True
            break
        headers += 1
        if headers > max_headers:
            raise PeerPullError("file_count_cap_exceeded", "peer tar exceeds raw header count cap")
        raw_chksum = blk[148:156].rstrip(b"\x00 ").lstrip(b" ")
        if not raw_chksum or any(b < ord("0") or b > ord("7") for b in raw_chksum):
            raise PeerPullError("tar_unsafe", "peer tar has invalid header checksum field")
        expected_chksum = int(raw_chksum.decode("ascii"), 8)
        actual_chksum = sum(blk[:148]) + (8 * 32) + sum(blk[156:])
        if actual_chksum != expected_chksum:
            raise PeerPullError("tar_unsafe", "peer tar header checksum mismatch")
        typeflag = blk[156:157]
        if typeflag in (b"1", b"2"):
            raise PeerPullError("symlink_refused", "link entry refused in peer tar")
        if typeflag not in allowed_types:
            raise PeerPullError("tar_unsafe", "peer tar contains disallowed extension or special header")
        size_field = blk[124:136]
        if size_field[0] & 0x80:
            raise PeerPullError("tar_unsafe", "peer tar uses disallowed base-256 size encoding")
        raw_size = size_field.rstrip(b"\x00 ").lstrip(b" ")
        if not raw_size:
            entry_size = 0
        else:
            if any(b < ord("0") or b > ord("7") for b in raw_size):
                raise PeerPullError("tar_unsafe", "peer tar has invalid octal entry size")
            entry_size = int(raw_size.decode("ascii"), 8)
        if typeflag == b"5" and entry_size != 0:
            raise PeerPullError("tar_unsafe", "peer tar directory entry has non-zero size")
        if entry_size < 0 or entry_size > max_total_payload:
            raise PeerPullError("bundle_size_cap_exceeded", "peer tar entry exceeds payload byte cap")
        total_payload += entry_size
        if total_payload > max_total_payload:
            raise PeerPullError("bundle_size_cap_exceeded", "peer tar total payload exceeds byte cap")
        padded = ((entry_size + 511) // 512) * 512
        next_off = off + 512 + padded
        if next_off > n:
            raise PeerPullError("tar_unsafe", "peer tar entry truncated before archive end")
        off = next_off
    if not saw_eof:
        raise PeerPullError("tar_unsafe", "peer tar missing zero-block EOF terminator")


class TarBundlePeerSource:
    """Safe read-only `.tar` bundle `PeerSource` refusing symlinks, hardlinks, PAX, traversal, and oversizing."""

    def __init__(
        self,
        peer_id: str,
        bundle_path: Path,
        *,
        transport_fingerprint: str | None = None,
        max_archive_bytes: int = DEFAULT_MAX_BUNDLE_BYTES,
        max_members: int = DEFAULT_MAX_FILES,
    ) -> None:
        self._peer_id = validate_peer_id(peer_id, as_policy_error=True)
        self._bundle_path = Path(bundle_path)
        self._fingerprint = (
            validate_fingerprint(transport_fingerprint, as_policy_error=True)
            if transport_fingerprint is not None
            else None
        )
        self._max_archive_bytes = _validate_positive_int_cap(
            max_archive_bytes,
            label="max_archive_bytes",
            minimum=1024,
            maximum=HARD_MAX_BUNDLE_BYTES,
        )
        self._max_members = _validate_positive_int_cap(
            max_members,
            label="max_members",
            minimum=5,
            maximum=HARD_MAX_FILES,
        )
        self._members: dict[str, bytes] | None = None

    @property
    def peer_id(self) -> str:
        return self._peer_id

    @property
    def transport_fingerprint(self) -> str | None:
        return self._fingerprint

    def _load_members(self) -> dict[str, bytes]:
        if self._members is not None:
            return self._members
        try:
            fd = os.open(os.fspath(self._bundle_path), _O_FILE_NOFOLLOW)
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise PeerPullError("symlink_refused", "peer tar bundle is a symlink") from exc
            if exc.errno in (errno.ENOENT, errno.EACCES, errno.EPERM):
                raise PeerPullError("peer_unreachable", "peer tar bundle unreachable") from exc
            raise PeerPullError("peer_io_error", "cannot open peer tar bundle") from exc

        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise PeerPullError("non_regular_file", "peer tar bundle is not a regular file")
            if st.st_nlink != 1:
                raise PeerPullError("hardlink_refused", "hardlinked peer tar bundle refused")
            if st.st_size == 0 or st.st_size > self._max_archive_bytes:
                raise PeerPullError("bundle_size_cap_exceeded", "peer tar bundle exceeds byte cap")
            chunks: list[bytes] = []
            total_raw = 0
            while True:
                buf = os.read(fd, 65536)
                if not buf:
                    break
                total_raw += len(buf)
                if total_raw > self._max_archive_bytes:
                    raise PeerPullError("bundle_size_cap_exceeded", "peer tar bundle exceeded byte cap")
                chunks.append(buf)
            raw_tar = b"".join(chunks)
        finally:
            os.close(fd)

        # F3 (Astra M1 parity): pre-scan raw 512-byte USTAR header blocks BEFORE `tarfile` sees
        # them so GNU longname/longlink/sparse (`L`/`K`/`S`), PAX (`x`/`g`), base-256 sizes, bad
        # checksums, non-zero trailing data, and deep extension chains fail closed as `tar_unsafe`
        # without ever entering `tarfile.TarInfo._proc_*`.
        _prescan_raw_ustar_headers(
            raw_tar,
            max_headers=self._max_members,
            max_total_payload=self._max_archive_bytes,
            allow_dirs=False,
        )

        members: dict[str, bytes] = {}
        seen_names: set[str] = set()
        count = 0
        total_unpacked = 0
        try:
            tf = tarfile.open(fileobj=io.BytesIO(raw_tar), mode="r:")
        except (tarfile.TarError, OSError, EOFError) as exc:
            raise PeerPullError("tar_unsafe", "malformed peer tar archive") from exc

        with tf:
            while True:
                try:
                    info = tf.next()
                except (tarfile.TarError, OSError, EOFError) as exc:
                    raise PeerPullError("tar_unsafe", "corrupt tar header in peer bundle") from exc
                if info is None:
                    break
                count += 1
                if count > self._max_members:
                    raise PeerPullError("file_count_cap_exceeded", "peer tar exceeds member count cap")
                if info.pax_headers:
                    raise PeerPullError("tar_unsafe", "PAX extended headers refused in peer tar")
                if info.issym() or info.islnk():
                    raise PeerPullError("symlink_refused", "link entry refused in peer tar")
                if info.type != tarfile.REGTYPE or info.linkname or (info.mode & 0o7000):
                    raise PeerPullError("tar_unsafe", "non-regular or special-mode entry refused in peer tar")
                if info.name != "root.json":
                    _validate_bundle_rel_path(info.name)
                if info.name in seen_names:
                    raise PeerPullError("tar_unsafe", "duplicate entry refused in peer tar")
                seen_names.add(info.name)
                if info.size < 0 or info.size > self._max_archive_bytes:
                    raise PeerPullError("bundle_size_cap_exceeded", "oversized entry in peer tar")
                total_unpacked += info.size
                if total_unpacked > self._max_archive_bytes:
                    raise PeerPullError("bundle_size_cap_exceeded", "peer tar uncompressed total exceeds cap")
                fh = tf.extractfile(info)
                if fh is None:
                    raise PeerPullError("tar_unsafe", "unreadable entry in peer tar")
                data = fh.read(info.size + 1)
                if len(data) != info.size:
                    raise PeerPullError("tar_unsafe", "truncated entry in peer tar")
                if info.name != "root.json":
                    members[info.name] = data

        self._members = members
        return members

    def list_root_updates(self) -> tuple[str, ...]:
        members = self._load_members()
        updates = [n for n in members if ROOT_UPDATE_NAME_RE.match(n) is not None]
        updates.sort(key=lambda n: int(n.split(".", 1)[0]))
        return tuple(updates)

    def fetch_file(self, rel_path: str, *, max_bytes: int) -> bytes:
        if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes < 0:
            raise PeerPullError("bundle_size_cap_exceeded", "invalid negative byte cap")
        _validate_bundle_rel_path(rel_path)
        members = self._load_members()
        data = members.get(rel_path)
        if data is None:
            raise PeerPullError("peer_io_error", "missing bundle file in peer tar")
        if len(data) > max_bytes:
            raise PeerPullError("bundle_size_cap_exceeded", "peer tar entry exceeds byte cap")
        return data


# ---------------------------------------------------------------------------
# TUF error classification (L6-clean: zero raw exception text echoed)
# ---------------------------------------------------------------------------


def _classify_tuf_error(exc: Exception, *, stage: str) -> PeerPullError:
    """Map `_TUF.TufReleaseError` into a fixed L6-clean `(code, safe_detail)` without echoing raw bytes."""
    msg = str(exc).lower()
    if "expired" in msg:
        return PeerPullError("metadata_expired", f"TUF metadata expired during {stage}")
    if "rollback" in msg or "must strictly exceed high-water mark" in msg:
        return PeerPullError("rollback_detected", f"TUF metadata rollback refused during {stage}")
    if "equivocation" in msg or "digest mismatch against high-water mark" in msg or "persisted high-water mark" in msg:
        return PeerPullError("equivocation_detected", f"TUF metadata equivocation refused during {stage}")
    if "revoked" in msg:
        return PeerPullError("version_revoked", f"revoked release version refused during {stage}")
    if (
        "signature" in msg
        or "threshold" in msg
        or "duplicate keyid" in msg
        or "disjoint" in msg
        or "small-order" in msg
        or "canonical ed25519" in msg
    ):
        return PeerPullError("signature_invalid", f"TUF signature or key verification failed during {stage}")
    if "root update" in msg or "previous root version" in msg or "root continuity" in msg:
        return PeerPullError("root_chain_invalid", f"TUF root rotation chain failed during {stage}")
    if "policy-tree.tar" in msg and ("pin" in msg or "device-trust" in msg):
        return PeerPullError("policy_tree_pin_mismatch", f"policy-tree digest pin mismatch during {stage}")
    if "sha-256" in msg or "sha256" in msg:
        return PeerPullError("target_hash_mismatch", f"SHA-256 verification failed during {stage}")
    if "length" in msg or "size_bytes" in msg or "total_bytes" in msg:
        return PeerPullError("target_length_mismatch", f"byte-length verification failed during {stage}")
    if "goal_doc" in msg or "goal_raw" in msg or "v11" in msg:
        return PeerPullError("goal_invalid", f"goal content verification failed during {stage}")
    return PeerPullError("metadata_invalid", f"TUF metadata check failed during {stage}")


# ---------------------------------------------------------------------------
# Content-check handshake verifier (D50, §9.11)
# ---------------------------------------------------------------------------


def _validate_goal_binding(
    *,
    goal_bytes: bytes,
    verified_targets: Any,
    host_goal_path: str,
    policy_tree_sha256: str,
    expected_host_key: str | None,
    max_schema_version: int | None,
) -> tuple[str, int, tuple[str, ...]]:
    """Verify canonical goal bytes, host_key binding, policy-tree pin, and v11 content refs."""
    try:
        goal_doc = _TUF.parse_canonical_json_bytes(goal_bytes, label=host_goal_path)
    except _TUF.TufReleaseError as exc:
        raise PeerPullError("goal_invalid", "host goal file is not canonical RFC 8785 JCS JSON") from exc

    if set(goal_doc.keys()) != {"schema_version", "host", "domains"}:
        raise PeerPullError("goal_invalid", "host goal file has unexpected top-level keys")

    sv = goal_doc.get("schema_version")
    if isinstance(sv, bool) or not isinstance(sv, int) or sv < 1:
        raise PeerPullError("goal_invalid", "host goal schema_version must be a positive integer")
    if max_schema_version is not None and sv > max_schema_version:
        raise PeerPullError(
            "schema_version_above_ceiling",
            f"goal schema_version v{sv} exceeds device ceiling v{max_schema_version}",
        )
    if sv not in SUPPORTED_GOAL_SCHEMA_VERSIONS:
        raise PeerPullError("goal_invalid", f"unsupported goal schema_version v{sv}")

    host_key = goal_doc.get("host")
    try:
        _TUF.parse_ed25519_keyid(host_key, label="goal.host")
    except _TUF.TufReleaseError as exc:
        raise PeerPullError("goal_invalid", "host goal carries invalid Ed25519 host keyid") from exc
    if expected_host_key is not None and not hmac.compare_digest(host_key, expected_host_key):
        raise PeerPullError("host_key_mismatch", "goal host key does not match pinned device host_key")

    domains = goal_doc.get("domains")
    if not isinstance(domains, dict) or not isinstance(domains.get("device-trust"), dict):
        raise PeerPullError("goal_invalid", "host goal missing domains.device-trust")
    dt_entries = domains["device-trust"].get("entries")
    pt_bucket = dt_entries.get("policy-tree") if isinstance(dt_entries, dict) else None
    pt_tree = pt_bucket.get("tree") if isinstance(pt_bucket, dict) else None
    pinned_pt = pt_tree.get("sha256") if isinstance(pt_tree, dict) else None
    if not isinstance(pinned_pt, str) or not _TUF.PREFIXED_SHA256_RE.match(pinned_pt):
        raise PeerPullError("policy_tree_pin_mismatch", "host goal missing valid device-trust policy-tree pin")
    if not hmac.compare_digest(pinned_pt, f"sha256:{policy_tree_sha256}"):
        raise PeerPullError(
            "policy_tree_pin_mismatch",
            "goal device-trust policy-tree sha256 disagrees with verified policy-tree.tar",
        )

    if sv == 11:
        try:
            req_targets = _TUF.verify_v11_goal_targets(
                goal_doc,
                verified_targets,
                goal_raw=goal_bytes,
            )
        except _TUF.TufReleaseError as exc:
            raise _classify_tuf_error(exc, stage="v11 goal binding") from exc
        return host_key, sv, tuple(req_targets)

    return host_key, sv, ()


def verify_peer_bundle(
    peer: PeerSource,
    *,
    trusted_root_bytes: bytes,
    host_id: str,
    now_utc: datetime.datetime | str,
    expected_host_key: str | None = None,
    local_floor: LocalStateFloor | None = None,
    policy: PeerPolicy | None = None,
    max_schema_version: int | None = None,
    revoked_versions: Sequence[int] = (),
    require_advance: bool = False,
) -> VerifiedBundle:
    """Fetch and cryptographically verify one peer's candidate bundle (strictly read-only)."""
    clean_host_id = validate_host_id(host_id)
    now_dt = normalize_utc_now(now_utc)
    eff_policy = policy if policy is not None else PeerPolicy()
    eff_floor = local_floor if local_floor is not None else LocalStateFloor()

    if expected_host_key is not None:
        try:
            _TUF.parse_ed25519_keyid(expected_host_key, label="expected_host_key")
        except _TUF.TufReleaseError as exc:
            raise PeerPolicyError("invalid expected_host_key") from exc
    if max_schema_version is not None:
        _validate_positive_int_cap(max_schema_version, label="max_schema_version", minimum=1, maximum=99)

    clean_revoked: list[int] = []
    for rv in revoked_versions:
        if isinstance(rv, bool) or not isinstance(rv, int) or rv < 1 or rv > _TUF.MAX_SAFE_INT:
            raise PeerPolicyError("revoked_versions entries must be positive integers")
        clean_revoked.append(rv)

    # Pre-validate out-of-band trusted root locally so a bad local root never masquerades as peer error.
    try:
        trusted_root = _TUF.verify_root_chain(trusted_root_bytes, now=now_dt)
    except _TUF.TufReleaseError:
        # Allow an expired local root only if structurally/cryptographically valid so an in-band N->N+1 update can rotate it.
        try:
            r_signed, r_sigs, parsed_local_root = _TUF._parse_root_structure(
                trusted_root_bytes, label="trusted root.json"
            )
            _TUF.verify_role_signatures(
                "root",
                r_signed,
                r_sigs,
                keys=parsed_local_root.keys,
                role_spec=parsed_local_root.roles["root"],
                label="trusted root.json",
            )
            trusted_root = parsed_local_root
        except _TUF.TufReleaseError as inner:
            raise PeerPolicyError("local trusted_root_bytes failed structure or signature validation") from inner

    # 1. Transport-layer peer policy check (D50: orthogonal to TUF trust!).
    try:
        raw_peer_id = peer.peer_id
        raw_fp = peer.transport_fingerprint
    except Exception as exc:  # noqa: BLE001
        raise PeerPullError("peer_unreachable", "peer transport identity unavailable") from exc
    clean_peer_id = validate_peer_id(raw_peer_id)
    eff_policy.check_peer(clean_peer_id, raw_fp)

    # 2. Bounded transport fetch wrapper enforcing total file-count & byte-size budgets.
    fetched_files = 0
    fetched_bytes = 0
    staged_files: dict[str, bytes] = {}

    def _bounded_fetch(rel_path: str, *, cap: int, missing_code: str = "peer_io_error") -> bytes:
        nonlocal fetched_files, fetched_bytes
        _validate_bundle_rel_path(rel_path)
        fetched_files += 1
        if fetched_files > eff_policy.max_files:
            raise PeerPullError("file_count_cap_exceeded", "bundle exceeded maximum file count cap")
        remaining = eff_policy.max_bundle_bytes - fetched_bytes
        if remaining < 0:
            raise PeerPullError("bundle_size_cap_exceeded", "bundle exceeded maximum byte size cap")
        eff_cap = min(cap, remaining)
        try:
            raw = peer.fetch_file(rel_path, max_bytes=eff_cap)
        except PeerPullError as exc:
            if exc.code == "peer_io_error" and missing_code != "peer_io_error":
                raise PeerPullError(missing_code, exc.safe_detail) from exc
            raise
        except OSError as exc:
            raise PeerPullError("peer_unreachable", "peer transport read failed") from exc
        except Exception as exc:  # noqa: BLE001
            raise PeerPullError("peer_io_error", "peer transport raised error during fetch") from exc

        if not isinstance(raw, (bytes, bytearray)):
            raise PeerPullError("peer_io_error", "peer transport returned non-bytes payload")
        data = bytes(raw)
        if len(data) > eff_cap:
            raise PeerPullError("bundle_size_cap_exceeded", "peer payload exceeded byte cap")
        fetched_bytes += len(data)
        if fetched_bytes > eff_policy.max_bundle_bytes:
            raise PeerPullError("bundle_size_cap_exceeded", "bundle total exceeded maximum byte size cap")
        return data

    # 3. Fetch optional in-band root updates (> trusted_root.version) with strict filename & count checks.
    try:
        offered_roots = list(peer.list_root_updates())
    except PeerPullError:
        raise
    except OSError as exc:
        raise PeerPullError("peer_unreachable", "peer transport unreachable while listing root updates") from exc
    except Exception as exc:  # noqa: BLE001
        raise PeerPullError("peer_io_error", "peer transport failed listing root updates") from exc

    parsed_root_offers: list[tuple[int, str]] = []
    seen_root_vers: set[int] = set()
    for name in offered_roots:
        if not isinstance(name, str):
            raise PeerPullError("unsafe_path", "non-string root update filename refused")
        m = ROOT_UPDATE_NAME_RE.match(name)
        if m is None:
            raise PeerPullError("unsafe_path", "unsafe root update filename refused")
        ver = int(m.group(1))
        if ver in seen_root_vers:
            raise PeerPullError("root_chain_invalid", "duplicate root update version offered by peer")
        seen_root_vers.add(ver)
        if ver > trusted_root.version:
            parsed_root_offers.append((ver, name))

    parsed_root_offers.sort(key=lambda item: item[0])
    if len(parsed_root_offers) > eff_policy.max_root_rotation_steps:
        raise PeerPullError("root_chain_invalid", "peer offered too many root rotation steps")

    root_update_bytes: list[bytes] = []
    for _ver, rname in parsed_root_offers:
        rb = _bounded_fetch(rname, cap=eff_policy.max_metadata_bytes)
        root_update_bytes.append(rb)
        staged_files[rname] = rb

    # 4. Fetch TUF metadata (timestamp -> snapshot -> targets) and verify chain BEFORE target payloads.
    ts_bytes = _bounded_fetch("timestamp.json", cap=eff_policy.max_metadata_bytes)
    snap_bytes = _bounded_fetch("snapshot.json", cap=eff_policy.max_metadata_bytes)
    tgt_bytes = _bounded_fetch("targets.json", cap=eff_policy.max_metadata_bytes)
    staged_files["timestamp.json"] = ts_bytes
    staged_files["snapshot.json"] = snap_bytes
    staged_files["targets.json"] = tgt_bytes

    try:
        verified_meta = _TUF.verify_tuf_release(
            trusted_root_bytes=trusted_root_bytes,
            timestamp_bytes=ts_bytes,
            snapshot_bytes=snap_bytes,
            targets_bytes=tgt_bytes,
            release_dir=None,
            root_updates=root_update_bytes,
            high_water_mark=eff_floor.hwm,
            require_advance=require_advance,
            revoked_versions=clean_revoked,
            allow_expired_online_metadata=False,
            now=now_dt,
        )
    except _TUF.TufReleaseError as exc:
        raise _classify_tuf_error(exc, stage="TUF metadata chain") from exc

    # 5. Enforce explicit read-only numeric floor checks (in addition to HighWaterMarkState).
    if verified_meta.root.version < eff_floor.min_root_version:
        raise PeerPullError("rollback_detected", "root version below local floor")
    if verified_meta.timestamp_version < eff_floor.min_timestamp_version:
        raise PeerPullError("rollback_detected", "timestamp version below local floor")
    if verified_meta.snapshot_version < eff_floor.min_snapshot_version:
        raise PeerPullError("rollback_detected", "snapshot version below local floor")
    if verified_meta.targets.version < eff_floor.min_targets_version:
        raise PeerPullError("rollback_detected", "targets version below local floor")
    if verified_meta.targets.version < eff_floor.min_release_version:
        raise PeerPullError("rollback_detected", "release version below local floor")
    if require_advance and eff_floor.min_release_version > 0 and verified_meta.targets.version <= eff_floor.min_release_version:
        raise PeerPullError("rollback_detected", "release version did not advance past local floor")

    # 6. Verify pinned host_id target entry and policy-tree.tar exist in signed targets.json.
    host_goal_path = f"targets/{clean_host_id}.goal.json"
    targets_map = verified_meta.targets.targets
    goal_entry = targets_map.get(host_goal_path)
    if goal_entry is None:
        raise PeerPullError("host_target_missing", f"targets.json missing goal entry for host {clean_host_id}")
    policy_entry = targets_map.get("targets/policy-tree.tar")
    if policy_entry is None:
        raise PeerPullError("metadata_invalid", "targets.json missing targets/policy-tree.tar")

    if fetched_bytes + goal_entry.length + policy_entry.length > eff_policy.max_bundle_bytes:
        raise PeerPullError("bundle_size_cap_exceeded", "signed host goal and policy-tree exceed bundle cap")

    # 7. Fetch & verify exact length + SHA-256 of host goal file and policy-tree.tar.
    goal_bytes = _bounded_fetch(
        host_goal_path,
        cap=goal_entry.length,
        missing_code="host_target_missing",
    )
    if len(goal_bytes) != goal_entry.length:
        raise PeerPullError("target_length_mismatch", "host goal byte length disagrees with targets.json")
    goal_sha = _TUF.sha256_hex(goal_bytes)
    if not hmac.compare_digest(goal_sha, goal_entry.sha256):
        raise PeerPullError("target_hash_mismatch", "host goal SHA-256 disagrees with targets.json")

    policy_bytes = _bounded_fetch("targets/policy-tree.tar", cap=policy_entry.length)
    if len(policy_bytes) != policy_entry.length:
        raise PeerPullError("target_length_mismatch", "policy-tree.tar byte length disagrees with targets.json")
    policy_sha = _TUF.sha256_hex(policy_bytes)
    if not hmac.compare_digest(policy_sha, policy_entry.sha256):
        raise PeerPullError("target_hash_mismatch", "policy-tree.tar SHA-256 disagrees with targets.json")

    staged_files[host_goal_path] = goal_bytes
    staged_files["targets/policy-tree.tar"] = policy_bytes
    target_digests: dict[str, str] = {
        host_goal_path: f"sha256:{goal_sha}",
        "targets/policy-tree.tar": f"sha256:{policy_sha}",
    }

    # 8. Validate goal binding (host_key, policy-tree pin, Schema v11 content-addressed refs).
    goal_host_key, goal_sv, required_content = _validate_goal_binding(
        goal_bytes=goal_bytes,
        verified_targets=verified_meta.targets,
        host_goal_path=host_goal_path,
        policy_tree_sha256=policy_sha,
        expected_host_key=expected_host_key,
        max_schema_version=max_schema_version,
    )

    # 9. Preflight & verify every required v11 content-addressed blob and artifact-tree target.
    if required_content:
        if fetched_files + len(required_content) > eff_policy.max_files:
            raise PeerPullError("file_count_cap_exceeded", "required content targets exceed file count cap")
        planned_content_bytes = 0
        for tpath in required_content:
            tentry = targets_map.get(tpath)
            if tentry is None:
                raise PeerPullError("metadata_invalid", "required content target missing from targets.json")
            planned_content_bytes += tentry.length
        if fetched_bytes + planned_content_bytes > eff_policy.max_bundle_bytes:
            raise PeerPullError("bundle_size_cap_exceeded", "required content targets exceed bundle byte cap")

        for tpath in required_content:
            tentry = targets_map[tpath]
            tdata = _bounded_fetch(tpath, cap=tentry.length)
            if len(tdata) != tentry.length:
                raise PeerPullError("target_length_mismatch", "content target byte length disagrees with targets.json")
            tsha = _TUF.sha256_hex(tdata)
            if not hmac.compare_digest(tsha, tentry.sha256):
                raise PeerPullError("target_hash_mismatch", "content target SHA-256 disagrees with targets.json")
            staged_files[tpath] = tdata
            target_digests[tpath] = f"sha256:{tsha}"

    return VerifiedBundle(
        peer_id=clean_peer_id,
        host_id=clean_host_id,
        host_key=goal_host_key,
        schema_version=goal_sv,
        root_version=verified_meta.root.version,
        root_sha256=verified_meta.root.sha256,
        timestamp_version=verified_meta.timestamp_version,
        timestamp_sha256=verified_meta.timestamp_sha256,
        snapshot_version=verified_meta.snapshot_version,
        snapshot_sha256=verified_meta.snapshot_sha256,
        targets_version=verified_meta.targets.version,
        targets_sha256=verified_meta.targets.sha256,
        release_version=verified_meta.targets.version,
        goal_target_path=host_goal_path,
        goal_sha256=goal_sha,
        policy_tree_sha256=policy_sha,
        required_content_targets=required_content,
        target_digests=target_digests,
        verified_at=_TUF.format_utc_timestamp(now_dt),
        files=staged_files,
        bytes_fetched=fetched_bytes,
        files_fetched=fetched_files,
    )


# ---------------------------------------------------------------------------
# Private atomic candidate staging (`0o700` dirs, `0o600` files, fsync)
# ---------------------------------------------------------------------------


def _fsync_dir_path(path: Path) -> None:
    dfd = os.open(os.fspath(path), _O_DIR_NOFOLLOW)
    try:
        _TUF._durable_fsync_dir_fd(dfd)
    finally:
        os.close(dfd)


def _assert_safe_staging_dir(staging_dir: Path, *, hwm_path: Path | None = None) -> None:
    """Enforce D50 boundary: staging_dir is private, non-symlink, and disjoint from live state."""
    raw = os.fspath(staging_dir)
    if not raw or "\x00" in raw:
        raise PeerPolicyError("invalid staging_dir path")

    # F2: Refuse overlap with live hwm_path's directory in BOTH directions (matching
    # `tuf_release.assert_no_state_gens_overlap`), including staging nested inside `<state_dir>/...`.
    if hwm_path is not None:
        s_real = Path(os.path.realpath(raw))
        h_real = Path(os.path.realpath(os.fspath(hwm_path)))
        if (
            s_real == h_real
            or s_real == h_real.parent
            or h_real.is_relative_to(s_real)
            or s_real.is_relative_to(h_real.parent)
        ):
            raise PeerPolicyError("D50 refused: staging_dir must be disjoint from live state / hwm_path")

    try:
        st = os.lstat(raw)
    except FileNotFoundError:
        return
    except OSError as exc:
        raise PeerPolicyError("unable to inspect staging_dir") from exc

    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        raise PeerPolicyError("staging_dir must be a real non-symlink directory")
    if hasattr(os, "geteuid") and st.st_uid != os.geteuid():
        raise PeerPolicyError("staging_dir must be owned by current UID")
    if st.st_mode & 0o077:
        raise PeerPolicyError("staging_dir must have private 0o700 permissions")

    # Refuse staging directly into a live committed validator directory.
    try:
        existing_entries = set(os.listdir(raw))
    except OSError as exc:
        raise PeerPolicyError("unable to list staging_dir") from exc
    if existing_entries.intersection(LIVE_STATE_SENTINELS):
        raise PeerPolicyError("D50 refused: staging_dir contains live committed state files")


def _ensure_private_dir(path: Path) -> None:
    try:
        st = os.lstat(os.fspath(path))
    except FileNotFoundError:
        try:
            os.mkdir(os.fspath(path), 0o700)
        except FileExistsError:
            try:
                st = os.lstat(os.fspath(path))
            except OSError as exc:
                raise PeerPullError("staging_error", "unable to inspect staging directory") from exc
        except OSError as exc:
            raise PeerPullError("staging_error", "unable to create staging directory") from exc
        else:
            try:
                os.chmod(os.fspath(path), 0o700)
            except OSError as exc:
                raise PeerPullError("staging_error", "unable to secure staging directory permissions") from exc
            return
    except OSError as exc:
        raise PeerPullError("staging_error", "unable to inspect staging directory") from exc
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        raise PeerPullError("staging_error", "staging directory path is not a regular directory")
    if hasattr(os, "geteuid") and st.st_uid != os.geteuid():
        raise PeerPullError("staging_error", "staging directory owner mismatch")
    if st.st_mode & 0o077:
        raise PeerPullError("staging_error", "staging directory permissions are not private 0o700")


def _ensure_private_parents(parent: Path) -> None:
    """Create missing ancestor directories with explicit `0o700` permissions regardless of umask."""
    missing: list[Path] = []
    cur = parent
    while not cur.exists():
        missing.append(cur)
        nxt = cur.parent
        if nxt == cur:
            break
        cur = nxt
    for ancestor in reversed(missing):
        try:
            os.mkdir(os.fspath(ancestor), 0o700)
        except FileExistsError:
            continue
        except OSError as exc:
            raise PeerPullError("staging_error", "unable to create staging parent directory") from exc
        try:
            os.chmod(os.fspath(ancestor), 0o700)
        except OSError as exc:
            raise PeerPullError("staging_error", "unable to secure staging parent directory") from exc


@contextlib.contextmanager
def _lock_staging_dir(
    staging_dir: Path,
    *,
    shared: bool = False,
    create: bool = True,
) -> Iterator[bool]:
    """Serialize candidate checks, staging, promotion, receipt publication, and pruning via `flock`.

    When `create=False`, never creates `staging_dir` or `.staging.lock`; yields `False` if either
    is absent so read-only up-to-date checks leave a nonexistent or empty staging path untouched.
    """
    if create:
        parent = staging_dir.parent
        if not parent.exists():
            _ensure_private_parents(parent)
        _ensure_private_dir(staging_dir)

    try:
        s_dfd = os.open(os.fspath(staging_dir), _O_DIR_NOFOLLOW)
    except FileNotFoundError as exc:
        if not create:
            yield False
            return
        raise PeerPullError("staging_error", "staging directory disappeared before locking") from exc
    except OSError as exc:
        if not create and exc.errno in (errno.ENOENT, errno.ENOTDIR, errno.ELOOP):
            yield False
            return
        raise PeerPullError("staging_error", "cannot open staging directory for locking") from exc

    lock_fd: int | None = None
    try:
        st_dir = os.fstat(s_dfd)
        if not stat.S_ISDIR(st_dir.st_mode):
            if not create:
                yield False
                return
            raise PeerPullError("staging_error", "staging directory path is not a regular directory")
        if hasattr(os, "geteuid") and st_dir.st_uid != os.geteuid():
            if not create:
                yield False
                return
            raise PeerPullError("staging_error", "staging directory owner mismatch")
        if st_dir.st_mode & 0o077:
            if not create:
                yield False
                return
            raise PeerPullError("staging_error", "staging directory permissions are not private 0o700")

        if create:
            lock_flags = (
                os.O_CREAT
                | os.O_RDWR
                | getattr(os, "O_NOFOLLOW", 0)
                | getattr(os, "O_NONBLOCK", 0)
                | getattr(os, "O_CLOEXEC", 0)
            )
            try:
                lock_fd = os.open(STAGING_LOCK_NAME, lock_flags, 0o600, dir_fd=s_dfd)
            except OSError as exc:
                raise PeerPullError("staging_error", "cannot open staging lock file") from exc
        else:
            lock_flags = (
                os.O_RDONLY
                | getattr(os, "O_NOFOLLOW", 0)
                | getattr(os, "O_NONBLOCK", 0)
                | getattr(os, "O_CLOEXEC", 0)
            )
            try:
                lock_fd = os.open(STAGING_LOCK_NAME, lock_flags, dir_fd=s_dfd)
            except FileNotFoundError:
                yield False
                return
            except OSError as exc:
                raise PeerPullError("staging_error", "cannot open existing staging lock file") from exc
    finally:
        os.close(s_dfd)

    try:
        st_lock = os.fstat(lock_fd)
        if not stat.S_ISREG(st_lock.st_mode) or st_lock.st_nlink != 1:
            raise PeerPullError("staging_error", "staging lock must be a single-link regular file")
        if hasattr(os, "geteuid") and st_lock.st_uid != os.geteuid():
            raise PeerPullError("staging_error", "staging lock owner mismatch")
        if st_lock.st_mode & 0o077:
            raise PeerPullError("staging_error", "staging lock permissions are not private 0o600")
        lock_op = fcntl.LOCK_SH if shared else fcntl.LOCK_EX
        try:
            fcntl.flock(lock_fd, lock_op)
        except OSError as exc:
            raise PeerPullError("staging_error", "failed to acquire staging directory flock") from exc
        try:
            yield True
        finally:
            try:
                fcntl.flock(lock_fd, fcntl.LOCK_UN)
            except OSError:
                pass
    finally:
        os.close(lock_fd)


def _existing_receipt_path(staging_dir: Path) -> str | None:
    receipt_p = staging_dir / CANDIDATE_RECEIPT_NAME
    try:
        st = os.lstat(os.fspath(receipt_p))
    except OSError:
        return None
    return os.fspath(receipt_p) if stat.S_ISREG(st.st_mode) else None


def _bundle_matches_committed_hwm(bundle: VerifiedBundle, hwm: Any) -> bool:
    """Return True iff every verified TUF metadata role (root, timestamp, snapshot, targets) matches `hwm`."""
    return (
        bundle.root_version == hwm.root_version
        and hmac.compare_digest(bundle.root_sha256, hwm.root_sha256)
        and bundle.timestamp_version == hwm.timestamp_version
        and hmac.compare_digest(bundle.timestamp_sha256, hwm.timestamp_sha256)
        and bundle.snapshot_version == hwm.snapshot_version
        and hmac.compare_digest(bundle.snapshot_sha256, hwm.snapshot_sha256)
        and bundle.targets_version == hwm.targets_version
        and hmac.compare_digest(bundle.targets_sha256, hwm.targets_sha256)
    )


def _up_to_date_rank(bundle: VerifiedBundle, staged_dir: str | None) -> tuple[int, int, int, int, int]:
    return (
        bundle.root_version,
        bundle.targets_version,
        bundle.snapshot_version,
        bundle.timestamp_version,
        1 if staged_dir is not None else 0,
    )


def _bundle_version_tuple(bundle: VerifiedBundle) -> tuple[int, int, int, int]:
    """Root-first monotonic version tuple `(root, targets, snapshot, timestamp)` (F1 / R2-N1)."""
    return (
        bundle.root_version,
        bundle.targets_version,
        bundle.snapshot_version,
        bundle.timestamp_version,
    )


def _read_staged_candidate_floor(
    staging_dir: Path,
    *,
    host_id: str,
) -> tuple[tuple[int, int, int, int], dict[str, str], str, str] | None:
    """Return `(version_tuple, metadata_digests, cand_dir, receipt_path)` if `staging_dir` holds an intact candidate.

    Fail closed (F1): if `latest` or `pull-receipt.json` is present in `staging_dir` but corrupt,
    unreadable, inconsistent, or missing its counterpart, raise `PeerPullError("staging_error", ...)`
    instead of returning `None` so an intact staged candidate can never be overwritten or pruned.
    """
    receipt_path = staging_dir / CANDIDATE_RECEIPT_NAME
    latest_link = staging_dir / LATEST_LINK_NAME
    candidates_dir = staging_dir / CANDIDATES_SUBDIR_NAME
    try:
        st_s = os.lstat(os.fspath(staging_dir))
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise PeerPullError("staging_error", "unable to inspect staging directory") from exc
    if stat.S_ISLNK(st_s.st_mode) or not stat.S_ISDIR(st_s.st_mode) or (st_s.st_mode & 0o077):
        raise PeerPullError("staging_error", "staging directory failed private directory check")

    has_latest = os.path.lexists(os.fspath(latest_link))
    has_receipt = os.path.lexists(os.fspath(receipt_path))
    if not has_latest and not has_receipt:
        return None
    if not has_latest or not has_receipt:
        raise PeerPullError(
            "staging_error",
            "incomplete staging state (latest or pull-receipt.json missing); refusing to overwrite or prune",
        )

    try:
        raw_receipt = _TUF.read_regular_file_nofollow(
            receipt_path, max_bytes=MAX_RECEIPT_BYTES, label="existing pull-receipt.json"
        )
        doc = _TUF.parse_canonical_json_bytes(raw_receipt, label="existing pull-receipt.json")
    except (OSError, _TUF.TufReleaseError) as exc:
        raise PeerPullError(
            "staging_error",
            "existing pull-receipt.json is unreadable or corrupt; refusing to overwrite or prune",
        ) from exc

    if (
        doc.get("schema_version") != RECEIPT_SCHEMA_VERSION
        or doc.get("status") not in ("staged", "up-to-date")
        or doc.get("delivery_only") is not True
        or doc.get("host_id") != host_id
    ):
        raise PeerPullError(
            "staging_error",
            "existing pull-receipt.json failed schema or host_id validation; refusing to overwrite or prune",
        )

    rv = doc.get("release_version")
    sv = doc.get("snapshot_version")
    tv = doc.get("timestamp_version")
    rtv = doc.get("root_version")
    if not all(isinstance(v, int) and not isinstance(v, bool) and v >= 1 for v in (rv, sv, tv, rtv)):
        raise PeerPullError(
            "staging_error",
            "existing pull-receipt.json has invalid TUF version numbers; refusing to overwrite or prune",
        )

    raw_digests = doc.get("metadata_digests")
    if not isinstance(raw_digests, dict):
        raise PeerPullError(
            "staging_error",
            "existing pull-receipt.json missing metadata_digests; refusing to overwrite or prune",
        )
    staged_digests: dict[str, str] = {}
    for role in ("root", "targets", "snapshot", "timestamp"):
        val = raw_digests.get(role)
        if not isinstance(val, str) or not val.startswith("sha256:") or len(val) != 71:
            raise PeerPullError(
                "staging_error",
                f"existing pull-receipt.json has invalid metadata_digests[{role!r}]; refusing to overwrite or prune",
            )
        hex_part = val[7:]
        if not all(ch in "0123456789abcdef" for ch in hex_part):
            raise PeerPullError(
                "staging_error",
                f"existing pull-receipt.json has non-hex metadata_digests[{role!r}]; refusing to overwrite or prune",
            )
        staged_digests[role] = val

    try:
        link_st = os.lstat(os.fspath(latest_link))
        if not stat.S_ISLNK(link_st.st_mode):
            raise PeerPullError("staging_error", "staging latest entry is not a symlink; refusing to overwrite")
        link_target = os.readlink(os.fspath(latest_link))
    except OSError as exc:
        raise PeerPullError("staging_error", "unable to inspect staging latest symlink") from exc

    prefix = f"{CANDIDATES_SUBDIR_NAME}/"
    if not link_target.startswith(prefix):
        raise PeerPullError("staging_error", "staging latest symlink target is outside candidates/")
    cand_name = link_target[len(prefix) :]
    if "/" in cand_name or not CANDIDATE_DIR_NAME_RE.match(cand_name):
        raise PeerPullError("staging_error", "staging latest symlink points to an invalid candidate name")
    cand_dir = candidates_dir / cand_name
    try:
        c_st = os.lstat(os.fspath(cand_dir))
        if stat.S_ISLNK(c_st.st_mode) or not stat.S_ISDIR(c_st.st_mode) or (c_st.st_mode & 0o077):
            raise PeerPullError("staging_error", "staged candidate directory failed private directory check")
    except OSError as exc:
        raise PeerPullError("staging_error", "staged candidate directory referenced by latest is missing/unreadable") from exc

    return ((rtv, rv, sv, tv), staged_digests, os.fspath(cand_dir), os.fspath(receipt_path))


def _check_existing_staged_candidate(staging_dir: Path, bundle: VerifiedBundle) -> str | None:
    """Return existing staged candidate path if `staging_dir` already holds an intact identical candidate."""
    receipt_path = staging_dir / CANDIDATE_RECEIPT_NAME
    latest_link = staging_dir / LATEST_LINK_NAME
    candidates_dir = staging_dir / CANDIDATES_SUBDIR_NAME
    try:
        st_s = os.lstat(os.fspath(staging_dir))
        if stat.S_ISLNK(st_s.st_mode) or not stat.S_ISDIR(st_s.st_mode) or (st_s.st_mode & 0o077):
            return None
        raw_receipt = _TUF.read_regular_file_nofollow(
            receipt_path, max_bytes=MAX_RECEIPT_BYTES, label="existing pull-receipt.json"
        )
        doc = _TUF.parse_canonical_json_bytes(raw_receipt, label="existing pull-receipt.json")
    except (OSError, _TUF.TufReleaseError):
        return None

    if (
        doc.get("schema_version") != RECEIPT_SCHEMA_VERSION
        or doc.get("status") not in ("staged", "up-to-date")
        or doc.get("delivery_only") is not True
        or doc.get("host_id") != bundle.host_id
        or doc.get("host_key") != bundle.host_key
        or doc.get("release_version") != bundle.release_version
        or doc.get("root_version") != bundle.root_version
        or doc.get("snapshot_version") != bundle.snapshot_version
        or doc.get("timestamp_version") != bundle.timestamp_version
        or doc.get("metadata_digests") != bundle.metadata_digests()
    ):
        return None

    try:
        link_st = os.lstat(os.fspath(latest_link))
        if not stat.S_ISLNK(link_st.st_mode):
            return None
        link_target = os.readlink(os.fspath(latest_link))
    except OSError:
        return None

    prefix = f"{CANDIDATES_SUBDIR_NAME}/"
    if not link_target.startswith(prefix):
        return None
    cand_name = link_target[len(prefix) :]
    if "/" in cand_name or not CANDIDATE_DIR_NAME_RE.match(cand_name):
        return None
    cand_dir = candidates_dir / cand_name
    try:
        c_st = os.lstat(os.fspath(cand_dir))
        if stat.S_ISLNK(c_st.st_mode) or not stat.S_ISDIR(c_st.st_mode) or (c_st.st_mode & 0o077):
            return None
        cand_dfd = _open_dir_nofollow(cand_dir)
    except (OSError, PeerPullError):
        return None

    try:
        for rel_path, expected_bytes in bundle.files.items():
            parts = _validate_bundle_rel_path(rel_path)
            on_disk = _read_regular_single_link_in_dfd(cand_dfd, parts, max_bytes=len(expected_bytes))
            if len(on_disk) != len(expected_bytes):
                return None
            if not hmac.compare_digest(_TUF.sha256_hex(on_disk), _TUF.sha256_hex(expected_bytes)):
                return None
    except PeerPullError:
        return None
    finally:
        os.close(cand_dfd)
    return os.fspath(cand_dir)


def _stage_verified_bundle(
    *,
    staging_dir: Path,
    bundle: VerifiedBundle,
    trusted_root_bytes: bytes,
    local_floor: LocalStateFloor,
    revoked_versions: Sequence[int],
    now_dt: datetime.datetime,
    prior_attempts: Sequence[PeerAttempt],
    _lock_held: bool = False,
) -> PullResult:
    """Atomically stage verified candidate into `staging_dir` (`0o700` dirs, `0o600` files, `fsync`)."""
    lock_cm = contextlib.nullcontext(True) if _lock_held else _lock_staging_dir(staging_dir, shared=False, create=True)
    with lock_cm:
        parent = staging_dir.parent
        if not parent.exists():
            _ensure_private_parents(parent)
        _ensure_private_dir(staging_dir)
        candidates_dir = staging_dir / CANDIDATES_SUBDIR_NAME
        _ensure_private_dir(candidates_dir)

        tmp_dir = Path(tempfile.mkdtemp(prefix=".tmp-stage-", dir=os.fspath(candidates_dir)))
        promoted = False
        try:
            os.chmod(os.fspath(tmp_dir), 0o700)
            created_dirs: list[Path] = [tmp_dir]

            for rel_path in sorted(bundle.files.keys()):
                parts = _validate_bundle_rel_path(rel_path)
                cur = tmp_dir
                for comp in parts[:-1]:
                    cur = cur / comp
                    if not cur.exists():
                        os.mkdir(os.fspath(cur), 0o700)
                        os.chmod(os.fspath(cur), 0o700)
                        created_dirs.append(cur)
                _TUF.atomic_write_bytes(cur / parts[-1], bundle.files[rel_path], mode=0o600)

            # Final zero-TOCTOU cryptographic self-check directly against the staged files on disk!
            root_updates = [
                bundle.files[n]
                for n in sorted(
                    (k for k in bundle.files if ROOT_UPDATE_NAME_RE.match(k) is not None),
                    key=lambda k: int(k.split(".", 1)[0]),
                )
            ]
            all_targets = sorted(bundle.target_digests.keys())
            try:
                _TUF.verify_tuf_release(
                    trusted_root_bytes=trusted_root_bytes,
                    timestamp_bytes=bundle.files["timestamp.json"],
                    snapshot_bytes=bundle.files["snapshot.json"],
                    targets_bytes=bundle.files["targets.json"],
                    release_dir=tmp_dir,
                    target_paths=all_targets,
                    root_updates=root_updates,
                    high_water_mark=local_floor.hwm,
                    revoked_versions=revoked_versions,
                    allow_expired_online_metadata=False,
                    now=now_dt,
                )
            except _TUF.TufReleaseError as exc:
                raise _classify_tuf_error(exc, stage="staged candidate self-check") from exc

            for d in reversed(created_dirs):
                _fsync_dir_path(d)

            cand_name = f"v{bundle.targets_version}-{bundle.targets_sha256[:16]}"
            final_cand_dir = candidates_dir / cand_name
            if os.path.lexists(os.fspath(final_cand_dir)):
                cand_name = (
                    f"v{bundle.targets_version}-{bundle.targets_sha256[:16]}"
                    f"-ts{bundle.timestamp_version}-{bundle.timestamp_sha256[:8]}"
                )
                final_cand_dir = candidates_dir / cand_name
            if os.path.lexists(os.fspath(final_cand_dir)):
                cand_name = f"{cand_name}-{secrets.token_hex(4)}"
                final_cand_dir = candidates_dir / cand_name

            os.rename(os.fspath(tmp_dir), os.fspath(final_cand_dir))
            promoted = True
            _fsync_dir_path(candidates_dir)

            tmp_link = staging_dir / f".{LATEST_LINK_NAME}.tmp-{os.getpid()}-{secrets.token_hex(6)}"
            try:
                os.symlink(f"{CANDIDATES_SUBDIR_NAME}/{cand_name}", os.fspath(tmp_link))
                os.replace(os.fspath(tmp_link), os.fspath(staging_dir / LATEST_LINK_NAME))
            except BaseException:
                try:
                    os.unlink(os.fspath(tmp_link))
                except OSError:
                    pass
                raise

            receipt_path = staging_dir / CANDIDATE_RECEIPT_NAME
            final_attempts = tuple(prior_attempts) + (
                PeerAttempt(
                    peer_id=bundle.peer_id,
                    outcome="staged",
                    code="staged",
                    reason=f"verified and staged release v{bundle.release_version} from peer {bundle.peer_id}",
                    bytes_fetched=bundle.bytes_fetched,
                    files_fetched=bundle.files_fetched,
                ),
            )
            result = PullResult(
                status="staged",
                host_id=bundle.host_id,
                host_key=bundle.host_key,
                peer_id=bundle.peer_id,
                staged_dir=os.fspath(final_cand_dir),
                receipt_path=os.fspath(receipt_path),
                release_version=bundle.release_version,
                root_version=bundle.root_version,
                snapshot_version=bundle.snapshot_version,
                timestamp_version=bundle.timestamp_version,
                metadata_digests=bundle.metadata_digests(),
                target_digests=dict(bundle.target_digests),
                goal_target_path=bundle.goal_target_path,
                required_content_targets=bundle.required_content_targets,
                verified_at=bundle.verified_at,
                attempts=final_attempts,
                delivery_only=True,
            )
            _TUF.atomic_write_bytes(receipt_path, _TUF.jcs_bytes(result.to_dict()), mode=0o600)
            _fsync_dir_path(staging_dir)

            # Prune superseded candidate dirs under the exclusive staging lock so concurrent pulls
            # can never delete each other's active `.tmp-stage-*` or promoted candidate dirs.
            for entry in os.listdir(os.fspath(candidates_dir)):
                if entry == cand_name:
                    continue
                victim = candidates_dir / entry
                try:
                    vst = os.lstat(os.fspath(victim))
                    if stat.S_ISDIR(vst.st_mode) and not stat.S_ISLNK(vst.st_mode):
                        shutil.rmtree(os.fspath(victim), ignore_errors=True)
                    else:
                        os.unlink(os.fspath(victim))
                except OSError:
                    pass
            _fsync_dir_path(candidates_dir)
            return result
        finally:
            if not promoted and tmp_dir.exists():
                shutil.rmtree(os.fspath(tmp_dir), ignore_errors=True)


# ---------------------------------------------------------------------------
# Multi-peer pull orchestrator with hostile-peer failover
# ---------------------------------------------------------------------------


def pull_from_peers(
    peers: Sequence[PeerSource],
    *,
    trusted_root_bytes: bytes,
    host_id: str,
    staging_dir: Path,
    now_utc: datetime.datetime | str,
    expected_host_key: str | None = None,
    local_floor: LocalStateFloor | None = None,
    hwm_path: Path | None = None,
    policy: PeerPolicy | None = None,
    max_schema_version: int | None = None,
    revoked_versions: Sequence[int] = (),
    require_advance: bool = False,
) -> PullResult:
    """Pull a verified candidate release across ordered `peers`, failing over past hostile peers.

    D50 invariants enforced on every path:
      - NEVER writes `hwm.json`, `host_specific.json`, approval records, or live committed state.
      - NEVER leaves temporary staging directories behind on peer failure or full failure.
      - Fails closed (`status="failed"`) with zero state mutation if no peer provides a valid bundle.
    """
    clean_host_id = validate_host_id(host_id)
    now_dt = normalize_utc_now(now_utc)
    eff_policy = policy if policy is not None else PeerPolicy()
    if local_floor is not None and hwm_path is not None:
        raise PeerPolicyError("specify either local_floor or hwm_path, not both")
    eff_floor = (
        local_floor
        if local_floor is not None
        else LocalStateFloor.from_hwm_path(hwm_path)
    )
    staging_path = Path(staging_dir)
    effective_hwm_path = hwm_path if hwm_path is not None else eff_floor.hwm_path
    _assert_safe_staging_dir(staging_path, hwm_path=effective_hwm_path)

    attempts: list[PeerAttempt] = []
    best_up_to_date: tuple[VerifiedBundle, str | None, str | None] | None = None
    verified_candidates: list[VerifiedBundle] = []

    # F1(b): Evaluate ALL reachable peers so a lagging peer listed earlier never beats a fresher
    # verified release offered by a later peer.
    for idx, peer in enumerate(peers):
        fallback_peer_id = f"peer-{idx + 1}"
        try:
            raw_pid = peer.peer_id
            pid_for_diag = validate_peer_id(raw_pid)
        except Exception:  # noqa: BLE001
            pid_for_diag = fallback_peer_id

        try:
            bundle = verify_peer_bundle(
                peer,
                trusted_root_bytes=trusted_root_bytes,
                host_id=clean_host_id,
                now_utc=now_dt,
                expected_host_key=expected_host_key,
                local_floor=eff_floor,
                policy=eff_policy,
                max_schema_version=max_schema_version,
                revoked_versions=revoked_versions,
                require_advance=require_advance,
            )
        except PeerPolicyError:
            raise
        except PeerPullError as exc:
            outcome = "error" if exc.code in ("peer_unreachable", "peer_io_error") else "rejected"
            attempts.append(
                PeerAttempt(
                    peer_id=pid_for_diag,
                    outcome=outcome,
                    code=exc.code,
                    reason=exc.safe_detail,
                )
            )
            continue

        # Check 1: Already committed at local read-only HWM floor across ALL verified metadata roles?
        # Metadata refreshes (newer timestamp/snapshot or rotated root with unchanged targets) must
        # still be staged so `tendcf_validate.refresh_metadata_for_device()` can advance durable state.
        if eff_floor.hwm is not None and _bundle_matches_committed_hwm(bundle, eff_floor.hwm):
            with _lock_staging_dir(staging_path, shared=True, create=False):
                existing_staged = _check_existing_staged_candidate(staging_path, bundle)
                existing_receipt = _existing_receipt_path(staging_path)
            attempts.append(
                PeerAttempt(
                    peer_id=bundle.peer_id,
                    outcome="up-to-date",
                    code="up_to_date",
                    reason=f"release v{bundle.release_version} matches local committed floor",
                    bytes_fetched=bundle.bytes_fetched,
                    files_fetched=bundle.files_fetched,
                )
            )
            if best_up_to_date is None or _up_to_date_rank(bundle, existing_staged) > _up_to_date_rank(
                best_up_to_date[0], best_up_to_date[1]
            ):
                best_up_to_date = (bundle, existing_staged, existing_receipt)
            continue

        verified_candidates.append(bundle)

    if verified_candidates:
        # Select the highest-ranked verified candidate across all peers (preserving first-peer tie-break).
        best_idx = 0
        best_rank = _bundle_version_tuple(verified_candidates[0])
        for c_idx in range(1, len(verified_candidates)):
            cand_rank = _bundle_version_tuple(verified_candidates[c_idx])
            if cand_rank > best_rank:
                best_idx = c_idx
                best_rank = cand_rank
        best_bundle = verified_candidates[best_idx]

        # Record superseded lower/duplicate verified peers in attempts for complete audit trail.
        for c_idx, cand in enumerate(verified_candidates):
            if c_idx == best_idx:
                continue
            cand_rank = _bundle_version_tuple(cand)
            if cand_rank < best_rank:
                attempts.append(
                    PeerAttempt(
                        peer_id=cand.peer_id,
                        outcome="up-to-date",
                        code="up_to_date",
                        reason=(
                            f"release v{cand.release_version} (root v{cand.root_version}) superseded by "
                            f"fresher verified peer release v{best_bundle.release_version} "
                            f"(root v{best_bundle.root_version})"
                        ),
                        bytes_fetched=cand.bytes_fetched,
                        files_fetched=cand.files_fetched,
                    )
                )
            else:
                attempts.append(
                    PeerAttempt(
                        peer_id=cand.peer_id,
                        outcome="up-to-date",
                        code="up_to_date",
                        reason=f"release v{cand.release_version} duplicates selected peer release",
                        bytes_fetched=cand.bytes_fetched,
                        files_fetched=cand.files_fetched,
                    )
                )

        # Check 2 + Monotonic Staging (F1(a)): serialize candidate floor checks, staging, promotion,
        # receipt publication, and pruning under a staging-local exclusive flock so neither a lagging
        # peer nor a reverse-order concurrent pull can regress or prune a newer staged candidate.
        with _lock_staging_dir(staging_path, shared=False, create=True):
            existing_staged = _check_existing_staged_candidate(staging_path, best_bundle)
            if existing_staged is not None:
                existing_receipt = _existing_receipt_path(staging_path)
                attempts.append(
                    PeerAttempt(
                        peer_id=best_bundle.peer_id,
                        outcome="up-to-date",
                        code="up_to_date",
                        reason=f"release v{best_bundle.release_version} already staged and verified",
                        bytes_fetched=best_bundle.bytes_fetched,
                        files_fetched=best_bundle.files_fetched,
                    )
                )
                if best_up_to_date is None or _up_to_date_rank(best_bundle, existing_staged) > _up_to_date_rank(
                    best_up_to_date[0], best_up_to_date[1]
                ):
                    best_up_to_date = (best_bundle, existing_staged, existing_receipt)
            else:
                staged_floor = _read_staged_candidate_floor(staging_path, host_id=clean_host_id)
                if staged_floor is not None and any(c < s for c, s in zip(best_rank, staged_floor[0], strict=True)):
                    attempts.append(
                        PeerAttempt(
                            peer_id=best_bundle.peer_id,
                            outcome="rejected",
                            code="rollback_detected",
                            reason=(
                                f"candidate (root v{best_rank[0]}, targets v{best_rank[1]}, "
                                f"snapshot v{best_rank[2]}, timestamp v{best_rank[3]}) regresses below "
                                f"already-staged candidate (root v{staged_floor[0][0]}, targets v{staged_floor[0][1]}, "
                                f"snapshot v{staged_floor[0][2]}, timestamp v{staged_floor[0][3]}); "
                                "refusing to overwrite or prune"
                            ),
                            bytes_fetched=best_bundle.bytes_fetched,
                            files_fetched=best_bundle.files_fetched,
                        )
                    )
                else:
                    # F2: Detect same-version different-digest TUF equivocation against the staged floor
                    # even when no committed HWM file is supplied yet.
                    equivocated_role: tuple[str, int] | None = None
                    if staged_floor is not None:
                        staged_versions, staged_digests = staged_floor[0], staged_floor[1]
                        cand_digests = best_bundle.metadata_digests()
                        for role, cand_v, staged_v in zip(
                            ("root", "targets", "snapshot", "timestamp"),
                            best_rank,
                            staged_versions,
                            strict=True,
                        ):
                            if cand_v == staged_v and not hmac.compare_digest(
                                cand_digests[role], staged_digests[role]
                            ):
                                equivocated_role = (role, cand_v)
                                break
                    if equivocated_role is not None:
                        eq_role, eq_v = equivocated_role
                        attempts.append(
                            PeerAttempt(
                                peer_id=best_bundle.peer_id,
                                outcome="rejected",
                                code="equivocation_detected",
                                reason=(
                                    f"candidate {eq_role} v{eq_v} metadata digest differs from already-staged "
                                    f"{eq_role} v{eq_v}; refusing equivocating replacement"
                                ),
                                bytes_fetched=best_bundle.bytes_fetched,
                                files_fetched=best_bundle.files_fetched,
                            )
                        )
                    else:
                        return _stage_verified_bundle(
                            staging_dir=staging_path,
                            bundle=best_bundle,
                            trusted_root_bytes=trusted_root_bytes,
                            local_floor=eff_floor,
                            revoked_versions=revoked_versions,
                            now_dt=now_dt,
                            prior_attempts=attempts,
                            _lock_held=True,
                        )

    if best_up_to_date is not None:
        bundle, existing_staged, existing_receipt = best_up_to_date
        return PullResult(
            status="up-to-date",
            host_id=bundle.host_id,
            host_key=bundle.host_key,
            peer_id=bundle.peer_id,
            staged_dir=existing_staged,
            receipt_path=existing_receipt,
            release_version=bundle.release_version,
            root_version=bundle.root_version,
            snapshot_version=bundle.snapshot_version,
            timestamp_version=bundle.timestamp_version,
            metadata_digests=bundle.metadata_digests(),
            target_digests=dict(bundle.target_digests),
            goal_target_path=bundle.goal_target_path,
            required_content_targets=bundle.required_content_targets,
            verified_at=bundle.verified_at,
            attempts=tuple(attempts),
            delivery_only=True,
        )

    return PullResult(
        status="failed",
        host_id=clean_host_id,
        host_key=expected_host_key,
        peer_id=None,
        staged_dir=None,
        receipt_path=None,
        release_version=None,
        root_version=None,
        snapshot_version=None,
        timestamp_version=None,
        metadata_digests={},
        target_digests={},
        goal_target_path=None,
        required_content_targets=(),
        verified_at=_TUF.format_utc_timestamp(now_dt),
        attempts=tuple(attempts),
        delivery_only=True,
    )


# ---------------------------------------------------------------------------
# CLI (`python3 -I -S tools/peer_pull.py pull|verify-bundle ...`)
# ---------------------------------------------------------------------------


def _make_local_peer_source(
    peer_id: str,
    path: Path,
    *,
    fingerprint: str | None,
    max_bundle_bytes: int,
    max_files: int,
) -> PeerSource:
    try:
        st = os.lstat(os.fspath(path))
    except OSError:
        # Defer unreachable error to per-peer failover instead of aborting whole CLI!
        return DirectoryPeerSource(peer_id, path, transport_fingerprint=fingerprint)
    if stat.S_ISREG(st.st_mode) and not stat.S_ISLNK(st.st_mode):
        return TarBundlePeerSource(
            peer_id,
            path,
            transport_fingerprint=fingerprint,
            max_archive_bytes=max_bundle_bytes,
            max_members=max_files,
        )
    return DirectoryPeerSource(peer_id, path, transport_fingerprint=fingerprint)


def _parse_peer_spec(
    spec: str,
    *,
    max_bundle_bytes: int,
    max_files: int,
) -> PeerSource:
    if "=" not in spec:
        raise PeerPolicyError("peer spec must be PEER_ID=PATH or PEER_ID@FINGERPRINT=PATH")
    lhs, rhs = spec.split("=", 1)
    if not rhs:
        raise PeerPolicyError("peer spec missing path")
    fingerprint: str | None = None
    if "@" in lhs:
        peer_id, fingerprint = lhs.split("@", 1)
    else:
        peer_id = lhs
    return _make_local_peer_source(
        peer_id,
        Path(rhs),
        fingerprint=fingerprint,
        max_bundle_bytes=max_bundle_bytes,
        max_files=max_files,
    )


def _parse_pin_spec(spec: str) -> tuple[str, str]:
    if "=" not in spec:
        raise PeerPolicyError("--pin-peer must be PEER_ID=FINGERPRINT")
    pid, fp = spec.split("=", 1)
    return validate_peer_id(pid, as_policy_error=True), validate_fingerprint(fp, as_policy_error=True)


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="peer_pull.py",
        description="Stage 9 peer pull & content-check handshake verifier (D50: delivery never authorizes).",
    )
    sub = p.add_subparsers(dest="cmd", required=True)

    pull_p = sub.add_parser("pull", help="Pull and stage a verified candidate release from ordered peers.")
    pull_p.add_argument("--host-id", required=True, help="Pinned local device host_id.")
    pull_p.add_argument("--host-key", default=None, help="Optional pinned Ed25519 device keyid.")
    pull_p.add_argument("--root", type=Path, required=True, help="Out-of-band trusted local root.json.")
    pull_p.add_argument("--staging-dir", type=Path, required=True, help="Private 0o700 candidate staging directory.")
    pull_p.add_argument(
        "--peer",
        action="append",
        required=True,
        help="Ordered peer spec: PEER_ID=PATH or PEER_ID@FINGERPRINT=PATH (directory or .tar).",
    )
    pull_p.add_argument("--allow-peer", action="append", default=None, help="Allowed transport peer_id (repeatable).")
    pull_p.add_argument("--pin-peer", action="append", default=[], help="Pinned PEER_ID=FINGERPRINT (repeatable).")
    pull_p.add_argument("--require-allowlist", action="store_true", help="Fail closed unless --allow-peer is provided.")
    pull_p.add_argument("--require-fingerprint", action="store_true", help="Require pinned transport fingerprint.")
    pull_p.add_argument("--hwm", type=Path, default=None, help="Optional read-only local hwm.json floor.")
    pull_p.add_argument("--min-release-version", type=int, default=0, help="Optional read-only release version floor.")
    pull_p.add_argument("--max-schema-version", type=int, default=None, help="Optional goal schema version ceiling.")
    pull_p.add_argument("--revoked-version", type=int, action="append", default=[], help="Revoked release version.")
    pull_p.add_argument("--require-advance", action="store_true", help="Require targets.version > local floor.")
    pull_p.add_argument("--max-bundle-bytes", type=int, default=DEFAULT_MAX_BUNDLE_BYTES)
    pull_p.add_argument("--max-files", type=int, default=DEFAULT_MAX_FILES)
    pull_p.add_argument("--now", default=None, help="Explicit RFC 3339 UTC timestamp (default: current UTC).")
    pull_p.add_argument("--json", action="store_true", dest="as_json", help="Emit deterministic JSON receipt.")

    vb_p = sub.add_parser("verify-bundle", help="Verify a single local bundle directory or .tar read-only.")
    vb_p.add_argument("--host-id", required=True, help="Pinned local device host_id.")
    vb_p.add_argument("--host-key", default=None, help="Optional pinned Ed25519 device keyid.")
    vb_p.add_argument("--root", type=Path, required=True, help="Out-of-band trusted local root.json.")
    vb_p.add_argument("--bundle", type=Path, required=True, help="Bundle directory or .tar file to verify.")
    vb_p.add_argument("--peer-id", default="local-bundle", help="Logical peer identifier for diagnostics.")
    vb_p.add_argument("--hwm", type=Path, default=None, help="Optional read-only local hwm.json floor.")
    vb_p.add_argument("--min-release-version", type=int, default=0, help="Optional read-only release version floor.")
    vb_p.add_argument("--max-schema-version", type=int, default=None, help="Optional goal schema version ceiling.")
    vb_p.add_argument("--revoked-version", type=int, action="append", default=[], help="Revoked release version.")
    vb_p.add_argument("--require-advance", action="store_true", help="Require targets.version > local floor.")
    vb_p.add_argument("--max-bundle-bytes", type=int, default=DEFAULT_MAX_BUNDLE_BYTES)
    vb_p.add_argument("--max-files", type=int, default=DEFAULT_MAX_FILES)
    vb_p.add_argument("--now", default=None, help="Explicit RFC 3339 UTC timestamp (default: current UTC).")
    vb_p.add_argument("--json", action="store_true", dest="as_json", help="Emit deterministic JSON report.")
    return p


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    try:
        now_dt = (
            normalize_utc_now(args.now)
            if args.now is not None
            else datetime.datetime.now(datetime.timezone.utc)
        )
        try:
            root_bytes = _TUF.read_regular_file_nofollow(
                args.root, max_bytes=DEFAULT_MAX_METADATA_BYTES, label="--root"
            )
        except _TUF.TufReleaseError as exc:
            raise PeerPolicyError("cannot safely read trusted root.json") from exc

        floor = LocalStateFloor.from_hwm_path(args.hwm, min_release_version=args.min_release_version)

        if args.cmd == "verify-bundle":
            policy = PeerPolicy(
                max_bundle_bytes=args.max_bundle_bytes,
                max_files=args.max_files,
            )
            peer = _make_local_peer_source(
                args.peer_id,
                args.bundle,
                fingerprint=None,
                max_bundle_bytes=policy.max_bundle_bytes,
                max_files=policy.max_files,
            )
            verified = verify_peer_bundle(
                peer,
                trusted_root_bytes=root_bytes,
                host_id=args.host_id,
                now_utc=now_dt,
                expected_host_key=args.host_key,
                local_floor=floor,
                policy=policy,
                max_schema_version=args.max_schema_version,
                revoked_versions=args.revoked_version,
                require_advance=args.require_advance,
            )
            summary = verified.to_summary_dict()
            if args.as_json:
                sys.stdout.write(json.dumps(summary, indent=2, sort_keys=True) + "\n")
            else:
                sys.stdout.write(
                    f"peer-pull: verified release v{verified.release_version} for host {verified.host_id} "
                    f"(root v{verified.root_version}, snapshot v{verified.snapshot_version}, "
                    f"timestamp v{verified.timestamp_version}; delivery_only=true)\n"
                )
            return EXIT_OK

        if args.cmd == "pull":
            pinned = dict(_parse_pin_spec(s) for s in args.pin_peer)
            allowed = frozenset(args.allow_peer) if args.allow_peer is not None else None
            policy = PeerPolicy(
                allowed_peer_ids=allowed,
                pinned_fingerprints=pinned,
                require_allowlist=args.require_allowlist,
                require_fingerprint=args.require_fingerprint,
                max_bundle_bytes=args.max_bundle_bytes,
                max_files=args.max_files,
            )
            peers = [
                _parse_peer_spec(
                    spec,
                    max_bundle_bytes=policy.max_bundle_bytes,
                    max_files=policy.max_files,
                )
                for spec in args.peer
            ]
            # Validate staging_dir disjointness against --hwm explicitly even when passing LocalStateFloor.
            _assert_safe_staging_dir(args.staging_dir, hwm_path=args.hwm)
            result = pull_from_peers(
                peers,
                trusted_root_bytes=root_bytes,
                host_id=args.host_id,
                staging_dir=args.staging_dir,
                now_utc=now_dt,
                expected_host_key=args.host_key,
                local_floor=floor,
                policy=policy,
                max_schema_version=args.max_schema_version,
                revoked_versions=args.revoked_version,
                require_advance=args.require_advance,
            )
            if args.as_json:
                sys.stdout.write(json.dumps(result.to_dict(), indent=2, sort_keys=True) + "\n")
            else:
                sys.stdout.write(
                    f"peer-pull: status={result.status} host={result.host_id} "
                    f"peer={result.peer_id or 'none'} release={result.release_version}\n"
                )
            return EXIT_OK if result.status in ("staged", "up-to-date") else EXIT_REFUSED

        raise PeerPolicyError("unknown subcommand")
    except PeerPolicyError as exc:
        sys.stderr.write(f"REFUSED: {exc}\n")
        return EXIT_USAGE
    except PeerPullError as exc:
        sys.stderr.write(f"REFUSED: {exc}\n")
        return EXIT_REFUSED


if __name__ == "__main__":
    raise SystemExit(main())
