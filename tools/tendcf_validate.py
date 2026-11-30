#!/usr/bin/env python3
"""Pure-stdlib on-device TUF release validator and push-apply engine (Step 6f).

Runs under `python3 -I -S -W error` with zero third-party dependencies and zero
imports from `compiler/`, `plugins/`, `contrib/`, or `tendcf` (enforced by
`tools/device_boundary_lint.py`).

Implements the device-side half of Step 6 ("Signed releases, push-only"):
  - `docs/architecture/change-process.md` §3/§4/§6
  - `docs/architecture/plugin-layout.md` §4 (structural device boundary)
  - `docs/paper/tendcf-architecture-guide.md` §9, §9.6, §9.8, §9.11, §18 Step 6
  - `docs/architecture/tendcf-validate-proposal-2026-11-03.md` §1

Capabilities:
  1. `init`: bootstrap `<state_dir>` (`0700`) with a verified TUF `trusted-root.json`
     (`0600`) and pinned `device-config.json` (`host_id`, `host_key`,
     `max_schema_version`, optional `expected_supervisor`).
  2. `verify` / `apply`: verify a signed TUF release directory or per-host scoped
     bundle tarball (`--bundle PATH|-`) against persisted `trusted-root.json` and
     durable `hwm.json` (with consecutive N->N+1 root rotation, expiry/freeze,
     rollback/equivocation, and revocation checks); validate the host's canonical
     goal file (TC-11 cross-device host-key check, `schema_version` ceiling check,
     §9.8 `policy-tree.tree.sha256` binding against the verified in-memory
     `policy-tree.tar` bytes, Step 6 operator-tier consent gate, and `projector.py`
     N-series projection); extract the verified `policy-tree.tar` safely via pinned
     `O_DIRECTORY | O_NOFOLLOW` dir-fds; atomically commit `trusted-root.json`,
     `hwm.json`, `current`/`current-policy` symlinks, and `host_specific.json`.
  3. `run`: non-blocking `flock` convergence wrapper (`cf-execd` `exec_command`
     handoff) that re-verifies `current` generation integrity (including byte-for-byte
     `policy/` tree verification against `policy-tree.tar`), re-projects
     `host_specific.json`, and runs the child command in its own process group with
     signal forwarding and bounded process-group deadline termination.
  4. `status`: inspect current device state and verify active generation integrity.
  5. `bundle-host` / `push`: operator push-only helpers that package ONLY TUF
     metadata + `targets/policy-tree.tar` + `targets/<host_id>.goal.json` (never
     sibling hosts' goal files) and stream them to a host transport command.
"""

from __future__ import annotations

import argparse
import contextlib
import dataclasses
import datetime
import errno
import fcntl
import hashlib
import hmac
import importlib.util
import io
import json
import os
import re
import secrets
import shutil
import signal
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
from pathlib import Path
from typing import Any, Iterator, Mapping, Sequence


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


_TUF = _load_sibling_tool("_tendcf_validate_tuf", "tuf_release.py")
_PROJECTOR = _load_sibling_tool("_tendcf_validate_projector", "projector.py")

SUPPORTED_GOAL_SCHEMA_VERSION = 9
MAX_GOAL_FILE_BYTES = 5 * 1024 * 1024
MAX_BUNDLE_BYTES = 128 * 1024 * 1024
MAX_BUNDLE_MEMBERS = 64
MAX_POLICY_TAR_MEMBERS = 4096
MAX_POLICY_TAR_TOTAL_BYTES = 64 * 1024 * 1024
MAX_POLICY_TAR_FILE_BYTES = 16 * 1024 * 1024
MAX_POLICY_TAR_DEPTH = 32
MAX_ROOT_ROTATION_STEPS = 64
MAX_REJECT_FILES = 64

HOST_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z")
ROOT_UPDATE_NAME_RE = re.compile(r"^([1-9][0-9]{0,9})\.root\.json\Z")
GEN_LINK_RE = re.compile(r"^gen/([1-9][0-9]{0,17}-[0-9a-f]{16})\Z")
ALLOWED_SUPERVISORS = frozenset({"launchd", "systemd", "runit", "nixos"})
ALLOWED_TIERS = frozenset({"operator", "managed", "consented"})

EXIT_OK = 0
EXIT_REFUSED = 1
EXIT_USAGE = 2
EXIT_VERSION_ABOVE_CEILING = 3
EXIT_LOCK_TIMEOUT = 4
EXIT_TIMEOUT = 124


class DeviceValidateError(ValueError):
    """Fail-closed on-device TUF / goal-file / policy-tree / lock validation error."""

    def __init__(self, message: str, *, code: str = "validation_failed", exit_code: int = EXIT_REFUSED) -> None:
        super().__init__(message)
        self.code = code
        self.exit_code = exit_code


@dataclasses.dataclass(frozen=True)
class DeviceConfig:
    host_id: str
    host_key: str
    max_schema_version: int
    expected_supervisor: str | None
    created_at: str

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "schema_version": 1,
            "host_id": self.host_id,
            "host_key": self.host_key,
            "max_schema_version": self.max_schema_version,
            "created_at": self.created_at,
        }
        if self.expected_supervisor is not None:
            out["expected_supervisor"] = self.expected_supervisor
        return out

    @classmethod
    def from_bytes(cls, raw: bytes) -> "DeviceConfig":
        try:
            doc = _TUF.parse_canonical_json_bytes(raw, label="device-config.json")
        except _TUF.TufReleaseError as exc:
            raise DeviceValidateError(str(exc), code="integrity_error") from exc
        allowed = {"schema_version", "host_id", "host_key", "max_schema_version", "created_at", "expected_supervisor"}
        required = {"schema_version", "host_id", "host_key", "max_schema_version", "created_at"}
        if not required.issubset(doc.keys()) or not set(doc.keys()).issubset(allowed):
            raise DeviceValidateError("REFUSED: invalid device-config.json keys", code="integrity_error")
        if doc["schema_version"] != 1:
            raise DeviceValidateError("REFUSED: unsupported device-config.json schema_version", code="integrity_error")
        host_id = _validate_host_id(doc["host_id"])
        host_key = _validate_ed25519_key(doc["host_key"], label="device-config.host_key")
        max_sv = doc["max_schema_version"]
        if isinstance(max_sv, bool) or not isinstance(max_sv, int) or max_sv < 1 or max_sv > _TUF.MAX_SAFE_INT:
            raise DeviceValidateError("REFUSED: invalid device-config.max_schema_version", code="integrity_error")
        exp_sup = doc.get("expected_supervisor")
        if exp_sup is not None and (not isinstance(exp_sup, str) or exp_sup not in ALLOWED_SUPERVISORS):
            raise DeviceValidateError("REFUSED: invalid device-config.expected_supervisor", code="integrity_error")
        created_at = doc["created_at"]
        try:
            _TUF.parse_utc_timestamp(created_at, label="device-config.created_at")
        except _TUF.TufReleaseError as exc:
            raise DeviceValidateError(str(exc), code="integrity_error") from exc
        return cls(
            host_id=host_id,
            host_key=host_key,
            max_schema_version=max_sv,
            expected_supervisor=exp_sup,
            created_at=created_at,
        )


@dataclasses.dataclass(frozen=True)
class GenerationMeta:
    host_id: str
    host_key: str
    release_version: int
    root_version: int
    timestamp_version: int
    snapshot_version: int
    targets_sha256: str
    goal_sha256: str
    policy_tar_sha256: str
    projection_sha256: str
    schema_version: int
    applied_at: str
    custom: Mapping[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": 1,
            "host_id": self.host_id,
            "host_key": self.host_key,
            "release_version": self.release_version,
            "root_version": self.root_version,
            "timestamp_version": self.timestamp_version,
            "snapshot_version": self.snapshot_version,
            "targets_sha256": self.targets_sha256,
            "goal_sha256": self.goal_sha256,
            "policy_tar_sha256": self.policy_tar_sha256,
            "projection_sha256": self.projection_sha256,
            "goal_schema_version": self.schema_version,
            "applied_at": self.applied_at,
            "custom": dict(self.custom),
        }

    @classmethod
    def from_bytes(cls, raw: bytes) -> "GenerationMeta":
        try:
            doc = _TUF.parse_canonical_json_bytes(raw, label="release-meta.json")
        except _TUF.TufReleaseError as exc:
            raise DeviceValidateError(str(exc), code="integrity_error") from exc
        expected_keys = {
            "schema_version",
            "host_id",
            "host_key",
            "release_version",
            "root_version",
            "timestamp_version",
            "snapshot_version",
            "targets_sha256",
            "goal_sha256",
            "policy_tar_sha256",
            "projection_sha256",
            "goal_schema_version",
            "applied_at",
            "custom",
        }
        if set(doc.keys()) != expected_keys or doc["schema_version"] != 1:
            raise DeviceValidateError("REFUSED: invalid release-meta.json shape", code="integrity_error")
        host_id = _validate_host_id(doc["host_id"])
        host_key = _validate_ed25519_key(doc["host_key"], label="release-meta.host_key")
        for iv_key in ("release_version", "root_version", "timestamp_version", "snapshot_version", "goal_schema_version"):
            iv = doc[iv_key]
            if isinstance(iv, bool) or not isinstance(iv, int) or iv < 1 or iv > _TUF.MAX_SAFE_INT:
                raise DeviceValidateError(f"REFUSED: invalid release-meta.{iv_key}", code="integrity_error")
        for sha_key in ("targets_sha256", "goal_sha256", "policy_tar_sha256", "projection_sha256"):
            sv = doc[sha_key]
            if not isinstance(sv, str) or not _TUF.RAW_SHA256_RE.match(sv):
                raise DeviceValidateError(f"REFUSED: invalid release-meta.{sha_key}", code="integrity_error")
        try:
            _TUF.parse_utc_timestamp(doc["applied_at"], label="release-meta.applied_at")
        except _TUF.TufReleaseError as exc:
            raise DeviceValidateError(str(exc), code="integrity_error") from exc
        if not isinstance(doc["custom"], dict):
            raise DeviceValidateError("REFUSED: release-meta.custom must be an object", code="integrity_error")
        return cls(
            host_id=host_id,
            host_key=host_key,
            release_version=doc["release_version"],
            root_version=doc["root_version"],
            timestamp_version=doc["timestamp_version"],
            snapshot_version=doc["snapshot_version"],
            targets_sha256=doc["targets_sha256"],
            goal_sha256=doc["goal_sha256"],
            policy_tar_sha256=doc["policy_tar_sha256"],
            projection_sha256=doc["projection_sha256"],
            schema_version=doc["goal_schema_version"],
            applied_at=doc["applied_at"],
            custom=doc["custom"],
        )


# ---------------------------------------------------------------------------
# Primitives: safe fsync, symlink-safe open/write, locking
# ---------------------------------------------------------------------------


def _validate_host_id(host_id: Any) -> str:
    if not isinstance(host_id, str) or not HOST_ID_RE.match(host_id) or host_id in (".", ".."):
        raise DeviceValidateError(
            f"REFUSED: invalid host_id {host_id!r} (must match {HOST_ID_RE.pattern})",
            code="usage_error",
            exit_code=EXIT_USAGE,
        )
    return host_id


def _validate_ed25519_key(key: Any, *, label: str) -> str:
    try:
        _TUF.parse_ed25519_keyid(key, label=label)
    except _TUF.TufReleaseError as exc:
        raise DeviceValidateError(str(exc), code="usage_error", exit_code=EXIT_USAGE) from exc
    return str(key)


def _fsync_dir(path: Path) -> None:
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(os.fspath(path), flags)
    except OSError:
        return
    try:
        os.fsync(fd)
    except OSError:
        pass
    finally:
        os.close(fd)


def _fsync_fd(fd: int) -> None:
    try:
        os.fsync(fd)
    except OSError:
        pass


def _ensure_private_dir(path: Path, *, mode: int = 0o700) -> None:
    """Create or verify a non-symlink directory with restricted permissions."""
    try:
        st = os.lstat(os.fspath(path))
    except FileNotFoundError:
        path.mkdir(parents=True, mode=mode, exist_ok=True)
        os.chmod(os.fspath(path), mode)
        st = os.lstat(os.fspath(path))
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        raise DeviceValidateError(f"REFUSED: {path} must be a real directory (not a symlink)", code="integrity_error")
    os.chmod(os.fspath(path), mode)


def _assert_not_symlink_dir(path: Path, *, label: str) -> None:
    try:
        st = os.lstat(os.fspath(path))
    except OSError as exc:
        raise DeviceValidateError(f"REFUSED: cannot inspect {label} {path}: {exc}", code="integrity_error") from exc
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        raise DeviceValidateError(f"REFUSED: {label} {path} must be a real directory (not a symlink)", code="integrity_error")


def _atomic_write_file_strict(path: Path, data: bytes, *, mode: int = 0o600) -> None:
    """Atomically write bytes with `O_CREAT|O_EXCL|O_NOFOLLOW`, `fsync`, `os.replace`, and parent dir `fsync`."""
    parent = path.parent
    _assert_not_symlink_dir(parent, label=f"parent of {path.name}")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    tmp_path = parent / f".{path.name}.tmp-{os.getpid()}-{secrets.token_hex(8)}"
    fd = os.open(os.fspath(tmp_path), flags, mode)
    try:
        os.fchmod(fd, mode)
        view = memoryview(data)
        written = 0
        while written < len(view):
            n = os.write(fd, view[written:])
            if n <= 0:
                raise OSError(f"short write to {tmp_path}")
            written += n
        os.fsync(fd)
    except BaseException:
        try:
            os.close(fd)
        except OSError:
            pass
        try:
            os.unlink(os.fspath(tmp_path))
        except OSError:
            pass
        raise
    os.close(fd)
    try:
        os.replace(os.fspath(tmp_path), os.fspath(path))
    except BaseException:
        try:
            os.unlink(os.fspath(tmp_path))
        except OSError:
            pass
        raise
    _fsync_dir(parent)


def _atomic_replace_symlink(link_path: Path, target_str: str) -> None:
    """Atomically replace a symlink via a unique sibling temp symlink + `os.replace` + parent `fsync`."""
    parent = link_path.parent
    _assert_not_symlink_dir(parent, label=f"parent of symlink {link_path.name}")
    # Refuse if existing target is a real directory (would raise EISDIR on rename anyway, fail loudly).
    try:
        st = os.lstat(os.fspath(link_path))
        if stat.S_ISDIR(st.st_mode) and not stat.S_ISLNK(st.st_mode):
            raise DeviceValidateError(
                f"REFUSED: {link_path} is a real directory, not a symlink",
                code="integrity_error",
            )
    except FileNotFoundError:
        pass
    tmp_link = parent / f".{link_path.name}.lnk-{os.getpid()}-{secrets.token_hex(8)}"
    os.symlink(target_str, os.fspath(tmp_link))
    try:
        os.replace(os.fspath(tmp_link), os.fspath(link_path))
    except BaseException:
        try:
            os.unlink(os.fspath(tmp_link))
        except OSError:
            pass
        raise
    _fsync_dir(parent)


@contextlib.contextmanager
def _acquire_state_lock(
    state_dir: Path,
    *,
    nonblocking: bool = False,
    timeout_seconds: float = 30.0,
) -> Iterator[bool]:
    """Acquire exclusive `flock` on `<state_dir>/lock`.

    Yields `True` if acquired, or `False` ONLY when `nonblocking=True` and the lock is busy.
    Raises `DeviceValidateError(..., code="lock_timeout", exit_code=EXIT_LOCK_TIMEOUT)` on timeout.
    """
    _assert_not_symlink_dir(state_dir, label="state_dir")
    lock_path = state_dir / "lock"
    flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(os.fspath(lock_path), flags, 0o600)
    except OSError as exc:
        raise DeviceValidateError(f"REFUSED: cannot open state lock {lock_path}: {exc}", code="io_error") from exc
    acquired = False
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise DeviceValidateError(f"REFUSED: state lock {lock_path} must be a regular file", code="integrity_error")
        os.fchmod(fd, 0o600)
        if nonblocking:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                acquired = True
            except BlockingIOError:
                yield False
                return
            except OSError as exc:
                if exc.errno in (errno.EAGAIN, errno.EWOULDBLOCK):
                    yield False
                    return
                raise DeviceValidateError(f"REFUSED: flock failed on {lock_path}: {exc}", code="io_error") from exc
        else:
            deadline = time.monotonic() + max(0.0, timeout_seconds)
            while True:
                try:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    acquired = True
                    break
                except OSError as exc:
                    if exc.errno not in (errno.EAGAIN, errno.EWOULDBLOCK):
                        raise DeviceValidateError(f"REFUSED: flock failed on {lock_path}: {exc}", code="io_error") from exc
                    if time.monotonic() >= deadline:
                        raise DeviceValidateError(
                            f"REFUSED: timed out after {timeout_seconds:.1f}s waiting for {lock_path}",
                            code="lock_timeout",
                            exit_code=EXIT_LOCK_TIMEOUT,
                        ) from exc
                    time.sleep(min(0.05, max(0.005, deadline - time.monotonic())))
        yield True
    finally:
        if acquired:
            try:
                fcntl.flock(fd, fcntl.LOCK_UN)
            except OSError:
                pass
        os.close(fd)


# ---------------------------------------------------------------------------
# Policy-tree tarball parsing, safe extraction, and byte-for-byte verification
# ---------------------------------------------------------------------------


def _parse_and_validate_policy_tar_bytes(tar_bytes: bytes) -> dict[str, tuple[bool, int, bytes | None]]:
    """Parse in-memory verified `policy-tree.tar` into `{rel_posix: (is_dir, mode, bytes_or_none)}`.

    Strictly validates:
      - Only `tarfile.REGTYPE` and `tarfile.DIRTYPE` members (no symlinks, hardlinks, FIFOs, devices).
      - Every path starts with `policy/` with clean segments (no `..`, `.`, empty, `\\x00`, leading `/`).
      - Zero setuid/setgid/sticky bits (`mode & 0o7000 == 0`).
      - Hard bounds on member count, depth, per-file size, and total uncompressed size.
      - No duplicate paths and no file/directory collisions.
      - At least one regular file present.
    """
    if not tar_bytes:
        raise DeviceValidateError("REFUSED: policy-tree.tar is empty", code="tar_unsafe")
    entries: dict[str, tuple[bool, int, bytes | None]] = {}
    dir_paths: set[str] = set()
    file_paths: set[str] = set()
    total_bytes = 0
    member_count = 0

    try:
        tf = tarfile.open(fileobj=io.BytesIO(tar_bytes), mode="r:")
    except (tarfile.TarError, OSError, EOFError) as exc:
        raise DeviceValidateError(f"REFUSED: invalid policy-tree.tar archive: {exc}", code="tar_unsafe") from exc

    with tf:
        for info in tf.getmembers():
            member_count += 1
            if member_count > MAX_POLICY_TAR_MEMBERS:
                raise DeviceValidateError(
                    f"REFUSED: policy-tree.tar exceeds {MAX_POLICY_TAR_MEMBERS} members",
                    code="tar_unsafe",
                )
            if info.type not in (tarfile.REGTYPE, tarfile.DIRTYPE):
                raise DeviceValidateError(
                    f"REFUSED: forbidden tar entry type {info.type!r} for {info.name!r} in policy-tree.tar",
                    code="tar_unsafe",
                )
            if info.linkname:
                raise DeviceValidateError(
                    f"REFUSED: linkname forbidden for {info.name!r} in policy-tree.tar",
                    code="tar_unsafe",
                )
            if info.mode & 0o7000:
                raise DeviceValidateError(
                    f"REFUSED: special mode bits (0o{info.mode:o}) forbidden for {info.name!r} in policy-tree.tar",
                    code="tar_unsafe",
                )
            raw_name = info.name
            if not raw_name or "\x00" in raw_name or raw_name.startswith("/") or "\\" in raw_name:
                raise DeviceValidateError(f"REFUSED: unsafe tar member name {raw_name!r}", code="tar_unsafe")
            # Strip trailing slash only for DIRTYPE
            cleaned = raw_name.rstrip("/") if info.type == tarfile.DIRTYPE else raw_name
            if cleaned == "policy" and info.type == tarfile.DIRTYPE:
                continue
            if not cleaned.startswith("policy/"):
                raise DeviceValidateError(
                    f"REFUSED: tar member {raw_name!r} escapes policy/ prefix",
                    code="tar_unsafe",
                )
            rel = cleaned[len("policy/"):]
            parts = rel.split("/")
            if not parts or len(parts) > MAX_POLICY_TAR_DEPTH or any(p in ("", ".", "..") for p in parts):
                raise DeviceValidateError(f"REFUSED: unsafe relative path {raw_name!r} in policy-tree.tar", code="tar_unsafe")
            norm_rel = "/".join(parts)
            if norm_rel in entries:
                raise DeviceValidateError(
                    f"REFUSED: duplicate member path {norm_rel!r} in policy-tree.tar",
                    code="tar_unsafe",
                )
            # Check ancestor collisions with existing regular files
            for i in range(1, len(parts)):
                anc = "/".join(parts[:i])
                if anc in file_paths:
                    raise DeviceValidateError(
                        f"REFUSED: path collision between file {anc!r} and {norm_rel!r} in policy-tree.tar",
                        code="tar_unsafe",
                    )

            if info.type == tarfile.DIRTYPE:
                if info.size != 0:
                    raise DeviceValidateError(f"REFUSED: directory {norm_rel!r} has non-zero size", code="tar_unsafe")
                dir_paths.add(norm_rel)
                entries[norm_rel] = (True, 0o755, None)
            else:
                if info.size < 0 or info.size > MAX_POLICY_TAR_FILE_BYTES:
                    raise DeviceValidateError(
                        f"REFUSED: file {norm_rel!r} size {info.size} exceeds {MAX_POLICY_TAR_FILE_BYTES}",
                        code="tar_unsafe",
                    )
                total_bytes += info.size
                if total_bytes > MAX_POLICY_TAR_TOTAL_BYTES:
                    raise DeviceValidateError(
                        f"REFUSED: policy-tree.tar uncompressed total exceeds {MAX_POLICY_TAR_TOTAL_BYTES}",
                        code="tar_unsafe",
                    )
                extracted_f = tf.extractfile(info)
                if extracted_f is None:
                    raise DeviceValidateError(f"REFUSED: cannot read regular file {norm_rel!r} from tar", code="tar_unsafe")
                data = extracted_f.read(info.size + 1)
                if len(data) != info.size:
                    raise DeviceValidateError(
                        f"REFUSED: truncated/mismatched read for {norm_rel!r} ({len(data)} != {info.size})",
                        code="tar_unsafe",
                    )
                norm_mode = 0o755 if (info.mode & 0o111) else 0o644
                file_paths.add(norm_rel)
                entries[norm_rel] = (False, norm_mode, data)

    # Ensure no regular file shadows a directory prefix
    for fpath in file_paths:
        if any(dp.startswith(fpath + "/") for dp in dir_paths) or any(
            op.startswith(fpath + "/") for op in file_paths
        ):
            raise DeviceValidateError(f"REFUSED: file/directory collision at {fpath!r} in policy-tree.tar", code="tar_unsafe")
    if not file_paths:
        raise DeviceValidateError("REFUSED: policy-tree.tar contains no regular files", code="tar_unsafe")
    return entries


def extract_verified_policy_tar_bytes(tar_bytes: bytes, dest_dir: Path) -> tuple[int, int]:
    """Safely extract already-verified in-memory `policy-tree.tar` into fresh `dest_dir` via pinned dir-fds.

    Returns `(num_files, total_bytes)`.
    """
    entries = _parse_and_validate_policy_tar_bytes(tar_bytes)
    _ensure_private_dir(dest_dir, mode=0o755)
    dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    file_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)

    root_fd = os.open(os.fspath(dest_dir), dir_flags)
    dir_fds: dict[str, int] = {"": root_fd}
    try:
        def _ensure_subdir_fd(rel_dir: str) -> int:
            if rel_dir in dir_fds:
                return dir_fds[rel_dir]
            parts = rel_dir.split("/")
            cur_key = ""
            cur_fd = root_fd
            for part in parts:
                nxt_key = f"{cur_key}/{part}" if cur_key else part
                if nxt_key not in dir_fds:
                    try:
                        os.mkdir(part, 0o755, dir_fd=cur_fd)
                    except FileExistsError:
                        pass
                    sub_fd = os.open(part, dir_flags, dir_fd=cur_fd)
                    os.fchmod(sub_fd, 0o755)
                    dir_fds[nxt_key] = sub_fd
                cur_key = nxt_key
                cur_fd = dir_fds[nxt_key]
            return cur_fd

        num_files = 0
        total_bytes = 0
        # Create explicit directories first, then regular files in sorted order.
        for rel, (is_dir, _mode, _data) in sorted(entries.items()):
            if is_dir:
                _ensure_subdir_fd(rel)

        for rel, (is_dir, mode, data) in sorted(entries.items()):
            if is_dir:
                continue
            assert data is not None
            parts = rel.split("/")
            parent_rel = "/".join(parts[:-1])
            fname = parts[-1]
            parent_fd = _ensure_subdir_fd(parent_rel)
            ffd = os.open(fname, file_flags, mode, dir_fd=parent_fd)
            try:
                os.fchmod(ffd, mode)
                view = memoryview(data)
                written = 0
                while written < len(view):
                    n = os.write(ffd, view[written:])
                    if n <= 0:
                        raise OSError(f"short write extracting {rel}")
                    written += n
                os.fsync(ffd)
            finally:
                os.close(ffd)
            num_files += 1
            total_bytes += len(data)

        # Fsync every directory deepest-first so directory entries are durable.
        for key in sorted(dir_fds.keys(), key=lambda k: k.count("/"), reverse=True):
            _fsync_fd(dir_fds[key])
        return num_files, total_bytes
    finally:
        for fd in dir_fds.values():
            try:
                os.close(fd)
            except OSError:
                pass


def verify_extracted_policy_tree(policy_dir: Path, tar_bytes: bytes) -> None:
    """Prove on-disk `policy_dir` matches verified `tar_bytes` byte-for-byte with zero extra/symlink entries."""
    expected_entries = _parse_and_validate_policy_tar_bytes(tar_bytes)
    # Derive the full set of expected directories (including implicit parent directories of files).
    expected_dirs: set[str] = set()
    expected_files: dict[str, tuple[int, bytes]] = {}
    for rel, (is_dir, mode, data) in expected_entries.items():
        parts = rel.split("/")
        for i in range(1, len(parts)):
            expected_dirs.add("/".join(parts[:i]))
        if is_dir:
            expected_dirs.add(rel)
        else:
            assert data is not None
            expected_files[rel] = (mode, data)

    dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    file_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        root_fd = os.open(os.fspath(policy_dir), dir_flags)
    except OSError as exc:
        raise DeviceValidateError(f"REFUSED: cannot safely open policy dir {policy_dir}: {exc}", code="integrity_error") from exc

    seen_dirs: set[str] = set()
    seen_files: set[str] = set()

    def _walk(dir_fd: int, prefix: str, depth: int) -> None:
        if depth > MAX_POLICY_TAR_DEPTH:
            raise DeviceValidateError("REFUSED: extracted policy dir exceeds max depth", code="integrity_error")
        for name in sorted(os.listdir(dir_fd)):
            if name in (".", "..") or "\x00" in name or "/" in name:
                raise DeviceValidateError(f"REFUSED: unsafe name {name!r} in policy dir", code="integrity_error")
            rel = f"{prefix}/{name}" if prefix else name
            st = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
            if stat.S_ISLNK(st.st_mode):
                raise DeviceValidateError(f"REFUSED: symlink detected in extracted policy dir: {rel}", code="integrity_error")
            if stat.S_ISDIR(st.st_mode):
                if rel not in expected_dirs:
                    raise DeviceValidateError(f"REFUSED: unexpected directory in extracted policy dir: {rel}", code="integrity_error")
                seen_dirs.add(rel)
                sub_fd = os.open(name, dir_flags, dir_fd=dir_fd)
                try:
                    _walk(sub_fd, rel, depth + 1)
                finally:
                    os.close(sub_fd)
            elif stat.S_ISREG(st.st_mode):
                if rel not in expected_files:
                    raise DeviceValidateError(f"REFUSED: unexpected file in extracted policy dir: {rel}", code="integrity_error")
                exp_mode, exp_data = expected_files[rel]
                ffd = os.open(name, file_flags, dir_fd=dir_fd)
                try:
                    fst = os.fstat(ffd)
                    if not stat.S_ISREG(fst.st_mode):
                        raise DeviceValidateError(f"REFUSED: non-regular file in extracted policy dir: {rel}", code="integrity_error")
                    if stat.S_IMODE(fst.st_mode) != exp_mode:
                        raise DeviceValidateError(
                            f"REFUSED: mode drift on extracted policy file {rel} (0o{stat.S_IMODE(fst.st_mode):o} != 0o{exp_mode:o})",
                            code="integrity_error",
                        )
                    if fst.st_size != len(exp_data):
                        raise DeviceValidateError(
                            f"REFUSED: size drift on extracted policy file {rel} ({fst.st_size} != {len(exp_data)})",
                            code="integrity_error",
                        )
                    chunks: list[bytes] = []
                    total = 0
                    while True:
                        chunk = os.read(ffd, 65536)
                        if not chunk:
                            break
                        total += len(chunk)
                        if total > len(exp_data):
                            raise DeviceValidateError(f"REFUSED: size drift while reading {rel}", code="integrity_error")
                        chunks.append(chunk)
                    actual_data = b"".join(chunks)
                finally:
                    os.close(ffd)
                if not hmac.compare_digest(actual_data, exp_data):
                    raise DeviceValidateError(f"REFUSED: content drift on extracted policy file {rel}", code="integrity_error")
                seen_files.add(rel)
            else:
                raise DeviceValidateError(f"REFUSED: non-regular entry in extracted policy dir: {rel}", code="integrity_error")

    try:
        _walk(root_fd, "", 0)
    finally:
        os.close(root_fd)

    missing_files = sorted(set(expected_files.keys()) - seen_files)
    missing_dirs = sorted(expected_dirs - seen_dirs)
    if missing_files or missing_dirs:
        raise DeviceValidateError(
            f"REFUSED: extracted policy dir missing entries (files={missing_files}, dirs={missing_dirs})",
            code="integrity_error",
        )


# ---------------------------------------------------------------------------
# On-device goal-file validation & projection
# ---------------------------------------------------------------------------


def validate_device_goal_file(
    goal_bytes: bytes,
    *,
    expected_host_key: str,
    policy_tar_bytes: bytes,
    max_schema_version: int = SUPPORTED_GOAL_SCHEMA_VERSION,
    expected_supervisor: str | None = None,
    prior_goal_doc: Mapping[str, Any] | None = None,
) -> tuple[dict[str, Any], bytes]:
    """Validate canonical per-host goal file against device trust invariants and project `host_specific.json`.

    Checks in strict order:
      1. Size ceiling (`<= 5 MiB`) and exact canonical RFC 8785 JCS wire format.
      2. `schema_version` dispatched FIRST: `> max_schema_version` raises
         `DeviceValidateError(..., code="version_above_ceiling", exit_code=EXIT_VERSION_ABOVE_CEILING)`.
      3. Exact supported `schema_version == 9` and top-level keys `{"schema_version", "host", "domains"}`.
      4. TC-11 cross-device replay check: `goal["host"] == expected_host_key` (`hmac.compare_digest`).
      5. `device-trust` domain: `coverage == "comprehensive"`, required kinds (`policy-tree`, `trust-policy`,
         `agent`, `supervisor`), `advisor-key` does not contain device's own `host_key`, `supervisor` matches
         optional `expected_supervisor` (and `nixos` requires `supervision.coverage == "deliberately-unmanaged"`
         with no `entries`), and `agent.tendcf-agent` has valid `state`/`version`/`sha256`.
      6. Map §9.8 policy-tree digest binding: `device-trust.entries["policy-tree"]["tree"]["sha256"]` equals
         `"sha256:" + sha256_hex(policy_tar_bytes)` (`hmac.compare_digest`).
      7. Step 6 operator-tier push-only consent gate: refuses `tier == "consented"` or `local_yes_required is True`
         (and refuses downgrading a baseline that required local yes) since Step 9 local consent is not active.
      8. Pure projection via `tools/projector.py` (`project()` runs full N-series `check_projection()`).
    """
    if len(goal_bytes) > MAX_GOAL_FILE_BYTES:
        raise DeviceValidateError(
            f"REFUSED: goal file exceeds {MAX_GOAL_FILE_BYTES} bytes ({len(goal_bytes)})",
            code="schema_invalid",
        )
    try:
        goal_doc = _TUF.parse_canonical_json_bytes(goal_bytes, label="goal.json")
    except _TUF.TufReleaseError as exc:
        raise DeviceValidateError(str(exc), code="schema_invalid") from exc

    # 1. Dispatch on schema_version FIRST (goal-file.schema.json §schema_version).
    sv = goal_doc.get("schema_version")
    if isinstance(sv, bool) or not isinstance(sv, int) or sv < 1:
        raise DeviceValidateError("REFUSED: goal.json schema_version must be a positive integer", code="schema_invalid")
    if sv > max_schema_version:
        raise DeviceValidateError(
            f"REFUSED: goal.json schema_version {sv} exceeds device ceiling {max_schema_version}",
            code="version_above_ceiling",
            exit_code=EXIT_VERSION_ABOVE_CEILING,
        )
    if sv != SUPPORTED_GOAL_SCHEMA_VERSION:
        raise DeviceValidateError(
            f"REFUSED: goal.json schema_version {sv} != supported version {SUPPORTED_GOAL_SCHEMA_VERSION}",
            code="schema_invalid",
        )

    if set(goal_doc.keys()) != {"schema_version", "host", "domains"}:
        raise DeviceValidateError("REFUSED: goal.json must have exact top-level keys schema_version, host, domains", code="schema_invalid")

    # 2. TC-11 cross-device replay check: device identity IS the Ed25519 host key.
    goal_host = goal_doc["host"]
    if not isinstance(goal_host, str) or not _TUF.ED25519_KEY_ID_RE.match(goal_host):
        raise DeviceValidateError("REFUSED: goal.json host is not a valid ed25519 keyid", code="schema_invalid")
    if not hmac.compare_digest(goal_host, expected_host_key):
        raise DeviceValidateError(
            f"REFUSED: cross-device goal file mismatch (goal host {goal_host!r} != device host_key {expected_host_key!r})",
            code="host_mismatch",
        )

    # 3. `domains` & `device-trust` structural checks.
    domains = goal_doc["domains"]
    if not isinstance(domains, dict) or "device-trust" not in domains:
        raise DeviceValidateError("REFUSED: goal.json missing required domains.device-trust", code="schema_invalid")
    dt = domains["device-trust"]
    if not isinstance(dt, dict) or set(dt.keys()) != {"coverage", "entries"} or dt["coverage"] != "comprehensive":
        raise DeviceValidateError("REFUSED: domains.device-trust must be comprehensive with entries", code="schema_invalid")
    dt_entries = dt["entries"]
    allowed_dt_kinds = {"policy-tree", "trust-policy", "advisor-key", "agent", "supervisor"}
    required_dt_kinds = {"policy-tree", "trust-policy", "agent", "supervisor"}
    if (
        not isinstance(dt_entries, dict)
        or not required_dt_kinds.issubset(dt_entries.keys())
        or not set(dt_entries.keys()).issubset(allowed_dt_kinds)
    ):
        raise DeviceValidateError("REFUSED: domains.device-trust.entries missing required or has unknown kinds", code="schema_invalid")

    # 4. Policy-tree digest binding (map §9.8).
    pt_map = dt_entries["policy-tree"]
    if not isinstance(pt_map, dict) or set(pt_map.keys()) != {"tree"}:
        raise DeviceValidateError("REFUSED: device-trust.policy-tree must contain exact singleton 'tree'", code="schema_invalid")
    pt_entry = pt_map["tree"]
    if (
        not isinstance(pt_entry, dict)
        or set(pt_entry.keys()) != {"state", "sha256"}
        or pt_entry["state"] != "present"
        or not isinstance(pt_entry["sha256"], str)
        or not _TUF.PREFIXED_SHA256_RE.match(pt_entry["sha256"])
    ):
        raise DeviceValidateError("REFUSED: device-trust.policy-tree.tree invalid", code="schema_invalid")
    actual_policy_digest = _TUF.sha256_prefixed(policy_tar_bytes)
    if not hmac.compare_digest(pt_entry["sha256"], actual_policy_digest):
        raise DeviceValidateError(
            f"REFUSED: goal.json policy-tree digest {pt_entry['sha256']} != verified policy-tree.tar digest {actual_policy_digest}",
            code="policy_digest_mismatch",
        )

    # 5. Agent entry check.
    agent_map = dt_entries["agent"]
    if not isinstance(agent_map, dict) or set(agent_map.keys()) != {"tendcf-agent"}:
        raise DeviceValidateError("REFUSED: device-trust.agent must contain exact singleton 'tendcf-agent'", code="schema_invalid")
    agent_entry = agent_map["tendcf-agent"]
    if (
        not isinstance(agent_entry, dict)
        or set(agent_entry.keys()) != {"state", "version", "sha256"}
        or agent_entry["state"] != "present"
        or not isinstance(agent_entry["version"], str)
        or not agent_entry["version"]
        or not isinstance(agent_entry["sha256"], str)
        or not _TUF.PREFIXED_SHA256_RE.match(agent_entry["sha256"])
    ):
        raise DeviceValidateError("REFUSED: device-trust.agent.tendcf-agent invalid", code="schema_invalid")

    # 6. Advisor-key live check: device's own host key must never appear in advisor-key.
    if "advisor-key" in dt_entries:
        ak_map = dt_entries["advisor-key"]
        if not isinstance(ak_map, dict) or not ak_map:
            raise DeviceValidateError("REFUSED: device-trust.advisor-key must be a non-empty object", code="schema_invalid")
        for kid, ak_val in ak_map.items():
            if not isinstance(kid, str) or not _TUF.ED25519_KEY_ID_RE.match(kid):
                raise DeviceValidateError(f"REFUSED: invalid advisor-key id {kid!r}", code="schema_invalid")
            if hmac.compare_digest(kid, expected_host_key):
                raise DeviceValidateError(
                    "REFUSED: device's own host key must never appear in device-trust.advisor-key",
                    code="schema_invalid",
                )
            if (
                not isinstance(ak_val, dict)
                or set(ak_val.keys()) != {"state", "role"}
                or ak_val["state"] not in ("present", "absent")
                or ak_val["role"] not in ("owner", "covered-signer")
            ):
                raise DeviceValidateError(f"REFUSED: invalid advisor-key entry {kid!r}", code="schema_invalid")

    # 7. Supervisor consistency check.
    sup_map = dt_entries["supervisor"]
    if not isinstance(sup_map, dict) or set(sup_map.keys()) != {"host"}:
        raise DeviceValidateError("REFUSED: device-trust.supervisor must contain exact singleton 'host'", code="schema_invalid")
    sup_entry = sup_map["host"]
    if (
        not isinstance(sup_entry, dict)
        or set(sup_entry.keys()) != {"state", "name"}
        or sup_entry["state"] != "present"
        or not isinstance(sup_entry["name"], str)
        or sup_entry["name"] not in ALLOWED_SUPERVISORS
    ):
        raise DeviceValidateError("REFUSED: device-trust.supervisor.host invalid", code="schema_invalid")
    sup_name = sup_entry["name"]
    if expected_supervisor is not None and sup_name != expected_supervisor:
        raise DeviceValidateError(
            f"REFUSED: goal.json supervisor {sup_name!r} != device expected_supervisor {expected_supervisor!r}",
            code="schema_invalid",
        )
    if sup_name == "nixos":
        sup_dom = domains.get("supervision")
        if (
            not isinstance(sup_dom, dict)
            or sup_dom.get("coverage") != "deliberately-unmanaged"
            or "entries" in sup_dom
        ):
            raise DeviceValidateError(
                "REFUSED: nixos host requires domains.supervision with coverage='deliberately-unmanaged' and no entries",
                code="schema_invalid",
            )

    # 8. Step 6 operator-tier push-only consent gate.
    tp_map = dt_entries["trust-policy"]
    if not isinstance(tp_map, dict) or set(tp_map.keys()) != {"consent"}:
        raise DeviceValidateError("REFUSED: device-trust.trust-policy must contain exact singleton 'consent'", code="schema_invalid")
    tp_entry = tp_map["consent"]
    if (
        not isinstance(tp_entry, dict)
        or set(tp_entry.keys()) != {"state", "tier", "local_yes_required"}
        or tp_entry["state"] != "present"
        or tp_entry["tier"] not in ALLOWED_TIERS
        or not isinstance(tp_entry["local_yes_required"], bool)
    ):
        raise DeviceValidateError("REFUSED: device-trust.trust-policy.consent invalid", code="schema_invalid")
    if tp_entry["tier"] == "consented" or tp_entry["local_yes_required"]:
        raise DeviceValidateError(
            "REFUSED: Step 6 push-only validator only applies operator/managed goals with local_yes_required=false "
            "(consented/local_yes_required=true requires Step 9 local approval)",
            code="consent_required",
        )
    if prior_goal_doc is not None:
        prior_tp = (
            prior_goal_doc.get("domains", {})
            .get("device-trust", {})
            .get("entries", {})
            .get("trust-policy", {})
            .get("consent", {})
        )
        if isinstance(prior_tp, dict) and (prior_tp.get("tier") == "consented" or prior_tp.get("local_yes_required") is True):
            raise DeviceValidateError(
                "REFUSED: cannot downgrade existing consented/local_yes_required baseline without Step 9 local approval",
                code="consent_required",
            )

    # 9. Pure projection & N-series validation (tools/projector.py).
    try:
        projection_bytes = _PROJECTOR.project(goal_doc)
    except Exception as exc:
        raise DeviceValidateError(f"REFUSED: goal.json projection failed: {exc}", code="projection_error") from exc
    if not isinstance(projection_bytes, bytes):
        raise DeviceValidateError("REFUSED: projector did not return bytes", code="projection_error")
    return goal_doc, projection_bytes


# ---------------------------------------------------------------------------
# Device state initialization, root-update discovery, & per-host bundling
# ---------------------------------------------------------------------------


def init_device_state(
    state_dir: Path,
    *,
    bootstrap_root_bytes: bytes,
    host_id: str,
    host_key: str,
    max_schema_version: int = SUPPORTED_GOAL_SCHEMA_VERSION,
    expected_supervisor: str | None = None,
    now: datetime.datetime | None = None,
) -> dict[str, Any]:
    """Initialize device `<state_dir>` (`0700`) with verified `trusted-root.json` and `device-config.json`."""
    host_id = _validate_host_id(host_id)
    host_key = _validate_ed25519_key(host_key, label="host_key")
    if isinstance(max_schema_version, bool) or not isinstance(max_schema_version, int) or max_schema_version < 1:
        raise DeviceValidateError("REFUSED: max_schema_version must be a positive integer", code="usage_error", exit_code=EXIT_USAGE)
    if expected_supervisor is not None and expected_supervisor not in ALLOWED_SUPERVISORS:
        raise DeviceValidateError(f"REFUSED: invalid expected_supervisor {expected_supervisor!r}", code="usage_error", exit_code=EXIT_USAGE)

    current_time = now or datetime.datetime.now(datetime.timezone.utc)
    try:
        verified_root = _TUF.verify_root_chain(bootstrap_root_bytes, root_updates=(), now=current_time)
    except _TUF.TufReleaseError as exc:
        raise DeviceValidateError(str(exc), code="tuf_error") from exc

    _ensure_private_dir(state_dir, mode=0o700)
    with _acquire_state_lock(state_dir, nonblocking=False, timeout_seconds=30.0):
        root_path = state_dir / "trusted-root.json"
        cfg_path = state_dir / "device-config.json"
        if root_path.exists() or cfg_path.exists() or os.path.lexists(os.fspath(root_path)) or os.path.lexists(os.fspath(cfg_path)):
            raise DeviceValidateError(
                f"REFUSED: device state directory {state_dir} is already initialized",
                code="already_initialized",
            )
        _ensure_private_dir(state_dir / "gen", mode=0o700)
        _ensure_private_dir(state_dir / "rejects", mode=0o700)
        cfg = DeviceConfig(
            host_id=host_id,
            host_key=host_key,
            max_schema_version=max_schema_version,
            expected_supervisor=expected_supervisor,
            created_at=_TUF.format_utc_timestamp(current_time),
        )
        _atomic_write_file_strict(root_path, verified_root.raw_bytes, mode=0o600)
        _atomic_write_file_strict(cfg_path, _TUF.jcs_bytes(cfg.to_dict()), mode=0o600)
        return {
            "status": "initialized",
            "state_dir": str(state_dir),
            "host_id": host_id,
            "host_key": host_key,
            "root_version": verified_root.version,
            "root_sha256": verified_root.sha256,
            "max_schema_version": max_schema_version,
            "expected_supervisor": expected_supervisor,
        }


def _discover_root_updates(release_dir: Path, *, current_root_version: int) -> tuple[bytes, ...]:
    """Read consecutive `<N>.root.json` rotation files (`N = current_root_version + 1, ...`) safely."""
    _assert_not_symlink_dir(release_dir, label="release_dir")
    numbered: dict[int, str] = {}
    for name in sorted(os.listdir(os.fspath(release_dir))):
        m = ROOT_UPDATE_NAME_RE.match(name)
        if not m:
            continue
        ver = int(m.group(1))
        if ver > current_root_version:
            numbered[ver] = name
    if not numbered:
        return ()
    if len(numbered) > MAX_ROOT_ROTATION_STEPS:
        raise DeviceValidateError(
            f"REFUSED: too many root rotation files ({len(numbered)} > {MAX_ROOT_ROTATION_STEPS})",
            code="tuf_error",
        )
    expected_ver = current_root_version + 1
    updates: list[bytes] = []
    for ver in sorted(numbered.keys()):
        if ver != expected_ver:
            raise DeviceValidateError(
                f"REFUSED: non-consecutive root rotation chain (expected {expected_ver}.root.json, found {ver}.root.json)",
                code="tuf_error",
            )
        try:
            raw = _TUF.read_file_in_dir_nofollow(
                release_dir,
                (numbered[ver],),
                max_bytes=_TUF.MAX_METADATA_BYTES,
                label=numbered[ver],
            )
        except _TUF.TufReleaseError as exc:
            raise DeviceValidateError(str(exc), code="tuf_error") from exc
        updates.append(raw)
        expected_ver += 1
    return tuple(updates)


def bundle_host_release(release_dir: Path, *, host_id: str, out_bundle_path: Path | None = None) -> bytes:
    """Package ONLY TUF metadata + `targets/policy-tree.tar` + `targets/<host_id>.goal.json` into a deterministic tar.

    Guarantees per `change-process.md` §3.2 that sibling hosts' `.goal.json` files never leave the
    operator workstation when pushing a release to `host_id`.
    """
    host_id = _validate_host_id(host_id)
    _assert_not_symlink_dir(release_dir, label="release_dir")
    host_goal_rel = f"targets/{host_id}.goal.json"
    required_files: list[tuple[str, tuple[str, ...], int]] = [
        ("timestamp.json", ("timestamp.json",), _TUF.MAX_METADATA_BYTES),
        ("snapshot.json", ("snapshot.json",), _TUF.MAX_METADATA_BYTES),
        ("targets.json", ("targets.json",), _TUF.MAX_METADATA_BYTES),
        ("targets/policy-tree.tar", ("targets", "policy-tree.tar"), MAX_POLICY_TAR_TOTAL_BYTES),
        (host_goal_rel, ("targets", f"{host_id}.goal.json"), MAX_GOAL_FILE_BYTES),
    ]
    # Include optional root.json and numbered <N>.root.json rotation metadata if present.
    optional_roots: list[str] = []
    for name in sorted(os.listdir(os.fspath(release_dir))):
        if name == "root.json" or ROOT_UPDATE_NAME_RE.match(name):
            optional_roots.append(name)
    if len(optional_roots) > MAX_ROOT_ROTATION_STEPS + 1:
        raise DeviceValidateError("REFUSED: too many root metadata files in release_dir", code="tuf_error")

    entries: list[tuple[str, bytes]] = []
    for rname in optional_roots:
        try:
            raw = _TUF.read_file_in_dir_nofollow(release_dir, (rname,), max_bytes=_TUF.MAX_METADATA_BYTES, label=rname)
        except _TUF.TufReleaseError as exc:
            raise DeviceValidateError(str(exc), code="io_error") from exc
        entries.append((rname, raw))
    for arcname, parts, cap in required_files:
        try:
            raw = _TUF.read_file_in_dir_nofollow(release_dir, parts, max_bytes=cap, label=arcname)
        except _TUF.TufReleaseError as exc:
            raise DeviceValidateError(str(exc), code="io_error") from exc
        entries.append((arcname, raw))

    entries.sort(key=lambda item: item[0])
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.USTAR_FORMAT) as tf:
        for arcname, data in entries:
            info = tarfile.TarInfo(name=arcname)
            info.type = tarfile.REGTYPE
            info.mode = 0o644
            info.uid = 0
            info.gid = 0
            info.uname = ""
            info.gname = ""
            info.mtime = 0
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
    bundle_bytes = buf.getvalue()
    if len(bundle_bytes) > MAX_BUNDLE_BYTES:
        raise DeviceValidateError(f"REFUSED: host bundle exceeds {MAX_BUNDLE_BYTES} bytes", code="io_error")
    if out_bundle_path is not None:
        _atomic_write_file_strict(out_bundle_path, bundle_bytes, mode=0o600)
    return bundle_bytes


def _unpack_host_bundle_safely(bundle_bytes: bytes, *, host_id: str, dest_dir: Path) -> None:
    """Safely unpack a per-host release bundle into fresh `dest_dir`, accepting ONLY allowed paths for `host_id`."""
    if not bundle_bytes or len(bundle_bytes) > MAX_BUNDLE_BYTES:
        raise DeviceValidateError(
            f"REFUSED: host bundle size invalid ({len(bundle_bytes)} bytes)",
            code="tar_unsafe",
        )
    allowed_exact = {
        "root.json",
        "timestamp.json",
        "snapshot.json",
        "targets.json",
        "targets/policy-tree.tar",
        f"targets/{host_id}.goal.json",
    }
    _ensure_private_dir(dest_dir, mode=0o700)
    _ensure_private_dir(dest_dir / "targets", mode=0o700)
    seen: set[str] = set()
    member_count = 0
    total_bytes = 0
    try:
        tf = tarfile.open(fileobj=io.BytesIO(bundle_bytes), mode="r:")
    except (tarfile.TarError, OSError, EOFError) as exc:
        raise DeviceValidateError(f"REFUSED: invalid host bundle archive: {exc}", code="tar_unsafe") from exc
    with tf:
        for info in tf.getmembers():
            member_count += 1
            if member_count > MAX_BUNDLE_MEMBERS:
                raise DeviceValidateError(f"REFUSED: host bundle exceeds {MAX_BUNDLE_MEMBERS} members", code="tar_unsafe")
            if info.type != tarfile.REGTYPE or info.linkname or (info.mode & 0o7000):
                raise DeviceValidateError(f"REFUSED: forbidden entry {info.name!r} in host bundle", code="tar_unsafe")
            name = info.name
            if "\x00" in name or name.startswith("/") or "\\" in name:
                raise DeviceValidateError(f"REFUSED: unsafe entry name {name!r} in host bundle", code="tar_unsafe")
            if name not in allowed_exact and not ROOT_UPDATE_NAME_RE.match(name):
                raise DeviceValidateError(
                    f"REFUSED: unexpected entry {name!r} in host bundle for {host_id!r}",
                    code="tar_unsafe",
                )
            if name in seen:
                raise DeviceValidateError(f"REFUSED: duplicate entry {name!r} in host bundle", code="tar_unsafe")
            seen.add(name)
            if info.size < 0 or info.size > MAX_POLICY_TAR_TOTAL_BYTES:
                raise DeviceValidateError(f"REFUSED: oversized entry {name!r} in host bundle", code="tar_unsafe")
            total_bytes += info.size
            if total_bytes > MAX_BUNDLE_BYTES:
                raise DeviceValidateError("REFUSED: host bundle uncompressed total exceeds cap", code="tar_unsafe")
            fh = tf.extractfile(info)
            if fh is None:
                raise DeviceValidateError(f"REFUSED: unreadable entry {name!r} in host bundle", code="tar_unsafe")
            data = fh.read(info.size + 1)
            if len(data) != info.size:
                raise DeviceValidateError(f"REFUSED: truncated entry {name!r} in host bundle", code="tar_unsafe")
            out_path = dest_dir / Path(*name.split("/"))
            _atomic_write_file_strict(out_path, data, mode=0o600)


# ---------------------------------------------------------------------------
# Active generation integrity check, rejection logging, & apply/verify/status
# ---------------------------------------------------------------------------


def _record_rejection(state_dir: Path, *, err: DeviceValidateError, now: datetime.datetime) -> str | None:
    """Persist a bounded sanitized rejection record under `<state_dir>/rejects/` without mutating active state."""
    rejects_dir = state_dir / "rejects"
    try:
        _ensure_private_dir(rejects_dir, mode=0o700)
        ts_slug = now.strftime("%Y%m%dT%H%M%SZ")
        fname = f"reject-{ts_slug}-{secrets.token_hex(4)}.json"
        rec = {
            "schema_version": 1,
            "rejected_at": _TUF.format_utc_timestamp(now),
            "code": err.code,
            "message": str(err)[:1024],
        }
        _atomic_write_file_strict(rejects_dir / fname, _TUF.jcs_bytes(rec), mode=0o600)
        # Bound retained reject files so repeated bad pushes cannot exhaust inodes.
        existing = sorted(
            n for n in os.listdir(os.fspath(rejects_dir)) if n.startswith("reject-") and n.endswith(".json")
        )
        for old_name in existing[:-MAX_REJECT_FILES]:
            try:
                os.unlink(os.fspath(rejects_dir / old_name))
            except OSError:
                pass
        return str(rejects_dir / fname)
    except Exception:
        return None


def _load_device_config(state_dir: Path) -> DeviceConfig:
    try:
        raw = _TUF.read_file_in_dir_nofollow(state_dir, ("device-config.json",), max_bytes=65536, label="device-config.json")
    except _TUF.TufReleaseError as exc:
        raise DeviceValidateError(str(exc), code="integrity_error") from exc
    return DeviceConfig.from_bytes(raw)


def _load_trusted_root_bytes(state_dir: Path) -> bytes:
    try:
        return _TUF.read_file_in_dir_nofollow(
            state_dir,
            ("trusted-root.json",),
            max_bytes=_TUF.MAX_METADATA_BYTES,
            label="trusted-root.json",
        )
    except _TUF.TufReleaseError as exc:
        raise DeviceValidateError(str(exc), code="integrity_error") from exc


def _resolve_current_gen_name(state_dir: Path) -> str | None:
    current_link = state_dir / "current"
    if not os.path.lexists(os.fspath(current_link)):
        return None
    try:
        st = os.lstat(os.fspath(current_link))
    except OSError as exc:
        raise DeviceValidateError(f"REFUSED: cannot stat current symlink: {exc}", code="integrity_error") from exc
    if not stat.S_ISLNK(st.st_mode):
        raise DeviceValidateError("REFUSED: state_dir/current must be a symlink", code="integrity_error")
    target = os.readlink(os.fspath(current_link))
    m = GEN_LINK_RE.match(target)
    if not m:
        raise DeviceValidateError(
            f"REFUSED: state_dir/current symlink target {target!r} escapes gen/",
            code="integrity_error",
        )
    return m.group(1)


def verify_current_generation(
    state_dir: Path,
    *,
    config: DeviceConfig | None = None,
    hwm: Any | None = None,
    require_hwm_match: bool = True,
) -> tuple[str, GenerationMeta, dict[str, Any], bytes, bytes] | None:
    """Verify active `current` generation on disk (`goal.json`, `policy-tree.tar`, `policy/`, and projection).

    Returns `(gen_name, meta, goal_doc, goal_bytes, projection_bytes)` or `None` if no generation is active yet.
    """
    cfg = config or _load_device_config(state_dir)
    gen_name = _resolve_current_gen_name(state_dir)
    if gen_name is None:
        return None
    gen_dir = state_dir / "gen" / gen_name
    _assert_not_symlink_dir(state_dir / "gen", label="gen")
    _assert_not_symlink_dir(gen_dir, label=f"generation {gen_name}")

    try:
        meta_raw = _TUF.read_file_in_dir_nofollow(gen_dir, ("release-meta.json",), max_bytes=262144, label="release-meta.json")
        goal_bytes = _TUF.read_file_in_dir_nofollow(gen_dir, ("goal.json",), max_bytes=MAX_GOAL_FILE_BYTES, label="goal.json")
        tar_bytes = _TUF.read_file_in_dir_nofollow(
            gen_dir,
            ("policy-tree.tar",),
            max_bytes=MAX_POLICY_TAR_TOTAL_BYTES,
            label="policy-tree.tar",
        )
    except _TUF.TufReleaseError as exc:
        raise DeviceValidateError(str(exc), code="integrity_error") from exc

    meta = GenerationMeta.from_bytes(meta_raw)
    expected_gen_name = f"{meta.release_version}-{meta.targets_sha256[:16]}"
    if gen_name != expected_gen_name:
        raise DeviceValidateError(
            f"REFUSED: current generation name {gen_name!r} != release-meta identity {expected_gen_name!r}",
            code="integrity_error",
        )
    if meta.host_id != cfg.host_id or not hmac.compare_digest(meta.host_key, cfg.host_key):
        raise DeviceValidateError("REFUSED: current generation host identity mismatches device-config.json", code="integrity_error")
    if not hmac.compare_digest(_TUF.sha256_hex(goal_bytes), meta.goal_sha256):
        raise DeviceValidateError("REFUSED: current generation goal.json SHA-256 drift", code="integrity_error")
    if not hmac.compare_digest(_TUF.sha256_hex(tar_bytes), meta.policy_tar_sha256):
        raise DeviceValidateError("REFUSED: current generation policy-tree.tar SHA-256 drift", code="integrity_error")
    if require_hwm_match and hwm is not None:
        if meta.release_version != hwm.targets_version or not hmac.compare_digest(meta.targets_sha256, hwm.targets_sha256):
            raise DeviceValidateError(
                f"REFUSED: current generation v{meta.release_version} mismatches durable HWM v{hwm.targets_version}",
                code="integrity_error",
            )

    goal_doc, projection_bytes = validate_device_goal_file(
        goal_bytes,
        expected_host_key=cfg.host_key,
        policy_tar_bytes=tar_bytes,
        max_schema_version=cfg.max_schema_version,
        expected_supervisor=cfg.expected_supervisor,
    )
    if not hmac.compare_digest(_TUF.sha256_hex(projection_bytes), meta.projection_sha256):
        raise DeviceValidateError("REFUSED: re-projected host_specific.json SHA-256 mismatches release-meta.json", code="integrity_error")

    verify_extracted_policy_tree(gen_dir / "policy", tar_bytes)
    return gen_name, meta, goal_doc, goal_bytes, projection_bytes


def verify_and_apply_release(
    state_dir: Path,
    *,
    release_source: Path | bytes,
    is_bundle: bool = False,
    dry_run: bool = False,
    projection_out: Path | None = None,
    policy_symlink: Path | None = None,
    revoked_versions: Sequence[int] = (),
    lock_timeout: float = 30.0,
    record_rejects: bool = True,
    now: datetime.datetime | None = None,
) -> dict[str, Any]:
    """Verify a signed TUF release (directory or per-host bundle) and atomically apply it to `<state_dir>`."""
    current_time = now or datetime.datetime.now(datetime.timezone.utc)
    _assert_not_symlink_dir(state_dir, label="state_dir")

    with _acquire_state_lock(state_dir, nonblocking=False, timeout_seconds=lock_timeout):
        try:
            cfg = _load_device_config(state_dir)
            trusted_root_bytes = _load_trusted_root_bytes(state_dir)
            hwm_path = state_dir / "hwm.json"
            try:
                prev_hwm = _TUF.load_high_water_mark(hwm_path)
            except _TUF.TufReleaseError as exc:
                raise DeviceValidateError(str(exc), code="integrity_error") from exc

            # Check existing active generation (allow hwm ahead of current only for crash-recovery of exact same release).
            current_state = verify_current_generation(
                state_dir,
                config=cfg,
                hwm=prev_hwm,
                require_hwm_match=False,
            )
            prior_meta = current_state[1] if current_state is not None else None
            prior_goal_doc = current_state[2] if current_state is not None else None

            # Parse persisted root version (without pre-rejecting an expired local root so TUF §5.3
            # N->N+1 rotation via `<N>.root.json` can recover an expired local root; `verify_tuf_release`
            # enforces full signatures on the entire chain and expiry on the final root!).
            try:
                _r_signed, _r_sigs, cur_root = _TUF._parse_root_structure(trusted_root_bytes, label="trusted-root.json")
            except _TUF.TufReleaseError as exc:
                raise DeviceValidateError(str(exc), code="tuf_error") from exc

            with tempfile.TemporaryDirectory(prefix="tendcf-apply-") as tmp_root:
                tmp_dir = Path(tmp_root)
                os.chmod(os.fspath(tmp_dir), 0o700)
                if is_bundle:
                    if isinstance(release_source, bytes):
                        bundle_bytes = release_source
                    else:
                        try:
                            bundle_bytes = _TUF.read_regular_file_nofollow(
                                release_source,
                                max_bytes=MAX_BUNDLE_BYTES,
                                label="host release bundle",
                            )
                        except _TUF.TufReleaseError as exc:
                            raise DeviceValidateError(str(exc), code="io_error") from exc
                    release_dir = tmp_dir / "bundle"
                    _unpack_host_bundle_safely(bundle_bytes, host_id=cfg.host_id, dest_dir=release_dir)
                else:
                    if not isinstance(release_source, Path):
                        raise DeviceValidateError("REFUSED: directory release_source must be a Path", code="usage_error", exit_code=EXIT_USAGE)
                    release_dir = release_source
                    _assert_not_symlink_dir(release_dir, label="release_dir")

                root_updates = _discover_root_updates(release_dir, current_root_version=cur_root.version)
                try:
                    ts_bytes = _TUF.read_file_in_dir_nofollow(
                        release_dir, ("timestamp.json",), max_bytes=_TUF.MAX_METADATA_BYTES, label="timestamp.json"
                    )
                    snap_bytes = _TUF.read_file_in_dir_nofollow(
                        release_dir, ("snapshot.json",), max_bytes=_TUF.MAX_METADATA_BYTES, label="snapshot.json"
                    )
                    tgt_bytes = _TUF.read_file_in_dir_nofollow(
                        release_dir, ("targets.json",), max_bytes=_TUF.MAX_METADATA_BYTES, label="targets.json"
                    )
                except _TUF.TufReleaseError as exc:
                    raise DeviceValidateError(str(exc), code="tuf_error") from exc

                policy_target_path = "targets/policy-tree.tar"
                host_goal_target_path = f"targets/{cfg.host_id}.goal.json"
                try:
                    verified = _TUF.verify_tuf_release(
                        trusted_root_bytes=trusted_root_bytes,
                        timestamp_bytes=ts_bytes,
                        snapshot_bytes=snap_bytes,
                        targets_bytes=tgt_bytes,
                        release_dir=release_dir,
                        target_paths=(policy_target_path, host_goal_target_path),
                        root_updates=root_updates,
                        high_water_mark=prev_hwm,
                        revoked_versions=revoked_versions,
                        require_advance=False,
                        return_target_bytes=True,
                        now=current_time,
                    )
                except _TUF.TufReleaseError as exc:
                    raise DeviceValidateError(str(exc), code="tuf_error") from exc

                policy_tar_bytes = verified.target_bytes[policy_target_path]
                goal_bytes = verified.target_bytes[host_goal_target_path]

                # Validate policy-tree.tar structure BEFORE mutating anything (also runs on --dry-run!).
                _parse_and_validate_policy_tar_bytes(policy_tar_bytes)

                # Validate canonical goal file & compute N-series verified projection.
                goal_doc, projection_bytes = validate_device_goal_file(
                    goal_bytes,
                    expected_host_key=cfg.host_key,
                    policy_tar_bytes=policy_tar_bytes,
                    max_schema_version=cfg.max_schema_version,
                    expected_supervisor=cfg.expected_supervisor,
                    prior_goal_doc=prior_goal_doc,
                )

                goal_sha = _TUF.sha256_hex(goal_bytes)
                policy_sha = _TUF.sha256_hex(policy_tar_bytes)
                proj_sha = _TUF.sha256_hex(projection_bytes)
                tgt_sha = verified.targets.sha256
                rel_ver = verified.targets.version
                gen_name = f"{rel_ver}-{tgt_sha[:16]}"
                root_rotated = verified.root.version > cur_root.version

                same_release_as_hwm = (
                    prev_hwm is not None
                    and rel_ver == prev_hwm.targets_version
                    and hmac.compare_digest(tgt_sha, prev_hwm.targets_sha256)
                )
                current_already_matches = (
                    prior_meta is not None
                    and prior_meta.release_version == rel_ver
                    and hmac.compare_digest(prior_meta.targets_sha256, tgt_sha)
                )
                goal_changed = prior_meta is None or not hmac.compare_digest(prior_meta.goal_sha256, goal_sha)
                policy_changed = prior_meta is None or not hmac.compare_digest(prior_meta.policy_tar_sha256, policy_sha)
                projection_changed = prior_meta is None or not hmac.compare_digest(prior_meta.projection_sha256, proj_sha)
                host_changed = goal_changed or policy_changed or projection_changed

                result_base: dict[str, Any] = {
                    "host_id": cfg.host_id,
                    "host_key": cfg.host_key,
                    "old_version": prev_hwm.targets_version if prev_hwm is not None else None,
                    "new_version": rel_ver,
                    "root_version": verified.root.version,
                    "root_rotated": root_rotated,
                    "timestamp_version": verified.timestamp_version,
                    "snapshot_version": verified.snapshot_version,
                    "targets_sha256": tgt_sha,
                    "goal_sha256": goal_sha,
                    "policy_tar_sha256": policy_sha,
                    "projection_sha256": proj_sha,
                    "goal_changed": goal_changed,
                    "policy_changed": policy_changed,
                    "projection_changed": projection_changed,
                    "host_changed": host_changed,
                    "generation": gen_name,
                }

                if dry_run:
                    return {**result_base, "status": "dry_run", "would_change": (not current_already_matches) or root_rotated}

                # Idempotent re-push / timestamp-only refresh when active generation already matches.
                if same_release_as_hwm and current_already_matches:
                    if root_rotated:
                        _atomic_write_file_strict(state_dir / "trusted-root.json", verified.root.raw_bytes, mode=0o600)
                    hwm_changed = prev_hwm != verified.next_high_water_mark
                    if hwm_changed:
                        try:
                            _TUF.save_high_water_mark(
                                hwm_path,
                                verified.next_high_water_mark,
                                expected_previous=prev_hwm,
                                require_expected_match=True,
                            )
                        except _TUF.TufReleaseError as exc:
                            raise DeviceValidateError(str(exc), code="tuf_error") from exc
                    if projection_out is not None:
                        _atomic_write_file_strict(projection_out, projection_bytes, mode=0o600)
                    if policy_symlink is not None:
                        _atomic_replace_symlink(policy_symlink, str(state_dir / "current-policy"))
                    return {**result_base, "status": "refreshed" if (hwm_changed or root_rotated) else "unchanged"}

                # Stage new immutable generation directory inside `<state_dir>/gen/`.
                gen_root = state_dir / "gen"
                _ensure_private_dir(gen_root, mode=0o700)
                final_gen_dir = gen_root / gen_name
                if not final_gen_dir.exists():
                    stage_dir = gen_root / f".tmp-{gen_name}-{os.getpid()}-{secrets.token_hex(6)}"
                    _ensure_private_dir(stage_dir, mode=0o700)
                    try:
                        _atomic_write_file_strict(stage_dir / "goal.json", goal_bytes, mode=0o600)
                        _atomic_write_file_strict(stage_dir / "policy-tree.tar", policy_tar_bytes, mode=0o600)
                        extract_verified_policy_tar_bytes(policy_tar_bytes, stage_dir / "policy")
                        gen_meta = GenerationMeta(
                            host_id=cfg.host_id,
                            host_key=cfg.host_key,
                            release_version=rel_ver,
                            root_version=verified.root.version,
                            timestamp_version=verified.timestamp_version,
                            snapshot_version=verified.snapshot_version,
                            targets_sha256=tgt_sha,
                            goal_sha256=goal_sha,
                            policy_tar_sha256=policy_sha,
                            projection_sha256=proj_sha,
                            schema_version=int(goal_doc["schema_version"]),
                            applied_at=_TUF.format_utc_timestamp(current_time),
                            custom=verified.targets.custom,
                        )
                        _atomic_write_file_strict(
                            stage_dir / "release-meta.json",
                            _TUF.jcs_bytes(gen_meta.to_dict()),
                            mode=0o600,
                        )
                        _fsync_dir(stage_dir)
                        os.replace(os.fspath(stage_dir), os.fspath(final_gen_dir))
                        _fsync_dir(gen_root)
                    except BaseException:
                        shutil.rmtree(os.fspath(stage_dir), ignore_errors=True)
                        raise
                else:
                    # Existing generation dir from an earlier interrupted promote: verify its bytes before reusing!
                    verify_extracted_policy_tree(final_gen_dir / "policy", policy_tar_bytes)
                    existing_goal = _TUF.read_file_in_dir_nofollow(
                        final_gen_dir, ("goal.json",), max_bytes=MAX_GOAL_FILE_BYTES, label="staged goal.json"
                    )
                    if not hmac.compare_digest(existing_goal, goal_bytes):
                        raise DeviceValidateError(
                            f"REFUSED: existing generation {gen_name} goal.json mismatches verified release",
                            code="integrity_error",
                        )

                # Crash-safe commit order:
                #   1) rotated trusted-root.json (if root rotated)
                #   2) durable hwm.json (monotonic rollback guard committed BEFORE exposing new current)
                #   3) atomic current + current-policy symlink swaps
                #   4) atomic host_specific.json + optional policy_symlink publication
                if root_rotated:
                    _atomic_write_file_strict(state_dir / "trusted-root.json", verified.root.raw_bytes, mode=0o600)
                if prev_hwm != verified.next_high_water_mark:
                    try:
                        _TUF.save_high_water_mark(
                            hwm_path,
                            verified.next_high_water_mark,
                            expected_previous=prev_hwm,
                            require_expected_match=True,
                        )
                    except _TUF.TufReleaseError as exc:
                        raise DeviceValidateError(str(exc), code="tuf_error") from exc
                _atomic_replace_symlink(state_dir / "current", f"gen/{gen_name}")
                _atomic_replace_symlink(state_dir / "current-policy", f"gen/{gen_name}/policy")
                if projection_out is not None:
                    _atomic_write_file_strict(projection_out, projection_bytes, mode=0o600)
                if policy_symlink is not None:
                    _atomic_replace_symlink(policy_symlink, str(state_dir / "current-policy"))
                return {**result_base, "status": "applied"}
        except DeviceValidateError as err:
            if record_rejects and not dry_run and err.code not in ("lock_timeout", "usage_error"):
                _record_rejection(state_dir, err=err, now=current_time)
            raise


def get_device_status(state_dir: Path) -> dict[str, Any]:
    """Read-only status report including full integrity check of the active `current` generation."""
    _assert_not_symlink_dir(state_dir, label="state_dir")
    cfg = _load_device_config(state_dir)
    trusted_root_bytes = _load_trusted_root_bytes(state_dir)
    try:
        r_signed, r_sigs, root_ver = _TUF._parse_root_structure(trusted_root_bytes, label="trusted-root.json")
        _TUF.verify_role_signatures(
            "root",
            r_signed,
            r_sigs,
            keys=root_ver.keys,
            role_spec=root_ver.roles["root"],
            label="trusted-root.json",
        )
    except _TUF.TufReleaseError as exc:
        raise DeviceValidateError(str(exc), code="integrity_error") from exc
    hwm_path = state_dir / "hwm.json"
    try:
        hwm = _TUF.load_high_water_mark(hwm_path)
    except _TUF.TufReleaseError as exc:
        raise DeviceValidateError(str(exc), code="integrity_error") from exc
    current = verify_current_generation(state_dir, config=cfg, hwm=hwm, require_hwm_match=True)
    return {
        "status": "ok",
        "state_dir": str(state_dir),
        "host_id": cfg.host_id,
        "host_key": cfg.host_key,
        "max_schema_version": cfg.max_schema_version,
        "expected_supervisor": cfg.expected_supervisor,
        "root_version": root_ver.version,
        "root_sha256": root_ver.sha256,
        "high_water_mark": hwm.to_dict() if hwm is not None else None,
        "current_generation": current[0] if current is not None else None,
        "current_meta": current[1].to_dict() if current is not None else None,
        "integrity_verified": True,
    }


# ---------------------------------------------------------------------------
# Convergence wrapper (`run`) with non-blocking lock & process-group deadline
# ---------------------------------------------------------------------------


def _terminate_process_group(pgid: int, proc: subprocess.Popen[Any]) -> None:
    """Signal child process group with SIGINT -> SIGTERM (1s) -> SIGKILL (5s) and reap."""
    for sig, wait_s in ((signal.SIGINT, 1.0), (signal.SIGTERM, 5.0), (signal.SIGKILL, 5.0)):
        try:
            os.killpg(pgid, sig)
        except ProcessLookupError:
            break
        except OSError:
            pass
        try:
            proc.wait(timeout=wait_s)
            return
        except subprocess.TimeoutExpired:
            continue
    try:
        proc.wait(timeout=5.0)
    except subprocess.TimeoutExpired:
        pass


def run_converge(
    state_dir: Path,
    *,
    projection_out: Path,
    command: Sequence[str],
    policy_symlink: Path | None = None,
    timeout_seconds: float = 300.0,
) -> tuple[int, dict[str, Any]]:
    """Non-blocking `flock` convergence wrapper (`tendcf-validate-proposal-2026-11-03.md` §1).

    Re-verifies active `current` generation (including `policy/` tree byte-for-byte),
    re-projects `host_specific.json`, atomically publishes it (`0600`), and runs
    `command` in its own process group with signal forwarding and bounded deadline.
    """
    if not command:
        raise DeviceValidateError("REFUSED: run requires a child command after '--'", code="usage_error", exit_code=EXIT_USAGE)
    if timeout_seconds <= 0:
        raise DeviceValidateError("REFUSED: --timeout must be > 0", code="usage_error", exit_code=EXIT_USAGE)

    _assert_not_symlink_dir(state_dir, label="state_dir")
    with _acquire_state_lock(state_dir, nonblocking=True) as locked:
        if not locked:
            return EXIT_OK, {"status": "locked_skip", "reason": "state lock held by another run or apply"}
        cfg = _load_device_config(state_dir)
        try:
            hwm = _TUF.load_high_water_mark(state_dir / "hwm.json")
        except _TUF.TufReleaseError as exc:
            raise DeviceValidateError(str(exc), code="integrity_error") from exc
        current = verify_current_generation(state_dir, config=cfg, hwm=hwm, require_hwm_match=True)
        if current is None:
            raise DeviceValidateError("REFUSED: no active verified generation in state_dir/current", code="integrity_error")
        gen_name, meta, _goal_doc, _goal_bytes, projection_bytes = current
        _atomic_write_file_strict(projection_out, projection_bytes, mode=0o600)
        if policy_symlink is not None:
            _atomic_replace_symlink(policy_symlink, str(state_dir / "current-policy"))

        proc = subprocess.Popen(
            list(command),
            start_new_session=True,
            close_fds=True,
        )
        child_pgid = proc.pid
        received_signal: list[int] = []

        def _forward_sig(signum: int, _frame: Any) -> None:
            received_signal.append(signum)
            try:
                os.killpg(child_pgid, signum)
            except OSError:
                pass

        prev_int = signal.getsignal(signal.SIGINT)
        prev_term = signal.getsignal(signal.SIGTERM)
        signal.signal(signal.SIGINT, _forward_sig)
        signal.signal(signal.SIGTERM, _forward_sig)
        timed_out = False
        try:
            try:
                rc = proc.wait(timeout=timeout_seconds)
            except subprocess.TimeoutExpired:
                timed_out = True
                _terminate_process_group(child_pgid, proc)
                rc = EXIT_TIMEOUT
        finally:
            signal.signal(signal.SIGINT, prev_int)
            signal.signal(signal.SIGTERM, prev_term)

        report = {
            "status": "timeout" if timed_out else ("ok" if rc == 0 else "child_failed"),
            "complete": (not timed_out) and (not received_signal),
            "exit_code": rc,
            "generation": gen_name,
            "release_version": meta.release_version,
            "projection_sha256": meta.projection_sha256,
            "signals_forwarded": received_signal,
        }
        return rc, report


# ---------------------------------------------------------------------------
# Operator push-only helper (`push`)
# ---------------------------------------------------------------------------


def push_release_to_host(
    release_dir: Path,
    *,
    host_id: str,
    transport_cmd: Sequence[str],
    timeout_seconds: float = 120.0,
) -> tuple[int, str, str]:
    """Bundle ONLY `host_id`'s release subset and stream it on stdin to `transport_cmd` (e.g. `ssh ... apply --bundle -`)."""
    if not transport_cmd:
        raise DeviceValidateError("REFUSED: push requires a transport command after '--'", code="usage_error", exit_code=EXIT_USAGE)
    bundle_bytes = bundle_host_release(release_dir, host_id=host_id)
    try:
        proc = subprocess.run(
            list(transport_cmd),
            input=bundle_bytes,
            capture_output=True,
            timeout=timeout_seconds,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise DeviceValidateError(
            f"REFUSED: push transport timed out after {timeout_seconds:.1f}s",
            code="timeout",
            exit_code=EXIT_TIMEOUT,
        ) from exc
    return proc.returncode, proc.stdout.decode("utf-8", errors="replace"), proc.stderr.decode("utf-8", errors="replace")


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def _parse_revoked_versions(raw: str | None) -> tuple[int, ...]:
    if not raw:
        return ()
    out: list[int] = []
    for part in raw.split(","):
        s = part.strip()
        if not s:
            continue
        if not s.isdigit() or int(s) < 1:
            raise DeviceValidateError(f"REFUSED: invalid revoked version {s!r}", code="usage_error", exit_code=EXIT_USAGE)
        out.append(int(s))
    return tuple(out)


def _parse_now(raw: str | None) -> datetime.datetime | None:
    if raw is None:
        return None
    try:
        return _TUF.parse_utc_timestamp(raw, label="--now")
    except _TUF.TufReleaseError as exc:
        raise DeviceValidateError(str(exc), code="usage_error", exit_code=EXIT_USAGE) from exc


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="tendcf-validate",
        description="Pure-stdlib on-device TUF release validator and push-apply engine (Step 6f).",
    )
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_init = sub.add_parser("init", help="Bootstrap device state directory with verified root.json and host identity")
    p_init.add_argument("--state-dir", type=Path, required=True)
    p_init.add_argument("--bootstrap-root", type=Path, required=True)
    p_init.add_argument("--host-id", required=True)
    p_init.add_argument("--host-key", required=True)
    p_init.add_argument("--max-schema-version", type=int, default=SUPPORTED_GOAL_SCHEMA_VERSION)
    p_init.add_argument("--expected-supervisor", choices=sorted(ALLOWED_SUPERVISORS), default=None)
    p_init.add_argument("--now", default=None)

    for cname, chelp in (
        ("verify", "Read-only TUF + goal-file + policy-tree verification (no state mutations)"),
        ("apply", "Verify and atomically apply a signed release directory or per-host bundle"),
    ):
        p = sub.add_parser(cname, help=chelp)
        p.add_argument("--state-dir", type=Path, required=True)
        src = p.add_mutually_exclusive_group(required=True)
        src.add_argument("--release-dir", type=Path)
        src.add_argument("--bundle", help="Path to per-host bundle tar, or '-' to read from stdin")
        p.add_argument("--projection-out", type=Path, default=None)
        p.add_argument("--policy-symlink", type=Path, default=None)
        p.add_argument("--revoked-versions", default=None, help="Comma-separated revoked release versions")
        p.add_argument("--lock-timeout", type=float, default=30.0)
        p.add_argument("--now", default=None)
        if cname == "apply":
            p.add_argument("--dry-run", action="store_true")

    p_run = sub.add_parser("run", help="Non-blocking convergence wrapper: re-verify current, re-project, run cf-agent")
    p_run.add_argument("--state-dir", type=Path, required=True)
    p_run.add_argument("--projection-out", type=Path, required=True)
    p_run.add_argument("--policy-symlink", type=Path, default=None)
    p_run.add_argument("--timeout", type=float, default=300.0)
    p_run.add_argument("command", nargs=argparse.REMAINDER)

    p_status = sub.add_parser("status", help="Inspect current device state and verify active generation integrity")
    p_status.add_argument("--state-dir", type=Path, required=True)

    p_bundle = sub.add_parser("bundle-host", help="Package a per-host scoped release bundle (no sibling hosts)")
    p_bundle.add_argument("--release-dir", type=Path, required=True)
    p_bundle.add_argument("--host-id", required=True)
    p_bundle.add_argument("--out", type=Path, required=True)

    p_push = sub.add_parser("push", help="Bundle a single host's release subset and stream to a transport command")
    p_push.add_argument("--release-dir", type=Path, required=True)
    p_push.add_argument("--host-id", required=True)
    p_push.add_argument("--timeout", type=float, default=120.0)
    p_push.add_argument("transport", nargs=argparse.REMAINDER)

    args = parser.parse_args(list(argv) if argv is not None else None)
    try:
        if args.cmd == "init":
            try:
                root_bytes = _TUF.read_regular_file_nofollow(
                    args.bootstrap_root, max_bytes=_TUF.MAX_METADATA_BYTES, label="bootstrap root.json"
                )
            except _TUF.TufReleaseError as exc:
                raise DeviceValidateError(str(exc), code="io_error") from exc
            rep = init_device_state(
                args.state_dir,
                bootstrap_root_bytes=root_bytes,
                host_id=args.host_id,
                host_key=args.host_key,
                max_schema_version=args.max_schema_version,
                expected_supervisor=args.expected_supervisor,
                now=_parse_now(args.now),
            )
            print(json.dumps(rep, sort_keys=True))
            return EXIT_OK

        if args.cmd in ("verify", "apply"):
            is_dry = True if args.cmd == "verify" else bool(args.dry_run)
            if args.bundle is not None:
                if args.bundle == "-":
                    raw_bundle = sys.stdin.buffer.read(MAX_BUNDLE_BYTES + 1)
                    if len(raw_bundle) > MAX_BUNDLE_BYTES:
                        raise DeviceValidateError("REFUSED: stdin host bundle exceeds size cap", code="tar_unsafe")
                    source: Path | bytes = raw_bundle
                else:
                    source = Path(args.bundle)
                is_bundle = True
            else:
                source = args.release_dir
                is_bundle = False
            rep = verify_and_apply_release(
                args.state_dir,
                release_source=source,
                is_bundle=is_bundle,
                dry_run=is_dry,
                projection_out=args.projection_out,
                policy_symlink=args.policy_symlink,
                revoked_versions=_parse_revoked_versions(args.revoked_versions),
                lock_timeout=args.lock_timeout,
                record_rejects=(args.cmd == "apply" and not is_dry),
                now=_parse_now(args.now),
            )
            print(json.dumps(rep, sort_keys=True))
            return EXIT_OK

        if args.cmd == "run":
            cmd = list(args.command)
            if cmd and cmd[0] == "--":
                cmd = cmd[1:]
            rc, rep = run_converge(
                args.state_dir,
                projection_out=args.projection_out,
                command=cmd,
                policy_symlink=args.policy_symlink,
                timeout_seconds=args.timeout,
            )
            print(json.dumps(rep, sort_keys=True), file=sys.stderr)
            return rc

        if args.cmd == "status":
            rep = get_device_status(args.state_dir)
            print(json.dumps(rep, sort_keys=True))
            return EXIT_OK

        if args.cmd == "bundle-host":
            b_bytes = bundle_host_release(args.release_dir, host_id=args.host_id, out_bundle_path=args.out)
            print(
                json.dumps(
                    {
                        "status": "bundled",
                        "host_id": args.host_id,
                        "out": str(args.out),
                        "length": len(b_bytes),
                        "sha256": _TUF.sha256_hex(b_bytes),
                    },
                    sort_keys=True,
                )
            )
            return EXIT_OK

        if args.cmd == "push":
            transport = list(args.transport)
            if transport and transport[0] == "--":
                transport = transport[1:]
            rc, out_s, err_s = push_release_to_host(
                args.release_dir,
                host_id=args.host_id,
                transport_cmd=transport,
                timeout_seconds=args.timeout,
            )
            if out_s:
                sys.stdout.write(out_s)
            if err_s:
                sys.stderr.write(err_s)
            return rc

        raise DeviceValidateError(f"REFUSED: unknown subcommand {args.cmd!r}", code="usage_error", exit_code=EXIT_USAGE)
    except DeviceValidateError as exc:
        print(json.dumps({"status": "refused", "code": exc.code, "error": str(exc)}, sort_keys=True), file=sys.stderr)
        return exc.exit_code


if __name__ == "__main__":
    raise SystemExit(main())
