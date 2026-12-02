#!/usr/bin/env -S python3 -I -S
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
  1. `init`: bootstrap `<state_dir>` (`0700`, owner-checked) with a verified TUF
     `trusted-root.json` (`0600`), `roots/<ver>.root.json`, and `device-config.json`
     (`host_id`, `host_key`, `max_schema_version <= 9`, optional `expected_supervisor`).
  2. `verify` / `apply`: unpack any unsigned per-host bundle BEFORE taking the lock;
     verify signed TUF release directories/bundles against persisted `trusted-root.json`
     + `roots/` and durable `hwm.json` (consecutive `N->N+1` root rotation with
     crash-safe commit order `roots/ -> hwm.json -> trusted-root.json`, freeze/expiry,
     rollback/equivocation, and revocation checks); enforce full pure-stdlib v9
     `goal-file.schema.json` contract + TC-11 cross-device `host_key` check +
     `schema_version` ceiling dispatch + §9.8 `policy-tree.tree.sha256` binding +
     Step 6 operator-tier consent gate + `projector.py` N-series projection; stream-parse
     and safely extract verified `policy-tree.tar` via depth-bounded `O_DIRECTORY | O_NOFOLLOW`
     dir-fds; persist signed `targets.json` inside each generation so `run`/`status`
     cryptographically re-authenticate `goal.json` and `policy-tree.tar` from
     `hwm.targets_sha256`; swap ONE single atomic generation symlink `<state_dir>/current`
     (deriving `<state_dir>/current/policy` from it so data and policy swap atomically).
  3. `run`: non-blocking `flock` convergence wrapper that re-verifies `current` from
     `hwm.json -> targets.json -> goal.json & policy-tree.tar -> policy/` (including
     dir modes, uid ownership, and `st_nlink == 1`), re-projects `host_specific.json`,
     and runs the child command in its own process group with pre-launch signal masking,
     `SIGINT`/`SIGTERM`/`SIGHUP`/`SIGQUIT` forwarding, and group-liveness-tracked
     `SIGINT -> SIGTERM -> SIGKILL` deadline termination.
  4. `status` / `bundle-host` / `push`: read-only verified status and per-host scoped
     push-only bundling/transport helpers (omitting sibling hosts' goal files).
"""

from __future__ import annotations

import argparse
import contextlib
import copy
import dataclasses
import datetime
import errno
import fcntl
import hashlib
import hmac
import importlib.util
import inspect
import io
import json
import math
import os
import re
import secrets
import select
import shutil
import signal
import stat
import subprocess
import sys
import tarfile
import tempfile
import threading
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
_AE = _load_sibling_tool("_tendcf_validate_approval", "approval_enforce.py")

SUPPORTED_GOAL_SCHEMA_VERSION = 9
MAX_GOAL_FILE_BYTES = 5 * 1024 * 1024
MAX_APPROVAL_RECORD_BYTES = 1024 * 1024
MAX_BUNDLE_BYTES = 128 * 1024 * 1024
MAX_BUNDLE_MEMBERS = 64
MAX_POLICY_TAR_MEMBERS = 4096
MAX_POLICY_TAR_TOTAL_BYTES = 64 * 1024 * 1024
MAX_POLICY_TAR_FILE_BYTES = 16 * 1024 * 1024
MAX_POLICY_TAR_DEPTH = 32
MAX_ROOT_ROTATION_STEPS = 64
MAX_ROOT_CHAIN_BYTES = 8 * 1024 * 1024
MAX_RETAINED_GENERATIONS = 2
MAX_REJECT_FILES = 64

HOST_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z")
ROOT_UPDATE_NAME_RE = re.compile(r"^([1-9][0-9]{0,9})\.root\.json\Z")
GEN_LINK_RE = re.compile(r"^gen/([1-9][0-9]{0,17}-[0-9a-f]{16})\Z")
GEN_DIR_NAME_RE = re.compile(r"^[1-9][0-9]{0,17}-[0-9a-f]{16}\Z")

# Exact v9 goal-file.schema.json + common.schema.json regexes
IDENTIFIER_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}\Z")
RELEASE_STAMP_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}\Z")
SERVICE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9@._-]{0,127}\Z")
RUN_AS_RE = re.compile(r"^[a-z_][a-z0-9_-]{0,31}\Z")
ENV_NAME_RE = re.compile(r"^[A-Z][A-Z0-9_]*\Z")
FORBIDDEN_CTRL_RE = re.compile(r"[\x00-\x1f\x7f\ufffe\uffff]")
# Exact parity with schema/goal-file.schema.json#/$defs/abs_path (rejects '.' and '..' components only, allows '/srv/cache.')
ABS_PATH_RE = re.compile(r"^(?:/|(?!.*/\.\.?(?:/|\Z))(?:/[^/]+)+)\Z")
SYSTEMD_CMD0_RE = re.compile(r'^/[^"\\$%\x00-\x1f\x7f\ufffe\uffff]*[^/"\\$%\x00-\x1f\x7f\ufffe\uffff]\Z')
SYSTEMD_ARG_RE = re.compile(r'^[^"\\$%\x00-\x1f\x7f\ufffe\uffff]+\Z')
SYSTEMD_WORKDIR_RE = re.compile(r"^(?:/|(?:(?:/[A-Za-z0-9._+@:-]+)+))\Z")
SYSTEMD_WANTED_BY_RE = re.compile(r"^[a-z][a-z0-9-]*\.target\Z")
INTERLOCK_CMD0_RE = re.compile(r"^/[A-Za-z0-9._+@:=,/-]+\Z")
INTERLOCK_ARG_RE = re.compile(r"^[A-Za-z0-9._+@:=,/-]+\Z")
DEFINES_CLASS_RE = re.compile(r"^[a-z][a-z0-9_]*\Z")
UNIT_WRITER_LAUNCHD_RE = re.compile(r"^[a-z][a-z0-9]*(?:\.[A-Za-z0-9][A-Za-z0-9_-]*)+(?:\.\*)?\Z")
UNIT_WRITER_SYSTEMD_RE = re.compile(
    r"^[A-Za-z0-9](?:[A-Za-z0-9._-]*@?\.(?:service|socket|timer|path)|[A-Za-z0-9._-]+[.-]\*)\Z"
)
UNIT_WRITER_RUNIT_RE = re.compile(r"^[a-z][a-z0-9]*(?:\.[A-Za-z0-9][A-Za-z0-9_-]*)+\.\*\Z")
UNIT_PACKAGE_ID_RE = re.compile(r"^[a-z0-9][a-z0-9+.-]+\Z")

ALLOWED_SUPERVISORS = frozenset({"launchd", "systemd", "runit", "nixos"})
ALLOWED_TIERS = frozenset({"operator", "managed", "consented"})
ALLOWED_COVERAGES = frozenset({"comprehensive", "not-yet-migrated", "deliberately-unmanaged"})
ALLOWED_STATE_KINDS = frozenset({"service", "interlock", "unit-writer", "unit-package"})
ALLOWED_LAUNCHD_DOMAINS = frozenset({"system", "user-gui", "user-background"})
ALLOWED_SYSTEMD_RESTARTS = frozenset({"no", "on-failure", "always"})
ALLOWED_WRITERS = frozenset({"cfengine", "mise", "nix-darwin", "tendcf-install", "homebrew", "apple", "third-party"})

EXIT_OK = 0
EXIT_REFUSED = 1
EXIT_USAGE = 2
EXIT_VERSION_ABOVE_CEILING = 3
EXIT_LOCK_TIMEOUT = 4
EXIT_TIMEOUT = 124


class DeviceValidateError(ValueError):
    """Fail-closed on-device TUF / goal-file / policy-tree / lock validation error."""

    def __init__(
        self,
        message: str,
        *,
        code: str = "validation_failed",
        exit_code: int = EXIT_REFUSED,
        details: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(message)
        self.code = code
        self.exit_code = exit_code
        self.details: dict[str, Any] | None = details


@dataclasses.dataclass(frozen=True)
class DeviceConfig:
    host_id: str
    host_key: str
    max_schema_version: int
    expected_supervisor: str | None
    created_at: str
    bootstrap_owner_keys: tuple[str, ...] = ()
    rollback_anchor_path: str | None = None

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
        if self.bootstrap_owner_keys:
            out["bootstrap_owner_keys"] = list(self.bootstrap_owner_keys)
        if self.rollback_anchor_path is not None:
            out["rollback_anchor_path"] = self.rollback_anchor_path
        return out

    @classmethod
    def from_bytes(cls, raw: bytes) -> "DeviceConfig":
        try:
            doc = _TUF.parse_canonical_json_bytes(raw, label="device-config.json")
        except _TUF.TufReleaseError as exc:
            raise DeviceValidateError(str(exc), code="integrity_error") from exc
        allowed = {
            "schema_version",
            "host_id",
            "host_key",
            "max_schema_version",
            "created_at",
            "expected_supervisor",
            "bootstrap_owner_keys",
            "rollback_anchor_path",
        }
        required = {"schema_version", "host_id", "host_key", "max_schema_version", "created_at"}
        if not required.issubset(doc.keys()) or not set(doc.keys()).issubset(allowed):
            raise DeviceValidateError("REFUSED: invalid device-config.json keys", code="integrity_error")
        if doc["schema_version"] != 1:
            raise DeviceValidateError("REFUSED: unsupported device-config.json schema_version", code="integrity_error")
        host_id = _validate_host_id(doc["host_id"])
        host_key = _validate_ed25519_key(doc["host_key"], label="device-config.host_key")
        max_sv = doc["max_schema_version"]
        if (
            isinstance(max_sv, bool)
            or not isinstance(max_sv, int)
            or max_sv < 1
            or max_sv > SUPPORTED_GOAL_SCHEMA_VERSION
        ):
            raise DeviceValidateError(
                f"REFUSED: device-config.max_schema_version must be in 1..{SUPPORTED_GOAL_SCHEMA_VERSION}",
                code="integrity_error",
            )
        exp_sup = doc.get("expected_supervisor")
        if exp_sup is not None and (not isinstance(exp_sup, str) or exp_sup not in ALLOWED_SUPERVISORS):
            raise DeviceValidateError("REFUSED: invalid device-config.expected_supervisor", code="integrity_error")
        raw_boot = doc.get("bootstrap_owner_keys")
        boot_keys: tuple[str, ...] = ()
        if raw_boot is not None:
            if not isinstance(raw_boot, list) or not raw_boot:
                raise DeviceValidateError(
                    "REFUSED: device-config.bootstrap_owner_keys must be a non-empty list when present",
                    code="integrity_error",
                )
            seen_boot: set[str] = set()
            parsed_boot: list[str] = []
            for k in raw_boot:
                vk = _validate_ed25519_key(k, label="device-config.bootstrap_owner_keys")
                if vk == host_key:
                    raise DeviceValidateError(
                        "REFUSED: device host_key may never appear in bootstrap_owner_keys",
                        code="integrity_error",
                    )
                if vk in seen_boot:
                    raise DeviceValidateError(
                        "REFUSED: duplicate key in device-config.bootstrap_owner_keys",
                        code="integrity_error",
                    )
                seen_boot.add(vk)
                parsed_boot.append(vk)
            boot_keys = tuple(parsed_boot)
        raw_anchor = doc.get("rollback_anchor_path")
        anchor_path_str: str | None = None
        if raw_anchor is not None:
            if not isinstance(raw_anchor, str) or not raw_anchor.startswith("/") or "\x00" in raw_anchor:
                raise DeviceValidateError(
                    "REFUSED: device-config.rollback_anchor_path must be an absolute path string",
                    code="integrity_error",
                )
            anchor_path_str = raw_anchor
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
            bootstrap_owner_keys=boot_keys,
            rollback_anchor_path=anchor_path_str,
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
    custom: Mapping[str, Any] = dataclasses.field(default_factory=dict)

    def to_persisted_dict(self) -> dict[str, Any]:
        """Bounded on-disk representation (omits unbounded `targets.custom`, which is derived from signed `targets.json`)."""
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
        }

    def to_dict(self) -> dict[str, Any]:
        out = self.to_persisted_dict()
        out["custom"] = dict(self.custom)
        return out

    @classmethod
    def from_bytes(cls, raw: bytes, *, custom: Mapping[str, Any] | None = None) -> "GenerationMeta":
        try:
            doc = _TUF.parse_canonical_json_bytes(raw, label="release-meta.json")
        except _TUF.TufReleaseError as exc:
            raise DeviceValidateError(str(exc), code="integrity_error") from exc
        base_keys = {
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
        }
        doc_keys = set(doc.keys())
        if (doc_keys != base_keys and doc_keys != (base_keys | {"custom"})) or doc["schema_version"] != 1:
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
        resolved_custom: Mapping[str, Any]
        if custom is not None:
            resolved_custom = dict(custom)
        elif "custom" in doc:
            if not isinstance(doc["custom"], dict):
                raise DeviceValidateError("REFUSED: release-meta.custom must be an object", code="integrity_error")
            resolved_custom = doc["custom"]
        else:
            resolved_custom = {}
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
            custom=resolved_custom,
        )


# ---------------------------------------------------------------------------
# Primitives: durability fsync, trusted ownership, pinned dir-fd I/O, locking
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


def _durable_fsync_fd(fd: int) -> None:
    """Flush file or directory state to durable storage (`os.fsync` + Darwin `F_FULLFSYNC`)."""
    os.fsync(fd)
    fullsync = getattr(fcntl, "F_FULLFSYNC", None)
    if fullsync is not None:
        try:
            fcntl.fcntl(fd, fullsync)
        except OSError as exc:
            if exc.errno not in (
                errno.ENOTSUP,
                getattr(errno, "EOPNOTSUPP", errno.ENOTSUP),
                errno.EINVAL,
                errno.ENOTTY,
            ):
                raise


def _fsync_fd_strict(fd: int, *, label: str) -> None:
    try:
        _durable_fsync_fd(fd)
    except OSError as exc:
        raise DeviceValidateError(f"REFUSED: fsync failed for {label}: {exc}", code="io_error") from exc


def _fsync_dir_fd_strict(fd: int, *, label: str) -> None:
    try:
        _durable_fsync_fd(fd)
    except OSError as exc:
        if exc.errno == errno.EINVAL:
            return
        raise DeviceValidateError(f"REFUSED: directory fsync failed for {label}: {exc}", code="io_error") from exc


def _fsync_dir_strict(path: Path) -> None:
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(os.fspath(path), flags)
    except OSError as exc:
        raise DeviceValidateError(f"REFUSED: cannot open directory {path} for fsync: {exc}", code="io_error") from exc
    try:
        _fsync_dir_fd_strict(fd, label=str(path))
    finally:
        os.close(fd)


def _open_dir_walk_fd(
    path: Path,
    *,
    label: str,
    require_owned: bool = False,
    require_private: bool = False,
    check_privileged_ancestors: bool = True,
    allow_final_symlink: bool = False,
) -> int:
    """Walk `path` component-by-component from `/` via pinned `O_DIRECTORY|O_NOFOLLOW` dir-fds (Astra H3).

    Eliminates check-then-open TOCTOU on intermediate symlinks:
      - When `euid == 0` and `check_privileged_ancestors=True`, EVERY directory along the walk is
        verified via `fstat(fd)` to be root-owned (`st_uid == 0`) with no group/world write bits
        (`st_mode & 0o022 == 0`) BEFORE descending or reading any symlink inside it.
      - Symlinks are only traversed if `allow_final_symlink` (for the final component) or an
        intermediate component, and when `euid == 0` ONLY if the symlink itself is root-owned
        inside an already-verified trusted parent (bounded to 16 hops).
      - Returns the exact pinned `dir_fd` of the verified directory for `openat`/`renameat`/`fsync`.
    """
    euid = os.geteuid()
    dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    root_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_CLOEXEC", 0)
    # Astra M2: preserve exact POSIX path semantics (do NOT lexically collapse `symlink/..` via os.path.abspath!).
    raw_str = os.fspath(path)
    full_str = raw_str if raw_str.startswith("/") else os.getcwd() + "/" + raw_str
    parts = [p for p in full_str.split("/") if p and p != "."]
    err_code = "integrity_error" if require_owned else "io_error"

    def _verify_trusted_dir(fd: int, desc: str) -> os.stat_result:
        st = os.fstat(fd)
        if not stat.S_ISDIR(st.st_mode):
            raise DeviceValidateError(f"REFUSED: {desc} is not a directory", code="integrity_error")
        if check_privileged_ancestors and euid == 0:
            if st.st_uid != 0 or (st.st_mode & 0o022):
                raise DeviceValidateError(
                    f"REFUSED: privileged directory {desc} has untrusted uid/mode "
                    f"(uid={st.st_uid}, mode=0o{stat.S_IMODE(st.st_mode):o})",
                    code="integrity_error",
                )
        return st

    try:
        cur_fd = os.open("/", root_flags)
    except OSError as exc:
        raise DeviceValidateError(f"REFUSED: cannot open root directory for {label}: {exc}", code=err_code) from exc

    symlink_hops = 0
    try:
        _verify_trusted_dir(cur_fd, f"ancestor '/' of {label}")
        while parts:
            seg = parts.pop(0)
            is_final = len(parts) == 0
            if seg == "..":
                try:
                    nxt_fd = os.open("..", root_flags, dir_fd=cur_fd)
                except OSError as exc:
                    raise DeviceValidateError(f"REFUSED: cannot traverse '..' for {label}: {exc}", code=err_code) from exc
                os.close(cur_fd)
                cur_fd = nxt_fd
                _verify_trusted_dir(cur_fd, f"ancestor '..' of {label}")
                continue
            try:
                nxt_fd = os.open(seg, dir_flags, dir_fd=cur_fd)
            except OSError as exc:
                sym_errnos = (errno.ELOOP, errno.ENOTDIR, getattr(errno, "EMLINK", -1))
                if exc.errno in sym_errnos:
                    try:
                        lst = os.lstat(seg, dir_fd=cur_fd)
                    except OSError as lexc:
                        raise DeviceValidateError(
                            f"REFUSED: cannot inspect {seg!r} on path to {label}: {lexc}", code=err_code
                        ) from lexc
                    if stat.S_ISLNK(lst.st_mode):
                        if is_final and not allow_final_symlink:
                            raise DeviceValidateError(
                                f"REFUSED: {label} {path} must be a real directory (not a symlink)",
                                code="integrity_error",
                            )
                        if check_privileged_ancestors and euid == 0 and lst.st_uid != 0:
                            raise DeviceValidateError(
                                f"REFUSED: untrusted symlink {seg!r} (uid={lst.st_uid}) on path to {label}",
                                code="integrity_error",
                            )
                        symlink_hops += 1
                        if symlink_hops > 16:
                            raise DeviceValidateError(
                                f"REFUSED: too many symlink hops resolving {label} {path}",
                                code="integrity_error",
                            )
                        try:
                            target = os.readlink(seg, dir_fd=cur_fd)
                        except OSError as rexc:
                            raise DeviceValidateError(
                                f"REFUSED: cannot readlink {seg!r} for {label}: {rexc}", code="integrity_error"
                            ) from rexc
                        tparts = [p for p in target.split("/") if p and p != "."]
                        if target.startswith("/"):
                            try:
                                new_root = os.open("/", root_flags)
                            except OSError as rexc:
                                raise DeviceValidateError(f"REFUSED: cannot open '/': {rexc}", code=err_code) from rexc
                            os.close(cur_fd)
                            cur_fd = new_root
                            _verify_trusted_dir(cur_fd, f"ancestor '/' of {label}")
                        parts = tparts + parts
                        continue
                raise DeviceValidateError(
                    f"REFUSED: cannot safely open {label} {path}: {exc}", code=err_code
                ) from exc
            os.close(cur_fd)
            cur_fd = nxt_fd
            _verify_trusted_dir(cur_fd, f"component {seg!r} of {label}")

        fst = os.fstat(cur_fd)
        if not stat.S_ISDIR(fst.st_mode):
            raise DeviceValidateError(f"REFUSED: {label} {path} is not a directory", code="integrity_error")
        if require_owned:
            if fst.st_uid != euid:
                raise DeviceValidateError(
                    f"REFUSED: {label} {path} owned by uid {fst.st_uid} != expected uid {euid}",
                    code="integrity_error",
                )
            if fst.st_mode & 0o022:
                raise DeviceValidateError(
                    f"REFUSED: {label} {path} has unsafe group/world write bits (0o{stat.S_IMODE(fst.st_mode):o})",
                    code="integrity_error",
                )
            if require_private and (fst.st_mode & 0o077):
                raise DeviceValidateError(
                    f"REFUSED: {label} {path} must not grant group/other permissions (0o{stat.S_IMODE(fst.st_mode):o})",
                    code="integrity_error",
                )
        return cur_fd
    except BaseException:
        os.close(cur_fd)
        raise


def _open_owned_dir_fd(
    path: Path,
    *,
    label: str,
    require_private: bool = False,
    check_privileged_ancestors: bool = True,
) -> int:
    """Open `path` via trusted component walk (`O_DIRECTORY|O_NOFOLLOW`) and verify owner == `geteuid()`."""
    return _open_dir_walk_fd(
        path,
        label=label,
        require_owned=True,
        require_private=require_private,
        check_privileged_ancestors=check_privileged_ancestors,
        allow_final_symlink=False,
    )


def _check_privileged_ancestors(path: Path, *, label: str) -> None:
    """When running as root (euid==0), walk `path` from `/` verifying every ancestor is root-owned and non-writable."""
    if os.geteuid() != 0:
        return
    fd = _open_dir_walk_fd(
        path,
        label=label,
        require_owned=False,
        check_privileged_ancestors=True,
        allow_final_symlink=True,
    )
    os.close(fd)


def _resolve_state_dir(state_dir: Path, *, must_exist: bool = True) -> Path:
    """Validate `state_dir` itself is not a symlink (walking ancestors when existing) and return normalized absolute path."""
    try:
        st = os.lstat(os.fspath(state_dir))
    except FileNotFoundError:
        if must_exist:
            raise DeviceValidateError(f"REFUSED: state_dir does not exist: {state_dir}", code="integrity_error")
        parent = state_dir.parent
        if parent.exists():
            _check_privileged_ancestors(parent, label="parent of state_dir")
            abs_parent = Path(os.path.realpath(os.fspath(parent)))
        else:
            abs_parent = parent.resolve()
        return abs_parent / state_dir.name
    except OSError as exc:
        raise DeviceValidateError(f"REFUSED: cannot inspect state_dir {state_dir}: {exc}", code="integrity_error") from exc
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        raise DeviceValidateError(f"REFUSED: state_dir {state_dir} must be a real directory (not a symlink)", code="integrity_error")
    fd = _open_dir_walk_fd(
        state_dir,
        label="state_dir",
        require_owned=False,
        check_privileged_ancestors=True,
        allow_final_symlink=False,
    )
    os.close(fd)
    return Path(os.path.realpath(os.fspath(state_dir)))


def _ensure_owned_private_dir(path: Path, *, mode: int = 0o700, label: str = "directory") -> None:
    """Create or verify an owned non-symlink directory with restricted permissions and parent-dir fsync (M1)."""
    euid = os.geteuid()
    created_dirs: list[Path] = []
    try:
        st = os.lstat(os.fspath(path))
    except FileNotFoundError:
        missing: list[Path] = []
        cur = path
        while not os.path.lexists(os.fspath(cur)):
            missing.append(cur)
            if cur.parent == cur:
                break
            cur = cur.parent
        for d in reversed(missing):
            try:
                os.mkdir(os.fspath(d), mode)
                created_dirs.append(d)
            except FileExistsError:
                pass
            except OSError as exc:
                raise DeviceValidateError(f"REFUSED: cannot create {label} {d}: {exc}", code="io_error") from exc
        st = os.lstat(os.fspath(path))
    except OSError as exc:
        raise DeviceValidateError(f"REFUSED: cannot inspect {label} {path}: {exc}", code="io_error") from exc

    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        raise DeviceValidateError(f"REFUSED: {label} {path} must be a real directory (not a symlink)", code="integrity_error")
    if st.st_uid != euid:
        raise DeviceValidateError(
            f"REFUSED: {label} {path} owned by uid {st.st_uid} != expected uid {euid}",
            code="integrity_error",
        )
    # Pin via O_DIRECTORY|O_NOFOLLOW before fchmod so a concurrent swap cannot chmod another target.
    dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        dfd = os.open(os.fspath(path), dir_flags)
    except OSError as exc:
        raise DeviceValidateError(f"REFUSED: cannot open {label} {path}: {exc}", code="io_error") from exc
    try:
        fst = os.fstat(dfd)
        if not stat.S_ISDIR(fst.st_mode) or fst.st_uid != euid:
            raise DeviceValidateError(f"REFUSED: {label} {path} ownership/type changed concurrently", code="integrity_error")
        os.fchmod(dfd, mode)
        if created_dirs:
            _durable_fsync_fd(dfd)
    except DeviceValidateError:
        raise
    except OSError as exc:
        raise DeviceValidateError(f"REFUSED: cannot chmod {label} {path}: {exc}", code="io_error") from exc
    finally:
        os.close(dfd)
    for d in created_dirs:
        if d.parent != d and os.path.lexists(os.fspath(d.parent)):
            _fsync_dir_strict(d.parent)


def _assert_not_symlink_dir(path: Path, *, label: str) -> None:
    try:
        st = os.lstat(os.fspath(path))
    except OSError as exc:
        raise DeviceValidateError(f"REFUSED: cannot inspect {label} {path}: {exc}", code="integrity_error") from exc
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        raise DeviceValidateError(f"REFUSED: {label} {path} must be a real directory (not a symlink)", code="integrity_error")


_RESERVED_OUTPUT_LOCK_SUFFIX = ".tendcf-output.lock"
_OUTPUT_LOCKS_TLS = threading.local()


def _resolve_locked_output_parent_fd(path: Path, *, check_parent_owner: bool, check_privileged_ancestors: bool, label: str) -> tuple[int, bool]:
    """Return `(pfd, owns_pfd)` verifying live parent still matches held output lock when `path` is output-locked (R28 H3)."""
    locked_map = getattr(_OUTPUT_LOCKS_TLS, "locked_parents", None)
    if isinstance(locked_map, dict) and os.fspath(path) in locked_map:
        locked_pfd, locked_pst = locked_map[os.fspath(path)]
        live_pfd = _open_dir_walk_fd(
            path.parent,
            label=label,
            require_owned=check_parent_owner,
            check_privileged_ancestors=check_privileged_ancestors,
            allow_final_symlink=False,
        )
        try:
            live_st = os.fstat(live_pfd)
        finally:
            os.close(live_pfd)
        if live_st.st_dev != locked_pst.st_dev or live_st.st_ino != locked_pst.st_ino:
            raise DeviceValidateError(
                f"REFUSED: output parent directory for {path} changed after output lock acquisition; refusing publication",
                code="output_parent_changed",
            )
        return locked_pfd, False
    pfd = _open_dir_walk_fd(
        path.parent,
        label=label,
        require_owned=check_parent_owner,
        check_privileged_ancestors=check_privileged_ancestors,
        allow_final_symlink=False,
    )
    return pfd, True


def _atomic_write_file_strict(
    path: Path,
    data: bytes,
    *,
    mode: int = 0o600,
    check_parent_owner: bool = True,
    check_privileged_ancestors: bool = True,
) -> None:
    """Atomically write bytes via a walked, pinned parent dir-fd (`O_CREAT|O_EXCL|O_NOFOLLOW`, `fsync`, `rename`, parent `fsync`)."""
    parent = path.parent
    fname = path.name
    if not fname or fname in (".", "..") or "/" in fname or "\x00" in fname:
        raise DeviceValidateError(f"REFUSED: invalid output filename {fname!r}", code="usage_error", exit_code=EXIT_USAGE)
    pfd, owns_pfd = _resolve_locked_output_parent_fd(
        path,
        check_parent_owner=check_parent_owner,
        check_privileged_ancestors=check_privileged_ancestors,
        label=f"parent of {fname}",
    )

    tmp_name = f".{fname}.tmp-{os.getpid()}-{secrets.token_hex(8)}"
    wflags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        try:
            fd = os.open(tmp_name, wflags, mode, dir_fd=pfd)
        except OSError as exc:
            raise DeviceValidateError(f"REFUSED: cannot create temp file for {path}: {exc}", code="io_error") from exc
        try:
            os.fchmod(fd, mode)
            view = memoryview(data)
            written = 0
            while written < len(view):
                n = os.write(fd, view[written:])
                if n <= 0:
                    raise OSError(f"short write to {path}")
                written += n
            _fsync_fd_strict(fd, label=str(path))
        except BaseException:
            try:
                os.close(fd)
            except OSError:
                pass
            try:
                os.unlink(tmp_name, dir_fd=pfd)
            except OSError:
                pass
            raise
        os.close(fd)
        try:
            os.replace(tmp_name, fname, src_dir_fd=pfd, dst_dir_fd=pfd)
        except OSError as exc:
            try:
                os.unlink(tmp_name, dir_fd=pfd)
            except OSError:
                pass
            raise DeviceValidateError(f"REFUSED: atomic replace failed for {path}: {exc}", code="io_error") from exc
        _fsync_dir_fd_strict(pfd, label=str(parent))
    finally:
        if owns_pfd:
            os.close(pfd)


def _atomic_replace_symlink(link_path: Path, target_str: str, *, check_parent_owner: bool = True) -> None:
    """Atomically replace a symlink via a walked, pinned parent dir-fd + temp symlink + `os.replace` + parent `fsync`."""
    parent = link_path.parent
    lname = link_path.name
    if not lname or lname in (".", "..") or "/" in lname or "\x00" in lname:
        raise DeviceValidateError(f"REFUSED: invalid symlink name {lname!r}", code="usage_error", exit_code=EXIT_USAGE)
    pfd, owns_pfd = _resolve_locked_output_parent_fd(
        link_path,
        check_parent_owner=check_parent_owner,
        check_privileged_ancestors=True,
        label=f"parent of symlink {lname}",
    )

    tmp_name = f".{lname}.lnk-{os.getpid()}-{secrets.token_hex(8)}"
    try:
        try:
            st = os.stat(lname, dir_fd=pfd, follow_symlinks=False)
            if stat.S_ISDIR(st.st_mode) and not stat.S_ISLNK(st.st_mode):
                raise DeviceValidateError(
                    f"REFUSED: {link_path} is a real directory, not a symlink",
                    code="integrity_error",
                )
        except FileNotFoundError:
            pass
        try:
            os.symlink(target_str, tmp_name, dir_fd=pfd)
        except OSError as exc:
            raise DeviceValidateError(f"REFUSED: cannot create temp symlink for {link_path}: {exc}", code="io_error") from exc
        try:
            os.replace(tmp_name, lname, src_dir_fd=pfd, dst_dir_fd=pfd)
        except OSError as exc:
            try:
                os.unlink(tmp_name, dir_fd=pfd)
            except OSError:
                pass
            raise DeviceValidateError(f"REFUSED: atomic symlink replace failed for {link_path}: {exc}", code="io_error") from exc
        _fsync_dir_fd_strict(pfd, label=str(parent))
    finally:
        if owns_pfd:
            os.close(pfd)


def _read_owned_state_file(state_dir: Path, rel_parts: Sequence[str], *, max_bytes: int, label: str) -> bytes:
    """Read a regular file inside `state_dir` via pinned `O_NOFOLLOW` fds, verifying uid ownership."""
    euid = os.geteuid()
    dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    file_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    cur_fd = _open_owned_dir_fd(state_dir, label="state_dir")
    try:
        for seg in rel_parts[:-1]:
            if seg in ("", ".", "..") or "/" in seg or "\x00" in seg:
                raise DeviceValidateError(f"REFUSED: unsafe path segment {seg!r} for {label}", code="integrity_error")
            try:
                nxt_fd = os.open(seg, dir_flags, dir_fd=cur_fd)
            except OSError as exc:
                raise DeviceValidateError(f"REFUSED: cannot open {label}: {exc}", code="integrity_error") from exc
            os.close(cur_fd)
            cur_fd = nxt_fd
            dst = os.fstat(cur_fd)
            if not stat.S_ISDIR(dst.st_mode) or dst.st_uid != euid or (dst.st_mode & 0o022):
                raise DeviceValidateError(f"REFUSED: untrusted directory on path to {label}", code="integrity_error")
        leaf = rel_parts[-1]
        if leaf in ("", ".", "..") or "/" in leaf or "\x00" in leaf:
            raise DeviceValidateError(f"REFUSED: unsafe filename {leaf!r} for {label}", code="integrity_error")
        try:
            ffd = os.open(leaf, file_flags, dir_fd=cur_fd)
        except OSError as exc:
            raise DeviceValidateError(f"REFUSED: cannot open {label}: {exc}", code="integrity_error") from exc
        try:
            fst = os.fstat(ffd)
            if not stat.S_ISREG(fst.st_mode):
                raise DeviceValidateError(f"REFUSED: {label} is not a regular file", code="integrity_error")
            if fst.st_uid != euid or (fst.st_mode & 0o022):
                raise DeviceValidateError(
                    f"REFUSED: {label} has untrusted owner/mode (uid={fst.st_uid}, mode=0o{stat.S_IMODE(fst.st_mode):o})",
                    code="integrity_error",
                )
            if fst.st_size > max_bytes:
                raise DeviceValidateError(f"REFUSED: {label} exceeds {max_bytes} bytes", code="integrity_error")
            chunks: list[bytes] = []
            total = 0
            while True:
                chunk = os.read(ffd, 65536)
                if not chunk:
                    break
                total += len(chunk)
                if total > max_bytes:
                    raise DeviceValidateError(f"REFUSED: {label} exceeded {max_bytes} bytes during read", code="integrity_error")
                chunks.append(chunk)
            return b"".join(chunks)
        finally:
            os.close(ffd)
    finally:
        os.close(cur_fd)


_STATE_LOCK_TLS = threading.local()


def _get_held_state_lock_dfd(abs_state: Path | None) -> int | None:
    """Return the currently held state-lock dir-fd when it belongs to `abs_state` (R26 H1)."""
    if abs_state is None:
        return None
    held_fd = getattr(_STATE_LOCK_TLS, "state_dfd", None)
    held_path = getattr(_STATE_LOCK_TLS, "state_dir_path", None)
    if not isinstance(held_fd, int) or held_path is None:
        return None
    if held_path == abs_state or os.fspath(held_path) == os.fspath(abs_state):
        return held_fd
    return None


def _open_state_dir_matching_lock(abs_state: Path) -> tuple[int, os.stat_result]:
    """Open pinned `state_dfd` and prove it matches the currently held `_acquire_state_lock` dir & lock file (R24 H3 + H4)."""
    sfd = _open_owned_dir_fd(abs_state, label="state_dir", require_private=True)
    try:
        st_dir = os.fstat(sfd)
        lock_id = getattr(_STATE_LOCK_TLS, "lock_identity", None)
        if isinstance(lock_id, tuple) and len(lock_id) == 4:
            lock_dir_dev, lock_dir_ino, lock_file_dev, lock_file_ino = lock_id
            if st_dir.st_dev != lock_dir_dev or st_dir.st_ino != lock_dir_ino:
                raise DeviceValidateError(
                    "REFUSED: state_dir volume changed after state lock acquisition",
                    code="recovery_destination_mismatch",
                )
            try:
                st_lock = os.lstat("lock", dir_fd=sfd)
            except OSError as exc:
                raise DeviceValidateError(
                    f"REFUSED: state lock missing or unreadable in pinned state_dir: {exc}",
                    code="recovery_destination_mismatch",
                ) from exc
            if st_lock.st_dev != lock_file_dev or st_lock.st_ino != lock_file_ino:
                raise DeviceValidateError(
                    "REFUSED: held state lock does not belong to pinned state_dir",
                    code="recovery_destination_mismatch",
                )
        return sfd, st_dir
    except BaseException:
        os.close(sfd)
        raise


@contextlib.contextmanager
def _acquire_state_lock(
    state_dir: Path,
    *,
    nonblocking: bool = False,
    timeout_seconds: float = 30.0,
) -> Iterator[bool]:
    """Acquire exclusive `flock` on `<state_dir>/lock` and retain pinned `state_dir` fd for lock lifetime (R26 H1)."""
    pfd = _open_owned_dir_fd(state_dir, label="state_dir", require_private=True)
    euid = os.geteuid()
    flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        st_dir = os.fstat(pfd)
        try:
            fd = os.open("lock", flags, 0o600, dir_fd=pfd)
        except OSError as exc:
            raise DeviceValidateError(f"REFUSED: cannot open state lock {state_dir / 'lock'}: {exc}", code="io_error") from exc
    except BaseException:
        os.close(pfd)
        raise

    acquired = False
    op_deadline = time.monotonic() + (0.0 if nonblocking else max(0.0, timeout_seconds))
    prev_anchor_deadline = getattr(_ANCHOR_LOCK_TLS, "deadline", None)
    prev_lock_identity = getattr(_STATE_LOCK_TLS, "lock_identity", None)
    prev_state_dfd = getattr(_STATE_LOCK_TLS, "state_dfd", None)
    prev_state_dir_path = getattr(_STATE_LOCK_TLS, "state_dir_path", None)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid != euid:
            raise DeviceValidateError(
                f"REFUSED: state lock {state_dir / 'lock'} must be a regular file owned by uid {euid}",
                code="integrity_error",
            )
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
                raise DeviceValidateError(f"REFUSED: flock failed on state lock: {exc}", code="io_error") from exc
        else:
            deadline = op_deadline
            while True:
                try:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    acquired = True
                    break
                except OSError as exc:
                    if exc.errno not in (errno.EAGAIN, errno.EWOULDBLOCK):
                        raise DeviceValidateError(f"REFUSED: flock failed on state lock: {exc}", code="io_error") from exc
                    if time.monotonic() >= deadline:
                        raise DeviceValidateError(
                            f"REFUSED: timed out after {timeout_seconds:.1f}s waiting for state lock",
                            code="lock_timeout",
                            exit_code=EXIT_LOCK_TIMEOUT,
                        ) from exc
                    time.sleep(min(0.05, max(0.005, deadline - time.monotonic())))
        _ANCHOR_LOCK_TLS.deadline = op_deadline
        _STATE_LOCK_TLS.lock_identity = (st_dir.st_dev, st_dir.st_ino, st.st_dev, st.st_ino)
        _STATE_LOCK_TLS.state_dfd = pfd
        _STATE_LOCK_TLS.state_dir_path = state_dir
        yield True
    finally:
        _STATE_LOCK_TLS.state_dir_path = prev_state_dir_path
        _STATE_LOCK_TLS.state_dfd = prev_state_dfd
        _STATE_LOCK_TLS.lock_identity = prev_lock_identity
        _ANCHOR_LOCK_TLS.deadline = prev_anchor_deadline
        try:
            if acquired:
                try:
                    fcntl.flock(fd, fcntl.LOCK_UN)
                except OSError:
                    pass
            os.close(fd)
        finally:
            os.close(pfd)


@contextlib.contextmanager
def _acquire_output_locks(
    paths: Sequence[Path | None],
    *,
    nonblocking: bool = True,
    timeout_seconds: float = 30.0,
    release_via_close_only: bool = False,
) -> Iterator[bool]:
    """Serialize all publishers of shared output paths (`projection_out`, `policy_symlink`) across state dirs (R28 H3/H5/M2 + R27 H3).

    Acquires locks in strict canonical `(parent_dev, parent_ino, leaf_name)` order to prevent AB-BA deadlocks,
    creates new locks exclusively (`O_CREAT|O_EXCL`) at 0600, validates existing locks (`S_ISREG`, owner, `st_nlink==1`,
    private `0o077==0`) WITHOUT modifying them, binds pinned parent fds into `_OUTPUT_LOCKS_TLS` for publication, and
    when `release_via_close_only=True` relies on fd close (not explicit `LOCK_UN`) so inherited child fds retain the
    kernel flock even if the wrapper exits abruptly!
    """
    raw_paths = [p for p in paths if p is not None]
    if not raw_paths:
        yield True
        return
    euid = os.geteuid()
    create_flags = os.O_CREAT | os.O_EXCL | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    open_flags = os.O_RDWR | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0)
    entries: dict[tuple[int, int, str], tuple[int, os.stat_result, str, Path]] = {}
    path_to_parent: dict[str, tuple[int, os.stat_result]] = {}
    opened_pfds: list[int] = []
    try:
        for p in raw_paths:
            pfd = _open_dir_walk_fd(
                p.parent,
                label="output lock parent",
                require_owned=False,
                check_privileged_ancestors=True,
                allow_final_symlink=False,
            )
            pst = os.fstat(pfd)
            key = (pst.st_dev, pst.st_ino, p.name)
            if key in entries:
                os.close(pfd)
                existing_pfd, existing_pst, _, _ = entries[key]
                path_to_parent[os.fspath(p)] = (existing_pfd, existing_pst)
                continue
            opened_pfds.append(pfd)
            entries[key] = (pfd, pst, f".{p.name}{_RESERVED_OUTPUT_LOCK_SUFFIX}", p)
            path_to_parent[os.fspath(p)] = (pfd, pst)

        lock_fds: list[int] = []
        acquired_fds: list[int] = []
        deadline = time.monotonic() + (0.0 if nonblocking else max(0.0, timeout_seconds))
        prev_locked_parents = getattr(_OUTPUT_LOCKS_TLS, "locked_parents", None)
        prev_lock_fds = getattr(_OUTPUT_LOCKS_TLS, "lock_fds", None)
        try:
            for key in sorted(entries):
                pfd, _pst, lock_name, orig_p = entries[key]
                lfd = -1
                created_new = False
                for _attempt in range(2):
                    try:
                        lfd = os.open(lock_name, create_flags, 0o600, dir_fd=pfd)
                        created_new = True
                        break
                    except FileExistsError:
                        try:
                            lfd = os.open(lock_name, open_flags, dir_fd=pfd)
                            created_new = False
                            break
                        except FileNotFoundError:
                            continue
                        except OSError as exc:
                            raise DeviceValidateError(
                                f"REFUSED: cannot safely open output lock for {orig_p}: {exc}", code="integrity_error"
                            ) from exc
                    except OSError as exc:
                        raise DeviceValidateError(
                            f"REFUSED: cannot create output lock for {orig_p}: {exc}", code="io_error"
                        ) from exc
                if lfd < 0:
                    raise DeviceValidateError(
                        f"REFUSED: output lock for {orig_p} disappeared concurrently", code="integrity_error"
                    )
                lock_fds.append(lfd)
                st = os.fstat(lfd)
                if not stat.S_ISREG(st.st_mode) or st.st_uid != euid:
                    raise DeviceValidateError(
                        f"REFUSED: output lock {orig_p.parent / lock_name} must be a regular file owned by uid {euid}",
                        code="integrity_error",
                    )
                if created_new:
                    os.fchmod(lfd, 0o600)
                else:
                    # R28 M2: NEVER chmod an existing lock file; refuse hard-linked or non-private inodes untouched!
                    if st.st_nlink != 1:
                        raise DeviceValidateError(
                            f"REFUSED: existing output lock {orig_p.parent / lock_name} must not be hard-linked (st_nlink={st.st_nlink})",
                            code="integrity_error",
                        )
                    if st.st_mode & 0o077:
                        raise DeviceValidateError(
                            f"REFUSED: existing output lock {orig_p.parent / lock_name} has unsafe permissions 0o{stat.S_IMODE(st.st_mode):o}",
                            code="integrity_error",
                        )
                if nonblocking:
                    try:
                        fcntl.flock(lfd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                        acquired_fds.append(lfd)
                    except BlockingIOError:
                        yield False
                        return
                    except OSError as exc:
                        if exc.errno in (errno.EAGAIN, errno.EWOULDBLOCK):
                            yield False
                            return
                        raise DeviceValidateError(f"REFUSED: flock failed on output lock: {exc}", code="io_error") from exc
                else:
                    while True:
                        try:
                            fcntl.flock(lfd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                            acquired_fds.append(lfd)
                            break
                        except OSError as exc:
                            if exc.errno not in (errno.EAGAIN, errno.EWOULDBLOCK):
                                raise DeviceValidateError(f"REFUSED: flock failed on output lock: {exc}", code="io_error") from exc
                            if time.monotonic() >= deadline:
                                raise DeviceValidateError(
                                    f"REFUSED: timed out after {timeout_seconds:.1f}s waiting for output lock on {orig_p}",
                                    code="lock_timeout",
                                    exit_code=EXIT_LOCK_TIMEOUT,
                                ) from exc
                            time.sleep(min(0.05, max(0.005, deadline - time.monotonic())))
            merged_parents = dict(prev_locked_parents) if isinstance(prev_locked_parents, dict) else {}
            merged_parents.update(path_to_parent)
            _OUTPUT_LOCKS_TLS.locked_parents = merged_parents
            _OUTPUT_LOCKS_TLS.lock_fds = list(acquired_fds)
            yield True
        finally:
            _OUTPUT_LOCKS_TLS.locked_parents = prev_locked_parents
            _OUTPUT_LOCKS_TLS.lock_fds = prev_lock_fds
            if not release_via_close_only:
                for lfd in reversed(acquired_fds):
                    try:
                        fcntl.flock(lfd, fcntl.LOCK_UN)
                    except OSError:
                        pass
            for lfd in reversed(lock_fds):
                try:
                    os.close(lfd)
                except OSError:
                    pass
    finally:
        for pfd in opened_pfds:
            try:
                os.close(pfd)
            except OSError:
                pass


# ---------------------------------------------------------------------------
# Policy-tree tarball streaming parse, bounded-fd extraction, & verification
# ---------------------------------------------------------------------------


def _prescan_raw_ustar_headers(
    raw_bytes: bytes,
    *,
    max_headers: int,
    max_total_payload: int,
    allow_dirs: bool,
    label: str,
) -> None:
    """Walk raw 512-byte POSIX tar header blocks BEFORE `tarfile` sees them (Astra M1).

    Rejects GNU longname/longlink/sparse (`L`/`K`/`S`), PAX (`x`/`g`), symlinks (`2`),
    hardlinks (`1`), device/fifo (`3`/`4`/`6`), binary base-256 sizes, bad checksums,
    truncated archives, or header counts > `max_headers` before `tarfile.TarInfo._proc_*`
    can recursively process extension headers.
    """
    n = len(raw_bytes)
    if n < 512 or (n % 512) != 0:
        raise DeviceValidateError(
            f"REFUSED: {label} size {n} is not a non-empty multiple of 512-byte tar blocks",
            code="tar_unsafe",
        )
    # Astra M1 + Fable L2: reject legacy NUL typeflag outright (canonical USTAR emits only '0' and '5') so
    # raw header boundaries and CPython TarInfo.frombuf never disagree on slash-terminated names!
    allowed_types = (b"0", b"5") if allow_dirs else (b"0",)
    zero_block = b"\x00" * 512
    off = 0
    headers = 0
    total_payload = 0
    saw_eof = False
    while off < n:
        blk = raw_bytes[off : off + 512]
        if blk == zero_block:
            # Remaining trailing blocks up to end-of-archive must all be zero blocks.
            rem = off + 512
            while rem < n:
                if raw_bytes[rem : rem + 512] != zero_block:
                    raise DeviceValidateError(
                        f"REFUSED: {label} contains non-zero trailing data after EOF marker",
                        code="tar_unsafe",
                    )
                rem += 512
            saw_eof = True
            break
        headers += 1
        if headers > max_headers:
            raise DeviceValidateError(
                f"REFUSED: {label} exceeds raw header budget ({max_headers})",
                code="tar_unsafe",
            )
        # Validate standard POSIX unsigned header checksum (bytes 148..156 treated as spaces).
        raw_chksum = blk[148:156].rstrip(b"\x00 ").lstrip(b" ")
        if not raw_chksum or any(b < ord("0") or b > ord("7") for b in raw_chksum):
            raise DeviceValidateError(f"REFUSED: {label} has invalid tar header checksum field", code="tar_unsafe")
        expected_chksum = int(raw_chksum.decode("ascii"), 8)
        actual_chksum = sum(blk[:148]) + (8 * 32) + sum(blk[156:])
        if actual_chksum != expected_chksum:
            raise DeviceValidateError(f"REFUSED: {label} tar header checksum mismatch", code="tar_unsafe")

        typeflag = blk[156:157]
        if typeflag not in allowed_types:
            raise DeviceValidateError(
                f"REFUSED: {label} contains forbidden raw tar typeflag {typeflag!r} (extension/special headers disallowed)",
                code="tar_unsafe",
            )
        # Strict octal size only (reject GNU base-256 0x80 high-bit encoding).
        size_field = blk[124:136]
        if size_field[0] & 0x80:
            raise DeviceValidateError(f"REFUSED: {label} uses forbidden base-256 tar size encoding", code="tar_unsafe")
        raw_size = size_field.rstrip(b"\x00 ").lstrip(b" ")
        if not raw_size:
            entry_size = 0
        else:
            if any(b < ord("0") or b > ord("7") for b in raw_size):
                raise DeviceValidateError(f"REFUSED: {label} has invalid octal tar size", code="tar_unsafe")
            entry_size = int(raw_size.decode("ascii"), 8)
        if typeflag == b"5" and entry_size != 0:
            raise DeviceValidateError(f"REFUSED: {label} directory entry has non-zero size", code="tar_unsafe")
        total_payload += entry_size
        if total_payload > max_total_payload:
            raise DeviceValidateError(
                f"REFUSED: {label} raw payload total exceeds cap ({max_total_payload})",
                code="tar_unsafe",
            )
        padded = ((entry_size + 511) // 512) * 512
        off += 512 + padded
        if off > n:
            raise DeviceValidateError(f"REFUSED: {label} is truncated inside member payload", code="tar_unsafe")
    if headers == 0 or not saw_eof:
        raise DeviceValidateError(f"REFUSED: {label} missing valid tar entries or EOF block", code="tar_unsafe")


def _parse_and_validate_policy_tar_bytes(tar_bytes: bytes) -> dict[str, tuple[bool, int, bytes | None]]:
    """Stream-parse verified in-memory `policy-tree.tar` into `{rel_posix: (is_dir, mode, bytes_or_none)}`.

    Enforces raw 512-byte ustar pre-scan (before `tarfile` sees any bytes), raw archive cap
    (`<= MAX_POLICY_TAR_TOTAL_BYTES`), streaming `tf.next()` member cap (never `getmembers()`),
    zero PAX/GNU extended headers, only `REGTYPE`/`DIRTYPE`, strict `policy/` confinement,
    zero special mode bits (`0o7000`), no duplicates/collisions, and at least one regular file.
    """
    if not tar_bytes:
        raise DeviceValidateError("REFUSED: policy-tree.tar is empty", code="tar_unsafe")
    if len(tar_bytes) > MAX_POLICY_TAR_TOTAL_BYTES:
        raise DeviceValidateError(
            f"REFUSED: policy-tree.tar raw size {len(tar_bytes)} exceeds {MAX_POLICY_TAR_TOTAL_BYTES}",
            code="tar_unsafe",
        )
    _prescan_raw_ustar_headers(
        tar_bytes,
        max_headers=MAX_POLICY_TAR_MEMBERS,
        max_total_payload=MAX_POLICY_TAR_TOTAL_BYTES,
        allow_dirs=True,
        label="policy-tree.tar",
    )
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
        while True:
            try:
                info = tf.next()
            except (tarfile.TarError, OSError, EOFError) as exc:
                raise DeviceValidateError(f"REFUSED: malformed tar header in policy-tree.tar: {exc}", code="tar_unsafe") from exc
            if info is None:
                break
            member_count += 1
            if member_count > MAX_POLICY_TAR_MEMBERS:
                raise DeviceValidateError(
                    f"REFUSED: policy-tree.tar exceeds {MAX_POLICY_TAR_MEMBERS} members",
                    code="tar_unsafe",
                )
            if info.pax_headers:
                raise DeviceValidateError(
                    f"REFUSED: PAX extended headers forbidden in policy-tree.tar ({info.name!r})",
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
            if info.type == tarfile.DIRTYPE and info.size != 0:
                raise DeviceValidateError(f"REFUSED: directory {raw_name!r} has non-zero size", code="tar_unsafe")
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

    for fpath in file_paths:
        if any(dp.startswith(fpath + "/") for dp in dir_paths) or any(
            op.startswith(fpath + "/") for op in file_paths
        ):
            raise DeviceValidateError(f"REFUSED: file/directory collision at {fpath!r} in policy-tree.tar", code="tar_unsafe")
    if not file_paths:
        raise DeviceValidateError("REFUSED: policy-tree.tar contains no regular files", code="tar_unsafe")
    return entries


def _open_rel_dir_bounded(root_fd: int, rel_dir: str, *, create: bool) -> int:
    """Walk `rel_dir` from `root_fd` keeping at most 2 fds open at any time (prevents fd exhaustion on deep/wide trees)."""
    dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    if not rel_dir:
        return os.dup(root_fd)
    cur_fd = os.dup(root_fd)
    try:
        for part in rel_dir.split("/"):
            if create:
                try:
                    os.mkdir(part, 0o755, dir_fd=cur_fd)
                except FileExistsError:
                    pass
            nxt_fd = os.open(part, dir_flags, dir_fd=cur_fd)
            os.close(cur_fd)
            cur_fd = nxt_fd
            if create:
                os.fchmod(cur_fd, 0o755)
        return cur_fd
    except BaseException:
        try:
            os.close(cur_fd)
        except OSError:
            pass
        raise


def extract_verified_policy_tar_bytes(
    tar_bytes: bytes,
    dest_dir: Path,
    *,
    parent_dfd: int | None = None,
    subdir_name: str | None = None,
) -> tuple[int, int]:
    """Safely extract already-verified in-memory `policy-tree.tar` into fresh `dest_dir` with O(1) concurrent fds.

    When `parent_dfd` and `subdir_name` are provided (R29 H3), creates and opens `subdir_name` strictly relative to
    pinned `parent_dfd` without re-resolving `dest_dir` by pathname. Returns `(num_files, total_bytes)`.
    """
    entries = _parse_and_validate_policy_tar_bytes(tar_bytes)
    file_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    if parent_dfd is not None and subdir_name is not None:
        if not subdir_name or "/" in subdir_name or subdir_name in (".", "..") or "\x00" in subdir_name:
            raise DeviceValidateError(f"REFUSED: invalid extracted policy subdir {subdir_name!r}", code="integrity_error")
        try:
            os.mkdir(subdir_name, 0o755, dir_fd=parent_dfd)
        except OSError as exc:
            raise DeviceValidateError(f"REFUSED: cannot create extracted policy dir {subdir_name}: {exc}", code="io_error") from exc
        dflags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
        try:
            root_fd = os.open(subdir_name, dflags, dir_fd=parent_dfd)
        except OSError as exc:
            raise DeviceValidateError(f"REFUSED: cannot open extracted policy dir {subdir_name}: {exc}", code="io_error") from exc
        try:
            st_r = os.fstat(root_fd)
            if not stat.S_ISDIR(st_r.st_mode) or st_r.st_uid != os.geteuid():
                raise DeviceValidateError("REFUSED: extracted policy dir ownership/type changed concurrently", code="integrity_error")
            os.fchmod(root_fd, 0o755)
        except BaseException:
            os.close(root_fd)
            raise
    else:
        _ensure_owned_private_dir(dest_dir, mode=0o755, label="extracted policy dir")
        root_fd = _open_owned_dir_fd(dest_dir, label="extracted policy dir")
    created_dirs: set[str] = {""}
    try:
        num_files = 0
        total_bytes = 0
        for rel, (is_dir, _mode, _data) in sorted(entries.items()):
            if is_dir:
                try:
                    dfd = _open_rel_dir_bounded(root_fd, rel, create=True)
                except OSError as exc:
                    raise DeviceValidateError(f"REFUSED: cannot create policy subdir {rel}: {exc}", code="io_error") from exc
                os.close(dfd)
                parts = rel.split("/")
                for i in range(1, len(parts) + 1):
                    created_dirs.add("/".join(parts[:i]))

        for rel, (is_dir, mode, data) in sorted(entries.items()):
            if is_dir:
                continue
            assert data is not None
            parts = rel.split("/")
            parent_rel = "/".join(parts[:-1])
            fname = parts[-1]
            try:
                pfd = _open_rel_dir_bounded(root_fd, parent_rel, create=True)
            except OSError as exc:
                raise DeviceValidateError(f"REFUSED: cannot open policy parent dir {parent_rel}: {exc}", code="io_error") from exc
            for i in range(1, len(parts)):
                created_dirs.add("/".join(parts[:i]))
            try:
                try:
                    ffd = os.open(fname, file_flags, mode, dir_fd=pfd)
                except OSError as exc:
                    raise DeviceValidateError(f"REFUSED: cannot extract policy file {rel}: {exc}", code="io_error") from exc
                try:
                    os.fchmod(ffd, mode)
                    view = memoryview(data)
                    written = 0
                    while written < len(view):
                        n = os.write(ffd, view[written:])
                        if n <= 0:
                            raise OSError(f"short write extracting {rel}")
                        written += n
                    _fsync_fd_strict(ffd, label=rel)
                finally:
                    os.close(ffd)
            finally:
                os.close(pfd)
            num_files += 1
            total_bytes += len(data)

        # Fsync every created directory deepest-first (opening one fd at a time).
        for drel in sorted(created_dirs, key=lambda k: (k.count("/") + (1 if k else 0)), reverse=True):
            try:
                dfd = _open_rel_dir_bounded(root_fd, drel, create=False)
            except OSError as exc:
                raise DeviceValidateError(f"REFUSED: cannot open policy dir {drel or '.'} for fsync: {exc}", code="io_error") from exc
            try:
                _fsync_dir_fd_strict(dfd, label=f"policy/{drel}")
            finally:
                os.close(dfd)
        return num_files, total_bytes
    finally:
        os.close(root_fd)


def verify_extracted_policy_tree(
    policy_dir: Path,
    tar_bytes: bytes,
    *,
    parent_dfd: int | None = None,
    subdir_name: str | None = None,
) -> None:
    """Prove on-disk `policy_dir` matches verified `tar_bytes` byte-for-byte with strict owner, dir mode, and `st_nlink==1`."""
    expected_entries = _parse_and_validate_policy_tar_bytes(tar_bytes)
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

    euid = os.geteuid()
    dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    file_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    if parent_dfd is not None and subdir_name is not None:
        root_fd = _open_owned_subdir_at(
            parent_dfd,
            subdir_name,
            label="extracted policy dir",
            require_private=False,
            create_if_missing=False,
        )
    else:
        root_fd = _open_owned_dir_fd(policy_dir, label="extracted policy dir")
    try:
        rst = os.fstat(root_fd)
        if stat.S_IMODE(rst.st_mode) != 0o755:
            raise DeviceValidateError(
                f"REFUSED: extracted policy root dir mode drift (0o{stat.S_IMODE(rst.st_mode):o} != 0o755)",
                code="integrity_error",
            )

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
                    sub_fd = os.open(name, dir_flags, dir_fd=dir_fd)
                    try:
                        sst = os.fstat(sub_fd)
                        if not stat.S_ISDIR(sst.st_mode) or sst.st_uid != euid:
                            raise DeviceValidateError(
                                f"REFUSED: untrusted owner/type on extracted policy dir {rel} (uid={sst.st_uid})",
                                code="integrity_error",
                            )
                        if stat.S_IMODE(sst.st_mode) != 0o755:
                            raise DeviceValidateError(
                                f"REFUSED: mode drift on extracted policy dir {rel} (0o{stat.S_IMODE(sst.st_mode):o} != 0o755)",
                                code="integrity_error",
                            )
                        seen_dirs.add(rel)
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
                        if fst.st_uid != euid:
                            raise DeviceValidateError(
                                f"REFUSED: untrusted owner on extracted policy file {rel} (uid={fst.st_uid} != {euid})",
                                code="integrity_error",
                            )
                        if fst.st_nlink != 1:
                            raise DeviceValidateError(
                                f"REFUSED: hard-linked extracted policy file {rel} (st_nlink={fst.st_nlink} != 1)",
                                code="integrity_error",
                            )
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

        _walk(root_fd, "", 0)
    except OSError as exc:
        raise DeviceValidateError(f"REFUSED: IO error verifying extracted policy dir {policy_dir}: {exc}", code="integrity_error") from exc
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
# Pure-stdlib v9 `goal-file.schema.json` structural validation & projection
# ---------------------------------------------------------------------------


def _check_abs_path(val: Any, *, label: str) -> None:
    if (
        not isinstance(val, str)
        or not val
        or len(val) > 1024
        or FORBIDDEN_CTRL_RE.search(val)
        or not ABS_PATH_RE.match(val)
    ):
        raise DeviceValidateError(f"REFUSED: invalid abs_path {label}", code="schema_invalid")


def _validate_state_domains_v9(domains: Mapping[str, Any], *, supervisor: str) -> None:
    """Enforce full `goal-file.schema.json` v9 rules across every state domain and supervisor `allOf` constraints."""
    if supervisor == "nixos":
        sup_dom = domains.get("supervision")
        if not isinstance(sup_dom, dict) or sup_dom.get("coverage") != "deliberately-unmanaged" or "entries" in sup_dom:
            raise DeviceValidateError(
                "REFUSED: nixos host requires domains.supervision with coverage='deliberately-unmanaged' and no entries",
                code="schema_invalid",
            )
    for dom_name, dom_obj in domains.items():
        if not isinstance(dom_name, str) or not IDENTIFIER_RE.match(dom_name):
            raise DeviceValidateError(f"REFUSED: invalid domain identifier {dom_name!r}", code="schema_invalid")
        if dom_name == "device-trust":
            continue
        if not isinstance(dom_obj, dict):
            raise DeviceValidateError(f"REFUSED: domains.{dom_name} must be an object", code="schema_invalid")
        if not set(dom_obj.keys()).issubset({"coverage", "entries"}) or "coverage" not in dom_obj:
            raise DeviceValidateError(f"REFUSED: domains.{dom_name} has invalid keys", code="schema_invalid")
        cov = dom_obj["coverage"]
        if not isinstance(cov, str) or cov not in ALLOWED_COVERAGES:
            raise DeviceValidateError(f"REFUSED: domains.{dom_name}.coverage {cov!r} invalid", code="schema_invalid")
        if cov == "deliberately-unmanaged" and "entries" in dom_obj:
            raise DeviceValidateError(
                f"REFUSED: deliberately-unmanaged domain {dom_name!r} must not carry entries",
                code="schema_invalid",
            )
        if "entries" not in dom_obj:
            continue
        entries = dom_obj["entries"]
        if not isinstance(entries, dict) or not entries:
            raise DeviceValidateError(f"REFUSED: domains.{dom_name}.entries must be a non-empty object", code="schema_invalid")
        unknown_kinds = sorted(set(entries.keys()) - ALLOWED_STATE_KINDS)
        if unknown_kinds:
            raise DeviceValidateError(
                f"REFUSED: domains.{dom_name}.entries contains unknown kind(s): {unknown_kinds}",
                code="schema_invalid",
            )
        if supervisor == "nixos":
            # Schema allOf[0]: nixos forbids service, interlock, unit-writer, unit-package in EVERY domain!
            raise DeviceValidateError(
                f"REFUSED: nixos host forbids supervision/unit kinds in domain {dom_name!r}",
                code="schema_invalid",
            )

        if "service" in entries:
            svc_map = entries["service"]
            if not isinstance(svc_map, dict) or not svc_map:
                raise DeviceValidateError(f"REFUSED: domains.{dom_name}.entries.service must be a non-empty object", code="schema_invalid")
            for sid, sobj in svc_map.items():
                if not isinstance(sid, str) or not SERVICE_ID_RE.match(sid):
                    raise DeviceValidateError(f"REFUSED: invalid service id {sid!r}", code="schema_invalid")
                if not isinstance(sobj, dict) or "state" not in sobj:
                    raise DeviceValidateError(f"REFUSED: service {sid!r} must be an object with state", code="schema_invalid")
                if sobj["state"] == "absent":
                    if set(sobj.keys()) != {"state"}:
                        raise DeviceValidateError(f"REFUSED: absent service {sid!r} must contain only 'state'", code="schema_invalid")
                    continue
                if sobj["state"] != "present":
                    raise DeviceValidateError(f"REFUSED: service {sid!r} invalid state {sobj['state']!r}", code="schema_invalid")
                req_s = {"state", "bundle", "run_as", "command", "working_dir", "unit"}
                all_s = req_s | {"env"}
                if not req_s.issubset(sobj.keys()) or not set(sobj.keys()).issubset(all_s):
                    raise DeviceValidateError(f"REFUSED: present service {sid!r} has invalid keys", code="schema_invalid")
                if not isinstance(sobj["bundle"], str) or not IDENTIFIER_RE.match(sobj["bundle"]):
                    raise DeviceValidateError(f"REFUSED: service {sid!r} invalid bundle", code="schema_invalid")
                if not isinstance(sobj["run_as"], str) or not RUN_AS_RE.match(sobj["run_as"]):
                    raise DeviceValidateError(f"REFUSED: service {sid!r} invalid run_as", code="schema_invalid")
                cmd = sobj["command"]
                if not isinstance(cmd, list) or not cmd or any(
                    (not isinstance(a, str) or not a or FORBIDDEN_CTRL_RE.search(a)) for a in cmd
                ):
                    raise DeviceValidateError(f"REFUSED: service {sid!r} invalid command", code="schema_invalid")
                _check_abs_path(sobj["working_dir"], label=f"service {sid!r}.working_dir")
                if "env" in sobj:
                    env_obj = sobj["env"]
                    if not isinstance(env_obj, dict) or not env_obj:
                        raise DeviceValidateError(f"REFUSED: service {sid!r}.env must be a non-empty object", code="schema_invalid")
                    for ek, ev in env_obj.items():
                        if not isinstance(ek, str) or not ENV_NAME_RE.match(ek) or not isinstance(ev, str) or not ENV_NAME_RE.match(ev):
                            raise DeviceValidateError(f"REFUSED: service {sid!r}.env invalid entry {ek!r}", code="schema_invalid")
                unit_obj = sobj["unit"]
                if not isinstance(unit_obj, dict) or len(unit_obj) != 1:
                    raise DeviceValidateError(f"REFUSED: service {sid!r}.unit must select exactly one supervisor", code="schema_invalid")
                if supervisor not in unit_obj:
                    raise DeviceValidateError(
                        f"REFUSED: service {sid!r}.unit flavour {sorted(unit_obj.keys())} != host supervisor {supervisor!r}",
                        code="schema_invalid",
                    )
                uval = unit_obj[supervisor]
                if not isinstance(uval, dict):
                    raise DeviceValidateError(f"REFUSED: service {sid!r}.unit.{supervisor} must be an object", code="schema_invalid")
                if supervisor == "launchd":
                    if (
                        set(uval.keys()) != {"domain", "run_at_load", "keep_alive"}
                        or not isinstance(uval["domain"], str)
                        or uval["domain"] not in ALLOWED_LAUNCHD_DOMAINS
                        or not isinstance(uval["run_at_load"], bool)
                        or not isinstance(uval["keep_alive"], bool)
                    ):
                        raise DeviceValidateError(f"REFUSED: service {sid!r}.unit.launchd invalid", code="schema_invalid")
                elif supervisor == "systemd":
                    if (
                        set(uval.keys()) != {"enabled", "restart", "wanted_by"}
                        or not isinstance(uval["enabled"], bool)
                        or not isinstance(uval["restart"], str)
                        or uval["restart"] not in ALLOWED_SYSTEMD_RESTARTS
                        or not isinstance(uval["wanted_by"], str)
                        or len(uval["wanted_by"]) > 64
                        or not SYSTEMD_WANTED_BY_RE.match(uval["wanted_by"])
                    ):
                        raise DeviceValidateError(f"REFUSED: service {sid!r}.unit.systemd invalid", code="schema_invalid")
                    if not SYSTEMD_CMD0_RE.match(cmd[0]) or any(not SYSTEMD_ARG_RE.match(a) for a in cmd):
                        raise DeviceValidateError(f"REFUSED: systemd service {sid!r}.command violates safe alphabet", code="schema_invalid")
                    if not SYSTEMD_WORKDIR_RE.match(sobj["working_dir"]):
                        raise DeviceValidateError(f"REFUSED: systemd service {sid!r}.working_dir violates safe alphabet", code="schema_invalid")
                elif supervisor == "runit":
                    if set(uval.keys()) != {"enabled"} or not isinstance(uval["enabled"], bool):
                        raise DeviceValidateError(f"REFUSED: service {sid!r}.unit.runit invalid", code="schema_invalid")

        if "interlock" in entries:
            il_map = entries["interlock"]
            if not isinstance(il_map, dict) or not il_map:
                raise DeviceValidateError(f"REFUSED: domains.{dom_name}.entries.interlock must be a non-empty object", code="schema_invalid")
            for il_id, il_obj in il_map.items():
                if not isinstance(il_id, str) or not IDENTIFIER_RE.match(il_id):
                    raise DeviceValidateError(f"REFUSED: invalid interlock id {il_id!r}", code="schema_invalid")
                if not isinstance(il_obj, dict) or set(il_obj.keys()) != {
                    "state", "bundle", "pre_action", "defines_class", "blocks", "report"
                }:
                    raise DeviceValidateError(f"REFUSED: interlock {il_id!r} has invalid keys", code="schema_invalid")
                if (
                    il_obj["state"] != "present"
                    or not isinstance(il_obj["bundle"], str)
                    or not IDENTIFIER_RE.match(il_obj["bundle"])
                    or not isinstance(il_obj["defines_class"], str)
                    or not DEFINES_CLASS_RE.match(il_obj["defines_class"])
                    or il_obj["blocks"] != "enclosing-bundle"
                    or il_obj["report"] is not True
                ):
                    raise DeviceValidateError(f"REFUSED: interlock {il_id!r} invalid fields", code="schema_invalid")
                pa = il_obj["pre_action"]
                if not isinstance(pa, dict) or set(pa.keys()) != {"command", "expect_exit", "timeout_seconds"}:
                    raise DeviceValidateError(f"REFUSED: interlock {il_id!r}.pre_action invalid keys", code="schema_invalid")
                pcmd = pa["command"]
                if (
                    not isinstance(pcmd, list)
                    or not pcmd
                    or not isinstance(pcmd[0], str)
                    or not INTERLOCK_CMD0_RE.match(pcmd[0])
                    or any(not isinstance(a, str) or not INTERLOCK_ARG_RE.match(a) for a in pcmd)
                ):
                    raise DeviceValidateError(f"REFUSED: interlock {il_id!r}.pre_action.command invalid", code="schema_invalid")
                ee = pa["expect_exit"]
                ts = pa["timeout_seconds"]
                if isinstance(ee, bool) or not isinstance(ee, int) or ee < 0 or ee > 255:
                    raise DeviceValidateError(f"REFUSED: interlock {il_id!r}.pre_action.expect_exit invalid", code="schema_invalid")
                if isinstance(ts, bool) or not isinstance(ts, int) or ts < 1 or ts > 3600:
                    raise DeviceValidateError(f"REFUSED: interlock {il_id!r}.pre_action.timeout_seconds invalid", code="schema_invalid")

        if "unit-writer" in entries:
            uw_map = entries["unit-writer"]
            if not isinstance(uw_map, dict) or not uw_map:
                raise DeviceValidateError(f"REFUSED: domains.{dom_name}.entries.unit-writer must be a non-empty object", code="schema_invalid")
            for uk, uo in uw_map.items():
                if not isinstance(uk, str) or "\n" in uk:
                    raise DeviceValidateError(f"REFUSED: invalid unit-writer key {uk!r}", code="schema_invalid")
                if (
                    not isinstance(uo, dict)
                    or set(uo.keys()) != {"state", "writer"}
                    or uo["state"] != "present"
                    or not isinstance(uo["writer"], str)
                    or uo["writer"] not in ALLOWED_WRITERS
                ):
                    raise DeviceValidateError(f"REFUSED: invalid unit-writer entry {uk!r}", code="schema_invalid")
                writer = uo["writer"]
                if supervisor == "launchd":
                    if not UNIT_WRITER_LAUNCHD_RE.match(uk):
                        raise DeviceValidateError(f"REFUSED: launchd unit-writer key {uk!r} invalid", code="schema_invalid")
                    if uk.endswith("*") and writer == "tendcf-install":
                        raise DeviceValidateError(f"REFUSED: launchd prefix unit-writer {uk!r} forbids tendcf-install", code="schema_invalid")
                elif supervisor == "systemd":
                    if not UNIT_WRITER_SYSTEMD_RE.match(uk):
                        raise DeviceValidateError(f"REFUSED: systemd unit-writer key {uk!r} invalid", code="schema_invalid")
                    if uk.endswith("*") and writer != "cfengine":
                        raise DeviceValidateError(f"REFUSED: systemd prefix unit-writer {uk!r} requires writer='cfengine'", code="schema_invalid")
                elif supervisor == "runit":
                    if not UNIT_WRITER_RUNIT_RE.match(uk) or writer == "tendcf-install":
                        raise DeviceValidateError(f"REFUSED: runit unit-writer {uk!r} invalid", code="schema_invalid")

        if "unit-package" in entries:
            if supervisor != "systemd":
                raise DeviceValidateError(f"REFUSED: unit-package is forbidden on {supervisor!r} hosts", code="schema_invalid")
            up_map = entries["unit-package"]
            if not isinstance(up_map, dict) or not up_map:
                raise DeviceValidateError(f"REFUSED: domains.{dom_name}.entries.unit-package must be a non-empty object", code="schema_invalid")
            for pk, po in up_map.items():
                if not isinstance(pk, str) or not UNIT_PACKAGE_ID_RE.match(pk):
                    raise DeviceValidateError(f"REFUSED: invalid unit-package id {pk!r}", code="schema_invalid")
                if not isinstance(po, dict) or set(po.keys()) != {"state", "writer"} or po["state"] != "present" or po["writer"] != "dpkg":
                    raise DeviceValidateError(f"REFUSED: invalid unit-package entry {pk!r}", code="schema_invalid")


def validate_device_goal_file(
    goal_bytes: bytes,
    *,
    expected_host_key: str,
    policy_tar_bytes: bytes,
    max_schema_version: int = SUPPORTED_GOAL_SCHEMA_VERSION,
    expected_supervisor: str | None = None,
    prior_goal_doc: Mapping[str, Any] | None = None,
    enforce_push_only_consent: bool = True,
) -> tuple[dict[str, Any], bytes]:
    """Validate canonical per-host goal file against full v9 schema + device trust invariants and project `host_specific.json`."""
    if len(goal_bytes) > MAX_GOAL_FILE_BYTES:
        raise DeviceValidateError(
            f"REFUSED: goal file exceeds {MAX_GOAL_FILE_BYTES} bytes ({len(goal_bytes)})",
            code="schema_invalid",
        )
    try:
        goal_doc = _TUF.parse_canonical_json_bytes(goal_bytes, label="goal.json")
    except _TUF.TufReleaseError as exc:
        raise DeviceValidateError(str(exc), code="schema_invalid") from exc

    # 1. Dispatch on schema_version FIRST, clamping device ceiling to SUPPORTED_GOAL_SCHEMA_VERSION (Fable L4).
    effective_ceiling = min(max_schema_version, SUPPORTED_GOAL_SCHEMA_VERSION)
    sv = goal_doc.get("schema_version")
    if isinstance(sv, bool) or not isinstance(sv, int) or sv < 1:
        raise DeviceValidateError("REFUSED: goal.json schema_version must be a positive integer", code="schema_invalid")
    if sv > effective_ceiling:
        raise DeviceValidateError(
            f"REFUSED: goal.json schema_version {sv} exceeds device ceiling {effective_ceiling}",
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

    # 2. TC-11 cross-device replay check.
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

    # 4. Map §9.8 policy-tree digest binding.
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

    # 5. Agent entry check (strict release_stamp per common.schema.json).
    agent_map = dt_entries["agent"]
    if not isinstance(agent_map, dict) or set(agent_map.keys()) != {"tendcf-agent"}:
        raise DeviceValidateError("REFUSED: device-trust.agent must contain exact singleton 'tendcf-agent'", code="schema_invalid")
    agent_entry = agent_map["tendcf-agent"]
    if (
        not isinstance(agent_entry, dict)
        or set(agent_entry.keys()) != {"state", "version", "sha256"}
        or agent_entry["state"] != "present"
        or not isinstance(agent_entry["version"], str)
        or not RELEASE_STAMP_RE.match(agent_entry["version"])
        or not isinstance(agent_entry["sha256"], str)
        or not _TUF.PREFIXED_SHA256_RE.match(agent_entry["sha256"])
    ):
        raise DeviceValidateError("REFUSED: device-trust.agent.tendcf-agent invalid", code="schema_invalid")

    # 6. Advisor-key check: device's own host key must never appear in advisor-key.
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
                or not isinstance(ak_val["state"], str)
                or ak_val["state"] not in ("present", "absent")
                or not isinstance(ak_val["role"], str)
                or ak_val["role"] not in ("owner", "covered-signer")
            ):
                raise DeviceValidateError(f"REFUSED: invalid advisor-key entry {kid!r}", code="schema_invalid")

    # 7. Supervisor consistency & full v9 state-domain schema validation (Astra H5 + Fable M3).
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
    _validate_state_domains_v9(domains, supervisor=sup_name)

    # 8. Step 6 operator-tier push-only consent gate (Astra H4: baseline authentication sets
    # enforce_push_only_consent=False so an existing signed consented baseline is authenticated
    # and passed as prior_goal_doc rather than being misclassified as disk damage).
    tp_map = dt_entries["trust-policy"]
    if not isinstance(tp_map, dict) or set(tp_map.keys()) != {"consent"}:
        raise DeviceValidateError("REFUSED: device-trust.trust-policy must contain exact singleton 'consent'", code="schema_invalid")
    tp_entry = tp_map["consent"]
    if (
        not isinstance(tp_entry, dict)
        or set(tp_entry.keys()) != {"state", "tier", "local_yes_required"}
        or tp_entry["state"] != "present"
        or not isinstance(tp_entry["tier"], str)
        or tp_entry["tier"] not in ALLOWED_TIERS
        or not isinstance(tp_entry["local_yes_required"], bool)
    ):
        raise DeviceValidateError("REFUSED: device-trust.trust-policy.consent invalid", code="schema_invalid")
    # Fable L3: exact v9 schema parity ($defs/trust_domain/properties/entries if/then):
    # local_yes_required=true requires advisor-key with at least one present owner key.
    if tp_entry["local_yes_required"]:
        ak_map_req = dt_entries.get("advisor-key")
        has_present_owner = isinstance(ak_map_req, dict) and any(
            isinstance(v, dict) and v.get("state") == "present" and v.get("role") == "owner"
            for v in ak_map_req.values()
        )
        if not has_present_owner:
            raise DeviceValidateError(
                "REFUSED: local_yes_required=true requires at least one present owner entry in device-trust.advisor-key",
                code="schema_invalid",
            )
    if enforce_push_only_consent and (tp_entry["tier"] == "consented" or tp_entry["local_yes_required"]):
        raise DeviceValidateError(
            "REFUSED: Step 6 push-only validator only applies operator/managed goals with local_yes_required=false "
            "(consented/local_yes_required=true requires Step 9 local approval)",
            code="consent_required",
        )
    if enforce_push_only_consent and prior_goal_doc is not None:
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
# Device initialization, root-chain discovery, & per-host bundling
# ---------------------------------------------------------------------------


def init_device_state(
    state_dir: Path,
    *,
    bootstrap_root_bytes: bytes,
    host_id: str,
    host_key: str,
    max_schema_version: int = SUPPORTED_GOAL_SCHEMA_VERSION,
    expected_supervisor: str | None = None,
    bootstrap_owner_keys: Sequence[str] = (),
    rollback_anchor_path: Path | None = None,
    now: datetime.datetime | None = None,
) -> dict[str, Any]:
    """Initialize device `<state_dir>` (`0700`, owned by `geteuid()`) with verified `trusted-root.json` and `device-config.json`.

    Resumes cleanly ONLY if an earlier interrupted `init` wrote the exact same `bootstrap_root_bytes`
    without yet writing `device-config.json`, `hwm.json`, or `current` (Astra L1).
    """
    host_id = _validate_host_id(host_id)
    host_key = _validate_ed25519_key(host_key, label="host_key")
    parsed_boot_keys: list[str] = []
    seen_boot: set[str] = set()
    for raw_k in bootstrap_owner_keys:
        vk = _validate_ed25519_key(raw_k, label="bootstrap_owner_key")
        if vk == host_key:
            raise DeviceValidateError(
                "REFUSED: device host_key may never be a bootstrap owner key",
                code="usage_error",
                exit_code=EXIT_USAGE,
            )
        if vk not in seen_boot:
            seen_boot.add(vk)
            parsed_boot_keys.append(vk)
    boot_keys_tuple = tuple(sorted(parsed_boot_keys))
    if (
        isinstance(max_schema_version, bool)
        or not isinstance(max_schema_version, int)
        or max_schema_version < 1
        or max_schema_version > SUPPORTED_GOAL_SCHEMA_VERSION
    ):
        raise DeviceValidateError(
            f"REFUSED: max_schema_version must be an integer in 1..{SUPPORTED_GOAL_SCHEMA_VERSION}",
            code="usage_error",
            exit_code=EXIT_USAGE,
        )
    if expected_supervisor is not None and expected_supervisor not in ALLOWED_SUPERVISORS:
        raise DeviceValidateError(f"REFUSED: invalid expected_supervisor {expected_supervisor!r}", code="usage_error", exit_code=EXIT_USAGE)

    current_time = now or datetime.datetime.now(datetime.timezone.utc)
    try:
        verified_root = _TUF.verify_root_chain(bootstrap_root_bytes, root_updates=(), now=current_time)
    except _TUF.TufReleaseError as exc:
        raise DeviceValidateError(str(exc), code="tuf_error") from exc

    abs_state = _resolve_state_dir(state_dir, must_exist=False)
    normalized_anchor_str: str | None = None
    if rollback_anchor_path is not None:
        if not rollback_anchor_path.is_absolute():
            raise DeviceValidateError(
                "REFUSED: --rollback-anchor must be an absolute path outside state_dir",
                code="usage_error",
                exit_code=EXIT_USAGE,
            )
        if "\x00" in os.fspath(rollback_anchor_path) or not rollback_anchor_path.name:
            raise DeviceValidateError(
                "REFUSED: invalid --rollback-anchor path",
                code="usage_error",
                exit_code=EXIT_USAGE,
            )
        if os.path.lexists(os.fspath(rollback_anchor_path)) and os.path.islink(os.fspath(rollback_anchor_path)):
            raise DeviceValidateError(
                "REFUSED: --rollback-anchor must not be a symlink",
                code="integrity_error",
            )
        anc_parent = rollback_anchor_path.parent
        if anc_parent.exists():
            abs_anc_parent = Path(os.path.realpath(os.fspath(anc_parent)))
        else:
            abs_anc_parent = anc_parent.resolve(strict=False)
        resolved_anchor = abs_anc_parent / rollback_anchor_path.name
        if resolved_anchor == abs_state or resolved_anchor.is_relative_to(abs_state):
            raise DeviceValidateError(
                "REFUSED: --rollback-anchor must live strictly outside state_dir (independent rollback domain)",
                code="rollback_anchor_invalid",
                exit_code=EXIT_USAGE,
            )
        normalized_anchor_str = os.fspath(resolved_anchor)
    _check_privileged_ancestors(abs_state.parent, label="parent of state_dir")
    _ensure_owned_private_dir(abs_state, mode=0o700, label="state_dir")
    with _acquire_state_lock(abs_state, nonblocking=False, timeout_seconds=30.0):
        root_path = abs_state / "trusted-root.json"
        cfg_path = abs_state / "device-config.json"
        hwm_path = abs_state / "hwm.json"
        cur_link = abs_state / "current"
        if (
            os.path.lexists(os.fspath(cfg_path))
            or os.path.lexists(os.fspath(hwm_path))
            or os.path.lexists(os.fspath(cur_link))
        ):
            raise DeviceValidateError(
                f"REFUSED: device state directory {abs_state} is already initialized",
                code="already_initialized",
            )
        if os.path.lexists(os.fspath(root_path)):
            existing_root = _read_owned_state_file(
                abs_state, ("trusted-root.json",), max_bytes=_TUF.MAX_METADATA_BYTES, label="trusted-root.json"
            )
            if not hmac.compare_digest(existing_root, verified_root.raw_bytes):
                raise DeviceValidateError(
                    f"REFUSED: device state directory {abs_state} already contains a different trusted-root.json",
                    code="already_initialized",
                )
        _ensure_owned_private_dir(abs_state / "gen", mode=0o700, label="gen")
        _ensure_owned_private_dir(abs_state / "roots", mode=0o700, label="roots")
        _ensure_owned_private_dir(abs_state / "rejects", mode=0o700, label="rejects")
        _ensure_owned_private_dir(abs_state / "staging", mode=0o700, label="staging")
        cfg = DeviceConfig(
            host_id=host_id,
            host_key=host_key,
            max_schema_version=max_schema_version,
            expected_supervisor=expected_supervisor,
            created_at=_TUF.format_utc_timestamp(current_time),
            bootstrap_owner_keys=boot_keys_tuple,
            rollback_anchor_path=normalized_anchor_str,
        )
        _atomic_write_file_strict(abs_state / "roots" / f"{verified_root.version}.root.json", verified_root.raw_bytes, mode=0o600)
        _atomic_write_file_strict(root_path, verified_root.raw_bytes, mode=0o600)
        _atomic_write_file_strict(cfg_path, _TUF.jcs_bytes(cfg.to_dict()), mode=0o600)
        return {
            "status": "initialized",
            "state_dir": str(abs_state),
            "host_id": host_id,
            "host_key": host_key,
            "root_version": verified_root.version,
            "bootstrap_owner_keys": list(boot_keys_tuple),
            "rollback_anchor_path": normalized_anchor_str,
            "root_sha256": verified_root.sha256,
            "max_schema_version": max_schema_version,
            "expected_supervisor": expected_supervisor,
        }


def _discover_root_updates(
    release_dir: Path,
    *,
    current_root_version: int,
    committed_root_version: int | None = None,
    saved_roots_dir: Path | None = None,
) -> tuple[bytes, ...]:
    """Read consecutive `<N>.root.json` rotation files (`N = current_root_version + 1, ...`) from saved roots + release_dir.

    Enforces filename-level count & consecutiveness checks BEFORE reading any file bodies (Astra M2),
    bounds aggregate bytes (`MAX_ROOT_CHAIN_BYTES`), and treats saved `roots/<N>.root.json` as
    authoritative ONLY for `N <= committed_root_version` so an uncommitted saved root never blocks a
    re-cut rotation (Fable N2).
    """
    _assert_not_symlink_dir(release_dir, label="release_dir")
    hwm_root_ver = current_root_version if committed_root_version is None else max(current_root_version, committed_root_version)

    # 1. Scan filenames ONLY first to enforce step count and consecutiveness before touching file bytes!
    saved_names_by_ver: dict[int, str] = {}
    if saved_roots_dir is not None and saved_roots_dir.exists():
        rfd = _open_owned_dir_fd(saved_roots_dir, label="roots", require_private=True)
        try:
            saved_list = sorted(os.listdir(rfd))
        finally:
            os.close(rfd)
        for name in saved_list:
            m = ROOT_UPDATE_NAME_RE.match(name)
            if not m:
                continue
            ver = int(m.group(1))
            # Only saved roots pinned by durable HWM are authoritative for recovery (Fable N2).
            if current_root_version < ver <= hwm_root_ver:
                saved_names_by_ver[ver] = name

    rel_names_by_ver: dict[int, str] = {}
    for name in sorted(os.listdir(os.fspath(release_dir))):
        m = ROOT_UPDATE_NAME_RE.match(name)
        if not m:
            continue
        ver = int(m.group(1))
        if ver > current_root_version:
            rel_names_by_ver[ver] = name

    all_vers = sorted(set(saved_names_by_ver.keys()) | set(rel_names_by_ver.keys()))
    if not all_vers:
        return ()
    if len(all_vers) > MAX_ROOT_ROTATION_STEPS:
        raise DeviceValidateError(
            f"REFUSED: too many root rotation files ({len(all_vers)} > {MAX_ROOT_ROTATION_STEPS})",
            code="tuf_error",
        )
    expected_ver = current_root_version + 1
    for ver in all_vers:
        if ver != expected_ver:
            raise DeviceValidateError(
                f"REFUSED: non-consecutive root rotation chain (expected {expected_ver}.root.json, found {ver}.root.json)",
                code="tuf_error",
            )
        expected_ver += 1

    # 2. Now read bounded bytes in consecutive order, verifying aggregate chain cap.
    updates: list[bytes] = []
    total_chain_bytes = 0
    for ver in all_vers:
        saved_raw: bytes | None = None
        if ver in saved_names_by_ver:
            assert saved_roots_dir is not None
            sname = saved_names_by_ver[ver]
            saved_raw = _read_owned_state_file(
                saved_roots_dir, (sname,), max_bytes=_TUF.MAX_METADATA_BYTES, label=f"roots/{sname}"
            )
        rel_raw: bytes | None = None
        if ver in rel_names_by_ver:
            rname = rel_names_by_ver[ver]
            try:
                rel_raw = _TUF.read_file_in_dir_nofollow(
                    release_dir, (rname,), max_bytes=_TUF.MAX_METADATA_BYTES, label=rname
                )
            except _TUF.TufReleaseError as exc:
                raise DeviceValidateError(str(exc), code="tuf_error") from exc
        if saved_raw is not None and rel_raw is not None:
            if not hmac.compare_digest(saved_raw, rel_raw):
                raise DeviceValidateError(
                    f"REFUSED: conflicting root rotation {ver}.root.json vs committed roots/{ver}.root.json",
                    code="tuf_error",
                )
            chosen = saved_raw
        else:
            chosen = saved_raw if saved_raw is not None else rel_raw
        assert chosen is not None
        total_chain_bytes += len(chosen)
        if total_chain_bytes > MAX_ROOT_CHAIN_BYTES:
            raise DeviceValidateError(
                f"REFUSED: aggregate root rotation chain exceeds {MAX_ROOT_CHAIN_BYTES} bytes",
                code="tuf_error",
            )
        updates.append(chosen)
    return tuple(updates)


def bundle_host_release(release_dir: Path, *, host_id: str, out_bundle_path: Path | None = None) -> bytes:
    """Package ONLY TUF metadata + `targets/policy-tree.tar` + `targets/<host_id>.goal.json` into a deterministic tar."""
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


def _unpack_host_bundle_safely(
    bundle_bytes: bytes,
    *,
    host_id: str,
    dest_dir: Path,
    check_privileged_ancestors: bool = True,
) -> None:
    """Pre-scan raw 512-byte ustar blocks (Astra M1) and stream-unpack a per-host bundle into private `dest_dir`."""
    if not bundle_bytes or len(bundle_bytes) > MAX_BUNDLE_BYTES:
        raise DeviceValidateError(
            f"REFUSED: host bundle size invalid ({len(bundle_bytes)} bytes)",
            code="tar_unsafe",
        )
    _prescan_raw_ustar_headers(
        bundle_bytes,
        max_headers=MAX_BUNDLE_MEMBERS,
        max_total_payload=MAX_BUNDLE_BYTES,
        allow_dirs=False,
        label="host bundle",
    )
    allowed_exact = {
        "root.json",
        "timestamp.json",
        "snapshot.json",
        "targets.json",
        "targets/policy-tree.tar",
        f"targets/{host_id}.goal.json",
    }
    _ensure_owned_private_dir(dest_dir, mode=0o700, label="bundle unpack dir")
    _ensure_owned_private_dir(dest_dir / "targets", mode=0o700, label="bundle targets dir")
    seen: set[str] = set()
    member_count = 0
    total_bytes = 0
    try:
        tf = tarfile.open(fileobj=io.BytesIO(bundle_bytes), mode="r:")
    except (tarfile.TarError, OSError, EOFError) as exc:
        raise DeviceValidateError(f"REFUSED: invalid host bundle archive: {exc}", code="tar_unsafe") from exc
    with tf:
        while True:
            try:
                info = tf.next()
            except (tarfile.TarError, OSError, EOFError) as exc:
                raise DeviceValidateError(f"REFUSED: malformed tar header in host bundle: {exc}", code="tar_unsafe") from exc
            if info is None:
                break
            member_count += 1
            if member_count > MAX_BUNDLE_MEMBERS:
                raise DeviceValidateError(f"REFUSED: host bundle exceeds {MAX_BUNDLE_MEMBERS} members", code="tar_unsafe")
            if info.pax_headers:
                raise DeviceValidateError(f"REFUSED: PAX extended headers forbidden in host bundle ({info.name!r})", code="tar_unsafe")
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
            _atomic_write_file_strict(
                out_path,
                data,
                mode=0o600,
                check_parent_owner=True,
                check_privileged_ancestors=check_privileged_ancestors,
            )


# ---------------------------------------------------------------------------
# State helpers, cryptographic generation integrity verification, & apply/status
# ---------------------------------------------------------------------------


def _record_rejection(state_dir: Path, *, err: DeviceValidateError, now: datetime.datetime) -> str | None:
    """Persist a bounded sanitized rejection record under `<state_dir>/rejects/` without mutating active state."""
    rejects_dir = state_dir / "rejects"
    try:
        _ensure_owned_private_dir(rejects_dir, mode=0o700, label="rejects")
        ts_slug = now.strftime("%Y%m%dT%H%M%SZ")
        fname = f"reject-{ts_slug}-{secrets.token_hex(4)}.json"
        rec = {
            "schema_version": 1,
            "rejected_at": _TUF.format_utc_timestamp(now),
            "code": err.code,
            "message": str(err)[:1024],
        }
        _atomic_write_file_strict(rejects_dir / fname, _TUF.jcs_bytes(rec), mode=0o600)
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
    raw = _read_owned_state_file(state_dir, ("device-config.json",), max_bytes=65536, label="device-config.json")
    return DeviceConfig.from_bytes(raw)


def _load_trusted_root_bytes(state_dir: Path) -> bytes:
    return _read_owned_state_file(
        state_dir, ("trusted-root.json",), max_bytes=_TUF.MAX_METADATA_BYTES, label="trusted-root.json"
    )


def _load_effective_root_for_hwm(state_dir: Path, hwm: Any | None) -> Any:
    """Load and signature-verify the local root matching `hwm.root_version` (handling crash between HWM and trusted-root swap)."""
    trusted_bytes = _load_trusted_root_bytes(state_dir)
    try:
        r_signed, r_sigs, cur_root = _TUF._parse_root_structure(trusted_bytes, label="trusted-root.json")
        _TUF.verify_role_signatures(
            "root",
            r_signed,
            r_sigs,
            keys=cur_root.keys,
            role_spec=cur_root.roles["root"],
            label="trusted-root.json",
        )
    except _TUF.TufReleaseError as exc:
        raise DeviceValidateError(str(exc), code="integrity_error") from exc

    if hwm is None or cur_root.version == hwm.root_version:
        if hwm is not None and not hmac.compare_digest(cur_root.sha256, hwm.root_sha256):
            raise DeviceValidateError(
                "REFUSED: trusted-root.json digest mismatches durable hwm.json",
                code="integrity_error",
            )
        return cur_root

    if cur_root.version > hwm.root_version:
        raise DeviceValidateError(
            f"REFUSED: trusted-root.json v{cur_root.version} is ahead of durable hwm.json root v{hwm.root_version}",
            code="integrity_error",
        )

    # Crash-recovery case: hwm.json advanced to root v(N+k) before trusted-root.json was swapped;
    # walk verified roots/<N+1..N+k>.root.json from trusted-root.json (without failing on expiry for status/run).
    roots_dir = state_dir / "roots"
    current = cur_root
    for ver in range(cur_root.version + 1, hwm.root_version + 1):
        upd_bytes = _read_owned_state_file(
            roots_dir, (f"{ver}.root.json",), max_bytes=_TUF.MAX_METADATA_BYTES, label=f"roots/{ver}.root.json"
        )
        try:
            u_signed, u_sigs, nxt = _TUF._parse_root_structure(upd_bytes, label=f"roots/{ver}.root.json")
            if nxt.version != current.version + 1:
                raise _TUF.TufReleaseError(f"REFUSED: roots/{ver}.root.json version mismatch")
            _TUF.verify_role_signatures(
                "root", u_signed, u_sigs, keys=current.keys, role_spec=current.roles["root"], label=f"roots/{ver}.root.json (old)"
            )
            _TUF.verify_role_signatures(
                "root", u_signed, u_sigs, keys=nxt.keys, role_spec=nxt.roles["root"], label=f"roots/{ver}.root.json (new)"
            )
        except _TUF.TufReleaseError as exc:
            raise DeviceValidateError(str(exc), code="integrity_error") from exc
        current = nxt
    if not hmac.compare_digest(current.sha256, hwm.root_sha256):
        raise DeviceValidateError(
            f"REFUSED: roots/{hwm.root_version}.root.json digest mismatches durable hwm.json",
            code="integrity_error",
        )
    return current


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


def _has_any_committed_generation(state_dir: Path) -> bool:
    gen_dir = state_dir / "gen"
    if not gen_dir.exists():
        return False
    gfd = _open_owned_dir_fd(gen_dir, label="gen", require_private=True)
    try:
        names = os.listdir(gfd)
    finally:
        os.close(gfd)
    for name in names:
        if GEN_DIR_NAME_RE.match(name):
            return True
    return False


def _cleanup_stale_tmp_generations(gen_root: Path) -> None:
    """Remove leftover `.tmp-*` or `.old-*` staging directories inside `<state_dir>/gen/` strictly via mount-aware descriptor checks (R28 H4)."""
    try:
        names = list(os.listdir(os.fspath(gen_root)))
    except OSError:
        return
    abs_state = gen_root.parent
    for name in names:
        if name.startswith((".tmp-", ".old-")):
            _clear_gen_entry_mount_safe(abs_state, name)


@contextlib.contextmanager
def _acquire_staging_coord_lock(
    staging_root: Path,
    *,
    nonblocking: bool = False,
    timeout_seconds: float = 10.0,
) -> Iterator[bool]:
    """Short bounded coordination lock serializing staging registration and reclamation (Astra R4 M1/M2, R5 M1)."""
    pfd = _open_owned_dir_fd(staging_root, label="staging", require_private=True)
    lflags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        cfd = os.open(".coord.lock", lflags, 0o600, dir_fd=pfd)
    except OSError as exc:
        os.close(pfd)
        raise DeviceValidateError(f"REFUSED: cannot open staging coordination lock: {exc}", code="io_error") from exc
    os.close(pfd)
    try:
        st = os.fstat(cfd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid():
            raise DeviceValidateError("REFUSED: invalid staging coordination lock file", code="integrity_error")
        os.fchmod(cfd, 0o600)
        deadline = time.monotonic() + max(0.0, timeout_seconds)
        acquired = False
        while True:
            try:
                fcntl.flock(cfd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                acquired = True
                break
            except BlockingIOError:
                if nonblocking:
                    yield False
                    return
                if time.monotonic() >= deadline:
                    raise DeviceValidateError(
                        f"REFUSED: timed out waiting for staging coordination lock in {staging_root} after {timeout_seconds:.1f}s",
                        code="lock_timeout",
                        exit_code=EXIT_LOCK_TIMEOUT,
                    )
                time.sleep(0.02)
        try:
            yield True
        finally:
            if acquired:
                try:
                    fcntl.flock(cfd, fcntl.LOCK_UN)
                except OSError:
                    pass
    finally:
        os.close(cfd)


def _reclaim_abandoned_staging_locked(staging_root: Path, *, exclude_name: str | None = None) -> None:
    """Reclaim abandoned `tendcf-apply-*` dirs while holding `_acquire_staging_coord_lock` (zero registration race)."""
    sfd = _open_owned_dir_fd(staging_root, label="staging", require_private=True)
    try:
        names = list(os.listdir(sfd))
    finally:
        os.close(sfd)
    lflags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0)
    for name in names:
        if not name.startswith("tendcf-apply-") or name == exclude_name:
            continue
        entry = staging_root / name
        lock_file = entry / ".active.lock"
        if os.path.lexists(os.fspath(lock_file)):
            lfd: int | None = None
            try:
                lfd = os.open(os.fspath(lock_file), lflags)
                st_l = os.fstat(lfd)
                if not stat.S_ISREG(st_l.st_mode):
                    continue
                fcntl.flock(lfd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                # Live concurrent pre-lock unpacker holds this staging dir; preserve it!
                continue
            except OSError:
                continue
            finally:
                if lfd is not None:
                    try:
                        fcntl.flock(lfd, fcntl.LOCK_UN)
                    except OSError:
                        pass
                    os.close(lfd)
        # Under .coord.lock, no producer can be mid-registration: either unlocked or crashed before locking!
        shutil.rmtree(os.fspath(entry), ignore_errors=True)


def _cleanup_abandoned_staging(
    staging_root: Path,
    *,
    exclude_name: str | None = None,
    nonblocking: bool = True,
    timeout_seconds: float = 10.0,
) -> bool:
    """Safely reclaim abandoned `tendcf-apply-*` dirs; non-blocking by default so state-lock holders never stall (Astra R5 M1)."""
    if not staging_root.exists():
        return False
    try:
        with _acquire_staging_coord_lock(
            staging_root, nonblocking=nonblocking, timeout_seconds=timeout_seconds
        ) as locked:
            if not locked:
                return False
            _reclaim_abandoned_staging_locked(staging_root, exclude_name=exclude_name)
            return True
    except DeviceValidateError:
        return False


@contextlib.contextmanager
def _locked_staging_dir(staging_parent: str | None, *, timeout_seconds: float = 30.0) -> Iterator[Path]:
    """Reclaim abandoned staging dirs FIRST, then register a locked private `0o700` staging dir (bounded wait; Astra R5 M1)."""
    if staging_parent is None:
        with tempfile.TemporaryDirectory(prefix="tendcf-apply-") as tmp_root:
            tmp_dir = Path(tmp_root)
            os.chmod(os.fspath(tmp_dir), 0o700)
            yield tmp_dir
        return

    staging_root = Path(staging_parent)
    lock_fd: int | None = None
    tmp_dir: Path | None = None
    with _acquire_staging_coord_lock(staging_root, nonblocking=False, timeout_seconds=timeout_seconds):
        # Astra M2: reclaim abandoned bundles BEFORE allocating or writing the incoming bundle!
        _reclaim_abandoned_staging_locked(staging_root)
        try:
            tmp_dir = Path(tempfile.mkdtemp(prefix="tendcf-apply-", dir=staging_parent))
            os.chmod(os.fspath(tmp_dir), 0o700)
            lflags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
            lock_fd = os.open(os.fspath(tmp_dir / ".active.lock"), lflags, 0o600)
            fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            if lock_fd is not None:
                os.close(lock_fd)
            if tmp_dir is not None:
                shutil.rmtree(os.fspath(tmp_dir), ignore_errors=True)
            raise DeviceValidateError(f"REFUSED: cannot create/lock staging dir: {exc}", code="io_error") from exc
    try:
        yield tmp_dir
    finally:
        if lock_fd is not None:
            try:
                fcntl.flock(lock_fd, fcntl.LOCK_UN)
            except OSError:
                pass
            os.close(lock_fd)
        if tmp_dir is not None:
            shutil.rmtree(os.fspath(tmp_dir), ignore_errors=True)


def _prune_old_generations(gen_root: Path, *, keep_active: str, max_retained: int = MAX_RETAINED_GENERATIONS) -> None:
    """Prune superseded committed generations under `<state_dir>/gen/` strictly via mount-aware descriptor checks (R28 H4 + Fable L9)."""
    try:
        names = list(os.listdir(os.fspath(gen_root)))
    except OSError:
        return
    committed: list[tuple[int, str]] = []
    for name in names:
        if name == keep_active or not GEN_DIR_NAME_RE.match(name):
            continue
        ver = int(name.split("-", 1)[0])
        committed.append((ver, name))
    committed.sort(reverse=True)
    abs_state = gen_root.parent
    for _ver, old_name in committed[max(0, max_retained - 1) :]:
        _clear_gen_entry_mount_safe(abs_state, old_name)


def _verify_generation_at_dfd(
    gen_leaf_dfd: int,
    *,
    policy_dir_label: Path,
    cfg: DeviceConfig,
    eff_root: Any,
    hwm: Any,
    expected_gen_name: str,
    require_hwm_match: bool = True,
    err_code: str = "integrity_error",
) -> tuple[GenerationMeta, dict[str, Any], bytes, bytes]:
    """Shared descriptor-based cryptographic & content verifier for ordinary `current`, fast refresh, and roll-forward recovery (R33 H1/H2)."""
    try:
        meta_raw = _read_owned_regular_file_at_dfd(gen_leaf_dfd, "release-meta.json", max_bytes=262144, label="release-meta.json")
        targets_bytes = _read_owned_regular_file_at_dfd(
            gen_leaf_dfd, "targets.json", max_bytes=_TUF.MAX_METADATA_BYTES, label="targets.json"
        )
        goal_bytes = _read_owned_regular_file_at_dfd(gen_leaf_dfd, "goal.json", max_bytes=MAX_GOAL_FILE_BYTES, label="goal.json")
        tar_bytes = _read_owned_regular_file_at_dfd(
            gen_leaf_dfd, "policy-tree.tar", max_bytes=MAX_POLICY_TAR_TOTAL_BYTES, label="policy-tree.tar"
        )
    except DeviceValidateError as exc:
        if err_code != exc.code:
            raise DeviceValidateError(str(exc), code=err_code) from exc
        raise

    try:
        tgt_doc = _TUF.parse_canonical_json_bytes(targets_bytes, label="generation targets.json")
        tgt_signed, tgt_sigs = _TUF._validate_envelope(tgt_doc, expected_type="targets", label="generation targets.json")
        _TUF.verify_role_signatures(
            "targets",
            tgt_signed,
            tgt_sigs,
            keys=eff_root.keys,
            role_spec=eff_root.roles["targets"],
            label="generation targets.json",
        )
    except _TUF.TufReleaseError as exc:
        raise DeviceValidateError(str(exc), code=err_code) from exc

    tgt_custom = tgt_signed.get("custom")
    if not isinstance(tgt_custom, dict):
        raise DeviceValidateError("REFUSED: generation targets.json missing custom object", code=err_code)
    try:
        meta = GenerationMeta.from_bytes(meta_raw, custom=tgt_custom)
    except DeviceValidateError as exc:
        if err_code != exc.code:
            raise DeviceValidateError(str(exc), code=err_code) from exc
        raise
    derived_gen_name = f"{meta.release_version}-{meta.targets_sha256[:16]}"
    if expected_gen_name != derived_gen_name:
        raise DeviceValidateError(
            f"REFUSED: generation name {expected_gen_name!r} != release-meta identity {derived_gen_name!r}",
            code=err_code,
        )
    if meta.host_id != cfg.host_id or not hmac.compare_digest(meta.host_key, cfg.host_key):
        raise DeviceValidateError("REFUSED: generation host identity mismatches device-config.json", code=err_code)

    actual_targets_sha = _TUF.sha256_hex(targets_bytes)
    if not hmac.compare_digest(actual_targets_sha, meta.targets_sha256):
        raise DeviceValidateError("REFUSED: generation targets.json SHA-256 mismatches release-meta.json", code=err_code)
    if require_hwm_match:
        if meta.release_version != hwm.targets_version or not hmac.compare_digest(actual_targets_sha, hwm.targets_sha256):
            raise DeviceValidateError(
                f"REFUSED: current generation v{meta.release_version} mismatches durable HWM v{hwm.targets_version}",
                code=err_code,
            )

    if tgt_signed.get("version") != meta.release_version:
        raise DeviceValidateError("REFUSED: generation targets.json version mismatches release-meta.json", code=err_code)
    signed_targets = tgt_signed.get("targets")
    if not isinstance(signed_targets, dict):
        raise DeviceValidateError("REFUSED: generation targets.json missing targets map", code=err_code)
    pol_entry = signed_targets.get("targets/policy-tree.tar")
    goal_entry = signed_targets.get(f"targets/{cfg.host_id}.goal.json")
    if not isinstance(pol_entry, dict) or not isinstance(goal_entry, dict):
        raise DeviceValidateError("REFUSED: generation targets.json missing policy-tree or host goal entry", code=err_code)
    pol_exp_len = pol_entry.get("length")
    pol_exp_sha = pol_entry.get("hashes", {}).get("sha256") if isinstance(pol_entry.get("hashes"), dict) else None
    goal_exp_len = goal_entry.get("length")
    goal_exp_sha = goal_entry.get("hashes", {}).get("sha256") if isinstance(goal_entry.get("hashes"), dict) else None
    if (
        len(tar_bytes) != pol_exp_len
        or not isinstance(pol_exp_sha, str)
        or not hmac.compare_digest(_TUF.sha256_hex(tar_bytes), pol_exp_sha)
        or not hmac.compare_digest(_TUF.sha256_hex(tar_bytes), meta.policy_tar_sha256)
    ):
        raise DeviceValidateError("REFUSED: generation policy-tree.tar mismatches signed targets.json or release-meta.json", code=err_code)
    if (
        len(goal_bytes) != goal_exp_len
        or not isinstance(goal_exp_sha, str)
        or not hmac.compare_digest(_TUF.sha256_hex(goal_bytes), goal_exp_sha)
        or not hmac.compare_digest(_TUF.sha256_hex(goal_bytes), meta.goal_sha256)
    ):
        raise DeviceValidateError("REFUSED: generation goal.json mismatches signed targets.json or release-meta.json", code=err_code)

    goal_doc, projection_bytes = validate_device_goal_file(
        goal_bytes,
        expected_host_key=cfg.host_key,
        policy_tar_bytes=tar_bytes,
        max_schema_version=cfg.max_schema_version,
        expected_supervisor=cfg.expected_supervisor,
        enforce_push_only_consent=False,
    )
    if not hmac.compare_digest(_TUF.sha256_hex(projection_bytes), meta.projection_sha256):
        raise DeviceValidateError("REFUSED: re-projected host_specific.json SHA-256 mismatches release-meta.json", code=err_code)
    if meta.schema_version != int(goal_doc["schema_version"]):
        raise DeviceValidateError("REFUSED: release-meta.json schema_version mismatches goal.json", code=err_code)

    try:
        verify_extracted_policy_tree(policy_dir_label, tar_bytes, parent_dfd=gen_leaf_dfd, subdir_name="policy")
    except DeviceValidateError as exc:
        if err_code != exc.code:
            raise DeviceValidateError(str(exc), code=err_code) from exc
        raise
    return meta, goal_doc, goal_bytes, projection_bytes


def verify_current_generation(
    state_dir: Path,
    *,
    config: DeviceConfig | None = None,
    hwm: Any | None = None,
    require_hwm_match: bool = True,
) -> tuple[str, GenerationMeta, dict[str, Any], bytes, bytes] | None:
    """Cryptographically verify active `current` generation from `hwm.json -> targets.json -> goal & tar -> policy/`."""
    abs_state = _resolve_state_dir(state_dir, must_exist=True)
    cfg = config or _load_device_config(abs_state)
    gen_name = _resolve_current_gen_name(abs_state)
    if gen_name is None:
        if hwm is None and _has_any_committed_generation(abs_state):
            raise DeviceValidateError(
                "REFUSED: committed generation exists under gen/ without durable hwm.json",
                code="integrity_error",
            )
        if hwm is not None and require_hwm_match:
            raise DeviceValidateError(
                f"REFUSED: durable hwm.json (v{hwm.targets_version}) exists without active current generation (incomplete promotion)",
                code="integrity_error",
            )
        return None
    if hwm is None:
        raise DeviceValidateError(
            "REFUSED: active current generation exists without durable hwm.json (rollback protection intact)",
            code="integrity_error",
        )

    eff_root = _load_effective_root_for_hwm(abs_state, hwm)
    state_dfd = _open_owned_dir_fd(abs_state, label="state_dir")
    try:
        gen_dfd = _open_owned_subdir_at(state_dfd, "gen", label="gen", require_private=False, create_if_missing=False)
        try:
            leaf_dfd = _open_owned_subdir_at(gen_dfd, gen_name, label=f"gen/{gen_name}", require_private=False, create_if_missing=False)
            try:
                meta, goal_doc, goal_bytes, projection_bytes = _verify_generation_at_dfd(
                    leaf_dfd,
                    policy_dir_label=abs_state / "gen" / gen_name / "policy",
                    cfg=cfg,
                    eff_root=eff_root,
                    hwm=hwm,
                    expected_gen_name=gen_name,
                    require_hwm_match=require_hwm_match,
                    err_code="integrity_error",
                )
            finally:
                os.close(leaf_dfd)
        finally:
            os.close(gen_dfd)
    finally:
        os.close(state_dfd)
    return gen_name, meta, goal_doc, goal_bytes, projection_bytes


def _goal_requires_local_consent(goal_doc: Mapping[str, Any] | None) -> bool:
    """Return True if a validated v9 goal file declares `consented` tier or `local_yes_required: true`."""
    if not isinstance(goal_doc, Mapping):
        return False
    dt = goal_doc.get("domains", {}).get("device-trust", {})
    if not isinstance(dt, Mapping):
        return False
    tp_map = dt.get("entries", {}).get("trust-policy", {})
    if not isinstance(tp_map, Mapping):
        return False
    tp = tp_map.get("consent", {})
    if not isinstance(tp, Mapping):
        return False
    return tp.get("tier") == "consented" or tp.get("local_yes_required") is True


def _approval_paths(abs_state: Path) -> tuple[Path, Path]:
    """Return `(approval_root, store_dir)` inside `<state_dir>/approval`."""
    approval_root = abs_state / "approval"
    return approval_root, approval_root / "replay-store"


def _consent_marker_path(abs_state: Path) -> Path:
    """Durable enrollment marker in `<state_dir>/` outside `<state_dir>/approval/` (H1)."""
    return abs_state / "consent-enrolled.json"


def _is_consent_enrolled(abs_state: Path) -> bool:
    """True when the local enrollment marker exists on the state volume."""
    return os.path.lexists(os.fspath(_consent_marker_path(abs_state)))


def _validate_consent_enrolled_marker_bytes(raw: bytes, cfg: DeviceConfig) -> dict[str, Any]:
    """Unified canonical byte-level validator for `consent-enrolled.json` shared by path & dir-fd readers (R25 M4)."""
    try:
        doc = _TUF.parse_canonical_json_bytes(raw, label="consent-enrolled.json")
    except _TUF.TufReleaseError as exc:
        raise DeviceValidateError(str(exc), code="integrity_error") from exc
    if (
        not isinstance(doc, dict)
        or not _AE._is_exact_int(doc.get("schema_version"))
        or doc.get("schema_version") != 1
        or doc.get("enrolled") is not True
        or doc.get("host_id") != cfg.host_id
        or not isinstance(doc.get("host_key"), str)
        or not _AE.KEY_ID_RE.match(doc["host_key"])
        or not hmac.compare_digest(doc["host_key"], cfg.host_key)
    ):
        raise DeviceValidateError("REFUSED: consent-enrolled.json is corrupt or mismatches device identity", code="integrity_error")
    return doc


def _verify_consent_enrolled_marker(abs_state: Path, cfg: DeviceConfig) -> dict[str, Any] | None:
    """Validate `<state_dir>/consent-enrolled.json` if present (nofollow, owned, canonical JSON; R25 M4)."""
    marker = _consent_marker_path(abs_state)
    if not os.path.lexists(os.fspath(marker)):
        return None
    raw = _read_owned_state_file(abs_state, ("consent-enrolled.json",), max_bytes=65536, label="consent-enrolled.json")
    return _validate_consent_enrolled_marker_bytes(raw, cfg)


def _write_consent_enrolled_marker(
    abs_state: Path,
    cfg: DeviceConfig,
    *,
    now: datetime.datetime,
) -> None:
    """Atomically persist `<state_dir>/consent-enrolled.json` with parent fsync."""
    doc = {
        "schema_version": 1,
        "enrolled": True,
        "host_id": cfg.host_id,
        "host_key": cfg.host_key,
        "enrolled_at": _TUF.format_utc_timestamp(now),
    }
    _atomic_write_file_strict(_consent_marker_path(abs_state), _TUF.jcs_bytes(doc), mode=0o600)


def _atomic_write_file_at_dfd(
    pfd: int,
    fname: str,
    data: bytes,
    *,
    mode: int = 0o600,
    label: str = "",
) -> None:
    """Atomically write bytes inside an already-pinned directory fd (`O_CREAT|O_EXCL|O_NOFOLLOW`, `fsync`, `rename`, parent `fsync`; R23 H5)."""
    if not fname or fname in (".", "..") or "/" in fname or "\x00" in fname:
        raise DeviceValidateError(f"REFUSED: invalid output filename {fname!r}", code="usage_error", exit_code=EXIT_USAGE)
    desc = label or fname
    tmp_name = f".{fname}.tmp-{os.getpid()}-{secrets.token_hex(8)}"
    wflags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(tmp_name, wflags, mode, dir_fd=pfd)
    except OSError as exc:
        raise DeviceValidateError(f"REFUSED: cannot create temp file for {desc}: {exc}", code="io_error") from exc
    try:
        os.fchmod(fd, mode)
        view = memoryview(data)
        written = 0
        while written < len(view):
            n = os.write(fd, view[written:])
            if n <= 0:
                raise OSError(f"short write to {desc}")
            written += n
        _fsync_fd_strict(fd, label=desc)
    except BaseException:
        try:
            os.close(fd)
        except OSError:
            pass
        try:
            os.unlink(tmp_name, dir_fd=pfd)
        except OSError:
            pass
        raise
    os.close(fd)
    try:
        os.replace(tmp_name, fname, src_dir_fd=pfd, dst_dir_fd=pfd)
    except OSError as exc:
        try:
            os.unlink(tmp_name, dir_fd=pfd)
        except OSError:
            pass
        raise DeviceValidateError(f"REFUSED: atomic replace failed for {desc}: {exc}", code="io_error") from exc
    _fsync_dir_fd_strict(pfd, label=f"parent of {desc}")


def _open_owned_subdir_at(
    pfd: int,
    name: str,
    *,
    label: str,
    require_private: bool = True,
    create_if_missing: bool = False,
    mode: int = 0o700,
) -> int:
    """Open (or privately create) a single child directory strictly relative to pinned `pfd` (`O_DIRECTORY|O_NOFOLLOW`; R23 H5)."""
    if not name or name in (".", "..") or "/" in name or "\x00" in name:
        raise DeviceValidateError(f"REFUSED: invalid subdirectory name {name!r}", code="usage_error", exit_code=EXIT_USAGE)
    dflags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    created = False
    if create_if_missing:
        try:
            os.mkdir(name, mode, dir_fd=pfd)
            created = True
        except FileExistsError:
            pass
        except OSError as exc:
            raise DeviceValidateError(f"REFUSED: cannot create {label} directory: {exc}", code="io_error") from exc
    try:
        dfd = os.open(name, dflags, dir_fd=pfd)
    except OSError as exc:
        raise DeviceValidateError(f"REFUSED: unsafe or missing {label} directory: {exc}", code="integrity_error") from exc
    try:
        st = os.fstat(dfd)
        if not stat.S_ISDIR(st.st_mode):
            raise DeviceValidateError(f"REFUSED: {label} is not a directory", code="integrity_error")
        if st.st_uid != os.geteuid():
            raise DeviceValidateError(
                f"REFUSED: {label} owned by uid {st.st_uid} != expected uid {os.geteuid()}",
                code="integrity_error",
            )
        if created:
            os.fchmod(dfd, mode)
            _fsync_dir_fd_strict(dfd, label=label)
            _fsync_dir_fd_strict(pfd, label=f"parent of {label}")
        elif require_private and (st.st_mode & 0o077):
            raise DeviceValidateError(
                f"REFUSED: {label} has unsafe permissions 0o{stat.S_IMODE(st.st_mode):o}",
                code="integrity_error",
            )
        elif not require_private and (st.st_mode & 0o022):
            raise DeviceValidateError(
                f"REFUSED: {label} has unsafe group/world-writable permissions 0o{stat.S_IMODE(st.st_mode):o}",
                code="integrity_error",
            )
    except BaseException:
        os.close(dfd)
        raise
    return dfd


def _state_authority_path(abs_state: Path) -> Path:
    return abs_state / "consent-authority.json"


def _pending_state_authority_path(abs_state: Path) -> Path:
    return abs_state / "consent-authority.pending.json"


def _state_instance_sha256(instance_id: str) -> str:
    return "sha256:" + hashlib.sha256(instance_id.encode("ascii")).hexdigest()


def _read_state_authority_tokens_at_dfd(
    sfd: int,
    *,
    expected_host_key: str | None = None,
) -> tuple[str, str | None] | None:
    """Strictly read `<state_dir>/consent-authority.json` via pinned `sfd` (R23 M2 + H3 + H5).

    Returns `None` ONLY on genuine `FileNotFoundError`. Propagates transient I/O errors as
    `state_authority_unreadable` and corrupt/unsafe/mismatched metadata as `state_authority_corrupt`.
    """
    name = "consent-authority.json"
    try:
        raw = _AE._read_regular_file_at(
            sfd,
            name,
            max_bytes=4096,
            label=name,
            require_owned=True,
            require_private=True,
        )
    except FileNotFoundError:
        return None
    except OSError as exc:
        if exc.errno is not None and exc.errno not in (errno.ELOOP, errno.EISDIR, errno.ENOTDIR):
            raise _AE.StoreRollbackError(
                "state_authority_unreadable",
                f"state authority token unreadable (I/O error): {exc}",
            ) from exc
        raise _AE.StoreRollbackError(
            "state_authority_corrupt",
            f"state authority token unsafe or invalid: {exc}",
        ) from exc
    except _AE.EnforcementError as exc:
        raise _AE.StoreRollbackError(
            "state_authority_corrupt",
            f"state authority token invalid: {exc}",
        ) from exc

    try:
        doc = _AE.parse_strict_json(raw)
    except _AE.EnforcementError as exc:
        raise _AE.StoreRollbackError(
            "state_authority_corrupt",
            f"state authority token JSON corrupt: {exc}",
        ) from exc

    if not isinstance(doc, dict):
        raise _AE.StoreRollbackError("state_authority_corrupt", "state authority token must be a JSON object")
    req_keys = {"schema_version", "host_key", "instance_id"}
    opt_keys = {"staged_instance_id"}
    if not req_keys.issubset(doc) or not set(doc).issubset(req_keys | opt_keys):
        raise _AE.StoreRollbackError("state_authority_corrupt", "state authority token has unexpected keys")
    if (
        not _AE._is_exact_int(doc["schema_version"])
        or doc["schema_version"] != 1
        or not isinstance(doc["host_key"], str)
        or not _AE.KEY_ID_RE.match(doc["host_key"])
        or not isinstance(doc["instance_id"], str)
        or not _AE.RAW_SHA256_HEX_RE.match(doc["instance_id"])
    ):
        raise _AE.StoreRollbackError("state_authority_corrupt", "state authority token has invalid fields")
    staged = doc.get("staged_instance_id")
    if staged is not None:
        if not isinstance(staged, str) or not _AE.RAW_SHA256_HEX_RE.match(staged):
            raise _AE.StoreRollbackError("state_authority_corrupt", "state authority staged_instance_id invalid")
    if expected_host_key is not None and not hmac.compare_digest(doc["host_key"], expected_host_key):
        raise _AE.StoreRollbackError("state_authority_corrupt", "state authority token host_key mismatch")
    return doc["instance_id"], staged


def _read_state_authority_tokens(
    abs_state: Path,
    *,
    expected_host_key: str | None = None,
) -> tuple[str, str | None] | None:
    """Strictly read `(instance_id, staged_instance_id)` from `<state_dir>/consent-authority.json` (R23 M2 + H3)."""
    try:
        sfd = _open_owned_dir_fd(abs_state, label="state_dir", require_private=True)
    except DeviceValidateError as exc:
        cause = exc.__cause__
        if isinstance(cause, FileNotFoundError):
            return None
        if isinstance(cause, OSError) and cause.errno is not None and cause.errno not in (errno.ELOOP, errno.EISDIR, errno.ENOTDIR):
            raise _AE.StoreRollbackError("state_authority_unreadable", f"state_dir unreadable: {exc}") from exc
        raise _AE.StoreRollbackError("state_authority_corrupt", f"state_dir invalid: {exc}") from exc
    try:
        return _read_state_authority_tokens_at_dfd(sfd, expected_host_key=expected_host_key)
    finally:
        os.close(sfd)


def _read_state_authority_instance_id(
    abs_state: Path,
    *,
    expected_host_key: str | None = None,
) -> str | None:
    """Strictly read primary `instance_id` from `<state_dir>/consent-authority.json`; return `None` only when absent (R23 M2)."""
    toks = _read_state_authority_tokens(abs_state, expected_host_key=expected_host_key)
    return toks[0] if toks is not None else None


def _write_state_authority_at_dfd(
    sfd: int,
    host_key: str,
    instance_id: str,
    *,
    staged_instance_id: str | None = None,
) -> str:
    """Atomically persist `consent-authority.json` via pinned `sfd` (mode 0600, fsynced) and return active/staged SHA-256 (R23 H3 + H5)."""
    doc: dict[str, Any] = {
        "schema_version": 1,
        "host_key": host_key,
        "instance_id": instance_id,
    }
    if staged_instance_id is not None:
        doc["staged_instance_id"] = staged_instance_id
    _atomic_write_file_at_dfd(sfd, "consent-authority.json", _TUF.jcs_bytes(doc), mode=0o600, label="consent-authority.json")
    return _state_instance_sha256(staged_instance_id if staged_instance_id is not None else instance_id)


def _write_state_authority_instance_id(
    abs_state: Path,
    host_key: str,
    instance_id: str,
    *,
    staged_instance_id: str | None = None,
) -> str:
    """Atomically persist `<state_dir>/consent-authority.json` (mode 0600, fsynced) and return its SHA-256 pin."""
    sfd = _open_owned_dir_fd(abs_state, label="state_dir", require_private=True)
    try:
        return _write_state_authority_at_dfd(sfd, host_key, instance_id, staged_instance_id=staged_instance_id)
    finally:
        os.close(sfd)


def _write_pending_state_authority_at_dfd(
    sfd: int,
    *,
    host_key: str,
    nonce: str,
    instance_id: str,
) -> str:
    """Persist pending recovery destination token strictly through pinned `sfd` (R24 H3)."""
    doc = {
        "schema_version": 1,
        "host_key": host_key,
        "nonce": nonce,
        "instance_id": instance_id,
    }
    _atomic_write_file_at_dfd(
        sfd,
        "consent-authority.pending.json",
        _TUF.jcs_bytes(doc),
        mode=0o600,
        label="consent-authority.pending.json",
    )
    return _state_instance_sha256(instance_id)


def _write_pending_state_authority(
    abs_state: Path,
    *,
    host_key: str,
    nonce: str,
    instance_id: str,
) -> str:
    """Persist pending recovery destination token inside the issuing `<state_dir>` (R22 H1 + M1)."""
    sfd = _open_owned_dir_fd(abs_state, label="state_dir", require_private=True)
    try:
        return _write_pending_state_authority_at_dfd(sfd, host_key=host_key, nonce=nonce, instance_id=instance_id)
    finally:
        os.close(sfd)


def _cleanup_old_store_generations_at_dfd(sfd: int, keep_generation: int) -> None:
    """Remove older `replay-store.v*.json` files strictly relative to pinned `sfd` (R24 H4)."""
    keep_name = f"replay-store.v{keep_generation}.json"
    try:
        names = list(os.listdir(sfd))
    except OSError:
        return
    removed = False
    for name in names:
        if name != keep_name and _AE.STORE_VERSION_FILE_RE.match(name):
            try:
                os.unlink(name, dir_fd=sfd)
                removed = True
            except OSError:
                pass
    if removed:
        try:
            _fsync_dir_fd_strict(sfd, label="approval replay-store")
        except (OSError, DeviceValidateError):
            pass


def _read_linux_fd_mount_id(fd: int) -> int | None:
    """Best-effort Linux `/proc/self/fdinfo/<fd>` `mnt_id` lookup to detect same-filesystem bind mounts (R25 H4)."""
    if sys.platform != "linux":
        return None
    try:
        with open(f"/proc/self/fdinfo/{fd}", "r", encoding="ascii", errors="replace") as fh:
            for line in fh:
                if line.startswith("mnt_id:"):
                    return int(line.split(":", 1)[1].strip())
    except (OSError, ValueError):
        return None
    return None


def _rmtree_at_dfd(
    parent_dfd: int,
    name: str,
    *,
    expected_dev: int | None = None,
    expected_mnt_id: int | None = None,
    expected_root_ino: int | None = None,
    preserve_on_partial: frozenset[str] = frozenset(),
    _depth: int = 0,
) -> bool:
    """Recursively remove a child strictly within the staging filesystem & mount boundary (R32 M4 + R30 H4 + R26 H2).

    Declines traversal across any mount boundary (different `st_dev`, Linux `mnt_id` mismatch or unavailable
    Linux `mnt_id` including same-filesystem bind mounts, or parent `..` inode mismatch) and, when
    `expected_root_ino` is given at `_depth == 0`, refuses to touch or delete any entry whose inode does not
    match `expected_root_ino`. When `preserve_on_partial` names root-level registration entries (e.g. `.run.lock`,
    `.tendcf-run-v2.json`), removes them ONLY AFTER every other child succeeds so deferred retries remain valid.
    Returns True iff `name` was removed (or already absent), False otherwise.
    """
    if _depth > 64 or not name or name in (".", "..") or "/" in name or "\x00" in name:
        return False
    try:
        parent_st = os.fstat(parent_dfd)
    except OSError:
        return False
    if expected_dev is None:
        expected_dev = parent_st.st_dev
    require_mnt_id = sys.platform == "linux"
    if expected_mnt_id is None:
        expected_mnt_id = _read_linux_fd_mount_id(parent_dfd)
    if require_mnt_id and expected_mnt_id is None:
        return False
    try:
        st = os.lstat(name, dir_fd=parent_dfd)
    except FileNotFoundError:
        return True
    except OSError:
        return False
    if _depth == 0 and expected_root_ino is not None and (st.st_dev != expected_dev or st.st_ino != expected_root_ino):
        return False
    if not stat.S_ISDIR(st.st_mode):
        if _depth == 0 and expected_root_ino is not None:
            return False
        try:
            os.unlink(name, dir_fd=parent_dfd)
            return True
        except OSError:
            return False
    if st.st_dev != expected_dev:
        return False
    dflags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        cfd = os.open(name, dflags, dir_fd=parent_dfd)
    except OSError:
        return False
    try:
        st_c = os.fstat(cfd)
        if not stat.S_ISDIR(st_c.st_mode) or st_c.st_dev != expected_dev:
            return False
        if _depth == 0 and expected_root_ino is not None and st_c.st_ino != expected_root_ino:
            return False
        if require_mnt_id or expected_mnt_id is not None:
            child_mnt_id = _read_linux_fd_mount_id(cfd)
            if expected_mnt_id is None or child_mnt_id is None or child_mnt_id != expected_mnt_id:
                return False
        try:
            dotdot_st = os.lstat("..", dir_fd=cfd)
        except OSError:
            return False
        if dotdot_st.st_dev != parent_st.st_dev or dotdot_st.st_ino != parent_st.st_ino:
            return False
        try:
            entries = list(os.listdir(cfd))
        except OSError:
            return False
        deferred = [c for c in entries if _depth == 0 and c in preserve_on_partial]
        immediate = [c for c in entries if not (_depth == 0 and c in preserve_on_partial)]
        all_removed = True
        for child in immediate:
            if not _rmtree_at_dfd(
                cfd,
                child,
                expected_dev=expected_dev,
                expected_mnt_id=expected_mnt_id,
                _depth=_depth + 1,
            ):
                all_removed = False
        if all_removed:
            for child in deferred:
                if not _rmtree_at_dfd(
                    cfd,
                    child,
                    expected_dev=expected_dev,
                    expected_mnt_id=expected_mnt_id,
                    _depth=_depth + 1,
                ):
                    all_removed = False
    finally:
        os.close(cfd)
    if not all_removed:
        return False
    if _depth == 0 and expected_root_ino is not None:
        try:
            cur_st = os.lstat(name, dir_fd=parent_dfd)
        except FileNotFoundError:
            return True
        except OSError:
            return False
        if cur_st.st_dev != expected_dev or cur_st.st_ino != expected_root_ino:
            return False
    try:
        os.rmdir(name, dir_fd=parent_dfd)
        return True
    except OSError:
        return False


def _clear_prepared_generations_at_dfd(state_dfd: int, *, actuation_id: str | None = None) -> None:
    """Remove `.prepared-*` staging directories strictly relative to pinned `state_dfd` within its mount (R26 H2 + R25 H4 + R24 H4)."""
    dflags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    require_mnt_id = sys.platform == "linux"
    try:
        state_st = os.fstat(state_dfd)
        state_mnt_id = _read_linux_fd_mount_id(state_dfd)
        if require_mnt_id and state_mnt_id is None:
            return
        gen_dfd = os.open("gen", dflags, dir_fd=state_dfd)
    except OSError:
        return
    try:
        st_g = os.fstat(gen_dfd)
        if not stat.S_ISDIR(st_g.st_mode) or st_g.st_uid != os.geteuid() or st_g.st_dev != state_st.st_dev:
            return
        gen_mnt_id = _read_linux_fd_mount_id(gen_dfd)
        if require_mnt_id:
            if gen_mnt_id is None or gen_mnt_id != state_mnt_id:
                return
        elif state_mnt_id is not None and (gen_mnt_id is None or gen_mnt_id != state_mnt_id):
            return
        try:
            names = list(os.listdir(gen_dfd))
        except OSError:
            return
        for name in names:
            if actuation_id is not None:
                if name == f".prepared-{actuation_id}":
                    _rmtree_at_dfd(gen_dfd, name, expected_dev=st_g.st_dev, expected_mnt_id=gen_mnt_id)
            elif name.startswith(".prepared-"):
                _rmtree_at_dfd(gen_dfd, name, expected_dev=st_g.st_dev, expected_mnt_id=gen_mnt_id)
    finally:
        os.close(gen_dfd)


def _verify_consent_enrolled_marker_at_dfd(state_dfd: int, cfg: DeviceConfig) -> dict[str, Any] | None:
    """Strictly verify `consent-enrolled.json` via pinned `state_dfd` using unified canonical validator (R25 M4)."""
    try:
        raw = _AE._read_regular_file_at(
            state_dfd,
            "consent-enrolled.json",
            max_bytes=65536,
            label="consent-enrolled.json",
            require_owned=True,
            require_private=True,
        )
    except FileNotFoundError:
        return None
    except (OSError, _AE.EnforcementError) as exc:
        raise DeviceValidateError(f"REFUSED: consent-enrolled.json unsafe or unreadable: {exc}", code="integrity_error") from exc
    return _validate_consent_enrolled_marker_bytes(raw, cfg)


def _ensure_consent_enrolled_marker_preserving_existing_at_dfd(
    state_dfd: int,
    cfg: DeviceConfig,
    *,
    fallback_timestamp: str | datetime.datetime,
) -> None:
    """Preserve valid `consent-enrolled.json` untouched; restore strictly through pinned `state_dfd` if missing (R24 H4)."""
    if _verify_consent_enrolled_marker_at_dfd(state_dfd, cfg) is not None:
        return
    enrolled_at = (
        fallback_timestamp
        if isinstance(fallback_timestamp, str)
        else _TUF.format_utc_timestamp(fallback_timestamp)
    )
    doc = {
        "schema_version": 1,
        "enrolled": True,
        "host_id": cfg.host_id,
        "host_key": cfg.host_key,
        "enrolled_at": enrolled_at,
    }
    _atomic_write_file_at_dfd(
        state_dfd,
        "consent-enrolled.json",
        _TUF.jcs_bytes(doc),
        mode=0o600,
        label="consent-enrolled.json",
    )


def _read_pending_state_authority_at_dfd(
    sfd: int,
    *,
    host_key: str,
    expected_nonce: str,
) -> str | None:
    """Strictly read `consent-authority.pending.json` via pinned `sfd`, validating ASCII regexes before compare_digest (R23 H5 + L1)."""
    name = "consent-authority.pending.json"
    try:
        raw = _AE._read_regular_file_at(
            sfd,
            name,
            max_bytes=4096,
            label=name,
            require_owned=True,
            require_private=True,
        )
        doc = _AE.parse_strict_json(raw)
    except (DeviceValidateError, _AE.EnforcementError, OSError):
        return None
    if (
        not isinstance(doc, dict)
        or set(doc) != {"schema_version", "host_key", "nonce", "instance_id"}
        or not _AE._is_exact_int(doc["schema_version"])
        or doc["schema_version"] != 1
        or not isinstance(doc["host_key"], str)
        or not _AE.KEY_ID_RE.match(doc["host_key"])
        or not hmac.compare_digest(doc["host_key"], host_key)
        or not isinstance(doc["nonce"], str)
        or not _AE.NONCE_RE.match(doc["nonce"])
        or not hmac.compare_digest(doc["nonce"], expected_nonce)
        or not isinstance(doc["instance_id"], str)
        or not _AE.RAW_SHA256_HEX_RE.match(doc["instance_id"])
    ):
        return None
    return doc["instance_id"]


def _read_pending_state_authority(
    abs_state: Path,
    *,
    host_key: str,
    expected_nonce: str,
) -> str | None:
    """Strictly read `<state_dir>/consent-authority.pending.json` bound to `expected_nonce` (R23 L1)."""
    try:
        sfd = _open_owned_dir_fd(abs_state, label="state_dir", require_private=True)
    except (DeviceValidateError, OSError):
        return None
    try:
        return _read_pending_state_authority_at_dfd(sfd, host_key=host_key, expected_nonce=expected_nonce)
    finally:
        os.close(sfd)


def _retire_pending_state_authority_at_dfd(sfd: int) -> None:
    try:
        os.unlink("consent-authority.pending.json", dir_fd=sfd)
        _fsync_dir_fd_strict(sfd, label="state_dir")
    except (FileNotFoundError, OSError, DeviceValidateError):
        pass


def _retire_pending_state_authority(abs_state: Path) -> None:
    try:
        sfd = _open_owned_dir_fd(abs_state, label="state_dir", require_private=True)
    except (DeviceValidateError, OSError):
        return
    try:
        _retire_pending_state_authority_at_dfd(sfd)
    finally:
        os.close(sfd)


def _is_approval_store_present(abs_state: Path) -> bool:
    """True when local Step 9 consent enrollment or any persisted approval store artifact exists."""
    if _is_consent_enrolled(abs_state):
        return True
    _root, store_dir = _approval_paths(abs_state)
    if not os.path.lexists(os.fspath(store_dir)):
        return False
    try:
        st = os.lstat(os.fspath(store_dir))
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
            return True
        for name in os.listdir(os.fspath(store_dir)):
            if _AE.STORE_VERSION_FILE_RE.match(name):
                return True
        return False
    except OSError:
        return True


def _enforcement_error_parts(exc: BaseException) -> tuple[str, str] | None:
    """Extract `(code, message)` from `_AE.EnforcementError` OR an independently imported `approval_enforce` EnforcementError (R28 M1)."""
    if isinstance(exc, _AE.EnforcementError):
        return exc.code, exc.message
    mro_names = {cls.__name__ for cls in type(exc).__mro__}
    if "EnforcementError" in mro_names or "StoreRollbackError" in mro_names:
        code = getattr(exc, "code", None)
        msg = getattr(exc, "message", None)
        if isinstance(code, str) and code:
            return code, (msg if isinstance(msg, str) else str(exc))
    return None


def _map_enforcement_error(exc: Exception) -> DeviceValidateError:
    parts = _enforcement_error_parts(exc)
    if parts is not None:
        code, message = parts
        if code in ("anchor_lock_timeout", "store_lock_timeout"):
            return DeviceValidateError(
                f"REFUSED: {code}: {message}",
                code=code,
                exit_code=EXIT_LOCK_TIMEOUT,
            )
        return DeviceValidateError(f"REFUSED: {code}: {message}", code=code)
    return DeviceValidateError(f"REFUSED: approval error: {exc}", code="approval_error")


def _validate_anchor_path_and_parent_nonmutating(
    abs_state: Path,
    anchor_path: Path,
    *,
    allow_same_fs_anchor: bool = False,
    create_leaf_dir: bool = False,
) -> Path:
    """Validate an independent file rollback anchor path WITHOUT ever chmodding an existing directory (H5 + M1).

    Order of checks (all read-only before any mkdir):
      1. Absolute path, non-empty filename, no NUL, leaf not a symlink.
      2. Resolves strictly outside `abs_state`.
      3. Deepest existing ancestor has `st_dev != abs_state.st_dev` (unless simulation opt-in).
      4. If `anchor_path.parent` ALREADY exists, verify via `_open_owned_dir_fd(..., require_private=True)`
         WITHOUT chmodding it (refuses shared/world/group-accessible directories untouched!).
      5. If `anchor_path.parent` does NOT exist and `create_leaf_dir=True`, require its parent
         directory to already exist and `os.mkdir(anchor_path.parent, 0o700)` + fsync both dirs.
    """
    if not anchor_path.is_absolute():
        raise DeviceValidateError("REFUSED: rollback anchor path must be absolute", code="rollback_anchor_invalid")
    if "\x00" in os.fspath(anchor_path) or not anchor_path.name:
        raise DeviceValidateError("REFUSED: invalid rollback anchor path", code="rollback_anchor_invalid")
    if os.path.lexists(os.fspath(anchor_path)) and os.path.islink(os.fspath(anchor_path)):
        raise DeviceValidateError("REFUSED: rollback anchor must not be a symlink", code="anchor_corrupt")

    anc_parent = anchor_path.parent
    if anc_parent == anchor_path:
        raise DeviceValidateError("REFUSED: rollback anchor must live in a dedicated private subdirectory", code="rollback_anchor_invalid")
    if anc_parent.exists():
        abs_parent = Path(os.path.realpath(os.fspath(anc_parent)))
    else:
        abs_parent = anc_parent.resolve(strict=False)
    resolved_anchor = abs_parent / anchor_path.name
    if resolved_anchor == abs_state or resolved_anchor.is_relative_to(abs_state):
        raise DeviceValidateError(
            "REFUSED: rollback anchor must live strictly outside state_dir (independent rollback domain)",
            code="rollback_anchor_invalid",
        )

    # Check filesystem / rollback domain BEFORE creating or touching ANY directory (H5)!
    probe = anc_parent
    while not os.path.lexists(os.fspath(probe)):
        if probe.parent == probe:
            break
        probe = probe.parent
    if not os.path.lexists(os.fspath(probe)):
        raise DeviceValidateError(f"REFUSED: rollback anchor ancestor missing: {anc_parent}", code="rollback_anchor_unavailable")
    try:
        st_state = os.stat(os.fspath(abs_state))
        st_anc = os.stat(os.fspath(probe))
    except OSError as exc:
        raise DeviceValidateError(f"REFUSED: cannot stat rollback anchor ancestor: {exc}", code="rollback_anchor_unavailable") from exc
    if st_state.st_dev == st_anc.st_dev and not (
        allow_same_fs_anchor or os.environ.get("TENDCF_ALLOW_SIMULATED_ANCHOR") == "1"
    ):
        raise DeviceValidateError(
            "REFUSED: file rollback anchor shares filesystem/snapshot domain with state_dir (same st_dev); "
            "mount an independent rollback domain, supply a hardware RollbackAnchor, or opt into test simulation "
            "with TENDCF_ALLOW_SIMULATED_ANCHOR=1",
            code="rollback_anchor_same_domain",
        )

    # H5: Never chmod an existing directory! Require dedicated private 0o700 dir.
    if os.path.lexists(os.fspath(anc_parent)):
        try:
            pfd = _open_owned_dir_fd(anc_parent, label="rollback anchor dir", require_private=True)
            os.close(pfd)
        except DeviceValidateError as exc:
            raise DeviceValidateError(
                f"REFUSED: rollback anchor parent {anc_parent} must already be an owned private (0700) directory ({exc})",
                code="rollback_anchor_dir_unsafe",
            ) from exc
    elif create_leaf_dir:
        grandparent = anc_parent.parent
        if not os.path.lexists(os.fspath(grandparent)):
            raise DeviceValidateError(
                f"REFUSED: parent of rollback anchor subdirectory does not exist: {grandparent}",
                code="rollback_anchor_unavailable",
            )
        try:
            os.mkdir(os.fspath(anc_parent), 0o700)
        except FileExistsError:
            pass
        except OSError as exc:
            raise DeviceValidateError(f"REFUSED: cannot create rollback anchor subdirectory {anc_parent}: {exc}", code="io_error") from exc
        pfd = _open_owned_dir_fd(anc_parent, label="rollback anchor dir", require_private=True)
        try:
            os.fchmod(pfd, 0o700)
            _durable_fsync_fd(pfd)
        finally:
            os.close(pfd)
        _fsync_dir_strict(grandparent)
    return resolved_anchor


MAX_WITNESS_SUPERSEDED_NONCES = 16
LEGACY_MAX_WITNESS_SUPERSEDED_NONCES = 64
MAX_CONSUMED_NONCES_LEDGER_ENTRIES = 128
_VERIFIED_STORE_LOSS_OR_CORRUPT_CODES = frozenset(
    {
        "store_missing_rollback",
        "store_unprovisioned",
        "store_rollback_detected",
        "store_corrupt",
        "store_voided",
    }
)


_ANCHOR_LOCK_TLS = threading.local()
_ANCHOR_LOCK_FDS_LOCK = threading.Lock()
_ANCHOR_LOCK_OPEN_FDS: set[int] = set()


def _anchor_lock_before_fork() -> None:
    """Serialize `_ANCHOR_LOCK_OPEN_FDS` access across `os.fork()` so child sees a consistent fd set (R22 M2)."""
    _ANCHOR_LOCK_FDS_LOCK.acquire()


def _anchor_lock_after_fork_parent() -> None:
    _ANCHOR_LOCK_FDS_LOCK.release()


def _reset_anchor_lock_after_fork() -> None:
    """Clear inherited anchor-lock state AND close inherited lock fds in a forked child without `LOCK_UN` (R22 M2)."""
    global _ANCHOR_LOCK_FDS_LOCK
    fds_to_close = list(_ANCHOR_LOCK_OPEN_FDS)
    _ANCHOR_LOCK_OPEN_FDS.clear()
    _ANCHOR_LOCK_FDS_LOCK = threading.Lock()
    _ANCHOR_LOCK_TLS.held = {}
    _ANCHOR_LOCK_TLS.deadline = None
    for fd in fds_to_close:
        try:
            os.close(fd)
        except OSError:
            pass


if hasattr(os, "register_at_fork"):
    os.register_at_fork(
        before=_anchor_lock_before_fork,
        after_in_parent=_anchor_lock_after_fork_parent,
        after_in_child=_reset_anchor_lock_after_fork,
    )


def _anchor_locked(fn: Any) -> Any:
    """Serialize mutating `_StrictFileRollbackAnchor` operations on the independent anchor lock (R21 L1 + R20 H1)."""

    def _wrapped(self: Any, *args: Any, **kwargs: Any) -> Any:
        with self.locked():
            return fn(self, *args, **kwargs)

    _wrapped.__name__ = getattr(fn, "__name__", "_wrapped")
    _wrapped.__doc__ = getattr(fn, "__doc__", None)
    return _wrapped


class _StrictFileRollbackAnchor(_AE.RollbackAnchor):
    """Hardened dir-fd, nofollow, nonblocking, host-bound private file rollback anchor (R4 H1 + H2 + H5 + M2)."""

    supports_nonblocking_lock: bool = True

    def __init__(
        self,
        path: Path | str,
        *,
        expected_host_key: str | None = None,
        pinned_baseline_sha256: str | None = None,
        pinned_owners: Sequence[str] | None = None,
        store_dir: Path | str | None = None,
        state_dir: Path | str | None = None,
        default_lock_timeout: float = 30.0,
    ) -> None:
        self.path = Path(path)
        self.expected_host_key = expected_host_key
        self.store_dir: Path | None = Path(store_dir) if store_dir is not None else None
        if state_dir is not None:
            self.state_dir: Path | None = Path(state_dir)
        elif self.store_dir is not None and self.store_dir.name == "replay-store" and self.store_dir.parent.name == "approval":
            self.state_dir = self.store_dir.parent.parent
        else:
            self.state_dir = None
        self.default_lock_timeout: float = float(default_lock_timeout)
        self._next_baseline_sha256: str | None = pinned_baseline_sha256
        self._has_next_baseline: bool = pinned_baseline_sha256 is not None
        self._next_owners: list[str] | None = sorted(set(pinned_owners)) if pinned_owners is not None else None
        self._next_hwm: dict[str, Any] | None = None
        self._has_next_hwm: bool = False
        self._caller_store_dfd_tls = threading.local()

    def try_locked(self) -> contextlib.AbstractContextManager[None]:
        """Acquire the independent anchor lock strictly nonblocking (R26 M4)."""
        return self.locked(timeout_seconds=0.0)

    @contextlib.contextmanager
    def bind_caller_store_dfd(self, store_dfd: int) -> Iterator[None]:
        """Bind the lock-matched `store_dir` fd across anchor commit so `_write_locked` verifies exact volume match (R26 H1)."""
        prev = getattr(self._caller_store_dfd_tls, "store_dfd", None)
        self._caller_store_dfd_tls.store_dfd = store_dfd
        try:
            yield
        finally:
            self._caller_store_dfd_tls.store_dfd = prev

    def verify_before_candidate_write(self, *, store_dfd: int) -> None:
        """Verify lock-matched state and replay-store volumes have NOT switched BEFORE writing any candidate file (R26 H1)."""
        try:
            store_st = os.fstat(store_dfd)
        except OSError as exc:
            raise _AE.StoreRollbackError("anchor_state_changed", f"locked store_dir fd invalid before candidate write: {exc}") from exc
        if self.store_dir is not None:
            try:
                live_store_st = os.stat(os.fspath(self.store_dir))
            except OSError as exc:
                raise _AE.StoreRollbackError(
                    "anchor_state_changed", f"store_dir unavailable before candidate write: {exc}"
                ) from exc
            if live_store_st.st_dev != store_st.st_dev or live_store_st.st_ino != store_st.st_ino:
                raise _AE.StoreRollbackError(
                    "anchor_state_changed",
                    "store_dir volume changed before candidate write; refusing commit",
                )
        if self.state_dir is not None:
            held_sfd = _get_held_state_lock_dfd(self.state_dir)
            if held_sfd is not None:
                try:
                    held_st = os.fstat(held_sfd)
                    live_st = os.stat(os.fspath(self.state_dir))
                except OSError as exc:
                    raise _AE.StoreRollbackError(
                        "anchor_state_changed", f"state_dir unavailable before candidate write: {exc}"
                    ) from exc
                if live_st.st_dev != held_st.st_dev or live_st.st_ino != held_st.st_ino:
                    raise _AE.StoreRollbackError(
                        "anchor_state_changed",
                        "state_dir volume changed after state lock acquisition and before candidate write; refusing commit",
                    )
                if self.store_dir is not None and self.store_dir == (self.state_dir / "approval" / "replay-store"):
                    try:
                        app_dfd = _open_owned_subdir_at(
                            held_sfd, "approval", label="approval", require_private=True, create_if_missing=False
                        )
                        try:
                            rs_dfd = _open_owned_subdir_at(
                                app_dfd,
                                "replay-store",
                                label="approval replay-store",
                                require_private=True,
                                create_if_missing=False,
                            )
                            try:
                                rs_st = os.fstat(rs_dfd)
                            finally:
                                os.close(rs_dfd)
                        finally:
                            os.close(app_dfd)
                    except (DeviceValidateError, OSError) as exc:
                        raise _AE.StoreRollbackError(
                            "anchor_state_changed",
                            f"locked state_dir cannot reach locked replay-store before candidate write: {exc}",
                        ) from exc
                    if rs_st.st_dev != store_st.st_dev or rs_st.st_ino != store_st.st_ino:
                        raise _AE.StoreRollbackError(
                            "anchor_state_changed",
                            "locked replay-store directory does not belong to locked state_dir volume; refusing candidate write",
                        )

    def _store_dir_sha256(self) -> str | None:
        """Canonical SHA-256 of raw filesystem realpath bytes for the active replay-store directory (R22 L1 + R21 H2)."""
        if self.store_dir is None:
            return None
        return "sha256:" + hashlib.sha256(os.fsencode(os.path.realpath(os.fspath(self.store_dir)))).hexdigest()

    def _state_instance_sha256_candidates_strict(self) -> tuple[str, ...]:
        """Return `(active_sha, [staged_sha])` for `<state_dir>/consent-authority.json`; propagate unreadable/corrupt errors (R23 H3 + M2)."""
        if self.state_dir is None:
            return ()
        toks = _read_state_authority_tokens(self.state_dir, expected_host_key=self.expected_host_key)
        if toks is None:
            return ()
        primary, staged = toks
        if staged is not None:
            return (_state_instance_sha256(primary), _state_instance_sha256(staged))
        return (_state_instance_sha256(primary),)

    def _state_instance_sha256(self) -> str | None:
        """Primary canonical SHA-256 of `<state_dir>/consent-authority.json`; return `None` only when absent (R23 M2)."""
        cands = self._state_instance_sha256_candidates_strict()
        return cands[0] if cands else None

    @staticmethod
    def _has_any_authority_pin(prior: Mapping[str, Any]) -> bool:
        """True iff witness carries at least one authority pin (`pinned_store_dir_sha256` or `pinned_state_instance_sha256`; R23 H4)."""
        ps = prior.get("pinned_store_dir_sha256")
        pi = prior.get("pinned_state_instance_sha256")
        return (isinstance(ps, str) and _AE.SHA256_RE.match(ps) is not None) or (
            isinstance(pi, str) and _AE.SHA256_RE.match(pi) is not None
        )

    @staticmethod
    def _is_witness_authority_pinned(prior: Mapping[str, Any]) -> bool:
        """True iff witness pins BOTH `pinned_store_dir_sha256` and `pinned_state_instance_sha256` (R22 H2 + M1)."""
        ps = prior.get("pinned_store_dir_sha256")
        pi = prior.get("pinned_state_instance_sha256")
        return (
            isinstance(ps, str)
            and _AE.SHA256_RE.match(ps) is not None
            and isinstance(pi, str)
            and _AE.SHA256_RE.match(pi) is not None
        )

    def _caller_matches_available_pins(self, prior: Mapping[str, Any], *, strict: bool = False) -> bool:
        """True iff witness carries >=1 pin AND caller satisfies EVERY pin present on `prior` (R23 H3 + H4 + M1 + M2).

        - Zero-pin pre-R21 (R20) witness: returns `False` (legacy state cannot identify the authorized source).
        - R21 witness (`pinned_store_dir_sha256` only): requires caller's store dir hash to match.
        - R22/R23 witness (both pins): requires caller's store dir hash AND active/staged volume instance token to match.
        """
        if not self._has_any_authority_pin(prior):
            return False
        ps = prior.get("pinned_store_dir_sha256")
        if isinstance(ps, str) and _AE.SHA256_RE.match(ps) is not None:
            my_sdir = self._store_dir_sha256()
            if my_sdir is None or not hmac.compare_digest(ps, my_sdir):
                return False
        pi = prior.get("pinned_state_instance_sha256")
        if isinstance(pi, str) and _AE.SHA256_RE.match(pi) is not None:
            try:
                cands = self._state_instance_sha256_candidates_strict()
            except _AE.StoreRollbackError:
                if strict:
                    raise
                return False
            if not any(hmac.compare_digest(pi, c) for c in cands):
                return False
        return True

    def _caller_matches_pinned_authority_strict(self, prior: Mapping[str, Any]) -> bool:
        """Strict check that witness is fully pinned and caller matches BOTH pins; propagates token I/O errors (R23 M1 + M2)."""
        if not self._is_witness_authority_pinned(prior):
            return False
        return self._caller_matches_available_pins(prior, strict=True)

    def _caller_matches_pinned_authority(self, prior: Mapping[str, Any]) -> bool:
        """True iff witness is fully pinned and caller matches BOTH pins (non-throwing variant for void eligibility)."""
        if not self._is_witness_authority_pinned(prior):
            return False
        return self._caller_matches_available_pins(prior, strict=False)

    def allows_fail_closed_void(self) -> bool:
        """Return True iff this caller may publish a durable fail-closed void to the independent anchor (R23 H3 + H4).

        - R22/R23 fully pinned witness: True ONLY when caller matches BOTH `pinned_store_dir_sha256` and `pinned_state_instance_sha256`.
        - R21 partially pinned witness (`pinned_store_dir_sha256` only): True ONLY when caller matches `pinned_store_dir_sha256`
          (a wrong-path clone returns False and refuses locally without voiding the active store!).
        - Pre-R21 zero-pin witness (neither pin): False — legacy state cannot identify the authorized source, so any loss
          refuses locally without auto-voiding and explicit owner resolution is required.
        """
        try:
            prior = self.read_witness()
        except _AE.StoreRollbackError:
            return False
        if not isinstance(prior, dict):
            return False
        if not (prior.get("enrolled") is True or prior.get("store_generation") is not None):
            return False
        return self._caller_matches_available_pins(prior, strict=False)

    def set_authority_pin(
        self,
        *,
        baseline_sha256: str | None,
        owners: Sequence[str] | None,
        hwm: dict[str, Any] | None = None,
        update_hwm: bool = False,
    ) -> None:
        """Stage authoritative baseline hash + owner set (+ optional HWM) to persist atomically on next commit (R6 H1 + H2)."""
        self._next_baseline_sha256 = baseline_sha256
        self._has_next_baseline = True
        self._next_owners = sorted(set(owners)) if owners is not None else None
        if update_hwm or hwm is not None:
            self._next_hwm = dict(hwm) if isinstance(hwm, dict) else None
            self._has_next_hwm = True

    @_anchor_locked
    def begin_provisioning(
        self,
        *,
        pinned_owners: Sequence[str],
        pinned_baseline_sha256: str | None = None,
        pinned_hwm: dict[str, Any] | None = None,
        allow_empty_owner_migration: bool = False,
    ) -> bool:
        """Durably persist IMMUTABLE positive host-bound provisioning intent BEFORE writing replay-store.v0.json (R23 M2 + R9 M4 + R8 M1 + R7 H1).

        Once written with non-empty owners, the pending intent (`pinned_owners`, `pinned_baseline_sha256`, `pinned_hwm`)
        is ALWAYS strictly immutable. Propagates transient/corrupt token reads without overwriting `consent-authority.json`,
        and creates a fresh token ONLY after confirming both genuine absence AND an intent that permits creation.
        Returns True iff a legacy empty-owner pending intent was migrated.
        """
        prior = self.read_witness()
        want_owners = sorted(set(pinned_owners))
        if not want_owners:
            raise _AE.StoreRollbackError(
                "missing_bootstrap_authority",
                "refusing to write provisioning intent without at least one eligible owner key",
            )
        want_hwm = dict(pinned_hwm) if isinstance(pinned_hwm, dict) else None
        my_sdir = self._store_dir_sha256()
        if isinstance(prior, dict) and (prior.get("enrolled") is True or prior.get("store_generation") is not None):
            raise _AE.StoreRollbackError(
                "anchor_already_enrolled",
                "rollback anchor already witnesses committed Step 9 enrollment; refusing re-provisioning",
            )

        # R23 M2: Strictly read existing `consent-authority.json` (propagating transient I/O or corrupt metadata!)
        # BEFORE ever deciding whether to create a fresh token.
        existing_tokens: tuple[str, str | None] | None = None
        if self.state_dir is not None and self.expected_host_key is not None:
            existing_tokens = _read_state_authority_tokens(self.state_dir, expected_host_key=self.expected_host_key)
        existing_cands: tuple[str, ...] = (
            (_state_instance_sha256(existing_tokens[0]), _state_instance_sha256(existing_tokens[1]))
            if (existing_tokens is not None and existing_tokens[1] is not None)
            else ((_state_instance_sha256(existing_tokens[0]),) if existing_tokens is not None else ())
        )

        if isinstance(prior, dict):
            if prior.get("provisioning_pending") is True:
                prior_owners = list(prior.get("pinned_owners") or [])
                prior_base = prior.get("pinned_baseline_sha256")
                prior_hwm = prior.get("pinned_hwm")
                prior_sdir = prior.get("pinned_store_dir_sha256")
                prior_inst = prior.get("pinned_state_instance_sha256")
                sdir_ok = (
                    prior_sdir is None
                    or my_sdir is None
                    or (isinstance(prior_sdir, str) and hmac.compare_digest(prior_sdir, my_sdir))
                )
                inst_ok = (
                    prior_inst is None
                    or (
                        isinstance(prior_inst, str)
                        and any(hmac.compare_digest(prior_inst, c) for c in existing_cands)
                    )
                )
                if (
                    "pinned_owners" in prior
                    and isinstance(prior["pinned_owners"], list)
                    and len(prior_owners) > 0
                    and prior_owners == want_owners
                    and prior_base == pinned_baseline_sha256
                    and prior_hwm == want_hwm
                    and sdir_ok
                    and inst_ok
                ):
                    # Only create a token for a matching legacy pending intent that lacked `pinned_state_instance_sha256`
                    # and has genuinely absent `consent-authority.json`.
                    if prior_inst is None and existing_tokens is None and self.state_dir is not None and self.expected_host_key is not None:
                        _write_state_authority_instance_id(self.state_dir, self.expected_host_key, secrets.token_hex(32))
                    return False
                # R10 M3 + R9 M4: Explicit migration ONLY for an exact, host-bound, never-enrolled legacy R7
                # empty-owner pending witness where EVERY commitment field is explicitly present and matches!
                r7_required_keys = {
                    "host_key",
                    "enrolled",
                    "provisioning_pending",
                    "pinned_baseline_sha256",
                    "pinned_owners",
                    "pinned_hwm",
                    "recovery_epoch",
                    "recovery_challenge",
                    "last_consumed_recovery_nonce",
                    "last_consumed_recovery",
                }
                is_explicit_r7_empty_intent = (
                    set(prior) == r7_required_keys
                    and isinstance(prior.get("host_key"), str)
                    and (
                        self.expected_host_key is None
                        or hmac.compare_digest(prior["host_key"], self.expected_host_key)
                    )
                    and prior["enrolled"] is False
                    and prior["provisioning_pending"] is True
                    and isinstance(prior["pinned_owners"], list)
                    and len(prior["pinned_owners"]) == 0
                    and prior["recovery_epoch"] == 0
                    and prior["recovery_challenge"] is None
                    and prior["last_consumed_recovery_nonce"] is None
                    and prior["last_consumed_recovery"] is None
                )
                if is_explicit_r7_empty_intent:
                    if not allow_empty_owner_migration:
                        raise _AE.StoreRollbackError(
                            "provisioning_intent_mismatch",
                            "legacy empty-owner provisioning intent found on independent anchor; "
                            "pass --migrate-empty-owner-intent with --bootstrap-owner-key to migrate while verifying baseline and HWM",
                        )
                    if prior["pinned_baseline_sha256"] != pinned_baseline_sha256 or prior["pinned_hwm"] != want_hwm:
                        raise _AE.StoreRollbackError(
                            "provisioning_intent_mismatch",
                            "device baseline or HWM disagrees with legacy empty-owner provisioning intent; refusing migration",
                        )
                    my_inst: str | None = None
                    if self.state_dir is not None and self.expected_host_key is not None:
                        if existing_tokens is None:
                            my_inst = _write_state_authority_instance_id(
                                self.state_dir, self.expected_host_key, secrets.token_hex(32)
                            )
                        else:
                            my_inst = _state_instance_sha256(existing_tokens[0])
                    migrated_doc: dict[str, Any] = {
                        "host_key": prior["host_key"],
                        "enrolled": False,
                        "provisioning_pending": True,
                        "pinned_baseline_sha256": pinned_baseline_sha256,
                        "pinned_owners": want_owners,
                        "pinned_hwm": want_hwm,
                        "recovery_epoch": 0,
                        "recovery_challenge": None,
                        "last_consumed_recovery_nonce": None,
                        "last_consumed_recovery": None,
                    }
                    if my_sdir is not None:
                        migrated_doc["pinned_store_dir_sha256"] = my_sdir
                    if my_inst is not None:
                        migrated_doc["pinned_state_instance_sha256"] = my_inst
                    self._write_witness_doc(migrated_doc)
                    return True
                # Nonempty pending intents AND incomplete/uncommitted pending documents are ALWAYS refused!
                raise _AE.StoreRollbackError(
                    "provisioning_intent_mismatch",
                    "device state disagrees with immutable independent provisioning intent (owners, baseline, HWM, or schema)",
                )
            raise _AE.StoreRollbackError(
                "anchor_corrupt",
                "unexpected rollback anchor state prior to provisioning",
            )
        # Fresh provisioning (`prior is None`): create token ONLY if genuinely absent; reuse existing valid token otherwise.
        my_inst_new: str | None = None
        if self.state_dir is not None and self.expected_host_key is not None:
            if existing_tokens is None:
                my_inst_new = _write_state_authority_instance_id(
                    self.state_dir, self.expected_host_key, secrets.token_hex(32)
                )
            else:
                my_inst_new = _state_instance_sha256(existing_tokens[0])
        doc = {
            "enrolled": False,
            "provisioning_pending": True,
            "pinned_baseline_sha256": pinned_baseline_sha256,
            "pinned_owners": want_owners,
            "pinned_hwm": want_hwm,
            "recovery_epoch": 0,
            "recovery_challenge": None,
            "last_consumed_recovery_nonce": None,
            "last_consumed_recovery": None,
        }
        if my_sdir is not None:
            doc["pinned_store_dir_sha256"] = my_sdir
        if my_inst_new is not None:
            doc["pinned_state_instance_sha256"] = my_inst_new
        if self.expected_host_key is not None:
            doc["host_key"] = self.expected_host_key
        self._write_witness_doc(doc)
        return False

    @property
    def reestablish_challenge_path(self) -> Path:
        return self.path.parent / f"{self.path.name}.reestablish-challenge"

    @property
    def reestablish_tx_path(self) -> Path:
        return self.path.parent / f"{self.path.name}.reestablish-tx"

    @property
    def consumed_nonces_path(self) -> Path:
        return self.path.parent / f"{self.path.name}.consumed-nonces"

    @property
    def pending_ledger_path(self) -> Path:
        return self.path.parent / f"{self.path.name}.pending-ledger"

    @property
    def lock_path(self) -> Path:
        return self.path.parent / f"{self.path.name}.lock"

    @contextlib.contextmanager
    def locked(self, *, timeout_seconds: float | None = None) -> Iterator[None]:
        """Acquire a stable per-anchor exclusive `flock` in the independent anchor domain (R21 M1/M2/M3/L1 + R20 H1).

        Fixed lock hierarchy (strict DAG, deadlock-free across shared-anchor state directories):
          `_acquire_state_lock(state_dir)` -> `ReplayStore.locked()` -> `_StrictFileRollbackAnchor.locked()`.
        Process-aware reentrancy via `(pid, st_dev, st_ino)` depth counter (cleared after fork; child
        cleanup never unlocks parent's inherited file description); refuses missing parent directories
        rather than running unlocked; creates new locks privately via `O_CREAT | O_EXCL` and validates
        existing locks (`S_ISREG`, owner, `st_nlink == 1`, private `0o077 == 0`) without modifying them.
        """
        parent = self.path.parent
        try:
            os.lstat(os.fspath(parent))
        except FileNotFoundError as exc:
            raise _AE.StoreRollbackError(
                "rollback_anchor_unavailable",
                f"rollback anchor parent directory {parent} is missing; refusing unlocked mutation",
            ) from exc
        except OSError as exc:
            if exc.errno is not None and exc.errno not in (errno.ELOOP, errno.EISDIR, errno.ENOTDIR):
                raise _AE.StoreRollbackError("anchor_unreadable", f"rollback anchor dir unreadable: {exc}") from exc
            raise _AE.StoreRollbackError("anchor_corrupt", f"rollback anchor dir invalid: {exc}") from exc
        try:
            pfd = _open_owned_dir_fd(parent, label="rollback anchor dir", require_private=True)
        except DeviceValidateError as exc:
            cause = exc.__cause__
            if isinstance(cause, FileNotFoundError):
                raise _AE.StoreRollbackError(
                    "rollback_anchor_unavailable",
                    f"rollback anchor parent directory {parent} is missing; refusing unlocked mutation",
                ) from exc
            if isinstance(cause, OSError) and cause.errno is not None and cause.errno not in (errno.ELOOP, errno.EISDIR, errno.ENOTDIR):
                raise _AE.StoreRollbackError("anchor_unreadable", str(exc)) from exc
            raise _AE.StoreRollbackError("anchor_corrupt", str(exc)) from exc

        euid = os.geteuid()
        create_flags = os.O_CREAT | os.O_EXCL | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
        open_flags = (
            os.O_RDWR
            | getattr(os, "O_NOFOLLOW", 0)
            | getattr(os, "O_NONBLOCK", 0)
            | getattr(os, "O_CLOEXEC", 0)
        )
        fd = -1
        created_new = False
        try:
            # R23 M3: Hold `_ANCHOR_LOCK_FDS_LOCK` across open AND fd registration so no concurrent `os.fork()`
            # can ever inherit an unregistered anchor-lock descriptor!
            for _attempt in range(2):
                with _ANCHOR_LOCK_FDS_LOCK:
                    try:
                        fd = os.open(self.lock_path.name, create_flags, 0o600, dir_fd=pfd)
                        created_new = True
                        _ANCHOR_LOCK_OPEN_FDS.add(fd)
                        break
                    except FileExistsError:
                        try:
                            fd = os.open(self.lock_path.name, open_flags, dir_fd=pfd)
                            created_new = False
                            _ANCHOR_LOCK_OPEN_FDS.add(fd)
                            break
                        except FileNotFoundError:
                            continue
                        except OSError as exc:
                            if exc.errno is not None and exc.errno not in (errno.ELOOP, errno.EISDIR, errno.ENOTDIR):
                                raise _AE.StoreRollbackError(
                                    "anchor_unreadable", f"cannot open anchor lock {self.lock_path}: {exc}"
                                ) from exc
                            raise _AE.StoreRollbackError(
                                "anchor_corrupt", f"cannot open anchor lock {self.lock_path}: {exc}"
                            ) from exc
                    except OSError as exc:
                        if exc.errno is not None and exc.errno not in (errno.ELOOP, errno.EISDIR, errno.ENOTDIR):
                            raise _AE.StoreRollbackError(
                                "anchor_unreadable", f"cannot create anchor lock {self.lock_path}: {exc}"
                            ) from exc
                        raise _AE.StoreRollbackError(
                            "anchor_corrupt", f"cannot create anchor lock {self.lock_path}: {exc}"
                        ) from exc
            if fd < 0:
                raise _AE.StoreRollbackError("anchor_unreadable", f"cannot open anchor lock {self.lock_path}")
        finally:
            os.close(pfd)

        owner_pid = os.getpid()
        held = getattr(_ANCHOR_LOCK_TLS, "held", None)
        if held is None:
            held = {}
            _ANCHOR_LOCK_TLS.held = held

        acquired = False
        lock_key: tuple[int, int, int] | None = None
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) or st.st_uid != euid:
                raise _AE.StoreRollbackError(
                    "anchor_corrupt",
                    f"rollback anchor lock {self.lock_path} must be a regular file owned by uid {euid}",
                )
            if st.st_nlink != 1:
                raise _AE.StoreRollbackError(
                    "anchor_corrupt",
                    f"rollback anchor lock {self.lock_path} has unsafe link count {st.st_nlink}; refusing unsafe metadata",
                )
            if created_new:
                if (st.st_mode & 0o777) != 0o600:
                    os.fchmod(fd, 0o600)
            elif (st.st_mode & 0o077) != 0:
                raise _AE.StoreRollbackError(
                    "anchor_mode_unsafe",
                    f"rollback anchor lock {self.lock_path} has unsafe permissions 0o{stat.S_IMODE(st.st_mode):o}; remediate out-of-band",
                )
            lock_key = (owner_pid, st.st_dev, st.st_ino)
            if lock_key in held:
                with _ANCHOR_LOCK_FDS_LOCK:
                    _ANCHOR_LOCK_OPEN_FDS.discard(fd)
                    os.close(fd)
                    fd = -1
                held[lock_key] += 1
                try:
                    yield
                finally:
                    if os.getpid() == owner_pid and lock_key in held:
                        held[lock_key] -= 1
                        if held[lock_key] <= 0:
                            del held[lock_key]
                return
            if timeout_seconds is not None:
                deadline = time.monotonic() + max(0.0, timeout_seconds)
            else:
                tls_deadline = getattr(_ANCHOR_LOCK_TLS, "deadline", None)
                deadline = tls_deadline if isinstance(tls_deadline, (int, float)) else (
                    time.monotonic() + max(0.0, self.default_lock_timeout)
                )
            while True:
                try:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    acquired = True
                    break
                except OSError as exc:
                    if exc.errno not in (errno.EAGAIN, errno.EWOULDBLOCK):
                        raise _AE.StoreRollbackError("anchor_unreadable", f"flock failed on anchor lock: {exc}") from exc
                    now_m = time.monotonic()
                    if now_m >= deadline:
                        raise _AE.StoreRollbackError(
                            "anchor_lock_timeout",
                            "timed out waiting for independent rollback anchor lock",
                        ) from exc
                    time.sleep(min(0.02, max(0.002, deadline - now_m)))
            held[lock_key] = 1
            try:
                yield
            finally:
                if os.getpid() == owner_pid and lock_key in held:
                    held[lock_key] -= 1
                    if held[lock_key] <= 0:
                        del held[lock_key]
        finally:
            if os.getpid() == owner_pid:
                if acquired and fd >= 0:
                    try:
                        fcntl.flock(fd, fcntl.LOCK_UN)
                    except OSError:
                        pass
                if fd >= 0:
                    with _ANCHOR_LOCK_FDS_LOCK:
                        _ANCHOR_LOCK_OPEN_FDS.discard(fd)
                        os.close(fd)

    def read_reestablish_tx(self) -> dict[str, Any] | None:
        """Read durable in-flight anchor re-establishment transaction record (R20 M1 + R8 H1)."""
        tpath = self.reestablish_tx_path
        try:
            os.lstat(os.fspath(tpath.parent))
        except FileNotFoundError:
            return None
        except OSError as exc:
            if exc.errno is not None and exc.errno not in (errno.ELOOP, errno.EISDIR, errno.ENOTDIR):
                raise _AE.StoreRollbackError("anchor_unreadable", f"rollback anchor dir unreadable: {exc}") from exc
            raise _AE.StoreRollbackError("anchor_corrupt", f"rollback anchor dir invalid: {exc}") from exc
        try:
            pfd = _open_owned_dir_fd(tpath.parent, label="rollback anchor dir", require_private=True)
        except DeviceValidateError as exc:
            cause = exc.__cause__
            if isinstance(cause, FileNotFoundError):
                return None
            if isinstance(cause, OSError) and cause.errno is not None and cause.errno not in (errno.ELOOP, errno.EISDIR, errno.ENOTDIR):
                raise _AE.StoreRollbackError("anchor_unreadable", str(exc)) from exc
            raise _AE.StoreRollbackError("anchor_corrupt", str(exc)) from exc
        try:
            try:
                raw = _AE._read_regular_file_at(
                    pfd,
                    tpath.name,
                    max_bytes=_AE.MAX_ANCHOR_FILE_BYTES,
                    label="reestablish transaction record",
                    require_owned=True,
                    require_private=True,
                )
            except FileNotFoundError:
                return None
            except OSError as exc:
                if exc.errno is not None and exc.errno not in (errno.ELOOP, errno.EISDIR, errno.ENOTDIR):
                    raise _AE.StoreRollbackError("anchor_unreadable", f"reestablish transaction record unreadable (I/O error): {exc}") from exc
                raise _AE.StoreRollbackError("anchor_corrupt", f"reestablish transaction record unreadable: {exc}") from exc
        finally:
            os.close(pfd)
        self._check_foreign_host_in_raw(raw)
        try:
            doc = _AE.parse_strict_json(raw)
        except _AE.MalformedRecordError as exc:
            raise _AE.StoreRollbackError("anchor_corrupt", f"reestablish transaction record corrupt: {exc}") from exc
        req_keys = {
            "host_key",
            "nonce",
            "epoch",
            "target_anchor_sha256",
            "store_generation",
            "store_sha256",
            "recovery_action_sha256",
        }
        if (
            not isinstance(doc, dict)
            or set(doc) != req_keys
            or not isinstance(doc["host_key"], str)
            or not _AE.KEY_ID_RE.match(doc["host_key"])
            or not isinstance(doc["nonce"], str)
            or not _AE.NONCE_RE.match(doc["nonce"])
            or not _AE._is_exact_int(doc["epoch"])
            or doc["epoch"] < 1
            or not isinstance(doc["target_anchor_sha256"], str)
            or (doc["target_anchor_sha256"] != "missing" and not _AE.SHA256_RE.match(doc["target_anchor_sha256"]))
            or not _AE._is_exact_int(doc["store_generation"])
            or doc["store_generation"] < 0
            or doc["store_generation"] > _AE.MAX_SAFE_INT
            or not isinstance(doc["store_sha256"], str)
            or not _AE.RAW_SHA256_HEX_RE.match(doc["store_sha256"])
            or not isinstance(doc["recovery_action_sha256"], str)
            or not _AE.SHA256_RE.match(doc["recovery_action_sha256"])
        ):
            raise _AE.StoreRollbackError("anchor_corrupt", "invalid reestablish transaction record shape")
        if self.expected_host_key is not None and not hmac.compare_digest(doc["host_key"], self.expected_host_key):
            raise _AE.StoreRollbackError("anchor_host_mismatch", "reestablish transaction record belongs to a different host")
        return doc

    def _is_consumed_ledger_established(self, prior_witness: dict[str, Any] | None = None) -> bool:
        """Return True iff durable independent witness evidence proves `<anchor>.consumed-nonces` was established (R15 M1 + R14 M1).

        True when either `consumed_ledger_established` is True OR a legacy/upgraded witness carries durable
        completed recovery history (`last_consumed_recovery_nonce` / `last_consumed_recovery`) that is not
        explicitly marked `ledger_finalized: False` (in-flight first recovery before first ledger write).
        """
        w = prior_witness
        if w is None:
            try:
                w = self.read_witness()
            except _AE.StoreRollbackError as exc:
                if exc.code == "anchor_corrupt":
                    return False
                raise
        if not isinstance(w, dict):
            return False
        if bool(w.get("consumed_ledger_established", False)):
            return True
        lcr = w.get("last_consumed_recovery")
        if isinstance(lcr, dict) and lcr.get("ledger_finalized") is False:
            return False
        return (w.get("last_consumed_recovery_nonce") is not None) or (lcr is not None)

    @_anchor_locked
    def mark_consumed_ledger_established(
        self,
        *,
        mark_recovery_finalized: bool = False,
        expected_recovery_nonce: str | None = None,
        expected_recovery_epoch: int | None = None,
        expected_store_generation: int | None = None,
        expected_store_sha256: str | None = None,
    ) -> None:
        """Atomically record `consumed_ledger_established: true` (and `ledger_finalized: true`) ONLY on the exact expected witness (R16 M1 + R15 H1 + R14 M1)."""
        w = self.read_witness()
        if not isinstance(w, dict):
            raise _AE.StoreRollbackError(
                "anchor_state_changed",
                "rollback anchor witness disappeared before finalization could be recorded; retry",
            )
        if expected_store_generation is not None and w.get("store_generation") != expected_store_generation:
            raise _AE.StoreRollbackError(
                "anchor_state_changed",
                "rollback anchor store_generation changed before finalization could be recorded",
            )
        if expected_store_sha256 is not None and (
            not isinstance(w.get("store_sha256"), str)
            or not hmac.compare_digest(w["store_sha256"], expected_store_sha256)
        ):
            raise _AE.StoreRollbackError(
                "anchor_state_changed",
                "rollback anchor store_sha256 changed before finalization could be recorded",
            )
        lcr = w.get("last_consumed_recovery")
        if expected_recovery_nonce is not None:
            if (
                not isinstance(w.get("last_consumed_recovery_nonce"), str)
                or not hmac.compare_digest(w["last_consumed_recovery_nonce"], expected_recovery_nonce)
                or not isinstance(lcr, dict)
                or not hmac.compare_digest(lcr["nonce"], expected_recovery_nonce)
            ):
                raise _AE.StoreRollbackError(
                    "anchor_state_changed",
                    "rollback anchor recovery receipt nonce changed before finalization could be recorded",
                )
        if expected_recovery_epoch is not None:
            if not isinstance(lcr, dict) or lcr.get("epoch") != expected_recovery_epoch:
                raise _AE.StoreRollbackError(
                    "anchor_state_changed",
                    "rollback anchor recovery receipt epoch changed before finalization could be recorded",
                )
        updated = copy.deepcopy(w)
        changed = False
        if not updated.get("consumed_ledger_established", False):
            updated["consumed_ledger_established"] = True
            changed = True
        if mark_recovery_finalized and isinstance(updated.get("last_consumed_recovery"), dict):
            if updated["last_consumed_recovery"].get("ledger_finalized") is not True:
                # R19 H3: Before persisting `ledger_finalized = True`, re-verify from ONE strict read that the
                # live independent ledger still matches `committed_ledger_sha256` (if absent or diverged, retain
                # pending state and sidecars!).
                if isinstance(updated["last_consumed_recovery"].get("committed_ledger_sha256"), str):
                    if self._read_already_durable_pending_recovery_ledger(w) is None:
                        raise _AE.StoreRollbackError(
                            "recovery_ledger_finalize_failed",
                            "independent consumed-nonces ledger disappeared or diverged from committed_ledger_sha256 before finalization could be recorded",
                        )
                updated["last_consumed_recovery"]["ledger_finalized"] = True
                changed = True
        if changed:
            self._write_witness_doc(updated)

    def _inspect_consumed_ledger_raw_strict(self) -> tuple[bool, str, bytes | None]:
        """Strictly inspect `<anchor>.consumed-nonces` via pinned dir_fd, propagating identity/I/O/metadata errors (R18 H1)."""
        lpath = self.consumed_nonces_path
        try:
            os.lstat(os.fspath(lpath.parent))
        except FileNotFoundError:
            return False, "missing", None
        except OSError as exc:
            if exc.errno is not None and exc.errno not in (errno.ELOOP, errno.EISDIR, errno.ENOTDIR):
                raise _AE.StoreRollbackError("consumed_ledger_unreadable", f"rollback anchor dir unreadable: {exc}") from exc
            raise _AE.StoreRollbackError("anchor_corrupt", f"rollback anchor dir invalid: {exc}") from exc
        try:
            pfd = _open_owned_dir_fd(lpath.parent, label="rollback anchor dir", require_private=True)
        except DeviceValidateError as exc:
            cause = exc.__cause__
            if isinstance(cause, OSError) and cause.errno is not None and cause.errno not in (errno.ELOOP, errno.EISDIR, errno.ENOTDIR):
                raise _AE.StoreRollbackError("consumed_ledger_unreadable", str(exc)) from exc
            raise _AE.StoreRollbackError("anchor_corrupt", str(exc)) from exc
        lname = lpath.name
        euid = os.geteuid()
        try:
            try:
                lst = os.lstat(lname, dir_fd=pfd)
            except FileNotFoundError:
                return False, "missing", None
            except OSError as exc:
                if exc.errno is not None and exc.errno not in (errno.ELOOP, errno.EISDIR, errno.ENOTDIR):
                    raise _AE.StoreRollbackError(
                        "consumed_ledger_unreadable", f"consumed recovery nonces ledger unreadable (I/O error): {exc}"
                    ) from exc
                raise _AE.StoreRollbackError("anchor_unrecoverable_entry", f"consumed recovery nonces ledger invalid: {exc}") from exc
            if not stat.S_ISREG(lst.st_mode):
                raise _AE.StoreRollbackError(
                    "anchor_unrecoverable_entry",
                    f"existing consumed-nonces ledger {lpath} is not a regular file; refusing replacement",
                )
            if lst.st_uid != euid:
                raise _AE.StoreRollbackError(
                    "anchor_unrecoverable_entry",
                    f"existing consumed-nonces ledger owned by uid {lst.st_uid} != expected uid {euid}; refusing replacement",
                )
            if (lst.st_mode & 0o077) != 0 or lst.st_size > _AE.MAX_ANCHOR_FILE_BYTES:
                rflags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0)
                try:
                    fd = os.open(lname, rflags, dir_fd=pfd)
                except FileNotFoundError:
                    return False, "missing", None
                except OSError as exc:
                    if exc.errno is not None and exc.errno not in (errno.ELOOP, errno.EISDIR, errno.ENOTDIR):
                        raise _AE.StoreRollbackError(
                            "consumed_ledger_unreadable", f"consumed recovery nonces ledger unreadable (I/O error): {exc}"
                        ) from exc
                    raise _AE.StoreRollbackError("anchor_unrecoverable_entry", f"cannot open consumed-nonces ledger: {exc}") from exc
                try:
                    fst = os.fstat(fd)
                    if not stat.S_ISREG(fst.st_mode) or fst.st_uid != euid:
                        raise _AE.StoreRollbackError("anchor_unrecoverable_entry", "consumed-nonces ledger changed during inspection")
                    chunks: list[bytes] = []
                    total = 0
                    limit = _AE.MAX_ANCHOR_FILE_BYTES + 1
                    while total < limit:
                        chunk = os.read(fd, min(65536, limit - total))
                        if not chunk:
                            break
                        chunks.append(chunk)
                        total += len(chunk)
                    raw = b"".join(chunks)
                except OSError as exc:
                    if exc.errno is not None and exc.errno not in (errno.ELOOP, errno.EISDIR, errno.ENOTDIR):
                        raise _AE.StoreRollbackError(
                            "consumed_ledger_unreadable", f"consumed recovery nonces ledger unreadable (I/O error): {exc}"
                        ) from exc
                    raise _AE.StoreRollbackError("anchor_unrecoverable_entry", f"cannot read consumed-nonces ledger: {exc}") from exc
                finally:
                    os.close(fd)
                if len(raw) <= _AE.MAX_ANCHOR_FILE_BYTES:
                    self._check_foreign_host_in_raw(raw)
                if len(raw) > _AE.MAX_ANCHOR_FILE_BYTES:
                    raise _AE.StoreRollbackError(
                        "anchor_oversize_unrecoverable",
                        f"existing consumed-nonces ledger exceeds {_AE.MAX_ANCHOR_FILE_BYTES}-byte cap; refusing replacement",
                    )
                if (fst.st_mode & 0o077) != 0:
                    raise _AE.StoreRollbackError(
                        "anchor_mode_unsafe",
                        f"existing consumed-nonces ledger has unsafe permissions 0o{stat.S_IMODE(fst.st_mode):o}; remediate out-of-band",
                    )
                return True, "sha256:" + hashlib.sha256(raw).hexdigest(), raw
            try:
                raw = _AE._read_regular_file_at(
                    pfd,
                    lname,
                    max_bytes=_AE.MAX_ANCHOR_FILE_BYTES,
                    label="consumed recovery nonces ledger",
                    require_owned=True,
                    require_private=True,
                )
            except FileNotFoundError:
                return False, "missing", None
            except OSError as exc:
                if exc.errno is not None and exc.errno not in (errno.ELOOP, errno.EISDIR, errno.ENOTDIR):
                    raise _AE.StoreRollbackError(
                        "consumed_ledger_unreadable", f"consumed recovery nonces ledger unreadable (I/O error): {exc}"
                    ) from exc
                msg = str(exc)
                if "unsafe permissions" in msg:
                    raise _AE.StoreRollbackError("anchor_mode_unsafe", msg) from exc
                if "exceeds cap" in msg:
                    raise _AE.StoreRollbackError("anchor_oversize_unrecoverable", msg) from exc
                raise _AE.StoreRollbackError("anchor_unrecoverable_entry", msg) from exc
        finally:
            os.close(pfd)
        self._check_foreign_host_in_raw(raw)
        return True, "sha256:" + hashlib.sha256(raw).hexdigest(), raw

    def read_consumed_nonces_with_digest(
        self,
        *,
        require_if_established: bool = True,
        prior_witness: dict[str, Any] | None = None,
    ) -> tuple[list[str], str]:
        """Read `<anchor>.consumed-nonces` ONCE and return `(entries, raw_sha256_or_missing)` from the same verified snapshot (R19 H1)."""
        exists, raw_sha, raw = self._inspect_consumed_ledger_raw_strict()
        if not exists or raw is None:
            if require_if_established and self._is_consumed_ledger_established(prior_witness):
                raise _AE.StoreRollbackError(
                    "consumed_ledger_missing",
                    "established independent consumed-nonces ledger is missing; pass --repair-consumed-ledger for authenticated recovery",
                )
            return [], "missing"
        return self._parse_and_validate_consumed_ledger_raw(raw), raw_sha

    @staticmethod
    def _is_authorized_legacy_r17_pre_commit_ledger(
        cur_entries: Sequence[str],
        pending_entries: Sequence[str],
        lcr: Mapping[str, Any],
    ) -> bool:
        """Verify whether `cur_entries` is a legitimate R17 pre-commit input to `pending_entries` when `pre_commit_ledger_sha256` is absent (R20 H2/M2).

        In R17 ordinary recovery (`repair_consumed_ledger=False`), `issue_recovery_challenge` had
        already migrated prior witness/sidecar entries into the live ledger, so only `w_nonce` was
        new after `cur_entries` (optional disk store history preceded `cur_entries` and could never
        evict any independent ledger entry):
          - If `len(cur_entries) < MAX_CONSUMED_NONCES_LEDGER_ENTRIES`: ZERO independent entries
            could be evicted (`set(cur_entries)` MUST be a subset of `pending_entries`).
          - If `len(cur_entries) == MAX_CONSUMED_NONCES_LEDGER_ENTRIES`: `pending_entries` must also
            have length 128, add ONLY `w_nonce` (at the end), and evict ONLY the single oldest
            non-promoted entry while allowing at most `2 * MAX_WITNESS_SUPERSEDED_NONCES + 1`
            prior receipt/challenge entries from `cur_entries` to move to the tail before `w_nonce`
            via last-occurrence deduplication.
        """
        if bool(lcr.get("repair_consumed_ledger", False)):
            return False
        w_nonce = lcr.get("nonce")
        if not isinstance(w_nonce, str) or w_nonce in cur_entries:
            return False
        pending_list = list(pending_entries)
        if not pending_list or pending_list[-1] != w_nonce:
            return False
        cur_list = list(cur_entries)
        cur_set = set(cur_list)
        pending_set = set(pending_list)
        missing = [x for x in cur_list if x not in pending_set]
        if len(cur_list) < MAX_CONSUMED_NONCES_LEDGER_ENTRIES:
            return not missing
        if not missing:
            return True
        if len(pending_list) != MAX_CONSUMED_NONCES_LEDGER_ENTRIES:
            return False
        new_in_pending = [x for x in pending_list if x not in cur_set]
        if new_in_pending != [w_nonce]:
            return False
        if len(missing) != 1:
            return False
        evicted = missing[0]
        evicted_idx = cur_list.index(evicted)
        pos = {n: i for i, n in enumerate(cur_list)}
        # Find the longest prefix of `pending_list[:-1]` whose positions in `cur_list` are strictly
        # increasing and strictly after `evicted_idx`; remaining entries before `w_nonce` are tail-promoted.
        u = 0
        prev_pos = evicted_idx
        body = pending_list[:-1]
        while u < len(body):
            p = pos.get(body[u], -1)
            if p <= prev_pos:
                break
            prev_pos = p
            u += 1
        promoted_set = set(body[u:])
        if len(promoted_set) > (2 * MAX_WITNESS_SUPERSEDED_NONCES + 1):
            return False
        remaining_unpromoted = [x for x in cur_list if x not in promoted_set]
        return remaining_unpromoted == [evicted, *body[:u]]

    def _read_already_durable_pending_recovery_ledger(self, prior_witness: dict[str, Any]) -> list[str] | None:
        """Return the exact verified durable ledger sequence iff `<anchor>.consumed-nonces` matches `committed_ledger_sha256` from ONE read (R19 H3 + R18 H1 + R16 H2).

        ALWAYS propagates identity (`anchor_host_mismatch`), I/O (`consumed_ledger_unreadable`),
        metadata (`anchor_mode_unsafe`, `anchor_unrecoverable_entry`, `anchor_oversize_unrecoverable`,
        `anchor_corrupt`), and overflow (`consumed_ledger_capacity_exceeded`) errors instead of
        converting them into a digest mismatch.
        """
        lcr = prior_witness.get("last_consumed_recovery")
        if not isinstance(lcr, dict):
            return None
        committed_sha = lcr.get("committed_ledger_sha256")
        if not isinstance(committed_sha, str) or not _AE.SHA256_RE.match(committed_sha):
            return None
        exists, _raw_sha, raw = self._inspect_consumed_ledger_raw_strict()
        if not exists or raw is None:
            return None
        try:
            cur_ledger = self._parse_and_validate_consumed_ledger_raw(raw)
        except _AE.StoreRollbackError as exc:
            if exc.code == "consumed_ledger_corrupt":
                return None
            raise
        if hmac.compare_digest(_AE.canonical_sha256(cur_ledger), committed_sha):
            return list(cur_ledger)
        return None

    def _is_pending_recovery_ledger_already_durable(self, prior_witness: dict[str, Any]) -> bool:
        """Return True iff `prior_witness.last_consumed_recovery` carries `committed_ledger_sha256` matching the durable ledger (R19 H3 + R18 H1)."""
        return self._read_already_durable_pending_recovery_ledger(prior_witness) is not None

    def _is_destination_authorized_for_pending_finalization(
        self,
        prior_witness: dict[str, Any],
        pending_entries: Sequence[str],
        pre_commit_sha: str | None,
        *,
        allow_missing_destination: bool = True,
    ) -> bool:
        """Return True iff the current destination ledger is authorized for pending finalization without owner repair (R19 H2/M2)."""
        lcr = prior_witness.get("last_consumed_recovery")
        if not isinstance(lcr, dict):
            return False
        committed_sha = lcr.get("committed_ledger_sha256")
        if not isinstance(committed_sha, str) or not _AE.SHA256_RE.match(committed_sha):
            return False
        is_repair = bool(lcr.get("repair_consumed_ledger", False))
        exists, cur_raw_sha, cur_raw = self._inspect_consumed_ledger_raw_strict()
        if not exists or cur_raw is None:
            return pre_commit_sha is None or pre_commit_sha == "missing" or allow_missing_destination
        cur_entries: list[str] | None = None
        try:
            cur_entries = self._parse_and_validate_consumed_ledger_raw(cur_raw)
        except _AE.StoreRollbackError as exc:
            if exc.code != "consumed_ledger_corrupt":
                raise
            if not is_repair:
                return False
        else:
            if hmac.compare_digest(_AE.canonical_sha256(cur_entries), committed_sha):
                return True
        if pre_commit_sha is not None:
            return hmac.compare_digest(cur_raw_sha, pre_commit_sha)
        if cur_entries is None:
            return False
        return self._is_authorized_legacy_r17_pre_commit_ledger(cur_entries, pending_entries, lcr)

    @_anchor_locked
    def _finalize_verified_pending_ledger(
        self,
        prior_witness: dict[str, Any],
        pending_rec: dict[str, Any],
        *,
        allow_missing_destination: bool = False,
    ) -> list[str]:
        """Verify destination ledger matches authorized pre-commit state (or is already durable/absent) before writing verified pending entries (R19 H1/H2/M2 + R18 H1/M3)."""
        lcr = prior_witness.get("last_consumed_recovery")
        if not isinstance(lcr, dict):
            raise _AE.StoreRollbackError("recovery_ledger_finalize_failed", "missing last_consumed_recovery metadata")
        committed_sha = lcr.get("committed_ledger_sha256")
        if not isinstance(committed_sha, str) or not _AE.SHA256_RE.match(committed_sha):
            raise _AE.StoreRollbackError("recovery_ledger_finalize_failed", "missing committed_ledger_sha256 metadata")
        pending_entries = list(pending_rec["entries"])
        rec_pre_sha = pending_rec.get("pre_commit_ledger_sha256")
        lcr_pre_sha = lcr.get("pre_commit_ledger_sha256")
        if (
            isinstance(rec_pre_sha, str)
            and isinstance(lcr_pre_sha, str)
            and not hmac.compare_digest(rec_pre_sha, lcr_pre_sha)
        ):
            raise _AE.StoreRollbackError(
                "consumed_ledger_target_changed",
                "pending ledger pre_commit_ledger_sha256 disagrees with witness receipt commitment; refusing to overwrite destination",
            )
        pre_commit_sha: str | None = lcr_pre_sha if isinstance(lcr_pre_sha, str) else (
            rec_pre_sha if isinstance(rec_pre_sha, str) else None
        )
        is_repair = bool(lcr.get("repair_consumed_ledger", False))

        exists, cur_raw_sha, cur_raw = self._inspect_consumed_ledger_raw_strict()
        if exists and cur_raw is not None:
            cur_entries: list[str] | None = None
            try:
                cur_entries = self._parse_and_validate_consumed_ledger_raw(cur_raw)
            except _AE.StoreRollbackError as exc:
                if exc.code != "consumed_ledger_corrupt":
                    raise
                if not is_repair:
                    raise
            else:
                if hmac.compare_digest(_AE.canonical_sha256(cur_entries), committed_sha):
                    return cur_entries
            if pre_commit_sha is not None:
                if not hmac.compare_digest(cur_raw_sha, pre_commit_sha):
                    raise _AE.StoreRollbackError(
                        "consumed_ledger_target_changed",
                        "consumed-nonces ledger changed unexpectedly since pending recovery commit; refusing to overwrite destination",
                    )
            elif cur_entries is None or not self._is_authorized_legacy_r17_pre_commit_ledger(
                cur_entries, pending_entries, lcr
            ):
                raise _AE.StoreRollbackError(
                    "consumed_ledger_target_changed",
                    "consumed-nonces ledger disagrees with authorized legacy pre-commit state; run `recover-nonce --repair-consumed-ledger` to authorize resolution",
                )
        else:
            if pre_commit_sha is not None and pre_commit_sha != "missing" and not allow_missing_destination:
                raise _AE.StoreRollbackError(
                    "consumed_ledger_target_changed",
                    "consumed-nonces ledger disappeared unexpectedly since pending recovery commit",
                )

        self._write_consumed_nonces_doc(pending_entries)
        persisted = self.read_consumed_nonces(require_if_established=False)
        if persisted != pending_entries or not hmac.compare_digest(_AE.canonical_sha256(persisted), committed_sha):
            raise _AE.StoreRollbackError(
                "recovery_ledger_finalize_failed",
                "persisted consumed-nonces ledger disagrees with committed sequence/digest after write",
            )
        return pending_entries

    def _retire_pending_ledger(self, *, ignore_errors: bool = True) -> None:
        """Durably retire `<anchor>.pending-ledger` once the recovery witness is finalized (R17 H1)."""
        try:
            if os.path.lexists(os.fspath(self.pending_ledger_path)):
                self.pending_ledger_path.unlink(missing_ok=True)
                _fsync_dir_strict(self.path.parent)
        except OSError:
            if not ignore_errors:
                raise

    def _read_verified_pending_ledger_record(self, prior_witness: dict[str, Any]) -> dict[str, Any] | None:
        """Read and cryptographically verify `<anchor>.pending-ledger` against `prior_witness` (R18 M2/L1 + R17 H1).

        Returns `{"entries": list[str], "pre_commit_ledger_sha256": str | None}` iff `<anchor>.pending-ledger`
        exists, has safe private owned regular-file metadata, belongs to this host, matches
        `(nonce, epoch, store_generation, store_sha256, committed_ledger_sha256)`, and hashes to
        `committed_ledger_sha256`.
        Raises:
          - `consumed_ledger_unreadable` on transient I/O errors
          - `anchor_host_mismatch` on a foreign host key (even if permissions are unsafe)
          - `pending_ledger_metadata_unsafe` on unsafe permissions/owner/file-type/size (preserving the sidecar!)
        Returns `None` iff absent or syntactically/cryptographically mismatched or non-ASCII/malformed.
        """
        lcr = prior_witness.get("last_consumed_recovery")
        if not isinstance(lcr, dict):
            return None
        committed_sha = lcr.get("committed_ledger_sha256")
        if not isinstance(committed_sha, str) or not _AE.SHA256_RE.match(committed_sha):
            return None
        w_nonce = prior_witness.get("last_consumed_recovery_nonce")
        lcr_nonce = lcr.get("nonce")
        lcr_epoch = lcr.get("epoch")
        w_gen = prior_witness.get("store_generation")
        w_sha = prior_witness.get("store_sha256")
        if (
            not isinstance(w_nonce, str)
            or not _AE.NONCE_RE.match(w_nonce)
            or not isinstance(lcr_nonce, str)
            or not _AE.NONCE_RE.match(lcr_nonce)
            or not hmac.compare_digest(w_nonce, lcr_nonce)
            or not _AE._is_exact_int(lcr_epoch)
            or not _AE._is_exact_int(w_gen)
            or not isinstance(w_sha, str)
            or not _AE.RAW_SHA256_HEX_RE.match(w_sha)
        ):
            return None
        ppath = self.pending_ledger_path
        try:
            os.lstat(os.fspath(ppath.parent))
        except FileNotFoundError:
            return None
        except OSError as exc:
            if exc.errno is not None and exc.errno not in (errno.ELOOP, errno.EISDIR, errno.ENOTDIR):
                raise _AE.StoreRollbackError("consumed_ledger_unreadable", f"rollback anchor dir unreadable: {exc}") from exc
            raise _AE.StoreRollbackError("pending_ledger_metadata_unsafe", f"rollback anchor dir invalid: {exc}") from exc
        try:
            pfd = _open_owned_dir_fd(ppath.parent, label="rollback anchor dir", require_private=True)
        except DeviceValidateError as exc:
            cause = exc.__cause__
            if isinstance(cause, OSError) and cause.errno is not None and cause.errno not in (errno.ELOOP, errno.EISDIR, errno.ENOTDIR):
                raise _AE.StoreRollbackError("consumed_ledger_unreadable", str(exc)) from exc
            raise _AE.StoreRollbackError("pending_ledger_metadata_unsafe", str(exc)) from exc
        euid = os.geteuid()
        try:
            try:
                lst = os.lstat(ppath.name, dir_fd=pfd)
            except FileNotFoundError:
                return None
            except OSError as exc:
                if exc.errno is not None and exc.errno not in (errno.ELOOP, errno.EISDIR, errno.ENOTDIR):
                    raise _AE.StoreRollbackError(
                        "consumed_ledger_unreadable", f"pending consumed-nonces ledger unreadable (I/O error): {exc}"
                    ) from exc
                raise _AE.StoreRollbackError(
                    "pending_ledger_metadata_unsafe", f"pending consumed-nonces ledger metadata invalid: {exc}"
                ) from exc
            if not stat.S_ISREG(lst.st_mode):
                raise _AE.StoreRollbackError(
                    "pending_ledger_metadata_unsafe",
                    f"pending consumed-nonces ledger {ppath} is not a regular file; remediate out-of-band",
                )
            if lst.st_uid != euid:
                raise _AE.StoreRollbackError(
                    "pending_ledger_metadata_unsafe",
                    f"pending consumed-nonces ledger owned by uid {lst.st_uid} != expected uid {euid}; remediate out-of-band",
                )
            if (lst.st_mode & 0o077) != 0 or lst.st_size > _AE.MAX_ANCHOR_FILE_BYTES:
                rflags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0)
                try:
                    fd = os.open(ppath.name, rflags, dir_fd=pfd)
                except FileNotFoundError:
                    return None
                except OSError as exc:
                    if exc.errno is not None and exc.errno not in (errno.ELOOP, errno.EISDIR, errno.ENOTDIR):
                        raise _AE.StoreRollbackError(
                            "consumed_ledger_unreadable", f"pending consumed-nonces ledger unreadable (I/O error): {exc}"
                        ) from exc
                    raise _AE.StoreRollbackError(
                        "pending_ledger_metadata_unsafe", f"cannot open pending consumed-nonces ledger: {exc}"
                    ) from exc
                try:
                    fst = os.fstat(fd)
                    if not stat.S_ISREG(fst.st_mode) or fst.st_uid != euid:
                        raise _AE.StoreRollbackError(
                            "pending_ledger_metadata_unsafe", "pending consumed-nonces ledger changed during inspection"
                        )
                    chunks: list[bytes] = []
                    total = 0
                    limit = _AE.MAX_ANCHOR_FILE_BYTES + 1
                    while total < limit:
                        chunk = os.read(fd, min(65536, limit - total))
                        if not chunk:
                            break
                        chunks.append(chunk)
                        total += len(chunk)
                    raw = b"".join(chunks)
                except OSError as exc:
                    if exc.errno is not None and exc.errno not in (errno.ELOOP, errno.EISDIR, errno.ENOTDIR):
                        raise _AE.StoreRollbackError(
                            "consumed_ledger_unreadable", f"pending consumed-nonces ledger unreadable (I/O error): {exc}"
                        ) from exc
                    raise _AE.StoreRollbackError(
                        "pending_ledger_metadata_unsafe", f"cannot read pending consumed-nonces ledger: {exc}"
                    ) from exc
                finally:
                    os.close(fd)
                if len(raw) <= _AE.MAX_ANCHOR_FILE_BYTES:
                    self._check_foreign_host_in_raw(raw)
                if len(raw) > _AE.MAX_ANCHOR_FILE_BYTES:
                    raise _AE.StoreRollbackError(
                        "pending_ledger_metadata_unsafe",
                        f"pending consumed-nonces ledger exceeds {_AE.MAX_ANCHOR_FILE_BYTES}-byte cap; remediate out-of-band",
                    )
                if (fst.st_mode & 0o077) != 0:
                    raise _AE.StoreRollbackError(
                        "pending_ledger_metadata_unsafe",
                        f"pending consumed-nonces ledger has unsafe permissions 0o{stat.S_IMODE(fst.st_mode):o}; fix permissions to 0o600 to recover committed history",
                    )
            else:
                try:
                    raw = _AE._read_regular_file_at(
                        pfd,
                        ppath.name,
                        max_bytes=_AE.MAX_ANCHOR_FILE_BYTES,
                        label="pending consumed-nonces ledger",
                        require_owned=True,
                        require_private=True,
                    )
                except FileNotFoundError:
                    return None
                except OSError as exc:
                    if exc.errno is not None and exc.errno not in (errno.ELOOP, errno.EISDIR, errno.ENOTDIR):
                        raise _AE.StoreRollbackError(
                            "consumed_ledger_unreadable", f"pending consumed-nonces ledger unreadable (I/O error): {exc}"
                        ) from exc
                    raise _AE.StoreRollbackError(
                        "pending_ledger_metadata_unsafe",
                        f"pending consumed-nonces ledger has unsafe metadata: {exc}; remediate out-of-band to preserve committed history",
                    ) from exc
        finally:
            os.close(pfd)
        self._check_foreign_host_in_raw(raw)
        try:
            doc = _AE.parse_strict_json(raw)
        except _AE.MalformedRecordError:
            return None
        base_keys = {
            "host_key",
            "nonce",
            "epoch",
            "store_generation",
            "store_sha256",
            "committed_ledger_sha256",
            "ledger_entries",
        }
        opt_keys = {"pre_commit_ledger_sha256"}
        if not isinstance(doc, dict) or not base_keys.issubset(set(doc)) or not set(doc).issubset(base_keys | opt_keys):
            return None
        hk = doc["host_key"]
        if not isinstance(hk, str) or not _AE.KEY_ID_RE.match(hk):
            return None
        if self.expected_host_key is not None and not hmac.compare_digest(hk, self.expected_host_key):
            raise _AE.StoreRollbackError("anchor_host_mismatch", "pending consumed-nonces ledger belongs to a different host")
        p_nonce = doc["nonce"]
        p_sha = doc["store_sha256"]
        p_csha = doc["committed_ledger_sha256"]
        if (
            not isinstance(p_nonce, str)
            or not _AE.NONCE_RE.match(p_nonce)
            or not hmac.compare_digest(p_nonce, w_nonce)
            or not _AE._is_exact_int(doc["epoch"])
            or doc["epoch"] != lcr_epoch
            or not _AE._is_exact_int(doc["store_generation"])
            or doc["store_generation"] != w_gen
            or not isinstance(p_sha, str)
            or not _AE.RAW_SHA256_HEX_RE.match(p_sha)
            or not hmac.compare_digest(p_sha, w_sha)
            or not isinstance(p_csha, str)
            or not _AE.SHA256_RE.match(p_csha)
            or not hmac.compare_digest(p_csha, committed_sha)
        ):
            return None
        p_pre_sha: str | None = None
        if "pre_commit_ledger_sha256" in doc:
            raw_pre = doc["pre_commit_ledger_sha256"]
            if not isinstance(raw_pre, str) or (raw_pre != "missing" and not _AE.SHA256_RE.match(raw_pre)):
                return None
            p_pre_sha = raw_pre
        entries = doc["ledger_entries"]
        if (
            not isinstance(entries, list)
            or not entries
            or len(entries) > MAX_CONSUMED_NONCES_LEDGER_ENTRIES
            or not all(isinstance(x, str) and _AE.NONCE_RE.match(x) for x in entries)
            or len(set(entries)) != len(entries)
            or w_nonce not in entries
            or not hmac.compare_digest(_AE.canonical_sha256(entries), committed_sha)
        ):
            return None
        return {
            "entries": list(entries),
            "pre_commit_ledger_sha256": p_pre_sha,
        }

    def _read_verified_pending_ledger(self, prior_witness: dict[str, Any]) -> list[str] | None:
        """Read and cryptographically verify `<anchor>.pending-ledger` entries against `prior_witness` (R18 M2/L1 + R17 H1)."""
        rec = self._read_verified_pending_ledger_record(prior_witness)
        return list(rec["entries"]) if rec is not None else None

    def _read_witness_verified_store_consumed_nonces(self, prior_witness: dict[str, Any]) -> list[str] | None:
        """Read `consumed_recovery_nonces` strictly from the replay store file verified by `prior_witness` (R17 H2).

        Returns the verified list of valid nonces iff `self.store_dir` holds `replay-store.v<store_generation>.json`
        whose SHA-256 matches `prior_witness['store_sha256']`. Raises `store_unreadable` on transient I/O errors
        and returns `None` iff the witness-verified store is missing, mismatched, or unverifiable.
        """
        if self.store_dir is None:
            return None
        w_gen = prior_witness.get("store_generation")
        w_sha = prior_witness.get("store_sha256")
        if not _AE._is_exact_int(w_gen) or w_gen < 0 or not isinstance(w_sha, str) or not _AE.RAW_SHA256_HEX_RE.match(w_sha):
            return None
        try:
            os.lstat(os.fspath(self.store_dir))
        except FileNotFoundError:
            return None
        except OSError as exc:
            if exc.errno is not None and exc.errno not in (errno.ELOOP, errno.EISDIR, errno.ENOTDIR):
                raise _AE.StoreRollbackError("store_unreadable", f"replay-store dir unreadable: {exc}") from exc
            return None
        try:
            sfd = _open_owned_dir_fd(self.store_dir, label="approval replay-store", require_private=True)
        except DeviceValidateError as exc:
            cause = exc.__cause__
            if isinstance(cause, FileNotFoundError):
                return None
            if isinstance(cause, OSError) and cause.errno is not None and cause.errno not in (errno.ELOOP, errno.EISDIR, errno.ENOTDIR):
                raise _AE.StoreRollbackError("store_unreadable", str(exc)) from exc
            return None
        vname = f"replay-store.v{w_gen}.json"
        try:
            try:
                raw = _AE._read_regular_file_at(
                    sfd,
                    vname,
                    max_bytes=_AE.MAX_STORE_FILE_BYTES,
                    label=f"replay store {vname}",
                    require_owned=True,
                    require_private=True,
                )
            except FileNotFoundError:
                return None
            except OSError as exc:
                if exc.errno is not None and exc.errno not in (errno.ELOOP, errno.EISDIR, errno.ENOTDIR):
                    raise _AE.StoreRollbackError("store_unreadable", f"replay store {vname} unreadable (I/O error): {exc}") from exc
                return None
            except _AE.StoreRollbackError:
                return None
        finally:
            os.close(sfd)
        if not hmac.compare_digest(hashlib.sha256(raw).hexdigest(), w_sha):
            return None
        try:
            doc = _AE._validate_store_shape(_AE.parse_strict_json(raw), self.expected_host_key or "")
        except _AE.EnforcementError:
            return None
        return [n for n in doc.get("consumed_recovery_nonces", ()) if isinstance(n, str) and _AE.NONCE_RE.match(n)]

    def _is_incomplete_ledger_unrecoverable(self, prior_witness: dict[str, Any] | None) -> bool:
        """Return True iff `prior_witness` has unfinalized or untagged-legacy ordinary recovery history that cannot be finalized directly without owner repair (R19 H2/M2 + R17 H1/H2)."""
        if not isinstance(prior_witness, dict):
            return False
        lcr = prior_witness.get("last_consumed_recovery")
        if not isinstance(lcr, dict):
            return False
        if lcr.get("ledger_finalized") is False:
            if self._read_already_durable_pending_recovery_ledger(prior_witness) is not None:
                return False
            lcr_pre_sha = lcr.get("pre_commit_ledger_sha256")
            pending_rec = self._read_verified_pending_ledger_record(prior_witness)
            if pending_rec is not None:
                rec_pre_sha = pending_rec.get("pre_commit_ledger_sha256")
                if (
                    isinstance(rec_pre_sha, str)
                    and isinstance(lcr_pre_sha, str)
                    and not hmac.compare_digest(rec_pre_sha, lcr_pre_sha)
                ):
                    return True
                eff_pre_sha = lcr_pre_sha if isinstance(lcr_pre_sha, str) else (
                    rec_pre_sha if isinstance(rec_pre_sha, str) else None
                )
                return not self._is_destination_authorized_for_pending_finalization(
                    prior_witness, pending_rec["entries"], eff_pre_sha, allow_missing_destination=True
                )
            store_nonces = self._read_witness_verified_store_consumed_nonces(prior_witness)
            if store_nonces is None:
                return True
            lcr_sup = list(lcr.get("superseded_nonces") or [])
            w_nonce = prior_witness.get("last_consumed_recovery_nonce")
            committed_sha = lcr.get("committed_ledger_sha256")
            if not isinstance(w_nonce, str) or not isinstance(committed_sha, str):
                return True
            committed_ordered = list(
                reversed(dict.fromkeys(reversed([*store_nonces, *lcr_sup, w_nonce])))
            )[-MAX_CONSUMED_NONCES_LEDGER_ENTRIES:]
            if not hmac.compare_digest(_AE.canonical_sha256(committed_ordered), committed_sha):
                return True
            eff_pre_sha = lcr_pre_sha if isinstance(lcr_pre_sha, str) else None
            return not self._is_destination_authorized_for_pending_finalization(
                prior_witness, committed_ordered, eff_pre_sha, allow_missing_destination=True
            )
        if "ledger_finalized" not in lcr and not lcr.get("repair_consumed_ledger", False):
            return self._read_witness_verified_store_consumed_nonces(prior_witness) is None
        return False

    def read_recoverable_duplicate_ledger_nonces(
        self,
        *,
        expected_target_ledger_sha256: str | None,
    ) -> list[str]:
        """Require reading the exact digest-bound non-missing corrupt ledger before extracting deduplicated valid nonces (R16 M2 + R15 M2)."""
        if expected_target_ledger_sha256 is None or expected_target_ledger_sha256 == "missing":
            return []
        lpath = self.consumed_nonces_path
        try:
            pfd = _open_owned_dir_fd(lpath.parent, label="rollback anchor dir", require_private=True)
        except DeviceValidateError as exc:
            cause = exc.__cause__
            if isinstance(cause, OSError) and cause.errno is not None and cause.errno not in (errno.ELOOP, errno.EISDIR, errno.ENOTDIR):
                raise _AE.StoreRollbackError("consumed_ledger_unreadable", str(exc)) from exc
            raise _AE.StoreRollbackError("anchor_corrupt", str(exc)) from exc
        try:
            try:
                raw = _AE._read_regular_file_at(
                    pfd,
                    lpath.name,
                    max_bytes=_AE.MAX_ANCHOR_FILE_BYTES,
                    label="consumed recovery nonces ledger",
                    require_owned=True,
                    require_private=True,
                )
            except FileNotFoundError as exc:
                raise _AE.StoreRollbackError(
                    "consumed_ledger_target_changed",
                    "signed corrupt consumed-nonces ledger disappeared before repair; run a fresh `recover-nonce --repair-consumed-ledger`",
                ) from exc
            except OSError as exc:
                if exc.errno is not None and exc.errno not in (errno.ELOOP, errno.EISDIR, errno.ENOTDIR):
                    raise _AE.StoreRollbackError(
                        "consumed_ledger_unreadable", f"consumed recovery nonces ledger unreadable (I/O error): {exc}"
                    ) from exc
                raise _AE.StoreRollbackError(
                    "consumed_ledger_target_changed",
                    f"cannot safely read signed corrupt consumed-nonces ledger: {exc}",
                ) from exc
        finally:
            os.close(pfd)
        actual_sha = "sha256:" + hashlib.sha256(raw).hexdigest()
        if not hmac.compare_digest(actual_sha, expected_target_ledger_sha256):
            raise _AE.StoreRollbackError(
                "consumed_ledger_target_changed",
                "consumed-nonces ledger changed since repair challenge was issued; run a fresh `recover-nonce --repair-consumed-ledger`",
            )
        self._check_foreign_host_in_raw(raw)
        try:
            doc = _AE.parse_strict_json(raw)
        except _AE.MalformedRecordError:
            return []
        if (
            not isinstance(doc, dict)
            or set(doc) != {"host_key", "consumed_nonces"}
            or not isinstance(doc["host_key"], str)
            or not _AE.KEY_ID_RE.match(doc["host_key"])
            or not isinstance(doc["consumed_nonces"], list)
            or not all(isinstance(x, str) and _AE.NONCE_RE.match(x) for x in doc["consumed_nonces"])
        ):
            return []
        if self.expected_host_key is not None and not hmac.compare_digest(doc["host_key"], self.expected_host_key):
            raise _AE.StoreRollbackError("anchor_host_mismatch", "consumed recovery nonces ledger belongs to a different host")
        nonces = list(doc["consumed_nonces"])
        if len(nonces) > MAX_CONSUMED_NONCES_LEDGER_ENTRIES:
            raise _AE.StoreRollbackError(
                "consumed_ledger_capacity_exceeded",
                f"consumed recovery nonces ledger has {len(nonces)} entries exceeding {MAX_CONSUMED_NONCES_LEDGER_ENTRIES}-entry capacity",
            )
        dedup = list(dict.fromkeys(nonces))
        return dedup

    def _parse_and_validate_consumed_ledger_raw(self, raw: bytes) -> list[str]:
        """Parse and strictly validate `<anchor>.consumed-nonces` bytes (enforcing host, uniqueness, & 128-entry cap — R14 M3)."""
        self._check_foreign_host_in_raw(raw)
        try:
            doc = _AE.parse_strict_json(raw)
        except _AE.MalformedRecordError as exc:
            raise _AE.StoreRollbackError("consumed_ledger_corrupt", f"consumed recovery nonces ledger corrupt: {exc}") from exc
        if (
            not isinstance(doc, dict)
            or set(doc) != {"host_key", "consumed_nonces"}
            or not isinstance(doc["host_key"], str)
            or not _AE.KEY_ID_RE.match(doc["host_key"])
            or not isinstance(doc["consumed_nonces"], list)
            or not all(isinstance(x, str) and _AE.NONCE_RE.match(x) for x in doc["consumed_nonces"])
        ):
            raise _AE.StoreRollbackError("consumed_ledger_corrupt", "invalid consumed recovery nonces ledger shape")
        if self.expected_host_key is not None and not hmac.compare_digest(doc["host_key"], self.expected_host_key):
            raise _AE.StoreRollbackError("anchor_host_mismatch", "consumed recovery nonces ledger belongs to a different host")
        nonces = list(doc["consumed_nonces"])
        if len(nonces) > MAX_CONSUMED_NONCES_LEDGER_ENTRIES:
            raise _AE.StoreRollbackError(
                "consumed_ledger_capacity_exceeded",
                f"consumed recovery nonces ledger has {len(nonces)} entries exceeding {MAX_CONSUMED_NONCES_LEDGER_ENTRIES}-entry capacity",
            )
        if len(set(nonces)) != len(nonces):
            raise _AE.StoreRollbackError(
                "consumed_ledger_corrupt",
                "consumed recovery nonces ledger contains duplicate entries",
            )
        return nonces

    def _inspect_existing_consumed_ledger_for_repair(
        self,
        pfd: int,
        *,
        require_corrupt: bool = True,
        prior_witness: dict[str, Any] | None = None,
    ) -> tuple[bool, str]:
        """Inspect `<anchor>.consumed-nonces` ONCE via pinned `pfd`, deriving both corruption/loss verdict & digest from the same bytes (R14 M1/M3 + R13 H2 + R8 M4)."""
        lname = self.consumed_nonces_path.name
        try:
            lst = os.lstat(lname, dir_fd=pfd)
        except FileNotFoundError as exc:
            if require_corrupt and not self._is_consumed_ledger_established(prior_witness):
                raise _AE.StoreRollbackError(
                    "consumed_ledger_healthy",
                    "independent consumed-nonces replay ledger is healthy (never established); --repair-consumed-ledger is unnecessary",
                ) from exc
            return False, "missing"
        except OSError as exc:
            if exc.errno is not None and exc.errno not in (errno.ELOOP, errno.EISDIR, errno.ENOTDIR):
                raise _AE.StoreRollbackError(
                    "consumed_ledger_unreadable", f"cannot inspect consumed-nonces ledger (I/O error): {exc}"
                ) from exc
            raise _AE.StoreRollbackError("consumed_ledger_corrupt", f"cannot inspect consumed-nonces ledger: {exc}") from exc
        if not stat.S_ISREG(lst.st_mode):
            raise _AE.StoreRollbackError(
                "anchor_unrecoverable_entry",
                f"existing consumed-nonces ledger {self.consumed_nonces_path} is not a regular file; refusing destructive replacement",
            )
        euid = os.geteuid()
        if lst.st_uid != euid:
            raise _AE.StoreRollbackError(
                "anchor_unrecoverable_entry",
                f"existing consumed-nonces ledger owned by uid {lst.st_uid} != expected uid {euid}; refusing replacement",
            )
        rflags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0)
        try:
            fd = os.open(lname, rflags, dir_fd=pfd)
        except OSError as exc:
            if exc.errno is not None and exc.errno not in (errno.ELOOP, errno.EISDIR, errno.ENOTDIR):
                raise _AE.StoreRollbackError(
                    "consumed_ledger_unreadable", f"cannot open consumed-nonces ledger for inspection (I/O error): {exc}"
                ) from exc
            raise _AE.StoreRollbackError("consumed_ledger_corrupt", f"cannot open consumed-nonces ledger for inspection: {exc}") from exc
        try:
            fst = os.fstat(fd)
            if not stat.S_ISREG(fst.st_mode) or fst.st_uid != euid:
                raise _AE.StoreRollbackError("anchor_unrecoverable_entry", "consumed-nonces ledger changed during inspection")
            chunks: list[bytes] = []
            total = 0
            limit = _AE.MAX_ANCHOR_FILE_BYTES + 1
            while total < limit:
                chunk = os.read(fd, min(65536, limit - total))
                if not chunk:
                    break
                chunks.append(chunk)
                total += len(chunk)
            raw = b"".join(chunks)
        except OSError as exc:
            if exc.errno is not None and exc.errno not in (errno.ELOOP, errno.EISDIR, errno.ENOTDIR):
                raise _AE.StoreRollbackError(
                    "consumed_ledger_unreadable", f"cannot read consumed-nonces ledger (I/O error): {exc}"
                ) from exc
            raise _AE.StoreRollbackError("consumed_ledger_corrupt", f"cannot read consumed-nonces ledger: {exc}") from exc
        finally:
            os.close(fd)
        if len(raw) <= _AE.MAX_ANCHOR_FILE_BYTES:
            self._check_foreign_host_in_raw(raw)
        if len(raw) > _AE.MAX_ANCHOR_FILE_BYTES:
            raise _AE.StoreRollbackError(
                "anchor_oversize_unrecoverable",
                f"existing consumed-nonces ledger exceeds {_AE.MAX_ANCHOR_FILE_BYTES}-byte cap; cannot verify identity or safely preserve",
            )
        if (fst.st_mode & 0o077) != 0:
            raise _AE.StoreRollbackError(
                "anchor_mode_unsafe",
                f"existing consumed-nonces ledger has unsafe permissions 0o{stat.S_IMODE(fst.st_mode):o}; remediate out-of-band",
            )
        if require_corrupt:
            try:
                self._parse_and_validate_consumed_ledger_raw(raw)
            except _AE.StoreRollbackError as exc:
                if exc.code != "consumed_ledger_corrupt":
                    raise
            else:
                raise _AE.StoreRollbackError(
                    "consumed_ledger_healthy",
                    "independent consumed-nonces replay ledger is healthy; --repair-consumed-ledger is refused",
                )
        return True, "sha256:" + hashlib.sha256(raw).hexdigest()

    def read_consumed_nonces(
        self,
        *,
        require_if_established: bool = True,
        prior_witness: dict[str, Any] | None = None,
    ) -> list[str]:
        """Read independent anchor-domain durable ledger of consumed recovery nonces; distinguishes never-used vs lost established ledger (R14 M1/M3 + R13 H2)."""
        lpath = self.consumed_nonces_path
        try:
            os.lstat(os.fspath(lpath.parent))
        except FileNotFoundError:
            if require_if_established and self._is_consumed_ledger_established(prior_witness):
                raise _AE.StoreRollbackError(
                    "consumed_ledger_missing",
                    "established independent consumed-nonces ledger is missing; pass --repair-consumed-ledger for authenticated recovery",
                )
            return []
        except OSError as exc:
            if exc.errno is not None and exc.errno not in (errno.ELOOP, errno.EISDIR, errno.ENOTDIR):
                raise _AE.StoreRollbackError("consumed_ledger_unreadable", f"rollback anchor dir unreadable: {exc}") from exc
            raise _AE.StoreRollbackError("anchor_corrupt", f"rollback anchor dir invalid: {exc}") from exc
        try:
            pfd = _open_owned_dir_fd(lpath.parent, label="rollback anchor dir", require_private=True)
        except DeviceValidateError as exc:
            cause = exc.__cause__
            if isinstance(cause, OSError) and cause.errno is not None and cause.errno not in (errno.ELOOP, errno.EISDIR, errno.ENOTDIR):
                raise _AE.StoreRollbackError("consumed_ledger_unreadable", str(exc)) from exc
            raise _AE.StoreRollbackError("anchor_corrupt", str(exc)) from exc
        try:
            try:
                raw = _AE._read_regular_file_at(
                    pfd,
                    lpath.name,
                    max_bytes=_AE.MAX_ANCHOR_FILE_BYTES,
                    label="consumed recovery nonces ledger",
                    require_owned=True,
                    require_private=True,
                )
            except FileNotFoundError:
                if require_if_established and self._is_consumed_ledger_established(prior_witness):
                    raise _AE.StoreRollbackError(
                        "consumed_ledger_missing",
                        "established independent consumed-nonces ledger is missing; pass --repair-consumed-ledger for authenticated recovery",
                    )
                return []
            except OSError as exc:
                if exc.errno is not None and exc.errno not in (errno.ELOOP, errno.EISDIR, errno.ENOTDIR):
                    raise _AE.StoreRollbackError(
                        "consumed_ledger_unreadable", f"consumed recovery nonces ledger unreadable (I/O error): {exc}"
                    ) from exc
                raise _AE.StoreRollbackError("consumed_ledger_corrupt", f"consumed recovery nonces ledger unsafe/corrupt: {exc}") from exc
            except _AE.StoreRollbackError as exc:
                raise _AE.StoreRollbackError("consumed_ledger_corrupt", f"consumed recovery nonces ledger unsafe/corrupt: {exc}") from exc
        finally:
            os.close(pfd)
        return self._parse_and_validate_consumed_ledger_raw(raw)

    def _write_consumed_nonces_doc(self, nonces: Sequence[str]) -> None:
        cleaned: list[str] = []
        seen: set[str] = set()
        for n in nonces:
            if isinstance(n, str) and _AE.NONCE_RE.match(n) and n not in seen:
                seen.add(n)
                cleaned.append(n)
        if len(cleaned) > MAX_CONSUMED_NONCES_LEDGER_ENTRIES:
            raise _AE.StoreRollbackError(
                "consumed_ledger_capacity_exceeded",
                f"required consumed recovery nonce history ({len(cleaned)} entries) exceeds ledger capacity ({MAX_CONSUMED_NONCES_LEDGER_ENTRIES})",
            )
        doc = {
            "host_key": self.expected_host_key,
            "consumed_nonces": cleaned,
        }
        try:
            self._write_witness_doc(doc, target=self.consumed_nonces_path)
        except _AE.StoreRollbackError as exc:
            raise _AE.StoreRollbackError(
                "recovery_ledger_finalize_failed",
                f"failed to durably persist independent consumed-nonces ledger: {exc}",
            ) from exc

    @_anchor_locked
    def record_consumed_nonces_batch(
        self,
        nonces: Sequence[str],
        *,
        prior_witness: dict[str, Any] | None = None,
    ) -> None:
        """Atomically record a batch of consumed/superseded recovery nonces with priority retention & postcondition check (R14 M1 + R12 M1 + R11 H2)."""
        req = list(dict.fromkeys(n for n in nonces if isinstance(n, str) and _AE.NONCE_RE.match(n)))
        if not req:
            return
        if len(req) > MAX_CONSUMED_NONCES_LEDGER_ENTRIES:
            raise _AE.StoreRollbackError(
                "consumed_ledger_capacity_exceeded",
                f"required consumed recovery nonce batch ({len(req)} entries) exceeds ledger capacity ({MAX_CONSUMED_NONCES_LEDGER_ENTRIES})",
            )
        existing = self.read_consumed_nonces(prior_witness=prior_witness)
        req_set = set(req)
        if req_set.issubset(existing):
            return
        # R12 M1: Give ALL required batch entries highest retention priority at the tail so a full ledger NEVER evicts
        # an overlapping older entry that the caller just promised to migrate durably!
        keep_existing = [n for n in existing if n not in req_set]
        budget_old = MAX_CONSUMED_NONCES_LEDGER_ENTRIES - len(req)
        retained = (keep_existing[-budget_old:] if budget_old > 0 else []) + req
        if retained != existing:
            self._write_consumed_nonces_doc(retained)
        persisted = self.read_consumed_nonces(require_if_established=False)
        if not req_set.issubset(persisted):
            raise _AE.StoreRollbackError(
                "recovery_ledger_finalize_failed",
                "persisted consumed-nonces ledger missing required migrated entries after write",
            )

    def record_consumed_nonce(self, nonce: str) -> None:
        """Atomically record a consumed recovery nonce in the independent anchor-domain ledger (R8 M2 + R7 H4)."""
        self.record_consumed_nonces_batch([nonce])

    def _preflight_consumed_ledger_repair(
        self,
        *,
        consumed_nonce: str,
        expected_target_ledger_sha256: str | None,
        create_backup: bool,
        allow_healthy_target: bool = False,
    ) -> str | None:
        """Verify & preserve a corrupt or unrecoverable-incomplete consumed-nonces ledger via pinned dir_fd before replacement (R17 H1 + R8 M4)."""
        lpath = self.consumed_nonces_path
        backup_name = f"{lpath.name}.preserved-{consumed_nonce[:16]}"
        try:
            pfd = _open_owned_dir_fd(lpath.parent, label="rollback anchor dir", require_private=True)
        except DeviceValidateError as exc:
            raise _AE.StoreRollbackError("anchor_corrupt", str(exc)) from exc
        try:
            lexists, cur_ledger_sha = self._inspect_existing_consumed_ledger_for_repair(
                pfd, require_corrupt=not allow_healthy_target
            )
            if expected_target_ledger_sha256 is not None and not hmac.compare_digest(
                cur_ledger_sha, expected_target_ledger_sha256
            ):
                raise _AE.StoreRollbackError(
                    "consumed_ledger_target_changed",
                    "consumed-nonces ledger changed since repair challenge was issued; run a fresh `recover-nonce --repair-consumed-ledger`",
                )
            backup_exists = False
            backup_st = None
            try:
                backup_st = os.lstat(backup_name, dir_fd=pfd)
                backup_exists = True
            except FileNotFoundError:
                backup_exists = False
            if backup_exists:
                if not lexists:
                    raise _AE.StoreRollbackError(
                        "recovery_nonce_replayed",
                        "preserved ledger backup exists for this recovery nonce while ledger disappeared; run a fresh `recover-nonce`",
                    )
                cur_st = os.lstat(lpath.name, dir_fd=pfd)
                if cur_st.st_ino != backup_st.st_ino or cur_st.st_dev != backup_st.st_dev:
                    raise _AE.StoreRollbackError(
                        "recovery_nonce_replayed",
                        "consumed-nonces ledger was already replaced for this recovery nonce; run a fresh `recover-nonce`",
                    )
                return os.fspath(lpath.parent / backup_name)
            if lexists and create_backup:
                try:
                    os.link(lpath.name, backup_name, src_dir_fd=pfd, dst_dir_fd=pfd)
                    _durable_fsync_fd(pfd)
                except OSError as exc:
                    raise _AE.StoreRollbackError(
                        "anchor_preserve_failed",
                        f"failed to durably preserve corrupt consumed-nonces ledger before replacement: {exc}",
                    ) from exc
                return os.fspath(lpath.parent / backup_name)
            return None
        finally:
            os.close(pfd)

    @_anchor_locked
    def complete_consumed_ledger_repair(
        self,
        *,
        consumed_nonce: str,
        expected_target_ledger_sha256: str | None,
        seed_nonces: Sequence[str] = (),
        expected_committed_ledger_sha256: str | None = None,
        allow_healthy_target: bool = False,
    ) -> str | None:
        """Preserve target ledger bytes and atomically write the exact ordered host-bound ledger matching `committed_ledger_sha256` (R17 M1 + R12 H2 + R8 M4)."""
        # R17 M1: Match planner (`build_recovery_witness_doc`) last-occurrence deduplication order exactly!
        all_entries = list(
            reversed(
                dict.fromkeys(
                    reversed(
                        [n for n in [*seed_nonces, consumed_nonce] if isinstance(n, str) and _AE.NONCE_RE.match(n)]
                    )
                )
            )
        )
        if len(all_entries) > MAX_CONSUMED_NONCES_LEDGER_ENTRIES:
            raise _AE.StoreRollbackError(
                "consumed_ledger_capacity_exceeded",
                f"required repaired consumed-nonces history ({len(all_entries)} entries) exceeds ledger capacity ({MAX_CONSUMED_NONCES_LEDGER_ENTRIES})",
            )
        if expected_committed_ledger_sha256 is not None and not hmac.compare_digest(
            _AE.canonical_sha256(all_entries), expected_committed_ledger_sha256
        ):
            raise _AE.StoreRollbackError(
                "recovery_ledger_finalize_failed",
                "reconstructed repaired consumed-nonces sequence disagrees with committed_ledger_sha256",
            )
        preserved = self._preflight_consumed_ledger_repair(
            consumed_nonce=consumed_nonce,
            expected_target_ledger_sha256=expected_target_ledger_sha256,
            create_backup=True,
            allow_healthy_target=allow_healthy_target,
        )
        self._write_consumed_nonces_doc(all_entries)
        persisted = self.read_consumed_nonces(require_if_established=False)
        if persisted != all_entries or (
            expected_committed_ledger_sha256 is not None
            and not hmac.compare_digest(_AE.canonical_sha256(persisted), expected_committed_ledger_sha256)
        ):
            raise _AE.StoreRollbackError(
                "recovery_ledger_finalize_failed",
                "persisted repaired consumed-nonces ledger disagrees with committed sequence/digest after write",
            )
        return preserved

    def _check_foreign_host_in_raw(self, raw: bytes) -> None:
        """Raise anchor_host_mismatch whenever a parseable witness names a different host (R4 H5)."""
        try:
            doc = _AE.parse_strict_json(raw)
        except _AE.MalformedRecordError:
            return
        if isinstance(doc, dict):
            hk = doc.get("host_key")
            if isinstance(hk, str) and _AE.KEY_ID_RE.match(hk):
                if self.expected_host_key is not None and not hmac.compare_digest(hk, self.expected_host_key):
                    raise _AE.StoreRollbackError("anchor_host_mismatch", "rollback anchor belongs to a different host")

    def read_witness(self) -> dict[str, Any] | None:
        """Read full host-bound anchor witness (returns None iff absent; distinguishes anchor_unreadable vs anchor_corrupt — R12 H1)."""
        parent = self.path.parent
        try:
            os.lstat(os.fspath(parent))
        except FileNotFoundError:
            return None
        except OSError as exc:
            if exc.errno is not None and exc.errno not in (errno.ELOOP, errno.EISDIR, errno.ENOTDIR):
                raise _AE.StoreRollbackError("anchor_unreadable", f"rollback anchor dir unreadable: {exc}") from exc
            raise _AE.StoreRollbackError("anchor_corrupt", f"rollback anchor dir invalid: {exc}") from exc
        try:
            pfd = _open_owned_dir_fd(parent, label="rollback anchor dir", require_private=True)
        except DeviceValidateError as exc:
            cause = exc.__cause__
            if isinstance(cause, OSError) and cause.errno is not None and cause.errno not in (errno.ELOOP, errno.EISDIR, errno.ENOTDIR):
                raise _AE.StoreRollbackError("anchor_unreadable", str(exc)) from exc
            raise _AE.StoreRollbackError("anchor_corrupt", str(exc)) from exc
        try:
            try:
                raw = _AE._read_regular_file_at(
                    pfd,
                    self.path.name,
                    max_bytes=_AE.MAX_ANCHOR_FILE_BYTES,
                    label="rollback anchor",
                    require_owned=True,
                    require_private=True,
                )
            except FileNotFoundError:
                return None
            except OSError as exc:
                if exc.errno is not None and exc.errno not in (errno.ELOOP, errno.EISDIR, errno.ENOTDIR):
                    raise _AE.StoreRollbackError("anchor_unreadable", f"rollback anchor unreadable (I/O error): {exc}") from exc
                raise _AE.StoreRollbackError("anchor_corrupt", f"rollback anchor unsafe/corrupt: {exc}") from exc
        finally:
            os.close(pfd)
        self._check_foreign_host_in_raw(raw)
        try:
            doc = _AE.parse_strict_json(raw)
        except _AE.MalformedRecordError as exc:
            raise _AE.StoreRollbackError("anchor_corrupt", f"rollback anchor corrupt: {exc}") from exc
        if not isinstance(doc, dict):
            raise _AE.StoreRollbackError("anchor_corrupt", "rollback anchor is not a JSON object")
        allowed = {
            "store_generation",
            "store_sha256",
            "host_key",
            "enrolled",
            "provisioning_pending",
            "consumed_ledger_established",
            "directory_loss_void",
            "pinned_baseline_sha256",
            "pinned_owners",
            "pinned_hwm",
            "pinned_store_dir_sha256",
            "pinned_state_instance_sha256",
            "recovery_epoch",
            "recovery_challenge",
            "last_consumed_recovery_nonce",
            "last_consumed_recovery",
        }
        if not set(doc).issubset(allowed):
            raise _AE.StoreRollbackError("anchor_corrupt", f"unexpected rollback anchor keys: {sorted(set(doc) - allowed)}")
        if "provisioning_pending" in doc and not _AE._is_exact_bool(doc["provisioning_pending"]):
            raise _AE.StoreRollbackError("anchor_corrupt", "invalid provisioning_pending flag in rollback anchor")
        if "consumed_ledger_established" in doc and not _AE._is_exact_bool(doc["consumed_ledger_established"]):
            raise _AE.StoreRollbackError("anchor_corrupt", "invalid consumed_ledger_established flag in rollback anchor")
        if "directory_loss_void" in doc and not _AE._is_exact_bool(doc["directory_loss_void"]):
            raise _AE.StoreRollbackError("anchor_corrupt", "invalid directory_loss_void flag in rollback anchor")
        if "pinned_hwm" in doc and doc["pinned_hwm"] is not None:
            ph = doc["pinned_hwm"]
            if not isinstance(ph, dict) or not _is_valid_hwm_dict(ph):
                raise _AE.StoreRollbackError("anchor_corrupt", "invalid pinned_hwm in rollback anchor")
        if "pinned_store_dir_sha256" in doc and doc["pinned_store_dir_sha256"] is not None:
            ps = doc["pinned_store_dir_sha256"]
            if not isinstance(ps, str) or not _AE.SHA256_RE.match(ps):
                raise _AE.StoreRollbackError("anchor_corrupt", "invalid pinned_store_dir_sha256 in rollback anchor")
        if "pinned_state_instance_sha256" in doc and doc["pinned_state_instance_sha256"] is not None:
            pi = doc["pinned_state_instance_sha256"]
            if not isinstance(pi, str) or not _AE.SHA256_RE.match(pi):
                raise _AE.StoreRollbackError("anchor_corrupt", "invalid pinned_state_instance_sha256 in rollback anchor")
        if "last_consumed_recovery_nonce" in doc and doc["last_consumed_recovery_nonce"] is not None:
            lcn = doc["last_consumed_recovery_nonce"]
            if not isinstance(lcn, str) or not _AE.NONCE_RE.match(lcn):
                raise _AE.StoreRollbackError("anchor_corrupt", "invalid last_consumed_recovery_nonce in rollback anchor")
        if "last_consumed_recovery" in doc and doc["last_consumed_recovery"] is not None:
            lcr = doc["last_consumed_recovery"]
            lcr_base_keys = {
                "nonce",
                "epoch",
                "reestablish",
                "baseline_sha256",
                "recovery_owners_sha256",
                "recovery_action_sha256",
                "signer",
            }
            lcr_opt_keys = {
                "hwm_sha256",
                "repair_consumed_ledger",
                "target_ledger_sha256",
                "store_preserved",
                "recovered_at",
                "superseded_nonces",
                "ledger_finalized",
                "committed_ledger_sha256",
                "pre_commit_ledger_sha256",
                "target_store_dir_sha256",
                "target_state_instance_sha256",
                "migrate_authority_pin",
            }
            if (
                not isinstance(lcr, dict)
                or not lcr_base_keys.issubset(set(lcr))
                or not set(lcr).issubset(lcr_base_keys | lcr_opt_keys)
                or not isinstance(lcr["nonce"], str)
                or not _AE.NONCE_RE.match(lcr["nonce"])
                or not _AE._is_exact_int(lcr["epoch"])
                or lcr["epoch"] < 1
                or not _AE._is_exact_bool(lcr["reestablish"])
                or (
                    lcr["baseline_sha256"] is not None
                    and (not isinstance(lcr["baseline_sha256"], str) or not _AE.SHA256_RE.match(lcr["baseline_sha256"]))
                )
                or (
                    "hwm_sha256" in lcr
                    and lcr["hwm_sha256"] is not None
                    and (not isinstance(lcr["hwm_sha256"], str) or not _AE.SHA256_RE.match(lcr["hwm_sha256"]))
                )
                or (
                    "repair_consumed_ledger" in lcr
                    and not _AE._is_exact_bool(lcr["repair_consumed_ledger"])
                )
                or (
                    "target_ledger_sha256" in lcr
                    and lcr["target_ledger_sha256"] is not None
                    and (
                        not isinstance(lcr["target_ledger_sha256"], str)
                        or (lcr["target_ledger_sha256"] != "missing" and not _AE.SHA256_RE.match(lcr["target_ledger_sha256"]))
                    )
                )
                or (
                    "store_preserved" in lcr
                    and not _AE._is_exact_bool(lcr["store_preserved"])
                )
                or (
                    "ledger_finalized" in lcr
                    and not _AE._is_exact_bool(lcr["ledger_finalized"])
                )
                or (
                    "committed_ledger_sha256" in lcr
                    and (not isinstance(lcr["committed_ledger_sha256"], str) or not _AE.SHA256_RE.match(lcr["committed_ledger_sha256"]))
                )
                or (
                    "pre_commit_ledger_sha256" in lcr
                    and (
                        not isinstance(lcr["pre_commit_ledger_sha256"], str)
                        or (
                            lcr["pre_commit_ledger_sha256"] != "missing"
                            and not _AE.SHA256_RE.match(lcr["pre_commit_ledger_sha256"])
                        )
                    )
                )
                or (
                    "recovered_at" in lcr
                    and (not isinstance(lcr["recovered_at"], str) or not lcr["recovered_at"])
                )
                or (
                    "superseded_nonces" in lcr
                    and (
                        not isinstance(lcr["superseded_nonces"], list)
                        or len(lcr["superseded_nonces"]) > MAX_CONSUMED_NONCES_LEDGER_ENTRIES
                        or not all(isinstance(x, str) and _AE.NONCE_RE.match(x) for x in lcr["superseded_nonces"])
                    )
                )
                or (
                    "target_store_dir_sha256" in lcr
                    and lcr["target_store_dir_sha256"] is not None
                    and (not isinstance(lcr["target_store_dir_sha256"], str) or not _AE.SHA256_RE.match(lcr["target_store_dir_sha256"]))
                )
                or (
                    "target_state_instance_sha256" in lcr
                    and lcr["target_state_instance_sha256"] is not None
                    and (not isinstance(lcr["target_state_instance_sha256"], str) or not _AE.SHA256_RE.match(lcr["target_state_instance_sha256"]))
                )
                or (
                    "migrate_authority_pin" in lcr
                    and not _AE._is_exact_bool(lcr["migrate_authority_pin"])
                )
                or not isinstance(lcr["recovery_owners_sha256"], str)
                or not _AE.SHA256_RE.match(lcr["recovery_owners_sha256"])
                or not isinstance(lcr["recovery_action_sha256"], str)
                or not _AE.SHA256_RE.match(lcr["recovery_action_sha256"])
                or not isinstance(lcr["signer"], str)
                or not _AE.KEY_ID_RE.match(lcr["signer"])
            ):
                raise _AE.StoreRollbackError("anchor_corrupt", "invalid last_consumed_recovery in rollback anchor")
        if "host_key" in doc:
            hk = doc["host_key"]
            if not isinstance(hk, str) or not _AE.KEY_ID_RE.match(hk):
                raise _AE.StoreRollbackError("anchor_corrupt", "invalid host_key in rollback anchor")
            if self.expected_host_key is not None and not hmac.compare_digest(hk, self.expected_host_key):
                raise _AE.StoreRollbackError("anchor_host_mismatch", "rollback anchor belongs to a different host")
        if "enrolled" in doc and not _AE._is_exact_bool(doc["enrolled"]):
            raise _AE.StoreRollbackError("anchor_corrupt", "invalid enrolled flag in rollback anchor")
        if "pinned_baseline_sha256" in doc and doc["pinned_baseline_sha256"] is not None:
            pbs = doc["pinned_baseline_sha256"]
            if not isinstance(pbs, str) or not _AE.SHA256_RE.match(pbs):
                raise _AE.StoreRollbackError("anchor_corrupt", "invalid pinned_baseline_sha256 in rollback anchor")
        if "pinned_owners" in doc and doc["pinned_owners"] is not None:
            po = doc["pinned_owners"]
            if not isinstance(po, list) or not all(isinstance(k, str) and _AE.KEY_ID_RE.match(k) for k in po):
                raise _AE.StoreRollbackError("anchor_corrupt", "invalid pinned_owners in rollback anchor")
        if "recovery_epoch" in doc:
            re_ep = doc["recovery_epoch"]
            if not _AE._is_exact_int(re_ep) or re_ep < 0 or re_ep > _AE.MAX_SAFE_INT:
                raise _AE.StoreRollbackError("anchor_corrupt", "invalid recovery_epoch in rollback anchor")
        if "recovery_challenge" in doc and doc["recovery_challenge"] is not None:
            rc = doc["recovery_challenge"]
            rc_base = {"epoch", "nonce", "baseline_sha256", "issued_at"}
            rc_opt = {
                "recovery_owners_sha256",
                "hwm_sha256",
                "repair_consumed_ledger",
                "target_ledger_sha256",
                "superseded_nonces",
                "preserve_store",
                "expected_store_generation",
                "expected_store_sha256",
                "target_store_dir_sha256",
                "target_state_instance_sha256",
                "migrate_authority_pin",
            }
            if (
                not isinstance(rc, dict)
                or not rc_base.issubset(set(rc))
                or not set(rc).issubset(rc_base | rc_opt)
                or not _AE._is_exact_int(rc["epoch"])
                or rc["epoch"] < 1
                or not isinstance(rc["nonce"], str)
                or not _AE.NONCE_RE.match(rc["nonce"])
                or (
                    rc["baseline_sha256"] is not None
                    and (not isinstance(rc["baseline_sha256"], str) or not _AE.SHA256_RE.match(rc["baseline_sha256"]))
                )
                or not isinstance(rc["issued_at"], str)
                or (
                    "recovery_owners_sha256" in rc
                    and (not isinstance(rc["recovery_owners_sha256"], str) or not _AE.SHA256_RE.match(rc["recovery_owners_sha256"]))
                )
                or (
                    "hwm_sha256" in rc
                    and rc["hwm_sha256"] is not None
                    and (not isinstance(rc["hwm_sha256"], str) or not _AE.SHA256_RE.match(rc["hwm_sha256"]))
                )
                or (
                    "repair_consumed_ledger" in rc
                    and not _AE._is_exact_bool(rc["repair_consumed_ledger"])
                )
                or (
                    "target_ledger_sha256" in rc
                    and rc["target_ledger_sha256"] is not None
                    and (
                        not isinstance(rc["target_ledger_sha256"], str)
                        or (rc["target_ledger_sha256"] != "missing" and not _AE.SHA256_RE.match(rc["target_ledger_sha256"]))
                    )
                )
                or (
                    "preserve_store" in rc
                    and not _AE._is_exact_bool(rc["preserve_store"])
                )
                or (
                    "expected_store_generation" in rc
                    and rc["expected_store_generation"] is not None
                    and (
                        not _AE._is_exact_int(rc["expected_store_generation"])
                        or rc["expected_store_generation"] < 0
                        or rc["expected_store_generation"] > _AE.MAX_SAFE_INT
                    )
                )
                or (
                    "expected_store_sha256" in rc
                    and rc["expected_store_sha256"] is not None
                    and (
                        not isinstance(rc["expected_store_sha256"], str)
                        or not _AE.RAW_SHA256_HEX_RE.match(rc["expected_store_sha256"])
                    )
                )
                or (
                    "superseded_nonces" in rc
                    and (
                        not isinstance(rc["superseded_nonces"], list)
                        or len(rc["superseded_nonces"]) > MAX_CONSUMED_NONCES_LEDGER_ENTRIES
                        or not all(isinstance(x, str) and _AE.NONCE_RE.match(x) for x in rc["superseded_nonces"])
                    )
                )
                or (
                    "target_store_dir_sha256" in rc
                    and rc["target_store_dir_sha256"] is not None
                    and (not isinstance(rc["target_store_dir_sha256"], str) or not _AE.SHA256_RE.match(rc["target_store_dir_sha256"]))
                )
                or (
                    "target_state_instance_sha256" in rc
                    and rc["target_state_instance_sha256"] is not None
                    and (not isinstance(rc["target_state_instance_sha256"], str) or not _AE.SHA256_RE.match(rc["target_state_instance_sha256"]))
                )
                or (
                    "migrate_authority_pin" in rc
                    and not _AE._is_exact_bool(rc["migrate_authority_pin"])
                )
            ):
                raise _AE.StoreRollbackError("anchor_corrupt", "invalid recovery_challenge in rollback anchor")
        sg = doc.get("store_generation")
        ss = doc.get("store_sha256")
        if sg is not None or ss is not None:
            if (
                not _AE._is_exact_int(sg)
                or sg < 0
                or sg > _AE.MAX_SAFE_INT
                or not isinstance(ss, str)
                or not _AE.RAW_SHA256_HEX_RE.match(ss)
            ):
                raise _AE.StoreRollbackError("anchor_corrupt", "rollback anchor has invalid store_generation/store_sha256")
        elif "recovery_challenge" not in doc and doc.get("provisioning_pending") is not True:
            raise _AE.StoreRollbackError("anchor_corrupt", "rollback anchor missing store_generation/store_sha256")
        return doc

    def read(self) -> Any | None:
        doc = self.read_witness()
        if doc is None or doc.get("store_generation") is None:
            return None
        return _AE.AnchorState(
            store_generation=doc["store_generation"],
            store_sha256=doc["store_sha256"],
        )

    def _write_witness_doc(self, doc: dict[str, Any], *, target: Path | None = None) -> None:
        payload = _AE.jcs_dumps(doc)
        # R5 M5: Enforce exact read-size cap BEFORE persisting so writer can NEVER create an unreadable witness!
        if len(payload) > _AE.MAX_ANCHOR_FILE_BYTES:
            raise _AE.StoreRollbackError(
                "anchor_size_cap_exceeded",
                f"serialized rollback anchor ({len(payload)} bytes) exceeds cap {_AE.MAX_ANCHOR_FILE_BYTES}",
            )
        dest = self.path if target is None else target
        try:
            pfd = _open_owned_dir_fd(dest.parent, label="rollback anchor dir", require_private=True)
            os.close(pfd)
            _atomic_write_file_strict(dest, payload, mode=0o600, check_parent_owner=True)
        except DeviceValidateError as exc:
            raise _AE.StoreRollbackError("anchor_write_failed", str(exc)) from exc

    def _inspect_existing_entry_for_reestablish(self, pfd: int) -> tuple[bool, str]:
        """Inspect an existing `<anchor>` entry via pinned `pfd` before re-establishing (R6 M1 + M2).

        Returns `(entry_exists, target_anchor_sha256)` where `target_anchor_sha256` is
        `"sha256:<hex>"` if the file exists or `"missing"` if absent.
        ALWAYS refuses foreign witnesses (even with wrong mode!), oversize files, non-regular entries,
        unowned files, or unsafe-mode files so evidence is NEVER silently discarded.
        """
        try:
            lst = os.lstat(self.path.name, dir_fd=pfd)
        except FileNotFoundError:
            return False, "missing"
        except OSError as exc:
            raise _AE.StoreRollbackError("anchor_corrupt", f"cannot inspect existing anchor entry: {exc}") from exc
        if not stat.S_ISREG(lst.st_mode):
            raise _AE.StoreRollbackError(
                "anchor_unrecoverable_entry",
                f"existing rollback anchor entry {self.path} is not a regular file; refusing destructive replacement",
            )
        euid = os.geteuid()
        if lst.st_uid != euid:
            raise _AE.StoreRollbackError(
                "anchor_unrecoverable_entry",
                f"existing rollback anchor entry owned by uid {lst.st_uid} != expected uid {euid}; refusing replacement",
            )
        # Open nofollow+nonblock directly through pinned dir_fd to inspect foreign host_key BEFORE checking mode!
        rflags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0)
        try:
            fd = os.open(self.path.name, rflags, dir_fd=pfd)
        except OSError as exc:
            raise _AE.StoreRollbackError("anchor_corrupt", f"cannot open existing anchor entry for inspection: {exc}") from exc
        try:
            fst = os.fstat(fd)
            if not stat.S_ISREG(fst.st_mode) or fst.st_uid != euid:
                raise _AE.StoreRollbackError("anchor_unrecoverable_entry", "existing anchor entry changed during inspection")
            chunks: list[bytes] = []
            total = 0
            limit = _AE.MAX_ANCHOR_FILE_BYTES + 1
            while total < limit:
                chunk = os.read(fd, min(65536, limit - total))
                if not chunk:
                    break
                chunks.append(chunk)
                total += len(chunk)
            raw = b"".join(chunks)
        finally:
            os.close(fd)
        # Inspect for foreign host_key FIRST (even if mode is permissive like 0o644)!
        if len(raw) <= _AE.MAX_ANCHOR_FILE_BYTES:
            self._check_foreign_host_in_raw(raw)
        if len(raw) > _AE.MAX_ANCHOR_FILE_BYTES:
            raise _AE.StoreRollbackError(
                "anchor_oversize_unrecoverable",
                f"existing rollback anchor exceeds {_AE.MAX_ANCHOR_FILE_BYTES}-byte cap; cannot verify identity or safely preserve",
            )
        if (fst.st_mode & 0o077) != 0:
            raise _AE.StoreRollbackError(
                "anchor_mode_unsafe",
                f"existing rollback anchor has unsafe permissions 0o{stat.S_IMODE(fst.st_mode):o}; inspect and remediate out-of-band",
            )
        return True, "sha256:" + hashlib.sha256(raw).hexdigest()

    def _retire_reestablish_sidecars(
        self,
        *,
        between_challenge_and_tx_unlink_hook: Any | None = None,
        ignore_errors: bool = False,
    ) -> None:
        """Durably retire `.reestablish-challenge` BEFORE removing its `.reestablish-tx` barrier (R10 H2)."""
        try:
            if os.path.lexists(os.fspath(self.reestablish_challenge_path)):
                self.reestablish_challenge_path.unlink(missing_ok=True)
                _fsync_dir_strict(self.path.parent)
            if between_challenge_and_tx_unlink_hook is not None:
                between_challenge_and_tx_unlink_hook()
            if os.path.lexists(os.fspath(self.reestablish_tx_path)):
                self.reestablish_tx_path.unlink(missing_ok=True)
                _fsync_dir_strict(self.path.parent)
        except OSError:
            if not ignore_errors:
                raise

    @_anchor_locked
    def write(self, state: Any) -> None:
        self._write_locked(state, allow_unpinned_void=False)

    @_anchor_locked
    def write_void(self, state: Any) -> None:
        """Publish a durable fail-closed void generation (permits voiding an unpinned pre-R21 enrolled witness without claiming authority; R22 H2)."""
        self._write_locked(state, allow_unpinned_void=True)

    @_anchor_locked
    def is_directory_loss_void_active(self) -> bool:
        """True iff the independent witness currently records `directory_loss_void: True`; propagates inconclusive reads (R26 M2)."""
        prior = self.read_witness()
        return isinstance(prior, dict) and prior.get("directory_loss_void") is True

    @_anchor_locked
    def check_missing_leaf_void_decision(self, *, observed_generation: int) -> str:
        """Atomically inspect directory_loss_void, generation stability, and caller authority in ONE locked witness read (R26 M2).

        Propagates any `StoreRollbackError` from witness or authority reads so inconclusive faults NEVER cancel a signed retry.
        """
        prior = self.read_witness()
        if isinstance(prior, dict) and prior.get("directory_loss_void") is True:
            return "already_directory_loss_void"
        if not isinstance(prior, dict):
            return "unauthorized"
        if prior.get("store_generation") != observed_generation:
            return "generation_changed"
        if not (prior.get("enrolled") is True or prior.get("store_generation") is not None):
            return "unauthorized"
        if self._caller_matches_available_pins(prior, strict=True):
            return "allow_void"
        return "unauthorized"

    @_anchor_locked
    def record_directory_loss_void(self, *, host_key: str, state_dfd: int) -> bool:
        """Idempotently record authorized whole-directory or empty-store loss strictly verified on `state_dfd` under `anchor.locked()` (R25 H2 + M1).

        Verifies caller authority AND confirms absence of version files on that EXACT pinned `state_dfd` under `anchor.locked()`.
        Returns True iff the caller is authorized (either newly voiding `N -> N+1` with `directory_loss_void: True` or
        confirming an already-recorded `directory_loss_void` without cancelling any active recovery challenge),
        and False if the caller is NOT authorized (local refusal only).
        """
        prior = self.read_witness()
        if not isinstance(prior, dict) or not (prior.get("enrolled") is True or prior.get("store_generation") is not None):
            return False
        if not self._has_any_authority_pin(prior):
            return False
        ps = prior.get("pinned_store_dir_sha256")
        if isinstance(ps, str) and _AE.SHA256_RE.match(ps) is not None:
            my_sdir = self._store_dir_sha256()
            if my_sdir is None or not hmac.compare_digest(ps, my_sdir):
                return False
        pi = prior.get("pinned_state_instance_sha256")
        if isinstance(pi, str) and _AE.SHA256_RE.match(pi) is not None:
            toks = _read_state_authority_tokens_at_dfd(state_dfd, expected_host_key=self.expected_host_key)
            cands = (
                (_state_instance_sha256(toks[0]), _state_instance_sha256(toks[1]))
                if (toks is not None and toks[1] is not None)
                else ((_state_instance_sha256(toks[0]),) if toks is not None else ())
            )
            if not any(hmac.compare_digest(pi, c) for c in cands):
                return False

        # R25 H2: Re-confirm absence of replay-store version files directly through `state_dfd` under `anchor.locked()`!
        try:
            st_app = os.lstat("approval", dir_fd=state_dfd)
            app_exists = True
            if stat.S_ISLNK(st_app.st_mode) or not stat.S_ISDIR(st_app.st_mode):
                raise _AE.StoreRollbackError("store_corrupt", "approval path on pinned state_dir is not a directory")
        except FileNotFoundError:
            app_exists = False
        except OSError as exc:
            if exc.errno is not None and exc.errno not in (errno.ELOOP, errno.EISDIR, errno.ENOTDIR):
                raise _AE.StoreRollbackError(
                    "store_unreadable", f"inconclusive lookup of approval dir under anchor lock: {exc}"
                ) from exc
            raise _AE.StoreRollbackError("store_corrupt", f"unsafe approval dir metadata under anchor lock: {exc}") from exc
        if app_exists:
            try:
                app_dfd = _open_owned_subdir_at(
                    state_dfd, "approval", label="approval", require_private=True, create_if_missing=False
                )
            except DeviceValidateError as exc:
                cause = exc.__cause__
                if isinstance(cause, OSError) and cause.errno is not None and cause.errno not in (errno.ELOOP, errno.EISDIR, errno.ENOTDIR):
                    raise _AE.StoreRollbackError("store_unreadable", str(exc)) from exc
                raise _AE.StoreRollbackError("store_corrupt", str(exc)) from exc
            try:
                try:
                    st_rs = os.lstat("replay-store", dir_fd=app_dfd)
                    rs_exists = True
                    if stat.S_ISLNK(st_rs.st_mode) or not stat.S_ISDIR(st_rs.st_mode):
                        raise _AE.StoreRollbackError("store_corrupt", "replay-store path on pinned state_dir is not a directory")
                except FileNotFoundError:
                    rs_exists = False
                except OSError as exc:
                    if exc.errno is not None and exc.errno not in (errno.ELOOP, errno.EISDIR, errno.ENOTDIR):
                        raise _AE.StoreRollbackError(
                            "store_unreadable", f"inconclusive lookup of replay-store under anchor lock: {exc}"
                        ) from exc
                    raise _AE.StoreRollbackError("store_corrupt", f"unsafe replay-store metadata under anchor lock: {exc}") from exc
                if rs_exists:
                    try:
                        rs_dfd = _open_owned_subdir_at(
                            app_dfd, "replay-store", label="approval replay-store", require_private=True, create_if_missing=False
                        )
                    except DeviceValidateError as exc:
                        cause = exc.__cause__
                        if isinstance(cause, OSError) and cause.errno is not None and cause.errno not in (errno.ELOOP, errno.EISDIR, errno.ENOTDIR):
                            raise _AE.StoreRollbackError("store_unreadable", str(exc)) from exc
                        raise _AE.StoreRollbackError("store_corrupt", str(exc)) from exc
                    try:
                        try:
                            for name in os.listdir(rs_dfd):
                                if _AE.STORE_VERSION_FILE_RE.match(name):
                                    raise _AE.StoreRollbackError(
                                        "anchor_state_changed",
                                        "replay-store version files are present on pinned state_dir under anchor lock; refusing directory-loss void",
                                    )
                        except OSError as exc:
                            raise _AE.StoreRollbackError(
                                "store_unreadable", f"inconclusive listing of replay-store under anchor lock: {exc}"
                            ) from exc
                    finally:
                        os.close(rs_dfd)
            finally:
                os.close(app_dfd)

        if prior.get("directory_loss_void") is True:
            # R25 M1: Already durably recorded — do NOT bump generation or clear any outstanding recovery challenge!
            return True
        prior_gen = prior.get("store_generation")
        next_gen = max(0, int(prior_gen)) + 1 if isinstance(prior_gen, int) else 1
        voided_state = _AE._fresh_store_state(host_key, store_generation=next_gen)
        voided_state["voided"] = True
        voided_state["void_reason"] = "approval replay-store directory missing while rollback anchor exists"
        voided_sha = hashlib.sha256(_AE.jcs_dumps(voided_state)).hexdigest()
        self._write_locked(
            _AE.AnchorState(store_generation=next_gen, store_sha256=voided_sha),
            allow_unpinned_void=True,
            directory_loss_void=True,
            caller_state_dfd=state_dfd,
        )
        return True

    def _write_locked(
        self,
        state: Any,
        *,
        allow_unpinned_void: bool = False,
        directory_loss_void: bool = False,
        caller_state_dfd: int | None = None,
    ) -> None:
        if (
            not _AE._is_exact_int(state.store_generation)
            or state.store_generation < 0
            or state.store_generation > _AE.MAX_SAFE_INT
            or not isinstance(state.store_sha256, str)
            or not _AE.RAW_SHA256_HEX_RE.match(state.store_sha256)
        ):
            raise ValueError("invalid AnchorState")
        prior = self.read_witness()
        # R6 H4: NEVER synthesize an ownerless witness out of thin air if prior witness/provisioning intent is absent!
        if prior is None:
            raise _AE.StoreRollbackError(
                "rollback_anchor_unavailable",
                "refusing to write rollback anchor without existing witness or explicit provisioning intent",
            )
        # R26 M2: Never overwrite an active `directory_loss_void` with a secondary missing-leaf void (which would clear an active challenge)!
        if allow_unpinned_void and not directory_loss_void and prior.get("directory_loss_void") is True:
            raise _AE.StoreRollbackError(
                "store_missing_rollback",
                "anchored replay store already recorded directory-loss void; complete owner recovery without re-voiding",
            )
        epoch = int(prior.get("recovery_epoch", 0))
        pinned_base = (
            self._next_baseline_sha256
            if self._has_next_baseline
            else prior.get("pinned_baseline_sha256")
        )
        pinned_owners = (
            list(self._next_owners)
            if self._next_owners is not None
            else (list(prior["pinned_owners"]) if isinstance(prior.get("pinned_owners"), list) else [])
        )
        pinned_hwm = (
            dict(self._next_hwm)
            if self._has_next_hwm and isinstance(self._next_hwm, dict)
            else (None if self._has_next_hwm else prior.get("pinned_hwm"))
        )
        last_consumed = prior.get("last_consumed_recovery_nonce")
        last_consumed_rec = copy.deepcopy(prior.get("last_consumed_recovery"))
        prior_rc = prior.get("recovery_challenge")
        # R18 H2 + M1 + R17 H2 + R16 H1/H2 + R15 H2:
        # - NEVER advance the witness while an interrupted recovery's committed ledger update is unfinalized.
        # - Collect required receipt/challenge entries in chronological order (`superseded_nonces` BEFORE
        #   `last_consumed`), verify complete required-union capacity (<= 128, NEVER pre-slicing required
        #   entries!), and when an already-durable pending ledger matches `committed_ledger_sha256`, persist
        #   `ledger_finalized = True` on the witness BEFORE any history migration while preserving batch order!
        required_receipt_nonces: list[str] = []
        if isinstance(last_consumed_rec, dict) and isinstance(last_consumed_rec.get("superseded_nonces"), list):
            required_receipt_nonces.extend(last_consumed_rec["superseded_nonces"])
        if isinstance(last_consumed, str) and _AE.NONCE_RE.match(last_consumed):
            required_receipt_nonces.append(last_consumed)
        required_challenge_nonces: list[str] = []
        if isinstance(prior_rc, dict) and isinstance(prior_rc.get("superseded_nonces"), list):
            required_challenge_nonces.extend(prior_rc["superseded_nonces"])
        # R19 M1: Collect external re-establishment sidecars into the required-union capacity check and
        # durable migration BEFORE retiring them at the end of `write()`!
        prev_ch = self.read_reestablish_challenge(allow_legacy_for_supersession=True)
        prev_tx = self.read_reestablish_tx()
        if isinstance(prev_ch, dict) and isinstance(prev_ch.get("superseded_nonces"), list):
            required_challenge_nonces.extend(prev_ch["superseded_nonces"])
        if isinstance(prev_tx, dict) and isinstance(prev_tx.get("nonce"), str):
            required_challenge_nonces.append(prev_tx["nonce"])

        legacy_store_nonces: list[str] = []
        already_durable_entries: list[str] | None = None
        need_persist_finalized_first = False
        if isinstance(last_consumed_rec, dict):
            if last_consumed_rec.get("ledger_finalized") is False:
                already_durable_entries = self._read_already_durable_pending_recovery_ledger(prior)
                if already_durable_entries is not None:
                    need_persist_finalized_first = True
                    last_consumed_rec["ledger_finalized"] = True
                else:
                    raise _AE.StoreRollbackError(
                        "recovery_ledger_finalize_failed",
                        "previous recovery has not yet finalized its independent consumed-nonces ledger; retry `recover` with the signed recovery record to finalize before advancing state",
                    )
            elif "ledger_finalized" not in last_consumed_rec and not last_consumed_rec.get("repair_consumed_ledger", False):
                cur_leg_ledger = self.read_consumed_nonces(prior_witness=prior)
                if isinstance(last_consumed, str) and last_consumed not in cur_leg_ledger:
                    raise _AE.StoreRollbackError(
                        "recovery_ledger_finalize_failed",
                        "legacy ordinary recovery receipt has not finalized its independent consumed-nonces ledger; "
                        "retry `recover` with the signed recovery record to finalize before advancing state",
                    )
                verified_store_nonces = self._read_witness_verified_store_consumed_nonces(prior)
                if verified_store_nonces is None:
                    raise _AE.StoreRollbackError(
                        "recovery_ledger_finalize_failed",
                        "legacy ordinary recovery receipt cannot verify store-retained consumed-nonces history before advancing state; "
                        "run authenticated recovery (`recover-nonce --repair-consumed-ledger`)",
                    )
                legacy_store_nonces = verified_store_nonces
                last_consumed_rec["ledger_finalized"] = True

        if already_durable_entries is not None:
            durable_set = set(already_durable_entries)
            extra_required = [
                n
                for n in list(reversed(dict.fromkeys(reversed([*required_challenge_nonces, *required_receipt_nonces]))))
                if isinstance(n, str) and _AE.NONCE_RE.match(n) and n not in durable_set
            ]
            complete_required = [*already_durable_entries, *extra_required]
        else:
            complete_required = list(
                reversed(
                    dict.fromkeys(
                        reversed(
                            [
                                n
                                for n in [*required_challenge_nonces, *required_receipt_nonces]
                                if isinstance(n, str) and _AE.NONCE_RE.match(n)
                            ]
                        )
                    )
                )
            )
            extra_required = complete_required

        if len(complete_required) > MAX_CONSUMED_NONCES_LEDGER_ENTRIES:
            raise _AE.StoreRollbackError(
                "consumed_ledger_capacity_exceeded",
                f"required recovery nonce history ({len(complete_required)} entries) exceeds independent ledger capacity ({MAX_CONSUMED_NONCES_LEDGER_ENTRIES}); refusing to drop replay evidence",
            )
        # R24 H2 + M1 + R23 H3/H4/M1/M2: Pin ONE `state_dfd` handle for the entire ordinary commit so authority
        # verification, candidate-file verification, token staging, witness commit, and token promotion all operate on
        # the EXACT same state volume! Refuse immediately if the mount changes or an enrolled token cannot be matched.
        my_sdir = self._store_dir_sha256()
        prior_sdir = prior.get("pinned_store_dir_sha256")
        prior_inst = prior.get("pinned_state_instance_sha256")
        prior_enrolled = bool(prior.get("enrolled") is True or prior.get("store_generation") is not None)
        prior_pinned = self._is_witness_authority_pinned(prior)

        pinned_state_dfd: int | None = None
        owns_pinned_state_dfd = False
        pinned_state_st: os.stat_result | None = None
        if caller_state_dfd is not None:
            pinned_state_dfd = caller_state_dfd
            pinned_state_st = os.fstat(pinned_state_dfd)
        elif self.state_dir is not None:
            held_sfd = _get_held_state_lock_dfd(self.state_dir)
            if held_sfd is not None:
                # R26 H1: Reuse the exact lock-matched state_dir handle instead of reopening by pathname!
                pinned_state_dfd = held_sfd
                pinned_state_st = os.fstat(pinned_state_dfd)
            else:
                try:
                    pinned_state_dfd = _open_owned_dir_fd(self.state_dir, label="state_dir", require_private=True)
                    owns_pinned_state_dfd = True
                    pinned_state_st = os.fstat(pinned_state_dfd)
                except DeviceValidateError as exc:
                    cause = exc.__cause__
                    if isinstance(cause, OSError) and cause.errno is not None and cause.errno not in (errno.ELOOP, errno.EISDIR, errno.ENOTDIR):
                        raise _AE.StoreRollbackError("state_authority_unreadable", str(exc)) from exc
                    raise _AE.StoreRollbackError("state_authority_corrupt", str(exc)) from exc

        try:
            def _assert_state_mount_unchanged() -> None:
                if self.state_dir is None or pinned_state_st is None:
                    return
                try:
                    live_st = os.stat(os.fspath(self.state_dir))
                except OSError as exc:
                    raise _AE.StoreRollbackError(
                        "anchor_state_changed", f"state_dir unavailable during anchor commit: {exc}"
                    ) from exc
                if live_st.st_dev != pinned_state_st.st_dev or live_st.st_ino != pinned_state_st.st_ino:
                    raise _AE.StoreRollbackError(
                        "anchor_state_changed",
                        "state_dir volume changed during anchor commit; refusing write",
                    )

            _assert_state_mount_unchanged()
            pinned_toks: tuple[str, str | None] | None = None
            if pinned_state_dfd is not None:
                pinned_toks = _read_state_authority_tokens_at_dfd(
                    pinned_state_dfd, expected_host_key=self.expected_host_key
                )
            pinned_cands: tuple[str, ...] = (
                (_state_instance_sha256(pinned_toks[0]), _state_instance_sha256(pinned_toks[1]))
                if (pinned_toks is not None and pinned_toks[1] is not None)
                else ((_state_instance_sha256(pinned_toks[0]),) if pinned_toks is not None else ())
            )

            def _matches_pin_on_pinned_dfd(pin_sha: str) -> bool:
                return any(hmac.compare_digest(pin_sha, c) for c in pinned_cands)

            if prior_enrolled:
                if prior_pinned:
                    if self.store_dir is not None:
                        sdir_match = my_sdir is not None and hmac.compare_digest(str(prior_sdir), my_sdir)
                        inst_match = (
                            True
                            if self.state_dir is None
                            else _matches_pin_on_pinned_dfd(str(prior_inst))
                        )
                        if not (sdir_match and inst_match):
                            raise _AE.StoreRollbackError(
                                "anchor_state_changed",
                                "rollback anchor is bound to a different active state directory or volume instance; refusing write from stale state directory",
                            )
                elif not allow_unpinned_void:
                    raise _AE.StoreRollbackError(
                        "anchor_authority_unpinned",
                        "enrolled rollback anchor lacks state-directory authority pin; run explicit owner-signed "
                        "`recover-nonce --migrate-authority-pin` + `recover` (or full recovery if store is lost/voided) before resuming ordinary writes",
                    )
                elif self.store_dir is not None:
                    if not self._has_any_authority_pin(prior):
                        raise _AE.StoreRollbackError(
                            "anchor_state_changed",
                            "rollback anchor does not authorize this state directory to publish an unpinned void; refusing write",
                        )
                    if isinstance(prior_sdir, str) and (my_sdir is None or not hmac.compare_digest(prior_sdir, my_sdir)):
                        raise _AE.StoreRollbackError(
                            "anchor_state_changed",
                            "rollback anchor does not authorize this state directory to publish an unpinned void; refusing write",
                        )
                    if isinstance(prior_inst, str) and self.state_dir is not None and not _matches_pin_on_pinned_dfd(prior_inst):
                        raise _AE.StoreRollbackError(
                            "anchor_state_changed",
                            "rollback anchor does not authorize this state volume instance to publish an unpinned void; refusing write",
                        )
            else:
                if my_sdir is not None and isinstance(prior_sdir, str) and not hmac.compare_digest(my_sdir, prior_sdir):
                    raise _AE.StoreRollbackError(
                        "anchor_state_changed",
                        "provisioning intent is bound to a different state directory; refusing write",
                    )
                if self.state_dir is not None and isinstance(prior_inst, str) and not _matches_pin_on_pinned_dfd(prior_inst):
                    raise _AE.StoreRollbackError(
                        "anchor_state_changed",
                        "provisioning intent is bound to a different state volume instance; refusing write",
                    )

            # R24 H2: For non-void ordinary commits when `store_dir` lives inside `state_dir`, verify the candidate
            # `replay-store.v<N>.json` exists ON THIS EXACT pinned `state_dfd` with matching SHA-256 BEFORE staging!
            if (
                not allow_unpinned_void
                and pinned_state_dfd is not None
                and self.state_dir is not None
                and self.store_dir is not None
                and self.store_dir == (self.state_dir / "approval" / "replay-store")
            ):
                cand_name = f"replay-store.v{state.store_generation}.json"
                try:
                    cand_app_dfd = _open_owned_subdir_at(
                        pinned_state_dfd, "approval", label="approval", require_private=True, create_if_missing=False
                    )
                    try:
                        cand_st_dfd = _open_owned_subdir_at(
                            cand_app_dfd,
                            "replay-store",
                            label="approval replay-store",
                            require_private=True,
                            create_if_missing=False,
                        )
                        try:
                            caller_sfd = getattr(self._caller_store_dfd_tls, "store_dfd", None)
                            if isinstance(caller_sfd, int):
                                cand_dir_st = os.fstat(cand_st_dfd)
                                caller_dir_st = os.fstat(caller_sfd)
                                if cand_dir_st.st_dev != caller_dir_st.st_dev or cand_dir_st.st_ino != caller_dir_st.st_ino:
                                    raise _AE.StoreRollbackError(
                                        "anchor_state_changed",
                                        "locked replay-store volume disagrees with pinned state_dir volume; refusing commit",
                                    )
                            cand_raw = _AE._read_regular_file_at(
                                cand_st_dfd,
                                cand_name,
                                max_bytes=_AE.MAX_STORE_FILE_BYTES,
                                label=cand_name,
                                require_owned=True,
                                require_private=True,
                            )
                        finally:
                            os.close(cand_st_dfd)
                    finally:
                        os.close(cand_app_dfd)
                except (DeviceValidateError, OSError, _AE.EnforcementError) as exc:
                    raise _AE.StoreRollbackError(
                        "anchor_state_changed",
                        f"candidate {cand_name} missing or unverifiable on pinned state_dir volume: {exc}",
                    ) from exc
                if not hmac.compare_digest(hashlib.sha256(cand_raw).hexdigest(), state.store_sha256):
                    raise _AE.StoreRollbackError(
                        "anchor_state_changed",
                        f"candidate {cand_name} digest on pinned state_dir volume disagrees with anchor commit target",
                    )

            prior_gen_w = prior.get("store_generation")
            prior_sha_w = prior.get("store_sha256")
            if isinstance(prior_gen_w, int) and (
                state.store_generation < prior_gen_w
                or (
                    state.store_generation == prior_gen_w
                    and (not isinstance(prior_sha_w, str) or not hmac.compare_digest(state.store_sha256, prior_sha_w))
                )
            ):
                raise _AE.StoreRollbackError(
                    "anchor_state_changed",
                    f"rollback anchor store_generation {prior_gen_w} already advanced past or conflicts with candidate generation {state.store_generation}",
                )

            ledger_est = bool(prior.get("consumed_ledger_established", False))
            if need_persist_finalized_first:
                self.mark_consumed_ledger_established(
                    mark_recovery_finalized=True,
                    expected_recovery_nonce=last_consumed if isinstance(last_consumed, str) else None,
                    expected_recovery_epoch=last_consumed_rec.get("epoch") if isinstance(last_consumed_rec, dict) else None,
                    expected_store_generation=prior.get("store_generation"),
                    expected_store_sha256=prior.get("store_sha256"),
                )
                ledger_est = True
                if extra_required:
                    self.record_consumed_nonces_batch(extra_required, prior_witness=prior)
                if (
                    isinstance(last_consumed_rec, dict)
                    and isinstance(last_consumed_rec.get("superseded_nonces"), list)
                    and len(last_consumed_rec["superseded_nonces"]) > MAX_WITNESS_SUPERSEDED_NONCES
                ):
                    last_consumed_rec["superseded_nonces"] = list(last_consumed_rec["superseded_nonces"])[
                        -MAX_WITNESS_SUPERSEDED_NONCES:
                    ]
            else:
                req_set = set(complete_required)
                slack = MAX_CONSUMED_NONCES_LEDGER_ENTRIES - len(complete_required)
                opt_candidates = [
                    n
                    for n in list(reversed(dict.fromkeys(reversed(legacy_store_nonces))))
                    if isinstance(n, str) and _AE.NONCE_RE.match(n) and n not in req_set
                ]
                migrate_batch = (opt_candidates[-slack:] if slack > 0 else []) + complete_required
                if migrate_batch:
                    self.record_consumed_nonces_batch(migrate_batch, prior_witness=prior)
                    ledger_est = True
                    if (
                        isinstance(last_consumed_rec, dict)
                        and isinstance(last_consumed_rec.get("superseded_nonces"), list)
                        and len(last_consumed_rec["superseded_nonces"]) > MAX_WITNESS_SUPERSEDED_NONCES
                    ):
                        last_consumed_rec["superseded_nonces"] = list(last_consumed_rec["superseded_nonces"])[
                            -MAX_WITNESS_SUPERSEDED_NONCES:
                        ]
                elif ledger_est:
                    self.read_consumed_nonces(prior_witness=prior)
            doc: dict[str, Any] = {
                "store_generation": state.store_generation,
                "store_sha256": state.store_sha256,
                "enrolled": True,
                "provisioning_pending": False,
                "pinned_baseline_sha256": pinned_base,
                "pinned_owners": pinned_owners,
                "pinned_hwm": pinned_hwm,
                "recovery_epoch": epoch,
                "recovery_challenge": None,
                "last_consumed_recovery_nonce": last_consumed,
                "last_consumed_recovery": last_consumed_rec,
            }
            if directory_loss_void:
                doc["directory_loss_void"] = True
            rotated_next_token: str | None = None
            if prior_enrolled and not prior_pinned:
                # Unpinned void write MUST NOT silently claim authority pins; preserve any partial pin or stay unpinned.
                if isinstance(prior_sdir, str):
                    doc["pinned_store_dir_sha256"] = prior_sdir
                if isinstance(prior_inst, str):
                    doc["pinned_state_instance_sha256"] = prior_inst
            else:
                pinned_sdir_out = prior_sdir if isinstance(prior_sdir, str) else my_sdir
                pinned_inst_out: str | None = None
                if pinned_state_dfd is not None and self.expected_host_key is not None:
                    cur_active: str | None = None
                    if pinned_toks is not None:
                        if isinstance(prior_inst, str):
                            if hmac.compare_digest(_state_instance_sha256(pinned_toks[0]), prior_inst):
                                cur_active = pinned_toks[0]
                            elif pinned_toks[1] is not None and hmac.compare_digest(
                                _state_instance_sha256(pinned_toks[1]), prior_inst
                            ):
                                cur_active = pinned_toks[1]
                        else:
                            cur_active = pinned_toks[0]
                    elif not prior_enrolled:
                        # Legacy unpinned provisioning intent without an existing token file.
                        cur_active = secrets.token_hex(32)
                    if cur_active is None:
                        # R24 H2: NEVER silently retain old pin if enrolled/pinned token cannot be matched!
                        raise _AE.StoreRollbackError(
                            "anchor_state_changed",
                            "state authority token on pinned state_dir does not match active witness pin; refusing commit",
                        )
                    _assert_state_mount_unchanged()
                    rotated_next_token = secrets.token_hex(32)
                    # Phase 1: Stage `next_token` alongside `cur_active` STRICTLY through pinned `pinned_state_dfd`!
                    pinned_inst_out = _write_state_authority_at_dfd(
                        pinned_state_dfd,
                        self.expected_host_key,
                        cur_active,
                        staged_instance_id=rotated_next_token,
                    )
                if pinned_inst_out is None:
                    pinned_inst_out = prior_inst if isinstance(prior_inst, str) else None
                if pinned_sdir_out is not None:
                    doc["pinned_store_dir_sha256"] = pinned_sdir_out
                if pinned_inst_out is not None:
                    doc["pinned_state_instance_sha256"] = pinned_inst_out
            if ledger_est:
                doc["consumed_ledger_established"] = True
            if self.expected_host_key is not None:
                doc["host_key"] = self.expected_host_key
            elif "host_key" in prior:
                doc["host_key"] = prior["host_key"]
            _assert_state_mount_unchanged()
            # Phase 2: Commit new witness generation + rotated `pinned_state_instance_sha256` to independent anchor!
            self._write_witness_doc(doc)
            # Phase 3: Promote `consent-authority.json` STRICTLY through pinned `pinned_state_dfd`, dropping superseded token!
            if rotated_next_token is not None and pinned_state_dfd is not None and self.expected_host_key is not None:
                _write_state_authority_at_dfd(pinned_state_dfd, self.expected_host_key, rotated_next_token)
            self._retire_pending_ledger(ignore_errors=True)
            self._retire_reestablish_sidecars(ignore_errors=True)
        finally:
            if owns_pinned_state_dfd and pinned_state_dfd is not None:
                os.close(pinned_state_dfd)

    def read_reestablish_challenge(self, *, allow_legacy_for_supersession: bool = False) -> dict[str, Any] | None:
        """Read non-destructive re-establishment challenge stored beside a missing/corrupt anchor (R20 M1 + R9 H3 + M3 + R8 M4)."""
        cpath = self.reestablish_challenge_path
        try:
            os.lstat(os.fspath(cpath.parent))
        except FileNotFoundError:
            return None
        except OSError as exc:
            if exc.errno is not None and exc.errno not in (errno.ELOOP, errno.EISDIR, errno.ENOTDIR):
                raise _AE.StoreRollbackError("anchor_unreadable", f"rollback anchor dir unreadable: {exc}") from exc
            raise _AE.StoreRollbackError("anchor_corrupt", f"rollback anchor dir invalid: {exc}") from exc
        try:
            pfd = _open_owned_dir_fd(cpath.parent, label="rollback anchor dir", require_private=True)
        except DeviceValidateError as exc:
            cause = exc.__cause__
            if isinstance(cause, FileNotFoundError):
                return None
            if isinstance(cause, OSError) and cause.errno is not None and cause.errno not in (errno.ELOOP, errno.EISDIR, errno.ENOTDIR):
                raise _AE.StoreRollbackError("anchor_unreadable", str(exc)) from exc
            raise _AE.StoreRollbackError("anchor_corrupt", str(exc)) from exc
        try:
            try:
                raw = _AE._read_regular_file_at(
                    pfd,
                    cpath.name,
                    max_bytes=_AE.MAX_ANCHOR_FILE_BYTES,
                    label="reestablish challenge",
                    require_owned=True,
                    require_private=True,
                )
            except FileNotFoundError:
                return None
            except OSError as exc:
                if exc.errno is not None and exc.errno not in (errno.ELOOP, errno.EISDIR, errno.ENOTDIR):
                    raise _AE.StoreRollbackError("anchor_unreadable", f"reestablish challenge unreadable (I/O error): {exc}") from exc
                raise _AE.StoreRollbackError("anchor_corrupt", f"reestablish challenge unreadable: {exc}") from exc
        finally:
            os.close(pfd)
        try:
            doc = _AE.parse_strict_json(raw)
        except _AE.MalformedRecordError as exc:
            raise _AE.StoreRollbackError("anchor_corrupt", f"reestablish challenge corrupt: {exc}") from exc
        r5_keys = {"host_key", "epoch", "nonce", "baseline_sha256", "issued_at"}
        r6_keys = r5_keys | {"recovery_owners_sha256", "target_anchor_sha256"}
        r7_keys = r6_keys | {"hwm_sha256"}
        r8_repair_keys = r7_keys | {"repair_consumed_ledger", "target_ledger_sha256"}
        cur_keys = r7_keys | {"reserved_store_generation"}
        cur_opt_keys = {
            "repair_consumed_ledger",
            "target_ledger_sha256",
            "superseded_nonces",
            "target_store_dir_sha256",
            "target_state_instance_sha256",
        }
        if not isinstance(doc, dict):
            raise _AE.StoreRollbackError("anchor_corrupt", "invalid reestablish challenge shape")
        kset = set(doc)
        is_current_shape = cur_keys.issubset(kset) and kset.issubset(cur_keys | cur_opt_keys)
        is_legacy_shape = kset in (r5_keys, r6_keys, r7_keys, r8_repair_keys)
        if not is_current_shape and not (allow_legacy_for_supersession and is_legacy_shape):
            if is_legacy_shape:
                raise _AE.StoreRollbackError(
                    "recovery_challenge_legacy",
                    "legacy re-establishment challenge lacks owner/HWM/target/generation bindings; run a fresh `recover-nonce --reestablish-anchor`",
                )
            raise _AE.StoreRollbackError("anchor_corrupt", "invalid reestablish challenge shape")
        if (
            not isinstance(doc["host_key"], str)
            or not _AE.KEY_ID_RE.match(doc["host_key"])
            or not _AE._is_exact_int(doc["epoch"])
            or doc["epoch"] < 1
            or not isinstance(doc["nonce"], str)
            or not _AE.NONCE_RE.match(doc["nonce"])
            or (
                doc["baseline_sha256"] is not None
                and (not isinstance(doc["baseline_sha256"], str) or not _AE.SHA256_RE.match(doc["baseline_sha256"]))
            )
            or not isinstance(doc["issued_at"], str)
        ):
            raise _AE.StoreRollbackError("anchor_corrupt", "invalid reestablish challenge shape")
        if "recovery_owners_sha256" in doc:
            if not isinstance(doc["recovery_owners_sha256"], str) or not _AE.SHA256_RE.match(doc["recovery_owners_sha256"]):
                raise _AE.StoreRollbackError("anchor_corrupt", "invalid recovery_owners_sha256 in reestablish challenge")
        if "target_anchor_sha256" in doc:
            if not isinstance(doc["target_anchor_sha256"], str) or (
                doc["target_anchor_sha256"] != "missing" and not _AE.SHA256_RE.match(doc["target_anchor_sha256"])
            ):
                raise _AE.StoreRollbackError("anchor_corrupt", "invalid target_anchor_sha256 in reestablish challenge")
        if "hwm_sha256" in doc:
            if doc["hwm_sha256"] is not None and (
                not isinstance(doc["hwm_sha256"], str) or not _AE.SHA256_RE.match(doc["hwm_sha256"])
            ):
                raise _AE.StoreRollbackError("anchor_corrupt", "invalid hwm_sha256 in reestablish challenge")
        if "reserved_store_generation" in doc:
            rg = doc["reserved_store_generation"]
            if not _AE._is_exact_int(rg) or rg < 0 or rg >= _AE.MAX_SAFE_INT:
                raise _AE.StoreRollbackError("anchor_corrupt", "invalid reserved_store_generation in reestablish challenge")
        if "repair_consumed_ledger" in doc:
            if not _AE._is_exact_bool(doc["repair_consumed_ledger"]):
                raise _AE.StoreRollbackError("anchor_corrupt", "invalid repair_consumed_ledger in reestablish challenge")
        if "target_ledger_sha256" in doc:
            if doc["target_ledger_sha256"] is not None and (
                not isinstance(doc["target_ledger_sha256"], str)
                or (doc["target_ledger_sha256"] != "missing" and not _AE.SHA256_RE.match(doc["target_ledger_sha256"]))
            ):
                raise _AE.StoreRollbackError("anchor_corrupt", "invalid target_ledger_sha256 in reestablish challenge")
        if "superseded_nonces" in doc:
            sn = doc["superseded_nonces"]
            if (
                not isinstance(sn, list)
                or len(sn) > MAX_CONSUMED_NONCES_LEDGER_ENTRIES
                or not all(isinstance(x, str) and _AE.NONCE_RE.match(x) for x in sn)
            ):
                raise _AE.StoreRollbackError("anchor_corrupt", "invalid superseded_nonces in reestablish challenge")
        if "target_store_dir_sha256" in doc and doc["target_store_dir_sha256"] is not None:
            if not isinstance(doc["target_store_dir_sha256"], str) or not _AE.SHA256_RE.match(doc["target_store_dir_sha256"]):
                raise _AE.StoreRollbackError("anchor_corrupt", "invalid target_store_dir_sha256 in reestablish challenge")
        if "target_state_instance_sha256" in doc and doc["target_state_instance_sha256"] is not None:
            if not isinstance(doc["target_state_instance_sha256"], str) or not _AE.SHA256_RE.match(doc["target_state_instance_sha256"]):
                raise _AE.StoreRollbackError("anchor_corrupt", "invalid target_state_instance_sha256 in reestablish challenge")
        if self.expected_host_key is not None and not hmac.compare_digest(doc["host_key"], self.expected_host_key):
            raise _AE.StoreRollbackError("anchor_host_mismatch", "reestablish challenge belongs to a different host")
        return doc

    @_anchor_locked
    def issue_recovery_challenge(
        self,
        *,
        nonce: str,
        baseline_sha256: str | None,
        hwm_sha256: str | None,
        recovery_owners_sha256: str,
        issued_at: str,
        reestablish: bool = False,
        allow_legacy_unpinned_reestablish: bool = False,
        repair_consumed_ledger: bool = False,
        target_ledger_sha256: str | None = None,
        preserve_store: bool = False,
        expected_store_generation: int | None = None,
        expected_store_sha256: str | None = None,
        reserved_store_generation: int | None = None,
        target_store_dir_sha256: str | None = None,
        target_state_instance_sha256: str | None = None,
        migrate_authority_pin: bool = False,
        expected_prior_witness: dict[str, Any] | None = None,
        expected_anchor_damaged: bool | None = None,
        allow_supersede_pending_after_store_loss: bool = False,
        before_supersede_challenge_write_hook: Any | None = None,
        between_challenge_and_tx_unlink_hook: Any | None = None,
    ) -> tuple[int, bool]:
        """Atomically record single-use recovery challenge using one verified witness identity & complete repair union (R12 H1/H2/M2)."""
        prior: dict[str, Any] | None = None
        anchor_damaged = False
        try:
            prior = self.read_witness()
        except _AE.StoreRollbackError as exc:
            # R12 H1 + R4 H5: NEVER catch anchor_host_mismatch or transient anchor_unreadable as verified corruption!
            if exc.code != "anchor_corrupt" or not reestablish:
                raise
            anchor_damaged = True

        # R12 H1: Enforce single verified witness identity between outer authority selection and inner issuance!
        actual_damaged = anchor_damaged or (prior is None)
        if expected_anchor_damaged is not None:
            if actual_damaged != expected_anchor_damaged:
                raise _AE.StoreRollbackError(
                    "anchor_state_changed",
                    "rollback anchor state changed between authority verification and challenge issuance; retry",
                )
            if not actual_damaged and expected_prior_witness is not None and not _AE.jcs_equal(prior, expected_prior_witness):
                raise _AE.StoreRollbackError(
                    "anchor_state_changed",
                    "rollback anchor witness changed between authority verification and challenge issuance; retry",
                )

        if prior is None and not anchor_damaged:
            if not reestablish:
                raise _AE.StoreRollbackError(
                    "anchor_missing",
                    "rollback anchor missing; pass --reestablish-anchor --recovery-owner-key for explicit anchor re-establishment",
                )
            anchor_damaged = True

        # R12 H2 + R9 H3 + R10 M2: Inspect prior sidecar challenge & interrupted missing-target tx to compute strictly monotonic epoch
        # and accumulate ALL invalidated nonces. NEVER unlink `.reestablish-tx` BEFORE supersession is durable!
        prev_ch = self.read_reestablish_challenge(allow_legacy_for_supersession=True)
        prev_tx = self.read_reestablish_tx()
        prev_epoch = 0
        carried_superseded: list[str] = []
        prior_lcr = copy.deepcopy(prior.get("last_consumed_recovery")) if isinstance(prior, dict) else None
        prior_lcr_nonces: list[str] = []
        if isinstance(prior, dict):
            prev_epoch = max(prev_epoch, int(prior.get("recovery_epoch", 0)))
            prior_rc = prior.get("recovery_challenge")
            if isinstance(prior_rc, dict) and isinstance(prior_rc.get("superseded_nonces"), list):
                carried_superseded.extend(prior_rc["superseded_nonces"])
            if isinstance(prior_lcr, dict) and isinstance(prior_lcr.get("superseded_nonces"), list):
                prior_lcr_nonces.extend(prior_lcr["superseded_nonces"])
            if isinstance(prior.get("last_consumed_recovery_nonce"), str):
                prior_lcr_nonces.append(prior["last_consumed_recovery_nonce"])
        if isinstance(prev_ch, dict):
            prev_epoch = max(prev_epoch, int(prev_ch["epoch"]))
            if isinstance(prev_ch.get("superseded_nonces"), list):
                carried_superseded.extend(prev_ch["superseded_nonces"])
        if isinstance(prev_tx, dict):
            prev_epoch = max(prev_epoch, int(prev_tx["epoch"]))
            carried_superseded.append(prev_tx["nonce"])
        # R18 H1/H2/M1/M3 + R12 H2/M1 + R11 H2:
        # - Healthy ledger (`not repair_consumed_ledger`): verify complete required-union capacity (<= 128,
        #   NEVER pre-slicing required entries!) BEFORE writing ledger, persisting finalization, or retiring
        #   any sidecar; persist `ledger_finalized = True` BEFORE any migration/challenge write and preserve
        #   verified batch order!
        # - Corrupt ledger (`repair_consumed_ledger=True`): NEVER silently truncate! Preserve the COMPLETE
        #   deduplicated union or refuse BEFORE writing any file or unlinking `.reestablish-tx` if > 128!
        dedup_all_superseded = list(dict.fromkeys(carried_superseded))
        migrated_to_ledger = False
        already_durable_entries: list[str] | None = None
        pending_rec_to_finalize: dict[str, Any] | None = None
        legacy_verified_store_nonces: list[str] = []
        is_legacy_ordinary = False
        if not repair_consumed_ledger:
            if isinstance(prior_lcr, dict) and prior_lcr.get("ledger_finalized") is False:
                already_durable_entries = (
                    self._read_already_durable_pending_recovery_ledger(prior) if isinstance(prior, dict) else None
                )
                if already_durable_entries is not None:
                    pass
                elif allow_supersede_pending_after_store_loss and isinstance(prior, dict):
                    pending_rec_to_finalize = self._read_verified_pending_ledger_record(prior)
                    if pending_rec_to_finalize is None:
                        raise _AE.StoreRollbackError(
                            "consumed_ledger_incomplete",
                            "previous recovery's pending consumed-nonces ledger update was interrupted and its pending history "
                            "is unrecoverable after store loss; pass --repair-consumed-ledger to authorize an owner-signed recovery explicitly covering the ledger history loss",
                        )
                else:
                    raise _AE.StoreRollbackError(
                        "recovery_ledger_finalize_failed",
                        "previous recovery has not yet finalized its independent consumed-nonces ledger; retry `recover` with the signed recovery record first",
                    )
            elif (
                isinstance(prior_lcr, dict)
                and "ledger_finalized" not in prior_lcr
                and not prior_lcr.get("repair_consumed_ledger", False)
                and isinstance(prior, dict)
            ):
                cur_leg_led = self.read_consumed_nonces(prior_witness=prior)
                prior_lcn = prior.get("last_consumed_recovery_nonce")
                verified_store_nonces = self._read_witness_verified_store_consumed_nonces(prior)
                if verified_store_nonces is None:
                    raise _AE.StoreRollbackError(
                        "consumed_ledger_incomplete",
                        "legacy ordinary recovery receipt lacks finalization metadata and its witness-verified store is unavailable; "
                        "pass --repair-consumed-ledger to authorize an owner-signed recovery explicitly covering potential ledger history loss",
                    )
                if isinstance(prior_lcn, str) and prior_lcn not in cur_leg_led:
                    raise _AE.StoreRollbackError(
                        "recovery_ledger_finalize_failed",
                        "legacy ordinary recovery receipt has not finalized its independent consumed-nonces ledger; retry `recover` with the signed recovery record first",
                    )
                legacy_verified_store_nonces = verified_store_nonces
                is_legacy_ordinary = True

            # R18 M1: Compute and validate the COMPLETE required union BEFORE writing ledger, persisting
            # finalization, or retiring any sidecar!
            base_verified = (
                already_durable_entries
                if already_durable_entries is not None
                else (pending_rec_to_finalize["entries"] if pending_rec_to_finalize is not None else None)
            )
            if base_verified is not None:
                base_set = set(base_verified)
                extra_required = [
                    n
                    for n in list(reversed(dict.fromkeys(reversed([*dedup_all_superseded, *prior_lcr_nonces]))))
                    if isinstance(n, str) and _AE.NONCE_RE.match(n) and n not in base_set
                ]
                complete_required = [*base_verified, *extra_required]
            else:
                complete_required = list(
                    reversed(
                        dict.fromkeys(
                            reversed(
                                [
                                    n
                                    for n in [*dedup_all_superseded, *prior_lcr_nonces]
                                    if isinstance(n, str) and _AE.NONCE_RE.match(n)
                                ]
                            )
                        )
                    )
                )
                extra_required = complete_required

            if len(complete_required) > MAX_CONSUMED_NONCES_LEDGER_ENTRIES:
                raise _AE.StoreRollbackError(
                    "consumed_ledger_capacity_exceeded",
                    f"required recovery nonce history ({len(complete_required)} entries) exceeds independent ledger capacity ({MAX_CONSUMED_NONCES_LEDGER_ENTRIES}); refusing to drop replay evidence",
                )

            # Now execute finalization & migration in safe order (R19 H3 + R18 H1/H2/M3):
            # Keep `.pending-ledger` intact until AFTER `extra_required` migration and witness write succeed!
            if pending_rec_to_finalize is not None and isinstance(prior, dict) and isinstance(prior_lcr, dict):
                self._finalize_verified_pending_ledger(
                    prior,
                    pending_rec_to_finalize,
                    allow_missing_destination=True,
                )
                self.mark_consumed_ledger_established(
                    mark_recovery_finalized=True,
                    expected_recovery_nonce=prior.get("last_consumed_recovery_nonce"),
                    expected_recovery_epoch=prior_lcr.get("epoch"),
                    expected_store_generation=prior.get("store_generation"),
                    expected_store_sha256=prior.get("store_sha256"),
                )
                prior_lcr["ledger_finalized"] = True
                migrated_to_ledger = True
                if extra_required:
                    self.record_consumed_nonces_batch(extra_required, prior_witness=prior)
            elif already_durable_entries is not None and isinstance(prior, dict) and isinstance(prior_lcr, dict):
                self.mark_consumed_ledger_established(
                    mark_recovery_finalized=True,
                    expected_recovery_nonce=prior.get("last_consumed_recovery_nonce"),
                    expected_recovery_epoch=prior_lcr.get("epoch"),
                    expected_store_generation=prior.get("store_generation"),
                    expected_store_sha256=prior.get("store_sha256"),
                )
                prior_lcr["ledger_finalized"] = True
                migrated_to_ledger = True
                if extra_required:
                    self.record_consumed_nonces_batch(extra_required, prior_witness=prior)
            else:
                if is_legacy_ordinary and isinstance(prior_lcr, dict):
                    prior_lcr["ledger_finalized"] = True
                req_set = set(complete_required)
                slack = MAX_CONSUMED_NONCES_LEDGER_ENTRIES - len(complete_required)
                opt_candidates = [
                    n
                    for n in list(reversed(dict.fromkeys(reversed(legacy_verified_store_nonces))))
                    if isinstance(n, str) and _AE.NONCE_RE.match(n) and n not in req_set
                ]
                migrate_nonces = (opt_candidates[-slack:] if slack > 0 else []) + complete_required
                if migrate_nonces:
                    self.record_consumed_nonces_batch(migrate_nonces, prior_witness=prior)
                    migrated_to_ledger = True
            dedup_superseded = dedup_all_superseded[-MAX_WITNESS_SUPERSEDED_NONCES:]
            if (
                isinstance(prior_lcr, dict)
                and isinstance(prior_lcr.get("superseded_nonces"), list)
                and len(prior_lcr["superseded_nonces"]) > MAX_WITNESS_SUPERSEDED_NONCES
            ):
                prior_lcr["superseded_nonces"] = list(prior_lcr["superseded_nonces"])[
                    -MAX_WITNESS_SUPERSEDED_NONCES:
                ]
        else:
            # R17 H1: When issuing a `--repair-consumed-ledger` challenge over an unfinalized recovery, include any
            # verified `.pending-ledger` entries in the repair union and NEVER mark `prior_lcr["ledger_finalized"] = True`
            # before the owner actually signs and executes the repair!
            pending_for_repair = (
                self._read_verified_pending_ledger(prior)
                if isinstance(prior, dict) and isinstance(prior_lcr, dict) and prior_lcr.get("ledger_finalized") is False
                else None
            )
            if pending_for_repair:
                dedup_all_superseded = list(dict.fromkeys([*pending_for_repair, *dedup_all_superseded]))
            complete_repair_union = list(dict.fromkeys([*prior_lcr_nonces, *dedup_all_superseded, nonce]))
            if len(complete_repair_union) > MAX_CONSUMED_NONCES_LEDGER_ENTRIES:
                prior_is_repair = isinstance(prior_lcr, dict) and bool(prior_lcr.get("repair_consumed_ledger", False))
                prior_target_digest = prior_lcr.get("target_ledger_sha256") if isinstance(prior_lcr, dict) else None
                prior_repair_digest_bound = (
                    prior_is_repair and isinstance(prior_target_digest, str) and prior_target_digest != "missing"
                )
                if pending_for_repair and allow_supersede_pending_after_store_loss:
                    hint = (
                        " (operator procedure for verified store loss preserving all evidence: archive/move the damaged/diverged "
                        "`<anchor>.consumed-nonces` out-of-band leaving `<anchor>.pending-ledger` intact, "
                        "run ordinary `recover-nonce` to finalize the authenticated 128-entry pending ledger, "
                        "then complete ordinary `recover`)"
                    )
                elif pending_for_repair and preserve_store and prior_repair_digest_bound:
                    hint = (
                        " (operator procedure for an intact recovered store with an interrupted digest-bound ledger repair: "
                        "do NOT move or remove `<anchor>.consumed-nonces` (the original signed repair record is bound to its "
                        f"target digest {prior_target_digest}); leave both `<anchor>.consumed-nonces` and `<anchor>.pending-ledger` "
                        "intact and redeliver that original signed repair record via `recover --repair-consumed-ledger` to back up "
                        "the damaged ledger and finalize the authenticated 128-entry pending ledger; if the live ledger no longer "
                        "matches that target digest or the original signed repair record is unavailable, do NOT remove `<anchor>.consumed-nonces`)"
                    )
                elif pending_for_repair and preserve_store and prior_is_repair:
                    hint = (
                        " (operator procedure for an intact recovered store with an interrupted missing-target ledger repair: "
                        "ONLY if the original signed repair record is available, archive/move the unexpected `<anchor>.consumed-nonces` "
                        "out-of-band leaving `<anchor>.pending-ledger` intact and redeliver that original signed repair record via "
                        "`recover --repair-consumed-ledger` to finalize the authenticated 128-entry pending ledger; if the original "
                        "signed repair record is unavailable, do NOT remove `<anchor>.consumed-nonces`)"
                    )
                elif pending_for_repair and preserve_store:
                    hint = (
                        " (operator procedure for an intact recovered store preserving all evidence: ONLY if the original signed "
                        "recovery record is available, archive/move the damaged/diverged `<anchor>.consumed-nonces` out-of-band "
                        "leaving `<anchor>.pending-ledger` intact and redeliver that original signed recovery record via `recover` "
                        "to finalize the authenticated 128-entry pending ledger; if the original signed recovery record is unavailable, "
                        "do NOT remove `<anchor>.consumed-nonces`)"
                    )
                elif pending_for_repair:
                    hint = (
                        " (operator procedure preserving all evidence: verify whether the original signed recovery record is available "
                        "before modifying `<anchor>.consumed-nonces`; do NOT remove `<anchor>.consumed-nonces` if the original signed "
                        "recovery record is unavailable)"
                    )
                else:
                    hint = ""
                raise _AE.StoreRollbackError(
                    "consumed_ledger_capacity_exceeded",
                    f"complete recovery nonce history ({len(complete_repair_union)} entries including new challenge) "
                    f"exceeds independent ledger capacity ({MAX_CONSUMED_NONCES_LEDGER_ENTRIES}); refusing to drop replay evidence{hint}",
                )
            dedup_superseded = dedup_all_superseded

        if anchor_damaged or (reestablish and allow_legacy_unpinned_reestablish):
            if reserved_store_generation is None or not _AE._is_exact_int(reserved_store_generation) or reserved_store_generation < 0 or reserved_store_generation >= _AE.MAX_SAFE_INT:
                raise _AE.StoreRollbackError(
                    "store_generation_exhausted",
                    f"invalid or exhausted reserved_store_generation {reserved_store_generation!r} for anchor re-establishment",
                )
            # R6 M1 + M2: Inspect existing entry & bind its exact hash (or "missing") BEFORE issuing challenge!
            target_sha = "missing"
            if os.path.lexists(os.fspath(self.path.parent)):
                try:
                    pfd = _open_owned_dir_fd(self.path.parent, label="rollback anchor dir", require_private=True)
                except DeviceValidateError as exc:
                    raise _AE.StoreRollbackError("anchor_corrupt", str(exc)) from exc
                try:
                    _exists, target_sha = self._inspect_existing_entry_for_reestablish(pfd)
                finally:
                    os.close(pfd)
            next_epoch = prev_epoch + 1
            ch_doc: dict[str, Any] = {
                "host_key": self.expected_host_key,
                "epoch": next_epoch,
                "nonce": nonce,
                "baseline_sha256": baseline_sha256,
                "hwm_sha256": hwm_sha256,
                "recovery_owners_sha256": recovery_owners_sha256,
                "target_anchor_sha256": target_sha,
                "reserved_store_generation": reserved_store_generation,
                "issued_at": issued_at,
            }
            if repair_consumed_ledger:
                ch_doc["repair_consumed_ledger"] = True
                ch_doc["target_ledger_sha256"] = target_ledger_sha256
            if target_store_dir_sha256 is not None:
                ch_doc["target_store_dir_sha256"] = target_store_dir_sha256
            if target_state_instance_sha256 is not None:
                ch_doc["target_state_instance_sha256"] = target_state_instance_sha256
            if dedup_superseded:
                ch_doc["superseded_nonces"] = dedup_superseded
            # R12 M2: Preflight exact serialized sidecar size BEFORE writing or unlinking `.reestablish-tx`!
            ch_raw = _AE.jcs_dumps(ch_doc)
            if len(ch_raw) > _AE.MAX_ANCHOR_FILE_BYTES:
                raise _AE.StoreRollbackError(
                    "anchor_size_cap_exceeded",
                    f"serialized re-establishment challenge ({len(ch_raw)} bytes) exceeds {_AE.MAX_ANCHOR_FILE_BYTES}-byte cap",
                )
            if before_supersede_challenge_write_hook is not None:
                before_supersede_challenge_write_hook()
            # Write replacement challenge atomically FIRST; ONLY THEN unlink `.reestablish-tx`!
            self._write_witness_doc(ch_doc, target=self.reestablish_challenge_path)
            if os.path.lexists(os.fspath(self.reestablish_tx_path)):
                try:
                    self.reestablish_tx_path.unlink(missing_ok=True)
                    _fsync_dir_strict(self.path.parent)
                except OSError:
                    pass
            return next_epoch, True

        assert isinstance(prior, dict)
        next_epoch = prev_epoch + 1
        rc_doc: dict[str, Any] = {
            "epoch": next_epoch,
            "nonce": nonce,
            "baseline_sha256": baseline_sha256,
            "hwm_sha256": hwm_sha256,
            "recovery_owners_sha256": recovery_owners_sha256,
            "issued_at": issued_at,
        }
        if repair_consumed_ledger:
            rc_doc["repair_consumed_ledger"] = True
            rc_doc["target_ledger_sha256"] = target_ledger_sha256
            rc_doc["preserve_store"] = bool(preserve_store)
            if preserve_store:
                rc_doc["expected_store_generation"] = expected_store_generation
                rc_doc["expected_store_sha256"] = expected_store_sha256
        if migrate_authority_pin:
            rc_doc["migrate_authority_pin"] = True
            rc_doc["preserve_store"] = True
            rc_doc["expected_store_generation"] = expected_store_generation
            rc_doc["expected_store_sha256"] = expected_store_sha256
        if target_store_dir_sha256 is not None:
            rc_doc["target_store_dir_sha256"] = target_store_dir_sha256
        if target_state_instance_sha256 is not None:
            rc_doc["target_state_instance_sha256"] = target_state_instance_sha256
        if dedup_superseded:
            rc_doc["superseded_nonces"] = dedup_superseded
        doc: dict[str, Any] = {
            "enrolled": bool(prior.get("enrolled", prior.get("store_generation") is not None)),
            "provisioning_pending": bool(prior.get("provisioning_pending", False)),
            "pinned_baseline_sha256": prior.get("pinned_baseline_sha256"),
            "pinned_owners": list(prior["pinned_owners"]) if isinstance(prior.get("pinned_owners"), list) else [],
            "pinned_hwm": prior.get("pinned_hwm"),
            "recovery_epoch": next_epoch,
            "recovery_challenge": rc_doc,
            "last_consumed_recovery_nonce": prior.get("last_consumed_recovery_nonce"),
            "last_consumed_recovery": prior_lcr,
        }
        if bool(prior.get("consumed_ledger_established", False)) or migrated_to_ledger:
            doc["consumed_ledger_established"] = True
        if prior.get("directory_loss_void") is True:
            doc["directory_loss_void"] = True
        if isinstance(prior.get("pinned_store_dir_sha256"), str):
            doc["pinned_store_dir_sha256"] = prior["pinned_store_dir_sha256"]
        if isinstance(prior.get("pinned_state_instance_sha256"), str):
            doc["pinned_state_instance_sha256"] = prior["pinned_state_instance_sha256"]
        if self.expected_host_key is not None:
            doc["host_key"] = self.expected_host_key
        if prior.get("store_generation") is not None:
            doc["store_generation"] = prior["store_generation"]
            doc["store_sha256"] = prior["store_sha256"]
        # R12 M2: Preflight exact serialized witness size BEFORE mutating witness or retiring sidecars!
        doc_raw = _AE.jcs_dumps(doc)
        if len(doc_raw) > _AE.MAX_ANCHOR_FILE_BYTES:
            raise _AE.StoreRollbackError(
                "anchor_size_cap_exceeded",
                f"serialized rollback anchor witness ({len(doc_raw)} bytes) exceeds {_AE.MAX_ANCHOR_FILE_BYTES}-byte cap",
            )
        if before_supersede_challenge_write_hook is not None:
            before_supersede_challenge_write_hook()
        self._write_witness_doc(doc)
        if not (isinstance(prior_lcr, dict) and prior_lcr.get("ledger_finalized") is False):
            self._retire_pending_ledger(ignore_errors=True)
        # R10 H2: Durably retire `.reestablish-challenge` + fsync BEFORE removing `.reestablish-tx`!
        self._retire_reestablish_sidecars(
            between_challenge_and_tx_unlink_hook=between_challenge_and_tx_unlink_hook,
            ignore_errors=False,
        )
        return next_epoch, False

    def preflight_recovery_commit(
        self,
        *,
        expected_epoch: int,
        consumed_nonce: str,
        reestablish: bool = False,
        expected_target_anchor_sha256: str | None = None,
        repair_consumed_ledger: bool = False,
        expected_target_ledger_sha256: str | None = None,
        expected_pre_commit_ledger_sha256: str | None = None,
        expected_prior_witness: dict[str, Any] | None = None,
        create_backups: bool = True,
        allow_healthy_target: bool = False,
    ) -> tuple[str | None, str | None, str]:
        """Run deterministic refusal & preservation checks BEFORE writing any candidate store or backups (R21 H1 + R19 H1 + R8 H1/M3/M4).

        Phase A performs ALL strictly read-only checks (ledger, epoch, active challenge, exact predecessor witness,
        target anchor entry, backup inode, and in-flight tx). Phase B creates backups ONLY after every check succeeds.
        Returns `(preserved_anchor_path, preserved_ledger_path, current_target_anchor_sha256)`.
        """
        preserved_anchor_path: str | None = None
        preserved_ledger_path: str | None = None
        current_target_sha = "missing"

        # Phase A.1 (strictly read-only): Verify independent consumed-nonces ledger without creating backups yet.
        if repair_consumed_ledger:
            self._preflight_consumed_ledger_repair(
                consumed_nonce=consumed_nonce,
                expected_target_ledger_sha256=expected_target_ledger_sha256,
                create_backup=False,
                allow_healthy_target=allow_healthy_target,
            )
        else:
            cur_nonces, cur_sha = self.read_consumed_nonces_with_digest()
            if consumed_nonce in cur_nonces:
                raise _AE.StoreRollbackError(
                    "recovery_nonce_replayed",
                    "recovery nonce was already recorded in independent consumed-nonces ledger; run a fresh `recover-nonce`",
                )
            if expected_pre_commit_ledger_sha256 is not None and not hmac.compare_digest(
                cur_sha, expected_pre_commit_ledger_sha256
            ):
                raise _AE.StoreRollbackError(
                    "consumed_ledger_target_changed",
                    "consumed-nonces ledger changed since recovery transition was planned; retry",
                )

        # Phase A.2 (strictly read-only): Verify active challenge, exact predecessor witness, target entry, and tx!
        need_anchor_backup = False
        backup_name = f"{self.path.name}.preserved-{consumed_nonce[:16]}"
        if reestablish:
            ch = self.read_reestablish_challenge(allow_legacy_for_supersession=False)
            if not isinstance(ch, dict) or ch.get("epoch") != expected_epoch:
                raise _AE.StoreRollbackError(
                    "recovery_epoch_conflict",
                    f"re-establish recovery epoch mismatch (expected {expected_epoch})",
                )
            if not isinstance(ch.get("nonce"), str) or not hmac.compare_digest(ch["nonce"], consumed_nonce):
                raise _AE.StoreRollbackError(
                    "anchor_state_changed",
                    "active re-establish recovery challenge was cleared or replaced before commit; run a fresh `recover-nonce --reestablish-anchor`",
                )
            existing_tx = self.read_reestablish_tx()
            try:
                pfd = _open_owned_dir_fd(self.path.parent, label="rollback anchor dir", require_private=True)
            except DeviceValidateError as exc:
                raise _AE.StoreRollbackError("anchor_corrupt", str(exc)) from exc
            try:
                exists, current_target_sha = self._inspect_existing_entry_for_reestablish(pfd)
                if expected_target_anchor_sha256 is not None and not hmac.compare_digest(
                    current_target_sha, expected_target_anchor_sha256
                ):
                    raise _AE.StoreRollbackError(
                        "reestablish_target_changed",
                        "rollback anchor entry changed since re-establishment challenge was issued; run a fresh `recover-nonce --reestablish-anchor`",
                    )
                backup_exists = False
                backup_st = None
                try:
                    backup_st = os.lstat(backup_name, dir_fd=pfd)
                    backup_exists = True
                except FileNotFoundError:
                    backup_exists = False
                same_corrupt_inode = False
                if backup_exists:
                    if not exists:
                        raise _AE.StoreRollbackError(
                            "recovery_nonce_replayed",
                            "preserved anchor backup exists for this recovery nonce while anchor disappeared; run a fresh `recover-nonce --reestablish-anchor`",
                        )
                    cur_st = os.lstat(self.path.name, dir_fd=pfd)
                    if cur_st.st_ino != backup_st.st_ino or cur_st.st_dev != backup_st.st_dev:
                        raise _AE.StoreRollbackError(
                            "recovery_nonce_replayed",
                            "anchor was already replaced for this recovery nonce (inode diverged from preserved backup); run a fresh `recover-nonce --reestablish-anchor`",
                        )
                    same_corrupt_inode = True
                    preserved_anchor_path = os.fspath(self.path.parent / backup_name)
                # R8 H1: If an in-flight `.reestablish-tx` record already exists, refuse ambiguous replay!
                # Only an existing corrupt target whose inode still matches its preserved backup proves witness write did NOT happen.
                if existing_tx is not None:
                    if not (
                        same_corrupt_inode
                        and hmac.compare_digest(existing_tx["nonce"], consumed_nonce)
                        and existing_tx["epoch"] == expected_epoch
                    ):
                        raise _AE.StoreRollbackError(
                            "recovery_nonce_replayed",
                            "an in-flight anchor re-establishment transaction was interrupted ambiguously; run a fresh `recover-nonce --reestablish-anchor`",
                        )
                need_anchor_backup = (not backup_exists) and exists and create_backups
            finally:
                os.close(pfd)
        else:
            prior = self.read_witness()
            if not isinstance(prior, dict) or prior.get("recovery_epoch") != expected_epoch:
                raise _AE.StoreRollbackError(
                    "recovery_epoch_conflict",
                    f"recovery epoch mismatch (expected {expected_epoch})",
                )
            # R21 H1: Verify active recovery challenge AND exact predecessor witness (store gen/digest,
            # owner/baseline pins, HWM, challenge) under the anchor lock BEFORE any candidate or backup mutation!
            rc = prior.get("recovery_challenge")
            if (
                not isinstance(rc, dict)
                or rc.get("epoch") != expected_epoch
                or not isinstance(rc.get("nonce"), str)
                or not hmac.compare_digest(rc["nonce"], consumed_nonce)
            ):
                raise _AE.StoreRollbackError(
                    "anchor_state_changed",
                    "active recovery challenge was cleared or replaced before recovery commit; run a fresh `recover-nonce`",
                )
            if expected_prior_witness is not None and not _AE.jcs_equal(prior, expected_prior_witness):
                raise _AE.StoreRollbackError(
                    "anchor_state_changed",
                    "rollback anchor witness changed before recovery commit; retry or issue a fresh `recover-nonce`",
                )

        # Phase B (backups): Only create durable preservation hardlinks AFTER all read-only checks succeeded!
        if create_backups and repair_consumed_ledger:
            preserved_ledger_path = self._preflight_consumed_ledger_repair(
                consumed_nonce=consumed_nonce,
                expected_target_ledger_sha256=expected_target_ledger_sha256,
                create_backup=True,
                allow_healthy_target=allow_healthy_target,
            )
        if need_anchor_backup:
            try:
                pfd = _open_owned_dir_fd(self.path.parent, label="rollback anchor dir", require_private=True)
            except DeviceValidateError as exc:
                raise _AE.StoreRollbackError("anchor_corrupt", str(exc)) from exc
            try:
                try:
                    os.link(self.path.name, backup_name, src_dir_fd=pfd, dst_dir_fd=pfd)
                    _durable_fsync_fd(pfd)
                except OSError as exc:
                    raise _AE.StoreRollbackError(
                        "anchor_preserve_failed",
                        f"failed to durably preserve corrupt rollback anchor before replacement: {exc}",
                    ) from exc
                preserved_anchor_path = os.fspath(self.path.parent / backup_name)
            finally:
                os.close(pfd)
        return preserved_anchor_path, preserved_ledger_path, current_target_sha

    def build_recovery_witness_doc(
        self,
        state: Any,
        *,
        expected_epoch: int,
        consumed_nonce: str,
        pinned_baseline_sha256: str | None,
        pinned_owners: Sequence[str],
        pinned_hwm: dict[str, Any] | None,
        hwm_sha256: str | None,
        recovery_owners_sha256: str,
        recovery_action_sha256: str,
        signer: str,
        recovered_at: str | None = None,
        receipt_baseline_sha256: str | None = None,
        has_receipt_baseline: bool = False,
        store_preserved: bool = False,
        reestablish: bool = False,
        repair_consumed_ledger: bool = False,
        expected_target_ledger_sha256: str | None = None,
        pre_commit_ledger_sha256: str | None = None,
        seed_consumed_nonces: Sequence[str] = (),
        consumed_ledger_established: bool = False,
        pinned_store_dir_sha256: str | None = None,
        pinned_state_instance_sha256: str | None = None,
        migrate_authority_pin: bool = False,
    ) -> tuple[int, dict[str, Any], list[str]]:
        """Build & size-validate the exact recovery witness document and complete repair ledger entries BEFORE mutation (R23 H2 + R22 H1/H2/M1 + R14 H1/H2/M1 + R12 H2/M2)."""
        dedup_seeds = list(
            reversed(
                dict.fromkeys(
                    reversed(
                        [
                            n
                            for n in seed_consumed_nonces
                            if isinstance(n, str) and _AE.NONCE_RE.match(n) and n != consumed_nonce
                        ]
                    )
                )
            )
        )
        all_ledger_entries = [*dedup_seeds, consumed_nonce]
        if repair_consumed_ledger:
            if len(all_ledger_entries) > MAX_CONSUMED_NONCES_LEDGER_ENTRIES:
                raise _AE.StoreRollbackError(
                    "consumed_ledger_capacity_exceeded",
                    f"complete repaired consumed-nonces history ({len(all_ledger_entries)} entries) exceeds ledger capacity ({MAX_CONSUMED_NONCES_LEDGER_ENTRIES})",
                )
            ledger_entries = all_ledger_entries
        else:
            # R14 H2 + R13 H1: Retain the highest-priority tail (independent authority + required tx entries + slack-filled local history)
            # bounded to `MAX_CONSUMED_NONCES_LEDGER_ENTRIES` BEFORE any commit so finalization NEVER overflows 128!
            ledger_entries = all_ledger_entries[-MAX_CONSUMED_NONCES_LEDGER_ENTRIES:]
        dest_sdir = pinned_store_dir_sha256 if pinned_store_dir_sha256 is not None else self._store_dir_sha256()
        dest_inst = pinned_state_instance_sha256 if pinned_state_instance_sha256 is not None else self._state_instance_sha256()
        last_rec_meta: dict[str, Any] = {
            "nonce": consumed_nonce,
            "epoch": expected_epoch,
            "reestablish": bool(reestablish),
            "baseline_sha256": receipt_baseline_sha256 if has_receipt_baseline else pinned_baseline_sha256,
            "hwm_sha256": hwm_sha256,
            "recovery_owners_sha256": recovery_owners_sha256,
            "recovery_action_sha256": recovery_action_sha256,
            "signer": signer,
            "ledger_finalized": False,
            "committed_ledger_sha256": _AE.canonical_sha256(ledger_entries),
        }
        if pre_commit_ledger_sha256 is not None:
            last_rec_meta["pre_commit_ledger_sha256"] = pre_commit_ledger_sha256
        if recovered_at is not None:
            last_rec_meta["recovered_at"] = recovered_at
        if store_preserved:
            last_rec_meta["store_preserved"] = True
        if migrate_authority_pin:
            last_rec_meta["migrate_authority_pin"] = True
        if dest_sdir is not None:
            last_rec_meta["target_store_dir_sha256"] = dest_sdir
        if dest_inst is not None:
            last_rec_meta["target_state_instance_sha256"] = dest_inst
        if repair_consumed_ledger:
            last_rec_meta["repair_consumed_ledger"] = True
            last_rec_meta["target_ledger_sha256"] = expected_target_ledger_sha256
            if dedup_seeds:
                # R12 H2: Preserve the COMPLETE deduplicated repair seed set in the receipt until the repaired
                # independent ledger commits durably (no silent truncation; trimmed to MAX_WITNESS_SUPERSEDED_NONCES on next write).
                last_rec_meta["superseded_nonces"] = dedup_seeds

        new_epoch = expected_epoch + 1
        doc: dict[str, Any] = {
            "store_generation": state.store_generation,
            "store_sha256": state.store_sha256,
            "enrolled": True,
            "provisioning_pending": False,
            "pinned_baseline_sha256": pinned_baseline_sha256,
            "pinned_owners": sorted(set(pinned_owners)),
            "pinned_hwm": dict(pinned_hwm) if isinstance(pinned_hwm, dict) else None,
            "recovery_epoch": new_epoch,
            "recovery_challenge": None,
            "last_consumed_recovery_nonce": consumed_nonce,
            "last_consumed_recovery": last_rec_meta,
        }
        if consumed_ledger_established:
            doc["consumed_ledger_established"] = True
        if dest_sdir is not None:
            doc["pinned_store_dir_sha256"] = dest_sdir
        if dest_inst is not None:
            doc["pinned_state_instance_sha256"] = dest_inst
        if self.expected_host_key is not None:
            doc["host_key"] = self.expected_host_key
        # Size-check with BOTH `consumed_ledger_established: True` and `ledger_finalized: False` (longer than True!)
        # so post-ledger witness finalization can NEVER exceed cap!
        raw_doc = _AE.jcs_dumps({**doc, "consumed_ledger_established": True})
        if len(raw_doc) > _AE.MAX_ANCHOR_FILE_BYTES:
            raise _AE.StoreRollbackError(
                "anchor_size_cap_exceeded",
                f"serialized recovery witness ({len(raw_doc)} bytes) exceeds {_AE.MAX_ANCHOR_FILE_BYTES}-byte cap",
            )
        return new_epoch, doc, ledger_entries

    @_anchor_locked
    def complete_recovery_commit(
        self,
        state: Any,
        *,
        expected_epoch: int,
        consumed_nonce: str,
        pinned_baseline_sha256: str | None,
        pinned_owners: Sequence[str],
        pinned_hwm: dict[str, Any] | None,
        hwm_sha256: str | None,
        recovery_owners_sha256: str,
        recovery_action_sha256: str,
        signer: str,
        recovered_at: str | None = None,
        receipt_baseline_sha256: str | None = None,
        has_receipt_baseline: bool = False,
        store_preserved: bool = False,
        reestablish: bool = False,
        expected_target_anchor_sha256: str | None = None,
        repair_consumed_ledger: bool = False,
        expected_target_ledger_sha256: str | None = None,
        expected_pre_commit_ledger_sha256: str | None = None,
        expected_prior_witness: dict[str, Any] | None = None,
        pinned_store_dir_sha256: str | None = None,
        pinned_state_instance_sha256: str | None = None,
        migrate_authority_pin: bool = False,
        allow_healthy_target: bool = False,
        seed_consumed_nonces: Sequence[str] = (),
        before_witness_write_hook: Any | None = None,
        between_witness_and_ledger_hook: Any | None = None,
        between_ledger_and_final_witness_hook: Any | None = None,
        after_witness_write_hook: Any | None = None,
    ) -> tuple[int, str | None, str | None]:
        """Atomically verify preflight, persist durable pending ledger & missing-target tx record, pin witness, & guarded-finalize ledger (R23 H2 + R22 H1/H2/M1 + R21 H1 + R19 H1/H2 + R17 H1/M1/M2)."""
        prior_w_est: dict[str, Any] | None = None
        try:
            prior_w_est = self.read_witness()
        except _AE.StoreRollbackError as exc:
            if exc.code != "anchor_corrupt" or not reestablish:
                raise
        prior_ledger_est = self._is_consumed_ledger_established(prior_w_est) if isinstance(prior_w_est, dict) else False
        if repair_consumed_ledger and expected_target_ledger_sha256 is not None:
            pre_commit_ledger_sha = expected_target_ledger_sha256
        elif expected_pre_commit_ledger_sha256 is not None:
            pre_commit_ledger_sha = expected_pre_commit_ledger_sha256
        else:
            _pre_exists, pre_commit_ledger_sha, _pre_raw = self._inspect_consumed_ledger_raw_strict()
        new_epoch, doc, ledger_entries = self.build_recovery_witness_doc(
            state,
            expected_epoch=expected_epoch,
            consumed_nonce=consumed_nonce,
            pinned_baseline_sha256=pinned_baseline_sha256,
            pinned_owners=pinned_owners,
            pinned_hwm=pinned_hwm,
            hwm_sha256=hwm_sha256,
            recovery_owners_sha256=recovery_owners_sha256,
            recovery_action_sha256=recovery_action_sha256,
            signer=signer,
            recovered_at=recovered_at,
            receipt_baseline_sha256=receipt_baseline_sha256,
            has_receipt_baseline=has_receipt_baseline,
            store_preserved=store_preserved,
            reestablish=reestablish,
            repair_consumed_ledger=repair_consumed_ledger,
            expected_target_ledger_sha256=expected_target_ledger_sha256,
            pre_commit_ledger_sha256=pre_commit_ledger_sha,
            seed_consumed_nonces=seed_consumed_nonces,
            consumed_ledger_established=prior_ledger_est,
            pinned_store_dir_sha256=pinned_store_dir_sha256,
            pinned_state_instance_sha256=pinned_state_instance_sha256,
            migrate_authority_pin=migrate_authority_pin,
        )
        preserved_anchor_path, preserved_ledger_path, cur_target_sha = self.preflight_recovery_commit(
            expected_epoch=expected_epoch,
            consumed_nonce=consumed_nonce,
            reestablish=reestablish,
            expected_target_anchor_sha256=expected_target_anchor_sha256,
            repair_consumed_ledger=repair_consumed_ledger,
            expected_target_ledger_sha256=expected_target_ledger_sha256,
            expected_pre_commit_ledger_sha256=(None if repair_consumed_ledger else pre_commit_ledger_sha),
            expected_prior_witness=expected_prior_witness,
            create_backups=True,
            allow_healthy_target=allow_healthy_target,
        )

        if before_witness_write_hook is not None:
            before_witness_write_hook()

        # R19 H1/H2 + R18 H1 + R17 H1: Persist the EXACT bounded pending ledger (carrying the same verified
        # `pre_commit_ledger_sha256` pinned in `doc.last_consumed_recovery`) on the independent anchor volume
        # BEFORE publishing the recovery witness!
        committed_ledger_sha = doc["last_consumed_recovery"]["committed_ledger_sha256"]
        pending_doc = {
            "host_key": self.expected_host_key,
            "nonce": consumed_nonce,
            "epoch": expected_epoch,
            "store_generation": state.store_generation,
            "store_sha256": state.store_sha256,
            "pre_commit_ledger_sha256": pre_commit_ledger_sha,
            "committed_ledger_sha256": committed_ledger_sha,
            "ledger_entries": list(ledger_entries),
        }
        self._write_witness_doc(pending_doc, target=self.pending_ledger_path)

        # R8 H1: Persist durable point-of-no-return transaction record BEFORE publishing the new witness
        # so an initially absent anchor CANNOT be replayed if power cuts between witness write and ledger write!
        if reestablish:
            tx_doc = {
                "host_key": self.expected_host_key,
                "nonce": consumed_nonce,
                "epoch": expected_epoch,
                "target_anchor_sha256": cur_target_sha,
                "store_generation": state.store_generation,
                "store_sha256": state.store_sha256,
                "recovery_action_sha256": recovery_action_sha256,
            }
            self._write_witness_doc(tx_doc, target=self.reestablish_tx_path)

        self._write_witness_doc(doc)

        if between_witness_and_ledger_hook is not None:
            between_witness_and_ledger_hook()

        # R19 H1 + R17 M1: Use the SAME guarded destination-checked finalizer on first delivery as on redelivery
        # so a foreign, unreadable, or concurrently changed destination ledger is NEVER overwritten!
        self._finalize_verified_pending_ledger(
            doc,
            {
                "entries": list(ledger_entries),
                "pre_commit_ledger_sha256": pre_commit_ledger_sha,
            },
            allow_missing_destination=False,
        )

        if between_ledger_and_final_witness_hook is not None:
            between_ledger_and_final_witness_hook()

        # R17 M2 + R16 M1: Use the SAME identity-checked finalizer on first delivery as on redelivery so a
        # disappearing or concurrently replaced witness is NEVER recreated or overwritten, and sidecars survive refusal!
        self.mark_consumed_ledger_established(
            mark_recovery_finalized=True,
            expected_recovery_nonce=consumed_nonce,
            expected_recovery_epoch=expected_epoch,
            expected_store_generation=state.store_generation,
            expected_store_sha256=state.store_sha256,
        )

        if after_witness_write_hook is not None:
            after_witness_write_hook()

        self._retire_pending_ledger(ignore_errors=True)
        if reestablish:
            self._retire_reestablish_sidecars(ignore_errors=True)
        return new_epoch, preserved_anchor_path, preserved_ledger_path


def _validate_anchor_witness_size_budget(
    cfg: DeviceConfig,
    *,
    owners: Sequence[str],
    anchor: Any | None = None,
    existing_witness: dict[str, Any] | None = None,
) -> None:
    """Preflight worst-case serialized `_StrictFileRollbackAnchor` witness size BEFORE reservation/activation (R12 M2 + R7 H3 + R6 M4).

    Newly admitted owner sets MUST fit the full historical 64+64 superseded-nonce repair budget.
    Already-enrolled devices keeping their existing `pinned_owners` retain their original 16+16 migration
    budget (with exact repair documents separately size-checked before mutation).
    """
    # R6 M4: Only enforce file-anchor 65,536-byte witness cap when the selected backend is file-backed!
    if anchor is not None and not isinstance(anchor, _StrictFileRollbackAnchor):
        return
    sorted_owners = sorted(set(owners))
    unchanged_existing = (
        isinstance(existing_witness, dict)
        and isinstance(existing_witness.get("pinned_owners"), list)
        and bool(existing_witness["pinned_owners"])
        and sorted(set(existing_witness["pinned_owners"])) == sorted_owners
    )
    history_budget = MAX_WITNESS_SUPERSEDED_NONCES if unchanged_existing else LEGACY_MAX_WITNESS_SUPERSEDED_NONCES
    worst_case_hwm = {
        "schema_version": 1,
        "root_version": _AE.MAX_SAFE_INT,
        "root_sha256": "f" * 64,
        "timestamp_version": _AE.MAX_SAFE_INT,
        "timestamp_sha256": "f" * 64,
        "snapshot_version": _AE.MAX_SAFE_INT,
        "snapshot_sha256": "f" * 64,
        "targets_version": _AE.MAX_SAFE_INT,
        "targets_sha256": "f" * 64,
    }
    worst_case_lcr: dict[str, Any] = {
        "nonce": "f" * 128,
        "epoch": _AE.MAX_SAFE_INT,
        "reestablish": True,
        "baseline_sha256": "sha256:" + "f" * 64,
        "hwm_sha256": "sha256:" + "f" * 64,
        "recovery_owners_sha256": "sha256:" + "f" * 64,
        "recovery_action_sha256": "sha256:" + "f" * 64,
        "repair_consumed_ledger": True,
        "target_ledger_sha256": "sha256:" + "f" * 64,
        "store_preserved": True,
        "recovered_at": "2099-12-31T23:59:59Z",
        "superseded_nonces": ["f" * 128] * history_budget,
        "signer": "ed25519:" + "f" * 64,
    }
    worst_case_doc: dict[str, Any] = {
        "store_generation": _AE.MAX_SAFE_INT,
        "store_sha256": "f" * 64,
        "host_key": cfg.host_key,
        "enrolled": True,
        "provisioning_pending": False,
        "pinned_baseline_sha256": "sha256:" + "f" * 64,
        "pinned_owners": sorted_owners,
        "pinned_hwm": worst_case_hwm,
        "recovery_epoch": _AE.MAX_SAFE_INT,
        "recovery_challenge": {
            "epoch": _AE.MAX_SAFE_INT,
            "nonce": "f" * 128,
            "baseline_sha256": "sha256:" + "f" * 64,
            "hwm_sha256": "sha256:" + "f" * 64,
            "recovery_owners_sha256": "sha256:" + "f" * 64,
            "repair_consumed_ledger": True,
            "target_ledger_sha256": "sha256:" + "f" * 64,
            "preserve_store": True,
            "expected_store_generation": _AE.MAX_SAFE_INT,
            "expected_store_sha256": "f" * 64,
            "superseded_nonces": ["f" * 128] * history_budget,
            "issued_at": "2099-12-31T23:59:59Z",
        },
        "last_consumed_recovery_nonce": "f" * 128,
        "last_consumed_recovery": worst_case_lcr,
    }
    # R15 M3: Charge the new R14/R15/R16 fields ONLY to newly admitted owner sets; preserve the exact R10/R13
    # 781-key grandfathered worst-case budget for already-enrolled unchanged owners (exact writes are still size-checked)!
    if not unchanged_existing:
        worst_case_doc["consumed_ledger_established"] = True
        worst_case_doc["pinned_store_dir_sha256"] = "sha256:" + "f" * 64
        worst_case_doc["pinned_state_instance_sha256"] = "sha256:" + "f" * 64
        worst_case_doc["recovery_challenge"]["target_store_dir_sha256"] = "sha256:" + "f" * 64
        worst_case_doc["recovery_challenge"]["target_state_instance_sha256"] = "sha256:" + "f" * 64
        worst_case_doc["recovery_challenge"]["migrate_authority_pin"] = True
        worst_case_lcr["ledger_finalized"] = False
        worst_case_lcr["pre_commit_ledger_sha256"] = "sha256:" + "f" * 64
        worst_case_lcr["committed_ledger_sha256"] = "sha256:" + "f" * 64
        worst_case_lcr["target_store_dir_sha256"] = "sha256:" + "f" * 64
        worst_case_lcr["target_state_instance_sha256"] = "sha256:" + "f" * 64
        worst_case_lcr["migrate_authority_pin"] = True
    raw = _AE.jcs_dumps(worst_case_doc)
    if len(raw) > _AE.MAX_ANCHOR_FILE_BYTES:
        raise DeviceValidateError(
            f"REFUSED: owner set ({len(sorted_owners)} keys) would cause rollback anchor witness ({len(raw)} bytes) "
            f"to exceed {_AE.MAX_ANCHOR_FILE_BYTES}-byte cap",
            code="anchor_size_cap_exceeded",
        )


DEFAULT_ANCHOR_LOCATOR_FILE = Path("/etc/tendcf/rollback-anchor.path")


def _read_anchor_locator_file(
    locator_path: Path,
    *,
    host_key: str,
    must_exist: bool = False,
) -> Path | None:
    """Read an independent, state-volume-external rollback anchor locator file (R5 H3 + L1)."""
    if not locator_path.is_absolute():
        raise DeviceValidateError(
            "REFUSED: TENDCF_ANCHOR_LOCATOR_FILE must be an absolute path",
            code="rollback_anchor_invalid",
        )
    if not os.path.lexists(os.fspath(locator_path)):
        if must_exist:
            raise DeviceValidateError(
                f"REFUSED: configured anchor locator file is missing/unavailable: {locator_path}",
                code="rollback_anchor_unavailable",
            )
        return None
    pfd = _open_dir_walk_fd(
        locator_path.parent,
        label="anchor locator dir",
        require_owned=False,
        check_privileged_ancestors=True,
        allow_final_symlink=False,
    )
    try:
        rflags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0)
        try:
            fd = os.open(locator_path.name, rflags, dir_fd=pfd)
        except FileNotFoundError:
            if must_exist:
                raise DeviceValidateError(
                    f"REFUSED: configured anchor locator file is missing/unavailable: {locator_path}",
                    code="rollback_anchor_unavailable",
                )
            return None
        except OSError as exc:
            raise DeviceValidateError(f"REFUSED: cannot open anchor locator {locator_path}: {exc}", code="rollback_anchor_invalid") from exc
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise DeviceValidateError(f"REFUSED: anchor locator {locator_path} is not a regular file", code="rollback_anchor_invalid")
            euid = os.geteuid()
            if st.st_uid not in (0, euid) or (st.st_mode & 0o022):
                raise DeviceValidateError(
                    f"REFUSED: anchor locator {locator_path} has unsafe uid/mode (uid={st.st_uid}, mode=0o{stat.S_IMODE(st.st_mode):o})",
                    code="rollback_anchor_invalid",
                )
            raw = os.read(fd, 4097)
            if len(raw) > 4096:
                raise DeviceValidateError(f"REFUSED: anchor locator {locator_path} exceeds 4096 bytes", code="rollback_anchor_invalid")
        finally:
            os.close(fd)
    finally:
        os.close(pfd)
    # R5 L1: Catch invalid UTF-8 cleanly as rollback_anchor_invalid instead of internal_error!
    try:
        text = raw.decode("utf-8", errors="strict").strip()
    except UnicodeDecodeError as exc:
        raise DeviceValidateError(
            f"REFUSED: anchor locator {locator_path} contains invalid UTF-8: {exc}",
            code="rollback_anchor_invalid",
        ) from exc
    if not text:
        raise DeviceValidateError(f"REFUSED: anchor locator {locator_path} is empty", code="rollback_anchor_invalid")
    if text.startswith("{"):
        try:
            mapping = json.loads(text)
        except json.JSONDecodeError as exc:
            raise DeviceValidateError(f"REFUSED: invalid JSON in anchor locator {locator_path}: {exc}", code="rollback_anchor_invalid") from exc
        if not isinstance(mapping, dict):
            raise DeviceValidateError(f"REFUSED: anchor locator {locator_path} JSON must be an object", code="rollback_anchor_invalid")
        entry = mapping.get(host_key)
        if entry is None:
            return None
        if not isinstance(entry, str) or not os.path.isabs(entry) or "\x00" in entry:
            raise DeviceValidateError(f"REFUSED: invalid anchor path for host in {locator_path}", code="rollback_anchor_invalid")
        return Path(entry)
    if not os.path.isabs(text) or "\x00" in text or "\n" in text:
        raise DeviceValidateError(f"REFUSED: anchor locator {locator_path} must contain a single absolute path", code="rollback_anchor_invalid")
    return Path(text)


def _discover_pinned_anchor_paths(abs_state: Path, cfg: DeviceConfig) -> list[tuple[str, Path]]:
    """Collect ALL state-volume-external pinned anchor locators (`TENDCF_ROLLBACK_ANCHOR`, `TENDCF_ANCHOR_LOCATOR_FILE`, AND `/etc/tendcf/rollback-anchor.path`; R5 H3)."""
    out: list[tuple[str, Path]] = []
    env_anc = os.environ.get("TENDCF_ROLLBACK_ANCHOR")
    if env_anc:
        if not os.path.isabs(env_anc) or "\x00" in env_anc:
            raise DeviceValidateError(
                "REFUSED: TENDCF_ROLLBACK_ANCHOR must be an absolute path",
                code="rollback_anchor_invalid",
            )
        out.append(("TENDCF_ROLLBACK_ANCHOR", Path(env_anc)))
    loc_env = os.environ.get("TENDCF_ANCHOR_LOCATOR_FILE")
    loc_candidates: list[tuple[Path, bool]] = []
    if loc_env is not None and loc_env != "":
        loc_candidates.append((Path(loc_env), True))
    # R5 H3: ALWAYS inspect DEFAULT_ANCHOR_LOCATOR_FILE if present (never silently replaced by env var!).
    if os.path.lexists(os.fspath(DEFAULT_ANCHOR_LOCATOR_FILE)):
        if not loc_candidates or _normalize_anchor_cmp_path(DEFAULT_ANCHOR_LOCATOR_FILE) != _normalize_anchor_cmp_path(loc_candidates[0][0]):
            loc_candidates.append((DEFAULT_ANCHOR_LOCATOR_FILE, False))
    for loc_file, must_exist in loc_candidates:
        if loc_file == abs_state or loc_file.is_relative_to(abs_state):
            raise DeviceValidateError(
                "REFUSED: anchor locator file must live strictly outside state_dir",
                code="rollback_anchor_invalid",
            )
        found = _read_anchor_locator_file(loc_file, host_key=cfg.host_key, must_exist=must_exist)
        if found is not None:
            out.append((f"locator:{loc_file}", found))
    return out


def _normalize_anchor_cmp_path(p: Path) -> str:
    parent = p.parent
    real_parent = Path(os.path.realpath(os.fspath(parent))) if parent.exists() else parent.resolve(strict=False)
    return os.fspath(real_parent / p.name)


def _resolve_rollback_anchor(
    abs_state: Path,
    cfg: DeviceConfig,
    *,
    rollback_anchor: Any | None = None,
    rollback_anchor_path: Path | None = None,
    allow_same_fs_anchor: bool = False,
    create_parent: bool = False,
) -> Any:
    """Resolve an independent monotonic RollbackAnchor strictly outside `<state_dir>` with unified conflict refusal (R5 H1 + H3 + M1)."""
    pinned_sources: list[tuple[str, Path]] = _discover_pinned_anchor_paths(abs_state, cfg)
    if cfg.rollback_anchor_path is not None:
        pinned_sources.append(("device-config", Path(cfg.rollback_anchor_path)))
    if rollback_anchor_path is not None:
        pinned_sources.append(("argument", rollback_anchor_path))

    if rollback_anchor is not None:
        is_known_anchor = isinstance(rollback_anchor, _AE.RollbackAnchor) or (
            callable(getattr(rollback_anchor, "read", None)) and callable(getattr(rollback_anchor, "write", None))
        )
        if not is_known_anchor:
            raise DeviceValidateError(
                "REFUSED: rollback_anchor must implement approval_enforce.RollbackAnchor",
                code="usage_error",
                exit_code=EXIT_USAGE,
            )
        is_file_anchor = (
            isinstance(rollback_anchor, (_AE.FileRollbackAnchor, _StrictFileRollbackAnchor))
            or any(cls.__name__ == "FileRollbackAnchor" for cls in type(rollback_anchor).__mro__)
            or isinstance(getattr(rollback_anchor, "path", None), (str, os.PathLike))
        )
        if is_file_anchor:
            inj_path = Path(rollback_anchor.path)
            # R5 M1: Compare injected file anchor against ALL configured/pinned sources INCLUDING device-config!
            inj_norm = _normalize_anchor_cmp_path(inj_path)
            for src_name, sp in pinned_sources:
                if _normalize_anchor_cmp_path(sp) != inj_norm:
                    raise DeviceValidateError(
                        f"REFUSED: injected rollback anchor conflicts with pinned {src_name} ({sp})",
                        code="rollback_anchor_conflict",
                    )
            resolved = _validate_anchor_path_and_parent_nonmutating(
                abs_state,
                inj_path,
                allow_same_fs_anchor=allow_same_fs_anchor,
                create_leaf_dir=create_parent,
            )
            return _StrictFileRollbackAnchor(
                resolved,
                expected_host_key=cfg.host_key,
                store_dir=_approval_paths(abs_state)[1],
                state_dir=abs_state,
            )
        # R5 M1: Non-file (hardware) backend MUST NOT coexist with conflicting file-based pins!
        if pinned_sources:
            src_name, sp = pinned_sources[0]
            raise DeviceValidateError(
                f"REFUSED: non-file rollback anchor backend conflicts with configured file pin {src_name} ({sp})",
                code="rollback_anchor_conflict",
            )
        return rollback_anchor

    if not pinned_sources:
        raise DeviceValidateError(
            "REFUSED: Step 9 consent enforcement requires an independent rollback anchor outside state_dir "
            "(configure `init --rollback-anchor PATH` or `configure-consent --rollback-anchor PATH`, "
            "pin `TENDCF_ROLLBACK_ANCHOR` / `/etc/tendcf/rollback-anchor.path`, or supply a hardware RollbackAnchor)",
            code="rollback_anchor_unavailable",
        )

    # R4 H1 + R5 H3: Refuse ANY disagreement between ALL configured/pinned/argument anchor locators!
    first_src, first_path = pinned_sources[0]
    first_norm = _normalize_anchor_cmp_path(first_path)
    for src_name, sp in pinned_sources[1:]:
        if _normalize_anchor_cmp_path(sp) != first_norm:
            raise DeviceValidateError(
                f"REFUSED: rollback anchor locator conflict between {first_src} ({first_path}) and {src_name} ({sp})",
                code="rollback_anchor_conflict",
            )

    resolved = _validate_anchor_path_and_parent_nonmutating(
        abs_state,
        first_path,
        allow_same_fs_anchor=allow_same_fs_anchor,
        create_leaf_dir=create_parent,
    )
    return _StrictFileRollbackAnchor(
        resolved,
        expected_host_key=cfg.host_key,
        store_dir=_approval_paths(abs_state)[1],
        state_dir=abs_state,
    )


def _inspect_independent_witness_state(
    abs_state: Path,
    cfg: DeviceConfig,
    *,
    rollback_anchor: Any | None = None,
    rollback_anchor_path: Path | None = None,
    allow_same_fs_anchor: bool = False,
) -> str:
    """Read the independent rollback anchor ONCE and classify it as `'absent'`, `'pending'`, or `'enrolled'` (R8 H3).

    Enforces external-pin (`TENDCF_ROLLBACK_ANCHOR` or system locator file) fail-closed requirements
    on that single validated snapshot so callers never make conflicting double reads.
    """
    pinned_external = _discover_pinned_anchor_paths(abs_state, cfg)
    if rollback_anchor is None and rollback_anchor_path is None and cfg.rollback_anchor_path is None and not pinned_external:
        return "absent"
    anchor = _resolve_rollback_anchor(
        abs_state,
        cfg,
        rollback_anchor=rollback_anchor,
        rollback_anchor_path=rollback_anchor_path,
        allow_same_fs_anchor=allow_same_fs_anchor,
        create_parent=False,
    )
    try:
        if isinstance(anchor, _StrictFileRollbackAnchor):
            w = anchor.read_witness()
            if not isinstance(w, dict):
                if pinned_external:
                    raise DeviceValidateError(
                        f"REFUSED: externally pinned rollback anchor {anchor.path} is unavailable/missing; "
                        "run `configure-consent` on a new host to authorize initial provisioning or `recover --reestablish-anchor` for recovery",
                        code="rollback_anchor_unavailable",
                    )
                return "absent"
            if w.get("enrolled") is True or w.get("store_generation") is not None:
                return "enrolled"
            if w.get("provisioning_pending") is True:
                return "pending"
            if pinned_external:
                raise DeviceValidateError(
                    f"REFUSED: externally pinned rollback anchor {anchor.path} lacks valid enrollment or provisioning witness",
                    code="rollback_anchor_unavailable",
                )
            return "absent"
        return "enrolled" if anchor.read() is not None else "absent"
    except _AE.EnforcementError as exc:
        raise _map_enforcement_error(exc) from exc


def _check_independent_enrollment_witness(
    abs_state: Path,
    cfg: DeviceConfig,
    *,
    rollback_anchor: Any | None = None,
    rollback_anchor_path: Path | None = None,
    allow_same_fs_anchor: bool = False,
    allow_provisioning_pending: bool = False,
) -> bool:
    """Return True iff an independent rollback anchor witnesses committed Step 9 enrollment (or pending when disallowed; R8 H3)."""
    state = _inspect_independent_witness_state(
        abs_state,
        cfg,
        rollback_anchor=rollback_anchor,
        rollback_anchor_path=rollback_anchor_path,
        allow_same_fs_anchor=allow_same_fs_anchor,
    )
    if state == "enrolled":
        return True
    if state == "pending":
        return not allow_provisioning_pending
    return False


def _extract_owners_for_authority_pin(
    cfg: DeviceConfig,
    baseline_goal: dict[str, Any] | None,
) -> list[str]:
    """Return sorted authoritative owner keys for pinning in the independent rollback anchor (R4 H2)."""
    if baseline_goal is not None:
        roles = _extract_baseline_roles_or_empty(baseline_goal, cfg.host_key)
        owners = sorted(k for k, r in roles.items() if r == "owner")
        if owners:
            return owners
    return sorted(set(cfg.bootstrap_owner_keys))


def _try_resume_interrupted_initial_provisioning(
    abs_state: Path,
    cfg: DeviceConfig,
    *,
    store_dir: Path,
    approval_root: Path,
    anchor: _StrictFileRollbackAnchor,
    witness: dict[str, Any],
    baseline_goal: dict[str, Any] | None,
    current_hwm: Any | None,
    now: datetime.datetime | None,
    max_store_bytes: int,
) -> Any:
    """Resume first provisioning interrupted after `replay-store.v0.json` fsync and before anchor commit (R7 H1 + M1 + M2).

    - Enforces EXACT immutable equality of owners, baseline (including explicit `None`), and full HWM (including `None`).
    - Reads any existing v0 leaf via pinned-dir nonblocking private regular-file reader (never blocks on a FIFO or accepts unsafe modes).
    - Reconstructs canonical empty generation-0 state from verified intent; reuses existing bytes ONLY on byte-for-byte JCS identity.
    """
    expected_base_sha = _AE.canonical_sha256(baseline_goal) if baseline_goal is not None else None
    live_owners = _extract_owners_for_authority_pin(cfg, baseline_goal)
    live_hwm_dict = current_hwm.to_dict() if current_hwm is not None else None

    pinned_base = witness.get("pinned_baseline_sha256")
    pinned_owners = list(witness.get("pinned_owners") or [])
    pinned_hwm = witness.get("pinned_hwm")
    pinned_sdir = witness.get("pinned_store_dir_sha256")
    pinned_inst = witness.get("pinned_state_instance_sha256")
    live_sdir = anchor._store_dir_sha256()
    try:
        live_inst_cands = anchor._state_instance_sha256_candidates_strict()
    except _AE.EnforcementError as exc:
        raise _map_enforcement_error(exc) from exc
    sdir_mismatch = (
        isinstance(pinned_sdir, str)
        and live_sdir is not None
        and not hmac.compare_digest(pinned_sdir, live_sdir)
    )
    inst_mismatch = (
        isinstance(pinned_inst, str)
        and not any(hmac.compare_digest(pinned_inst, c) for c in live_inst_cands)
    )
    if pinned_base != expected_base_sha or pinned_owners != live_owners or pinned_hwm != live_hwm_dict or sdir_mismatch or inst_mismatch:
        raise DeviceValidateError(
            "REFUSED: live device state disagrees with immutable independent provisioning intent (owners, baseline, HWM, or store authority)",
            code="provisioning_intent_mismatch",
        )
    if pinned_inst is None and not live_inst_cands:
        _write_state_authority_instance_id(abs_state, cfg.host_key, secrets.token_hex(32))
    _validate_anchor_witness_size_budget(cfg, owners=pinned_owners, anchor=anchor, existing_witness=witness)
    anchor.set_authority_pin(
        baseline_sha256=pinned_base,
        owners=pinned_owners,
        hwm=pinned_hwm,
        update_hwm=True,
    )
    store = _AE.ReplayStore(
        store_dir,
        cfg.host_key,
        anchor=anchor,
        require_private=True,
        max_store_bytes=max_store_bytes,
    )
    expected_initial = _AE._fresh_store_state(
        cfg.host_key,
        store_generation=0,
        applied_baseline_goal=baseline_goal,
        applied_hwm=pinned_hwm,
    )
    expected_raw = _AE.jcs_dumps(expected_initial)
    if len(expected_raw) > max_store_bytes:
        raise DeviceValidateError("REFUSED: initial replay store exceeds size cap", code="store_size_cap_exceeded")

    with store.locked():
        # Double-check anchor did not commit concurrently while waiting for lock.
        if anchor.read() is not None:
            return store
        vfiles = store._list_version_files()
        # Only resume when there are zero committed generations and at most an uncommitted v0 file!
        v0_path = store.version_path(0)
        if any(vf.name != v0_path.name for vf in vfiles):
            raise DeviceValidateError(
                "REFUSED: unexpected higher-generation replay store files during pending initial provisioning",
                code="store_corrupt",
            )
        # R7 M2: Inspect v0 strictly via pinned-dir nonblocking private regular-file reader!
        reusable_v0_raw: bytes | None = None
        sfd = _open_owned_dir_fd(store_dir, label="approval replay-store", require_private=True)
        try:
            v0_exists = True
            try:
                raw_v0 = _AE._read_regular_file_at(
                    sfd,
                    v0_path.name,
                    max_bytes=max_store_bytes,
                    label="uncommitted replay-store.v0.json",
                    require_owned=True,
                    require_private=True,
                )
            except FileNotFoundError:
                v0_exists = False
                raw_v0 = b""
            except (_AE.StoreRollbackError, OSError) as exc:
                # Non-regular (e.g. FIFO/symlink), foreign-owned, or unsafe-mode leaf -> fail closed promptly!
                raise DeviceValidateError(
                    f"REFUSED: unsafe or unreadable uncommitted v0 replay store entry: {exc}",
                    code="store_corrupt",
                ) from exc
        finally:
            os.close(sfd)

        # R7 M1: Reuse existing v0 bytes ONLY on exact byte-for-byte canonical match with ALL initial fields!
        if v0_exists and hmac.compare_digest(raw_v0, expected_raw):
            reusable_v0_raw = raw_v0

        if reusable_v0_raw is not None:
            digest = hashlib.sha256(reusable_v0_raw).hexdigest()
            anchor.write(_AE.AnchorState(store_generation=0, store_sha256=digest))
        else:
            # Reconstruct canonical v0 atomically from verified immutable intent and commit to anchor!
            _AE._atomic_write_file(v0_path, expected_raw)
            digest = hashlib.sha256(expected_raw).hexdigest()
            anchor.write(_AE.AnchorState(store_generation=0, store_sha256=digest))
        os.chmod(os.fspath(store_dir), 0o700)
        _fsync_dir_strict(store_dir)
        _fsync_dir_strict(approval_root)
    _write_consent_enrolled_marker(
        abs_state,
        cfg,
        now=now or datetime.datetime.now(datetime.timezone.utc),
    )
    return store


def _open_approval_store(
    abs_state: Path,
    cfg: DeviceConfig,
    *,
    create_if_missing: bool = False,
    resume_provisioning: bool = False,
    baseline_goal: dict[str, Any] | None = None,
    current_hwm: Any | None = None,
    rollback_anchor: Any | None = None,
    rollback_anchor_path: Path | None = None,
    allow_same_fs_anchor: bool = False,
    now: datetime.datetime | None = None,
    read_only: bool = False,
    nonblocking: bool = False,
    max_store_bytes: int = _AE.MAX_STORE_FILE_BYTES,
    before_anchor_hook: Any | None = None,
) -> Any:
    """Open (or explicitly provision/resume) the rollback-protected ReplayStore under `<state_dir>/approval` (R6 H1 + H3 + H4 + M4)."""
    approval_root, store_dir = _approval_paths(abs_state)
    enrolled_marker = _verify_consent_enrolled_marker(abs_state, cfg)
    enrolled = enrolled_marker is not None
    pinned_external = _discover_pinned_anchor_paths(abs_state, cfg)

    anchor = _resolve_rollback_anchor(
        abs_state,
        cfg,
        rollback_anchor=rollback_anchor,
        rollback_anchor_path=rollback_anchor_path,
        allow_same_fs_anchor=allow_same_fs_anchor,
        create_parent=(create_if_missing and not enrolled and not read_only and not pinned_external),
    )

    # R25 H2 + R24 H1: Open ONE state-lock-matched `st_parent_dfd` and retain it through BOTH directory-absence
    # observation AND any `record_directory_loss_void(..., state_dfd=st_parent_dfd)` decision!
    # NEVER use `os.path.lexists(store_dir)`, which turns transient `EIO`/`EACCES` into False.
    store_dir_exists = False
    has_version_files = False
    try:
        if read_only:
            st_parent_dfd = _open_owned_dir_fd(abs_state, label="state_dir", require_private=True)
        else:
            st_parent_dfd, _st_parent_stat = _open_state_dir_matching_lock(abs_state)
    except DeviceValidateError as exc:
        cause = exc.__cause__
        if isinstance(cause, OSError) and cause.errno is not None and cause.errno not in (errno.ELOOP, errno.EISDIR, errno.ENOTDIR):
            raise DeviceValidateError(f"REFUSED: state_dir unreadable while inspecting approval store: {exc}", code="store_unreadable") from exc
        raise
    try:
      approval_dir_exists = False
      try:
          st_app_l = os.lstat("approval", dir_fd=st_parent_dfd)
          if stat.S_ISLNK(st_app_l.st_mode) or not stat.S_ISDIR(st_app_l.st_mode):
              raise DeviceValidateError("REFUSED: approval path is not a directory", code="integrity_error")
          approval_dir_exists = True
      except FileNotFoundError:
          approval_dir_exists = False
      except OSError as exc:
          if exc.errno is not None and exc.errno not in (errno.ELOOP, errno.EISDIR, errno.ENOTDIR):
              raise DeviceValidateError(
                  f"REFUSED: inconclusive lookup of approval directory ({exc}); refusing to treat as store loss",
                  code="store_unreadable",
              ) from exc
          raise DeviceValidateError(f"REFUSED: unsafe approval directory metadata: {exc}", code="integrity_error") from exc
      if approval_dir_exists:
          try:
              app_dfd = _open_owned_subdir_at(
                  st_parent_dfd, "approval", label="approval", require_private=True, create_if_missing=False
              )
          except DeviceValidateError as exc:
              cause = exc.__cause__
              if isinstance(cause, OSError) and cause.errno is not None and cause.errno not in (errno.ELOOP, errno.EISDIR, errno.ENOTDIR):
                  raise DeviceValidateError(
                      f"REFUSED: inconclusive open of approval directory ({exc}); refusing to treat as store loss",
                      code="store_unreadable",
                  ) from exc
              raise
          try:
              try:
                  st_rs_l = os.lstat("replay-store", dir_fd=app_dfd)
                  if stat.S_ISLNK(st_rs_l.st_mode) or not stat.S_ISDIR(st_rs_l.st_mode):
                      raise DeviceValidateError("REFUSED: approval replay-store path is not a directory", code="integrity_error")
                  store_dir_exists = True
              except FileNotFoundError:
                  store_dir_exists = False
              except OSError as exc:
                  if exc.errno is not None and exc.errno not in (errno.ELOOP, errno.EISDIR, errno.ENOTDIR):
                      raise DeviceValidateError(
                          f"REFUSED: inconclusive lookup of approval replay-store directory ({exc}); refusing to treat as store loss",
                          code="store_unreadable",
                      ) from exc
                  raise DeviceValidateError(f"REFUSED: unsafe approval replay-store metadata: {exc}", code="integrity_error") from exc
              if store_dir_exists:
                  try:
                      sfd = _open_owned_subdir_at(
                          app_dfd,
                          "replay-store",
                          label="approval replay-store",
                          require_private=True,
                          create_if_missing=False,
                      )
                  except DeviceValidateError as exc:
                      cause = exc.__cause__
                      if isinstance(cause, OSError) and cause.errno is not None and cause.errno not in (errno.ELOOP, errno.EISDIR, errno.ENOTDIR):
                          raise DeviceValidateError(
                              f"REFUSED: inconclusive open of approval replay-store directory ({exc}); refusing to treat as store loss",
                              code="store_unreadable",
                          ) from exc
                      raise
                  try:
                      try:
                          for name in os.listdir(sfd):
                              if _AE.STORE_VERSION_FILE_RE.match(name):
                                  has_version_files = True
                                  break
                      except OSError as exc:
                          raise DeviceValidateError(
                              f"REFUSED: inconclusive listing of approval replay-store ({exc}); refusing to treat as store loss",
                              code="store_unreadable",
                          ) from exc
                  finally:
                      os.close(sfd)
          finally:
              os.close(app_dfd)

      witness: dict[str, Any] | None = None
      try:
          if isinstance(anchor, _StrictFileRollbackAnchor):
              witness = anchor.read_witness()
          anchor_state = anchor.read()
      except _AE.EnforcementError as exc:
          raise _map_enforcement_error(exc) from exc

      # R6 H4: Detect interrupted first provisioning (provisioning_pending=True, store_generation=None, not enrolled)
      # BEFORE any load_verified_unlocked() call could void the store!
      provisioning_pending = (
          isinstance(anchor, _StrictFileRollbackAnchor)
          and isinstance(witness, dict)
          and witness.get("provisioning_pending") is True
          and witness.get("store_generation") is None
          and witness.get("enrolled") is not True
      )

      independent_enrolled = anchor_state is not None or (
          isinstance(witness, dict) and witness.get("enrolled") is True
      )

      if has_version_files and anchor_state is None and provisioning_pending and not enrolled:
          if read_only or not (create_if_missing or resume_provisioning):
              raise DeviceValidateError(
                  "REFUSED: Step 9 initial provisioning was interrupted before anchor commit; "
                  "retry `propose` or `enroll-nonce` to complete provisioning",
                  code="approval_provisioning_incomplete",
              )
          try:
              return _try_resume_interrupted_initial_provisioning(
                  abs_state,
                  cfg,
                  store_dir=store_dir,
                  approval_root=approval_root,
                  anchor=anchor,
                  witness=witness,
                  baseline_goal=baseline_goal,
                  current_hwm=current_hwm,
                  now=now,
                  max_store_bytes=max_store_bytes,
              )
          except _AE.EnforcementError as exc:
              raise _map_enforcement_error(exc) from exc

      if (enrolled or independent_enrolled) and not has_version_files:
          if anchor_state is not None:
              if not read_only:
                  # R25 H2 + M1: If directory is absent OR an interrupted recovery left an empty `replay-store/` dir
                  # while `directory_loss_void: True` is active, handle idempotently through `record_directory_loss_void`
                  # using the exact pinned `st_parent_dfd` so an active recovery challenge is NEVER cancelled!
                  dir_loss_already = (
                      isinstance(anchor, _StrictFileRollbackAnchor)
                      and isinstance(witness, dict)
                      and witness.get("directory_loss_void") is True
                  )
                  if store_dir_exists and not dir_loss_already:
                      try:
                          st_obj = _AE.ReplayStore(
                              store_dir,
                              cfg.host_key,
                              anchor=anchor,
                              require_private=True,
                              max_store_bytes=max_store_bytes,
                          )
                          with st_obj.locked(nonblocking=nonblocking):
                              st_obj.load_verified_unlocked(allow_voided=False)
                      except _AE.EnforcementError as exc:
                          raise _map_enforcement_error(exc) from exc
                  elif isinstance(anchor, _StrictFileRollbackAnchor):
                      try:
                          recorded_void = anchor.record_directory_loss_void(
                              host_key=cfg.host_key,
                              state_dfd=st_parent_dfd,
                          )
                      except _AE.EnforcementError as exc:
                          raise _map_enforcement_error(exc) from exc
                      if recorded_void:
                          raise DeviceValidateError(
                              "REFUSED: Step 9 approval store directory missing while consent enrollment / rollback anchor exist; "
                              "all standing grants and nonces voided on shared rollback anchor — explicit owner recovery (`recover-nonce` + `recover`) required",
                              code="approval_store_lost",
                          )
                      raise DeviceValidateError(
                          "REFUSED: Step 9 approval store directory missing (local refusal only: state directory is not "
                          "the anchor's verified active authority; shared anchor was not voided — explicit owner resolution required)",
                          code="approval_store_lost",
                      )
              raise DeviceValidateError(
                  "REFUSED: Step 9 approval store files missing while consent enrollment / rollback anchor exist; "
                  "explicit owner recovery (`recover-nonce` + `recover`) required",
                  code="approval_store_lost",
              )
          raise DeviceValidateError(
              "REFUSED: Step 9 approval store and rollback anchor were lost after consent enrollment; "
              "explicit owner recovery (`recover-nonce` + `recover`) required",
              code="approval_store_lost",
          )
    finally:
        os.close(st_parent_dfd)

    if enrolled and anchor_state is None:
        raise DeviceValidateError(
            "REFUSED: rollback anchor missing after consent enrollment; explicit owner recovery (`recover-nonce` + `recover`) required",
            code="anchor_missing",
        )

    if not has_version_files and anchor_state is None:
        if not create_if_missing or read_only:
            raise DeviceValidateError(
                "REFUSED: approval replay store is not provisioned on this device",
                code="consent_required",
            )
        # R6 H3: When an external anchor pin is active, NEVER silently provision without positive
        # `provisioning_pending: true` authorization already persisted on the independent anchor!
        if pinned_external and isinstance(anchor, _StrictFileRollbackAnchor) and not provisioning_pending:
            raise DeviceValidateError(
                f"REFUSED: externally pinned rollback anchor {anchor.path} lacks provisioning authorization; "
                "run `configure-consent` on a new host or `recover --reestablish-anchor` on an enrolled host",
                code="rollback_anchor_unavailable",
            )
        _ensure_owned_private_dir(approval_root, mode=0o700, label="approval")
        _ensure_owned_private_dir(store_dir, mode=0o700, label="approval replay-store")
        hwm_dict = current_hwm.to_dict() if current_hwm is not None else None
        if isinstance(anchor, _StrictFileRollbackAnchor):
            init_owners = _extract_owners_for_authority_pin(cfg, baseline_goal)
            _validate_anchor_witness_size_budget(
                cfg,
                owners=init_owners,
                anchor=anchor,
                existing_witness=(witness if provisioning_pending else None),
            )
            init_base_sha = _AE.canonical_sha256(baseline_goal) if baseline_goal is not None else None
            # R6 H4: Durably persist host-bound provisioning intent on the independent anchor BEFORE
            # writing replay-store.v0.json so a power cut before anchor commit is cleanly resumable!
            try:
                anchor.begin_provisioning(
                    pinned_owners=init_owners,
                    pinned_baseline_sha256=init_base_sha,
                    pinned_hwm=hwm_dict,
                )
            except _AE.EnforcementError as exc:
                raise _map_enforcement_error(exc) from exc
            anchor.set_authority_pin(
                baseline_sha256=init_base_sha,
                owners=init_owners,
                hwm=hwm_dict,
                update_hwm=True,
            )
        try:
            store = _AE.ReplayStore.provision(
                store_dir,
                cfg.host_key,
                anchor=anchor,
                baseline_goal=baseline_goal,
                applied_hwm=hwm_dict,
                require_private=True,
                max_store_bytes=max_store_bytes,
                before_anchor_hook=before_anchor_hook,
            )
            os.chmod(os.fspath(store_dir), 0o700)
            _fsync_dir_strict(store_dir)
            _fsync_dir_strict(approval_root)
        except _AE.EnforcementError as exc:
            raise _map_enforcement_error(exc) from exc
        _write_consent_enrolled_marker(
            abs_state,
            cfg,
            now=now or datetime.datetime.now(datetime.timezone.utc),
        )
        return store

    if os.path.lexists(os.fspath(approval_root)):
        os.close(_open_owned_dir_fd(approval_root, label="approval", require_private=True))
    if store_dir_exists:
        os.close(_open_owned_dir_fd(store_dir, label="approval replay-store", require_private=True))
    try:
        store_obj = _AE.ReplayStore(
            store_dir,
            cfg.host_key,
            anchor=anchor,
            require_private=True,
            max_store_bytes=max_store_bytes,
        )
    except _AE.EnforcementError as exc:
        raise _map_enforcement_error(exc) from exc
    # R23 H4 + M1 + R22 H2: Enforce caller authority on EVERY non-readonly store open BEFORE any convergence (`run`) or write:
    # - Unpinned / partially pinned witness:
    #   * If witness has a partial pin (R21 `pinned_store_dir_sha256`) that contradicts this caller -> local refusal only (`anchor_authority_mismatch`).
    #   * Otherwise (matching R21 path or zero-pin R20): verify store first (so matching R21 loss durably voids `anc`, while zero-pin R20 refuses locally),
    #     then refuse intact stores with `anchor_authority_unpinned` until explicit owner-signed `--migrate-authority-pin` or full recovery.
    # - Fully pinned witness (R22/R23):
    #   * Refuse non-authoritative copies IMMEDIATELY (`anchor_authority_mismatch`, local refusal only) so a clone with an
    #     intact matching store cannot project or converge in `run`!
    if (
        not read_only
        and isinstance(anchor, _StrictFileRollbackAnchor)
        and isinstance(witness, dict)
        and (witness.get("enrolled") is True or witness.get("store_generation") is not None)
    ):
        if not anchor._is_witness_authority_pinned(witness):
            try:
                if anchor._has_any_authority_pin(witness) and not anchor._caller_matches_available_pins(witness, strict=True):
                    raise DeviceValidateError(
                        "REFUSED: local refusal only: rollback anchor is bound to a different active state directory; "
                        "shared anchor was not voided",
                        code="anchor_authority_mismatch",
                    )
            except _AE.EnforcementError as exc:
                raise _map_enforcement_error(exc) from exc
            try:
                with store_obj.locked(nonblocking=nonblocking):
                    store_obj.load_verified_unlocked(allow_voided=False)
            except _AE.EnforcementError as exc:
                raise _map_enforcement_error(exc) from exc
            raise DeviceValidateError(
                "REFUSED: enrolled rollback anchor lacks state-directory authority pin; run explicit owner-signed "
                "`recover-nonce --migrate-authority-pin` + `recover` (or full recovery if store is lost/voided) before resuming ordinary operations",
                code="anchor_authority_unpinned",
            )
        try:
            matches_auth = anchor._caller_matches_pinned_authority_strict(witness)
        except _AE.EnforcementError as exc:
            raise _map_enforcement_error(exc) from exc
        if not matches_auth:
            raise DeviceValidateError(
                "REFUSED: local refusal only: rollback anchor is bound to a different active state directory or volume instance; "
                "shared anchor was not voided",
                code="anchor_authority_mismatch",
            )
    return store_obj


def _check_approval_parity(
    store: Any,
    current_goal_doc: dict[str, Any] | None,
    *,
    current_hwm: Any | None = None,
    allow_pending: bool = False,
    read_only: bool = False,
) -> dict[str, Any]:
    """Verify ReplayStore integrity, pending-actuation state, baseline goal parity, and full HWM parity (R6 H1)."""
    try:
        if read_only:
            snap = store.inspect_readonly(allow_voided=False, require_private=True)
        else:
            snap = store.snapshot(allow_voided=False)
    except _AE.EnforcementError as exc:
        raise _map_enforcement_error(exc) from exc
    if not allow_pending and snap.get("pending_actuation") is not None:
        raise DeviceValidateError(
            "REFUSED: unreconciled pending_actuation exists; run `tendcf-validate reconcile` first",
            code="pending_actuation_unreconciled",
        )
    if snap.get("pending_actuation") is None:
        expected_sha = _AE.canonical_sha256(current_goal_doc) if current_goal_doc is not None else None
        stored_sha = snap.get("applied_baseline_sha256")
        if expected_sha != stored_sha:
            raise DeviceValidateError(
                f"REFUSED: approval store baseline ({stored_sha}) disagrees with verified current generation ({expected_sha})",
                code="approval_baseline_mismatch",
            )
        # R6 H1: Compare anchored full 9-field HWM commitment against live verified hwm.json!
        stored_hwm = snap.get("applied_hwm")
        if stored_hwm is not None and current_hwm is not None and not _hwm_matches_dict(current_hwm, stored_hwm):
            raise DeviceValidateError(
                "REFUSED: verified on-device HWM disagrees with anchored approval-store HWM commitment",
                code="approval_hwm_mismatch",
            )
    return snap


def _is_reserved_output_lock_name(name: str) -> bool:
    """Case-insensitive check for reserved output-lock sidecar filenames (protects macOS/CI-FS aliasing; R29 M1)."""
    return name.lower().endswith(_RESERVED_OUTPUT_LOCK_SUFFIX)


def _resolve_output_abs_path(
    path: Path | None,
    *,
    label: str,
    allow_reserved_lock_name: bool = False,
) -> Path | None:
    """Convert output path to absolute WITHOUT realpath-collapsing symlinks, reject reserved lock names (case-insensitively), and validate ancestors (R29 M1/M4 + R28 M4 + R4 H3/M2)."""
    if path is None:
        return None
    raw_str = os.fspath(path)
    if "\x00" in raw_str or not path.name or path.name in (".", ".."):
        raise DeviceValidateError(f"REFUSED: invalid {label} path", code="usage_error", exit_code=EXIT_USAGE)
    if not allow_reserved_lock_name and _is_reserved_output_lock_name(path.name):
        raise DeviceValidateError(
            f"REFUSED: {label} cannot target reserved output-lock filename {path.name!r}",
            code="usage_error",
            exit_code=EXIT_USAGE,
        )
    # R4 H3: Preserve every original component (NEVER call realpath before _open_dir_walk_fd)!
    abs_str = raw_str if raw_str.startswith("/") else (os.getcwd() + "/" + raw_str)
    abs_p = Path(abs_str)
    # Validate the original ancestor walk right now under the exact privileged ownership/symlink rules!
    pfd = _open_dir_walk_fd(
        abs_p.parent,
        label=f"{label} parent",
        require_owned=False,
        check_privileged_ancestors=True,
        allow_final_symlink=False,
    )
    os.close(pfd)
    return abs_p


def _is_valid_hwm_dict(doc: Any) -> bool:
    """Return True iff `doc` is a valid canonical 9-field HighWaterMarkState dict."""
    if not isinstance(doc, Mapping):
        return False
    req_keys = {
        "schema_version",
        "root_version",
        "root_sha256",
        "timestamp_version",
        "timestamp_sha256",
        "snapshot_version",
        "snapshot_sha256",
        "targets_version",
        "targets_sha256",
    }
    if set(doc) != req_keys:
        return False
    if not _AE._is_exact_int(doc.get("schema_version")) or doc["schema_version"] != 1:
        return False
    for vk in ("root_version", "timestamp_version", "snapshot_version", "targets_version"):
        v = doc.get(vk)
        if not _AE._is_exact_int(v) or v < 1 or v > _AE.MAX_SAFE_INT:
            return False
    for dk in ("root_sha256", "timestamp_sha256", "snapshot_sha256", "targets_sha256"):
        dv = doc.get(dk)
        if not isinstance(dv, str) or not _AE.RAW_SHA256_HEX_RE.match(dv):
            return False
    return True


def _hwm_matches_dict(hwm: Any | None, expected: Any) -> bool:
    """Compare COMPLETE canonical TUF HighWaterMarkState against expected dict (schema_version + all 8 role fields; R5 H5)."""
    if hwm is None or not isinstance(expected, Mapping):
        return False
    actual = hwm.to_dict()
    req_keys = {
        "schema_version",
        "root_version",
        "root_sha256",
        "timestamp_version",
        "timestamp_sha256",
        "snapshot_version",
        "snapshot_sha256",
        "targets_version",
        "targets_sha256",
    }
    if set(actual) != req_keys or set(expected) != req_keys:
        return False
    for vk in ("schema_version", "root_version", "timestamp_version", "snapshot_version", "targets_version"):
        if not _AE._is_exact_int(expected.get(vk)) or actual[vk] != expected[vk]:
            return False
    for dk in ("root_sha256", "timestamp_sha256", "snapshot_sha256", "targets_sha256"):
        ev = expected.get(dk)
        if not isinstance(ev, str) or not hmac.compare_digest(str(actual[dk]), ev):
            return False
    return True


def _build_device_tx(
    vc: _VerifiedRelease,
    *,
    kind: str,
    projection_out: Path | None,
    policy_symlink: Path | None,
    update_pinned_owners: bool = False,
) -> dict[str, Any]:
    """Build anchored `device_tx` payload embedded inside `pending_actuation` (R8 H2 + R5 H3/H5/H6/M2/M4/M6)."""
    abs_proj = _resolve_output_abs_path(projection_out, label="projection_out")
    abs_pol = _resolve_output_abs_path(policy_symlink, label="policy_symlink")
    prior_gen_name: str | None = None
    prior_targets_ver: int | None = None
    prior_targets_sha: str | None = None
    if vc.prior_meta is not None:
        prior_gen_name = f"{vc.prior_meta.release_version}-{vc.prior_meta.targets_sha256[:16]}"
        prior_targets_ver = vc.prior_meta.release_version
        prior_targets_sha = vc.prior_meta.targets_sha256
    return {
        "schema_version": 2,
        "kind": kind,
        "update_pinned_owners": bool(update_pinned_owners),
        "gen_name": vc.gen_name,
        "release_version": vc.rel_ver,
        "targets_sha256": vc.tgt_sha,
        "goal_sha256": vc.goal_sha,
        "policy_tar_sha256": vc.policy_sha,
        "projection_sha256": vc.proj_sha,
        "next_hwm": vc.verified.next_high_water_mark.to_dict(),
        "prior_hwm": vc.prev_hwm.to_dict() if vc.prev_hwm is not None else None,
        "prior_gen_name": prior_gen_name,
        "prior_targets_version": prior_targets_ver,
        "prior_targets_sha256": prior_targets_sha,
        "root_rotated": vc.root_rotated,
        "promised_projection_out": os.fspath(abs_proj) if abs_proj is not None else None,
        "promised_policy_symlink": os.fspath(abs_pol) if abs_pol is not None else None,
        "prior_projection_existed": (abs_proj is not None and os.path.lexists(os.fspath(abs_proj))),
        "prior_policy_symlink_existed": (abs_pol is not None and os.path.lexists(os.fspath(abs_pol))),
    }


def _clear_gen_entry_mount_safe(abs_state: Path, entry_name: str) -> None:
    """Remove a single directory entry under `<state_dir>/gen` strictly via mount-aware descriptor checks (R27 H4)."""
    if not entry_name or "/" in entry_name or entry_name in (".", ".."):
        return
    try:
        sfd, _ = _open_state_dir_matching_lock(abs_state)
    except (DeviceValidateError, OSError):
        return
    dflags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        state_st = os.fstat(sfd)
        require_mnt_id = sys.platform == "linux"
        state_mnt_id = _read_linux_fd_mount_id(sfd)
        if require_mnt_id and state_mnt_id is None:
            return
        try:
            gen_dfd = os.open("gen", dflags, dir_fd=sfd)
        except OSError:
            return
        try:
            st_g = os.fstat(gen_dfd)
            if not stat.S_ISDIR(st_g.st_mode) or st_g.st_uid != os.geteuid() or st_g.st_dev != state_st.st_dev:
                return
            gen_mnt_id = _read_linux_fd_mount_id(gen_dfd)
            if require_mnt_id:
                if gen_mnt_id is None or gen_mnt_id != state_mnt_id:
                    return
            elif state_mnt_id is not None and (gen_mnt_id is None or gen_mnt_id != state_mnt_id):
                return
            _rmtree_at_dfd(gen_dfd, entry_name, expected_dev=st_g.st_dev, expected_mnt_id=gen_mnt_id)
        finally:
            os.close(gen_dfd)
    finally:
        os.close(sfd)


def _clear_prepared_generations(abs_state: Path, *, actuation_id: str | None = None) -> None:
    """Remove `.prepared-*` staging directories strictly via the mount-aware descriptor implementation (R26 H3 + R25 H4)."""
    try:
        sfd, _ = _open_state_dir_matching_lock(abs_state)
    except (DeviceValidateError, OSError):
        return
    try:
        _clear_prepared_generations_at_dfd(sfd, actuation_id=actuation_id)
    finally:
        os.close(sfd)


def _extract_managed_domains(goal_doc: Mapping[str, Any]) -> tuple[list[str], list[str], list[str]]:
    """Classify domains into `(managed, deliberately_unmanaged, not_yet_migrated)` (M5)."""
    domains = goal_doc.get("domains", {})
    managed: list[str] = []
    deliberately_unmanaged: list[str] = []
    not_migrated: list[str] = []
    if isinstance(domains, Mapping):
        for dom_name in sorted(domains.keys()):
            dom_obj = domains[dom_name]
            cov = dom_obj.get("coverage") if isinstance(dom_obj, Mapping) else None
            if cov == "not-yet-migrated":
                not_migrated.append(dom_name)
            elif cov == "deliberately-unmanaged":
                deliberately_unmanaged.append(dom_name)
            else:
                managed.append(dom_name)
    return managed, deliberately_unmanaged, not_migrated


_BOOT_EPOCH_UUID_RE = re.compile(
    r"\A[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\Z"
)


def _is_valid_boot_epoch(val: Any) -> bool:
    """Return True iff `val` is a syntactically valid canonical OS boot UUID with no trailing newline (R32 M3 + R31 M3)."""
    return isinstance(val, str) and bool(_BOOT_EPOCH_UUID_RE.fullmatch(val))


def _get_device_boot_epoch() -> str:
    """Return a stable per-boot OS identifier (`boot_id` on Linux, `kern.bootsessionuuid` on macOS)."""
    linux_boot_id = Path("/proc/sys/kernel/random/boot_id")
    if linux_boot_id.exists():
        try:
            val = linux_boot_id.read_bytes().decode("utf-8").strip()
            if val:
                return val
        except (OSError, UnicodeError):
            pass
    if sys.platform == "darwin":
        try:
            proc = subprocess.run(
                ["/usr/sbin/sysctl", "-n", "kern.bootsessionuuid"],
                capture_output=True,
                timeout=5.0,
                check=False,
            )
            val = proc.stdout.decode("utf-8").strip()
            if proc.returncode == 0 and val:
                return val
        except (OSError, subprocess.SubprocessError, UnicodeError):
            pass
    raise DeviceValidateError(
        "REFUSED: cannot determine OS boot epoch for hold-window monotonic verification",
        code="boot_epoch_unavailable",
    )


def _get_device_boot_epoch_optional() -> str | None:
    """Best-effort OS boot UUID for run-staging housekeeping; normalizes probe errors/timeouts to None (R31 M1/M3 + R30 M3)."""
    try:
        val = _get_device_boot_epoch()
    except (DeviceValidateError, OSError, subprocess.SubprocessError, UnicodeError):
        return None
    if not _is_valid_boot_epoch(val):
        return None
    return val.lower()


def _resolve_mono_and_boot_epoch(
    now_mono: float | None,
    boot_epoch: str | None,
) -> tuple[float, str]:
    mono = float(time.monotonic()) if now_mono is None else float(now_mono)
    epoch = _get_device_boot_epoch() if boot_epoch is None else boot_epoch
    return mono, epoch


def _count_live_grants(snap: Mapping[str, Any], *, now: datetime.datetime) -> tuple[int, int, int]:
    """Count `(active_live, tombstoned, total)` grants using exact `approval_enforce.py` expiry boundary (`now > exp_dt`; L1)."""
    grants = snap.get("grants", {})
    if not isinstance(grants, Mapping):
        return 0, 0, 0
    active_live = 0
    tombstoned = 0
    total = len(grants)
    for g in grants.values():
        if not isinstance(g, Mapping):
            continue
        if g.get("tombstoned") is True:
            tombstoned += 1
            continue
        if g.get("grant_state") != "active":
            continue
        scope = g.get("scope", {})
        not_after = scope.get("not_after") if isinstance(scope, Mapping) else None
        if not_after is not None:
            try:
                exp_dt = _AE.parse_utc_timestamp(not_after, field="not_after")
            except _AE.EnforcementError:
                continue
            # L1: Exact boundary parity with ApprovalEnforcer._is_expired (`now > expiry_dt`).
            if now > exp_dt:
                continue
        active_live += 1
    return active_live, tombstoned, total


def configure_device_consent(
    state_dir: Path,
    *,
    rollback_anchor_path: Path | None = None,
    bootstrap_owner_keys: Sequence[str] | None = None,
    migrate_empty_owner_intent: bool = False,
    allow_same_fs_anchor: bool = False,
    lock_timeout: float = 30.0,
) -> dict[str, Any]:
    """Upgrade an existing Step 6 installation with Step 9 consent configuration and authorize initial anchor provisioning (R9 M4 + R8 M1)."""
    abs_state = _resolve_state_dir(state_dir, must_exist=True)
    with _acquire_state_lock(abs_state, nonblocking=False, timeout_seconds=lock_timeout):
        cfg = _load_device_config(abs_state)
        pinned_external = _discover_pinned_anchor_paths(abs_state, cfg)
        if rollback_anchor_path is None and bootstrap_owner_keys is None and not pinned_external:
            raise DeviceValidateError(
                "REFUSED: configure-consent requires --rollback-anchor and/or --bootstrap-owner-key (or an externally pinned anchor)",
                code="usage_error",
                exit_code=EXIT_USAGE,
            )
        # Verify existing root/HWM/current integrity untouched before editing config.
        hwm_path = abs_state / "hwm.json"
        hwm = None
        if os.path.lexists(os.fspath(hwm_path)):
            hwm_raw = _read_owned_state_file(abs_state, ("hwm.json",), max_bytes=65536, label="hwm.json")
            try:
                hwm = _TUF.HighWaterMarkState.from_bytes(hwm_raw)
            except _TUF.TufReleaseError as exc:
                raise DeviceValidateError(str(exc), code="integrity_error") from exc
        _load_effective_root_for_hwm(abs_state, hwm)
        current = verify_current_generation(abs_state, config=cfg, hwm=hwm, require_hwm_match=True)

        if _is_approval_store_present(abs_state) or _is_consent_enrolled(abs_state):
            raise DeviceValidateError(
                "REFUSED: cannot alter rollback anchor or bootstrap_owner_keys after Step 9 consent enrollment",
                code="already_enrolled",
            )
        if cfg.rollback_anchor_path is not None and rollback_anchor_path is not None:
            raise DeviceValidateError(
                "REFUSED: rollback_anchor_path is already configured on this device",
                code="already_configured",
            )

        new_anchor_str = cfg.rollback_anchor_path
        if rollback_anchor_path is not None:
            if not rollback_anchor_path.is_absolute():
                raise DeviceValidateError(
                    "REFUSED: --rollback-anchor must be an absolute path outside state_dir",
                    code="usage_error",
                    exit_code=EXIT_USAGE,
                )
            if "\x00" in os.fspath(rollback_anchor_path) or not rollback_anchor_path.name:
                raise DeviceValidateError("REFUSED: invalid --rollback-anchor path", code="usage_error", exit_code=EXIT_USAGE)
            if os.path.lexists(os.fspath(rollback_anchor_path)) and os.path.islink(os.fspath(rollback_anchor_path)):
                raise DeviceValidateError("REFUSED: --rollback-anchor must not be a symlink", code="integrity_error")
            anc_parent = rollback_anchor_path.parent
            abs_anc_parent = Path(os.path.realpath(os.fspath(anc_parent))) if anc_parent.exists() else anc_parent.resolve(strict=False)
            resolved_anchor = abs_anc_parent / rollback_anchor_path.name
            if resolved_anchor == abs_state or resolved_anchor.is_relative_to(abs_state):
                raise DeviceValidateError(
                    "REFUSED: --rollback-anchor must live strictly outside state_dir",
                    code="rollback_anchor_invalid",
                    exit_code=EXIT_USAGE,
                )
            new_anchor_str = os.fspath(resolved_anchor)

        new_boot_keys = cfg.bootstrap_owner_keys
        if bootstrap_owner_keys is not None:
            if current is not None:
                prior_roles = _extract_baseline_roles_or_empty(current[2], cfg.host_key)
                if any(r == "owner" for r in prior_roles.values()):
                    raise DeviceValidateError(
                        "REFUSED: cannot change bootstrap_owner_keys when active baseline already has owner advisor-keys",
                        code="already_enrolled",
                    )
            parsed_boot: list[str] = []
            seen_boot: set[str] = set()
            for raw_k in bootstrap_owner_keys:
                vk = _validate_ed25519_key(raw_k, label="bootstrap_owner_key")
                if vk == cfg.host_key:
                    raise DeviceValidateError(
                        "REFUSED: device host_key may never be a bootstrap owner key",
                        code="usage_error",
                        exit_code=EXIT_USAGE,
                    )
                if vk not in seen_boot:
                    seen_boot.add(vk)
                    parsed_boot.append(vk)
            new_boot_keys = tuple(sorted(parsed_boot))

        new_cfg = DeviceConfig(
            host_id=cfg.host_id,
            host_key=cfg.host_key,
            max_schema_version=cfg.max_schema_version,
            expected_supervisor=cfg.expected_supervisor,
            created_at=cfg.created_at,
            bootstrap_owner_keys=new_boot_keys,
            rollback_anchor_path=new_anchor_str,
        )
        # R9 M4 + R8 M1 + R6 H3/H4: Inspect the independent anchor BEFORE updating config (still refusing enrolled/foreign/corrupt witnesses!).
        # Only write immutable `provisioning_pending: true` intent once at least one eligible owner exists;
        # `--migrate-empty-owner-intent` explicitly migrates a never-enrolled legacy R7 empty-owner pending intent
        # with exact baseline & HWM checks while keeping non-empty pending intents strictly immutable!
        provisioning_authorized = False
        migrated_empty_owner_intent = False
        if new_cfg.rollback_anchor_path is not None or pinned_external:
            anchor = _resolve_rollback_anchor(
                abs_state,
                new_cfg,
                rollback_anchor_path=rollback_anchor_path,
                allow_same_fs_anchor=allow_same_fs_anchor,
                create_parent=True,
            )
            if isinstance(anchor, _StrictFileRollbackAnchor):
                cur_goal = current[2] if current is not None else None
                init_owners = _extract_owners_for_authority_pin(new_cfg, cur_goal)
                if init_owners:
                    prior_w_cfg: dict[str, Any] | None = None
                    try:
                        w_cfg = anchor.read_witness()
                        if (
                            isinstance(w_cfg, dict)
                            and w_cfg.get("provisioning_pending") is True
                            and w_cfg.get("store_generation") is None
                            and w_cfg.get("enrolled") is not True
                        ):
                            prior_w_cfg = w_cfg
                    except _AE.EnforcementError as exc:
                        raise _map_enforcement_error(exc) from exc
                    _validate_anchor_witness_size_budget(
                        new_cfg,
                        owners=init_owners,
                        anchor=anchor,
                        existing_witness=prior_w_cfg,
                    )
                    try:
                        migrated_empty_owner_intent = anchor.begin_provisioning(
                            pinned_owners=init_owners,
                            pinned_baseline_sha256=_AE.canonical_sha256(cur_goal) if cur_goal is not None else None,
                            pinned_hwm=hwm.to_dict() if hwm is not None else None,
                            allow_empty_owner_migration=bool(migrate_empty_owner_intent),
                        )
                    except _AE.EnforcementError as exc:
                        raise _map_enforcement_error(exc) from exc
                    provisioning_authorized = True
                else:
                    if migrate_empty_owner_intent:
                        raise DeviceValidateError(
                            "REFUSED: --migrate-empty-owner-intent requires at least one eligible owner (--bootstrap-owner-key or baseline owner)",
                            code="missing_bootstrap_authority",
                        )
                    try:
                        prior_w = anchor.read_witness()
                    except _AE.EnforcementError as exc:
                        raise _map_enforcement_error(exc) from exc
                    if isinstance(prior_w, dict):
                        if prior_w.get("enrolled") is True or prior_w.get("store_generation") is not None:
                            raise DeviceValidateError(
                                "REFUSED: rollback anchor already witnesses committed Step 9 enrollment",
                                code="anchor_already_enrolled",
                            )
                        if prior_w.get("provisioning_pending") is True:
                            raise DeviceValidateError(
                                "REFUSED: rollback anchor already holds an immutable provisioning intent "
                                "(pass --migrate-empty-owner-intent with --bootstrap-owner-key if migrating a legacy empty-owner R7 intent)",
                                code="provisioning_intent_mismatch",
                            )
                        raise DeviceValidateError(
                            "REFUSED: unexpected rollback anchor state prior to provisioning",
                            code="anchor_corrupt",
                        )
        elif migrate_empty_owner_intent:
            raise DeviceValidateError(
                "REFUSED: --migrate-empty-owner-intent requires a configured or externally pinned rollback anchor",
                code="rollback_anchor_unavailable",
            )

        _atomic_write_file_strict(abs_state / "device-config.json", _TUF.jcs_bytes(new_cfg.to_dict()), mode=0o600)
        return {
            "status": "configured",
            "state_dir": str(abs_state),
            "host_id": new_cfg.host_id,
            "host_key": new_cfg.host_key,
            "bootstrap_owner_keys": list(new_cfg.bootstrap_owner_keys),
            "rollback_anchor_path": new_cfg.rollback_anchor_path,
            "provisioning_authorized": provisioning_authorized,
            "migrated_empty_owner_intent": migrated_empty_owner_intent,
        }


@dataclasses.dataclass(frozen=True)
class _VerifiedRelease:
    cfg: DeviceConfig
    cur_root: Any
    prev_hwm: Any | None
    current_damaged: bool
    prior_meta: GenerationMeta | None
    prior_goal_doc: dict[str, Any] | None
    root_updates: list[bytes]
    verified: Any
    policy_tar_bytes: bytes
    goal_bytes: bytes
    goal_doc: dict[str, Any]
    projection_bytes: bytes
    goal_sha: str
    policy_sha: str
    proj_sha: str
    tgt_sha: str
    rel_ver: int
    gen_name: str
    root_rotated: bool
    same_release_as_hwm: bool
    current_already_matches: bool
    result_base: dict[str, Any]


@contextlib.contextmanager
def _staged_release_dir(
    abs_state: Path,
    *,
    release_source: Path | bytes,
    is_bundle: bool,
    read_only: bool,
    lock_timeout: float,
) -> Iterator[tuple[DeviceConfig, Path, str | None]]:
    """Unpack any unsigned per-host bundle BEFORE taking `<state_dir>/lock` (Fable L9 + Astra H2)."""
    cfg_pre = _load_device_config(abs_state)
    staging_parent: str | None = None
    bundle_check_ancestors = False
    if is_bundle and not read_only:
        staging_root = abs_state / "staging"
        _ensure_owned_private_dir(staging_root, mode=0o700, label="staging")
        staging_parent = os.fspath(staging_root)
        bundle_check_ancestors = True
    with _locked_staging_dir(staging_parent, timeout_seconds=lock_timeout) as tmp_dir:
        if is_bundle:
            if isinstance(release_source, bytes):
                bundle_bytes = release_source
            else:
                try:
                    bundle_bytes = _TUF.read_regular_file_nofollow(
                        release_source, max_bytes=MAX_BUNDLE_BYTES, label="host release bundle"
                    )
                except _TUF.TufReleaseError as exc:
                    raise DeviceValidateError(str(exc), code="io_error") from exc
            unpacked_bundle_dir = tmp_dir / "bundle"
            _unpack_host_bundle_safely(
                bundle_bytes,
                host_id=cfg_pre.host_id,
                dest_dir=unpacked_bundle_dir,
                check_privileged_ancestors=bundle_check_ancestors,
            )
            release_dir = unpacked_bundle_dir
        else:
            if not isinstance(release_source, Path):
                raise DeviceValidateError(
                    "REFUSED: directory release_source must be a Path",
                    code="usage_error",
                    exit_code=EXIT_USAGE,
                )
            release_dir = release_source
            _assert_not_symlink_dir(release_dir, label="release_dir")
        exclude_name = tmp_dir.name if staging_parent is not None else None
        yield cfg_pre, release_dir, exclude_name


def _verify_release_under_lock(
    abs_state: Path,
    *,
    cfg_pre: DeviceConfig,
    release_dir: Path,
    revoked_versions: Sequence[int],
    current_time: datetime.datetime,
    enforce_push_only_consent: bool,
) -> _VerifiedRelease:
    """Execute full TUF + policy-tree + v9 goal-file verification while holding `<state_dir>/lock`."""
    cfg = _load_device_config(abs_state)
    if cfg.host_id != cfg_pre.host_id:
        raise DeviceValidateError("REFUSED: device-config host_id changed concurrently", code="integrity_error")
    trusted_root_bytes = _load_trusted_root_bytes(abs_state)
    hwm_path = abs_state / "hwm.json"
    if os.path.lexists(os.fspath(hwm_path)):
        hwm_raw = _read_owned_state_file(abs_state, ("hwm.json",), max_bytes=65536, label="hwm.json")
        try:
            prev_hwm = _TUF.HighWaterMarkState.from_bytes(hwm_raw)
        except _TUF.TufReleaseError as exc:
            raise DeviceValidateError(str(exc), code="integrity_error") from exc
    else:
        prev_hwm = None

    if prev_hwm is None and (
        _resolve_current_gen_name(abs_state) is not None or _has_any_committed_generation(abs_state)
    ):
        raise DeviceValidateError(
            "REFUSED: active or committed generation exists without durable hwm.json",
            code="integrity_error",
        )

    current_state = None
    current_damaged = False
    if prev_hwm is not None and _resolve_current_gen_name(abs_state) is not None:
        try:
            current_state = verify_current_generation(
                abs_state, config=cfg, hwm=prev_hwm, require_hwm_match=True
            )
        except DeviceValidateError:
            current_damaged = True
            current_state = None
    prior_meta = current_state[1] if current_state is not None else None
    prior_goal_doc = current_state[2] if current_state is not None else None

    try:
        _r_signed, _r_sigs, cur_root = _TUF._parse_root_structure(trusted_root_bytes, label="trusted-root.json")
    except _TUF.TufReleaseError as exc:
        raise DeviceValidateError(str(exc), code="tuf_error") from exc

    roots_dir = abs_state / "roots"
    root_updates = _discover_root_updates(
        release_dir,
        current_root_version=cur_root.version,
        committed_root_version=prev_hwm.root_version if prev_hwm is not None else cur_root.version,
        saved_roots_dir=roots_dir if roots_dir.exists() else None,
    )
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
        meta_verified = _TUF.verify_tuf_release(
            trusted_root_bytes=trusted_root_bytes,
            timestamp_bytes=ts_bytes,
            snapshot_bytes=snap_bytes,
            targets_bytes=tgt_bytes,
            release_dir=None,
            root_updates=root_updates,
            high_water_mark=prev_hwm,
            revoked_versions=revoked_versions,
            require_advance=False,
            return_target_bytes=False,
            now=current_time,
        )
    except _TUF.TufReleaseError as exc:
        raise DeviceValidateError(str(exc), code="tuf_error") from exc

    pol_meta_entry = meta_verified.targets.targets.get(policy_target_path)
    goal_meta_entry = meta_verified.targets.targets.get(host_goal_target_path)
    if pol_meta_entry is None or goal_meta_entry is None:
        raise DeviceValidateError(
            f"REFUSED: targets.json missing required target for host {cfg.host_id!r}",
            code="tuf_error",
        )
    if pol_meta_entry.length > MAX_POLICY_TAR_TOTAL_BYTES:
        raise DeviceValidateError(
            f"REFUSED: signed policy-tree.tar length {pol_meta_entry.length} exceeds device cap {MAX_POLICY_TAR_TOTAL_BYTES}",
            code="tar_unsafe",
        )
    if goal_meta_entry.length > MAX_GOAL_FILE_BYTES:
        raise DeviceValidateError(
            f"REFUSED: signed goal file length {goal_meta_entry.length} exceeds device cap {MAX_GOAL_FILE_BYTES}",
            code="schema_invalid",
        )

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

    same_release_as_hwm = (
        prev_hwm is not None
        and verified.targets.version == prev_hwm.targets_version
        and hmac.compare_digest(verified.targets.sha256, prev_hwm.targets_sha256)
    )
    prior_consent_unknowable = prev_hwm is not None and prior_goal_doc is None
    if prior_consent_unknowable and not same_release_as_hwm:
        raise DeviceValidateError(
            f"REFUSED: cannot advance from v{prev_hwm.targets_version} to v{verified.targets.version} "
            "while active generation is damaged or incomplete; re-apply the exact pinned release to repair first",
            code="integrity_error",
        )

    _parse_and_validate_policy_tar_bytes(policy_tar_bytes)

    goal_doc, projection_bytes = validate_device_goal_file(
        goal_bytes,
        expected_host_key=cfg.host_key,
        policy_tar_bytes=policy_tar_bytes,
        max_schema_version=cfg.max_schema_version,
        expected_supervisor=cfg.expected_supervisor,
        prior_goal_doc=prior_goal_doc,
        enforce_push_only_consent=enforce_push_only_consent,
    )

    goal_sha = _TUF.sha256_hex(goal_bytes)
    policy_sha = _TUF.sha256_hex(policy_tar_bytes)
    proj_sha = _TUF.sha256_hex(projection_bytes)
    tgt_sha = verified.targets.sha256
    rel_ver = verified.targets.version
    gen_name = f"{rel_ver}-{tgt_sha[:16]}"
    root_rotated = verified.root.version > cur_root.version

    current_already_matches = (
        not current_damaged
        and prior_meta is not None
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
    return _VerifiedRelease(
        cfg=cfg,
        cur_root=cur_root,
        prev_hwm=prev_hwm,
        current_damaged=current_damaged,
        prior_meta=prior_meta,
        prior_goal_doc=prior_goal_doc,
        root_updates=root_updates,
        verified=verified,
        policy_tar_bytes=policy_tar_bytes,
        goal_bytes=goal_bytes,
        goal_doc=goal_doc,
        projection_bytes=projection_bytes,
        goal_sha=goal_sha,
        policy_sha=policy_sha,
        proj_sha=proj_sha,
        tgt_sha=tgt_sha,
        rel_ver=rel_ver,
        gen_name=gen_name,
        root_rotated=root_rotated,
        same_release_as_hwm=same_release_as_hwm,
        current_already_matches=current_already_matches,
        result_base=result_base,
    )


def _atomic_replace_symlink_at_dfd(parent_dfd: int, lname: str, target_str: str, *, label: str) -> None:
    """Atomically replace symlink `lname` strictly relative to pinned `parent_dfd` (R30 H3)."""
    if not lname or lname in (".", "..") or "/" in lname or "\x00" in lname:
        raise DeviceValidateError(f"REFUSED: invalid symlink name {lname!r}", code="usage_error", exit_code=EXIT_USAGE)
    tmp_name = f".{lname}.lnk-{os.getpid()}-{secrets.token_hex(8)}"
    try:
        st = os.lstat(lname, dir_fd=parent_dfd)
        if stat.S_ISDIR(st.st_mode) and not stat.S_ISLNK(st.st_mode):
            raise DeviceValidateError(
                f"REFUSED: {label} is a real directory, not a symlink",
                code="integrity_error",
            )
    except FileNotFoundError:
        pass
    except OSError as exc:
        raise DeviceValidateError(f"REFUSED: cannot inspect {label}: {exc}", code="io_error") from exc
    try:
        os.symlink(target_str, tmp_name, dir_fd=parent_dfd)
    except OSError as exc:
        raise DeviceValidateError(f"REFUSED: cannot create temp symlink for {label}: {exc}", code="io_error") from exc
    try:
        os.replace(tmp_name, lname, src_dir_fd=parent_dfd, dst_dir_fd=parent_dfd)
    except OSError as exc:
        try:
            os.unlink(tmp_name, dir_fd=parent_dfd)
        except OSError:
            pass
        raise DeviceValidateError(f"REFUSED: atomic symlink replace failed for {label}: {exc}", code="io_error") from exc
    _fsync_dir_fd_strict(parent_dfd, label=label)


def _save_hwm_at_state_dfd(
    state_dfd: int,
    next_state: Any,
    *,
    expected_previous: Any | None = None,
    require_expected_match: bool = False,
) -> None:
    """Atomically advance `hwm.json` strictly relative to pinned `state_dfd` under `.hwm.json.lock` (R30 H3)."""
    lflags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        lfd = os.open(".hwm.json.lock", lflags, 0o600, dir_fd=state_dfd)
    except OSError as exc:
        raise DeviceValidateError(f"REFUSED: cannot open high-water-mark lock on pinned state_dir: {exc}", code="tuf_error") from exc
    try:
        lst = os.fstat(lfd)
        if not stat.S_ISREG(lst.st_mode):
            raise DeviceValidateError("REFUSED: high-water-mark lock must be a regular file", code="tuf_error")
        fcntl.flock(lfd, fcntl.LOCK_EX)
        try:
            existing: Any | None = None
            try:
                raw_hwm = _AE._read_regular_file_at(
                    state_dfd,
                    "hwm.json",
                    max_bytes=65536,
                    label="high-water-mark state",
                    require_owned=True,
                    require_private=False,
                )
            except FileNotFoundError:
                raw_hwm = None
            except (OSError, _AE.EnforcementError) as exc:
                raise DeviceValidateError(f"REFUSED: cannot read hwm.json on pinned state_dir: {exc}", code="tuf_error") from exc
            if raw_hwm is not None:
                try:
                    existing = _TUF.HighWaterMarkState.from_bytes(raw_hwm)
                except _TUF.TufReleaseError as exc:
                    raise DeviceValidateError(str(exc), code="tuf_error") from exc
            if (expected_previous is not None or require_expected_match) and existing != expected_previous:
                raise DeviceValidateError(
                    "REFUSED: durable high-water-mark changed concurrently since verification (CAS mismatch)",
                    code="tuf_error",
                )
            try:
                _TUF._check_hwm_transition(existing, next_state)
            except _TUF.TufReleaseError as exc:
                raise DeviceValidateError(str(exc), code="tuf_error") from exc
            _atomic_write_file_at_dfd(
                state_dfd,
                "hwm.json",
                _TUF.jcs_bytes(next_state.to_dict()),
                mode=0o600,
                label="hwm.json",
            )
        finally:
            try:
                fcntl.flock(lfd, fcntl.LOCK_UN)
            except OSError:
                pass
    finally:
        os.close(lfd)


def _prune_old_generations_at_dfd(
    gen_dfd: int,
    *,
    keep_active: str,
    expected_dev: int,
    expected_mnt_id: int | None,
    max_retained: int = MAX_RETAINED_GENERATIONS,
) -> None:
    """Prune superseded committed generations strictly relative to pinned `gen_dfd` (R30 H3)."""
    try:
        names = list(os.listdir(gen_dfd))
    except OSError:
        return
    committed: list[tuple[int, str]] = []
    for name in names:
        if name == keep_active or not GEN_DIR_NAME_RE.match(name):
            continue
        ver = int(name.split("-", 1)[0])
        committed.append((ver, name))
    committed.sort(reverse=True)
    for _ver, old_name in committed[max(0, max_retained - 1) :]:
        _rmtree_at_dfd(gen_dfd, old_name, expected_dev=expected_dev, expected_mnt_id=expected_mnt_id)


def _assert_child_dir_same_mount(parent_dfd: int, child_dfd: int, *, label: str) -> tuple[int, int | None]:
    """Verify `child_dfd` stays within `parent_dfd`'s filesystem & mount boundary (R31 H1).

    Checks `st_dev` equality, `..` inode linkage to `parent_dfd`, and positive Linux `mnt_id` equality.
    Returns `(parent_dev, parent_mnt_id)` for downstream mount-checked operations.
    """
    try:
        p_st = os.fstat(parent_dfd)
        c_st = os.fstat(child_dfd)
        dotdot_st = os.lstat("..", dir_fd=child_dfd)
    except OSError as exc:
        raise DeviceValidateError(f"REFUSED: cannot verify mount boundary for {label}: {exc}", code="integrity_error") from exc
    if c_st.st_dev != p_st.st_dev:
        raise DeviceValidateError(
            f"REFUSED: {label} crosses filesystem boundary relative to state_dir (st_dev mismatch)",
            code="integrity_error",
        )
    if dotdot_st.st_dev != p_st.st_dev or dotdot_st.st_ino != p_st.st_ino:
        raise DeviceValidateError(
            f"REFUSED: {label} parent linkage disagrees with locked state_dir (mounted directory)",
            code="integrity_error",
        )
    p_mnt = _read_linux_fd_mount_id(parent_dfd)
    c_mnt = _read_linux_fd_mount_id(child_dfd)
    if sys.platform == "linux" or p_mnt is not None or c_mnt is not None:
        if (
            not isinstance(p_mnt, int)
            or p_mnt <= 0
            or not isinstance(c_mnt, int)
            or c_mnt <= 0
            or p_mnt != c_mnt
        ):
            raise DeviceValidateError(
                f"REFUSED: {label} crosses mount boundary relative to state_dir (parent_mnt_id={p_mnt}, child_mnt_id={c_mnt})",
                code="integrity_error",
            )
    return p_st.st_dev, p_mnt


def _assert_state_identity_unchanged(abs_state: Path, state_st: os.stat_result, *, phase: str) -> None:
    """Verify `abs_state` still resolves to the exact pinned `(st_dev, st_ino)` before exposing outputs (R30 H3)."""
    try:
        live_st = os.stat(os.fspath(abs_state))
    except OSError as exc:
        raise DeviceValidateError(
            f"REFUSED: state_dir unavailable {phase}: {exc}",
            code="integrity_error",
        ) from exc
    if live_st.st_dev != state_st.st_dev or live_st.st_ino != state_st.st_ino:
        raise DeviceValidateError(
            f"REFUSED: state_dir volume identity changed {phase}; refusing to expose outputs",
            code="integrity_error",
        )


def _commit_verified_generation_locked(
    abs_state: Path,
    vc: _VerifiedRelease,
    *,
    current_time: datetime.datetime,
    projection_out: Path | None,
    policy_symlink: Path | None,
    actuation_id: str | None = None,
    after_hwm_hook: Any | None = None,
    after_gen_rename_hook: Any | None = None,
    after_current_swap_hook: Any | None = None,
) -> dict[str, Any]:
    """Atomically commit a verified release generation (`prepared + journal -> roots/ -> hwm.json -> trusted-root -> gen -> current`)."""

    def _commit_root_and_hwm_at_dfd(s_dfd: int) -> bool:
        if vc.root_rotated:
            r_dfd = _open_owned_subdir_at(s_dfd, "roots", label="roots", require_private=True, create_if_missing=True)
            try:
                for idx_r, rbytes in enumerate(vc.root_updates, start=vc.cur_root.version + 1):
                    _atomic_write_file_at_dfd(r_dfd, f"{idx_r}.root.json", rbytes, mode=0o600, label=f"roots/{idx_r}.root.json")
            finally:
                os.close(r_dfd)
        hwm_changed = vc.prev_hwm != vc.verified.next_high_water_mark
        if hwm_changed:
            _save_hwm_at_state_dfd(
                s_dfd,
                vc.verified.next_high_water_mark,
                expected_previous=vc.prev_hwm,
                require_expected_match=True,
            )
        if vc.root_rotated:
            _atomic_write_file_at_dfd(
                s_dfd,
                "trusted-root.json",
                vc.verified.root.raw_bytes,
                mode=0o600,
                label="trusted-root.json",
            )
        return hwm_changed

    # R30 H3: Pin `state_dfd` across ALL state mutations (roots, HWM, trusted-root, gen promotion, current symlink,
    # and pruning) on BOTH the fast path and full generation commit path, refusing on identity divergence before outputs!
    state_dfd, state_st = _open_state_dir_matching_lock(abs_state)
    gen_dfd: int | None = None
    stage_dfd: int | None = None
    old_aside_name: str | None = None
    hwm_commit_started = False
    created_stage_ino: int | None = None
    try:
        if vc.same_release_as_hwm and vc.current_already_matches:
            # R32 H1: Pin & verify active `gen` + `vc.gen_name` + `current` symlink BEFORE and AFTER HWM refresh!
            dflags_fast = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
            gen_dfd = _open_owned_subdir_at(state_dfd, "gen", label="gen", require_private=True, create_if_missing=False)
            gen_st = os.fstat(gen_dfd)
            _assert_child_dir_same_mount(state_dfd, gen_dfd, label="state_dir/gen")
            try:
                stage_dfd = os.open(vc.gen_name, dflags_fast, dir_fd=gen_dfd)
            except OSError as exc:
                raise DeviceValidateError(
                    f"REFUSED: active generation {vc.gen_name!r} unavailable during metadata refresh: {exc}",
                    code="integrity_error",
                ) from exc
            active_st = os.fstat(stage_dfd)
            if not stat.S_ISDIR(active_st.st_mode) or active_st.st_uid != os.geteuid() or (active_st.st_mode & 0o022):
                raise DeviceValidateError(
                    f"REFUSED: active generation {vc.gen_name!r} has untrusted owner/mode during metadata refresh",
                    code="integrity_error",
                )
            _assert_child_dir_same_mount(gen_dfd, stage_dfd, label=f"state_dir/gen/{vc.gen_name}")
            # R33 H1: Cryptographically verify the CONTENTS of the newly pinned `stage_dfd` BEFORE advancing HWM!
            # (Defends against replacing `gen/<vc.gen_name>` between `_verify_release_under_lock` and fast-path open.)
            ref_meta, _ref_goal_doc, ref_goal_bytes, ref_proj_bytes = _verify_generation_at_dfd(
                stage_dfd,
                policy_dir_label=abs_state / "gen" / vc.gen_name / "policy",
                cfg=vc.cfg,
                eff_root=vc.verified.root,
                hwm=vc.verified.next_high_water_mark,
                expected_gen_name=vc.gen_name,
                require_hwm_match=True,
                err_code="integrity_error",
            )
            if (
                not hmac.compare_digest(ref_meta.targets_sha256, vc.tgt_sha)
                or not hmac.compare_digest(ref_meta.goal_sha256, vc.goal_sha)
                or not hmac.compare_digest(ref_meta.policy_tar_sha256, vc.policy_sha)
                or not hmac.compare_digest(ref_meta.projection_sha256, vc.proj_sha)
                or not hmac.compare_digest(ref_goal_bytes, vc.goal_bytes)
                or not hmac.compare_digest(ref_proj_bytes, vc.projection_bytes)
            ):
                raise DeviceValidateError(
                    "REFUSED: pinned active generation contents diverged from verified release before HWM refresh",
                    code="integrity_error",
                )

            def _assert_fast_refresh_identity(*, phase: str) -> None:
                _assert_state_identity_unchanged(abs_state, state_st, phase=phase)
                try:
                    cur_gen_st = os.lstat("gen", dir_fd=state_dfd)
                    cur_act_st = os.lstat(vc.gen_name, dir_fd=gen_dfd)
                    cur_lnk = os.readlink("current", dir_fd=state_dfd)
                except OSError as exc:
                    raise DeviceValidateError(
                        f"REFUSED: active generation or current symlink unavailable {phase}: {exc}",
                        code="integrity_error",
                    ) from exc
                if (
                    cur_gen_st.st_dev != gen_st.st_dev
                    or cur_gen_st.st_ino != gen_st.st_ino
                    or cur_act_st.st_dev != active_st.st_dev
                    or cur_act_st.st_ino != active_st.st_ino
                    or cur_lnk != f"gen/{vc.gen_name}"
                ):
                    raise DeviceValidateError(
                        f"REFUSED: active generation or current symlink diverged {phase}; refusing refresh",
                        code="integrity_error",
                    )

            _assert_fast_refresh_identity(phase="before HWM refresh")
            hwm_changed = _commit_root_and_hwm_at_dfd(state_dfd)
            if after_hwm_hook is not None:
                after_hwm_hook()
            _assert_fast_refresh_identity(phase="before exposing outputs")
            if projection_out is not None:
                _atomic_write_file_strict(projection_out, vc.projection_bytes, mode=0o600, check_parent_owner=False)
            if policy_symlink is not None:
                _atomic_replace_symlink(
                    policy_symlink,
                    str(abs_state / "current" / "policy"),
                    check_parent_owner=False,
                )
            return {**vc.result_base, "status": "refreshed" if (hwm_changed or vc.root_rotated) else "unchanged"}

        gen_root = abs_state / "gen"
        gen_dfd = _open_owned_subdir_at(state_dfd, "gen", label="gen", require_private=True, create_if_missing=True)
        gen_st = os.fstat(gen_dfd)
        # R31 H1: Verify state-to-gen filesystem & mount-ID boundary BEFORE any cleanup, staging, or pruning!
        state_dev, state_mnt_id = _assert_child_dir_same_mount(state_dfd, gen_dfd, label="state_dir/gen")
        try:
            for existing_name in list(os.listdir(gen_dfd)):
                if existing_name.startswith(".tmp-") or existing_name.startswith(".old-"):
                    _rmtree_at_dfd(gen_dfd, existing_name, expected_dev=state_dev, expected_mnt_id=state_mnt_id)
        except OSError:
            pass
        if actuation_id is not None:
            prepared_name = f".prepared-{actuation_id}"
            stage_dir = gen_root / prepared_name
        else:
            prepared_name = f".tmp-{vc.gen_name}-{os.getpid()}-{secrets.token_hex(6)}"
            stage_dir = gen_root / prepared_name
        if actuation_id is not None:
            try:
                os.lstat(prepared_name, dir_fd=gen_dfd)
                existed_before = True
            except FileNotFoundError:
                existed_before = False
            except OSError as exc:
                raise DeviceValidateError(
                    f"REFUSED: inconclusive lookup of prepared directory {prepared_name}: {exc}",
                    code="integrity_error",
                ) from exc
            if existed_before:
                _clear_prepared_generations_at_dfd(state_dfd, actuation_id=actuation_id)
        try:
            os.mkdir(prepared_name, 0o700, dir_fd=gen_dfd)
        except FileExistsError as exc:
            raise DeviceValidateError(
                f"REFUSED: leftover prepared directory {prepared_name} could not be safely removed within mount boundary; refusing reuse",
                code="integrity_error",
            ) from exc
        except OSError as exc:
            raise DeviceValidateError(
                f"REFUSED: cannot exclusively create stage directory {prepared_name}: {exc}",
                code="integrity_error",
            ) from exc
        dflags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
        try:
            stage_dfd = os.open(prepared_name, dflags, dir_fd=gen_dfd)
        except OSError as exc:
            raise DeviceValidateError(
                f"REFUSED: cannot verify newly created stage directory {prepared_name}: {exc}",
                code="integrity_error",
            ) from exc
        stage_st = os.fstat(stage_dfd)
        if not stat.S_ISDIR(stage_st.st_mode) or stage_st.st_uid != os.geteuid() or stage_st.st_dev != state_dev:
            raise DeviceValidateError(
                f"REFUSED: stage directory {prepared_name} ownership/type changed concurrently",
                code="integrity_error",
            )
        # R32 H2: Verify `gen_dfd -> stage_dfd` mount boundary BEFORE fchmod or writing ANY generation data!
        _assert_child_dir_same_mount(gen_dfd, stage_dfd, label=f"state_dir/gen/{prepared_name}")
        created_stage_ino = stage_st.st_ino
        os.fchmod(stage_dfd, 0o700)
        _fsync_dir_fd_strict(stage_dfd, label=prepared_name)
        _fsync_dir_fd_strict(gen_dfd, label="gen")

        def _assert_gen_and_leaf_identity(leaf_name: str, *, phase: str) -> None:
            try:
                cur_gen_st = os.lstat("gen", dir_fd=state_dfd)
                cur_leaf_st = os.lstat(leaf_name, dir_fd=gen_dfd)
            except OSError as exc:
                raise DeviceValidateError(
                    f"REFUSED: gen or generation leaf {leaf_name!r} identity unavailable {phase}: {exc}",
                    code="integrity_error",
                ) from exc
            if (
                cur_gen_st.st_dev != gen_st.st_dev
                or cur_gen_st.st_ino != gen_st.st_ino
                or cur_leaf_st.st_dev != stage_st.st_dev
                or cur_leaf_st.st_ino != stage_st.st_ino
            ):
                raise DeviceValidateError(
                    f"REFUSED: gen or generation leaf {leaf_name!r} identity diverged {phase}; refusing publication",
                    code="integrity_error",
                )

        try:
            _atomic_write_file_at_dfd(stage_dfd, "targets.json", vc.verified.targets.raw_bytes, mode=0o600, label="targets.json")
            _atomic_write_file_at_dfd(stage_dfd, "goal.json", vc.goal_bytes, mode=0o600, label="goal.json")
            _atomic_write_file_at_dfd(stage_dfd, "policy-tree.tar", vc.policy_tar_bytes, mode=0o600, label="policy-tree.tar")
            extract_verified_policy_tar_bytes(
                vc.policy_tar_bytes,
                stage_dir / "policy",
                parent_dfd=stage_dfd,
                subdir_name="policy",
            )
            gen_meta = GenerationMeta(
                host_id=vc.cfg.host_id,
                host_key=vc.cfg.host_key,
                release_version=vc.rel_ver,
                root_version=vc.verified.root.version,
                timestamp_version=vc.verified.timestamp_version,
                snapshot_version=vc.verified.snapshot_version,
                targets_sha256=vc.tgt_sha,
                goal_sha256=vc.goal_sha,
                policy_tar_sha256=vc.policy_sha,
                projection_sha256=vc.proj_sha,
                schema_version=int(vc.goal_doc["schema_version"]),
                applied_at=_TUF.format_utc_timestamp(current_time),
                custom=vc.verified.targets.custom,
            )
            _atomic_write_file_at_dfd(
                stage_dfd,
                "release-meta.json",
                _TUF.jcs_bytes(gen_meta.to_persisted_dict()),
                mode=0o600,
                label="release-meta.json",
            )
            _fsync_dir_fd_strict(stage_dfd, label=prepared_name)
            _fsync_dir_fd_strict(gen_dfd, label="gen")

            # R31 H2 + R30 H3 + R29 H3: Verify `state_dfd -> gen_dfd -> stage_dfd` relationship BEFORE advancing HWM!
            _assert_state_identity_unchanged(abs_state, state_st, phase="before HWM commit")
            _assert_gen_and_leaf_identity(prepared_name, phase="before HWM commit")

            hwm_commit_started = True
            _commit_root_and_hwm_at_dfd(state_dfd)
            if after_hwm_hook is not None:
                after_hwm_hook()
            # R31 H2: Re-verify `prepared_name` still matches `stage_dfd` AND live `gen` matches `gen_dfd` BEFORE rename!
            _assert_gen_and_leaf_identity(prepared_name, phase="before generation promotion")
            final_exists = False
            try:
                os.lstat(vc.gen_name, dir_fd=gen_dfd)
                final_exists = True
            except FileNotFoundError:
                final_exists = False
            if final_exists:
                old_aside_name = f".old-{vc.gen_name}-{os.getpid()}-{secrets.token_hex(6)}"
                os.replace(vc.gen_name, old_aside_name, src_dir_fd=gen_dfd, dst_dir_fd=gen_dfd)
            os.replace(prepared_name, vc.gen_name, src_dir_fd=gen_dfd, dst_dir_fd=gen_dfd)
            _fsync_dir_fd_strict(gen_dfd, label="gen")
            # R31 H2: Confirm the promoted leaf STILL matches our held `stage_dfd`!
            _assert_gen_and_leaf_identity(vc.gen_name, phase="after generation promotion")
            if after_gen_rename_hook is not None:
                after_gen_rename_hook()
        except BaseException:
            if actuation_id is None or not hwm_commit_started:
                # R31 H1 + R30 H4 + R29 H3: Clean up `prepared_name` strictly on pinned `gen_dfd` within `state_dfd`'s
                # mount boundary AND ONLY when the entry still matches our created stage's `(st_dev, st_ino)`!
                if created_stage_ino is not None:
                    _rmtree_at_dfd(
                        gen_dfd,
                        prepared_name,
                        expected_dev=state_dev,
                        expected_mnt_id=state_mnt_id,
                        expected_root_ino=created_stage_ino,
                    )
                if old_aside_name is not None:
                    try:
                        os.lstat(vc.gen_name, dir_fd=gen_dfd)
                    except FileNotFoundError:
                        try:
                            os.replace(old_aside_name, vc.gen_name, src_dir_fd=gen_dfd, dst_dir_fd=gen_dfd)
                        except OSError:
                            pass
            raise
        if old_aside_name is not None:
            _rmtree_at_dfd(
                gen_dfd,
                old_aside_name,
                expected_dev=state_dev,
                expected_mnt_id=state_mnt_id,
            )

        # R31 H2 + R30 H3: Re-verify live `gen` and promoted `vc.gen_name` against held descriptors BEFORE publishing `current`!
        _assert_gen_and_leaf_identity(vc.gen_name, phase="before current publication")
        _atomic_replace_symlink_at_dfd(state_dfd, "current", f"gen/{vc.gen_name}", label="state_dir/current")
        _prune_old_generations_at_dfd(
            gen_dfd,
            keep_active=vc.gen_name,
            expected_dev=state_dev,
            expected_mnt_id=state_mnt_id,
        )
        if after_current_swap_hook is not None:
            after_current_swap_hook()
        # R31 H2 + R30 H3: Verify state root, live `gen`, promoted `vc.gen_name`, and `current` target BEFORE exposing outputs!
        _assert_state_identity_unchanged(abs_state, state_st, phase="before exposing outputs")
        _assert_gen_and_leaf_identity(vc.gen_name, phase="before exposing outputs")
        try:
            cur_target = os.readlink("current", dir_fd=state_dfd)
        except OSError as exc:
            raise DeviceValidateError(
                f"REFUSED: cannot verify current symlink before exposing outputs: {exc}",
                code="integrity_error",
            ) from exc
        if cur_target != f"gen/{vc.gen_name}":
            raise DeviceValidateError(
                f"REFUSED: current symlink target ({cur_target!r}) diverged from promoted generation {vc.gen_name!r}",
                code="integrity_error",
            )
    finally:
        if stage_dfd is not None:
            os.close(stage_dfd)
        if gen_dfd is not None:
            os.close(gen_dfd)
        os.close(state_dfd)

    if projection_out is not None:
        _atomic_write_file_strict(projection_out, vc.projection_bytes, mode=0o600, check_parent_owner=False)
    if policy_symlink is not None:
        _atomic_replace_symlink(
            policy_symlink,
            str(abs_state / "current" / "policy"),
            check_parent_owner=False,
        )
    return {**vc.result_base, "status": "repaired" if vc.current_damaged else "applied"}


def verify_and_apply_release(
    state_dir: Path,
    *,
    release_source: Path | bytes,
    is_bundle: bool = False,
    dry_run: bool = False,
    projection_out: Path | None = None,
    policy_symlink: Path | None = None,
    revoked_versions: Sequence[int] = (),
    rollback_anchor: Any | None = None,
    rollback_anchor_path: Path | None = None,
    allow_same_fs_anchor: bool = False,
    lock_timeout: float = 30.0,
    record_rejects: bool = True,
    now: datetime.datetime | None = None,
) -> dict[str, Any]:
    """Verify a signed TUF release (directory or per-host bundle) and atomically apply it to `<state_dir>`."""
    abs_state = _resolve_state_dir(state_dir, must_exist=True)
    abs_proj = _resolve_output_abs_path(projection_out, label="projection_out")
    abs_pol = _resolve_output_abs_path(policy_symlink, label="policy_symlink")

    with _staged_release_dir(
        abs_state,
        release_source=release_source,
        is_bundle=is_bundle,
        read_only=dry_run,
        lock_timeout=lock_timeout,
    ) as (cfg_pre, release_dir, exclude_name):
        with (
            _acquire_state_lock(abs_state, nonblocking=False, timeout_seconds=lock_timeout),
            _acquire_output_locks(
                () if dry_run else (abs_proj, abs_pol),
                nonblocking=False,
                timeout_seconds=lock_timeout,
            ),
        ):
            current_time = now or datetime.datetime.now(datetime.timezone.utc)
            if not dry_run:
                _cleanup_abandoned_staging(
                    abs_state / "staging",
                    exclude_name=exclude_name,
                    nonblocking=True,
                )
            try:
                cfg_now = _load_device_config(abs_state)
                # H1: Consult BOTH local enrollment state AND independent rollback anchor witness
                # BEFORE taking any push-only branch (survives full state-volume restore!).
                if not dry_run:
                    if _is_approval_store_present(abs_state) or _check_independent_enrollment_witness(
                        abs_state,
                        cfg_now,
                        rollback_anchor=rollback_anchor,
                        rollback_anchor_path=rollback_anchor_path,
                        allow_same_fs_anchor=allow_same_fs_anchor,
                    ):
                        raise DeviceValidateError(
                            "REFUSED: device is enrolled in Step 9 consent enforcement (local state or independent rollback anchor witness); "
                            "use `propose` + `accept` (or `refresh`/`recover`) instead of push-only `apply`",
                            code="consent_required",
                        )
                vc = _verify_release_under_lock(
                    abs_state,
                    cfg_pre=cfg_pre,
                    release_dir=release_dir,
                    revoked_versions=revoked_versions,
                    current_time=current_time,
                    enforce_push_only_consent=True,
                )
                if dry_run:
                    return {
                        **vc.result_base,
                        "status": "dry_run",
                        "would_change": (not vc.current_already_matches) or vc.root_rotated or vc.current_damaged,
                    }
                return _commit_verified_generation_locked(
                    abs_state,
                    vc,
                    current_time=current_time,
                    projection_out=abs_proj,
                    policy_symlink=abs_pol,
                )
            except DeviceValidateError as err:
                if record_rejects and not dry_run and err.code not in ("lock_timeout", "usage_error"):
                    _record_rejection(abs_state, err=err, now=current_time)
                raise
            except OSError as exc:
                err = DeviceValidateError(f"REFUSED: filesystem error during apply: {exc}", code="io_error")
                if record_rejects and not dry_run:
                    _record_rejection(abs_state, err=err, now=current_time)
                raise err from exc


def _will_update_pinned_owners(
    vc: _VerifiedRelease,
    *,
    is_readoption: bool,
    is_per_change: bool,
) -> bool:
    """Return True iff this activation explicitly authorizes replacing independent witness `pinned_owners` (R9 H2 + R8 H2)."""
    if not is_per_change:
        return False
    if vc.prior_goal_doc is None or is_readoption:
        return True
    return _extract_owners_for_authority_pin(vc.cfg, vc.prior_goal_doc) != _extract_owners_for_authority_pin(
        vc.cfg, vc.goal_doc
    )


def render_change_briefing(
    vc: _VerifiedRelease,
    *,
    baseline_goal: dict[str, Any] | None,
    diff: dict[str, Any] | None,
    ceremony_class: str,
    is_readoption: bool = False,
    updates_recovery_owners: bool = False,
    briefing_format_version: int = 2,
) -> tuple[dict[str, Any], str]:
    """Build a deterministic, pure-stdlib Step 9 briefing document and its JCS SHA-256 digest (R10 M4 + R9 H2)."""
    is_first = baseline_goal is None
    baseline_sha = _AE.canonical_sha256(baseline_goal) if baseline_goal is not None else None
    proposed_sha = _AE.canonical_sha256(vc.goal_doc)
    tp = vc.goal_doc["domains"]["device-trust"]["entries"]["trust-policy"]["consent"]
    mode_label = "first adoption" if is_first else ("re-adoption" if is_readoption else "update")
    summary_lines: list[str] = [
        f"Host: {vc.cfg.host_id} ({vc.cfg.host_key})",
        f"Release: v{vc.prev_hwm.targets_version if vc.prev_hwm is not None else 0} -> v{vc.rel_ver} (targets={vc.tgt_sha[:16]})",
        f"Mode: {mode_label} (ceremony_class={ceremony_class})",
        f"Trust policy: tier={tp['tier']}, local_yes_required={str(tp['local_yes_required']).lower()}",
    ]
    if updates_recovery_owners:
        summary_lines.append("Recovery authority: replaces independent witness pinned_owners with proposed goal owners")
    initial_scope: dict[str, Any] | None = None
    if is_first:
        managed_domains, delib_unmanaged_domains, not_migrated_domains = _extract_managed_domains(vc.goal_doc)
        scope_domains: dict[str, Any] = {}
        entry_lines: list[str] = []
        raw_domains = vc.goal_doc.get("domains", {})
        for dom_name in managed_domains:
            dom_obj = raw_domains[dom_name]
            entries = dom_obj.get("entries", {}) if isinstance(dom_obj, Mapping) else {}
            dom_entries: dict[str, Any] = {}
            if isinstance(entries, Mapping):
                for kind_name in sorted(entries.keys()):
                    kind_map = entries[kind_name]
                    if isinstance(kind_map, Mapping):
                        dom_entries[kind_name] = {
                            eid: kind_map[eid] for eid in sorted(kind_map.keys())
                        }
                        for eid in sorted(kind_map.keys()):
                            entry_lines.append(f"  + [initial] {dom_name}/{kind_name}:{eid}")
            scope_domains[dom_name] = {
                "coverage": dom_obj.get("coverage"),
                "entries": dom_entries,
            }
        initial_scope = {
            "managed_domains": managed_domains,
            "deliberately_unmanaged_domains": delib_unmanaged_domains,
            "not_yet_migrated_domains": not_migrated_domains,
            "domains": scope_domains,
        }
        summary_lines.append(
            f"Initial managed domains ({len(managed_domains)}): {', '.join(managed_domains)}"
        )
        if delib_unmanaged_domains:
            summary_lines.append(
                f"Deliberately-unmanaged domains ({len(delib_unmanaged_domains)}): {', '.join(delib_unmanaged_domains)}"
            )
        if not_migrated_domains:
            summary_lines.append(
                f"Not-yet-migrated domains ({len(not_migrated_domains)}): {', '.join(not_migrated_domains)}"
            )
        summary_lines.extend(entry_lines[:64])
        if len(entry_lines) > 64:
            summary_lines.append(f"  ... ({len(entry_lines) - 64} more initial entry/entries)")
    elif diff is not None:
        hunks = diff.get("hunks", {})
        cov = diff.get("coverage_changes", {})
        hunk_items: list[str] = []
        if isinstance(hunks, Mapping):
            for dom_name in sorted(hunks.keys()):
                dom_map = hunks[dom_name]
                if not isinstance(dom_map, Mapping):
                    continue
                for kind_name in sorted(dom_map.keys()):
                    kind_map = dom_map[kind_name]
                    if not isinstance(kind_map, Mapping):
                        continue
                    for eid in sorted(kind_map.keys()):
                        entry_diff = kind_map[eid]
                        if isinstance(entry_diff, Mapping):
                            has_old = "old" in entry_diff
                            has_new = "new" in entry_diff
                            op = "modify" if (has_old and has_new) else ("add" if has_new else "remove")
                        else:
                            op = "change"
                        hunk_items.append(f"  - [{op}] {dom_name}/{kind_name}:{eid}")
        summary_lines.append(f"Authoritative diff: {len(hunk_items)} hunk(s), {len(cov)} coverage change(s)")
        summary_lines.extend(hunk_items[:32])
        if len(hunk_items) > 32:
            summary_lines.append(f"  ... ({len(hunk_items) - 32} more hunk(s))")
    briefing_doc: dict[str, Any] = {
        "schema_version": SUPPORTED_GOAL_SCHEMA_VERSION,
        "host": vc.cfg.host_key,
        "host_id": vc.cfg.host_id,
        "old_release_version": vc.prev_hwm.targets_version if vc.prev_hwm is not None else None,
        "new_release_version": vc.rel_ver,
        "targets_sha256": vc.tgt_sha,
        "policy_tar_sha256": vc.policy_sha,
        "projection_sha256": vc.proj_sha,
        "baseline_sha256": baseline_sha,
        "proposed_sha256": proposed_sha,
        "ceremony_class": ceremony_class,
        "is_first_adoption": is_first,
        "consent_tier": tp["tier"],
        "local_yes_required": tp["local_yes_required"],
        "initial_scope": initial_scope,
        "diff": diff,
        "summary": summary_lines,
    }
    if briefing_format_version >= 2:
        briefing_doc["is_readoption"] = bool(is_readoption)
        briefing_doc["updates_recovery_owners"] = bool(updates_recovery_owners)
    return briefing_doc, _AE.canonical_sha256(briefing_doc)


def _extract_baseline_roles_or_empty(goal_doc: dict[str, Any], host_key: str) -> dict[str, str]:
    try:
        return _AE.extract_baseline_roles(goal_doc, host_key)
    except _AE.TrustRootError as exc:
        if exc.code == "missing_trust_root":
            return {}
        raise _map_enforcement_error(exc) from exc
    except _AE.EnforcementError as exc:
        raise _map_enforcement_error(exc) from exc


def _validate_owner_adoptability_before_provision(
    vc: _VerifiedRelease,
    *,
    is_readoption: bool = False,
) -> None:
    """Validate that an independent owner can complete adoption BEFORE irreversible store provisioning (H6)."""
    proposed_roles = _extract_baseline_roles_or_empty(vc.goal_doc, vc.cfg.host_key)
    if vc.prior_goal_doc is None:
        if not vc.cfg.bootstrap_owner_keys:
            raise DeviceValidateError(
                "REFUSED: first adoption requires configured bootstrap_owner_keys before provisioning Step 9 store",
                code="missing_bootstrap_authority",
            )
        boot_set = set(vc.cfg.bootstrap_owner_keys)
        if not any(proposed_roles.get(k) == "owner" for k in boot_set):
            raise DeviceValidateError(
                "REFUSED: no configured bootstrap_owner_key is present with role 'owner' in proposed goal",
                code="signer_not_owner",
            )
        return
    prior_roles = _extract_baseline_roles_or_empty(vc.prior_goal_doc, vc.cfg.host_key)
    if any(r == "owner" for r in prior_roles.values()):
        return
    # Ownerless legacy Step 6 operator baseline: refuse ordinary propose before provisioning so device is never locked!
    if not is_readoption:
        raise DeviceValidateError(
            "REFUSED: active Step 6 baseline has no owner advisor-key; ordinary Step 9 enrollment would lock this device "
            "(either push an operator release adding an owner key, or pass --is-readoption with configured bootstrap_owner_keys)",
            code="ownerless_baseline",
        )
    if not vc.cfg.bootstrap_owner_keys:
        raise DeviceValidateError(
            "REFUSED: ownerless legacy baseline transition requires configured bootstrap_owner_keys",
            code="missing_bootstrap_authority",
        )
    boot_set = set(vc.cfg.bootstrap_owner_keys)
    if not any(proposed_roles.get(k) == "owner" for k in boot_set):
        raise DeviceValidateError(
            "REFUSED: no configured bootstrap_owner_key is present with role 'owner' in proposed goal",
            code="signer_not_owner",
        )


def propose_release(
    state_dir: Path,
    *,
    release_source: Path | bytes,
    is_bundle: bool = False,
    revoked_versions: Sequence[int] = (),
    confirmed_domains: Sequence[str] | None = None,
    is_readoption: bool = False,
    rollback_anchor: Any | None = None,
    rollback_anchor_path: Path | None = None,
    allow_same_fs_anchor: bool = False,
    max_store_bytes: int = _AE.MAX_STORE_FILE_BYTES,
    lock_timeout: float = 30.0,
    now: datetime.datetime | None = None,
    before_anchor_hook: Any | None = None,
) -> dict[str, Any]:
    """Step 9 `propose`: verify TUF + goal file, compute authoritative diff + briefing, and issue an anchor-bound nonce.

    Never promotes `current`, `hwm.json`, `trusted-root.json`, or `projection_out`.
    """
    abs_state = _resolve_state_dir(state_dir, must_exist=True)

    with _staged_release_dir(
        abs_state,
        release_source=release_source,
        is_bundle=is_bundle,
        read_only=False,
        lock_timeout=lock_timeout,
    ) as (cfg_pre, release_dir, exclude_name):
        with _acquire_state_lock(abs_state, nonblocking=False, timeout_seconds=lock_timeout):
            # H7: Sample production UTC clock inside lock at the decision point!
            current_time = now or datetime.datetime.now(datetime.timezone.utc)
            _cleanup_abandoned_staging(
                abs_state / "staging",
                exclude_name=exclude_name,
                nonblocking=True,
            )
            vc = _verify_release_under_lock(
                abs_state,
                cfg_pre=cfg_pre,
                release_dir=release_dir,
                revoked_versions=revoked_versions,
                current_time=current_time,
                enforce_push_only_consent=False,
            )

            indep_enrolled = _check_independent_enrollment_witness(
                abs_state,
                vc.cfg,
                rollback_anchor=rollback_anchor,
                rollback_anchor_path=rollback_anchor_path,
                allow_same_fs_anchor=allow_same_fs_anchor,
                allow_provisioning_pending=True,
            )
            enrolled_or_consented = (
                _is_consent_enrolled(abs_state)
                or indep_enrolled
                or _goal_requires_local_consent(vc.prior_goal_doc)
            )
            host_content_identical = (
                vc.prior_meta is not None
                and not vc.current_damaged
                and hmac.compare_digest(vc.goal_sha, vc.prior_meta.goal_sha256)
                and hmac.compare_digest(vc.policy_sha, vc.prior_meta.policy_tar_sha256)
                and hmac.compare_digest(vc.proj_sha, vc.prior_meta.projection_sha256)
            )

            baseline_goal = vc.prior_goal_doc
            proposed_sha = _AE.canonical_sha256(vc.goal_doc)
            baseline_sha = _AE.canonical_sha256(baseline_goal) if baseline_goal is not None else None

            if enrolled_or_consented or _is_approval_store_present(abs_state):
                store = _open_approval_store(
                    abs_state,
                    vc.cfg,
                    create_if_missing=False,
                    resume_provisioning=True,
                    baseline_goal=vc.prior_goal_doc,
                    current_hwm=vc.prev_hwm,
                    rollback_anchor=rollback_anchor,
                    rollback_anchor_path=rollback_anchor_path,
                    allow_same_fs_anchor=allow_same_fs_anchor,
                    now=current_time,
                    max_store_bytes=max_store_bytes,
                )
                _check_approval_parity(store, vc.prior_goal_doc, current_hwm=vc.prev_hwm, allow_pending=False)
                if host_content_identical:
                    needs_meta_refresh = (
                        not vc.same_release_as_hwm
                        or vc.root_rotated
                        or (vc.prev_hwm != vc.verified.next_high_water_mark)
                    )
                    return {
                        **vc.result_base,
                        "status": "metadata_refresh_only" if needs_meta_refresh else "already_applied",
                        "baseline_sha256": baseline_sha,
                        "proposed_sha256": proposed_sha,
                        "requires_consent": _goal_requires_local_consent(vc.goal_doc),
                    }
                # R13 M3 + R12 M2 + R7 M5 + R6 M4: Preflight file-anchor witness size using the EXACT same
                # owner-transition decision as `accept_release` so divergent goal owners on an unrelated update
                # budget the preserved `pinned_owners` rather than rejecting as a new owner admission!
                cur_w_prop = store.anchor.read_witness() if isinstance(store.anchor, _StrictFileRollbackAnchor) else None
                prop_updates_owners = _will_update_pinned_owners(
                    vc,
                    is_readoption=is_readoption,
                    is_per_change=True,
                )
                prop_owners_budget = _extract_owners_for_authority_pin(vc.cfg, vc.goal_doc)
                if not prop_updates_owners and isinstance(cur_w_prop, dict) and isinstance(cur_w_prop.get("pinned_owners"), list):
                    prop_owners_budget = list(cur_w_prop["pinned_owners"])
                _validate_anchor_witness_size_budget(
                    vc.cfg,
                    owners=prop_owners_budget,
                    anchor=store.anchor,
                    existing_witness=cur_w_prop,
                )
            else:
                if host_content_identical:
                    needs_meta_refresh = (
                        not vc.same_release_as_hwm
                        or vc.root_rotated
                        or (vc.prev_hwm != vc.verified.next_high_water_mark)
                    )
                    return {
                        **vc.result_base,
                        "status": "metadata_refresh_only" if needs_meta_refresh else "already_applied",
                        "baseline_sha256": baseline_sha,
                        "proposed_sha256": proposed_sha,
                        "requires_consent": _goal_requires_local_consent(vc.goal_doc),
                    }
                _validate_owner_adoptability_before_provision(vc, is_readoption=is_readoption)
                # R13 M2 + R7 M5 + R6 M4: Defer backend resolution & size preflight until provisioning is actually needed;
                # honor a verified matching pending provisioning witness for pre-v0 upgrade continuity!
                selected_anchor = _resolve_rollback_anchor(
                    abs_state,
                    vc.cfg,
                    rollback_anchor=rollback_anchor,
                    rollback_anchor_path=rollback_anchor_path,
                    allow_same_fs_anchor=allow_same_fs_anchor,
                    create_parent=False,
                )
                cur_w_sel: dict[str, Any] | None = None
                if isinstance(selected_anchor, _StrictFileRollbackAnchor):
                    try:
                        w_sel = selected_anchor.read_witness()
                        if (
                            isinstance(w_sel, dict)
                            and w_sel.get("provisioning_pending") is True
                            and w_sel.get("store_generation") is None
                            and w_sel.get("enrolled") is not True
                        ):
                            cur_w_sel = w_sel
                    except _AE.EnforcementError as exc:
                        raise _map_enforcement_error(exc) from exc
                _validate_anchor_witness_size_budget(
                    vc.cfg,
                    owners=_extract_owners_for_authority_pin(vc.cfg, vc.goal_doc),
                    anchor=selected_anchor,
                    existing_witness=cur_w_sel,
                )

            # H4 + M5: Validate first-adoption confirmed_domains against managed domains only!
            norm_confirmed: list[str] | None = None
            if baseline_goal is None:
                actual_managed, _delib_unmanaged, _not_mig = _extract_managed_domains(vc.goal_doc)
                if confirmed_domains is not None:
                    norm_confirmed = sorted(set(confirmed_domains))
                    if norm_confirmed != actual_managed:
                        raise DeviceValidateError(
                            f"REFUSED: confirmed_domains {norm_confirmed!r} does not match initial managed domains {actual_managed!r}",
                            code="initial_domains_mismatch",
                        )

            if baseline_goal is None:
                diff = None
                ceremony_class = "baseline"
            elif is_readoption:
                if vc.goal_doc["schema_version"] < baseline_goal["schema_version"]:
                    raise DeviceValidateError(
                        "REFUSED: downward schema_version during re-adoption",
                        code="downward_version_bump",
                    )
                try:
                    diff = _AE.compute_authoritative_diff(baseline_goal, vc.goal_doc, vc.cfg.host_key)
                except _AE.EnforcementError as exc:
                    raise _map_enforcement_error(exc) from exc
                ceremony_class = "baseline"
            else:
                try:
                    diff = _AE.compute_authoritative_diff(baseline_goal, vc.goal_doc, vc.cfg.host_key)
                    ceremony_class, _classes = _AE.analyze_diff_classes(diff)
                except _AE.EnforcementError as exc:
                    raise _map_enforcement_error(exc) from exc

            if not (enrolled_or_consented or _is_approval_store_present(abs_state)):
                store = _open_approval_store(
                    abs_state,
                    vc.cfg,
                    create_if_missing=True,
                    resume_provisioning=True,
                    baseline_goal=vc.prior_goal_doc,
                    current_hwm=vc.prev_hwm,
                    rollback_anchor=rollback_anchor,
                    rollback_anchor_path=rollback_anchor_path,
                    allow_same_fs_anchor=allow_same_fs_anchor,
                    now=current_time,
                    max_store_bytes=max_store_bytes,
                    before_anchor_hook=before_anchor_hook,
                )
                _check_approval_parity(store, vc.prior_goal_doc, current_hwm=vc.prev_hwm, allow_pending=False)

            enforcer = _AE.ApprovalEnforcer(vc.cfg.host_key, store)
            updates_recovery_owners = _will_update_pinned_owners(
                vc,
                is_readoption=is_readoption,
                is_per_change=True,
            )
            briefing_doc, briefing_sha = render_change_briefing(
                vc,
                baseline_goal=baseline_goal,
                diff=diff,
                ceremony_class=ceremony_class,
                is_readoption=is_readoption,
                updates_recovery_owners=updates_recovery_owners,
            )
            # R9 H2 + H2: Commit exact release & recovery-owner transition binding directly inside the anchored ReplayStore nonce entry!
            release_binding = {
                "targets_version": vc.rel_ver,
                "targets_sha256": vc.tgt_sha,
                "policy_tar_sha256": vc.policy_sha,
                "proposed_sha256": proposed_sha,
                "briefing_sha256": briefing_sha,
                "ceremony_class": ceremony_class,
                "is_readoption": bool(is_readoption),
                "updates_recovery_owners": bool(updates_recovery_owners),
                "confirmed_domains": norm_confirmed,
            }
            try:
                nonce = enforcer.issue_per_change_nonce(
                    proposed_sha256=proposed_sha,
                    ceremony_class=ceremony_class,
                    now_utc=current_time,
                    release_binding=release_binding,
                )
            except _AE.EnforcementError as exc:
                raise _map_enforcement_error(exc) from exc

            return {
                **vc.result_base,
                "status": "proposed",
                "is_first_adoption": baseline_goal is None,
                "requires_consent": _goal_requires_local_consent(vc.goal_doc),
                "baseline_sha256": baseline_sha,
                "proposed_sha256": proposed_sha,
                "ceremony_class": ceremony_class,
                "nonce": nonce,
                "briefing_sha256": briefing_sha,
                "briefing": briefing_doc,
                "diff": diff,
            }


def _sample_utc(
    now: datetime.datetime | None,
    clock_fn: Any | None = None,
) -> datetime.datetime:
    """Return injected test clock `now`, custom `clock_fn()`, or live UTC time (R4 M5)."""
    if now is not None:
        return now
    if clock_fn is not None:
        return clock_fn()
    return datetime.datetime.now(datetime.timezone.utc)


def _recheck_release_freshness_at_decision(
    vc: _VerifiedRelease,
    decision_time: datetime.datetime,
) -> None:
    """Re-verify TUF role expiry against a freshly sampled locked decision-time UTC clock (R4 M5)."""
    for role_name, exp_dt in (
        ("root", vc.verified.root.expires),
        ("timestamp", vc.verified.timestamp_expires),
        ("snapshot", vc.verified.snapshot_expires),
        ("targets", vc.verified.targets.expires),
    ):
        if decision_time >= exp_dt:
            raise DeviceValidateError(
                f"REFUSED: TUF {role_name}.json expired before authorization decision ({exp_dt.isoformat()})",
                code="tuf_expired",
            )


def _build_hold_display_binding(
    vc: _VerifiedRelease,
    *,
    briefing_sha256: str,
    briefing_format_version: int = 2,
    include_format_version: bool | None = None,
) -> dict[str, Any]:
    """Bind a hold display acknowledgment to the exact release identity, briefing format version, and digest (R11 M2 + R10 M4 + R4 H4)."""
    binding: dict[str, Any] = {
        "targets_version": vc.rel_ver,
        "targets_sha256": vc.tgt_sha,
        "policy_tar_sha256": vc.policy_sha,
        "goal_sha256": vc.goal_sha,
        "briefing_sha256": briefing_sha256,
    }
    emit_tag = (briefing_format_version >= 2) if include_format_version is None else bool(include_format_version)
    if emit_tag:
        binding["briefing_format_version"] = briefing_format_version
    return binding


def accept_release(
    state_dir: Path,
    *,
    release_source: Path | bytes,
    record_bytes: bytes,
    is_bundle: bool = False,
    projection_out: Path | None = None,
    policy_symlink: Path | None = None,
    revoked_versions: Sequence[int] = (),
    confirmed_domains: Sequence[str] | None = None,
    rollback_anchor: Any | None = None,
    rollback_anchor_path: Path | None = None,
    allow_same_fs_anchor: bool = False,
    max_store_bytes: int = _AE.MAX_STORE_FILE_BYTES,
    lock_timeout: float = 30.0,
    record_rejects: bool = True,
    now: datetime.datetime | None = None,
    clock_fn: Any | None = None,
    now_mono: float | None = None,
    boot_epoch: str | None = None,
    display_confirmed: bool = False,
    briefing_sha256: str | None = None,
    is_readoption: bool = False,
    before_replace_hook: Any | None = None,
    before_anchor_hook: Any | None = None,
    before_apply_hook: Any | None = None,
    after_hwm_hook: Any | None = None,
    after_gen_rename_hook: Any | None = None,
    after_current_swap_hook: Any | None = None,
    before_publish_hook: Any | None = None,
) -> dict[str, Any]:
    """Step 9 `accept`: verify signed TUF release, enforce signed approval record via `approval_enforce.py`, and activate atomically."""
    abs_state = _resolve_state_dir(state_dir, must_exist=True)
    # R4 H3 + M2: Convert relative output paths without realpath collapse and validate original ancestors BEFORE reserving tx!
    abs_proj = _resolve_output_abs_path(projection_out, label="projection_out")
    abs_pol = _resolve_output_abs_path(policy_symlink, label="policy_symlink")

    with _staged_release_dir(
        abs_state,
        release_source=release_source,
        is_bundle=is_bundle,
        read_only=False,
        lock_timeout=lock_timeout,
    ) as (cfg_pre, release_dir, exclude_name):
        with (
            _acquire_state_lock(abs_state, nonblocking=False, timeout_seconds=lock_timeout),
            _acquire_output_locks((abs_proj, abs_pol), nonblocking=False, timeout_seconds=lock_timeout),
        ):
            verify_time = _sample_utc(now, clock_fn)
            current_time = verify_time
            _cleanup_abandoned_staging(
                abs_state / "staging",
                exclude_name=exclude_name,
                nonblocking=True,
            )
            try:
                vc = _verify_release_under_lock(
                    abs_state,
                    cfg_pre=cfg_pre,
                    release_dir=release_dir,
                    revoked_versions=revoked_versions,
                    current_time=verify_time,
                    enforce_push_only_consent=False,
                )
                try:
                    rec_doc = _AE.parse_strict_json(record_bytes)
                    rec_shape = _AE.validate_approval_record_shape(rec_doc)
                except _AE.EnforcementError as exc:
                    raise _map_enforcement_error(exc) from exc

                record_kind = rec_shape["record_kind"]
                if record_kind not in ("per-change", "standing-application"):
                    raise DeviceValidateError(
                        f"REFUSED: accept expects 'per-change' or 'standing-application', got {record_kind!r} (use `enroll` for standing-enrollment)",
                        code="wrong_record_kind",
                    )

                store = _open_approval_store(
                    abs_state,
                    vc.cfg,
                    create_if_missing=False,
                    rollback_anchor=rollback_anchor,
                    rollback_anchor_path=rollback_anchor_path,
                    allow_same_fs_anchor=allow_same_fs_anchor,
                    now=verify_time,
                    max_store_bytes=max_store_bytes,
                )
                snap_before = _check_approval_parity(store, vc.prior_goal_doc, current_hwm=vc.prev_hwm, allow_pending=False)

                authoritative_diff: dict[str, Any] | None = None
                if vc.prior_goal_doc is not None:
                    try:
                        authoritative_diff = _AE.compute_authoritative_diff(
                            vc.prior_goal_doc, vc.goal_doc, vc.cfg.host_key
                        )
                    except _AE.EnforcementError as exc:
                        raise _map_enforcement_error(exc) from exc

                # R9 H2 + R8 H2: Determine recovery-owner transition decision ONCE via shared helper
                # so briefing digest, nonce release_binding, and actuation/reconciliation ALWAYS agree!
                update_pinned_owners = _will_update_pinned_owners(
                    vc,
                    is_readoption=is_readoption,
                    is_per_change=(record_kind == "per-change"),
                )

                # H2, H3, H4, M5: Pre-consumption verification for per-change records (preserving Item 18 hold-override reject!).
                if record_kind == "per-change":
                    is_hold_override_reject = (
                        rec_shape["verdict"] == "reject"
                        and rec_shape["proposed_sha256"] in snap_before.get("pending_holds", {})
                    )
                    if not is_hold_override_reject:
                        if vc.prior_goal_doc is None:
                            expected_cc = "baseline"
                            if rec_shape["verdict"] == "accept":
                                actual_managed, _delib_unmanaged, _not_mig = _extract_managed_domains(vc.goal_doc)
                                if not confirmed_domains:
                                    raise DeviceValidateError(
                                        f"REFUSED: first adoption accept requires explicit --confirmed-domain enumeration "
                                        f"matching initial managed domains {actual_managed!r}",
                                        code="initial_domains_unconfirmed",
                                    )
                                if sorted(set(confirmed_domains)) != actual_managed:
                                    raise DeviceValidateError(
                                        f"REFUSED: confirmed_domains {sorted(set(confirmed_domains))!r} does not match "
                                        f"initial managed domains {actual_managed!r}",
                                        code="initial_domains_mismatch",
                                    )
                        elif is_readoption:
                            expected_cc = "baseline"
                        else:
                            assert authoritative_diff is not None
                            try:
                                expected_cc, _classes = _AE.analyze_diff_classes(authoritative_diff)
                            except _AE.EnforcementError as exc:
                                raise _map_enforcement_error(exc) from exc

                        _exp_brief, expected_briefing_sha = render_change_briefing(
                            vc,
                            baseline_goal=vc.prior_goal_doc,
                            diff=authoritative_diff,
                            ceremony_class=expected_cc,
                            is_readoption=is_readoption,
                            updates_recovery_owners=update_pinned_owners,
                        )
                        # R9 H2: Check anchored release_binding mode (`is_readoption` & `updates_recovery_owners`),
                        # then signed `briefing_sha256`, then full release identity BEFORE reservation!
                        out_nonces = snap_before.get("outstanding_nonces", {})
                        matched_entry = None
                        for nk, nval in out_nonces.items():
                            if hmac.compare_digest(nk.encode("utf-8"), rec_shape["nonce"].encode("utf-8")):
                                matched_entry = nval
                                break
                        binding: dict[str, Any] | None = None
                        if matched_entry is not None:
                            raw_binding = matched_entry.get("release_binding")
                            if not isinstance(raw_binding, dict):
                                raise DeviceValidateError(
                                    "REFUSED: outstanding nonce is missing required anchored release_binding",
                                    code="missing_release_binding",
                                )
                            binding = raw_binding
                            if bool(binding.get("is_readoption", False)) != bool(is_readoption) or (
                                "updates_recovery_owners" in binding
                                and bool(binding["updates_recovery_owners"]) != bool(update_pinned_owners)
                            ):
                                raise DeviceValidateError(
                                    "REFUSED: delivery mode (is_readoption / recovery-owner transition) disagrees with issued proposal nonce binding",
                                    code="proposal_mode_mismatch",
                                )
                        if "briefing_sha256" in rec_shape:
                            if not hmac.compare_digest(rec_shape["briefing_sha256"], expected_briefing_sha):
                                raise DeviceValidateError(
                                    "REFUSED: signed briefing_sha256 does not match authoritative briefing for this release",
                                    code="briefing_sha256_mismatch",
                                )
                        if binding is not None:
                            if (
                                binding.get("targets_version") != vc.rel_ver
                                or not hmac.compare_digest(str(binding.get("targets_sha256", "")), vc.tgt_sha)
                                or not hmac.compare_digest(str(binding.get("policy_tar_sha256", "")), vc.policy_sha)
                                or not hmac.compare_digest(str(binding.get("briefing_sha256", "")), expected_briefing_sha)
                            ):
                                raise DeviceValidateError(
                                    "REFUSED: release identity does not match the release proposed for this nonce",
                                    code="proposal_release_mismatch",
                                )

                # R4 H4: standing-application with display_confirmed=True MUST bind exact verified briefing_sha256!
                standing_display_binding: dict[str, Any] | None = None
                if record_kind == "standing-application" and display_confirmed:
                    if not isinstance(briefing_sha256, str) or not _AE.SHA256_RE.match(briefing_sha256):
                        raise DeviceValidateError(
                            "REFUSED: accept --display-confirmed requires --briefing-sha256 matching this release's authoritative briefing",
                            code="usage_error",
                            exit_code=EXIT_USAGE,
                        )
                    if vc.prior_goal_doc is None or authoritative_diff is None:
                        raise DeviceValidateError(
                            "REFUSED: standing-application requires an active baseline",
                            code="first_adoption_disallowed",
                        )
                    try:
                        st_cc, _classes = _AE.analyze_diff_classes(authoritative_diff)
                    except _AE.EnforcementError as exc:
                        raise _map_enforcement_error(exc) from exc
                    _st_brief, exp_st_brief_sha = render_change_briefing(
                        vc,
                        baseline_goal=vc.prior_goal_doc,
                        diff=authoritative_diff,
                        ceremony_class=st_cc,
                    )
                    if not hmac.compare_digest(briefing_sha256, exp_st_brief_sha):
                        raise DeviceValidateError(
                            "REFUSED: acknowledged briefing_sha256 does not match authoritative briefing for this held release",
                            code="briefing_sha256_mismatch",
                        )
                    standing_display_binding = _build_hold_display_binding(vc, briefing_sha256=exp_st_brief_sha)

                # R12 M2 + R6 M4 + R5 M5: Preflight serialized anchor witness size ONLY for file-backed anchor BEFORE reservation!
                owners_for_budget = _extract_owners_for_authority_pin(vc.cfg, vc.goal_doc)
                cur_w_acc = store.anchor.read_witness() if isinstance(store.anchor, _StrictFileRollbackAnchor) else None
                if not update_pinned_owners and isinstance(cur_w_acc, dict) and isinstance(cur_w_acc.get("pinned_owners"), list):
                    owners_for_budget = list(cur_w_acc["pinned_owners"])
                _validate_anchor_witness_size_budget(
                    vc.cfg,
                    owners=owners_for_budget,
                    anchor=store.anchor,
                    existing_witness=cur_w_acc,
                )

                # H6 + M2 + M6 + R8 H2: Embed authenticated transaction metadata & owner-update policy in anchored pending_actuation!
                device_tx = _build_device_tx(
                    vc,
                    kind="release_activation",
                    projection_out=abs_proj,
                    policy_symlink=abs_pol,
                    update_pinned_owners=update_pinned_owners,
                )

                # R4 M5: Re-sample decision-time UTC clock IMMEDIATELY before locked enforcement & re-check TUF freshness!
                decision_time = _sample_utc(now, clock_fn)
                current_time = decision_time
                if decision_time > verify_time:
                    _recheck_release_freshness_at_decision(vc, decision_time)

                commit_result_box: list[dict[str, Any]] = []
                actuation_id_box: list[str | None] = [None]

                def _actuate_verified(_approved_goal: dict[str, Any]) -> None:
                    cur_snap = store.inspect_readonly(allow_voided=False, require_private=True)
                    pa_now = cur_snap.get("pending_actuation")
                    act_id = pa_now["actuation_id"] if isinstance(pa_now, dict) else None
                    actuation_id_box[0] = act_id
                    commit_result_box.append(
                        _commit_verified_generation_locked(
                            abs_state,
                            vc,
                            current_time=decision_time,
                            projection_out=abs_proj,
                            policy_symlink=abs_pol,
                            actuation_id=act_id,
                            after_hwm_hook=after_hwm_hook,
                            after_gen_rename_hook=after_gen_rename_hook,
                            after_current_swap_hook=after_current_swap_hook,
                        )
                    )
                    # R8 H2 + R6 H1 + R4 H2: Atomically pin new baseline hash & full HWM; replace `pinned_owners`
                    # ONLY when this transaction performed an explicitly authorized owner transition!
                    if isinstance(store.anchor, _StrictFileRollbackAnchor):
                        store.anchor.set_authority_pin(
                            baseline_sha256=_AE.canonical_sha256(vc.goal_doc),
                            owners=_extract_owners_for_authority_pin(vc.cfg, vc.goal_doc) if update_pinned_owners else None,
                            hwm=vc.verified.next_high_water_mark.to_dict(),
                            update_hwm=True,
                        )

                enforcer = _AE.ApprovalEnforcer(
                    vc.cfg.host_key,
                    store,
                    apply_callback=_actuate_verified,
                )

                try:
                    if record_kind == "per-change":
                        res = enforcer.process_per_change(
                            record_bytes,
                            proposed_goal=vc.goal_doc,
                            diff=authoritative_diff,
                            now_utc=decision_time,
                            bootstrap_owner_keys=vc.cfg.bootstrap_owner_keys,
                            is_readoption=is_readoption,
                            device_tx=device_tx,
                            before_replace_hook=before_replace_hook,
                            before_anchor_hook=before_anchor_hook,
                            before_apply_hook=before_apply_hook,
                            before_publish_hook=before_publish_hook,
                        )
                        if res.decision == "applied":
                            _clear_prepared_generations(abs_state, actuation_id=actuation_id_box[0])
                            committed = commit_result_box[0] if commit_result_box else vc.result_base
                            return {
                                **committed,
                                "status": committed.get("status", "applied"),
                                "decision": res.decision,
                                "approval_seq": res.approval_seq,
                                "proposed_sha256": res.proposed_sha256,
                            }
                        return {
                            **vc.result_base,
                            "status": res.decision,
                            "decision": res.decision,
                            "approval_seq": res.approval_seq,
                            "proposed_sha256": res.proposed_sha256,
                            "cancelled_holds": list(res.cancelled_holds),
                        }

                    # standing-application
                    eff_mono: float | None = now_mono
                    eff_epoch: str | None = boot_epoch
                    if display_confirmed and (eff_mono is None or eff_epoch is None):
                        eff_mono, eff_epoch = _resolve_mono_and_boot_epoch(now_mono, boot_epoch)
                    app_res = enforcer.process_standing_application(
                        record_bytes,
                        proposed_goal=vc.goal_doc,
                        diff=authoritative_diff,
                        now_utc=decision_time,
                        now_mono=eff_mono,
                        boot_epoch=eff_epoch,
                        display_confirmed=display_confirmed,
                        display_binding=standing_display_binding,
                        is_readoption=is_readoption,
                        device_tx=device_tx,
                        before_replace_hook=before_replace_hook,
                        before_anchor_hook=before_anchor_hook,
                        before_apply_hook=before_apply_hook,
                        before_publish_hook=before_publish_hook,
                    )
                    if app_res.decision == "applied":
                        _clear_prepared_generations(abs_state, actuation_id=actuation_id_box[0])
                        committed = commit_result_box[0] if commit_result_box else vc.result_base
                        return {
                            **committed,
                            "status": committed.get("status", "applied"),
                            "decision": app_res.decision,
                            "grant_id": app_res.grant_id,
                            "generation_num": app_res.generation,
                            "application_seq": app_res.application_seq,
                            "proposed_sha256": app_res.proposed_sha256,
                        }
                    return {
                        **vc.result_base,
                        "status": app_res.decision,
                        "decision": app_res.decision,
                        "grant_id": app_res.grant_id,
                        "generation_num": app_res.generation,
                        "application_seq": app_res.application_seq,
                        "proposed_sha256": app_res.proposed_sha256,
                        "hold_id": app_res.hold_id,
                        "hold_seconds": app_res.hold_seconds,
                        "effective_mode": app_res.effective_mode,
                    }
                except _AE.EnforcementError as exc:
                    raise _map_enforcement_error(exc) from exc
            except DeviceValidateError as err:
                if record_rejects and err.code not in ("lock_timeout", "usage_error"):
                    _record_rejection(abs_state, err=err, now=current_time)
                raise
            except OSError as exc:
                err = DeviceValidateError(f"REFUSED: filesystem error during accept: {exc}", code="io_error")
                if record_rejects:
                    _record_rejection(abs_state, err=err, now=current_time)
                raise err from exc


def issue_enrollment_nonce_for_device(
    state_dir: Path,
    *,
    grant_id: str,
    mode: str,
    covered_signers: Sequence[str],
    grant_class: str,
    developer_mode: bool,
    ceremony_level: str,
    hold_seconds: int | None = None,
    not_after: str | None = None,
    rollback_anchor: Any | None = None,
    rollback_anchor_path: Path | None = None,
    allow_same_fs_anchor: bool = False,
    lock_timeout: float = 30.0,
    now: datetime.datetime | None = None,
    clock_fn: Any | None = None,
) -> dict[str, Any]:
    """Issue a single-use standing-enrollment ceremony nonce against `<state_dir>/approval` (M7 + R4 M4: validates BEFORE provisioning)."""
    abs_state = _resolve_state_dir(state_dir, must_exist=True)
    with _acquire_state_lock(abs_state, nonblocking=False, timeout_seconds=lock_timeout):
        cfg = _load_device_config(abs_state)
        hwm_path = abs_state / "hwm.json"
        if not os.path.lexists(os.fspath(hwm_path)):
            raise DeviceValidateError("REFUSED: standing-enrollment requires an applied baseline", code="no_applied_baseline")
        hwm_raw = _read_owned_state_file(abs_state, ("hwm.json",), max_bytes=65536, label="hwm.json")
        try:
            hwm = _TUF.HighWaterMarkState.from_bytes(hwm_raw)
        except _TUF.TufReleaseError as exc:
            raise DeviceValidateError(str(exc), code="integrity_error") from exc
        current = verify_current_generation(abs_state, config=cfg, hwm=hwm, require_hwm_match=True)
        if current is None:
            raise DeviceValidateError("REFUSED: standing-enrollment requires an active baseline generation", code="no_applied_baseline")
        prior_goal_doc = current[2]

        # M7 + R4 M4: Validate complete enrollment scope, signers, ceremony rank, baseline roles, AND expiry
        # against decision-time UTC BEFORE provisioning the Step 9 approval store or writing any witness!
        decision_time = _sample_utc(now, clock_fn)
        try:
            _AE.ApprovalEnforcer.validate_enrollment_nonce_request(
                host=cfg.host_key,
                grant_id=grant_id,
                mode=mode,
                covered_signers=list(covered_signers),
                grant_class=grant_class,
                developer_mode=developer_mode,
                ceremony_level=ceremony_level,
                hold_seconds=hold_seconds,
                not_after=not_after,
                baseline_goal=prior_goal_doc,
                now_utc=decision_time,
            )
        except _AE.EnforcementError as exc:
            raise _map_enforcement_error(exc) from exc

        indep_enrolled = _check_independent_enrollment_witness(
            abs_state,
            cfg,
            rollback_anchor=rollback_anchor,
            rollback_anchor_path=rollback_anchor_path,
            allow_same_fs_anchor=allow_same_fs_anchor,
            allow_provisioning_pending=True,
        )
        enrolled_or_consented = (
            _is_consent_enrolled(abs_state) or indep_enrolled or _goal_requires_local_consent(prior_goal_doc)
        )

        store = _open_approval_store(
            abs_state,
            cfg,
            create_if_missing=(not enrolled_or_consented),
            resume_provisioning=True,
            baseline_goal=prior_goal_doc,
            current_hwm=hwm,
            rollback_anchor=rollback_anchor,
            rollback_anchor_path=rollback_anchor_path,
            allow_same_fs_anchor=allow_same_fs_anchor,
            now=decision_time,
        )
        _check_approval_parity(store, prior_goal_doc, current_hwm=hwm, allow_pending=False)
        enforcer = _AE.ApprovalEnforcer(cfg.host_key, store)
        try:
            nonce = enforcer.issue_enrollment_nonce(
                grant_id=grant_id,
                mode=mode,
                covered_signers=list(covered_signers),
                grant_class=grant_class,
                developer_mode=developer_mode,
                ceremony_level=ceremony_level,
                hold_seconds=hold_seconds,
                not_after=not_after,
                now_utc=decision_time,
            )
        except _AE.EnforcementError as exc:
            raise _map_enforcement_error(exc) from exc
        return {"status": "issued", "host_key": cfg.host_key, "grant_id": grant_id, "nonce": nonce}


def enroll_standing_grant(
    state_dir: Path,
    *,
    record_bytes: bytes,
    rollback_anchor: Any | None = None,
    rollback_anchor_path: Path | None = None,
    allow_same_fs_anchor: bool = False,
    lock_timeout: float = 30.0,
    record_rejects: bool = True,
    now: datetime.datetime | None = None,
    clock_fn: Any | None = None,
) -> dict[str, Any]:
    """Process a signed `standing-enrollment` (active grant, Option B redelivery, or revocation)."""
    abs_state = _resolve_state_dir(state_dir, must_exist=True)
    with _acquire_state_lock(abs_state, nonblocking=False, timeout_seconds=lock_timeout):
        current_time = _sample_utc(now, clock_fn)
        try:
            cfg = _load_device_config(abs_state)
            hwm_path = abs_state / "hwm.json"
            if not os.path.lexists(os.fspath(hwm_path)):
                raise DeviceValidateError("REFUSED: standing-enrollment requires an applied baseline", code="no_applied_baseline")
            hwm_raw = _read_owned_state_file(abs_state, ("hwm.json",), max_bytes=65536, label="hwm.json")
            try:
                hwm = _TUF.HighWaterMarkState.from_bytes(hwm_raw)
            except _TUF.TufReleaseError as exc:
                raise DeviceValidateError(str(exc), code="integrity_error") from exc
            current = verify_current_generation(abs_state, config=cfg, hwm=hwm, require_hwm_match=True)
            if current is None:
                raise DeviceValidateError("REFUSED: standing-enrollment requires an active baseline generation", code="no_applied_baseline")
            prior_goal_doc = current[2]
            store = _open_approval_store(
                abs_state,
                cfg,
                create_if_missing=False,
                rollback_anchor=rollback_anchor,
                rollback_anchor_path=rollback_anchor_path,
                allow_same_fs_anchor=allow_same_fs_anchor,
                now=current_time,
            )
            _check_approval_parity(store, prior_goal_doc, current_hwm=hwm, allow_pending=False)
            enforcer = _AE.ApprovalEnforcer(cfg.host_key, store)
            # R4 M5: Re-sample decision-time UTC immediately before enforcement!
            decision_time = _sample_utc(now, clock_fn)
            current_time = decision_time
            try:
                receipt = enforcer.process_enrollment(record_bytes, now_utc=decision_time)
            except _AE.EnforcementError as exc:
                raise _map_enforcement_error(exc) from exc
            return {
                "status": receipt.status,
                "host_key": cfg.host_key,
                "grant_id": receipt.grant_id,
                "generation": receipt.generation,
                "grant_state": receipt.grant_state,
            }
        except DeviceValidateError as err:
            if record_rejects and err.code not in ("lock_timeout", "usage_error"):
                _record_rejection(abs_state, err=err, now=current_time)
            raise


def render_hold_briefing_for_device(
    state_dir: Path,
    *,
    release_source: Path | bytes,
    is_bundle: bool = False,
    revoked_versions: Sequence[int] = (),
    rollback_anchor: Any | None = None,
    rollback_anchor_path: Path | None = None,
    allow_same_fs_anchor: bool = False,
    lock_timeout: float = 30.0,
    now: datetime.datetime | None = None,
) -> dict[str, Any]:
    """Step 9 `hold-show`: strictly non-mutating TUF verification + authoritative briefing render (H7 + R4 L1).

    Uses `_acquire_state_lock_readonly` (never creates or chmods `<state_dir>/lock`) and does NOT
    start the hold window timer; caller displays the briefing and then invokes
    `hold-confirm --hold-id <hold_id> --briefing-sha256 <briefing_sha256>`.
    """
    abs_state = _resolve_state_dir(state_dir, must_exist=True)
    with _staged_release_dir(
        abs_state,
        release_source=release_source,
        is_bundle=is_bundle,
        read_only=True,
        lock_timeout=lock_timeout,
    ) as (cfg_pre, release_dir, _exclude_name):
        with _acquire_state_lock_readonly(abs_state) as locked:
            if not locked:
                return {
                    "status": "busy",
                    "state_dir": str(abs_state),
                    "reason": "state lock held by active apply or run",
                }
            current_time = now or datetime.datetime.now(datetime.timezone.utc)
            vc = _verify_release_under_lock(
                abs_state,
                cfg_pre=cfg_pre,
                release_dir=release_dir,
                revoked_versions=revoked_versions,
                current_time=current_time,
                enforce_push_only_consent=False,
            )
            store = _open_approval_store(
                abs_state,
                vc.cfg,
                create_if_missing=False,
                rollback_anchor=rollback_anchor,
                rollback_anchor_path=rollback_anchor_path,
                allow_same_fs_anchor=allow_same_fs_anchor,
                read_only=True,
            )
            snap = _check_approval_parity(store, vc.prior_goal_doc, current_hwm=vc.prev_hwm, allow_pending=False, read_only=True)
            proposed_sha = _AE.canonical_sha256(vc.goal_doc)
            hold = snap.get("pending_holds", {}).get(proposed_sha)
            if not isinstance(hold, dict):
                raise DeviceValidateError(
                    f"REFUSED: no pending hold exists for {proposed_sha!r}",
                    code="no_pending_hold",
                )
            diff = None
            ceremony_class = "baseline"
            if vc.prior_goal_doc is not None:
                try:
                    diff = _AE.compute_authoritative_diff(vc.prior_goal_doc, vc.goal_doc, vc.cfg.host_key)
                    ceremony_class, _classes = _AE.analyze_diff_classes(diff)
                except _AE.EnforcementError as exc:
                    raise _map_enforcement_error(exc) from exc
            briefing_doc, briefing_sha = render_change_briefing(
                vc,
                baseline_goal=vc.prior_goal_doc,
                diff=diff,
                ceremony_class=ceremony_class,
            )
            return {
                **vc.result_base,
                "status": "hold_briefing",
                "hold_id": hold.get("hold_id"),
                "hold_seconds": hold.get("hold_seconds"),
                "displayed": bool(hold.get("displayed")),
                "proposed_sha256": proposed_sha,
                "briefing_sha256": briefing_sha,
                "briefing": briefing_doc,
            }


def confirm_hold_display_for_device(
    state_dir: Path,
    *,
    release_source: Path | bytes,
    briefing_sha256: str,
    hold_id: str | None = None,
    is_bundle: bool = False,
    revoked_versions: Sequence[int] = (),
    rollback_anchor: Any | None = None,
    rollback_anchor_path: Path | None = None,
    allow_same_fs_anchor: bool = False,
    lock_timeout: float = 30.0,
    now: datetime.datetime | None = None,
    clock_fn: Any | None = None,
    now_mono: float | None = None,
    boot_epoch: str | None = None,
) -> dict[str, Any]:
    """Step 9 `hold-confirm`: bind display acknowledgment to required hold_id + release identity + briefing_sha256 (R5 H4 + M5)."""
    if not isinstance(briefing_sha256, str) or not _AE.SHA256_RE.match(briefing_sha256):
        raise DeviceValidateError(
            "REFUSED: hold-confirm requires a valid --briefing-sha256 from `hold-show`",
            code="usage_error",
            exit_code=EXIT_USAGE,
        )
    if not isinstance(hold_id, str) or not hold_id.strip():
        raise DeviceValidateError(
            "REFUSED: hold-confirm requires the exact --hold-id returned by `hold-show` to prevent replacement-hold confusion",
            code="missing_hold_id",
            exit_code=EXIT_USAGE,
        )
    abs_state = _resolve_state_dir(state_dir, must_exist=True)
    with _staged_release_dir(
        abs_state,
        release_source=release_source,
        is_bundle=is_bundle,
        read_only=False,
        lock_timeout=lock_timeout,
    ) as (cfg_pre, release_dir, exclude_name):
        with _acquire_state_lock(abs_state, nonblocking=False, timeout_seconds=lock_timeout):
            verify_time = _sample_utc(now, clock_fn)
            _cleanup_abandoned_staging(abs_state / "staging", exclude_name=exclude_name, nonblocking=True)
            vc = _verify_release_under_lock(
                abs_state,
                cfg_pre=cfg_pre,
                release_dir=release_dir,
                revoked_versions=revoked_versions,
                current_time=verify_time,
                enforce_push_only_consent=False,
            )
            store = _open_approval_store(
                abs_state,
                vc.cfg,
                create_if_missing=False,
                rollback_anchor=rollback_anchor,
                rollback_anchor_path=rollback_anchor_path,
                allow_same_fs_anchor=allow_same_fs_anchor,
                now=verify_time,
            )
            _check_approval_parity(store, vc.prior_goal_doc, current_hwm=vc.prev_hwm, allow_pending=False)
            proposed_sha = _AE.canonical_sha256(vc.goal_doc)
            diff = None
            ceremony_class = "baseline"
            if vc.prior_goal_doc is not None:
                try:
                    diff = _AE.compute_authoritative_diff(vc.prior_goal_doc, vc.goal_doc, vc.cfg.host_key)
                    ceremony_class, _classes = _AE.analyze_diff_classes(diff)
                except _AE.EnforcementError as exc:
                    raise _map_enforcement_error(exc) from exc
            briefing_doc, expected_briefing_sha = render_change_briefing(
                vc,
                baseline_goal=vc.prior_goal_doc,
                diff=diff,
                ceremony_class=ceremony_class,
            )
            if not hmac.compare_digest(briefing_sha256, expected_briefing_sha):
                raise DeviceValidateError(
                    "REFUSED: acknowledged briefing_sha256 does not match authoritative briefing for this held release",
                    code="briefing_sha256_mismatch",
                )
            display_binding = _build_hold_display_binding(vc, briefing_sha256=expected_briefing_sha)
            decision_time = _sample_utc(now, clock_fn)
            if decision_time > verify_time:
                _recheck_release_freshness_at_decision(vc, decision_time)
            # H7: Sample production monotonic clock & boot epoch INSIDE lock AFTER all verification!
            eff_mono, eff_epoch = _resolve_mono_and_boot_epoch(now_mono, boot_epoch)
            enforcer = _AE.ApprovalEnforcer(vc.cfg.host_key, store)
            try:
                confirmed_hold_id = enforcer.confirm_hold_displayed(
                    proposed_sha,
                    now_mono=eff_mono,
                    boot_epoch=eff_epoch,
                    expected_hold_id=hold_id,
                    display_binding=display_binding,
                )
            except _AE.EnforcementError as exc:
                raise _map_enforcement_error(exc) from exc
            return {
                **vc.result_base,
                "status": "hold_displayed",
                "hold_id": confirmed_hold_id,
                "proposed_sha256": proposed_sha,
                "boot_epoch": eff_epoch,
                "briefing_sha256": expected_briefing_sha,
                "briefing": briefing_doc,
            }


def complete_hold_for_device(
    state_dir: Path,
    *,
    release_source: Path | bytes,
    hold_id: str | None = None,
    is_bundle: bool = False,
    projection_out: Path | None = None,
    policy_symlink: Path | None = None,
    revoked_versions: Sequence[int] = (),
    rollback_anchor: Any | None = None,
    rollback_anchor_path: Path | None = None,
    allow_same_fs_anchor: bool = False,
    lock_timeout: float = 30.0,
    record_rejects: bool = True,
    now: datetime.datetime | None = None,
    clock_fn: Any | None = None,
    now_mono: float | None = None,
    boot_epoch: str | None = None,
    before_apply_hook: Any | None = None,
    after_hwm_hook: Any | None = None,
    after_gen_rename_hook: Any | None = None,
    after_current_swap_hook: Any | None = None,
    before_publish_hook: Any | None = None,
) -> dict[str, Any]:
    """Step 9 `hold-complete`: re-verify TUF release, display binding, and hold invariants at locked decision clock (R4 H2 + H4 + M5)."""
    abs_state = _resolve_state_dir(state_dir, must_exist=True)
    abs_proj = _resolve_output_abs_path(projection_out, label="projection_out")
    abs_pol = _resolve_output_abs_path(policy_symlink, label="policy_symlink")
    with _staged_release_dir(
        abs_state,
        release_source=release_source,
        is_bundle=is_bundle,
        read_only=False,
        lock_timeout=lock_timeout,
    ) as (cfg_pre, release_dir, exclude_name):
        with (
            _acquire_state_lock(abs_state, nonblocking=False, timeout_seconds=lock_timeout),
            _acquire_output_locks((abs_proj, abs_pol), nonblocking=False, timeout_seconds=lock_timeout),
        ):
            verify_time = _sample_utc(now, clock_fn)
            current_time = verify_time
            _cleanup_abandoned_staging(abs_state / "staging", exclude_name=exclude_name, nonblocking=True)
            try:
                vc = _verify_release_under_lock(
                    abs_state,
                    cfg_pre=cfg_pre,
                    release_dir=release_dir,
                    revoked_versions=revoked_versions,
                    current_time=verify_time,
                    enforce_push_only_consent=False,
                )
                store = _open_approval_store(
                    abs_state,
                    vc.cfg,
                    create_if_missing=False,
                    rollback_anchor=rollback_anchor,
                    rollback_anchor_path=rollback_anchor_path,
                    allow_same_fs_anchor=allow_same_fs_anchor,
                    now=verify_time,
                )
                snap_hold = _check_approval_parity(store, vc.prior_goal_doc, current_hwm=vc.prev_hwm, allow_pending=False)
                if vc.prior_goal_doc is None:
                    raise DeviceValidateError("REFUSED: hold completion requires an active baseline", code="no_applied_baseline")
                try:
                    authoritative_diff = _AE.compute_authoritative_diff(
                        vc.prior_goal_doc, vc.goal_doc, vc.cfg.host_key
                    )
                    ceremony_class, _classes = _AE.analyze_diff_classes(authoritative_diff)
                except _AE.EnforcementError as exc:
                    raise _map_enforcement_error(exc) from exc
                proposed_sha = _AE.canonical_sha256(vc.goal_doc)
                # R11 M2 + R10 M4: Both R8 (v1 digest) and R9 (v2 digest) serialized hold display_binding without
                # a `briefing_format_version` tag; R10+ tags `briefing_format_version: 2`.
                # For untagged historical bindings, match the exact stored binding against BOTH historical encodings
                # (preserving original confirmation & elapsed time only on an exact match).
                hold_entry = snap_hold.get("pending_holds", {}).get(proposed_sha)
                stored_db = hold_entry.get("display_binding") if isinstance(hold_entry, dict) else None
                stored_hid = hold_entry.get("hold_id") if isinstance(hold_entry, dict) else None
                _exp_brief_v2, expected_briefing_sha_v2 = render_change_briefing(
                    vc,
                    baseline_goal=vc.prior_goal_doc,
                    diff=authoritative_diff,
                    ceremony_class=ceremony_class,
                    briefing_format_version=2,
                )
                expected_display_binding = _build_hold_display_binding(
                    vc,
                    briefing_sha256=expected_briefing_sha_v2,
                    briefing_format_version=2,
                )
                if isinstance(stored_db, dict) and "briefing_format_version" not in stored_db and isinstance(stored_hid, str):
                    cand_r9 = _build_hold_display_binding(
                        vc,
                        briefing_sha256=expected_briefing_sha_v2,
                        briefing_format_version=2,
                        include_format_version=False,
                    )
                    if _AE.jcs_equal(stored_db, {**cand_r9, "hold_id": stored_hid}):
                        expected_display_binding = cand_r9
                    else:
                        _exp_brief_v1, expected_briefing_sha_v1 = render_change_briefing(
                            vc,
                            baseline_goal=vc.prior_goal_doc,
                            diff=authoritative_diff,
                            ceremony_class=ceremony_class,
                            briefing_format_version=1,
                        )
                        cand_r8 = _build_hold_display_binding(
                            vc,
                            briefing_sha256=expected_briefing_sha_v1,
                            briefing_format_version=1,
                            include_format_version=False,
                        )
                        if _AE.jcs_equal(stored_db, {**cand_r8, "hold_id": stored_hid}):
                            expected_display_binding = cand_r8
                # R12 M2 + R8 H2: Standing hold completion NEVER performs an owner transition; preserve independent witness `pinned_owners`!
                hold_owners_budget = _extract_owners_for_authority_pin(vc.cfg, vc.goal_doc)
                cur_w_hold = store.anchor.read_witness() if isinstance(store.anchor, _StrictFileRollbackAnchor) else None
                if isinstance(cur_w_hold, dict) and isinstance(cur_w_hold.get("pinned_owners"), list):
                    hold_owners_budget = list(cur_w_hold["pinned_owners"])
                _validate_anchor_witness_size_budget(
                    vc.cfg,
                    owners=hold_owners_budget,
                    anchor=store.anchor,
                    existing_witness=cur_w_hold,
                )
                device_tx = _build_device_tx(
                    vc,
                    kind="release_activation",
                    projection_out=abs_proj,
                    policy_symlink=abs_pol,
                    update_pinned_owners=False,
                )

                # R4 M5: Re-sample UTC + monotonic clocks IMMEDIATELY before locked hold completion!
                decision_time = _sample_utc(now, clock_fn)
                current_time = decision_time
                if decision_time > verify_time:
                    _recheck_release_freshness_at_decision(vc, decision_time)
                eff_mono, eff_epoch = _resolve_mono_and_boot_epoch(now_mono, boot_epoch)

                commit_result_box: list[dict[str, Any]] = []
                actuation_id_box: list[str | None] = [None]

                def _actuate_verified(_approved_goal: dict[str, Any]) -> None:
                    cur_snap = store.inspect_readonly(allow_voided=False, require_private=True)
                    pa_now = cur_snap.get("pending_actuation")
                    act_id = pa_now["actuation_id"] if isinstance(pa_now, dict) else None
                    actuation_id_box[0] = act_id
                    commit_result_box.append(
                        _commit_verified_generation_locked(
                            abs_state,
                            vc,
                            current_time=decision_time,
                            projection_out=abs_proj,
                            policy_symlink=abs_pol,
                            actuation_id=act_id,
                            after_hwm_hook=after_hwm_hook,
                            after_gen_rename_hook=after_gen_rename_hook,
                            after_current_swap_hook=after_current_swap_hook,
                        )
                    )
                    # R8 H2: Standing hold completion preserves witness's independently authorized `pinned_owners` (`owners=None`)!
                    if isinstance(store.anchor, _StrictFileRollbackAnchor):
                        store.anchor.set_authority_pin(
                            baseline_sha256=_AE.canonical_sha256(vc.goal_doc),
                            owners=None,
                            hwm=vc.verified.next_high_water_mark.to_dict(),
                            update_hwm=True,
                        )

                enforcer = _AE.ApprovalEnforcer(vc.cfg.host_key, store, apply_callback=_actuate_verified)
                try:
                    app_res = enforcer.complete_hold_window(
                        proposed_sha,
                        proposed_goal=vc.goal_doc,
                        diff=authoritative_diff,
                        now_utc=decision_time,
                        now_mono=eff_mono,
                        boot_epoch=eff_epoch,
                        device_tx=device_tx,
                        expected_hold_id=hold_id,
                        expected_display_binding=expected_display_binding,
                        before_apply_hook=before_apply_hook,
                        before_publish_hook=before_publish_hook,
                    )
                except _AE.EnforcementError as exc:
                    raise _map_enforcement_error(exc) from exc
                if app_res.decision == "applied":
                    _clear_prepared_generations(abs_state, actuation_id=actuation_id_box[0])
                    committed = commit_result_box[0] if commit_result_box else vc.result_base
                    return {
                        **committed,
                        "status": committed.get("status", "applied"),
                        "decision": app_res.decision,
                        "grant_id": app_res.grant_id,
                        "generation_num": app_res.generation,
                        "application_seq": app_res.application_seq,
                        "proposed_sha256": app_res.proposed_sha256,
                        "hold_id": app_res.hold_id,
                        "hold_seconds": app_res.hold_seconds,
                        "effective_mode": app_res.effective_mode,
                    }
                return {
                    **vc.result_base,
                    "status": app_res.decision,
                    "decision": app_res.decision,
                    "grant_id": app_res.grant_id,
                    "generation_num": app_res.generation,
                    "application_seq": app_res.application_seq,
                    "proposed_sha256": app_res.proposed_sha256,
                    "effective_mode": app_res.effective_mode,
                }
            except DeviceValidateError as err:
                if record_rejects and err.code not in ("lock_timeout", "usage_error"):
                    _record_rejection(abs_state, err=err, now=current_time)
                raise


def refresh_metadata_for_device(
    state_dir: Path,
    *,
    release_source: Path | bytes,
    is_bundle: bool = False,
    projection_out: Path | None = None,
    policy_symlink: Path | None = None,
    revoked_versions: Sequence[int] = (),
    rollback_anchor: Any | None = None,
    rollback_anchor_path: Path | None = None,
    allow_same_fs_anchor: bool = False,
    lock_timeout: float = 30.0,
    record_rejects: bool = True,
    now: datetime.datetime | None = None,
    clock_fn: Any | None = None,
    before_apply_hook: Any | None = None,
    after_hwm_hook: Any | None = None,
    after_gen_rename_hook: Any | None = None,
    after_current_swap_hook: Any | None = None,
    before_publish_hook: Any | None = None,
) -> dict[str, Any]:
    """Verified metadata-only TUF refresh / fleet-only release advance under anchored roll-forward transaction (R5 H3 + M6)."""
    abs_state = _resolve_state_dir(state_dir, must_exist=True)
    abs_proj = _resolve_output_abs_path(projection_out, label="projection_out")
    abs_pol = _resolve_output_abs_path(policy_symlink, label="policy_symlink")
    with _staged_release_dir(
        abs_state,
        release_source=release_source,
        is_bundle=is_bundle,
        read_only=False,
        lock_timeout=lock_timeout,
    ) as (cfg_pre, release_dir, exclude_name):
        with (
            _acquire_state_lock(abs_state, nonblocking=False, timeout_seconds=lock_timeout),
            _acquire_output_locks((abs_proj, abs_pol), nonblocking=False, timeout_seconds=lock_timeout),
        ):
            verify_time = _sample_utc(now, clock_fn)
            current_time = verify_time
            _cleanup_abandoned_staging(abs_state / "staging", exclude_name=exclude_name, nonblocking=True)
            try:
                vc = _verify_release_under_lock(
                    abs_state,
                    cfg_pre=cfg_pre,
                    release_dir=release_dir,
                    revoked_versions=revoked_versions,
                    current_time=verify_time,
                    enforce_push_only_consent=False,
                )
                if vc.prior_meta is None or vc.current_damaged or vc.prior_goal_doc is None:
                    raise DeviceValidateError(
                        "REFUSED: metadata-only refresh requires a healthy active baseline generation",
                        code="no_applied_baseline",
                    )
                indep_enrolled = _check_independent_enrollment_witness(
                    abs_state,
                    vc.cfg,
                    rollback_anchor=rollback_anchor,
                    rollback_anchor_path=rollback_anchor_path,
                    allow_same_fs_anchor=allow_same_fs_anchor,
                )
                enrolled_mode = (
                    _is_approval_store_present(abs_state)
                    or indep_enrolled
                    or _goal_requires_local_consent(vc.prior_goal_doc)
                )
                store = None
                if enrolled_mode:
                    store = _open_approval_store(
                        abs_state,
                        vc.cfg,
                        create_if_missing=False,
                        rollback_anchor=rollback_anchor,
                        rollback_anchor_path=rollback_anchor_path,
                        allow_same_fs_anchor=allow_same_fs_anchor,
                        now=verify_time,
                    )
                    _check_approval_parity(store, vc.prior_goal_doc, current_hwm=vc.prev_hwm, allow_pending=False)

                # Strict byte-for-byte identity of host goal, policy tree, and projection!
                if (
                    not hmac.compare_digest(vc.goal_sha, vc.prior_meta.goal_sha256)
                    or not hmac.compare_digest(vc.policy_sha, vc.prior_meta.policy_tar_sha256)
                    or not hmac.compare_digest(vc.proj_sha, vc.prior_meta.projection_sha256)
                ):
                    raise DeviceValidateError(
                        "REFUSED: release changes host goal, policy tree, or projection; metadata-only refresh forbidden (use `propose` + `accept`)",
                        code="consent_required",
                    )

                # R5 M6: Re-sample decision-time UTC immediately before reserving/committing refresh & recheck TUF expiry!
                decision_time = _sample_utc(now, clock_fn)
                current_time = decision_time
                if decision_time > verify_time:
                    _recheck_release_freshness_at_decision(vc, decision_time)

                # R6 H1: Route EVERY changed full HWM (including same-target timestamp/snapshot refresh!)
                # through the anchored transaction so pre-refresh snapshot restores cannot roll back TUF floors!
                hwm_changed = not _hwm_matches_dict(vc.prev_hwm, vc.verified.next_high_water_mark.to_dict())
                if store is not None and (hwm_changed or not (vc.same_release_as_hwm and vc.current_already_matches)):
                    device_tx = _build_device_tx(
                        vc,
                        kind="metadata_refresh",
                        projection_out=abs_proj,
                        policy_symlink=abs_pol,
                        update_pinned_owners=False,
                    )
                    commit_result_box: list[dict[str, Any]] = []
                    actuation_id_box: list[str | None] = [None]

                    def _actuate_refresh(_approved_goal: dict[str, Any]) -> None:
                        cur_snap = store.inspect_readonly(allow_voided=False, require_private=True)
                        pa_now = cur_snap.get("pending_actuation")
                        act_id = pa_now["actuation_id"] if isinstance(pa_now, dict) else None
                        actuation_id_box[0] = act_id
                        commit_result_box.append(
                            _commit_verified_generation_locked(
                                abs_state,
                                vc,
                                current_time=decision_time,
                                projection_out=abs_proj,
                                policy_symlink=abs_pol,
                                actuation_id=act_id,
                                after_hwm_hook=after_hwm_hook,
                                after_gen_rename_hook=after_gen_rename_hook,
                                after_current_swap_hook=after_current_swap_hook,
                            )
                        )
                        # R7 H2: Metadata-only refresh MUST preserve witness's independently authorized `pinned_owners` (`owners=None`)!
                        if isinstance(store.anchor, _StrictFileRollbackAnchor):
                            store.anchor.set_authority_pin(
                                baseline_sha256=_AE.canonical_sha256(vc.goal_doc),
                                owners=None,
                                hwm=vc.verified.next_high_water_mark.to_dict(),
                                update_hwm=True,
                            )

                    enforcer = _AE.ApprovalEnforcer(vc.cfg.host_key, store, apply_callback=_actuate_refresh)
                    try:
                        enforcer.run_metadata_refresh_actuation(
                            proposed_goal=vc.goal_doc,
                            device_tx=device_tx,
                            now_utc=decision_time,
                            before_apply_hook=before_apply_hook,
                            before_publish_hook=before_publish_hook,
                        )
                    except _AE.EnforcementError as exc:
                        raise _map_enforcement_error(exc) from exc
                    _clear_prepared_generations(abs_state, actuation_id=actuation_id_box[0])
                    committed = commit_result_box[0] if commit_result_box else dict(vc.result_base)
                    committed["status"] = "refreshed" if (vc.same_release_as_hwm and vc.current_already_matches) else "metadata_advanced"
                    return committed

                committed = _commit_verified_generation_locked(
                    abs_state,
                    vc,
                    current_time=decision_time,
                    projection_out=abs_proj,
                    policy_symlink=abs_pol,
                    after_hwm_hook=after_hwm_hook,
                    after_gen_rename_hook=after_gen_rename_hook,
                    after_current_swap_hook=after_current_swap_hook,
                )
                if not vc.same_release_as_hwm:
                    committed["status"] = "metadata_advanced"
                return committed
            except DeviceValidateError as err:
                if record_rejects and err.code not in ("lock_timeout", "usage_error"):
                    _record_rejection(abs_state, err=err, now=current_time)
                raise


def invalidate_nonces_for_device(
    state_dir: Path,
    *,
    nonce: str | None = None,
    all_nonces: bool = False,
    rollback_anchor: Any | None = None,
    rollback_anchor_path: Path | None = None,
    allow_same_fs_anchor: bool = False,
    lock_timeout: float = 30.0,
    now: datetime.datetime | None = None,
) -> dict[str, Any]:
    """Safely prune expired or abandoned outstanding nonces so they can never be used again (R4 M3)."""
    abs_state = _resolve_state_dir(state_dir, must_exist=True)
    with _acquire_state_lock(abs_state, nonblocking=False, timeout_seconds=lock_timeout):
        current_time = now or datetime.datetime.now(datetime.timezone.utc)
        cfg = _load_device_config(abs_state)
        store = _open_approval_store(
            abs_state,
            cfg,
            create_if_missing=False,
            rollback_anchor=rollback_anchor,
            rollback_anchor_path=rollback_anchor_path,
            allow_same_fs_anchor=allow_same_fs_anchor,
            now=current_time,
        )
        enforcer = _AE.ApprovalEnforcer(cfg.host_key, store)
        try:
            removed = enforcer.invalidate_outstanding_nonces(
                nonce=nonce,
                all_nonces=all_nonces,
                now_utc=current_time,
            )
        except _AE.EnforcementError as exc:
            raise _map_enforcement_error(exc) from exc
        return {"status": "pruned", "host_key": cfg.host_key, "removed": removed}


def _recovery_action_digest(
    *,
    host_key: str,
    recovery_epoch: int,
    nonce: str,
    baseline_sha256: str | None,
    hwm_sha256: str | None,
    recovery_owners_sha256: str,
    reestablish: bool,
    repair_consumed_ledger: bool = False,
    target_ledger_sha256: str | None = None,
    preserve_store: bool = False,
    expected_store_generation: int | None = None,
    expected_store_sha256: str | None = None,
    target_store_dir_sha256: str | None = None,
    target_state_instance_sha256: str | None = None,
    migrate_authority_pin: bool = False,
) -> str:
    payload: dict[str, Any] = {
        "action": "owner_anchor_reestablish" if reestablish else "owner_store_recovery",
        "host": host_key,
        "recovery_epoch": recovery_epoch,
        "nonce": nonce,
        "baseline_sha256": baseline_sha256,
        "hwm_sha256": hwm_sha256,
        "recovery_owners_sha256": recovery_owners_sha256,
    }
    if target_store_dir_sha256 is not None:
        payload["target_store_dir_sha256"] = target_store_dir_sha256
    if target_state_instance_sha256 is not None:
        payload["target_state_instance_sha256"] = target_state_instance_sha256
    if repair_consumed_ledger:
        payload["repair_consumed_ledger"] = True
        payload["target_ledger_sha256"] = target_ledger_sha256
        payload["preserve_store"] = bool(preserve_store)
        if preserve_store:
            payload["expected_store_generation"] = expected_store_generation
            payload["expected_store_sha256"] = expected_store_sha256
    if migrate_authority_pin:
        payload["migrate_authority_pin"] = True
        payload["preserve_store"] = True
        payload["expected_store_generation"] = expected_store_generation
        payload["expected_store_sha256"] = expected_store_sha256
    return _AE.canonical_sha256(payload)


def _ensure_consent_enrolled_marker_preserving_existing(
    abs_state: Path,
    cfg: DeviceConfig,
    *,
    fallback_timestamp: str | datetime.datetime,
) -> None:
    """Preserve any valid existing `consent-enrolled.json` untouched; restore from durable timestamp only if missing (R9 L1)."""
    if _verify_consent_enrolled_marker(abs_state, cfg) is not None:
        return
    enrolled_at = (
        fallback_timestamp
        if isinstance(fallback_timestamp, str)
        else _TUF.format_utc_timestamp(fallback_timestamp)
    )
    doc = {
        "schema_version": 1,
        "enrolled": True,
        "host_id": cfg.host_id,
        "host_key": cfg.host_key,
        "enrolled_at": enrolled_at,
    }
    _atomic_write_file_strict(_consent_marker_path(abs_state), _TUF.jcs_bytes(doc), mode=0o600)


def _parse_recovery_owner_keys(cfg: DeviceConfig, recovery_owner_keys: Sequence[str] | None) -> set[str]:
    """Validate explicitly provisioned out-of-band recovery owner keys (R5 H2)."""
    if not recovery_owner_keys:
        return set()
    out: set[str] = set()
    for raw_k in recovery_owner_keys:
        vk = _validate_ed25519_key(raw_k, label="recovery_owner_key")
        if vk == cfg.host_key:
            raise DeviceValidateError(
                "REFUSED: device host_key may never be a recovery owner key",
                code="usage_error",
                exit_code=EXIT_USAGE,
            )
        out.add(vk)
    return out


def _inspect_store_for_recovery(
    store_dir: Path,
    host_key: str,
    *,
    anchor: Any,
) -> dict[str, Any] | None:
    """Strictly non-mutating store inspection for recovery eligibility (R11 H1).

    Returns the verified store dict when readable (voided or intact), returns `None` ONLY when
    store loss, corruption, rollback, or unprovisioned state is affirmatively verified, and raises
    a retryable `store_inspection_inconclusive` error on transient I/O (`store_unreadable`, `OSError`)
    or authority-read errors so an inconclusive read can NEVER authorize a destructive store reset.
    """
    chk_store = _AE.ReplayStore(store_dir, host_key, anchor=anchor, require_private=True)
    try:
        return chk_store.inspect_readonly(allow_voided=True, require_private=True)
    except _AE.StoreRollbackError as exc:
        if exc.code in _VERIFIED_STORE_LOSS_OR_CORRUPT_CODES:
            return None
        raise DeviceValidateError(
            f"REFUSED: replay store inspection was inconclusive ({exc.code}: {exc}); "
            "retry when readable — refusing to treat an unreadable store or authority error as verified loss",
            code="store_inspection_inconclusive",
        ) from exc
    except (OSError, _AE.EnforcementError) as exc:
        raise DeviceValidateError(
            f"REFUSED: replay store inspection was inconclusive ({exc}); "
            "retry when readable — refusing to treat an unreadable store or authority error as verified loss",
            code="store_inspection_inconclusive",
        ) from exc


def _is_legacy_unpinned_witness(
    abs_state: Path,
    cfg: DeviceConfig,
    *,
    anchor: Any,
    witness: dict[str, Any] | None,
) -> bool:
    """Return True iff `witness` is a genuinely legacy healthy witness lacking `pinned_owners` and store migration (R6 H4)."""
    if not isinstance(witness, dict):
        return False
    pinned = witness.get("pinned_owners")
    if isinstance(pinned, list) and pinned:
        return False
    if witness.get("store_generation") is not None:
        _approval_root, store_dir = _approval_paths(abs_state)
        existing = _inspect_store_for_recovery(store_dir, cfg.host_key, anchor=anchor)
        if isinstance(existing, dict) and existing.get("applied_baseline_goal") is not None:
            if _extract_owners_for_authority_pin(cfg, existing["applied_baseline_goal"]):
                return False
    return True


def _collect_disk_store_recovery_history(
    abs_state: Path,
    cfg: DeviceConfig,
) -> tuple[list[str], int | None]:
    """Inspect existing replay-store files read-only for durable consumed recovery nonces and max generation (R13 H3 + R6 M1).

    Distinguishes missing or demonstrably corrupt artifacts from transient OS I/O errors (`store_inspection_inconclusive`)
    so a temporarily unreadable historical version file is NEVER silently dropped during ledger repair.
    """
    _approval_root, store_dir = _approval_paths(abs_state)
    try:
        os.lstat(os.fspath(store_dir))
    except FileNotFoundError:
        return [], None
    except OSError as exc:
        if exc.errno is not None and exc.errno not in (errno.ELOOP, errno.EISDIR, errno.ENOTDIR):
            raise DeviceValidateError(
                f"REFUSED: replay-store directory unreadable while collecting recovery history: {exc}",
                code="store_inspection_inconclusive",
            ) from exc
        raise DeviceValidateError(
            f"REFUSED: replay-store directory has unsafe metadata ({exc}); remediate out-of-band before recovery",
            code="store_metadata_unsafe",
        ) from exc
    consumed: list[str] = []
    seen: set[str] = set()
    max_gen: int | None = None
    try:
        sfd = _open_owned_dir_fd(store_dir, label="approval replay-store", require_private=True)
    except DeviceValidateError as exc:
        cause = exc.__cause__
        if isinstance(cause, FileNotFoundError):
            return [], None
        if isinstance(cause, OSError) and cause.errno is not None and cause.errno not in (errno.ELOOP, errno.EISDIR, errno.ENOTDIR):
            raise DeviceValidateError(
                f"REFUSED: replay-store directory unreadable while collecting recovery history: {exc}",
                code="store_inspection_inconclusive",
            ) from exc
        raise DeviceValidateError(
            f"REFUSED: replay-store directory has unsafe permissions/ownership ({exc}); remediate out-of-band before recovery",
            code="store_metadata_unsafe",
        ) from exc
    try:
        try:
            names = sorted(os.listdir(sfd))
        except OSError as exc:
            raise DeviceValidateError(
                f"REFUSED: replay-store directory listing failed while collecting recovery history: {exc}",
                code="store_inspection_inconclusive",
            ) from exc
        for name in names:
            m = _AE.STORE_VERSION_FILE_RE.match(name)
            if not m:
                continue
            try:
                raw = _AE._read_regular_file_at(
                    sfd,
                    name,
                    max_bytes=_AE.MAX_STORE_FILE_BYTES,
                    label=f"replay store {name}",
                    require_owned=True,
                    require_private=True,
                )
            except FileNotFoundError:
                continue
            except OSError as exc:
                if exc.errno is not None and exc.errno not in (errno.ELOOP, errno.EISDIR, errno.ENOTDIR):
                    raise DeviceValidateError(
                        f"REFUSED: replay store version file {name} temporarily unreadable ({exc}); retry when readable",
                        code="store_inspection_inconclusive",
                    ) from exc
                raise DeviceValidateError(
                    f"REFUSED: historical replay store file {name} has unsafe permissions or metadata ({exc}); "
                    "remediate permissions/ownership out-of-band before recovery",
                    code="store_metadata_unsafe",
                ) from exc
            except _AE.EnforcementError:
                continue
            try:
                doc = _AE._validate_store_shape(_AE.parse_strict_json(raw), cfg.host_key)
            except _AE.EnforcementError:
                continue
            sg = doc.get("store_generation")
            if _AE._is_exact_int(sg) and (max_gen is None or sg > max_gen):
                max_gen = sg
            for n in doc.get("consumed_recovery_nonces", ()):
                if isinstance(n, str) and n not in seen:
                    seen.add(n)
                    consumed.append(n)
    finally:
        os.close(sfd)
    return consumed[-MAX_CONSUMED_NONCES_LEDGER_ENTRIES:], max_gen


def _resolve_recovery_owners(
    abs_state: Path,
    cfg: DeviceConfig,
    *,
    anchor: Any,
    witness: dict[str, Any] | None,
    reestablish: bool,
    recovery_owner_keys: Sequence[str] | None,
) -> set[str]:
    """Determine authoritative recovery owners WITHOUT trusting a restored state volume (R6 H2 + H4).

    - Healthy witness with non-empty `pinned_owners`: strictly use `witness["pinned_owners"]`.
    - Legacy healthy witness lacking `pinned_owners`: migrate ONLY from an intact, anchor-verified
      ReplayStore's `applied_baseline_goal` (never from unanchored `current/goal.json`); if the
      store is lost, allow explicit `--reestablish-anchor --recovery-owner-key ...`.
    - Unavailable/corrupt witness (`reestablish=True`): require explicit out-of-band `recovery_owner_keys`
      (never trust `current/goal.json` on the rollbackable state volume).
    """
    if reestablish:
        oob = _parse_recovery_owner_keys(cfg, recovery_owner_keys)
        if not oob:
            raise DeviceValidateError(
                "REFUSED: anchor re-establishment requires explicit out-of-band --recovery-owner-key authority "
                "(cannot trust restored state volume to select recovery owners when witness is unavailable)",
                code="recovery_authority_required",
            )
        return oob

    if isinstance(witness, dict):
        pinned = witness.get("pinned_owners")
        if isinstance(pinned, list) and pinned:
            return set(pinned)
        # Legacy healthy witness migration: ONLY trust owners from a still-verified anchored store!
        if witness.get("store_generation") is not None:
            _approval_root, store_dir = _approval_paths(abs_state)
            existing = _inspect_store_for_recovery(store_dir, cfg.host_key, anchor=anchor)
            if isinstance(existing, dict) and existing.get("applied_baseline_goal") is not None:
                migrated = _extract_owners_for_authority_pin(cfg, existing["applied_baseline_goal"])
                if migrated:
                    return set(migrated)
        raise DeviceValidateError(
            "REFUSED: rollback anchor witness lacks pinned owner authority and cannot be verified against an intact anchored store; "
            "explicit out-of-band anchor re-establishment (`--reestablish-anchor --recovery-owner-key ...`) required",
            code="recovery_authority_unavailable",
        )

    raise DeviceValidateError(
        "REFUSED: rollback anchor witness unavailable; explicit `--reestablish-anchor --recovery-owner-key ...` required",
        code="recovery_authority_required",
    )


def _load_live_state_for_recovery(
    abs_state: Path,
    cfg: DeviceConfig,
    *,
    anchor: Any,
    allow_pending_rollforward: bool = False,
) -> tuple[Any | None, str | None, dict[str, Any] | None, str | None, dict[str, Any] | None, str | None]:
    """Verify live `hwm.json` and `current` generation (or staged roll-forward candidate for `--migrate-authority-pin`; R23 H2).

    Returns `(hwm, current_gen_name, current_goal_doc, baseline_sha, hwm_dict, hwm_sha)`.
    """
    hwm_path = abs_state / "hwm.json"
    hwm = None
    if os.path.lexists(os.fspath(hwm_path)):
        hwm_raw = _read_owned_state_file(abs_state, ("hwm.json",), max_bytes=65536, label="hwm.json")
        try:
            hwm = _TUF.HighWaterMarkState.from_bytes(hwm_raw)
        except _TUF.TufReleaseError as exc:
            raise DeviceValidateError(str(exc), code="integrity_error") from exc
    hwm_dict = hwm.to_dict() if hwm is not None else None
    hwm_sha = _AE.canonical_sha256(hwm_dict) if hwm_dict is not None else None
    try:
        current = verify_current_generation(abs_state, config=cfg, hwm=hwm, require_hwm_match=True)
    except DeviceValidateError as cur_exc:
        if not allow_pending_rollforward or hwm is None:
            raise
        _approval_root, store_dir = _approval_paths(abs_state)
        existing = _inspect_store_for_recovery(store_dir, cfg.host_key, anchor=anchor)
        if not (
            isinstance(existing, dict)
            and not existing.get("voided")
            and isinstance(existing.get("pending_actuation"), dict)
        ):
            raise cur_exc
        pa = existing["pending_actuation"]
        device_tx = pa.get("device_tx") if isinstance(pa.get("device_tx"), dict) else None
        rf_state_dfd, _rf_state_st = _open_state_dir_matching_lock(abs_state)
        rf_cand = None
        try:
            rf_cand = _inspect_rollforward_candidate_locked(
                abs_state, state_dfd=rf_state_dfd, cfg=cfg, hwm=hwm, pa=pa, device_tx=device_tx
            )
            if rf_cand is None:
                raise cur_exc
            rf_gen_name = rf_cand[1]
            rf_goal_doc = rf_cand[3]
            return hwm, rf_gen_name, rf_goal_doc, _AE.canonical_sha256(rf_goal_doc), hwm_dict, hwm_sha
        finally:
            if rf_cand is not None:
                os.close(rf_cand[9])
                os.close(rf_cand[7])
            os.close(rf_state_dfd)
    current_gen_name = current[0] if current is not None else None
    current_goal_doc = current[2] if current is not None else None
    baseline_sha = _AE.canonical_sha256(current_goal_doc) if current_goal_doc is not None else None
    return hwm, current_gen_name, current_goal_doc, baseline_sha, hwm_dict, hwm_sha


def _verify_pending_actuation_migration_parity(
    *,
    abs_state: Path,
    current_gen_name: str | None,
    baseline_sha: str | None,
    hwm: Any | None,
    existing: Mapping[str, Any],
    witness: Mapping[str, Any] | None,
) -> None:
    """Verify live device state matches EITHER pre-promotion baseline OR post-promotion target of an in-flight `pending_actuation` (R23 H2)."""
    if isinstance(witness, Mapping):
        w_base = witness.get("pinned_baseline_sha256")
        if w_base is not None and existing.get("applied_baseline_sha256") != w_base:
            raise DeviceValidateError(
                f"REFUSED: intact approval store baseline ({existing.get('applied_baseline_sha256')}) disagrees with independent anchor's pinned baseline ({w_base})",
                code="recovery_baseline_rollback",
            )
        w_hwm = witness.get("pinned_hwm")
        ex_hwm = existing.get("applied_hwm")
        if w_hwm is not None and ex_hwm is not None and ex_hwm != w_hwm:
            raise DeviceValidateError(
                "REFUSED: intact approval store HWM disagrees with independent anchor's pinned HWM",
                code="recovery_hwm_mismatch",
            )
    pa = existing.get("pending_actuation")
    assert isinstance(pa, Mapping)
    device_tx = pa.get("device_tx") if isinstance(pa.get("device_tx"), Mapping) else None
    ex_base = existing.get("applied_baseline_sha256")
    ex_hwm = existing.get("applied_hwm")

    # Cut 1: Interrupted BEFORE generation promotion / HWM advance (either uninitialized first adoption or prior baseline).
    matches_pre_promotion = (
        baseline_sha == ex_base
        and (
            (ex_hwm is None and (hwm is None if ex_base is None else True))
            or (hwm is not None and ex_hwm is not None and _hwm_matches_dict(hwm, ex_hwm))
        )
        and (ex_base is not None or (hwm is None and not _has_any_committed_generation(abs_state)))
    )

    # Cut 2a / 2b: Interrupted AFTER HWM advance (either staged `.prepared-<id>` roll-forward or swapped `current`).
    next_hwm = device_tx.get("next_hwm") if isinstance(device_tx, Mapping) else None
    matches_post_promotion = (
        isinstance(device_tx, Mapping)
        and isinstance(next_hwm, Mapping)
        and isinstance(baseline_sha, str)
        and isinstance(pa.get("proposed_sha256"), str)
        and hmac.compare_digest(baseline_sha, str(pa["proposed_sha256"]))
        and hwm is not None
        and _hwm_matches_dict(hwm, next_hwm)
        and (current_gen_name is None or current_gen_name == device_tx.get("gen_name"))
    )
    if not (matches_pre_promotion or matches_post_promotion):
        raise DeviceValidateError(
            "REFUSED: live device state matches neither pre-actuation baseline/HWM nor anchored pending_actuation target; "
            "refusing --migrate-authority-pin",
            code="recovery_baseline_rollback",
        )


def issue_recovery_nonce_for_device(
    state_dir: Path,
    *,
    rollback_anchor: Any | None = None,
    rollback_anchor_path: Path | None = None,
    allow_same_fs_anchor: bool = False,
    reestablish_anchor: bool = False,
    repair_consumed_ledger: bool = False,
    migrate_authority_pin: bool = False,
    recovery_owner_keys: Sequence[str] | None = None,
    lock_timeout: float = 30.0,
    now: datetime.datetime | None = None,
    before_supersede_challenge_write_hook: Any | None = None,
    between_challenge_and_tx_unlink_hook: Any | None = None,
) -> dict[str, Any]:
    """Issue a single-use, epoch-bound recovery challenge binding owner set, HWM, destination volume, target entry, store disposition, & ledger repair (R23 H1/H2/H5 + R22 H1/H2/M1 + R10 H1/H2/M1)."""
    if migrate_authority_pin and reestablish_anchor:
        raise DeviceValidateError(
            "REFUSED: --migrate-authority-pin cannot be combined with --reestablish-anchor",
            code="usage_error",
            exit_code=EXIT_USAGE,
        )
    abs_state = _resolve_state_dir(state_dir, must_exist=True)
    with _acquire_state_lock(abs_state, nonblocking=False, timeout_seconds=lock_timeout):
      # R24 H3: Pin the verified issuing `state_dfd` matching the held state lock from verification through pending-token persistence!
      issue_state_dfd, issue_state_st = _open_state_dir_matching_lock(abs_state)
      try:
        current_time = now or datetime.datetime.now(datetime.timezone.utc)
        cfg = _load_device_config(abs_state)
        # Resolve anchor WITHOUT creating parent until eligibility is proven!
        anchor = _resolve_rollback_anchor(
            abs_state,
            cfg,
            rollback_anchor=rollback_anchor,
            rollback_anchor_path=rollback_anchor_path,
            allow_same_fs_anchor=allow_same_fs_anchor,
            create_parent=False,
        )
        if not hasattr(anchor, "issue_recovery_challenge") or not hasattr(anchor, "read_witness"):
            raise DeviceValidateError(
                "REFUSED: rollback anchor backend does not support epoch-bound recovery challenges",
                code="rollback_anchor_unsupported",
            )
        hwm, current_gen_name, current_goal_doc, baseline_sha, hwm_dict, hwm_sha = _load_live_state_for_recovery(
            abs_state,
            cfg,
            anchor=anchor,
            allow_pending_rollforward=migrate_authority_pin,
        )

        # R14 H1 + R12 H1 + R5 H5: Inspect witness FIRST (so transient `anchor_unreadable` is never masked by ledger checks
        # and `prior_witness` is reused for established-ledger detection without a redundant read)!
        witness: dict[str, Any] | None = None
        anchor_corrupt = False
        try:
            witness = anchor.read_witness()
        except _AE.StoreRollbackError as exc:
            if exc.code != "anchor_corrupt" or not reestablish_anchor:
                raise _map_enforcement_error(exc) from exc
            anchor_corrupt = True
        except _AE.EnforcementError as exc:
            raise _map_enforcement_error(exc) from exc

        # R17 H1/H2 + R14 M1 + R13 H2 + R8 M4: Validate independent consumed-nonces ledger BEFORE asking the owner to sign!
        # Derive BOTH the corruption/loss decision AND target digest from ONE single read so a transient read error
        # followed by a healthy read can NEVER authorize replacing a healthy ledger!
        # If an unfinalized or untagged-legacy ordinary recovery has unrecoverable pending history after store loss,
        # `--repair-consumed-ledger` explicitly binds the incomplete ledger's exact digest for owner authorization.
        target_ledger_sha: str | None = None
        if repair_consumed_ledger:
            allow_incomplete_ledger_repair = False
            if isinstance(witness, dict) and not anchor_corrupt:
                try:
                    allow_incomplete_ledger_repair = anchor._is_incomplete_ledger_unrecoverable(witness)
                except _AE.EnforcementError as exc:
                    raise _map_enforcement_error(exc) from exc
            try:
                os.lstat(os.fspath(anchor.path.parent))
            except FileNotFoundError as exc:
                raise DeviceValidateError(
                    "REFUSED: independent consumed-nonces replay ledger is healthy (anchor dir absent); --repair-consumed-ledger is unnecessary",
                    code="consumed_ledger_healthy",
                ) from exc
            except OSError as exc:
                if exc.errno is not None and exc.errno not in (errno.ELOOP, errno.EISDIR, errno.ENOTDIR):
                    raise DeviceValidateError(
                        f"REFUSED: rollback anchor dir unreadable while inspecting consumed-nonces ledger: {exc}",
                        code="consumed_ledger_unreadable",
                    ) from exc
                raise DeviceValidateError(
                    f"REFUSED: rollback anchor dir invalid while inspecting consumed-nonces ledger: {exc}",
                    code="anchor_corrupt",
                ) from exc
            try:
                pfd_l = _open_owned_dir_fd(anchor.path.parent, label="rollback anchor dir", require_private=True)
            except DeviceValidateError as exc:
                cause = exc.__cause__
                if isinstance(cause, OSError) and cause.errno is not None and cause.errno not in (errno.ELOOP, errno.EISDIR, errno.ENOTDIR):
                    raise DeviceValidateError(str(exc), code="consumed_ledger_unreadable") from exc
                raise
            try:
                try:
                    _lex, target_ledger_sha = anchor._inspect_existing_consumed_ledger_for_repair(
                        pfd_l,
                        require_corrupt=not allow_incomplete_ledger_repair,
                        prior_witness=(witness if not anchor_corrupt else None),
                    )
                except _AE.EnforcementError as exc:
                    raise _map_enforcement_error(exc) from exc
            finally:
                os.close(pfd_l)
        else:
            try:
                anchor.read_consumed_nonces(prior_witness=(witness if not anchor_corrupt else None))
            except _AE.StoreRollbackError as exc:
                if exc.code == "consumed_ledger_missing":
                    # R18 M3: If an unfinalized recovery's authenticated `<anchor>.pending-ledger` survives
                    # after live-ledger loss, ordinary `recover-nonce` can finalize that exact pending ledger
                    # before issuing a fresh challenge (applying normal capacity rules to the subsequent recovery).
                    pending_can_finalize = False
                    if (
                        isinstance(witness, dict)
                        and not anchor_corrupt
                        and isinstance(witness.get("last_consumed_recovery"), dict)
                        and witness["last_consumed_recovery"].get("ledger_finalized") is False
                    ):
                        try:
                            pending_can_finalize = anchor._read_verified_pending_ledger_record(witness) is not None
                        except _AE.EnforcementError as pexc:
                            raise _map_enforcement_error(pexc) from pexc
                    if not pending_can_finalize:
                        raise DeviceValidateError(
                            f"REFUSED: independent consumed-nonces replay ledger is {exc.code}; "
                            "pass --repair-consumed-ledger to issue an authenticated repair ceremony that preserves damaged bytes and invalidates outstanding challenges",
                            code=exc.code,
                        ) from exc
                elif exc.code == "consumed_ledger_corrupt":
                    raise DeviceValidateError(
                        f"REFUSED: independent consumed-nonces replay ledger is {exc.code}; "
                        "pass --repair-consumed-ledger to issue an authenticated repair ceremony that preserves damaged bytes and invalidates outstanding challenges",
                        code=exc.code,
                    ) from exc
                else:
                    raise _map_enforcement_error(exc) from exc
            except _AE.EnforcementError as exc:
                raise _map_enforcement_error(exc) from exc

        # R4 M2: Check recovery eligibility BEFORE writing any challenge!
        enrolled_local = _verify_consent_enrolled_marker(abs_state, cfg) is not None
        enrolled_anchor = isinstance(witness, dict) and (
            witness.get("enrolled") is True or witness.get("store_generation") is not None
        )
        if not (enrolled_local or enrolled_anchor or _goal_requires_local_consent(current_goal_doc)):
            raise DeviceValidateError(
                "REFUSED: device is not Step 9 consent-enrolled; recovery challenge not permitted on legacy push-only device",
                code="not_enrolled",
            )

        # R23 H2 + R22 H2 + R11 H1 + R10 H1 + R8 M4: Inspect existing replay store & determine exact store-preservation
        # commitment BEFORE baseline/HWM rollback checks so `--migrate-authority-pin` can validate an intact store with an
        # in-flight `pending_actuation` on BOTH sides of generation promotion!
        if migrate_authority_pin:
            if not isinstance(witness, dict) or anchor_corrupt or witness.get("store_generation") is None:
                raise DeviceValidateError(
                    "REFUSED: --migrate-authority-pin requires an existing healthy enrolled rollback anchor witness",
                    code="anchor_missing",
                )
            if isinstance(anchor, _StrictFileRollbackAnchor) and anchor._is_witness_authority_pinned(witness):
                raise DeviceValidateError(
                    "REFUSED: rollback anchor witness already carries state-directory authority pins; --migrate-authority-pin is unnecessary",
                    code="anchor_already_pinned",
                )
        preserve_store = False
        expected_store_gen: int | None = None
        expected_store_sha: str | None = None
        store_verified_lost = False
        pending_migration_active = False
        if isinstance(witness, dict) and not anchor_corrupt and (
            witness.get("store_generation") is not None or _is_approval_store_present(abs_state)
        ):
            _approval_root, store_dir = _approval_paths(abs_state)
            existing = _inspect_store_for_recovery(store_dir, cfg.host_key, anchor=anchor)
            if existing is None:
                store_verified_lost = True
                if migrate_authority_pin:
                    raise DeviceValidateError(
                        "REFUSED: approval store is lost or corrupted; cannot preserve store for --migrate-authority-pin (run full owner recovery)",
                        code="store_not_intact_for_migration",
                    )
            if isinstance(existing, dict):
                if existing.get("voided") and migrate_authority_pin:
                    raise DeviceValidateError(
                        "REFUSED: approval store is voided; cannot preserve store for --migrate-authority-pin (run full owner recovery)",
                        code="store_not_intact_for_migration",
                    )
                if existing.get("pending_actuation") is not None:
                    if not migrate_authority_pin or existing.get("voided"):
                        raise DeviceValidateError(
                            "REFUSED: cannot recover while pending_actuation is unreconciled; reconcile first",
                            code="pending_actuation_unreconciled",
                        )
                    _verify_pending_actuation_migration_parity(
                        abs_state=abs_state,
                        current_gen_name=current_gen_name,
                        baseline_sha=baseline_sha,
                        hwm=hwm,
                        existing=existing,
                        witness=witness,
                    )
                    pending_migration_active = True
                    if witness.get("store_generation") is not None and isinstance(witness.get("store_sha256"), str):
                        preserve_store = True
                        expected_store_gen = int(witness["store_generation"])
                        expected_store_sha = str(witness["store_sha256"])
                elif not existing.get("voided"):
                    if not (repair_consumed_ledger or migrate_authority_pin):
                        raise DeviceValidateError(
                            "REFUSED: approval store is intact and not voided; recovery is unnecessary",
                            code="store_not_voided",
                        )
                    if existing.get("applied_baseline_sha256") != baseline_sha:
                        raise DeviceValidateError(
                            "REFUSED: intact approval store baseline disagrees with live current generation",
                            code="approval_baseline_mismatch",
                        )
                    ex_hwm = existing.get("applied_hwm")
                    if ex_hwm is not None and not _hwm_matches_dict(hwm, ex_hwm):
                        raise DeviceValidateError(
                            "REFUSED: intact approval store HWM disagrees with live hwm.json",
                            code="approval_hwm_mismatch",
                        )
                    if witness.get("store_generation") is not None and isinstance(witness.get("store_sha256"), str):
                        preserve_store = True
                        expected_store_gen = int(witness["store_generation"])
                        expected_store_sha = str(witness["store_sha256"])

        # R6 H1 + R4 H2: If healthy anchor pins baseline and/or full HWM, refuse recovery onto a rolled-back state volume!
        # (Skipped only when `pending_migration_active` already verified exact pre- or post-promotion parity against witness + device_tx!)
        if isinstance(witness, dict) and not anchor_corrupt and not pending_migration_active:
            pinned_base = witness.get("pinned_baseline_sha256")
            if pinned_base is not None and pinned_base != baseline_sha:
                raise DeviceValidateError(
                    f"REFUSED: verified current baseline ({baseline_sha}) disagrees with independent anchor's pinned baseline ({pinned_base}); "
                    "cannot recover onto a rolled-back state volume",
                    code="recovery_baseline_rollback",
                )
            pinned_hwm = witness.get("pinned_hwm")
            if pinned_hwm is not None and not _hwm_matches_dict(hwm, pinned_hwm):
                raise DeviceValidateError(
                    "REFUSED: verified on-device HWM disagrees with independent anchor's pinned HWM; "
                    "cannot recover onto a rolled-back metadata floor",
                    code="recovery_hwm_mismatch",
                )

        # R6 H4: Allow explicit `--reestablish-anchor --recovery-owner-key ...` for genuinely legacy unpinned witnesses!
        legacy_unpinned = (not anchor_corrupt) and _is_legacy_unpinned_witness(
            abs_state, cfg, anchor=anchor, witness=witness
        )
        needs_reestablish = anchor_corrupt or (witness is None) or (reestablish_anchor and legacy_unpinned)
        if needs_reestablish:
            preserve_store = False
            expected_store_gen = None
            expected_store_sha = None

        # R6 H2: Resolve authoritative recovery owners WITHOUT trusting a restored state volume,
        # and bind their canonical digest inside both the challenge and signed recovery action!
        eligible_owners = _resolve_recovery_owners(
            abs_state,
            cfg,
            anchor=anchor,
            witness=witness,
            reestablish=needs_reestablish,
            recovery_owner_keys=recovery_owner_keys,
        )
        sorted_owners = sorted(eligible_owners)
        owners_sha = _AE.canonical_sha256(sorted_owners)
        _validate_anchor_witness_size_budget(
            cfg,
            owners=sorted_owners,
            anchor=anchor,
            existing_witness=(witness if (isinstance(witness, dict) and not anchor_corrupt) else None),
        )

        # If re-establishing a missing anchor dir, ensure parent dir exists only now that eligibility passed.
        if reestablish_anchor and not os.path.lexists(os.fspath(anchor.path.parent)):
            anchor = _resolve_rollback_anchor(
                abs_state,
                cfg,
                rollback_anchor=rollback_anchor,
                rollback_anchor_path=rollback_anchor_path,
                allow_same_fs_anchor=allow_same_fs_anchor,
                create_parent=True,
            )

        # R10 M1 + R9 M3: Reserve exact `reserved_store_generation` STRICTLY from independent anchor state
        # (NEVER from unauthenticated files on the rollbackable state volume!):
        # - Healthy legacy witness: `prior_w_gen + 1`.
        # - Missing/corrupt witness: deterministic `0` (fresh independent generation counter, immune to local outliers!).
        reserved_gen: int | None = None
        if needs_reestablish:
            prior_w_gen = witness.get("store_generation") if (isinstance(witness, dict) and not anchor_corrupt) else None
            if prior_w_gen is not None:
                if not _AE._is_exact_int(prior_w_gen) or prior_w_gen < 0 or prior_w_gen >= _AE.MAX_SAFE_INT:
                    raise DeviceValidateError(
                        "REFUSED: witness store_generation is exhausted; cannot advance",
                        code="store_generation_exhausted",
                    )
                reserved_gen = int(prior_w_gen) + 1
            else:
                reserved_gen = 0

        nonce = secrets.token_hex(24)
        issued_at = _TUF.format_utc_timestamp(current_time)

        # R22 H1 + H2 + M1: Bind the EXACT intended recovery destination directory & volume instance token
        # into BOTH the anchor challenge and the owner-signed recovery action BEFORE signing!
        # - Preservation-only repair (`preserve_store and not migrate_authority_pin`): retains existing authority pins
        #   and requires the issuing directory/volume to match them (refusing unpinned preservation without --migrate-authority-pin).
        # - Store reset, anchor re-establishment, or `--migrate-authority-pin`: binds issuing `store_dir` realpath bytes
        #   and a fresh random volume instance token persisted strictly inside the issuing `<state_dir>`!
        _approval_root_t, store_dir_t = _approval_paths(abs_state)
        target_store_dir_str = os.path.realpath(os.fspath(store_dir_t))
        target_sdir_sha: str | None = anchor._store_dir_sha256() if isinstance(anchor, _StrictFileRollbackAnchor) else None
        target_inst_sha: str | None = None
        pending_inst_id: str | None = None
        if isinstance(anchor, _StrictFileRollbackAnchor):
            if preserve_store and not migrate_authority_pin:
                if not isinstance(witness, dict) or not anchor._is_witness_authority_pinned(witness):
                    raise DeviceValidateError(
                        "REFUSED: enrolled rollback anchor lacks state-directory authority pin; pass --migrate-authority-pin "
                        "to bind the active state directory under owner signature",
                        code="anchor_authority_unpinned",
                    )
                try:
                    caller_ok = anchor._caller_matches_pinned_authority_strict(witness)
                except _AE.EnforcementError as exc:
                    raise _map_enforcement_error(exc) from exc
                if not caller_ok:
                    raise DeviceValidateError(
                        "REFUSED: preservation-only ledger repair must run from the anchor's active state directory/volume",
                        code="recovery_destination_mismatch",
                    )
                target_sdir_sha = str(witness["pinned_store_dir_sha256"])
                target_inst_sha = str(witness["pinned_state_instance_sha256"])
            else:
                pending_inst_id = secrets.token_hex(32)
                target_inst_sha = _state_instance_sha256(pending_inst_id)

        # R24 H3: Verify `abs_state` still resolves to the pinned issuing volume before publishing the challenge,
        # and persist `consent-authority.pending.json` strictly through `issue_state_dfd`!
        try:
            cur_issue_st = os.stat(os.fspath(abs_state))
        except OSError as exc:
            raise DeviceValidateError(
                f"REFUSED: target state directory unavailable before challenge issuance: {exc}",
                code="recovery_destination_mismatch",
            ) from exc
        if cur_issue_st.st_dev != issue_state_st.st_dev or cur_issue_st.st_ino != issue_state_st.st_ino:
            raise DeviceValidateError(
                "REFUSED: state directory volume changed before recovery challenge issuance",
                code="recovery_destination_mismatch",
            )

        try:
            epoch, is_reest = anchor.issue_recovery_challenge(
                nonce=nonce,
                baseline_sha256=baseline_sha,
                hwm_sha256=hwm_sha,
                recovery_owners_sha256=owners_sha,
                issued_at=issued_at,
                reestablish=reestablish_anchor,
                allow_legacy_unpinned_reestablish=legacy_unpinned,
                repair_consumed_ledger=repair_consumed_ledger,
                target_ledger_sha256=target_ledger_sha,
                preserve_store=preserve_store,
                expected_store_generation=expected_store_gen,
                expected_store_sha256=expected_store_sha,
                reserved_store_generation=reserved_gen,
                target_store_dir_sha256=target_sdir_sha,
                target_state_instance_sha256=target_inst_sha,
                migrate_authority_pin=migrate_authority_pin,
                expected_prior_witness=(witness if (isinstance(witness, dict) and not anchor_corrupt) else None),
                expected_anchor_damaged=(anchor_corrupt or witness is None),
                allow_supersede_pending_after_store_loss=store_verified_lost,
                before_supersede_challenge_write_hook=before_supersede_challenge_write_hook,
                between_challenge_and_tx_unlink_hook=between_challenge_and_tx_unlink_hook,
            )
        except _AE.EnforcementError as exc:
            raise _map_enforcement_error(exc) from exc
        if pending_inst_id is not None:
            _write_pending_state_authority_at_dfd(
                issue_state_dfd,
                host_key=cfg.host_key,
                nonce=nonce,
                instance_id=pending_inst_id,
            )
        action_sha = _recovery_action_digest(
            host_key=cfg.host_key,
            recovery_epoch=epoch,
            nonce=nonce,
            baseline_sha256=baseline_sha,
            hwm_sha256=hwm_sha,
            recovery_owners_sha256=owners_sha,
            reestablish=is_reest,
            repair_consumed_ledger=repair_consumed_ledger,
            target_ledger_sha256=target_ledger_sha,
            preserve_store=preserve_store,
            expected_store_generation=expected_store_gen,
            expected_store_sha256=expected_store_sha,
            target_store_dir_sha256=target_sdir_sha,
            target_state_instance_sha256=target_inst_sha,
            migrate_authority_pin=migrate_authority_pin,
        )
        return {
            "status": "issued",
            "host_key": cfg.host_key,
            "nonce": nonce,
            "recovery_epoch": epoch,
            "reestablish_anchor": is_reest,
            "reserved_store_generation": reserved_gen if is_reest else None,
            "repair_consumed_ledger": bool(repair_consumed_ledger),
            "migrate_authority_pin": bool(migrate_authority_pin),
            "preserve_store": bool(preserve_store),
            "expected_store_generation": expected_store_gen,
            "expected_store_sha256": expected_store_sha,
            "target_ledger_sha256": target_ledger_sha,
            "target_store_dir": target_store_dir_str,
            "target_store_dir_sha256": target_sdir_sha,
            "target_state_instance_sha256": target_inst_sha,
            "baseline_sha256": baseline_sha,
            "hwm_sha256": hwm_sha,
            "high_water_mark": hwm_dict,
            "recovery_owners": sorted_owners,
            "recovery_owners_sha256": owners_sha,
            "recovery_action_sha256": action_sha,
            "issued_at": issued_at,
        }
      finally:
        os.close(issue_state_dfd)


def recover_approval_store(
    state_dir: Path,
    *,
    record_bytes: bytes,
    recovery_epoch: int | None = None,
    reestablish_anchor: bool = False,
    repair_consumed_ledger: bool = False,
    migrate_authority_pin: bool = False,
    recovery_owner_keys: Sequence[str] | None = None,
    rollback_anchor: Any | None = None,
    rollback_anchor_path: Path | None = None,
    allow_same_fs_anchor: bool = False,
    lock_timeout: float = 30.0,
    now: datetime.datetime | None = None,
    before_witness_write_hook: Any | None = None,
    between_witness_and_ledger_hook: Any | None = None,
    between_ledger_and_final_witness_hook: Any | None = None,
    after_witness_write_hook: Any | None = None,
) -> dict[str, Any]:
    """Explicit owner-authenticated recovery with destination/volume binding, missing-target tx durability, candidate reuse, & ledger repair (R22 H1/H2/M1 + R8 H1/M2/M3/M4)."""
    if migrate_authority_pin and reestablish_anchor:
        raise DeviceValidateError(
            "REFUSED: --migrate-authority-pin cannot be combined with --reestablish-anchor",
            code="usage_error",
            exit_code=EXIT_USAGE,
        )
    abs_state = _resolve_state_dir(state_dir, must_exist=True)
    with _acquire_state_lock(abs_state, nonblocking=False, timeout_seconds=lock_timeout):
      state_dfd, pinned_state_st = _open_state_dir_matching_lock(abs_state)
      try:
        current_time = now or datetime.datetime.now(datetime.timezone.utc)
        cfg = _load_device_config(abs_state)
        # R25 M4: Verify any existing `consent-enrolled.json` BEFORE any irreversible recovery commit!
        _verify_consent_enrolled_marker_at_dfd(state_dfd, cfg)
        anchor = _resolve_rollback_anchor(
            abs_state,
            cfg,
            rollback_anchor=rollback_anchor,
            rollback_anchor_path=rollback_anchor_path,
            allow_same_fs_anchor=allow_same_fs_anchor,
            create_parent=False,
        )
        if not hasattr(anchor, "read_witness") or not hasattr(anchor, "complete_recovery_commit"):
            raise DeviceValidateError(
                "REFUSED: rollback anchor backend does not support epoch-bound recovery",
                code="rollback_anchor_unsupported",
            )

        # Parse & validate incoming record shape BEFORE any state/anchor decision!
        try:
            rec_doc = _AE.parse_strict_json(record_bytes)
            record = _AE.validate_approval_record_shape(rec_doc)
        except _AE.EnforcementError as exc:
            raise _map_enforcement_error(exc) from exc
        if record["record_kind"] != "per-change":
            raise DeviceValidateError("REFUSED: recovery record must be a per-change baseline accept", code="wrong_record_kind")
        if record["host"] != cfg.host_key:
            raise DeviceValidateError("REFUSED: recovery record host mismatch", code="wrong_host")
        if record["signer"] == cfg.host_key:
            raise DeviceValidateError("REFUSED: host key cannot sign recovery record", code="host_key_as_signer")
        if record["verdict"] != "accept" or record["ceremony_class"] != "baseline":
            raise DeviceValidateError("REFUSED: recovery record must carry verdict='accept' and ceremony_class='baseline'", code="invalid_recovery_record")
        if "briefing_sha256" not in record:
            raise DeviceValidateError(
                "REFUSED: recovery record must carry briefing_sha256 binding the exact recovery action, host, epoch, nonce, baseline, and owners",
                code="missing_recovery_binding",
            )

        # R23 H2 + R6 M2: ALWAYS verify live `hwm.json` and `current` generation integrity (or staged roll-forward
        # candidate for `--migrate-authority-pin` across an interrupted actuation) BEFORE any recovery or idempotent receipt!
        hwm, current_gen_name, current_goal_doc, expected_baseline_sha, hwm_dict, expected_hwm_sha = _load_live_state_for_recovery(
            abs_state,
            cfg,
            anchor=anchor,
            allow_pending_rollforward=migrate_authority_pin,
        )

        # R12 H1 + R5 H1: ALWAYS inspect healthy witness FIRST; ONLY verified `anchor_corrupt` enters re-establishment!
        # NEVER treat `anchor_host_mismatch` or transient `anchor_unreadable` I/O errors as corruption!
        witness: dict[str, Any] | None = None
        witness_corrupt = False
        try:
            witness = anchor.read_witness()
        except _AE.StoreRollbackError as exc:
            if exc.code != "anchor_corrupt" or not reestablish_anchor:
                raise _map_enforcement_error(exc) from exc
            witness_corrupt = True
        except _AE.EnforcementError as exc:
            raise _map_enforcement_error(exc) from exc

        # R8 M2 + R6 M2 + R5 H1: Verified idempotent retry ONLY when witness, live current/HWM, intact store,
        # every request parameter, AND durable independent consumed-nonces ledger ALL succeed!
        if isinstance(witness, dict) and not witness_corrupt:
            last_consumed = witness.get("last_consumed_recovery_nonce")
            lcr = witness.get("last_consumed_recovery")
            if isinstance(last_consumed, str) and hmac.compare_digest(last_consumed, record["nonce"]):
                store_snap: dict[str, Any] | None = None
                if _is_approval_store_present(abs_state):
                    _approval_root, _store_dir = _approval_paths(abs_state)
                    try:
                        _chk_store = _AE.ReplayStore(_store_dir, cfg.host_key, anchor=anchor, require_private=True)
                        store_snap = _chk_store.inspect_readonly(allow_voided=False, require_private=True)
                    except _AE.EnforcementError:
                        store_snap = None
                if isinstance(store_snap, dict) and isinstance(lcr, dict):
                    if recovery_epoch is not None and recovery_epoch != lcr["epoch"]:
                        raise DeviceValidateError(
                            f"REFUSED: retry recovery_epoch {recovery_epoch} != completed recovery epoch {lcr['epoch']}",
                            code="recovery_epoch_conflict",
                        )
                    if bool(reestablish_anchor) != bool(lcr["reestablish"]):
                        raise DeviceValidateError(
                            "REFUSED: retry reestablish_anchor flag does not match completed recovery action",
                            code="recovery_action_mismatch",
                        )
                    if bool(repair_consumed_ledger) != bool(lcr.get("repair_consumed_ledger", False)):
                        raise DeviceValidateError(
                            "REFUSED: retry repair_consumed_ledger flag does not match completed recovery action",
                            code="recovery_action_mismatch",
                        )
                    if bool(migrate_authority_pin) != bool(lcr.get("migrate_authority_pin", False)):
                        raise DeviceValidateError(
                            "REFUSED: retry migrate_authority_pin flag does not match completed recovery action",
                            code="recovery_action_mismatch",
                        )
                    if isinstance(anchor, _StrictFileRollbackAnchor):
                        lcr_sdir = witness.get("pinned_store_dir_sha256") or lcr.get("target_store_dir_sha256")
                        lcr_inst = witness.get("pinned_state_instance_sha256") or lcr.get("target_state_instance_sha256")
                        if isinstance(lcr_sdir, str) and not hmac.compare_digest(anchor._store_dir_sha256() or "", lcr_sdir):
                            raise DeviceValidateError(
                                "REFUSED: retry destination state directory does not match completed recovery destination",
                                code="recovery_destination_mismatch",
                            )
                        if isinstance(lcr_inst, str):
                            try:
                                retry_toks = _read_state_authority_tokens_at_dfd(state_dfd, expected_host_key=cfg.host_key)
                            except _AE.EnforcementError as exc:
                                raise _map_enforcement_error(exc) from exc
                            retry_cands = (
                                (_state_instance_sha256(retry_toks[0]), _state_instance_sha256(retry_toks[1]))
                                if (retry_toks is not None and retry_toks[1] is not None)
                                else ((_state_instance_sha256(retry_toks[0]),) if retry_toks is not None else ())
                            )
                            if not any(hmac.compare_digest(c, lcr_inst) for c in retry_cands):
                                raise DeviceValidateError(
                                    "REFUSED: retry state volume instance does not match completed recovery destination",
                                    code="recovery_destination_mismatch",
                                )
                    if reestablish_anchor:
                        oob = _parse_recovery_owner_keys(cfg, recovery_owner_keys)
                        if not oob or not hmac.compare_digest(_AE.canonical_sha256(sorted(oob)), lcr["recovery_owners_sha256"]):
                            raise DeviceValidateError(
                                "REFUSED: retry recovery_owner_keys do not match completed recovery owner set",
                                code="recovery_owners_mismatch",
                            )
                    if not hmac.compare_digest(record["briefing_sha256"], lcr["recovery_action_sha256"]):
                        raise DeviceValidateError(
                            "REFUSED: retry recovery record briefing_sha256 does not match completed recovery action digest",
                            code="recovery_binding_mismatch",
                        )
                    if lcr["baseline_sha256"] != expected_baseline_sha:
                        raise DeviceValidateError(
                            "REFUSED: live current baseline disagrees with completed recovery baseline",
                            code="recovery_baseline_mismatch",
                        )
                    if "hwm_sha256" in lcr and lcr["hwm_sha256"] != expected_hwm_sha:
                        raise DeviceValidateError(
                            "REFUSED: live on-device HWM disagrees with completed recovery HWM",
                            code="recovery_hwm_mismatch",
                        )
                    if migrate_authority_pin and store_snap.get("pending_actuation") is not None:
                        _verify_pending_actuation_migration_parity(
                            abs_state=abs_state,
                            current_gen_name=current_gen_name,
                            baseline_sha=expected_baseline_sha,
                            hwm=hwm,
                            existing=store_snap,
                            witness=witness,
                        )
                    else:
                        if store_snap.get("applied_baseline_sha256") != expected_baseline_sha:
                            raise DeviceValidateError(
                                "REFUSED: approval store baseline disagrees with live current generation",
                                code="approval_baseline_mismatch",
                            )
                        stored_hwm = store_snap.get("applied_hwm")
                        if stored_hwm is not None and not _hwm_matches_dict(hwm, stored_hwm):
                            raise DeviceValidateError(
                                "REFUSED: live on-device HWM disagrees with anchored approval-store HWM",
                                code="approval_hwm_mismatch",
                            )
                        pinned_hwm = witness.get("pinned_hwm")
                        if pinned_hwm is not None and not _hwm_matches_dict(hwm, pinned_hwm):
                            raise DeviceValidateError(
                                "REFUSED: live on-device HWM disagrees with witness pinned HWM",
                                code="recovery_hwm_mismatch",
                            )
                    try:
                        _AE.verify_record_signature(record)
                    except _AE.EnforcementError as exc:
                        raise _map_enforcement_error(exc) from exc
                    pinned_owners = witness.get("pinned_owners")
                    if (
                        not isinstance(pinned_owners, list)
                        or record["signer"] not in pinned_owners
                        or not hmac.compare_digest(record["signer"], lcr["signer"])
                    ):
                        raise DeviceValidateError(
                            "REFUSED: recovery record signer does not match completed recovery owner authority",
                            code="signer_not_owner",
                        )
                    if expected_baseline_sha is not None and not hmac.compare_digest(record["proposed_sha256"], expected_baseline_sha):
                        raise DeviceValidateError(
                            "REFUSED: recovery record proposed_sha256 mismatches live baseline",
                            code="recovery_baseline_mismatch",
                        )
                    # R20 H1/H3 + R8 M2: Serialize redelivery finalization + sidecar retirement on the independent
                    # anchor lock (releasing BEFORE acquiring `_cleanup_store.locked()` to preserve fixed lock order).
                    preserved_ledger_retry: str | None = None
                    anchor_lock_ctx = anchor.locked() if hasattr(anchor, "locked") else contextlib.nullcontext()
                    try:
                        with anchor_lock_ctx:
                            # Re-verify witness under `anchor.locked()` before mutating ledger or sidecars.
                            cur_w_locked = anchor.read_witness()
                            if (
                                not isinstance(cur_w_locked, dict)
                                or cur_w_locked.get("store_generation") != witness.get("store_generation")
                                or cur_w_locked.get("store_sha256") != witness.get("store_sha256")
                                or not isinstance(cur_w_locked.get("last_consumed_recovery"), dict)
                                or cur_w_locked.get("last_consumed_recovery_nonce") != record["nonce"]
                            ):
                                raise _AE.StoreRollbackError(
                                    "anchor_state_changed",
                                    "rollback anchor witness changed before redelivery finalization; retry",
                                )
                            witness = cur_w_locked
                            lcr = witness["last_consumed_recovery"]
                            expected_committed_sha = lcr.get("committed_ledger_sha256")
                            pending_rec = (
                                anchor._read_verified_pending_ledger_record(witness)
                                if lcr.get("ledger_finalized") is False
                                else None
                            )
                            pending_entries = pending_rec["entries"] if pending_rec is not None else None
                            if repair_consumed_ledger:
                                need_repair = False
                                allow_healthy_retry = False
                                lcr_superseded = list(lcr.get("superseded_nonces") or [])
                                required_receipt = list(
                                    reversed(dict.fromkeys(reversed([*lcr_superseded, record["nonce"]])))
                                )
                                already_finalized = lcr.get("ledger_finalized") is True
                                legacy_no_flag = "ledger_finalized" not in lcr
                                if (
                                    not already_finalized
                                    and isinstance(expected_committed_sha, str)
                                    and anchor._is_pending_recovery_ledger_already_durable(witness)
                                ):
                                    pass
                                elif not already_finalized:
                                    try:
                                        cur_led_retry = anchor.read_consumed_nonces(prior_witness=witness)
                                    except _AE.StoreRollbackError as lex:
                                        if lex.code not in ("consumed_ledger_corrupt", "consumed_ledger_missing"):
                                            raise DeviceValidateError(
                                                f"REFUSED: independent consumed-nonces ledger could not be verified ({lex.code}: {lex}); "
                                                "retry with the same signed recovery record once storage is readable",
                                                code=lex.code,
                                            ) from lex
                                        if legacy_no_flag and lex.code == "consumed_ledger_missing":
                                            raise DeviceValidateError(
                                                "REFUSED: legacy repair receipt lacks finalization state for a missing ledger; "
                                                "issue a fresh owner-signed `recover-nonce --repair-consumed-ledger` ceremony",
                                                code="consumed_ledger_missing",
                                            ) from lex
                                        need_repair = True
                                    else:
                                        if isinstance(expected_committed_sha, str):
                                            if not hmac.compare_digest(_AE.canonical_sha256(cur_led_retry), expected_committed_sha):
                                                need_repair = True
                                                allow_healthy_retry = True
                                        else:
                                            anchor.record_consumed_nonces_batch(required_receipt, prior_witness=witness)
                                else:
                                    try:
                                        anchor.record_consumed_nonces_batch(required_receipt, prior_witness=witness)
                                    except _AE.StoreRollbackError as lex:
                                        if lex.code not in ("consumed_ledger_corrupt", "consumed_ledger_missing"):
                                            raise DeviceValidateError(
                                                f"REFUSED: independent consumed-nonces ledger could not be verified ({lex.code}: {lex}); "
                                                "retry with the same signed recovery record once storage is readable",
                                                code=lex.code,
                                            ) from lex
                                        raise DeviceValidateError(
                                            f"REFUSED: completed repair receipt was already finalized; subsequent ledger {lex.code} "
                                            "requires a fresh owner-signed `recover-nonce --repair-consumed-ledger` ceremony",
                                            code=lex.code,
                                        ) from lex
                                if need_repair:
                                    if pending_entries is not None:
                                        repair_seeds = [n for n in pending_entries if n != record["nonce"]]
                                    elif isinstance(expected_committed_sha, str) and hmac.compare_digest(
                                        _AE.canonical_sha256([*lcr_superseded, record["nonce"]]), expected_committed_sha
                                    ):
                                        repair_seeds = list(lcr_superseded)
                                    else:
                                        disk_consumed, _ = _collect_disk_store_recovery_history(abs_state, cfg)
                                        dup_recoverable = anchor.read_recoverable_duplicate_ledger_nonces(
                                            expected_target_ledger_sha256=lcr.get("target_ledger_sha256")
                                        )
                                        repair_seeds = [*disk_consumed, *dup_recoverable, *lcr_superseded]
                                    preserved_ledger_retry = anchor.complete_consumed_ledger_repair(
                                        consumed_nonce=record["nonce"],
                                        expected_target_ledger_sha256=lcr.get("target_ledger_sha256"),
                                        seed_nonces=repair_seeds,
                                        expected_committed_ledger_sha256=(
                                            expected_committed_sha if isinstance(expected_committed_sha, str) else None
                                        ),
                                        allow_healthy_target=allow_healthy_retry,
                                    )
                            else:
                                # R20 H3: Already-finalized ordinary receipts verify the live ledger contains the
                                # current receipt evidence WITHOUT republishing the original 128-entry store history
                                # (which could undo later sidecar migrations!). Exact reconstruction is restricted to
                                # pending (`ledger_finalized is False`) or untagged legacy receipts.
                                if lcr.get("ledger_finalized") is True:
                                    live_ord_led = anchor.read_consumed_nonces(prior_witness=witness)
                                    live_ord_set = set(live_ord_led)
                                    req_live = [
                                        *(n for n in (lcr.get("superseded_nonces") or []) if isinstance(n, str) and _AE.NONCE_RE.match(n)),
                                        record["nonce"],
                                    ]
                                    if not all(n in live_ord_set for n in req_live):
                                        raise _AE.StoreRollbackError(
                                            "recovery_ledger_finalize_failed",
                                            "finalized recovery receipt entries are missing from independent consumed-nonces ledger",
                                        )
                                elif (
                                    lcr.get("ledger_finalized") is False
                                    and isinstance(expected_committed_sha, str)
                                    and anchor._is_pending_recovery_ledger_already_durable(witness)
                                ):
                                    pass
                                elif pending_rec is not None:
                                    anchor._finalize_verified_pending_ledger(
                                        witness,
                                        pending_rec,
                                        allow_missing_destination=True,
                                    )
                                else:
                                    lcr_superseded = list(lcr.get("superseded_nonces") or [])
                                    store_committed = [
                                        n
                                        for n in (store_snap.get("consumed_recovery_nonces") or [])
                                        if isinstance(n, str) and _AE.NONCE_RE.match(n)
                                    ]
                                    committed_ordered = list(
                                        reversed(
                                            dict.fromkeys(
                                                reversed([*store_committed, *lcr_superseded, record["nonce"]])
                                            )
                                        )
                                    )[-MAX_CONSUMED_NONCES_LEDGER_ENTRIES:]
                                    if lcr.get("ledger_finalized") is False:
                                        if isinstance(expected_committed_sha, str) and not hmac.compare_digest(
                                            _AE.canonical_sha256(committed_ordered), expected_committed_sha
                                        ):
                                            raise _AE.StoreRollbackError(
                                                "recovery_ledger_finalize_failed",
                                                "reconstructed consumed-nonces ledger disagrees with committed_ledger_sha256 on retry",
                                            )
                                        if isinstance(expected_committed_sha, str):
                                            anchor._finalize_verified_pending_ledger(
                                                witness,
                                                {
                                                    "entries": committed_ordered,
                                                    "pre_commit_ledger_sha256": lcr.get("pre_commit_ledger_sha256"),
                                                },
                                                allow_missing_destination=True,
                                            )
                                        else:
                                            anchor.record_consumed_nonces_batch(committed_ordered, prior_witness=witness)
                                    else:
                                        anchor.record_consumed_nonces_batch(committed_ordered, prior_witness=witness)
                            # R16 M1: Verify the exact expected witness identity before marking finalized or retiring sidecars!
                            anchor.mark_consumed_ledger_established(
                                mark_recovery_finalized=True,
                                expected_recovery_nonce=record["nonce"],
                                expected_recovery_epoch=lcr["epoch"],
                                expected_store_generation=witness.get("store_generation"),
                                expected_store_sha256=witness.get("store_sha256"),
                            )
                            # Only AFTER the required ledger receipt is durable, retire `.pending-ledger`, and retire
                            # surviving re-establishment sidecars ONLY when all of their required history is durable!
                            anchor._retire_pending_ledger(ignore_errors=True)
                            can_retire_reest = True
                            try:
                                live_led_post = anchor.read_consumed_nonces(prior_witness=witness)
                                live_post_set = set(live_led_post)
                                surv_ch = anchor.read_reestablish_challenge(allow_legacy_for_supersession=True)
                                surv_tx = anchor.read_reestablish_tx()
                                surv_req: list[str] = []
                                if isinstance(surv_ch, dict) and isinstance(surv_ch.get("superseded_nonces"), list):
                                    surv_req.extend(surv_ch["superseded_nonces"])
                                if isinstance(surv_tx, dict) and isinstance(surv_tx.get("nonce"), str):
                                    surv_req.append(surv_tx["nonce"])
                                if any(n not in live_post_set for n in surv_req):
                                    can_retire_reest = False
                            except _AE.EnforcementError:
                                can_retire_reest = False
                            if can_retire_reest:
                                anchor._retire_reestablish_sidecars(ignore_errors=True)
                    except DeviceValidateError:
                        raise
                    except _AE.StoreRollbackError as exc:
                        if exc.code in (
                            "anchor_state_changed",
                            "anchor_host_mismatch",
                            "consumed_ledger_unreadable",
                            "consumed_ledger_capacity_exceeded",
                            "consumed_ledger_target_changed",
                            "consumed_ledger_corrupt",
                            "anchor_mode_unsafe",
                            "anchor_unrecoverable_entry",
                            "anchor_oversize_unrecoverable",
                            "anchor_corrupt",
                            "pending_ledger_metadata_unsafe",
                            "anchor_lock_timeout",
                        ):
                            raise _map_enforcement_error(exc) from exc
                        raise DeviceValidateError(
                            f"REFUSED: recovery witness is committed but independent consumed-nonces ledger could not be finalized "
                            f"(retry with the same signed recovery record): {exc}",
                            code="recovery_ledger_finalize_failed",
                        ) from exc
                    except _AE.EnforcementError as exc:
                        raise DeviceValidateError(
                            f"REFUSED: recovery witness is committed but independent consumed-nonces ledger could not be finalized "
                            f"(retry with the same signed recovery record): {exc}",
                            code="recovery_ledger_finalize_failed",
                        ) from exc
                    # R24 H4: Perform redelivery old-generation cleanup, marker ensure, and prepared-dir cleanup
                    # strictly through pinned `state_dfd`-anchored handles so a mount change can never touch another volume!
                    w_gen = witness.get("store_generation")
                    if isinstance(w_gen, int):
                        try:
                            app_dfd_rd = _open_owned_subdir_at(
                                state_dfd, "approval", label="approval", require_private=True, create_if_missing=False
                            )
                            try:
                                st_dfd_rd = _open_owned_subdir_at(
                                    app_dfd_rd,
                                    "replay-store",
                                    label="approval replay-store",
                                    require_private=True,
                                    create_if_missing=False,
                                )
                                try:
                                    _cleanup_old_store_generations_at_dfd(st_dfd_rd, w_gen)
                                    _fsync_dir_fd_strict(st_dfd_rd, label="approval replay-store")
                                finally:
                                    os.close(st_dfd_rd)
                            finally:
                                os.close(app_dfd_rd)
                        except (OSError, DeviceValidateError, _AE.EnforcementError):
                            pass
                    # R9 L1 + R24 H4: Preserve valid `consent-enrolled.json` untouched strictly via pinned `state_dfd`!
                    _ensure_consent_enrolled_marker_preserving_existing_at_dfd(
                        state_dfd,
                        cfg,
                        fallback_timestamp=lcr.get("recovered_at") or current_time,
                    )
                    if isinstance(anchor, _StrictFileRollbackAnchor):
                        lcr_inst_fin = lcr.get("target_state_instance_sha256")
                        if isinstance(lcr_inst_fin, str):
                            try:
                                fin_toks = _read_state_authority_tokens_at_dfd(state_dfd, expected_host_key=cfg.host_key)
                                if fin_toks is not None and fin_toks[1] is not None and hmac.compare_digest(
                                    _state_instance_sha256(fin_toks[1]), lcr_inst_fin
                                ):
                                    _write_state_authority_at_dfd(state_dfd, cfg.host_key, fin_toks[1])
                            except (_AE.EnforcementError, DeviceValidateError, OSError):
                                pass
                        _retire_pending_state_authority_at_dfd(state_dfd)
                    was_preserved = bool(lcr.get("store_preserved", False))
                    if not was_preserved:
                        _clear_prepared_generations_at_dfd(state_dfd)
                    return {
                        "status": "already_recovered",
                        "host_key": cfg.host_key,
                        "signer": record["signer"],
                        "recovery_epoch": witness.get("recovery_epoch"),
                        "reestablish_anchor": bool(reestablish_anchor),
                        "repair_consumed_ledger": bool(repair_consumed_ledger),
                        "store_preserved": was_preserved,
                        "preserved_corrupt_anchor": None,
                        "preserved_corrupt_ledger": preserved_ledger_retry,
                        "applied_baseline_sha256": expected_baseline_sha,
                        "grants_voided": not was_preserved,
                    }
            # R6 H4: Allow `--reestablish-anchor` on a healthy witness ONLY if it is a genuinely legacy unpinned witness!
            legacy_unpinned = _is_legacy_unpinned_witness(abs_state, cfg, anchor=anchor, witness=witness)
            if reestablish_anchor and not legacy_unpinned:
                raise DeviceValidateError(
                    "REFUSED: a healthy rollback anchor witness already exists for this host; "
                    "leftover re-establishment challenge cannot overwrite a healthy witness",
                    code="anchor_healthy_exists",
                )

        if reestablish_anchor:
            try:
                challenge = anchor.read_reestablish_challenge(allow_legacy_for_supersession=False)
            except _AE.EnforcementError as exc:
                raise _map_enforcement_error(exc) from exc
            if not isinstance(challenge, dict):
                raise DeviceValidateError(
                    "REFUSED: no active anchor re-establishment challenge (run `recover-nonce --reestablish-anchor` first)",
                    code="recovery_nonce_missing",
                )
            active_epoch = int(challenge["epoch"])
        else:
            if not isinstance(witness, dict) or not isinstance(witness.get("recovery_challenge"), dict):
                raise DeviceValidateError(
                    "REFUSED: no active recovery challenge in independent rollback anchor (run `recover-nonce` first)",
                    code="recovery_nonce_missing",
                )
            challenge = witness["recovery_challenge"]
            active_epoch = int(challenge["epoch"])
            if witness.get("recovery_epoch") != active_epoch:
                raise DeviceValidateError("REFUSED: rollback anchor recovery_epoch mismatch", code="recovery_epoch_conflict")

        if recovery_epoch is not None and recovery_epoch != active_epoch:
            raise DeviceValidateError(
                f"REFUSED: supplied recovery_epoch {recovery_epoch} != active anchor epoch {active_epoch}",
                code="recovery_epoch_conflict",
            )
        if bool(challenge.get("repair_consumed_ledger", False)) != bool(repair_consumed_ledger):
            raise DeviceValidateError(
                "REFUSED: repair_consumed_ledger flag does not match the active recovery challenge",
                code="recovery_action_mismatch",
            )
        if bool(challenge.get("migrate_authority_pin", False)) != bool(migrate_authority_pin):
            raise DeviceValidateError(
                "REFUSED: migrate_authority_pin flag does not match the active recovery challenge",
                code="recovery_action_mismatch",
            )
        expected_nonce = str(challenge["nonce"])
        expected_target_ledger_sha = challenge.get("target_ledger_sha256") if repair_consumed_ledger else None
        preserve_store_bound = bool(challenge.get("preserve_store", False)) if (repair_consumed_ledger or migrate_authority_pin) else False
        expected_store_gen = challenge.get("expected_store_generation") if preserve_store_bound else None
        expected_store_sha = challenge.get("expected_store_sha256") if preserve_store_bound else None
        chal_target_sdir = challenge.get("target_store_dir_sha256")
        chal_target_inst = challenge.get("target_state_instance_sha256")

        # R19 H1 + R15 M2 + R8 M4 + R7 H4: Read the independent consumed-nonces ledger ONCE to derive BOTH
        # the planned input entries AND the exact `pre_commit_ledger_sha256` from the same verified snapshot!
        anchor_consumed_nonces: list[str] = []
        pre_commit_ledger_sha: str | None = expected_target_ledger_sha if repair_consumed_ledger else None
        if not repair_consumed_ledger:
            try:
                anchor_consumed_nonces, pre_commit_ledger_sha = anchor.read_consumed_nonces_with_digest(
                    prior_witness=(witness if not witness_corrupt else None)
                )
            except _AE.EnforcementError as exc:
                raise _map_enforcement_error(exc) from exc
        else:
            try:
                anchor_consumed_nonces = anchor.read_recoverable_duplicate_ledger_nonces(
                    expected_target_ledger_sha256=expected_target_ledger_sha
                )
            except _AE.EnforcementError as exc:
                raise _map_enforcement_error(exc) from exc
        prior_consumed_nonces, max_disk_gen = _collect_disk_store_recovery_history(abs_state, cfg)
        if expected_nonce in anchor_consumed_nonces or expected_nonce in prior_consumed_nonces:
            raise DeviceValidateError(
                "REFUSED: recovery challenge nonce was already consumed by an earlier recovery; run a fresh `recover-nonce`",
                code="recovery_nonce_replayed",
            )

        if challenge.get("baseline_sha256") != expected_baseline_sha:
            raise DeviceValidateError(
                "REFUSED: verified current baseline changed since recovery challenge issuance",
                code="recovery_baseline_mismatch",
            )

        # R7 H3: Verify COMPLETE HWM commitment (including explicit None) against live state in BOTH recovery modes!
        if "hwm_sha256" not in challenge or challenge.get("hwm_sha256") != expected_hwm_sha:
            raise DeviceValidateError(
                "REFUSED: verified on-device HWM changed since recovery challenge issuance (or challenge lacks HWM binding)",
                code="recovery_hwm_mismatch",
            )

        # R23 H2 + R6 H1 + R4 H2: On normal recovery with healthy anchor, baseline AND HWM MUST match independently pinned values!
        # When `migrate_authority_pin` is preserving an intact store with an in-flight `pending_actuation`, verify exact
        # pre- or post-promotion parity against witness + `device_tx` and preserve witness baseline/HWM pins verbatim for `reconcile`.
        pending_migration_active = False
        witness_pinned_baseline = expected_baseline_sha
        witness_pinned_hwm = hwm_dict
        if isinstance(witness, dict) and not witness_corrupt and not reestablish_anchor:
            if migrate_authority_pin and preserve_store_bound:
                _app_r_chk, _st_d_chk = _approval_paths(abs_state)
                _ex_chk = _inspect_store_for_recovery(_st_d_chk, cfg.host_key, anchor=anchor)
                if isinstance(_ex_chk, dict) and not _ex_chk.get("voided") and _ex_chk.get("pending_actuation") is not None:
                    _verify_pending_actuation_migration_parity(
                        abs_state=abs_state,
                        current_gen_name=current_gen_name,
                        baseline_sha=expected_baseline_sha,
                        hwm=hwm,
                        existing=_ex_chk,
                        witness=witness,
                    )
                    pending_migration_active = True
                    witness_pinned_baseline = witness.get("pinned_baseline_sha256")
                    witness_pinned_hwm = witness.get("pinned_hwm")
            if not pending_migration_active:
                pinned_base = witness.get("pinned_baseline_sha256")
                if pinned_base is not None and pinned_base != expected_baseline_sha:
                    raise DeviceValidateError(
                        f"REFUSED: verified current baseline ({expected_baseline_sha}) disagrees with independent anchor's pinned baseline ({pinned_base})",
                        code="recovery_baseline_rollback",
                    )
                pinned_hwm = witness.get("pinned_hwm")
                if pinned_hwm is not None and not _hwm_matches_dict(hwm, pinned_hwm):
                    raise DeviceValidateError(
                        "REFUSED: verified on-device HWM disagrees with independent anchor's pinned HWM",
                        code="recovery_hwm_mismatch",
                    )

        # R6 H2: Resolve authoritative owners AND verify exact match with challenge's `recovery_owners_sha256` BEFORE signature/store writes!
        authorized_owners = _resolve_recovery_owners(
            abs_state,
            cfg,
            anchor=anchor,
            witness=witness,
            reestablish=reestablish_anchor,
            recovery_owner_keys=recovery_owner_keys,
        )
        sorted_owners = sorted(authorized_owners)
        actual_owners_sha = _AE.canonical_sha256(sorted_owners)
        chal_owners_sha = challenge.get("recovery_owners_sha256")
        if not isinstance(chal_owners_sha, str) or not hmac.compare_digest(actual_owners_sha, chal_owners_sha):
            raise DeviceValidateError(
                "REFUSED: supplied recovery owner set does not match the canonical owner set committed in the recovery challenge",
                code="recovery_owners_mismatch",
            )

        # R23 H1 + H5 + R22 H1 + M1: Require BOTH signed destination pins for first delivery through a file anchor
        # (refusing legacy pre-R22 challenges with `recovery_challenge_legacy` so fresh `recover-nonce` supersedes them),
        # and verify this pinned `state_dfd` matches BOTH the destination directory AND volume instance token!
        def _resolve_pinned_destination_token_at_dfd(
            sfd: int,
            *,
            target_inst_sha: str,
        ) -> tuple[str | None, str | None]:
            """Verify pinned `sfd` holds active or nonce-bound pending authority matching `target_inst_sha` (R23 H5).

            Returns `(promote_instance_id, prior_active_instance_id)`.
            """
            try:
                cur_toks = _read_state_authority_tokens_at_dfd(sfd, expected_host_key=cfg.host_key)
            except _AE.StoreRollbackError as exc:
                if preserve_store_bound and not migrate_authority_pin:
                    raise _map_enforcement_error(exc) from exc
                cur_toks = None
            cur_primary = cur_toks[0] if cur_toks is not None else None
            cur_staged = cur_toks[1] if cur_toks is not None else None
            if preserve_store_bound and not migrate_authority_pin:
                if cur_primary is not None and hmac.compare_digest(_state_instance_sha256(cur_primary), target_inst_sha):
                    return None, cur_primary
                if cur_staged is not None and hmac.compare_digest(_state_instance_sha256(cur_staged), target_inst_sha):
                    return cur_staged, cur_primary
                raise DeviceValidateError(
                    "REFUSED: preservation-only ledger repair is bound to a different state volume instance",
                    code="recovery_destination_mismatch",
                )
            pend_id = _read_pending_state_authority_at_dfd(sfd, host_key=cfg.host_key, expected_nonce=expected_nonce)
            if pend_id is not None and hmac.compare_digest(_state_instance_sha256(pend_id), target_inst_sha):
                return pend_id, cur_primary
            if cur_primary is not None and hmac.compare_digest(_state_instance_sha256(cur_primary), target_inst_sha):
                return cur_primary, cur_primary
            if cur_staged is not None and hmac.compare_digest(_state_instance_sha256(cur_staged), target_inst_sha):
                return cur_staged, cur_primary
            raise DeviceValidateError(
                "REFUSED: recovery record is bound to a different target state volume instance (missing matching pending authority token)",
                code="recovery_destination_mismatch",
            )

        if isinstance(anchor, _StrictFileRollbackAnchor):
            if not (
                isinstance(chal_target_sdir, str)
                and _AE.SHA256_RE.match(chal_target_sdir) is not None
                and isinstance(chal_target_inst, str)
                and _AE.SHA256_RE.match(chal_target_inst) is not None
            ):
                raise DeviceValidateError(
                    "REFUSED: active recovery challenge lacks destination directory and volume bindings (legacy pre-R22 challenge); "
                    "run a fresh `recover-nonce` on the intended state directory to supersede it and sign a destination-bound recovery record",
                    code="recovery_challenge_legacy",
                )
            live_sdir_rec = anchor._store_dir_sha256()
            if live_sdir_rec is None or not hmac.compare_digest(live_sdir_rec, chal_target_sdir):
                raise DeviceValidateError(
                    "REFUSED: recovery record is bound to a different target state directory",
                    code="recovery_destination_mismatch",
                )
            _resolve_pinned_destination_token_at_dfd(state_dfd, target_inst_sha=chal_target_inst)

        # Authenticate owner-signed recovery record (R8 M4 + R7 H3 + R6 H2: bind host, epoch, nonce, baseline, HWM, action, owners, & ledger repair!).
        try:
            if not hmac.compare_digest(record["nonce"], expected_nonce):
                raise DeviceValidateError("REFUSED: recovery record nonce mismatch", code="invalid_nonce")
            if expected_baseline_sha is not None and not hmac.compare_digest(record["proposed_sha256"], expected_baseline_sha):
                raise DeviceValidateError("REFUSED: recovery record proposed_sha256 mismatches active current generation", code="proposed_sha256_mismatch")
            recovery_action_sha = _recovery_action_digest(
                host_key=cfg.host_key,
                recovery_epoch=active_epoch,
                nonce=expected_nonce,
                baseline_sha256=expected_baseline_sha,
                hwm_sha256=expected_hwm_sha,
                recovery_owners_sha256=chal_owners_sha,
                reestablish=reestablish_anchor,
                repair_consumed_ledger=repair_consumed_ledger,
                target_ledger_sha256=expected_target_ledger_sha,
                preserve_store=preserve_store_bound,
                expected_store_generation=expected_store_gen,
                expected_store_sha256=expected_store_sha,
                target_store_dir_sha256=chal_target_sdir if isinstance(chal_target_sdir, str) else None,
                target_state_instance_sha256=chal_target_inst if isinstance(chal_target_inst, str) else None,
                migrate_authority_pin=migrate_authority_pin,
            )
            if not hmac.compare_digest(record["briefing_sha256"], recovery_action_sha):
                raise DeviceValidateError(
                    "REFUSED: recovery record briefing_sha256 does not bind this recovery epoch, action, HWM, owner set, and ledger repair",
                    code="recovery_epoch_conflict",
                )
            _AE.verify_record_signature(record)
        except _AE.EnforcementError as exc:
            raise _map_enforcement_error(exc) from exc

        if not authorized_owners or record["signer"] not in authorized_owners:
            raise DeviceValidateError(
                "REFUSED: recovery record signer is not an authorized owner for this device",
                code="signer_not_owner",
            )
        _validate_anchor_witness_size_budget(
            cfg,
            owners=sorted_owners,
            anchor=anchor,
            existing_witness=(witness if (isinstance(witness, dict) and not witness_corrupt) else None),
        )

        # R17 H1/H2 + R12 H2/M2/M3 + R11 M1/H1 + R8 M3/H1/M4: Run ALL strictly non-mutating preflight, store-eligibility,
        # complete-history capacity, AND exact serialized witness size checks BEFORE creating ANY backup hardlinks,
        # approval directories, `.replay-store.lock`, or candidate `replay-store.v<next_gen>.json`!
        expected_target_sha = challenge.get("target_anchor_sha256") if reestablish_anchor else None
        allow_incomplete_ledger_repair = False
        if repair_consumed_ledger and isinstance(witness, dict) and not witness_corrupt:
            try:
                allow_incomplete_ledger_repair = anchor._is_incomplete_ledger_unrecoverable(witness)
            except _AE.EnforcementError as exc:
                raise _map_enforcement_error(exc) from exc
        expected_prior_witness = (
            copy.deepcopy(witness) if (isinstance(witness, dict) and not witness_corrupt and not reestablish_anchor) else None
        )
        try:
            anchor.preflight_recovery_commit(
                expected_epoch=active_epoch,
                consumed_nonce=expected_nonce,
                reestablish=reestablish_anchor,
                expected_target_anchor_sha256=expected_target_sha,
                repair_consumed_ledger=repair_consumed_ledger,
                expected_target_ledger_sha256=expected_target_ledger_sha,
                expected_pre_commit_ledger_sha256=(None if repair_consumed_ledger else pre_commit_ledger_sha),
                expected_prior_witness=expected_prior_witness,
                create_backups=False,
                allow_healthy_target=allow_incomplete_ledger_repair,
            )
        except _AE.EnforcementError as exc:
            raise _map_enforcement_error(exc) from exc

        approval_root, store_dir = _approval_paths(abs_state)
        prior_gen = witness.get("store_generation") if isinstance(witness, dict) else None
        store = _AE.ReplayStore(store_dir, cfg.host_key, anchor=anchor, require_private=True)
        recovered_at_str = _TUF.format_utc_timestamp(current_time)
        superseded_from_ch = list(challenge.get("superseded_nonces") or [])
        witness_prev_consumed: list[str] = []
        if isinstance(witness, dict):
            w_lcr = witness.get("last_consumed_recovery")
            if isinstance(w_lcr, dict) and isinstance(w_lcr.get("superseded_nonces"), list):
                witness_prev_consumed.extend(w_lcr["superseded_nonces"])
            if isinstance(witness.get("last_consumed_recovery_nonce"), str):
                witness_prev_consumed.append(witness["last_consumed_recovery_nonce"])
        # R14 H2: Eviction priority (ascending, lowest -> highest):
        #   1. Unauthenticated local disk store history (`prior_consumed_nonces`) — fills available slack slots ONLY!
        #   2. Trusted independent ledger (`anchor_consumed_nonces`) — NEVER displaced by restored local disk history!
        #   3. Required transaction entries (`witness_prev_consumed`, `superseded_from_ch`, `expected_nonce`) — highest
        #      priority; if required transaction entries alone exceed 128, refuse BEFORE commit!
        required_tx_nonces = list(
            reversed(dict.fromkeys(reversed([*witness_prev_consumed, *superseded_from_ch, expected_nonce])))
        )
        if len(required_tx_nonces) > MAX_CONSUMED_NONCES_LEDGER_ENTRIES:
            raise DeviceValidateError(
                f"REFUSED: required recovery transaction nonces ({len(required_tx_nonces)}) exceed "
                f"independent ledger capacity ({MAX_CONSUMED_NONCES_LEDGER_ENTRIES})",
                code="consumed_ledger_capacity_exceeded",
            )
        all_prior_consumed = list(
            reversed(
                dict.fromkeys(
                    reversed([*prior_consumed_nonces, *anchor_consumed_nonces, *witness_prev_consumed, *superseded_from_ch])
                )
            )
        )
        # R12 H2: When repairing a corrupt ledger, NEVER silently drop historical nonces! Preserve the complete union
        # (and fail closed if complete union + consumed_nonce exceeds ledger capacity).
        if repair_consumed_ledger:
            merged_prior_consumed = all_prior_consumed
        else:
            merged_prior_consumed = all_prior_consumed[-(MAX_CONSUMED_NONCES_LEDGER_ENTRIES - 1) :]

        def _verify_preserved_store_nonmutating() -> None:
            cur_w = witness
            if not reestablish_anchor:
                try:
                    cur_w = anchor.read_witness()
                except _AE.EnforcementError as exc:
                    raise DeviceValidateError(
                        f"REFUSED: witness could not be verified for preservation-bound ledger repair: {exc}",
                        code="preserved_store_unverifiable",
                    ) from exc
            if (
                reestablish_anchor
                or not isinstance(cur_w, dict)
                or cur_w.get("store_generation") != expected_store_gen
                or not isinstance(cur_w.get("store_sha256"), str)
                or not isinstance(expected_store_sha, str)
                or not hmac.compare_digest(cur_w["store_sha256"], expected_store_sha)
            ):
                raise DeviceValidateError(
                    "REFUSED: witness store commitment changed since preservation-bound ledger repair was issued; "
                    "issue a fresh recovery ceremony",
                    code="preserved_store_unverifiable",
                )
            try:
                afd = _open_owned_dir_fd(approval_root, label="approval", require_private=True)
                os.close(afd)
            except (OSError, DeviceValidateError) as exc:
                raise DeviceValidateError(
                    f"REFUSED: signed ledger repair is bound to preserving the intact replay store, but the approval "
                    f"directory is missing or unverifiable: {exc}",
                    code="preserved_store_unverifiable",
                ) from exc
            try:
                existing_p = store.inspect_readonly(allow_voided=False, require_private=True)
            except (OSError, _AE.EnforcementError) as exc:
                raise DeviceValidateError(
                    f"REFUSED: signed ledger repair is bound to preserving the intact replay store, but the store "
                    f"could not be verified at delivery (retry when readable or issue a fresh recovery ceremony for a reset): {exc}",
                    code="preserved_store_unverifiable",
                ) from exc
            if existing_p.get("pending_actuation") is not None:
                if not migrate_authority_pin:
                    raise DeviceValidateError(
                        "REFUSED: cannot recover while pending_actuation is unreconciled; reconcile first",
                        code="pending_actuation_unreconciled",
                    )
                _verify_pending_actuation_migration_parity(
                    abs_state=abs_state,
                    current_gen_name=current_gen_name,
                    baseline_sha=expected_baseline_sha,
                    hwm=hwm,
                    existing=existing_p,
                    witness=cur_w,
                )
            else:
                if existing_p.get("applied_baseline_sha256") != expected_baseline_sha:
                    raise DeviceValidateError(
                        "REFUSED: intact approval store baseline disagrees with live current generation",
                        code="approval_baseline_mismatch",
                    )
                ex_hwm = existing_p.get("applied_hwm")
                if ex_hwm is not None and not _hwm_matches_dict(hwm, ex_hwm):
                    raise DeviceValidateError(
                        "REFUSED: intact approval store HWM disagrees with live hwm.json",
                        code="approval_hwm_mismatch",
                    )

        preview_gen: int
        preview_sha: str
        if preserve_store_bound:
            _verify_preserved_store_nonmutating()
            preview_gen = int(expected_store_gen)
            preview_sha = str(expected_store_sha)
        else:
            if prior_gen is not None and not reestablish_anchor:
                existing_pre = _inspect_store_for_recovery(store_dir, cfg.host_key, anchor=anchor)
                if existing_pre is not None and existing_pre.get("pending_actuation") is not None:
                    raise DeviceValidateError(
                        "REFUSED: cannot recover while pending_actuation is unreconciled; reconcile first",
                        code="pending_actuation_unreconciled",
                    )
                if existing_pre is not None and not existing_pre.get("voided"):
                    raise DeviceValidateError(
                        "REFUSED: approval store is intact and not voided; recovery reset is disallowed (issue a preservation-bound ledger repair)",
                        code="store_not_voided",
                    )
            if not reestablish_anchor:
                if prior_gen is None or not _AE._is_exact_int(prior_gen) or prior_gen < 0 or prior_gen >= _AE.MAX_SAFE_INT:
                    raise DeviceValidateError(
                        "REFUSED: rollback anchor store_generation is invalid or exhausted",
                        code="store_generation_exhausted",
                    )
                preview_gen = int(prior_gen) + 1
            else:
                res_gen_pre = challenge.get("reserved_store_generation")
                if not _AE._is_exact_int(res_gen_pre) or res_gen_pre < 0 or res_gen_pre >= _AE.MAX_SAFE_INT:
                    raise DeviceValidateError(
                        "REFUSED: re-establishment challenge lacks valid bounded reserved_store_generation",
                        code="anchor_corrupt",
                    )
                if prior_gen is not None and res_gen_pre != int(prior_gen) + 1:
                    raise DeviceValidateError(
                        f"REFUSED: reserved_store_generation {res_gen_pre} disagrees with healthy witness successor {int(prior_gen) + 1}",
                        code="recovery_epoch_conflict",
                    )
                preview_gen = int(res_gen_pre)
            preview_sha = "0" * 64

        # R14 H1 + R12 H2 + M2: Size-check & capacity-check the EXACT serialized recovery witness and capture the
        # EXACT committed ledger retention set BEFORE ANY backup hardlink, directory setup, lock, or store write!
        dest_sdir_pin = chal_target_sdir if isinstance(chal_target_sdir, str) else None
        dest_inst_pin = chal_target_inst if isinstance(chal_target_inst, str) else None
        try:
            _prev_ep, _prev_doc, exact_ledger_entries = anchor.build_recovery_witness_doc(
                _AE.AnchorState(store_generation=preview_gen, store_sha256=preview_sha),
                expected_epoch=active_epoch,
                consumed_nonce=expected_nonce,
                pinned_baseline_sha256=witness_pinned_baseline,
                pinned_owners=sorted_owners,
                pinned_hwm=witness_pinned_hwm,
                hwm_sha256=expected_hwm_sha,
                recovery_owners_sha256=chal_owners_sha,
                recovery_action_sha256=recovery_action_sha,
                signer=record["signer"],
                recovered_at=recovered_at_str,
                receipt_baseline_sha256=expected_baseline_sha,
                has_receipt_baseline=True,
                store_preserved=preserve_store_bound,
                reestablish=reestablish_anchor,
                repair_consumed_ledger=repair_consumed_ledger,
                expected_target_ledger_sha256=expected_target_ledger_sha,
                pre_commit_ledger_sha256=pre_commit_ledger_sha,
                seed_consumed_nonces=merged_prior_consumed,
                pinned_store_dir_sha256=dest_sdir_pin,
                pinned_state_instance_sha256=dest_inst_pin,
                migrate_authority_pin=migrate_authority_pin,
            )
        except _AE.EnforcementError as exc:
            raise _map_enforcement_error(exc) from exc

        def _assert_state_dir_not_swapped() -> None:
            try:
                live_st = os.stat(os.fspath(abs_state))
            except OSError as exc:
                raise DeviceValidateError(
                    f"REFUSED: target state directory unavailable before recovery commit: {exc}",
                    code="recovery_destination_mismatch",
                ) from exc
            if live_st.st_dev != pinned_state_st.st_dev or live_st.st_ino != pinned_state_st.st_ino:
                raise DeviceValidateError(
                    "REFUSED: target state directory volume changed before recovery commit",
                    code="recovery_destination_mismatch",
                )

        # R23 H5: Verify `abs_state` has not been swapped, then ensure missing approval dirs strictly through `state_dfd`!
        _assert_state_dir_not_swapped()
        if not preserve_store_bound:
            app_dfd_init = _open_owned_subdir_at(
                state_dfd, "approval", label="approval", require_private=True, create_if_missing=True, mode=0o700
            )
            try:
                st_dfd_init = _open_owned_subdir_at(
                    app_dfd_init,
                    "replay-store",
                    label="approval replay-store",
                    require_private=True,
                    create_if_missing=True,
                    mode=0o700,
                )
                os.close(st_dfd_init)
            finally:
                os.close(app_dfd_init)

        preserved_anchor_path: str | None = None
        preserved_ledger_path: str | None = None
        store_preserved = False
        try:
            # R20 H1 + R12 M3: Acquire locks in strict order (`state_lock -> store.locked -> anchor.locked`)!
            # Preservation-bound repair MUST acquire ONLY an existing `replay-store.lock` (`create_if_missing=False`).
            anchor_commit_lock = anchor.locked() if hasattr(anchor, "locked") else contextlib.nullcontext()
            with store.locked(create_if_missing=not preserve_store_bound), anchor_commit_lock:
                # R23 H5 + R22 H1 + R11 M1 + R10 H1: Under `anchor.locked()`, verify `abs_state` still resolves to the
                # EXACT pinned `state_dfd` (st_dev, st_ino), re-verify `dest_sdir_pin`, AND re-read the active or
                # nonce-bound pending authority token directly through `state_dfd` BEFORE any mutation!
                _assert_state_dir_not_swapped()
                locked_promote_id: str | None = None
                locked_prior_active_id: str | None = None
                if isinstance(anchor, _StrictFileRollbackAnchor):
                    if dest_sdir_pin is not None and not hmac.compare_digest(anchor._store_dir_sha256() or "", dest_sdir_pin):
                        raise DeviceValidateError(
                            "REFUSED: target state directory changed before recovery commit",
                            code="recovery_destination_mismatch",
                        )
                    if dest_inst_pin is not None:
                        locked_promote_id, locked_prior_active_id = _resolve_pinned_destination_token_at_dfd(
                            state_dfd, target_inst_sha=dest_inst_pin
                        )
                if preserve_store_bound:
                    _verify_preserved_store_nonmutating()
                    anchor.preflight_recovery_commit(
                        expected_epoch=active_epoch,
                        consumed_nonce=expected_nonce,
                        reestablish=False,
                        expected_target_anchor_sha256=None,
                        repair_consumed_ledger=repair_consumed_ledger,
                        expected_target_ledger_sha256=expected_target_ledger_sha,
                        expected_pre_commit_ledger_sha256=(None if repair_consumed_ledger else pre_commit_ledger_sha),
                        expected_prior_witness=expected_prior_witness,
                        create_backups=False,
                        allow_healthy_target=allow_incomplete_ledger_repair,
                    )
                    if locked_promote_id is not None:
                        # Stage new token through pinned `state_dfd` preserving prior active token until witness commits!
                        if locked_prior_active_id is not None and not hmac.compare_digest(
                            locked_prior_active_id, locked_promote_id
                        ):
                            _write_state_authority_at_dfd(
                                state_dfd,
                                cfg.host_key,
                                locked_prior_active_id,
                                staged_instance_id=locked_promote_id,
                            )
                        else:
                            _write_state_authority_at_dfd(state_dfd, cfg.host_key, locked_promote_id)
                    store_preserved = True
                    new_epoch, preserved_anchor_path, preserved_ledger_path = anchor.complete_recovery_commit(
                        _AE.AnchorState(store_generation=int(expected_store_gen), store_sha256=str(expected_store_sha)),
                        expected_epoch=active_epoch,
                        consumed_nonce=expected_nonce,
                        pinned_baseline_sha256=witness_pinned_baseline,
                        pinned_owners=sorted_owners,
                        pinned_hwm=witness_pinned_hwm,
                        hwm_sha256=expected_hwm_sha,
                        recovery_owners_sha256=chal_owners_sha,
                        recovery_action_sha256=recovery_action_sha,
                        signer=record["signer"],
                        recovered_at=recovered_at_str,
                        receipt_baseline_sha256=expected_baseline_sha,
                        has_receipt_baseline=True,
                        store_preserved=True,
                        reestablish=False,
                        expected_target_anchor_sha256=None,
                        repair_consumed_ledger=repair_consumed_ledger,
                        expected_target_ledger_sha256=expected_target_ledger_sha,
                        expected_pre_commit_ledger_sha256=pre_commit_ledger_sha,
                        expected_prior_witness=expected_prior_witness,
                        pinned_store_dir_sha256=dest_sdir_pin,
                        pinned_state_instance_sha256=dest_inst_pin,
                        migrate_authority_pin=migrate_authority_pin,
                        allow_healthy_target=allow_incomplete_ledger_repair,
                        seed_consumed_nonces=merged_prior_consumed,
                        before_witness_write_hook=before_witness_write_hook,
                        between_witness_and_ledger_hook=between_witness_and_ledger_hook,
                        between_ledger_and_final_witness_hook=between_ledger_and_final_witness_hook,
                        after_witness_write_hook=after_witness_write_hook,
                    )
                    if locked_promote_id is not None:
                        _write_state_authority_at_dfd(state_dfd, cfg.host_key, locked_promote_id)
                else:
                    # R21 H1: Re-verify exact predecessor witness & active challenge UNDER `anchor.locked()`
                    # BEFORE preparing the candidate store or creating ANY backups!
                    anchor.preflight_recovery_commit(
                        expected_epoch=active_epoch,
                        consumed_nonce=expected_nonce,
                        reestablish=reestablish_anchor,
                        expected_target_anchor_sha256=expected_target_sha,
                        repair_consumed_ledger=repair_consumed_ledger,
                        expected_target_ledger_sha256=expected_target_ledger_sha,
                        expected_pre_commit_ledger_sha256=(None if repair_consumed_ledger else pre_commit_ledger_sha),
                        expected_prior_witness=expected_prior_witness,
                        create_backups=False,
                        allow_healthy_target=allow_incomplete_ledger_repair,
                    )
                    existing = None
                    if prior_gen is not None and not reestablish_anchor:
                        existing = _inspect_store_for_recovery(store_dir, cfg.host_key, anchor=anchor)
                        if existing is not None and existing.get("pending_actuation") is not None:
                            raise DeviceValidateError(
                                "REFUSED: cannot recover while pending_actuation is unreconciled; reconcile first",
                                code="pending_actuation_unreconciled",
                            )
                        if existing is not None and not existing.get("voided"):
                            raise DeviceValidateError(
                                "REFUSED: approval store is intact and not voided; recovery reset is disallowed (issue a preservation-bound ledger repair)",
                                code="store_not_voided",
                            )
                    # R10 M1 + R9 M2/M3: Compute `next_gen` STRICTLY from trusted independent anchor state:
                    # - Healthy witness: strictly `prior_gen + 1`.
                    # - Re-establishment: strictly `challenge["reserved_store_generation"]` persisted on the independent anchor volume.
                    if not reestablish_anchor:
                        next_gen = int(prior_gen) + 1
                    else:
                        next_gen = int(challenge["reserved_store_generation"])

                    # Store exact prior ledger entries (excluding `expected_nonce`, which is recorded in the witness
                    # once committed) so pre-witness retries don't falsely treat the uncommitted candidate as replayed,
                    # while post-witness retries reconstruct the exact committed ledger `[prior..., expected_nonce]`!
                    recovered = _AE._fresh_store_state(
                        cfg.host_key,
                        store_generation=next_gen,
                        applied_baseline_goal=current_goal_doc,
                        applied_hwm=hwm_dict,
                        consumed_recovery_nonces=[n for n in exact_ledger_entries if n != expected_nonce],
                    )
                    if existing is not None:
                        recovered["grants"] = {
                            gid: g for gid, g in existing.get("grants", {}).items() if g.get("tombstoned") is True
                        }
                    raw = _AE.jcs_dumps(recovered)
                    if len(raw) > store.max_store_bytes:
                        raise DeviceValidateError("REFUSED: recovered store exceeds size cap", code="store_size_cap_exceeded")
                    digest = hashlib.sha256(raw).hexdigest()

                    # Create durable backups & re-verify anchor preflight BEFORE writing `replay-store.v<next_gen>.json`!
                    anchor.preflight_recovery_commit(
                        expected_epoch=active_epoch,
                        consumed_nonce=expected_nonce,
                        reestablish=reestablish_anchor,
                        expected_target_anchor_sha256=expected_target_sha,
                        repair_consumed_ledger=repair_consumed_ledger,
                        expected_target_ledger_sha256=expected_target_ledger_sha,
                        expected_pre_commit_ledger_sha256=(None if repair_consumed_ledger else pre_commit_ledger_sha),
                        expected_prior_witness=expected_prior_witness,
                        create_backups=True,
                        allow_healthy_target=allow_incomplete_ledger_repair,
                    )
                    if locked_promote_id is not None:
                        if locked_prior_active_id is not None and not hmac.compare_digest(
                            locked_prior_active_id, locked_promote_id
                        ):
                            _write_state_authority_at_dfd(
                                state_dfd,
                                cfg.host_key,
                                locked_prior_active_id,
                                staged_instance_id=locked_promote_id,
                            )
                        else:
                            _write_state_authority_at_dfd(state_dfd, cfg.host_key, locked_promote_id)

                    # R24 H4 + R23 H5: Hold `app_dfd_c` & `sfd_c` opened strictly through `state_dfd` across
                    # candidate write, witness commit, AND old-generation cleanup so a mount swap can NEVER touch another volume!
                    vpath = store.version_path(next_gen)
                    need_write_vfile = True
                    app_dfd_c = _open_owned_subdir_at(
                        state_dfd, "approval", label="approval", require_private=True, create_if_missing=False
                    )
                    try:
                        sfd_c = _open_owned_subdir_at(
                            app_dfd_c,
                            "replay-store",
                            label="approval replay-store",
                            require_private=True,
                            create_if_missing=False,
                        )
                        try:
                            try:
                                existing_vraw = _AE._read_regular_file_at(
                                    sfd_c,
                                    vpath.name,
                                    max_bytes=store.max_store_bytes,
                                    label=f"candidate {vpath.name}",
                                    require_owned=True,
                                    require_private=True,
                                )
                                if hmac.compare_digest(existing_vraw, raw):
                                    need_write_vfile = False
                            except (FileNotFoundError, OSError, _AE.StoreRollbackError):
                                need_write_vfile = True
                            if need_write_vfile:
                                _atomic_write_file_at_dfd(
                                    sfd_c, vpath.name, raw, mode=0o600, label=f"candidate {vpath.name}"
                                )

                            new_epoch, preserved_anchor_path, preserved_ledger_path = anchor.complete_recovery_commit(
                                _AE.AnchorState(store_generation=next_gen, store_sha256=digest),
                                expected_epoch=active_epoch,
                                consumed_nonce=expected_nonce,
                                pinned_baseline_sha256=expected_baseline_sha,
                                pinned_owners=sorted_owners,
                                pinned_hwm=hwm_dict,
                                hwm_sha256=expected_hwm_sha,
                                recovery_owners_sha256=chal_owners_sha,
                                recovery_action_sha256=recovery_action_sha,
                                signer=record["signer"],
                                recovered_at=recovered_at_str,
                                receipt_baseline_sha256=expected_baseline_sha,
                                has_receipt_baseline=True,
                                store_preserved=False,
                                reestablish=reestablish_anchor,
                                expected_target_anchor_sha256=expected_target_sha,
                                repair_consumed_ledger=repair_consumed_ledger,
                                expected_target_ledger_sha256=expected_target_ledger_sha,
                                expected_pre_commit_ledger_sha256=pre_commit_ledger_sha,
                                expected_prior_witness=expected_prior_witness,
                                pinned_store_dir_sha256=dest_sdir_pin,
                                pinned_state_instance_sha256=dest_inst_pin,
                                migrate_authority_pin=False,
                                allow_healthy_target=allow_incomplete_ledger_repair,
                                seed_consumed_nonces=merged_prior_consumed,
                                before_witness_write_hook=before_witness_write_hook,
                                between_witness_and_ledger_hook=between_witness_and_ledger_hook,
                                between_ledger_and_final_witness_hook=between_ledger_and_final_witness_hook,
                                after_witness_write_hook=after_witness_write_hook,
                            )
                            if locked_promote_id is not None:
                                _write_state_authority_at_dfd(state_dfd, cfg.host_key, locked_promote_id)
                            _cleanup_old_store_generations_at_dfd(sfd_c, next_gen)
                        finally:
                            os.close(sfd_c)
                    finally:
                        os.close(app_dfd_c)
                _retire_pending_state_authority_at_dfd(state_dfd)
        except _AE.StoreRollbackError as exc:
            if preserve_store_bound and exc.code == "store_lock_missing":
                raise DeviceValidateError(
                    f"REFUSED: signed ledger repair is bound to preserving the intact replay store, but the store lock "
                    f"is missing (refusing to create a lock file on a preservation-bound repair): {exc}",
                    code="preserved_store_unverifiable",
                ) from exc
            raise _map_enforcement_error(exc) from exc
        except _AE.EnforcementError as exc:
            raise _map_enforcement_error(exc) from exc

        app_dfd_fin = _open_owned_subdir_at(
            state_dfd, "approval", label="approval", require_private=True, create_if_missing=False
        )
        try:
            st_dfd_fin = _open_owned_subdir_at(
                app_dfd_fin, "replay-store", label="approval replay-store", require_private=True, create_if_missing=False
            )
            try:
                os.fchmod(st_dfd_fin, 0o700)
                _fsync_dir_fd_strict(st_dfd_fin, label="approval replay-store")
            finally:
                os.close(st_dfd_fin)
            _fsync_dir_fd_strict(app_dfd_fin, label="approval")
        finally:
            os.close(app_dfd_fin)
        # R24 H4 + R9 L1: Preserve valid `consent-enrolled.json` and clear `.prepared-*` strictly via pinned `state_dfd`!
        _ensure_consent_enrolled_marker_preserving_existing_at_dfd(
            state_dfd,
            cfg,
            fallback_timestamp=recovered_at_str,
        )
        # R23 H2: Preserve `.prepared-<actuation_id>` during preservation recovery/migration so pending roll-forward succeeds!
        if not store_preserved:
            _clear_prepared_generations_at_dfd(state_dfd)
        return {
            "status": "recovered",
            "host_key": cfg.host_key,
            "signer": record["signer"],
            "recovery_epoch": new_epoch,
            "reestablish_anchor": bool(reestablish_anchor),
            "repair_consumed_ledger": bool(repair_consumed_ledger),
            "store_preserved": store_preserved,
            "preserved_corrupt_anchor": preserved_anchor_path,
            "preserved_corrupt_ledger": preserved_ledger_path,
            "applied_baseline_sha256": expected_baseline_sha,
            "recovery_owners": sorted_owners,
            "grants_voided": not store_preserved,
        }
      finally:
        os.close(state_dfd)


def _read_owned_regular_file_at_dfd(parent_dfd: int, fname: str, *, max_bytes: int, label: str) -> bytes:
    """Read a regular file strictly relative to pinned `parent_dfd`, matching `_read_owned_state_file` owner/mode rules (R32 H3)."""
    if not fname or fname in (".", "..") or "/" in fname or "\x00" in fname:
        raise DeviceValidateError(f"REFUSED: unsafe filename {fname!r} for {label}", code="integrity_error")
    euid = os.geteuid()
    fflags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        ffd = os.open(fname, fflags, dir_fd=parent_dfd)
    except OSError as exc:
        raise DeviceValidateError(f"REFUSED: cannot open {label} on pinned descriptor: {exc}", code="integrity_error") from exc
    try:
        fst = os.fstat(ffd)
        if not stat.S_ISREG(fst.st_mode):
            raise DeviceValidateError(f"REFUSED: {label} is not a regular file", code="integrity_error")
        if fst.st_uid != euid or (fst.st_mode & 0o022):
            raise DeviceValidateError(
                f"REFUSED: {label} has untrusted owner/mode (uid={fst.st_uid}, mode=0o{stat.S_IMODE(fst.st_mode):o})",
                code="integrity_error",
            )
        if fst.st_size > max_bytes:
            raise DeviceValidateError(f"REFUSED: {label} exceeds {max_bytes} bytes", code="integrity_error")
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(ffd, 65536)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise DeviceValidateError(f"REFUSED: {label} exceeded {max_bytes} bytes while reading", code="integrity_error")
            chunks.append(chunk)
        return b"".join(chunks)
    except OSError as exc:
        raise DeviceValidateError(f"REFUSED: I/O error reading {label}: {exc}", code="integrity_error") from exc
    finally:
        os.close(ffd)


def _verify_candidate_generation_dir(
    abs_state: Path,
    *,
    cfg: DeviceConfig,
    hwm: Any,
    rel_dir_name: str,
    expected_gen_name: str,
    expected_proposed_sha: str,
    cand_dfd: int | None = None,
) -> tuple[GenerationMeta, dict[str, Any], bytes, bytes, bytes | None]:
    """Cryptographically verify a staged `.prepared-*` or committed `gen/<name>` dir using the shared verifier (R33 H2 + R32 H3)."""
    eff_root = _load_effective_root_for_hwm(abs_state, hwm)
    owns_dfd = False
    if cand_dfd is None:
        state_dfd = _open_owned_dir_fd(abs_state, label="state_dir")
        try:
            gen_dfd = _open_owned_subdir_at(state_dfd, "gen", label="gen", require_private=False, create_if_missing=False)
            try:
                cand_dfd = _open_owned_subdir_at(gen_dfd, rel_dir_name, label=f"gen/{rel_dir_name}", require_private=False, create_if_missing=False)
                owns_dfd = True
            finally:
                os.close(gen_dfd)
        finally:
            os.close(state_dfd)
    try:
        meta, goal_doc, goal_bytes, projection_bytes = _verify_generation_at_dfd(
            cand_dfd,
            policy_dir_label=abs_state / "gen" / rel_dir_name / "policy",
            cfg=cfg,
            eff_root=eff_root,
            hwm=hwm,
            expected_gen_name=expected_gen_name,
            require_hwm_match=True,
            err_code="reconcile_ambiguous",
        )
    finally:
        if owns_dfd:
            os.close(cand_dfd)
    if not hmac.compare_digest(_AE.canonical_sha256(goal_doc), expected_proposed_sha):
        raise DeviceValidateError("REFUSED: candidate generation goal mismatches pending_actuation.proposed_sha256", code="reconcile_ambiguous")
    trusted_bytes = _load_trusted_root_bytes(abs_state)
    _rs, _rsig, cur_root = _TUF._parse_root_structure(trusted_bytes, label="trusted-root.json")
    root_update_bytes: bytes | None = eff_root.raw_bytes if cur_root.version < hwm.root_version else None
    return meta, goal_doc, goal_bytes, projection_bytes, root_update_bytes


def legacy_reconcile_owner_nonce(*, host_key: str, actuation_id: str) -> str:
    """Deterministic single-transaction nonce for owner-authenticated resolution of an ambiguous legacy pending actuation (R10 H3)."""
    return hashlib.sha256(f"tendcf-legacy-reconcile:{host_key}:{actuation_id}".encode("utf-8")).hexdigest()


def legacy_reconcile_owner_digest(
    *,
    host_key: str,
    actuation_id: str,
    proposed_sha256: str,
    baseline_sha256: str | None,
    witness_owners: Sequence[str],
    goal_owners: Sequence[str],
    decision: str,
) -> str:
    """Canonical digest binding an owner-signed resolution for an ambiguous legacy R7 pending actuation (R10 H3)."""
    return _AE.canonical_sha256(
        {
            "action": "legacy_reconcile_owner_resolution",
            "host": host_key,
            "actuation_id": actuation_id,
            "proposed_sha256": proposed_sha256,
            "baseline_sha256": baseline_sha256,
            "witness_owners": sorted(set(witness_owners)),
            "goal_owners": sorted(set(goal_owners)),
            "decision": decision,
        }
    )


def _inspect_rollforward_candidate_locked(
    abs_state: Path,
    *,
    state_dfd: int,
    cfg: DeviceConfig,
    hwm: Any | None,
    pa: Mapping[str, Any],
    device_tx: Mapping[str, Any] | None,
) -> tuple[bool, str, GenerationMeta, dict[str, Any], bytes, bytes, bytes | None, int, os.stat_result, int, os.stat_result] | None:
    """Strictly READ-ONLY verification of a roll-forward candidate pinned to `state_dfd -> gen_dfd -> cand_dfd` (R31 H3 + R10 H3).

    Caller owns closing the returned `gen_dfd` and `cand_dfd` descriptors when non-None.
    """
    if hwm is None or device_tx is None:
        return None
    next_hwm = device_tx.get("next_hwm")
    # R5 H5: Verify COMPLETE canonical HWM (root, timestamp, snapshot, targets) before roll-forward!
    if not _hwm_matches_dict(hwm, next_hwm):
        return None

    gen_name = str(device_tx.get("gen_name", ""))
    prepared_name = f".prepared-{pa['actuation_id']}"
    if not GEN_DIR_NAME_RE.match(gen_name):
        return None

    gen_dfd = _open_owned_subdir_at(state_dfd, "gen", label="gen", require_private=True, create_if_missing=False)
    cand_dfd: int | None = None
    try:
        gen_st = os.fstat(gen_dfd)
        _assert_child_dir_same_mount(state_dfd, gen_dfd, label="state_dir/gen")
        dflags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
        needs_rename: bool | None = None
        rel_dir_name: str | None = None
        for cand_name, is_prep in ((gen_name, False), (prepared_name, True)):
            try:
                os.lstat(cand_name, dir_fd=gen_dfd)
            except FileNotFoundError:
                continue
            except OSError as exc:
                raise DeviceValidateError(
                    f"REFUSED: inconclusive lookup of roll-forward candidate {cand_name!r}: {exc}",
                    code="reconcile_ambiguous",
                ) from exc
            rel_dir_name = cand_name
            needs_rename = is_prep
            break
        if rel_dir_name is None or needs_rename is None:
            os.close(gen_dfd)
            return None
        try:
            cand_dfd = os.open(rel_dir_name, dflags, dir_fd=gen_dfd)
        except OSError as exc:
            raise DeviceValidateError(
                f"REFUSED: cannot open roll-forward candidate {rel_dir_name!r}: {exc}",
                code="reconcile_ambiguous",
            ) from exc
        cand_st = os.fstat(cand_dfd)
        if not stat.S_ISDIR(cand_st.st_mode) or cand_st.st_uid != os.geteuid() or (cand_st.st_mode & 0o022):
            raise DeviceValidateError(
                f"REFUSED: roll-forward candidate {rel_dir_name!r} has untrusted type/owner/mode (mode=0o{stat.S_IMODE(cand_st.st_mode):o})",
                code="reconcile_ambiguous",
            )
        _assert_child_dir_same_mount(gen_dfd, cand_dfd, label=f"state_dir/gen/{rel_dir_name}")
        meta, goal_doc, goal_bytes, proj_bytes, root_update_bytes = _verify_candidate_generation_dir(
            abs_state,
            cfg=cfg,
            hwm=hwm,
            rel_dir_name=rel_dir_name,
            expected_gen_name=gen_name,
            expected_proposed_sha=pa["proposed_sha256"],
            cand_dfd=cand_dfd,
        )
        return (
            needs_rename,
            gen_name,
            meta,
            goal_doc,
            goal_bytes,
            proj_bytes,
            root_update_bytes,
            gen_dfd,
            gen_st,
            cand_dfd,
            cand_st,
        )
    except BaseException:
        if cand_dfd is not None:
            os.close(cand_dfd)
        os.close(gen_dfd)
        raise


def _commit_rollforward_candidate_locked(
    abs_state: Path,
    *,
    state_dfd: int,
    state_st: os.stat_result,
    gen_dfd: int,
    gen_st: os.stat_result,
    cand_dfd: int,
    cand_st: os.stat_result,
    cfg: DeviceConfig,
    hwm: Any,
    pa: Mapping[str, Any],
    needs_rename: bool,
    gen_name: str,
    root_update_bytes: bytes | None,
) -> tuple[str, GenerationMeta, dict[str, Any], bytes, bytes]:
    """Commit a pre-verified roll-forward candidate strictly via pinned `state_dfd -> gen_dfd -> cand_dfd` (R31 H3 + R10 H3)."""
    state_dev, state_mnt_id = _assert_child_dir_same_mount(state_dfd, gen_dfd, label="state_dir/gen")
    _assert_child_dir_same_mount(gen_dfd, cand_dfd, label=f"state_dir/gen/{gen_name}")
    prepared_name = f".prepared-{pa['actuation_id']}"
    src_name = prepared_name if needs_rename else gen_name

    def _assert_rf_identity(leaf_name: str, *, phase: str) -> None:
        try:
            cur_gen_st = os.lstat("gen", dir_fd=state_dfd)
            cur_leaf_st = os.lstat(leaf_name, dir_fd=gen_dfd)
        except OSError as exc:
            raise DeviceValidateError(
                f"REFUSED: roll-forward gen or candidate {leaf_name!r} identity unavailable {phase}: {exc}",
                code="integrity_error",
            ) from exc
        if (
            cur_gen_st.st_dev != gen_st.st_dev
            or cur_gen_st.st_ino != gen_st.st_ino
            or cur_leaf_st.st_dev != cand_st.st_dev
            or cur_leaf_st.st_ino != cand_st.st_ino
        ):
            raise DeviceValidateError(
                f"REFUSED: roll-forward gen or candidate {leaf_name!r} identity diverged {phase}",
                code="integrity_error",
            )

    _assert_state_identity_unchanged(abs_state, state_st, phase="before roll-forward commit")
    _assert_rf_identity(src_name, phase="before roll-forward commit")
    if root_update_bytes is not None:
        _atomic_write_file_at_dfd(state_dfd, "trusted-root.json", root_update_bytes, mode=0o600, label="trusted-root.json")
    if needs_rename:
        _assert_rf_identity(prepared_name, phase="before roll-forward rename")
        os.replace(prepared_name, gen_name, src_dir_fd=gen_dfd, dst_dir_fd=gen_dfd)
        _fsync_dir_fd_strict(gen_dfd, label="gen")
    _assert_rf_identity(gen_name, phase="before roll-forward current publication")
    _atomic_replace_symlink_at_dfd(state_dfd, "current", f"gen/{gen_name}", label="state_dir/current")
    _prune_old_generations_at_dfd(
        gen_dfd,
        keep_active=gen_name,
        expected_dev=state_dev,
        expected_mnt_id=state_mnt_id,
    )
    _assert_state_identity_unchanged(abs_state, state_st, phase="after roll-forward publication")
    _assert_rf_identity(gen_name, phase="after roll-forward publication")
    try:
        cur_target = os.readlink("current", dir_fd=state_dfd)
    except OSError as exc:
        raise DeviceValidateError(f"REFUSED: cannot verify rolled-forward current symlink: {exc}", code="integrity_error") from exc
    if cur_target != f"gen/{gen_name}":
        raise DeviceValidateError(
            f"REFUSED: rolled-forward current symlink target ({cur_target!r}) diverged from {gen_name!r}",
            code="integrity_error",
        )
    verified = verify_current_generation(abs_state, config=cfg, hwm=hwm, require_hwm_match=True)
    if verified is None:
        raise DeviceValidateError("REFUSED: rolled-forward generation failed verification", code="reconcile_ambiguous")
    return verified


def reconcile_device_actuation(
    state_dir: Path,
    *,
    applied: str = "auto",
    actuation_id: str | None = None,
    projection_out: Path | None = None,
    policy_symlink: Path | None = None,
    legacy_owner_decision: str | None = None,
    owner_resolution_record_bytes: bytes | None = None,
    rollback_anchor: Any | None = None,
    rollback_anchor_path: Path | None = None,
    allow_same_fs_anchor: bool = False,
    lock_timeout: float = 30.0,
) -> dict[str, Any]:
    """Reconcile a crash-interrupted Step 9 actuation against verified on-device state and anchored `device_tx` (R10 H3 + R9 H4)."""
    if applied not in ("auto", "true", "false"):
        raise DeviceValidateError(
            f"REFUSED: reconcile --applied must be auto, true, or false (got {applied!r})",
            code="usage_error",
            exit_code=EXIT_USAGE,
        )
    if legacy_owner_decision is not None and legacy_owner_decision not in ("keep_witness_owners", "adopt_goal_owners"):
        raise DeviceValidateError(
            f"REFUSED: legacy_owner_decision must be keep_witness_owners or adopt_goal_owners (got {legacy_owner_decision!r})",
            code="usage_error",
            exit_code=EXIT_USAGE,
        )
    if (legacy_owner_decision is None) != (owner_resolution_record_bytes is None):
        raise DeviceValidateError(
            "REFUSED: legacy_owner_decision and owner_resolution_record_bytes must be supplied together",
            code="usage_error",
            exit_code=EXIT_USAGE,
        )
    if actuation_id is not None and not _AE.ACTUATION_ID_RE.match(actuation_id):
        raise DeviceValidateError(
            f"REFUSED: invalid actuation_id format {actuation_id!r}",
            code="usage_error",
            exit_code=EXIT_USAGE,
        )
    abs_state = _resolve_state_dir(state_dir, must_exist=True)
    abs_proj_arg = _resolve_output_abs_path(projection_out, label="projection_out")
    abs_pol_arg = _resolve_output_abs_path(policy_symlink, label="policy_symlink")
    with (
        _acquire_state_lock(abs_state, nonblocking=False, timeout_seconds=lock_timeout),
        contextlib.ExitStack() as _reconcile_out_stack,
    ):
        cfg = _load_device_config(abs_state)
        indep_enrolled = _check_independent_enrollment_witness(
            abs_state,
            cfg,
            rollback_anchor=rollback_anchor,
            rollback_anchor_path=rollback_anchor_path,
            allow_same_fs_anchor=allow_same_fs_anchor,
        )
        if not _is_approval_store_present(abs_state) and not indep_enrolled:
            return {"status": "none", "pending_actuation": None}
        store = _open_approval_store(
            abs_state,
            cfg,
            create_if_missing=False,
            rollback_anchor=rollback_anchor,
            rollback_anchor_path=rollback_anchor_path,
            allow_same_fs_anchor=allow_same_fs_anchor,
        )
        try:
            snap = store.snapshot(allow_voided=False)
        except _AE.EnforcementError as exc:
            raise _map_enforcement_error(exc) from exc
        pa = snap.get("pending_actuation")
        if pa is None:
            return {
                "status": "none",
                "pending_actuation": None,
                "applied_baseline_sha256": snap.get("applied_baseline_sha256"),
            }
        # Validate supplied actuation_id BEFORE any recovery writes!
        if actuation_id is not None and not hmac.compare_digest(actuation_id, pa["actuation_id"]):
            raise DeviceValidateError(
                f"REFUSED: actuation_id {actuation_id!r} does not match active pending_actuation {pa['actuation_id']!r}",
                code="actuation_id_mismatch",
            )
        target_id = pa["actuation_id"]
        # R11 M3 + H6: Read & strictly validate anchored `pending_actuation.device_tx` schema version BEFORE selecting ANY recovery branch!
        raw_device_tx = pa.get("device_tx")
        if raw_device_tx is not None and not isinstance(raw_device_tx, dict):
            raise DeviceValidateError(
                "REFUSED: anchored pending_actuation.device_tx has invalid type",
                code="reconcile_ambiguous",
            )
        device_tx = raw_device_tx
        tx_schema_ver: int | None = None
        if device_tx is not None:
            raw_sv = device_tx.get("schema_version")
            if not _AE._is_exact_int(raw_sv) or raw_sv not in (1, 2):
                raise DeviceValidateError(
                    f"REFUSED: unsupported or missing anchored device_tx schema_version {raw_sv!r} (supported: 1, 2)",
                    code="reconcile_ambiguous",
                )
            tx_schema_ver = int(raw_sv)
            if tx_schema_ver == 2:
                if "update_pinned_owners" not in device_tx or not _AE._is_exact_bool(
                    device_tx["update_pinned_owners"]
                ):
                    raise DeviceValidateError(
                        "REFUSED: anchored schema_version=2 device_tx requires explicit boolean update_pinned_owners",
                        code="reconcile_ambiguous",
                    )
            elif "update_pinned_owners" in device_tx and not _AE._is_exact_bool(
                device_tx["update_pinned_owners"]
            ):
                raise DeviceValidateError(
                    "REFUSED: anchored device_tx has non-boolean update_pinned_owners",
                    code="reconcile_ambiguous",
                )

        proj_targets: list[tuple[Path, bool]] = []
        seen_proj: set[str] = set()
        has_legacy_reserved_proj = False
        legacy_prior_proj_existed = True
        if device_tx is not None and device_tx.get("promised_projection_out"):
            p_str = str(device_tx["promised_projection_out"])
            if not os.path.isabs(p_str):
                raise DeviceValidateError(
                    "REFUSED: anchored device_tx promised_projection_out must be an absolute path",
                    code="reconcile_ambiguous",
                )
            # R30 M4 + R29 M4: Allow pre-upgrade journal promises ending in `.tendcf-output.lock` to reach branch
            # selection so baseline aborts and applied roll-forwards can migrate cleanly without touching live lock inodes!
            p_path = _resolve_output_abs_path(Path(p_str), label="promised_projection_out", allow_reserved_lock_name=True)
            assert p_path is not None
            prior_proj_ex = bool(device_tx.get("prior_projection_existed", True))
            if _is_reserved_output_lock_name(p_path.name):
                has_legacy_reserved_proj = True
                legacy_prior_proj_existed = prior_proj_ex
            proj_targets.append((p_path, prior_proj_ex))
            seen_proj.add(os.fspath(p_path))
        if abs_proj_arg is not None and os.fspath(abs_proj_arg) not in seen_proj:
            proj_targets.append((abs_proj_arg, legacy_prior_proj_existed if has_legacy_reserved_proj else True))
            seen_proj.add(os.fspath(abs_proj_arg))

        pol_targets: list[tuple[Path, bool]] = []
        seen_pol: set[str] = set()
        has_legacy_reserved_pol = False
        legacy_prior_pol_existed = True
        if device_tx is not None and device_tx.get("promised_policy_symlink"):
            s_str = str(device_tx["promised_policy_symlink"])
            if not os.path.isabs(s_str):
                raise DeviceValidateError(
                    "REFUSED: anchored device_tx promised_policy_symlink must be an absolute path",
                    code="reconcile_ambiguous",
                )
            s_path = _resolve_output_abs_path(Path(s_str), label="promised_policy_symlink", allow_reserved_lock_name=True)
            assert s_path is not None
            prior_pol_ex = bool(device_tx.get("prior_policy_symlink_existed", True))
            if _is_reserved_output_lock_name(s_path.name):
                has_legacy_reserved_pol = True
                legacy_prior_pol_existed = prior_pol_ex
            pol_targets.append((s_path, prior_pol_ex))
            seen_pol.add(os.fspath(s_path))
        if abs_pol_arg is not None and os.fspath(abs_pol_arg) not in seen_pol:
            pol_targets.append((abs_pol_arg, legacy_prior_pol_existed if has_legacy_reserved_pol else True))
            seen_pol.add(os.fspath(abs_pol_arg))

        # R28 H1: Acquire canonical output locks for the COMPLETE set of journal-promised + CLI-supplied outputs,
        # holding them through roll-forward, output writes, and store reconciliation; revalidate pending_actuation
        # AFTER acquiring output locks BEFORE any roll-forward or output write!
        all_reconcile_outputs: list[Path] = [p for p, _ in proj_targets] + [s for s, _ in pol_targets]
        _reconcile_out_stack.enter_context(
            _acquire_output_locks(all_reconcile_outputs, nonblocking=False, timeout_seconds=lock_timeout)
        )
        try:
            snap_recheck = store.snapshot(allow_voided=False)
        except _AE.EnforcementError as exc:
            raise _map_enforcement_error(exc) from exc
        pa_recheck = snap_recheck.get("pending_actuation")
        if (
            not isinstance(pa_recheck, dict)
            or not hmac.compare_digest(str(pa_recheck.get("actuation_id", "")), target_id)
            or pa_recheck.get("device_tx") != device_tx
        ):
            raise DeviceValidateError(
                "REFUSED: pending_actuation changed while acquiring output locks; retry reconcile",
                code="reconcile_ambiguous",
            )
        snap = snap_recheck
        pa = pa_recheck

        # R31 H3: Pin state-lock-matched `rec_state_dfd` through inspection, roll-forward commit, output publication,
        # and prepared-generation cleanup!
        rec_state_dfd, rec_state_st = _open_state_dir_matching_lock(abs_state)
        _reconcile_out_stack.callback(os.close, rec_state_dfd)

        # Inspect actual on-device state authoritatively (STRICTLY READ-ONLY before all decisions resolve!).
        hwm: Any | None = None
        hwm_error: str | None = None
        try:
            os.lstat("hwm.json", dir_fd=rec_state_dfd)
            hwm_exists = True
        except FileNotFoundError:
            hwm_exists = False
        except OSError as exc:
            hwm_exists = False
            hwm_error = str(exc)
        if hwm_exists:
            try:
                hwm_raw = _AE._read_regular_file_at(
                    rec_state_dfd, "hwm.json", max_bytes=65536, label="hwm.json", require_owned=True, require_private=False
                )
                hwm = _TUF.HighWaterMarkState.from_bytes(hwm_raw)
            except (DeviceValidateError, _TUF.TufReleaseError, OSError, _AE.EnforcementError) as exc:
                hwm_error = str(exc)

        current = None
        current_error: str | None = None
        pending_rollforward: tuple[bool, str, GenerationMeta, dict[str, Any], bytes, bytes, bytes | None, int, os.stat_result, int, os.stat_result] | None = None
        if hwm_error is None:
            try:
                current = verify_current_generation(abs_state, config=cfg, hwm=hwm, require_hwm_match=True)
            except DeviceValidateError as exc:
                current_error = str(exc)

        # R31 H3 + R10 H3: Inspect roll-forward candidate STRICTLY READ-ONLY on pinned descriptors; DO NOT rename,
        # swap `current`, write `trusted-root.json`, or prune old generations until ALL transaction & owner checks succeed!
        if hwm_error is None and current_error is not None and device_tx is not None:
            if applied == "false":
                raise DeviceValidateError(
                    "REFUSED: cannot reconcile --applied=false after HWM already advanced to the proposed release",
                    code="reconcile_state_mismatch",
                )
            try:
                rf_cand = _inspect_rollforward_candidate_locked(
                    abs_state, state_dfd=rec_state_dfd, cfg=cfg, hwm=hwm, pa=pa, device_tx=device_tx
                )
            except DeviceValidateError as rf_exc:
                current_error = f"{current_error}; rollforward failed: {rf_exc}"
                rf_cand = None
            if rf_cand is not None:
                _reconcile_out_stack.callback(os.close, rf_cand[9])
                _reconcile_out_stack.callback(os.close, rf_cand[7])
                pending_rollforward = rf_cand
                _nr, rf_gen_name, rf_meta, rf_goal_doc, rf_goal_bytes, rf_proj_bytes, _ru, _gd, _gs, _cd, _cs = rf_cand
                current = (rf_gen_name, rf_meta, rf_goal_doc, rf_goal_bytes, rf_proj_bytes)
                current_error = None

        if hwm_error is not None or current_error is not None:
            raise DeviceValidateError(
                f"REFUSED: cannot reconcile pending actuation {target_id}: "
                f"on-device state is partial or damaged (hwm_error={hwm_error!r}, current_error={current_error!r}); "
                "repair or re-verify device state before reconciling",
                code="reconcile_ambiguous",
            )

        proposed_sha = pa["proposed_sha256"]
        baseline_sha = pa["baseline_sha256"]
        current_sha = _AE.canonical_sha256(current[2]) if current is not None else None

        # R5 H5 + M4: Verify COMPLETE canonical HWM + release identity on BOTH applied and baseline branches!
        next_hwm = device_tx.get("next_hwm") if isinstance(device_tx, dict) else None
        if isinstance(device_tx, dict) and isinstance(next_hwm, dict):
            current_is_proposed = (
                current is not None
                and current[0] == device_tx.get("gen_name")
                and _hwm_matches_dict(hwm, next_hwm)
                and hmac.compare_digest(current_sha or "", proposed_sha)
            )
            prior_gen_name = device_tx.get("prior_gen_name")
            prior_targets_ver = device_tx.get("prior_targets_version")
            prior_targets_sha = device_tx.get("prior_targets_sha256")
            prior_hwm = device_tx.get("prior_hwm")
            if (
                prior_gen_name is not None
                and prior_targets_ver is not None
                and prior_targets_sha is not None
                and isinstance(prior_hwm, dict)
            ):
                current_is_baseline = (
                    not current_is_proposed
                    and baseline_sha is not None
                    and current is not None
                    and current[0] == prior_gen_name
                    and _hwm_matches_dict(hwm, prior_hwm)
                    and hwm is not None
                    and hwm.targets_version == prior_targets_ver
                    and hmac.compare_digest(hwm.targets_sha256, str(prior_targets_sha))
                    and hmac.compare_digest(current_sha or "", baseline_sha)
                )
            else:
                current_is_baseline = False
        else:
            current_is_proposed = False
            current_is_baseline = False

        if current_is_proposed:
            assert current is not None
            if device_tx is None:
                raise DeviceValidateError(
                    "REFUSED: cannot reconcile applied actuation without anchored device_tx promised-output record",
                    code="reconcile_ambiguous",
                )
            if applied == "false":
                raise DeviceValidateError(
                    "REFUSED: --applied=false contradicts verified on-device state (current already matches proposed release)",
                    code="reconcile_state_mismatch",
                )
            # R11 M3 + R10 H3 + R9 H4: Resolve `update_pinned_owners` strictly by validated `schema_version`
            # BEFORE ANY filesystem mutation (`current`, `gen/`, `trusted-root.json`, outputs)!
            update_owners = False
            if isinstance(store.anchor, _StrictFileRollbackAnchor):
                if tx_schema_ver == 2:
                    update_owners = bool(device_tx["update_pinned_owners"])
                elif "update_pinned_owners" in device_tx:
                    update_owners = bool(device_tx["update_pinned_owners"])
                elif device_tx.get("kind") == "metadata_refresh":
                    update_owners = False
                else:
                    # Documented historical schema_version == 1 inference / owner-authenticated resolution.
                    prior_goal = snap.get("applied_baseline_goal")
                    new_owners = _extract_owners_for_authority_pin(cfg, current[2])
                    if prior_goal is None:
                        update_owners = True
                    else:
                        prior_owners = _extract_owners_for_authority_pin(cfg, prior_goal)
                        if prior_owners != new_owners:
                            update_owners = True
                        else:
                            try:
                                cur_w = store.anchor.read_witness()
                            except _AE.EnforcementError as exc:
                                raise _map_enforcement_error(exc) from exc
                            witness_owners = (
                                list(cur_w.get("pinned_owners") or []) if isinstance(cur_w, dict) else []
                            )
                            if witness_owners == new_owners:
                                update_owners = False
                            elif legacy_owner_decision is not None and owner_resolution_record_bytes is not None:
                                # R10 H3: Verify explicit owner-authenticated resolution naming this exact actuation_id & decision!
                                try:
                                    res_doc = _AE.parse_strict_json(owner_resolution_record_bytes)
                                    res_rec = _AE.validate_approval_record_shape(res_doc)
                                except _AE.EnforcementError as exc:
                                    raise _map_enforcement_error(exc) from exc
                                expected_res_nonce = legacy_reconcile_owner_nonce(
                                    host_key=cfg.host_key, actuation_id=target_id
                                )
                                expected_res_digest = legacy_reconcile_owner_digest(
                                    host_key=cfg.host_key,
                                    actuation_id=target_id,
                                    proposed_sha256=proposed_sha,
                                    baseline_sha256=baseline_sha,
                                    witness_owners=witness_owners,
                                    goal_owners=new_owners,
                                    decision=legacy_owner_decision,
                                )
                                if (
                                    res_rec["record_kind"] != "per-change"
                                    or res_rec["host"] != cfg.host_key
                                    or res_rec["signer"] == cfg.host_key
                                    or res_rec["verdict"] != "accept"
                                    or res_rec["ceremony_class"] != "baseline"
                                    or not hmac.compare_digest(res_rec["nonce"], expected_res_nonce)
                                    or not hmac.compare_digest(res_rec["proposed_sha256"], proposed_sha)
                                    or "briefing_sha256" not in res_rec
                                    or not hmac.compare_digest(res_rec["briefing_sha256"], expected_res_digest)
                                ):
                                    raise DeviceValidateError(
                                        "REFUSED: owner resolution record does not match this ambiguous legacy actuation_id or decision",
                                        code="invalid_owner_resolution",
                                    )
                                try:
                                    _AE.verify_record_signature(res_rec)
                                except _AE.EnforcementError as exc:
                                    raise _map_enforcement_error(exc) from exc
                                if not witness_owners or res_rec["signer"] not in witness_owners:
                                    raise DeviceValidateError(
                                        "REFUSED: legacy owner resolution must be signed by a current independent witness owner",
                                        code="signer_not_owner",
                                    )
                                update_owners = (legacy_owner_decision == "adopt_goal_owners")
                            else:
                                raise DeviceValidateError(
                                    f"REFUSED: legacy pending actuation {target_id} lacks explicit update_pinned_owners while "
                                    "independent witness recovery owners diverge from goal owners; supply an owner-signed "
                                    "--legacy-owner-decision {keep-witness-owners|adopt-goal-owners} --owner-resolution-record",
                                    code="reconcile_ambiguous",
                                )

            # R29 M4: Protect live lock inodes during upgrade roll-forward if a pre-R28 journal promised a
            # reserved `.tendcf-output.lock` filename: migrate to a safe CLI replacement if supplied, else refuse cleanly!
            proj_write_targets: list[Path] = []
            for p_path, _ex in proj_targets:
                if _is_reserved_output_lock_name(p_path.name):
                    if abs_proj_arg is None:
                        raise DeviceValidateError(
                            f"REFUSED: legacy pending actuation promises reserved output-lock filename {p_path.name!r}; "
                            "re-run `reconcile` with a safe --projection-out destination to migrate without replacing lock inodes",
                            code="reserved_output_migration_required",
                        )
                    continue
                proj_write_targets.append(p_path)
            pol_write_targets: list[Path] = []
            for s_path, _ex in pol_targets:
                if _is_reserved_output_lock_name(s_path.name):
                    if abs_pol_arg is None:
                        raise DeviceValidateError(
                            f"REFUSED: legacy pending actuation promises reserved output-lock filename {s_path.name!r}; "
                            "re-run `reconcile` with a safe --policy-symlink destination to migrate without replacing lock inodes",
                            code="reserved_output_migration_required",
                        )
                    continue
                pol_write_targets.append(s_path)

            # ALL checks passed! NOW commit any deferred roll-forward and publish outputs atomically!
            rolled_forward = False
            if pending_rollforward is not None:
                assert hwm is not None
                (
                    rf_needs_rename,
                    rf_gen_name,
                    _m,
                    _g,
                    _gb,
                    _pb,
                    rf_root_bytes,
                    rf_gen_dfd,
                    rf_gen_st,
                    rf_cand_dfd,
                    rf_cand_st,
                ) = pending_rollforward
                current = _commit_rollforward_candidate_locked(
                    abs_state,
                    state_dfd=rec_state_dfd,
                    state_st=rec_state_st,
                    gen_dfd=rf_gen_dfd,
                    gen_st=rf_gen_st,
                    cand_dfd=rf_cand_dfd,
                    cand_st=rf_cand_st,
                    cfg=cfg,
                    hwm=hwm,
                    pa=pa,
                    needs_rename=rf_needs_rename,
                    gen_name=rf_gen_name,
                    root_update_bytes=rf_root_bytes,
                )
                rolled_forward = True
            _assert_state_identity_unchanged(abs_state, rec_state_st, phase="before exposing reconciled outputs")
            for p_path in proj_write_targets:
                _atomic_write_file_strict(p_path, current[4], mode=0o600, check_parent_owner=False)
            for s_path in pol_write_targets:
                _atomic_replace_symlink(
                    s_path,
                    str(abs_state / "current" / "policy"),
                    check_parent_owner=False,
                )
            applied_bool = True
            observed_basis = (
                "rolled_forward_verified_prepared_generation"
                if rolled_forward
                else "verified_current_matches_proposed"
            )
            # R10 H3 + R9 H4 + R8 H2: Update pinned baseline & full HWM; apply derived/recorded/authenticated `update_owners`!
            if isinstance(store.anchor, _StrictFileRollbackAnchor):
                store.anchor.set_authority_pin(
                    baseline_sha256=_AE.canonical_sha256(current[2]),
                    owners=_extract_owners_for_authority_pin(cfg, current[2]) if update_owners else None,
                    hwm=hwm.to_dict() if hwm is not None else None,
                    update_hwm=True,
                )
        elif (
            baseline_sha is None
            and current is None
            and hwm is None
            and not _has_any_committed_generation(abs_state)
        ):
            if applied == "true":
                raise DeviceValidateError(
                    "REFUSED: --applied=true contradicts verified on-device state (device is still uninitialized)",
                    code="reconcile_state_mismatch",
                )
            # R30 M2/M4 + R29 H2: Inspect uninitialized output absence strictly relative to locked parent descriptors
            # for BOTH projections AND promised policy links!
            for p_path, _ex in proj_targets:
                pfd, owns_pfd = _resolve_locked_output_parent_fd(
                    p_path,
                    check_parent_owner=False,
                    check_privileged_ancestors=True,
                    label=f"parent of {p_path.name}",
                )
                try:
                    try:
                        st_p = os.lstat(p_path.name, dir_fd=pfd)
                    except FileNotFoundError:
                        continue
                    except OSError as exc:
                        raise DeviceValidateError(
                            f"REFUSED: cannot reconcile uninitialized first adoption: inconclusive lookup of {p_path} ({exc})",
                            code="reconcile_ambiguous",
                        ) from exc
                    if (
                        _is_reserved_output_lock_name(p_path.name)
                        and stat.S_ISREG(st_p.st_mode)
                        and st_p.st_size == 0
                    ):
                        if abs_proj_arg is not None:
                            continue
                        raise DeviceValidateError(
                            f"REFUSED: legacy reserved projection path {p_path.name!r} is occupied by a live lock sidecar; "
                            "re-run `reconcile` with a safe --projection-out destination to verify without touching the lock inode",
                            code="reserved_output_migration_required",
                        )
                    raise DeviceValidateError(
                        f"REFUSED: cannot reconcile uninitialized first adoption while projection output {p_path} exists",
                        code="reconcile_ambiguous",
                    )
                finally:
                    if owns_pfd:
                        os.close(pfd)
            for s_path, _ex in pol_targets:
                pfd, owns_pfd = _resolve_locked_output_parent_fd(
                    s_path,
                    check_parent_owner=False,
                    check_privileged_ancestors=True,
                    label=f"parent of symlink {s_path.name}",
                )
                try:
                    try:
                        st_s = os.lstat(s_path.name, dir_fd=pfd)
                    except FileNotFoundError:
                        continue
                    except OSError as exc:
                        raise DeviceValidateError(
                            f"REFUSED: cannot reconcile uninitialized first adoption: inconclusive lookup of policy_symlink {s_path} ({exc})",
                            code="reconcile_ambiguous",
                        ) from exc
                    if (
                        _is_reserved_output_lock_name(s_path.name)
                        and stat.S_ISREG(st_s.st_mode)
                        and st_s.st_size == 0
                    ):
                        if abs_pol_arg is not None:
                            continue
                        raise DeviceValidateError(
                            f"REFUSED: legacy reserved policy_symlink path {s_path.name!r} is occupied by a live lock sidecar; "
                            "re-run `reconcile` with a safe --policy-symlink destination to verify without touching the lock inode",
                            code="reserved_output_migration_required",
                        )
                    raise DeviceValidateError(
                        f"REFUSED: cannot reconcile uninitialized first adoption while policy symlink {s_path} exists",
                        code="reconcile_ambiguous",
                    )
                finally:
                    if owns_pfd:
                        os.close(pfd)
            applied_bool = False
            observed_basis = "verified_uninitialized_before_first_adoption"
        elif current_is_baseline:
            assert current is not None
            if applied == "true":
                raise DeviceValidateError(
                    "REFUSED: --applied=true contradicts verified on-device state (current still matches prior baseline)",
                    code="reconcile_state_mismatch",
                )
            # R30 M4 + R29 H2: Validate parent identity AND inspect projection & policy_symlink strictly through
            # the locked parent descriptors! Only confirmed FileNotFoundError satisfies optional outputs;
            # live 0-byte lock sidecars at legacy reserved names preserve the lock inode and delegate baseline
            # verification to an explicit safe CLI replacement (or refuse with `reserved_output_migration_required`).
            for p_path, must_exist in proj_targets:
                is_legacy_reserved = _is_reserved_output_lock_name(p_path.name)
                pfd, owns_pfd = _resolve_locked_output_parent_fd(
                    p_path,
                    check_parent_owner=False,
                    check_privileged_ancestors=True,
                    label=f"parent of {p_path.name}",
                )
                try:
                    try:
                        proj_disk = _AE._read_regular_file_at(
                            pfd,
                            p_path.name,
                            max_bytes=MAX_GOAL_FILE_BYTES,
                            label="projection_out",
                            require_owned=False,
                            require_private=False,
                        )
                    except FileNotFoundError:
                        if (not must_exist) or (is_legacy_reserved and abs_proj_arg is not None):
                            continue
                        raise DeviceValidateError(
                            f"REFUSED: cannot reconcile baseline branch while expected projection output {p_path} is missing",
                            code="reconcile_ambiguous",
                        )
                    except (OSError, _AE.EnforcementError) as exc:
                        raise DeviceValidateError(
                            f"REFUSED: cannot reconcile: unreadable projection_out ({exc})",
                            code="reconcile_ambiguous",
                        ) from exc
                finally:
                    if owns_pfd:
                        os.close(pfd)
                if hmac.compare_digest(proj_disk, current[4]):
                    continue
                if is_legacy_reserved and len(proj_disk) == 0:
                    if abs_proj_arg is not None:
                        continue
                    raise DeviceValidateError(
                        f"REFUSED: legacy reserved projection path {p_path.name!r} is occupied by a live lock sidecar; "
                        "re-run `reconcile` with a safe --projection-out destination to verify baseline without touching the lock inode",
                        code="reserved_output_migration_required",
                    )
                raise DeviceValidateError(
                    "REFUSED: cannot reconcile: projection_out diverges from verified baseline generation",
                    code="reconcile_ambiguous",
                )
            expected_pol_target = str(abs_state / "current" / "policy")
            for s_path, must_exist in pol_targets:
                is_legacy_reserved = _is_reserved_output_lock_name(s_path.name)
                pfd, owns_pfd = _resolve_locked_output_parent_fd(
                    s_path,
                    check_parent_owner=False,
                    check_privileged_ancestors=True,
                    label=f"parent of symlink {s_path.name}",
                )
                try:
                    try:
                        st_s = os.lstat(s_path.name, dir_fd=pfd)
                    except FileNotFoundError:
                        if (not must_exist) or (is_legacy_reserved and abs_pol_arg is not None):
                            continue
                        raise DeviceValidateError(
                            f"REFUSED: cannot reconcile baseline branch while expected policy_symlink {s_path} is missing",
                            code="reconcile_ambiguous",
                        )
                    except OSError as exc:
                        raise DeviceValidateError(
                            f"REFUSED: cannot reconcile: inconclusive lookup of policy_symlink ({exc})",
                            code="reconcile_ambiguous",
                        ) from exc
                    if is_legacy_reserved and stat.S_ISREG(st_s.st_mode) and st_s.st_size == 0:
                        if abs_pol_arg is not None:
                            continue
                        raise DeviceValidateError(
                            f"REFUSED: legacy reserved policy_symlink path {s_path.name!r} is occupied by a live lock sidecar; "
                            "re-run `reconcile` with a safe --policy-symlink destination to verify baseline without touching the lock inode",
                            code="reserved_output_migration_required",
                        )
                    if not stat.S_ISLNK(st_s.st_mode):
                        raise DeviceValidateError(
                            f"REFUSED: cannot reconcile: policy_symlink {s_path} diverges from baseline",
                            code="reconcile_ambiguous",
                        )
                    try:
                        link_target = os.readlink(s_path.name, dir_fd=pfd)
                    except OSError as exc:
                        raise DeviceValidateError(
                            f"REFUSED: cannot reconcile: unreadable policy_symlink ({exc})",
                            code="reconcile_ambiguous",
                        ) from exc
                    if link_target != expected_pol_target:
                        raise DeviceValidateError(
                            f"REFUSED: cannot reconcile: policy_symlink {s_path} diverges from baseline",
                            code="reconcile_ambiguous",
                        )
                finally:
                    if owns_pfd:
                        os.close(pfd)
            applied_bool = False
            observed_basis = "verified_current_matches_baseline"
        else:
            raise DeviceValidateError(
                f"REFUSED: cannot reconcile pending actuation {target_id}: "
                f"observed current goal {current_sha!r} matches neither proposed {proposed_sha!r} nor baseline {baseline_sha!r}",
                code="reconcile_ambiguous",
            )

        enforcer = _AE.ApprovalEnforcer(cfg.host_key, store)
        try:
            rec_out = enforcer.reconcile_pending_actuation(target_id, applied_on_device=applied_bool)
        except _AE.EnforcementError as exc:
            raise _map_enforcement_error(exc) from exc
        _clear_prepared_generations_at_dfd(rec_state_dfd, actuation_id=target_id)
        return {
            **rec_out,
            "applied_on_device": applied_bool,
            "observed_basis": observed_basis,
        }


@contextlib.contextmanager
def _acquire_state_lock_readonly(state_dir: Path) -> Iterator[bool]:
    """Non-mutating shared read lock for `status` (Astra R4 L1, R5 L1/L2): never creates/chmods lock, never blocks on FIFO."""
    pfd = _open_owned_dir_fd(state_dir, label="state_dir", require_private=True)
    rflags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        try:
            fd = os.open("lock", rflags, dir_fd=pfd)
        except FileNotFoundError:
            # Astra R5 L1: missing lock on an initialized device cannot synchronize against concurrent writers;
            # fail closed with integrity_error WITHOUT creating the lock file!
            raise DeviceValidateError(
                f"REFUSED: missing state lock file in {state_dir}",
                code="integrity_error",
            )
        except OSError as exc:
            raise DeviceValidateError(f"REFUSED: cannot inspect state lock in {state_dir}: {exc}", code="integrity_error") from exc
    finally:
        os.close(pfd)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise DeviceValidateError(f"REFUSED: {state_dir}/lock is not a regular file", code="integrity_error")
        euid = os.geteuid()
        if st.st_uid != euid:
            raise DeviceValidateError(
                f"REFUSED: {state_dir}/lock owned by uid {st.st_uid} != expected uid {euid}",
                code="integrity_error",
            )
        try:
            fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
        except BlockingIOError:
            yield False
            return
        try:
            yield True
        finally:
            try:
                fcntl.flock(fd, fcntl.LOCK_UN)
            except OSError:
                pass
    finally:
        os.close(fd)


def get_device_status(
    state_dir: Path,
    *,
    rollback_anchor: Any | None = None,
    rollback_anchor_path: Path | None = None,
    allow_same_fs_anchor: bool = False,
    now: datetime.datetime | None = None,
) -> dict[str, Any]:
    """Strictly non-mutating read-only status report including full cryptographic integrity check (H1 + H7 + M5 + L1)."""
    abs_state = _resolve_state_dir(state_dir, must_exist=True)
    with _acquire_state_lock_readonly(abs_state) as locked:
        if not locked:
            return {
                "status": "busy",
                "state_dir": str(abs_state),
                "integrity_verified": False,
                "reason": "state lock held by active apply or run",
            }
        current_time = now or datetime.datetime.now(datetime.timezone.utc)
        cfg = _load_device_config(abs_state)
        hwm_path = abs_state / "hwm.json"
        if os.path.lexists(os.fspath(hwm_path)):
            hwm_raw = _read_owned_state_file(abs_state, ("hwm.json",), max_bytes=65536, label="hwm.json")
            try:
                hwm = _TUF.HighWaterMarkState.from_bytes(hwm_raw)
            except _TUF.TufReleaseError as exc:
                raise DeviceValidateError(str(exc), code="integrity_error") from exc
        else:
            hwm = None
        eff_root = _load_effective_root_for_hwm(abs_state, hwm)
        current = verify_current_generation(abs_state, config=cfg, hwm=hwm, require_hwm_match=True)
        current_goal_doc = current[2] if current is not None else None
        # R8 H3: Classify ONE validated witness snapshot as 'absent', 'pending', or 'enrolled'!
        witness_state = _inspect_independent_witness_state(
            abs_state,
            cfg,
            rollback_anchor=rollback_anchor,
            rollback_anchor_path=rollback_anchor_path,
            allow_same_fs_anchor=allow_same_fs_anchor,
        )
        indep_enrolled = (witness_state == "enrolled")
        prov_pending = (witness_state == "pending")
        consent_enrolled = (_verify_consent_enrolled_marker(abs_state, cfg) is not None) or indep_enrolled
        approval_present = _is_approval_store_present(abs_state)
        if (_goal_requires_local_consent(current_goal_doc) or consent_enrolled) and not approval_present:
            raise DeviceValidateError(
                "REFUSED: active consented/enrolled device is missing its Step 9 approval store",
                code="approval_store_lost" if consent_enrolled else "consent_required",
            )
        anchor_configured = bool(
            cfg.rollback_anchor_path is not None
            or rollback_anchor is not None
            or rollback_anchor_path is not None
            or _discover_pinned_anchor_paths(abs_state, cfg)
        )
        approval_summary: dict[str, Any] = {
            "provisioned": False,
            "provisioning_pending": prov_pending,
            "consent_enrolled": consent_enrolled,
            "rollback_anchor_configured": anchor_configured,
        }
        overall_status = "ok"
        integrity_ok = True
        if approval_present:
            store = _open_approval_store(
                abs_state,
                cfg,
                create_if_missing=False,
                rollback_anchor=rollback_anchor,
                rollback_anchor_path=rollback_anchor_path,
                allow_same_fs_anchor=allow_same_fs_anchor,
                read_only=True,
            )
            # M5 + R6 H1: Strictly non-mutating inspection checking baseline & full HWM parity!
            snap = _check_approval_parity(store, current_goal_doc, current_hwm=hwm, allow_pending=True, read_only=True)
            # R25 M2 + R24 M2: Strictly non-mutating caller-authority check requiring an enrolled witness matching
            # the exact inspected snapshot `(store_generation, store_sha256)`. Never default to `authorized` if
            # the witness disappears or diverges between reads!
            authority_status = "authorized"
            if isinstance(store.anchor, _StrictFileRollbackAnchor):
                try:
                    w_stat = store.anchor.read_witness()
                except _AE.EnforcementError as exc:
                    raise _map_enforcement_error(exc) from exc
                snap_gen = snap.get("store_generation")
                snap_sha = hashlib.sha256(_AE.jcs_dumps(snap)).hexdigest()
                witness_matches_snap = (
                    isinstance(w_stat, dict)
                    and (w_stat.get("enrolled") is True or w_stat.get("store_generation") is not None)
                    and w_stat.get("store_generation") == snap_gen
                    and isinstance(w_stat.get("store_sha256"), str)
                    and hmac.compare_digest(w_stat["store_sha256"], snap_sha)
                )
                if not witness_matches_snap:
                    authority_status = "unverifiable"
                    overall_status = "authority_unverifiable"
                    integrity_ok = False
                elif not store.anchor._is_witness_authority_pinned(w_stat):
                    try:
                        if store.anchor._has_any_authority_pin(w_stat) and not store.anchor._caller_matches_available_pins(
                            w_stat, strict=True
                        ):
                            authority_status = "mismatch"
                            overall_status = "authority_mismatch"
                            integrity_ok = False
                        else:
                            authority_status = "migration_required"
                            overall_status = "migration_required"
                            integrity_ok = False
                    except _AE.EnforcementError as exc:
                        raise _map_enforcement_error(exc) from exc
                else:
                    try:
                        if not store.anchor._caller_matches_pinned_authority_strict(w_stat):
                            authority_status = "mismatch"
                            overall_status = "authority_mismatch"
                            integrity_ok = False
                    except _AE.EnforcementError as exc:
                        raise _map_enforcement_error(exc) from exc
            pa = snap.get("pending_actuation")
            active_live, tombstoned_cnt, total_grants = _count_live_grants(snap, now=current_time)
            approval_summary = {
                "provisioned": True,
                "provisioning_pending": False,
                "consent_enrolled": consent_enrolled,
                "rollback_anchor_configured": anchor_configured,
                "authority_status": authority_status,
                "applied_baseline_sha256": snap.get("applied_baseline_sha256"),
                "pending_actuation_id": pa["actuation_id"] if isinstance(pa, dict) else None,
                "pending_proposed_sha256": pa["proposed_sha256"] if isinstance(pa, dict) else None,
                "active_grants": active_live if authority_status == "authorized" else 0,
                "tombstoned_grants": tombstoned_cnt,
                "total_grants": total_grants,
                "pending_holds": len(snap.get("pending_holds", {})),
                "persisted_rejects": len(snap.get("persisted_rejects", {})),
            }
        return {
            "status": overall_status,
            "state_dir": str(abs_state),
            "host_id": cfg.host_id,
            "host_key": cfg.host_key,
            "max_schema_version": cfg.max_schema_version,
            "expected_supervisor": cfg.expected_supervisor,
            "bootstrap_owner_keys": list(cfg.bootstrap_owner_keys),
            "rollback_anchor_path": cfg.rollback_anchor_path,
            "root_version": eff_root.version,
            "root_sha256": eff_root.sha256,
            "high_water_mark": hwm.to_dict() if hwm is not None else None,
            "current_generation": current[0] if current is not None else None,
            "current_meta": current[1].to_dict() if current is not None else None,
            "approval_store": approval_summary,
            "integrity_verified": integrity_ok,
        }


# ---------------------------------------------------------------------------
# Convergence wrapper (`run`) with pre-launch signal mask & group cleanup
# ---------------------------------------------------------------------------


def _pgroup_liveness_state(pgid: int) -> str:
    """Tri-state process-group liveness probe: `'alive'`, `'dead'` (definitive ESRCH), or `'inconclusive'` (R31 M3)."""
    if isinstance(pgid, bool) or not isinstance(pgid, int) or pgid <= 1:
        return "inconclusive"
    try:
        os.killpg(pgid, 0)
        return "alive"
    except ProcessLookupError:
        return "dead"
    except PermissionError:
        return "alive"
    except OSError:
        return "inconclusive"


def _pgroup_alive(pgid: int) -> bool:
    """Conservative process-group liveness check: returns False ONLY on definitive ESRCH (`'dead'`) (R31 M3)."""
    return _pgroup_liveness_state(pgid) != "dead"


def _poll_fd_readable(fd: int, timeout_s: float) -> bool:
    """Wait up to `timeout_s` seconds for `fd` readability/EOF/error without `select.select` FD_SETSIZE limits (R38 H1 + M2)."""
    deadline = time.monotonic() + max(0.0, timeout_s)
    if hasattr(select, "poll"):
        poller = select.poll()
        poller.register(fd, select.POLLIN | select.POLLHUP | select.POLLERR | select.POLLNVAL)
        while True:
            rem = deadline - time.monotonic()
            if rem <= 0:
                return bool(poller.poll(0))
            ms = max(1, int(rem * 1000.0 + 0.999))
            try:
                events = poller.poll(ms)
            except InterruptedError:
                continue
            if events:
                return True
            if time.monotonic() >= deadline:
                return False
    while True:
        rem = deadline - time.monotonic()
        if rem <= 0:
            rlist, _, _ = select.select([fd], [], [], 0.0)
            return bool(rlist)
        try:
            rlist, _, _ = select.select([fd], [], [], rem)
        except InterruptedError:
            continue
        if rlist:
            return True
        if time.monotonic() >= deadline:
            return False


def _terminate_process_group(pgid: int, proc: subprocess.Popen[Any]) -> bool:
    """Escalate SIGINT -> SIGTERM -> SIGKILL across the ENTIRE process group; return True ONLY on confirmed reap AND dead pgroup (R38 H1)."""
    for sig, wait_s in ((signal.SIGINT, 1.0), (signal.SIGTERM, 5.0), (signal.SIGKILL, 5.0)):
        try:
            os.killpg(pgid, sig)
        except ProcessLookupError:
            break
        except OSError:
            pass
        deadline = time.monotonic() + wait_s
        while time.monotonic() < deadline:
            if proc.poll() is None:
                try:
                    proc.wait(timeout=min(0.05, max(0.005, deadline - time.monotonic())))
                except subprocess.TimeoutExpired:
                    pass
            elif _pgroup_liveness_state(pgid) == "dead":
                return True
            else:
                time.sleep(min(0.05, max(0.005, deadline - time.monotonic())))
        if proc.poll() is not None and _pgroup_liveness_state(pgid) == "dead":
            return True
    if proc.poll() is None:
        try:
            proc.wait(timeout=5.0)
        except subprocess.TimeoutExpired:
            pass
    return proc.poll() is not None and _pgroup_liveness_state(pgid) == "dead"


_PRIVILEGED_RUN_STAGING_PARENTS: tuple[Path, ...] = (Path("/run"), Path("/var/run"))


@contextlib.contextmanager
def _normalize_anchor_lock_ctx(factory: Any) -> Iterator[None]:
    """Invoke custom anchor lock factory INSIDE normalization boundary so eager or entry foreign errors normalize cleanly (R29 M2 + R28 M1)."""
    try:
        cm = factory()
        with cm:
            yield
    except _AE.EnforcementError:
        raise
    except Exception as exc:
        parts = _enforcement_error_parts(exc)
        if parts is not None:
            raise _AE.StoreRollbackError(parts[0], parts[1]) from exc
        raise


def _acquire_anchor_nonblocking_lock(anchor: Any) -> contextlib.AbstractContextManager[None]:
    """Resolve explicit nonblocking lock acquisition across module identities, refusing blocking-only backends structurally (R29 M2 + R28 M1 + R27 M2 + R26 M4)."""
    try_locked_fn = getattr(anchor, "try_locked", None)
    is_abstract_try = bool(getattr(try_locked_fn, "_is_abstract_rollback_anchor_try_locked", False))
    declared_nonblocking = bool(getattr(anchor, "supports_nonblocking_lock", False))
    has_nonblocking = declared_nonblocking or (callable(try_locked_fn) and not is_abstract_try)
    if has_nonblocking:
        if not callable(try_locked_fn) or is_abstract_try:
            raise DeviceValidateError(
                "REFUSED: rollback anchor declares supports_nonblocking_lock=True without implementing try_locked()",
                code="anchor_nonblocking_lock_unsupported",
            )
        return _normalize_anchor_lock_ctx(try_locked_fn)
    locked_fn = getattr(anchor, "locked", None)
    if not callable(locked_fn):
        return contextlib.nullcontext()
    try:
        sig = inspect.signature(locked_fn)
    except (TypeError, ValueError):
        sig = None
    if sig is not None and (
        "timeout_seconds" in sig.parameters
        or any(p.kind == inspect.Parameter.VAR_KEYWORD for p in sig.parameters.values())
    ):
        return _normalize_anchor_lock_ctx(lambda: locked_fn(timeout_seconds=0.0))
    raise DeviceValidateError(
        "REFUSED: rollback anchor backend implements `locked()` without a nonblocking `try_locked()` "
        "or `timeout_seconds` capability; refusing potentially blocking launch",
        code="anchor_nonblocking_lock_unsupported",
    )


def _validate_staging_dir_candidate(
    cand: Path,
    *,
    state_res: Path,
    create_leaf: bool,
) -> Path | None:
    """Validate candidate staging root (including full privileged ancestor walk) WITHOUT modifying existing dir modes (R28 M3 + R27 H1)."""
    try:
        raw_res = Path(os.path.realpath(os.fspath(cand)))
        if raw_res == state_res or raw_res.is_relative_to(state_res):
            return None
        if create_leaf:
            parent = cand.parent
            if not parent.is_dir():
                return None
            parent_res = Path(os.path.realpath(os.fspath(parent)))
            if parent_res == state_res or parent_res.is_relative_to(state_res):
                return None
            # Validate full ancestor chain of `parent` BEFORE creating `cand` (never chmod `parent`!).
            pfd = _open_dir_walk_fd(
                parent,
                label="run staging parent",
                require_owned=False,
                check_privileged_ancestors=True,
                allow_final_symlink=False,
            )
            os.close(pfd)
            if not os.access(os.fspath(parent), os.W_OK | os.X_OK):
                return None
            # R28 M3: Set 0o700 ONLY on creation; if `cand` already exists, validate it WITHOUT chmodding!
            try:
                os.mkdir(os.fspath(cand), 0o700)
            except FileExistsError:
                pass
            cfd = _open_dir_walk_fd(
                cand,
                label="run staging root",
                require_owned=True,
                require_private=True,
                check_privileged_ancestors=True,
                allow_final_symlink=False,
            )
            os.close(cfd)
            final_res = Path(os.path.realpath(os.fspath(cand)))
            if final_res == state_res or final_res.is_relative_to(state_res):
                return None
            return final_res
        if not cand.is_dir():
            return None
        # Validate full ancestor chain (for `euid == 0`, this rejects 01777 `/tmp` and `/var/tmp`!).
        cfd = _open_dir_walk_fd(
            cand,
            label="run staging root",
            require_owned=False,
            check_privileged_ancestors=True,
            allow_final_symlink=False,
        )
        os.close(cfd)
        if not os.access(os.fspath(cand), os.W_OK | os.X_OK):
            return None
        final_res = Path(os.path.realpath(os.fspath(cand)))
        if final_res == state_res or final_res.is_relative_to(state_res):
            return None
        return final_res
    except (DeviceValidateError, OSError):
        return None


def _pick_private_run_temp_root(
    abs_state: Path,
    *,
    abs_proj: Path | None = None,
    abs_pol: Path | None = None,
) -> Path:
    """Choose a trusted private staging root strictly OUTSIDE `abs_state` without altering existing service dirs (R28 M3 + R27 H1)."""
    state_res = Path(os.path.realpath(os.fspath(abs_state)))
    env_override = os.environ.get("TENDCF_RUN_STAGING_ROOT", "").strip()
    if env_override:
        validated = _validate_staging_dir_candidate(Path(env_override), state_res=state_res, create_leaf=False)
        if validated is None:
            raise DeviceValidateError(
                f"REFUSED: TENDCF_RUN_STAGING_ROOT={env_override!r} failed trusted staging ancestor/boundary validation",
                code="integrity_error",
            )
        return validated

    euid = os.geteuid()
    candidates: list[tuple[Path, bool]] = []
    if euid == 0:
        # Privileged runs MUST prefer dedicated private staging children (NEVER 01777 /tmp, NEVER chmod existing /run/tendcf)!
        for rt_parent in _PRIVILEGED_RUN_STAGING_PARENTS:
            svc_dir = rt_parent / "tendcf"
            if svc_dir.is_dir():
                candidates.append((svc_dir / ".run-staging", True))
            candidates.append((rt_parent / "tendcf-run-staging", True))
        if abs_proj is not None:
            candidates.append((abs_proj.parent / ".tendcf-run-staging", True))
        if abs_pol is not None:
            candidates.append((abs_pol.parent / ".tendcf-run-staging", True))
        candidates.append((Path(tempfile.gettempdir()), False))
    else:
        candidates.append((Path(tempfile.gettempdir()), False))
        if abs_proj is not None:
            candidates.append((abs_proj.parent / ".tendcf-run-staging", True))
        candidates.append((Path("/tmp"), False))
        candidates.append((Path("/var/tmp"), False))

    seen: set[tuple[str, bool]] = set()
    for cand, create_leaf in candidates:
        key = (os.fspath(cand), create_leaf)
        if key in seen:
            continue
        seen.add(key)
        validated = _validate_staging_dir_candidate(cand, state_res=state_res, create_leaf=create_leaf)
        if validated is not None:
            return validated
    raise DeviceValidateError(
        "REFUSED: cannot locate a trusted private staging root outside state_dir "
        "(ensure /run/tendcf/.run-staging or /run/tendcf-run-staging or output parent is trusted/writable, or set TENDCF_RUN_STAGING_ROOT)",
        code="integrity_error",
    )


_RUN_STAGING_NS_PREFIX = "tendcf-run-v2-uid"
_RUN_STAGING_META_NAME = ".tendcf-run-v2.json"
_RUN_STAGING_META_KIND = "tendcf_run_staging_v2"
_RUN_STAGING_RETIRED_DIR = ".retired"
_CFKEY_SCRATCH_PREP_PREFIX = ".cfkey-init-prep-"
_LINUX_PIN_PROC_FD_DIR = "/proc/self/fd"
_RUN_STAGING_REG_FILES: frozenset[str] = frozenset({".run.lock", _RUN_STAGING_META_NAME})


def _build_linux_pin_helper_script(proc_fd_dir: str = _LINUX_PIN_PROC_FD_DIR) -> str:
    """Build the isolated Linux pin-helper script with strict descriptor isolation (R39 M4 + M5 + R38 M1).

    - Imports `ctypes` lazily ONLY inside the kernel `close_range` fallback (never a prerequisite for the normal
      procfs close path).
    - Retries `EINTR`, accepts ONLY `EBADF` as confirmation an fd is already closed, and verifies `os.fstat(_fd)`
      on any unexpected close error; falls back to kernel `close_range(6, 0xFFFFFFFF, 0)` and refuses readiness
      (`os._exit(125)` without writing `READY`) if complete isolation cannot be established.
    """
    return (
        "import errno, os, time\n"
        "os.setsid()\n"
        "dfd, ctrl_r, ack_w = 3, 4, 5\n"
        "isolated = False\n"
        "try:\n"
        "    all_closed = True\n"
        f"    for _e in os.listdir({proc_fd_dir!r}):\n"
        "        if _e.isdigit():\n"
        "            _fd = int(_e)\n"
        "            if _fd >= 6:\n"
        "                while True:\n"
        "                    try:\n"
        "                        os.close(_fd)\n"
        "                        break\n"
        "                    except OSError as _ce:\n"
        "                        if _ce.errno == errno.EINTR:\n"
        "                            continue\n"
        "                        if _ce.errno == errno.EBADF:\n"
        "                            break\n"
        "                        try:\n"
        "                            os.fstat(_fd)\n"
        "                            all_closed = False\n"
        "                        except OSError as _fe:\n"
        "                            if _fe.errno != errno.EBADF:\n"
        "                                all_closed = False\n"
        "                        break\n"
        "    isolated = all_closed\n"
        "except OSError:\n"
        "    isolated = False\n"
        "if not isolated:\n"
        "    try:\n"
        "        import ctypes\n"
        "        _libc = ctypes.CDLL(None, use_errno=True)\n"
        "        _cr = getattr(_libc, 'close_range', None)\n"
        "        if _cr is not None:\n"
        "            _cr.argtypes = [ctypes.c_uint, ctypes.c_uint, ctypes.c_uint]\n"
        "            _cr.restype = ctypes.c_int\n"
        "            if _cr(6, 0xFFFFFFFF, 0) == 0:\n"
        "                isolated = True\n"
        "        if not isolated:\n"
        "            _sc = getattr(_libc, 'syscall', None)\n"
        "            if _sc is not None:\n"
        "                _sc.restype = ctypes.c_long\n"
        "                if _sc(ctypes.c_long(436), ctypes.c_uint(6), ctypes.c_uint(0xFFFFFFFF), ctypes.c_uint(0)) == 0:\n"
        "                    isolated = True\n"
        "    except Exception:\n"
        "        isolated = False\n"
        "if not isolated:\n"
        "    try:\n"
        "        os.close(ack_w)\n"
        "    except OSError:\n"
        "        pass\n"
        "    os._exit(125)\n"
        "os.write(ack_w, b'READY\\n')\n"
        "pgid = None\n"
        "buf = b''\n"
        "detached = False\n"
        "while True:\n"
        "    chunk = os.read(ctrl_r, 256)\n"
        "    if not chunk:\n"
        "        break\n"
        "    buf += chunk\n"
        "    while b'\\n' in buf:\n"
        "        line, buf = buf.split(b'\\n', 1)\n"
        "        cmd = line.decode('ascii', 'ignore').strip()\n"
        "        if cmd.startswith('PGID '):\n"
        "            val = cmd[5:].strip()\n"
        "            if val.isdigit():\n"
        "                pgid = int(val)\n"
        "            try:\n"
        "                os.write(ack_w, b'ACK\\n')\n"
        "            except OSError:\n"
        "                pass\n"
        "        elif cmd == 'DONE':\n"
        "            try:\n"
        "                os.close(dfd)\n"
        "            except OSError:\n"
        "                pass\n"
        "            try:\n"
        "                os.write(ack_w, b'BYE\\n')\n"
        "            except OSError:\n"
        "                pass\n"
        "            os._exit(0)\n"
        "        elif cmd == 'DETACH':\n"
        "            detached = True\n"
        "            break\n"
        "    if detached:\n"
        "        break\n"
        "try:\n"
        "    os.close(ctrl_r)\n"
        "except OSError:\n"
        "    pass\n"
        "try:\n"
        "    os.close(ack_w)\n"
        "except OSError:\n"
        "    pass\n"
        "if pgid is not None and pgid > 1:\n"
        "    while True:\n"
        "        try:\n"
        "            os.killpg(pgid, 0)\n"
        "        except ProcessLookupError:\n"
        "            break\n"
        "        except PermissionError:\n"
        "            pass\n"
        "        except OSError:\n"
        "            break\n"
        "        time.sleep(0.05)\n"
        "try:\n"
        "    os.close(dfd)\n"
        "except OSError:\n"
        "    pass\n"
        "os._exit(0)\n"
    )


_DARWIN_RENAME_EXCL = 0x00000004


def _darwin_renameat_noreplace(src_dfd: int, src: str, dst_dfd: int, dst: str) -> None:
    """Atomic no-replace directory/file rename on Darwin via `renameatx_np(..., RENAME_EXCL)` (R39 M3).

    Raises `FileExistsError` (EEXIST) without modifying `dst` if `dst` already exists (even as an empty directory).
    Fails closed with `DeviceValidateError` if `renameatx_np` is unavailable; NEVER falls back to destructive `os.rename`.
    """
    try:
        import ctypes
        libc = ctypes.CDLL("/usr/lib/libSystem.B.dylib", use_errno=True)
        fn = libc.renameatx_np
        fn.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
        fn.restype = ctypes.c_int
    except Exception as exc:
        raise DeviceValidateError(
            f"REFUSED: atomic no-replace renameatx_np unavailable on Darwin: {exc}",
            code="integrity_error",
        ) from exc
    ctypes.set_errno(0)
    rc = fn(src_dfd, os.fsencode(src), dst_dfd, os.fsencode(dst), _DARWIN_RENAME_EXCL)
    if rc != 0:
        err = ctypes.get_errno() or errno.EIO
        if err == errno.EEXIST:
            raise FileExistsError(err, os.strerror(err), dst)
        raise OSError(err, os.strerror(err), src, None, dst)
_CFENGINE_STD_BINDIRS: tuple[Path, ...] = (
    Path("/var/cfengine/bin"),
    Path("/opt/tendcf/bin"),
    Path("/usr/sbin"),
    Path("/usr/bin"),
    Path("/usr/local/sbin"),
    Path("/usr/local/bin"),
    Path("/opt/homebrew/bin"),
    Path("/opt/homebrew/sbin"),
)
_CFENGINE_SIBLING_BINS: tuple[str, ...] = (
    "cf-promises",
    "cf-agent",
    "cf-key",
    "cf-execd",
    "cf-monitord",
    "cf-serverd",
    "cf-runagent",
    "cf-check",
)


def _ensure_versioned_run_staging_ns(staging_root: Path) -> Path:
    """Create/validate a dedicated per-UID versioned staging namespace inside `staging_root` (R30 H6)."""
    ns_name = f"{_RUN_STAGING_NS_PREFIX}{os.geteuid()}"
    root_dfd = _open_dir_walk_fd(
        staging_root,
        label="run staging root",
        require_owned=False,
        check_privileged_ancestors=True,
        allow_final_symlink=False,
    )
    try:
        try:
            os.mkdir(ns_name, 0o700, dir_fd=root_dfd)
        except FileExistsError:
            pass
        except OSError as exc:
            raise DeviceValidateError(
                f"REFUSED: cannot create versioned run staging namespace {staging_root / ns_name}: {exc}",
                code="integrity_error",
            ) from exc
    finally:
        os.close(root_dfd)
    ns_path = staging_root / ns_name
    ns_dfd = _open_dir_walk_fd(
        ns_path,
        label="versioned run staging namespace",
        require_owned=True,
        require_private=True,
        check_privileged_ancestors=True,
        allow_final_symlink=False,
    )
    os.close(ns_dfd)
    return Path(os.path.realpath(os.fspath(ns_path)))


def _open_retired_staging_dfd(
    ns_dfd: int,
    *,
    expected_dev: int,
    expected_mnt_id: int | None,
    create: bool,
) -> int | None:
    """Open (optionally creating) the private `.retired` cleanup directory strictly inside `ns_dfd`'s mount (R33 M2)."""
    euid = os.geteuid()
    require_mnt_id = sys.platform == "linux"
    if require_mnt_id and expected_mnt_id is None:
        return None
    try:
        ns_st = os.fstat(ns_dfd)
    except OSError:
        return None
    if create:
        try:
            os.mkdir(_RUN_STAGING_RETIRED_DIR, 0o700, dir_fd=ns_dfd)
        except FileExistsError:
            pass
        except OSError:
            return None
    dflags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        rfd = os.open(_RUN_STAGING_RETIRED_DIR, dflags, dir_fd=ns_dfd)
    except OSError:
        return None
    try:
        rst = os.fstat(rfd)
        if (
            not stat.S_ISDIR(rst.st_mode)
            or rst.st_uid != euid
            or (rst.st_mode & 0o077) != 0
            or rst.st_dev != expected_dev
        ):
            os.close(rfd)
            return None
        if require_mnt_id or expected_mnt_id is not None:
            r_mnt_id = _read_linux_fd_mount_id(rfd)
            if expected_mnt_id is None or r_mnt_id is None or r_mnt_id != expected_mnt_id:
                os.close(rfd)
                return None
        dotdot_st = os.lstat("..", dir_fd=rfd)
        if dotdot_st.st_dev != ns_st.st_dev or dotdot_st.st_ino != ns_st.st_ino:
            os.close(rfd)
            return None
        return rfd
    except OSError:
        os.close(rfd)
        return None


def _try_rmdir_empty_retired_dir(ns_dfd: int) -> None:
    try:
        os.rmdir(_RUN_STAGING_RETIRED_DIR, dir_fd=ns_dfd)
    except OSError:
        pass


def _finalize_retired_run_dir_at_dfd(
    ret_dfd: int,
    name: str,
    *,
    expected_dev: int,
    expected_mnt_id: int | None,
    expected_root_ino: int,
) -> bool:
    """Finalize an already-retired `run-*` dir inside `.retired/` strictly WITHOUT recursive deletion (R38 H2).

    Verifies directory identity, ownership, mount id, and `..` parentage, confirms ONLY known registration files
    (`_RUN_STAGING_REG_FILES`) are present, unlinks only regular registration files, and performs a non-recursive
    `os.rmdir(name, dir_fd=ret_dfd)`. Any late-arriving or unexpected entry (including `.cfkey-init` or unknown
    subtrees) is left completely intact and causes this function to return False.
    """
    if not name or name in (".", "..") or "/" in name or "\x00" in name:
        return False
    require_mnt_id = sys.platform == "linux"
    if require_mnt_id and expected_mnt_id is None:
        return False
    euid = os.geteuid()
    try:
        ret_st = os.fstat(ret_dfd)
        st0 = os.lstat(name, dir_fd=ret_dfd)
    except FileNotFoundError:
        return True
    except OSError:
        return False
    if (
        not stat.S_ISDIR(st0.st_mode)
        or stat.S_ISLNK(st0.st_mode)
        or st0.st_uid != euid
        or st0.st_dev != expected_dev
        or st0.st_ino != expected_root_ino
    ):
        return False
    dflags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        cfd = os.open(name, dflags, dir_fd=ret_dfd)
    except FileNotFoundError:
        return True
    except OSError:
        return False
    try:
        st_c = os.fstat(cfd)
        if (
            not stat.S_ISDIR(st_c.st_mode)
            or st_c.st_uid != euid
            or st_c.st_dev != expected_dev
            or st_c.st_ino != expected_root_ino
        ):
            return False
        if require_mnt_id or expected_mnt_id is not None:
            c_mnt_id = _read_linux_fd_mount_id(cfd)
            if expected_mnt_id is None or c_mnt_id is None or c_mnt_id != expected_mnt_id:
                return False
        try:
            dotdot_st = os.lstat("..", dir_fd=cfd)
            entries = list(os.listdir(cfd))
        except OSError:
            return False
        if dotdot_st.st_dev != ret_st.st_dev or dotdot_st.st_ino != ret_st.st_ino:
            return False
        # R38 H2: Refuse immediately if ANY entry outside known registration files is present!
        if any(e not in _RUN_STAGING_REG_FILES for e in entries):
            return False
        for reg_name in sorted(entries):
            try:
                rst = os.lstat(reg_name, dir_fd=cfd)
            except FileNotFoundError:
                continue
            except OSError:
                return False
            if not stat.S_ISREG(rst.st_mode) or stat.S_ISLNK(rst.st_mode) or rst.st_uid != euid:
                return False
            try:
                os.unlink(reg_name, dir_fd=cfd)
            except FileNotFoundError:
                continue
            except OSError:
                return False
    finally:
        os.close(cfd)
    try:
        st_post = os.lstat(name, dir_fd=ret_dfd)
    except FileNotFoundError:
        return True
    except OSError:
        return False
    if not stat.S_ISDIR(st_post.st_mode) or st_post.st_dev != expected_dev or st_post.st_ino != expected_root_ino:
        return False
    try:
        os.rmdir(name, dir_fd=ret_dfd)
        return True
    except FileNotFoundError:
        return True
    except OSError:
        # Non-empty (e.g., late-arriving entry raced in) or other failure: leave intact!
        return False


def _retire_and_remove_run_dir_at_dfd(
    ns_dfd: int,
    name: str,
    *,
    expected_dev: int,
    expected_mnt_id: int | None,
    expected_root_ino: int,
    expected_cfkey_scratch_ino: int | None = None,
    out_preserved: dict[str, str] | None = None,
) -> bool:
    """Safely remove an identified `run-*` dir: clear non-registration children first, then atomically rename into
    `.retired/` BEFORE dismantling `.run.lock`, `.tendcf-run-v2.json`, and non-recursive `rmdir` (R39 L2 + R38 H2 + R37 H2 + R33 M2 + R32 M4).

    - If a nested mount OR a replaced/unidentified `.cfkey-init` scratch entry blocks ordinary child removal, returns
      False immediately with BOTH registration files intact in `ns_dfd` and populates `out_preserved` with the live
      relative path (`name`) and reason.
    - Once only registration files remain, atomically renames `name` into private `.retired/`, durably fsyncs both
      parents, and calls non-recursive `_finalize_retired_run_dir_at_dfd` so late-arriving entries are NEVER deleted;
      if finalization defers after the rename, `out_preserved` records the actual moved `.retired/<ret_name>` path.
    """
    if not name or name in (".", "..") or "/" in name or "\x00" in name:
        return False
    require_mnt_id = sys.platform == "linux"
    if require_mnt_id and expected_mnt_id is None:
        return False
    try:
        ns_st = os.fstat(ns_dfd)
        st0 = os.lstat(name, dir_fd=ns_dfd)
    except FileNotFoundError:
        return True
    except OSError:
        return False
    if not stat.S_ISDIR(st0.st_mode) or st0.st_dev != expected_dev or st0.st_ino != expected_root_ino:
        return False
    dflags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        cfd = os.open(name, dflags, dir_fd=ns_dfd)
    except OSError:
        return False
    has_deferred_cfkey = False
    try:
        st_c = os.fstat(cfd)
        if not stat.S_ISDIR(st_c.st_mode) or st_c.st_dev != expected_dev or st_c.st_ino != expected_root_ino:
            return False
        if require_mnt_id or expected_mnt_id is not None:
            c_mnt_id = _read_linux_fd_mount_id(cfd)
            if expected_mnt_id is None or c_mnt_id is None or c_mnt_id != expected_mnt_id:
                return False
        try:
            dotdot_st = os.lstat("..", dir_fd=cfd)
            entries = list(os.listdir(cfd))
        except OSError:
            return False
        if dotdot_st.st_dev != ns_st.st_dev or dotdot_st.st_ino != ns_st.st_ino:
            return False
        # R37 H2: Recover persisted `cfkey_scratch_ino` from `.tendcf-run-v2.json` when `.cfkey-init` is present so
        # BOTH outer wrapper teardown AND collector passes refuse to delete a replaced `.cfkey-init` directory!
        eff_scratch_ino = expected_cfkey_scratch_ino
        if ".cfkey-init" in entries and eff_scratch_ino is None:
            try:
                m_raw = _AE._read_regular_file_at(
                    cfd,
                    _RUN_STAGING_META_NAME,
                    max_bytes=4096,
                    label=_RUN_STAGING_META_NAME,
                    require_owned=True,
                    require_private=True,
                )
                m_doc = json.loads(m_raw.decode("utf-8"))
                m_sino = m_doc.get("cfkey_scratch_ino") if isinstance(m_doc, dict) else None
                if isinstance(m_sino, int) and not isinstance(m_sino, bool) and m_sino > 0:
                    eff_scratch_ino = m_sino
            except (FileNotFoundError, OSError, ValueError, _AE.EnforcementError):
                eff_scratch_ino = None
        # Phase 1: remove non-registration children strictly in place; if ANY fails (e.g., nested mount or replaced
        # `.cfkey-init`), keep BOTH `.run.lock` and `.tendcf-run-v2.json` completely untouched!
        all_non_reg_removed = True
        euid = os.geteuid()
        for child in entries:
            if child in _RUN_STAGING_REG_FILES:
                continue
            if child == ".cfkey-init":
                if eff_scratch_ino is None:
                    all_non_reg_removed = False
                    has_deferred_cfkey = True
                    continue
                if not _rmtree_at_dfd(
                    cfd,
                    child,
                    expected_dev=expected_dev,
                    expected_mnt_id=expected_mnt_id,
                    expected_root_ino=eff_scratch_ino,
                    _depth=0,
                ):
                    all_non_reg_removed = False
                    has_deferred_cfkey = True
                continue
            if child.startswith(_CFKEY_SCRATCH_PREP_PREFIX):
                # R38 M3: Pre-publish prep dir is ALWAYS empty (never used by cf-key); remove ONLY via non-recursive
                # `rmdir` after verifying ownership/mount — NEVER recursively delete a populated directory!
                try:
                    pst = os.lstat(child, dir_fd=cfd)
                    if (
                        not stat.S_ISDIR(pst.st_mode)
                        or stat.S_ISLNK(pst.st_mode)
                        or pst.st_uid != euid
                        or (pst.st_mode & 0o077) != 0
                        or pst.st_dev != expected_dev
                    ):
                        all_non_reg_removed = False
                        continue
                    if require_mnt_id or expected_mnt_id is not None:
                        pfd = os.open(child, dflags, dir_fd=cfd)
                        try:
                            pmnt = _read_linux_fd_mount_id(pfd)
                        finally:
                            os.close(pfd)
                        if expected_mnt_id is None or pmnt is None or pmnt != expected_mnt_id:
                            all_non_reg_removed = False
                            continue
                    os.rmdir(child, dir_fd=cfd)
                except FileNotFoundError:
                    pass
                except OSError:
                    all_non_reg_removed = False
                continue
            if not _rmtree_at_dfd(
                cfd,
                child,
                expected_dev=expected_dev,
                expected_mnt_id=expected_mnt_id,
                _depth=1,
            ):
                all_non_reg_removed = False
    finally:
        os.close(cfd)
    if not all_non_reg_removed:
        if out_preserved is not None:
            out_preserved["rel_path"] = name
            out_preserved["reason"] = (
                "unidentified_or_mismatched_cfkey_scratch" if has_deferred_cfkey else "staging_cleanup_deferred"
            )
        return False

    # Phase 2: atomically retire `name` into private `.retired/` BEFORE unlinking registration files!
    ret_dfd = _open_retired_staging_dfd(
        ns_dfd,
        expected_dev=expected_dev,
        expected_mnt_id=expected_mnt_id,
        create=True,
    )
    if ret_dfd is None:
        if out_preserved is not None:
            out_preserved["rel_path"] = name
            out_preserved["reason"] = "staging_cleanup_deferred"
        return False
    try:
        try:
            cur_st = os.lstat(name, dir_fd=ns_dfd)
        except FileNotFoundError:
            return True
        except OSError:
            if out_preserved is not None:
                out_preserved["rel_path"] = name
                out_preserved["reason"] = "staging_cleanup_deferred"
            return False
        if not stat.S_ISDIR(cur_st.st_mode) or cur_st.st_dev != expected_dev or cur_st.st_ino != expected_root_ino:
            if out_preserved is not None:
                out_preserved["rel_path"] = name
                out_preserved["reason"] = "staging_cleanup_deferred"
            return False
        ret_name = f"{name}-{secrets.token_hex(4)}"
        try:
            os.rename(name, ret_name, src_dir_fd=ns_dfd, dst_dir_fd=ret_dfd)
        except OSError:
            if out_preserved is not None:
                out_preserved["rel_path"] = name
                out_preserved["reason"] = "staging_cleanup_deferred"
            return False
        # R34 M2: Require BOTH parent directories to synchronize durably BEFORE dismantling registration files!
        # If either fsync fails, return False immediately with `.run.lock` and `.tendcf-run-v2.json` intact.
        try:
            _durable_fsync_fd(ret_dfd)
            _durable_fsync_fd(ns_dfd)
        except OSError:
            if out_preserved is not None:
                out_preserved["rel_path"] = f"{_RUN_STAGING_RETIRED_DIR}/{ret_name}"
                out_preserved["reason"] = "retired_sync_failed"
            return False
        # Phase 3 (R38 H2): Non-recursively unlink ONLY known registration files and `rmdir` inside `.retired/`!
        ok = _finalize_retired_run_dir_at_dfd(
            ret_dfd,
            ret_name,
            expected_dev=expected_dev,
            expected_mnt_id=expected_mnt_id,
            expected_root_ino=expected_root_ino,
        )
        if not ok and out_preserved is not None:
            out_preserved["rel_path"] = f"{_RUN_STAGING_RETIRED_DIR}/{ret_name}"
            out_preserved["reason"] = "unexpected_retired_entry"
    finally:
        os.close(ret_dfd)
    if ok:
        _try_rmdir_empty_retired_dir(ns_dfd)
    return ok


def _reclaim_abandoned_run_staging_dirs(staging_ns: Path) -> list[dict[str, Any]]:
    """Reclaim abandoned v2 `run-*` dirs and finish any interrupted `.retired/run-*` removals (R38 H2/M3 + R33 M2 + R31 M3 + R30 H5/H6/M3).

    NEVER deletes by prefix+age, NEVER touches legacy `tendcf-run-policy-*` dirs, NEVER deletes active `run-*`
    when boot identity is unavailable or syntactically invalid or when metadata/liveness is inconclusive, and
    preserves ambiguous same-boot `launching` runs for the rest of the boot.

    Returns a list of visible preservation notices (`{"path", "reason", "hint"}`) for any abandoned or retired
    directory whose cleanup was deferred to protect unidentified/unexpected entries (e.g., an unrecorded
    `.cfkey-init` from an interrupted legacy run or a late-arriving entry inside `.retired/`).
    """
    preserved: list[dict[str, Any]] = []
    try:
        ns_dfd = _open_dir_walk_fd(
            staging_ns,
            label="versioned run staging namespace",
            require_owned=True,
            require_private=True,
            check_privileged_ancestors=True,
            allow_final_symlink=False,
        )
    except (DeviceValidateError, OSError):
        return preserved
    try:
        euid = os.geteuid()
        dflags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
        lflags = os.O_RDWR | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0)
        ns_st = os.fstat(ns_dfd)
        ns_mnt_id = _read_linux_fd_mount_id(ns_dfd)

        # R38 H2 + R34 M2 + R33 M2: Finish cleaning previously retired directories in `.retired/` (within `ns_dfd`'s
        # mount) strictly via non-recursive `_finalize_retired_run_dir_at_dfd` after synchronizing both parents!
        ret_dfd = _open_retired_staging_dfd(
            ns_dfd,
            expected_dev=ns_st.st_dev,
            expected_mnt_id=ns_mnt_id,
            create=False,
        )
        if ret_dfd is not None:
            ret_synced = False
            try:
                try:
                    ret_names = list(os.listdir(ret_dfd))
                except OSError:
                    ret_names = []
                if ret_names:
                    try:
                        _durable_fsync_fd(ret_dfd)
                        _durable_fsync_fd(ns_dfd)
                        ret_synced = True
                    except OSError:
                        ret_synced = False
                else:
                    ret_synced = True
                if ret_synced:
                    for rname in ret_names:
                        if not rname.startswith("run-"):
                            continue
                        try:
                            rst = os.lstat(rname, dir_fd=ret_dfd)
                        except OSError:
                            continue
                        if not stat.S_ISDIR(rst.st_mode) or stat.S_ISLNK(rst.st_mode) or rst.st_uid != euid or rst.st_dev != ns_st.st_dev:
                            continue
                        if not _finalize_retired_run_dir_at_dfd(
                            ret_dfd,
                            rname,
                            expected_dev=ns_st.st_dev,
                            expected_mnt_id=ns_mnt_id,
                            expected_root_ino=rst.st_ino,
                        ):
                            preserved.append(
                                {
                                    "path": os.fspath(staging_ns / _RUN_STAGING_RETIRED_DIR / rname),
                                    "reason": "unexpected_retired_entry",
                                    "hint": "inspect preserved retired staging directory and remove manually once verified safe",
                                }
                            )
            finally:
                os.close(ret_dfd)
            if ret_synced:
                _try_rmdir_empty_retired_dir(ns_dfd)

        # R31 M1/M3 + R30 M3: Acquire validated boot UUID BEFORE inspecting active `run-*` dirs; skip gracefully if unavailable!
        cur_boot = _get_device_boot_epoch_optional()
        if cur_boot is None or not _is_valid_boot_epoch(cur_boot):
            return preserved
        try:
            names = list(os.listdir(ns_dfd))
        except OSError:
            return preserved
        for name in names:
            if not name.startswith("run-"):
                continue
            try:
                st = os.lstat(name, dir_fd=ns_dfd)
            except OSError:
                continue
            if not stat.S_ISDIR(st.st_mode) or stat.S_ISLNK(st.st_mode) or st.st_uid != euid or st.st_dev != ns_st.st_dev:
                continue
            try:
                dfd = os.open(name, dflags, dir_fd=ns_dfd)
            except OSError:
                continue
            reclaim = False
            try:
                # R30 H6: Positive registration evidence (`.run.lock` + `.tendcf-run-v2.json`) is MANDATORY!
                try:
                    lfd = os.open(".run.lock", lflags, dir_fd=dfd)
                except OSError:
                    continue
                try:
                    lst = os.fstat(lfd)
                    if not stat.S_ISREG(lst.st_mode) or lst.st_uid != euid or lst.st_nlink != 1:
                        continue
                    try:
                        fcntl.flock(lfd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    except (BlockingIOError, OSError):
                        continue
                    # R31 M3 + R30 H5/M3: Treat ANY unreadable, malformed, non-UUID boot_epoch, inconclusive liveness,
                    # or ambiguous same-boot `launching` metadata as a reason to DEFER deletion!
                    try:
                        meta_raw = _AE._read_regular_file_at(
                            dfd,
                            _RUN_STAGING_META_NAME,
                            max_bytes=4096,
                            label=_RUN_STAGING_META_NAME,
                            require_owned=True,
                            require_private=True,
                        )
                        meta_doc = json.loads(meta_raw.decode("utf-8"))
                    except (FileNotFoundError, OSError, ValueError, _AE.EnforcementError):
                        continue
                    if (
                        not isinstance(meta_doc, dict)
                        or meta_doc.get("schema_version") != 2
                        or meta_doc.get("kind") != _RUN_STAGING_META_KIND
                    ):
                        continue
                    m_boot = meta_doc.get("boot_epoch")
                    if not _is_valid_boot_epoch(m_boot):
                        continue
                    if m_boot.lower() != cur_boot.lower():
                        reclaim = True
                    else:
                        m_state = meta_doc.get("state")
                        m_pgid = meta_doc.get("child_pgid")
                        if (
                            m_state in ("running", "exited")
                            and isinstance(m_pgid, int)
                            and not isinstance(m_pgid, bool)
                            and m_pgid > 1
                            and _pgroup_liveness_state(m_pgid) == "dead"
                        ):
                            reclaim = True
                finally:
                    try:
                        fcntl.flock(lfd, fcntl.LOCK_UN)
                    except OSError:
                        pass
                    os.close(lfd)
            finally:
                os.close(dfd)
            if reclaim:
                pres_info: dict[str, str] = {}
                if not _retire_and_remove_run_dir_at_dfd(
                    ns_dfd,
                    name,
                    expected_dev=ns_st.st_dev,
                    expected_mnt_id=ns_mnt_id,
                    expected_root_ino=st.st_ino,
                    out_preserved=pres_info,
                ):
                    # R39 L2: Report the ACTUAL live path (including `.retired/<ret_name>` if moved before deferral)!
                    actual_rel = pres_info.get("rel_path", name)
                    reason = pres_info.get("reason", "staging_cleanup_deferred")
                    preserved.append(
                        {
                            "path": os.fspath(staging_ns / actual_rel),
                            "reason": reason,
                            "hint": "inspect preserved staging directory and remove manually once verified safe",
                        }
                    )
    finally:
        os.close(ns_dfd)
    return preserved


def _open_trusted_exec_dir_fd(path: Path, *, allow_final_symlink: bool = False) -> int:
    """Walk `path` from `/` verifying EVERY ancestor's ownership & non-writability for BOTH root and non-root UIDs (R32 M1 + R31 H5).

    Rejects foreign-owned (`uid not in (0, euid)`), group-writable (`mode & 0o020`), and world-writable (`mode & 0o002`)
    directories, while permitting a standard root-owned sticky intermediate directory (such as `01777 /tmp`) for
    non-root intermediate hops only (NEVER as the binary's direct parent, and NEVER for root `euid == 0`).
    """
    euid = os.geteuid()
    root_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_CLOEXEC", 0)
    dir_flags = root_flags | getattr(os, "O_NOFOLLOW", 0)
    raw = os.fspath(path)
    if not os.path.isabs(raw):
        raw = os.path.abspath(raw)
    parts = [p for p in raw.split("/") if p and p != "."]

    def _check_dir_authority(dfd: int, *, is_final: bool) -> None:
        st = os.fstat(dfd)
        if not stat.S_ISDIR(st.st_mode):
            raise DeviceValidateError("REFUSED: non-directory on helper binary path", code="integrity_error")
        if euid == 0:
            if st.st_uid != 0 or (st.st_mode & 0o022):
                raise DeviceValidateError("REFUSED: untrusted directory on helper binary path", code="integrity_error")
            return
        if st.st_uid not in (0, euid):
            raise DeviceValidateError("REFUSED: foreign-owned directory on helper binary path", code="integrity_error")
        # R32 M1: Check the narrow non-root root-owned sticky intermediate directory rule (e.g. 01777 `/tmp`)
        # BEFORE rejecting `mode & 0o022`, since `01777` carries both `0o020` and `0o002`!
        if not is_final and st.st_uid == 0 and (st.st_mode & stat.S_ISVTX) != 0:
            return
        if st.st_mode & 0o020:
            raise DeviceValidateError("REFUSED: group-writable directory on helper binary path", code="integrity_error")
        if st.st_mode & 0o002:
            raise DeviceValidateError("REFUSED: world-writable directory on helper binary path", code="integrity_error")

    cur_fd = os.open("/", root_flags)
    symlink_hops = 0
    try:
        _check_dir_authority(cur_fd, is_final=(len(parts) == 0))
        while parts:
            seg = parts.pop(0)
            is_final = len(parts) == 0
            if seg == "..":
                nxt_fd = os.open("..", root_flags, dir_fd=cur_fd)
                os.close(cur_fd)
                cur_fd = nxt_fd
                _check_dir_authority(cur_fd, is_final=is_final)
                continue
            try:
                nxt_fd = os.open(seg, dir_flags, dir_fd=cur_fd)
            except OSError as exc:
                sym_errnos = (errno.ELOOP, errno.ENOTDIR, getattr(errno, "EMLINK", -1))
                if exc.errno in sym_errnos:
                    lst = os.lstat(seg, dir_fd=cur_fd)
                    if stat.S_ISLNK(lst.st_mode):
                        if is_final and not allow_final_symlink:
                            raise DeviceValidateError("REFUSED: helper parent dir is a symlink", code="integrity_error")
                        if (euid == 0 and lst.st_uid != 0) or (euid != 0 and lst.st_uid not in (0, euid)):
                            raise DeviceValidateError("REFUSED: foreign-owned symlink on helper binary path", code="integrity_error")
                        symlink_hops += 1
                        if symlink_hops > 16:
                            raise DeviceValidateError("REFUSED: too many symlink hops on helper binary path", code="integrity_error")
                        target = os.readlink(seg, dir_fd=cur_fd)
                        tparts = [p for p in target.split("/") if p and p != "."]
                        if target.startswith("/"):
                            new_root = os.open("/", root_flags)
                            os.close(cur_fd)
                            cur_fd = new_root
                            _check_dir_authority(cur_fd, is_final=False)
                        parts = tparts + parts
                        continue
                raise DeviceValidateError(f"REFUSED: cannot safely open helper binary dir: {exc}", code="integrity_error") from exc
            os.close(cur_fd)
            cur_fd = nxt_fd
            _check_dir_authority(cur_fd, is_final=is_final)
        return cur_fd
    except BaseException:
        os.close(cur_fd)
        raise


def _validate_trusted_cfengine_executable(bin_path: Path) -> Path | None:
    """Validate authority over the full helper path (root & non-root) and inspect leaf via pinned dir-fd (R31 H5 + R30 H1)."""
    euid = os.geteuid()
    try:
        if not bin_path.exists():
            return None
        real_p = Path(os.path.realpath(os.fspath(bin_path)))
        if bin_path.parent != real_p.parent:
            p_dfd = _open_trusted_exec_dir_fd(bin_path.parent, allow_final_symlink=True)
            try:
                lst = os.lstat(bin_path.name, dir_fd=p_dfd)
                if stat.S_ISLNK(lst.st_mode):
                    if (euid == 0 and lst.st_uid != 0) or (euid != 0 and lst.st_uid not in (0, euid)):
                        return None
            finally:
                os.close(p_dfd)
        r_dfd = _open_trusted_exec_dir_fd(real_p.parent, allow_final_symlink=False)
        try:
            # R32 M2: Include `O_NONBLOCK` so a FIFO at a helper name refuses promptly instead of stalling while holding locks!
            fflags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0)
            bfd = os.open(real_p.name, fflags, dir_fd=r_dfd)
            try:
                st = os.fstat(bfd)
                if not stat.S_ISREG(st.st_mode):
                    return None
                if (st.st_mode & 0o111) == 0 or (st.st_mode & 0o022) != 0:
                    return None
                if euid == 0:
                    if st.st_uid != 0:
                        return None
                elif st.st_uid not in (0, euid):
                    return None
                return real_p
            finally:
                os.close(bfd)
        finally:
            os.close(r_dfd)
    except (DeviceValidateError, OSError):
        return None


def _find_trusted_cfengine_bins(
    command: Sequence[str],
    orig_workdirs: Sequence[Path],
) -> dict[str, Path]:
    """Locate trusted CFEngine runtime binaries (`cf-promises` + siblings) for private workdir staging (R30 H1)."""
    candidates: list[Path] = []
    if command:
        c0 = command[0]
        resolved0 = Path(c0) if "/" in c0 else (Path(shutil.which(c0)) if shutil.which(c0) else None)
        if resolved0 is not None and resolved0.name.startswith("cf-"):
            candidates.append(resolved0.parent)
            try:
                candidates.append(Path(os.path.realpath(os.fspath(resolved0))).parent)
            except OSError:
                pass
    env_bindir = os.environ.get("TENDCF_CFENGINE_BINDIR", "").strip()
    if env_bindir:
        env_p = Path(env_bindir)
        cf_p = _validate_trusted_cfengine_executable(env_p / "cf-promises")
        if cf_p is None:
            if command and Path(command[0]).name == "cf-agent":
                raise DeviceValidateError(
                    f"REFUSED: TENDCF_CFENGINE_BINDIR={env_bindir!r} does not contain a trusted cf-promises binary",
                    code="integrity_error",
                )
        else:
            bins: dict[str, Path] = {"cf-promises": cf_p}
            for bname in _CFENGINE_SIBLING_BINS:
                if bname in bins:
                    continue
                sib = _validate_trusted_cfengine_executable(env_p / bname)
                if sib is not None:
                    bins[bname] = sib
            return bins
    for wd in orig_workdirs:
        candidates.append(wd / "bin")
    which_promises = shutil.which("cf-promises")
    if which_promises:
        wp = Path(which_promises)
        candidates.append(wp.parent)
        try:
            candidates.append(Path(os.path.realpath(os.fspath(wp))).parent)
        except OSError:
            pass
    candidates.extend(_CFENGINE_STD_BINDIRS)

    seen: set[str] = set()
    for cand in candidates:
        key = os.fspath(cand)
        if key in seen:
            continue
        seen.add(key)
        cf_p = _validate_trusted_cfengine_executable(cand / "cf-promises")
        if cf_p is None:
            continue
        bins = {"cf-promises": cf_p}
        for bname in _CFENGINE_SIBLING_BINS:
            if bname in bins:
                continue
            sib = _validate_trusted_cfengine_executable(cand / bname)
            if sib is not None:
                bins[bname] = sib
        return bins
    return {}


def _read_cfengine_host_key_at_dfd(
    pk_dfd: int,
    fname: str,
    *,
    require_private: bool,
    label: str,
) -> bytes:
    """Read an existing CFEngine host key strictly relative to `pk_dfd`, distinguishing integrity vs I/O errors (R32 M5)."""
    euid = os.geteuid()
    fflags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        ffd = os.open(fname, fflags, dir_fd=pk_dfd)
    except OSError as exc:
        if exc.errno in (errno.ELOOP, errno.ENOTDIR, getattr(errno, "EMLINK", -1)):
            raise DeviceValidateError(
                f"REFUSED: unsafe symlink/non-regular existing CFEngine host key {label} (refusing identity regeneration)",
                code="integrity_error",
            ) from exc
        raise DeviceValidateError(
            f"REFUSED: transient I/O error opening existing CFEngine host key {label} (retryable; refusing identity regeneration): {exc}",
            code="io_error",
        ) from exc
    try:
        try:
            fst = os.fstat(ffd)
        except OSError as exc:
            raise DeviceValidateError(
                f"REFUSED: transient I/O error stating existing CFEngine host key {label}: {exc}",
                code="io_error",
            ) from exc
        if not stat.S_ISREG(fst.st_mode):
            raise DeviceValidateError(
                f"REFUSED: existing CFEngine host key {label} is not a regular file (refusing identity regeneration)",
                code="integrity_error",
            )
        if fst.st_uid != euid:
            raise DeviceValidateError(
                f"REFUSED: existing CFEngine host key {label} owned by uid {fst.st_uid} != {euid} (refusing identity regeneration)",
                code="integrity_error",
            )
        if fst.st_nlink != 1:
            raise DeviceValidateError(
                f"REFUSED: existing CFEngine host key {label} is hard-linked (st_nlink={fst.st_nlink}; refusing identity regeneration)",
                code="integrity_error",
            )
        if require_private:
            if fst.st_mode & 0o077:
                raise DeviceValidateError(
                    f"REFUSED: existing CFEngine private key {label} has unsafe mode 0o{stat.S_IMODE(fst.st_mode):o} "
                    "(must be 0600; refusing identity regeneration)",
                    code="integrity_error",
                )
        else:
            if fst.st_mode & 0o022:
                raise DeviceValidateError(
                    f"REFUSED: existing CFEngine public key {label} is group/world-writable (mode 0o{stat.S_IMODE(fst.st_mode):o}; "
                    "refusing identity regeneration)",
                    code="integrity_error",
                )
        if fst.st_size > 65536:
            raise DeviceValidateError(
                f"REFUSED: existing CFEngine host key {label} exceeds 65536 bytes (refusing identity regeneration)",
                code="integrity_error",
            )
        chunks: list[bytes] = []
        total = 0
        try:
            while True:
                chunk = os.read(ffd, 65536)
                if not chunk:
                    break
                total += len(chunk)
                if total > 65536:
                    raise DeviceValidateError(
                        f"REFUSED: existing CFEngine host key {label} exceeded 65536 bytes while reading",
                        code="integrity_error",
                    )
                chunks.append(chunk)
        except OSError as exc:
            raise DeviceValidateError(
                f"REFUSED: transient I/O error reading existing CFEngine host key {label} (retryable; refusing identity regeneration): {exc}",
                code="io_error",
            ) from exc
        return b"".join(chunks)
    finally:
        os.close(ffd)


def _stage_cfengine_runtime(
    run_dfd: int,
    outer: Path,
    *,
    command: Sequence[str],
    orig_workdirs: Sequence[Path],
    run_ns_dfd: int | None = None,
    staging_ns: Path | None = None,
    run_ns_dev: int | None = None,
    run_ns_mnt_id: int | None = None,
    on_scratch_ino: Any | None = None,
) -> dict[str, Path]:
    """Populate CFEngine workdir runtime subdirs (`state/`, `tmp/`, `ppkeys/`, `bin/cf-promises`) strictly relative to pinned `run_dfd` (R35 H4 + R34 H3 + R32 H7/M5 + R31 M2 + R30 H1)."""
    dflags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    for sub in ("state", "tmp", "ppkeys", "bin"):
        os.mkdir(sub, 0o700, dir_fd=run_dfd)
    is_cf_agent = bool(command) and Path(command[0]).name == "cf-agent"
    cf_bins = _find_trusted_cfengine_bins(command, orig_workdirs)
    bin_dfd = os.open("bin", dflags, dir_fd=run_dfd)
    try:
        for bname, target_real in cf_bins.items():
            os.symlink(os.fspath(target_real), bname, dir_fd=bin_dfd)
    finally:
        os.close(bin_dfd)
    if is_cf_agent and "cf-promises" not in cf_bins:
        raise DeviceValidateError(
            "REFUSED: cf-agent requires a trusted cf-promises binary in private workdir/bin for pre-validation",
            code="integrity_error",
        )

    # R32 M5 + R31 M2: Distinguish confirmed keyless workdir from incomplete, unsafe, or transiently unreadable existing keys!
    # NEVER silently regenerate a fresh CFEngine host identity when an existing key pair is unreadable or unsafe!
    ppkeys_dfd = os.open("ppkeys", dflags, dir_fd=run_dfd)
    try:
        copied_priv = False
        for wd in orig_workdirs:
            src_ppkeys = wd / "ppkeys"
            try:
                os.lstat(os.fspath(src_ppkeys))
            except FileNotFoundError:
                continue
            except OSError as exc:
                raise DeviceValidateError(
                    f"REFUSED: transient I/O error inspecting existing CFEngine ppkeys directory {src_ppkeys}: {exc}",
                    code="io_error",
                ) from exc
            pk_dfd = _open_dir_walk_fd(
                src_ppkeys,
                label="source ppkeys",
                require_owned=True,
                require_private=True,
                check_privileged_ancestors=True,
                allow_final_symlink=False,
            )
            try:
                priv_present = False
                pub_present = False
                try:
                    os.lstat("localhost.priv", dir_fd=pk_dfd)
                    priv_present = True
                except FileNotFoundError:
                    priv_present = False
                except OSError as exc:
                    raise DeviceValidateError(
                        f"REFUSED: transient I/O error inspecting existing CFEngine private key: {exc}",
                        code="io_error",
                    ) from exc
                try:
                    os.lstat("localhost.pub", dir_fd=pk_dfd)
                    pub_present = True
                except FileNotFoundError:
                    pub_present = False
                except OSError as exc:
                    raise DeviceValidateError(
                        f"REFUSED: transient I/O error inspecting existing CFEngine public key: {exc}",
                        code="io_error",
                    ) from exc
                if not priv_present and not pub_present:
                    # Confirmed deliberately keyless `ppkeys/` directory: cf-key initialization is permitted.
                    continue
                if priv_present != pub_present:
                    raise DeviceValidateError(
                        "REFUSED: incomplete CFEngine host key pair in source ppkeys/; refusing to silently regenerate identity",
                        code="integrity_error",
                    )
                priv_raw = _read_cfengine_host_key_at_dfd(
                    pk_dfd, "localhost.priv", require_private=True, label="ppkeys/localhost.priv"
                )
                pub_raw = _read_cfengine_host_key_at_dfd(
                    pk_dfd, "localhost.pub", require_private=False, label="ppkeys/localhost.pub"
                )
                _atomic_write_file_at_dfd(ppkeys_dfd, "localhost.priv", priv_raw, mode=0o600, label="ppkeys/localhost.priv")
                _atomic_write_file_at_dfd(ppkeys_dfd, "localhost.pub", pub_raw, mode=0o600, label="ppkeys/localhost.pub")
                copied_priv = True
                break
            finally:
                os.close(pk_dfd)

        needs_key_init = is_cf_agent or (
            "cf-key" in cf_bins and any(a in ("--workdir", "-w") or a.startswith("--workdir=") for a in command)
        )
        if not copied_priv and needs_key_init:
            cf_key_bin = cf_bins.get("cf-key")
            if cf_key_bin is None:
                if is_cf_agent:
                    raise DeviceValidateError(
                        "REFUSED: cf-agent requires existing trusted ppkeys or trusted cf-key to initialize private workdir",
                        code="integrity_error",
                    )
            else:
                # R36 H3 + M2 + R35 H4 + R34 H3 + R33 H5:
                # - Bind `cf-key` key output strictly to pinned `run_dfd` via `fchdir(run_dfd)` + `-f ppkeys/localhost`.
                # - Give `cf-key` an inode-stable private `CFENGINE_TEST_OVERRIDE_WORKDIR` for `GenericAgentDiscoverContext`
                #   so NEITHER `/var/cfengine` / `$HOME/.cfagent` NOR any replacement directory receives writes:
                #   * Linux: `/proc/<os.getpid()>/fd/<run_dfd>` (no scratch dir needed).
                #   * Darwin: `.cfkey-init` allocated INSIDE the already-registered `run_dfd` (so interrupted runs are
                #     automatically reclaimed by `_reclaim_abandoned_run_staging_dirs`!) exposed via kernel volfs
                #     `/.vol/<dev>/<ino>` (zero writes to any replacement of `.cfkey-init` or `outer`!).
                #   * Other OS / unavailable volfs: refuse before invoking `cf-key` or publishing outputs.
                key_env = dict(os.environ)
                scratch_name: str | None = None
                scratch_dfd: int | None = None
                scratch_ino: int | None = None
                run_dev = os.fstat(run_dfd).st_dev
                if sys.platform == "linux":
                    key_env["CFENGINE_TEST_OVERRIDE_WORKDIR"] = f"/proc/{os.getpid()}/fd/{run_dfd}"
                elif sys.platform == "darwin":
                    # R38 M3: Power-cut-safe preparation -> registration -> atomic publish sequence!
                    # Create an empty private `.cfkey-init-prep-<hex>` dir, durably persist its inode in
                    # `.tendcf-run-v2.json` BEFORE publishing `.cfkey-init`, then atomically rename into
                    # `.cfkey-init` and fsync `run_dfd` so no crash can strand an unrecorded `.cfkey-init`.
                    scratch_name = ".cfkey-init"
                    prep_name = f"{_CFKEY_SCRATCH_PREP_PREFIX}{secrets.token_hex(8)}"
                    scratch_published = False
                    try:
                        os.mkdir(prep_name, 0o700, dir_fd=run_dfd)
                    except OSError as exc:
                        raise DeviceValidateError(
                            f"REFUSED: cannot allocate private cf-key scratch prep dir inside registered run_dfd: {exc}",
                            code="io_error",
                        ) from exc
                    try:
                        scratch_dfd = os.open(prep_name, dflags, dir_fd=run_dfd)
                        scratch_st = os.fstat(scratch_dfd)
                        if (
                            not stat.S_ISDIR(scratch_st.st_mode)
                            or scratch_st.st_uid != os.geteuid()
                            or scratch_st.st_dev != run_dev
                        ):
                            raise DeviceValidateError(
                                "REFUSED: cf-key scratch prep dir changed identity before use",
                                code="integrity_error",
                            )
                        _assert_child_dir_same_mount(run_dfd, scratch_dfd, label=f"cf-key scratch dir {prep_name}")
                        os.fchmod(scratch_dfd, 0o700)
                        scratch_ino = scratch_st.st_ino
                        # Durably register `cfkey_scratch_ino` in `.tendcf-run-v2.json` BEFORE publishing `.cfkey-init`!
                        if on_scratch_ino is not None:
                            on_scratch_ino(scratch_ino)
                        # R39 M3: Atomic no-replace rename (`renameatx_np(..., RENAME_EXCL)`) refuses EEXIST without
                        # replacing an existing empty `.cfkey-init`, then verifies the published leaf inode!
                        try:
                            _darwin_renameat_noreplace(run_dfd, prep_name, run_dfd, scratch_name)
                        except FileExistsError as exc:
                            raise DeviceValidateError(
                                f"REFUSED: cf-key scratch dir {scratch_name!r} already exists; refusing to replace",
                                code="integrity_error",
                            ) from exc
                        except OSError as exc:
                            raise DeviceValidateError(
                                f"REFUSED: failed to publish private cf-key scratch dir {scratch_name!r}: {exc}",
                                code="io_error",
                            ) from exc
                        scratch_published = True
                        _fsync_dir_fd_strict(run_dfd, label=f"parent of {scratch_name}")
                        try:
                            pub_st = os.lstat(scratch_name, dir_fd=run_dfd)
                        except OSError as exc:
                            raise DeviceValidateError(
                                f"REFUSED: published cf-key scratch dir {scratch_name!r} vanished after publish: {exc}",
                                code="integrity_error",
                            ) from exc
                        if (
                            not stat.S_ISDIR(pub_st.st_mode)
                            or stat.S_ISLNK(pub_st.st_mode)
                            or pub_st.st_dev != run_dev
                            or pub_st.st_ino != scratch_ino
                        ):
                            raise DeviceValidateError(
                                "REFUSED: published cf-key scratch dir leaf does not match opened prep inode",
                                code="integrity_error",
                            )
                        # Only AFTER publishing `.cfkey-init` (so unpublished prep dirs stay strictly empty for `rmdir`
                        # reclamation!), pre-create CFEngine's standard empty workdir subdirectories via pinned `scratch_dfd`
                        # so real macOS `cf-key` does not invoke `mkdir("/.vol/<dev>")` (which XNU volfs rejects with EPERM).
                        for _cf_sub in (
                            "inputs",
                            "bin",
                            "outputs",
                            "modules",
                            "state",
                            "ppkeys",
                            "reports",
                            "plugins",
                            "log",
                            "lastseen",
                            "masterfiles",
                        ):
                            os.mkdir(_cf_sub, 0o700, dir_fd=scratch_dfd)
                        _out_dfd = os.open("outputs", dflags, dir_fd=scratch_dfd)
                        try:
                            os.mkdir("spooled_reports", 0o700, dir_fd=_out_dfd)
                        finally:
                            os.close(_out_dfd)
                        vol_scratch = Path(f"/.vol/{scratch_st.st_dev}/{scratch_ino}")
                        vol_ok = False
                        try:
                            vst = os.stat(os.fspath(vol_scratch))
                            vol_ok = (
                                stat.S_ISDIR(vst.st_mode)
                                and vst.st_dev == scratch_st.st_dev
                                and vst.st_ino == scratch_ino
                            )
                        except OSError:
                            vol_ok = False
                        if not vol_ok:
                            raise DeviceValidateError(
                                f"REFUSED: inode-stable Darwin volfs path unavailable for cf-key scratch dir {vol_scratch}",
                                code="integrity_error",
                            )
                        key_env["CFENGINE_TEST_OVERRIDE_WORKDIR"] = os.fspath(vol_scratch)
                    except BaseException:
                        if scratch_dfd is not None:
                            try:
                                os.close(scratch_dfd)
                            except OSError:
                                pass
                            scratch_dfd = None
                        if scratch_published and scratch_ino is not None:
                            removed_pub = _rmtree_at_dfd(
                                run_dfd,
                                scratch_name,
                                expected_dev=run_dev,
                                expected_mnt_id=run_ns_mnt_id,
                                expected_root_ino=scratch_ino,
                            )
                            if removed_pub and on_scratch_ino is not None:
                                try:
                                    on_scratch_ino(None)
                                except (OSError, DeviceValidateError):
                                    pass
                        else:
                            removed_prep = False
                            try:
                                pst = os.lstat(prep_name, dir_fd=run_dfd)
                                if (
                                    stat.S_ISDIR(pst.st_mode)
                                    and not stat.S_ISLNK(pst.st_mode)
                                    and pst.st_dev == run_dev
                                    and (scratch_ino is None or pst.st_ino == scratch_ino)
                                ):
                                    os.rmdir(prep_name, dir_fd=run_dfd)
                                    removed_prep = True
                            except FileNotFoundError:
                                removed_prep = True
                            except OSError:
                                removed_prep = False
                            if removed_prep and scratch_ino is not None and on_scratch_ino is not None:
                                try:
                                    on_scratch_ino(None)
                                except (OSError, DeviceValidateError):
                                    pass
                        raise
                else:
                    raise DeviceValidateError(
                        f"REFUSED: inode-stable cf-key initialization view unavailable on platform {sys.platform!r}",
                        code="integrity_error",
                    )
                try:
                    try:
                        res_key = subprocess.run(
                            [os.fspath(cf_key_bin), "-f", "ppkeys/localhost"],
                            env=key_env,
                            preexec_fn=lambda: os.fchdir(run_dfd),
                            stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL,
                            timeout=15.0,
                            close_fds=True,
                            check=False,
                        )
                    except (OSError, subprocess.TimeoutExpired) as exc:
                        if is_cf_agent:
                            raise DeviceValidateError(
                                f"REFUSED: cf-key failed while initializing private workdir ppkeys: {exc}",
                                code="integrity_error",
                            ) from exc
                    else:
                        priv_ok = False
                        pub_ok = False
                        try:
                            priv_ok = stat.S_ISREG(os.lstat("localhost.priv", dir_fd=ppkeys_dfd).st_mode)
                            pub_ok = stat.S_ISREG(os.lstat("localhost.pub", dir_fd=ppkeys_dfd).st_mode)
                        except OSError:
                            priv_ok = False
                            pub_ok = False
                        if is_cf_agent and (res_key.returncode != 0 or not priv_ok or not pub_ok):
                            raise DeviceValidateError(
                                "REFUSED: cf-key did not initialize private workdir ppkeys/localhost.{priv,pub}",
                                code="integrity_error",
                            )
                finally:
                    if scratch_dfd is not None:
                        try:
                            os.close(scratch_dfd)
                        except OSError:
                            pass
                    if scratch_name is not None and scratch_ino is not None:
                        removed_scratch = _rmtree_at_dfd(
                            run_dfd,
                            scratch_name,
                            expected_dev=run_dev,
                            expected_mnt_id=run_ns_mnt_id,
                            expected_root_ino=scratch_ino,
                        )
                        if removed_scratch and on_scratch_ino is not None:
                            on_scratch_ino(None)
    finally:
        os.close(ppkeys_dfd)
    return cf_bins


_CF_AGENT_BOOL_SHORT = frozenset({"d", "n", "I", "K", "v", "t", "E", "l", "p"})
_CF_AGENT_BOOL_LONG = frozenset(
    {
        "--debug",
        "--dry-run",
        "--inform",
        "--no-lock",
        "--verbose",
        "--timing-output",
        "--no-extensions",
        "--timestamp",
        "--profile",
        "--ignore-preferred-augments",
        "--no-augments",
    }
)
_CF_AGENT_VAL_SHORT = frozenset({"b", "D", "N", "g"})
_CF_AGENT_VAL_LONG = frozenset(
    {
        "--bundlesequence",
        "--define",
        "--negate",
        "--log-level",
        "--log-modules",
        "--simulate",
    }
)
_CF_AGENT_OPTVAL_LONG = frozenset({"--color", "--show-evaluated-classes", "--show-evaluated-vars"})


def _rewrite_run_command_args(
    command: Sequence[str],
    *,
    policy_symlink: Path | None,
    abs_pol: Path | None,
    run_policy_tree: Path,
    projection_out: Path | None,
    abs_proj: Path | None,
    run_projection_file: Path,
    run_workdir: Path,
    verified_policy_files: frozenset[str] = frozenset(),
) -> tuple[list[str], bool, bool, bool, bool]:
    """Validate & rewrite effective child input arguments onto private per-run paths (R32 H4/H5/H6 + R31 H4).

    Returns `(rewritten_cmd, pol_bound, proj_bound, conflicting_workdir, conflicting_policy)`.
    - For direct `cf-agent`: validates a CLOSED allowlist matching pinned `cf-agent/cf-agent.c` (`getopt_long`,
      including grouped short flags, value-less `-t`, value-taking `-g`, rejecting `--no-host-specific-data` and
      unknown options) and emits a canonical unambiguous child argv with explicit `--workdir` and contained
      manifest-verified `-f`.
    - For policy paths: requires normalized, contained relative paths present in `verified_policy_files` (rejecting
      `..`, `.`, empty segments, or paths outside the verified manifest) for both `policy_symlink` and `<wd>/inputs`.
    - For opaque wrappers: NEVER infers input binding from arbitrary `--option=<path>` or `--option <path>` flags,
      and rewrites any matching `--workdir` value to `run_workdir` so argv-over-env wrappers never read the shared workdir.
    """
    pol_prefixes: list[str] = []
    if abs_pol is not None:
        for p in (abs_pol, policy_symlink):
            if p is None:
                continue
            s = os.fspath(p).rstrip("/")
            if s and s not in pol_prefixes:
                pol_prefixes.append(s)
        pol_prefixes.sort(key=len, reverse=True)

    proj_exact: list[str] = []
    workdir_exact: list[str] = []
    if abs_proj is not None:
        for p in (abs_proj, projection_out):
            if p is None:
                continue
            s = os.fspath(p)
            if s and s not in proj_exact:
                proj_exact.append(s)
            if p.parent.name == "data" and p.parent.parent != p.parent:
                wd = os.fspath(p.parent.parent).rstrip("/")
                if wd and wd not in workdir_exact:
                    workdir_exact.append(wd)

    pol_target = os.fspath(run_policy_tree).rstrip("/")
    proj_target = os.fspath(run_projection_file)
    wd_target = os.fspath(run_workdir).rstrip("/")

    def _validate_manifest_rel(rel: str) -> str | None:
        if not rel or rel.startswith("/") or rel.endswith("/") or "\\" in rel or "\x00" in rel:
            return None
        segs = rel.split("/")
        if any(s in ("", ".", "..") for s in segs):
            return None
        if rel not in verified_policy_files:
            return None
        return rel

    def _match_pol_with_rel(val: str, *, allow_root_dir: bool) -> tuple[str, str | None] | None:
        if "\x00" in val:
            return None
        v_strip = val.rstrip("/")
        for pref in pol_prefixes:
            if v_strip == pref and val.count("/") == pref.count("/") + (1 if val.endswith("/") else 0):
                return (pol_target, None) if allow_root_dir else None
            if val.startswith(pref + "/"):
                rel = _validate_manifest_rel(val[len(pref) + 1 :])
                if rel is not None:
                    return f"{pol_target}/{rel}", rel
                return None
        for wd in workdir_exact:
            inp = f"{wd}/inputs"
            if v_strip == inp and val.count("/") == inp.count("/") + (1 if val.endswith("/") else 0):
                return (f"{wd_target}/inputs", None) if allow_root_dir else None
            if val.startswith(inp + "/"):
                rel = _validate_manifest_rel(val[len(inp) + 1 :])
                if rel is not None:
                    return f"{wd_target}/inputs/{rel}", rel
                return None
        return None

    def _match_pol(val: str, *, allow_root_dir: bool) -> str | None:
        res = _match_pol_with_rel(val, allow_root_dir=allow_root_dir)
        return res[0] if res is not None else None

    def _has_recognized_policy_prefix(val: str) -> bool:
        """True when `val` references a recognized policy root (`policy_symlink` or `<workdir>/inputs`), even if invalid/uncontained (R33 H4)."""
        v_strip = val.rstrip("/")
        for pref in pol_prefixes:
            if v_strip == pref or val.startswith(pref + "/"):
                return True
        for wd in workdir_exact:
            inp = f"{wd}/inputs"
            if v_strip == inp or val.startswith(inp + "/"):
                return True
        return False

    def _match_wd(val: str) -> str | None:
        v = val.rstrip("/")
        for wd in workdir_exact:
            if v == wd:
                return wd_target
        return None

    def _match_proj(val: str) -> str | None:
        for pe in proj_exact:
            if val == pe:
                return proj_target
        for wd in workdir_exact:
            if val == f"{wd}/data/host_specific.json":
                return proj_target
        return None

    is_cf_agent = bool(command) and Path(command[0]).name == "cf-agent"
    pol_bound = False
    proj_bound = False
    conflicting_workdir = False
    conflicting_policy = False

    if is_cf_agent:
        env_wd = os.environ.get("CFENGINE_TEST_OVERRIDE_WORKDIR", "").strip()
        if env_wd and _match_wd(env_wd) is None:
            conflicting_workdir = True
        norm_flags: list[str] = []
        opt_policy_rel: str | None = None
        opt_policy_path: str | None = None
        pos_policy_rel: str | None = None
        pos_policy_path: str | None = None
        positional_count = 0
        invalid_opt = False

        def _record_opt_policy(val: str | None) -> None:
            nonlocal opt_policy_rel, opt_policy_path, pol_bound, conflicting_policy
            matched = _match_pol_with_rel(val, allow_root_dir=False) if val is not None else None
            if matched is None:
                conflicting_policy = True
                return
            mp, rel = matched
            if opt_policy_rel is not None and opt_policy_rel != rel:
                conflicting_policy = True
                return
            opt_policy_rel = rel
            opt_policy_path = mp
            pol_bound = True

        def _record_pos_policy(val: str) -> None:
            nonlocal positional_count, pos_policy_rel, pos_policy_path, pol_bound, conflicting_policy
            positional_count += 1
            matched = _match_pol_with_rel(val, allow_root_dir=False)
            if matched is not None and positional_count == 1:
                pos_policy_path, pos_policy_rel = matched
                pol_bound = True
            else:
                conflicting_policy = True

        i = 1
        after_dd = False
        while i < len(command):
            arg = command[i]
            if after_dd:
                _record_pos_policy(arg)
                i += 1
                continue
            if arg == "--":
                after_dd = True
                i += 1
                continue
            if arg.startswith("--"):
                if "=" in arg:
                    opt, val = arg.split("=", 1)
                    if opt == "--workdir":
                        mw = _match_wd(val)
                        if mw is not None:
                            proj_bound = True
                        else:
                            conflicting_workdir = True
                    elif opt == "--file":
                        _record_opt_policy(val)
                    elif opt in _CF_AGENT_VAL_LONG or opt in _CF_AGENT_OPTVAL_LONG:
                        norm_flags.append(f"{opt}={val}")
                    else:
                        invalid_opt = True
                    i += 1
                    continue
                if arg == "--workdir":
                    if i + 1 < len(command) and _match_wd(command[i + 1]) is not None:
                        proj_bound = True
                        i += 2
                    else:
                        conflicting_workdir = True
                        i += 2 if i + 1 < len(command) else 1
                    continue
                if arg == "--file":
                    if i + 1 < len(command):
                        _record_opt_policy(command[i + 1])
                        i += 2
                    else:
                        conflicting_policy = True
                        i += 1
                    continue
                if arg in _CF_AGENT_BOOL_LONG or arg in _CF_AGENT_OPTVAL_LONG:
                    norm_flags.append(arg)
                    i += 1
                    continue
                if arg in _CF_AGENT_VAL_LONG:
                    if i + 1 < len(command):
                        norm_flags.extend([arg, command[i + 1]])
                        i += 2
                    else:
                        invalid_opt = True
                        i += 1
                    continue
                invalid_opt = True
                i += 1
                continue
            if arg.startswith("-") and len(arg) > 1:
                j = 1
                while j < len(arg):
                    ch = arg[j]
                    rem = arg[j + 1 :]
                    if ch in _CF_AGENT_BOOL_SHORT:
                        norm_flags.append(f"-{ch}")
                        j += 1
                        continue
                    if ch == "C":
                        if rem:
                            norm_flags.append(f"--color={rem}")
                        else:
                            norm_flags.append("--color=auto")
                        break
                    if ch == "w":
                        val = rem if rem else (command[i + 1] if i + 1 < len(command) else None)
                        if not rem and i + 1 < len(command):
                            i += 1
                        if val is not None and _match_wd(val) is not None:
                            proj_bound = True
                        else:
                            conflicting_workdir = True
                        break
                    if ch == "f":
                        val = rem if rem else (command[i + 1] if i + 1 < len(command) else None)
                        if not rem and i + 1 < len(command):
                            i += 1
                        _record_opt_policy(val)
                        break
                    if ch in _CF_AGENT_VAL_SHORT:
                        val = rem if rem else (command[i + 1] if i + 1 < len(command) else None)
                        if not rem and i + 1 < len(command):
                            i += 1
                        if val is None:
                            invalid_opt = True
                        else:
                            norm_flags.extend([f"-{ch}", val])
                        break
                    invalid_opt = True
                    break
                i += 1
                continue
            _record_pos_policy(arg)
            i += 1

        if invalid_opt:
            conflicting_workdir = True
        # R33 M1: Refuse contradictory policy selectors (`-f`/`--file` vs positional `FILE`, or distinct `-f` values).
        if opt_policy_rel is not None and pos_policy_rel is not None and opt_policy_rel != pos_policy_rel:
            conflicting_policy = True
        eff_policy_file = pos_policy_path if pos_policy_path is not None else opt_policy_path
        # R33 H3: Resolve cf-agent's implicit default `inputs/promises.cf` against the verified manifest;
        # require an explicit verified entry point if `promises.cf` is absent (preventing failsafe fallback)!
        if eff_policy_file is None and not conflicting_policy:
            if "promises.cf" in verified_policy_files:
                eff_policy_file = f"{pol_target}/promises.cf"
                pol_bound = True
            else:
                conflicting_policy = True
        canonical_cmd: list[str] = [command[0], "--workdir", wd_target, *norm_flags]
        if eff_policy_file is not None:
            canonical_cmd.extend(["-f", eff_policy_file])
        return canonical_cmd, pol_bound, proj_bound, conflicting_workdir, conflicting_policy

    # Opaque (non-cf-agent) wrapper: NEVER infer binding from arbitrary `--opt=<val>` or `--opt <val>` flags (R31 H4),
    # while STILL rewriting recognized valid policy/projection/workdir values inside option forms to the private verified
    # tree (preserving option spelling — R34 H2) and refusing ANY recognized policy reference that fails containment or
    # manifest validation or cannot be safely rewritten (R34 H2 + R33 H4 + R32 H6)!
    def _rewrite_wrapper_opt_val(val: str) -> tuple[str, bool]:
        """Return `(rewritten_val, ok)`; `ok=False` marks a rejected/unrewritable recognized policy reference."""
        if _has_recognized_policy_prefix(val):
            mp = _match_pol(val, allow_root_dir=True)
            if mp is not None:
                return mp, True
            return val, False
        mpr = _match_proj(val)
        if mpr is not None:
            return mpr, True
        mw = _match_wd(val)
        if mw is not None:
            return mw, True
        # Check for unrewritable compound option values containing a recognized policy root (e.g. comma/colon lists).
        for pref in pol_prefixes:
            if (pref + "/") in val or val.endswith(pref):
                return val, False
        for wd in workdir_exact:
            inp = f"{wd}/inputs"
            if (inp + "/") in val or val.endswith(inp):
                return val, False
        return val, True

    out: list[str] = []
    for idx, arg in enumerate(command):
        if idx == 0:
            out.append(arg)
            continue
        if arg == "--workdir":
            out.append(arg)
            continue
        if arg.startswith("--workdir="):
            val = arg.split("=", 1)[1]
            mw = _match_wd(val)
            if mw is None:
                conflicting_workdir = True
                out.append(arg)
            else:
                out.append(f"--workdir={mw}")
            continue
        prev = command[idx - 1] if idx > 0 else ""
        if prev == "--workdir":
            mw = _match_wd(arg)
            if mw is None:
                conflicting_workdir = True
                out.append(arg)
            else:
                out.append(mw)
            continue
        if arg.startswith("-"):
            if arg.startswith("--"):
                if "=" in arg:
                    opt, val = arg.split("=", 1)
                    new_val, ok = _rewrite_wrapper_opt_val(val)
                    if not ok:
                        conflicting_policy = True
                        out.append(arg)
                    else:
                        out.append(f"{opt}={new_val}")
                    continue
                out.append(arg)
                continue
            if len(arg) > 2:
                # R36 H2 + R35 H3: Recognize short-option boundaries BEFORE interpreting `=` inside the value
                # (so `-finputs/profile=blue.cf`, `-fmy=inputs/promises.cf`, `-Kfinputs/profile=blue.cf`, and
                # `-f=inputs/profile=blue.cf` are ALL rewritten cleanly, while ambiguous/invalid forms refuse)!
                valid_rewrites: list[tuple[int, str]] = []
                saw_rejected = False
                for k in range(2, len(arg)):
                    if k > 2 and not (arg[1:k].isascii() and arg[1:k].isalpha()):
                        break
                    candidates_k: list[tuple[str, str]] = [(arg[:k], arg[k:])]
                    if arg[k] == "=" and k + 1 < len(arg):
                        candidates_k.append((arg[: k + 1], arg[k + 1 :]))
                    for pref_tok, val in candidates_k:
                        if _has_recognized_policy_prefix(val):
                            mp = _match_pol(val, allow_root_dir=True)
                            if mp is not None:
                                valid_rewrites.append((k, f"{pref_tok}{mp}"))
                            else:
                                saw_rejected = True
                        else:
                            mpr = _match_proj(val)
                            if mpr is not None:
                                valid_rewrites.append((k, f"{pref_tok}{mpr}"))
                            else:
                                mw = _match_wd(val)
                                if mw is not None:
                                    valid_rewrites.append((k, f"{pref_tok}{mw}"))
                if len(valid_rewrites) == 1 and not saw_rejected:
                    out.append(valid_rewrites[0][1])
                    continue
                if len(valid_rewrites) > 1 or saw_rejected:
                    conflicting_policy = True
                    out.append(arg)
                    continue
                # Fallback check for unrewritable embedded recognized policy roots (e.g. comma-separated lists).
                _unused_val, ok = _rewrite_wrapper_opt_val(arg[2:])
                if not ok:
                    conflicting_policy = True
                elif "=" in arg:
                    _opt, val_eq = arg.split("=", 1)
                    _u2, ok2 = _rewrite_wrapper_opt_val(val_eq)
                    if not ok2:
                        conflicting_policy = True
                out.append(arg)
                continue
            out.append(arg)
            continue
        if prev.startswith("-"):
            # Skip script-code payloads ONLY for `-c` on shell/Python interpreters (`python3 -c "..."`, `sh -c "..."`),
            # while rewriting/validating path-like separate option values (`-f <path>`, `--file <path>`, `-c <path>`).
            cmd0_name = Path(command[0]).name if command else ""
            is_code_c = prev == "-c" and (
                cmd0_name.startswith("python") or cmd0_name in ("sh", "bash", "zsh", "dash", "ksh", "ash")
            )
            if not is_code_c:
                new_val, ok = _rewrite_wrapper_opt_val(arg)
                if not ok:
                    conflicting_policy = True
                    out.append(arg)
                else:
                    out.append(new_val)
                continue
            out.append(arg)
            continue
        mp = _match_pol(arg, allow_root_dir=True)
        if mp is not None:
            out.append(mp)
            pol_bound = True
            continue
        if _has_recognized_policy_prefix(arg):
            conflicting_policy = True
            out.append(arg)
            continue
        mpr = _match_proj(arg)
        if mpr is not None:
            out.append(mpr)
            proj_bound = True
            continue
        mw = _match_wd(arg)
        if mw is not None:
            out.append(mw)
            proj_bound = True
            continue
        out.append(arg)
    return out, pol_bound, proj_bound, conflicting_workdir, conflicting_policy


def _build_cf_promises_prevalidate_argv(cf_promises_bin: Path, canonical_cf_agent_cmd: Sequence[str]) -> list[str] | None:
    """Build `cf-promises` prevalidation argv matching pinned `libpromises/generic_agent.c:GenericAgentArePromisesValid` (R36 M1).

    - With explicit `-b` / `--bundlesequence`: `[cf-promises, FILE, -b, BUNDLESEQ]` (omits `-c`!).
    - Without explicit bundlesequence: `[cf-promises, -c, FILE]`.
    - Forwards `--ignore-preferred-augments` when present on the validated `cf-agent` command.
    """
    eff_file: str | None = None
    bundleseq: str | None = None
    ignore_pref_augments = False
    i = 1
    while i < len(canonical_cf_agent_cmd):
        tok = canonical_cf_agent_cmd[i]
        if tok == "-f" and i + 1 < len(canonical_cf_agent_cmd):
            eff_file = canonical_cf_agent_cmd[i + 1]
            i += 2
            continue
        if tok in ("-b", "--bundlesequence") and i + 1 < len(canonical_cf_agent_cmd):
            bundleseq = canonical_cf_agent_cmd[i + 1]
            i += 2
            continue
        if tok.startswith("--bundlesequence="):
            bundleseq = tok.split("=", 1)[1]
            i += 1
            continue
        if tok == "--ignore-preferred-augments":
            ignore_pref_augments = True
            i += 1
            continue
        i += 1
    if eff_file is None:
        return None
    if bundleseq is not None:
        argv = [os.fspath(cf_promises_bin), eff_file, "-b", bundleseq]
    else:
        argv = [os.fspath(cf_promises_bin), "-c", eff_file]
    if ignore_pref_augments:
        argv.append("--ignore-preferred-augments")
    return argv


class _PersistentChildReaper:
    """Process-wide persistent daemon reaper for detached Linux pin helpers and unconfirmed cancelled commands (R40 H1 + M2 + R39 H1 + M2).

    - `ensure_started()` starts ONE single daemon thread BEFORE any child command is released so teardown handoff
      (`accept(...)`) performs ZERO thread creation (cannot fail under thread limits at teardown).
    - Fork-safe: registers an `os.register_at_fork(after_in_child=...)` reset hook AND checks `_owner_pid != os.getpid()`
      before acquiring `_lock`, reinitializing lock, condition, thread handle, and queues in a forked child without
      ever touching an inherited (possibly locked) parent mutex or parent-owned child queues.
    - Holds strong references to unconfirmed `Popen` command handles until confirmed exit or definitive `ECHILD`,
      retaining entries across transient/inconclusive `OSError`s with bounded backoff (50 ms -> 500 ms).
    - Reaps every registered detached `pin_pid` via non-blocking `os.waitpid(pid, os.WNOHANG)` once confirmed exited
      or `ECHILD`.
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._cond = threading.Condition(self._lock)
        self._procs: list[subprocess.Popen[Any]] = []
        self._pids: list[int] = []
        self._thread: threading.Thread | None = None
        self._owner_pid: int = os.getpid()
        if hasattr(os, "register_at_fork"):
            os.register_at_fork(after_in_child=self._reset_after_fork)

    def _reset_after_fork(self) -> None:
        # R40 H1: NEVER touch or acquire the inherited (possibly locked!) parent mutex!
        self._lock = threading.Lock()
        self._cond = threading.Condition(self._lock)
        self._procs = []
        self._pids = []
        self._thread = None
        self._owner_pid = os.getpid()

    def _ensure_pid_fresh(self) -> None:
        if self._owner_pid != os.getpid():
            self._reset_after_fork()

    def ensure_started(self) -> None:
        self._ensure_pid_fresh()
        with self._lock:
            if self._thread is not None and self._thread.is_alive():
                return
            t = threading.Thread(target=self._run, name="tendcf-child-reaper", daemon=True)
            t.start()
            self._thread = t

    def accept(
        self,
        *,
        proc: subprocess.Popen[Any] | None = None,
        pin_pid: int | None = None,
    ) -> bool:
        self._ensure_pid_fresh()
        with self._lock:
            if proc is not None and proc.returncode is None:
                self._procs.append(proc)
            if pin_pid is not None:
                self._pids.append(pin_pid)
            live = self._thread is not None and self._thread.is_alive()
            self._cond.notify_all()
            return live

    def _run(self) -> None:
        backoff_s = 0.05
        while True:
            with self._lock:
                while not self._procs and not self._pids:
                    backoff_s = 0.05
                    self._cond.wait()
                procs_snap = list(self._procs)
                pids_snap = list(self._pids)
            reaped_procs: list[subprocess.Popen[Any]] = []
            reaped_pids: list[int] = []
            inconclusive = False
            for p in procs_snap:
                try:
                    if p.poll() is not None:
                        reaped_procs.append(p)
                except ChildProcessError:
                    reaped_procs.append(p)
                except OSError as exc:
                    if exc.errno == errno.ECHILD:
                        reaped_procs.append(p)
                    else:
                        inconclusive = True
            for pid in pids_snap:
                try:
                    wpid, _ = os.waitpid(pid, os.WNOHANG)
                    if wpid == pid:
                        reaped_pids.append(pid)
                except ChildProcessError:
                    reaped_pids.append(pid)
                except OSError as exc:
                    if exc.errno == errno.ECHILD:
                        reaped_pids.append(pid)
                    else:
                        inconclusive = True
            with self._lock:
                for p in reaped_procs:
                    if p in self._procs:
                        self._procs.remove(p)
                for pid in reaped_pids:
                    if pid in self._pids:
                        self._pids.remove(pid)
                if reaped_procs or reaped_pids or not inconclusive:
                    backoff_s = 0.05
                else:
                    backoff_s = min(backoff_s * 2.0, 0.5)
                if self._procs or self._pids:
                    self._cond.wait(timeout=backoff_s)


_CHILD_REAPER = _PersistentChildReaper()


def _spawn_pin_reaper(pin_pid: int) -> bool:
    """Backwards-compatible wrapper accepting a detached `pin_pid` into the persistent `_CHILD_REAPER` (R39 M2)."""
    return _CHILD_REAPER.accept(pin_pid=pin_pid)


def _reap_pid_sync(pid: int) -> bool:
    """Synchronously wait for `pid`; return True ONLY on confirmed exit status or definitive `ECHILD`, False on inconclusive OSError (R41 M2)."""
    while True:
        try:
            wpid, _ = os.waitpid(pid, 0)
            return wpid == pid
        except InterruptedError:
            continue
        except ChildProcessError:
            return True
        except OSError as exc:
            if exc.errno == errno.ECHILD:
                return True
            return False


def run_converge(
    state_dir: Path,
    *,
    projection_out: Path,
    command: Sequence[str],
    policy_symlink: Path | None = None,
    verified_policy_env_contract: bool = False,
    rollback_anchor: Any | None = None,
    rollback_anchor_path: Path | None = None,
    allow_same_fs_anchor: bool = False,
    timeout_seconds: float = 300.0,
) -> tuple[int, dict[str, Any]]:
    """Non-blocking `flock` convergence wrapper (`tendcf-validate-proposal-2026-11-03.md` §1).

    Verified-input, pin-helper reaping, and surviving-worker ownership contract (R37 H1-H2/M1-M4 + R36 H1-H3/M1-M3):
    - Every launch MUST bind the private verified projection/workdir via an inode-stable directory view (Linux
      `/proc/<pin_pid>/fd/3`; Darwin `/.vol/<dev>/<ino>`) BEFORE durable outputs are published.
    - Linux pin-helper reaping contract (R40 M1 + R39 M2 + R37 M4):
      1. Normal runs (child pgroup dead at return): `run_converge` sends `DONE` and synchronously reaps `pin_pid`
         via `os.waitpid(pin_pid, 0)` before returning.
      2. Long-lived in-process API callers with a surviving child pgroup: `run_converge` hands `pin_pid` to the
         persistent fork-safe `_CHILD_REAPER` (secured before launch) and reports `pin_helper_pid`,
         `pin_helper_reaper_assigned: True`, and `pin_helper_reaper_owner: "tendcf_reaper"`. If in-process reaper
         admission fails at teardown, the worker's input pin is STILL preserved and the report explicitly sets
         `pin_helper_reaper_assigned: False` and `pin_helper_reaper_owner: "caller"`, indicating that an embedded
         caller owns reaping `pin_helper_pid` (`os.waitpid(report["pin_helper_pid"], ...)`) after the worker exits.
      3. Short-lived CLI (`tendcf-validate run`) exiting while a surviving worker pgroup (or pending cleanup) remains:
         the CLI boundary preserves `pin_helper_reaper_assigned` (or `details.reaper_assigned`) to record whether
         in-process admission succeeded, and sets `pin_helper_reaper_owner` (or `details.reaper_owner`) to
         `"adopting_supervisor"` because the CLI's daemon thread exits with the CLI and the hosting
         supervisor/subreaper or PID 1 (`systemd`/`init`) owns reaping adopted descendants once they exit (the pin
         helper exits cleanly with status 0 on `ESRCH`).
    - Staging pins `run_ns_dfd -> run_dfd`, persists expected `.cfkey-init` scratch inode in `.tendcf-run-v2.json`
      when allocated, and removes only on definitive `ESRCH` via pinned `run_ns_dfd` + inode + mount-boundary checks.
    """
    if not command:
        raise DeviceValidateError("REFUSED: run requires a child command after '--'", code="usage_error", exit_code=EXIT_USAGE)
    if timeout_seconds <= 0:
        raise DeviceValidateError("REFUSED: --timeout must be > 0", code="usage_error", exit_code=EXIT_USAGE)

    abs_state = _resolve_state_dir(state_dir, must_exist=True)
    abs_proj = _resolve_output_abs_path(projection_out, label="projection_out")
    assert abs_proj is not None
    abs_pol = _resolve_output_abs_path(policy_symlink, label="policy_symlink")
    with _acquire_state_lock(abs_state, nonblocking=True) as locked:
        if not locked:
            return EXIT_OK, {"status": "locked_skip", "reason": "state lock held by another run or apply"}
        # R29 H4 + R27 H3: Serialize publishers of shared outputs for the direct wrapper/child lifetime
        # (NEVER passing output-lock fds into the child, so long-lived descendants cannot pin locks!).
        with _acquire_output_locks((abs_proj, abs_pol), nonblocking=True) as out_locked:
          if not out_locked:
              return EXIT_OK, {"status": "locked_skip", "reason": "output lock held by another convergence run or apply"}
          # R32 H7 + R31 H6: Pin `run_state_dfd`, `run_ns_dfd`, AND `run_dfd` across staging, launch, and teardown!
          run_state_dfd, run_state_st = _open_state_dir_matching_lock(abs_state)
          run_ns_path: Path | None = None
          run_ns_dfd: int | None = None
          run_ns_st: os.stat_result | None = None
          run_ns_dev: int | None = None
          run_ns_mnt_id: int | None = None
          run_dfd: int | None = None
          run_dir_name: str | None = None
          run_dir_ino: int | None = None
          run_policy_outer: Path | None = None
          run_lock_fd: int | None = None
          run_cfkey_scratch_ino: int | None = None
          preserved_ambiguous_staging: list[dict[str, Any]] = []
          proc: subprocess.Popen[Any] | None = None
          pin_pid: int | None = None
          pin_ctrl_w: int | None = None
          pin_ack_r: int | None = None
          launch_cancel_attempted = False
          command_started = False
          outgoing_exc: BaseException | None = None
          unconfirmed_cancel_details: dict[str, Any] | None = None
          unconfirmed_cancel_exc: DeviceValidateError | None = None
          unconfirmed_cancel_base_msg: str | None = None
          handed_off_pin_pid: int | None = None
          pin_helper_reaper_assigned = False
          staging_retained = False
          darwin_root_canonical_workdir = False
          try:
            cfg = _load_device_config(abs_state)
            hwm_path = abs_state / "hwm.json"
            if not os.path.lexists(os.fspath(hwm_path)):
                raise DeviceValidateError("REFUSED: missing durable hwm.json", code="integrity_error")
            hwm_raw = _read_owned_state_file(abs_state, ("hwm.json",), max_bytes=65536, label="hwm.json")
            try:
                hwm = _TUF.HighWaterMarkState.from_bytes(hwm_raw)
            except _TUF.TufReleaseError as exc:
                raise DeviceValidateError(str(exc), code="integrity_error") from exc

            current = verify_current_generation(abs_state, config=cfg, hwm=hwm, require_hwm_match=True)
            if current is None:
                raise DeviceValidateError("REFUSED: no active verified generation in state_dir/current", code="integrity_error")
            gen_name, meta, goal_doc, _goal_bytes, projection_bytes = current

            # Read & SHA-256 verify `policy-tree.tar` into memory strictly through pinned `run_state_dfd`
            # (zero disk staging before contention/authority gates pass — R26 M1!).
            gen_dfd_run = _open_owned_subdir_at(
                run_state_dfd, "gen", label="gen", require_private=False, create_if_missing=False
            )
            try:
                ver_dfd_run = _open_owned_subdir_at(
                    gen_dfd_run, gen_name, label=f"gen/{gen_name}", require_private=False, create_if_missing=False
                )
                try:
                    tar_bytes_run = _AE._read_regular_file_at(
                        ver_dfd_run,
                        "policy-tree.tar",
                        max_bytes=MAX_POLICY_TAR_TOTAL_BYTES,
                        label="policy-tree.tar",
                        require_owned=True,
                        require_private=False,
                    )
                except (OSError, _AE.EnforcementError) as exc:
                    raise DeviceValidateError(
                        f"REFUSED: cannot read verified policy-tree.tar on pinned state_dir: {exc}",
                        code="integrity_error",
                    ) from exc
                finally:
                    os.close(ver_dfd_run)
            finally:
                os.close(gen_dfd_run)
            if not hmac.compare_digest(_TUF.sha256_hex(tar_bytes_run), meta.policy_tar_sha256):
                raise DeviceValidateError(
                    "REFUSED: policy-tree.tar digest on pinned state_dir disagrees with verified generation metadata",
                    code="integrity_error",
                )
            # R32 H5: Exact verified policy file manifest for containment & membership checks!
            verified_policy_files = frozenset(
                rel for rel, (is_dir, _m, _d) in _parse_and_validate_policy_tar_bytes(tar_bytes_run).items() if not is_dir
            )

            # Step 9 "approved equals applied" gate (R8 H3: classify ONE single validated witness snapshot!).
            witness_state = _inspect_independent_witness_state(
                abs_state,
                cfg,
                rollback_anchor=rollback_anchor,
                rollback_anchor_path=rollback_anchor_path,
                allow_same_fs_anchor=allow_same_fs_anchor,
            )
            prov_pending = (witness_state == "pending")
            indep_enrolled = (witness_state == "enrolled")
            consent_enrolled = (_verify_consent_enrolled_marker(abs_state, cfg) is not None) or indep_enrolled
            approval_present = _is_approval_store_present(abs_state)
            if prov_pending and not approval_present:
                raise DeviceValidateError(
                    "REFUSED: Step 9 first provisioning is authorized (`provisioning_pending`) but not yet completed; "
                    "run `propose` or `enroll-nonce` to complete provisioning before running cf-agent",
                    code="approval_provisioning_incomplete",
                )
            if _goal_requires_local_consent(goal_doc) and not consent_enrolled and not approval_present:
                raise DeviceValidateError(
                    "REFUSED: consented active generation requires a valid Step 9 approval store before running cf-agent",
                    code="consent_required",
                )
            store_for_launch: Any | None = None
            if approval_present or consent_enrolled:
                try:
                    store_for_launch = _open_approval_store(
                        abs_state,
                        cfg,
                        create_if_missing=False,
                        rollback_anchor=rollback_anchor,
                        rollback_anchor_path=rollback_anchor_path,
                        allow_same_fs_anchor=allow_same_fs_anchor,
                        nonblocking=True,
                    )
                except DeviceValidateError as exc:
                    if exc.code in ("store_lock_busy", "anchor_lock_timeout"):
                        return EXIT_OK, {
                            "status": "locked_skip",
                            "reason": f"approval store or rollback anchor lock held by another operation ({exc.code})",
                        }
                    raise

            fwd_sigs = (signal.SIGINT, signal.SIGTERM, signal.SIGHUP, signal.SIGQUIT)
            received_signal: list[int] = []
            early_signals: list[int] = []
            child_pgid_box: list[int | None] = [None]

            def _forward_sig(signum: int, _frame: Any) -> None:
                pg = child_pgid_box[0]
                if pg is not None:
                    received_signal.append(signum)
                    try:
                        os.killpg(pg, signum)
                    except OSError:
                        pass
                else:
                    early_signals.append(signum)

            prev_handlers: dict[int, Any] = {}
            timed_out = False

            def _install_fwd_handlers() -> None:
                for sig in fwd_sigs:
                    prev_handlers[sig] = signal.getsignal(sig)
                    signal.signal(sig, _forward_sig)

            def _assert_run_mount_unchanged() -> None:
                try:
                    live_st = os.stat(os.fspath(abs_state))
                except OSError as exc:
                    raise DeviceValidateError(
                        f"REFUSED: state_dir unavailable before launch: {exc}",
                        code="anchor_authority_mismatch",
                    ) from exc
                if live_st.st_dev != run_state_st.st_dev or live_st.st_ino != run_state_st.st_ino:
                    raise DeviceValidateError(
                        "REFUSED: local refusal only: state_dir volume changed before launch; shared anchor was not voided",
                        code="anchor_authority_mismatch",
                    )

            def _assert_run_staging_identity_unchanged() -> None:
                # R32 H7: Verify pinned staging namespace AND run directory pathname still resolve to our exact
                # created `(dev, ino)` BEFORE launching the child into `run_policy_outer`!
                if run_ns_path is None or run_ns_dfd is None or run_ns_st is None or run_dir_name is None or run_dir_ino is None or run_policy_outer is None:
                    raise DeviceValidateError("REFUSED: run staging identity unavailable before launch", code="integrity_error")
                try:
                    live_ns_st = os.stat(os.fspath(run_ns_path))
                    live_leaf_at_ns = os.lstat(run_dir_name, dir_fd=run_ns_dfd)
                    live_outer_st = os.stat(os.fspath(run_policy_outer))
                except OSError as exc:
                    raise DeviceValidateError(
                        f"REFUSED: run staging namespace or directory unavailable before launch: {exc}",
                        code="integrity_error",
                    ) from exc
                if (
                    live_ns_st.st_dev != run_ns_st.st_dev
                    or live_ns_st.st_ino != run_ns_st.st_ino
                    or live_leaf_at_ns.st_dev != run_ns_dev
                    or live_leaf_at_ns.st_ino != run_dir_ino
                    or live_outer_st.st_dev != run_ns_dev
                    or live_outer_st.st_ino != run_dir_ino
                ):
                    raise DeviceValidateError(
                        "REFUSED: run staging namespace or run directory identity changed before launch",
                        code="integrity_error",
                    )

            def _write_run_meta_at_dfd(
                r_dfd: int,
                *,
                state: str,
                child_pgid: int | None,
                cfkey_scratch_ino: int | None = None,
            ) -> None:
                doc: dict[str, Any] = {
                    "schema_version": 2,
                    "kind": _RUN_STAGING_META_KIND,
                    "state": state,
                    "wrapper_pid": os.getpid(),
                    "child_pgid": child_pgid,
                    "boot_epoch": _get_device_boot_epoch_optional(),
                }
                eff_sino = cfkey_scratch_ino if cfkey_scratch_ino is not None else run_cfkey_scratch_ino
                if eff_sino is not None:
                    doc["cfkey_scratch_ino"] = eff_sino
                meta_bytes = json.dumps(doc, sort_keys=True).encode("utf-8")
                _atomic_write_file_at_dfd(r_dfd, _RUN_STAGING_META_NAME, meta_bytes, mode=0o600, label=_RUN_STAGING_META_NAME)

            def _stage_private_inputs() -> tuple[Path, Path, Path, dict[str, Path]]:
                nonlocal run_ns_path, run_ns_dfd, run_ns_st, run_ns_dev, run_ns_mnt_id, run_dfd, run_dir_name, run_dir_ino, run_policy_outer, run_lock_fd, run_cfkey_scratch_ino, preserved_ambiguous_staging
                tmp_root = _pick_private_run_temp_root(abs_state, abs_proj=abs_proj, abs_pol=abs_pol)
                # R32 H7 + R31 H6: Pin dedicated versioned namespace fd AND created `run_dfd` across ALL staging!
                staging_ns = _ensure_versioned_run_staging_ns(tmp_root)
                preserved_ambiguous_staging = _reclaim_abandoned_run_staging_dirs(staging_ns)
                run_ns_path = staging_ns
                run_ns_dfd = _open_dir_walk_fd(
                    staging_ns,
                    label="versioned run staging namespace",
                    require_owned=True,
                    require_private=True,
                    check_privileged_ancestors=True,
                    allow_final_symlink=False,
                )
                run_ns_st = os.fstat(run_ns_dfd)
                run_ns_dev = run_ns_st.st_dev
                run_ns_mnt_id = _read_linux_fd_mount_id(run_ns_dfd)
                dflags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
                created_name: str | None = None
                for _attempt in range(16):
                    cand_name = f"run-{os.getpid()}-{secrets.token_hex(8)}"
                    try:
                        os.mkdir(cand_name, 0o700, dir_fd=run_ns_dfd)
                        created_name = cand_name
                        break
                    except FileExistsError:
                        continue
                if created_name is None:
                    raise DeviceValidateError("REFUSED: cannot allocate unique run staging directory", code="io_error")
                run_dfd = os.open(created_name, dflags, dir_fd=run_ns_dfd)
                run_st = os.fstat(run_dfd)
                if not stat.S_ISDIR(run_st.st_mode) or run_st.st_uid != os.geteuid() or run_st.st_dev != run_ns_dev:
                    raise DeviceValidateError("REFUSED: created run staging dir changed identity", code="integrity_error")
                _assert_child_dir_same_mount(run_ns_dfd, run_dfd, label=f"run staging dir {created_name}")
                os.fchmod(run_dfd, 0o700)
                run_dir_name = created_name
                run_dir_ino = run_st.st_ino
                outer = staging_ns / created_name
                run_policy_outer = outer
                lflags = os.O_CREAT | os.O_EXCL | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
                lfd = os.open(".run.lock", lflags, 0o600, dir_fd=run_dfd)
                run_lock_fd = lfd
                fcntl.flock(lfd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                # R32 H7 + R30 H5: Durably mark `state="launching"` strictly via pinned `run_dfd` BEFORE launch!
                _write_run_meta_at_dfd(run_dfd, state="launching", child_pgid=None)
                inner = outer / "policy"
                extract_verified_policy_tar_bytes(tar_bytes_run, inner, parent_dfd=run_dfd, subdir_name="policy")
                verify_extracted_policy_tree(inner, tar_bytes_run, parent_dfd=run_dfd, subdir_name="policy")
                # R32 H7 + R31 M2 + R30 H1: Populate complete CFEngine-compatible private workdir strictly relative to `run_dfd`!
                os.symlink("policy", "inputs", dir_fd=run_dfd)
                os.mkdir("data", 0o700, dir_fd=run_dfd)
                data_dfd = os.open("data", dflags, dir_fd=run_dfd)
                try:
                    _atomic_write_file_at_dfd(data_dfd, "host_specific.json", projection_bytes, mode=0o600, label="host_specific.json")
                finally:
                    os.close(data_dfd)
                run_proj_file = outer / "data" / "host_specific.json"
                orig_workdirs: list[Path] = []
                if abs_proj is not None and abs_proj.parent.name == "data" and abs_proj.parent.parent != abs_proj.parent:
                    orig_workdirs.append(abs_proj.parent.parent)
                def _update_scratch_ino(ino: int | None) -> None:
                    nonlocal run_cfkey_scratch_ino
                    run_cfkey_scratch_ino = ino
                    assert run_dfd is not None
                    _write_run_meta_at_dfd(run_dfd, state="launching", child_pgid=None, cfkey_scratch_ino=ino)

                cf_bins = _stage_cfengine_runtime(
                    run_dfd,
                    outer,
                    command=command,
                    orig_workdirs=orig_workdirs,
                    run_ns_dfd=run_ns_dfd,
                    staging_ns=staging_ns,
                    run_ns_dev=run_ns_dev,
                    run_ns_mnt_id=run_ns_mnt_id,
                    on_scratch_ino=_update_scratch_ino,
                )
                # Ensure outer 0700 privacy barrier was never widened during extraction (R26 M1).
                if stat.S_IMODE(os.fstat(run_dfd).st_mode) != 0o700:
                    os.fchmod(run_dfd, 0o700)
                return outer, inner, run_proj_file, cf_bins

            def _publish_durable_outputs_and_launch() -> None:
                nonlocal proc, pin_pid, pin_ctrl_w, pin_ack_r, launch_cancel_attempted, command_started, unconfirmed_cancel_details, unconfirmed_cancel_exc, unconfirmed_cancel_base_msg, darwin_root_canonical_workdir
                is_cf_agent = bool(command) and Path(command[0]).name == "cf-agent"
                # R32 H4/H5/H6 + R31 H4 + R30 H2: Verify effective input binding BEFORE staging or launching!
                _, pol_argv_bound, proj_argv_bound, conflict_wd, conflict_pol = _rewrite_run_command_args(
                    command,
                    policy_symlink=policy_symlink,
                    abs_pol=abs_pol,
                    run_policy_tree=Path("/"),
                    projection_out=projection_out,
                    abs_proj=abs_proj,
                    run_projection_file=Path("/"),
                    run_workdir=Path("/"),
                    verified_policy_files=verified_policy_files,
                )
                if conflict_wd:
                    raise DeviceValidateError(
                        "REFUSED: child command or environment specifies an unsupported option or conflicting workdir override",
                        code="unverified_policy_consumer",
                    )
                if conflict_pol:
                    raise DeviceValidateError(
                        "REFUSED: child command specifies an unverified, uncontained, missing-default, or conflicting policy reference",
                        code="unverified_policy_consumer",
                    )
                if is_cf_agent:
                    if not (proj_argv_bound or bool(verified_policy_env_contract)):
                        raise DeviceValidateError(
                            "REFUSED: cf-agent launch requires --workdir <workdir> (or explicit --verified-policy-env to use CFENGINE_TEST_OVERRIDE_WORKDIR)",
                            code="unverified_policy_consumer",
                        )
                    if abs_pol is not None and not pol_argv_bound:
                        raise DeviceValidateError(
                            "REFUSED: cf-agent with --policy-symlink must bind effective -f/--file/FILE to a verified file in the policy manifest",
                            code="unverified_policy_consumer",
                        )
                else:
                    projection_bound = proj_argv_bound or bool(verified_policy_env_contract)
                    if not projection_bound:
                        raise DeviceValidateError(
                            "REFUSED: `run` requires binding the verified projection/workdir to private verified inputs "
                            "(pass --projection-out or its CFEngine workdir as a positional argument, or opt in explicitly via --verified-policy-env)",
                            code="unverified_policy_consumer",
                        )
                    if abs_pol is not None:
                        policy_bound = pol_argv_bound or bool(verified_policy_env_contract)
                        if not policy_bound:
                            raise DeviceValidateError(
                                "REFUSED: --policy-symlink supplied to `run` without binding policy to private verified inputs "
                                "(pass a contained policy_symlink path as a positional argument, or opt in explicitly via --verified-policy-env)",
                                code="unverified_policy_consumer",
                            )
                run_workdir, run_policy_tree, run_proj_file, cf_bins = _stage_private_inputs()
                _assert_run_mount_unchanged()
                _assert_run_staging_identity_unchanged()
                # R35 H1 + H2 + M1 + R34 M3: Establish and verify an inode-stable directory view usable by the actual
                # consumer BEFORE publishing durable outputs (`abs_proj`/`abs_pol`)! Never silently fall back to the
                # ordinary replaceable staging pathname!
                assert run_dfd is not None and run_ns_dev is not None and run_dir_ino is not None
                _pinned_run_dfd = run_dfd
                if sys.platform == "linux":
                    # R39 H1 + M2: Secure the single persistent process-wide reaper BEFORE launching the pin helper
                    # or releasing the command, so teardown handoff performs ZERO thread creation!
                    try:
                        _CHILD_REAPER.ensure_started()
                    except (RuntimeError, OSError) as exc:
                        raise DeviceValidateError(
                            f"REFUSED: failed to start persistent child reaper before launch: {exc}",
                            code="io_error",
                        ) from exc
                    # R39 M4 + M5 + R38 M1 + M2 + R37 M1 + M2 + R36 H1 + M3: Spawn direct-child pin helper via `os.posix_spawn`
                    # (DUP2 to slots 3/4/5, closing ALL unrelated inheritable descriptors >= 6 in spawn `file_actions`
                    # and inside the helper via procfs scan -> kernel `close_range(6, UINT_MAX, 0)` -> fail-closed
                    # readiness refusal; poll `pin_ack_r` via `_poll_fd_readable` without FD_SETSIZE limits!).
                    _pin_helper_script = _build_linux_pin_helper_script(_LINUX_PIN_PROC_FD_DIR)
                    pin_owned_fds: list[int] = []
                    try:
                        try:
                            ctrl_r, ctrl_w = os.pipe()
                            pin_owned_fds.extend((ctrl_r, ctrl_w))
                            ack_r, ack_w = os.pipe()
                            pin_owned_fds.extend((ack_r, ack_w))
                            src_dfd = fcntl.fcntl(_pinned_run_dfd, fcntl.F_DUPFD_CLOEXEC, 10)
                            pin_owned_fds.append(src_dfd)
                            src_ctrl_r = fcntl.fcntl(ctrl_r, fcntl.F_DUPFD_CLOEXEC, 11)
                            pin_owned_fds.append(src_ctrl_r)
                            src_ack_w = fcntl.fcntl(ack_w, fcntl.F_DUPFD_CLOEXEC, 12)
                            pin_owned_fds.append(src_ack_w)
                        except OSError as exc:
                            raise DeviceValidateError(
                                f"REFUSED: failed to allocate descriptors for Linux verified-workdir pin helper: {exc}",
                                code="io_error",
                            ) from exc
                        # Transfer parent ends to outer `finally` ownership immediately; close child-only ends right away.
                        pin_ctrl_w = ctrl_w
                        pin_owned_fds.remove(ctrl_w)
                        pin_ack_r = ack_r
                        pin_owned_fds.remove(ack_r)
                        for _ce in (ctrl_r, ack_w):
                            pin_owned_fds.remove(_ce)
                            os.close(_ce)
                        spawn_actions: list[Any] = [
                            (os.POSIX_SPAWN_OPEN, 0, "/dev/null", os.O_RDONLY, 0),
                            (os.POSIX_SPAWN_OPEN, 1, "/dev/null", os.O_WRONLY, 0),
                            (os.POSIX_SPAWN_OPEN, 2, "/dev/null", os.O_WRONLY, 0),
                            (os.POSIX_SPAWN_DUP2, src_dfd, 3),
                            (os.POSIX_SPAWN_DUP2, src_ctrl_r, 4),
                            (os.POSIX_SPAWN_DUP2, src_ack_w, 5),
                        ]
                        # R37 M1: Explicitly close every unrelated inheritable fd >= 6 in `posix_spawn` file_actions!
                        try:
                            for _fd_name in os.listdir(_LINUX_PIN_PROC_FD_DIR):
                                if not _fd_name.isdigit():
                                    continue
                                _ofd = int(_fd_name)
                                if _ofd < 6 or _ofd in (src_dfd, src_ctrl_r, src_ack_w):
                                    continue
                                try:
                                    if os.get_inheritable(_ofd):
                                        spawn_actions.append((os.POSIX_SPAWN_CLOSE, _ofd))
                                except OSError:
                                    pass
                        except OSError:
                            pass
                        try:
                            pin_pid = os.posix_spawn(
                                sys.executable,
                                [sys.executable, "-I", "-S", "-c", _pin_helper_script],
                                os.environ,
                                file_actions=spawn_actions,
                            )
                        except OSError as exc:
                            raise DeviceValidateError(
                                f"REFUSED: failed to start Linux verified-workdir pin helper: {exc}",
                                code="io_error",
                            ) from exc
                    finally:
                        for _tfd in pin_owned_fds:
                            try:
                                os.close(_tfd)
                            except OSError:
                                pass
                    ready_raw = b""
                    ready_deadline = time.monotonic() + 5.0
                    try:
                        while len(ready_raw) < 32:
                            rem_r = ready_deadline - time.monotonic()
                            if rem_r <= 0:
                                break
                            if not _poll_fd_readable(pin_ack_r, rem_r):
                                break
                            ch = os.read(pin_ack_r, 32 - len(ready_raw))
                            if not ch:
                                break
                            ready_raw += ch
                            if b"\n" in ready_raw:
                                break
                    except (OSError, ValueError):
                        ready_raw = b""
                    if ready_raw.strip() != b"READY":
                        raise DeviceValidateError(
                            "REFUSED: Linux verified-workdir pin helper failed startup readiness handshake",
                            code="integrity_error",
                        )
                    pin_cand = Path(f"/proc/{pin_pid}/fd/3")
                    try:
                        pin_st = os.stat(os.fspath(pin_cand))
                    except OSError as exc:
                        raise DeviceValidateError(
                            f"REFUSED: pinned workdir descriptor unavailable at {pin_cand}: {exc}",
                            code="integrity_error",
                        ) from exc
                    if not stat.S_ISDIR(pin_st.st_mode) or pin_st.st_dev != run_ns_dev or pin_st.st_ino != run_dir_ino:
                        raise DeviceValidateError(
                            f"REFUSED: pinned workdir descriptor identity mismatch at {pin_cand}",
                            code="integrity_error",
                        )
                    child_wd_view = pin_cand
                    child_pol_view = pin_cand / "policy"
                    child_proj_view = pin_cand / "data" / "host_specific.json"
                elif sys.platform == "darwin":
                    vol_cand = Path(f"/.vol/{run_ns_dev}/{run_dir_ino}")
                    vol_ok = False
                    try:
                        vol_st = os.stat(os.fspath(vol_cand))
                        vol_ok = (
                            stat.S_ISDIR(vol_st.st_mode)
                            and vol_st.st_dev == run_ns_dev
                            and vol_st.st_ino == run_dir_ino
                        )
                    except OSError:
                        vol_ok = False
                    if not vol_ok:
                        raise DeviceValidateError(
                            f"REFUSED: inode-stable Darwin volfs directory view unavailable at {vol_cand}",
                            code="integrity_error",
                        )
                    child_wd_view = vol_cand
                    child_pol_view = vol_cand / "policy"
                    child_proj_view = vol_cand / "data" / "host_specific.json"
                else:
                    raise DeviceValidateError(
                        f"REFUSED: inode-stable verified workdir path unavailable on platform {sys.platform!r}",
                        code="integrity_error",
                    )

                child_cmd, _, _, _, _ = _rewrite_run_command_args(
                    command,
                    policy_symlink=policy_symlink,
                    abs_pol=abs_pol,
                    run_policy_tree=child_pol_view,
                    projection_out=projection_out,
                    abs_proj=abs_proj,
                    run_projection_file=child_proj_view,
                    run_workdir=child_wd_view,
                    verified_policy_files=verified_policy_files,
                )
                # R36 M1 + R35 H1: On non-Linux platforms (Darwin volfs), verify direct `cf-agent`'s pre-validator
                # (`cf-promises`) can actually open `child_wd_view` using pinned `GenericAgentArePromisesValid`
                # semantics (`-b` omits `-c`, forwards `--ignore-preferred-augments`) BEFORE publishing outputs!
                if is_cf_agent and sys.platform != "linux":
                    cf_promises_bin = cf_bins.get("cf-promises")
                    probe_argv = (
                        _build_cf_promises_prevalidate_argv(cf_promises_bin, child_cmd)
                        if cf_promises_bin is not None
                        else None
                    )
                    if probe_argv is None:
                        raise DeviceValidateError(
                            "REFUSED: cf-agent requires trusted cf-promises and verified policy file to validate inode-stable workdir",
                            code="integrity_error",
                        )
                    probe_env = dict(os.environ)
                    probe_env["CFENGINE_TEST_OVERRIDE_WORKDIR"] = os.fspath(child_wd_view)
                    try:
                        probe_res = subprocess.run(
                            probe_argv,
                            env=probe_env,
                            stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL,
                            close_fds=True,
                            timeout=15.0,
                            check=False,
                        )
                    except (OSError, subprocess.TimeoutExpired) as exc:
                        raise DeviceValidateError(
                            f"REFUSED: cf-promises probe failed on inode-stable workdir {child_wd_view}: {exc}",
                            code="integrity_error",
                        ) from exc
                    if probe_res.returncode != 0:
                        # On real macOS, compiled CFEngine's `safe_open()` walks `/.vol/<dev>/<ino>` component-by-component
                        # via `openat(open("/.vol"), "<dev>")`, which XNU volfs rejects with ENOENT. When running as root
                        # (`euid == 0`), fall back ONLY to the kernel `F_GETPATH` canonical path of `run_dfd` after proving
                        # every ancestor from `/` is root-owned non-group/world-writable and resolves to the exact pinned
                        # `(run_ns_dev, run_dir_ino)`, and re-verify with `cf-promises` before publishing outputs.
                        recovered_canon = False
                        if sys.platform == "darwin" and os.geteuid() == 0 and run_dfd is not None:
                            try:
                                raw_gp = fcntl.fcntl(run_dfd, fcntl.F_GETPATH, b"\x00" * 1024)
                            except OSError:
                                raw_gp = b""
                            if b"\x00" in raw_gp:
                                canon_str = os.fsdecode(raw_gp.split(b"\x00", 1)[0])
                                if canon_str.startswith("/"):
                                    canon_path = Path(canon_str)
                                    try:
                                        cfd = _open_owned_dir_fd(
                                            canon_path,
                                            label="Darwin root canonical run workdir",
                                            require_private=True,
                                            check_privileged_ancestors=True,
                                        )
                                    except DeviceValidateError:
                                        cfd = -1
                                    if cfd >= 0:
                                        try:
                                            cst = os.fstat(cfd)
                                            ident_ok = (
                                                stat.S_ISDIR(cst.st_mode)
                                                and cst.st_dev == run_ns_dev
                                                and cst.st_ino == run_dir_ino
                                            )
                                        finally:
                                            os.close(cfd)
                                        if ident_ok:
                                            canon_pol = canon_path / "policy"
                                            canon_proj = canon_path / "data" / "host_specific.json"
                                            canon_cmd, _, _, _, _ = _rewrite_run_command_args(
                                                command,
                                                policy_symlink=policy_symlink,
                                                abs_pol=abs_pol,
                                                run_policy_tree=canon_pol,
                                                projection_out=projection_out,
                                                abs_proj=abs_proj,
                                                run_projection_file=canon_proj,
                                                run_workdir=canon_path,
                                                verified_policy_files=verified_policy_files,
                                            )
                                            canon_probe_argv = _build_cf_promises_prevalidate_argv(
                                                cf_promises_bin, canon_cmd
                                            )
                                            if canon_probe_argv is not None:
                                                canon_env = dict(os.environ)
                                                canon_env["CFENGINE_TEST_OVERRIDE_WORKDIR"] = canon_str
                                                try:
                                                    canon_res = subprocess.run(
                                                        canon_probe_argv,
                                                        env=canon_env,
                                                        stdout=subprocess.DEVNULL,
                                                        stderr=subprocess.DEVNULL,
                                                        close_fds=True,
                                                        timeout=15.0,
                                                        check=False,
                                                    )
                                                except (OSError, subprocess.TimeoutExpired):
                                                    canon_res = None
                                                if canon_res is not None and canon_res.returncode == 0:
                                                    child_wd_view = canon_path
                                                    child_pol_view = canon_pol
                                                    child_proj_view = canon_proj
                                                    child_cmd = canon_cmd
                                                    darwin_root_canonical_workdir = True
                                                    recovered_canon = True
                        if not recovered_canon:
                            raise DeviceValidateError(
                                f"REFUSED: cf-agent/cf-promises cannot open inode-stable verified workdir {child_wd_view} on {sys.platform}",
                                code="integrity_error",
                            )

                _atomic_write_file_strict(abs_proj, projection_bytes, mode=0o600, check_parent_owner=False)
                if abs_pol is not None:
                    durable_pol_target = str(abs_state / "current" / "policy")
                    # R28 H3: Always verify the output parent of `abs_pol` STILL matches the held output lock!
                    _check_pol_pfd, _owns_pol_pfd = _resolve_locked_output_parent_fd(
                        abs_pol,
                        check_parent_owner=False,
                        check_privileged_ancestors=True,
                        label=f"parent of symlink {abs_pol.name}",
                    )
                    if _owns_pol_pfd:
                        os.close(_check_pol_pfd)
                    try:
                        already_durable = os.path.islink(os.fspath(abs_pol)) and os.readlink(os.fspath(abs_pol)) == durable_pol_target
                    except OSError:
                        already_durable = False
                    if not already_durable:
                        _atomic_replace_symlink(
                            abs_pol,
                            durable_pol_target,
                            check_parent_owner=False,
                        )

                child_env = dict(os.environ)
                child_env["TENDCF_VERIFIED_WORKDIR"] = os.fspath(child_wd_view)
                child_env["TENDCF_VERIFIED_POLICY_DIR"] = os.fspath(child_pol_view)
                child_env["TENDCF_VERIFIED_PROJECTION_FILE"] = os.fspath(child_proj_view)
                child_env["TENDCF_VERIFIED_WORKDIR_FD"] = str(_pinned_run_dfd)
                if is_cf_agent:
                    # R35 H1 + R31 H4: Pin libntech's effective workdir env var to the inode-stable view!
                    child_env["CFENGINE_TEST_OVERRIDE_WORKDIR"] = os.fspath(child_wd_view)
                # R32 H7: Final namespace & run-dir identity verification immediately before Popen!
                _assert_run_staging_identity_unchanged()
                if darwin_root_canonical_workdir and run_dfd is not None:
                    try:
                        _recheck_gp = fcntl.fcntl(run_dfd, fcntl.F_GETPATH, b"\x00" * 1024)
                    except OSError as exc:
                        raise DeviceValidateError(
                            f"REFUSED: Darwin root canonical workdir F_GETPATH recheck failed before launch: {exc}",
                            code="integrity_error",
                        ) from exc
                    if b"\x00" not in _recheck_gp or os.fsdecode(_recheck_gp.split(b"\x00", 1)[0]) != os.fspath(child_wd_view):
                        raise DeviceValidateError(
                            "REFUSED: Darwin root canonical workdir path moved before launch",
                            code="integrity_error",
                        )
                _install_fwd_handlers()
                if pin_ctrl_w is not None and pin_ack_r is not None:
                    # R37 H1 + M2 + M3 + R36 H1: Post-exec gate launcher that restores Popen's default signal
                    # dispositions (`SIGPIPE`, `SIGXFZ`, `SIGXFSZ`) before `os.execvp`, tracks every pipe fd on
                    # allocation (zero EMFILE leaks), and requires explicit close-on-exec EOF within deadline
                    # (terminating & reaping the process group under locks on timeout or exec error)!
                    _gate_exec_script = (
                        "import os, signal, sys\n"
                        "gfd, efd = int(sys.argv[1]), int(sys.argv[2])\n"
                        "argv = sys.argv[3:]\n"
                        "os.set_inheritable(efd, False)\n"
                        "try:\n"
                        "    b = os.read(gfd, 1)\n"
                        "finally:\n"
                        "    try:\n"
                        "        os.close(gfd)\n"
                        "    except OSError:\n"
                        "        pass\n"
                        "if b != b'G':\n"
                        "    os._exit(126)\n"
                        "for _sn in ('SIGPIPE', 'SIGXFZ', 'SIGXFSZ'):\n"
                        "    _s = getattr(signal, _sn, None)\n"
                        "    if _s is not None:\n"
                        "        try:\n"
                        "            signal.signal(_s, signal.SIG_DFL)\n"
                        "        except OSError:\n"
                        "            pass\n"
                        "try:\n"
                        "    os.execvp(argv[0], argv)\n"
                        "except OSError as exc:\n"
                        "    try:\n"
                        "        os.write(efd, f'{exc.errno}:{exc.strerror}'.encode('utf-8', 'replace'))\n"
                        "    except OSError:\n"
                        "        pass\n"
                        "    os._exit(127)\n"
                    )
                    gate_owned_fds: list[int] = []
                    try:
                        try:
                            gate_r, gate_w = os.pipe()
                            gate_owned_fds.extend((gate_r, gate_w))
                            exec_err_r, exec_err_w = os.pipe()
                            gate_owned_fds.extend((exec_err_r, exec_err_w))
                        except OSError as exc:
                            raise DeviceValidateError(
                                f"REFUSED: failed to allocate launch gate pipes: {exc}",
                                code="io_error",
                            ) from exc
                        try:
                            proc = subprocess.Popen(
                                [
                                    sys.executable,
                                    "-I",
                                    "-S",
                                    "-c",
                                    _gate_exec_script,
                                    str(gate_r),
                                    str(exec_err_w),
                                    *child_cmd,
                                ],
                                env=child_env,
                                start_new_session=True,
                                close_fds=True,
                                pass_fds=(_pinned_run_dfd, gate_r, exec_err_w),
                            )
                            command_started = True
                        except OSError as exc:
                            raise DeviceValidateError(
                                f"REFUSED: failed to launch child gate process: {exc}",
                                code="io_error",
                            ) from exc
                        finally:
                            for _cfd in (gate_r, exec_err_w):
                                if _cfd in gate_owned_fds:
                                    gate_owned_fds.remove(_cfd)
                                    try:
                                        os.close(_cfd)
                                    except OSError:
                                        pass
                        # R39 H1 + R38 H1: Keep the ENTIRE post-Popen handshake (`PGID` ACK, gate release `"G"`, and
                        # close-on-exec confirmation on `exec_err_r`) inside a single locked cancellation scope!
                        # ANY failure or timeout cancels the child group WHILE STILL HOLDING ALL AUTHORITY LOCKS,
                        # clears `proc` ONLY on confirmed reap, and otherwise hands BOTH `proc` and `pin_pid` to the
                        # persistent `_CHILD_REAPER` while surfacing explicit `cancellation_pending` details!
                        fail_kind: str | None = None
                        fail_detail: str = ""
                        try:
                            ack_ok = False
                            try:
                                os.write(pin_ctrl_w, f"PGID {proc.pid}\n".encode("ascii"))
                                ack_buf = b""
                                ack_deadline = time.monotonic() + 5.0
                                while len(ack_buf) < 16:
                                    rem_a = ack_deadline - time.monotonic()
                                    if rem_a <= 0:
                                        break
                                    if not _poll_fd_readable(pin_ack_r, rem_a):
                                        break
                                    ch = os.read(pin_ack_r, 16 - len(ack_buf))
                                    if not ch:
                                        break
                                    ack_buf += ch
                                    if b"\n" in ack_buf:
                                        break
                                ack_ok = ack_buf.strip() == b"ACK"
                            except (OSError, ValueError):
                                ack_ok = False
                            if not ack_ok:
                                fail_kind = "ack_failed"
                                raise RuntimeError("pin_ack_failed")
                            os.write(gate_w, b"G")
                            gate_owned_fds.remove(gate_w)
                            os.close(gate_w)
                            exec_err_chunks: list[bytes] = []
                            exec_eof = False
                            exec_deadline = time.monotonic() + 5.0
                            while True:
                                rem_e = exec_deadline - time.monotonic()
                                if rem_e <= 0:
                                    break
                                if not _poll_fd_readable(exec_err_r, rem_e):
                                    break
                                ch = os.read(exec_err_r, 256)
                                if not ch:
                                    exec_eof = True
                                    break
                                exec_err_chunks.append(ch)
                            if not exec_eof or exec_err_chunks:
                                if exec_err_chunks:
                                    fail_kind = "exec_error"
                                    fail_detail = b"".join(exec_err_chunks).decode("utf-8", "replace")
                                else:
                                    fail_kind = "exec_timeout"
                                raise RuntimeError(fail_kind)
                        except BaseException as exc:
                            if gate_w in gate_owned_fds:
                                gate_owned_fds.remove(gate_w)
                                try:
                                    os.close(gate_w)
                                except OSError:
                                    pass
                            reaped_dead = True
                            surviving_pgid: int | None = None
                            if proc is not None:
                                launch_cancel_attempted = True
                                surviving_pgid = proc.pid
                                reaped_dead = _terminate_process_group(proc.pid, proc)
                                if reaped_dead:
                                    proc = None
                                else:
                                    # Confirmed reap failed: preserve `proc`, record `state="running"`, and prepare
                                    # explicit `cancellation_pending` details populated further by `finally` handoff!
                                    child_pgid_box[0] = proc.pid
                                    assert run_dfd is not None
                                    try:
                                        _write_run_meta_at_dfd(run_dfd, state="running", child_pgid=proc.pid)
                                    except (OSError, DeviceValidateError, subprocess.SubprocessError, UnicodeError):
                                        pass
                                    unconfirmed_cancel_details = {
                                        "cancellation_pending": True,
                                        "command_pgid": proc.pid,
                                        "command_pid": proc.pid,
                                        "pin_helper_pid": None,
                                        "staging_dir": os.fspath(run_policy_outer) if run_policy_outer is not None else None,
                                        "reaper_assigned": False,
                                        "reaper_owner": "caller",
                                    }
                            status_note = (
                                "process group terminated under authority locks"
                                if reaped_dead
                                else f"cancellation pending for unreaped process group {surviving_pgid}"
                            )
                            if fail_kind == "ack_failed":
                                base_m = "REFUSED: Linux verified-workdir pin helper failed launch ownership handshake"
                                err_out = DeviceValidateError(
                                    f"{base_m}; {status_note}",
                                    code="integrity_error",
                                    details=unconfirmed_cancel_details,
                                )
                                if not reaped_dead:
                                    unconfirmed_cancel_base_msg = base_m
                                    unconfirmed_cancel_exc = err_out
                                raise err_out from None
                            if fail_kind == "exec_error":
                                base_m = f"REFUSED: failed to launch child command: {fail_detail}"
                                err_out = DeviceValidateError(
                                    f"{base_m}; {status_note}",
                                    code="io_error",
                                    details=unconfirmed_cancel_details,
                                )
                                if not reaped_dead:
                                    unconfirmed_cancel_base_msg = base_m
                                    unconfirmed_cancel_exc = err_out
                                raise err_out from None
                            if fail_kind == "exec_timeout":
                                base_m = "REFUSED: child launcher did not confirm exec before deadline"
                                err_out = DeviceValidateError(
                                    f"{base_m}; {status_note}",
                                    code="timeout",
                                    exit_code=EXIT_TIMEOUT,
                                    details=unconfirmed_cancel_details,
                                )
                                if not reaped_dead:
                                    unconfirmed_cancel_base_msg = base_m
                                    unconfirmed_cancel_exc = err_out
                                raise err_out from None
                            if isinstance(exc, DeviceValidateError):
                                if unconfirmed_cancel_details is not None and exc.details is None:
                                    exc.details = unconfirmed_cancel_details
                                if not reaped_dead:
                                    unconfirmed_cancel_base_msg = str(exc)
                                    unconfirmed_cancel_exc = exc
                                raise
                            if isinstance(exc, (OSError, ValueError)):
                                base_m = f"REFUSED: child exec-confirmation channel failed under authority locks ({exc})"
                                err_out = DeviceValidateError(
                                    f"{base_m}; {status_note}",
                                    code="io_error",
                                    details=unconfirmed_cancel_details,
                                )
                                if not reaped_dead:
                                    unconfirmed_cancel_base_msg = base_m
                                    unconfirmed_cancel_exc = err_out
                                raise err_out from exc
                            raise
                    finally:
                        for _gfd in gate_owned_fds:
                            try:
                                os.close(_gfd)
                            except OSError:
                                pass
                else:
                    try:
                        proc = subprocess.Popen(
                            child_cmd,
                            env=child_env,
                            start_new_session=True,
                            close_fds=True,
                            pass_fds=(_pinned_run_dfd,),
                        )
                        command_started = True
                    except OSError as exc:
                        raise DeviceValidateError(
                            f"REFUSED: failed to launch child command: {exc}",
                            code="io_error",
                        ) from exc
                child_pgid_box[0] = proc.pid
                # R32 H7 + R31 M1: Record `state="running"` + `child_pgid` strictly via pinned `run_dfd`!
                assert run_dfd is not None
                try:
                    _write_run_meta_at_dfd(run_dfd, state="running", child_pgid=proc.pid)
                except (OSError, DeviceValidateError, subprocess.SubprocessError, UnicodeError):
                    pass

            try:
                if store_for_launch is not None:
                    anchor_launch_lock = _acquire_anchor_nonblocking_lock(store_for_launch.anchor)
                    try:
                        with store_for_launch.locked(create_if_missing=False, nonblocking=True), anchor_launch_lock:
                            _assert_run_mount_unchanged()
                            if isinstance(store_for_launch.anchor, _StrictFileRollbackAnchor):
                                w_launch = store_for_launch.anchor.read_witness()
                                if not isinstance(w_launch, dict) or not store_for_launch.anchor._is_witness_authority_pinned(
                                    w_launch
                                ):
                                    raise DeviceValidateError(
                                        "REFUSED: enrolled rollback anchor lacks state-directory authority pin",
                                        code="anchor_authority_unpinned",
                                    )
                                if not store_for_launch.anchor._caller_matches_pinned_authority_strict(w_launch):
                                    raise DeviceValidateError(
                                        "REFUSED: local refusal only: rollback anchor authority transferred to a different "
                                        "active state directory or volume instance before launch; shared anchor was not voided",
                                        code="anchor_authority_mismatch",
                                    )
                            snap_launch = store_for_launch.load_verified_unlocked(allow_voided=False)
                            if snap_launch.get("pending_actuation") is not None:
                                raise DeviceValidateError(
                                    "REFUSED: unreconciled pending_actuation exists; run `tendcf-validate reconcile` first",
                                    code="pending_actuation_unreconciled",
                                )
                            expected_sha_l = _AE.canonical_sha256(goal_doc)
                            stored_sha_l = snap_launch.get("applied_baseline_sha256")
                            if expected_sha_l != stored_sha_l:
                                raise DeviceValidateError(
                                    f"REFUSED: approval store baseline ({stored_sha_l}) disagrees with verified current generation ({expected_sha_l})",
                                    code="approval_baseline_mismatch",
                                )
                            stored_hwm_l = snap_launch.get("applied_hwm")
                            if stored_hwm_l is not None and not _hwm_matches_dict(hwm, stored_hwm_l):
                                raise DeviceValidateError(
                                    "REFUSED: verified on-device HWM disagrees with anchored approval-store HWM commitment",
                                    code="approval_hwm_mismatch",
                                )
                            _publish_durable_outputs_and_launch()
                    except _AE.StoreRollbackError as exc:
                        if exc.code in ("store_lock_busy", "anchor_lock_timeout"):
                            return EXIT_OK, {
                                "status": "locked_skip",
                                "reason": f"approval store or rollback anchor lock held by another operation ({exc.code})",
                            }
                        raise _map_enforcement_error(exc) from exc
                    except _AE.EnforcementError as exc:
                        raise _map_enforcement_error(exc) from exc
                else:
                    _assert_run_mount_unchanged()
                    _publish_durable_outputs_and_launch()
                assert proc is not None
                while early_signals:
                    sig = early_signals.pop(0)
                    received_signal.append(sig)
                    try:
                        os.killpg(proc.pid, sig)
                    except OSError:
                        pass
                try:
                    raw_rc = proc.wait(timeout=timeout_seconds)
                except subprocess.TimeoutExpired:
                    timed_out = True
                    _terminate_process_group(proc.pid, proc)
                    raw_rc = EXIT_TIMEOUT
                else:
                    # Astra M4: clean up surviving process-group members whenever a signal was forwarded OR
                    # the child leader died directly from a signal (raw_rc < 0)!
                    if (received_signal or raw_rc < 0) and _pgroup_alive(proc.pid):
                        _terminate_process_group(proc.pid, proc)
            except BaseException:
                if proc is not None and not launch_cancel_attempted:
                    _terminate_process_group(proc.pid, proc)
                raise
            finally:
                for sig, prev in prev_handlers.items():
                    try:
                        signal.signal(sig, prev)
                    except OSError:
                        pass

            # Fable L2: map POSIX negative signal exit `-sig` to standard `128 + sig`.
            if timed_out:
                rc = EXIT_TIMEOUT
            elif raw_rc < 0:
                rc = 128 + (-raw_rc)
            else:
                rc = raw_rc
          except BaseException as exc_out:
            outgoing_exc = exc_out
            raise
          finally:
            try:
                # R44 M1 + R38 H1 + M4: Sample leader exit (`proc.poll()`) and process-group liveness ONCE at the
                # teardown decision point and use that exact snapshot consistently for reaper handoff and reporting!
                leader_rc = None if proc is None else proc.poll()
                leader_reaped = command_started and (proc is None or leader_rc is not None)
                pgroup_dead = proc is None or (
                    leader_rc is not None and _pgroup_liveness_state(proc.pid) == "dead"
                )
                staging_retained = not pgroup_dead
                # R38 M2: Make closing `pin_ctrl_w` / `pin_ack_r` and reaping `pin_pid` unconditional even if the
                # `BYE` wait raises any error, and use `_poll_fd_readable` so high-numbered descriptors never fail!
                try:
                    if pin_ctrl_w is not None:
                        if pgroup_dead:
                            got_bye = False
                            try:
                                os.write(pin_ctrl_w, b"DONE\n")
                            except OSError:
                                pass
                            try:
                                os.close(pin_ctrl_w)
                            except OSError:
                                pass
                            pin_ctrl_w = None
                            if pin_ack_r is not None:
                                try:
                                    if _poll_fd_readable(pin_ack_r, 2.0):
                                        got_bye = os.read(pin_ack_r, 16).strip() == b"BYE"
                                except (OSError, ValueError):
                                    got_bye = False
                                finally:
                                    try:
                                        os.close(pin_ack_r)
                                    except OSError:
                                        pass
                                    pin_ack_r = None
                            if pin_pid is not None:
                                if not got_bye:
                                    try:
                                        os.kill(pin_pid, signal.SIGKILL)
                                    except OSError:
                                        pass
                                if _reap_pid_sync(pin_pid):
                                    pin_pid = None
                                else:
                                    # R41 M2: Synchronous wait returned a non-terminal error (e.g., transient EAGAIN);
                                    # NEVER discard `pin_pid` — transfer to `_CHILD_REAPER` (or report caller ownership)!
                                    unreaped_sync_pin = pin_pid
                                    pin_pid = None
                                    handed_off_pin_pid = unreaped_sync_pin
                                    try:
                                        pin_helper_reaper_assigned = _CHILD_REAPER.accept(pin_pid=unreaped_sync_pin)
                                    except Exception:
                                        pin_helper_reaper_assigned = False
                        else:
                            # R39 H1 + M2 + R38 M4: Pin helper already holds `proc.pid` from pre-exec handshake.
                            # Detach pipes and transfer `pin_pid` to `handed_off_pin_pid` BEFORE invoking the
                            # persistent reaper (`_CHILD_REAPER.accept`, zero thread creation at teardown!) so an
                            # unexpected handoff failure can NEVER `SIGKILL` a live worker's input pin or block
                            # delivery of the handoff report! Also hand off any unreaped command `Popen` handle so
                            # `_CHILD_REAPER` reaps both the command and `pin_helper` once they exit!
                            try:
                                os.write(pin_ctrl_w, b"DETACH\n")
                            except OSError:
                                pass
                            try:
                                os.close(pin_ctrl_w)
                            except OSError:
                                pass
                            pin_ctrl_w = None
                            if pin_ack_r is not None:
                                try:
                                    os.close(pin_ack_r)
                                except OSError:
                                    pass
                                pin_ack_r = None
                            if pin_pid is not None:
                                handed_off_pin_pid = pin_pid
                                pin_pid = None
                            reaper_accepted = False
                            try:
                                reaper_accepted = _CHILD_REAPER.accept(
                                    proc=proc if (proc is not None and not leader_reaped) else None,
                                    pin_pid=handed_off_pin_pid,
                                )
                            except Exception:
                                reaper_accepted = False
                            pin_helper_reaper_assigned = reaper_accepted
                            if unconfirmed_cancel_details is not None:
                                if handed_off_pin_pid is not None:
                                    unconfirmed_cancel_details["pin_helper_pid"] = handed_off_pin_pid
                                unconfirmed_cancel_details["reaper_assigned"] = reaper_accepted
                                unconfirmed_cancel_details["reaper_owner"] = "tendcf_reaper" if reaper_accepted else "caller"
                    elif not pgroup_dead and proc is not None and not leader_reaped:
                        try:
                            _CHILD_REAPER.ensure_started()
                            reaper_ok_nonlinux = _CHILD_REAPER.accept(proc=proc)
                        except Exception:
                            reaper_ok_nonlinux = False
                        if unconfirmed_cancel_details is not None:
                            unconfirmed_cancel_details["reaper_assigned"] = reaper_ok_nonlinux
                            unconfirmed_cancel_details["reaper_owner"] = "tendcf_reaper" if reaper_ok_nonlinux else "caller"
                finally:
                    if pin_ctrl_w is not None:
                        try:
                            os.close(pin_ctrl_w)
                        except OSError:
                            pass
                        pin_ctrl_w = None
                    if pin_ack_r is not None:
                        try:
                            os.close(pin_ack_r)
                        except OSError:
                            pass
                        pin_ack_r = None
                    if pin_pid is not None:
                        try:
                            os.kill(pin_pid, signal.SIGKILL)
                        except OSError:
                            pass
                        if _reap_pid_sync(pin_pid):
                            pin_pid = None
                        else:
                            unreaped_fb_pin = pin_pid
                            pin_pid = None
                            handed_off_pin_pid = unreaped_fb_pin
                            try:
                                pin_helper_reaper_assigned = _CHILD_REAPER.accept(pin_pid=unreaped_fb_pin)
                            except Exception:
                                pin_helper_reaper_assigned = False
                # R34 M2 + R33 M2 + R32 M4 + R31 H6/M3 + R30 M1: Remove staging ONLY when child never started OR pgroup
                # is definitively `dead` (`ESRCH`): clear ordinary children in place (keeping registration on mount block),
                # then atomically retire into `.retired/` + fsync both parents before unlinking registration and `rmdir`!
                if (
                    run_ns_dfd is not None
                    and run_dir_name is not None
                    and run_dir_ino is not None
                    and run_ns_dev is not None
                    and pgroup_dead
                ):
                    _retire_and_remove_run_dir_at_dfd(
                        run_ns_dfd,
                        run_dir_name,
                        expected_dev=run_ns_dev,
                        expected_mnt_id=run_ns_mnt_id,
                        expected_root_ino=run_dir_ino,
                        expected_cfkey_scratch_ino=run_cfkey_scratch_ino,
                    )
                # R44 M1 + R43 M1 + R42 M1 + R41 M2 + R40 M3: Build cleanup details strictly from the single teardown
                # snapshot (`leader_reaped`, `pgroup_dead`, `handed_off_pin_pid`), stripping obsolete cleanup keys
                # while preserving any unrelated error details!
                _cleanup_keys = (
                    "cancellation_pending",
                    "command_started",
                    "command_reaped",
                    "command_pid",
                    "command_pgid",
                    "staging_dir",
                    "pin_helper_reap_pending",
                    "pin_helper_pid",
                    "reaper_assigned",
                    "reaper_owner",
                )
                if pgroup_dead and unconfirmed_cancel_exc is not None and handed_off_pin_pid is None:
                    if isinstance(unconfirmed_cancel_exc.details, dict):
                        cleaned_d = {k: v for k, v in unconfirmed_cancel_exc.details.items() if k not in _cleanup_keys}
                        unconfirmed_cancel_exc.details = cleaned_d or None
                    else:
                        unconfirmed_cancel_exc.details = None
                    if unconfirmed_cancel_base_msg is not None:
                        unconfirmed_cancel_exc.args = (
                            f"{unconfirmed_cancel_base_msg}; process group terminated and reaped during teardown",
                        )
                if isinstance(outgoing_exc, DeviceValidateError) and (handed_off_pin_pid is not None or not pgroup_dead):
                    preserved_unrelated = (
                        {k: v for k, v in outgoing_exc.details.items() if k not in _cleanup_keys}
                        if isinstance(outgoing_exc.details, dict)
                        else {}
                    )
                    if pgroup_dead:
                        # Group is definitively dead and staging was removed: strip obsolete command/group/staging
                        # targets and emit ONLY the actionable pending-helper cleanup fields!
                        out_details: dict[str, Any] = {
                            **preserved_unrelated,
                            "cancellation_pending": False,
                            "command_started": command_started,
                            "command_reaped": leader_reaped,
                            "pin_helper_reap_pending": True,
                            "pin_helper_pid": handed_off_pin_pid,
                            "reaper_assigned": pin_helper_reaper_assigned,
                            "reaper_owner": "tendcf_reaper" if pin_helper_reaper_assigned else "caller",
                        }
                        outgoing_exc.details = out_details
                        if outgoing_exc is unconfirmed_cancel_exc and unconfirmed_cancel_base_msg is not None:
                            outgoing_exc.args = (
                                f"{unconfirmed_cancel_base_msg}; command reaped during teardown, pin helper {handed_off_pin_pid} reap pending",
                            )
                    else:
                        # Group is still live at teardown: expose exact final command/leader/group/helper states!
                        eff_reaper_assigned = (
                            pin_helper_reaper_assigned
                            if handed_off_pin_pid is not None
                            else bool(
                                isinstance(unconfirmed_cancel_details, dict)
                                and unconfirmed_cancel_details.get("reaper_assigned", False)
                            )
                        )
                        out_details = {
                            **preserved_unrelated,
                            "cancellation_pending": True,
                            "command_started": command_started,
                            "command_reaped": leader_reaped,
                            "pin_helper_reap_pending": handed_off_pin_pid is not None,
                            "reaper_assigned": eff_reaper_assigned,
                            "reaper_owner": "tendcf_reaper" if eff_reaper_assigned else "caller",
                        }
                        if proc is not None:
                            out_details["command_pgid"] = proc.pid
                            if not leader_reaped:
                                out_details["command_pid"] = proc.pid
                        if run_policy_outer is not None:
                            out_details["staging_dir"] = os.fspath(run_policy_outer)
                        if handed_off_pin_pid is not None:
                            out_details["pin_helper_pid"] = handed_off_pin_pid
                        outgoing_exc.details = out_details
            finally:
                if run_dfd is not None:
                    try:
                        os.close(run_dfd)
                    except OSError:
                        pass
                if run_lock_fd is not None:
                    try:
                        fcntl.flock(run_lock_fd, fcntl.LOCK_UN)
                    except OSError:
                        pass
                    try:
                        os.close(run_lock_fd)
                    except OSError:
                        pass
                if run_ns_dfd is not None:
                    try:
                        os.close(run_ns_dfd)
                    except OSError:
                        pass
                os.close(run_state_dfd)

          # R40 M1 + R38 M4: Construct the report strictly from the exact teardown disposition decided in `finally`!
          report: dict[str, Any] = {
              "status": "timeout" if timed_out else ("ok" if rc == 0 else "child_failed"),
              "complete": (not timed_out) and (not received_signal) and (raw_rc >= 0),
              "exit_code": rc,
              "generation": gen_name,
              "release_version": meta.release_version,
              "projection_sha256": meta.projection_sha256,
              "signals_forwarded": received_signal,
              "staging_retained_for_surviving_pgroup": staging_retained,
          }
          if handed_off_pin_pid is not None:
              report["pin_helper_pid"] = handed_off_pin_pid
              report["pin_helper_reaper_assigned"] = pin_helper_reaper_assigned
              report["pin_helper_reaper_owner"] = "tendcf_reaper" if pin_helper_reaper_assigned else "caller"
          if preserved_ambiguous_staging:
              report["preserved_ambiguous_staging"] = preserved_ambiguous_staging
          if darwin_root_canonical_workdir:
              report["darwin_root_canonical_workdir"] = True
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
    """Bundle ONLY `host_id`'s release subset and stream it on stdin to `transport_cmd`."""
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
    except OSError as exc:
        raise DeviceValidateError(f"REFUSED: push transport launch failed: {exc}", code="io_error") from exc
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


def _parse_cli_now(raw: str | None) -> datetime.datetime | None:
    """Gate CLI `--now` clock override behind explicit test-only opt-in `TENDCF_ALLOW_TEST_CLOCK=1` (Fable L3)."""
    if raw is None:
        return None
    if os.environ.get("TENDCF_ALLOW_TEST_CLOCK") != "1":
        raise DeviceValidateError(
            "REFUSED: --now clock override is disabled in production CLI (requires TENDCF_ALLOW_TEST_CLOCK=1)",
            code="usage_error",
            exit_code=EXIT_USAGE,
        )
    try:
        return _TUF.parse_utc_timestamp(raw, label="--now")
    except _TUF.TufReleaseError as exc:
        raise DeviceValidateError(str(exc), code="usage_error", exit_code=EXIT_USAGE) from exc


def _parse_cli_mono(raw: str | None) -> float | None:
    """Gate CLI `--now-mono` override behind `TENDCF_ALLOW_TEST_CLOCK=1`."""
    if raw is None:
        return None
    if os.environ.get("TENDCF_ALLOW_TEST_CLOCK") != "1":
        raise DeviceValidateError(
            "REFUSED: --now-mono override is disabled in production CLI (requires TENDCF_ALLOW_TEST_CLOCK=1)",
            code="usage_error",
            exit_code=EXIT_USAGE,
        )
    try:
        val = float(raw)
    except ValueError as exc:
        raise DeviceValidateError(f"REFUSED: invalid --now-mono {raw!r}", code="usage_error", exit_code=EXIT_USAGE) from exc
    if not math.isfinite(val) or val < 0.0:
        raise DeviceValidateError(f"REFUSED: --now-mono must be finite and >= 0 (got {raw!r})", code="usage_error", exit_code=EXIT_USAGE)
    return val


def _parse_cli_boot_epoch(raw: str | None) -> str | None:
    """Gate CLI `--boot-epoch` override behind `TENDCF_ALLOW_TEST_CLOCK=1`."""
    if raw is None:
        return None
    if os.environ.get("TENDCF_ALLOW_TEST_CLOCK") != "1":
        raise DeviceValidateError(
            "REFUSED: --boot-epoch override is disabled in production CLI (requires TENDCF_ALLOW_TEST_CLOCK=1)",
            code="usage_error",
            exit_code=EXIT_USAGE,
        )
    if not raw.strip():
        raise DeviceValidateError("REFUSED: --boot-epoch must be non-empty", code="usage_error", exit_code=EXIT_USAGE)
    return raw.strip()


def _read_cli_input_file_nonblocking(path: Path, *, max_bytes: int, label: str) -> bytes:
    """Read a CLI-supplied regular file non-blockingly with O_NOFOLLOW, fstat S_ISREG, and bounded reads (R11 M4)."""
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    try:
        fd = os.open(os.fspath(path), flags)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise DeviceValidateError(f"REFUSED: {label} {path} must not be a symlink", code="io_error") from exc
        raise DeviceValidateError(f"REFUSED: cannot open {label} {path}: {exc}", code="io_error") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise DeviceValidateError(f"REFUSED: {label} {path} is not a regular file", code="io_error")
        if st.st_size > max_bytes:
            raise DeviceValidateError(
                f"REFUSED: {label} {path} exceeds {max_bytes} byte limit", code="io_error"
            )
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, min(65536, max_bytes - total + 1))
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise DeviceValidateError(
                    f"REFUSED: {label} {path} exceeds {max_bytes} byte limit", code="io_error"
                )
            chunks.append(chunk)
        return b"".join(chunks)
    except DeviceValidateError:
        raise
    except OSError as exc:
        raise DeviceValidateError(f"REFUSED: cannot read {label} {path}: {exc}", code="io_error") from exc
    finally:
        os.close(fd)


def main(argv: Sequence[str] | None = None) -> int:
    # Fable L7: refuse non-isolated interpreter execution so PYTHONPATH / site-packages / third-party
    # packages can never enter the device trust boundary.
    if not (sys.flags.isolated and sys.flags.no_site):
        print(
            json.dumps(
                {
                    "status": "refused",
                    "code": "isolation_required",
                    "error": "REFUSED: tendcf_validate CLI must run under isolated Python (`python3 -I -S`)",
                },
                sort_keys=True,
            ),
            file=sys.stderr,
        )
        return EXIT_USAGE

    parser = argparse.ArgumentParser(
        prog="tendcf-validate",
        description="Pure-stdlib on-device TUF release validator and Step 9 consent enforcement engine.",
    )
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_init = sub.add_parser("init", help="Bootstrap device state directory with verified root.json and host identity")
    p_init.add_argument("--state-dir", type=Path, required=True)
    p_init.add_argument("--bootstrap-root", type=Path, required=True)
    p_init.add_argument("--host-id", required=True)
    p_init.add_argument("--host-key", required=True)
    p_init.add_argument("--max-schema-version", type=int, default=SUPPORTED_GOAL_SCHEMA_VERSION)
    p_init.add_argument("--expected-supervisor", choices=sorted(ALLOWED_SUPERVISORS), default=None)
    p_init.add_argument(
        "--bootstrap-owner-key",
        action="append",
        default=[],
        help="Authorized bootstrap owner ed25519 key for Step 9 first adoption (repeatable)",
    )
    p_init.add_argument(
        "--rollback-anchor",
        type=Path,
        default=None,
        help="Absolute path to independent rollback anchor file strictly outside state-dir",
    )
    p_init.add_argument("--now", default=None)

    p_cfg = sub.add_parser(
        "configure-consent",
        help="Step 9: configure rollback anchor and/or bootstrap owner keys on an existing Step 6 device",
    )
    p_cfg.add_argument("--state-dir", type=Path, required=True)
    p_cfg.add_argument(
        "--rollback-anchor",
        type=Path,
        default=None,
        help="Absolute path to independent rollback anchor file strictly outside state-dir",
    )
    p_cfg.add_argument(
        "--bootstrap-owner-key",
        action="append",
        default=None,
        help="Authorized bootstrap owner ed25519 key for Step 9 first adoption (repeatable)",
    )
    p_cfg.add_argument(
        "--migrate-empty-owner-intent",
        action="store_true",
        help="Explicitly migrate a legacy never-enrolled empty-owner provisioning intent after verifying baseline and HWM",
    )
    p_cfg.add_argument("--lock-timeout", type=float, default=30.0)

    for cname, chelp in (
        ("verify", "Read-only TUF + goal-file + policy-tree verification (no state mutations)"),
        ("apply", "Verify and atomically apply a signed operator/managed release (Step 6 push-only)"),
        ("propose", "Step 9: verify release, compute authoritative diff + briefing, and issue single-use nonce"),
        ("accept", "Step 9: verify release + signed approval record and atomically activate on accept"),
        ("hold-show", "Step 9: verify release and render authoritative hold briefing (read-only; does not start timer)"),
        ("hold-confirm", "Step 9: verify release + briefing_sha256 and confirm trusted UI display for a pending hold"),
        ("hold-complete", "Step 9: re-verify release and complete a matured hold window atomically"),
        ("refresh", "Step 9: verified metadata-only TUF refresh / fleet-only release advance (identical host content)"),
    ):
        p = sub.add_parser(cname, help=chelp)
        p.add_argument("--state-dir", type=Path, required=True)
        src = p.add_mutually_exclusive_group(required=True)
        src.add_argument("--release-dir", type=Path)
        src.add_argument("--bundle", help="Path to per-host bundle tar, or '-' to read from stdin")
        if cname in ("verify", "apply", "accept", "hold-complete", "refresh"):
            p.add_argument("--projection-out", type=Path, default=None)
            p.add_argument("--policy-symlink", type=Path, default=None)
        p.add_argument("--revoked-versions", default=None, help="Comma-separated revoked release versions")
        p.add_argument("--rollback-anchor", type=Path, default=None, help="Optional override/witness path to independent rollback anchor")
        p.add_argument("--lock-timeout", type=float, default=30.0)
        p.add_argument("--now", default=None)
        if cname == "apply":
            p.add_argument("--dry-run", action="store_true")
        if cname in ("propose", "accept"):
            p.add_argument(
                "--confirmed-domain",
                action="append",
                default=None,
                help="Explicitly confirmed initial managed domain for first adoption (repeatable)",
            )
            p.add_argument("--is-readoption", action="store_true")
        if cname == "accept":
            p.add_argument("--record", type=Path, required=True, help="Signed approval record JSON file")
            p.add_argument("--display-confirmed", action="store_true")
            p.add_argument(
                "--briefing-sha256",
                default=None,
                help="Required with --display-confirmed: exact authoritative briefing_sha256 displayed to user",
            )
            p.add_argument("--now-mono", default=None)
            p.add_argument("--boot-epoch", default=None)
        if cname == "hold-confirm":
            p.add_argument(
                "--briefing-sha256",
                required=True,
                help="Exact briefing_sha256 returned by `hold-show` and displayed to the user",
            )
            p.add_argument(
                "--hold-id",
                required=True,
                help="Exact hold_id returned by `hold-show` to guard against replacement holds",
            )
        if cname == "hold-complete":
            p.add_argument("--hold-id", default=None, help="Optional hold_id to bind hold completion")
        if cname in ("hold-confirm", "hold-complete"):
            p.add_argument("--now-mono", default=None)
            p.add_argument("--boot-epoch", default=None)

    p_enonce = sub.add_parser("enroll-nonce", help="Step 9: issue single-use standing-enrollment ceremony nonce")
    p_enonce.add_argument("--state-dir", type=Path, required=True)
    p_enonce.add_argument("--grant-id", required=True)
    p_enonce.add_argument("--mode", required=True, choices=sorted(_AE.STANDING_MODES))
    p_enonce.add_argument("--covered-signer", action="append", required=True)
    p_enonce.add_argument("--grant-class", required=True, choices=list(_AE.CEREMONY_CLASSES))
    p_enonce.add_argument("--developer-mode", action="store_true")
    p_enonce.add_argument("--ceremony-level", required=True, choices=list(_AE.CEREMONY_CLASSES))
    p_enonce.add_argument("--hold-seconds", type=int, default=None)
    p_enonce.add_argument("--not-after", default=None)
    p_enonce.add_argument("--rollback-anchor", type=Path, default=None)
    p_enonce.add_argument("--lock-timeout", type=float, default=30.0)
    p_enonce.add_argument("--now", default=None)

    p_enroll = sub.add_parser("enroll", help="Step 9: process signed standing-enrollment (grant or revocation)")
    p_enroll.add_argument("--state-dir", type=Path, required=True)
    p_enroll.add_argument("--record", type=Path, required=True)
    p_enroll.add_argument("--rollback-anchor", type=Path, default=None)
    p_enroll.add_argument("--lock-timeout", type=float, default=30.0)
    p_enroll.add_argument("--now", default=None)

    p_prune = sub.add_parser("prune-nonces", help="Step 9: safely invalidate expired or abandoned outstanding nonces")
    p_prune.add_argument("--state-dir", type=Path, required=True)
    p_prune.add_argument("--nonce", default=None, help="Specific abandoned nonce to invalidate")
    p_prune.add_argument("--all", dest="all_nonces", action="store_true", help="Invalidate all outstanding nonces")
    p_prune.add_argument("--rollback-anchor", type=Path, default=None)
    p_prune.add_argument("--lock-timeout", type=float, default=30.0)
    p_prune.add_argument("--now", default=None)

    p_rnonce = sub.add_parser("recover-nonce", help="Step 9: issue single-use challenge nonce for owner recovery after store loss")
    p_rnonce.add_argument("--state-dir", type=Path, required=True)
    p_rnonce.add_argument("--rollback-anchor", type=Path, default=None)
    p_rnonce.add_argument(
        "--reestablish-anchor",
        action="store_true",
        help="Explicitly authorize re-establishing a missing or corrupt rollback anchor file",
    )
    p_rnonce.add_argument(
        "--repair-consumed-ledger",
        action="store_true",
        help="Explicitly authorize superseding a corrupt independent consumed-nonces ledger (preserves damaged bytes and invalidates outstanding challenges)",
    )
    p_rnonce.add_argument(
        "--migrate-authority-pin",
        action="store_true",
        help="Explicitly authorize binding state-directory/volume authority pins on an unpinned pre-R21 enrolled witness while preserving an intact store",
    )
    p_rnonce.add_argument(
        "--recovery-owner-key",
        action="append",
        default=None,
        help="Out-of-band authorized owner ed25519 key (required with --reestablish-anchor when anchor witness is unavailable)",
    )
    p_rnonce.add_argument("--lock-timeout", type=float, default=30.0)
    p_rnonce.add_argument("--now", default=None)

    p_recov = sub.add_parser("recover", help="Step 9: owner-authenticated recovery after approval store loss/voiding")
    p_recov.add_argument("--state-dir", type=Path, required=True)
    p_recov.add_argument("--record", type=Path, required=True)
    p_recov.add_argument("--rollback-anchor", type=Path, default=None)
    p_recov.add_argument("--recovery-epoch", type=int, default=None)
    p_recov.add_argument(
        "--reestablish-anchor",
        action="store_true",
        help="Complete an explicit owner-signed anchor re-establishment preserving any old corrupt file",
    )
    p_recov.add_argument(
        "--repair-consumed-ledger",
        action="store_true",
        help="Complete an explicit owner-signed repair of a corrupt consumed-nonces ledger preserving damaged bytes",
    )
    p_recov.add_argument(
        "--migrate-authority-pin",
        action="store_true",
        help="Complete an explicit owner-signed authority-pin migration for an unpinned pre-R21 enrolled witness",
    )
    p_recov.add_argument(
        "--recovery-owner-key",
        action="append",
        default=None,
        help="Out-of-band authorized owner ed25519 key (required with --reestablish-anchor when anchor witness is unavailable)",
    )
    p_recov.add_argument("--lock-timeout", type=float, default=30.0)
    p_recov.add_argument("--now", default=None)

    p_rec = sub.add_parser("reconcile", help="Step 9: reconcile interrupted pending actuation against observed device state")
    p_rec.add_argument("--state-dir", type=Path, required=True)
    p_rec.add_argument("--applied", choices=("auto", "true", "false"), default="auto")
    p_rec.add_argument("--actuation-id", default=None)
    p_rec.add_argument("--projection-out", type=Path, default=None)
    p_rec.add_argument("--policy-symlink", type=Path, default=None)
    p_rec.add_argument(
        "--legacy-owner-decision",
        choices=("keep-witness-owners", "adopt-goal-owners"),
        default=None,
        help="Explicit owner-authenticated resolution for an ambiguous legacy pending actuation",
    )
    p_rec.add_argument(
        "--owner-resolution-record",
        type=Path,
        default=None,
        help="Signed owner approval record authorizing --legacy-owner-decision for this actuation_id",
    )
    p_rec.add_argument("--rollback-anchor", type=Path, default=None)
    p_rec.add_argument("--lock-timeout", type=float, default=30.0)

    p_run = sub.add_parser("run", help="Non-blocking convergence wrapper: re-verify current, re-project, run cf-agent")
    p_run.add_argument("--state-dir", type=Path, required=True)
    p_run.add_argument("--projection-out", type=Path, required=True)
    p_run.add_argument("--policy-symlink", type=Path, default=None)
    p_run.add_argument(
        "--verified-policy-env",
        action="store_true",
        help=(
            "Explicitly declare that the child reads its private verified inputs from "
            "TENDCF_VERIFIED_WORKDIR / TENDCF_VERIFIED_POLICY_DIR / TENDCF_VERIFIED_PROJECTION_FILE"
        ),
    )
    p_run.add_argument("--rollback-anchor", type=Path, default=None)
    p_run.add_argument("--timeout", type=float, default=300.0)
    p_run.add_argument("command", nargs=argparse.REMAINDER)

    p_status = sub.add_parser("status", help="Inspect current device state and verify active generation integrity")
    p_status.add_argument("--state-dir", type=Path, required=True)
    p_status.add_argument("--rollback-anchor", type=Path, default=None)
    p_status.add_argument("--now", default=None)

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
            root_bytes = _read_cli_input_file_nonblocking(
                args.bootstrap_root, max_bytes=_TUF.MAX_METADATA_BYTES, label="bootstrap root.json"
            )
            rep = init_device_state(
                args.state_dir,
                bootstrap_root_bytes=root_bytes,
                host_id=args.host_id,
                host_key=args.host_key,
                max_schema_version=args.max_schema_version,
                expected_supervisor=args.expected_supervisor,
                bootstrap_owner_keys=args.bootstrap_owner_key,
                rollback_anchor_path=args.rollback_anchor,
                now=_parse_cli_now(args.now),
            )
            print(json.dumps(rep, sort_keys=True))
            return EXIT_OK

        if args.cmd == "configure-consent":
            rep = configure_device_consent(
                args.state_dir,
                rollback_anchor_path=args.rollback_anchor,
                bootstrap_owner_keys=args.bootstrap_owner_key,
                migrate_empty_owner_intent=bool(args.migrate_empty_owner_intent),
                lock_timeout=args.lock_timeout,
            )
            print(json.dumps(rep, sort_keys=True))
            return EXIT_OK

        if args.cmd in ("verify", "apply", "propose", "accept", "hold-show", "hold-confirm", "hold-complete", "refresh"):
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
            if args.cmd in ("verify", "apply"):
                is_dry = True if args.cmd == "verify" else bool(args.dry_run)
                rep = verify_and_apply_release(
                    args.state_dir,
                    release_source=source,
                    is_bundle=is_bundle,
                    dry_run=is_dry,
                    projection_out=args.projection_out,
                    policy_symlink=args.policy_symlink,
                    revoked_versions=_parse_revoked_versions(args.revoked_versions),
                    rollback_anchor_path=args.rollback_anchor,
                    lock_timeout=args.lock_timeout,
                    record_rejects=(args.cmd == "apply" and not is_dry),
                    now=_parse_cli_now(args.now),
                )
            elif args.cmd == "propose":
                rep = propose_release(
                    args.state_dir,
                    release_source=source,
                    is_bundle=is_bundle,
                    revoked_versions=_parse_revoked_versions(args.revoked_versions),
                    confirmed_domains=args.confirmed_domain,
                    is_readoption=bool(args.is_readoption),
                    rollback_anchor_path=args.rollback_anchor,
                    lock_timeout=args.lock_timeout,
                    now=_parse_cli_now(args.now),
                )
            elif args.cmd == "accept":
                rec_bytes = _read_cli_input_file_nonblocking(
                    args.record, max_bytes=MAX_APPROVAL_RECORD_BYTES, label="approval record"
                )
                rep = accept_release(
                    args.state_dir,
                    release_source=source,
                    record_bytes=rec_bytes,
                    is_bundle=is_bundle,
                    projection_out=args.projection_out,
                    policy_symlink=args.policy_symlink,
                    revoked_versions=_parse_revoked_versions(args.revoked_versions),
                    confirmed_domains=args.confirmed_domain,
                    rollback_anchor_path=args.rollback_anchor,
                    lock_timeout=args.lock_timeout,
                    record_rejects=True,
                    now=_parse_cli_now(args.now),
                    now_mono=_parse_cli_mono(args.now_mono),
                    boot_epoch=_parse_cli_boot_epoch(args.boot_epoch),
                    display_confirmed=bool(args.display_confirmed),
                    briefing_sha256=args.briefing_sha256,
                    is_readoption=bool(args.is_readoption),
                )
            elif args.cmd == "hold-show":
                rep = render_hold_briefing_for_device(
                    args.state_dir,
                    release_source=source,
                    is_bundle=is_bundle,
                    revoked_versions=_parse_revoked_versions(args.revoked_versions),
                    rollback_anchor_path=args.rollback_anchor,
                    lock_timeout=args.lock_timeout,
                    now=_parse_cli_now(args.now),
                )
            elif args.cmd == "hold-confirm":
                rep = confirm_hold_display_for_device(
                    args.state_dir,
                    release_source=source,
                    briefing_sha256=args.briefing_sha256,
                    hold_id=args.hold_id,
                    is_bundle=is_bundle,
                    revoked_versions=_parse_revoked_versions(args.revoked_versions),
                    rollback_anchor_path=args.rollback_anchor,
                    lock_timeout=args.lock_timeout,
                    now=_parse_cli_now(args.now),
                    now_mono=_parse_cli_mono(args.now_mono),
                    boot_epoch=_parse_cli_boot_epoch(args.boot_epoch),
                )
            elif args.cmd == "hold-complete":
                rep = complete_hold_for_device(
                    args.state_dir,
                    release_source=source,
                    hold_id=args.hold_id,
                    is_bundle=is_bundle,
                    projection_out=args.projection_out,
                    policy_symlink=args.policy_symlink,
                    revoked_versions=_parse_revoked_versions(args.revoked_versions),
                    rollback_anchor_path=args.rollback_anchor,
                    lock_timeout=args.lock_timeout,
                    record_rejects=True,
                    now=_parse_cli_now(args.now),
                    now_mono=_parse_cli_mono(args.now_mono),
                    boot_epoch=_parse_cli_boot_epoch(args.boot_epoch),
                )
            else:
                rep = refresh_metadata_for_device(
                    args.state_dir,
                    release_source=source,
                    is_bundle=is_bundle,
                    projection_out=args.projection_out,
                    policy_symlink=args.policy_symlink,
                    revoked_versions=_parse_revoked_versions(args.revoked_versions),
                    rollback_anchor_path=args.rollback_anchor,
                    lock_timeout=args.lock_timeout,
                    record_rejects=True,
                    now=_parse_cli_now(args.now),
                )
            print(json.dumps(rep, sort_keys=True))
            return EXIT_OK

        if args.cmd == "enroll-nonce":
            rep = issue_enrollment_nonce_for_device(
                args.state_dir,
                grant_id=args.grant_id,
                mode=args.mode,
                covered_signers=args.covered_signer,
                grant_class=args.grant_class,
                developer_mode=bool(args.developer_mode),
                ceremony_level=args.ceremony_level,
                hold_seconds=args.hold_seconds,
                not_after=args.not_after,
                rollback_anchor_path=args.rollback_anchor,
                lock_timeout=args.lock_timeout,
                now=_parse_cli_now(args.now),
            )
            print(json.dumps(rep, sort_keys=True))
            return EXIT_OK

        if args.cmd == "enroll":
            rec_bytes = _read_cli_input_file_nonblocking(
                args.record, max_bytes=MAX_APPROVAL_RECORD_BYTES, label="enrollment record"
            )
            rep = enroll_standing_grant(
                args.state_dir,
                record_bytes=rec_bytes,
                rollback_anchor_path=args.rollback_anchor,
                lock_timeout=args.lock_timeout,
                record_rejects=True,
                now=_parse_cli_now(args.now),
            )
            print(json.dumps(rep, sort_keys=True))
            return EXIT_OK

        if args.cmd == "prune-nonces":
            rep = invalidate_nonces_for_device(
                args.state_dir,
                nonce=args.nonce,
                all_nonces=bool(args.all_nonces),
                rollback_anchor_path=args.rollback_anchor,
                lock_timeout=args.lock_timeout,
                now=_parse_cli_now(args.now),
            )
            print(json.dumps(rep, sort_keys=True))
            return EXIT_OK

        if args.cmd == "recover-nonce":
            rep = issue_recovery_nonce_for_device(
                args.state_dir,
                rollback_anchor_path=args.rollback_anchor,
                reestablish_anchor=bool(args.reestablish_anchor),
                repair_consumed_ledger=bool(args.repair_consumed_ledger),
                migrate_authority_pin=bool(args.migrate_authority_pin),
                recovery_owner_keys=args.recovery_owner_key,
                lock_timeout=args.lock_timeout,
                now=_parse_cli_now(args.now),
            )
            print(json.dumps(rep, sort_keys=True))
            return EXIT_OK

        if args.cmd == "recover":
            rec_bytes = _read_cli_input_file_nonblocking(
                args.record, max_bytes=MAX_APPROVAL_RECORD_BYTES, label="recovery record"
            )
            rep = recover_approval_store(
                args.state_dir,
                record_bytes=rec_bytes,
                recovery_epoch=args.recovery_epoch,
                reestablish_anchor=bool(args.reestablish_anchor),
                repair_consumed_ledger=bool(args.repair_consumed_ledger),
                migrate_authority_pin=bool(args.migrate_authority_pin),
                recovery_owner_keys=args.recovery_owner_key,
                rollback_anchor_path=args.rollback_anchor,
                lock_timeout=args.lock_timeout,
                now=_parse_cli_now(args.now),
            )
            print(json.dumps(rep, sort_keys=True))
            return EXIT_OK

        if args.cmd == "reconcile":
            res_rec_bytes: bytes | None = None
            if args.owner_resolution_record is not None:
                res_rec_bytes = _read_cli_input_file_nonblocking(
                    args.owner_resolution_record,
                    max_bytes=MAX_APPROVAL_RECORD_BYTES,
                    label="owner resolution record",
                )
            dec_norm = args.legacy_owner_decision.replace("-", "_") if args.legacy_owner_decision is not None else None
            rep = reconcile_device_actuation(
                args.state_dir,
                applied=args.applied,
                actuation_id=args.actuation_id,
                projection_out=args.projection_out,
                policy_symlink=args.policy_symlink,
                legacy_owner_decision=dec_norm,
                owner_resolution_record_bytes=res_rec_bytes,
                rollback_anchor_path=args.rollback_anchor,
                lock_timeout=args.lock_timeout,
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
                verified_policy_env_contract=bool(args.verified_policy_env),
                rollback_anchor_path=args.rollback_anchor,
                timeout_seconds=args.timeout,
            )
            # R41 M1: At the CLI boundary the process exits immediately (ending its daemon reaper thread), so any
            # surviving detached helper becomes owned by the adopting subreaper / PID 1, distinct from whether
            # in-process admission (`pin_helper_reaper_assigned`) succeeded!
            cli_rep = dict(rep)
            if cli_rep.get("pin_helper_pid") is not None:
                cli_rep["pin_helper_reaper_owner"] = "adopting_supervisor"
            print(json.dumps(cli_rep, sort_keys=True), file=sys.stderr)
            return rc

        if args.cmd == "status":
            rep = get_device_status(
                args.state_dir,
                rollback_anchor_path=args.rollback_anchor,
                now=_parse_cli_now(args.now),
            )
            print(json.dumps(rep, sort_keys=True))
            return EXIT_OK if rep.get("status") in ("ok", "busy") else EXIT_REFUSED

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
        err_doc: dict[str, Any] = {"status": "refused", "code": exc.code, "error": str(exc)}
        if exc.details:
            # R41 M1: At the CLI boundary the process exits immediately, so report post-exit owner as
            # `adopting_supervisor` while preserving `reaper_assigned` (in-process admission result)!
            cli_details = dict(exc.details)
            if cli_details.get("cancellation_pending") or cli_details.get("pin_helper_pid") is not None:
                cli_details["reaper_owner"] = "adopting_supervisor"
            err_doc["details"] = cli_details
        print(json.dumps(err_doc, sort_keys=True), file=sys.stderr)
        return exc.exit_code
    except Exception as exc:
        print(
            json.dumps(
                {"status": "refused", "code": "internal_error", "error": f"REFUSED: unexpected error: {exc}"},
                sort_keys=True,
            ),
            file=sys.stderr,
        )
        return EXIT_REFUSED


if __name__ == "__main__":
    raise SystemExit(main())
