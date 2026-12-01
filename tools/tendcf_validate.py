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
    bootstrap_owner_keys: tuple[str, ...] = ()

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


def _fsync_fd_strict(fd: int, *, label: str) -> None:
    try:
        os.fsync(fd)
    except OSError as exc:
        raise DeviceValidateError(f"REFUSED: fsync failed for {label}: {exc}", code="io_error") from exc


def _fsync_dir_fd_strict(fd: int, *, label: str) -> None:
    try:
        os.fsync(fd)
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
    """Create or verify an owned non-symlink directory with restricted permissions (never adopts foreign-owned dirs)."""
    euid = os.geteuid()
    try:
        st = os.lstat(os.fspath(path))
    except FileNotFoundError:
        try:
            path.mkdir(parents=True, mode=mode, exist_ok=False)
        except FileExistsError:
            pass
        except OSError as exc:
            raise DeviceValidateError(f"REFUSED: cannot create {label} {path}: {exc}", code="io_error") from exc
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
    except DeviceValidateError:
        raise
    except OSError as exc:
        raise DeviceValidateError(f"REFUSED: cannot chmod {label} {path}: {exc}", code="io_error") from exc
    finally:
        os.close(dfd)


def _assert_not_symlink_dir(path: Path, *, label: str) -> None:
    try:
        st = os.lstat(os.fspath(path))
    except OSError as exc:
        raise DeviceValidateError(f"REFUSED: cannot inspect {label} {path}: {exc}", code="integrity_error") from exc
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        raise DeviceValidateError(f"REFUSED: {label} {path} must be a real directory (not a symlink)", code="integrity_error")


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
    pfd = _open_dir_walk_fd(
        parent,
        label=f"parent of {fname}",
        require_owned=check_parent_owner,
        check_privileged_ancestors=check_privileged_ancestors,
        allow_final_symlink=False,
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
        os.close(pfd)


def _atomic_replace_symlink(link_path: Path, target_str: str, *, check_parent_owner: bool = True) -> None:
    """Atomically replace a symlink via a walked, pinned parent dir-fd + temp symlink + `os.replace` + parent `fsync`."""
    parent = link_path.parent
    lname = link_path.name
    if not lname or lname in (".", "..") or "/" in lname or "\x00" in lname:
        raise DeviceValidateError(f"REFUSED: invalid symlink name {lname!r}", code="usage_error", exit_code=EXIT_USAGE)
    pfd = _open_dir_walk_fd(
        parent,
        label=f"parent of symlink {lname}",
        require_owned=check_parent_owner,
        check_privileged_ancestors=True,
        allow_final_symlink=False,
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


@contextlib.contextmanager
def _acquire_state_lock(
    state_dir: Path,
    *,
    nonblocking: bool = False,
    timeout_seconds: float = 30.0,
) -> Iterator[bool]:
    """Acquire exclusive `flock` on `<state_dir>/lock` via pinned owned `state_dir` fd."""
    pfd = _open_owned_dir_fd(state_dir, label="state_dir", require_private=True)
    euid = os.geteuid()
    flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        try:
            fd = os.open("lock", flags, 0o600, dir_fd=pfd)
        except OSError as exc:
            raise DeviceValidateError(f"REFUSED: cannot open state lock {state_dir / 'lock'}: {exc}", code="io_error") from exc
    finally:
        os.close(pfd)

    acquired = False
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
            deadline = time.monotonic() + max(0.0, timeout_seconds)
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
        yield True
    finally:
        if acquired:
            try:
                fcntl.flock(fd, fcntl.LOCK_UN)
            except OSError:
                pass
        os.close(fd)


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


def extract_verified_policy_tar_bytes(tar_bytes: bytes, dest_dir: Path) -> tuple[int, int]:
    """Safely extract already-verified in-memory `policy-tree.tar` into fresh `dest_dir` with O(1) concurrent fds.

    Returns `(num_files, total_bytes)`.
    """
    entries = _parse_and_validate_policy_tar_bytes(tar_bytes)
    _ensure_owned_private_dir(dest_dir, mode=0o755, label="extracted policy dir")
    file_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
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


def verify_extracted_policy_tree(policy_dir: Path, tar_bytes: bytes) -> None:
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
    """Remove leftover `.tmp-*` or `.old-*` staging directories inside `<state_dir>/gen/` while holding state lock."""
    for name in list(os.listdir(os.fspath(gen_root))):
        if name.startswith((".tmp-", ".old-")):
            try:
                shutil.rmtree(os.fspath(gen_root / name), ignore_errors=True)
            except OSError:
                pass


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
    """Prune superseded committed generations under `<state_dir>/gen/`, keeping `keep_active` + newest predecessors (Fable L9)."""
    committed: list[tuple[int, str]] = []
    for name in os.listdir(os.fspath(gen_root)):
        if name == keep_active or not GEN_DIR_NAME_RE.match(name):
            continue
        ver = int(name.split("-", 1)[0])
        committed.append((ver, name))
    committed.sort(reverse=True)
    for _ver, old_name in committed[max(0, max_retained - 1) :]:
        try:
            shutil.rmtree(os.fspath(gen_root / old_name), ignore_errors=True)
        except OSError:
            pass


def verify_current_generation(
    state_dir: Path,
    *,
    config: DeviceConfig | None = None,
    hwm: Any | None = None,
    require_hwm_match: bool = True,
) -> tuple[str, GenerationMeta, dict[str, Any], bytes, bytes] | None:
    """Cryptographically verify active `current` generation from `hwm.json -> targets.json -> goal & tar -> policy/`.

    Enforces:
      - Missing `hwm.json` while `current` (or any committed generation) exists -> FAIL CLOSED (Astra H3 / Fable M2).
      - Durable `hwm.json` without `current` symlink (incomplete promotion) -> FAIL CLOSED when `require_hwm_match` (Astra L1).
      - Persisted `targets.json` SHA-256 == `hwm.targets_sha256` AND valid TUF `targets` signature against verified root (Astra H4).
      - `goal.json` and `policy-tree.tar` match signed `targets.json` length + SHA-256 entries AND `release-meta.json`.
      - Derives `meta.custom` from authenticated `targets.json` (so `release-meta.json` stays bounded; Astra M3).
      - Full v9 goal-file validation (with `enforce_push_only_consent=False` so an existing signed consented baseline
        authenticates cleanly for the downgrade check; Astra H4) + projection SHA-256 + strict `verify_extracted_policy_tree`.
    """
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
    gen_rel = ("gen", gen_name)
    meta_raw = _read_owned_state_file(abs_state, (*gen_rel, "release-meta.json"), max_bytes=262144, label="release-meta.json")
    targets_bytes = _read_owned_state_file(
        abs_state, (*gen_rel, "targets.json"), max_bytes=_TUF.MAX_METADATA_BYTES, label="targets.json"
    )
    goal_bytes = _read_owned_state_file(abs_state, (*gen_rel, "goal.json"), max_bytes=MAX_GOAL_FILE_BYTES, label="goal.json")
    tar_bytes = _read_owned_state_file(
        abs_state, (*gen_rel, "policy-tree.tar"), max_bytes=MAX_POLICY_TAR_TOTAL_BYTES, label="policy-tree.tar"
    )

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
        raise DeviceValidateError(str(exc), code="integrity_error") from exc

    tgt_custom = tgt_signed.get("custom")
    if not isinstance(tgt_custom, dict):
        raise DeviceValidateError("REFUSED: generation targets.json missing custom object", code="integrity_error")
    meta = GenerationMeta.from_bytes(meta_raw, custom=tgt_custom)
    expected_gen_name = f"{meta.release_version}-{meta.targets_sha256[:16]}"
    if gen_name != expected_gen_name:
        raise DeviceValidateError(
            f"REFUSED: current generation name {gen_name!r} != release-meta identity {expected_gen_name!r}",
            code="integrity_error",
        )
    if meta.host_id != cfg.host_id or not hmac.compare_digest(meta.host_key, cfg.host_key):
        raise DeviceValidateError("REFUSED: current generation host identity mismatches device-config.json", code="integrity_error")

    # Authenticate persisted targets.json against HWM and release-meta.json (Astra H4)!
    actual_targets_sha = _TUF.sha256_hex(targets_bytes)
    if not hmac.compare_digest(actual_targets_sha, meta.targets_sha256):
        raise DeviceValidateError("REFUSED: current generation targets.json SHA-256 mismatches release-meta.json", code="integrity_error")
    if require_hwm_match:
        if meta.release_version != hwm.targets_version or not hmac.compare_digest(actual_targets_sha, hwm.targets_sha256):
            raise DeviceValidateError(
                f"REFUSED: current generation v{meta.release_version} mismatches durable HWM v{hwm.targets_version}",
                code="integrity_error",
            )

    if tgt_signed.get("version") != meta.release_version:
        raise DeviceValidateError("REFUSED: generation targets.json version mismatches release-meta.json", code="integrity_error")
    signed_targets = tgt_signed.get("targets")
    if not isinstance(signed_targets, dict):
        raise DeviceValidateError("REFUSED: generation targets.json missing targets map", code="integrity_error")
    pol_entry = signed_targets.get("targets/policy-tree.tar")
    goal_entry = signed_targets.get(f"targets/{cfg.host_id}.goal.json")
    if not isinstance(pol_entry, dict) or not isinstance(goal_entry, dict):
        raise DeviceValidateError("REFUSED: generation targets.json missing policy-tree or host goal entry", code="integrity_error")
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
        raise DeviceValidateError("REFUSED: current generation policy-tree.tar mismatches signed targets.json", code="integrity_error")
    if (
        len(goal_bytes) != goal_exp_len
        or not isinstance(goal_exp_sha, str)
        or not hmac.compare_digest(_TUF.sha256_hex(goal_bytes), goal_exp_sha)
        or not hmac.compare_digest(_TUF.sha256_hex(goal_bytes), meta.goal_sha256)
    ):
        raise DeviceValidateError("REFUSED: current generation goal.json mismatches signed targets.json", code="integrity_error")

    goal_doc, projection_bytes = validate_device_goal_file(
        goal_bytes,
        expected_host_key=cfg.host_key,
        policy_tar_bytes=tar_bytes,
        max_schema_version=cfg.max_schema_version,
        expected_supervisor=cfg.expected_supervisor,
        enforce_push_only_consent=False,
    )
    if not hmac.compare_digest(_TUF.sha256_hex(projection_bytes), meta.projection_sha256):
        raise DeviceValidateError("REFUSED: re-projected host_specific.json SHA-256 mismatches release-meta.json", code="integrity_error")

    verify_extracted_policy_tree(abs_state / "gen" / gen_name / "policy", tar_bytes)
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


def _approval_paths(abs_state: Path) -> tuple[Path, Path, Path]:
    """Return `(approval_root, store_dir, anchor_path)` inside `<state_dir>/approval`."""
    approval_root = abs_state / "approval"
    return approval_root, approval_root / "replay-store", approval_root / "anchor" / "anchor.json"


def _is_approval_store_present(abs_state: Path) -> bool:
    """True when any persisted Step 9 approval store or rollback anchor exists under `<state_dir>/approval`."""
    _root, store_dir, anchor_path = _approval_paths(abs_state)
    return os.path.lexists(os.fspath(store_dir)) or os.path.lexists(os.fspath(anchor_path))


def _map_enforcement_error(exc: Exception) -> DeviceValidateError:
    if isinstance(exc, _AE.EnforcementError):
        return DeviceValidateError(f"REFUSED: {exc.code}: {exc.message}", code=exc.code)
    return DeviceValidateError(f"REFUSED: approval error: {exc}", code="approval_error")


def _open_approval_store(
    abs_state: Path,
    host_key: str,
    *,
    create_if_missing: bool = False,
    baseline_goal: dict[str, Any] | None = None,
) -> Any:
    """Open (or explicitly provision) the rollback-protected ReplayStore under `<state_dir>/approval`."""
    approval_root, store_dir, anchor_path = _approval_paths(abs_state)
    store_exists = os.path.lexists(os.fspath(store_dir))
    anchor_exists = os.path.lexists(os.fspath(anchor_path))

    if not store_exists and not anchor_exists:
        if not create_if_missing:
            raise DeviceValidateError(
                "REFUSED: approval replay store is not provisioned on this device",
                code="consent_required",
            )
        _ensure_owned_private_dir(approval_root, mode=0o700, label="approval")
        _ensure_owned_private_dir(store_dir, mode=0o700, label="approval replay-store")
        _ensure_owned_private_dir(anchor_path.parent, mode=0o700, label="approval anchor dir")
        try:
            store = _AE.ReplayStore.provision(
                store_dir,
                host_key,
                anchor=_AE.FileRollbackAnchor(anchor_path),
                baseline_goal=baseline_goal,
            )
            os.chmod(os.fspath(store_dir), 0o700)
            return store
        except _AE.EnforcementError as exc:
            raise _map_enforcement_error(exc) from exc

    # Verify private ownership of approval dirs before letting ReplayStore inspect them.
    os.close(_open_owned_dir_fd(approval_root, label="approval", require_private=True))
    if store_exists:
        os.close(_open_owned_dir_fd(store_dir, label="approval replay-store", require_private=True))
    if os.path.lexists(os.fspath(anchor_path.parent)):
        os.close(_open_owned_dir_fd(anchor_path.parent, label="approval anchor dir", require_private=True))
    try:
        return _AE.ReplayStore(store_dir, host_key, anchor=_AE.FileRollbackAnchor(anchor_path))
    except _AE.EnforcementError as exc:
        raise _map_enforcement_error(exc) from exc


def _check_approval_parity(
    store: Any,
    current_goal_doc: dict[str, Any] | None,
    *,
    allow_pending: bool = False,
) -> dict[str, Any]:
    """Verify ReplayStore integrity, pending-actuation state, and baseline parity against `current/goal.json`."""
    try:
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
    return snap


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


def _commit_verified_generation_locked(
    abs_state: Path,
    vc: _VerifiedRelease,
    *,
    current_time: datetime.datetime,
    projection_out: Path | None,
    policy_symlink: Path | None,
    after_current_swap_hook: Any | None = None,
) -> dict[str, Any]:
    """Atomically commit a verified release generation (`roots/ -> hwm.json -> trusted-root -> gen -> current`)."""
    roots_dir = abs_state / "roots"
    hwm_path = abs_state / "hwm.json"

    def _commit_root_and_hwm() -> bool:
        if vc.root_rotated:
            _ensure_owned_private_dir(roots_dir, mode=0o700, label="roots")
            for idx_r, rbytes in enumerate(vc.root_updates, start=vc.cur_root.version + 1):
                _atomic_write_file_strict(roots_dir / f"{idx_r}.root.json", rbytes, mode=0o600)
        hwm_changed = vc.prev_hwm != vc.verified.next_high_water_mark
        if hwm_changed:
            try:
                _TUF.save_high_water_mark(
                    hwm_path,
                    vc.verified.next_high_water_mark,
                    expected_previous=vc.prev_hwm,
                    require_expected_match=True,
                )
            except _TUF.TufReleaseError as exc:
                raise DeviceValidateError(str(exc), code="tuf_error") from exc
        if vc.root_rotated:
            _atomic_write_file_strict(abs_state / "trusted-root.json", vc.verified.root.raw_bytes, mode=0o600)
        return hwm_changed

    if vc.same_release_as_hwm and vc.current_already_matches:
        hwm_changed = _commit_root_and_hwm()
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
    _ensure_owned_private_dir(gen_root, mode=0o700, label="gen")
    _cleanup_stale_tmp_generations(gen_root)
    final_gen_dir = gen_root / vc.gen_name
    stage_dir = gen_root / f".tmp-{vc.gen_name}-{os.getpid()}-{secrets.token_hex(6)}"
    _ensure_owned_private_dir(stage_dir, mode=0o700, label="stage dir")
    old_aside_dir: Path | None = None
    try:
        _atomic_write_file_strict(stage_dir / "targets.json", vc.verified.targets.raw_bytes, mode=0o600)
        _atomic_write_file_strict(stage_dir / "goal.json", vc.goal_bytes, mode=0o600)
        _atomic_write_file_strict(stage_dir / "policy-tree.tar", vc.policy_tar_bytes, mode=0o600)
        extract_verified_policy_tar_bytes(vc.policy_tar_bytes, stage_dir / "policy")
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
        _atomic_write_file_strict(
            stage_dir / "release-meta.json",
            _TUF.jcs_bytes(gen_meta.to_persisted_dict()),
            mode=0o600,
        )
        _fsync_dir_strict(stage_dir)

        _commit_root_and_hwm()
        if os.path.lexists(os.fspath(final_gen_dir)):
            old_aside_dir = gen_root / f".old-{vc.gen_name}-{os.getpid()}-{secrets.token_hex(6)}"
            os.replace(os.fspath(final_gen_dir), os.fspath(old_aside_dir))
        os.replace(os.fspath(stage_dir), os.fspath(final_gen_dir))
        _fsync_dir_strict(gen_root)
    except BaseException:
        shutil.rmtree(os.fspath(stage_dir), ignore_errors=True)
        if old_aside_dir is not None and not os.path.lexists(os.fspath(final_gen_dir)):
            try:
                os.replace(os.fspath(old_aside_dir), os.fspath(final_gen_dir))
            except OSError:
                pass
        raise
    if old_aside_dir is not None:
        shutil.rmtree(os.fspath(old_aside_dir), ignore_errors=True)

    _atomic_replace_symlink(abs_state / "current", f"gen/{vc.gen_name}")
    _prune_old_generations(gen_root, keep_active=vc.gen_name)
    if after_current_swap_hook is not None:
        after_current_swap_hook()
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
    lock_timeout: float = 30.0,
    record_rejects: bool = True,
    now: datetime.datetime | None = None,
) -> dict[str, Any]:
    """Verify a signed TUF release (directory or per-host bundle) and atomically apply it to `<state_dir>`."""
    current_time = now or datetime.datetime.now(datetime.timezone.utc)
    abs_state = _resolve_state_dir(state_dir, must_exist=True)

    with _staged_release_dir(
        abs_state,
        release_source=release_source,
        is_bundle=is_bundle,
        read_only=dry_run,
        lock_timeout=lock_timeout,
    ) as (cfg_pre, release_dir, exclude_name):
        with _acquire_state_lock(abs_state, nonblocking=False, timeout_seconds=lock_timeout):
            if not dry_run:
                _cleanup_abandoned_staging(
                    abs_state / "staging",
                    exclude_name=exclude_name,
                    nonblocking=True,
                )
            try:
                # Once Step 9 consent enforcement has provisioned an approval store on this host,
                # push-only `apply` MUST fail closed so ReplayStore baseline and `current` cannot desync.
                if not dry_run and _is_approval_store_present(abs_state):
                    raise DeviceValidateError(
                        "REFUSED: device has an active Step 9 approval store; use `propose` + `accept` instead of push-only `apply`",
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
                    projection_out=projection_out,
                    policy_symlink=policy_symlink,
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


def render_change_briefing(
    vc: _VerifiedRelease,
    *,
    baseline_goal: dict[str, Any] | None,
    diff: dict[str, Any] | None,
    ceremony_class: str,
) -> tuple[dict[str, Any], str]:
    """Build a deterministic, pure-stdlib Step 9 briefing document and its JCS SHA-256 digest."""
    is_first = baseline_goal is None
    baseline_sha = _AE.canonical_sha256(baseline_goal) if baseline_goal is not None else None
    proposed_sha = _AE.canonical_sha256(vc.goal_doc)
    tp = vc.goal_doc["domains"]["device-trust"]["entries"]["trust-policy"]["consent"]
    summary_lines: list[str] = [
        f"Host: {vc.cfg.host_id} ({vc.cfg.host_key})",
        f"Release: v{vc.prev_hwm.targets_version if vc.prev_hwm is not None else 0} -> v{vc.rel_ver}",
        f"Mode: {'first adoption' if is_first else 'update'} (ceremony_class={ceremony_class})",
        f"Trust policy: tier={tp['tier']}, local_yes_required={str(tp['local_yes_required']).lower()}",
    ]
    if diff is not None:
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
        "baseline_sha256": baseline_sha,
        "proposed_sha256": proposed_sha,
        "ceremony_class": ceremony_class,
        "is_first_adoption": is_first,
        "consent_tier": tp["tier"],
        "local_yes_required": tp["local_yes_required"],
        "diff": diff,
        "summary": summary_lines,
    }
    return briefing_doc, _AE.canonical_sha256(briefing_doc)


def propose_release(
    state_dir: Path,
    *,
    release_source: Path | bytes,
    is_bundle: bool = False,
    revoked_versions: Sequence[int] = (),
    lock_timeout: float = 30.0,
    now: datetime.datetime | None = None,
) -> dict[str, Any]:
    """Step 9 `propose`: verify TUF + goal file, compute authoritative diff + briefing, and issue a single-use nonce.

    Never promotes `current`, `hwm.json`, `trusted-root.json`, or `projection_out`.
    """
    current_time = now or datetime.datetime.now(datetime.timezone.utc)
    abs_state = _resolve_state_dir(state_dir, must_exist=True)

    with _staged_release_dir(
        abs_state,
        release_source=release_source,
        is_bundle=is_bundle,
        read_only=False,
        lock_timeout=lock_timeout,
    ) as (cfg_pre, release_dir, exclude_name):
        with _acquire_state_lock(abs_state, nonblocking=False, timeout_seconds=lock_timeout):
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
            store = _open_approval_store(
                abs_state,
                vc.cfg.host_key,
                create_if_missing=True,
                baseline_goal=vc.prior_goal_doc,
            )
            _check_approval_parity(store, vc.prior_goal_doc, allow_pending=False)
            enforcer = _AE.ApprovalEnforcer(vc.cfg.host_key, store)

            baseline_goal = vc.prior_goal_doc
            proposed_sha = _AE.canonical_sha256(vc.goal_doc)
            baseline_sha = _AE.canonical_sha256(baseline_goal) if baseline_goal is not None else None

            if vc.same_release_as_hwm and vc.current_already_matches:
                return {
                    **vc.result_base,
                    "status": "already_applied",
                    "baseline_sha256": baseline_sha,
                    "proposed_sha256": proposed_sha,
                    "requires_consent": _goal_requires_local_consent(vc.goal_doc),
                }

            if baseline_goal is None:
                diff = None
                ceremony_class = "baseline"
            else:
                try:
                    diff = _AE.compute_authoritative_diff(baseline_goal, vc.goal_doc, vc.cfg.host_key)
                    ceremony_class, _classes = _AE.analyze_diff_classes(diff)
                except _AE.EnforcementError as exc:
                    raise _map_enforcement_error(exc) from exc

            briefing_doc, briefing_sha = render_change_briefing(
                vc,
                baseline_goal=baseline_goal,
                diff=diff,
                ceremony_class=ceremony_class,
            )
            try:
                nonce = enforcer.issue_per_change_nonce(
                    proposed_sha256=proposed_sha,
                    ceremony_class=ceremony_class,
                    now_utc=current_time,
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


def accept_release(
    state_dir: Path,
    *,
    release_source: Path | bytes,
    record_bytes: bytes,
    is_bundle: bool = False,
    projection_out: Path | None = None,
    policy_symlink: Path | None = None,
    revoked_versions: Sequence[int] = (),
    lock_timeout: float = 30.0,
    record_rejects: bool = True,
    now: datetime.datetime | None = None,
    now_mono: float | None = None,
    boot_epoch: str | None = None,
    display_confirmed: bool = False,
    is_readoption: bool = False,
    before_replace_hook: Any | None = None,
    before_anchor_hook: Any | None = None,
    before_apply_hook: Any | None = None,
    after_current_swap_hook: Any | None = None,
    before_publish_hook: Any | None = None,
) -> dict[str, Any]:
    """Step 9 `accept`: verify signed TUF release, enforce signed approval record via `approval_enforce.py`, and activate atomically."""
    current_time = now or datetime.datetime.now(datetime.timezone.utc)
    abs_state = _resolve_state_dir(state_dir, must_exist=True)

    with _staged_release_dir(
        abs_state,
        release_source=release_source,
        is_bundle=is_bundle,
        read_only=False,
        lock_timeout=lock_timeout,
    ) as (cfg_pre, release_dir, exclude_name):
        with _acquire_state_lock(abs_state, nonblocking=False, timeout_seconds=lock_timeout):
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
                    current_time=current_time,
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
                    vc.cfg.host_key,
                    create_if_missing=False,
                )
                _check_approval_parity(store, vc.prior_goal_doc, allow_pending=False)

                commit_result_box: list[dict[str, Any]] = []

                def _actuate_verified(_approved_goal: dict[str, Any]) -> None:
                    commit_result_box.append(
                        _commit_verified_generation_locked(
                            abs_state,
                            vc,
                            current_time=current_time,
                            projection_out=projection_out,
                            policy_symlink=policy_symlink,
                            after_current_swap_hook=after_current_swap_hook,
                        )
                    )

                enforcer = _AE.ApprovalEnforcer(
                    vc.cfg.host_key,
                    store,
                    apply_callback=_actuate_verified,
                )

                authoritative_diff: dict[str, Any] | None = None
                if vc.prior_goal_doc is not None:
                    try:
                        authoritative_diff = _AE.compute_authoritative_diff(
                            vc.prior_goal_doc, vc.goal_doc, vc.cfg.host_key
                        )
                    except _AE.EnforcementError as exc:
                        raise _map_enforcement_error(exc) from exc

                try:
                    if record_kind == "per-change":
                        res = enforcer.process_per_change(
                            record_bytes,
                            proposed_goal=vc.goal_doc,
                            diff=authoritative_diff,
                            now_utc=current_time,
                            bootstrap_owner_keys=vc.cfg.bootstrap_owner_keys,
                            is_readoption=is_readoption,
                            before_replace_hook=before_replace_hook,
                            before_anchor_hook=before_anchor_hook,
                            before_apply_hook=before_apply_hook,
                            before_publish_hook=before_publish_hook,
                        )
                        if res.decision == "applied":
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
                    app_res = enforcer.process_standing_application(
                        record_bytes,
                        proposed_goal=vc.goal_doc,
                        diff=authoritative_diff,
                        now_utc=current_time,
                        now_mono=now_mono,
                        boot_epoch=boot_epoch,
                        display_confirmed=display_confirmed,
                        is_readoption=is_readoption,
                        before_replace_hook=before_replace_hook,
                        before_anchor_hook=before_anchor_hook,
                        before_apply_hook=before_apply_hook,
                        before_publish_hook=before_publish_hook,
                    )
                    if app_res.decision == "applied":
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
    lock_timeout: float = 30.0,
    now: datetime.datetime | None = None,
) -> dict[str, Any]:
    """Issue a single-use standing-enrollment ceremony nonce against `<state_dir>/approval`."""
    current_time = now or datetime.datetime.now(datetime.timezone.utc)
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
        store = _open_approval_store(abs_state, cfg.host_key, create_if_missing=True, baseline_goal=prior_goal_doc)
        _check_approval_parity(store, prior_goal_doc, allow_pending=False)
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
                now_utc=current_time,
            )
        except _AE.EnforcementError as exc:
            raise _map_enforcement_error(exc) from exc
        return {"status": "issued", "host_key": cfg.host_key, "grant_id": grant_id, "nonce": nonce}


def enroll_standing_grant(
    state_dir: Path,
    *,
    record_bytes: bytes,
    lock_timeout: float = 30.0,
    record_rejects: bool = True,
    now: datetime.datetime | None = None,
) -> dict[str, Any]:
    """Process a signed `standing-enrollment` (active grant, Option B redelivery, or revocation)."""
    current_time = now or datetime.datetime.now(datetime.timezone.utc)
    abs_state = _resolve_state_dir(state_dir, must_exist=True)
    with _acquire_state_lock(abs_state, nonblocking=False, timeout_seconds=lock_timeout):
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
            store = _open_approval_store(abs_state, cfg.host_key, create_if_missing=False)
            _check_approval_parity(store, prior_goal_doc, allow_pending=False)
            enforcer = _AE.ApprovalEnforcer(cfg.host_key, store)
            try:
                receipt = enforcer.process_enrollment(record_bytes, now_utc=current_time)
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


def reconcile_device_actuation(
    state_dir: Path,
    *,
    applied: str = "auto",
    actuation_id: str | None = None,
    projection_out: Path | None = None,
    policy_symlink: Path | None = None,
    lock_timeout: float = 30.0,
) -> dict[str, Any]:
    """Reconcile a crash-interrupted Step 9 actuation against verified on-device state.

    When `applied == "auto"`, inspects `hwm.json`, `current`, and optional `projection_out`:
      - Verified `current` matches `pending_actuation.proposed_sha256` -> converges optional
        `projection_out` / `policy_symlink` to `current` and promotes (`applied_on_device=True`).
      - Clean prior baseline intact (verified `current` matches `baseline_sha256`, or cleanly
        absent on first adoption with no `hwm.json`, no committed generations, and no
        `projection_out`) -> aborts pending actuation (`applied_on_device=False`).
      - Any damaged, partial, or inconsistent state -> FAILS CLOSED with `reconcile_ambiguous`.
    """
    if applied not in ("auto", "true", "false"):
        raise DeviceValidateError(
            f"REFUSED: reconcile --applied must be auto, true, or false (got {applied!r})",
            code="usage_error",
            exit_code=EXIT_USAGE,
        )
    abs_state = _resolve_state_dir(state_dir, must_exist=True)
    with _acquire_state_lock(abs_state, nonblocking=False, timeout_seconds=lock_timeout):
        cfg = _load_device_config(abs_state)
        if not _is_approval_store_present(abs_state):
            return {"status": "none", "pending_actuation": None}
        store = _open_approval_store(abs_state, cfg.host_key, create_if_missing=False)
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
        target_id = actuation_id or pa["actuation_id"]
        enforcer = _AE.ApprovalEnforcer(cfg.host_key, store)

        if applied in ("true", "false"):
            applied_bool = applied == "true"
            observed_basis = "explicit_override"
        else:
            # Inspect actual on-device state to decide `applied_on_device` authoritatively.
            hwm_path = abs_state / "hwm.json"
            hwm: Any | None = None
            hwm_error: str | None = None
            if os.path.lexists(os.fspath(hwm_path)):
                try:
                    hwm_raw = _read_owned_state_file(abs_state, ("hwm.json",), max_bytes=65536, label="hwm.json")
                    hwm = _TUF.HighWaterMarkState.from_bytes(hwm_raw)
                except (DeviceValidateError, _TUF.TufReleaseError) as exc:
                    hwm_error = str(exc)

            current = None
            current_error: str | None = None
            if hwm_error is None:
                try:
                    current = verify_current_generation(abs_state, config=cfg, hwm=hwm, require_hwm_match=True)
                except DeviceValidateError as exc:
                    current_error = str(exc)

            if hwm_error is not None or current_error is not None:
                raise DeviceValidateError(
                    f"REFUSED: cannot auto-reconcile pending actuation {pa['actuation_id']}: "
                    f"on-device state is partial or damaged (hwm_error={hwm_error!r}, current_error={current_error!r}); "
                    "repair or re-verify device state before reconciling",
                    code="reconcile_ambiguous",
                )

            proposed_sha = pa["proposed_sha256"]
            baseline_sha = pa["baseline_sha256"]
            current_sha = _AE.canonical_sha256(current[2]) if current is not None else None

            if current is not None and hmac.compare_digest(current_sha or "", proposed_sha):
                # Verified `current` already matches the approved proposal; converge optional outputs before promoting.
                if projection_out is not None:
                    _atomic_write_file_strict(projection_out, current[4], mode=0o600, check_parent_owner=False)
                if policy_symlink is not None:
                    _atomic_replace_symlink(
                        policy_symlink,
                        str(abs_state / "current" / "policy"),
                        check_parent_owner=False,
                    )
                applied_bool = True
                observed_basis = "verified_current_matches_proposed"
            elif (
                baseline_sha is None
                and current is None
                and hwm is None
                and not _has_any_committed_generation(abs_state)
                and (projection_out is None or not os.path.lexists(os.fspath(projection_out)))
            ):
                applied_bool = False
                observed_basis = "verified_uninitialized_before_first_adoption"
            elif (
                baseline_sha is not None
                and current is not None
                and hmac.compare_digest(current_sha or "", baseline_sha)
            ):
                if projection_out is not None and os.path.lexists(os.fspath(projection_out)):
                    try:
                        proj_disk = _TUF.read_regular_file_nofollow(
                            projection_out, max_bytes=MAX_GOAL_FILE_BYTES, label="projection_out"
                        )
                    except _TUF.TufReleaseError as exc:
                        raise DeviceValidateError(
                            f"REFUSED: cannot auto-reconcile: unreadable projection_out ({exc})",
                            code="reconcile_ambiguous",
                        ) from exc
                    if not hmac.compare_digest(proj_disk, current[4]):
                        raise DeviceValidateError(
                            "REFUSED: cannot auto-reconcile: projection_out diverges from verified baseline generation",
                            code="reconcile_ambiguous",
                        )
                applied_bool = False
                observed_basis = "verified_current_matches_baseline"
            else:
                raise DeviceValidateError(
                    f"REFUSED: cannot auto-reconcile pending actuation {pa['actuation_id']}: "
                    f"observed current goal {current_sha!r} matches neither proposed {proposed_sha!r} nor baseline {baseline_sha!r}",
                    code="reconcile_ambiguous",
                )

        try:
            rec_out = enforcer.reconcile_pending_actuation(target_id, applied_on_device=applied_bool)
        except _AE.EnforcementError as exc:
            raise _map_enforcement_error(exc) from exc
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


def get_device_status(state_dir: Path) -> dict[str, Any]:
    """Read-only status report including full cryptographic integrity check of the active `current` generation."""
    abs_state = _resolve_state_dir(state_dir, must_exist=True)
    with _acquire_state_lock_readonly(abs_state) as locked:
        if not locked:
            return {
                "status": "busy",
                "state_dir": str(abs_state),
                "integrity_verified": False,
                "reason": "state lock held by active apply or run",
            }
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
        approval_present = _is_approval_store_present(abs_state)
        if _goal_requires_local_consent(current_goal_doc) and not approval_present:
            raise DeviceValidateError(
                "REFUSED: active consented generation is missing its Step 9 approval store",
                code="consent_required",
            )
        approval_summary: dict[str, Any] = {"provisioned": False}
        if approval_present:
            store = _open_approval_store(abs_state, cfg.host_key, create_if_missing=False)
            snap = _check_approval_parity(store, current_goal_doc, allow_pending=True)
            pa = snap.get("pending_actuation")
            approval_summary = {
                "provisioned": True,
                "applied_baseline_sha256": snap.get("applied_baseline_sha256"),
                "pending_actuation_id": pa["actuation_id"] if isinstance(pa, dict) else None,
                "pending_proposed_sha256": pa["proposed_sha256"] if isinstance(pa, dict) else None,
                "active_grants": len(snap.get("active_grants", {})),
                "persisted_rejects": len(snap.get("persisted_rejects", {})),
            }
        return {
            "status": "ok",
            "state_dir": str(abs_state),
            "host_id": cfg.host_id,
            "host_key": cfg.host_key,
            "max_schema_version": cfg.max_schema_version,
            "expected_supervisor": cfg.expected_supervisor,
            "bootstrap_owner_keys": list(cfg.bootstrap_owner_keys),
            "root_version": eff_root.version,
            "root_sha256": eff_root.sha256,
            "high_water_mark": hwm.to_dict() if hwm is not None else None,
            "current_generation": current[0] if current is not None else None,
            "current_meta": current[1].to_dict() if current is not None else None,
            "approval_store": approval_summary,
            "integrity_verified": True,
        }


# ---------------------------------------------------------------------------
# Convergence wrapper (`run`) with pre-launch signal mask & group cleanup
# ---------------------------------------------------------------------------


def _pgroup_alive(pgid: int) -> bool:
    try:
        os.killpg(pgid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False


def _terminate_process_group(pgid: int, proc: subprocess.Popen[Any]) -> None:
    """Escalate SIGINT -> SIGTERM -> SIGKILL across the ENTIRE process group (tracking group liveness, not just leader!)."""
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
            elif not _pgroup_alive(pgid):
                return
            else:
                time.sleep(min(0.05, max(0.005, deadline - time.monotonic())))
        if proc.poll() is not None and not _pgroup_alive(pgid):
            return
    if proc.poll() is None:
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
    """Non-blocking `flock` convergence wrapper (`tendcf-validate-proposal-2026-11-03.md` §1)."""
    if not command:
        raise DeviceValidateError("REFUSED: run requires a child command after '--'", code="usage_error", exit_code=EXIT_USAGE)
    if timeout_seconds <= 0:
        raise DeviceValidateError("REFUSED: --timeout must be > 0", code="usage_error", exit_code=EXIT_USAGE)

    abs_state = _resolve_state_dir(state_dir, must_exist=True)
    with _acquire_state_lock(abs_state, nonblocking=True) as locked:
        if not locked:
            return EXIT_OK, {"status": "locked_skip", "reason": "state lock held by another run or apply"}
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
        # Step 9 "approved equals applied" gate:
        # 1) A consented / local_yes_required active generation MUST have a valid approval store.
        # 2) Whenever an approval store exists, refuse to launch cf-agent if pending_actuation is
        #    unreconciled, store integrity/rollback fails, or store baseline mismatches `current/goal.json`.
        approval_present = _is_approval_store_present(abs_state)
        if _goal_requires_local_consent(goal_doc) and not approval_present:
            raise DeviceValidateError(
                "REFUSED: consented active generation requires a valid Step 9 approval store before running cf-agent",
                code="consent_required",
            )
        if approval_present:
            store = _open_approval_store(abs_state, cfg.host_key, create_if_missing=False)
            _check_approval_parity(store, goal_doc, allow_pending=False)
        _atomic_write_file_strict(projection_out, projection_bytes, mode=0o600, check_parent_owner=False)
        if policy_symlink is not None:
            _atomic_replace_symlink(
                policy_symlink,
                str(abs_state / "current" / "policy"),
                check_parent_owner=False,
            )

        # Astra M2 + Fable L2: install forwarding handlers BEFORE Popen so no signal can terminate
        # the wrapper and orphan the child in the launch window, WITHOUT masking signals via
        # pthread_sigmask (which POSIX would inherit across execve into the child!). Any signal
        # arriving before child_pgid_box[0] is published is queued in early_signals and forwarded
        # immediately once proc.pid is known.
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
        proc: subprocess.Popen[Any] | None = None
        timed_out = False
        try:
            for sig in fwd_sigs:
                prev_handlers[sig] = signal.getsignal(sig)
                signal.signal(sig, _forward_sig)
            try:
                proc = subprocess.Popen(
                    list(command),
                    start_new_session=True,
                    close_fds=True,
                )
            except OSError as exc:
                raise DeviceValidateError(f"REFUSED: failed to launch child command: {exc}", code="io_error") from exc
            child_pgid_box[0] = proc.pid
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
            if proc is not None:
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

        report = {
            "status": "timeout" if timed_out else ("ok" if rc == 0 else "child_failed"),
            "complete": (not timed_out) and (not received_signal) and (raw_rc >= 0),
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
    p_init.add_argument(
        "--bootstrap-owner-key",
        action="append",
        default=[],
        help="Authorized bootstrap owner ed25519 key for Step 9 first adoption (repeatable)",
    )
    p_init.add_argument("--now", default=None)

    for cname, chelp in (
        ("verify", "Read-only TUF + goal-file + policy-tree verification (no state mutations)"),
        ("apply", "Verify and atomically apply a signed operator/managed release (Step 6 push-only)"),
        ("propose", "Step 9: verify release, compute authoritative diff + briefing, and issue single-use nonce"),
        ("accept", "Step 9: verify release + signed approval record and atomically activate on accept"),
    ):
        p = sub.add_parser(cname, help=chelp)
        p.add_argument("--state-dir", type=Path, required=True)
        src = p.add_mutually_exclusive_group(required=True)
        src.add_argument("--release-dir", type=Path)
        src.add_argument("--bundle", help="Path to per-host bundle tar, or '-' to read from stdin")
        if cname in ("verify", "apply", "accept"):
            p.add_argument("--projection-out", type=Path, default=None)
            p.add_argument("--policy-symlink", type=Path, default=None)
        p.add_argument("--revoked-versions", default=None, help="Comma-separated revoked release versions")
        p.add_argument("--lock-timeout", type=float, default=30.0)
        p.add_argument("--now", default=None)
        if cname == "apply":
            p.add_argument("--dry-run", action="store_true")
        if cname == "accept":
            p.add_argument("--record", type=Path, required=True, help="Signed approval record JSON file")
            p.add_argument("--is-readoption", action="store_true")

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
    p_enonce.add_argument("--lock-timeout", type=float, default=30.0)
    p_enonce.add_argument("--now", default=None)

    p_enroll = sub.add_parser("enroll", help="Step 9: process signed standing-enrollment (grant or revocation)")
    p_enroll.add_argument("--state-dir", type=Path, required=True)
    p_enroll.add_argument("--record", type=Path, required=True)
    p_enroll.add_argument("--lock-timeout", type=float, default=30.0)
    p_enroll.add_argument("--now", default=None)

    p_rec = sub.add_parser("reconcile", help="Step 9: reconcile interrupted pending actuation against observed device state")
    p_rec.add_argument("--state-dir", type=Path, required=True)
    p_rec.add_argument("--applied", choices=("auto", "true", "false"), default="auto")
    p_rec.add_argument("--actuation-id", default=None)
    p_rec.add_argument("--projection-out", type=Path, default=None)
    p_rec.add_argument("--policy-symlink", type=Path, default=None)
    p_rec.add_argument("--lock-timeout", type=float, default=30.0)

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
                bootstrap_owner_keys=args.bootstrap_owner_key,
                now=_parse_cli_now(args.now),
            )
            print(json.dumps(rep, sort_keys=True))
            return EXIT_OK

        if args.cmd in ("verify", "apply", "propose", "accept"):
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
                    lock_timeout=args.lock_timeout,
                    now=_parse_cli_now(args.now),
                )
            else:
                try:
                    rec_bytes = _TUF.read_regular_file_nofollow(
                        args.record, max_bytes=MAX_APPROVAL_RECORD_BYTES, label="approval record"
                    )
                except _TUF.TufReleaseError as exc:
                    raise DeviceValidateError(str(exc), code="io_error") from exc
                rep = accept_release(
                    args.state_dir,
                    release_source=source,
                    record_bytes=rec_bytes,
                    is_bundle=is_bundle,
                    projection_out=args.projection_out,
                    policy_symlink=args.policy_symlink,
                    revoked_versions=_parse_revoked_versions(args.revoked_versions),
                    lock_timeout=args.lock_timeout,
                    record_rejects=True,
                    now=_parse_cli_now(args.now),
                    is_readoption=bool(args.is_readoption),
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
                lock_timeout=args.lock_timeout,
                now=_parse_cli_now(args.now),
            )
            print(json.dumps(rep, sort_keys=True))
            return EXIT_OK

        if args.cmd == "enroll":
            try:
                rec_bytes = _TUF.read_regular_file_nofollow(
                    args.record, max_bytes=MAX_APPROVAL_RECORD_BYTES, label="enrollment record"
                )
            except _TUF.TufReleaseError as exc:
                raise DeviceValidateError(str(exc), code="io_error") from exc
            rep = enroll_standing_grant(
                args.state_dir,
                record_bytes=rec_bytes,
                lock_timeout=args.lock_timeout,
                record_rejects=True,
                now=_parse_cli_now(args.now),
            )
            print(json.dumps(rep, sort_keys=True))
            return EXIT_OK

        if args.cmd == "reconcile":
            rep = reconcile_device_actuation(
                args.state_dir,
                applied=args.applied,
                actuation_id=args.actuation_id,
                projection_out=args.projection_out,
                policy_symlink=args.policy_symlink,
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
