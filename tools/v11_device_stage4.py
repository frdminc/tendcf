#!/usr/bin/env python3
"""Pure-stdlib Stage 4 Schema v11 device-validator primitives (frdminc/tendcf#156 PR B2).

Runs under `python3 -I -S -W error` with zero third-party dependencies and is
lazily loaded by `tools/tendcf_validate.py` ONLY when Schema v11 releases or
`doctor` run (keeping standalone v9 installs and 4-file verifier bundles 100%
self-contained).

Implements:
  1. Strict raw-USTAR + deterministic `artifact-tree` archive validation
     (`parse_and_validate_tree_archive`, M1/M2): raw 512-byte header prescan
     rejecting PAX/GNU extensions, trailing non-NUL garbage, links, devices,
     FIFOs, special bits, world-writable input modes, UCD 14.0/NFC violations,
     and unified Darwin-casefold collisions across all explicit members AND
     implicit parent directory components.
  2. Pinned-descriptor quarantine/retain content store (`verify_and_quarantine_v11_targets`,
     `stage_v11_release_content`, H5/H6/M5): bounded aggregate release budget,
     file-backed quarantine, pinned `state_dfd -> child_dfd` chain with
     `(st_dev, mnt_id)` mount-boundary checks, immutable `0555`/`0444` generation
     extraction via pinned `dir_fd`s, and mount-aware `dir_fd`-only cleanup.
  3. Bounded unified UTF-8 briefing renderer (`render_v11_briefing_annotations`,
     O-1/O-2/G-2/G-4/D5/M4/M5): line-ending-preserving incremental diffs with
     strict memory/output caps, literal `"content not bound"` for `dev_path`,
     and literal `"will be removed (skipped if repointed)"` for dropped
     generation-bound symlinks.
  4. Normative Darwin `O_NOFOLLOW` + `fcntl.F_GETPATH` (1024-byte returned buffer,
     H1) + `(st_dev, st_ino)` parent verification (`open_parent_nofollow_verified`,
     H3): real OS `pwd.getpwnam` home resolution, per-entry anti-escalation check
     (`declared ordinary` -> `resolved privileged` always refused), and
     validator-state protection before any `mkdir`.
  5. Safe user-scope actuation (`apply_v11_user_entries`, H2/H4/H7/H8/M3/M7/M9):
     numeric `owner`/`group` resolution and `fchown`/`lchown` before publish,
     ancestor traversability verification for cross-user generation targets,
     claim-then-reverify-then-unlink for G-6 symlink tombstones / file tombstones /
     D5 sweep, WAL pre-publish `managed-links.tsv` durability before `os.replace`,
     same-device identity-verified backups strictly under
     `<state_dir>/backups/`, `overwrite` refusing real directories, missing-parent
     tombstone convergence, guarded sweep retaining unresolved rows & hashes, and
     retained-generation-aware GC.
  6. Strictly read-only `doctor` (`run_v11_doctor`, zero mutation, exit `0`/`1`):
     verifies type, hardlink count, numeric owner/group, mode, content SHA-256,
     symlink target, generation traversability, tombstones, orphaned ledger rows,
     and target-based `comprehensive` extra-managed-link audit respecting
     `link-writer` claims and ignoring foreign links.
"""

from __future__ import annotations

import ctypes
import datetime
import difflib
import errno
import fcntl
import grp
import hashlib
import hmac
import importlib.util
import io
import json
import os
import pwd
import re
import secrets
import stat
import sys
import tarfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Collection, Mapping, Sequence


class V11Stage4Error(ValueError):
    """Structured fail-closed error raised by Stage 4 v11 device operations."""

    def __init__(self, message: str, *, code: str = "v11_stage4_error") -> None:
        super().__init__(f"{code}: {message}")
        self.code = code
        self.detail = message


def _load_sibling(module_name: str, filename: str) -> Any:
    existing = sys.modules.get(module_name)
    if existing is not None:
        return existing
    path = Path(__file__).resolve().with_name(filename)
    if not path.is_file():
        raise V11Stage4Error(f"missing sibling module {filename} at {path}", code="missing_sibling")
    spec = importlib.util.spec_from_file_location(module_name, path)
    if spec is None or spec.loader is None:
        raise V11Stage4Error(f"unable to load sibling module {path}", code="missing_sibling")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = mod
    try:
        spec.loader.exec_module(mod)
    except BaseException:
        sys.modules.pop(module_name, None)
        raise
    return mod


_V11C = _load_sibling("_tendcf_v11_contract", "v11_contract.py")
_TUF = _load_sibling("_tendcf_tuf_release", "tuf_release.py")

MAX_DIFF_LINES_PER_FILE = 200
MAX_DIFF_BYTES_PER_FILE = 16 * 1024
MAX_DIFF_INPUT_BYTES = 256 * 1024
MAX_BRIEFING_TOTAL_DIFF_BYTES = 128 * 1024
MAX_MANAGED_LINKS_BYTES = 8 * 1024 * 1024
MAX_TOMBSTONE_CONTEXT_BYTES = 16 * 1024 * 1024
MAX_RELEASE_V11_TOTAL_BYTES = 512 * 1024 * 1024
MAX_TREE_MEMBERS = 65536
MAX_TREE_DEPTH = 64
GEN_DIR_BASENAME_RE = re.compile(r"\Asha256-([0-9a-f]{64})\Z")
_GEN_GC_STAGING_RE = re.compile(r"\A\.gc-sha256-([0-9a-f]{64})-[0-9]+-[0-9a-f]{12}\Z")
BLOB_BASENAME_RE = re.compile(r"\Asha256-([0-9a-f]{64})\Z")
TREE_TAR_BASENAME_RE = re.compile(r"\Asha256-([0-9a-f]{64})\.tar\Z")
_LEGACY_QCLAIM_NAME_RE = re.compile(r"\A\.qclaim-[0-9]+-[0-9a-f]{12}\Z")
_GEN_BIND_TMP_NAME_RE = _TUF.GEN_BIND_TMP_NAME_RE
_PARENT_STAGE_DIRNAME = "parent-stage"
_PARENT_STAGE_NAME_RE = re.compile(r"\Aparent-stage-[0-9]+-[0-9a-f]{16}\Z")
_LEGACY_PARENT_STAGE_NAME_RE = re.compile(r"\A\.parent-stage-[0-9]+-[0-9a-f]{16}\Z")

DEV_PATH_UNBOUND_LABEL = "content not bound"
SWEEP_REMOVAL_LABEL = "will be removed (skipped if repointed)"
GENERATIONS_OWNER_FILENAME = _TUF.GENERATIONS_OWNER_FILENAME
GENERATIONS_BIND_JOURNAL_FILENAME = _TUF.GENERATIONS_BIND_JOURNAL_FILENAME
TOMBSTONE_CONTEXT_FILENAME = "v11-tombstone-context.json"


def _normalize_tree_file_mode(raw_mode: int) -> int:
    """Canonical executable normalization shared by tree extractor and briefing renderer (owner-execute bit, M6)."""
    return 0o555 if (raw_mode & 0o100) else 0o444
MANAGED_LINKS_HEADER = (
    "# tendcf-managed-links-v1\tdest_path\tdomain\ttree_id\ttree_sha256\trelpath\texpected_target\towner"
)
# #197 G3: any C0 control other than TAB (the column separator) and LF (the row separator), DEL, and the extra
# separators `str.splitlines` honors (NEL, LS, PS) are never legitimate in the ledger, in any column.
_LEDGER_FORBIDDEN_TEXT_RE = re.compile("[\x00-\x08\x0b-\x1f\x7f\x85\u2028\u2029]")
# #197 round 2 (P1): `expected_target` is DERIVED (`<generations_root>/sha256-<64-hex>/<relpath>`), so the 1,024-char
# contract-input cap of `is_valid_non_root_abs_path` does not apply; a valid 1,024-char relpath under a long state dir
# must round-trip. 4096 is PATH_MAX on Linux (the longest path the OS can name); reader and writer share this ceiling.
MAX_DERIVED_PATH_BYTES = 4096
_DERIVED_PATH_FORBIDDEN_RE = re.compile("[\x00-\x1f\x7f\x85\u2028\u2029]")


def _is_valid_derived_abs_path(path: Any) -> bool:
    """Shared reader/writer rule for a DERIVED absolute path (`expected_target`): non-root, normalized, no controls,
    strict UTF-8, and the contract's safe Unicode repertoire (only the 1,024-char input cap is relaxed)."""
    if not isinstance(path, str) or len(path) < 2 or not path.startswith("/"):
        return False
    try:
        raw = path.encode("utf-8")  # strict: a lone surrogate is not a valid on-disk path
    except UnicodeEncodeError:
        return False
    if len(raw) > MAX_DERIVED_PATH_BYTES:
        return False
    if _DERIVED_PATH_FORBIDDEN_RE.search(path) or _V11C.find_unsafe_path_char(path) is not None:
        return False
    segs = path[1:].split("/")
    return all(seg and seg not in (".", "..") for seg in segs)

_F_GETPATH = getattr(fcntl, "F_GETPATH", 50 if sys.platform == "darwin" else None)
_F_FULLFSYNC = getattr(fcntl, "F_FULLFSYNC", 51 if sys.platform == "darwin" else None)
_DARWIN_MAXPATHLEN = 1024
_DARWIN_RENAME_EXCL = 0x00000004
_LINUX_RENAME_NOREPLACE = 1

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
# OS resolvers, mount-boundary, durability, & pinned-dirfd helpers (H1/H2/H3/H5/H6)
# ---------------------------------------------------------------------------


def default_pw_dir_resolver(owner: str) -> str | None:
    """Resolve real OS account home directory via `pwd.getpwnam` (returns None if unknown -> fail-closed)."""
    if not isinstance(owner, str) or not owner:
        return None
    try:
        return pwd.getpwnam(owner).pw_dir
    except KeyError:
        return None


def default_owner_group_resolver(owner: str, group: str) -> tuple[int, int]:
    """Resolve numeric `(uid, gid)` via OS `pwd`/`grp` databases (fail-closed if unknown)."""
    try:
        pw = pwd.getpwnam(owner)
    except KeyError as exc:
        raise V11Stage4Error(f"unknown owner account {owner!r}", code="unknown_owner_or_group") from exc
    try:
        gr = grp.getgrnam(group)
    except KeyError as exc:
        raise V11Stage4Error(f"unknown group {group!r}", code="unknown_owner_or_group") from exc
    return pw.pw_uid, gr.gr_gid


def default_user_gids_resolver(owner: str, target_uid: int) -> frozenset[int]:
    """Resolve real primary + supplementary gids for `owner` via OS `pwd`/`os.getgrouplist` (M2: fail-closed)."""
    try:
        pw = pwd.getpwnam(owner)
    except KeyError as exc:
        raise V11Stage4Error(f"unknown owner account {owner!r} for group resolution", code="unknown_owner_or_group") from exc
    if pw.pw_uid != target_uid:
        raise V11Stage4Error(
            f"owner account {owner!r} uid {pw.pw_uid} != resolved uid {target_uid}",
            code="unknown_owner_or_group",
        )
    gids: set[int] = {pw.pw_gid}
    if hasattr(os, "getgrouplist"):
        try:
            gids.update(os.getgrouplist(owner, pw.pw_gid))
        except OSError as exc:
            raise V11Stage4Error(f"cannot resolve supplementary groups for {owner!r}: {exc}", code="unknown_owner_or_group") from exc
    else:
        for gr in grp.getgrall():
            if owner in gr.gr_mem:
                gids.add(gr.gr_gid)
    return frozenset(gids)


def _fsync_fd(fd: int) -> None:
    if sys.platform == "darwin" and _F_FULLFSYNC is not None:
        try:
            fcntl.fcntl(fd, _F_FULLFSYNC)
            return
        except OSError as exc:
            if exc.errno not in (
                errno.ENOTSUP,
                getattr(errno, "EOPNOTSUPP", errno.ENOTSUP),
                errno.EINVAL,
                errno.ENOTTY,
            ):
                raise
    os.fsync(fd)


def _read_linux_fd_mount_id(fd: int) -> int | None:
    if not sys.platform.startswith("linux"):
        return None
    try:
        with open(f"/proc/self/fdinfo/{fd}", "r", encoding="utf-8") as fh:
            for line in fh:
                if line.startswith("mnt_id:"):
                    return int(line.split(":", 1)[1].strip())
    except (OSError, ValueError):
        return None
    return None


def _assert_same_mount(
    parent_dev: int,
    parent_mnt_id: int | None,
    child_dfd: int,
    *,
    label: str,
) -> tuple[int, int | None]:
    cst = os.fstat(child_dfd)
    if cst.st_dev != parent_dev:
        raise V11Stage4Error(f"{label} crosses filesystem boundary (dev {cst.st_dev} != {parent_dev})", code="integrity_error")
    c_mnt = _read_linux_fd_mount_id(child_dfd)
    if sys.platform.startswith("linux"):
        # M3: Fail closed on Linux whenever mount identity cannot be established!
        if parent_mnt_id is None or c_mnt is None:
            raise V11Stage4Error(f"{label} Linux mount identity unavailable (fail-closed)", code="integrity_error")
        if c_mnt != parent_mnt_id:
            raise V11Stage4Error(f"{label} crosses Linux mount boundary (mnt_id {c_mnt} != {parent_mnt_id})", code="integrity_error")
    return cst.st_dev, c_mnt


def _open_trusted_root_dfd(path: Path, *, label: str, require_private: bool = False) -> tuple[int, os.stat_result, int | None]:
    """Walk every component of `path` with `O_NOFOLLOW | O_DIRECTORY` and verify ownership/mode."""
    raw = os.fspath(path)
    if not raw.startswith("/") or "\x00" in raw:
        raise V11Stage4Error(f"invalid root path {raw!r} for {label}", code="invalid_path")
    parts = [p for p in raw.split("/") if p]
    cur_fd = os.open("/", _O_DIR_NOFOLLOW)
    try:
        for comp in parts:
            try:
                nxt_fd = os.open(comp, _O_DIR_NOFOLLOW, dir_fd=cur_fd)
            except OSError as exc:
                raise V11Stage4Error(f"cannot safely open {label} ({raw!r}): {exc}", code="integrity_error") from exc
            os.close(cur_fd)
            cur_fd = nxt_fd
        st = os.fstat(cur_fd)
        if not stat.S_ISDIR(st.st_mode):
            raise V11Stage4Error(f"{label} ({raw!r}) is not a directory", code="integrity_error")
        if st.st_uid != os.geteuid() or (st.st_mode & 0o022):
            raise V11Stage4Error(f"{label} ({raw!r}) has untrusted owner or group/world write bits", code="integrity_error")
        if require_private and (st.st_mode & 0o077):
            raise V11Stage4Error(f"{label} ({raw!r}) is not private (mode {oct(st.st_mode)})", code="integrity_error")
        mnt_id = _read_linux_fd_mount_id(cur_fd)
        if sys.platform.startswith("linux") and mnt_id is None:
            raise V11Stage4Error(f"{label} ({raw!r}) Linux mount identity unavailable (fail-closed)", code="integrity_error")
        return cur_fd, st, mnt_id
    except BaseException:
        os.close(cur_fd)
        raise


def bind_external_generations_root(
    state_dir: Path,
    generations_root: Path,
    *,
    host_id: str,
    host_key: str,
) -> Path:
    """Delegate external `generations_root` exclusive bind to the single canonical binder in `tuf_release.py` (R7 M2/M3/L4)."""
    try:
        return _TUF.bind_external_generations_root(
            state_dir,
            generations_root,
            host_id=host_id,
            host_key=host_key,
        )
    except _TUF.ExternalGenerationsRootBindError as exc:
        raise V11Stage4Error(exc.detail, code=exc.code) from exc


def verify_external_generations_root_owner(
    gens_dfd: int,
    state_dir: Path,
    state_st: os.stat_result,
    *,
    generations_root: Path,
    host_id: str | None = None,
    host_key: str | None = None,
) -> None:
    """Delegate external `generations_root` owner verification to the single canonical verifier in `tuf_release.py`."""
    try:
        _TUF.verify_external_generations_root_owner(
            gens_dfd,
            state_dir,
            state_st,
            generations_root=generations_root,
            host_id=host_id,
            host_key=host_key,
        )
    except _TUF.ExternalGenerationsRootBindError as exc:
        raise V11Stage4Error(exc.detail, code=exc.code) from exc


def _assert_live_dir_identity(path: Path, expected_st: os.stat_result, *, label: str) -> None:
    try:
        cur = os.lstat(os.fspath(path))
    except OSError as exc:
        raise V11Stage4Error(f"{label} unavailable: {exc}", code="integrity_error") from exc
    if not stat.S_ISDIR(cur.st_mode) or cur.st_dev != expected_st.st_dev or cur.st_ino != expected_st.st_ino:
        raise V11Stage4Error(f"{label} directory identity diverged concurrently", code="integrity_error")


def _open_or_create_subdir_at_dfd(
    parent_dfd: int,
    name: str,
    *,
    mode: int = 0o700,
    expected_dev: int,
    expected_mnt_id: int | None,
    label: str,
    create: bool = True,
) -> tuple[int, os.stat_result]:
    if "/" in name or name in ("", ".", ".."):
        raise V11Stage4Error(f"invalid subdir name {name!r}", code="invalid_path")
    if create:
        try:
            os.mkdir(name, mode, dir_fd=parent_dfd)
            _fsync_fd(parent_dfd)
        except FileExistsError:
            pass
    try:
        child_fd = os.open(name, _O_DIR_NOFOLLOW, dir_fd=parent_dfd)
    except OSError as exc:
        raise V11Stage4Error(f"cannot open {label}: {exc}", code="integrity_error") from exc
    try:
        try:
            st = os.fstat(child_fd)
            if not stat.S_ISDIR(st.st_mode):
                raise V11Stage4Error(f"{label} is not a directory", code="integrity_error")
            if st.st_uid != os.geteuid() or (st.st_mode & 0o022):
                raise V11Stage4Error(f"{label} has untrusted owner or group/world write bits", code="integrity_error")
            _assert_same_mount(expected_dev, expected_mnt_id, child_fd, label=label)
        except OSError as exc:
            raise V11Stage4Error(f"cannot inspect {label}: {exc}", code="io_error") from exc
        return child_fd, st
    except BaseException:
        os.close(child_fd)
        raise


def _atomic_write_bytes_at_dfd(dfd: int, filename: str, data: bytes, *, mode: int = 0o444) -> os.stat_result:
    if "/" in filename or filename in ("", ".", ".."):
        raise V11Stage4Error(f"invalid filename {filename!r}", code="invalid_path")
    tmp_name = f".tmp-{filename}-{os.getpid()}-{secrets.token_hex(6)}"
    wflags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    fd = os.open(tmp_name, wflags, 0o600, dir_fd=dfd)
    try:
        view = memoryview(data)
        written = 0
        while written < len(view):
            n = os.write(fd, view[written:])
            if n <= 0:
                raise OSError(errno.EIO, "short write")
            written += n
        os.fchmod(fd, mode)
        _fsync_fd(fd)
        st_written = os.fstat(fd)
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
    os.replace(tmp_name, filename, src_dir_fd=dfd, dst_dir_fd=dfd)
    _fsync_fd(dfd)
    return st_written


def _read_regular_file_at_dfd_with_stat(
    dfd: int, filename: str, *, max_bytes: int, label: str | None = None
) -> tuple[bytes, os.stat_result]:
    desc = label or filename
    fd = os.open(filename, _O_FILE_NOFOLLOW, dir_fd=dfd)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise V11Stage4Error(f"{desc} is not a regular file", code="integrity_error")
        if st.st_size > max_bytes:
            raise V11Stage4Error(f"{desc} exceeds cap {max_bytes}", code="size_cap_exceeded")
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise V11Stage4Error(f"{desc} grew past cap {max_bytes}", code="size_cap_exceeded")
            chunks.append(chunk)
        return b"".join(chunks), st
    finally:
        os.close(fd)


def _read_regular_file_at_dfd(dfd: int, filename: str, *, max_bytes: int, label: str | None = None) -> bytes:
    data, _st = _read_regular_file_at_dfd_with_stat(dfd, filename, max_bytes=max_bytes, label=label)
    return data


def _read_regular_file_nofollow(
    dir_path: Path, filename: str, *, max_bytes: int, require_owned_dir: bool = False
) -> bytes:
    if require_owned_dir:
        dfd, _st, _mnt = _open_trusted_root_dfd(dir_path, label=os.fspath(dir_path))
    else:
        dfd = os.open(os.fspath(dir_path), _O_DIR_NOFOLLOW)
    try:
        return _read_regular_file_at_dfd(dfd, filename, max_bytes=max_bytes, label=os.fspath(dir_path / filename))
    finally:
        os.close(dfd)


def _apply_ownership_and_mode_on_fd(
    fd: int,
    *,
    target_uid: int,
    target_gid: int,
    mode: int,
    label: str,
    expected_dev: int | None = None,
    expected_ino: int | None = None,
) -> None:
    """Apply numeric `(uid, gid)` and mode on an already-verified regular file fd (`S_ISREG`, `st_nlink == 1`, H1)."""
    st = os.fstat(fd)
    if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
        raise V11Stage4Error(
            f"{label} is not a single-link regular file (mode={oct(st.st_mode)}, nlink={st.st_nlink})",
            code="integrity_error",
        )
    if (expected_dev is not None and st.st_dev != expected_dev) or (expected_ino is not None and st.st_ino != expected_ino):
        raise V11Stage4Error(f"{label} descriptor identity diverged before metadata apply", code="integrity_error")
    if st.st_uid != target_uid or st.st_gid != target_gid:
        try:
            os.fchown(fd, target_uid, target_gid)
        except OSError as exc:
            raise V11Stage4Error(
                f"cannot set ownership {target_uid}:{target_gid} on {label}: {exc}",
                code="ownership_apply_failed",
            ) from exc
    try:
        os.fchmod(fd, mode)
    except OSError as exc:
        raise V11Stage4Error(f"cannot set mode {oct(mode)} on {label}: {exc}", code="ownership_apply_failed") from exc
    st_after = os.fstat(fd)
    if (
        not stat.S_ISREG(st_after.st_mode)
        or st_after.st_nlink != 1
        or st_after.st_dev != st.st_dev
        or st_after.st_ino != st.st_ino
        or st_after.st_uid != target_uid
        or st_after.st_gid != target_gid
        or (st_after.st_mode & 0o7777) != mode
    ):
        raise V11Stage4Error(
            f"post-apply ownership/mode verification failed on {label}",
            code="ownership_apply_failed",
        )


def _apply_symlink_ownership_at_dfd(
    dfd: int,
    name: str,
    *,
    target_uid: int,
    target_gid: int,
    expected_target: str | None = None,
    label: str,
) -> None:
    """Apply numeric `(uid, gid)` on a private staged symlink without following it, verifying type/identity/target (H1)."""
    st = os.lstat(name, dir_fd=dfd)
    if not stat.S_ISLNK(st.st_mode):
        raise V11Stage4Error(f"{label} is not a symlink", code="integrity_error")
    if expected_target is not None and os.readlink(name, dir_fd=dfd) != expected_target:
        raise V11Stage4Error(f"{label} target diverged before ownership apply", code="integrity_error")
    if st.st_uid != target_uid or st.st_gid != target_gid:
        try:
            os.chown(name, target_uid, target_gid, dir_fd=dfd, follow_symlinks=False)
        except OSError as exc:
            raise V11Stage4Error(
                f"cannot set symlink ownership {target_uid}:{target_gid} on {label}: {exc}",
                code="ownership_apply_failed",
            ) from exc
    st_after = os.lstat(name, dir_fd=dfd)
    if (
        not stat.S_ISLNK(st_after.st_mode)
        or st_after.st_dev != st.st_dev
        or st_after.st_ino != st.st_ino
        or st_after.st_uid != target_uid
        or st_after.st_gid != target_gid
    ):
        raise V11Stage4Error(f"post-apply symlink ownership verification failed on {label}", code="ownership_apply_failed")
    if expected_target is not None and os.readlink(name, dir_fd=dfd) != expected_target:
        raise V11Stage4Error(f"post-apply symlink target verification failed on {label}", code="integrity_error")


def _renameat_noreplace(src_dfd: int, src: str, dst_dfd: int, dst: str) -> tuple[bool, int]:
    """Atomically rename `src` -> `dst` ONLY if `dst` does not exist; returns `(ok, errno_val)`."""
    if sys.platform == "darwin":
        try:
            libc = ctypes.CDLL("/usr/lib/libSystem.B.dylib", use_errno=True)
            fn = libc.renameatx_np
            fn.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
            fn.restype = ctypes.c_int
            ctypes.set_errno(0)
            rc = fn(src_dfd, os.fsencode(src), dst_dfd, os.fsencode(dst), _DARWIN_RENAME_EXCL)
            return (True, 0) if rc == 0 else (False, ctypes.get_errno() or errno.EIO)
        except Exception:  # noqa: BLE001  Best-effort ctypes/audit lookup must return ENOSYS rather than aborting caller.
            return False, errno.ENOSYS
    if sys.platform.startswith("linux"):
        try:
            libc = ctypes.CDLL("libc.so.6", use_errno=True)
            fn = libc.renameat2
            fn.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
            fn.restype = ctypes.c_int
            ctypes.set_errno(0)
            rc = fn(src_dfd, os.fsencode(src), dst_dfd, os.fsencode(dst), _LINUX_RENAME_NOREPLACE)
            return (True, 0) if rc == 0 else (False, ctypes.get_errno() or errno.EIO)
        except Exception:  # noqa: BLE001  Best-effort ctypes/audit lookup must return ENOSYS rather than aborting caller.
            return False, errno.ENOSYS
    return False, errno.ENOSYS


def _renameat_noreplace_strict(src_dfd: int, src: str, dst_dfd: int, dst: str, *, label: str) -> None:
    """Publish `src` -> `dst` strictly without replacing an existing entry; fail closed on conflict/EXDEV/ENOSYS (H2)."""
    ok, err = _renameat_noreplace(src_dfd, src, dst_dfd, dst)
    if ok:
        return
    if err in (errno.EEXIST, errno.ENOTEMPTY):
        raise V11Stage4Error(
            f"concurrent entry appeared at {label!r} before no-replace publication",
            code="unmanaged_target_conflict",
        )
    if err == errno.EXDEV:
        raise V11Stage4Error(
            f"destination {label!r} is on a different filesystem than state_dir (EXDEV)",
            code="cross_device_unsupported",
        )
    if err in (errno.ENOSYS, errno.ENOTSUP, getattr(errno, "EOPNOTSUPP", errno.ENOTSUP), errno.EINVAL):
        raise V11Stage4Error(
            f"filesystem for {label!r} does not support atomic no-replace rename (errno={err})",
            code="noreplace_unsupported",
        )
    raise V11Stage4Error(
        f"no-replace publication failed for {label!r}: {os.strerror(err)} (errno={err})",
        code="io_error",
    )


def _rmtree_at_dfd_readonly(
    parent_dfd: int,
    name: str,
    *,
    expected_dev: int,
    expected_mnt_id: int | None = None,
    expected_root_ino: int | None = None,
    _depth: int = 0,
) -> bool:
    """Mount-aware, descriptor-only removal of read-only directory trees (H5/M3: NEVER chmods regular files; Linux fails closed without mnt_id!).

    Returns True iff `name` was completely removed; leaves unexpected mounts or mismatched inodes intact.
    """
    if _depth > MAX_TREE_DEPTH + 4 or "/" in name or name in ("", ".", ".."):
        return False
    if sys.platform.startswith("linux") and expected_mnt_id is None:
        return False
    try:
        st = os.lstat(name, dir_fd=parent_dfd)
    except FileNotFoundError:
        return True
    except OSError:
        return False
    if st.st_dev != expected_dev:
        return False
    if expected_root_ino is not None and st.st_ino != expected_root_ino:
        return False
    if not stat.S_ISDIR(st.st_mode):
        try:
            os.unlink(name, dir_fd=parent_dfd)
            return True
        except OSError:
            return False

    try:
        child_dfd = os.open(name, _O_DIR_NOFOLLOW, dir_fd=parent_dfd)
    except FileNotFoundError:
        return True
    except OSError:
        return False

    complete = True
    try:
        cst = os.fstat(child_dfd)
        if not stat.S_ISDIR(cst.st_mode) or cst.st_dev != expected_dev or cst.st_ino != st.st_ino:
            return False
        if cst.st_uid != os.geteuid():
            return False
        c_mnt = _read_linux_fd_mount_id(child_dfd)
        if sys.platform.startswith("linux"):
            if expected_mnt_id is None or c_mnt is None or c_mnt != expected_mnt_id:
                return False
        # Make ONLY verified directory descriptor writable so children can be unlinked; NEVER chmod regular files!
        if (cst.st_mode & 0o700) != 0o700:
            try:
                os.fchmod(child_dfd, 0o700)
            except OSError:
                return False
        try:
            dir_entries = list(os.listdir(child_dfd))
        except OSError:
            return False
        for entry in dir_entries:
            try:
                est = os.lstat(entry, dir_fd=child_dfd)
            except FileNotFoundError:
                continue
            except OSError:
                complete = False
                continue
            if stat.S_ISDIR(est.st_mode):
                if not _rmtree_at_dfd_readonly(
                    child_dfd,
                    entry,
                    expected_dev=expected_dev,
                    expected_mnt_id=expected_mnt_id,
                    expected_root_ino=est.st_ino,
                    _depth=_depth + 1,
                ):
                    complete = False
            else:
                # Unlinking a regular file or symlink requires write perm on child_dfd only, never on the file itself!
                try:
                    os.unlink(entry, dir_fd=child_dfd)
                except FileNotFoundError:
                    pass
                except OSError:
                    complete = False
    finally:
        os.close(child_dfd)

    if complete:
        try:
            os.rmdir(name, dir_fd=parent_dfd)
        except FileNotFoundError:
            pass
        except OSError:
            complete = False
    return complete


def _check_user_can_traverse_path(
    target_dir: Path,
    *,
    target_uid: int,
    target_gids: Collection[int],
) -> tuple[bool, str]:
    """Verify POSIX traverse (`+x`) on every ancestor and read (`+r/+x`) on `target_dir` for `target_uid` + real `target_gids` (M2)."""
    if target_uid == 0:
        return True, ""
    gid_set = frozenset(target_gids)
    raw = os.fspath(target_dir)
    if not raw.startswith("/"):
        return False, f"non-absolute generation path {raw!r}"
    parts = [p for p in raw.split("/") if p]
    cur = Path("/")
    for idx, comp in enumerate(parts):
        cur = cur / comp
        try:
            st = os.lstat(os.fspath(cur))
        except OSError as exc:
            return False, f"cannot stat ancestor {cur}: {exc}"
        if not stat.S_ISDIR(st.st_mode):
            return False, f"ancestor {cur} is not a directory"
        mode = stat.S_IMODE(st.st_mode)
        is_leaf = idx == len(parts) - 1
        need_u = 0o500 if is_leaf else 0o100
        need_g = 0o050 if is_leaf else 0o010
        need_o = 0o005 if is_leaf else 0o001
        if st.st_uid == target_uid:
            ok = (mode & need_u) == need_u
        elif st.st_gid in gid_set:
            ok = (mode & need_g) == need_g
        else:
            ok = (mode & need_o) == need_o
        if not ok:
            return (
                False,
                f"directory {cur} (mode {oct(mode)}, uid={st.st_uid}, gid={st.st_gid}) blocks access for uid={target_uid} gids={sorted(gid_set)}",
            )
    return True, ""


# ---------------------------------------------------------------------------
# 1. Raw USTAR Prescan & Deterministic `artifact-tree` Archive Validation (M1/M2)
# ---------------------------------------------------------------------------


def _parse_ustar_octal_field(raw: bytes, *, label: str) -> int:
    s = raw.rstrip(b"\x00 ").lstrip(b" ")
    if not s:
        return 0
    if s[0] & 0x80:
        raise V11Stage4Error(f"base-256 GNU numeric encoding forbidden in {label}", code="tar_unsafe")
    try:
        return int(s.decode("ascii"), 8)
    except (UnicodeDecodeError, ValueError) as exc:
        raise V11Stage4Error(f"invalid octal header field in {label}", code="tar_unsafe") from exc


def _prescan_raw_ustar_tree_archive(tar_bytes: bytes) -> None:
    """Strict 512-byte raw USTAR header prescan BEFORE `tarfile.open` (M1).

    Enforces:
      - Exact 512-byte block framing and >= 2 trailing zero EOF blocks with zero non-NUL trailing garbage.
      - Valid USTAR magic (`b'ustar\\x00'` or `b'ustar '`) and exact header checksum.
      - Typeflags strictly in `(b'0', b'\\x00', b'5')` (rejects PAX `x`/`g`, GNU `L`/`K`, symlinks, hardlinks, devices, FIFOs).
      - Rejects setuid/setgid/sticky (`0o7000`) AND world-writable (`0o0002`) input modes per schema/v11/goal-file.schema.json:1262.
      - Caps total headers (`MAX_TREE_MEMBERS`) and total extracted payload (`MAX_TREE_ARCHIVE_BYTES`).
    """
    n = len(tar_bytes)
    if n < 1024 or (n % 512) != 0:
        raise V11Stage4Error("artifact-tree tar is not valid 512-byte USTAR block framing", code="tar_unsafe")
    zero_block = b"\x00" * 512
    off = 0
    headers = 0
    total_payload = 0
    eof_seen = False

    while off < n:
        blk = tar_bytes[off : off + 512]
        if blk == zero_block:
            # All remaining bytes from the first EOF zero block onward MUST be pure zero padding (at least 2 blocks).
            rem = tar_bytes[off:]
            if len(rem) < 1024 or any(b != 0 for b in rem):
                raise V11Stage4Error("artifact-tree tar has non-NUL trailing data or incomplete EOF blocks", code="tar_unsafe")
            eof_seen = True
            break
        headers += 1
        if headers > MAX_TREE_MEMBERS:
            raise V11Stage4Error(f"artifact-tree tar exceeds {MAX_TREE_MEMBERS} members", code="tar_unsafe")

        magic = blk[257:263]
        if magic not in (b"ustar\x00", b"ustar "):
            raise V11Stage4Error(f"artifact-tree tar header #{headers} lacks USTAR magic", code="tar_unsafe")
        stored_chk = _parse_ustar_octal_field(blk[148:156], label=f"header #{headers} checksum")
        calc_chk = sum(blk[:148]) + (8 * 32) + sum(blk[156:])
        if stored_chk != calc_chk:
            raise V11Stage4Error(f"artifact-tree tar header #{headers} checksum mismatch", code="tar_unsafe")

        typeflag = blk[156:157]
        if typeflag not in (b"0", b"\x00", b"5"):
            raise V11Stage4Error(
                f"artifact-tree tar header #{headers} has forbidden typeflag {typeflag!r} (PAX/GNU/links/devices banned)",
                code="tar_unsafe",
            )
        # Fable R6 M2: Python tarfile treats a NUL-typeflag member ending with '/' as a directory without
        # skipping payload blocks; reject ANY trailing-'/' name unless typeflag is explicitly b"5"!
        raw_hdr_name = blk[0:100].split(b"\x00", 1)[0]
        if raw_hdr_name.endswith(b"/") and typeflag != b"5":
            raise V11Stage4Error(
                f"artifact-tree tar header #{headers} has trailing '/' with non-directory typeflag {typeflag!r}",
                code="tar_unsafe",
            )
        linkname = blk[157:257].rstrip(b"\x00")
        if linkname:
            raise V11Stage4Error(f"artifact-tree tar header #{headers} has forbidden linkname", code="tar_unsafe")
        mode_val = _parse_ustar_octal_field(blk[100:108], label=f"header #{headers} mode")
        if mode_val & 0o7000:
            raise V11Stage4Error(f"artifact-tree tar header #{headers} has forbidden setuid/setgid/sticky bits", code="tar_unsafe")
        if mode_val & 0o0002:
            raise V11Stage4Error(f"artifact-tree tar header #{headers} has forbidden world-writable mode {oct(mode_val)}", code="tar_unsafe")

        size_val = _parse_ustar_octal_field(blk[124:136], label=f"header #{headers} size")
        if typeflag == b"5" and size_val != 0:
            raise V11Stage4Error(f"artifact-tree tar directory header #{headers} has non-zero size", code="tar_unsafe")
        if size_val < 0 or size_val > _V11C.MAX_TREE_ARCHIVE_BYTES:
            raise V11Stage4Error(f"artifact-tree tar header #{headers} size out of bounds", code="tar_unsafe")
        total_payload += size_val
        if total_payload > _V11C.MAX_TREE_ARCHIVE_BYTES:
            raise V11Stage4Error("artifact-tree tar total extracted payload exceeds 512 MiB cap", code="tar_unsafe")

        padded_size = ((size_val + 511) // 512) * 512
        off += 512 + padded_size
        if off > n:
            raise V11Stage4Error(f"artifact-tree tar header #{headers} payload truncated", code="tar_unsafe")

    if not eof_seen:
        raise V11Stage4Error("artifact-tree tar missing mandatory zero EOF blocks", code="tar_unsafe")


@dataclass(frozen=True)
class ParsedTreeManifest:
    """Memory-bounded manifest of a validated `artifact-tree` archive (M5: digests/modes without duplicating payloads)."""

    sha256_prefixed: str
    sha256_hex: str
    tar_size: int
    file_entries: dict[str, tuple[int, int, str]]  # relpath -> (sanitized_mode, size, sha256_hex)
    dirs: tuple[str, ...]


@dataclass(frozen=True)
class ParsedTreeArchive:
    sha256_prefixed: str
    sha256_hex: str
    tar_bytes: bytes
    files: dict[str, tuple[int, bytes]]  # relpath -> (sanitized_mode, content_bytes)
    dirs: tuple[str, ...]

    def to_manifest(self) -> ParsedTreeManifest:
        return ParsedTreeManifest(
            sha256_prefixed=self.sha256_prefixed,
            sha256_hex=self.sha256_hex,
            tar_size=len(self.tar_bytes),
            file_entries={
                rel: (mode, len(payload), hashlib.sha256(payload).hexdigest())
                for rel, (mode, payload) in self.files.items()
            },
            dirs=self.dirs,
        )


def _validate_tree_archive_stream(
    tar_bytes: bytes,
    *,
    expected_sha256: str,
    expected_file_count: int,
    expected_total_bytes: int,
    required_relpaths: Collection[str] = (),
    retain_payloads: bool = True,
) -> tuple[ParsedTreeManifest, dict[str, tuple[int, bytes]]]:
    if not isinstance(expected_sha256, str) or not _V11C.SHA256_RE.match(expected_sha256):
        raise V11Stage4Error(f"invalid expected tree sha256 {expected_sha256!r}", code="invalid_tree_sha256")
    if len(tar_bytes) != expected_total_bytes:
        raise V11Stage4Error(
            f"tree archive byte length {len(tar_bytes)} != declared total_bytes {expected_total_bytes}",
            code="tree_size_mismatch",
        )
    if len(tar_bytes) > _V11C.MAX_TREE_ARCHIVE_BYTES or len(tar_bytes) < 1:
        raise V11Stage4Error(f"tree archive length {len(tar_bytes)} out of bounds", code="tree_size_mismatch")
    actual_hex = hashlib.sha256(tar_bytes).hexdigest()
    expected_hex = expected_sha256.split(":", 1)[1]
    if not hmac.compare_digest(actual_hex, expected_hex):
        raise V11Stage4Error(
            f"tree archive sha256 {actual_hex} != expected {expected_hex}",
            code="tree_digest_mismatch",
        )

    # M1: Raw 512-byte USTAR prescan BEFORE tarfile parsing!
    _prescan_raw_ustar_tree_archive(tar_bytes)

    files_meta: dict[str, tuple[int, int, str]] = {}
    files_payload: dict[str, tuple[int, bytes]] = {}
    dirs_set: set[str] = set()
    # M2: Unified normalized namespace covering ALL explicit members AND ALL implicit parent dirs!
    seen_norm: dict[str, tuple[str, str]] = {}  # norm_key -> ("file"|"dir", exact_spelling)
    extracted_total = 0

    def _register_dir_chain(dir_rel: str, *, explicit: bool) -> None:
        parts = dir_rel.split("/")
        for idx in range(1, len(parts) + 1):
            sub = "/".join(parts[:idx])
            nkey = _V11C.darwin_norm_key("/" + sub)
            prev = seen_norm.get(nkey)
            if prev is not None:
                prev_kind, prev_spell = prev
                if prev_kind != "dir":
                    raise V11Stage4Error(
                        f"tree path {sub!r} collides with file {prev_spell!r} under Darwin normalization",
                        code="tar_unsafe",
                    )
                if prev_spell != sub:
                    raise V11Stage4Error(
                        f"case-variant parent directory collision {sub!r} vs {prev_spell!r} (M2)",
                        code="tar_unsafe",
                    )
                if explicit and idx == len(parts) and sub in dirs_set:
                    raise V11Stage4Error(f"duplicate directory member {sub!r}", code="tar_unsafe")
            else:
                seen_norm[nkey] = ("dir", sub)
            dirs_set.add(sub)

    try:
        tf = tarfile.open(fileobj=io.BytesIO(tar_bytes), mode="r:")
    except (tarfile.TarError, OSError) as exc:
        raise V11Stage4Error(f"invalid uncompressed tar archive: {exc}", code="tar_unsafe") from exc

    with tf:
        if getattr(tf, "pax_headers", None):
            raise V11Stage4Error("PAX global extended headers forbidden in artifact-tree tar", code="tar_unsafe")
        member_count = 0
        while True:
            try:
                member = tf.next()
            except (tarfile.TarError, OSError, EOFError) as exc:
                raise V11Stage4Error(f"malformed tar header in artifact-tree tar: {exc}", code="tar_unsafe") from exc
            if member is None:
                break
            member_count += 1
            if member_count > MAX_TREE_MEMBERS:
                raise V11Stage4Error(f"artifact-tree tar exceeds {MAX_TREE_MEMBERS} members", code="tar_unsafe")
            if getattr(member, "pax_headers", None):
                raise V11Stage4Error(f"PAX extended headers forbidden on member {member.name!r}", code="tar_unsafe")
            if member.type not in (tarfile.REGTYPE, tarfile.AREGTYPE, tarfile.DIRTYPE):
                raise V11Stage4Error(
                    f"artifact-tree member {member.name!r} has forbidden type {member.type!r}",
                    code="tar_unsafe",
                )
            if member.linkname or (member.mode & 0o7002):
                raise V11Stage4Error(
                    f"artifact-tree member {member.name!r} has forbidden linkname, special bits, or world-write mode",
                    code="tar_unsafe",
                )
            raw_name = member.name
            if raw_name.startswith("./"):
                raw_name = raw_name[2:]
            if member.isdir():
                raw_name = raw_name.rstrip("/")
                if not raw_name or raw_name == ".":
                    continue
            if not raw_name or not _V11C.is_valid_rel_path(raw_name):
                raise V11Stage4Error(f"unsafe tree member path {member.name!r}", code="tar_unsafe")
            if raw_name.count("/") + 1 > MAX_TREE_DEPTH:
                raise V11Stage4Error(f"tree member {raw_name!r} exceeds depth limit {MAX_TREE_DEPTH}", code="tar_unsafe")
            rep_err = _V11C.check_v11_repertoire_and_nfc(raw_name)
            if rep_err is not None:
                raise V11Stage4Error(f"tree member {raw_name!r} failed repertoire/NFC: {rep_err[1]}", code="tar_unsafe")

            if member.isdir():
                if member.size != 0:
                    raise V11Stage4Error(f"artifact-tree directory member {member.name!r} has non-zero size", code="tar_unsafe")
                _register_dir_chain(raw_name, explicit=True)
                continue

            parts = raw_name.split("/")
            if len(parts) > 1:
                _register_dir_chain("/".join(parts[:-1]), explicit=False)

            norm_rel = _V11C.darwin_norm_key("/" + raw_name)
            if norm_rel in seen_norm:
                prev_kind, prev_spell = seen_norm[norm_rel]
                raise V11Stage4Error(
                    f"duplicate or Darwin-casefold-colliding tree member {raw_name!r} vs {prev_kind} {prev_spell!r}",
                    code="tar_unsafe",
                )
            seen_norm[norm_rel] = ("file", raw_name)

            if member.size < 0 or member.size > _V11C.MAX_TREE_ARCHIVE_BYTES:
                raise V11Stage4Error(f"tree member {raw_name!r} size {member.size} out of bounds", code="tar_unsafe")
            extracted_total += member.size
            if extracted_total > _V11C.MAX_TREE_ARCHIVE_BYTES:
                raise V11Stage4Error("extracted artifact-tree bytes exceed 512 MiB cap", code="tar_unsafe")

            ef = tf.extractfile(member)
            if ef is None:
                raise V11Stage4Error(f"cannot read tree member {raw_name!r}", code="tar_unsafe")
            hasher = hashlib.sha256()
            read_total = 0
            chunks: list[bytes] = []
            while True:
                chunk = ef.read(65536)
                if not chunk:
                    break
                read_total += len(chunk)
                if read_total > member.size:
                    raise V11Stage4Error(f"tree member {raw_name!r} exceeded declared size", code="tar_unsafe")
                hasher.update(chunk)
                if retain_payloads:
                    chunks.append(chunk)
            if read_total != member.size:
                raise V11Stage4Error(f"tree member {raw_name!r} truncated", code="tar_unsafe")

            sanitized_mode = _normalize_tree_file_mode(member.mode)
            files_meta[raw_name] = (sanitized_mode, member.size, hasher.hexdigest())
            if retain_payloads:
                files_payload[raw_name] = (sanitized_mode, b"".join(chunks))

    if len(files_meta) != expected_file_count:
        raise V11Stage4Error(
            f"tree regular file count {len(files_meta)} != declared file_count {expected_file_count}",
            code="tree_file_count_mismatch",
        )

    for rel in required_relpaths:
        if rel not in files_meta and rel not in dirs_set:
            raise V11Stage4Error(
                f"declared symlink relpath {rel!r} does not exist in artifact-tree {expected_sha256}",
                code="missing_tree_relpath",
            )

    manifest = ParsedTreeManifest(
        sha256_prefixed=expected_sha256,
        sha256_hex=expected_hex,
        tar_size=len(tar_bytes),
        file_entries=files_meta,
        dirs=tuple(sorted(dirs_set)),
    )
    return manifest, files_payload


def parse_and_validate_tree_archive(
    tar_bytes: bytes,
    *,
    expected_sha256: str,
    expected_file_count: int,
    expected_total_bytes: int,
    required_relpaths: Collection[str] = (),
) -> ParsedTreeArchive:
    """Strictly parse and validate a deterministic v11 `artifact-tree` tar archive."""
    manifest, files_payload = _validate_tree_archive_stream(
        tar_bytes,
        expected_sha256=expected_sha256,
        expected_file_count=expected_file_count,
        expected_total_bytes=expected_total_bytes,
        required_relpaths=required_relpaths,
        retain_payloads=True,
    )
    return ParsedTreeArchive(
        sha256_prefixed=manifest.sha256_prefixed,
        sha256_hex=manifest.sha256_hex,
        tar_bytes=tar_bytes,
        files=files_payload,
        dirs=manifest.dirs,
    )


# ---------------------------------------------------------------------------
# 2. Pinned-Descriptor Quarantine & Retain Content Store (O-1 / D3 / G-2 / H6 / M5)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class QuarantinedV11Release:
    """File-backed verified v11 content references (M5: avoids holding duplicate full tar+member buffers in RAM)."""

    blob_sources: dict[str, tuple[Path, str, int]]  # "sha256:<hex>" -> (dir_path, filename, size_bytes)
    tree_sources: dict[str, tuple[Path, str, ParsedTreeManifest]]  # "sha256:<hex>" -> (dir_path, filename, manifest)
    quarantine_blob_paths: dict[str, str]
    quarantine_tree_paths: dict[str, str]
    # Astra R7 M1: explicit pinned quarantine provenance (filename, q_sub_dev, q_sub_ino, file_dev, file_ino)
    quarantine_blob_ids: dict[str, tuple[str, int, int, int, int]] = field(default_factory=dict)
    quarantine_tree_ids: dict[str, tuple[str, int, int, int, int]] = field(default_factory=dict)


def _collect_goal_v11_refs(goal_doc: Mapping[str, Any]) -> tuple[
    dict[str, int],  # blob_sha -> size_bytes
    dict[str, tuple[int, int, set[str]]],  # tree_sha -> (file_count, total_bytes, required_relpaths)
]:
    blob_refs: dict[str, int] = {}
    tree_refs: dict[str, tuple[int, int, set[str]]] = {}
    domains = goal_doc.get("domains") or {}
    for dom_name, dom in domains.items():
        if dom_name == "device-trust" or not isinstance(dom, Mapping):
            continue
        entries = dom.get("entries")
        if not isinstance(entries, Mapping):
            continue
        trees = entries.get("artifact-tree") or {}
        files = entries.get("file") or {}
        symlinks = entries.get("symlink") or {}

        tree_id_to_sha: dict[str, str] = {}
        for tid, tbody in trees.items():
            if not isinstance(tbody, Mapping) or tbody.get("state") != "present":
                continue
            tsha = tbody["sha256"]
            tree_id_to_sha[tid] = tsha
            fc = tbody["file_count"]
            tb = tbody["total_bytes"]
            if tsha in tree_refs:
                prev_fc, prev_tb, _rels = tree_refs[tsha]
                if prev_fc != fc or prev_tb != tb:
                    raise V11Stage4Error(
                        f"conflicting artifact-tree metadata for {tsha}",
                        code="tree_metadata_conflict",
                    )
            else:
                tree_refs[tsha] = (fc, tb, set())

        for fbody in files.values():
            if not isinstance(fbody, Mapping) or fbody.get("state") != "present":
                continue
            blob = fbody["content"]["blob"]
            bsha = blob["sha256"]
            sb = blob["size_bytes"]
            if bsha in blob_refs and blob_refs[bsha] != sb:
                raise V11Stage4Error(f"conflicting blob size_bytes for {bsha}", code="blob_size_mismatch")
            blob_refs[bsha] = sb

        for sbody in symlinks.values():
            if not isinstance(sbody, Mapping) or sbody.get("state") != "present":
                continue
            tgt = sbody.get("target")
            if isinstance(tgt, Mapping) and "tree" in tgt:
                tsha = tree_id_to_sha.get(tgt["tree"])
                if tsha is None:
                    raise V11Stage4Error(f"symlink references unknown tree {tgt['tree']!r}", code="unknown_artifact_tree")
                tree_refs[tsha][2].add(tgt["relpath"])

    return blob_refs, tree_refs


def verify_and_quarantine_v11_targets(
    state_dir: Path,
    release_dir: Path,
    goal_doc: Mapping[str, Any],
    verified_targets: Any,
    *,
    goal_raw: bytes | None = None,
    write_quarantine: bool = True,
) -> QuarantinedV11Release:
    """Verify all TUF-signed v11 blobs & artifact-trees via pinned descriptors and file-backed quarantine (H6/M5)."""
    targets_map = (
        verified_targets.targets
        if hasattr(verified_targets, "targets") and isinstance(verified_targets.targets, Mapping)
        else verified_targets
    )
    try:
        _TUF.verify_v11_goal_targets(goal_doc, targets_map, goal_raw=goal_raw)
    except _TUF.TufReleaseError as exc:
        raise V11Stage4Error(str(exc), code="tuf_v11_target_error") from exc

    blob_refs, tree_refs = _collect_goal_v11_refs(goal_doc)

    # M5: Preflight aggregate signed target byte budget BEFORE reading ANY target bytes!
    aggregate_bytes = 0
    for bsha, size_bytes in blob_refs.items():
        tentry = targets_map[f"targets/blobs/sha256-{bsha.split(':', 1)[1]}"]
        if tentry.length != size_bytes or size_bytes > _V11C.MAX_FILE_BLOB_BYTES:
            raise V11Stage4Error(f"blob {bsha} signed length out of bounds", code="blob_size_mismatch")
        aggregate_bytes += tentry.length
    for tsha, (_fc, tb, _rels) in tree_refs.items():
        tentry = targets_map[f"targets/trees/sha256-{tsha.split(':', 1)[1]}.tar"]
        if tentry.length != tb or tb > _V11C.MAX_TREE_ARCHIVE_BYTES:
            raise V11Stage4Error(f"tree {tsha} signed length out of bounds", code="tree_size_mismatch")
        aggregate_bytes += tentry.length
    if aggregate_bytes > MAX_RELEASE_V11_TOTAL_BYTES:
        raise V11Stage4Error(
            f"aggregate v11 release target size {aggregate_bytes} exceeds cap {MAX_RELEASE_V11_TOTAL_BYTES}",
            code="size_cap_exceeded",
        )

    blob_sources: dict[str, tuple[Path, str, int]] = {}
    tree_sources: dict[str, tuple[Path, str, ParsedTreeManifest]] = {}
    q_blob_paths: dict[str, str] = {}
    q_tree_paths: dict[str, str] = {}
    q_blob_ids: dict[str, tuple[str, int, int, int, int]] = {}
    q_tree_ids: dict[str, tuple[str, int, int, int, int]] = {}

    state_dfd: int | None = None
    q_root_dfd: int | None = None
    q_blobs_dfd: int | None = None
    q_trees_dfd: int | None = None
    q_blobs_st: os.stat_result | None = None
    q_trees_st: os.stat_result | None = None
    q_blobs_path = state_dir / "quarantine" / "blobs"
    q_trees_path = state_dir / "quarantine" / "trees"
    try:
        if write_quarantine:
            # H6: Pin state_dfd -> quarantine_dfd -> {blobs_dfd, trees_dfd} within state_dir's mount!
            state_dfd, state_st, state_mnt = _open_trusted_root_dfd(state_dir, label="state_dir")
            q_root_dfd, _qst = _open_or_create_subdir_at_dfd(
                state_dfd, "quarantine", mode=0o700, expected_dev=state_st.st_dev, expected_mnt_id=state_mnt, label="quarantine"
            )
            q_blobs_dfd, q_blobs_st = _open_or_create_subdir_at_dfd(
                q_root_dfd, "blobs", mode=0o700, expected_dev=state_st.st_dev, expected_mnt_id=state_mnt, label="quarantine/blobs"
            )
            q_trees_dfd, q_trees_st = _open_or_create_subdir_at_dfd(
                q_root_dfd, "trees", mode=0o700, expected_dev=state_st.st_dev, expected_mnt_id=state_mnt, label="quarantine/trees"
            )

        for bsha, size_bytes in sorted(blob_refs.items()):
            bhex = bsha.split(":", 1)[1]
            fname = f"sha256-{bhex}"
            tpath = f"targets/blobs/{fname}"
            tentry = targets_map[tpath]
            try:
                raw = _TUF.read_file_in_dir_nofollow(
                    release_dir,
                    ("targets", "blobs", fname),
                    max_bytes=tentry.length,
                    label=tpath,
                )
            except _TUF.TufReleaseError as exc:
                raise V11Stage4Error(str(exc), code="blob_read_error") from exc
            if len(raw) != tentry.length or len(raw) != size_bytes:
                raise V11Stage4Error(
                    f"blob {tpath} length {len(raw)} != signed {tentry.length} / goal {size_bytes}",
                    code="blob_size_mismatch",
                )
            actual_hex = hashlib.sha256(raw).hexdigest()
            if not hmac.compare_digest(actual_hex, bhex) or not hmac.compare_digest(actual_hex, tentry.sha256):
                raise V11Stage4Error(f"blob {tpath} digest mismatch", code="blob_digest_mismatch")
            if q_blobs_dfd is not None and q_blobs_st is not None:
                fst = _atomic_write_bytes_at_dfd(q_blobs_dfd, fname, raw, mode=0o444)
                qp = q_blobs_path / fname
                q_blob_paths[bsha] = os.fspath(qp)
                q_blob_ids[bsha] = (fname, q_blobs_st.st_dev, q_blobs_st.st_ino, fst.st_dev, fst.st_ino)
                blob_sources[bsha] = (q_blobs_path, fname, size_bytes)
            else:
                blob_sources[bsha] = (release_dir / "targets" / "blobs", fname, size_bytes)

        for tsha, (fc, tb, req_rels) in sorted(tree_refs.items()):
            thex = tsha.split(":", 1)[1]
            tname = f"sha256-{thex}.tar"
            tpath = f"targets/trees/{tname}"
            tentry = targets_map[tpath]
            try:
                raw = _TUF.read_file_in_dir_nofollow(
                    release_dir,
                    ("targets", "trees", tname),
                    max_bytes=tentry.length,
                    label=tpath,
                )
            except _TUF.TufReleaseError as exc:
                raise V11Stage4Error(str(exc), code="tree_read_error") from exc
            if len(raw) != tentry.length:
                raise V11Stage4Error(f"tree {tpath} length {len(raw)} != signed {tentry.length}", code="tree_size_mismatch")
            # M5: Stream-validate into compact ParsedTreeManifest (never retaining decoded member copies in RAM!).
            manifest, _empty = _validate_tree_archive_stream(
                raw,
                expected_sha256=tsha,
                expected_file_count=fc,
                expected_total_bytes=tb,
                required_relpaths=req_rels,
                retain_payloads=False,
            )
            if q_trees_dfd is not None and q_trees_st is not None:
                fst = _atomic_write_bytes_at_dfd(q_trees_dfd, tname, raw, mode=0o444)
                qp = q_trees_path / tname
                q_tree_paths[tsha] = os.fspath(qp)
                q_tree_ids[tsha] = (tname, q_trees_st.st_dev, q_trees_st.st_ino, fst.st_dev, fst.st_ino)
                tree_sources[tsha] = (q_trees_path, tname, manifest)
            else:
                tree_sources[tsha] = (release_dir / "targets" / "trees", tname, manifest)

        if state_dfd is not None:
            _assert_live_dir_identity(state_dir, state_st, label="state_dir")
    finally:
        for fd in (q_trees_dfd, q_blobs_dfd, q_root_dfd, state_dfd):
            if fd is not None:
                os.close(fd)

    return QuarantinedV11Release(
        blob_sources=blob_sources,
        tree_sources=tree_sources,
        quarantine_blob_paths=q_blob_paths,
        quarantine_tree_paths=q_tree_paths,
        quarantine_blob_ids=q_blob_ids,
        quarantine_tree_ids=q_tree_ids,
    )


# ---------------------------------------------------------------------------
# 3. Pinned-Descriptor Generation Extraction & Blob Promotion (H5/H6)
# ---------------------------------------------------------------------------


def _verify_extracted_generation_dfd(
    root_fd: int,
    manifest: ParsedTreeManifest,
    *,
    expected_dev: int,
    expected_mnt_id: int | None,
) -> None:
    """Re-verify every dir, file, mode, link count, mount boundary, and SHA-256 strictly via `dir_fd`."""
    found_files: set[str] = set()
    found_dirs: set[str] = set()
    euid = os.geteuid()

    def _walk_dfd(dfd: int, prefix: str, depth: int) -> None:
        if depth > MAX_TREE_DEPTH:
            raise V11Stage4Error("generation dir exceeds max depth", code="generation_tampered")
        dst = os.fstat(dfd)
        if not stat.S_ISDIR(dst.st_mode) or dst.st_uid != euid or (dst.st_mode & 0o7777) != 0o555:
            raise V11Stage4Error(
                f"generation dir {prefix or '.'!r} has unsafe owner/mode {oct(dst.st_mode)}",
                code="generation_tampered",
            )
        _assert_same_mount(expected_dev, expected_mnt_id, dfd, label=f"generation/{prefix or '.'}")
        for name in sorted(os.listdir(dfd)):
            rel = f"{prefix}/{name}" if prefix else name
            try:
                cst = os.lstat(name, dir_fd=dfd)
            except OSError as exc:
                raise V11Stage4Error(f"cannot lstat generation member {rel!r}: {exc}", code="generation_tampered") from exc
            if stat.S_ISLNK(cst.st_mode):
                raise V11Stage4Error(f"unexpected symlink {rel!r} inside generation dir", code="generation_tampered")
            if stat.S_ISDIR(cst.st_mode):
                if rel not in manifest.dirs:
                    raise V11Stage4Error(f"unexpected extra dir {rel!r} in generation dir", code="generation_tampered")
                found_dirs.add(rel)
                sub_fd = os.open(name, _O_DIR_NOFOLLOW, dir_fd=dfd)
                try:
                    _walk_dfd(sub_fd, rel, depth + 1)
                finally:
                    os.close(sub_fd)
            elif stat.S_ISREG(cst.st_mode):
                if cst.st_uid != euid or cst.st_nlink != 1 or (cst.st_mode & 0o7022):
                    raise V11Stage4Error(f"generation file {rel!r} invalid owner/links/mode", code="generation_tampered")
                if rel not in manifest.file_entries:
                    raise V11Stage4Error(f"unexpected extra file {rel!r} in generation dir", code="generation_tampered")
                exp_mode, exp_size, exp_hex = manifest.file_entries[rel]
                if (cst.st_mode & 0o7777) != exp_mode or cst.st_size != exp_size:
                    raise V11Stage4Error(f"generation file {rel!r} mode or size mismatch", code="generation_tampered")
                ffd = os.open(name, _O_FILE_NOFOLLOW, dir_fd=dfd)
                try:
                    # M6: Verify file descriptor mount ID (fail-closed on Linux) AND ownership/mode/inode on ffd!
                    _assert_same_mount(expected_dev, expected_mnt_id, ffd, label=f"generation file {rel!r}")
                    fst = os.fstat(ffd)
                    if (
                        not stat.S_ISREG(fst.st_mode)
                        or fst.st_dev != expected_dev
                        or fst.st_ino != cst.st_ino
                        or fst.st_uid != euid
                        or fst.st_nlink != 1
                        or (fst.st_mode & 0o7777) != exp_mode
                        or fst.st_size != exp_size
                    ):
                        raise V11Stage4Error(f"generation file {rel!r} identity or metadata diverged", code="generation_tampered")
                    hasher = hashlib.sha256()
                    total = 0
                    while True:
                        chunk = os.read(ffd, 65536)
                        if not chunk:
                            break
                        total += len(chunk)
                        if total > exp_size:
                            raise V11Stage4Error(f"generation file {rel!r} grew past expected size", code="generation_tampered")
                        hasher.update(chunk)
                    if total != exp_size or not hmac.compare_digest(hasher.hexdigest(), exp_hex):
                        raise V11Stage4Error(f"generation file {rel!r} digest mismatch", code="generation_tampered")
                finally:
                    os.close(ffd)
                found_files.add(rel)
            else:
                raise V11Stage4Error(f"unexpected special entry {rel!r} in generation dir", code="generation_tampered")

    _walk_dfd(root_fd, "", 0)
    if found_files != set(manifest.file_entries.keys()) or found_dirs != set(manifest.dirs):
        raise V11Stage4Error("extracted generation file/dir set does not match archive", code="generation_tampered")


def _verify_extracted_generation_dir(gen_dir: Path, parsed_or_manifest: ParsedTreeArchive | ParsedTreeManifest) -> None:
    """Verify extracted generation dir using expected mount identity derived from its pinned parent (M3)."""
    manifest = parsed_or_manifest.to_manifest() if isinstance(parsed_or_manifest, ParsedTreeArchive) else parsed_or_manifest
    parent_dfd, parent_st, parent_mnt = _open_trusted_root_dfd(gen_dir.parent, label=os.fspath(gen_dir.parent))
    gen_dfd: int | None = None
    try:
        try:
            gen_dfd = os.open(gen_dir.name, _O_DIR_NOFOLLOW, dir_fd=parent_dfd)
        except OSError as exc:
            raise V11Stage4Error(f"cannot open extracted generation {gen_dir}: {exc}", code="generation_tampered") from exc
        gst = os.fstat(gen_dfd)
        if not stat.S_ISDIR(gst.st_mode) or gst.st_uid != os.geteuid() or (gst.st_mode & 0o022):
            raise V11Stage4Error(f"extracted generation {gen_dir} has untrusted owner/mode", code="generation_tampered")
        _assert_same_mount(parent_st.st_dev, parent_mnt, gen_dfd, label=os.fspath(gen_dir))
        _verify_extracted_generation_dfd(gen_dfd, manifest, expected_dev=parent_st.st_dev, expected_mnt_id=parent_mnt)
    finally:
        if gen_dfd is not None:
            os.close(gen_dfd)
        os.close(parent_dfd)


def _extract_tar_bytes_into_gens_dfd(
    gens_dfd: int,
    gens_path: Path,
    gens_st: os.stat_result,
    gens_mnt: int | None,
    tar_bytes: bytes,
    manifest: ParsedTreeManifest,
) -> Path:
    """Deterministically extract `tar_bytes` under pinned `gens_dfd` (`0555`/`0444`, zero pathname chmods, H5/H6)."""
    gen_name = f"sha256-{manifest.sha256_hex}"
    final_dir = gens_path / gen_name
    try:
        existing_fd = os.open(gen_name, _O_DIR_NOFOLLOW, dir_fd=gens_dfd)
    except FileNotFoundError:
        existing_fd = None
    except OSError as exc:
        raise V11Stage4Error(f"cannot inspect existing generation {final_dir}: {exc}", code="generation_tampered") from exc

    if existing_fd is not None:
        try:
            _assert_same_mount(gens_st.st_dev, gens_mnt, existing_fd, label=gen_name)
            _verify_extracted_generation_dfd(existing_fd, manifest, expected_dev=gens_st.st_dev, expected_mnt_id=gens_mnt)
        finally:
            os.close(existing_fd)
        return final_dir

    tmp_name = f".tmp-{gen_name}-{os.getpid()}-{secrets.token_hex(6)}"
    os.mkdir(tmp_name, 0o700, dir_fd=gens_dfd)
    tmp_dfd = os.open(tmp_name, _O_DIR_NOFOLLOW, dir_fd=gens_dfd)
    tmp_st = os.fstat(tmp_dfd)
    try:
        _assert_same_mount(gens_st.st_dev, gens_mnt, tmp_dfd, label=tmp_name)

        # Create directories top-down strictly via dir_fd!
        for rel_d in sorted(manifest.dirs, key=lambda s: (s.count("/"), s)):
            parts = rel_d.split("/")
            cur_fd = os.dup(tmp_dfd)
            try:
                for part in parts:
                    try:
                        os.mkdir(part, 0o700, dir_fd=cur_fd)
                    except FileExistsError:
                        pass
                    nxt_fd = os.open(part, _O_DIR_NOFOLLOW, dir_fd=cur_fd)
                    os.close(cur_fd)
                    cur_fd = nxt_fd
                    _assert_same_mount(gens_st.st_dev, gens_mnt, cur_fd, label=rel_d)
            finally:
                os.close(cur_fd)

        # Stream regular files directly from validated tar into dir_fd + O_EXCL + fchmod + fsync!
        with tarfile.open(fileobj=io.BytesIO(tar_bytes), mode="r:") as tf:
            while True:
                member = tf.next()
                if member is None:
                    break
                if not member.isfile():
                    continue
                rel_f = member.name[2:] if member.name.startswith("./") else member.name
                fmode, fsize, _fhex = manifest.file_entries[rel_f]
                ef = tf.extractfile(member)
                if ef is None:
                    raise V11Stage4Error(f"cannot read tree member {rel_f!r}", code="tar_unsafe")
                parts = rel_f.split("/")
                cur_fd = os.dup(tmp_dfd)
                try:
                    for part in parts[:-1]:
                        nxt_fd = os.open(part, _O_DIR_NOFOLLOW, dir_fd=cur_fd)
                        os.close(cur_fd)
                        cur_fd = nxt_fd
                    leaf = parts[-1]
                    wflags = (
                        os.O_WRONLY
                        | os.O_CREAT
                        | os.O_EXCL
                        | getattr(os, "O_NOFOLLOW", 0)
                        | getattr(os, "O_CLOEXEC", 0)
                    )
                    ffd = os.open(leaf, wflags, 0o600, dir_fd=cur_fd)
                    try:
                        written = 0
                        while True:
                            chunk = ef.read(65536)
                            if not chunk:
                                break
                            view = memoryview(chunk)
                            off = 0
                            while off < len(view):
                                n = os.write(ffd, view[off:])
                                if n <= 0:
                                    raise OSError(errno.EIO, "short write")
                                off += n
                            written += len(chunk)
                        if written != fsize:
                            raise V11Stage4Error(f"short extract for {rel_f!r}", code="tar_unsafe")
                        os.fchmod(ffd, fmode)
                        _fsync_fd(ffd)
                    finally:
                        os.close(ffd)
                    _fsync_fd(cur_fd)
                finally:
                    os.close(cur_fd)

        # H6: Seal all subdirectories bottom-up strictly via pinned dir_fd + fchmod (NEVER pathname chmod)!
        for rel_d in sorted(manifest.dirs, key=lambda s: (-s.count("/"), s)):
            parts = rel_d.split("/")
            cur_fd = os.dup(tmp_dfd)
            try:
                for part in parts:
                    nxt_fd = os.open(part, _O_DIR_NOFOLLOW, dir_fd=cur_fd)
                    os.close(cur_fd)
                    cur_fd = nxt_fd
                os.fchmod(cur_fd, 0o555)
                _fsync_fd(cur_fd)
            finally:
                os.close(cur_fd)
        os.fchmod(tmp_dfd, 0o555)
        _fsync_fd(tmp_dfd)

        # Re-verify every extracted file/dir on held tmp_dfd BEFORE atomic publish!
        _verify_extracted_generation_dfd(tmp_dfd, manifest, expected_dev=gens_st.st_dev, expected_mnt_id=gens_mnt)
        _assert_live_dir_identity(gens_path, gens_st, label="generations_root")

        # Publish atomically without clobbering an existing directory (using renameat_noreplace where available).
        published, pub_err = _renameat_noreplace(gens_dfd, tmp_name, gens_dfd, gen_name)
        if published:
            _fsync_fd(gens_dfd)
        else:
            if pub_err in (errno.EEXIST, errno.ENOTEMPTY):
                ex_fd = os.open(gen_name, _O_DIR_NOFOLLOW, dir_fd=gens_dfd)
                try:
                    _assert_same_mount(gens_st.st_dev, gens_mnt, ex_fd, label=gen_name)
                    _verify_extracted_generation_dfd(ex_fd, manifest, expected_dev=gens_st.st_dev, expected_mnt_id=gens_mnt)
                finally:
                    os.close(ex_fd)
                _rmtree_at_dfd_readonly(
                    gens_dfd, tmp_name, expected_dev=gens_st.st_dev, expected_mnt_id=gens_mnt, expected_root_ino=tmp_st.st_ino
                )
            else:
                try:
                    os.rename(tmp_name, gen_name, src_dir_fd=gens_dfd, dst_dir_fd=gens_dfd)
                    _fsync_fd(gens_dfd)
                except OSError:
                    ex_fd = os.open(gen_name, _O_DIR_NOFOLLOW, dir_fd=gens_dfd)
                    try:
                        _assert_same_mount(gens_st.st_dev, gens_mnt, ex_fd, label=gen_name)
                        _verify_extracted_generation_dfd(ex_fd, manifest, expected_dev=gens_st.st_dev, expected_mnt_id=gens_mnt)
                    finally:
                        os.close(ex_fd)
                    _rmtree_at_dfd_readonly(
                        gens_dfd, tmp_name, expected_dev=gens_st.st_dev, expected_mnt_id=gens_mnt, expected_root_ino=tmp_st.st_ino
                    )
    except BaseException:
        os.close(tmp_dfd)
        tmp_dfd = -1
        _rmtree_at_dfd_readonly(
            gens_dfd, tmp_name, expected_dev=gens_st.st_dev, expected_mnt_id=gens_mnt, expected_root_ino=tmp_st.st_ino
        )
        raise
    finally:
        if tmp_dfd >= 0:
            os.close(tmp_dfd)

    return final_dir


def extract_tree_to_generation_dir(
    state_dir: Path,
    parsed: ParsedTreeArchive,
    *,
    generations_root: Path | None = None,
) -> Path:
    """Deterministically extract `parsed` into `<generations_root>/sha256-<hex>/` (`0555`/`0444`)."""
    manifest = parsed.to_manifest()
    state_dfd, state_st, state_mnt = _open_trusted_root_dfd(state_dir, label="state_dir")
    try:
        if generations_root is not None:
            gens_dfd, gens_st, gens_mnt = _open_trusted_root_dfd(generations_root, label="generations_root")
            try:
                verify_external_generations_root_owner(gens_dfd, state_dir, state_st, generations_root=generations_root)
                return _extract_tar_bytes_into_gens_dfd(
                    gens_dfd, generations_root, gens_st, gens_mnt, parsed.tar_bytes, manifest
                )
            finally:
                os.close(gens_dfd)
        gens_dfd, gens_st = _open_or_create_subdir_at_dfd(
            state_dfd, "generations", mode=0o755, expected_dev=state_st.st_dev, expected_mnt_id=state_mnt, label="generations"
        )
        try:
            return _extract_tar_bytes_into_gens_dfd(
                gens_dfd, state_dir / "generations", gens_st, state_mnt, parsed.tar_bytes, manifest
            )
        finally:
            os.close(gens_dfd)
    finally:
        os.close(state_dfd)


def stage_v11_release_content(
    state_dir: Path,
    quarantined: QuarantinedV11Release,
    *,
    generations_root: Path | None = None,
) -> tuple[dict[str, str], dict[str, str]]:
    """Promote verified blobs & extract immutable trees strictly through pinned `dir_fd`s (H3/H6)."""
    staged_blobs: dict[str, str] = {}
    staged_trees: dict[str, str] = {}
    eff_gens_path = generations_root if generations_root is not None else (state_dir / "generations")

    state_dfd, state_st, state_mnt = _open_trusted_root_dfd(state_dir, label="state_dir")
    blobs_dfd: int | None = None
    trees_dfd: int | None = None
    gens_dfd: int | None = None
    q_root_dfd: int | None = None
    q_blobs_dfd: int | None = None
    q_trees_dfd: int | None = None
    q_blobs_st: os.stat_result | None = None
    q_trees_st: os.stat_result | None = None
    try:
        blobs_dfd, _bst = _open_or_create_subdir_at_dfd(
            state_dfd, "blobs", mode=0o700, expected_dev=state_st.st_dev, expected_mnt_id=state_mnt, label="blobs"
        )
        trees_dfd, _tst = _open_or_create_subdir_at_dfd(
            state_dfd, "trees", mode=0o700, expected_dev=state_st.st_dev, expected_mnt_id=state_mnt, label="trees"
        )
        if generations_root is not None:
            gens_dfd, gens_st, gens_mnt = _open_trusted_root_dfd(generations_root, label="generations_root")
            verify_external_generations_root_owner(gens_dfd, state_dir, state_st, generations_root=generations_root)
        else:
            gens_dfd, gens_st = _open_or_create_subdir_at_dfd(
                state_dfd, "generations", mode=0o755, expected_dev=state_st.st_dev, expected_mnt_id=state_mnt, label="generations"
            )
            gens_mnt = state_mnt

        # Astra R7 M1: Open pinned quarantine subdirs strictly through the verified state_dfd (ownership, mode, O_NOFOLLOW, mount).
        if quarantined.quarantine_blob_ids or quarantined.quarantine_tree_ids:
            try:
                q_root_dfd, _qrst = _open_or_create_subdir_at_dfd(
                    state_dfd, "quarantine", mode=0o700, expected_dev=state_st.st_dev, expected_mnt_id=state_mnt,
                    label="quarantine", create=False,
                )
                if quarantined.quarantine_blob_ids:
                    q_blobs_dfd, q_blobs_st = _open_or_create_subdir_at_dfd(
                        q_root_dfd, "blobs", mode=0o700, expected_dev=state_st.st_dev, expected_mnt_id=state_mnt,
                        label="quarantine/blobs", create=False,
                    )
                if quarantined.quarantine_tree_ids:
                    q_trees_dfd, q_trees_st = _open_or_create_subdir_at_dfd(
                        q_root_dfd, "trees", mode=0o700, expected_dev=state_st.st_dev, expected_mnt_id=state_mnt,
                        label="quarantine/trees", create=False,
                    )
            except V11Stage4Error:
                # Ambiguous quarantine directory binding: keep promotion reading from verified sources, skip post-commit unlink!
                for _fd_tmp in (q_trees_dfd, q_blobs_dfd, q_root_dfd):
                    if _fd_tmp is not None:
                        os.close(_fd_tmp)
                q_root_dfd = q_blobs_dfd = q_trees_dfd = None
                q_blobs_st = q_trees_st = None

        for bsha, (src_dir, src_name, expected_size) in sorted(quarantined.blob_sources.items()):
            bhex = bsha.split(":", 1)[1]
            fname = f"sha256-{bhex}"
            q_meta = quarantined.quarantine_blob_ids.get(bsha)
            if (
                q_meta is not None
                and q_blobs_dfd is not None
                and q_blobs_st is not None
                and q_meta[0] == src_name == fname
                and (q_blobs_st.st_dev, q_blobs_st.st_ino) == (q_meta[1], q_meta[2])
            ):
                raw, _fst = _read_regular_file_at_dfd_with_stat(
                    q_blobs_dfd, fname, max_bytes=expected_size + 1, label=f"quarantine/blobs/{fname}"
                )
            else:
                raw = _read_regular_file_nofollow(src_dir, src_name, max_bytes=expected_size + 1)
            if len(raw) != expected_size or not hmac.compare_digest(hashlib.sha256(raw).hexdigest(), bhex):
                raise V11Stage4Error(f"quarantined blob {src_dir / src_name} tampered before promotion", code="integrity_error")
            try:
                os.lstat(fname, dir_fd=blobs_dfd)
                exists = True
            except FileNotFoundError:
                exists = False
            if exists:
                existing = _read_regular_file_at_dfd(blobs_dfd, fname, max_bytes=expected_size + 1, label=f"blobs/{fname}")
                if len(existing) != expected_size or not hmac.compare_digest(hashlib.sha256(existing).hexdigest(), bhex):
                    raise V11Stage4Error(f"retained blob blobs/{fname} digest tampered", code="integrity_error")
            else:
                _atomic_write_bytes_at_dfd(blobs_dfd, fname, raw, mode=0o444)
            staged_blobs[bsha] = os.fspath(state_dir / "blobs" / fname)

        for tsha, (src_dir, src_name, manifest) in sorted(quarantined.tree_sources.items()):
            thex = manifest.sha256_hex
            tname = f"sha256-{thex}.tar"
            q_meta = quarantined.quarantine_tree_ids.get(tsha)
            if (
                q_meta is not None
                and q_trees_dfd is not None
                and q_trees_st is not None
                and q_meta[0] == src_name == tname
                and (q_trees_st.st_dev, q_trees_st.st_ino) == (q_meta[1], q_meta[2])
            ):
                tar_bytes, _fst = _read_regular_file_at_dfd_with_stat(
                    q_trees_dfd, tname, max_bytes=manifest.tar_size + 1, label=f"quarantine/trees/{tname}"
                )
            else:
                tar_bytes = _read_regular_file_nofollow(src_dir, src_name, max_bytes=manifest.tar_size + 1)
            if len(tar_bytes) != manifest.tar_size or not hmac.compare_digest(hashlib.sha256(tar_bytes).hexdigest(), thex):
                raise V11Stage4Error(f"quarantined tree {src_dir / src_name} tampered before promotion", code="integrity_error")
            try:
                os.lstat(tname, dir_fd=trees_dfd)
                t_exists = True
            except FileNotFoundError:
                t_exists = False
            if t_exists:
                existing_tar = _read_regular_file_at_dfd(trees_dfd, tname, max_bytes=manifest.tar_size + 1, label=f"trees/{tname}")
                if len(existing_tar) != manifest.tar_size or not hmac.compare_digest(
                    hashlib.sha256(existing_tar).hexdigest(), thex
                ):
                    raise V11Stage4Error(f"retained tree archive trees/{tname} digest tampered", code="integrity_error")
            else:
                _atomic_write_bytes_at_dfd(trees_dfd, tname, tar_bytes, mode=0o444)
            gen_dir = _extract_tar_bytes_into_gens_dfd(gens_dfd, eff_gens_path, gens_st, gens_mnt, tar_bytes, manifest)
            staged_trees[tsha] = os.fspath(gen_dir)

        _assert_live_dir_identity(state_dir, state_st, label="state_dir")
        # Astra R9 L2 / Fable R9 L1: Leave canonical promoted quarantine entries to locked quarantine GC
        # (`gc_v11_content_store(sweep_quarantine=True)`) so no separate unrecovered claim namespace is needed.
    finally:
        for fd in (q_trees_dfd, q_blobs_dfd, q_root_dfd, gens_dfd, trees_dfd, blobs_dfd, state_dfd):
            if fd is not None:
                os.close(fd)

    return staged_blobs, staged_trees


# ---------------------------------------------------------------------------
# 4. Bounded Line-Ending-Preserving Unified UTF-8 Briefing Renderer (O-1/G-2/G-4/D5/M4/M5)
# ---------------------------------------------------------------------------


def _decode_utf8_line_pairs(data: bytes) -> list[tuple[str, str]] | None:
    """Decode `data` into `(raw_line, rendered_line)` pairs, or `None` for binary/non-UTF-8 input."""
    if b"\x00" in data:
        return None
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return None
    # M4: Preserve line endings (LF vs CRLF vs missing trailing newline)!
    raw_lines = text.splitlines(keepends=True)
    out: list[tuple[str, str]] = []
    for ln in raw_lines:
        if ln.endswith("\r\n"):
            out.append((ln, ln[:-2] + "<CRLF>\n"))
        elif ln.endswith("\r"):
            out.append((ln, ln[:-1] + "<CR>\n"))
        elif ln.endswith("\n"):
            out.append((ln, ln))
        else:
            out.append((ln, ln + "\n\\ No newline at end of file\n"))
    return out


def _decode_utf8_lines_keepends(data: bytes) -> list[str] | None:
    pairs = _decode_utf8_line_pairs(data)
    return None if pairs is None else [rendered for _raw, rendered in pairs]


def _rendered_lines_collide(*pair_lists: Sequence[tuple[str, str]]) -> bool:
    """True when two RAW-distinct lines render to the SAME text (the line-ending markers are not injective: a real CRLF line
    and a literal `<CRLF>` line render identically), so a unified diff could silently treat a changed line as unchanged."""
    seen: dict[str, str] = {}
    for pairs in pair_lists:
        for raw, rendered in pairs:
            prior = seen.setdefault(rendered, raw)
            if prior != raw:
                return True
    return False


def _format_unified_diff_bounded_ex(
    old_bytes: bytes | None,
    new_bytes: bytes | None,
    *,
    label: str,
    budget_remaining: int,
) -> tuple[str, int, str | None]:
    """Render deterministic bounded unified UTF-8 diff preserving line endings, returning `(text, used_bytes, gap_code)` (M4/M5/M6).

    `gap_code` is `None` when the diff is shown completely; otherwise the canonical `v11_contract` display-gap code naming
    why it is not (#204 N6/E10): `diff_lines_cap` (200 lines), `diff_bytes_cap` (16 KiB), `diff_budget_exhausted` (the
    shared 128 KiB budget, including a diff that could not be shown at all), `content_oversized`, `content_binary`,
    or `content_digest_only`. An empty `text` with a non-`None` gap means the diff was omitted entirely.
    """
    if old_bytes == new_bytes:
        return "", 0, None
    if budget_remaining <= 0:
        return "", 0, _V11C.GAP_DIFF_BUDGET_EXHAUSTED
    # Which limit binds when the per-file byte cap `cap` is reached: the shared budget only if it is the smaller one.
    cap_gap = (
        _V11C.GAP_DIFF_BYTES_CAP
        if MAX_DIFF_BYTES_PER_FILE <= budget_remaining
        else _V11C.GAP_DIFF_BUDGET_EXHAUSTED
    )

    o_len = len(old_bytes) if old_bytes is not None else 0
    n_len = len(new_bytes) if new_bytes is not None else 0
    if o_len > MAX_DIFF_INPUT_BYTES or n_len > MAX_DIFF_INPUT_BYTES:
        o_desc = f"{o_len}B sha256:{hashlib.sha256(old_bytes).hexdigest()[:12]}" if old_bytes is not None else "absent"
        n_desc = f"{n_len}B sha256:{hashlib.sha256(new_bytes).hexdigest()[:12]}" if new_bytes is not None else "absent"
        msg = f"large-file {label}: {o_desc} -> {n_desc}"
        raw_m = msg.encode("utf-8")
        if len(raw_m) > budget_remaining:
            return "", 0, _V11C.GAP_DIFF_BUDGET_EXHAUSTED
        return msg, len(raw_m), _V11C.GAP_CONTENT_OVERSIZED

    old_pairs = _decode_utf8_line_pairs(old_bytes) if old_bytes is not None else []
    new_pairs = _decode_utf8_line_pairs(new_bytes) if new_bytes is not None else []
    old_lines = None if old_pairs is None else [rendered for _raw, rendered in old_pairs]
    new_lines = None if new_pairs is None else [rendered for _raw, rendered in new_pairs]
    if (old_bytes is not None and old_lines is None) or (new_bytes is not None and new_lines is None):
        o_desc = f"{o_len}B sha256:{hashlib.sha256(old_bytes).hexdigest()[:12]}" if old_bytes is not None else "absent"
        n_desc = f"{n_len}B sha256:{hashlib.sha256(new_bytes).hexdigest()[:12]}" if new_bytes is not None else "absent"
        msg = f"binary {label}: {o_desc} -> {n_desc}"
        raw_m = msg.encode("utf-8")
        if len(raw_m) > budget_remaining:
            return "", 0, _V11C.GAP_DIFF_BUDGET_EXHAUSTED
        return msg, len(raw_m), _V11C.GAP_CONTENT_BINARY

    assert old_lines is not None and new_lines is not None
    assert old_pairs is not None and new_pairs is not None
    # A raw-distinct pair that renders identically can sit inside an `equal` diff block and be silently shown as unchanged
    # even when OTHER lines differ and the diff is non-empty: never report such a diff as complete.
    collision = _rendered_lines_collide(old_pairs, new_pairs)
    cap = min(MAX_DIFF_BYTES_PER_FILE, budget_remaining)
    trunc_suffix = "\n... <diff truncated>"
    trunc_bytes = len(trunc_suffix.encode("utf-8"))

    # M5: Stream from difflib.unified_diff generator incrementally instead of materializing full list!
    collected: list[str] = []
    used_bytes = 0
    truncated: str | None = None
    diff_iter = difflib.unified_diff(
        old_lines,
        new_lines,
        fromfile=f"a/{label.lstrip('/')}\n",
        tofile=f"b/{label.lstrip('/')}\n",
        n=2,
    )
    for idx, line in enumerate(diff_iter):
        clean_line = line.rstrip("\n")
        if idx >= MAX_DIFF_LINES_PER_FILE:
            truncated = _V11C.GAP_DIFF_LINES_CAP
            break
        piece = (("\n" if collected else "") + clean_line).encode("utf-8")
        if used_bytes + len(piece) > cap:
            truncated = cap_gap
            break
        collected.append(clean_line)
        used_bytes += len(piece)

    if not collected:
        # M4: Guarantee unequal byte inputs NEVER render as an empty diff!
        o_desc = f"{o_len}B sha256:{hashlib.sha256(old_bytes).hexdigest()[:12]}" if old_bytes is not None else "absent"
        n_desc = f"{n_len}B sha256:{hashlib.sha256(new_bytes).hexdigest()[:12]}" if new_bytes is not None else "absent"
        msg = f"changed {label}: {o_desc} -> {n_desc}"
        raw_m = msg.encode("utf-8")
        if len(raw_m) > cap:
            return "", 0, cap_gap
        if truncated is None and (
            (old_bytes is None and new_bytes == b"") or (old_bytes == b"" and new_bytes is None)
        ):
            # Adding or removing a zero-byte file: the message states 100% of the change (there are no bytes to show), so
            # it is a complete display. Non-empty inputs whose rendered lines merely collide stay `content_digest_only`.
            return msg, len(raw_m), None
        return msg, len(raw_m), (truncated or _V11C.GAP_CONTENT_DIGEST_ONLY)

    rendered = "\n".join(collected)
    if truncated:
        while rendered and len(rendered.encode("utf-8")) + trunc_bytes > cap:
            rendered = rendered.rsplit("\n", 1)[0] if "\n" in rendered else ""
        if len(rendered.encode("utf-8")) + trunc_bytes <= cap:
            rendered = (rendered + trunc_suffix) if rendered else trunc_suffix.lstrip("\n")
    raw_out = rendered.encode("utf-8")
    return rendered, len(raw_out), truncated or (_V11C.GAP_CONTENT_DIGEST_ONLY if collision else None)


def _format_unified_diff_bounded(
    old_bytes: bytes | None,
    new_bytes: bytes | None,
    *,
    label: str,
    budget_remaining: int,
) -> tuple[str, int, bool]:
    """Legacy `(text, used_bytes, was_truncated)` view of `_format_unified_diff_bounded_ex` (binary/oversized stay `False`)."""
    text, used, gap = _format_unified_diff_bounded_ex(
        old_bytes, new_bytes, label=label, budget_remaining=budget_remaining
    )
    return text, used, gap in _V11C.DISPLAY_GAP_TRUNCATION_CODES


def _load_retained_blob(state_dir: Path, bsha: str, quarantined: QuarantinedV11Release | None) -> bytes | None:
    if not isinstance(bsha, str) or not _V11C.SHA256_RE.match(bsha):
        return None
    bhex = bsha.split(":", 1)[1]
    if quarantined is not None and bsha in quarantined.blob_sources:
        sdir, sname, ssize = quarantined.blob_sources[bsha]
        try:
            raw = _read_regular_file_nofollow(sdir, sname, max_bytes=ssize + 1)
            if len(raw) == ssize and hmac.compare_digest(hashlib.sha256(raw).hexdigest(), bhex):
                return raw
        except (OSError, V11Stage4Error):
            pass
    fname = f"sha256-{bhex}"
    for sub in ("blobs", "quarantine/blobs"):
        d = state_dir / sub
        if os.path.lexists(os.fspath(d / fname)):
            try:
                raw = _read_regular_file_nofollow(d, fname, max_bytes=_V11C.MAX_FILE_BLOB_BYTES)
                if hmac.compare_digest(hashlib.sha256(raw).hexdigest(), bhex):
                    return raw
            except (OSError, V11Stage4Error):
                continue
    return None


def _load_tree_tar_path_for_diff(
    state_dir: Path, tsha: str, quarantined: QuarantinedV11Release | None
) -> tuple[Path, str, int] | None:
    if not isinstance(tsha, str) or not _V11C.SHA256_RE.match(tsha):
        return None
    thex = tsha.split(":", 1)[1]
    if quarantined is not None and tsha in quarantined.tree_sources:
        sdir, sname, manifest = quarantined.tree_sources[tsha]
        return sdir, sname, manifest.tar_size
    tname = f"sha256-{thex}.tar"
    for sub in ("trees", "quarantine/trees"):
        td = state_dir / sub
        if os.path.lexists(os.fspath(td / tname)):
            try:
                st = os.lstat(os.fspath(td / tname))
                if stat.S_ISREG(st.st_mode) and st.st_size <= _V11C.MAX_TREE_ARCHIVE_BYTES:
                    return td, tname, st.st_size
            except OSError:
                continue
    return None


def _read_bounded_tree_members_for_diff(
    tar_dir: Path, tar_name: str, expected_hex: str, max_size: int
) -> dict[str, tuple[str, int, int, str, bytes | None]] | None:
    """Return `relpath -> (kind, norm_mode, size, sha256_hex, bytes_if_small_else_None)` with bounded RAM (M5)."""
    try:
        raw = _read_regular_file_nofollow(tar_dir, tar_name, max_bytes=max_size + 1)
    except (OSError, V11Stage4Error):
        return None
    if not hmac.compare_digest(hashlib.sha256(raw).hexdigest(), expected_hex):
        return None
    out: dict[str, tuple[str, int, int, str, bytes | None]] = {}
    total_small = 0
    try:
        with tarfile.open(fileobj=io.BytesIO(raw), mode="r:") as tf:
            cnt = 0
            while True:
                m = tf.next()
                if m is None:
                    break
                cnt += 1
                if cnt > MAX_TREE_MEMBERS:
                    return None
                nm = m.name[2:] if m.name.startswith("./") else m.name
                nm = nm.rstrip("/")
                if not nm or nm == ".":
                    continue
                # Record implicit parent directories deterministically so manifest reflects materialized dirs (M5).
                parts = nm.split("/")
                for pi in range(1, len(parts)):
                    pdir = "/".join(parts[:pi])
                    out.setdefault(pdir, ("dir", 0o555, 0, "", None))
                if m.isdir():
                    out[nm] = ("dir", 0o555, 0, "", None)
                    continue
                if not m.isfile() or m.size < 0 or m.size > _V11C.MAX_TREE_ARCHIVE_BYTES:
                    continue
                fmode = _normalize_tree_file_mode(m.mode)
                ef = tf.extractfile(m)
                if ef is None:
                    return None
                h = hashlib.sha256()
                keep_bytes = m.size <= MAX_DIFF_INPUT_BYTES and (total_small + m.size) <= (4 * MAX_BRIEFING_TOTAL_DIFF_BYTES)
                buf: list[bytes] = []
                read_n = 0
                while True:
                    c = ef.read(65536)
                    if not c:
                        break
                    read_n += len(c)
                    h.update(c)
                    if keep_bytes:
                        buf.append(c)
                if keep_bytes:
                    total_small += read_n
                    out[nm] = ("file", fmode, read_n, h.hexdigest(), b"".join(buf))
                else:
                    out[nm] = ("file", fmode, read_n, h.hexdigest(), None)
    except (tarfile.TarError, OSError):
        return None
    return out


def _extract_present_tree_symlinks(goal_doc: Mapping[str, Any] | None) -> dict[str, tuple[str, str, str]]:
    """Map `dest_path -> (domain, tree_id, relpath)` for all declared present generation-bound symlinks."""
    out: dict[str, tuple[str, str, str]] = {}
    if not isinstance(goal_doc, Mapping):
        return out
    domains = goal_doc.get("domains") or {}
    for dom_name, dom in domains.items():
        if dom_name == "device-trust" or not isinstance(dom, Mapping):
            continue
        entries = dom.get("entries")
        if not isinstance(entries, Mapping):
            continue
        symlinks = entries.get("symlink") or {}
        for spath, sbody in symlinks.items():
            if not isinstance(sbody, Mapping) or sbody.get("state") != "present":
                continue
            tgt = sbody.get("target")
            if isinstance(tgt, Mapping) and "tree" in tgt and "relpath" in tgt:
                out[spath] = (dom_name, tgt["tree"], tgt["relpath"])
    return out


def _extract_declared_dest_norm_keys(goal_doc: Mapping[str, Any] | None) -> set[str]:
    """Return normalized destination keys for all declared `file` and `symlink` entries (present or absent)."""
    out: set[str] = set()
    if not isinstance(goal_doc, Mapping):
        return out
    domains = goal_doc.get("domains") or {}
    for dom_name, dom in domains.items():
        if dom_name == "device-trust" or not isinstance(dom, Mapping):
            continue
        entries = dom.get("entries")
        if not isinstance(entries, Mapping):
            continue
        for kind in ("file", "symlink"):
            for p in (entries.get(kind) or {}).keys():
                if isinstance(p, str):
                    out.add(_V11C.darwin_norm_key(p))
    return out


def _hunk_side_is_renderable(side: Any, scope: str) -> bool:
    """A hunk side is a Mapping entry with an explicit, contract-valid `state`.

    `v11_contract.validate_goal_entries`: a `file` entry is `present` or `absent` (tombstone); an `artifact-tree` entry is
    only ever `present`. A `present` side must name a real `sha256` (file: `content.blob.sha256`; tree: `sha256`). A missing
    or unrecognized `state` (`{}`, `{"state": "bogus"}`) is non-renderable: it would otherwise derive no digest and read as
    "unchanged".
    """
    if not isinstance(side, Mapping):
        return False
    state = side.get("state")
    if state == "absent":
        return scope == "file"
    if state != "present":
        return False
    if scope == "file":
        content = side.get("content")
        blob = content.get("blob") if isinstance(content, Mapping) else None
        sha = blob.get("sha256") if isinstance(blob, Mapping) else None
    else:
        sha = side.get("sha256")
    return isinstance(sha, str) and bool(sha)


def _hunk_leaf_is_renderable(hunk: Any, scope: str) -> bool:
    """One authoritative-diff leaf: `{"new": e}` (add), `{"old": e}` (remove) or `{"old": e1, "new": e2}` (change).

    An absent side is the ABSENT KEY (explicit `None` is also tolerated for the other side of an add/remove), but at least
    one side must be a real entry and every supplied non-`None` side must be a well-formed entry; anything else (`{}`,
    `{"old": None}`, `{"new": "bad"}`, `{"old": None, "new": None}`) is non-renderable and can never read as "unchanged".
    """
    if not isinstance(hunk, Mapping) or not ("old" in hunk or "new" in hunk):
        return False
    sides = [hunk[k] for k in ("old", "new") if k in hunk]
    if all(s is None for s in sides):
        return False
    return all(s is None or _hunk_side_is_renderable(s, scope) for s in sides)


def render_v11_briefing_annotations(
    state_dir: Path,
    *,
    baseline_goal: Mapping[str, Any] | None,
    proposed_goal: Mapping[str, Any],
    diff: Mapping[str, Any] | None,
    quarantined: QuarantinedV11Release | None = None,
    ledger_rows: Sequence["ManagedLinkRow"] | None = None,
    extra_display_gaps: Sequence[tuple[str, str, int]] = (),
) -> tuple[dict[str, Any], list[str]]:
    """Render deterministic O-1/G-2 unified UTF-8 diffs, G-4 `dev_path` labels, and D5 sweep notices.

    Also builds the ONE canonical display-completeness verdict (`v11_contract.DisplayCompleteness`, #204 N6/E10): every
    file / tree omission, truncation (200 lines, 16 KiB per file, 128 KiB total) and non-renderable (binary, oversized,
    digest-only) input found here, merged with `extra_display_gaps` that the trusted briefing renderer collected for its
    own budgets (hunk cap, initial-entry cap, coverage lines, re-adoption). It is returned as
    `annotations["display_completeness"]`; `briefing_truncated` is derived from it, never computed separately.
    """
    budget = MAX_BRIEFING_TOTAL_DIFF_BYTES
    file_diffs: dict[str, str] = {}
    tree_diffs: dict[str, dict[str, str]] = {}
    tree_diff_stats: dict[str, dict[str, Any]] = {}
    dev_path_warnings: list[dict[str, str]] = []
    sweep_removals: list[dict[str, str]] = []
    summary_lines: list[str] = []

    file_total_changed = 0
    file_displayed = 0
    file_omitted = 0
    file_partial_truncated = 0
    display_gaps: list[tuple[str, str, int]] = [tuple(g) for g in extra_display_gaps]  # type: ignore[misc]

    prop_domains = proposed_goal.get("domains") or {}
    file_targets: list[tuple[str, str, Mapping[str, Any] | None, Mapping[str, Any] | None]] = []
    tree_targets: list[tuple[str, str, Mapping[str, Any] | None, Mapping[str, Any] | None]] = []

    def _inventory_all(
        base_doc: Mapping[str, Any] | None,
    ) -> None:
        """Queue every non-`device-trust` `file` / `artifact-tree` entry of the union of `base_doc` and the proposed goal.

        With `base_doc=None` every proposed entry is new (`old=None`). With a baseline, entries are PAIRED so that an added,
        modified or removed entry is rendered while an unchanged retained one (`old_sha == new_sha`) is skipped.
        """
        base_domains = (base_doc or {}).get("domains") if base_doc is not None else None
        base_domains = base_domains if isinstance(base_domains, Mapping) else {}
        for dom_name in sorted(set(prop_domains.keys()) | set(base_domains.keys())):
            if dom_name == "device-trust":
                continue
            for bucket_name, target_list in (("file", file_targets), ("artifact-tree", tree_targets)):
                new_bucket = _entries_bucket(prop_domains.get(dom_name), bucket_name)
                old_bucket = _entries_bucket(base_domains.get(dom_name), bucket_name)
                for ident in sorted(set(new_bucket.keys()) | set(old_bucket.keys())):
                    target_list.append((dom_name, ident, old_bucket.get(ident), new_bucket.get(ident)))

    def _entries_bucket(dom: Any, bucket_name: str) -> Mapping[str, Any]:
        entries = dom.get("entries") if isinstance(dom, Mapping) else None
        bucket = entries.get(bucket_name) if isinstance(entries, Mapping) else None
        return bucket if isinstance(bucket, Mapping) else {}

    baseline_sv = baseline_goal.get("schema_version") if baseline_goal is not None else None
    if diff is not None and "hunks" in diff:
        # 1. Same-version update: the authoritative diff carries per-entry hunks (an empty mapping is zero entry hunks).
        hunks = diff["hunks"]
        if not isinstance(hunks, Mapping):
            display_gaps.append((_V11C.GAP_ENTRY_NON_RENDERABLE, "hunks", 1))  # a PRESENT malformed `hunks` is never "no change"
            hunks = {}
        for dom_name in sorted(hunks.keys()):
            kinds = hunks[dom_name]
            if not isinstance(kinds, Mapping):
                display_gaps.append((_V11C.GAP_ENTRY_NON_RENDERABLE, "hunks", 1))
                continue
            for bucket_name, gap_scope, target_list in (
                ("file", "file", file_targets),
                ("artifact-tree", "tree", tree_targets),
            ):
                if bucket_name not in kinds:
                    continue  # an ABSENT bucket key is "no hunks of this kind"; a PRESENT null/non-Mapping bucket is malformed
                bucket = kinds[bucket_name]
                if not isinstance(bucket, Mapping):
                    display_gaps.append((_V11C.GAP_ENTRY_NON_RENDERABLE, gap_scope, 1))
                    continue
                for ident, hunk in sorted(bucket.items()):
                    if _hunk_leaf_is_renderable(hunk, gap_scope):
                        target_list.append((dom_name, ident, hunk.get("old"), hunk.get("new")))
                    else:
                        display_gaps.append((_V11C.GAP_ENTRY_NON_RENDERABLE, gap_scope, 1))
    elif baseline_goal is None:
        # 2. FIRST ADOPTION (no baseline): every proposed entry is new, so inventory them all.
        _inventory_all(None)
    elif diff is not None and "version_bump" in diff:
        # 3. SCHEMA MIGRATION: `compute_authoritative_diff` deliberately omits `hunks` on a `version_bump` (the diff carries
        # neither hunks nor coverage changes), so the entry changes must be derived here from the goals themselves.
        if isinstance(baseline_sv, int) and not isinstance(baseline_sv, bool) and baseline_sv >= 11:
            # v11 -> v12+: the baseline already holds v11 entries; pair them so an unchanged retained binary never blocks a
            # pure schema bump while an added / modified / removed entry is still rendered and counted.
            _inventory_all(baseline_goal)
        else:
            # v9 -> v11 re-adoption: none of the baseline's entries was ever displayed under v11, so inventory ALL of the
            # proposed entries as new (`old=None`), exactly as first adoption does.
            _inventory_all(None)
    # 4. Same-version update with no `hunks` key (coverage-only): no entry changed, so nothing is re-inventoried.

    for dom_name, fpath, old_e, new_e in file_targets:
        old_sha = (
            old_e["content"]["blob"]["sha256"]
            if isinstance(old_e, Mapping) and old_e.get("state") == "present"
            else None
        )
        new_sha = (
            new_e["content"]["blob"]["sha256"]
            if isinstance(new_e, Mapping) and new_e.get("state") == "present"
            else None
        )
        if old_sha == new_sha:
            continue
        file_total_changed += 1
        old_bytes: bytes | None = None
        new_bytes: bytes | None = None
        if old_sha is not None:
            old_bytes = _load_retained_blob(state_dir, old_sha, None)
            if old_bytes is None:
                raise V11Stage4Error(
                    f"verified baseline blob {old_sha} for {dom_name}/{fpath} is unavailable for briefing",
                    code="briefing_content_unavailable",
                )
        if new_sha is not None:
            new_bytes = _load_retained_blob(state_dir, new_sha, quarantined)
            if new_bytes is None:
                raise V11Stage4Error(
                    f"verified proposed blob {new_sha} for {dom_name}/{fpath} is unavailable for briefing",
                    code="briefing_content_unavailable",
                )
        rendered, used, gap_code = _format_unified_diff_bounded_ex(
            old_bytes, new_bytes, label=fpath, budget_remaining=budget
        )
        was_trunc = gap_code in _V11C.DISPLAY_GAP_TRUNCATION_CODES
        budget = max(0, budget - used)
        key = f"{dom_name}/{fpath}"
        if rendered:
            file_displayed += 1
            if was_trunc:
                file_partial_truncated += 1
            if gap_code is not None:
                display_gaps.append((gap_code, "file", 1))
            file_diffs[key] = rendered
            t_note = ", truncated" if was_trunc else ""
            summary_lines.append(f"  [file-diff] {key} ({used}B unified diff{t_note})")
        else:
            file_omitted += 1
            display_gaps.append((gap_code or _V11C.GAP_CONTENT_DIGEST_ONLY, "file", 1))

    if file_omitted > 0:
        summary_lines.append(
            f"  [file-diff-omitted] {file_omitted} of {file_total_changed} changed file(s) omitted due to display budget"
        )

    for dom_name, tid, old_t, new_t in tree_targets:
        old_sha = old_t.get("sha256") if isinstance(old_t, Mapping) and old_t.get("state") == "present" else None
        new_sha = new_t.get("sha256") if isinstance(new_t, Mapping) and new_t.get("state") == "present" else None
        if old_sha == new_sha:
            continue
        old_files: dict[str, tuple[str, int, int, str, bytes | None]] = {}
        new_files: dict[str, tuple[str, int, int, str, bytes | None]] = {}
        if old_sha is not None:
            o_loc = _load_tree_tar_path_for_diff(state_dir, old_sha, None)
            if o_loc is None:
                raise V11Stage4Error(
                    f"verified baseline tree {old_sha} for {dom_name}/{tid} is unavailable for briefing",
                    code="briefing_content_unavailable",
                )
            o_loaded = _read_bounded_tree_members_for_diff(o_loc[0], o_loc[1], old_sha.split(":", 1)[1], o_loc[2])
            if o_loaded is None:
                raise V11Stage4Error(
                    f"verified baseline tree {old_sha} for {dom_name}/{tid} could not be authenticated/read for briefing",
                    code="briefing_content_unavailable",
                )
            old_files = o_loaded
        if new_sha is not None:
            n_loc = _load_tree_tar_path_for_diff(state_dir, new_sha, quarantined)
            if n_loc is None:
                raise V11Stage4Error(
                    f"verified proposed tree {new_sha} for {dom_name}/{tid} is unavailable for briefing",
                    code="briefing_content_unavailable",
                )
            n_loaded = _read_bounded_tree_members_for_diff(n_loc[0], n_loc[1], new_sha.split(":", 1)[1], n_loc[2])
            if n_loaded is None:
                raise V11Stage4Error(
                    f"verified proposed tree {new_sha} for {dom_name}/{tid} could not be authenticated/read for briefing",
                    code="briefing_content_unavailable",
                )
            new_files = n_loaded
        per_rel: dict[str, str] = {}
        t_total = 0
        t_displayed = 0
        t_omitted = 0
        t_partial_trunc = 0
        for rel in sorted(set(old_files) | set(new_files)):
            o_ent = old_files.get(rel)
            n_ent = new_files.get(rel)
            # M5: Compare entry type, normalized mode (0444/0555), size, AND content digest (including directories)!
            if o_ent is not None and n_ent is not None and o_ent[:4] == n_ent[:4]:
                continue
            t_total += 1
            o_kind = o_ent[0] if o_ent is not None else "absent"
            n_kind = n_ent[0] if n_ent is not None else "absent"
            # `dir <-> file` is NOT a pure directory change: the file side's bytes are content that must be shown (or recorded as
            # a typed gap) like any other file, so only `absent|dir -> absent|dir` takes the one-line directory branch.
            if (o_kind == "dir" or n_kind == "dir") and o_kind != "file" and n_kind != "file":
                o_desc = f"{o_kind}({oct(o_ent[1])})" if o_ent is not None else "absent"
                n_desc = f"{n_kind}({oct(n_ent[1])})" if n_ent is not None else "absent"
                msg = f"dir-change {tid}/{rel}: {o_desc} -> {n_desc}"
                mb = len(msg.encode("utf-8"))
                if mb <= budget:
                    budget -= mb
                    per_rel[rel] = msg
                    t_displayed += 1
                else:
                    t_omitted += 1
                    display_gaps.append((_V11C.GAP_DIFF_BUDGET_EXHAUSTED, "tree", 1))
                continue
            # At least one side is a "file" (the other is absent, a file, or a directory being replaced by / replacing it).
            kind_change = o_kind != n_kind and "dir" in (o_kind, n_kind)
            kind_prefix = ""
            if kind_change:
                o_kd = f"{o_kind}({oct(o_ent[1])})" if o_ent is not None else "absent"
                n_kd = f"{n_kind}({oct(n_ent[1])})" if n_ent is not None else "absent"
                kind_prefix = f"# kind-change {tid}/{rel}: {o_kd} -> {n_kd}\n"
            # Check mode-only change on identical content!
            if (
                not kind_change
                and o_ent is not None
                and n_ent is not None
                and o_ent[2] == n_ent[2]
                and o_ent[3] == n_ent[3]
            ):
                msg = f"mode-change {tid}/{rel}: {oct(o_ent[1])} -> {oct(n_ent[1])}"
                mb = len(msg.encode("utf-8"))
                if mb <= budget:
                    budget -= mb
                    per_rel[rel] = msg
                    t_displayed += 1
                else:
                    t_omitted += 1
                    display_gaps.append((_V11C.GAP_DIFF_BUDGET_EXHAUSTED, "tree", 1))
                continue
            mode_note = ""
            if not kind_change and o_ent is not None and n_ent is not None and o_ent[1] != n_ent[1]:
                mode_note = f" [mode {oct(o_ent[1])} -> {oct(n_ent[1])}]"
            if (o_kind == "file" and o_ent is not None and o_ent[4] is None) or (
                n_kind == "file" and n_ent is not None and n_ent[4] is None
            ):
                o_d = (
                    f"{o_ent[2]}B {oct(o_ent[1])} sha256:{o_ent[3][:12]}"
                    if o_ent is not None and o_kind == "file"
                    else (f"dir({oct(o_ent[1])})" if o_ent is not None else "absent")
                )
                n_d = (
                    f"{n_ent[2]}B {oct(n_ent[1])} sha256:{n_ent[3][:12]}"
                    if n_ent is not None and n_kind == "file"
                    else (f"dir({oct(n_ent[1])})" if n_ent is not None else "absent")
                )
                msg = f"{kind_prefix}large-file {tid}/{rel}: {o_d} -> {n_d}"
                mb = len(msg.encode("utf-8"))
                if mb <= budget:
                    budget -= mb
                    per_rel[rel] = msg
                    t_displayed += 1
                    # Digest-only: content over the diff input bound (or the aggregate tree read bound) is never shown.
                    display_gaps.append((_V11C.GAP_CONTENT_OVERSIZED, "tree", 1))
                else:
                    t_omitted += 1
                    display_gaps.append((_V11C.GAP_DIFF_BUDGET_EXHAUSTED, "tree", 1))
                continue
            ob = o_ent[4] if o_ent is not None and o_kind == "file" else None
            nb = n_ent[4] if n_ent is not None and n_kind == "file" else None
            mode_prefix = kind_prefix + (
                f"# mode-change {tid}/{rel}: {oct(o_ent[1])} -> {oct(n_ent[1])}\n" if mode_note else ""
            )
            prefix_b = len(mode_prefix.encode("utf-8"))
            eff_budget = budget - prefix_b if mode_prefix else budget
            rendered, used, gap_code = _format_unified_diff_bounded_ex(
                ob, nb, label=f"{tid}/{rel}", budget_remaining=max(0, eff_budget)
            )
            if rendered:
                full_r = mode_prefix + rendered
                budget = max(0, budget - (prefix_b + used))
                per_rel[rel] = full_r
                t_displayed += 1
                if gap_code in _V11C.DISPLAY_GAP_TRUNCATION_CODES:
                    t_partial_trunc += 1
                if gap_code is not None:
                    display_gaps.append((gap_code, "tree", 1))
            else:
                t_omitted += 1
                display_gaps.append((gap_code or _V11C.GAP_CONTENT_DIGEST_ONLY, "tree", 1))
        tkey = f"{dom_name}/{tid}"
        t_trunc = bool(t_omitted > 0 or t_partial_trunc > 0)
        tree_diff_stats[tkey] = {
            "total_changed": t_total,
            "displayed": t_displayed,
            "omitted": t_omitted,
            "partial_truncated": t_partial_trunc,
            "truncated": t_trunc,
        }
        if per_rel:
            tree_diffs[tkey] = per_rel
        if t_total > 0:
            t_note = ", truncated" if t_trunc else ""
            summary_lines.append(
                f"  [tree-diff] {tkey}: {t_total} changed file(s) ({t_displayed} displayed, {t_omitted} omitted{t_note})"
            )

    # G-4: Label every `dev_path` symlink with literal `"content not bound"`.
    for dom_name in sorted(prop_domains.keys()):
        if dom_name == "device-trust":
            continue
        dom = prop_domains[dom_name]
        if not isinstance(dom, Mapping):
            continue
        entries = dom.get("entries") or {}
        for spath, sbody in sorted((entries.get("symlink") or {}).items()):
            if not isinstance(sbody, Mapping) or sbody.get("state") != "present":
                continue
            tgt = sbody.get("target")
            if isinstance(tgt, Mapping) and "dev_path" in tgt:
                dev_path_warnings.append(
                    {
                        "domain": dom_name,
                        "path": spath,
                        "dev_path": str(tgt["dev_path"]),
                        "notice": DEV_PATH_UNBOUND_LABEL,
                    }
                )
                summary_lines.append(
                    f"  [dev-link] {dom_name}/{spath} -> {tgt['dev_path']} ({DEV_PATH_UNBOUND_LABEL})"
                )

    # D5: Label every dropped generation-bound symlink with literal `"will be removed (skipped if repointed)"`.
    prop_declared_norm = _extract_declared_dest_norm_keys(proposed_goal)
    prior_candidates: dict[str, str] = {}
    for p in _extract_present_tree_symlinks(baseline_goal):
        prior_candidates[_V11C.darwin_norm_key(p)] = p
    if ledger_rows is None:
        ledger_rows = read_managed_links_ledger(state_dir)
    for row in ledger_rows:
        prior_candidates.setdefault(_V11C.darwin_norm_key(row.dest_path), row.dest_path)

    for norm_k in sorted(prior_candidates.keys()):
        if norm_k not in prop_declared_norm:
            orig_path = prior_candidates[norm_k]
            sweep_removals.append({"path": orig_path, "notice": SWEEP_REMOVAL_LABEL})
            summary_lines.append(f"  [sweep] {orig_path}: {SWEEP_REMOVAL_LABEL}")

    file_diff_stats = {
        "total_changed": file_total_changed,
        "displayed": file_displayed,
        "omitted": file_omitted,
        "partial_truncated": file_partial_truncated,
        "truncated": bool(file_omitted > 0 or file_partial_truncated > 0),
    }
    completeness = _V11C.DisplayCompleteness.of(display_gaps)
    # One verdict, no parallel booleans: the legacy flag is a pure function of the canonical object.
    briefing_truncated = completeness.truncated
    if briefing_truncated:
        summary_lines.append("  [briefing-truncated] one or more diffs were truncated or omitted due to display budget")
    if not completeness.complete:
        summary_lines.append(
            "  [briefing-incomplete] this briefing does not show everything it binds: " + ", ".join(completeness.reason_codes())
        )

    annotations: dict[str, Any] = {
        "file_diffs": file_diffs,
        "file_diff_stats": file_diff_stats,
        "tree_diffs": tree_diffs,
        "tree_diff_stats": tree_diff_stats,
        "briefing_truncated": briefing_truncated,
        "display_completeness": completeness.to_doc(),
        "dev_path_warnings": dev_path_warnings,
        "sweep_removals": sweep_removals,
    }
    return annotations, summary_lines


# ---------------------------------------------------------------------------
# 5. Normative Darwin O_NOFOLLOW + F_GETPATH (1024B) / (st_dev, st_ino) Verification (H1/H3)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class VerifiedParentHandle:
    dir_fd: int
    leaf: str
    kernel_parent_path: str
    kernel_full_path: str
    parent_dev: int
    parent_ino: int


def _kernel_path_from_fd(fd: int, fallback: str) -> str:
    """Resolve kernel-canonical path of an opened directory fd on Darwin via `fcntl.F_GETPATH` (H1: fail closed!)."""
    if sys.platform == "darwin" and _F_GETPATH is not None:
        try:
            # H1: Darwin F_GETPATH takes a 1024-byte (MAXPATHLEN) buffer and RETURNS bytes containing the NUL-terminated path!
            res = fcntl.fcntl(fd, _F_GETPATH, b"\x00" * _DARWIN_MAXPATHLEN)
        except (OSError, ValueError) as exc:
            raise V11Stage4Error(f"Darwin F_GETPATH failed on opened parent fd: {exc}", code="f_getpath_failed") from exc
        if not isinstance(res, (bytes, bytearray)):
            raise V11Stage4Error("Darwin F_GETPATH returned non-bytes result", code="f_getpath_failed")
        raw = bytes(res).split(b"\x00", 1)[0]
        if not raw:
            raise V11Stage4Error("Darwin F_GETPATH returned empty path", code="f_getpath_failed")
        decoded = raw.decode("utf-8", errors="surrogateescape")
        if not decoded.startswith("/"):
            raise V11Stage4Error(f"Darwin F_GETPATH returned non-absolute path {decoded!r}", code="f_getpath_failed")
        return decoded
    return fallback


def _is_unsafe_writable_dir_mode(mode: int) -> bool:
    """True iff a directory `st_mode` is group- or world-writable WITHOUT the sticky bit (#197 G2 policy)."""
    return (mode & 0o022) != 0 and not (mode & stat.S_ISVTX)


def open_parent_nofollow_verified(
    dest_path: str,
    *,
    state_dir: Path,
    owner: str | None = None,
    pw_dir_resolver: Callable[[str], str | None] | None = None,
    extra_state_dirs: Collection[str] = (),
    allow_privileged: bool = True,
    create_missing_parents: bool = False,
    parent_mode: int = 0o755,
    parent_uid: int | None = None,
    parent_gid: int | None = None,
) -> VerifiedParentHandle:
    """Walk every parent component of `dest_path` with `O_NOFOLLOW`, verifying Darwin `F_GETPATH` & `(st_dev, st_ino)`.

    Refuses:
      - Any symlink in ANY intermediate parent component (defeats `~/foo -> ~/.ssh`).
      - Any walked parent component (immediate parent included) that is group/world-writable WITHOUT the sticky
        bit (`unsafe_parent_mode`, #197 G2); sticky shared directories such as `/tmp` stay allowed. Never chmods.
      - Any resolved kernel path targeting validator state directories or their ancestors.
      - Any resolved kernel path that targets a privileged surface when `allow_privileged=False`,
        OR that escalates from a syntactically ordinary `dest_path` to a privileged kernel path (H3)!
    """
    if not _V11C.is_valid_non_root_abs_path(dest_path) or _V11C.is_darwin_unresolved_alias(dest_path):
        raise V11Stage4Error(f"invalid or aliased destination path {dest_path!r}", code="invalid_path")

    eff_pw = pw_dir_resolver if pw_dir_resolver is not None else default_pw_dir_resolver
    all_extra = tuple(dict.fromkeys([*extra_state_dirs, os.fspath(state_dir), os.path.realpath(os.fspath(state_dir))]))

    if _V11C.is_validator_state_path(dest_path, owner=owner, pw_dir_resolver=eff_pw, extra_state_dirs=all_extra):
        raise V11Stage4Error(f"destination {dest_path!r} intersects validator state directory", code="validator_state_protected")

    declared_priv = _V11C.is_privileged_path(dest_path, owner=owner, pw_dir_resolver=eff_pw, extra_state_dirs=all_extra)
    if not allow_privileged and declared_priv:
        raise V11Stage4Error(
            f"destination {dest_path!r} targets privileged surface while allow_privileged=False (R20)",
            code="aliased_privileged_path",
        )
    # H3: An entry declared at an ordinary path may NEVER escalate to a privileged kernel path!
    effective_allow_priv = bool(allow_privileged and declared_priv)

    parts = dest_path.strip("/").split("/")
    parent_parts = parts[:-1]
    leaf = parts[-1]
    if leaf in ("", ".", ".."):
        raise V11Stage4Error(f"invalid leaf name {leaf!r}", code="invalid_path")

    if create_missing_parents and _is_unsafe_writable_dir_mode(parent_mode):
        raise V11Stage4Error(
            f"parent_mode {parent_mode:04o} for created directories is group/world-writable without the sticky bit",
            code="unsafe_parent_mode",
        )

    cur_fd = os.open("/", _O_DIR_NOFOLLOW)
    walked: list[str] = []
    try:
        # #197 round 2 (P2): the initial `/` descriptor is part of the chain too (a direct child of `/` has no loop
        # iteration); check it BEFORE any traversal or mkdir. Never chmod.
        st_root = os.fstat(cur_fd)
        if _is_unsafe_writable_dir_mode(st_root.st_mode):
            raise V11Stage4Error(
                f"parent directory / has mode {stat.S_IMODE(st_root.st_mode):04o}: group/world-writable without the sticky bit",
                code="unsafe_parent_mode",
            )
        for comp in parent_parts:
            try:
                nxt_fd = os.open(comp, _O_DIR_NOFOLLOW, dir_fd=cur_fd)
            except FileNotFoundError:
                if not create_missing_parents:
                    raise V11Stage4Error(
                        f"parent directory /{'/'.join(walked + [comp])} does not exist",
                        code="missing_parent",
                    ) from None
                cur_kernel = _kernel_path_from_fd(cur_fd, "/" + "/".join(walked) if walked else "/").rstrip("/") or "/"
                next_kernel = f"{cur_kernel}/{comp}" if cur_kernel != "/" else f"/{comp}"
                if _V11C.is_validator_state_path(
                    next_kernel, owner=owner, pw_dir_resolver=eff_pw, extra_state_dirs=all_extra
                ):
                    raise V11Stage4Error(
                        f"creating parent {next_kernel!r} intersects validator state directory",
                        code="validator_state_protected",
                    ) from None
                if not effective_allow_priv and _V11C.is_privileged_path(
                    next_kernel, owner=owner, pw_dir_resolver=eff_pw, extra_state_dirs=all_extra
                ):
                    raise V11Stage4Error(
                        f"creating parent {next_kernel!r} escalated to privileged surface (R20/H3)",
                        code="aliased_privileged_path",
                    ) from None
                # Astra R8 M2 + R9 M3: Enforce the existing same-filesystem AND same-Linux-mount requirement at the
                # FIRST missing parent BEFORE creating any directory or touching credentials (leaf publication already
                # requires same mount & device!).
                cur_st = os.fstat(cur_fd)
                st_root_dfd, st_root_st, st_root_mnt = _open_trusted_root_dfd(state_dir, label="state_dir")
                try:
                    if cur_st.st_dev != st_root_st.st_dev:
                        raise V11Stage4Error(
                            f"parent {next_kernel!r} is on a different filesystem than state_dir (EXDEV)",
                            code="cross_device_unsupported",
                        )
                    if sys.platform.startswith("linux"):
                        cur_mnt = _read_linux_fd_mount_id(cur_fd)
                        if cur_mnt is None or st_root_mnt is None or cur_mnt != st_root_mnt:
                            raise V11Stage4Error(
                                f"parent {next_kernel!r} is on a different Linux mount than state_dir (mnt_id {cur_mnt} != {st_root_mnt})",
                                code="cross_device_unsupported",
                            )

                    # Fable R6 M1 + Astra R7 H1 / R8 M1 / M2: When creating missing ordinary-scope parent dirs as root,
                    # NEVER create a root-owned dir under the user-writable parent and later fchown it by name!
                    # Prepare, fchown, fchmod, and fsync inside dedicated recoverable validator-controlled 0700 staging
                    # (<state_dir>/parent-stage/) and publish atomically with no-replace (RENAME_EXCL / RENAME_NOREPLACE);
                    # sync BOTH source and destination dirs on publish; handle competing EEXIST without changing ownership.
                    if (
                        not declared_priv
                        and parent_uid is not None
                        and parent_gid is not None
                        and os.geteuid() == 0
                    ):
                        pstage_dfd: int | None = None
                        try:
                            pstage_dfd, pstage_st = _open_or_create_subdir_at_dfd(
                                st_root_dfd,
                                _PARENT_STAGE_DIRNAME,
                                mode=0o700,
                                expected_dev=st_root_st.st_dev,
                                expected_mnt_id=st_root_mnt,
                                label=_PARENT_STAGE_DIRNAME,
                            )
                            if cur_st.st_dev != pstage_st.st_dev:
                                raise V11Stage4Error(
                                    f"parent {next_kernel!r} is on a different filesystem than state_dir (EXDEV)",
                                    code="cross_device_unsupported",
                                )
                            stage_name = f"parent-stage-{os.getpid()}-{secrets.token_hex(8)}"
                            os.mkdir(stage_name, 0o700, dir_fd=pstage_dfd)
                            stage_published = False
                            try:
                                sfd = os.open(stage_name, _O_DIR_NOFOLLOW, dir_fd=pstage_dfd)
                                try:
                                    staged_st = os.fstat(sfd)
                                    os.fchown(sfd, parent_uid, parent_gid)
                                    os.fchmod(sfd, parent_mode)
                                    _fsync_fd(sfd)
                                finally:
                                    os.close(sfd)
                                _fsync_fd(pstage_dfd)
                                ok_pub, pub_err = _renameat_noreplace(pstage_dfd, stage_name, cur_fd, comp)
                                if ok_pub:
                                    stage_published = True
                                    _fsync_fd(pstage_dfd)
                                    _fsync_fd(cur_fd)
                                    nxt_fd = os.open(comp, _O_DIR_NOFOLLOW, dir_fd=cur_fd)
                                    nst = os.fstat(nxt_fd)
                                    if (
                                        not stat.S_ISDIR(nst.st_mode)
                                        or nst.st_dev != staged_st.st_dev
                                        or nst.st_ino != staged_st.st_ino
                                    ):
                                        os.close(nxt_fd)
                                        raise V11Stage4Error(
                                            f"published parent {next_kernel!r} identity changed immediately after no-replace publication",
                                            code="parent_symlink_escape",
                                        )
                                elif pub_err in (errno.EEXIST, errno.ENOTEMPTY):
                                    # Competing destination appeared concurrently: handle as existing entry WITHOUT changing its ownership!
                                    try:
                                        nxt_fd = os.open(comp, _O_DIR_NOFOLLOW, dir_fd=cur_fd)
                                    except OSError as exc:
                                        if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                                            raise V11Stage4Error(
                                                f"competing parent component /{'/'.join(walked + [comp])} is a symlink or non-directory (R20)",
                                                code="parent_symlink_escape",
                                            ) from exc
                                        raise V11Stage4Error(
                                            f"failed opening competing parent component {comp!r}: {exc}", code="io_error"
                                        ) from exc
                                elif pub_err == errno.EXDEV:
                                    raise V11Stage4Error(
                                        f"parent {next_kernel!r} cannot be published across mount/quota boundary (EXDEV)",
                                        code="cross_device_unsupported",
                                    )
                                elif pub_err in (errno.ENOSYS, errno.ENOTSUP, getattr(errno, "EOPNOTSUPP", errno.ENOTSUP), errno.EINVAL):
                                    raise V11Stage4Error(
                                        f"filesystem for {next_kernel!r} does not support atomic no-replace parent publication (errno={pub_err})",
                                        code="noreplace_unsupported",
                                    )
                                else:
                                    raise V11Stage4Error(
                                        f"no-replace parent publication failed for {next_kernel!r}: {os.strerror(pub_err)} (errno={pub_err})",
                                        code="io_error",
                                    )
                            finally:
                                if not stage_published:
                                    try:
                                        os.rmdir(stage_name, dir_fd=pstage_dfd)
                                        _fsync_fd(pstage_dfd)
                                    except OSError:
                                        pass
                        finally:
                            if pstage_dfd is not None:
                                os.close(pstage_dfd)
                    else:
                        try:
                            os.mkdir(comp, parent_mode, dir_fd=cur_fd)
                        except FileExistsError:
                            pass
                        _fsync_fd(cur_fd)
                        nxt_fd = os.open(comp, _O_DIR_NOFOLLOW, dir_fd=cur_fd)
                finally:
                    os.close(st_root_dfd)
            except OSError as exc:
                if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                    raise V11Stage4Error(
                        f"intermediate parent component /{'/'.join(walked + [comp])} is a symlink or non-directory (R20)",
                        code="parent_symlink_escape",
                    ) from exc
                raise V11Stage4Error(f"failed opening parent component {comp!r}: {exc}", code="io_error") from exc
            os.close(cur_fd)
            cur_fd = nxt_fd
            walked.append(comp)
            st_mid = os.fstat(cur_fd)
            if not stat.S_ISDIR(st_mid.st_mode):
                raise V11Stage4Error(f"parent /{'/'.join(walked)} is not a directory", code="parent_symlink_escape")
            # #197 G2 (operator ruling 2026-12-13): refuse a non-sticky group- or world-writable directory anywhere on
            # the walked parent chain (the immediate destination parent included): whoever holds that write bit can
            # rename or swap the subtree below it. Sticky shared directories (`/tmp`, `/dev/shm`: `01777`) stay allowed.
            # Never chmod the directory here; the owner reviews and fixes the mode.
            if _is_unsafe_writable_dir_mode(st_mid.st_mode):
                raise V11Stage4Error(
                    f"parent directory /{'/'.join(walked)} has mode {stat.S_IMODE(st_mid.st_mode):04o}: "
                    "group/world-writable without the sticky bit",
                    code="unsafe_parent_mode",
                )

        st_parent = os.fstat(cur_fd)
        syntactic_parent = "/" + "/".join(parent_parts) if parent_parts else "/"
        kernel_parent = _kernel_path_from_fd(cur_fd, syntactic_parent).rstrip("/") or "/"
        kernel_full = f"{kernel_parent}/{leaf}" if kernel_parent != "/" else f"/{leaf}"

        if _V11C.is_validator_state_path(
            kernel_full, owner=owner, pw_dir_resolver=eff_pw, extra_state_dirs=all_extra
        ):
            raise V11Stage4Error(
                f"kernel-resolved path {kernel_full!r} intersects validator state directory",
                code="validator_state_protected",
            )
        if not effective_allow_priv and _V11C.is_privileged_path(
            kernel_full, owner=owner, pw_dir_resolver=eff_pw, extra_state_dirs=all_extra
        ):
            raise V11Stage4Error(
                f"kernel-resolved path {kernel_full!r} escalated to privileged surface (R20/H3)",
                code="aliased_privileged_path",
            )

        try:
            k_st = os.lstat(kernel_parent)
        except OSError as exc:
            raise V11Stage4Error(f"unable to lstat kernel parent {kernel_parent!r}: {exc}", code="identity_mismatch") from exc
        if k_st.st_dev != st_parent.st_dev or k_st.st_ino != st_parent.st_ino:
            raise V11Stage4Error(
                f"parent dir (st_dev, st_ino) mismatch against F_GETPATH {kernel_parent!r}",
                code="identity_mismatch",
            )

        return VerifiedParentHandle(
            dir_fd=cur_fd,
            leaf=leaf,
            kernel_parent_path=kernel_parent,
            kernel_full_path=kernel_full,
            parent_dev=st_parent.st_dev,
            parent_ino=st_parent.st_ino,
        )
    except BaseException:
        os.close(cur_fd)
        raise


# ---------------------------------------------------------------------------
# 6. `managed-links.tsv` Ledger, Double-Lock, Claim-Safe Removal, Backups, & D5 Sweep
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ManagedLinkRow:
    dest_path: str
    domain: str
    tree_id: str
    tree_sha256: str
    relpath: str
    expected_target: str
    owner: str = ""


def read_managed_links_ledger(state_dir: Path) -> list[ManagedLinkRow]:
    """Read `<state_dir>/managed-links.tsv` strictly via pinned `state_dfd` (empty list if absent)."""
    # No `lexists` shortcut (a path probe follows the very symlinks the pinned dirfd walk refuses): open the pinned
    # `state_dfd` and treat ONLY `FileNotFoundError` (a missing state dir during a bootstrap preview, or a missing ledger
    # file) as "no rows". Every other failure (a symlinked or untrusted component, an I/O error) fails closed.
    try:
        state_dfd, _st, _mnt = _open_trusted_root_dfd(state_dir, label="state_dir")
    except V11Stage4Error as exc:
        if isinstance(exc.__cause__, FileNotFoundError):
            return []
        raise
    try:
        try:
            raw = _read_regular_file_at_dfd(state_dfd, "managed-links.tsv", max_bytes=MAX_MANAGED_LINKS_BYTES)
        except FileNotFoundError:
            return []
    finally:
        os.close(state_dfd)
    # G3 (#197): a NUL anywhere in the raw bytes is corruption (never a path-only concern); reject BEFORE decoding or
    # splitting so no later parsing step can mask it.
    if b"\x00" in raw:
        raise V11Stage4Error("managed-links.tsv contains NUL byte", code="ledger_corrupt")
    # G1 (#197): every complete write ends in "\n" (`write_managed_links_ledger`); a non-empty ledger without its
    # trailing newline is a torn/truncated final write and is ALWAYS corrupt (an empty file stays "no rows").
    if raw and not raw.endswith(b"\n"):
        raise V11Stage4Error("managed-links.tsv is truncated (no trailing newline)", code="ledger_corrupt")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise V11Stage4Error("managed-links.tsv is not valid UTF-8", code="ledger_corrupt") from exc
    if _LEDGER_FORBIDDEN_TEXT_RE.search(text):
        raise V11Stage4Error("managed-links.tsv contains a control or line-separator character", code="ledger_corrupt")
    rows: list[ManagedLinkRow] = []
    header_declares_owner = False
    seen_widths: set[int] = set()
    # Split on "\n" ONLY (never `str.splitlines`, which also breaks on \x0b/\x0c/\x85/U+2028 inside a column).
    for lineno, line in enumerate(text[:-1].split("\n") if text else [], start=1):
        if not line:
            continue
        if line.startswith("#"):
            if line == MANAGED_LINKS_HEADER:
                header_declares_owner = True
            continue
        cols = line.split("\t")
        if len(cols) not in (6, 7):
            raise V11Stage4Error(f"managed-links.tsv:{lineno} expected 6 or 7 tab columns", code="ledger_corrupt")
        seen_widths.add(len(cols))
        if len(seen_widths) > 1:
            raise V11Stage4Error(f"managed-links.tsv:{lineno} mixes 6- and 7-column rows", code="ledger_corrupt")
        if header_declares_owner and len(cols) != 7:
            raise V11Stage4Error(
                f"managed-links.tsv:{lineno} has {len(cols)} columns under the 7-column header", code="ledger_corrupt"
            )
        dest_path, domain, tree_id, tree_sha, relpath, expected_target = cols[:6]
        owner = cols[6] if len(cols) == 7 else ""
        if (
            not _V11C.is_valid_non_root_abs_path(dest_path)
            or not _V11C.SHA256_RE.match(tree_sha)
            or not domain
            or not tree_id
            or not _V11C.is_valid_rel_path(relpath)
            or not _is_valid_derived_abs_path(expected_target)
        ):
            raise V11Stage4Error(f"managed-links.tsv:{lineno} invalid row values", code="ledger_corrupt")
        rows.append(
            ManagedLinkRow(
                dest_path=dest_path,
                domain=domain,
                tree_id=tree_id,
                tree_sha256=tree_sha,
                relpath=relpath,
                expected_target=expected_target,
                owner=owner,
            )
        )
    if header_declares_owner and seen_widths and seen_widths != {7}:
        # A 7-column header that appears AFTER 6-column rows (the in-loop check only sees headers seen so far).
        raise V11Stage4Error("managed-links.tsv has rows that are not 7-column under its 7-column header", code="ledger_corrupt")
    return rows


def write_managed_links_ledger(state_dir: Path, rows: Sequence[ManagedLinkRow]) -> Path:
    """Atomically write canonical sorted `<state_dir>/managed-links.tsv` (`0600` + fsync) via pinned `state_dfd`."""
    lines = [MANAGED_LINKS_HEADER]
    for r in sorted(rows, key=lambda x: (_V11C.darwin_norm_key(x.dest_path), x.dest_path)):
        for value in (r.dest_path, r.domain, r.tree_id, r.tree_sha256, r.relpath, r.expected_target, r.owner):
            if "\t" in value or "\n" in value or _LEDGER_FORBIDDEN_TEXT_RE.search(value):
                raise V11Stage4Error(f"invalid control char in managed-links row {r.dest_path!r}", code="ledger_corrupt")
        if not _is_valid_derived_abs_path(r.expected_target):
            raise V11Stage4Error(f"invalid expected_target in managed-links row {r.dest_path!r}", code="ledger_corrupt")
        lines.append(
            f"{r.dest_path}\t{r.domain}\t{r.tree_id}\t{r.tree_sha256}\t{r.relpath}\t{r.expected_target}\t{r.owner}"
        )
    data = ("\n".join(lines) + "\n").encode("utf-8")
    state_dfd, _st, _mnt = _open_trusted_root_dfd(state_dir, label="state_dir")
    try:
        _atomic_write_bytes_at_dfd(state_dfd, "managed-links.tsv", data, mode=0o600)
    finally:
        os.close(state_dfd)
    return state_dir / "managed-links.tsv"


def is_target_inside_generations_root(
    link_target: str,
    state_dir: Path,
    *,
    generations_root: Path | None = None,
) -> bool:
    """True iff `link_target` resolves strictly inside `<generations_root>/sha256-<64-hex>/...`."""
    if not isinstance(link_target, str) or not link_target.startswith("/") or "/../" in link_target or link_target.endswith("/.."):
        return False
    gen_roots: set[str] = {
        os.fspath((state_dir / "generations").resolve()).rstrip("/"),
        os.fspath(state_dir / "generations").rstrip("/"),
    }
    if generations_root is not None:
        gen_roots.add(os.fspath(generations_root).rstrip("/"))
        gen_roots.add(os.fspath(generations_root.resolve()).rstrip("/"))
    for gr in gen_roots:
        prefix = gr + "/"
        if link_target.startswith(prefix):
            rest = link_target[len(prefix) :]
            parts = rest.split("/")
            if len(parts) >= 2 and GEN_DIR_BASENAME_RE.match(parts[0]) and all(p not in ("", ".", "..") for p in parts[1:]):
                return True
    return False


def _collect_goal_explicit_tombstone_keys(goal_doc: Mapping[str, Any]) -> set[tuple[str, str, str]]:
    """Return exact set of `(domain, kind, dest_path)` for every explicit `state == 'absent'` file/symlink in `goal_doc`."""
    out: set[tuple[str, str, str]] = set()
    domains = goal_doc.get("domains") or {}
    for dom_name, dom in domains.items():
        if dom_name == "device-trust" or not isinstance(dom, Mapping):
            continue
        entries = dom.get("entries")
        if not isinstance(entries, Mapping):
            continue
        for kind in ("file", "symlink"):
            kmap = entries.get(kind) or {}
            if not isinstance(kmap, Mapping):
                continue
            for dest_path, body in kmap.items():
                if isinstance(dest_path, str) and isinstance(body, Mapping) and body.get("state") == "absent":
                    out.add((dom_name, kind, dest_path))
    return out


def validate_v11_tombstone_context(
    ctx: Mapping[str, Any],
    goal_doc: Mapping[str, Any],
    *,
    expected_goal_sha256: str | None = None,
    pw_dir_resolver: Callable[[str], str | None] | None = None,
    extra_state_dirs: Collection[str] = (),
) -> None:
    """Validate canonical `v11-tombstone-context.json` structure, digest binding, exact coverage, and scope invariants (H1)."""
    if not isinstance(ctx, Mapping) or ctx.get("schema_version") != 1:
        raise V11Stage4Error("invalid tombstone context schema_version", code="tombstone_context_mismatch")
    if expected_goal_sha256 is not None:
        gsha = ctx.get("goal_sha256")
        if not isinstance(gsha, str) or not hmac.compare_digest(gsha, expected_goal_sha256):
            raise V11Stage4Error("tombstone context goal_sha256 mismatch", code="tombstone_context_mismatch")
    entries = ctx.get("entries")
    if not isinstance(entries, Mapping):
        raise V11Stage4Error("tombstone context missing entries mapping", code="tombstone_context_mismatch")
    receipt = ctx.get("display_receipt_sha256")
    if receipt is not None and not (
        isinstance(receipt, str) and re.fullmatch(r"sha256:[0-9a-f]{64}", receipt) is not None
    ):
        raise V11Stage4Error("invalid display_receipt_sha256 in tombstone context", code="tombstone_context_mismatch")
    eff_pw = pw_dir_resolver if pw_dir_resolver is not None else default_pw_dir_resolver

    expected_keys = _collect_goal_explicit_tombstone_keys(goal_doc)
    actual_keys: set[tuple[str, str, str]] = set()
    for dom_name, dom_map in entries.items():
        if not isinstance(dom_name, str) or not isinstance(dom_map, Mapping):
            raise V11Stage4Error("invalid domain entry in tombstone context", code="tombstone_context_mismatch")
        for kind, kind_map in dom_map.items():
            if kind not in ("file", "symlink") or not isinstance(kind_map, Mapping):
                raise V11Stage4Error(f"invalid kind {kind!r} in tombstone context", code="tombstone_context_mismatch")
            for dest_path, rec in kind_map.items():
                if not isinstance(dest_path, str) or not isinstance(rec, Mapping):
                    raise V11Stage4Error("invalid tombstone context record", code="tombstone_context_mismatch")
                if set(rec.keys()) != {"previous_owner", "authorized_scope"}:
                    raise V11Stage4Error(f"unexpected keys in tombstone context for {dest_path!r}", code="tombstone_context_mismatch")
                prev_owner = rec["previous_owner"]
                scope = rec["authorized_scope"]
                if prev_owner is not None and (not isinstance(prev_owner, str) or not prev_owner):
                    raise V11Stage4Error(f"invalid previous_owner in tombstone context for {dest_path!r}", code="tombstone_context_mismatch")
                if scope not in ("ordinary", "privileged"):
                    raise V11Stage4Error(f"invalid authorized_scope {scope!r} for {dest_path!r}", code="tombstone_context_mismatch")
                if scope == "ordinary":
                    if prev_owner is None:
                        raise V11Stage4Error(f"ordinary tombstone {dest_path!r} missing previous_owner", code="tombstone_context_mismatch")
                    if _V11C.is_privileged_path(
                        dest_path, owner=prev_owner, pw_dir_resolver=eff_pw, extra_state_dirs=extra_state_dirs
                    ):
                        raise V11Stage4Error(
                            f"tombstone context claims ordinary scope for privileged path {dest_path!r}",
                            code="tombstone_context_mismatch",
                        )
                actual_keys.add((dom_name, kind, dest_path))

    if actual_keys != expected_keys:
        raise V11Stage4Error(
            f"tombstone context coverage mismatch (missing={len(expected_keys - actual_keys)}, extra={len(actual_keys - expected_keys)})",
            code="tombstone_context_mismatch",
        )


def build_v11_tombstone_context(
    goal_doc: Mapping[str, Any],
    *,
    prior_goal_doc: Mapping[str, Any] | None = None,
    prior_tombstone_context: Mapping[str, Any] | None = None,
    goal_sha256: str | None = None,
    prior_goal_sha256: str | None = None,
    display_receipt_sha256: str | None = None,
    pw_dir_resolver: Callable[[str], str | None] | None = None,
    extra_state_dirs: Collection[str] = (),
) -> dict[str, Any]:
    """Capture authenticated previous owner & authorized scope for every explicit v11 tombstone (H1/H4).

    `display_receipt_sha256` (N6/E10, #204) binds the accepted transition's complete-display receipt into this document. The
    context's SHA-256 is committed in the anchor-attested ReplayStore, so the receipt is authenticated by the same chain.

    - Present -> absent ordinary transitions retain `previous_owner` and `authorized_scope="ordinary"`.
    - Carried-forward absent -> absent tombstones MUST inherit from `prior_tombstone_context` (fail closed if missing!).
    - First-adoption / ownerless tombstones (no prior entry) retain `previous_owner=None` and `authorized_scope="privileged"`.
    """
    eff_pw = pw_dir_resolver if pw_dir_resolver is not None else default_pw_dir_resolver
    prior_domains = (prior_goal_doc.get("domains") or {}) if isinstance(prior_goal_doc, Mapping) else {}
    prior_ctx_entries = (
        (prior_tombstone_context.get("entries") or {}) if isinstance(prior_tombstone_context, Mapping) else {}
    )
    entries_out: dict[str, dict[str, dict[str, dict[str, Any]]]] = {}
    domains = goal_doc.get("domains") or {}
    for dom_name in sorted(domains.keys()):
        if dom_name == "device-trust":
            continue
        dom = domains[dom_name]
        if not isinstance(dom, Mapping):
            continue
        entries = dom.get("entries")
        if not isinstance(entries, Mapping):
            continue
        prior_dom = prior_domains.get(dom_name) if isinstance(prior_domains.get(dom_name), Mapping) else {}
        prior_dom_entries = (prior_dom.get("entries") or {}) if isinstance(prior_dom, Mapping) else {}
        prior_ctx_dom = prior_ctx_entries.get(dom_name) if isinstance(prior_ctx_entries.get(dom_name), Mapping) else {}
        for kind in ("file", "symlink"):
            kmap = entries.get(kind) or {}
            if not isinstance(kmap, Mapping):
                continue
            prior_kmap = prior_dom_entries.get(kind) if isinstance(prior_dom_entries.get(kind), Mapping) else {}
            prior_ctx_k = prior_ctx_dom.get(kind) if isinstance(prior_ctx_dom.get(kind), Mapping) else {}
            for dest_path, body in sorted(kmap.items()):
                if not isinstance(body, Mapping) or body.get("state") != "absent":
                    continue
                old_entry = prior_kmap.get(dest_path) if isinstance(prior_kmap, Mapping) else None
                prev_owner: str | None = None
                auth_scope = "privileged"
                if isinstance(old_entry, Mapping) and old_entry.get("state") == "present":
                    raw_owner = old_entry.get("owner")
                    prev_owner = raw_owner if isinstance(raw_owner, str) and raw_owner else None
                    prev_cp = old_entry.get("conflict_policy")
                    if (
                        prev_owner is not None
                        and prev_cp != "overwrite"
                        and not _V11C.is_privileged_path(
                            dest_path,
                            owner=prev_owner,
                            pw_dir_resolver=eff_pw,
                            extra_state_dirs=extra_state_dirs,
                        )
                    ):
                        auth_scope = "ordinary"
                    else:
                        auth_scope = "privileged"
                elif isinstance(old_entry, Mapping) and old_entry.get("state") == "absent":
                    # H1: Carried-forward absent->absent tombstones MUST have authenticated inherited scope (fail closed)!
                    inherited = prior_ctx_k.get(dest_path) if isinstance(prior_ctx_k, Mapping) else None
                    if not isinstance(inherited, Mapping) or inherited.get("authorized_scope") not in ("ordinary", "privileged"):
                        raise V11Stage4Error(
                            f"cannot establish inherited authorization scope for carried-forward tombstone {dom_name}/{kind}:{dest_path}",
                            code="tombstone_context_incomplete",
                        )
                    inh_owner = inherited.get("previous_owner")
                    prev_owner = inh_owner if isinstance(inh_owner, str) and inh_owner else None
                    if inherited.get("authorized_scope") == "ordinary":
                        if prev_owner is None or _V11C.is_privileged_path(
                            dest_path,
                            owner=prev_owner,
                            pw_dir_resolver=eff_pw,
                            extra_state_dirs=extra_state_dirs,
                        ):
                            raise V11Stage4Error(
                                f"invalid inherited ordinary scope for tombstone {dom_name}/{kind}:{dest_path}",
                                code="tombstone_context_incomplete",
                            )
                        auth_scope = "ordinary"
                    else:
                        auth_scope = "privileged"
                entries_out.setdefault(dom_name, {}).setdefault(kind, {})[dest_path] = {
                    "previous_owner": prev_owner,
                    "authorized_scope": auth_scope,
                }
    out: dict[str, Any] = {"schema_version": 1, "entries": entries_out}
    if goal_sha256 is not None:
        out["goal_sha256"] = goal_sha256
    if prior_goal_sha256 is not None:
        out["prior_goal_sha256"] = prior_goal_sha256
    if display_receipt_sha256 is not None:
        out["display_receipt_sha256"] = display_receipt_sha256
    validate_v11_tombstone_context(
        out,
        goal_doc,
        expected_goal_sha256=goal_sha256,
        pw_dir_resolver=eff_pw,
        extra_state_dirs=extra_state_dirs,
    )
    return out


def _inspect_claimed_object_matches_kind(
    slot_dfd: int,
    claimed_name: str,
    *,
    expected_kind: str,
    state_dir: Path,
    generations_root: Path | None,
    expected_dev: int | None = None,
    expected_ino: int | None = None,
    expected_target: str | None = None,
) -> tuple[bool, str]:
    """Inspect a claimed entry strictly inside validator-owned `0700` `slot_dfd` (H2/H3)."""
    cst = os.lstat(claimed_name, dir_fd=slot_dfd)
    if expected_dev is not None and cst.st_dev != expected_dev:
        return False, "integrity_error"
    if expected_ino is not None and cst.st_ino != expected_ino:
        return False, "integrity_error"
    if expected_kind == "reg":
        return stat.S_ISREG(cst.st_mode), "tombstone_refuses_non_file"
    if expected_kind == "symlink":
        if not stat.S_ISLNK(cst.st_mode):
            return False, "tombstone_refuses_non_symlink"
        if expected_target is not None:
            return os.readlink(claimed_name, dir_fd=slot_dfd) == expected_target, "unmanaged_target_conflict"
        return True, "tombstone_refuses_non_symlink"
    if expected_kind == "managed_gen_symlink":
        if not stat.S_ISLNK(cst.st_mode):
            return False, "tombstone_refuses_non_symlink"
        live_t = os.readlink(claimed_name, dir_fd=slot_dfd)
        if expected_target is not None and live_t != expected_target:
            return False, "symlink_repointed"
        return is_target_inside_generations_root(live_t, state_dir, generations_root=generations_root), "symlink_repointed"
    return False, "integrity_error"


def _cleanup_claim_slot(claims_dfd: int, slot_name: str, slot_dfd: int) -> None:
    """Clean up a claim slot ONLY after verifying `"entry"` has already been durably disposed (M1)."""
    try:
        os.lstat("entry", dir_fd=slot_dfd)
        entry_still_present = True
    except FileNotFoundError:
        entry_still_present = False
    if entry_still_present:
        raise V11Stage4Error(
            f"refusing to remove claim metadata for {slot_name!r} while claimed entry is still present",
            code="pending_claim_recovery_required",
        )
    try:
        os.unlink("meta.json", dir_fd=slot_dfd)
    except FileNotFoundError:
        pass
    _fsync_fd(slot_dfd)
    os.rmdir(slot_name, dir_fd=claims_dfd)
    _fsync_fd(claims_dfd)


def _resolve_tombstone_auth_from_map(
    tombstone_entries_map: Mapping[str, Any],
    dom_n: str,
    kind_n: str,
    dest_p: str,
    *,
    allow_privileged: bool,
) -> tuple[str | None, str, bool]:
    """Return `(owner_for_check, authorized_scope, entry_allow_privileged)` for an explicit tombstone (H4/H5)."""
    d_m = tombstone_entries_map.get(dom_n)
    k_m = d_m.get(kind_n) if isinstance(d_m, Mapping) else None
    tinfo = k_m.get(dest_p) if isinstance(k_m, Mapping) else None
    if isinstance(tinfo, Mapping):
        raw_prev_owner = tinfo.get("previous_owner")
        prev_owner = raw_prev_owner if isinstance(raw_prev_owner, str) and raw_prev_owner else None
        if tinfo.get("authorized_scope") == "ordinary" and prev_owner is not None:
            return prev_owner, "ordinary", False
        return prev_owner, "privileged", allow_privileged
    return None, "privileged", allow_privileged


def _claim_meta_identity_fields_valid(meta: Mapping[str, Any]) -> bool:
    """Shared structural check of a claim slot's `meta.json` identity/intent fields (reconciliation AND read-only `doctor`)."""
    dest_path = meta.get("dest_path")
    expected_kind = meta.get("expected_kind")
    removal_intent = meta.get("removal_intent")
    domain = meta.get("domain")
    expected_dev = meta.get("expected_dev")
    expected_ino = meta.get("expected_ino")
    expected_target = meta.get("expected_target")
    return not (
        not isinstance(dest_path, str)
        or not _V11C.is_valid_non_root_abs_path(dest_path)
        or expected_kind not in ("reg", "symlink", "managed_gen_symlink")
        or removal_intent not in ("tombstone_file", "tombstone_symlink", "sweep_managed_symlink", "managed_symlink_update")
        or not isinstance(domain, str)
        or isinstance(expected_dev, bool)
        or not isinstance(expected_dev, int)
        or isinstance(expected_ino, bool)
        or not isinstance(expected_ino, int)
        or (expected_target is not None and not isinstance(expected_target, str))
    )


def _inspect_parent_stage_entry(
    parent_dfd: int,
    entry_name: str,
    *,
    state_dev: int,
    state_mnt: Any,
    dir_label: str,
) -> str | None:
    """Read-only shared eligibility check for an interrupted parent-stage entry (reconciliation AND `doctor`).

    Returns `None` when the entry is a same-device directory that is provably empty (what reconciliation removes), else the
    refusal reason reconciliation raises as `pending_claim_recovery_required`. Never mutates.
    """
    try:
        est = os.lstat(entry_name, dir_fd=parent_dfd)
    except OSError as exc:
        return f"cannot inspect {dir_label} entry {entry_name!r}: {exc}"
    if not stat.S_ISDIR(est.st_mode) or est.st_dev != state_dev:
        return f"{dir_label} entry {entry_name!r} is not a same-device directory; preserving"
    try:
        entry_fd = os.open(entry_name, _O_DIR_NOFOLLOW, dir_fd=parent_dfd)
    except OSError as exc:
        return f"cannot open {dir_label} entry {entry_name!r}: {exc}"
    try:
        try:
            _assert_same_mount(state_dev, state_mnt, entry_fd, label=f"{dir_label}/{entry_name}")
            ps_children = os.listdir(entry_fd)
        except (OSError, V11Stage4Error) as exc:
            return f"cannot inspect contents of {dir_label} entry {entry_name!r}: {exc}"
    finally:
        os.close(entry_fd)
    if ps_children:
        return f"{dir_label} entry {entry_name!r} is non-empty ({ps_children!r}); preserving"
    return None


def _classify_claim_slot_contents(
    slot_dfd: int, contents: Sequence[str], *, propagate_io_errors: bool = False
) -> str:
    """Shared EXACT shape rule for a `claims/claim-*` slot: `empty` | `preclaim` | `claimed` | `incomplete`.

    Used by reconciliation (BEFORE any mutation) and by read-only `doctor`. `preclaim` is only `meta.json` and/or
    `.tmp-meta.json-*` and each of those must be a regular, non-symlink file (a directory/symlink/special file with that name
    could not be unlinked by recovery). `claimed` is EXACTLY `{entry, meta.json}` with `meta.json` a regular non-symlink file:
    any extra child would make the slot unremovable after the restore, so it is `incomplete` (refused, preserved).

    With `propagate_io_errors=True` (the read-only apply-user preflight) an inspection `OSError` other than `ENOENT` is
    `io_error` instead of silently classifying the slot `incomplete`, so a transient fault cannot hide a claimed slot.
    """
    names = sorted(contents)
    if not names:
        return "empty"

    def _is_regular_file(name: str) -> bool:
        try:
            return stat.S_ISREG(os.lstat(name, dir_fd=slot_dfd).st_mode)
        except OSError as exc:
            if propagate_io_errors and exc.errno != errno.ENOENT:
                raise V11Stage4Error(f"preflight cannot inspect claim slot file {name!r}: {exc}", code="io_error") from exc
            return False

    if "entry" not in names:
        if all(n == "meta.json" or n.startswith(".tmp-meta.json-") for n in names) and all(_is_regular_file(n) for n in names):
            return "preclaim"
        return "incomplete"
    if names == ["entry", "meta.json"] and _is_regular_file("meta.json"):
        return "claimed"
    return "incomplete"


def _load_claim_slot_meta(slot_dfd: int, slot_name: str) -> dict[str, Any]:
    """Read + structurally validate a claimed slot's `meta.json` (schema 2 + identity fields); shared by reconcile and `doctor`."""
    try:
        meta_raw = _read_regular_file_at_dfd(slot_dfd, "meta.json", max_bytes=8192, label=f"claims/{slot_name}/meta.json")
        meta = json.loads(meta_raw.decode("utf-8"))
    except (OSError, ValueError, RecursionError, V11Stage4Error) as exc:
        # `RecursionError`: deeply nested JSON inside the 8192-byte cap must fail closed, not leak `internal_error`.
        raise V11Stage4Error(
            f"interrupted claim {slot_name!r} has missing or corrupt meta.json: {exc}",
            code="pending_claim_recovery_required",
        ) from exc
    if not isinstance(meta, dict) or meta.get("schema_version") != 2:
        raise V11Stage4Error(
            f"interrupted claim {slot_name!r} has invalid or legacy meta schema",
            code="pending_claim_recovery_required",
        )
    if not _claim_meta_identity_fields_valid(meta):
        raise V11Stage4Error(
            f"interrupted claim {slot_name!r} has invalid identity/intent metadata",
            code="pending_claim_recovery_required",
        )
    return meta


def _doctor_claim_slot_recoverable(
    claims_dfd: int,
    entry_name: str,
    *,
    expected_dev: int,
    expected_mnt_id: Any,
    state_dir: Path,
    generations_root: Path | None,
    pw_dir_resolver: Callable[[str], str | None],
    extra_state_dirs: Collection[str],
    allow_privileged: bool = True,
) -> bool:
    """Read-only: can `_reconcile_interrupted_claims` recover this `claims/` entry WITHOUT refusing? (`False` => `integrity`.)

    `allow_privileged=True` models a resumed apply that carries at least the authorization the interrupted run recorded in
    the claim's own `meta.json` (`allow_privileged` there is the effective upper bound, as in reconciliation).

    Uses the same predicates as reconciliation: `.parent-stage-*` must be a verified-empty same-device dir; otherwise a
    `claim-*` slot must be empty, pre-claim metadata only, or `claimed` with a valid schema-2 `meta.json` AND a restore that
    reconciliation can actually perform: the destination's verified parent must open and the destination leaf must be free
    (`renameat` no-replace). A claim that only reconciliation's authorized-unlink branch could clear (destination occupied
    again) cannot be established read-only here and is conservatively reported as unrecoverable. Never mutates.
    """
    try:
        if _LEGACY_PARENT_STAGE_NAME_RE.fullmatch(entry_name) is not None:
            return (
                _inspect_parent_stage_entry(
                    claims_dfd, entry_name, state_dev=expected_dev, state_mnt=expected_mnt_id, dir_label="claims"
                )
                is None
            )
        if not entry_name.startswith("claim-"):
            return False
        slot_dfd, _sst = _open_or_create_subdir_at_dfd(
            claims_dfd,
            entry_name,
            mode=0o700,
            expected_dev=expected_dev,
            expected_mnt_id=expected_mnt_id,
            label=f"claims/{entry_name}",
            create=False,
        )
        try:
            shape = _classify_claim_slot_contents(slot_dfd, os.listdir(slot_dfd))
            if shape in ("empty", "preclaim"):
                return True
            if shape != "claimed":
                return False
            meta = _load_claim_slot_meta(slot_dfd, entry_name)
            # Same identity check reconciliation applies: a claimed entry whose (dev, ino)/kind/target no longer matches
            # `meta.json` is restored with an identity conflict and makes `apply` abort with `claim_identity_conflict`
            # (an integrity halt), so it is NOT a routine reconvergence.
            ok_identity, _err = _inspect_claimed_object_matches_kind(
                slot_dfd,
                "entry",
                expected_kind=meta["expected_kind"],
                state_dir=state_dir,
                generations_root=generations_root,
                expected_dev=meta["expected_dev"],
                expected_ino=meta["expected_ino"],
                expected_target=meta.get("expected_target"),
            )
            if not ok_identity:
                return False
        finally:
            os.close(slot_dfd)
        owner = meta.get("owner")
        eff_allow_priv = bool(allow_privileged and bool(meta.get("allow_privileged", False)))
        ph = open_parent_nofollow_verified(
            meta["dest_path"],
            state_dir=state_dir,
            owner=owner if isinstance(owner, str) and owner else None,
            pw_dir_resolver=pw_dir_resolver,
            extra_state_dirs=extra_state_dirs,
            allow_privileged=eff_allow_priv,
            create_missing_parents=False,
        )
        try:
            try:
                # Same device AND same Linux mount (a bind mount shares `st_dev` but `renameat` still fails with EXDEV).
                _assert_same_mount(expected_dev, expected_mnt_id, ph.dir_fd, label="claim destination parent")
            except V11Stage4Error:
                return False
            try:
                os.lstat(ph.leaf, dir_fd=ph.dir_fd)
            except FileNotFoundError:
                return True
            return False  # destination occupied: a no-replace restore is refused
        finally:
            os.close(ph.dir_fd)
    except (OSError, ValueError, V11Stage4Error):
        return False


def _reconcile_interrupted_claims(
    state_dir: Path,
    goal_doc: Mapping[str, Any],
    *,
    tombstone_entries_map: Mapping[str, Any],
    prev_by_norm: Mapping[str, ManagedLinkRow],
    staged_trees: Mapping[str, str],
    generations_root: Path | None,
    pw_dir_resolver: Callable[[str], str | None],
    extra_state_dirs: Collection[str],
    allow_privileged: bool,
) -> tuple[list[str], list[dict[str, str]]]:
    """Reconcile leftover exclusive claim slots under `<state_dir>/claims/` with full identity & authority checks (H1/H2/H3/H5/M1/M2/M3/M4).

    Returns `(recovered_events, restored_identity_conflicts)`. Any restored identity conflict MUST stop the
    current apply run so a concurrently replaced file is not immediately re-claimed and deleted (H1).
    """
    recovered: list[str] = []
    restored_conflicts: list[dict[str, str]] = []
    declared_norm_keys = _extract_declared_dest_norm_keys(goal_doc)
    absent_files: dict[tuple[str, str], bool] = {}
    absent_symlinks: dict[tuple[str, str], bool] = {}
    present_symlink_targets: dict[str, str] = {}
    domains = goal_doc.get("domains") or {}
    for dom_name, dom in domains.items():
        if dom_name == "device-trust" or not isinstance(dom, Mapping):
            continue
        entries = dom.get("entries")
        if not isinstance(entries, Mapping):
            continue
        trees = entries.get("artifact-tree") or {}
        for fpath, fbody in (entries.get("file") or {}).items():
            if isinstance(fpath, str) and isinstance(fbody, Mapping) and fbody.get("state") == "absent":
                absent_files[(dom_name, fpath)] = True
        for spath, sbody in (entries.get("symlink") or {}).items():
            if not isinstance(spath, str) or not isinstance(sbody, Mapping):
                continue
            if sbody.get("state") == "absent":
                absent_symlinks[(dom_name, spath)] = True
            elif sbody.get("state") == "present":
                tgt = sbody.get("target") or {}
                if isinstance(tgt, Mapping) and "tree" in tgt and tgt["tree"] in trees:
                    tsha = trees[tgt["tree"]].get("sha256")
                    if tsha in staged_trees:
                        present_symlink_targets[spath] = f"{staged_trees[tsha].rstrip('/')}/{tgt['relpath']}"
                elif isinstance(tgt, Mapping) and "dev_path" in tgt:
                    present_symlink_targets[spath] = str(tgt["dev_path"])

    state_dfd, state_st, state_mnt = _open_trusted_root_dfd(state_dir, label="state_dir")
    claims_dfd: int | None = None
    pstage_dfd: int | None = None

    def _recover_empty_parent_stage_entry(parent_dfd: int, entry_name: str, *, dir_label: str) -> None:
        refusal = _inspect_parent_stage_entry(
            parent_dfd, entry_name, state_dev=state_st.st_dev, state_mnt=state_mnt, dir_label=dir_label
        )
        if refusal is not None:
            raise V11Stage4Error(refusal, code="pending_claim_recovery_required")
        try:
            os.rmdir(entry_name, dir_fd=parent_dfd)
            _fsync_fd(parent_dfd)
        except OSError as exc:
            raise V11Stage4Error(
                f"failed removing empty {dir_label} entry {entry_name!r}: {exc}",
                code="pending_claim_recovery_required",
            ) from exc
        recovered.append(f"cleaned_parent_stage:{entry_name}")

    try:
        # Astra R8 M1 / Fable R8 L1: Reconcile interrupted unpublished directories under dedicated <state_dir>/parent-stage/!
        # Works even when fchown already transferred the empty staged dir to the target user before interruption;
        # preserves any non-empty or unexpected entry and refuses cleanly.
        pstage_present = False
        try:
            os.lstat(_PARENT_STAGE_DIRNAME, dir_fd=state_dfd)
            pstage_present = True
        except FileNotFoundError:
            pstage_present = False
        except OSError as exc:
            raise V11Stage4Error(f"cannot inspect validator parent-stage directory: {exc}", code="integrity_error") from exc
        if pstage_present:
            pstage_dfd, _pst = _open_or_create_subdir_at_dfd(
                state_dfd,
                _PARENT_STAGE_DIRNAME,
                mode=0o700,
                expected_dev=state_st.st_dev,
                expected_mnt_id=state_mnt,
                label=_PARENT_STAGE_DIRNAME,
                create=False,
            )
            for ps_name in sorted(os.listdir(pstage_dfd)):
                if _PARENT_STAGE_NAME_RE.fullmatch(ps_name) is None:
                    raise V11Stage4Error(
                        f"unexpected entry {ps_name!r} in validator parent-stage directory",
                        code="pending_claim_recovery_required",
                    )
                _recover_empty_parent_stage_entry(pstage_dfd, ps_name, dir_label=_PARENT_STAGE_DIRNAME)

        # M3: ONLY return empty on verified FileNotFoundError! Propagate ownership/mode/mount/IO errors before mutation!
        try:
            os.lstat("claims", dir_fd=state_dfd)
        except FileNotFoundError:
            return recovered, restored_conflicts
        except OSError as exc:
            raise V11Stage4Error(f"cannot inspect validator claims directory: {exc}", code="integrity_error") from exc
        claims_dfd, _cst = _open_or_create_subdir_at_dfd(
            state_dfd,
            "claims",
            mode=0o700,
            expected_dev=state_st.st_dev,
            expected_mnt_id=state_mnt,
            label="claims",
            create=False,
        )

        for slot_name in sorted(os.listdir(claims_dfd)):
            # Astra R9 L1: Also recover verified-empty legacy R8 `.parent-stage-<pid>-<16hex>` dirs in claims/!
            if _LEGACY_PARENT_STAGE_NAME_RE.fullmatch(slot_name) is not None:
                _recover_empty_parent_stage_entry(claims_dfd, slot_name, dir_label="claims")
                continue
            if not slot_name.startswith("claim-"):
                raise V11Stage4Error(
                    f"unexpected entry {slot_name!r} in validator claims directory",
                    code="pending_claim_recovery_required",
                )
            slot_dfd, _sst = _open_or_create_subdir_at_dfd(
                claims_dfd,
                slot_name,
                mode=0o700,
                expected_dev=state_st.st_dev,
                expected_mnt_id=state_mnt,
                label=f"claims/{slot_name}",
                create=False,
            )
            try:
                slot_contents = sorted(os.listdir(slot_dfd))
                slot_shape = _classify_claim_slot_contents(slot_dfd, slot_contents)
                # M1: Provably empty claim slot recovers idempotently!
                if slot_shape == "empty":
                    os.rmdir(slot_name, dir_fd=claims_dfd)
                    _fsync_fd(claims_dfd)
                    recovered.append(f"cleaned_empty:{slot_name}")
                    continue
                # M1/M2: Pre-claim metadata staging only (no "entry" moved yet — only meta.json and/or .tmp-meta.json-*):
                if slot_shape == "preclaim":
                    for pre_f in slot_contents:
                        os.unlink(pre_f, dir_fd=slot_dfd)
                    _fsync_fd(slot_dfd)
                    os.rmdir(slot_name, dir_fd=claims_dfd)
                    _fsync_fd(claims_dfd)
                    recovered.append(f"cleaned_preclaim:{slot_name}")
                    continue

                if slot_shape != "claimed":
                    raise V11Stage4Error(
                        f"interrupted claim {slot_name!r} has incomplete or unexpected contents {slot_contents!r}",
                        code="pending_claim_recovery_required",
                    )

                meta = _load_claim_slot_meta(slot_dfd, slot_name)
                dest_path = meta.get("dest_path")
                expected_kind = meta.get("expected_kind")
                removal_intent = meta.get("removal_intent")
                domain = meta.get("domain")
                expected_dev = meta.get("expected_dev")
                expected_ino = meta.get("expected_ino")
                owner = meta.get("owner")
                expected_target = meta.get("expected_target")
                auth_allow_priv = bool(meta.get("allow_privileged", False))

                # H2: Re-verify BOTH (expected_dev, expected_ino) AND kind/target inside 0700 slot!
                ok_identity, _err_code = _inspect_claimed_object_matches_kind(
                    slot_dfd,
                    "entry",
                    expected_kind=expected_kind,
                    state_dir=state_dir,
                    generations_root=generations_root,
                    expected_dev=expected_dev,
                    expected_ino=expected_ino,
                    expected_target=expected_target,
                )

                still_authorized_to_unlink = False
                if ok_identity:
                    if removal_intent == "tombstone_file" and (domain, dest_path) in absent_files:
                        cur_owner, cur_scope, cur_allow_priv = _resolve_tombstone_auth_from_map(
                            tombstone_entries_map, domain, "file", dest_path, allow_privileged=allow_privileged
                        )
                        if cur_scope == "ordinary" or allow_privileged:
                            try:
                                ph_chk = open_parent_nofollow_verified(
                                    dest_path,
                                    state_dir=state_dir,
                                    owner=cur_owner,
                                    pw_dir_resolver=pw_dir_resolver,
                                    extra_state_dirs=extra_state_dirs,
                                    allow_privileged=cur_allow_priv,
                                    create_missing_parents=False,
                                )
                                os.close(ph_chk.dir_fd)
                                still_authorized_to_unlink = True
                            except V11Stage4Error:
                                still_authorized_to_unlink = False
                    elif removal_intent == "tombstone_symlink" and (domain, dest_path) in absent_symlinks:
                        cur_owner, cur_scope, cur_allow_priv = _resolve_tombstone_auth_from_map(
                            tombstone_entries_map, domain, "symlink", dest_path, allow_privileged=allow_privileged
                        )
                        if cur_scope == "ordinary" or allow_privileged:
                            try:
                                ph_chk = open_parent_nofollow_verified(
                                    dest_path,
                                    state_dir=state_dir,
                                    owner=cur_owner,
                                    pw_dir_resolver=pw_dir_resolver,
                                    extra_state_dirs=extra_state_dirs,
                                    allow_privileged=cur_allow_priv,
                                    create_missing_parents=False,
                                )
                                os.close(ph_chk.dir_fd)
                                still_authorized_to_unlink = True
                            except V11Stage4Error:
                                still_authorized_to_unlink = False
                    elif removal_intent == "sweep_managed_symlink":
                        norm_d = _V11C.darwin_norm_key(dest_path)
                        if norm_d not in declared_norm_keys and norm_d in prev_by_norm:
                            try:
                                ph_chk = open_parent_nofollow_verified(
                                    dest_path,
                                    state_dir=state_dir,
                                    owner=(prev_by_norm[norm_d].owner or None),
                                    pw_dir_resolver=pw_dir_resolver,
                                    extra_state_dirs=extra_state_dirs,
                                    allow_privileged=allow_privileged,
                                    create_missing_parents=False,
                                )
                                os.close(ph_chk.dir_fd)
                                still_authorized_to_unlink = True
                            except V11Stage4Error:
                                still_authorized_to_unlink = False
                    elif removal_intent == "managed_symlink_update":
                        # M4: Verify live symlink matches the EXACT privately staged (dev, ino), target, AND uid/gid!
                        new_dev = meta.get("new_staged_dev")
                        new_ino = meta.get("new_staged_ino")
                        new_uid = meta.get("new_target_uid")
                        new_gid = meta.get("new_target_gid")
                        new_tgt = meta.get("new_expected_target")
                        exp_new_t = present_symlink_targets.get(dest_path)
                        if (
                            exp_new_t is not None
                            and isinstance(new_tgt, str)
                            and new_tgt == exp_new_t
                            and not isinstance(new_dev, bool)
                            and isinstance(new_dev, int)
                            and not isinstance(new_ino, bool)
                            and isinstance(new_ino, int)
                            and not isinstance(new_uid, bool)
                            and isinstance(new_uid, int)
                            and not isinstance(new_gid, bool)
                            and isinstance(new_gid, int)
                        ):
                            try:
                                ph_chk = open_parent_nofollow_verified(
                                    dest_path,
                                    state_dir=state_dir,
                                    owner=owner if isinstance(owner, str) and owner else None,
                                    pw_dir_resolver=pw_dir_resolver,
                                    extra_state_dirs=extra_state_dirs,
                                    allow_privileged=bool(allow_privileged and auth_allow_priv),
                                    create_missing_parents=False,
                                )
                                try:
                                    lst = os.lstat(ph_chk.leaf, dir_fd=ph_chk.dir_fd)
                                    if (
                                        stat.S_ISLNK(lst.st_mode)
                                        and lst.st_dev == new_dev
                                        and lst.st_ino == new_ino
                                        and lst.st_uid == new_uid
                                        and lst.st_gid == new_gid
                                        and os.readlink(ph_chk.leaf, dir_fd=ph_chk.dir_fd) == new_tgt
                                    ):
                                        still_authorized_to_unlink = True
                                except FileNotFoundError:
                                    still_authorized_to_unlink = False
                                finally:
                                    os.close(ph_chk.dir_fd)
                            except V11Stage4Error:
                                still_authorized_to_unlink = False

                if ok_identity and still_authorized_to_unlink:
                    os.unlink("entry", dir_fd=slot_dfd)
                    _fsync_fd(slot_dfd)
                    _cleanup_claim_slot(claims_dfd, slot_name, slot_dfd)
                    recovered.append(f"unlinked:{dest_path}")
                    continue

                eff_allow_priv = bool(allow_privileged and auth_allow_priv)
                try:
                    ph = open_parent_nofollow_verified(
                        dest_path,
                        state_dir=state_dir,
                        owner=owner if isinstance(owner, str) and owner else None,
                        pw_dir_resolver=pw_dir_resolver,
                        extra_state_dirs=extra_state_dirs,
                        allow_privileged=eff_allow_priv,
                        create_missing_parents=False,
                    )
                except V11Stage4Error as exc:
                    raise V11Stage4Error(
                        f"cannot restore interrupted claim {slot_name!r} for {dest_path!r}: {exc}",
                        code="pending_claim_recovery_required",
                    ) from exc
                try:
                    restored, r_err = _renameat_noreplace(slot_dfd, "entry", ph.dir_fd, ph.leaf)
                    if not restored:
                        raise V11Stage4Error(
                            f"interrupted claim {slot_name!r} for {dest_path!r} could not be restored without clobbering (errno={r_err})",
                            code="pending_claim_recovery_required",
                        )
                    _fsync_fd(ph.dir_fd)
                finally:
                    os.close(ph.dir_fd)
                _cleanup_claim_slot(claims_dfd, slot_name, slot_dfd)
                recovered.append(f"restored:{dest_path}")
                # H1: A restored identity mismatch MUST stop this apply run so Phase 1 cannot immediately delete the replacement!
                if not ok_identity:
                    restored_conflicts.append({"dest_path": dest_path, "reason": "claim_identity_mismatch"})
            finally:
                os.close(slot_dfd)
    finally:
        if pstage_dfd is not None:
            os.close(pstage_dfd)
        if claims_dfd is not None:
            os.close(claims_dfd)
        os.close(state_dfd)
    return recovered, restored_conflicts


def _claim_verify_and_unlink(
    handle: VerifiedParentHandle,
    *,
    expected_kind: str,  # "symlink" | "reg" | "managed_gen_symlink"
    removal_intent: str = "tombstone_file",
    domain: str = "",
    state_dir: Path,
    generations_root: Path | None = None,
    dest_label: str,
    owner: str | None = None,
    authorized_scope: str = "privileged",
    allow_privileged: bool = False,
) -> bool:
    """TOCTOU-safe conditional removal via exclusive `0700` `<state_dir>/claims/<slot>/` possession (H2/M1)."""
    try:
        pre_st = os.lstat(handle.leaf, dir_fd=handle.dir_fd)
    except FileNotFoundError:
        return False

    # Fast pre-check before claiming so obvious non-matching entries are never moved.
    if expected_kind == "reg":
        if not stat.S_ISREG(pre_st.st_mode):
            raise V11Stage4Error(
                f"file tombstone {dest_label!r} refuses to delete non-regular entry",
                code="tombstone_refuses_non_file",
            )
    elif expected_kind in ("symlink", "managed_gen_symlink"):
        if not stat.S_ISLNK(pre_st.st_mode):
            raise V11Stage4Error(
                f"symlink removal {dest_label!r} refuses to delete regular file or directory (G-6)",
                code="tombstone_refuses_non_symlink",
            )
        if expected_kind == "managed_gen_symlink":
            pre_t = os.readlink(handle.leaf, dir_fd=handle.dir_fd)
            if not is_target_inside_generations_root(pre_t, state_dir, generations_root=generations_root):
                raise V11Stage4Error(f"symlink {dest_label!r} repointed outside managed generations", code="symlink_repointed")

    state_dfd, state_st, state_mnt = _open_trusted_root_dfd(state_dir, label="state_dir")
    if handle.parent_dev != state_st.st_dev:
        os.close(state_dfd)
        raise V11Stage4Error(
            f"destination {dest_label!r} is on a different filesystem than state_dir; refusing cross-device conditional removal",
            code="cross_device_unsupported",
        )

    claims_dfd: int | None = None
    slot_dfd: int | None = None
    slot_name = f"claim-{os.getpid()}-{secrets.token_hex(12)}"
    moved_into_slot = False
    try:
        claims_dfd, _cst = _open_or_create_subdir_at_dfd(
            state_dfd,
            "claims",
            mode=0o700,
            expected_dev=state_st.st_dev,
            expected_mnt_id=state_mnt,
            label="claims",
            create=True,
        )
        os.mkdir(slot_name, 0o700, dir_fd=claims_dfd)
        _fsync_fd(claims_dfd)
        slot_dfd, _sst = _open_or_create_subdir_at_dfd(
            claims_dfd,
            slot_name,
            mode=0o700,
            expected_dev=state_st.st_dev,
            expected_mnt_id=state_mnt,
            label=f"claims/{slot_name}",
            create=False,
        )
        # H2: Persist exact pre-claim (dev, ino) & removal intent durably BEFORE moving the live entry!
        meta_bytes = (
            json.dumps(
                {
                    "schema_version": 2,
                    "dest_path": dest_label,
                    "leaf": handle.leaf,
                    "expected_kind": expected_kind,
                    "removal_intent": removal_intent,
                    "domain": domain,
                    "expected_dev": pre_st.st_dev,
                    "expected_ino": pre_st.st_ino,
                    "owner": owner,
                    "authorized_scope": authorized_scope,
                    "allow_privileged": bool(allow_privileged),
                },
                sort_keys=True,
                separators=(",", ":"),
            ).encode("utf-8")
            + b"\n"
        )
        _atomic_write_bytes_at_dfd(slot_dfd, "meta.json", meta_bytes, mode=0o600)

        # M1: Separate os.rename from subsequent fsync so moved_into_slot is True IMMEDIATELY on successful move!
        try:
            os.rename(handle.leaf, "entry", src_dir_fd=handle.dir_fd, dst_dir_fd=slot_dfd)
            moved_into_slot = True
        except FileNotFoundError:
            _cleanup_claim_slot(claims_dfd, slot_name, slot_dfd)
            return False
        except OSError as exc:
            _cleanup_claim_slot(claims_dfd, slot_name, slot_dfd)
            if exc.errno == errno.EXDEV:
                raise V11Stage4Error(
                    f"destination {dest_label!r} crosses mount boundary (EXDEV); refusing conditional removal",
                    code="cross_device_unsupported",
                ) from exc
            raise V11Stage4Error(f"cannot claim {dest_label!r} into private slot: {exc}", code="io_error") from exc

        _fsync_fd(slot_dfd)
        _fsync_fd(handle.dir_fd)

        # Strictly inside validator-owned 0700 slot_dfd (no co-writer possible!), verify & unlink or restore!
        ok, err_code = _inspect_claimed_object_matches_kind(
            slot_dfd,
            "entry",
            expected_kind=expected_kind,
            state_dir=state_dir,
            generations_root=generations_root,
            expected_dev=pre_st.st_dev,
            expected_ino=pre_st.st_ino,
        )
        if not ok:
            restored, _rerr = _renameat_noreplace(slot_dfd, "entry", handle.dir_fd, handle.leaf)
            _fsync_fd(handle.dir_fd)
            if restored:
                _cleanup_claim_slot(claims_dfd, slot_name, slot_dfd)
            raise V11Stage4Error(f"concurrent entry replacement detected at {dest_label!r}", code=err_code)

        os.unlink("entry", dir_fd=slot_dfd)
        _fsync_fd(slot_dfd)
        _cleanup_claim_slot(claims_dfd, slot_name, slot_dfd)
        return True
    except V11Stage4Error:
        raise
    except OSError as exc:
        # M1: NEVER delete meta.json while "entry" is still inside slot_dfd; preserve journal for recovery!
        if moved_into_slot and slot_dfd is not None and claims_dfd is not None:
            restored, _rerr = _renameat_noreplace(slot_dfd, "entry", handle.dir_fd, handle.leaf)
            if restored:
                try:
                    _fsync_fd(handle.dir_fd)
                    _cleanup_claim_slot(claims_dfd, slot_name, slot_dfd)
                except OSError:
                    pass
        raise V11Stage4Error(f"conditional unlink failed for {dest_label!r}: {exc}", code="io_error") from exc
    finally:
        for fd in (slot_dfd, claims_dfd, state_dfd):
            if fd is not None:
                os.close(fd)


def _replace_managed_symlink_via_claim(
    handle: VerifiedParentHandle,
    *,
    work_dfd: int,
    tmp_lnk: str,
    live_st: os.stat_result,
    expected_kind: str,  # "managed_gen_symlink" | "symlink"
    expected_old_target: str | None,
    new_expected_target: str,
    target_uid: int,
    target_gid: int,
    domain: str,
    state_dir: Path,
    generations_root: Path | None,
    dest_label: str,
    owner: str,
    allow_privileged: bool,
) -> None:
    """Update an observed managed/same-target symlink under `refuse`/`backup` without clobbering concurrent occupants (H3/M4/L1)."""
    staged_st = os.lstat(tmp_lnk, dir_fd=work_dfd)
    if not stat.S_ISLNK(staged_st.st_mode):
        raise V11Stage4Error(f"staged symlink {tmp_lnk!r} is not a symlink", code="integrity_error")
    state_dfd, state_st, state_mnt = _open_trusted_root_dfd(state_dir, label="state_dir")
    if handle.parent_dev != state_st.st_dev:
        os.close(state_dfd)
        raise V11Stage4Error(
            f"symlink destination {dest_label!r} is on a different filesystem than state_dir (EXDEV)",
            code="cross_device_unsupported",
        )
    claims_dfd: int | None = None
    slot_dfd: int | None = None
    slot_name = f"claim-{os.getpid()}-{secrets.token_hex(12)}"
    moved_into_slot = False
    published = False
    try:
        claims_dfd, _cst = _open_or_create_subdir_at_dfd(
            state_dfd,
            "claims",
            mode=0o700,
            expected_dev=state_st.st_dev,
            expected_mnt_id=state_mnt,
            label="claims",
            create=True,
        )
        os.mkdir(slot_name, 0o700, dir_fd=claims_dfd)
        _fsync_fd(claims_dfd)
        slot_dfd, _sst = _open_or_create_subdir_at_dfd(
            claims_dfd,
            slot_name,
            mode=0o700,
            expected_dev=state_st.st_dev,
            expected_mnt_id=state_mnt,
            label=f"claims/{slot_name}",
            create=False,
        )
        # M4: Persist staged symlink (dev, ino, uid, gid, target) alongside old symlink (dev, ino) BEFORE claiming!
        meta_bytes = (
            json.dumps(
                {
                    "schema_version": 2,
                    "dest_path": dest_label,
                    "leaf": handle.leaf,
                    "expected_kind": expected_kind,
                    "removal_intent": "managed_symlink_update",
                    "domain": domain,
                    "expected_dev": live_st.st_dev,
                    "expected_ino": live_st.st_ino,
                    "expected_target": expected_old_target,
                    "new_staged_dev": staged_st.st_dev,
                    "new_staged_ino": staged_st.st_ino,
                    "new_expected_target": new_expected_target,
                    "new_target_uid": target_uid,
                    "new_target_gid": target_gid,
                    "owner": owner,
                    "authorized_scope": "privileged" if allow_privileged else "ordinary",
                    "allow_privileged": bool(allow_privileged),
                },
                sort_keys=True,
                separators=(",", ":"),
            ).encode("utf-8")
            + b"\n"
        )
        _atomic_write_bytes_at_dfd(slot_dfd, "meta.json", meta_bytes, mode=0o600)

        try:
            os.rename(handle.leaf, "entry", src_dir_fd=handle.dir_fd, dst_dir_fd=slot_dfd)
            moved_into_slot = True
        except FileNotFoundError:
            _cleanup_claim_slot(claims_dfd, slot_name, slot_dfd)
            # L1: Publish strictly with no-replace AND perform the same directory syncs as the normal branch!
            _renameat_noreplace_strict(work_dfd, tmp_lnk, handle.dir_fd, handle.leaf, label=dest_label)
            _fsync_fd(handle.dir_fd)
            _fsync_fd(work_dfd)
            return
        except OSError as exc:
            _cleanup_claim_slot(claims_dfd, slot_name, slot_dfd)
            if exc.errno == errno.EXDEV:
                raise V11Stage4Error(
                    f"symlink destination {dest_label!r} crosses mount boundary (EXDEV)",
                    code="cross_device_unsupported",
                ) from exc
            raise V11Stage4Error(f"cannot claim old symlink {dest_label!r}: {exc}", code="io_error") from exc

        _fsync_fd(slot_dfd)
        _fsync_fd(handle.dir_fd)

        ok, _err_code = _inspect_claimed_object_matches_kind(
            slot_dfd,
            "entry",
            expected_kind=expected_kind,
            state_dir=state_dir,
            generations_root=generations_root,
            expected_dev=live_st.st_dev,
            expected_ino=live_st.st_ino,
            expected_target=expected_old_target,
        )
        if not ok:
            restored, _rerr = _renameat_noreplace(slot_dfd, "entry", handle.dir_fd, handle.leaf)
            _fsync_fd(handle.dir_fd)
            if restored:
                _cleanup_claim_slot(claims_dfd, slot_name, slot_dfd)
            raise V11Stage4Error(
                f"concurrent occupant swap detected at symlink {dest_label!r} before update",
                code="unmanaged_target_conflict",
            )

        # H3: Publish new symlink strictly with no-replace! If a newer occupant appeared, preserve BOTH!
        _renameat_noreplace_strict(work_dfd, tmp_lnk, handle.dir_fd, handle.leaf, label=dest_label)
        published = True
        _fsync_fd(handle.dir_fd)
        _fsync_fd(work_dfd)

        os.unlink("entry", dir_fd=slot_dfd)
        _fsync_fd(slot_dfd)
        _cleanup_claim_slot(claims_dfd, slot_name, slot_dfd)
    except BaseException:
        if moved_into_slot and not published:
            # Leave slot intact if a newer occupant exists at handle.leaf (do NOT clobber newer occupant or delete claim!).
            pass
        raise
    finally:
        for fd in (slot_dfd, claims_dfd, state_dfd):
            if fd is not None:
                os.close(fd)


def _backup_displaced_entry(
    state_dir: Path,
    handle: VerifiedParentHandle,
    dest_path: str,
    *,
    now: datetime.datetime,
) -> str:
    """Atomically move displaced entry strictly into `<state_dir>/backups/<ts>-<sha8>/`, refusing EXDEV BEFORE moving (G-5/H2/M4)."""
    ts = now.astimezone(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    tag = hashlib.sha256(dest_path.encode("utf-8")).hexdigest()[:8]
    slot_name = f"{ts}-{tag}-{secrets.token_hex(3)}"
    backup_leaf = handle.leaf
    backup_dst = state_dir / "backups" / slot_name / backup_leaf

    state_dfd, state_st, state_mnt = _open_trusted_root_dfd(state_dir, label="state_dir")
    if handle.parent_dev != state_st.st_dev:
        os.close(state_dfd)
        raise V11Stage4Error(
            f"backup destination {dest_path!r} is on a different filesystem than state_dir (EXDEV); refusing unrecoverable cross-device backup",
            code="cross_device_unsupported",
        )
    backups_dfd: int | None = None
    slot_dfd: int | None = None
    try:
        backups_dfd, _bst = _open_or_create_subdir_at_dfd(
            state_dfd, "backups", mode=0o700, expected_dev=state_st.st_dev, expected_mnt_id=state_mnt, label="backups"
        )
        slot_dfd, _sst = _open_or_create_subdir_at_dfd(
            backups_dfd,
            slot_name,
            mode=0o700,
            expected_dev=state_st.st_dev,
            expected_mnt_id=state_mnt,
            label=f"backups/{slot_name}",
        )
        try:
            os.rename(handle.leaf, backup_leaf, src_dir_fd=handle.dir_fd, dst_dir_fd=slot_dfd)
            _fsync_fd(handle.dir_fd)
            _fsync_fd(slot_dfd)
            return os.fspath(backup_dst)
        except OSError as exc:
            try:
                os.rmdir(slot_name, dir_fd=backups_dfd)
            except OSError:
                pass
            if exc.errno == errno.EXDEV:
                raise V11Stage4Error(
                    f"backup move for {dest_path!r} crosses mount boundary (EXDEV); refusing without displacing entry",
                    code="cross_device_unsupported",
                ) from exc
            raise V11Stage4Error(f"backup move failed for {dest_path!r}: {exc}", code="backup_failed") from exc
    finally:
        for fd in (slot_dfd, backups_dfd, state_dfd):
            if fd is not None:
                os.close(fd)


def _preflight_unsafe_parent_chain(dest_path: str, checked: set[str]) -> None:
    """READ-ONLY: raise `unsafe_parent_mode` if any EXISTING directory on `dest_path`'s parent chain (`/` included) is unsafe.

    Walks with `O_NOFOLLOW`. Only a VERIFIED absence, non-directory or symlink component (`ENOENT`/`ENOTDIR`/`ELOOP`,
    which `open_parent_nofollow_verified` handles with its own codes at the point of use) ends the walk quietly. Any other
    inspection failure (`EIO`, `EACCES`, ...) is `io_error` BEFORE any mutation, and such a chain is never cached as checked.
    """
    if not _V11C.is_valid_non_root_abs_path(dest_path):
        return
    parent_parts = dest_path.strip("/").split("/")[:-1]
    key = "/" + "/".join(parent_parts)
    if key in checked:
        return
    try:
        fd = os.open("/", _O_DIR_NOFOLLOW)
    except OSError as exc:
        raise V11Stage4Error(f"preflight cannot open /: {exc}", code="io_error") from exc
    try:
        trail: list[str] = []
        while True:
            try:
                st = os.fstat(fd)
            except OSError as exc:
                raise V11Stage4Error(f"preflight cannot inspect /{'/'.join(trail)}: {exc}", code="io_error") from exc
            if _is_unsafe_writable_dir_mode(st.st_mode):
                raise V11Stage4Error(
                    f"parent directory /{'/'.join(trail)} (of {dest_path!r}) has mode {stat.S_IMODE(st.st_mode):04o}: "
                    "group/world-writable without the sticky bit",
                    code="unsafe_parent_mode",
                )
            if len(trail) == len(parent_parts):
                break
            comp = parent_parts[len(trail)]
            try:
                nxt = os.open(comp, _O_DIR_NOFOLLOW, dir_fd=fd)
            except OSError as exc:
                if exc.errno in (errno.ENOENT, errno.ENOTDIR, errno.ELOOP):
                    break
                raise V11Stage4Error(
                    f"preflight cannot open /{'/'.join([*trail, comp])}: {exc}", code="io_error"
                ) from exc
            os.close(fd)
            fd = nxt
            trail.append(comp)
    finally:
        os.close(fd)
    checked.add(key)


def _preflight_pending_claim_dests(state_dir: Path) -> list[str]:
    """READ-ONLY list of `dest_path`s recorded in `<state_dir>/claims/claim-*/meta.json` (claimed slots only).

    Empty ONLY when `claims/` is verifiably absent (`ENOENT`) or a slot is not in the `claimed` shape. Every other
    inspection failure (I/O error, untrusted directory, unreadable or corrupt `meta.json`) fails closed BEFORE any
    mutation, exactly as claim reconciliation itself would later.
    """
    dests: list[str] = []
    state_dfd, state_st, state_mnt = _open_trusted_root_dfd(state_dir, label="state_dir")
    claims_dfd: int | None = None
    try:
        try:
            os.lstat("claims", dir_fd=state_dfd)
        except FileNotFoundError:
            return dests
        except OSError as exc:
            raise V11Stage4Error(f"preflight cannot inspect claims directory: {exc}", code="io_error") from exc
        claims_dfd, _cst = _open_or_create_subdir_at_dfd(
            state_dfd, "claims", mode=0o700, expected_dev=state_st.st_dev, expected_mnt_id=state_mnt,
            label="claims", create=False,
        )
        try:
            names = sorted(os.listdir(claims_dfd))
        except OSError as exc:
            raise V11Stage4Error(f"preflight cannot list claims directory: {exc}", code="io_error") from exc
        for name in names:
            if not name.startswith("claim-"):
                continue
            slot_dfd, _sst = _open_or_create_subdir_at_dfd(
                claims_dfd, name, mode=0o700, expected_dev=state_st.st_dev, expected_mnt_id=state_mnt,
                label=f"claims/{name}", create=False,
            )
            try:
                try:
                    contents = sorted(os.listdir(slot_dfd))
                except OSError as exc:
                    raise V11Stage4Error(f"preflight cannot list claims/{name}: {exc}", code="io_error") from exc
                if _classify_claim_slot_contents(slot_dfd, contents, propagate_io_errors=True) != "claimed":
                    continue
                dest = _load_claim_slot_meta(slot_dfd, name).get("dest_path")
                if isinstance(dest, str):
                    dests.append(dest)
            finally:
                os.close(slot_dfd)
    finally:
        if claims_dfd is not None:
            os.close(claims_dfd)
        os.close(state_dfd)
    return dests


@dataclass(frozen=True)
class PendingClaim:
    """One interrupted `claims/claim-*` slot in the `claimed` shape, as `inspect_pending_claims_readonly` reports it."""

    slot: str
    dest_path: str
    owner: str
    domain: str
    expected_kind: str
    removal_intent: str
    entry_kind: str = ""  # actual no-follow kind of the slot's `entry` leaf: "file" | "symlink"


def inspect_pending_claims_readonly(state_dir: Path) -> tuple[list[PendingClaim], list[str]]:
    """E1/E9: STRICTLY READ-ONLY inventory of the interrupted claims that `_reconcile_interrupted_claims` would act on.

    Returns `(claims, unreadable)`. Reconciliation can RESTORE a claimed leaf at its recorded `dest_path` (a present write at
    a destination neither the active goal nor the ledger need name), so a pinned pilot device bounds every pending claim
    BEFORE any recovery runs. Nothing is created, unlinked, renamed, locked or `fchmod`ed: the state directory is walked
    with the pinned no-follow dirfd, and ONLY `FileNotFoundError` (on `claims/` itself) is "no claims". Every other defect
    (an untrusted directory, an I/O error, an unreadable or malformed `meta.json`, a slot that is neither empty, a
    pre-claim stage nor a well-formed claim, an unexpected `claims/` child, a non-string `owner`) is reported in
    `unreadable` as a human-readable reason; the caller refuses on it (`claim_unreadable`) rather than treating it as "no
    claim". Provably empty and pre-claim slots recover without touching any destination and are not listed.
    """
    claims: list[PendingClaim] = []
    unreadable: list[str] = []
    try:
        state_dfd, state_st, state_mnt = _open_trusted_root_dfd(state_dir, label="state_dir")
    except (V11Stage4Error, OSError) as exc:
        return claims, [f"cannot open state_dir: {exc}"]
    claims_dfd: int | None = None
    try:
        try:
            os.lstat("claims", dir_fd=state_dfd)
        except FileNotFoundError:
            return claims, unreadable
        except OSError as exc:
            return claims, [f"cannot inspect claims directory: {exc}"]
        try:
            claims_dfd, _cst = _open_or_create_subdir_at_dfd(
                state_dfd, "claims", mode=0o700, expected_dev=state_st.st_dev, expected_mnt_id=state_mnt,
                label="claims", create=False,
            )
            names = sorted(os.listdir(claims_dfd))
        except (V11Stage4Error, OSError) as exc:
            return claims, [f"cannot open or list claims directory: {exc}"]
        for name in names:
            if _LEGACY_PARENT_STAGE_NAME_RE.fullmatch(name) is not None:
                continue
            if not name.startswith("claim-"):
                unreadable.append(f"unexpected entry {name!r} in claims directory")
                continue
            slot_dfd: int | None = None
            try:
                slot_dfd, _sst = _open_or_create_subdir_at_dfd(
                    claims_dfd, name, mode=0o700, expected_dev=state_st.st_dev, expected_mnt_id=state_mnt,
                    label=f"claims/{name}", create=False,
                )
                shape = _classify_claim_slot_contents(slot_dfd, sorted(os.listdir(slot_dfd)), propagate_io_errors=True)
                if shape in ("empty", "preclaim"):
                    continue
                if shape != "claimed":
                    unreadable.append(f"claim slot {name!r} has incomplete or unexpected contents")
                    continue
                meta = _load_claim_slot_meta(slot_dfd, name)
                # The ACTUAL `entry` leaf (no-follow), never only `meta["expected_kind"]`: recovery renames whatever sits
                # there back into the home, so a pin must bound the real object (a symlink under `expected_kind: reg`).
                entry_st = os.lstat("entry", dir_fd=slot_dfd)
            except (V11Stage4Error, OSError, RecursionError) as exc:
                unreadable.append(f"claim slot {name!r} is unreadable: {exc}")
                continue
            finally:
                if slot_dfd is not None:
                    os.close(slot_dfd)
            if stat.S_ISREG(entry_st.st_mode):
                entry_kind = "file"
            elif stat.S_ISLNK(entry_st.st_mode):
                entry_kind = "symlink"
            else:
                unreadable.append(f"claim slot {name!r} entry is neither a regular file nor a symlink")
                continue
            # Stage 4 serializes `"owner": null` for 6-column legacy ledger rows and ownerless tombstones: null == "".
            raw_owner = meta.get("owner")
            owner = "" if raw_owner is None else raw_owner
            if not isinstance(owner, str):
                unreadable.append(f"claim slot {name!r} has a non-string owner")
                continue
            claims.append(
                PendingClaim(
                    slot=name,
                    dest_path=meta["dest_path"],
                    owner=owner,
                    domain=meta["domain"],
                    expected_kind=meta["expected_kind"],
                    removal_intent=meta["removal_intent"],
                    entry_kind=entry_kind,
                )
            )
    finally:
        if claims_dfd is not None:
            os.close(claims_dfd)
        os.close(state_dfd)
    return claims, unreadable


def _preflight_unsafe_parents(state_dir: Path, goal_doc: Mapping[str, Any], ledger_rows: Sequence[ManagedLinkRow]) -> None:
    """#197 round 2 (P3): refuse `unsafe_parent_mode` BEFORE the first mutation of `apply_v11_user_entries`.

    Covers every declared present/absent file and symlink destination, every existing ledger (sweep) destination and
    every pending-claim destination. Read-only; descriptor-level checks in `open_parent_nofollow_verified` remain.
    """
    dests: list[str] = []
    domains = goal_doc.get("domains") or {}
    for dom_name in sorted(domains.keys()):
        if dom_name == "device-trust":
            continue
        dom = domains[dom_name]
        entries = dom.get("entries") if isinstance(dom, Mapping) else None
        if not isinstance(entries, Mapping):
            continue
        for kind in ("file", "symlink"):
            group = entries.get(kind) or {}
            if isinstance(group, Mapping):
                dests.extend(k for k in sorted(group.keys()) if isinstance(k, str))
    dests.extend(r.dest_path for r in ledger_rows)
    dests.extend(_preflight_pending_claim_dests(state_dir))
    checked: set[str] = set()
    for dest in dests:
        _preflight_unsafe_parent_chain(dest, checked)


def apply_v11_user_entries(
    state_dir: Path,
    goal_doc: Mapping[str, Any],
    *,
    staged_blobs: Mapping[str, str],
    staged_trees: Mapping[str, str],
    generations_root: Path | None = None,
    now: datetime.datetime | None = None,
    pw_dir_resolver: Callable[[str], str | None] | None = None,
    owner_group_resolver: Callable[[str, str], tuple[int, int]] | None = None,
    user_gids_resolver: Callable[[str, int], Collection[int]] | None = None,
    extra_state_dirs: Collection[str] = (),
    allow_privileged: bool = True,
    create_missing_parents: bool = True,
    gc_keep_hashes: Collection[str] = (),
    tombstone_context: Mapping[str, Any] | None = None,
    prior_goal_doc: Mapping[str, Any] | None = None,
    skip_gc: bool = False,
    skip_gc_reason: str | None = None,
    sweep_quarantine: bool = True,
) -> dict[str, Any]:
    """Apply Schema v11 `file` and `symlink` entries following strict D5 order: recover claims -> WAL -> activate -> sweep -> ledger -> GC."""
    now_dt = now or datetime.datetime.now(datetime.timezone.utc)
    eff_pw = pw_dir_resolver if pw_dir_resolver is not None else default_pw_dir_resolver
    eff_og = owner_group_resolver if owner_group_resolver is not None else default_owner_group_resolver
    eff_ugids = user_gids_resolver if user_gids_resolver is not None else default_user_gids_resolver
    all_extra = tuple(
        dict.fromkeys(
            [
                *extra_state_dirs,
                *([os.fspath(generations_root), os.path.realpath(os.fspath(generations_root))] if generations_root is not None else []),
            ]
        )
    )
    eff_tombstone_ctx: Mapping[str, Any] = (
        tombstone_context
        if tombstone_context is not None
        else (
            build_v11_tombstone_context(
                goal_doc,
                prior_goal_doc=prior_goal_doc,
                pw_dir_resolver=eff_pw,
                extra_state_dirs=all_extra,
            )
            if prior_goal_doc is not None
            else {"schema_version": 1, "entries": {}}
        )
    )
    if tombstone_context is not None:
        validate_v11_tombstone_context(
            tombstone_context,
            goal_doc,
            pw_dir_resolver=eff_pw,
            extra_state_dirs=all_extra,
        )
    tombstone_entries_map = eff_tombstone_ctx.get("entries") if isinstance(eff_tombstone_ctx, Mapping) else {}
    if not isinstance(tombstone_entries_map, Mapping):
        tombstone_entries_map = {}

    # M2: Verify external `generations_root` owner binding BEFORE the first mutation (claim recovery, activation, sweep, ledger, or GC)!
    verified_gens_identity: tuple[int, int, int | None] | None = None
    if generations_root is not None:
        pre_s_dfd, pre_s_st, _pre_s_mnt = _open_trusted_root_dfd(state_dir, label="state_dir")
        pre_g_dfd: int | None = None
        try:
            pre_g_dfd, pre_g_st, pre_g_mnt = _open_trusted_root_dfd(generations_root, label="generations_root")
            verify_external_generations_root_owner(pre_g_dfd, state_dir, pre_s_st, generations_root=generations_root)
            verified_gens_identity = (pre_g_st.st_dev, pre_g_st.st_ino, pre_g_mnt)
        finally:
            if pre_g_dfd is not None:
                os.close(pre_g_dfd)
            os.close(pre_s_dfd)

    prev_rows = read_managed_links_ledger(state_dir)
    prev_by_norm = {_V11C.darwin_norm_key(r.dest_path): r for r in prev_rows}

    # #197 round 2 (P3): read-only preflight of every existing destination ancestor chain BEFORE claim recovery,
    # work-dir setup or any live/ledger mutation, so a later unsafe parent never leaves an earlier entry repaired.
    _preflight_unsafe_parents(state_dir, goal_doc, prev_rows)

    # H1/H2/H5/M1/M2/M3/M4: Reconcile any interrupted exclusive claims under `<state_dir>/claims/` BEFORE retrying mutations!
    recovered_claims, restored_conflicts = _reconcile_interrupted_claims(
        state_dir,
        goal_doc,
        tombstone_entries_map=tombstone_entries_map,
        prev_by_norm=prev_by_norm,
        staged_trees=staged_trees,
        generations_root=generations_root,
        pw_dir_resolver=eff_pw,
        extra_state_dirs=all_extra,
        allow_privileged=allow_privileged,
    )
    if restored_conflicts:
        # H1: Stop this apply run after safely restoring a concurrently replaced object so Phase 1 cannot delete it!
        raise V11Stage4Error(
            f"interrupted claim restored concurrently replaced entry at {restored_conflicts[0]['dest_path']!r}; aborting apply",
            code="claim_identity_conflict",
        )

    live_ledger_by_norm: dict[str, ManagedLinkRow] = dict(prev_by_norm)

    backups_created: list[dict[str, str]] = []
    files_applied: list[str] = []
    symlinks_applied: list[str] = []
    tombstones_removed: list[str] = []
    swept_links: list[str] = []
    skipped_repointed: list[str] = []
    unresolved_sweep: list[dict[str, str]] = []
    new_ledger_rows: list[ManagedLinkRow] = []

    domains = goal_doc.get("domains") or {}

    def _resolve_tombstone_auth(dom_n: str, kind_n: str, dest_p: str) -> tuple[str | None, str, bool]:
        return _resolve_tombstone_auth_from_map(
            tombstone_entries_map, dom_n, kind_n, dest_p, allow_privileged=allow_privileged
        )

    state_dfd, state_st, state_mnt = _open_trusted_root_dfd(state_dir, label="state_dir")
    work_dfd: int | None = None
    try:
        work_dfd, _wst = _open_or_create_subdir_at_dfd(
            state_dfd,
            "work",
            mode=0o700,
            expected_dev=state_st.st_dev,
            expected_mnt_id=state_mnt,
            label="work",
            create=True,
        )

        # Phase 1: ACTIVATE declared present `file` and `symlink` entries and explicit tombstones!
        for dom_name in sorted(domains.keys()):
            if dom_name == "device-trust":
                continue
            dom = domains[dom_name]
            if not isinstance(dom, Mapping):
                continue
            entries = dom.get("entries")
            if not isinstance(entries, Mapping):
                continue
            trees = entries.get("artifact-tree") or {}
            files = entries.get("file") or {}
            symlinks = entries.get("symlink") or {}

            # 1a. Regular files & file tombstones
            for fpath, fbody in sorted(files.items()):
                st_val = fbody["state"]
                tomb_scope = "privileged"
                if st_val == "present":
                    owner: str | None = fbody.get("owner")
                    group: str | None = fbody.get("group")
                    assert isinstance(owner, str) and isinstance(group, str)
                    target_uid: int | None
                    target_gid: int | None
                    target_uid, target_gid = eff_og(owner, group)
                    entry_allow_priv = allow_privileged
                else:
                    owner, tomb_scope, entry_allow_priv = _resolve_tombstone_auth(dom_name, "file", fpath)
                    # H5: Enforce explicit privileged scope independently of pathname classification!
                    if tomb_scope == "privileged" and not allow_privileged:
                        raise V11Stage4Error(
                            f"file tombstone {fpath!r} requires privileged scope while allow_privileged=False",
                            code="privileged_tombstone_refused",
                        )
                    group = None
                    target_uid = None
                    target_gid = None
                try:
                    handle = open_parent_nofollow_verified(
                        fpath,
                        state_dir=state_dir,
                        owner=owner,
                        pw_dir_resolver=eff_pw,
                        extra_state_dirs=all_extra,
                        allow_privileged=entry_allow_priv,
                        create_missing_parents=(create_missing_parents and st_val == "present"),
                        parent_uid=target_uid,
                        parent_gid=target_gid,
                    )
                except V11Stage4Error as exc:
                    # M7: A verified missing parent means an absent tombstone is already converged!
                    if st_val == "absent" and exc.code == "missing_parent":
                        continue
                    raise
                try:
                    if st_val == "absent":
                        # H2/H4/H5: Exclusive 0700 claim-verify-unlink for file tombstone!
                        if _claim_verify_and_unlink(
                            handle,
                            expected_kind="reg",
                            removal_intent="tombstone_file",
                            domain=dom_name,
                            state_dir=state_dir,
                            generations_root=generations_root,
                            dest_label=fpath,
                            owner=owner,
                            authorized_scope=tomb_scope,
                            allow_privileged=entry_allow_priv,
                        ):
                            tombstones_removed.append(fpath)
                        continue

                    assert target_uid is not None and target_gid is not None
                    bsha = fbody["content"]["blob"]["sha256"]
                    bhex = bsha.split(":", 1)[1]
                    src_path = Path(staged_blobs[bsha])
                    payload = _read_regular_file_nofollow(
                        src_path.parent, src_path.name, max_bytes=_V11C.MAX_FILE_BLOB_BYTES, require_owned_dir=True
                    )
                    if not hmac.compare_digest(hashlib.sha256(payload).hexdigest(), bhex):
                        raise V11Stage4Error(f"staged blob {src_path} digest mismatch before apply", code="blob_digest_mismatch")
                    mode_int = int(fbody["mode"], 8)
                    if mode_int & ~0o0777:
                        raise V11Stage4Error(f"file mode {fbody['mode']!r} violates v11 ^0[0-7]{{3}}$ cap", code="invalid_file_mode")
                    cp = fbody["conflict_policy"]

                    try:
                        live_st = os.lstat(handle.leaf, dir_fd=handle.dir_fd)
                    except FileNotFoundError:
                        live_st = None

                    if live_st is not None:
                        if stat.S_ISDIR(live_st.st_mode):
                            if cp == "overwrite":
                                raise V11Stage4Error(
                                    f"conflict_policy='overwrite' refuses to replace real directory {fpath!r} (M7)",
                                    code="overwrite_refuses_directory",
                                )
                            if cp == "refuse":
                                raise V11Stage4Error(f"directory exists at {fpath!r}", code="unmanaged_target_conflict")
                            bpath = _backup_displaced_entry(state_dir, handle, fpath, now=now_dt)
                            backups_created.append({"source": fpath, "backup": bpath})
                        elif stat.S_ISREG(live_st.st_mode):
                            # H1 + H4: Open ONE O_NOFOLLOW|O_NONBLOCK fd, verify identity+nlink==1, hash on THAT fd.
                            # NEVER in-place fchown/fchmod when changing uid/gid OR withdrawing ANY write bit (0o222),
                            # because open writable fds from a prior principal survive POSIX chown/chmod!
                            open_flags = _O_FILE_NOFOLLOW | getattr(os, "O_NONBLOCK", 0)
                            matched_fast_path = False
                            try:
                                ffd_live = os.open(handle.leaf, open_flags, dir_fd=handle.dir_fd)
                            except OSError:
                                ffd_live = -1
                            if ffd_live >= 0:
                                try:
                                    fst = os.fstat(ffd_live)
                                    if (
                                        stat.S_ISREG(fst.st_mode)
                                        and fst.st_dev == live_st.st_dev
                                        and fst.st_ino == live_st.st_ino
                                        and fst.st_nlink == 1
                                        and fst.st_size == len(payload)
                                    ):
                                        hasher = hashlib.sha256()
                                        read_total = 0
                                        max_read = max(len(payload), _V11C.MAX_FILE_BLOB_BYTES)
                                        while True:
                                            chunk = os.read(ffd_live, 65536)
                                            if not chunk:
                                                break
                                            read_total += len(chunk)
                                            if read_total > max_read:
                                                break
                                            hasher.update(chunk)
                                        fst_post = os.fstat(ffd_live)
                                        if (
                                            read_total == len(payload)
                                            and fst_post.st_nlink == 1
                                            and hmac.compare_digest(hasher.hexdigest(), bhex)
                                        ):
                                            same_owner_group = (
                                                fst_post.st_uid == target_uid and fst_post.st_gid == target_gid
                                            )
                                            cur_mode = fst_post.st_mode & 0o7777
                                            withdraws_write = bool((cur_mode & 0o222) & ~(mode_int & 0o222))
                                            if same_owner_group and cur_mode == mode_int:
                                                # Fully converged; verify binding unchanged and skip mutation.
                                                try:
                                                    bind_st = os.lstat(handle.leaf, dir_fd=handle.dir_fd)
                                                except OSError as exc:
                                                    raise V11Stage4Error(
                                                        f"file binding at {fpath!r} vanished concurrently: {exc}",
                                                        code="integrity_error",
                                                    ) from exc
                                                if bind_st.st_dev != fst.st_dev or bind_st.st_ino != fst.st_ino:
                                                    raise V11Stage4Error(
                                                        f"file binding at {fpath!r} was replaced concurrently",
                                                        code="integrity_error",
                                                    )
                                                matched_fast_path = True
                                            elif same_owner_group and not withdraws_write:
                                                # Safe non-withdrawing mode update on same owner/group inode.
                                                _apply_ownership_and_mode_on_fd(
                                                    ffd_live,
                                                    target_uid=target_uid,
                                                    target_gid=target_gid,
                                                    mode=mode_int,
                                                    label=fpath,
                                                    expected_dev=fst.st_dev,
                                                    expected_ino=fst.st_ino,
                                                )
                                                _fsync_fd(ffd_live)
                                                try:
                                                    bind_st = os.lstat(handle.leaf, dir_fd=handle.dir_fd)
                                                except OSError as exc:
                                                    raise V11Stage4Error(
                                                        f"file binding at {fpath!r} vanished concurrently: {exc}",
                                                        code="integrity_error",
                                                    ) from exc
                                                if bind_st.st_dev != fst.st_dev or bind_st.st_ino != fst.st_ino:
                                                    raise V11Stage4Error(
                                                        f"file binding at {fpath!r} was replaced concurrently",
                                                        code="integrity_error",
                                                    )
                                                matched_fast_path = True
                                            # Else (H4): ownership changed or write bits withdrawn -> fall through
                                            # to stage authenticated bytes on a fresh private inode under conflict_policy!
                                finally:
                                    os.close(ffd_live)
                            if matched_fast_path:
                                files_applied.append(fpath)
                                continue
                            if cp == "refuse":
                                raise V11Stage4Error(f"existing file differs at {fpath!r}", code="unmanaged_target_conflict")
                            if cp == "backup":
                                bpath = _backup_displaced_entry(state_dir, handle, fpath, now=now_dt)
                                backups_created.append({"source": fpath, "backup": bpath})
                        else:
                            if cp == "refuse":
                                raise V11Stage4Error(f"existing non-regular entry at {fpath!r}", code="unmanaged_target_conflict")
                            if cp == "backup":
                                bpath = _backup_displaced_entry(state_dir, handle, fpath, now=now_dt)
                                backups_created.append({"source": fpath, "backup": bpath})

                    # H2: Stage temp file strictly inside validator-owned 0700 `<state_dir>/work/` on the SAME filesystem!
                    if handle.parent_dev != state_st.st_dev:
                        raise V11Stage4Error(
                            f"destination {fpath!r} is on a different filesystem than state_dir (EXDEV); refusing unsafe staging",
                            code="cross_device_unsupported",
                        )
                    tmp_leaf = f".tendcf-tmp-{os.getpid()}-{secrets.token_hex(12)}"
                    wflags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
                    ffd = os.open(tmp_leaf, wflags, 0o600, dir_fd=work_dfd)
                    try:
                        view = memoryview(payload)
                        off = 0
                        while off < len(view):
                            n = os.write(ffd, view[off:])
                            if n <= 0:
                                raise OSError(errno.EIO, "short write")
                            off += n
                        _apply_ownership_and_mode_on_fd(
                            ffd, target_uid=target_uid, target_gid=target_gid, mode=mode_int, label=fpath
                        )
                        _fsync_fd(ffd)
                    except BaseException:
                        try:
                            os.close(ffd)
                        finally:
                            try:
                                os.unlink(tmp_leaf, dir_fd=work_dfd)
                            except OSError:
                                pass
                        raise
                    os.close(ffd)
                    _fsync_fd(work_dfd)
                    try:
                        if cp in ("refuse", "backup"):
                            # H2: Absence is required under refuse/backup — MUST use atomic no-replace rename!
                            _renameat_noreplace_strict(work_dfd, tmp_leaf, handle.dir_fd, handle.leaf, label=fpath)
                        else:
                            os.replace(tmp_leaf, handle.leaf, src_dir_fd=work_dfd, dst_dir_fd=handle.dir_fd)
                    except BaseException:
                        try:
                            os.unlink(tmp_leaf, dir_fd=work_dfd)
                        except OSError:
                            pass
                        raise
                    _fsync_fd(handle.dir_fd)
                    _fsync_fd(work_dfd)
                    files_applied.append(fpath)
                finally:
                    os.close(handle.dir_fd)

            # 1b. Symlinks & explicit symlink tombstones (G-6: removes symlinks ONLY!)
            for spath, sbody in sorted(symlinks.items()):
                st_val = sbody["state"]
                tomb_scope_s = "privileged"
                if st_val == "present":
                    owner = sbody.get("owner")
                    group = sbody.get("group")
                    assert isinstance(owner, str) and isinstance(group, str)
                    target_uid, target_gid = eff_og(owner, group)
                    entry_allow_priv = allow_privileged
                else:
                    owner, tomb_scope_s, entry_allow_priv = _resolve_tombstone_auth(dom_name, "symlink", spath)
                    # H5: Enforce explicit privileged scope independently of pathname classification!
                    if tomb_scope_s == "privileged" and not allow_privileged:
                        raise V11Stage4Error(
                            f"symlink tombstone {spath!r} requires privileged scope while allow_privileged=False",
                            code="privileged_tombstone_refused",
                        )
                    group = None
                    target_uid = None
                    target_gid = None
                try:
                    handle = open_parent_nofollow_verified(
                        spath,
                        state_dir=state_dir,
                        owner=owner,
                        pw_dir_resolver=eff_pw,
                        extra_state_dirs=all_extra,
                        allow_privileged=entry_allow_priv,
                        create_missing_parents=(create_missing_parents and st_val == "present"),
                        parent_uid=target_uid,
                        parent_gid=target_gid,
                    )
                except V11Stage4Error as exc:
                    # M7: Verified missing parent means absent symlink tombstone is already converged!
                    if st_val == "absent" and exc.code == "missing_parent":
                        continue
                    raise
                try:
                    if st_val == "absent":
                        # H2/H4/H5: Exclusive 0700 claim-verify-unlink for G-6 symlink tombstone!
                        if _claim_verify_and_unlink(
                            handle,
                            expected_kind="symlink",
                            removal_intent="tombstone_symlink",
                            domain=dom_name,
                            state_dir=state_dir,
                            generations_root=generations_root,
                            dest_label=spath,
                            owner=owner,
                            authorized_scope=tomb_scope_s,
                            allow_privileged=entry_allow_priv,
                        ):
                            tombstones_removed.append(spath)
                        continue

                    assert target_uid is not None and target_gid is not None and isinstance(owner, str)
                    tgt = sbody["target"]
                    cp = sbody["conflict_policy"]
                    is_tree_link = "tree" in tgt
                    if is_tree_link:
                        tid = tgt["tree"]
                        relpath = tgt["relpath"]
                        tsha = trees[tid]["sha256"]
                        gen_dir = staged_trees[tsha].rstrip("/")
                        # M2: Confirm external generations_root identity has not diverged before publishing tree symlink!
                        if generations_root is not None and verified_gens_identity is not None:
                            cur_g_st = os.lstat(os.fspath(generations_root))
                            if (cur_g_st.st_dev, cur_g_st.st_ino) != verified_gens_identity[:2]:
                                raise V11Stage4Error(
                                    f"external generations_root {generations_root!r} identity diverged concurrently",
                                    code="generations_root_owner_mismatch",
                                )
                        # M2: Resolve real primary + supplementary gids for `owner` (NEVER assume signed symlink group!)
                        owner_gids = eff_ugids(owner, target_uid)
                        trav_ok, trav_reason = _check_user_can_traverse_path(
                            Path(gen_dir), target_uid=target_uid, target_gids=owner_gids
                        )
                        if not trav_ok:
                            raise V11Stage4Error(
                                f"generation dir {gen_dir!r} is not traversable by {owner} (uid={target_uid}): {trav_reason} "
                                "(configure --generations-root outside 0700 state_dir for cross-user links)",
                                code="generation_not_traversable",
                            )
                        expected_target = f"{gen_dir}/{relpath}"
                    else:
                        tid = ""
                        relpath = ""
                        tsha = ""
                        expected_target = tgt["dev_path"]

                    norm_s = _V11C.darwin_norm_key(spath)
                    try:
                        live_st = os.lstat(handle.leaf, dir_fd=handle.dir_fd)
                    except FileNotFoundError:
                        live_st = None

                    # H3: Under refuse/backup, managed/same-target symlink updates MUST claim+verify the observed old
                    # symlink and publish via no-replace rather than calling overwriting os.replace!
                    claim_update_kind: str | None = None
                    claim_update_old_target: str | None = None
                    if live_st is not None:
                        if stat.S_ISDIR(live_st.st_mode):
                            if cp == "overwrite":
                                raise V11Stage4Error(
                                    f"conflict_policy='overwrite' refuses to replace real directory {spath!r} (M7)",
                                    code="overwrite_refuses_directory",
                                )
                            if cp == "refuse":
                                raise V11Stage4Error(f"real directory exists at symlink {spath!r}", code="unmanaged_target_conflict")
                            bpath = _backup_displaced_entry(state_dir, handle, spath, now=now_dt)
                            backups_created.append({"source": spath, "backup": bpath})
                        elif stat.S_ISLNK(live_st.st_mode):
                            live_target = os.readlink(handle.leaf, dir_fd=handle.dir_fd)
                            if live_target == expected_target:
                                if live_st.st_uid == target_uid and live_st.st_gid == target_gid:
                                    # Fully converged — zero metadata mutation!
                                    symlinks_applied.append(spath)
                                    if is_tree_link:
                                        row = ManagedLinkRow(spath, dom_name, tid, tsha, relpath, expected_target, owner)
                                        new_ledger_rows.append(row)
                                        live_ledger_by_norm[norm_s] = row
                                    continue
                                # H1/H3: Target matches, only ownership differs — stage privately & claim-update under refuse/backup!
                                if cp in ("refuse", "backup"):
                                    claim_update_kind = "symlink"
                                    claim_update_old_target = expected_target
                            else:
                                double_locked = norm_s in prev_by_norm and is_target_inside_generations_root(
                                    live_target, state_dir, generations_root=generations_root
                                )
                                if double_locked:
                                    if cp in ("refuse", "backup"):
                                        claim_update_kind = "managed_gen_symlink"
                                        claim_update_old_target = live_target
                                else:
                                    if cp == "refuse":
                                        raise V11Stage4Error(
                                            f"unmanaged or repointed symlink at {spath!r} (-> {live_target!r})",
                                            code="unmanaged_target_conflict",
                                        )
                                    if cp == "backup":
                                        bpath = _backup_displaced_entry(state_dir, handle, spath, now=now_dt)
                                        backups_created.append({"source": spath, "backup": bpath})
                        else:
                            if cp == "refuse":
                                raise V11Stage4Error(f"existing file at symlink path {spath!r}", code="unmanaged_target_conflict")
                            if cp == "backup":
                                bpath = _backup_displaced_entry(state_dir, handle, spath, now=now_dt)
                                backups_created.append({"source": spath, "backup": bpath})

                    # H2: Require same-fs with validator-owned 0700 work_dfd BEFORE writing WAL or staging!
                    if handle.parent_dev != state_st.st_dev:
                        raise V11Stage4Error(
                            f"symlink destination {spath!r} is on a different filesystem than state_dir (EXDEV); refusing unsafe staging",
                            code="cross_device_unsupported",
                        )

                    # H7: WAL — persist generation-bound link intent into managed-links.tsv BEFORE publishing!
                    planned_row: ManagedLinkRow | None = None
                    if is_tree_link:
                        planned_row = ManagedLinkRow(spath, dom_name, tid, tsha, relpath, expected_target, owner)
                        live_ledger_by_norm[norm_s] = planned_row
                        write_managed_links_ledger(state_dir, list(live_ledger_by_norm.values()))

                    # H1/H2/H3: Create & chown symlink strictly inside private 0700 `<state_dir>/work/`, then publish!
                    tmp_lnk = f".tendcf-lnk-{os.getpid()}-{secrets.token_hex(12)}"
                    os.symlink(expected_target, tmp_lnk, dir_fd=work_dfd)
                    try:
                        _apply_symlink_ownership_at_dfd(
                            work_dfd,
                            tmp_lnk,
                            target_uid=target_uid,
                            target_gid=target_gid,
                            expected_target=expected_target,
                            label=spath,
                        )
                        _fsync_fd(work_dfd)
                        if cp == "overwrite":
                            os.replace(tmp_lnk, handle.leaf, src_dir_fd=work_dfd, dst_dir_fd=handle.dir_fd)
                            _fsync_fd(handle.dir_fd)
                            _fsync_fd(work_dfd)
                        elif claim_update_kind is not None:
                            assert live_st is not None
                            _replace_managed_symlink_via_claim(
                                handle,
                                work_dfd=work_dfd,
                                tmp_lnk=tmp_lnk,
                                live_st=live_st,
                                expected_kind=claim_update_kind,
                                expected_old_target=claim_update_old_target,
                                new_expected_target=expected_target,
                                target_uid=target_uid,
                                target_gid=target_gid,
                                domain=dom_name,
                                state_dir=state_dir,
                                generations_root=generations_root,
                                dest_label=spath,
                                owner=owner,
                                allow_privileged=entry_allow_priv,
                            )
                        else:
                            # H2: Absence is required under refuse/backup — MUST use atomic no-replace rename!
                            _renameat_noreplace_strict(work_dfd, tmp_lnk, handle.dir_fd, handle.leaf, label=spath)
                            _fsync_fd(handle.dir_fd)
                            _fsync_fd(work_dfd)
                    except BaseException:
                        try:
                            os.unlink(tmp_lnk, dir_fd=work_dfd)
                        except OSError:
                            pass
                        raise
                    # H1: Verify final published binding!
                    final_st = os.lstat(handle.leaf, dir_fd=handle.dir_fd)
                    if (
                        not stat.S_ISLNK(final_st.st_mode)
                        or final_st.st_uid != target_uid
                        or final_st.st_gid != target_gid
                        or os.readlink(handle.leaf, dir_fd=handle.dir_fd) != expected_target
                    ):
                        raise V11Stage4Error(
                            f"post-publish symlink verification failed for {spath!r}",
                            code="integrity_error",
                        )
                    symlinks_applied.append(spath)
                    if planned_row is not None:
                        new_ledger_rows.append(planned_row)
                finally:
                    os.close(handle.dir_fd)
    finally:
        if work_dfd is not None:
            os.close(work_dfd)
        os.close(state_dfd)

    # Ensure union ledger is durable before sweep.
    new_by_norm = {_V11C.darwin_norm_key(r.dest_path): r for r in new_ledger_rows}
    declared_dest_norm = _extract_declared_dest_norm_keys(goal_doc)
    union_rows = list(new_ledger_rows) + [r for nk, r in prev_by_norm.items() if nk not in new_by_norm]
    write_managed_links_ledger(state_dir, union_rows)

    # Phase 2: SWEEP dropped generation-bound symlinks (`prev \ declared`, double-locked & TOCTOU-safe, H2/M3)!
    retained_unresolved_rows: list[ManagedLinkRow] = []
    unresolved_tree_shas: set[str] = set()
    for nk, old_row in sorted(prev_by_norm.items()):
        if nk in new_by_norm or nk in declared_dest_norm:
            continue
        try:
            handle = open_parent_nofollow_verified(
                old_row.dest_path,
                state_dir=state_dir,
                owner=(old_row.owner or None),
                pw_dir_resolver=eff_pw,
                extra_state_dirs=all_extra,
                allow_privileged=allow_privileged,
                create_missing_parents=False,
            )
        except V11Stage4Error as exc:
            # M3: ONLY `missing_parent` proves absence! Any other failure retains the row & its target generation!
            if exc.code == "missing_parent":
                continue
            retained_unresolved_rows.append(old_row)
            unresolved_tree_shas.add(old_row.tree_sha256)
            unresolved_sweep.append({"path": old_row.dest_path, "code": exc.code, "detail": exc.detail})
            continue
        try:
            try:
                removed = _claim_verify_and_unlink(
                    handle,
                    expected_kind="managed_gen_symlink",
                    removal_intent="sweep_managed_symlink",
                    domain=old_row.domain,
                    state_dir=state_dir,
                    generations_root=generations_root,
                    dest_label=old_row.dest_path,
                    owner=(old_row.owner or None),
                    authorized_scope="privileged" if allow_privileged else "ordinary",
                    allow_privileged=allow_privileged,
                )
                if removed:
                    swept_links.append(old_row.dest_path)
            except V11Stage4Error as exc:
                if exc.code in ("symlink_repointed", "tombstone_refuses_non_symlink"):
                    # Operator repointed or replaced with non-symlink: proven no longer pointing into generations -> SKIP!
                    skipped_repointed.append(old_row.dest_path)
                else:
                    retained_unresolved_rows.append(old_row)
                    unresolved_tree_shas.add(old_row.tree_sha256)
                    unresolved_sweep.append({"path": old_row.dest_path, "code": exc.code, "detail": exc.detail})
        finally:
            os.close(handle.dir_fd)

    # Phase 3: Commit active + retained-unresolved ledger rows & GC unreferenced generations/blobs (H8/M1/M2/M3)!
    final_ledger_rows = list(new_ledger_rows) + retained_unresolved_rows
    write_managed_links_ledger(state_dir, final_ledger_rows)
    if skip_gc:
        gc_result: dict[str, Any] = {
            "skipped": True,
            "reason": skip_gc_reason or "uncertain_retained_generations",
            "removed_generations": [],
            "removed_blobs": [],
        }
    else:
        keep_blobs, keep_trees = _collect_goal_v11_refs(goal_doc)
        gc_res = gc_v11_content_store(
            state_dir,
            keep_blob_shas=set(keep_blobs.keys()) | set(gc_keep_hashes),
            keep_tree_shas=set(keep_trees.keys()) | set(gc_keep_hashes) | unresolved_tree_shas,
            generations_root=generations_root,
            expected_gens_identity=verified_gens_identity,
            sweep_quarantine=sweep_quarantine,
        )
        gc_result = {"skipped": False, **gc_res}

    return {
        "files_applied": files_applied,
        "symlinks_applied": symlinks_applied,
        "tombstones_removed": tombstones_removed,
        "recovered_claims": recovered_claims,
        "swept_links": swept_links,
        "skipped_repointed": skipped_repointed,
        "unresolved_sweep": unresolved_sweep,
        "sweep_complete": not bool(unresolved_sweep),
        "gc_complete": (not bool(skip_gc)) and bool(gc_result.get("gc_complete", True)),
        "backups_created": backups_created,
        "gc": gc_result,
    }


def gc_v11_content_store(
    state_dir: Path,
    *,
    keep_blob_shas: Collection[str],
    keep_tree_shas: Collection[str],
    generations_root: Path | None = None,
    expected_gens_identity: tuple[int, int, int | None] | None = None,
    sweep_quarantine: bool = True,
) -> dict[str, Any]:
    """Mount-aware, descriptor-only GC of unreferenced generations, trees, blobs, and quarantine files (H3/H5/H8/M2/L3)."""
    keep_blob_hex = {s.split(":", 1)[1] if ":" in s else s for s in keep_blob_shas}
    keep_tree_hex = {s.split(":", 1)[1] if ":" in s else s for s in keep_tree_shas}
    removed_gens: list[str] = []
    removed_blobs: list[str] = []
    removed_quarantine: list[str] = []
    preserved_quarantine_claims: list[str] = []
    gc_errors: list[dict[str, str]] = []
    quarantine_gc_errors: list[dict[str, str]] = []

    state_dfd, state_st, state_mnt = _open_trusted_root_dfd(state_dir, label="state_dir")

    def _gc_generations_at_dfd(g_dfd: int, *, expected_dev: int, expected_mnt_id: int | None) -> None:
        try:
            g_names = sorted(os.listdir(g_dfd))
        except OSError as exc:
            gc_errors.append({"path": "generations", "error": str(exc)})
            return
        # Astra R10 M1 + R11 M1: Flush the verified parent directory ONCE before deleting any previously staged
        # `.gc-sha256-*` entries so staged trees are never deleted before their rename-aside is durable!
        staged_names = [name for name in g_names if _GEN_GC_STAGING_RE.fullmatch(name) is not None]
        if staged_names:
            try:
                _fsync_fd(g_dfd)
                staged_sync_ok = True
            except OSError as exc:
                gc_errors.append({"path": "generations", "error": f"dir fsync failed before staged cleanup: {exc}"})
                staged_sync_ok = False
            if staged_sync_ok:
                for name in staged_names:
                    if _rmtree_at_dfd_readonly(g_dfd, name, expected_dev=expected_dev, expected_mnt_id=expected_mnt_id):
                        removed_gens.append(name)
                    else:
                        gc_errors.append({"path": f"generations/{name}", "error": "rmtree incomplete"})
        # Atomically rename unreferenced canonical `sha256-<digest>` dirs aside BEFORE chmod/delete so a mid-GC
        # failure NEVER leaves a damaged 0700 tree at the canonical digest path blocking future re-promotion!
        for name in g_names:
            m = GEN_DIR_BASENAME_RE.match(name)
            if not (m and m.group(1) not in keep_tree_hex):
                continue
            gc_stage_name = f".gc-{name}-{os.getpid()}-{secrets.token_hex(6)}"
            ok_mv, mv_err = _renameat_noreplace(g_dfd, name, g_dfd, gc_stage_name)
            if not ok_mv:
                gc_errors.append({"path": f"generations/{name}", "error": f"rename aside failed: {os.strerror(mv_err)}"})
                continue
            try:
                _fsync_fd(g_dfd)
            except OSError as exc:
                # Astra R11 M1: Leave staged tree completely untouched at 0555 when the post-rename barrier fails!
                gc_errors.append({"path": f"generations/{gc_stage_name}", "error": f"dir fsync failed: {exc}"})
                continue
            if _rmtree_at_dfd_readonly(g_dfd, gc_stage_name, expected_dev=expected_dev, expected_mnt_id=expected_mnt_id):
                removed_gens.append(name)
            else:
                gc_errors.append({"path": f"generations/{gc_stage_name}", "error": "rmtree incomplete"})

    def _open_optional_gc_subdir(
        parent_dfd: int,
        sub_name: str,
        *,
        mode: int,
        label: str,
        also_quarantine: bool = False,
    ) -> int:
        try:
            os.lstat(sub_name, dir_fd=parent_dfd)
        except FileNotFoundError:
            return -1
        except OSError as exc:
            err_rec = {"path": label, "error": str(exc)}
            gc_errors.append(err_rec)
            if also_quarantine:
                quarantine_gc_errors.append(err_rec)
            return -1
        try:
            sub_dfd, _sst = _open_or_create_subdir_at_dfd(
                parent_dfd,
                sub_name,
                mode=mode,
                expected_dev=state_st.st_dev,
                expected_mnt_id=state_mnt,
                label=label,
                create=False,
            )
            return sub_dfd
        except (V11Stage4Error, OSError) as exc:
            err_rec = {"path": label, "error": str(exc)}
            gc_errors.append(err_rec)
            if also_quarantine:
                quarantine_gc_errors.append(err_rec)
            return -1

    try:
        # 1. Generations GC (H3/M2/M5: ALWAYS take external branch when configured & fail closed if missing/invalid!)
        if generations_root is not None:
            g_dfd, g_st, g_mnt = _open_trusted_root_dfd(generations_root, label="generations_root")
            try:
                if expected_gens_identity is not None and (g_st.st_dev, g_st.st_ino, g_mnt) != expected_gens_identity:
                    raise V11Stage4Error(
                        f"external generations_root {generations_root!r} identity changed before GC",
                        code="generations_root_owner_mismatch",
                    )
                verify_external_generations_root_owner(g_dfd, state_dir, state_st, generations_root=generations_root)
                _gc_generations_at_dfd(g_dfd, expected_dev=g_st.st_dev, expected_mnt_id=g_mnt)
            finally:
                os.close(g_dfd)
        else:
            g_dfd = _open_optional_gc_subdir(state_dfd, "generations", mode=0o755, label="generations")
            if g_dfd >= 0:
                try:
                    _gc_generations_at_dfd(g_dfd, expected_dev=state_st.st_dev, expected_mnt_id=state_mnt)
                finally:
                    os.close(g_dfd)

        # 2. Retained tree tars GC (Astra R7 L3 + R8 M4: exact canonical names & honest open/listdir error reporting!)
        t_dfd = _open_optional_gc_subdir(state_dfd, "trees", mode=0o700, label="trees")
        if t_dfd >= 0:
            try:
                try:
                    t_names = sorted(os.listdir(t_dfd))
                except OSError as exc:
                    gc_errors.append({"path": "trees", "error": str(exc)})
                    t_names = []
                for name in t_names:
                    m = TREE_TAR_BASENAME_RE.match(name)
                    if m and m.group(1) not in keep_tree_hex:
                        try:
                            os.unlink(name, dir_fd=t_dfd)
                        except OSError as exc:
                            gc_errors.append({"path": f"trees/{name}", "error": str(exc)})
            finally:
                os.close(t_dfd)

        # 3. Blobs GC
        b_dfd = _open_optional_gc_subdir(state_dfd, "blobs", mode=0o700, label="blobs")
        if b_dfd >= 0:
            try:
                try:
                    b_names = sorted(os.listdir(b_dfd))
                except OSError as exc:
                    gc_errors.append({"path": "blobs", "error": str(exc)})
                    b_names = []
                for name in b_names:
                    m = BLOB_BASENAME_RE.match(name)
                    if m and m.group(1) not in keep_blob_hex:
                        try:
                            os.unlink(name, dir_fd=b_dfd)
                            removed_blobs.append(name)
                        except OSError as exc:
                            gc_errors.append({"path": f"blobs/{name}", "error": str(exc)})
            finally:
                os.close(b_dfd)
        # 4. Quarantine GC (Fable R6 L3 + Astra R7 L3 + R8 M4: exact canonical names & honest open/listdir/unlink errors!)
        if sweep_quarantine:
            q_dfd = _open_optional_gc_subdir(
                state_dfd, "quarantine", mode=0o700, label="quarantine", also_quarantine=True
            )
            if q_dfd >= 0:
                try:
                    for sub, pat in (("blobs", BLOB_BASENAME_RE), ("trees", TREE_TAR_BASENAME_RE)):
                        s_dfd = _open_optional_gc_subdir(
                            q_dfd, sub, mode=0o700, label=f"quarantine/{sub}", also_quarantine=True
                        )
                        if s_dfd >= 0:
                            try:
                                try:
                                    s_names = sorted(os.listdir(s_dfd))
                                except OSError as exc:
                                    err_rec = {"path": f"quarantine/{sub}", "error": str(exc)}
                                    quarantine_gc_errors.append(err_rec)
                                    gc_errors.append(err_rec)
                                    s_names = []
                                for name in s_names:
                                    # Astra R10 L1: Recognize & preserve legacy R9 `.qclaim-*` files, exposing their
                                    # exact path in `preserved_quarantine_claims` for operator recovery!
                                    if _LEGACY_QCLAIM_NAME_RE.fullmatch(name) is not None:
                                        preserved_quarantine_claims.append(f"quarantine/{sub}/{name}")
                                        continue
                                    if pat.match(name) is None:
                                        continue
                                    try:
                                        os.unlink(name, dir_fd=s_dfd)
                                        removed_quarantine.append(f"{sub}/{name}")
                                    except OSError as exc:
                                        err_rec = {"path": f"quarantine/{sub}/{name}", "error": str(exc)}
                                        quarantine_gc_errors.append(err_rec)
                                        gc_errors.append(err_rec)
                            finally:
                                os.close(s_dfd)
                finally:
                    os.close(q_dfd)
    finally:
        os.close(state_dfd)

    return {
        "removed_generations": removed_gens,
        "removed_blobs": removed_blobs,
        "removed_quarantine": removed_quarantine,
        "preserved_quarantine_claims": preserved_quarantine_claims,
        "gc_errors": gc_errors,
        "quarantine_gc_errors": quarantine_gc_errors,
        "gc_complete": not bool(gc_errors),
    }


# ---------------------------------------------------------------------------
# 7. Read-Only `doctor` (Zero Mutation, Exit 0 / 1)
# ---------------------------------------------------------------------------

# Five-value display halt enum (`map §12` item 6; master plan Phase 1 `U1`). Ordered LEAST to MOST severe:
# the highest-precedence class present among all findings wins (`integrity` > `needs-release` > `needs-owner`
# > `needs-reconverge` > `self-clearing`). The enum is display-only: it never gates, repairs or clears anything.
DOCTOR_HALT_STATUSES: tuple[str, ...] = (
    "self-clearing",
    "needs-reconverge",
    "needs-owner",
    "needs-release",
    "integrity",
)
_DOCTOR_HALT_RANK: dict[str, int] = {name: rank for rank, name in enumerate(DOCTOR_HALT_STATUSES)}

# `self-clearing`: transient; the next `doctor` run re-checks with no action (state lock held by a live apply/run).
_DOCTOR_SELF_CLEARING_CODES: frozenset[str] = frozenset({"state_busy"})
# `needs-reconverge`: live filesystem drift or an interrupted staging slot on an INTACT committed generation;
# re-running `apply-user` (re-convergence from the verified generation) resolves it.
_DOCTOR_RECONVERGE_CODES: frozenset[str] = frozenset(
    {
        "missing_entry",
        "content_mismatch",
        "mode_mismatch",
        "ownership_mismatch",
        "type_mismatch",
        "hardlinked_entry",
        "target_mismatch",
        "tombstone_present",
        "extra_managed_link",
        "orphaned_managed_link",
        "missing_parent",
        "interrupted_claim_slot",
        "interrupted_parent_stage",
    }
)
# `needs-owner`: an owner decision is required (unapproved or pending consent); nothing on disk is inconsistent.
_DOCTOR_OWNER_CODES: frozenset[str] = frozenset(
    {
        "consent_required",
        "approval_required",
        "pending_owner_consent",
        "pending_release_needs_owner",
        # N6/E10 (#204): a `require_complete_display` device whose active generation carries no display evidence (accepted
        # before the pin) needs the owner to cut and accept a new release; a tampered/unbound digest is `integrity_error`.
        "display_incomplete",
    }
)
# `needs-release`: the verified TUF metadata on the device is expired; only a fresh signed release resolves it.
_DOCTOR_RELEASE_CODES: frozenset[str] = frozenset({"tuf_expired", "metadata_expired"})
# `integrity`: trust-root, rollback-anchor, approval-store, witness, parity, tombstone-context, generation,
# ledger, quarantine, I/O, permission, symlink-escape and standing-grant-policy failures. This explicit list is
# documentation plus an exhaustiveness anchor for tests; any code NOT listed anywhere ALSO maps to `integrity`.
_DOCTOR_INTEGRITY_CODES: frozenset[str] = frozenset(
    {
        "aliased_privileged_path",
        "backup_failed",
        "blob_digest_mismatch",
        "blob_read_error",
        "blob_size_mismatch",
        "briefing_content_unavailable",
        "claim_identity_conflict",
        "cross_device_unsupported",
        "f_getpath_failed",
        "generation_not_traversable",
        "generation_tampered",
        "generations_root_owner_mismatch",
        "identity_mismatch",
        "integrity_error",
        "invalid_file_mode",
        "invalid_path",
        "invalid_tree_sha256",
        "io_error",
        "ledger_corrupt",
        "legacy_quarantine_claim",
        "missing_generation_target",
        "missing_sibling",
        "missing_tree_relpath",
        "noreplace_unsupported",
        "overwrite_refuses_directory",
        "ownership_apply_failed",
        "parent_symlink_escape",
        "pending_actuation_unreconciled",
        "pending_claim_recovery_required",
        # E1/E9 (U2a): the active generation is outside the device-pinned pilot allowlist, or the signed release changed the
        # `device-trust` domain. An owner could still ACCEPT such a change under per-change consent, so an owner decision
        # alone cannot be presented as the resolution: it is an integrity halt (the pin and the on-device generation
        # disagree) that only a re-scoped pin or a fresh in-scope signed release plus owner acceptance can clear.
        "pilot_allowlist_violation",
        "privileged_tombstone_refused",
        "rollback_anchor_same_domain",
        "rollback_anchor_unavailable",
        "simulated_anchor_disallowed",
        "size_cap_exceeded",
        "standing_grant_present",
        "symlink_repointed",
        "tar_unsafe",
        "tombstone_context_incomplete",
        "tombstone_context_mismatch",
        "tombstone_refuses_non_file",
        "tombstone_refuses_non_symlink",
        "tree_digest_mismatch",
        "tree_file_count_mismatch",
        "tree_metadata_conflict",
        "tree_read_error",
        "tree_size_mismatch",
        "tuf_v11_target_error",
        "unknown_artifact_tree",
        "unknown_owner_or_group",
        "unmanaged_target_conflict",
        "unsafe_parent_mode",
        "validator_state_protected",
    }
)


def classify_doctor_finding_code(code: Any) -> str:
    """Map ONE finding `code` to a display halt class; anything unknown, empty, non-string or `INCONCLUSIVE` is `integrity`."""
    if not isinstance(code, str) or not code:
        return "integrity"
    if code in _DOCTOR_SELF_CLEARING_CODES:
        return "self-clearing"
    if code in _DOCTOR_RECONVERGE_CODES:
        return "needs-reconverge"
    if code in _DOCTOR_OWNER_CODES:
        return "needs-owner"
    if code in _DOCTOR_RELEASE_CODES:
        return "needs-release"
    return "integrity"


def classify_doctor_halt_status(status: str, findings: Sequence[Mapping[str, Any]]) -> str | None:
    """Return the single display halt class for a `doctor` report (`None` ONLY for a clean `ok` report).

    Fail closed: an unknown status, a non-`list` findings value, an `ok` status that carries findings, a non-`ok` status
    with no findings, a non-mapping finding, or a finding with
    a missing, non-string, unmapped or `INCONCLUSIVE` code is `integrity`; it is never `None` and never a passing
    value. With several findings the most severe class wins (`integrity` > `needs-release` > `needs-owner` >
    `needs-reconverge` > `self-clearing`).
    """
    if status not in ("ok", "findings", "busy"):
        return "integrity"
    # Strictly a `list` (a tuple, string, mapping or `None` is a malformed stage result, not "no findings").
    if not isinstance(findings, list):
        return "integrity"
    items = list(findings)
    if not items:
        return None if status == "ok" else "integrity"
    if status == "ok":
        # Contradictory report: `ok` can never carry findings; do not let a mild finding class mask the inconsistency.
        return "integrity"
    worst = "self-clearing"
    for item in items:
        cls = classify_doctor_finding_code(item.get("code") if isinstance(item, Mapping) else None)
        if _DOCTOR_HALT_RANK[cls] > _DOCTOR_HALT_RANK[worst]:
            worst = cls
    return worst


def run_v11_doctor(
    state_dir: Path,
    *,
    goal_doc: Mapping[str, Any],
    generations_root: Path | None = None,
    pw_dir_resolver: Callable[[str], str | None] | None = None,
    owner_group_resolver: Callable[[str, str], tuple[int, int]] | None = None,
    user_gids_resolver: Callable[[str, int], Collection[int]] | None = None,
    tombstone_context: Mapping[str, Any] | None = None,
    extra_state_dirs: Collection[str] = (),
) -> dict[str, Any]:
    """Strictly read-only audit of live disk state vs active v11 goal, `managed-links.tsv`, and `link-writer` claims.

    NEVER mutates disk, NEVER modifies `managed-links.tsv`, NEVER invokes secrets.
    Returns `{"status": "ok" | "findings", "halt_status": None | <5-value display halt enum>, "findings": [...]}`
    (caller maps to exit 0 / 1; `halt_status` is `None` only when `status == "ok"`).
    """
    findings: list[dict[str, str]] = []
    eff_pw = pw_dir_resolver if pw_dir_resolver is not None else default_pw_dir_resolver
    eff_og = owner_group_resolver if owner_group_resolver is not None else default_owner_group_resolver
    eff_ugids = user_gids_resolver if user_gids_resolver is not None else default_user_gids_resolver
    eff_gens_root = generations_root if generations_root is not None else (state_dir / "generations")
    tombstone_entries_map = tombstone_context.get("entries") if isinstance(tombstone_context, Mapping) else {}
    if not isinstance(tombstone_entries_map, Mapping):
        tombstone_entries_map = {}

    if generations_root is not None:
        try:
            s_dfd, s_st, _s_mnt = _open_trusted_root_dfd(state_dir, label="state_dir")
            try:
                g_dfd, _g_st, _g_mnt = _open_trusted_root_dfd(generations_root, label="generations_root")
                try:
                    verify_external_generations_root_owner(g_dfd, state_dir, s_st, generations_root=generations_root)
                finally:
                    os.close(g_dfd)
            finally:
                os.close(s_dfd)
        except V11Stage4Error as exc:
            findings.append(
                {
                    "code": exc.code,
                    "domain": "device-trust",
                    "path": os.fspath(generations_root),
                    "detail": exc.detail,
                }
            )
    all_extra = tuple(
        dict.fromkeys(
            [
                *extra_state_dirs,
                *([os.fspath(generations_root), os.path.realpath(os.fspath(generations_root))] if generations_root is not None else []),
            ]
        )
    )
    ledger_rows = read_managed_links_ledger(state_dir)

    domains = goal_doc.get("domains") or {}
    declared_norm_paths: set[str] = set()
    declared_present_tree_links: set[str] = set()
    all_link_writers: list[str] = []
    comprehensive_watched_dirs: dict[str, str] = {}

    for dom_name in sorted(domains.keys()):
        if dom_name == "device-trust":
            continue
        dom = domains[dom_name]
        if not isinstance(dom, Mapping):
            continue
        cov = dom.get("coverage")
        entries = dom.get("entries")
        if not isinstance(entries, Mapping):
            continue
        for lw_key in sorted((entries.get("link-writer") or {}).keys()):
            all_link_writers.append(lw_key)

        trees = entries.get("artifact-tree") or {}
        files = entries.get("file") or {}
        symlinks = entries.get("symlink") or {}

        for fpath, fbody in sorted(files.items()):
            declared_norm_paths.add(_V11C.darwin_norm_key(fpath))
            if cov == "comprehensive":
                pdir = fpath.rsplit("/", 1)[0] or "/"
                comprehensive_watched_dirs.setdefault(_V11C.darwin_norm_key(pdir), pdir)
            try:
                f_owner = fbody.get("owner") if fbody.get("state") == "present" else None
                if fbody.get("state") == "absent":
                    d_m = tombstone_entries_map.get(dom_name)
                    k_m = d_m.get("file") if isinstance(d_m, Mapping) else None
                    ti = k_m.get(fpath) if isinstance(k_m, Mapping) else None
                    if isinstance(ti, Mapping) and isinstance(ti.get("previous_owner"), str) and ti["previous_owner"]:
                        f_owner = ti["previous_owner"]
                handle = open_parent_nofollow_verified(
                    fpath,
                    state_dir=state_dir,
                    owner=f_owner,
                    pw_dir_resolver=eff_pw,
                    extra_state_dirs=all_extra,
                    allow_privileged=True,
                    create_missing_parents=False,
                )
            except V11Stage4Error as exc:
                if fbody.get("state") == "absent" and exc.code == "missing_parent":
                    continue
                findings.append({"code": exc.code, "domain": dom_name, "path": fpath, "detail": exc.detail})
                continue
            try:
                try:
                    st = os.lstat(handle.leaf, dir_fd=handle.dir_fd)
                except FileNotFoundError:
                    if fbody.get("state") == "present":
                        findings.append({"code": "missing_entry", "domain": dom_name, "path": fpath, "detail": "declared file is absent"})
                    continue
                except OSError as exc:
                    findings.append({"code": "io_error", "domain": dom_name, "path": fpath, "detail": str(exc)})
                    continue
                if fbody.get("state") == "absent":
                    findings.append({"code": "tombstone_present", "domain": dom_name, "path": fpath, "detail": "absent file tombstone still exists on disk"})
                    continue
                if not stat.S_ISREG(st.st_mode):
                    findings.append({"code": "type_mismatch", "domain": dom_name, "path": fpath, "detail": "expected regular file"})
                    continue
                if st.st_nlink != 1:
                    findings.append({"code": "hardlinked_entry", "domain": dom_name, "path": fpath, "detail": f"regular file has st_nlink={st.st_nlink} != 1"})
                # H2: Verify numeric uid/gid!
                try:
                    exp_uid, exp_gid = eff_og(fbody["owner"], fbody["group"])
                    if st.st_uid != exp_uid or st.st_gid != exp_gid:
                        findings.append(
                            {
                                "code": "ownership_mismatch",
                                "domain": dom_name,
                                "path": fpath,
                                "detail": f"live owner {st.st_uid}:{st.st_gid} != expected {exp_uid}:{exp_gid} ({fbody['owner']}:{fbody['group']})",
                            }
                        )
                except V11Stage4Error as exc:
                    findings.append({"code": exc.code, "domain": dom_name, "path": fpath, "detail": exc.detail})
                exp_mode = int(fbody["mode"], 8)
                if (st.st_mode & 0o7777) != exp_mode:
                    findings.append(
                        {
                            "code": "mode_mismatch",
                            "domain": dom_name,
                            "path": fpath,
                            "detail": f"live mode {oct(st.st_mode & 0o7777)} != expected {fbody['mode']}",
                        }
                    )
                exp_sha = fbody["content"]["blob"]["sha256"].split(":", 1)[1]
                try:
                    live_raw = _read_regular_file_at_dfd(
                        handle.dir_fd, handle.leaf, max_bytes=_V11C.MAX_FILE_BLOB_BYTES, label=fpath
                    )
                except V11Stage4Error as exc:
                    findings.append({"code": exc.code, "domain": dom_name, "path": fpath, "detail": exc.detail})
                    continue
                except OSError as exc:
                    findings.append({"code": "io_error", "domain": dom_name, "path": fpath, "detail": str(exc)})
                    continue
                if not hmac.compare_digest(hashlib.sha256(live_raw).hexdigest(), exp_sha):
                    findings.append({"code": "content_mismatch", "domain": dom_name, "path": fpath, "detail": "live file SHA-256 differs"})
            finally:
                os.close(handle.dir_fd)

        for spath, sbody in sorted(symlinks.items()):
            norm_s = _V11C.darwin_norm_key(spath)
            declared_norm_paths.add(norm_s)
            if cov == "comprehensive":
                pdir = spath.rsplit("/", 1)[0] or "/"
                comprehensive_watched_dirs.setdefault(_V11C.darwin_norm_key(pdir), pdir)
            if sbody.get("state") == "present" and "tree" in (sbody.get("target") or {}):
                declared_present_tree_links.add(norm_s)
            try:
                s_owner = sbody.get("owner") if sbody.get("state") == "present" else None
                if sbody.get("state") == "absent":
                    d_m = tombstone_entries_map.get(dom_name)
                    k_m = d_m.get("symlink") if isinstance(d_m, Mapping) else None
                    ti = k_m.get(spath) if isinstance(k_m, Mapping) else None
                    if isinstance(ti, Mapping) and isinstance(ti.get("previous_owner"), str) and ti["previous_owner"]:
                        s_owner = ti["previous_owner"]
                handle = open_parent_nofollow_verified(
                    spath,
                    state_dir=state_dir,
                    owner=s_owner,
                    pw_dir_resolver=eff_pw,
                    extra_state_dirs=all_extra,
                    allow_privileged=True,
                    create_missing_parents=False,
                )
            except V11Stage4Error as exc:
                if sbody.get("state") == "absent" and exc.code == "missing_parent":
                    continue
                findings.append({"code": exc.code, "domain": dom_name, "path": spath, "detail": exc.detail})
                continue
            try:
                try:
                    st = os.lstat(handle.leaf, dir_fd=handle.dir_fd)
                except FileNotFoundError:
                    if sbody.get("state") == "present":
                        findings.append({"code": "missing_entry", "domain": dom_name, "path": spath, "detail": "declared symlink is absent"})
                    continue
                except OSError as exc:
                    findings.append({"code": "io_error", "domain": dom_name, "path": spath, "detail": str(exc)})
                    continue
                if sbody.get("state") == "absent":
                    detail = (
                        "absent symlink tombstone still exists"
                        if stat.S_ISLNK(st.st_mode)
                        else "non-symlink entry blocks absent symlink tombstone"
                    )
                    findings.append({"code": "tombstone_present", "domain": dom_name, "path": spath, "detail": detail})
                    continue
                if not stat.S_ISLNK(st.st_mode):
                    findings.append({"code": "type_mismatch", "domain": dom_name, "path": spath, "detail": "expected symlink"})
                    continue
                # H2: Verify numeric symlink uid/gid!
                exp_uid_s: int | None = None
                exp_gid_s: int | None = None
                try:
                    exp_uid_s, exp_gid_s = eff_og(sbody["owner"], sbody["group"])
                    if st.st_uid != exp_uid_s or st.st_gid != exp_gid_s:
                        findings.append(
                            {
                                "code": "ownership_mismatch",
                                "domain": dom_name,
                                "path": spath,
                                "detail": f"live symlink owner {st.st_uid}:{st.st_gid} != expected {exp_uid_s}:{exp_gid_s}",
                            }
                        )
                except V11Stage4Error as exc:
                    findings.append({"code": exc.code, "domain": dom_name, "path": spath, "detail": exc.detail})
                try:
                    live_target = os.readlink(handle.leaf, dir_fd=handle.dir_fd)
                except OSError as exc:
                    findings.append({"code": "io_error", "domain": dom_name, "path": spath, "detail": str(exc)})
                    continue
                tgt = sbody["target"]
                if "tree" in tgt:
                    tsha = trees[tgt["tree"]]["sha256"].split(":", 1)[1]
                    exp_gen = eff_gens_root / f"sha256-{tsha}"
                    exp_t = f"{os.fspath(exp_gen)}/{tgt['relpath']}"
                    exp_t_real = f"{os.fspath(eff_gens_root.resolve() / f'sha256-{tsha}')}/{tgt['relpath']}"
                    if live_target not in (exp_t, exp_t_real):
                        findings.append(
                            {
                                "code": "target_mismatch",
                                "domain": dom_name,
                                "path": spath,
                                "detail": f"live target {live_target!r} != expected {exp_t!r}",
                            }
                        )
                    else:
                        # Fable R6 L5: Verify extracted generation target <generation>/<relpath> actually exists!
                        if not os.path.lexists(exp_t):
                            findings.append(
                                {
                                    "code": "missing_generation_target",
                                    "domain": dom_name,
                                    "path": spath,
                                    "detail": f"extracted generation target {exp_t!r} does not exist",
                                }
                            )
                        if exp_uid_s is not None and exp_gid_s is not None:
                            try:
                                owner_gids_s = eff_ugids(sbody["owner"], exp_uid_s)
                                trav_ok, trav_reason = _check_user_can_traverse_path(
                                    exp_gen, target_uid=exp_uid_s, target_gids=owner_gids_s
                                )
                            except V11Stage4Error as exc:
                                trav_ok, trav_reason = False, exc.detail
                            if not trav_ok:
                                findings.append(
                                    {
                                        "code": "generation_not_traversable",
                                        "domain": dom_name,
                                        "path": spath,
                                        "detail": trav_reason,
                                    }
                                )
                else:
                    if live_target != tgt["dev_path"]:
                        findings.append(
                            {
                                "code": "target_mismatch",
                                "domain": dom_name,
                                "path": spath,
                                "detail": f"live target {live_target!r} != dev_path {tgt['dev_path']!r}",
                            }
                        )
            finally:
                os.close(handle.dir_fd)

    # Check orphaned ledger rows (still pointing into generations/ but dropped from goal)
    for row in ledger_rows:
        norm_r = _V11C.darwin_norm_key(row.dest_path)
        if norm_r in declared_present_tree_links:
            continue
        try:
            handle = open_parent_nofollow_verified(
                row.dest_path,
                state_dir=state_dir,
                owner=(row.owner or None),
                pw_dir_resolver=eff_pw,
                extra_state_dirs=all_extra,
                allow_privileged=True,
                create_missing_parents=False,
            )
        except V11Stage4Error as exc:
            if exc.code == "missing_parent":
                continue
            findings.append({"code": exc.code, "domain": row.domain, "path": row.dest_path, "detail": exc.detail})
            continue
        try:
            try:
                st = os.lstat(handle.leaf, dir_fd=handle.dir_fd)
            except FileNotFoundError:
                continue
            except OSError as exc:
                findings.append({"code": "io_error", "domain": row.domain, "path": row.dest_path, "detail": str(exc)})
                continue
            if stat.S_ISLNK(st.st_mode):
                try:
                    live_t = os.readlink(handle.leaf, dir_fd=handle.dir_fd)
                except OSError as exc:
                    findings.append({"code": "io_error", "domain": row.domain, "path": row.dest_path, "detail": str(exc)})
                    continue
                if is_target_inside_generations_root(live_t, state_dir, generations_root=generations_root):
                    findings.append(
                        {
                            "code": "orphaned_managed_link",
                            "domain": row.domain,
                            "path": row.dest_path,
                            "detail": f"ledgered symlink still points into generations ({live_t!r}) but is not declared present",
                        }
                    )
        finally:
            os.close(handle.dir_fd)

    # Fable R6 L5 + Fable R7 N2: Report interrupted claim slots under <state_dir>/claims/ as failing findings,
    # and surface displaced backups under <state_dir>/backups/ in a non-failing `backups` field (while still
    # failing on unsafe directory permissions/owner/mount/IO errors on either directory!).
    backups_info: list[dict[str, str]] = []
    try:
        st_dfd_doc, st_st_doc, st_mnt_doc = _open_trusted_root_dfd(state_dir, label="state_dir")
    except V11Stage4Error as exc:
        findings.append({"code": exc.code, "domain": "device-trust", "path": os.fspath(state_dir), "detail": exc.detail})
        st_dfd_doc = -1
    if st_dfd_doc >= 0:
        try:
            for sub_name, failing_code, failing_desc in (
                ("claims", "interrupted_claim_slot", "interrupted claim slot awaiting recovery"),
                (_PARENT_STAGE_DIRNAME, "interrupted_parent_stage", "interrupted parent staging dir awaiting recovery"),
                ("backups", None, ""),
            ):
                try:
                    os.lstat(sub_name, dir_fd=st_dfd_doc)
                except FileNotFoundError:
                    continue
                except OSError as exc:
                    findings.append(
                        {
                            "code": "io_error",
                            "domain": "device-trust",
                            "path": os.fspath(state_dir / sub_name),
                            "detail": str(exc),
                        }
                    )
                    continue
                try:
                    sub_dfd, _sst = _open_or_create_subdir_at_dfd(
                        st_dfd_doc,
                        sub_name,
                        mode=0o700,
                        expected_dev=st_st_doc.st_dev,
                        expected_mnt_id=st_mnt_doc,
                        label=sub_name,
                        create=False,
                    )
                except V11Stage4Error as exc:
                    findings.append(
                        {
                            "code": exc.code,
                            "domain": "device-trust",
                            "path": os.fspath(state_dir / sub_name),
                            "detail": exc.detail,
                        }
                    )
                    continue
                try:
                    for entry_name in sorted(os.listdir(sub_dfd)):
                        epath = os.fspath(state_dir / sub_name / entry_name)
                        if failing_code is not None:
                            if (
                                sub_name == "claims"
                                and not _doctor_claim_slot_recoverable(
                                    sub_dfd,
                                    entry_name,
                                    expected_dev=st_st_doc.st_dev,
                                    expected_mnt_id=st_mnt_doc,
                                    state_dir=state_dir,
                                    generations_root=generations_root,
                                    pw_dir_resolver=eff_pw,
                                    extra_state_dirs=all_extra,
                                )
                            ) or (
                                sub_name == _PARENT_STAGE_DIRNAME
                                and (
                                    _PARENT_STAGE_NAME_RE.fullmatch(entry_name) is None
                                    or _inspect_parent_stage_entry(
                                        sub_dfd,
                                        entry_name,
                                        state_dev=st_st_doc.st_dev,
                                        state_mnt=st_mnt_doc,
                                        dir_label=_PARENT_STAGE_DIRNAME,
                                    )
                                    is not None
                                )
                            ):
                                # Reconciliation would refuse this slot (`pending_claim_recovery_required`): not self-recoverable.
                                findings.append(
                                    {
                                        "code": "pending_claim_recovery_required",
                                        "domain": "device-trust",
                                        "path": epath,
                                        "detail": f"unrecoverable interrupted entry (reconciliation would refuse it; manual inspection required): {sub_name}/{entry_name}",
                                    }
                                )
                                continue
                            findings.append(
                                {
                                    "code": failing_code,
                                    "domain": "device-trust",
                                    "path": epath,
                                    "detail": f"{failing_desc}: {sub_name}/{entry_name}",
                                }
                            )
                        else:
                            backups_info.append({"name": entry_name, "path": epath})
                except OSError as exc:
                    findings.append(
                        {
                            "code": "io_error",
                            "domain": "device-trust",
                            "path": os.fspath(state_dir / sub_name),
                            "detail": str(exc),
                        }
                    )
                finally:
                    os.close(sub_dfd)
            # Astra R10 L1: Surface preserved legacy R9 `.qclaim-*` files under <state_dir>/quarantine/{blobs,trees}
            # read-only so operators see any unjournaled claim needing manual inspection/cleanup.
            try:
                os.lstat("quarantine", dir_fd=st_dfd_doc)
                q_present_doc = True
            except FileNotFoundError:
                q_present_doc = False
            except OSError as exc:
                findings.append(
                    {
                        "code": "io_error",
                        "domain": "device-trust",
                        "path": os.fspath(state_dir / "quarantine"),
                        "detail": str(exc),
                    }
                )
                q_present_doc = False
            if q_present_doc:
                try:
                    q_dfd_doc, _qst_doc = _open_or_create_subdir_at_dfd(
                        st_dfd_doc,
                        "quarantine",
                        mode=0o700,
                        expected_dev=st_st_doc.st_dev,
                        expected_mnt_id=st_mnt_doc,
                        label="quarantine",
                        create=False,
                    )
                except V11Stage4Error as exc:
                    findings.append(
                        {
                            "code": exc.code,
                            "domain": "device-trust",
                            "path": os.fspath(state_dir / "quarantine"),
                            "detail": exc.detail,
                        }
                    )
                    q_dfd_doc = -1
                if q_dfd_doc >= 0:
                    try:
                        for qsub in ("blobs", "trees"):
                            try:
                                os.lstat(qsub, dir_fd=q_dfd_doc)
                            except FileNotFoundError:
                                continue
                            except OSError as exc:
                                findings.append(
                                    {
                                        "code": "io_error",
                                        "domain": "device-trust",
                                        "path": os.fspath(state_dir / "quarantine" / qsub),
                                        "detail": str(exc),
                                    }
                                )
                                continue
                            try:
                                qs_dfd_doc, _qsst = _open_or_create_subdir_at_dfd(
                                    q_dfd_doc,
                                    qsub,
                                    mode=0o700,
                                    expected_dev=st_st_doc.st_dev,
                                    expected_mnt_id=st_mnt_doc,
                                    label=f"quarantine/{qsub}",
                                    create=False,
                                )
                            except V11Stage4Error as exc:
                                findings.append(
                                    {
                                        "code": exc.code,
                                        "domain": "device-trust",
                                        "path": os.fspath(state_dir / "quarantine" / qsub),
                                        "detail": exc.detail,
                                    }
                                )
                                continue
                            try:
                                for qname in sorted(os.listdir(qs_dfd_doc)):
                                    if _LEGACY_QCLAIM_NAME_RE.fullmatch(qname) is not None:
                                        findings.append(
                                            {
                                                "code": "legacy_quarantine_claim",
                                                "domain": "device-trust",
                                                "path": os.fspath(state_dir / "quarantine" / qsub / qname),
                                                "detail": f"preserved legacy R9 quarantine claim awaiting operator inspection: quarantine/{qsub}/{qname}",
                                            }
                                        )
                            except OSError as exc:
                                findings.append(
                                    {
                                        "code": "io_error",
                                        "domain": "device-trust",
                                        "path": os.fspath(state_dir / "quarantine" / qsub),
                                        "detail": str(exc),
                                    }
                                )
                            finally:
                                os.close(qs_dfd_doc)
                    finally:
                        os.close(q_dfd_doc)
        finally:
            os.close(st_dfd_doc)

    # Target-based comprehensive extra-entry detection (D4 + Astra R7 L2 + Astra R8 L3)
    for _norm_dir, wdir in sorted(comprehensive_watched_dirs.items()):
        if wdir == "/":
            continue
        try:
            wh = open_parent_nofollow_verified(
                f"{wdir.rstrip('/')}/.tendcf-doctor-probe",
                state_dir=state_dir,
                pw_dir_resolver=eff_pw,
                extra_state_dirs=all_extra,
                allow_privileged=True,
                create_missing_parents=False,
            )
        except V11Stage4Error as exc:
            if exc.code == "missing_parent":
                continue
            findings.append({"code": exc.code, "domain": "comprehensive", "path": wdir, "detail": exc.detail})
            continue
        dfd = wh.dir_fd
        try:
            try:
                children = sorted(os.listdir(dfd))
            except OSError as exc:
                findings.append({"code": "io_error", "domain": "comprehensive", "path": wdir, "detail": str(exc)})
                continue
            for child in children:
                cpath = f"{wdir.rstrip('/')}/{child}" if wdir != "/" else f"/{child}"
                norm_c = _V11C.darwin_norm_key(cpath)
                if norm_c in declared_norm_paths:
                    continue
                if any(_V11C.link_writer_conflicts_with_managed_path(lw, cpath) for lw in all_link_writers):
                    continue
                try:
                    cst = os.lstat(child, dir_fd=dfd)
                except FileNotFoundError:
                    continue
                except OSError as exc:
                    findings.append({"code": "io_error", "domain": "comprehensive", "path": cpath, "detail": str(exc)})
                    continue
                if stat.S_ISLNK(cst.st_mode):
                    try:
                        ct = os.readlink(child, dir_fd=dfd)
                    except FileNotFoundError:
                        continue
                    except OSError as exc:
                        findings.append({"code": "io_error", "domain": "comprehensive", "path": cpath, "detail": str(exc)})
                        continue
                    if is_target_inside_generations_root(ct, state_dir, generations_root=generations_root):
                        findings.append(
                            {
                                "code": "extra_managed_link",
                                "domain": "comprehensive",
                                "path": cpath,
                                "detail": f"undeclared symlink pointing into managed generations ({ct!r})",
                            }
                        )
        finally:
            os.close(dfd)

    doctor_status = "ok" if not findings else "findings"
    return {
        "status": doctor_status,
        "halt_status": classify_doctor_halt_status(doctor_status, findings),
        "finding_count": len(findings),
        "findings": findings,
        "backup_count": len(backups_info),
        "backups": backups_info,
    }
