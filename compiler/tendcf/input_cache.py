"""Offline content-addressed input cache and single-pass Git tree hash verifier.

Implements Step 6b (`docs/architecture/change-process.md` §2, §6):
  - **Strictly offline at compile and import time:** neither `tendcf compile` nor
    `tendcf lock cache-input` ever touches the network. Git subprocesses strip
    ambient `GIT_*` / proxy environment variables, set `GIT_NO_LAZY_FETCH=1`,
    `GIT_NO_REPLACE_OBJECTS=1`, `GIT_ALLOW_PROTOCOL=none`, `GIT_CEILING_DIRECTORIES`,
    `--no-lazy-fetch`, `--no-replace-objects`, and `protocol.allow=never` so partial
    clones fail locally with zero transport invocations and ambient `GIT_DIR` or
    `refs/replace/*` cannot redirect provenance.
  - **Zero-TOCTOU single-pass verification:** walks `<input_cache>/<tree>/`
    strictly through anchored directory descriptors (`O_DIRECTORY | O_NOFOLLOW`
    on subdirectories, `O_RDONLY | O_NOFOLLOW | O_NONBLOCK` + `fstat` regular-file
    checks on leaves), enforcing a streaming total entry budget (files + dirs)
    while iterating, computing the exact Git tree object hash (40-hex SHA-1 or
    64-hex SHA-256, using `stat.S_IXUSR` for `100755` vs `100644` and Git's
    directory trailing-slash sort order), and capturing `services.yml` bytes in
    memory during that exact same pass. Bytes are returned ONLY after
    `hmac.compare_digest(actual_tree, locked.tree)` succeeds.
  - **Raw-object dir-fd-anchored local-git staging (`cache_input_from_local_git_repo`):**
    enumerates raw Git tree entries via `git ls-tree -r -z --full-tree` and reads
    raw blobs via `git cat-file --batch` (independent of `.gitattributes`
    `export-ignore` / filters) under a single monotonic deadline with concurrent
    stdout/stderr draining. Pins the cache directory descriptor (`cache_fd`),
    verifies kernel-inode ancestry disjointness against `site_root_fd`, enforces
    an exclusive writer boundary (current-user-owned, owner-only `0700`/`0600`
    permissions, and no extended/default/NFS4 ACLs) before locking or staging,
    and performs all staging, verification, promotion, and cleanup strictly via
    `dir_fd`-relative operations. Advisory `flock` on `.cache.lock` serializes
    cooperating same-UID writers; processes running as the same UID (or `root`)
    share the caller's trust boundary.
"""

from __future__ import annotations

import contextlib
import ctypes
import ctypes.util
import errno
import fcntl
import hashlib
import hmac
import os
import secrets
import selectors
import stat
import struct
import subprocess
import sys
import time
from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass, field
from pathlib import Path

from .lockfile import (
    FOREIGN_IGNORED_FILES,
    GIT_HASH_RE,
    MAX_FOREIGN_SERVICES_BYTES,
    LockedInput,
    LockfileError,
    open_trusted_child_dir_fd,
    open_trusted_dir_fd,
)
from .workspace import cache_dir

INPUT_CACHE_SUBDIR = "inputs"
MAX_CACHED_TREE_ENTRIES = 4096  # total files + subdirectories across the tree
MAX_CACHED_TREE_FILES = MAX_CACHED_TREE_ENTRIES  # alias for backwards compatibility
MAX_CACHED_TREE_DEPTH = 32
MAX_TREE_COMPONENT_BYTES = 255  # POSIX NAME_MAX enforced identically on disk and Git trees
MAX_TREE_RELPATH_BYTES = (
    (MAX_CACHED_TREE_DEPTH + 1) * MAX_TREE_COMPONENT_BYTES + MAX_CACHED_TREE_DEPTH
)  # 8447 bytes for 32 dirs + 1 leaf of 255 bytes each
MAX_LS_TREE_HEADER_BYTES = len("100755 blob ") + 64 + 1  # 77 bytes (SHA-256 max)
MAX_LS_TREE_RECORD_BYTES = MAX_LS_TREE_HEADER_BYTES + MAX_TREE_RELPATH_BYTES  # 8524 bytes
MAX_CACHED_TREE_FILE_BYTES = 4 * 1024 * 1024  # 4 MiB per file
MAX_CACHED_TREE_TOTAL_BYTES = 32 * 1024 * 1024  # 32 MiB total tree payload
MAX_GIT_STDERR_BYTES = 64 * 1024
GIT_SUBPROCESS_TIMEOUT = 30.0


class InputCacheError(LockfileError):
    """Offline pinned input cache lookup, tree hash verification, or staging failed closed."""


@dataclass(frozen=True)
class VerifiedCachedInput:
    """In-memory foreign recipe bytes (`services.yml` and/or `user-scope.yml`) bound cryptographically to `locked.tree`."""

    namespace: str
    input_name: str
    rev: str
    tree: str
    services_path: Path | None
    services_bytes: bytes | None
    ignored_private_files: tuple[str, ...] = ()
    user_scope_path: Path | None = None
    user_scope_bytes: bytes | None = None
    base_rel_prefix: str = ""
    tree_files: Mapping[str, tuple[int, bytes]] = field(default_factory=dict)


def default_input_cache_dir(cache_root: Path | None = None) -> Path:
    """Return `<cache_root or cache_dir()>/inputs`."""
    base = cache_root if cache_root is not None else cache_dir()
    return base / INPUT_CACHE_SUBDIR


def _hash_factory(expected_tree: str):
    if not isinstance(expected_tree, str) or not GIT_HASH_RE.match(expected_tree):
        raise InputCacheError(
            f"invalid expected Git tree hash {expected_tree!r} "
            "(expected 40-char SHA-1 or 64-char SHA-256 lowercase hex)"
        )
    return hashlib.sha1 if len(expected_tree) == 40 else hashlib.sha256


def _git_blob_digest(raw: bytes, hash_fn) -> bytes:
    h = hash_fn()
    h.update(f"blob {len(raw)}\0".encode("ascii"))
    h.update(raw)
    return h.digest()


def _git_tree_digest(entries: list[tuple[bytes, bytes, bytes]], hash_fn) -> bytes:
    """Compute raw Git tree object digest from `(mode_bytes, name_bytes, child_digest)` entries.

    Git sorts tree entries by unsigned raw byte name, with a virtual trailing `/`
    appended to directory names (`mode == b"40000"`).
    """
    ordered = sorted(
        entries,
        key=lambda item: item[1] + b"/" if item[0] == b"40000" else item[1],
    )
    body = b"".join(mode + b" " + name + b"\x00" + digest for mode, name, digest in ordered)
    h = hash_fn()
    h.update(f"tree {len(body)}\0".encode("ascii"))
    h.update(body)
    return h.digest()


def _walk_fd_ancestor_inodes(start_fd: int) -> set[tuple[int, int]]:
    """Return `(st_dev, st_ino)` for `start_fd` and every directory ancestor up to `/`.

    Fails closed (`InputCacheError`) if opening any parent directory fails before
    reaching the filesystem root, so a partial ancestor set can never pass a
    disjointness check.
    """
    inodes: set[tuple[int, int]] = set()
    dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
    cur_fd = os.dup(start_fd)
    try:
        while True:
            try:
                st = os.fstat(cur_fd)
            except OSError as exc:
                raise InputCacheError(f"cannot inspect directory descriptor during ancestry walk: {exc}") from exc
            key = (st.st_dev, st.st_ino)
            inodes.add(key)
            try:
                parent_fd = os.open("..", dir_flags, dir_fd=cur_fd)
            except OSError as exc:
                raise InputCacheError(
                    f"cannot verify directory ancestry (failed opening parent directory): {exc}"
                ) from exc
            try:
                pst = os.fstat(parent_fd)
            except OSError as exc:
                os.close(parent_fd)
                raise InputCacheError(
                    f"cannot inspect parent directory during ancestry walk: {exc}"
                ) from exc
            pkey = (pst.st_dev, pst.st_ino)
            if pkey == key or pkey in inodes:
                os.close(parent_fd)
                break
            os.close(cur_fd)
            cur_fd = parent_fd
    finally:
        try:
            os.close(cur_fd)
        except OSError:
            pass
    return inodes


def _verify_cache_fd_disjoint_from_site(
    cache_fd: int,
    resolved_cache: Path,
    *,
    site_root: Path | None = None,
    site_root_fd: int | None = None,
    allow_ancestor_of_site: bool = False,
) -> None:
    """Prove `cache_fd` is non-symlink, matches `resolved_cache`, and is disjoint from site-private."""
    try:
        st_cache_fd = os.fstat(cache_fd)
        st_cache_live = os.lstat(resolved_cache)
    except OSError as exc:
        raise InputCacheError(f"cannot inspect input cache directory {resolved_cache}: {exc}") from exc
    if (
        stat.S_ISLNK(st_cache_live.st_mode)
        or not stat.S_ISDIR(st_cache_live.st_mode)
        or (st_cache_live.st_dev, st_cache_live.st_ino) != (st_cache_fd.st_dev, st_cache_fd.st_ino)
    ):
        raise InputCacheError(
            f"input cache directory {resolved_cache} changed identity during open (refused)"
        )
    try:
        if resolved_cache.resolve(strict=True) != resolved_cache:
            raise InputCacheError(
                f"input cache directory {resolved_cache} contains a symlinked ancestor (refused)"
            )
    except (OSError, RuntimeError) as exc:
        raise InputCacheError(f"cannot resolve input cache directory {resolved_cache}: {exc}") from exc

    if site_root_fd is not None:
        try:
            st_site = os.fstat(site_root_fd)
        except OSError as exc:
            raise InputCacheError(f"cannot inspect site directory descriptor: {exc}") from exc
        site_id = (st_site.st_dev, st_site.st_ino)
        cache_id = (st_cache_fd.st_dev, st_cache_fd.st_ino)
        cache_ancestors = _walk_fd_ancestor_inodes(cache_fd)
        if site_id in cache_ancestors:
            raise InputCacheError(
                f"input cache directory {resolved_cache} overlaps site-private directory "
                f"({site_root or '<pinned site>'}); keep the offline input cache outside site-private"
            )
        if not allow_ancestor_of_site:
            site_ancestors = _walk_fd_ancestor_inodes(site_root_fd)
            if cache_id in site_ancestors:
                raise InputCacheError(
                    f"input cache directory {resolved_cache} overlaps site-private directory "
                    f"({site_root or '<pinned site>'}); keep the offline input cache outside site-private"
                )

    if site_root is not None:
        try:
            site_cmp = site_root if site_root_fd is not None else site_root.resolve(strict=False)
        except (OSError, RuntimeError) as exc:
            raise InputCacheError(f"cannot resolve site directory {site_root}: {exc}") from exc
        if resolved_cache == site_cmp or resolved_cache.is_relative_to(site_cmp):
            raise InputCacheError(
                f"input cache directory {resolved_cache} overlaps site-private directory ({site_cmp}); "
                "keep the offline input cache outside site-private"
            )
        if not allow_ancestor_of_site and site_cmp.is_relative_to(resolved_cache):
            raise InputCacheError(
                f"input cache directory {resolved_cache} overlaps site-private directory ({site_cmp}); "
                "keep the offline input cache outside site-private"
            )


def assert_isolated_input_cache_path(
    input_cache_dir: Path,
    *,
    site_root: Path | None = None,
    site_root_fd: int | None = None,
) -> Path:
    """Fail closed if `input_cache_dir` is malformed, symlinked, or overlaps `site_root`."""
    raw = str(input_cache_dir)
    if not raw.strip() or "\x00" in raw:
        raise InputCacheError("input cache path must not be empty or contain NUL bytes")
    if ".." in input_cache_dir.parts:
        raise InputCacheError(f"input cache path must not contain '..' segments: {input_cache_dir}")
    if input_cache_dir.is_symlink():
        raise InputCacheError(f"input cache path must not be a symlink: {input_cache_dir}")
    try:
        resolved = input_cache_dir.resolve(strict=False)
    except (OSError, RuntimeError) as exc:
        raise InputCacheError(f"cannot resolve input cache path {input_cache_dir}: {exc}") from exc

    if site_root is not None:
        if site_root_fd is not None:
            try:
                st_fd = os.fstat(site_root_fd)
            except OSError as exc:
                raise InputCacheError(f"cannot inspect site directory descriptor: {exc}") from exc
            fd_id = (st_fd.st_dev, st_fd.st_ino)
            for cand in (resolved, *resolved.parents):
                try:
                    st_c = os.lstat(cand)
                except OSError:
                    continue
                if (st_c.st_dev, st_c.st_ino) == fd_id:
                    raise InputCacheError(
                        f"input cache directory {resolved} overlaps site-private directory ({site_root}); "
                        "keep the offline input cache outside site-private"
                    )
            site_cmp = site_root
        else:
            try:
                site_cmp = site_root.resolve(strict=False)
            except (OSError, RuntimeError) as exc:
                raise InputCacheError(f"cannot resolve site directory {site_root}: {exc}") from exc
        if (
            resolved == site_cmp
            or resolved.is_relative_to(site_cmp)
            or site_cmp.is_relative_to(resolved)
        ):
            raise InputCacheError(
                f"input cache directory {resolved} overlaps site-private directory ({site_cmp}); "
                "keep the offline input cache outside site-private"
            )
    return resolved


def _iter_dir_fd_names_bounded(
    dir_fd: int,
    *,
    label: str,
    display_dir: Path,
    remaining_budget: int,
) -> list[str]:
    """Stream directory entry names from `dir_fd`, aborting immediately if budget is exceeded."""
    dup_fd = os.dup(dir_fd)
    names: list[str] = []
    try:
        with os.scandir(dup_fd) as it:
            for entry in it:
                if len(names) >= remaining_budget:
                    raise InputCacheError(
                        f"{label} ({display_dir}): exceeds maximum of {MAX_CACHED_TREE_ENTRIES} "
                        "total tree entries (files + directories)"
                    )
                names.append(entry.name)
    except InputCacheError:
        raise
    except OSError as exc:
        raise InputCacheError(f"cannot read {label} {display_dir}: {exc}") from exc
    finally:
        try:
            os.fstat(dup_fd)
        except OSError:
            pass
        else:
            os.close(dup_fd)
    return names


def verify_and_read_tree_fd(
    root_fd: int,
    *,
    display_root: Path,
    expected_tree: str,
    namespace: str,
    input_name: str,
    rev: str,
) -> VerifiedCachedInput:
    """Single-pass dir-fd Git tree hash verification + in-memory `services.yml` capture.

    Computes the exact Git tree object hash (SHA-1 for 40-hex, SHA-256 for 64-hex)
    strictly through anchored directory descriptors and captures `services.yml`
    (or `site/services.yml`) bytes during that exact same read pass. Uses
    `stat.S_IXUSR` for Git `100755` vs `100644` mode parity and bounds total
    entries (files + directories) while iterating before sorting.
    """
    hash_fn = _hash_factory(expected_tree)

    entry_count = 0
    total_bytes = 0
    root_services: tuple[Path, bytes] | None = None
    sub_services: tuple[Path, bytes] | None = None
    root_user_scope: tuple[Path, bytes] | None = None
    sub_user_scope: tuple[Path, bytes] | None = None
    wrong_case_root_services: str | None = None
    wrong_case_site_dir: str | None = None
    wrong_case_sub_services: str | None = None
    wrong_case_root_user_scope: str | None = None
    wrong_case_sub_user_scope: str | None = None
    ignored_private: list[str] = []
    captured_files: dict[str, tuple[int, bytes]] = {}

    def _walk(cur_fd: int, cur_display: Path, rel_parts: tuple[str, ...]) -> bytes:
        nonlocal entry_count, total_bytes, root_services, sub_services, root_user_scope, sub_user_scope
        nonlocal wrong_case_root_services, wrong_case_site_dir, wrong_case_sub_services
        nonlocal wrong_case_root_user_scope, wrong_case_sub_user_scope

        if len(rel_parts) > MAX_CACHED_TREE_DEPTH:
            raise InputCacheError(
                f"cached input {namespace!r} ({cur_display}): exceeds maximum tree depth of {MAX_CACHED_TREE_DEPTH}"
            )

        remaining = MAX_CACHED_TREE_ENTRIES - entry_count
        if remaining <= 0:
            raise InputCacheError(
                f"cached input {namespace!r} ({display_root}): exceeds maximum of "
                f"{MAX_CACHED_TREE_ENTRIES} total tree entries (files + directories)"
            )
        names = _iter_dir_fd_names_bounded(
            cur_fd,
            label=f"cached input {namespace!r}",
            display_dir=cur_display,
            remaining_budget=remaining,
        )
        if not names:
            raise InputCacheError(
                f"cached input {namespace!r} ({cur_display}): empty directory is not a valid Git tree"
            )
        entry_count += len(names)

        seen_folded: dict[str, str] = {}
        entries: list[tuple[bytes, bytes, bytes]] = []

        for name in sorted(names):
            if not name or name in (".", "..") or "/" in name or "\x00" in name:
                raise InputCacheError(
                    f"cached input {namespace!r} ({cur_display}): unsafe entry name {name!r}"
                )
            if name.casefold() == ".git":
                raise InputCacheError(
                    f"cached input {namespace!r} ({cur_display / name}): forbidden '.git' entry inside cached tree"
                )
            folded = name.casefold()
            if folded in seen_folded:
                raise InputCacheError(
                    f"cached input {namespace!r} ({cur_display}): case-colliding entries "
                    f"{seen_folded[folded]!r} and {name!r} refused"
                )
            seen_folded[folded] = name

            entry_display = cur_display / name
            try:
                st = os.lstat(name, dir_fd=cur_fd)
            except OSError as exc:
                raise InputCacheError(
                    f"cached input {namespace!r}: cannot inspect {entry_display}: {exc}"
                ) from exc

            if stat.S_ISLNK(st.st_mode):
                raise InputCacheError(
                    f"cached input {namespace!r}: symlink {entry_display} is forbidden inside cached tree"
                )

            name_bytes = os.fsencode(name)
            if len(name_bytes) > MAX_TREE_COMPONENT_BYTES:
                raise InputCacheError(
                    f"cached input {namespace!r} ({cur_display}): entry name exceeds "
                    f"{MAX_TREE_COMPONENT_BYTES} bytes"
                )
            if stat.S_ISDIR(st.st_mode):
                if rel_parts == () and name.lower() == "site" and name != "site":
                    wrong_case_site_dir = name
                if rel_parts == () and name in ("services.yml", "user-scope.yml"):
                    raise InputCacheError(
                        f"cached input {namespace!r}: {entry_display} is a directory, expected regular file"
                    )
                if rel_parts == ("site",) and name in ("services.yml", "user-scope.yml"):
                    raise InputCacheError(
                        f"cached input {namespace!r}: {entry_display} is a directory, expected regular file"
                    )
                child_fd = open_trusted_child_dir_fd(
                    cur_fd,
                    name,
                    display_path=entry_display,
                    label=f"cached input {namespace!r} subdirectory",
                    nofollow=True,
                )
                try:
                    child_digest = _walk(child_fd, entry_display, (*rel_parts, name))
                finally:
                    os.close(child_fd)
                entries.append((b"40000", name_bytes, child_digest))
            elif stat.S_ISREG(st.st_mode):
                flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
                try:
                    file_fd = os.open(name, flags, dir_fd=cur_fd)
                except OSError as exc:
                    raise InputCacheError(
                        f"cached input {namespace!r}: cannot open {entry_display}: {exc}"
                    ) from exc
                try:
                    fst = os.fstat(file_fd)
                    if not stat.S_ISREG(fst.st_mode):
                        raise InputCacheError(
                            f"cached input {namespace!r}: {entry_display} is not a regular file"
                        )
                    # Git index regular-file mode tracks the owner execute bit (S_IXUSR).
                    mode_bytes = b"100755" if (fst.st_mode & stat.S_IXUSR) else b"100644"
                    chunks: list[bytes] = []
                    fsize = 0
                    while True:
                        chunk = os.read(file_fd, 65536)
                        if not chunk:
                            break
                        fsize += len(chunk)
                        if fsize > MAX_CACHED_TREE_FILE_BYTES:
                            raise InputCacheError(
                                f"cached input {namespace!r}: {entry_display} exceeds "
                                f"{MAX_CACHED_TREE_FILE_BYTES} bytes"
                            )
                        total_bytes += len(chunk)
                        if total_bytes > MAX_CACHED_TREE_TOTAL_BYTES:
                            raise InputCacheError(
                                f"cached input {namespace!r} ({display_root}): total tree payload "
                                f"exceeds {MAX_CACHED_TREE_TOTAL_BYTES} bytes"
                            )
                        chunks.append(chunk)
                    raw = b"".join(chunks)
                except OSError as exc:
                    raise InputCacheError(
                        f"cached input {namespace!r}: cannot read {entry_display}: {exc}"
                    ) from exc
                finally:
                    os.close(file_fd)

                blob_digest = _git_blob_digest(raw, hash_fn)
                entries.append((mode_bytes, name_bytes, blob_digest))
                rel_str = "/".join((*rel_parts, name))
                captured_files[rel_str] = (0o755 if mode_bytes == b"100755" else 0o644, raw)

                if rel_parts == ():
                    if name == "services.yml":
                        root_services = (entry_display, raw)
                    elif name.lower() == "services.yml":
                        wrong_case_root_services = name
                    elif name == "user-scope.yml":
                        root_user_scope = (entry_display, raw)
                    elif name.lower() == "user-scope.yml":
                        wrong_case_root_user_scope = name
                    elif name in FOREIGN_IGNORED_FILES:
                        ignored_private.append(str(entry_display))
                elif rel_parts == ("site",):
                    if name == "services.yml":
                        sub_services = (entry_display, raw)
                    elif name.lower() == "services.yml":
                        wrong_case_sub_services = name
                    elif name == "user-scope.yml":
                        sub_user_scope = (entry_display, raw)
                    elif name.lower() == "user-scope.yml":
                        wrong_case_sub_user_scope = name
                    elif name in FOREIGN_IGNORED_FILES:
                        ignored_private.append(str(entry_display))
            else:
                raise InputCacheError(
                    f"cached input {namespace!r}: unsupported non-regular file {entry_display} "
                    "(only regular files and directories are allowed in cached Git trees)"
                )

        return _git_tree_digest(entries, hash_fn)

    actual_hex = _walk(root_fd, display_root, ()).hex()
    if not hmac.compare_digest(actual_hex, expected_tree):
        raise InputCacheError(
            f"pinned foreign input {namespace!r} (input {input_name!r}, rev {rev}): "
            f"cached tree hash mismatch at {display_root}: got {actual_hex}, expected {expected_tree} "
            "(tampered or corrupt offline cache; re-import with `tendcf lock cache-input`)"
        )

    if wrong_case_root_services is not None:
        raise InputCacheError(
            f"pinned foreign input {namespace!r} ({display_root}): wrong casing "
            f"{wrong_case_root_services!r}, expected exact 'services.yml'"
        )
    if wrong_case_site_dir is not None:
        raise InputCacheError(
            f"pinned foreign input {namespace!r} ({display_root}): wrong casing "
            f"{wrong_case_site_dir!r}, expected exact 'site'"
        )
    if wrong_case_sub_services is not None:
        raise InputCacheError(
            f"pinned foreign input {namespace!r} ({display_root / 'site'}): wrong casing "
            f"{wrong_case_sub_services!r}, expected exact 'services.yml'"
        )
    if wrong_case_root_user_scope is not None:
        raise InputCacheError(
            f"pinned foreign input {namespace!r} ({display_root}): wrong casing "
            f"{wrong_case_root_user_scope!r}, expected exact 'user-scope.yml'"
        )
    if wrong_case_sub_user_scope is not None:
        raise InputCacheError(
            f"pinned foreign input {namespace!r} ({display_root / 'site'}): wrong casing "
            f"{wrong_case_sub_user_scope!r}, expected exact 'user-scope.yml'"
        )
    if root_services is not None and sub_services is not None:
        raise InputCacheError(
            f"pinned foreign input {namespace!r} ({display_root}): ambiguous layout: "
            "found services.yml in both root and site/; keep it in one location"
        )
    if root_user_scope is not None and sub_user_scope is not None:
        raise InputCacheError(
            f"pinned foreign input {namespace!r} ({display_root}): ambiguous layout: "
            "found user-scope.yml in both root and site/; keep it in one location"
        )
    has_any_root = root_services is not None or root_user_scope is not None
    has_any_sub = sub_services is not None or sub_user_scope is not None
    if has_any_root and has_any_sub:
        raise InputCacheError(
            f"pinned foreign input {namespace!r} ({display_root}): mixed layout: "
            "keep services.yml and user-scope.yml together in either root or site/"
        )
    if not has_any_root and not has_any_sub:
        raise InputCacheError(
            f"pinned foreign input {namespace!r} ({display_root}): no services.yml or user-scope.yml found "
            "(expected <tree>/services.yml, <tree>/user-scope.yml, or under <tree>/site/)"
        )

    chosen_path: Path | None = None
    chosen_bytes: bytes | None = None
    us_path: Path | None = None
    us_bytes: bytes | None = None
    base_prefix = ""
    if has_any_root:
        if root_services is not None:
            chosen_path, chosen_bytes = root_services
        if root_user_scope is not None:
            us_path, us_bytes = root_user_scope
    else:
        base_prefix = "site"
        if sub_services is not None:
            chosen_path, chosen_bytes = sub_services
        if sub_user_scope is not None:
            us_path, us_bytes = sub_user_scope

    if chosen_bytes is not None and len(chosen_bytes) > MAX_FOREIGN_SERVICES_BYTES:
        raise InputCacheError(
            f"pinned foreign input {namespace!r} ({chosen_path}): services.yml exceeds "
            f"maximum size of {MAX_FOREIGN_SERVICES_BYTES} bytes"
        )
    if us_bytes is not None and len(us_bytes) > MAX_FOREIGN_SERVICES_BYTES:
        raise InputCacheError(
            f"pinned foreign input {namespace!r} ({us_path}): user-scope.yml exceeds "
            f"maximum size of {MAX_FOREIGN_SERVICES_BYTES} bytes"
        )

    return VerifiedCachedInput(
        namespace=namespace,
        input_name=input_name,
        rev=rev,
        tree=expected_tree,
        services_path=chosen_path,
        services_bytes=chosen_bytes,
        ignored_private_files=tuple(sorted(ignored_private)),
        user_scope_path=us_path,
        user_scope_bytes=us_bytes,
        base_rel_prefix=base_prefix,
        tree_files=captured_files if us_bytes is not None else {},
    )


def read_verified_cached_foreign_input(
    input_cache_dir: Path,
    locked: LockedInput,
    *,
    nofollow_cache_root: bool = False,
) -> VerifiedCachedInput:
    """Open `<input_cache_dir>/<locked.tree>/` pinned to dir_fds and verify its Git tree hash."""
    if locked.namespace is None:
        raise InputCacheError(
            f"site.lock input {locked.name!r} has no foreign namespace and cannot be loaded as a foreign input"
        )
    _hash_factory(locked.tree)

    try:
        cache_fd, cache_resolved = open_trusted_dir_fd(
            input_cache_dir, label="offline input cache directory", nofollow=nofollow_cache_root
        )
    except LockfileError as exc:
        raise InputCacheError(
            f"pinned foreign input {locked.namespace!r} (tree {locked.tree}) unavailable: "
            f"{exc}. Populate the offline cache with: "
            f"`tendcf lock cache-input --namespace {locked.namespace} --repo <local-git-repo>`"
        ) from exc

    tree_fd: int | None = None
    try:
        tree_display = cache_resolved / locked.tree
        try:
            tree_fd = open_trusted_child_dir_fd(
                cache_fd,
                locked.tree,
                display_path=tree_display,
                label=f"cached tree for foreign input {locked.namespace!r}",
                nofollow=True,
            )
        except LockfileError as exc:
            raise InputCacheError(
                f"pinned foreign input {locked.namespace!r} (rev {locked.rev}, tree {locked.tree}) "
                f"not cached at {tree_display}: {exc}. Populate with: "
                f"`tendcf lock cache-input --namespace {locked.namespace} --repo <local-git-repo>`"
            ) from exc
        return verify_and_read_tree_fd(
            tree_fd,
            display_root=tree_display,
            expected_tree=locked.tree,
            namespace=locked.namespace,
            input_name=locked.name,
            rev=locked.rev,
        )
    finally:
        if tree_fd is not None:
            os.close(tree_fd)
        os.close(cache_fd)


def _offline_git_env(resolved_repo: Path) -> dict[str, str]:
    """Minimal environment stripping ambient `GIT_*`/proxy vars and disabling all transports."""
    env: dict[str, str] = {}
    for key in ("PATH", "HOME", "TMPDIR", "USER", "LOGNAME"):
        val = os.environ.get(key)
        if val is not None:
            env[key] = val
    env["LC_ALL"] = "C"
    env["GIT_TERMINAL_PROMPT"] = "0"
    env["GIT_NO_LAZY_FETCH"] = "1"
    env["GIT_NO_REPLACE_OBJECTS"] = "1"
    env["GIT_ALLOW_PROTOCOL"] = "none"
    env["GIT_CONFIG_NOSYSTEM"] = "1"
    env["GIT_CONFIG_GLOBAL"] = "/dev/null"
    env["GIT_CEILING_DIRECTORIES"] = str(resolved_repo.parent)
    return env


def _offline_git_base_cmd(resolved_repo: Path) -> list[str]:
    return [
        "git",
        "--no-lazy-fetch",
        "--no-replace-objects",
        "-C",
        str(resolved_repo),
        "-c",
        "protocol.allow=never",
        "-c",
        "protocol.ext.allow=never",
        "-c",
        "protocol.file.allow=never",
        "-c",
        "protocol.http.allow=never",
        "-c",
        "protocol.https.allow=never",
        "-c",
        "protocol.ssh.allow=never",
        "-c",
        "protocol.git.allow=never",
        "-c",
        "core.hooksPath=/dev/null",
        "-c",
        "core.fsmonitor=false",
        "-c",
        "maintenance.auto=false",
        "-c",
        "maintenance.autoDetach=false",
        "-c",
        "gc.auto=0",
        "-c",
        "gc.autoDetach=false",
    ]


def _run_git_bounded(
    resolved_repo: Path,
    args: list[str],
    *,
    label: str,
    stdin_bytes: bytes | None = None,
    max_stdout_bytes: int | None = 1024 * 1024,
    on_stdout_chunk: Callable[[bytes], None] | None = None,
    max_stderr_bytes: int = MAX_GIT_STDERR_BYTES,
    timeout: float = GIT_SUBPROCESS_TIMEOUT,
) -> tuple[int, bytes, bytes]:
    """Run an offline Git subprocess draining stdout/stderr concurrently under ONE monotonic deadline."""
    cmd = [*_offline_git_base_cmd(resolved_repo), *args]
    try:
        proc = subprocess.Popen(
            cmd,
            env=_offline_git_env(resolved_repo),
            stdin=subprocess.PIPE if stdin_bytes is not None else subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
    except OSError as exc:
        raise InputCacheError(f"failed spawning git for {label}: {exc}") from exc

    assert proc.stdout is not None and proc.stderr is not None
    sel = selectors.DefaultSelector()
    stdout_chunks: list[bytes] = []
    stdout_total = 0
    stderr_chunks: list[bytes] = []
    stderr_retained = 0
    stdin_view = memoryview(stdin_bytes) if stdin_bytes is not None else None
    stdin_offset = 0
    deadline = time.monotonic() + timeout

    try:
        os.set_blocking(proc.stdout.fileno(), False)
        os.set_blocking(proc.stderr.fileno(), False)
        sel.register(proc.stdout, selectors.EVENT_READ, "stdout")
        sel.register(proc.stderr, selectors.EVENT_READ, "stderr")
        if proc.stdin is not None and stdin_view is not None:
            if len(stdin_view) == 0:
                proc.stdin.close()
                proc.stdin = None
            else:
                os.set_blocking(proc.stdin.fileno(), False)
                sel.register(proc.stdin, selectors.EVENT_WRITE, "stdin")

        while sel.get_map():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                proc.kill()
                proc.wait(timeout=5.0)
                raise InputCacheError(f"git {label} timed out after {timeout:.0f}s")
            events = sel.select(timeout=min(remaining, 0.25))
            for key, _ in events:
                tag = key.data
                fileobj = key.fileobj
                if tag == "stdin":
                    assert stdin_view is not None
                    try:
                        written = os.write(fileobj.fileno(), stdin_view[stdin_offset : stdin_offset + 65536])
                    except BlockingIOError:
                        continue
                    except BrokenPipeError:
                        sel.unregister(fileobj)
                        fileobj.close()
                        continue
                    stdin_offset += written
                    if stdin_offset >= len(stdin_view):
                        sel.unregister(fileobj)
                        fileobj.close()
                elif tag == "stdout":
                    try:
                        chunk = os.read(fileobj.fileno(), 65536)
                    except BlockingIOError:
                        continue
                    if not chunk:
                        sel.unregister(fileobj)
                        fileobj.close()
                        continue
                    stdout_total += len(chunk)
                    if max_stdout_bytes is not None and stdout_total > max_stdout_bytes:
                        proc.kill()
                        proc.wait(timeout=5.0)
                        raise InputCacheError(
                            f"git {label} stdout exceeded {max_stdout_bytes} bytes"
                        )
                    if on_stdout_chunk is not None:
                        on_stdout_chunk(chunk)
                    else:
                        stdout_chunks.append(chunk)
                elif tag == "stderr":
                    try:
                        chunk = os.read(fileobj.fileno(), 65536)
                    except BlockingIOError:
                        continue
                    if not chunk:
                        sel.unregister(fileobj)
                        fileobj.close()
                        continue
                    # Always drain stderr completely to prevent pipe deadlock, bounding retained bytes.
                    if stderr_retained < max_stderr_bytes:
                        take = min(len(chunk), max_stderr_bytes - stderr_retained)
                        stderr_chunks.append(chunk[:take])
                        stderr_retained += take

        remaining = max(0.05, deadline - time.monotonic())
        try:
            rc = proc.wait(timeout=remaining)
        except subprocess.TimeoutExpired as exc:
            proc.kill()
            proc.wait(timeout=5.0)
            raise InputCacheError(f"git {label} timed out after {timeout:.0f}s") from exc
        return rc, b"".join(stdout_chunks), b"".join(stderr_chunks)
    except BaseException:
        try:
            proc.kill()
            proc.wait(timeout=5.0)
        except Exception:  # noqa: BLE001
            pass
        raise
    finally:
        for key in list(sel.get_map().values()):
            try:
                sel.unregister(key.fileobj)
            except Exception:  # noqa: BLE001
                pass
            try:
                key.fileobj.close()
            except Exception:  # noqa: BLE001
                pass
        sel.close()


def _run_git_stdout(resolved_repo: Path, args: list[str], *, label: str) -> str:
    rc, out, err = _run_git_bounded(resolved_repo, args, label=label)
    if rc != 0:
        detail = (err or out).decode("utf-8", errors="replace").strip()
        raise InputCacheError(f"git {label} failed (exit {rc}): {detail}")
    return out.decode("utf-8", errors="replace").strip()


def _enumerate_raw_tree_blobs(
    resolved_repo: Path, tree_hash: str, *, expected_hash_len: int, label: str
) -> list[tuple[bytes, bytes, tuple[str, ...]]]:
    """Stream raw Git tree blobs via `git ls-tree -r -z --full-tree` (ignores `.gitattributes`).

    Parses NUL-delimited records incrementally as chunks arrive (killing `git`
    immediately on budget overflow without buffering an arbitrary multi-megabyte
    listing), enforcing `MAX_CACHED_TREE_ENTRIES` (files + distinct dirs),
    `MAX_CACHED_TREE_DEPTH`, per-record size cap (`MAX_LS_TREE_RECORD_BYTES`),
    non-symlink/non-submodule, non-`.git`, and case-collision rules.
    """
    blobs: list[tuple[bytes, bytes, tuple[str, ...]]] = []
    seen_dirs: set[tuple[str, ...]] = set()
    seen_files: set[tuple[str, ...]] = set()
    seen_folded_by_dir: dict[tuple[str, ...], dict[str, str]] = {}
    entry_count = 0
    buf = bytearray()

    def _process_record(rec: bytes) -> None:
        nonlocal entry_count
        if not rec:
            return
        tab = rec.find(b"\t")
        if tab == -1:
            raise InputCacheError(f"{label}: malformed ls-tree record {rec!r}")
        meta = rec[:tab].split(b" ")
        path_bytes = rec[tab + 1 :]
        if len(meta) != 3 or not path_bytes:
            raise InputCacheError(f"{label}: malformed ls-tree metadata {rec!r}")
        mode_b, obj_type_b, oid_b = meta
        if obj_type_b != b"blob" or mode_b not in (b"100644", b"100755"):
            raise InputCacheError(
                f"{label}: unsupported Git tree entry {os.fsdecode(path_bytes)!r} "
                f"(mode={mode_b.decode('ascii', 'replace')} type={obj_type_b.decode('ascii', 'replace')}; "
                "only 100644 and 100755 regular blobs are allowed)"
            )
        oid_str = oid_b.decode("ascii", errors="replace")
        if not GIT_HASH_RE.match(oid_str) or len(oid_str) != expected_hash_len:
            raise InputCacheError(f"{label}: invalid blob object id {oid_str!r}")
        if b"\x00" in path_bytes or path_bytes.startswith(b"/"):
            raise InputCacheError(f"{label}: unsafe Git path {path_bytes!r}")

        path_str = os.fsdecode(path_bytes)
        parts = tuple(path_str.split("/"))
        if any(p in ("", ".", "..") for p in parts):
            raise InputCacheError(f"{label}: invalid path segments in {path_str!r}")
        if any(len(os.fsencode(p)) > MAX_TREE_COMPONENT_BYTES for p in parts):
            raise InputCacheError(
                f"{label}: path component in {path_str!r} exceeds {MAX_TREE_COMPONENT_BYTES} bytes"
            )
        if any(p.casefold() == ".git" for p in parts):
            raise InputCacheError(f"{label}: forbidden '.git' path component in {path_str!r}")
        if len(parts) - 1 > MAX_CACHED_TREE_DEPTH:
            raise InputCacheError(
                f"{label}: path {path_str!r} exceeds maximum tree depth of {MAX_CACHED_TREE_DEPTH}"
            )
        if parts in seen_files:
            raise InputCacheError(f"{label}: duplicate path {path_str!r} in Git tree")
        seen_files.add(parts)

        for idx in range(len(parts)):
            parent_key = parts[:idx]
            comp = parts[idx]
            folded = comp.casefold()
            dir_map = seen_folded_by_dir.setdefault(parent_key, {})
            prev = dir_map.get(folded)
            if prev is not None and prev != comp:
                raise InputCacheError(
                    f"{label}: case-colliding entries {prev!r} and {comp!r} under "
                    f"{'/'.join(parent_key) or '<root>'}"
                )
            dir_map[folded] = comp
            if idx < len(parts) - 1:
                dir_key = parts[: idx + 1]
                if dir_key not in seen_dirs:
                    seen_dirs.add(dir_key)
                    entry_count += 1
                    if entry_count > MAX_CACHED_TREE_ENTRIES:
                        raise InputCacheError(
                            f"{label}: exceeds maximum of {MAX_CACHED_TREE_ENTRIES} "
                            "total tree entries (files + directories)"
                        )
        entry_count += 1
        if entry_count > MAX_CACHED_TREE_ENTRIES:
            raise InputCacheError(
                f"{label}: exceeds maximum of {MAX_CACHED_TREE_ENTRIES} "
                "total tree entries (files + directories)"
            )
        blobs.append((mode_b, oid_b, parts))

    def _on_chunk(chunk: bytes) -> None:
        buf.extend(chunk)
        start = 0
        while True:
            nul = buf.find(b"\x00", start)
            if nul == -1:
                break
            if nul - start > MAX_LS_TREE_RECORD_BYTES:
                raise InputCacheError(
                    f"{label}: git ls-tree record exceeds {MAX_LS_TREE_RECORD_BYTES} bytes"
                )
            _process_record(bytes(buf[start:nul]))
            start = nul + 1
        if start:
            del buf[:start]
        if len(buf) > MAX_LS_TREE_RECORD_BYTES:
            raise InputCacheError(
                f"{label}: git ls-tree record exceeds {MAX_LS_TREE_RECORD_BYTES} bytes"
            )

    rc, _, err = _run_git_bounded(
        resolved_repo,
        ["ls-tree", "-r", "-z", "--full-tree", "--", tree_hash],
        label=f"ls-tree {label}",
        max_stdout_bytes=None,
        on_stdout_chunk=_on_chunk,
    )
    if rc != 0:
        detail = err.decode("utf-8", errors="replace").strip() or "<no stderr>"
        raise InputCacheError(f"git ls-tree for {label} failed (exit {rc}): {detail}")
    if buf:
        raise InputCacheError(f"{label}: malformed git ls-tree output (missing NUL terminator)")
    if not blobs:
        raise InputCacheError(f"{label}: Git tree {tree_hash} is empty")
    return blobs


def _read_raw_git_blobs_batch(
    resolved_repo: Path,
    blobs: list[tuple[bytes, bytes, tuple[str, ...]]],
    *,
    label: str,
) -> list[tuple[bytes, tuple[str, ...], bytes]]:
    """Read exact raw blob contents from `resolved_repo` via one offline `git cat-file --batch` call."""
    stdin_payload = b"".join(oid_b + b"\n" for _, oid_b, _ in blobs)
    max_batch_out = MAX_CACHED_TREE_TOTAL_BYTES + len(blobs) * 160 + 65536
    rc, out, err = _run_git_bounded(
        resolved_repo,
        ["cat-file", "--batch"],
        label=f"cat-file --batch {label}",
        stdin_bytes=stdin_payload,
        max_stdout_bytes=max_batch_out,
    )
    if rc != 0:
        # Never dump raw binary cat-file stdout into diagnostics; report status + bounded stderr only.
        detail = err.decode("utf-8", errors="replace").strip() or "<no stderr>"
        raise InputCacheError(f"git cat-file --batch for {label} failed (exit {rc}): {detail}")

    results: list[tuple[bytes, tuple[str, ...], bytes]] = []
    pos = 0
    total_bytes = 0
    out_len = len(out)

    for mode_b, expected_oid_b, parts in blobs:
        nl = out.find(b"\n", pos)
        if nl == -1:
            raise InputCacheError(f"{label}: truncated git cat-file --batch stream for {'/'.join(parts)!r}")
        header = out[pos:nl]
        pos = nl + 1
        if header.endswith(b" missing"):
            raise InputCacheError(
                f"{label}: local repository {resolved_repo} is missing object "
                f"{expected_oid_b.decode('ascii')} for {'/'.join(parts)!r} "
                "(offline mode; lazy fetching disabled)"
            )
        h_parts = header.split(b" ")
        if len(h_parts) != 3 or h_parts[0] != expected_oid_b or h_parts[1] != b"blob":
            raise InputCacheError(
                f"{label}: unexpected git cat-file header {header!r} for {'/'.join(parts)!r}"
            )
        try:
            size = int(h_parts[2])
        except ValueError as exc:
            raise InputCacheError(f"{label}: invalid blob size in header {header!r}") from exc
        if size < 0 or size > MAX_CACHED_TREE_FILE_BYTES:
            raise InputCacheError(
                f"{label}: blob {'/'.join(parts)!r} size ({size} bytes) exceeds "
                f"limit of {MAX_CACHED_TREE_FILE_BYTES} bytes"
            )
        total_bytes += size
        if total_bytes > MAX_CACHED_TREE_TOTAL_BYTES:
            raise InputCacheError(
                f"{label}: total tree payload exceeds {MAX_CACHED_TREE_TOTAL_BYTES} bytes"
            )
        if pos + size + 1 > out_len or out[pos + size : pos + size + 1] != b"\n":
            raise InputCacheError(
                f"{label}: truncated blob payload in git cat-file stream for {'/'.join(parts)!r}"
            )
        raw = out[pos : pos + size]
        pos += size + 1
        results.append((mode_b, parts, raw))

    if pos != out_len:
        raise InputCacheError(f"{label}: unexpected trailing bytes in git cat-file --batch stream")
    return results


def _write_blob_under_dir_fd(
    stage_fd: int,
    stage_display: Path,
    parts: tuple[str, ...],
    mode_b: bytes,
    raw: bytes,
    *,
    label: str,
    owned_dirs: dict[tuple[str, ...], tuple[int, int]],
    owned_files: dict[tuple[str, ...], tuple[int, int]],
) -> None:
    """Write a single file strictly relative to `stage_fd` and record owned `(st_dev, st_ino)` ids."""
    opened_fds: list[int] = []
    cur_fd = stage_fd
    cur_display = stage_display
    try:
        for idx, comp in enumerate(parts[:-1]):
            cur_display = cur_display / comp
            dir_key = parts[: idx + 1]
            created_here = False
            try:
                os.mkdir(comp, 0o700, dir_fd=cur_fd)
                created_here = True
            except FileExistsError:
                if dir_key not in owned_dirs:
                    raise InputCacheError(
                        f"{label}: unexpected pre-existing directory {cur_display} in staging dir"
                    ) from None
            except OSError as exc:
                raise InputCacheError(f"{label}: cannot create directory {cur_display}: {exc}") from exc
            next_fd = open_trusted_child_dir_fd(
                cur_fd, comp, display_path=cur_display, label=label, nofollow=True
            )
            opened_fds.append(next_fd)
            st_d = os.fstat(next_fd)
            d_id = (st_d.st_dev, st_d.st_ino)
            if created_here:
                owned_dirs[dir_key] = d_id
            elif owned_dirs.get(dir_key) != d_id:
                raise InputCacheError(
                    f"{label}: staged directory {cur_display} changed identity during staging"
                )
            cur_fd = next_fd

        leaf = parts[-1]
        leaf_display = cur_display / leaf
        file_mode = 0o700 if mode_b == b"100755" else 0o600
        create_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
        try:
            out_fd = os.open(leaf, create_flags, file_mode, dir_fd=cur_fd)
        except FileExistsError as exc:
            raise InputCacheError(f"{label}: colliding file {leaf_display}") from exc
        except OSError as exc:
            raise InputCacheError(f"{label}: cannot create {leaf_display}: {exc}") from exc
        try:
            st_f = os.fstat(out_fd)
            owned_files[parts] = (st_f.st_dev, st_f.st_ino)
            fh = os.fdopen(out_fd, "wb")
        except BaseException:
            os.close(out_fd)
            try:
                os.unlink(leaf, dir_fd=cur_fd)
            except OSError:
                pass
            raise
        with fh:
            fh.write(raw)
            os.fchmod(fh.fileno(), file_mode)
    finally:
        for fd in reversed(opened_fds):
            os.close(fd)


def _open_owned_dir_chain(
    stage_fd: int,
    dir_parts: tuple[str, ...],
    owned_dirs: dict[tuple[str, ...], tuple[int, int]],
) -> tuple[int, list[int]] | None:
    """Open `dir_parts` under `stage_fd` verifying every component matches our recorded `(st_dev, st_ino)`."""
    opened: list[int] = []
    cur_fd = stage_fd
    dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    ok = False
    try:
        for idx, comp in enumerate(dir_parts):
            expected_id = owned_dirs.get(dir_parts[: idx + 1])
            if expected_id is None:
                return None
            try:
                next_fd = os.open(comp, dir_flags, dir_fd=cur_fd)
            except OSError:
                return None
            opened.append(next_fd)
            try:
                st = os.fstat(next_fd)
            except OSError:
                return None
            if (st.st_dev, st.st_ino) != expected_id:
                return None
            cur_fd = next_fd
        ok = True
        return cur_fd, opened
    finally:
        if not ok:
            for fd in reversed(opened):
                os.close(fd)


def _cleanup_owned_stage_dir(
    cache_fd: int,
    stage_name: str,
    stage_fd: int,
    stage_id: tuple[int, int],
    *,
    owned_dirs: dict[tuple[str, ...], tuple[int, int]],
    owned_files: dict[tuple[str, ...], tuple[int, int]],
) -> None:
    """Remove ONLY the exact files and directories we created inside our retained `stage_fd`.

    Verifies `(st_dev, st_ino)` identity before every unlink/rmdir and stops safely
    without touching anything if the stage root or any entry changed identity or
    contains unexpected files. Never scans unknown directory contents.
    """
    try:
        st_name = os.lstat(stage_name, dir_fd=cache_fd)
    except OSError:
        return
    if (
        stat.S_ISLNK(st_name.st_mode)
        or not stat.S_ISDIR(st_name.st_mode)
        or (st_name.st_dev, st_name.st_ino) != stage_id
    ):
        return

    # 1. Unlink only files we created, verifying exact (st_dev, st_ino) through owned parent dirs.
    for fparts, expected_fid in list(owned_files.items()):
        res = _open_owned_dir_chain(stage_fd, fparts[:-1], owned_dirs)
        if res is None:
            continue
        parent_fd, opened = res
        try:
            leaf = fparts[-1]
            try:
                st_leaf = os.lstat(leaf, dir_fd=parent_fd)
            except OSError:
                continue
            if (
                not stat.S_ISLNK(st_leaf.st_mode)
                and stat.S_ISREG(st_leaf.st_mode)
                and (st_leaf.st_dev, st_leaf.st_ino) == expected_fid
            ):
                try:
                    os.unlink(leaf, dir_fd=parent_fd)
                except OSError:
                    pass
        finally:
            for fd in reversed(opened):
                os.close(fd)

    # 2. Remove only directories we created, deepest-first (os.rmdir refuses non-empty dirs).
    for dparts in sorted(owned_dirs, key=len, reverse=True):
        expected_did = owned_dirs[dparts]
        res = _open_owned_dir_chain(stage_fd, dparts[:-1], owned_dirs)
        if res is None:
            continue
        parent_fd, opened = res
        try:
            leaf = dparts[-1]
            try:
                st_dir = os.lstat(leaf, dir_fd=parent_fd)
            except OSError:
                continue
            if (
                not stat.S_ISLNK(st_dir.st_mode)
                and stat.S_ISDIR(st_dir.st_mode)
                and (st_dir.st_dev, st_dir.st_ino) == expected_did
            ):
                try:
                    os.rmdir(leaf, dir_fd=parent_fd)
                except OSError:
                    pass
        finally:
            for fd in reversed(opened):
                os.close(fd)

    # 3. Re-verify stage_name still points to our exact stage_id before rmdir (fails safely if non-empty).
    try:
        st_final = os.lstat(stage_name, dir_fd=cache_fd)
    except OSError:
        return
    if (
        not stat.S_ISLNK(st_final.st_mode)
        and stat.S_ISDIR(st_final.st_mode)
        and (st_final.st_dev, st_final.st_ino) == stage_id
    ):
        try:
            os.rmdir(stage_name, dir_fd=cache_fd)
        except OSError:
            pass


_DARWIN_ACL_TYPE_EXTENDED = 0x00000100
_DARWIN_ACL_FIRST_ENTRY = 0
_DARWIN_ACL_LIBC: ctypes.CDLL | None = None

_LINUX_POSIX_ACL_XATTR_VERSION = 2
_LINUX_ACL_USER_OBJ = 0x01
_LINUX_ACL_GROUP_OBJ = 0x04
_LINUX_ACL_OTHER = 0x20
_LINUX_KNOWN_ACL_XATTRS = (
    "system.posix_acl_access",
    "system.posix_acl_default",
    "system.nfs4_acl",
    "system.richacl",
)


def _get_darwin_acl_libc() -> ctypes.CDLL:
    global _DARWIN_ACL_LIBC
    if _DARWIN_ACL_LIBC is not None:
        return _DARWIN_ACL_LIBC
    libc_name = ctypes.util.find_library("c") or "/usr/lib/libSystem.B.dylib"
    try:
        libc = ctypes.CDLL(libc_name, use_errno=True)
        libc.acl_get_fd_np.argtypes = [ctypes.c_int, ctypes.c_int]
        libc.acl_get_fd_np.restype = ctypes.c_void_p
        libc.acl_get_entry.argtypes = [
            ctypes.c_void_p,
            ctypes.c_int,
            ctypes.POINTER(ctypes.c_void_p),
        ]
        libc.acl_get_entry.restype = ctypes.c_int
        libc.acl_free.argtypes = [ctypes.c_void_p]
        libc.acl_free.restype = ctypes.c_int
    except (OSError, AttributeError) as exc:
        raise InputCacheError(f"cannot load macOS ACL inspection routines from {libc_name}: {exc}") from exc
    _DARWIN_ACL_LIBC = libc
    return libc


def _is_minimal_private_posix_acl_xattr(raw: bytes) -> bool:
    """Return True iff `raw` is a Linux v2 POSIX access ACL with ONLY base entries and 0 group/other perms."""
    if len(raw) != 4 + (3 * 8):
        return False
    (version,) = struct.unpack_from("<I", raw, 0)
    if version != _LINUX_POSIX_ACL_XATTR_VERSION:
        return False
    seen: dict[int, int] = {}
    for idx in range(3):
        e_tag, e_perm, _e_id = struct.unpack_from("<HHI", raw, 4 + idx * 8)
        if e_tag in seen:
            return False
        seen[e_tag] = e_perm
    if set(seen.keys()) != {_LINUX_ACL_USER_OBJ, _LINUX_ACL_GROUP_OBJ, _LINUX_ACL_OTHER}:
        return False
    return seen[_LINUX_ACL_GROUP_OBJ] == 0 and seen[_LINUX_ACL_OTHER] == 0


def _assert_no_linux_fd_acls(fd: int, display_path: Path) -> None:
    """Fail closed if Linux `fd` carries any extended/default/NFS4/RichACL xattr or ACL inspection is unavailable."""
    getxattr = getattr(os, "getxattr", None)
    if getxattr is None:
        raise InputCacheError(
            f"cannot inspect Linux ACL xattrs on {display_path}: os.getxattr unavailable"
        )
    listxattr = getattr(os, "listxattr", None)
    if listxattr is None:
        raise InputCacheError(
            f"cannot enumerate Linux ACL xattrs on {display_path}: os.listxattr unavailable"
        )
    # Distinguish definitively absent attributes (ENODATA/ENOENT) and filesystems lacking
    # xattr support (EOPNOTSUPP/ENOTSUP) from unavailable/filtered syscalls (e.g. ENOSYS, EACCES).
    absent_errnos = (errno.ENODATA, errno.ENOENT)
    unsupported_errnos = (errno.EOPNOTSUPP, errno.ENOTSUP)
    validated_known_attrs: set[str] = set()
    saw_xattr_lookup_supported = False
    for attr in _LINUX_KNOWN_ACL_XATTRS:
        try:
            raw = getxattr(fd, attr)
        except OSError as exc:
            if exc.errno in absent_errnos:
                saw_xattr_lookup_supported = True
                continue
            if exc.errno in unsupported_errnos:
                continue
            raise InputCacheError(
                f"cannot inspect ACL xattr {attr!r} on {display_path}: {exc}"
            ) from exc
        saw_xattr_lookup_supported = True
        if attr == "system.posix_acl_access" and _is_minimal_private_posix_acl_xattr(raw):
            validated_known_attrs.add(attr)
            continue
        raise InputCacheError(
            f"refusing input cache path {display_path} with ACL attribute {attr!r}; "
            "remove ACLs (e.g. setfacl -b) so only the current user can access the cache"
        )
    try:
        names = listxattr(fd)
    except OSError as exc:
        if exc.errno in unsupported_errnos and not saw_xattr_lookup_supported:
            return
        raise InputCacheError(
            f"cannot enumerate xattrs on {display_path}: {exc}"
        ) from exc
    for name in names:
        if name in _LINUX_KNOWN_ACL_XATTRS:
            if name not in validated_known_attrs:
                raise InputCacheError(
                    f"refusing input cache path {display_path}: listed ACL attribute {name!r} could not be validated"
                )
            continue
        if name.startswith("system.") and "acl" in name.lower():
            raise InputCacheError(
                f"refusing input cache path {display_path} with unrecognized ACL attribute {name!r}"
            )


def _assert_no_darwin_fd_acls(fd: int, display_path: Path) -> None:
    """Fail closed if macOS `fd` carries any extended ACL entry (`ACL_TYPE_EXTENDED`)."""
    libc = _get_darwin_acl_libc()
    ctypes.set_errno(0)
    acl = libc.acl_get_fd_np(fd, _DARWIN_ACL_TYPE_EXTENDED)
    if not acl:
        err = ctypes.get_errno()
        if err in (errno.ENOENT, errno.EOPNOTSUPP, errno.ENOTSUP):
            return
        raise InputCacheError(
            f"cannot inspect macOS ACLs on {display_path}: errno {err} ({os.strerror(err)})"
        )
    try:
        entry = ctypes.c_void_p()
        ctypes.set_errno(0)
        rc = libc.acl_get_entry(acl, _DARWIN_ACL_FIRST_ENTRY, ctypes.byref(entry))
        if rc == 0:
            raise InputCacheError(
                f"refusing input cache path {display_path} with extended ACL entries; "
                "remove ACLs (e.g. chmod -N) so only the current user can access the cache"
            )
        err = ctypes.get_errno()
        # Apple's acl_get_entry: 0 = an entry exists; -1 with EINVAL = the first entry is absent (an empty ACL).
        # Every other (rc, errno) pair, including -1 with errno 0, is an inspection failure and fails closed.
        if not (rc == -1 and err == errno.EINVAL):
            raise InputCacheError(
                f"cannot inspect macOS ACL entries on {display_path}: acl_get_entry returned {rc}, "
                f"errno {err} ({os.strerror(err)})"
            )
    finally:
        libc.acl_free(acl)


def _assert_no_fd_acls(fd: int, display_path: Path) -> None:
    """Verify `fd` has no platform ACLs that could grant another principal access."""
    if sys.platform == "darwin":
        _assert_no_darwin_fd_acls(fd, display_path)
    elif sys.platform.startswith("linux"):
        _assert_no_linux_fd_acls(fd, display_path)
    else:
        raise InputCacheError(
            f"cannot verify absence of ACLs on unsupported platform {sys.platform!r} for {display_path}"
        )


def _assert_private_writer_fd(
    fd: int, display_path: Path, *, expect_dir: bool
) -> os.stat_result:
    """Establish an exclusive current-user-only writer boundary on pinned `fd`.

    Requires:
      1. Expected file type (directory or regular file) via `os.fstat(fd)`.
      2. Owned by the current effective UID (`st_uid == os.geteuid()`).
      3. No group or other POSIX permissions (`(mode & 0o077) == 0`; `0700` for dirs, `0600` for lock file).
      4. No platform ACLs (`_assert_no_fd_acls`) that could widen access or be inherited by stages.
    """
    try:
        st = os.fstat(fd)
    except OSError as exc:
        raise InputCacheError(f"cannot stat input cache path {display_path}: {exc}") from exc
    if expect_dir:
        if not stat.S_ISDIR(st.st_mode):
            raise InputCacheError(f"input cache path is not a directory: {display_path}")
    else:
        if not stat.S_ISREG(st.st_mode):
            raise InputCacheError(f"input cache lock is not a regular file: {display_path}")
    euid = os.geteuid()
    if st.st_uid != euid:
        raise InputCacheError(
            f"refusing input cache path owned by uid {st.st_uid} (expected current euid {euid}): {display_path}"
        )
    mode = stat.S_IMODE(st.st_mode)
    if (mode & 0o077) != 0:
        expected = "0700" if expect_dir else "0600"
        raise InputCacheError(
            f"refusing non-private input cache path {display_path} (mode {oct(mode)}); "
            f"expected owner-only permissions ({expected}) with no group/other access"
        )
    _assert_no_fd_acls(fd, display_path)
    return st


def _open_or_create_isolated_cache_dir_fd(
    input_cache_dir: Path,
    *,
    site_root: Path | None = None,
    site_root_fd: int | None = None,
) -> tuple[int, Path]:
    """Anchor existing ancestor, verify disjointness BEFORE any mkdir, and step via dir_fds."""
    resolved_target = assert_isolated_input_cache_path(
        input_cache_dir, site_root=site_root, site_root_fd=site_root_fd
    )
    # Find deepest existing ancestor without creating anything yet.
    missing_rev: list[str] = []
    probe = resolved_target
    while True:
        try:
            st = os.lstat(probe)
        except FileNotFoundError:
            if probe.parent == probe:
                raise InputCacheError(f"cannot locate existing ancestor for input cache {input_cache_dir}") from None
            missing_rev.append(probe.name)
            probe = probe.parent
            continue
        except OSError as exc:
            raise InputCacheError(f"cannot inspect input cache ancestor {probe}: {exc}") from exc
        if stat.S_ISLNK(st.st_mode):
            raise InputCacheError(f"input cache path component must not be a symlink: {probe}")
        if not stat.S_ISDIR(st.st_mode):
            raise InputCacheError(f"input cache path component is not a directory: {probe}")
        break

    missing_parts = list(reversed(missing_rev))
    cur_fd, cur_resolved = open_trusted_dir_fd(
        probe, label="input cache parent directory", nofollow=True
    )
    try:
        # Verify pinned existing ancestor is NOT inside site-private BEFORE any mkdir!
        _verify_cache_fd_disjoint_from_site(
            cur_fd,
            cur_resolved,
            site_root=site_root,
            site_root_fd=site_root_fd,
            allow_ancestor_of_site=bool(missing_parts),
        )
        site_id: tuple[int, int] | None = None
        if site_root_fd is not None:
            st_site = os.fstat(site_root_fd)
            site_id = (st_site.st_dev, st_site.st_ino)

        for idx, part in enumerate(missing_parts):
            next_display = cur_resolved / part
            is_last = idx == len(missing_parts) - 1
            try:
                os.mkdir(part, 0o700, dir_fd=cur_fd)
            except FileExistsError:
                pass
            except OSError as exc:
                raise InputCacheError(f"cannot create input cache directory {next_display}: {exc}") from exc
            next_fd = open_trusted_child_dir_fd(
                cur_fd,
                part,
                display_path=next_display,
                label="offline input cache directory",
                nofollow=True,
            )
            os.close(cur_fd)
            cur_fd = next_fd
            cur_resolved = next_display
            # Verify each created/traversed cache directory is strictly private & ACL-free before descending!
            st_cur = _assert_private_writer_fd(cur_fd, cur_resolved, expect_dir=True)
            if site_id is not None and (st_cur.st_dev, st_cur.st_ino) == site_id:
                raise InputCacheError(
                    f"input cache directory {cur_resolved} overlaps site-private directory "
                    f"({site_root or '<pinned site>'}); keep the offline input cache outside site-private"
                )
            if is_last:
                _verify_cache_fd_disjoint_from_site(
                    cur_fd,
                    cur_resolved,
                    site_root=site_root,
                    site_root_fd=site_root_fd,
                    allow_ancestor_of_site=False,
                )
        # Always enforce the exclusive writer boundary on the final pinned cache_fd (including pre-existing dirs).
        _assert_private_writer_fd(cur_fd, cur_resolved, expect_dir=True)
        return cur_fd, cur_resolved
    except BaseException:
        try:
            os.close(cur_fd)
        except OSError:
            pass
        raise


@contextlib.contextmanager
def _input_cache_lock(
    input_cache_dir: Path,
    *,
    site_root: Path | None = None,
    site_root_fd: int | None = None,
) -> Iterator[tuple[int, Path]]:
    """Pin `input_cache_dir` as `cache_fd`, enforce exclusive owner/mode/ACL boundary, and hold `.cache.lock`.

    Trust boundary & concurrency model:
      - `cache_fd` and `.cache.lock` are verified to be owned by `os.geteuid()`, have zero
        group/other POSIX permissions (`0700`/`0600`), and carry no platform ACLs BEFORE
        creating or promoting any stage directory. This prevents any other non-root principal
        from mutating entries inside `cache_fd`.
      - Advisory `flock(LOCK_EX)` on `.cache.lock` serializes cooperating same-UID writers.
        Processes running under the same UID (or `root`) share the caller's trust boundary.
    """
    cache_fd, resolved_cache = _open_or_create_isolated_cache_dir_fd(
        input_cache_dir, site_root=site_root, site_root_fd=site_root_fd
    )
    lock_fd: int | None = None
    try:
        flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
        lock_display = resolved_cache / ".cache.lock"
        try:
            lock_fd = os.open(".cache.lock", flags, 0o600, dir_fd=cache_fd)
        except OSError as exc:
            raise InputCacheError(
                f"cannot open input cache lock under {resolved_cache}: {exc}"
            ) from exc
        _assert_private_writer_fd(lock_fd, lock_display, expect_dir=False)
        fcntl.flock(lock_fd, fcntl.LOCK_EX)
        # Re-verify cache_fd privacy after acquiring the lock and before any staging writes.
        _assert_private_writer_fd(cache_fd, resolved_cache, expect_dir=True)
        yield cache_fd, resolved_cache
    finally:
        if lock_fd is not None:
            try:
                fcntl.flock(lock_fd, fcntl.LOCK_UN)
            finally:
                os.close(lock_fd)
        os.close(cache_fd)


def _verify_ref_ancestry(resolved_repo: Path, locked: LockedInput) -> None:
    """Gate-1 provenance check: verify `locked.rev` is an ancestor of `locked.ref` in `resolved_repo`."""
    candidates: list[str]
    if locked.ref.startswith("refs/"):
        candidates = [f"{locked.ref}^{{commit}}"]
    else:
        candidates = [f"refs/heads/{locked.ref}^{{commit}}", f"{locked.ref}^{{commit}}"]

    ref_commit: str | None = None
    last_err: InputCacheError | None = None
    for spec in candidates:
        try:
            ref_commit = _run_git_stdout(
                resolved_repo,
                ["rev-parse", "--verify", "--end-of-options", spec],
                label=f"resolve ref {locked.ref!r}",
            )
            break
        except InputCacheError as exc:
            last_err = exc
    if ref_commit is None:
        raise InputCacheError(
            f"pinned input {locked.name!r}: ref {locked.ref!r} not found in local repo {resolved_repo}"
        ) from last_err

    rc, out, err = _run_git_bounded(
        resolved_repo,
        ["merge-base", "--is-ancestor", "--", locked.rev, ref_commit],
        label=f"check ref ancestry for {locked.name!r}",
    )
    if rc == 1:
        raise InputCacheError(
            f"pinned input {locked.name!r}: rev {locked.rev} is NOT an ancestor of ref "
            f"{locked.ref!r} ({ref_commit}) in {resolved_repo} (change-process.md §2 rule 3)"
        )
    if rc != 0:
        detail = (err or out).decode("utf-8", errors="replace").strip()
        raise InputCacheError(
            f"pinned input {locked.name!r}: git merge-base failed (exit {rc}): {detail}"
        )


def _verify_existing_entry_in_fd(
    cache_fd: int, resolved_cache: Path, locked: LockedInput
) -> VerifiedCachedInput:
    assert locked.namespace is not None
    tree_display = resolved_cache / locked.tree
    tree_fd = open_trusted_child_dir_fd(
        cache_fd,
        locked.tree,
        display_path=tree_display,
        label=f"cached tree for foreign input {locked.namespace!r}",
        nofollow=True,
    )
    try:
        return verify_and_read_tree_fd(
            tree_fd,
            display_root=tree_display,
            expected_tree=locked.tree,
            namespace=locked.namespace,
            input_name=locked.name,
            rev=locked.rev,
        )
    finally:
        os.close(tree_fd)


def cache_input_from_local_git_repo(
    repo_path: Path,
    locked: LockedInput,
    input_cache_dir: Path,
    *,
    verify_ref: bool = False,
    site_root: Path | None = None,
    site_root_fd: int | None = None,
) -> VerifiedCachedInput:
    """Verify `locked` against local git repository `repo_path` and stage `<tree>` via `cache_fd`.

    Exclusive writer boundary & concurrency assumptions:
      - `_input_cache_lock` requires the pinned `cache_fd` (and `.cache.lock` / `stage_fd`) to be
        owned by the current effective UID, have zero group/other POSIX permissions (`0700`/`0600`),
        and carry no platform ACLs (macOS extended ACLs; Linux POSIX access/default, NFSv4, or
        RichACL xattrs) BEFORE creating or promoting any staging directory. This blocks other
        non-root principals from creating, replacing, or renaming entries inside `cache_fd`.
      - Advisory `flock(LOCK_EX)` on `.cache.lock` serializes cooperating same-UID writers.
        Same-UID processes (and `root`) share the caller's trust boundary and are assumed to
        cooperate via `.cache.lock`.

    Availability / recovery semantics (corrupt-entry repair):
      - Valid existing cache entries are never moved or disrupted.
      - When repairing an already-corrupt destination directory under `_input_cache_lock`,
        the untrusted old directory is quarantined without recursive deletion via a
        `cache_fd`-relative rename to a hidden `.corrupt-<tree12>-<rand>` sibling before
        the verified staging directory is renamed into place. This avoids crossing nested
        mount points or bind mounts and avoids unbounded traversal of untrusted trees.
      - Concurrent lock-free readers may transiently observe a missing entry during that
        brief repair window (never unauthenticated bytes), and an interrupted repair can
        be retried cleanly by re-running `tendcf lock cache-input`.
    """
    if locked.namespace is None:
        raise InputCacheError(
            f"site.lock input {locked.name!r} has no foreign namespace (only foreign inputs cache services.yml)"
        )
    _hash_factory(locked.tree)
    _hash_factory(locked.rev)
    if len(locked.rev) != len(locked.tree):
        raise InputCacheError(f"pinned input {locked.name!r}: rev/tree hash length mismatch")

    try:
        resolved_repo = repo_path.expanduser().resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise InputCacheError(f"cannot resolve local git repository {repo_path}: {exc}") from exc
    if not resolved_repo.is_dir():
        raise InputCacheError(f"local git repository path is not a directory: {resolved_repo}")

    # 1. Verify commit exists and its tree matches locked.tree exactly (strictly offline, no replace-objects).
    actual_rev = _run_git_stdout(
        resolved_repo,
        ["rev-parse", "--verify", "--end-of-options", f"{locked.rev}^{{commit}}"],
        label=f"verify commit {locked.rev}",
    )
    if not hmac.compare_digest(actual_rev, locked.rev):
        raise InputCacheError(
            f"pinned input {locked.name!r}: commit mismatch in {resolved_repo}: "
            f"got {actual_rev}, expected {locked.rev}"
        )
    actual_tree = _run_git_stdout(
        resolved_repo,
        ["rev-parse", "--verify", "--end-of-options", f"{locked.rev}^{{tree}}"],
        label=f"verify tree of {locked.rev}",
    )
    if not hmac.compare_digest(actual_tree, locked.tree):
        raise InputCacheError(
            f"pinned input {locked.name!r}: commit {locked.rev} in {resolved_repo} has tree "
            f"{actual_tree}, expected {locked.tree}"
        )
    if verify_ref:
        _verify_ref_ancestry(resolved_repo, locked)

    # 2. Enumerate raw tree entries & read raw blob objects directly (immune to .gitattributes/export-ignore).
    label = f"input {locked.name!r} tree {locked.tree}"
    blobs = _enumerate_raw_tree_blobs(
        resolved_repo, locked.tree, expected_hash_len=len(locked.tree), label=label
    )
    blob_payloads = _read_raw_git_blobs_batch(resolved_repo, blobs, label=label)

    # 3. Pin `cache_fd`, verify disjointness from site-private, and perform ALL writes via `cache_fd`!
    with _input_cache_lock(
        input_cache_dir, site_root=site_root, site_root_fd=site_root_fd
    ) as (cache_fd, resolved_cache):
        dest_display = resolved_cache / locked.tree
        try:
            dest_st = os.lstat(locked.tree, dir_fd=cache_fd)
        except FileNotFoundError:
            dest_st = None
        except OSError as exc:
            raise InputCacheError(f"cannot inspect cache destination {dest_display}: {exc}") from exc
        if dest_st is not None and stat.S_ISLNK(dest_st.st_mode):
            raise InputCacheError(f"refusing symlinked cache entry at {dest_display}")

        stage_name = f".stage-{locked.tree[:12]}-{secrets.token_hex(6)}"
        stage_display = resolved_cache / stage_name
        try:
            os.mkdir(stage_name, 0o700, dir_fd=cache_fd)
        except OSError as exc:
            raise InputCacheError(f"cannot create staging directory {stage_display}: {exc}") from exc

        stage_fd: int | None = None
        stage_id: tuple[int, int] | None = None
        owned_dirs: dict[tuple[str, ...], tuple[int, int]] = {}
        owned_files: dict[tuple[str, ...], tuple[int, int]] = {}
        quarantine_name: str | None = None
        promoted = False
        try:
            stage_fd = open_trusted_child_dir_fd(
                cache_fd,
                stage_name,
                display_path=stage_display,
                label=f"staged tree {locked.tree}",
                nofollow=True,
            )
            st_stage = _assert_private_writer_fd(stage_fd, stage_display, expect_dir=True)
            stage_id = (st_stage.st_dev, st_stage.st_ino)
            for mode_b, parts, raw in blob_payloads:
                _write_blob_under_dir_fd(
                    stage_fd,
                    stage_display,
                    parts,
                    mode_b,
                    raw,
                    label=label,
                    owned_dirs=owned_dirs,
                    owned_files=owned_files,
                )
            verify_and_read_tree_fd(
                stage_fd,
                display_root=stage_display,
                expected_tree=locked.tree,
                namespace=locked.namespace,
                input_name=locked.name,
                rev=locked.rev,
            )

            if dest_st is not None:
                try:
                    existing = _verify_existing_entry_in_fd(cache_fd, resolved_cache, locked)
                except LockfileError:
                    # Verify stage_name still points to our exact verified stage_id before promoting.
                    st_pre = os.lstat(stage_name, dir_fd=cache_fd)
                    if stat.S_ISLNK(st_pre.st_mode) or (st_pre.st_dev, st_pre.st_ino) != stage_id:
                        raise InputCacheError(
                            f"staging directory {stage_display} changed identity before promotion (refused)"
                        ) from None
                    # Quarantine untrusted corrupt entry WITHOUT recursive deletion (mount/bind-mount safe).
                    quarantine_name = f".corrupt-{locked.tree[:12]}-{secrets.token_hex(6)}"
                    os.rename(locked.tree, quarantine_name, src_dir_fd=cache_fd, dst_dir_fd=cache_fd)
                    os.rename(stage_name, locked.tree, src_dir_fd=cache_fd, dst_dir_fd=cache_fd)
                    promoted = True
                else:
                    return existing
            else:
                st_pre = os.lstat(stage_name, dir_fd=cache_fd)
                if stat.S_ISLNK(st_pre.st_mode) or (st_pre.st_dev, st_pre.st_ino) != stage_id:
                    raise InputCacheError(
                        f"staging directory {stage_display} changed identity before promotion (refused)"
                    )
                try:
                    os.rename(stage_name, locked.tree, src_dir_fd=cache_fd, dst_dir_fd=cache_fd)
                    promoted = True
                except OSError as exc:
                    if exc.errno in (errno.EEXIST, errno.ENOTEMPTY):
                        return _verify_existing_entry_in_fd(cache_fd, resolved_cache, locked)
                    raise InputCacheError(f"cannot promote cached tree {dest_display}: {exc}") from exc
        except BaseException:
            if quarantine_name is not None:
                try:
                    os.lstat(locked.tree, dir_fd=cache_fd)
                except FileNotFoundError:
                    try:
                        os.rename(quarantine_name, locked.tree, src_dir_fd=cache_fd, dst_dir_fd=cache_fd)
                    except OSError:
                        pass
            raise
        finally:
            if not promoted and stage_fd is not None and stage_id is not None:
                _cleanup_owned_stage_dir(
                    cache_fd,
                    stage_name,
                    stage_fd,
                    stage_id,
                    owned_dirs=owned_dirs,
                    owned_files=owned_files,
                )
            if stage_fd is not None:
                os.close(stage_fd)

        return _verify_existing_entry_in_fd(cache_fd, resolved_cache, locked)
