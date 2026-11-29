"""Offline content-addressed input cache and single-pass Git tree hash verifier.

Implements Step 6b (`docs/architecture/change-process.md` §2, §6):
  - **Strictly offline at compile time:** `tendcf compile` never touches the
    network. Pinned foreign inputs declared in `site.lock` are loaded from a
    local content-addressed cache directory (`$XDG_CACHE_HOME/tendcf/inputs/<tree>/`
    or explicit `--input-cache DIR`).
  - **Zero-TOCTOU single-pass verification:** walks `<input_cache>/<tree>/`
    strictly through anchored directory descriptors (`O_DIRECTORY | O_NOFOLLOW`
    on subdirectories, `O_RDONLY | O_NOFOLLOW | O_NONBLOCK` + `fstat` regular-file
    checks on leaves), computes the exact Git tree object hash (40-hex SHA-1 or
    64-hex SHA-256, matching Git's exact `100644`/`100755`/`40000` modes and
    directory-trailing-slash sort order), and captures `services.yml` bytes in
    memory during that exact same pass. Bytes are returned ONLY after
    `hmac.compare_digest(actual_tree, locked.tree)` succeeds.
  - **Safe offline local-git staging (`cache_input_from_local_git_repo`):**
    imports a pinned `LockedInput` from a local git repository/mirror (zero
    network access), verifying `rev^{commit}`, `rev^{tree} == locked.tree`,
    optional Gate-1 `rev` reachability from `ref` (`--verify-ref`), streaming
    `git archive --format=tar <tree>` with strict tar member hardening,
    re-verifying the staged tree via the pure-Python dir-fd verifier, and
    promoting atomically into `<input_cache>/<tree>/`.
"""

from __future__ import annotations

import contextlib
import fcntl
import hashlib
import hmac
import io
import os
import shutil
import stat
import subprocess
import tarfile
import tempfile
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

from .lockfile import (
    FOREIGN_IGNORED_FILES,
    GIT_HASH_RE,
    MAX_FOREIGN_SERVICES_BYTES,
    LockedInput,
    LockfileError,
    list_dir_fd_names,
    open_trusted_child_dir_fd,
    open_trusted_dir_fd,
)
from .workspace import cache_dir

INPUT_CACHE_SUBDIR = "inputs"
MAX_CACHED_TREE_FILES = 4096
MAX_CACHED_TREE_DEPTH = 32
MAX_CACHED_TREE_FILE_BYTES = 4 * 1024 * 1024  # 4 MiB per file
MAX_CACHED_TREE_TOTAL_BYTES = 32 * 1024 * 1024  # 32 MiB total tree payload
MAX_TAR_STREAM_BYTES = MAX_CACHED_TREE_TOTAL_BYTES * 2 + 1024 * 1024
GIT_SUBPROCESS_TIMEOUT = 30.0


class InputCacheError(LockfileError):
    """Offline pinned input cache lookup, tree hash verification, or staging failed closed."""


@dataclass(frozen=True)
class VerifiedCachedInput:
    """In-memory foreign `services.yml` bytes bound cryptographically to `locked.tree`."""

    namespace: str
    input_name: str
    rev: str
    tree: str
    services_path: Path
    services_bytes: bytes
    ignored_private_files: tuple[str, ...] = ()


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
    (or `site/services.yml`) bytes during that exact same read pass. Fails closed
    if the computed root hash differs from `expected_tree`, if any unsafe entry
    (symlink, FIFO, `.git`, empty dir, case-colliding sibling, size/file/depth
    overflow) is encountered, or if `services.yml` layout is missing/ambiguous.
    """
    hash_fn = _hash_factory(expected_tree)

    file_count = 0
    total_bytes = 0
    root_services: tuple[Path, bytes] | None = None
    sub_services: tuple[Path, bytes] | None = None
    wrong_case_root_services: str | None = None
    wrong_case_site_dir: str | None = None
    wrong_case_sub_services: str | None = None
    ignored_private: list[str] = []

    def _walk(cur_fd: int, cur_display: Path, rel_parts: tuple[str, ...]) -> bytes:
        nonlocal file_count, total_bytes, root_services, sub_services
        nonlocal wrong_case_root_services, wrong_case_site_dir, wrong_case_sub_services

        if len(rel_parts) > MAX_CACHED_TREE_DEPTH:
            raise InputCacheError(
                f"cached input {namespace!r} ({cur_display}): exceeds maximum tree depth of {MAX_CACHED_TREE_DEPTH}"
            )

        names = list_dir_fd_names(
            cur_fd, label=f"cached input {namespace!r}", display_dir=cur_display
        )
        if not names:
            raise InputCacheError(
                f"cached input {namespace!r} ({cur_display}): empty directory is not a valid Git tree"
            )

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
            if stat.S_ISDIR(st.st_mode):
                if rel_parts == () and name.lower() == "site" and name != "site":
                    wrong_case_site_dir = name
                if rel_parts == () and name == "services.yml":
                    raise InputCacheError(
                        f"cached input {namespace!r}: {entry_display} is a directory, expected regular file"
                    )
                if rel_parts == ("site",) and name == "services.yml":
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
                file_count += 1
                if file_count > MAX_CACHED_TREE_FILES:
                    raise InputCacheError(
                        f"cached input {namespace!r} ({display_root}): exceeds maximum of "
                        f"{MAX_CACHED_TREE_FILES} files"
                    )
                # Open once via O_NOFOLLOW | O_NONBLOCK and inspect mode via fstat on the exact fd.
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
                    mode_bytes = b"100755" if (fst.st_mode & 0o111) else b"100644"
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

                if rel_parts == ():
                    if name == "services.yml":
                        root_services = (entry_display, raw)
                    elif name.lower() == "services.yml":
                        wrong_case_root_services = name
                    elif name in FOREIGN_IGNORED_FILES:
                        ignored_private.append(str(entry_display))
                elif rel_parts == ("site",):
                    if name == "services.yml":
                        sub_services = (entry_display, raw)
                    elif name.lower() == "services.yml":
                        wrong_case_sub_services = name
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
    if root_services is not None and sub_services is not None:
        raise InputCacheError(
            f"pinned foreign input {namespace!r} ({display_root}): ambiguous layout: "
            "found services.yml in both root and site/; keep it in one location"
        )
    if root_services is not None:
        chosen_path, chosen_bytes = root_services
    elif sub_services is not None:
        chosen_path, chosen_bytes = sub_services
    else:
        raise InputCacheError(
            f"pinned foreign input {namespace!r} ({display_root}): no services.yml found "
            "(expected <tree>/services.yml or <tree>/site/services.yml)"
        )

    if len(chosen_bytes) > MAX_FOREIGN_SERVICES_BYTES:
        raise InputCacheError(
            f"pinned foreign input {namespace!r} ({chosen_path}): services.yml exceeds "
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


def _git_env() -> dict[str, str]:
    env = dict(os.environ)
    env["GIT_TERMINAL_PROMPT"] = "0"
    env["LC_ALL"] = "C"
    return env


def _run_git_stdout(repo_path: Path, args: list[str], *, label: str) -> str:
    cmd = ["git", "-C", str(repo_path), "-c", "protocol.ext.allow=never", *args]
    try:
        proc = subprocess.run(
            cmd,
            env=_git_env(),
            capture_output=True,
            text=True,
            timeout=GIT_SUBPROCESS_TIMEOUT,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise InputCacheError(f"failed running git for {label}: {exc}") from exc
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout or "").strip()
        raise InputCacheError(f"git {label} failed (exit {proc.returncode}): {detail}")
    return proc.stdout.strip()


def _run_git_archive_tar(repo_path: Path, tree_hash: str, *, label: str) -> bytes:
    cmd = [
        "git",
        "-C",
        str(repo_path),
        "-c",
        "protocol.ext.allow=never",
        "archive",
        "--format=tar",
        "--",
        tree_hash,
    ]
    try:
        proc = subprocess.Popen(
            cmd,
            env=_git_env(),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
    except OSError as exc:
        raise InputCacheError(f"failed spawning git archive for {label}: {exc}") from exc

    assert proc.stdout is not None and proc.stderr is not None
    chunks: list[bytes] = []
    total = 0
    try:
        while True:
            chunk = proc.stdout.read(65536)
            if not chunk:
                break
            total += len(chunk)
            if total > MAX_TAR_STREAM_BYTES:
                proc.kill()
                proc.wait(timeout=5.0)
                raise InputCacheError(
                    f"git archive stream for {label} exceeded {MAX_TAR_STREAM_BYTES} bytes"
                )
            chunks.append(chunk)
        stderr_bytes = proc.stderr.read(65536)
        rc = proc.wait(timeout=GIT_SUBPROCESS_TIMEOUT)
    except subprocess.TimeoutExpired as exc:
        proc.kill()
        proc.wait(timeout=5.0)
        raise InputCacheError(f"git archive timed out for {label}") from exc
    except BaseException:
        try:
            proc.kill()
            proc.wait(timeout=5.0)
        except Exception:  # noqa: BLE001
            pass
        raise

    if rc != 0:
        err_text = stderr_bytes.decode("utf-8", errors="replace").strip()
        raise InputCacheError(f"git archive for {label} failed (exit {rc}): {err_text}")
    return b"".join(chunks)


def _extract_tar_to_staging(tar_bytes: bytes, stage_dir: Path, *, label: str) -> None:
    """Safely extract regular files & dirs from a `git archive` tar stream into `stage_dir`."""
    try:
        tf = tarfile.open(fileobj=io.BytesIO(tar_bytes), mode="r:")
    except (tarfile.TarError, OSError) as exc:
        raise InputCacheError(f"invalid git archive tar stream for {label}: {exc}") from exc

    create_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    seen_folded_by_dir: dict[tuple[str, ...], dict[str, str]] = {}
    file_count = 0
    total_bytes = 0

    with tf:
        for member in tf.getmembers():
            raw_name = member.name
            if not raw_name or "\x00" in raw_name or raw_name.startswith("/"):
                raise InputCacheError(f"{label}: unsafe tar member path {raw_name!r}")
            cleaned = raw_name.rstrip("/")
            if not cleaned:
                continue
            parts = tuple(cleaned.split("/"))
            if any(p in ("", ".", "..") for p in parts):
                raise InputCacheError(f"{label}: path traversal in tar member {raw_name!r}")
            if any(p.casefold() == ".git" for p in parts):
                raise InputCacheError(f"{label}: forbidden '.git' entry in tar member {raw_name!r}")
            if len(parts) > MAX_CACHED_TREE_DEPTH + 1:
                raise InputCacheError(
                    f"{label}: tar member {raw_name!r} exceeds maximum depth of {MAX_CACHED_TREE_DEPTH}"
                )

            if member.issym() or member.islnk() or member.isdev() or member.isfifo():
                raise InputCacheError(
                    f"{label}: unsupported non-regular tar member {raw_name!r} "
                    "(symlinks, hardlinks, FIFOs, and devices are forbidden in cached inputs)"
                )
            if not (member.isdir() or member.isreg()):
                raise InputCacheError(f"{label}: unsupported tar member type for {raw_name!r}")

            # Register every ancestor and leaf component for cross-OS case-collision refusal.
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

            dest = stage_dir.joinpath(*parts)
            try:
                if member.isdir():
                    dest.mkdir(parents=True, mode=0o700, exist_ok=True)
                    continue

                file_count += 1
                if file_count > MAX_CACHED_TREE_FILES:
                    raise InputCacheError(
                        f"{label}: archive exceeds maximum of {MAX_CACHED_TREE_FILES} files"
                    )
                if member.size > MAX_CACHED_TREE_FILE_BYTES:
                    raise InputCacheError(
                        f"{label}: archive member {raw_name!r} exceeds {MAX_CACHED_TREE_FILE_BYTES} bytes"
                    )
                total_bytes += member.size
                if total_bytes > MAX_CACHED_TREE_TOTAL_BYTES:
                    raise InputCacheError(
                        f"{label}: total extracted archive size exceeds {MAX_CACHED_TREE_TOTAL_BYTES} bytes"
                    )

                dest.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
                extracted = tf.extractfile(member)
                if extracted is None:
                    raise InputCacheError(f"{label}: cannot extract regular file {raw_name!r}")
                with extracted:
                    data = extracted.read(MAX_CACHED_TREE_FILE_BYTES + 1)
                if len(data) > MAX_CACHED_TREE_FILE_BYTES:
                    raise InputCacheError(
                        f"{label}: archive member {raw_name!r} exceeded {MAX_CACHED_TREE_FILE_BYTES} bytes"
                    )
                file_mode = 0o700 if (member.mode & 0o111) else 0o600
                try:
                    out_fd = os.open(dest, create_flags, file_mode)
                except FileExistsError as exc:
                    raise InputCacheError(
                        f"{label}: duplicate or colliding file {raw_name!r} in archive"
                    ) from exc
                try:
                    fh = os.fdopen(out_fd, "wb")
                except BaseException:
                    os.close(out_fd)
                    dest.unlink(missing_ok=True)
                    raise
                with fh:
                    fh.write(data)
                    os.fchmod(fh.fileno(), file_mode)
            except OSError as exc:
                raise InputCacheError(f"{label}: failed extracting tar member {raw_name!r}: {exc}") from exc


@contextlib.contextmanager
def _input_cache_lock(input_cache_dir: Path) -> Iterator[None]:
    """Serialize promotions inside `input_cache_dir` via a private `O_NOFOLLOW` lockfile."""
    if input_cache_dir.is_symlink():
        raise InputCacheError(f"refusing symlinked input cache directory: {input_cache_dir}")
    try:
        input_cache_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    except OSError as exc:
        raise InputCacheError(f"cannot create input cache directory {input_cache_dir}: {exc}") from exc

    dir_fd, _ = open_trusted_dir_fd(
        input_cache_dir, label="offline input cache directory", nofollow=True
    )
    lock_fd: int | None = None
    try:
        flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
        try:
            lock_fd = os.open(".cache.lock", flags, 0o600, dir_fd=dir_fd)
        except OSError as exc:
            raise InputCacheError(
                f"cannot open input cache lock under {input_cache_dir}: {exc}"
            ) from exc
        st = os.fstat(lock_fd)
        if not stat.S_ISREG(st.st_mode):
            raise InputCacheError(f"input cache lock under {input_cache_dir} is not a regular file")
        fcntl.flock(lock_fd, fcntl.LOCK_EX)
        yield
    finally:
        if lock_fd is not None:
            try:
                fcntl.flock(lock_fd, fcntl.LOCK_UN)
            finally:
                os.close(lock_fd)
        os.close(dir_fd)


def _verify_ref_ancestry(repo_path: Path, locked: LockedInput) -> None:
    """Gate-1 provenance check: verify `locked.rev` is an ancestor of `locked.ref` in `repo_path`."""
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
                repo_path,
                ["rev-parse", "--verify", "--end-of-options", spec],
                label=f"resolve ref {locked.ref!r}",
            )
            break
        except InputCacheError as exc:
            last_err = exc
    if ref_commit is None:
        raise InputCacheError(
            f"pinned input {locked.name!r}: ref {locked.ref!r} not found in local repo {repo_path}"
        ) from last_err

    cmd = [
        "git",
        "-C",
        str(repo_path),
        "-c",
        "protocol.ext.allow=never",
        "merge-base",
        "--is-ancestor",
        "--",
        locked.rev,
        ref_commit,
    ]
    try:
        proc = subprocess.run(
            cmd,
            env=_git_env(),
            capture_output=True,
            text=True,
            timeout=GIT_SUBPROCESS_TIMEOUT,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise InputCacheError(f"failed checking ref ancestry for {locked.name!r}: {exc}") from exc
    if proc.returncode == 1:
        raise InputCacheError(
            f"pinned input {locked.name!r}: rev {locked.rev} is NOT an ancestor of ref "
            f"{locked.ref!r} ({ref_commit}) in {repo_path} (change-process.md §2 rule 3)"
        )
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout or "").strip()
        raise InputCacheError(
            f"pinned input {locked.name!r}: git merge-base failed (exit {proc.returncode}): {detail}"
        )


def cache_input_from_local_git_repo(
    repo_path: Path,
    locked: LockedInput,
    input_cache_dir: Path,
    *,
    verify_ref: bool = False,
) -> VerifiedCachedInput:
    """Verify `locked` against local git repository `repo_path` and atomically cache `<tree>`."""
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

    # 1. Verify commit exists and its tree matches locked.tree exactly.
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

    # 2. Export tree via bounded tar stream, extract safely into a private staging dir, and re-verify.
    tar_bytes = _run_git_archive_tar(
        resolved_repo, locked.tree, label=f"input {locked.name!r} tree {locked.tree}"
    )

    assert_isolated_input_cache_path(input_cache_dir)
    with _input_cache_lock(input_cache_dir):
        resolved_cache = input_cache_dir.resolve(strict=True)
        dest_dir = resolved_cache / locked.tree
        if dest_dir.is_symlink():
            raise InputCacheError(f"refusing symlinked cache entry at {dest_dir}")

        stage_dir = Path(
            tempfile.mkdtemp(prefix=f".stage-{locked.tree[:12]}-", dir=str(resolved_cache))
        )
        os.chmod(stage_dir, 0o700)
        backup_dir: Path | None = None
        try:
            _extract_tar_to_staging(
                tar_bytes, stage_dir, label=f"input {locked.name!r} tree {locked.tree}"
            )
            stage_fd, stage_resolved = open_trusted_dir_fd(
                stage_dir, label=f"staged tree {locked.tree}", nofollow=True
            )
            try:
                verify_and_read_tree_fd(
                    stage_fd,
                    display_root=stage_resolved,
                    expected_tree=locked.tree,
                    namespace=locked.namespace,
                    input_name=locked.name,
                    rev=locked.rev,
                )
            finally:
                os.close(stage_fd)

            if dest_dir.exists():
                # Keep an already-valid entry untouched; atomically replace a corrupt one.
                try:
                    existing = read_verified_cached_foreign_input(
                        resolved_cache, locked, nofollow_cache_root=True
                    )
                except InputCacheError:
                    backup_dir = Path(
                        tempfile.mkdtemp(
                            prefix=f".replace-{locked.tree[:12]}-", dir=str(resolved_cache)
                        )
                    )
                    backup_dir.rmdir()
                    os.replace(dest_dir, backup_dir)
                    os.replace(stage_dir, dest_dir)
                else:
                    shutil.rmtree(stage_dir, ignore_errors=True)
                    return existing
            else:
                os.replace(stage_dir, dest_dir)
        except BaseException:
            if backup_dir is not None and backup_dir.exists() and not dest_dir.exists():
                try:
                    os.replace(backup_dir, dest_dir)
                except OSError:
                    pass
            shutil.rmtree(stage_dir, ignore_errors=True)
            raise
        else:
            if backup_dir is not None and backup_dir.exists():
                if backup_dir.is_dir() and not backup_dir.is_symlink():
                    shutil.rmtree(backup_dir, ignore_errors=True)
                else:
                    backup_dir.unlink(missing_ok=True)

        return read_verified_cached_foreign_input(
            resolved_cache, locked, nofollow_cache_root=True
        )
