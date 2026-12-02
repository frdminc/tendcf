#!/usr/bin/env python3
"""Pure-stdlib Stage 4 Schema v11 device-validator primitives (frdminc/tendcf#156 PR B2).

Runs under `python3 -I -S -W error` with zero third-party dependencies and is
lazily loaded by `tools/tendcf_validate.py` ONLY when Schema v11 releases or
`doctor` run (keeping standalone v9 installs and 4-file verifier bundles 100%
self-contained).

Implements:
  1. Quarantine/retain content verification (`verify_and_quarantine_v11_targets`):
     verifies every required TUF blob (`targets/blobs/sha256-<hex>`) and
     deterministic `artifact-tree` archive (`targets/trees/sha256-<hex>.tar`)
     against exact signed length, SHA-256, `file_count`, safe UCD 14.0/NFC
     repertoire, Darwin-casefold uniqueness, and declared `symlink` relpaths,
     staging unapproved content strictly under `<state_dir>/quarantine/`.
  2. Deterministic generation extraction & blob promotion
     (`stage_v11_release_content`): promotes verified blobs to
     `<state_dir>/blobs/sha256-<hex>` (`0444`) and extracts verified
     `artifact-tree` tarballs via `dir_fd` + `O_NOFOLLOW` into immutable
     `<state_dir>/generations/sha256-<hex>/` (`0555`/`0444`, zero setuid/
     setgid/sticky, zero hardlinks/symlinks) with full post-extract digest
     re-verification before atomic activation.
  3. Unified UTF-8 briefing renderer (`render_v11_briefing_annotations`):
     renders bounded deterministic unified diffs between retained baseline and
     quarantined proposed files/trees (O-1, G-2), labels every `dev_path`
     symlink with literal `"content not bound"` (G-4), and labels every
     dropped generation-bound symlink with literal
     `"will be removed (skipped if repointed)"` (D5) prior to `briefing_sha256`
     hashing (O-2).
  4. Normative Darwin `O_NOFOLLOW` + `F_GETPATH` / `(st_dev, st_ino)` parent
     resolution (`open_parent_nofollow_verified`): defeats intermediate symlink
     aliasing (`~/foo -> ~/.ssh`), verifies kernel-canonical paths on macOS via
     `fcntl.F_GETPATH`, and blocks any path aliasing validator state or
     escalating from ordinary to privileged.
  5. Safe user-scope actuation, `managed-links.tsv` double-lock, D5 convergent
     sweep (`activate -> sweep -> ledger -> GC`), `<state_dir>/backups/` (G-5),
     `overwrite` refusing real directories (M7), and G-6 symlink-only tombstones.
  6. Read-only `doctor` (`run_v11_doctor`): zero-mutation live drift, orphan,
     and target-based `comprehensive` extra-managed-link audit (`exit 0` / `1`).
"""

from __future__ import annotations

import datetime
import difflib
import errno
import fcntl
import hashlib
import hmac
import importlib.util
import io
import os
import re
import secrets
import shutil
import stat
import sys
import tarfile
from dataclasses import dataclass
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
MAX_BRIEFING_TOTAL_DIFF_BYTES = 128 * 1024
MAX_MANAGED_LINKS_BYTES = 8 * 1024 * 1024
MAX_TREE_MEMBERS = 65536
MAX_TREE_DEPTH = 64
GEN_DIR_BASENAME_RE = re.compile(r"^sha256-([0-9a-f]{64})\Z")
BLOB_BASENAME_RE = re.compile(r"^sha256-([0-9a-f]{64})\Z")

DEV_PATH_UNBOUND_LABEL = "content not bound"
SWEEP_REMOVAL_LABEL = "will be removed (skipped if repointed)"
MANAGED_LINKS_HEADER = "# tendcf-managed-links-v1\tdest_path\tdomain\ttree_id\ttree_sha256\trelpath\texpected_target"

_F_GETPATH = getattr(fcntl, "F_GETPATH", 50 if sys.platform == "darwin" else None)
_F_FULLFSYNC = getattr(fcntl, "F_FULLFSYNC", 51 if sys.platform == "darwin" else None)
_O_DIR_NOFOLLOW = (
    os.O_RDONLY
    | getattr(os, "O_DIRECTORY", 0)
    | getattr(os, "O_NOFOLLOW", 0)
    | getattr(os, "O_CLOEXEC", 0)
)
_O_FILE_NOFOLLOW = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)


# ---------------------------------------------------------------------------
# Durability & dirfd helpers
# ---------------------------------------------------------------------------


def _fsync_fd(fd: int) -> None:
    if sys.platform == "darwin" and _F_FULLFSYNC is not None:
        try:
            fcntl.fcntl(fd, _F_FULLFSYNC)
            return
        except OSError:
            pass
    os.fsync(fd)


def _fsync_dir_path(path: Path) -> None:
    fd = os.open(os.fspath(path), _O_DIR_NOFOLLOW)
    try:
        _fsync_fd(fd)
    finally:
        os.close(fd)


def _ensure_private_dir(parent: Path, name: str, *, mode: int = 0o700) -> Path:
    parent_fd = os.open(os.fspath(parent), _O_DIR_NOFOLLOW)
    try:
        try:
            os.mkdir(name, mode, dir_fd=parent_fd)
            _fsync_fd(parent_fd)
        except FileExistsError:
            pass
        child_fd = os.open(name, _O_DIR_NOFOLLOW, dir_fd=parent_fd)
        try:
            st = os.fstat(child_fd)
            if not stat.S_ISDIR(st.st_mode):
                raise V11Stage4Error(f"{parent / name} is not a directory", code="integrity_error")
            if st.st_uid != os.geteuid() or (st.st_mode & 0o022):
                raise V11Stage4Error(f"{parent / name} has untrusted owner or group/world write bits", code="integrity_error")
        finally:
            os.close(child_fd)
    finally:
        os.close(parent_fd)
    return parent / name


def _atomic_write_bytes_in_dir(dir_path: Path, filename: str, data: bytes, *, mode: int = 0o444) -> Path:
    if "/" in filename or filename in ("", ".", ".."):
        raise V11Stage4Error(f"invalid filename {filename!r}", code="invalid_path")
    dfd = os.open(os.fspath(dir_path), _O_DIR_NOFOLLOW)
    tmp_name = f".tmp-{filename}-{os.getpid()}-{secrets.token_hex(6)}"
    try:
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
    finally:
        os.close(dfd)
    return dir_path / filename


def _read_regular_file_at_dfd(dfd: int, filename: str, *, max_bytes: int, label: str | None = None) -> bytes:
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
        return b"".join(chunks)
    finally:
        os.close(fd)


def _read_regular_file_nofollow(
    dir_path: Path, filename: str, *, max_bytes: int, require_owned_dir: bool = False
) -> bytes:
    dfd = os.open(os.fspath(dir_path), _O_DIR_NOFOLLOW)
    try:
        if require_owned_dir:
            dst = os.fstat(dfd)
            if not stat.S_ISDIR(dst.st_mode) or dst.st_uid != os.geteuid() or (dst.st_mode & 0o022):
                raise V11Stage4Error(f"{dir_path} has untrusted owner or group/world write bits", code="integrity_error")
        return _read_regular_file_at_dfd(dfd, filename, max_bytes=max_bytes, label=os.fspath(dir_path / filename))
    finally:
        os.close(dfd)


def _fchmod_regular_file_at_dfd(dfd: int, filename: str, mode: int, *, label: str | None = None) -> None:
    desc = label or filename
    fd = os.open(filename, _O_FILE_NOFOLLOW, dir_fd=dfd)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
            raise V11Stage4Error(f"{desc} is not a single-link regular file", code="integrity_error")
        os.fchmod(fd, mode)
    finally:
        os.close(fd)


def _rmtree_readonly_safe(path: Path) -> None:
    """Remove a directory tree owned by us even when dirs/files are mode 0555/0444."""
    if not os.path.lexists(os.fspath(path)):
        return
    st = os.lstat(os.fspath(path))
    if not stat.S_ISDIR(st.st_mode):
        os.unlink(os.fspath(path))
        return
    os.chmod(os.fspath(path), 0o700)
    for root, dirs, files in os.walk(os.fspath(path), topdown=True, followlinks=False):
        os.chmod(root, 0o700)
        for d in dirs:
            dp = os.path.join(root, d)
            if not os.path.islink(dp):
                os.chmod(dp, 0o700)
        for f in files:
            fp = os.path.join(root, f)
            if not os.path.islink(fp):
                os.chmod(fp, 0o600)
    shutil.rmtree(os.fspath(path))


# ---------------------------------------------------------------------------
# 1. Deterministic `artifact-tree` archive validation & parsing
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ParsedTreeArchive:
    sha256_prefixed: str
    sha256_hex: str
    tar_bytes: bytes
    files: dict[str, tuple[int, bytes]]  # relpath -> (sanitized_mode, content_bytes)
    dirs: tuple[str, ...]


def parse_and_validate_tree_archive(
    tar_bytes: bytes,
    *,
    expected_sha256: str,
    expected_file_count: int,
    expected_total_bytes: int,
    required_relpaths: Collection[str] = (),
) -> ParsedTreeArchive:
    """Strictly parse and validate a deterministic v11 `artifact-tree` tar archive."""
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

    files: dict[str, tuple[int, bytes]] = {}
    dirs_set: set[str] = set()
    seen_norm: dict[str, str] = {}
    extracted_total = 0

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
            if member.linkname or (member.mode & 0o7000):
                raise V11Stage4Error(
                    f"artifact-tree member {member.name!r} has forbidden linkname or special mode bits",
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

            norm_rel = _V11C.darwin_norm_key("/" + raw_name)
            if norm_rel in seen_norm:
                raise V11Stage4Error(
                    f"duplicate or Darwin-casefold-colliding tree member {raw_name!r} vs {seen_norm[norm_rel]!r}",
                    code="tar_unsafe",
                )
            seen_norm[norm_rel] = raw_name

            if member.isdir():
                dirs_set.add(raw_name)
                parts = raw_name.split("/")
                for idx in range(1, len(parts)):
                    dirs_set.add("/".join(parts[:idx]))
                continue

            if member.size < 0 or member.size > _V11C.MAX_TREE_ARCHIVE_BYTES:
                raise V11Stage4Error(f"tree member {raw_name!r} size {member.size} out of bounds", code="tar_unsafe")
            extracted_total += member.size
            if extracted_total > _V11C.MAX_TREE_ARCHIVE_BYTES:
                raise V11Stage4Error("extracted artifact-tree bytes exceed 512 MiB cap", code="tar_unsafe")

            ef = tf.extractfile(member)
            if ef is None:
                raise V11Stage4Error(f"cannot read tree member {raw_name!r}", code="tar_unsafe")
            payload = ef.read(member.size + 1)
            if len(payload) != member.size:
                raise V11Stage4Error(f"tree member {raw_name!r} truncated or oversized", code="tar_unsafe")

            # Strip all write bits and setuid/setgid/sticky bits; preserve owner-exec bit only.
            sanitized_mode = 0o555 if (member.mode & 0o100) else 0o444
            files[raw_name] = (sanitized_mode, payload)

            # Register implicit parent directories so relpaths targeting dirs validate cleanly.
            parts = raw_name.split("/")
            for idx in range(1, len(parts)):
                dirs_set.add("/".join(parts[:idx]))

    # Reject file/directory path collisions (e.g. file "a" and file "a/b").
    for fpath in files:
        if fpath in dirs_set:
            raise V11Stage4Error(f"tree path {fpath!r} collides as both file and directory", code="tar_unsafe")

    if len(files) != expected_file_count:
        raise V11Stage4Error(
            f"tree regular file count {len(files)} != declared file_count {expected_file_count}",
            code="tree_file_count_mismatch",
        )

    for rel in required_relpaths:
        if rel not in files and rel not in dirs_set:
            raise V11Stage4Error(
                f"declared symlink relpath {rel!r} does not exist in artifact-tree {expected_sha256}",
                code="missing_tree_relpath",
            )

    return ParsedTreeArchive(
        sha256_prefixed=expected_sha256,
        sha256_hex=expected_hex,
        tar_bytes=tar_bytes,
        files=files,
        dirs=tuple(sorted(dirs_set)),
    )


# ---------------------------------------------------------------------------
# 2. Quarantine & Retain Content Store (O-1 / D3 / G-2)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class QuarantinedV11Release:
    blobs: dict[str, bytes]  # "sha256:<hex>" -> verified bytes
    trees: dict[str, ParsedTreeArchive]  # "sha256:<hex>" -> parsed & verified archive
    quarantine_blob_paths: dict[str, str]
    quarantine_tree_paths: dict[str, str]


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
                prev_fc, prev_tb, rels = tree_refs[tsha]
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
    """Verify all TUF-signed v11 blobs & artifact-trees and optionally stage into `<state_dir>/quarantine/`."""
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
    blobs_map: dict[str, bytes] = {}
    trees_map: dict[str, ParsedTreeArchive] = {}
    q_blob_paths: dict[str, str] = {}
    q_tree_paths: dict[str, str] = {}

    q_blobs_dir: Path | None = None
    q_trees_dir: Path | None = None
    if write_quarantine:
        q_root = _ensure_private_dir(state_dir, "quarantine", mode=0o700)
        q_blobs_dir = _ensure_private_dir(q_root, "blobs", mode=0o700)
        q_trees_dir = _ensure_private_dir(q_root, "trees", mode=0o700)

    for bsha, size_bytes in sorted(blob_refs.items()):
        bhex = bsha.split(":", 1)[1]
        tpath = f"targets/blobs/sha256-{bhex}"
        tentry = targets_map[tpath]
        try:
            raw = _TUF.read_file_in_dir_nofollow(
                release_dir,
                ("targets", "blobs", f"sha256-{bhex}"),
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
        blobs_map[bsha] = raw
        if q_blobs_dir is not None:
            qp = _atomic_write_bytes_in_dir(q_blobs_dir, f"sha256-{bhex}", raw, mode=0o444)
            q_blob_paths[bsha] = os.fspath(qp)

    for tsha, (fc, tb, req_rels) in sorted(tree_refs.items()):
        thex = tsha.split(":", 1)[1]
        tpath = f"targets/trees/sha256-{thex}.tar"
        tentry = targets_map[tpath]
        try:
            raw = _TUF.read_file_in_dir_nofollow(
                release_dir,
                ("targets", "trees", f"sha256-{thex}.tar"),
                max_bytes=tentry.length,
                label=tpath,
            )
        except _TUF.TufReleaseError as exc:
            raise V11Stage4Error(str(exc), code="tree_read_error") from exc
        if len(raw) != tentry.length:
            raise V11Stage4Error(f"tree {tpath} length {len(raw)} != signed {tentry.length}", code="tree_size_mismatch")
        parsed = parse_and_validate_tree_archive(
            raw,
            expected_sha256=tsha,
            expected_file_count=fc,
            expected_total_bytes=tb,
            required_relpaths=req_rels,
        )
        trees_map[tsha] = parsed
        if q_trees_dir is not None:
            qp = _atomic_write_bytes_in_dir(q_trees_dir, f"sha256-{thex}.tar", raw, mode=0o444)
            q_tree_paths[tsha] = os.fspath(qp)

    return QuarantinedV11Release(
        blobs=blobs_map,
        trees=trees_map,
        quarantine_blob_paths=q_blob_paths,
        quarantine_tree_paths=q_tree_paths,
    )


# ---------------------------------------------------------------------------
# 3. Deterministic generation extraction & blob promotion
# ---------------------------------------------------------------------------


def _verify_extracted_generation_dir(gen_dir: Path, parsed: ParsedTreeArchive) -> None:
    """Re-verify every dir, file, mode, and exact file set of an extracted immutable generation dir via dir_fd."""
    found_files: set[str] = set()
    found_dirs: set[str] = set()
    euid = os.geteuid()
    try:
        root_fd = os.open(os.fspath(gen_dir), _O_DIR_NOFOLLOW)
    except OSError as exc:
        raise V11Stage4Error(f"generation dir {gen_dir} missing or symlinked: {exc}", code="generation_tampered") from exc

    def _walk_dfd(dfd: int, prefix: str, depth: int) -> None:
        if depth > MAX_TREE_DEPTH:
            raise V11Stage4Error("generation dir exceeds max depth", code="generation_tampered")
        dst = os.fstat(dfd)
        if not stat.S_ISDIR(dst.st_mode) or dst.st_uid != euid or (dst.st_mode & 0o7777) != 0o555:
            raise V11Stage4Error(
                f"generation dir {prefix or '.'!r} has unsafe owner/mode {oct(dst.st_mode)}",
                code="generation_tampered",
            )
        for name in sorted(os.listdir(dfd)):
            rel = f"{prefix}/{name}" if prefix else name
            try:
                cst = os.lstat(name, dir_fd=dfd)
            except OSError as exc:
                raise V11Stage4Error(f"cannot lstat generation member {rel!r}: {exc}", code="generation_tampered") from exc
            if stat.S_ISLNK(cst.st_mode):
                raise V11Stage4Error(f"unexpected symlink {rel!r} inside generation dir", code="generation_tampered")
            if stat.S_ISDIR(cst.st_mode):
                if rel not in parsed.dirs:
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
                if rel not in parsed.files:
                    raise V11Stage4Error(f"unexpected extra file {rel!r} in generation dir", code="generation_tampered")
                exp_mode, exp_bytes = parsed.files[rel]
                if (cst.st_mode & 0o7777) != exp_mode:
                    raise V11Stage4Error(f"generation file {rel!r} mode mismatch", code="generation_tampered")
                actual_bytes = _read_regular_file_at_dfd(dfd, name, max_bytes=len(exp_bytes) + 1, label=rel)
                if len(actual_bytes) != len(exp_bytes) or not hmac.compare_digest(
                    hashlib.sha256(actual_bytes).digest(), hashlib.sha256(exp_bytes).digest()
                ):
                    raise V11Stage4Error(f"generation file {rel!r} digest mismatch", code="generation_tampered")
                found_files.add(rel)
            else:
                raise V11Stage4Error(f"unexpected special entry {rel!r} in generation dir", code="generation_tampered")

    try:
        _walk_dfd(root_fd, "", 0)
    finally:
        os.close(root_fd)

    if found_files != set(parsed.files.keys()) or found_dirs != set(parsed.dirs):
        raise V11Stage4Error("extracted generation file/dir set does not match archive", code="generation_tampered")


def extract_tree_to_generation_dir(state_dir: Path, parsed: ParsedTreeArchive) -> Path:
    """Deterministically extract `parsed` into `<state_dir>/generations/sha256-<hex>/` (`0555`/`0444`)."""
    gens_root = _ensure_private_dir(state_dir, "generations", mode=0o755)
    # Keep state_dir/generations owned by euid with no group/world write bits;
    # 0755 allows user-scope symlinks pointing into generations to traverse cleanly.
    gen_name = f"sha256-{parsed.sha256_hex}"
    final_dir = gens_root / gen_name
    if os.path.lexists(os.fspath(final_dir)):
        _verify_extracted_generation_dir(final_dir, parsed)
        return final_dir

    tmp_name = f".tmp-{gen_name}-{os.getpid()}-{secrets.token_hex(6)}"
    tmp_dir = gens_root / tmp_name
    gens_dfd = os.open(os.fspath(gens_root), _O_DIR_NOFOLLOW)
    try:
        os.mkdir(tmp_name, 0o700, dir_fd=gens_dfd)
        try:
            # Create directories top-down with 0o700 while populating.
            for rel_d in sorted(parsed.dirs, key=lambda s: (s.count("/"), s)):
                parts = rel_d.split("/")
                cur_fd = os.open(tmp_name, _O_DIR_NOFOLLOW, dir_fd=gens_dfd)
                try:
                    for part in parts:
                        try:
                            os.mkdir(part, 0o700, dir_fd=cur_fd)
                        except FileExistsError:
                            pass
                        nxt_fd = os.open(part, _O_DIR_NOFOLLOW, dir_fd=cur_fd)
                        os.close(cur_fd)
                        cur_fd = nxt_fd
                finally:
                    os.close(cur_fd)

            # Write regular files strictly via O_NOFOLLOW + O_EXCL + fsync + readonly mode.
            for rel_f, (fmode, payload) in sorted(parsed.files.items()):
                parts = rel_f.split("/")
                cur_fd = os.open(tmp_name, _O_DIR_NOFOLLOW, dir_fd=gens_dfd)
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
                        view = memoryview(payload)
                        off = 0
                        while off < len(view):
                            n = os.write(ffd, view[off:])
                            if n <= 0:
                                raise OSError(errno.EIO, "short write")
                            off += n
                        os.fchmod(ffd, fmode)
                        _fsync_fd(ffd)
                    finally:
                        os.close(ffd)
                    _fsync_fd(cur_fd)
                finally:
                    os.close(cur_fd)

            # Seal all directories bottom-up to 0o555 (immutable read-only tree).
            for rel_d in sorted(parsed.dirs, key=lambda s: (-s.count("/"), s)):
                os.chmod(os.fspath(tmp_dir / rel_d), 0o555)
            os.chmod(os.fspath(tmp_dir), 0o555)

            # Re-verify every extracted file BEFORE atomic publish into generations/sha256-<hex>/.
            _verify_extracted_generation_dir(tmp_dir, parsed)

            try:
                os.rename(tmp_name, gen_name, src_dir_fd=gens_dfd, dst_dir_fd=gens_dfd)
                _fsync_fd(gens_dfd)
            except OSError:
                if os.path.lexists(os.fspath(final_dir)):
                    _verify_extracted_generation_dir(final_dir, parsed)
                    _rmtree_readonly_safe(tmp_dir)
                else:
                    raise
        except BaseException:
            _rmtree_readonly_safe(tmp_dir)
            raise
    finally:
        os.close(gens_dfd)

    return final_dir


def stage_v11_release_content(
    state_dir: Path,
    quarantined: QuarantinedV11Release,
) -> tuple[dict[str, str], dict[str, str]]:
    """Promote verified blobs and extract verified trees into active content store for projection.

    Returns `(staged_blobs, staged_trees)` with exact `sha256-<hex>` basenames strictly
    contained inside `state_dir`.
    """
    blobs_root = _ensure_private_dir(state_dir, "blobs", mode=0o755)
    trees_tar_root = _ensure_private_dir(state_dir, "trees", mode=0o700)
    staged_blobs: dict[str, str] = {}
    staged_trees: dict[str, str] = {}

    for bsha, raw in sorted(quarantined.blobs.items()):
        bhex = bsha.split(":", 1)[1]
        fname = f"sha256-{bhex}"
        dest = blobs_root / fname
        if os.path.lexists(os.fspath(dest)):
            existing = _read_regular_file_nofollow(blobs_root, fname, max_bytes=len(raw) + 1)
            if not hmac.compare_digest(hashlib.sha256(existing).hexdigest(), bhex):
                raise V11Stage4Error(f"retained blob {dest} digest tampered", code="integrity_error")
        else:
            _atomic_write_bytes_in_dir(blobs_root, fname, raw, mode=0o444)
        staged_blobs[bsha] = os.fspath(dest)

    for tsha, parsed in sorted(quarantined.trees.items()):
        # Retain verified tar alongside extracted generation for future O-1/G-2 briefing diffs.
        tname = f"sha256-{parsed.sha256_hex}.tar"
        tdest = trees_tar_root / tname
        if os.path.lexists(os.fspath(tdest)):
            existing_tar = _read_regular_file_nofollow(
                trees_tar_root, tname, max_bytes=len(parsed.tar_bytes) + 1, require_owned_dir=True
            )
            if len(existing_tar) != len(parsed.tar_bytes) or not hmac.compare_digest(
                hashlib.sha256(existing_tar).hexdigest(), parsed.sha256_hex
            ):
                raise V11Stage4Error(f"retained tree archive {tdest} digest tampered", code="integrity_error")
        else:
            _atomic_write_bytes_in_dir(trees_tar_root, tname, parsed.tar_bytes, mode=0o444)
        gen_dir = extract_tree_to_generation_dir(state_dir, parsed)
        staged_trees[tsha] = os.fspath(gen_dir)

    return staged_blobs, staged_trees


# ---------------------------------------------------------------------------
# 4. Unified UTF-8 Briefing Annotations (O-1 / O-2 / G-2 / G-4 / D5)
# ---------------------------------------------------------------------------


def _decode_utf8_text_or_none(data: bytes) -> list[str] | None:
    if b"\x00" in data:
        return None
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return None
    return text.splitlines(keepends=False)


def _format_unified_diff_bounded(
    old_bytes: bytes | None,
    new_bytes: bytes | None,
    *,
    label: str,
    budget_remaining: int,
) -> tuple[str, int]:
    if budget_remaining <= 0:
        return f"--- {label}: <diff truncated: briefing budget exceeded>", 0
    old_lines = _decode_utf8_text_or_none(old_bytes) if old_bytes is not None else []
    new_lines = _decode_utf8_text_or_none(new_bytes) if new_bytes is not None else []
    if (old_bytes is not None and old_lines is None) or (new_bytes is not None and new_lines is None):
        o_desc = f"{len(old_bytes)}B sha256:{hashlib.sha256(old_bytes).hexdigest()[:12]}" if old_bytes is not None else "absent"
        n_desc = f"{len(new_bytes)}B sha256:{hashlib.sha256(new_bytes).hexdigest()[:12]}" if new_bytes is not None else "absent"
        msg = f"binary {label}: {o_desc} -> {n_desc}"
        return msg, len(msg.encode("utf-8"))

    assert old_lines is not None and new_lines is not None
    diff_lines = list(
        difflib.unified_diff(
            old_lines,
            new_lines,
            fromfile=f"a/{label.lstrip('/')}",
            tofile=f"b/{label.lstrip('/')}",
            lineterm="",
            n=2,
        )
    )
    if not diff_lines:
        return "", 0
    truncated = False
    if len(diff_lines) > MAX_DIFF_LINES_PER_FILE:
        diff_lines = diff_lines[:MAX_DIFF_LINES_PER_FILE]
        truncated = True
    rendered = "\n".join(diff_lines)
    cap = min(MAX_DIFF_BYTES_PER_FILE, budget_remaining)
    raw = rendered.encode("utf-8")
    if len(raw) > cap:
        rendered = raw[:cap].decode("utf-8", errors="ignore")
        truncated = True
    if truncated:
        rendered += "\n... <diff truncated>"
    return rendered, len(rendered.encode("utf-8"))


def _load_retained_blob(state_dir: Path, bsha: str, quarantined: QuarantinedV11Release | None) -> bytes | None:
    if quarantined is not None and bsha in quarantined.blobs:
        return quarantined.blobs[bsha]
    if not isinstance(bsha, str) or not _V11C.SHA256_RE.match(bsha):
        return None
    bhex = bsha.split(":", 1)[1]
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


def _load_retained_tree_files(
    state_dir: Path, tsha: str, quarantined: QuarantinedV11Release | None
) -> dict[str, bytes] | None:
    if quarantined is not None and tsha in quarantined.trees:
        return {rel: payload for rel, (_m, payload) in quarantined.trees[tsha].files.items()}
    if not isinstance(tsha, str) or not _V11C.SHA256_RE.match(tsha):
        return None
    thex = tsha.split(":", 1)[1]
    for sub in ("trees", "quarantine/trees"):
        td = state_dir / sub
        tname = f"sha256-{thex}.tar"
        if os.path.lexists(os.fspath(td / tname)):
            try:
                raw = _read_regular_file_nofollow(td, tname, max_bytes=_V11C.MAX_TREE_ARCHIVE_BYTES)
                if not hmac.compare_digest(hashlib.sha256(raw).hexdigest(), thex):
                    continue
                with tarfile.open(fileobj=io.BytesIO(raw), mode="r:") as tf:
                    out: dict[str, bytes] = {}
                    total_ext = 0
                    cnt = 0
                    while True:
                        m = tf.next()
                        if m is None:
                            break
                        cnt += 1
                        if cnt > MAX_TREE_MEMBERS:
                            break
                        if m.isfile() and 0 <= m.size <= _V11C.MAX_TREE_ARCHIVE_BYTES:
                            total_ext += m.size
                            if total_ext > _V11C.MAX_TREE_ARCHIVE_BYTES:
                                break
                            nm = m.name[2:] if m.name.startswith("./") else m.name
                            ef = tf.extractfile(m)
                            if ef is not None:
                                out[nm] = ef.read(m.size)
                    return out
            except (OSError, tarfile.TarError, V11Stage4Error):
                continue
    return None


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


def render_v11_briefing_annotations(
    state_dir: Path,
    *,
    baseline_goal: Mapping[str, Any] | None,
    proposed_goal: Mapping[str, Any],
    diff: Mapping[str, Any] | None,
    quarantined: QuarantinedV11Release | None = None,
    ledger_rows: Sequence["ManagedLinkRow"] | None = None,
) -> tuple[dict[str, Any], list[str]]:
    """Render deterministic O-1/G-2 unified UTF-8 diffs, G-4 `dev_path` labels, and D5 sweep notices."""
    budget = MAX_BRIEFING_TOTAL_DIFF_BYTES
    file_diffs: dict[str, str] = {}
    tree_diffs: dict[str, dict[str, str]] = {}
    dev_path_warnings: list[dict[str, str]] = []
    sweep_removals: list[dict[str, str]] = []
    summary_lines: list[str] = []

    # 1. File diffs (O-1): inspect either diff hunks or first-adoption proposed files.
    prop_domains = proposed_goal.get("domains") or {}
    base_domains = (baseline_goal.get("domains") or {}) if isinstance(baseline_goal, Mapping) else {}

    file_targets: list[tuple[str, str, Mapping[str, Any] | None, Mapping[str, Any] | None]] = []
    tree_targets: list[tuple[str, str, Mapping[str, Any] | None, Mapping[str, Any] | None]] = []

    if diff is not None and isinstance(diff.get("hunks"), Mapping):
        for dom_name in sorted(diff["hunks"].keys()):
            kinds = diff["hunks"][dom_name]
            if not isinstance(kinds, Mapping):
                continue
            for fpath, hunk in sorted((kinds.get("file") or {}).items()):
                if isinstance(hunk, Mapping):
                    file_targets.append((dom_name, fpath, hunk.get("old"), hunk.get("new")))
            for tid, hunk in sorted((kinds.get("artifact-tree") or {}).items()):
                if isinstance(hunk, Mapping):
                    tree_targets.append((dom_name, tid, hunk.get("old"), hunk.get("new")))
    else:
        for dom_name in sorted(prop_domains.keys()):
            if dom_name == "device-trust":
                continue
            entries = (prop_domains[dom_name] or {}).get("entries") or {}
            for fpath, fbody in sorted((entries.get("file") or {}).items()):
                file_targets.append((dom_name, fpath, None, fbody))
            for tid, tbody in sorted((entries.get("artifact-tree") or {}).items()):
                tree_targets.append((dom_name, tid, None, tbody))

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
        old_bytes = _load_retained_blob(state_dir, old_sha, None) if old_sha else None
        new_bytes = _load_retained_blob(state_dir, new_sha, quarantined) if new_sha else None
        rendered, used = _format_unified_diff_bounded(
            old_bytes, new_bytes, label=fpath, budget_remaining=budget
        )
        budget = max(0, budget - used)
        if rendered:
            key = f"{dom_name}/{fpath}"
            file_diffs[key] = rendered
            summary_lines.append(f"  [file-diff] {key} ({used}B unified diff)")

    # 2. Artifact-tree per-file diffs (G-2): compare old retained tree vs quarantined new tree.
    for dom_name, tid, old_t, new_t in tree_targets:
        old_sha = old_t.get("sha256") if isinstance(old_t, Mapping) and old_t.get("state") == "present" else None
        new_sha = new_t.get("sha256") if isinstance(new_t, Mapping) and new_t.get("state") == "present" else None
        if old_sha == new_sha:
            continue
        old_files = _load_retained_tree_files(state_dir, old_sha, None) if old_sha else {}
        new_files = _load_retained_tree_files(state_dir, new_sha, quarantined) if new_sha else {}
        old_files = old_files or {}
        new_files = new_files or {}
        per_rel: dict[str, str] = {}
        for rel in sorted(set(old_files) | set(new_files)):
            ob = old_files.get(rel)
            nb = new_files.get(rel)
            if ob == nb:
                continue
            rendered, used = _format_unified_diff_bounded(
                ob, nb, label=f"{tid}/{rel}", budget_remaining=budget
            )
            budget = max(0, budget - used)
            if rendered:
                per_rel[rel] = rendered
        if per_rel:
            tkey = f"{dom_name}/{tid}"
            tree_diffs[tkey] = per_rel
            summary_lines.append(f"  [tree-diff] {tkey}: {len(per_rel)} changed file(s)")

    # 3. Developer Link Mode `dev_path` warnings (G-4): ALWAYS label "content not bound"!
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

    # 4. D5 generation-bound symlink sweep notices: ALWAYS label "will be removed (skipped if repointed)"!
    prop_declared_norm = _extract_declared_dest_norm_keys(proposed_goal)
    prior_candidates: dict[str, str] = {}
    for p, (dom_name, _tid, _rel) in _extract_present_tree_symlinks(baseline_goal).items():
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

    annotations: dict[str, Any] = {
        "file_diffs": file_diffs,
        "tree_diffs": tree_diffs,
        "dev_path_warnings": dev_path_warnings,
        "sweep_removals": sweep_removals,
    }
    return annotations, summary_lines


# ---------------------------------------------------------------------------
# 5. Normative Darwin O_NOFOLLOW + F_GETPATH / (st_dev, st_ino) Verification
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
    if sys.platform == "darwin" and _F_GETPATH is not None:
        buf = bytearray(4096)
        try:
            fcntl.fcntl(fd, _F_GETPATH, buf)
            raw = bytes(buf).split(b"\x00", 1)[0]
            if raw:
                return raw.decode("utf-8", errors="surrogateescape")
        except OSError as exc:
            raise V11Stage4Error(f"Darwin F_GETPATH failed on opened parent fd: {exc}", code="f_getpath_failed") from exc
    return fallback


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
) -> VerifiedParentHandle:
    """Walk every parent component of `dest_path` with `O_NOFOLLOW`, verifying Darwin `F_GETPATH` & `(st_dev, st_ino)`.

    Refuses:
      - Any symlink in ANY intermediate parent component (defeats `~/foo -> ~/.ssh`).
      - Any resolved kernel path targeting validator state directories or their ancestors.
      - Any resolved kernel path that escalates into a privileged path when `allow_privileged=False`.
    """
    if not _V11C.is_valid_non_root_abs_path(dest_path) or _V11C.is_darwin_unresolved_alias(dest_path):
        raise V11Stage4Error(f"invalid or aliased destination path {dest_path!r}", code="invalid_path")

    all_extra = tuple(dict.fromkeys([*extra_state_dirs, os.fspath(state_dir), os.path.realpath(os.fspath(state_dir))]))
    if _V11C.is_validator_state_path(
        dest_path, owner=owner, pw_dir_resolver=pw_dir_resolver, extra_state_dirs=all_extra
    ):
        raise V11Stage4Error(f"destination {dest_path!r} intersects validator state directory", code="validator_state_protected")
    if not allow_privileged and _V11C.is_privileged_path(
        dest_path, owner=owner, pw_dir_resolver=pw_dir_resolver, extra_state_dirs=all_extra
    ):
        raise V11Stage4Error(
            f"destination {dest_path!r} targets privileged surface while allow_privileged=False (R20)",
            code="aliased_privileged_path",
        )

    parts = dest_path.strip("/").split("/")
    parent_parts = parts[:-1]
    leaf = parts[-1]
    if leaf in ("", ".", ".."):
        raise V11Stage4Error(f"invalid leaf name {leaf!r}", code="invalid_path")

    cur_fd = os.open("/", _O_DIR_NOFOLLOW)
    walked: list[str] = []
    try:
        for idx, comp in enumerate(parent_parts):
            try:
                nxt_fd = os.open(comp, _O_DIR_NOFOLLOW, dir_fd=cur_fd)
            except FileNotFoundError:
                if not create_missing_parents:
                    raise V11Stage4Error(
                        f"parent directory /{'/'.join(walked + [comp])} does not exist",
                        code="missing_parent",
                    )
                cur_kernel = _kernel_path_from_fd(cur_fd, "/" + "/".join(walked) if walked else "/").rstrip("/") or "/"
                next_kernel = f"{cur_kernel}/{comp}" if cur_kernel != "/" else f"/{comp}"
                if _V11C.is_validator_state_path(
                    next_kernel, owner=owner, pw_dir_resolver=pw_dir_resolver, extra_state_dirs=all_extra
                ):
                    raise V11Stage4Error(
                        f"creating parent {next_kernel!r} intersects validator state directory",
                        code="validator_state_protected",
                    )
                if not allow_privileged and _V11C.is_privileged_path(
                    next_kernel, owner=owner, pw_dir_resolver=pw_dir_resolver, extra_state_dirs=all_extra
                ):
                    raise V11Stage4Error(
                        f"creating parent {next_kernel!r} escalated to privileged surface (R20)",
                        code="aliased_privileged_path",
                    )
                os.mkdir(comp, parent_mode, dir_fd=cur_fd)
                _fsync_fd(cur_fd)
                nxt_fd = os.open(comp, _O_DIR_NOFOLLOW, dir_fd=cur_fd)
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

        st_parent = os.fstat(cur_fd)
        syntactic_parent = "/" + "/".join(parent_parts) if parent_parts else "/"
        kernel_parent = _kernel_path_from_fd(cur_fd, syntactic_parent).rstrip("/") or "/"
        kernel_full = f"{kernel_parent}/{leaf}" if kernel_parent != "/" else f"/{leaf}"

        # Re-check kernel-canonical F_GETPATH path against validator state & privilege surface!
        if _V11C.is_validator_state_path(
            kernel_full, owner=owner, pw_dir_resolver=pw_dir_resolver, extra_state_dirs=all_extra
        ):
            raise V11Stage4Error(
                f"kernel-resolved path {kernel_full!r} intersects validator state directory",
                code="validator_state_protected",
            )
        if not allow_privileged and _V11C.is_privileged_path(
            kernel_full, owner=owner, pw_dir_resolver=pw_dir_resolver, extra_state_dirs=all_extra
        ):
            raise V11Stage4Error(
                f"kernel-resolved path {kernel_full!r} escalated to privileged surface (R20)",
                code="aliased_privileged_path",
            )

        # Verify (st_dev, st_ino) of kernel_parent matches the held dir_fd!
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
# 6. `managed-links.tsv` Ledger, Double-Lock, Backups, & D5 Convergent Sweep
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ManagedLinkRow:
    dest_path: str
    domain: str
    tree_id: str
    tree_sha256: str
    relpath: str
    expected_target: str


def read_managed_links_ledger(state_dir: Path) -> list[ManagedLinkRow]:
    """Read `<state_dir>/managed-links.tsv` strictly via `O_NOFOLLOW` (empty list if absent)."""
    ledger_path = state_dir / "managed-links.tsv"
    if not os.path.lexists(os.fspath(ledger_path)):
        return []
    raw = _read_regular_file_nofollow(state_dir, "managed-links.tsv", max_bytes=MAX_MANAGED_LINKS_BYTES)
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise V11Stage4Error("managed-links.tsv is not valid UTF-8", code="ledger_corrupt") from exc
    rows: list[ManagedLinkRow] = []
    for lineno, line in enumerate(text.splitlines(), start=1):
        if not line or line.startswith("#"):
            continue
        cols = line.split("\t")
        if len(cols) != 6:
            raise V11Stage4Error(f"managed-links.tsv:{lineno} expected 6 tab columns", code="ledger_corrupt")
        dest_path, domain, tree_id, tree_sha, relpath, expected_target = cols
        if not _V11C.is_valid_non_root_abs_path(dest_path) or not _V11C.SHA256_RE.match(tree_sha):
            raise V11Stage4Error(f"managed-links.tsv:{lineno} invalid row values", code="ledger_corrupt")
        rows.append(
            ManagedLinkRow(
                dest_path=dest_path,
                domain=domain,
                tree_id=tree_id,
                tree_sha256=tree_sha,
                relpath=relpath,
                expected_target=expected_target,
            )
        )
    return rows


def write_managed_links_ledger(state_dir: Path, rows: Sequence[ManagedLinkRow]) -> Path:
    """Atomically write canonical sorted `<state_dir>/managed-links.tsv` (`0600` + fsync)."""
    lines = [MANAGED_LINKS_HEADER]
    for r in sorted(rows, key=lambda x: (_V11C.darwin_norm_key(x.dest_path), x.dest_path)):
        for field in (r.dest_path, r.domain, r.tree_id, r.tree_sha256, r.relpath, r.expected_target):
            if "\t" in field or "\n" in field or "\r" in field:
                raise V11Stage4Error(f"invalid control char in managed-links row {r.dest_path!r}", code="ledger_corrupt")
        lines.append(
            f"{r.dest_path}\t{r.domain}\t{r.tree_id}\t{r.tree_sha256}\t{r.relpath}\t{r.expected_target}"
        )
    data = ("\n".join(lines) + "\n").encode("utf-8")
    return _atomic_write_bytes_in_dir(state_dir, "managed-links.tsv", data, mode=0o600)


def is_target_inside_generations_root(link_target: str, state_dir: Path) -> bool:
    """True iff `link_target` resolves strictly inside `<state_dir>/generations/sha256-<64-hex>/...`."""
    if not isinstance(link_target, str) or not link_target.startswith("/") or "/../" in link_target or link_target.endswith("/.."):
        return False
    gen_roots = {
        os.fspath((state_dir / "generations").resolve()).rstrip("/"),
        os.fspath(state_dir / "generations").rstrip("/"),
    }
    for gr in gen_roots:
        prefix = gr + "/"
        if link_target.startswith(prefix):
            rest = link_target[len(prefix) :]
            parts = rest.split("/")
            if len(parts) >= 2 and GEN_DIR_BASENAME_RE.match(parts[0]) and all(p not in ("", ".", "..") for p in parts[1:]):
                return True
    return False


def _backup_displaced_entry(
    state_dir: Path,
    handle: VerifiedParentHandle,
    dest_path: str,
    *,
    now: datetime.datetime,
) -> str:
    """Atomically move displaced entry into `<state_dir>/backups/<ts>-<sha8>/` (G-5; NEVER beside destination!)."""
    backups_root = _ensure_private_dir(state_dir, "backups", mode=0o700)
    ts = now.astimezone(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    tag = hashlib.sha256(dest_path.encode("utf-8")).hexdigest()[:8]
    slot_name = f"{ts}-{tag}-{secrets.token_hex(3)}"
    slot_dir = _ensure_private_dir(backups_root, slot_name, mode=0o700)
    backup_leaf = handle.leaf
    backup_dst = slot_dir / backup_leaf

    slot_dfd = os.open(os.fspath(slot_dir), _O_DIR_NOFOLLOW)
    try:
        try:
            os.rename(handle.leaf, backup_leaf, src_dir_fd=handle.dir_fd, dst_dir_fd=slot_dfd)
            _fsync_fd(handle.dir_fd)
            _fsync_fd(slot_dfd)
            return os.fspath(backup_dst)
        except OSError as exc:
            if exc.errno != errno.EXDEV:
                raise V11Stage4Error(f"backup move failed for {dest_path!r}: {exc}", code="backup_failed") from exc
        # Cross-device fallback (e.g. /tmp -> /var): copy safely without following symlinks, then unlink.
        st = os.lstat(handle.leaf, dir_fd=handle.dir_fd)
        if stat.S_ISLNK(st.st_mode):
            raw_t = os.readlink(handle.leaf, dir_fd=handle.dir_fd)
            os.symlink(raw_t, backup_leaf, dir_fd=slot_dfd)
            _fsync_fd(slot_dfd)
            os.unlink(handle.leaf, dir_fd=handle.dir_fd)
            _fsync_fd(handle.dir_fd)
        elif stat.S_ISREG(st.st_mode):
            fd = os.open(handle.leaf, _O_FILE_NOFOLLOW, dir_fd=handle.dir_fd)
            try:
                chunks: list[bytes] = []
                while True:
                    c = os.read(fd, 65536)
                    if not c:
                        break
                    chunks.append(c)
                raw_data = b"".join(chunks)
            finally:
                os.close(fd)
            _atomic_write_bytes_in_dir(slot_dir, backup_leaf, raw_data, mode=(st.st_mode & 0o777))
            os.unlink(handle.leaf, dir_fd=handle.dir_fd)
            _fsync_fd(handle.dir_fd)
        else:
            raise V11Stage4Error(
                f"cross-device backup of directory/special {dest_path!r} refused",
                code="backup_failed",
            )
        return os.fspath(backup_dst)
    finally:
        os.close(slot_dfd)


def apply_v11_user_entries(
    state_dir: Path,
    goal_doc: Mapping[str, Any],
    *,
    staged_blobs: Mapping[str, str],
    staged_trees: Mapping[str, str],
    now: datetime.datetime | None = None,
    pw_dir_resolver: Callable[[str], str | None] | None = None,
    extra_state_dirs: Collection[str] = (),
    allow_privileged: bool = True,
    create_missing_parents: bool = True,
    gc_keep_hashes: Collection[str] = (),
) -> dict[str, Any]:
    """Apply Schema v11 `file` and `symlink` entries following strict D5 order: activate -> sweep -> ledger -> GC."""
    now_dt = now or datetime.datetime.now(datetime.timezone.utc)
    prev_rows = read_managed_links_ledger(state_dir)
    prev_by_norm = {_V11C.darwin_norm_key(r.dest_path): r for r in prev_rows}

    backups_created: list[dict[str, str]] = []
    files_applied: list[str] = []
    symlinks_applied: list[str] = []
    tombstones_removed: list[str] = []
    swept_links: list[str] = []
    skipped_repointed: list[str] = []
    new_ledger_rows: list[ManagedLinkRow] = []

    domains = goal_doc.get("domains") or {}

    # Phase 1: ACTIVATE declared present `file` and `symlink` entries and explicit tombstones!
    try:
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
                owner = fbody.get("owner") if st_val == "present" else None
                handle = open_parent_nofollow_verified(
                    fpath,
                    state_dir=state_dir,
                    owner=owner,
                    pw_dir_resolver=pw_dir_resolver,
                    extra_state_dirs=extra_state_dirs,
                    allow_privileged=allow_privileged,
                    create_missing_parents=(create_missing_parents and st_val == "present"),
                )
                try:
                    try:
                        live_st = os.lstat(handle.leaf, dir_fd=handle.dir_fd)
                    except FileNotFoundError:
                        live_st = None

                    if st_val == "absent":
                        if live_st is None:
                            continue
                        if not stat.S_ISREG(live_st.st_mode):
                            raise V11Stage4Error(
                                f"file tombstone {fpath!r} refuses to delete non-regular entry",
                                code="tombstone_refuses_non_file",
                            )
                        os.unlink(handle.leaf, dir_fd=handle.dir_fd)
                        _fsync_fd(handle.dir_fd)
                        tombstones_removed.append(fpath)
                        continue

                    bsha = fbody["content"]["blob"]["sha256"]
                    bhex = bsha.split(":", 1)[1]
                    src_path = Path(staged_blobs[bsha])
                    payload = _read_regular_file_nofollow(src_path.parent, src_path.name, max_bytes=_V11C.MAX_FILE_BLOB_BYTES)
                    if not hmac.compare_digest(hashlib.sha256(payload).hexdigest(), bhex):
                        raise V11Stage4Error(f"staged blob {src_path} digest mismatch before apply", code="blob_digest_mismatch")
                    mode_int = int(fbody["mode"], 8)
                    if mode_int & ~0o0777:
                        raise V11Stage4Error(f"file mode {fbody['mode']!r} violates v11 ^0[0-7]{{3}}$ cap", code="invalid_file_mode")
                    cp = fbody["conflict_policy"]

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
                            # Already exact match? Check content digest & mode strictly via held dir_fd.
                            live_raw = _read_regular_file_at_dfd(
                                handle.dir_fd,
                                handle.leaf,
                                max_bytes=max(len(payload), _V11C.MAX_FILE_BLOB_BYTES),
                                label=fpath,
                            )
                            if live_st.st_nlink == 1 and hmac.compare_digest(hashlib.sha256(live_raw).hexdigest(), bhex):
                                if (live_st.st_mode & 0o7777) != mode_int:
                                    _fchmod_regular_file_at_dfd(handle.dir_fd, handle.leaf, mode_int, label=fpath)
                                files_applied.append(fpath)
                                continue
                            if cp == "refuse":
                                raise V11Stage4Error(f"existing file differs at {fpath!r}", code="unmanaged_target_conflict")
                            if cp == "backup":
                                bpath = _backup_displaced_entry(state_dir, handle, fpath, now=now_dt)
                                backups_created.append({"source": fpath, "backup": bpath})
                        else:
                            # Existing symlink or special file at file destination
                            if cp == "refuse":
                                raise V11Stage4Error(f"existing non-regular entry at {fpath!r}", code="unmanaged_target_conflict")
                            if cp == "backup":
                                bpath = _backup_displaced_entry(state_dir, handle, fpath, now=now_dt)
                                backups_created.append({"source": fpath, "backup": bpath})

                    # Atomic temp write + fchmod + fsync + replace via parent dir_fd!
                    tmp_leaf = f".tendcf-tmp-{handle.leaf}-{os.getpid()}-{secrets.token_hex(6)}"
                    wflags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
                    ffd = os.open(tmp_leaf, wflags, 0o600, dir_fd=handle.dir_fd)
                    try:
                        view = memoryview(payload)
                        off = 0
                        while off < len(view):
                            n = os.write(ffd, view[off:])
                            if n <= 0:
                                raise OSError(errno.EIO, "short write")
                            off += n
                        os.fchmod(ffd, mode_int)
                        _fsync_fd(ffd)
                    except BaseException:
                        try:
                            os.close(ffd)
                        finally:
                            try:
                                os.unlink(tmp_leaf, dir_fd=handle.dir_fd)
                            except OSError:
                                pass
                        raise
                    os.close(ffd)
                    os.replace(tmp_leaf, handle.leaf, src_dir_fd=handle.dir_fd, dst_dir_fd=handle.dir_fd)
                    _fsync_fd(handle.dir_fd)
                    files_applied.append(fpath)
                finally:
                    os.close(handle.dir_fd)

            # 1b. Symlinks & explicit symlink tombstones (G-6: removes symlinks ONLY!)
            for spath, sbody in sorted(symlinks.items()):
                st_val = sbody["state"]
                owner = sbody.get("owner") if st_val == "present" else None
                handle = open_parent_nofollow_verified(
                    spath,
                    state_dir=state_dir,
                    owner=owner,
                    pw_dir_resolver=pw_dir_resolver,
                    extra_state_dirs=extra_state_dirs,
                    allow_privileged=allow_privileged,
                    create_missing_parents=(create_missing_parents and st_val == "present"),
                )
                try:
                    try:
                        live_st = os.lstat(handle.leaf, dir_fd=handle.dir_fd)
                    except FileNotFoundError:
                        live_st = None

                    if st_val == "absent":
                        if live_st is None:
                            continue
                        if not stat.S_ISLNK(live_st.st_mode):
                            raise V11Stage4Error(
                                f"symlink tombstone {spath!r} refuses to delete regular file or directory (G-6)",
                                code="tombstone_refuses_non_symlink",
                            )
                        os.unlink(handle.leaf, dir_fd=handle.dir_fd)
                        _fsync_fd(handle.dir_fd)
                        tombstones_removed.append(spath)
                        continue

                    tgt = sbody["target"]
                    cp = sbody["conflict_policy"]
                    is_tree_link = "tree" in tgt
                    if is_tree_link:
                        tid = tgt["tree"]
                        relpath = tgt["relpath"]
                        tsha = trees[tid]["sha256"]
                        gen_dir = staged_trees[tsha].rstrip("/")
                        expected_target = f"{gen_dir}/{relpath}"
                    else:
                        tid = ""
                        relpath = ""
                        tsha = ""
                        expected_target = tgt["dev_path"]

                    norm_s = _V11C.darwin_norm_key(spath)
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
                                symlinks_applied.append(spath)
                                if is_tree_link:
                                    new_ledger_rows.append(
                                        ManagedLinkRow(spath, dom_name, tid, tsha, relpath, expected_target)
                                    )
                                continue
                            # Double-lock check for conflict_policy='refuse': allow seamless generation update ONLY
                            # when BOTH ledgered AND live readlink resolves strictly inside <state_dir>/generations/sha256-*/!
                            double_locked = (
                                norm_s in prev_by_norm and is_target_inside_generations_root(live_target, state_dir)
                            )
                            if not double_locked:
                                if cp == "refuse":
                                    raise V11Stage4Error(
                                        f"unmanaged or repointed symlink at {spath!r} (-> {live_target!r})",
                                        code="unmanaged_target_conflict",
                                    )
                                if cp == "backup":
                                    bpath = _backup_displaced_entry(state_dir, handle, spath, now=now_dt)
                                    backups_created.append({"source": spath, "backup": bpath})
                        else:
                            # Regular file or special entry at symlink path
                            if cp == "refuse":
                                raise V11Stage4Error(f"existing file at symlink path {spath!r}", code="unmanaged_target_conflict")
                            if cp == "backup":
                                bpath = _backup_displaced_entry(state_dir, handle, spath, now=now_dt)
                                backups_created.append({"source": spath, "backup": bpath})

                    tmp_lnk = f".tendcf-lnk-{handle.leaf}-{os.getpid()}-{secrets.token_hex(6)}"
                    os.symlink(expected_target, tmp_lnk, dir_fd=handle.dir_fd)
                    try:
                        os.replace(tmp_lnk, handle.leaf, src_dir_fd=handle.dir_fd, dst_dir_fd=handle.dir_fd)
                        _fsync_fd(handle.dir_fd)
                    except BaseException:
                        try:
                            os.unlink(tmp_lnk, dir_fd=handle.dir_fd)
                        except OSError:
                            pass
                        raise
                    symlinks_applied.append(spath)
                    if is_tree_link:
                        new_ledger_rows.append(
                            ManagedLinkRow(spath, dom_name, tid, tsha, relpath, expected_target)
                        )
                finally:
                    os.close(handle.dir_fd)

    except BaseException:
        if new_ledger_rows:
            partial_norm = {_V11C.darwin_norm_key(r.dest_path): r for r in new_ledger_rows}
            partial_union = list(new_ledger_rows) + [r for nk, r in prev_by_norm.items() if nk not in partial_norm]
            try:
                write_managed_links_ledger(state_dir, partial_union)
            except Exception:
                pass
        raise

    # Record union ledger BEFORE sweep so a crash mid-sweep stays convergent on retry (D5)!
    new_by_norm = {_V11C.darwin_norm_key(r.dest_path): r for r in new_ledger_rows}
    declared_dest_norm = _extract_declared_dest_norm_keys(goal_doc)
    union_rows = list(new_ledger_rows) + [r for nk, r in prev_by_norm.items() if nk not in new_by_norm]
    write_managed_links_ledger(state_dir, union_rows)

    # Phase 2: SWEEP dropped generation-bound symlinks (`prev \ declared`, double-locked by live readlink!)
    for nk, old_row in sorted(prev_by_norm.items()):
        if nk in new_by_norm or nk in declared_dest_norm:
            continue
        try:
            handle = open_parent_nofollow_verified(
                old_row.dest_path,
                state_dir=state_dir,
                pw_dir_resolver=pw_dir_resolver,
                extra_state_dirs=extra_state_dirs,
                allow_privileged=allow_privileged,
                create_missing_parents=False,
            )
        except V11Stage4Error:
            skipped_repointed.append(old_row.dest_path)
            continue
        try:
            try:
                live_st = os.lstat(handle.leaf, dir_fd=handle.dir_fd)
            except FileNotFoundError:
                continue
            if not stat.S_ISLNK(live_st.st_mode):
                skipped_repointed.append(old_row.dest_path)
                continue
            live_target = os.readlink(handle.leaf, dir_fd=handle.dir_fd)
            if not is_target_inside_generations_root(live_target, state_dir):
                # Operator repointed symlink outside managed generations: SKIP (never delete!).
                skipped_repointed.append(old_row.dest_path)
                continue
            os.unlink(handle.leaf, dir_fd=handle.dir_fd)
            _fsync_fd(handle.dir_fd)
            swept_links.append(old_row.dest_path)
        finally:
            os.close(handle.dir_fd)

    # Phase 3: Commit active ledger rows & GC unreferenced generations/blobs!
    write_managed_links_ledger(state_dir, new_ledger_rows)
    keep_blobs, keep_trees = _collect_goal_v11_refs(goal_doc)
    gc_result = gc_v11_content_store(
        state_dir,
        keep_blob_shas=set(keep_blobs.keys()) | set(gc_keep_hashes),
        keep_tree_shas=set(keep_trees.keys()) | set(gc_keep_hashes),
    )

    return {
        "files_applied": files_applied,
        "symlinks_applied": symlinks_applied,
        "tombstones_removed": tombstones_removed,
        "swept_links": swept_links,
        "skipped_repointed": skipped_repointed,
        "backups_created": backups_created,
        "gc": gc_result,
    }


def gc_v11_content_store(
    state_dir: Path,
    *,
    keep_blob_shas: Collection[str],
    keep_tree_shas: Collection[str],
) -> dict[str, list[str]]:
    """Garbage-collect unreferenced `<state_dir>/generations/sha256-*/`, `trees/`, and `blobs/`."""
    keep_blob_hex = {s.split(":", 1)[1] if ":" in s else s for s in keep_blob_shas}
    keep_tree_hex = {s.split(":", 1)[1] if ":" in s else s for s in keep_tree_shas}
    removed_gens: list[str] = []
    removed_blobs: list[str] = []

    gens_root = state_dir / "generations"
    if os.path.isdir(os.fspath(gens_root)) and not os.path.islink(os.fspath(gens_root)):
        for name in sorted(os.listdir(os.fspath(gens_root))):
            m = GEN_DIR_BASENAME_RE.match(name)
            if m and m.group(1) not in keep_tree_hex:
                _rmtree_readonly_safe(gens_root / name)
                removed_gens.append(name)

    trees_root = state_dir / "trees"
    if os.path.isdir(os.fspath(trees_root)) and not os.path.islink(os.fspath(trees_root)):
        for name in sorted(os.listdir(os.fspath(trees_root))):
            if name.startswith("sha256-") and name.endswith(".tar"):
                hex_part = name[len("sha256-") : -len(".tar")]
                if hex_part not in keep_tree_hex:
                    try:
                        os.unlink(os.fspath(trees_root / name))
                    except OSError:
                        pass

    blobs_root = state_dir / "blobs"
    if os.path.isdir(os.fspath(blobs_root)) and not os.path.islink(os.fspath(blobs_root)):
        for name in sorted(os.listdir(os.fspath(blobs_root))):
            m = BLOB_BASENAME_RE.match(name)
            if m and m.group(1) not in keep_blob_hex:
                try:
                    os.unlink(os.fspath(blobs_root / name))
                    removed_blobs.append(name)
                except OSError:
                    pass

    return {"removed_generations": removed_gens, "removed_blobs": removed_blobs}


# ---------------------------------------------------------------------------
# 7. Read-Only `doctor` (Zero Mutation, Exit 0 / 1)
# ---------------------------------------------------------------------------


def run_v11_doctor(
    state_dir: Path,
    *,
    goal_doc: Mapping[str, Any],
    pw_dir_resolver: Callable[[str], str | None] | None = None,
    extra_state_dirs: Collection[str] = (),
) -> dict[str, Any]:
    """Strictly read-only audit of live disk state vs active v11 goal, `managed-links.tsv`, and `link-writer` claims.

    NEVER mutates disk, NEVER modifies `managed-links.tsv`, NEVER invokes secrets.
    Returns `{"status": "ok" | "findings", "findings": [...]}` (caller maps to exit 0 / 1).
    """
    findings: list[dict[str, str]] = []
    ledger_rows = read_managed_links_ledger(state_dir)

    domains = goal_doc.get("domains") or {}
    declared_norm_paths: set[str] = set()
    declared_present_tree_links: set[str] = set()
    all_link_writers: list[str] = []
    comprehensive_watched_dirs: dict[str, str] = {}  # norm_dir -> syntactic_dir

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
                handle = open_parent_nofollow_verified(
                    fpath,
                    state_dir=state_dir,
                    owner=fbody.get("owner") if fbody.get("state") == "present" else None,
                    pw_dir_resolver=pw_dir_resolver,
                    extra_state_dirs=extra_state_dirs,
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
                if fbody.get("state") == "absent":
                    findings.append({"code": "tombstone_present", "domain": dom_name, "path": fpath, "detail": "absent file tombstone still exists on disk"})
                    continue
                if not stat.S_ISREG(st.st_mode):
                    findings.append({"code": "type_mismatch", "domain": dom_name, "path": fpath, "detail": "expected regular file"})
                    continue
                if st.st_nlink != 1:
                    findings.append({"code": "hardlinked_entry", "domain": dom_name, "path": fpath, "detail": f"regular file has st_nlink={st.st_nlink} != 1"})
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
                live_raw = _read_regular_file_at_dfd(
                    handle.dir_fd, handle.leaf, max_bytes=_V11C.MAX_FILE_BLOB_BYTES, label=fpath
                )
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
                handle = open_parent_nofollow_verified(
                    spath,
                    state_dir=state_dir,
                    owner=sbody.get("owner") if sbody.get("state") == "present" else None,
                    pw_dir_resolver=pw_dir_resolver,
                    extra_state_dirs=extra_state_dirs,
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
                if sbody.get("state") == "absent":
                    findings.append({"code": "tombstone_present", "domain": dom_name, "path": spath, "detail": "absent symlink tombstone still exists"})
                    continue
                if not stat.S_ISLNK(st.st_mode):
                    findings.append({"code": "type_mismatch", "domain": dom_name, "path": spath, "detail": "expected symlink"})
                    continue
                live_target = os.readlink(handle.leaf, dir_fd=handle.dir_fd)
                tgt = sbody["target"]
                if "tree" in tgt:
                    tsha = trees[tgt["tree"]]["sha256"].split(":", 1)[1]
                    exp_t = f"{os.fspath(state_dir / 'generations' / f'sha256-{tsha}')}/{tgt['relpath']}"
                    exp_t_real = f"{os.fspath((state_dir / 'generations').resolve() / f'sha256-{tsha}')}/{tgt['relpath']}"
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
                pw_dir_resolver=pw_dir_resolver,
                extra_state_dirs=extra_state_dirs,
                allow_privileged=True,
                create_missing_parents=False,
            )
        except V11Stage4Error:
            continue
        try:
            try:
                st = os.lstat(handle.leaf, dir_fd=handle.dir_fd)
            except FileNotFoundError:
                continue
            if stat.S_ISLNK(st.st_mode):
                live_t = os.readlink(handle.leaf, dir_fd=handle.dir_fd)
                if is_target_inside_generations_root(live_t, state_dir):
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

    # Target-based comprehensive extra-entry detection (D4): report live symlinks in watched
    # comprehensive parent dirs that point into <state_dir>/generations/sha256-*/ and are neither
    # declared nor covered by any link-writer claim (foreign links never false-alarm!).
    for _norm_dir, wdir in sorted(comprehensive_watched_dirs.items()):
        if wdir == "/":
            continue
        try:
            wh = open_parent_nofollow_verified(
                f"{wdir.rstrip('/')}/.tendcf-doctor-probe",
                state_dir=state_dir,
                pw_dir_resolver=pw_dir_resolver,
                extra_state_dirs=extra_state_dirs,
                allow_privileged=True,
                create_missing_parents=False,
            )
        except V11Stage4Error:
            continue
        dfd = wh.dir_fd
        try:
            for child in sorted(os.listdir(dfd)):
                cpath = f"{wdir.rstrip('/')}/{child}" if wdir != "/" else f"/{child}"
                norm_c = _V11C.darwin_norm_key(cpath)
                if norm_c in declared_norm_paths:
                    continue
                if any(_V11C.link_writer_conflicts_with_managed_path(lw, cpath) for lw in all_link_writers):
                    continue
                try:
                    cst = os.lstat(child, dir_fd=dfd)
                except OSError:
                    continue
                if stat.S_ISLNK(cst.st_mode):
                    try:
                        ct = os.readlink(child, dir_fd=dfd)
                    except OSError:
                        continue
                    if is_target_inside_generations_root(ct, state_dir):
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

    return {
        "status": "ok" if not findings else "findings",
        "finding_count": len(findings),
        "findings": findings,
    }
