#!/usr/bin/env python3
"""Pure-stdlib deterministic golden-state capture and comparator (frdminc/tendcf#164).

Runs under `python3 -I -S -W error` with zero third-party packages and zero root
privileges. Captures a native filesystem tree (e.g. rootless Podman or Nix
declarative outputs) into a deterministic `GoldenManifest` and compares a
`tendcf`-converged target tree against it.

Checks every entry without ever following symlinks during traversal:
  - File type (`regular`, `dir`, `symlink`; FIFOs/sockets/devices fail closed)
  - Mode / permission bits (`stat.S_IMODE`)
  - Logical owner and group (normalizable for unprivileged hermetic runs)
  - Exact symlink target (`os.readlink`, with optional logical store-prefix map)
  - Regular-file byte size and optional mtime tolerance
  - Cryptographic SHA-256 content digests (full tree or critical-file globs)
  - Optional dereferenced SHA-256 of symlinked read-only generation payloads
"""

from __future__ import annotations

import argparse
from collections.abc import Callable, Collection, Mapping, Sequence
from dataclasses import dataclass
from fnmatch import fnmatch
import grp
import hashlib
import io
import json
import os
from pathlib import Path
import pwd
import re
import stat
import sys
import tarfile
from typing import Any

MANIFEST_SCHEMA_VERSION = 1

_O_REG_NOFOLLOW = (
    os.O_RDONLY
    | getattr(os, "O_NOFOLLOW", 0)
    | getattr(os, "O_NONBLOCK", 0)
    | getattr(os, "O_CLOEXEC", 0)
)
_O_DIR_NOFOLLOW = (
    os.O_RDONLY
    | getattr(os, "O_DIRECTORY", 0)
    | getattr(os, "O_NOFOLLOW", 0)
    | getattr(os, "O_CLOEXEC", 0)
)
_MODE_STR_RE = re.compile(r"^0[0-7]{3,4}\Z")
_SHA256_RE = re.compile(r"^sha256:[0-9a-f]{64}\Z")
_MANIFEST_KEYS = frozenset(("schema_version", "root_label", "entries"))
_ENTRY_COMMON_REQUIRED = frozenset(("relpath", "file_type", "mode", "owner", "group"))
_ENTRY_ALLOWED_BY_TYPE: dict[str, frozenset[str]] = {
    "regular": _ENTRY_COMMON_REQUIRED | frozenset(("size", "mtime_ns", "sha256")),
    "dir": _ENTRY_COMMON_REQUIRED | frozenset(("mtime_ns",)),
    "symlink": _ENTRY_COMMON_REQUIRED | frozenset(("mtime_ns", "symlink_target", "target_sha256", "target_kind")),
}


def _is_strict_int(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool)


def _validate_relpath(relpath: Any) -> str:
    if not isinstance(relpath, str) or not relpath:
        raise GoldenStateError(f"invalid relpath {relpath!r}: must be a non-empty string")
    if relpath.startswith("/") or relpath.endswith("/") or "\x00" in relpath:
        raise GoldenStateError(f"non-canonical relpath {relpath!r}")
    parts = relpath.split("/")
    if any(p in ("", ".", "..") for p in parts):
        raise GoldenStateError(f"non-canonical relpath {relpath!r}")
    return relpath


def _validate_mode(mode_raw: Any, relpath: str) -> int:
    if isinstance(mode_raw, str):
        if not _MODE_STR_RE.match(mode_raw):
            raise GoldenStateError(f"invalid octal mode string {mode_raw!r} for {relpath!r}")
        mode = int(mode_raw, 8)
    elif _is_strict_int(mode_raw):
        mode = mode_raw
    else:
        raise GoldenStateError(f"invalid mode {mode_raw!r} for {relpath!r}")
    if mode < 0 or mode > 0o7777:
        raise GoldenStateError(f"mode out of range {mode_raw!r} for {relpath!r}")
    return mode


def _validate_sha256(val: Any, field_name: str, relpath: str) -> str:
    if not isinstance(val, str) or not _SHA256_RE.match(val):
        raise GoldenStateError(f"invalid {field_name} {val!r} for {relpath!r}")
    return val


def _validate_nonempty_str(val: Any, field_name: str, context: str) -> str:
    if not isinstance(val, str) or not val or "\x00" in val:
        raise GoldenStateError(f"invalid {field_name} {val!r} ({context})")
    return val


def _reject_duplicate_json_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise GoldenStateError(f"duplicate JSON object key {k!r}")
        out[k] = v
    return out


class GoldenStateError(ValueError):
    """Base error raised by golden-state capture or manifest parsing."""


class UnsupportedFileTypeError(GoldenStateError):
    """Raised fail-closed when a tree contains a FIFO, socket, or device node."""


class GoldenMismatchError(AssertionError):
    """Raised when a target tree diverges from its golden state."""

    def __init__(self, diff: GoldenDiff) -> None:
        self.diff = diff
        super().__init__(diff.format_report())


@dataclass(frozen=True)
class GoldenEntry:
    """Normalized metadata and cryptographic digest for one filesystem entry."""

    relpath: str
    file_type: str
    mode: int
    owner: str
    group: str
    size: int | None = None
    mtime_ns: int | None = None
    sha256: str | None = None
    symlink_target: str | None = None
    target_sha256: str | None = None
    target_kind: str | None = None

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "relpath": self.relpath,
            "file_type": self.file_type,
            "mode": f"0{self.mode:03o}",
            "owner": self.owner,
            "group": self.group,
        }
        if self.size is not None:
            out["size"] = self.size
        if self.mtime_ns is not None:
            out["mtime_ns"] = self.mtime_ns
        if self.sha256 is not None:
            out["sha256"] = self.sha256
        if self.symlink_target is not None:
            out["symlink_target"] = self.symlink_target
        if self.target_sha256 is not None:
            out["target_sha256"] = self.target_sha256
        if self.target_kind is not None:
            out["target_kind"] = self.target_kind
        return out

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> GoldenEntry:
        if not isinstance(raw, Mapping):
            raise GoldenStateError("manifest entry must be an object")
        for req in _ENTRY_COMMON_REQUIRED:
            if req not in raw:
                raise GoldenStateError(f"manifest entry missing required field {req!r}")
        relpath = _validate_relpath(raw["relpath"])
        file_type = raw["file_type"]
        if not isinstance(file_type, str) or file_type not in _ENTRY_ALLOWED_BY_TYPE:
            raise GoldenStateError(f"unsupported file_type {file_type!r} for {relpath!r}")
        allowed_keys = _ENTRY_ALLOWED_BY_TYPE[file_type]
        unknown = sorted(set(raw.keys()) - allowed_keys)
        if unknown:
            raise GoldenStateError(
                f"unknown or incompatible field(s) {unknown!r} on {file_type!r} entry {relpath!r}"
            )
        mode = _validate_mode(raw["mode"], relpath)
        owner = _validate_nonempty_str(raw["owner"], "owner", relpath)
        group = _validate_nonempty_str(raw["group"], "group", relpath)

        mtime_ns = raw.get("mtime_ns")
        if mtime_ns is not None:
            if not _is_strict_int(mtime_ns) or mtime_ns < 0:
                raise GoldenStateError(f"invalid mtime_ns {mtime_ns!r} for {relpath!r}")

        size: int | None = None
        sha256: str | None = None
        symlink_target: str | None = None
        target_sha256: str | None = None
        target_kind: str | None = None

        if file_type == "regular":
            if "size" not in raw or not _is_strict_int(raw["size"]) or raw["size"] < 0:
                raise GoldenStateError(f"regular entry {relpath!r} requires non-negative integer size")
            size = raw["size"]
            if raw.get("sha256") is not None:
                sha256 = _validate_sha256(raw["sha256"], "sha256", relpath)
        elif file_type == "symlink":
            if "symlink_target" not in raw:
                raise GoldenStateError(f"symlink entry {relpath!r} requires symlink_target")
            symlink_target = _validate_nonempty_str(raw["symlink_target"], "symlink_target", relpath)
            if raw.get("target_kind") is not None:
                tk = raw["target_kind"]
                if tk not in ("regular", "dir"):
                    raise GoldenStateError(f"invalid target_kind {tk!r} for {relpath!r}")
                target_kind = tk
            if raw.get("target_sha256") is not None:
                target_sha256 = _validate_sha256(raw["target_sha256"], "target_sha256", relpath)
            if target_kind == "dir" and target_sha256 is not None:
                raise GoldenStateError(f"directory symlink entry {relpath!r} cannot carry target_sha256")
            if target_kind == "regular" and target_sha256 is None:
                raise GoldenStateError(f"regular symlink entry {relpath!r} requires target_sha256")

        return cls(
            relpath=relpath,
            file_type=file_type,
            mode=mode,
            owner=owner,
            group=group,
            size=size,
            mtime_ns=mtime_ns,
            sha256=sha256,
            symlink_target=symlink_target,
            target_sha256=target_sha256,
            target_kind=target_kind,
        )


@dataclass(frozen=True)
class GoldenManifest:
    """Deterministic snapshot of a captured filesystem tree."""

    schema_version: int
    root_label: str
    entries: Mapping[str, GoldenEntry]

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "root_label": self.root_label,
            "entries": {k: self.entries[k].to_dict() for k in sorted(self.entries)},
        }

    def to_json(self, *, indent: int | None = 2) -> str:
        text = json.dumps(
            self.to_dict(),
            sort_keys=True,
            indent=indent,
            ensure_ascii=False,
            separators=(",", ": ") if indent is not None else (",", ":"),
        )
        return text + ("\n" if indent is not None else "")

    def tree_digest(self) -> str:
        """Deterministic SHA-256 over the canonical manifest entries (NAR-style summary)."""
        payload = json.dumps(
            {"entries": {k: self.entries[k].to_dict() for k in sorted(self.entries)}},
            sort_keys=True,
            ensure_ascii=False,
            separators=(",", ":"),
        ).encode("utf-8")
        return "sha256:" + hashlib.sha256(payload).hexdigest()

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> GoldenManifest:
        if not isinstance(raw, Mapping):
            raise GoldenStateError("manifest root must be an object")
        unknown = sorted(set(raw.keys()) - _MANIFEST_KEYS)
        if unknown:
            raise GoldenStateError(f"unknown manifest top-level field(s): {unknown!r}")
        missing = sorted(_MANIFEST_KEYS - set(raw.keys()))
        if missing:
            raise GoldenStateError(f"manifest missing required top-level field(s): {missing!r}")
        sv = raw["schema_version"]
        if not _is_strict_int(sv) or sv != MANIFEST_SCHEMA_VERSION:
            raise GoldenStateError(
                f"unsupported manifest schema_version {sv!r} (expected integer {MANIFEST_SCHEMA_VERSION})"
            )
        root_label = _validate_nonempty_str(raw["root_label"], "root_label", "manifest")
        entries_raw = raw["entries"]
        if not isinstance(entries_raw, Mapping):
            raise GoldenStateError("manifest 'entries' must be an object")
        entries: dict[str, GoldenEntry] = {}
        for relpath in sorted(entries_raw):
            _validate_relpath(relpath)
            entry = GoldenEntry.from_dict(entries_raw[relpath])
            if entry.relpath != relpath:
                raise GoldenStateError(
                    f"manifest key {relpath!r} does not match entry relpath {entry.relpath!r}"
                )
            entries[relpath] = entry
        return cls(
            schema_version=MANIFEST_SCHEMA_VERSION,
            root_label=root_label,
            entries=entries,
        )

    @classmethod
    def from_json(cls, text: str) -> GoldenManifest:
        if not isinstance(text, str):
            raise GoldenStateError("manifest JSON input must be a string")
        try:
            raw = json.loads(text, object_pairs_hook=_reject_duplicate_json_keys)
        except json.JSONDecodeError as exc:
            raise GoldenStateError(f"invalid manifest JSON: {exc}") from exc
        if not isinstance(raw, Mapping):
            raise GoldenStateError("manifest JSON root must be an object")
        return cls.from_dict(raw)


@dataclass(frozen=True)
class DiffItem:
    """One structured difference between golden state and target state."""

    kind: str
    relpath: str
    expected: Any
    actual: Any
    detail: str


@dataclass(frozen=True)
class GoldenDiff:
    """Structured comparison result between a golden tree and a target tree."""

    golden_label: str
    target_label: str
    items: tuple[DiffItem, ...]

    @property
    def ok(self) -> bool:
        return len(self.items) == 0

    def summary_by_kind(self) -> dict[str, int]:
        counts: dict[str, int] = {}
        for item in self.items:
            counts[item.kind] = counts.get(item.kind, 0) + 1
        return dict(sorted(counts.items()))

    def format_report(self) -> str:
        if self.ok:
            return f"golden-state: OK ({self.golden_label} == {self.target_label})"
        summary = ", ".join(f"{k}={v}" for k, v in self.summary_by_kind().items())
        lines = [
            f"golden-state: MISMATCH ({self.golden_label} != {self.target_label}): "
            f"{len(self.items)} finding(s) [{summary}]",
        ]
        for item in self.items:
            lines.append(
                f"  - [{item.kind}] {item.relpath}: {item.detail} "
                f"(expected={item.expected!r}, actual={item.actual!r})"
            )
        return "\n".join(lines)

    def assert_match(self) -> None:
        if not self.ok:
            raise GoldenMismatchError(self)


def default_owner_name(uid: int) -> str:
    try:
        return pwd.getpwuid(uid).pw_name
    except KeyError:
        return f"uid:{uid}"


def default_group_name(gid: int) -> str:
    try:
        return grp.getgrgid(gid).gr_name
    except KeyError:
        return f"gid:{gid}"


def _same_inode_meta(st_a: os.stat_result, st_b: os.stat_result) -> bool:
    return (
        st_a.st_dev == st_b.st_dev
        and st_a.st_ino == st_b.st_ino
        and stat.S_IFMT(st_a.st_mode) == stat.S_IFMT(st_b.st_mode)
        and stat.S_IMODE(st_a.st_mode) == stat.S_IMODE(st_b.st_mode)
        and st_a.st_uid == st_b.st_uid
        and st_a.st_gid == st_b.st_gid
    )


def _hash_regular_file_at(dir_fd: int, name: str, rel: str, expected_st: os.stat_result) -> tuple[str, os.stat_result]:
    try:
        fd = os.open(name, _O_REG_NOFOLLOW, dir_fd=dir_fd)
    except OSError as exc:
        raise GoldenStateError(f"cannot open regular file {rel} with O_NOFOLLOW: {exc}") from exc
    try:
        fst1 = os.fstat(fd)
        if not stat.S_ISREG(fst1.st_mode):
            raise UnsupportedFileTypeError(
                f"{rel} is not a regular file when opened with O_NOFOLLOW (mode={oct(fst1.st_mode)})"
            )
        if not _same_inode_meta(expected_st, fst1) or fst1.st_size != expected_st.st_size:
            raise GoldenStateError(f"concurrent modification detected opening regular file {rel}")
        digest = hashlib.sha256()
        total_read = 0
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            digest.update(chunk)
            total_read += len(chunk)
        fst2 = os.fstat(fd)
        if (
            not _same_inode_meta(fst1, fst2)
            or fst2.st_size != fst1.st_size
            or fst2.st_mtime_ns != fst1.st_mtime_ns
            or total_read != fst2.st_size
        ):
            raise GoldenStateError(f"concurrent modification detected while reading regular file {rel}")
        try:
            post_st = os.lstat(name, dir_fd=dir_fd)
        except OSError as exc:
            raise GoldenStateError(f"entry {rel} disappeared during capture: {exc}") from exc
        if not _same_inode_meta(fst2, post_st):
            raise GoldenStateError(f"directory entry {rel} replaced during capture")
        return "sha256:" + digest.hexdigest(), fst2
    finally:
        os.close(fd)


def _inspect_dereferenced_symlink_target(
    link_full_path: Path,
    raw_target: str,
    rel: str,
    *,
    allowed_roots: Sequence[Path] | None = None,
) -> tuple[str, str | None]:
    """Verify and hash a symlink's resolved target fail-closed.

    Returns ``("regular", "sha256:<hex>")`` for regular targets and ``("dir", None)``
    for intentional directory targets. Dangling, unreadable, special-file, or
    out-of-store targets raise ``GoldenStateError`` / ``UnsupportedFileTypeError``.
    """
    resolved = Path(os.path.realpath(os.fspath(link_full_path)))
    if allowed_roots is not None:
        if not any(resolved.is_relative_to(ar) for ar in allowed_roots):
            raise GoldenStateError(
                f"symlink {rel} -> {raw_target!r} resolves to {resolved}, outside allowed target roots"
            )
    try:
        target_lstat = os.lstat(os.fspath(resolved))
    except OSError as exc:
        raise GoldenStateError(
            f"symlink {rel} -> {raw_target!r} target {resolved} is unreachable or dangling: {exc}"
        ) from exc
    if stat.S_ISLNK(target_lstat.st_mode):
        raise GoldenStateError(f"symlink {rel} target {resolved} did not resolve past symlink")
    if stat.S_ISDIR(target_lstat.st_mode):
        try:
            dfd = os.open(os.fspath(resolved), _O_DIR_NOFOLLOW)
        except OSError as exc:
            raise GoldenStateError(f"cannot open symlink directory target {resolved} for {rel}: {exc}") from exc
        try:
            fst = os.fstat(dfd)
            if not stat.S_ISDIR(fst.st_mode) or not _same_inode_meta(target_lstat, fst):
                raise GoldenStateError(f"concurrent modification on symlink directory target for {rel}")
        finally:
            os.close(dfd)
        return "dir", None
    if not stat.S_ISREG(target_lstat.st_mode):
        raise UnsupportedFileTypeError(
            f"symlink {rel} resolves to unsupported target type at {resolved} (mode={oct(target_lstat.st_mode)})"
        )
    try:
        fd = os.open(os.fspath(resolved), _O_REG_NOFOLLOW)
    except OSError as exc:
        raise GoldenStateError(f"cannot open symlink target {resolved} for {rel}: {exc}") from exc
    try:
        fst1 = os.fstat(fd)
        if not stat.S_ISREG(fst1.st_mode):
            raise UnsupportedFileTypeError(
                f"symlink {rel} target {resolved} is not a regular file when opened (mode={oct(fst1.st_mode)})"
            )
        if not _same_inode_meta(target_lstat, fst1) or fst1.st_size != target_lstat.st_size:
            raise GoldenStateError(f"concurrent modification opening symlink target for {rel}")
        digest = hashlib.sha256()
        total_read = 0
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            digest.update(chunk)
            total_read += len(chunk)
        fst2 = os.fstat(fd)
        if (
            not _same_inode_meta(fst1, fst2)
            or fst2.st_size != fst1.st_size
            or fst2.st_mtime_ns != fst1.st_mtime_ns
            or total_read != fst2.st_size
        ):
            raise GoldenStateError(f"concurrent modification reading symlink target for {rel}")
        return "regular", "sha256:" + digest.hexdigest()
    finally:
        os.close(fd)


def _normalize_symlink_target(
    raw_target: str,
    symlink_prefix_map: Mapping[str, str] | None,
) -> str:
    if not symlink_prefix_map:
        return raw_target
    # Longest prefix first so more specific roots win deterministically.
    for prefix in sorted(symlink_prefix_map, key=len, reverse=True):
        clean_prefix = prefix.rstrip("/")
        if not clean_prefix:
            continue
        replacement = symlink_prefix_map[prefix].rstrip("/")
        if raw_target == clean_prefix:
            return replacement
        if raw_target.startswith(clean_prefix + "/"):
            return replacement + raw_target[len(clean_prefix) :]
    return raw_target


def _should_hash_relpath(
    relpath: str,
    *,
    hash_all: bool,
    critical_globs: Sequence[str],
) -> bool:
    if hash_all:
        return True
    return any(fnmatch(relpath, pat) for pat in critical_globs)


def _classify_mode(st_mode: int, path: Path) -> str:
    if stat.S_ISREG(st_mode):
        return "regular"
    if stat.S_ISDIR(st_mode):
        return "dir"
    if stat.S_ISLNK(st_mode):
        return "symlink"
    raise UnsupportedFileTypeError(
        f"unsupported filesystem entry type at {path} (mode={oct(st_mode)})"
    )


def capture_golden_tree(
    root: Path,
    *,
    root_label: str | None = None,
    include_dirs: bool = True,
    hash_all: bool = True,
    critical_globs: Sequence[str] = (),
    mtime_mode: str = "normalize",
    owner_normalizer: Callable[[int], str] | None = None,
    group_normalizer: Callable[[int], str] | None = None,
    symlink_prefix_map: Mapping[str, str] | None = None,
    verify_symlink_target_content: bool = False,
    allowed_symlink_target_roots: Sequence[Path] | None = None,
    ignore_relpaths: Collection[str] = (),
) -> GoldenManifest:
    """Capture a filesystem tree into a deterministic `GoldenManifest` using pinned dir_fds."""
    if mtime_mode not in ("normalize", "exact"):
        raise GoldenStateError(f"unsupported mtime_mode {mtime_mode!r}; expected 'normalize' or 'exact'")
    try:
        root_lstat = os.lstat(os.fspath(root))
    except OSError as exc:
        raise GoldenStateError(f"cannot lstat root {root}: {exc}") from exc
    if stat.S_ISLNK(root_lstat.st_mode) or not stat.S_ISDIR(root_lstat.st_mode):
        raise GoldenStateError(f"golden root {root} must be a real non-symlink directory")
    try:
        root_fd = os.open(os.fspath(root), _O_DIR_NOFOLLOW)
    except OSError as exc:
        raise GoldenStateError(f"cannot open golden root {root} with O_NOFOLLOW|O_DIRECTORY: {exc}") from exc

    eff_owner = owner_normalizer or default_owner_name
    eff_group = group_normalizer or default_group_name
    ignored = frozenset(ignore_relpaths)
    entries: dict[str, GoldenEntry] = {}

    eff_allowed_roots: tuple[Path, ...] | None = None
    if allowed_symlink_target_roots is not None:
        eff_allowed_roots = tuple(Path(os.path.realpath(os.fspath(p))) for p in allowed_symlink_target_roots)
    elif verify_symlink_target_content and symlink_prefix_map:
        eff_allowed_roots = tuple(
            Path(os.path.realpath(prefix)) for prefix in symlink_prefix_map if prefix.rstrip("/")
        )

    def _walk(cur_fd: int, cur_path: Path, rel_prefix: str) -> None:
        names = sorted(os.listdir(cur_fd))
        for name in names:
            if "/" in name or name in ("", ".", ".."):
                raise GoldenStateError(f"invalid directory entry name {name!r}")
            rel = f"{rel_prefix}/{name}" if rel_prefix else name
            if rel in ignored:
                continue
            try:
                st = os.lstat(name, dir_fd=cur_fd)
            except OSError as exc:
                raise GoldenStateError(f"cannot lstat {rel}: {exc}") from exc
            full = cur_path / name
            ftype = _classify_mode(st.st_mode, full)

            if ftype == "dir":
                try:
                    child_fd = os.open(name, _O_DIR_NOFOLLOW, dir_fd=cur_fd)
                except OSError as exc:
                    raise GoldenStateError(f"cannot open directory {rel} without following symlinks: {exc}") from exc
                try:
                    fst = os.fstat(child_fd)
                    if not stat.S_ISDIR(fst.st_mode) or not _same_inode_meta(st, fst):
                        raise GoldenStateError(f"concurrent modification detected for directory {rel}")
                    if include_dirs:
                        entries[rel] = GoldenEntry(
                            relpath=rel,
                            file_type="dir",
                            mode=stat.S_IMODE(fst.st_mode),
                            owner=eff_owner(fst.st_uid),
                            group=eff_group(fst.st_gid),
                            size=None,
                            mtime_ns=None if mtime_mode == "normalize" else fst.st_mtime_ns,
                        )
                    _walk(child_fd, full, rel)
                finally:
                    os.close(child_fd)
            elif ftype == "regular":
                if _should_hash_relpath(rel, hash_all=hash_all, critical_globs=critical_globs):
                    sha, fst = _hash_regular_file_at(cur_fd, name, rel, st)
                else:
                    sha, fst = None, st
                entries[rel] = GoldenEntry(
                    relpath=rel,
                    file_type="regular",
                    mode=stat.S_IMODE(fst.st_mode),
                    owner=eff_owner(fst.st_uid),
                    group=eff_group(fst.st_gid),
                    size=fst.st_size,
                    mtime_ns=None if mtime_mode == "normalize" else fst.st_mtime_ns,
                    sha256=sha,
                )
            else:
                try:
                    raw_target = os.readlink(name, dir_fd=cur_fd)
                    post_st = os.lstat(name, dir_fd=cur_fd)
                except OSError as exc:
                    raise GoldenStateError(f"cannot readlink {rel}: {exc}") from exc
                if not stat.S_ISLNK(post_st.st_mode) or not _same_inode_meta(st, post_st):
                    raise GoldenStateError(f"concurrent modification detected on symlink {rel}")
                norm_target = _normalize_symlink_target(raw_target, symlink_prefix_map)
                target_kind: str | None = None
                target_sha: str | None = None
                if verify_symlink_target_content:
                    target_kind, target_sha = _inspect_dereferenced_symlink_target(
                        full,
                        raw_target,
                        rel,
                        allowed_roots=eff_allowed_roots,
                    )
                entries[rel] = GoldenEntry(
                    relpath=rel,
                    file_type="symlink",
                    mode=stat.S_IMODE(post_st.st_mode),
                    owner=eff_owner(post_st.st_uid),
                    group=eff_group(post_st.st_gid),
                    size=None,
                    mtime_ns=None if mtime_mode == "normalize" else post_st.st_mtime_ns,
                    symlink_target=norm_target,
                    target_sha256=target_sha,
                    target_kind=target_kind,
                )

    try:
        root_fst = os.fstat(root_fd)
        if not stat.S_ISDIR(root_fst.st_mode) or not _same_inode_meta(root_lstat, root_fst):
            raise GoldenStateError(f"concurrent modification detected on golden root {root}")
        _walk(root_fd, Path(os.path.realpath(os.fspath(root))), "")
    finally:
        os.close(root_fd)

    return GoldenManifest(
        schema_version=MANIFEST_SCHEMA_VERSION,
        root_label=root_label or root.name or os.fspath(root),
        entries=entries,
    )


def compare_manifests(
    golden: GoldenManifest,
    target: GoldenManifest,
    *,
    check_mtime: bool = False,
    mtime_tolerance_ns: int = 0,
    check_dir_mode: bool = True,
    check_symlink_mode: bool = False,
    check_owner: bool = True,
    check_group: bool = True,
    check_symlink_target_content: bool = False,
) -> GoldenDiff:
    """Compare two `GoldenManifest` snapshots and return structured diagnostics."""
    items: list[DiffItem] = []
    all_paths = sorted(set(golden.entries) | set(target.entries))

    for rel in all_paths:
        g = golden.entries.get(rel)
        t = target.entries.get(rel)
        if g is not None and t is None:
            items.append(
                DiffItem(
                    kind="missing",
                    relpath=rel,
                    expected=g.file_type,
                    actual=None,
                    detail="entry present in golden state is missing from target",
                )
            )
            continue
        if g is None and t is not None:
            items.append(
                DiffItem(
                    kind="extra",
                    relpath=rel,
                    expected=None,
                    actual=t.file_type,
                    detail="unexpected extra entry in target absent from golden state",
                )
            )
            continue

        assert g is not None and t is not None
        if g.file_type != t.file_type:
            items.append(
                DiffItem(
                    kind="type_mismatch",
                    relpath=rel,
                    expected=g.file_type,
                    actual=t.file_type,
                    detail="filesystem entry type differs",
                )
            )
            continue

        if check_owner and g.owner != t.owner:
            items.append(
                DiffItem(
                    kind="owner_mismatch",
                    relpath=rel,
                    expected=g.owner,
                    actual=t.owner,
                    detail="logical owner differs",
                )
            )
        if check_group and g.group != t.group:
            items.append(
                DiffItem(
                    kind="group_mismatch",
                    relpath=rel,
                    expected=g.group,
                    actual=t.group,
                    detail="logical group differs",
                )
            )

        if g.file_type == "regular":
            if g.mode != t.mode:
                items.append(
                    DiffItem(
                        kind="mode_mismatch",
                        relpath=rel,
                        expected=f"0{g.mode:03o}",
                        actual=f"0{t.mode:03o}",
                        detail="regular file permission bits differ",
                    )
                )
            if g.size != t.size:
                items.append(
                    DiffItem(
                        kind="size_mismatch",
                        relpath=rel,
                        expected=g.size,
                        actual=t.size,
                        detail="regular file byte length differs",
                    )
                )
            if g.sha256 is not None or t.sha256 is not None:
                if g.sha256 != t.sha256:
                    items.append(
                        DiffItem(
                            kind="sha256_mismatch",
                            relpath=rel,
                            expected=g.sha256,
                            actual=t.sha256,
                            detail="regular file SHA-256 content digest differs",
                        )
                    )
        elif g.file_type == "dir":
            if check_dir_mode and g.mode != t.mode:
                items.append(
                    DiffItem(
                        kind="mode_mismatch",
                        relpath=rel,
                        expected=f"0{g.mode:03o}",
                        actual=f"0{t.mode:03o}",
                        detail="directory permission bits differ",
                    )
                )
        elif g.file_type == "symlink":
            if check_symlink_mode and g.mode != t.mode:
                items.append(
                    DiffItem(
                        kind="mode_mismatch",
                        relpath=rel,
                        expected=f"0{g.mode:03o}",
                        actual=f"0{t.mode:03o}",
                        detail="symlink permission bits differ",
                    )
                )
            if g.symlink_target != t.symlink_target:
                items.append(
                    DiffItem(
                        kind="symlink_target_mismatch",
                        relpath=rel,
                        expected=g.symlink_target,
                        actual=t.symlink_target,
                        detail="symlink readlink target differs",
                    )
                )
            if check_symlink_target_content:
                if g.target_kind != t.target_kind:
                    items.append(
                        DiffItem(
                            kind="symlink_target_kind_mismatch",
                            relpath=rel,
                            expected=g.target_kind,
                            actual=t.target_kind,
                            detail="dereferenced symlink target kind differs",
                        )
                    )
                elif g.target_kind == "dir" and t.target_kind == "dir":
                    pass
                elif g.target_sha256 is None or t.target_sha256 is None:
                    items.append(
                        DiffItem(
                            kind="symlink_content_unverifiable",
                            relpath=rel,
                            expected=g.target_sha256,
                            actual=t.target_sha256,
                            detail="symlink target content verification requested without payload digest evidence",
                        )
                    )
                elif g.target_sha256 != t.target_sha256:
                    items.append(
                        DiffItem(
                            kind="symlink_content_sha256_mismatch",
                            relpath=rel,
                            expected=g.target_sha256,
                            actual=t.target_sha256,
                            detail="dereferenced symlink payload SHA-256 differs",
                        )
                    )

        if check_mtime:
            if not _is_strict_int(mtime_tolerance_ns) or mtime_tolerance_ns < 0:
                raise GoldenStateError(f"invalid mtime_tolerance_ns {mtime_tolerance_ns!r}")
            if g.mtime_ns is None or t.mtime_ns is None:
                items.append(
                    DiffItem(
                        kind="mtime_mismatch",
                        relpath=rel,
                        expected=g.mtime_ns,
                        actual=t.mtime_ns,
                        detail="modification timestamp unavailable for mtime verification (capture with mtime_mode='exact')",
                    )
                )
            elif abs(g.mtime_ns - t.mtime_ns) > mtime_tolerance_ns:
                items.append(
                    DiffItem(
                        kind="mtime_mismatch",
                        relpath=rel,
                        expected=g.mtime_ns,
                        actual=t.mtime_ns,
                        detail=f"modification timestamp differs by more than {mtime_tolerance_ns} ns",
                    )
                )

    return GoldenDiff(
        golden_label=golden.root_label,
        target_label=target.root_label,
        items=tuple(items),
    )


def compare_trees(
    golden_root: Path,
    target_root: Path,
    *,
    golden_label: str = "golden",
    target_label: str = "target",
    include_dirs: bool = True,
    hash_all: bool = True,
    critical_globs: Sequence[str] = (),
    mtime_mode: str | None = None,
    check_mtime: bool = False,
    mtime_tolerance_ns: int = 0,
    owner_normalizer: Callable[[int], str] | None = None,
    group_normalizer: Callable[[int], str] | None = None,
    golden_symlink_prefix_map: Mapping[str, str] | None = None,
    target_symlink_prefix_map: Mapping[str, str] | None = None,
    verify_symlink_target_content: bool = False,
    golden_allowed_symlink_roots: Sequence[Path] | None = None,
    target_allowed_symlink_roots: Sequence[Path] | None = None,
    ignore_relpaths: Collection[str] = (),
) -> GoldenDiff:
    """Capture both `golden_root` and `target_root` and compare them."""
    eff_mtime_mode = ("exact" if check_mtime else "normalize") if mtime_mode is None else mtime_mode
    if check_mtime and eff_mtime_mode != "exact":
        raise GoldenStateError(
            f"check_mtime=True conflicts with mtime_mode={eff_mtime_mode!r}; use mtime_mode='exact'"
        )
    golden = capture_golden_tree(
        golden_root,
        root_label=golden_label,
        include_dirs=include_dirs,
        hash_all=hash_all,
        critical_globs=critical_globs,
        mtime_mode=eff_mtime_mode,
        owner_normalizer=owner_normalizer,
        group_normalizer=group_normalizer,
        symlink_prefix_map=golden_symlink_prefix_map,
        verify_symlink_target_content=verify_symlink_target_content,
        allowed_symlink_target_roots=golden_allowed_symlink_roots,
        ignore_relpaths=ignore_relpaths,
    )
    target = capture_golden_tree(
        target_root,
        root_label=target_label,
        include_dirs=include_dirs,
        hash_all=hash_all,
        critical_globs=critical_globs,
        mtime_mode=eff_mtime_mode,
        owner_normalizer=owner_normalizer,
        group_normalizer=group_normalizer,
        symlink_prefix_map=target_symlink_prefix_map,
        verify_symlink_target_content=verify_symlink_target_content,
        allowed_symlink_target_roots=target_allowed_symlink_roots,
        ignore_relpaths=ignore_relpaths,
    )
    return compare_manifests(
        golden,
        target,
        check_mtime=check_mtime,
        mtime_tolerance_ns=mtime_tolerance_ns,
        check_symlink_target_content=verify_symlink_target_content,
    )


def build_deterministic_ustar(files: Mapping[str, tuple[int, bytes]], *, prefix: str = "") -> bytes:
    """Build a deterministic USTAR archive matching Schema v11 `artifact-tree` rules.

    Sorted POSIX paths, explicit `0o755` parent directories, zeroed uid/gid/mtime,
    regular files and directories only (zero PAX/GNU extensions).
    """
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.USTAR_FORMAT) as tf:
        seen_dirs: set[str] = set()
        for rel in sorted(files):
            parts = rel.split("/")
            for i in range(1, len(parts)):
                drel = "/".join(parts[:i])
                if drel not in seen_dirs:
                    seen_dirs.add(drel)
                    di = tarfile.TarInfo(name=f"{prefix}{drel}")
                    di.type = tarfile.DIRTYPE
                    di.mode = 0o755
                    di.uid = 0
                    di.gid = 0
                    di.uname = ""
                    di.gname = ""
                    di.mtime = 0
                    tf.addfile(di)
            mode, data = files[rel]
            fi = tarfile.TarInfo(name=f"{prefix}{rel}")
            fi.type = tarfile.REGTYPE
            fi.mode = mode
            fi.uid = 0
            fi.gid = 0
            fi.uname = ""
            fi.gname = ""
            fi.mtime = 0
            fi.size = len(data)
            tf.addfile(fi, io.BytesIO(data))
    return buf.getvalue()


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Capture or compare filesystem golden state.")
    sub = parser.add_subparsers(dest="cmd", required=True)

    cap = sub.add_parser("capture", help="Capture a directory tree to deterministic manifest JSON.")
    cap.add_argument("root", type=Path)
    cap.add_argument("--label", default=None)

    cmp_p = sub.add_parser("compare", help="Compare two directory trees and exit 0 iff identical.")
    cmp_p.add_argument("golden", type=Path)
    cmp_p.add_argument("target", type=Path)

    args = parser.parse_args(argv)
    try:
        if args.cmd == "capture":
            manifest = capture_golden_tree(args.root, root_label=args.label)
            sys.stdout.write(manifest.to_json())
            return 0

        diff = compare_trees(args.golden, args.target)
    except (GoldenStateError, OSError) as exc:
        print(f"golden-state: ERROR: {exc}", file=sys.stderr)
        return 2
    print(diff.format_report())
    return 0 if diff.ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
