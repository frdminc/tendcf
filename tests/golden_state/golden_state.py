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
        return out

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> GoldenEntry:
        mode_raw = raw["mode"]
        if isinstance(mode_raw, str):
            mode = int(mode_raw, 8)
        elif isinstance(mode_raw, int) and not isinstance(mode_raw, bool):
            mode = mode_raw
        else:
            raise GoldenStateError(f"invalid mode {mode_raw!r} for {raw.get('relpath')!r}")
        file_type = raw["file_type"]
        if file_type not in ("regular", "dir", "symlink"):
            raise GoldenStateError(f"unsupported file_type {file_type!r}")
        return cls(
            relpath=str(raw["relpath"]),
            file_type=file_type,
            mode=mode,
            owner=str(raw["owner"]),
            group=str(raw["group"]),
            size=raw.get("size"),
            mtime_ns=raw.get("mtime_ns"),
            sha256=raw.get("sha256"),
            symlink_target=raw.get("symlink_target"),
            target_sha256=raw.get("target_sha256"),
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
        sv = raw.get("schema_version")
        if sv != MANIFEST_SCHEMA_VERSION:
            raise GoldenStateError(
                f"unsupported manifest schema_version {sv!r} (expected {MANIFEST_SCHEMA_VERSION})"
            )
        entries_raw = raw.get("entries")
        if not isinstance(entries_raw, Mapping):
            raise GoldenStateError("manifest 'entries' must be an object")
        entries: dict[str, GoldenEntry] = {}
        for relpath in sorted(entries_raw):
            entry = GoldenEntry.from_dict(entries_raw[relpath])
            if entry.relpath != relpath:
                raise GoldenStateError(
                    f"manifest key {relpath!r} does not match entry relpath {entry.relpath!r}"
                )
            entries[relpath] = entry
        return cls(
            schema_version=MANIFEST_SCHEMA_VERSION,
            root_label=str(raw.get("root_label", "")),
            entries=entries,
        )

    @classmethod
    def from_json(cls, text: str) -> GoldenManifest:
        try:
            raw = json.loads(text)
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


def _hash_regular_file_nofollow(path: Path) -> str:
    fd = os.open(os.fspath(path), _O_REG_NOFOLLOW)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise UnsupportedFileTypeError(
                f"{path} is not a regular file when opened with O_NOFOLLOW (mode={oct(st.st_mode)})"
            )
        digest = hashlib.sha256()
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            digest.update(chunk)
        return "sha256:" + digest.hexdigest()
    finally:
        os.close(fd)


def _hash_dereferenced_regular_target(link_path: Path) -> str | None:
    """Hash a symlink's resolved target if it resolves to a regular file; return None for directories/dangling."""
    try:
        st = os.stat(os.fspath(link_path))
    except OSError:
        return None
    if not stat.S_ISREG(st.st_mode):
        return None
    digest = hashlib.sha256()
    with open(os.fspath(link_path), "rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            digest.update(chunk)
    return "sha256:" + digest.hexdigest()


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
    ignore_relpaths: Collection[str] = (),
) -> GoldenManifest:
    """Capture a filesystem tree into a deterministic `GoldenManifest` without following symlinks."""
    if mtime_mode not in ("normalize", "exact"):
        raise GoldenStateError(f"unsupported mtime_mode {mtime_mode!r}; expected 'normalize' or 'exact'")
    try:
        root_st = os.lstat(os.fspath(root))
    except OSError as exc:
        raise GoldenStateError(f"cannot lstat root {root}: {exc}") from exc
    if stat.S_ISLNK(root_st.st_mode) or not stat.S_ISDIR(root_st.st_mode):
        raise GoldenStateError(f"golden root {root} must be a real non-symlink directory")

    eff_owner = owner_normalizer or default_owner_name
    eff_group = group_normalizer or default_group_name
    ignored = frozenset(ignore_relpaths)
    entries: dict[str, GoldenEntry] = {}

    def _walk(cur_dir: Path, rel_prefix: str) -> None:
        names = sorted(os.listdir(os.fspath(cur_dir)))
        for name in names:
            rel = f"{rel_prefix}/{name}" if rel_prefix else name
            if rel in ignored:
                continue
            full = cur_dir / name
            st = os.lstat(os.fspath(full))
            ftype = _classify_mode(st.st_mode, full)
            mode = stat.S_IMODE(st.st_mode)
            owner = eff_owner(st.st_uid)
            group = eff_group(st.st_gid)
            mtime_ns = 0 if mtime_mode == "normalize" else st.st_mtime_ns

            if ftype == "dir":
                if include_dirs:
                    entries[rel] = GoldenEntry(
                        relpath=rel,
                        file_type="dir",
                        mode=mode,
                        owner=owner,
                        group=group,
                        size=None,
                        mtime_ns=mtime_ns,
                    )
                _walk(full, rel)
            elif ftype == "regular":
                sha = (
                    _hash_regular_file_nofollow(full)
                    if _should_hash_relpath(rel, hash_all=hash_all, critical_globs=critical_globs)
                    else None
                )
                entries[rel] = GoldenEntry(
                    relpath=rel,
                    file_type="regular",
                    mode=mode,
                    owner=owner,
                    group=group,
                    size=st.st_size,
                    mtime_ns=mtime_ns,
                    sha256=sha,
                )
            else:
                raw_target = os.readlink(os.fspath(full))
                norm_target = _normalize_symlink_target(raw_target, symlink_prefix_map)
                target_sha = (
                    _hash_dereferenced_regular_target(full)
                    if verify_symlink_target_content
                    else None
                )
                entries[rel] = GoldenEntry(
                    relpath=rel,
                    file_type="symlink",
                    mode=mode,
                    owner=owner,
                    group=group,
                    size=None,
                    mtime_ns=mtime_ns,
                    symlink_target=norm_target,
                    target_sha256=target_sha,
                )

    _walk(root, "")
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
            if check_symlink_target_content and (g.target_sha256 != t.target_sha256):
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
            if g.mtime_ns is None or t.mtime_ns is None:
                if g.mtime_ns != t.mtime_ns:
                    items.append(
                        DiffItem(
                            kind="mtime_mismatch",
                            relpath=rel,
                            expected=g.mtime_ns,
                            actual=t.mtime_ns,
                            detail="modification timestamp presence differs",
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
    mtime_mode: str = "normalize",
    check_mtime: bool = False,
    mtime_tolerance_ns: int = 0,
    owner_normalizer: Callable[[int], str] | None = None,
    group_normalizer: Callable[[int], str] | None = None,
    golden_symlink_prefix_map: Mapping[str, str] | None = None,
    target_symlink_prefix_map: Mapping[str, str] | None = None,
    verify_symlink_target_content: bool = False,
    ignore_relpaths: Collection[str] = (),
) -> GoldenDiff:
    """Capture both `golden_root` and `target_root` and compare them."""
    golden = capture_golden_tree(
        golden_root,
        root_label=golden_label,
        include_dirs=include_dirs,
        hash_all=hash_all,
        critical_globs=critical_globs,
        mtime_mode=mtime_mode,
        owner_normalizer=owner_normalizer,
        group_normalizer=group_normalizer,
        symlink_prefix_map=golden_symlink_prefix_map,
        verify_symlink_target_content=verify_symlink_target_content,
        ignore_relpaths=ignore_relpaths,
    )
    target = capture_golden_tree(
        target_root,
        root_label=target_label,
        include_dirs=include_dirs,
        hash_all=hash_all,
        critical_globs=critical_globs,
        mtime_mode=mtime_mode,
        owner_normalizer=owner_normalizer,
        group_normalizer=group_normalizer,
        symlink_prefix_map=target_symlink_prefix_map,
        verify_symlink_target_content=verify_symlink_target_content,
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
    if args.cmd == "capture":
        manifest = capture_golden_tree(args.root, root_label=args.label)
        sys.stdout.write(manifest.to_json())
        return 0

    diff = compare_trees(args.golden, args.target)
    print(diff.format_report())
    return 0 if diff.ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
