"""Schema v11 user-scope Site Model authoring, conflict proofs, and artifact packager (frdminc/tendcf#156 PR C).

Compiles optional `user-scope.yml` (private + composed foreign inputs) into
Schema v11 goal-file domains (`artifact-tree`, `file`, `symlink`, `link-writer`)
and content-addressed release artifacts (`targets/blobs/sha256-<hex>` and
deterministic raw-USTAR `targets/trees/sha256-<hex>.tar`).

Security & correctness invariants:
  - Darwin-first State 1 gating: refuses any user-scope entry selected on a
    non-`macos` or non-`launchd` host rather than emitting partial maps.
  - Zero `$HOME` or `~` interpolation: per-host destinations resolve strictly
    from explicit host user inventory (`HostSpec.users` / `--user-home` /
    `fleet.yml users`) or literal canonical `abs_path`.
  - Exact Darwin comparison key parity with `tools/v11_contract.py`:
    `toNFC(toCasefold(toNFD(path)))`, `/System/Volumes/Data` firmlink strip,
    `/private/{etc,var,tmp}` alias normalization, forbidden `/System/Volumes/Data`,
    `/Volumes`, and `/.vol` prefixes, forbidden embedded `sha256:`/`ed25519:`
    trust literals, and full cross-domain disjointness across `file`, `symlink`,
    and `link-writer` entries (including proper ancestor/descendant overlap).
  - Zero-TOCTOU content packaging:
    - Pinned foreign inputs (`site.lock` + `input_cache`) read `source` blobs
      and `source_dir` trees exclusively from the single-pass Git-tree-verified
      in-memory snapshot (`UserScopeSource.memory_files`).
    - Local site and dev-override sources open every directory component with
      `O_DIRECTORY | O_NOFOLLOW` and every leaf with `O_RDONLY | O_NOFOLLOW |
      O_NONBLOCK` + `fstat(S_ISREG)`, capping blob size at 16 MiB and USTAR tree
      archives at 512 MiB / 65,536 files.
  - Byte-level USTAR parity with `tools/v11_device_stage4.py`:
    uncompressed `tarfile.USTAR_FORMAT` (zero PAX/GNU extensions), regular files
    and directories only, `uid=0/gid=0/mtime=0`, modes strictly `0o555` (dirs)
    and `0o755`/`0o644` (files, zero setuid/setgid/sticky/world-write), NFC and
    Darwin case-insensitive path uniqueness across all files and parent dirs,
    and compile-time verification that every `symlink.target.relpath` exists in
    its referenced `artifact-tree`.
"""

from __future__ import annotations

import hashlib
import io
import os
import re
import stat
import tarfile
import unicodedata
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .sitemodel import Document

MAX_FILE_BLOB_BYTES = 16 * 1024 * 1024  # 16 MiB (D3 / O-3)
MAX_TREE_ARCHIVE_BYTES = 512 * 1024 * 1024  # 512 MiB
MAX_TREE_FILE_COUNT = 65536
MAX_TREE_MEMBERS = 131072
MAX_TREE_DEPTH = 64

RESERVED_USER_DOMAINS: frozenset[str] = frozenset({"device-trust", "supervision"})
VALID_LINK_WRITERS: frozenset[str] = frozenset({"paseo", "homebrew", "mise", "apple", "third-party"})
VALID_CONFLICT_POLICIES: frozenset[str] = frozenset({"refuse", "backup", "overwrite"})

IDENTIFIER_RE = re.compile(r"^[a-z0-9][a-z0-9-]*\Z")
UNIX_NAME_RE = re.compile(r"^[a-z_][a-z0-9_-]*\Z")
FILE_MODE_RE = re.compile(r"^0[0-7]{3}\Z")
EMBEDDED_TRUST_LITERAL_RE = re.compile(r"(?:ed25519|sha256):[0-9a-f]{64}", re.IGNORECASE)
NON_ROOT_ABS_PATH_RE = re.compile(
    r"^(?!.*/\.\.?(?:/|\Z))(?:/[^/\u0000-\u001f\u007f\ufffe\uffff]+)+\Z"
)
REL_PATH_RE = re.compile(
    r"^(?!.*(?:^|/)\.\.?(?:/|\Z))[^/\u0000-\u001f\u007f\ufffe\uffff]+(?:/[^/\u0000-\u001f\u007f\ufffe\uffff]+)*\Z"
)
LINK_WRITER_KEY_RE = re.compile(
    r"^(?!.*/\.\.?(?:/|\*|\Z))(?:/[^/*\u0000-\u001f\u007f\ufffe\uffff]+)+(?:\*)?\Z"
)
REL_LINK_WRITER_KEY_RE = re.compile(
    r"^(?!.*(?:^|/)\.\.?(?:/|\*|\Z))[^/*\u0000-\u001f\u007f\ufffe\uffff]+(?:/[^/*\u0000-\u001f\u007f\ufffe\uffff]+)*(?:\*)?\Z"
)
UNSAFE_PATH_CHARS_RE = re.compile(
    "[\u0000-\u001f\u007f\u0085\u00ad\u061c\u200b-\u200f\u2028-\u202e\u2066-\u2069"
    "\ufdd0-\ufdef\ufeff\ufffe\uffff"
    "\U0001fffe\U0001ffff\U0002fffe\U0002ffff\U0003fffe\U0003ffff\U0004fffe\U0004ffff"
    "\U0005fffe\U0005ffff\U0006fffe\U0006ffff\U0007fffe\U0007ffff\U0008fffe\U0008ffff"
    "\U0009fffe\U0009ffff\U000afffe\U000affff\U000bfffe\U000bffff\U000cfffe\U000cffff"
    "\U000dfffe\U000dffff\U000efffe\U000effff\U000ffffe\U000fffff\U0010fffe\U0010ffff]"
)

DARWIN_DATA_VOLUME_PREFIX = "/system/volumes/data"
DARWIN_UNRESOLVED_ALIAS_PREFIXES: tuple[str, ...] = (
    "/system/volumes/data",
    "/volumes",
    "/.vol",
)


class UserScopeError(ValueError):
    """User-scope inventory, content packaging, or compilation error."""


@dataclass(frozen=True)
class HostUser:
    """Explicit per-host user inventory entry (`owner`, `group`, canonical `home`)."""

    owner: str
    group: str
    home: str

    def __post_init__(self) -> None:
        if not isinstance(self.owner, str) or not (1 <= len(self.owner) <= 32) or not UNIX_NAME_RE.match(self.owner):
            raise UserScopeError(f"invalid host user owner {self.owner!r} (expected POSIX unix_name)")
        if not isinstance(self.group, str) or not (1 <= len(self.group) <= 32) or not UNIX_NAME_RE.match(self.group):
            raise UserScopeError(f"invalid host user group {self.group!r} (expected POSIX unix_name)")
        err = validate_canonical_abs_path(self.home, label=f"home for user {self.owner!r}")
        if err is not None:
            raise UserScopeError(err)


@dataclass(frozen=True)
class UserScopeSource:
    """Pinned zero-TOCTOU source reader for `file.source` blobs and `artifact_tree.source_dir` trees."""

    label: str
    root_dir: Path | None = None
    root_fd: int | None = None
    memory_files: Mapping[str, tuple[int, bytes]] | None = None
    base_rel_prefix: str = ""


@dataclass(frozen=True)
class BuiltArtifactTree:
    """Deterministic raw-USTAR archive built from a verified source directory."""

    sha256_prefixed: str
    sha256_hex: str
    tar_bytes: bytes
    file_count: int
    total_bytes: int
    member_paths: frozenset[str]  # every regular file and directory relpath inside archive


@dataclass(frozen=True)
class CompiledUserScope:
    """Compiled Schema v11 user-scope domains + deduplicated content-addressed release targets."""

    domains: dict[str, dict[str, Any]] = field(default_factory=dict)
    blobs: dict[str, bytes] = field(default_factory=dict)  # "targets/blobs/sha256-<hex>" -> bytes
    trees: dict[str, bytes] = field(default_factory=dict)  # "targets/trees/sha256-<hex>.tar" -> bytes
    diagnostics: list[str] = field(default_factory=list)


def canonical_casefold(text: str) -> str:
    """Full Unicode canonical caseless closure matching `tools/v11_contract.py`."""
    return unicodedata.normalize("NFC", unicodedata.normalize("NFD", text).casefold())


def is_darwin_unresolved_alias(path: str) -> bool:
    norm = canonical_casefold(path)
    for pref in DARWIN_UNRESOLVED_ALIAS_PREFIXES:
        if norm == pref or norm.startswith(pref + "/"):
            return True
    return False


def darwin_norm_key(path: str) -> str:
    """Canonical Darwin comparison key matching `tools/v11_contract.py`."""
    norm = canonical_casefold(path)
    if norm.startswith(DARWIN_DATA_VOLUME_PREFIX + "/"):
        norm = norm[len(DARWIN_DATA_VOLUME_PREFIX) :]
    for alias in ("/etc", "/var", "/tmp"):
        if norm == alias or norm.startswith(alias + "/"):
            return "/private" + norm
    return norm


def proper_ancestors(norm_path: str) -> list[str]:
    parts = norm_path.strip("/").split("/")
    out: list[str] = []
    cur = ""
    for part in parts[:-1]:
        cur = f"{cur}/{part}"
        out.append(cur)
    return out


def validate_canonical_abs_path(path: Any, *, label: str) -> str | None:
    if not isinstance(path, str) or not (1 <= len(path) <= 1024):
        return f"{label}: invalid non-root absolute path {path!r}"
    if not NON_ROOT_ABS_PATH_RE.match(path) or UNSAFE_PATH_CHARS_RE.search(path):
        return f"{label}: path {path!r} is not a valid safe canonical non-root absolute path"
    if unicodedata.normalize("NFC", path) != path:
        return f"{label}: path {path!r} is not NFC-normalized"
    if is_darwin_unresolved_alias(path):
        return f"{label}: path {path!r} uses an unresolved Darwin alias prefix (/System/Volumes/Data, /Volumes, /.vol)"
    if EMBEDDED_TRUST_LITERAL_RE.search(path):
        return f"{label}: path {path!r} embeds a trust literal (sha256:/ed25519:)"
    return None


def validate_rel_path(rel: Any, *, label: str) -> str | None:
    if not isinstance(rel, str) or not (1 <= len(rel) <= 1024):
        return f"{label}: invalid relative path {rel!r}"
    if not REL_PATH_RE.match(rel) or UNSAFE_PATH_CHARS_RE.search(rel):
        return f"{label}: relative path {rel!r} is invalid or contains unsafe characters"
    if unicodedata.normalize("NFC", rel) != rel:
        return f"{label}: relative path {rel!r} is not NFC-normalized"
    if EMBEDDED_TRUST_LITERAL_RE.search(rel):
        return f"{label}: relative path {rel!r} embeds a trust literal (sha256:/ed25519:)"
    return None


def validate_link_writer_key(key: Any, *, label: str) -> str | None:
    if not isinstance(key, str) or not (1 <= len(key) <= 1024):
        return f"{label}: invalid link-writer key {key!r}"
    if not LINK_WRITER_KEY_RE.match(key) or UNSAFE_PATH_CHARS_RE.search(key):
        return f"{label}: link-writer key {key!r} is invalid or contains unsafe characters"
    if unicodedata.normalize("NFC", key) != key:
        return f"{label}: link-writer key {key!r} is not NFC-normalized"
    if is_darwin_unresolved_alias(key):
        return f"{label}: link-writer key {key!r} uses an unresolved Darwin alias prefix"
    return None


def _split_link_writer_key(key: str) -> tuple[str, str, bool]:
    """Return `(norm_dir, norm_base_or_prefix, is_prefix)` using Darwin comparison keys."""
    is_prefix = key.endswith("*")
    raw_base_path = key[:-1] if is_prefix else key
    norm = darwin_norm_key(raw_base_path)
    idx = norm.rfind("/")
    parent_dir = norm[:idx] if idx > 0 else "/"
    leaf = norm[idx + 1 :]
    return parent_dir, leaf, is_prefix


def _lw_matches_norm_path(lw_key: str, norm_path: str) -> bool:
    lw_dir, lw_leaf, is_prefix = _split_link_writer_key(lw_key)
    idx = norm_path.rfind("/")
    p_dir = norm_path[:idx] if idx > 0 else "/"
    p_leaf = norm_path[idx + 1 :]
    if p_dir != lw_dir:
        return False
    if is_prefix:
        return p_leaf.startswith(lw_leaf)
    return p_leaf == lw_leaf


def link_writers_conflict(k1: str, k2: str) -> bool:
    """Exact cross-directory overlap check matching `tools/v11_contract.py`."""
    d1, l1, p1 = _split_link_writer_key(k1)
    d2, l2, p2 = _split_link_writer_key(k2)
    if d1 == d2:
        if p1 and p2:
            return l1.startswith(l2) or l2.startswith(l1)
        if p1:
            return l2.startswith(l1)
        if p2:
            return l1.startswith(l2)
        return l1 == l2
    # Cross-directory ancestor/descendant overlap: check whether k1 matches d2 or any ancestor of d2 (or vice versa).
    for anc in [d2, *proper_ancestors(d2)]:
        if anc != "/" and _lw_matches_norm_path(k1, anc):
            return True
    for anc in [d1, *proper_ancestors(d1)]:
        if anc != "/" and _lw_matches_norm_path(k2, anc):
            return True
    return False


def link_writer_conflicts_with_managed_path(lw_key: str, managed_path: str) -> bool:
    """True iff `lw_key` matches `managed_path`, matches a proper ancestor of `managed_path`,
    or `managed_path` is a proper ancestor of `lw_key`'s directory."""
    norm_m = darwin_norm_key(managed_path)
    if _lw_matches_norm_path(lw_key, norm_m):
        return True
    for anc in proper_ancestors(norm_m):
        if _lw_matches_norm_path(lw_key, anc):
            return True
    lw_dir, _, _ = _split_link_writer_key(lw_key)
    if lw_dir == norm_m or lw_dir.startswith(norm_m + "/"):
        return True
    return False


def parse_user_home_flag(spec: str) -> tuple[str, HostUser]:
    """Parse `--user-home [slot=]owner:group:/abs/home` (zero defaults)."""
    if not isinstance(spec, str) or not spec.strip():
        raise UserScopeError("--user-home must not be empty")
    if "=" in spec:
        slot, rest = spec.split("=", 1)
    else:
        slot = ""
        rest = spec
    parts = rest.split(":", 2)
    if len(parts) != 3:
        raise UserScopeError(
            f"invalid --user-home {spec!r}: expected `[slot=]owner:group:/abs/home` "
            "(e.g. `primary=djbclark:staff:/Users/djbclark` or `djbclark:staff:/Users/djbclark`)"
        )
    owner, group, home = parts
    eff_slot = slot if slot else owner
    if not (1 <= len(eff_slot) <= 32) or not UNIX_NAME_RE.match(eff_slot):
        raise UserScopeError(f"invalid --user-home slot {eff_slot!r} in {spec!r}")
    return eff_slot, HostUser(owner=owner, group=group, home=home)


def parse_user_home_flags(specs: list[str] | None) -> dict[str, HostUser]:
    users: dict[str, HostUser] = {}
    for spec in specs or []:
        slot, hu = parse_user_home_flag(spec)
        if slot in users:
            raise UserScopeError(f"duplicate --user-home slot {slot!r} (refused rather than last-wins)")
        users[slot] = hu
    return users


def parse_host_users_mapping(raw_users: Any, *, label: str) -> dict[str, HostUser]:
    """Parse `fleet.hosts[i].users: {<slot>: {owner, group, home}}`."""
    if raw_users is None:
        return {}
    if not isinstance(raw_users, dict):
        raise UserScopeError(f"{label}: `users` must be a mapping of slot -> {{owner, group, home}}")
    out: dict[str, HostUser] = {}
    for slot, rec in raw_users.items():
        if not isinstance(slot, str) or not (1 <= len(slot) <= 32) or not UNIX_NAME_RE.match(slot):
            raise UserScopeError(f"{label}: invalid user slot {slot!r}")
        if not isinstance(rec, dict) or set(rec.keys()) != {"owner", "group", "home"}:
            raise UserScopeError(
                f"{label}.users.{slot}: must be a mapping with exact keys `owner`, `group`, `home`"
            )
        out[slot] = HostUser(owner=rec["owner"], group=rec["group"], home=rec["home"])
    return out


# ---------------------------------------------------------------------------
# Pinned zero-TOCTOU blob and deterministic raw-USTAR artifact-tree reading
# ---------------------------------------------------------------------------

def _normalize_source_relpath(base_prefix: str, relpath: str) -> str:
    if not base_prefix:
        return relpath
    return f"{base_prefix}/{relpath}"


def _open_confined_subpath_fd(root_fd: int, parts: tuple[str, ...], *, want_dir: bool, label: str) -> int:
    """Walk `parts` from pinned `root_fd` with `O_NOFOLLOW` on every component; return opened leaf fd."""
    dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    file_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0)
    cur_fd = os.dup(root_fd)
    try:
        for idx, comp in enumerate(parts):
            is_last = idx == len(parts) - 1
            if comp in ("", ".", "..") or "/" in comp or "\x00" in comp:
                raise UserScopeError(f"{label}: invalid path component {comp!r}")
            try:
                st = os.stat(comp, dir_fd=cur_fd, follow_symlinks=False)
            except OSError as exc:
                raise UserScopeError(f"{label}: cannot inspect component {comp!r}: {exc}") from exc
            if stat.S_ISLNK(st.st_mode):
                raise UserScopeError(f"{label}: symlink component {comp!r} is forbidden inside confined source")
            if is_last and not want_dir:
                if not stat.S_ISREG(st.st_mode):
                    raise UserScopeError(f"{label}: source path is not a regular file")
                try:
                    leaf_fd = os.open(comp, file_flags, dir_fd=cur_fd)
                except OSError as exc:
                    raise UserScopeError(f"{label}: cannot open source regular file: {exc}") from exc
                try:
                    fst = os.fstat(leaf_fd)
                    if not stat.S_ISREG(fst.st_mode):
                        raise UserScopeError(f"{label}: source path changed to non-regular file during open")
                except BaseException:
                    os.close(leaf_fd)
                    raise
                os.close(cur_fd)
                return leaf_fd
            if not stat.S_ISDIR(st.st_mode):
                raise UserScopeError(f"{label}: component {comp!r} is not a directory")
            try:
                nxt_fd = os.open(comp, dir_flags, dir_fd=cur_fd)
            except OSError as exc:
                raise UserScopeError(f"{label}: cannot open directory component {comp!r}: {exc}") from exc
            os.close(cur_fd)
            cur_fd = nxt_fd
        return cur_fd
    except BaseException:
        try:
            os.close(cur_fd)
        except OSError:
            pass
        raise


def _read_fd_bounded(fd: int, *, max_bytes: int, label: str) -> bytes:
    chunks: list[bytes] = []
    total = 0
    while True:
        chunk = os.read(fd, 65536)
        if not chunk:
            break
        total += len(chunk)
        if total > max_bytes:
            raise UserScopeError(f"{label}: exceeds maximum allowed size of {max_bytes} bytes")
        chunks.append(chunk)
    return b"".join(chunks)


def read_confined_blob(source: UserScopeSource, relpath: str, *, label: str) -> bytes:
    """Read a regular file blob (0..16 MiB) strictly confined to `source`."""
    err = validate_rel_path(relpath, label=label)
    if err is not None:
        raise UserScopeError(err)
    full_rel = _normalize_source_relpath(source.base_rel_prefix, relpath)

    if source.memory_files is not None:
        entry = source.memory_files.get(full_rel)
        if entry is None:
            raise UserScopeError(f"{label}: source blob {relpath!r} not found in verified {source.label}")
        _, raw = entry
        if len(raw) > MAX_FILE_BLOB_BYTES:
            raise UserScopeError(
                f"{label}: source blob {relpath!r} ({len(raw)} bytes) exceeds {MAX_FILE_BLOB_BYTES} bytes"
            )
        return raw

    parts = tuple(full_rel.split("/"))
    opened_root: int | None = None
    try:
        if source.root_fd is not None:
            rfd = source.root_fd
        elif source.root_dir is not None:
            dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_CLOEXEC", 0)
            try:
                opened_root = os.open(source.root_dir, dir_flags)
            except OSError as exc:
                raise UserScopeError(f"{label}: cannot open source root {source.root_dir}: {exc}") from exc
            rfd = opened_root
        else:
            raise UserScopeError(f"{label}: no source root configured for {source.label}")

        leaf_fd = _open_confined_subpath_fd(rfd, parts, want_dir=False, label=label)
        try:
            return _read_fd_bounded(leaf_fd, max_bytes=MAX_FILE_BLOB_BYTES, label=label)
        finally:
            os.close(leaf_fd)
    finally:
        if opened_root is not None:
            os.close(opened_root)


def _check_ustar_name_fits(arcname: str, *, label: str) -> None:
    """Verify `arcname` fits POSIX USTAR `prefix[155]` + `name[100]` without PAX/GNU extensions."""
    enc = arcname.encode("utf-8")
    if len(enc) <= 100:
        return
    # USTAR splits at a '/' boundary so prefix <= 155 bytes and name <= 100 bytes.
    split_ok = False
    for idx, b in enumerate(enc):
        if b == ord("/") and 1 <= idx <= 155 and 1 <= (len(enc) - idx - 1) <= 100:
            split_ok = True
            break
    if not split_ok:
        raise UserScopeError(
            f"{label}: archive member path {arcname!r} ({len(enc)} UTF-8 bytes) exceeds POSIX USTAR "
            "prefix[155]/name[100] limits (PAX/GNU extended headers are forbidden in Schema v11 artifact-trees)"
        )


def _build_ustar_from_entries(
    files: dict[str, tuple[int, bytes]],
    dirs: set[str],
    *,
    label: str,
) -> BuiltArtifactTree:
    """Serialize validated `(files, dirs)` into deterministic uncompressed POSIX USTAR tar bytes."""
    if not files:
        raise UserScopeError(f"{label}: artifact-tree source directory contains 0 regular files (min 1 required)")
    if len(files) > MAX_TREE_FILE_COUNT:
        raise UserScopeError(f"{label}: artifact-tree has {len(files)} files (max {MAX_TREE_FILE_COUNT})")

    # Unified Darwin normalized namespace check across ALL files and ALL explicit+implicit parent directories!
    seen_norm: dict[str, tuple[str, str]] = {}  # norm_key -> ("file"|"dir", exact_spelling)
    all_dirs: set[str] = set()

    def _register_dir_chain(drel: str) -> None:
        err = validate_rel_path(drel, label=f"{label} directory {drel!r}")
        if err is not None:
            raise UserScopeError(err)
        parts = drel.split("/")
        for i in range(1, len(parts) + 1):
            sub = "/".join(parts[:i])
            _check_ustar_name_fits(sub, label=label)
            nkey = darwin_norm_key("/" + sub)
            prev = seen_norm.get(nkey)
            if prev is not None:
                prev_kind, prev_spell = prev
                if prev_kind != "dir":
                    raise UserScopeError(
                        f"{label}: directory {sub!r} collides with file {prev_spell!r} under Darwin normalization"
                    )
                if prev_spell != sub:
                    raise UserScopeError(
                        f"{label}: case-variant directory collision {sub!r} vs {prev_spell!r} under Darwin normalization"
                    )
            else:
                seen_norm[nkey] = ("dir", sub)
            all_dirs.add(sub)

    for drel in sorted(dirs, key=lambda s: s.encode("utf-8")):
        _register_dir_chain(drel)

    sanitized_files: dict[str, tuple[int, bytes]] = {}
    for frel in sorted(files.keys(), key=lambda s: s.encode("utf-8")):
        err = validate_rel_path(frel, label=f"{label} file {frel!r}")
        if err is not None:
            raise UserScopeError(err)
        _check_ustar_name_fits(frel, label=label)
        if "/" in frel:
            _register_dir_chain(frel.rsplit("/", 1)[0])
        nkey = darwin_norm_key("/" + frel)
        prev = seen_norm.get(nkey)
        if prev is not None:
            prev_kind, prev_spell = prev
            raise UserScopeError(
                f"{label}: file {frel!r} collides with {prev_kind} {prev_spell!r} under Darwin normalization"
            )
        seen_norm[nkey] = ("file", frel)
        raw_mode, payload = files[frel]
        # Strip setuid/setgid/sticky/world-write; preserve only executable vs non-executable (0o755 vs 0o644).
        eff_mode = 0o755 if (raw_mode & 0o111) else 0o644
        sanitized_files[frel] = (eff_mode, payload)

    total_members = len(all_dirs) + len(sanitized_files)
    if total_members > MAX_TREE_MEMBERS:
        raise UserScopeError(f"{label}: artifact-tree has {total_members} members (max {MAX_TREE_MEMBERS})")

    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:", format=tarfile.USTAR_FORMAT) as tf:
        # Emit all directories sorted by UTF-8 bytes, then all regular files sorted by UTF-8 bytes.
        for drel in sorted(all_dirs, key=lambda s: s.encode("utf-8")):
            ti = tarfile.TarInfo(name=drel)
            ti.type = tarfile.DIRTYPE
            ti.mode = 0o555
            ti.uid = 0
            ti.gid = 0
            ti.uname = ""
            ti.gname = ""
            ti.mtime = 0
            ti.size = 0
            try:
                tf.addfile(ti)
            except ValueError as exc:
                raise UserScopeError(f"{label}: cannot serialize USTAR directory header {drel!r}: {exc}") from exc
        for frel in sorted(sanitized_files.keys(), key=lambda s: s.encode("utf-8")):
            eff_mode, payload = sanitized_files[frel]
            ti = tarfile.TarInfo(name=frel)
            ti.type = tarfile.REGTYPE
            ti.mode = eff_mode
            ti.uid = 0
            ti.gid = 0
            ti.uname = ""
            ti.gname = ""
            ti.mtime = 0
            ti.size = len(payload)
            try:
                tf.addfile(ti, io.BytesIO(payload))
            except ValueError as exc:
                raise UserScopeError(f"{label}: cannot serialize USTAR file header {frel!r}: {exc}") from exc

    tar_bytes = buf.getvalue()
    if len(tar_bytes) < 1024 or (len(tar_bytes) % 512) != 0 or len(tar_bytes) > MAX_TREE_ARCHIVE_BYTES:
        raise UserScopeError(
            f"{label}: serialized USTAR archive length {len(tar_bytes)} is out of bounds [1024, {MAX_TREE_ARCHIVE_BYTES}]"
        )
    sha_hex = hashlib.sha256(tar_bytes).hexdigest()
    member_paths = frozenset(all_dirs | set(sanitized_files.keys()))
    return BuiltArtifactTree(
        sha256_prefixed=f"sha256:{sha_hex}",
        sha256_hex=sha_hex,
        tar_bytes=tar_bytes,
        file_count=len(sanitized_files),
        total_bytes=len(tar_bytes),
        member_paths=member_paths,
    )


def build_deterministic_artifact_tree_tar(
    source: UserScopeSource,
    source_dir_rel: str,
    *,
    label: str,
) -> BuiltArtifactTree:
    """Read `source_dir_rel` confined to `source` and build a deterministic raw-USTAR archive."""
    err = validate_rel_path(source_dir_rel, label=label)
    if err is not None:
        raise UserScopeError(err)
    full_rel = _normalize_source_relpath(source.base_rel_prefix, source_dir_rel)

    if source.memory_files is not None:
        prefix = full_rel + "/"
        files: dict[str, tuple[int, bytes]] = {}
        dirs: set[str] = set()
        total_payload = 0
        for mrel, (mode_int, payload) in sorted(source.memory_files.items()):
            if mrel == full_rel:
                raise UserScopeError(f"{label}: source_dir {source_dir_rel!r} is a regular file, not a directory")
            if not mrel.startswith(prefix):
                continue
            sub_rel = mrel[len(prefix) :]
            if not sub_rel:
                continue
            total_payload += len(payload)
            if total_payload > MAX_TREE_ARCHIVE_BYTES:
                raise UserScopeError(
                    f"{label}: artifact-tree payload exceeds maximum {MAX_TREE_ARCHIVE_BYTES} bytes"
                )
            files[sub_rel] = (mode_int, payload)
            if "/" in sub_rel:
                dirs.add(sub_rel.rsplit("/", 1)[0])
        if not files:
            raise UserScopeError(
                f"{label}: source_dir {source_dir_rel!r} has no regular files inside verified {source.label}"
            )
        return _build_ustar_from_entries(files, dirs, label=label)

    # Disk-backed anchored O_NOFOLLOW walk.
    parts = tuple(full_rel.split("/"))
    dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    file_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0)
    opened_root: int | None = None
    try:
        if source.root_fd is not None:
            rfd = source.root_fd
        elif source.root_dir is not None:
            try:
                opened_root = os.open(
                    source.root_dir,
                    os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_CLOEXEC", 0),
                )
            except OSError as exc:
                raise UserScopeError(f"{label}: cannot open source root {source.root_dir}: {exc}") from exc
            rfd = opened_root
        else:
            raise UserScopeError(f"{label}: no source root configured for {source.label}")

        tree_fd = _open_confined_subpath_fd(rfd, parts, want_dir=True, label=label)
        try:
            files_disk: dict[str, tuple[int, bytes]] = {}
            dirs_disk: set[str] = set()
            total_payload = 0
            member_budget = 0

            def _walk(cur_fd: int, rel_prefix: str, depth: int) -> None:
                nonlocal total_payload, member_budget
                if depth > MAX_TREE_DEPTH:
                    raise UserScopeError(f"{label}: source_dir exceeds maximum nesting depth {MAX_TREE_DEPTH}")
                try:
                    names = sorted(os.listdir(cur_fd), key=lambda s: s.encode("utf-8"))
                except OSError as exc:
                    raise UserScopeError(f"{label}: cannot list directory {rel_prefix or '.'}: {exc}") from exc
                for name in names:
                    member_budget += 1
                    if member_budget > MAX_TREE_MEMBERS:
                        raise UserScopeError(f"{label}: source_dir exceeds {MAX_TREE_MEMBERS} entries")
                    sub_rel = f"{rel_prefix}/{name}" if rel_prefix else name
                    try:
                        st = os.stat(name, dir_fd=cur_fd, follow_symlinks=False)
                    except OSError as exc:
                        raise UserScopeError(f"{label}: cannot lstat {sub_rel!r}: {exc}") from exc
                    if stat.S_ISLNK(st.st_mode):
                        raise UserScopeError(
                            f"{label}: symlink {sub_rel!r} is forbidden inside artifact-tree source_dir"
                        )
                    if stat.S_ISDIR(st.st_mode):
                        dirs_disk.add(sub_rel)
                        try:
                            sub_fd = os.open(name, dir_flags, dir_fd=cur_fd)
                        except OSError as exc:
                            raise UserScopeError(f"{label}: cannot open subdir {sub_rel!r}: {exc}") from exc
                        try:
                            _walk(sub_fd, sub_rel, depth + 1)
                        finally:
                            os.close(sub_fd)
                    elif stat.S_ISREG(st.st_mode):
                        if len(files_disk) >= MAX_TREE_FILE_COUNT:
                            raise UserScopeError(f"{label}: source_dir exceeds {MAX_TREE_FILE_COUNT} regular files")
                        try:
                            ffd = os.open(name, file_flags, dir_fd=cur_fd)
                        except OSError as exc:
                            raise UserScopeError(f"{label}: cannot open file {sub_rel!r}: {exc}") from exc
                        try:
                            fst = os.fstat(ffd)
                            if not stat.S_ISREG(fst.st_mode):
                                raise UserScopeError(f"{label}: {sub_rel!r} changed to non-regular file during open")
                            rem = MAX_TREE_ARCHIVE_BYTES - total_payload
                            raw = _read_fd_bounded(ffd, max_bytes=rem, label=f"{label}:{sub_rel}")
                            total_payload += len(raw)
                            files_disk[sub_rel] = (fst.st_mode & 0o7777, raw)
                        finally:
                            os.close(ffd)
                    else:
                        raise UserScopeError(
                            f"{label}: non-regular entry {sub_rel!r} is forbidden inside artifact-tree source_dir"
                        )

            _walk(tree_fd, "", 0)
            return _build_ustar_from_entries(files_disk, dirs_disk, label=label)
        finally:
            os.close(tree_fd)
    finally:
        if opened_root is not None:
            os.close(opened_root)


# ---------------------------------------------------------------------------
# Site Model selection, conflict proofs, and Schema v11 goal-file rendering
# ---------------------------------------------------------------------------

def _coverage(domain_cfg: dict[str, Any]) -> str:
    if domain_cfg.get("comprehensive", True):
        return "comprehensive"
    return str(domain_cfg["opt_out_reason"])


def _select_entry_for_host(
    record: dict[str, Any],
    *,
    kind_label: str,
    item_label: str,
    where: str,
    host_name: str,
    host_platform: str,
    roles: Mapping[str, Any],
    roles_path: Path,
    diagnostics: list[str],
    errors: list[str],
) -> tuple[bool, str | None]:
    """Apply `hosts:`/`role:`/`platforms:` selection matching `select_services` + R7."""
    reason: str | None = None
    raw_hosts = record.get("hosts")
    if raw_hosts is None:
        hosts: list[str] = []
    elif isinstance(raw_hosts, list) and all(isinstance(h, str) for h in raw_hosts):
        hosts = raw_hosts
    else:
        errors.append(f"{where}: {kind_label} {item_label} has invalid `hosts` {raw_hosts!r}")
        return False, None

    if host_name in hosts:
        reason = "hosts"

    role = record.get("role")
    if role is not None:
        if not isinstance(role, str) or not role:
            errors.append(f"{where}: {kind_label} {item_label} has invalid `role` {role!r}")
            return False, None
        if role not in roles:
            errors.append(
                f"{where}: {kind_label} {item_label} binds role {role!r}, which {roles_path} does not declare"
            )
            return False, None
        role_def = roles[role]
        if role_def.get("main") == host_name:
            reason = reason or f"role:{role}"
        elif host_name in (role_def.get("backups") or []) or host_name in (role_def.get("peers") or []):
            diagnostics.append(
                f"{where}: {kind_label} {item_label}: host {host_name!r} is a backup/peer "
                f"of role {role!r}; not rendered (only `main` receives role-bound entries)"
            )

    if reason is None:
        if not hosts and role is None:
            diagnostics.append(
                f"{where}: {kind_label} {item_label} has neither `hosts` nor `role`; "
                "it is declared on no host and is not rendered"
            )
        return False, None

    platforms = record.get("platforms")
    if not isinstance(platforms, list) or not platforms:
        errors.append(f"{where}: {kind_label} {item_label} missing non-empty `platforms` list")
        return False, None
    if host_platform not in platforms:
        errors.append(
            f"{where}: {kind_label} {item_label} is declared on host {host_name!r} (via {reason}) "
            f"with platforms {platforms!r}, but host platform is {host_platform!r}. "
            "Resolution: fix `platforms:` or `hosts:`/the role assignment so they agree"
        )
        return False, None

    return True, reason


def _resolve_dest_and_owner(
    record: dict[str, Any],
    *,
    kind_label: str,
    where: str,
    host_name: str,
    host_users: Mapping[str, HostUser],
    need_owner_group: bool,
    is_link_writer: bool = False,
) -> tuple[str | None, str | None, str | None, str | None]:
    """Return `(resolved_path, owner, group, error_or_none)` without `$HOME` or `~` interpolation."""
    has_path = "path" in record
    has_home = "home_path" in record
    if has_path == has_home:
        return None, None, None, f"{where}: {kind_label} must declare exactly one of `path` or `home_path`"

    owner: str | None = None
    group: str | None = None
    resolved_path: str

    if has_home:
        slot = record.get("user")
        if not isinstance(slot, str) or not slot:
            return None, None, None, f"{where}: {kind_label} with `home_path` requires `user`"
        hu = host_users.get(slot)
        if hu is None:
            known = sorted(host_users.keys())
            return (
                None,
                None,
                None,
                f"{where}: {kind_label} references user slot {slot!r}, which is not declared in host "
                f"{host_name!r} user inventory (known: {known}). "
                f"Resolution: pass `--user-home {slot}=<owner>:<group>:/Users/<owner>` or declare `users.{slot}` in fleet.yml",
            )
        rel = record["home_path"]
        if is_link_writer:
            if (
                not isinstance(rel, str)
                or not (1 <= len(rel) <= 1024)
                or not REL_LINK_WRITER_KEY_RE.match(rel)
                or UNSAFE_PATH_CHARS_RE.search(rel)
            ):
                return None, None, None, f"{where}: invalid link-writer home_path {rel!r}"
            if unicodedata.normalize("NFC", rel) != rel:
                return None, None, None, f"{where}: link-writer home_path {rel!r} is not NFC-normalized"
        else:
            rerr = validate_rel_path(rel, label=f"{where} home_path")
            if rerr is not None:
                return None, None, None, rerr
        resolved_path = f"{hu.home}/{rel}"
        owner, group = hu.owner, hu.group
    else:
        resolved_path = record["path"]
        if need_owner_group:
            if "user" in record:
                slot = record["user"]
                hu = host_users.get(slot)
                if hu is None:
                    known = sorted(host_users.keys())
                    return (
                        None,
                        None,
                        None,
                        f"{where}: {kind_label} references user slot {slot!r}, which is not declared in host "
                        f"{host_name!r} user inventory (known: {known}). "
                        f"Resolution: pass `--user-home {slot}=<owner>:<group>:/Users/<owner>` or declare `users.{slot}` in fleet.yml",
                    )
                owner, group = hu.owner, hu.group
            else:
                owner = record.get("owner")
                group = record.get("group")
                if not isinstance(owner, str) or not UNIX_NAME_RE.match(owner):
                    return None, None, None, f"{where}: invalid owner {owner!r}"
                if not isinstance(group, str) or not UNIX_NAME_RE.match(group):
                    return None, None, None, f"{where}: invalid group {group!r}"

    if is_link_writer:
        kerr = validate_link_writer_key(resolved_path, label=f"{where} link-writer")
        if kerr is not None:
            return None, None, None, kerr
    else:
        perr = validate_canonical_abs_path(resolved_path, label=f"{where} {kind_label}")
        if perr is not None:
            return None, None, None, perr

    return resolved_path, owner, group, None


def compile_user_scope(
    *,
    user_scope_doc: Document,
    roles_doc: Document,
    host_name: str,
    host_platform: str,
    host_supervisor: str,
    host_users: Mapping[str, HostUser],
    default_source: UserScopeSource | None,
    entry_sources: Mapping[int, UserScopeSource] | None = None,
) -> tuple[CompiledUserScope, list[str]]:
    """Select, validate, conflict-check, package, and render Schema v11 user-scope domains."""
    data = user_scope_doc.data if isinstance(user_scope_doc.data, dict) else {}
    roles: Mapping[str, Any] = roles_doc.data.get("roles", {}) if isinstance(roles_doc.data, dict) else {}
    site_domains: Mapping[str, Any] = data.get("domains") or {}
    bundles: Mapping[str, Any] = data.get("bundles") or {}
    sources_map = entry_sources or {}

    diagnostics: list[str] = []
    errors: list[str] = []

    for dname in sorted(site_domains.keys()):
        if dname in RESERVED_USER_DOMAINS:
            errors.append(
                f"{user_scope_doc.path}: user-scope domain {dname!r} is reserved; "
                "declare user-scope resources under a distinct domain identifier (e.g. 'user-files')"
            )

    raw_trees = data.get("artifact_trees") or []
    raw_files = data.get("files") or []
    raw_symlinks = data.get("symlinks") or []
    raw_link_writers = data.get("link_writers") or []

    sel_trees: list[tuple[dict[str, Any], str, UserScopeSource | None]] = []
    sel_files: list[tuple[dict[str, Any], str, UserScopeSource | None]] = []
    sel_symlinks: list[tuple[dict[str, Any], str, UserScopeSource | None]] = []
    sel_link_writers: list[tuple[dict[str, Any], str]] = []

    for rec in raw_trees:
        where = user_scope_doc.where(rec)
        ok, _ = _select_entry_for_host(
            rec,
            kind_label="artifact_tree",
            item_label=repr(rec.get("name", "<unnamed>")),
            where=where,
            host_name=host_name,
            host_platform=host_platform,
            roles=roles,
            roles_path=roles_doc.path,
            diagnostics=diagnostics,
            errors=errors,
        )
        if ok:
            sel_trees.append((rec, where, sources_map.get(id(rec), default_source)))

    for rec in raw_files:
        where = user_scope_doc.where(rec)
        lbl = repr(rec.get("path") or rec.get("home_path") or "<unnamed>")
        ok, _ = _select_entry_for_host(
            rec,
            kind_label="file",
            item_label=lbl,
            where=where,
            host_name=host_name,
            host_platform=host_platform,
            roles=roles,
            roles_path=roles_doc.path,
            diagnostics=diagnostics,
            errors=errors,
        )
        if ok:
            sel_files.append((rec, where, sources_map.get(id(rec), default_source)))

    for rec in raw_symlinks:
        where = user_scope_doc.where(rec)
        lbl = repr(rec.get("path") or rec.get("home_path") or "<unnamed>")
        ok, _ = _select_entry_for_host(
            rec,
            kind_label="symlink",
            item_label=lbl,
            where=where,
            host_name=host_name,
            host_platform=host_platform,
            roles=roles,
            roles_path=roles_doc.path,
            diagnostics=diagnostics,
            errors=errors,
        )
        if ok:
            sel_symlinks.append((rec, where, sources_map.get(id(rec), default_source)))

    for rec in raw_link_writers:
        where = user_scope_doc.where(rec)
        lbl = repr(rec.get("path") or rec.get("home_path") or "<unnamed>")
        ok, _ = _select_entry_for_host(
            rec,
            kind_label="link_writer",
            item_label=lbl,
            where=where,
            host_name=host_name,
            host_platform=host_platform,
            roles=roles,
            roles_path=roles_doc.path,
            diagnostics=diagnostics,
            errors=errors,
        )
        if ok:
            sel_link_writers.append((rec, where))

    has_any_selected = bool(sel_trees or sel_files or sel_symlinks or sel_link_writers)
    if not has_any_selected:
        return CompiledUserScope(diagnostics=diagnostics), errors

    # Darwin-first State 1 hard refusal (Schema v11 goal-file top-level allOf admits launchd only).
    if host_platform != "macos" or host_supervisor != "launchd":
        sample_locs = [w for _, w, _ in sel_trees[:2]] + [w for _, w, _ in sel_files[:2]] + [w for _, w, _ in sel_symlinks[:2]] + [w for _, w in sel_link_writers[:2]]
        errors.append(
            f"host {host_name!r} is {host_platform}/{host_supervisor}: Schema v11 user-scope entries "
            f"(artifact-tree/file/symlink/link-writer) are darwin-first (`macos`/`launchd` only in State 1; "
            f"selected at {', '.join(sample_locs[:4])}). "
            "Resolution: restrict `platforms:` to ['macos'] or wait for State 2"
        )
        return CompiledUserScope(diagnostics=diagnostics), errors

    # Helper to validate domain + coverage and return coverage string.
    domain_buckets: dict[str, dict[str, dict[str, Any]]] = {}
    domain_coverages: dict[str, str] = {}

    def _require_domain(dom: str, *, where: str, item_label: str) -> str | None:
        if dom in RESERVED_USER_DOMAINS:
            errors.append(f"{where}: {item_label} cannot target reserved domain {dom!r}")
            return None
        if dom not in site_domains:
            errors.append(
                f"{where}: {item_label} references undeclared user-scope domain {dom!r}. "
                f"Resolution: declare domain {dom!r} under `domains:` in private user-scope.yml"
            )
            return None
        cov = _coverage(site_domains[dom])
        if cov == "deliberately-unmanaged":
            errors.append(
                f"{where}: domain {dom!r} is deliberately-unmanaged but {item_label} targets it; "
                "the goal file makes entries in a deliberately-unmanaged domain unrepresentable"
            )
            return None
        domain_coverages[dom] = cov
        domain_buckets.setdefault(dom, {})
        return cov

    def _require_bundle(bundle: str, dom: str, *, where: str, item_label: str) -> bool:
        if bundle not in bundles:
            errors.append(f"{where}: {item_label} references undeclared bundle {bundle!r}")
            return False
        bdom = bundles[bundle].get("domain")
        if bdom != dom:
            errors.append(
                f"{where}: {item_label} is in domain {dom!r} but its bundle {bundle!r} belongs to domain {bdom!r}. "
                "Resolution: a bundle and its members share one domain"
            )
            return False
        return True

    compiled_blobs: dict[str, bytes] = {}
    compiled_trees: dict[str, bytes] = {}
    built_trees_by_dom: dict[tuple[str, str], tuple[BuiltArtifactTree, str]] = {}

    # 1. Build artifact-trees first so symlink target.relpath can be verified against real archive members.
    for rec, where, src in sel_trees:
        tname = rec["name"]
        dom = rec["domain"]
        cov = _require_domain(dom, where=where, item_label=f"artifact_tree {tname!r}")
        if cov is None:
            continue
        if (dom, tname) in built_trees_by_dom:
            prev_where = built_trees_by_dom[(dom, tname)][1]
            errors.append(
                f"{where}: duplicate artifact_tree name {tname!r} in domain {dom!r} "
                f"(already declared at {prev_where})"
            )
            continue
        if src is None:
            errors.append(f"{where}: artifact_tree {tname!r} has no source root to read {rec['source_dir']!r}")
            continue
        try:
            built = build_deterministic_artifact_tree_tar(
                src,
                rec["source_dir"],
                label=f"{where} artifact_tree {tname!r}",
            )
        except UserScopeError as exc:
            errors.append(str(exc))
            continue
        tkey = f"targets/trees/sha256-{built.sha256_hex}.tar"
        prev_bytes = compiled_trees.get(tkey)
        if prev_bytes is not None and prev_bytes != built.tar_bytes:
            errors.append(f"{where}: SHA-256 collision on artifact-tree target {tkey}")
            continue
        compiled_trees[tkey] = built.tar_bytes
        built_trees_by_dom[(dom, tname)] = (built, where)
        domain_buckets[dom].setdefault("artifact-tree", {})[tname] = {
            "state": "present",
            "sha256": built.sha256_prefixed,
            "file_count": built.file_count,
            "total_bytes": built.total_bytes,
        }

    # Track all managed destinations and link-writers for global Darwin-key conflict proofs.
    managed_records: list[tuple[str, str, str, str, str]] = []  # (norm_key, raw_path, dom, kind, where)
    link_writer_records: list[tuple[str, str, str]] = []  # (raw_key, dom, where)

    # 2. Compile file entries (present + absent tombstones).
    for rec, where, src in sel_files:
        state = rec["state"]
        dom = rec["domain"]
        cov = _require_domain(dom, where=where, item_label=f"file ({where})")
        if cov is None:
            continue
        dest, owner, group, derr = _resolve_dest_and_owner(
            rec,
            kind_label="file",
            where=where,
            host_name=host_name,
            host_users=host_users,
            need_owner_group=(state == "present"),
        )
        if derr is not None:
            errors.append(derr)
            continue
        assert dest is not None
        managed_records.append((darwin_norm_key(dest), dest, dom, "file", where))

        if state == "absent":
            domain_buckets[dom].setdefault("file", {})[dest] = {"state": "absent"}
            continue

        bundle = rec["bundle"]
        if not _require_bundle(bundle, dom, where=where, item_label=f"file {dest!r}"):
            continue
        mode = rec["mode"]
        if not isinstance(mode, str) or not FILE_MODE_RE.match(mode):
            errors.append(f"{where}: file {dest!r} mode {mode!r} must match ^0[0-7]{{3}}$")
            continue
        cp = rec["conflict_policy"]
        if cp not in VALID_CONFLICT_POLICIES:
            errors.append(f"{where}: file {dest!r} invalid conflict_policy {cp!r}")
            continue
        if src is None:
            errors.append(f"{where}: file {dest!r} has no source root to read {rec['source']!r}")
            continue
        try:
            raw_blob = read_confined_blob(src, rec["source"], label=f"{where} file {dest!r}")
        except UserScopeError as exc:
            errors.append(str(exc))
            continue
        blob_hex = hashlib.sha256(raw_blob).hexdigest()
        bkey = f"targets/blobs/sha256-{blob_hex}"
        prev_b = compiled_blobs.get(bkey)
        if prev_b is not None and prev_b != raw_blob:
            errors.append(f"{where}: SHA-256 collision on blob target {bkey}")
            continue
        compiled_blobs[bkey] = raw_blob
        assert owner is not None and group is not None
        domain_buckets[dom].setdefault("file", {})[dest] = {
            "state": "present",
            "bundle": bundle,
            "owner": owner,
            "group": group,
            "mode": mode,
            "content": {
                "blob": {
                    "sha256": f"sha256:{blob_hex}",
                    "size_bytes": len(raw_blob),
                }
            },
            "conflict_policy": cp,
        }

    # 3. Compile symlink entries (present + absent tombstones) & verify tree references + relpath membership.
    referenced_trees: set[tuple[str, str]] = set()
    for rec, where, _ in sel_symlinks:
        state = rec["state"]
        dom = rec["domain"]
        cov = _require_domain(dom, where=where, item_label=f"symlink ({where})")
        if cov is None:
            continue
        dest, owner, group, derr = _resolve_dest_and_owner(
            rec,
            kind_label="symlink",
            where=where,
            host_name=host_name,
            host_users=host_users,
            need_owner_group=(state == "present"),
        )
        if derr is not None:
            errors.append(derr)
            continue
        assert dest is not None
        managed_records.append((darwin_norm_key(dest), dest, dom, "symlink", where))

        if state == "absent":
            domain_buckets[dom].setdefault("symlink", {})[dest] = {"state": "absent"}
            continue

        bundle = rec["bundle"]
        if not _require_bundle(bundle, dom, where=where, item_label=f"symlink {dest!r}"):
            continue
        cp = rec["conflict_policy"]
        if cp not in VALID_CONFLICT_POLICIES:
            errors.append(f"{where}: symlink {dest!r} invalid conflict_policy {cp!r}")
            continue
        target = rec["target"]
        rendered_target: dict[str, Any]
        if "tree" in target:
            tid = target["tree"]
            relpath = target["relpath"]
            rerr = validate_rel_path(relpath, label=f"{where} symlink {dest!r} target.relpath")
            if rerr is not None:
                errors.append(rerr)
                continue
            built_pair = built_trees_by_dom.get((dom, tid))
            if built_pair is None:
                errors.append(
                    f"{where}: symlink {dest!r} references artifact_tree {tid!r}, which is not selected "
                    f"for host {host_name!r} in domain {dom!r}"
                )
                continue
            built_tree, _ = built_pair
            if relpath not in built_tree.member_paths:
                errors.append(
                    f"{where}: symlink {dest!r} references relpath {relpath!r}, which does not exist "
                    f"inside artifact_tree {tid!r}"
                )
                continue
            referenced_trees.add((dom, tid))
            rendered_target = {"tree": tid, "relpath": relpath}
        elif "dev_path" in target:
            if cov == "comprehensive":
                errors.append(
                    f"{where}: symlink {dest!r} uses `dev_path` inside comprehensive domain {dom!r}. "
                    "Resolution: bind `target` to `{tree, relpath}` or declare the domain `not-yet-migrated`"
                )
                continue
            dev_path = target["dev_path"]
            dperr = validate_canonical_abs_path(dev_path, label=f"{where} symlink {dest!r} target.dev_path")
            if dperr is not None:
                errors.append(dperr)
                continue
            rendered_target = {"dev_path": dev_path}
        else:
            errors.append(f"{where}: symlink {dest!r} invalid target {target!r}")
            continue

        assert owner is not None and group is not None
        domain_buckets[dom].setdefault("symlink", {})[dest] = {
            "state": "present",
            "bundle": bundle,
            "owner": owner,
            "group": group,
            "target": rendered_target,
            "conflict_policy": cp,
        }

    # Refuse orphan artifact-trees (goal-file v11 contract requires >= 1 referencing same-domain symlink).
    for (dom, tid), (_, twhere) in sorted(built_trees_by_dom.items()):
        if (dom, tid) not in referenced_trees:
            errors.append(
                f"{twhere}: artifact_tree {tid!r} in domain {dom!r} is selected for host {host_name!r} "
                "but not referenced by any same-domain symlink"
            )

    # 4. Compile link-writer entries.
    for rec, where in sel_link_writers:
        dom = rec["domain"]
        cov = _require_domain(dom, where=where, item_label=f"link_writer ({where})")
        if cov is None:
            continue
        lw_key, _, _, kerr = _resolve_dest_and_owner(
            rec,
            kind_label="link_writer",
            where=where,
            host_name=host_name,
            host_users=host_users,
            need_owner_group=False,
            is_link_writer=True,
        )
        if kerr is not None:
            errors.append(kerr)
            continue
        assert lw_key is not None
        writer = rec["writer"]
        if writer not in VALID_LINK_WRITERS:
            errors.append(f"{where}: link_writer {lw_key!r} invalid writer {writer!r}")
            continue
        link_writer_records.append((lw_key, dom, where))
        domain_buckets[dom].setdefault("link-writer", {})[lw_key] = {
            "state": "present",
            "writer": writer,
        }

    # 5. Global Darwin-identity conflict proofs with exact source locations!
    # 5a. Duplicate managed destinations (same or cross kind/domain, case-insensitive Darwin key).
    by_norm: dict[str, list[tuple[str, str, str, str]]] = {}
    for nkey, raw_p, dom, kind, where in managed_records:
        by_norm.setdefault(nkey, []).append((raw_p, dom, kind, where))
    for nkey, occs in sorted(by_norm.items()):
        if len(occs) > 1:
            details = ", ".join(f"{k} {rp!r} in domain {dm!r} ({wh})" for rp, dm, k, wh in occs)
            errors.append(
                f"conflicting user-scope destination {nkey!r} on host {host_name!r}: {details}. "
                "Resolution: keep a single writer for each destination path"
            )

    # 5b. Proper ancestor/descendant overlap among managed destinations.
    for nkey, occs in sorted(by_norm.items()):
        rp, dm, k, wh = occs[0]
        for anc in proper_ancestors(nkey):
            anc_occs = by_norm.get(anc)
            if anc_occs is not None:
                arp, adm, ak, awh = anc_occs[0]
                errors.append(
                    f"nested managed destination conflict on host {host_name!r}: "
                    f"{ak} {arp!r} in domain {adm!r} ({awh}) is an ancestor of "
                    f"{k} {rp!r} in domain {dm!r} ({wh}). "
                    "Resolution: remove one of the overlapping paths"
                )

    # 5c. Pairwise link-writer overlap (exact, prefix, ancestor/descendant).
    for i, (k1, d1, w1) in enumerate(link_writer_records):
        for k2, d2, w2 in link_writer_records[i + 1 :]:
            if link_writers_conflict(k1, k2):
                errors.append(
                    f"overlapping link-writer claims on host {host_name!r}: "
                    f"{k1!r} in domain {d1!r} ({w1}) conflicts with {k2!r} in domain {d2!r} ({w2}). "
                    "Resolution: narrow or remove one of the overlapping link-writer claims"
                )

    # 5d. Link-writer vs managed destination (file/symlink) disjointness.
    for lw_key, lw_dom, lw_where in link_writer_records:
        for _, raw_p, m_dom, m_kind, m_where in managed_records:
            if link_writer_conflicts_with_managed_path(lw_key, raw_p):
                errors.append(
                    f"link-writer collision on host {host_name!r}: "
                    f"link-writer {lw_key!r} in domain {lw_dom!r} ({lw_where}) overlaps "
                    f"{m_kind} {raw_p!r} in domain {m_dom!r} ({m_where}). "
                    "Resolution: rename the managed entry or adjust the link-writer claim so they are disjoint"
                )

    rendered_domains: dict[str, dict[str, Any]] = {}
    for dom in sorted(domain_buckets.keys()):
        entries = domain_buckets[dom]
        if not entries:
            continue
        rendered_domains[dom] = {
            "coverage": domain_coverages[dom],
            "entries": entries,
        }

    return (
        CompiledUserScope(
            domains=rendered_domains,
            blobs=compiled_blobs,
            trees=compiled_trees,
            diagnostics=diagnostics,
        ),
        errors,
    )
