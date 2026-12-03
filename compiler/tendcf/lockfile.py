"""Canonical `site.lock` loader/validator and dir-fd-anchored foreign-input reader.

Implements Step 6a (`docs/architecture/change-process.md` §2):
  - **Trust-anchor model:** caller-selected directory roots (`--site DIR`, explicit
    `--override-input NS=PATH`) resolve once at the caller-specified trust anchor;
    workspace-resolved `private_dir` opens with `O_NOFOLLOW` (`nofollow_root=True`).
    Once the trusted directory descriptor (`dir_fd`) is open, ALL subsequent
    operations — exact-case `os.scandir(dir_fd)`, optional `site/` traversal
    (`O_DIRECTORY | O_NOFOLLOW`), leaf open (`O_RDONLY | O_NOFOLLOW | O_NONBLOCK`),
    `fstat` regular-file verification, and bounded reads — remain pinned to that
    exact open directory inode, eliminating pathname-rebind TOCTOU windows.
  - Enforces raw-bytes canonical RFC 8785 (JCS) JSON discipline before parsing:
    strict UTF-8, duplicate-key refusal, bounded nesting depth (iterative NFC
    traversal), and byte-identical JCS re-serialization, computing the lockfile's
    SHA-256 digest.
  - Enforces one shared HTTPS authority/port/path and `git check-ref-format`
    refname contract with `schema/site-lock.schema.json` and `tools/schema_lint.py`.
  - Reads dev-only overridden foreign `services.yml` strictly as bounded bytes
    through anchored directory descriptors, never following internal symlinks and
    never loading private-only files (`roles.yml`, `launchd-writers.yml`).
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import unicodedata
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import rfc8785

from .sitemodel import Schemas

SITE_LOCK_FILENAME = "site.lock"
SITE_LOCK_SCHEMA = "site-lock.schema.json"
SITE_LOCK_SCHEMA_VERSION = 1
MAX_SITE_LOCK_BYTES = 1024 * 1024  # 1 MiB ceiling
MAX_SITE_LOCK_DEPTH = 16
MAX_FOREIGN_SERVICES_BYTES = 2 * 1024 * 1024  # 2 MiB ceiling

INPUT_SLUG_RE = re.compile(r"^[a-z][a-z0-9]*(?:-[a-z0-9]+)*\Z")
GIT_HASH_RE = re.compile(r"^(?:[0-9a-f]{40}|[0-9a-f]{64})\Z")
HTTPS_URL_RE = re.compile(
    r"^https://[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?"
    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?)*"
    r"(?::[1-9][0-9]{0,4})?"
    r"/(?:[^\s/?#\u0000-\u001f\u007f\ufffe\uffff]+)"
    r"(?:/[^\s/?#\u0000-\u001f\u007f\ufffe\uffff]+)*\Z"
)
HTTPS_HOST_RE = re.compile(
    r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*\Z"
)
GIT_REF_FORBIDDEN_RE = re.compile(r"[\s~^:?*\[\\\u0000-\u001f\u007f\ufffe\uffff]")
MAX_SLUG_LENGTH = 64
MAX_URL_LENGTH = 2048
MAX_REF_LENGTH = 256

FOREIGN_IGNORED_FILES = ("roles.yml", "launchd-writers.yml")


class LockfileError(Exception):
    """`site.lock` or a foreign override input could not be safely read or validated."""


@dataclass(frozen=True)
class LockedInput:
    """One pinned git source input from `site.lock`."""

    name: str
    type: str
    url: str
    ref: str
    rev: str
    tree: str
    namespace: str | None = None

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "type": self.type,
            "url": self.url,
            "ref": self.ref,
            "rev": self.rev,
            "tree": self.tree,
        }
        if self.namespace is not None:
            out["namespace"] = self.namespace
        return out


@dataclass(frozen=True)
class SiteLock:
    """Validated `site.lock` with its canonical SHA-256 digest and namespace index."""

    path: Path
    schema_version: int
    sha256: str
    inputs: dict[str, LockedInput]
    foreign_by_namespace: dict[str, LockedInput]

    def has_namespace(self, namespace: str) -> bool:
        return namespace in self.foreign_by_namespace

    def get_foreign_input(self, namespace: str) -> LockedInput | None:
        return self.foreign_by_namespace.get(namespace)

    def declared_namespaces(self) -> tuple[str, ...]:
        return tuple(sorted(self.foreign_by_namespace))

    def to_dict(self) -> dict[str, Any]:
        return {
            "path": str(self.path),
            "schema_version": self.schema_version,
            "sha256": self.sha256,
            "inputs": {k: v.to_dict() for k, v in sorted(self.inputs.items())},
        }


def validate_site_lock_url(url: str) -> str | None:
    """Validate HTTPS git repository URL authority, port, and path (parity with schema_lint.py)."""
    if not isinstance(url, str) or not url.startswith("https://") or len(url) < 10 or len(url) > MAX_URL_LENGTH:
        return f"must be an https:// URL (10..{MAX_URL_LENGTH} chars)"
    if any(ch.isspace() or ord(ch) < 0x20 or ord(ch) in (0x7F, 0xFFFE, 0xFFFF) for ch in url):
        return "contains whitespace or control/noncharacter code points"
    if not HTTPS_URL_RE.match(url):
        return "violates strict HTTPS authority/port/path grammar (no userinfo, empty/zero-padded port, query, fragment, or '//')"
    try:
        parsed = urlsplit(url)
    except ValueError:
        return "malformed URL syntax"
    if parsed.scheme != "https":
        return "scheme must be https"
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        return "userinfo is forbidden in repository URLs"
    if parsed.query or parsed.fragment or "?" in url or "#" in url:
        return "query and fragment are forbidden in repository URLs"
    try:
        port = parsed.port
    except ValueError:
        return "invalid port number"
    if port is not None and not (1 <= port <= 65535):
        return "port must be in 1..65535"
    host = parsed.hostname
    if not host or len(host) > 253 or not HTTPS_HOST_RE.match(host):
        return "invalid hostname authority"
    if not parsed.path.startswith("/") or parsed.path == "/" or "//" in parsed.path:
        return "path must contain non-empty repository path segments without '//'"
    segments = parsed.path.lstrip("/").split("/")
    if any(not seg or seg in (".", "..") for seg in segments):
        return "path must not contain empty, '.', or '..' segments"
    return None


def validate_site_lock_ref(ref: str) -> str | None:
    """Validate Git refname per `git check-ref-format` (parity with schema_lint.py)."""
    if not isinstance(ref, str) or not ref or len(ref) > MAX_REF_LENGTH:
        return f"must be 1..{MAX_REF_LENGTH} chars"
    if GIT_REF_FORBIDDEN_RE.search(ref):
        return "contains forbidden git ref characters"
    if ref == "@" or ref.startswith("-") or ref.startswith("/") or ref.endswith("/") or ref.endswith("."):
        return "violates git ref boundary rules"
    if ".." in ref or "//" in ref or "@{" in ref:
        return "contains forbidden git ref sequence ('..', '//', or '@{')"
    for part in ref.split("/"):
        if not part or part.startswith(".") or part.endswith(".lock"):
            return f"invalid git ref component {part!r}"
    return None


def open_trusted_dir_fd(
    directory: Path, *, label: str, nofollow: bool = False
) -> tuple[int, Path]:
    """Open `directory` as an anchored directory descriptor (`O_RDONLY | O_DIRECTORY`).

    Caller-selected roots (`--site`, `--override-input`) pass `nofollow=False`;
    workspace-verified `private_dir` passes `nofollow=True`.
    """
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
    if nofollow:
        flags |= getattr(os, "O_NOFOLLOW", 0)
    try:
        dir_fd = os.open(directory, flags)
    except OSError as exc:
        if nofollow:
            try:
                st_link = os.lstat(directory)
            except OSError:
                st_link = None
            if st_link is not None and stat.S_ISLNK(st_link.st_mode):
                raise LockfileError(
                    f"{label} {directory} is a symlink (refused; must be a real directory)"
                ) from exc
        raise LockfileError(f"cannot open {label} {directory}: {exc}") from exc
    try:
        st = os.fstat(dir_fd)
        if not stat.S_ISDIR(st.st_mode):
            os.close(dir_fd)
            raise LockfileError(f"{label} {directory} is not a directory")
        try:
            resolved = directory.resolve(strict=True)
        except (OSError, RuntimeError):
            resolved = directory
        return dir_fd, resolved
    except BaseException:
        try:
            os.close(dir_fd)
        except OSError:
            pass
        raise


def _scandir_fd_names(dir_fd: int, *, label: str, display_dir: Path) -> list[str]:
    """List exact entry names directly from an open directory descriptor."""
    dup_fd = os.dup(dir_fd)
    try:
        with os.scandir(dup_fd) as it:
            return [entry.name for entry in it]
    except OSError as exc:
        raise LockfileError(f"cannot read {label} {display_dir}: {exc}") from exc
    finally:
        # os.scandir(fd) closes the fd passed to it on exit in CPython >= 3.7,
        # so only close dup_fd if scandir failed before taking ownership.
        try:
            os.fstat(dup_fd)
        except OSError:
            pass
        else:
            os.close(dup_fd)


def _find_exact_name_in_fd(
    dir_fd: int, expected: str, *, label: str, display_dir: Path
) -> tuple[bool, str | None]:
    """Return `(exact_present, first_case_mismatch)` from an anchored directory descriptor."""
    expected_lower = expected.lower()
    exact = False
    case_mismatch: str | None = None
    for name in _scandir_fd_names(dir_fd, label=label, display_dir=display_dir):
        if name == expected:
            exact = True
        elif name.lower() == expected_lower and case_mismatch is None:
            case_mismatch = name
    return exact, case_mismatch


def _read_leaf_from_dir_fd(
    dir_fd: int,
    leaf_name: str,
    *,
    display_path: Path,
    label: str,
    max_bytes: int | None,
) -> bytes:
    """Open `leaf_name` relative to `dir_fd` with O_NOFOLLOW | O_NONBLOCK and read bytes."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(leaf_name, flags, dir_fd=dir_fd)
    except OSError as exc:
        try:
            st_link = os.lstat(leaf_name, dir_fd=dir_fd)
        except OSError:
            st_link = None
        if st_link is not None and stat.S_ISLNK(st_link.st_mode):
            raise LockfileError(
                f"{label} {display_path} is a symlink (refused; must be a regular file)"
            ) from exc
        raise LockfileError(f"cannot open {label} {display_path}: {exc}") from exc

    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise LockfileError(f"{label} {display_path} is not a regular file (refused)")
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            total += len(chunk)
            if max_bytes is not None and total > max_bytes:
                raise LockfileError(
                    f"{label} {display_path} exceeds maximum size of {max_bytes} bytes"
                )
            chunks.append(chunk)
        return b"".join(chunks)
    except OSError as exc:
        raise LockfileError(f"cannot read {label} {display_path}: {exc}") from exc
    finally:
        os.close(fd)


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"duplicate JSON key {k!r}")
        out[k] = v
    return out


def open_trusted_child_dir_fd(
    parent_fd: int,
    child_name: str,
    *,
    display_path: Path,
    label: str,
    nofollow: bool = True,
) -> int:
    """Open direct child directory `child_name` relative to `parent_fd` (`O_DIRECTORY`)."""
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
    if nofollow:
        flags |= getattr(os, "O_NOFOLLOW", 0)
    try:
        child_fd = os.open(child_name, flags, dir_fd=parent_fd)
    except OSError as exc:
        if nofollow:
            try:
                st_link = os.lstat(child_name, dir_fd=parent_fd)
            except OSError:
                st_link = None
            if st_link is not None and stat.S_ISLNK(st_link.st_mode):
                raise LockfileError(
                    f"{label} {display_path} is a symlink (refused; must be a real directory)"
                ) from exc
        raise LockfileError(f"cannot open {label} {display_path}: {exc}") from exc
    try:
        st = os.fstat(child_fd)
        if not stat.S_ISDIR(st.st_mode):
            os.close(child_fd)
            raise LockfileError(f"{label} {display_path} is not a directory")
        return child_fd
    except BaseException:
        try:
            os.close(child_fd)
        except OSError:
            pass
        raise


def list_dir_fd_names(dir_fd: int, *, label: str, display_dir: Path) -> list[str]:
    """List exact entry names directly from an open directory descriptor."""
    return _scandir_fd_names(dir_fd, label=label, display_dir=display_dir)


def read_regular_file_from_dir_fd(
    dir_fd: int,
    leaf_name: str,
    *,
    display_path: Path,
    label: str,
    max_bytes: int | None = None,
) -> bytes:
    """Public dir-fd-anchored regular-file read (`O_NOFOLLOW | O_NONBLOCK`).

    `max_bytes=None` preserves unbounded private-input size semantics; callers
    reading lockfiles or foreign inputs pass an explicit ceiling.
    """
    return _read_leaf_from_dir_fd(
        dir_fd,
        leaf_name,
        display_path=display_path,
        label=label,
        max_bytes=max_bytes,
    )


def _check_depth_and_nfc(root: Any, *, max_depth: int, path: Path) -> None:
    """Enforce max JSON nesting depth and NFC normalization in O(max_depth) live memory.

    Traverses one child at a time via an iterator stack + mutable segment list and
    formats the JSON pointer string ONLY when raising an error.
    """
    def _fmt_pointer(segs: list[str], extra: str | None = None) -> str:
        parts = segs if extra is None else [*segs, extra]
        return "/" + "/".join(parts) if parts else "<root>"

    if isinstance(root, str):
        if not unicodedata.is_normalized("NFC", root):
            raise LockfileError(f"{path}: site.lock contains non-NFC-normalized text at <root>")
        return
    if not isinstance(root, (dict, list)):
        return

    path_segs: list[str] = []
    # Each frame is (kind, iterator) where kind is "dict" or "list".
    frames: list[tuple[str, Any]] = [
        ("dict", iter(root.items())) if isinstance(root, dict) else ("list", iter(enumerate(root)))
    ]

    while frames:
        kind, it = frames[-1]
        try:
            if kind == "dict":
                k, v = next(it)
                if isinstance(k, str) and not unicodedata.is_normalized("NFC", k):
                    raise LockfileError(
                        f"{path}: site.lock contains non-NFC-normalized text at "
                        f"{_fmt_pointer(path_segs, k)} (key)"
                    )
                seg = str(k)
            else:
                idx, v = next(it)
                seg = str(idx)
        except StopIteration:
            frames.pop()
            if path_segs:
                path_segs.pop()
            continue

        child_depth = len(frames)
        if child_depth > max_depth:
            raise LockfileError(
                f"{path}: site.lock exceeds maximum nesting depth of {max_depth} at "
                f"{_fmt_pointer(path_segs, seg)}"
            )
        if isinstance(v, dict):
            path_segs.append(seg)
            frames.append(("dict", iter(v.items())))
        elif isinstance(v, list):
            path_segs.append(seg)
            frames.append(("list", iter(enumerate(v))))
        elif isinstance(v, str) and not unicodedata.is_normalized("NFC", v):
            raise LockfileError(
                f"{path}: site.lock contains non-NFC-normalized text at "
                f"{_fmt_pointer(path_segs, seg)}"
            )


def _validate_site_lock_structure(
    data: Any, *, path: Path
) -> tuple[dict[str, LockedInput], dict[str, LockedInput]]:
    if not isinstance(data, dict):
        raise LockfileError(f"{path}: site.lock must be a JSON object")

    allowed_top = {"schema_version", "inputs"}
    extra_top = sorted(set(data) - allowed_top)
    if extra_top:
        raise LockfileError(f"{path}: unexpected top-level key(s) in site.lock: {extra_top}")

    sv = data.get("schema_version")
    if isinstance(sv, bool) or sv != SITE_LOCK_SCHEMA_VERSION:
        raise LockfileError(
            f"{path}: site.lock schema_version must be integer {SITE_LOCK_SCHEMA_VERSION}, got {sv!r}"
        )

    raw_inputs = data.get("inputs")
    if not isinstance(raw_inputs, dict) or not raw_inputs:
        raise LockfileError(f"{path}: site.lock 'inputs' must be a non-empty JSON object")
    if "tendcf" not in raw_inputs:
        raise LockfileError(f"{path}: site.lock 'inputs' must declare required 'tendcf' pin")

    inputs: dict[str, LockedInput] = {}
    foreign_by_ns: dict[str, LockedInput] = {}
    allowed_entry = {"type", "url", "ref", "rev", "tree", "namespace"}
    required_entry = ("type", "url", "ref", "rev", "tree")

    for name, entry in sorted(raw_inputs.items()):
        if (
            not isinstance(name, str)
            or not name
            or len(name) > MAX_SLUG_LENGTH
            or not INPUT_SLUG_RE.match(name)
        ):
            raise LockfileError(
                f"{path}: invalid site.lock input name {name!r}: expected lowercase ASCII slug"
            )
        if not isinstance(entry, dict):
            raise LockfileError(f"{path}: site.lock input {name!r} must be a JSON object")
        extra = sorted(set(entry) - allowed_entry)
        if extra:
            raise LockfileError(
                f"{path}: site.lock input {name!r} has unexpected field(s): {extra}"
            )
        for req in required_entry:
            if req not in entry:
                raise LockfileError(
                    f"{path}: site.lock input {name!r} is missing required field {req!r}"
                )

        if entry["type"] != "git":
            raise LockfileError(
                f"{path}: site.lock input {name!r} type must be 'git', got {entry['type']!r}"
            )

        url = entry["url"]
        url_err = validate_site_lock_url(url)
        if url_err is not None:
            raise LockfileError(
                f"{path}: site.lock input {name!r} has invalid HTTPS url {url!r}: {url_err}"
            )

        ref = entry["ref"]
        ref_err = validate_site_lock_ref(ref)
        if ref_err is not None:
            raise LockfileError(
                f"{path}: site.lock input {name!r} has invalid git ref {ref!r}: {ref_err}"
            )

        rev = entry["rev"]
        tree = entry["tree"]
        if not isinstance(rev, str) or not GIT_HASH_RE.match(rev):
            raise LockfileError(
                f"{path}: site.lock input {name!r} has invalid rev hash {rev!r} "
                "(expected 40-char SHA-1 or 64-char SHA-256 lowercase hex)"
            )
        if not isinstance(tree, str) or not GIT_HASH_RE.match(tree):
            raise LockfileError(
                f"{path}: site.lock input {name!r} has invalid tree hash {tree!r} "
                "(expected 40-char SHA-1 or 64-char SHA-256 lowercase hex)"
            )
        if len(rev) != len(tree):
            raise LockfileError(
                f"{path}: site.lock input {name!r} mixes rev ({len(rev)} hex) "
                f"and tree ({len(tree)} hex) hash lengths"
            )

        ns = entry.get("namespace")
        if "namespace" in entry:
            if name == "tendcf":
                raise LockfileError(
                    f"{path}: site.lock core input 'tendcf' must not declare a foreign 'namespace'"
                )
            if (
                not isinstance(ns, str)
                or not ns
                or len(ns) > MAX_SLUG_LENGTH
                or not INPUT_SLUG_RE.match(ns)
            ):
                raise LockfileError(
                    f"{path}: site.lock input {name!r} has invalid namespace {ns!r}: "
                    "expected lowercase ASCII slug"
                )
            if ns == "tendcf":
                raise LockfileError(
                    f"{path}: site.lock input {name!r} cannot use reserved namespace 'tendcf'"
                )
            if ns in foreign_by_ns:
                raise LockfileError(
                    f"{path}: site.lock duplicate namespace {ns!r} declared by inputs "
                    f"{foreign_by_ns[ns].name!r} and {name!r}"
                )
        else:
            ns = None

        locked = LockedInput(
            name=name,
            type="git",
            url=url,
            ref=ref,
            rev=rev,
            tree=tree,
            namespace=ns,
        )
        inputs[name] = locked
        if ns is not None:
            foreign_by_ns[ns] = locked

    return inputs, foreign_by_ns


def _parse_site_lock_bytes(
    raw: bytes,
    *,
    display_path: Path,
    schemas: Schemas | None,
    require_canonical: bool,
) -> SiteLock:
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise LockfileError(f"{display_path}: site.lock is not valid UTF-8: {exc}") from exc

    try:
        data = json.loads(text, object_pairs_hook=_reject_duplicate_keys)
    except (ValueError, RecursionError) as exc:
        raise LockfileError(f"{display_path}: invalid JSON in site.lock: {exc}") from exc

    _check_depth_and_nfc(data, max_depth=MAX_SITE_LOCK_DEPTH, path=display_path)

    if require_canonical:
        try:
            canon = rfc8785.dumps(data)
        except Exception as exc:  # noqa: BLE001
            raise LockfileError(
                f"{display_path}: site.lock cannot be represented in RFC 8785 JCS: {exc}"
            ) from exc
        if canon != raw:
            raise LockfileError(
                f"{display_path}: site.lock is not RFC 8785 canonical JSON bytes "
                "(re-serialize with JCS and no trailing newline; change-process.md §2 rule 1)"
            )

    if schemas is not None:
        problems = schemas.errors(SITE_LOCK_SCHEMA, data)
        if problems:
            raise LockfileError(
                f"{display_path}: site.lock fails {SITE_LOCK_SCHEMA}: {'; '.join(problems)}"
            )

    inputs, foreign_by_ns = _validate_site_lock_structure(data, path=display_path)
    digest = hashlib.sha256(raw).hexdigest()
    return SiteLock(
        path=display_path,
        schema_version=SITE_LOCK_SCHEMA_VERSION,
        sha256=digest,
        inputs=inputs,
        foreign_by_namespace=foreign_by_ns,
    )


def find_site_lock(site_root: Path, *, nofollow_root: bool = False) -> Path | None:
    """Locate `<site_root>/site.lock` using an anchored directory descriptor.

    Returns the resolved Path if present and valid, `None` if absent, and raises
    `LockfileError` on symlink, wrong casing (e.g. `Site.lock`), or non-regular file.
    """
    dir_fd, root_resolved = open_trusted_dir_fd(
        site_root, label="site directory", nofollow=nofollow_root
    )
    try:
        exact, case_mismatch = _find_exact_name_in_fd(
            dir_fd, SITE_LOCK_FILENAME, label="site directory", display_dir=root_resolved
        )
        if not exact:
            if case_mismatch is not None:
                raise LockfileError(
                    f"site lockfile under {root_resolved} has wrong casing: "
                    f"found {case_mismatch!r}, expected exact {SITE_LOCK_FILENAME!r}"
                )
            return None
        candidate = root_resolved / SITE_LOCK_FILENAME
        try:
            st = os.lstat(SITE_LOCK_FILENAME, dir_fd=dir_fd)
        except OSError as exc:
            raise LockfileError(f"cannot inspect site lockfile {candidate}: {exc}") from exc
        if stat.S_ISLNK(st.st_mode):
            raise LockfileError(
                f"site lockfile {candidate} is a symlink (refused; must be a regular file)"
            )
        if not stat.S_ISREG(st.st_mode):
            raise LockfileError(
                f"site lockfile {candidate} exists but is not a regular file"
            )
        return candidate
    finally:
        os.close(dir_fd)


def find_and_load_site_lock(
    site_root: Path,
    *,
    schemas: Schemas | None = None,
    site_root_fd: int | None = None,
    nofollow_root: bool = False,
    require_canonical: bool = True,
) -> SiteLock | None:
    """Discover, verify exact casing, and read `<site_root>/site.lock` pinned to ONE dir_fd.

    If `site_root_fd` is supplied, the caller owns its lifetime and all operations run
    against that exact open directory inode (immune to concurrent directory replacement).
    """
    owns_fd = site_root_fd is None
    if site_root_fd is None:
        dir_fd, root_resolved = open_trusted_dir_fd(
            site_root, label="site directory", nofollow=nofollow_root
        )
    else:
        dir_fd = site_root_fd
        root_resolved = site_root
    try:
        exact, case_mismatch = _find_exact_name_in_fd(
            dir_fd, SITE_LOCK_FILENAME, label="site directory", display_dir=root_resolved
        )
        if not exact:
            if case_mismatch is not None:
                raise LockfileError(
                    f"site lockfile under {root_resolved} has wrong casing: "
                    f"found {case_mismatch!r}, expected exact {SITE_LOCK_FILENAME!r}"
                )
            return None
        display_path = root_resolved / SITE_LOCK_FILENAME
        raw = _read_leaf_from_dir_fd(
            dir_fd,
            SITE_LOCK_FILENAME,
            display_path=display_path,
            label="site lockfile",
            max_bytes=MAX_SITE_LOCK_BYTES,
        )
        return _parse_site_lock_bytes(
            raw,
            display_path=display_path,
            schemas=schemas,
            require_canonical=require_canonical,
        )
    finally:
        if owns_fd:
            os.close(dir_fd)


def load_site_lock(
    path: Path,
    *,
    schemas: Schemas | None = None,
    site_root: Path | None = None,
    site_root_fd: int | None = None,
    nofollow_root: bool = False,
    require_canonical: bool = True,
    enforce_exact_name: bool = True,
) -> SiteLock:
    """Read, canonical-check, and validate a `site.lock` file anchored to a parent dir_fd.

    When `site_root` or `site_root_fd` is provided, enforces exact basename `site.lock`
    (unless `enforce_exact_name=False` for explicit standalone `--site-lock` paths),
    exact casing in the anchored directory, and reads strictly via `dir_fd` so concurrent
    directory rebinds cannot redirect the open to an external file.
    """
    if site_root_fd is not None:
        if not path.name or path.name in (".", ".."):
            raise LockfileError(f"invalid site lockfile path: {path}")
        if enforce_exact_name and path.name != SITE_LOCK_FILENAME:
            raise LockfileError(
                f"site lockfile must be named {SITE_LOCK_FILENAME!r}, got {path.name!r}: {path}"
            )
        leaf_name = SITE_LOCK_FILENAME if enforce_exact_name else path.name
        display_root = site_root if site_root is not None else path.parent
        exact, case_mismatch = _find_exact_name_in_fd(
            site_root_fd, leaf_name, label="site directory", display_dir=display_root
        )
        if not exact:
            if case_mismatch is not None:
                raise LockfileError(
                    f"site lockfile under {display_root} has wrong casing: "
                    f"found {case_mismatch!r}, expected exact {leaf_name!r}"
                )
            raise LockfileError(f"cannot open site lockfile {display_root / leaf_name}: not found")
        display_path = display_root / leaf_name
        raw = _read_leaf_from_dir_fd(
            site_root_fd,
            leaf_name,
            display_path=display_path,
            label="site lockfile",
            max_bytes=MAX_SITE_LOCK_BYTES,
        )
        return _parse_site_lock_bytes(
            raw,
            display_path=display_path,
            schemas=schemas,
            require_canonical=require_canonical,
        )

    if site_root is not None:
        if path.name != SITE_LOCK_FILENAME:
            raise LockfileError(
                f"site lockfile must be named {SITE_LOCK_FILENAME!r}, got {path.name!r}: {path}"
            )
        dir_fd, root_resolved = open_trusted_dir_fd(
            site_root, label="site directory", nofollow=nofollow_root
        )
        try:
            try:
                parent_st = os.stat(path.parent)
                root_st = os.fstat(dir_fd)
            except OSError as exc:
                raise LockfileError(f"cannot inspect parent of {path}: {exc}") from exc
            if (parent_st.st_dev, parent_st.st_ino) != (root_st.st_dev, root_st.st_ino):
                raise LockfileError(
                    f"site lockfile {path} must live directly inside {root_resolved}"
                )
            exact, case_mismatch = _find_exact_name_in_fd(
                dir_fd, SITE_LOCK_FILENAME, label="site directory", display_dir=root_resolved
            )
            if not exact:
                if case_mismatch is not None:
                    raise LockfileError(
                        f"site lockfile under {root_resolved} has wrong casing: "
                        f"found {case_mismatch!r}, expected exact {SITE_LOCK_FILENAME!r}"
                    )
                raise LockfileError(f"cannot open site lockfile {root_resolved / SITE_LOCK_FILENAME}: not found")
            display_path = root_resolved / SITE_LOCK_FILENAME
            raw = _read_leaf_from_dir_fd(
                dir_fd,
                SITE_LOCK_FILENAME,
                display_path=display_path,
                label="site lockfile",
                max_bytes=MAX_SITE_LOCK_BYTES,
            )
            return _parse_site_lock_bytes(
                raw,
                display_path=display_path,
                schemas=schemas,
                require_canonical=require_canonical,
            )
        finally:
            os.close(dir_fd)

    # Unconfined standalone path (e.g. dev explicit --site-lock): open parent dir_fd,
    # then open the exact leaf name with O_NOFOLLOW | O_NONBLOCK.
    if not path.name or path.name in (".", ".."):
        raise LockfileError(f"invalid site lockfile path: {path}")
    dir_fd, parent_resolved = open_trusted_dir_fd(
        path.parent, label="site lockfile parent directory", nofollow=False
    )
    try:
        display_path = parent_resolved / path.name
        raw = _read_leaf_from_dir_fd(
            dir_fd,
            path.name,
            display_path=display_path,
            label="site lockfile",
            max_bytes=MAX_SITE_LOCK_BYTES,
        )
        return _parse_site_lock_bytes(
            raw,
            display_path=display_path,
            schemas=schemas,
            require_canonical=require_canonical,
        )
    finally:
        os.close(dir_fd)


def _inspect_foreign_dir_fd(
    dir_fd: int, display_dir: Path, *, namespace: str
) -> tuple[bool, list[str]]:
    """Inspect anchored `dir_fd` for exact-case non-symlink regular `services.yml`."""
    exact, case_mismatch = _find_exact_name_in_fd(
        dir_fd, "services.yml", label=f"override input {namespace!r}", display_dir=display_dir
    )
    has_services = False
    if not exact:
        if case_mismatch is not None:
            raise LockfileError(
                f"--override-input {namespace!r}: services file under {display_dir} has wrong casing: "
                f"found {case_mismatch!r}, expected exact 'services.yml'"
            )
    else:
        candidate = display_dir / "services.yml"
        try:
            st = os.lstat("services.yml", dir_fd=dir_fd)
        except OSError as exc:
            raise LockfileError(
                f"--override-input {namespace!r}: cannot inspect {candidate}: {exc}"
            ) from exc
        if stat.S_ISLNK(st.st_mode):
            raise LockfileError(
                f"--override-input {namespace!r}: {candidate} is a symlink "
                f"(refused; foreign services.yml must be a regular file inside {display_dir})"
            )
        if not stat.S_ISREG(st.st_mode):
            raise LockfileError(
                f"--override-input {namespace!r}: {candidate} is not a regular file"
            )
        has_services = True

    ignored: list[str] = []
    for private_only in FOREIGN_IGNORED_FILES:
        p_exact, _ = _find_exact_name_in_fd(
            dir_fd, private_only, label=f"override input {namespace!r}", display_dir=display_dir
        )
        if p_exact:
            ignored.append(str(display_dir / private_only))
    return has_services, ignored


def read_foreign_services(
    override_dir: Path,
    *,
    namespace: str,
    max_bytes: int = MAX_FOREIGN_SERVICES_BYTES,
) -> tuple[Path, bytes, list[str]]:
    """Discover and read `<override_dir>/{,site/}services.yml` pinned to anchored dir_fds.

    Eliminates pathname TOCTOU, FIFO hangs, and unbounded reads by opening `override_dir`,
    optional `site/` (`O_DIRECTORY | O_NOFOLLOW`), and `services.yml`
    (`O_RDONLY | O_NOFOLLOW | O_NONBLOCK`) through directory descriptors, verifying
    `fstat` regular-file type, and capping read size at `max_bytes`.
    """
    root_fd, root_resolved = open_trusted_dir_fd(
        override_dir, label=f"--override-input {namespace!r} directory", nofollow=False
    )
    sub_fd: int | None = None
    try:
        has_root_svc, ignored = _inspect_foreign_dir_fd(
            root_fd, root_resolved, namespace=namespace
        )

        sub_exact, sub_case_mismatch = _find_exact_name_in_fd(
            root_fd, "site", label=f"override input {namespace!r}", display_dir=root_resolved
        )
        if not sub_exact and sub_case_mismatch is not None:
            raise LockfileError(
                f"--override-input {namespace!r}: site subdirectory under {root_resolved} has wrong casing: "
                f"found {sub_case_mismatch!r}, expected exact 'site'"
            )

        has_sub_svc = False
        sub_display = root_resolved / "site"
        if sub_exact:
            try:
                st_sub = os.lstat("site", dir_fd=root_fd)
            except OSError as exc:
                raise LockfileError(
                    f"--override-input {namespace!r}: cannot inspect {sub_display}: {exc}"
                ) from exc
            if stat.S_ISLNK(st_sub.st_mode):
                raise LockfileError(
                    f"--override-input {namespace!r}: {sub_display} is a symlink "
                    f"(refused; keep foreign services.yml inside {root_resolved})"
                )
            if stat.S_ISDIR(st_sub.st_mode):
                try:
                    sub_fd = os.open(
                        "site",
                        os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0),
                        dir_fd=root_fd,
                    )
                except OSError as exc:
                    raise LockfileError(
                        f"--override-input {namespace!r}: cannot open {sub_display}: {exc}"
                    ) from exc
                has_sub_svc, sub_ignored = _inspect_foreign_dir_fd(
                    sub_fd, sub_display, namespace=namespace
                )
                ignored.extend(sub_ignored)

        if has_root_svc and has_sub_svc:
            raise LockfileError(
                f"--override-input {namespace!r}: ambiguous layout in {root_resolved}: "
                "found services.yml in both root and site/; keep it in one location"
            )
        if has_root_svc:
            chosen_path = root_resolved / "services.yml"
            raw = _read_leaf_from_dir_fd(
                root_fd,
                "services.yml",
                display_path=chosen_path,
                label=f"--override-input {namespace!r}",
                max_bytes=max_bytes,
            )
            return chosen_path, raw, ignored
        if has_sub_svc and sub_fd is not None:
            chosen_path = sub_display / "services.yml"
            raw = _read_leaf_from_dir_fd(
                sub_fd,
                "services.yml",
                display_path=chosen_path,
                label=f"--override-input {namespace!r}",
                max_bytes=max_bytes,
            )
            return chosen_path, raw, ignored

        raise LockfileError(
            f"--override-input {namespace!r}: no services.yml found under {root_resolved} "
            "(expected <path>/services.yml or <path>/site/services.yml)"
        )
    finally:
        if sub_fd is not None:
            os.close(sub_fd)
        os.close(root_fd)


@dataclass
class ForeignOverrideInputs:
    """Bounded in-memory foreign recipe bytes + pinned content dir_fd from a local `--override-input` checkout."""

    services_path: Path | None
    services_bytes: bytes | None
    user_scope_path: Path | None
    user_scope_bytes: bytes | None
    ignored_private: tuple[str, ...]
    root_dir: Path
    base_rel_prefix: str = ""
    content_dir: Path | None = None
    content_dir_fd: int | None = None
    _fd_closed: bool = field(default=False, init=False, repr=False, compare=False)

    def close(self) -> None:
        """Close the pinned `content_dir_fd` once (idempotent)."""
        if self.content_dir_fd is not None and not self._fd_closed:
            self._fd_closed = True
            try:
                os.close(self.content_dir_fd)
            except OSError:
                pass


def _inspect_foreign_optional_file_fd(
    dir_fd: int, display_dir: Path, *, filename: str, namespace: str
) -> bool:
    exact, case_mismatch = _find_exact_name_in_fd(
        dir_fd, filename, label=f"override input {namespace!r}", display_dir=display_dir
    )
    if not exact:
        if case_mismatch is not None:
            raise LockfileError(
                f"--override-input {namespace!r}: {filename} under {display_dir} has wrong casing: "
                f"found {case_mismatch!r}, expected exact {filename!r}"
            )
        return False
    candidate = display_dir / filename
    try:
        st = os.lstat(filename, dir_fd=dir_fd)
    except OSError as exc:
        raise LockfileError(
            f"--override-input {namespace!r}: cannot inspect {candidate}: {exc}"
        ) from exc
    if stat.S_ISLNK(st.st_mode):
        raise LockfileError(
            f"--override-input {namespace!r}: {candidate} is a symlink "
            f"(refused; foreign {filename} must be a regular file inside {display_dir})"
        )
    if not stat.S_ISREG(st.st_mode):
        raise LockfileError(
            f"--override-input {namespace!r}: {candidate} is not a regular file"
        )
    return True


def read_foreign_inputs(
    override_dir: Path,
    *,
    namespace: str,
    max_bytes: int = MAX_FOREIGN_SERVICES_BYTES,
) -> ForeignOverrideInputs:
    """Discover and read `<override_dir>/{,site/}{services.yml,user-scope.yml}` pinned to anchored dir_fds."""
    root_fd, root_resolved = open_trusted_dir_fd(
        override_dir, label=f"--override-input {namespace!r} directory", nofollow=False
    )
    sub_fd: int | None = None
    try:
        has_root_svc, ignored = _inspect_foreign_dir_fd(
            root_fd, root_resolved, namespace=namespace
        )
        has_root_us = _inspect_foreign_optional_file_fd(
            root_fd, root_resolved, filename="user-scope.yml", namespace=namespace
        )

        sub_exact, sub_case_mismatch = _find_exact_name_in_fd(
            root_fd, "site", label=f"override input {namespace!r}", display_dir=root_resolved
        )
        if not sub_exact and sub_case_mismatch is not None:
            raise LockfileError(
                f"--override-input {namespace!r}: site subdirectory under {root_resolved} has wrong casing: "
                f"found {sub_case_mismatch!r}, expected exact 'site'"
            )

        has_sub_svc = False
        has_sub_us = False
        sub_display = root_resolved / "site"
        if sub_exact:
            try:
                st_sub = os.lstat("site", dir_fd=root_fd)
            except OSError as exc:
                raise LockfileError(
                    f"--override-input {namespace!r}: cannot inspect {sub_display}: {exc}"
                ) from exc
            if stat.S_ISLNK(st_sub.st_mode):
                raise LockfileError(
                    f"--override-input {namespace!r}: {sub_display} is a symlink "
                    f"(refused; keep foreign inputs inside {root_resolved})"
                )
            if stat.S_ISDIR(st_sub.st_mode):
                try:
                    sub_fd = os.open(
                        "site",
                        os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0),
                        dir_fd=root_fd,
                    )
                except OSError as exc:
                    raise LockfileError(
                        f"--override-input {namespace!r}: cannot open {sub_display}: {exc}"
                    ) from exc
                has_sub_svc, sub_ignored = _inspect_foreign_dir_fd(
                    sub_fd, sub_display, namespace=namespace
                )
                ignored.extend(sub_ignored)
                has_sub_us = _inspect_foreign_optional_file_fd(
                    sub_fd, sub_display, filename="user-scope.yml", namespace=namespace
                )

        if has_root_svc and has_sub_svc:
            raise LockfileError(
                f"--override-input {namespace!r}: ambiguous layout in {root_resolved}: "
                "found services.yml in both root and site/; keep it in one location"
            )
        if has_root_us and has_sub_us:
            raise LockfileError(
                f"--override-input {namespace!r}: ambiguous layout in {root_resolved}: "
                "found user-scope.yml in both root and site/; keep it in one location"
            )
        has_any_root = has_root_svc or has_root_us
        has_any_sub = has_sub_svc or has_sub_us
        if has_any_root and has_any_sub:
            raise LockfileError(
                f"--override-input {namespace!r}: mixed layout in {root_resolved}: "
                "keep services.yml and user-scope.yml together in either root or site/"
            )
        if not has_any_root and not has_any_sub:
            raise LockfileError(
                f"--override-input {namespace!r}: no services.yml or user-scope.yml found under {root_resolved} "
                "(expected <path>/services.yml, <path>/user-scope.yml, or under <path>/site/)"
            )

        svc_path: Path | None = None
        svc_bytes: bytes | None = None
        us_path: Path | None = None
        us_bytes: bytes | None = None
        pinned_content_fd: int | None = None
        content_dir: Path
        if has_any_root:
            base_prefix = ""
            content_dir = root_resolved
            if has_root_svc:
                svc_path = root_resolved / "services.yml"
                svc_bytes = _read_leaf_from_dir_fd(
                    root_fd, "services.yml", display_path=svc_path, label=f"--override-input {namespace!r}", max_bytes=max_bytes
                )
            if has_root_us:
                us_path = root_resolved / "user-scope.yml"
                us_bytes = _read_leaf_from_dir_fd(
                    root_fd, "user-scope.yml", display_path=us_path, label=f"--override-input {namespace!r}", max_bytes=max_bytes
                )
                pinned_content_fd = os.dup(root_fd)
        else:
            assert sub_fd is not None
            base_prefix = "site"
            content_dir = sub_display
            if has_sub_svc:
                svc_path = sub_display / "services.yml"
                svc_bytes = _read_leaf_from_dir_fd(
                    sub_fd, "services.yml", display_path=svc_path, label=f"--override-input {namespace!r}", max_bytes=max_bytes
                )
            if has_sub_us:
                us_path = sub_display / "user-scope.yml"
                us_bytes = _read_leaf_from_dir_fd(
                    sub_fd, "user-scope.yml", display_path=us_path, label=f"--override-input {namespace!r}", max_bytes=max_bytes
                )
                pinned_content_fd = os.dup(sub_fd)

        return ForeignOverrideInputs(
            services_path=svc_path,
            services_bytes=svc_bytes,
            user_scope_path=us_path,
            user_scope_bytes=us_bytes,
            ignored_private=tuple(ignored),
            root_dir=root_resolved,
            base_rel_prefix=base_prefix,
            content_dir=content_dir,
            content_dir_fd=pinned_content_fd,
        )
    finally:
        if sub_fd is not None:
            os.close(sub_fd)
        os.close(root_fd)


def resolve_foreign_services_path(
    override_dir: Path, *, namespace: str
) -> tuple[Path, list[str]]:
    """Locate `<override_dir>/services.yml` or `<override_dir>/site/services.yml` fail-closed."""
    chosen_path, _, ignored = read_foreign_services(override_dir, namespace=namespace)
    return chosen_path, ignored
