"""Canonical `site.lock` loader/validator and safe foreign-input file discovery.

Implements Step 6a (`docs/architecture/change-process.md` §2):
  - Loads `site.lock` from a real, non-symlink regular file (`O_NOFOLLOW | O_NONBLOCK`,
    exact casing, optional `site_root` containment, bounded size).
  - Enforces raw-bytes canonical RFC 8785 (JCS) JSON discipline before parsing:
    strict UTF-8, duplicate-key refusal, NFC normalization on every key and string,
    and byte-identical JCS re-serialization, computing the lockfile's SHA-256 digest.
  - Validates against `schema/site-lock.schema.json` (when `Schemas` is provided)
    plus built-in structural and semantic invariants (`schema_version == 1`,
    required `tendcf` input with no `namespace`, unique non-`tendcf` foreign
    `namespace` slugs, and matching `rev`/`tree` git hash lengths).
  - Resolves a dev-only overridden foreign input's `services.yml` safely without
    following symlinks, accepting wrong casing, or loading private-only files
    (`roles.yml`, `launchd-writers.yml`).
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import unicodedata
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import rfc8785

from .sitemodel import Schemas

SITE_LOCK_FILENAME = "site.lock"
SITE_LOCK_SCHEMA = "site-lock.schema.json"
SITE_LOCK_SCHEMA_VERSION = 1
MAX_SITE_LOCK_BYTES = 1024 * 1024  # 1 MiB ceiling

INPUT_SLUG_RE = re.compile(r"^[a-z][a-z0-9]*(?:-[a-z0-9]+)*\Z")
GIT_HASH_RE = re.compile(r"^(?:[0-9a-f]{40}|[0-9a-f]{64})\Z")
HTTPS_URL_RE = re.compile(
    r"^https://[^/\s\u0000-\u001f\u007f\ufffe\uffff]+/[^\s\u0000-\u001f\u007f\ufffe\uffff]+\Z"
)
GIT_REF_RE = re.compile(r"^[^\s\u0000-\u001f\u007f\ufffe\uffff]+\Z")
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


def _scandir_entries(directory: Path, *, label: str) -> list[os.DirEntry[str]]:
    try:
        with os.scandir(directory) as it:
            return list(it)
    except OSError as exc:
        raise LockfileError(f"cannot read {label} {directory}: {exc}") from exc


def _find_exact_entry(
    directory: Path, expected: str, *, label: str
) -> tuple[os.DirEntry[str] | None, os.DirEntry[str] | None]:
    exact: os.DirEntry[str] | None = None
    case_mismatch: os.DirEntry[str] | None = None
    expected_lower = expected.lower()
    for entry in _scandir_entries(directory, label=label):
        if entry.name == expected:
            exact = entry
        elif entry.name.lower() == expected_lower and case_mismatch is None:
            case_mismatch = entry
    return exact, case_mismatch


def _read_regular_file_nofollow(path: Path, *, label: str, max_bytes: int) -> bytes:
    """Open `path` with O_NOFOLLOW | O_NONBLOCK and read bounded bytes from a regular file."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        try:
            st_link = os.lstat(path)
        except OSError:
            st_link = None
        if st_link is not None and stat.S_ISLNK(st_link.st_mode):
            raise LockfileError(f"{label} {path} is a symlink (refused; must be a regular file)") from exc
        raise LockfileError(f"cannot open {label} {path}: {exc}") from exc

    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise LockfileError(f"{label} {path} is not a regular file (refused)")
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise LockfileError(
                    f"{label} {path} exceeds maximum size of {max_bytes} bytes"
                )
            chunks.append(chunk)
        return b"".join(chunks)
    except OSError as exc:
        raise LockfileError(f"cannot read {label} {path}: {exc}") from exc
    finally:
        os.close(fd)


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"duplicate JSON key {k!r}")
        out[k] = v
    return out


def _find_non_nfc(node: Any, pointer: str = "") -> list[str]:
    found: list[str] = []
    if isinstance(node, dict):
        for k, v in node.items():
            if isinstance(k, str) and not unicodedata.is_normalized("NFC", k):
                found.append(f"{pointer}/{k} (key)")
            found.extend(_find_non_nfc(v, f"{pointer}/{k}"))
    elif isinstance(node, list):
        for i, v in enumerate(node):
            found.extend(_find_non_nfc(v, f"{pointer}/{i}"))
    elif isinstance(node, str) and not unicodedata.is_normalized("NFC", node):
        found.append(pointer or "<root>")
    return found


def find_site_lock(site_root: Path) -> Path | None:
    """Locate `<site_root>/site.lock` with exact-case non-symlink verification.

    Returns the resolved Path if present and valid, `None` if absent, and raises
    `LockfileError` on symlink, wrong casing (e.g. `Site.lock`), or non-regular file.
    """
    try:
        root_resolved = site_root.resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise LockfileError(f"cannot resolve site directory {site_root}: {exc}") from exc
    if not root_resolved.is_dir():
        raise LockfileError(f"site directory is not a directory: {root_resolved}")

    exact, case_mismatch = _find_exact_entry(
        root_resolved, SITE_LOCK_FILENAME, label="site directory"
    )
    if exact is None:
        if case_mismatch is not None:
            raise LockfileError(
                f"site lockfile under {root_resolved} has wrong casing: "
                f"found {case_mismatch.name!r}, expected exact {SITE_LOCK_FILENAME!r}"
            )
        return None

    candidate = Path(exact.path)
    try:
        if exact.is_symlink():
            raise LockfileError(
                f"site lockfile {candidate} is a symlink (refused; must be a regular file)"
            )
        if not exact.is_file(follow_symlinks=False):
            raise LockfileError(
                f"site lockfile {candidate} exists but is not a regular file"
            )
    except OSError as exc:
        raise LockfileError(f"cannot inspect site lockfile {candidate}: {exc}") from exc

    resolved = candidate.resolve(strict=True)
    if resolved.parent != root_resolved:
        raise LockfileError(
            f"site lockfile {candidate} resolves outside {root_resolved}: {resolved}"
        )
    return resolved


def _validate_site_lock_structure(data: Any, *, path: Path) -> tuple[dict[str, LockedInput], dict[str, LockedInput]]:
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
        if (
            not isinstance(url, str)
            or len(url) < 10
            or len(url) > MAX_URL_LENGTH
            or not HTTPS_URL_RE.match(url)
        ):
            raise LockfileError(
                f"{path}: site.lock input {name!r} has invalid HTTPS url {url!r}"
            )

        ref = entry["ref"]
        if (
            not isinstance(ref, str)
            or not ref
            or len(ref) > MAX_REF_LENGTH
            or not GIT_REF_RE.match(ref)
            or ".." in ref
            or ref.startswith("-")
        ):
            raise LockfileError(
                f"{path}: site.lock input {name!r} has invalid git ref {ref!r}"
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


def load_site_lock(
    path: Path,
    *,
    schemas: Schemas | None = None,
    site_root: Path | None = None,
    require_canonical: bool = True,
) -> SiteLock:
    """Read, canonical-check, and validate a `site.lock` file."""
    if site_root is not None:
        try:
            root_resolved = site_root.resolve(strict=True)
        except (OSError, RuntimeError) as exc:
            raise LockfileError(f"cannot resolve site directory {site_root}: {exc}") from exc
        if path.name != SITE_LOCK_FILENAME:
            raise LockfileError(
                f"site lockfile must be named {SITE_LOCK_FILENAME!r}, got {path.name!r}: {path}"
            )
        exact, case_mismatch = _find_exact_entry(
            root_resolved, SITE_LOCK_FILENAME, label="site directory"
        )
        if exact is None and case_mismatch is not None:
            raise LockfileError(
                f"site lockfile under {root_resolved} has wrong casing: "
                f"found {case_mismatch.name!r}, expected exact {SITE_LOCK_FILENAME!r}"
            )
        try:
            parent_resolved = path.parent.resolve(strict=True)
        except (OSError, RuntimeError) as exc:
            raise LockfileError(f"cannot resolve parent of {path}: {exc}") from exc
        if parent_resolved != root_resolved:
            raise LockfileError(
                f"site lockfile {path} must live directly inside {root_resolved}"
            )

    raw = _read_regular_file_nofollow(path, label="site lockfile", max_bytes=MAX_SITE_LOCK_BYTES)
    resolved_path = path.resolve(strict=True)
    if site_root is not None and resolved_path.parent != site_root.resolve(strict=True):
        raise LockfileError(
            f"site lockfile {path} resolves outside {site_root}: {resolved_path}"
        )

    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise LockfileError(f"{path}: site.lock is not valid UTF-8: {exc}") from exc

    try:
        data = json.loads(text, object_pairs_hook=_reject_duplicate_keys)
    except ValueError as exc:
        raise LockfileError(f"{path}: invalid JSON in site.lock: {exc}") from exc

    non_nfc = _find_non_nfc(data)
    if non_nfc:
        raise LockfileError(
            f"{path}: site.lock contains non-NFC-normalized text at {non_nfc[0]}"
        )

    if require_canonical:
        try:
            canon = rfc8785.dumps(data)
        except Exception as exc:  # noqa: BLE001
            raise LockfileError(
                f"{path}: site.lock cannot be represented in RFC 8785 JCS: {exc}"
            ) from exc
        if canon != raw:
            raise LockfileError(
                f"{path}: site.lock is not RFC 8785 canonical JSON bytes "
                "(re-serialize with JCS and no trailing newline; change-process.md §2 rule 1)"
            )

    if schemas is not None:
        problems = schemas.errors(SITE_LOCK_SCHEMA, data)
        if problems:
            raise LockfileError(
                f"{path}: site.lock fails {SITE_LOCK_SCHEMA}: {'; '.join(problems)}"
            )

    inputs, foreign_by_ns = _validate_site_lock_structure(data, path=resolved_path)
    digest = hashlib.sha256(raw).hexdigest()
    return SiteLock(
        path=resolved_path,
        schema_version=SITE_LOCK_SCHEMA_VERSION,
        sha256=digest,
        inputs=inputs,
        foreign_by_namespace=foreign_by_ns,
    )


def _inspect_foreign_services_in_dir(
    directory: Path, override_root: Path, *, namespace: str
) -> tuple[Path | None, list[str]]:
    """Inspect `directory` for exact-case non-symlink `services.yml` and note ignored private files."""
    exact, case_mismatch = _find_exact_entry(
        directory, "services.yml", label=f"override input {namespace!r}"
    )
    if exact is None:
        if case_mismatch is not None:
            raise LockfileError(
                f"--override-input {namespace!r}: services file under {directory} has wrong casing: "
                f"found {case_mismatch.name!r}, expected exact 'services.yml'"
            )
        found_path = None
    else:
        candidate = Path(exact.path)
        try:
            st = os.lstat(candidate)
        except OSError as exc:
            raise LockfileError(
                f"--override-input {namespace!r}: cannot inspect {candidate}: {exc}"
            ) from exc
        if stat.S_ISLNK(st.st_mode):
            raise LockfileError(
                f"--override-input {namespace!r}: {candidate} is a symlink "
                f"(refused; foreign services.yml must be a regular file inside {override_root})"
            )
        if not stat.S_ISREG(st.st_mode):
            raise LockfileError(
                f"--override-input {namespace!r}: {candidate} is not a regular file"
            )
        resolved = candidate.resolve(strict=True)
        if not resolved.is_relative_to(override_root):
            raise LockfileError(
                f"--override-input {namespace!r}: {candidate} resolves outside {override_root}: {resolved}"
            )
        found_path = resolved

    ignored: list[str] = []
    for private_only in FOREIGN_IGNORED_FILES:
        p_exact, _ = _find_exact_entry(
            directory, private_only, label=f"override input {namespace!r}"
        )
        if p_exact is not None:
            ignored.append(str(Path(p_exact.path)))
    return found_path, ignored


def resolve_foreign_services_path(
    override_dir: Path, *, namespace: str
) -> tuple[Path, list[str]]:
    """Locate `<override_dir>/services.yml` or `<override_dir>/site/services.yml` fail-closed.

    Refuses missing `services.yml`, ambiguous layout (present in both root and `site/`),
    wrong casing, symlinks, and paths escaping `override_dir`. Returns
    `(resolved_services_path, ignored_private_only_paths)` so callers can report ignored
    `roles.yml` / `launchd-writers.yml` files that foreign inputs are never permitted to supply.
    """
    try:
        root_resolved = override_dir.resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise LockfileError(
            f"--override-input {namespace!r}: override path does not exist or is unreadable: "
            f"{override_dir} ({exc})"
        ) from exc
    if not root_resolved.is_dir():
        raise LockfileError(
            f"--override-input {namespace!r}: override path is not a directory: {root_resolved}"
        )

    root_svc, ignored = _inspect_foreign_services_in_dir(
        root_resolved, root_resolved, namespace=namespace
    )

    sub_entry, sub_case_mismatch = _find_exact_entry(
        root_resolved, "site", label=f"override input {namespace!r}"
    )
    if sub_entry is None and sub_case_mismatch is not None:
        raise LockfileError(
            f"--override-input {namespace!r}: site subdirectory under {root_resolved} has wrong casing: "
            f"found {sub_case_mismatch.name!r}, expected exact 'site'"
        )

    sub_svc: Path | None = None
    if sub_entry is not None:
        sub_path = Path(sub_entry.path)
        try:
            sub_is_link = sub_entry.is_symlink()
            sub_is_dir = sub_entry.is_dir(follow_symlinks=False)
        except OSError as exc:
            raise LockfileError(
                f"--override-input {namespace!r}: cannot inspect {sub_path}: {exc}"
            ) from exc
        if sub_is_link:
            raise LockfileError(
                f"--override-input {namespace!r}: {sub_path} is a symlink "
                f"(refused; keep foreign services.yml inside {root_resolved})"
            )
        if sub_is_dir:
            sub_resolved = sub_path.resolve(strict=True)
            if sub_resolved.parent != root_resolved:
                raise LockfileError(
                    f"--override-input {namespace!r}: site subdirectory resolves outside "
                    f"{root_resolved}: {sub_resolved}"
                )
            sub_svc, sub_ignored = _inspect_foreign_services_in_dir(
                sub_resolved, root_resolved, namespace=namespace
            )
            ignored.extend(sub_ignored)

    if root_svc is not None and sub_svc is not None:
        raise LockfileError(
            f"--override-input {namespace!r}: ambiguous layout in {root_resolved}: "
            "found services.yml in both root and site/; keep it in one location"
        )
    chosen = root_svc or sub_svc
    if chosen is None:
        raise LockfileError(
            f"--override-input {namespace!r}: no services.yml found under {root_resolved} "
            "(expected <path>/services.yml or <path>/site/services.yml)"
        )
    return chosen, ignored
