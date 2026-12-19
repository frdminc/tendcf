"""Compile-side `explain-hunk` provenance query engine (D44 / §9.5 / E1 §5.5 / D29 / D46(4)).

Answers "where in the Site Model / roles / layers / lockfile did hunk `<hunk>`
come from?" as a pure, deterministic, read-only compile-side query.

Non-negotiable architectural invariants:
  1. Wire-format immutability (`D44` / `§9.5` / `E1 §5.5`):
     NEVER mutates or adds attribution fields to `goal-file.json` or
     `goal-diff.json`. Hunk attribution stays strictly out of the signed /
     device-computed consent artifacts.
  2. Explicit DC-3 untrusted-advisory provenance label (`D29` / `D46(4)`):
     Every query result and every per-hunk explanation carries:
       - `trust_label: "compile-side-advisory-untrusted"`
       - `authorizes: False`
       - `inherits_plugin_trust: True`
     No consumer may mistake compiler provenance for device-verified consent
     authority.
  3. Digest reporting & fail-closed verification:
     Every query reports the canonical RFC 8785 `goal_diff_sha256` plus
     `baseline_goal_sha256` and `proposed_goal_sha256`. When caller-supplied
     `expected_*_sha256` digests are given, they are verified in constant time
     (`hmac.compare_digest`), failing closed with
     `ExplainHunkError("diff_digest_mismatch")` on any mismatch.
  4. Fail-closed provenance resolution & scope limits:
     - Indexes ONLY the files `tendcf compile` actually consumes (`services.yml`,
       `roles.yml`, `launchd-writers.yml`, `user-scope.yml`, `device-trust.json`,
       and `site.lock` / verified `site-shared` / foreign cache inputs), validated
       against the same JSON Schemas. Unconsumed layouts (e.g. `services/`,
       `roles/`, `hosts/`, `interlocks/`, `fleet.yml`) are never indexed.
     - Never infers `host_id` from records: when no `--host` is supplied, every
       host-dependent hunk is marked `status: "unresolved"` (`host_unbound`).
     - Attribution matches isolated per-record renders (answering "which Site
       Model record defines this entry", distinct from §9.5 revert-and-diff
       causal attribution). Service rendering currently supports `launchd` only;
       `systemd`/`runit` service hunks fail closed as `rendered_entry_mismatch`.
     - Any hunk in `goal-diff.json` that cannot be traced to the supplied Site
       Model tree (e.g., manual edit, wrong host, unbound host, missing foreign
       input cache, or removed entry without a baseline tree) is explicitly
       marked `status: "unresolved"` — NEVER guessed or fabricated.
  5. Strict parsing & `L6` diagnostic opacity:
     - Refuses duplicate JSON/YAML keys, `NaN`/`Infinity`, symlinks escaping
       or inside the site directory (`O_NOFOLLOW`), Unicode control/format/BiDi
       characters (`Cc`/`Cf`/`Cs`/`Co`/`Cn`), and path traversal in selectors
       or site files.
     - Emits strictly repo-relative POSIX paths (NEVER absolute host
       filesystem paths), NEVER stores or echoes `file.source` blob bytes
       (hashes strictly in-stream via `O_NOFOLLOW` to verify rendered entry
       digests), NEVER echoes env var values, command arguments, or author prose.

Standalone CLI entrypoint:
    python -m tendcf.explain_hunk --site <dir> --diff <goal-diff.json> --host <name> [--hunk <domain>:<entry> | --all] [--plain]
"""

from __future__ import annotations

import argparse
import copy
import functools
import hashlib
import hmac
import json
import math
import os
import re
import stat
import sys
import unicodedata
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import rfc8785
import yaml

from .compile import (
    GOAL_FILE_SCHEMA_VERSION,
    INTERLOCK_EXPECT_EXIT_DEFAULT,
    INTERLOCK_TIMEOUT_DEFAULT,
    MAX_IDENTIFIER_LENGTH,
)
from .input_cache import (
    InputCacheError,
    read_verified_cached_foreign_input,
    verify_and_read_tree_fd,
)
from .lockfile import (
    GIT_HASH_RE,
    SITE_LOCK_FILENAME,
    LockedInput,
    LockfileError,
    SiteLock,
    find_and_load_site_lock,
    load_site_lock,
    open_trusted_dir_fd,
    read_foreign_inputs,
)
from .plugins import PluginError, load_plugin
from .sitemodel import Schemas, SiteModelError
from .user_scope import (
    MAX_FILE_BLOB_BYTES,
    HostUser,
    UserScopeError,
    UserScopeSource,
    build_deterministic_artifact_tree_tar,
    darwin_norm_key,
    link_writer_conflicts_with_managed_path,
    parse_host_users_mapping,
    parse_user_home_flags,
)
from .workspace import OverrideInput, WorkspaceError, normalize_overrides

__all__ = [
    "ERROR_CODES",
    "EXIT_ERROR",
    "EXIT_OK",
    "EXIT_UNRESOLVED",
    "EXPLAIN_HUNK_SCHEMA_VERSION",
    "MAX_DIFF_BYTES",
    "MAX_JSON_NESTING_DEPTH",
    "MAX_JSON_NODES",
    "MAX_SITE_FILE_BYTES",
    "TRUST_LABEL",
    "VALID_LAYERS",
    "VALID_OPERATIONS",
    "VALID_STATUSES",
    "ExplainHunkError",
    "ExplainHunkResult",
    "HunkExplanation",
    "LoadedGoalDiff",
    "LockPinInfo",
    "ProvenanceIndex",
    "build_provenance_index",
    "canonical_diff_sha256",
    "explain_hunks",
    "list_diff_hunks",
    "load_goal_diff",
    "main",
    "parse_goal_diff_bytes",
    "validate_goal_diff_object",
]

EXPLAIN_HUNK_SCHEMA_VERSION = 1
TRUST_LABEL = "compile-side-advisory-untrusted"

EXIT_OK = 0
EXIT_UNRESOLVED = 1
EXIT_ERROR = 2

MAX_DIFF_BYTES = 2 * 1024 * 1024
MAX_SITE_FILE_BYTES = 2 * 1024 * 1024
MAX_JSON_NESTING_DEPTH = 32
MAX_JSON_NODES = 100_000
MAX_SITE_FILES_PER_DIR = 512
MAX_SELECTOR_CHARS = 2048

VALID_LAYERS: frozenset[str] = frozenset(
    {"site-private", "site-shared", "foreign-pinned", "compiler-derived"}
)
VALID_OPERATIONS: frozenset[str] = frozenset(
    {"add", "modify", "remove", "coverage-change", "version-bump"}
)
VALID_STATUSES: frozenset[str] = frozenset({"resolved", "unresolved"})

ERROR_CODES: frozenset[str] = frozenset(
    {
        "diff_digest_mismatch",
        "diff_invalid",
        "diff_not_found",
        "duplicate_json_key",
        "host_mismatch",
        "hunk_not_found",
        "input_cache_invalid",
        "lockfile_invalid",
        "nesting_limit_exceeded",
        "non_finite_json_number",
        "path_traversal_refused",
        "schema_unavailable",
        "selector_invalid",
        "site_file_invalid",
        "site_invalid",
        "size_limit_exceeded",
        "symlink_refused",
    }
)

_IDENTIFIER_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}\Z")
_HOST_KEY_RE = re.compile(r"^ed25519:[0-9a-f]{64}\Z")
_SHA256_RE = re.compile(r"^sha256:[0-9a-f]{64}\Z")
_ALLOWED_DIFF_TOP_KEYS: frozenset[str] = frozenset(
    {
        "schema_version",
        "host",
        "baseline_sha256",
        "proposed_sha256",
        "version_bump",
        "coverage_changes",
        "hunks",
    }
)
_DIFF_COVERAGE_VALUES: frozenset[str] = frozenset(
    {"undeclared", "comprehensive", "not-yet-migrated", "deliberately-unmanaged"}
)
_TRUST_KINDS: frozenset[str] = frozenset(
    {"policy-tree", "trust-policy", "advisor-key", "agent", "supervisor"}
)
_STATE_KINDS: frozenset[str] = frozenset(
    {
        "service",
        "interlock",
        "unit-writer",
        "unit-package",
        "artifact-tree",
        "file",
        "symlink",
        "link-writer",
    }
)
_ALL_KNOWN_KINDS: frozenset[str] = _TRUST_KINDS | _STATE_KINDS | frozenset({"coverage", "version-bump"})
_SITE_FILE_EXTENSIONS: tuple[str, ...] = (".yml", ".yaml", ".json")


class ExplainHunkError(ValueError):
    """Fail-closed error carrying a closed `L6`-safe error code."""

    def __init__(self, code: str, detail: str = "") -> None:
        if code not in ERROR_CODES:
            raise ValueError(f"unknown ExplainHunkError code: {code!r}")
        self.code = code
        self.detail = detail
        super().__init__(f"{code}: {detail}" if detail else code)


# ---------------------------------------------------------------------------
# Strict L6-safe path confinement, dir-fd I/O, and JSON/YAML parsing
# ---------------------------------------------------------------------------


def _has_control_chars(text: str) -> bool:
    for ch in text:
        code = ord(ch)
        if code < 0x20 or code == 0x7F or code in (0xFFFE, 0xFFFF):
            return True
        if unicodedata.category(ch).startswith("C"):
            return True
    return False


def _sanitize_diagnostic_text(text: str) -> str:
    """Escape any Unicode control/format/BiDi characters before emitting stderr diagnostics."""
    out: list[str] = []
    for ch in text:
        code = ord(ch)
        if code < 0x20 or code == 0x7F or code in (0xFFFE, 0xFFFF) or unicodedata.category(ch).startswith("C"):
            out.append(f"\\u{code:04x}" if code <= 0xFFFF else f"\\U{code:08x}")
        else:
            out.append(ch)
    return "".join(out)


def _validate_confined_relpath(raw: Any, *, label: str) -> tuple[str, ...]:
    """Validate a strict repo-relative POSIX path with zero traversal or escapes."""
    if not isinstance(raw, str) or not raw or len(raw) > 1024:
        raise ExplainHunkError("path_traversal_refused", f"{label}: invalid relative path")
    if _has_control_chars(raw) or "\\" in raw or raw.startswith("/") or raw.endswith("/") or "//" in raw:
        raise ExplainHunkError("path_traversal_refused", f"{label}: unsafe relative path")
    if not unicodedata.is_normalized("NFC", raw):
        raise ExplainHunkError("path_traversal_refused", f"{label}: non-NFC relative path")
    parts = tuple(raw.split("/"))
    for comp in parts:
        if not comp or comp in (".", ".."):
            raise ExplainHunkError("path_traversal_refused", f"{label}: traversal segment refused")
    return parts


def _assert_repo_relative_posix(relpath: str | None, *, label: str) -> str | None:
    """Enforce `L6` invariant that every emitted source path is strictly repo-relative POSIX."""
    if relpath is None:
        return None
    parts = _validate_confined_relpath(relpath, label=label)
    return "/".join(parts)


def _open_dir_confined(parent_fd: int, name: str, *, rel_label: str) -> int:
    """Open direct child directory `name` under `parent_fd` with `O_NOFOLLOW | O_DIRECTORY`."""
    _validate_confined_relpath(name, label=rel_label)
    if "/" in name:
        raise ExplainHunkError("path_traversal_refused", f"{rel_label}: expected single path segment")
    flags = (
        os.O_RDONLY
        | getattr(os, "O_DIRECTORY", 0)
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    try:
        st_link = os.lstat(name, dir_fd=parent_fd)
    except FileNotFoundError:
        raise ExplainHunkError("site_invalid", f"missing directory {rel_label}") from None
    except OSError:
        raise ExplainHunkError("site_invalid", f"cannot inspect directory {rel_label}") from None
    if stat.S_ISLNK(st_link.st_mode):
        raise ExplainHunkError("symlink_refused", f"symlink directory refused at {rel_label}")
    if not stat.S_ISDIR(st_link.st_mode):
        raise ExplainHunkError("site_invalid", f"non-directory refused at {rel_label}")
    try:
        child_fd = os.open(name, flags, dir_fd=parent_fd)
    except OSError:
        raise ExplainHunkError("symlink_refused", f"cannot safely open directory {rel_label}") from None
    try:
        fst = os.fstat(child_fd)
        if not stat.S_ISDIR(fst.st_mode):
            raise ExplainHunkError("site_invalid", f"non-directory after open at {rel_label}")
        return child_fd
    except BaseException:
        os.close(child_fd)
        raise


def _read_file_confined(dir_fd: int, name: str, *, rel_label: str, max_bytes: int) -> bytes:
    """Open regular file `name` under `dir_fd` with `O_NOFOLLOW | O_NONBLOCK` and bounded read."""
    _validate_confined_relpath(name, label=rel_label)
    if "/" in name:
        raise ExplainHunkError("path_traversal_refused", f"{rel_label}: expected single path segment")
    try:
        st_link = os.lstat(name, dir_fd=dir_fd)
    except FileNotFoundError:
        raise ExplainHunkError("site_file_invalid", f"missing file {rel_label}") from None
    except OSError:
        raise ExplainHunkError("site_file_invalid", f"cannot inspect file {rel_label}") from None
    if stat.S_ISLNK(st_link.st_mode):
        raise ExplainHunkError("symlink_refused", f"symlink file refused at {rel_label}")
    if not stat.S_ISREG(st_link.st_mode):
        raise ExplainHunkError("site_file_invalid", f"non-regular file refused at {rel_label}")

    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    try:
        fd = os.open(name, flags, dir_fd=dir_fd)
    except OSError:
        raise ExplainHunkError("symlink_refused", f"cannot safely open file {rel_label}") from None
    try:
        fst = os.fstat(fd)
        if not stat.S_ISREG(fst.st_mode):
            raise ExplainHunkError("site_file_invalid", f"non-regular file after open at {rel_label}")
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise ExplainHunkError(
                    "size_limit_exceeded", f"{rel_label} exceeds maximum size of {max_bytes} bytes"
                )
            chunks.append(chunk)
        return b"".join(chunks)
    except ExplainHunkError:
        raise
    except OSError:
        raise ExplainHunkError("site_file_invalid", f"cannot read file {rel_label}") from None
    finally:
        os.close(fd)


def _read_relpath_under_fd(
    root_fd: int, relpath: str, *, label: str, max_bytes: int
) -> tuple[str, bytes]:
    """Walk `relpath` under `root_fd` using `O_NOFOLLOW` on every component."""
    parts = _validate_confined_relpath(relpath, label=label)
    posix_rel = "/".join(parts)
    cur_fd = os.dup(root_fd)
    try:
        for idx, comp in enumerate(parts[:-1]):
            step_label = "/".join(parts[: idx + 1])
            nxt_fd = _open_dir_confined(cur_fd, comp, rel_label=step_label)
            os.close(cur_fd)
            cur_fd = nxt_fd
        raw = _read_file_confined(cur_fd, parts[-1], rel_label=posix_rel, max_bytes=max_bytes)
        return posix_rel, raw
    finally:
        try:
            os.close(cur_fd)
        except OSError:
            pass


def _list_dir_entries_fd(dir_fd: int, *, rel_label: str) -> list[str]:
    """List exact child names in `dir_fd` deterministically (sorted)."""
    dup_fd = os.dup(dir_fd)
    try:
        with os.scandir(dup_fd) as it:
            names = sorted(entry.name for entry in it)
        if len(names) > MAX_SITE_FILES_PER_DIR:
            raise ExplainHunkError(
                "size_limit_exceeded",
                f"directory {rel_label} exceeds {MAX_SITE_FILES_PER_DIR} entries",
            )
        return names
    except ExplainHunkError:
        raise
    except OSError:
        raise ExplainHunkError("site_invalid", f"cannot list directory {rel_label}") from None
    finally:
        try:
            os.fstat(dup_fd)
        except OSError:
            pass
        else:
            os.close(dup_fd)


class _DuplicateKeySentinel(Exception):
    """Internal sentinel raised by JSON object_pairs_hook on duplicate keys."""


class _NonFiniteConstantSentinel(Exception):
    """Internal sentinel raised by JSON parse_constant on NaN/Infinity."""


def _reject_duplicate_json_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise _DuplicateKeySentinel()
        out[k] = v
    return out


def _reject_non_finite_constant(_token: str) -> Any:
    raise _NonFiniteConstantSentinel()


def _check_value_bounds_and_finiteness(
    root: Any,
    *,
    rel_label: str,
    max_depth: int = MAX_JSON_NESTING_DEPTH,
    max_nodes: int = MAX_JSON_NODES,
) -> None:
    """Iteratively enforce nesting depth, node count, and finite numeric values."""
    stack: list[tuple[Any, int]] = [(root, 0)]
    nodes = 0
    while stack:
        current, depth = stack.pop()
        if depth > max_depth:
            raise ExplainHunkError(
                "nesting_limit_exceeded", f"{rel_label} exceeds nesting depth {max_depth}"
            )
        nodes += 1
        if nodes > max_nodes:
            raise ExplainHunkError(
                "size_limit_exceeded", f"{rel_label} exceeds maximum node count {max_nodes}"
            )
        if isinstance(current, float) and not math.isfinite(current):
            raise ExplainHunkError(
                "non_finite_json_number", f"non-finite number refused in {rel_label}"
            )
        if isinstance(current, Mapping):
            nxt = depth + 1
            for k, v in current.items():
                stack.append((k, nxt))
                stack.append((v, nxt))
        elif isinstance(current, (list, tuple)):
            nxt = depth + 1
            for item in current:
                stack.append((item, nxt))


def _strict_parse_json_bytes(
    raw: bytes, *, rel_label: str, invalid_code: str = "site_file_invalid"
) -> Any:
    """Strictly parse JSON refusing duplicate keys, NaN/Infinity, and excessive depth."""
    if not raw:
        raise ExplainHunkError(invalid_code, f"{rel_label} is empty")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise ExplainHunkError(invalid_code, f"{rel_label} is not valid UTF-8") from None
    try:
        parsed = json.loads(
            text,
            object_pairs_hook=_reject_duplicate_json_keys,
            parse_constant=_reject_non_finite_constant,
        )
    except _DuplicateKeySentinel:
        raise ExplainHunkError("duplicate_json_key", f"duplicate JSON key refused in {rel_label}") from None
    except _NonFiniteConstantSentinel:
        raise ExplainHunkError(
            "non_finite_json_number", f"non-finite JSON constant refused in {rel_label}"
        ) from None
    except (json.JSONDecodeError, ValueError, RecursionError):
        raise ExplainHunkError(invalid_code, f"malformed JSON in {rel_label}") from None
    _check_value_bounds_and_finiteness(parsed, rel_label=rel_label)
    return parsed


class _LineTrackingSafeLoader(yaml.SafeLoader):
    """SafeLoader recording mapping start lines and key lines while refusing duplicate keys."""

    def __init__(self, stream: Any) -> None:
        super().__init__(stream)
        self.lines: dict[int, int] = {}
        self.key_lines: dict[tuple[int, str], int] = {}

    def construct_yaml_map(self, node: yaml.MappingNode):  # type: ignore[override]
        data: dict[Any, Any] = {}
        self.lines[id(data)] = node.start_mark.line + 1
        yield data
        seen: set[Any] = set()
        for key_node, value_node in node.value:
            key = self.construct_object(key_node, deep=True)
            try:
                dup = key in seen
            except TypeError:
                raise _DuplicateKeySentinel() from None
            if dup:
                raise _DuplicateKeySentinel()
            seen.add(key)
            val = self.construct_object(value_node, deep=True)
            data[key] = val
            if isinstance(key, str):
                self.key_lines[(id(data), key)] = key_node.start_mark.line + 1


_LineTrackingSafeLoader.add_constructor("tag:yaml.org,2002:map", _LineTrackingSafeLoader.construct_yaml_map)


@dataclass(frozen=True)
class _ParsedSiteDoc:
    relpath: str
    data: Any
    lines: dict[int, int] = field(default_factory=dict)
    key_lines: dict[tuple[int, str], int] = field(default_factory=dict)

    def line_of(self, obj: Any) -> int | None:
        return self.lines.get(id(obj))

    def key_line_of(self, mapping: Any, key: str) -> int | None:
        return self.key_lines.get((id(mapping), key)) or self.lines.get(id(mapping))


def _strict_parse_site_doc(raw: bytes, *, relpath: str) -> _ParsedSiteDoc:
    """Strictly parse a `.json`, `.yml`, or `.yaml` Site Model document with line numbers."""
    lower = relpath.lower()
    if lower.endswith(".json"):
        data = _strict_parse_json_bytes(raw, rel_label=relpath, invalid_code="site_file_invalid")
        return _ParsedSiteDoc(relpath=relpath, data=data)
    if not raw:
        raise ExplainHunkError("site_file_invalid", f"{relpath} is empty")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise ExplainHunkError("site_file_invalid", f"{relpath} is not valid UTF-8") from None
    loader = _LineTrackingSafeLoader(text)
    try:
        data = loader.get_single_data()
    except _DuplicateKeySentinel:
        raise ExplainHunkError("duplicate_json_key", f"duplicate mapping key refused in {relpath}") from None
    except (yaml.YAMLError, RecursionError, ValueError):
        raise ExplainHunkError("site_file_invalid", f"malformed YAML in {relpath}") from None
    finally:
        loader.dispose()
    _check_value_bounds_and_finiteness(data, rel_label=relpath)
    return _ParsedSiteDoc(
        relpath=relpath,
        data=data,
        lines=loader.lines,
        key_lines=loader.key_lines,
    )


# ---------------------------------------------------------------------------
# Schema loading & canonical goal-diff loading / digest verification
# ---------------------------------------------------------------------------


def _default_schema_dir() -> Path:
    return Path(__file__).resolve().parents[2] / "schema"


@functools.lru_cache(maxsize=4)
def _load_schemas_cached(schema_dir: Path) -> Schemas:
    return Schemas(schema_dir)


def _resolve_schemas(schemas: Schemas | None) -> Schemas:
    if schemas is not None:
        return schemas
    try:
        loaded = _load_schemas_cached(_default_schema_dir())
    except SiteModelError:
        raise ExplainHunkError("schema_unavailable", "in-tree tendcf schema directory unavailable") from None
    if "goal-diff.schema.json" not in loaded.schemas:
        raise ExplainHunkError("schema_unavailable", "goal-diff.schema.json missing from schema directory")
    return loaded


def canonical_diff_sha256(diff_obj: Mapping[str, Any]) -> str:
    """Compute canonical RFC 8785 JCS SHA-256 digest (`sha256:<64hex>`) of a diff object."""
    try:
        canon = rfc8785.dumps(dict(diff_obj))
    except Exception:  # noqa: BLE001
        raise ExplainHunkError("diff_invalid", "goal-diff cannot be serialized as RFC 8785 JCS") from None
    return "sha256:" + hashlib.sha256(canon).hexdigest()


@dataclass(frozen=True)
class DiffHunkRef:
    """One deterministically ordered hunk entry extracted from `goal-diff.json`."""

    hunk_index: int
    key_path: str
    domain: str
    kind: str
    entry_id: str
    operation: str  # "add" | "modify" | "remove" | "coverage-change" | "version-bump"
    old: dict[str, Any] | None = None
    new: dict[str, Any] | None = None
    old_coverage: str | None = None
    new_coverage: str | None = None
    old_version: int | None = None
    new_version: int | None = None


@dataclass(frozen=True)
class LoadedGoalDiff:
    """Validated, read-only `goal-diff.json` bound to its canonical SHA-256 digest."""

    diff: dict[str, Any]
    canonical_bytes: bytes
    goal_diff_sha256: str
    baseline_goal_sha256: str
    proposed_goal_sha256: str
    host: str
    schema_version: int
    raw_bytes_canonical: bool
    hunks: tuple[DiffHunkRef, ...]


def _validate_sha256_digest_arg(value: str | None, *, label: str) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str) or not _SHA256_RE.match(value):
        raise ExplainHunkError("diff_digest_mismatch", f"invalid {label} digest format")
    return value


def list_diff_hunks(diff_obj: Mapping[str, Any]) -> tuple[DiffHunkRef, ...]:
    """Extract all hunks from a validated `goal-diff.json` in canonical deterministic order."""
    items: list[DiffHunkRef] = []
    idx = 0

    if "version_bump" in diff_obj:
        vb = diff_obj["version_bump"]
        items.append(
            DiffHunkRef(
                hunk_index=idx,
                key_path="version_bump",
                domain="schema",
                kind="version-bump",
                entry_id="schema_version",
                operation="version-bump",
                old_version=vb["old"],
                new_version=vb["new"],
            )
        )
        return tuple(items)

    cc = diff_obj.get("coverage_changes")
    if isinstance(cc, Mapping):
        for dom in sorted(cc.keys()):
            trans = cc[dom]
            items.append(
                DiffHunkRef(
                    hunk_index=idx,
                    key_path=f"coverage_changes/{dom}",
                    domain=str(dom),
                    kind="coverage",
                    entry_id=str(dom),
                    operation="coverage-change",
                    old_coverage=str(trans["old"]),
                    new_coverage=str(trans["new"]),
                )
            )
            idx += 1

    hunks = diff_obj.get("hunks")
    if isinstance(hunks, Mapping):
        for dom in sorted(hunks.keys()):
            kinds = hunks[dom]
            if not isinstance(kinds, Mapping):
                continue
            for kind in sorted(kinds.keys()):
                entries = kinds[kind]
                if not isinstance(entries, Mapping):
                    continue
                for entry_id in sorted(entries.keys()):
                    hunk = entries[entry_id]
                    has_old = "old" in hunk
                    has_new = "new" in hunk
                    if has_old and has_new:
                        op = "modify"
                    elif has_new:
                        op = "add"
                    else:
                        op = "remove"
                    items.append(
                        DiffHunkRef(
                            hunk_index=idx,
                            key_path=f"hunks/{dom}/{kind}/{entry_id}",
                            domain=str(dom),
                            kind=str(kind),
                            entry_id=str(entry_id),
                            operation=op,
                            old=copy.deepcopy(hunk["old"]) if has_old else None,
                            new=copy.deepcopy(hunk["new"]) if has_new else None,
                        )
                    )
                    idx += 1

    return tuple(items)


def validate_goal_diff_object(
    diff_obj: Any,
    *,
    expected_diff_sha256: str | None = None,
    expected_baseline_sha256: str | None = None,
    expected_proposed_sha256: str | None = None,
    schemas: Schemas | None = None,
    raw_bytes: bytes | None = None,
) -> LoadedGoalDiff:
    """Strictly validate a `goal-diff.json` mapping without mutating it, binding digests."""
    _check_value_bounds_and_finiteness(diff_obj, rel_label="goal-diff.json")
    if not isinstance(diff_obj, Mapping):
        raise ExplainHunkError("diff_invalid", "goal-diff root must be a JSON object")

    copied = copy.deepcopy(dict(diff_obj))
    extra_top = set(copied.keys()) - _ALLOWED_DIFF_TOP_KEYS
    if extra_top:
        raise ExplainHunkError(
            "diff_invalid",
            "goal-diff carries disallowed top-level field(s) (wire format forbids extra/attribution fields)",
        )

    for req in ("schema_version", "host", "baseline_sha256", "proposed_sha256"):
        if req not in copied:
            raise ExplainHunkError("diff_invalid", f"goal-diff missing required field {req!r}")

    sv = copied["schema_version"]
    if isinstance(sv, bool) or not isinstance(sv, int) or sv != GOAL_FILE_SCHEMA_VERSION:
        raise ExplainHunkError(
            "diff_invalid", f"unsupported goal-diff schema_version (expected {GOAL_FILE_SCHEMA_VERSION})"
        )

    host = copied["host"]
    if not isinstance(host, str) or not _HOST_KEY_RE.match(host):
        raise ExplainHunkError("diff_invalid", "goal-diff host must be a canonical ed25519 key")

    baseline_sha = copied["baseline_sha256"]
    proposed_sha = copied["proposed_sha256"]
    if (
        not isinstance(baseline_sha, str)
        or not isinstance(proposed_sha, str)
        or not _SHA256_RE.match(baseline_sha)
        or not _SHA256_RE.match(proposed_sha)
        or baseline_sha == proposed_sha
    ):
        raise ExplainHunkError("diff_invalid", "goal-diff baseline/proposed sha256 invalid or identical")

    has_vb = "version_bump" in copied
    has_cc = "coverage_changes" in copied
    has_hunks = "hunks" in copied
    if not (has_vb or has_cc or has_hunks):
        raise ExplainHunkError("diff_invalid", "empty goal-diff is invalid")
    if has_vb and (has_cc or has_hunks):
        raise ExplainHunkError("diff_invalid", "version_bump cannot combine with hunks or coverage_changes")

    if has_vb:
        vb = copied["version_bump"]
        if not isinstance(vb, dict) or set(vb.keys()) != {"old", "new"}:
            raise ExplainHunkError("diff_invalid", "invalid version_bump object")
        old_v, new_v = vb["old"], vb["new"]
        if (
            isinstance(old_v, bool)
            or isinstance(new_v, bool)
            or not isinstance(old_v, int)
            or not isinstance(new_v, int)
            or old_v < 1
            or new_v <= old_v
            or new_v != GOAL_FILE_SCHEMA_VERSION
        ):
            raise ExplainHunkError("diff_invalid", "invalid version_bump version range")

    if has_cc:
        cc = copied["coverage_changes"]
        if not isinstance(cc, dict) or not cc:
            raise ExplainHunkError("diff_invalid", "coverage_changes must be a non-empty object")
        for dom, trans in cc.items():
            if not isinstance(dom, str) or not _IDENTIFIER_RE.match(dom):
                raise ExplainHunkError("diff_invalid", "invalid domain identifier in coverage_changes")
            if not isinstance(trans, dict) or set(trans.keys()) != {"old", "new"}:
                raise ExplainHunkError("diff_invalid", "invalid coverage_changes transition object")
            if (
                trans["old"] not in _DIFF_COVERAGE_VALUES
                or trans["new"] not in _DIFF_COVERAGE_VALUES
                or trans["old"] == trans["new"]
            ):
                raise ExplainHunkError("diff_invalid", "invalid coverage_changes values")

    if has_hunks:
        hunks = copied["hunks"]
        if not isinstance(hunks, dict) or not hunks:
            raise ExplainHunkError("diff_invalid", "hunks must be a non-empty object")
        for dom, kinds in hunks.items():
            if not isinstance(dom, str) or not _IDENTIFIER_RE.match(dom):
                raise ExplainHunkError("diff_invalid", "invalid domain identifier in hunks")
            if not isinstance(kinds, dict) or not kinds:
                raise ExplainHunkError("diff_invalid", "empty domain object in hunks")
            allowed_kinds = _TRUST_KINDS if dom == "device-trust" else _STATE_KINDS
            for kind, entries in kinds.items():
                if not isinstance(kind, str) or kind not in allowed_kinds:
                    raise ExplainHunkError("diff_invalid", "unsupported entry kind in hunks")
                if not isinstance(entries, dict) or not entries:
                    raise ExplainHunkError("diff_invalid", "empty kind object in hunks")
                for eid, hunk in entries.items():
                    if not isinstance(eid, str) or not eid or _has_control_chars(eid):
                        raise ExplainHunkError("diff_invalid", "invalid entry_id in hunks")
                    if not isinstance(hunk, dict) or not hunk or not set(hunk.keys()).issubset({"old", "new"}):
                        raise ExplainHunkError("diff_invalid", "invalid hunk object in hunks")
                    for side in hunk.values():
                        if not isinstance(side, dict):
                            raise ExplainHunkError("diff_invalid", "hunk old/new side must be an object")

    active_schemas = _resolve_schemas(schemas)
    try:
        if active_schemas.opaque_errors("goal-diff.schema.json", copied):
            raise ExplainHunkError("diff_invalid", "goal-diff failed goal-diff.schema.json validation")
    except SiteModelError:
        raise ExplainHunkError("schema_unavailable", "failed to validate against goal-diff.schema.json") from None

    try:
        canon = rfc8785.dumps(copied)
    except Exception:  # noqa: BLE001
        raise ExplainHunkError("diff_invalid", "goal-diff cannot be serialized as RFC 8785 JCS") from None

    actual_diff_sha = "sha256:" + hashlib.sha256(canon).hexdigest()

    exp_diff = _validate_sha256_digest_arg(expected_diff_sha256, label="expected_diff_sha256")
    exp_base = _validate_sha256_digest_arg(expected_baseline_sha256, label="expected_baseline_sha256")
    exp_prop = _validate_sha256_digest_arg(expected_proposed_sha256, label="expected_proposed_sha256")

    if exp_diff is not None and not hmac.compare_digest(actual_diff_sha, exp_diff):
        raise ExplainHunkError(
            "diff_digest_mismatch",
            f"goal_diff_sha256 mismatch (actual={actual_diff_sha}, expected={exp_diff})",
        )
    if exp_base is not None and not hmac.compare_digest(baseline_sha, exp_base):
        raise ExplainHunkError(
            "diff_digest_mismatch",
            f"baseline_goal_sha256 mismatch (actual={baseline_sha}, expected={exp_base})",
        )
    if exp_prop is not None and not hmac.compare_digest(proposed_sha, exp_prop):
        raise ExplainHunkError(
            "diff_digest_mismatch",
            f"proposed_goal_sha256 mismatch (actual={proposed_sha}, expected={exp_prop})",
        )

    hunk_refs = list_diff_hunks(copied)
    return LoadedGoalDiff(
        diff=copied,
        canonical_bytes=canon,
        goal_diff_sha256=actual_diff_sha,
        baseline_goal_sha256=baseline_sha,
        proposed_goal_sha256=proposed_sha,
        host=host,
        schema_version=sv,
        raw_bytes_canonical=(raw_bytes == canon) if raw_bytes is not None else True,
        hunks=hunk_refs,
    )


def parse_goal_diff_bytes(
    raw_bytes: bytes,
    *,
    expected_diff_sha256: str | None = None,
    expected_baseline_sha256: str | None = None,
    expected_proposed_sha256: str | None = None,
    schemas: Schemas | None = None,
) -> LoadedGoalDiff:
    """Strictly parse and validate raw `goal-diff.json` bytes."""
    if len(raw_bytes) > MAX_DIFF_BYTES:
        raise ExplainHunkError("size_limit_exceeded", f"goal-diff exceeds {MAX_DIFF_BYTES} bytes")
    parsed = _strict_parse_json_bytes(raw_bytes, rel_label="goal-diff.json", invalid_code="diff_invalid")
    return validate_goal_diff_object(
        parsed,
        expected_diff_sha256=expected_diff_sha256,
        expected_baseline_sha256=expected_baseline_sha256,
        expected_proposed_sha256=expected_proposed_sha256,
        schemas=schemas,
        raw_bytes=raw_bytes,
    )


def load_goal_diff(
    diff_path: Path | str,
    *,
    expected_diff_sha256: str | None = None,
    expected_baseline_sha256: str | None = None,
    expected_proposed_sha256: str | None = None,
    schemas: Schemas | None = None,
    nofollow_diff: bool = True,
) -> LoadedGoalDiff:
    """Read, strictly parse, and digest-bind a `goal-diff.json` file (read-only, no symlink leaf)."""
    raw_str = str(diff_path)
    if not raw_str.strip() or _has_control_chars(raw_str):
        raise ExplainHunkError("diff_invalid", "invalid diff file path")
    p = Path(diff_path)
    leaf_name = p.name
    if not leaf_name or leaf_name in (".", ".."):
        raise ExplainHunkError("diff_invalid", "invalid diff file name")
    parent = p.parent if str(p.parent) else Path(".")
    try:
        dir_fd, _ = open_trusted_dir_fd(parent, label="goal-diff directory", nofollow=False)
    except LockfileError:
        raise ExplainHunkError("diff_not_found", "goal-diff parent directory unavailable") from None
    try:
        try:
            st_leaf = os.lstat(leaf_name, dir_fd=dir_fd)
        except FileNotFoundError:
            raise ExplainHunkError("diff_not_found", "goal-diff file not found") from None
        except OSError:
            raise ExplainHunkError("diff_not_found", "cannot inspect goal-diff file") from None
        if nofollow_diff and stat.S_ISLNK(st_leaf.st_mode):
            raise ExplainHunkError("symlink_refused", "goal-diff file must not be a symlink")
        raw = _read_file_confined(
            dir_fd,
            leaf_name,
            rel_label="goal-diff.json",
            max_bytes=MAX_DIFF_BYTES,
        )
    finally:
        os.close(dir_fd)

    return parse_goal_diff_bytes(
        raw,
        expected_diff_sha256=expected_diff_sha256,
        expected_baseline_sha256=expected_baseline_sha256,
        expected_proposed_sha256=expected_proposed_sha256,
        schemas=schemas,
    )


# ---------------------------------------------------------------------------
# Provenance data model & Site Model indexer
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class LockPinInfo:
    """Pinned input provenance metadata extracted from `site.lock`."""

    input_name: str
    namespace: str | None
    url: str
    ref: str
    rev: str
    tree: str
    lockfile_relpath: str
    site_lock_sha256: str
    override_tainted: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "input_name": self.input_name,
            "namespace": self.namespace,
            "url": self.url,
            "ref": self.ref,
            "rev": self.rev,
            "tree": self.tree,
            "lockfile_relpath": self.lockfile_relpath,
            "site_lock_sha256": self.site_lock_sha256,
            "override_tainted": self.override_tainted,
        }


@dataclass(frozen=True)
class HostRecord:
    host_name: str
    host_key: str | None
    platform: str | None
    supervisor: str | None
    device_trust_relpath: str | None
    users: Mapping[str, HostUser]
    roles: tuple[str, ...]
    source_file: str
    source_line: int | None


@dataclass(frozen=True)
class RoleRecord:
    role_name: str
    main: str | None
    backups: tuple[str, ...]
    peers: tuple[str, ...]
    source_file: str
    source_line: int | None


@dataclass(frozen=True)
class DomainRecord:
    domain_name: str
    scope: str  # "supervision" | "user-scope" | "device-trust"
    coverage: str
    layer: str
    source_file: str
    source_line: int | None
    lock_pin: LockPinInfo | None = None


@dataclass(frozen=True)
class BundleRecord:
    bundle_name: str
    raw_bundle_name: str
    domain: str
    scope: str  # "supervision" | "user-scope"
    layer: str
    source_file: str
    source_line: int | None
    lock_pin: LockPinInfo | None = None


@dataclass(frozen=True)
class ServiceRecord:
    service_name: str
    raw_service_name: str
    entry_ids: tuple[str, ...]
    domain: str
    bundle: str
    hosts: tuple[str, ...]
    role: str | None
    platform: str | None
    managed_by: str | None
    env_keys: tuple[str, ...]
    layer: str
    source_file: str
    source_line: int | None
    lock_pin: LockPinInfo | None = None
    rendered_by_supervisor: Mapping[str, Mapping[str, str]] = field(default_factory=dict)


@dataclass(frozen=True)
class InterlockRecord:
    interlock_id: str
    raw_interlock_id: str
    bundle: str | None
    defines_class: str | None
    layer: str
    source_file: str
    source_line: int | None
    lock_pin: LockPinInfo | None = None
    rendered_entry_sha256: str | None = None


@dataclass(frozen=True)
class UnitWriterRecord:
    writer_key: str
    writer: str
    repo: str | None
    layer: str
    source_file: str
    source_line: int | None


@dataclass(frozen=True)
class UserScopeTreeRecord:
    tree_name: str
    raw_tree_name: str
    domain: str
    source_dir_relpath: str
    hosts: tuple[str, ...]
    role: str | None
    layer: str
    source_file: str
    source_line: int | None
    lock_pin: LockPinInfo | None = None
    rendered_entry_sha256: str | None = None
    platforms: tuple[str, ...] = ()


@dataclass(frozen=True)
class UserScopeFileRecord:
    domain: str
    bundle: str | None
    state: str
    literal_path: str | None
    user_slot: str | None
    home_path: str | None
    source_relpath: str | None
    conflict_policy: str | None
    hosts: tuple[str, ...]
    role: str | None
    layer: str
    source_file: str
    source_line: int | None
    lock_pin: LockPinInfo | None = None
    owner: str | None = None
    group: str | None = None
    mode: str | None = None
    blob_sha256: str | None = None
    blob_size_bytes: int | None = None
    platforms: tuple[str, ...] = ()


@dataclass(frozen=True)
class UserScopeSymlinkRecord:
    domain: str
    bundle: str | None
    state: str
    literal_path: str | None
    user_slot: str | None
    home_path: str | None
    target_tree: str | None
    target_relpath: str | None
    has_dev_path: bool
    conflict_policy: str | None
    hosts: tuple[str, ...]
    role: str | None
    layer: str
    source_file: str
    source_line: int | None
    lock_pin: LockPinInfo | None = None
    owner: str | None = None
    group: str | None = None
    rendered_target_sha256: str | None = None
    platforms: tuple[str, ...] = ()


@dataclass(frozen=True)
class UserScopeLinkWriterRecord:
    domain: str
    literal_path: str | None
    user_slot: str | None
    home_path: str | None
    writer: str
    hosts: tuple[str, ...]
    role: str | None
    layer: str
    source_file: str
    source_line: int | None
    lock_pin: LockPinInfo | None = None
    platforms: tuple[str, ...] = ()


@dataclass(frozen=True)
class DeviceTrustRecord:
    source_file: str
    coverage: str | None
    entries: Mapping[str, frozenset[str]]
    entry_digests: Mapping[str, Mapping[str, str]] = field(default_factory=dict)


@dataclass(frozen=True)
class ProvenanceIndex:
    """Compile-side provenance index built strictly from confined Site Model files."""

    hosts_by_name: Mapping[str, HostRecord]
    hosts_by_key: Mapping[str, HostRecord]
    roles: Mapping[str, RoleRecord]
    supervision_domains: Mapping[str, DomainRecord]
    user_scope_domains: Mapping[str, DomainRecord]
    bundles: Mapping[tuple[str, str], BundleRecord]  # (scope, bundle_name)
    services: tuple[ServiceRecord, ...]
    interlocks: tuple[InterlockRecord, ...]
    unit_writers: tuple[UnitWriterRecord, ...]
    user_trees: tuple[UserScopeTreeRecord, ...]
    user_files: tuple[UserScopeFileRecord, ...]
    user_symlinks: tuple[UserScopeSymlinkRecord, ...]
    user_link_writers: tuple[UserScopeLinkWriterRecord, ...]
    device_trusts: Mapping[str, DeviceTrustRecord]  # relpath -> DeviceTrustRecord
    default_device_trust_relpath: str | None
    site_lock_sha256: str | None
    lock_pins_by_namespace: Mapping[str, LockPinInfo]
    lock_pins_by_name: Mapping[str, LockPinInfo]


def _canonical_obj_sha256(obj: Mapping[str, Any] | None) -> str | None:
    """Compute canonical RFC 8785 SHA-256 digest (`sha256:<64hex>`) of a mapping, or None."""
    if not isinstance(obj, Mapping):
        return None
    try:
        canon = rfc8785.dumps(dict(obj))
    except (TypeError, ValueError):
        return None
    return "sha256:" + hashlib.sha256(canon).hexdigest()


def _digest_matches_entry(rendered_sha256: str | None, target: Mapping[str, Any] | None) -> bool:
    """Constant-time check that a rendered entry digest matches a goal-diff hunk side."""
    if rendered_sha256 is None:
        return False
    target_sha = _canonical_obj_sha256(target)
    if target_sha is None:
        return False
    return hmac.compare_digest(rendered_sha256, target_sha)


def _canonical_entry_matches(
    rendered: Mapping[str, Any] | None, target: Mapping[str, Any] | None
) -> bool:
    """Constant-time check that a rendered entry mapping matches a goal-diff hunk side."""
    return _digest_matches_entry(_canonical_obj_sha256(rendered), target)


@functools.lru_cache(maxsize=8)
def _get_supervisor_plugin(name: str) -> Any:
    return load_plugin("supervisor", name)


def _render_service_digests(
    rec: Mapping[str, Any], *, bundle: str, relpath: str
) -> dict[str, dict[str, str]]:
    """Render a cfengine service via the real in-tree supervisor plugin; store digests only (L6)."""
    if rec.get("managed_by") != "cfengine" or not bundle:
        return {}
    out: dict[str, dict[str, str]] = {}
    if isinstance(rec.get("launchd"), Mapping):
        try:
            sup_plugin = _get_supervisor_plugin("launchd")
        except PluginError:
            return {}
        eid, entry, errs = sup_plugin.render_service_entry(
            dict(rec),
            bundle=bundle,
            where=relpath,
            schema_version=GOAL_FILE_SCHEMA_VERSION,
        )
        if not errs and isinstance(eid, str) and eid and isinstance(entry, Mapping):
            digest = _canonical_obj_sha256(entry)
            if digest is not None:
                out["launchd"] = {eid: digest}
    return out


def _render_interlock_digest(
    il: Mapping[str, Any], *, bundle: str | None, defines_class: str | None
) -> str | None:
    """Render an interlock per `compile.py` and return only its canonical SHA-256 digest (L6)."""
    if not isinstance(bundle, str) or not bundle or not isinstance(defines_class, str) or not defines_class:
        return None
    pre = il.get("pre_action")
    if not isinstance(pre, Mapping):
        return None
    cmd = pre.get("command")
    if not isinstance(cmd, list) or not cmd or not all(isinstance(c, str) for c in cmd):
        return None
    expect_exit = pre.get("expect_exit", INTERLOCK_EXPECT_EXIT_DEFAULT)
    timeout_seconds = pre.get("timeout_seconds", INTERLOCK_TIMEOUT_DEFAULT)
    if isinstance(expect_exit, bool) or not isinstance(expect_exit, int):
        return None
    if isinstance(timeout_seconds, bool) or not isinstance(timeout_seconds, int):
        return None
    rendered: dict[str, Any] = {
        "state": "present",
        "bundle": bundle,
        "pre_action": {
            "command": list(cmd),
            "expect_exit": expect_exit,
            "timeout_seconds": timeout_seconds,
        },
        "defines_class": defines_class,
        "blocks": "enclosing-bundle",
        "report": True,
    }
    return _canonical_obj_sha256(rendered)


def _hash_user_scope_blob(
    source: UserScopeSource | None, relpath: str, *, label: str
) -> tuple[str | None, int | None]:
    """Stream-hash a confined `file.source` blob into `(sha256:<hex>, size_bytes)` without storing bytes."""
    if source is None:
        return None, None
    full_rel = f"{source.base_rel_prefix}/{relpath}" if source.base_rel_prefix else relpath
    parts = _validate_confined_relpath(full_rel, label=label)
    posix_rel = "/".join(parts)

    if source.memory_files is not None:
        entry = source.memory_files.get(posix_rel)
        if entry is None:
            return None, None
        _, raw = entry
        if len(raw) > MAX_FILE_BLOB_BYTES:
            return None, None
        return "sha256:" + hashlib.sha256(raw).hexdigest(), len(raw)

    if source.root_fd is None:
        return None, None

    cur_fd = os.dup(source.root_fd)
    try:
        for idx, comp in enumerate(parts[:-1]):
            step_label = "/".join(parts[: idx + 1])
            try:
                st = os.lstat(comp, dir_fd=cur_fd)
            except OSError:
                return None, None
            if stat.S_ISLNK(st.st_mode):
                raise ExplainHunkError("symlink_refused", f"symlink refused at {step_label}")
            if not stat.S_ISDIR(st.st_mode):
                return None, None
            nxt_fd = _open_dir_confined(cur_fd, comp, rel_label=step_label)
            os.close(cur_fd)
            cur_fd = nxt_fd

        leaf = parts[-1]
        try:
            st_leaf = os.lstat(leaf, dir_fd=cur_fd)
        except OSError:
            return None, None
        if stat.S_ISLNK(st_leaf.st_mode):
            raise ExplainHunkError("symlink_refused", f"symlink refused at {posix_rel}")
        if not stat.S_ISREG(st_leaf.st_mode):
            return None, None

        flags = (
            os.O_RDONLY
            | getattr(os, "O_NOFOLLOW", 0)
            | getattr(os, "O_NONBLOCK", 0)
            | getattr(os, "O_CLOEXEC", 0)
        )
        try:
            fd = os.open(leaf, flags, dir_fd=cur_fd)
        except OSError:
            raise ExplainHunkError("symlink_refused", f"cannot safely open file {posix_rel}") from None
        try:
            fst = os.fstat(fd)
            if not stat.S_ISREG(fst.st_mode):
                return None, None
            hasher = hashlib.sha256()
            total = 0
            while True:
                chunk = os.read(fd, 65536)
                if not chunk:
                    break
                total += len(chunk)
                if total > MAX_FILE_BLOB_BYTES:
                    return None, None
                hasher.update(chunk)
            return "sha256:" + hasher.hexdigest(), total
        except OSError:
            return None, None
        finally:
            os.close(fd)
    finally:
        try:
            os.close(cur_fd)
        except OSError:
            pass


def _render_artifact_tree_digest(
    source: UserScopeSource | None, src_dir_relpath: str, *, label: str
) -> str | None:
    """Compute canonical SHA-256 digest of a rendered `artifact-tree` entry without retaining archive bytes."""
    if source is None:
        return None
    try:
        built = build_deterministic_artifact_tree_tar(source, src_dir_relpath, label=label)
    except UserScopeError:
        return None
    rendered = {
        "state": "present",
        "sha256": built.sha256_prefixed,
        "file_count": built.file_count,
        "total_bytes": built.total_bytes,
    }
    return _canonical_obj_sha256(rendered)


def _verify_dir_fd_git_tree(root_fd: int, expected_tree: str, *, rel_label: str) -> None:
    """Verify a confined directory descriptor matches a Git tree hash (SHA-1 or SHA-256)."""
    if not isinstance(expected_tree, str) or not GIT_HASH_RE.match(expected_tree):
        raise ExplainHunkError("lockfile_invalid", f"invalid expected Git tree hash for {rel_label}")
    hash_fn = hashlib.sha1 if len(expected_tree) == 40 else hashlib.sha256
    max_entries = 4096
    max_depth = 32
    max_file_bytes = 4 * 1024 * 1024
    max_total_bytes = 32 * 1024 * 1024
    entry_count = 0
    total_bytes = 0

    def _walk(cur_fd: int, cur_rel: str, depth: int) -> bytes:
        nonlocal entry_count, total_bytes
        if depth > max_depth:
            raise ExplainHunkError("input_cache_invalid", f"{rel_label}: exceeds maximum tree depth")
        names = _list_dir_entries_fd(cur_fd, rel_label=cur_rel)
        if not names:
            raise ExplainHunkError("input_cache_invalid", f"{rel_label}: empty directory is not a valid Git tree")
        entry_count += len(names)
        if entry_count > max_entries:
            raise ExplainHunkError("input_cache_invalid", f"{rel_label}: exceeds maximum tree entry count")
        seen_folded: set[str] = set()
        entries: list[tuple[bytes, bytes, bytes]] = []
        for name in names:
            if name.casefold() == ".git":
                raise ExplainHunkError("input_cache_invalid", f"{rel_label}: forbidden .git entry")
            folded = name.casefold()
            if folded in seen_folded:
                raise ExplainHunkError("input_cache_invalid", f"{rel_label}: case-colliding entries refused")
            seen_folded.add(folded)
            child_rel = f"{cur_rel}/{name}"
            try:
                st = os.lstat(name, dir_fd=cur_fd)
            except OSError:
                raise ExplainHunkError("input_cache_invalid", f"cannot inspect {child_rel}") from None
            if stat.S_ISLNK(st.st_mode):
                raise ExplainHunkError("symlink_refused", f"symlink refused at {child_rel}")
            name_bytes = os.fsencode(name)
            if stat.S_ISDIR(st.st_mode):
                child_fd = _open_dir_confined(cur_fd, name, rel_label=child_rel)
                try:
                    child_digest = _walk(child_fd, child_rel, depth + 1)
                finally:
                    os.close(child_fd)
                entries.append((b"40000", name_bytes, child_digest))
            elif stat.S_ISREG(st.st_mode):
                flags = (
                    os.O_RDONLY
                    | getattr(os, "O_NOFOLLOW", 0)
                    | getattr(os, "O_NONBLOCK", 0)
                    | getattr(os, "O_CLOEXEC", 0)
                )
                try:
                    fd = os.open(name, flags, dir_fd=cur_fd)
                except OSError:
                    raise ExplainHunkError("symlink_refused", f"cannot safely open {child_rel}") from None
                try:
                    fst = os.fstat(fd)
                    if not stat.S_ISREG(fst.st_mode):
                        raise ExplainHunkError("input_cache_invalid", f"non-regular file refused at {child_rel}")
                    mode_bytes = b"100755" if (fst.st_mode & stat.S_IXUSR) else b"100644"
                    chunks: list[bytes] = []
                    fsize = 0
                    while True:
                        chunk = os.read(fd, 65536)
                        if not chunk:
                            break
                        fsize += len(chunk)
                        total_bytes += len(chunk)
                        if fsize > max_file_bytes or total_bytes > max_total_bytes:
                            raise ExplainHunkError("size_limit_exceeded", f"{rel_label}: exceeds tree byte limit")
                        chunks.append(chunk)
                    raw = b"".join(chunks)
                finally:
                    os.close(fd)
                bh = hash_fn()
                bh.update(f"blob {len(raw)}\0".encode("ascii"))
                bh.update(raw)
                entries.append((mode_bytes, name_bytes, bh.digest()))
            else:
                raise ExplainHunkError("input_cache_invalid", f"non-regular entry refused at {child_rel}")
        ordered = sorted(entries, key=lambda item: item[1] + b"/" if item[0] == b"40000" else item[1])
        body = b"".join(mode + b" " + name + b"\x00" + digest for mode, name, digest in ordered)
        th = hash_fn()
        th.update(f"tree {len(body)}\0".encode("ascii"))
        th.update(body)
        return th.digest()

    actual_hex = _walk(root_fd, rel_label, 0).hex()
    if not hmac.compare_digest(actual_hex, expected_tree):
        raise ExplainHunkError(
            "input_cache_invalid",
            f"cannot verify {rel_label} directory against site.lock tree digest",
        )


def _coverage_from_domain_cfg(cfg: Any) -> str:
    if isinstance(cfg, Mapping):
        if cfg.get("comprehensive", True):
            return "comprehensive"
        opt = cfg.get("opt_out_reason")
        if isinstance(opt, str) and opt:
            return opt
    return "comprehensive"


def _str_list(raw: Any) -> tuple[str, ...]:
    if not isinstance(raw, list):
        return ()
    return tuple(item for item in raw if isinstance(item, str) and item)


def _extract_host_records(
    doc: _ParsedSiteDoc,
    *,
    hosts_by_name: dict[str, HostRecord],
    hosts_by_key: dict[str, HostRecord],
) -> None:
    data = doc.data
    if not isinstance(data, Mapping):
        raise ExplainHunkError("site_file_invalid", f"{doc.relpath} must be a mapping")

    raw_list: list[Any]
    if "hosts" in data and isinstance(data["hosts"], list):
        raw_list = data["hosts"]
    else:
        raw_list = [data]

    for item in raw_list:
        if not isinstance(item, Mapping):
            raise ExplainHunkError("site_file_invalid", f"host entry in {doc.relpath} must be a mapping")
        hname = item.get("host") or item.get("name") or item.get("host_id")
        if not isinstance(hname, str) or not hname:
            if doc.relpath.startswith("hosts/"):
                hname = Path(doc.relpath).stem
            else:
                raise ExplainHunkError("site_file_invalid", f"host entry missing host name in {doc.relpath}")
        hkey_raw = item.get("host_key") or item.get("key")
        hkey = hkey_raw if isinstance(hkey_raw, str) and _HOST_KEY_RE.match(hkey_raw) else None
        platform = item.get("platform") if isinstance(item.get("platform"), str) else None
        supervisor = item.get("supervisor") if isinstance(item.get("supervisor"), str) else None
        dt_raw = item.get("device_trust")
        dt_rel: str | None = None
        if dt_raw is not None:
            dt_rel = "/".join(_validate_confined_relpath(dt_raw, label=f"{doc.relpath}:device_trust"))
        try:
            users = parse_host_users_mapping(item.get("users"), label=doc.relpath)
        except UserScopeError:
            raise ExplainHunkError("site_file_invalid", f"invalid users mapping in {doc.relpath}") from None
        roles = _str_list(item.get("roles"))
        line = doc.line_of(item)
        rec = HostRecord(
            host_name=hname,
            host_key=hkey,
            platform=platform,
            supervisor=supervisor,
            device_trust_relpath=dt_rel,
            users=users,
            roles=roles,
            source_file=doc.relpath,
            source_line=line,
        )
        hosts_by_name[hname] = rec
        if hkey is not None:
            hosts_by_key[hkey] = rec


def _extract_role_records(doc: _ParsedSiteDoc, *, roles: dict[str, RoleRecord]) -> None:
    data = doc.data
    if not isinstance(data, Mapping):
        raise ExplainHunkError("site_file_invalid", f"{doc.relpath} must be a mapping")
    raw_roles = data.get("roles")
    if isinstance(raw_roles, Mapping):
        for rname, rcfg in raw_roles.items():
            if not isinstance(rname, str) or not isinstance(rcfg, Mapping):
                continue
            main = rcfg.get("main") if isinstance(rcfg.get("main"), str) else None
            line = doc.key_line_of(raw_roles, rname) or doc.line_of(rcfg)
            roles[rname] = RoleRecord(
                role_name=rname,
                main=main,
                backups=_str_list(rcfg.get("backups")),
                peers=_str_list(rcfg.get("peers")),
                source_file=doc.relpath,
                source_line=line,
            )
    elif doc.relpath.startswith("roles/"):
        rname = data.get("name") if isinstance(data.get("name"), str) else Path(doc.relpath).stem
        main = data.get("main") if isinstance(data.get("main"), str) else None
        roles[rname] = RoleRecord(
            role_name=rname,
            main=main,
            backups=_str_list(data.get("backups")),
            peers=_str_list(data.get("peers")),
            source_file=doc.relpath,
            source_line=doc.line_of(data),
        )


def _extract_services_doc(
    doc: _ParsedSiteDoc,
    *,
    layer: str,
    namespace: str | None,
    lock_pin: LockPinInfo | None,
    supervision_domains: dict[str, DomainRecord],
    bundles: dict[tuple[str, str], BundleRecord],
    services: list[ServiceRecord],
    interlocks: list[InterlockRecord],
) -> None:
    data = doc.data
    if not isinstance(data, Mapping):
        raise ExplainHunkError("site_file_invalid", f"{doc.relpath} must be a mapping")

    # Domains (private owns coverage; foreign domains do not overwrite private coverage).
    raw_domains = data.get("domains")
    if isinstance(raw_domains, Mapping):
        for dname, dcfg in raw_domains.items():
            if not isinstance(dname, str) or not isinstance(dcfg, Mapping):
                continue
            if namespace is not None and dname in supervision_domains:
                continue
            supervision_domains[dname] = DomainRecord(
                domain_name=dname,
                scope="supervision",
                coverage=_coverage_from_domain_cfg(dcfg),
                layer=layer,
                source_file=doc.relpath,
                source_line=doc.key_line_of(raw_domains, dname) or doc.line_of(dcfg),
                lock_pin=lock_pin,
            )

    bundle_map: dict[str, str] = {}
    ns_class_prefix = namespace.replace("-", "_") if namespace is not None else None
    raw_bundles = data.get("bundles")
    if isinstance(raw_bundles, Mapping):
        for raw_bname, bcfg in raw_bundles.items():
            if not isinstance(raw_bname, str) or not isinstance(bcfg, Mapping):
                continue
            eff_bname = f"{namespace}--{raw_bname}" if namespace is not None else raw_bname
            if len(eff_bname) > MAX_IDENTIFIER_LENGTH:
                continue
            bdom = bcfg.get("domain") if isinstance(bcfg.get("domain"), str) else ""
            bundle_map[raw_bname] = eff_bname
            bundles[("supervision", eff_bname)] = BundleRecord(
                bundle_name=eff_bname,
                raw_bundle_name=raw_bname,
                domain=bdom,
                scope="supervision",
                layer=layer,
                source_file=doc.relpath,
                source_line=doc.key_line_of(raw_bundles, raw_bname) or doc.line_of(bcfg),
                lock_pin=lock_pin,
            )
            raw_interlocks = bcfg.get("interlocks")
            if isinstance(raw_interlocks, list):
                for il in raw_interlocks:
                    if not isinstance(il, Mapping):
                        continue
                    raw_iid = il.get("id")
                    if not isinstance(raw_iid, str) or not raw_iid:
                        continue
                    eff_iid = f"{namespace}--{raw_iid}" if namespace is not None else raw_iid
                    raw_dc = il.get("defines_class") if isinstance(il.get("defines_class"), str) else None
                    eff_dc = (
                        f"{ns_class_prefix}__{raw_dc}"
                        if (ns_class_prefix is not None and raw_dc is not None)
                        else raw_dc
                    )
                    interlocks.append(
                        InterlockRecord(
                            interlock_id=eff_iid,
                            raw_interlock_id=raw_iid,
                            bundle=eff_bname,
                            defines_class=eff_dc,
                            layer=layer,
                            source_file=doc.relpath,
                            source_line=doc.line_of(il),
                            lock_pin=lock_pin,
                            rendered_entry_sha256=_render_interlock_digest(
                                il, bundle=eff_bname, defines_class=eff_dc
                            ),
                        )
                    )

    raw_services = data.get("services")
    svc_items: list[Any]
    if isinstance(raw_services, list):
        svc_items = raw_services
    elif "name" in data and ("launchd" in data or "systemd" in data or "command" in data):
        svc_items = [data]
    else:
        svc_items = []

    for rec in svc_items:
        if not isinstance(rec, Mapping):
            continue
        raw_name = rec.get("name")
        if not isinstance(raw_name, str) or not raw_name:
            continue
        eff_name = f"{namespace}.{raw_name}" if namespace is not None else raw_name
        raw_bundle = rec.get("bundle") if isinstance(rec.get("bundle"), str) else ""
        eff_bundle = bundle_map.get(raw_bundle, f"{namespace}--{raw_bundle}" if (namespace and raw_bundle) else raw_bundle)
        dom = rec.get("domain") if isinstance(rec.get("domain"), str) else ""

        entry_ids: list[str] = []
        launchd_cfg = rec.get("launchd")
        if isinstance(launchd_cfg, Mapping) and isinstance(launchd_cfg.get("label"), str) and launchd_cfg["label"]:
            entry_ids.append(launchd_cfg["label"])
        systemd_cfg = rec.get("systemd")
        if isinstance(systemd_cfg, Mapping) and isinstance(systemd_cfg.get("unit"), str) and systemd_cfg["unit"]:
            entry_ids.append(systemd_cfg["unit"])
        if eff_name not in entry_ids:
            entry_ids.append(eff_name)

        raw_env = rec.get("env")
        # L6 invariant: record sorted env KEY names ONLY, never env values!
        env_keys = tuple(sorted(k for k in raw_env.keys() if isinstance(k, str))) if isinstance(raw_env, Mapping) else ()

        services.append(
            ServiceRecord(
                service_name=eff_name,
                raw_service_name=raw_name,
                entry_ids=tuple(entry_ids),
                domain=dom,
                bundle=eff_bundle,
                hosts=_str_list(rec.get("hosts")),
                role=rec.get("role") if isinstance(rec.get("role"), str) and rec.get("role") else None,
                platform=rec.get("platform") if isinstance(rec.get("platform"), str) else None,
                managed_by=rec.get("managed_by") if isinstance(rec.get("managed_by"), str) else None,
                env_keys=env_keys,
                layer=layer,
                source_file=doc.relpath,
                source_line=doc.line_of(rec),
                lock_pin=lock_pin,
                rendered_by_supervisor=_render_service_digests(
                    rec, bundle=eff_bundle, relpath=doc.relpath
                ),
            )
        )


def _extract_interlocks_doc(
    doc: _ParsedSiteDoc,
    *,
    layer: str,
    namespace: str | None,
    lock_pin: LockPinInfo | None,
    interlocks: list[InterlockRecord],
) -> None:
    data = doc.data
    if not isinstance(data, Mapping):
        raise ExplainHunkError("site_file_invalid", f"{doc.relpath} must be a mapping")
    raw_list: list[Any]
    if isinstance(data.get("interlocks"), list):
        raw_list = data["interlocks"]
    elif "id" in data:
        raw_list = [data]
    else:
        raw_list = []

    ns_class_prefix = namespace.replace("-", "_") if namespace is not None else None
    for il in raw_list:
        if not isinstance(il, Mapping):
            continue
        raw_iid = il.get("id")
        if not isinstance(raw_iid, str) or not raw_iid:
            continue
        eff_iid = f"{namespace}--{raw_iid}" if namespace is not None else raw_iid
        raw_bundle = il.get("bundle") if isinstance(il.get("bundle"), str) and il.get("bundle") else None
        eff_bundle = f"{namespace}--{raw_bundle}" if (namespace is not None and raw_bundle is not None) else raw_bundle
        raw_dc = il.get("defines_class") if isinstance(il.get("defines_class"), str) else None
        eff_dc = (
            f"{ns_class_prefix}__{raw_dc}"
            if (ns_class_prefix is not None and raw_dc is not None)
            else raw_dc
        )
        interlocks.append(
            InterlockRecord(
                interlock_id=eff_iid,
                raw_interlock_id=raw_iid,
                bundle=eff_bundle,
                defines_class=eff_dc,
                layer=layer,
                source_file=doc.relpath,
                source_line=doc.line_of(il),
                lock_pin=lock_pin,
                rendered_entry_sha256=_render_interlock_digest(
                    il, bundle=eff_bundle, defines_class=eff_dc
                ),
            )
        )


def _extract_unit_writers_doc(
    doc: _ParsedSiteDoc,
    *,
    layer: str,
    unit_writers: list[UnitWriterRecord],
) -> None:
    data = doc.data
    if not isinstance(data, Mapping):
        raise ExplainHunkError("site_file_invalid", f"{doc.relpath} must be a mapping")
    for w in data.get("writers") or []:
        if not isinstance(w, Mapping):
            continue
        key = w.get("prefix") if isinstance(w.get("prefix"), str) else w.get("label")
        writer = w.get("writer")
        if not isinstance(key, str) or not key or not isinstance(writer, str) or not writer:
            continue
        repo = w.get("repo") if isinstance(w.get("repo"), str) and w.get("repo") else None
        unit_writers.append(
            UnitWriterRecord(
                writer_key=key,
                writer=writer,
                repo=repo,
                layer=layer,
                source_file=doc.relpath,
                source_line=doc.line_of(w),
            )
        )


def _refuse_symlink_if_present(root_fd: int, relpath: str, *, label: str) -> None:
    """Walk `relpath` under `root_fd` with `lstat` only (never opening/reading blob bytes); refuse symlinks."""
    parts = _validate_confined_relpath(relpath, label=label)
    cur_fd = os.dup(root_fd)
    try:
        for idx, comp in enumerate(parts):
            step_label = "/".join(parts[: idx + 1])
            try:
                st = os.lstat(comp, dir_fd=cur_fd)
            except FileNotFoundError:
                return
            except OSError:
                raise ExplainHunkError("site_file_invalid", f"cannot inspect {step_label}") from None
            if stat.S_ISLNK(st.st_mode):
                raise ExplainHunkError("symlink_refused", f"symlink refused at {step_label}")
            if idx < len(parts) - 1:
                if not stat.S_ISDIR(st.st_mode):
                    return
                nxt_fd = _open_dir_confined(cur_fd, comp, rel_label=step_label)
                os.close(cur_fd)
                cur_fd = nxt_fd
    finally:
        try:
            os.close(cur_fd)
        except OSError:
            pass


def _extract_user_scope_doc(
    doc: _ParsedSiteDoc,
    *,
    layer: str,
    namespace: str | None,
    lock_pin: LockPinInfo | None,
    user_scope_domains: dict[str, DomainRecord],
    bundles: dict[tuple[str, str], BundleRecord],
    user_trees: list[UserScopeTreeRecord],
    user_files: list[UserScopeFileRecord],
    user_symlinks: list[UserScopeSymlinkRecord],
    user_link_writers: list[UserScopeLinkWriterRecord],
    layer_fd: int | None = None,
    user_scope_source: UserScopeSource | None = None,
) -> None:
    data = doc.data
    if not isinstance(data, Mapping):
        raise ExplainHunkError("site_file_invalid", f"{doc.relpath} must be a mapping")

    eff_source = user_scope_source
    if eff_source is None and layer_fd is not None:
        eff_source = UserScopeSource(label=doc.relpath, root_fd=layer_fd, base_rel_prefix="")

    raw_domains = data.get("domains")
    if isinstance(raw_domains, Mapping):
        for dname, dcfg in raw_domains.items():
            if not isinstance(dname, str) or not isinstance(dcfg, Mapping):
                continue
            if namespace is not None and dname in user_scope_domains:
                continue
            user_scope_domains[dname] = DomainRecord(
                domain_name=dname,
                scope="user-scope",
                coverage=_coverage_from_domain_cfg(dcfg),
                layer=layer,
                source_file=doc.relpath,
                source_line=doc.key_line_of(raw_domains, dname) or doc.line_of(dcfg),
                lock_pin=lock_pin,
            )

    bundle_map: dict[str, str] = {}
    raw_bundles = data.get("bundles")
    if isinstance(raw_bundles, Mapping):
        for raw_bname, bcfg in raw_bundles.items():
            if not isinstance(raw_bname, str) or not isinstance(bcfg, Mapping):
                continue
            eff_bname = f"{namespace}--{raw_bname}" if namespace is not None else raw_bname
            bdom = bcfg.get("domain") if isinstance(bcfg.get("domain"), str) else ""
            bundle_map[raw_bname] = eff_bname
            bundles[("user-scope", eff_bname)] = BundleRecord(
                bundle_name=eff_bname,
                raw_bundle_name=raw_bname,
                domain=bdom,
                scope="user-scope",
                layer=layer,
                source_file=doc.relpath,
                source_line=doc.key_line_of(raw_bundles, raw_bname) or doc.line_of(bcfg),
                lock_pin=lock_pin,
            )

    tree_map: dict[tuple[str, str], str] = {}
    for trec in data.get("artifact_trees") or []:
        if not isinstance(trec, Mapping):
            continue
        raw_tname = trec.get("name")
        dom = trec.get("domain")
        src_dir = trec.get("source_dir")
        if not isinstance(raw_tname, str) or not isinstance(dom, str) or not isinstance(src_dir, str):
            continue
        # Validate source_dir has no path traversal or symlink escape; retain digest only (L6).
        src_dir_clean = "/".join(_validate_confined_relpath(src_dir, label=f"{doc.relpath}:source_dir"))
        if layer_fd is not None:
            _refuse_symlink_if_present(layer_fd, src_dir_clean, label=f"{doc.relpath}:source_dir")
        tree_digest = _render_artifact_tree_digest(
            eff_source, src_dir_clean, label=f"{doc.relpath}:artifact_tree"
        )
        eff_tname = f"{namespace}--{raw_tname}" if namespace is not None else raw_tname
        tree_map[(dom, raw_tname)] = eff_tname
        user_trees.append(
            UserScopeTreeRecord(
                tree_name=eff_tname,
                raw_tree_name=raw_tname,
                domain=dom,
                source_dir_relpath=src_dir_clean,
                hosts=_str_list(trec.get("hosts")),
                role=trec.get("role") if isinstance(trec.get("role"), str) and trec.get("role") else None,
                layer=layer,
                source_file=doc.relpath,
                source_line=doc.line_of(trec),
                lock_pin=lock_pin,
                rendered_entry_sha256=tree_digest,
                platforms=_str_list(trec.get("platforms")),
            )
        )

    for frec in data.get("files") or []:
        if not isinstance(frec, Mapping):
            continue
        dom = frec.get("domain")
        state = frec.get("state")
        if not isinstance(dom, str) or not isinstance(state, str):
            continue
        raw_src = frec.get("source")
        src_rel: str | None = None
        blob_sha256: str | None = None
        blob_size: int | None = None
        if raw_src is not None:
            # Validate source relpath & symlink confinement; stream-hash only, never retain blob bytes (`L6`).
            src_rel = "/".join(_validate_confined_relpath(raw_src, label=f"{doc.relpath}:source"))
            if layer_fd is not None:
                _refuse_symlink_if_present(layer_fd, src_rel, label=f"{doc.relpath}:source")
            if state == "present":
                blob_sha256, blob_size = _hash_user_scope_blob(
                    eff_source, src_rel, label=f"{doc.relpath}:source"
                )
        raw_bundle = frec.get("bundle") if isinstance(frec.get("bundle"), str) else None
        eff_bundle = bundle_map.get(raw_bundle, raw_bundle) if raw_bundle is not None else None
        user_files.append(
            UserScopeFileRecord(
                domain=dom,
                bundle=eff_bundle,
                state=state,
                literal_path=frec.get("path") if isinstance(frec.get("path"), str) else None,
                user_slot=frec.get("user") if isinstance(frec.get("user"), str) else None,
                home_path=frec.get("home_path") if isinstance(frec.get("home_path"), str) else None,
                source_relpath=src_rel,
                conflict_policy=frec.get("conflict_policy") if isinstance(frec.get("conflict_policy"), str) else None,
                hosts=_str_list(frec.get("hosts")),
                role=frec.get("role") if isinstance(frec.get("role"), str) and frec.get("role") else None,
                layer=layer,
                source_file=doc.relpath,
                source_line=doc.line_of(frec),
                lock_pin=lock_pin,
                owner=frec.get("owner") if isinstance(frec.get("owner"), str) else None,
                group=frec.get("group") if isinstance(frec.get("group"), str) else None,
                mode=frec.get("mode") if isinstance(frec.get("mode"), str) else None,
                blob_sha256=blob_sha256,
                blob_size_bytes=blob_size,
                platforms=_str_list(frec.get("platforms")),
            )
        )

    for srec in data.get("symlinks") or []:
        if not isinstance(srec, Mapping):
            continue
        dom = srec.get("domain")
        state = srec.get("state")
        if not isinstance(dom, str) or not isinstance(state, str):
            continue
        raw_bundle = srec.get("bundle") if isinstance(srec.get("bundle"), str) else None
        eff_bundle = bundle_map.get(raw_bundle, raw_bundle) if raw_bundle is not None else None
        tgt = srec.get("target")
        target_tree: str | None = None
        target_relpath: str | None = None
        has_dev_path = False
        rendered_target_sha256: str | None = None
        if isinstance(tgt, Mapping):
            if isinstance(tgt.get("tree"), str):
                raw_tid = tgt["tree"]
                target_tree = tree_map.get(
                    (dom, raw_tid), f"{namespace}--{raw_tid}" if namespace is not None else raw_tid
                )
                if isinstance(tgt.get("relpath"), str):
                    target_relpath = "/".join(
                        _validate_confined_relpath(tgt["relpath"], label=f"{doc.relpath}:target.relpath")
                    )
                    rendered_target_sha256 = _canonical_obj_sha256(
                        {"tree": target_tree, "relpath": target_relpath}
                    )
            elif isinstance(tgt.get("dev_path"), str):
                has_dev_path = True
                rendered_target_sha256 = _canonical_obj_sha256({"dev_path": tgt["dev_path"]})
        user_symlinks.append(
            UserScopeSymlinkRecord(
                domain=dom,
                bundle=eff_bundle,
                state=state,
                literal_path=srec.get("path") if isinstance(srec.get("path"), str) else None,
                user_slot=srec.get("user") if isinstance(srec.get("user"), str) else None,
                home_path=srec.get("home_path") if isinstance(srec.get("home_path"), str) else None,
                target_tree=target_tree,
                target_relpath=target_relpath,
                has_dev_path=has_dev_path,
                conflict_policy=srec.get("conflict_policy") if isinstance(srec.get("conflict_policy"), str) else None,
                hosts=_str_list(srec.get("hosts")),
                role=srec.get("role") if isinstance(srec.get("role"), str) and srec.get("role") else None,
                layer=layer,
                source_file=doc.relpath,
                source_line=doc.line_of(srec),
                lock_pin=lock_pin,
                owner=srec.get("owner") if isinstance(srec.get("owner"), str) else None,
                group=srec.get("group") if isinstance(srec.get("group"), str) else None,
                rendered_target_sha256=rendered_target_sha256,
                platforms=_str_list(srec.get("platforms")),
            )
        )

    for lwrec in data.get("link_writers") or []:
        if not isinstance(lwrec, Mapping):
            continue
        dom = lwrec.get("domain")
        writer = lwrec.get("writer")
        if not isinstance(dom, str) or not isinstance(writer, str):
            continue
        user_link_writers.append(
            UserScopeLinkWriterRecord(
                domain=dom,
                literal_path=lwrec.get("path") if isinstance(lwrec.get("path"), str) else None,
                user_slot=lwrec.get("user") if isinstance(lwrec.get("user"), str) else None,
                home_path=lwrec.get("home_path") if isinstance(lwrec.get("home_path"), str) else None,
                writer=writer,
                hosts=_str_list(lwrec.get("hosts")),
                role=lwrec.get("role") if isinstance(lwrec.get("role"), str) and lwrec.get("role") else None,
                layer=layer,
                source_file=doc.relpath,
                source_line=doc.line_of(lwrec),
                lock_pin=lock_pin,
                platforms=_str_list(lwrec.get("platforms")),
            )
        )


def _extract_device_trust_doc(doc: _ParsedSiteDoc) -> DeviceTrustRecord:
    data = doc.data
    if not isinstance(data, Mapping):
        raise ExplainHunkError("site_file_invalid", f"{doc.relpath} must be a mapping")
    coverage = data.get("coverage") if isinstance(data.get("coverage"), str) else None
    raw_entries = data.get("entries")
    entries: dict[str, frozenset[str]] = {}
    entry_digests: dict[str, dict[str, str]] = {}
    if isinstance(raw_entries, Mapping):
        for kind, bucket in raw_entries.items():
            if isinstance(kind, str) and isinstance(bucket, Mapping):
                entries[kind] = frozenset(k for k in bucket.keys() if isinstance(k, str))
                digests_for_kind: dict[str, str] = {}
                for k, v in bucket.items():
                    if isinstance(k, str) and isinstance(v, Mapping):
                        d = _canonical_obj_sha256(v)
                        if d is not None:
                            digests_for_kind[k] = d
                entry_digests[kind] = digests_for_kind
    return DeviceTrustRecord(
        source_file=doc.relpath,
        coverage=coverage,
        entries=entries,
        entry_digests=entry_digests,
    )


def _load_subdir_docs(
    parent_fd: int,
    subdir_name: str,
    *,
    rel_prefix: str,
) -> list[_ParsedSiteDoc]:
    """Safely load all `*.yml`/`*.yaml`/`*.json` regular files directly inside `<subdir_name>/`."""
    sub_rel = f"{rel_prefix}/{subdir_name}" if rel_prefix else subdir_name
    sub_fd = _open_dir_confined(parent_fd, subdir_name, rel_label=sub_rel)
    try:
        names = _list_dir_entries_fd(sub_fd, rel_label=sub_rel)
        docs: list[_ParsedSiteDoc] = []
        for fname in names:
            if not any(fname.lower().endswith(ext) for ext in _SITE_FILE_EXTENSIONS):
                continue
            file_rel = f"{sub_rel}/{fname}"
            raw = _read_file_confined(sub_fd, fname, rel_label=file_rel, max_bytes=MAX_SITE_FILE_BYTES)
            docs.append(_strict_parse_site_doc(raw, relpath=file_rel))
        return docs
    finally:
        os.close(sub_fd)


def _make_lock_pin(
    locked: LockedInput, *, site_lock_sha256: str, override_tainted: bool = False
) -> LockPinInfo:
    return LockPinInfo(
        input_name=locked.name,
        namespace=locked.namespace,
        url=locked.url,
        ref=locked.ref,
        rev=locked.rev,
        tree=locked.tree,
        lockfile_relpath=SITE_LOCK_FILENAME,
        site_lock_sha256=f"sha256:{site_lock_sha256}",
        override_tainted=override_tainted,
    )


def _validate_site_doc_schema(
    doc: _ParsedSiteDoc,
    schema_name: str,
    schemas: Schemas,
) -> None:
    try:
        errs = schemas.opaque_errors(schema_name, doc.data)
    except SiteModelError:
        raise ExplainHunkError("schema_unavailable", f"unable to validate {doc.relpath} against {schema_name}") from None
    if errs:
        raise ExplainHunkError("site_file_invalid", f"{doc.relpath} failed {schema_name} validation")


def _load_site_layer_dir_fd(
    layer_fd: int,
    *,
    layer: str,
    rel_prefix: str,
    allow_private_files: bool,
    namespace: str | None,
    lock_pin: LockPinInfo | None,
    schemas: Schemas,
    hosts_by_name: dict[str, HostRecord],
    hosts_by_key: dict[str, HostRecord],
    roles: dict[str, RoleRecord],
    supervision_domains: dict[str, DomainRecord],
    user_scope_domains: dict[str, DomainRecord],
    bundles: dict[tuple[str, str], BundleRecord],
    services: list[ServiceRecord],
    interlocks: list[InterlockRecord],
    unit_writers: list[UnitWriterRecord],
    user_trees: list[UserScopeTreeRecord],
    user_files: list[UserScopeFileRecord],
    user_symlinks: list[UserScopeSymlinkRecord],
    user_link_writers: list[UserScopeLinkWriterRecord],
    device_trusts: dict[str, DeviceTrustRecord],
) -> str | None:
    """Index ONLY the compiler-consumed files in one confined site/layer directory descriptor.

    Matches `tendcf compile` (`sitemodel.load_site_model`, `user_scope`, `cli.py`):
    - Private layers: `roles.yml`, `launchd-writers.yml`, `device-trust.json`,
      `services.yml`, and `user-scope.yml`.
    - Shared / foreign layers: `services.yml` and `user-scope.yml`.
    Unconsumed layouts (`services/`, `roles/`, `hosts/`, `interlocks/`, `fleet.yml`)
    are intentionally NOT indexed so provenance can never be fabricated from files
    that `tendcf compile` never reads.
    """
    names = _list_dir_entries_fd(layer_fd, rel_label=rel_prefix or ".")
    name_set = set(names)

    def _rel(child: str) -> str:
        return f"{rel_prefix}/{child}" if rel_prefix else child

    def _read_and_parse(fname: str) -> _ParsedSiteDoc:
        rel = _rel(fname)
        raw = _read_file_confined(layer_fd, fname, rel_label=rel, max_bytes=MAX_SITE_FILE_BYTES)
        return _strict_parse_site_doc(raw, relpath=rel)

    default_dt_rel: str | None = None

    if allow_private_files:
        if "roles.yml" in name_set:
            roles_doc = _read_and_parse("roles.yml")
            _validate_site_doc_schema(roles_doc, "roles.schema.json", schemas)
            _extract_role_records(roles_doc, roles=roles)

        if "launchd-writers.yml" in name_set:
            lw_doc = _read_and_parse("launchd-writers.yml")
            _validate_site_doc_schema(lw_doc, "launchd-writers.schema.json", schemas)
            _extract_unit_writers_doc(lw_doc, layer=layer, unit_writers=unit_writers)

        if "device-trust.json" in name_set:
            dt_doc = _read_and_parse("device-trust.json")
            device_trusts[dt_doc.relpath] = _extract_device_trust_doc(dt_doc)
            default_dt_rel = dt_doc.relpath

    if "services.yml" in name_set:
        svc_doc = _read_and_parse("services.yml")
        _validate_site_doc_schema(svc_doc, "services.schema.json", schemas)
        _extract_services_doc(
            svc_doc,
            layer=layer,
            namespace=namespace,
            lock_pin=lock_pin,
            supervision_domains=supervision_domains,
            bundles=bundles,
            services=services,
            interlocks=interlocks,
        )

    if "user-scope.yml" in name_set:
        us_doc = _read_and_parse("user-scope.yml")
        _validate_site_doc_schema(us_doc, "user-scope.schema.json", schemas)
        _extract_user_scope_doc(
            us_doc,
            layer=layer,
            namespace=namespace,
            lock_pin=lock_pin,
            user_scope_domains=user_scope_domains,
            bundles=bundles,
            user_trees=user_trees,
            user_files=user_files,
            user_symlinks=user_symlinks,
            user_link_writers=user_link_writers,
            layer_fd=layer_fd,
        )

    return default_dt_rel


def _load_optional_site_lock(
    site_dir: Path,
    site_fd: int,
    *,
    site_lock_path: Path | None,
    schemas: Schemas | None,
) -> SiteLock | None:
    try:
        if site_lock_path is not None:
            # Verify no symlink/duplicate/non-finite JSON before delegating to lockfile validator.
            lp = Path(site_lock_path)
            parent = lp.parent if str(lp.parent) else Path(".")
            pfd, _ = open_trusted_dir_fd(parent, label="site.lock parent", nofollow=False)
            try:
                raw = _read_file_confined(
                    pfd, lp.name, rel_label=SITE_LOCK_FILENAME, max_bytes=MAX_SITE_FILE_BYTES
                )
            finally:
                os.close(pfd)
            _strict_parse_json_bytes(raw, rel_label=SITE_LOCK_FILENAME, invalid_code="lockfile_invalid")
            return load_site_lock(
                lp,
                schemas=schemas,
                require_canonical=True,
                enforce_exact_name=False,
            )

        # Check site_fd for site.lock strictly before calling find_and_load_site_lock.
        entries = set(_list_dir_entries_fd(site_fd, rel_label="."))
        if SITE_LOCK_FILENAME in entries:
            raw = _read_file_confined(
                site_fd, SITE_LOCK_FILENAME, rel_label=SITE_LOCK_FILENAME, max_bytes=MAX_SITE_FILE_BYTES
            )
            _strict_parse_json_bytes(raw, rel_label=SITE_LOCK_FILENAME, invalid_code="lockfile_invalid")
        return find_and_load_site_lock(
            site_dir,
            schemas=schemas,
            site_root_fd=site_fd,
            require_canonical=True,
        )
    except ExplainHunkError:
        raise
    except LockfileError:
        raise ExplainHunkError("lockfile_invalid", "site.lock failed strict validation") from None


def build_provenance_index(
    site_dir: Path | str,
    *,
    site_shared_dir: Path | str | None = None,
    site_lock_path: Path | str | None = None,
    input_cache: Path | str | None = None,
    overrides: Iterable[OverrideInput] | Mapping[str, Path | str] | None = None,
    schemas: Schemas | None = None,
    nofollow_site_root: bool = False,
) -> ProvenanceIndex:
    """Build a read-only, confined compile-side provenance index from a Site Model tree."""
    site_path = Path(site_dir)
    if not str(site_path).strip() or _has_control_chars(str(site_path)):
        raise ExplainHunkError("site_invalid", "invalid site directory path")

    active_schemas = _resolve_schemas(schemas)
    try:
        override_tuple = normalize_overrides(overrides)
    except WorkspaceError:
        raise ExplainHunkError("site_invalid", "invalid override-input specification") from None

    try:
        site_fd, _ = open_trusted_dir_fd(site_path, label="site directory", nofollow=nofollow_site_root)
    except LockfileError:
        if nofollow_site_root:
            try:
                st_root = os.lstat(site_path)
            except OSError:
                st_root = None
            if st_root is not None and stat.S_ISLNK(st_root.st_mode):
                raise ExplainHunkError("symlink_refused", "site root directory must not be a symlink") from None
        raise ExplainHunkError("site_invalid", "cannot open site directory") from None

    hosts_by_name: dict[str, HostRecord] = {}
    hosts_by_key: dict[str, HostRecord] = {}
    roles: dict[str, RoleRecord] = {}
    supervision_domains: dict[str, DomainRecord] = {}
    user_scope_domains: dict[str, DomainRecord] = {}
    bundles: dict[tuple[str, str], BundleRecord] = {}
    services: list[ServiceRecord] = []
    interlocks: list[InterlockRecord] = []
    unit_writers: list[UnitWriterRecord] = []
    user_trees: list[UserScopeTreeRecord] = []
    user_files: list[UserScopeFileRecord] = []
    user_symlinks: list[UserScopeSymlinkRecord] = []
    user_link_writers: list[UserScopeLinkWriterRecord] = []
    device_trusts: dict[str, DeviceTrustRecord] = {}
    default_dt_rel: str | None = None

    try:
        site_lock = _load_optional_site_lock(
            site_path,
            site_fd,
            site_lock_path=Path(site_lock_path) if site_lock_path is not None else None,
            schemas=active_schemas,
        )

        # 1. Primary `site-private` layer (root, or `site/` subdir matching `workspace.py`).
        root_names = set(_list_dir_entries_fd(site_fd, rel_label="."))
        has_root_model = any(
            f in root_names
            for f in ("services.yml", "roles.yml", "launchd-writers.yml", "user-scope.yml", "device-trust.json")
        )
        if has_root_model or "site" not in root_names:
            default_dt_rel = _load_site_layer_dir_fd(
                site_fd,
                layer="site-private",
                rel_prefix="",
                allow_private_files=True,
                namespace=None,
                lock_pin=None,
                schemas=active_schemas,
                hosts_by_name=hosts_by_name,
                hosts_by_key=hosts_by_key,
                roles=roles,
                supervision_domains=supervision_domains,
                user_scope_domains=user_scope_domains,
                bundles=bundles,
                services=services,
                interlocks=interlocks,
                unit_writers=unit_writers,
                user_trees=user_trees,
                user_files=user_files,
                user_symlinks=user_symlinks,
                user_link_writers=user_link_writers,
                device_trusts=device_trusts,
            )
        else:
            sub_fd = _open_dir_confined(site_fd, "site", rel_label="site")
            try:
                default_dt_rel = _load_site_layer_dir_fd(
                    sub_fd,
                    layer="site-private",
                    rel_prefix="site",
                    allow_private_files=True,
                    namespace=None,
                    lock_pin=None,
                    schemas=active_schemas,
                    hosts_by_name=hosts_by_name,
                    hosts_by_key=hosts_by_key,
                    roles=roles,
                    supervision_domains=supervision_domains,
                    user_scope_domains=user_scope_domains,
                    bundles=bundles,
                    services=services,
                    interlocks=interlocks,
                    unit_writers=unit_writers,
                    user_trees=user_trees,
                    user_files=user_files,
                    user_symlinks=user_symlinks,
                    user_link_writers=user_link_writers,
                    device_trusts=device_trusts,
                )
            finally:
                os.close(sub_fd)

        # Build lockfile pin maps.
        lock_pins_by_ns: dict[str, LockPinInfo] = {}
        lock_pins_by_name: dict[str, LockPinInfo] = {}
        site_lock_sha256: str | None = None
        if site_lock is not None:
            site_lock_sha256 = f"sha256:{site_lock.sha256}"
            for in_name, locked in sorted(site_lock.inputs.items()):
                pin = _make_lock_pin(locked, site_lock_sha256=site_lock.sha256)
                lock_pins_by_name[in_name] = pin
                if locked.namespace is not None:
                    lock_pins_by_ns[locked.namespace] = pin

        # 2. Optional `site-shared` layer (in-site `site-shared/` dir and/or `--site-shared`).
        shared_locked = site_lock.inputs.get("site-shared") if site_lock is not None else None
        shared_pin = lock_pins_by_name.get("site-shared")
        if "site-shared" in root_names:
            shared_fd = _open_dir_confined(site_fd, "site-shared", rel_label="site-shared")
            try:
                if shared_locked is not None:
                    _verify_dir_fd_git_tree(shared_fd, shared_locked.tree, rel_label="site-shared")
                _load_site_layer_dir_fd(
                    shared_fd,
                    layer="site-shared",
                    rel_prefix="site-shared",
                    allow_private_files=False,
                    namespace=None,
                    lock_pin=shared_pin,
                    schemas=active_schemas,
                    hosts_by_name=hosts_by_name,
                    hosts_by_key=hosts_by_key,
                    roles=roles,
                    supervision_domains=supervision_domains,
                    user_scope_domains=user_scope_domains,
                    bundles=bundles,
                    services=services,
                    interlocks=interlocks,
                    unit_writers=unit_writers,
                    user_trees=user_trees,
                    user_files=user_files,
                    user_symlinks=user_symlinks,
                    user_link_writers=user_link_writers,
                    device_trusts=device_trusts,
                )
            finally:
                os.close(shared_fd)

        if site_shared_dir is not None:
            try:
                ext_shared_fd, _ = open_trusted_dir_fd(
                    Path(site_shared_dir), label="site-shared directory", nofollow=False
                )
            except LockfileError:
                raise ExplainHunkError("site_invalid", "cannot open site-shared directory") from None
            try:
                if shared_locked is not None:
                    _verify_dir_fd_git_tree(ext_shared_fd, shared_locked.tree, rel_label="site-shared")
                _load_site_layer_dir_fd(
                    ext_shared_fd,
                    layer="site-shared",
                    rel_prefix="site-shared",
                    allow_private_files=False,
                    namespace=None,
                    lock_pin=shared_pin,
                    schemas=active_schemas,
                    hosts_by_name=hosts_by_name,
                    hosts_by_key=hosts_by_key,
                    roles=roles,
                    supervision_domains=supervision_domains,
                    user_scope_domains=user_scope_domains,
                    bundles=bundles,
                    services=services,
                    interlocks=interlocks,
                    unit_writers=unit_writers,
                    user_trees=user_trees,
                    user_files=user_files,
                    user_symlinks=user_symlinks,
                    user_link_writers=user_link_writers,
                    device_trusts=device_trusts,
                )
            finally:
                os.close(ext_shared_fd)

        # 3. Foreign pinned inputs from `site.lock` (`--override-input`, verified `--input-cache`,
        #    or verified in-site `foreign/<ns>/` whose Git tree hash matches `site.lock`).
        override_by_ns: dict[str, OverrideInput] = {}
        if override_tuple:
            if site_lock is None:
                raise ExplainHunkError("lockfile_invalid", "override-input requires a validated site.lock")
            for ov in override_tuple:
                if not site_lock.has_namespace(ov.namespace):
                    raise ExplainHunkError(
                        "lockfile_invalid",
                        f"override-input namespace {ov.namespace!r} is not declared in site.lock",
                    )
                override_by_ns[ov.namespace] = ov

        def _index_foreign_docs(
            *,
            ns_name: str,
            pin_info: LockPinInfo,
            svc_raw: bytes | None,
            svc_path: str | None,
            us_raw: bytes | None,
            us_path: str | None,
            us_source: UserScopeSource | None,
        ) -> None:
            if svc_raw is not None and svc_path is not None:
                svc_doc = _strict_parse_site_doc(svc_raw, relpath=svc_path)
                _validate_site_doc_schema(svc_doc, "services.schema.json", active_schemas)
                _extract_services_doc(
                    svc_doc,
                    layer="foreign-pinned",
                    namespace=ns_name,
                    lock_pin=pin_info,
                    supervision_domains=supervision_domains,
                    bundles=bundles,
                    services=services,
                    interlocks=interlocks,
                )
            if us_raw is not None and us_path is not None:
                us_doc = _strict_parse_site_doc(us_raw, relpath=us_path)
                _validate_site_doc_schema(us_doc, "user-scope.schema.json", active_schemas)
                _extract_user_scope_doc(
                    us_doc,
                    layer="foreign-pinned",
                    namespace=ns_name,
                    lock_pin=pin_info,
                    user_scope_domains=user_scope_domains,
                    bundles=bundles,
                    user_trees=user_trees,
                    user_files=user_files,
                    user_symlinks=user_symlinks,
                    user_link_writers=user_link_writers,
                    user_scope_source=us_source,
                )

        if site_lock is not None:
            cache_path = Path(input_cache) if input_cache is not None else None
            for ns in site_lock.declared_namespaces():
                locked = site_lock.foreign_by_namespace[ns]
                ov = override_by_ns.get(ns)
                pin = _make_lock_pin(
                    locked,
                    site_lock_sha256=site_lock.sha256,
                    override_tainted=(ov is not None),
                )
                if ov is not None:
                    try:
                        ov_in = read_foreign_inputs(ov.path, namespace=ns)
                    except LockfileError:
                        raise ExplainHunkError(
                            "input_cache_invalid", f"cannot safely read override foreign input {ns!r}"
                        ) from None
                    try:
                        prefix = f"foreign/{ns}/{ov_in.base_rel_prefix}" if ov_in.base_rel_prefix else f"foreign/{ns}"
                        ov_us_source = UserScopeSource(
                            label=f"foreign/{ns}",
                            root_fd=ov_in.content_dir_fd,
                            base_rel_prefix="" if ov_in.content_dir_fd is not None else ov_in.base_rel_prefix,
                        )
                        _index_foreign_docs(
                            ns_name=ns,
                            pin_info=pin,
                            svc_raw=ov_in.services_bytes,
                            svc_path=f"{prefix}/services.yml" if ov_in.services_bytes is not None else None,
                            us_raw=ov_in.user_scope_bytes,
                            us_path=f"{prefix}/user-scope.yml" if ov_in.user_scope_bytes is not None else None,
                            us_source=ov_us_source,
                        )
                    finally:
                        ov_in.close()
                elif cache_path is not None:
                    try:
                        cached = read_verified_cached_foreign_input(cache_path, locked)
                    except (InputCacheError, LockfileError):
                        raise ExplainHunkError(
                            "input_cache_invalid",
                            f"cannot verify cached foreign input {ns!r} against site.lock",
                        ) from None
                    prefix = f"foreign/{ns}/{cached.base_rel_prefix}" if cached.base_rel_prefix else f"foreign/{ns}"
                    cached_us_source = UserScopeSource(
                        label=f"foreign/{ns}",
                        memory_files=cached.tree_files,
                        base_rel_prefix=cached.base_rel_prefix,
                    )
                    _index_foreign_docs(
                        ns_name=ns,
                        pin_info=pin,
                        svc_raw=cached.services_bytes,
                        svc_path=f"{prefix}/services.yml" if cached.services_bytes is not None else None,
                        us_raw=cached.user_scope_bytes,
                        us_path=f"{prefix}/user-scope.yml" if cached.user_scope_bytes is not None else None,
                        us_source=cached_us_source,
                    )
                else:
                    # In-site `foreign/<ns>/` fallback: strictly verify Git tree digest against `site.lock`
                    # in a single confined dir-fd pass before attaching lock pins (fail closed on mismatch).
                    if "foreign" in root_names:
                        foreign_fd = _open_dir_confined(site_fd, "foreign", rel_label="foreign")
                        try:
                            f_names = set(_list_dir_entries_fd(foreign_fd, rel_label="foreign"))
                            if ns in f_names:
                                ns_fd = _open_dir_confined(foreign_fd, ns, rel_label=f"foreign/{ns}")
                                try:
                                    verified = verify_and_read_tree_fd(
                                        ns_fd,
                                        display_root=Path(f"foreign/{ns}"),
                                        expected_tree=locked.tree,
                                        namespace=ns,
                                        input_name=locked.name,
                                        rev=locked.rev,
                                    )
                                except (InputCacheError, LockfileError):
                                    raise ExplainHunkError(
                                        "input_cache_invalid",
                                        f"cannot verify local foreign input {ns!r} against site.lock",
                                    ) from None
                                finally:
                                    os.close(ns_fd)
                                prefix = (
                                    f"foreign/{ns}/{verified.base_rel_prefix}"
                                    if verified.base_rel_prefix
                                    else f"foreign/{ns}"
                                )
                                verified_us_source = UserScopeSource(
                                    label=f"foreign/{ns}",
                                    memory_files=verified.tree_files,
                                    base_rel_prefix=verified.base_rel_prefix,
                                )
                                _index_foreign_docs(
                                    ns_name=ns,
                                    pin_info=pin,
                                    svc_raw=verified.services_bytes,
                                    svc_path=f"{prefix}/services.yml" if verified.services_bytes is not None else None,
                                    us_raw=verified.user_scope_bytes,
                                    us_path=f"{prefix}/user-scope.yml" if verified.user_scope_bytes is not None else None,
                                    us_source=verified_us_source,
                                )
                        finally:
                            os.close(foreign_fd)
    finally:
        os.close(site_fd)

    return ProvenanceIndex(
        hosts_by_name=hosts_by_name,
        hosts_by_key=hosts_by_key,
        roles=roles,
        supervision_domains=supervision_domains,
        user_scope_domains=user_scope_domains,
        bundles=bundles,
        services=tuple(services),
        interlocks=tuple(interlocks),
        unit_writers=tuple(unit_writers),
        user_trees=tuple(user_trees),
        user_files=tuple(user_files),
        user_symlinks=tuple(user_symlinks),
        user_link_writers=tuple(user_link_writers),
        device_trusts=device_trusts,
        default_device_trust_relpath=default_dt_rel,
        site_lock_sha256=site_lock_sha256,
        lock_pins_by_namespace=lock_pins_by_ns,
        lock_pins_by_name=lock_pins_by_name,
    )


# ---------------------------------------------------------------------------
# Output models with enforced DC-3 untrusted-advisory invariants
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class HunkExplanation:
    """Compile-side provenance explanation for a single diff hunk (DC-3 untrusted advisory)."""

    hunk_index: int
    key_path: str
    domain: str
    kind: str
    entry_id: str
    operation: str
    status: str  # "resolved" | "unresolved"
    unresolved_reason: str | None = None
    layer: str | None = None
    source_file: str | None = None
    source_line: int | None = None
    host_id: str | None = None
    host_file: str | None = None
    host_line: int | None = None
    host_assignment_via: str | None = None
    role_names: tuple[str, ...] = ()
    role_files: tuple[dict[str, Any], ...] = ()
    bundle: str | None = None
    site_domain: str | None = None
    lock_pin: LockPinInfo | None = None
    relationships: Mapping[str, Any] = field(default_factory=dict)
    trust_label: str = TRUST_LABEL
    authorizes: bool = False
    inherits_plugin_trust: bool = True

    def __post_init__(self) -> None:
        if self.trust_label != TRUST_LABEL:
            raise ValueError(f"trust_label must always be {TRUST_LABEL!r}")
        if self.authorizes is not False:
            raise ValueError("HunkExplanation must always set authorizes=False (DC-3)")
        if self.inherits_plugin_trust is not True:
            raise ValueError("HunkExplanation must always set inherits_plugin_trust=True (D46(4))")
        if self.status not in VALID_STATUSES:
            raise ValueError(f"invalid status: {self.status!r}")
        if self.operation not in VALID_OPERATIONS:
            raise ValueError(f"invalid operation: {self.operation!r}")
        if self.layer is not None and self.layer not in VALID_LAYERS:
            raise ValueError(f"invalid layer: {self.layer!r}")
        if self.status == "resolved" and self.layer is None:
            raise ValueError("resolved HunkExplanation requires a valid layer")
        if self.status == "unresolved" and not self.unresolved_reason:
            raise ValueError("unresolved HunkExplanation requires an unresolved_reason")
        # L6 invariant: every emitted source/host/role file path must be strictly repo-relative POSIX.
        _assert_repo_relative_posix(self.source_file, label="source_file")
        _assert_repo_relative_posix(self.host_file, label="host_file")
        for rf in self.role_files:
            _assert_repo_relative_posix(rf.get("file"), label="role_file")

    def to_dict(self) -> dict[str, Any]:
        return {
            "trust_label": self.trust_label,
            "authorizes": self.authorizes,
            "inherits_plugin_trust": self.inherits_plugin_trust,
            "hunk_index": self.hunk_index,
            "key_path": self.key_path,
            "domain": self.domain,
            "kind": self.kind,
            "entry_id": self.entry_id,
            "operation": self.operation,
            "status": self.status,
            "unresolved_reason": self.unresolved_reason,
            "layer": self.layer,
            "source_file": self.source_file,
            "source_line": self.source_line,
            "host_id": self.host_id,
            "host_file": self.host_file,
            "host_line": self.host_line,
            "host_assignment_via": self.host_assignment_via,
            "role_names": list(self.role_names),
            "role_files": [dict(rf) for rf in self.role_files],
            "bundle": self.bundle,
            "site_domain": self.site_domain,
            "lock_pin": self.lock_pin.to_dict() if self.lock_pin is not None else None,
            "relationships": copy.deepcopy(dict(self.relationships)),
        }


@dataclass(frozen=True)
class ExplainHunkResult:
    """Complete DC-3 untrusted-advisory provenance query response bound to diff digests."""

    host: str
    goal_diff_sha256: str
    baseline_goal_sha256: str
    proposed_goal_sha256: str
    total_hunks_in_diff: int
    explanations: tuple[HunkExplanation, ...]
    host_id: str | None = None
    host_file: str | None = None
    host_line: int | None = None
    site_lock_sha256: str | None = None
    schema_version: int = EXPLAIN_HUNK_SCHEMA_VERSION
    trust_label: str = TRUST_LABEL
    authorizes: bool = False
    inherits_plugin_trust: bool = True

    def __post_init__(self) -> None:
        if self.trust_label != TRUST_LABEL:
            raise ValueError(f"trust_label must always be {TRUST_LABEL!r}")
        if self.authorizes is not False:
            raise ValueError("ExplainHunkResult must always set authorizes=False (DC-3)")
        if self.inherits_plugin_trust is not True:
            raise ValueError("ExplainHunkResult must always set inherits_plugin_trust=True (D46(4))")
        _assert_repo_relative_posix(self.host_file, label="host_file")

    @property
    def explained_count(self) -> int:
        return len(self.explanations)

    @property
    def resolved_count(self) -> int:
        return sum(1 for e in self.explanations if e.status == "resolved")

    @property
    def unresolved_count(self) -> int:
        return sum(1 for e in self.explanations if e.status == "unresolved")

    @property
    def exit_code(self) -> int:
        return EXIT_UNRESOLVED if self.unresolved_count > 0 else EXIT_OK

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "trust_label": self.trust_label,
            "authorizes": self.authorizes,
            "inherits_plugin_trust": self.inherits_plugin_trust,
            "host": self.host,
            "host_id": self.host_id,
            "host_file": self.host_file,
            "host_line": self.host_line,
            "goal_diff_sha256": self.goal_diff_sha256,
            "baseline_goal_sha256": self.baseline_goal_sha256,
            "proposed_goal_sha256": self.proposed_goal_sha256,
            "site_lock_sha256": self.site_lock_sha256,
            "total_hunks_in_diff": self.total_hunks_in_diff,
            "explained_count": self.explained_count,
            "resolved_count": self.resolved_count,
            "unresolved_count": self.unresolved_count,
            "explanations": [e.to_dict() for e in self.explanations],
        }

    def to_canonical_json(self) -> bytes:
        """Deterministic RFC 8785 canonical JSON bytes."""
        return rfc8785.dumps(self.to_dict())

    def to_plain_text(self) -> str:
        """Human-readable DC-3-labelled plain text summary (zero secret/private-path echo)."""
        lines: list[str] = [
            f"[UNTRUSTED ADVISORY — {self.trust_label} | authorizes={str(self.authorizes).lower()} "
            f"| inherits_plugin_trust={str(self.inherits_plugin_trust).lower()}]",
            f"goal_diff_sha256:     {self.goal_diff_sha256}",
            f"baseline_goal_sha256: {self.baseline_goal_sha256}",
            f"proposed_goal_sha256: {self.proposed_goal_sha256}",
            f"host_key:             {self.host}",
        ]
        if self.host_id is not None:
            hloc = f" ({self.host_file}:{self.host_line})" if self.host_file and self.host_line else (
                f" ({self.host_file})" if self.host_file else ""
            )
            lines.append(f"host_id:              {self.host_id}{hloc}")
        if self.site_lock_sha256 is not None:
            lines.append(f"site_lock_sha256:     {self.site_lock_sha256}")
        lines.append(
            f"summary:              {self.resolved_count}/{self.explained_count} resolved "
            f"({self.unresolved_count} unresolved; {self.total_hunks_in_diff} total in diff)"
        )
        for exp in self.explanations:
            lines.append("")
            lines.append(
                f"Hunk #{exp.hunk_index}: {exp.key_path} [{exp.operation}] -> {exp.status.upper()}"
            )
            if exp.status == "unresolved":
                lines.append(f"  reason:      {exp.unresolved_reason}")
                if exp.lock_pin is not None:
                    lines.append(
                        f"  lock_hint:   {exp.lock_pin.input_name} (ns={exp.lock_pin.namespace}, "
                        f"rev={exp.lock_pin.rev[:12]}, tree={exp.lock_pin.tree[:12]})"
                    )
                continue
            loc = f"{exp.source_file}:{exp.source_line}" if exp.source_file and exp.source_line else (
                exp.source_file or "<compiler-derived>"
            )
            lines.append(f"  layer:       {exp.layer}")
            lines.append(f"  source:      {loc}")
            if exp.host_id is not None:
                via = f" via {exp.host_assignment_via}" if exp.host_assignment_via else ""
                lines.append(f"  host:        {exp.host_id}{via}")
            if exp.role_names:
                role_bits = []
                for rf in exp.role_files:
                    rloc = f"{rf['file']}:{rf['line']}" if rf.get("line") else rf["file"]
                    role_bits.append(f"{rf['role']} ({rloc})")
                lines.append(f"  roles:       {', '.join(role_bits) if role_bits else ', '.join(exp.role_names)}")
            if exp.bundle:
                lines.append(f"  bundle:      {exp.bundle}")
            if exp.lock_pin is not None:
                taint = " [OVERRIDE-TAINTED]" if exp.lock_pin.override_tainted else ""
                lines.append(
                    f"  lock_pin:    {exp.lock_pin.input_name} ns={exp.lock_pin.namespace} "
                    f"rev={exp.lock_pin.rev} tree={exp.lock_pin.tree}{taint}"
                )
            if exp.relationships:
                rel_summary = json.dumps(exp.relationships, sort_keys=True, separators=(",", ":"))
                lines.append(f"  relations:   {rel_summary}")
        return "\n".join(lines) + "\n"


# ---------------------------------------------------------------------------
# Provenance resolution engine
# ---------------------------------------------------------------------------


def _writer_key_covers(writer_key: str, unit_id: str) -> bool:
    if writer_key.endswith("*"):
        return unit_id.startswith(writer_key[:-1])
    return unit_id == writer_key


def _role_file_entry(index: ProvenanceIndex, role_name: str) -> dict[str, Any] | None:
    rrec = index.roles.get(role_name)
    if rrec is None:
        return None
    return {
        "role": rrec.role_name,
        "file": rrec.source_file,
        "line": rrec.source_line,
    }


def _record_applies_to_host(
    hosts: tuple[str, ...],
    role: str | None,
    *,
    host_name: str | None,
    roles: Mapping[str, RoleRecord],
    host_roles: tuple[str, ...] = (),
) -> tuple[bool, str | None, str | None, tuple[str, ...]]:
    """Return `(matches, resolved_host_id, assignment_via, role_names)` for a record.

    Fail-closed (F2): when `host_name` is None (unbound), NEVER infer host identity
    from records — always return `(False, None, None, ())`.
    """
    if host_name is None:
        return False, None, None, ()
    role_rec = roles.get(role) if role is not None else None
    via_hosts = host_name in hosts
    via_role = (role_rec is not None and role_rec.main == host_name) or (
        role is not None and role in host_roles
    )
    if via_hosts and via_role:
        assert role is not None
        return True, host_name, "direct-hosts-and-role", (role,)
    if via_hosts:
        return True, host_name, "direct-hosts", ()
    if via_role:
        assert role is not None
        return True, host_name, "role", (role,)
    return False, None, None, ()


def _resolve_user_dest(
    literal_path: str | None,
    user_slot: str | None,
    home_path: str | None,
    *,
    host_users: Mapping[str, HostUser],
) -> tuple[str | None, bool]:
    """Resolve destination path. Returns `(resolved_path, exact_match_mode)`."""
    if literal_path is not None:
        return literal_path, True
    if user_slot is not None and home_path is not None:
        hu = host_users.get(user_slot)
        if hu is not None:
            return f"{hu.home.rstrip('/')}/{home_path}", True
    return None, False


def _matches_user_entry_id(
    entry_id: str,
    literal_path: str | None,
    user_slot: str | None,
    home_path: str | None,
    *,
    host_users: Mapping[str, HostUser],
) -> tuple[bool, bool]:
    """Return `(matched, matched_by_home_suffix)` comparing `entry_id` via Darwin norm key."""
    resolved, exact = _resolve_user_dest(literal_path, user_slot, home_path, host_users=host_users)
    target_norm = darwin_norm_key(entry_id)
    if exact and resolved is not None:
        return darwin_norm_key(resolved) == target_norm, False
    # If host_users inventory is absent, allow suffix match only for caller uniqueness check.
    if user_slot is not None and home_path is not None and not host_users:
        suffix = "/" + darwin_norm_key("/" + home_path).lstrip("/")
        if target_norm.endswith(suffix) and len(target_norm) > len(suffix):
            return True, True
    return False, False


def _foreign_namespace_hint(
    hunk: DiffHunkRef, index: ProvenanceIndex
) -> LockPinInfo | None:
    """Check if an unresolved hunk names a foreign namespace declared in `site.lock`."""
    candidates: list[str] = []
    if "--" in hunk.entry_id:
        candidates.append(hunk.entry_id.split("--", 1)[0])
    side = hunk.new if hunk.new is not None else hunk.old
    if isinstance(side, Mapping):
        b = side.get("bundle")
        if isinstance(b, str) and "--" in b:
            candidates.append(b.split("--", 1)[0])
        tgt = side.get("target")
        if isinstance(tgt, Mapping) and isinstance(tgt.get("tree"), str) and "--" in tgt["tree"]:
            candidates.append(tgt["tree"].split("--", 1)[0])
    for ns in candidates:
        pin = index.lock_pins_by_namespace.get(ns)
        if pin is not None:
            return pin
    return None


def _state_transition_meta(hunk: DiffHunkRef) -> dict[str, Any]:
    if hunk.old is not None and hunk.new is not None:
        old_s = hunk.old.get("state")
        new_s = hunk.new.get("state")
        if isinstance(old_s, str) and isinstance(new_s, str) and old_s != new_s:
            return {"state_transition": f"{old_s}->{new_s}"}
    return {}


def _resolve_user_owner_group(
    literal_path: str | None,
    user_slot: str | None,
    rec_owner: str | None,
    rec_group: str | None,
    *,
    host_users: Mapping[str, HostUser],
) -> tuple[str | None, str | None]:
    if literal_path is not None:
        return rec_owner, rec_group
    if user_slot is not None:
        hu = host_users.get(user_slot)
        if hu is not None:
            return hu.owner, hu.group
    return None, None


def _platform_allowed(
    platforms: tuple[str, ...],
    host_rec: HostRecord | None,
    *,
    effective_platform: str | None = None,
) -> bool:
    plat = effective_platform or (host_rec.platform if host_rec is not None else None)
    if not platforms or not plat:
        return True
    return plat in platforms


def _resolve_single_hunk(
    hunk: DiffHunkRef,
    index: ProvenanceIndex,
    *,
    host_rec: HostRecord | None,
    effective_host_name: str | None,
    effective_host_users: Mapping[str, HostUser],
    effective_platform: str | None = None,
    effective_supervisor: str | None = None,
    from_baseline: bool = False,
) -> HunkExplanation:
    host_file = host_rec.source_file if host_rec is not None else None
    host_line = host_rec.source_line if host_rec is not None else None
    host_roles = host_rec.roles if host_rec is not None else ()
    base_rels: dict[str, Any] = _state_transition_meta(hunk)
    resolved_rels: dict[str, Any] = dict(base_rels)
    if from_baseline:
        resolved_rels["resolved_from_baseline"] = True
    target_entry = hunk.old if from_baseline else hunk.new

    def _unresolved(reason: str, *, lock_hint: LockPinInfo | None = None) -> HunkExplanation:
        return HunkExplanation(
            hunk_index=hunk.hunk_index,
            key_path=hunk.key_path,
            domain=hunk.domain,
            kind=hunk.kind,
            entry_id=hunk.entry_id,
            operation=hunk.operation,
            status="unresolved",
            unresolved_reason=reason,
            host_id=effective_host_name,
            host_file=host_file,
            host_line=host_line,
            lock_pin=lock_hint,
            relationships=base_rels,
        )

    # 1. Schema migration version_bump (compiler-derived).
    if hunk.operation == "version-bump":
        rels = {
            **resolved_rels,
            "old_version": hunk.old_version,
            "new_version": hunk.new_version,
        }
        return HunkExplanation(
            hunk_index=hunk.hunk_index,
            key_path=hunk.key_path,
            domain=hunk.domain,
            kind=hunk.kind,
            entry_id=hunk.entry_id,
            operation=hunk.operation,
            status="resolved",
            layer="compiler-derived",
            source_file=None,
            source_line=None,
            host_id=effective_host_name,
            host_file=host_file,
            host_line=host_line,
            host_assignment_via="compiler-derived",
            relationships=rels,
        )

    # 2. Coverage changes (require bound host identity; fail closed as `host_unbound`).
    if hunk.operation == "coverage-change":
        if effective_host_name is None:
            return _unresolved("host_unbound")
        expected_cov = hunk.old_coverage if from_baseline else hunk.new_coverage
        rels: dict[str, Any] = {
            **resolved_rels,
            "old_coverage": hunk.old_coverage,
            "new_coverage": hunk.new_coverage,
        }
        if hunk.domain == "device-trust":
            dt_rel = (
                host_rec.device_trust_relpath
                if (host_rec is not None and host_rec.device_trust_relpath)
                else index.default_device_trust_relpath
            )
            dt_rec = index.device_trusts.get(dt_rel) if dt_rel is not None else None
            if dt_rec is None:
                return _unresolved("no_matching_device_trust_file")
            if not from_baseline and hunk.new_coverage == "undeclared":
                return _unresolved("removed_domain_still_present_in_site_model")
            if dt_rec.coverage != expected_cov:
                return _unresolved("rendered_entry_mismatch")
            return HunkExplanation(
                hunk_index=hunk.hunk_index,
                key_path=hunk.key_path,
                domain=hunk.domain,
                kind=hunk.kind,
                entry_id=hunk.entry_id,
                operation=hunk.operation,
                status="resolved",
                layer="site-private",
                source_file=dt_rec.source_file,
                source_line=None,
                host_id=effective_host_name,
                host_file=host_file,
                host_line=host_line,
                host_assignment_via="device-trust",
                relationships=rels,
            )

        if hunk.domain == "supervision":
            sup = effective_supervisor or (host_rec.supervisor if host_rec is not None else None)
            if sup == "nixos":
                if not from_baseline and hunk.new_coverage == "undeclared":
                    return _unresolved("removed_domain_still_present_in_site_model")
                if expected_cov != "deliberately-unmanaged":
                    return _unresolved("rendered_entry_mismatch")
                return HunkExplanation(
                    hunk_index=hunk.hunk_index,
                    key_path=hunk.key_path,
                    domain=hunk.domain,
                    kind=hunk.kind,
                    entry_id=hunk.entry_id,
                    operation=hunk.operation,
                    status="resolved",
                    layer="compiler-derived",
                    source_file=host_file,
                    source_line=host_line,
                    host_id=effective_host_name,
                    host_file=host_file,
                    host_line=host_line,
                    host_assignment_via="compiler-derived",
                    relationships={**rels, "derived_from_supervisor": "nixos"},
                )
            # Find the Site Model domain used by selected cfengine services on this host.
            plat = effective_platform or (host_rec.platform if host_rec is not None else None)
            active_doms: set[str] = set()
            active_roles: set[str] = set()
            for svc in index.services:
                if svc.managed_by != "cfengine":
                    continue
                if plat and svc.platform and svc.platform != plat:
                    continue
                ok, _, _, rnames = _record_applies_to_host(
                    svc.hosts, svc.role, host_name=effective_host_name, roles=index.roles, host_roles=host_roles
                )
                if ok and svc.domain:
                    active_doms.add(svc.domain)
                    active_roles.update(rnames)
            if len(active_doms) == 1:
                sdom = next(iter(active_doms))
                drec = index.supervision_domains.get(sdom)
                if drec is not None:
                    if not from_baseline and hunk.new_coverage == "undeclared":
                        return _unresolved("removed_domain_still_present_in_site_model")
                    if drec.coverage != expected_cov:
                        return _unresolved("rendered_entry_mismatch")
                    rlist = tuple(sorted(active_roles))
                    rfiles = tuple(rf for r in rlist if (rf := _role_file_entry(index, r)) is not None)
                    return HunkExplanation(
                        hunk_index=hunk.hunk_index,
                        key_path=hunk.key_path,
                        domain=hunk.domain,
                        kind=hunk.kind,
                        entry_id=hunk.entry_id,
                        operation=hunk.operation,
                        status="resolved",
                        layer=drec.layer,
                        source_file=drec.source_file,
                        source_line=drec.source_line,
                        host_id=effective_host_name,
                        host_file=host_file,
                        host_line=host_line,
                        host_assignment_via="role" if rlist else "direct-hosts",
                        role_names=rlist,
                        role_files=rfiles,
                        site_domain=drec.domain_name,
                        lock_pin=drec.lock_pin,
                        relationships={**rels, "site_domain": drec.domain_name},
                    )
            reason = (
                "removed_domain_not_in_supplied_site_model"
                if hunk.new_coverage == "undeclared"
                else "no_matching_supervision_domain"
            )
            return _unresolved(reason)

        drec = index.user_scope_domains.get(hunk.domain)
        if drec is None:
            reason = (
                "removed_domain_not_in_supplied_site_model"
                if hunk.new_coverage == "undeclared"
                else "no_matching_user_scope_domain"
            )
            return _unresolved(reason)
        if not from_baseline and hunk.new_coverage == "undeclared":
            return _unresolved("removed_domain_still_present_in_site_model")
        if drec.coverage != expected_cov:
            return _unresolved("rendered_entry_mismatch")
        return HunkExplanation(
            hunk_index=hunk.hunk_index,
            key_path=hunk.key_path,
            domain=hunk.domain,
            kind=hunk.kind,
            entry_id=hunk.entry_id,
            operation=hunk.operation,
            status="resolved",
            layer=drec.layer,
            source_file=drec.source_file,
            source_line=drec.source_line,
            host_id=effective_host_name,
            host_file=host_file,
            host_line=host_line,
            site_domain=drec.domain_name,
            lock_pin=drec.lock_pin,
            relationships={**rels, "site_domain": drec.domain_name},
        )

    # All remaining hunk kinds are host-dependent: fail closed when host is unbound (F2).
    if effective_host_name is None:
        return _unresolved("host_unbound")

    # 3. `device-trust` domain hunks.
    if hunk.domain == "device-trust":
        dt_rel = (
            host_rec.device_trust_relpath
            if (host_rec is not None and host_rec.device_trust_relpath)
            else index.default_device_trust_relpath
        )
        dt_rec = index.device_trusts.get(dt_rel) if dt_rel is not None else None
        if dt_rec is not None and hunk.entry_id in dt_rec.entries.get(hunk.kind, frozenset()):
            if hunk.operation == "remove" and not from_baseline:
                return _unresolved("removed_entry_still_present_in_site_model")
            dt_digest = dt_rec.entry_digests.get(hunk.kind, {}).get(hunk.entry_id)
            if not _digest_matches_entry(dt_digest, target_entry):
                return _unresolved("rendered_entry_mismatch")
            return HunkExplanation(
                hunk_index=hunk.hunk_index,
                key_path=hunk.key_path,
                domain=hunk.domain,
                kind=hunk.kind,
                entry_id=hunk.entry_id,
                operation=hunk.operation,
                status="resolved",
                layer="site-private",
                source_file=dt_rec.source_file,
                source_line=None,
                host_id=effective_host_name,
                host_file=host_file,
                host_line=host_line,
                host_assignment_via="device-trust",
                relationships=resolved_rels,
            )
        sup_eff = effective_supervisor or (host_rec.supervisor if host_rec is not None else None)
        if hunk.kind == "supervisor" and hunk.entry_id == "host" and sup_eff:
            if hunk.operation == "remove" and not from_baseline:
                return _unresolved("removed_entry_still_present_in_site_model")
            synth_sup = {"name": sup_eff, "state": "present"}
            if not _canonical_entry_matches(synth_sup, target_entry):
                return _unresolved("rendered_entry_mismatch")
            return HunkExplanation(
                hunk_index=hunk.hunk_index,
                key_path=hunk.key_path,
                domain=hunk.domain,
                kind=hunk.kind,
                entry_id=hunk.entry_id,
                operation=hunk.operation,
                status="resolved",
                layer="compiler-derived",
                source_file=host_file,
                source_line=host_line,
                host_id=effective_host_name,
                host_file=host_file,
                host_line=host_line,
                host_assignment_via="compiler-derived",
                relationships={**resolved_rels, "derived_from_supervisor": sup_eff},
            )
        reason = (
            "removed_entry_not_in_supplied_site_model"
            if hunk.operation == "remove"
            else "no_matching_device_trust_entry"
        )
        return _unresolved(reason)

    # 4. `supervision` domain hunks (`service`, `interlock`, `unit-writer`).
    if hunk.domain == "supervision":
        plat = effective_platform or (host_rec.platform if host_rec is not None else None)
        sup_eff = effective_supervisor or (host_rec.supervisor if host_rec is not None else None)
        if hunk.kind == "service":
            by_id = [s for s in index.services if hunk.entry_id in s.entry_ids]
            if not by_id:
                hint = _foreign_namespace_hint(hunk, index)
                if hint is not None:
                    return _unresolved("foreign_input_cache_unavailable", lock_hint=hint)
                reason = (
                    "removed_entry_not_in_supplied_site_model"
                    if hunk.operation == "remove"
                    else "no_matching_source_record"
                )
                return _unresolved(reason)

            matched_svcs: list[tuple[ServiceRecord, str | None, str | None, tuple[str, ...]]] = []
            saw_non_cfengine = False
            for svc in by_id:
                if svc.managed_by != "cfengine":
                    saw_non_cfengine = True
                    continue
                if plat and svc.platform and svc.platform != plat:
                    continue
                ok, inferred_host, via, rnames = _record_applies_to_host(
                    svc.hosts, svc.role, host_name=effective_host_name, roles=index.roles, host_roles=host_roles
                )
                if ok:
                    matched_svcs.append((svc, inferred_host, via, rnames))

            if not matched_svcs:
                if saw_non_cfengine:
                    return _unresolved("service_not_cfengine_managed")
                return _unresolved("host_not_assigned")
            if len(matched_svcs) > 1:
                return _unresolved("ambiguous_source_match")

            svc, inferred_host, via, rnames = matched_svcs[0]
            if hunk.operation == "remove" and not from_baseline:
                return _unresolved("removed_entry_still_present_in_site_model")
            sup_name = sup_eff if sup_eff else "launchd"
            rendered_digest = svc.rendered_by_supervisor.get(sup_name, {}).get(hunk.entry_id)
            bundle_rec = index.bundles.get(("supervision", svc.bundle)) if svc.bundle else None
            if (
                bundle_rec is None
                or (bundle_rec.domain and svc.domain and bundle_rec.domain != svc.domain)
                or not _digest_matches_entry(rendered_digest, target_entry)
            ):
                return _unresolved("rendered_entry_mismatch")

            rfiles = tuple(rf for r in rnames if (rf := _role_file_entry(index, r)) is not None)
            linked_interlocks = sorted(
                il.interlock_id for il in index.interlocks if il.bundle == svc.bundle
            )
            covering_writers = sorted(
                w.writer_key for w in index.unit_writers if _writer_key_covers(w.writer_key, hunk.entry_id)
            )
            rels = {
                **resolved_rels,
                "service_name": svc.service_name,
                "linked_interlocks": linked_interlocks,
                "covering_unit_writers": covering_writers,
                "env_keys": list(svc.env_keys),
            }
            return HunkExplanation(
                hunk_index=hunk.hunk_index,
                key_path=hunk.key_path,
                domain=hunk.domain,
                kind=hunk.kind,
                entry_id=hunk.entry_id,
                operation=hunk.operation,
                status="resolved",
                layer=svc.layer,
                source_file=svc.source_file,
                source_line=svc.source_line,
                host_id=effective_host_name,
                host_file=host_file,
                host_line=host_line,
                host_assignment_via=via,
                role_names=rnames,
                role_files=rfiles,
                bundle=svc.bundle or None,
                site_domain=svc.domain or None,
                lock_pin=svc.lock_pin,
                relationships=rels,
            )

        if hunk.kind == "interlock":
            matched_ils = [il for il in index.interlocks if il.interlock_id == hunk.entry_id]
            if not matched_ils:
                hint = _foreign_namespace_hint(hunk, index)
                if hint is not None:
                    return _unresolved("foreign_input_cache_unavailable", lock_hint=hint)
                reason = (
                    "removed_entry_not_in_supplied_site_model"
                    if hunk.operation == "remove"
                    else "no_matching_source_record"
                )
                return _unresolved(reason)
            if len(matched_ils) > 1:
                return _unresolved("ambiguous_source_match")

            il = matched_ils[0]
            # Find services on this bound host that pull in the interlock's bundle.
            linked_services: list[str] = []
            pulled_roles: set[str] = set()
            via_direct = False
            for svc in index.services:
                if svc.managed_by != "cfengine" or svc.bundle != il.bundle:
                    continue
                if plat and svc.platform and svc.platform != plat:
                    continue
                ok, _, via, rnames = _record_applies_to_host(
                    svc.hosts, svc.role, host_name=effective_host_name, roles=index.roles, host_roles=host_roles
                )
                if ok:
                    linked_services.append(svc.service_name)
                    pulled_roles.update(rnames)
                    if via in ("direct-hosts", "direct-hosts-and-role"):
                        via_direct = True
            if not linked_services:
                return _unresolved("interlock_bundle_not_selected_for_host")
            if hunk.operation == "remove" and not from_baseline:
                return _unresolved("removed_entry_still_present_in_site_model")
            if not _digest_matches_entry(il.rendered_entry_sha256, target_entry):
                return _unresolved("rendered_entry_mismatch")

            rlist = tuple(sorted(pulled_roles))
            rfiles = tuple(rf for r in rlist if (rf := _role_file_entry(index, r)) is not None)
            if via_direct and rlist:
                via_str: str | None = "direct-hosts-and-role"
            elif rlist:
                via_str = "role"
            elif via_direct:
                via_str = "direct-hosts"
            else:
                via_str = None
            bundle_rec = index.bundles.get(("supervision", il.bundle)) if il.bundle else None
            rels = {
                **resolved_rels,
                "enclosing_bundle": il.bundle,
                "linked_services": sorted(linked_services),
                "defines_class": il.defines_class,
            }
            return HunkExplanation(
                hunk_index=hunk.hunk_index,
                key_path=hunk.key_path,
                domain=hunk.domain,
                kind=hunk.kind,
                entry_id=hunk.entry_id,
                operation=hunk.operation,
                status="resolved",
                layer=il.layer,
                source_file=il.source_file,
                source_line=il.source_line,
                host_id=effective_host_name,
                host_file=host_file,
                host_line=host_line,
                host_assignment_via=via_str,
                role_names=rlist,
                role_files=rfiles,
                bundle=il.bundle,
                site_domain=bundle_rec.domain if bundle_rec is not None else None,
                lock_pin=il.lock_pin,
                relationships=rels,
            )

        if hunk.kind == "unit-writer":
            if sup_eff and sup_eff != "launchd":
                return _unresolved("rendered_entry_mismatch")
            matched_ws = [w for w in index.unit_writers if w.writer_key == hunk.entry_id]
            if not matched_ws:
                reason = (
                    "removed_entry_not_in_supplied_site_model"
                    if hunk.operation == "remove"
                    else "no_matching_source_record"
                )
                return _unresolved(reason)
            if len(matched_ws) > 1:
                return _unresolved("ambiguous_source_match")
            wrec = matched_ws[0]
            if hunk.operation == "remove" and not from_baseline:
                return _unresolved("removed_entry_still_present_in_site_model")
            if not _canonical_entry_matches({"state": "present", "writer": wrec.writer}, target_entry):
                return _unresolved("rendered_entry_mismatch")
            covered_svcs: list[str] = []
            for svc in index.services:
                if svc.managed_by != "cfengine":
                    continue
                ok, _, _, _ = _record_applies_to_host(
                    svc.hosts, svc.role, host_name=effective_host_name, roles=index.roles, host_roles=host_roles
                )
                if ok and any(_writer_key_covers(wrec.writer_key, eid) for eid in svc.entry_ids):
                    covered_svcs.append(svc.service_name)
            rels = {
                **resolved_rels,
                "writer": wrec.writer,
                "covered_services": sorted(covered_svcs),
            }
            if wrec.repo is not None:
                rels["declared_repo"] = wrec.repo
            return HunkExplanation(
                hunk_index=hunk.hunk_index,
                key_path=hunk.key_path,
                domain=hunk.domain,
                kind=hunk.kind,
                entry_id=hunk.entry_id,
                operation=hunk.operation,
                status="resolved",
                layer=wrec.layer,
                source_file=wrec.source_file,
                source_line=wrec.source_line,
                host_id=effective_host_name,
                host_file=host_file,
                host_line=host_line,
                host_assignment_via="direct-hosts",
                relationships=rels,
            )

        return _unresolved("no_matching_source_record")

    # 5. Schema v11 user-scope domains (`artifact-tree`, `file`, `symlink`, `link-writer`).
    if hunk.kind == "artifact-tree":
        by_name = [
            t for t in index.user_trees if t.domain == hunk.domain and t.tree_name == hunk.entry_id
        ]
        if not by_name:
            hint = _foreign_namespace_hint(hunk, index)
            if hint is not None:
                return _unresolved("foreign_input_cache_unavailable", lock_hint=hint)
            return _unresolved(
                "removed_entry_not_in_supplied_site_model"
                if hunk.operation == "remove"
                else "no_matching_source_record"
            )
        matched_t: list[tuple[UserScopeTreeRecord, str | None, str | None, tuple[str, ...]]] = []
        for t in by_name:
            if not _platform_allowed(t.platforms, host_rec, effective_platform=effective_platform):
                continue
            ok, inf_h, via, rnames = _record_applies_to_host(
                t.hosts, t.role, host_name=effective_host_name, roles=index.roles, host_roles=host_roles
            )
            if ok:
                matched_t.append((t, inf_h, via, rnames))
        if not matched_t:
            return _unresolved("host_not_assigned")
        if len(matched_t) > 1:
            return _unresolved("ambiguous_source_match")
        trec, inf_h, via, rnames = matched_t[0]
        if hunk.operation == "remove" and not from_baseline:
            return _unresolved("removed_entry_still_present_in_site_model")
        if not _digest_matches_entry(trec.rendered_entry_sha256, target_entry):
            return _unresolved("rendered_entry_mismatch")
        rfiles = tuple(rf for r in rnames if (rf := _role_file_entry(index, r)) is not None)
        linked_syms: list[dict[str, Any]] = []
        for srec in index.user_symlinks:
            if srec.domain == hunk.domain and srec.target_tree == trec.tree_name:
                linked_syms.append(
                    {
                        "source_file": srec.source_file,
                        "source_line": srec.source_line,
                        "relpath": srec.target_relpath,
                        "home_path": srec.home_path,
                    }
                )
        side = hunk.new if hunk.new is not None else hunk.old
        rels = {
            **resolved_rels,
            "source_dir": trec.source_dir_relpath,
            "linked_symlinks": linked_syms,
        }
        if isinstance(side, Mapping):
            for k in ("sha256", "file_count", "total_bytes"):
                if k in side:
                    rels[k] = side[k]
        return HunkExplanation(
            hunk_index=hunk.hunk_index,
            key_path=hunk.key_path,
            domain=hunk.domain,
            kind=hunk.kind,
            entry_id=hunk.entry_id,
            operation=hunk.operation,
            status="resolved",
            layer=trec.layer,
            source_file=trec.source_file,
            source_line=trec.source_line,
            host_id=effective_host_name or inf_h,
            host_file=host_file,
            host_line=host_line,
            host_assignment_via=via,
            role_names=rnames,
            role_files=rfiles,
            site_domain=trec.domain,
            lock_pin=trec.lock_pin,
            relationships=rels,
        )

    if hunk.kind == "file":
        candidates_f: list[tuple[UserScopeFileRecord, bool]] = []
        for frec in index.user_files:
            if frec.domain != hunk.domain:
                continue
            matched, by_suffix = _matches_user_entry_id(
                hunk.entry_id,
                frec.literal_path,
                frec.user_slot,
                frec.home_path,
                host_users=effective_host_users,
            )
            if matched:
                candidates_f.append((frec, by_suffix))
        if not candidates_f:
            hint = _foreign_namespace_hint(hunk, index)
            if hint is not None:
                return _unresolved("foreign_input_cache_unavailable", lock_hint=hint)
            return _unresolved(
                "removed_entry_not_in_supplied_site_model"
                if hunk.operation == "remove"
                else "no_matching_source_record"
            )
        matched_f: list[tuple[UserScopeFileRecord, bool, str | None, str | None, tuple[str, ...]]] = []
        for frec, by_suffix in candidates_f:
            if not _platform_allowed(frec.platforms, host_rec, effective_platform=effective_platform):
                continue
            ok, inf_h, via, rnames = _record_applies_to_host(
                frec.hosts, frec.role, host_name=effective_host_name, roles=index.roles, host_roles=host_roles
            )
            if ok:
                matched_f.append((frec, by_suffix, inf_h, via, rnames))
        if not matched_f:
            return _unresolved("host_not_assigned")
        if len(matched_f) > 1:
            return _unresolved("ambiguous_source_match")
        frec, by_suffix, inf_h, via, rnames = matched_f[0]
        if hunk.operation == "remove" and not from_baseline:
            return _unresolved("removed_entry_still_present_in_site_model")
        if frec.state == "absent":
            rendered_file: dict[str, Any] | None = {"state": "absent"}
        elif frec.state == "present":
            owner, group = _resolve_user_owner_group(
                frec.literal_path,
                frec.user_slot,
                frec.owner,
                frec.group,
                host_users=effective_host_users,
            )
            if (
                frec.bundle is None
                or owner is None
                or group is None
                or frec.mode is None
                or frec.blob_sha256 is None
                or frec.blob_size_bytes is None
                or frec.conflict_policy is None
            ):
                rendered_file = None
            else:
                rendered_file = {
                    "state": "present",
                    "bundle": frec.bundle,
                    "owner": owner,
                    "group": group,
                    "mode": frec.mode,
                    "content": {
                        "blob": {
                            "sha256": frec.blob_sha256,
                            "size_bytes": frec.blob_size_bytes,
                        }
                    },
                    "conflict_policy": frec.conflict_policy,
                }
        else:
            rendered_file = None
        if not _canonical_entry_matches(rendered_file, target_entry):
            return _unresolved("rendered_entry_mismatch")

        rfiles = tuple(rf for r in rnames if (rf := _role_file_entry(index, r)) is not None)
        side = hunk.new if hunk.new is not None else hunk.old
        # L6 invariant: emit source_relpath and digest metadata ONLY — NEVER store or echo blob bytes!
        rels = {
            **resolved_rels,
            "source_relpath": frec.source_relpath,
            "conflict_policy": frec.conflict_policy,
        }
        if by_suffix:
            rels["destination_matched_by_home_suffix"] = True
        if isinstance(side, Mapping):
            blob = side.get("content", {}).get("blob") if isinstance(side.get("content"), Mapping) else None
            if isinstance(blob, Mapping):
                if "sha256" in blob:
                    rels["blob_sha256"] = blob["sha256"]
                if "size_bytes" in blob:
                    rels["size_bytes"] = blob["size_bytes"]
        return HunkExplanation(
            hunk_index=hunk.hunk_index,
            key_path=hunk.key_path,
            domain=hunk.domain,
            kind=hunk.kind,
            entry_id=hunk.entry_id,
            operation=hunk.operation,
            status="resolved",
            layer=frec.layer,
            source_file=frec.source_file,
            source_line=frec.source_line,
            host_id=effective_host_name or inf_h,
            host_file=host_file,
            host_line=host_line,
            host_assignment_via=via,
            role_names=rnames,
            role_files=rfiles,
            bundle=frec.bundle,
            site_domain=frec.domain,
            lock_pin=frec.lock_pin,
            relationships=rels,
        )

    if hunk.kind == "symlink":
        candidates_s: list[tuple[UserScopeSymlinkRecord, bool]] = []
        for srec in index.user_symlinks:
            if srec.domain != hunk.domain:
                continue
            matched, by_suffix = _matches_user_entry_id(
                hunk.entry_id,
                srec.literal_path,
                srec.user_slot,
                srec.home_path,
                host_users=effective_host_users,
            )
            if matched:
                candidates_s.append((srec, by_suffix))
        if not candidates_s:
            hint = _foreign_namespace_hint(hunk, index)
            if hint is not None:
                return _unresolved("foreign_input_cache_unavailable", lock_hint=hint)
            return _unresolved(
                "removed_entry_not_in_supplied_site_model"
                if hunk.operation == "remove"
                else "no_matching_source_record"
            )
        matched_s: list[tuple[UserScopeSymlinkRecord, bool, str | None, str | None, tuple[str, ...]]] = []
        for srec, by_suffix in candidates_s:
            if not _platform_allowed(srec.platforms, host_rec, effective_platform=effective_platform):
                continue
            ok, inf_h, via, rnames = _record_applies_to_host(
                srec.hosts, srec.role, host_name=effective_host_name, roles=index.roles, host_roles=host_roles
            )
            if ok:
                matched_s.append((srec, by_suffix, inf_h, via, rnames))
        if not matched_s:
            return _unresolved("host_not_assigned")
        if len(matched_s) > 1:
            return _unresolved("ambiguous_source_match")
        srec, by_suffix, inf_h, via, rnames = matched_s[0]
        if hunk.operation == "remove" and not from_baseline:
            return _unresolved("removed_entry_still_present_in_site_model")
        if srec.state == "absent":
            if not _canonical_entry_matches({"state": "absent"}, target_entry):
                return _unresolved("rendered_entry_mismatch")
        elif srec.state == "present":
            owner, group = _resolve_user_owner_group(
                srec.literal_path,
                srec.user_slot,
                srec.owner,
                srec.group,
                host_users=effective_host_users,
            )
            if (
                not isinstance(target_entry, Mapping)
                or set(target_entry.keys()) != {"state", "bundle", "owner", "group", "target", "conflict_policy"}
                or target_entry.get("state") != "present"
                or srec.bundle is None
                or target_entry.get("bundle") != srec.bundle
                or owner is None
                or target_entry.get("owner") != owner
                or group is None
                or target_entry.get("group") != group
                or srec.conflict_policy is None
                or target_entry.get("conflict_policy") != srec.conflict_policy
                or not isinstance(target_entry.get("target"), Mapping)
                or not _digest_matches_entry(srec.rendered_target_sha256, target_entry["target"])
            ):
                return _unresolved("rendered_entry_mismatch")
        else:
            return _unresolved("rendered_entry_mismatch")

        rfiles = tuple(rf for r in rnames if (rf := _role_file_entry(index, r)) is not None)
        rels = {
            **resolved_rels,
            "conflict_policy": srec.conflict_policy,
        }
        if by_suffix:
            rels["destination_matched_by_home_suffix"] = True
        if srec.target_tree is not None:
            tree_rec = next(
                (t for t in index.user_trees if t.domain == hunk.domain and t.tree_name == srec.target_tree),
                None,
            )
            rels["linked_artifact_tree"] = {
                "tree": srec.target_tree,
                "relpath": srec.target_relpath,
                "source_dir": tree_rec.source_dir_relpath if tree_rec is not None else None,
                "source_file": tree_rec.source_file if tree_rec is not None else None,
                "source_line": tree_rec.source_line if tree_rec is not None else None,
            }
        elif srec.has_dev_path:
            rels["target_kind"] = "dev_path"
        return HunkExplanation(
            hunk_index=hunk.hunk_index,
            key_path=hunk.key_path,
            domain=hunk.domain,
            kind=hunk.kind,
            entry_id=hunk.entry_id,
            operation=hunk.operation,
            status="resolved",
            layer=srec.layer,
            source_file=srec.source_file,
            source_line=srec.source_line,
            host_id=effective_host_name or inf_h,
            host_file=host_file,
            host_line=host_line,
            host_assignment_via=via,
            role_names=rnames,
            role_files=rfiles,
            bundle=srec.bundle,
            site_domain=srec.domain,
            lock_pin=srec.lock_pin,
            relationships=rels,
        )

    if hunk.kind == "link-writer":
        candidates_lw: list[tuple[UserScopeLinkWriterRecord, bool]] = []
        for lwrec in index.user_link_writers:
            if lwrec.domain != hunk.domain:
                continue
            matched, by_suffix = _matches_user_entry_id(
                hunk.entry_id,
                lwrec.literal_path,
                lwrec.user_slot,
                lwrec.home_path,
                host_users=effective_host_users,
            )
            if matched:
                candidates_lw.append((lwrec, by_suffix))
        if not candidates_lw:
            hint = _foreign_namespace_hint(hunk, index)
            if hint is not None:
                return _unresolved("foreign_input_cache_unavailable", lock_hint=hint)
            return _unresolved(
                "removed_entry_not_in_supplied_site_model"
                if hunk.operation == "remove"
                else "no_matching_source_record"
            )
        matched_lw: list[tuple[UserScopeLinkWriterRecord, bool, str | None, str | None, tuple[str, ...]]] = []
        for lwrec, by_suffix in candidates_lw:
            if not _platform_allowed(lwrec.platforms, host_rec, effective_platform=effective_platform):
                continue
            ok, inf_h, via, rnames = _record_applies_to_host(
                lwrec.hosts, lwrec.role, host_name=effective_host_name, roles=index.roles, host_roles=host_roles
            )
            if ok:
                matched_lw.append((lwrec, by_suffix, inf_h, via, rnames))
        if not matched_lw:
            return _unresolved("host_not_assigned")
        if len(matched_lw) > 1:
            return _unresolved("ambiguous_source_match")
        lwrec, by_suffix, inf_h, via, rnames = matched_lw[0]
        if hunk.operation == "remove" and not from_baseline:
            return _unresolved("removed_entry_still_present_in_site_model")
        if not _canonical_entry_matches({"state": "present", "writer": lwrec.writer}, target_entry):
            return _unresolved("rendered_entry_mismatch")
        rfiles = tuple(rf for r in rnames if (rf := _role_file_entry(index, r)) is not None)
        # Note any same-domain managed paths sharing parent directory (structural co-writer relationship).
        lw_parent = darwin_norm_key(hunk.entry_id).rpartition("/")[0]
        sibling_entries: list[str] = []
        for frec in index.user_files:
            if frec.domain != hunk.domain:
                continue
            dest, exact = _resolve_user_dest(
                frec.literal_path, frec.user_slot, frec.home_path, host_users=effective_host_users
            )
            if exact and dest is not None and not link_writer_conflicts_with_managed_path(hunk.entry_id, dest):
                if darwin_norm_key(dest).rpartition("/")[0] == lw_parent:
                    sibling_entries.append(f"file:{frec.source_file}:{frec.source_line}")
        for srec in index.user_symlinks:
            if srec.domain != hunk.domain:
                continue
            dest, exact = _resolve_user_dest(
                srec.literal_path, srec.user_slot, srec.home_path, host_users=effective_host_users
            )
            if exact and dest is not None and not link_writer_conflicts_with_managed_path(hunk.entry_id, dest):
                if darwin_norm_key(dest).rpartition("/")[0] == lw_parent:
                    sibling_entries.append(f"symlink:{srec.source_file}:{srec.source_line}")
        rels = {
            **resolved_rels,
            "writer": lwrec.writer,
            "same_dir_managed_sources": sorted(sibling_entries),
        }
        if by_suffix:
            rels["destination_matched_by_home_suffix"] = True
        return HunkExplanation(
            hunk_index=hunk.hunk_index,
            key_path=hunk.key_path,
            domain=hunk.domain,
            kind=hunk.kind,
            entry_id=hunk.entry_id,
            operation=hunk.operation,
            status="resolved",
            layer=lwrec.layer,
            source_file=lwrec.source_file,
            source_line=lwrec.source_line,
            host_id=effective_host_name or inf_h,
            host_file=host_file,
            host_line=host_line,
            host_assignment_via=via,
            role_names=rnames,
            role_files=rfiles,
            site_domain=lwrec.domain,
            lock_pin=lwrec.lock_pin,
            relationships=rels,
        )

    return _unresolved("no_matching_source_record")


# ---------------------------------------------------------------------------
# Selector parsing & top-level query API
# ---------------------------------------------------------------------------


def _validate_selector_text(raw: str) -> str:
    if not isinstance(raw, str) or not raw or len(raw) > MAX_SELECTOR_CHARS:
        raise ExplainHunkError("selector_invalid", "selector must be a non-empty bounded string")
    if _has_control_chars(raw) or "\\" in raw or not unicodedata.is_normalized("NFC", raw):
        raise ExplainHunkError("selector_invalid", "selector contains unsafe or non-NFC characters")
    if re.search(r"(?:^|/)\.\.(?:/|\Z)", raw):
        raise ExplainHunkError("path_traversal_refused", "path traversal segment refused in selector")
    return raw


def _select_diff_hunks(
    loaded_diff: LoadedGoalDiff,
    *,
    hunk_index: int | None = None,
    hunk_indices: Sequence[int] | None = None,
    selector: str | tuple[str, str] | tuple[str, str, str] | None = None,
    selectors: Sequence[str | tuple[str, str] | tuple[str, str, str]] | None = None,
    select_all: bool = False,
) -> tuple[DiffHunkRef, ...]:
    """Select target hunks from `loaded_diff` deterministically; fail closed on invalid/missing."""
    all_hunks = loaded_diff.hunks

    idx_list: list[int] = []
    if hunk_index is not None:
        idx_list.append(hunk_index)
    if hunk_indices:
        idx_list.extend(hunk_indices)

    sel_list: list[str | tuple[str, str] | tuple[str, str, str]] = []
    if selector is not None:
        sel_list.append(selector)
    if selectors:
        sel_list.extend(selectors)

    if select_all and (idx_list or sel_list):
        raise ExplainHunkError("selector_invalid", "cannot combine --all with specific hunk selectors")
    if select_all or (not idx_list and not sel_list):
        return all_hunks

    chosen_indices: list[int] = []
    seen: set[int] = set()

    def _add(ref: DiffHunkRef) -> None:
        if ref.hunk_index not in seen:
            seen.add(ref.hunk_index)
            chosen_indices.append(ref.hunk_index)

    for raw_idx in idx_list:
        if isinstance(raw_idx, bool) or not isinstance(raw_idx, int) or raw_idx < 0:
            raise ExplainHunkError("selector_invalid", "hunk_index must be a non-negative integer")
        if raw_idx >= len(all_hunks):
            raise ExplainHunkError("hunk_not_found", f"hunk_index {raw_idx} out of range")
        _add(all_hunks[raw_idx])

    for raw_sel in sel_list:
        matches: list[DiffHunkRef] = []
        if isinstance(raw_sel, tuple):
            if len(raw_sel) == 2:
                dom = _validate_selector_text(raw_sel[0])
                eid = _validate_selector_text(raw_sel[1])
                matches = [h for h in all_hunks if h.domain == dom and h.entry_id == eid]
            elif len(raw_sel) == 3:
                dom = _validate_selector_text(raw_sel[0])
                kind = _validate_selector_text(raw_sel[1])
                eid = _validate_selector_text(raw_sel[2])
                matches = [
                    h for h in all_hunks if h.domain == dom and h.kind == kind and h.entry_id == eid
                ]
            else:
                raise ExplainHunkError("selector_invalid", "tuple selector must be (domain, entry_id) or (domain, kind, entry_id)")
        elif isinstance(raw_sel, str):
            text = _validate_selector_text(raw_sel)
            if text.isdigit():
                pos = int(text)
                if pos >= len(all_hunks):
                    raise ExplainHunkError("hunk_not_found", f"hunk_index {pos} out of range")
                matches = [all_hunks[pos]]
            elif text == "version_bump":
                matches = [h for h in all_hunks if h.key_path == "version_bump"]
            elif text.startswith("coverage_changes/"):
                dom = text.split("/", 1)[1]
                matches = [h for h in all_hunks if h.key_path == f"coverage_changes/{dom}"]
            elif text.startswith("hunks/"):
                parts = text.split("/", 3)
                if len(parts) != 4 or not all(parts[1:]):
                    raise ExplainHunkError("selector_invalid", "malformed hunks/<domain>/<kind>/<entry_id> selector")
                _, dom, kind, eid = parts
                matches = [
                    h for h in all_hunks if h.domain == dom and h.kind == kind and h.entry_id == eid
                ]
            elif ":" in text:
                dom, rest = text.split(":", 1)
                if not dom or not rest:
                    raise ExplainHunkError("selector_invalid", "malformed <domain>:<entry_id> selector")
                kind_opt: str | None = None
                eid = rest
                if ":" in rest:
                    maybe_kind, maybe_eid = rest.split(":", 1)
                    if maybe_kind in _ALL_KNOWN_KINDS and maybe_eid:
                        kind_opt = maybe_kind
                        eid = maybe_eid
                if kind_opt is not None:
                    matches = [
                        h for h in all_hunks if h.domain == dom and h.kind == kind_opt and h.entry_id == eid
                    ]
                else:
                    matches = [h for h in all_hunks if h.domain == dom and h.entry_id == eid]
            else:
                raise ExplainHunkError(
                    "selector_invalid",
                    "selector must be <domain>:<entry_id>, <domain>:<kind>:<entry_id>, "
                    "hunks/<domain>/<kind>/<entry_id>, coverage_changes/<domain>, or integer hunk_index",
                )
        else:
            raise ExplainHunkError("selector_invalid", "unsupported selector type")

        if not matches:
            raise ExplainHunkError("hunk_not_found", "no matching hunk in goal-diff")
        for m in matches:
            _add(m)

    chosen_indices.sort()
    return tuple(all_hunks[i] for i in chosen_indices)


def explain_hunks(
    site_or_index: Path | str | ProvenanceIndex,
    diff_or_path: Path | str | Mapping[str, Any] | LoadedGoalDiff,
    *,
    hunk_index: int | None = None,
    hunk_indices: Sequence[int] | None = None,
    selector: str | tuple[str, str] | tuple[str, str, str] | None = None,
    selectors: Sequence[str | tuple[str, str] | tuple[str, str, str]] | None = None,
    select_all: bool = False,
    host_name: str | None = None,
    platform: str | None = None,
    supervisor: str | None = None,
    host_users: Mapping[str, HostUser] | None = None,
    expected_diff_sha256: str | None = None,
    expected_baseline_sha256: str | None = None,
    expected_proposed_sha256: str | None = None,
    site_shared_dir: Path | str | None = None,
    site_lock_path: Path | str | None = None,
    input_cache: Path | str | None = None,
    overrides: Iterable[OverrideInput] | Mapping[str, Path | str] | None = None,
    baseline_site: Path | str | ProvenanceIndex | None = None,
    schemas: Schemas | None = None,
) -> ExplainHunkResult:
    """Resolve compile-side provenance for selected hunk(s) in a canonical `goal-diff.json`."""
    active_schemas = _resolve_schemas(schemas)

    # 1. Load / validate & digest-bind the goal-diff (never mutating it).
    if isinstance(diff_or_path, LoadedGoalDiff):
        loaded_diff = validate_goal_diff_object(
            diff_or_path.diff,
            expected_diff_sha256=expected_diff_sha256,
            expected_baseline_sha256=expected_baseline_sha256,
            expected_proposed_sha256=expected_proposed_sha256,
            schemas=active_schemas,
            raw_bytes=diff_or_path.canonical_bytes if diff_or_path.raw_bytes_canonical else None,
        )
    elif isinstance(diff_or_path, Mapping):
        loaded_diff = validate_goal_diff_object(
            diff_or_path,
            expected_diff_sha256=expected_diff_sha256,
            expected_baseline_sha256=expected_baseline_sha256,
            expected_proposed_sha256=expected_proposed_sha256,
            schemas=active_schemas,
        )
    else:
        loaded_diff = load_goal_diff(
            diff_or_path,
            expected_diff_sha256=expected_diff_sha256,
            expected_baseline_sha256=expected_baseline_sha256,
            expected_proposed_sha256=expected_proposed_sha256,
            schemas=active_schemas,
        )

    # 2. Build or reuse the Site Model provenance index (and optional baseline index).
    if isinstance(site_or_index, ProvenanceIndex):
        index = site_or_index
    else:
        index = build_provenance_index(
            site_or_index,
            site_shared_dir=site_shared_dir,
            site_lock_path=site_lock_path,
            input_cache=input_cache,
            overrides=overrides,
            schemas=active_schemas,
        )

    baseline_index: ProvenanceIndex | None = None
    if baseline_site is not None:
        if isinstance(baseline_site, ProvenanceIndex):
            baseline_index = baseline_site
        else:
            baseline_index = build_provenance_index(
                baseline_site,
                site_shared_dir=site_shared_dir,
                site_lock_path=site_lock_path,
                input_cache=input_cache,
                overrides=overrides,
                schemas=active_schemas,
            )

    # 3. Resolve explicit host binding (F2: never infer host_id from records).
    host_rec = index.hosts_by_key.get(loaded_diff.host)
    if host_name is not None:
        if not isinstance(host_name, str) or not host_name or _has_control_chars(host_name):
            raise ExplainHunkError("host_mismatch", "invalid host_name argument")
        named_rec = index.hosts_by_name.get(host_name)
        if host_rec is not None and host_rec.host_name != host_name:
            raise ExplainHunkError(
                "host_mismatch",
                "supplied host_name disagrees with host inventory entry matching goal-diff host key",
            )
        if named_rec is not None and named_rec.host_key is not None and named_rec.host_key != loaded_diff.host:
            raise ExplainHunkError(
                "host_mismatch",
                "supplied host_name maps to a different host_key than goal-diff host",
            )
        if host_rec is None:
            host_rec = named_rec

    if platform is not None and (not isinstance(platform, str) or not platform or _has_control_chars(platform)):
        raise ExplainHunkError("host_mismatch", "invalid platform argument")
    if supervisor is not None and (not isinstance(supervisor, str) or not supervisor or _has_control_chars(supervisor)):
        raise ExplainHunkError("host_mismatch", "invalid supervisor argument")

    effective_host_name = host_name or (host_rec.host_name if host_rec is not None else None)
    merged_users: dict[str, HostUser] = {}
    if host_rec is not None:
        merged_users.update(host_rec.users)
    if host_users:
        merged_users.update(host_users)

    # 4. Select hunks & resolve each deterministically.
    selected = _select_diff_hunks(
        loaded_diff,
        hunk_index=hunk_index,
        hunk_indices=hunk_indices,
        selector=selector,
        selectors=selectors,
        select_all=select_all,
    )

    explanations: list[HunkExplanation] = []
    for href in selected:
        exp = _resolve_single_hunk(
            href,
            index,
            host_rec=host_rec,
            effective_host_name=effective_host_name,
            effective_host_users=merged_users,
            effective_platform=platform,
            effective_supervisor=supervisor,
            from_baseline=False,
        )
        # For removals or domain retreats absent from current tree, consult baseline tree if supplied.
        if (
            exp.status == "unresolved"
            and baseline_index is not None
            and exp.unresolved_reason
            not in (
                "host_unbound",
                "removed_entry_still_present_in_site_model",
                "removed_domain_still_present_in_site_model",
            )
            and (href.operation == "remove" or (href.operation == "coverage-change" and href.new_coverage == "undeclared"))
        ):
            base_host_rec = baseline_index.hosts_by_key.get(loaded_diff.host) or (
                baseline_index.hosts_by_name.get(effective_host_name) if effective_host_name else None
            )
            base_users = dict(merged_users)
            if base_host_rec is not None:
                for k, v in base_host_rec.users.items():
                    base_users.setdefault(k, v)
            base_exp = _resolve_single_hunk(
                href,
                baseline_index,
                host_rec=base_host_rec,
                effective_host_name=effective_host_name or (base_host_rec.host_name if base_host_rec else None),
                effective_host_users=base_users,
                effective_platform=platform,
                effective_supervisor=supervisor,
                from_baseline=True,
            )
            if base_exp.status == "resolved" or base_exp.unresolved_reason == "rendered_entry_mismatch":
                exp = base_exp
        explanations.append(exp)

    return ExplainHunkResult(
        host=loaded_diff.host,
        host_id=effective_host_name,
        host_file=host_rec.source_file if host_rec is not None else None,
        host_line=host_rec.source_line if host_rec is not None else None,
        goal_diff_sha256=loaded_diff.goal_diff_sha256,
        baseline_goal_sha256=loaded_diff.baseline_goal_sha256,
        proposed_goal_sha256=loaded_diff.proposed_goal_sha256,
        site_lock_sha256=index.site_lock_sha256,
        total_hunks_in_diff=len(loaded_diff.hunks),
        explanations=tuple(explanations),
    )


# ---------------------------------------------------------------------------
# Standalone CLI (`python -m tendcf.explain_hunk`)
# ---------------------------------------------------------------------------


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m tendcf.explain_hunk",
        description=(
            "Compile-side D44/§9.5 explain-hunk provenance query engine "
            "(DC-3 untrusted advisory output; never mutates wire artifacts)."
        ),
    )
    parser.add_argument("--site", required=True, help="Site Model root directory")
    parser.add_argument("--diff", required=True, help="Path to canonical goal-diff.json")
    parser.add_argument(
        "--hunk",
        action="append",
        default=[],
        help="Target hunk selector (<domain>:<entry_id>, <domain>:<kind>:<entry_id>, or key_path); repeatable",
    )
    parser.add_argument(
        "--hunk-index",
        action="append",
        type=int,
        default=[],
        help="Target 0-based canonical hunk index; repeatable",
    )
    parser.add_argument(
        "--all",
        action="store_true",
        dest="select_all",
        help="Explain every hunk in goal-diff.json",
    )
    parser.add_argument(
        "--plain",
        action="store_true",
        help="Emit human-readable plain text instead of canonical JSON",
    )
    parser.add_argument(
        "--pretty",
        action="store_true",
        help="Emit pretty-printed JSON instead of compact RFC 8785 canonical JSON",
    )
    parser.add_argument("--host", default=None, help="Logical host name (required to bind host-dependent hunks)")
    parser.add_argument("--platform", default=None, help="Optional host platform filter (darwin | linux)")
    parser.add_argument("--supervisor", default=None, help="Optional host supervisor (launchd | systemd | runit | nixos)")
    parser.add_argument(
        "--user-home",
        action="append",
        default=[],
        help="Host user inventory `[slot=]owner:group:/abs/home` for user-scope.yml resolution",
    )
    parser.add_argument("--site-shared", default=None, help="Optional site-shared recipes directory")
    parser.add_argument("--site-lock", default=None, help="Optional explicit site.lock path")
    parser.add_argument("--input-cache", default=None, help="Optional verified offline foreign input cache")
    parser.add_argument(
        "--override-input",
        action="append",
        default=[],
        help="Optional dev-only foreign input override `<ns>=<dir>` (requires site.lock)",
    )
    parser.add_argument(
        "--baseline-site",
        default=None,
        help="Optional baseline Site Model directory for tracing removed hunks/domains",
    )
    parser.add_argument(
        "--expected-diff-sha256",
        default=None,
        help="Verify goal-diff canonical SHA-256 digest (`sha256:<64hex>`); fail closed on mismatch",
    )
    parser.add_argument(
        "--expected-baseline-sha256",
        default=None,
        help="Verify baseline_sha256 digest (`sha256:<64hex>`); fail closed on mismatch",
    )
    parser.add_argument(
        "--expected-proposed-sha256",
        default=None,
        help="Verify proposed_sha256 digest (`sha256:<64hex>`); fail closed on mismatch",
    )
    parser.add_argument(
        "--schemas-dir",
        default=None,
        help="Optional explicit tendcf schema/ directory",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)

    try:
        schemas = Schemas(Path(args.schemas_dir)) if args.schemas_dir else None
    except SiteModelError:
        sys.stderr.write("explain-hunk: ERROR: schema_unavailable\n")
        return EXIT_ERROR

    try:
        host_users = parse_user_home_flags(args.user_home) if args.user_home else None
    except UserScopeError:
        sys.stderr.write("explain-hunk: ERROR: site_invalid: invalid --user-home specification\n")
        return EXIT_ERROR

    override_map: dict[str, str] = {}
    for spec in args.override_input:
        if "=" not in spec:
            sys.stderr.write("explain-hunk: ERROR: site_invalid: --override-input must be <ns>=<dir>\n")
            return EXIT_ERROR
        ns, path_str = spec.split("=", 1)
        override_map[ns] = path_str

    try:
        result = explain_hunks(
            args.site,
            args.diff,
            hunk_indices=args.hunk_index or None,
            selectors=args.hunk or None,
            select_all=args.select_all,
            host_name=args.host,
            platform=args.platform,
            supervisor=args.supervisor,
            host_users=host_users,
            expected_diff_sha256=args.expected_diff_sha256,
            expected_baseline_sha256=args.expected_baseline_sha256,
            expected_proposed_sha256=args.expected_proposed_sha256,
            site_shared_dir=args.site_shared,
            site_lock_path=args.site_lock,
            input_cache=args.input_cache,
            overrides=override_map or None,
            baseline_site=args.baseline_site,
            schemas=schemas,
        )
    except ExplainHunkError as exc:
        sys.stderr.write(f"explain-hunk: ERROR: {exc.code}: {_sanitize_diagnostic_text(exc.detail)}\n")
        return EXIT_ERROR

    if args.plain:
        sys.stdout.write(result.to_plain_text())
    elif args.pretty:
        sys.stdout.write(json.dumps(result.to_dict(), indent=2, sort_keys=True) + "\n")
    else:
        sys.stdout.write(result.to_canonical_json().decode("utf-8") + "\n")

    return result.exit_code


if __name__ == "__main__":
    raise SystemExit(main())
