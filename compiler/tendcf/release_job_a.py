"""Job A release-compilation runner and deterministic policy-tree packager (Step 6e).

Implements the untrusted, zero-secret compile half of the two-job release split
(`docs/architecture/change-process.md` §3/§6, `docs/architecture/plugin-layout.md` §4):
  - Runs strictly in release mode (refuses `--override-input`, `--tendcf`, and `$TENDCF_DIR`).
  - Compiles every host declared in the site's fleet manifest using pinned inputs only.
  - Packages `policy/` into a deterministic, bit-for-bit reproducible POSIX ustar tarball
    (`targets/policy-tree.tar`, `mtime=0`, `uid=0`, `gid=0`, sorted POSIX paths, refusing
    symlinks and non-regular files).
  - Emits canonical RFC 8785 JCS `targets/<slug>.goal.json` files and unsigned
    `job-a-manifest.json` conforming to `schema/job-a-manifest.schema.json`.
  - Holds ZERO signing keys, computes ZERO reviewed preview diffs, and signs NOTHING.
"""

from __future__ import annotations

import argparse
import errno
import fcntl
import functools
import hashlib
import io
import json
import os
import posixpath
import re
import secrets
import shutil
import stat
import sys
import tarfile
import tempfile
from collections.abc import Callable, Iterator, Mapping, Sequence
from contextlib import suppress
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import rfc8785
import yaml

from .compile import SUPERVISORS, CompileError, HostSpec, compile_host
from .input_cache import InputCacheError, _assert_no_fd_acls, assert_isolated_input_cache_path
from .lockfile import LockfileError, load_site_lock, open_trusted_dir_fd
from .nix_subset import NixSubsetError, validate_closure
from .plugins import PluginError, in_tree_tendcf_for_file, load_plugin
from .sitemodel import (
    SCHEMA_FOR,
    SITE_FILES,
    Document,
    Schemas,
    SiteModel,
    SiteModelError,
    _opaque_token,
    validate_site_model,
)
from .user_scope import (
    MAX_RELEASE_V11_TOTAL_BYTES,
    HostUser,
    PinnedOutputDir,
    ReleaseV11Budget,
    UserScopeError,
    atomic_write_rel_nofollow,
    parse_host_users_mapping,
)

try:  # POSIX only; without it a user-owned executable cannot be sealed and is refused
    import fcntl
except ImportError:  # pragma: no cover
    fcntl = None  # type: ignore[assignment]

GIT_HASH_RE = re.compile(r"^(?:[0-9a-f]{40}|[0-9a-f]{64})\Z")
RUN_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}\Z")
TARGET_SLUG_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z")
ED25519_KEY_RE = re.compile(r"^ed25519:[0-9a-f]{64}\Z")
DEFAULT_NIX_ENTRY = "site.nix"
SHA256_PIN_RE = re.compile(r"^sha256:[0-9a-f]{64}\Z")

# E7/E8 pilot recipe-set limits (bounded walk; every bound is a fail-closed refusal).
MAX_SITE_TREE_ENTRIES = 20_000
MAX_SITE_TREE_DEPTH = 32
MAX_SITE_TREE_BYTES = 1 << 30
MAX_RECIPE_FILE_BYTES = 4 * 1024 * 1024
MAX_NIX_EXECUTABLE_BYTES = 1 << 30
MAX_YAML_INPUT_BYTES = 32 * 1024 * 1024
SITE_TREE_SKIP_ROOT_NAMES = frozenset({".git"})
_FORBIDDEN_RECIPE_NAMES = frozenset({"flake.nix", "flake.lock"})
# The offline policy Job A requires of the Nix evaluator argv (docs/architecture/plugin-layout.md §4 item 3).
REQUIRED_NO_NETWORK_OPTIONS: Mapping[str, str] = {
    "restrict-eval": "true",
    "allow-import-from-derivation": "false",
    "allowed-uris": "",
    "allow-unsafe-native-code-during-evaluation": "false",
}
NO_NETWORK_POLICY_ID = "tendcf-nix-eval-offline/v1"
DIAGNOSTIC_MAX_CHARS = 2048


# --- L6: typed, closed-vocabulary diagnostics ------------------------------------------------------
# What may be shown to an operator or a CI log is decided by membership in these closed sets and by
# integers, never by the shape of free text. `public_diagnostic` renders ONLY from the typed fields of a
# `ReleaseJobAError`; a message that does not decode into them is suppressed.

DIAGNOSTIC_CODES = frozenset(
    {
        "device_trust_invalid", "fleet_manifest_invalid", "job_a_cli_usage_error", "job_a_compile_failed",
        "job_a_unexpected_error", "nix_entry_invalid", "nix_eval_failed", "nix_eval_interrupted",
        "nix_eval_invalid_json", "nix_eval_output_limit", "nix_eval_timeout", "nix_executable_changed_during_evaluation",
        "nix_executable_digest_mismatch", "nix_executable_invalid", "nix_executable_pin_invalid",
        "nix_no_network_policy_unverified", "nix_no_network_policy_violated", "nix_recipe_invalid",
        "nix_site_model_invalid", "nix_site_model_load_failed", "output_write_failed", "pinned_read_failed",
        "policy_tree_unreadable", "provenance_out_invalid", "recipe_tree_changed_during_evaluation",
        "recipe_tree_digest_mismatch", "recipe_tree_pin_invalid", "relpath_invalid", "schemas_load_failed",
        "site_lock_load_failed", "site_model_schema_invalid", "v11_budget_invalid", "yaml_site_model_load_failed",
    }
)
DIAGNOSTIC_REASONS = frozenset(
    {
        # site dir / load / compile classification
        "permission_denied", "missing_site_dir", "os_error", "symlink_site_dir", "site_dir_not_directory",
        "site_dir_open_failed", "plugin_load_failed", "lockfile_error", "site_model_error", "load_failed",
        "v11_budget_exceeded", "user_scope_error", "input_cache_error", "compile_error", "value_error",
        # fleet manifest
        "device_trust_path_invalid", "duplicate_host_key_or_slug", "host_invalid", "host_key_invalid",
        "host_not_object", "hosts_missing", "platform_invalid", "supervisor_unsupported", "target_slug_invalid",
        "unparseable", "unreadable", "users_invalid",
        # executable identity
        "changed", "mutable_parent", "not_absolute", "not_a_path", "not_executable_regular_file", "too_large",
        "traversal", "untrusted_owner", "untrusted_path_component", "writable",
        # recipe set / Nix subset
        "entry_missing", "recipe_set_symlink", "recipe_set_special_file", "foreign_recipe_flake",
        "recipe_set_too_large", "recipe_set_too_deep", "recipe_set_unsafe_name", "recipe_set_unreadable",
        "recipe_file_too_large", "recipe_tree_changed", "foreign_recipe_source", "recipe_dynamic_construct",
        "recipe_path_escape", "recipe_lex_error", "recipe_import_unresolved", "recipe_closure_too_large",
        "recipe_not_utf8", "recipe_builtin_not_allowed",
        # evaluated model shape
        "expected_object", "expected_section_object", "missing_sections", "unknown_sections",
        # outputs and pinned reads
        "goal_file", "blob", "tree", "policy_tar", "manifest", "output_dir", "output_dir_changed_identity",
        "output_subdir_changed_identity", "output_replaced", "not_regular", "root_open",
        # policy tarball
        "changed_during_tar", "file_open", "non_regular", "no_regular_files", "open", "subdir_open", "symlink",
        "unsafe_name",
        # provenance sidecar
        "path", "parent_missing", "parent_not_directory", "destination_unreadable", "symlink_destination",
        "destination_not_regular", "destination_multiply_linked", "inside_output_dir", "output_dir_unreadable",
        "parent_segment", "output_dir_parent_segment", "output_dir_path", "write_failed",
        # path confinement, locks, budgets, YAML inputs
        "not_confined", "input_missing", "input_not_regular", "input_too_large", "input_unreadable",
        "user_scope_wrong_casing", "invalid max_total_bytes",
    }
)
DIAGNOSTIC_PHRASES = frozenset(
    {
        "--frontend nix requires an explicit --nix-instantiate",
        "--nix-instantiate and custom --nix-entry require --frontend nix",
        "Job A release compilation forbids $TENDCF_DIR override (D46 Activation step 7 / F9)",
        "--site-repo must be an https:// URL",
        "--head-commit and --head-tree must be 40- or 64-hex git hashes",
        "invalid --job-a-run-id",
        "invalid --input-cache",
        "unsupported Job A frontend",
        "Nix digest pins require --frontend nix",
        "--provenance-out requires --frontend nix",
        "site.lock missing required 'tendcf' pin",
        "Job A must run from an in-tree tendcf checkout containing schema/ and policy/",
    }
)
# --- structured schema findings ----------------------------------------------------------------------
# `opaque_schema_finding` renders text; here that text is parsed back into a typed `SchemaFinding` whose
# every segment must come from a closed vocabulary: JSON-Schema keywords, JSON type names, Site Model
# section names, array indices, `*`, or a property / definition name DECLARED BY THE IN-TREE SCHEMAS
# (registered by `register_schema_vocabulary` from the `schema/` files, never from recipe data). Anything
# else (a host name, a path, a filename) makes the finding invalid and the diagnostic is suppressed.
SCHEMA_KEYWORDS = frozenset(
    {
        "$ref", "$dynamicRef", "additionalItems", "additionalProperties", "allOf", "anyOf", "const", "contains",
        "dependencies", "dependentRequired", "dependentSchemas", "else", "enum", "exclusiveMaximum",
        "exclusiveMinimum", "format", "if", "items", "maxContains", "maxItems", "maxLength", "maxProperties",
        "maximum", "minContains", "minItems", "minLength", "minProperties", "minimum", "multipleOf", "not",
        "oneOf", "pattern", "patternProperties", "prefixItems", "properties", "propertyNames", "required",
        "then", "type", "unevaluatedItems", "unevaluatedProperties", "uniqueItems",
    }
)
SCHEMA_TYPE_NAMES = frozenset({"array", "boolean", "integer", "null", "number", "object", "string"})
SCHEMA_SECTION_NAMES = frozenset({*SCHEMA_FOR, "user_scope"})
_SCHEMA_NAMES: set[str] = set()  # sanitized names the in-tree schemas declare; grows only from schema files
_SEG_RE = re.compile(r"\*|[A-Za-z0-9._#$@?-]{1,64}")
_FINDING_PARSE_RE = re.compile(
    r"^site-model#(?P<section>[a-z_]{1,32}): /(?P<pointer>[^ ]{0,400}): schema_violation \((?P<keyword>[A-Za-z0-9_$]{1,40})\) "
    r"schema=/(?P<schema>[^ ]{0,400})(?: (?P<extra>expected|missing)=(?P<names>[^ ]{0,200}))?\Z"
)
MAX_FINDING_SEGMENTS = 64


def register_schema_vocabulary(schemas: Schemas) -> None:
    """Add the names the in-tree schemas declare (properties, `$defs`, `required` entries) to the closed vocabulary."""

    def walk(node: Any) -> None:
        if isinstance(node, dict):
            for key, value in node.items():
                if key in ("properties", "patternProperties", "$defs", "definitions", "dependentSchemas",
                           "dependentRequired") and isinstance(value, dict):
                    _SCHEMA_NAMES.update(_opaque_token(k) for k in value)
                elif key == "required" and isinstance(value, list):
                    _SCHEMA_NAMES.update(_opaque_token(k) for k in value if isinstance(k, str))
                walk(value)
        elif isinstance(node, list):
            for item in node:
                walk(item)

    for schema in schemas.schemas.values():
        walk(schema)


def _segment_ok(seg: Any, *, names: frozenset[str]) -> bool:
    if isinstance(seg, bool):
        return False
    if isinstance(seg, int):
        return 0 <= seg <= 999_999
    return isinstance(seg, str) and (seg == "*" or seg in names or seg in SCHEMA_KEYWORDS)


@dataclass(frozen=True)
class SchemaFinding:
    """One schema violation as closed-vocabulary fields only (no free text).

    `pointer` / `schema_pointer` segments are array indices (`int`), `*` or a
    name from the closed vocabulary; `keyword` is a JSON-Schema keyword;
    `expected` are JSON type names and `missing` are schema-declared property
    names. `is_valid()` is what the diagnostic renderer demands; construction
    never trusts the caller, and `render()` is only reachable through it.
    """

    section: str
    keyword: str
    pointer: tuple[str | int, ...] = ()
    schema_pointer: tuple[str | int, ...] = ()
    expected: tuple[str, ...] = ()
    missing: tuple[str, ...] = ()

    def is_valid(self) -> bool:
        names = frozenset(_SCHEMA_NAMES)
        seqs = (self.pointer, self.schema_pointer, self.expected, self.missing)
        if not all(isinstance(q, tuple) and len(q) <= MAX_FINDING_SEGMENTS for q in seqs):
            return False
        return (
            isinstance(self.section, str) and self.section in SCHEMA_SECTION_NAMES
            and isinstance(self.keyword, str) and self.keyword in SCHEMA_KEYWORDS
            and all(_segment_ok(seg, names=names) for seg in self.pointer)
            and all(_segment_ok(seg, names=names) for seg in self.schema_pointer)
            and all(isinstance(t, str) and t in SCHEMA_TYPE_NAMES for t in self.expected)
            and all(isinstance(m, str) and m in names for m in self.missing)
            and not (self.expected and self.missing)
        )

    def render(self) -> str | None:
        if not self.is_valid():
            return None
        text = (
            f"site-model#{self.section}: /{'/'.join(str(p) for p in self.pointer)}: "
            f"schema_violation ({self.keyword}) schema=/{'/'.join(str(p) for p in self.schema_pointer)}"
        )
        if self.expected:
            text += " expected=" + ",".join(self.expected)
        elif self.missing:
            text += " missing=" + ",".join(self.missing)
        return text

    @classmethod
    def parse(cls, text: str) -> SchemaFinding | None:
        """Parse one `opaque_schema_finding` line; `None` unless it decodes AND validates against the vocabulary."""
        if not isinstance(text, str):
            return None
        m = _FINDING_PARSE_RE.match(text)
        if m is None:
            return None

        def segs(raw: str) -> tuple[str | int, ...] | None:
            if raw == "":
                return ()
            out: list[str | int] = []
            for part in raw.split("/"):
                if part.isascii() and part.isdigit() and len(part) <= 6:
                    out.append(int(part))
                elif _SEG_RE.fullmatch(part):
                    out.append(part)
                else:
                    return None
            return tuple(out)

        pointer, schema_pointer = segs(m.group("pointer")), segs(m.group("schema"))
        if pointer is None or schema_pointer is None:
            return None
        names = tuple(m.group("names").split(",")) if m.group("names") else ()
        finding = cls(
            section=m.group("section"),
            keyword=m.group("keyword"),
            pointer=pointer,
            schema_pointer=schema_pointer,
            expected=names if m.group("extra") == "expected" else (),
            missing=names if m.group("extra") == "missing" else (),
        )
        return finding if finding.is_valid() else None


def schema_findings_from_problems(problems: Sequence[str], *, limit: int = 5) -> tuple[SchemaFinding, ...] | None:
    """Typed findings for the first `limit` `validate_site_model(opaque=True)` lines; `None` if any is not representable."""
    out: list[SchemaFinding] = []
    for line in problems[:limit]:
        finding = SchemaFinding.parse(line)
        if finding is None:
            return None
        out.append(finding)
    return tuple(out)


_MESSAGE_RE = re.compile(
    r"^REFUSED: (?P<code>[a-z][a-z0-9_]{0,63})(?: \((?P<inner>[^()]{1,200})\))?"
    r"(?: (?P<kind>target_index|fleet_index)=(?P<index>[0-9]{1,6}))?\Z"
)
_EXIT_RE = re.compile(r"^exit (?P<rc>[0-9]{1,3})\Z")


def _findings_valid(findings: Any) -> bool:
    """A non-empty tuple of at most five `SchemaFinding`s that each validate against the closed vocabulary."""
    return (
        isinstance(findings, tuple)
        and 0 < len(findings) <= 5
        and all(isinstance(f, SchemaFinding) and f.is_valid() for f in findings)
    )


class ReleaseJobAError(ValueError):
    """Job A release compilation or deterministic packaging failed closed.

    Carries typed diagnostic fields (`code`, `reasons`, `index`/`index_kind`,
    `exit_code`, `phrase`, `findings`). They are validated against the closed
    vocabularies above; a field that is not in them is dropped, never kept.
    Raisers may pass them explicitly or let the constructor decode a message
    whose entire text is an exact rendering of such fields. Free text decodes
    into nothing, and `render_public()` then returns `None`.
    """

    def __init__(
        self,
        message: str = "",
        *,
        code: str | None = None,
        reasons: tuple[str, ...] = (),
        index: int | None = None,
        index_kind: str | None = None,
        exit_code: int | None = None,
        phrase: str | None = None,
        findings: tuple[SchemaFinding, ...] | None = None,
    ) -> None:
        super().__init__(message)
        self.code: str | None = None
        self.reasons: tuple[str, ...] = ()
        self.index: int | None = None
        self.index_kind: str | None = None
        self.exit_code: int | None = None
        self.phrase: str | None = None
        self.findings: tuple[SchemaFinding, ...] | None = None
        if code is not None or phrase is not None or findings is not None:
            self._adopt(code, reasons, index, index_kind, exit_code, phrase, findings)
        elif isinstance(message, str):
            self._decode(message)

    def _adopt(
        self, code: str | None, reasons: tuple[str, ...], index: int | None, index_kind: str | None,
        exit_code: int | None, phrase: str | None, findings: tuple[SchemaFinding, ...] | None,
    ) -> None:
        if findings is not None:
            # all-or-nothing: one malformed finding (or a non-tuple collection) suppresses the WHOLE error, so an
            # approved code or phrase passed alongside it is never rendered either
            if not _findings_valid(findings):
                return
            self.findings = findings
        if phrase is not None and phrase in DIAGNOSTIC_PHRASES:
            self.phrase = phrase
        if code is not None and code in DIAGNOSTIC_CODES and all(r in DIAGNOSTIC_REASONS for r in reasons):
            self.code = code
            self.reasons = tuple(reasons)
            if isinstance(exit_code, int) and not isinstance(exit_code, bool) and 0 <= exit_code <= 999:
                self.exit_code = exit_code
            if (
                isinstance(index, int) and not isinstance(index, bool) and 0 <= index <= 999_999
                and index_kind in ("target_index", "fleet_index")
            ):
                self.index, self.index_kind = index, index_kind

    def _decode(self, message: str) -> None:
        if message.startswith("REFUSED: ") and message[len("REFUSED: "):] in DIAGNOSTIC_PHRASES:
            self.phrase = message[len("REFUSED: "):]
            return
        m = _MESSAGE_RE.match(message)
        if m is None:
            return
        reasons: list[str] = []
        exit_code: int | None = None
        inner = m.group("inner")
        if inner is not None:
            if inner in DIAGNOSTIC_REASONS:
                reasons = [inner]
            elif (em := _EXIT_RE.match(inner)) is not None:
                exit_code = int(em.group("rc"))
            else:
                reasons = inner.split(", ")
        self._adopt(
            m.group("code"), tuple(reasons), int(m.group("index")) if m.group("index") else None,
            m.group("kind"), exit_code, None, None,
        )

    def render_public(self) -> str | None:
        """The only text that may leave the process, built from the validated typed fields; `None` if there are none."""
        if self.findings is not None:
            # the attribute is mutable: re-validate type and content here, before any renderer is dispatched
            if not _findings_valid(self.findings):
                return None
            rendered = [f.render() for f in self.findings]
            if any(r is None for r in rendered):
                return None
            text = "REFUSED: Site Model schema validation failed: " + "; ".join(r for r in rendered if r is not None)
            return text if len(text) <= DIAGNOSTIC_MAX_CHARS else None
        if self.phrase is not None:
            return f"REFUSED: {self.phrase}"
        if self.code is None:
            return None
        text = f"REFUSED: {self.code}"
        if self.exit_code is not None:
            text += f" (exit {self.exit_code})"
        elif self.reasons:
            text += " (" + ", ".join(self.reasons) + ")"
        if self.index is not None and self.index_kind is not None:
            text += f" {self.index_kind}={self.index}"
        return text


@dataclass(frozen=True)
class FleetHostEntry:
    host: str
    platform: str
    supervisor: str
    host_key: str
    device_trust_relpath: str
    target_slug: str
    users: Mapping[str, HostUser] = field(default_factory=dict)


def _validate_confined_relpath(raw_path: Any, *, label: str) -> str:
    if not isinstance(raw_path, str) or not raw_path or raw_path.startswith("/") or "\\" in raw_path or "\x00" in raw_path:
        raise ReleaseJobAError("REFUSED: relpath_invalid (not_confined)")
    parts = raw_path.split("/")
    if any(p in ("", ".", "..") for p in parts):
        raise ReleaseJobAError("REFUSED: relpath_invalid (traversal)")
    return "/".join(parts)


def _read_regular_file_pinned(root_dir: Path, relpath: str, *, max_bytes: int, label: str) -> bytes:
    """Read a regular non-symlink file strictly under `root_dir` via step-by-step pinned `O_NOFOLLOW` dir-fds (`M2`)."""
    clean_rel = _validate_confined_relpath(relpath, label=label)
    parts = clean_rel.split("/")
    dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    file_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        cur_fd = os.open(os.fspath(root_dir), dir_flags)
    except OSError:
        raise ReleaseJobAError("REFUSED: pinned_read_failed (root_open)") from None
    try:
        for part in parts[:-1]:
            nxt = os.open(part, dir_flags, dir_fd=cur_fd)
            os.close(cur_fd)
            cur_fd = nxt
        file_fd = os.open(parts[-1], file_flags, dir_fd=cur_fd)
        try:
            st = os.fstat(file_fd)
            if not stat.S_ISREG(st.st_mode):
                raise ReleaseJobAError("REFUSED: pinned_read_failed (not_regular)")
            if st.st_size > max_bytes:
                raise ReleaseJobAError("REFUSED: pinned_read_failed (too_large)")
            chunks: list[bytes] = []
            total = 0
            while True:
                buf = os.read(file_fd, 65536)
                if not buf:
                    break
                total += len(buf)
                if total > max_bytes:
                    raise ReleaseJobAError("REFUSED: pinned_read_failed (too_large)")
                chunks.append(buf)
            return b"".join(chunks)
        finally:
            os.close(file_fd)
    except ReleaseJobAError:
        raise
    except OSError:
        raise ReleaseJobAError("REFUSED: pinned_read_failed (os_error)") from None
    finally:
        os.close(cur_fd)


def _build_deterministic_policy_tar_bytes(policy_dir: Path) -> bytes:
    """Package `policy_dir` into deterministic ustar tarball bytes via pinned dir-fds (`M2`)."""
    dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    file_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        root_fd = os.open(os.fspath(policy_dir), dir_flags)
    except OSError:
        raise ReleaseJobAError("REFUSED: policy_tree_unreadable (open)") from None

    # Collect (posix_rel, is_dir, mode, bytes_or_none) strictly through pinned dir-fds.
    entries: list[tuple[str, bool, int, bytes | None]] = []

    def _walk_fd(dir_fd: int, rel_prefix: str) -> None:
        names = sorted(os.listdir(dir_fd))
        for name in names:
            if name in (".", "..") or "\x00" in name or "/" in name:
                raise ReleaseJobAError("REFUSED: policy_tree_unreadable (unsafe_name)")
            rel = f"{rel_prefix}/{name}" if rel_prefix else name
            st = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
            if stat.S_ISLNK(st.st_mode):
                raise ReleaseJobAError("REFUSED: policy_tree_unreadable (symlink)")
            if stat.S_ISDIR(st.st_mode):
                entries.append((rel, True, 0o755, None))
                try:
                    sub_fd = os.open(name, dir_flags, dir_fd=dir_fd)
                except OSError:
                    raise ReleaseJobAError("REFUSED: policy_tree_unreadable (subdir_open)") from None
                try:
                    _walk_fd(sub_fd, rel)
                finally:
                    os.close(sub_fd)
            elif stat.S_ISREG(st.st_mode):
                try:
                    file_fd = os.open(name, file_flags, dir_fd=dir_fd)
                except OSError:
                    raise ReleaseJobAError("REFUSED: policy_tree_unreadable (file_open)") from None
                try:
                    fst = os.fstat(file_fd)
                    if not stat.S_ISREG(fst.st_mode):
                        raise ReleaseJobAError("REFUSED: policy_tree_unreadable (changed_during_tar)")
                    mode = 0o755 if (fst.st_mode & 0o111) else 0o644
                    chunks: list[bytes] = []
                    while True:
                        chunk = os.read(file_fd, 65536)
                        if not chunk:
                            break
                        chunks.append(chunk)
                    data = b"".join(chunks)
                finally:
                    os.close(file_fd)
                entries.append((rel, False, mode, data))
            else:
                raise ReleaseJobAError("REFUSED: policy_tree_unreadable (non_regular)")

    try:
        _walk_fd(root_fd, "")
    finally:
        os.close(root_fd)

    if not any(not is_dir for _, is_dir, _, _ in entries):
        raise ReleaseJobAError("REFUSED: policy_tree_unreadable (no_regular_files)")

    entries.sort(key=lambda item: item[0])
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.USTAR_FORMAT) as tf:
        for rel, is_dir, mode, data in entries:
            arcname = f"policy/{rel}"
            info = tarfile.TarInfo(name=arcname)
            info.uid = 0
            info.gid = 0
            info.uname = ""
            info.gname = ""
            info.mtime = 0
            info.mode = mode
            if is_dir:
                info.type = tarfile.DIRTYPE
                info.size = 0
                tf.addfile(info)
            else:
                assert data is not None
                info.type = tarfile.REGTYPE
                info.size = len(data)
                tf.addfile(info, io.BytesIO(data))

    return buf.getvalue()


def build_deterministic_policy_tar(policy_dir: Path, out_path: Path) -> tuple[int, str]:
    """Package `policy_dir` into a deterministic ustar tarball (`targets/policy-tree.tar`) via pinned dir-fds (`M2`)."""
    tar_bytes = _build_deterministic_policy_tar_bytes(policy_dir)
    try:
        atomic_write_rel_nofollow(out_path.parent, out_path.name, tar_bytes, mode=0o644)
    except OSError:
        raise ReleaseJobAError("REFUSED: output_write_failed (policy_tar, os_error)") from None
    return len(tar_bytes), "sha256:" + hashlib.sha256(tar_bytes).hexdigest()


def load_fleet_manifest(path: Path) -> tuple[FleetHostEntry, ...]:
    """Load fleet host specification JSON/YAML (`hosts: [{host, platform, supervisor, host_key, device_trust, target_slug?}]`)."""
    try:
        raw = path.read_bytes()
    except OSError:
        raise ReleaseJobAError("REFUSED: fleet_manifest_invalid (unreadable)") from None
    try:
        doc = yaml.safe_load(raw.decode("utf-8"))
    except Exception:  # noqa: BLE001
        # L6: parser errors echo input bytes and the private path.
        raise ReleaseJobAError("REFUSED: fleet_manifest_invalid (unparseable)") from None
    if not isinstance(doc, dict) or not isinstance(doc.get("hosts"), list) or not doc["hosts"]:
        raise ReleaseJobAError("REFUSED: fleet_manifest_invalid (hosts_missing)")

    entries: list[FleetHostEntry] = []
    seen_hosts: set[str] = set()
    seen_keys: set[str] = set()
    seen_slugs: set[str] = set()
    for idx, item in enumerate(doc["hosts"]):
        if not isinstance(item, dict):
            raise ReleaseJobAError(f"REFUSED: fleet_manifest_invalid (host_not_object) fleet_index={idx}")
        host = item.get("host")
        platform = item.get("platform")
        supervisor = item.get("supervisor")
        host_key = item.get("host_key")
        trust_raw = item.get("device_trust")
        slug_raw = item.get("target_slug")
        if not isinstance(host, str) or not host:
            raise ReleaseJobAError(f"REFUSED: fleet_manifest_invalid (host_invalid) fleet_index={idx}")
        if not isinstance(platform, str) or not platform:
            raise ReleaseJobAError(f"REFUSED: fleet_manifest_invalid (platform_invalid) fleet_index={idx}")
        if supervisor not in SUPERVISORS:
            raise ReleaseJobAError(f"REFUSED: fleet_manifest_invalid (supervisor_unsupported) fleet_index={idx}")
        if not isinstance(host_key, str) or not ED25519_KEY_RE.match(host_key):
            raise ReleaseJobAError(f"REFUSED: fleet_manifest_invalid (host_key_invalid) fleet_index={idx}")
        try:
            trust_rel = _validate_confined_relpath(trust_raw, label="device_trust")
        except ReleaseJobAError:
            raise ReleaseJobAError(f"REFUSED: fleet_manifest_invalid (device_trust_path_invalid) fleet_index={idx}") from None
        slug = slug_raw if isinstance(slug_raw, str) and slug_raw else host
        if not TARGET_SLUG_RE.match(slug):
            raise ReleaseJobAError(f"REFUSED: fleet_manifest_invalid (target_slug_invalid) fleet_index={idx}")
        if host in seen_hosts or host_key in seen_keys or slug in seen_slugs:
            raise ReleaseJobAError("REFUSED: fleet_manifest_invalid (duplicate_host_key_or_slug)")
        seen_hosts.add(host)
        seen_keys.add(host_key)
        seen_slugs.add(slug)
        try:
            host_users = parse_host_users_mapping(
                item.get("users"), label=f"fleet.hosts[{idx}] ({host!r})"
            )
        except UserScopeError:
            raise ReleaseJobAError(f"REFUSED: fleet_manifest_invalid (users_invalid) fleet_index={idx}") from None
        entries.append(
            FleetHostEntry(
                host=host,
                platform=platform,
                supervisor=supervisor,
                host_key=host_key,
                device_trust_relpath=trust_rel,
                target_slug=slug,
                users=host_users,
            )
        )
    entries.sort(key=lambda e: e.target_slug)
    return tuple(entries)


def _exception_chain(exc: BaseException | None) -> list[BaseException]:
    """`exc` plus its `__cause__`/`__context__` ancestors (bounded, cycle-safe)."""
    chain: list[BaseException] = []
    while exc is not None and exc not in chain and len(chain) < 8:
        chain.append(exc)
        exc = exc.__cause__ or exc.__context__
    return chain


def _site_dir_failure_reason(site_dir: Path, exc: BaseException | None = None) -> str:
    """Classify why `site_dir` could not be opened (`L6`).

    Reads only exception classes and `lstat` results; returns a fixed opaque
    sub-reason, never the path or any exception text.
    """
    if any(isinstance(e, PermissionError) for e in _exception_chain(exc)):
        return "permission_denied"
    try:
        st = os.lstat(site_dir)
    except FileNotFoundError:
        return "missing_site_dir"
    except PermissionError:
        return "permission_denied"
    except OSError:
        return "os_error"
    if stat.S_ISLNK(st.st_mode):
        return "symlink_site_dir"
    if not stat.S_ISDIR(st.st_mode):
        return "site_dir_not_directory"
    return "site_dir_open_failed"


def _load_failure_reason(exc: BaseException) -> str:
    """Fixed opaque sub-reason for a Site Model load failure after the dir opened (`L6`).

    Reads only the exception class, never its text (which can carry private
    paths or input bytes).
    """
    if isinstance(exc, PluginError):
        return "plugin_load_failed"
    if isinstance(exc, LockfileError):
        return "lockfile_error"
    if isinstance(exc, SiteModelError):
        return "site_model_error"
    if isinstance(exc, OSError):
        return "os_error"
    return "load_failed"


def _compile_failure_reason(exc: BaseException) -> str:
    """Fixed opaque `L6` reason for a per-host compile-stage failure.

    The whole `__cause__`/`__context__` chain is classified by class and, for
    the v11 aggregate budget only, by the fixed phrase tendcf itself raises
    (`compile_host` flattens that error into a `CompileError` message). Messages
    are inspected, never echoed.
    """
    chain = _exception_chain(exc)
    # `CompileError` carries only message strings (no chained cause), so the v11
    # budget phrase is matched in every link; a recipe that forges the phrase can
    # only pick between two fixed reason codes.
    if any("aggregate v11 content size" in str(err) for err in chain):
        return "v11_budget_exceeded"
    if any(isinstance(err, UserScopeError) for err in chain):
        return "user_scope_error"
    if any(isinstance(err, InputCacheError) for err in chain):
        return "input_cache_error"
    if any(isinstance(err, LockfileError) for err in chain):
        return "lockfile_error"
    if any(isinstance(err, SiteModelError) for err in chain):
        return "site_model_error"
    if any(isinstance(err, CompileError) for err in chain):
        return "compile_error"
    return "value_error"


# --- shared bounded, non-blocking, no-follow descriptor I/O ---------------------------------------

_DIR_FLAGS = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
# O_NONBLOCK: opening a FIFO (or a device) must never block before `fstat` can refuse it.
_FILE_FLAGS = (
    os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0)
)
_TREE_ENTRY_BUDGET_LABEL = "recipe_set_too_large"


def _nix_recipe_refusal(reason: str) -> ReleaseJobAError:
    return ReleaseJobAError(f"REFUSED: nix_recipe_invalid ({reason})")


# --- E7/E8: pre-evaluation pilot recipe eligibility (immutable staged copy) ------------------------


def _walk_tree(root_fd: int, *, copy_fd: int | None = None, skip_git: bool = False) -> tuple[dict[str, str], set[str]]:
    """Walk a tree through pinned `O_NOFOLLOW|O_NONBLOCK` descriptors; return `(file digests, dir relpaths)`.

    Enumeration is incremental (`os.scandir`), so an oversized directory is
    refused as soon as the entry budget is exceeded, before anything is sorted
    or materialised. When `copy_fd` is given, every directory and regular file
    is also written (owner-only, exclusive create) under it from the very bytes
    that were hashed, so the digest names exactly what was copied.
    """
    files: dict[str, str] = {}
    dirs: set[str] = set()
    counters = {"entries": 0, "bytes": 0}

    def walk(dir_fd: int, out_fd: int | None, prefix: str, depth: int) -> None:
        if depth > MAX_SITE_TREE_DEPTH:
            raise _nix_recipe_refusal("recipe_set_too_deep")
        dup_fd = os.dup(dir_fd)
        try:
            with os.scandir(dup_fd) as it:
                for entry in it:
                    name = entry.name
                    counters["entries"] += 1
                    if counters["entries"] > MAX_SITE_TREE_ENTRIES:
                        raise _nix_recipe_refusal("recipe_set_too_large")
                    if "/" in name or "\x00" in name or name in (".", ".."):
                        raise _nix_recipe_refusal("recipe_set_unsafe_name")
                    try:
                        name.encode("utf-8")
                    except UnicodeEncodeError:
                        raise _nix_recipe_refusal("recipe_set_unsafe_name") from None
                    if skip_git and depth == 0 and name in SITE_TREE_SKIP_ROOT_NAMES:
                        continue
                    rel = f"{prefix}/{name}" if prefix else name
                    st = entry.stat(follow_symlinks=False)
                    if stat.S_ISLNK(st.st_mode):
                        raise _nix_recipe_refusal("recipe_set_symlink")
                    if stat.S_ISDIR(st.st_mode):
                        sub_fd = os.open(name, _DIR_FLAGS, dir_fd=dir_fd)
                        try:
                            sub_out: int | None = None
                            if out_fd is not None:
                                os.mkdir(name, 0o700, dir_fd=out_fd)
                                sub_out = os.open(name, _DIR_FLAGS, dir_fd=out_fd)
                            try:
                                dirs.add(rel)
                                walk(sub_fd, sub_out, rel, depth + 1)
                            finally:
                                if sub_out is not None:
                                    os.close(sub_out)
                        finally:
                            os.close(sub_fd)
                        continue
                    if not stat.S_ISREG(st.st_mode):
                        raise _nix_recipe_refusal("recipe_set_special_file")
                    if name in _FORBIDDEN_RECIPE_NAMES:
                        raise _nix_recipe_refusal("foreign_recipe_flake")
                    fd = os.open(name, _FILE_FLAGS, dir_fd=dir_fd)
                    try:
                        fst = os.fstat(fd)
                        if not stat.S_ISREG(fst.st_mode):
                            raise _nix_recipe_refusal("recipe_set_special_file")
                        out_file = -1
                        if out_fd is not None:
                            out_file = os.open(
                                name,
                                os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0),
                                0o400,
                                dir_fd=out_fd,
                            )
                        try:
                            digest = hashlib.sha256()
                            while True:
                                chunk = os.read(fd, 1 << 20)
                                if not chunk:
                                    break
                                counters["bytes"] += len(chunk)
                                if counters["bytes"] > MAX_SITE_TREE_BYTES:
                                    raise _nix_recipe_refusal("recipe_set_too_large")
                                digest.update(chunk)
                                if out_file >= 0:
                                    view = memoryview(chunk)
                                    while view:
                                        view = view[os.write(out_file, view) :]
                        finally:
                            if out_file >= 0:
                                os.close(out_file)
                    finally:
                        os.close(fd)
                    files[rel] = "sha256:" + digest.hexdigest()
        finally:
            os.close(dup_fd)

    try:
        walk(root_fd, copy_fd, "", 0)
    except ReleaseJobAError:
        raise
    except OSError:
        raise _nix_recipe_refusal("recipe_set_unreadable") from None
    return files, dirs


def _tree_digest(files: Mapping[str, str], dirs: set[str] | frozenset[str]) -> str:
    """Canonical tree pin: every regular file's digest AND every directory (an empty directory changes what
    `readDir`/`pathExists` observe, so it must change the pin)."""
    return "sha256:" + hashlib.sha256(rfc8785.dumps({"dirs": sorted(dirs), "files": dict(files)})).hexdigest()


@dataclass
class StagedRecipeTree:
    """The only tree the Nix evaluator may read: an owner-only, read-only copy of the validated bytes.

    `tree_sha256` is the digest of exactly the bytes copied (`E11` pinned recipe
    tree); `recipe_files` is the static import closure of the entry. `verify()`
    re-hashes the staged copy, so a change between validation, launch and
    completion is refused. The original site directory is never handed to Nix.
    """

    root: Path
    tree_sha256: str
    recipe_files: Mapping[str, str]
    entry_sha256: str
    file_count: int

    def verify(self) -> None:
        try:
            fd = os.open(self.root, _DIR_FLAGS)
        except OSError:
            raise _nix_recipe_refusal("recipe_tree_changed") from None
        try:
            files, dirs = _walk_tree(fd)
        finally:
            os.close(fd)
        if _tree_digest(files, dirs) != self.tree_sha256:
            raise ReleaseJobAError("REFUSED: recipe_tree_changed_during_evaluation")

    def cleanup(self) -> None:
        """Make the copy writable again and remove it (best effort; never raises)."""
        root = os.fspath(self.root)
        try:
            os.chmod(root, 0o700)
            for dirpath, dirnames, _ in os.walk(root):
                for d in dirnames:
                    with suppress(OSError):
                        os.chmod(os.path.join(dirpath, d), 0o700)
            shutil.rmtree(root, ignore_errors=True)
        except OSError:
            shutil.rmtree(root, ignore_errors=True)


def _seal_staged_dirs(root_fd: int, dirs: set[str]) -> None:
    for rel in sorted(dirs, key=lambda r: (-r.count("/"), r)):
        os.chmod(rel, 0o500, dir_fd=root_fd)
    os.fchmod(root_fd, 0o500)


def _stage_site_tree(site_fd: int, *, entry_relpath: str) -> StagedRecipeTree:
    """Copy the site tree (root `.git` excluded) into an immutable private staging dir and vet the recipes.

    Runs strictly before any Nix subprocess exists. Refuses, with fixed
    `nix_recipe_invalid (<reason>)` codes: symlinks and non-regular entries
    anywhere, `flake.nix`/`flake.lock`, bound overflow, a missing entry, and any
    recipe outside the pilot Nix subset (`nix_subset.validate_closure`: the full
    static import closure of the entry, extensionless imports included).
    """
    base = tempfile.mkdtemp(prefix="tendcf-jobA-recipes.")
    staged_ok = False
    root_fd = -1
    try:
        root_fd = os.open(base, _DIR_FLAGS)
        files, dirs = _walk_tree(site_fd, copy_fd=root_fd, skip_git=True)
        if entry_relpath not in files:
            raise _nix_recipe_refusal("entry_missing")

        def read(rel: str) -> bytes | None:
            if rel not in files:
                return None
            parts = rel.split("/")
            cur = os.dup(root_fd)
            try:
                for part in parts[:-1]:
                    nxt = os.open(part, _DIR_FLAGS, dir_fd=cur)
                    os.close(cur)
                    cur = nxt
                fd = os.open(parts[-1], _FILE_FLAGS, dir_fd=cur)
                try:
                    if not stat.S_ISREG(os.fstat(fd).st_mode):
                        raise _nix_recipe_refusal("recipe_set_special_file")
                    chunks: list[bytes] = []
                    total = 0
                    while True:
                        chunk = os.read(fd, 1 << 20)
                        if not chunk:
                            break
                        total += len(chunk)
                        if total > MAX_RECIPE_FILE_BYTES:
                            raise _nix_recipe_refusal("recipe_file_too_large")
                        chunks.append(chunk)
                    return b"".join(chunks)
                finally:
                    os.close(fd)
            finally:
                os.close(cur)

        try:
            closure = validate_closure(entry_relpath, read, lambda rel: rel in dirs, lambda rel: rel in files)
        except NixSubsetError as exc:
            raise _nix_recipe_refusal(exc.reason) from None
        _seal_staged_dirs(root_fd, dirs)
        staged = StagedRecipeTree(
            root=Path(base),
            tree_sha256=_tree_digest(files, dirs),
            recipe_files={rel: files[rel] for rel in sorted(closure)},
            entry_sha256=files[entry_relpath],
            file_count=len(files),
        )
        staged_ok = True
        return staged
    except ReleaseJobAError:
        raise
    except OSError:
        raise _nix_recipe_refusal("recipe_set_unreadable") from None
    finally:
        if root_fd >= 0:
            os.close(root_fd)
        if not staged_ok:
            StagedRecipeTree(Path(base), "", {}, "", 0).cleanup()


def _read_site_input_bytes(site_fd: int, name: str, *, max_bytes: int = MAX_YAML_INPUT_BYTES) -> bytes:
    """Read one Site Model input straight from the pinned site fd (`O_NOFOLLOW|O_NONBLOCK`, `fstat`-checked)."""
    code = "REFUSED: yaml_site_model_load_failed"
    try:
        fd = os.open(name, _FILE_FLAGS, dir_fd=site_fd)
    except FileNotFoundError:
        raise ReleaseJobAError(f"{code} (input_missing)") from None
    except OSError:
        raise ReleaseJobAError(f"{code} (input_not_regular)") from None  # ELOOP (symlink), EACCES, ...
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ReleaseJobAError(f"{code} (input_not_regular)")
        if st.st_size > max_bytes:
            raise ReleaseJobAError(f"{code} (input_too_large)")
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, 1 << 20)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise ReleaseJobAError(f"{code} (input_too_large)")
            chunks.append(chunk)
        return b"".join(chunks)
    except OSError:
        raise ReleaseJobAError(f"{code} (input_unreadable)") from None
    finally:
        os.close(fd)


def _assert_yaml_inputs_eligible(site_fd: int) -> None:
    """Early YAML gate: Site Model inputs must be regular non-symlink files (the loader re-checks through its own fd)."""
    for filename in (*SITE_FILES.values(), "user-scope.yml"):
        try:
            st = os.stat(filename, dir_fd=site_fd, follow_symlinks=False)
        except FileNotFoundError:
            continue  # the loader owns the missing-file refusal
        except OSError:
            raise ReleaseJobAError("REFUSED: yaml_site_model_load_failed (input_unreadable)") from None
        if not stat.S_ISREG(st.st_mode):
            raise ReleaseJobAError("REFUSED: yaml_site_model_load_failed (input_not_regular)")


# --- E11: Nix executable identity and the concrete no-network launch ------------------------------


def _check_sha256_pin(value: str | None, *, code: str) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str) or not SHA256_PIN_RE.match(value):
        raise ReleaseJobAError(f"REFUSED: {code}")
    return value


def _fd_exec_supported() -> bool:
    """Linux can execute an already-authenticated descriptor as `/proc/self/fd/<n>`."""
    return sys.platform.startswith("linux") and os.path.isdir("/proc/self/fd")


_MFD_EXEC = 0x0010  # `MFD_EXEC` (Linux >= 6.3); older kernels reject the flag with EINVAL
# Linux ABI values (`<linux/fcntl.h>`), used when this Python's `fcntl` does not export them (some builds omit them).
_F_ADD_SEALS = getattr(fcntl, "F_ADD_SEALS", 1033)
_F_GET_SEALS = getattr(fcntl, "F_GET_SEALS", 1034)
_REQUIRED_SEALS = (
    getattr(fcntl, "F_SEAL_WRITE", 0x0008)
    | getattr(fcntl, "F_SEAL_SHRINK", 0x0002)
    | getattr(fcntl, "F_SEAL_GROW", 0x0004)
    | getattr(fcntl, "F_SEAL_SEAL", 0x0001)
)


def _memfd_exec_supported() -> bool:
    """Linux with `/proc/self/fd`, `memfd_create` and file sealing: the means to freeze a user-owned executable."""
    return (
        _fd_exec_supported()
        and hasattr(os, "memfd_create")
        and hasattr(os, "MFD_ALLOW_SEALING")
        and fcntl is not None
    )


def _seal_executable_copy(src_fd: int) -> tuple[int, str]:
    """Copy `src_fd` into a kernel-sealed memfd and return `(memfd, "sha256:<hex of the bytes copied>")`.

    A file the current user owns can be `chmod`ed and rewritten in place by any
    process of that user, even inside a root-owned directory and even through a
    held descriptor, so neither the path nor the inode is a stable identity. The
    memfd is. The digest is taken from the exact bytes written, the memfd is
    sealed against write, shrink, grow and further sealing, all four seals are
    read back, and the sealed bytes are re-read and compared with the digest
    before the memfd is returned: afterwards no process can change what runs.
    """
    flags = os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING
    try:
        try:
            mfd = os.memfd_create("tendcf-nix", flags | _MFD_EXEC)
        except OSError as exc:
            if exc.errno != errno.EINVAL:
                raise
            mfd = os.memfd_create("tendcf-nix", flags)
    except OSError:
        raise ReleaseJobAError("REFUSED: nix_executable_invalid (unreadable)") from None
    try:
        digest = hashlib.sha256()
        total = 0
        while True:
            chunk = os.read(src_fd, 1 << 20)
            if not chunk:
                break
            total += len(chunk)
            if total > MAX_NIX_EXECUTABLE_BYTES:
                raise ReleaseJobAError("REFUSED: nix_executable_invalid (too_large)")
            digest.update(chunk)
            view = memoryview(chunk)
            while view:
                view = view[os.write(mfd, view):]
        required = _REQUIRED_SEALS
        fcntl.fcntl(mfd, _F_ADD_SEALS, required)
        if fcntl.fcntl(mfd, _F_GET_SEALS) & required != required:
            raise ReleaseJobAError("REFUSED: nix_executable_invalid (changed)")
        actual = "sha256:" + digest.hexdigest()
        again = hashlib.sha256()
        offset = 0
        while True:
            chunk = os.pread(mfd, 1 << 20, offset)
            if not chunk:
                break
            offset += len(chunk)
            again.update(chunk)
        if offset != total or "sha256:" + again.hexdigest() != actual:
            raise ReleaseJobAError("REFUSED: nix_executable_invalid (changed)")
        return mfd, actual
    except BaseException:
        os.close(mfd)
        raise


@dataclass
class NixExecutableIdentity:
    """The authenticated Nix executable: digest, resolved path and (Linux) the open descriptor it was hashed from.

    With `fd >= 0` the launch executes THAT object (`exec_fd`): a root-owned,
    non-writable inode, or (`sealed`) a kernel-sealed memfd copy of a user-owned
    executable whose bytes nobody can change any more. The owner must `close()`
    it. Without a descriptor, the launch is by path and
    `_authenticate_nix_executable` required a root-owned, non-writable file in an
    immutable (root-owned, non-writable) directory chain.
    """

    sha256: str
    real_path: str
    fd: int = -1
    sealed: bool = False  # `fd` is a kernel-sealed memfd copy of a user-owned executable

    @property
    def fd_bound(self) -> bool:
        return self.fd >= 0

    def rehash(self) -> str:
        """Digest of the executable object again, read from the pinned descriptor (detects in-place modification)."""
        digest = hashlib.sha256()
        offset = 0
        while True:
            chunk = os.pread(self.fd, 1 << 20, offset)
            if not chunk:
                break
            offset += len(chunk)
            if offset > MAX_NIX_EXECUTABLE_BYTES:
                raise ReleaseJobAError("REFUSED: nix_executable_changed_during_evaluation")
            digest.update(chunk)
        return "sha256:" + digest.hexdigest()

    def close(self) -> None:
        if self.fd >= 0:
            with suppress(OSError):
                os.close(self.fd)
            self.fd = -1


def _trusted_owner_ids() -> frozenset[int]:
    return frozenset({0, os.geteuid()}) if hasattr(os, "geteuid") else frozenset({0})


def _check_trusted_dir(path: str, owners: frozenset[int]) -> None:
    try:
        st = os.stat(path)
    except OSError:
        raise ReleaseJobAError("REFUSED: nix_executable_invalid (unreadable)") from None
    if not stat.S_ISDIR(st.st_mode):
        raise ReleaseJobAError("REFUSED: nix_executable_invalid (not_executable_regular_file)")
    if st.st_uid not in owners or ((st.st_mode & 0o022) and not (st.st_mode & stat.S_ISVTX)):
        raise ReleaseJobAError("REFUSED: nix_executable_invalid (untrusted_path_component)")


def _resolve_trusted_executable_path(spelled: str) -> str:
    """Resolve `spelled` hop by hop; every directory crossed and every symlink must be un-swappable by others.

    A directory is trusted when it is owned by root or the current user and is
    not group/world-writable (a sticky bit is accepted: `/tmp`, `/nix/store`).
    A symlink is trusted when owned by root or the current user. Anything else
    could let another account retarget the path between verification and exec.
    """
    owners = _trusted_owner_ids()
    checked: set[str] = set()
    pending = [p for p in spelled.split("/")[1:]][::-1]
    cur = "/"
    hops = 0
    _check_trusted_dir("/", owners)
    checked.add("/")
    while pending:
        name = pending.pop()
        if name in ("", "."):
            continue
        if name == "..":
            cur = posixpath.dirname(cur) or "/"
            continue
        if cur not in checked:
            _check_trusted_dir(cur, owners)
            checked.add(cur)
        nxt = posixpath.join(cur, name)
        try:
            st = os.lstat(nxt)
        except OSError:
            raise ReleaseJobAError("REFUSED: nix_executable_invalid (unreadable)") from None
        if stat.S_ISLNK(st.st_mode):
            hops += 1
            if hops > 40 or st.st_uid not in owners:
                raise ReleaseJobAError("REFUSED: nix_executable_invalid (untrusted_path_component)")
            try:
                target = os.readlink(nxt)
            except OSError:
                raise ReleaseJobAError("REFUSED: nix_executable_invalid (unreadable)") from None
            if target.startswith("/"):
                cur = "/"
            pending.extend(p for p in target.split("/")[::-1])
            continue
        cur = nxt
    return cur


def _check_immutable_chain(real: str) -> None:
    """Without descriptor-bound execution the path must be un-swappable by anyone but root.

    Every directory above the file is root-owned; one that group/world can write
    is accepted only when sticky (like `/nix/store`) AND the entry it holds on our
    path is root-owned, since a sticky directory lets only an entry's owner (or the
    directory's owner) rename or remove it. Never a directory the current user can
    write to, never an entry a non-root account owns.
    """
    child = real
    try:
        child_uid = os.lstat(child).st_uid
    except OSError:
        raise ReleaseJobAError("REFUSED: nix_executable_invalid (unreadable)") from None
    while True:
        cur = posixpath.dirname(child)
        try:
            st = os.stat(cur)
        except OSError:
            raise ReleaseJobAError("REFUSED: nix_executable_invalid (unreadable)") from None
        writable_by_others = bool(st.st_mode & 0o022)
        sticky = bool(st.st_mode & stat.S_ISVTX)
        if st.st_uid != 0 or (writable_by_others and not (sticky and child_uid == 0)):
            raise ReleaseJobAError("REFUSED: nix_executable_invalid (mutable_parent)")
        if cur == child or cur == "/":
            return
        child, child_uid = cur, st.st_uid


def _authenticate_nix_executable(
    path: str | os.PathLike[str], expected_sha256: str | None, *, keep_fd: bool = False
) -> NixExecutableIdentity:
    """Authenticate the exact file the pinned Nix path names and return its digest and resolved path.

    The path is resolved hop by hop (`_resolve_trusted_executable_path`); the
    final file is opened `O_RDONLY|O_NOFOLLOW|O_NONBLOCK` (a FIFO cannot block
    the open) and `fstat`-checked: regular, executable and not writable by
    anyone. What makes the bytes stable depends on the owner:

    * **Root-owned** (every real Nix store file): only root can modify it, so it
      is accepted when every directory above it is root-owned and not
      group/world-writable (`_check_immutable_chain`). With `keep_fd` on Linux
      the verified descriptor is the one executed (`/proc/self/fd/<n>`); elsewhere
      execution is by that immutable path.
    * **Owned by the current user**: its owner (any process of that user) can
      still `chmod` and overwrite it in place, whatever directory it is in, so a
      path or an inode is no identity. On Linux with `keep_fd` the verified bytes
      are copied into a kernel-sealed memfd (`_seal_executable_copy`), the digest
      is that of the sealed bytes, and the memfd is what runs. Without memfd
      sealing (macOS, other kernels) it is REFUSED (`untrusted_owner`).
    * Any other owner is refused.

    `argv[0]` stays at the pinned spelling for multicall `nix`. Shared libraries
    are not covered by the digest.
    """
    try:
        spelled = os.fspath(path)
    except TypeError:
        raise ReleaseJobAError("REFUSED: nix_executable_invalid (not_a_path)") from None
    if not isinstance(spelled, str) or not spelled or "\x00" in spelled or not os.path.isabs(spelled):
        raise ReleaseJobAError("REFUSED: nix_executable_invalid (not_absolute)")
    if ".." in Path(spelled).parts:
        raise ReleaseJobAError("REFUSED: nix_executable_invalid (traversal)")
    real = _resolve_trusted_executable_path(spelled)
    try:
        fd = os.open(real, _FILE_FLAGS)
    except OSError:
        raise ReleaseJobAError("REFUSED: nix_executable_invalid (unreadable)") from None
    keep = False
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or not (st.st_mode & 0o111):
            raise ReleaseJobAError("REFUSED: nix_executable_invalid (not_executable_regular_file)")
        if st.st_mode & 0o222:
            raise ReleaseJobAError("REFUSED: nix_executable_invalid (writable)")
        if st.st_size > MAX_NIX_EXECUTABLE_BYTES:
            raise ReleaseJobAError("REFUSED: nix_executable_invalid (too_large)")
        if st.st_uid == 0:
            _check_immutable_chain(real)
            fd_bound, sealed = keep_fd and _fd_exec_supported(), False
        elif st.st_uid in _trusted_owner_ids() and keep_fd and _memfd_exec_supported():
            fd_bound, sealed = True, True
        else:
            raise ReleaseJobAError("REFUSED: nix_executable_invalid (untrusted_owner)")
        if sealed:
            exec_fd, actual = _seal_executable_copy(fd)
        else:
            exec_fd = fd
            digest = hashlib.sha256()
            total = 0
            while True:
                chunk = os.read(fd, 1 << 20)
                if not chunk:
                    break
                total += len(chunk)
                if total > MAX_NIX_EXECUTABLE_BYTES:
                    raise ReleaseJobAError("REFUSED: nix_executable_invalid (too_large)")
                digest.update(chunk)
            actual = "sha256:" + digest.hexdigest()
        try:
            try:
                now_spelled, now_real = os.stat(spelled), os.lstat(real)
            except OSError:
                raise ReleaseJobAError("REFUSED: nix_executable_invalid (changed)") from None
            if not (os.path.samestat(now_spelled, os.fstat(fd)) and os.path.samestat(now_real, os.fstat(fd))):
                raise ReleaseJobAError("REFUSED: nix_executable_invalid (changed)")
            if expected_sha256 is not None and actual != expected_sha256:
                raise ReleaseJobAError("REFUSED: nix_executable_digest_mismatch")
        except BaseException:
            if sealed:
                os.close(exec_fd)
            raise
        if sealed:
            return NixExecutableIdentity(sha256=actual, real_path=real, fd=exec_fd, sealed=True)
        keep = fd_bound
        return NixExecutableIdentity(sha256=actual, real_path=real, fd=fd if keep else -1)
    except OSError:
        raise ReleaseJobAError("REFUSED: nix_executable_invalid (unreadable)") from None
    finally:
        if not keep:
            os.close(fd)


_CHILD_ENV_KEYS = frozenset(
    {"PATH", "HOME", "TMPDIR", "LC_ALL", "LANG", "TZ", "NIX_PATH", "NIX_CONF_DIR", "NIX_USER_CONF_FILES"}
)


def _verify_private_launch_dir(env: Mapping[str, str], refuse: Any) -> None:
    """Bind the config environment to the launch's REAL private objects, not to path spellings.

    `eval_nix_file` creates one fresh `0700` directory that is `HOME` and `TMPDIR`
    and holds exactly an empty config directory (`NIX_CONF_DIR`) and a 0-byte
    regular config file (`NIX_USER_CONF_FILES`). Anything else (a missing,
    non-empty, symlinked, foreign-owned or external object) means Nix could read
    configuration this run did not create, and the offline attestation is refused.
    """
    me = os.geteuid() if hasattr(os, "geteuid") else None
    home = env["HOME"]
    if not os.path.isabs(home) or env["TMPDIR"] != home or not posixpath.basename(home).startswith("tendcf-nix-conf."):
        raise refuse()
    try:
        st_home = os.lstat(home)
        if not stat.S_ISDIR(st_home.st_mode) or (me is not None and st_home.st_uid != me) or (st_home.st_mode & 0o077):
            raise refuse()
        if sorted(os.listdir(home)) != ["conf.d", "empty.conf"]:
            raise refuse()
        conf_dir, conf_file = env["NIX_CONF_DIR"], env["NIX_USER_CONF_FILES"]
        if posixpath.dirname(conf_dir) != home or posixpath.dirname(conf_file) != home:
            raise refuse()
        st_dir = os.lstat(conf_dir)
        if (
            not stat.S_ISDIR(st_dir.st_mode)
            or (me is not None and st_dir.st_uid != me)
            or stat.S_IMODE(st_dir.st_mode) != 0o700
            or os.listdir(conf_dir)
        ):
            raise refuse()
        st_file = os.lstat(conf_file)
        if (
            not stat.S_ISREG(st_file.st_mode)
            or st_file.st_size != 0
            or st_file.st_nlink != 1
            or (me is not None and st_file.st_uid != me)
        ):
            raise refuse()
    except OSError:
        raise refuse() from None


def _make_launch_validator(
    *, spelled_exe: str, staged: StagedRecipeTree, entry_relpath: str, record: dict[str, Any]
) -> Any:
    """Return the callback `eval_nix_file` runs on the CONCRETE argv/env just before it spawns Nix.

    It re-verifies the staged tree, then requires the argv to be exactly
    `[pinned, --eval, --strict, --json, (--option k v)*, -I <staged root>, <staged
    entry>]` with the offline option set `REQUIRED_NO_NETWORK_OPTIONS` and nothing
    more, and the child environment to be the private allowlist. What it verified
    is stored in `record`, so provenance describes the launch that happened.
    """
    root = os.path.realpath(staged.root)
    entry = os.path.realpath(staged.root / entry_relpath)

    def refuse() -> ReleaseJobAError:
        return ReleaseJobAError("REFUSED: nix_no_network_policy_violated")

    def validate(argv: list[str], env: dict[str, str]) -> None:
        staged.verify()
        if argv[:4] != [spelled_exe, "--eval", "--strict", "--json"]:
            raise refuse()
        tail = argv[4:]
        options: dict[str, str] = {}
        idx = 0
        while idx < len(tail) and tail[idx] == "--option":
            if idx + 2 >= len(tail) or tail[idx + 1] in options:
                raise refuse()
            options[tail[idx + 1]] = tail[idx + 2]
            idx += 3
        if tail[idx:] != ["-I", root, entry] or options != dict(REQUIRED_NO_NETWORK_OPTIONS):
            raise refuse()
        if set(env) != _CHILD_ENV_KEYS or env["NIX_PATH"] != "" or env["PATH"] != os.defpath:
            raise refuse()
        _verify_private_launch_dir(env, refuse)
        record.clear()
        record.update(
            {
                "id": NO_NETWORK_POLICY_ID,
                "eval_only": True,
                "launch_argv_verified": True,
                "options": dict(sorted(options.items())),
                "child_env_keys": sorted(env),
            }
        )

    return validate


def _output_failure_reason(exc: BaseException) -> str:
    """Fixed `L6` reason for an output-directory write failure (class and fixed phrases only, never echoed)."""
    text = str(exc)
    if "changed identity" in text:
        return "output_subdir_changed_identity" if "output subdirectory" in text else "output_dir_changed_identity"
    if "symlink or non-directory" in text:
        return "output_replaced"
    return "os_error"


def _opaque_boundary(fn: Any) -> Any:
    """`L6`: whatever goes wrong inside Job A surfaces only as a `ReleaseJobAError`.

    Anything that is not already a `ReleaseJobAError` (a parser, a library, a
    bug) can carry private paths or bytes in its text, so it is replaced by a
    fixed code with its context suppressed. `BaseException`s that are not
    `Exception`s (signals, `KeyboardInterrupt`) pass through untouched.
    """

    @functools.wraps(fn)
    def wrapper(*args: Any, **kwargs: Any) -> Any:
        try:
            return fn(*args, **kwargs)
        except ReleaseJobAError:
            raise
        except Exception:  # noqa: BLE001
            raise ReleaseJobAError("REFUSED: job_a_unexpected_error") from None

    return wrapper


def public_diagnostic(exc: BaseException) -> str:
    """The only text the Job A CLI may print for a failure (`L6`), rendered from typed closed-vocabulary fields.

    Never from `str(exc)`: a `ReleaseJobAError` whose fields do not decode into the closed code, reason,
    phrase or structured-finding sets (a lowercase private slug, a schema-shaped sentence carrying a path)
    is suppressed, and any other exception type is the fixed unexpected-error code.
    """
    if isinstance(exc, ReleaseJobAError):
        return exc.render_public() or "REFUSED: job_a_diagnostic_suppressed"
    return "REFUSED: job_a_unexpected_error"


class OpaqueArgumentParser(argparse.ArgumentParser):
    """`argparse` that never echoes the offending argument (a private path, host or token typed as one)."""

    def error(self, message: str) -> Any:  # noqa: ARG002 - the message echoes user input
        sys.stderr.write("REFUSED: job_a_cli_usage_error\n")
        raise SystemExit(2)


def _load_yaml_site_model(site_resolved: Path, site_fd: int, tendcf_root: Path) -> SiteModel:
    """Load the YAML Site Model from bytes read through the pinned site fd (the gate and the load share one open)."""
    yaml_plugin = load_plugin("frontend", "yaml", tendcf_root=tendcf_root)
    us_doc = None
    site_entries = os.listdir(site_fd)
    if "user-scope.yml" in site_entries:
        us_path = site_resolved / "user-scope.yml"
        us_doc = yaml_plugin.load_document_bytes(us_path, _read_site_input_bytes(site_fd, "user-scope.yml"))
    else:
        for dent in site_entries:
            if dent.lower() == "user-scope.yml":
                # L6: neither the private site path nor the found name is echoed.
                raise ReleaseJobAError("REFUSED: yaml_site_model_load_failed (user_scope_wrong_casing)")
    documents = {
        attr: yaml_plugin.load_document_bytes(site_resolved / name, _read_site_input_bytes(site_fd, name))
        for attr, name in SITE_FILES.items()
    }
    return SiteModel(
        **documents,
        user_scope=us_doc,
        user_scope_root=site_resolved,
        user_scope_dir_fd=site_fd,
    )


def _load_nix_site_model(
    site_dir: Path,
    site_fd: int,
    tendcf_root: Path,
    nix_entry: str | Path,
    nix_instantiate: str | Path,
    *,
    recipe_root: Path | None = None,
    exec_path: str | None = None,
    exec_fd: int | None = None,
    argv_validator: Any = None,
) -> SiteModel:
    """Evaluate the Nix entry. `recipe_root` is the immutable staged copy Nix is allowed to read (never `site_dir`)."""
    try:
        relpath = _validate_confined_relpath(
            str(nix_entry) if isinstance(nix_entry, Path) else nix_entry, label="--nix-entry"
        )
    except ReleaseJobAError:
        raise ReleaseJobAError("REFUSED: nix_entry_invalid") from None
    eval_root = recipe_root if recipe_root is not None else site_dir
    entry = eval_root / relpath
    plugin = load_plugin("frontend", "nix", tendcf_root=tendcf_root)
    extra: dict[str, Any] = {}
    if exec_fd is not None:
        extra["exec_fd"] = exec_fd
    elif exec_path is not None:
        extra["exec_path"] = exec_path
    if argv_validator is not None:
        extra["argv_validator"] = argv_validator
    try:
        value = plugin.eval_nix_file(entry, recipe_dir=eval_root, nix_instantiate=nix_instantiate, **extra)
    except plugin.NixEvalError as exc:
        # L6: evaluator diagnostics can contain private paths or input bytes.
        code = exc.code if isinstance(exc.code, str) and re.fullmatch(r"[a-z][a-z0-9_]{0,63}", exc.code) else "nix_eval_failed"
        returncode = exc.returncode if isinstance(exc.returncode, int) and not isinstance(exc.returncode, bool) else None
        status = f" (exit {returncode})" if returncode is not None else ""
        raise ReleaseJobAError(f"REFUSED: {code}{status}") from None

    # Evaluator stdout can also contain private input bytes, including in keys.
    if not isinstance(value, dict):
        raise ReleaseJobAError("REFUSED: nix_site_model_invalid (expected_object)")
    if SITE_FILES.keys() - value.keys():
        raise ReleaseJobAError("REFUSED: nix_site_model_invalid (missing_sections)")
    if value.keys() - (SITE_FILES.keys() | {"user_scope"}):
        raise ReleaseJobAError("REFUSED: nix_site_model_invalid (unknown_sections)")

    documents = {}
    for section, data in value.items():
        if not isinstance(data, dict):
            raise ReleaseJobAError("REFUSED: nix_site_model_invalid (expected_section_object)")
        # Evaluation supplies no source positions. Use a relative section label
        # for diagnostics and the explicit user_scope_root for content reads.
        documents[section] = Document(path=Path(f"{relpath}#{section}"), data=data)
    return SiteModel(**documents, user_scope_root=site_dir, user_scope_dir_fd=site_fd)


@_opaque_boundary
def compile_fleet_job_a(
    *,
    site_dir: Path,
    fleet_manifest_path: Path,
    site_lock_path: Path,
    output_dir: Path,
    site_repo: str,
    head_commit: str,
    head_tree: str,
    job_a_run_id: str,
    input_cache_dir: Path | None = None,
    max_v11_total_bytes: int = MAX_RELEASE_V11_TOTAL_BYTES,
    frontend: str = "yaml",
    nix_entry: str | Path = DEFAULT_NIX_ENTRY,
    nix_instantiate: str | Path | None = None,
    nix_executable_sha256: str | None = None,
    recipe_tree_sha256: str | None = None,
    provenance_out: dict[str, Any] | None = None,
    output_identity_out: list[tuple[int, int]] | None = None,
) -> dict[str, Any]:
    """Run release-mode Job A fleet compilation and emit `targets/*` + canonical `job-a-manifest.json`.

    Every failure is a `ReleaseJobAError` whose text is a fixed code or a
    validated identifier (`L6`); nothing derived from private inputs is echoed.

    `nix_executable_sha256` / `recipe_tree_sha256` (`sha256:<hex>`) optionally pin
    the Nix executable and the whole pre-evaluation site tree (`E11`); a mismatch
    refuses before evaluation. For `--frontend nix`, the verified provenance
    (`nix_executable_sha256`, `recipe_tree_sha256`, `nix_entry_sha256`,
    `no_network_policy`) is stored into `provenance_out` when given; the
    `(st_dev, st_ino)` of the pinned output directory is appended to
    `output_identity_out` when given. It is not
    part of `job-a-manifest.json`, whose key set and byte parity with the YAML
    frontend are fixed by Job B.
    """
    try:
        v11_budget = ReleaseV11Budget(max_v11_total_bytes)
    except UserScopeError:
        raise ReleaseJobAError("REFUSED: v11_budget_invalid (invalid max_total_bytes)") from None
    if frontend not in ("yaml", "nix"):
        raise ReleaseJobAError("REFUSED: unsupported Job A frontend")
    exe_pin = _check_sha256_pin(nix_executable_sha256, code="nix_executable_pin_invalid")
    tree_pin = _check_sha256_pin(recipe_tree_sha256, code="recipe_tree_pin_invalid")
    if frontend == "yaml" and (exe_pin is not None or tree_pin is not None):
        raise ReleaseJobAError("REFUSED: Nix digest pins require --frontend nix")
    if frontend == "nix" and nix_instantiate is None:
        raise ReleaseJobAError("REFUSED: --frontend nix requires an explicit --nix-instantiate")
    if frontend == "yaml" and (nix_instantiate is not None or str(nix_entry) != DEFAULT_NIX_ENTRY):
        raise ReleaseJobAError("REFUSED: --nix-instantiate and custom --nix-entry require --frontend nix")
    if "TENDCF_DIR" in os.environ:
        raise ReleaseJobAError(
            "REFUSED: Job A release compilation forbids $TENDCF_DIR override (D46 Activation step 7 / F9)"
        )
    if not site_repo.startswith("https://"):
        raise ReleaseJobAError("REFUSED: --site-repo must be an https:// URL")
    if not GIT_HASH_RE.match(head_commit) or not GIT_HASH_RE.match(head_tree):
        raise ReleaseJobAError("REFUSED: --head-commit and --head-tree must be 40- or 64-hex git hashes")
    if not RUN_ID_RE.match(job_a_run_id):
        raise ReleaseJobAError("REFUSED: invalid --job-a-run-id")

    tendcf_root = in_tree_tendcf_for_file(__file__)
    if tendcf_root is None:
        raise ReleaseJobAError("REFUSED: Job A must run from an in-tree tendcf checkout containing schema/ and policy/")
    try:
        schemas = Schemas(tendcf_root / "schema")
    except SiteModelError:
        raise ReleaseJobAError("REFUSED: schemas_load_failed") from None

    try:
        site_lock_raw = site_lock_path.read_bytes()
        site_lock = load_site_lock(site_lock_path, schemas=schemas)
    except OSError:
        raise ReleaseJobAError("REFUSED: site_lock_load_failed (os_error)") from None
    except LockfileError:
        raise ReleaseJobAError("REFUSED: site_lock_load_failed (lockfile_error)") from None
    if "tendcf" not in site_lock.inputs:
        raise ReleaseJobAError("REFUSED: site.lock missing required 'tendcf' pin")
    site_lock_sha256 = "sha256:" + hashlib.sha256(site_lock_raw).hexdigest()
    tendcf_pin = site_lock.inputs["tendcf"]

    if input_cache_dir is not None:
        try:
            assert_isolated_input_cache_path(input_cache_dir)
        except InputCacheError:
            raise ReleaseJobAError("REFUSED: invalid --input-cache") from None

    site_fd: int | None = None
    staged_cleanup: list[StagedRecipeTree] = []
    identity_cleanup: list[NixExecutableIdentity] = []
    try:
        load_code = f"{frontend}_site_model_load_failed"
        try:
            site_fd, site_resolved = open_trusted_dir_fd(
                site_dir, label="Job A site_dir", nofollow=(frontend == "nix")
            )
        except (PluginError, SiteModelError, LockfileError, OSError) as open_exc:
            raise ReleaseJobAError(
                f"REFUSED: {load_code} ({_site_dir_failure_reason(site_dir, open_exc)})"
            ) from None
        # E7/E8/E11: establish the immutable pilot recipe set and the evaluator identity
        # BEFORE either frontend executes anything (no Nix subprocess exists yet).
        staged: StagedRecipeTree | None = None
        identity: NixExecutableIdentity | None = None
        launch_record: dict[str, Any] = {}
        load_kwargs: dict[str, Any] = {}
        if frontend == "nix":
            try:
                entry_rel = _validate_confined_relpath(
                    str(nix_entry) if isinstance(nix_entry, Path) else nix_entry, label="--nix-entry"
                )
            except ReleaseJobAError:
                raise ReleaseJobAError("REFUSED: nix_entry_invalid") from None
            staged = _stage_site_tree(site_fd, entry_relpath=entry_rel)
            staged_cleanup.append(staged)
            if tree_pin is not None and staged.tree_sha256 != tree_pin:
                raise ReleaseJobAError("REFUSED: recipe_tree_digest_mismatch")
            assert nix_instantiate is not None
            identity = _authenticate_nix_executable(nix_instantiate, exe_pin, keep_fd=True)
            identity_cleanup.append(identity)
            load_kwargs = {
                "recipe_root": staged.root,
                "exec_path": identity.real_path,
                "exec_fd": identity.fd if identity.fd_bound else None,
                "argv_validator": _make_launch_validator(
                    spelled_exe=os.fspath(nix_instantiate), staged=staged, entry_relpath=entry_rel,
                    record=launch_record,
                ),
            }
        else:
            _assert_yaml_inputs_eligible(site_fd)

        try:
            if frontend == "nix":
                model = _load_nix_site_model(
                    site_resolved, site_fd, tendcf_root, nix_entry, nix_instantiate, **load_kwargs
                )
            else:
                model = _load_yaml_site_model(site_resolved, site_fd, tendcf_root)
        except (PluginError, SiteModelError, LockfileError, OSError) as exc:
            # L6: these can carry private paths or recipe bytes; emit a fixed sub-reason.
            raise ReleaseJobAError(f"REFUSED: {load_code} ({_load_failure_reason(exc)})") from None

        if staged is not None and identity is not None:
            # What was hashed is what ran: the staged copy and the executable must be unchanged.
            if not launch_record:
                raise ReleaseJobAError("REFUSED: nix_no_network_policy_unverified")
            staged.verify()
            assert nix_instantiate is not None
            try:
                if identity.fd_bound:
                    # the executed object is the authenticated inode; detect in-place modification of it
                    if identity.rehash() != identity.sha256:
                        raise ReleaseJobAError("REFUSED: nix_executable_changed_during_evaluation")
                else:
                    _authenticate_nix_executable(nix_instantiate, identity.sha256)
            except ReleaseJobAError:
                raise ReleaseJobAError("REFUSED: nix_executable_changed_during_evaluation") from None
            if provenance_out is not None:
                provenance_out.clear()
                provenance_out.update(
                    {
                        "frontend": "nix",
                        "nix_executable_sha256": identity.sha256,
                        "recipe_tree_sha256": staged.tree_sha256,
                        "nix_entry_sha256": staged.entry_sha256,
                        "recipe_files": dict(staged.recipe_files),
                        "no_network_policy": dict(launch_record),
                    }
                )

        problems = validate_site_model(model, schemas, opaque=True)
        if problems:
            register_schema_vocabulary(schemas)
            typed = schema_findings_from_problems(problems)
            if typed is None:
                # a finding that is not representable in the closed vocabulary is never printed
                raise ReleaseJobAError("REFUSED: site_model_schema_invalid")
            shown = "; ".join(r for r in (f.render() for f in typed) if r is not None)
            raise ReleaseJobAError(f"REFUSED: Site Model schema validation failed: {shown}", findings=typed)

        fleet = load_fleet_manifest(fleet_manifest_path)

        artifacts: dict[str, dict[str, Any]] = {}
        try:
            with PinnedOutputDir(output_dir) as pinned_out:
                if output_identity_out is not None:
                    # the identity of the directory actually pinned (and re-verified below), for the sidecar's
                    # descriptor-level disjointness check; no later pathname lookup is trusted for it
                    pinned_st = os.fstat(pinned_out.root_fd)
                    output_identity_out.append((pinned_st.st_dev, pinned_st.st_ino))
                for target_index, entry in enumerate(fleet):
                    try:
                        trust_bytes = _read_regular_file_pinned(
                            site_dir,
                            entry.device_trust_relpath,
                            max_bytes=1024 * 1024,
                            label="device_trust",
                        )
                        trust_doc = json.loads(trust_bytes.decode("utf-8"))
                    except Exception:  # noqa: BLE001
                        # L6: read errors carry private paths and the raw host name; decode
                        # and parse errors can echo private bytes. Name only the validated slug.
                        raise ReleaseJobAError(
                            f"REFUSED: device_trust_invalid target_index={target_index}"
                        ) from None
                    host_spec = HostSpec(
                        name=entry.host,
                        platform=entry.platform,
                        supervisor=entry.supervisor,
                        key=entry.host_key,
                        device_trust=trust_doc,
                        users=entry.users,
                    )
                    try:
                        result = compile_host(
                            model,
                            host_spec,
                            schemas,
                            overrides=None,
                            tendcf_root=tendcf_root,
                            site_lock=site_lock,
                            input_cache=input_cache_dir,
                            nofollow_input_cache=True,
                            v11_budget=v11_budget,
                        )
                        result.assert_releasable()
                    except (CompileError, SiteModelError, LockfileError, InputCacheError, ValueError) as exc:
                        # L6: compile exceptions can carry recipe-derived names, paths and
                        # values. Emit a fixed reason plus the validated target slug only.
                        raise ReleaseJobAError(
                            f"REFUSED: job_a_compile_failed ({_compile_failure_reason(exc)}) "
                            f"target_index={target_index}"
                        ) from None

                    goal_bytes = result.canonical
                    rel_path = f"targets/{entry.target_slug}.goal.json"
                    try:
                        pinned_out.write_rel(rel_path, goal_bytes, mode=0o644)
                    except OSError as exc:
                        raise ReleaseJobAError(
                            f"REFUSED: output_write_failed (goal_file, {_output_failure_reason(exc)}) "
                            f"target_index={target_index}"
                        ) from None
                    artifacts[rel_path] = {
                        "length": len(goal_bytes),
                        "sha256": "sha256:" + hashlib.sha256(goal_bytes).hexdigest(),
                    }
                    for content_rel, content_bytes in (
                        *sorted(result.blobs.items()),
                        *sorted(result.trees.items()),
                    ):
                        c_len = len(content_bytes)
                        c_sha = "sha256:" + hashlib.sha256(content_bytes).hexdigest()
                        try:
                            pinned_out.write_rel(content_rel, content_bytes, mode=0o644)
                        except OSError as exc:
                            raise ReleaseJobAError(
                                f"REFUSED: output_write_failed ({'tree' if content_rel.startswith('targets/trees/') else 'blob'}, "
                                f"{_output_failure_reason(exc)}) target_index={target_index}"
                            ) from None
                        artifacts[content_rel] = {
                            "length": c_len,
                            "sha256": c_sha,
                        }

                # Package deterministic policy-tree.tar from verified in-tree policy/.
                policy_bytes = _build_deterministic_policy_tar_bytes(tendcf_root / "policy")
                try:
                    pinned_out.write_rel("targets/policy-tree.tar", policy_bytes, mode=0o644)
                except OSError as exc:
                    raise ReleaseJobAError(
                        f"REFUSED: output_write_failed (policy_tar, {_output_failure_reason(exc)})"
                    ) from None
                policy_len = len(policy_bytes)
                policy_sha = "sha256:" + hashlib.sha256(policy_bytes).hexdigest()
                artifacts["targets/policy-tree.tar"] = {
                    "length": policy_len,
                    "sha256": policy_sha,
                }

                manifest = {
                    "schema_version": 1,
                    "artifact_kind": "job-a-manifest",
                    "site_repo": site_repo,
                    "head_commit": head_commit,
                    "head_tree": head_tree,
                    "job_a_run_id": job_a_run_id,
                    "site_lock_sha256": site_lock_sha256,
                    "tendcf_rev": tendcf_pin.rev,
                    "tendcf_tree": tendcf_pin.tree,
                    "artifacts": artifacts,
                }
                manifest_bytes = rfc8785.dumps(manifest)
                try:
                    pinned_out.verify_root_unchanged()
                    pinned_out.write_rel("job-a-manifest.json", manifest_bytes, mode=0o644)
                    pinned_out.verify_root_unchanged()
                    if output_identity_out is not None:
                        # EVERY directory of the finished tree: a bind mount of any subdirectory keeps its
                        # (st_dev, st_ino) while its `..` leaves the tree without visiting the root
                        output_identity_out.extend(_directory_identities_under(pinned_out.root_fd))
                except OSError as exc:
                    raise ReleaseJobAError(
                        f"REFUSED: output_write_failed (manifest, {_output_failure_reason(exc)})"
                    ) from None
        except OSError as exc:
            raise ReleaseJobAError(
                f"REFUSED: output_write_failed (output_dir, {_output_failure_reason(exc)})"
            ) from None
    finally:
        for leftover in staged_cleanup:
            leftover.cleanup()
        for held in identity_cleanup:
            held.close()
        if site_fd is not None:
            os.close(site_fd)

    return manifest


def _prov_refusal(reason: str) -> ReleaseJobAError:
    return ReleaseJobAError(f"REFUSED: provenance_out_invalid ({reason})")


def _resolve_provenance_destination(provenance_out: str | os.PathLike[str], output_dir: str | os.PathLike[str]) -> tuple[Path, str]:
    """Validate `--provenance-out` as disjoint from `--output-dir`; return `(real parent dir, file name)`.

    The sidecar must never be able to replace, or live among, the artifacts Job B
    hashes (including `job-a-manifest.json`): the real destination may not equal
    or sit inside the real output directory, no ancestor of its parent may be the
    same directory (`st_dev`/`st_ino`, which also catches bind-mount or symlink
    aliases), the parent must be an existing real directory, and an existing
    destination must be a single-link regular file. Called before compilation and
    again right before the write.
    """
    raw = os.fspath(provenance_out)
    if not isinstance(raw, str) or not raw or "\x00" in raw:
        raise _prov_refusal("path")
    out_raw = os.fspath(output_dir)
    if not isinstance(out_raw, str) or not out_raw or "\x00" in out_raw:
        raise _prov_refusal("output_dir_path")
    # `abspath`/`normpath` collapse `symlink/..` lexically while the kernel (and `PinnedOutputDir`) follow the
    # symlink first, so the two can name different directories. Refuse parent segments BEFORE any normalization:
    # with none present, lexical and OS path semantics agree and `realpath` below is exact.
    if ".." in raw.split("/"):
        raise _prov_refusal("parent_segment")
    if ".." in out_raw.split("/"):
        raise _prov_refusal("output_dir_parent_segment")
    name = os.path.basename(raw)
    if not name or name in (".", ".."):
        raise _prov_refusal("path")
    try:
        parent_real = os.path.realpath(os.path.dirname(raw) or ".", strict=True)
        parent_st = os.lstat(parent_real)
    except (OSError, RuntimeError):
        raise _prov_refusal("parent_missing") from None
    if not stat.S_ISDIR(parent_st.st_mode):
        raise _prov_refusal("parent_not_directory")
    dest = os.path.join(parent_real, name)
    try:
        dest_st: os.stat_result | None = os.lstat(dest)
    except FileNotFoundError:
        dest_st = None
    except OSError:
        raise _prov_refusal("destination_unreadable") from None
    if dest_st is not None:
        if stat.S_ISLNK(dest_st.st_mode):
            raise _prov_refusal("symlink_destination")
        if not stat.S_ISREG(dest_st.st_mode):
            raise _prov_refusal("destination_not_regular")
        if dest_st.st_nlink != 1:
            raise _prov_refusal("destination_multiply_linked")
    out_real = os.path.realpath(out_raw)
    if dest == out_real or dest.startswith(out_real.rstrip(os.sep) + os.sep) or out_real.startswith(dest + os.sep):
        raise _prov_refusal("inside_output_dir")
    try:
        out_st = os.stat(out_raw)  # the identity PinnedOutputDir opens: same spelling, OS path semantics
    except FileNotFoundError:
        out_st = None
    except OSError:
        raise _prov_refusal("output_dir_unreadable") from None
    if out_st is not None:
        if dest_st is not None and os.path.samestat(dest_st, out_st):
            raise _prov_refusal("inside_output_dir")
        cur = parent_real
        while True:
            if os.path.samestat(os.stat(cur), out_st):
                raise _prov_refusal("inside_output_dir")
            nxt = os.path.dirname(cur)
            if nxt == cur:
                break
            cur = nxt
        # An existing destination hardlinked/aliased to any artifact inside the output dir.
        if dest_st is not None:
            for dirpath, _dirs, filenames in os.walk(out_real):
                for fname in filenames:
                    try:
                        if os.path.samestat(os.lstat(os.path.join(dirpath, fname)), dest_st):
                            raise _prov_refusal("inside_output_dir")
                    except OSError:
                        continue
    return Path(parent_real), name


MAX_OUTPUT_TREE_DIRS = 100_000


def _scan_directory(fd: int, found: list[tuple[int, int]]) -> Iterator[str]:
    """Record the identity of directory `fd` and return the names of its subdirectories (symlinks not followed)."""
    st = os.fstat(fd)
    found.append((st.st_dev, st.st_ino))
    if len(found) > MAX_OUTPUT_TREE_DIRS:
        raise OSError(errno.EFBIG, "too many output directories")
    scan_fd = os.dup(fd)
    try:
        with os.scandir(scan_fd) as it:
            names = [e.name for e in it if e.is_dir(follow_symlinks=False)]
    finally:
        os.close(scan_fd)
    return iter(names)


def _directory_identities_under(root_fd: int) -> list[tuple[int, int]]:
    """`(st_dev, st_ino)` of the directory `root_fd` and of every directory beneath it (pinned, no symlink followed).

    Depth-first: a child descriptor is opened, traversed and closed before the next
    sibling is opened, so simultaneously open descriptors are O(depth), never O(width).
    """
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    found: list[tuple[int, int]] = []
    stack: list[tuple[int, Iterator[str]]] = []
    try:
        fd = os.dup(root_fd)
        stack.append((fd, iter(())))
        stack[-1] = (fd, _scan_directory(fd, found))
        while stack:
            fd, names = stack[-1]
            name = next(names, None)
            if name is None:
                stack.pop()
                os.close(fd)
                continue
            child = os.open(name, flags, dir_fd=fd)
            stack.append((child, iter(())))
            stack[-1] = (child, _scan_directory(child, found))
    finally:
        for fd, _ in stack:
            with suppress(OSError):
                os.close(fd)
    return found


def _assert_dir_fd_outside_output(dir_fd: int, output_identities: Sequence[tuple[int, int]]) -> None:
    """Refuse if the directory `dir_fd` IS, or lies anywhere beneath, any directory of the compiled output tree.

    `output_identities` holds `(st_dev, st_ino)` of the output root AND of every
    directory below it. The real ancestry of the OPEN descriptor is walked
    (`openat(fd, "..")` up to the root, whose `..` is itself) and every step is
    compared with that set, so a bind mount of an output SUBdirectory (same
    identity, but `..` leaves the tree through its mountpoint) is caught at its
    first step. No pathname is resolved, so there is no window between this check
    and the writes through `dir_fd`.
    """
    if not output_identities:
        raise _prov_refusal("output_dir_unreadable")
    output_identities = frozenset(output_identities)  # type: ignore[assignment]
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_CLOEXEC", 0)
    cur = os.dup(dir_fd)
    try:
        for _ in range(4096):
            st = os.fstat(cur)
            ident = (st.st_dev, st.st_ino)
            if ident in output_identities:
                raise _prov_refusal("inside_output_dir")
            up = os.open("..", flags, dir_fd=cur)
            up_st = os.fstat(up)
            os.close(cur)
            cur = up
            if (up_st.st_dev, up_st.st_ino) == ident:
                return  # reached the root: its parent is itself
        raise _prov_refusal("output_dir_unreadable")
    finally:
        os.close(cur)


def _write_provenance_file(
    destination: tuple[Path, str],
    provenance: Mapping[str, Any],
    manifest: Mapping[str, Any],
    output_dir: str | os.PathLike[str],
    output_identities: Sequence[tuple[int, int]],
) -> None:
    """Write canonical Nix provenance bound to this run's manifest (`E11`), owner-only (`0600`), outside `--output-dir`.

    The pathname check (`_resolve_provenance_destination`) is advisory early
    feedback; the binding one runs on the descriptor of the parent directory this
    function actually opens and writes through (`PinnedOutputDir`), against the
    output directory's identity retained from compilation, so an ancestor swapped
    between the check and the open is caught on the object that is written.
    """
    parent, name = destination
    _resolve_provenance_destination(parent / name, output_dir)  # re-check: nothing aliased during the run
    record = {
        "schema_version": 1,
        "artifact_kind": "job-a-provenance",
        "job_a_manifest_sha256": "sha256:" + hashlib.sha256(rfc8785.dumps(dict(manifest))).hexdigest(),
        **provenance,
    }
    data = rfc8785.dumps(record)
    with PinnedOutputDir(parent) as pinned:
        root_fd = pinned.root_fd
        _require_owned_private_directory(root_fd)
        # Serialize the whole publish + verify + cleanup section on the owner-only directory.
        fcntl.flock(root_fd, fcntl.LOCK_EX)
        try:
            # inside the critical section and before any write: no ACL may grant another principal rights
            _require_no_acls(root_fd, parent)
            _assert_dir_fd_outside_output(root_fd, output_identities)

            def verify_before_publication() -> None:
                # run AFTER the temp file is fully written and fsynced, BEFORE the name is published
                _require_no_acls(root_fd, parent)
                pinned.verify_root_unchanged()
                _assert_dir_fd_outside_output(root_fd, output_identities)

            published: tuple[int, int] | None = None
            try:
                published = _publish_sidecar(root_fd, name, data, before_publication=verify_before_publication)
                pinned.verify_root_unchanged()
                # the directory could have been moved into the output tree after publication
                _assert_dir_fd_outside_output(root_fd, output_identities)
            except BaseException:
                _unlink_if_published(root_fd, name, published)
                raise
        finally:
            with suppress(OSError):
                fcntl.flock(root_fd, fcntl.LOCK_UN)


def _require_no_acls(dir_fd: int, display_path: Path) -> None:
    """Refuse a sidecar parent carrying an extended/POSIX/NFSv4 ACL, or whose ACLs cannot be inspected.

    Owner and mode bits do not establish exclusive rights: macOS evaluates extended ACL
    entries BEFORE the BSD mode bits. Reuses the input cache's descriptor-based probe, which
    fails closed on an unsupported platform or an unexpected probe error.
    """
    try:
        _assert_no_fd_acls(dir_fd, display_path)
    except Exception:  # noqa: BLE001 - any refusal or probe failure is the same opaque diagnostic
        raise _prov_refusal("write_failed") from None


def _require_owned_private_directory(dir_fd: int) -> None:
    """Refuse a sidecar parent that another principal could write to: not ours, or group/world-writable.

    The publish/cleanup sequence names entries inside this directory, so it must be a
    namespace only this user can modify (this refuses a shared-writable directory such as `/tmp`).
    """
    st = os.fstat(dir_fd)
    if st.st_uid != os.geteuid() or (st.st_mode & 0o022) != 0:
        raise _prov_refusal("write_failed")


def _publish_sidecar(
    parent_fd: int, name: str, data: bytes, before_publication: Callable[[], None] | None = None
) -> tuple[int, int]:
    """Atomically publish `data` as `name` (`0600`) under `parent_fd`; return the `(st_dev, st_ino)` of THAT file.

    `before_publication` runs once the exclusive temp file is written and fsynced and
    just before the rename: if it raises, `name` is never created and only the temp file is removed.
    """
    st_leaf: os.stat_result | None
    try:
        st_leaf = os.lstat(name, dir_fd=parent_fd)
    except FileNotFoundError:
        st_leaf = None
    if st_leaf is not None and (stat.S_ISLNK(st_leaf.st_mode) or stat.S_ISDIR(st_leaf.st_mode)):
        raise OSError("refused preexisting symlink or directory sidecar target")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    tmp_name = ""
    tmp_fd = -1
    for _ in range(16):
        cand = f".{name}.{os.getpid()}.{secrets.token_hex(8)}.tmp"
        try:
            tmp_fd = os.open(cand, flags, 0o600, dir_fd=parent_fd)
            tmp_name = cand
            break
        except FileExistsError:
            continue
    if tmp_fd < 0:
        raise OSError("unable to allocate a temporary sidecar file")
    try:
        view = memoryview(data)
        while view:
            n = os.write(tmp_fd, view)
            if n <= 0:
                raise OSError("short write")
            view = view[n:]
        os.fchmod(tmp_fd, 0o600)
        os.fsync(tmp_fd)
        st = os.fstat(tmp_fd)
        os.close(tmp_fd)
        tmp_fd = -1
        if before_publication is not None:
            before_publication()
        os.rename(tmp_name, name, src_dir_fd=parent_fd, dst_dir_fd=parent_fd)
        tmp_name = ""
        with suppress(OSError):
            os.fsync(parent_fd)
        return (st.st_dev, st.st_ino)
    except BaseException:
        if tmp_fd >= 0:
            with suppress(OSError):
                os.close(tmp_fd)
        if tmp_name:
            with suppress(OSError):
                os.unlink(tmp_name, dir_fd=parent_fd)
        raise


def _unlink_if_published(parent_fd: int, name: str, published: tuple[int, int] | None) -> None:
    """Remove `name` under `parent_fd` only if it is still the very file this invocation published."""
    if published is None:
        return
    with suppress(OSError):
        st = os.lstat(name, dir_fd=parent_fd)
        if (st.st_dev, st.st_ino) == published:
            os.unlink(name, dir_fd=parent_fd)


def cmd_release_compile_fleet(args: argparse.Namespace) -> int:
    try:
        return _run_compile_fleet(args)
    except ReleaseJobAError as exc:
        sys.stderr.write(public_diagnostic(exc) + "\n")
        return 1
    except Exception as exc:  # noqa: BLE001
        # L6: never let a raw exception (traceback, path, bytes) reach stderr.
        sys.stderr.write(public_diagnostic(exc) + "\n")
        return 1


def _run_compile_fleet(args: argparse.Namespace) -> int:
    provenance: dict[str, Any] = {}
    provenance_path = getattr(args, "provenance_out", None)
    if provenance_path is not None and args.frontend != "nix":
        raise ReleaseJobAError("REFUSED: --provenance-out requires --frontend nix")
    destination = (
        _resolve_provenance_destination(provenance_path, args.output_dir) if provenance_path is not None else None
    )
    output_identities: list[tuple[int, int]] = []
    manifest = compile_fleet_job_a(
        site_dir=Path(args.site),
        fleet_manifest_path=Path(args.fleet),
        site_lock_path=Path(args.site_lock),
        output_dir=Path(args.output_dir),
        site_repo=args.site_repo,
        head_commit=args.head_commit,
        head_tree=args.head_tree,
        job_a_run_id=args.job_a_run_id,
        input_cache_dir=Path(args.input_cache) if args.input_cache else None,
        frontend=args.frontend,
        nix_entry=args.nix_entry,
        nix_instantiate=args.nix_instantiate,
        nix_executable_sha256=getattr(args, "nix_instantiate_sha256", None),
        recipe_tree_sha256=getattr(args, "recipe_tree_sha256", None),
        provenance_out=provenance,
        output_identity_out=output_identities,
    )
    if destination is not None:
        try:
            _write_provenance_file(destination, provenance, manifest, args.output_dir, output_identities)
        except OSError:
            raise _prov_refusal("write_failed") from None

    if args.as_json:
        sys.stdout.write(json.dumps(manifest, indent=2, sort_keys=True) + "\n")
    else:
        sys.stdout.write(
            f"release compile-fleet: OK ({len(manifest['artifacts'])} artifact(s) written to {args.output_dir})\n"
        )
    return 0


def register_release_subparser(subparsers: argparse._SubParsersAction[argparse.ArgumentParser]) -> None:
    rel = subparsers.add_parser(
        "release",
        help="Job A throwaway release compilation (zero secrets, zero signing)",
    )
    rel_sub = rel.add_subparsers(dest="release_cmd", required=True)

    cf = rel_sub.add_parser(
        "compile-fleet",
        help="Compile all fleet hosts in strict release mode and emit targets/* + job-a-manifest.json",
    )
    _configure_compile_fleet_parser(cf)


def register_release_job_a_subparser(subparsers: argparse._SubParsersAction[argparse.ArgumentParser]) -> None:
    parser = subparsers.add_parser("release-job-a", help="Compile all fleet hosts in strict release mode")
    _configure_compile_fleet_parser(parser)


def _configure_compile_fleet_parser(cf: argparse.ArgumentParser) -> None:
    cf.add_argument("--site", required=True, help="Site-private directory holding the Site Model inputs")
    cf.add_argument("--frontend", choices=("yaml", "nix"), default="yaml", help="Site Model frontend (default: yaml)")
    cf.add_argument("--nix-entry", default=DEFAULT_NIX_ENTRY, help="Nix entry path relative to --site (default: site.nix)")
    cf.add_argument("--nix-instantiate", help="Absolute path to the pinned executable (required for --frontend nix)")
    cf.add_argument(
        "--nix-instantiate-sha256", dest="nix_instantiate_sha256", default=None,
        help="Optional sha256:<hex> pin of the Nix executable's bytes (E11); mismatch refuses before evaluation",
    )
    cf.add_argument(
        "--recipe-tree-sha256", dest="recipe_tree_sha256", default=None,
        help="Optional sha256:<hex> pin of the whole pre-evaluation site tree (E11); mismatch refuses before evaluation",
    )
    cf.add_argument(
        "--provenance-out", dest="provenance_out", default=None,
        help="Write Nix executable / recipe-tree / no-network provenance JSON here (outside --output-dir; --frontend nix)",
    )
    cf.add_argument("--fleet", required=True, help="Fleet manifest YAML/JSON listing hosts to compile")
    cf.add_argument("--site-lock", dest="site_lock", required=True, help="Canonical site.lock path")
    cf.add_argument("--output-dir", dest="output_dir", required=True, help="Output directory for targets/ and job-a-manifest.json")
    cf.add_argument("--site-repo", dest="site_repo", required=True, help="Canonical HTTPS URL of site-private repo")
    cf.add_argument("--head-commit", dest="head_commit", required=True, help="Git commit hash being compiled")
    cf.add_argument("--head-tree", dest="head_tree", required=True, help="Git tree hash being compiled")
    cf.add_argument("--job-a-run-id", dest="job_a_run_id", required=True, help="CI run identifier for Job A")
    cf.add_argument("--input-cache", dest="input_cache", default=None, help="Offline verified input cache directory")
    cf.add_argument("--json", action="store_true", dest="as_json", help="Emit job-a-manifest JSON to stdout")
    cf.set_defaults(func=cmd_release_compile_fleet)


def build_job_a_parser() -> argparse.ArgumentParser:
    """Standalone Job A parser: every argument error is the fixed `job_a_cli_usage_error` (`L6`)."""
    parser = OpaqueArgumentParser(prog="tendcf")
    sub = parser.add_subparsers(dest="command", required=True)
    register_release_subparser(sub)
    register_release_job_a_subparser(sub)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_job_a_parser().parse_args(argv)
    return int(args.func(args))
