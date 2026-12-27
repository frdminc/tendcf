#!/usr/bin/env python3
"""Pure-stdlib Stage 11 / D28 per-domain extra-entry reporting & burn-down engine.

Implements `docs/architecture/architecture-DEFINITIVE-v3.md` (§9.7, §13 Stage 11,
D28), `schema/goal-file.schema.json` (Schema v11 coverage semantics), and
`schema/report-row.schema.json` (`domain_coverage` row compatibility).

Properties:
  - Pure Python standard library only (`python3 -I -S` compatible, passes
    `tools/device_boundary_lint.py`).
  - Strictly read-only: never spawns subprocesses and never writes files.
  - Fail-closed input handling: rejects duplicate JSON keys, non-finite JSON
    numbers (`NaN`/`Infinity`), non-integer or boolean counts, invalid coverage
    values, path traversal (`..` segments), symlinked or non-regular input files
    (`O_NOFOLLOW` + `fstat`), and malformed/unreadable inventories (never
    treating an unreadable or incomplete inventory as "0 extra entries").
  - L6 opacity: reports emit bounded unit/entry identifiers and closed typed
    reason codes only; raw file contents, sensitive environment values, and
    unstructured subprocess output are never echoed.

CLI:
  python3 -I -S tools/extra_entries.py report --goal <file> --inventory <file>
  python3 -I -S tools/extra_entries.py diff --before <report> --after <report>

Exit codes:
  0  Clean / expected burn-down progress (no violations or regressions)
  1  Policy violation (`report`) or burn-down regression (`diff`)
  2  Invalid / unreadable / malformed input (fail-closed)
"""

from __future__ import annotations

import argparse
import datetime
import errno
import importlib.util
import json
import math
import os
import re
import stat
import sys
from pathlib import Path
from typing import Any, Mapping, Sequence


def _load_security_primitives() -> Any:
    mod_name = "_tendcf_security_primitives"
    existing = sys.modules.get(mod_name)
    if existing is not None:
        return existing
    sibling = Path(__file__).resolve().with_name("_security_primitives.py")
    st = os.lstat(sibling)
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise RuntimeError(f"refusing symlink or non-regular sibling: {sibling}")
    spec = importlib.util.spec_from_file_location(mod_name, sibling)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"unable to load sibling module {sibling}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[mod_name] = mod
    try:
        spec.loader.exec_module(mod)
    except BaseException:
        sys.modules.pop(mod_name, None)
        raise
    return mod


_SP = _load_security_primitives()

# ---------------------------------------------------------------------------
# Constants & Closed Vocabularies
# ---------------------------------------------------------------------------

REPORT_VERSION = 1
DIFF_VERSION = 1
INVENTORY_VERSION = 1
GOAL_SCHEMA_VERSION = 11

MAX_INPUT_BYTES = 16 * 1024 * 1024  # 16 MiB fail-closed read cap
MAX_ENTRY_ID_LEN = 1024
MAX_SAFE_INT = (1 << 53) - 1

EXIT_OK = 0
EXIT_VIOLATION = 1
EXIT_INVALID_INPUT = 2

VALID_COVERAGES: frozenset[str] = frozenset(
    {"comprehensive", "not-yet-migrated", "deliberately-unmanaged"}
)
VALID_SUPERVISORS: frozenset[str] = frozenset({"launchd", "systemd", "runit", "nixos"})
VALID_EXTRA_SCAN: frozenset[str] = frozenset({"complete", "incomplete", "not-run"})
VALID_DOMAIN_STATUSES: frozenset[str] = frozenset(
    {"clean", "burning-down", "unmanaged", "not-scanned", "violation"}
)
VALID_OVERALL_STATUSES: frozenset[str] = frozenset(
    {"clean", "burning-down", "violation"}
)
VALID_UNDECLARED_FINDING_CATEGORIES: frozenset[str] = frozenset(
    {
        "extra_entry",
        "unknown_entry",
        "two_writers",
        "unmet_absence",
        "scan_incomplete",
        "extra",
        "incomplete",
    }
)
VALID_OBSERVED_KINDS: frozenset[str] = frozenset({"service", "file", "symlink"})
VALID_STATE_KINDS: frozenset[str] = frozenset(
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
VALID_TRUST_KINDS: frozenset[str] = frozenset(
    {"policy-tree", "trust-policy", "advisor-key", "agent", "supervisor"}
)
VALID_ENTRY_STATES: frozenset[str] = frozenset({"present", "absent"})
VALID_UNIT_WRITERS: frozenset[str] = frozenset(
    {"cfengine", "mise", "nix-darwin", "tendcf-install", "homebrew", "apple", "third-party"}
)
VALID_LINK_WRITERS: frozenset[str] = frozenset(
    {"paseo", "homebrew", "mise", "apple", "third-party"}
)
VALID_UNIT_PACKAGE_WRITERS: frozenset[str] = frozenset({"dpkg", "pacman"})
VALID_PKG_MANAGERS: frozenset[str] = frozenset({"dpkg", "pacman", "homebrew", "nix", "none"})
TENDCF_WRITERS: frozenset[str] = frozenset({"tendcf", "cfengine"})
VALID_UC_VERDICTS: frozenset[str] = frozenset(
    {"clean", "extra", "two-writers", "unmet-absence", "incomplete"}
)
VALID_OBSERVED_WRITER_NAMES: frozenset[str] = (
    TENDCF_WRITERS
    | VALID_UNIT_WRITERS
    | VALID_LINK_WRITERS
    | VALID_UNIT_PACKAGE_WRITERS
    | frozenset({"operator", "systemd", "launchd", "nixos", "runit", "unknown"})
)

_ALLOWED_NORMALIZED_INVENTORY_KEYS: frozenset[str] = frozenset(
    {
        "inventory_version",
        "supervisor",
        "pkg_manager",
        "scan_status",
        "incomplete_reasons",
        "unit_classifier",
        "domains",
        "entries",
    }
)
_ALLOWED_DOMAIN_INVENTORY_KEYS: frozenset[str] = frozenset(
    {"scan_status", "incomplete_reasons", "entries"}
)
_ALLOWED_OBSERVED_ENTRY_KEYS: frozenset[str] = frozenset(
    {
        "id",
        "kind",
        "domain",
        "present",
        "writer",
        "writers",
        "owner_packages",
        "managed_by_tendcf",
        "ownership_known",
        "link_target_in_generations",
        "verdict",
    }
)

_HOST_KEY_RE = re.compile(r"^ed25519:[0-9a-f]{64}\Z")
_IDENTIFIER_RE = re.compile(r"^[a-z0-9][a-z0-9-]*\Z")
_HOST_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9._-]*\Z")
_RELEASE_STAMP_RE = re.compile(r"^[a-z0-9][a-z0-9._-]*\Z")
_REASON_CODE_RE = re.compile(r"^[a-z][a-z0-9_-]{0,63}\Z")
_TEMPLATE_RE = re.compile(r"^(.+@)\.(service|socket|timer|path)\Z")
_RFC3339_RE = re.compile(
    r"^[0-9]{4}-(0[1-9]|1[0-2])-(0[1-9]|[12][0-9]|3[01])"
    r"T([01][0-9]|2[0-3]):([0-5][0-9]):([0-5][0-9])"
    r"(?:\.[0-9]{1,9})?(Z|[+-](?:[01][0-9]|2[0-3]):[0-5][0-9])\Z"
)

_DARWIN_DATA_VOLUME_PREFIX = _SP.DARWIN_DATA_VOLUME_PREFIX

# Closed mapping from `tools/unit_classifier.py` rule numbers to L6-opaque typed codes.
_UC_RULE_REASON_CODES: dict[int, str] = {
    1: "unit_classifier_incomplete",
    2: "cfengine_claim_over_vendor_fragment",
    3: "local_fragment_hides_vendor_fragment",
    4: "local_layer_without_exact_noncf_claim",
    5: "local_layer_under_cfengine_claim",
    6: "tombstone_unit_survives",
    7: "cfengine_claim_without_service_entry",
    8: "undeclared_package_owner",
    9: "unauthorized_alias_link",
    10: "unclaimed_local_artifact",
}


# ---------------------------------------------------------------------------
# Exceptions
# ---------------------------------------------------------------------------


class ExtraEntriesError(Exception):
    """Base error for Stage 11 extra-entry reporting and burn-down comparison."""


class InvalidInputError(ExtraEntriesError):
    """Typed fail-closed input error (L6-opaque: bounded reason_code + message)."""

    def __init__(self, reason_code: str, message: str) -> None:
        super().__init__(f"{reason_code}: {message}")
        self.reason_code = reason_code
        self.message = message


# ---------------------------------------------------------------------------
# Primitive Validation & Path Normalization Helpers
# ---------------------------------------------------------------------------


_is_exact_int = _SP.is_exact_int


def _require_nonneg_int(value: Any, field: str) -> int:
    if not _is_exact_int(value) or value < 0 or value > MAX_SAFE_INT:
        raise InvalidInputError("invalid_count", f"{field} must be a non-negative integer")
    return value


def _check_safe_string(value: Any, field: str, *, max_len: int = MAX_ENTRY_ID_LEN) -> str:
    if not isinstance(value, str) or not value:
        raise InvalidInputError("invalid_string", f"{field} must be a non-empty string")
    if len(value) > max_len:
        raise InvalidInputError("string_too_long", f"{field} exceeds maximum length {max_len}")
    for ch in value:
        o = ord(ch)
        if o < 0x20 or o == 0x7F or 0xD800 <= o <= 0xDFFF:
            raise InvalidInputError(
                "unsafe_string_character",
                f"{field} contains forbidden control or surrogate character",
            )
    return value


_canonical_casefold = _SP.canonical_casefold
darwin_norm_key = _SP.darwin_norm_key


def _validate_abs_path(path: str, field: str) -> str:
    _check_safe_string(path, field)
    if not path.startswith("/") or path == "/":
        raise InvalidInputError("invalid_path", f"{field} must be a canonical non-root absolute path")
    if "//" in path or path.endswith("/"):
        raise InvalidInputError("invalid_path", f"{field} must not contain '//' or trailing '/'")
    parts = path.split("/")[1:]
    if any(p in ("", ".", "..") for p in parts):
        raise InvalidInputError("path_traversal", f"{field} must not contain '.' or '..' segments")
    return path


def _norm_entry_id(kind: str, entry_id: str, supervisor: str) -> str:
    if kind in ("file", "symlink"):
        if supervisor == "launchd":
            return darwin_norm_key(entry_id)
        return entry_id
    return entry_id


def _unit_writer_covers(key: str, unit_name: str) -> bool:
    """Exact match, template match (`foo@.service` -> `foo@bar.service`), or `*` prefix."""
    if key.endswith("*"):
        return unit_name.startswith(key[:-1])
    if unit_name == key:
        return True
    m = _TEMPLATE_RE.match(key)
    if m:
        anchor = m.group(1)
        suffix = "." + m.group(2)
        return (
            unit_name.startswith(anchor)
            and unit_name.endswith(suffix)
            and len(unit_name) > len(anchor) + len(suffix)
        )
    return False


def _link_writer_matches(lw_key: str, path: str, supervisor: str) -> bool:
    if supervisor == "launchd":
        n_lw = darwin_norm_key(lw_key)
        n_p = darwin_norm_key(path)
    else:
        n_lw = lw_key
        n_p = path
    if not n_lw.endswith("*"):
        return n_lw == n_p
    lw_parent, _, lw_base = n_lw.rpartition("/")
    p_parent, _, p_base = n_p.rpartition("/")
    if lw_parent != p_parent:
        return False
    return p_base.startswith(lw_base[:-1])


def _parent_dir(path: str, supervisor: str) -> str:
    norm = darwin_norm_key(path) if supervisor == "launchd" else path
    parent, _, _ = norm.rpartition("/")
    return parent or "/"


# ---------------------------------------------------------------------------
# Strict JSON & Safe File Reading (O_NOFOLLOW, no path traversal)
# ---------------------------------------------------------------------------


def _reject_non_finite_constant(token: str) -> Any:
    raise InvalidInputError(
        "non_finite_json_number",
        f"non-finite JSON constant {token!r} is forbidden",
    )


def _no_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, val in pairs:
        if key in out:
            raise InvalidInputError("duplicate_json_key", "duplicate JSON object key detected")
        out[key] = val
    return out


def _check_json_tree_safety(node: Any) -> None:
    """Iterative check rejecting lone surrogates, NUL bytes, and non-finite floats."""
    stack: list[Any] = [node]
    while stack:
        cur = stack.pop()
        if isinstance(cur, dict):
            for k, v in cur.items():
                if not isinstance(k, str):
                    raise InvalidInputError("invalid_json", "object key must be a string")
                if "\x00" in k:
                    raise InvalidInputError("unsafe_string_character", "NUL byte in JSON key")
                try:
                    k.encode("utf-8")
                except UnicodeEncodeError as exc:
                    raise InvalidInputError(
                        "unsafe_string_character", "lone surrogate in JSON key"
                    ) from exc
                stack.append(v)
        elif isinstance(cur, list):
            stack.extend(cur)
        elif isinstance(cur, str):
            if "\x00" in cur:
                raise InvalidInputError("unsafe_string_character", "NUL byte in JSON string")
            try:
                cur.encode("utf-8")
            except UnicodeEncodeError as exc:
                raise InvalidInputError(
                    "unsafe_string_character", "lone surrogate in JSON string"
                ) from exc
        elif isinstance(cur, float):
            if not math.isfinite(cur):
                raise InvalidInputError(
                    "non_finite_json_number", "non-finite floating-point value is forbidden"
                )


def parse_strict_json(raw: bytes | str) -> Any:
    """Parse JSON strictly: UTF-8 only, no duplicate keys, no NaN/Infinity."""
    if isinstance(raw, bytes):
        try:
            text = raw.decode("utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            raise InvalidInputError("invalid_utf8", "input is not valid UTF-8") from exc
    elif isinstance(raw, str):
        text = raw
    else:
        raise InvalidInputError("invalid_input", "JSON input must be bytes or str")
    if not text.strip():
        raise InvalidInputError("empty_input", "input JSON is empty")
    try:
        parsed = json.loads(
            text,
            object_pairs_hook=_no_duplicate_keys,
            parse_constant=_reject_non_finite_constant,
        )
    except InvalidInputError:
        raise
    except (json.JSONDecodeError, ValueError, RecursionError) as exc:
        raise InvalidInputError("malformed_json", "input is not valid JSON") from exc
    _check_json_tree_safety(parsed)
    return parsed


_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_CLOEXEC = getattr(os, "O_CLOEXEC", 0)
_NONBLOCK = getattr(os, "O_NONBLOCK", 0)
_DIR_FLAGS = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | _NOFOLLOW | _CLOEXEC
_ALIAS_MAX_HOPS = 8


def _open_parent_nofollow(raw_path: str) -> tuple[int, str]:
    """Open the parent directory walking every component with O_NOFOLLOW|O_DIRECTORY (N2)."""
    abs_path = Path(os.path.abspath(raw_path))
    name = abs_path.name
    if not name or name in (".", ".."):
        raise InvalidInputError("invalid_path", "input file path has invalid leaf name")
    pending = list(reversed([p for p in os.fspath(abs_path.parent).split(os.sep) if p]))
    try:
        fd = os.open(os.sep, _DIR_FLAGS)
    except OSError as exc:
        raise InvalidInputError("input_io_error", "unable to open filesystem root") from exc
    hops = 0
    try:
        while pending:
            part = pending.pop()
            try:
                nxt = os.open(part, _DIR_FLAGS, dir_fd=fd)
            except OSError as exc:
                if exc.errno not in (errno.ELOOP, errno.ENOTDIR):
                    if exc.errno == errno.ENOENT:
                        raise InvalidInputError("input_not_found", "input file does not exist") from exc
                    if exc.errno == errno.EACCES:
                        raise InvalidInputError("input_unreadable", "input directory is not readable") from exc
                    raise InvalidInputError("input_io_error", "unable to traverse input path") from exc
                parent_st = os.fstat(fd)
                try:
                    lst = os.lstat(part, dir_fd=fd)
                except OSError as exc2:
                    raise InvalidInputError("input_io_error", "unable to stat parent component") from exc2
                # Allow only root-owned system aliases inside root-owned non-writable dirs (e.g. macOS /var, /tmp).
                if not (
                    stat.S_ISLNK(lst.st_mode)
                    and lst.st_uid == 0
                    and parent_st.st_uid == 0
                    and not (parent_st.st_mode & 0o022)
                ):
                    raise InvalidInputError(
                        "symlink_input_refused", "refusing to traverse symlinked parent directory"
                    ) from exc
                hops += 1
                target = os.readlink(part, dir_fd=fd)
                tparts = [c for c in target.split(os.sep) if c not in ("", ".")]
                if hops > _ALIAS_MAX_HOPS or "\x00" in target or not tparts:
                    raise InvalidInputError(
                        "symlink_input_refused", "refusing invalid system symlink alias"
                    ) from exc
                pending.extend(reversed(tparts))
                if target.startswith(os.sep):
                    root_fd = os.open(os.sep, _DIR_FLAGS)
                    stale, fd = fd, root_fd
                    os.close(stale)
                continue
            stale, fd = fd, nxt
            os.close(stale)
    except BaseException:
        os.close(fd)
        raise
    return fd, name


def load_json_file(
    path: str | os.PathLike[str], *, max_bytes: int = MAX_INPUT_BYTES
) -> Any:
    """Safely read and strictly parse a regular JSON file without following symlinks or blocking on FIFOs."""
    if not isinstance(path, (str, os.PathLike)):
        raise InvalidInputError("invalid_path", "input file path must be a string or PathLike")
    raw_path = os.fspath(path)
    if not isinstance(raw_path, str) or not raw_path:
        raise InvalidInputError("invalid_path", "input file path must be non-empty")
    for ch in raw_path:
        o = ord(ch)
        if o < 0x20 or o == 0x7F:
            raise InvalidInputError("invalid_path", "input file path contains control characters")
    if ".." in Path(raw_path).parts:
        raise InvalidInputError("path_traversal", "input file path must not contain '..' segments")

    dir_fd, leaf = _open_parent_nofollow(raw_path)
    flags = os.O_RDONLY | _NOFOLLOW | _CLOEXEC | _NONBLOCK
    try:
        try:
            fd = os.open(leaf, flags, dir_fd=dir_fd)
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise InvalidInputError(
                    "symlink_input_refused", "refusing to read symlinked input file"
                ) from exc
            if exc.errno == errno.ENOENT:
                raise InvalidInputError("input_not_found", "input file does not exist") from exc
            if exc.errno == errno.EACCES:
                raise InvalidInputError("input_unreadable", "input file is not readable") from exc
            raise InvalidInputError("input_io_error", "unable to open input file") from exc

        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise InvalidInputError(
                    "non_regular_input_file", "input path must be a regular file"
                )
            if st.st_size > max_bytes:
                raise InvalidInputError(
                    "input_too_large", f"input file exceeds maximum size of {max_bytes} bytes"
                )
            chunks: list[bytes] = []
            total = 0
            while True:
                chunk = os.read(fd, 65536)
                if not chunk:
                    break
                total += len(chunk)
                if total > max_bytes:
                    raise InvalidInputError(
                        "input_too_large", f"input file exceeds maximum size of {max_bytes} bytes"
                    )
                chunks.append(chunk)
        except InvalidInputError:
            raise
        except OSError as exc:
            raise InvalidInputError("input_io_error", "unable to read input file") from exc
        finally:
            os.close(fd)
    finally:
        os.close(dir_fd)

    return parse_strict_json(b"".join(chunks))


# ---------------------------------------------------------------------------
# Schema v11 Goal File Validation & Indexing
# ---------------------------------------------------------------------------


def validate_goal_file(goal_doc: Any) -> dict[str, Any]:
    """Validate a Schema v11 goal document and return a normalized lookup model."""
    if not isinstance(goal_doc, dict):
        raise InvalidInputError("invalid_goal", "goal document must be a JSON object")

    expected_top = {"schema_version", "host", "domains"}
    if set(goal_doc.keys()) != expected_top:
        raise InvalidInputError(
            "invalid_goal",
            "goal document must contain exactly 'schema_version', 'host', and 'domains'",
        )

    sv = goal_doc["schema_version"]
    if not _is_exact_int(sv) or sv != GOAL_SCHEMA_VERSION:
        raise InvalidInputError(
            "unsupported_schema_version",
            f"goal schema_version must be integer {GOAL_SCHEMA_VERSION}",
        )

    host = goal_doc["host"]
    if not isinstance(host, str) or not _HOST_KEY_RE.match(host):
        raise InvalidInputError("invalid_host_key", "goal host must be an ed25519 public key")

    raw_domains = goal_doc["domains"]
    if not isinstance(raw_domains, dict) or not raw_domains:
        raise InvalidInputError("invalid_goal", "goal domains must be a non-empty object")
    if "device-trust" not in raw_domains:
        raise InvalidInputError("missing_device_trust", "goal domains must include 'device-trust'")

    dt = raw_domains["device-trust"]
    if not isinstance(dt, dict):
        raise InvalidInputError("invalid_device_trust", "device-trust domain must be an object")
    if dt.get("coverage") != "comprehensive":
        raise InvalidInputError(
            "invalid_device_trust", "device-trust domain must have coverage 'comprehensive'"
        )
    dt_entries = dt.get("entries")
    if not isinstance(dt_entries, dict):
        raise InvalidInputError("invalid_device_trust", "device-trust must carry entries")
    sup_map = dt_entries.get("supervisor")
    if not isinstance(sup_map, dict) or not isinstance(sup_map.get("host"), dict):
        raise InvalidInputError(
            "missing_supervisor", "device-trust must declare entries.supervisor.host"
        )
    sup_host = sup_map["host"]
    supervisor = sup_host.get("name")
    if sup_host.get("state") != "present" or supervisor not in VALID_SUPERVISORS:
        raise InvalidInputError(
            "invalid_supervisor",
            "device-trust supervisor.host.name must be launchd, systemd, runit, or nixos",
        )

    parsed_domains: dict[str, dict[str, Any]] = {}
    service_decls_by_id: dict[str, list[tuple[str, str]]] = {}

    for dname in sorted(raw_domains.keys()):
        if not isinstance(dname, str) or len(dname) > 64 or not _IDENTIFIER_RE.match(dname):
            raise InvalidInputError("invalid_domain_name", "domain name must be a valid identifier")
        dom = raw_domains[dname]
        if not isinstance(dom, dict):
            raise InvalidInputError("invalid_domain", f"domain '{dname}' must be an object")
        extra_dom_keys = set(dom.keys()) - {"coverage", "entries"}
        if extra_dom_keys or "coverage" not in dom:
            raise InvalidInputError(
                "invalid_domain",
                f"domain '{dname}' must have 'coverage' and optional 'entries' only",
            )
        cov = dom["coverage"]
        if not isinstance(cov, str) or cov not in VALID_COVERAGES:
            raise InvalidInputError(
                "invalid_coverage",
                f"domain '{dname}' has unsupported coverage value",
            )

        raw_entries = dom.get("entries")
        if raw_entries is not None and not isinstance(raw_entries, dict):
            raise InvalidInputError("invalid_entries", f"domain '{dname}' entries must be an object")
        # N5 / §9.7: deliberately-unmanaged domains MUST NOT declare entries.
        if cov == "deliberately-unmanaged" and raw_entries is not None and raw_entries:
            raise InvalidInputError(
                "invalid_domain",
                f"deliberately-unmanaged domain '{dname}' must not declare entries",
            )

        declared: dict[tuple[str, str], dict[str, Any]] = {}
        unit_writers: list[tuple[str, str]] = []
        unit_packages: dict[str, str] = {}
        link_writers: list[tuple[str, str]] = []
        scoped_dirs: set[str] = set()

        if dname == "device-trust":
            if raw_entries is not None:
                unknown_trust = set(raw_entries.keys()) - VALID_TRUST_KINDS
                if unknown_trust:
                    raise InvalidInputError(
                        "unknown_entry_kind", "device-trust contains an unknown entry kind"
                    )
        elif raw_entries is not None:
            unknown_kinds = set(raw_entries.keys()) - VALID_STATE_KINDS
            if unknown_kinds:
                raise InvalidInputError(
                    "unknown_entry_kind", f"domain '{dname}' contains an unknown entry kind"
                )
            for kind, kmap in raw_entries.items():
                if not isinstance(kmap, dict) or not kmap:
                    raise InvalidInputError(
                        "invalid_entries",
                        f"domain '{dname}' kind '{kind}' must be a non-empty object",
                    )
                if kind in VALID_OBSERVED_KINDS:
                    for eid, entry_obj in sorted(kmap.items()):
                        _check_safe_string(eid, f"{dname}.{kind}.id")
                        if kind in ("file", "symlink"):
                            _validate_abs_path(eid, f"{dname}.{kind}.id")
                            scoped_dirs.add(_parent_dir(eid, supervisor))
                        if not isinstance(entry_obj, dict):
                            raise InvalidInputError(
                                "invalid_entry",
                                f"domain '{dname}' {kind} entry must be an object",
                            )
                        state = entry_obj.get("state")
                        if not isinstance(state, str) or state not in VALID_ENTRY_STATES:
                            raise InvalidInputError(
                                "invalid_entry_state",
                                f"domain '{dname}' {kind} entry has invalid state",
                            )
                        norm_id = _norm_entry_id(kind, eid, supervisor)
                        if (kind, norm_id) in declared:
                            raise InvalidInputError(
                                "duplicate_normalized_entry",
                                f"domain '{dname}' has colliding normalized {kind} entries",
                            )
                        declared[(kind, norm_id)] = {
                            "raw_id": eid,
                            "norm_id": norm_id,
                            "kind": kind,
                            "state": state,
                        }
                        if kind == "service":
                            service_decls_by_id.setdefault(eid, []).append((dname, state))
                elif kind == "unit-writer":
                    for wkey, wobj in sorted(kmap.items()):
                        _check_safe_string(wkey, f"{dname}.unit-writer.key")
                        if not isinstance(wobj, dict) or wobj.get("state") != "present":
                            raise InvalidInputError(
                                "invalid_unit_writer",
                                f"domain '{dname}' unit-writer entry must have state 'present'",
                            )
                        writer = wobj.get("writer")
                        if not isinstance(writer, str) or writer not in VALID_UNIT_WRITERS:
                            raise InvalidInputError(
                                "invalid_unit_writer",
                                f"domain '{dname}' unit-writer has unsupported writer",
                            )
                        unit_writers.append((wkey, writer))
                elif kind == "unit-package":
                    for pkg, pobj in sorted(kmap.items()):
                        _check_safe_string(pkg, f"{dname}.unit-package.key")
                        if not isinstance(pobj, dict) or pobj.get("state") != "present":
                            raise InvalidInputError(
                                "invalid_unit_package",
                                f"domain '{dname}' unit-package entry must have state 'present'",
                            )
                        pwriter = pobj.get("writer")
                        if not isinstance(pwriter, str) or pwriter not in VALID_UNIT_PACKAGE_WRITERS:
                            raise InvalidInputError(
                                "invalid_unit_package",
                                f"domain '{dname}' unit-package has unsupported writer",
                            )
                        unit_packages[pkg] = pwriter
                elif kind == "link-writer":
                    for lwkey, lwobj in sorted(kmap.items()):
                        _check_safe_string(lwkey, f"{dname}.link-writer.key")
                        lw_base = lwkey[:-1] if lwkey.endswith("*") else lwkey
                        _validate_abs_path(lw_base, f"{dname}.link-writer.key")
                        if not isinstance(lwobj, dict) or lwobj.get("state") != "present":
                            raise InvalidInputError(
                                "invalid_link_writer",
                                f"domain '{dname}' link-writer entry must have state 'present'",
                            )
                        lwriter = lwobj.get("writer")
                        if not isinstance(lwriter, str) or lwriter not in VALID_LINK_WRITERS:
                            raise InvalidInputError(
                                "invalid_link_writer",
                                f"domain '{dname}' link-writer has unsupported writer",
                            )
                        link_writers.append((lwkey, lwriter))
                        scoped_dirs.add(_parent_dir(lwkey, supervisor))

        parsed_domains[dname] = {
            "coverage": cov,
            "declared": declared,
            "unit_writers": unit_writers,
            "unit_packages": unit_packages,
            "link_writers": link_writers,
            "scoped_dirs": scoped_dirs,
            "entry_kinds": frozenset(raw_entries.keys()) if raw_entries is not None else frozenset(),
        }

    # Detect contradictory service declarations across domains (present vs absent).
    service_conflicts: dict[str, list[str]] = {}
    for sid, decls in sorted(service_decls_by_id.items()):
        if len({s for _, s in decls}) > 1:
            service_conflicts[sid] = sorted({d for d, _ in decls})

    return {
        "schema_version": GOAL_SCHEMA_VERSION,
        "host": host,
        "supervisor": supervisor,
        "domains": parsed_domains,
        "service_conflicts": service_conflicts,
    }


# ---------------------------------------------------------------------------
# Inventory Validation (unit_classifier output OR normalized host inventory)
# ---------------------------------------------------------------------------


def _is_unit_classifier_output(doc: Any) -> bool:
    if not isinstance(doc, dict):
        return False
    summary = doc.get("summary")
    return (
        isinstance(summary, dict)
        and summary.get("row_type") == "domain_coverage"
        and "extra_scan" in summary
        and "units" in doc
        and "incomplete" in doc
    )


def _validate_unit_classifier_doc(doc: Any) -> dict[str, Any]:
    if not isinstance(doc, dict):
        raise InvalidInputError("invalid_inventory", "unit_classifier payload must be an object")
    required = {"summary", "units", "incomplete"}
    if not required.issubset(doc.keys()):
        raise InvalidInputError(
            "invalid_inventory",
            "unit_classifier payload must contain 'summary', 'units', and 'incomplete'",
        )
    summary = doc["summary"]
    if not isinstance(summary, dict):
        raise InvalidInputError("invalid_inventory", "unit_classifier.summary must be an object")
    if summary.get("row_type") != "domain_coverage":
        raise InvalidInputError(
            "invalid_inventory", "unit_classifier.summary.row_type must be 'domain_coverage'"
        )
    extra_scan = summary.get("extra_scan")
    if not isinstance(extra_scan, str) or extra_scan not in VALID_EXTRA_SCAN:
        raise InvalidInputError(
            "invalid_inventory", "unit_classifier.summary.extra_scan is invalid"
        )
    domain = summary.get("domain", "supervision")
    if not isinstance(domain, str) or not _IDENTIFIER_RE.match(domain):
        raise InvalidInputError("invalid_inventory", "unit_classifier.summary.domain is invalid")

    units = doc["units"]
    incomplete = doc["incomplete"]
    conflicts = doc.get("conflicts", [])
    if not isinstance(units, list) or not isinstance(incomplete, list) or not isinstance(conflicts, list):
        raise InvalidInputError(
            "invalid_inventory", "unit_classifier units/incomplete/conflicts must be arrays"
        )

    validated_units: list[dict[str, Any]] = []
    verdict_counts = {"extra": 0, "two-writers": 0, "unmet-absence": 0, "incomplete": 0}
    seen_unit_ids: set[str] = set()
    for idx, unit in enumerate(units):
        if not isinstance(unit, dict):
            raise InvalidInputError("invalid_inventory", f"unit_classifier.units[{idx}] must be an object")
        uid = _check_safe_string(unit.get("id"), f"unit_classifier.units[{idx}].id")
        if uid in seen_unit_ids:
            raise InvalidInputError("duplicate_observed_entry", "duplicate unit id in unit_classifier output")
        seen_unit_ids.add(uid)
        verdict = unit.get("verdict")
        if not isinstance(verdict, str) or verdict not in VALID_UC_VERDICTS:
            raise InvalidInputError("invalid_inventory", f"unit_classifier.units[{idx}].verdict is invalid")
        rule = unit.get("rule")
        if rule is not None and (not _is_exact_int(rule) or rule < 1 or rule > 11):
            raise InvalidInputError("invalid_inventory", f"unit_classifier.units[{idx}].rule is invalid")
        names_raw = unit.get("names", [uid])
        if not isinstance(names_raw, list) or not names_raw:
            raise InvalidInputError("invalid_inventory", f"unit_classifier.units[{idx}].names must be a list")
        names = [_check_safe_string(n, f"unit_classifier.units[{idx}].names") for n in names_raw]
        if uid not in names:
            names.append(uid)

        artifacts_raw = unit.get("artifacts", [])
        if not isinstance(artifacts_raw, list):
            raise InvalidInputError("invalid_inventory", f"unit_classifier.units[{idx}].artifacts must be a list")
        owner_pkgs: set[str] = set()
        for art in artifacts_raw:
            if not isinstance(art, dict):
                raise InvalidInputError("invalid_inventory", "unit_classifier artifact must be an object")
            owners = art.get("owners")
            if owners is not None:
                if not isinstance(owners, list):
                    raise InvalidInputError("invalid_inventory", "artifact.owners must be a list or null")
                for o in owners:
                    if isinstance(o, str) and o:
                        owner_pkgs.add(o)

        if verdict in verdict_counts:
            verdict_counts[verdict] += 1

        validated_units.append(
            {
                "id": uid,
                "names": sorted(set(names)),
                "verdict": verdict,
                "rule": rule,
                "owner_packages": sorted(owner_pkgs),
            }
        )

    if extra_scan == "complete":
        if incomplete or verdict_counts["incomplete"] > 0:
            raise InvalidInputError(
                "inconsistent_classifier_output",
                "unit_classifier claims 'complete' while incomplete reasons or verdicts exist",
            )
        for fld, vkey in (
            ("extra_entries", "extra"),
            ("two_writers", "two-writers"),
            ("unmet_absence", "unmet-absence"),
        ):
            if fld not in summary:
                raise InvalidInputError(
                    "invalid_inventory",
                    f"unit_classifier.summary.{fld} is required when extra_scan == 'complete'",
                )
            cnt = _require_nonneg_int(summary[fld], f"unit_classifier.summary.{fld}")
            if cnt != verdict_counts[vkey]:
                raise InvalidInputError(
                    "inconsistent_classifier_output",
                    f"unit_classifier.summary.{fld} does not match per-unit verdicts",
                )
    else:
        for fld in ("extra_entries", "two_writers", "unmet_absence"):
            if fld in summary:
                raise InvalidInputError(
                    "inconsistent_classifier_output",
                    f"unit_classifier.summary.{fld} is forbidden when extra_scan != 'complete'",
                )

    return {
        "domain": domain,
        "extra_scan": extra_scan,
        "units": validated_units,
        "incomplete_count": len(incomplete),
        "conflicts_count": len(conflicts),
    }


def _validate_observed_entry(
    raw: Any, *, field: str, default_domain: str | None, supervisor: str
) -> dict[str, Any]:
    if not isinstance(raw, dict):
        raise InvalidInputError("invalid_inventory", f"{field} must be an object")
    unknown = set(raw.keys()) - _ALLOWED_OBSERVED_ENTRY_KEYS
    if unknown:
        raise InvalidInputError(
            "invalid_inventory", f"{field} contains unexpected fields"
        )
    eid = _check_safe_string(raw.get("id"), f"{field}.id")
    kind = raw.get("kind")
    if not isinstance(kind, str) or kind not in VALID_OBSERVED_KINDS:
        raise InvalidInputError("invalid_inventory", f"{field}.kind must be service, file, or symlink")
    if kind in ("file", "symlink"):
        _validate_abs_path(eid, f"{field}.id")

    dom = raw.get("domain", default_domain)
    if dom is not None:
        if not isinstance(dom, str) or len(dom) > 64 or not _IDENTIFIER_RE.match(dom):
            raise InvalidInputError("invalid_inventory", f"{field}.domain is invalid")
        if default_domain is not None and dom != default_domain:
            raise InvalidInputError(
                "invalid_inventory",
                f"{field}.domain disagrees with enclosing domain bucket",
            )

    present = raw.get("present", True)
    if type(present) is not bool:
        raise InvalidInputError("invalid_inventory", f"{field}.present must be a boolean")

    if "writer" in raw and "writers" in raw:
        raise InvalidInputError(
            "invalid_inventory", f"{field} must not specify both 'writer' and 'writers'"
        )
    writers: list[str] = []
    if "writer" in raw:
        w = raw["writer"]
        if not isinstance(w, str) or w not in VALID_OBSERVED_WRITER_NAMES:
            raise InvalidInputError("invalid_inventory", f"{field}.writer has unsupported value")
        writers = [w]
    elif "writers" in raw:
        ws = raw["writers"]
        if not isinstance(ws, list):
            raise InvalidInputError("invalid_inventory", f"{field}.writers must be an array")
        for w in ws:
            if not isinstance(w, str) or w not in VALID_OBSERVED_WRITER_NAMES:
                raise InvalidInputError("invalid_inventory", f"{field}.writers contains unsupported value")
            writers.append(w)
    writers = sorted(set(writers))

    owner_packages: list[str] = []
    if "owner_packages" in raw:
        op = raw["owner_packages"]
        if not isinstance(op, list):
            raise InvalidInputError("invalid_inventory", f"{field}.owner_packages must be an array")
        for pkg in op:
            owner_packages.append(_check_safe_string(pkg, f"{field}.owner_packages", max_len=128))
        owner_packages = sorted(set(owner_packages))

    managed_by_tendcf = raw.get("managed_by_tendcf", False)
    if type(managed_by_tendcf) is not bool:
        raise InvalidInputError("invalid_inventory", f"{field}.managed_by_tendcf must be a boolean")

    link_target_in_generations = raw.get("link_target_in_generations", False)
    if type(link_target_in_generations) is not bool:
        raise InvalidInputError(
            "invalid_inventory", f"{field}.link_target_in_generations must be a boolean"
        )

    ownership_known = raw.get("ownership_known", True)
    if type(ownership_known) is not bool:
        raise InvalidInputError("invalid_inventory", f"{field}.ownership_known must be a boolean")

    verdict = raw.get("verdict")
    if verdict is not None and (not isinstance(verdict, str) or verdict not in VALID_UC_VERDICTS):
        raise InvalidInputError("invalid_inventory", f"{field}.verdict is invalid")

    return {
        "id": eid,
        "norm_id": _norm_entry_id(kind, eid, supervisor),
        "kind": kind,
        "domain": dom,
        "present": present,
        "writers": writers,
        "owner_packages": owner_packages,
        "managed_by_tendcf": managed_by_tendcf,
        "link_target_in_generations": link_target_in_generations,
        "ownership_known": ownership_known,
        "verdict": verdict,
    }


def _validate_reason_code_list(raw: Any, field: str) -> list[str]:
    if not isinstance(raw, list):
        raise InvalidInputError("invalid_inventory", f"{field} must be an array")
    out: list[str] = []
    for item in raw:
        if not isinstance(item, str) or not _REASON_CODE_RE.match(item):
            raise InvalidInputError(
                "invalid_reason_code",
                f"{field} entries must be L6-safe typed reason codes",
            )
        out.append(item)
    return out


def validate_inventory(inventory_doc: Any, *, goal_supervisor: str) -> dict[str, Any]:
    """Validate observed host inventory (unit_classifier output OR normalized inventory)."""
    if not isinstance(inventory_doc, dict) or not inventory_doc:
        raise InvalidInputError(
            "invalid_inventory", "inventory document must be a non-empty JSON object"
        )

    if _is_unit_classifier_output(inventory_doc):
        uc = _validate_unit_classifier_doc(inventory_doc)
        return {
            "mode": "unit_classifier",
            "supervisor": goal_supervisor,
            "scan_status": uc["extra_scan"],
            "incomplete_reasons": [],
            "unit_classifier": uc,
            "has_flat_entries": False,
            "flat_entries": [],
            "domain_scans": {},
        }

    # Normalized host inventory path.
    unknown = set(inventory_doc.keys()) - _ALLOWED_NORMALIZED_INVENTORY_KEYS
    if unknown:
        raise InvalidInputError(
            "invalid_inventory", "normalized inventory contains unexpected top-level keys"
        )
    inv_ver = inventory_doc.get("inventory_version")
    if not _is_exact_int(inv_ver) or inv_ver != INVENTORY_VERSION:
        raise InvalidInputError(
            "invalid_inventory",
            f"normalized inventory must declare integer inventory_version == {INVENTORY_VERSION}",
        )

    inv_sup = inventory_doc.get("supervisor")
    if inv_sup is not None:
        if not isinstance(inv_sup, str) or inv_sup not in VALID_SUPERVISORS:
            raise InvalidInputError("invalid_inventory", "inventory supervisor is unsupported")
        if inv_sup != goal_supervisor:
            raise InvalidInputError(
                "supervisor_mismatch",
                "inventory supervisor does not match goal device-trust supervisor",
            )

    pkg_mgr = inventory_doc.get("pkg_manager")
    if pkg_mgr is not None and (not isinstance(pkg_mgr, str) or pkg_mgr not in VALID_PKG_MANAGERS):
        raise InvalidInputError("invalid_inventory", "inventory pkg_manager is unsupported")

    # B2: scan_status is REQUIRED at top level (never default silently to 'complete').
    if "scan_status" not in inventory_doc:
        raise InvalidInputError(
            "invalid_inventory", "inventory scan_status is required ('complete' or 'incomplete')"
        )
    scan_status = inventory_doc["scan_status"]
    if not isinstance(scan_status, str) or scan_status not in ("complete", "incomplete"):
        raise InvalidInputError(
            "invalid_inventory", "inventory scan_status must be 'complete' or 'incomplete'"
        )

    incomplete_reasons: list[str] = []
    if "incomplete_reasons" in inventory_doc:
        incomplete_reasons = _validate_reason_code_list(
            inventory_doc["incomplete_reasons"], "inventory.incomplete_reasons"
        )
    if scan_status == "complete" and incomplete_reasons:
        raise InvalidInputError(
            "inconsistent_inventory",
            "inventory cannot carry incomplete_reasons when scan_status == 'complete'",
        )

    has_uc = "unit_classifier" in inventory_doc
    has_flat = "entries" in inventory_doc
    has_domains = "domains" in inventory_doc
    if scan_status == "complete" and not (has_uc or has_flat or has_domains):
        raise InvalidInputError(
            "invalid_inventory",
            "complete inventory must provide at least one of 'entries', 'domains', or 'unit_classifier'",
        )

    uc_validated: dict[str, Any] | None = None
    if has_uc:
        uc_validated = _validate_unit_classifier_doc(inventory_doc["unit_classifier"])

    flat_entries: list[dict[str, Any]] = []
    if has_flat:
        raw_flat = inventory_doc["entries"]
        if not isinstance(raw_flat, list):
            raise InvalidInputError("invalid_inventory", "inventory.entries must be an array")
        for idx, item in enumerate(raw_flat):
            flat_entries.append(
                _validate_observed_entry(
                    item,
                    field=f"inventory.entries[{idx}]",
                    default_domain=None,
                    supervisor=goal_supervisor,
                )
            )

    domain_scans: dict[str, dict[str, Any]] = {}
    if has_domains:
        raw_doms = inventory_doc["domains"]
        if not isinstance(raw_doms, dict):
            raise InvalidInputError("invalid_inventory", "inventory.domains must be an object")
        for dname, dobj in sorted(raw_doms.items()):
            if not isinstance(dname, str) or len(dname) > 64 or not _IDENTIFIER_RE.match(dname):
                raise InvalidInputError("invalid_inventory", "inventory domain name is invalid")
            if not isinstance(dobj, dict):
                raise InvalidInputError("invalid_inventory", f"inventory.domains.{dname} must be an object")
            bad_keys = set(dobj.keys()) - _ALLOWED_DOMAIN_INVENTORY_KEYS
            if bad_keys:
                raise InvalidInputError(
                    "invalid_inventory",
                    f"inventory.domains.{dname} contains unexpected keys",
                )
            # B2: per-domain scan_status is REQUIRED (never default silently to 'complete').
            if "scan_status" not in dobj:
                raise InvalidInputError(
                    "invalid_inventory", f"inventory.domains.{dname}.scan_status is required"
                )
            d_scan = dobj["scan_status"]
            if not isinstance(d_scan, str) or d_scan not in VALID_EXTRA_SCAN:
                raise InvalidInputError(
                    "invalid_inventory", f"inventory.domains.{dname}.scan_status is invalid"
                )
            d_reasons: list[str] = []
            if "incomplete_reasons" in dobj:
                d_reasons = _validate_reason_code_list(
                    dobj["incomplete_reasons"], f"inventory.domains.{dname}.incomplete_reasons"
                )
            if d_scan == "complete" and d_reasons:
                raise InvalidInputError(
                    "inconsistent_inventory",
                    f"inventory.domains.{dname} cannot carry incomplete_reasons when complete",
                )
            raw_d_entries = dobj.get("entries", [])
            if not isinstance(raw_d_entries, list):
                raise InvalidInputError(
                    "invalid_inventory", f"inventory.domains.{dname}.entries must be an array"
                )
            d_entries = [
                _validate_observed_entry(
                    item,
                    field=f"inventory.domains.{dname}.entries[{idx}]",
                    default_domain=dname,
                    supervisor=goal_supervisor,
                )
                for idx, item in enumerate(raw_d_entries)
            ]
            domain_scans[dname] = {
                "scan_status": d_scan,
                "incomplete_reasons": d_reasons,
                "entries": d_entries,
            }

    return {
        "mode": "normalized",
        "supervisor": goal_supervisor,
        "scan_status": scan_status,
        "incomplete_reasons": incomplete_reasons,
        "unit_classifier": uc_validated,
        "has_flat_entries": has_flat,
        "flat_entries": flat_entries,
        "domain_scans": domain_scans,
    }


# ---------------------------------------------------------------------------
# Per-Domain Attribution & Classification Engine
# ---------------------------------------------------------------------------


def _compute_migration_pct(migrated: int, extra_entries: int | None) -> float | None:
    """Compute migration completion percentage strictly from observed counts."""
    if extra_entries is None:
        return None
    denom = migrated + extra_entries
    if denom <= 0:
        return None
    return round((migrated / denom) * 100.0, 2)


def _attribute_service_to_domain(
    unit_names: Sequence[str],
    owner_packages: Sequence[str],
    goal: dict[str, Any],
) -> str | None:
    domains = goal["domains"]
    name_set = set(unit_names)

    # 1. Direct declared service match.
    for dname, dom in domains.items():
        if dname == "device-trust":
            continue
        for (kind, norm_id) in dom["declared"]:
            if kind == "service" and norm_id in name_set:
                return dname

    # 2. Covering unit-writer match.
    for dname, dom in domains.items():
        if dname == "device-trust":
            continue
        for wkey, _writer in dom["unit_writers"]:
            if any(_unit_writer_covers(wkey, n) for n in unit_names):
                return dname

    # 3. Declared unit-package owner match.
    if owner_packages:
        pkg_set = set(owner_packages)
        for dname, dom in domains.items():
            if dname == "device-trust":
                continue
            if pkg_set & set(dom["unit_packages"].keys()):
                return dname

    # 4. Fallback to supervision domain if declared.
    if "supervision" in domains:
        return "supervision"
    state_domains = [d for d in domains if d != "device-trust"]
    if len(state_domains) == 1:
        return state_domains[0]
    return None


def _attribute_path_to_domain(
    kind: str,
    entry_id: str,
    norm_id: str,
    goal: dict[str, Any],
) -> str | None:
    domains = goal["domains"]
    supervisor = goal["supervisor"]

    # 1. Exact declared file/symlink match.
    for dname, dom in domains.items():
        if dname == "device-trust":
            continue
        if (kind, norm_id) in dom["declared"]:
            return dname
        other_kind = "symlink" if kind == "file" else "file"
        if (other_kind, norm_id) in dom["declared"]:
            return dname

    # 2. Covering link-writer match.
    for dname, dom in domains.items():
        if dname == "device-trust":
            continue
        for lwkey, _writer in dom["link_writers"]:
            if _link_writer_matches(lwkey, entry_id, supervisor):
                return dname

    # 3. Directory scope match (unique domain owning entries in same parent directory).
    pdir = _parent_dir(entry_id, supervisor)
    matching_dirs = [
        dname
        for dname, dom in domains.items()
        if dname != "device-trust" and pdir in dom["scoped_dirs"]
    ]
    if len(matching_dirs) == 1:
        return matching_dirs[0]

    return None


def _collect_global_claims(goal: dict[str, Any]) -> dict[str, Any]:
    """Collect cross-domain writer/package claims for two-writers & reservation checks."""
    all_unit_writers: list[tuple[str, str, str]] = []
    all_unit_packages: set[str] = set()
    all_link_writers: list[tuple[str, str, str]] = []
    for dname, dom in goal["domains"].items():
        if dname == "device-trust":
            continue
        for wkey, writer in dom["unit_writers"]:
            all_unit_writers.append((wkey, writer, dname))
        all_unit_packages.update(dom["unit_packages"].keys())
        for lwkey, writer in dom["link_writers"]:
            all_link_writers.append((lwkey, writer, dname))
    return {
        "unit_writers": all_unit_writers,
        "unit_packages": all_unit_packages,
        "link_writers": all_link_writers,
    }


def _classify_normalized_entry(
    obs: dict[str, Any],
    dom: dict[str, Any],
    global_claims: dict[str, Any],
    supervisor: str,
) -> tuple[str, str | None]:
    """Return `(bucket, reason_code)` for a single normalized observed entry.

    Buckets:
      - `"absent_clean"`    (present=False and ownership_known=True)
      - `"matched_present"`
      - `"allowed_external"`
      - `"unmet_absence"`
      - `"two_writers"`
      - `"extra_entry"`
      - `"unknown_entry"`
    """
    kind = obs["kind"]
    eid = obs["id"]
    norm_id = obs["norm_id"]
    writers = set(obs["writers"])
    owner_pkgs = set(obs["owner_packages"])
    verdict = obs["verdict"]

    # 1. Fail-closed unknown ownership / incomplete probe.
    if (
        not obs["ownership_known"]
        or "unknown" in writers
        or verdict == "incomplete"
    ):
        return "unknown_entry", "ownership_unknown"

    if not obs["present"]:
        return "absent_clean", None

    decl = dom["declared"].get((kind, norm_id))

    # 2. Explicit upstream verdicts when provided.
    if verdict == "unmet-absence":
        return "unmet_absence", "tombstone_still_present"
    if verdict == "two-writers":
        return "two_writers", "upstream_two_writers"

    # 3. Declared tombstone still present on host.
    if decl is not None and decl["state"] == "absent":
        return "unmet_absence", "tombstone_still_present"

    is_tendcf_owned = (
        bool(writers & TENDCF_WRITERS)
        or obs["managed_by_tendcf"]
        or obs["link_target_in_generations"]
    )
    foreign_writers = writers - TENDCF_WRITERS
    foreign_tool_writers = foreign_writers - {"operator"}
    has_foreign_owner = bool(foreign_writers) or bool(owner_pkgs)
    has_foreign_tool_or_pkg = bool(foreign_tool_writers) or bool(owner_pkgs)

    # Determine covering reservations.
    covering_uw: list[tuple[str, str, str]] = []
    covering_lw: list[tuple[str, str, str]] = []
    if kind == "service":
        covering_uw = [
            item for item in global_claims["unit_writers"] if _unit_writer_covers(item[0], eid)
        ]
    else:
        covering_lw = [
            item
            for item in global_claims["link_writers"]
            if _link_writer_matches(item[0], eid, supervisor)
        ]

    has_cfengine_claim = any(w == "cfengine" for _, w, _ in covering_uw)
    noncf_uw_writers = {w for _, w, _ in covering_uw if w != "cfengine"}
    lw_writers = {w for _, w, _ in covering_lw}

    # 4. Two-writers detection.
    if is_tendcf_owned and has_foreign_owner:
        return "two_writers", "tendcf_and_foreign_writer"
    if decl is not None and decl["state"] == "present" and has_foreign_owner:
        return "two_writers", "declared_entry_foreign_writer"
    if has_cfengine_claim and has_foreign_tool_or_pkg:
        return "two_writers", "cfengine_claim_over_foreign_owner"
    if len(foreign_writers) > 1:
        return "two_writers", "multiple_foreign_writers"
    if kind == "service" and noncf_uw_writers and foreign_writers and not (foreign_writers <= noncf_uw_writers):
        return "two_writers", "writer_reservation_mismatch"
    if kind in ("file", "symlink") and lw_writers and foreign_writers and not (foreign_writers <= lw_writers):
        return "two_writers", "link_writer_reservation_mismatch"

    # 5. Declared present entry cleanly matched.
    if decl is not None and decl["state"] == "present":
        if verdict == "extra":
            return "extra_entry", "upstream_extra_entry"
        return "matched_present", None

    # 6. Undeclared entry: check allowed external writer/package reservations.
    if verdict == "extra":
        return "extra_entry", "upstream_extra_entry"

    if kind == "service":
        if has_cfengine_claim:
            # Rule 7 equivalent: cfengine-claimed local unit with no service entry.
            return "extra_entry", "cfengine_claim_without_service_entry"
        if owner_pkgs:
            if owner_pkgs <= global_claims["unit_packages"] and not foreign_writers:
                return "allowed_external", None
            if owner_pkgs <= global_claims["unit_packages"] and foreign_writers <= VALID_UNIT_PACKAGE_WRITERS:
                return "allowed_external", None
            return "extra_entry", "undeclared_package_owner"
        if noncf_uw_writers:
            if not foreign_writers or (foreign_writers <= noncf_uw_writers):
                return "allowed_external", None
        if is_tendcf_owned:
            return "extra_entry", "undeclared_tendcf_entry"
        return "extra_entry", "undeclared_extra_entry"

    # kind in ("file", "symlink")
    if lw_writers and not is_tendcf_owned and not owner_pkgs:
        if not foreign_writers or (foreign_writers <= lw_writers):
            return "allowed_external", None
    if is_tendcf_owned:
        return "extra_entry", "undeclared_tendcf_entry"
    if owner_pkgs:
        return "extra_entry", "undeclared_package_owner"
    return "extra_entry", "undeclared_extra_entry"


def _uc_reason_code(verdict: str, rule: int | None) -> str:
    if rule is not None and rule in _UC_RULE_REASON_CODES:
        return _UC_RULE_REASON_CODES[rule]
    fallback = {
        "extra": "unit_classifier_extra",
        "two-writers": "unit_classifier_two_writers",
        "unmet-absence": "unit_classifier_unmet_absence",
        "incomplete": "unit_classifier_incomplete",
    }
    return fallback.get(verdict, "unit_classifier_unknown")


def _domain_has_service_scope(dom: Mapping[str, Any]) -> bool:
    return any(k == "service" for k, _ in dom["declared"]) or bool(
        dom["unit_writers"] or dom["unit_packages"]
    )


def _domain_has_path_scope(dom: Mapping[str, Any]) -> bool:
    return (
        any(k in ("file", "symlink") for k, _ in dom["declared"])
        or bool(dom["link_writers"])
        or ("artifact-tree" in dom["entry_kinds"])
    )


def build_extra_entries_report(goal_doc: Any, inventory_doc: Any) -> dict[str, Any]:
    """Compute a deterministic, L6-opaque per-domain extra-entry report."""
    goal = validate_goal_file(goal_doc)
    inv = validate_inventory(inventory_doc, goal_supervisor=goal["supervisor"])
    supervisor = goal["supervisor"]
    global_claims = _collect_global_claims(goal)

    # Per-domain accumulators.
    acc: dict[str, dict[str, Any]] = {}
    for dname, dom in goal["domains"].items():
        declared_present = sum(1 for e in dom["declared"].values() if e["state"] == "present")
        declared_absent = sum(1 for e in dom["declared"].values() if e["state"] == "absent")
        init_scan = (
            "not-run"
            if (dname == "device-trust" or dom["coverage"] == "deliberately-unmanaged")
            else "complete"
        )
        acc[dname] = {
            "coverage": dom["coverage"],
            "extra_scan": init_scan,
            "declared_present": declared_present,
            "declared_absent": declared_absent,
            "matched_present": 0,
            "unmet_absence": 0,
            "two_writers": 0,
            "extra_entries": 0,
            "unknown_entries": 0,
            "observed_present_keys": set(),
            "seen_obs_keys": set(),
            "findings": [],
            "service_scanned": False,
            "path_scanned": False,
        }

    undeclared_domains: dict[str, list[dict[str, str]]] = {}

    def _add_finding(
        dname: str, *, category: str, kind: str, entry_id: str, reason_code: str
    ) -> None:
        acc[dname]["findings"].append(
            {
                "category": category,
                "kind": kind,
                "entry_id": entry_id,
                "reason_code": reason_code,
            }
        )

    # Mark contradictory cross-domain service declarations immediately (fail-closed).
    for sid, dom_list in goal["service_conflicts"].items():
        for dname in dom_list:
            acc[dname]["extra_scan"] = "incomplete"
            acc[dname]["unknown_entries"] += 1
            _add_finding(
                dname,
                category="unknown_entry",
                kind="service",
                entry_id=sid,
                reason_code="contradictory_service_declarations",
            )

    # 1. Process unit_classifier output (if direct or embedded).
    # unit_classifier inspects service units only; it never scans file/symlink paths.
    uc = inv["unit_classifier"]
    if uc is not None:
        uc_scan = uc["extra_scan"]
        uc_dom = uc["domain"]
        uc_touched_domains: set[str] = set()
        if uc_dom in acc and uc_dom != "device-trust":
            dom_uc = goal["domains"][uc_dom]
            if not (_domain_has_path_scope(dom_uc) and not _domain_has_service_scope(dom_uc)):
                acc[uc_dom]["service_scanned"] = True
                uc_touched_domains.add(uc_dom)
                if acc[uc_dom]["coverage"] != "deliberately-unmanaged":
                    acc[uc_dom]["extra_scan"] = uc_scan
        for dname, dom in goal["domains"].items():
            if dname == "device-trust":
                continue
            if _domain_has_service_scope(dom):
                acc[dname]["service_scanned"] = True
                uc_touched_domains.add(dname)
                if acc[dname]["coverage"] != "deliberately-unmanaged" and uc_scan != "complete":
                    acc[dname]["extra_scan"] = uc_scan

        uc_undeclared_cat = {
            "extra": "extra_entry",
            "two-writers": "two_writers",
            "unmet-absence": "unmet_absence",
            "incomplete": "unknown_entry",
        }
        for u in uc["units"]:
            uid = u["id"]
            names = u["names"]
            verdict = u["verdict"]
            rule = u["rule"]
            dname = _attribute_service_to_domain(names, u["owner_packages"], goal)
            if dname is None:
                if verdict != "clean":
                    undeclared_domains.setdefault("undeclared", []).append(
                        {
                            "category": uc_undeclared_cat.get(verdict, "unknown_entry"),
                            "kind": "service",
                            "entry_id": uid,
                            "reason_code": _uc_reason_code(verdict, rule),
                        }
                    )
                continue

            acc[dname]["service_scanned"] = True
            uc_touched_domains.add(dname)
            dom = goal["domains"][dname]
            matched_decl_key: tuple[str, str] | None = None
            for n in names:
                if ("service", n) in dom["declared"]:
                    matched_decl_key = ("service", n)
                    break

            acc[dname]["seen_obs_keys"].add(("service", uid))
            if matched_decl_key is not None:
                acc[dname]["seen_obs_keys"].add(matched_decl_key)
                acc[dname]["observed_present_keys"].add(matched_decl_key)

            if verdict == "clean":
                if matched_decl_key is not None and dom["declared"][matched_decl_key]["state"] == "present":
                    acc[dname]["matched_present"] += 1
            elif verdict == "extra":
                acc[dname]["extra_entries"] += 1
                _add_finding(
                    dname,
                    category="extra_entry",
                    kind="service",
                    entry_id=uid,
                    reason_code=_uc_reason_code(verdict, rule),
                )
            elif verdict == "two-writers":
                acc[dname]["two_writers"] += 1
                _add_finding(
                    dname,
                    category="two_writers",
                    kind="service",
                    entry_id=uid,
                    reason_code=_uc_reason_code(verdict, rule),
                )
            elif verdict == "unmet-absence":
                acc[dname]["unmet_absence"] += 1
                _add_finding(
                    dname,
                    category="unmet_absence",
                    kind="service",
                    entry_id=uid,
                    reason_code=_uc_reason_code(verdict, rule),
                )
            elif verdict == "incomplete":
                acc[dname]["unknown_entries"] += 1
                acc[dname]["extra_scan"] = "incomplete"
                _add_finding(
                    dname,
                    category="unknown_entry",
                    kind="service",
                    entry_id=uid,
                    reason_code=_uc_reason_code(verdict, rule),
                )

        if uc_scan == "incomplete":
            for dname in sorted(uc_touched_domains):
                if acc[dname]["coverage"] == "deliberately-unmanaged":
                    continue
                acc[dname]["extra_scan"] = "incomplete"
                if not any(f["category"] == "unknown_entry" for f in acc[dname]["findings"]):
                    acc[dname]["unknown_entries"] += 1
                    _add_finding(
                        dname,
                        category="scan_incomplete",
                        kind="domain",
                        entry_id=dname,
                        reason_code="unit_classifier_scan_incomplete",
                    )
        elif uc_scan == "not-run":
            for dname in sorted(uc_touched_domains):
                if acc[dname]["coverage"] == "deliberately-unmanaged":
                    continue
                acc[dname]["extra_scan"] = "not-run"
                acc[dname]["unknown_entries"] += 1
                rc = (
                    "scan_not_run_for_comprehensive_domain"
                    if acc[dname]["coverage"] == "comprehensive"
                    else "scan_not_run_for_burndown_domain"
                )
                _add_finding(
                    dname,
                    category="scan_incomplete",
                    kind="domain",
                    entry_id=dname,
                    reason_code=rc,
                )

    # 2. Process normalized inventory (global incomplete, per-domain buckets, flat entries).
    if inv["mode"] == "normalized":
        if inv["scan_status"] == "incomplete":
            reason = inv["incomplete_reasons"][0] if inv["incomplete_reasons"] else "inventory_scan_incomplete"
            for dname in acc:
                if dname == "device-trust":
                    continue
                if acc[dname]["coverage"] != "deliberately-unmanaged":
                    acc[dname]["extra_scan"] = "incomplete"
                    acc[dname]["unknown_entries"] += 1
                    _add_finding(
                        dname,
                        category="scan_incomplete",
                        kind="domain",
                        entry_id=dname,
                        reason_code=reason,
                    )

        # Mark host-wide flat entries scan across all domains.
        if inv["has_flat_entries"]:
            for dname in acc:
                acc[dname]["service_scanned"] = True
                acc[dname]["path_scanned"] = True

        # Process explicit per-domain inventory buckets.
        all_obs_entries: list[tuple[str | None, dict[str, Any]]] = []
        for dname, dscan in inv["domain_scans"].items():
            if dname in acc:
                acc[dname]["service_scanned"] = True
                acc[dname]["path_scanned"] = True
                if acc[dname]["coverage"] != "deliberately-unmanaged":
                    if dscan["scan_status"] != "complete":
                        acc[dname]["extra_scan"] = dscan["scan_status"]
                        acc[dname]["unknown_entries"] += 1
                        reason = (
                            dscan["incomplete_reasons"][0]
                            if dscan["incomplete_reasons"]
                            else "domain_scan_incomplete"
                        )
                        _add_finding(
                            dname,
                            category="scan_incomplete",
                            kind="domain",
                            entry_id=dname,
                            reason_code=reason,
                        )
            for item in dscan["entries"]:
                all_obs_entries.append((dname, item))

        for item in inv["flat_entries"]:
            all_obs_entries.append((item["domain"], item))

        for explicit_dom, obs in all_obs_entries:
            if explicit_dom is not None:
                target_dom: str | None = explicit_dom
            elif obs["kind"] == "service":
                target_dom = _attribute_service_to_domain([obs["id"]], obs["owner_packages"], goal)
            else:
                target_dom = _attribute_path_to_domain(obs["kind"], obs["id"], obs["norm_id"], goal)

            if target_dom is None or target_dom not in acc:
                bucket_name = target_dom if target_dom is not None else "undeclared"
                is_unknown = (
                    not obs["ownership_known"]
                    or "unknown" in obs["writers"]
                    or obs["verdict"] == "incomplete"
                )
                if is_unknown:
                    undeclared_domains.setdefault(bucket_name, []).append(
                        {
                            "category": "unknown_entry",
                            "kind": obs["kind"],
                            "entry_id": obs["id"],
                            "reason_code": "ownership_unknown",
                        }
                    )
                elif obs["present"]:
                    if obs["verdict"] == "two-writers":
                        cat, rc = "two_writers", "upstream_two_writers"
                    elif obs["verdict"] == "unmet-absence":
                        cat, rc = "unmet_absence", "tombstone_still_present"
                    else:
                        cat, rc = "extra_entry", "undeclared_domain_entry"
                    undeclared_domains.setdefault(bucket_name, []).append(
                        {
                            "category": cat,
                            "kind": obs["kind"],
                            "entry_id": obs["id"],
                            "reason_code": rc,
                        }
                    )
                continue

            obs_key = (obs["kind"], obs["norm_id"])
            if obs_key in acc[target_dom]["seen_obs_keys"]:
                raise InvalidInputError(
                    "duplicate_observed_entry",
                    f"duplicate observed {obs['kind']} entry in domain '{target_dom}'",
                )
            acc[target_dom]["seen_obs_keys"].add(obs_key)
            if obs["kind"] == "service":
                acc[target_dom]["service_scanned"] = True
            else:
                acc[target_dom]["path_scanned"] = True

            dom = goal["domains"][target_dom]
            bucket, reason_code = _classify_normalized_entry(obs, dom, global_claims, supervisor)
            if obs["present"] and obs_key in dom["declared"]:
                acc[target_dom]["observed_present_keys"].add(obs_key)

            if bucket == "matched_present":
                acc[target_dom]["matched_present"] += 1
            elif bucket == "unmet_absence":
                acc[target_dom]["unmet_absence"] += 1
                _add_finding(
                    target_dom,
                    category="unmet_absence",
                    kind=obs["kind"],
                    entry_id=obs["id"],
                    reason_code=reason_code or "tombstone_still_present",
                )
            elif bucket == "two_writers":
                acc[target_dom]["two_writers"] += 1
                _add_finding(
                    target_dom,
                    category="two_writers",
                    kind=obs["kind"],
                    entry_id=obs["id"],
                    reason_code=reason_code or "tendcf_and_foreign_writer",
                )
            elif bucket == "extra_entry":
                acc[target_dom]["extra_entries"] += 1
                if acc[target_dom]["coverage"] != "deliberately-unmanaged":
                    _add_finding(
                        target_dom,
                        category="extra_entry",
                        kind=obs["kind"],
                        entry_id=obs["id"],
                        reason_code=reason_code or "undeclared_extra_entry",
                    )
            elif bucket == "unknown_entry":
                acc[target_dom]["unknown_entries"] += 1
                if acc[target_dom]["coverage"] != "deliberately-unmanaged":
                    acc[target_dom]["extra_scan"] = "incomplete"
                _add_finding(
                    target_dom,
                    category="unknown_entry",
                    kind=obs["kind"],
                    entry_id=obs["id"],
                    reason_code=reason_code or "ownership_unknown",
                )

    # 3. Finalize per-domain counts, missing_present, coverage enforcement, and statuses.
    domains_out: dict[str, dict[str, Any]] = {}
    summary: dict[str, Any] = {
        "domains_total": len(acc),
        "domains_comprehensive": 0,
        "domains_not_yet_migrated": 0,
        "domains_deliberately_unmanaged": 0,
        "domains_clean": 0,
        "domains_burning_down": 0,
        "domains_unmanaged": 0,
        "domains_not_scanned": 0,
        "domains_violation": 0,
        "total_declared_present": 0,
        "total_declared_absent": 0,
        "total_matched_present": 0,
        "total_missing_present": 0,
        "total_unmet_absence": 0,
        "total_two_writers": 0,
        "total_extra_entries": 0,
        "total_unknown_entries": 0,
        "not_yet_migrated_backlog": 0,
        "migration_completion_pct": None,
    }
    any_incomplete_non_unmanaged = False
    pct_migrated_total = 0
    pct_extra_total = 0

    for dname in sorted(acc.keys()):
        st = acc[dname]
        dom = goal["domains"][dname]
        cov = st["coverage"]

        # B1: device-trust contains trust kinds never scanned by extra_entries.py;
        # never invent extra_scan="complete", extra_entries=0, or domain_status="clean".
        if dname == "device-trust":
            domains_out[dname] = {
                "coverage": cov,
                "domain_status": "not-scanned",
                "extra_scan": "not-run",
                "declared_present": st["declared_present"],
                "declared_absent": st["declared_absent"],
                "matched_present": 0,
                "missing_present": 0,
                "unmet_absence": None,
                "two_writers": None,
                "extra_entries": None,
                "unknown_entries": 0,
                "migration_completion_pct": None,
                "findings": [],
            }
            summary["domains_comprehensive"] += 1
            summary["domains_not_scanned"] += 1
            continue

        # Fail closed for ANY non-unmanaged state domain whose declared entry
        # kinds were not covered by the supplied inventory (normalized OR direct
        # unit_classifier): never claim complete or 0 extra entries without a scan.
        if cov != "deliberately-unmanaged":
            has_svc_scope = _domain_has_service_scope(dom)
            has_path_scope = _domain_has_path_scope(dom)
            missing_svc_scan = has_svc_scope and not st["service_scanned"]
            missing_path_scan = has_path_scope and not st["path_scanned"]
            no_scan_at_all = not st["service_scanned"] and not st["path_scanned"]
            has_scan_incomplete = any(
                f["category"] == "scan_incomplete" for f in st["findings"]
            )

            if no_scan_at_all:
                if st["extra_scan"] == "complete":
                    st["extra_scan"] = "not-run"
                if not has_scan_incomplete:
                    st["unknown_entries"] += 1
                    _add_finding(
                        dname,
                        category="scan_incomplete",
                        kind="domain",
                        entry_id=dname,
                        reason_code="domain_inventory_missing",
                    )
            else:
                if missing_path_scan:
                    if st["extra_scan"] == "complete":
                        st["extra_scan"] = "incomplete"
                    st["unknown_entries"] += 1
                    _add_finding(
                        dname,
                        category="scan_incomplete",
                        kind="domain",
                        entry_id=dname,
                        reason_code="path_inventory_missing",
                    )
                if missing_svc_scan:
                    if st["extra_scan"] == "complete":
                        st["extra_scan"] = "incomplete"
                    st["unknown_entries"] += 1
                    _add_finding(
                        dname,
                        category="scan_incomplete",
                        kind="domain",
                        entry_id=dname,
                        reason_code="service_inventory_missing",
                    )

        # Compute missing_present for declared present entries not observed on host.
        missing_present = 0
        for (kind, norm_id), decl in sorted(dom["declared"].items()):
            if decl["state"] == "present" and (kind, norm_id) not in st["observed_present_keys"]:
                missing_present += 1
                _add_finding(
                    dname,
                    category="missing_present",
                    kind=kind,
                    entry_id=decl["raw_id"],
                    reason_code=f"declared_{kind}_missing",
                )

        # Coverage-specific extra_entries, two_writers, unmet_absence & domain_status enforcement (B3 / R3d).
        # Whenever extra_scan != "complete", extra_entries, two_writers, and unmet_absence MUST be None.
        if cov == "deliberately-unmanaged":
            extra_scan = "not-run"
            extra_entries_out: int | None = None
            two_writers_out: int | None = None
            unmet_absence_out: int | None = None
            has_violation = (
                st["two_writers"] > 0
                or st["unmet_absence"] > 0
                or st["unknown_entries"] > 0
            )
            domain_status = "violation" if has_violation else "unmanaged"
        elif cov == "not-yet-migrated":
            extra_scan = st["extra_scan"]
            if extra_scan != "complete":
                extra_entries_out = None
                two_writers_out = None
                unmet_absence_out = None
                any_incomplete_non_unmanaged = True
                domain_status = "violation"
            else:
                extra_entries_out = st["extra_entries"]
                two_writers_out = st["two_writers"]
                unmet_absence_out = st["unmet_absence"]
                if (
                    st["two_writers"] > 0
                    or st["unmet_absence"] > 0
                    or st["unknown_entries"] > 0
                ):
                    domain_status = "violation"
                else:
                    domain_status = "burning-down"
        else:  # comprehensive (Note N6: domain_status is extra-side / policy compliance)
            extra_scan = st["extra_scan"]
            if extra_scan != "complete":
                extra_entries_out = None
                two_writers_out = None
                unmet_absence_out = None
                any_incomplete_non_unmanaged = True
                domain_status = "violation"
            else:
                extra_entries_out = st["extra_entries"]
                two_writers_out = st["two_writers"]
                unmet_absence_out = st["unmet_absence"]
                if (
                    st["extra_entries"] > 0
                    or st["unknown_entries"] > 0
                    or st["two_writers"] > 0
                    or st["unmet_absence"] > 0
                ):
                    domain_status = "violation"
                else:
                    domain_status = "clean"

        mig_pct = (
            _compute_migration_pct(st["matched_present"], extra_entries_out)
            if cov != "deliberately-unmanaged"
            else None
        )

        findings_sorted = sorted(
            st["findings"],
            key=lambda f: (f["category"], f["kind"], f["entry_id"], f["reason_code"]),
        )

        domains_out[dname] = {
            "coverage": cov,
            "domain_status": domain_status,
            "extra_scan": extra_scan,
            "declared_present": st["declared_present"],
            "declared_absent": st["declared_absent"],
            "matched_present": st["matched_present"],
            "missing_present": missing_present,
            "unmet_absence": unmet_absence_out,
            "two_writers": two_writers_out,
            "extra_entries": extra_entries_out,
            "unknown_entries": st["unknown_entries"],
            "migration_completion_pct": mig_pct,
            "findings": findings_sorted,
        }

        if cov == "comprehensive":
            summary["domains_comprehensive"] += 1
        elif cov == "not-yet-migrated":
            summary["domains_not_yet_migrated"] += 1
        else:
            summary["domains_deliberately_unmanaged"] += 1

        if domain_status == "clean":
            summary["domains_clean"] += 1
        elif domain_status == "burning-down":
            summary["domains_burning_down"] += 1
        elif domain_status == "unmanaged":
            summary["domains_unmanaged"] += 1
        else:
            summary["domains_violation"] += 1

        summary["total_declared_present"] += st["declared_present"]
        summary["total_declared_absent"] += st["declared_absent"]
        summary["total_matched_present"] += st["matched_present"]
        summary["total_missing_present"] += missing_present
        summary["total_unknown_entries"] += st["unknown_entries"]
        if extra_scan == "complete":
            assert extra_entries_out is not None
            assert two_writers_out is not None
            assert unmet_absence_out is not None
            summary["total_unmet_absence"] += unmet_absence_out
            summary["total_two_writers"] += two_writers_out
            summary["total_extra_entries"] += extra_entries_out
            if cov == "not-yet-migrated":
                summary["not_yet_migrated_backlog"] += extra_entries_out
            pct_migrated_total += st["matched_present"]
            pct_extra_total += extra_entries_out

    undeclared_out = {
        k: sorted(v, key=lambda f: (f["category"], f["kind"], f["entry_id"], f["reason_code"]))
        for k, v in sorted(undeclared_domains.items())
    }
    for findings in undeclared_out.values():
        for f in findings:
            cat = f["category"]
            if cat == "extra_entry":
                summary["total_extra_entries"] += 1
                pct_extra_total += 1
            elif cat in ("unknown_entry", "scan_incomplete"):
                summary["total_unknown_entries"] += 1
                any_incomplete_non_unmanaged = True
            elif cat == "two_writers":
                summary["total_two_writers"] += 1
            elif cat == "unmet_absence":
                summary["total_unmet_absence"] += 1

    # B3 / B7 / R3d: a partial count is NEVER reported as a total! Null all scan-dependent
    # summary totals whenever any contributing non-unmanaged domain is incomplete or not-run.
    # Also null total_two_writers and total_unmet_absence whenever any deliberately-unmanaged
    # domain is present (its extra_scan is "not-run" and it can still emit two_writers /
    # unmet_absence findings, so integer totals would omit DU findings or report a partial bound).
    if any_incomplete_non_unmanaged:
        summary["total_extra_entries"] = None
        summary["not_yet_migrated_backlog"] = None
        summary["total_two_writers"] = None
        summary["total_unmet_absence"] = None
        summary["total_unknown_entries"] = None
        summary["migration_completion_pct"] = None
    else:
        summary["migration_completion_pct"] = _compute_migration_pct(
            pct_migrated_total, pct_extra_total
        )
        if summary["domains_deliberately_unmanaged"] > 0:
            summary["total_two_writers"] = None
            summary["total_unmet_absence"] = None

    if summary["domains_violation"] > 0 or undeclared_out:
        overall_status = "violation"
    elif summary["domains_burning_down"] > 0:
        overall_status = "burning-down"
    else:
        overall_status = "clean"

    report: dict[str, Any] = {
        "report_version": REPORT_VERSION,
        "report_kind": "extra-entries",
        "schema_version": goal["schema_version"],
        "host": goal["host"],
        "supervisor": supervisor,
        "overall_status": overall_status,
        "summary": summary,
        "domains": domains_out,
    }
    if undeclared_out:
        report["undeclared_domains"] = undeclared_out
    return report


# ---------------------------------------------------------------------------
# Stage 11 Burn-Down Delta Comparison
# ---------------------------------------------------------------------------


def _validate_report_for_diff(report: Any, label: str) -> dict[str, Any]:
    if not isinstance(report, dict):
        raise InvalidInputError("invalid_report", f"{label} must be a JSON object")
    if not _is_exact_int(report.get("report_version")) or report["report_version"] != REPORT_VERSION:
        raise InvalidInputError(
            "invalid_report", f"{label}.report_version must be integer {REPORT_VERSION}"
        )
    if report.get("report_kind") != "extra-entries":
        raise InvalidInputError("invalid_report", f"{label}.report_kind must be 'extra-entries'")
    host = report.get("host")
    if not isinstance(host, str) or not _HOST_KEY_RE.match(host):
        raise InvalidInputError("invalid_report", f"{label}.host must be an ed25519 key")
    supervisor = report.get("supervisor")
    if not isinstance(supervisor, str) or supervisor not in VALID_SUPERVISORS:
        raise InvalidInputError("invalid_report", f"{label}.supervisor is invalid")
    overall_status = report.get("overall_status")
    if not isinstance(overall_status, str) or overall_status not in VALID_OVERALL_STATUSES:
        raise InvalidInputError("invalid_report", f"{label}.overall_status is invalid")
    domains = report.get("domains")
    if not isinstance(domains, dict) or not domains:
        raise InvalidInputError("invalid_report", f"{label}.domains must be a non-empty object")

    norm_domains: dict[str, dict[str, Any]] = {}
    for dname, dobj in sorted(domains.items()):
        if not isinstance(dname, str) or not _IDENTIFIER_RE.match(dname):
            raise InvalidInputError("invalid_report", f"{label} contains an invalid domain name")
        if not isinstance(dobj, dict):
            raise InvalidInputError("invalid_report", f"{label}.domains.{dname} must be an object")
        cov = dobj.get("coverage")
        if not isinstance(cov, str) or cov not in VALID_COVERAGES:
            raise InvalidInputError(
                "invalid_coverage", f"{label}.domains.{dname}.coverage is invalid"
            )
        status = dobj.get("domain_status")
        if not isinstance(status, str) or status not in VALID_DOMAIN_STATUSES:
            raise InvalidInputError(
                "invalid_report", f"{label}.domains.{dname}.domain_status is invalid"
            )
        extra_scan = dobj.get("extra_scan")
        if not isinstance(extra_scan, str) or extra_scan not in VALID_EXTRA_SCAN:
            raise InvalidInputError(
                "invalid_report", f"{label}.domains.{dname}.extra_scan is invalid"
            )

        counts: dict[str, int] = {}
        for fld in (
            "declared_present",
            "declared_absent",
            "matched_present",
            "missing_present",
            "unknown_entries",
        ):
            counts[fld] = _require_nonneg_int(
                dobj.get(fld), f"{label}.domains.{dname}.{fld}"
            )

        # B1 / B3 / R3d: whenever extra_scan != "complete" (including deliberately-unmanaged
        # and device-trust not-scanned), extra_entries, two_writers, and unmet_absence MUST be null.
        if dname == "device-trust":
            if extra_scan != "not-run" or status != "not-scanned":
                raise InvalidInputError(
                    "inconsistent_report",
                    f"{label}.domains.device-trust must have extra_scan='not-run' and domain_status='not-scanned'",
                )
        if cov == "deliberately-unmanaged" and extra_scan != "not-run":
            raise InvalidInputError(
                "inconsistent_report",
                f"{label}.domains.{dname} deliberately-unmanaged must have extra_scan='not-run'",
            )

        nullable_counts: dict[str, int | None] = {}
        if dname == "device-trust" or cov == "deliberately-unmanaged" or extra_scan != "complete":
            for fld in ("extra_entries", "two_writers", "unmet_absence"):
                if dobj.get(fld) is not None:
                    raise InvalidInputError(
                        "invalid_report",
                        f"{label}.domains.{dname}.{fld} must be null when not-scanned, unmanaged, or scan incomplete",
                    )
                nullable_counts[fld] = None
        else:
            for fld in ("extra_entries", "two_writers", "unmet_absence"):
                nullable_counts[fld] = _require_nonneg_int(
                    dobj.get(fld), f"{label}.domains.{dname}.{fld}"
                )

        # N8: domain_status must agree with counts & scan status.
        if dname != "device-trust":
            if cov == "deliberately-unmanaged":
                if status not in ("unmanaged", "violation"):
                    raise InvalidInputError(
                        "inconsistent_report",
                        f"{label}.domains.{dname}.domain_status must be 'unmanaged' or 'violation'",
                    )
            elif cov == "comprehensive":
                must_violate = (
                    extra_scan != "complete"
                    or (nullable_counts["extra_entries"] or 0) > 0
                    or (nullable_counts["two_writers"] or 0) > 0
                    or (nullable_counts["unmet_absence"] or 0) > 0
                    or counts["unknown_entries"] > 0
                )
                if must_violate and status != "violation":
                    raise InvalidInputError(
                        "inconsistent_report",
                        f"{label}.domains.{dname}.domain_status must be 'violation' when comprehensive scan is incomplete or findings > 0",
                    )
                if not must_violate and status != "clean":
                    raise InvalidInputError(
                        "inconsistent_report",
                        f"{label}.domains.{dname}.domain_status must be 'clean' when comprehensive scan is complete with zero findings",
                    )
            else:  # not-yet-migrated
                must_violate = (
                    extra_scan != "complete"
                    or (nullable_counts["two_writers"] or 0) > 0
                    or (nullable_counts["unmet_absence"] or 0) > 0
                    or counts["unknown_entries"] > 0
                )
                if must_violate and status != "violation":
                    raise InvalidInputError(
                        "inconsistent_report",
                        f"{label}.domains.{dname}.domain_status must be 'violation' when not-yet-migrated scan is incomplete or policy violations exist",
                    )
                if not must_violate and status != "burning-down":
                    raise InvalidInputError(
                        "inconsistent_report",
                        f"{label}.domains.{dname}.domain_status must be 'burning-down'",
                    )

        norm_domains[dname] = {
            "coverage": cov,
            "domain_status": status,
            "extra_scan": extra_scan,
            **nullable_counts,
            **counts,
        }

    norm_undeclared: dict[str, list[dict[str, str]]] = {}
    if "undeclared_domains" in report:
        raw_undeclared = report["undeclared_domains"]
        if not isinstance(raw_undeclared, dict):
            raise InvalidInputError(
                "invalid_report", f"{label}.undeclared_domains must be an object"
            )
        cat_alias = {"extra": "extra_entry", "incomplete": "unknown_entry"}
        allowed_kinds = VALID_OBSERVED_KINDS | {"domain"}
        expected_fkeys = {"category", "kind", "entry_id", "reason_code"}
        for bucket, raw_findings in sorted(raw_undeclared.items()):
            if not isinstance(bucket, str) or len(bucket) > 64 or not _IDENTIFIER_RE.match(bucket):
                raise InvalidInputError(
                    "invalid_report",
                    f"{label}.undeclared_domains contains an invalid bucket name",
                )
            if not isinstance(raw_findings, list):
                raise InvalidInputError(
                    "invalid_report",
                    f"{label}.undeclared_domains.{bucket} must be an array",
                )
            norm_list: list[dict[str, str]] = []
            for idx, item in enumerate(raw_findings):
                if not isinstance(item, dict) or set(item.keys()) != expected_fkeys:
                    raise InvalidInputError(
                        "invalid_report",
                        f"{label}.undeclared_domains.{bucket}[{idx}] must be a finding object",
                    )
                cat = item["category"]
                if not isinstance(cat, str) or cat not in VALID_UNDECLARED_FINDING_CATEGORIES:
                    raise InvalidInputError(
                        "invalid_report",
                        f"{label}.undeclared_domains.{bucket}[{idx}].category is invalid",
                    )
                kind = item["kind"]
                if not isinstance(kind, str) or kind not in allowed_kinds:
                    raise InvalidInputError(
                        "invalid_report",
                        f"{label}.undeclared_domains.{bucket}[{idx}].kind is invalid",
                    )
                eid = _check_safe_string(
                    item["entry_id"], f"{label}.undeclared_domains.{bucket}[{idx}].entry_id"
                )
                rc = item["reason_code"]
                if not isinstance(rc, str) or not _REASON_CODE_RE.match(rc):
                    raise InvalidInputError(
                        "invalid_report",
                        f"{label}.undeclared_domains.{bucket}[{idx}].reason_code is invalid",
                    )
                norm_list.append(
                    {
                        "category": cat_alias.get(cat, cat),
                        "kind": kind,
                        "entry_id": eid,
                        "reason_code": rc,
                    }
                )
            if norm_list:
                norm_undeclared[bucket] = norm_list

    any_domain_violation = any(d["domain_status"] == "violation" for d in norm_domains.values())
    any_domain_burning = any(d["domain_status"] == "burning-down" for d in norm_domains.values())
    if (any_domain_violation or norm_undeclared) and overall_status != "violation":
        raise InvalidInputError(
            "inconsistent_report",
            f"{label}.overall_status must be 'violation' when violations or undeclared findings exist",
        )
    if any_domain_burning and overall_status == "clean":
        raise InvalidInputError(
            "inconsistent_report",
            f"{label}.overall_status cannot be 'clean' while domains are burning-down",
        )

    return {
        "host": host,
        "supervisor": supervisor,
        "overall_status": overall_status,
        "domains": norm_domains,
        "undeclared_domains": norm_undeclared,
    }


def _classify_coverage_transition(prev_cov: str, curr_cov: str) -> tuple[str, bool, bool]:
    """Return `(transition_label, is_retreat, is_privileged)` per architecture-DEFINITIVE-v3 §9.8.

    §9.8: any transition moving into or out of `deliberately-unmanaged`, or out of
    `comprehensive`, is a privileged transition.
    """
    if prev_cov == curr_cov:
        return "unchanged", False, False
    is_privileged = (
        prev_cov == "deliberately-unmanaged"
        or curr_cov == "deliberately-unmanaged"
        or prev_cov == "comprehensive"
    )
    if prev_cov == "undeclared":
        if curr_cov == "not-yet-migrated":
            return "declared", False, False
        if curr_cov == "comprehensive":
            return "tightened", False, False
        return "marked-unmanaged", False, True
    if prev_cov == "comprehensive":
        # Leaving comprehensive is ALWAYS a retreat (§9.8).
        return "retreat", True, True
    if prev_cov == "not-yet-migrated":
        if curr_cov == "comprehensive":
            return "tightened", False, False
        # Reclassifying backlog to deliberately-unmanaged or undeclared retreats coverage.
        return "retreat", True, is_privileged
    # prev_cov == "deliberately-unmanaged"
    if curr_cov in ("not-yet-migrated", "comprehensive"):
        return "tightened", False, True
    return "removed-unmanaged", False, True


def compare_burndown(previous_report: Any, current_report: Any) -> dict[str, Any]:
    """Compare two extra-entry reports to track Stage 11 burn-down progress and regressions."""
    prev = _validate_report_for_diff(previous_report, "previous_report")
    curr = _validate_report_for_diff(current_report, "current_report")

    if prev["host"] != curr["host"]:
        raise InvalidInputError(
            "host_mismatch", "cannot compare burn-down reports from different hosts"
        )
    if prev["supervisor"] != curr["supervisor"]:
        raise InvalidInputError(
            "supervisor_mismatch", "cannot compare burn-down reports with different supervisors"
        )

    all_domains = sorted(set(prev["domains"].keys()) | set(curr["domains"].keys()))
    domains_diff: dict[str, dict[str, Any]] = {}
    regressions_all: list[dict[str, str]] = []

    counts_trend = {
        "domains_progressed": 0,
        "domains_completed": 0,
        "domains_regressed": 0,
        "domains_retreated": 0,
        "privileged_transitions": 0,
        "domains_steady": 0,
        "domains_unmanaged": 0,
        "domains_not_scanned": 0,
    }

    prev_total_extra = 0
    curr_total_extra = 0
    prev_total_migrated = 0
    curr_total_migrated = 0
    prev_has_incomplete = False
    curr_has_incomplete = False

    for dname in all_domains:
        pdom = prev["domains"].get(dname)
        cdom = curr["domains"].get(dname)
        prev_cov = pdom["coverage"] if pdom is not None else "undeclared"
        curr_cov = cdom["coverage"] if cdom is not None else "undeclared"
        transition, is_retreat, is_privileged = _classify_coverage_transition(prev_cov, curr_cov)

        if dname == "device-trust":
            counts_trend["domains_not_scanned"] += 1
            domains_diff[dname] = {
                "previous_coverage": prev_cov,
                "current_coverage": curr_cov,
                "coverage_transition": transition,
                "privileged_transition": is_privileged,
                "previous_extra_entries": None,
                "current_extra_entries": None,
                "extra_entries_delta": None,
                "extra_entries_reduced": None,
                "previous_matched_present": 0,
                "current_matched_present": 0,
                "previous_migration_completion_pct": None,
                "current_migration_completion_pct": None,
                "migration_completion_pct_delta": None,
                "two_writers_delta": None,
                "unmet_absence_delta": None,
                "unknown_entries_delta": 0,
                "domain_trend": "not-scanned",
                "regressions": [],
            }
            continue

        if is_retreat:
            counts_trend["domains_retreated"] += 1
        if is_privileged:
            counts_trend["privileged_transitions"] += 1

        prev_extra = pdom["extra_entries"] if pdom is not None else None
        curr_extra = cdom["extra_entries"] if cdom is not None else None
        prev_matched = pdom["matched_present"] if pdom is not None else 0
        curr_matched = cdom["matched_present"] if cdom is not None else 0
        prev_missing = pdom["missing_present"] if pdom is not None else 0
        curr_missing = cdom["missing_present"] if cdom is not None else 0

        if pdom is not None and prev_cov != "deliberately-unmanaged":
            if prev_extra is None:
                prev_has_incomplete = True
            else:
                prev_total_extra += prev_extra
                prev_total_migrated += prev_matched
        if cdom is not None and curr_cov != "deliberately-unmanaged":
            if curr_extra is None:
                curr_has_incomplete = True
            else:
                curr_total_extra += curr_extra
                curr_total_migrated += curr_matched

        extra_delta: int | None = None
        extra_reduced: int | None = None
        if prev_extra is not None and curr_extra is not None:
            extra_delta = curr_extra - prev_extra
            extra_reduced = max(0, prev_extra - curr_extra)

        prev_tw = pdom["two_writers"] if pdom is not None else None
        curr_tw = cdom["two_writers"] if cdom is not None else None
        tw_delta = (curr_tw - prev_tw) if (prev_tw is not None and curr_tw is not None) else None

        prev_ua = pdom["unmet_absence"] if pdom is not None else None
        curr_ua = cdom["unmet_absence"] if cdom is not None else None
        ua_delta = (curr_ua - prev_ua) if (prev_ua is not None and curr_ua is not None) else None

        prev_uk = pdom["unknown_entries"] if pdom is not None else 0
        curr_uk = cdom["unknown_entries"] if cdom is not None else 0
        uk_delta = curr_uk - prev_uk

        prev_pct = (
            _compute_migration_pct(prev_matched, prev_extra)
            if pdom is not None and prev_cov != "deliberately-unmanaged"
            else None
        )
        curr_pct = (
            _compute_migration_pct(curr_matched, curr_extra)
            if cdom is not None and curr_cov != "deliberately-unmanaged"
            else None
        )
        pct_delta = (
            round(curr_pct - prev_pct, 2)
            if prev_pct is not None and curr_pct is not None
            else None
        )

        dom_regressions: list[str] = []
        if is_retreat:
            dom_regressions.append("coverage_retreat")
        if extra_delta is not None and extra_delta > 0:
            dom_regressions.append("extra_entries_increased")
        elif (
            cdom is not None
            and curr_cov == "comprehensive"
            and curr_extra is not None
            and curr_extra > 0
        ):
            dom_regressions.append("comprehensive_extra_entries_present")

        if (
            pdom is not None
            and cdom is not None
            and curr_cov != "deliberately-unmanaged"
            and pdom["extra_scan"] == "complete"
            and cdom["extra_scan"] != "complete"
        ):
            dom_regressions.append("scan_regressed_to_incomplete")

        # B5: any current non-complete scan on a non-unmanaged domain, any unresolved
        # two_writers/unmet_absence/unknown_entries, or any domain_status=="violation"
        # MUST produce a regression (decreases are reported separately in *_delta).
        if cdom is not None:
            if curr_cov == "comprehensive" and cdom["extra_scan"] != "complete":
                if "scan_regressed_to_incomplete" not in dom_regressions:
                    dom_regressions.append("comprehensive_scan_incomplete")
            elif curr_cov == "not-yet-migrated" and cdom["extra_scan"] != "complete":
                if "scan_regressed_to_incomplete" not in dom_regressions:
                    dom_regressions.append("burndown_scan_incomplete")
            if curr_tw is not None and curr_tw > 0:
                dom_regressions.append("two_writers_present")
            if curr_ua is not None and curr_ua > 0:
                dom_regressions.append("unmet_absence_present")
            if curr_uk > 0:
                dom_regressions.append("unknown_entries_present")
            # N4: coverage regressions on matched_present / missing_present.
            if pdom is not None and curr_cov != "deliberately-unmanaged":
                if curr_matched < prev_matched:
                    dom_regressions.append("matched_present_decreased")
                if curr_missing > prev_missing:
                    dom_regressions.append("missing_present_increased")
            if cdom["domain_status"] == "violation" and not dom_regressions:
                dom_regressions.append("domain_violation_present")

        dom_regressions = sorted(set(dom_regressions))
        for rc in dom_regressions:
            regressions_all.append({"domain": dname, "reason_code": rc})

        if dom_regressions:
            trend = "regression"
            counts_trend["domains_regressed"] += 1
        elif (
            prev_cov == "not-yet-migrated"
            and curr_cov == "comprehensive"
            and cdom is not None
            and cdom["domain_status"] == "clean"
            and curr_extra == 0
        ):
            trend = "completed"
            counts_trend["domains_completed"] += 1
        elif is_privileged:
            # N3 / §9.8: transitions into/out of deliberately-unmanaged are flagged as
            # privileged transitions rather than reported as ordinary progress.
            trend = "privileged-transition"
            counts_trend["domains_steady"] += 1
        elif (extra_delta is not None and extra_delta < 0) or transition == "tightened":
            trend = "progress"
            counts_trend["domains_progressed"] += 1
        elif curr_cov == "deliberately-unmanaged":
            trend = "unmanaged"
            counts_trend["domains_unmanaged"] += 1
        else:
            trend = "steady"
            counts_trend["domains_steady"] += 1

        domains_diff[dname] = {
            "previous_coverage": prev_cov,
            "current_coverage": curr_cov,
            "coverage_transition": transition,
            "privileged_transition": is_privileged,
            "previous_extra_entries": prev_extra,
            "current_extra_entries": curr_extra,
            "extra_entries_delta": extra_delta,
            "extra_entries_reduced": extra_reduced,
            "previous_matched_present": prev_matched,
            "current_matched_present": curr_matched,
            "previous_migration_completion_pct": prev_pct,
            "current_migration_completion_pct": curr_pct,
            "migration_completion_pct_delta": pct_delta,
            "two_writers_delta": tw_delta,
            "unmet_absence_delta": ua_delta,
            "unknown_entries_delta": uk_delta,
            "domain_trend": trend,
            "regressions": dom_regressions,
        }

    # Evaluate unattributed / undeclared-domain inventory findings so violations
    # outside the declared domain map can never silently vanish across snapshots.
    all_undeclared_buckets = sorted(
        set(prev["undeclared_domains"].keys()) | set(curr["undeclared_domains"].keys())
    )
    undeclared_diff: dict[str, dict[str, Any]] = {}
    prev_undeclared_total = 0
    curr_undeclared_total = 0

    for bucket in all_undeclared_buckets:
        p_list = prev["undeclared_domains"].get(bucket, [])
        c_list = curr["undeclared_domains"].get(bucket, [])
        p_ext = sum(1 for f in p_list if f["category"] == "extra_entry")
        c_ext = sum(1 for f in c_list if f["category"] == "extra_entry")
        p_unk = sum(1 for f in p_list if f["category"] in ("unknown_entry", "scan_incomplete"))
        c_unk = sum(1 for f in c_list if f["category"] in ("unknown_entry", "scan_incomplete"))
        p_tw = sum(1 for f in p_list if f["category"] == "two_writers")
        c_tw = sum(1 for f in c_list if f["category"] == "two_writers")
        p_ua = sum(1 for f in p_list if f["category"] == "unmet_absence")
        c_ua = sum(1 for f in c_list if f["category"] == "unmet_absence")

        prev_undeclared_total += len(p_list)
        curr_undeclared_total += len(c_list)
        prev_total_extra += p_ext
        curr_total_extra += c_ext
        if p_unk > 0:
            prev_has_incomplete = True
        if c_unk > 0:
            curr_has_incomplete = True

        bucket_regressions: list[str] = []
        if c_ext > p_ext:
            bucket_regressions.append("undeclared_extra_entries_increased")
        elif c_ext > 0:
            bucket_regressions.append("undeclared_extra_entries_present")
        if c_unk > 0:
            bucket_regressions.append("undeclared_unknown_entries_present")
        if c_tw > 0:
            bucket_regressions.append("undeclared_two_writers_present")
        if c_ua > 0:
            bucket_regressions.append("undeclared_unmet_absence_present")

        bucket_regressions = sorted(set(bucket_regressions))
        for rc in bucket_regressions:
            regressions_all.append({"domain": bucket, "reason_code": rc})

        undeclared_diff[bucket] = {
            "previous_findings": len(p_list),
            "current_findings": len(c_list),
            "findings_delta": len(c_list) - len(p_list),
            "previous_extra_entries": p_ext,
            "current_extra_entries": c_ext,
            "previous_unknown_entries": p_unk,
            "current_unknown_entries": c_unk,
            "previous_two_writers": p_tw,
            "current_two_writers": c_tw,
            "previous_unmet_absence": p_ua,
            "current_unmet_absence": c_ua,
            "regressions": bucket_regressions,
        }

    if curr["overall_status"] == "violation" and not regressions_all:
        regressions_all.append({"domain": "__overall__", "reason_code": "overall_status_violation"})

    prev_total_extra_out: int | None = None if prev_has_incomplete else prev_total_extra
    curr_total_extra_out: int | None = None if curr_has_incomplete else curr_total_extra
    total_extra_delta: int | None = None
    total_extra_reduced: int | None = None
    if prev_total_extra_out is not None and curr_total_extra_out is not None:
        total_extra_delta = curr_total_extra_out - prev_total_extra_out
        total_extra_reduced = max(0, prev_total_extra_out - curr_total_extra_out)

    prev_overall_pct = (
        _compute_migration_pct(prev_total_migrated, prev_total_extra_out)
        if not prev_has_incomplete
        else None
    )
    curr_overall_pct = (
        _compute_migration_pct(curr_total_migrated, curr_total_extra_out)
        if not curr_has_incomplete
        else None
    )
    overall_pct_delta = (
        round(curr_overall_pct - prev_overall_pct, 2)
        if prev_overall_pct is not None and curr_overall_pct is not None
        else None
    )

    full_migration_complete = (
        not regressions_all
        and not curr_has_incomplete
        and curr["overall_status"] == "clean"
        and not curr["undeclared_domains"]
        and all(
            (dname == "device-trust" and cdom["domain_status"] == "not-scanned")
            or (
                cdom["coverage"] == "deliberately-unmanaged"
                and cdom["domain_status"] == "unmanaged"
            )
            or (
                cdom["coverage"] == "comprehensive"
                and cdom["domain_status"] == "clean"
                and cdom["extra_scan"] == "complete"
                and cdom["extra_entries"] == 0
            )
            for dname, cdom in curr["domains"].items()
        )
    )

    undeclared_cleared = prev_undeclared_total > 0 and curr_undeclared_total == 0
    undeclared_reduced = curr_undeclared_total < prev_undeclared_total

    if regressions_all:
        overall_trend = "regression"
    elif (counts_trend["domains_completed"] > 0 or undeclared_cleared) and full_migration_complete:
        overall_trend = "completed"
    elif (
        counts_trend["domains_progressed"] > 0
        or counts_trend["domains_completed"] > 0
        or undeclared_reduced
    ):
        overall_trend = "progress"
    else:
        overall_trend = "steady"

    result: dict[str, Any] = {
        "diff_version": DIFF_VERSION,
        "report_kind": "extra-entries-diff",
        "host": curr["host"],
        "supervisor": curr["supervisor"],
        "overall_trend": overall_trend,
        "has_regressions": bool(regressions_all),
        "regressions": regressions_all,
        "summary": {
            "previous_extra_entries_total": prev_total_extra_out,
            "current_extra_entries_total": curr_total_extra_out,
            "extra_entries_delta": total_extra_delta,
            "extra_entries_reduced": total_extra_reduced,
            "previous_undeclared_findings": prev_undeclared_total,
            "current_undeclared_findings": curr_undeclared_total,
            "undeclared_findings_delta": curr_undeclared_total - prev_undeclared_total,
            "previous_migration_completion_pct": prev_overall_pct,
            "current_migration_completion_pct": curr_overall_pct,
            "migration_completion_pct_delta": overall_pct_delta,
            "full_migration_complete": full_migration_complete,
            **counts_trend,
        },
        "domains": domains_diff,
    }
    if undeclared_diff:
        result["undeclared_domains"] = undeclared_diff
    return result


# ---------------------------------------------------------------------------
# Report-Row Projection (`schema/report-row.schema.json` / `tools/audit_index.py`)
# ---------------------------------------------------------------------------


def _validate_rfc3339(ts: str, field: str) -> str:
    if not isinstance(ts, str) or not _RFC3339_RE.match(ts):
        raise InvalidInputError("invalid_timestamp", f"{field} must be a valid RFC 3339 timestamp")
    try:
        datetime.datetime.fromisoformat(ts.replace("Z", "+00:00"))
    except ValueError as exc:
        raise InvalidInputError("invalid_timestamp", f"{field} has an invalid calendar date") from exc
    return ts


def to_domain_coverage_rows(
    report: Any, *, device: str, recorded_at: str, release: str
) -> list[dict[str, Any]]:
    """Project scanned state domains to `schema/report-row.schema.json` domain_coverage rows.

    B1 / B4 fail-closed:
      - `device-trust` is never scanned by `extra_entries.py` and is excluded from projection.
      - Any state domain with `coverage == "deliberately-unmanaged"` or `extra_scan != "complete"`
        is refused (`cannot_project_unscanned_or_unmanaged_domain`) rather than fabricating zeros
        for schema-required `not_yet_migrated` / `deliberately_unmanaged` integer counters.
    """
    parsed = _validate_report_for_diff(report, "report")
    if not isinstance(device, str) or len(device) > 64 or not _HOST_NAME_RE.match(device):
        raise InvalidInputError("invalid_device", "device must match common.schema.json host_name")
    _validate_rfc3339(recorded_at, "recorded_at")
    if not isinstance(release, str) or len(release) > 64 or not _RELEASE_STAMP_RE.match(release):
        raise InvalidInputError("invalid_release", "release must match common.schema.json release_stamp")

    rows: list[dict[str, Any]] = []
    for dname, dobj in sorted(parsed["domains"].items()):
        if dname == "device-trust":
            continue
        cov = dobj["coverage"]
        extra_scan = dobj["extra_scan"]
        if cov == "deliberately-unmanaged" or extra_scan != "complete":
            raise InvalidInputError(
                "cannot_project_unscanned_or_unmanaged_domain",
                f"refusing to project domain '{dname}' without fabricating counters (coverage={cov}, extra_scan={extra_scan})",
            )
        row: dict[str, Any] = {
            "row_type": "domain_coverage",
            "device": device,
            "recorded_at": recorded_at,
            "release": release,
            "domain": dname,
            "managed": dobj["matched_present"],
            "not_yet_migrated": (
                dobj["extra_entries"] if cov == "not-yet-migrated" else 0
            ),
            "deliberately_unmanaged": 0,
            "extra_scan": "complete",
            "extra_entries": dobj["extra_entries"],
            "two_writers": dobj["two_writers"],
            "unmet_absence": dobj["unmet_absence"],
        }
        rows.append(row)
    return rows


# ---------------------------------------------------------------------------
# CLI Entry Point
# ---------------------------------------------------------------------------


def _emit_json(obj: Mapping[str, Any], *, pretty: bool, stream: Any) -> None:
    if pretty:
        json.dump(obj, stream, indent=2, sort_keys=True, ensure_ascii=True)
    else:
        json.dump(obj, stream, separators=(",", ":"), sort_keys=True, ensure_ascii=True)
    stream.write("\n")


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="extra_entries.py",
        description="Stage 11 / D28 read-only per-domain extra-entry reporter & burn-down comparator",
    )
    sub = parser.add_subparsers(dest="command")

    p_report = sub.add_parser(
        "report", help="Compute a per-domain extra-entry report from a v11 goal file and observed inventory"
    )
    p_report.add_argument("--goal", required=True, help="Path to Schema v11 goal JSON file")
    p_report.add_argument("--inventory", required=True, help="Path to observed host inventory JSON file")
    p_report.add_argument("--pretty", action="store_true", help="Pretty-print JSON output")

    p_diff = sub.add_parser(
        "diff", help="Compare two extra-entry reports to measure Stage 11 burn-down progress and regressions"
    )
    p_diff.add_argument("--before", required=True, help="Path to previous extra-entries report JSON file")
    p_diff.add_argument("--after", required=True, help="Path to current extra-entries report JSON file")
    p_diff.add_argument("--pretty", action="store_true", help="Pretty-print JSON output")

    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        code = exc.code
        return EXIT_OK if code == 0 else EXIT_INVALID_INPUT

    if args.command is None:
        _emit_json(
            {"error": "missing_subcommand", "message": "expected subcommand 'report' or 'diff'"},
            pretty=False,
            stream=sys.stderr,
        )
        return EXIT_INVALID_INPUT

    try:
        if args.command == "report":
            goal_doc = load_json_file(args.goal)
            inv_doc = load_json_file(args.inventory)
            result = build_extra_entries_report(goal_doc, inv_doc)
            _emit_json(result, pretty=args.pretty, stream=sys.stdout)
            return EXIT_VIOLATION if result["overall_status"] == "violation" else EXIT_OK

        if args.command == "diff":
            before_doc = load_json_file(args.before)
            after_doc = load_json_file(args.after)
            result = compare_burndown(before_doc, after_doc)
            _emit_json(result, pretty=args.pretty, stream=sys.stdout)
            return EXIT_VIOLATION if result["has_regressions"] else EXIT_OK
    except InvalidInputError as exc:
        _emit_json(
            {"error": exc.reason_code, "message": exc.message},
            pretty=False,
            stream=sys.stderr,
        )
        return EXIT_INVALID_INPUT

    return EXIT_INVALID_INPUT


if __name__ == "__main__":
    sys.exit(main())
