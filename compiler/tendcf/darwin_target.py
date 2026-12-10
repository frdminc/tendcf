"""Read-only nix-darwin target and plan (State 2 macOS client, slice 2).

This module binds one explicit target to already-evaluated nix-darwin data and
produces a **preview**. It never evaluates Nix, never starts a process, never
touches the network and never writes a file: a flake, a lock and an evaluation
record come in as bytes, a plan goes out as data. Evaluation itself stays with
nix-darwin and runs elsewhere (the disposable VM spike, a pinned CI job).

What the plan binds (``binding_sha256``, RFC 8785 over these fields):

* ``target_id``, ``system`` and ``darwin_configuration``, each stated
  explicitly by the caller and by the target document, never defaulted from
  the host name or from "the only configuration in the flake";
* the Git tree id of the committed flake source directory, computed here from
  the bytes on disk (``--flake-dir``), and the SHA-256 of the exact
  ``flake.lock`` bytes inside that tree;
* the resolved system closure store path (``darwin-system-*``);
* the digest of the normalized evaluation summary of four option families:
  ``system.defaults.*``, ``system.keyboard.*``, launchd agents, Homebrew casks.

What the plan is not: it is not an approval, it does not prove the evaluation
record is truthful (``evaluation.provenance`` is ``unattested-claim``: the
existing import and provenance path, D-b recipe verdicts and ``site.lock``
tree pins, covers a small recipe tree bounded by ``MAX_CACHED_TREE_ENTRIES``;
the pinned nixpkgs tree alone has more than 73,000 entries, so it cannot carry
a native flake evaluation) and it says nothing about running state
(``running_state`` is ``not-observed``). Accepting an evaluation record as
trusted input, signing it, or putting any of this in a release is a ruling
this slice does not take.

Formats here (``target_format``, ``evaluation_format``, ``plan_format``) are
local CLI contracts with their own counters. They are not a ``schema_version``
of the goal file, the approval record or any file under ``schema/``, and they
are not part of the signed release format.

The ``system.keyboard`` option table is checked against nix-darwin
``3e25052b70811deed83a9ac706827c04d653c9d0`` (``modules/system/keyboard.nix``);
a keyboard path outside it is refused rather than guessed. The closure name
``darwin-system-<label>`` and the launchd label default
``<labelPrefix>.<attr>`` (``labelPrefix`` defaults to ``org.nixos``) were read
at the same revision (``modules/system/default.nix``,
``modules/launchd/default.nix``).
"""

from __future__ import annotations

import bisect
import hashlib
import hmac
import itertools
import json
import math
import os
import re
import stat
import unicodedata
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import rfc8785
import yaml

from .compile import RESERVED_LAUNCHD_UNIT
from .input_cache import (
    MAX_CACHED_TREE_DEPTH,
    MAX_CACHED_TREE_ENTRIES,
    MAX_CACHED_TREE_FILE_BYTES,
    MAX_CACHED_TREE_TOTAL_BYTES,
    MAX_TREE_COMPONENT_BYTES,
    _git_blob_digest,
    _git_tree_digest,
    _iter_dir_fd_names_bounded,
)
from .lockfile import (
    GIT_HASH_RE,
    LockfileError,
    open_trusted_child_dir_fd,
    open_trusted_dir_fd,
    read_regular_file_from_dir_fd,
)

TARGET_FORMAT = 1
EVALUATION_FORMAT = 1
PLAN_FORMAT = 1

SYSTEMS = ("aarch64-darwin", "x86_64-darwin")
FAMILIES = ("system.defaults", "system.keyboard", "launchd.agents", "homebrew.casks")
LAUNCHD_SCOPES = ("system-agent", "user-agent")  # launchd.agents, launchd.user.agents

# Bounds. Inputs over a bound are refused, never truncated.
MAX_JSON_BYTES = 1024 * 1024
MAX_LOCK_BYTES = 1024 * 1024
MAX_LOCK_NODES = 256
MAX_ITEMS = {
    "system.defaults": 512,
    "system.keyboard": 64,
    "launchd.agents": 128,
    "homebrew.casks": 512,
}
MAX_STRING = 4096
MAX_PATH_SEGMENTS = 8
MAX_SEGMENT = 128
MAX_LIST = 256
MAX_DICT = 256
MAX_VALUE_DEPTH = 4
MAX_ORIGINS = 8
MAX_ORIGIN = 256
MAX_ARGV = 64
MAX_INT = 2**53 - 1  # RFC 8785 (I-JSON) safe-integer endpoints; 2**53 itself is refused by the canonicalizer

TARGET_ID_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,62}\Z")
# No dots: the key is later spliced into `darwinConfigurations.<key>` and must
# never need Nix attribute-path quoting.
CONFIGURATION_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,127}\Z")
SHA256_RE = re.compile(r"^[0-9a-f]{64}\Z")
REV_RE = re.compile(r"^[0-9a-f]{40}\Z")
NARHASH_RE = re.compile(r"^sha256-[A-Za-z0-9+/]{43}=\Z")
# Nix base32 alphabet has no e, o, u, t.
CLOSURE_RE = re.compile(r"^/nix/store/[0-9a-df-np-sv-z]{32}-darwin-system-[A-Za-z0-9._+-]{1,128}\Z")
LABEL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,254}\Z")
ATTR_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_'.-]{0,127}\Z")
CASK_RE = re.compile(r"^[a-z0-9][a-z0-9@._+-]{0,127}\Z")
CAMEL_RE = re.compile(r"^[A-Za-z][A-Za-z0-9]{0,63}\Z")

# `darwin-system-*` is the system derivation; tendcf's own launchd labels are
# reserved and matched case-insensitively (policy/tendcf_services.cf:1525-1531).
RESERVED_LAUNCHD_LABELS = frozenset({RESERVED_LAUNCHD_UNIT, "org.tendcf.audit-shipper"})

# Locked-input types that name immutable content. `path`, `file`, `indirect`
# and the like are refused as not reproducible from the lock alone.
PINNED_LOCK_TYPES = ("github", "gitlab", "sourcehut", "git", "tarball")
REV_REQUIRED_LOCK_TYPES = ("github", "gitlab", "sourcehut", "git")

KEYBOARD_TABLE_REV = "3e25052b70811deed83a9ac706827c04d653c9d0"
_BOOL = "boolean"
KEYBOARD_OPTIONS: dict[tuple[str, ...], str] = {
    ("enableKeyMapping",): _BOOL,
    ("remapCapsLockToControl",): _BOOL,
    ("remapCapsLockToEscape",): _BOOL,
    ("nonUS", "remapTilde"): _BOOL,
    ("swapLeftCommandAndLeftAlt",): _BOOL,
    ("swapRightCommandAndRightOption",): _BOOL,
    ("swapCapsLockAndEscape",): _BOOL,
    ("swapLeftCtrlAndFn",): _BOOL,
    ("userKeyMapping",): "list",  # listOf (attrsOf int), checked below
}

HOMEBREW_CLEANUP_INERT = "none"


class DarwinTargetError(Exception):
    """An input could not be read, parsed or bounded; no plan can be made."""


@dataclass(frozen=True)
class Diagnostic:
    code: str
    subject: str
    message: str
    severity: str = "error"

    def to_dict(self) -> dict[str, str]:
        return {
            "code": self.code,
            "severity": self.severity,
            "subject": self.subject,
            "message": self.message,
        }


@dataclass(frozen=True)
class Selection:
    """What the caller says it wants; every field is required, none is defaulted."""

    target_id: str
    system: str
    darwin_configuration: str


@dataclass(frozen=True)
class Target:
    target_id: str
    system: str
    darwin_configuration: str
    source_tree: str
    lock_sha256: str


@dataclass(frozen=True)
class FlakeSource:
    tree_id: str
    entries: int
    total_bytes: int
    flake_nix: bytes | None
    flake_lock: bytes | None


# --------------------------------------------------------------------------- #
# strict JSON


def _reject_constant(token: str) -> Any:
    raise ValueError(f"non-finite JSON constant {token}")


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise ValueError(f"duplicate JSON key {key!r}")
        out[key] = value
    return out


class _DataLoader(yaml.SafeLoader):
    """YAML as data only: safe tags, a single document, no aliases, no duplicate keys."""

    def compose_node(self, parent, index):  # type: ignore[no-untyped-def]
        if self.check_event(yaml.events.AliasEvent):
            raise yaml.constructor.ConstructorError(None, None, "YAML aliases are refused", self.peek_event().start_mark)
        return super().compose_node(parent, index)

    # Scalar tags whose safe constructors can raise a non-YAML exception on a
    # malformed explicit value (`!!bool maybe` is a KeyError, `!!timestamp x` an
    # AttributeError, `!!int ''` an IndexError). Only these four tags and only
    # these exception types are translated; any other fault propagates.
    _TYPED_SCALAR_TAGS = frozenset(f"tag:yaml.org,2002:{name}" for name in ("bool", "int", "float", "timestamp"))
    _TYPED_SCALAR_FAULTS = (KeyError, AttributeError, IndexError, ValueError, ArithmeticError)

    def construct_object(self, node, deep=False):  # type: ignore[no-untyped-def]
        if isinstance(node, yaml.ScalarNode) and node.tag in self._TYPED_SCALAR_TAGS:
            try:
                return super().construct_object(node, deep=deep)
            except self._TYPED_SCALAR_FAULTS as exc:
                raise yaml.constructor.ConstructorError(
                    None, None, f"malformed {node.tag.rsplit(':', 1)[-1]} scalar {node.value!r}", node.start_mark
                ) from exc
        return super().construct_object(node, deep=deep)

    def construct_mapping(self, node, deep=False):  # type: ignore[no-untyped-def]
        seen: set[Any] = set()
        for key_node, _ in node.value:
            try:
                key = self.construct_object(key_node, deep=True)
                if key in seen:
                    raise yaml.constructor.ConstructorError(
                        None, None, f"duplicate key {key!r}", key_node.start_mark
                    )
                seen.add(key)
            except TypeError as exc:  # an unhashable key
                raise yaml.constructor.ConstructorError(None, None, f"unusable key: {exc}", key_node.start_mark) from exc
        return super().construct_mapping(node, deep)


def parse_data_document(raw: bytes, *, label: str) -> Any:
    """Bounded in-memory parse of a YAML or JSON data file into plain data.

    No plugin, no checkout code and no file access is involved: the bytes come
    from `read_file_bytes` and are parsed by PyYAML's safe loader.
    """
    if len(raw) > MAX_JSON_BYTES:
        raise DarwinTargetError(f"{label} exceeds {MAX_JSON_BYTES} bytes")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise DarwinTargetError(f"{label} is not UTF-8: {exc}") from exc
    try:
        return yaml.load(text, Loader=_DataLoader)  # noqa: S506 - a SafeLoader subclass
    except (yaml.YAMLError, RecursionError, ValueError, ArithmeticError) as exc:
        raise DarwinTargetError(f"{label} is not valid YAML: {exc}") from exc


def parse_json_object(raw: bytes, *, label: str) -> dict[str, Any]:
    """Strict, bounded parse: UTF-8, one object, no duplicate keys, no NaN."""
    if len(raw) > MAX_JSON_BYTES:
        raise DarwinTargetError(f"{label} exceeds {MAX_JSON_BYTES} bytes")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise DarwinTargetError(f"{label} is not UTF-8: {exc}") from exc
    try:
        data = json.loads(
            text,
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=_reject_constant,
        )
    except (ValueError, RecursionError) as exc:
        raise DarwinTargetError(f"{label} is not strict JSON: {exc}") from exc
    if not isinstance(data, dict):
        raise DarwinTargetError(f"{label} must be a JSON object")
    return data


def read_file_bytes(path: Path, *, label: str, max_bytes: int = MAX_JSON_BYTES) -> bytes:
    """Read one regular file through an anchored parent descriptor, no symlink leaf."""
    path = Path(path)
    if not str(path).strip() or "\x00" in str(path):
        raise DarwinTargetError(f"{label} path is empty or contains NUL")
    parent = path.parent if str(path.parent) else Path(".")
    try:
        dir_fd, resolved = open_trusted_dir_fd(parent, label=f"{label} directory")
    except LockfileError as exc:
        raise DarwinTargetError(str(exc)) from exc
    try:
        return read_regular_file_from_dir_fd(
            dir_fd, path.name, display_path=resolved / path.name, label=label, max_bytes=max_bytes
        )
    except LockfileError as exc:
        raise DarwinTargetError(str(exc)) from exc
    finally:
        os.close(dir_fd)


# --------------------------------------------------------------------------- #
# structural helpers


class _Diags:
    def __init__(self) -> None:
        self.items: list[Diagnostic] = []

    def add(self, code: str, subject: str, message: str) -> None:
        self.items.append(Diagnostic(code, subject, message))

    @property
    def failed(self) -> bool:
        return any(d.severity == "error" for d in self.items)


def _exact_keys(
    obj: Any,
    required: Iterable[str],
    optional: Iterable[str],
    where: str,
    diags: _Diags,
    code: str = "evaluation-malformed",
) -> bool:
    if not isinstance(obj, dict):
        diags.add(code, where, f"{where} must be an object")
        return False
    req, opt = set(required), set(optional)
    ok = True
    for key in sorted(req - obj.keys()):
        diags.add(code, where, f"{where}: missing required key {key!r}")
        ok = False
    for key in sorted(obj.keys() - req - opt):
        diags.add(code, where, f"{where}: unexpected key {key!r}")
        ok = False
    return ok


def _clean_string(value: Any, maximum: int = MAX_STRING) -> str | None:
    """A bounded string without control characters, in NFC; else None."""
    if not isinstance(value, str) or not value or len(value) > maximum:
        return None
    if unicodedata.normalize("NFC", value) != value:
        return None
    if any(unicodedata.category(ch).startswith("C") for ch in value):
        return None
    return value


def _json_type(value: Any) -> str:
    if isinstance(value, bool):
        return "boolean"
    if isinstance(value, int):
        return "integer"
    if isinstance(value, float):
        return "float"
    if isinstance(value, str):
        return "string"
    if isinstance(value, list):
        return "list"
    return "attrs"


def _encodable(text: str) -> bool:
    """True when `text` is valid Unicode scalar text (no lone surrogate)."""
    try:
        text.encode("utf-8")
    except UnicodeEncodeError:
        return False
    return True


def typed_value(value: Any) -> list[Any]:
    """Injective, type-tagged copy of a normalized native value, for the digest.

    RFC 8785 writes integer ``1`` and real ``1.0`` as the same bytes, yet they
    are distinct typed preference values, so the digest is taken over this
    form: every node is ``[type, payload]``, floats carry Python's shortest
    round-trip text (``-0.0`` stays distinct from ``0.0``). Nothing else can
    produce the same encoding, so no tag collides with a real attrs key.
    """
    if isinstance(value, bool):
        return ["boolean", value]
    if isinstance(value, int):
        return ["integer", value]
    if isinstance(value, float):
        return ["float", repr(value)]
    if isinstance(value, str):
        return ["string", value]
    if isinstance(value, list):
        return ["list", [typed_value(v) for v in value]]
    return ["attrs", {k: typed_value(v) for k, v in value.items()}]


def _normalize_value(value: Any, depth: int = 0) -> tuple[bool, Any]:
    """Validate and copy a native option value. null is refused: an explicitly
    set option has a value, and "unset" is modelled by absence."""
    if depth > MAX_VALUE_DEPTH:
        return False, None
    if isinstance(value, bool):
        return True, value
    if isinstance(value, int):
        return (abs(value) <= MAX_INT), value
    if isinstance(value, float):
        return math.isfinite(value), value
    if isinstance(value, str):
        # Values keep their text as evaluated; length, NUL and unencodable
        # text (an escaped lone surrogate) are refused, since the digest is
        # over UTF-8.
        return (len(value) <= MAX_STRING and "\x00" not in value and _encodable(value)), value
    if isinstance(value, list):
        if len(value) > MAX_LIST:
            return False, None
        out = []
        for item in value:
            ok, norm = _normalize_value(item, depth + 1)
            if not ok:
                return False, None
            out.append(norm)
        return True, out
    if isinstance(value, dict):
        if len(value) > MAX_DICT:
            return False, None
        out_d: dict[str, Any] = {}
        for key, item in value.items():
            if (
                not isinstance(key, str)
                or not key
                or len(key) > MAX_SEGMENT
                or "\x00" in key
                or not _encodable(key)
            ):
                return False, None
            ok, norm = _normalize_value(item, depth + 1)
            if not ok:
                return False, None
            out_d[key] = norm
        return True, out_d
    return False, None


def _origins(raw: Any, where: str, diags: _Diags) -> list[str] | None:
    """Optional defining locations of an option, a sorted de-duplicated set."""
    if raw is None:
        return None
    if not isinstance(raw, list) or len(raw) > MAX_ORIGINS:
        diags.add("evaluation-malformed", where, f"{where}.origin must be a list of at most {MAX_ORIGINS} strings")
        return None
    out = []
    for entry in raw:
        text = _clean_string(entry, MAX_ORIGIN)
        if text is None:
            diags.add("evaluation-malformed", where, f"{where}.origin has an invalid entry")
            return None
        out.append(text)
    return sorted(set(out))


# --------------------------------------------------------------------------- #
# target document and selection


def parse_target(raw: bytes) -> Target:
    data = parse_json_object(raw, label="target document")
    diags = _Diags()
    ok = _exact_keys(
        data,
        ("target_format", "target_id", "system", "darwin_configuration", "flake"),
        (),
        "target",
        diags,
        code="target-malformed",
    )
    flake = data.get("flake")
    ok = _exact_keys(flake, ("source_tree", "lock_sha256"), (), "target.flake", diags, code="target-malformed") and ok
    if ok:
        if data["target_format"] != TARGET_FORMAT or isinstance(data["target_format"], bool):
            diags.add("target-malformed", "target.target_format", f"target_format must be {TARGET_FORMAT}")
        if not isinstance(data["target_id"], str) or not TARGET_ID_RE.match(data["target_id"]):
            diags.add("target-malformed", "target.target_id", "target_id must match " + TARGET_ID_RE.pattern)
        if data["system"] not in SYSTEMS:
            diags.add("target-malformed", "target.system", f"system must be one of {list(SYSTEMS)}")
        if not isinstance(data["darwin_configuration"], str) or not CONFIGURATION_RE.match(
            data["darwin_configuration"]
        ):
            diags.add(
                "target-malformed",
                "target.darwin_configuration",
                "darwin_configuration must match " + CONFIGURATION_RE.pattern,
            )
        if not isinstance(flake["source_tree"], str) or not GIT_HASH_RE.match(flake["source_tree"]):
            diags.add("target-malformed", "target.flake.source_tree", "source_tree must be a 40 or 64 hex Git tree id")
        if not isinstance(flake["lock_sha256"], str) or not SHA256_RE.match(flake["lock_sha256"]):
            diags.add("target-malformed", "target.flake.lock_sha256", "lock_sha256 must be 64 lowercase hex")
    if diags.failed:
        raise DarwinTargetError("; ".join(f"{d.subject}: {d.message}" for d in diags.items))
    return Target(
        target_id=data["target_id"],
        system=data["system"],
        darwin_configuration=data["darwin_configuration"],
        source_tree=flake["source_tree"],
        lock_sha256=flake["lock_sha256"],
    )


def validate_selection(selection: Selection) -> None:
    """The caller's own assertion must be well-formed before anything is compared."""
    problems = []
    if not TARGET_ID_RE.match(selection.target_id or ""):
        problems.append("--target-id must match " + TARGET_ID_RE.pattern)
    if selection.system not in SYSTEMS:
        problems.append(f"--system must be one of {list(SYSTEMS)}")
    if not CONFIGURATION_RE.match(selection.darwin_configuration or ""):
        problems.append("--darwin-configuration must match " + CONFIGURATION_RE.pattern)
    if problems:
        raise DarwinTargetError("; ".join(problems))


def check_selection(target: Target, selection: Selection, diags: _Diags) -> None:
    """Wrong or missing host: the target document must name exactly what was asked for."""
    if target.target_id != selection.target_id:
        diags.add(
            "target-id-mismatch",
            "target.target_id",
            f"target document is for {target.target_id!r}, caller selected {selection.target_id!r}",
        )
    if target.system != selection.system:
        diags.add(
            "system-mismatch",
            "target.system",
            f"target document is for {target.system!r}, caller selected {selection.system!r}",
        )
    if target.darwin_configuration != selection.darwin_configuration:
        diags.add(
            "configuration-mismatch",
            "target.darwin_configuration",
            f"target document selects darwinConfigurations.{target.darwin_configuration!r}, "
            f"caller selected {selection.darwin_configuration!r}",
        )


# --------------------------------------------------------------------------- #
# committed flake source: Git tree id from the bytes on disk


def hash_flake_tree(flake_dir: Path, *, hash_len: int) -> FlakeSource:
    """Compute the Git tree id of ``flake_dir`` through anchored descriptors.

    Mirrors the rules of ``input_cache.verify_and_read_tree_fd`` (no symlinks,
    no ``.git``, no case-colliding names, no empty directories, regular files
    only, bounded entries, depth and bytes) without its ``services.yml``
    recipe contract, which does not apply to a flake. ``flake.nix`` and
    ``flake.lock`` at the root are captured from the same read pass that is
    hashed, so the lock bytes digested later are the bytes in the tree id.
    """
    if hash_len not in (40, 64):
        raise DarwinTargetError("hash_len must be 40 or 64")
    hash_fn = hashlib.sha1 if hash_len == 40 else hashlib.sha256
    entry_count = 0
    total_bytes = 0
    captured: dict[str, bytes] = {}

    try:
        root_fd, display_root = open_trusted_dir_fd(Path(flake_dir), label="flake directory", nofollow=True)
    except LockfileError as exc:
        raise DarwinTargetError(str(exc)) from exc

    def walk(cur_fd: int, cur_display: Path, rel_parts: tuple[str, ...]) -> bytes:
        nonlocal entry_count, total_bytes
        if len(rel_parts) > MAX_CACHED_TREE_DEPTH:
            raise DarwinTargetError(f"flake directory {cur_display}: deeper than {MAX_CACHED_TREE_DEPTH}")
        remaining = MAX_CACHED_TREE_ENTRIES - entry_count
        names = _iter_dir_fd_names_bounded(
            cur_fd, label="flake directory", display_dir=cur_display, remaining_budget=max(remaining, 0)
        )
        if not names:
            raise DarwinTargetError(f"flake directory {cur_display}: an empty directory is not a Git tree")
        entry_count += len(names)
        seen_folded: dict[str, str] = {}
        entries: list[tuple[bytes, bytes, bytes]] = []
        for name in sorted(names):
            shown = cur_display / name
            if not name or name in (".", "..") or "/" in name or "\x00" in name:
                raise DarwinTargetError(f"flake directory {cur_display}: unsafe entry name {name!r}")
            folded = name.casefold()
            if folded == ".git":
                raise DarwinTargetError(
                    f"{shown}: a flake source tree never holds .git; point --flake-dir at the committed "
                    "subdirectory or an exported tree"
                )
            if folded in seen_folded:
                raise DarwinTargetError(
                    f"flake directory {cur_display}: case-colliding entries {seen_folded[folded]!r} and {name!r}"
                )
            seen_folded[folded] = name
            name_bytes = os.fsencode(name)
            if len(name_bytes) > MAX_TREE_COMPONENT_BYTES:
                raise DarwinTargetError(f"{shown}: entry name exceeds {MAX_TREE_COMPONENT_BYTES} bytes")
            try:
                st = os.lstat(name, dir_fd=cur_fd)
            except OSError as exc:
                raise DarwinTargetError(f"cannot inspect {shown}: {exc}") from exc
            if stat.S_ISLNK(st.st_mode):
                raise DarwinTargetError(f"{shown}: symlinks are not allowed in a flake source tree")
            if stat.S_ISDIR(st.st_mode):
                try:
                    child_fd = open_trusted_child_dir_fd(
                        cur_fd, name, display_path=shown, label="flake subdirectory", nofollow=True
                    )
                except LockfileError as exc:
                    raise DarwinTargetError(str(exc)) from exc
                try:
                    child_digest = walk(child_fd, shown, (*rel_parts, name))
                finally:
                    os.close(child_fd)
                entries.append((b"40000", name_bytes, child_digest))
            elif stat.S_ISREG(st.st_mode):
                flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
                try:
                    file_fd = os.open(name, flags, dir_fd=cur_fd)
                except OSError as exc:
                    raise DarwinTargetError(f"cannot open {shown}: {exc}") from exc
                try:
                    fst = os.fstat(file_fd)
                    if not stat.S_ISREG(fst.st_mode):
                        raise DarwinTargetError(f"{shown} is not a regular file")
                    mode = b"100755" if (fst.st_mode & stat.S_IXUSR) else b"100644"
                    chunks: list[bytes] = []
                    size = 0
                    while True:
                        chunk = os.read(file_fd, 65536)
                        if not chunk:
                            break
                        size += len(chunk)
                        total_bytes += len(chunk)
                        if size > MAX_CACHED_TREE_FILE_BYTES:
                            raise DarwinTargetError(f"{shown} exceeds {MAX_CACHED_TREE_FILE_BYTES} bytes")
                        if total_bytes > MAX_CACHED_TREE_TOTAL_BYTES:
                            raise DarwinTargetError(f"flake tree exceeds {MAX_CACHED_TREE_TOTAL_BYTES} bytes")
                        chunks.append(chunk)
                except OSError as exc:
                    raise DarwinTargetError(f"cannot read {shown}: {exc}") from exc
                finally:
                    os.close(file_fd)
                raw = b"".join(chunks)
                entries.append((mode, name_bytes, _git_blob_digest(raw, hash_fn)))
                if rel_parts == () and name in ("flake.nix", "flake.lock"):
                    captured[name] = raw
            else:
                raise DarwinTargetError(f"{shown}: only regular files and directories are allowed")
        return _git_tree_digest(entries, hash_fn)

    try:
        tree_id = walk(root_fd, display_root, ()).hex()
    except LockfileError as exc:
        raise DarwinTargetError(str(exc)) from exc
    finally:
        os.close(root_fd)
    return FlakeSource(
        tree_id=tree_id,
        entries=entry_count,
        total_bytes=total_bytes,
        flake_nix=captured.get("flake.nix"),
        flake_lock=captured.get("flake.lock"),
    )


# --------------------------------------------------------------------------- #
# flake.lock


class _LockEdgeError(Exception):
    pass


class _FollowBudgetExhausted(Exception):
    """The follows work budget of one lock is spent. Terminal: it is never
    caught per edge, so no further follows traversal runs after it."""


class _FollowBudget:
    """One work counter shared by both follows passes of one lock inspection.

    `charge` is called for every follows hop, visited-path comparison and
    resolver step; the limit is read from `MAX_FOLLOW_STEPS` at charge time.
    """

    def __init__(self) -> None:
        self.spent = 0

    def charge(self, amount: int) -> None:
        self.spent += amount
        if self.spent > MAX_FOLLOW_STEPS:
            raise _FollowBudgetExhausted(
                "the follows paths are too many or too tangled to validate "
                f"(work budget of {MAX_FOLLOW_STEPS} steps spent)"
            )


def _inputs_of(node: Mapping[str, Any]) -> Mapping[str, Any]:
    inputs = node.get("inputs")
    return inputs if isinstance(inputs, dict) else {}


MAX_LOCK_DIAGNOSTICS = 20  # lock problems listed; one notice follows when more exist
_CLIP = 60
_CLIP_HOPS = 6


def _clip(value: Any) -> str:
    """A submitted name for a message: at most `_CLIP` characters are ever copied, so a message costs
    O(1) however large the submitted value is. Never calls `repr` on the whole value first."""
    text = value if isinstance(value, str) else str(type(value).__name__)
    return text if len(text) <= _CLIP else text[:_CLIP] + "..."


def _clip_path(path: Any) -> str:
    """A follows path for a message: the first `_CLIP_HOPS` hops, each clipped, then a count."""
    hops = list(path[:_CLIP_HOPS])
    shown = ", ".join(repr(_clip(h)) for h in hops)
    more = len(path) - len(hops)
    return "[" + shown + (f", ... {more} more" if more > 0 else "") + "]"


class _LockDiags:
    """The lock inspector's diagnostics: at most `MAX_LOCK_DIAGNOSTICS` per-problem entries, then one
    notice. `stop` (the work-budget message) is never subject to the cap and is never repeated."""

    def __init__(self, diags: _Diags) -> None:
        self._diags = diags
        self._listed = 0
        self._noticed = False

    def add(self, subject: str, message: str) -> None:
        if self._listed < MAX_LOCK_DIAGNOSTICS:
            self._listed += 1
            self._diags.add("lock-malformed", subject, message)
        elif not self._noticed:
            self._noticed = True
            self._diags.add(
                "lock-malformed", "flake.lock", f"more than {MAX_LOCK_DIAGNOSTICS} flake.lock problems; the rest are not listed"
            )

    def stop(self, message: str) -> None:
        self._diags.add("lock-malformed", "flake.lock", message)


def _resolve_lock_edges(nodes: Mapping[str, Any], root: str, diags: _Diags) -> dict[tuple[str, str], str] | None:
    """Resolve every ``(node, input)`` edge to the node it ends at, or None.

    An edge is a node name or a follows path. A follows path is a list of input
    names starting at the root node (flake.lock v7): each hop must exist and is
    itself resolved; an empty path resolves to the root itself, as Nix 2.35.6
    does (call-flake.nix ``getInputByPath``). A direct node-name edge to the
    root, wrong shapes, a missing node, a dangling hop and a cycle are all
    ``lock-malformed``.
    """
    bad = False
    lock_diags = _LockDiags(diags)
    for name in sorted(nodes):
        node = nodes[name]
        if not isinstance(node, dict):
            lock_diags.add(f"flake.lock:{_clip(name)}", "node must be an object")
            bad = True
            continue
        if "inputs" in node and not isinstance(node["inputs"], dict):
            lock_diags.add(f"flake.lock:{_clip(name)}", "node inputs must be an object")
            bad = True
            continue
        for key, ref in sorted(_inputs_of(node).items()):
            ok = (isinstance(ref, str) and ref != "") or (
                isinstance(ref, list) and all(isinstance(h, str) and h for h in ref)
            )
            if not ok:
                lock_diags.add(
                    f"flake.lock:{_clip(name)}",
                    f"input {_clip(key)!r} must name a node or be a follows path of input names (possibly empty)",
                )
                bad = True
    if bad:
        return None

    resolved: dict[tuple[str, str], str] = {}
    budget = _FollowBudget()

    def resolve(name: str, key: str, active: frozenset[tuple[str, str]]) -> str:
        edge = (name, key)
        budget.charge(1 + len(active))  # every call counts, cached or not, failed or not
        if edge in resolved:
            return resolved[edge]
        if edge in active:
            raise _LockEdgeError(f"input {_clip(key)!r} of {_clip(name)!r} follows itself")
        ref = nodes[name]["inputs"][key]
        if isinstance(ref, str):
            if ref not in nodes:
                raise _LockEdgeError(f"input {_clip(key)!r} of {_clip(name)!r} references missing node {_clip(ref)!r}")
            if ref == root:
                # Nix 2.35.6 (lockfile.cc): "lock file contains cycle to root node"
                raise _LockEdgeError(f"input {_clip(key)!r} of {_clip(name)!r} names the root node directly; Nix refuses a cycle to the root")
            target = ref
        else:
            cur = root
            for hop in ref:
                if hop not in _inputs_of(nodes[cur]):
                    raise _LockEdgeError(
                        f"input {_clip(key)!r} of {_clip(name)!r} follows {_clip_path(ref)}, which has no input {_clip(hop)!r} at node {_clip(cur)!r}"
                    )
                cur = resolve(cur, hop, active | {edge})
            target = cur
        resolved[edge] = target
        return target

    try:
        for name in sorted(nodes):
            for key in sorted(_inputs_of(nodes[name])):
                try:
                    resolve(name, key, frozenset())
                except _LockEdgeError as exc:
                    lock_diags.add(f"flake.lock:{_clip(name)}", str(exc))
                    bad = True
                except RecursionError:
                    lock_diags.add(f"flake.lock:{_clip(name)}", f"input {_clip(key)!r} is nested too deeply to resolve")
                    bad = True
        if not bad and not _check_follows_like_nix(nodes, root, lock_diags, budget):
            bad = True
    except _FollowBudgetExhausted as exc:
        # Terminal for the whole lock: one diagnostic, no further traversal.
        lock_diags.stop(str(exc))
        return None
    return None if bad else resolved


MAX_FOLLOW_STEPS = 200_000  # total hop and visited-path comparisons across every lookup of one lock


def _nix_find_input(
    nodes: Mapping[str, Any], root: str, path: tuple[str, ...], visited: list[tuple[str, ...]], budget: _FollowBudget
) -> str | None:
    """Nix 2.35.6 ``doFind`` (lockfile.cc): follow `path` from the root node.

    One `visited` list of whole follows paths belongs to a lookup and is never
    popped, so a path met twice anywhere in that lookup (a loop, but also the
    same follows path reached by two hops) is a "follow cycle". Returns the node
    name, or None when a hop has no such input. The empty path is the root.
    """
    budget.charge(len(visited) + len(path) + 1)
    if path in visited:
        loop = visited[visited.index(path) :]
        shown = [".".join(_clip(h) for h in p[:_CLIP_HOPS]) or "<root>" for p in loop[:4]]
        cycle = shown + ([f"... {len(loop) - 4} more"] if len(loop) > 4 else []) + [".".join(_clip(h) for h in path[:_CLIP_HOPS]) or "<root>"]
        raise _LockEdgeError("follow cycle detected: [" + " -> ".join(cycle) + "]")
    visited.append(path)
    pos = root
    for hop in path:
        inputs = _inputs_of(nodes[pos])
        if hop not in inputs:
            return None
        ref = inputs[hop]
        if isinstance(ref, str):
            pos = ref
        else:
            found = _nix_find_input(nodes, root, tuple(ref), visited, budget)
            if found is None:
                return None
            pos = found
    return pos


def _check_follows_like_nix(nodes: Mapping[str, Any], root: str, diags: _LockDiags, budget: _FollowBudget) -> bool:
    """``LockFile::check()``: every non-empty follows path of a node reachable
    through node edges must resolve, each lookup with its own visited list.
    Returns True when the lock is acceptable. The `budget` is the one the
    first pass already spent from; exhausting it raises `_FollowBudgetExhausted`
    to the caller and is never reported per edge."""
    direct = {root}
    frontier = [root]
    while frontier:
        for ref in _inputs_of(nodes[frontier.pop()]).values():
            if isinstance(ref, str) and ref not in direct:
                direct.add(ref)
                frontier.append(ref)
    ok = True
    for name in sorted(direct):
        for key, ref in sorted(_inputs_of(nodes[name]).items()):
            if not isinstance(ref, list) or not ref:
                continue
            try:
                found = _nix_find_input(nodes, root, tuple(ref), [], budget)
            except _LockEdgeError as exc:
                diags.add(f"flake.lock:{_clip(name)}", f"input {_clip(key)!r} follows {_clip_path(ref)}: {exc}")
                ok = False
                continue
            except RecursionError:
                diags.add(f"flake.lock:{_clip(name)}", f"input {_clip(key)!r} follows paths nested too deeply to validate")
                ok = False
                continue
            if found is None:
                diags.add(f"flake.lock:{_clip(name)}", f"input {_clip(key)!r} follows a non-existent input {_clip_path(ref)}")
                ok = False
    return ok


def _reachable(root: str, resolved: Mapping[tuple[str, str], str]) -> set[str]:
    out = {root}
    frontier = [root]
    while frontier:
        cur = frontier.pop()
        for (name, _key), target in resolved.items():
            if name == cur and target not in out:
                out.add(target)
                frontier.append(target)
    return out


def inspect_flake_lock(lock_bytes: bytes | None, diags: _Diags) -> tuple[list[dict[str, str]], str | None]:
    """Check every input reachable from the root is pinned to immutable content.

    Returns the lock reduced to ``(input, type, rev, narHash)`` (the shape the
    NixOS passthrough consent diff uses) and the ``nix-darwin`` rev of the one
    supported nix-darwin node the root's own inputs resolve to (direct edges
    and follows paths); None when there is none or the choice is ambiguous.
    """
    if lock_bytes is None:
        diags.add("lock-missing", "flake.lock", "the flake source tree has no root flake.lock")
        return [], None
    if len(lock_bytes) > MAX_LOCK_BYTES:
        diags.add("lock-malformed", "flake.lock", f"flake.lock exceeds {MAX_LOCK_BYTES} bytes")
        return [], None
    try:
        data = parse_json_object(lock_bytes, label="flake.lock")
    except DarwinTargetError as exc:
        diags.add("lock-malformed", "flake.lock", str(exc))
        return [], None
    nodes = data.get("nodes")
    root = data.get("root")
    if data.get("version") != 7 or isinstance(data.get("version"), bool):
        diags.add("lock-malformed", "flake.lock", "flake.lock version must be 7")
        return [], None
    if not isinstance(nodes, dict) or not isinstance(root, str) or root not in nodes or len(nodes) > MAX_LOCK_NODES:
        diags.add("lock-malformed", "flake.lock", "flake.lock needs a bounded nodes object holding its root")
        return [], None
    # Edges first, so every later fact is about nodes reachable from the root.
    resolved = _resolve_lock_edges(nodes, root, diags)
    if resolved is None:
        return [], None
    reachable = _reachable(root, resolved)
    for name in sorted(set(nodes) - reachable):
        diags.add(
            "lock-unreachable-node",
            f"flake.lock:{name}",
            "node is not reachable from the root inputs; an unused node can never vouch for a dependency",
        )
    summary: list[dict[str, str]] = []
    darwin_nodes: dict[str, str] = {}  # node name -> locked rev, for supported nix-darwin nodes
    for name in sorted(reachable - {root}):
        node = nodes[name]
        if "info" in node:
            diags.add(
                "lock-malformed",
                f"flake.lock:{_clip(name)}",
                "legacy info overrides on locked are refused for unattested preview",
            )
            continue
        if not isinstance(node.get("original"), dict):
            diags.add("lock-malformed", f"flake.lock:{_clip(name)}", "input original must be an object")
            continue
        is_flake = node.get("flake", True)
        if not isinstance(is_flake, bool):
            diags.add("lock-malformed", f"flake.lock:{_clip(name)}", "input flake must be a boolean")
            continue
        locked = node.get("locked")
        if not isinstance(locked, dict):
            diags.add("lock-unpinned-input", f"flake.lock:{name}", "input has no locked entry")
            continue
        ltype = locked.get("type")
        if ltype not in PINNED_LOCK_TYPES:
            diags.add(
                "lock-unsupported-input-type",
                f"flake.lock:{name}",
                f"locked input type {ltype!r} does not name immutable content; allowed: {list(PINNED_LOCK_TYPES)}",
            )
            continue
        nar = locked.get("narHash")
        rev = locked.get("rev")
        if not isinstance(nar, str) or not NARHASH_RE.match(nar):
            diags.add("lock-unpinned-input", f"flake.lock:{name}", "locked input has no valid sha256 narHash")
            continue
        if ltype in REV_REQUIRED_LOCK_TYPES and (not isinstance(rev, str) or not REV_RE.match(rev)):
            diags.add("lock-unpinned-input", f"flake.lock:{name}", f"locked {ltype} input has no 40-hex rev")
            continue
        summary.append({"input": name, "type": ltype, "rev": rev if isinstance(rev, str) else "", "narHash": nar})
        if (
            is_flake
            and ltype == "github"
            and isinstance(rev, str)
            and locked.get("owner") == "nix-darwin"
            and locked.get("repo") == "nix-darwin"
        ):
            darwin_nodes[name] = rev
    # Only a node the root's own inputs reach counts, and it must be the one
    # dependency of that kind: two reachable nix-darwin nodes are ambiguous.
    root_targets = {resolved[(root, key)] for key in _inputs_of(nodes[root])}
    supported = sorted(root_targets & set(darwin_nodes))
    if len(supported) > 1:
        diags.add(
            "lock-ambiguous-nix-darwin",
            "flake.lock",
            f"the root reaches more than one nix-darwin node ({supported}); the reviewed revision cannot be chosen",
        )
        return summary, None
    darwin_rev = darwin_nodes[supported[0]] if supported else None
    return summary, darwin_rev


# --------------------------------------------------------------------------- #
# evaluation record: validate and normalize


def _norm_defaults_like(
    family: str, raw: Any, diags: _Diags
) -> list[dict[str, Any]] | None:
    where = f"families.{family}"
    if not isinstance(raw, list):
        diags.add("evaluation-malformed", where, f"{where} must be a list")
        return None
    if len(raw) > MAX_ITEMS[family]:
        diags.add("evaluation-malformed", where, f"{where} has more than {MAX_ITEMS[family]} items")
        return None
    out: list[dict[str, Any]] = []
    seen: set[tuple[str, ...]] = set()
    ok = True
    for index, item in enumerate(raw):
        here = f"{where}[{index}]"
        if not _exact_keys(item, ("path", "value"), ("origin",), here, diags):
            ok = False
            continue
        path = item["path"]
        if (
            not isinstance(path, list)
            or not 1 <= len(path) <= MAX_PATH_SEGMENTS
            or any(_clean_string(seg, MAX_SEGMENT) is None for seg in path)
        ):
            diags.add("evaluation-malformed", here, f"{here}.path must be 1..{MAX_PATH_SEGMENTS} clean strings")
            ok = False
            continue
        key = tuple(path)
        if key in seen:
            diags.add("duplicate-option", here, f"{family}.{'.'.join(key)} appears twice")
            ok = False
            continue
        seen.add(key)
        good, value = _normalize_value(item["value"])
        if not good:
            diags.add(
                "evaluation-malformed",
                here,
                f"{here}.value must be a bounded non-null boolean, number, string, list or attrs",
            )
            ok = False
            continue
        vtype = _json_type(value)
        if family == "system.keyboard":
            expected = KEYBOARD_OPTIONS.get(key)
            if expected is None:
                diags.add(
                    "unsupported-keyboard-option",
                    here,
                    f"system.keyboard.{'.'.join(key)} is not in the option table checked at nix-darwin "
                    f"{KEYBOARD_TABLE_REV}; refused rather than guessed",
                )
                ok = False
                continue
            if vtype != expected:
                diags.add(
                    "option-type-mismatch",
                    here,
                    f"system.keyboard.{'.'.join(key)} is {vtype}, the option is {expected}",
                )
                ok = False
                continue
            if key == ("userKeyMapping",) and not all(
                isinstance(m, dict) and m and all(isinstance(v, int) and not isinstance(v, bool) for v in m.values())
                for m in value
            ):
                diags.add("option-type-mismatch", here, "userKeyMapping must be a list of attrs of integers")
                ok = False
                continue
        origin = _origins(item.get("origin"), here, diags)
        entry: dict[str, Any] = {"path": list(path), "type": vtype, "value": value}
        if origin is not None:
            entry["origin"] = origin
        out.append(entry)
    return sorted(out, key=lambda e: e["path"]) if ok else None


def _norm_agents(raw: Any, diags: _Diags) -> list[dict[str, Any]] | None:
    where = "families.launchd.agents"
    if not isinstance(raw, list):
        diags.add("evaluation-malformed", where, f"{where} must be a list")
        return None
    if len(raw) > MAX_ITEMS["launchd.agents"]:
        diags.add("evaluation-malformed", where, f"{where} has more than {MAX_ITEMS['launchd.agents']} items")
        return None
    out: list[dict[str, Any]] = []
    seen_label: set[tuple[str, str]] = set()
    seen_attr: set[tuple[str, str]] = set()
    ok = True
    for index, item in enumerate(raw):
        here = f"{where}[{index}]"
        if not _exact_keys(
            item,
            ("scope", "attr", "label"),
            ("program_arguments", "run_at_load", "plist_sha256", "origin"),
            here,
            diags,
        ):
            ok = False
            continue
        if item["scope"] not in LAUNCHD_SCOPES:
            diags.add("evaluation-malformed", here, f"{here}.scope must be one of {list(LAUNCHD_SCOPES)}")
            ok = False
            continue
        if not isinstance(item["attr"], str) or not ATTR_RE.match(item["attr"]):
            diags.add("evaluation-malformed", here, f"{here}.attr is not a plain attribute name")
            ok = False
            continue
        if not isinstance(item["label"], str) or not LABEL_RE.match(item["label"]):
            diags.add("evaluation-malformed", here, f"{here}.label is not a launchd label")
            ok = False
            continue
        scope, attr, label = item["scope"], item["attr"], item["label"]
        if (scope, label.casefold()) in seen_label:
            diags.add("duplicate-launchd-label", here, f"label {label!r} appears twice in {scope}")
            ok = False
            continue
        if (scope, attr) in seen_attr:
            diags.add("duplicate-option", here, f"launchd attribute {attr!r} appears twice in {scope}")
            ok = False
            continue
        seen_label.add((scope, label.casefold()))
        seen_attr.add((scope, attr))
        entry: dict[str, Any] = {"scope": scope, "attr": attr, "label": label}
        if "program_arguments" in item:
            argv = item["program_arguments"]
            if (
                not isinstance(argv, list)
                or not 1 <= len(argv) <= MAX_ARGV
                or any(not isinstance(a, str) or len(a) > MAX_STRING or "\x00" in a or not _encodable(a) for a in argv)
            ):
                diags.add("evaluation-malformed", here, f"{here}.program_arguments must be 1..{MAX_ARGV} strings")
                ok = False
                continue
            entry["program_arguments"] = list(argv)
        if "run_at_load" in item:
            if not isinstance(item["run_at_load"], bool):
                diags.add("option-type-mismatch", here, f"{here}.run_at_load must be a boolean")
                ok = False
                continue
            entry["run_at_load"] = item["run_at_load"]
        if "plist_sha256" in item:
            if not isinstance(item["plist_sha256"], str) or not SHA256_RE.match(item["plist_sha256"]):
                diags.add("evaluation-malformed", here, f"{here}.plist_sha256 must be 64 lowercase hex")
                ok = False
                continue
            entry["plist_sha256"] = item["plist_sha256"]
        origin = _origins(item.get("origin"), here, diags)
        if origin is not None:
            entry["origin"] = origin
        out.append(entry)
    return sorted(out, key=lambda e: (e["scope"], e["label"])) if ok else None


def _norm_casks(raw: Any, diags: _Diags) -> list[dict[str, Any]] | None:
    where = "families.homebrew.casks"
    if not isinstance(raw, list):
        diags.add("evaluation-malformed", where, f"{where} must be a list")
        return None
    if len(raw) > MAX_ITEMS["homebrew.casks"]:
        diags.add("evaluation-malformed", where, f"{where} has more than {MAX_ITEMS['homebrew.casks']} items")
        return None
    out: list[dict[str, Any]] = []
    seen: set[str] = set()
    ok = True
    for index, item in enumerate(raw):
        here = f"{where}[{index}]"
        if not _exact_keys(item, ("name",), ("greedy", "origin"), here, diags):
            ok = False
            continue
        name = item["name"]
        if not isinstance(name, str) or not CASK_RE.match(name):
            diags.add("evaluation-malformed", here, f"{here}.name is not a cask token")
            ok = False
            continue
        if name in seen:
            diags.add("duplicate-option", here, f"cask {name!r} appears twice")
            ok = False
            continue
        seen.add(name)
        entry: dict[str, Any] = {"name": name}
        if "greedy" in item:
            if not isinstance(item["greedy"], bool):
                diags.add("option-type-mismatch", here, f"{here}.greedy must be a boolean")
                ok = False
                continue
            entry["greedy"] = item["greedy"]
        origin = _origins(item.get("origin"), here, diags)
        if origin is not None:
            entry["origin"] = origin
        out.append(entry)
    return sorted(out, key=lambda e: e["name"]) if ok else None


@dataclass(frozen=True)
class Evaluation:
    selected: dict[str, str]
    flake: dict[str, str]
    system_closure: str
    homebrew_on_activation: dict[str, Any]
    families: dict[str, list[dict[str, Any]]]
    claims: dict[str, str]  # unattested evaluator statements; outside the digest

    def summary(self) -> dict[str, Any]:
        """The normalized summary the digest covers. Evaluator claims stay out:
        the closure path is the identity, not who says they computed it."""
        return {
            "selected": self.selected,
            "flake": self.flake,
            "system_closure": {"store_path": self.system_closure},
            "homebrew_on_activation": self.homebrew_on_activation,
            "families": self.families,
        }

    def digest_input(self) -> dict[str, Any]:
        """What the evaluation digest is taken over: the summary with every
        native option value in its type-tagged form, so a nested integer and
        a nested real (or a boolean) can never share a digest."""
        out = self.summary()
        families: dict[str, Any] = {}
        for name, items in self.families.items():
            if name in ("system.defaults", "system.keyboard"):
                families[name] = [{**item, "value": typed_value(item["value"])} for item in items]
            else:
                families[name] = items
        out["families"] = families
        out["value_encoding"] = "typed-v1"
        return out


def normalize_evaluation(raw: Mapping[str, Any], policy: _Diags) -> Evaluation | None:
    """Structure problems refuse the record (None); policy findings (impure
    mode, a Homebrew activation that is not inert) keep the normalized summary
    so a reviewer can still read what was refused."""
    diags = _Diags()
    _exact_keys(
        raw,
        (
            "evaluation_format",
            "evaluator",
            "selected",
            "flake",
            "mode",
            "system_closure",
            "homebrew_on_activation",
            "families",
        ),
        (),
        "evaluation",
        diags,
    )
    if raw.get("evaluation_format") != EVALUATION_FORMAT or isinstance(raw.get("evaluation_format"), bool):
        diags.add("evaluation-malformed", "evaluation.evaluation_format", f"evaluation_format must be {EVALUATION_FORMAT}")

    claims: dict[str, str] = {}
    evaluator = raw.get("evaluator")
    if _exact_keys(evaluator, ("nix_version", "nix_darwin_rev"), (), "evaluation.evaluator", diags):
        nv = _clean_string(evaluator["nix_version"], 64)
        if nv is None:
            diags.add("evaluation-malformed", "evaluation.evaluator.nix_version", "nix_version must be a short clean string")
        elif not isinstance(evaluator["nix_darwin_rev"], str) or not REV_RE.match(evaluator["nix_darwin_rev"]):
            diags.add("evaluation-malformed", "evaluation.evaluator.nix_darwin_rev", "nix_darwin_rev must be 40 lowercase hex")
        else:
            claims = {"nix_version": nv, "nix_darwin_rev": evaluator["nix_darwin_rev"]}

    mode = raw.get("mode")
    if _exact_keys(mode, ("pure_eval", "lock_update"), (), "evaluation.mode", diags):
        if mode["pure_eval"] is not True or mode["lock_update"] is not False:
            policy.add(
                "impure-evaluation",
                "evaluation.mode",
                "the record must state a pure evaluation with lock updates disabled "
                "(pure_eval=true, lock_update=false)",
            )

    selected: dict[str, str] = {}
    sel = raw.get("selected")
    if _exact_keys(sel, ("darwin_configuration", "host_platform"), (), "evaluation.selected", diags):
        if not isinstance(sel["darwin_configuration"], str) or not CONFIGURATION_RE.match(sel["darwin_configuration"]):
            diags.add("evaluation-malformed", "evaluation.selected", "darwin_configuration is not a plain key")
        elif sel["host_platform"] not in SYSTEMS:
            diags.add("evaluation-malformed", "evaluation.selected", f"host_platform must be one of {list(SYSTEMS)}")
        else:
            selected = {
                "darwin_configuration": sel["darwin_configuration"],
                "host_platform": sel["host_platform"],
            }

    flake: dict[str, str] = {}
    fl = raw.get("flake")
    if _exact_keys(fl, ("source_tree", "lock_sha256"), (), "evaluation.flake", diags):
        if not isinstance(fl["source_tree"], str) or not GIT_HASH_RE.match(fl["source_tree"]):
            diags.add("evaluation-malformed", "evaluation.flake.source_tree", "source_tree must be a Git tree id")
        elif not isinstance(fl["lock_sha256"], str) or not SHA256_RE.match(fl["lock_sha256"]):
            diags.add("evaluation-malformed", "evaluation.flake.lock_sha256", "lock_sha256 must be 64 hex")
        else:
            flake = {"source_tree": fl["source_tree"], "lock_sha256": fl["lock_sha256"]}

    closure = ""
    sc = raw.get("system_closure")
    if _exact_keys(sc, ("store_path",), (), "evaluation.system_closure", diags):
        if not isinstance(sc["store_path"], str) or not CLOSURE_RE.match(sc["store_path"]):
            diags.add(
                "evaluation-malformed",
                "evaluation.system_closure.store_path",
                "store_path must be /nix/store/<32 nix-base32>-darwin-system-<label>",
            )
        else:
            closure = sc["store_path"]

    brew: dict[str, Any] = {}
    ba = raw.get("homebrew_on_activation")
    if _exact_keys(ba, ("auto_update", "upgrade", "cleanup"), (), "evaluation.homebrew_on_activation", diags):
        if not isinstance(ba["auto_update"], bool) or not isinstance(ba["upgrade"], bool) or not isinstance(ba["cleanup"], str):
            diags.add("evaluation-malformed", "evaluation.homebrew_on_activation", "auto_update and upgrade are booleans, cleanup a string")
        elif not _encodable(ba["cleanup"]):
            diags.add("evaluation-malformed", "evaluation.homebrew_on_activation.cleanup", "cleanup must be valid UTF-8")
        else:
            brew = {"auto_update": ba["auto_update"], "upgrade": ba["upgrade"], "cleanup": ba["cleanup"]}
            if ba["auto_update"] or ba["upgrade"] or ba["cleanup"] != HOMEBREW_CLEANUP_INERT:
                policy.add(
                    "homebrew-activation-not-inert",
                    "evaluation.homebrew_on_activation",
                    "the first target starts with Homebrew auto-update and upgrade off and cleanup 'none'",
                )

    families: dict[str, list[dict[str, Any]]] = {}
    fam_raw = raw.get("families")
    if not isinstance(fam_raw, dict):
        diags.add("family-missing", "evaluation.families", "families object is missing")
    else:
        for name in FAMILIES:
            if name not in fam_raw:
                diags.add("family-missing", f"families.{name}", f"required family {name!r} is absent (an empty list is explicit)")
        for extra in sorted(set(fam_raw) - set(FAMILIES)):
            diags.add("evaluation-malformed", "evaluation.families", f"unexpected family {extra!r}")
        normalizers = {
            "system.defaults": lambda r: _norm_defaults_like("system.defaults", r, diags),
            "system.keyboard": lambda r: _norm_defaults_like("system.keyboard", r, diags),
            "launchd.agents": lambda r: _norm_agents(r, diags),
            "homebrew.casks": lambda r: _norm_casks(r, diags),
        }
        for name in FAMILIES:
            if name in fam_raw:
                norm = normalizers[name](fam_raw[name])
                if norm is not None:
                    families[name] = norm

    policy.items.extend(diags.items)
    if diags.failed or set(families) != set(FAMILIES) or not (claims and selected and flake and closure and brew):
        return None
    return Evaluation(selected, flake, closure, brew, families, claims)


# --------------------------------------------------------------------------- #
# cross checks


def check_evaluation_binding(
    target: Target,
    source: FlakeSource,
    lock_sha256: str | None,
    evaluation: Evaluation,
    locked_darwin_rev: str | None,
    diags: _Diags,
) -> None:
    """Stale pins and wrong host or platform, each diagnosed on its own."""
    if not hmac.compare_digest(source.tree_id, target.source_tree):
        diags.add(
            "source-tree-stale",
            "flake.source_tree",
            f"flake directory hashes to {source.tree_id}, the target pins {target.source_tree}",
        )
    if lock_sha256 is not None and not hmac.compare_digest(lock_sha256, target.lock_sha256):
        diags.add(
            "lock-stale",
            "flake.lock_sha256",
            f"flake.lock digests to {lock_sha256}, the target pins {target.lock_sha256}",
        )
    if evaluation.flake["source_tree"] != target.source_tree:
        diags.add(
            "evaluation-source-stale",
            "evaluation.flake.source_tree",
            f"the evaluation was made on tree {evaluation.flake['source_tree']}, the target pins {target.source_tree}",
        )
    if evaluation.flake["lock_sha256"] != target.lock_sha256:
        diags.add(
            "evaluation-lock-stale",
            "evaluation.flake.lock_sha256",
            f"the evaluation was made with lock {evaluation.flake['lock_sha256']}, the target pins {target.lock_sha256}",
        )
    if evaluation.selected["darwin_configuration"] != target.darwin_configuration:
        diags.add(
            "evaluation-configuration-mismatch",
            "evaluation.selected.darwin_configuration",
            f"the evaluation is of {evaluation.selected['darwin_configuration']!r}, "
            f"the target selects {target.darwin_configuration!r}",
        )
    if evaluation.selected["host_platform"] != target.system:
        diags.add(
            "evaluation-platform-mismatch",
            "evaluation.selected.host_platform",
            f"the evaluated nixpkgs.hostPlatform is {evaluation.selected['host_platform']!r}, "
            f"the target is {target.system!r}",
        )
    if locked_darwin_rev is None:
        if not any(d.code in ("lock-ambiguous-nix-darwin", "lock-malformed") for d in diags.items):
            diags.add(
                "nix-darwin-input-missing",
                "flake.lock",
                "the root of flake.lock reaches no github nix-darwin/nix-darwin input",
            )
    elif evaluation.claims["nix_darwin_rev"] != locked_darwin_rev:
        diags.add(
            "evaluation-nix-darwin-stale",
            "evaluation.evaluator.nix_darwin_rev",
            f"the evaluator names nix-darwin {evaluation.claims['nix_darwin_rev']}, the lock pins {locked_darwin_rev}",
        )
    elif locked_darwin_rev != KEYBOARD_TABLE_REV:
        diags.add(
            "nix-darwin-rev-unreviewed",
            "flake.lock",
            f"nix-darwin {locked_darwin_rev} differs from the revision the system.keyboard table was checked at "
            f"({KEYBOARD_TABLE_REV}); re-check modules/system/keyboard.nix before relying on this plan",
        )


def parse_launchd_writers(data: Any) -> list[tuple[str, str, str]]:
    """``(kind, value, writer)`` rows from a launchd-writers document, kind in label|prefix."""
    rows: list[tuple[str, str, str]] = []
    writers = data.get("writers") if isinstance(data, dict) else None
    if not isinstance(writers, list):
        raise DarwinTargetError("launchd-writers document has no writers list")
    for entry in writers:
        if not isinstance(entry, dict) or not isinstance(entry.get("writer"), str):
            raise DarwinTargetError("launchd-writers entry without a writer")
        if isinstance(entry.get("label"), str):
            rows.append(("label", entry["label"], entry["writer"]))
        elif isinstance(entry.get("prefix"), str) and entry["prefix"].endswith(".*"):
            rows.append(("prefix", entry["prefix"][:-1], entry["writer"]))
        else:
            raise DarwinTargetError("launchd-writers entry needs a label or a prefix ending in '.*'")
    return rows


def keys_overlap(a: str, b: str) -> bool:
    """Do two unit keys (exact labels or ``<prefix>*``) share a label namespace?

    The same literal-text rule as `plugins/supervisors/launchd/renderer.py:keys_overlap`
    and `tools/schema_lint.py:unit_keys_overlap` (a test pins all three
    together): two prefixes overlap when one starts with the other, a prefix and
    an exact label when the label starts with the prefix, two exact labels only
    when equal. An exact label is a key with no trailing ``*``.
    """
    a_star, b_star = a.endswith("*"), b.endswith("*")
    if a_star and b_star:
        return a[:-1].startswith(b[:-1]) or b[:-1].startswith(a[:-1])
    if a_star:
        return b.startswith(a[:-1])
    if b_star:
        return a.startswith(b[:-1])
    return a == b


MAX_WRITER_FINDINGS = 20  # concrete writers-file findings reported; one truncation notice follows if more exist


def unit_key_covers(key: str, name: str) -> bool:
    """Does unit-writer `key` (prefix ending in `*`, or an exact label) cover `name`?

    The same rule as `plugins/supervisors/launchd/renderer.py:unit_key_covers`
    (a test pins them together; the launchd site lint's version adds a systemd
    template branch that never applies to a launchd label).
    """
    if key.endswith("*"):
        return name.startswith(key[:-1])
    return name == key


def _writer_key(kind: str, value: str) -> str:
    """The unit-writer key of a row: an exact label, or the prefix with its ``*``."""
    return value + "*" if kind == "prefix" else value


def _reserved_writer_findings(writers: list[tuple[str, str, str]]):
    """Reserved-namespace findings, the renderer's and the site lint's rules.

    A key covering the installer-owned label (compared case-insensitively) is
    refused unless it is exactly that label with writer ``tendcf-install``, and
    ``tendcf-install`` is valid on that one exact label only, never on a prefix
    or another label. Both hold even when no evaluated job is named
    ``org.tendcf.execd``.
    """
    for kind, value, writer in writers:
        key = _writer_key(kind, value)
        installer_row = kind == "label" and key == RESERVED_LAUNCHD_UNIT and writer == "tendcf-install"
        if unit_key_covers(key.lower(), RESERVED_LAUNCHD_UNIT) and not installer_row:
            yield (
                "launchd-writers-reserved",
                f"{key!r} (writer {writer!r}) covers the installer-owned label {RESERVED_LAUNCHD_UNIT!r} "
                f"(case-insensitively), which is reserved for exact label {RESERVED_LAUNCHD_UNIT!r} "
                "with writer 'tendcf-install'",
            )
        elif writer == "tendcf-install" and not (kind == "label" and key == RESERVED_LAUNCHD_UNIT):
            yield (
                "launchd-writers-reserved",
                f"{key!r} declares writer 'tendcf-install', which is reserved for exact label {RESERVED_LAUNCHD_UNIT!r}",
            )


def _shape_writer_findings(writers: list[tuple[str, str, str]]):
    """Duplicate and overlapping keys, in O(n log n), lazily.

    Keys compare case-insensitively (conservative; this is collision detection,
    never attribution). A prefix key ``p*`` overlaps every other key whose text
    starts with ``p``; in sorted order those keys sit right after ``p``, so each
    prefix visits only its own overlaps. Exact labels overlap only when equal,
    which is the duplicate rule.
    """
    counts: dict[tuple[str, bool], list[str]] = {}
    for kind, value, writer in writers:
        counts.setdefault((value.casefold(), kind == "prefix"), []).append(writer)
    unique = sorted(counts)  # distinct (text, is_prefix) keys
    for text, is_prefix in unique:
        who = counts[(text, is_prefix)]
        if len(who) > 1:
            shown = text + ("*" if is_prefix else "")
            yield (
                "launchd-writers-duplicate-key",
                f"{shown!r} is declared {len(who)} times (writers {sorted(set(who))}); one declaration per key",
            )
    texts = [text for text, _ in unique]
    for index, (text, is_prefix) in enumerate(unique):
        if not is_prefix:
            continue
        j = bisect.bisect_left(texts, text)
        while j < len(unique) and texts[j].startswith(text):
            if j != index:
                other, other_is_prefix = unique[j]
                a, b = text + "*", other + ("*" if other_is_prefix else "")
                yield (
                    "launchd-writers-overlap",
                    f"{a!r} ({sorted(set(counts[unique[index]]))}) and {b!r} ({sorted(set(counts[unique[j]]))}) "
                    "overlap: two writers over one label namespace",
                )
            j += 1


def _check_writers_shape(writers: list[tuple[str, str, str]], diags: _Diags) -> None:
    """Reserved declarations, duplicates and overlaps of a launchd-writers file.

    At most `MAX_WRITER_FINDINGS` concrete findings are reported (the scans are
    lazy, so the work stops there too). When at least one more exists, one
    ``launchd-writers-truncated`` finding says so, whichever kind was cut.
    """
    shown = 0
    for code, message in itertools.chain(_reserved_writer_findings(writers), _shape_writer_findings(writers)):
        if shown >= MAX_WRITER_FINDINGS:
            diags.add(
                "launchd-writers-truncated",
                "launchd-writers",
                f"more than {MAX_WRITER_FINDINGS} reserved, duplicate or overlapping declarations; the rest are not listed",
            )
            return
        shown += 1
        diags.add(code, "launchd-writers", message)


def check_launchd_ownership(
    agents: list[dict[str, Any]], writers: list[tuple[str, str, str]] | None, diags: _Diags
) -> str:
    """Label collisions with tendcf's reserved units and, when the site's
    launchd-writers is given, with another declared writer. Returns the state."""
    reserved = {r.casefold() for r in RESERVED_LAUNCHD_LABELS}
    for agent in agents:
        if agent["label"].casefold() in reserved:
            diags.add(
                "launchd-label-reserved",
                f"launchd.agents:{agent['label']}",
                f"{agent['label']!r} is a tendcf-owned unit and can never be written by nix-darwin",
            )
    seen: dict[str, str] = {}
    for agent in agents:  # a label is one job in launchd however many domains declare it
        key = agent["label"].casefold()
        if key in seen and seen[key] != agent["scope"]:
            diags.add(
                "launchd-label-cross-scope",
                f"launchd.agents:{agent['label']}",
                f"{agent['label']!r} is declared in both {seen[key]} and {agent['scope']}",
            )
        seen.setdefault(key, agent["scope"])
    if writers is None:
        return "not-checked"
    # The file itself must be one-writer-per-namespace, as the schema lint and
    # the launchd renderer require. Every declared row counts (a repeated key,
    # even with the same writer, is refused), and any two distinct keys that
    # overlap (two prefixes, or an exact label under a prefix) are refused
    # before a label is attributed, so a covering prefix of another writer can
    # never be masked by an exact claim.
    _check_writers_shape(writers, diags)
    # Attribution is literal, exactly the renderer's `writer_matches`: an exact
    # label equals the evaluated label, a prefix is a literal start of it, and
    # case matters. A declaration that differs only in case does not claim the
    # job (the renderer would not either); the unclaimed message says so.
    exact: dict[str, set[str]] = {}
    prefixes: dict[str, set[str]] = {}
    for kind, value, writer in writers:
        (prefixes if kind == "prefix" else exact).setdefault(value, set()).add(writer)
    exact_folded = {k.casefold() for k in exact}
    prefixes_folded = {k.casefold() for k in prefixes}
    for agent in agents:
        label = agent["label"]
        owners_set: set[str] = set(exact.get(label, ()))
        for cut in range(len(label) + 1):  # every prefix of the label, a hash lookup each
            owners_set |= prefixes.get(label[:cut], set())
        folded = label.casefold()
        case_only = not owners_set and (
            folded in exact_folded or any(folded[:cut] in prefixes_folded for cut in range(len(folded) + 1))
        )
        owners = sorted(owners_set)
        if not owners:
            diags.add(
                "launchd-label-unclaimed",
                f"launchd.agents:{label}",
                f"no launchd-writers entry claims {label!r}; a second writer or an extra job would be unowned"
                + (
                    " (a declaration differs from it only in letter case; launchd labels match literally)"
                    if case_only
                    else ""
                ),
            )
        elif owners != ["nix-darwin"]:
            diags.add(
                "launchd-writer-collision",
                f"launchd.agents:{label}",
                f"{label!r} is claimed by {owners}, not by nix-darwin alone",
            )
    return "checked"


# --------------------------------------------------------------------------- #
# plan


def canonical_bytes(value: Any) -> bytes:
    return rfc8785.dumps(value)


def sha256_hex(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def build_plan(
    *,
    selection: Selection,
    target_bytes: bytes,
    flake_dir: Path,
    evaluation_bytes: bytes,
    launchd_writers: list[tuple[str, str, str]] | None = None,
) -> dict[str, Any]:
    """Make the preview. Raises DarwinTargetError for unreadable or unparseable
    inputs; every semantic problem is a diagnostic in a ``refused`` plan."""
    validate_selection(selection)
    target = parse_target(target_bytes)
    evaluation_raw = parse_json_object(evaluation_bytes, label="evaluation record")
    source = hash_flake_tree(flake_dir, hash_len=len(target.source_tree))

    diags = _Diags()
    check_selection(target, selection, diags)
    lock_sha = sha256_hex(source.flake_lock) if source.flake_lock is not None else None
    if source.flake_nix is None:
        diags.add("flake-missing", "flake.nix", "the flake source tree has no root flake.nix")
    lock_inputs, locked_darwin_rev = inspect_flake_lock(source.flake_lock, diags)
    evaluation = normalize_evaluation(evaluation_raw, diags)
    if evaluation is not None:
        check_evaluation_binding(target, source, lock_sha, evaluation, locked_darwin_rev, diags)
        ownership = check_launchd_ownership(evaluation.families["launchd.agents"], launchd_writers, diags)
    else:
        ownership = "not-checked"

    summary = evaluation.summary() if evaluation is not None else None
    evaluation_sha: str | None = None
    if evaluation is not None:
        try:
            evaluation_sha = sha256_hex(canonical_bytes(evaluation.digest_input()))
        except (rfc8785.CanonicalizationError, ValueError, RecursionError) as exc:
            # Validation bounds make this unreachable; refusing beats a traceback if one slips through.
            raise DarwinTargetError(f"the evaluation record cannot be canonicalized for the digest: {exc}") from exc
    status = "refused" if diags.failed else "preview"

    binding: dict[str, Any] | None = None
    if status == "preview" and evaluation is not None and evaluation_sha is not None:
        binding = {
            "target_id": target.target_id,
            "system": target.system,
            "darwin_configuration": target.darwin_configuration,
            "flake_source_tree": source.tree_id,
            "flake_lock_sha256": lock_sha,
            "system_closure": evaluation.system_closure,
            "evaluation_sha256": evaluation_sha,
        }
        binding["binding_sha256"] = sha256_hex(canonical_bytes(binding))

    return {
        "plan_format": PLAN_FORMAT,
        "kind": "tendcf.darwin-target-plan",
        "status": status,
        "preview": True,
        "approval": "none",
        "running_state": "not-observed",
        "target": {
            "target_id": target.target_id,
            "system": target.system,
            "darwin_configuration": target.darwin_configuration,
            "flake_source_tree": target.source_tree,
            "flake_lock_sha256": target.lock_sha256,
        },
        "flake": {
            "source_tree": source.tree_id,
            "lock_sha256": lock_sha,
            "entries": source.entries,
            "bytes": source.total_bytes,
            "inputs": lock_inputs,
        },
        "evaluation": {
            "provenance": "unattested-claim",
            "claims": evaluation.claims if evaluation is not None else None,
            "summary_sha256": evaluation_sha,
            "summary": summary,
        },
        "launchd_ownership": ownership,
        # What each fact in this preview rests on. Nothing here was evaluated,
        # built or checked against a running host by this command.
        "evidence": {
            "source_tree": "equals-target-pin" if source.tree_id == target.source_tree else "differs-from-target-pin",
            "lock": (
                "missing"
                if lock_sha is None
                else "exact-bytes-hash-equals-target-pin"
                if lock_sha == target.lock_sha256
                else "differs-from-target-pin"
            ),  # the tree is not a commit; no history was consulted
            "closure": "evaluator-claim",  # store-path syntax checked only; not built or looked up
            "configuration_key_in_flake": "not-checked",  # flake.nix is not evaluated here
            "native_evaluation_or_build": "none",
        },
        "observation": {name: "none" for name in FAMILIES},
        "binding": binding,
        "diagnostics": [d.to_dict() for d in diags.items],
    }


_EVIDENCE_TEXT = {
    "equals-target-pin": "equals the target's tree pin",
    "exact-bytes-hash-equals-target-pin": "equals the target's lock pin",
    "differs-from-target-pin": "DIFFERS from the target's pin",
    "missing": "MISSING from the source tree",
}


def render_summary(plan: Mapping[str, Any]) -> str:
    """Short human text. Same facts as the JSON, never more confident."""
    tgt = plan["target"]
    lines = [
        f"tendcf darwin-target plan: {plan['status'].upper()} (preview only: not an approval, running state not observed)",
        f"target {tgt['target_id']}  system {tgt['system']}  darwinConfigurations.{tgt['darwin_configuration']}",
        f"flake source tree {plan['flake']['source_tree']}  ({_EVIDENCE_TEXT[plan['evidence']['source_tree']]}; not a commit)",
        f"flake.lock sha256  {plan['flake']['lock_sha256']}  ({_EVIDENCE_TEXT[plan['evidence']['lock']]})",
    ]
    summary = plan["evaluation"]["summary"]
    if summary is not None:
        lines.append(
            f"system closure     {summary['system_closure']['store_path']}  (evaluator-claimed; not built or checked here)"
        )
        lines.append(f"evaluation digest  {plan['evaluation']['summary_sha256']}  (provenance: unattested-claim)")
        for name in FAMILIES:
            items = summary["families"][name]
            lines.append(f"  {name}: {len(items)} item(s)")
            for item in items:
                if "path" in item:
                    lines.append(f"    {'.'.join(item['path'])} = {json.dumps(item['value'])} ({item['type']})")
                elif "label" in item:
                    lines.append(f"    {item['scope']} {item['label']} (attr {item['attr']})")
                else:
                    lines.append(f"    {item['name']}")
    if plan["binding"] is not None:
        lines.append(f"binding sha256     {plan['binding']['binding_sha256']}")
    for d in plan["diagnostics"]:
        lines.append(f"{d['severity']}: {d['code']} [{d['subject']}] {d['message']}")
    return "\n".join(lines) + "\n"
