"""Stage 9 / D33 / D50 Fleet Role-Move Planner & Split-Brain Prevention Verifier.

Implements tendcf's Stage 9 guarantee ("roles move by editing data, without
control-node lockstep or split-brain"; ``architecture-DEFINITIVE-v3.md`` §7,
§10, §13 Stage 9, D33, D50):

- Pure offline, deterministic, fail-closed planner and verifier over a fleet
  snapshot (Site Model and/or per-host Schema v11 baseline goal files).
- Verifies all pre-conditions before emitting any release candidate:
  1. Distinct known hosts, role actively assigned to ``from_host`` and not
     already active on ``to_host`` (unless explicit ``allow_idempotent=True``
     confirms already-converged state).
  2. Split-brain transition safety: ``singleton=True`` MUST use
     ``"drain-then-activate"`` (retire ``from_host`` first, confirm signed
     apply-attestation + absence via ``doctor``, then activate ``to_host``);
     ``singleton=False`` may use ``"cutover-paired"`` (activate ``to_host``
     first, verify healthy, then retire ``from_host`` with zero service gap).
  3. Platform & supervisor compatibility: refuses moving ``launchd``-only
     services onto ``systemd`` / ``runit`` / ``nixos`` hosts (or darwin-only
     v11 user-scope kinds onto non-``launchd`` hosts) unless a portable
     supervisor mapping is explicitly provided, and refuses placing managed
     units onto ``nixos`` passthrough hosts.
  4. ``provides`` / ``requires`` & interlock continuity: refuses any move that
     leaves a fleet host with an unsatisfied ``requires`` token or drops /
     weakens any interlock attached to the moving role.
  5. Non-weakening coverage & privilege checks: refuses coverage retreats
     (e.g. ``comprehensive -> not-yet-migrated``) on either host, enforces
     role ``trust_tier_required``, flags privileged hunks requiring per-change
     owner consent, and emits advisory-only peer-trust / peer-allowlist
     updates without ever auto-signing or altering ``device-trust``.
  6. Zero silent deletion (E3) & shared-entry preservation: every role-exclusive
     tombstoneable entry (``service``, ``file``, ``symlink``) on ``from_host``
     receives an explicit ``{"state": "absent"}`` tombstone while entries
     shared with another remaining role or direct host declaration on
     ``from_host`` are preserved untouched.

Emits RFC 8785 (JCS) canonical JSON with a deterministic ``plan_sha256`` digest,
an explicit digest-covered ``roles_data_patch`` (which MUST be applied to the
Site Model's ``roles.yml`` before the next ordinary compile so the role is not
re-activated on ``from_host``), and a standalone CLI
(``python -m tendcf.role_move plan|verify ...``; not yet wired into ``tendcf``'s
top-level ``cli.py``; phase ``prerequisites`` and ``completion_gates`` are
declarative labels until a future executor binds them).
"""

from __future__ import annotations

import argparse
import copy
import errno
import hashlib
import json
import os
import re
import secrets
import stat
import sys
import unicodedata
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import rfc8785

from .compile import (
    GOAL_FILE_SCHEMA_VERSION,
    HOST_KEY,
    IDENTIFIER_RE,
    MAX_IDENTIFIER_LENGTH,
    NIXOS_REFUSAL,
    RESERVED_LAUNCHD_UNIT,
    RESERVED_SYSTEMD_SERVICE_IDS,
    RESERVED_SYSTEMD_UNIT,
    SUPERVISION_DOMAIN,
    SUPERVISORS,
    TOKEN,
    UNCHECKED_TOKEN_KINDS,
    CompileError,
    HostSpec,
    compile_host,
    select_services,
)
from .plugins import in_tree_tendcf_for_file
from .sitemodel import GOAL_FILE_SCHEMA, Schemas, SiteModel, SiteModelError
from .toolchain_mise import (
    FORBIDDEN_HOME_USER_NAMES_FOLDED,
    HOME_PRIVILEGED_RELPATHS_FOLDED,
    HOME_ROOT_ANCESTORS_FOLDED,
    SYSTEM_VALIDATOR_STATE_PATHS_FOLDED,
)
from .user_scope import (
    NON_ROOT_ABS_PATH_RE,
    UNIX_NAME_RE,
    canonical_casefold,
    darwin_norm_key,
    find_unsafe_path_char,
    is_darwin_unresolved_alias,
    link_writer_conflicts_with_managed_path,
    link_writers_conflict,
    proper_ancestors,
)

PLAN_SCHEMA_VERSION = 1
GOAL_DIFF_SCHEMA = "goal-diff.schema.json"

TRANSITION_DRAIN_THEN_ACTIVATE = "drain-then-activate"
TRANSITION_CUTOVER_PAIRED = "cutover-paired"
VALID_TRANSITION_MODES = frozenset(
    {TRANSITION_DRAIN_THEN_ACTIVATE, TRANSITION_CUTOVER_PAIRED}
)

TOMBSTONEABLE_KINDS = frozenset({"service", "file", "symlink"})
PRESENT_ONLY_KINDS = frozenset(
    {"interlock", "unit-writer", "unit-package", "artifact-tree", "link-writer"}
)
ALL_STATE_KINDS = TOMBSTONEABLE_KINDS | PRESENT_ONLY_KINDS
NIXOS_FORBIDDEN_KINDS = ALL_STATE_KINDS
DARWIN_ONLY_KINDS = frozenset({"artifact-tree", "file", "symlink", "link-writer"})
SYSTEMD_ONLY_KINDS = frozenset({"unit-package"})

COVERAGE_RANK: dict[str, int] = {
    "undeclared": 0,
    "deliberately-unmanaged": 1,
    "not-yet-migrated": 2,
    "comprehensive": 3,
}
VALID_GOAL_COVERAGES = frozenset(
    {"comprehensive", "not-yet-migrated", "deliberately-unmanaged"}
)
TRUST_TIER_RANK: dict[str, int] = {
    "consented": 1,
    "managed": 2,
    "operator": 3,
}
FLEET_PLATFORM_SUPERVISORS: dict[str, tuple[str, ...]] = {
    "macos": ("launchd",),
    "linux": ("systemd", "runit", "nixos"),
    "android": ("runit",),
}
HOST_LOCAL_TOKEN_KINDS = frozenset({"device", "class", "port", "package"})

HOST_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9._-]*\Z")
SHA256_RE = re.compile(r"^sha256:[0-9a-f]{64}\Z")
HOME_USER_RE = re.compile(r"^/(?:users|home)/([^/]+)(?:/(.*))?\Z")
MAX_HOST_NAME_LENGTH = 64
MAX_INPUT_BYTES = 16 * 1024 * 1024  # 16 MiB fail-closed read bound
MAX_PLAN_OUTPUT_BYTES = MAX_INPUT_BYTES  # generated plans must stay within verifier read bound


class RoleMoveError(Exception):
    """Refusal raised when a role move violates any Stage 9 safety invariant."""

    def __init__(self, findings: list[str], codes: Iterable[str] = ()) -> None:
        unique_codes = tuple(dict.fromkeys(codes))
        super().__init__("\n".join(findings))
        self.findings = list(findings)
        self.codes = unique_codes


@dataclass(frozen=True)
class RoleEntryRef:
    """Identifies one entry owned by a role inside a host's goal file."""

    domain: str
    kind: str
    entry_id: str

    def as_key(self) -> tuple[str, str, str]:
        return (self.domain, self.kind, self.entry_id)

    def to_dict(self) -> dict[str, str]:
        return {"domain": self.domain, "entry_id": self.entry_id, "kind": self.kind}


@dataclass(frozen=True)
class FleetHost:
    """One host in the fleet with its Schema v11 baseline goal file."""

    name: str
    platform: str
    supervisor: str
    key: str
    goal_file: dict[str, Any]
    trust_tier: str | None = None
    peer_allowlist: tuple[str, ...] = ()
    role_entries: Mapping[str, tuple[RoleEntryRef, ...]] = field(default_factory=dict)
    direct_entries: tuple[RoleEntryRef, ...] = ()
    provides: tuple[str, ...] = ()
    requires: tuple[str, ...] = ()


@dataclass(frozen=True)
class FleetRole:
    """One logical role in the fleet (mirrors ``roles.schema.json`` + move metadata)."""

    name: str
    main: str
    description: str = ""
    backups: tuple[str, ...] = ()
    peers: tuple[str, ...] = ()
    trust_tier_required: str | None = None
    singleton: bool | None = None
    provides: tuple[str, ...] = ()
    requires: tuple[str, ...] = ()
    entries: Mapping[str, Mapping[str, Mapping[str, dict[str, Any]]]] = field(
        default_factory=dict
    )
    supervisor_entries: Mapping[
        str, Mapping[str, Mapping[str, Mapping[str, dict[str, Any]]]]
    ] = field(default_factory=dict)
    required_interlocks: Mapping[str, dict[str, Any]] = field(default_factory=dict)
    peer_clients: tuple[str, ...] = ()
    expected_coverage: Mapping[str, str] = field(default_factory=dict)
    service_platforms: Mapping[str, str] = field(default_factory=dict)
    service_provides: Mapping[str, tuple[str, ...]] = field(default_factory=dict)


@dataclass(frozen=True)
class FleetSnapshot:
    """Validated fleet state used for offline role-move planning & verification."""

    hosts: Mapping[str, FleetHost]
    roles: Mapping[str, FleetRole]
    site_model: SiteModel | None = None
    host_specs: Mapping[str, HostSpec] | None = None


@dataclass(frozen=True)
class PrivilegeFlag:
    """Explicit privilege / consent elevation finding for a touched entry."""

    host: str
    domain: str
    kind: str
    entry_id: str
    reason: str
    requires_per_change_consent: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "domain": self.domain,
            "entry_id": self.entry_id,
            "host": self.host,
            "kind": self.kind,
            "reason": self.reason,
            "requires_per_change_consent": self.requires_per_change_consent,
        }


@dataclass(frozen=True)
class PeerTrustAdvisory:
    """Advisory-only peer-allowlist / device-trust follow-up for the operator.

    The planner NEVER auto-signs approvals or alters ``device-trust`` roots.
    """

    subject_host: str
    action: str
    peer_host: str
    peer_key: str
    role_name: str
    reason: str
    advisory_only: bool = True
    auto_applied: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "action": self.action,
            "advisory_only": self.advisory_only,
            "auto_applied": self.auto_applied,
            "peer_host": self.peer_host,
            "peer_key": self.peer_key,
            "reason": self.reason,
            "role_name": self.role_name,
            "subject_host": self.subject_host,
        }


@dataclass(frozen=True)
class HostChangeSummary:
    """Deterministic per-host summary of entries touched in one phase."""

    host: str
    role_action: str  # "retire" | "activate"
    tombstoned: tuple[dict[str, str], ...]
    added: tuple[dict[str, str], ...]
    modified: tuple[dict[str, str], ...]
    preserved_shared: tuple[dict[str, str], ...]
    removed_present_only: tuple[dict[str, str], ...]
    coverage_changes: dict[str, dict[str, str]]

    def to_dict(self) -> dict[str, Any]:
        return {
            "added": list(self.added),
            "coverage_changes": copy.deepcopy(self.coverage_changes),
            "host": self.host,
            "modified": list(self.modified),
            "preserved_shared": list(self.preserved_shared),
            "removed_present_only": list(self.removed_present_only),
            "role_action": self.role_action,
            "tombstoned": list(self.tombstoned),
        }


@dataclass(frozen=True)
class HostReleaseCandidate:
    """Signed-release candidate delta for one host in one cutover phase."""

    host_name: str
    host_key: str
    platform: str
    supervisor: str
    baseline_sha256: str
    proposed_sha256: str
    proposed_goal_file: dict[str, Any]
    goal_diff: dict[str, Any] | None
    change_summary: HostChangeSummary
    owner_consent_required: bool
    privilege_flags: tuple[PrivilegeFlag, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "baseline_sha256": self.baseline_sha256,
            "change_summary": self.change_summary.to_dict(),
            "goal_diff": copy.deepcopy(self.goal_diff),
            "host_key": self.host_key,
            "host_name": self.host_name,
            "owner_consent_required": self.owner_consent_required,
            "platform": self.platform,
            "privilege_flags": [f.to_dict() for f in self.privilege_flags],
            "proposed_goal_file": copy.deepcopy(self.proposed_goal_file),
            "proposed_sha256": self.proposed_sha256,
            "supervisor": self.supervisor,
        }


@dataclass(frozen=True)
class CutoverPhase:
    """One ordered cutover phase with explicit pre- and post-apply gates."""

    phase_number: int
    action: str  # "retire" | "activate"
    target_host: str
    target_host_key: str
    gated_on_phase: int | None
    prerequisites: tuple[str, ...]
    completion_gates: tuple[str, ...]
    candidate: HostReleaseCandidate

    def to_dict(self) -> dict[str, Any]:
        return {
            "action": self.action,
            "candidate": self.candidate.to_dict(),
            "completion_gates": list(self.completion_gates),
            "gated_on_phase": self.gated_on_phase,
            "phase_number": self.phase_number,
            "prerequisites": list(self.prerequisites),
            "target_host": self.target_host,
            "target_host_key": self.target_host_key,
        }


@dataclass(frozen=True)
class RoleMovePlan:
    """Complete deterministic Stage 9 role-move plan with RFC 8785 digest."""

    plan_schema_version: int
    role_name: str
    from_host: str
    to_host: str
    singleton: bool
    transition_mode: str
    split_brain_invariant: str
    already_converged: bool
    phases: tuple[CutoverPhase, ...]
    interlocks_preserved: tuple[str, ...]
    peer_trust_advisories: tuple[PeerTrustAdvisory, ...]
    privilege_flags: tuple[PrivilegeFlag, ...]
    warnings: tuple[str, ...]
    plan_sha256: str
    canonical_json: bytes
    roles_data_patch: Mapping[str, Any] = field(default_factory=dict)
    portable_to_entries: Mapping[str, Mapping[str, Mapping[str, dict[str, Any]]]] | None = None

    def to_dict(self, *, include_digest: bool = True) -> dict[str, Any]:
        body: dict[str, Any] = {
            "already_converged": self.already_converged,
            "from_host": self.from_host,
            "interlocks_preserved": list(self.interlocks_preserved),
            "peer_trust_advisories": [a.to_dict() for a in self.peer_trust_advisories],
            "phases": [p.to_dict() for p in self.phases],
            "plan_schema_version": self.plan_schema_version,
            "privilege_flags": [f.to_dict() for f in self.privilege_flags],
            "role_name": self.role_name,
            "roles_data_patch": copy.deepcopy(dict(self.roles_data_patch)),
            "singleton": self.singleton,
            "split_brain_invariant": self.split_brain_invariant,
            "to_host": self.to_host,
            "transition_mode": self.transition_mode,
            "warnings": list(self.warnings),
        }
        if self.portable_to_entries is not None:
            body["portable_to_entries"] = copy.deepcopy(dict(self.portable_to_entries))
        if include_digest:
            body["plan_sha256"] = self.plan_sha256
        return body


# ---------------------------------------------------------------------------
# Strict JSON / NFC / Canonicalization Helpers
# ---------------------------------------------------------------------------


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise RoleMoveError(
                [f"duplicate JSON key {key!r} refused (fail-closed)"],
                codes=("duplicate_json_key",),
            )
        out[key] = value
    return out


def _reject_nonstandard_constant(token: str) -> Any:
    raise RoleMoveError(
        [f"non-standard JSON constant {token!r} refused (fail-closed)"],
        codes=("invalid_json",),
    )


MAX_JSON_NESTING_DEPTH = 64


def _check_json_nesting_depth(value: Any, *, max_depth: int, label: str) -> None:
    """Iteratively reject deeply nested JSON independent of CPython's C-stack recursion limit."""
    stack: list[tuple[Any, int]] = [(value, 0)]
    while stack:
        current, depth = stack.pop()
        if isinstance(current, dict):
            next_depth = depth + 1
            if next_depth > max_depth:
                raise RoleMoveError(
                    [f"{label} exceeds maximum JSON nesting depth ({max_depth})"],
                    codes=("invalid_json",),
                )
            for item in current.values():
                if isinstance(item, (dict, list)):
                    stack.append((item, next_depth))
        elif isinstance(current, list):
            next_depth = depth + 1
            if next_depth > max_depth:
                raise RoleMoveError(
                    [f"{label} exceeds maximum JSON nesting depth ({max_depth})"],
                    codes=("invalid_json",),
                )
            for item in current:
                if isinstance(item, (dict, list)):
                    stack.append((item, next_depth))


def _strict_json_loads(raw: str | bytes, *, label: str) -> Any:
    if isinstance(raw, bytes):
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise RoleMoveError(
                [f"{label} is not valid UTF-8: {exc}"], codes=("invalid_json",)
            ) from exc
    elif isinstance(raw, str):
        text = raw
    else:
        raise RoleMoveError(
            [f"{label} must be UTF-8 text or bytes"], codes=("invalid_json",)
        )
    try:
        parsed = json.loads(
            text,
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=_reject_nonstandard_constant,
        )
    except RoleMoveError:
        raise
    except (json.JSONDecodeError, ValueError, RecursionError) as exc:
        raise RoleMoveError(
            [f"{label} could not be parsed as strict JSON: {exc}"],
            codes=("invalid_json",),
        ) from exc
    _check_json_nesting_depth(parsed, max_depth=MAX_JSON_NESTING_DEPTH, label=label)
    return parsed


def _read_regular_file_bounded(path: Path, *, label: str) -> bytes:
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NONBLOCK", 0)
    )
    try:
        fd = os.open(os.fspath(path), flags)
    except OSError as exc:
        if exc.errno in (errno.ELOOP, getattr(errno, "EMLINK", errno.ELOOP)):
            raise RoleMoveError(
                [f"{label} must be a real non-symlink regular file: {path}"],
                codes=("unsafe_path",),
            ) from exc
        raise RoleMoveError(
            [f"cannot open {label} {path}: {exc}"], codes=("io_error",)
        ) from exc
    try:
        try:
            st = os.fstat(fd)
        except OSError as exc:
            raise RoleMoveError(
                [f"cannot inspect {label} {path}: {exc}"], codes=("io_error",)
            ) from exc
        if not stat.S_ISREG(st.st_mode):
            raise RoleMoveError(
                [f"{label} must be a real non-symlink regular file: {path}"],
                codes=("unsafe_path",),
            )
        if st.st_size > MAX_INPUT_BYTES:
            raise RoleMoveError(
                [f"{label} exceeds maximum size of {MAX_INPUT_BYTES} bytes: {path}"],
                codes=("file_too_large",),
            )
        chunks: list[bytes] = []
        total = 0
        try:
            while True:
                chunk = os.read(fd, 65536)
                if not chunk:
                    break
                total += len(chunk)
                if total > MAX_INPUT_BYTES:
                    raise RoleMoveError(
                        [f"{label} exceeds maximum size of {MAX_INPUT_BYTES} bytes: {path}"],
                        codes=("file_too_large",),
                    )
                chunks.append(chunk)
        except OSError as exc:
            raise RoleMoveError(
                [f"cannot read {label} {path}: {exc}"], codes=("io_error",)
            ) from exc
        return b"".join(chunks)
    finally:
        try:
            os.close(fd)
        except OSError:
            pass


def _write_output_file_atomic(out_path: Path, payload_bytes: bytes) -> None:
    """Atomically write ``payload_bytes`` to ``out_path`` via a sibling temp file.

    Refuses preexisting symlinks and non-regular files (``unsafe_path``) and never
    truncates an existing destination file before the new write and close succeed.
    """
    if not out_path.name or out_path.name in (".", ".."):
        raise RoleMoveError(
            [f"output path must name a regular file: {out_path}"],
            codes=("unsafe_path",),
        )
    try:
        st_out = os.lstat(out_path)
    except FileNotFoundError:
        st_out = None
    if st_out is not None and (
        stat.S_ISLNK(st_out.st_mode) or not stat.S_ISREG(st_out.st_mode)
    ):
        raise RoleMoveError(
            [f"output path must not be a symlink or non-regular file: {out_path}"],
            codes=("unsafe_path",),
        )

    parent_dir = out_path.parent if str(out_path.parent) else Path(".")
    dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_CLOEXEC", 0)
    parent_fd = os.open(os.fspath(parent_dir), dir_flags)
    tmp_name: str | None = None
    tmp_fd = -1
    try:
        try:
            st_leaf = os.lstat(out_path.name, dir_fd=parent_fd)
        except FileNotFoundError:
            st_leaf = None
        if st_leaf is not None and (
            stat.S_ISLNK(st_leaf.st_mode) or not stat.S_ISREG(st_leaf.st_mode)
        ):
            raise RoleMoveError(
                [f"output path must not be a symlink or non-regular file: {out_path}"],
                codes=("unsafe_path",),
            )

        create_flags = (
            os.O_WRONLY
            | os.O_CREAT
            | os.O_EXCL
            | getattr(os, "O_NOFOLLOW", 0)
            | getattr(os, "O_CLOEXEC", 0)
        )
        for _ in range(16):
            cand = f".{out_path.name}.{os.getpid()}.{secrets.token_hex(8)}.tmp"
            try:
                tmp_fd = os.open(cand, create_flags, 0o600, dir_fd=parent_fd)
                tmp_name = cand
                break
            except FileExistsError:
                continue
        if tmp_fd < 0 or tmp_name is None:
            raise OSError(f"unable to allocate unique temporary file for {out_path}")

        view = memoryview(payload_bytes)
        written = 0
        while written < len(view):
            n = os.write(tmp_fd, view[written:])
            if n <= 0:
                raise OSError("short write returning 0 bytes")
            written += n
        os.fsync(tmp_fd)
        os.close(tmp_fd)
        tmp_fd = -1
        os.rename(tmp_name, out_path.name, src_dir_fd=parent_fd, dst_dir_fd=parent_fd)
        tmp_name = None
        try:
            os.fsync(parent_fd)
        except OSError:
            pass
    except BaseException:
        if tmp_fd >= 0:
            try:
                os.close(tmp_fd)
            except OSError:
                pass
        if tmp_name is not None:
            try:
                os.unlink(tmp_name, dir_fd=parent_fd)
            except OSError:
                pass
        raise
    finally:
        os.close(parent_fd)


def _find_non_nfc(node: Any, path: str = "") -> list[str]:
    found: list[str] = []
    stack: list[tuple[Any, str]] = [(node, path)]
    while stack:
        cur, cur_path = stack.pop()
        if isinstance(cur, dict):
            items = list(cur.items())
            for k, v in reversed(items):
                child_path = f"{cur_path}/{k}"
                stack.append((v, child_path))
                if isinstance(k, str) and not unicodedata.is_normalized("NFC", k):
                    found.append(f"{child_path} (key)")
        elif isinstance(cur, list):
            for idx in range(len(cur) - 1, -1, -1):
                stack.append((cur[idx], f"{cur_path}/{idx}"))
        elif isinstance(cur, str) and not unicodedata.is_normalized("NFC", cur):
            found.append(cur_path or "<root>")
    return found


def canonical_json_bytes(doc: Mapping[str, Any]) -> bytes:
    """Serialize a mapping to RFC 8785 canonical JSON bytes after NFC verification."""
    bad = _find_non_nfc(doc)
    if bad:
        raise RoleMoveError(
            [f"document contains non-NFC Unicode string(s): {', '.join(bad)}"],
            codes=("non_nfc",),
        )
    try:
        return rfc8785.dumps(doc)
    except Exception as exc:  # noqa: BLE001 - rfc8785 raises multiple error types
        raise RoleMoveError(
            [f"document cannot be JCS-canonicalized: {type(exc).__name__}: {exc}"],
            codes=("jcs_error",),
        ) from exc


def canonical_sha256(doc: Mapping[str, Any]) -> str:
    """Compute ``sha256:<hex>`` of a document's RFC 8785 canonical bytes."""
    return "sha256:" + hashlib.sha256(canonical_json_bytes(doc)).hexdigest()


def _load_required_schemas(schema_dir: Path, *, source: str) -> Schemas:
    try:
        loaded = Schemas(schema_dir)
        loaded.validator(GOAL_FILE_SCHEMA)
        loaded.validator(GOAL_DIFF_SCHEMA)
    except SiteModelError as exc:
        raise RoleMoveError(
            [f"cannot load required tendcf schemas from {source} ({schema_dir}): {exc}"],
            codes=("config_invalid", "missing_schemas"),
        ) from exc
    return loaded


def _resolve_default_schemas(tendcf_root: Path | None = None) -> Schemas:
    if tendcf_root is not None:
        return _load_required_schemas(
            tendcf_root / "schema", source="--tendcf / tendcf_root"
        )
    env_dir = os.environ.get("TENDCF_DIR")
    if env_dir is not None and env_dir != "":
        schema_dir = Path(env_dir).expanduser().resolve(strict=False) / "schema"
        return _load_required_schemas(schema_dir, source="TENDCF_DIR")
    in_tree = in_tree_tendcf_for_file(Path(__file__))
    if in_tree is not None:
        return _load_required_schemas(
            in_tree / "schema", source="in-tree tendcf checkout"
        )
    raise RoleMoveError(
        [
            "cannot locate tendcf schema/ directory (pass schemas=Schemas(...), "
            "--tendcf, or set TENDCF_DIR)"
        ],
        codes=("config_invalid", "missing_schemas"),
    )


# ---------------------------------------------------------------------------
# Supervisor / Unit-Writer / Privilege / Goal-Diff Helpers
# ---------------------------------------------------------------------------


def _is_reserved_unit(unit_id: str) -> bool:
    return (
        unit_id.lower() == RESERVED_LAUNCHD_UNIT
        or unit_id in RESERVED_SYSTEMD_SERVICE_IDS
    )


def _systemd_writer_reserved_target(key: str) -> str | None:
    """Return the first reserved systemd unit covered by unit-writer ``key``, if any."""
    for unit in sorted(RESERVED_SYSTEMD_SERVICE_IDS):
        if "." not in unit:
            continue
        if _unit_writer_covers("systemd", key, unit):
            return unit
    return None


def _service_stem(service_id: str) -> str:
    """Extract the logical service stem from a launchd, systemd, or runit unit id."""
    if service_id.endswith((".service", ".timer", ".socket", ".path", ".target", ".mount")):
        stem = service_id.rsplit(".", 1)[0]
        if "@" in stem:
            stem = stem.split("@", 1)[0]
        return stem
    if "." in service_id:
        return service_id.rsplit(".", 1)[-1]
    return service_id


def _service_id_matches_token(service_id: str, token: str) -> bool:
    """Return True when ``service_id`` corresponds to a ``service:<name>`` token."""
    if not token.startswith("service:"):
        return False
    svc_name = token[len("service:") :]
    if not svc_name:
        return False
    if service_id == svc_name:
        return True
    if service_id.endswith("." + svc_name):
        return True
    if service_id.startswith(svc_name + ".") or service_id.startswith(svc_name + "@"):
        return True
    return False


def _unit_writer_covers(supervisor: str, key: str, service_id: str) -> bool:
    """Return True if a ``unit-writer`` key covers ``service_id`` on ``supervisor``."""
    if supervisor == "launchd":
        if key.endswith(".*"):
            return service_id.startswith(key[:-1])
        return service_id == key
    if supervisor == "runit":
        return key.endswith(".*") and service_id.startswith(key[:-1])
    if supervisor == "systemd":
        if key.endswith(".*") or key.endswith("-*"):
            return service_id.startswith(key[:-1])
        if "@" in key:
            prefix, rest = key.split("@", 1)
            if rest.startswith("."):
                return (
                    service_id.startswith(prefix + "@")
                    and service_id.endswith(rest)
                    and len(service_id) > len(prefix) + 1 + len(rest)
                )
        return service_id == key
    return False


def _unit_writer_keys_overlap(supervisor: str, a: str, b: str) -> bool:
    """True when two unit-writer keys overlap in the supervisor's unit namespace."""
    if a == b:
        return True
    a_star = a.endswith("*")
    b_star = b.endswith("*")
    if a_star and b_star:
        return a[:-1].startswith(b[:-1]) or b[:-1].startswith(a[:-1])
    if a_star:
        return b.startswith(a[:-1])
    if b_star:
        return a.startswith(b[:-1])
    if supervisor == "systemd":
        return _unit_writer_covers("systemd", a, b) or _unit_writer_covers(
            "systemd", b, a
        )
    return False


def _extract_host_trust_tier(goal_file: Any) -> str | None:
    if not isinstance(goal_file, dict):
        return None
    domains = goal_file.get("domains")
    if not isinstance(domains, dict):
        return None
    dt = domains.get("device-trust")
    if not isinstance(dt, dict):
        return None
    entries = dt.get("entries")
    if not isinstance(entries, dict):
        return None
    tp = entries.get("trust-policy")
    if not isinstance(tp, dict):
        return None
    consent = tp.get("consent")
    if not isinstance(consent, dict):
        return None
    tier = consent.get("tier")
    return tier if isinstance(tier, str) else None


def _extract_local_yes_required(goal_file: Any) -> bool:
    if not isinstance(goal_file, dict):
        return True
    domains = goal_file.get("domains")
    if not isinstance(domains, dict):
        return True
    dt = domains.get("device-trust")
    if not isinstance(dt, dict):
        return True  # fail closed
    entries = dt.get("entries")
    if not isinstance(entries, dict):
        return True
    tp = entries.get("trust-policy")
    if not isinstance(tp, dict):
        return True
    consent = tp.get("consent")
    if not isinstance(consent, dict):
        return True
    val = consent.get("local_yes_required")
    return True if not isinstance(val, bool) else val


def _extract_goal_supervisor(goal_file: Any) -> str | None:
    if not isinstance(goal_file, dict):
        return None
    domains = goal_file.get("domains")
    if not isinstance(domains, dict):
        return None
    dt = domains.get("device-trust")
    if not isinstance(dt, dict):
        return None
    entries = dt.get("entries")
    if not isinstance(entries, dict):
        return None
    sup = entries.get("supervisor")
    if not isinstance(sup, dict):
        return None
    host_entry = sup.get("host")
    if not isinstance(host_entry, dict):
        return None
    name = host_entry.get("name")
    return name if isinstance(name, str) else None


def _rel_hits_home_floor(rel: str) -> bool:
    if not rel:
        return True
    for hrel in HOME_PRIVILEGED_RELPATHS_FOLDED:
        if rel == hrel or rel.startswith(hrel + "/") or hrel.startswith(rel + "/"):
            return True
    return False


def _is_privileged_path(path: str, *, owner: str | None) -> bool:
    """Schema v11 privileged-path check (exact H5/E9/D6/Darwin-fold parity with tools/v11_contract.py)."""
    if (
        not isinstance(path, str)
        or not (1 <= len(path) <= 1024)
        or NON_ROOT_ABS_PATH_RE.match(path) is None
        or find_unsafe_path_char(path) is not None
    ):
        return True
    if (
        owner is None
        or not isinstance(owner, str)
        or not (1 <= len(owner) <= 32)
        or UNIX_NAME_RE.match(owner) is None
    ):
        return True
    owner_cf = canonical_casefold(owner)
    if owner_cf in FORBIDDEN_HOME_USER_NAMES_FOLDED or owner.startswith("_"):
        return True
    if is_darwin_unresolved_alias(path):
        return True
    norm = darwin_norm_key(path)
    if norm in HOME_ROOT_ANCESTORS_FOLDED:
        return True
    for sp in SYSTEM_VALIDATOR_STATE_PATHS_FOLDED:
        if norm == sp or norm.startswith(sp + "/") or sp.startswith(norm + "/"):
            return True
    m = HOME_USER_RE.match(norm)
    if not m:
        return True
    path_user, rel = m.group(1), m.group(2) or ""
    if (
        path_user in FORBIDDEN_HOME_USER_NAMES_FOLDED
        or path_user.startswith("_")
        or path_user != owner_cf
    ):
        return True
    return _rel_hits_home_floor(rel)


def _classify_entry_privilege(
    *,
    host_name: str,
    domain: str,
    kind: str,
    entry_id: str,
    old_entry: dict[str, Any] | None,
    new_entry: dict[str, Any] | None,
    goal_file_for_refs: dict[str, Any],
    baseline_goal_file: dict[str, Any] | None = None,
) -> PrivilegeFlag | None:
    """Derive whether a touched entry requires privileged / per-change consent."""
    if domain == "device-trust":
        return PrivilegeFlag(
            host=host_name,
            domain=domain,
            kind=kind,
            entry_id=entry_id,
            reason="device-trust mutation is always privileged",
            requires_per_change_consent=True,
        )

    if kind == "service":
        for candidate_entry in (new_entry, old_entry):
            if not isinstance(candidate_entry, dict):
                continue
            if candidate_entry.get("run_as") == "root":
                return PrivilegeFlag(
                    host=host_name,
                    domain=domain,
                    kind=kind,
                    entry_id=entry_id,
                    reason="service runs as root",
                    requires_per_change_consent=True,
                )
            unit = candidate_entry.get("unit")
            if isinstance(unit, dict):
                launchd = unit.get("launchd")
                if isinstance(launchd, dict) and launchd.get("domain") == "system":
                    return PrivilegeFlag(
                        host=host_name,
                        domain=domain,
                        kind=kind,
                        entry_id=entry_id,
                        reason="system-domain launchd LaunchDaemon requires root privilege",
                        requires_per_change_consent=True,
                    )

    if kind == "interlock":
        if old_entry is not None and new_entry is None:
            return PrivilegeFlag(
                host=host_name,
                domain=domain,
                kind=kind,
                entry_id=entry_id,
                reason="interlock guard removed from retiring host after bundle emptied",
                requires_per_change_consent=True,
            )
        if old_entry is not None and new_entry is not None and old_entry != new_entry:
            return PrivilegeFlag(
                host=host_name,
                domain=domain,
                kind=kind,
                entry_id=entry_id,
                reason="interlock guard modified",
                requires_per_change_consent=True,
            )

    if kind == "link-writer":
        return PrivilegeFlag(
            host=host_name,
            domain=domain,
            kind=kind,
            entry_id=entry_id,
            reason="ownerless link-writer claim fails closed to privileged (H5)",
            requires_per_change_consent=True,
        )

    if kind in ("file", "symlink"):
        if (
            (isinstance(old_entry, dict) and old_entry.get("conflict_policy") == "overwrite")
            or (isinstance(new_entry, dict) and new_entry.get("conflict_policy") == "overwrite")
        ):
            return PrivilegeFlag(
                host=host_name,
                domain=domain,
                kind=kind,
                entry_id=entry_id,
                reason=f"{kind} sets conflict_policy='overwrite' (elevated to privileged, M7)",
                requires_per_change_consent=True,
            )
        old_owner = old_entry.get("owner") if isinstance(old_entry, dict) else None
        new_owner = new_entry.get("owner") if isinstance(new_entry, dict) else None
        if old_owner is None and new_owner is None:
            return PrivilegeFlag(
                host=host_name,
                domain=domain,
                kind=kind,
                entry_id=entry_id,
                reason="ownerless file/symlink entry fails closed to privileged (H5)",
                requires_per_change_consent=True,
            )
        for owner in (old_owner, new_owner):
            if owner is None:
                continue
            if _is_privileged_path(entry_id, owner=owner):
                return PrivilegeFlag(
                    host=host_name,
                    domain=domain,
                    kind=kind,
                    entry_id=entry_id,
                    reason=(
                        f"{kind} path {entry_id!r} (owner {owner!r}) hits "
                        "validator-held privileged path floor (H5/E9/D6)"
                    ),
                    requires_per_change_consent=True,
                )

    if kind == "artifact-tree":
        ref_docs = (
            (baseline_goal_file, goal_file_for_refs)
            if baseline_goal_file is not None
            else (goal_file_for_refs,)
        )
        for ref_doc in ref_docs:
            dom_obj = (ref_doc.get("domains") or {}).get(domain) or {}
            symlinks = (dom_obj.get("entries") or {}).get("symlink") or {}
            if not isinstance(symlinks, dict):
                continue
            for spath, sdoc in sorted(symlinks.items()):
                if not isinstance(sdoc, dict) or sdoc.get("state") != "present":
                    continue
                target = sdoc.get("target")
                if isinstance(target, dict) and target.get("tree") == entry_id:
                    if _is_privileged_path(spath, owner=sdoc.get("owner")):
                        return PrivilegeFlag(
                            host=host_name,
                            domain=domain,
                            kind=kind,
                            entry_id=entry_id,
                            reason=(
                                f"artifact-tree referenced by privileged symlink "
                                f"{spath!r} (G-1/M5/E9)"
                            ),
                            requires_per_change_consent=True,
                        )
    return None


def compute_goal_diff(
    baseline: dict[str, Any], proposed: dict[str, Any]
) -> dict[str, Any] | None:
    """Compute a Schema v11 ``goal-diff`` object from ``baseline`` to ``proposed``.

    Returns ``None`` when baseline and proposed canonical bytes are identical
    (``goal-diff.schema.json``: an empty diff is not a document).
    """
    base_sha = canonical_sha256(baseline)
    prop_sha = canonical_sha256(proposed)
    if base_sha == prop_sha:
        return None

    base_domains = baseline.get("domains") or {}
    prop_domains = proposed.get("domains") or {}
    all_domain_names = sorted(set(base_domains) | set(prop_domains))

    coverage_changes: dict[str, dict[str, str]] = {}
    hunks: dict[str, dict[str, dict[str, dict[str, Any]]]] = {}

    for dom in all_domain_names:
        b_dom = base_domains.get(dom)
        p_dom = prop_domains.get(dom)
        b_cov = b_dom["coverage"] if isinstance(b_dom, dict) else "undeclared"
        p_cov = p_dom["coverage"] if isinstance(p_dom, dict) else "undeclared"
        if b_cov != p_cov:
            coverage_changes[dom] = {"old": b_cov, "new": p_cov}

        b_entries = b_dom.get("entries", {}) if isinstance(b_dom, dict) else {}
        p_entries = p_dom.get("entries", {}) if isinstance(p_dom, dict) else {}
        all_kinds = sorted(set(b_entries) | set(p_entries))
        dom_hunks: dict[str, dict[str, dict[str, Any]]] = {}
        for kind in all_kinds:
            b_map = b_entries.get(kind, {})
            p_map = p_entries.get(kind, {})
            all_ids = sorted(set(b_map) | set(p_map))
            kind_hunks: dict[str, dict[str, Any]] = {}
            for eid in all_ids:
                in_b = eid in b_map
                in_p = eid in p_map
                if in_b and in_p:
                    if b_map[eid] != p_map[eid]:
                        kind_hunks[eid] = {
                            "old": copy.deepcopy(b_map[eid]),
                            "new": copy.deepcopy(p_map[eid]),
                        }
                elif in_b:
                    kind_hunks[eid] = {"old": copy.deepcopy(b_map[eid])}
                else:
                    kind_hunks[eid] = {"new": copy.deepcopy(p_map[eid])}
            if kind_hunks:
                dom_hunks[kind] = kind_hunks
        if dom_hunks:
            hunks[dom] = dom_hunks

    diff_doc: dict[str, Any] = {
        "schema_version": GOAL_FILE_SCHEMA_VERSION,
        "host": baseline["host"],
        "baseline_sha256": base_sha,
        "proposed_sha256": prop_sha,
    }
    if coverage_changes:
        diff_doc["coverage_changes"] = coverage_changes
    if hunks:
        diff_doc["hunks"] = hunks
    return diff_doc


# ---------------------------------------------------------------------------
# Fleet & Goal-File Structural Validation
# ---------------------------------------------------------------------------


def _validate_goal_file_structure(
    goal_file: Any,
    *,
    expected_host_key: str,
    expected_supervisor: str,
    label: str,
    schemas: Schemas | None,
) -> tuple[list[str], list[str]]:
    """Validate one goal file fail-closed (built-in checks + mandatory JSON Schema)."""
    if schemas is None:
        raise RoleMoveError(
            [
                f"{label}: goal-file validation requires trusted tendcf Schemas "
                "(pass schemas=Schemas(...), --tendcf, or set TENDCF_DIR)"
            ],
            codes=("config_invalid", "missing_schemas"),
        )
    findings: list[str] = []
    codes: list[str] = []
    if not isinstance(goal_file, dict):
        return [f"{label}: goal file must be a JSON object"], ["invalid_goal_file"]

    bad_nfc = _find_non_nfc(goal_file)
    if bad_nfc:
        findings.append(f"{label}: non-NFC Unicode string(s): {', '.join(bad_nfc)}")
        codes.append("non_nfc")

    sv = goal_file.get("schema_version")
    if isinstance(sv, bool) or sv != GOAL_FILE_SCHEMA_VERSION:
        findings.append(
            f"{label}: schema_version {sv!r} != {GOAL_FILE_SCHEMA_VERSION}"
        )
        codes.append("invalid_goal_file")

    if goal_file.get("host") != expected_host_key:
        findings.append(
            f"{label}: goal file host key {goal_file.get('host')!r} != expected {expected_host_key!r}"
        )
        codes.append("invalid_goal_file")

    domains = goal_file.get("domains")
    if not isinstance(domains, dict) or "device-trust" not in domains:
        findings.append(f"{label}: goal file missing required 'device-trust' domain")
        codes.append("invalid_goal_file")
        return findings, codes

    dt = domains["device-trust"]
    if not isinstance(dt, dict) or dt.get("coverage") != "comprehensive":
        findings.append(f"{label}: device-trust domain must have coverage='comprehensive'")
        codes.append("invalid_goal_file")

    goal_sup = _extract_goal_supervisor(goal_file)
    if goal_sup != expected_supervisor:
        findings.append(
            f"{label}: device-trust supervisor {goal_sup!r} != host supervisor {expected_supervisor!r}"
        )
        codes.append("invalid_goal_file")

    for dom_name, dom_obj in sorted(domains.items()):
        if not isinstance(dom_name, str) or not IDENTIFIER_RE.match(dom_name):
            findings.append(f"{label}: invalid domain name {dom_name!r}")
            codes.append("invalid_goal_file")
            continue
        if not isinstance(dom_obj, dict):
            findings.append(f"{label}: domain {dom_name!r} must be an object")
            codes.append("invalid_goal_file")
            continue
        cov = dom_obj.get("coverage")
        if not isinstance(cov, str) or cov not in VALID_GOAL_COVERAGES:
            findings.append(f"{label}: domain {dom_name!r} has invalid coverage {cov!r}")
            codes.append("invalid_goal_file")
        entries = dom_obj.get("entries")
        if cov == "deliberately-unmanaged" and entries is not None:
            findings.append(
                f"{label}: deliberately-unmanaged domain {dom_name!r} must not carry entries"
            )
            codes.append("invalid_goal_file")
        if dom_name == "device-trust":
            continue
        if entries is not None:
            if not isinstance(entries, dict) or not entries:
                findings.append(
                    f"{label}: domain {dom_name!r} entries must be a non-empty object"
                )
                codes.append("invalid_goal_file")
                continue
            for kind, kmap in sorted(entries.items()):
                if not isinstance(kind, str) or kind not in ALL_STATE_KINDS:
                    findings.append(
                        f"{label}: domain {dom_name!r} has unknown entry kind {kind!r}"
                    )
                    codes.append("invalid_goal_file")
                    continue
                if expected_supervisor == "nixos" and kind in NIXOS_FORBIDDEN_KINDS:
                    findings.append(
                        f"{label}: nixos host forbids {kind!r} entries ({NIXOS_REFUSAL})"
                    )
                    codes.append("nixos_passthrough_refused")
                if expected_supervisor != "launchd" and kind in DARWIN_ONLY_KINDS:
                    findings.append(
                        f"{label}: kind {kind!r} is launchd-only in Schema v11, forbidden on {expected_supervisor!r}"
                    )
                    codes.append("incompatible_supervisor")
                if expected_supervisor != "systemd" and kind in SYSTEMD_ONLY_KINDS:
                    findings.append(
                        f"{label}: kind {kind!r} is systemd-only, forbidden on {expected_supervisor!r}"
                    )
                    codes.append("incompatible_supervisor")
                if not isinstance(kmap, dict) or not kmap:
                    findings.append(
                        f"{label}: domain {dom_name!r} kind {kind!r} must be a non-empty object"
                    )
                    codes.append("invalid_goal_file")
                    continue
                if kind in ("file", "symlink"):
                    for eid in sorted(kmap):
                        if (
                            not isinstance(eid, str)
                            or not (1 <= len(eid) <= 1024)
                            or NON_ROOT_ABS_PATH_RE.match(eid) is None
                            or find_unsafe_path_char(eid) is not None
                            or is_darwin_unresolved_alias(eid)
                        ):
                            findings.append(
                                f"{label}: {kind} entry id {eid!r} is not a valid canonical non-root path"
                            )
                            codes.append("invalid_goal_file")
                if kind == "service":
                    for sid, sdoc in sorted(kmap.items()):
                        if not isinstance(sdoc, dict):
                            findings.append(f"{label}: service {sid!r} must be an object")
                            codes.append("invalid_goal_file")
                            continue
                        if sdoc.get("state") == "present":
                            unit = sdoc.get("unit")
                            if not isinstance(unit, dict) or expected_supervisor not in unit:
                                findings.append(
                                    f"{label}: present service {sid!r} unit flavour does not match supervisor {expected_supervisor!r}"
                                )
                                codes.append("incompatible_supervisor")
                        elif sdoc.get("state") == "absent":
                            if set(sdoc.keys()) != {"state"}:
                                findings.append(
                                    f"{label}: absent tombstone for service {sid!r} must carry only 'state'"
                                )
                                codes.append("invalid_goal_file")
                        else:
                            findings.append(
                                f"{label}: service {sid!r} has invalid state {sdoc.get('state')!r}"
                            )
                            codes.append("invalid_goal_file")

    if not findings:
        try:
            schema_errs = schemas.errors(GOAL_FILE_SCHEMA, goal_file)
        except SiteModelError as exc:
            raise RoleMoveError(
                [f"{label}: cannot validate goal file against {GOAL_FILE_SCHEMA}: {exc}"],
                codes=("config_invalid", "missing_schemas"),
            ) from exc
        if schema_errs:
            for se in schema_errs:
                findings.append(f"{label}: goal-file schema violation: {se}")
            codes.append("invalid_goal_file")

    if not findings:
        ce_findings, ce_codes = _validate_goal_file_cross_entries(
            goal_file,
            expected_supervisor=expected_supervisor,
            label=label,
        )
        findings.extend(ce_findings)
        codes.extend(ce_codes)

    return findings, codes


def _validate_goal_file_cross_entries(
    goal_file: dict[str, Any],
    *,
    expected_supervisor: str,
    label: str,
) -> tuple[list[str], list[str]]:
    """Enforce cross-entry goal-file invariants (parity with ``tools/schema_lint.py``)."""
    findings: list[str] = []
    codes: list[str] = []
    domains = goal_file.get("domains") or {}

    keys: list[tuple[str, str, str | None]] = []
    seen_keys: set[str] = set()
    seen_packages: dict[str, str] = {}
    service_ids_by_domain: dict[str, list[str]] = {}
    tombstones_by_domain: dict[str, list[str]] = {}
    bundles_in_use: set[str] = set()
    seen_defines_classes: dict[str, str] = {}
    managed_paths: list[tuple[str, str, str, str]] = []  # (norm_key, raw_path, dom, kind)
    link_writers: list[tuple[str, str]] = []  # (raw_key, dom)

    for dom_name, dom_obj in sorted(domains.items()):
        if dom_name == "device-trust" or not isinstance(dom_obj, dict):
            continue
        entries = dom_obj.get("entries") or {}
        if not isinstance(entries, dict):
            continue
        cov = dom_obj.get("coverage")

        svc_map = entries.get("service") or {}
        il_map = entries.get("interlock") or {}
        for sid, sdoc in sorted(svc_map.items()):
            if not isinstance(sdoc, dict):
                continue
            if _is_reserved_unit(sid):
                findings.append(
                    f"{label}: domains/{dom_name}/entries/service/{sid} targets reserved "
                    "tendcf-install unit"
                )
                codes.append("reserved_unit")
            if sdoc.get("state") == "present":
                service_ids_by_domain.setdefault(dom_name, []).append(sid)
                bundle = sdoc.get("bundle")
                if isinstance(bundle, str) and bundle:
                    bundles_in_use.add(bundle)
                unit = sdoc.get("unit")
                launchd_unit = unit.get("launchd") if isinstance(unit, dict) else None
                ld_domain = launchd_unit.get("domain") if isinstance(launchd_unit, dict) else None
                if ld_domain in ("user-gui", "user-background") and sdoc.get("run_as") == "root":
                    findings.append(
                        f"{label}: domains/{dom_name}/entries/service/{sid} sets "
                        f"unit.launchd.domain {ld_domain!r} with run_as 'root'"
                    )
                    codes.append("invalid_goal_file")
            elif sdoc.get("state") == "absent":
                tombstones_by_domain.setdefault(dom_name, []).append(sid)

        id_clash = sorted(set(svc_map) & set(il_map))
        if id_clash:
            findings.append(
                f"{label}: domain {dom_name!r} service/interlock id collision: {id_clash}"
            )
            codes.append("entry_collision")

        for iid, idoc in sorted(il_map.items()):
            if not isinstance(idoc, dict):
                continue
            dc = idoc.get("defines_class")
            if isinstance(dc, str):
                if dc in seen_defines_classes:
                    findings.append(
                        f"{label}: interlock defines_class {dc!r} collides between "
                        f"{seen_defines_classes[dc]!r} and {iid!r}"
                    )
                    codes.append("entry_collision")
                else:
                    seen_defines_classes[dc] = iid

        for wkey, wdoc in sorted((entries.get("unit-writer") or {}).items()):
            if wkey in seen_keys:
                findings.append(f"{label}: unit-writer key {wkey!r} declared twice")
                codes.append("entry_collision")
            seen_keys.add(wkey)
            writer = wdoc.get("writer") if isinstance(wdoc, dict) else None
            keys.append((dom_name, wkey, writer if isinstance(writer, str) else None))

        for pkg in sorted((entries.get("unit-package") or {}).keys()):
            if pkg in seen_packages:
                findings.append(
                    f"{label}: unit-package {pkg!r} declared in both "
                    f"{seen_packages[pkg]!r} and {dom_name!r}"
                )
                codes.append("entry_collision")
            else:
                seen_packages[pkg] = dom_name

        # Schema v11 user-scope cross-entry invariants.
        trees_in_dom = set((entries.get("artifact-tree") or {}).keys())
        referenced_trees: set[str] = set()
        for fpath in sorted((entries.get("file") or {}).keys()):
            managed_paths.append((darwin_norm_key(fpath), fpath, dom_name, "file"))
        for spath, sdoc in sorted((entries.get("symlink") or {}).items()):
            managed_paths.append((darwin_norm_key(spath), spath, dom_name, "symlink"))
            if isinstance(sdoc, dict) and sdoc.get("state") == "present":
                target = sdoc.get("target")
                if isinstance(target, dict):
                    if "tree" in target:
                        tid = target["tree"]
                        if tid not in trees_in_dom:
                            findings.append(
                                f"{label}: symlink {spath!r} in domain {dom_name!r} "
                                f"references undeclared artifact-tree {tid!r}"
                            )
                            codes.append("invalid_goal_file")
                        else:
                            referenced_trees.add(tid)
                    elif "dev_path" in target and cov == "comprehensive":
                        findings.append(
                            f"{label}: symlink {spath!r} uses dev_path in comprehensive "
                            f"domain {dom_name!r}"
                        )
                        codes.append("invalid_goal_file")
        for tid in sorted(trees_in_dom - referenced_trees):
            findings.append(
                f"{label}: artifact-tree {tid!r} in domain {dom_name!r} is not referenced "
                "by any present same-domain symlink"
            )
            codes.append("invalid_goal_file")
        for lw_key in sorted((entries.get("link-writer") or {}).keys()):
            link_writers.append((lw_key, dom_name))

    # Every interlock's bundle must be used by >= 1 present service.
    for dom_name, dom_obj in sorted(domains.items()):
        if dom_name == "device-trust" or not isinstance(dom_obj, dict):
            continue
        entries = dom_obj.get("entries") or {}
        for iid, idoc in sorted((entries.get("interlock") or {}).items()):
            bundle = idoc.get("bundle") if isinstance(idoc, dict) else None
            if bundle not in bundles_in_use:
                findings.append(
                    f"{label}: domains/{dom_name}/entries/interlock/{iid} bundle "
                    f"{bundle!r} is used by no present service"
                )
                codes.append("invalid_goal_file")

    # No two distinct unit-writer keys overlap across the unit namespace.
    all_keys = [k for _, k, _ in keys]
    for idx, first in enumerate(all_keys):
        for second in all_keys[idx + 1 :]:
            if first != second and _unit_writer_keys_overlap(expected_supervisor, first, second):
                findings.append(
                    f"{label}: unit-writer keys {first!r} and {second!r} overlap"
                )
                codes.append("entry_collision")

    # Comprehensive-domain present services must fall under a cfengine unit-writer.
    for dom_name, dom_obj in sorted(domains.items()):
        if dom_name == "device-trust" or not isinstance(dom_obj, dict):
            continue
        if dom_obj.get("coverage") != "comprehensive":
            continue
        dom_keys = [(k, w) for d, k, w in keys if d == dom_name]
        for sid in service_ids_by_domain.get(dom_name, []):
            matched = [
                (k, w) for k, w in dom_keys if _unit_writer_covers(expected_supervisor, k, sid)
            ]
            if not any(w == "cfengine" for _, w in matched):
                findings.append(
                    f"{label}: domains/{dom_name}/entries/service/{sid} is not covered by "
                    "any 'cfengine' unit-writer key"
                )
                codes.append("missing_unit_writer")

    # Every tombstone in the projecting domain ('supervision') must fall under a
    # cfengine unit-writer key regardless of coverage (schema_lint.py §2.2(4)).
    supervision_keys = [(k, w) for d, k, w in keys if d == SUPERVISION_DOMAIN]
    for sid in tombstones_by_domain.get(SUPERVISION_DOMAIN, []):
        matched = [
            (k, w)
            for k, w in supervision_keys
            if _unit_writer_covers(expected_supervisor, k, sid)
        ]
        if not any(w == "cfengine" for _, w in matched):
            findings.append(
                f"{label}: domains/{SUPERVISION_DOMAIN}/entries/service/{sid} is a "
                "tombstone under no 'cfengine' unit-writer key"
            )
            codes.append("missing_unit_writer")

    # No unit identity may be present in one domain and a tombstone in another.
    all_present_sids = sorted({sid for sids in service_ids_by_domain.values() for sid in sids})
    for sid in all_present_sids:
        present_in = [d for d, sids in service_ids_by_domain.items() if sid in sids]
        absent_in = [d for d, sids in tombstones_by_domain.items() if sid in sids]
        if present_in and absent_in:
            findings.append(
                f"{label}: service {sid!r} is present in domain {present_in[0]!r} "
                f"and a tombstone in domain {absent_in[0]!r}"
            )
            codes.append("invalid_goal_file")

    # Device's own host key must never appear as an advisor-key entry.
    own_key = goal_file.get("host")
    advisor_map = ((domains.get("device-trust") or {}).get("entries") or {}).get("advisor-key")
    if isinstance(own_key, str) and isinstance(advisor_map, dict) and own_key in advisor_map:
        findings.append(
            f"{label}: host's own key {own_key!r} is an advisor-key entry"
        )
        codes.append("invalid_goal_file")

    # Reserved tendcf-install unit-writer rules.
    for _dom_name, wkey, writer in keys:
        if expected_supervisor == "systemd":
            reserved_target = _systemd_writer_reserved_target(wkey)
            if reserved_target is not None and not (
                wkey == RESERVED_SYSTEMD_UNIT and writer == "tendcf-install"
            ):
                findings.append(
                    f"{label}: unit-writer {wkey!r} (writer {writer!r}) covers reserved "
                    f"systemd unit {reserved_target!r}"
                )
                codes.append("reserved_unit")
            elif _unit_writer_covers("launchd", wkey.lower(), RESERVED_LAUNCHD_UNIT):
                findings.append(
                    f"{label}: unit-writer {wkey!r} covers reserved launchd unit "
                    f"{RESERVED_LAUNCHD_UNIT!r}"
                )
                codes.append("reserved_unit")
            elif writer == "tendcf-install" and wkey != RESERVED_SYSTEMD_UNIT:
                findings.append(
                    f"{label}: unit-writer {wkey!r} uses writer 'tendcf-install' for a "
                    f"unit other than {RESERVED_SYSTEMD_UNIT!r}"
                )
                codes.append("reserved_unit")
        elif expected_supervisor == "launchd":
            if _unit_writer_covers("launchd", wkey.lower(), RESERVED_LAUNCHD_UNIT) and not (
                wkey == RESERVED_LAUNCHD_UNIT and writer == "tendcf-install"
            ):
                findings.append(
                    f"{label}: unit-writer {wkey!r} (writer {writer!r}) covers reserved "
                    f"launchd unit {RESERVED_LAUNCHD_UNIT!r}"
                )
                codes.append("reserved_unit")
            elif _systemd_writer_reserved_target(wkey) is not None:
                findings.append(
                    f"{label}: unit-writer {wkey!r} covers reserved systemd unit"
                )
                codes.append("reserved_unit")
            elif writer == "tendcf-install" and wkey != RESERVED_LAUNCHD_UNIT:
                findings.append(
                    f"{label}: unit-writer {wkey!r} uses writer 'tendcf-install' for a "
                    f"unit other than {RESERVED_LAUNCHD_UNIT!r}"
                )
                codes.append("reserved_unit")
        else:
            if (
                _unit_writer_covers("launchd", wkey.lower(), RESERVED_LAUNCHD_UNIT)
                or _systemd_writer_reserved_target(wkey) is not None
            ):
                findings.append(
                    f"{label}: unit-writer {wkey!r} covers a reserved tendcf-install unit"
                )
                codes.append("reserved_unit")

    # Darwin-key global disjointness for user-scope managed paths and link-writers.
    by_norm: dict[str, list[tuple[str, str, str]]] = {}
    for nkey, raw_p, dom, kind in managed_paths:
        by_norm.setdefault(nkey, []).append((raw_p, dom, kind))
    for nkey, occs in sorted(by_norm.items()):
        if len(occs) > 1:
            findings.append(
                f"{label}: conflicting user-scope destination {nkey!r} across {occs}"
            )
            codes.append("entry_collision")
    for nkey, occs in sorted(by_norm.items()):
        for anc in proper_ancestors(nkey):
            if anc in by_norm:
                findings.append(
                    f"{label}: nested user-scope destination overlap between "
                    f"{by_norm[anc][0][0]!r} and {occs[0][0]!r}"
                )
                codes.append("entry_collision")
    for idx, (k1, d1) in enumerate(link_writers):
        for k2, d2 in link_writers[idx + 1 :]:
            if link_writers_conflict(k1, k2):
                findings.append(
                    f"{label}: overlapping link-writer claims {k1!r} ({d1}) and {k2!r} ({d2})"
                )
                codes.append("entry_collision")
    for lw_key, lw_dom in link_writers:
        for _, raw_p, m_dom, m_kind in managed_paths:
            if link_writer_conflicts_with_managed_path(lw_key, raw_p):
                findings.append(
                    f"{label}: link-writer {lw_key!r} ({lw_dom}) overlaps "
                    f"{m_kind} {raw_p!r} ({m_dom})"
                )
                codes.append("entry_collision")

    return findings, codes


def _validate_fleet(fleet: FleetSnapshot, *, schemas: Schemas) -> None:
    """Validate every host and role in a FleetSnapshot fail-closed."""
    findings: list[str] = []
    codes: list[str] = []

    if not isinstance(fleet, FleetSnapshot):
        raise RoleMoveError(["fleet must be a FleetSnapshot"], codes=("invalid_fleet",))
    if not fleet.hosts:
        raise RoleMoveError(["fleet declares no hosts"], codes=("invalid_fleet",))
    if not fleet.roles:
        raise RoleMoveError(["fleet declares no roles"], codes=("invalid_fleet",))

    seen_keys: dict[str, str] = {}
    for hname, host in sorted(fleet.hosts.items()):
        if not isinstance(hname, str) or not HOST_NAME_RE.match(hname) or len(hname) > MAX_HOST_NAME_LENGTH:
            findings.append(f"invalid host name {hname!r}")
            codes.append("invalid_fleet")
            continue
        if host.name != hname:
            findings.append(f"host map key {hname!r} != FleetHost.name {host.name!r}")
            codes.append("invalid_fleet")
        if not isinstance(host.key, str) or not HOST_KEY.match(host.key):
            findings.append(f"host {hname!r}: invalid host key {host.key!r}")
            codes.append("invalid_fleet")
        elif host.key in seen_keys:
            findings.append(
                f"duplicate host key {host.key!r} shared by {seen_keys[host.key]!r} and {hname!r}"
            )
            codes.append("invalid_fleet")
        else:
            seen_keys[host.key] = hname

        if not isinstance(host.supervisor, str) or host.supervisor not in SUPERVISORS:
            findings.append(
                f"host {hname!r}: unknown supervisor {host.supervisor!r} (known: {list(SUPERVISORS)})"
            )
            codes.append("invalid_fleet")
        else:
            allowed_sups = (
                FLEET_PLATFORM_SUPERVISORS.get(host.platform)
                if isinstance(host.platform, str)
                else None
            )
            if allowed_sups is None:
                findings.append(
                    f"host {hname!r}: unknown platform {host.platform!r} "
                    f"(known: {sorted(FLEET_PLATFORM_SUPERVISORS)})"
                )
                codes.append("invalid_fleet")
            elif host.supervisor not in allowed_sups:
                findings.append(
                    f"host {hname!r}: platform {host.platform!r} cannot use supervisor "
                    f"{host.supervisor!r} (allowed: {list(allowed_sups)})"
                )
                codes.append("invalid_fleet")

        gf_findings, gf_codes = _validate_goal_file_structure(
            host.goal_file,
            expected_host_key=host.key,
            expected_supervisor=host.supervisor,
            label=f"host {hname!r} baseline",
            schemas=schemas,
        )
        findings.extend(gf_findings)
        codes.extend(gf_codes)

        if not gf_findings:
            goal_tier = _extract_host_trust_tier(host.goal_file)
            if goal_tier is None or goal_tier not in TRUST_TIER_RANK:
                findings.append(
                    f"host {hname!r}: baseline device-trust missing valid trust-policy.consent.tier"
                )
                codes.append("invalid_fleet")
            elif host.trust_tier is not None and host.trust_tier != goal_tier:
                findings.append(
                    f"host {hname!r}: declared trust_tier {host.trust_tier!r} disagrees with "
                    f"baseline device-trust tier {goal_tier!r}"
                )
                codes.append("invalid_fleet")

        for tok in (*host.provides, *host.requires):
            if not isinstance(tok, str) or not TOKEN.match(tok):
                findings.append(f"host {hname!r}: invalid token {tok!r}")
                codes.append("invalid_fleet")

        host_domains = host.goal_file.get("domains") if isinstance(host.goal_file, dict) else None
        for rk, rrefs in sorted(host.role_entries.items()):
            if rk not in fleet.roles:
                findings.append(
                    f"host {hname!r}: role_entries references unknown role {rk!r}"
                )
                codes.append("invalid_fleet")
            if isinstance(host_domains, dict) and not gf_findings:
                for ref in rrefs:
                    dom_obj = host_domains.get(ref.domain)
                    ent = (
                        (dom_obj.get("entries") or {}).get(ref.kind, {}).get(ref.entry_id)
                        if isinstance(dom_obj, dict)
                        else None
                    )
                    if not isinstance(ent, dict):
                        findings.append(
                            f"host {hname!r}: role_entries[{rk!r}] ref "
                            f"{ref.domain}/{ref.kind}/{ref.entry_id!r} not found in baseline goal file"
                        )
                        codes.append("invalid_fleet")
        if isinstance(host_domains, dict) and not gf_findings:
            for ref in host.direct_entries:
                dom_obj = host_domains.get(ref.domain)
                ent = (
                    (dom_obj.get("entries") or {}).get(ref.kind, {}).get(ref.entry_id)
                    if isinstance(dom_obj, dict)
                    else None
                )
                if not isinstance(ent, dict):
                    findings.append(
                        f"host {hname!r}: direct_entries ref "
                        f"{ref.domain}/{ref.kind}/{ref.entry_id!r} not found in baseline goal file"
                    )
                    codes.append("invalid_fleet")

    for rname, role in sorted(fleet.roles.items()):
        if not isinstance(rname, str) or not IDENTIFIER_RE.match(rname) or len(rname) > MAX_IDENTIFIER_LENGTH:
            findings.append(f"invalid role name {rname!r}")
            codes.append("invalid_fleet")
            continue
        if role.name != rname:
            findings.append(f"role map key {rname!r} != FleetRole.name {role.name!r}")
            codes.append("invalid_fleet")
        if role.main not in fleet.hosts:
            findings.append(
                f"role {rname!r}: main host {role.main!r} is not declared in fleet.hosts"
            )
            codes.append("invalid_fleet")
        for candidate in (*role.backups, *role.peers, *role.peer_clients):
            if candidate not in fleet.hosts:
                findings.append(
                    f"role {rname!r}: referenced host {candidate!r} is not declared in fleet.hosts"
                )
                codes.append("invalid_fleet")
        if role.trust_tier_required is not None and (
            not isinstance(role.trust_tier_required, str)
            or role.trust_tier_required not in TRUST_TIER_RANK
        ):
            findings.append(
                f"role {rname!r}: invalid trust_tier_required {role.trust_tier_required!r}"
            )
            codes.append("invalid_fleet")
        if role.singleton is not None and not isinstance(role.singleton, bool):
            findings.append(
                f"role {rname!r}: invalid singleton {role.singleton!r} (expected boolean)"
            )
            codes.append("invalid_fleet")
        for tok in (*role.provides, *role.requires):
            if not isinstance(tok, str) or not TOKEN.match(tok):
                findings.append(f"role {rname!r}: invalid token {tok!r}")
                codes.append("invalid_fleet")
        for sid, toks in sorted(role.service_provides.items()):
            if not isinstance(sid, str) or not sid:
                findings.append(f"role {rname!r}: invalid service_provides key {sid!r}")
                codes.append("invalid_fleet")
                continue
            for tok in toks:
                if not isinstance(tok, str) or not TOKEN.match(tok):
                    findings.append(
                        f"role {rname!r}: invalid service_provides token {tok!r} for {sid!r}"
                    )
                    codes.append("invalid_fleet")
        for dom_name, cov in role.expected_coverage.items():
            if not isinstance(cov, str) or cov not in VALID_GOAL_COVERAGES:
                findings.append(
                    f"role {rname!r}: invalid expected_coverage {cov!r} for domain {dom_name!r}"
                )
                codes.append("invalid_fleet")

    if findings:
        raise RoleMoveError(findings, codes=codes)


# ---------------------------------------------------------------------------
# JSON / SiteModel Loaders
# ---------------------------------------------------------------------------


def _parse_entry_refs(raw: Any, *, label: str) -> tuple[RoleEntryRef, ...]:
    if not isinstance(raw, list):
        raise RoleMoveError([f"{label} must be a list of entry refs"], codes=("invalid_fleet",))
    refs: list[RoleEntryRef] = []
    for idx, item in enumerate(raw):
        if not isinstance(item, dict):
            raise RoleMoveError(
                [f"{label}[{idx}] must be an object with domain, kind, entry_id"],
                codes=("invalid_fleet",),
            )
        extra = set(item.keys()) - {"domain", "kind", "entry_id"}
        if extra:
            raise RoleMoveError(
                [f"{label}[{idx}] has unexpected field(s): {sorted(extra)}"],
                codes=("invalid_fleet",),
            )
        dom = item.get("domain")
        kind = item.get("kind")
        eid = item.get("entry_id")
        if not (isinstance(dom, str) and isinstance(kind, str) and isinstance(eid, str)):
            raise RoleMoveError(
                [f"{label}[{idx}] requires string domain, kind, and entry_id"],
                codes=("invalid_fleet",),
            )
        if kind not in ALL_STATE_KINDS:
            raise RoleMoveError(
                [f"{label}[{idx}] has unknown kind {kind!r}"], codes=("invalid_fleet",)
            )
        refs.append(RoleEntryRef(domain=dom, kind=kind, entry_id=eid))
    return tuple(refs)


def _as_str_tuple(raw: Any, *, label: str) -> tuple[str, ...]:
    if raw is None:
        return ()
    if not isinstance(raw, list) or not all(isinstance(x, str) and x for x in raw):
        raise RoleMoveError([f"{label} must be a list of non-empty strings"], codes=("invalid_fleet",))
    if len(set(raw)) != len(raw):
        raise RoleMoveError([f"{label} contains duplicate entries"], codes=("invalid_fleet",))
    return tuple(raw)


def _validate_entries_tree(raw: Any, *, label: str) -> dict[str, dict[str, dict[str, dict[str, Any]]]]:
    if raw is None:
        return {}
    if not isinstance(raw, dict):
        raise RoleMoveError([f"{label} must be a mapping domain -> kind -> id -> entry"], codes=("invalid_fleet",))
    out: dict[str, dict[str, dict[str, dict[str, Any]]]] = {}
    for dom, kinds in raw.items():
        if not isinstance(dom, str) or not isinstance(kinds, dict):
            raise RoleMoveError([f"{label}.{dom!r} must be a mapping kind -> id -> entry"], codes=("invalid_fleet",))
        out[dom] = {}
        for kind, emap in kinds.items():
            if kind not in ALL_STATE_KINDS or not isinstance(emap, dict):
                raise RoleMoveError([f"{label}.{dom}.{kind!r} is invalid"], codes=("invalid_fleet",))
            out[dom][kind] = {}
            for eid, edoc in emap.items():
                if not isinstance(eid, str) or not isinstance(edoc, dict):
                    raise RoleMoveError(
                        [f"{label}.{dom}.{kind}.{eid!r} must be an entry object"],
                        codes=("invalid_fleet",),
                    )
                out[dom][kind][eid] = copy.deepcopy(edoc)
    return out


def parse_fleet_json(
    raw: str | bytes,
    *,
    schemas: Schemas | None = None,
    tendcf_root: Path | None = None,
) -> FleetSnapshot:
    """Parse and validate a strict JSON fleet snapshot (refusing duplicate keys)."""
    effective_schemas = (
        schemas if schemas is not None else _resolve_default_schemas(tendcf_root)
    )
    data = _strict_json_loads(raw, label="fleet snapshot")
    if not isinstance(data, dict):
        raise RoleMoveError(["fleet snapshot root must be a JSON object"], codes=("invalid_fleet",))
    allowed_top = {"fleet_version", "hosts", "roles"}
    extra_top = set(data.keys()) - allowed_top
    if extra_top:
        raise RoleMoveError(
            [f"fleet snapshot has unexpected top-level key(s): {sorted(extra_top)}"],
            codes=("invalid_fleet",),
        )
    if "fleet_version" in data:
        fv = data["fleet_version"]
        if isinstance(fv, bool) or fv != 1:
            raise RoleMoveError(
                [f"unsupported fleet_version {fv!r} (expected 1)"], codes=("invalid_fleet",)
            )
    raw_hosts = data.get("hosts")
    raw_roles = data.get("roles")
    if not isinstance(raw_hosts, dict) or not raw_hosts:
        raise RoleMoveError(["fleet snapshot requires non-empty 'hosts' object"], codes=("invalid_fleet",))
    if not isinstance(raw_roles, dict) or not raw_roles:
        raise RoleMoveError(["fleet snapshot requires non-empty 'roles' object"], codes=("invalid_fleet",))

    hosts: dict[str, FleetHost] = {}
    allowed_host_fields = {
        "platform",
        "supervisor",
        "key",
        "goal_file",
        "trust_tier",
        "peer_allowlist",
        "role_entries",
        "direct_entries",
        "provides",
        "requires",
    }
    for hname, hdata in sorted(raw_hosts.items()):
        if not isinstance(hdata, dict):
            raise RoleMoveError([f"hosts.{hname!r} must be an object"], codes=("invalid_fleet",))
        extra = set(hdata.keys()) - allowed_host_fields
        if extra:
            raise RoleMoveError(
                [f"hosts.{hname!r} has unexpected field(s): {sorted(extra)}"],
                codes=("invalid_fleet",),
            )
        for req in ("platform", "supervisor", "key", "goal_file"):
            if req not in hdata:
                raise RoleMoveError(
                    [f"hosts.{hname!r} missing required field {req!r}"],
                    codes=("invalid_fleet",),
                )
        if not all(isinstance(hdata[k], str) for k in ("platform", "supervisor", "key")):
            raise RoleMoveError(
                [f"hosts.{hname!r} platform, supervisor, and key must be strings"],
                codes=("invalid_fleet",),
            )
        raw_re = hdata.get("role_entries") or {}
        if not isinstance(raw_re, dict):
            raise RoleMoveError(
                [f"hosts.{hname!r}.role_entries must be a mapping role -> list"],
                codes=("invalid_fleet",),
            )
        role_entries: dict[str, tuple[RoleEntryRef, ...]] = {}
        for rk, rv in sorted(raw_re.items()):
            role_entries[rk] = _parse_entry_refs(rv, label=f"hosts.{hname}.role_entries.{rk}")
        raw_de = hdata.get("direct_entries")
        direct_entries = (
            _parse_entry_refs(raw_de, label=f"hosts.{hname}.direct_entries")
            if raw_de is not None
            else ()
        )
        tier = hdata.get("trust_tier")
        if tier is not None and not isinstance(tier, str):
            raise RoleMoveError(
                [f"hosts.{hname!r}.trust_tier must be a string"], codes=("invalid_fleet",)
            )
        hosts[hname] = FleetHost(
            name=hname,
            platform=hdata["platform"],
            supervisor=hdata["supervisor"],
            key=hdata["key"],
            goal_file=copy.deepcopy(hdata["goal_file"]),
            trust_tier=tier,
            peer_allowlist=_as_str_tuple(
                hdata.get("peer_allowlist"), label=f"hosts.{hname}.peer_allowlist"
            ),
            role_entries=role_entries,
            direct_entries=direct_entries,
            provides=_as_str_tuple(hdata.get("provides"), label=f"hosts.{hname}.provides"),
            requires=_as_str_tuple(hdata.get("requires"), label=f"hosts.{hname}.requires"),
        )

    roles: dict[str, FleetRole] = {}
    allowed_role_fields = {
        "main",
        "description",
        "backups",
        "peers",
        "trust_tier_required",
        "singleton",
        "provides",
        "requires",
        "entries",
        "supervisor_entries",
        "required_interlocks",
        "peer_clients",
        "expected_coverage",
        "service_platforms",
        "service_provides",
    }
    for rname, rdata in sorted(raw_roles.items()):
        if not isinstance(rdata, dict):
            raise RoleMoveError([f"roles.{rname!r} must be an object"], codes=("invalid_fleet",))
        extra = set(rdata.keys()) - allowed_role_fields
        if extra:
            raise RoleMoveError(
                [f"roles.{rname!r} has unexpected field(s): {sorted(extra)}"],
                codes=("invalid_fleet",),
            )
        if "main" not in rdata or not isinstance(rdata["main"], str):
            raise RoleMoveError(
                [f"roles.{rname!r} requires string 'main'"], codes=("invalid_fleet",)
            )
        raw_singleton = rdata.get("singleton")
        if raw_singleton is not None and not isinstance(raw_singleton, bool):
            raise RoleMoveError(
                [f"roles.{rname!r}.singleton must be a boolean"],
                codes=("invalid_fleet",),
            )
        raw_sup_entries = rdata.get("supervisor_entries") or {}
        if not isinstance(raw_sup_entries, dict):
            raise RoleMoveError(
                [f"roles.{rname!r}.supervisor_entries must be a mapping supervisor -> entries"],
                codes=("invalid_fleet",),
            )
        sup_entries: dict[str, dict[str, dict[str, dict[str, dict[str, Any]]]]] = {}
        for sup_name, tree in sorted(raw_sup_entries.items()):
            if sup_name not in SUPERVISORS:
                raise RoleMoveError(
                    [f"roles.{rname!r}.supervisor_entries has unknown supervisor {sup_name!r}"],
                    codes=("invalid_fleet",),
                )
            sup_entries[sup_name] = _validate_entries_tree(
                tree, label=f"roles.{rname}.supervisor_entries.{sup_name}"
            )
        raw_req_il = rdata.get("required_interlocks") or {}
        if not isinstance(raw_req_il, dict) or not all(
            isinstance(k, str) and isinstance(v, dict) for k, v in raw_req_il.items()
        ):
            raise RoleMoveError(
                [f"roles.{rname!r}.required_interlocks must be a mapping id -> interlock"],
                codes=("invalid_fleet",),
            )
        raw_ecov = rdata.get("expected_coverage") or {}
        if not isinstance(raw_ecov, dict) or not all(
            isinstance(k, str) and isinstance(v, str) for k, v in raw_ecov.items()
        ):
            raise RoleMoveError(
                [f"roles.{rname!r}.expected_coverage must be a mapping domain -> coverage"],
                codes=("invalid_fleet",),
            )
        raw_sp = rdata.get("service_platforms") or {}
        if not isinstance(raw_sp, dict) or not all(
            isinstance(k, str) and isinstance(v, str) for k, v in raw_sp.items()
        ):
            raise RoleMoveError(
                [f"roles.{rname!r}.service_platforms must be a mapping service_id -> platform"],
                codes=("invalid_fleet",),
            )
        raw_sprov = rdata.get("service_provides") or {}
        if not isinstance(raw_sprov, dict):
            raise RoleMoveError(
                [f"roles.{rname!r}.service_provides must be a mapping service_id -> list"],
                codes=("invalid_fleet",),
            )
        parsed_sprov: dict[str, tuple[str, ...]] = {}
        for sid, toks in sorted(raw_sprov.items()):
            if not isinstance(sid, str) or not sid:
                raise RoleMoveError(
                    [f"roles.{rname!r}.service_provides has invalid service_id {sid!r}"],
                    codes=("invalid_fleet",),
                )
            parsed_sprov[sid] = _as_str_tuple(
                toks, label=f"roles.{rname}.service_provides.{sid}"
            )
        ttr = rdata.get("trust_tier_required")
        if ttr is not None and not isinstance(ttr, str):
            raise RoleMoveError(
                [f"roles.{rname!r}.trust_tier_required must be a string"],
                codes=("invalid_fleet",),
            )
        desc = rdata.get("description", "")
        if not isinstance(desc, str):
            raise RoleMoveError(
                [f"roles.{rname!r}.description must be a string"], codes=("invalid_fleet",)
            )
        roles[rname] = FleetRole(
            name=rname,
            main=rdata["main"],
            description=desc,
            backups=_as_str_tuple(rdata.get("backups"), label=f"roles.{rname}.backups"),
            peers=_as_str_tuple(rdata.get("peers"), label=f"roles.{rname}.peers"),
            trust_tier_required=ttr,
            singleton=raw_singleton,
            provides=_as_str_tuple(rdata.get("provides"), label=f"roles.{rname}.provides"),
            requires=_as_str_tuple(rdata.get("requires"), label=f"roles.{rname}.requires"),
            entries=_validate_entries_tree(
                rdata.get("entries"), label=f"roles.{rname}.entries"
            ),
            supervisor_entries=sup_entries,
            required_interlocks=copy.deepcopy(raw_req_il),
            peer_clients=_as_str_tuple(
                rdata.get("peer_clients"), label=f"roles.{rname}.peer_clients"
            ),
            expected_coverage=dict(raw_ecov),
            service_platforms=dict(raw_sp),
            service_provides=parsed_sprov,
        )

    fleet = FleetSnapshot(hosts=hosts, roles=roles)
    _validate_fleet(fleet, schemas=effective_schemas)
    return fleet


def load_fleet_file(
    path: Path,
    *,
    schemas: Schemas | None = None,
    tendcf_root: Path | None = None,
) -> FleetSnapshot:
    """Read a regular non-symlink JSON fleet file and parse it fail-closed."""
    raw = _read_regular_file_bounded(path, label="fleet snapshot")
    return parse_fleet_json(raw, schemas=schemas, tendcf_root=tendcf_root)


def build_fleet_from_site_model(
    model: SiteModel,
    host_specs: Mapping[str, HostSpec],
    *,
    baseline_goals: Mapping[str, dict[str, Any]] | None = None,
    peer_allowlists: Mapping[str, Iterable[str]] | None = None,
    role_peer_clients: Mapping[str, Iterable[str]] | None = None,
    schemas: Schemas | None = None,
    tendcf_root: Path | None = None,
) -> FleetSnapshot:
    """Build a ``FleetSnapshot`` directly from a ``SiteModel`` and ``HostSpec`` map."""
    effective_schemas = schemas if schemas is not None else _resolve_default_schemas(tendcf_root)
    raw_roles = model.roles.data.get("roles") or {}
    all_services = model.services.data.get("services") or []
    bundles = model.services.data.get("bundles") or {}

    goals: dict[str, dict[str, Any]] = {}
    for hname, hspec in sorted(host_specs.items()):
        if baseline_goals is not None and hname in baseline_goals:
            goals[hname] = copy.deepcopy(baseline_goals[hname])
        else:
            try:
                compiled = compile_host(
                    model, hspec, schemas=effective_schemas, tendcf_root=tendcf_root
                )
            except CompileError as exc:
                raise RoleMoveError(
                    [f"failed to compile baseline for host {hname!r}: {f}" for f in exc.findings],
                    codes=("baseline_compile_failed",),
                ) from exc
            goals[hname] = compiled.goal_file

    hosts: dict[str, FleetHost] = {}
    role_service_platforms: dict[str, dict[str, str]] = {}
    role_service_provides: dict[str, set[str]] = {}
    role_service_provides_by_id: dict[str, dict[str, tuple[str, ...]]] = {}
    role_service_requires: dict[str, set[str]] = {}

    user_scope_data = (
        model.user_scope.data
        if (model.user_scope is not None and isinstance(model.user_scope.data, dict))
        else None
    )

    for hname, hspec in sorted(host_specs.items()):
        selected, _, sel_errs = select_services(model, hspec)
        if sel_errs:
            raise RoleMoveError(sel_errs, codes=("invalid_fleet",))
        per_role_refs: dict[str, list[RoleEntryRef]] = {}
        direct_refs: list[RoleEntryRef] = []
        direct_host_provides: set[str] = set()
        direct_host_requires: set[str] = set()

        for sel in selected:
            rec = sel.record
            unit_id: str | None = None
            if hspec.supervisor == "launchd" and isinstance(rec.get("launchd"), dict):
                unit_id = rec["launchd"].get("label")
            elif hspec.supervisor == "systemd" and isinstance(rec.get("systemd"), dict):
                unit_id = rec["systemd"].get("unit")
            elif hspec.supervisor == "runit" and isinstance(rec.get("termux"), dict):
                unit_id = rec["termux"].get("service_name")
            if not unit_id:
                continue

            rec_role = rec.get("role")
            rec_hosts = rec.get("hosts") or []
            is_direct = hname in rec_hosts
            svc_tokens_prov = {f"service:{rec['name']}", *(rec.get("provides") or [])}
            svc_tokens_req = set(rec.get("requires") or [])
            svc_ref = RoleEntryRef(domain=SUPERVISION_DOMAIN, kind="service", entry_id=unit_id)
            bundle_il_refs = [
                RoleEntryRef(domain=SUPERVISION_DOMAIN, kind="interlock", entry_id=il["id"])
                for il in (bundles.get(rec.get("bundle", ""), {}).get("interlocks") or [])
                if isinstance(il, dict) and isinstance(il.get("id"), str)
            ]

            if isinstance(rec_role, str) and raw_roles.get(rec_role, {}).get("main") == hname:
                per_role_refs.setdefault(rec_role, []).append(svc_ref)
                per_role_refs[rec_role].extend(bundle_il_refs)
                role_service_platforms.setdefault(rec_role, {})[unit_id] = rec.get("platform", "any")
                role_service_provides.setdefault(rec_role, set()).update(svc_tokens_prov)
                role_service_provides_by_id.setdefault(rec_role, {})[unit_id] = tuple(
                    sorted(svc_tokens_prov)
                )
                role_service_requires.setdefault(rec_role, set()).update(svc_tokens_req)
            if is_direct:
                direct_refs.append(svc_ref)
                direct_refs.extend(bundle_il_refs)
                direct_host_provides.update(svc_tokens_prov)
                direct_host_requires.update(svc_tokens_req)

        # Carry compiled Schema v11 user-scope entry ownership (role vs direct) into the snapshot.
        if user_scope_data is not None:
            host_domains = goals[hname].get("domains") or {}
            for us_key, goal_kind in (
                ("artifact_trees", "artifact-tree"),
                ("files", "file"),
                ("symlinks", "symlink"),
                ("link_writers", "link-writer"),
            ):
                for rec in user_scope_data.get(us_key) or ():
                    if not isinstance(rec, dict):
                        continue
                    rec_plats = rec.get("platforms")
                    if not isinstance(rec_plats, list) or hspec.platform not in rec_plats:
                        continue
                    rec_hosts = rec.get("hosts") or ()
                    is_direct = isinstance(rec_hosts, list) and hname in rec_hosts
                    rec_role = rec.get("role")
                    is_role = (
                        isinstance(rec_role, str)
                        and raw_roles.get(rec_role, {}).get("main") == hname
                    )
                    if not (is_direct or is_role):
                        continue
                    dom = rec.get("domain")
                    if not isinstance(dom, str):
                        continue
                    eid: str | None = None
                    if goal_kind == "artifact-tree":
                        raw_name = rec.get("name")
                        eid = raw_name if isinstance(raw_name, str) else None
                    elif isinstance(rec.get("path"), str):
                        eid = rec["path"]
                    elif (
                        isinstance(rec.get("home_path"), str)
                        and isinstance(rec.get("user"), str)
                        and rec["user"] in hspec.users
                    ):
                        eid = f"{hspec.users[rec['user']].home}/{rec['home_path']}"
                    if not eid:
                        continue
                    rendered = (
                        (host_domains.get(dom) or {})
                        .get("entries", {})
                        .get(goal_kind, {})
                        .get(eid)
                    )
                    if isinstance(rendered, dict) and rendered.get("state") == "present":
                        us_ref = RoleEntryRef(domain=dom, kind=goal_kind, entry_id=eid)
                        if is_role:
                            if not isinstance(rec_role, str):
                                raise RoleMoveError(
                                    [f"host {hname!r}: invalid non-string role {rec_role!r} in user_scope"],
                                    codes=("invalid_fleet",),
                                )
                            per_role_refs.setdefault(rec_role, []).append(us_ref)
                        if is_direct:
                            direct_refs.append(us_ref)

        # Deduplicate deterministically.
        dedup_role_refs = {
            rk: tuple(sorted(set(v), key=lambda r: r.as_key()))
            for rk, v in sorted(per_role_refs.items())
        }
        dedup_direct_refs = tuple(sorted(set(direct_refs), key=lambda r: r.as_key()))
        hosts[hname] = FleetHost(
            name=hname,
            platform=hspec.platform,
            supervisor=hspec.supervisor,
            key=hspec.key,
            goal_file=goals[hname],
            trust_tier=_extract_host_trust_tier(goals[hname]),
            peer_allowlist=tuple(sorted(set((peer_allowlists or {}).get(hname, ())))),
            role_entries=dedup_role_refs,
            direct_entries=dedup_direct_refs,
            provides=tuple(sorted(direct_host_provides)),
            requires=tuple(sorted(direct_host_requires)),
        )

    roles: dict[str, FleetRole] = {}
    for rname, rdef in sorted(raw_roles.items()):
        r_prov = set(rdef.get("provides") or []) | role_service_provides.get(rname, set())
        r_req = set(rdef.get("requires") or []) | role_service_requires.get(rname, set())
        # Collect service platforms & per-service provides for services bound to this role
        # across all declared supervisors.
        s_plats = dict(role_service_platforms.get(rname, {}))
        s_provs = dict(role_service_provides_by_id.get(rname, {}))
        for rec in all_services:
            if rec.get("role") == rname:
                svc_tokens = tuple(
                    sorted({f"service:{rec['name']}", *(rec.get("provides") or [])})
                )
                if isinstance(rec.get("launchd"), dict) and rec["launchd"].get("label"):
                    lbl = rec["launchd"]["label"]
                    s_plats.setdefault(lbl, rec.get("platform", "any"))
                    s_provs.setdefault(lbl, svc_tokens)
                if isinstance(rec.get("systemd"), dict) and rec["systemd"].get("unit"):
                    unit = rec["systemd"]["unit"]
                    s_plats.setdefault(unit, rec.get("platform", "any"))
                    s_provs.setdefault(unit, svc_tokens)
                if isinstance(rec.get("termux"), dict) and rec["termux"].get("service_name"):
                    sname = rec["termux"]["service_name"]
                    s_plats.setdefault(sname, rec.get("platform", "any"))
                    s_provs.setdefault(sname, svc_tokens)
        roles[rname] = FleetRole(
            name=rname,
            main=rdef["main"],
            description=rdef.get("description", ""),
            backups=tuple(rdef.get("backups") or ()),
            peers=tuple(rdef.get("peers") or ()),
            trust_tier_required=rdef.get("trust_tier_required"),
            provides=tuple(sorted(r_prov)),
            requires=tuple(sorted(r_req)),
            peer_clients=tuple(sorted(set((role_peer_clients or {}).get(rname, ())))),
            service_platforms=s_plats,
            service_provides=s_provs,
        )

    fleet = FleetSnapshot(
        hosts=hosts,
        roles=roles,
        site_model=model,
        host_specs=dict(host_specs),
    )
    _validate_fleet(fleet, schemas=effective_schemas)
    return fleet


# ---------------------------------------------------------------------------
# Entry Extraction, Interlock & Coverage Analysis
# ---------------------------------------------------------------------------


def _collect_role_owned_refs_on_from_host(
    from_host: FleetHost, role: FleetRole
) -> tuple[set[RoleEntryRef], set[RoleEntryRef], dict[str, dict[str, Any]]]:
    """Return ``(role_owned_refs, retained_by_other_roles_refs, role_interlocks)`` on ``from_host``."""
    owned: set[RoleEntryRef] = set()
    retained_other_roles: set[RoleEntryRef] = set(from_host.direct_entries)

    for rname, refs in sorted(from_host.role_entries.items()):
        if rname == role.name:
            owned.update(refs)
        else:
            retained_other_roles.update(refs)

    # Also include refs from role.entries and role.supervisor_entries[from_host.supervisor]
    # if present in from_host's goal file.
    for tree in (role.entries, role.supervisor_entries.get(from_host.supervisor, {})):
        for dom, kinds in sorted(tree.items()):
            for kind, emap in sorted(kinds.items()):
                for eid in sorted(emap):
                    owned.add(RoleEntryRef(domain=dom, kind=kind, entry_id=eid))

    # Identify every bundle used by role-owned present services on from_host, and attach
    # all interlocks guarding those bundles in from_host's baseline goal file.
    base_domains = from_host.goal_file.get("domains") or {}
    role_bundles_by_domain: dict[str, set[str]] = {}
    role_trees_by_domain: dict[str, set[str]] = {}
    for ref in sorted(owned, key=lambda r: r.as_key()):
        if ref.kind == "service":
            dom_obj = base_domains.get(ref.domain) or {}
            svc = (dom_obj.get("entries") or {}).get("service", {}).get(ref.entry_id)
            if isinstance(svc, dict) and svc.get("state") == "present":
                bundle = svc.get("bundle")
                if isinstance(bundle, str):
                    role_bundles_by_domain.setdefault(ref.domain, set()).add(bundle)
        elif ref.kind == "symlink":
            dom_obj = base_domains.get(ref.domain) or {}
            sym = (dom_obj.get("entries") or {}).get("symlink", {}).get(ref.entry_id)
            if isinstance(sym, dict) and sym.get("state") == "present":
                target = sym.get("target")
                if isinstance(target, dict) and isinstance(target.get("tree"), str):
                    role_trees_by_domain.setdefault(ref.domain, set()).add(target["tree"])

    # Detect bundles STILL used by any non-exclusive present service on from_host so
    # shared-bundle interlocks are automatically preserved in retained_other_roles.
    exclusive_services = {
        r for r in (owned - retained_other_roles) if r.kind == "service"
    }
    exclusive_symlinks = {
        r for r in (owned - retained_other_roles) if r.kind == "symlink"
    }
    retained_bundles_by_domain: dict[str, set[str]] = {}
    retained_trees_by_domain: dict[str, set[str]] = {}
    for dom_name, dom_obj in sorted(base_domains.items()):
        if dom_name == "device-trust" or not isinstance(dom_obj, dict):
            continue
        entries = dom_obj.get("entries") or {}
        for sid, svc in sorted((entries.get("service") or {}).items()):
            if not isinstance(svc, dict) or svc.get("state") != "present":
                continue
            sref = RoleEntryRef(domain=dom_name, kind="service", entry_id=sid)
            if sref not in exclusive_services and isinstance(svc.get("bundle"), str):
                retained_bundles_by_domain.setdefault(dom_name, set()).add(svc["bundle"])
        for spath, sym in sorted((entries.get("symlink") or {}).items()):
            if not isinstance(sym, dict) or sym.get("state") != "present":
                continue
            sref = RoleEntryRef(domain=dom_name, kind="symlink", entry_id=spath)
            if sref not in exclusive_symlinks:
                target = sym.get("target")
                if isinstance(target, dict) and isinstance(target.get("tree"), str):
                    retained_trees_by_domain.setdefault(dom_name, set()).add(target["tree"])

    # Attach artifact-trees referenced by role-owned symlinks, preserving shared ones.
    for dom, trees in sorted(role_trees_by_domain.items()):
        dom_obj = base_domains.get(dom) or {}
        tmap = (dom_obj.get("entries") or {}).get("artifact-tree") or {}
        for tid in sorted(trees):
            if tid in tmap:
                tref = RoleEntryRef(domain=dom, kind="artifact-tree", entry_id=tid)
                owned.add(tref)
                if tid in retained_trees_by_domain.get(dom, ()):
                    retained_other_roles.add(tref)

    # Attach bundle interlocks automatically so they can never be forgotten during a move.
    role_interlocks: dict[str, dict[str, Any]] = {}
    for dom, bundles in sorted(role_bundles_by_domain.items()):
        dom_obj = base_domains.get(dom) or {}
        il_map = (dom_obj.get("entries") or {}).get("interlock") or {}
        for iid, idoc in sorted(il_map.items()):
            if isinstance(idoc, dict) and idoc.get("bundle") in bundles:
                il_ref = RoleEntryRef(domain=dom, kind="interlock", entry_id=iid)
                owned.add(il_ref)
                role_interlocks[iid] = copy.deepcopy(idoc)
                if idoc.get("bundle") in retained_bundles_by_domain.get(dom, ()):
                    retained_other_roles.add(il_ref)

    # Also capture explicitly referenced interlocks from owned & role.required_interlocks.
    for ref in sorted(owned, key=lambda r: r.as_key()):
        if ref.kind == "interlock" and ref.entry_id not in role_interlocks:
            dom_obj = base_domains.get(ref.domain) or {}
            idoc = (dom_obj.get("entries") or {}).get("interlock", {}).get(ref.entry_id)
            if isinstance(idoc, dict):
                role_interlocks[ref.entry_id] = copy.deepcopy(idoc)
    for iid, idoc in sorted(role.required_interlocks.items()):
        role_interlocks.setdefault(iid, copy.deepcopy(idoc))

    return owned, retained_other_roles, role_interlocks


def _collect_source_service_bundles(
    from_host: FleetHost, role_owned_refs: set[RoleEntryRef]
) -> dict[str, str]:
    """Return ``{service_id: bundle}`` for role-owned present services on ``from_host``."""
    out: dict[str, str] = {}
    from_domains = from_host.goal_file.get("domains") or {}
    for ref in sorted(role_owned_refs, key=lambda r: r.as_key()):
        if ref.kind != "service":
            continue
        svc = (
            (from_domains.get(ref.domain) or {})
            .get("entries", {})
            .get("service", {})
            .get(ref.entry_id)
        )
        if isinstance(svc, dict) and svc.get("state") == "present":
            bundle = svc.get("bundle")
            if isinstance(bundle, str):
                out[ref.entry_id] = bundle
    return out


def _resolve_target_entries_for_to_host(
    *,
    from_host: FleetHost,
    to_host: FleetHost,
    role: FleetRole,
    role_owned_refs: set[RoleEntryRef],
    role_interlocks: dict[str, dict[str, Any]],
    proposed_to_entries: Mapping[str, Any] | None,
) -> tuple[dict[str, dict[str, dict[str, dict[str, Any]]]], dict[str, str], bool]:
    """Resolve ``domain -> kind -> id -> entry`` to activate on ``to_host`` plus source coverages.

    Returns ``(target_tree, source_coverages, used_explicit_portable)`` and enforces
    platform, supervisor, non-empty activation, and interlock invariants fail-closed.
    """
    findings: list[str] = []
    codes: list[str] = []

    from_domains = from_host.goal_file.get("domains") or {}
    source_coverages: dict[str, str] = {}
    for ref in role_owned_refs:
        if ref.domain in from_domains and isinstance(from_domains[ref.domain], dict):
            source_coverages[ref.domain] = from_domains[ref.domain]["coverage"]

    used_explicit_portable = False
    if proposed_to_entries is not None:
        validated_proposed = _validate_entries_tree(
            proposed_to_entries, label="proposed_to_entries"
        )
        if from_host.supervisor == to_host.supervisor:
            raise RoleMoveError(
                [
                    f"proposed_to_entries is only permitted for cross-supervisor moves; "
                    f"{from_host.name!r} and {to_host.name!r} both use {from_host.supervisor!r}"
                ],
                codes=("proposed_to_entries_forbidden",),
            )
        if to_host.supervisor in role.supervisor_entries:
            fleet_sup_tree = copy.deepcopy(dict(role.supervisor_entries[to_host.supervisor]))
            if validated_proposed != fleet_sup_tree:
                raise RoleMoveError(
                    [
                        f"proposed_to_entries conflicts with fleet "
                        f"role.supervisor_entries[{to_host.supervisor!r}] for role {role.name!r}"
                    ],
                    codes=("proposed_to_entries_conflict",),
                )
            target_tree = fleet_sup_tree
        else:
            target_tree = validated_proposed
            used_explicit_portable = True
    elif to_host.supervisor in role.supervisor_entries:
        target_tree = copy.deepcopy(dict(role.supervisor_entries[to_host.supervisor]))
    elif from_host.supervisor == to_host.supervisor:
        target_tree = {}
        # Copy owned present entries from from_host baseline.
        for ref in sorted(role_owned_refs, key=lambda r: r.as_key()):
            dom_obj = from_domains.get(ref.domain)
            if not isinstance(dom_obj, dict):
                continue
            entry = (dom_obj.get("entries") or {}).get(ref.kind, {}).get(ref.entry_id)
            if not isinstance(entry, dict) or entry.get("state") != "present":
                continue
            target_tree.setdefault(ref.domain, {}).setdefault(ref.kind, {})[
                ref.entry_id
            ] = copy.deepcopy(entry)

        # Also copy covering cfengine unit-writer entries from from_host for role services.
        for dom, kinds in sorted(target_tree.items()):
            svc_map = kinds.get("service") or {}
            if not svc_map:
                continue
            from_writers = (
                (from_domains.get(dom) or {}).get("entries", {}).get("unit-writer") or {}
            )
            for sid in sorted(svc_map):
                for wkey, wdoc in sorted(from_writers.items()):
                    if (
                        isinstance(wdoc, dict)
                        and wdoc.get("writer") == "cfengine"
                        and _unit_writer_covers(from_host.supervisor, wkey, sid)
                    ):
                        target_tree.setdefault(dom, {}).setdefault("unit-writer", {})[
                            wkey
                        ] = copy.deepcopy(wdoc)
        # Ensure all role.entries (if provided) are also merged if not already present.
        for dom, kinds in sorted(role.entries.items()):
            for kind, emap in sorted(kinds.items()):
                for eid, edoc in sorted(emap.items()):
                    target_tree.setdefault(dom, {}).setdefault(kind, {}).setdefault(
                        eid, copy.deepcopy(edoc)
                    )
    else:
        # Cross-supervisor move with NO portable supervisor_entries mapping for to_host!
        if to_host.supervisor == "nixos":
            raise RoleMoveError(
                [
                    f"cannot move role {role.name!r} to host {to_host.name!r}: {NIXOS_REFUSAL}"
                ],
                codes=("nixos_passthrough_refused", "incompatible_supervisor"),
            )
        raise RoleMoveError(
            [
                f"cannot move role {role.name!r} from {from_host.name!r} ({from_host.supervisor}) "
                f"to {to_host.name!r} ({to_host.supervisor}): no portable supervisor mapping "
                f"declared in role.supervisor_entries[{to_host.supervisor!r}]"
            ],
            codes=("incompatible_supervisor",),
        )

    # Check nixos passthrough refusal even if entries came from proposed_to_entries / supervisor_entries.
    if to_host.supervisor == "nixos":
        has_forbidden = any(
            kind in NIXOS_FORBIDDEN_KINDS and bool(emap)
            for kinds in target_tree.values()
            for kind, emap in kinds.items()
        )
        if has_forbidden or role_owned_refs:
            raise RoleMoveError(
                [
                    f"cannot move role {role.name!r} to nixos passthrough host {to_host.name!r}: {NIXOS_REFUSAL}"
                ],
                codes=("nixos_passthrough_refused", "incompatible_supervisor"),
            )

    # Validate every entry in target_tree against to_host's platform & supervisor.
    for dom, kinds in sorted(target_tree.items()):
        if dom == "device-trust":
            findings.append(
                f"role {role.name!r} cannot directly mutate 'device-trust' on {to_host.name!r}"
            )
            codes.append("device_trust_mutation_forbidden")
            continue
        for kind, emap in sorted(kinds.items()):
            if to_host.supervisor != "launchd" and kind in DARWIN_ONLY_KINDS:
                findings.append(
                    f"role {role.name!r} entry {dom}/{kind} is launchd-only in Schema v11 "
                    f"and incompatible with {to_host.name!r} ({to_host.supervisor})"
                )
                codes.append("incompatible_supervisor")
            if to_host.supervisor != "systemd" and kind in SYSTEMD_ONLY_KINDS:
                findings.append(
                    f"role {role.name!r} entry {dom}/{kind} is systemd-only "
                    f"and incompatible with {to_host.name!r} ({to_host.supervisor})"
                )
                codes.append("incompatible_supervisor")
            if kind == "service":
                for sid, sdoc in sorted(emap.items()):
                    if _is_reserved_unit(sid):
                        findings.append(
                            f"role {role.name!r} service {sid!r} targets reserved tendcf-install unit"
                        )
                        codes.append("reserved_unit")
                    declared_plat = role.service_platforms.get(sid)
                    if declared_plat is not None and declared_plat not in (
                        to_host.platform,
                        "any",
                    ):
                        findings.append(
                            f"role {role.name!r} service {sid!r} targets platform {declared_plat!r}, "
                            f"incompatible with {to_host.name!r} ({to_host.platform!r})"
                        )
                        codes.append("incompatible_platform")
                    if sdoc.get("state") != "present":
                        findings.append(
                            f"role {role.name!r} activation entry {dom}/service/{sid!r} must have state='present'"
                        )
                        codes.append("invalid_target_entry")
                        continue
                    unit = sdoc.get("unit")
                    if not isinstance(unit, dict) or to_host.supervisor not in unit:
                        found_flavours = (
                            sorted(unit.keys()) if isinstance(unit, dict) else ["<missing>"]
                        )
                        findings.append(
                            f"role {role.name!r} service {sid!r} has unit flavour {found_flavours} "
                            f"which is incompatible with {to_host.name!r} supervisor {to_host.supervisor!r}"
                        )
                        codes.append("incompatible_supervisor")

    if findings:
        raise RoleMoveError(findings, codes=codes)

    has_any_present_entry = any(
        isinstance(edoc, dict) and edoc.get("state") == "present"
        for kinds in target_tree.values()
        for kind, emap in kinds.items()
        if kind != "unit-writer"
        for edoc in emap.values()
    )
    if not has_any_present_entry:
        raise RoleMoveError(
            [
                f"role {role.name!r} target entries for {to_host.name!r} activate no present entries"
            ],
            codes=("missing_activation_entry",),
        )

    source_service_bundles = _collect_source_service_bundles(from_host, role_owned_refs)
    source_has_service = bool(source_service_bundles)
    if source_has_service:
        target_has_service = any(
            isinstance(sdoc, dict) and sdoc.get("state") == "present"
            for kinds in target_tree.values()
            for sdoc in (kinds.get("service") or {}).values()
        )
        if not target_has_service:
            raise RoleMoveError(
                [
                    f"role {role.name!r} has active service(s) on {from_host.name!r} "
                    f"but activates no present service on {to_host.name!r}"
                ],
                codes=("missing_activation_entry",),
            )

    # Ensure source_coverages also includes role.expected_coverage (strictest wins).
    for dom, cov in sorted(role.expected_coverage.items()):
        cur = source_coverages.get(dom, "undeclared")
        if COVERAGE_RANK[cov] > COVERAGE_RANK[cur]:
            source_coverages[dom] = cov

    # Verify target_tree carries all required interlocks AND keeps every formerly guarded
    # service inside its protected bundle (policy/tendcf_services.cf bundle-scoped refusal).
    target_domains_view = {dom: {"entries": kinds} for dom, kinds in target_tree.items()}
    _verify_interlocks_intact(
        expected_interlocks=role_interlocks,
        target_domains=target_domains_view,
        role_name=role.name,
        to_host_name=to_host.name,
        source_service_bundles=source_service_bundles,
        role_target_domains=target_domains_view,
    )

    return target_tree, source_coverages, used_explicit_portable


def _verify_activation_entries_present(
    *,
    target_tree: Mapping[str, Mapping[str, Mapping[str, dict[str, Any]]]],
    proposed_to_goal: dict[str, Any],
    role_name: str,
    to_host_name: str,
) -> None:
    """Refuse fail-closed if ``proposed_to_goal`` omits or alters any required role activation entry."""
    findings: list[str] = []
    codes: list[str] = []
    prop_domains = proposed_to_goal.get("domains") or {}

    for dom, kinds in sorted(target_tree.items()):
        dom_entries = (
            (prop_domains.get(dom) or {}).get("entries")
            if isinstance(prop_domains.get(dom), dict)
            else None
        )
        for kind, emap in sorted(kinds.items()):
            if kind == "unit-writer":
                continue
            kmap = dom_entries.get(kind) if isinstance(dom_entries, dict) else None
            for eid, expected_entry in sorted(emap.items()):
                actual = kmap.get(eid) if isinstance(kmap, dict) else None
                if not isinstance(actual, dict) or actual.get("state") != "present":
                    findings.append(
                        f"destination goal for {to_host_name!r} failed to activate required "
                        f"entry {dom}/{kind}/{eid!r} for role {role_name!r}"
                    )
                    codes.append("missing_activation_entry")
                elif actual != expected_entry:
                    findings.append(
                        f"destination goal for {to_host_name!r} altered activation entry "
                        f"{dom}/{kind}/{eid!r} for role {role_name!r}"
                    )
                    codes.append("proposed_goal_mismatch")

    if findings:
        raise RoleMoveError(findings, codes=codes)


def _verify_interlocks_intact(
    *,
    expected_interlocks: Mapping[str, dict[str, Any]],
    target_domains: Mapping[str, Any],
    role_name: str,
    to_host_name: str,
    source_service_bundles: Mapping[str, str] | None = None,
    role_target_domains: Mapping[str, Any] | None = None,
) -> None:
    """Refuse fail-closed if ANY interlock attached to ``role_name`` is dropped, weakened, or bypassed."""
    if not expected_interlocks:
        return

    found_interlocks: dict[str, tuple[str, dict[str, Any]]] = {}
    target_bundles_by_domain: dict[str, set[str]] = {}
    for dom_name, dom_obj in sorted(target_domains.items()):
        if dom_name == "device-trust" or not isinstance(dom_obj, dict):
            continue
        entries = dom_obj.get("entries") or {}
        if not isinstance(entries, dict):
            continue
        il_map = entries.get("interlock") or {}
        if isinstance(il_map, dict):
            for iid, idoc in sorted(il_map.items()):
                if isinstance(idoc, dict):
                    found_interlocks[iid] = (dom_name, idoc)
        svc_map = entries.get("service") or {}
        if isinstance(svc_map, dict):
            for sdoc in svc_map.values():
                if isinstance(sdoc, dict) and sdoc.get("state") == "present":
                    bundle = sdoc.get("bundle")
                    if isinstance(bundle, str):
                        target_bundles_by_domain.setdefault(dom_name, set()).add(bundle)

    findings: list[str] = []
    codes: list[str] = []
    guarded_bundles: set[str] = set()
    for iid, expected in sorted(expected_interlocks.items()):
        exp_bundle = expected.get("bundle")
        if isinstance(exp_bundle, str):
            guarded_bundles.add(exp_bundle)
        found = found_interlocks.get(iid)
        if found is None:
            findings.append(
                f"interlock {iid!r} attached to role {role_name!r} was dropped on destination host {to_host_name!r}"
            )
            codes.append("interlock_dropped")
            continue
        il_dom, actual = found
        if actual.get("state") != "present":
            findings.append(
                f"interlock {iid!r} on {to_host_name!r} is not state='present' (got {actual.get('state')!r})"
            )
            codes.append("interlock_weakened")
        if actual.get("blocks") != "enclosing-bundle" or actual.get("report") is not True:
            findings.append(
                f"interlock {iid!r} on {to_host_name!r} weakened blocks/report invariants"
            )
            codes.append("interlock_weakened")
        for key in ("bundle", "defines_class", "pre_action"):
            if key in expected and actual.get(key) != expected.get(key):
                findings.append(
                    f"interlock {iid!r} on {to_host_name!r} altered {key!r}: "
                    f"expected {expected.get(key)!r}, got {actual.get(key)!r}"
                )
                codes.append("interlock_weakened")
        actual_bundle = actual.get("bundle")
        if (
            isinstance(actual_bundle, str)
            and actual_bundle not in target_bundles_by_domain.get(il_dom, set())
        ):
            findings.append(
                f"interlock {iid!r} on {to_host_name!r} guards bundle {actual_bundle!r}, "
                f"which has no present service in domain {il_dom!r}"
            )
            codes.append("interlock_weakened")

    # Verify moved role services remain inside the bundle(s) guarded by their source interlocks.
    if source_service_bundles and role_target_domains is not None and guarded_bundles:
        src_guarded_by_bundle: dict[str, list[str]] = {}
        src_guarded_by_stem: dict[str, set[str]] = {}
        src_unguarded: list[str] = []
        src_unguarded_stems: set[str] = set()
        for src_sid, src_bundle in sorted(source_service_bundles.items()):
            if src_bundle in guarded_bundles:
                src_guarded_by_bundle.setdefault(src_bundle, []).append(src_sid)
                src_guarded_by_stem.setdefault(_service_stem(src_sid), set()).add(src_bundle)
            else:
                src_unguarded.append(src_sid)
                src_unguarded_stems.add(_service_stem(src_sid))

        dst_role_services: list[tuple[str, str, str | None]] = []
        for dom_name, dom_obj in sorted(role_target_domains.items()):
            if dom_name == "device-trust" or not isinstance(dom_obj, dict):
                continue
            svc_map = (dom_obj.get("entries") or {}).get("service") or {}
            if not isinstance(svc_map, dict):
                continue
            for dst_sid, sdoc in sorted(svc_map.items()):
                if isinstance(sdoc, dict) and sdoc.get("state") == "present":
                    bundle = sdoc.get("bundle")
                    dst_role_services.append(
                        (dom_name, dst_sid, bundle if isinstance(bundle, str) else None)
                    )

        for req_bundle, src_sids in sorted(src_guarded_by_bundle.items()):
            dst_in_bundle = [sid for _, sid, b in dst_role_services if b == req_bundle]
            if len(dst_in_bundle) < len(src_sids):
                findings.append(
                    f"destination mapping for role {role_name!r} on {to_host_name!r} "
                    f"places only {len(dst_in_bundle)} service(s) in interlock-guarded bundle "
                    f"{req_bundle!r}, fewer than the {len(src_sids)} guarded source service(s) "
                    f"{src_sids}"
                )
                codes.append("interlock_weakened")

        dst_unguarded = [
            (dom, sid, b) for dom, sid, b in dst_role_services if b not in guarded_bundles
        ]
        if len(dst_unguarded) > len(src_unguarded):
            escaped = [f"{sid} (bundle={b!r})" for _, sid, b in dst_unguarded]
            findings.append(
                f"destination mapping for role {role_name!r} on {to_host_name!r} "
                f"moves formerly guarded service(s) outside their interlock-protected bundle(s): "
                f"{', '.join(escaped)}"
            )
            codes.append("interlock_weakened")

        for _, dst_sid, dst_bundle in dst_role_services:
            if dst_sid in source_service_bundles:
                src_b = source_service_bundles[dst_sid]
                if src_b in guarded_bundles and dst_bundle != src_b:
                    findings.append(
                        f"destination service {dst_sid!r} on {to_host_name!r} moved from "
                        f"interlock-guarded bundle {src_b!r} to {dst_bundle!r}"
                    )
                    codes.append("interlock_weakened")
                continue
            stem = _service_stem(dst_sid)
            guarded_for_stem = src_guarded_by_stem.get(stem)
            if (
                guarded_for_stem
                and len(guarded_for_stem) == 1
                and stem not in src_unguarded_stems
            ):
                req_b = next(iter(guarded_for_stem))
                if dst_bundle != req_b:
                    findings.append(
                        f"destination service {dst_sid!r} on {to_host_name!r} escaped "
                        f"interlock-guarded bundle {req_b!r} (placed in {dst_bundle!r})"
                    )
                    codes.append("interlock_weakened")

    if findings:
        raise RoleMoveError(findings, codes=codes)


def _derive_activated_role_provides(
    *,
    role: FleetRole,
    from_host: FleetHost,
    to_host: FleetHost,
    src_present_services: set[str],
    dst_present_services: set[str],
) -> set[str]:
    """Derive the subset of ``role.provides`` actually confirmed by activated services on ``to_host``."""
    if not role.provides:
        return set()
    if from_host.supervisor == to_host.supervisor and src_present_services.issubset(
        dst_present_services
    ):
        return set(role.provides)

    activated: set[str] = set()
    for dst_sid in sorted(dst_present_services):
        activated.update(role.service_provides.get(dst_sid, ()))

    explicitly_bound_tokens: set[str] = set()
    for toks in role.service_provides.values():
        explicitly_bound_tokens.update(toks)

    for tok in role.provides:
        if tok in activated:
            continue
        if tok in explicitly_bound_tokens:
            # Bound to source service(s) that were NOT activated in target_tree.
            continue
        if tok.startswith("service:"):
            if any(_service_id_matches_token(dst_sid, tok) for dst_sid in dst_present_services):
                activated.add(tok)
        elif dst_present_services and len(dst_present_services) >= len(src_present_services):
            activated.add(tok)

    return activated


def _check_provides_requires_continuity(
    *,
    fleet: FleetSnapshot,
    role: FleetRole,
    from_host: FleetHost,
    to_host: FleetHost,
    role_owned_refs: set[RoleEntryRef],
    target_tree: Mapping[str, Any],
    drain_then_activate: bool,
) -> list[str]:
    """Verify fleet-wide ``provides``/``requires`` continuity and return drain warnings."""
    findings: list[str] = []
    codes: list[str] = []
    warnings: list[str] = []

    src_present_services = set(_collect_source_service_bundles(from_host, role_owned_refs).keys())
    dst_present_services = {
        sid
        for kinds in target_tree.values()
        for sid, sdoc in (kinds.get("service") or {}).items()
        if isinstance(sdoc, dict) and sdoc.get("state") == "present"
    }
    activated_provides = _derive_activated_role_provides(
        role=role,
        from_host=from_host,
        to_host=to_host,
        src_present_services=src_present_services,
        dst_present_services=dst_present_services,
    )

    # Tokens provided per host BEFORE the move (host direct + active roles on that host).
    before_host_provides: dict[str, set[str]] = {
        hname: set(h.provides) for hname, h in fleet.hosts.items()
    }
    after_host_provides: dict[str, set[str]] = {
        hname: set(h.provides) for hname, h in fleet.hosts.items()
    }
    for rname, r in fleet.roles.items():
        before_host_provides[r.main].update(r.provides)
        if rname == role.name:
            after_host_provides[to_host.name].update(activated_provides)
        else:
            after_host_provides[r.main].update(r.provides)

    # Also auto-provide service names if site_model is attached.
    fleet_before_provides: set[str] = set().union(*before_host_provides.values())
    fleet_after_provides: set[str] = set().union(*after_host_provides.values())

    # 1. Check every `requires` on the moving role itself can be satisfied on to_host / surviving fleet.
    to_local_after = after_host_provides[to_host.name]
    for tok in sorted(role.requires):
        m = TOKEN.match(tok)
        kind = m.group(1) if m else "?"
        if kind in UNCHECKED_TOKEN_KINDS:
            continue
        if kind in HOST_LOCAL_TOKEN_KINDS:
            if tok not in to_local_after:
                findings.append(
                    f"role {role.name!r} requires host-local token {tok!r}, which "
                    f"destination host {to_host.name!r} does not provide"
                )
                codes.append("unsatisfied_requires")
        elif tok not in fleet_after_provides:
            findings.append(
                f"role {role.name!r} requires token {tok!r}, which no surviving host "
                f"in the fleet provides after moving to {to_host.name!r}"
            )
            codes.append("unsatisfied_requires")

    # 2. Check every host's direct `requires` and every other role's `requires`.
    #    - If a remaining role or direct service on from_host requires a HOST-LOCAL token
    #      that was ONLY provided by the departing role on from_host, refuse fail-closed!
    #    - If ANY host in the fleet had a satisfied `requires` before the move and loses
    #      its surviving fleet provider after the move, refuse fail-closed!
    from_local_before = before_host_provides[from_host.name]
    from_local_after = after_host_provides[from_host.name]

    role_only_tokens = set(role.provides) - from_local_after
    for hname, host in sorted(fleet.hosts.items()):
        host_reqs = set(host.requires)
        for rname, r in fleet.roles.items():
            if r.main == hname and rname != role.name:
                host_reqs.update(r.requires)
        for tok in sorted(host_reqs):
            m = TOKEN.match(tok)
            kind = m.group(1) if m else "?"
            if kind in UNCHECKED_TOKEN_KINDS:
                continue
            if hname == from_host.name and kind in HOST_LOCAL_TOKEN_KINDS:
                if tok in from_local_before and tok not in from_local_after:
                    findings.append(
                        f"departing host {from_host.name!r} retains a consumer requiring "
                        f"host-local token {tok!r}, which disappears when role {role.name!r} leaves"
                    )
                    codes.append("unsatisfied_requires")
                    continue
            if tok in fleet_before_provides and tok not in fleet_after_provides:
                findings.append(
                    f"host {hname!r} requires token {tok!r}, which loses its last surviving "
                    f"provider when role {role.name!r} moves from {from_host.name!r} to {to_host.name!r}"
                )
                codes.append("unsatisfied_requires")
            elif tok in role_only_tokens and drain_then_activate:
                warnings.append(
                    f"host {hname!r} consumes {tok!r} from role {role.name!r}; during "
                    f"drain-then-activate cutover it must buffer/retry locally (D37)"
                )

    # Sanity check: if role declares `provides` tokens, target_tree must activate present service(s).
    if role.provides and not dst_present_services:
        findings.append(
            f"role {role.name!r} declares provides {list(role.provides)} but "
            f"activates no present service on {to_host.name!r}"
        )
        codes.append("unsatisfied_requires")

    if findings:
        raise RoleMoveError(findings, codes=codes)
    return sorted(set(warnings))


def _check_non_weakening_coverage(
    *,
    host_name: str,
    baseline: dict[str, Any],
    proposed: dict[str, Any],
    minimum_domain_coverages: Mapping[str, str] = (),  # type: ignore[assignment]
) -> None:
    """Refuse fail-closed on ANY coverage retreat on ``host_name``."""
    findings: list[str] = []
    codes: list[str] = []

    base_domains = baseline.get("domains") or {}
    prop_domains = proposed.get("domains") or {}

    for dom_name, b_dom in sorted(base_domains.items()):
        old_cov = b_dom["coverage"] if isinstance(b_dom, dict) else "undeclared"
        p_dom = prop_domains.get(dom_name)
        new_cov = p_dom["coverage"] if isinstance(p_dom, dict) else "undeclared"
        if COVERAGE_RANK.get(new_cov, -1) < COVERAGE_RANK.get(old_cov, 0):
            findings.append(
                f"coverage retreat refused on host {host_name!r} domain {dom_name!r}: "
                f"{old_cov!r} -> {new_cov!r}"
            )
            codes.append("coverage_retreat")

    if isinstance(minimum_domain_coverages, Mapping):
        for dom_name, min_cov in sorted(minimum_domain_coverages.items()):
            p_dom = prop_domains.get(dom_name)
            new_cov = p_dom["coverage"] if isinstance(p_dom, dict) else "undeclared"
            if COVERAGE_RANK.get(new_cov, -1) < COVERAGE_RANK.get(min_cov, 0):
                findings.append(
                    f"coverage retreat refused on host {host_name!r} domain {dom_name!r}: "
                    f"role requires at least {min_cov!r} coverage, got {new_cov!r}"
                )
                codes.append("coverage_retreat")

    if findings:
        raise RoleMoveError(findings, codes=codes)


def _check_e3_and_shared_preservation(
    *,
    from_host: FleetHost,
    proposed_from_goal: dict[str, Any],
    exclusive_refs: set[RoleEntryRef],
    shared_refs: set[RoleEntryRef],
) -> None:
    """Enforce E3 (zero silent deletion) and shared-entry preservation on ``from_host``."""
    findings: list[str] = []
    codes: list[str] = []

    base_domains = from_host.goal_file.get("domains") or {}
    prop_domains = proposed_from_goal.get("domains") or {}

    # 1. Every previously-present tombstoneable entry (service, file, symlink) in baseline
    #    MUST NEVER silently vanish from proposed_from_goal (must remain present or become
    #    explicit {"state": "absent"}).
    for dom_name, b_dom in sorted(base_domains.items()):
        if dom_name == "device-trust" or not isinstance(b_dom, dict):
            continue
        b_entries = b_dom.get("entries") or {}
        p_entries = (prop_domains.get(dom_name) or {}).get("entries") or {}
        for kind in sorted(TOMBSTONEABLE_KINDS):
            b_map = b_entries.get(kind) or {}
            p_map = p_entries.get(kind) or {}
            for eid, bdoc in sorted(b_map.items()):
                if not isinstance(bdoc, dict) or bdoc.get("state") != "present":
                    continue
                if eid not in p_map:
                    findings.append(
                        f"E3 silent deletion refused on {from_host.name!r}: "
                        f"{dom_name}/{kind}/{eid!r} was deleted instead of tombstoned "
                        "with state='absent'"
                    )
                    codes.append("silent_deletion_e3")

    # 2. Every role-exclusive tombstoneable entry that was present MUST be tombstoned as absent.
    for ref in sorted(exclusive_refs, key=lambda r: r.as_key()):
        if ref.kind not in TOMBSTONEABLE_KINDS:
            continue
        b_entry = (
            (base_domains.get(ref.domain) or {})
            .get("entries", {})
            .get(ref.kind, {})
            .get(ref.entry_id)
        )
        if not isinstance(b_entry, dict) or b_entry.get("state") != "present":
            continue
        p_entry = (
            (prop_domains.get(ref.domain) or {})
            .get("entries", {})
            .get(ref.kind, {})
            .get(ref.entry_id)
        )
        if p_entry != {"state": "absent"}:
            findings.append(
                f"role-exclusive entry {ref.domain}/{ref.kind}/{ref.entry_id!r} on "
                f"{from_host.name!r} must be explicitly tombstoned as {{'state': 'absent'}}, "
                f"got {p_entry!r}"
            )
            codes.append("missing_tombstone_e3")

    # 3. Every shared entry on from_host MUST remain byte-identical to baseline (never tombstoned or removed).
    for ref in sorted(shared_refs, key=lambda r: r.as_key()):
        b_entry = (
            (base_domains.get(ref.domain) or {})
            .get("entries", {})
            .get(ref.kind, {})
            .get(ref.entry_id)
        )
        if not isinstance(b_entry, dict):
            continue
        p_entry = (
            (prop_domains.get(ref.domain) or {})
            .get("entries", {})
            .get(ref.kind, {})
            .get(ref.entry_id)
        )
        if p_entry != b_entry:
            findings.append(
                f"shared entry {ref.domain}/{ref.kind}/{ref.entry_id!r} on {from_host.name!r} "
                "is also owned by another remaining role and MUST NOT be tombstoned or altered"
            )
            codes.append("shared_entry_tombstoned")

    if findings:
        raise RoleMoveError(findings, codes=codes)


# ---------------------------------------------------------------------------
# Candidate Construction (Retire & Activate)
# ---------------------------------------------------------------------------


def _build_retire_goal_file(
    *,
    from_host: FleetHost,
    exclusive_refs: set[RoleEntryRef],
    shared_refs: set[RoleEntryRef],
    coverage_overrides: Mapping[str, str] | None = None,
) -> tuple[dict[str, Any], list[dict[str, str]], list[dict[str, str]], list[dict[str, str]]]:
    """Build ``from_host`` retire candidate goal file (E3 tombstones + shared preservation).

    Returns ``(proposed_goal, tombstoned, preserved_shared, removed_present_only)``.
    """
    proposed = copy.deepcopy(from_host.goal_file)
    domains = proposed["domains"]
    tombstoned: list[dict[str, str]] = []
    preserved_shared: list[dict[str, str]] = []
    removed_present_only: list[dict[str, str]] = []

    for ref in sorted(shared_refs, key=lambda r: r.as_key()):
        dom_obj = domains.get(ref.domain)
        if isinstance(dom_obj, dict) and ref.entry_id in (dom_obj.get("entries") or {}).get(ref.kind, {}):
            preserved_shared.append(ref.to_dict())

    # Step 1: Tombstone every role-exclusive tombstoneable entry (service, file, symlink).
    for ref in sorted(exclusive_refs, key=lambda r: r.as_key()):
        if ref.kind not in TOMBSTONEABLE_KINDS:
            continue
        dom_obj = domains.get(ref.domain)
        if not isinstance(dom_obj, dict):
            continue
        kmap = (dom_obj.get("entries") or {}).get(ref.kind)
        if isinstance(kmap, dict) and ref.entry_id in kmap:
            if kmap[ref.entry_id].get("state") == "present":
                kmap[ref.entry_id] = {"state": "absent"}
                tombstoned.append(ref.to_dict())

    # Step 2: Reconcile present-only kinds on from_host so the retiring goal file stays
    # 100% schema_lint-valid (keep unit-writers covering tombstones; keep interlocks
    # whose bundle still has >= 1 present service; remove orphaned interlocks/artifact-trees).
    for dom_name, dom_obj in sorted(domains.items()):
        if dom_name == "device-trust" or not isinstance(dom_obj, dict):
            continue
        entries = dom_obj.get("entries")
        if not isinstance(entries, dict):
            continue

        remaining_present_bundles: set[str] = set()
        remaining_service_ids: set[str] = set()
        for sid, sdoc in (entries.get("service") or {}).items():
            if isinstance(sdoc, dict):
                remaining_service_ids.add(sid)
                if sdoc.get("state") == "present" and isinstance(sdoc.get("bundle"), str):
                    remaining_present_bundles.add(sdoc["bundle"])

        remaining_referenced_trees: set[str] = set()
        for sdoc in (entries.get("symlink") or {}).values():
            if isinstance(sdoc, dict) and sdoc.get("state") == "present":
                target = sdoc.get("target")
                if isinstance(target, dict) and isinstance(target.get("tree"), str):
                    remaining_referenced_trees.add(target["tree"])

        # Interlocks: remove only if bundle has NO remaining present services on from_host.
        il_map = entries.get("interlock")
        if isinstance(il_map, dict):
            for iid in sorted(list(il_map.keys())):
                ref = RoleEntryRef(domain=dom_name, kind="interlock", entry_id=iid)
                if ref in shared_refs:
                    continue
                idoc = il_map[iid]
                bundle = idoc.get("bundle") if isinstance(idoc, dict) else None
                if bundle not in remaining_present_bundles and ref in exclusive_refs:
                    del il_map[iid]
                    removed_present_only.append(ref.to_dict())
            if not il_map:
                del entries["interlock"]

        # Artifact-trees: remove only if exclusive and no remaining present symlink references it.
        tree_map = entries.get("artifact-tree")
        if isinstance(tree_map, dict):
            for tid in sorted(list(tree_map.keys())):
                ref = RoleEntryRef(domain=dom_name, kind="artifact-tree", entry_id=tid)
                if ref in exclusive_refs and ref not in shared_refs and tid not in remaining_referenced_trees:
                    del tree_map[tid]
                    removed_present_only.append(ref.to_dict())
            if not tree_map:
                del entries["artifact-tree"]

        # Unit-writers: KEEP any unit-writer that covers ANY present or tombstoned service
        # (required by goal-file schema_lint so tombstones remain under a cfengine writer!).
        uw_map = entries.get("unit-writer")
        if isinstance(uw_map, dict):
            for wkey in sorted(list(uw_map.keys())):
                ref = RoleEntryRef(domain=dom_name, kind="unit-writer", entry_id=wkey)
                if ref not in exclusive_refs or ref in shared_refs:
                    continue
                covers_any = any(
                    _unit_writer_covers(from_host.supervisor, wkey, sid)
                    for sid in remaining_service_ids
                )
                if not covers_any:
                    del uw_map[wkey]
                    removed_present_only.append(ref.to_dict())
            if not uw_map:
                del entries["unit-writer"]

        # Unit-package / link-writer: remove only if exclusive and not shared.
        for pk_kind in ("unit-package", "link-writer"):
            pmap = entries.get(pk_kind)
            if isinstance(pmap, dict):
                for pid in sorted(list(pmap.keys())):
                    ref = RoleEntryRef(domain=dom_name, kind=pk_kind, entry_id=pid)
                    if ref in exclusive_refs and ref not in shared_refs:
                        del pmap[pid]
                        removed_present_only.append(ref.to_dict())
                if not pmap:
                    del entries[pk_kind]

        if not entries:
            del dom_obj["entries"]

    if coverage_overrides:
        for dom_name, cov in sorted(coverage_overrides.items()):
            if dom_name in domains and isinstance(domains[dom_name], dict):
                domains[dom_name]["coverage"] = cov

    return proposed, tombstoned, preserved_shared, removed_present_only


def _build_activate_goal_file(
    *,
    to_host: FleetHost,
    target_tree: Mapping[str, Mapping[str, Mapping[str, dict[str, Any]]]],
    source_coverages: Mapping[str, str],
    coverage_overrides: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    """Build ``to_host`` activation candidate goal file, refusing entry collisions."""
    proposed = copy.deepcopy(to_host.goal_file)
    domains = proposed["domains"]
    findings: list[str] = []
    codes: list[str] = []

    # Collect existing interlock defines_class & service/interlock id namespace on to_host.
    existing_defines_classes: dict[str, str] = {}
    existing_unit_writers: list[tuple[str, str, str]] = []  # (domain, key, writer)
    for dom_name, dom_obj in sorted(domains.items()):
        if dom_name == "device-trust" or not isinstance(dom_obj, dict):
            continue
        entries = dom_obj.get("entries") or {}
        for iid, idoc in (entries.get("interlock") or {}).items():
            if isinstance(idoc, dict) and isinstance(idoc.get("defines_class"), str):
                existing_defines_classes[idoc["defines_class"]] = iid
        for wkey, wdoc in (entries.get("unit-writer") or {}).items():
            if isinstance(wdoc, dict) and isinstance(wdoc.get("writer"), str):
                existing_unit_writers.append((dom_name, wkey, wdoc["writer"]))

    for dom_name, kinds in sorted(target_tree.items()):
        if dom_name not in domains:
            dom_cov = source_coverages.get(dom_name, "comprehensive")
            domains[dom_name] = {"coverage": dom_cov, "entries": {}}
        else:
            if "entries" not in domains[dom_name]:
                domains[dom_name]["entries"] = {}

        dom_entries = domains[dom_name]["entries"]

        # First handle unit-writer entries carefully so we don't emit overlapping keys
        # when to_host already has a covering cfengine key.
        for wkey, wdoc in sorted((kinds.get("unit-writer") or {}).items()):
            existing_wmap = dom_entries.setdefault("unit-writer", {})
            if wkey in existing_wmap:
                if existing_wmap[wkey] != wdoc:
                    findings.append(
                        f"unit-writer collision on {to_host.name!r} domain {dom_name!r} key {wkey!r}: "
                        f"existing {existing_wmap[wkey]!r} != incoming {wdoc!r}"
                    )
                    codes.append("entry_collision")
                continue
            overlaps = [
                (ed, ek, ew)
                for ed, ek, ew in existing_unit_writers
                if _unit_writer_keys_overlap(to_host.supervisor, ek, wkey)
            ]
            if overlaps:
                # If an existing same-domain cfengine writer strictly covers all services
                # covered by wkey, skip adding the redundant narrower key; otherwise refuse.
                incoming_svcs = [
                    sid
                    for sid in (kinds.get("service") or {})
                    if _unit_writer_covers(to_host.supervisor, wkey, sid)
                ]
                covered_by_existing_cf = bool(incoming_svcs) and all(
                    any(
                        ed == dom_name
                        and ew == "cfengine"
                        and _unit_writer_covers(to_host.supervisor, ek, sid)
                        for ed, ek, ew in overlaps
                    )
                    for sid in incoming_svcs
                )
                if not covered_by_existing_cf:
                    findings.append(
                        f"unit-writer key {wkey!r} overlaps existing key(s) "
                        f"{[ek for _, ek, _ in overlaps]} on {to_host.name!r}"
                    )
                    codes.append("entry_collision")
                    continue
            else:
                existing_wmap[wkey] = copy.deepcopy(wdoc)
                existing_unit_writers.append((dom_name, wkey, str(wdoc.get("writer"))))
            if not existing_wmap:
                del dom_entries["unit-writer"]

        # Apply all other kinds.
        for kind, emap in sorted(kinds.items()):
            if kind == "unit-writer":
                continue
            kmap = dom_entries.setdefault(kind, {})
            for eid, edoc in sorted(emap.items()):
                if eid in kmap:
                    existing = kmap[eid]
                    # Replacing an old absent tombstone on to_host with present is valid re-activation;
                    # colliding with a different present entry is conflict-as-error!
                    if existing.get("state") == "present" and existing != edoc:
                        findings.append(
                            f"entry collision on {to_host.name!r} {dom_name}/{kind}/{eid!r}: "
                            "destination already holds a different present entry"
                        )
                        codes.append("entry_collision")
                        continue
                if kind == "interlock":
                    dc = edoc.get("defines_class")
                    if (
                        isinstance(dc, str)
                        and dc in existing_defines_classes
                        and existing_defines_classes[dc] != eid
                    ):
                        findings.append(
                            f"interlock defines_class collision on {to_host.name!r}: "
                            f"{dc!r} already claimed by interlock {existing_defines_classes[dc]!r}"
                        )
                        codes.append("entry_collision")
                        continue
                    if isinstance(dc, str):
                        existing_defines_classes[dc] = eid
                kmap[eid] = copy.deepcopy(edoc)

        # Verify interlock/service ID disjointness (P-6.7).
        svc_ids = set((dom_entries.get("service") or {}).keys())
        il_ids = set((dom_entries.get("interlock") or {}).keys())
        id_clash = sorted(svc_ids & il_ids)
        if id_clash:
            findings.append(
                f"service/interlock id collision on {to_host.name!r} domain {dom_name!r}: {id_clash}"
            )
            codes.append("entry_collision")

    if coverage_overrides:
        for dom_name, cov in sorted(coverage_overrides.items()):
            if dom_name in domains and isinstance(domains[dom_name], dict):
                domains[dom_name]["coverage"] = cov

    # Verify comprehensive service entries on to_host have a covering cfengine unit-writer
    # (evaluated AFTER coverage_overrides so upgraded comprehensive domains are checked too).
    for dom_name in sorted(target_tree.keys()):
        if dom_name not in domains or not isinstance(domains[dom_name], dict):
            continue
        if domains[dom_name].get("coverage") != "comprehensive":
            continue
        dom_entries = domains[dom_name].get("entries") or {}
        wmap = dom_entries.get("unit-writer") or {}
        for sid, sdoc in sorted((dom_entries.get("service") or {}).items()):
            if not isinstance(sdoc, dict) or sdoc.get("state") != "present":
                continue
            covered = any(
                isinstance(wdoc, dict)
                and wdoc.get("writer") == "cfengine"
                and _unit_writer_covers(to_host.supervisor, wkey, sid)
                for wkey, wdoc in wmap.items()
            )
            if not covered:
                findings.append(
                    f"present service {sid!r} on comprehensive domain {dom_name!r} of "
                    f"{to_host.name!r} is not covered by any 'cfengine' unit-writer key"
                )
                codes.append("missing_unit_writer")

    if findings:
        raise RoleMoveError(findings, codes=codes)
    return proposed


def _summarize_host_candidate(
    *,
    host: FleetHost,
    role_action: str,
    proposed_goal_file: dict[str, Any],
    preserved_shared: list[dict[str, str]],
    schemas: Schemas,
) -> HostReleaseCandidate:
    """Build ``HostReleaseCandidate`` including diff, privilege flags, and schema validation."""
    # Never allow device-trust mutations.
    if host.goal_file.get("domains", {}).get("device-trust") != proposed_goal_file.get(
        "domains", {}
    ).get("device-trust"):
        raise RoleMoveError(
            [
                f"role move attempted to mutate 'device-trust' on {host.name!r}; "
                "peer-trust and trust-root updates must be applied separately by the operator"
            ],
            codes=("device_trust_mutation_forbidden",),
        )

    gf_findings, gf_codes = _validate_goal_file_structure(
        proposed_goal_file,
        expected_host_key=host.key,
        expected_supervisor=host.supervisor,
        label=f"host {host.name!r} proposed ({role_action})",
        schemas=schemas,
    )
    if gf_findings:
        raise RoleMoveError(gf_findings, codes=gf_codes)

    base_sha = canonical_sha256(host.goal_file)
    prop_sha = canonical_sha256(proposed_goal_file)
    diff_doc = compute_goal_diff(host.goal_file, proposed_goal_file)

    if diff_doc is not None:
        try:
            diff_errs = schemas.errors(GOAL_DIFF_SCHEMA, diff_doc)
        except SiteModelError as exc:
            raise RoleMoveError(
                [
                    f"host {host.name!r} cannot validate goal-diff against "
                    f"{GOAL_DIFF_SCHEMA}: {exc}"
                ],
                codes=("config_invalid", "missing_schemas"),
            ) from exc
        if diff_errs:
            raise RoleMoveError(
                [f"host {host.name!r} goal-diff schema violation: {e}" for e in diff_errs],
                codes=("invalid_goal_diff",),
            )

    tombstoned: list[dict[str, str]] = []
    added: list[dict[str, str]] = []
    modified: list[dict[str, str]] = []
    removed_present_only: list[dict[str, str]] = []
    priv_flags: list[PrivilegeFlag] = []

    if diff_doc is not None:
        for dom_name, kinds in sorted((diff_doc.get("hunks") or {}).items()):
            for kind, id_map in sorted(kinds.items()):
                for eid, hunk in sorted(id_map.items()):
                    old_e = hunk.get("old")
                    new_e = hunk.get("new")
                    ref_dict = {"domain": dom_name, "entry_id": eid, "kind": kind}
                    if old_e is None and new_e is not None:
                        added.append(ref_dict)
                    elif old_e is not None and new_e is None:
                        removed_present_only.append(ref_dict)
                    elif isinstance(new_e, dict) and new_e.get("state") == "absent":
                        tombstoned.append(ref_dict)
                    else:
                        modified.append(ref_dict)

                    pflag = _classify_entry_privilege(
                        host_name=host.name,
                        domain=dom_name,
                        kind=kind,
                        entry_id=eid,
                        old_entry=old_e,
                        new_entry=new_e,
                        goal_file_for_refs=proposed_goal_file,
                        baseline_goal_file=host.goal_file,
                    )
                    if pflag is not None:
                        priv_flags.append(pflag)

    cov_changes = copy.deepcopy(diff_doc.get("coverage_changes", {})) if diff_doc else {}
    local_yes = _extract_local_yes_required(host.goal_file)
    owner_consent_required = local_yes or any(
        f.requires_per_change_consent for f in priv_flags
    )

    summary = HostChangeSummary(
        host=host.name,
        role_action=role_action,
        tombstoned=tuple(tombstoned),
        added=tuple(added),
        modified=tuple(modified),
        preserved_shared=tuple(
            sorted(
                preserved_shared,
                key=lambda d: (d["domain"], d["kind"], d["entry_id"]),
            )
        ),
        removed_present_only=tuple(removed_present_only),
        coverage_changes=cov_changes,
    )
    return HostReleaseCandidate(
        host_name=host.name,
        host_key=host.key,
        platform=host.platform,
        supervisor=host.supervisor,
        baseline_sha256=base_sha,
        proposed_sha256=prop_sha,
        proposed_goal_file=proposed_goal_file,
        goal_diff=diff_doc,
        change_summary=summary,
        owner_consent_required=owner_consent_required,
        privilege_flags=tuple(
            sorted(
                priv_flags,
                key=lambda f: (f.host, f.domain, f.kind, f.entry_id, f.reason),
            )
        ),
    )


def _compute_peer_trust_advisories(
    *,
    fleet: FleetSnapshot,
    role: FleetRole,
    from_host: FleetHost,
    to_host: FleetHost,
) -> tuple[PeerTrustAdvisory, ...]:
    """Derive advisory-only peer-allowlist / device-trust follow-up steps (D38)."""
    advisories: list[PeerTrustAdvisory] = []
    role_tokens = set(role.provides)
    other_from_roles_tokens: set[str] = set()
    for rname, r in fleet.roles.items():
        if rname != role.name and r.main == from_host.name:
            other_from_roles_tokens.update(r.provides)

    # Identify peers that interact with this role: explicit peer_clients, role.peers,
    # hosts listing from_host/from_host.key in peer_allowlist, or hosts requiring role tokens.
    interested_peers: set[str] = set(role.peer_clients) | set(role.peers)
    for hname, host in sorted(fleet.hosts.items()):
        if hname in (from_host.name, to_host.name):
            continue
        if from_host.name in host.peer_allowlist or from_host.key in host.peer_allowlist:
            interested_peers.add(hname)
        if set(host.requires) & role_tokens:
            interested_peers.add(hname)

    for pname in sorted(interested_peers):
        if pname in (from_host.name, to_host.name):
            continue
        peer = fleet.hosts[pname]
        if to_host.name not in peer.peer_allowlist and to_host.key not in peer.peer_allowlist:
            advisories.append(
                PeerTrustAdvisory(
                    subject_host=peer.name,
                    action="allowlist_add_peer",
                    peer_host=to_host.name,
                    peer_key=to_host.key,
                    role_name=role.name,
                    reason=(
                        f"{peer.name} interacts with role {role.name!r}; add {to_host.name} "
                        f"({to_host.key}) to its peer allowlist via signed operator release"
                    ),
                )
            )
        if peer.name not in to_host.peer_allowlist and peer.key not in to_host.peer_allowlist:
            advisories.append(
                PeerTrustAdvisory(
                    subject_host=to_host.name,
                    action="allowlist_add_client",
                    peer_host=peer.name,
                    peer_key=peer.key,
                    role_name=role.name,
                    reason=(
                        f"destination {to_host.name} will serve role {role.name!r} for "
                        f"{peer.name}; add {peer.name} ({peer.key}) to {to_host.name}'s peer allowlist"
                    ),
                )
            )
        still_needs_from = bool(set(peer.requires) & other_from_roles_tokens)
        if (
            (from_host.name in peer.peer_allowlist or from_host.key in peer.peer_allowlist)
            and not still_needs_from
        ):
            advisories.append(
                PeerTrustAdvisory(
                    subject_host=peer.name,
                    action="allowlist_review_revoke_old_peer",
                    peer_host=from_host.name,
                    peer_key=from_host.key,
                    role_name=role.name,
                    reason=(
                        f"after cutover completes, review revoking retired host {from_host.name} "
                        f"({from_host.key}) from {peer.name}'s peer allowlist"
                    ),
                )
            )

    advisories.sort(
        key=lambda a: (a.subject_host, a.action, a.peer_host, a.role_name)
    )
    return tuple(advisories)


# ---------------------------------------------------------------------------
# Main Planner & Verifier Entrypoints
# ---------------------------------------------------------------------------


def _validate_coverage_overrides(
    target_coverage_overrides: Mapping[str, Mapping[str, str]] | None,
    *,
    from_host: str,
    to_host: str,
) -> dict[str, dict[str, str]]:
    """Validate optional ``target_coverage_overrides`` mapping fail-closed."""
    if target_coverage_overrides is None:
        return {}
    if not isinstance(target_coverage_overrides, Mapping):
        raise RoleMoveError(
            ["target_coverage_overrides must be a mapping host -> domain -> coverage"],
            codes=("invalid_argument",),
        )
    out: dict[str, dict[str, str]] = {}
    for hname, dom_map in sorted(target_coverage_overrides.items()):
        if not isinstance(hname, str) or hname not in (from_host, to_host):
            raise RoleMoveError(
                [
                    f"target_coverage_overrides references host {hname!r} outside "
                    f"move endpoints ({from_host!r}, {to_host!r})"
                ],
                codes=("invalid_argument",),
            )
        if not isinstance(dom_map, Mapping):
            raise RoleMoveError(
                [f"target_coverage_overrides[{hname!r}] must be a mapping domain -> coverage"],
                codes=("invalid_argument",),
            )
        parsed_doms: dict[str, str] = {}
        for dom, cov in sorted(dom_map.items()):
            if not isinstance(dom, str) or not IDENTIFIER_RE.match(dom):
                raise RoleMoveError(
                    [f"target_coverage_overrides[{hname!r}] has invalid domain {dom!r}"],
                    codes=("invalid_argument",),
                )
            if dom == "device-trust":
                raise RoleMoveError(
                    [f"target_coverage_overrides cannot alter 'device-trust' on {hname!r}"],
                    codes=("device_trust_mutation_forbidden",),
                )
            if not isinstance(cov, str) or cov not in VALID_GOAL_COVERAGES:
                raise RoleMoveError(
                    [
                        f"target_coverage_overrides[{hname!r}][{dom!r}] has invalid coverage {cov!r}"
                    ],
                    codes=("invalid_argument",),
                )
            parsed_doms[dom] = cov
        out[hname] = parsed_doms
    return out


def _check_third_host_exclusivity(
    *,
    fleet: FleetSnapshot,
    role: FleetRole,
    from_host_name: str,
    to_host_name: str,
    active_exclusive_refs: set[RoleEntryRef],
    active_supervisor: str,
) -> None:
    """Refuse a singleton move or convergence claim when a third host already runs an active copy."""
    for other_name, other_host in sorted(fleet.hosts.items()):
        if other_name in (from_host_name, to_host_name):
            continue
        other_owned, other_retained, _ = _collect_role_owned_refs_on_from_host(other_host, role)
        other_excl = other_owned - other_retained
        check_refs: set[RoleEntryRef] = {
            r for r in other_excl if r.kind in TOMBSTONEABLE_KINDS
        }
        if other_host.supervisor == active_supervisor:
            for ref in active_exclusive_refs:
                if ref.kind == "service":
                    check_refs.add(ref)
                elif ref.kind in TOMBSTONEABLE_KINDS and ref not in other_retained:
                    check_refs.add(ref)
        other_domains = other_host.goal_file.get("domains") or {}
        for ref in sorted(check_refs, key=lambda r: r.as_key()):
            cur = (
                (other_domains.get(ref.domain) or {})
                .get("entries", {})
                .get(ref.kind, {})
                .get(ref.entry_id)
            )
            if isinstance(cur, dict) and cur.get("state") == "present":
                raise RoleMoveError(
                    [
                        f"dual-active split-brain detected: singleton role {role.name!r} "
                        f"already has active present entry {ref.domain}/{ref.kind}/{ref.entry_id!r} "
                        f"on third host {other_name!r}"
                    ],
                    codes=("dual_active_detected",),
                )


def _check_source_absent_for_idempotent(
    *,
    src: FleetHost,
    dst: FleetHost,
    role: FleetRole,
    dst_owned: set[RoleEntryRef],
    dst_retained: set[RoleEntryRef],
    effective_singleton: bool,
) -> None:
    """Verify ``src`` has no active copy of ``role`` before confirming ``already_converged=True``."""
    src_owned, src_retained, _ = _collect_role_owned_refs_on_from_host(src, role)
    dst_excl = dst_owned - dst_retained
    src_domains = src.goal_file.get("domains") or {}

    if src.supervisor == dst.supervisor:
        check_refs: set[RoleEntryRef] = {
            r for r in (src_owned - src_retained) if r.kind in TOMBSTONEABLE_KINDS
        }
        for ref in dst_excl:
            if ref.kind == "service" and effective_singleton:
                check_refs.add(ref)
            elif ref.kind in TOMBSTONEABLE_KINDS and ref not in src_retained:
                check_refs.add(ref)
        for ref in sorted(check_refs, key=lambda r: r.as_key()):
            cur = (
                (src_domains.get(ref.domain) or {})
                .get("entries", {})
                .get(ref.kind, {})
                .get(ref.entry_id)
            )
            if isinstance(cur, dict) and cur.get("state") == "present":
                raise RoleMoveError(
                    [
                        f"dual-active split-brain detected: role {role.name!r} main is {dst.name!r} "
                        f"but {src.name!r} still has present exclusive entry "
                        f"{ref.domain}/{ref.kind}/{ref.entry_id!r}"
                    ],
                    codes=("dual_active_detected",),
                )
        return

    # Cross-supervisor idempotency: verify known source refs and fail closed if ownership
    # evidence is missing while unattributed present entries remain on src.
    for ref in sorted(src_owned - src_retained, key=lambda r: r.as_key()):
        if ref.kind not in TOMBSTONEABLE_KINDS:
            continue
        cur = (
            (src_domains.get(ref.domain) or {})
            .get("entries", {})
            .get(ref.kind, {})
            .get(ref.entry_id)
        )
        if isinstance(cur, dict) and cur.get("state") == "present":
            raise RoleMoveError(
                [
                    f"dual-active split-brain detected: role {role.name!r} main is {dst.name!r} "
                    f"but {src.name!r} still has present exclusive entry "
                    f"{ref.domain}/{ref.kind}/{ref.entry_id!r}"
                ],
                codes=("dual_active_detected",),
            )

    if not src_owned:
        unattributed_present: list[str] = []
        matched_service_present: list[str] = []
        for dom_name, dom_obj in sorted(src_domains.items()):
            if dom_name == "device-trust" or not isinstance(dom_obj, dict):
                continue
            entries = dom_obj.get("entries") or {}
            for kind in sorted(TOMBSTONEABLE_KINDS):
                for eid, edoc in sorted((entries.get(kind) or {}).items()):
                    if not isinstance(edoc, dict) or edoc.get("state") != "present":
                        continue
                    ref = RoleEntryRef(domain=dom_name, kind=kind, entry_id=eid)
                    if kind == "service" and (
                        eid in role.service_platforms
                        or eid in role.service_provides
                        or any(_service_id_matches_token(eid, tok) for tok in role.provides)
                    ):
                        matched_service_present.append(f"{dom_name}/{kind}/{eid!r}")
                    if ref not in src_retained:
                        unattributed_present.append(f"{dom_name}/{kind}/{eid!r}")
        if matched_service_present:
            raise RoleMoveError(
                [
                    f"dual-active split-brain detected: role {role.name!r} main is {dst.name!r} "
                    f"but {src.name!r} still has matching present service(s) "
                    f"{', '.join(matched_service_present)}"
                ],
                codes=("dual_active_detected",),
            )
        if unattributed_present:
            raise RoleMoveError(
                [
                    f"cannot confirm absence of cross-supervisor role {role.name!r} on "
                    f"{src.name!r}: missing source ownership metadata while unattributed present "
                    f"entry/entries remain ({', '.join(unattributed_present)})"
                ],
                codes=("missing_ownership_evidence", "not_converged"),
            )


def plan_role_move(
    fleet: FleetSnapshot,
    role_name: str,
    from_host: str,
    to_host: str,
    *,
    singleton: bool | None = None,
    transition_mode: str | None = None,
    allow_idempotent: bool = False,
    proposed_to_entries: Mapping[str, Any] | None = None,
    proposed_from_goal: dict[str, Any] | None = None,
    proposed_to_goal: dict[str, Any] | None = None,
    target_coverage_overrides: Mapping[str, Mapping[str, str]] | None = None,
    schemas: Schemas | None = None,
    tendcf_root: Path | None = None,
) -> RoleMovePlan:
    """Plan and verify a split-brain-safe Stage 9 role move from ``from_host`` to ``to_host``."""
    effective_schemas = (
        schemas if schemas is not None else _resolve_default_schemas(tendcf_root)
    )
    _validate_fleet(fleet, schemas=effective_schemas)

    if singleton is not None and not isinstance(singleton, bool):
        raise RoleMoveError(["singleton must be a boolean"], codes=("invalid_argument",))
    if transition_mode is not None and (
        not isinstance(transition_mode, str) or transition_mode not in VALID_TRANSITION_MODES
    ):
        raise RoleMoveError(
            [
                f"invalid transition_mode {transition_mode!r}; expected one of "
                f"{sorted(VALID_TRANSITION_MODES)}"
            ],
            codes=("invalid_transition_mode",),
        )

    if from_host == to_host:
        raise RoleMoveError(
            [f"from_host and to_host must be distinct (both were {from_host!r})"],
            codes=("same_host",),
        )
    if from_host not in fleet.hosts:
        raise RoleMoveError(
            [f"unknown source host {from_host!r}"], codes=("unknown_host",)
        )
    if to_host not in fleet.hosts:
        raise RoleMoveError(
            [f"unknown destination host {to_host!r}"], codes=("unknown_host",)
        )
    if role_name not in fleet.roles:
        raise RoleMoveError(
            [f"unknown role {role_name!r}"], codes=("unknown_role",)
        )

    src = fleet.hosts[from_host]
    dst = fleet.hosts[to_host]
    role = fleet.roles[role_name]

    if role.singleton is not None:
        if singleton is not None and singleton != role.singleton:
            raise RoleMoveError(
                [
                    f"role {role_name!r} declares singleton={role.singleton!r} in fleet, "
                    f"conflicting with requested singleton={singleton!r}"
                ],
                codes=(
                    ("singleton_policy_mismatch", "split_brain_mode_forbidden")
                    if role.singleton
                    else ("singleton_policy_mismatch",)
                ),
            )
        effective_singleton = role.singleton
    else:
        effective_singleton = True if singleton is None else singleton

    resolved_mode = (
        (
            TRANSITION_DRAIN_THEN_ACTIVATE
            if effective_singleton
            else TRANSITION_CUTOVER_PAIRED
        )
        if transition_mode is None
        else transition_mode
    )
    if effective_singleton and resolved_mode == TRANSITION_CUTOVER_PAIRED:
        raise RoleMoveError(
            [
                f"refusing transition_mode={TRANSITION_CUTOVER_PAIRED!r} for singleton role "
                f"{role_name!r}: activating {to_host!r} before retiring {from_host!r} would "
                "cause dual-active split-brain. Use 'drain-then-activate' for singletons."
            ],
            codes=("split_brain_mode_forbidden",),
        )

    validated_cov_overrides = _validate_coverage_overrides(
        target_coverage_overrides,
        from_host=from_host,
        to_host=to_host,
    )

    # Trust-tier floor check (roles.schema.json: consented device must never acquire higher role).
    if role.trust_tier_required is not None:
        dst_tier = _extract_host_trust_tier(dst.goal_file)
        if dst_tier is None or dst_tier not in TRUST_TIER_RANK:
            raise RoleMoveError(
                [f"destination host {dst.name!r} baseline missing valid trust_tier"],
                codes=("invalid_fleet",),
            )
        if TRUST_TIER_RANK[dst_tier] < TRUST_TIER_RANK[role.trust_tier_required]:
            raise RoleMoveError(
                [
                    f"destination host {dst.name!r} has trust_tier={dst_tier!r}, below "
                    f"role {role.name!r} requirement trust_tier_required={role.trust_tier_required!r}"
                ],
                codes=("trust_tier_insufficient",),
            )

    roles_data_patch: dict[str, Any] = {
        "apply_before_next_compile": role.main != to_host,
        "new_backups": [h for h in role.backups if h != to_host],
        "new_main": to_host,
        "old_backups": list(role.backups),
        "old_main": role.main,
        "peers": list(role.peers),
        "role": role_name,
    }

    # Explicit idempotency check when role.main is already to_host.
    if role.main == to_host:
        if not allow_idempotent:
            raise RoleMoveError(
                [
                    f"role {role_name!r} is already actively assigned to destination host {to_host!r}"
                ],
                codes=("role_already_active_on_to_host",),
            )
        dst_owned, dst_retained, dst_interlocks = _collect_role_owned_refs_on_from_host(dst, role)
        if not dst_owned:
            raise RoleMoveError(
                [
                    f"role {role_name!r} main is {to_host!r}, but {to_host!r} declares no active entries "
                    "for the role (not converged)"
                ],
                codes=("not_converged",),
            )
        for ref in sorted(dst_owned, key=lambda r: r.as_key()):
            cur = (
                (dst.goal_file.get("domains") or {})
                .get(ref.domain, {})
                .get("entries", {})
                .get(ref.kind, {})
                .get(ref.entry_id)
            )
            if not isinstance(cur, dict) or cur.get("state") != "present":
                raise RoleMoveError(
                    [
                        f"role {role_name!r} is not converged on {to_host!r}: "
                        f"{ref.domain}/{ref.kind}/{ref.entry_id!r} is not state='present'"
                    ],
                    codes=("not_converged",),
                )
        # Verify from_host has no active exclusive copy left (even when src lacks role_entries metadata).
        _check_source_absent_for_idempotent(
            src=src,
            dst=dst,
            role=role,
            dst_owned=dst_owned,
            dst_retained=dst_retained,
            effective_singleton=effective_singleton,
        )
        # Verify from_host is a credible prior holder (in backups/peers, listed in role_entries,
        # or carrying an explicit absent tombstone for at least one exclusive role ref).
        dst_exclusive = dst_owned - dst_retained
        src_domains_idem = src.goal_file.get("domains") or {}
        src_has_tombstone = any(
            isinstance(
                (src_domains_idem.get(ref.domain) or {})
                .get("entries", {})
                .get(ref.kind, {})
                .get(ref.entry_id),
                dict,
            )
            and (src_domains_idem.get(ref.domain) or {})
            .get("entries", {})
            .get(ref.kind, {})
            .get(ref.entry_id, {})
            .get("state")
            == "absent"
            for ref in dst_exclusive
        )
        if not (
            from_host in role.backups
            or from_host in role.peers
            or role_name in src.role_entries
            or src_has_tombstone
        ):
            raise RoleMoveError(
                [
                    f"source host {from_host!r} has no prior-holder evidence for role {role_name!r} "
                    "(not in role backups/peers, no role_entries, and no absent tombstone)"
                ],
                codes=("unrelated_from_host", "not_converged"),
            )
        if effective_singleton:
            _check_third_host_exclusivity(
                fleet=fleet,
                role=role,
                from_host_name=from_host,
                to_host_name=to_host,
                active_exclusive_refs=dst_exclusive,
                active_supervisor=dst.supervisor,
            )
        _verify_interlocks_intact(
            expected_interlocks=dst_interlocks,
            target_domains=dst.goal_file.get("domains") or {},
            role_name=role.name,
            to_host_name=dst.name,
        )
        idem_warnings: list[str] = []
        if role.singleton is None and not effective_singleton:
            idem_warnings.append(
                f"role {role_name!r} does not pin singleton=false in fleet; "
                "verify_role_move_plan requires expected_singleton=False / --no-singleton"
            )
        return _finalize_plan(
            role_name=role_name,
            from_host=from_host,
            to_host=to_host,
            singleton=effective_singleton,
            transition_mode=resolved_mode,
            split_brain_invariant=(
                "no_dual_active"
                if resolved_mode == TRANSITION_DRAIN_THEN_ACTIVATE
                else "zero_service_gap"
            ),
            already_converged=True,
            phases=(),
            interlocks_preserved=tuple(sorted(dst_interlocks)),
            peer_trust_advisories=(),
            privilege_flags=(),
            warnings=tuple(idem_warnings),
            roles_data_patch=roles_data_patch,
        )

    if role.main != from_host:
        raise RoleMoveError(
            [
                f"role {role_name!r} is not assigned to source host {from_host!r} "
                f"(current main is {role.main!r})"
            ],
            codes=("role_not_on_from_host",),
        )

    # Refuse if to_host ALREADY has active role entries for role_name (split-brain / duplicate).
    if role_name in dst.role_entries and dst.role_entries[role_name]:
        for ref in dst.role_entries[role_name]:
            cur = (
                (dst.goal_file.get("domains") or {})
                .get(ref.domain, {})
                .get("entries", {})
                .get(ref.kind, {})
                .get(ref.entry_id)
            )
            if isinstance(cur, dict) and cur.get("state") == "present":
                raise RoleMoveError(
                    [
                        f"role {role_name!r} already has active present entry "
                        f"{ref.domain}/{ref.kind}/{ref.entry_id!r} on destination host {to_host!r}"
                    ],
                    codes=("role_already_active_on_to_host",),
                )

    # Collect role-owned entries, shared entries, and interlocks on from_host.
    role_owned_refs, retained_other_roles_refs, role_interlocks = (
        _collect_role_owned_refs_on_from_host(src, role)
    )
    if not role_owned_refs:
        raise RoleMoveError(
            [
                f"role {role_name!r} has no declared entries on source host {from_host!r}; "
                "refusing empty role move"
            ],
            codes=("empty_role_entries",),
        )

    # Verify every declared role_owned_ref exists as present in from_host's baseline goal file.
    missing_from_baseline: list[str] = []
    for ref in sorted(role_owned_refs, key=lambda r: r.as_key()):
        cur = (
            (src.goal_file.get("domains") or {})
            .get(ref.domain, {})
            .get("entries", {})
            .get(ref.kind, {})
            .get(ref.entry_id)
        )
        if not isinstance(cur, dict) or cur.get("state") != "present":
            missing_from_baseline.append(
                f"source host {from_host!r} baseline is missing active entry "
                f"{ref.domain}/{ref.kind}/{ref.entry_id!r} for role {role_name!r}"
            )
    if missing_from_baseline:
        raise RoleMoveError(missing_from_baseline, codes=("stale_baseline",))

    shared_refs = role_owned_refs & retained_other_roles_refs
    exclusive_refs = role_owned_refs - shared_refs

    # Refuse a singleton move if any role-owned service stays active on from_host
    # (which would leave that service dual-active on from_host and to_host under no_dual_active).
    if effective_singleton:
        shared_services = sorted(
            (r for r in shared_refs if r.kind == "service"),
            key=lambda r: r.as_key(),
        )
        has_any_exclusive_tombstoneable = any(
            r.kind in TOMBSTONEABLE_KINDS for r in exclusive_refs
        )
        role_has_service = any(r.kind == "service" for r in role_owned_refs)
        has_exclusive_service = any(r.kind == "service" for r in exclusive_refs)
        if not has_any_exclusive_tombstoneable or (role_has_service and not has_exclusive_service):
            raise RoleMoveError(
                [
                    f"singleton role {role_name!r} cannot be retired from {from_host!r}: "
                    "every singleton service/entry is retained by a direct host declaration "
                    "or another role on the source host (Phase 1 cannot establish absence)"
                ],
                codes=("singleton_cannot_retire", "dual_active_detected"),
            )
        if shared_services:
            shared_desc = ", ".join(
                f"{r.domain}/{r.kind}/{r.entry_id}" for r in shared_services
            )
            raise RoleMoveError(
                [
                    f"singleton role {role_name!r} cannot satisfy no_dual_active: shared "
                    f"service(s) ({shared_desc}) remain active on {from_host!r} while "
                    f"activating on {to_host!r}. Split shared services or declare singleton=false."
                ],
                codes=("singleton_shared_service_dual_active", "dual_active_detected"),
            )
        _check_third_host_exclusivity(
            fleet=fleet,
            role=role,
            from_host_name=from_host,
            to_host_name=to_host,
            active_exclusive_refs=exclusive_refs,
            active_supervisor=src.supervisor,
        )

    # Resolve & validate target entries for to_host (supervisor/platform/nixos/interlock checks).
    target_tree, source_coverages, used_explicit_portable = (
        _resolve_target_entries_for_to_host(
            from_host=src,
            to_host=dst,
            role=role,
            role_owned_refs=role_owned_refs,
            role_interlocks=role_interlocks,
            proposed_to_entries=proposed_to_entries,
        )
    )

    # Check destination baseline for already-active copies of role entries even when
    # dst.role_entries[role_name] ownership metadata is omitted.
    dst_other_owned: set[RoleEntryRef] = set(dst.direct_entries)
    for rname, refs in sorted(dst.role_entries.items()):
        if rname != role.name:
            dst_other_owned.update(refs)
    dst_domains = dst.goal_file.get("domains") or {}
    for dom, kinds in sorted(target_tree.items()):
        for kind in sorted(TOMBSTONEABLE_KINDS):
            for eid in sorted(kinds.get(kind) or {}):
                tref = RoleEntryRef(domain=dom, kind=kind, entry_id=eid)
                existing = (
                    (dst_domains.get(dom) or {})
                    .get("entries", {})
                    .get(kind, {})
                    .get(eid)
                )
                if not isinstance(existing, dict) or existing.get("state") != "present":
                    continue
                if tref not in dst_other_owned or (
                    effective_singleton
                    and kind == "service"
                    and (tref in exclusive_refs or src.supervisor != dst.supervisor)
                ):
                    raise RoleMoveError(
                        [
                            f"role {role_name!r} already has active present entry "
                            f"{dom}/{kind}/{eid!r} in destination baseline on {to_host!r}"
                        ],
                        codes=("role_already_active_on_to_host", "dual_active_detected"),
                    )

    # Check fleet-wide provides/requires continuity.
    warnings = _check_provides_requires_continuity(
        fleet=fleet,
        role=role,
        from_host=src,
        to_host=dst,
        role_owned_refs=role_owned_refs,
        target_tree=target_tree,
        drain_then_activate=(resolved_mode == TRANSITION_DRAIN_THEN_ACTIVATE),
    )
    if role.singleton is None and not effective_singleton:
        warnings.append(
            f"role {role_name!r} does not pin singleton=false in fleet; "
            "verify_role_move_plan requires expected_singleton=False / --no-singleton"
        )

    # Build (or verify caller-supplied) retire candidate for from_host and activate candidate for to_host.
    from_cov_override = validated_cov_overrides.get(from_host)
    to_cov_override = validated_cov_overrides.get(to_host)

    computed_from_goal, _, preserved_shared, _ = _build_retire_goal_file(
        from_host=src,
        exclusive_refs=exclusive_refs,
        shared_refs=shared_refs,
        coverage_overrides=from_cov_override,
    )
    if proposed_from_goal is not None and not isinstance(proposed_from_goal, dict):
        raise RoleMoveError(
            ["proposed_from_goal must be a JSON object"], codes=("invalid_goal_file",)
        )
    if proposed_to_goal is not None and not isinstance(proposed_to_goal, dict):
        raise RoleMoveError(
            ["proposed_to_goal must be a JSON object"], codes=("invalid_goal_file",)
        )

    final_from_goal = (
        copy.deepcopy(proposed_from_goal)
        if proposed_from_goal is not None
        else computed_from_goal
    )

    computed_to_goal = _build_activate_goal_file(
        to_host=dst,
        target_tree=target_tree,
        source_coverages=source_coverages,
        coverage_overrides=to_cov_override,
    )
    final_to_goal = (
        copy.deepcopy(proposed_to_goal)
        if proposed_to_goal is not None
        else computed_to_goal
    )

    # Enforce E3 zero silent deletion & shared-entry preservation on final_from_goal.
    _check_e3_and_shared_preservation(
        from_host=src,
        proposed_from_goal=final_from_goal,
        exclusive_refs=exclusive_refs,
        shared_refs=shared_refs,
    )

    # Enforce interlock preservation & moved-service bundle binding on final_to_goal.
    source_service_bundles = _collect_source_service_bundles(src, role_owned_refs)
    final_to_domains = final_to_goal.get("domains") or {}
    role_final_to_domains: dict[str, dict[str, Any]] = {}
    for dom, kinds in sorted(target_tree.items()):
        dom_entries = (
            (final_to_domains.get(dom) or {}).get("entries")
            if isinstance(final_to_domains.get(dom), dict)
            else None
        )
        if not isinstance(dom_entries, dict):
            continue
        svc_bucket: dict[str, Any] = {}
        for sid in sorted(kinds.get("service") or {}):
            actual_svc = (dom_entries.get("service") or {}).get(sid)
            if isinstance(actual_svc, dict):
                svc_bucket[sid] = actual_svc
        if svc_bucket:
            role_final_to_domains[dom] = {"entries": {"service": svc_bucket}}
    _verify_interlocks_intact(
        expected_interlocks=role_interlocks,
        target_domains=final_to_domains,
        role_name=role.name,
        to_host_name=dst.name,
        source_service_bundles=source_service_bundles,
        role_target_domains=role_final_to_domains,
    )

    # Enforce non-weakening coverage on BOTH from_host and to_host.
    _check_non_weakening_coverage(
        host_name=src.name,
        baseline=src.goal_file,
        proposed=final_from_goal,
    )
    _check_non_weakening_coverage(
        host_name=dst.name,
        baseline=dst.goal_file,
        proposed=final_to_goal,
        minimum_domain_coverages=source_coverages,
    )

    # Never allow device-trust mutations on either host before checking exact candidate identity.
    for host_obj, candidate_goal in ((src, final_from_goal), (dst, final_to_goal)):
        if host_obj.goal_file.get("domains", {}).get("device-trust") != (
            candidate_goal.get("domains", {}).get("device-trust")
            if isinstance(candidate_goal, dict)
            else None
        ):
            raise RoleMoveError(
                [
                    f"role move attempted to mutate 'device-trust' on {host_obj.name!r}; "
                    "peer-trust and trust-root updates must be applied separately by the operator"
                ],
                codes=("device_trust_mutation_forbidden",),
            )

    # Enforce that final_to_goal actually activates every required role entry (never accepts an
    # unchanged destination baseline or omitted service, even for roles without interlocks).
    _verify_activation_entries_present(
        target_tree=target_tree,
        proposed_to_goal=final_to_goal,
        role_name=role.name,
        to_host_name=dst.name,
    )

    # Post-construction split-brain invariant verification: under drain-then-activate
    # (no_dual_active), NO role-owned service may be state='present' on BOTH endpoints.
    if resolved_mode == TRANSITION_DRAIN_THEN_ACTIVATE:
        from_doms_post = final_from_goal.get("domains") or {}
        to_doms_post = final_to_goal.get("domains") or {}
        for dom, kinds in sorted(target_tree.items()):
            for eid in sorted(kinds.get("service") or {}):
                f_ent = (
                    (from_doms_post.get(dom) or {})
                    .get("entries", {})
                    .get("service", {})
                    .get(eid)
                )
                t_ent = (
                    (to_doms_post.get(dom) or {})
                    .get("entries", {})
                    .get("service", {})
                    .get(eid)
                )
                if (
                    isinstance(f_ent, dict)
                    and f_ent.get("state") == "present"
                    and isinstance(t_ent, dict)
                    and t_ent.get("state") == "present"
                ):
                    raise RoleMoveError(
                        [
                            f"no_dual_active violated: {dom}/service/{eid!r} remains "
                            f"state='present' on both {src.name!r} and {dst.name!r}"
                        ],
                        codes=("dual_active_detected",),
                    )

    # When built from a live SiteModel with HostSpecs (without ad-hoc portable or coverage overrides),
    # cross-check that applying roles_data_patch and running compile_host matches our candidates
    # (with only Phase 1 explicit E3 absent tombstones added on from_host).
    if (
        fleet.site_model is not None
        and fleet.host_specs is not None
        and src.name in fleet.host_specs
        and dst.name in fleet.host_specs
        and not used_explicit_portable
        and not validated_cov_overrides
    ):
        edited_model = copy.deepcopy(fleet.site_model)
        edited_role = (edited_model.roles.data.get("roles") or {}).get(role_name)
        if isinstance(edited_role, dict):
            edited_role["main"] = to_host
            if isinstance(edited_role.get("backups"), list):
                edited_role["backups"] = [h for h in edited_role["backups"] if h != to_host]
        try:
            compiled_from = compile_host(
                edited_model,
                fleet.host_specs[src.name],
                schemas=effective_schemas,
                tendcf_root=tendcf_root,
            ).goal_file
            compiled_to = compile_host(
                edited_model,
                fleet.host_specs[dst.name],
                schemas=effective_schemas,
                tendcf_root=tendcf_root,
            ).goal_file
        except CompileError as exc:
            raise RoleMoveError(
                [f"post-patch SiteModel compile_host failed: {f}" for f in exc.findings],
                codes=("site_model_compile_mismatch",),
            ) from exc
        if final_to_goal != compiled_to:
            raise RoleMoveError(
                [
                    f"activate candidate for {dst.name!r} diverges from compile_host() "
                    f"after applying roles_data_patch (roles.{role_name}.main={to_host!r})"
                ],
                codes=("site_model_compile_mismatch",),
            )
        # Strip explicit Phase 1 E3 tombstones added by retire candidate (and supervision unit-writers
        # retained solely to keep those Phase 1 tombstones schema-valid) and compare to compiled_from.
        stripped_from = copy.deepcopy(final_from_goal)
        s_doms = stripped_from.get("domains") or {}
        c_doms = compiled_from.get("domains") or {}
        for ref in sorted(exclusive_refs, key=lambda r: r.as_key()):
            if ref.kind not in TOMBSTONEABLE_KINDS:
                continue
            dom_obj = s_doms.get(ref.domain)
            if not isinstance(dom_obj, dict):
                continue
            kmap = (dom_obj.get("entries") or {}).get(ref.kind)
            if isinstance(kmap, dict) and kmap.get(ref.entry_id) == {"state": "absent"}:
                del kmap[ref.entry_id]
                if not kmap and ref.kind not in (c_doms.get(ref.domain) or {}).get("entries", {}):
                    del dom_obj["entries"][ref.kind]
            if (
                ref.domain == SUPERVISION_DOMAIN
                and ref.domain not in c_doms
                and set((dom_obj.get("entries") or {}).keys()) <= {"unit-writer"}
            ):
                del s_doms[ref.domain]
            elif not dom_obj.get("entries") and ref.domain not in c_doms:
                del s_doms[ref.domain]
        if stripped_from != compiled_from:
            raise RoleMoveError(
                [
                    f"retire candidate for {src.name!r} (modulo Phase 1 E3 tombstones) diverges "
                    f"from compile_host() after applying roles_data_patch (roles.{role_name}.main={to_host!r})"
                ],
                codes=("site_model_compile_mismatch",),
            )

    # Refuse any caller-supplied proposed_from_goal / proposed_to_goal that diverges from the
    # deterministic planner candidates (no extra tombstones, mutated argv, or injected units).
    if proposed_from_goal is not None and final_from_goal != computed_from_goal:
        raise RoleMoveError(
            [
                f"supplied proposed_from_goal for {src.name!r} diverges from deterministic "
                f"retire candidate for role {role.name!r}"
            ],
            codes=("proposed_goal_mismatch",),
        )
    if proposed_to_goal is not None and final_to_goal != computed_to_goal:
        raise RoleMoveError(
            [
                f"supplied proposed_to_goal for {dst.name!r} diverges from deterministic "
                f"activate candidate for role {role.name!r}"
            ],
            codes=("proposed_goal_mismatch",),
        )

    # Build schema-validated release candidates for both hosts.
    retire_candidate = _summarize_host_candidate(
        host=src,
        role_action="retire",
        proposed_goal_file=final_from_goal,
        preserved_shared=preserved_shared,
        schemas=effective_schemas,
    )
    activate_candidate = _summarize_host_candidate(
        host=dst,
        role_action="activate",
        proposed_goal_file=final_to_goal,
        preserved_shared=[],
        schemas=effective_schemas,
    )

    # Assemble split-brain-safe ordered cutover phases.
    if resolved_mode == TRANSITION_DRAIN_THEN_ACTIVATE:
        split_brain_invariant = "no_dual_active"
        phase_1 = CutoverPhase(
            phase_number=1,
            action="retire",
            target_host=src.name,
            target_host_key=src.key,
            gated_on_phase=None,
            prerequisites=("baseline_verified_on_from_host",),
            completion_gates=(
                "from_host_owner_consent",
                "from_host_apply_attestation",
                "from_host_absence_confirmed",
            ),
            candidate=retire_candidate,
        )
        phase_2 = CutoverPhase(
            phase_number=2,
            action="activate",
            target_host=dst.name,
            target_host_key=dst.key,
            gated_on_phase=1,
            prerequisites=(
                f"phase_1_signed_apply_attestation:{src.key}:{retire_candidate.proposed_sha256}",
                "phase_1_absence_confirmed",
            ),
            completion_gates=(
                "to_host_owner_consent",
                "to_host_apply_attestation",
                "to_host_health_confirmed",
            ),
            candidate=activate_candidate,
        )
    else:
        split_brain_invariant = "zero_service_gap"
        phase_1 = CutoverPhase(
            phase_number=1,
            action="activate",
            target_host=dst.name,
            target_host_key=dst.key,
            gated_on_phase=None,
            prerequisites=("baseline_verified_on_to_host",),
            completion_gates=(
                "to_host_owner_consent",
                "to_host_apply_attestation",
                "to_host_health_confirmed",
            ),
            candidate=activate_candidate,
        )
        phase_2 = CutoverPhase(
            phase_number=2,
            action="retire",
            target_host=src.name,
            target_host_key=src.key,
            gated_on_phase=1,
            prerequisites=(
                f"phase_1_signed_apply_attestation:{dst.key}:{activate_candidate.proposed_sha256}",
                "phase_1_health_confirmed",
            ),
            completion_gates=(
                "from_host_owner_consent",
                "from_host_apply_attestation",
                "from_host_absence_confirmed",
            ),
            candidate=retire_candidate,
        )

    peer_advisories = _compute_peer_trust_advisories(
        fleet=fleet, role=role, from_host=src, to_host=dst
    )
    all_priv_flags = tuple(
        sorted(
            (*retire_candidate.privilege_flags, *activate_candidate.privilege_flags),
            key=lambda f: (f.host, f.domain, f.kind, f.entry_id, f.reason),
        )
    )

    return _finalize_plan(
        role_name=role_name,
        from_host=from_host,
        to_host=to_host,
        singleton=effective_singleton,
        transition_mode=resolved_mode,
        split_brain_invariant=split_brain_invariant,
        already_converged=False,
        phases=(phase_1, phase_2),
        interlocks_preserved=tuple(sorted(role_interlocks)),
        peer_trust_advisories=peer_advisories,
        privilege_flags=all_priv_flags,
        warnings=tuple(warnings),
        roles_data_patch=roles_data_patch,
        portable_to_entries=(
            copy.deepcopy(target_tree) if used_explicit_portable else None
        ),
    )


def _finalize_plan(
    *,
    role_name: str,
    from_host: str,
    to_host: str,
    singleton: bool,
    transition_mode: str,
    split_brain_invariant: str,
    already_converged: bool,
    phases: tuple[CutoverPhase, ...],
    interlocks_preserved: tuple[str, ...],
    peer_trust_advisories: tuple[PeerTrustAdvisory, ...],
    privilege_flags: tuple[PrivilegeFlag, ...],
    warnings: tuple[str, ...],
    roles_data_patch: Mapping[str, Any],
    portable_to_entries: Mapping[str, Mapping[str, Mapping[str, dict[str, Any]]]] | None = None,
) -> RoleMovePlan:
    body: dict[str, Any] = {
        "already_converged": already_converged,
        "from_host": from_host,
        "interlocks_preserved": list(interlocks_preserved),
        "peer_trust_advisories": [a.to_dict() for a in peer_trust_advisories],
        "phases": [p.to_dict() for p in phases],
        "plan_schema_version": PLAN_SCHEMA_VERSION,
        "privilege_flags": [f.to_dict() for f in privilege_flags],
        "role_name": role_name,
        "roles_data_patch": copy.deepcopy(dict(roles_data_patch)),
        "singleton": singleton,
        "split_brain_invariant": split_brain_invariant,
        "to_host": to_host,
        "transition_mode": transition_mode,
        "warnings": list(warnings),
    }
    if portable_to_entries is not None:
        body["portable_to_entries"] = copy.deepcopy(dict(portable_to_entries))
    digest = canonical_sha256(body)
    full_doc = dict(body)
    full_doc["plan_sha256"] = digest
    raw_bytes = canonical_json_bytes(full_doc)
    if len(raw_bytes) > MAX_PLAN_OUTPUT_BYTES:
        raise RoleMoveError(
            [
                f"generated canonical plan ({len(raw_bytes)} bytes) exceeds maximum "
                f"verifiable plan size of {MAX_PLAN_OUTPUT_BYTES} bytes"
            ],
            codes=("plan_too_large",),
        )
    return RoleMovePlan(
        plan_schema_version=PLAN_SCHEMA_VERSION,
        role_name=role_name,
        from_host=from_host,
        to_host=to_host,
        singleton=singleton,
        transition_mode=transition_mode,
        split_brain_invariant=split_brain_invariant,
        already_converged=already_converged,
        phases=phases,
        interlocks_preserved=interlocks_preserved,
        peer_trust_advisories=peer_trust_advisories,
        privilege_flags=privilege_flags,
        warnings=warnings,
        plan_sha256=digest,
        canonical_json=raw_bytes,
        roles_data_patch=copy.deepcopy(dict(roles_data_patch)),
        portable_to_entries=(
            copy.deepcopy(dict(portable_to_entries))
            if portable_to_entries is not None
            else None
        ),
    )


def verify_role_move_plan(
    fleet: FleetSnapshot,
    plan_doc: dict[str, Any],
    *,
    expected_singleton: bool | None = None,
    proposed_to_entries: Mapping[str, Any] | None = None,
    allow_inline_portable_mapping: bool = False,
    target_coverage_overrides: Mapping[str, Mapping[str, str]] | None = None,
    schemas: Schemas | None = None,
    tendcf_root: Path | None = None,
) -> str:
    """Verify a serialized ``RoleMovePlan`` fail-closed against ``fleet`` and return ``plan_sha256``.

    Recomputes the plan independently from ``fleet`` (never adopting untrusted
    ``proposed_goal_file``, ``singleton`` policy, or unverified inline portable
    mappings from ``plan_doc``) and checks byte-identity against the deterministic
    planner output.
    """
    effective_schemas = (
        schemas if schemas is not None else _resolve_default_schemas(tendcf_root)
    )
    if expected_singleton is not None and not isinstance(expected_singleton, bool):
        raise RoleMoveError(
            ["expected_singleton must be a boolean"], codes=("invalid_argument",)
        )
    if not isinstance(plan_doc, dict):
        raise RoleMoveError(["plan document must be a JSON object"], codes=("invalid_plan",))

    claimed_sha = plan_doc.get("plan_sha256")
    if not isinstance(claimed_sha, str) or not SHA256_RE.match(claimed_sha):
        raise RoleMoveError(
            [f"plan missing valid sha256 plan_sha256: {claimed_sha!r}"],
            codes=("plan_digest_mismatch",),
        )

    body = {k: v for k, v in plan_doc.items() if k != "plan_sha256"}
    actual_sha = canonical_sha256(body)
    if actual_sha != claimed_sha:
        raise RoleMoveError(
            [f"plan_sha256 mismatch: claimed {claimed_sha}, computed {actual_sha}"],
            codes=("plan_digest_mismatch",),
        )

    psv = plan_doc.get("plan_schema_version")
    if isinstance(psv, bool) or psv != PLAN_SCHEMA_VERSION:
        raise RoleMoveError(
            [f"unsupported plan_schema_version {psv!r}"], codes=("invalid_plan",)
        )

    role_name = plan_doc.get("role_name")
    from_host = plan_doc.get("from_host")
    to_host = plan_doc.get("to_host")
    singleton = plan_doc.get("singleton")
    transition_mode = plan_doc.get("transition_mode")
    already_converged = plan_doc.get("already_converged")
    phases = plan_doc.get("phases")
    if not (
        isinstance(role_name, str)
        and isinstance(from_host, str)
        and isinstance(to_host, str)
        and isinstance(singleton, bool)
        and isinstance(transition_mode, str)
        and isinstance(already_converged, bool)
        and isinstance(phases, list)
    ):
        raise RoleMoveError(["plan header fields have invalid types"], codes=("invalid_plan",))

    # Extract proposed goals from phases and verify phase order explicitly.
    proposed_from: dict[str, Any] | None = None
    proposed_to: dict[str, Any] | None = None

    if already_converged:
        if phases:
            raise RoleMoveError(
                ["already_converged plan must have an empty phases list"],
                codes=("invalid_phase_order",),
            )
    else:
        if len(phases) != 2:
            raise RoleMoveError(
                [f"non-converged plan must have exactly 2 phases, got {len(phases)}"],
                codes=("invalid_phase_order",),
            )
        p1, p2 = phases[0], phases[1]
        if not isinstance(p1, dict) or not isinstance(p2, dict):
            raise RoleMoveError(["phase entries must be objects"], codes=("invalid_plan",))
        if p1.get("phase_number") != 1 or p2.get("phase_number") != 2:
            raise RoleMoveError(
                ["phases must be numbered 1 then 2"], codes=("invalid_phase_order",)
            )
        if p1.get("gated_on_phase") is not None or p2.get("gated_on_phase") != 1:
            raise RoleMoveError(
                ["phase 2 must be gated_on_phase=1 and phase 1 must have gated_on_phase=null"],
                codes=("invalid_phase_order",),
            )

        c1 = p1.get("candidate")
        c2 = p2.get("candidate")
        if transition_mode == TRANSITION_DRAIN_THEN_ACTIVATE:
            if not (
                p1.get("action") == "retire"
                and p1.get("target_host") == from_host
                and p2.get("action") == "activate"
                and p2.get("target_host") == to_host
            ):
                raise RoleMoveError(
                    [
                        "drain-then-activate requires Phase 1 retire(from_host) "
                        "followed by Phase 2 activate(to_host)"
                    ],
                    codes=("invalid_phase_order",),
                )
            if not isinstance(c1, dict) or not isinstance(c2, dict):
                raise RoleMoveError(
                    ["phase candidates must be JSON objects"], codes=("invalid_plan",)
                )
            proposed_from = c1.get("proposed_goal_file")
            proposed_to = c2.get("proposed_goal_file")
        elif transition_mode == TRANSITION_CUTOVER_PAIRED:
            if singleton:
                raise RoleMoveError(
                    ["singleton role cannot use cutover-paired"],
                    codes=("split_brain_mode_forbidden",),
                )
            if not (
                p1.get("action") == "activate"
                and p1.get("target_host") == to_host
                and p2.get("action") == "retire"
                and p2.get("target_host") == from_host
            ):
                raise RoleMoveError(
                    [
                        "cutover-paired requires Phase 1 activate(to_host) "
                        "followed by Phase 2 retire(from_host)"
                    ],
                    codes=("invalid_phase_order",),
                )
            if not isinstance(c1, dict) or not isinstance(c2, dict):
                raise RoleMoveError(
                    ["phase candidates must be JSON objects"], codes=("invalid_plan",)
                )
            proposed_to = c1.get("proposed_goal_file")
            proposed_from = c2.get("proposed_goal_file")
        else:
            raise RoleMoveError(
                [f"invalid transition_mode {transition_mode!r}"],
                codes=("invalid_transition_mode",),
            )
        if not isinstance(proposed_from, dict) or not isinstance(proposed_to, dict):
            raise RoleMoveError(
                ["phase candidates must carry object proposed_goal_file documents"],
                codes=("invalid_plan",),
            )

    # Validate fleet and derive trusted singleton policy from trusted input ONLY
    # (never trusting plan_doc["singleton"]). Fail closed to singleton=True when
    # neither the fleet role nor the verifier caller declares statelessness.
    _validate_fleet(fleet, schemas=effective_schemas)
    if role_name not in fleet.roles:
        raise RoleMoveError([f"unknown role {role_name!r}"], codes=("unknown_role",))
    role_obj = fleet.roles[role_name]
    if expected_singleton is not None:
        if role_obj.singleton is not None and role_obj.singleton != expected_singleton:
            raise RoleMoveError(
                [
                    f"role {role_name!r} declares singleton={role_obj.singleton!r} in fleet, "
                    f"conflicting with expected_singleton={expected_singleton!r}"
                ],
                codes=(
                    ("singleton_policy_mismatch", "split_brain_mode_forbidden")
                    if role_obj.singleton
                    else ("singleton_policy_mismatch",)
                ),
            )
        trusted_singleton = expected_singleton
    elif role_obj.singleton is not None:
        trusted_singleton = role_obj.singleton
    else:
        trusted_singleton = True

    if singleton != trusted_singleton:
        raise RoleMoveError(
            [
                f"plan claims singleton={singleton!r} for role {role_name!r}, but trusted "
                f"policy requires singleton={trusted_singleton!r} (declare singleton=False in "
                "fleet or pass expected_singleton=False / --no-singleton for stateless roles)"
            ],
            codes=(
                ("singleton_policy_mismatch", "split_brain_mode_forbidden")
                if trusted_singleton
                else ("singleton_policy_mismatch",)
            ),
        )
    if trusted_singleton and transition_mode == TRANSITION_CUTOVER_PAIRED:
        raise RoleMoveError(
            ["singleton role cannot use cutover-paired"],
            codes=("split_brain_mode_forbidden",),
        )

    # Validate explicit cross-supervisor portable mapping when present in plan_doc.
    effective_portable: Mapping[str, Any] | None = proposed_to_entries
    if "portable_to_entries" in plan_doc:
        if already_converged:
            raise RoleMoveError(
                ["already_converged plan must not carry portable_to_entries"],
                codes=("invalid_plan",),
            )
        raw_portable = plan_doc["portable_to_entries"]
        if not isinstance(raw_portable, dict) or not raw_portable:
            raise RoleMoveError(
                ["plan portable_to_entries must be a non-empty mapping"],
                codes=("invalid_plan",),
            )
        plan_portable = _validate_entries_tree(
            raw_portable, label="plan.portable_to_entries"
        )
        if from_host in fleet.hosts and to_host in fleet.hosts:
            src_host = fleet.hosts[from_host]
            dst_host = fleet.hosts[to_host]
            if (
                src_host.supervisor == dst_host.supervisor
                or dst_host.supervisor in role_obj.supervisor_entries
            ):
                raise RoleMoveError(
                    [
                        f"plan carries unexpected portable_to_entries for role {role_name!r} "
                        f"({from_host} -> {to_host}); fleet already defines target entries"
                    ],
                    codes=("unexpected_portable_mapping", "plan_content_mismatch"),
                )
        if proposed_to_entries is not None:
            caller_portable = _validate_entries_tree(
                proposed_to_entries, label="proposed_to_entries"
            )
            if plan_portable != caller_portable:
                raise RoleMoveError(
                    [
                        "plan portable_to_entries does not match caller-supplied "
                        "proposed_to_entries"
                    ],
                    codes=("plan_content_mismatch",),
                )
            effective_portable = caller_portable
        elif not allow_inline_portable_mapping:
            raise RoleMoveError(
                [
                    "plan carries out-of-band portable_to_entries not declared in fleet; "
                    "pass --portable-entries / proposed_to_entries to verify against a trusted mapping"
                ],
                codes=("portable_mapping_untrusted",),
            )
        else:
            effective_portable = plan_portable

    # Independently recompute the unique deterministic plan from fleet (NEVER feeding
    # untrusted proposed_from / proposed_to goal files or untrusted singleton policy).
    recomputed = plan_role_move(
        fleet,
        role_name,
        from_host,
        to_host,
        singleton=trusted_singleton,
        transition_mode=transition_mode,
        allow_idempotent=already_converged,
        proposed_to_entries=effective_portable,
        target_coverage_overrides=target_coverage_overrides,
        schemas=effective_schemas,
        tendcf_root=tendcf_root,
    )

    if not already_converged:
        if transition_mode == TRANSITION_DRAIN_THEN_ACTIVATE:
            expected_from = recomputed.phases[0].candidate.proposed_goal_file
            expected_to = recomputed.phases[1].candidate.proposed_goal_file
        else:
            expected_to = recomputed.phases[0].candidate.proposed_goal_file
            expected_from = recomputed.phases[1].candidate.proposed_goal_file
        if proposed_from != expected_from:
            raise RoleMoveError(
                [
                    f"plan proposed_goal_file for {from_host!r} diverges from deterministic "
                    "planner retire candidate"
                ],
                codes=("plan_content_mismatch",),
            )
        if proposed_to != expected_to:
            raise RoleMoveError(
                [
                    f"plan proposed_goal_file for {to_host!r} diverges from deterministic "
                    "planner activate candidate"
                ],
                codes=("plan_content_mismatch",),
            )

    if (
        recomputed.plan_sha256 != claimed_sha
        or canonical_json_bytes(plan_doc) != recomputed.canonical_json
    ):
        raise RoleMoveError(
            [
                f"plan content does not match deterministic planner output "
                f"(plan has {claimed_sha}, verified planner expects {recomputed.plan_sha256})"
            ],
            codes=("plan_content_mismatch",),
        )
    return actual_sha


# ---------------------------------------------------------------------------
# CLI (`python -m tendcf.role_move plan|verify ...`)
# ---------------------------------------------------------------------------


def _parse_coverage_overrides_cli(
    specs: list[str] | None,
) -> dict[str, dict[str, str]] | None:
    """Parse repeatable ``--coverage-override HOST:DOMAIN=COVERAGE`` CLI flags."""
    if not specs:
        return None
    out: dict[str, dict[str, str]] = {}
    for spec in specs:
        if ":" not in spec or "=" not in spec:
            raise RoleMoveError(
                [
                    f"invalid --coverage-override {spec!r}; expected HOST:DOMAIN=COVERAGE"
                ],
                codes=("invalid_argument",),
            )
        host_part, rest = spec.split(":", 1)
        if "=" not in rest:
            raise RoleMoveError(
                [
                    f"invalid --coverage-override {spec!r}; expected HOST:DOMAIN=COVERAGE"
                ],
                codes=("invalid_argument",),
            )
        dom_part, cov_part = rest.split("=", 1)
        if not host_part or not dom_part or not cov_part:
            raise RoleMoveError(
                [
                    f"invalid --coverage-override {spec!r}; expected HOST:DOMAIN=COVERAGE"
                ],
                codes=("invalid_argument",),
            )
        host_map = out.setdefault(host_part, {})
        if dom_part in host_map:
            raise RoleMoveError(
                [
                    f"duplicate --coverage-override for host {host_part!r} domain {dom_part!r}"
                ],
                codes=("invalid_argument",),
            )
        host_map[dom_part] = cov_part
    return out


def _build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m tendcf.role_move",
        description="Stage 9 / D33 / D50 fleet role-move planner and split-brain verifier.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    plan_cmd = sub.add_parser(
        "plan",
        help="Plan a split-brain-safe fleet role migration and emit canonical JSON.",
    )
    plan_cmd.add_argument("--fleet", required=True, help="Path to fleet snapshot JSON file.")
    plan_cmd.add_argument("--role", required=True, help="Target role name to move.")
    plan_cmd.add_argument("--from-host", required=True, help="Current host holding the role.")
    plan_cmd.add_argument("--to-host", required=True, help="Destination host for the role.")
    plan_cmd.add_argument(
        "--singleton",
        action=argparse.BooleanOptionalAction,
        default=None,
        help="Whether the role is a singleton (default: fleet role.singleton if set, else --singleton).",
    )
    plan_cmd.add_argument(
        "--transition-mode",
        choices=sorted(VALID_TRANSITION_MODES),
        default=None,
        help="Cutover ordering ('drain-then-activate' or 'cutover-paired').",
    )
    plan_cmd.add_argument(
        "--allow-idempotent",
        action="store_true",
        help="Permit a no-op plan when role is already converged on --to-host.",
    )
    plan_cmd.add_argument(
        "--portable-entries",
        default=None,
        help="Optional JSON file carrying explicit cross-supervisor portable target entries.",
    )
    plan_cmd.add_argument(
        "--coverage-override",
        action="append",
        default=None,
        help="Optional trusted coverage override in HOST:DOMAIN=COVERAGE form (repeatable).",
    )
    plan_cmd.add_argument(
        "--tendcf",
        default=None,
        help="Optional path to tendcf checkout for JSON Schema validation.",
    )
    plan_cmd.add_argument(
        "-o",
        "--output",
        default=None,
        help="Write output JSON to file instead of stdout.",
    )
    plan_cmd.add_argument(
        "--canonical",
        action="store_true",
        help="Emit compact RFC 8785 canonical JSON bytes.",
    )

    verify_cmd = sub.add_parser(
        "verify",
        help="Verify a serialized RoleMovePlan JSON against a fleet snapshot fail-closed.",
    )
    verify_cmd.add_argument("--fleet", required=True, help="Path to fleet snapshot JSON file.")
    verify_cmd.add_argument("--plan", required=True, help="Path to serialized plan JSON file.")
    verify_cmd.add_argument(
        "--singleton",
        action=argparse.BooleanOptionalAction,
        default=None,
        help="Trusted singleton policy for the role (default: fleet role.singleton if set, else --singleton).",
    )
    verify_cmd.add_argument(
        "--portable-entries",
        default=None,
        help="Optional JSON file carrying trusted cross-supervisor portable target entries.",
    )
    verify_cmd.add_argument(
        "--coverage-override",
        action="append",
        default=None,
        help="Optional trusted coverage override in HOST:DOMAIN=COVERAGE form (repeatable).",
    )
    verify_cmd.add_argument(
        "--tendcf",
        default=None,
        help="Optional path to tendcf checkout for JSON Schema validation.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _build_arg_parser()
    args = parser.parse_args(argv)
    tendcf_root = (
        Path(args.tendcf).expanduser().resolve(strict=False)
        if args.tendcf
        else None
    )
    try:
        schemas = _resolve_default_schemas(tendcf_root)
    except (SiteModelError, RoleMoveError) as exc:
        print(f"tendcf role-move: ERROR: {exc}", file=sys.stderr)
        return 2

    try:
        fleet = load_fleet_file(Path(args.fleet), schemas=schemas)
        portable_entries: dict[str, Any] | None = None
        if args.portable_entries:
            raw_portable = _read_regular_file_bounded(
                Path(args.portable_entries), label="portable target entries"
            )
            parsed_portable = _strict_json_loads(
                raw_portable, label="portable target entries"
            )
            if not isinstance(parsed_portable, dict):
                raise RoleMoveError(
                    ["portable target entries must be a JSON object"],
                    codes=("invalid_fleet",),
                )
            portable_entries = parsed_portable
        cov_overrides = _parse_coverage_overrides_cli(args.coverage_override)

        if args.command == "plan":
            plan = plan_role_move(
                fleet,
                args.role,
                args.from_host,
                args.to_host,
                singleton=args.singleton,
                transition_mode=args.transition_mode,
                allow_idempotent=args.allow_idempotent,
                proposed_to_entries=portable_entries,
                target_coverage_overrides=cov_overrides,
                schemas=schemas,
                tendcf_root=tendcf_root,
            )
            if args.canonical:
                payload_bytes = plan.canonical_json
            else:
                payload_bytes = (
                    json.dumps(plan.to_dict(), indent=2, sort_keys=True) + "\n"
                ).encode("utf-8")
            if len(payload_bytes) > MAX_PLAN_OUTPUT_BYTES:
                raise RoleMoveError(
                    [
                        f"serialized plan ({len(payload_bytes)} bytes) exceeds maximum "
                        f"verifiable plan size of {MAX_PLAN_OUTPUT_BYTES} bytes"
                    ],
                    codes=("plan_too_large",),
                )
            if args.output:
                _write_output_file_atomic(Path(args.output), payload_bytes)
            else:
                sys.stdout.buffer.write(payload_bytes)
            return 0

        if args.command == "verify":
            raw_plan = _read_regular_file_bounded(Path(args.plan), label="role-move plan")
            plan_doc = _strict_json_loads(raw_plan, label="role-move plan")
            digest = verify_role_move_plan(
                fleet,
                plan_doc,
                expected_singleton=args.singleton,
                proposed_to_entries=portable_entries,
                allow_inline_portable_mapping=False,
                target_coverage_overrides=cov_overrides,
                schemas=schemas,
                tendcf_root=tendcf_root,
            )
            print(f"VERIFIED role-move plan {digest}")
            return 0
    except RoleMoveError as exc:
        for finding in exc.findings:
            print(f"tendcf role-move: REFUSED: {finding}", file=sys.stderr)
        return 1
    except OSError as exc:
        print(f"tendcf role-move: ERROR: {exc}", file=sys.stderr)
        return 2
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
