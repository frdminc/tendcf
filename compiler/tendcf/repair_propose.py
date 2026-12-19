"""Phase 3 Stage 11-12 deterministic `repair-propose` behind the `V1`-`V4` non-weakening pre-check.

Turns an observed read-only `doctor` report (plus an optional bounded, non-privileged
goal-file defect specification) into either:

  - `"noop"`                  -- clean `doctor` report (`status == "ok"`), no repair needed
  - `"reconverge-first"`      -- `L1`: live drift on an intact committed generation
                                 (`self-clearing` or `needs-reconverge`); ZERO goal-file edits
  - `"halt-operator-required"` -- fail-closed refusal on `integrity`, `needs-owner`,
                                 `needs-release`, CLI refusal, or malformed/contradictory
                                 `doctor` report; ZERO edits
  - `"refused"`               -- hard refusal of a weakening/privileged/wildcard/over-budget
                                 proposal, or suppression when the `V1`-`V4` pre-check
                                 returns `FAILED` / `INCONCLUSIVE` (or is unavailable /
                                 incomplete / errors); ZERO candidate emitted
  - `"propose-patch"`         -- deterministic, non-privileged, non-weakening candidate
                                 that passed ALL `V1`-`V4` pre-check gates (`Verdict.VERIFIED`)
                                 with matching baseline/candidate Goal-File digests and host
                                 key; emitted strictly as an UNSIGNED proposal carrying
                                 explicit provenance metadata (`origin: "repair-propose"`,
                                 `unsigned: True`, `covered_signer_used: False`,
                                 `self_approved: False`, `owner_consent_required: True`,
                                 `standing_grants_allowed: False`,
                                 `verifier_custody: "proposer-self-check"`,
                                 `l5_release_evidence: False`,
                                 `release_verifier_receipt_required: True`).
  - `"propose-patch-unsynced"` -- verified proposal atomically replaced the `--out-proposal`
                                 file, but parent directory `fsync` failed so crash
                                 durability is unconfirmed (distinct from pre-replace
                                 refusal where the destination was untouched).

Architectural invariants enforced fail-closed:
  - `L1` (re-converge-first): live drift is NEVER adopted into the Goal-File; any
    `needs-reconverge` or `self-clearing` report emits `"reconverge-first"` with zero
    goal-file mutations. Whenever `baseline_goal` is provided on a clean `doctor`
    report, `doctor_report.schema_version`, `doctor_report.host_id` (slug matching
    `HOST_ID_RE`), and `expected_host_id` (automatic from `target.host` under
    `--verify-config`) are all required and bound fail-closed
    (`E_SCHEMA_OR_HOST_MISMATCH` when missing or mismatched).
  - `L3` / `L4` / `AGENTS.md` hold `(b)` / Design A (`E4`): proposals are strictly
    unsigned, never invoke a covered signer or self-approval, and carry deliberate
    informational tightening (`owner_consent_required: True`,
    `standing_grants_allowed: False`); downstream release and device enforcement
    remain governed by `SafeguardPolicy` and owner-enrolled keys.
  - Honest custody boundary (`hold (a)` / `L5`): this module performs a **proposer-side
    pre-check** (`verifier_custody: "proposer-self-check"`, `l5_release_evidence: False`).
    The caller-supplied `--attempt` counter (`<= 2`) is not a durable ledger, and the
    built-in standalone `goal-entry-state` oracle is a non-independent self-check (not
    independent V2 evidence; `registered` oracles are library-only). True `L5` release-gate
    evidence requires an external `run_trusted_verify_patch()` run with
    `TrustedVerifyPatchCustody`, durable `VerifyAttemptLedger`, pinned independent oracle
    (e.g. disposable-VM snapshot oracle), and signed verifier receipt.
  - `E3` / `E9`: hard-refuses coverage retreat (or any automated coverage change),
    interlock removal or modification, any `device-trust` mutation, any `E9` privileged
    home path or validator-state path mutation, `conflict_policy: "overwrite"`, root
    service mutations, wildcard writer keys (`*`) in automated `extra-entry-*` proposals,
    and entry deletions (`stale-tombstone-cleanup` is deferred fail-closed until
    `verify_patch.py` V2 defines a cleanup-specific contract).
  - `L6`: diagnostics and CLI stdout reports emit ONLY closed public enums, SHA-256
    digests, and `opaque:<sha256[:16]>` tokens -- raw host file contents, candidate
    Goal-Files, raw operation coordinates, secrets, doctor `detail` text, and exception
    messages never reach stdout. Full candidate Goal-Files are written ONLY to an
    explicit mode-0600 `--out-proposal` file on `VERIFIED`.

Standalone CLI entrypoint (not wired into `tendcf` CLI):
    python -m tendcf.repair_propose --doctor-report <path> [options]
    (pass `--verify-config <path>` for standalone V1-V4 proposer pre-check + `--out-proposal`;
    omitting `--verify-config` stays triage-only and fails closed with `E_VERIFIER_UNAVAILABLE`.)
"""

from __future__ import annotations

import argparse
import contextlib
import copy
import enum
import errno
import hashlib
import json
import os
import re
import stat
import sys
import unicodedata
from collections.abc import Callable, Collection, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import rfc8785
import yaml

from .compile import GOAL_FILE_SCHEMA_VERSION
from .lockfile import _reject_duplicate_keys
from .plugins import in_tree_tendcf_for_file
from .sitemodel import Schemas, SiteModelError
from .user_scope import (
    IDENTIFIER_RE,
    LINK_WRITER_KEY_RE,
    NON_ROOT_ABS_PATH_RE,
    UNIX_NAME_RE,
    VALID_LINK_WRITERS,
    canonical_casefold,
    darwin_norm_key,
    find_unsafe_path_char,
    is_darwin_unresolved_alias,
    link_writer_conflicts_with_managed_path,
    link_writers_conflict,
    proper_ancestors,
)
from .verify_patch import (
    GATES,
    MAX_RETRIES,
    PUBLIC_KINDS,
    TRUST_DOMAIN,
    ApprovedCoordinate,
    ApprovedDomainCoverage,
    GateResult,
    OracleFn,
    OracleRunResult,
    TargetDefectSpec,
    TypedDiagnostic,
    Verdict,
    VerifyPatchResult,
    _pinned_oracle,
    opaque,
    verify_patch,
)

__all__ = [
    "DOCTOR_HALT_STATUSES",
    "ERROR_CODES",
    "EXIT_HALT_OPERATOR_REQUIRED",
    "EXIT_OK",
    "EXIT_OUTPUT_SYNC_UNCONFIRMED",
    "EXIT_RECONVERGE_FIRST",
    "EXIT_REFUSED",
    "HOME_PRIVILEGED_RELPATHS_FOLDED",
    "MAX_RETRIES",
    "PROPOSAL_SCHEMA_VERSION",
    "REPAIR_ORIGIN",
    "CandidateProposal",
    "PatchOperation",
    "ProposalProvenance",
    "RepairAction",
    "RepairClass",
    "RepairDefect",
    "RepairDiagnostic",
    "RepairProposeResult",
    "VerifyCallback",
    "VerifyContext",
    "VerifyPatchBinding",
    "classify_doctor_report",
    "evaluate_candidate_repair",
    "is_privileged_link_writer_key",
    "is_privileged_path",
    "load_structured_file_nofollow",
    "load_verify_config_file",
    "main",
    "make_verify_patch_callback",
    "propose_repair",
    "validate_candidate_non_weakening",
]

PROPOSAL_SCHEMA_VERSION = 1
REPAIR_ORIGIN = "repair-propose"

# CLI exit codes: non-zero for every halt, refusal, pending re-convergence, or unconfirmed dir sync.
EXIT_OK = 0  # noop or verified propose-patch (durably synced when --out-proposal is set)
EXIT_REFUSED = 1  # pre-gate refusal, V1-V4 FAILED/INCONCLUSIVE, or pre-replace write failure
EXIT_HALT_OPERATOR_REQUIRED = 2  # integrity / needs-owner / needs-release / malformed / usage error
EXIT_RECONVERGE_FIRST = 3  # L1: re-converge already-committed generation first (zero edits)
EXIT_OUTPUT_SYNC_UNCONFIRMED = 4  # verified proposal replaced --out-proposal, but parent dir fsync failed

MAX_REPORT_BYTES = 1024 * 1024  # 1 MiB
MAX_GOAL_BYTES = 16 * 1024 * 1024  # 16 MiB
MAX_JSON_NESTING_DEPTH = 64
MAX_JSON_NODES = 100_000
MAX_FIELD_CHARS = 4096

# Closed doctor report halt enum in ascending severity (parity with schema/doctor-report.schema.json
# and tools/v11_device_stage4.py).
DOCTOR_HALT_STATUSES: tuple[str, ...] = (
    "self-clearing",
    "needs-reconverge",
    "needs-owner",
    "needs-release",
    "integrity",
)
_DOCTOR_HALT_RANK: Mapping[str, int] = {name: rank for rank, name in enumerate(DOCTOR_HALT_STATUSES)}

_DOCTOR_SELF_CLEARING_CODES: frozenset[str] = frozenset({"state_busy"})
_DOCTOR_RECONVERGE_CODES: frozenset[str] = frozenset(
    {
        "missing_entry",
        "content_mismatch",
        "mode_mismatch",
        "ownership_mismatch",
        "type_mismatch",
        "hardlinked_entry",
        "target_mismatch",
        "tombstone_present",
        "extra_managed_link",
        "orphaned_managed_link",
        "missing_parent",
        "interrupted_claim_slot",
        "interrupted_parent_stage",
    }
)
_DOCTOR_OWNER_CODES: frozenset[str] = frozenset(
    {
        "consent_required",
        "approval_required",
        "pending_owner_consent",
        "pending_release_needs_owner",
        "display_incomplete",
    }
)
_DOCTOR_RELEASE_CODES: frozenset[str] = frozenset({"tuf_expired", "metadata_expired"})

_DOCTOR_REPORT_ALLOWED_KEYS: frozenset[str] = frozenset(
    {
        "status",
        "halt_status",
        "state_dir",
        "host_id",
        "generation",
        "schema_version",
        "finding_count",
        "findings",
        "backup_count",
        "backups",
        "safeguard_policy",
    }
)
_DOCTOR_CLI_REFUSAL_ALLOWED_KEYS: frozenset[str] = frozenset(
    {"status", "code", "error", "halt_status", "details"}
)
_DOCTOR_BACKUP_KEYS: frozenset[str] = frozenset({"name", "path"})
_DOCTOR_SAFEGUARD_POLICY_KEYS: frozenset[str] = frozenset(
    {
        "enforced",
        "opt_out_active",
        "disabled_categories",
        "max_changed_entries",
        "max_changed_domains",
        "r9_disclosure_active",
        "indicator",
    }
)

_ORACLE_INDEPENDENCE_VALUES: frozenset[str] = frozenset(
    {"caller-supplied", "non-independent-goal-entry-check", "registered-library-oracle"}
)

# Exact parity with tools/v11_contract.py privileged home path floor (E9 / D6).
HOME_PRIVILEGED_RELPATHS_FOLDED: tuple[str, ...] = (
    ".claude/settings.json",
    ".claude/settings.local.json",
    ".claude/claude.md",
    ".claude/hooks",
    ".claude/skills",
    ".claude/agents",
    ".claude/commands",
    ".claude/plugins",
    ".claude.json",
    ".agents/skills",
    ".gemini/skills",
    ".gemini/settings.json",
    ".codex/config.toml",
    ".local/bin",
    ".paseo",
    ".paseo/config.json",
    ".zshrc",
    ".zprofile",
    ".zshenv",
    ".zlogin",
    ".zlogout",
    ".bashrc",
    ".bash_profile",
    ".bash_login",
    ".profile",
    ".config/fish",
    ".ssh",
    ".gitconfig",
    ".config/git",
    "library/launchagents",
    ".config/systemd/user",
    ".local/state/tendcf",
    ".local/state/fiefd",
    ".config/gh",
    ".aws",
    ".npmrc",
    ".gnupg",
    ".cargo",
    "agents.md",
    "claude.md",
)

SYSTEM_VALIDATOR_STATE_PATHS_FOLDED: tuple[str, ...] = (
    "/opt/tendcf",
    "/private/etc/tendcf",
)

FORBIDDEN_HOME_USER_NAMES_FOLDED: frozenset[str] = frozenset(
    {"root", "shared", "guest", "deleted users", "nobody", "daemon"}
)

HOME_ROOT_ANCESTORS_FOLDED: frozenset[str] = frozenset(
    {
        "/users",
        "/home",
        "/system",
        "/system/volumes",
        "/system/volumes/data",
    }
)

_HOME_USER_RE = re.compile(r"^/(?:users|home)/([^/]+)(?:/(.*))?\Z")
_KEY_ID_RE = re.compile(r"^ed25519:[0-9a-f]{64}\Z")
_HOST_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z")
_SHA256_RE = re.compile(r"^sha256:[0-9a-f]{64}\Z")

# Supervisor unit-writer grammars (exact parity with tools/v11_contract.py and schema/goal-file.schema.json).
_LAUNCHD_UNIT_WRITER_ID_RE = re.compile(r"^[a-z][a-z0-9]*(?:\.[A-Za-z0-9][A-Za-z0-9_-]*)+(?:\.\*)?\Z")
_SYSTEMD_UNIT_WRITER_ID_RE = re.compile(
    r"^[A-Za-z0-9](?:[A-Za-z0-9._-]*@?\.(?:service|socket|timer|path)|[A-Za-z0-9._-]+[.-]\*)\Z"
)
_SYSTEMD_UNIT_TEMPLATE_RE = re.compile(r"^(.+@)\.(service|socket|timer|path)\Z")
_RUNIT_UNIT_WRITER_ID_RE = re.compile(r"^[a-z][a-z0-9]*(?:\.[A-Za-z0-9][A-Za-z0-9_-]*)+\.\*\Z")

# Non-privileged unit writers eligible for automated extra-entry burn-down (`tendcf-install` excluded).
_SAFE_UNIT_WRITERS: frozenset[str] = frozenset(
    {"cfengine", "mise", "nix-darwin", "homebrew", "apple", "third-party"}
)
_COVERAGE_RANK: Mapping[str, int] = {
    "comprehensive": 3,
    "not-yet-migrated": 2,
    "deliberately-unmanaged": 1,
    "undeclared": 0,
}
_ROOT_IDENTITIES: frozenset[str] = frozenset({"root", "0"})
_ALLOWED_GATE_LABELS: frozenset[str] = frozenset({"PRE", *GATES})

_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_CLOEXEC = getattr(os, "O_CLOEXEC", 0)
_DIR_FLAGS = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | _NOFOLLOW | _CLOEXEC
_FILE_FLAGS = os.O_RDONLY | _NOFOLLOW | _CLOEXEC | getattr(os, "O_NONBLOCK", 0)

# Closed L6 error code set (every diagnostic code MUST belong to this set).
ERROR_CODES: frozenset[str] = frozenset(
    {
        # Doctor / L1 re-converge-first / operator-halt codes
        "E_DOCTOR_REPORT_MALFORMED",
        "E_DOCTOR_CLI_REFUSAL",
        "E_HALT_INTEGRITY",
        "E_HALT_NEEDS_OWNER",
        "E_HALT_NEEDS_RELEASE",
        "E_RECONVERGE_REQUIRED",
        "E_RECONVERGE_SELF_CLEARING",
        # Retry budget (L5)
        "E_RETRY_BUDGET_EXCEEDED",
        # Baseline / defect validation
        "E_BASELINE_GOAL_INVALID",
        "E_DEFECT_SPEC_INVALID",
        "E_REPAIR_CLASS_UNSUPPORTED",
        "E_REPAIR_CLASS_MISMATCH",
        "E_REPAIR_UNSUPPORTED_SUPERVISOR",
        "E_TARGET_NOT_STALE_TOMBSTONE",
        "E_WRITER_CONFLICT",
        # Hard non-weakening & privilege guards (E3 / E9 / L3 / L4)
        "E_COVERAGE_RETREAT",
        "E_COVERAGE_CHANGE_FORBIDDEN",
        "E_INTERLOCK_WEAKENED",
        "E_DEVICE_TRUST_FORBIDDEN",
        "E_PRIVILEGED_PATH_FORBIDDEN",
        "E_PRIVILEGED_MUTATION_FORBIDDEN",
        "E_WILDCARD_WRITER_FORBIDDEN",
        "E_ENTRY_DELETION_FORBIDDEN",
        "E_SCHEMA_OR_HOST_MISMATCH",
        "E_CANDIDATE_SCHEMA_INVALID",
        "E_CANDIDATE_NO_CHANGE",
        # Mandatory V1-V4 verifier gate (L5)
        "E_VERIFIER_UNAVAILABLE",
        "E_VERIFIER_FAILED",
        "E_VERIFIER_INCONCLUSIVE",
        "E_VERIFIER_INCOMPLETE_GATES",
        "E_VERIFIER_BINDING_MISMATCH",
        "E_VERIFIER_TIMEOUT",
        "E_VERIFIER_ERROR",
        # I/O / internal fail-closed
        "E_INPUT_READ_FAILED",
        "E_OUTPUT_WRITE_FAILED",
        "E_OUTPUT_SYNC_UNCONFIRMED",
        "E_INTERNAL_ERROR",
    }
)


class RepairAction(enum.StrEnum):
    NOOP = "noop"
    RECONVERGE_FIRST = "reconverge-first"
    PROPOSE_PATCH = "propose-patch"
    PROPOSE_PATCH_UNSYNCED = "propose-patch-unsynced"
    HALT_OPERATOR_REQUIRED = "halt-operator-required"
    REFUSED = "refused"


class RepairClass(enum.StrEnum):
    """Supported bounded repair classes (`STALE_TOMBSTONE_CLEANUP` is deferred fail-closed
    until `verify_patch.py` V2 defines a cleanup-specific contract)."""

    EXTRA_ENTRY_UNIT_WRITER = "extra-entry-unit-writer"
    EXTRA_ENTRY_LINK_WRITER = "extra-entry-link-writer"
    STALE_TOMBSTONE_CLEANUP = "stale-tombstone-cleanup"


def _is_exact_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _sha256_bytes(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def _canonical_sha256(doc: Any) -> str:
    return _sha256_bytes(rfc8785.dumps(doc))


def _make_diag(
    code: str,
    *,
    domain: Any = None,
    kind: Any = None,
    entry_id: Any = None,
    host: Any = None,
    digest: Any = None,
) -> RepairDiagnostic:
    """Construct a `RepairDiagnostic`, omitting any untrusted coordinate that exceeds L6 bounds."""
    return RepairDiagnostic(
        code=code,
        domain=domain if isinstance(domain, str) and len(domain) <= MAX_FIELD_CHARS else None,
        kind=kind if isinstance(kind, str) and len(kind) <= MAX_FIELD_CHARS else None,
        entry_id=entry_id if isinstance(entry_id, str) and len(entry_id) <= MAX_FIELD_CHARS else None,
        host=host if isinstance(host, str) and len(host) <= MAX_FIELD_CHARS else None,
        digest=digest if isinstance(digest, str) and _SHA256_RE.match(digest) else None,
    )


def _extract_goal_entry(goal: Mapping[str, Any], domain: str, kind: str, entry_id: str) -> Any:
    domains = goal.get("domains")
    if not isinstance(domains, Mapping):
        return None
    dom = domains.get(domain)
    if not isinstance(dom, Mapping):
        return None
    entries = dom.get("entries")
    if not isinstance(entries, Mapping):
        return None
    kind_map = entries.get(kind)
    if not isinstance(kind_map, Mapping):
        return None
    return kind_map.get(entry_id)


def _opaque_or_none(value: str | None) -> str | None:
    return None if value is None else opaque(value)


def _check_nesting_and_nodes(root: Any) -> bool:
    """Iterative bound check preventing deep/oversize JSON/YAML graphs before copying."""
    stack: list[tuple[Any, int]] = [(root, 0)]
    nodes = 0
    while stack:
        cur, depth = stack.pop()
        nodes += 1
        if depth > MAX_JSON_NESTING_DEPTH or nodes > MAX_JSON_NODES:
            return False
        if isinstance(cur, dict):
            for k, v in cur.items():
                if not isinstance(k, str):
                    return False
                stack.append((v, depth + 1))
        elif isinstance(cur, list):
            for item in cur:
                stack.append((item, depth + 1))
    return True


def _check_repertoire_and_nfc(root: Any) -> bool:
    """Parity with tools/v11_contract.check_v11_repertoire_and_nfc."""
    stack: list[Any] = [root]
    while stack:
        cur = stack.pop()
        if isinstance(cur, str):
            if find_unsafe_path_char(cur) is not None:
                return False
            if unicodedata.normalize("NFC", cur) != cur:
                return False
        elif isinstance(cur, dict):
            for k, v in cur.items():
                if not isinstance(k, str):
                    return False
                if find_unsafe_path_char(k) is not None or unicodedata.normalize("NFC", k) != k:
                    return False
                stack.append(v)
        elif isinstance(cur, list):
            stack.extend(cur)
    return True


# --------------------------------------------------------------------------- data types


@dataclass(frozen=True)
class RepairDiagnostic:
    """One L6-bounded diagnostic.

    In-process attributes preserve coordinates for programmatic inspection; `to_dict()`
    emits ONLY closed public enums, SHA-256 digests, and `opaque:<sha256[:16]>` tokens.
    """

    code: str
    domain: str | None = None
    kind: str | None = None
    entry_id: str | None = None
    host: str | None = None
    digest: str | None = None

    def __post_init__(self) -> None:
        if self.code not in ERROR_CODES:
            raise ValueError("repair diagnostic code outside closed L6 set")
        for attr in ("domain", "kind", "entry_id", "host"):
            val = getattr(self, attr)
            if val is not None and (not isinstance(val, str) or len(val) > MAX_FIELD_CHARS):
                raise ValueError("repair diagnostic coordinate must be a bounded string")
        if self.digest is not None and not _SHA256_RE.match(self.digest):
            raise ValueError("repair diagnostic digest must be sha256:<64 hex>")

    def to_dict(self) -> dict[str, str]:
        out: dict[str, str] = {"code": self.code}
        for attr in ("host", "domain", "entry_id"):
            tok = _opaque_or_none(getattr(self, attr))
            if tok is not None:
                out[attr] = tok
        if self.kind is not None:
            out["kind"] = self.kind if self.kind in PUBLIC_KINDS else opaque(self.kind)
        if self.digest is not None:
            out["digest"] = self.digest
        return out


@dataclass(frozen=True)
class ProposalProvenance:
    """Immutable provenance contract for every emitted candidate proposal (`AGENTS.md` hold `(a)`/`(b)`, Design A).

    Every field is pinned to its sole legal value so a caller or bug can never mark a
    repaired proposal as signed, covered-signer-approved, self-approved, or eligible to
    substitute for a trusted `run_trusted_verify_patch` L5 release receipt. Note:
    `owner_consent_required: True` and `standing_grants_allowed: False` represent
    deliberate informational tightening on unsigned repair proposals; downstream Design A
    enforcement remains governed by device `SafeguardPolicy` and owner-enrolled keys.
    """

    origin: str = REPAIR_ORIGIN
    unsigned: bool = True
    covered_signer_used: bool = False
    self_approved: bool = False
    owner_consent_required: bool = True
    standing_grants_allowed: bool = False
    verifier_custody: str = "proposer-self-check"
    l5_release_evidence: bool = False
    release_verifier_receipt_required: bool = True

    def __post_init__(self) -> None:
        if self.origin != REPAIR_ORIGIN:
            raise ValueError("proposal origin must be 'repair-propose'")
        if self.unsigned is not True:
            raise ValueError("repair-propose MUST emit unsigned proposals only")
        if self.covered_signer_used is not False:
            raise ValueError("repair-propose MUST NEVER use a covered signer")
        if self.self_approved is not False:
            raise ValueError("repair-propose MUST NEVER self-approve")
        if self.owner_consent_required is not True:
            raise ValueError("repair-propose MUST ALWAYS require owner consent")
        if self.standing_grants_allowed is not False:
            raise ValueError("repair-propose MUST NEVER allow standing grants (informational tightening)")
        if self.verifier_custody != "proposer-self-check":
            raise ValueError("repair-propose verifier_custody MUST be 'proposer-self-check'")
        if self.l5_release_evidence is not False:
            raise ValueError("repair-propose MUST NOT assert l5_release_evidence without trusted custody")
        if self.release_verifier_receipt_required is not True:
            raise ValueError("repair-propose MUST ALWAYS require a separate trusted release verifier receipt")

    def to_dict(self) -> dict[str, Any]:
        return {
            "origin": self.origin,
            "unsigned": self.unsigned,
            "covered_signer_used": self.covered_signer_used,
            "self_approved": self.self_approved,
            "owner_consent_required": self.owner_consent_required,
            "standing_grants_allowed": self.standing_grants_allowed,
            "verifier_custody": self.verifier_custody,
            "l5_release_evidence": self.l5_release_evidence,
            "release_verifier_receipt_required": self.release_verifier_receipt_required,
        }


@dataclass(frozen=True)
class PatchOperation:
    """One deterministic Goal-File entry operation."""

    op: str  # "add" | "update" | "remove-tombstone"
    domain: str
    kind: str
    entry_id: str
    before_sha256: str | None
    after_sha256: str | None

    def __post_init__(self) -> None:
        if self.op not in ("add", "update", "remove-tombstone"):
            raise ValueError("invalid patch operation")
        if self.kind not in PUBLIC_KINDS:
            raise ValueError("patch operation kind outside closed public kinds")
        for digest in (self.before_sha256, self.after_sha256):
            if digest is not None and not _SHA256_RE.match(digest):
                raise ValueError("patch operation digest must be sha256:<64 hex>")

    def to_dict(self, *, redact: bool = False) -> dict[str, Any]:
        return {
            "op": self.op,
            "domain": opaque(self.domain) if redact else self.domain,
            "kind": (self.kind if self.kind in PUBLIC_KINDS else opaque(self.kind)) if redact else self.kind,
            "entry_id": opaque(self.entry_id) if redact else self.entry_id,
            "before_sha256": self.before_sha256,
            "after_sha256": self.after_sha256,
        }


@dataclass(frozen=True)
class RepairDefect:
    """Structured specification of one bounded, deterministic goal-file defect."""

    repair_class: RepairClass | str
    domain: str
    entry_id: str
    kind: str | None = None
    writer: str | None = None
    owner: str | None = None

    @classmethod
    def from_mapping(cls, raw: Mapping[str, Any]) -> RepairDefect:
        if not isinstance(raw, Mapping):
            raise ValueError("defect specification must be a mapping")
        allowed = {"repair_class", "domain", "entry_id", "kind", "writer", "owner"}
        extra = set(raw) - allowed
        if extra:
            raise ValueError("defect specification has unexpected keys")
        rc = raw.get("repair_class")
        domain = raw.get("domain")
        entry_id = raw.get("entry_id")
        kind = raw.get("kind")
        writer = raw.get("writer")
        owner = raw.get("owner")
        if not isinstance(rc, str) or not isinstance(domain, str) or not isinstance(entry_id, str):
            raise ValueError("defect specification requires string repair_class, domain, and entry_id")
        for opt in (kind, writer, owner):
            if opt is not None and not isinstance(opt, str):
                raise ValueError("optional defect fields must be strings when present")
        for val in (rc, domain, entry_id, kind, writer, owner):
            if val is not None and len(val) > MAX_FIELD_CHARS:
                raise ValueError("defect specification field exceeds maximum length")
        return cls(
            repair_class=rc,
            domain=domain,
            entry_id=entry_id,
            kind=kind,
            writer=writer,
            owner=owner,
        )


@dataclass(frozen=True)
class VerifyContext:
    """Immutable bundle passed to the mandatory `V1`-`V4` verification callback."""

    repair_class: RepairClass
    baseline_goal: Mapping[str, Any]
    candidate_goal: Mapping[str, Any]
    baseline_goal_sha256: str
    candidate_goal_sha256: str
    operations: tuple[PatchOperation, ...]
    attempt: int


# Verifier callback contract: every adapter / candidate-site builder / oracle MUST enforce
# its own execution deadline and raise `TimeoutError` upon expiry (`_run_verifier_gate` maps
# `TimeoutError` fail-closed to `Verdict.INCONCLUSIVE` / `E_VERIFIER_TIMEOUT`).
VerifyCallback = Callable[[VerifyContext], VerifyPatchResult]


@dataclass(frozen=True)
class CandidateProposal:
    """Pre-checked, strictly unsigned repair candidate emitted ONLY after `Verdict.VERIFIED`."""

    repair_class: RepairClass
    baseline_goal_sha256: str
    candidate_goal_sha256: str
    verifier_result_sha256: str
    operations: tuple[PatchOperation, ...]
    candidate_goal: Mapping[str, Any]
    provenance: ProposalProvenance = field(default_factory=ProposalProvenance)
    verifier_digests: Mapping[str, Any] = field(default_factory=dict)
    oracle_independence: str = "caller-supplied"

    def __post_init__(self) -> None:
        if not isinstance(self.provenance, ProposalProvenance):
            raise ValueError("proposal provenance must be ProposalProvenance")
        for digest in (self.baseline_goal_sha256, self.candidate_goal_sha256, self.verifier_result_sha256):
            if not _SHA256_RE.match(digest):
                raise ValueError("proposal digest must be sha256:<64 hex>")
        if not self.operations:
            raise ValueError("candidate proposal must carry at least one operation")
        if self.oracle_independence not in _ORACLE_INDEPENDENCE_VALUES:
            raise ValueError("invalid oracle_independence classification")

    def candidate_goal_json_bytes(self) -> bytes:
        return rfc8785.dumps(self.candidate_goal)

    def to_dict(
        self, *, include_candidate_goal: bool = True, redact_coordinates: bool = False
    ) -> dict[str, Any]:
        out: dict[str, Any] = {
            "provenance": self.provenance.to_dict(),
            "oracle_independence": self.oracle_independence,
            "repair_class": self.repair_class.value,
            "baseline_goal_sha256": self.baseline_goal_sha256,
            "candidate_goal_sha256": self.candidate_goal_sha256,
            "verifier_result_sha256": self.verifier_result_sha256,
            "operations": [op.to_dict(redact=redact_coordinates) for op in self.operations],
            "verifier_digests": copy.deepcopy(dict(self.verifier_digests)),
        }
        if include_candidate_goal:
            out["candidate_goal"] = copy.deepcopy(dict(self.candidate_goal))
        return out


@dataclass(frozen=True)
class RepairProposeResult:
    """Structured outcome of `propose_repair()` / `evaluate_candidate_repair()`."""

    action: RepairAction
    verdict: Verdict | None
    doctor_halt_status: str | None
    attempt: int = 0
    max_retries: int = MAX_RETRIES
    diagnostics: tuple[RepairDiagnostic, ...] = ()
    verifier_result: VerifyPatchResult | None = None
    proposal: CandidateProposal | None = None

    def __post_init__(self) -> None:
        if self.action in (RepairAction.PROPOSE_PATCH, RepairAction.PROPOSE_PATCH_UNSYNCED):
            if self.verdict is not Verdict.VERIFIED or self.proposal is None:
                raise ValueError("propose-patch requires Verdict.VERIFIED and a CandidateProposal")
        elif self.proposal is not None:
            raise ValueError("non-propose-patch outcomes MUST NOT carry a CandidateProposal")

    def to_dict(
        self, *, include_candidate_goal: bool = True, redact_coordinates: bool = False
    ) -> dict[str, Any]:
        return {
            "schema_version": PROPOSAL_SCHEMA_VERSION,
            "action": self.action.value,
            "verdict": None if self.verdict is None else self.verdict.value,
            "doctor_halt_status": self.doctor_halt_status,
            "attempt": self.attempt,
            "max_retries": self.max_retries,
            "diagnostics": [d.to_dict() for d in self.diagnostics],
            "verifier": None if self.verifier_result is None else self.verifier_result.to_dict(),
            "proposal": (
                None
                if self.proposal is None
                else self.proposal.to_dict(
                    include_candidate_goal=include_candidate_goal,
                    redact_coordinates=redact_coordinates,
                )
            ),
        }

    def to_json_bytes(
        self, *, include_candidate_goal: bool = True, redact_coordinates: bool = False
    ) -> bytes:
        return rfc8785.dumps(
            self.to_dict(
                include_candidate_goal=include_candidate_goal,
                redact_coordinates=redact_coordinates,
            )
        )


# --------------------------------------------------------------------------- E9 privileged path checks


def _is_safe_user_home_dir(pw_dir: Any) -> str | None:
    if not isinstance(pw_dir, str) or not NON_ROOT_ABS_PATH_RE.match(pw_dir) or is_darwin_unresolved_alias(pw_dir):
        return None
    norm_pw = darwin_norm_key(pw_dir)
    if norm_pw in HOME_ROOT_ANCESTORS_FOLDED:
        return None
    parts = norm_pw.strip("/").split("/")
    if len(parts) != 2 or parts[0] not in ("users", "home"):
        return None
    home_top = parts[1]
    if not home_top or home_top in FORBIDDEN_HOME_USER_NAMES_FOLDED or home_top.startswith("_"):
        return None
    return norm_pw


def _normalize_extra_state_dirs(extra_state_dirs: Collection[str]) -> tuple[str, ...]:
    out: list[str] = []
    for sd in extra_state_dirs:
        if isinstance(sd, str) and sd.startswith("/") and sd != "/":
            out.append(darwin_norm_key(sd.rstrip("/")))
    return tuple(out)


def _rel_hits_home_floor(rel: str) -> bool:
    if not rel:
        return True
    for hrel in HOME_PRIVILEGED_RELPATHS_FOLDED:
        if rel == hrel or rel.startswith(hrel + "/") or hrel.startswith(rel + "/"):
            return True
    return False


def _is_at_or_under_rel(rel: str, targets: tuple[str, ...]) -> bool:
    return any(rel == t or rel.startswith(t + "/") for t in targets)


def _parent_prefix_hits_home_floor(parent_rel: str, prefix_no_star: str) -> bool:
    if parent_rel and _is_at_or_under_rel(parent_rel, HOME_PRIVILEGED_RELPATHS_FOLDED):
        return True
    for hrel in HOME_PRIVILEGED_RELPATHS_FOLDED:
        parts = hrel.split("/")
        cur_rel = ""
        for part in parts:
            if cur_rel == parent_rel and part.startswith(prefix_no_star):
                return True
            cur_rel = f"{cur_rel}/{part}" if cur_rel else part
    return False


def is_privileged_path(
    path: Any,
    *,
    owner: str | None = None,
    pw_dir_resolver: Callable[[str], str | None] | None = None,
    extra_state_dirs: Collection[str] = (),
) -> bool:
    """Fail-closed E9 / D6 privileged path check (exact parity with `tools/v11_contract.is_privileged_path`)."""
    if owner is None or not isinstance(owner, str) or not UNIX_NAME_RE.match(owner):
        return True
    owner_cf = canonical_casefold(owner)
    if owner_cf in FORBIDDEN_HOME_USER_NAMES_FOLDED or owner.startswith("_"):
        return True
    if not isinstance(path, str) or not NON_ROOT_ABS_PATH_RE.match(path):
        return True
    if find_unsafe_path_char(path) is not None or unicodedata.normalize("NFC", path) != path:
        return True
    if is_darwin_unresolved_alias(path):
        return True
    norm = darwin_norm_key(path)
    if norm in HOME_ROOT_ANCESTORS_FOLDED:
        return True
    for sp in (*SYSTEM_VALIDATOR_STATE_PATHS_FOLDED, *_normalize_extra_state_dirs(extra_state_dirs)):
        if norm == sp or norm.startswith(sp + "/") or sp.startswith(norm + "/"):
            return True

    if pw_dir_resolver is not None:
        pw_dir = pw_dir_resolver(owner)
        norm_pw = _is_safe_user_home_dir(pw_dir)
        if norm_pw is None:
            return True
        if norm == norm_pw or not norm.startswith(norm_pw + "/"):
            return True
        rel = norm[len(norm_pw) + 1 :]
        if _rel_hits_home_floor(rel):
            return True
        m_home = _HOME_USER_RE.match(norm)
        if m_home and _rel_hits_home_floor(m_home.group(2) or ""):
            return True
        return False

    m = _HOME_USER_RE.match(norm)
    if not m:
        return True
    path_user, rel = m.group(1), m.group(2) or ""
    if path_user in FORBIDDEN_HOME_USER_NAMES_FOLDED or path_user != owner_cf:
        return True
    return _rel_hits_home_floor(rel)


def is_privileged_link_writer_key(
    lw_key: Any,
    *,
    owner: str | None = None,
    pw_dir_resolver: Callable[[str], str | None] | None = None,
    extra_state_dirs: Collection[str] = (),
) -> bool:
    """Fail-closed E9 / D4 check for `link-writer` keys (parity with `tools/v11_contract.is_privileged_link_writer_key`)."""
    if not isinstance(lw_key, str) or not LINK_WRITER_KEY_RE.match(lw_key):
        return True
    if find_unsafe_path_char(lw_key) is not None or unicodedata.normalize("NFC", lw_key) != lw_key:
        return True
    if is_darwin_unresolved_alias(lw_key):
        return True
    if not lw_key.endswith("*"):
        if owner is not None:
            return is_privileged_path(
                lw_key, owner=owner, pw_dir_resolver=pw_dir_resolver, extra_state_dirs=extra_state_dirs
            )
        norm = darwin_norm_key(lw_key)
        m_exact = _HOME_USER_RE.match(norm)
        if not m_exact:
            return True
        return is_privileged_path(
            lw_key,
            owner=m_exact.group(1),
            pw_dir_resolver=pw_dir_resolver,
            extra_state_dirs=extra_state_dirs,
        )

    norm_key = darwin_norm_key(lw_key)
    parent, _, base_prefix = norm_key.rpartition("/")
    prefix_no_star = base_prefix[:-1]
    if not parent:
        return True
    for sp in (*SYSTEM_VALIDATOR_STATE_PATHS_FOLDED, *_normalize_extra_state_dirs(extra_state_dirs)):
        if parent == sp or parent.startswith(sp + "/"):
            return True
        for anc in (*proper_ancestors(sp), sp):
            ap, _, ab = anc.rpartition("/")
            if ap == parent and ab.startswith(prefix_no_star):
                return True
    m = _HOME_USER_RE.match(parent)
    if not m:
        return True
    path_user, home_parent_rel = m.group(1), m.group(2) or ""
    if path_user in FORBIDDEN_HOME_USER_NAMES_FOLDED or path_user.startswith("_"):
        return True
    if owner is not None:
        if not isinstance(owner, str) or not UNIX_NAME_RE.match(owner):
            return True
        owner_cf = canonical_casefold(owner)
        if owner_cf in FORBIDDEN_HOME_USER_NAMES_FOLDED or owner.startswith("_") or path_user != owner_cf:
            return True
    if pw_dir_resolver is not None:
        lookup_user = owner if owner is not None else path_user
        pw_dir = pw_dir_resolver(lookup_user)
        norm_pw = _is_safe_user_home_dir(pw_dir)
        if norm_pw is None:
            return True
        if parent != norm_pw and not parent.startswith(norm_pw + "/"):
            return True
        pw_parent_rel = "" if parent == norm_pw else parent[len(norm_pw) + 1 :]
        if _parent_prefix_hits_home_floor(pw_parent_rel, prefix_no_star):
            return True
    return _parent_prefix_hits_home_floor(home_parent_rel, prefix_no_star)


# --------------------------------------------------------------------------- doctor report classification (L1)


def _classify_doctor_finding_code(code: Any) -> str:
    if not isinstance(code, str) or not code or code.upper() == "INCONCLUSIVE":
        return "integrity"
    if code in _DOCTOR_SELF_CLEARING_CODES:
        return "self-clearing"
    if code in _DOCTOR_RECONVERGE_CODES:
        return "needs-reconverge"
    if code in _DOCTOR_OWNER_CODES:
        return "needs-owner"
    if code in _DOCTOR_RELEASE_CODES:
        return "needs-release"
    return "integrity"


@dataclass(frozen=True)
class _DoctorTriage:
    valid: bool
    is_cli_refusal: bool
    effective_halt_status: str | None  # None iff clean ok report
    code: str | None  # L6 diagnostic code when not clean ok


def classify_doctor_report(report: Any) -> tuple[RepairAction, str | None, RepairDiagnostic | None]:
    """Classify a read-only `doctor` report per `schema/doctor-report.schema.json` and `L1`.

    Returns `(recommended_action, effective_halt_status, diagnostic)`:
      - `RepairAction.NOOP`                    when clean `status == "ok"`, `halt_status is None`, 0 findings
      - `RepairAction.RECONVERGE_FIRST`        when `self-clearing` or `needs-reconverge` (L1: zero edits!)
      - `RepairAction.HALT_OPERATOR_REQUIRED`  when `integrity`, `needs-owner`, `needs-release`, CLI refusal,
                                               or any malformed / contradictory report (fail closed).

    Never trusts a downgraded `halt_status` display label: recomputes severity from every
    finding's `code` and takes the maximum severity across declared and recomputed classes.
    """
    triage = _triage_doctor_report(report)
    if not triage.valid:
        return (
            RepairAction.HALT_OPERATOR_REQUIRED,
            "integrity",
            RepairDiagnostic(code=triage.code or "E_DOCTOR_REPORT_MALFORMED"),
        )
    if triage.is_cli_refusal:
        return (
            RepairAction.HALT_OPERATOR_REQUIRED,
            triage.effective_halt_status,
            RepairDiagnostic(code="E_DOCTOR_CLI_REFUSAL"),
        )
    halt = triage.effective_halt_status
    if halt is None:
        return (RepairAction.NOOP, None, None)
    if halt == "self-clearing":
        return (
            RepairAction.RECONVERGE_FIRST,
            "self-clearing",
            RepairDiagnostic(code="E_RECONVERGE_SELF_CLEARING"),
        )
    if halt == "needs-reconverge":
        return (
            RepairAction.RECONVERGE_FIRST,
            "needs-reconverge",
            RepairDiagnostic(code="E_RECONVERGE_REQUIRED"),
        )
    if halt == "needs-owner":
        return (
            RepairAction.HALT_OPERATOR_REQUIRED,
            "needs-owner",
            RepairDiagnostic(code="E_HALT_NEEDS_OWNER"),
        )
    if halt == "needs-release":
        return (
            RepairAction.HALT_OPERATOR_REQUIRED,
            "needs-release",
            RepairDiagnostic(code="E_HALT_NEEDS_RELEASE"),
        )
    return (
        RepairAction.HALT_OPERATOR_REQUIRED,
        "integrity",
        RepairDiagnostic(code="E_HALT_INTEGRITY"),
    )


def _triage_doctor_report(report: Any) -> _DoctorTriage:
    if not isinstance(report, Mapping) or not _check_nesting_and_nodes(report):
        return _DoctorTriage(False, False, "integrity", "E_DOCTOR_REPORT_MALFORMED")
    status = report.get("status")
    if status == "refused":
        keys = set(report)
        if not keys <= _DOCTOR_CLI_REFUSAL_ALLOWED_KEYS:
            return _DoctorTriage(False, False, "integrity", "E_DOCTOR_REPORT_MALFORMED")
        code = report.get("code")
        err = report.get("error")
        halt = report.get("halt_status")
        details = report.get("details")
        if (
            not isinstance(code, str)
            or not code
            or not isinstance(err, str)
            or not isinstance(halt, str)
            or halt not in _DOCTOR_HALT_RANK
            or ("details" in report and not isinstance(details, Mapping))
        ):
            return _DoctorTriage(False, False, "integrity", "E_DOCTOR_REPORT_MALFORMED")
        recomputed = _classify_doctor_finding_code(code)
        eff = halt if _DOCTOR_HALT_RANK[halt] >= _DOCTOR_HALT_RANK[recomputed] else recomputed
        return _DoctorTriage(True, True, eff, "E_DOCTOR_CLI_REFUSAL")

    if not isinstance(status, str) or status not in ("ok", "findings", "busy"):
        return _DoctorTriage(False, False, "integrity", "E_DOCTOR_REPORT_MALFORMED")
    keys = set(report)
    if not {"status", "halt_status", "finding_count", "findings"} <= keys or not keys <= _DOCTOR_REPORT_ALLOWED_KEYS:
        return _DoctorTriage(False, False, "integrity", "E_DOCTOR_REPORT_MALFORMED")

    for str_key in ("state_dir", "host_id", "generation"):
        if str_key in report and not isinstance(report[str_key], str):
            return _DoctorTriage(False, False, "integrity", "E_DOCTOR_REPORT_MALFORMED")
    if "schema_version" in report and (not _is_exact_int(report["schema_version"]) or report["schema_version"] < 0):
        return _DoctorTriage(False, False, "integrity", "E_DOCTOR_REPORT_MALFORMED")
    if "backup_count" in report and (not _is_exact_int(report["backup_count"]) or report["backup_count"] < 0):
        return _DoctorTriage(False, False, "integrity", "E_DOCTOR_REPORT_MALFORMED")
    if "backups" in report:
        backups = report["backups"]
        if not isinstance(backups, list):
            return _DoctorTriage(False, False, "integrity", "E_DOCTOR_REPORT_MALFORMED")
        for b in backups:
            if (
                not isinstance(b, Mapping)
                or set(b) != _DOCTOR_BACKUP_KEYS
                or not isinstance(b.get("name"), str)
                or not isinstance(b.get("path"), str)
            ):
                return _DoctorTriage(False, False, "integrity", "E_DOCTOR_REPORT_MALFORMED")
        if "backup_count" in report and report["backup_count"] != len(backups):
            return _DoctorTriage(False, False, "integrity", "E_DOCTOR_REPORT_MALFORMED")
    if "safeguard_policy" in report:
        sp = report["safeguard_policy"]
        if (
            not isinstance(sp, Mapping)
            or set(sp) != _DOCTOR_SAFEGUARD_POLICY_KEYS
            or not isinstance(sp.get("enforced"), bool)
            or not isinstance(sp.get("opt_out_active"), bool)
            or not isinstance(sp.get("r9_disclosure_active"), bool)
            or not isinstance(sp.get("disabled_categories"), list)
            or not all(isinstance(c, str) for c in sp["disabled_categories"])
            or not _is_exact_int(sp.get("max_changed_entries"))
            or sp["max_changed_entries"] < 1
            or not _is_exact_int(sp.get("max_changed_domains"))
            or sp["max_changed_domains"] < 1
            or not isinstance(sp.get("indicator"), str)
            or not sp["indicator"]
        ):
            return _DoctorTriage(False, False, "integrity", "E_DOCTOR_REPORT_MALFORMED")

    finding_count = report["finding_count"]
    findings = report["findings"]
    declared_halt = report["halt_status"]
    if not _is_exact_int(finding_count) or finding_count < 0 or not isinstance(findings, list):
        return _DoctorTriage(False, False, "integrity", "E_DOCTOR_REPORT_MALFORMED")
    if finding_count != len(findings):
        return _DoctorTriage(False, False, "integrity", "E_DOCTOR_REPORT_MALFORMED")

    if status == "ok":
        if declared_halt is not None or finding_count != 0:
            return _DoctorTriage(False, False, "integrity", "E_DOCTOR_REPORT_MALFORMED")
        return _DoctorTriage(True, False, None, None)

    if not isinstance(declared_halt, str) or declared_halt not in _DOCTOR_HALT_RANK or finding_count < 1:
        return _DoctorTriage(False, False, "integrity", "E_DOCTOR_REPORT_MALFORMED")

    worst = declared_halt
    for item in findings:
        if not isinstance(item, Mapping):
            return _DoctorTriage(False, False, "integrity", "E_DOCTOR_REPORT_MALFORMED")
        fcode = item.get("code")
        if not isinstance(fcode, str) or not fcode:
            worst = "integrity"
            continue
        for opt_str in ("kind", "domain", "path", "detail"):
            if opt_str in item and not isinstance(item[opt_str], str):
                return _DoctorTriage(False, False, "integrity", "E_DOCTOR_REPORT_MALFORMED")
        cls = _classify_doctor_finding_code(fcode)
        if _DOCTOR_HALT_RANK[cls] > _DOCTOR_HALT_RANK[worst]:
            worst = cls
    return _DoctorTriage(True, False, worst, None)


# --------------------------------------------------------------------------- goal-file structural & non-weakening validation


def _load_goal_file_schema() -> Schemas | None:
    root = in_tree_tendcf_for_file(Path(__file__))
    if root is None or not (root / "schema").is_dir():
        return None
    return Schemas(root / "schema")


def _extract_supervisor(goal: Mapping[str, Any]) -> str | None:
    domains = goal.get("domains")
    if not isinstance(domains, Mapping):
        return None
    trust = domains.get(TRUST_DOMAIN)
    if not isinstance(trust, Mapping):
        return None
    entries = trust.get("entries")
    if not isinstance(entries, Mapping):
        return None
    sup = entries.get("supervisor")
    if not isinstance(sup, Mapping):
        return None
    host = sup.get("host")
    if not isinstance(host, Mapping):
        return None
    name = host.get("name")
    return name if isinstance(name, str) else None


def _basic_goal_valid(goal: Any) -> bool:
    if not isinstance(goal, Mapping) or not _check_nesting_and_nodes(goal):
        return False
    sv = goal.get("schema_version")
    if not _is_exact_int(sv) or sv != GOAL_FILE_SCHEMA_VERSION:
        return False
    host = goal.get("host")
    if not isinstance(host, str) or not _KEY_ID_RE.match(host):
        return False
    domains = goal.get("domains")
    if not isinstance(domains, Mapping) or TRUST_DOMAIN not in domains:
        return False
    if not isinstance(domains[TRUST_DOMAIN], Mapping):
        return False
    return _extract_supervisor(goal) in ("launchd", "systemd", "runit", "nixos")


def _unit_writer_matches_service(supervisor: str, writer_key: str, service_id: str) -> bool:
    a, b = (writer_key.lower(), service_id.lower()) if supervisor == "launchd" else (writer_key, service_id)
    if a.endswith("*"):
        return b.startswith(a[:-1])
    if a == b:
        return True
    if supervisor == "systemd":
        tmpl = _SYSTEMD_UNIT_TEMPLATE_RE.match(a)
        if tmpl:
            anchor, suffix = tmpl.group(1), "." + tmpl.group(2)
            return b.startswith(anchor) and b.endswith(suffix) and len(b) > len(anchor) + len(suffix)
    return False


def _unit_writers_overlap(supervisor: str, k1: str, k2: str) -> bool:
    a, b = (k1.lower(), k2.lower()) if supervisor == "launchd" else (k1, k2)
    if a == b:
        return True
    s1, s2 = a.endswith("*"), b.endswith("*")
    if s1 and not s2:
        return b.startswith(a[:-1])
    if s2 and not s1:
        return a.startswith(b[:-1])
    if s1 and s2:
        p1, p2 = a[:-1], b[:-1]
        return p1.startswith(p2) or p2.startswith(p1)
    return False


def _validate_unit_writer_key_for_supervisor(supervisor: str, key: str, writer: str) -> bool:
    """Validate an exact unit-writer key for `supervisor`; `runit` prefix-only unit-writer keys are refused for automated burn-down (fail-closed)."""
    if writer not in _SAFE_UNIT_WRITERS:
        return False
    # F5: automated extra-entry burn-down MUST NOT emit wildcard writer prefixes (`*`),
    # which would silently suppress extra-entry detection across arbitrary unobserved labels.
    if "*" in key:
        return False
    if supervisor == "launchd":
        if not _LAUNCHD_UNIT_WRITER_ID_RE.match(key):
            return False
        return True
    if supervisor == "systemd":
        if not _SYSTEMD_UNIT_WRITER_ID_RE.match(key):
            return False
        return True
    if supervisor == "runit":
        return bool(_RUNIT_UNIT_WRITER_ID_RE.match(key))
    return False


def _tree_backs_privileged_path(
    domain: str,
    tree_id: str,
    baseline: Mapping[str, Any],
    candidate: Mapping[str, Any],
    *,
    pw_dir_resolver: Callable[[str], str | None] | None = None,
    extra_state_dirs: Collection[str] = (),
) -> bool:
    for doc in (baseline, candidate):
        dom = (doc.get("domains") or {}).get(domain) or {}
        if not isinstance(dom, Mapping):
            continue
        entries = dom.get("entries") or {}
        if not isinstance(entries, Mapping):
            continue
        symlinks = entries.get("symlink") or {}
        if not isinstance(symlinks, Mapping):
            continue
        for sym_path, sym_entry in symlinks.items():
            if isinstance(sym_entry, Mapping) and sym_entry.get("state") == "present":
                target = sym_entry.get("target")
                if isinstance(target, Mapping) and target.get("tree") == tree_id:
                    if is_privileged_path(
                        sym_path,
                        owner=sym_entry.get("owner") if isinstance(sym_entry.get("owner"), str) else None,
                        pw_dir_resolver=pw_dir_resolver,
                        extra_state_dirs=extra_state_dirs,
                    ):
                        return True
    return False


def _validate_ops_match_repair_class(
    repair_class: RepairClass,
    ops: Sequence[PatchOperation],
    candidate_goal: Mapping[str, Any],
) -> list[RepairDiagnostic]:
    """Ensure the candidate diff's kind, count, operation, and entry shape match `repair_class`."""
    if repair_class is RepairClass.STALE_TOMBSTONE_CLEANUP:
        return [RepairDiagnostic(code="E_REPAIR_CLASS_UNSUPPORTED")]
    if repair_class is RepairClass.EXTRA_ENTRY_UNIT_WRITER:
        expected_kind = "unit-writer"
        allowed_writers: Collection[str] = _SAFE_UNIT_WRITERS
    elif repair_class is RepairClass.EXTRA_ENTRY_LINK_WRITER:
        expected_kind = "link-writer"
        allowed_writers = VALID_LINK_WRITERS
    else:
        return [RepairDiagnostic(code="E_REPAIR_CLASS_UNSUPPORTED")]

    if len(ops) != 1:
        return [RepairDiagnostic(code="E_REPAIR_CLASS_MISMATCH")]
    op = ops[0]
    if op.op != "add" or op.kind != expected_kind:
        return [_make_diag("E_REPAIR_CLASS_MISMATCH", domain=op.domain, kind=op.kind, entry_id=op.entry_id)]
    cand_entry = _extract_goal_entry(candidate_goal, op.domain, op.kind, op.entry_id)
    if (
        not isinstance(cand_entry, Mapping)
        or set(cand_entry) != {"state", "writer"}
        or cand_entry.get("state") != "present"
        or not isinstance(cand_entry.get("writer"), str)
        or cand_entry.get("writer") not in allowed_writers
    ):
        return [_make_diag("E_REPAIR_CLASS_MISMATCH", domain=op.domain, kind=op.kind, entry_id=op.entry_id)]
    return []


def validate_candidate_non_weakening(
    baseline_goal: Mapping[str, Any],
    candidate_goal: Mapping[str, Any],
    *,
    repair_class: RepairClass,
    explicit_owner: str | None = None,
    pw_dir_resolver: Callable[[str], str | None] | None = None,
    extra_state_dirs: Collection[str] = (),
    schema_check: bool = True,
) -> tuple[list[RepairDiagnostic], list[PatchOperation]]:
    """Enforce ALL non-weakening, interlock, `device-trust`, and `E9` privileged-path guards.

    Returns `(diagnostics, operations)`. An empty `diagnostics` list means all pre-gates
    passed; any non-empty list MUST hard-refuse candidate emission.
    """
    diags: list[RepairDiagnostic] = []
    ops: list[PatchOperation] = []

    if repair_class is RepairClass.STALE_TOMBSTONE_CLEANUP:
        return [RepairDiagnostic(code="E_REPAIR_CLASS_UNSUPPORTED")], []

    if not _basic_goal_valid(baseline_goal):
        return [RepairDiagnostic(code="E_BASELINE_GOAL_INVALID")], []
    if not _basic_goal_valid(candidate_goal):
        return [RepairDiagnostic(code="E_SCHEMA_OR_HOST_MISMATCH")], []

    if (
        baseline_goal["schema_version"] != candidate_goal["schema_version"]
        or baseline_goal["host"] != candidate_goal["host"]
    ):
        diags.append(RepairDiagnostic(code="E_SCHEMA_OR_HOST_MISMATCH"))
        return diags, []

    base_domains = baseline_goal["domains"]
    cand_domains = candidate_goal["domains"]

    # 1. device-trust MUST be byte-identical.
    try:
        base_trust_bytes = rfc8785.dumps(base_domains[TRUST_DOMAIN])
        cand_trust_bytes = rfc8785.dumps(cand_domains[TRUST_DOMAIN])
    except (TypeError, ValueError):
        return [RepairDiagnostic(code="E_DEVICE_TRUST_FORBIDDEN", domain=TRUST_DOMAIN)], []
    if base_trust_bytes != cand_trust_bytes:
        diags.append(RepairDiagnostic(code="E_DEVICE_TRUST_FORBIDDEN", domain=TRUST_DOMAIN))

    supervisor = _extract_supervisor(baseline_goal)
    assert supervisor is not None

    # Pre-index cross-domain entries in candidate_goal for fleet-wide writer disjointness checks
    # (parity with `tools/v11_contract.py` for link-writers and `tools/schema_lint.py` for unit-writers).
    cand_all_managed_paths: list[tuple[str, str]] = []
    cand_all_link_writers: list[tuple[str, str]] = []
    cand_all_present_services: list[tuple[str, str]] = []
    cand_all_unit_writers: list[tuple[str, str]] = []
    for cdom_name, cdom_val in sorted(cand_domains.items()):
        if cdom_name == TRUST_DOMAIN or not isinstance(cdom_val, Mapping):
            continue
        cent = cdom_val.get("entries")
        if not isinstance(cent, Mapping):
            continue
        for mkind in ("file", "symlink"):
            mmap = cent.get(mkind)
            if isinstance(mmap, Mapping):
                for mp in mmap:
                    if isinstance(mp, str):
                        cand_all_managed_paths.append((cdom_name, mp))
        lw_map_all = cent.get("link-writer")
        if isinstance(lw_map_all, Mapping):
            for lw_k in lw_map_all:
                if isinstance(lw_k, str):
                    cand_all_link_writers.append((cdom_name, lw_k))
        svc_map_all = cent.get("service")
        if isinstance(svc_map_all, Mapping):
            for svc_k, svc_v in svc_map_all.items():
                if isinstance(svc_k, str) and isinstance(svc_v, Mapping) and svc_v.get("state") == "present":
                    cand_all_present_services.append((cdom_name, svc_k))
        uw_map_all = cent.get("unit-writer")
        if isinstance(uw_map_all, Mapping):
            for uw_k in uw_map_all:
                if isinstance(uw_k, str):
                    cand_all_unit_writers.append((cdom_name, uw_k))

    # 2. Coverage non-weakening & automated coverage-immutability across every domain.
    all_domains = sorted((set(base_domains) | set(cand_domains)) - {TRUST_DOMAIN})
    for dom in all_domains:
        bdom = base_domains.get(dom)
        cdom = cand_domains.get(dom)
        if bdom is not None and not isinstance(bdom, Mapping):
            diags.append(_make_diag("E_BASELINE_GOAL_INVALID", domain=dom))
            continue
        if cdom is not None and not isinstance(cdom, Mapping):
            diags.append(_make_diag("E_CANDIDATE_SCHEMA_INVALID", domain=dom))
            continue
        bcov = bdom.get("coverage") if bdom is not None else "undeclared"
        ccov = cdom.get("coverage") if cdom is not None else "undeclared"
        if not isinstance(bcov, str) or bcov not in _COVERAGE_RANK:
            diags.append(_make_diag("E_BASELINE_GOAL_INVALID", domain=dom))
            continue
        if not isinstance(ccov, str) or ccov not in _COVERAGE_RANK:
            diags.append(_make_diag("E_COVERAGE_RETREAT", domain=dom))
            continue
        if _COVERAGE_RANK[ccov] < _COVERAGE_RANK[bcov]:
            diags.append(_make_diag("E_COVERAGE_RETREAT", domain=dom))
        elif ccov != bcov:
            diags.append(_make_diag("E_COVERAGE_CHANGE_FORBIDDEN", domain=dom))

        bentries = (bdom.get("entries") or {}) if bdom is not None else {}
        centries = (cdom.get("entries") or {}) if cdom is not None else {}
        if not isinstance(bentries, Mapping) or not isinstance(centries, Mapping):
            diags.append(_make_diag("E_CANDIDATE_SCHEMA_INVALID", domain=dom))
            continue

        # Positive coverage preservation: non-deliberately-unmanaged domain cannot become empty.
        if cdom is not None and ccov != "deliberately-unmanaged":
            cand_count = sum(len(m) for m in centries.values() if isinstance(m, Mapping))
            if cand_count == 0:
                diags.append(_make_diag("E_COVERAGE_RETREAT", domain=dom))

        # 3. Interlock preservation (no removal, no state demotion, no parameter weakening/mutation).
        b_interlocks = bentries.get("interlock") or {}
        c_interlocks = centries.get("interlock") or {}
        if not isinstance(b_interlocks, Mapping) or not isinstance(c_interlocks, Mapping):
            diags.append(_make_diag("E_INTERLOCK_WEAKENED", domain=dom, kind="interlock"))
        else:
            for il_id, b_il in sorted(b_interlocks.items()):
                c_il = c_interlocks.get(il_id)
                if c_il is None:
                    diags.append(_make_diag("E_INTERLOCK_WEAKENED", domain=dom, kind="interlock", entry_id=il_id))
                    continue
                try:
                    same = rfc8785.dumps(b_il) == rfc8785.dumps(c_il)
                except (TypeError, ValueError):
                    same = False
                if not same:
                    diags.append(_make_diag("E_INTERLOCK_WEAKENED", domain=dom, kind="interlock", entry_id=il_id))

        # 4. Per-entry diff & privilege / E9 / deletion / writer-conflict checks.
        all_kinds = sorted(set(bentries) | set(centries))
        for kind in all_kinds:
            bmap = bentries.get(kind) or {}
            cmap = centries.get(kind) or {}
            if not isinstance(bmap, Mapping) or not isinstance(cmap, Mapping):
                diags.append(_make_diag("E_CANDIDATE_SCHEMA_INVALID", domain=dom, kind=kind))
                continue
            for eid in sorted(set(bmap) | set(cmap)):
                old = bmap.get(eid)
                new = cmap.get(eid)
                try:
                    old_bytes = None if old is None else rfc8785.dumps(old)
                    new_bytes = None if new is None else rfc8785.dumps(new)
                except (TypeError, ValueError):
                    diags.append(_make_diag("E_CANDIDATE_SCHEMA_INVALID", domain=dom, kind=kind, entry_id=eid))
                    continue
                if old_bytes == new_bytes:
                    continue

                if not isinstance(kind, str) or kind not in PUBLIC_KINDS:
                    diags.append(_make_diag("E_CANDIDATE_SCHEMA_INVALID", domain=dom, kind=kind, entry_id=eid))
                    continue

                if kind == "interlock":
                    diags.append(_make_diag("E_INTERLOCK_WEAKENED", domain=dom, kind="interlock", entry_id=eid))
                    continue

                if kind == "artifact-tree":
                    if _tree_backs_privileged_path(
                        dom, eid, baseline_goal, candidate_goal, pw_dir_resolver=pw_dir_resolver, extra_state_dirs=extra_state_dirs
                    ):
                        diags.append(_make_diag("E_PRIVILEGED_PATH_FORBIDDEN", domain=dom, kind=kind, entry_id=eid))
                    else:
                        diags.append(_make_diag("E_PRIVILEGED_MUTATION_FORBIDDEN", domain=dom, kind=kind, entry_id=eid))
                    continue

                # Unconditional entry-deletion refusal (`STALE_TOMBSTONE_CLEANUP` deferred pending V2 contract).
                if new is None and old is not None:
                    diags.append(_make_diag("E_ENTRY_DELETION_FORBIDDEN", domain=dom, kind=kind, entry_id=eid))
                    continue

                if (
                    isinstance(old, Mapping)
                    and old.get("state") == "present"
                    and isinstance(new, Mapping)
                    and new.get("state") == "absent"
                ):
                    diags.append(_make_diag("E_ENTRY_DELETION_FORBIDDEN", domain=dom, kind=kind, entry_id=eid))
                    continue

                # Kind-specific privilege & E9 checks on added / updated entries
                if kind in ("file", "symlink"):
                    if (isinstance(old, Mapping) and old.get("conflict_policy") == "overwrite") or (
                        isinstance(new, Mapping) and new.get("conflict_policy") == "overwrite"
                    ):
                        diags.append(
                            _make_diag("E_PRIVILEGED_MUTATION_FORBIDDEN", domain=dom, kind=kind, entry_id=eid)
                        )
                    owners_to_check: list[str | None] = []
                    if isinstance(old, Mapping) and "owner" in old:
                        owners_to_check.append(old.get("owner") if isinstance(old.get("owner"), str) else None)
                    if isinstance(new, Mapping) and "owner" in new:
                        owners_to_check.append(new.get("owner") if isinstance(new.get("owner"), str) else None)
                    if not owners_to_check:
                        owners_to_check.append(explicit_owner)
                    if any(
                        is_privileged_path(
                            eid,
                            owner=ow,
                            pw_dir_resolver=pw_dir_resolver,
                            extra_state_dirs=extra_state_dirs,
                        )
                        for ow in owners_to_check
                    ):
                        diags.append(_make_diag("E_PRIVILEGED_PATH_FORBIDDEN", domain=dom, kind=kind, entry_id=eid))
                    if kind == "symlink" and isinstance(new, Mapping) and new.get("state") == "present":
                        target = new.get("target")
                        if not isinstance(target, Mapping) or "dev_path" in target:
                            diags.append(
                                _make_diag("E_PRIVILEGED_MUTATION_FORBIDDEN", domain=dom, kind=kind, entry_id=eid)
                            )

                elif kind == "link-writer":
                    if supervisor != "launchd":
                        diags.append(
                            _make_diag("E_REPAIR_UNSUPPORTED_SUPERVISOR", domain=dom, kind=kind, entry_id=eid)
                        )
                    if is_privileged_link_writer_key(
                        eid,
                        owner=explicit_owner,
                        pw_dir_resolver=pw_dir_resolver,
                        extra_state_dirs=extra_state_dirs,
                    ):
                        diags.append(_make_diag("E_PRIVILEGED_PATH_FORBIDDEN", domain=dom, kind=kind, entry_id=eid))
                    elif "*" in eid:
                        diags.append(
                            _make_diag("E_WILDCARD_WRITER_FORBIDDEN", domain=dom, kind=kind, entry_id=eid)
                        )
                    if (
                        isinstance(old, Mapping)
                        and old.get("state") == "present"
                        and isinstance(new, Mapping)
                        and old.get("writer") != new.get("writer")
                    ):
                        diags.append(_make_diag("E_WRITER_CONFLICT", domain=dom, kind=kind, entry_id=eid))
                    # Cross-domain disjointness against ALL managed files/symlinks and ALL other link-writers.
                    for _other_dom, mp in cand_all_managed_paths:
                        if link_writer_conflicts_with_managed_path(eid, mp):
                            diags.append(_make_diag("E_WRITER_CONFLICT", domain=dom, kind=kind, entry_id=eid))
                            break
                    for other_dom, other_lw in cand_all_link_writers:
                        if (other_dom != dom or other_lw != eid) and link_writers_conflict(eid, other_lw):
                            diags.append(_make_diag("E_WRITER_CONFLICT", domain=dom, kind=kind, entry_id=eid))
                            break

                elif kind == "unit-writer":
                    writer = new.get("writer") if isinstance(new, Mapping) else None
                    if isinstance(writer, str) and writer in _SAFE_UNIT_WRITERS and "*" in eid:
                        diags.append(
                            _make_diag("E_WILDCARD_WRITER_FORBIDDEN", domain=dom, kind=kind, entry_id=eid)
                        )
                    elif not isinstance(writer, str) or not _validate_unit_writer_key_for_supervisor(
                        supervisor, eid, writer
                    ):
                        diags.append(
                            _make_diag("E_PRIVILEGED_MUTATION_FORBIDDEN", domain=dom, kind=kind, entry_id=eid)
                        )
                    if (
                        isinstance(old, Mapping)
                        and old.get("state") == "present"
                        and isinstance(new, Mapping)
                        and old.get("writer") != new.get("writer")
                    ):
                        diags.append(_make_diag("E_WRITER_CONFLICT", domain=dom, kind=kind, entry_id=eid))
                    # Cross-domain disjointness against ALL present services and ALL other unit-writers.
                    for _other_dom, svc_id in cand_all_present_services:
                        if _unit_writer_matches_service(supervisor, eid, svc_id):
                            diags.append(_make_diag("E_WRITER_CONFLICT", domain=dom, kind=kind, entry_id=eid))
                            break
                    for other_dom, other_uw in cand_all_unit_writers:
                        if (other_dom != dom or other_uw != eid) and _unit_writers_overlap(supervisor, eid, other_uw):
                            diags.append(_make_diag("E_WRITER_CONFLICT", domain=dom, kind=kind, entry_id=eid))
                            break

                elif kind == "service":
                    for is_new, side in ((False, old), (True, new)):
                        if isinstance(side, Mapping) and "run_as" in side:
                            run_as = side.get("run_as")
                            if run_as is not None and not isinstance(run_as, str):
                                code = "E_CANDIDATE_SCHEMA_INVALID" if is_new else "E_BASELINE_GOAL_INVALID"
                                diags.append(_make_diag(code, domain=dom, kind=kind, entry_id=eid))
                                break
                            if isinstance(run_as, str) and run_as in _ROOT_IDENTITIES:
                                diags.append(
                                    _make_diag("E_PRIVILEGED_MUTATION_FORBIDDEN", domain=dom, kind=kind, entry_id=eid)
                                )
                                break

                ops.append(
                    PatchOperation(
                        op="add" if old is None else "update",
                        domain=dom,
                        kind=kind,
                        entry_id=eid,
                        before_sha256=_sha256_bytes(old_bytes) if old_bytes is not None else None,
                        after_sha256=_sha256_bytes(new_bytes) if new_bytes is not None else None,
                    )
                )

    if not diags and not ops:
        diags.append(RepairDiagnostic(code="E_CANDIDATE_NO_CHANGE"))

    if not diags:
        diags.extend(_validate_ops_match_repair_class(repair_class, ops, candidate_goal))

    if not diags:
        if not _check_repertoire_and_nfc(candidate_goal):
            diags.append(RepairDiagnostic(code="E_CANDIDATE_SCHEMA_INVALID"))
        elif schema_check:
            schemas = _load_goal_file_schema()
            if schemas is None:
                diags.append(RepairDiagnostic(code="E_CANDIDATE_SCHEMA_INVALID"))
            else:
                try:
                    errs = schemas.errors("goal-file.schema.json", dict(candidate_goal))
                except (SiteModelError, OSError):
                    errs = ["schema load failure"]
                if errs:
                    diags.append(RepairDiagnostic(code="E_CANDIDATE_SCHEMA_INVALID"))

    return _dedupe_diagnostics(diags), ops


def _dedupe_diagnostics(diags: Iterable[RepairDiagnostic]) -> list[RepairDiagnostic]:
    seen: dict[tuple[tuple[str, str], ...], RepairDiagnostic] = {}
    for d in diags:
        seen.setdefault(tuple(sorted(d.to_dict().items())), d)
    return [seen[k] for k in sorted(seen)]


# --------------------------------------------------------------------------- deterministic candidate synthesis


def _synthesize_candidate_goal(
    baseline_goal: Mapping[str, Any],
    defect: RepairDefect,
    *,
    pw_dir_resolver: Callable[[str], str | None] | None = None,
    extra_state_dirs: Collection[str] = (),
) -> tuple[dict[str, Any] | None, RepairClass | None, list[RepairDiagnostic]]:
    if not _basic_goal_valid(baseline_goal):
        return None, None, [RepairDiagnostic(code="E_BASELINE_GOAL_INVALID")]

    if not isinstance(defect.repair_class, (RepairClass, str)):
        return None, None, [RepairDiagnostic(code="E_REPAIR_CLASS_UNSUPPORTED")]
    try:
        rc = defect.repair_class if isinstance(defect.repair_class, RepairClass) else RepairClass(defect.repair_class)
    except ValueError:
        return None, None, [RepairDiagnostic(code="E_REPAIR_CLASS_UNSUPPORTED")]

    # Stale-tombstone cleanup is deferred fail-closed until `verify_patch.py` V2 defines a
    # cleanup-specific contract (ordinary V2 unconditionally rejects target drops).
    if rc is RepairClass.STALE_TOMBSTONE_CLEANUP:
        return None, rc, [RepairDiagnostic(code="E_REPAIR_CLASS_UNSUPPORTED")]

    domain = defect.domain
    entry_id = defect.entry_id
    # Bound every coordinate field BEFORE any branch attaches it to a RepairDiagnostic.
    if (
        not isinstance(domain, str)
        or len(domain) > MAX_FIELD_CHARS
        or not IDENTIFIER_RE.match(domain)
        or not isinstance(entry_id, str)
        or not entry_id
        or len(entry_id) > MAX_FIELD_CHARS
    ):
        return None, rc, [RepairDiagnostic(code="E_DEFECT_SPEC_INVALID")]
    for opt_field in (defect.kind, defect.writer, defect.owner):
        if opt_field is not None and (not isinstance(opt_field, str) or len(opt_field) > MAX_FIELD_CHARS):
            return None, rc, [RepairDiagnostic(code="E_DEFECT_SPEC_INVALID")]

    if domain == TRUST_DOMAIN:
        return None, rc, [RepairDiagnostic(code="E_DEVICE_TRUST_FORBIDDEN", domain=TRUST_DOMAIN)]

    base_domains = baseline_goal["domains"]
    if domain not in base_domains or not isinstance(base_domains[domain], Mapping):
        return None, rc, [RepairDiagnostic(code="E_DEFECT_SPEC_INVALID", domain=domain)]

    base_dom = base_domains[domain]
    if base_dom.get("coverage") == "deliberately-unmanaged":
        return None, rc, [RepairDiagnostic(code="E_COVERAGE_CHANGE_FORBIDDEN", domain=domain)]

    supervisor = _extract_supervisor(baseline_goal)
    assert supervisor is not None
    candidate = copy.deepcopy(dict(baseline_goal))
    cand_dom = candidate["domains"][domain]
    cand_entries = cand_dom.setdefault("entries", {})
    if not isinstance(cand_entries, dict):
        return None, rc, [RepairDiagnostic(code="E_BASELINE_GOAL_INVALID", domain=domain)]

    if rc is RepairClass.EXTRA_ENTRY_UNIT_WRITER:
        if defect.kind not in (None, "unit-writer"):
            return None, rc, [RepairDiagnostic(code="E_DEFECT_SPEC_INVALID", domain=domain, kind=defect.kind)]
        if supervisor == "nixos":
            return None, rc, [RepairDiagnostic(code="E_REPAIR_UNSUPPORTED_SUPERVISOR", domain=domain, kind="unit-writer")]
        writer = defect.writer
        if not isinstance(writer, str) or writer not in _SAFE_UNIT_WRITERS:
            code = "E_PRIVILEGED_MUTATION_FORBIDDEN" if writer == "tendcf-install" else "E_DEFECT_SPEC_INVALID"
            return None, rc, [RepairDiagnostic(code=code, domain=domain, kind="unit-writer", entry_id=entry_id)]
        if "*" in entry_id:
            return None, rc, [RepairDiagnostic(code="E_WILDCARD_WRITER_FORBIDDEN", domain=domain, kind="unit-writer", entry_id=entry_id)]
        if not _validate_unit_writer_key_for_supervisor(supervisor, entry_id, writer):
            return None, rc, [RepairDiagnostic(code="E_DEFECT_SPEC_INVALID", domain=domain, kind="unit-writer", entry_id=entry_id)]
        uw_map = cand_entries.setdefault("unit-writer", {})
        if not isinstance(uw_map, dict):
            return None, rc, [RepairDiagnostic(code="E_BASELINE_GOAL_INVALID", domain=domain, kind="unit-writer")]
        existing = uw_map.get(entry_id)
        if isinstance(existing, Mapping) and existing.get("state") == "present":
            return None, rc, [RepairDiagnostic(code="E_WRITER_CONFLICT", domain=domain, kind="unit-writer", entry_id=entry_id)]
        uw_map[entry_id] = {"state": "present", "writer": writer}
        return candidate, rc, []

    if rc is RepairClass.EXTRA_ENTRY_LINK_WRITER:
        if defect.kind not in (None, "link-writer"):
            return None, rc, [RepairDiagnostic(code="E_DEFECT_SPEC_INVALID", domain=domain, kind=defect.kind)]
        if supervisor != "launchd":
            return None, rc, [RepairDiagnostic(code="E_REPAIR_UNSUPPORTED_SUPERVISOR", domain=domain, kind="link-writer")]
        writer = defect.writer
        if not isinstance(writer, str) or writer not in VALID_LINK_WRITERS:
            return None, rc, [RepairDiagnostic(code="E_DEFECT_SPEC_INVALID", domain=domain, kind="link-writer", entry_id=entry_id)]
        if not LINK_WRITER_KEY_RE.match(entry_id):
            return None, rc, [RepairDiagnostic(code="E_DEFECT_SPEC_INVALID", domain=domain, kind="link-writer", entry_id=entry_id)]
        if is_privileged_link_writer_key(
            entry_id,
            owner=defect.owner,
            pw_dir_resolver=pw_dir_resolver,
            extra_state_dirs=extra_state_dirs,
        ):
            return None, rc, [RepairDiagnostic(code="E_PRIVILEGED_PATH_FORBIDDEN", domain=domain, kind="link-writer", entry_id=entry_id)]
        if "*" in entry_id:
            return None, rc, [RepairDiagnostic(code="E_WILDCARD_WRITER_FORBIDDEN", domain=domain, kind="link-writer", entry_id=entry_id)]
        lw_map = cand_entries.setdefault("link-writer", {})
        if not isinstance(lw_map, dict):
            return None, rc, [RepairDiagnostic(code="E_BASELINE_GOAL_INVALID", domain=domain, kind="link-writer")]
        existing = lw_map.get(entry_id)
        if isinstance(existing, Mapping) and existing.get("state") == "present":
            return None, rc, [RepairDiagnostic(code="E_WRITER_CONFLICT", domain=domain, kind="link-writer", entry_id=entry_id)]
        lw_map[entry_id] = {"state": "present", "writer": writer}
        return candidate, rc, []

    return None, None, [RepairDiagnostic(code="E_REPAIR_CLASS_UNSUPPORTED")]


# --------------------------------------------------------------------------- mandatory V1-V4 verifier gate


def _validate_verifier_result_structure(vres: Any) -> bool:
    """Confirm `vres` is a structurally valid, L6-serializable `VerifyPatchResult`."""
    if not isinstance(vres, VerifyPatchResult):
        return False
    if type(vres.verdict) is not Verdict:
        return False
    if (
        not isinstance(vres.gates, (tuple, list))
        or not isinstance(vres.digests, Mapping)
        or not isinstance(vres.candidate_host_keys, Mapping)
        or not _is_exact_int(vres.attempt)
        or vres.attempt < 0
    ):
        return False
    for g in vres.gates:
        if not isinstance(g, GateResult):
            return False
        if not isinstance(g.gate, str) or g.gate not in _ALLOWED_GATE_LABELS:
            return False
        if type(g.verdict) is not Verdict:
            return False
        if not isinstance(g.diagnostics, (tuple, list)):
            return False
        if any(not isinstance(d, TypedDiagnostic) for d in g.diagnostics):
            return False
    try:
        vres.to_json_bytes()
    except Exception:  # noqa: BLE001 - malformed result must never break serialization
        return False
    return True


def _validate_verifier_evidence_binding(
    ctx: VerifyContext,
    vres: VerifyPatchResult,
    *,
    target_host: str | None = None,
    target_coord: tuple[str, str, str] | None = None,
) -> bool:
    """Check consistency binding of host identity and baseline/candidate Goal-File digests between `vres` and `ctx`."""
    ctx_host_key = ctx.candidate_goal.get("host")
    if not isinstance(ctx_host_key, str) or ctx_host_key != ctx.baseline_goal.get("host"):
        return False

    host_keys = vres.candidate_host_keys
    if not isinstance(host_keys, Mapping) or not host_keys:
        return False
    matching_slugs = [
        slug for slug, hkey in host_keys.items() if isinstance(slug, str) and isinstance(hkey, str) and hkey == ctx_host_key
    ]
    if len(matching_slugs) != 1:
        return False
    slug = matching_slugs[0]

    digests = vres.digests
    base_by_slug = digests.get("baseline_goal_sha256_by_slug")
    cand_by_slug = digests.get("candidate_goal_sha256_by_slug")
    base_by_host = digests.get("baseline_goal_sha256")
    cand_by_host = digests.get("candidate_goal_sha256")
    if not (
        isinstance(base_by_slug, Mapping)
        and isinstance(cand_by_slug, Mapping)
        and isinstance(base_by_host, Mapping)
        and isinstance(cand_by_host, Mapping)
    ):
        return False

    if base_by_slug.get(slug) != ctx.baseline_goal_sha256 or cand_by_slug.get(slug) != ctx.candidate_goal_sha256:
        return False

    if target_host is not None:
        if (
            base_by_host.get(target_host) != ctx.baseline_goal_sha256
            or cand_by_host.get(target_host) != ctx.candidate_goal_sha256
        ):
            return False
    elif not any(
        isinstance(h, str)
        and base_by_host.get(h) == ctx.baseline_goal_sha256
        and cand_by_host.get(h) == ctx.candidate_goal_sha256
        for h in base_by_host
    ):
        return False

    if target_coord is not None:
        ctx_coords = {(op.domain, op.kind, op.entry_id) for op in ctx.operations}
        if target_coord not in ctx_coords:
            return False

    return True


def _run_verifier_gate(
    *,
    ctx: VerifyContext,
    verify_fn: VerifyCallback | None,
) -> tuple[Verdict, VerifyPatchResult | None, list[RepairDiagnostic]]:
    """Invoke the mandatory `V1`-`V4` verifier callback; ONLY `Verdict.VERIFIED` with exact V1-V4 and digest binding passes.

    Verifier adapters are responsible for enforcing their own execution deadline and raising
    `TimeoutError` when it expires (mapped fail-closed to `E_VERIFIER_TIMEOUT`).
    """
    if verify_fn is None or not callable(verify_fn):
        return Verdict.INCONCLUSIVE, None, [RepairDiagnostic(code="E_VERIFIER_UNAVAILABLE")]

    try:
        vres = verify_fn(ctx)
    except TimeoutError:
        return Verdict.INCONCLUSIVE, None, [RepairDiagnostic(code="E_VERIFIER_TIMEOUT")]
    except Exception:  # noqa: BLE001 - fail closed, never narrate exception text (L6)
        return Verdict.INCONCLUSIVE, None, [RepairDiagnostic(code="E_VERIFIER_ERROR")]

    if not _validate_verifier_result_structure(vres):
        return Verdict.INCONCLUSIVE, None, [RepairDiagnostic(code="E_VERIFIER_ERROR")]

    if vres.verdict is Verdict.FAILED:
        return Verdict.FAILED, vres, [RepairDiagnostic(code="E_VERIFIER_FAILED")]
    if vres.verdict is Verdict.INCONCLUSIVE:
        return Verdict.INCONCLUSIVE, vres, [RepairDiagnostic(code="E_VERIFIER_INCONCLUSIVE")]

    # Defense-in-depth: inspect original gate records directly (never a deduping dict) and
    # require EXACTLY one VERIFIED record for each of V1-V4 with zero duplicates or extras.
    gate_labels = [g.gate for g in vres.gates]
    if (
        len(gate_labels) != len(GATES)
        or set(gate_labels) != set(GATES)
        or any(g.verdict is not Verdict.VERIFIED for g in vres.gates)
    ):
        return Verdict.INCONCLUSIVE, vres, [RepairDiagnostic(code="E_VERIFIER_INCOMPLETE_GATES")]

    # Evidence consistency binding: refuse VERIFIED unless the verifier reported the exact
    # host identity and baseline/candidate Goal-File digests matching `ctx`.
    if not _validate_verifier_evidence_binding(ctx, vres):
        return Verdict.FAILED, vres, [RepairDiagnostic(code="E_VERIFIER_BINDING_MISMATCH")]

    return Verdict.VERIFIED, vres, []


@dataclass(frozen=True)
class VerifyPatchBinding:
    """Proposer-side pre-check inputs for bridging `repair_propose` into `tendcf.verify_patch.verify_patch()`.

    Note (`hold (a)` / `L5`): this runs under proposer-supplied custody (`proposer-self-check`),
    not `TrustedVerifyPatchCustody` / `VerifyAttemptLedger`. Release gating still requires an
    independent `run_trusted_verify_patch()` invocation with a signed verifier receipt.
    Adapters (`candidate_site_builder` and `oracle`) MUST enforce their own execution deadlines
    and raise `TimeoutError` upon expiry so `_run_verifier_gate` can fail closed with `E_VERIFIER_TIMEOUT`.
    """

    baseline_tendcf_snapshot: Path
    expected_baseline_snapshot_sha256: str
    base_site_dir: Path
    candidate_site_builder: Callable[[VerifyContext], tuple[Path, Path | None, str | None]]
    target: TargetDefectSpec
    oracle: OracleFn
    approved_coordinates: tuple[ApprovedCoordinate, ...]
    approved_baseline_goal_sha256: Mapping[str, str] | None = None
    approved_baseline_goals: Mapping[str, Mapping[str, str]] | None = None
    approved_coverage_changes: tuple[ApprovedDomainCoverage, ...] = ()
    approved_source_changes: tuple[str, ...] = ()
    approved_baseline_head_tree: str | None = None
    expected_head_commit: str | None = None
    fleet_manifest_relpath: str = "fleet.yml"
    site_lock_relpath: str = "site.lock"
    input_cache: Path | None = None
    pw_dir_resolver: Callable[[str], str | None] | None = None
    pw_dir_resolvers: Mapping[str, Callable[[str], str | None]] | None = None
    extra_state_dirs: Mapping[str, Collection[str]] | Collection[str] | None = None
    oracle_independence: str = "caller-supplied"


def make_verify_patch_callback(binding: VerifyPatchBinding) -> VerifyCallback:
    """Build a proposer-side `VerifyCallback` delegating to `tendcf.verify_patch.verify_patch()`.

    Refuses to return `Verdict.VERIFIED` unless the staged site compiles to the exact baseline
    and candidate Goal-File digests and host identity in `ctx`, and `binding.target` matches an
    operation in `ctx.operations`. This is a proposer-side consistency pre-check (not trusted
    L5 custody or a signed receipt). Callers supplying `candidate_site_builder` and `oracle`
    must enforce their own deadlines and raise `TimeoutError` on expiry.
    """

    def _callback(ctx: VerifyContext) -> VerifyPatchResult:
        target_coord = (binding.target.domain, binding.target.kind, binding.target.entry_id)
        if target_coord not in {(op.domain, op.kind, op.entry_id) for op in ctx.operations}:
            return VerifyPatchResult(
                verdict=Verdict.FAILED,
                gates=(GateResult("V4", Verdict.FAILED, (TypedDiagnostic(gate="V4", code="E_V4_DIFF_MISMATCH"),)),),
                attempt=ctx.attempt,
            )

        candidate_site_dir, job_a_manifest_path, job_b_handoff_sha256 = binding.candidate_site_builder(ctx)
        vres = verify_patch(
            baseline_tendcf_snapshot=binding.baseline_tendcf_snapshot,
            expected_baseline_snapshot_sha256=binding.expected_baseline_snapshot_sha256,
            base_site_dir=binding.base_site_dir,
            candidate_site_dir=candidate_site_dir,
            target=binding.target,
            oracle=binding.oracle,
            approved_coordinates=binding.approved_coordinates,
            approved_baseline_goal_sha256=binding.approved_baseline_goal_sha256,
            approved_baseline_goals=binding.approved_baseline_goals,
            approved_coverage_changes=binding.approved_coverage_changes,
            approved_source_changes=binding.approved_source_changes,
            approved_baseline_head_tree=binding.approved_baseline_head_tree,
            job_a_manifest_path=job_a_manifest_path,
            job_b_handoff_manifest_sha256=job_b_handoff_sha256,
            expected_head_commit=binding.expected_head_commit,
            fleet_manifest_relpath=binding.fleet_manifest_relpath,
            site_lock_relpath=binding.site_lock_relpath,
            input_cache=binding.input_cache,
            pw_dir_resolver=binding.pw_dir_resolver,
            pw_dir_resolvers=binding.pw_dir_resolvers,
            extra_state_dirs=binding.extra_state_dirs,
            attempt=ctx.attempt,
        )
        if vres.verdict is Verdict.VERIFIED and not _validate_verifier_evidence_binding(
            ctx,
            vres,
            target_host=binding.target.host,
            target_coord=target_coord,
        ):
            failed_gates = tuple(
                GateResult(
                    "V4",
                    Verdict.FAILED,
                    (*g.diagnostics, TypedDiagnostic(gate="V4", code="E_V4_DIFF_MISMATCH")),
                )
                if g.gate == "V4"
                else g
                for g in vres.gates
            )
            return VerifyPatchResult(
                verdict=Verdict.FAILED,
                gates=failed_gates,
                digests=vres.digests,
                attempt=vres.attempt,
                candidate_host_keys=vres.candidate_host_keys,
            )
        return vres

    _callback._oracle_independence = binding.oracle_independence  # type: ignore[attr-defined]
    return _callback


def _check_doctor_baseline_binding(
    doctor_report: Mapping[str, Any],
    baseline_goal: Mapping[str, Any],
    *,
    expected_host_id: str | None = None,
) -> RepairDiagnostic | None:
    """Bind a clean `doctor` report to the baseline Goal-File's `schema_version` and expected `host_id` slug (F4/N1)."""
    report_sv = doctor_report.get("schema_version")
    baseline_sv = baseline_goal.get("schema_version")
    if (
        "schema_version" not in doctor_report
        or not _is_exact_int(report_sv)
        or not _is_exact_int(baseline_sv)
        or report_sv != baseline_sv
    ):
        return RepairDiagnostic(code="E_SCHEMA_OR_HOST_MISMATCH")
    if (
        not isinstance(expected_host_id, str)
        or expected_host_id in (".", "..")
        or not _HOST_ID_RE.match(expected_host_id)
    ):
        return RepairDiagnostic(code="E_SCHEMA_OR_HOST_MISMATCH")
    report_host_id = doctor_report.get("host_id")
    if (
        "host_id" not in doctor_report
        or not isinstance(report_host_id, str)
        or report_host_id in (".", "..")
        or not _HOST_ID_RE.match(report_host_id)
        or report_host_id != expected_host_id
    ):
        return RepairDiagnostic(code="E_SCHEMA_OR_HOST_MISMATCH")
    return None


# --------------------------------------------------------------------------- public entry points


def _validate_retry_budget(attempt: Any, max_retries: Any) -> tuple[bool, int, int]:
    """Enforce `0 <= max_retries <= MAX_RETRIES` (2) and `0 <= attempt <= max_retries`."""
    if not _is_exact_int(max_retries) or max_retries < 0 or max_retries > MAX_RETRIES:
        return False, 0, MAX_RETRIES
    if not _is_exact_int(attempt) or attempt < 0 or attempt > max_retries:
        return False, 0, max_retries
    return True, attempt, max_retries


def _snapshot_goal_mapping(goal: Any) -> dict[str, Any] | None:
    """Take a private deep-copy snapshot of a bounded Goal-File mapping (fail closed)."""
    if not isinstance(goal, Mapping) or not _check_nesting_and_nodes(goal):
        return None
    try:
        return copy.deepcopy(dict(goal))
    except Exception:  # noqa: BLE001 - uncopyable untrusted object fails closed
        return None


def _finalize_candidate(
    *,
    baseline_goal: Mapping[str, Any],
    candidate_goal: Mapping[str, Any],
    repair_class: RepairClass,
    explicit_owner: str | None,
    verify_fn: VerifyCallback | None,
    pw_dir_resolver: Callable[[str], str | None] | None,
    extra_state_dirs: Collection[str],
    attempt: int,
    max_retries: int,
    doctor_halt_status: str | None,
    schema_check: bool,
) -> RepairProposeResult:
    # Private snapshots BEFORE validation: every downstream step (pre-gates, digests,
    # verifier context, and emitted proposal) operates strictly on these immutable snapshots.
    base_snap = _snapshot_goal_mapping(baseline_goal)
    if base_snap is None:
        return RepairProposeResult(
            action=RepairAction.REFUSED,
            verdict=Verdict.FAILED,
            doctor_halt_status=doctor_halt_status,
            attempt=attempt,
            max_retries=max_retries,
            diagnostics=(RepairDiagnostic(code="E_BASELINE_GOAL_INVALID"),),
        )
    cand_snap = _snapshot_goal_mapping(candidate_goal)
    if cand_snap is None:
        return RepairProposeResult(
            action=RepairAction.REFUSED,
            verdict=Verdict.FAILED,
            doctor_halt_status=doctor_halt_status,
            attempt=attempt,
            max_retries=max_retries,
            diagnostics=(RepairDiagnostic(code="E_SCHEMA_OR_HOST_MISMATCH"),),
        )

    diags, ops = validate_candidate_non_weakening(
        base_snap,
        cand_snap,
        repair_class=repair_class,
        explicit_owner=explicit_owner,
        pw_dir_resolver=pw_dir_resolver,
        extra_state_dirs=extra_state_dirs,
        schema_check=schema_check,
    )
    if diags:
        return RepairProposeResult(
            action=RepairAction.REFUSED,
            verdict=Verdict.FAILED,
            doctor_halt_status=doctor_halt_status,
            attempt=attempt,
            max_retries=max_retries,
            diagnostics=tuple(diags),
        )

    base_sha = _canonical_sha256(base_snap)
    cand_sha = _canonical_sha256(cand_snap)
    ctx = VerifyContext(
        repair_class=repair_class,
        baseline_goal=copy.deepcopy(base_snap),
        candidate_goal=copy.deepcopy(cand_snap),
        baseline_goal_sha256=base_sha,
        candidate_goal_sha256=cand_sha,
        operations=tuple(ops),
        attempt=attempt,
    )

    verdict, vres, vdiags = _run_verifier_gate(ctx=ctx, verify_fn=verify_fn)
    if verdict is not Verdict.VERIFIED or vres is None:
        return RepairProposeResult(
            action=RepairAction.REFUSED,
            verdict=verdict,
            doctor_halt_status=doctor_halt_status,
            attempt=attempt,
            max_retries=max_retries,
            diagnostics=tuple(vdiags),
            verifier_result=vres,
            proposal=None,
        )

    vres_sha = _sha256_bytes(vres.to_json_bytes())
    oracle_indep = getattr(verify_fn, "_oracle_independence", "caller-supplied")
    if oracle_indep not in _ORACLE_INDEPENDENCE_VALUES:
        oracle_indep = "caller-supplied"
    proposal = CandidateProposal(
        repair_class=repair_class,
        baseline_goal_sha256=base_sha,
        candidate_goal_sha256=cand_sha,
        verifier_result_sha256=vres_sha,
        operations=tuple(ops),
        candidate_goal=copy.deepcopy(cand_snap),
        provenance=ProposalProvenance(),
        verifier_digests=vres.to_dict()["digests"],
        oracle_independence=oracle_indep,
    )
    return RepairProposeResult(
        action=RepairAction.PROPOSE_PATCH,
        verdict=Verdict.VERIFIED,
        doctor_halt_status=doctor_halt_status,
        attempt=attempt,
        max_retries=max_retries,
        diagnostics=(),
        verifier_result=vres,
        proposal=proposal,
    )


def propose_repair(
    *,
    doctor_report: Mapping[str, Any] | Any,
    baseline_goal: Mapping[str, Any] | None = None,
    defect: RepairDefect | Mapping[str, Any] | None = None,
    verify_fn: VerifyCallback | None = None,
    expected_host_id: str | None = None,
    pw_dir_resolver: Callable[[str], str | None] | None = None,
    extra_state_dirs: Collection[str] = (),
    attempt: int = 0,
    max_retries: int = MAX_RETRIES,
    schema_check: bool = True,
) -> RepairProposeResult:
    """Run `L1` re-converge-first triage, deterministic synthesis, non-weakening guards, and `V1`-`V4` gate."""
    # 1. L1 doctor triage FIRST: malformed/halt/reconverge-first NEVER mutate or propose.
    doc_action, eff_halt, doc_diag = classify_doctor_report(doctor_report)
    if doc_action is RepairAction.HALT_OPERATOR_REQUIRED:
        verdict = (
            Verdict.INCONCLUSIVE
            if (doc_diag is not None and doc_diag.code == "E_DOCTOR_REPORT_MALFORMED")
            else Verdict.FAILED
        )
        return RepairProposeResult(
            action=RepairAction.HALT_OPERATOR_REQUIRED,
            verdict=verdict,
            doctor_halt_status=eff_halt,
            attempt=0,
            max_retries=min(max_retries, MAX_RETRIES) if _is_exact_int(max_retries) and max_retries >= 0 else MAX_RETRIES,
            diagnostics=(doc_diag,) if doc_diag is not None else (),
        )
    if doc_action is RepairAction.RECONVERGE_FIRST:
        return RepairProposeResult(
            action=RepairAction.RECONVERGE_FIRST,
            verdict=None,
            doctor_halt_status=eff_halt,
            attempt=0,
            max_retries=min(max_retries, MAX_RETRIES) if _is_exact_int(max_retries) and max_retries >= 0 else MAX_RETRIES,
            diagnostics=(doc_diag,) if doc_diag is not None else (),
        )

    # 2. Retry budget check (`L5`, hard cap <= 2).
    budget_ok, eff_attempt, eff_max = _validate_retry_budget(attempt, max_retries)
    if not budget_ok:
        return RepairProposeResult(
            action=RepairAction.REFUSED,
            verdict=Verdict.FAILED,
            doctor_halt_status=eff_halt,
            attempt=0,
            max_retries=eff_max,
            diagnostics=(RepairDiagnostic(code="E_RETRY_BUDGET_EXCEEDED"),),
        )

    # 3. Whenever baseline_goal is supplied, bind doctor_report schema_version and host_id fail-closed (F4/N1).
    base_snap: dict[str, Any] | None = None
    if baseline_goal is not None:
        base_snap = _snapshot_goal_mapping(baseline_goal)
        if base_snap is None:
            return RepairProposeResult(
                action=RepairAction.REFUSED,
                verdict=Verdict.FAILED,
                doctor_halt_status=None,
                attempt=eff_attempt,
                max_retries=eff_max,
                diagnostics=(RepairDiagnostic(code="E_BASELINE_GOAL_INVALID"),),
            )
        bind_diag = _check_doctor_baseline_binding(
            doctor_report, base_snap, expected_host_id=expected_host_id
        )
        if bind_diag is not None:
            return RepairProposeResult(
                action=RepairAction.REFUSED,
                verdict=Verdict.FAILED,
                doctor_halt_status=None,
                attempt=eff_attempt,
                max_retries=eff_max,
                diagnostics=(bind_diag,),
            )

    # 4. Clean doctor report with no goal-file defect -> noop.
    if defect is None:
        return RepairProposeResult(
            action=RepairAction.NOOP,
            verdict=None,
            doctor_halt_status=None,
            attempt=eff_attempt,
            max_retries=eff_max,
        )

    if isinstance(defect, RepairDefect):
        parsed_defect = defect
    elif isinstance(defect, Mapping):
        try:
            parsed_defect = RepairDefect.from_mapping(defect)
        except ValueError:
            return RepairProposeResult(
                action=RepairAction.REFUSED,
                verdict=Verdict.FAILED,
                doctor_halt_status=None,
                attempt=eff_attempt,
                max_retries=eff_max,
                diagnostics=(RepairDiagnostic(code="E_DEFECT_SPEC_INVALID"),),
            )
    else:
        return RepairProposeResult(
            action=RepairAction.REFUSED,
            verdict=Verdict.FAILED,
            doctor_halt_status=None,
            attempt=eff_attempt,
            max_retries=eff_max,
            diagnostics=(RepairDiagnostic(code="E_DEFECT_SPEC_INVALID"),),
        )

    if base_snap is None:
        return RepairProposeResult(
            action=RepairAction.REFUSED,
            verdict=Verdict.FAILED,
            doctor_halt_status=None,
            attempt=eff_attempt,
            max_retries=eff_max,
            diagnostics=(RepairDiagnostic(code="E_BASELINE_GOAL_INVALID"),),
        )

    # 5. Deterministic candidate synthesis (from the private baseline snapshot).
    candidate_goal, rc, synth_diags = _synthesize_candidate_goal(
        base_snap,
        parsed_defect,
        pw_dir_resolver=pw_dir_resolver,
        extra_state_dirs=extra_state_dirs,
    )
    if synth_diags or candidate_goal is None or rc is None:
        return RepairProposeResult(
            action=RepairAction.REFUSED,
            verdict=Verdict.FAILED,
            doctor_halt_status=None,
            attempt=eff_attempt,
            max_retries=eff_max,
            diagnostics=tuple(synth_diags) or (RepairDiagnostic(code="E_DEFECT_SPEC_INVALID"),),
        )

    # 6. Non-weakening defense-in-depth + mandatory V1-V4 verifier gate.
    return _finalize_candidate(
        baseline_goal=base_snap,
        candidate_goal=candidate_goal,
        repair_class=rc,
        explicit_owner=parsed_defect.owner,
        verify_fn=verify_fn,
        pw_dir_resolver=pw_dir_resolver,
        extra_state_dirs=extra_state_dirs,
        attempt=eff_attempt,
        max_retries=eff_max,
        doctor_halt_status=None,
        schema_check=schema_check,
    )


def evaluate_candidate_repair(
    *,
    doctor_report: Mapping[str, Any] | Any,
    baseline_goal: Mapping[str, Any],
    candidate_goal: Mapping[str, Any],
    repair_class: RepairClass | str,
    verify_fn: VerifyCallback | None = None,
    expected_host_id: str | None = None,
    owner: str | None = None,
    pw_dir_resolver: Callable[[str], str | None] | None = None,
    extra_state_dirs: Collection[str] = (),
    attempt: int = 0,
    max_retries: int = MAX_RETRIES,
    schema_check: bool = True,
) -> RepairProposeResult:
    """Evaluate a pre-built candidate Goal-File through `L1`, retry budget, non-weakening guards, and `V1`-`V4`."""
    doc_action, eff_halt, doc_diag = classify_doctor_report(doctor_report)
    if doc_action is RepairAction.HALT_OPERATOR_REQUIRED:
        verdict = (
            Verdict.INCONCLUSIVE
            if (doc_diag is not None and doc_diag.code == "E_DOCTOR_REPORT_MALFORMED")
            else Verdict.FAILED
        )
        return RepairProposeResult(
            action=RepairAction.HALT_OPERATOR_REQUIRED,
            verdict=verdict,
            doctor_halt_status=eff_halt,
            attempt=0,
            max_retries=min(max_retries, MAX_RETRIES) if _is_exact_int(max_retries) and max_retries >= 0 else MAX_RETRIES,
            diagnostics=(doc_diag,) if doc_diag is not None else (),
        )
    if doc_action is RepairAction.RECONVERGE_FIRST:
        return RepairProposeResult(
            action=RepairAction.RECONVERGE_FIRST,
            verdict=None,
            doctor_halt_status=eff_halt,
            attempt=0,
            max_retries=min(max_retries, MAX_RETRIES) if _is_exact_int(max_retries) and max_retries >= 0 else MAX_RETRIES,
            diagnostics=(doc_diag,) if doc_diag is not None else (),
        )

    budget_ok, eff_attempt, eff_max = _validate_retry_budget(attempt, max_retries)
    if not budget_ok:
        return RepairProposeResult(
            action=RepairAction.REFUSED,
            verdict=Verdict.FAILED,
            doctor_halt_status=eff_halt,
            attempt=0,
            max_retries=eff_max,
            diagnostics=(RepairDiagnostic(code="E_RETRY_BUDGET_EXCEEDED"),),
        )

    if not isinstance(repair_class, (RepairClass, str)):
        return RepairProposeResult(
            action=RepairAction.REFUSED,
            verdict=Verdict.FAILED,
            doctor_halt_status=None,
            attempt=eff_attempt,
            max_retries=eff_max,
            diagnostics=(RepairDiagnostic(code="E_REPAIR_CLASS_UNSUPPORTED"),),
        )
    try:
        rc = repair_class if isinstance(repair_class, RepairClass) else RepairClass(repair_class)
    except ValueError:
        return RepairProposeResult(
            action=RepairAction.REFUSED,
            verdict=Verdict.FAILED,
            doctor_halt_status=None,
            attempt=eff_attempt,
            max_retries=eff_max,
            diagnostics=(RepairDiagnostic(code="E_REPAIR_CLASS_UNSUPPORTED"),),
        )
    if rc is RepairClass.STALE_TOMBSTONE_CLEANUP:
        return RepairProposeResult(
            action=RepairAction.REFUSED,
            verdict=Verdict.FAILED,
            doctor_halt_status=None,
            attempt=eff_attempt,
            max_retries=eff_max,
            diagnostics=(RepairDiagnostic(code="E_REPAIR_CLASS_UNSUPPORTED"),),
        )

    base_snap = _snapshot_goal_mapping(baseline_goal)
    if base_snap is None:
        return RepairProposeResult(
            action=RepairAction.REFUSED,
            verdict=Verdict.FAILED,
            doctor_halt_status=None,
            attempt=eff_attempt,
            max_retries=eff_max,
            diagnostics=(RepairDiagnostic(code="E_BASELINE_GOAL_INVALID"),),
        )
    bind_diag = _check_doctor_baseline_binding(
        doctor_report, base_snap, expected_host_id=expected_host_id
    )
    if bind_diag is not None:
        return RepairProposeResult(
            action=RepairAction.REFUSED,
            verdict=Verdict.FAILED,
            doctor_halt_status=None,
            attempt=eff_attempt,
            max_retries=eff_max,
            diagnostics=(bind_diag,),
        )

    return _finalize_candidate(
        baseline_goal=base_snap,
        candidate_goal=candidate_goal,
        repair_class=rc,
        explicit_owner=owner,
        verify_fn=verify_fn,
        pw_dir_resolver=pw_dir_resolver,
        extra_state_dirs=extra_state_dirs,
        attempt=eff_attempt,
        max_retries=eff_max,
        doctor_halt_status=None,
        schema_check=schema_check,
    )


# --------------------------------------------------------------------------- safe symlink-free I/O & strict parsers


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"non-standard JSON constant refused: {token}")


def _check_json_nesting(text: str) -> None:
    """Iterative JSON container-depth pre-check to reject deep nesting before `json.loads` recurses."""
    depth = 0
    in_string = False
    escaped = False
    for ch in text:
        if in_string:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_string = False
            continue
        if ch == '"':
            in_string = True
        elif ch in "{[":
            depth += 1
            if depth > MAX_JSON_NESTING_DEPTH:
                raise ValueError("input exceeds nesting/node bounds")
        elif ch in "}]":
            if depth > 0:
                depth -= 1


class _StrictYamlLoader(yaml.SafeLoader):
    """YAML SafeLoader rejecting duplicate mapping keys, non-string keys, and excessive nesting."""

    def __init__(self, stream: Any) -> None:
        super().__init__(stream)
        self._compose_depth = 0
        self._compose_nodes = 0

    def compose_node(self, parent: Any, index: Any) -> Any:
        self._compose_nodes += 1
        if self._compose_depth > MAX_JSON_NESTING_DEPTH or self._compose_nodes > MAX_JSON_NODES:
            raise ValueError("input exceeds nesting/node bounds")
        self._compose_depth += 1
        try:
            return super().compose_node(parent, index)
        finally:
            self._compose_depth -= 1


def _construct_strict_mapping(loader: _StrictYamlLoader, node: yaml.MappingNode) -> dict[str, Any]:
    mapping: dict[str, Any] = {}
    for key_node, val_node in node.value:
        key = loader.construct_object(key_node, deep=True)
        if not isinstance(key, str):
            raise yaml.constructor.ConstructorError(
                "while constructing a mapping", node.start_mark, "non-string mapping key refused", key_node.start_mark
            )
        if key in mapping:
            raise yaml.constructor.ConstructorError(
                "while constructing a mapping", node.start_mark, "duplicate mapping key refused", key_node.start_mark
            )
        mapping[key] = loader.construct_object(val_node, deep=True)
    return mapping


_StrictYamlLoader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _construct_strict_mapping)


_ALIAS_MAX_HOPS = 8


def _open_parent_nofollow(path: Path) -> tuple[int, str]:
    raw = os.fspath(path)
    if "\x00" in raw:
        raise OSError("NUL byte in path")
    if ".." in raw.split(os.sep):
        raise OSError("parent traversal forbidden")
    abs_path = Path(os.path.abspath(raw))
    name = abs_path.name
    if not name or name in (".", ".."):
        raise OSError("invalid file name")
    pending = list(reversed([p for p in os.fspath(abs_path.parent).split(os.sep) if p]))
    fd = os.open(os.sep, _DIR_FLAGS)
    hops = 0
    try:
        while pending:
            part = pending.pop()
            try:
                nxt = os.open(part, _DIR_FLAGS, dir_fd=fd)
            except OSError as exc:
                if exc.errno not in (errno.ELOOP, errno.ENOTDIR):
                    raise
                parent_st = os.fstat(fd)
                lst = os.lstat(part, dir_fd=fd)
                # Only root-owned system aliases inside a root-owned non-writable directory (e.g. macOS /var, /tmp).
                if not (
                    stat.S_ISLNK(lst.st_mode)
                    and lst.st_uid == 0
                    and parent_st.st_uid == 0
                    and not (parent_st.st_mode & 0o022)
                ):
                    raise OSError("untrusted symlink in parent path") from exc
                hops += 1
                target = os.readlink(part, dir_fd=fd)
                tparts = [c for c in target.split(os.sep) if c not in ("", ".")]
                if hops > _ALIAS_MAX_HOPS or "\x00" in target or not tparts:
                    raise OSError("invalid system alias") from exc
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


def _read_regular_file_nofollow(path: Path, *, max_bytes: int) -> bytes:
    dir_fd, name = _open_parent_nofollow(path)
    try:
        fd = os.open(name, _FILE_FLAGS, dir_fd=dir_fd)
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise OSError("not a regular file")
            chunks: list[bytes] = []
            total = 0
            while True:
                buf = os.read(fd, 65536)
                if not buf:
                    return b"".join(chunks)
                total += len(buf)
                if total > max_bytes:
                    raise OSError("input file too large")
                chunks.append(buf)
        finally:
            os.close(fd)
    finally:
        os.close(dir_fd)


def _load_yaml_bounded(text: str) -> Any:
    try:
        return yaml.load(text, Loader=_StrictYamlLoader)  # noqa: S506 - SafeLoader subclass
    except RecursionError as exc:
        raise ValueError("input exceeds nesting/node bounds") from exc


def load_structured_file_nofollow(path: Path, *, max_bytes: int = MAX_REPORT_BYTES, allow_yaml: bool = True) -> Any:
    """Read a symlink-free regular JSON (or YAML when `allow_yaml=True`) file strictly."""
    raw = _read_regular_file_nofollow(path, max_bytes=max_bytes)
    text = raw.decode("utf-8")
    suffix = path.suffix.lower()
    if suffix in (".yml", ".yaml") and allow_yaml:
        doc = _load_yaml_bounded(text)
    else:
        try:
            _check_json_nesting(text)
            doc = json.loads(
                text,
                object_pairs_hook=_reject_duplicate_keys,
                parse_constant=_reject_json_constant,
            )
        except (ValueError, RecursionError) as exc:
            if not allow_yaml:
                raise ValueError("input exceeds nesting/node bounds" if isinstance(exc, RecursionError) else str(exc)) from exc
            doc = _load_yaml_bounded(text)
    if not _check_nesting_and_nodes(doc):
        raise ValueError("input exceeds nesting/node bounds")
    return doc


class _ProposalDurabilityUnconfirmedError(OSError):
    """Raised when `os.replace()` published the proposal but parent directory `fsync` failed."""


def _write_proposal_atomic(path: Path, data: bytes) -> None:
    dir_fd, name = _open_parent_nofollow(path)
    tmp = f".{name}.{os.urandom(8).hex()}.tmp"
    replaced = False
    try:
        try:
            st = os.lstat(name, dir_fd=dir_fd)
            if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
                raise OSError("refusing to overwrite symlink or non-regular file")
        except FileNotFoundError:
            pass
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | _NOFOLLOW | _CLOEXEC, 0o600, dir_fd=dir_fd)
        try:
            view = memoryview(data)
            while view:
                written = os.write(fd, view)
                if written <= 0:
                    raise OSError("short write")
                view = view[written:]
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(tmp, name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
        replaced = True
        try:
            os.fsync(dir_fd)
        except OSError as exc:
            raise _ProposalDurabilityUnconfirmedError("parent directory fsync failed after replace") from exc
    except OSError:
        if not replaced:
            with contextlib.suppress(OSError):
                os.unlink(tmp, dir_fd=dir_fd)
        raise
    finally:
        os.close(dir_fd)


# --------------------------------------------------------------------------- standalone CLI verify-config loader


_VERIFY_CONFIG_ALLOWED_KEYS: frozenset[str] = frozenset(
    {
        "baseline_tendcf_snapshot",
        "expected_baseline_snapshot_sha256",
        "base_site_dir",
        "candidate_site_dir",
        "job_a_manifest_path",
        "job_b_handoff_manifest_sha256",
        "target",
        "oracle",
        "approved_coordinates",
        "approved_baseline_goal_sha256",
        "approved_baseline_goals",
        "approved_coverage_changes",
        "approved_source_changes",
        "approved_baseline_head_tree",
        "expected_head_commit",
        "fleet_manifest_relpath",
        "site_lock_relpath",
        "input_cache",
        "host_home_dirs",
        "fallback_home_dirs",
        "extra_state_dirs",
    }
)


def _cfg_bounded_str(val: Any, *, field_name: str, allow_empty: bool = False) -> str:
    if not isinstance(val, str) or len(val) > MAX_FIELD_CHARS or (not allow_empty and not val):
        raise ValueError(f"invalid verify-config field {field_name}")
    return val


def _cfg_path(val: Any, *, base_dir: Path, field_name: str) -> Path:
    raw = _cfg_bounded_str(val, field_name=field_name)
    if "\x00" in raw or ".." in raw.split(os.sep):
        raise ValueError(f"unsafe path in verify-config field {field_name}")
    p = Path(raw)
    return p if p.is_absolute() else base_dir / p


def _make_home_resolver(mapping: Mapping[str, str]) -> Callable[[str], str | None]:
    frozen = dict(mapping)
    return lambda user: frozen.get(user)


def _make_goal_entry_state_oracle(target: TargetDefectSpec, expected_entry: Mapping[str, Any]) -> OracleFn:
    """Built-in deterministic, non-independent goal-entry self-check oracle (zero arbitrary code execution).

    WARNING (F3 / V2 independence): this oracle checks only whether the compiled candidate
    Goal-File contains `expected_entry`. It is NOT an independent V2 oracle (such as a
    disposable-VM snapshot oracle) and cannot satisfy L5 release-gate evidence on its own.
    """
    expected_bytes = rfc8785.dumps(copy.deepcopy(dict(expected_entry)))
    tkey = target.key()

    def _oracle(side: str, goals: Mapping[str, dict[str, Any]]) -> OracleRunResult:
        host_goal = goals.get(target.host)
        if not isinstance(host_goal, Mapping):
            return OracleRunResult("error", (), None, frozenset())
        entry = _extract_goal_entry(host_goal, target.domain, target.kind, target.entry_id)
        try:
            matches = entry is not None and rfc8785.dumps(entry) == expected_bytes
        except (TypeError, ValueError):
            matches = False
        if matches:
            return OracleRunResult("ok", (), True, frozenset(goals))
        return OracleRunResult("ok", (tkey,), False, frozenset(goals))

    return _oracle


def _parse_str_str_map(raw: Any, *, field_name: str, sha256_values: bool = False) -> dict[str, str]:
    if not isinstance(raw, Mapping):
        raise ValueError(f"verify-config {field_name} must be a mapping")
    out: dict[str, str] = {}
    for k, v in raw.items():
        ks = _cfg_bounded_str(k, field_name=field_name)
        vs = _cfg_bounded_str(v, field_name=field_name)
        if sha256_values and not _SHA256_RE.match(vs):
            raise ValueError(f"verify-config {field_name} requires sha256 values")
        out[ks] = vs
    return out


def load_verify_config_file(
    path: Path,
) -> tuple[VerifyPatchBinding, Callable[[str], str | None] | None, tuple[str, ...]]:
    """Load a strictly declarative JSON/YAML V1-V4 verifier binding for standalone CLI runs.

    Returns `(binding, target_host_pw_dir_resolver, target_host_extra_state_dirs)`.
    Never executes arbitrary user code; only built-in declarative `goal-entry-state` oracles
    or in-process `register_oracle()` IDs are admitted.
    """
    raw = load_structured_file_nofollow(path, max_bytes=MAX_REPORT_BYTES, allow_yaml=True)
    if not isinstance(raw, Mapping):
        raise ValueError("verify-config must be a mapping")
    extra_keys = set(raw) - _VERIFY_CONFIG_ALLOWED_KEYS
    if extra_keys:
        raise ValueError("verify-config has unexpected keys")

    base_dir = path.parent
    snapshot_path = _cfg_path(raw.get("baseline_tendcf_snapshot"), base_dir=base_dir, field_name="baseline_tendcf_snapshot")
    snapshot_sha = _cfg_bounded_str(
        raw.get("expected_baseline_snapshot_sha256"), field_name="expected_baseline_snapshot_sha256"
    )
    if not _SHA256_RE.match(snapshot_sha):
        raise ValueError("expected_baseline_snapshot_sha256 must be sha256:<64 hex>")
    base_site_dir = _cfg_path(raw.get("base_site_dir"), base_dir=base_dir, field_name="base_site_dir")
    candidate_site_dir = _cfg_path(raw.get("candidate_site_dir"), base_dir=base_dir, field_name="candidate_site_dir")

    job_a_raw = raw.get("job_a_manifest_path")
    job_a_manifest_path = (
        None if job_a_raw is None else _cfg_path(job_a_raw, base_dir=base_dir, field_name="job_a_manifest_path")
    )
    handoff_raw = raw.get("job_b_handoff_manifest_sha256")
    job_b_handoff_sha: str | None = None
    if handoff_raw is not None:
        job_b_handoff_sha = _cfg_bounded_str(handoff_raw, field_name="job_b_handoff_manifest_sha256")
        if not _SHA256_RE.match(job_b_handoff_sha):
            raise ValueError("job_b_handoff_manifest_sha256 must be sha256:<64 hex>")

    # target
    t_raw = raw.get("target")
    if not isinstance(t_raw, Mapping) or not set(t_raw) <= {"rule_id", "host", "domain", "kind", "entry_id", "field"}:
        raise ValueError("verify-config target must be a bounded object")
    t_field = t_raw.get("field")
    if t_field is not None:
        t_field = _cfg_bounded_str(t_field, field_name="target.field")
    target = TargetDefectSpec(
        rule_id=_cfg_bounded_str(t_raw.get("rule_id"), field_name="target.rule_id"),
        host=_cfg_bounded_str(t_raw.get("host"), field_name="target.host"),
        domain=_cfg_bounded_str(t_raw.get("domain"), field_name="target.domain"),
        kind=_cfg_bounded_str(t_raw.get("kind"), field_name="target.kind"),
        entry_id=_cfg_bounded_str(t_raw.get("entry_id"), field_name="target.entry_id"),
        field=t_field,
    )

    # oracle (closed declarative kinds only; `goal-entry-state` is a non-independent self-check
    # and `registered` is library-only because fresh CLI subprocesses start with an empty registry)
    o_raw = raw.get("oracle")
    if not isinstance(o_raw, Mapping):
        raise ValueError("verify-config oracle must be an object")
    okind = o_raw.get("kind")
    if okind == "goal-entry-state":
        if set(o_raw) != {"kind", "expected_entry"}:
            raise ValueError("goal-entry-state oracle requires exact keys {kind, expected_entry}")
        exp = o_raw.get("expected_entry")
        if not isinstance(exp, Mapping) or not exp or not _check_nesting_and_nodes(exp):
            raise ValueError("goal-entry-state expected_entry must be a non-empty bounded object")
        oracle_fn: OracleFn = _make_goal_entry_state_oracle(target, exp)
        oracle_independence = "non-independent-goal-entry-check"
    elif okind == "registered":
        if set(o_raw) != {"kind", "oracle_id"}:
            raise ValueError("registered oracle requires exact keys {kind, oracle_id}")
        oracle_id = _cfg_bounded_str(o_raw.get("oracle_id"), field_name="oracle.oracle_id")
        oracle_fn, _ = _pinned_oracle(oracle_id)
        oracle_independence = "registered-library-oracle"
    else:
        raise ValueError("unsupported verify-config oracle kind")

    # approved_coordinates
    ac_raw = raw.get("approved_coordinates")
    if not isinstance(ac_raw, list) or not ac_raw:
        raise ValueError("verify-config approved_coordinates must be a non-empty list")
    approved_coords: list[ApprovedCoordinate] = []
    ac_allowed = {"host", "domain", "kind", "entry_id", "allow_absent", "allow_privileged", "allow_interlock_change"}
    for item in ac_raw:
        if not isinstance(item, Mapping) or not set(item) <= ac_allowed:
            raise ValueError("invalid approved_coordinates entry")
        flags: dict[str, bool] = {}
        for flag in ("allow_absent", "allow_privileged", "allow_interlock_change"):
            fv = item.get(flag, False)
            if not isinstance(fv, bool):
                raise ValueError(f"approved_coordinates.{flag} must be a bool")
            flags[flag] = fv
        approved_coords.append(
            ApprovedCoordinate(
                host=_cfg_bounded_str(item.get("host"), field_name="approved_coordinates.host"),
                domain=_cfg_bounded_str(item.get("domain"), field_name="approved_coordinates.domain"),
                kind=_cfg_bounded_str(item.get("kind"), field_name="approved_coordinates.kind"),
                entry_id=_cfg_bounded_str(item.get("entry_id"), field_name="approved_coordinates.entry_id"),
                **flags,
            )
        )

    approved_baseline_goal_sha256: dict[str, str] | None = None
    if raw.get("approved_baseline_goal_sha256") is not None:
        approved_baseline_goal_sha256 = _parse_str_str_map(
            raw["approved_baseline_goal_sha256"], field_name="approved_baseline_goal_sha256", sha256_values=True
        )

    approved_baseline_goals: dict[str, dict[str, str]] | None = None
    if raw.get("approved_baseline_goals") is not None:
        abg_raw = raw["approved_baseline_goals"]
        if not isinstance(abg_raw, Mapping):
            raise ValueError("approved_baseline_goals must be a mapping")
        approved_baseline_goals = {}
        for slug, ident in abg_raw.items():
            s = _cfg_bounded_str(slug, field_name="approved_baseline_goals")
            if not isinstance(ident, Mapping) or set(ident) != {"host_key", "sha256"}:
                raise ValueError("approved_baseline_goals entries must be {host_key, sha256}")
            hk = _cfg_bounded_str(ident["host_key"], field_name="approved_baseline_goals.host_key")
            sh = _cfg_bounded_str(ident["sha256"], field_name="approved_baseline_goals.sha256")
            if not _KEY_ID_RE.match(hk) or not _SHA256_RE.match(sh):
                raise ValueError("invalid host_key or sha256 in approved_baseline_goals")
            approved_baseline_goals[s] = {"host_key": hk, "sha256": sh}

    approved_coverage: list[ApprovedDomainCoverage] = []
    if raw.get("approved_coverage_changes") is not None:
        cov_raw = raw["approved_coverage_changes"]
        if not isinstance(cov_raw, list):
            raise ValueError("approved_coverage_changes must be a list")
        for item in cov_raw:
            if not isinstance(item, Mapping) or not set(item) <= {"host", "domain", "allow_privileged"}:
                raise ValueError("invalid approved_coverage_changes entry")
            ap = item.get("allow_privileged", False)
            if not isinstance(ap, bool):
                raise ValueError("approved_coverage_changes.allow_privileged must be a bool")
            approved_coverage.append(
                ApprovedDomainCoverage(
                    host=_cfg_bounded_str(item.get("host"), field_name="approved_coverage_changes.host"),
                    domain=_cfg_bounded_str(item.get("domain"), field_name="approved_coverage_changes.domain"),
                    allow_privileged=ap,
                )
            )

    approved_sources: list[str] = []
    if raw.get("approved_source_changes") is not None:
        src_raw = raw["approved_source_changes"]
        if not isinstance(src_raw, list):
            raise ValueError("approved_source_changes must be a list")
        approved_sources = [_cfg_bounded_str(s, field_name="approved_source_changes") for s in src_raw]

    approved_baseline_head_tree = (
        None
        if raw.get("approved_baseline_head_tree") is None
        else _cfg_bounded_str(raw["approved_baseline_head_tree"], field_name="approved_baseline_head_tree")
    )
    expected_head_commit = (
        None
        if raw.get("expected_head_commit") is None
        else _cfg_bounded_str(raw["expected_head_commit"], field_name="expected_head_commit")
    )
    fleet_manifest_relpath = (
        "fleet.yml"
        if raw.get("fleet_manifest_relpath") is None
        else _cfg_bounded_str(raw["fleet_manifest_relpath"], field_name="fleet_manifest_relpath")
    )
    site_lock_relpath = (
        "site.lock"
        if raw.get("site_lock_relpath") is None
        else _cfg_bounded_str(raw["site_lock_relpath"], field_name="site_lock_relpath")
    )
    input_cache = (
        None
        if raw.get("input_cache") is None
        else _cfg_path(raw["input_cache"], base_dir=base_dir, field_name="input_cache")
    )

    fallback_home_map: dict[str, str] | None = None
    if raw.get("fallback_home_dirs") is not None:
        fallback_home_map = _parse_str_str_map(raw["fallback_home_dirs"], field_name="fallback_home_dirs")
    host_home_maps: dict[str, dict[str, str]] | None = None
    if raw.get("host_home_dirs") is not None:
        hh_raw = raw["host_home_dirs"]
        if not isinstance(hh_raw, Mapping):
            raise ValueError("host_home_dirs must be a mapping")
        host_home_maps = {
            _cfg_bounded_str(h, field_name="host_home_dirs"): _parse_str_str_map(m, field_name="host_home_dirs")
            for h, m in hh_raw.items()
        }

    pw_dir_resolver = _make_home_resolver(fallback_home_map) if fallback_home_map is not None else None
    pw_dir_resolvers = (
        {h: _make_home_resolver(m) for h, m in host_home_maps.items()} if host_home_maps is not None else None
    )

    # Effective resolver for `propose_repair` pre-gates on `target.host`.
    target_home_merged: dict[str, str] = {}
    if fallback_home_map is not None:
        target_home_merged.update(fallback_home_map)
    if host_home_maps is not None and target.host in host_home_maps:
        target_home_merged.update(host_home_maps[target.host])
    target_pw_resolver = _make_home_resolver(target_home_merged) if target_home_merged else None

    extra_state_dirs_binding: dict[str, tuple[str, ...]] | tuple[str, ...] | None = None
    target_extra_state_dirs: tuple[str, ...] = ()
    esd_raw = raw.get("extra_state_dirs")
    if esd_raw is not None:
        if isinstance(esd_raw, list):
            esd_tuple = tuple(_cfg_bounded_str(d, field_name="extra_state_dirs") for d in esd_raw)
            extra_state_dirs_binding = esd_tuple
            target_extra_state_dirs = esd_tuple
        elif isinstance(esd_raw, Mapping):
            esd_map: dict[str, tuple[str, ...]] = {}
            for h, dirs in esd_raw.items():
                hk = _cfg_bounded_str(h, field_name="extra_state_dirs")
                if not isinstance(dirs, list):
                    raise ValueError("extra_state_dirs host value must be a list")
                esd_map[hk] = tuple(_cfg_bounded_str(d, field_name="extra_state_dirs") for d in dirs)
            extra_state_dirs_binding = esd_map
            target_extra_state_dirs = esd_map.get(target.host, ())
        else:
            raise ValueError("extra_state_dirs must be a list or host mapping")

    def _static_candidate_builder(_ctx: VerifyContext) -> tuple[Path, Path | None, str | None]:
        return candidate_site_dir, job_a_manifest_path, job_b_handoff_sha

    binding = VerifyPatchBinding(
        baseline_tendcf_snapshot=snapshot_path,
        expected_baseline_snapshot_sha256=snapshot_sha,
        base_site_dir=base_site_dir,
        candidate_site_builder=_static_candidate_builder,
        target=target,
        oracle=oracle_fn,
        approved_coordinates=tuple(approved_coords),
        approved_baseline_goal_sha256=approved_baseline_goal_sha256,
        approved_baseline_goals=approved_baseline_goals,
        approved_coverage_changes=tuple(approved_coverage),
        approved_source_changes=tuple(approved_sources),
        approved_baseline_head_tree=approved_baseline_head_tree,
        expected_head_commit=expected_head_commit,
        fleet_manifest_relpath=fleet_manifest_relpath,
        site_lock_relpath=site_lock_relpath,
        input_cache=input_cache,
        pw_dir_resolver=pw_dir_resolver,
        pw_dir_resolvers=pw_dir_resolvers,
        extra_state_dirs=extra_state_dirs_binding,
        oracle_independence=oracle_independence,
    )
    return binding, target_pw_resolver, target_extra_state_dirs


# --------------------------------------------------------------------------- CLI


def _exit_code_for_action(action: RepairAction) -> int:
    if action in (RepairAction.NOOP, RepairAction.PROPOSE_PATCH):
        return EXIT_OK
    if action is RepairAction.PROPOSE_PATCH_UNSYNCED:
        return EXIT_OUTPUT_SYNC_UNCONFIRMED
    if action is RepairAction.RECONVERGE_FIRST:
        return EXIT_RECONVERGE_FIRST
    if action is RepairAction.HALT_OPERATOR_REQUIRED:
        return EXIT_HALT_OPERATOR_REQUIRED
    return EXIT_REFUSED


def _write_stdout_l6(result: RepairProposeResult) -> None:
    """Emit strictly L6-redacted JSON to stdout (no candidate Goal-File, no raw operation coordinates)."""
    sys.stdout.write(
        result.to_json_bytes(include_candidate_goal=False, redact_coordinates=True).decode("utf-8") + "\n"
    )


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m tendcf.repair_propose",
        description=(
            "Deterministic repair-propose behind the V1-V4 non-weakening gate "
            "(L1 re-converge-first; unsigned proposals only; L6 bounded output)."
        ),
    )
    parser.add_argument(
        "--doctor-report",
        required=True,
        help="path to read-only `doctor` report (JSON or YAML)",
    )
    parser.add_argument(
        "--baseline-goal",
        default=None,
        help="path to canonical Schema v11 baseline Goal-File JSON",
    )
    parser.add_argument(
        "--defect-json",
        default=None,
        help="path to deterministic repair defect specification JSON/YAML",
    )
    parser.add_argument(
        "--verify-config",
        default=None,
        help=(
            "path to declarative JSON/YAML V1-V4 proposer pre-check config "
            "(required for standalone proposal emission; note goal-entry-state is a "
            "non-independent self-check and registered oracles are library-only)"
        ),
    )
    parser.add_argument(
        "--expected-host-id",
        default=None,
        help=(
            "expected doctor_report.host_id slug bound to the baseline host "
            "(required whenever --baseline-goal is supplied without --verify-config; "
            "defaults to and must match verify-config target.host when --verify-config is set)"
        ),
    )
    parser.add_argument(
        "--attempt",
        type=int,
        default=0,
        help=f"0-based retry attempt counter (hard-capped at <= {MAX_RETRIES})",
    )
    parser.add_argument(
        "--max-retries",
        type=int,
        default=MAX_RETRIES,
        help=f"maximum retry cap (may only tighten <= {MAX_RETRIES})",
    )
    parser.add_argument(
        "--out-proposal",
        default=None,
        help="optional mode-0600 output path to write verified unsigned proposal JSON (written ONLY on VERIFIED)",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        default=True,
        help="emit L6-safe canonical JSON summary to stdout (default; excludes candidate goal and raw coordinates)",
    )
    return parser


def main(
    argv: Sequence[str] | None = None,
    *,
    verify_fn: VerifyCallback | None = None,
    pw_dir_resolver: Callable[[str], str | None] | None = None,
    extra_state_dirs: Collection[str] = (),
) -> int:
    """CLI entrypoint for `python -m tendcf.repair_propose`."""
    parser = _build_parser()
    try:
        args = parser.parse_args(list(argv) if argv is not None else None)
    except SystemExit as exc:
        code = exc.code
        return int(code) if isinstance(code, int) else EXIT_HALT_OPERATOR_REQUIRED

    try:
        doctor_doc = load_structured_file_nofollow(Path(args.doctor_report), max_bytes=MAX_REPORT_BYTES)
    except (OSError, ValueError, UnicodeDecodeError, yaml.YAMLError):
        result = RepairProposeResult(
            action=RepairAction.HALT_OPERATOR_REQUIRED,
            verdict=Verdict.INCONCLUSIVE,
            doctor_halt_status="integrity",
            attempt=0,
            max_retries=MAX_RETRIES,
            diagnostics=(RepairDiagnostic(code="E_DOCTOR_REPORT_MALFORMED"),),
        )
        _write_stdout_l6(result)
        return EXIT_HALT_OPERATOR_REQUIRED

    # L1 triage BEFORE touching optional baseline/defect/verifier inputs: halt or reconverge-first returns immediately.
    doc_action, _, _ = classify_doctor_report(doctor_doc)
    if doc_action in (RepairAction.HALT_OPERATOR_REQUIRED, RepairAction.RECONVERGE_FIRST):
        result = propose_repair(
            doctor_report=doctor_doc,
            attempt=args.attempt,
            max_retries=args.max_retries,
        )
        _write_stdout_l6(result)
        return _exit_code_for_action(result.action)

    baseline_doc: Mapping[str, Any] | None = None
    defect_doc: Mapping[str, Any] | None = None

    if args.baseline_goal is not None:
        try:
            loaded = load_structured_file_nofollow(
                Path(args.baseline_goal), max_bytes=MAX_GOAL_BYTES, allow_yaml=False
            )
            if not isinstance(loaded, Mapping):
                raise ValueError("baseline goal must be an object")
            baseline_doc = loaded
        except (OSError, ValueError, UnicodeDecodeError):
            result = RepairProposeResult(
                action=RepairAction.REFUSED,
                verdict=Verdict.FAILED,
                doctor_halt_status=None,
                attempt=0,
                max_retries=MAX_RETRIES,
                diagnostics=(RepairDiagnostic(code="E_INPUT_READ_FAILED"),),
            )
            _write_stdout_l6(result)
            return EXIT_REFUSED

    if args.defect_json is not None:
        try:
            loaded_defect = load_structured_file_nofollow(Path(args.defect_json), max_bytes=MAX_REPORT_BYTES)
            if not isinstance(loaded_defect, Mapping):
                raise ValueError("defect spec must be an object")
            defect_doc = loaded_defect
        except (OSError, ValueError, UnicodeDecodeError, yaml.YAMLError):
            result = RepairProposeResult(
                action=RepairAction.REFUSED,
                verdict=Verdict.FAILED,
                doctor_halt_status=None,
                attempt=0,
                max_retries=MAX_RETRIES,
                diagnostics=(RepairDiagnostic(code="E_DEFECT_SPEC_INVALID"),),
            )
            _write_stdout_l6(result)
            return EXIT_REFUSED

    eff_verify_fn = verify_fn
    eff_pw_resolver = pw_dir_resolver
    eff_extra_state_dirs: Collection[str] = extra_state_dirs
    eff_expected_host_id: str | None = args.expected_host_id

    if args.verify_config is not None:
        if eff_verify_fn is not None:
            err_cfg = RepairProposeResult(
                action=RepairAction.REFUSED,
                verdict=Verdict.INCONCLUSIVE,
                doctor_halt_status=None,
                attempt=0,
                max_retries=MAX_RETRIES,
                diagnostics=(RepairDiagnostic(code="E_VERIFIER_ERROR"),),
            )
            _write_stdout_l6(err_cfg)
            return EXIT_REFUSED
        try:
            binding, cfg_pw_resolver, cfg_extra_state_dirs = load_verify_config_file(Path(args.verify_config))
        except (OSError, ValueError, UnicodeDecodeError, yaml.YAMLError):
            err_cfg = RepairProposeResult(
                action=RepairAction.REFUSED,
                verdict=Verdict.INCONCLUSIVE,
                doctor_halt_status=None,
                attempt=0,
                max_retries=MAX_RETRIES,
                diagnostics=(RepairDiagnostic(code="E_VERIFIER_ERROR"),),
            )
            _write_stdout_l6(err_cfg)
            return EXIT_REFUSED
        if eff_expected_host_id is None:
            eff_expected_host_id = binding.target.host
        elif eff_expected_host_id != binding.target.host:
            err_host = RepairProposeResult(
                action=RepairAction.REFUSED,
                verdict=Verdict.FAILED,
                doctor_halt_status=None,
                attempt=0,
                max_retries=MAX_RETRIES,
                diagnostics=(RepairDiagnostic(code="E_SCHEMA_OR_HOST_MISMATCH"),),
            )
            _write_stdout_l6(err_host)
            return EXIT_REFUSED
        eff_verify_fn = make_verify_patch_callback(binding)
        if eff_pw_resolver is None and cfg_pw_resolver is not None:
            eff_pw_resolver = cfg_pw_resolver
        if not eff_extra_state_dirs and cfg_extra_state_dirs:
            eff_extra_state_dirs = cfg_extra_state_dirs

    result = propose_repair(
        doctor_report=doctor_doc,
        baseline_goal=baseline_doc,
        defect=defect_doc,
        verify_fn=eff_verify_fn,
        expected_host_id=eff_expected_host_id,
        pw_dir_resolver=eff_pw_resolver,
        extra_state_dirs=eff_extra_state_dirs,
        attempt=args.attempt,
        max_retries=args.max_retries,
    )

    if args.out_proposal is not None and result.action is RepairAction.PROPOSE_PATCH and result.proposal is not None:
        try:
            _write_proposal_atomic(
                Path(args.out_proposal),
                rfc8785.dumps(result.proposal.to_dict(include_candidate_goal=True, redact_coordinates=False)),
            )
        except _ProposalDurabilityUnconfirmedError:
            unsynced_res = RepairProposeResult(
                action=RepairAction.PROPOSE_PATCH_UNSYNCED,
                verdict=Verdict.VERIFIED,
                doctor_halt_status=result.doctor_halt_status,
                attempt=result.attempt,
                max_retries=result.max_retries,
                diagnostics=(RepairDiagnostic(code="E_OUTPUT_SYNC_UNCONFIRMED"),),
                verifier_result=result.verifier_result,
                proposal=result.proposal,
            )
            _write_stdout_l6(unsynced_res)
            return EXIT_OUTPUT_SYNC_UNCONFIRMED
        except OSError:
            err_res = RepairProposeResult(
                action=RepairAction.REFUSED,
                verdict=Verdict.INCONCLUSIVE,
                doctor_halt_status=result.doctor_halt_status,
                attempt=result.attempt,
                max_retries=result.max_retries,
                diagnostics=(RepairDiagnostic(code="E_OUTPUT_WRITE_FAILED"),),
            )
            _write_stdout_l6(err_res)
            return EXIT_REFUSED

    _write_stdout_l6(result)
    return _exit_code_for_action(result.action)


if __name__ == "__main__":
    raise SystemExit(main())
