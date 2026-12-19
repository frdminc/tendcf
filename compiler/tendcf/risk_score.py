"""Stage 8 deterministic 0-100 risk score engine (B8, B8 sub 1, B8 sub 2, map §9.12, Q7).

Computes a deterministic, explainable, capped 0-100 safety score (max 95, never 100)
over a canonical `goal-diff` document (Schema v5-v11).

Ruled invariants:
- **B8 / B8 sub 1 (`09-safety-score-and-tui.md` Q3):**
  - `BASE_SCORE = 95` (range `0..95`, NEVER `100`).
  - Mechanical per-finding penalties:
    `lockout=60`, `privilege=50`, `management=45`, `data-loss=40`,
    `reversible=10`, `notice=3`.
  - Hard mechanical ceilings (caps):
    - Integrity flag (hash/signature/schema/baseline integrity problem) -> `0`
    - Any `lockout`, `privilege`, or `management` finding -> `40`
    - Any check not run / failed (including AI reviewer unavailable/failed/`pause-rollout`) -> `60`
    - Any uncovered hunk kind (no rule covers hunk kind) -> `70`
    - Two AI families disagree on a tier -> `70`
    - Any touched domain is not `comprehensive` -> `80`
  - Exact score bands:
    `0-39 = "danger"`, `40-69 = "caution"`, `70-89 = "notice"`, `90-95 = "plain"`.
- **Operator Ruling 2026-12-18 `Q7`:**
  - AI reviewer findings subtract up to `30` points TOTAL (aggregate cap across all AI
    reviewers combined), key-path-cited findings ONLY (uncited findings subtract `0`),
    and are strictly subtract-only (AI can NEVER raise the score, NEVER lift a cap,
    NEVER alter mechanical hunk tiers, and NEVER authorize a change).
- **B8 sub 2:**
  - Optional owner-set `auto_refuse_floor` (`0..95`, default `None` / off), tighten-only:
    sets `auto_refused = True` when `score < auto_refuse_floor` and NEVER auto-accepts.
- **Advisory-only invariant (`X-safety-05`):**
  - Output always carries `advisory_only=True` and `owner_consent_required=True`.
  - Never writes approval records, never signs releases, and never mutates input data.

Standalone CLI entrypoint:
    python -m tendcf.risk_score --diff-json <path> [--auto-refuse-floor N] [--format json|plain]
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import math
import os
import re
import sys
import unicodedata
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import rfc8785

from .lockfile import (
    LockfileError,
    _reject_duplicate_keys,
    open_trusted_dir_fd,
    read_regular_file_from_dir_fd,
)
from .prechange_review import (
    PrechangeReviewResult,
    PrechangeVerdict,
    normalize_model_family,
)

__all__ = [
    "AI_REVIEW_STATUSES",
    "BAND_THRESHOLDS",
    "BASE_SCORE",
    "CAP_AI_FAMILY_DISAGREEMENT",
    "CAP_CHECK_FAILED",
    "CAP_HIGH_SEVERITY",
    "CAP_INTEGRITY_FLAG",
    "CAP_NON_COMPREHENSIVE_DOMAIN",
    "CAP_UNCOVERED_KIND",
    "CHECK_STATUSES",
    "DEFAULT_RULES",
    "DIFF_COVERAGE_VALUES",
    "EXIT_AUTO_REFUSED",
    "EXIT_ERROR",
    "EXIT_OK",
    "HIGH_SEVERITY_LEVELS",
    "HOME_PRIVILEGED_RELPATHS_FOLDED",
    "MAX_AI_AGGREGATE_DEDUCTION",
    "MAX_SCORE",
    "MIN_SCORE",
    "REQUIRED_CHECKS",
    "RULE_BY_ID",
    "RULE_SET_VERSION",
    "SEVERITY_PENALTIES",
    "SEVERITY_RANK",
    "TIERS",
    "TIER_RANK",
    "AIFinding",
    "AIReviewReport",
    "AppliedAIFinding",
    "CapApplied",
    "CheckStatus",
    "Deduction",
    "IgnoredAIFinding",
    "IntegrityFlag",
    "RiskScoreError",
    "RuleSpec",
    "ScoreResult",
    "ai_review_from_prechange_result",
    "collect_diff_key_paths",
    "darwin_norm_key",
    "is_darwin_unresolved_alias",
    "is_privileged_link_writer_key",
    "is_privileged_path",
    "main",
    "rule_set_digest",
    "score_band",
    "score_goal_diff",
]

# ---------------------------------------------------------------------------
# Ruled B8 / B8 sub 1 / Q7 constants (fixed; changed only by operator ruling)
# ---------------------------------------------------------------------------

RULE_SET_VERSION = "stage8-v1"

MIN_SCORE = 0
BASE_SCORE = 95  # Ruled B8 sub 1: top 95, NEVER 100
MAX_SCORE = BASE_SCORE

SEVERITY_PENALTIES: dict[str, int] = {
    "lockout": 60,
    "privilege": 50,
    "management": 45,
    "data-loss": 40,
    "reversible": 10,
    "notice": 3,
}

SEVERITY_RANK: dict[str, int] = {
    "lockout": 6,
    "privilege": 5,
    "management": 4,
    "data-loss": 3,
    "reversible": 2,
    "notice": 1,
}

SEVERITY_IF_WRONG: dict[str, str] = {
    "lockout": "you could be locked out",
    "privilege": "something gains root or elevated privilege",
    "management": "tendcf trust or management coverage weakens",
    "data-loss": "data is deleted",
    "reversible": "easily undone",
    "notice": "minor configuration metadata change",
}

HIGH_SEVERITY_LEVELS: frozenset[str] = frozenset({"lockout", "privilege", "management"})

CAP_INTEGRITY_FLAG = 0
CAP_HIGH_SEVERITY = 40
CAP_CHECK_FAILED = 60
CAP_UNCOVERED_KIND = 70
CAP_AI_FAMILY_DISAGREEMENT = 70
CAP_NON_COMPREHENSIVE_DOMAIN = 80

# Operator Ruling 2026-12-18 Q7: aggregate cap across ALL AI reviewers combined.
MAX_AI_AGGREGATE_DEDUCTION = 30

TIERS: tuple[str, ...] = ("plain", "notice", "caution", "danger")
TIER_RANK: dict[str, int] = {"plain": 0, "notice": 1, "caution": 2, "danger": 3}

# Exact B8 sub 1 bands: 0-39 danger, 40-69 caution, 70-89 notice, 90-95 plain.
BAND_THRESHOLDS: tuple[tuple[int, int, str], ...] = (
    (0, 39, "danger"),
    (40, 69, "caution"),
    (70, 89, "notice"),
    (90, 95, "plain"),
)

EXIT_OK = 0
EXIT_ERROR = 2
EXIT_AUTO_REFUSED = 3

MAX_SAFE_INT = 2**53 - 1
MAX_INPUT_BYTES = 1024 * 1024  # 1 MiB ceiling for CLI JSON inputs
MAX_JSON_NESTING_DEPTH = 32
MAX_JSON_NODES = 100_000

SUPPORTED_DIFF_SCHEMA_VERSIONS: frozenset[int] = frozenset({5, 6, 7, 8, 9, 11})
TRUST_DOMAIN = "device-trust"
TRUST_DOMAIN_KINDS: frozenset[str] = frozenset(
    {"policy-tree", "trust-policy", "advisor-key", "agent", "supervisor"}
)
STATE_DOMAIN_KINDS: frozenset[str] = frozenset(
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

DIFF_COVERAGE_VALUES: frozenset[str] = frozenset(
    {"undeclared", "comprehensive", "not-yet-migrated", "deliberately-unmanaged"}
)
GOAL_COVERAGE_VALUES: frozenset[str] = frozenset(
    {"comprehensive", "not-yet-migrated", "deliberately-unmanaged"}
)
TRUST_TIER_STRICTNESS: dict[str, int] = {
    "operator": 1,
    "managed": 2,
    "consented": 3,
}

CHECK_STATUSES: frozenset[str] = frozenset(
    {"passed", "failed", "not-run", "unavailable", "error", "timeout"}
)
# External prerequisite checks required to avoid CAP_CHECK_FAILED (09-safety-score-and-tui.md Q3).
# Deterministic `rules` runs inside `score_goal_diff`; `ai-review` is attested via `ai_reviews`.
REQUIRED_CHECKS: tuple[str, ...] = ("schema", "simulate-preview")
AI_REVIEW_STATUSES: frozenset[str] = frozenset(
    {"ok", "unavailable", "failed", "timeout", "error", "pause-rollout"}
)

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
_ALLOWED_AI_FINDING_KEYS: frozenset[str] = frozenset(
    {"key_path", "deduction", "reason", "reviewer_id", "model", "family", "tier"}
)
_ALLOWED_AI_REVIEW_KEYS: frozenset[str] = frozenset(
    {
        "reviewer_id",
        "model",
        "family",
        "status",
        "findings",
        "overall_tier",
        "error_code",
        "host",
        "baseline_sha256",
        "proposed_sha256",
    }
)
_ALLOWED_CHECK_KEYS: frozenset[str] = frozenset({"name", "status", "detail"})
_ALLOWED_INTEGRITY_KEYS: frozenset[str] = frozenset({"code", "detail"})

_IDENTIFIER_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}\Z")
_UNIX_NAME_RE = re.compile(r"^[a-z_][a-z0-9_-]{0,31}\Z")
_HOST_RE = re.compile(r"^ed25519:[0-9a-f]{64}\Z")
_SHA256_RE = re.compile(r"^sha256:[0-9a-f]{64}\Z")
_FILE_MODE_RE = re.compile(r"^0[0-7]{3}\Z")

# Exact parity with `tools/v11_contract.py` E9 / D6 privileged home path floor.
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

_SYSTEM_VALIDATOR_STATE_PATHS_FOLDED: tuple[str, ...] = (
    "/opt/tendcf",
    "/private/etc/tendcf",
)

_FORBIDDEN_HOME_USER_NAMES_FOLDED: frozenset[str] = frozenset(
    {"root", "shared", "guest", "deleted users", "nobody", "daemon"}
)

_DARWIN_DATA_VOLUME_PREFIX = "/system/volumes/data"
_DARWIN_UNRESOLVED_ALIAS_PREFIXES: tuple[str, ...] = (
    "/system/volumes/data",
    "/volumes",
    "/.vol",
)

_HOME_USER_RE = re.compile(r"^/(?:users|home)/([^/]+)(?:/(.*))?\Z")

# Lockout-critical system paths (folded via darwin_norm_key -> /private/etc/...).
_LOCKOUT_PATH_PREFIXES_FOLDED: tuple[str, ...] = (
    "/private/etc/ssh",
    "/private/etc/sudoers",
    "/private/etc/sudoers.d",
    "/private/etc/pam.conf",
    "/private/etc/pam.d",
    "/private/etc/pf.conf",
    "/private/etc/pf.anchors",
    "/private/etc/nftables.conf",
    "/private/etc/iptables",
    "/private/etc/fstab",
    "/private/etc/passwd",
    "/private/etc/shadow",
    "/private/etc/gshadow",
    "/private/etc/group",
    "/private/etc/master.passwd",
    "/boot",
)

# Lockout-critical service identifiers (case-insensitive exact or systemd-unit match).
_LOCKOUT_SERVICE_NAMES_FOLDED: frozenset[str] = frozenset(
    {
        "ssh",
        "ssh.service",
        "sshd",
        "sshd.service",
        "com.openssh.sshd",
        "openssh",
        "openssh.service",
        "pf",
        "firewalld",
        "firewalld.service",
        "nftables",
        "nftables.service",
        "ufw",
        "ufw.service",
        "iptables",
        "iptables.service",
        "ip6tables",
        "ip6tables.service",
        "networking",
        "networking.service",
        "systemd-networkd",
        "systemd-networkd.service",
        "networkmanager",
        "networkmanager.service",
        "org.tendcf.execd",
        "tendcf-execd",
        "tendcf-execd.service",
    }
)


# ---------------------------------------------------------------------------
# Exceptions
# ---------------------------------------------------------------------------


class RiskScoreError(ValueError):
    """Fail-closed typed exception for invalid diffs, AI inputs, or scoring parameters."""

    def __init__(self, code: str, message: str) -> None:
        self.code = code
        self.message = message
        super().__init__(f"{code}: {message}")


# ---------------------------------------------------------------------------
# Structured rules as data (09-safety-score-and-tui.md Q1 + v5-v11 kinds)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class RuleSpec:
    """Declarative deterministic scoring rule over canonical goal-diff paths."""

    rule_id: str
    domain_pattern: str
    kind_pattern: str
    transition: str
    severity: str
    tier: str
    if_wrong: str
    template: str

    def __post_init__(self) -> None:
        if self.severity not in SEVERITY_PENALTIES:
            raise ValueError(f"unknown severity {self.severity!r} on rule {self.rule_id!r}")
        if self.tier not in TIER_RANK:
            raise ValueError(f"unknown tier {self.tier!r} on rule {self.rule_id!r}")

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "domain_pattern": self.domain_pattern,
            "kind_pattern": self.kind_pattern,
            "transition": self.transition,
            "severity": self.severity,
            "penalty": SEVERITY_PENALTIES[self.severity],
            "tier": self.tier,
            "if_wrong": self.if_wrong,
            "template": self.template,
        }


DEFAULT_RULES: tuple[RuleSpec, ...] = (
    RuleSpec(
        rule_id="R-trust-1",
        domain_pattern="device-trust|version_bump",
        kind_pattern="policy-tree|trust-policy|advisor-key|agent|supervisor|version_bump",
        transition="any",
        severity="management",
        tier="danger",
        if_wrong=SEVERITY_IF_WRONG["management"],
        template="Trust-root or schema contract change at {key_path} ({detail}).",
    ),
    RuleSpec(
        rule_id="R-trust-2",
        domain_pattern="device-trust",
        kind_pattern="trust-policy",
        transition="loosened",
        severity="management",
        tier="danger",
        if_wrong=SEVERITY_IF_WRONG["management"],
        template="Consent trust policy loosened at {key_path} ({detail}).",
    ),
    RuleSpec(
        rule_id="R-trust-3",
        domain_pattern="device-trust",
        kind_pattern="advisor-key",
        transition="any",
        severity="management",
        tier="danger",
        if_wrong=SEVERITY_IF_WRONG["management"],
        template="Advisor trust key changed at {key_path} ({detail}).",
    ),
    RuleSpec(
        rule_id="R-trust-4",
        domain_pattern="device-trust",
        kind_pattern="agent|policy-tree",
        transition="sha256-changed",
        severity="management",
        tier="danger",
        if_wrong=SEVERITY_IF_WRONG["management"],
        template="Pinned agent or policy-tree digest changed at {key_path} ({detail}).",
    ),
    RuleSpec(
        rule_id="R-cov-1",
        domain_pattern="coverage_changes",
        kind_pattern="coverage_change",
        transition="retreat",
        severity="management",
        tier="danger",
        if_wrong=SEVERITY_IF_WRONG["management"],
        template="Domain coverage retreated at {key_path} ({detail}).",
    ),
    RuleSpec(
        rule_id="R-cov-2",
        domain_pattern="coverage_changes",
        kind_pattern="coverage_change",
        transition="non-retreat",
        severity="notice",
        tier="notice",
        if_wrong=SEVERITY_IF_WRONG["notice"],
        template="Domain coverage expanded or initialized at {key_path} ({detail}).",
    ),
    RuleSpec(
        rule_id="R-del-1",
        domain_pattern="*",
        kind_pattern="service|file|symlink|artifact-tree",
        transition="bare-delete",
        severity="reversible",
        tier="caution",
        if_wrong=SEVERITY_IF_WRONG["reversible"],
        template=(
            "Bare deletion at {key_path}: entry stops being managed while the underlying "
            "resource remains on the device ({detail})."
        ),
    ),
    RuleSpec(
        rule_id="R-del-2",
        domain_pattern="*",
        kind_pattern="file|service|symlink",
        transition="present->absent",
        severity="data-loss",
        tier="caution",
        if_wrong=SEVERITY_IF_WRONG["data-loss"],
        template="Tombstone removal at {key_path} ({detail}).",
    ),
    RuleSpec(
        rule_id="R-del-3",
        domain_pattern="*",
        kind_pattern="*",
        transition="tombstone-dropped",
        severity="management",
        tier="danger",
        if_wrong=SEVERITY_IF_WRONG["management"],
        template="Tombstone dropped at {key_path}: resource becomes silently unmanaged ({detail}).",
    ),
    RuleSpec(
        rule_id="R-ilk-1",
        domain_pattern="*",
        kind_pattern="interlock",
        transition="removed-or-narrowed",
        severity="privilege",
        tier="danger",
        if_wrong=SEVERITY_IF_WRONG["privilege"],
        template="Interlock safety guard removed or weakened at {key_path} ({detail}).",
    ),
    RuleSpec(
        rule_id="R-ilk-2",
        domain_pattern="*",
        kind_pattern="interlock",
        transition="pre_action.command-changed",
        severity="privilege",
        tier="danger",
        if_wrong=SEVERITY_IF_WRONG["privilege"],
        template="Interlock pre_action.command added or modified at {key_path} ({detail}).",
    ),
    RuleSpec(
        rule_id="R-ilk-3",
        domain_pattern="*",
        kind_pattern="interlock",
        transition="guard-binding-changed",
        severity="reversible",
        tier="caution",
        if_wrong=SEVERITY_IF_WRONG["reversible"],
        template="Interlock guard condition or bundle binding changed at {key_path} ({detail}).",
    ),
    RuleSpec(
        rule_id="R-ilk-4",
        domain_pattern="*",
        kind_pattern="interlock",
        transition="timeout-changed",
        severity="notice",
        tier="notice",
        if_wrong=SEVERITY_IF_WRONG["notice"],
        template="Interlock pre_action timeout adjusted at {key_path} ({detail}).",
    ),
    RuleSpec(
        rule_id="R-lockout-svc",
        domain_pattern="*",
        kind_pattern="service",
        transition="lockout-surface",
        severity="lockout",
        tier="danger",
        if_wrong=SEVERITY_IF_WRONG["lockout"],
        template="Lockout-critical service changed at {key_path} ({detail}).",
    ),
    RuleSpec(
        rule_id="R-lockout-path",
        domain_pattern="*",
        kind_pattern="file|symlink",
        transition="lockout-surface",
        severity="lockout",
        tier="danger",
        if_wrong=SEVERITY_IF_WRONG["lockout"],
        template="Lockout-critical system path changed at {key_path} ({detail}).",
    ),
    RuleSpec(
        rule_id="R-svc-1",
        domain_pattern="*",
        kind_pattern="service",
        transition="command-or-env-changed",
        severity="privilege",
        tier="danger",
        if_wrong=SEVERITY_IF_WRONG["privilege"],
        template="Service executable command or environment changed at {key_path} ({detail}).",
    ),
    RuleSpec(
        rule_id="R-svc-2",
        domain_pattern="*",
        kind_pattern="service",
        transition="run_as-root-or-unset",
        severity="privilege",
        tier="danger",
        if_wrong=SEVERITY_IF_WRONG["privilege"],
        template="Service runs as root or escalates supervisor privilege at {key_path} ({detail}).",
    ),
    RuleSpec(
        rule_id="R-svc-3",
        domain_pattern="*",
        kind_pattern="service",
        transition="unit-flavour-changed",
        severity="reversible",
        tier="caution",
        if_wrong=SEVERITY_IF_WRONG["reversible"],
        template="Service supervisor unit flavour changed at {key_path} ({detail}).",
    ),
    RuleSpec(
        rule_id="R-svc-4",
        domain_pattern="*",
        kind_pattern="service",
        transition="working_dir-or-run_as-changed",
        severity="reversible",
        tier="caution",
        if_wrong=SEVERITY_IF_WRONG["reversible"],
        template="Service working_dir or non-root run_as changed at {key_path} ({detail}).",
    ),
    RuleSpec(
        rule_id="R-svc-5",
        domain_pattern="*",
        kind_pattern="service",
        transition="unit-knob-or-bundle-changed",
        severity="notice",
        tier="notice",
        if_wrong=SEVERITY_IF_WRONG["notice"],
        template="Service supervisor knob or bundle changed at {key_path} ({detail}).",
    ),
    RuleSpec(
        rule_id="R-uw-1",
        domain_pattern="*",
        kind_pattern="unit-writer|unit-package",
        transition="any",
        severity="privilege",
        tier="danger",
        if_wrong=SEVERITY_IF_WRONG["privilege"],
        template="Unit ownership claim changed at {key_path} ({detail}).",
    ),
    RuleSpec(
        rule_id="R-v11-lw-1",
        domain_pattern="*",
        kind_pattern="link-writer",
        transition="any",
        severity="privilege",
        tier="danger",
        if_wrong=SEVERITY_IF_WRONG["privilege"],
        template="Link co-writer claim changed at {key_path} ({detail}).",
    ),
    RuleSpec(
        rule_id="R-v11-file-priv",
        domain_pattern="*",
        kind_pattern="file",
        transition="privileged-path-or-overwrite",
        severity="privilege",
        tier="danger",
        if_wrong=SEVERITY_IF_WRONG["privilege"],
        template="Privileged file surface changed at {key_path} ({detail}).",
    ),
    RuleSpec(
        rule_id="R-v11-file-1",
        domain_pattern="*",
        kind_pattern="file",
        transition="ordinary-content-changed",
        severity="reversible",
        tier="notice",
        if_wrong=SEVERITY_IF_WRONG["reversible"],
        template="Ordinary user-scope file added or content changed at {key_path} ({detail}).",
    ),
    RuleSpec(
        rule_id="R-v11-file-2",
        domain_pattern="*",
        kind_pattern="file",
        transition="ordinary-metadata-changed",
        severity="notice",
        tier="notice",
        if_wrong=SEVERITY_IF_WRONG["notice"],
        template="Ordinary user-scope file metadata changed at {key_path} ({detail}).",
    ),
    RuleSpec(
        rule_id="R-v11-sym-priv",
        domain_pattern="*",
        kind_pattern="symlink",
        transition="privileged-path-or-overwrite",
        severity="privilege",
        tier="danger",
        if_wrong=SEVERITY_IF_WRONG["privilege"],
        template="Privileged symlink surface changed at {key_path} ({detail}).",
    ),
    RuleSpec(
        rule_id="R-v11-sym-sweep",
        domain_pattern="*",
        kind_pattern="symlink",
        transition="generation-bare-delete",
        severity="reversible",
        tier="caution",
        if_wrong=SEVERITY_IF_WRONG["reversible"],
        template=(
            "Generation-bound symlink dropped at {key_path}: will be removed "
            "(a tendcf link; skipped if repointed) ({detail})."
        ),
    ),
    RuleSpec(
        rule_id="R-v11-sym-dev",
        domain_pattern="*",
        kind_pattern="symlink",
        transition="dev-path-target",
        severity="reversible",
        tier="caution",
        if_wrong=SEVERITY_IF_WRONG["reversible"],
        template="Developer link mode symlink at {key_path}: content not bound ({detail}).",
    ),
    RuleSpec(
        rule_id="R-v11-sym-1",
        domain_pattern="*",
        kind_pattern="symlink",
        transition="ordinary-target-changed",
        severity="reversible",
        tier="notice",
        if_wrong=SEVERITY_IF_WRONG["reversible"],
        template="Ordinary generation-bound symlink added or target changed at {key_path} ({detail}).",
    ),
    RuleSpec(
        rule_id="R-v11-sym-2",
        domain_pattern="*",
        kind_pattern="symlink",
        transition="ordinary-metadata-changed",
        severity="notice",
        tier="notice",
        if_wrong=SEVERITY_IF_WRONG["notice"],
        template="Ordinary symlink metadata changed at {key_path} ({detail}).",
    ),
    RuleSpec(
        rule_id="R-v11-tree-priv",
        domain_pattern="*",
        kind_pattern="artifact-tree",
        transition="backs-privileged-symlink",
        severity="privilege",
        tier="danger",
        if_wrong=SEVERITY_IF_WRONG["privilege"],
        template="Artifact tree backing a privileged symlink changed at {key_path} ({detail}).",
    ),
    RuleSpec(
        rule_id="R-v11-tree-1",
        domain_pattern="*",
        kind_pattern="artifact-tree",
        transition="ordinary-changed",
        severity="reversible",
        tier="notice",
        if_wrong=SEVERITY_IF_WRONG["reversible"],
        template="Ordinary artifact tree added or updated at {key_path} ({detail}).",
    ),
    RuleSpec(
        rule_id="R-uncovered-kind",
        domain_pattern="*",
        kind_pattern="<uncovered>",
        transition="uncovered",
        severity="notice",
        tier="caution",
        if_wrong="an unrecognized hunk kind bypassed deterministic rule coverage",
        template="Uncovered hunk kind at {key_path}: no rule covers kind {detail} (score capped at 70).",
    ),
)

RULE_BY_ID: dict[str, RuleSpec] = {r.rule_id: r for r in DEFAULT_RULES}


def rule_set_digest(rules: Sequence[RuleSpec] = DEFAULT_RULES) -> str:
    """Return canonical JCS SHA-256 digest of the deterministic rule table."""
    payload = {
        "rule_set_version": RULE_SET_VERSION,
        "rules": [r.to_dict() for r in rules],
    }
    return "sha256:" + hashlib.sha256(rfc8785.dumps(payload)).hexdigest()


_DEFAULT_RULE_SET_SHA256 = rule_set_digest(DEFAULT_RULES)


# ---------------------------------------------------------------------------
# Input / output dataclasses
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class CheckStatus:
    """Outcome of a prerequisite mechanical or external review check."""

    name: str
    status: str  # "passed" | "failed" | "not-run" | "unavailable" | "error" | "timeout"
    detail: str = ""

    def to_dict(self) -> dict[str, str]:
        return {"name": self.name, "status": self.status, "detail": self.detail}


@dataclass(frozen=True)
class IntegrityFlag:
    """Hash, signature, schema, or baseline integrity problem (clamps score to 0)."""

    code: str
    detail: str

    def to_dict(self) -> dict[str, str]:
        return {"code": self.code, "detail": self.detail}


@dataclass(frozen=True)
class AIFinding:
    """Single subtract-only advisory AI finding citing a goal-diff key path (`Q7`)."""

    key_path: str | None
    deduction: int
    reason: str
    reviewer_id: str = ""
    model: str = ""
    family: str = ""
    tier: str | None = None


@dataclass(frozen=True)
class AIReviewReport:
    """Structured advisory report from one AI reviewer (`Q7` / `B8 sub 4`)."""

    reviewer_id: str
    model: str
    family: str | None = None
    status: str = "ok"
    findings: tuple[AIFinding, ...] = ()
    overall_tier: str | None = None
    error_code: str | None = None
    host: str | None = None
    baseline_sha256: str | None = None
    proposed_sha256: str | None = None


@dataclass(frozen=True)
class Deduction:
    """Single mechanical rule finding and its deterministic point penalty."""

    rule_id: str
    key_path: str
    severity: str
    tier: str
    points: int
    if_wrong: str
    explanation: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "key_path": self.key_path,
            "severity": self.severity,
            "tier": self.tier,
            "points": self.points,
            "if_wrong": self.if_wrong,
            "explanation": self.explanation,
        }


@dataclass(frozen=True)
class CapApplied:
    """Hard ceiling applied to the score, with machine code and triggering items."""

    code: str
    ceiling: int
    reason: str
    triggers: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "code": self.code,
            "ceiling": self.ceiling,
            "reason": self.reason,
            "triggers": list(self.triggers),
        }


@dataclass(frozen=True)
class AppliedAIFinding:
    """Cited AI finding accepted for subtract-only deduction (DC-3 untrusted)."""

    key_path: str
    deduction: int
    reason: str
    reviewer_id: str
    model: str
    family: str
    tier: str | None = None
    untrusted: bool = True

    def to_dict(self) -> dict[str, Any]:
        return {
            "key_path": self.key_path,
            "deduction": self.deduction,
            "reason": self.reason,
            "reviewer_id": self.reviewer_id,
            "model": self.model,
            "family": self.family,
            "tier": self.tier,
            "untrusted": self.untrusted,
        }


@dataclass(frozen=True)
class IgnoredAIFinding:
    """Uncited AI finding ignored for scoring (subtracts 0 under Q7)."""

    key_path: str | None
    deduction: int
    ignore_reason: str
    reviewer_id: str
    model: str
    family: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "key_path": self.key_path,
            "deduction": self.deduction,
            "ignore_reason": self.ignore_reason,
            "reviewer_id": self.reviewer_id,
            "model": self.model,
            "family": self.family,
        }


@dataclass(frozen=True)
class ScoreResult:
    """Deterministic, JSON-serializable, advisory-only risk score explanation."""

    score: int
    base_score: int
    band: str
    mechanical_penalty: int
    mechanical_ceiling: int
    raw_ai_deduction: int
    ai_deduction: int
    ai_deduction_capped: bool
    deductions: tuple[Deduction, ...]
    caps_applied: tuple[CapApplied, ...]
    uncovered_kinds: tuple[str, ...]
    hunk_tiers: dict[str, str]
    ai_findings_applied: tuple[AppliedAIFinding, ...]
    ai_findings_ignored: tuple[IgnoredAIFinding, ...]
    if_wrong_summary: tuple[str, ...]
    score_meaning: str
    auto_refuse_floor: int | None
    auto_refused: bool
    auto_refuse_reason: str | None
    rule_set_version: str
    rule_set_sha256: str
    host: str
    baseline_sha256: str
    proposed_sha256: str
    advisory_only: bool = True
    owner_consent_required: bool = True

    def __post_init__(self) -> None:
        if not self.advisory_only:
            raise ValueError("ScoreResult must always carry advisory_only=True")
        if not self.owner_consent_required:
            raise ValueError("ScoreResult must always carry owner_consent_required=True")
        if not _is_exact_int(self.base_score) or self.base_score != BASE_SCORE:
            raise ValueError(f"base_score must equal {BASE_SCORE}")
        if not _is_exact_int(self.score) or not (MIN_SCORE <= self.score <= MAX_SCORE):
            raise ValueError(f"score must lie in {MIN_SCORE}..{MAX_SCORE}, got {self.score!r}")
        if not _is_exact_int(self.mechanical_ceiling) or not (
            MIN_SCORE <= self.mechanical_ceiling <= MAX_SCORE
        ):
            raise ValueError(f"mechanical_ceiling out of range: {self.mechanical_ceiling!r}")
        if self.score > self.mechanical_ceiling:
            raise ValueError("score must never exceed mechanical_ceiling")
        if not _is_exact_int(self.mechanical_penalty) or self.mechanical_penalty < 0 or self.mechanical_penalty > MAX_SAFE_INT:
            raise ValueError(f"mechanical_penalty out of RFC 8785 safe range: {self.mechanical_penalty!r}")
        if not _is_exact_int(self.raw_ai_deduction) or self.raw_ai_deduction < 0 or self.raw_ai_deduction > MAX_SAFE_INT:
            raise ValueError(f"raw_ai_deduction out of RFC 8785 safe range: {self.raw_ai_deduction!r}")
        if not _is_exact_int(self.ai_deduction) or not (
            0 <= self.ai_deduction <= MAX_AI_AGGREGATE_DEDUCTION
        ):
            raise ValueError(f"ai_deduction out of range 0..{MAX_AI_AGGREGATE_DEDUCTION}")
        expected_band = score_band(self.score)
        if self.band != expected_band:
            raise ValueError(f"band {self.band!r} does not match score {self.score} ({expected_band!r})")

    def to_dict(self) -> dict[str, Any]:
        return {
            "advisory_only": self.advisory_only,
            "owner_consent_required": self.owner_consent_required,
            "score": self.score,
            "base_score": self.base_score,
            "band": self.band,
            "score_meaning": self.score_meaning,
            "mechanical_penalty": self.mechanical_penalty,
            "mechanical_ceiling": self.mechanical_ceiling,
            "raw_ai_deduction": self.raw_ai_deduction,
            "ai_deduction": self.ai_deduction,
            "ai_deduction_capped": self.ai_deduction_capped,
            "deductions": [d.to_dict() for d in self.deductions],
            "caps_applied": [c.to_dict() for c in self.caps_applied],
            "uncovered_kinds": list(self.uncovered_kinds),
            "hunk_tiers": dict(sorted(self.hunk_tiers.items())),
            "ai_findings_applied": [f.to_dict() for f in self.ai_findings_applied],
            "ai_findings_ignored": [f.to_dict() for f in self.ai_findings_ignored],
            "if_wrong_summary": list(self.if_wrong_summary),
            "auto_refuse_floor": self.auto_refuse_floor,
            "auto_refused": self.auto_refused,
            "auto_refuse_reason": self.auto_refuse_reason,
            "rule_set_version": self.rule_set_version,
            "rule_set_sha256": self.rule_set_sha256,
            "host": self.host,
            "baseline_sha256": self.baseline_sha256,
            "proposed_sha256": self.proposed_sha256,
        }

    def to_canonical_json(self) -> bytes:
        """Return deterministic RFC 8785 JCS canonical UTF-8 bytes."""
        return rfc8785.dumps(self.to_dict())

    def canonical_sha256(self) -> str:
        """Return `sha256:<64 hex>` digest of canonical JSON output."""
        return "sha256:" + hashlib.sha256(self.to_canonical_json()).hexdigest()


# ---------------------------------------------------------------------------
# Pure helper primitives (validation, canonical paths, E9 privileged floor)
# ---------------------------------------------------------------------------


def _is_exact_int(value: Any) -> bool:
    return type(value) is int


def _is_exact_bool(value: Any) -> bool:
    return type(value) is bool


def _has_control_chars(text: str) -> bool:
    """Return True if text contains C0/C1 controls (incl. NUL/NEL), DEL, surrogates, or Unicode line separators."""
    for ch in text:
        cp = ord(ch)
        if cp < 0x20 or cp == 0x7F or (0x80 <= cp <= 0x9F) or (0xD800 <= cp <= 0xDFFF) or cp in (0x2028, 0x2029):
            return True
    return False


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"non-standard JSON constant {token!r} is forbidden")


def score_band(score: int) -> str:
    """Return the exact B8 sub 1 band for an integer score in 0..95."""
    if not _is_exact_int(score) or not (MIN_SCORE <= score <= MAX_SCORE):
        raise RiskScoreError(
            "invalid_score",
            f"score must be an integer in {MIN_SCORE}..{MAX_SCORE}, got {score!r}",
        )
    for lo, hi, name in BAND_THRESHOLDS:
        if lo <= score <= hi:
            return name
    raise RiskScoreError("invalid_score", f"score {score!r} fell outside ruled bands")


def _check_json_value_safety(value: Any, *, label: str) -> None:
    """Iteratively reject NaN/Infinity floats, unsupported types, and excessive nesting."""
    stack: list[tuple[Any, int]] = [(value, 0)]
    nodes = 0
    while stack:
        cur, depth = stack.pop()
        if depth > MAX_JSON_NESTING_DEPTH:
            raise RiskScoreError(
                "nesting_depth_exceeded",
                f"{label} exceeds maximum JSON nesting depth ({MAX_JSON_NESTING_DEPTH})",
            )
        nodes += 1
        if nodes > MAX_JSON_NODES:
            raise RiskScoreError(
                "node_budget_exceeded",
                f"{label} exceeds maximum JSON node count ({MAX_JSON_NODES})",
            )
        if cur is None or _is_exact_bool(cur):
            continue
        if isinstance(cur, str):
            if _has_control_chars(cur):
                raise RiskScoreError(
                    "invalid_text",
                    f"{label} contains forbidden control character, surrogate, or line separator",
                )
            continue
        if _is_exact_int(cur):
            if abs(cur) > MAX_SAFE_INT:
                raise RiskScoreError(
                    "integer_out_of_range",
                    f"{label} contains integer outside RFC 8785 safe range",
                )
            continue
        if isinstance(cur, float):
            if not math.isfinite(cur):
                raise RiskScoreError(
                    "non_finite_number",
                    f"{label} contains non-finite float {cur!r}",
                )
            continue
        if isinstance(cur, Mapping):
            next_depth = depth + 1
            for k, v in cur.items():
                if not isinstance(k, str):
                    raise RiskScoreError(
                        "non_string_key",
                        f"{label} contains non-string mapping key {type(k).__name__}",
                    )
                if _has_control_chars(k):
                    raise RiskScoreError(
                        "invalid_text",
                        f"{label} contains mapping key with forbidden control character, surrogate, or line separator",
                    )
                stack.append((v, next_depth))
            continue
        if isinstance(cur, (list, tuple)):
            next_depth = depth + 1
            for item in cur:
                stack.append((item, next_depth))
            continue
        raise RiskScoreError(
            "unsupported_json_type",
            f"{label} contains unsupported value type {type(cur).__name__}",
        )


def _jcs_equal(a: Any, b: Any) -> bool:
    try:
        ba = rfc8785.dumps(a)
        bb = rfc8785.dumps(b)
    except (TypeError, ValueError, OverflowError) as exc:
        raise RiskScoreError("jcs_unrepresentable", f"value not JCS-representable: {exc}") from exc
    return hmac.compare_digest(ba, bb)


def _canonical_sha256(doc: Any) -> str:
    try:
        raw = rfc8785.dumps(doc)
    except (TypeError, ValueError, OverflowError) as exc:
        raise RiskScoreError("jcs_unrepresentable", f"value not JCS-representable: {exc}") from exc
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def _canonical_casefold(text: str) -> str:
    """Canonical Unicode caseless closure matching `tools/v11_contract.py`."""
    return unicodedata.normalize("NFC", unicodedata.normalize("NFD", text).casefold())


def is_darwin_unresolved_alias(path: str) -> bool:
    """Return True iff `path` uses an unresolved macOS alias prefix."""
    norm = _canonical_casefold(path)
    for pref in _DARWIN_UNRESOLVED_ALIAS_PREFIXES:
        if norm == pref or norm.startswith(pref + "/"):
            return True
    return False


def darwin_norm_key(path: str) -> str:
    """Canonical Darwin comparison key (NFC+casefold, strip firmlink, /etc,/var,/tmp -> /private/...)."""
    norm = _canonical_casefold(path)
    if norm.startswith(_DARWIN_DATA_VOLUME_PREFIX + "/"):
        norm = norm[len(_DARWIN_DATA_VOLUME_PREFIX) :]
    for alias in ("/etc", "/var", "/tmp"):
        if norm == alias or norm.startswith(alias + "/"):
            return "/private" + norm
    return norm


def _proper_ancestors(norm_path: str) -> list[str]:
    parts = norm_path.strip("/").split("/")
    out: list[str] = []
    cur = ""
    for part in parts[:-1]:
        cur = f"{cur}/{part}"
        out.append(cur)
    return out


def _rel_hits_home_floor(rel: str) -> bool:
    if not rel:
        return True
    for hrel in HOME_PRIVILEGED_RELPATHS_FOLDED:
        if rel == hrel or rel.startswith(hrel + "/") or hrel.startswith(rel + "/"):
            return True
    return False


def _is_at_or_under_rel(rel: str, targets: tuple[str, ...]) -> bool:
    for t in targets:
        if rel == t or rel.startswith(t + "/"):
            return True
    return False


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


def is_privileged_path(path: str, *, owner: str | None = None) -> bool:
    """Check Schema v11 E9/D6/H5 privileged path floor (parity with `tools/v11_contract.py`)."""
    if owner is None or not isinstance(owner, str) or not _UNIX_NAME_RE.match(owner):
        return True
    owner_cf = _canonical_casefold(owner)
    if owner_cf in _FORBIDDEN_HOME_USER_NAMES_FOLDED or owner.startswith("_"):
        return True
    if not isinstance(path, str) or not path.startswith("/") or is_darwin_unresolved_alias(path):
        return True
    norm = darwin_norm_key(path)
    for sp in _SYSTEM_VALIDATOR_STATE_PATHS_FOLDED:
        if norm == sp or norm.startswith(sp + "/") or sp.startswith(norm + "/"):
            return True
    m = _HOME_USER_RE.match(norm)
    if not m:
        return True
    path_user, rel = m.group(1), m.group(2) or ""
    if path_user in _FORBIDDEN_HOME_USER_NAMES_FOLDED or path_user != owner_cf:
        return True
    return _rel_hits_home_floor(rel)


def is_privileged_link_writer_key(lw_key: str) -> bool:
    """Return True iff a `link-writer` key can intersect any privileged surface (D4 / E9)."""
    if not isinstance(lw_key, str) or not lw_key.startswith("/") or is_darwin_unresolved_alias(lw_key):
        return True
    norm_key = darwin_norm_key(lw_key)
    if not norm_key.endswith("*"):
        for sp in _SYSTEM_VALIDATOR_STATE_PATHS_FOLDED:
            if norm_key == sp or norm_key.startswith(sp + "/") or sp.startswith(norm_key + "/"):
                return True
        m = _HOME_USER_RE.match(norm_key)
        if not m:
            return True
        path_user, rel = m.group(1), m.group(2) or ""
        if path_user in _FORBIDDEN_HOME_USER_NAMES_FOLDED or path_user.startswith("_") or not rel:
            return True
        return _rel_hits_home_floor(rel)

    parent, _, base_prefix = norm_key.rpartition("/")
    prefix_no_star = base_prefix[:-1]
    if not parent:
        return True
    for sp in _SYSTEM_VALIDATOR_STATE_PATHS_FOLDED:
        if parent == sp or parent.startswith(sp + "/"):
            return True
        for anc in (*_proper_ancestors(sp), sp):
            ap, _, ab = anc.rpartition("/")
            if ap == parent and ab.startswith(prefix_no_star):
                return True
    m = _HOME_USER_RE.match(parent)
    if not m:
        return True
    path_user, home_parent_rel = m.group(1), m.group(2) or ""
    if path_user in _FORBIDDEN_HOME_USER_NAMES_FOLDED or path_user.startswith("_"):
        return True
    return _parent_prefix_hits_home_floor(home_parent_rel, prefix_no_star)


def _is_lockout_path(path: str) -> bool:
    if not isinstance(path, str) or not path.startswith("/"):
        return False
    norm = darwin_norm_key(path)
    if norm == "/":
        return True
    for pref in _LOCKOUT_PATH_PREFIXES_FOLDED:
        if norm == pref or norm.startswith(pref + "/") or pref.startswith(norm + "/"):
            return True
    return False


def _is_lockout_service(entry_id: str) -> bool:
    if not isinstance(entry_id, str):
        return False
    folded = entry_id.strip().lower()
    if folded in _LOCKOUT_SERVICE_NAMES_FOLDED:
        return True
    # Systemd template instances like `sshd@1.service`
    if "@" in folded and folded.endswith(".service"):
        base = folded.split("@", 1)[0]
        if base in _LOCKOUT_SERVICE_NAMES_FOLDED:
            return True
    return False


def _is_root_supervisor_service(entry: Mapping[str, Any]) -> bool:
    unit = entry.get("unit")
    if not isinstance(unit, Mapping):
        return True
    if "systemd" in unit or "runit" in unit:
        return True
    if "launchd" in unit:
        launchd = unit["launchd"]
        if isinstance(launchd, Mapping):
            return launchd.get("domain", "system") == "system"
        return True
    return True


def _unit_flavour(entry: Mapping[str, Any] | None) -> str | None:
    if not isinstance(entry, Mapping):
        return None
    unit = entry.get("unit")
    if not isinstance(unit, Mapping) or len(unit) != 1:
        return None
    key = next(iter(unit.keys()))
    return str(key)


# ---------------------------------------------------------------------------
# Strict fail-closed validation of goal-diff and auxiliary inputs
# ---------------------------------------------------------------------------


def collect_diff_key_paths(diff_obj: Mapping[str, Any]) -> dict[str, tuple[str, str, str]]:
    """Map every canonical citable key_path in `diff_obj` to `(domain, kind, entry_id)`."""
    paths: dict[str, tuple[str, str, str]] = {}
    if "version_bump" in diff_obj:
        paths["version_bump"] = ("version_bump", "version_bump", "")
    cc = diff_obj.get("coverage_changes")
    if isinstance(cc, Mapping):
        for dom in sorted(cc.keys()):
            paths[f"coverage_changes/{dom}"] = (str(dom), "coverage_change", "")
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
                    paths[f"hunks/{dom}/{kind}/{entry_id}"] = (str(dom), str(kind), str(entry_id))
    return paths


def _validate_goal_diff_envelope(diff: Any) -> dict[str, Any]:
    """Strictly validate canonical `goal-diff` structure without rejecting unknown hunk kinds."""
    if not isinstance(diff, Mapping):
        raise RiskScoreError("invalid_diff", "goal diff must be a JSON object/mapping")

    _check_json_value_safety(diff, label="goal diff")

    extra_keys = set(diff.keys()) - _ALLOWED_DIFF_TOP_KEYS
    if extra_keys:
        raise RiskScoreError(
            "unexpected_diff_fields",
            f"unexpected top-level goal-diff keys: {sorted(extra_keys)}",
        )

    for req in ("schema_version", "host", "baseline_sha256", "proposed_sha256"):
        if req not in diff:
            raise RiskScoreError("missing_required_field", f"goal diff missing required key {req!r}")

    sv = diff["schema_version"]
    if not _is_exact_int(sv) or sv not in SUPPORTED_DIFF_SCHEMA_VERSIONS:
        raise RiskScoreError(
            "unsupported_schema_version",
            f"schema_version must be in {sorted(SUPPORTED_DIFF_SCHEMA_VERSIONS)}, got {sv!r}",
        )

    host = diff["host"]
    if not isinstance(host, str) or not _HOST_RE.match(host):
        raise RiskScoreError("invalid_host", f"invalid diff host key_id: {host!r}")

    base_sha = diff["baseline_sha256"]
    prop_sha = diff["proposed_sha256"]
    if not isinstance(base_sha, str) or not _SHA256_RE.match(base_sha):
        raise RiskScoreError("invalid_baseline_sha256", "invalid baseline_sha256")
    if not isinstance(prop_sha, str) or not _SHA256_RE.match(prop_sha):
        raise RiskScoreError("invalid_proposed_sha256", "invalid proposed_sha256")
    if hmac.compare_digest(base_sha, prop_sha):
        raise RiskScoreError("empty_diff", "baseline_sha256 and proposed_sha256 must differ")

    has_vb = "version_bump" in diff
    has_cc = "coverage_changes" in diff
    has_hunks = "hunks" in diff
    if not (has_vb or has_cc or has_hunks):
        raise RiskScoreError(
            "empty_diff",
            "goal diff must carry at least one of version_bump, coverage_changes, or hunks",
        )
    if has_vb and (has_cc or has_hunks):
        raise RiskScoreError(
            "migration_not_empty",
            "version_bump diff must not carry hunks or coverage_changes",
        )

    if has_vb:
        vb = diff["version_bump"]
        if not isinstance(vb, Mapping) or set(vb.keys()) != {"old", "new"}:
            raise RiskScoreError(
                "invalid_version_bump",
                "version_bump must be an object with exact keys 'old' and 'new'",
            )
        old_v, new_v = vb["old"], vb["new"]
        if (
            not _is_exact_int(old_v)
            or not _is_exact_int(new_v)
            or old_v < 1
            or new_v < 1
            or new_v <= old_v
            or new_v not in SUPPORTED_DIFF_SCHEMA_VERSIONS
            or new_v != sv
        ):
            raise RiskScoreError(
                "invalid_version_bump",
                f"invalid version_bump transition {old_v!r} -> {new_v!r} for schema_version {sv!r}",
            )

    if has_cc:
        cc = diff["coverage_changes"]
        if not isinstance(cc, Mapping) or not cc:
            raise RiskScoreError(
                "invalid_coverage_changes",
                "coverage_changes must be a non-empty mapping",
            )
        for dom, trans in cc.items():
            if not isinstance(dom, str) or not _IDENTIFIER_RE.match(dom):
                raise RiskScoreError(
                    "invalid_coverage_domain",
                    f"invalid coverage_changes domain identifier {dom!r}",
                )
            if not isinstance(trans, Mapping) or set(trans.keys()) != {"old", "new"}:
                raise RiskScoreError(
                    "invalid_coverage_change",
                    f"coverage_changes/{dom} must have exact keys 'old' and 'new'",
                )
            old_c, new_c = trans["old"], trans["new"]
            if (
                not isinstance(old_c, str)
                or not isinstance(new_c, str)
                or old_c not in DIFF_COVERAGE_VALUES
                or new_c not in DIFF_COVERAGE_VALUES
            ):
                raise RiskScoreError(
                    "invalid_coverage_value",
                    f"coverage_changes/{dom} has unsupported coverage value ({old_c!r} -> {new_c!r})",
                )
            if old_c == new_c:
                raise RiskScoreError(
                    "noop_coverage_change",
                    f"coverage_changes/{dom} has identical old and new ({old_c!r})",
                )

    if has_hunks:
        hunks = diff["hunks"]
        if not isinstance(hunks, Mapping) or not hunks:
            raise RiskScoreError("invalid_hunks", "hunks must be a non-empty mapping")
        for dom, kinds in hunks.items():
            if not isinstance(dom, str) or not _IDENTIFIER_RE.match(dom):
                raise RiskScoreError("invalid_hunk_domain", f"invalid hunk domain {dom!r}")
            if not isinstance(kinds, Mapping) or not kinds:
                raise RiskScoreError("invalid_hunks", f"hunks/{dom} must be a non-empty mapping")
            for kind, entries in kinds.items():
                if not isinstance(kind, str) or not _IDENTIFIER_RE.match(kind):
                    raise RiskScoreError(
                        "invalid_hunk_kind",
                        f"hunk kind under {dom} must be a valid identifier, got {kind!r}",
                    )
                if not isinstance(entries, Mapping) or not entries:
                    raise RiskScoreError(
                        "invalid_hunks",
                        f"hunks/{dom}/{kind} must be a non-empty mapping",
                    )
                for entry_id, hunk in entries.items():
                    if not isinstance(entry_id, str) or not entry_id or _has_control_chars(entry_id):
                        raise RiskScoreError(
                            "invalid_hunk_entry_id",
                            f"invalid entry_id under hunks/{dom}/{kind}: {entry_id!r}",
                        )
                    if (
                        not isinstance(hunk, Mapping)
                        or not hunk
                        or not set(hunk.keys()).issubset({"old", "new"})
                    ):
                        raise RiskScoreError(
                            "invalid_hunk",
                            f"hunk hunks/{dom}/{kind}/{entry_id} must carry non-empty subset of old/new",
                        )
                    for side in ("old", "new"):
                        if side in hunk:
                            side_val = hunk[side]
                            if not isinstance(side_val, Mapping):
                                raise RiskScoreError(
                                    "invalid_hunk_side",
                                    f"hunk hunks/{dom}/{kind}/{entry_id}.{side} must be an object",
                                )
                            _validate_entry_side_basics(dom, kind, entry_id, side, side_val)
                    if "old" in hunk and "new" in hunk and _jcs_equal(hunk["old"], hunk["new"]):
                        raise RiskScoreError(
                            "noop_hunk",
                            f"hunk hunks/{dom}/{kind}/{entry_id} has identical old and new",
                        )

    return dict(diff)


def _validate_entry_side_basics(
    dom: str,
    kind: str,
    entry_id: str,
    side: str,
    entry: Mapping[str, Any],
) -> None:
    """Validate structural field types accessed by deterministic rules so rules never crash."""
    where = f"hunks/{dom}/{kind}/{entry_id}.{side}"
    if "state" in entry:
        state = entry["state"]
        if not isinstance(state, str) or state not in ("present", "absent"):
            raise RiskScoreError("invalid_entry_state", f"{where}.state must be 'present' or 'absent'")
    elif kind == "symlink":
        raise RiskScoreError("invalid_entry_state", f"{where}.state is required for symlink entries ('present' or 'absent')")

    if dom == TRUST_DOMAIN and kind == "trust-policy":
        if "tier" in entry and (not isinstance(entry["tier"], str) or entry["tier"] not in TRUST_TIER_STRICTNESS):
            raise RiskScoreError("invalid_trust_policy", f"{where}.tier invalid: {entry['tier']!r}")
        if "local_yes_required" in entry and not _is_exact_bool(entry["local_yes_required"]):
            raise RiskScoreError("invalid_trust_policy", f"{where}.local_yes_required must be bool")
    elif kind == "service":
        if "run_as" in entry and not isinstance(entry["run_as"], str):
            raise RiskScoreError("invalid_service", f"{where}.run_as must be string")
        if "working_dir" in entry and not isinstance(entry["working_dir"], str):
            raise RiskScoreError("invalid_service", f"{where}.working_dir must be string")
        if "command" in entry and (
            not isinstance(entry["command"], list)
            or not entry["command"]
            or not all(isinstance(arg, str) for arg in entry["command"])
        ):
            raise RiskScoreError("invalid_service", f"{where}.command must be non-empty list[str]")
        if "env" in entry and not isinstance(entry["env"], Mapping):
            raise RiskScoreError("invalid_service", f"{where}.env must be mapping")
        if "unit" in entry:
            unit = entry["unit"]
            if not isinstance(unit, Mapping):
                raise RiskScoreError("invalid_service", f"{where}.unit must be mapping")
            for flavour in ("launchd", "systemd", "runit"):
                if flavour in unit:
                    if not isinstance(unit[flavour], Mapping):
                        raise RiskScoreError(
                            "invalid_service",
                            f"{where}.unit.{flavour} must be mapping",
                        )
            if "launchd" in unit and "domain" in unit["launchd"] and not isinstance(unit["launchd"]["domain"], str):
                raise RiskScoreError("invalid_service", f"{where}.unit.launchd.domain must be string")
    elif kind == "interlock":
        if "blocks" in entry and not isinstance(entry["blocks"], str):
            raise RiskScoreError("invalid_interlock", f"{where}.blocks must be string")
        if "bundle" in entry and not isinstance(entry["bundle"], str):
            raise RiskScoreError("invalid_interlock", f"{where}.bundle must be string")
        if "defines_class" in entry and not isinstance(entry["defines_class"], str):
            raise RiskScoreError("invalid_interlock", f"{where}.defines_class must be string")
        if "pre_action" in entry:
            pa = entry["pre_action"]
            if not isinstance(pa, Mapping):
                raise RiskScoreError("invalid_interlock", f"{where}.pre_action must be mapping")
            if "command" in pa and (
                not isinstance(pa["command"], list)
                or not pa["command"]
                or not all(isinstance(arg, str) for arg in pa["command"])
            ):
                raise RiskScoreError(
                    "invalid_interlock",
                    f"{where}.pre_action.command must be non-empty list[str]",
                )
            if "expect_exit" in pa and (
                not _is_exact_int(pa["expect_exit"]) or not (0 <= pa["expect_exit"] <= 255)
            ):
                raise RiskScoreError(
                    "invalid_interlock",
                    f"{where}.pre_action.expect_exit must be exact int in 0..255, got {pa['expect_exit']!r}",
                )
            if "timeout_seconds" in pa and (
                not _is_exact_int(pa["timeout_seconds"]) or pa["timeout_seconds"] < 1
            ):
                raise RiskScoreError(
                    "invalid_interlock",
                    f"{where}.pre_action.timeout_seconds must be exact int >= 1, got {pa['timeout_seconds']!r}",
                )
        if "report" in entry and not _is_exact_bool(entry["report"]):
            raise RiskScoreError("invalid_interlock", f"{where}.report must be bool")
    elif kind in ("file", "symlink"):
        if "owner" in entry and not isinstance(entry["owner"], str):
            raise RiskScoreError("invalid_v11_entry", f"{where}.owner must be string")
        if "conflict_policy" in entry and (
            not isinstance(entry["conflict_policy"], str)
            or entry["conflict_policy"] not in ("refuse", "backup", "overwrite")
        ):
            raise RiskScoreError(
                "invalid_v11_entry",
                f"{where}.conflict_policy invalid: {entry['conflict_policy']!r}",
            )
        if kind == "file" and "mode" in entry and not isinstance(entry["mode"], str):
            raise RiskScoreError("invalid_v11_entry", f"{where}.mode must be string")
        if kind == "symlink" and "target" in entry and not isinstance(entry["target"], Mapping):
            raise RiskScoreError("invalid_v11_entry", f"{where}.target must be mapping")


def _validate_auto_refuse_floor(floor: Any) -> int | None:
    if floor is None:
        return None
    if not _is_exact_int(floor) or not (MIN_SCORE <= floor <= MAX_SCORE):
        raise RiskScoreError(
            "invalid_auto_refuse_floor",
            f"auto_refuse_floor must be None or exact int in {MIN_SCORE}..{MAX_SCORE}, got {floor!r}",
        )
    return floor


def _normalize_checks(checks: Sequence[CheckStatus | Mapping[str, Any]] | None) -> list[CheckStatus]:
    if checks is None:
        return []
    if isinstance(checks, (str, bytes, Mapping)) or not isinstance(checks, Sequence):
        raise RiskScoreError("invalid_checks", "checks must be a sequence of CheckStatus or mappings")
    out: list[CheckStatus] = []
    seen_names: set[str] = set()
    for idx, item in enumerate(checks):
        if isinstance(item, CheckStatus):
            name, status, detail = item.name, item.status, item.detail
        elif isinstance(item, Mapping):
            _check_json_value_safety(item, label=f"checks[{idx}]")
            extra = set(item.keys()) - _ALLOWED_CHECK_KEYS
            if extra:
                raise RiskScoreError(
                    "invalid_checks",
                    f"checks[{idx}] has unexpected keys: {sorted(extra)}",
                )
            if "name" not in item or "status" not in item:
                raise RiskScoreError("invalid_checks", f"checks[{idx}] requires 'name' and 'status'")
            name = item["name"]
            status = item["status"]
            detail = item.get("detail", "")
        else:
            raise RiskScoreError(
                "invalid_checks",
                f"checks[{idx}] must be CheckStatus or mapping, got {type(item).__name__}",
            )
        if not isinstance(name, str) or not name.strip() or _has_control_chars(name):
            raise RiskScoreError("invalid_checks", f"checks[{idx}].name must be non-empty single-line str")
        if not isinstance(status, str) or status not in CHECK_STATUSES:
            raise RiskScoreError(
                "invalid_checks",
                f"checks[{idx}].status must be in {sorted(CHECK_STATUSES)}, got {status!r}",
            )
        if not isinstance(detail, str) or _has_control_chars(detail):
            raise RiskScoreError("invalid_checks", f"checks[{idx}].detail must be single-line str")
        clean_name = name.strip()
        if clean_name in seen_names:
            raise RiskScoreError(
                "duplicate_check_name",
                f"duplicate check name {clean_name!r} at checks[{idx}]",
            )
        seen_names.add(clean_name)
        out.append(CheckStatus(name=clean_name, status=status, detail=detail.strip()))
    return out


def _normalize_integrity_flags(
    flags: Sequence[IntegrityFlag | Mapping[str, Any] | str] | None,
) -> list[IntegrityFlag]:
    if flags is None:
        return []
    if isinstance(flags, (str, bytes, Mapping)) or not isinstance(flags, Sequence):
        raise RiskScoreError(
            "invalid_integrity_flags",
            "integrity_flags must be a sequence of IntegrityFlag, mapping, or str",
        )
    out: list[IntegrityFlag] = []
    for idx, item in enumerate(flags):
        if isinstance(item, IntegrityFlag):
            code, detail = item.code, item.detail
        elif isinstance(item, str):
            code, detail = item, item
        elif isinstance(item, Mapping):
            _check_json_value_safety(item, label=f"integrity_flags[{idx}]")
            extra = set(item.keys()) - _ALLOWED_INTEGRITY_KEYS
            if extra:
                raise RiskScoreError(
                    "invalid_integrity_flags",
                    f"integrity_flags[{idx}] has unexpected keys: {sorted(extra)}",
                )
            if "code" not in item or "detail" not in item:
                raise RiskScoreError(
                    "invalid_integrity_flags",
                    f"integrity_flags[{idx}] requires 'code' and 'detail'",
                )
            code, detail = item["code"], item["detail"]
        else:
            raise RiskScoreError(
                "invalid_integrity_flags",
                f"integrity_flags[{idx}] has unsupported type {type(item).__name__}",
            )
        if not isinstance(code, str) or not code.strip() or _has_control_chars(code):
            raise RiskScoreError(
                "invalid_integrity_flags",
                f"integrity_flags[{idx}].code must be non-empty single-line str",
            )
        if not isinstance(detail, str) or not detail.strip() or _has_control_chars(detail):
            raise RiskScoreError(
                "invalid_integrity_flags",
                f"integrity_flags[{idx}].detail must be non-empty single-line str",
            )
        out.append(IntegrityFlag(code=code.strip(), detail=detail.strip()))
    return out


def _normalize_domain_coverage(
    domain_coverage: Mapping[str, str] | None,
) -> dict[str, str]:
    if domain_coverage is None:
        return {}
    if not isinstance(domain_coverage, Mapping):
        raise RiskScoreError("invalid_domain_coverage", "domain_coverage must be a mapping")
    out: dict[str, str] = {}
    for dom, cov in domain_coverage.items():
        if not isinstance(dom, str) or not _IDENTIFIER_RE.match(dom):
            raise RiskScoreError("invalid_domain_coverage", f"invalid domain key {dom!r}")
        if not isinstance(cov, str) or cov not in DIFF_COVERAGE_VALUES:
            raise RiskScoreError(
                "invalid_domain_coverage",
                f"invalid coverage {cov!r} for domain {dom!r}",
            )
        out[dom] = cov
    return out


def _resolve_family(
    explicit_family: str | None,
    model: str,
    *,
    label: str = "ai_finding",
) -> str:
    """Resolve canonical model family, preferring `model` and failing closed on spoofing/mismatch.

    Untrusted AI review payloads must never override a model's derived family or inject
    arbitrary free-text family strings to collapse cross-family disagreement (`Q7`).
    """
    clean_model = model.strip()
    model_fam = normalize_model_family(clean_model) if clean_model else "unknown"

    if explicit_family is not None:
        if not isinstance(explicit_family, str) or _has_control_chars(explicit_family):
            raise RiskScoreError("invalid_ai_finding", f"{label}: invalid family value: {explicit_family!r}")
        cleaned = explicit_family.strip()
        if cleaned:
            is_literal_unknown = cleaned.lower() == "unknown"
            exp_fam = "unknown" if is_literal_unknown else normalize_model_family(cleaned)
            if clean_model:
                if not is_literal_unknown and exp_fam == "unknown":
                    raise RiskScoreError(
                        "ai_family_mismatch",
                        f"{label} declares unrecognized family {cleaned!r} for model {clean_model!r}",
                    )
                if exp_fam != model_fam:
                    raise RiskScoreError(
                        "ai_family_mismatch",
                        (
                            f"{label} declares family {cleaned!r} ({exp_fam!r}) "
                            f"contradicting model {clean_model!r} ({model_fam!r})"
                        ),
                    )
                return model_fam
            if not is_literal_unknown and exp_fam == "unknown":
                raise RiskScoreError(
                    "invalid_ai_finding",
                    f"{label} declares unrecognized model family {cleaned!r}",
                )
            return exp_fam

    return model_fam


def _normalize_ai_finding(
    item: Any,
    *,
    label: str,
    default_reviewer_id: str = "",
    default_model: str = "",
    default_family: str | None = None,
    enforced_family: str | None = None,
) -> AIFinding:
    if isinstance(item, AIFinding):
        key_path = item.key_path
        deduction = item.deduction
        reason = item.reason
        reviewer_id = item.reviewer_id or default_reviewer_id
        explicit_model = item.model
        model = item.model or default_model
        raw_family = item.family if item.family else default_family
        tier = item.tier
    elif isinstance(item, Mapping):
        _check_json_value_safety(item, label=label)
        extra = set(item.keys()) - _ALLOWED_AI_FINDING_KEYS
        if extra:
            raise RiskScoreError(
                "invalid_ai_finding",
                f"{label} contains forbidden or unknown keys (AI is subtract-only): {sorted(extra)}",
            )
        if "deduction" not in item:
            raise RiskScoreError("invalid_ai_finding", f"{label} missing required 'deduction'")
        if "reason" not in item:
            raise RiskScoreError("invalid_ai_finding", f"{label} missing required 'reason'")
        key_path = item.get("key_path")
        deduction = item["deduction"]
        reason = item["reason"]
        reviewer_id = item.get("reviewer_id", default_reviewer_id)
        explicit_model = item.get("model", "")
        model = item.get("model", default_model)
        raw_family = item.get("family", default_family)
        tier = item.get("tier")
    else:
        raise RiskScoreError(
            "invalid_ai_finding",
            f"{label} must be AIFinding or mapping, got {type(item).__name__}",
        )

    if key_path is not None:
        if not isinstance(key_path, str) or _has_control_chars(key_path):
            raise RiskScoreError("invalid_ai_finding", f"{label}.key_path must be None or single-line str")

    if not _is_exact_int(deduction):
        raise RiskScoreError(
            "invalid_ai_deduction",
            f"{label}.deduction must be an exact non-negative int, got {deduction!r}",
        )
    if deduction < 0:
        raise RiskScoreError(
            "ai_raise_attempt",
            f"{label}.deduction={deduction} is negative; AI findings are subtract-only and can never raise score",
        )
    if deduction > MAX_SAFE_INT:
        raise RiskScoreError("invalid_ai_deduction", f"{label}.deduction exceeds safe integer range")

    if not isinstance(reason, str) or not reason.strip() or _has_control_chars(reason):
        raise RiskScoreError("invalid_ai_finding", f"{label}.reason must be a non-empty single-line str")
    if not isinstance(reviewer_id, str) or _has_control_chars(reviewer_id):
        raise RiskScoreError("invalid_ai_finding", f"{label}.reviewer_id must be a single-line str")
    if not isinstance(model, str) or _has_control_chars(model):
        raise RiskScoreError("invalid_ai_finding", f"{label}.model must be a single-line str")
    if not isinstance(explicit_model, str) or _has_control_chars(explicit_model):
        raise RiskScoreError("invalid_ai_finding", f"{label}.model must be a single-line str")
    if tier is not None:
        if not isinstance(tier, str) or tier not in TIER_RANK:
            raise RiskScoreError(
                "invalid_ai_finding",
                f"{label}.tier must be one of {TIERS}, got {tier!r}",
            )

    family = _resolve_family(raw_family, model, label=label)
    if enforced_family is not None:
        if explicit_model.strip() and normalize_model_family(explicit_model) != enforced_family:
            raise RiskScoreError(
                "ai_family_mismatch",
                (
                    f"{label}.model={explicit_model.strip()!r} resolves to "
                    f"{normalize_model_family(explicit_model)!r}, contradicting parent review family {enforced_family!r}"
                ),
            )
        if family != enforced_family:
            raise RiskScoreError(
                "ai_family_mismatch",
                f"{label}.family={family!r} contradicts parent review family {enforced_family!r}",
            )
        family = enforced_family
    return AIFinding(
        key_path=key_path,
        deduction=deduction,
        reason=reason.strip(),
        reviewer_id=reviewer_id.strip(),
        model=model.strip(),
        family=family,
        tier=tier,
    )


def _review_binding_mismatched(
    *,
    actual_host: Any,
    actual_baseline_sha256: Any,
    actual_proposed_sha256: Any,
    expected_host: Any,
    expected_baseline_sha256: Any,
    expected_proposed_sha256: Any,
    require_present: bool,
) -> bool:
    """Return True if any supplied expected/actual review binding disagrees or is malformed."""
    if expected_host is not None:
        if not isinstance(expected_host, str):
            return True
        if actual_host is not None:
            if not isinstance(actual_host, str) or actual_host != expected_host:
                return True
        elif require_present:
            return True
    if expected_baseline_sha256 is not None:
        if not isinstance(expected_baseline_sha256, str) or not _SHA256_RE.match(
            expected_baseline_sha256
        ):
            return True
        if actual_baseline_sha256 is not None:
            if (
                not isinstance(actual_baseline_sha256, str)
                or not _SHA256_RE.match(actual_baseline_sha256)
                or not hmac.compare_digest(actual_baseline_sha256, expected_baseline_sha256)
            ):
                return True
        elif require_present:
            return True
    if expected_proposed_sha256 is not None:
        if not isinstance(expected_proposed_sha256, str) or not _SHA256_RE.match(
            expected_proposed_sha256
        ):
            return True
        if actual_proposed_sha256 is not None:
            if (
                not isinstance(actual_proposed_sha256, str)
                or not _SHA256_RE.match(actual_proposed_sha256)
                or not hmac.compare_digest(actual_proposed_sha256, expected_proposed_sha256)
            ):
                return True
        elif require_present:
            return True
    return False


def ai_review_from_prechange_result(
    result: PrechangeReviewResult,
    *,
    reviewer_id: str | None = None,
    reviewer_model: str | None = None,
    per_citation_deduction: int = 10,
    expected_host: str | None = None,
    expected_baseline_sha256: str | None = None,
    expected_proposed_sha256: str | None = None,
) -> AIReviewReport:
    """Adapt a Stage 8 `PrechangeReviewResult` into a subtract-only `AIReviewReport`.

    When `expected_host` / `expected_baseline_sha256` / `expected_proposed_sha256` are
    supplied (always supplied by `score_goal_diff`), verifies the review's identity
    bindings against the current diff and fails closed with `status='error'`
    (`error_code='review_binding_mismatch'`) on any stale, malformed, or unbound
    success result. Preserves original binding fields on the returned `AIReviewReport`
    so downstream `score_goal_diff` calls re-verify them even when adapted beforehand.
    Preserves validated `flagged_hunks` citations even on `PAUSE_ROLLOUT` while applying
    the independent failed-check cap.
    """
    if not isinstance(result, PrechangeReviewResult):
        raise RiskScoreError("invalid_ai_review", "expected PrechangeReviewResult instance")
    if not isinstance(result.verdict, PrechangeVerdict):
        raise RiskScoreError(
            "invalid_ai_review",
            f"prechange_review.verdict must be a PrechangeVerdict enum, got {result.verdict!r}",
        )
    if not _is_exact_int(per_citation_deduction) or per_citation_deduction < 0:
        raise RiskScoreError(
            "invalid_ai_deduction",
            "per_citation_deduction must be a non-negative exact int",
        )

    eff_model = reviewer_model if reviewer_model is not None else result.reviewer_family
    eff_id = reviewer_id if reviewer_id is not None else f"prechange:{result.reviewer_family}"
    if not isinstance(eff_id, str) or not eff_id.strip() or _has_control_chars(eff_id):
        raise RiskScoreError("invalid_ai_review", "prechange_review.reviewer_id must be non-empty single-line str")
    if not isinstance(eff_model, str) or not eff_model.strip() or _has_control_chars(eff_model):
        raise RiskScoreError("invalid_ai_review", "prechange_review.model must be non-empty single-line str")
    resolved_family = _resolve_family(result.reviewer_family, eff_model, label="prechange_review")

    is_affirmative = not result.inconclusive and result.verdict in (
        PrechangeVerdict.PROCEED_TO_OWNER_CONSENT,
        PrechangeVerdict.FLAG_HUNKS,
    )
    incomplete_affirmative_binding = is_affirmative and (
        not isinstance(result.host, str)
        or not _HOST_RE.match(result.host)
        or not isinstance(result.baseline_sha256, str)
        or not _SHA256_RE.match(result.baseline_sha256)
        or not isinstance(result.proposed_sha256, str)
        or not _SHA256_RE.match(result.proposed_sha256)
    )
    binding_mismatch = incomplete_affirmative_binding or _review_binding_mismatched(
        actual_host=result.host,
        actual_baseline_sha256=result.baseline_sha256,
        actual_proposed_sha256=result.proposed_sha256,
        expected_host=expected_host,
        expected_baseline_sha256=expected_baseline_sha256,
        expected_proposed_sha256=expected_proposed_sha256,
        require_present=is_affirmative,
    )

    if binding_mismatch:
        return AIReviewReport(
            reviewer_id=eff_id.strip(),
            model=eff_model.strip(),
            family=resolved_family,
            status="error",
            findings=(),
            overall_tier=None,
            error_code="review_binding_mismatch",
        )

    def _adapt_citations(tier_label: str) -> tuple[AIFinding, ...]:
        adapted: list[AIFinding] = []
        for c_idx, c in enumerate(result.flagged_hunks):
            adapted.append(
                _normalize_ai_finding(
                    AIFinding(
                        key_path=c.key_path,
                        deduction=per_citation_deduction,
                        reason=c.reason,
                        reviewer_id=eff_id.strip(),
                        model=eff_model.strip(),
                        family=resolved_family,
                        tier=tier_label,
                    ),
                    label=f"prechange_review.flagged_hunks[{c_idx}]",
                    default_reviewer_id=eff_id.strip(),
                    default_model=eff_model.strip(),
                    default_family=resolved_family,
                    enforced_family=resolved_family,
                )
            )
        return tuple(adapted)

    if result.inconclusive or result.verdict is PrechangeVerdict.PAUSE_ROLLOUT:
        status = "pause-rollout" if result.error_code is None else "error"
        findings = _adapt_citations("danger") if result.flagged_hunks else ()
        return AIReviewReport(
            reviewer_id=eff_id.strip(),
            model=eff_model.strip(),
            family=resolved_family,
            status=status,
            findings=findings,
            overall_tier=None,
            error_code=result.error_code or "pause_rollout",
            host=result.host,
            baseline_sha256=result.baseline_sha256,
            proposed_sha256=result.proposed_sha256,
        )

    if result.verdict is PrechangeVerdict.FLAG_HUNKS:
        return AIReviewReport(
            reviewer_id=eff_id.strip(),
            model=eff_model.strip(),
            family=resolved_family,
            status="ok",
            findings=_adapt_citations("caution"),
            overall_tier="caution",
            host=result.host,
            baseline_sha256=result.baseline_sha256,
            proposed_sha256=result.proposed_sha256,
        )

    if result.verdict is PrechangeVerdict.PROCEED_TO_OWNER_CONSENT:
        return AIReviewReport(
            reviewer_id=eff_id.strip(),
            model=eff_model.strip(),
            family=resolved_family,
            status="ok",
            findings=(),
            overall_tier="plain",
            host=result.host,
            baseline_sha256=result.baseline_sha256,
            proposed_sha256=result.proposed_sha256,
        )

    raise RiskScoreError(
        "invalid_ai_review",
        f"unsupported prechange_review.verdict {result.verdict!r}",
    )


def _normalize_ai_reviews(
    ai_reviews: Sequence[AIReviewReport | PrechangeReviewResult | Mapping[str, Any]] | None,
    *,
    expected_host: str | None = None,
    expected_baseline_sha256: str | None = None,
    expected_proposed_sha256: str | None = None,
) -> list[AIReviewReport]:
    if ai_reviews is None:
        return []
    if isinstance(ai_reviews, (str, bytes, Mapping)) or not isinstance(ai_reviews, Sequence):
        raise RiskScoreError(
            "invalid_ai_review",
            "ai_reviews must be a sequence of AIReviewReport, PrechangeReviewResult, or mappings",
        )
    out: list[AIReviewReport] = []
    for idx, item in enumerate(ai_reviews):
        label = f"ai_reviews[{idx}]"
        if isinstance(item, PrechangeReviewResult):
            out.append(
                ai_review_from_prechange_result(
                    item,
                    expected_host=expected_host,
                    expected_baseline_sha256=expected_baseline_sha256,
                    expected_proposed_sha256=expected_proposed_sha256,
                )
            )
            continue
        if isinstance(item, AIReviewReport):
            reviewer_id = item.reviewer_id
            model = item.model
            raw_family = item.family
            status = item.status
            raw_findings: Any = item.findings
            overall_tier = item.overall_tier
            error_code = item.error_code
            rev_host = item.host
            rev_base = item.baseline_sha256
            rev_prop = item.proposed_sha256
        elif isinstance(item, Mapping):
            _check_json_value_safety(item, label=label)
            extra = set(item.keys()) - _ALLOWED_AI_REVIEW_KEYS
            if extra:
                raise RiskScoreError(
                    "invalid_ai_review",
                    f"{label} contains forbidden or unknown keys: {sorted(extra)}",
                )
            if "reviewer_id" not in item or "model" not in item or "status" not in item:
                raise RiskScoreError(
                    "invalid_ai_review",
                    f"{label} requires 'reviewer_id', 'model', and 'status'",
                )
            reviewer_id = item["reviewer_id"]
            model = item["model"]
            raw_family = item.get("family")
            status = item["status"]
            raw_findings = item.get("findings", ())
            overall_tier = item.get("overall_tier")
            error_code = item.get("error_code")
            rev_host = item.get("host")
            rev_base = item.get("baseline_sha256")
            rev_prop = item.get("proposed_sha256")
        else:
            raise RiskScoreError(
                "invalid_ai_review",
                f"{label} has unsupported type {type(item).__name__}",
            )

        if not isinstance(reviewer_id, str) or not reviewer_id.strip() or _has_control_chars(reviewer_id):
            raise RiskScoreError("invalid_ai_review", f"{label}.reviewer_id must be non-empty single-line str")
        if not isinstance(model, str) or not model.strip() or _has_control_chars(model):
            raise RiskScoreError("invalid_ai_review", f"{label}.model must be non-empty single-line str")
        if not isinstance(status, str) or status not in AI_REVIEW_STATUSES:
            raise RiskScoreError(
                "invalid_ai_review",
                f"{label}.status must be in {sorted(AI_REVIEW_STATUSES)}, got {status!r}",
            )
        if overall_tier is not None and (not isinstance(overall_tier, str) or overall_tier not in TIER_RANK):
            raise RiskScoreError(
                "invalid_ai_review",
                f"{label}.overall_tier must be one of {TIERS}, got {overall_tier!r}",
            )
        if error_code is not None and (
            not isinstance(error_code, str) or not error_code.strip() or _has_control_chars(error_code)
        ):
            raise RiskScoreError("invalid_ai_review", f"{label}.error_code must be non-empty single-line str")
        if status == "ok" and error_code is not None:
            raise RiskScoreError(
                "invalid_ai_review",
                f"{label} cannot combine status='ok' with error_code={error_code!r}",
            )
        if isinstance(raw_findings, (str, bytes, Mapping)) or not isinstance(raw_findings, Sequence):
            raise RiskScoreError("invalid_ai_review", f"{label}.findings must be a sequence")

        family = _resolve_family(raw_family, model, label=label)
        if _review_binding_mismatched(
            actual_host=rev_host,
            actual_baseline_sha256=rev_base,
            actual_proposed_sha256=rev_prop,
            expected_host=expected_host,
            expected_baseline_sha256=expected_baseline_sha256,
            expected_proposed_sha256=expected_proposed_sha256,
            require_present=False,
        ):
            out.append(
                AIReviewReport(
                    reviewer_id=reviewer_id.strip(),
                    model=model.strip(),
                    family=family,
                    status="error",
                    findings=(),
                    overall_tier=None,
                    error_code="review_binding_mismatch",
                )
            )
            continue

        norm_findings = tuple(
            _normalize_ai_finding(
                f,
                label=f"{label}.findings[{f_idx}]",
                default_reviewer_id=reviewer_id.strip(),
                default_model=model.strip(),
                default_family=family,
                enforced_family=family,
            )
            for f_idx, f in enumerate(raw_findings)
        )
        out.append(
            AIReviewReport(
                reviewer_id=reviewer_id.strip(),
                model=model.strip(),
                family=family,
                status=status,
                findings=norm_findings,
                overall_tier=overall_tier,
                error_code=error_code.strip() if isinstance(error_code, str) else None,
                host=rev_host,
                baseline_sha256=rev_base,
                proposed_sha256=rev_prop,
            )
        )
    return out


# ---------------------------------------------------------------------------
# Deterministic rule evaluation over canonical goal-diff hunks
# ---------------------------------------------------------------------------


def _make_deduction(
    rule_id: str,
    *,
    key_path: str,
    detail: str,
    severity_override: str | None = None,
    tier_override: str | None = None,
) -> Deduction:
    rule = RULE_BY_ID[rule_id]
    sev = severity_override if severity_override is not None else rule.severity
    tier = tier_override if tier_override is not None else rule.tier
    if_wrong = SEVERITY_IF_WRONG[sev] if severity_override is not None else rule.if_wrong
    return Deduction(
        rule_id=rule.rule_id,
        key_path=key_path,
        severity=sev,
        tier=tier,
        points=SEVERITY_PENALTIES[sev],
        if_wrong=if_wrong,
        explanation=rule.template.format(key_path=key_path, detail=detail),
    )


def _is_trust_policy_loosened(
    old_entry: Mapping[str, Any] | None,
    new_entry: Mapping[str, Any] | None,
) -> tuple[bool, str]:
    if new_entry is None:
        return True, "trust-policy entry removed"
    if old_entry is None:
        return False, f"trust-policy added (tier={new_entry.get('tier')})"
    reasons: list[str] = []
    old_tier = old_entry.get("tier")
    new_tier = new_entry.get("tier")
    if (
        old_tier in TRUST_TIER_STRICTNESS
        and new_tier in TRUST_TIER_STRICTNESS
        and TRUST_TIER_STRICTNESS[new_tier] < TRUST_TIER_STRICTNESS[old_tier]
    ):
        reasons.append(f"tier {old_tier} -> {new_tier}")
    old_yes = old_entry.get("local_yes_required")
    new_yes = new_entry.get("local_yes_required")
    if old_yes is True and new_yes is False:
        reasons.append("local_yes_required true -> false")
    if reasons:
        return True, "; ".join(reasons)
    return False, f"tier={old_tier}->{new_tier}, local_yes_required={old_yes}->{new_yes}"


def _goal_domain_symlink_tree_status(
    goal: Mapping[str, Any] | None,
    domain: str,
    tree_id: str,
) -> tuple[bool, bool]:
    """Inspect `goal` symlinks referencing `tree_id` in `domain`.

    Returns `(backs_privileged_symlink, context_valid)`.
    """
    if not isinstance(goal, Mapping):
        return False, False
    domains = goal.get("domains")
    if not isinstance(domains, Mapping):
        return False, False
    dom_obj = domains.get(domain)
    if dom_obj is None:
        return False, True
    if not isinstance(dom_obj, Mapping):
        return False, False
    entries = dom_obj.get("entries")
    if entries is None:
        return False, True
    if not isinstance(entries, Mapping):
        return False, False
    symlinks = entries.get("symlink")
    if symlinks is None:
        return False, True
    if not isinstance(symlinks, Mapping):
        return False, False
    for sym_path, sym_entry in symlinks.items():
        if not isinstance(sym_entry, Mapping):
            return False, False
        if sym_entry.get("state") != "present":
            continue
        target = sym_entry.get("target")
        if not isinstance(target, Mapping):
            return False, False
        if target.get("tree") == tree_id:
            if sym_entry.get("conflict_policy") == "overwrite" or is_privileged_path(
                str(sym_path), owner=sym_entry.get("owner")
            ):
                return True, True
    return False, True


def _artifact_tree_privilege_reason(
    domain: str,
    tree_id: str,
    diff: Mapping[str, Any],
    baseline_goal: Mapping[str, Any] | None,
    proposed_goal: Mapping[str, Any] | None,
    *,
    baseline_verified: bool,
    proposed_verified: bool,
) -> str | None:
    """Return a non-empty privilege reason under G-1, failing closed if goal context is unavailable."""
    # First inspect sibling symlink hunks within the diff itself.
    dom_hunks = (diff.get("hunks") or {}).get(domain)
    if isinstance(dom_hunks, Mapping):
        sym_hunks = dom_hunks.get("symlink")
        if isinstance(sym_hunks, Mapping):
            for sym_path, sym_hunk in sym_hunks.items():
                if not isinstance(sym_hunk, Mapping):
                    continue
                for side in ("old", "new"):
                    side_obj = sym_hunk.get(side)
                    if not isinstance(side_obj, Mapping) or side_obj.get("state") != "present":
                        continue
                    target = side_obj.get("target")
                    if isinstance(target, Mapping) and target.get("tree") == tree_id:
                        if side_obj.get("conflict_policy") == "overwrite" or is_privileged_path(
                            str(sym_path), owner=side_obj.get("owner")
                        ):
                            return f"artifact-tree {tree_id} backs privileged symlink (G-1)"

    # Inspect any supplied goals for explicit privileged symlink references.
    base_priv, base_ok = _goal_domain_symlink_tree_status(baseline_goal, domain, tree_id)
    prop_priv, prop_ok = _goal_domain_symlink_tree_status(proposed_goal, domain, tree_id)
    if base_priv or prop_priv:
        return f"artifact-tree {tree_id} backs privileged symlink (G-1)"

    # Unchanged symlinks do not appear in canonical diffs; without verified baseline and
    # proposed goal context we cannot rule out G-1 privilege propagation, so fail closed.
    if not (baseline_verified and proposed_verified):
        return (
            f"artifact-tree {tree_id} fails closed to privileged "
            "(G-1: verified baseline_goal and proposed_goal context required)"
        )
    if not (base_ok and prop_ok):
        return (
            f"artifact-tree {tree_id} fails closed to privileged "
            "(G-1: malformed goal symlink context)"
        )
    return None


def _file_or_symlink_privilege_reason(
    kind: str,
    entry_id: str,
    old_entry: Mapping[str, Any] | None,
    new_entry: Mapping[str, Any] | None,
) -> str | None:
    """Return a non-empty privilege reason iff a v11 `file` or `symlink` hunk is privileged (E9/D6/H5/M7)."""
    if (old_entry or {}).get("conflict_policy") == "overwrite" or (new_entry or {}).get(
        "conflict_policy"
    ) == "overwrite":
        return "conflict_policy=overwrite (M7)"

    if kind == "file":
        for side_name, side in (("old", old_entry), ("new", new_entry)):
            if not isinstance(side, Mapping) or side.get("state") == "absent":
                continue
            mode = side.get("mode")
            if isinstance(mode, str):
                if not _FILE_MODE_RE.match(mode):
                    return f"{side_name} mode {mode!r} violates ^0[0-7]{{3}}$"
                if int(mode, 8) & 0o002:
                    return f"{side_name} mode {mode!r} is world-writable"

    old_owner = (old_entry or {}).get("owner") if (old_entry or {}).get("state") != "absent" else None
    new_owner = (new_entry or {}).get("owner") if (new_entry or {}).get("state") != "absent" else None
    if old_owner is None and new_owner is None:
        return "ownerless entry fails closed to privileged (H5)"
    if is_darwin_unresolved_alias(entry_id):
        return "unresolved Darwin alias path"
    if old_owner is not None and is_privileged_path(entry_id, owner=old_owner):
        return f"E9/D6 privileged surface for owner={old_owner!r}"
    if new_owner is not None and is_privileged_path(entry_id, owner=new_owner):
        return f"E9/D6 privileged surface for owner={new_owner!r}"
    return None


def _evaluate_trust_hunk(
    kind: str,
    entry_id: str,
    key_path: str,
    old_entry: Mapping[str, Any] | None,
    new_entry: Mapping[str, Any] | None,
    uncovered_kinds: set[str],
) -> list[Deduction]:
    if kind not in TRUST_DOMAIN_KINDS:
        uncovered_kinds.add(kind)
        return [
            _make_deduction("R-trust-1", key_path=key_path, detail=f"unknown device-trust kind {kind!r}"),
            _make_deduction("R-uncovered-kind", key_path=key_path, detail=repr(kind)),
        ]

    if kind == "trust-policy":
        loosened, detail = _is_trust_policy_loosened(old_entry, new_entry)
        if loosened:
            return [_make_deduction("R-trust-2", key_path=key_path, detail=detail)]
        return [_make_deduction("R-trust-1", key_path=key_path, detail=detail)]

    if kind == "advisor-key":
        if old_entry is None:
            detail = f"key {entry_id} added"
        elif new_entry is None:
            detail = f"key {entry_id} removed"
        elif new_entry.get("state") == "absent":
            detail = f"key {entry_id} revoked (tombstone)"
        else:
            detail = f"key {entry_id} modified"
        return [_make_deduction("R-trust-3", key_path=key_path, detail=detail)]

    if kind in ("agent", "policy-tree"):
        old_sha = (old_entry or {}).get("sha256")
        new_sha = (new_entry or {}).get("sha256")
        if old_sha != new_sha:
            return [
                _make_deduction(
                    "R-trust-4",
                    key_path=key_path,
                    detail=f"{kind} sha256 changed",
                )
            ]
        return [_make_deduction("R-trust-1", key_path=key_path, detail=f"{kind} metadata changed")]

    # supervisor
    old_name = (old_entry or {}).get("name")
    new_name = (new_entry or {}).get("name")
    return [
        _make_deduction(
            "R-trust-1",
            key_path=key_path,
            detail=f"host supervisor {old_name!r} -> {new_name!r}",
        )
    ]


def _evaluate_service_hunk(
    entry_id: str,
    key_path: str,
    old_entry: Mapping[str, Any] | None,
    new_entry: Mapping[str, Any] | None,
) -> list[Deduction]:
    old_state = (old_entry or {}).get("state")
    new_state = (new_entry or {}).get("state")

    # Tombstone dropped -> R-del-3
    if old_state == "absent" and new_entry is None:
        return [_make_deduction("R-del-3", key_path=key_path, detail=f"service {entry_id} tombstone dropped")]

    # Lockout-critical service (sshd, firewall, network, tendcf-execd) -> R-lockout-svc
    if _is_lockout_service(entry_id):
        if new_entry is None:
            detail = f"lockout-critical service {entry_id} bare-deleted"
        elif new_state == "absent":
            detail = f"lockout-critical service {entry_id} tombstoned"
        elif old_entry is None:
            detail = f"lockout-critical service {entry_id} added"
        else:
            detail = f"lockout-critical service {entry_id} modified"
        return [_make_deduction("R-lockout-svc", key_path=key_path, detail=detail)]

    # Bare deletion of present service -> R-del-1
    if old_entry is not None and new_entry is None:
        return [
            _make_deduction(
                "R-del-1",
                key_path=key_path,
                detail=f"service {entry_id} removed from goal file",
            )
        ]

    # Tombstone (present -> absent or new absent) -> R-del-2 (reversible for service)
    if new_state == "absent":
        return [
            _make_deduction(
                "R-del-2",
                key_path=key_path,
                detail=f"service {entry_id} set to absent",
                severity_override="reversible",
                tier_override="caution",
            )
        ]

    assert new_entry is not None
    findings: list[Deduction] = []

    # Check R-svc-1: command or env added/changed
    old_is_present = old_entry is not None and old_state == "present"
    if not old_is_present:
        findings.append(
            _make_deduction(
                "R-svc-1",
                key_path=key_path,
                detail=f"new service {entry_id} introduces command",
            )
        )
    else:
        assert old_entry is not None
        cmd_changed = not _jcs_equal(old_entry.get("command"), new_entry.get("command"))
        env_changed = not _jcs_equal(old_entry.get("env"), new_entry.get("env"))
        if cmd_changed or env_changed:
            changed_parts = [p for p, c in (("command", cmd_changed), ("env", env_changed)) if c]
            findings.append(
                _make_deduction(
                    "R-svc-1",
                    key_path=key_path,
                    detail=f"{', '.join(changed_parts)} changed",
                )
            )

    # Check R-svc-2: run_as becomes root, unset on root supervisor, or launchd escalates to system
    old_run_as = old_entry.get("run_as") if old_is_present and old_entry is not None else None
    new_run_as = new_entry.get("run_as")
    old_launchd_dom = (
        (old_entry.get("unit") or {}).get("launchd", {}).get("domain")
        if old_is_present and old_entry is not None and isinstance(old_entry.get("unit"), Mapping)
        else None
    )
    new_launchd_dom = (
        (new_entry.get("unit") or {}).get("launchd", {}).get("domain")
        if isinstance(new_entry.get("unit"), Mapping)
        else None
    )
    if new_run_as == "root" and old_run_as != "root":
        findings.append(
            _make_deduction("R-svc-2", key_path=key_path, detail="run_as set to root")
        )
    elif (new_run_as is None or new_run_as == "") and _is_root_supervisor_service(new_entry):
        findings.append(
            _make_deduction("R-svc-2", key_path=key_path, detail="run_as unset on root supervisor")
        )
    elif old_is_present and old_launchd_dom in ("user", "user-gui", "user-background") and new_launchd_dom == "system":
        findings.append(
            _make_deduction(
                "R-svc-2",
                key_path=key_path,
                detail=f"launchd domain escalated {old_launchd_dom} -> system",
            )
        )

    # Check R-svc-3: supervisor unit flavour changed
    if old_is_present and old_entry is not None:
        old_flav = _unit_flavour(old_entry)
        new_flav = _unit_flavour(new_entry)
        if old_flav != new_flav:
            findings.append(
                _make_deduction(
                    "R-svc-3",
                    key_path=key_path,
                    detail=f"unit flavour {old_flav} -> {new_flav}",
                )
            )

    if findings:
        return findings

    # No command/env/root/flavour change -> classify remaining modified service fields.
    assert old_entry is not None
    run_as_changed = old_entry.get("run_as") != new_entry.get("run_as")
    workdir_changed = old_entry.get("working_dir") != new_entry.get("working_dir")
    if run_as_changed or workdir_changed:
        parts = [p for p, c in (("run_as", run_as_changed), ("working_dir", workdir_changed)) if c]
        return [
            _make_deduction(
                "R-svc-4",
                key_path=key_path,
                detail=f"{', '.join(parts)} changed",
            )
        ]

    return [
        _make_deduction(
            "R-svc-5",
            key_path=key_path,
            detail="unit settings or bundle metadata changed",
        )
    ]


def _evaluate_interlock_hunk(
    entry_id: str,
    key_path: str,
    old_entry: Mapping[str, Any] | None,
    new_entry: Mapping[str, Any] | None,
) -> list[Deduction]:
    if old_entry is not None and new_entry is None:
        if old_entry.get("state") == "absent":
            return [_make_deduction("R-del-3", key_path=key_path, detail=f"interlock {entry_id} tombstone dropped")]
        return [
            _make_deduction(
                "R-ilk-1",
                key_path=key_path,
                detail=f"interlock {entry_id} removed",
            )
        ]

    assert new_entry is not None
    if old_entry is None:
        return [
            _make_deduction(
                "R-ilk-2",
                key_path=key_path,
                detail=f"interlock {entry_id} added with pre_action.command",
            )
        ]

    findings: list[Deduction] = []
    if old_entry.get("blocks") != new_entry.get("blocks") and new_entry.get("blocks") != "enclosing-bundle":
        findings.append(
            _make_deduction(
                "R-ilk-1",
                key_path=key_path,
                detail=f"blocks narrowed {old_entry.get('blocks')!r} -> {new_entry.get('blocks')!r}",
            )
        )
    elif old_entry.get("report") is True and new_entry.get("report") is False:
        findings.append(
            _make_deduction(
                "R-ilk-1",
                key_path=key_path,
                detail="report disabled (true -> false)",
            )
        )

    old_pa = old_entry.get("pre_action") or {}
    new_pa = new_entry.get("pre_action") or {}
    if not _jcs_equal(old_pa.get("command"), new_pa.get("command")):
        findings.append(
            _make_deduction(
                "R-ilk-2",
                key_path=key_path,
                detail="pre_action.command changed",
            )
        )

    if findings:
        return findings

    if (
        not _jcs_equal(old_pa.get("expect_exit"), new_pa.get("expect_exit"))
        or old_entry.get("bundle") != new_entry.get("bundle")
        or old_entry.get("defines_class") != new_entry.get("defines_class")
    ):
        return [
            _make_deduction(
                "R-ilk-3",
                key_path=key_path,
                detail="expect_exit, bundle, or defines_class changed",
            )
        ]

    return [
        _make_deduction(
            "R-ilk-4",
            key_path=key_path,
            detail="pre_action.timeout_seconds changed",
        )
    ]


def _evaluate_file_hunk(
    entry_id: str,
    key_path: str,
    old_entry: Mapping[str, Any] | None,
    new_entry: Mapping[str, Any] | None,
) -> list[Deduction]:
    old_state = (old_entry or {}).get("state")
    new_state = (new_entry or {}).get("state")

    if old_state == "absent" and new_entry is None:
        return [_make_deduction("R-del-3", key_path=key_path, detail=f"file {entry_id} tombstone dropped")]

    if _is_lockout_path(entry_id):
        return [
            _make_deduction(
                "R-lockout-path",
                key_path=key_path,
                detail=f"lockout-critical path {entry_id}",
            )
        ]

    priv_reason = _file_or_symlink_privilege_reason("file", entry_id, old_entry, new_entry)
    if priv_reason is not None:
        return [_make_deduction("R-v11-file-priv", key_path=key_path, detail=priv_reason)]

    # Non-privileged ordinary user-scope file transitions
    if old_entry is not None and new_entry is None:
        return [
            _make_deduction(
                "R-del-1",
                key_path=key_path,
                detail=f"file {entry_id} bare-deleted",
            )
        ]

    if new_state == "absent":
        return [
            _make_deduction(
                "R-del-2",
                key_path=key_path,
                detail=f"file {entry_id} tombstoned (data removed from disk)",
                severity_override="data-loss",
                tier_override="caution",
            )
        ]

    assert new_entry is not None
    if old_entry is None or old_state == "absent":
        return [_make_deduction("R-v11-file-1", key_path=key_path, detail="ordinary user file added")]

    content_changed = not _jcs_equal(old_entry.get("content"), new_entry.get("content"))
    owner_changed = old_entry.get("owner") != new_entry.get("owner")
    if content_changed or owner_changed:
        return [
            _make_deduction(
                "R-v11-file-1",
                key_path=key_path,
                detail="content or owner changed",
            )
        ]
    return [
        _make_deduction(
            "R-v11-file-2",
            key_path=key_path,
            detail="mode, group, bundle, or non-overwrite conflict_policy changed",
        )
    ]


def _evaluate_symlink_hunk(
    entry_id: str,
    key_path: str,
    old_entry: Mapping[str, Any] | None,
    new_entry: Mapping[str, Any] | None,
    non_comprehensive_triggers: set[str],
) -> list[Deduction]:
    old_state = (old_entry or {}).get("state")
    new_state = (new_entry or {}).get("state")

    # Developer link mode (`dev_path`) is only legal in `not-yet-migrated` domains.
    if isinstance(new_entry, Mapping) and new_state == "present":
        target = new_entry.get("target")
        if isinstance(target, Mapping) and "dev_path" in target:
            non_comprehensive_triggers.add(key_path)

    if old_state == "absent" and new_entry is None:
        return [_make_deduction("R-del-3", key_path=key_path, detail=f"symlink {entry_id} tombstone dropped")]

    if _is_lockout_path(entry_id):
        return [
            _make_deduction(
                "R-lockout-path",
                key_path=key_path,
                detail=f"lockout-critical symlink path {entry_id}",
            )
        ]

    priv_reason = _file_or_symlink_privilege_reason("symlink", entry_id, old_entry, new_entry)
    if priv_reason is not None:
        return [_make_deduction("R-v11-sym-priv", key_path=key_path, detail=priv_reason)]

    # Non-privileged ordinary user-scope symlink transitions
    if old_entry is not None and new_entry is None:
        old_target = old_entry.get("target")
        if isinstance(old_target, Mapping) and "tree" in old_target:
            return [
                _make_deduction(
                    "R-v11-sym-sweep",
                    key_path=key_path,
                    detail=f"tree={old_target.get('tree')!r}",
                )
            ]
        return [
            _make_deduction(
                "R-del-1",
                key_path=key_path,
                detail=f"dev_path symlink {entry_id} bare-deleted",
            )
        ]

    if new_state == "absent":
        return [
            _make_deduction(
                "R-del-2",
                key_path=key_path,
                detail=f"symlink {entry_id} set to absent",
                severity_override="reversible",
                tier_override="caution",
            )
        ]

    assert new_entry is not None
    new_target = new_entry.get("target")
    if isinstance(new_target, Mapping) and "dev_path" in new_target:
        return [
            _make_deduction(
                "R-v11-sym-dev",
                key_path=key_path,
                detail=f"dev_path={new_target.get('dev_path')!r}",
            )
        ]

    if old_entry is None or old_state == "absent":
        return [_make_deduction("R-v11-sym-1", key_path=key_path, detail="generation-bound symlink added")]

    target_changed = not _jcs_equal(old_entry.get("target"), new_entry.get("target"))
    owner_changed = old_entry.get("owner") != new_entry.get("owner")
    if target_changed or owner_changed:
        return [
            _make_deduction(
                "R-v11-sym-1",
                key_path=key_path,
                detail="target or owner changed",
            )
        ]
    return [
        _make_deduction(
            "R-v11-sym-2",
            key_path=key_path,
            detail="group, bundle, or non-overwrite conflict_policy changed",
        )
    ]


def _evaluate_state_hunk(
    domain: str,
    kind: str,
    entry_id: str,
    key_path: str,
    old_entry: Mapping[str, Any] | None,
    new_entry: Mapping[str, Any] | None,
    *,
    diff: Mapping[str, Any],
    baseline_goal: Mapping[str, Any] | None,
    proposed_goal: Mapping[str, Any] | None,
    baseline_verified: bool,
    proposed_verified: bool,
    uncovered_kinds: set[str],
    non_comprehensive_triggers: set[str],
) -> list[Deduction]:
    if kind not in STATE_DOMAIN_KINDS:
        uncovered_kinds.add(kind)
        return [_make_deduction("R-uncovered-kind", key_path=key_path, detail=repr(kind))]

    if kind == "service":
        return _evaluate_service_hunk(entry_id, key_path, old_entry, new_entry)
    if kind == "interlock":
        return _evaluate_interlock_hunk(entry_id, key_path, old_entry, new_entry)
    if kind in ("unit-writer", "unit-package"):
        op = "added" if old_entry is None else ("removed" if new_entry is None else "modified")
        return [_make_deduction("R-uw-1", key_path=key_path, detail=f"{kind} {entry_id} {op}")]
    if kind == "link-writer":
        op = "added" if old_entry is None else ("removed" if new_entry is None else "modified")
        surf = (
            "intersects E9/privileged surface"
            if is_privileged_link_writer_key(entry_id)
            else "fail-closed privileged (H5)"
        )
        return [
            _make_deduction(
                "R-v11-lw-1",
                key_path=key_path,
                detail=f"link-writer {entry_id} {op} ({surf})",
            )
        ]
    if kind == "file":
        return _evaluate_file_hunk(entry_id, key_path, old_entry, new_entry)
    if kind == "symlink":
        return _evaluate_symlink_hunk(entry_id, key_path, old_entry, new_entry, non_comprehensive_triggers)

    # artifact-tree
    if old_entry is not None and new_entry is None and old_entry.get("state") == "absent":
        return [_make_deduction("R-del-3", key_path=key_path, detail=f"artifact-tree {entry_id} tombstone dropped")]

    priv_reason = _artifact_tree_privilege_reason(
        domain,
        entry_id,
        diff,
        baseline_goal,
        proposed_goal,
        baseline_verified=baseline_verified,
        proposed_verified=proposed_verified,
    )
    if priv_reason is not None:
        return [
            _make_deduction(
                "R-v11-tree-priv",
                key_path=key_path,
                detail=priv_reason,
            )
        ]

    if old_entry is not None and new_entry is None:
        return [_make_deduction("R-del-1", key_path=key_path, detail=f"artifact-tree {entry_id} bare-deleted")]

    op = "added" if old_entry is None else "updated"
    return [_make_deduction("R-v11-tree-1", key_path=key_path, detail=f"artifact-tree {entry_id} {op}")]


def _is_coverage_retreat(old_cov: str, new_cov: str) -> bool:
    if old_cov == "comprehensive" and new_cov != "comprehensive":
        return True
    if new_cov == "deliberately-unmanaged":
        return True
    if old_cov == "not-yet-migrated" and new_cov == "undeclared":
        return True
    return False


# ---------------------------------------------------------------------------
# Main scoring engine
# ---------------------------------------------------------------------------


def score_goal_diff(
    diff: Mapping[str, Any],
    *,
    ai_reviews: Sequence[AIReviewReport | PrechangeReviewResult | Mapping[str, Any]] | None = None,
    ai_findings: Sequence[AIFinding | Mapping[str, Any]] | None = None,
    checks: Sequence[CheckStatus | Mapping[str, Any]] | None = None,
    integrity_flags: Sequence[IntegrityFlag | Mapping[str, Any] | str] | None = None,
    domain_coverage: Mapping[str, str] | None = None,
    baseline_goal: Mapping[str, Any] | None = None,
    proposed_goal: Mapping[str, Any] | None = None,
    auto_refuse_floor: int | None = None,
) -> ScoreResult:
    """Compute the deterministic B8/Q7 0-100 risk score over a canonical `goal-diff`.

    Fail-closed on malformed diffs, invalid AI inputs (including any attempt to raise
    the score, spoof model family, or pass bool/NaN/Inf), missing prerequisite check
    or AI review evidence (capped at 60), unknown coverage for touched state domains
    (capped at 80), missing verified goal context for `artifact-tree` hunks (G-1
    privilege cap 40), or out-of-range `auto_refuse_floor`.
    """
    validated_diff = _validate_goal_diff_envelope(diff)
    validated_floor = _validate_auto_refuse_floor(auto_refuse_floor)
    norm_checks = _normalize_checks(checks)
    norm_integrity = _normalize_integrity_flags(integrity_flags)
    norm_dom_cov = _normalize_domain_coverage(domain_coverage)
    norm_reviews = _normalize_ai_reviews(
        ai_reviews,
        expected_host=validated_diff["host"],
        expected_baseline_sha256=validated_diff["baseline_sha256"],
        expected_proposed_sha256=validated_diff["proposed_sha256"],
    )

    if ai_findings is not None:
        if isinstance(ai_findings, (str, bytes, Mapping)) or not isinstance(ai_findings, Sequence):
            raise RiskScoreError(
                "invalid_ai_finding",
                "ai_findings must be a sequence of AIFinding or mappings",
            )
        extra_ai_findings = [
            _normalize_ai_finding(item, label=f"ai_findings[{idx}]")
            for idx, item in enumerate(ai_findings)
        ]
    else:
        extra_ai_findings = []

    # Optional goal hash integrity verification when baseline/proposed goals are supplied.
    baseline_verified = False
    proposed_verified = False
    for goal_label, goal_obj, expected_key in (
        ("baseline_goal", baseline_goal, "baseline_sha256"),
        ("proposed_goal", proposed_goal, "proposed_sha256"),
    ):
        if goal_obj is not None:
            if not isinstance(goal_obj, Mapping):
                raise RiskScoreError("invalid_goal", f"{goal_label} must be a mapping")
            _check_json_value_safety(goal_obj, label=goal_label)
            actual_sha = _canonical_sha256(goal_obj)
            if hmac.compare_digest(actual_sha, validated_diff[expected_key]):
                if goal_label == "baseline_goal":
                    baseline_verified = True
                else:
                    proposed_verified = True
            else:
                norm_integrity.append(
                    IntegrityFlag(
                        code=f"{goal_label}_hash_mismatch",
                        detail=f"{goal_label} canonical sha256 does not match diff {expected_key}",
                    )
                )

    # Assemble effective domain coverage from coverage_changes, hash-verified proposed_goal,
    # and explicit domain_coverage; fail closed on contradictory declarations.
    effective_dom_cov: dict[str, str] = {}
    cc_for_cov = validated_diff.get("coverage_changes")
    if isinstance(cc_for_cov, Mapping):
        for dom_name, trans in cc_for_cov.items():
            effective_dom_cov[dom_name] = trans["new"]
    if proposed_verified and isinstance(proposed_goal, Mapping):
        pg_domains = proposed_goal.get("domains")
        if isinstance(pg_domains, Mapping):
            for dom_name, dom_obj in pg_domains.items():
                if isinstance(dom_name, str) and isinstance(dom_obj, Mapping):
                    cov_val = dom_obj.get("coverage")
                    if isinstance(cov_val, str) and cov_val in GOAL_COVERAGE_VALUES:
                        if dom_name in effective_dom_cov and effective_dom_cov[dom_name] != cov_val:
                            raise RiskScoreError(
                                "domain_coverage_mismatch",
                                (
                                    f"domain {dom_name!r} coverage in proposed_goal ({cov_val!r}) "
                                    f"contradicts coverage_changes ({effective_dom_cov[dom_name]!r})"
                                ),
                            )
                        effective_dom_cov[dom_name] = cov_val
    for dom_name, cov_val in norm_dom_cov.items():
        if dom_name in effective_dom_cov and effective_dom_cov[dom_name] != cov_val:
            raise RiskScoreError(
                "domain_coverage_mismatch",
                (
                    f"explicit domain_coverage[{dom_name!r}]={cov_val!r} "
                    f"contradicts goal/diff coverage ({effective_dom_cov[dom_name]!r})"
                ),
            )
        effective_dom_cov[dom_name] = cov_val

    valid_key_paths = collect_diff_key_paths(validated_diff)
    deductions: list[Deduction] = []
    uncovered_kinds: set[str] = set()
    non_comprehensive_triggers: set[str] = set()
    hunk_tiers: dict[str, str] = {}

    def _record_hunk_tier(kp: str, tier: str) -> None:
        prev = hunk_tiers.get(kp)
        if prev is None or TIER_RANK[tier] > TIER_RANK[prev]:
            hunk_tiers[kp] = tier

    # 1. Version bump
    if "version_bump" in validated_diff:
        vb = validated_diff["version_bump"]
        d = _make_deduction(
            "R-trust-1",
            key_path="version_bump",
            detail=f"schema_version {vb['old']} -> {vb['new']}",
        )
        deductions.append(d)
        _record_hunk_tier("version_bump", d.tier)

    # 2. Coverage changes
    if "coverage_changes" in validated_diff:
        cc = validated_diff["coverage_changes"]
        for dom in sorted(cc.keys()):
            old_c = cc[dom]["old"]
            new_c = cc[dom]["new"]
            kp = f"coverage_changes/{dom}"
            if new_c != "comprehensive":
                non_comprehensive_triggers.add(dom)
            if _is_coverage_retreat(old_c, new_c):
                d = _make_deduction("R-cov-1", key_path=kp, detail=f"{dom}: {old_c} -> {new_c}")
                deductions.append(d)
                _record_hunk_tier(kp, d.tier)
            elif new_c == "comprehensive":
                # Tightening coverage into `comprehensive` carries zero mechanical penalty (plain, 95).
                _record_hunk_tier(kp, "plain")
            else:
                d = _make_deduction("R-cov-2", key_path=kp, detail=f"{dom}: {old_c} -> {new_c}")
                deductions.append(d)
                _record_hunk_tier(kp, d.tier)

    # 3. Hunks (sorted deterministically by domain, kind, entry_id)
    if "hunks" in validated_diff:
        hunks = validated_diff["hunks"]
        for dom in sorted(hunks.keys()):
            if dom != TRUST_DOMAIN:
                dom_cov = effective_dom_cov.get(dom)
                if dom_cov is None:
                    non_comprehensive_triggers.add(f"{dom}:unknown")
                elif dom_cov != "comprehensive":
                    non_comprehensive_triggers.add(dom)
            kinds = hunks[dom]
            for kind in sorted(kinds.keys()):
                entries = kinds[kind]
                for entry_id in sorted(entries.keys()):
                    hunk = entries[entry_id]
                    kp = f"hunks/{dom}/{kind}/{entry_id}"
                    old_entry = hunk.get("old")
                    new_entry = hunk.get("new")
                    if dom == TRUST_DOMAIN:
                        item_deductions = _evaluate_trust_hunk(
                            kind, entry_id, kp, old_entry, new_entry, uncovered_kinds
                        )
                    else:
                        item_deductions = _evaluate_state_hunk(
                            dom,
                            kind,
                            entry_id,
                            kp,
                            old_entry,
                            new_entry,
                            diff=validated_diff,
                            baseline_goal=baseline_goal,
                            proposed_goal=proposed_goal,
                            baseline_verified=baseline_verified,
                            proposed_verified=proposed_verified,
                            uncovered_kinds=uncovered_kinds,
                            non_comprehensive_triggers=non_comprehensive_triggers,
                        )
                    for d in item_deductions:
                        deductions.append(d)
                        _record_hunk_tier(kp, d.tier)

    # Ensure every valid key path has a mechanical tier entry (default "plain").
    for kp in sorted(valid_key_paths.keys()):
        hunk_tiers.setdefault(kp, "plain")

    # 4. Evaluate required checks & AI reviews/findings (Q3 / Q7: fail-closed when omitted)
    failed_check_triggers: set[str] = set()
    checks_by_name = {chk.name: chk for chk in norm_checks}
    for req_name in REQUIRED_CHECKS:
        if req_name not in checks_by_name:
            failed_check_triggers.add(f"{req_name}:not-run")
    for chk in norm_checks:
        if chk.status != "passed":
            failed_check_triggers.add(f"{chk.name}:{chk.status}")

    if not norm_reviews:
        failed_check_triggers.add("ai-review:not-run")

    all_ai_findings: list[AIFinding] = list(extra_ai_findings)
    # Track per-family tiers for cross-family disagreement detection (never alters hunk_tiers!).
    family_overall_tiers: dict[str, set[str]] = {}
    family_keypath_tiers: dict[str, dict[str, set[str]]] = {}

    for rev in norm_reviews:
        if rev.status != "ok":
            err_suffix = f"({rev.error_code})" if rev.error_code else rev.status
            failed_check_triggers.add(f"ai-reviewer:{rev.reviewer_id}:{err_suffix}")
        fam = rev.family or "unknown"
        if rev.status == "ok" and fam == "unknown":
            failed_check_triggers.add(f"ai-reviewer:{rev.reviewer_id}:unknown_model_family")
        if fam != "unknown":
            if rev.overall_tier is not None:
                family_overall_tiers.setdefault(fam, set()).add(rev.overall_tier)
            elif rev.status == "ok":
                # Implicit overall default for an ok review without explicit overall_tier
                # stays 'plain', strictly independent of nested findings so adding findings
                # can never overwrite an overall-axis disagreement.
                family_overall_tiers.setdefault(fam, set()).add("plain")
        all_ai_findings.extend(rev.findings)

    applied_ai: list[AppliedAIFinding] = []
    ignored_ai: list[IgnoredAIFinding] = []
    for f in all_ai_findings:
        if not f.key_path:
            ignored_ai.append(
                IgnoredAIFinding(
                    key_path=f.key_path,
                    deduction=f.deduction,
                    ignore_reason="uncited_missing_key_path",
                    reviewer_id=f.reviewer_id,
                    model=f.model,
                    family=f.family,
                )
            )
            continue
        if f.key_path not in valid_key_paths:
            ignored_ai.append(
                IgnoredAIFinding(
                    key_path=f.key_path,
                    deduction=f.deduction,
                    ignore_reason="uncited_key_path_not_in_diff",
                    reviewer_id=f.reviewer_id,
                    model=f.model,
                    family=f.family,
                )
            )
            continue
        applied_ai.append(
            AppliedAIFinding(
                key_path=f.key_path,
                deduction=f.deduction,
                reason=f.reason,
                reviewer_id=f.reviewer_id,
                model=f.model,
                family=f.family,
                tier=f.tier,
                untrusted=True,
            )
        )
        if f.family != "unknown" and f.tier is not None:
            family_keypath_tiers.setdefault(f.key_path, {}).setdefault(f.family, set()).add(f.tier)

    # Detect cross-family AI tier disagreement monotonically (CAP_AI_FAMILY_DISAGREEMENT = 70).
    # Distinct families disagree on an axis iff any tier emitted by fam_a differs from any tier
    # emitted by fam_b (equivalently: not both singletons with the same tier). Because tier sets
    # only grow, adding evidence can NEVER erase an existing cross-family disagreement.
    def _has_cross_family_conflict(fam_map: Mapping[str, set[str]]) -> bool:
        items = [(fam, ts) for fam, ts in fam_map.items() if ts]
        for idx_a, (fam_a, tiers_a) in enumerate(items):
            for fam_b, tiers_b in items[idx_a + 1 :]:
                if fam_a == fam_b:
                    continue
                if len(tiers_a) > 1 or len(tiers_b) > 1 or tiers_a != tiers_b:
                    return True
        return False

    ai_disagreement_triggers: set[str] = set()
    for kp, fam_map in sorted(family_keypath_tiers.items()):
        if _has_cross_family_conflict(fam_map):
            ai_disagreement_triggers.add(kp)
    if _has_cross_family_conflict(family_overall_tiers):
        ai_disagreement_triggers.add(
            "overall:"
            + ",".join(
                f"{fam}={'/'.join(sorted(tiers_set, key=lambda t: TIER_RANK[t]))}"
                for fam, tiers_set in sorted(family_overall_tiers.items())
            )
        )

    # 5. Compute hard ceilings (caps)
    caps_applied: list[CapApplied] = []

    if norm_integrity:
        caps_applied.append(
            CapApplied(
                code="integrity_flag",
                ceiling=CAP_INTEGRITY_FLAG,
                reason="Integrity flag raised (hash, signature, schema, or baseline problem); score clamped to 0.",
                triggers=tuple(sorted({f"{fl.code}: {fl.detail}" for fl in norm_integrity})),
            )
        )

    high_sev_triggers = sorted({d.key_path for d in deductions if d.severity in HIGH_SEVERITY_LEVELS})
    if high_sev_triggers:
        caps_applied.append(
            CapApplied(
                code="high_severity_finding",
                ceiling=CAP_HIGH_SEVERITY,
                reason="Lockout, privilege, or management finding present; score capped at 40.",
                triggers=tuple(high_sev_triggers),
            )
        )

    if failed_check_triggers:
        caps_applied.append(
            CapApplied(
                code="check_failed",
                ceiling=CAP_CHECK_FAILED,
                reason="One or more required checks or AI reviewers did not run or failed; score capped at 60.",
                triggers=tuple(sorted(failed_check_triggers)),
            )
        )

    if uncovered_kinds:
        caps_applied.append(
            CapApplied(
                code="uncovered_kind",
                ceiling=CAP_UNCOVERED_KIND,
                reason="One or more hunk kinds are not covered by deterministic rules; score capped at 70.",
                triggers=tuple(sorted(uncovered_kinds)),
            )
        )

    if ai_disagreement_triggers:
        caps_applied.append(
            CapApplied(
                code="ai_family_disagreement",
                ceiling=CAP_AI_FAMILY_DISAGREEMENT,
                reason="Two AI model families disagreed on a risk tier; score capped at 70.",
                triggers=tuple(sorted(ai_disagreement_triggers)),
            )
        )

    if non_comprehensive_triggers:
        caps_applied.append(
            CapApplied(
                code="non_comprehensive_domain",
                ceiling=CAP_NON_COMPREHENSIVE_DOMAIN,
                reason="A touched domain does not have verified comprehensive coverage; score capped at 80.",
                triggers=tuple(sorted(non_comprehensive_triggers)),
            )
        )

    # 6. Deterministic ordering & exact B8 sub 1 + Q7 arithmetic
    sorted_deductions = tuple(
        sorted(deductions, key=lambda d: (d.key_path, d.rule_id, d.severity, d.explanation))
    )
    sorted_caps = tuple(sorted(caps_applied, key=lambda c: (c.ceiling, c.code)))
    sorted_applied_ai = tuple(
        sorted(
            applied_ai,
            key=lambda f: (f.key_path, f.family, f.reviewer_id, f.model, f.deduction, f.reason, f.tier or ""),
        )
    )
    sorted_ignored_ai = tuple(
        sorted(
            ignored_ai,
            key=lambda f: (
                0 if f.key_path is None else 1,
                f.key_path or "",
                f.family,
                f.reviewer_id,
                f.model,
                f.deduction,
                f.ignore_reason,
            ),
        )
    )

    mechanical_penalty = sum(d.points for d in sorted_deductions)
    if mechanical_penalty > MAX_SAFE_INT:
        raise RiskScoreError(
            "integer_out_of_range",
            f"aggregate mechanical_penalty ({mechanical_penalty}) exceeds RFC 8785 safe integer range",
        )
    raw_ai_deduction = sum(f.deduction for f in sorted_applied_ai)
    if raw_ai_deduction > MAX_SAFE_INT:
        raise RiskScoreError(
            "integer_out_of_range",
            f"aggregate raw_ai_deduction ({raw_ai_deduction}) exceeds RFC 8785 safe integer range",
        )
    ai_deduction = min(raw_ai_deduction, MAX_AI_AGGREGATE_DEDUCTION)
    ai_deduction_capped = raw_ai_deduction > MAX_AI_AGGREGATE_DEDUCTION

    mechanical_ceiling = min([BASE_SCORE, *(c.ceiling for c in sorted_caps)])
    raw_score = max(MIN_SCORE, BASE_SCORE - mechanical_penalty - ai_deduction)
    final_score = min(raw_score, mechanical_ceiling)
    band = score_band(final_score)

    # 7. Auto-refuse floor (B8 sub 2: off by default, tighten-only, never auto-accepts)
    auto_refused = validated_floor is not None and final_score < validated_floor
    auto_refuse_reason: str | None = None
    if auto_refused:
        auto_refuse_reason = (
            f"Score {final_score}/100 ({band}) is below owner auto-refuse floor "
            f"{validated_floor}/100; bundle refused automatically (tighten-only; owner may "
            "still re-request and explicitly accept)."
        )

    # 8. Second-axis "If this is wrong" summary ordered highest severity first
    seen_if_wrong: dict[str, int] = {}
    for d in sorted_deductions:
        rank = SEVERITY_RANK[d.severity]
        prev_rank = seen_if_wrong.get(d.if_wrong, -1)
        if rank > prev_rank:
            seen_if_wrong[d.if_wrong] = rank
    if_wrong_summary = tuple(
        msg for msg, _ in sorted(seen_if_wrong.items(), key=lambda kv: (-kv[1], kv[0]))
    )

    score_meaning = (
        f"{final_score}/100: how much of this change passed tendcf's named checks, "
        "weighted by what goes wrong if it is wrong. It is not the chance this change is safe."
    )

    return ScoreResult(
        score=final_score,
        base_score=BASE_SCORE,
        band=band,
        mechanical_penalty=mechanical_penalty,
        mechanical_ceiling=mechanical_ceiling,
        raw_ai_deduction=raw_ai_deduction,
        ai_deduction=ai_deduction,
        ai_deduction_capped=ai_deduction_capped,
        deductions=sorted_deductions,
        caps_applied=sorted_caps,
        uncovered_kinds=tuple(sorted(uncovered_kinds)),
        hunk_tiers=dict(sorted(hunk_tiers.items())),
        ai_findings_applied=sorted_applied_ai,
        ai_findings_ignored=sorted_ignored_ai,
        if_wrong_summary=if_wrong_summary,
        score_meaning=score_meaning,
        auto_refuse_floor=validated_floor,
        auto_refused=auto_refused,
        auto_refuse_reason=auto_refuse_reason,
        rule_set_version=RULE_SET_VERSION,
        rule_set_sha256=_DEFAULT_RULE_SET_SHA256,
        host=str(validated_diff["host"]),
        baseline_sha256=str(validated_diff["baseline_sha256"]),
        proposed_sha256=str(validated_diff["proposed_sha256"]),
        advisory_only=True,
        owner_consent_required=True,
    )


# ---------------------------------------------------------------------------
# Strict file loading & plain-text formatter for standalone CLI
# ---------------------------------------------------------------------------


def _load_strict_json_file(path: Path, *, label: str) -> Any:
    p = Path(path)
    if not str(p).strip() or "\x00" in str(p):
        raise RiskScoreError("invalid_path", f"{label} path is empty or contains NUL")
    parent = p.parent if str(p.parent) else Path(".")
    try:
        dir_fd, resolved = open_trusted_dir_fd(parent, label=f"{label} directory")
    except LockfileError as exc:
        raise RiskScoreError("unreadable_input", f"{label}: {exc}") from exc
    try:
        raw = read_regular_file_from_dir_fd(
            dir_fd,
            p.name,
            display_path=resolved / p.name,
            label=label,
            max_bytes=MAX_INPUT_BYTES,
        )
    except LockfileError as exc:
        raise RiskScoreError("unreadable_input", f"{label}: {exc}") from exc
    finally:
        os.close(dir_fd)

    if not raw:
        raise RiskScoreError("empty_input", f"{label} is empty")
    try:
        text = raw.decode("utf-8")
        obj = json.loads(
            text,
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=_reject_json_constant,
        )
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError, RecursionError) as exc:
        raise RiskScoreError("invalid_json", f"{label} failed strict JSON parse: {exc}") from exc
    _check_json_value_safety(obj, label=label)
    return obj


def format_plain(result: ScoreResult) -> str:
    """Render a deterministic linear `--plain` summary (accessible, no ANSI escapes)."""
    lines: list[str] = [
        f"SCORE: {result.score}/100 ({result.band.upper()}) [base={result.base_score}, ceiling={result.mechanical_ceiling}]",
        f"MEANING: {result.score_meaning}",
        f"ADVISORY: advisory_only={result.advisory_only}, owner_consent_required={result.owner_consent_required}",
    ]
    if result.if_wrong_summary:
        lines.append("IF WRONG: " + "; ".join(result.if_wrong_summary))
    if result.auto_refuse_floor is not None:
        status = "REFUSED" if result.auto_refused else "not-triggered (owner consent still required)"
        lines.append(f"AUTO-REFUSE FLOOR: {result.auto_refuse_floor}/100 -> {status}")
    if result.caps_applied:
        lines.append("CAPS APPLIED:")
        for cap in result.caps_applied:
            trig = ", ".join(cap.triggers) if cap.triggers else "-"
            lines.append(f"  - [{cap.ceiling}] {cap.code}: {cap.reason} (triggers: {trig})")
    if result.deductions:
        lines.append(f"MECHANICAL DEDUCTIONS (total -{result.mechanical_penalty}):")
        for d in result.deductions:
            lines.append(
                f"  - [{d.tier.upper()}] {d.rule_id} ({d.severity} -{d.points}) {d.key_path}: {d.explanation}"
            )
    if result.ai_findings_applied:
        cap_note = " (capped at 30)" if result.ai_deduction_capped else ""
        lines.append(
            f"AI REVIEWER DEDUCTIONS — UNTRUSTED (total -{result.ai_deduction}{cap_note}, raw -{result.raw_ai_deduction}):"
        )
        for f in result.ai_findings_applied:
            lines.append(
                f"  - [{f.family}/{f.model or f.reviewer_id or 'ai'}] -{f.deduction} {f.key_path}: {f.reason}"
            )
    if result.ai_findings_ignored:
        lines.append(f"AI FINDINGS IGNORED (uncited, -0): {len(result.ai_findings_ignored)}")
    return "\n".join(lines) + "\n"


def _parse_cli_args(argv: Sequence[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="python -m tendcf.risk_score",
        description="Compute deterministic Stage 8 0-100 risk score (B8/Q7) over a canonical goal-diff.",
    )
    parser.add_argument("--diff-json", required=True, help="Path to canonical goal-diff JSON file")
    parser.add_argument(
        "--baseline-goal",
        default=None,
        help="Optional baseline goal-file JSON path (required with --proposed-goal to classify artifact-tree updates as ordinary under G-1)",
    )
    parser.add_argument(
        "--proposed-goal",
        default=None,
        help="Optional proposed goal-file JSON path (supplies verified domain coverage and G-1 artifact-tree context)",
    )
    parser.add_argument(
        "--domain-coverage",
        default=None,
        help="Optional JSON file mapping domain -> coverage string (omitted touched-domain coverage caps at 80)",
    )
    parser.add_argument(
        "--ai-reviews",
        default=None,
        help="Optional JSON file containing a list of AIReviewReport objects (omitting caps score at 60)",
    )
    parser.add_argument(
        "--ai-findings",
        default=None,
        help="Optional JSON file containing a list of AIFinding objects",
    )
    parser.add_argument(
        "--checks",
        default=None,
        help="Optional JSON file containing a list of CheckStatus objects (missing schema/simulate-preview caps score at 60)",
    )
    parser.add_argument(
        "--integrity-flags",
        default=None,
        help="Optional JSON file containing a list of integrity flags",
    )
    parser.add_argument(
        "--auto-refuse-floor",
        type=int,
        default=None,
        help="Optional owner-set auto-refuse floor (0..95; tighten-only; default off)",
    )
    parser.add_argument(
        "--format",
        choices=("json", "plain"),
        default="json",
        help="Output format: canonical JCS 'json' (default) or accessible 'plain'",
    )
    return parser.parse_args(argv)


def main(argv: Sequence[str] | None = None) -> int:
    """Standalone CLI entrypoint (`python -m tendcf.risk_score`)."""
    args = _parse_cli_args(argv)
    try:
        diff_obj = _load_strict_json_file(Path(args.diff_json), label="goal-diff")
        baseline_goal = (
            _load_strict_json_file(Path(args.baseline_goal), label="baseline-goal")
            if args.baseline_goal
            else None
        )
        proposed_goal = (
            _load_strict_json_file(Path(args.proposed_goal), label="proposed-goal")
            if args.proposed_goal
            else None
        )
        domain_coverage = (
            _load_strict_json_file(Path(args.domain_coverage), label="domain-coverage")
            if args.domain_coverage
            else None
        )
        ai_reviews = (
            _load_strict_json_file(Path(args.ai_reviews), label="ai-reviews")
            if args.ai_reviews
            else None
        )
        ai_findings = (
            _load_strict_json_file(Path(args.ai_findings), label="ai-findings")
            if args.ai_findings
            else None
        )
        checks = (
            _load_strict_json_file(Path(args.checks), label="checks")
            if args.checks
            else None
        )
        integrity_flags = (
            _load_strict_json_file(Path(args.integrity_flags), label="integrity-flags")
            if args.integrity_flags
            else None
        )

        result = score_goal_diff(
            diff_obj,
            ai_reviews=ai_reviews,
            ai_findings=ai_findings,
            checks=checks,
            integrity_flags=integrity_flags,
            domain_coverage=domain_coverage,
            baseline_goal=baseline_goal,
            proposed_goal=proposed_goal,
            auto_refuse_floor=args.auto_refuse_floor,
        )
        if args.format == "plain":
            rendered_text: str | None = format_plain(result)
            rendered_bytes: bytes | None = None
        else:
            rendered_text = None
            rendered_bytes = result.to_canonical_json() + b"\n"
    except RiskScoreError as exc:
        print(f"risk-score error [{exc.code}]: {exc.message}", file=sys.stderr)
        return EXIT_ERROR

    if rendered_bytes is not None:
        buf = getattr(sys.stdout, "buffer", None)
        if buf is not None:
            buf.write(rendered_bytes)
            buf.flush()
        else:
            sys.stdout.write(rendered_bytes.decode("utf-8"))
    else:
        assert rendered_text is not None
        sys.stdout.write(rendered_text)
    return EXIT_AUTO_REFUSED if result.auto_refused else EXIT_OK


if __name__ == "__main__":
    raise SystemExit(main())
