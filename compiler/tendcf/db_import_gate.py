"""Strict D-b CI import-boundary gate (`E7`/`E8`, Phase 2 Stage 3/5).

Enforces the release-time CI import boundary for external executable Nix recipes
(`docs/architecture/master-implementation-plan-2026-12-10.md` §3 Phase 2.1,
`E7`/`E8`, `L6`, `B8 sub 4`):

  - **Immutable recipe snapshot verification (zero TOCTOU):**
    Walks the recipe directory in one pinned `O_DIRECTORY | O_NOFOLLOW` +
    `O_RDONLY | O_NOFOLLOW | O_NONBLOCK` pass (refusing symlinks, FIFOs,
    sockets, devices, path traversal, unsafe names, `flake.nix`/`flake.lock`,
    and budget overflows), copies exact hashed bytes into a private read-only
    (`0500`/`0400`) snapshot, and verifies the deterministic canonical RFC 8785
    SHA-256 tree digest (`sha256:<64-hex>`) BOTH before and after
    evaluation/review so any mid-flight mutation fails closed.
  - **CI-fixed reviewer family policy (`B8 sub 4`):**
    Enforces a CI-configured non-empty allowlist of canonical reviewer model
    families using strict ASCII / homoglyph-safe normalization. Hard-refuses
    author-controlled overrides, empty/unknown/ambiguous/non-ASCII families,
    disallowed families, and same-family author/reviewer pairings.
  - **Fresh tree digest binding & zero `--human-ack` bypass (`E7`/`E8`):**
    - Binds the verdict's recorded `tree_sha256` to the freshly recomputed
      snapshot tree digest byte-for-byte via constant-time comparison (plus
      optional `site.lock` `LockedInput.tree` Git tree pin binding).
    - Hard-refuses `--human-ack`, `without_ai_mode`, `local_override`,
      unverified `ceremony_override`, and unattested verdicts in strict release
      mode (`db_human_ack_forbidden_in_release`).
    - Cryptographically authenticates `ci-attested` verdicts using strict
      RFC 8032 Ed25519 verification (`ed25519_verify.py`) against CI-enrolled
      trusted attestation public keys (or protected-base `site-trust-root.json`)
      over domain-separated RFC 8785 JCS bytes covering the entire verdict
      payload (`db_attestation_unauthenticated`).
    - Verifies verdict freshness (`issued_utc` / `expires_utc` against explicit
      `now_utc`), rejecting missing, malformed, expired, over-TTL, or
      future-skewed timestamps.
    - Enforces strict JSON parsing (rejecting duplicate keys, `NaN`/`Infinity`,
      excessive depth/nodes, and unknown fields).
    - Runs the shared D-b Nix static scanner (`_nix_static_scan.py`) live on
      the exact snapshot bytes so forged verdicts cannot smuggle unsafe recipes.
    - Emits `DbGateDecision` with closed `L6`-safe diagnostics (zero raw host
      paths, exception text, or secret bytes).

Standalone CLI entrypoint:
    python -m tendcf.db_import_gate --recipe-dir <dir> --verdict-json <file> \\
        --allowed-reviewer-family <family> --trusted-attestation-key ed25519:<hex> \\
        --author-model <model> [--now-utc <ts>]
"""

from __future__ import annotations

import argparse
import contextlib
import datetime
import errno
import hashlib
import hmac
import json
import math
import os
import re
import stat
import sys
import tempfile
import unicodedata
from collections.abc import Callable, Collection, Iterator, Mapping
from contextlib import suppress
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

import rfc8785

from . import _nix_static_scan as _NIX_SCAN
from .ed25519_verify import (
    Ed25519VerificationError,
    parse_ed25519_public_key,
    parse_ed25519_signature,
    verify_ed25519_signature,
)
from .lockfile import (
    GIT_HASH_RE,
    INPUT_SLUG_RE,
    LockedInput,
    LockfileError,
    load_site_lock,
    open_trusted_dir_fd,
    read_regular_file_from_dir_fd,
)
from .trust_root import MAX_TRUST_ROOT_KEYS, TrustRootError, load_site_trust_root

__all__ = [
    "DEFAULT_MAX_FUTURE_SKEW_SECONDS",
    "DEFAULT_MAX_VERDICT_TTL_SECONDS",
    "EXIT_ALLOW",
    "EXIT_REFUSE",
    "EXIT_USAGE_ERROR",
    "FORBIDDEN_RECIPE_FILENAMES",
    "GATE_SCHEMA_VERSION",
    "KNOWN_MODEL_FAMILIES",
    "MAX_COMPONENT_BYTES",
    "MAX_JSON_NESTING_DEPTH",
    "MAX_JSON_NODES",
    "MAX_SNAPSHOT_DEPTH",
    "MAX_SNAPSHOT_ENTRIES",
    "MAX_SNAPSHOT_FILE_BYTES",
    "MAX_SNAPSHOT_TOTAL_BYTES",
    "MAX_VERDICT_BYTES",
    "REASON_CODES",
    "REFUSAL_REASON_CODES",
    "VERDICT_ATTESTATION_KIND",
    "VERDICT_SIGNING_DOMAIN",
    "CiReviewerPolicy",
    "DbGateDecision",
    "DbImportGateError",
    "ParsedImportVerdict",
    "RecipeSnapshot",
    "VerdictAIReview",
    "VerdictAttestation",
    "canonical_verdict_signing_bytes",
    "compute_recipe_tree_sha256",
    "evaluate_db_import_gate",
    "immutable_recipe_snapshot",
    "main",
    "normalize_model_family_strict",
    "parse_rfc3339_utc",
    "parse_strict_verdict_json",
    "parse_verdict_record",
    "snapshot_recipe_dir",
    "validate_ci_reviewer_policy",
    "verify_verdict_attestation",
    "verify_verdict_freshness",
]

# CLI exit codes.
EXIT_ALLOW = 0
EXIT_REFUSE = 1
EXIT_USAGE_ERROR = 2

GATE_SCHEMA_VERSION = 1
STATIC_SCANNER_VERSION = _NIX_SCAN.STATIC_SCANNER_VERSION
VERDICT_ATTESTATION_KIND = "db-import-verdict"
VERDICT_SIGNING_DOMAIN = b"tendcf-db-import-verdict-v1\x00"

# Bounded resource limits (aligned with release_job_a.py & import_verdict.py).
MAX_VERDICT_BYTES = 1 * 1024 * 1024  # 1 MiB
MAX_JSON_NESTING_DEPTH = 16
MAX_JSON_NODES = 10_000
MAX_SNAPSHOT_ENTRIES = 20_000
MAX_SNAPSHOT_DEPTH = 32
MAX_SNAPSHOT_FILE_BYTES = 4 * 1024 * 1024  # 4 MiB
MAX_SNAPSHOT_TOTAL_BYTES = 64 * 1024 * 1024  # 64 MiB
MAX_COMPONENT_BYTES = 255
MAX_SUMMARY_CHARS = 512
MAX_MODEL_ID_CHARS = 128

DEFAULT_MAX_FUTURE_SKEW_SECONDS = 300
DEFAULT_MAX_VERDICT_TTL_SECONDS = 86_400 * 30  # 30 days

FORBIDDEN_RECIPE_FILENAMES: frozenset[str] = frozenset({"flake.nix", "flake.lock"})
SITE_TREE_SKIP_ROOT_NAMES: frozenset[str] = frozenset({".git"})

SHA256_PIN_RE = re.compile(r"^sha256:[0-9a-f]{64}\Z")
RFC3339_UTC_RE = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z\Z")
RUN_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}\Z")
ISSUER_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}\Z")
MARKER_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{5,127}\Z")
_STRICT_ASCII_MODEL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/@ -]{0,127}\Z")

_DIR_FLAGS = (
    os.O_RDONLY
    | getattr(os, "O_DIRECTORY", 0)
    | getattr(os, "O_NOFOLLOW", 0)
    | getattr(os, "O_CLOEXEC", 0)
)
_FILE_FLAGS = (
    os.O_RDONLY
    | getattr(os, "O_NOFOLLOW", 0)
    | getattr(os, "O_NONBLOCK", 0)
    | getattr(os, "O_CLOEXEC", 0)
)

# Closed L6 reason-code vocabulary and fixed diagnostics (zero raw paths or secrets).
_L6_DIAGNOSTICS: dict[str, str] = {
    "allow": "ALLOW: immutable recipe snapshot, fresh CI-attested cross-family verdict, and static scan verified.",
    "db_attestation_unauthenticated": (
        "REFUSED: CI attestation signature is missing, malformed, unverified, or from an unenrolled signer."
    ),
    "db_ci_policy_invalid": (
        "REFUSED: CI reviewer policy configuration is empty, malformed, or attempts to disable strict release mode."
    ),
    "db_evaluator_failed": "REFUSED: post-snapshot recipe evaluation or review hook failed closed.",
    "db_frontend_unsupported": "REFUSED: unsupported executable recipe frontend (only 'nix' is permitted).",
    "db_human_ack_forbidden_in_release": (
        "REFUSED: local --human-ack, local override, without_ai_mode, or unattested verdict is forbidden "
        "in strict release mode (E7/E8)."
    ),
    "db_internal_error": "REFUSED: internal D-b import-boundary gate failure (fail closed).",
    "db_lockfile_pin_mismatch": "REFUSED: snapshot tree digest or metadata does not match site.lock pin.",
    "db_midflight_tree_mutation": (
        "REFUSED: recipe tree or immutable snapshot mutated between pre-check and post-check."
    ),
    "db_recipe_dir_invalid": "REFUSED: recipe directory is missing, unreadable, or not a trusted directory.",
    "db_reviewer_family_not_allowed": (
        "REFUSED: reviewer model family is outside the CI-configured allowed reviewer family policy."
    ),
    "db_reviewer_family_unknown": (
        "REFUSED: author or reviewer model family is empty, non-ASCII/homoglyph, ambiguous, or unknown."
    ),
    "db_reviewer_override_forbidden": (
        "REFUSED: author-controlled reviewer override or mismatched family claim is forbidden in CI gate."
    ),
    "db_reviewer_same_family_refused": (
        "REFUSED: reviewer model belongs to the same family as author model (B8 sub 4)."
    ),
    "db_snapshot_budget_exceeded": "REFUSED: recipe tree exceeded snapshot entry, depth, or byte limits.",
    "db_snapshot_entry_missing": "REFUSED: declared recipe entrypoint is not a regular file in the snapshot.",
    "db_snapshot_forbidden_flake_refused": (
        "REFUSED: recipe tree contains forbidden flake.nix or flake.lock file (E7/E8)."
    ),
    "db_snapshot_io_error": "REFUSED: I/O error while snapshotting or sealing immutable recipe tree.",
    "db_snapshot_path_traversal_refused": (
        "REFUSED: path traversal or unsafe filename component detected in recipe tree or entrypoint."
    ),
    "db_snapshot_special_file_refused": (
        "REFUSED: recipe tree contains a FIFO, socket, device, or other non-regular file."
    ),
    "db_snapshot_symlink_refused": "REFUSED: recipe tree or root contains a symlink (E7/E8).",
    "db_static_scan_failed": "REFUSED: live D-b Nix static scan rejected the snapshot bytes.",
    "db_tree_digest_mismatch": (
        "REFUSED: import verdict tree_sha256 does not match freshly computed immutable snapshot digest."
    ),
    "db_verdict_expired": "REFUSED: import verdict has expired relative to explicit now_utc.",
    "db_verdict_file_invalid": (
        "REFUSED: import verdict file is missing, unreadable, oversized, symlinked, or non-regular."
    ),
    "db_verdict_future_skewed": (
        "REFUSED: import verdict issued_utc exceeds maximum allowed future clock skew relative to now_utc."
    ),
    "db_verdict_json_malformed": (
        "REFUSED: import verdict failed strict JSON parsing (invalid syntax, UTF-8, duplicate key, or NaN/Infinity)."
    ),
    "db_verdict_rejected": "REFUSED: import verdict records a failed static scan or non-accepting AI review.",
    "db_verdict_schema_invalid": (
        "REFUSED: import verdict violated closed schema (missing required field, unknown field, or invalid type)."
    ),
    "db_verdict_timestamp_invalid": (
        "REFUSED: missing, malformed, inverted, or over-TTL verdict timestamp (issued_utc/expires_utc/now_utc)."
    ),
}

REASON_CODES: frozenset[str] = frozenset(_L6_DIAGNOSTICS.keys())
REFUSAL_REASON_CODES: frozenset[str] = REASON_CODES - {"allow"}

# Model-family normalization tables (aligned with prechange_review.py / B8 sub 4).
_NEUTRAL_GATEWAY_PREFIXES: frozenset[str] = frozenset(
    {
        "azure",
        "bedrock",
        "cerebras",
        "cline",
        "fireworks",
        "groq",
        "https",
        "https-ai",
        "hyperbolic",
        "litellm",
        "ollama",
        "opencode",
        "openrouter",
        "paseo",
        "together",
        "venice",
        "vertex",
        "vllm",
    }
)

_FAMILY_EXACT_TOKENS: dict[str, str] = {
    # Anthropic / Claude family
    "anthropic": "anthropic",
    "claude": "anthropic",
    "opus": "anthropic",
    "sonnet": "anthropic",
    "haiku": "anthropic",
    "fable": "anthropic",
    # OpenAI / Codex / GPT family
    "openai": "openai",
    "codex": "openai",
    "chatgpt": "openai",
    "gpt": "openai",
    "o1": "openai",
    "o3": "openai",
    "o4": "openai",
    "astra": "openai",
    "luna": "openai",
    # Google / Gemini / Antigravity family
    "google": "google",
    "gemini": "google",
    "antigravity": "google",
    "agy": "google",
    "argon": "google",
    "neon": "google",
    "carbon": "google",
    "gemma": "google",
    # xAI / Grok family
    "xai": "xai",
    "grok": "xai",
    # Open-weights & additional provider families
    "meta": "meta",
    "llama": "meta",
    "deepseek": "deepseek",
    "qwen": "qwen",
    "alibaba": "qwen",
    "mistral": "mistral",
    "mixtral": "mistral",
    "codestral": "mistral",
    "devstral": "mistral",
    "zhipu": "zhipu",
    "zai": "zhipu",
    "glm": "zhipu",
    "moonshot": "moonshot",
    "kimi": "moonshot",
    "minimax": "minimax",
    "cohere": "cohere",
}

_FAMILY_PREFIX_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"^gpt[0-9]"), "openai"),
    (re.compile(r"^o[134](?:mini|pro|high)?\Z"), "openai"),
    (re.compile(r"^claude[0-9]"), "anthropic"),
    (re.compile(r"^gemini[0-9]"), "google"),
    (re.compile(r"^grok[0-9]"), "xai"),
    (re.compile(r"^llama[0-9]"), "meta"),
    (re.compile(r"^qwen[0-9]"), "qwen"),
    (re.compile(r"^glm[0-9]"), "zhipu"),
    (re.compile(r"^deepseek"), "deepseek"),
    (re.compile(r"^mistral"), "mistral"),
    (re.compile(r"^mixtral"), "mistral"),
    (re.compile(r"^kimi"), "moonshot"),
)

KNOWN_MODEL_FAMILIES: frozenset[str] = frozenset(_FAMILY_EXACT_TOKENS.values())

# Keys that represent forbidden author-controlled reviewer overrides in verdict JSON.
_FORBIDDEN_OVERRIDE_KEYS: frozenset[str] = frozenset(
    {
        "allow_same_family",
        "allowed_reviewer_families",
        "override_reviewer",
        "override_reviewer_family",
        "reviewer_family_override",
        "reviewer_override",
        "skip_cross_family",
        "skip_reviewer_family_check",
    }
)

_ALLOWED_VERDICT_TOP_KEYS: frozenset[str] = frozenset(
    {
        "schema_version",
        "frontend",
        "tree_sha256",
        "static_scan",
        "ai_review",
        "issued_utc",
        "expires_utc",
        "attestation",
        "author_model",
        "reviewer_family",
        "local_override",
        "ceremony_override",
        "input_name",
        "namespace",
        "lock_tree_rev",
    }
)
_REQUIRED_VERDICT_TOP_KEYS: frozenset[str] = frozenset(
    {
        "schema_version",
        "frontend",
        "tree_sha256",
        "static_scan",
        "ai_review",
        "issued_utc",
        "expires_utc",
    }
)
_ALLOWED_STATIC_SCAN_KEYS: frozenset[str] = frozenset({"status", "scanner_version", "findings"})
_ALLOWED_FINDING_KEYS: frozenset[str] = frozenset({"rule", "file", "line", "detail"})
_ALLOWED_AI_REVIEW_KEYS: frozenset[str] = frozenset(
    {"status", "reviewer", "summary", "without_ai_mode", "human_ack"}
)
_ALLOWED_ATTESTATION_KEYS: frozenset[str] = frozenset(
    {"mode", "issuer", "run_id", "attestation_kind", "signer", "sig_alg", "signature"}
)
_ALLOWED_CEREMONY_KEYS: frozenset[str] = frozenset({"marker_id", "bound_tree", "reason"})


class DbImportGateError(ValueError):
    """Typed fail-closed error carrying a closed L6 reason code."""

    def __init__(self, reason_code: str) -> None:
        if reason_code not in REFUSAL_REASON_CODES:
            raise ValueError(f"unknown D-b gate refusal reason_code: {reason_code!r}")
        self.reason_code = reason_code
        super().__init__(_L6_DIAGNOSTICS[reason_code])


@dataclass(frozen=True)
class CiReviewerPolicy:
    """CI-fixed reviewer family and attestation trust policy (never author-controlled)."""

    allowed_reviewer_families: frozenset[str]
    trusted_attestation_keys: frozenset[str] = frozenset()
    require_cross_family: bool = True
    strict_release: bool = True
    max_future_skew_seconds: int = DEFAULT_MAX_FUTURE_SKEW_SECONDS
    max_verdict_ttl_seconds: int = DEFAULT_MAX_VERDICT_TTL_SECONDS
    allowed_attestation_issuers: frozenset[str] | None = None


@dataclass(frozen=True)
class VerdictAIReview:
    """AI review section aligned with `import_verdict.AIReviewRecord`."""

    status: str  # "accept" | "reject" | "unavailable"
    reviewer: str | None
    summary: str
    without_ai_mode: str | None
    human_ack: bool


@dataclass(frozen=True)
class VerdictAttestation:
    """CI attestation metadata and Ed25519 signature fields for a strict D-b import verdict."""

    mode: str  # "ci-attested" | "local-override" | "unattested"
    issuer: str | None = None
    run_id: str | None = None
    attestation_kind: str | None = None
    signer: str | None = None
    sig_alg: str | None = None
    signature: str | None = None


@dataclass(frozen=True)
class ParsedImportVerdict:
    """Strictly parsed and structurally validated D-b CI import verdict."""

    schema_version: int
    frontend: str
    tree_sha256: str
    static_scan_status: str
    scanner_version: int
    static_scan_findings_count: int
    ai_review: VerdictAIReview
    issued_utc: str
    expires_utc: str
    attestation: VerdictAttestation
    author_model: str | None = None
    declared_reviewer_family: str | None = None
    local_override: bool = False
    has_ceremony_override: bool = False
    input_name: str | None = None
    namespace: str | None = None
    lock_tree_rev: str | None = None


@dataclass(frozen=True)
class RecipeSnapshot:
    """Read-only digest-verified immutable snapshot of a recipe directory."""

    root: Path
    tree_sha256: str
    git_tree_sha1: str
    git_tree_sha256: str
    file_digests: Mapping[str, str]
    dirs: tuple[str, ...]
    total_bytes: int
    _raw_files: Mapping[str, bytes] = field(repr=False, compare=False)
    _parent_tmp: Path = field(repr=False, compare=False)

    @property
    def snapshot_files_count(self) -> int:
        return len(self.file_digests)

    def verify_snapshot(self) -> None:
        """Re-walk, verify read-only (`0500`/`0400`) modes, and re-hash the sealed snapshot."""
        try:
            root_fd = os.open(os.fspath(self.root), _DIR_FLAGS)
        except OSError:
            raise DbImportGateError("db_midflight_tree_mutation") from None
        try:
            re_files, re_dirs, _, _, _, _ = _walk_tree_fd(
                root_fd,
                copy_fd=None,
                skip_git=False,
                collect_bytes=False,
                verify_readonly_modes=True,
            )
        except DbImportGateError:
            raise DbImportGateError("db_midflight_tree_mutation") from None
        finally:
            os.close(root_fd)

        re_digest = _canonical_tree_sha256(re_files, re_dirs)
        if (
            not hmac.compare_digest(re_digest, self.tree_sha256)
            or dict(re_files) != dict(self.file_digests)
            or tuple(sorted(re_dirs)) != self.dirs
        ):
            raise DbImportGateError("db_midflight_tree_mutation")

    def verify_source_matches(
        self,
        recipe_dir: Path,
        *,
        skip_git: bool = True,
        expected_git_tree: str | None = None,
    ) -> None:
        """Re-walk and re-hash `recipe_dir` (content + Git tree digest); raise on mid-flight mutation."""
        try:
            src_fd = _open_recipe_root_fd(recipe_dir)
        except DbImportGateError:
            raise DbImportGateError("db_midflight_tree_mutation") from None
        try:
            re_files, re_dirs, _, _, re_git_sha1, re_git_sha256 = _walk_tree_fd(
                src_fd,
                copy_fd=None,
                skip_git=skip_git,
                collect_bytes=False,
                verify_readonly_modes=False,
            )
        except DbImportGateError:
            raise DbImportGateError("db_midflight_tree_mutation") from None
        finally:
            os.close(src_fd)

        re_digest = _canonical_tree_sha256(re_files, re_dirs)
        if (
            not hmac.compare_digest(re_digest, self.tree_sha256)
            or dict(re_files) != dict(self.file_digests)
            or tuple(sorted(re_dirs)) != self.dirs
            or not hmac.compare_digest(re_git_sha1, self.git_tree_sha1)
            or not hmac.compare_digest(re_git_sha256, self.git_tree_sha256)
        ):
            raise DbImportGateError("db_midflight_tree_mutation")

        if expected_git_tree is not None:
            actual_re_git = re_git_sha1 if len(expected_git_tree) == 40 else re_git_sha256
            if not hmac.compare_digest(actual_re_git, expected_git_tree):
                raise DbImportGateError("db_midflight_tree_mutation")

    def cleanup(self, *, strict: bool = True) -> None:
        """Symlink-safe, descriptor-relative removal of the private temp snapshot."""
        _cleanup_snapshot_dir(self._parent_tmp, strict=strict)


@dataclass(frozen=True)
class DbGateDecision:
    """Structured L6-safe decision returned by the strict D-b CI import-boundary gate."""

    verdict: Literal["allow", "refuse"]
    reason_code: str
    tree_sha256: str | None
    reviewer_family: str | None
    snapshot_files_count: int
    diagnostic: str
    author_family: str | None = None
    strict_release: bool = True
    attestation_verified: bool = False
    static_scan_passed: bool = False
    post_check_verified: bool = False
    findings_count: int = 0

    def __post_init__(self) -> None:
        if self.verdict not in ("allow", "refuse"):
            raise ValueError(f"invalid DbGateDecision verdict: {self.verdict!r}")
        if self.reason_code not in REASON_CODES:
            raise ValueError(f"reason_code outside closed L6 set: {self.reason_code!r}")
        if self.verdict == "allow":
            if self.reason_code != "allow":
                raise ValueError("allow verdict requires reason_code == 'allow'")
            if not self.strict_release:
                raise ValueError("allow verdict requires strict_release=True")
            if self.tree_sha256 is None or not SHA256_PIN_RE.match(self.tree_sha256):
                raise ValueError("allow verdict requires valid sha256:<64-hex> tree_sha256")
            if self.reviewer_family not in KNOWN_MODEL_FAMILIES:
                raise ValueError("allow verdict requires known canonical reviewer_family")
            if not self.attestation_verified:
                raise ValueError("allow verdict requires attestation_verified=True")
            if not self.static_scan_passed:
                raise ValueError("allow verdict requires static_scan_passed=True")
            if not self.post_check_verified:
                raise ValueError("allow verdict requires post_check_verified=True")
        else:
            if self.reason_code == "allow":
                raise ValueError("refuse verdict cannot use reason_code == 'allow'")
        if self.diagnostic != _L6_DIAGNOSTICS[self.reason_code]:
            raise ValueError("diagnostic must match closed L6 diagnostic table")
        if self.reviewer_family is not None and self.reviewer_family not in KNOWN_MODEL_FAMILIES:
            raise ValueError("reviewer_family must be None or in KNOWN_MODEL_FAMILIES")
        if self.author_family is not None and self.author_family not in KNOWN_MODEL_FAMILIES:
            raise ValueError("author_family must be None or in KNOWN_MODEL_FAMILIES")
        if isinstance(self.snapshot_files_count, bool) or self.snapshot_files_count < 0:
            raise ValueError("snapshot_files_count must be a non-negative integer")
        if isinstance(self.findings_count, bool) or self.findings_count < 0:
            raise ValueError("findings_count must be a non-negative integer")

    @property
    def exit_code(self) -> int:
        return EXIT_ALLOW if self.verdict == "allow" else EXIT_REFUSE

    def to_dict(self) -> dict[str, Any]:
        return {
            "verdict": self.verdict,
            "reason_code": self.reason_code,
            "tree_sha256": self.tree_sha256,
            "reviewer_family": self.reviewer_family,
            "author_family": self.author_family,
            "snapshot_files_count": self.snapshot_files_count,
            "findings_count": self.findings_count,
            "strict_release": self.strict_release,
            "attestation_verified": self.attestation_verified,
            "static_scan_passed": self.static_scan_passed,
            "post_check_verified": self.post_check_verified,
            "diagnostic": self.diagnostic,
        }


# ---------------------------------------------------------------------------
# Strict ASCII / homoglyph-safe model family normalization & CI policy
# ---------------------------------------------------------------------------


def _has_control_chars(text: str) -> bool:
    return any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in text)


def normalize_model_family_strict(model_id: Any) -> str:
    """Normalize a provider/model identifier into its canonical model family.

    Strictly ASCII and homoglyph-safe:
      - Rejects non-strings, non-ASCII code points (Cyrillic/Greek homoglyphs,
        fullwidth characters, zero-width spaces, bidi overrides, combining
        marks), NFKC-mutable inputs, control characters, oversized strings,
        empty inputs, unrecognized models, and ambiguous multi-family strings.
      - Returns `"unknown"` on ANY rejected or unrecognized input (fail closed).
    """
    if not isinstance(model_id, str):
        return "unknown"
    if not model_id or len(model_id) > MAX_MODEL_ID_CHARS:
        return "unknown"
    if not model_id.isascii() or _has_control_chars(model_id):
        return "unknown"
    if unicodedata.normalize("NFKC", model_id) != model_id:
        return "unknown"
    cleaned = model_id.strip(" ").lower()
    if not cleaned or not _STRICT_ASCII_MODEL_RE.fullmatch(cleaned):
        return "unknown"

    raw_tokens = [tok for tok in re.split(r"[/:\s._@-]+", cleaned) if tok]
    if not raw_tokens:
        return "unknown"

    matched_families: set[str] = set()
    for tok in raw_tokens:
        if tok in _NEUTRAL_GATEWAY_PREFIXES:
            continue
        fam = _FAMILY_EXACT_TOKENS.get(tok)
        if fam is not None:
            matched_families.add(fam)
            continue
        for pat, prefix_fam in _FAMILY_PREFIX_PATTERNS:
            if pat.match(tok):
                matched_families.add(prefix_fam)
                break

    if len(matched_families) == 1:
        return next(iter(matched_families))
    return "unknown"


def validate_ci_reviewer_policy(policy: Any) -> CiReviewerPolicy:
    """Validate CI-fixed reviewer and attestation trust policy fail-closed."""
    if not isinstance(policy, CiReviewerPolicy):
        raise DbImportGateError("db_ci_policy_invalid")
    if not isinstance(policy.strict_release, bool) or not policy.strict_release:
        raise DbImportGateError("db_ci_policy_invalid")
    if not isinstance(policy.require_cross_family, bool) or not policy.require_cross_family:
        raise DbImportGateError("db_ci_policy_invalid")
    if (
        isinstance(policy.max_future_skew_seconds, bool)
        or not isinstance(policy.max_future_skew_seconds, int)
        or policy.max_future_skew_seconds < 0
        or policy.max_future_skew_seconds > 86_400
    ):
        raise DbImportGateError("db_ci_policy_invalid")
    if (
        isinstance(policy.max_verdict_ttl_seconds, bool)
        or not isinstance(policy.max_verdict_ttl_seconds, int)
        or policy.max_verdict_ttl_seconds <= 0
        or policy.max_verdict_ttl_seconds > 86_400 * 365
    ):
        raise DbImportGateError("db_ci_policy_invalid")

    allowed = policy.allowed_reviewer_families
    if not isinstance(allowed, (frozenset, set, tuple, list)) or not allowed:
        raise DbImportGateError("db_ci_policy_invalid")
    normalized_allowed: set[str] = set()
    for entry in allowed:
        if not isinstance(entry, str) or not entry.isascii() or _has_control_chars(entry):
            raise DbImportGateError("db_ci_policy_invalid")
        fam = normalize_model_family_strict(entry)
        if fam == "unknown" or entry != fam or fam not in KNOWN_MODEL_FAMILIES:
            raise DbImportGateError("db_ci_policy_invalid")
        normalized_allowed.add(fam)

    raw_keys = policy.trusted_attestation_keys
    if (
        not isinstance(raw_keys, (frozenset, set, tuple, list))
        or not raw_keys
        or len(raw_keys) > MAX_TRUST_ROOT_KEYS
    ):
        raise DbImportGateError("db_ci_policy_invalid")
    normalized_keys: set[str] = set()
    for key_id in raw_keys:
        try:
            parse_ed25519_public_key(key_id, label="trusted_attestation_key")
        except Ed25519VerificationError:
            raise DbImportGateError("db_ci_policy_invalid") from None
        assert isinstance(key_id, str)
        normalized_keys.add(key_id)

    normalized_issuers: frozenset[str] | None = None
    raw_issuers = policy.allowed_attestation_issuers
    if raw_issuers is not None:
        if not isinstance(raw_issuers, (frozenset, set, tuple, list)) or not raw_issuers:
            raise DbImportGateError("db_ci_policy_invalid")
        issuer_set: set[str] = set()
        for issuer in raw_issuers:
            if not isinstance(issuer, str) or not ISSUER_RE.match(issuer):
                raise DbImportGateError("db_ci_policy_invalid")
            issuer_set.add(issuer)
        normalized_issuers = frozenset(issuer_set)

    return CiReviewerPolicy(
        allowed_reviewer_families=frozenset(normalized_allowed),
        trusted_attestation_keys=frozenset(normalized_keys),
        require_cross_family=True,
        strict_release=True,
        max_future_skew_seconds=policy.max_future_skew_seconds,
        max_verdict_ttl_seconds=policy.max_verdict_ttl_seconds,
        allowed_attestation_issuers=normalized_issuers,
    )


# ---------------------------------------------------------------------------
# Immutable recipe snapshot & deterministic SHA-256 tree digest (zero TOCTOU)
# ---------------------------------------------------------------------------


def _validate_confined_relpath(relpath: str) -> str:
    if (
        not isinstance(relpath, str)
        or not relpath
        or relpath.startswith("/")
        or "\\" in relpath
        or "\x00" in relpath
        or _has_control_chars(relpath)
    ):
        raise DbImportGateError("db_snapshot_path_traversal_refused")
    parts = relpath.split("/")
    if any(p in ("", ".", "..") for p in parts):
        raise DbImportGateError("db_snapshot_path_traversal_refused")
    return "/".join(parts)


def _git_blob_digest(raw: bytes, hash_fn: Callable[[bytes], Any]) -> bytes:
    header = f"blob {len(raw)}\x00".encode("ascii")
    return hash_fn(header + raw).digest()


def _git_tree_digest(entries: list[tuple[bytes, bytes, bytes]], hash_fn: Callable[[bytes], Any]) -> bytes:
    # Git tree entry sort key: directories sort as if suffixed with '/'.
    ordered = sorted(
        entries,
        key=lambda item: item[1] + (b"/" if item[0] == b"40000" else b""),
    )
    body = b"".join(mode + b" " + name + b"\x00" + digest for mode, name, digest in ordered)
    header = f"tree {len(body)}\x00".encode("ascii")
    return hash_fn(header + body).digest()


def _canonical_tree_sha256(files: Mapping[str, str], dirs: set[str] | frozenset[str]) -> str:
    """Canonical RFC 8785 SHA-256 tree pin matching `release_job_a._tree_digest`."""
    payload = rfc8785.dumps({"dirs": sorted(dirs), "files": dict(files)})
    return "sha256:" + hashlib.sha256(payload).hexdigest()


def _open_recipe_root_fd(recipe_dir: Path) -> int:
    raw_s = os.fspath(recipe_dir)
    if not raw_s or "\x00" in raw_s:
        raise DbImportGateError("db_snapshot_path_traversal_refused")
    try:
        st = os.lstat(raw_s)
    except OSError:
        raise DbImportGateError("db_recipe_dir_invalid") from None
    if stat.S_ISLNK(st.st_mode):
        raise DbImportGateError("db_snapshot_symlink_refused")
    if not stat.S_ISDIR(st.st_mode):
        raise DbImportGateError("db_recipe_dir_invalid")
    try:
        return os.open(raw_s, _DIR_FLAGS)
    except OSError:
        raise DbImportGateError("db_recipe_dir_invalid") from None


def _walk_tree_fd(
    root_fd: int,
    *,
    copy_fd: int | None,
    skip_git: bool,
    collect_bytes: bool,
    verify_readonly_modes: bool = False,
) -> tuple[dict[str, str], set[str], int, dict[str, bytes], str, str]:
    """Walk `root_fd` via pinned `O_NOFOLLOW | O_NONBLOCK` descriptors.

    When `copy_fd` is provided, creates snapshot files with mode `0400` and
    seals each subdirectory via `os.fchmod(sub_out, 0o500)` directly on its
    open descriptor after processing its children (never rebuilding long paths).
    When `verify_readonly_modes` is True, enforces exact `0500` directory modes
    (including `root_fd`) and `0400` file modes on the open descriptors.

    Returns `(file_sha256s, dirs, total_bytes, raw_files, git_tree_sha1, git_tree_sha256)`.
    """
    file_digests: dict[str, str] = {}
    dirs: set[str] = set()
    raw_files: dict[str, bytes] = {}
    counters = {"entries": 0, "bytes": 0}

    if verify_readonly_modes:
        try:
            root_st = os.fstat(root_fd)
        except OSError:
            raise DbImportGateError("db_midflight_tree_mutation") from None
        if not stat.S_ISDIR(root_st.st_mode) or stat.S_IMODE(root_st.st_mode) != 0o500:
            raise DbImportGateError("db_midflight_tree_mutation")

    def walk(dir_fd: int, out_fd: int | None, prefix: str, depth: int) -> tuple[bytes, bytes]:
        if depth > MAX_SNAPSHOT_DEPTH:
            raise DbImportGateError("db_snapshot_budget_exceeded")
        dup_fd = os.dup(dir_fd)
        git_entries_sha1: list[tuple[bytes, bytes, bytes]] = []
        git_entries_sha256: list[tuple[bytes, bytes, bytes]] = []
        try:
            with os.scandir(dup_fd) as it:
                for entry in it:
                    name = entry.name
                    counters["entries"] += 1
                    if counters["entries"] > MAX_SNAPSHOT_ENTRIES:
                        raise DbImportGateError("db_snapshot_budget_exceeded")
                    if (
                        name in (".", "..")
                        or "/" in name
                        or "\\" in name
                        or "\x00" in name
                        or _has_control_chars(name)
                    ):
                        raise DbImportGateError("db_snapshot_path_traversal_refused")
                    try:
                        name_b = name.encode("utf-8")
                    except UnicodeEncodeError:
                        raise DbImportGateError("db_snapshot_path_traversal_refused") from None
                    if len(name_b) > MAX_COMPONENT_BYTES:
                        raise DbImportGateError("db_snapshot_budget_exceeded")

                    if skip_git and depth == 0 and name in SITE_TREE_SKIP_ROOT_NAMES:
                        continue

                    rel = f"{prefix}/{name}" if prefix else name
                    try:
                        st = entry.stat(follow_symlinks=False)
                    except OSError:
                        raise DbImportGateError("db_snapshot_io_error") from None

                    if stat.S_ISLNK(st.st_mode):
                        raise DbImportGateError("db_snapshot_symlink_refused")

                    if stat.S_ISDIR(st.st_mode):
                        try:
                            sub_fd = os.open(name, _DIR_FLAGS, dir_fd=dir_fd)
                        except OSError:
                            raise DbImportGateError("db_snapshot_io_error") from None
                        sub_out: int | None = None
                        try:
                            if verify_readonly_modes:
                                sub_st = os.fstat(sub_fd)
                                if (
                                    not stat.S_ISDIR(sub_st.st_mode)
                                    or stat.S_IMODE(sub_st.st_mode) != 0o500
                                ):
                                    raise DbImportGateError("db_midflight_tree_mutation")
                            if out_fd is not None:
                                os.mkdir(name, 0o700, dir_fd=out_fd)
                                sub_out = os.open(name, _DIR_FLAGS, dir_fd=out_fd)
                                os.fchmod(sub_out, 0o700)
                            dirs.add(rel)
                            sub_sha1, sub_sha256 = walk(sub_fd, sub_out, rel, depth + 1)
                            if sub_out is not None:
                                os.fchmod(sub_out, 0o500)
                            git_entries_sha1.append((b"40000", name_b, sub_sha1))
                            git_entries_sha256.append((b"40000", name_b, sub_sha256))
                        finally:
                            if sub_out is not None:
                                os.close(sub_out)
                            os.close(sub_fd)
                        continue

                    if not stat.S_ISREG(st.st_mode):
                        raise DbImportGateError("db_snapshot_special_file_refused")

                    if name in FORBIDDEN_RECIPE_FILENAMES:
                        raise DbImportGateError("db_snapshot_forbidden_flake_refused")

                    try:
                        fd = os.open(name, _FILE_FLAGS, dir_fd=dir_fd)
                    except OSError:
                        raise DbImportGateError("db_snapshot_io_error") from None
                    try:
                        fst = os.fstat(fd)
                        if not stat.S_ISREG(fst.st_mode):
                            raise DbImportGateError("db_snapshot_special_file_refused")
                        if verify_readonly_modes and stat.S_IMODE(fst.st_mode) != 0o400:
                            raise DbImportGateError("db_midflight_tree_mutation")
                        if fst.st_size > MAX_SNAPSHOT_FILE_BYTES:
                            raise DbImportGateError("db_snapshot_budget_exceeded")

                        out_file = -1
                        if out_fd is not None:
                            out_file = os.open(
                                name,
                                (
                                    os.O_WRONLY
                                    | os.O_CREAT
                                    | os.O_EXCL
                                    | getattr(os, "O_NOFOLLOW", 0)
                                    | getattr(os, "O_CLOEXEC", 0)
                                ),
                                0o400,
                                dir_fd=out_fd,
                            )
                        try:
                            digest = hashlib.sha256()
                            chunks: list[bytes] = []
                            file_bytes = 0
                            while True:
                                chunk = os.read(fd, 65536)
                                if not chunk:
                                    break
                                file_bytes += len(chunk)
                                if file_bytes > MAX_SNAPSHOT_FILE_BYTES:
                                    raise DbImportGateError("db_snapshot_budget_exceeded")
                                counters["bytes"] += len(chunk)
                                if counters["bytes"] > MAX_SNAPSHOT_TOTAL_BYTES:
                                    raise DbImportGateError("db_snapshot_budget_exceeded")
                                digest.update(chunk)
                                chunks.append(chunk)
                                if out_file >= 0:
                                    view = memoryview(chunk)
                                    while view:
                                        view = view[os.write(out_file, view) :]
                            if out_file >= 0:
                                os.fchmod(out_file, 0o400)
                        finally:
                            if out_file >= 0:
                                os.close(out_file)

                        raw = b"".join(chunks)
                        is_exec = bool(fst.st_mode & stat.S_IXUSR)
                        mode_b = b"100755" if is_exec else b"100644"
                        git_entries_sha1.append((mode_b, name_b, _git_blob_digest(raw, hashlib.sha1)))
                        git_entries_sha256.append((mode_b, name_b, _git_blob_digest(raw, hashlib.sha256)))
                        file_digests[rel] = "sha256:" + digest.hexdigest()
                        if collect_bytes:
                            raw_files[rel] = raw
                    finally:
                        os.close(fd)
        finally:
            os.close(dup_fd)

        return (
            _git_tree_digest(git_entries_sha1, hashlib.sha1),
            _git_tree_digest(git_entries_sha256, hashlib.sha256),
        )

    try:
        tree_sha1_b, tree_sha256_b = walk(root_fd, copy_fd, "", 0)
    except DbImportGateError:
        raise
    except OSError:
        raise DbImportGateError("db_snapshot_io_error") from None

    return file_digests, dirs, counters["bytes"], raw_files, tree_sha1_b.hex(), tree_sha256_b.hex()


def _safe_clear_dir_fd(dir_fd: int) -> None:
    """Recursively empty a verified directory fd without following symlinks or building long paths."""
    st = os.fstat(dir_fd)
    if not stat.S_ISDIR(st.st_mode):
        raise OSError(errno.ENOTDIR, "not a directory")
    os.fchmod(dir_fd, 0o700)

    entries: list[tuple[str, bool]] = []
    dup_fd = os.dup(dir_fd)
    try:
        with os.scandir(dup_fd) as it:
            for entry in it:
                try:
                    est = entry.stat(follow_symlinks=False)
                except FileNotFoundError:
                    continue
                entries.append((entry.name, stat.S_ISDIR(est.st_mode)))
    finally:
        os.close(dup_fd)

    for name, is_dir in entries:
        if is_dir:
            try:
                child_fd = os.open(name, _DIR_FLAGS, dir_fd=dir_fd)
            except FileNotFoundError:
                continue
            except OSError as exc:
                if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                    # Entry became a symlink or non-directory; unlink entry without touching target.
                    with suppress(FileNotFoundError):
                        os.unlink(name, dir_fd=dir_fd)
                    continue
                raise
            try:
                _safe_clear_dir_fd(child_fd)
            finally:
                os.close(child_fd)
            with suppress(FileNotFoundError):
                os.rmdir(name, dir_fd=dir_fd)
        else:
            with suppress(FileNotFoundError):
                os.unlink(name, dir_fd=dir_fd)


def _cleanup_snapshot_dir(parent_tmp: Path, *, strict: bool = True) -> None:
    """Symlink-safe, descriptor-relative removal of a private temp snapshot directory."""
    try:
        raw_parent = os.fspath(parent_tmp)
        try:
            pfd = os.open(raw_parent, _DIR_FLAGS)
        except FileNotFoundError:
            return
        except OSError as exc:
            if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                with suppress(FileNotFoundError):
                    os.unlink(raw_parent)
                return
            raise
        try:
            _safe_clear_dir_fd(pfd)
        finally:
            os.close(pfd)
        with suppress(FileNotFoundError):
            os.rmdir(raw_parent)
    except OSError:
        if strict:
            raise DbImportGateError("db_snapshot_io_error") from None


def compute_recipe_tree_sha256(recipe_dir: Path, *, skip_git: bool = True) -> str:
    """Compute the deterministic canonical `sha256:<64-hex>` tree digest for `recipe_dir`."""
    root_fd = _open_recipe_root_fd(recipe_dir)
    try:
        files, dirs, _, _, _, _ = _walk_tree_fd(
            root_fd, copy_fd=None, skip_git=skip_git, collect_bytes=False
        )
    finally:
        os.close(root_fd)
    return _canonical_tree_sha256(files, dirs)


def snapshot_recipe_dir(
    recipe_dir: Path,
    *,
    entry_relpath: str | None = None,
    skip_git: bool = True,
) -> RecipeSnapshot:
    """Snapshot `recipe_dir` into a private read-only (`0500`/`0400`) digest-verified copy.

    Caller MUST invoke `snapshot.cleanup()` (or use `immutable_recipe_snapshot`).
    """
    norm_entry: str | None = None
    if entry_relpath is not None:
        norm_entry = _validate_confined_relpath(entry_relpath)

    src_fd = _open_recipe_root_fd(recipe_dir)
    parent_tmp: Path | None = None
    snap_fd = -1
    ok = False
    try:
        parent_tmp = Path(tempfile.mkdtemp(prefix="tendcf-db-snap-"))
        os.chmod(parent_tmp, 0o700)
        snap_root = parent_tmp / "tree"
        snap_root.mkdir(mode=0o700)
        snap_fd = os.open(os.fspath(snap_root), _DIR_FLAGS)
        os.fchmod(snap_fd, 0o700)
        files, dirs, total_bytes, raw_files, git_sha1, git_sha256 = _walk_tree_fd(
            src_fd, copy_fd=snap_fd, skip_git=skip_git, collect_bytes=True
        )
        if norm_entry is not None and norm_entry not in files:
            raise DbImportGateError("db_snapshot_entry_missing")
        os.fchmod(snap_fd, 0o500)
        snap = RecipeSnapshot(
            root=snap_root,
            tree_sha256=_canonical_tree_sha256(files, dirs),
            git_tree_sha1=git_sha1,
            git_tree_sha256=git_sha256,
            file_digests=dict(sorted(files.items())),
            dirs=tuple(sorted(dirs)),
            total_bytes=total_bytes,
            _raw_files=raw_files,
            _parent_tmp=parent_tmp,
        )
        # Immediate pre-check verification of the sealed read-only snapshot.
        snap.verify_snapshot()
        ok = True
        return snap
    except DbImportGateError:
        raise
    except OSError:
        raise DbImportGateError("db_snapshot_io_error") from None
    finally:
        if snap_fd >= 0:
            os.close(snap_fd)
        os.close(src_fd)
        if not ok and parent_tmp is not None:
            _cleanup_snapshot_dir(parent_tmp, strict=False)


@contextlib.contextmanager
def immutable_recipe_snapshot(
    recipe_dir: Path,
    *,
    entry_relpath: str | None = None,
    skip_git: bool = True,
) -> Iterator[RecipeSnapshot]:
    """Context manager yielding a sealed read-only `RecipeSnapshot` and cleaning it up."""
    snap = snapshot_recipe_dir(recipe_dir, entry_relpath=entry_relpath, skip_git=skip_git)
    exc_raised = False
    try:
        yield snap
    except BaseException:
        exc_raised = True
        raise
    finally:
        snap.cleanup(strict=not exc_raised)


# ---------------------------------------------------------------------------
# Strict JSON parsing, timestamp freshness, and verdict validation
# ---------------------------------------------------------------------------


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise ValueError(f"duplicate JSON key refused: {key!r}")
        out[key] = value
    return out


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"non-standard JSON constant refused: {token!r}")


def _check_json_depth_and_nodes(value: Any) -> None:
    stack: list[tuple[Any, int]] = [(value, 0)]
    nodes = 0
    while stack:
        current, depth = stack.pop()
        if depth > MAX_JSON_NESTING_DEPTH:
            raise DbImportGateError("db_verdict_json_malformed")
        nodes += 1
        if nodes > MAX_JSON_NODES:
            raise DbImportGateError("db_verdict_json_malformed")
        if isinstance(current, float) and not math.isfinite(current):
            raise DbImportGateError("db_verdict_json_malformed")
        if isinstance(current, Mapping):
            next_depth = depth + 1
            for k, v in current.items():
                if not isinstance(k, str):
                    raise DbImportGateError("db_verdict_json_malformed")
                stack.append((k, next_depth))
                stack.append((v, next_depth))
        elif isinstance(current, list):
            next_depth = depth + 1
            for item in current:
                stack.append((item, next_depth))


def parse_strict_verdict_json(raw_bytes: bytes) -> dict[str, Any]:
    """Parse raw UTF-8 JSON bytes strictly (rejecting duplicate keys, NaN/Infinity, deep/oversized inputs)."""
    if not isinstance(raw_bytes, (bytes, bytearray)) or not raw_bytes:
        raise DbImportGateError("db_verdict_json_malformed")
    if len(raw_bytes) > MAX_VERDICT_BYTES:
        raise DbImportGateError("db_verdict_file_invalid")
    try:
        text = bytes(raw_bytes).decode("utf-8")
    except UnicodeDecodeError:
        raise DbImportGateError("db_verdict_json_malformed") from None
    try:
        parsed = json.loads(
            text,
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=_reject_json_constant,
        )
    except (json.JSONDecodeError, ValueError, RecursionError):
        raise DbImportGateError("db_verdict_json_malformed") from None
    if not isinstance(parsed, dict):
        raise DbImportGateError("db_verdict_json_malformed")
    _check_json_depth_and_nodes(parsed)
    return parsed


def _load_verdict_bytes_pinned(verdict_path: Path) -> bytes:
    raw_s = os.fspath(verdict_path)
    if not raw_s or "\x00" in raw_s:
        raise DbImportGateError("db_verdict_file_invalid")
    p = Path(verdict_path)
    if p.name in ("", ".", ".."):
        raise DbImportGateError("db_verdict_file_invalid")
    parent = p.parent if str(p.parent) else Path(".")
    try:
        parent_fd, resolved = open_trusted_dir_fd(parent, label="verdict directory")
    except LockfileError:
        raise DbImportGateError("db_verdict_file_invalid") from None
    try:
        return read_regular_file_from_dir_fd(
            parent_fd,
            p.name,
            display_path=resolved / p.name,
            max_bytes=MAX_VERDICT_BYTES,
            label="import verdict",
        )
    except LockfileError:
        raise DbImportGateError("db_verdict_file_invalid") from None
    finally:
        os.close(parent_fd)


def parse_rfc3339_utc(value: Any) -> datetime.datetime:
    """Parse a strict RFC 3339 UTC timestamp (`YYYY-MM-DDTHH:MM:SSZ`) or aware `datetime`."""
    if isinstance(value, datetime.datetime):
        if value.tzinfo is None or value.utcoffset() is None:
            raise DbImportGateError("db_verdict_timestamp_invalid")
        return value.astimezone(datetime.timezone.utc)
    if not isinstance(value, str) or not RFC3339_UTC_RE.match(value):
        raise DbImportGateError("db_verdict_timestamp_invalid")
    try:
        return datetime.datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(
            tzinfo=datetime.timezone.utc
        )
    except ValueError:
        raise DbImportGateError("db_verdict_timestamp_invalid") from None


def verify_verdict_freshness(
    issued_utc: Any,
    expires_utc: Any,
    *,
    now_utc: datetime.datetime | str,
    max_future_skew_seconds: int = DEFAULT_MAX_FUTURE_SKEW_SECONDS,
    max_verdict_ttl_seconds: int = DEFAULT_MAX_VERDICT_TTL_SECONDS,
) -> None:
    """Enforce verdict timestamp validity, TTL ceiling, skew bound, and expiration."""
    now_dt = parse_rfc3339_utc(now_utc)
    issued_dt = parse_rfc3339_utc(issued_utc)
    expires_dt = parse_rfc3339_utc(expires_utc)

    ttl_seconds = (expires_dt - issued_dt).total_seconds()
    if ttl_seconds <= 0 or ttl_seconds > max_verdict_ttl_seconds:
        raise DbImportGateError("db_verdict_timestamp_invalid")

    if (issued_dt - now_dt) > datetime.timedelta(seconds=max_future_skew_seconds):
        raise DbImportGateError("db_verdict_future_skewed")

    if now_dt >= expires_dt:
        raise DbImportGateError("db_verdict_expired")


def canonical_verdict_signing_bytes(data: Mapping[str, Any]) -> bytes:
    """Return domain-separated RFC 8785 JCS bytes covered by the CI Ed25519 signature.

    Covers the entire verdict object with ONLY `attestation.signature` removed,
    prefixed by `VERDICT_SIGNING_DOMAIN` (`b"tendcf-db-import-verdict-v1\\x00"`)
    to prevent cross-protocol signature replay.
    """
    if not isinstance(data, Mapping):
        raise DbImportGateError("db_verdict_schema_invalid")
    raw_att = data.get("attestation")
    if not isinstance(raw_att, Mapping):
        raise DbImportGateError("db_attestation_unauthenticated")
    unsigned_doc: dict[str, Any] = dict(data)
    unsigned_att: dict[str, Any] = {k: v for k, v in raw_att.items() if k != "signature"}
    unsigned_doc["attestation"] = unsigned_att
    try:
        jcs_bytes = rfc8785.dumps(unsigned_doc)
    except Exception:  # noqa: BLE001
        raise DbImportGateError("db_attestation_unauthenticated") from None
    return VERDICT_SIGNING_DOMAIN + jcs_bytes


def verify_verdict_attestation(
    data: Mapping[str, Any],
    *,
    trusted_attestation_keys: Collection[str],
    expected_run_id: str | None = None,
    allowed_issuers: Collection[str] | None = None,
) -> str:
    """Cryptographically authenticate a `ci-attested` verdict via strict RFC 8032 Ed25519.

    Verifies:
      - `trusted_attestation_keys` is non-empty and contains only valid canonical Ed25519 keys.
      - `attestation.mode == "ci-attested"`, `attestation_kind == "db-import-verdict"`,
        and `sig_alg == "ed25519"`.
      - `attestation.signer` is a valid non-small-order Ed25519 public key enrolled in
        `trusted_attestation_keys` (constant-time comparison).
      - Optional `expected_run_id` matches `attestation.run_id` (constant-time).
      - Optional `allowed_issuers` contains `attestation.issuer` (constant-time).
      - `attestation.signature` verifies under strict cofactorless Ed25519 over
        `canonical_verdict_signing_bytes(data)`.

    Returns the verified enrolled `signer` key_id. Fails closed with `DbImportGateError`.
    """
    if (
        not isinstance(trusted_attestation_keys, (frozenset, set, tuple, list))
        or not trusted_attestation_keys
        or len(trusted_attestation_keys) > MAX_TRUST_ROOT_KEYS
    ):
        raise DbImportGateError("db_ci_policy_invalid")
    validated_keys: list[str] = []
    for key_id in trusted_attestation_keys:
        try:
            parse_ed25519_public_key(key_id, label="trusted_attestation_key")
        except Ed25519VerificationError:
            raise DbImportGateError("db_ci_policy_invalid") from None
        assert isinstance(key_id, str)
        validated_keys.append(key_id)

    if expected_run_id is not None and (
        not isinstance(expected_run_id, str) or not RUN_ID_RE.match(expected_run_id)
    ):
        raise DbImportGateError("db_ci_policy_invalid")

    validated_issuers: list[str] | None = None
    if allowed_issuers is not None:
        if not isinstance(allowed_issuers, (frozenset, set, tuple, list)) or not allowed_issuers:
            raise DbImportGateError("db_ci_policy_invalid")
        validated_issuers = []
        for iss in allowed_issuers:
            if not isinstance(iss, str) or not ISSUER_RE.match(iss):
                raise DbImportGateError("db_ci_policy_invalid")
            validated_issuers.append(iss)

    if not isinstance(data, Mapping):
        raise DbImportGateError("db_attestation_unauthenticated")
    raw_att = data.get("attestation")
    if not isinstance(raw_att, Mapping):
        raise DbImportGateError("db_attestation_unauthenticated")

    if raw_att.get("mode") != "ci-attested":
        raise DbImportGateError("db_attestation_unauthenticated")
    att_kind = raw_att.get("attestation_kind")
    if not isinstance(att_kind, str) or not hmac.compare_digest(
        att_kind.encode("utf-8"), VERDICT_ATTESTATION_KIND.encode("utf-8")
    ):
        raise DbImportGateError("db_attestation_unauthenticated")
    if raw_att.get("sig_alg") != "ed25519":
        raise DbImportGateError("db_attestation_unauthenticated")

    att_issuer = raw_att.get("issuer")
    att_run_id = raw_att.get("run_id")
    if not isinstance(att_issuer, str) or not ISSUER_RE.match(att_issuer):
        raise DbImportGateError("db_attestation_unauthenticated")
    if not isinstance(att_run_id, str) or not RUN_ID_RE.match(att_run_id):
        raise DbImportGateError("db_attestation_unauthenticated")

    if expected_run_id is not None and not hmac.compare_digest(
        att_run_id.encode("ascii"), expected_run_id.encode("ascii")
    ):
        raise DbImportGateError("db_attestation_unauthenticated")

    if validated_issuers is not None:
        issuer_b = att_issuer.encode("ascii")
        if not any(hmac.compare_digest(issuer_b, cand.encode("ascii")) for cand in validated_issuers):
            raise DbImportGateError("db_attestation_unauthenticated")

    signer = raw_att.get("signer")
    signature = raw_att.get("signature")
    try:
        parse_ed25519_public_key(signer, label="verdict attestation signer")
        parse_ed25519_signature(signature, label="verdict attestation signature")
    except Ed25519VerificationError:
        raise DbImportGateError("db_attestation_unauthenticated") from None
    assert isinstance(signer, str)
    assert isinstance(signature, str)

    signer_b = signer.encode("ascii")
    if not any(hmac.compare_digest(signer_b, cand.encode("ascii")) for cand in validated_keys):
        raise DbImportGateError("db_attestation_unauthenticated")

    signing_bytes = canonical_verdict_signing_bytes(data)
    try:
        verify_ed25519_signature(signer, signing_bytes, signature, label="db-import-verdict")
    except Ed25519VerificationError:
        raise DbImportGateError("db_attestation_unauthenticated") from None
    return signer


def _validate_nonempty_line(value: Any, *, max_len: int = MAX_SUMMARY_CHARS) -> str:
    if (
        not isinstance(value, str)
        or not value.strip()
        or len(value) > max_len
        or _has_control_chars(value)
    ):
        raise DbImportGateError("db_verdict_schema_invalid")
    return value


def parse_verdict_record(
    data: Mapping[str, Any],
    *,
    strict_release: bool = True,
) -> ParsedImportVerdict:
    """Validate a strict D-b CI import verdict dictionary against the closed schema."""
    if not isinstance(data, Mapping):
        raise DbImportGateError("db_verdict_schema_invalid")
    _check_json_depth_and_nodes(data)

    top_keys = set(data.keys())

    # 1. Detect author-controlled reviewer override attempts first (distinct L6 code).
    if top_keys & _FORBIDDEN_OVERRIDE_KEYS:
        raise DbImportGateError("db_reviewer_override_forbidden")
    raw_ai_pre = data.get("ai_review")
    if isinstance(raw_ai_pre, Mapping) and (set(raw_ai_pre.keys()) & _FORBIDDEN_OVERRIDE_KEYS):
        raise DbImportGateError("db_reviewer_override_forbidden")

    # 2. Enforce closed top-level key set (unknown fields refused).
    if top_keys - _ALLOWED_VERDICT_TOP_KEYS:
        raise DbImportGateError("db_verdict_schema_invalid")

    # 3. Validate frontend early (Guix/Guile unconditionally refused).
    if "frontend" not in data:
        raise DbImportGateError("db_verdict_schema_invalid")
    frontend = data["frontend"]
    if not isinstance(frontend, str) or frontend != "nix":
        raise DbImportGateError("db_frontend_unsupported")

    # 4. Schema version pin.
    sv = data.get("schema_version")
    if isinstance(sv, bool) or not isinstance(sv, int) or sv != GATE_SCHEMA_VERSION:
        raise DbImportGateError("db_verdict_schema_invalid")

    # 5. Validate ai_review and detect --human-ack / without_ai_mode / local_override / unattested
    #    early so strict-release bypass attempts always report `db_human_ack_forbidden_in_release`.
    raw_ai = data.get("ai_review")
    if not isinstance(raw_ai, Mapping):
        raise DbImportGateError("db_verdict_schema_invalid")
    if set(raw_ai.keys()) != _ALLOWED_AI_REVIEW_KEYS:
        raise DbImportGateError("db_verdict_schema_invalid")

    ai_status = raw_ai["status"]
    ai_reviewer = raw_ai["reviewer"]
    ai_summary = _validate_nonempty_line(raw_ai["summary"])
    ai_wmode = raw_ai["without_ai_mode"]
    ai_ack = raw_ai["human_ack"]

    if ai_status not in ("accept", "reject", "unavailable"):
        raise DbImportGateError("db_verdict_schema_invalid")
    if not isinstance(ai_ack, bool):
        raise DbImportGateError("db_verdict_schema_invalid")
    if ai_wmode is not None and ai_wmode not in ("require-human-ack", "warn"):
        raise DbImportGateError("db_verdict_schema_invalid")
    if ai_reviewer is not None and (
        not isinstance(ai_reviewer, str)
        or not ai_reviewer
        or len(ai_reviewer) > 256
        or _has_control_chars(ai_reviewer)
    ):
        raise DbImportGateError("db_verdict_schema_invalid")

    local_override = data.get("local_override", False)
    if not isinstance(local_override, bool):
        raise DbImportGateError("db_verdict_schema_invalid")

    raw_ceremony = data.get("ceremony_override")
    has_ceremony = raw_ceremony is not None
    if has_ceremony:
        if not isinstance(raw_ceremony, Mapping) or set(raw_ceremony.keys()) != _ALLOWED_CEREMONY_KEYS:
            raise DbImportGateError("db_verdict_schema_invalid")
        mid = raw_ceremony["marker_id"]
        btree = raw_ceremony["bound_tree"]
        if not isinstance(mid, str) or not MARKER_ID_RE.match(mid):
            raise DbImportGateError("db_verdict_schema_invalid")
        if not isinstance(btree, str) or not (SHA256_PIN_RE.match(btree) or GIT_HASH_RE.match(btree)):
            raise DbImportGateError("db_verdict_schema_invalid")
        _validate_nonempty_line(raw_ceremony["reason"])

    raw_att = data.get("attestation")
    att_crypto_valid = False
    if raw_att is None:
        attestation = VerdictAttestation(mode="unattested")
    else:
        if not isinstance(raw_att, Mapping):
            raise DbImportGateError("db_verdict_schema_invalid")
        att_keys = set(raw_att.keys())
        if att_keys - _ALLOWED_ATTESTATION_KEYS or "mode" not in att_keys:
            raise DbImportGateError("db_verdict_schema_invalid")
        att_mode = raw_att["mode"]
        if att_mode not in ("ci-attested", "local-override", "unattested"):
            raise DbImportGateError("db_verdict_schema_invalid")
        att_issuer = raw_att.get("issuer")
        att_run_id = raw_att.get("run_id")
        att_kind = raw_att.get("attestation_kind")
        att_signer = raw_att.get("signer")
        att_sig_alg = raw_att.get("sig_alg")
        att_signature = raw_att.get("signature")
        if att_mode == "ci-attested":
            if not isinstance(att_issuer, str) or not ISSUER_RE.match(att_issuer):
                raise DbImportGateError("db_verdict_schema_invalid")
            if not isinstance(att_run_id, str) or not RUN_ID_RE.match(att_run_id):
                raise DbImportGateError("db_verdict_schema_invalid")
            if (
                isinstance(att_kind, str)
                and att_kind == VERDICT_ATTESTATION_KIND
                and att_sig_alg == "ed25519"
                and isinstance(att_signer, str)
                and isinstance(att_signature, str)
            ):
                try:
                    parse_ed25519_public_key(att_signer, label="verdict attestation signer")
                    parse_ed25519_signature(att_signature, label="verdict attestation signature")
                except Ed25519VerificationError:
                    att_crypto_valid = False
                else:
                    att_crypto_valid = True
        else:
            if att_issuer is not None and (
                not isinstance(att_issuer, str) or not ISSUER_RE.match(att_issuer)
            ):
                raise DbImportGateError("db_verdict_schema_invalid")
            if att_run_id is not None and (
                not isinstance(att_run_id, str) or not RUN_ID_RE.match(att_run_id)
            ):
                raise DbImportGateError("db_verdict_schema_invalid")
            if att_kind is not None and (
                not isinstance(att_kind, str) or att_kind != VERDICT_ATTESTATION_KIND
            ):
                raise DbImportGateError("db_verdict_schema_invalid")
            if att_sig_alg is not None and att_sig_alg != "ed25519":
                raise DbImportGateError("db_verdict_schema_invalid")
            if att_signer is not None:
                try:
                    parse_ed25519_public_key(att_signer, label="verdict attestation signer")
                except Ed25519VerificationError:
                    raise DbImportGateError("db_verdict_schema_invalid") from None
            if att_signature is not None:
                try:
                    parse_ed25519_signature(att_signature, label="verdict attestation signature")
                except Ed25519VerificationError:
                    raise DbImportGateError("db_verdict_schema_invalid") from None
        attestation = VerdictAttestation(
            mode=att_mode,
            issuer=att_issuer,
            run_id=att_run_id,
            attestation_kind=att_kind,
            signer=att_signer,
            sig_alg=att_sig_alg,
            signature=att_signature,
        )

    # Hard-refuse --human-ack / local-override / without_ai_mode / unattested / ceremony_override
    # in strict release mode (E7/E8).
    if strict_release and (
        ai_ack
        or ai_wmode is not None
        or local_override
        or has_ceremony
        or attestation.mode != "ci-attested"
    ):
        raise DbImportGateError("db_human_ack_forbidden_in_release")

    # Refuse self-asserted `ci-attested` lacking required Ed25519 signature fields.
    if attestation.mode == "ci-attested" and not att_crypto_valid:
        raise DbImportGateError("db_attestation_unauthenticated")

    # Enforce consistency rules from import-verdicts.schema.json for ai_review.
    if ai_status == "unavailable":
        if ai_reviewer is not None or ai_wmode not in ("require-human-ack", "warn"):
            raise DbImportGateError("db_verdict_schema_invalid")
    else:
        if not isinstance(ai_reviewer, str) or not ai_reviewer or ai_wmode is not None or ai_ack:
            raise DbImportGateError("db_verdict_schema_invalid")

    # 6. Validate freshness timestamps (missing or malformed -> db_verdict_timestamp_invalid).
    if "issued_utc" not in data or "expires_utc" not in data:
        raise DbImportGateError("db_verdict_timestamp_invalid")
    issued_utc = data["issued_utc"]
    expires_utc = data["expires_utc"]
    if not isinstance(issued_utc, str) or not isinstance(expires_utc, str):
        raise DbImportGateError("db_verdict_timestamp_invalid")
    parse_rfc3339_utc(issued_utc)
    parse_rfc3339_utc(expires_utc)

    # 7. Remaining required top-level fields.
    if not _REQUIRED_VERDICT_TOP_KEYS.issubset(top_keys):
        raise DbImportGateError("db_verdict_schema_invalid")

    tree_sha256 = data["tree_sha256"]
    if not isinstance(tree_sha256, str) or not SHA256_PIN_RE.match(tree_sha256):
        raise DbImportGateError("db_verdict_schema_invalid")

    raw_scan = data["static_scan"]
    if not isinstance(raw_scan, Mapping) or set(raw_scan.keys()) != _ALLOWED_STATIC_SCAN_KEYS:
        raise DbImportGateError("db_verdict_schema_invalid")
    scan_status = raw_scan["status"]
    if scan_status not in ("pass", "fail"):
        raise DbImportGateError("db_verdict_schema_invalid")
    scanner_ver = raw_scan["scanner_version"]
    if isinstance(scanner_ver, bool) or not isinstance(scanner_ver, int) or scanner_ver != STATIC_SCANNER_VERSION:
        raise DbImportGateError("db_verdict_schema_invalid")
    raw_findings = raw_scan["findings"]
    if not isinstance(raw_findings, list) or len(raw_findings) > _NIX_SCAN.MAX_FINDINGS_PER_SCAN:
        raise DbImportGateError("db_verdict_schema_invalid")
    if scan_status == "pass" and raw_findings:
        raise DbImportGateError("db_verdict_schema_invalid")
    if scan_status == "fail" and not raw_findings:
        raise DbImportGateError("db_verdict_schema_invalid")
    for item in raw_findings:
        if not isinstance(item, Mapping) or set(item.keys()) != _ALLOWED_FINDING_KEYS:
            raise DbImportGateError("db_verdict_schema_invalid")
        _validate_nonempty_line(item["rule"])
        _validate_nonempty_line(item["file"])
        _validate_nonempty_line(item["detail"])
        ln = item["line"]
        if isinstance(ln, bool) or not isinstance(ln, int) or ln < 1 or ln > 10_000_000:
            raise DbImportGateError("db_verdict_schema_invalid")

    # Optional fields.
    author_model = data.get("author_model")
    if author_model is not None and (
        not isinstance(author_model, str)
        or not author_model
        or len(author_model) > MAX_MODEL_ID_CHARS
        or _has_control_chars(author_model)
    ):
        raise DbImportGateError("db_verdict_schema_invalid")

    declared_rev_family = data.get("reviewer_family")
    if declared_rev_family is not None and (
        not isinstance(declared_rev_family, str)
        or not declared_rev_family
        or len(declared_rev_family) > MAX_MODEL_ID_CHARS
        or _has_control_chars(declared_rev_family)
    ):
        raise DbImportGateError("db_verdict_schema_invalid")

    input_name = data.get("input_name")
    if input_name is not None and (not isinstance(input_name, str) or not INPUT_SLUG_RE.match(input_name)):
        raise DbImportGateError("db_verdict_schema_invalid")

    namespace = data.get("namespace")
    if namespace is not None and (not isinstance(namespace, str) or not INPUT_SLUG_RE.match(namespace)):
        raise DbImportGateError("db_verdict_schema_invalid")

    lock_tree_rev = data.get("lock_tree_rev")
    if lock_tree_rev is not None and (
        not isinstance(lock_tree_rev, str) or not GIT_HASH_RE.match(lock_tree_rev)
    ):
        raise DbImportGateError("db_verdict_schema_invalid")

    return ParsedImportVerdict(
        schema_version=sv,
        frontend=frontend,
        tree_sha256=tree_sha256,
        static_scan_status=scan_status,
        scanner_version=scanner_ver,
        static_scan_findings_count=len(raw_findings),
        ai_review=VerdictAIReview(
            status=ai_status,
            reviewer=ai_reviewer,
            summary=ai_summary,
            without_ai_mode=ai_wmode,
            human_ack=ai_ack,
        ),
        issued_utc=issued_utc,
        expires_utc=expires_utc,
        attestation=attestation,
        author_model=author_model,
        declared_reviewer_family=declared_rev_family,
        local_override=local_override,
        has_ceremony_override=has_ceremony,
        input_name=input_name,
        namespace=namespace,
        lock_tree_rev=lock_tree_rev,
    )


# ---------------------------------------------------------------------------
# Main strict D-b CI import-boundary gate evaluation
# ---------------------------------------------------------------------------


def _refuse(
    reason_code: str,
    *,
    tree_sha256: str | None = None,
    reviewer_family: str | None = None,
    author_family: str | None = None,
    snapshot_files_count: int = 0,
    attestation_verified: bool = False,
    static_scan_passed: bool = False,
    post_check_verified: bool = False,
    findings_count: int = 0,
) -> DbGateDecision:
    return DbGateDecision(
        verdict="refuse",
        reason_code=reason_code,
        tree_sha256=tree_sha256,
        reviewer_family=reviewer_family if reviewer_family in KNOWN_MODEL_FAMILIES else None,
        author_family=author_family if author_family in KNOWN_MODEL_FAMILIES else None,
        snapshot_files_count=snapshot_files_count,
        diagnostic=_L6_DIAGNOSTICS[reason_code],
        strict_release=True,
        attestation_verified=attestation_verified,
        static_scan_passed=static_scan_passed,
        post_check_verified=post_check_verified,
        findings_count=findings_count,
    )


def evaluate_db_import_gate(
    recipe_dir: Path,
    *,
    policy: CiReviewerPolicy,
    now_utc: datetime.datetime | str,
    verdict_path: Path | None = None,
    verdict_bytes: bytes | None = None,
    verdict_data: Mapping[str, Any] | None = None,
    author_model: str | None = None,
    author_reviewer_override: str | None = None,
    human_ack: bool = False,
    local_override: bool = False,
    entry_relpath: str | None = None,
    expected_tree_sha256: str | None = None,
    expected_run_id: str | None = None,
    locked_input: LockedInput | None = None,
    run_static_scan: bool = True,
    evaluator: Callable[[RecipeSnapshot], bool | None] | None = None,
    verify_source_unchanged: bool = True,
    skip_git: bool = True,
) -> DbGateDecision:
    """Evaluate the strict D-b CI import-boundary gate fail-closed.

    Exactly one of `verdict_path`, `verdict_bytes`, or `verdict_data` must be
    supplied. Never raises on gate refusal; returns a bounded `L6`-safe
    `DbGateDecision`.
    """
    tree_sha256: str | None = None
    snapshot_files_count = 0
    reviewer_family: str | None = None
    author_family: str | None = None
    attestation_verified = False
    static_scan_passed = False
    findings_count = 0

    try:
        # 1. Validate CI-fixed policy first (strict_release, cross-family, enrolled Ed25519 keys).
        validated_policy = validate_ci_reviewer_policy(policy)

        # 2. Hard-refuse caller-side overrides, --human-ack bypasses, or disabled live static scan.
        if author_reviewer_override is not None:
            raise DbImportGateError("db_reviewer_override_forbidden")
        if human_ack or local_override:
            raise DbImportGateError("db_human_ack_forbidden_in_release")
        if not isinstance(run_static_scan, bool) or not run_static_scan:
            raise DbImportGateError("db_ci_policy_invalid")
        if not isinstance(verify_source_unchanged, bool):
            raise DbImportGateError("db_ci_policy_invalid")

        # 3. Validate explicit now_utc and optional expected_tree_sha256 / expected_run_id pins.
        parse_rfc3339_utc(now_utc)
        if expected_tree_sha256 is not None and (
            not isinstance(expected_tree_sha256, str)
            or not SHA256_PIN_RE.match(expected_tree_sha256)
        ):
            raise DbImportGateError("db_ci_policy_invalid")
        if expected_run_id is not None and (
            not isinstance(expected_run_id, str) or not RUN_ID_RE.match(expected_run_id)
        ):
            raise DbImportGateError("db_ci_policy_invalid")

        # 4. Require exactly one verdict input source.
        provided_sources = sum(
            x is not None for x in (verdict_path, verdict_bytes, verdict_data)
        )
        if provided_sources != 1:
            raise DbImportGateError("db_ci_policy_invalid")

        # 5. Pre-check: build sealed immutable snapshot and verify digest immediately.
        with immutable_recipe_snapshot(
            recipe_dir, entry_relpath=entry_relpath, skip_git=skip_git
        ) as snapshot:
            tree_sha256 = snapshot.tree_sha256
            snapshot_files_count = snapshot.snapshot_files_count

            # 6. Strict JSON parsing & structural validation of the import verdict.
            if verdict_path is not None:
                raw_v = _load_verdict_bytes_pinned(verdict_path)
                verdict_dict = parse_strict_verdict_json(raw_v)
            elif verdict_bytes is not None:
                verdict_dict = parse_strict_verdict_json(verdict_bytes)
            else:
                assert verdict_data is not None
                verdict_dict = dict(verdict_data)

            verdict = parse_verdict_record(verdict_dict, strict_release=True)

            # 6b. Cryptographic CI attestation verification (Ed25519 over domain-separated JCS)
            #     BEFORE trusting any verdict field (timestamps, reviewer, author, static scan).
            verify_verdict_attestation(
                verdict_dict,
                trusted_attestation_keys=validated_policy.trusted_attestation_keys,
                expected_run_id=expected_run_id,
                allowed_issuers=validated_policy.allowed_attestation_issuers,
            )
            attestation_verified = True

            # 7. Freshness verification against explicit now_utc.
            verify_verdict_freshness(
                verdict.issued_utc,
                verdict.expires_utc,
                now_utc=now_utc,
                max_future_skew_seconds=validated_policy.max_future_skew_seconds,
                max_verdict_ttl_seconds=validated_policy.max_verdict_ttl_seconds,
            )

            # 8. CI-fixed reviewer family policy + strict ASCII/homoglyph-safe cross-family check.
            rev_fam = normalize_model_family_strict(verdict.ai_review.reviewer)
            if rev_fam == "unknown":
                raise DbImportGateError("db_reviewer_family_unknown")
            reviewer_family = rev_fam

            if verdict.declared_reviewer_family is not None:
                decl_fam = normalize_model_family_strict(verdict.declared_reviewer_family)
                if decl_fam == "unknown" or verdict.declared_reviewer_family != decl_fam:
                    raise DbImportGateError("db_reviewer_family_unknown")
                if decl_fam != rev_fam:
                    raise DbImportGateError("db_reviewer_override_forbidden")

            if rev_fam not in validated_policy.allowed_reviewer_families:
                raise DbImportGateError("db_reviewer_family_not_allowed")

            caller_author = author_model if (isinstance(author_model, str) and author_model) else None
            verdict_author = verdict.author_model
            resolved_author_fam: str | None = None
            if caller_author is not None and verdict_author is not None:
                c_fam = normalize_model_family_strict(caller_author)
                v_fam = normalize_model_family_strict(verdict_author)
                if c_fam == "unknown" or v_fam == "unknown":
                    raise DbImportGateError("db_reviewer_family_unknown")
                if c_fam != v_fam:
                    raise DbImportGateError("db_reviewer_override_forbidden")
                resolved_author_fam = c_fam
            elif caller_author is not None:
                c_fam = normalize_model_family_strict(caller_author)
                if c_fam == "unknown":
                    raise DbImportGateError("db_reviewer_family_unknown")
                resolved_author_fam = c_fam
            elif verdict_author is not None:
                v_fam = normalize_model_family_strict(verdict_author)
                if v_fam == "unknown":
                    raise DbImportGateError("db_reviewer_family_unknown")
                resolved_author_fam = v_fam

            author_family = resolved_author_fam
            if resolved_author_fam is None or resolved_author_fam == "unknown":
                raise DbImportGateError("db_reviewer_family_unknown")
            if resolved_author_fam == rev_fam:
                raise DbImportGateError("db_reviewer_same_family_refused")

            # 9. Verdict must record both passing static scan and accepting AI review.
            if verdict.static_scan_status != "pass" or verdict.ai_review.status != "accept":
                raise DbImportGateError("db_verdict_rejected")

            # 10. Fresh tree digest binding (constant-time byte-for-byte comparison).
            if not hmac.compare_digest(verdict.tree_sha256, snapshot.tree_sha256):
                raise DbImportGateError("db_tree_digest_mismatch")

            if expected_tree_sha256 is not None and not hmac.compare_digest(
                snapshot.tree_sha256, expected_tree_sha256
            ):
                raise DbImportGateError("db_tree_digest_mismatch")

            # Optional site.lock LockedInput pin verification.
            if locked_input is not None:
                if not isinstance(locked_input, LockedInput):
                    raise DbImportGateError("db_ci_policy_invalid")
                actual_git_tree = (
                    snapshot.git_tree_sha1
                    if len(locked_input.tree) == 40
                    else snapshot.git_tree_sha256
                )
                if not hmac.compare_digest(actual_git_tree, locked_input.tree):
                    raise DbImportGateError("db_lockfile_pin_mismatch")
                if verdict.input_name is not None and verdict.input_name != locked_input.name:
                    raise DbImportGateError("db_lockfile_pin_mismatch")
                if verdict.namespace is not None and verdict.namespace != locked_input.namespace:
                    raise DbImportGateError("db_lockfile_pin_mismatch")
                if verdict.lock_tree_rev is not None and not hmac.compare_digest(
                    verdict.lock_tree_rev, locked_input.rev
                ):
                    raise DbImportGateError("db_lockfile_pin_mismatch")

            # 11. Live deterministic D-b static scan on exact verified snapshot bytes (mandatory).
            try:
                _, scan_findings = _NIX_SCAN.scan_nix_files_map(
                    dict(snapshot._raw_files),
                    set(snapshot.dirs),
                    entry_relpath=entry_relpath,
                )
            except ValueError:
                raise DbImportGateError("db_snapshot_entry_missing") from None
            findings_count = len(scan_findings)
            if scan_findings:
                raise DbImportGateError("db_static_scan_failed")
            static_scan_passed = True

            # 12. Optional evaluation / review callback executed strictly against snapshot.
            if evaluator is not None:
                try:
                    eval_res = evaluator(snapshot)
                except DbImportGateError:
                    raise
                except Exception:  # noqa: BLE001
                    raise DbImportGateError("db_evaluator_failed") from None
                if eval_res is False:
                    raise DbImportGateError("db_evaluator_failed")

            # 13. Post-check: verify deterministic SHA-256 tree digest, read-only snapshot modes,
            #     and source Git tree pin after evaluation/review!
            snapshot.verify_snapshot()
            if verify_source_unchanged:
                snapshot.verify_source_matches(
                    recipe_dir,
                    skip_git=skip_git,
                    expected_git_tree=locked_input.tree if locked_input is not None else None,
                )

            decision = DbGateDecision(
                verdict="allow",
                reason_code="allow",
                tree_sha256=snapshot.tree_sha256,
                reviewer_family=reviewer_family,
                author_family=author_family,
                snapshot_files_count=snapshot.snapshot_files_count,
                diagnostic=_L6_DIAGNOSTICS["allow"],
                strict_release=True,
                attestation_verified=True,
                static_scan_passed=True,
                post_check_verified=True,
                findings_count=findings_count,
            )
        return decision
    except DbImportGateError as exc:
        return _refuse(
            exc.reason_code,
            tree_sha256=tree_sha256,
            reviewer_family=reviewer_family,
            author_family=author_family,
            snapshot_files_count=snapshot_files_count,
            attestation_verified=attestation_verified,
            static_scan_passed=static_scan_passed,
            post_check_verified=False,
            findings_count=findings_count,
        )
    except Exception:  # noqa: BLE001
        return _refuse(
            "db_internal_error",
            tree_sha256=tree_sha256,
            reviewer_family=reviewer_family,
            author_family=author_family,
            snapshot_files_count=snapshot_files_count,
            attestation_verified=attestation_verified,
            static_scan_passed=static_scan_passed,
            post_check_verified=False,
            findings_count=findings_count,
        )


# ---------------------------------------------------------------------------
# Standalone CLI (`python -m tendcf.db_import_gate`)
# ---------------------------------------------------------------------------


def _build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m tendcf.db_import_gate",
        description=(
            "Strict D-b CI import-boundary gate (E7/E8): immutable recipe snapshot, "
            "cryptographic Ed25519 CI attestation verification, CI-fixed cross-family "
            "reviewer policy, fresh tree digest binding, and zero --human-ack bypass."
        ),
    )
    parser.add_argument(
        "--recipe-dir",
        required=True,
        type=Path,
        help="Path to external Nix recipe directory to snapshot and verify.",
    )
    parser.add_argument(
        "--verdict-json",
        required=True,
        type=Path,
        help="Path to strict D-b CI import verdict JSON file.",
    )
    parser.add_argument(
        "--allowed-reviewer-family",
        dest="allowed_reviewer_families",
        action="append",
        required=True,
        help=(
            "CI-fixed allowed canonical reviewer model family (repeatable, e.g. "
            "--allowed-reviewer-family openai --allowed-reviewer-family google)."
        ),
    )
    parser.add_argument(
        "--trusted-attestation-key",
        dest="trusted_attestation_keys",
        action="append",
        default=None,
        help=(
            "CI-enrolled canonical Ed25519 public key (ed25519:<64 lowercase hex>, repeatable) "
            "authorized to sign CI import verdicts. Required unless --trust-root is supplied."
        ),
    )
    parser.add_argument(
        "--trust-root",
        type=Path,
        default=None,
        help=(
            "Optional protected-base site-trust-root.json path supplying enrolled Ed25519 "
            "attestation_keys."
        ),
    )
    parser.add_argument(
        "--allowed-attestation-issuer",
        dest="allowed_attestation_issuers",
        action="append",
        default=None,
        help="Optional CI-fixed allowed attestation.issuer value (repeatable).",
    )
    parser.add_argument(
        "--expected-run-id",
        default=None,
        help="Optional exact ASCII CI run_id required to bind attestation.run_id.",
    )
    parser.add_argument(
        "--author-model",
        default="",
        help="Declared authoring model identifier for cross-family verification.",
    )
    parser.add_argument(
        "--entry-relpath",
        default=None,
        help="Optional explicit Nix entrypoint relative path inside --recipe-dir.",
    )
    parser.add_argument(
        "--expected-tree-sha256",
        default=None,
        help="Optional expected canonical sha256:<64-hex> recipe tree digest pin.",
    )
    parser.add_argument(
        "--site-lock",
        type=Path,
        default=None,
        help="Optional canonical site.lock path for LockedInput.tree pin binding.",
    )
    parser.add_argument(
        "--input-name",
        default=None,
        help="Input slug inside --site-lock to verify against the snapshot.",
    )
    parser.add_argument(
        "--now-utc",
        default=None,
        help="Explicit RFC 3339 UTC timestamp (YYYY-MM-DDTHH:MM:SSZ); defaults to current UTC time.",
    )
    parser.add_argument(
        "--max-future-skew-seconds",
        type=int,
        default=DEFAULT_MAX_FUTURE_SKEW_SECONDS,
        help=f"Maximum allowed issued_utc future clock skew in seconds (default: {DEFAULT_MAX_FUTURE_SKEW_SECONDS}).",
    )
    parser.add_argument(
        "--max-verdict-ttl-seconds",
        type=int,
        default=DEFAULT_MAX_VERDICT_TTL_SECONDS,
        help=f"Maximum allowed verdict TTL in seconds (default: {DEFAULT_MAX_VERDICT_TTL_SECONDS}).",
    )
    parser.add_argument(
        "--human-ack",
        action="store_true",
        help="Forbidden in strict release mode; always fails closed with db_human_ack_forbidden_in_release.",
    )
    parser.add_argument(
        "--author-reviewer-override",
        default=None,
        help="Forbidden in strict CI mode; always fails closed with db_reviewer_override_forbidden.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    """Standalone CLI entrypoint (`python -m tendcf.db_import_gate`).

    Exit codes: 0 allow, 1 refuse, 2 CLI usage error.
    """
    parser = _build_arg_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        code = exc.code if isinstance(exc.code, int) else EXIT_USAGE_ERROR
        return EXIT_USAGE_ERROR if code != 0 else 0

    if not args.trusted_attestation_keys and args.trust_root is None:
        parser.print_usage(sys.stderr)
        sys.stderr.write(
            "error: at least one of --trusted-attestation-key or --trust-root is required\n"
        )
        return EXIT_USAGE_ERROR

    if (args.site_lock is None) != (args.input_name is None):
        parser.print_usage(sys.stderr)
        sys.stderr.write("error: --site-lock and --input-name must be supplied together\n")
        return EXIT_USAGE_ERROR

    enrolled_keys: list[str] = []
    if args.trust_root is not None:
        try:
            trust_root = load_site_trust_root(args.trust_root)
        except TrustRootError:
            decision = _refuse("db_ci_policy_invalid")
            print(json.dumps(decision.to_dict(), sort_keys=True, indent=2))
            return decision.exit_code
        enrolled_keys.extend(trust_root.attestation_keys)
    if args.trusted_attestation_keys:
        for item in args.trusted_attestation_keys:
            for part in item.split(","):
                enrolled_keys.append(part)

    allowed_issuers: frozenset[str] | None = None
    if args.allowed_attestation_issuers:
        raw_issuers: list[str] = []
        for item in args.allowed_attestation_issuers:
            for part in item.split(","):
                raw_issuers.append(part)
        allowed_issuers = frozenset(raw_issuers)

    locked_input: LockedInput | None = None
    if args.site_lock is not None:
        try:
            site_lock = load_site_lock(args.site_lock)
        except LockfileError:
            decision = _refuse("db_lockfile_pin_mismatch")
            print(json.dumps(decision.to_dict(), sort_keys=True, indent=2))
            return decision.exit_code
        locked_input = site_lock.inputs.get(args.input_name)
        if locked_input is None:
            decision = _refuse("db_lockfile_pin_mismatch")
            print(json.dumps(decision.to_dict(), sort_keys=True, indent=2))
            return decision.exit_code

    raw_families: list[str] = []
    for item in args.allowed_reviewer_families:
        for part in item.split(","):
            raw_families.append(part)

    policy = CiReviewerPolicy(
        allowed_reviewer_families=frozenset(raw_families),
        trusted_attestation_keys=frozenset(enrolled_keys),
        require_cross_family=True,
        strict_release=True,
        max_future_skew_seconds=args.max_future_skew_seconds,
        max_verdict_ttl_seconds=args.max_verdict_ttl_seconds,
        allowed_attestation_issuers=allowed_issuers,
    )

    now_utc: str = (
        args.now_utc
        if args.now_utc is not None
        else datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    )

    decision = evaluate_db_import_gate(
        args.recipe_dir,
        policy=policy,
        now_utc=now_utc,
        verdict_path=args.verdict_json,
        author_model=args.author_model or None,
        author_reviewer_override=args.author_reviewer_override,
        human_ack=bool(args.human_ack),
        entry_relpath=args.entry_relpath,
        expected_tree_sha256=args.expected_tree_sha256,
        expected_run_id=args.expected_run_id,
        locked_input=locked_input,
    )
    print(json.dumps(decision.to_dict(), sort_keys=True, indent=2))
    return decision.exit_code


if __name__ == "__main__":
    sys.exit(main())
