"""Phase 4 State 3 Prep: Redacted key-name ``adopt`` candidate emitter (Refs #1).

Prepares a standalone candidate emitter toward
``master-implementation-plan-2026-12-10.md`` §3 Phase 4.2 and ``L1``/``L2``
safety rails for host observation / drift export adoption.

Scope note: this module is standalone Phase 4 prep (``python -m
tendcf.adopt_redacted`` plus a library API). It is NOT wired into
``tendcf.cli`` or ``fiefd adopt``, does NOT run non-weakening ``V1``–``V4``
checks, and does NOT perform device consent gating; §3 Phase 4.2 remains open.

Safety rails enforced here:

- **Private-overlay-only target rule (fail-closed):** refuses targeting any
  ``tendcf-public-*`` / public repository path (raw, case-folded, nested, or
  via symlink) and refuses any path outside a real non-symlink
  ``tendcf-private-<slug>`` site directory (matching ``tendcf.workspace``
  site-slug grammar). File writes are restricted to
  ``tendcf-private-<slug>/adopt-candidates/``, refuse ``SITE_MODEL_FILENAMES``,
  ``site.lock``, and ``site/``, and enforce atomic no-clobber by default.
- **Key-names and structural skeleton ONLY by default:** parses a host
  observation / drift export JSON snapshot (services, user-scope files and
  symlinks, config keys, drift families, or domain maps) and emits a redacted
  Site Model / overlay candidate containing key names, JSON types, safe
  user-scope paths, and structural skeleton ONLY. Every scalar leaf value is
  replaced by a zero-oracle redaction placeholder
  (``{"redacted": true, "value_type": ...}``) with NO value hash and NO
  unredacted snapshot digest, NEVER echoing raw host values by default.
  (Inherent limitation of key-name mode: structural map keys that do not match
  secret/private-path patterns are preserved as identifiers.)
- **Explicit human-picked value inclusion behind secret scan:** scalar leaf
  values may be included ONLY for explicitly allowlisted leaf key paths
  (``include_value_paths``; wildcards and containers are refused) AND ONLY
  after passing a strict secret, control/BiDi-character, and sensitive/private-
  path scanner (blocking PEM headers, API tokens, passwords, private keys,
  JWTs, Bearer/Basic auth, credential URLs, ``/etc/shadow``,
  ``/var/db/sudo-ask``, credential dotfiles, secret key names, and E9
  privileged paths). Any match hard-refuses inclusion and NEVER echoes the
  secret value (L6 discipline).
- **Mandatory provenance & safety fences:**
  - Stamps every emitted candidate with:
    ``briefing_mark = "host-originated, unreviewed"``,
    ``coverage = "not-yet-migrated"``,
    ``unsigned = True``,
    ``owner_consent_required = True``.
  - Permanently forbids ``--allow-privileged`` (absent from the CLI parser and
    explicitly rejected if passed in ``argv``).
  - Hard-refuses adopting any ``device-trust`` domain/entry or trust-domain
    kind (``policy-tree``, ``trust-policy``, ``advisor-key``, ``agent``,
    ``supervisor``).
  - Hard-refuses any ``root`` / UID-0 / setuid / setgid / capabilities /
    system-domain launchd / ``sudo`` / ``link-writer`` /
    ``conflict_policy: "overwrite"`` privilege escalation (including nested
    maps under services and user-scope entries).
  - Hard-refuses any ``E9`` privileged home path matching
    ``tools/v11_contract.py``'s exact ``HOME_PRIVILEGED_RELPATHS_FOLDED`` set
    under full Unicode canonical caseless closure (APFS / Darwin parity),
    plus validator state paths and unresolved Darwin aliases.
  - Deterministic canonical output (JSON, RFC 8785 JCS SHA-256, and YAML)
    regardless of input key or entry list ordering.

Standalone CLI entrypoint:
    python -m tendcf.adopt_redacted --snapshot <path> --target-site <private-dir> [options]
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import re
import stat
import sys
import tempfile
import unicodedata
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import rfc8785
import yaml

from .lockfile import (
    LockfileError,
    _reject_duplicate_keys,
    open_trusted_dir_fd,
    read_regular_file_from_dir_fd,
)
from .workspace import (
    PRIVATE_PREFIX,
    PUBLIC_PREFIX,
    SITE_MODEL_FILENAMES,
    WorkspaceError,
    validate_site_slug,
)

__all__ = [
    "ADOPT_CANDIDATE_SCHEMA_VERSION",
    "BRIEFING_MARK",
    "CANDIDATE_COVERAGE",
    "CANDIDATE_SUBDIR",
    "DARWIN_UNRESOLVED_ALIAS_PREFIXES",
    "ERROR_CODES",
    "EXIT_OK",
    "EXIT_REFUSED",
    "EXIT_USAGE_ERROR",
    "FORBIDDEN_HOME_USER_NAMES_FOLDED",
    "HOME_PRIVILEGED_RELPATHS_FOLDED",
    "HOME_ROOT_ANCESTORS_FOLDED",
    "MAX_JSON_DEPTH",
    "MAX_JSON_NODES",
    "MAX_SAFE_JSON_INT",
    "MAX_SNAPSHOT_BYTES",
    "SYSTEM_VALIDATOR_STATE_PATHS_FOLDED",
    "TRUST_DOMAIN_KINDS",
    "VALIDATOR_STATE_RELPATHS_FOLDED",
    "AdoptCandidateResult",
    "AdoptRedactedError",
    "PrivateOverlayTarget",
    "PrivilegedAdoptionRefusedError",
    "PublicTargetRefusedError",
    "SecretValueRefusedError",
    "SnapshotValidationError",
    "canonical_casefold",
    "darwin_norm_key",
    "emit_redacted_adopt_candidate",
    "emit_redacted_adopt_file",
    "is_darwin_unresolved_alias",
    "is_privileged_home_path",
    "load_snapshot_file",
    "main",
    "scan_key_path_for_secrets",
    "scan_value_for_secrets_or_private_paths",
    "validate_private_overlay_target",
]

ADOPT_CANDIDATE_SCHEMA_VERSION = 1
BRIEFING_MARK = "host-originated, unreviewed"
CANDIDATE_COVERAGE = "not-yet-migrated"
CANDIDATE_SUBDIR = "adopt-candidates"

EXIT_OK = 0
EXIT_REFUSED = 1
EXIT_USAGE_ERROR = 2

MAX_SNAPSHOT_BYTES = 2 * 1024 * 1024  # 2 MiB ceiling
MAX_JSON_DEPTH = 32
MAX_JSON_NODES = 50_000
MAX_SAFE_JSON_INT = (1 << 53) - 1  # RFC 8785 JCS safe integer ceiling (2^53 - 1)

# Exact parity with `tools/v11_contract.py` privileged home path floor (E9 / D6 / L2).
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

# Additional credential dotfiles/directories under user home always refused on adopt.
_EXTRA_CREDENTIAL_HOME_RELPATHS_FOLDED: tuple[str, ...] = (
    ".kube",
    ".password-store",
    ".netrc",
    ".pgpass",
    ".git-credentials",
    ".pypirc",
    ".docker/config.json",
    ".zshrc.d",
    ".config/gcloud",
    ".config/op",
    "library/keychains",
    "keychains",
)

VALIDATOR_STATE_RELPATHS_FOLDED: tuple[str, ...] = (
    ".local/state/tendcf",
    ".local/state/fiefd",
)

SYSTEM_VALIDATOR_STATE_PATHS_FOLDED: tuple[str, ...] = (
    "/opt/tendcf",
    "/private/etc/tendcf",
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

DARWIN_DATA_VOLUME_PREFIX = "/system/volumes/data"

DARWIN_UNRESOLVED_ALIAS_PREFIXES: tuple[str, ...] = (
    "/system/volumes/data",
    "/volumes",
    "/.vol",
)

FORBIDDEN_HOME_USER_NAMES_FOLDED: frozenset[str] = frozenset(
    {"root", "shared", "guest", "deleted users", "nobody", "daemon"}
)

TRUST_DOMAIN_KINDS: frozenset[str] = frozenset(
    {"policy-tree", "trust-policy", "advisor-key", "agent", "supervisor"}
)

_PRIVILEGED_DOMAIN_NAMES_FOLDED: frozenset[str] = frozenset(
    {"device-trust", "device_trust"}
)

_PRIVILEGED_KIND_NAMES_FOLDED: frozenset[str] = frozenset(
    {
        "link-writer",
        "link_writer",
        "link_writers",
        "policy-tree",
        "policy_tree",
        "trust-policy",
        "trust_policy",
        "advisor-key",
        "advisor_key",
        "agent",
        "supervisor",
    }
)

_ESCALATION_BINARIES_FOLDED: frozenset[str] = frozenset(
    {"sudo", "su", "doas", "pkexec", "sudoedit", "visudo"}
)

_SYSTEM_UNIT_DIR_PREFIXES_FOLDED: tuple[str, ...] = (
    "/library/launchdaemons",
    "/system/library/launchdaemons",
    "/private/etc/systemd/system",
    "/lib/systemd/system",
    "/usr/lib/systemd/system",
    "/private/etc/init.d",
    "/private/etc/sudoers",
)

_ADOPTABLE_TOP_KEYS: frozenset[str] = frozenset(
    {
        "services",
        "user_scope",
        "files",
        "symlinks",
        "config",
        "config_keys",
        "defaults",
        "families",
        "domains",
    }
)

# Optional read-only observation/drift envelope keys checked for safety but never echoed raw.
_ENVELOPE_TOP_KEYS: frozenset[str] = frozenset(
    {
        "host",
        "hostname",
        "kind",
        "drift_format",
        "snapshot_version",
        "schema_version",
        "state",
        "approval",
        "collected_at",
        "target",
        "identity",
        "generation",
        "counts",
        "probes",
        "preview_provenance",
        "binding_sha256",
    }
)

_HOME_USER_RE = re.compile(r"^/(?:users|home)/([^/]+)(?:/(.*))?\Z")
_OCTAL_MODE_RE = re.compile(r"^0?[0-7]{3,4}\Z")

# Closed L6 error codes (zero raw secret values or private content in diagnostics).
ERROR_CODES: frozenset[str] = frozenset(
    {
        "allow_privileged_forbidden",
        "device_trust_refused",
        "duplicate_entry_id",
        "e9_privileged_path_refused",
        "include_path_container_refused",
        "include_path_invalid",
        "include_path_not_found",
        "internal_error",
        "non_private_target_refused",
        "output_exists_refused",
        "output_write_failed",
        "privileged_escalation_refused",
        "privileged_kind_refused",
        "public_target_refused",
        "secret_in_key_or_path_refused",
        "secret_value_refused",
        "sensitive_path_value_refused",
        "snapshot_invalid",
        "target_path_invalid",
    }
)

# Secret detection patterns (aligned with `prechange_review.py` + expanded coverage).
_SECRET_ASSIGNMENT_RE = re.compile(
    r"(?:^|[\s,;?&\"'])(?:[A-Za-z0-9_.-]*[-_])?"
    r"(?:password|passwd|passphrase|secret|token|api[-_]?key|apikey|"
    r"access[-_]?key|secret[-_]?key|private[-_]?key|auth[-_]?key|auth[-_]?token|"
    r"access[-_]?token|refresh[-_]?token|bearer|authorization|credential|credentials|"
    r"basic[-_]?auth|client[-_]?secret|signing[-_]?key|master[-_]?key|session[-_]?key)"
    r"\s*[:=]\s*\S+",
    re.IGNORECASE,
)

_SECRET_ARGV_FLAG_RE = re.compile(
    r"^--?(?:[A-Za-z0-9_.-]*[-_])?"
    r"(?:password|passwd|passphrase|pass|secret|secrets|token|tokens|"
    r"api[-_]?key|apikey|access[-_]?key|secret[-_]?key|private[-_]?key|"
    r"auth|auth[-_]?key|auth[-_]?token|access[-_]?token|refresh[-_]?token|"
    r"bearer|authorization|credential|credentials|basic[-_]?auth|"
    r"client[-_]?secret|signing[-_]?key|master[-_]?key|session[-_]?key|"
    r"jwt|cookie|dsn|connection[-_]?string)"
    r"(?:[-_](?:file|path|value|str|string|hash|key|id|header))?"
    r"(?:[:=].*)?\Z",
    re.IGNORECASE,
)

_SECRET_KEY_SEGMENT_RE = re.compile(
    r"(?:^|[-_.\s])"
    r"(?:password|passwd|passphrase|secret|secrets|token|tokens|"
    r"api[-_]?key|apikey|access[-_]?key|secret[-_]?key|private[-_]?key|"
    r"auth[-_]?key|auth[-_]?token|access[-_]?token|refresh[-_]?token|"
    r"bearer|authorization|credential|credentials|basic[-_]?auth|"
    r"client[-_]?secret|signing[-_]?key|master[-_]?key|session[-_]?key|"
    r"jwt|cookie|dsn|connection[-_]?string|ssh[-_]?key|gpg[-_]?key|pgp[-_]?key)"
    r"(?:$|[-_.\s])",
    re.IGNORECASE,
)

_SECRET_VALUE_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*(?:PRIVATE KEY|PGP PRIVATE KEY BLOCK)-----", re.IGNORECASE),
    re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
    re.compile(r"\bsk-(?:ant-|proj-|live-|test-)?[A-Za-z0-9_-]{20,}\b"),
    re.compile(r"\bAIza[0-9A-Za-z_-]{30,}\b"),
    re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),
    re.compile(r"\bAGE-SECRET-KEY-1[0-9A-Z]{20,}\b"),
    re.compile(r"\bBearer\s+[A-Za-z0-9._~+/=-]{16,}\b", re.IGNORECASE),
    re.compile(r"\bBasic\s+[A-Za-z0-9+/=]{16,}\b"),
    re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
    re.compile(r"[a-zA-Z][a-zA-Z0-9+.-]*://[^/\s:@]+:[^/\s@]+@"),
    _SECRET_ASSIGNMENT_RE,
    _SECRET_ARGV_FLAG_RE,
)

_SENSITIVE_PRIVATE_PATH_PATTERNS: tuple[re.Pattern[str], ...] = (
    # Sensitive OS/system credential & local-state paths
    re.compile(
        r"(?:^|[\s\"'=:,;(@])(?:/private)?/etc/(?:shadow|gshadow|master\.passwd|sudoers|passwd)\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"(?:^|[\s\"'=:,;(@])(?:/private)?/etc/(?:ssl/private|letsencrypt/live|tendcf)(?:/|\b)",
        re.IGNORECASE,
    ),
    re.compile(
        r"(?:^|[\s\"'=:,;(@])(?:/private)?/var/db/(?:sudo-ask|dslocal)(?:/|\b)",
        re.IGNORECASE,
    ),
    re.compile(
        r"(?:^|[\s\"'=:,;(@])(?:/private)?/var/(?:folders|root|mail|spool/mail)(?:/|\b)",
        re.IGNORECASE,
    ),
    re.compile(r"(?:^|[\s\"'=:,;(@])/opt/tendcf(?:/|\b)", re.IGNORECASE),
    re.compile(r"(?:^|[\s\"'=:,;(@])/root(?:/|$|[\s\"',;:])", re.IGNORECASE),
    re.compile(
        r"(?:^|[\s\"'=:,;(@])(?:/Volumes|/System/Volumes/Data|/\.vol)(?:/|\b)",
        re.IGNORECASE,
    ),
    re.compile(r"(?:^|[\s\"'=:,;(@])[A-Za-z]:\\Users\\", re.IGNORECASE),
    # Private user-data directories
    re.compile(
        r"(?:^|[/\s\"'=:,;(@])(?:Documents|Desktop|Downloads|Keychains|Mail|Messages)(?:/|$|[\s\"',;:])",
        re.IGNORECASE,
    ),
    # User credential dotfiles/dirs
    re.compile(
        r"(?:^|[/\s\"'=:,;(@])\.(?:"
        r"ssh|gnupg|aws|kube|password-store|netrc|pgpass|git-credentials|npmrc|pypirc|cargo|claude|paseo"
        r")(?:/|$|[\s\"',;:])",
        re.IGNORECASE,
    ),
    re.compile(r"(?:^|[/\s\"'=:,;(@])\.config/gh(?:/|$|[\s\"',;:])", re.IGNORECASE),
    re.compile(r"(?:^|[/\s\"'=:,;(@])\.docker/config\.json(?=$|[\s\"',;:])", re.IGNORECASE),
    re.compile(r"(?:^|[/\s\"'=:,;(@])\.local/state/(?:tendcf|fiefd)(?:/|$|[\s\"',;:])", re.IGNORECASE),
    # Private key / secret files
    re.compile(
        r"(?:^|[/\s\"'=:,;(@])(?:id_ed25519|id_rsa|id_ecdsa|id_dsa)(?:\.pem|\.pub)?(?=$|[\s\"'/,;:])",
        re.IGNORECASE,
    ),
    re.compile(r"(?:^|[/\s\"'=:,;(@])\.env(?:\.[A-Za-z0-9._-]+)?(?=$|[\s\"'/,;:])", re.IGNORECASE),
    re.compile(
        r"(?:^|[/\s\"'=:,;(@])(?:credentials|secrets?|tokens?)\.(?:json|ya?ml|toml|ini|txt)(?=$|[\s\"'/,;:])",
        re.IGNORECASE,
    ),
    re.compile(
        r"/credentials(?=$|[\s\"'/,;:])",
        re.IGNORECASE,
    ),
    re.compile(
        r"(?:^|[/\s\"'=:,;(@])[^\s\"'/]+\.(?:pem|key|p12|pfx|jks|kdbx)(?=$|[\s\"'/,;:])",
        re.IGNORECASE,
    ),
)

_SENSITIVE_FILENAME_RE = re.compile(
    r"^(?:id_ed25519|id_rsa|id_ecdsa|id_dsa)(?:\.pem|\.pub)?\Z|"
    r"^\.env(?:\.[A-Za-z0-9._-]+)?\Z|"
    r"^(?:credentials|secrets?|tokens?)\.(?:json|ya?ml|toml|ini|txt)\Z|"
    r"^[^/]+\.(?:pem|key|p12|pfx|jks|kdbx)\Z",
    re.IGNORECASE,
)


class AdoptRedactedError(ValueError):
    """Typed refusal error carrying a closed error code (L6: never echoes secrets)."""

    def __init__(self, code: str, message: str) -> None:
        if code not in ERROR_CODES:
            raise ValueError(f"unknown adopt_redacted error code: {code!r}")
        self.code = code
        super().__init__(message)


class PublicTargetRefusedError(AdoptRedactedError):
    """Target path is public (`tendcf-public-*`), non-private, or unsafe."""


class PrivilegedAdoptionRefusedError(AdoptRedactedError):
    """Snapshot or invocation attempted privileged, `device-trust`, or `E9` adoption."""


class SecretValueRefusedError(AdoptRedactedError):
    """A requested value or key matched secret or sensitive private-path rules."""


class SnapshotValidationError(AdoptRedactedError):
    """Input snapshot or include-path specification failed strict validation."""


@dataclass(frozen=True)
class PrivateOverlayTarget:
    """Validated private site overlay target (`tendcf-private-<slug>`)."""

    site_slug: str
    private_root: Path
    target_path: Path
    relative_parts: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, str]:
        return {
            "site_slug": self.site_slug,
            "private_root": str(self.private_root),
            "target_path": str(self.target_path),
        }


@dataclass(frozen=True)
class AdoptCandidateResult:
    """Deterministic redacted State-3 adopt candidate with mandatory provenance fences."""

    document: dict[str, Any]
    candidate_sha256: str
    target_site_slug: str
    briefing_mark: str = BRIEFING_MARK
    coverage: str = CANDIDATE_COVERAGE
    unsigned: bool = True
    owner_consent_required: bool = True
    included_value_paths: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if self.briefing_mark != BRIEFING_MARK:
            raise ValueError(f"briefing_mark must always be {BRIEFING_MARK!r}")
        if self.coverage != CANDIDATE_COVERAGE:
            raise ValueError(f"coverage must always be {CANDIDATE_COVERAGE!r}")
        if self.unsigned is not True:
            raise ValueError("unsigned must always be True")
        if self.owner_consent_required is not True:
            raise ValueError("owner_consent_required must always be True")

    def _assert_document_invariants(self) -> None:
        if not isinstance(self.document, Mapping):
            raise ValueError("document must be a mapping")
        if self.document.get("briefing_mark") != BRIEFING_MARK:
            raise ValueError(f"document briefing_mark must always be {BRIEFING_MARK!r}")
        if self.document.get("coverage") != CANDIDATE_COVERAGE:
            raise ValueError(f"document coverage must always be {CANDIDATE_COVERAGE!r}")
        if self.document.get("unsigned") is not True:
            raise ValueError("document unsigned must always be True")
        if self.document.get("owner_consent_required") is not True:
            raise ValueError("document owner_consent_required must always be True")

    @property
    def redaction_mode(self) -> str:
        return "selective-allowlist" if self.included_value_paths else "key-names-only"

    def to_dict(self) -> dict[str, Any]:
        self._assert_document_invariants()
        return json.loads(json.dumps(self.document))

    def to_jcs_bytes(self) -> bytes:
        self._assert_document_invariants()
        return rfc8785.dumps(self.document)

    def to_json(self) -> str:
        self._assert_document_invariants()
        return json.dumps(self.document, indent=2, sort_keys=True, ensure_ascii=False) + "\n"

    def to_yaml(self) -> str:
        self._assert_document_invariants()
        return yaml.safe_dump(
            self.document,
            sort_keys=True,
            allow_unicode=True,
            default_flow_style=False,
        )


# ---------------------------------------------------------------------------
# Unicode / Darwin canonicalization & E9 privileged home path parity
# ---------------------------------------------------------------------------


def _has_control_chars(text: str) -> bool:
    for ch in text:
        cp = ord(ch)
        if cp < 0x20 or (0x7F <= cp <= 0x9F) or cp in (0xFFFE, 0xFFFF):
            return True
        cat = unicodedata.category(ch)
        if cat.startswith("C") or cat in ("Zl", "Zp"):
            return True
    return False


def canonical_casefold(text: str) -> str:
    """Full Unicode canonical caseless closure matching ``tools/v11_contract.py``."""
    return unicodedata.normalize("NFC", unicodedata.normalize("NFD", text).casefold())


def is_darwin_unresolved_alias(path: str) -> bool:
    """True iff ``path`` uses an unresolved macOS firmlink/volume/volfs prefix."""
    norm = canonical_casefold(path)
    for pref in DARWIN_UNRESOLVED_ALIAS_PREFIXES:
        if norm == pref or norm.startswith(pref + "/"):
            return True
    return False


def darwin_norm_key(path: str) -> str:
    """Canonical Darwin comparison key matching ``tools/v11_contract.py``."""
    norm = canonical_casefold(path)
    if norm.startswith(DARWIN_DATA_VOLUME_PREFIX + "/"):
        norm = norm[len(DARWIN_DATA_VOLUME_PREFIX) :]
    for alias in ("/etc", "/var", "/tmp"):
        if norm == alias or norm.startswith(alias + "/"):
            return "/private" + norm
    return norm


def _rel_hits_home_floor(rel_folded: str) -> bool:
    if not rel_folded:
        return True
    for hrel in HOME_PRIVILEGED_RELPATHS_FOLDED:
        if rel_folded == hrel or rel_folded.startswith(hrel + "/") or hrel.startswith(rel_folded + "/"):
            return True
    for cred_rel in _EXTRA_CREDENTIAL_HOME_RELPATHS_FOLDED:
        if rel_folded == cred_rel or rel_folded.startswith(cred_rel + "/") or cred_rel.startswith(rel_folded + "/"):
            return True
    parts = rel_folded.split("/")
    for seg in parts:
        if _SENSITIVE_FILENAME_RE.match(seg):
            return True
    return False


_UNANCHORED_NON_HOME_ROOT_PREFIXES_FOLDED: frozenset[str] = frozenset(
    {
        "users",
        "home",
        "private",
        "system",
        "volumes",
        ".vol",
        "etc",
        "var",
        "opt",
        "root",
        "usr",
        "bin",
        "sbin",
        "lib",
        "tmp",
        "dev",
        "proc",
        "sys",
    }
)


def _extract_home_rel_folded(path: str) -> tuple[bool, str]:
    """Return ``(is_privileged, folded_home_rel)`` for a path candidate.

    Returns ``(True, "")`` on any unsafe syntax, unresolved Darwin alias,
    validator state path, non-home absolute path, unanchored OS/home-root
    prefix (such as ``Users/<user>/...`` or ``home/<user>/...``), or forbidden
    home user.
    """
    if not isinstance(path, str) or not path or _has_control_chars(path):
        return (True, "")
    if "\\" in path or "//" in path:
        return (True, "")
    stripped = path.rstrip("/")
    if not stripped:
        return (True, "")
    raw_segments = stripped.split("/")
    if any(seg in (".", "..") for seg in raw_segments):
        return (True, "")
    if is_darwin_unresolved_alias(stripped):
        return (True, "")

    norm = darwin_norm_key(stripped)
    if norm in HOME_ROOT_ANCESTORS_FOLDED:
        return (True, "")
    for sp in SYSTEM_VALIDATOR_STATE_PATHS_FOLDED:
        if norm == sp or norm.startswith(sp + "/") or sp.startswith(norm + "/"):
            return (True, "")

    if norm.startswith("~/"):
        rel = norm[2:]
        return (not rel, rel)
    if norm == "~" or norm.startswith("~"):
        return (True, "")
    if norm.startswith("$home/"):
        rel = norm[len("$home/") :]
        return (not rel, rel)
    if norm.startswith("${home}/"):
        rel = norm[len("${home}/") :]
        return (not rel, rel)
    if norm in ("$home", "${home}"):
        return (True, "")
    # Refuse any other environment-variable anchor (e.g. $XDG_CONFIG_HOME/...) fail-closed.
    if norm.startswith("$"):
        return (True, "")

    if norm.startswith("/"):
        m = _HOME_USER_RE.match(norm)
        if not m:
            return (True, "")
        user, rel = m.group(1), m.group(2) or ""
        if not user or user in FORBIDDEN_HOME_USER_NAMES_FOLDED or user.startswith("_"):
            return (True, "")
        if not rel:
            return (True, "")
        return (False, rel)

    # Refuse unanchored OS/home-root paths (e.g. Users/<user>/..., home/<user>/...,
    # System/Volumes/Data/..., private/..., etc/..., opt/...) and unanchored
    # system launchd daemon paths so E9/home-scope fences cannot be bypassed.
    first_seg = norm.split("/", 1)[0]
    if first_seg in _UNANCHORED_NON_HOME_ROOT_PREFIXES_FOLDED:
        return (True, "")
    if norm == "library/launchdaemons" or norm.startswith("library/launchdaemons/"):
        return (True, "")

    return (False, norm)


def is_privileged_home_path(path: str) -> bool:
    """Return True iff ``path`` hits the ``E9`` privileged home path floor or is outside safe user scope."""
    privileged, rel = _extract_home_rel_folded(path)
    if privileged:
        return True
    return _rel_hits_home_floor(rel)


def _is_system_unit_or_validator_path(path: str) -> bool:
    if not isinstance(path, str) or not path:
        return False
    stripped = path.rstrip("/")
    if not stripped:
        return False
    if is_darwin_unresolved_alias(stripped):
        return True
    norm = darwin_norm_key(stripped)
    for sp in (*SYSTEM_VALIDATOR_STATE_PATHS_FOLDED, *_SYSTEM_UNIT_DIR_PREFIXES_FOLDED):
        if norm == sp or norm.startswith(sp + "/") or sp.startswith(norm + "/"):
            return True
    if not stripped.startswith("/"):
        anchored_raw = "/" + stripped
        if is_darwin_unresolved_alias(anchored_raw):
            return True
        anchored = darwin_norm_key(anchored_raw)
        for sp in (*SYSTEM_VALIDATOR_STATE_PATHS_FOLDED, *_SYSTEM_UNIT_DIR_PREFIXES_FOLDED):
            if anchored == sp or anchored.startswith(sp + "/"):
                return True
    return False


# ---------------------------------------------------------------------------
# Private-overlay-only target validation (fail-closed)
# ---------------------------------------------------------------------------


def _component_is_public_repo(component: str) -> bool:
    folded = canonical_casefold(component)
    return folded == PUBLIC_PREFIX.rstrip("-") or folded.startswith(PUBLIC_PREFIX)


def _assert_no_public_component(path: Path) -> None:
    for part in path.parts:
        if _component_is_public_repo(part):
            raise PublicTargetRefusedError(
                "public_target_refused",
                "adopt refuses targeting any tendcf-public-* or public repository path (L1/L2)",
            )


def validate_private_overlay_target(target_path: Path | str) -> PrivateOverlayTarget:
    """Validate that ``target_path`` sits strictly inside a real ``tendcf-private-<slug>`` directory.

    Fails closed on:
    - Any ``tendcf-public-*`` / ``tendcf-public`` component (raw, case-folded, or resolved).
    - Missing ``tendcf-private-<slug>`` ancestor, invalid site slug, ``-wt`` suffix, or wrong casing.
    - Symlinked private repo root, symlinked intermediate components inside the repo, or symlink target.
    - Traversal segments (``..``), control characters, ``.git`` targets, validator state paths, or
      unresolved Darwin aliases.
    """
    raw_str = str(target_path) if isinstance(target_path, Path) else target_path
    if not isinstance(raw_str, str) or not raw_str.strip() or _has_control_chars(raw_str):
        raise PublicTargetRefusedError(
            "target_path_invalid",
            "target overlay path must be a non-empty valid filesystem path",
        )
    if "\\" in raw_str:
        raise PublicTargetRefusedError(
            "target_path_invalid",
            "target overlay path must not contain backslashes",
        )

    p = Path(raw_str)
    if any(part == ".." for part in p.parts):
        raise PublicTargetRefusedError(
            "target_path_invalid",
            "target overlay path must not contain '..' traversal segments",
        )

    # 1. Fail closed immediately if ANY raw component (or CWD for relative paths) is public.
    _assert_no_public_component(p)
    if not p.is_absolute():
        _assert_no_public_component(Path.cwd())

    # 2. Check unresolved Darwin aliases & validator state dirs on raw path.
    if is_darwin_unresolved_alias(raw_str):
        raise PublicTargetRefusedError(
            "target_path_invalid",
            "target overlay path must not use unresolved Darwin volume/firmlink aliases",
        )
    norm_raw = darwin_norm_key(raw_str.rstrip("/") or "/")
    for sp in SYSTEM_VALIDATOR_STATE_PATHS_FOLDED:
        if norm_raw == sp or norm_raw.startswith(sp + "/") or sp.startswith(norm_raw + "/"):
            raise PublicTargetRefusedError(
                "target_path_invalid",
                "target overlay path must not intersect validator state directories",
            )

    # 3. Locate the unique exact-case `tendcf-private-<slug>` ancestor.
    private_idx: int | None = None
    private_slug: str | None = None
    parts = p.parts
    for idx, part in enumerate(parts):
        folded = canonical_casefold(part)
        if folded == ".git":
            raise PublicTargetRefusedError(
                "target_path_invalid",
                "target overlay path must not write inside a .git directory",
            )
        if folded == PRIVATE_PREFIX.rstrip("-") or folded.startswith(PRIVATE_PREFIX):
            if not part.startswith(PRIVATE_PREFIX):
                raise PublicTargetRefusedError(
                    "non_private_target_refused",
                    "private site directory must use exact lowercase 'tendcf-private-<slug>' prefix",
                )
            slug_candidate = part[len(PRIVATE_PREFIX) :]
            try:
                validated_slug = validate_site_slug(slug_candidate, label="private target site slug")
            except WorkspaceError:
                raise PublicTargetRefusedError(
                    "non_private_target_refused",
                    "invalid private site overlay slug",
                ) from None
            if private_idx is not None:
                raise PublicTargetRefusedError(
                    "target_path_invalid",
                    "ambiguous nested tendcf-private-* directories in target path",
                )
            private_idx = idx
            private_slug = validated_slug

    if private_idx is None or private_slug is None:
        raise PublicTargetRefusedError(
            "non_private_target_refused",
            "adopt may only target a private site overlay under tendcf-private-<slug> (fail-closed)",
        )

    private_root = Path(*parts[: private_idx + 1])

    # 4. Inspect filesystem symlinks & resolved containment from private_root down to target.
    # Also resolve deepest existing ancestor above private_root to catch symlinks pointing into public repos.
    probe = p
    while not probe.exists() and not probe.is_symlink():
        if probe.parent == probe:
            break
        probe = probe.parent
    if probe.exists() or probe.is_symlink():
        try:
            resolved_probe = probe.resolve(strict=True)
        except (OSError, RuntimeError):
            raise PublicTargetRefusedError(
                "target_path_invalid",
                "cannot resolve target overlay path safely",
            ) from None
        _assert_no_public_component(resolved_probe)

    # Check private_root itself and every existing child inside it with lstat (zero symlinks).
    cur = private_root
    rel_parts = parts[private_idx + 1 :]
    try:
        st_root = os.lstat(cur)
    except FileNotFoundError:
        st_root = None
    except OSError:
        raise PublicTargetRefusedError(
            "target_path_invalid",
            "cannot inspect private site root",
        ) from None

    if st_root is not None:
        if stat.S_ISLNK(st_root.st_mode):
            raise PublicTargetRefusedError(
                "public_target_refused",
                "private site root must be a real directory, not a symlink",
            )
        if not stat.S_ISDIR(st_root.st_mode):
            raise PublicTargetRefusedError(
                "target_path_invalid",
                "private site root exists but is not a directory",
            )
        try:
            resolved_private_root = cur.resolve(strict=True)
        except (OSError, RuntimeError):
            raise PublicTargetRefusedError(
                "target_path_invalid",
                "cannot resolve private site root safely",
            ) from None
        _assert_no_public_component(resolved_private_root)
    else:
        resolved_private_root = cur

    for seg in rel_parts:
        cur = cur / seg
        try:
            st_child = os.lstat(cur)
        except FileNotFoundError:
            continue
        except OSError:
            raise PublicTargetRefusedError(
                "target_path_invalid",
                "cannot inspect target overlay path component",
            ) from None
        if stat.S_ISLNK(st_child.st_mode):
            raise PublicTargetRefusedError(
                "public_target_refused",
                "target overlay path must not traverse or overwrite a symlink",
            )
        try:
            resolved_child = cur.resolve(strict=True)
        except (OSError, RuntimeError):
            raise PublicTargetRefusedError(
                "target_path_invalid",
                "cannot resolve target overlay path component",
            ) from None
        _assert_no_public_component(resolved_child)
        if st_root is not None and not resolved_child.is_relative_to(resolved_private_root):
            raise PublicTargetRefusedError(
                "public_target_refused",
                "target overlay path resolves outside the private site directory",
            )

    return PrivateOverlayTarget(
        site_slug=private_slug,
        private_root=resolved_private_root,
        target_path=p,
        relative_parts=tuple(rel_parts),
    )


_FORBIDDEN_OUTPUT_FILENAMES_FOLDED: frozenset[str] = frozenset(
    {canonical_casefold(name) for name in SITE_MODEL_FILENAMES}
    | {"site.lock", "device-trust.json", "user-scope.yml", "user-scope.yaml"}
)


def _validate_candidate_output_path(out_target: PrivateOverlayTarget) -> None:
    """Restrict candidate file writes strictly to ``<private_root>/adopt-candidates/<...>``."""
    rel_parts = out_target.relative_parts
    if not rel_parts:
        raise PublicTargetRefusedError(
            "target_path_invalid",
            "output path must name a candidate file inside "
            f"tendcf-private-<slug>/{CANDIDATE_SUBDIR}/",
        )
    first_folded = canonical_casefold(rel_parts[0])
    leaf_folded = canonical_casefold(rel_parts[-1])
    if first_folded == "site" or leaf_folded in _FORBIDDEN_OUTPUT_FILENAMES_FOLDED:
        raise PublicTargetRefusedError(
            "target_path_invalid",
            "adopt refuses writing to Site Model, site.lock, or site/ paths; "
            f"use tendcf-private-<slug>/{CANDIDATE_SUBDIR}/",
        )
    if rel_parts[0] != CANDIDATE_SUBDIR or len(rel_parts) < 2:
        raise PublicTargetRefusedError(
            "target_path_invalid",
            "adopt candidate file writes are restricted to "
            f"tendcf-private-<slug>/{CANDIDATE_SUBDIR}/<file>",
        )


# ---------------------------------------------------------------------------
# Secret & sensitive private-path scanning (never echoes secrets)
# ---------------------------------------------------------------------------


def scan_key_path_for_secrets(key_segments: Sequence[str]) -> str | None:
    """Return a closed error code if any key-path segment names a secret/credential field."""
    for seg in key_segments:
        if _SECRET_KEY_SEGMENT_RE.search(seg):
            return "secret_value_refused"
    return None


def _token_hits_e9_path(token: str) -> bool:
    cleaned = token.strip("\"'()[]{}<>,;:")
    if not cleaned:
        return False
    folded = canonical_casefold(cleaned)
    while folded.startswith(("./", "../")):
        prefix_len = 2 if folded.startswith("./") else 3
        folded = folded[prefix_len:]
        cleaned = cleaned[prefix_len:]
    if not folded:
        return False
    if folded.startswith("/private/users/") or folded.startswith("/private/home/"):
        return is_privileged_home_path(cleaned[len("/private") :])
    if folded.startswith("private/users/") or folded.startswith("private/home/"):
        return is_privileged_home_path("/" + cleaned[len("private/") :])
    if (
        folded.startswith("system/volumes/data/")
        or folded.startswith("volumes/")
        or folded == ".vol"
        or folded.startswith(".vol/")
    ):
        return True
    # Check home-anchored and tilde/$HOME-anchored paths.
    if (
        folded.startswith("/users/")
        or folded.startswith("/home/")
        or folded.startswith("~/")
        or folded.startswith("$home/")
        or folded.startswith("${home}/")
    ):
        return is_privileged_home_path(cleaned)
    # Check unanchored Darwin/Linux home paths (e.g. "Users/alice/.ssh/config", "home/alice/AGENTS.md").
    if folded.startswith("users/") or folded.startswith("home/"):
        m = _HOME_USER_RE.match("/" + folded)
        if m and m.group(2):
            return is_privileged_home_path("/" + cleaned)
        return False
    # Check bare relative E9 and credential paths (e.g. ".AWS/credentials", "agents.md", ".SSH/config").
    for hrel in (*HOME_PRIVILEGED_RELPATHS_FOLDED, *_EXTRA_CREDENTIAL_HOME_RELPATHS_FOLDED):
        if folded == hrel or folded.startswith(hrel + "/"):
            return True
    return False


def scan_value_for_secrets_or_private_paths(
    value: Any,
    *,
    key_segments: Sequence[str] = (),
) -> str | None:
    """Scan a candidate value (and optional key path) for secrets or sensitive private paths.

    Returns a closed error code (`"secret_value_refused"`, `"sensitive_path_value_refused"`,
    or `"e9_privileged_path_refused"`) if refused, or ``None`` if safe. Never echoes value content.
    """
    if key_segments:
        key_err = scan_key_path_for_secrets(key_segments)
        if key_err is not None:
            return key_err

    if isinstance(value, str):
        for pat in _SECRET_VALUE_PATTERNS:
            if pat.search(value):
                return "secret_value_refused"
        for pat in _SENSITIVE_PRIVATE_PATH_PATTERNS:
            if pat.search(value):
                return "sensitive_path_value_refused"
        # Also inspect whitespace/assignment-separated tokens for E9 privileged paths
        # (including macOS case-folded variants like `.AWS/credentials`, `agents.md`, `.SSH/config`).
        for tok in re.split(r"[\s,;]+", value):
            if _token_hits_e9_path(tok):
                return "e9_privileged_path_refused"
            if "=" in tok:
                _, _, rhs = tok.partition("=")
                if _token_hits_e9_path(rhs):
                    return "e9_privileged_path_refused"
    elif isinstance(value, Mapping):
        for k, v in value.items():
            if isinstance(k, str):
                err = scan_value_for_secrets_or_private_paths(k)
                if err is not None:
                    return err
            err = scan_value_for_secrets_or_private_paths(v)
            if err is not None:
                return err
    elif isinstance(value, (list, tuple)):
        for item in value:
            err = scan_value_for_secrets_or_private_paths(item)
            if err is not None:
                return err
    return None


def _scan_emitted_key_name(key: str, *, allow_safe_user_path: bool = False) -> None:
    """Ensure a key name or path being kept structurally never leaks secret material."""
    if not isinstance(key, str) or not key or _has_control_chars(key):
        raise SnapshotValidationError(
            "snapshot_invalid",
            "snapshot key names must be non-empty strings without control characters",
        )
    for pat in _SECRET_VALUE_PATTERNS:
        if pat.search(key):
            raise SecretValueRefusedError(
                "secret_in_key_or_path_refused",
                "snapshot key or path matched secret pattern and was refused (value omitted)",
            )
    if not allow_safe_user_path and ("/" in key or "\\" in key or key.startswith((".", "~"))):
        for pat in _SENSITIVE_PRIVATE_PATH_PATTERNS:
            if pat.search(key):
                raise SecretValueRefusedError(
                    "secret_in_key_or_path_refused",
                    "snapshot key matched sensitive private-path pattern and was refused",
                )


# ---------------------------------------------------------------------------
# Strict JSON snapshot reading & depth/node guards
# ---------------------------------------------------------------------------


class _DuplicateJsonKeyError(ValueError):
    """Opaque sentinel raised on duplicate JSON keys (never carries raw key bytes)."""


class _NonStandardJsonConstantError(ValueError):
    """Opaque sentinel raised on non-standard JSON constants (NaN / Infinity)."""


def _reject_duplicate_keys_opaque(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    try:
        return _reject_duplicate_keys(pairs)
    except ValueError:
        raise _DuplicateJsonKeyError("duplicate JSON object key") from None


def _reject_json_constant(_token: str) -> Any:
    raise _NonStandardJsonConstantError("non-standard JSON constant refused")


def _check_depth_and_nodes(value: Any) -> None:
    stack: list[tuple[Any, int]] = [(value, 0)]
    nodes = 0
    while stack:
        cur, depth = stack.pop()
        if depth > MAX_JSON_DEPTH:
            raise SnapshotValidationError(
                "snapshot_invalid",
                f"snapshot exceeds maximum nesting depth ({MAX_JSON_DEPTH})",
            )
        nodes += 1
        if nodes > MAX_JSON_NODES:
            raise SnapshotValidationError(
                "snapshot_invalid",
                f"snapshot exceeds maximum node count ({MAX_JSON_NODES})",
            )
        if isinstance(cur, float):
            if not math.isfinite(cur):
                raise SnapshotValidationError(
                    "snapshot_invalid",
                    "snapshot contains a non-finite floating-point value (refused; value omitted)",
                )
        elif isinstance(cur, int) and not isinstance(cur, bool):
            if abs(cur) > MAX_SAFE_JSON_INT:
                raise SnapshotValidationError(
                    "snapshot_invalid",
                    "snapshot contains an integer outside the RFC 8785 safe domain "
                    "(refused; value omitted)",
                )
        elif isinstance(cur, Mapping):
            nd = depth + 1
            for k, v in cur.items():
                stack.append((k, nd))
                stack.append((v, nd))
        elif isinstance(cur, list):
            nd = depth + 1
            for item in cur:
                stack.append((item, nd))


def load_snapshot_file(path: Path | str) -> dict[str, Any]:
    """Read a host observation / drift export JSON file safely (non-symlink, bounded, strict JSON)."""
    p = Path(path)
    if not str(p).strip() or _has_control_chars(str(p)):
        raise SnapshotValidationError("snapshot_invalid", "snapshot path is empty or invalid")
    parent = p.parent if str(p.parent) else Path(".")
    try:
        dir_fd, resolved = open_trusted_dir_fd(parent, label="snapshot directory")
    except LockfileError:
        raise SnapshotValidationError(
            "snapshot_invalid",
            "cannot open snapshot directory safely (missing, symlink, or unreadable)",
        ) from None
    try:
        raw = read_regular_file_from_dir_fd(
            dir_fd,
            p.name,
            display_path=resolved / p.name,
            label="host observation snapshot",
            max_bytes=MAX_SNAPSHOT_BYTES,
        )
    except LockfileError:
        raise SnapshotValidationError(
            "snapshot_invalid",
            "cannot read snapshot file safely (missing, symlink, non-regular, unreadable, or exceeds size limit)",
        ) from None
    finally:
        os.close(dir_fd)

    if not raw:
        raise SnapshotValidationError("snapshot_invalid", "snapshot file is empty")
    if b"\x00" in raw:
        raise SnapshotValidationError("snapshot_invalid", "snapshot file contains NUL bytes")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise SnapshotValidationError("snapshot_invalid", "snapshot file is not valid UTF-8") from None
    try:
        parsed = json.loads(
            text,
            object_pairs_hook=_reject_duplicate_keys_opaque,
            parse_constant=_reject_json_constant,
        )
    except _DuplicateJsonKeyError:
        raise SnapshotValidationError(
            "snapshot_invalid",
            "snapshot JSON contains duplicate object keys",
        ) from None
    except _NonStandardJsonConstantError:
        raise SnapshotValidationError(
            "snapshot_invalid",
            "snapshot JSON contains a non-standard numeric constant",
        ) from None
    except json.JSONDecodeError as exc:
        raise SnapshotValidationError(
            "snapshot_invalid",
            f"snapshot JSON is malformed at line {exc.lineno}, column {exc.colno}",
        ) from None
    except RecursionError:
        raise SnapshotValidationError(
            "snapshot_invalid",
            "snapshot JSON exceeds maximum parser recursion depth",
        ) from None
    except ValueError:
        raise SnapshotValidationError("snapshot_invalid", "snapshot JSON is malformed") from None
    if not isinstance(parsed, dict):
        raise SnapshotValidationError("snapshot_invalid", "snapshot root must be a JSON object")
    _check_depth_and_nodes(parsed)
    return parsed


# ---------------------------------------------------------------------------
# Privilege escalation, device-trust, and E9 path enforcement
# ---------------------------------------------------------------------------


def _is_truthy_privilege_flag(val: Any) -> bool:
    if isinstance(val, bool):
        return val
    if isinstance(val, int):
        return val != 0
    if isinstance(val, str):
        return val.strip().lower() not in ("", "false", "0", "no", "off", "none")
    return bool(val)


_PLAIN_ACCOUNT_NAME_RE = re.compile(r"^[a-z][a-z0-9._-]{0,63}\Z")
_POSITIVE_UID_RE = re.compile(r"^[1-9][0-9]*\Z")
_NUMERIC_ACCOUNT_RE = re.compile(r"^[+-]?(?:\d+(?:\.\d*)?|\.\d+)\Z")
_LS_SYMBOLIC_MODE_RE = re.compile(r"^[-dlcbps]([r-][w-][xsStT-]){3}[@+.]?\Z")


def _is_forbidden_account(account: Any) -> bool:
    if isinstance(account, bool):
        return False
    if isinstance(account, int):
        return account <= 0
    if isinstance(account, float):
        return (not math.isfinite(account)) or account <= 0.0
    if isinstance(account, str):
        if _has_control_chars(account):
            return True
        stripped = account.strip()
        if not stripped:
            return True
        folded = canonical_casefold(stripped)
        if (
            folded in FORBIDDEN_HOME_USER_NAMES_FOLDED
            or folded == "wheel"
            or folded.startswith("_")
        ):
            return True
        if _NUMERIC_ACCOUNT_RE.match(folded):
            try:
                num = float(folded)
            except ValueError:
                return True
            if (not math.isfinite(num)) or num <= 0.0:
                return True
            return not bool(_POSITIVE_UID_RE.match(folded))
        return not bool(_PLAIN_ACCOUNT_NAME_RE.match(folded))
    return False


def _mode_is_privileged(mode: Any) -> bool:
    """Return True if a file/service mode sets setuid (0o4000), setgid (0o2000), or world-write (0o002)."""
    mode_int: int | None = None
    if isinstance(mode, int) and not isinstance(mode, bool):
        if mode < 0:
            return True
        mode_int = mode
    elif isinstance(mode, str):
        cleaned = mode.strip()
        if _OCTAL_MODE_RE.match(cleaned):
            mode_int = int(cleaned, 8)
        elif _LS_SYMBOLIC_MODE_RE.match(cleaned):
            user_exec = cleaned[3]
            group_exec = cleaned[6]
            other_write = cleaned[8]
            return user_exec in ("s", "S") or group_exec in ("s", "S") or other_write == "w"
        elif re.search(
            r"[ugoa,]*[+=][rwxXst]*s|o[+=][rwxXst]*w|\+s|4[0-7]{3}|2[0-7]{3}|6[0-7]{3}|7[0-7]{3}",
            cleaned,
        ):
            return True
    if mode_int is None:
        return False
    return bool(mode_int & (0o4000 | 0o2000 | 0o002))


def _check_domain_not_device_trust(domain_name: Any) -> None:
    if isinstance(domain_name, str) and canonical_casefold(domain_name.strip()) in _PRIVILEGED_DOMAIN_NAMES_FOLDED:
        raise PrivilegedAdoptionRefusedError(
            "device_trust_refused",
            "adopting any device-trust domain or entry is permanently refused",
        )


def _check_kind_not_privileged(kind_name: Any) -> None:
    if isinstance(kind_name, str):
        folded = canonical_casefold(kind_name.strip())
        if folded in _PRIVILEGED_DOMAIN_NAMES_FOLDED:
            raise PrivilegedAdoptionRefusedError(
                "device_trust_refused",
                "adopting any device-trust entry is permanently refused",
            )
        if folded in _PRIVILEGED_KIND_NAMES_FOLDED:
            raise PrivilegedAdoptionRefusedError(
                "privileged_kind_refused",
                f"adopting privileged entry kind {folded!r} is permanently refused",
            )


def _check_command_no_escalation(argv: Any, *, context: str) -> None:
    tokens: list[str] = []
    if isinstance(argv, list):
        tokens = [t for t in argv if isinstance(t, str)]
    elif isinstance(argv, str):
        tokens = argv.split()
    else:
        return

    for idx, tok in enumerate(tokens):
        base = canonical_casefold(tok.rsplit("/", 1)[-1])
        if base in _ESCALATION_BINARIES_FOLDED:
            raise PrivilegedAdoptionRefusedError(
                "privileged_escalation_refused",
                f"{context}: privilege-escalation binary {base!r} is refused on adopt",
            )
        if base == "chmod":
            for arg in tokens[idx + 1 :]:
                if re.search(r"(?:^|[ugoa,])[+=][rwxXst]*s", arg) or re.fullmatch(
                    r"0?[2467][0-7]{3}", arg
                ):
                    raise PrivilegedAdoptionRefusedError(
                        "privileged_escalation_refused",
                        f"{context}: setuid/setgid chmod invocation is refused on adopt",
                    )
        if base == "chown":
            for arg in tokens[idx + 1 :]:
                owner_part = canonical_casefold(arg.split(":", 1)[0])
                if owner_part in ("root", "0"):
                    raise PrivilegedAdoptionRefusedError(
                        "privileged_escalation_refused",
                        f"{context}: root chown invocation is refused on adopt",
                    )
        if _is_system_unit_or_validator_path(tok):
            raise PrivilegedAdoptionRefusedError(
                "privileged_escalation_refused",
                f"{context}: system-privileged or validator-state path in command is refused",
            )
        if _token_hits_e9_path(tok):
            raise PrivilegedAdoptionRefusedError(
                "e9_privileged_path_refused",
                f"{context}: command references an E9 privileged home path",
            )


_ACCOUNT_KEYS_FOLDED: frozenset[str] = frozenset(
    {"run_as", "runas", "user", "username", "user_name", "owner", "uid", "gid"}
)
_GROUP_KEYS_FOLDED: frozenset[str] = frozenset({"group", "groupname", "group_name"})
_PRIVILEGED_FLAG_KEYS_FOLDED: frozenset[str] = frozenset(
    {
        "privileged",
        "allow_privileged",
        "setuid",
        "setgid",
        "sudo",
        "escalate",
        "root_required",
    }
)
_CAPABILITY_KEYS_FOLDED: frozenset[str] = frozenset(
    {"capabilities", "ambient_capabilities", "cap_add"}
)
_SYSTEM_DOMAIN_KEYS_FOLDED: frozenset[str] = frozenset(
    {"domain", "launchd_domain", "systemd_domain"}
)
_SYSTEM_SCOPE_KEYS_FOLDED: frozenset[str] = frozenset(
    {"scope", "launchd_scope", "systemd_scope"}
)
_SYSTEM_SCOPES_FOLDED: frozenset[str] = frozenset(
    {"system", "system-agent", "system-daemon"}
)
_PATH_FIELDS_FOLDED: frozenset[str] = frozenset(
    {
        "working_dir",
        "workingdirectory",
        "plist_path",
        "unit_path",
        "path",
        "executable",
        "program",
        "dest",
        "destination",
        "dev_path",
        "relpath",
    }
)
_COMMAND_FIELDS_FOLDED: frozenset[str] = frozenset(
    {
        "command",
        "argv",
        "exec",
        "exec_start",
        "execstart",
        "program_arguments",
        "programarguments",
    }
)
_PRIVILEGED_FAMILY_NAMES_FOLDED: frozenset[str] = frozenset(
    {
        "launchd.daemons",
        "launchd.system",
        "systemd.system",
        "sudoers",
        "system.sudoers",
    }
)
_FILE_LIKE_FAMILY_NAMES_FOLDED: frozenset[str] = frozenset(
    {
        "file",
        "files",
        "symlink",
        "symlinks",
        "user_scope.files",
        "user_scope.symlinks",
        "user-scope.files",
        "user-scope.symlinks",
    }
)


def _validate_privilege_fields(
    entry: Mapping[str, Any],
    *,
    context: str,
    check_nested: bool = False,
) -> None:
    """Enforce root/setuid/capability/system-domain/E9/command-escalation refusal on any entry."""
    for raw_key, val in entry.items():
        if not isinstance(raw_key, str):
            continue
        k = canonical_casefold(raw_key.strip())

        if k == "domain":
            _check_domain_not_device_trust(val)
        elif k == "kind":
            _check_kind_not_privileged(val)

        if k in _ACCOUNT_KEYS_FOLDED and _is_forbidden_account(val):
            raise PrivilegedAdoptionRefusedError(
                "privileged_escalation_refused",
                f"{context}: root or system-account execution ({k}) is refused",
            )
        if k in _GROUP_KEYS_FOLDED and (
            _is_forbidden_account(val)
            or (isinstance(val, str) and canonical_casefold(val.strip()) == "wheel")
        ):
            raise PrivilegedAdoptionRefusedError(
                "privileged_escalation_refused",
                f"{context}: privileged group ({k}) is refused",
            )
        if k in _PRIVILEGED_FLAG_KEYS_FOLDED and _is_truthy_privilege_flag(val):
            raise PrivilegedAdoptionRefusedError(
                "privileged_escalation_refused",
                f"{context}: privileged flag {k!r} is refused",
            )
        if k == "mode" and _mode_is_privileged(val):
            raise PrivilegedAdoptionRefusedError(
                "privileged_escalation_refused",
                f"{context}: setuid/setgid/world-writable mode is refused",
            )
        if k in _CAPABILITY_KEYS_FOLDED and val:
            raise PrivilegedAdoptionRefusedError(
                "privileged_escalation_refused",
                f"{context}: Linux capabilities ({k}) are refused",
            )
        if (
            k == "conflict_policy"
            and isinstance(val, str)
            and canonical_casefold(val.strip()) == "overwrite"
        ):
            raise PrivilegedAdoptionRefusedError(
                "privileged_escalation_refused",
                f"{context}: conflict_policy='overwrite' is privileged (M7) and refused",
            )
        if (
            k in _SYSTEM_DOMAIN_KEYS_FOLDED
            and isinstance(val, str)
            and canonical_casefold(val.strip()) == "system"
        ):
            raise PrivilegedAdoptionRefusedError(
                "privileged_escalation_refused",
                f"{context}: system-domain service or unit is refused",
            )
        if (
            k in _SYSTEM_SCOPE_KEYS_FOLDED
            and isinstance(val, str)
            and canonical_casefold(val.strip()) in _SYSTEM_SCOPES_FOLDED
        ):
            raise PrivilegedAdoptionRefusedError(
                "privileged_escalation_refused",
                f"{context}: system-scoped service or launchd agent is refused",
            )
        if k in _PATH_FIELDS_FOLDED and isinstance(val, str):
            if _is_system_unit_or_validator_path(val):
                raise PrivilegedAdoptionRefusedError(
                    "privileged_escalation_refused",
                    f"{context}: privileged system or validator path in {k!r} is refused",
                )
            if _token_hits_e9_path(val):
                raise PrivilegedAdoptionRefusedError(
                    "e9_privileged_path_refused",
                    f"{context}: E9 privileged home path in {k!r} is refused",
                )
        if k == "target":
            if isinstance(val, str):
                if _is_system_unit_or_validator_path(val):
                    raise PrivilegedAdoptionRefusedError(
                        "privileged_escalation_refused",
                        f"{context}: target hits privileged system or validator path and is refused",
                    )
                if _token_hits_e9_path(val) or val.startswith("$"):
                    raise PrivilegedAdoptionRefusedError(
                        "e9_privileged_path_refused",
                        f"{context}: target hits E9 privileged home path or unexpanded env anchor and is refused",
                    )
            elif isinstance(val, Mapping):
                for tkey in ("dev_path", "path", "relpath"):
                    tval = val.get(tkey)
                    if isinstance(tval, str):
                        if _is_system_unit_or_validator_path(tval):
                            raise PrivilegedAdoptionRefusedError(
                                "privileged_escalation_refused",
                                f"{context}: target.{tkey} hits privileged system or validator path",
                            )
                        if _token_hits_e9_path(tval) or tval.startswith("$"):
                            raise PrivilegedAdoptionRefusedError(
                                "e9_privileged_path_refused",
                                f"{context}: target.{tkey} hits E9 privileged home path or unexpanded env anchor",
                            )
        if k in _COMMAND_FIELDS_FOLDED:
            _check_command_no_escalation(val, context=context)
        if k == "pre_action" and isinstance(val, Mapping) and "command" in val:
            _check_command_no_escalation(val["command"], context=context)
        if k == "unit" and isinstance(val, Mapping):
            _validate_privilege_fields(val, context=context, check_nested=check_nested)
            for sub_unit_key in ("launchd", "systemd"):
                sub_unit = val.get(sub_unit_key)
                if isinstance(sub_unit, Mapping):
                    _validate_privilege_fields(
                        sub_unit, context=context, check_nested=check_nested
                    )
        elif check_nested:
            if isinstance(val, Mapping):
                _validate_privilege_fields(val, context=context, check_nested=True)
            elif isinstance(val, list):
                for item in val:
                    if isinstance(item, Mapping):
                        _validate_privilege_fields(item, context=context, check_nested=True)


def _validate_service_safety(service_id: str, entry: Mapping[str, Any]) -> None:
    _scan_emitted_key_name(service_id)
    _check_domain_not_device_trust(service_id)
    _check_kind_not_privileged(service_id)
    _validate_privilege_fields(entry, context="service entry", check_nested=True)


def _validate_user_scope_path_entry(
    entry_path: str,
    entry: Mapping[str, Any],
    *,
    kind: str,
) -> None:
    _scan_emitted_key_name(entry_path, allow_safe_user_path=True)
    if is_privileged_home_path(entry_path):
        raise PrivilegedAdoptionRefusedError(
            "e9_privileged_path_refused",
            f"{kind} path hits E9 privileged home floor or non-user-scope surface and is refused",
        )
    # Apply sensitive private-path scanning (e.g. Documents/, /credentials) after E9
    # so E9 paths retain their exact `e9_privileged_path_refused` code.
    _scan_emitted_key_name(entry_path, allow_safe_user_path=False)
    _validate_privilege_fields(entry, context=f"{kind} entry", check_nested=True)


def _validate_family_entry_safety(
    fam_name: str,
    item_id: str,
    item_obj: Mapping[str, Any],
    *,
    is_file_family: bool,
) -> None:
    fam_folded = canonical_casefold(fam_name.strip())
    if is_file_family:
        kind = "symlink" if "symlink" in fam_folded else "file"
        _validate_user_scope_path_entry(item_id, item_obj, kind=kind)
        _validate_privilege_fields(item_obj, context="drift family entry", check_nested=True)
        return

    _scan_emitted_key_name(item_id)
    _check_domain_not_device_trust(item_id)
    _check_kind_not_privileged(item_id)
    item_id_folded = canonical_casefold(item_id)
    if (
        fam_folded.startswith(("launchd.", "systemd."))
        and any(tok in item_id_folded for tok in (":system-agent:", ":system-daemon:", ":system:"))
    ):
        raise PrivilegedAdoptionRefusedError(
            "privileged_escalation_refused",
            "drift family entry targets a system launchd/systemd scope and is refused",
        )
    if _is_system_unit_or_validator_path(item_id):
        raise PrivilegedAdoptionRefusedError(
            "privileged_escalation_refused",
            "drift family entry identifier references a privileged system or validator path",
        )
    if _token_hits_e9_path(item_id):
        raise PrivilegedAdoptionRefusedError(
            "e9_privileged_path_refused",
            "drift family entry identifier references an E9 privileged home path",
        )
    _validate_privilege_fields(item_obj, context="drift family entry", check_nested=True)


def _validate_config_tree_safety(node: Any, *, path_prefix: tuple[str, ...] = ()) -> None:
    if isinstance(node, Mapping):
        for k, v in node.items():
            if not isinstance(k, str):
                raise SnapshotValidationError(
                    "snapshot_invalid",
                    "config mapping keys must be strings",
                )
            _scan_emitted_key_name(k)
            _check_domain_not_device_trust(k)
            if _token_hits_e9_path(k):
                raise PrivilegedAdoptionRefusedError(
                    "e9_privileged_path_refused",
                    "config key references an E9 privileged home path and is refused",
                )
            _validate_config_tree_safety(v, path_prefix=(*path_prefix, k))
    elif isinstance(node, list):
        for idx, item in enumerate(node):
            _validate_config_tree_safety(item, path_prefix=(*path_prefix, str(idx)))


# ---------------------------------------------------------------------------
# Normalization to canonical key-sorted structures
# ---------------------------------------------------------------------------


def _normalize_keyed_collection(
    raw: Any,
    *,
    section_name: str,
    id_fields: tuple[str, ...],
    check_darwin_dups: bool = False,
) -> dict[str, dict[str, Any]]:
    """Normalize either `{key: obj}` or `[{id_field: key, ...}]` into a sorted dict."""
    out: dict[str, dict[str, Any]] = {}
    seen_folded: set[str] = set()

    if isinstance(raw, Mapping):
        for k, v in raw.items():
            if not isinstance(k, str) or not k:
                raise SnapshotValidationError(
                    "snapshot_invalid",
                    f"{section_name} keys must be non-empty strings",
                )
            if not isinstance(v, Mapping):
                raise SnapshotValidationError(
                    "snapshot_invalid",
                    f"{section_name} entry must be a JSON object",
                )
            if check_darwin_dups:
                fk = darwin_norm_key(k)
                if fk in seen_folded:
                    raise SnapshotValidationError(
                        "duplicate_entry_id",
                        f"{section_name} contains Darwin case-folded duplicate path",
                    )
                seen_folded.add(fk)
            out[k] = dict(v)
    elif isinstance(raw, list):
        for idx, item in enumerate(raw):
            if not isinstance(item, Mapping):
                raise SnapshotValidationError(
                    "snapshot_invalid",
                    f"{section_name}[{idx}] must be a JSON object",
                )
            entry_key: str | None = None
            used_field: str | None = None
            for field in id_fields:
                if field in item and isinstance(item[field], str) and item[field]:
                    entry_key = item[field]
                    used_field = field
                    break
            if entry_key is None or used_field is None:
                raise SnapshotValidationError(
                    "snapshot_invalid",
                    f"{section_name}[{idx}] missing required identifier field ({'/'.join(id_fields)})",
                )
            if entry_key in out:
                raise SnapshotValidationError(
                    "duplicate_entry_id",
                    f"{section_name} contains duplicate entry identifier",
                )
            if check_darwin_dups:
                fk = darwin_norm_key(entry_key)
                if fk in seen_folded:
                    raise SnapshotValidationError(
                        "duplicate_entry_id",
                        f"{section_name} contains Darwin case-folded duplicate path",
                    )
                seen_folded.add(fk)
            rest = {ek: ev for ek, ev in item.items() if ek != used_field}
            out[entry_key] = rest
    else:
        raise SnapshotValidationError(
            "snapshot_invalid",
            f"{section_name} must be a JSON object or list of objects",
        )

    return {k: out[k] for k in sorted(out)}


def _normalize_and_validate_snapshot(snapshot: Mapping[str, Any]) -> dict[str, Any]:
    """Validate all safety fences on ``snapshot`` and return a canonical normalized adopt tree."""
    if not isinstance(snapshot, Mapping):
        raise SnapshotValidationError("snapshot_invalid", "snapshot must be a JSON object")
    _check_depth_and_nodes(snapshot)

    # Check envelope safety (e.g. root identity in darwin_drift export).
    identity = snapshot.get("identity")
    if isinstance(identity, Mapping):
        for id_key, id_val in identity.items():
            if (
                isinstance(id_key, str)
                and canonical_casefold(id_key.strip()) in (*_ACCOUNT_KEYS_FOLDED, "account")
                and _is_forbidden_account(id_val)
            ):
                raise PrivilegedAdoptionRefusedError(
                    "privileged_escalation_refused",
                    "snapshot identity targets root or system account and is refused",
                )

    # Refuse forbidden top-level keys explicitly before anything else.
    for top_key in snapshot:
        if not isinstance(top_key, str) or not top_key or _has_control_chars(top_key):
            raise SnapshotValidationError("snapshot_invalid", "top-level snapshot keys must be valid strings")
        _check_domain_not_device_trust(top_key)
        _check_kind_not_privileged(top_key)
        if top_key not in _ADOPTABLE_TOP_KEYS and top_key not in _ENVELOPE_TOP_KEYS:
            raise SnapshotValidationError(
                "snapshot_invalid",
                "unsupported top-level snapshot section (fail-closed)",
            )

    normalized: dict[str, Any] = {}

    if "services" in snapshot:
        svcs = _normalize_keyed_collection(
            snapshot["services"],
            section_name="services",
            id_fields=("id", "name"),
        )
        for svc_id, svc_obj in svcs.items():
            _validate_service_safety(svc_id, svc_obj)
        normalized["services"] = svcs

    if "user_scope" in snapshot:
        raw_us = snapshot["user_scope"]
        if not isinstance(raw_us, Mapping):
            raise SnapshotValidationError("snapshot_invalid", "user_scope must be a JSON object")
        us_norm: dict[str, Any] = {}
        for sub_key, sub_val in raw_us.items():
            if not isinstance(sub_key, str):
                raise SnapshotValidationError("snapshot_invalid", "user_scope keys must be strings")
            _check_domain_not_device_trust(sub_key)
            _check_kind_not_privileged(sub_key)
            if sub_key == "files":
                files_map = _normalize_keyed_collection(
                    sub_val,
                    section_name="user_scope.files",
                    id_fields=("path", "dest", "destination"),
                    check_darwin_dups=True,
                )
                for fpath, fobj in files_map.items():
                    _validate_user_scope_path_entry(fpath, fobj, kind="file")
                us_norm["files"] = files_map
            elif sub_key == "symlinks":
                syms_map = _normalize_keyed_collection(
                    sub_val,
                    section_name="user_scope.symlinks",
                    id_fields=("path", "dest", "destination"),
                    check_darwin_dups=True,
                )
                for spath, sobj in syms_map.items():
                    _validate_user_scope_path_entry(spath, sobj, kind="symlink")
                us_norm["symlinks"] = syms_map
            elif sub_key in ("artifact_trees", "artifact-tree"):
                trees_map = _normalize_keyed_collection(
                    sub_val,
                    section_name=f"user_scope.{sub_key}",
                    id_fields=("id", "name"),
                )
                for tid, tobj in trees_map.items():
                    _scan_emitted_key_name(tid)
                    _check_domain_not_device_trust(tid)
                    _validate_privilege_fields(
                        tobj, context="artifact-tree entry", check_nested=True
                    )
                us_norm[sub_key] = trees_map
            else:
                raise SnapshotValidationError(
                    "snapshot_invalid",
                    "unsupported user_scope section (fail-closed)",
                )
        normalized["user_scope"] = {k: us_norm[k] for k in sorted(us_norm)}

    if "files" in snapshot:
        files_map = _normalize_keyed_collection(
            snapshot["files"],
            section_name="files",
            id_fields=("path", "dest", "destination"),
            check_darwin_dups=True,
        )
        for fpath, fobj in files_map.items():
            _validate_user_scope_path_entry(fpath, fobj, kind="file")
        normalized["files"] = files_map

    if "symlinks" in snapshot:
        syms_map = _normalize_keyed_collection(
            snapshot["symlinks"],
            section_name="symlinks",
            id_fields=("path", "dest", "destination"),
            check_darwin_dups=True,
        )
        for spath, sobj in syms_map.items():
            _validate_user_scope_path_entry(spath, sobj, kind="symlink")
        normalized["symlinks"] = syms_map

    for cfg_key in ("config", "config_keys", "defaults"):
        if cfg_key in snapshot:
            raw_cfg = snapshot[cfg_key]
            if not isinstance(raw_cfg, Mapping):
                raise SnapshotValidationError("snapshot_invalid", f"{cfg_key} must be a JSON object")
            _validate_config_tree_safety(raw_cfg)
            normalized[cfg_key] = dict(raw_cfg)

    if "families" in snapshot:
        raw_fam = snapshot["families"]
        if not isinstance(raw_fam, Mapping):
            raise SnapshotValidationError("snapshot_invalid", "families must be a JSON object")
        fam_norm: dict[str, Any] = {}
        for fam_name, fam_items in raw_fam.items():
            if not isinstance(fam_name, str) or not fam_name:
                raise SnapshotValidationError("snapshot_invalid", "family names must be non-empty strings")
            _scan_emitted_key_name(fam_name)
            _check_domain_not_device_trust(fam_name)
            _check_kind_not_privileged(fam_name)
            fam_folded = canonical_casefold(fam_name.strip())
            if (
                fam_folded in _PRIVILEGED_FAMILY_NAMES_FOLDED
                or fam_folded.startswith("launchd.daemon")
                or fam_folded.startswith("systemd.system")
                or fam_folded.endswith(".daemons")
            ):
                raise PrivilegedAdoptionRefusedError(
                    "privileged_escalation_refused",
                    "privileged system drift family is refused on adopt",
                )
            is_file_family = fam_folded in _FILE_LIKE_FAMILY_NAMES_FOLDED
            items_map = _normalize_keyed_collection(
                fam_items,
                section_name="families",
                id_fields=("path", "dest", "destination") if is_file_family else ("id", "name", "path"),
                check_darwin_dups=is_file_family,
            )
            for item_id, item_obj in items_map.items():
                _validate_family_entry_safety(
                    fam_name,
                    item_id,
                    item_obj,
                    is_file_family=is_file_family,
                )
            fam_norm[fam_name] = items_map
        normalized["families"] = {k: fam_norm[k] for k in sorted(fam_norm)}

    if "domains" in snapshot:
        raw_domains = snapshot["domains"]
        if not isinstance(raw_domains, Mapping):
            raise SnapshotValidationError("snapshot_invalid", "domains must be a JSON object")
        dom_norm: dict[str, Any] = {}
        for dom_name, dom_obj in raw_domains.items():
            if not isinstance(dom_name, str) or not dom_name:
                raise SnapshotValidationError("snapshot_invalid", "domain names must be non-empty strings")
            _scan_emitted_key_name(dom_name)
            _check_domain_not_device_trust(dom_name)
            if not isinstance(dom_obj, Mapping):
                raise SnapshotValidationError(
                    "snapshot_invalid",
                    "domain entry must be a JSON object",
                )
            entries = dom_obj.get("entries", {})
            if not isinstance(entries, Mapping):
                raise SnapshotValidationError(
                    "snapshot_invalid",
                    "domain entries field must be a JSON object",
                )
            norm_entries: dict[str, Any] = {}
            for kind_name, kind_map in entries.items():
                if not isinstance(kind_name, str) or not kind_name:
                    raise SnapshotValidationError("snapshot_invalid", "domain entry kind must be a string")
                _check_kind_not_privileged(kind_name)
                if kind_name == "service":
                    kmap = _normalize_keyed_collection(
                        kind_map,
                        section_name="domains.entries.service",
                        id_fields=("id", "name"),
                    )
                    for sid, sobj in kmap.items():
                        _validate_service_safety(sid, sobj)
                    norm_entries["service"] = kmap
                elif kind_name in ("file", "symlink"):
                    kmap = _normalize_keyed_collection(
                        kind_map,
                        section_name=f"domains.entries.{kind_name}",
                        id_fields=("path", "dest", "destination"),
                        check_darwin_dups=True,
                    )
                    for epath, eobj in kmap.items():
                        _validate_user_scope_path_entry(epath, eobj, kind=kind_name)
                    norm_entries[kind_name] = kmap
                elif kind_name in ("interlock", "artifact-tree", "unit-writer", "unit-package"):
                    kmap = _normalize_keyed_collection(
                        kind_map,
                        section_name=f"domains.entries.{kind_name}",
                        id_fields=("id", "name"),
                    )
                    for eid, eobj in kmap.items():
                        _scan_emitted_key_name(eid)
                        _check_domain_not_device_trust(eid)
                        _validate_privilege_fields(
                            eobj, context=f"{kind_name} entry", check_nested=True
                        )
                    norm_entries[kind_name] = kmap
                else:
                    raise SnapshotValidationError(
                        "snapshot_invalid",
                        "unsupported domain entry kind (fail-closed)",
                    )
            dom_norm[dom_name] = {"entries": {k: norm_entries[k] for k in sorted(norm_entries)}}
        normalized["domains"] = {k: dom_norm[k] for k in sorted(dom_norm)}

    return {k: normalized[k] for k in sorted(normalized)}


# ---------------------------------------------------------------------------
# Key-path allowlist parsing & deterministic value redaction
# ---------------------------------------------------------------------------


def _escape_json_pointer(segments: Sequence[str]) -> str:
    return "/" + "/".join(seg.replace("~", "~0").replace("/", "~1") for seg in segments)


def _parse_include_path(raw_path: str) -> tuple[str, ...]:
    if not isinstance(raw_path, str) or not raw_path.strip() or _has_control_chars(raw_path):
        raise SnapshotValidationError(
            "include_path_invalid",
            "include_value_paths entries must be non-empty strings without control characters",
        )
    if "*" in raw_path or "?" in raw_path:
        raise SnapshotValidationError(
            "include_path_invalid",
            "wildcards are forbidden in include_value_paths (explicit leaf key paths only)",
        )
    if raw_path.startswith("/"):
        raw_parts = raw_path[1:].split("/")
        if not raw_parts or any(p == "" for p in raw_parts):
            raise SnapshotValidationError(
                "include_path_invalid",
                "malformed JSON Pointer in include_value_paths",
            )
        segs = tuple(p.replace("~1", "/").replace("~0", "~") for p in raw_parts)
    else:
        raw_parts = raw_path.split(".")
        if not raw_parts or any(p == "" for p in raw_parts):
            raise SnapshotValidationError(
                "include_path_invalid",
                "malformed dotted key path in include_value_paths",
            )
        segs = tuple(raw_parts)
    return segs


def _json_type_name(val: Any) -> str:
    if val is None:
        return "null"
    if isinstance(val, bool):
        return "boolean"
    if isinstance(val, int):
        return "integer"
    if isinstance(val, float):
        return "number"
    if isinstance(val, str):
        return "string"
    if isinstance(val, list):
        return "array"
    if isinstance(val, Mapping):
        return "object"
    raise SnapshotValidationError(
        "snapshot_invalid",
        f"unsupported JSON value type: {type(val).__name__}",
    )


def _redacted_placeholder(val: Any) -> dict[str, Any]:
    return {
        "redacted": True,
        "value_type": _json_type_name(val),
    }


def _redact_node(
    node: Any,
    *,
    key_segments: tuple[str, ...],
    allowlist: set[tuple[str, ...]],
    matched_allowlist: set[tuple[str, ...]],
) -> Any:
    if isinstance(node, Mapping):
        if key_segments in allowlist:
            raise SnapshotValidationError(
                "include_path_container_refused",
                "include_value_paths entry targets an object; "
                "only explicit scalar leaf key paths may be included",
            )
        out: dict[str, Any] = {}
        for k in sorted(node):
            v = node[k]
            if not isinstance(k, str):
                raise SnapshotValidationError("snapshot_invalid", "mapping keys must be strings")
            _scan_emitted_key_name(k, allow_safe_user_path=False)
            out[k] = _redact_node(
                v,
                key_segments=(*key_segments, k),
                allowlist=allowlist,
                matched_allowlist=matched_allowlist,
            )
        return out

    if isinstance(node, list):
        if key_segments in allowlist:
            raise SnapshotValidationError(
                "include_path_container_refused",
                "include_value_paths entry targets an array; "
                "only explicit scalar leaf key paths may be included",
            )
        return [
            _redact_node(
                item,
                key_segments=(*key_segments, str(idx)),
                allowlist=allowlist,
                matched_allowlist=matched_allowlist,
            )
            for idx, item in enumerate(node)
        ]

    # Scalar leaf value
    if key_segments in allowlist:
        matched_allowlist.add(key_segments)
        err_code = scan_value_for_secrets_or_private_paths(node, key_segments=key_segments)
        if err_code is not None:
            if err_code == "e9_privileged_path_refused":
                raise PrivilegedAdoptionRefusedError(
                    err_code,
                    "explicitly requested value references an E9 privileged path "
                    "(inclusion refused; value omitted)",
                )
            raise SecretValueRefusedError(
                err_code,
                "explicitly requested value failed secret/private-path scan "
                "(inclusion refused; value omitted)",
            )
        if isinstance(node, str) and _has_control_chars(node):
            raise SnapshotValidationError(
                "snapshot_invalid",
                "explicitly requested value contains control or bidirectional formatting "
                "characters (inclusion refused; value omitted)",
            )
        return {
            "explicitly_included": True,
            "redacted": False,
            "value": node,
            "value_type": _json_type_name(node),
        }

    return _redacted_placeholder(node)


# ---------------------------------------------------------------------------
# Public library API
# ---------------------------------------------------------------------------


def emit_redacted_adopt_candidate(
    snapshot: Mapping[str, Any],
    *,
    target_site_path: Path | str,
    include_value_paths: Iterable[str] = (),
) -> AdoptCandidateResult:
    """Emit a deterministic, redacted State-3 adopt candidate for a private site overlay.

    Parameters
    ----------
    snapshot:
        Parsed host observation or drift export JSON mapping.
    target_site_path:
        Destination private site overlay path (must sit inside a real
        ``tendcf-private-<slug>`` directory; ``tendcf-public-*`` is hard-refused).
    include_value_paths:
        Optional explicit human-picked scalar leaf key paths (JSON Pointer
        ``/a/b/c`` or dotted ``a.b.c``) whose values may be included ONLY after
        passing the strict secret and private-path scanner. Defaults to empty
        (key names and structural skeleton ONLY).

    Notes
    -----
    There is intentionally NO ``allow_privileged`` option in this API.
    """
    target = validate_private_overlay_target(target_site_path)
    normalized = _normalize_and_validate_snapshot(snapshot)

    allowlist: set[tuple[str, ...]] = set()
    for raw_p in include_value_paths:
        segs = _parse_include_path(raw_p)
        allowlist.add(segs)

    matched_allowlist: set[tuple[str, ...]] = set()
    redacted_body = _redact_node(
        normalized,
        key_segments=(),
        allowlist=allowlist,
        matched_allowlist=matched_allowlist,
    )

    unmatched = allowlist - matched_allowlist
    if unmatched:
        raise SnapshotValidationError(
            "include_path_not_found",
            "include_value_paths entry did not match any scalar leaf in snapshot",
        )

    included_pointers = tuple(sorted(_escape_json_pointer(s) for s in matched_allowlist))
    redaction_mode = "selective-allowlist" if included_pointers else "key-names-only"

    doc_without_digest: dict[str, Any] = {
        "schema_version": ADOPT_CANDIDATE_SCHEMA_VERSION,
        "candidate_kind": "adopt-redacted",
        "briefing_mark": BRIEFING_MARK,
        "coverage": CANDIDATE_COVERAGE,
        "unsigned": True,
        "owner_consent_required": True,
        "target_site_slug": target.site_slug,
        "redaction_mode": redaction_mode,
        "included_value_paths": list(included_pointers),
        "candidate": redacted_body,
    }
    try:
        jcs_bytes = rfc8785.dumps(doc_without_digest)
    except (ValueError, TypeError):
        raise SnapshotValidationError(
            "snapshot_invalid",
            "candidate document could not be serialized to RFC 8785 JCS (refused; values omitted)",
        ) from None
    candidate_sha = "sha256:" + hashlib.sha256(jcs_bytes).hexdigest()
    full_doc = {**doc_without_digest, "candidate_sha256": candidate_sha}

    return AdoptCandidateResult(
        document=full_doc,
        candidate_sha256=candidate_sha,
        target_site_slug=target.site_slug,
        briefing_mark=BRIEFING_MARK,
        coverage=CANDIDATE_COVERAGE,
        unsigned=True,
        owner_consent_required=True,
        included_value_paths=included_pointers,
    )


def _atomic_write_private_file(
    output_path: Path,
    content: str,
    *,
    allow_replace: bool = False,
) -> None:
    """Write ``content`` atomically with mode 0600 inside ``adopt-candidates/`` (no-clobber default)."""
    out_target = validate_private_overlay_target(output_path)
    _validate_candidate_output_path(out_target)

    parent = output_path.parent
    try:
        parent.mkdir(parents=True, exist_ok=True)
    except OSError:
        raise SnapshotValidationError(
            "output_write_failed",
            "failed to create adopt-candidates output directory safely",
        ) from None

    # Re-verify parent & target after mkdir (fail closed against symlink races).
    rechecked = validate_private_overlay_target(output_path)
    _validate_candidate_output_path(rechecked)

    try:
        st_existing = os.lstat(output_path)
    except FileNotFoundError:
        st_existing = None
    except OSError:
        raise SnapshotValidationError(
            "output_write_failed",
            "failed to inspect adopt candidate output path",
        ) from None

    if st_existing is not None:
        if stat.S_ISLNK(st_existing.st_mode):
            raise PublicTargetRefusedError(
                "public_target_refused",
                "adopt refuses overwriting a symlink target",
            )
        if not stat.S_ISREG(st_existing.st_mode):
            raise SnapshotValidationError(
                "output_write_failed",
                "adopt candidate output path exists and is not a regular file",
            )
        if not allow_replace:
            raise SnapshotValidationError(
                "output_exists_refused",
                "adopt candidate output file already exists (pass --replace to overwrite an "
                f"existing candidate inside {CANDIDATE_SUBDIR}/)",
            )

    try:
        fd, tmp_name = tempfile.mkstemp(prefix=".adopt-redacted-", suffix=".tmp", dir=str(parent))
    except OSError:
        raise SnapshotValidationError(
            "output_write_failed",
            "failed to create temporary file in adopt-candidates directory",
        ) from None

    tmp_path = Path(tmp_name)
    try:
        try:
            os.fchmod(fd, 0o600)
        except OSError:
            os.close(fd)
            raise SnapshotValidationError(
                "output_write_failed",
                "failed to set permissions on adopt candidate temporary file",
            ) from None
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(content)
                fh.flush()
                os.fsync(fh.fileno())
        except OSError:
            raise SnapshotValidationError(
                "output_write_failed",
                "failed to write adopt candidate temporary file",
            ) from None

        if allow_replace:
            try:
                os.replace(tmp_path, output_path)
            except OSError:
                raise SnapshotValidationError(
                    "output_write_failed",
                    "failed to atomically replace adopt candidate output file",
                ) from None
        else:
            try:
                os.link(tmp_path, output_path)
            except FileExistsError:
                raise SnapshotValidationError(
                    "output_exists_refused",
                    "adopt candidate output file already exists (pass --replace to overwrite an "
                    f"existing candidate inside {CANDIDATE_SUBDIR}/)",
                ) from None
            except OSError:
                raise SnapshotValidationError(
                    "output_write_failed",
                    "failed to atomically create adopt candidate output file",
                ) from None
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass
    except BaseException:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def emit_redacted_adopt_file(
    snapshot_path: Path | str,
    *,
    output_path: Path | str,
    target_site_path: Path | str | None = None,
    include_value_paths: Iterable[str] = (),
    output_format: str | None = None,
    allow_replace: bool = False,
) -> AdoptCandidateResult:
    """Read ``snapshot_path``, validate private target containment, and write redacted candidate."""
    out_p = Path(output_path)
    out_target = validate_private_overlay_target(out_p)
    _validate_candidate_output_path(out_target)
    if target_site_path is not None:
        site_target = validate_private_overlay_target(target_site_path)
        if site_target.site_slug != out_target.site_slug:
            raise PublicTargetRefusedError(
                "target_path_invalid",
                "output path site slug does not match --target-site",
            )
        if out_target.private_root != site_target.private_root:
            raise PublicTargetRefusedError(
                "target_path_invalid",
                "output path must reside strictly inside --target-site",
            )

    snapshot = load_snapshot_file(snapshot_path)
    result = emit_redacted_adopt_candidate(
        snapshot,
        target_site_path=out_p,
        include_value_paths=include_value_paths,
    )

    fmt = output_format
    if fmt is None:
        fmt = "yaml" if out_p.suffix.lower() in (".yml", ".yaml") else "json"
    if fmt not in ("json", "yaml"):
        raise SnapshotValidationError(
            "snapshot_invalid",
            "unsupported output format (expected 'json' or 'yaml')",
        )

    rendered = result.to_yaml() if fmt == "yaml" else result.to_json()
    _atomic_write_private_file(out_p, rendered, allow_replace=allow_replace)
    return result


# ---------------------------------------------------------------------------
# Standalone CLI (`python -m tendcf.adopt_redacted`)
# ---------------------------------------------------------------------------


def _build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m tendcf.adopt_redacted",
        description=(
            "Phase 4 State 3 prep: redacted key-name adopt candidate emitter (Refs #1). "
            "Targets private site overlays (tendcf-private-<slug>) ONLY; restricts file "
            "writes to adopt-candidates/ with no-clobber default; emits key names and "
            "structural skeleton by default; NEVER accepts --allow-privileged."
        ),
    )
    parser.add_argument(
        "--snapshot",
        required=True,
        type=Path,
        help="Path to read-only host observation or drift export JSON snapshot.",
    )
    parser.add_argument(
        "--target-site",
        type=Path,
        default=None,
        help="Path to private site overlay directory (must be tendcf-private-<slug>).",
    )
    parser.add_argument(
        "-o",
        "--output",
        type=Path,
        default=None,
        help=(
            f"Optional output file inside tendcf-private-<slug>/{CANDIDATE_SUBDIR}/ "
            "(omit to print to stdout)."
        ),
    )
    parser.add_argument(
        "--replace",
        action="store_true",
        default=False,
        help=(
            f"Allow replacing an existing candidate regular file inside "
            f"tendcf-private-<slug>/{CANDIDATE_SUBDIR}/ (default refuses overwrite)."
        ),
    )
    parser.add_argument(
        "--format",
        choices=("json", "yaml"),
        default=None,
        help="Output serialization format (default: yaml for .yml/.yaml --output, else json).",
    )
    parser.add_argument(
        "--include-value-path",
        action="append",
        default=[],
        dest="include_value_paths",
        help=(
            "Explicit human-picked scalar leaf key path (JSON Pointer /a/b or dotted a.b) "
            "to include ONLY after passing secret and private-path scanning. Repeatable."
        ),
    )
    return parser


def _check_forbidden_cli_flags(argv: Sequence[str]) -> str | None:
    """Hard-refuse `--allow-privileged` (L1/L2 / Phase 4.2) before argument parsing."""
    for tok in argv:
        if tok == "--":
            break
        lowered = tok.lower()
        if lowered == "--allow-privileged" or lowered.startswith("--allow-privileged="):
            return "--allow-privileged is permanently forbidden on adopt (L1/L2 / Phase 4.2)"
    return None


def main(argv: Sequence[str] | None = None) -> int:
    """Standalone CLI entrypoint (`python -m tendcf.adopt_redacted`)."""
    raw_argv = list(sys.argv[1:] if argv is None else argv)

    forbidden_msg = _check_forbidden_cli_flags(raw_argv)
    if forbidden_msg is not None:
        print(f"error [allow_privileged_forbidden]: {forbidden_msg}", file=sys.stderr)
        return EXIT_USAGE_ERROR

    parser = _build_arg_parser()
    try:
        args = parser.parse_args(raw_argv)
    except SystemExit as exc:
        code = exc.code if isinstance(exc.code, int) else EXIT_USAGE_ERROR
        return EXIT_OK if code == 0 else EXIT_USAGE_ERROR

    if args.target_site is None and args.output is None:
        print(
            "error [non_private_target_refused]: specify --target-site <tendcf-private-<slug>> "
            f"or --output <path inside tendcf-private-<slug>/{CANDIDATE_SUBDIR}/>",
            file=sys.stderr,
        )
        return EXIT_REFUSED

    try:
        if args.output is not None:
            result = emit_redacted_adopt_file(
                args.snapshot,
                output_path=args.output,
                target_site_path=args.target_site,
                include_value_paths=args.include_value_paths,
                output_format=args.format,
                allow_replace=args.replace,
            )
            summary = {
                "briefing_mark": result.briefing_mark,
                "candidate_sha256": result.candidate_sha256,
                "coverage": result.coverage,
                "included_value_paths": list(result.included_value_paths),
                "output_path": str(args.output),
                "owner_consent_required": result.owner_consent_required,
                "redaction_mode": result.redaction_mode,
                "target_site_slug": result.target_site_slug,
                "unsigned": result.unsigned,
            }
            print(json.dumps(summary, indent=2, sort_keys=True))
        else:
            assert args.target_site is not None
            snapshot = load_snapshot_file(args.snapshot)
            result = emit_redacted_adopt_candidate(
                snapshot,
                target_site_path=args.target_site,
                include_value_paths=args.include_value_paths,
            )
            fmt = args.format or "json"
            sys.stdout.write(result.to_yaml() if fmt == "yaml" else result.to_json())
    except AdoptRedactedError as exc:
        print(f"error [{exc.code}]: {exc}", file=sys.stderr)
        return EXIT_REFUSED
    except Exception:  # noqa: BLE001 — L6 fail-closed catch-all: never leak raw values or tracebacks
        print(
            "error [internal_error]: unexpected error while emitting adopt candidate "
            "(details omitted)",
            file=sys.stderr,
        )
        return EXIT_REFUSED

    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
