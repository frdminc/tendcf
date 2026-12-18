"""Toolchain domain: deterministic compiler-emitted `mise.toml` + `mise.lock` (frdminc/tendcf#167).

Renders logical tool declarations (supporting only the four explicit backends
`core:`, `aqua:`, `github:`, and `vfox:`) into:

1. A deterministic, strictly pinned `mise.toml` (or `.config/mise/config.toml`)
   with `[settings] locked = true` and `lockfile = true` and a sorted `[tools]`
   table containing zero floating version specs.
2. A deterministic, digest-bound `mise.lock` containing exact versions,
   explicit backends, HTTPS-only per-platform artifact URLs, and lowercase
   cryptographic SHA-256 checksums (`sha256:<64-hex>`).
3. Standard Schema v11 content-addressed `file` artifact entries (plus an
   optional disjoint `mise` `link-writer` claim) ready for inclusion in a
   signed Goal File with zero schema version bump.

Architectural invariants enforced fail-closed:
- **D10 / D13:** `mise` is strictly the toolchain consumer (never `mise bootstrap`,
  never host services or baseline state — CFEngine owns host baseline and services).
- **R5:** Zero runtime Nix dependency.
- **E9 / Schema v11 parity:** Modes capped to `^0[0-7]{3}$` (non-world-writable),
  NFC + pinned Unicode 14.0 safe repertoire, no path traversal or unresolved
  Darwin aliases, no symlinks on disk reads/writes, and refusal of destinations
  intersecting the validator-held privileged home floor (`HOME_PRIVILEGED_RELPATHS_FOLDED`).
- **Coverage honesty (Issue #167 criterion 4):** Emitted toolchain domains
  default to `not-yet-migrated` and refuse `comprehensive` until end-to-end
  locked device convergence verification has been explicitly established.
- **Determinism:** Identical logical declarations in any dict or list ordering
  yield byte-for-byte identical `mise.toml`, `mise.lock`, SHA-256 digests, and
  Schema v11 `file` entries.
"""

from __future__ import annotations

import argparse
import errno
import hashlib
import hmac
import json
import os
import re
import stat
import sys
import tomllib
import unicodedata
from collections.abc import Collection, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import yaml

from .user_scope import (
    EMBEDDED_TRUST_LITERAL_RE,
    FILE_MODE_RE,
    IDENTIFIER_RE,
    MAX_FILE_BLOB_BYTES,
    REL_LINK_WRITER_KEY_RE,
    RESERVED_USER_DOMAINS,
    UNIX_NAME_RE,
    VALID_CONFLICT_POLICIES,
    PinnedOutputDir,
    canonical_casefold,
    darwin_norm_key,
    find_unsafe_path_char,
    is_darwin_unresolved_alias,
    link_writer_conflicts_with_managed_path,
    validate_canonical_abs_path,
    validate_link_writer_key,
    validate_rel_path,
)

DEFAULT_DOMAIN = "toolchains"
DEFAULT_BUNDLE = "mise-toolchains"
DEFAULT_TOOLCHAIN_ROOT_REL = ".config/mise"
DEFAULT_CONFIG_FILENAME = "config.toml"
DEFAULT_LOCK_FILENAME = "mise.lock"
DEFAULT_MODE = "0644"
DEFAULT_CONFLICT_POLICY = "refuse"
DEFAULT_COVERAGE = "not-yet-migrated"
MISE_WRITER_NAME = "mise"

SUPPORTED_BACKENDS: frozenset[str] = frozenset({"core", "aqua", "github", "vfox"})

# Mise's built-in core tool aliases (mise v2026.12.11 crates/mise-config/src/tools.rs).
# Canonicalized before uniqueness checks, TOML rendering, and lock verification so
# aliases cannot collide silently or emit unresolvable lock keys.
_CORE_TOOL_ALIASES: Mapping[str, str] = {
    "nodejs": "node",
    "golang": "go",
    "dotnet-core": "dotnet",
}

# Staging output names reserved by `--out-dir` (`domain.json`, `targets/...`).
_RESERVED_STAGING_NAMES_FOLDED: frozenset[str] = frozenset({"domain.json", "targets"})

ALLOWED_PLATFORMS: frozenset[str] = frozenset(
    {
        "macos-arm64",
        "macos-x64",
        "macos-x86_64",
        "linux-x86_64",
        "linux-aarch64",
        "linux-x64",
        "linux-arm64",
        "linux-x86_64-musl",
        "linux-aarch64-musl",
        "linux-x64-musl",
        "linux-arm64-musl",
    }
)

# Canonical platform lock keys used by `mise install --locked` (`mise.lock`).
CANONICAL_MISE_PLATFORMS: frozenset[str] = frozenset(
    {
        "macos-arm64",
        "macos-x64",
        "linux-x64",
        "linux-arm64",
        "linux-x64-musl",
        "linux-arm64-musl",
    }
)

# Canonical platform mapping: normalizes accepted aliases (such as `linux-x86_64`
# and `linux-aarch64`) to mise's actual lockfile keys and catches contradictory
# alias pairs targeting the same OS+arch.
_PLATFORM_CANONICAL_GROUP: Mapping[str, str] = {
    "macos-arm64": "macos-arm64",
    "macos-x64": "macos-x64",
    "macos-x86_64": "macos-x64",
    "linux-x64": "linux-x64",
    "linux-x86_64": "linux-x64",
    "linux-arm64": "linux-arm64",
    "linux-aarch64": "linux-arm64",
    "linux-x64-musl": "linux-x64-musl",
    "linux-x86_64-musl": "linux-x64-musl",
    "linux-arm64-musl": "linux-arm64-musl",
    "linux-aarch64-musl": "linux-arm64-musl",
}

ALLOWED_COVERAGES: frozenset[str] = frozenset({"not-yet-migrated", "comprehensive"})

# Forbidden top-level or per-tool keys preserving D13 (CFEngine owns host
# baseline/services; no `mise bootstrap`) and R5 (zero runtime Nix).
FORBIDDEN_D13_R5_KEYS: frozenset[str] = frozenset(
    {
        "bootstrap",
        "mise_bootstrap",
        "services",
        "tasks",
        "hooks",
        "env",
        "system_packages",
        "nix",
        "use_nix",
        "flake",
    }
)

# Exact parity with `tools/v11_contract.py` privileged home path floor (E9 / D6).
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

_SEGMENT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z")
_ALIAS_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}\Z")
_SHA256_PREFIXED_RE = re.compile(r"^sha256:([0-9a-f]{64})\Z")
_SHA256_BARE_RE = re.compile(r"^([0-9a-f]{64})\Z")
_PINNED_VERSION_RE = re.compile(
    r"^v?[0-9]+(?:\.[0-9]+){2,3}"
    r"(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?"
    r"(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?\Z"
)
_HOSTNAME_LABEL_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\Z")
_SINGLE_FILENAME_RE = re.compile(r"^[^/\u0000-\u001f\u007f\ufffe\uffff]{1,255}\Z")

_FLOATING_VERSION_WORDS: frozenset[str] = frozenset(
    {
        "latest",
        "lts",
        "stable",
        "nightly",
        "canary",
        "beta",
        "alpha",
        "rc",
        "current",
        "system",
        "head",
        "main",
        "master",
        "dev",
        "edge",
        "next",
        "rolling",
        "auto",
        "default",
        "none",
        "any",
    }
)

_MAX_DECLARATIONS_FILE_BYTES = MAX_FILE_BLOB_BYTES
_MAX_URL_LENGTH = 2048


# ---------------------------------------------------------------------------
# Typed fail-closed exceptions
# ---------------------------------------------------------------------------


class ToolchainMiseError(ValueError):
    """Base error raised whenever toolchain declarations, paths, or locks fail closed."""

    code: str = "toolchain_mise_error"

    def __init__(self, message: str, *, code: str | None = None) -> None:
        super().__init__(message)
        if code is not None:
            self.code = code


class UnsupportedBackendError(ToolchainMiseError):
    """Raised when a tool uses a missing, unknown, or disallowed backend prefix."""

    code: str = "unsupported_backend"


class UnpinnedVersionError(ToolchainMiseError):
    """Raised when a tool version is floating, ambiguous, partial, or malformed."""

    code: str = "unpinned_version"


class InvalidChecksumError(ToolchainMiseError):
    """Raised when a SHA-256 checksum is missing, wrong-algorithm, or malformed."""

    code: str = "invalid_checksum"


class InvalidArtifactUrlError(ToolchainMiseError):
    """Raised when a platform artifact URL is missing, non-HTTPS, or malformed."""

    code: str = "invalid_artifact_url"


class ToolConflictError(ToolchainMiseError):
    """Raised on duplicate or conflicting tool, alias, or platform declarations."""

    code: str = "tool_conflict"


class MissingPlatformLockError(ToolchainMiseError):
    """Raised when a tool lacks lock entries or misses a required target platform."""

    code: str = "missing_platform_lock"


class UnsafePathError(ToolchainMiseError):
    """Raised on path traversal, symlinks, invalid modes, or privileged path collisions."""

    code: str = "unsafe_path"


class CoveragePolicyError(ToolchainMiseError):
    """Raised when coverage honesty (#167) or D13/R5 boundaries are violated."""

    code: str = "coverage_policy_violation"


class LockVerificationError(ToolchainMiseError):
    """Raised when read-only verification of `mise.toml` + `mise.lock` fails."""

    code: str = "lock_verification_failed"


# ---------------------------------------------------------------------------
# Data models
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class PlatformLock:
    """Digest-bound artifact lock entry for one target platform."""

    platform: str
    url: str
    checksum: str
    size_bytes: int | None = None


@dataclass(frozen=True)
class ToolSpec:
    """Validated logical tool declaration with exact version and platform locks."""

    spec: str
    version: str
    platforms: Mapping[str, PlatformLock]
    alias: str | None = None

    @property
    def backend(self) -> str:
        return self.spec.split(":", 1)[0]

    @property
    def package(self) -> str:
        return self.spec.split(":", 1)[1]

    @property
    def logical_name(self) -> str:
        if self.alias is not None:
            return self.alias
        return self.package.rsplit("/", 1)[-1]

    @property
    def lock_key(self) -> str:
        return canonical_lock_tool_key(self.spec)


@dataclass(frozen=True)
class ToolchainTarget:
    """Schema v11 destination & ownership metadata for emitted `mise` files."""

    owner: str
    group: str
    home: str
    domain: str = DEFAULT_DOMAIN
    bundle: str = DEFAULT_BUNDLE
    toolchain_root_rel: str = DEFAULT_TOOLCHAIN_ROOT_REL
    config_filename: str = DEFAULT_CONFIG_FILENAME
    lock_filename: str = DEFAULT_LOCK_FILENAME
    mode: str = DEFAULT_MODE
    conflict_policy: str = DEFAULT_CONFLICT_POLICY
    coverage: str = DEFAULT_COVERAGE
    verified_locked_convergence: bool = False
    link_writer_relpath: str | None = None


@dataclass(frozen=True)
class RenderedToolchain:
    """Deterministic rendered `mise` config + lockfile + Schema v11 Goal File entries."""

    mise_toml_bytes: bytes
    mise_lock_bytes: bytes
    mise_toml_sha256: str
    mise_lock_sha256: str
    config_path: str
    lock_path: str
    domain_name: str
    file_entries: dict[str, dict[str, Any]]
    link_writer_entries: dict[str, dict[str, Any]]
    domain_doc: dict[str, Any]
    blobs: dict[str, bytes]
    tool_count: int
    platforms: tuple[str, ...]

    def to_summary_dict(self) -> dict[str, Any]:
        return {
            "config_path": self.config_path,
            "lock_path": self.lock_path,
            "domain": self.domain_name,
            "coverage": self.domain_doc["coverage"],
            "mise_toml_sha256": self.mise_toml_sha256,
            "mise_lock_sha256": self.mise_lock_sha256,
            "tool_count": self.tool_count,
            "platforms": list(self.platforms),
            "blob_keys": sorted(self.blobs.keys()),
            "domain_doc": self.domain_doc,
        }


@dataclass(frozen=True)
class LockVerificationResult:
    """Read-only verification verdict comparing observed `mise` files to expected digests."""

    ok: bool
    status: str  # "verified" | "drifted" | "missing" | "invalid"
    config_sha256: str | None
    lock_sha256: str | None
    expected_config_sha256: str
    expected_lock_sha256: str
    findings: tuple[str, ...]

    def assert_verified(self) -> None:
        if not self.ok:
            detail = "; ".join(self.findings) if self.findings else f"status={self.status}"
            raise LockVerificationError(f"mise lock verification failed ({self.status}): {detail}")

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "status": self.status,
            "config_sha256": self.config_sha256,
            "lock_sha256": self.lock_sha256,
            "expected_config_sha256": self.expected_config_sha256,
            "expected_lock_sha256": self.expected_lock_sha256,
            "findings": list(self.findings),
        }


# ---------------------------------------------------------------------------
# Primitive validators (fail closed)
# ---------------------------------------------------------------------------


def _is_exact_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _check_safe_nfc_ascii_or_repertoire(text: str, *, label: str, exc_cls: type[ToolchainMiseError]) -> None:
    if "\x00" in text:
        raise exc_cls(f"{label}: contains NUL byte")
    unsafe = find_unsafe_path_char(text)
    if unsafe is not None:
        raise exc_cls(f"{label}: contains disallowed codepoint {unsafe}")
    if unicodedata.normalize("NFC", text) != text:
        raise exc_cls(f"{label}: string {text!r} is not NFC-normalized")


def validate_sha256_checksum(checksum: Any, *, label: str = "checksum") -> str:
    """Validate and canonicalize a SHA-256 digest to `sha256:<64-lowercase-hex>`.

    Accepts either `sha256:<64-lowercase-hex>` or bare `<64-lowercase-hex>`.
    Rejects uppercase hex, wrong lengths, non-SHA-256 algorithms, whitespace,
    and missing/non-string values.
    """
    if not isinstance(checksum, str) or not checksum:
        raise InvalidChecksumError(f"{label}: missing or non-string SHA-256 checksum")
    m = _SHA256_PREFIXED_RE.match(checksum)
    if m is not None:
        return f"sha256:{m.group(1)}"
    m_bare = _SHA256_BARE_RE.match(checksum)
    if m_bare is not None:
        return f"sha256:{m_bare.group(1)}"
    raise InvalidChecksumError(
        f"{label}: invalid SHA-256 checksum {checksum!r} "
        "(expected 'sha256:<64-lowercase-hex>' or 64-char lowercase hex digest)"
    )


def validate_tool_spec(spec: Any, *, label: str = "tool") -> tuple[str, str, str]:
    """Validate `<backend>:<package>` against the 4 allowed backends (`core`, `aqua`, `github`, `vfox`).

    Returns `(canonical_spec, backend, package)`.
    """
    if not isinstance(spec, str) or not spec:
        raise UnsupportedBackendError(f"{label}: tool specification must be a non-empty string")
    _check_safe_nfc_ascii_or_repertoire(spec, label=label, exc_cls=UnsupportedBackendError)
    if any(ch.isspace() for ch in spec):
        raise UnsupportedBackendError(f"{label}: tool specification {spec!r} must not contain whitespace")
    if EMBEDDED_TRUST_LITERAL_RE.search(spec):
        raise UnsupportedBackendError(f"{label}: tool specification {spec!r} embeds a trust literal")
    if ":" not in spec:
        raise UnsupportedBackendError(
            f"{label}: tool {spec!r} must declare an explicit backend prefix "
            f"({', '.join(f'{b}:' for b in sorted(SUPPORTED_BACKENDS))})"
        )
    backend, package = spec.split(":", 1)
    if backend not in SUPPORTED_BACKENDS:
        raise UnsupportedBackendError(
            f"{label}: unsupported backend {backend!r} in {spec!r}; "
            f"allowed backends are {sorted(SUPPORTED_BACKENDS)}"
        )
    if not package or ":" in package or "\\" in package:
        raise UnsupportedBackendError(f"{label}: malformed package identifier {package!r} in {spec!r}")
    parts = package.split("/")
    if any(not p or p in (".", "..") or not _SEGMENT_RE.match(p) for p in parts):
        raise UnsupportedBackendError(
            f"{label}: invalid package segments in {spec!r} (must be safe ASCII identifiers)"
        )
    if backend == "core":
        if len(parts) != 1:
            raise UnsupportedBackendError(f"{label}: 'core:' tool {spec!r} must be a single name (no '/')")
        alias_target = _CORE_TOOL_ALIASES.get(package.lower())
        if alias_target is not None:
            package = alias_target
            spec = f"core:{package}"
    if backend == "aqua" and not (2 <= len(parts) <= 4):
        raise UnsupportedBackendError(
            f"{label}: 'aqua:' tool {spec!r} must be '<owner>/<repo>' or '<owner>/<repo>/<subpath>'"
        )
    if backend == "github" and len(parts) != 2:
        raise UnsupportedBackendError(f"{label}: 'github:' tool {spec!r} must be '<owner>/<repo>'")
    if backend == "vfox" and not (1 <= len(parts) <= 2):
        raise UnsupportedBackendError(
            f"{label}: 'vfox:' tool {spec!r} must be '<plugin>' or '<owner>/<repo>'"
        )
    return spec, backend, package


def validate_pinned_version(version: Any, *, label: str = "version") -> str:
    """Validate an exact pinned tool version; reject floating, partial, or range specs."""
    if not isinstance(version, str) or not version:
        raise UnpinnedVersionError(f"{label}: version must be a non-empty string")
    _check_safe_nfc_ascii_or_repertoire(version, label=label, exc_cls=UnpinnedVersionError)
    if len(version) > 128:
        raise UnpinnedVersionError(f"{label}: version {version!r} exceeds 128 characters")
    if any(ch.isspace() for ch in version):
        raise UnpinnedVersionError(f"{label}: version {version!r} must not contain whitespace")
    low = version.lower()
    if low in _FLOATING_VERSION_WORDS:
        raise UnpinnedVersionError(f"{label}: floating version keyword {version!r} is forbidden")
    if ":" in version:
        raise UnpinnedVersionError(f"{label}: dynamic/prefixed version spec {version!r} is forbidden")
    if any(ch in version for ch in "*^~><=,&|?[](){}$`';\"\\"):
        raise UnpinnedVersionError(f"{label}: range/wildcard version spec {version!r} is forbidden")
    if not _PINNED_VERSION_RE.match(version):
        raise UnpinnedVersionError(
            f"{label}: version {version!r} is not an exact pinned version "
            "(requires at least MAJOR.MINOR.PATCH, e.g. '1.2.3')"
        )
    # Reject floating keywords hidden inside pre-release tokens (e.g. "1.2.3-latest").
    if "-" in version:
        prerelease = version.split("-", 1)[1].split("+", 1)[0]
        for tok in re.split(r"[.-]", prerelease.lower()):
            if tok in ("latest", "lts", "stable", "nightly", "canary", "rolling", "head"):
                raise UnpinnedVersionError(
                    f"{label}: version {version!r} contains floating pre-release token {tok!r}"
                )
    return version


def canonical_lock_tool_key(spec: str) -> str:
    """Return mise's canonical `mise.lock` `[tools.<key>]` table name for a validated spec.

    Mise resolves `core:<tool>` tools to short names in `mise.lock` (e.g.,
    `[[tools.node]]` with `backend = "core:node"`), while non-core backends
    (`aqua:...`, `github:...`, `vfox:...`) keep their full backend-prefixed key.
    """
    _, backend, package = validate_tool_spec(spec, label="lock_key")
    if backend == "core":
        return package
    return spec


def validate_platform_name(platform: Any, *, label: str = "platform") -> str:
    """Validate an accepted input target platform name."""
    if not isinstance(platform, str) or not platform:
        raise MissingPlatformLockError(f"{label}: platform key must be a non-empty string")
    _check_safe_nfc_ascii_or_repertoire(platform, label=label, exc_cls=MissingPlatformLockError)
    if platform not in ALLOWED_PLATFORMS:
        raise MissingPlatformLockError(
            f"{label}: unsupported platform {platform!r}; allowed: {sorted(ALLOWED_PLATFORMS)}"
        )
    return platform


def canonicalize_platform_name(platform: Any, *, label: str = "platform") -> str:
    """Validate and canonicalize a platform name to mise's `mise.lock` platform key."""
    validated = validate_platform_name(platform, label=label)
    return _PLATFORM_CANONICAL_GROUP[validated]


def validate_artifact_url(url: Any, *, label: str = "url") -> str:
    """Validate an HTTPS-only artifact URL (rejecting `http://`, local paths, credentials, traversal)."""
    if not isinstance(url, str) or not url:
        raise InvalidArtifactUrlError(f"{label}: artifact URL must be a non-empty string")
    if len(url) > _MAX_URL_LENGTH:
        raise InvalidArtifactUrlError(f"{label}: artifact URL exceeds {_MAX_URL_LENGTH} characters")
    _check_safe_nfc_ascii_or_repertoire(url, label=label, exc_cls=InvalidArtifactUrlError)
    if any(ch.isspace() for ch in url) or "\\" in url:
        raise InvalidArtifactUrlError(f"{label}: artifact URL {url!r} contains whitespace or backslash")
    if not url.startswith("https://"):
        raise InvalidArtifactUrlError(
            f"{label}: artifact URL {url!r} must start with lowercase 'https://'"
        )
    try:
        parsed = urlsplit(url)
    except ValueError as exc:
        raise InvalidArtifactUrlError(f"{label}: malformed artifact URL {url!r}: {exc}") from exc
    if parsed.scheme != "https":
        raise InvalidArtifactUrlError(
            f"{label}: artifact URL {url!r} must use 'https://' (got scheme {parsed.scheme!r})"
        )
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise InvalidArtifactUrlError(f"{label}: artifact URL {url!r} must not embed credentials")
    if parsed.fragment:
        raise InvalidArtifactUrlError(f"{label}: artifact URL {url!r} must not include a '#' fragment")
    try:
        port = parsed.port
    except ValueError as exc:
        raise InvalidArtifactUrlError(f"{label}: artifact URL {url!r} has invalid port: {exc}") from exc
    if port is not None and not (1 <= port <= 65535):
        raise InvalidArtifactUrlError(f"{label}: artifact URL {url!r} port {port} out of range")
    hostname = parsed.hostname
    if not hostname or len(hostname) > 253:
        raise InvalidArtifactUrlError(f"{label}: artifact URL {url!r} has missing or invalid hostname")
    host_labels = hostname.split(".")
    if len(host_labels) < 2 or any(not _HOSTNAME_LABEL_RE.match(lbl) for lbl in host_labels):
        raise InvalidArtifactUrlError(
            f"{label}: artifact URL {url!r} hostname {hostname!r} must be a valid FQDN"
        )
    if not parsed.path or not parsed.path.startswith("/") or parsed.path == "/":
        raise InvalidArtifactUrlError(f"{label}: artifact URL {url!r} must have a non-root resource path")
    path_segs = parsed.path.split("/")[1:]
    if any(seg in (".", "..") for seg in path_segs):
        raise InvalidArtifactUrlError(f"{label}: artifact URL {url!r} contains dot-segment path traversal")
    return url


def _validate_alias(alias: Any, *, label: str) -> str | None:
    if alias is None:
        return None
    if not isinstance(alias, str) or not _ALIAS_RE.match(alias):
        raise ToolConflictError(f"{label}: invalid tool alias {alias!r}")
    _check_safe_nfc_ascii_or_repertoire(alias, label=label, exc_cls=ToolConflictError)
    return alias


# ---------------------------------------------------------------------------
# Privileged-path floor & Schema v11 target path validation (E9 / D6 parity)
# ---------------------------------------------------------------------------


def _rel_hits_home_floor(rel_folded: str) -> bool:
    if not rel_folded:
        return True
    for hrel in HOME_PRIVILEGED_RELPATHS_FOLDED:
        if rel_folded == hrel or rel_folded.startswith(hrel + "/") or hrel.startswith(rel_folded + "/"):
            return True
    return False


def _parent_prefix_hits_home_floor(parent_rel_folded: str, prefix_no_star_folded: str) -> bool:
    if parent_rel_folded:
        for hrel in HOME_PRIVILEGED_RELPATHS_FOLDED:
            if parent_rel_folded == hrel or parent_rel_folded.startswith(hrel + "/"):
                return True
    for hrel in HOME_PRIVILEGED_RELPATHS_FOLDED:
        parts = hrel.split("/")
        cur_rel = ""
        for part in parts:
            if cur_rel == parent_rel_folded and part.startswith(prefix_no_star_folded):
                return True
            cur_rel = f"{cur_rel}/{part}" if cur_rel else part
    return False


def _validate_safe_user_home(home: str, owner: str) -> str:
    """Validate `home` is an exact two-segment `/Users/<owner>` or `/home/<owner>` path."""
    err = validate_canonical_abs_path(home, label=f"home for user {owner!r}")
    if err is not None:
        raise UnsafePathError(err)
    norm_home = darwin_norm_key(home)
    if norm_home in HOME_ROOT_ANCESTORS_FOLDED:
        raise UnsafePathError(f"home path {home!r} cannot be a system root or home parent directory")
    for sp in SYSTEM_VALIDATOR_STATE_PATHS_FOLDED:
        if norm_home == sp or norm_home.startswith(sp + "/") or sp.startswith(norm_home + "/"):
            raise UnsafePathError(f"home path {home!r} intersects validator state path {sp!r}")
    parts = norm_home.strip("/").split("/")
    if len(parts) != 2 or parts[0] not in ("users", "home"):
        raise UnsafePathError(
            f"home path {home!r} must be an exact non-root user home (/Users/<user> or /home/<user>)"
        )
    home_user = parts[1]
    owner_cf = canonical_casefold(owner)
    if home_user in FORBIDDEN_HOME_USER_NAMES_FOLDED or home_user.startswith("_"):
        raise UnsafePathError(f"home path {home!r} targets forbidden/system user {home_user!r}")
    if home_user != owner_cf:
        raise UnsafePathError(
            f"home path {home!r} belongs to user {home_user!r}, which does not match owner {owner!r}"
        )
    return home


def _validate_single_filename(filename: Any, *, label: str) -> str:
    if not isinstance(filename, str) or not filename or filename in (".", ".."):
        raise UnsafePathError(f"{label}: invalid filename {filename!r}")
    if not _SINGLE_FILENAME_RE.match(filename) or "\\" in filename:
        raise UnsafePathError(f"{label}: filename {filename!r} contains path separators or disallowed chars")
    _check_safe_nfc_ascii_or_repertoire(filename, label=label, exc_cls=UnsafePathError)
    if EMBEDDED_TRUST_LITERAL_RE.search(filename):
        raise UnsafePathError(f"{label}: filename {filename!r} embeds a trust literal")
    return filename


def _validate_target(target: ToolchainTarget) -> tuple[str, str, str | None]:
    """Validate `ToolchainTarget` and return `(config_abs_path, lock_abs_path, link_writer_abs_key)`."""
    if not isinstance(target, ToolchainTarget):
        raise ToolchainMiseError("target must be a ToolchainTarget instance")

    # Owner & group (POSIX unix_name, non-root / non-system)
    if not isinstance(target.owner, str) or not (1 <= len(target.owner) <= 32) or not UNIX_NAME_RE.match(target.owner):
        raise UnsafePathError(f"invalid owner {target.owner!r} (expected POSIX unix_name)")
    owner_cf = canonical_casefold(target.owner)
    if owner_cf in FORBIDDEN_HOME_USER_NAMES_FOLDED or target.owner.startswith("_"):
        raise UnsafePathError(f"owner {target.owner!r} is a forbidden system/shared user")
    if not isinstance(target.group, str) or not (1 <= len(target.group) <= 32) or not UNIX_NAME_RE.match(target.group):
        raise UnsafePathError(f"invalid group {target.group!r} (expected POSIX unix_name)")

    # Domain & bundle identifiers
    if not isinstance(target.domain, str) or not (1 <= len(target.domain) <= 64) or not IDENTIFIER_RE.match(target.domain):
        raise ToolchainMiseError(f"invalid domain identifier {target.domain!r}")
    if target.domain in RESERVED_USER_DOMAINS:
        raise CoveragePolicyError(
            f"toolchain domain cannot use reserved domain {target.domain!r} (D13 separation)"
        )
    if not isinstance(target.bundle, str) or not (1 <= len(target.bundle) <= 64) or not IDENTIFIER_RE.match(target.bundle):
        raise ToolchainMiseError(f"invalid bundle identifier {target.bundle!r}")

    # Mode cap (^0[0-7]{3}$ and never world-writable)
    if not isinstance(target.mode, str) or not FILE_MODE_RE.match(target.mode):
        raise UnsafePathError(
            f"invalid file mode {target.mode!r}: must match Schema v11 cap '^0[0-7]{{3}}$' "
            "(forbids setuid/setgid/sticky bits)"
        )
    if int(target.mode, 8) & 0o002:
        raise UnsafePathError(f"refused world-writable file mode {target.mode!r} for toolchain artifact")

    # Conflict policy
    if not isinstance(target.conflict_policy, str) or target.conflict_policy not in VALID_CONFLICT_POLICIES:
        raise ToolchainMiseError(
            f"invalid conflict_policy {target.conflict_policy!r}; expected one of {sorted(VALID_CONFLICT_POLICIES)}"
        )

    # Coverage honesty (#167 criterion 4)
    if not isinstance(target.coverage, str) or target.coverage not in ALLOWED_COVERAGES:
        raise CoveragePolicyError(
            f"invalid toolchain coverage {target.coverage!r}; allowed: {sorted(ALLOWED_COVERAGES)}"
        )
    if not isinstance(target.verified_locked_convergence, bool):
        raise CoveragePolicyError("verified_locked_convergence must be a bool")
    if target.coverage == "comprehensive" and not target.verified_locked_convergence:
        raise CoveragePolicyError(
            "refused coverage='comprehensive' for toolchain domain without "
            "verified_locked_convergence=True (Issue #167 criterion 4: keep "
            "'not-yet-migrated' until end-to-end locked verification passes on target hosts)"
        )

    # Home and toolchain root path validation + E9 privileged home floor
    home = _validate_safe_user_home(target.home, target.owner)
    root_err = validate_rel_path(target.toolchain_root_rel, label="toolchain_root_rel")
    if root_err is not None:
        raise UnsafePathError(root_err)
    if "\\" in target.toolchain_root_rel:
        raise UnsafePathError(f"toolchain_root_rel {target.toolchain_root_rel!r} must not contain backslashes")
    root_rel_folded = canonical_casefold(target.toolchain_root_rel)
    if _rel_hits_home_floor(root_rel_folded):
        raise UnsafePathError(
            f"toolchain_root_rel {target.toolchain_root_rel!r} intersects the validator-held "
            "privileged home path floor (E9)"
        )

    cfg_name = _validate_single_filename(target.config_filename, label="config_filename")
    lock_name = _validate_single_filename(target.lock_filename, label="lock_filename")
    if canonical_casefold(cfg_name) == canonical_casefold(lock_name):
        raise UnsafePathError(
            f"config_filename {cfg_name!r} and lock_filename {lock_name!r} collide under Darwin case-folding"
        )
    for fname_label, fname in (("config_filename", cfg_name), ("lock_filename", lock_name)):
        if canonical_casefold(fname) in _RESERVED_STAGING_NAMES_FOLDED:
            raise UnsafePathError(
                f"{fname_label} {fname!r} collides with reserved staging output name "
                f"({sorted(_RESERVED_STAGING_NAMES_FOLDED)})"
            )

    cfg_rel = f"{target.toolchain_root_rel}/{cfg_name}"
    lock_rel = f"{target.toolchain_root_rel}/{lock_name}"
    for rel_label, rel_val in (("config path", cfg_rel), ("lock path", lock_rel)):
        if _rel_hits_home_floor(canonical_casefold(rel_val)):
            raise UnsafePathError(f"{rel_label} {rel_val!r} intersects privileged home path floor (E9)")

    config_abs = f"{home}/{cfg_rel}"
    lock_abs = f"{home}/{lock_rel}"
    for abs_label, abs_val in (("config_path", config_abs), ("lock_path", lock_abs)):
        aerr = validate_canonical_abs_path(abs_val, label=abs_label)
        if aerr is not None:
            raise UnsafePathError(aerr)

    link_writer_abs: str | None = None
    if target.link_writer_relpath is not None:
        lw_rel = target.link_writer_relpath
        if not isinstance(lw_rel, str) or not (1 <= len(lw_rel) <= 1024) or not REL_LINK_WRITER_KEY_RE.match(lw_rel):
            raise UnsafePathError(f"invalid link_writer_relpath {lw_rel!r}")
        if "\\" in lw_rel:
            raise UnsafePathError(f"link_writer_relpath {lw_rel!r} must not contain backslashes")
        _check_safe_nfc_ascii_or_repertoire(lw_rel, label="link_writer_relpath", exc_cls=UnsafePathError)
        if EMBEDDED_TRUST_LITERAL_RE.search(lw_rel):
            raise UnsafePathError(f"link_writer_relpath {lw_rel!r} embeds a trust literal")
        lw_rel_folded = canonical_casefold(lw_rel)
        if lw_rel_folded.endswith("*"):
            parent_rel, _, base_star = lw_rel_folded.rpartition("/")
            if _parent_prefix_hits_home_floor(parent_rel, base_star[:-1]):
                raise UnsafePathError(
                    f"link_writer_relpath {lw_rel!r} intersects privileged home path floor (E9)"
                )
        elif _rel_hits_home_floor(lw_rel_folded):
            raise UnsafePathError(
                f"link_writer_relpath {lw_rel!r} intersects privileged home path floor (E9)"
            )
        link_writer_abs = f"{home}/{lw_rel}"
        lw_err = validate_link_writer_key(link_writer_abs, label="link_writer")
        if lw_err is not None:
            raise UnsafePathError(lw_err)
        if link_writer_conflicts_with_managed_path(link_writer_abs, config_abs):
            raise UnsafePathError(
                f"link_writer {link_writer_abs!r} conflicts with managed file {config_abs!r}"
            )
        if link_writer_conflicts_with_managed_path(link_writer_abs, lock_abs):
            raise UnsafePathError(
                f"link_writer {link_writer_abs!r} conflicts with managed file {lock_abs!r}"
            )

    return config_abs, lock_abs, link_writer_abs


# ---------------------------------------------------------------------------
# Tool declaration parsing & conflict proofs
# ---------------------------------------------------------------------------


def _parse_single_platform_lock(platform_key: Any, raw_entry: Any, *, tool_label: str) -> tuple[str, PlatformLock]:
    raw_plat = validate_platform_name(platform_key, label=f"{tool_label} platform")
    canon_plat = _PLATFORM_CANONICAL_GROUP[raw_plat]
    if isinstance(raw_entry, PlatformLock):
        entry_plat = validate_platform_name(raw_entry.platform, label=f"{tool_label} PlatformLock.platform")
        if _PLATFORM_CANONICAL_GROUP[entry_plat] != canon_plat:
            raise ToolConflictError(
                f"{tool_label}: PlatformLock.platform {raw_entry.platform!r} != key {raw_plat!r}"
            )
        url = validate_artifact_url(raw_entry.url, label=f"{tool_label}[{raw_plat}].url")
        checksum = validate_sha256_checksum(raw_entry.checksum, label=f"{tool_label}[{raw_plat}].checksum")
        size_bytes = raw_entry.size_bytes
    elif isinstance(raw_entry, Mapping):
        for k in raw_entry:
            if k in FORBIDDEN_D13_R5_KEYS:
                raise CoveragePolicyError(f"{tool_label}[{raw_plat}]: forbidden key {k!r} (D13/R5)")
        extra = set(raw_entry) - {"url", "checksum", "size_bytes"}
        if extra:
            raise ToolchainMiseError(
                f"{tool_label}[{raw_plat}]: unexpected lock keys {sorted(extra)}"
            )
        url = validate_artifact_url(raw_entry.get("url"), label=f"{tool_label}[{raw_plat}].url")
        checksum = validate_sha256_checksum(raw_entry.get("checksum"), label=f"{tool_label}[{raw_plat}].checksum")
        size_bytes = raw_entry.get("size_bytes")
    else:
        raise MissingPlatformLockError(f"{tool_label}[{raw_plat}]: lock entry must be a mapping or PlatformLock")

    if size_bytes is not None:
        if not _is_exact_int(size_bytes) or size_bytes <= 0:
            raise ToolchainMiseError(f"{tool_label}[{raw_plat}].size_bytes must be a positive integer")
    return raw_plat, PlatformLock(platform=canon_plat, url=url, checksum=checksum, size_bytes=size_bytes)


def _normalize_tool_platforms(
    raw_platforms: Any,
    *,
    tool_label: str,
    required_platforms: frozenset[str],
) -> dict[str, PlatformLock]:
    if not isinstance(raw_platforms, Mapping) or not raw_platforms:
        raise MissingPlatformLockError(
            f"{tool_label}: must declare at least one platform lock entry under 'platforms'"
        )
    normalized: dict[str, PlatformLock] = {}
    seen_folded: dict[str, str] = {}
    seen_groups: dict[str, str] = {}
    for pkey, pval in raw_platforms.items():
        raw_plat, plock = _parse_single_platform_lock(pkey, pval, tool_label=tool_label)
        p_cf = canonical_casefold(raw_plat)
        if p_cf in seen_folded:
            raise ToolConflictError(
                f"{tool_label}: duplicate/case-colliding platform {raw_plat!r} vs {seen_folded[p_cf]!r}"
            )
        seen_folded[p_cf] = raw_plat
        pgroup = plock.platform
        if pgroup in seen_groups:
            raise ToolConflictError(
                f"{tool_label}: conflicting alias platforms {raw_plat!r} and {seen_groups[pgroup]!r} "
                f"both target {pgroup!r}"
            )
        seen_groups[pgroup] = raw_plat
        normalized[pgroup] = plock

    for req in sorted(required_platforms):
        req_canon = canonicalize_platform_name(req, label="required_platforms")
        if req_canon not in normalized:
            raise MissingPlatformLockError(
                f"{tool_label}: missing lock entry for required platform {req_canon!r} "
                f"(present: {sorted(normalized)})"
            )
    return dict(sorted(normalized.items(), key=lambda kv: kv[0].encode("utf-8")))


def _coerce_tool_item(item: Any, *, idx_label: str, required_platforms: frozenset[str]) -> ToolSpec:
    if isinstance(item, ToolSpec):
        spec, _, _ = validate_tool_spec(item.spec, label=idx_label)
        version = validate_pinned_version(item.version, label=f"{spec}.version")
        alias = _validate_alias(item.alias, label=f"{spec}.alias")
        platforms = _normalize_tool_platforms(
            item.platforms, tool_label=spec, required_platforms=required_platforms
        )
        return ToolSpec(spec=spec, version=version, platforms=platforms, alias=alias)

    if not isinstance(item, Mapping):
        raise ToolchainMiseError(f"{idx_label}: tool declaration must be a mapping or ToolSpec")

    for k in item:
        if k in FORBIDDEN_D13_R5_KEYS:
            raise CoveragePolicyError(f"{idx_label}: forbidden key {k!r} (D13/R5)")

    extra = set(item) - {"tool", "spec", "version", "platforms", "alias"}
    if extra:
        raise ToolchainMiseError(f"{idx_label}: unexpected tool keys {sorted(extra)}")

    has_tool = "tool" in item
    has_spec = "spec" in item
    if has_tool and has_spec:
        raise ToolConflictError(f"{idx_label}: declare exactly one of 'tool' or 'spec', not both")
    raw_spec = item.get("tool") if has_tool else item.get("spec")
    spec, _, _ = validate_tool_spec(raw_spec, label=idx_label)
    version = validate_pinned_version(item.get("version"), label=f"{spec}.version")
    alias = _validate_alias(item.get("alias"), label=f"{spec}.alias")
    platforms = _normalize_tool_platforms(
        item.get("platforms"), tool_label=spec, required_platforms=required_platforms
    )
    return ToolSpec(spec=spec, version=version, platforms=platforms, alias=alias)


def parse_tool_declarations(
    data: Any,
    *,
    required_platforms: Collection[str] | None = None,
) -> tuple[ToolSpec, ...]:
    """Parse, validate, conflict-check, and deterministically sort logical tool declarations.

    Accepts:
    - A document mapping `{"tools": <dict | list>, ...}` (optional `contract_version: 1`,
      optional `required_platforms: [...]`),
    - A sequence of `ToolSpec` or tool mappings `[{"tool": "core:python", ...}, ...]`, or
    - A direct mapping `{"core:python": {"version": "3.12.8", "platforms": {...}}, ...}`.
    """
    req_plats_set: set[str] = set()
    if required_platforms is not None:
        for p in required_platforms:
            req_plats_set.add(canonicalize_platform_name(p, label="required_platforms"))

    raw_items: list[tuple[str, Any]] = []
    if isinstance(data, Mapping):
        for k in data:
            if k in FORBIDDEN_D13_R5_KEYS:
                raise CoveragePolicyError(
                    f"forbidden top-level key {k!r}: mise is toolchain consumer only (D13) "
                    "with zero runtime Nix (R5)"
                )
        if "tools" in data:
            extra_top = set(data) - {"contract_version", "tools", "required_platforms"}
            if extra_top:
                raise ToolchainMiseError(f"unexpected top-level keys {sorted(extra_top)}")
            if "contract_version" in data:
                cv = data["contract_version"]
                if not _is_exact_int(cv) or cv != 1:
                    raise ToolchainMiseError(f"contract_version must be integer 1 (got {cv!r})")
            if "required_platforms" in data:
                doc_reqs = data["required_platforms"]
                if not isinstance(doc_reqs, list) or not doc_reqs:
                    raise MissingPlatformLockError("required_platforms must be a non-empty list")
                for p in doc_reqs:
                    req_plats_set.add(canonicalize_platform_name(p, label="required_platforms"))
            tools_node = data["tools"]
        else:
            tools_node = data

        if isinstance(tools_node, Mapping):
            if not tools_node:
                raise ToolchainMiseError("toolchain declarations must declare at least one tool")
            for k, v in tools_node.items():
                if not isinstance(v, Mapping):
                    raise ToolchainMiseError(f"tool {k!r}: value must be a mapping with 'version' and 'platforms'")
                for subk in v:
                    if subk in FORBIDDEN_D13_R5_KEYS:
                        raise CoveragePolicyError(f"tool {k!r}: forbidden key {subk!r} (D13/R5)")
                if "tool" in v or "spec" in v:
                    raise ToolConflictError(
                        f"tool {k!r}: mapping form must not repeat 'tool'/'spec' inside entry body"
                    )
                merged = dict(v)
                merged["tool"] = k
                raw_items.append((f"tools[{k!r}]", merged))
        elif isinstance(tools_node, list):
            if not tools_node:
                raise ToolchainMiseError("toolchain declarations must declare at least one tool")
            for idx, entry in enumerate(tools_node):
                raw_items.append((f"tools[{idx}]", entry))
        else:
            raise ToolchainMiseError("'tools' must be a mapping or list of tool declarations")
    elif isinstance(data, Sequence) and not isinstance(data, (str, bytes, bytearray)):
        if not data:
            raise ToolchainMiseError("toolchain declarations must declare at least one tool")
        for idx, entry in enumerate(data):
            raw_items.append((f"tools[{idx}]", entry))
    else:
        raise ToolchainMiseError("toolchain declarations must be a mapping or sequence of tools")

    req_plats = frozenset(req_plats_set)
    parsed: list[ToolSpec] = []
    seen_specs_cf: dict[str, ToolSpec] = {}
    seen_logical_cf: dict[str, ToolSpec] = {}
    seen_lock_key_cf: dict[str, ToolSpec] = {}

    for idx_label, item in raw_items:
        ts = _coerce_tool_item(item, idx_label=idx_label, required_platforms=req_plats)
        spec_cf = canonical_casefold(ts.spec)
        if spec_cf in seen_specs_cf:
            prev = seen_specs_cf[spec_cf]
            raise ToolConflictError(
                f"duplicate/colliding tool declaration {ts.spec!r} (version {ts.version!r}) "
                f"conflicts with {prev.spec!r} (version {prev.version!r})"
            )
        seen_specs_cf[spec_cf] = ts

        logical_cf = canonical_casefold(ts.logical_name)
        if logical_cf in seen_logical_cf:
            prev = seen_logical_cf[logical_cf]
            raise ToolConflictError(
                f"logical tool collision on {ts.logical_name!r}: {ts.spec!r} (version {ts.version!r}) "
                f"conflicts with {prev.spec!r} (version {prev.version!r}); "
                "use a single backend/declaration or a distinct explicit alias"
            )
        seen_logical_cf[logical_cf] = ts

        lock_key_cf = canonical_casefold(ts.lock_key)
        if lock_key_cf in seen_lock_key_cf:
            prev = seen_lock_key_cf[lock_key_cf]
            raise ToolConflictError(
                f"lockfile key collision on {ts.lock_key!r}: {ts.spec!r} conflicts with {prev.spec!r}"
            )
        seen_lock_key_cf[lock_key_cf] = ts
        parsed.append(ts)

    parsed.sort(key=lambda t: t.spec.encode("utf-8"))
    return tuple(parsed)


# ---------------------------------------------------------------------------
# Deterministic TOML rendering (`mise.toml` + `mise.lock`)
# ---------------------------------------------------------------------------


def _toml_quote(value: str) -> str:
    """Render a TOML basic string with strict escaping and zero control chars."""
    for ch in value:
        cp = ord(ch)
        if cp < 0x20 or cp == 0x7F:
            raise ToolchainMiseError(f"cannot encode control character U+{cp:04X} in TOML string")
    escaped = value.replace("\\", "\\\\").replace('"', '\\"')
    return f'"{escaped}"'


def render_mise_toml(tools: Sequence[ToolSpec]) -> bytes:
    """Render deterministic, strictly pinned `mise.toml` UTF-8 bytes."""
    validated = parse_tool_declarations(tools)
    lines: list[str] = [
        "# Generated by tendcf toolchain_mise (deterministic; do not hand-edit).",
        "# D13: mise is toolchain consumer only (no mise bootstrap); R5: zero runtime Nix.",
        "",
        "[settings]",
        "locked = true",
        "lockfile = true",
        "",
        "[tools]",
    ]
    for ts in validated:
        lines.append(f"{_toml_quote(ts.spec)} = {_toml_quote(ts.version)}")
    raw = ("\n".join(lines) + "\n").encode("utf-8")
    # Self-check: rendered TOML must parse cleanly via stdlib tomllib.
    tomllib.loads(raw.decode("utf-8"))
    return raw


_TOML_BARE_KEY_RE = re.compile(r"^[A-Za-z0-9_-]+$")


def _toml_table_key(key: str) -> str:
    """Format a TOML table key segment (bare when strictly alphanumeric/`_`/`-`, else quoted)."""
    if _TOML_BARE_KEY_RE.match(key):
        return key
    return _toml_quote(key)


def render_mise_lock(tools: Sequence[ToolSpec]) -> bytes:
    """Render deterministic, digest-bound `mise.lock` UTF-8 bytes."""
    validated = parse_tool_declarations(tools)
    lines: list[str] = [
        "# Generated by tendcf toolchain_mise (deterministic; do not hand-edit).",
        "# Digest-bound lockfile for `mise install --locked` (D13/R5).",
    ]
    for ts in validated:
        lock_key_toml = _toml_table_key(ts.lock_key)
        lines.append("")
        lines.append(f"[[tools.{lock_key_toml}]]")
        lines.append(f"version = {_toml_quote(ts.version)}")
        lines.append(f"backend = {_toml_quote(ts.spec)}")
        for plat in sorted(ts.platforms.keys(), key=lambda p: p.encode("utf-8")):
            plock = ts.platforms[plat]
            lines.append("")
            lines.append(f"[tools.{lock_key_toml}.platforms.{plat}]")
            lines.append(f"url = {_toml_quote(plock.url)}")
            lines.append(f"checksum = {_toml_quote(plock.checksum)}")
            if plock.size_bytes is not None:
                lines.append(f"size = {plock.size_bytes}")
    raw = ("\n".join(lines) + "\n").encode("utf-8")
    # Self-check: rendered TOML must parse cleanly via stdlib tomllib.
    tomllib.loads(raw.decode("utf-8"))
    return raw


# ---------------------------------------------------------------------------
# Compiler entrypoint -> Schema v11 `file` artifacts + domain fragment
# ---------------------------------------------------------------------------


def compile_toolchain_mise(
    tools_or_doc: Any,
    target: ToolchainTarget,
    *,
    required_platforms: Collection[str] | None = None,
) -> RenderedToolchain:
    """Compile logical tool declarations into deterministic `mise` files and Schema v11 artifacts."""
    config_abs, lock_abs, link_writer_abs = _validate_target(target)
    validated_tools = parse_tool_declarations(tools_or_doc, required_platforms=required_platforms)

    mise_toml_bytes = render_mise_toml(validated_tools)
    mise_lock_bytes = render_mise_lock(validated_tools)

    if len(mise_toml_bytes) > MAX_FILE_BLOB_BYTES:
        raise ToolchainMiseError(
            f"rendered mise.toml ({len(mise_toml_bytes)} bytes) exceeds v11 16 MiB blob cap"
        )
    if len(mise_lock_bytes) > MAX_FILE_BLOB_BYTES:
        raise ToolchainMiseError(
            f"rendered mise.lock ({len(mise_lock_bytes)} bytes) exceeds v11 16 MiB blob cap"
        )

    toml_hex = hashlib.sha256(mise_toml_bytes).hexdigest()
    lock_hex = hashlib.sha256(mise_lock_bytes).hexdigest()
    toml_sha = f"sha256:{toml_hex}"
    lock_sha = f"sha256:{lock_hex}"

    blobs: dict[str, bytes] = {
        f"targets/blobs/sha256-{toml_hex}": mise_toml_bytes,
        f"targets/blobs/sha256-{lock_hex}": mise_lock_bytes,
    }

    def _file_entry(sha: str, size: int) -> dict[str, Any]:
        return {
            "state": "present",
            "bundle": target.bundle,
            "owner": target.owner,
            "group": target.group,
            "mode": target.mode,
            "content": {
                "blob": {
                    "sha256": sha,
                    "size_bytes": size,
                }
            },
            "conflict_policy": target.conflict_policy,
        }

    file_entries: dict[str, dict[str, Any]] = dict(
        sorted(
            [
                (config_abs, _file_entry(toml_sha, len(mise_toml_bytes))),
                (lock_abs, _file_entry(lock_sha, len(mise_lock_bytes))),
            ],
            key=lambda kv: kv[0].encode("utf-8"),
        )
    )

    link_writer_entries: dict[str, dict[str, Any]] = {}
    if link_writer_abs is not None:
        link_writer_entries[link_writer_abs] = {
            "state": "present",
            "writer": MISE_WRITER_NAME,
        }

    entries: dict[str, Any] = {"file": file_entries}
    if link_writer_entries:
        entries["link-writer"] = link_writer_entries

    domain_doc: dict[str, Any] = {
        "coverage": target.coverage,
        "entries": entries,
    }

    all_platforms = tuple(sorted({p for ts in validated_tools for p in ts.platforms}))
    return RenderedToolchain(
        mise_toml_bytes=mise_toml_bytes,
        mise_lock_bytes=mise_lock_bytes,
        mise_toml_sha256=toml_sha,
        mise_lock_sha256=lock_sha,
        config_path=config_abs,
        lock_path=lock_abs,
        domain_name=target.domain,
        file_entries=file_entries,
        link_writer_entries=link_writer_entries,
        domain_doc=domain_doc,
        blobs=blobs,
        tool_count=len(validated_tools),
        platforms=all_platforms,
    )


def build_v11_goal_fragment(rendered: RenderedToolchain) -> dict[str, dict[str, Any]]:
    """Return `{domain_name: domain_doc}` ready to merge into a Schema v11 Goal File's `domains`."""
    return {rendered.domain_name: rendered.domain_doc}


# ---------------------------------------------------------------------------
# Read-only lock verification helpers (for future `doctor` integration)
# ---------------------------------------------------------------------------


def _verify_parsed_toml_lock_consistency(config_bytes: bytes, lock_bytes: bytes) -> list[str]:
    """Structurally verify observed `mise.toml` and `mise.lock` bytes agree and obey pinned/HTTPS rules."""
    findings: list[str] = []
    try:
        cfg_doc = tomllib.loads(config_bytes.decode("utf-8"))
    except (UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        return [f"mise.toml is not valid UTF-8 TOML: {exc}"]
    try:
        lock_doc = tomllib.loads(lock_bytes.decode("utf-8"))
    except (UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        return [f"mise.lock is not valid UTF-8 TOML: {exc}"]

    extra_cfg_top = set(cfg_doc) - {"settings", "tools"}
    if extra_cfg_top:
        findings.append(f"mise.toml contains unexpected top-level keys: {sorted(extra_cfg_top)}")

    settings = cfg_doc.get("settings")
    if (
        not isinstance(settings, dict)
        or set(settings) != {"locked", "lockfile"}
        or settings.get("locked") is not True
        or settings.get("lockfile") is not True
    ):
        findings.append("mise.toml [settings] must contain exact keys locked = true and lockfile = true")

    cfg_tools = cfg_doc.get("tools")
    if not isinstance(cfg_tools, dict) or not cfg_tools:
        findings.append("mise.toml [tools] must be a non-empty table")
        return findings

    extra_lock_top = set(lock_doc) - {"tools"}
    if extra_lock_top:
        findings.append(f"mise.lock contains unexpected top-level keys: {sorted(extra_lock_top)}")

    lock_tools = lock_doc.get("tools")
    if not isinstance(lock_tools, dict) or not lock_tools:
        findings.append("mise.lock [tools] must be a non-empty table")
        return findings

    expected_lock_keys: set[str] = set()
    for spec, ver in sorted(cfg_tools.items()):
        try:
            canon_spec, _, _ = validate_tool_spec(spec, label=f"mise.toml tools[{spec!r}]")
            if canon_spec != spec:
                raise ToolConflictError(
                    f"mise.toml tools[{spec!r}]: non-canonical core alias (expected {canon_spec!r})"
                )
            validate_pinned_version(ver, label=f"mise.toml tools[{spec!r}]")
            lock_key = canonical_lock_tool_key(spec)
        except ToolchainMiseError as exc:
            findings.append(str(exc))
            continue

        expected_lock_keys.add(lock_key)
        lock_entries = lock_tools.get(lock_key)
        if not isinstance(lock_entries, list) or len(lock_entries) != 1 or not isinstance(lock_entries[0], dict):
            findings.append(f"mise.lock missing exact single lock entry for tool {spec!r} (key {lock_key!r})")
            continue
        entry = lock_entries[0]
        extra_entry_keys = set(entry) - {"version", "backend", "platforms"}
        if extra_entry_keys:
            findings.append(
                f"tool {spec!r}: mise.lock entry contains unexpected keys {sorted(extra_entry_keys)}"
            )
        if entry.get("version") != ver:
            findings.append(
                f"tool {spec!r}: mise.lock version {entry.get('version')!r} != mise.toml version {ver!r}"
            )
        if entry.get("backend") != spec:
            findings.append(
                f"tool {spec!r}: mise.lock backend {entry.get('backend')!r} != {spec!r}"
            )
        plats = entry.get("platforms")
        if not isinstance(plats, dict) or not plats:
            findings.append(f"tool {spec!r}: mise.lock has no platform lock entries")
            continue
        for plat, pbody in sorted(plats.items()):
            if not isinstance(pbody, dict):
                findings.append(f"tool {spec!r}[{plat}]: lock platform entry must be a table")
                continue
            extra_plat_keys = set(pbody) - {"url", "checksum", "size"}
            if extra_plat_keys:
                findings.append(
                    f"tool {spec!r}[{plat}]: unexpected platform lock keys {sorted(extra_plat_keys)}"
                )
            if "size" in pbody:
                sz = pbody["size"]
                if not _is_exact_int(sz) or sz <= 0:
                    findings.append(f"tool {spec!r}[{plat}].size must be a positive integer")
            try:
                validate_platform_name(plat, label=f"mise.lock {spec}")
                if plat not in CANONICAL_MISE_PLATFORMS:
                    raise MissingPlatformLockError(
                        f"mise.lock {spec}: non-canonical platform key {plat!r} "
                        f"(expected {_PLATFORM_CANONICAL_GROUP[plat]!r})"
                    )
                validate_artifact_url(pbody.get("url"), label=f"mise.lock {spec}[{plat}].url")
                raw_ck = pbody.get("checksum")
                if not isinstance(raw_ck, str) or not _SHA256_PREFIXED_RE.match(raw_ck):
                    raise InvalidChecksumError(
                        f"mise.lock {spec}[{plat}].checksum must be canonical 'sha256:<64-lowercase-hex>'"
                    )
            except ToolchainMiseError as exc:
                findings.append(str(exc))

    extra_locked = sorted(set(lock_tools) - expected_lock_keys)
    if extra_locked:
        findings.append(f"mise.lock contains undeclared tool(s) absent from mise.toml: {extra_locked}")

    return findings


def verify_rendered_lock_bytes(
    observed_config_bytes: bytes | None,
    observed_lock_bytes: bytes | None,
    *,
    expected_config_sha256: str,
    expected_lock_sha256: str,
    strict: bool = False,
) -> LockVerificationResult:
    """Read-only comparison of observed `mise.toml` + `mise.lock` bytes against expected SHA-256 digests."""
    exp_cfg = validate_sha256_checksum(expected_config_sha256, label="expected_config_sha256")
    exp_lock = validate_sha256_checksum(expected_lock_sha256, label="expected_lock_sha256")

    findings: list[str] = []
    cfg_sha: str | None = None
    lock_sha: str | None = None

    if observed_config_bytes is None:
        findings.append("observed mise config file is missing")
    else:
        if not isinstance(observed_config_bytes, (bytes, bytearray)):
            raise ToolchainMiseError("observed_config_bytes must be bytes or None")
        cfg_sha = f"sha256:{hashlib.sha256(observed_config_bytes).hexdigest()}"

    if observed_lock_bytes is None:
        findings.append("observed mise.lock file is missing")
    else:
        if not isinstance(observed_lock_bytes, (bytes, bytearray)):
            raise ToolchainMiseError("observed_lock_bytes must be bytes or None")
        lock_sha = f"sha256:{hashlib.sha256(observed_lock_bytes).hexdigest()}"

    if observed_config_bytes is None or observed_lock_bytes is None:
        res = LockVerificationResult(
            ok=False,
            status="missing",
            config_sha256=cfg_sha,
            lock_sha256=lock_sha,
            expected_config_sha256=exp_cfg,
            expected_lock_sha256=exp_lock,
            findings=tuple(findings),
        )
        if strict:
            res.assert_verified()
        return res

    assert cfg_sha is not None and lock_sha is not None
    cfg_match = hmac.compare_digest(cfg_sha, exp_cfg)
    lock_match = hmac.compare_digest(lock_sha, exp_lock)
    if not cfg_match:
        findings.append(f"mise config digest mismatch: observed {cfg_sha} != expected {exp_cfg}")
    if not lock_match:
        findings.append(f"mise.lock digest mismatch: observed {lock_sha} != expected {exp_lock}")

    if not cfg_match or not lock_match:
        res = LockVerificationResult(
            ok=False,
            status="drifted",
            config_sha256=cfg_sha,
            lock_sha256=lock_sha,
            expected_config_sha256=exp_cfg,
            expected_lock_sha256=exp_lock,
            findings=tuple(findings),
        )
        if strict:
            res.assert_verified()
        return res

    struct_findings = _verify_parsed_toml_lock_consistency(
        bytes(observed_config_bytes), bytes(observed_lock_bytes)
    )
    findings.extend(struct_findings)

    if not struct_findings:
        status = "verified"
        ok = True
    else:
        status = "invalid"
        ok = False

    res = LockVerificationResult(
        ok=ok,
        status=status,
        config_sha256=cfg_sha,
        lock_sha256=lock_sha,
        expected_config_sha256=exp_cfg,
        expected_lock_sha256=exp_lock,
        findings=tuple(findings),
    )
    if strict:
        res.assert_verified()
    return res


def _open_pinned_dir_nofollow(parts: tuple[str, ...]) -> tuple[int | None, tuple[int, int] | None, str | None]:
    """Walk an absolute POSIX path from `/` using `O_NOFOLLOW | O_DIRECTORY` on every component.

    Returns `(dir_fd, (st_dev, st_ino), error_message)`. Missing directory returns `(None, None, None)`.
    """
    dir_flags = (
        os.O_RDONLY
        | getattr(os, "O_DIRECTORY", 0)
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    open_fds: list[int] = []
    try:
        try:
            cur_fd = os.open("/", dir_flags)
        except OSError as exc:
            return None, None, f"cannot open filesystem root '/': {exc}"
        open_fds.append(cur_fd)
        for comp in parts:
            try:
                nxt_fd = os.open(comp, dir_flags, dir_fd=cur_fd)
            except FileNotFoundError:
                return None, None, None
            except OSError as exc:
                if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                    return None, None, f"refused symlink or non-directory component {comp!r}"
                return None, None, f"cannot open directory component {comp!r}: {exc}"
            open_fds.append(nxt_fd)
            cur_fd = nxt_fd
        fst = os.fstat(cur_fd)
        if not stat.S_ISDIR(fst.st_mode):
            return None, None, "pinned path is not a directory"
        # Hand ownership of final cur_fd to caller; close intermediate ancestors.
        open_fds.pop()
        return cur_fd, (fst.st_dev, fst.st_ino), None
    finally:
        for fd in reversed(open_fds):
            try:
                os.close(fd)
            except OSError:
                pass


def _stat_fingerprint(st: os.stat_result) -> tuple[int, int, int, int, int]:
    """Return `(st_dev, st_ino, st_size, st_mtime_ns, st_ctime_ns)` for post-read revalidation."""
    return (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns)


def _read_all_from_fd(leaf_fd: int, leaf: str, *, max_bytes: int) -> tuple[bytes | None, str | None]:
    chunks: list[bytes] = []
    total = 0
    while True:
        chunk = os.read(leaf_fd, 65536)
        if not chunk:
            break
        total += len(chunk)
        if total > max_bytes:
            return None, f"file {leaf!r} grew past maximum {max_bytes} bytes while reading"
        chunks.append(chunk)
    return b"".join(chunks), None


def _open_and_read_regular_leaf_in_dir(
    dir_fd: int,
    leaf: str,
    *,
    max_bytes: int = MAX_FILE_BLOB_BYTES,
) -> tuple[int | None, bytes | None, tuple[int, int, int, int, int] | None, str | None]:
    """Open and read a regular non-symlink file `leaf` inside pinned `dir_fd`, retaining
    its open file descriptor for caller-side post-read revalidation (caller MUST close `fd`)."""
    file_flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    try:
        leaf_fd = os.open(leaf, file_flags, dir_fd=dir_fd)
    except FileNotFoundError:
        return None, None, None, None
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            return None, None, None, f"refused symlink file {leaf!r}"
        return None, None, None, f"cannot open file {leaf!r}: {exc}"
    keep_open = False
    try:
        fst = os.fstat(leaf_fd)
        if not stat.S_ISREG(fst.st_mode):
            return None, None, None, f"refused non-regular file {leaf!r}"
        if fst.st_size > max_bytes:
            return None, None, None, f"file {leaf!r} exceeds maximum {max_bytes} bytes"
        data, read_err = _read_all_from_fd(leaf_fd, leaf, max_bytes=max_bytes)
        if read_err is not None or data is None:
            return None, None, None, read_err
        fst_end = os.fstat(leaf_fd)
        fp_start = _stat_fingerprint(fst)
        if _stat_fingerprint(fst_end) != fp_start or len(data) != fst.st_size:
            return None, None, None, f"file {leaf!r} changed while reading"
        keep_open = True
        return leaf_fd, data, fp_start, None
    except OSError as exc:
        return None, None, None, f"cannot read file {leaf!r}: {exc}"
    finally:
        if not keep_open:
            try:
                os.close(leaf_fd)
            except OSError:
                pass


def _read_regular_leaf_in_dir(
    dir_fd: int,
    leaf: str,
    *,
    max_bytes: int = MAX_FILE_BLOB_BYTES,
) -> tuple[bytes | None, tuple[int, int] | None, str | None]:
    """Read a regular non-symlink file `leaf` directly inside pinned `dir_fd`."""
    leaf_fd, data, fp, err = _open_and_read_regular_leaf_in_dir(dir_fd, leaf, max_bytes=max_bytes)
    if leaf_fd is not None:
        try:
            os.close(leaf_fd)
        except OSError:
            pass
    file_id = (fp[0], fp[1]) if fp is not None else None
    return data, file_id, err


def _read_pair_pinned_nofollow(
    home_str: str,
    root_parts: tuple[str, ...],
    cfg_name: str,
    lock_name: str,
    *,
    max_bytes: int = MAX_FILE_BLOB_BYTES,
) -> tuple[bytes | None, bytes | None, list[str]]:
    """Pin `<home_dir>/<toolchain_root_rel>` once from `/` without following any symlink,
    read both config and lock files while retaining both descriptors through post-read
    revalidation, and fail closed if directory identity, file identity, file metadata
    (`st_dev`, `st_ino`, `st_size`, `st_mtime_ns`, `st_ctime_ns`), or in-place file bytes
    change during verification.

    Note: POSIX userspace reads without kernel snapshots cannot guarantee a strictly
    atomic multi-file snapshot; retaining both descriptors and re-checking metadata and
    bytes closes the split-pair in-place rewrite and swap windows fail-closed."""
    home_parts = tuple(p for p in home_str.split("/") if p)
    full_dir_parts = home_parts + root_parts
    dir_fd, dir_id, dir_err = _open_pinned_dir_nofollow(full_dir_parts)
    if dir_err is not None:
        return None, None, [dir_err]
    if dir_fd is None:
        return None, None, []
    cfg_fd: int | None = None
    lock_fd: int | None = None
    try:
        cfg_fd, cfg_bytes, cfg_fp, cfg_err = _open_and_read_regular_leaf_in_dir(
            dir_fd, cfg_name, max_bytes=max_bytes
        )
        lock_fd, lock_bytes, lock_fp, lock_err = _open_and_read_regular_leaf_in_dir(
            dir_fd, lock_name, max_bytes=max_bytes
        )
        errs = [e for e in (cfg_err, lock_err) if e is not None]
        if errs:
            return cfg_bytes, lock_bytes, errs

        # Revalidate both retained descriptors (metadata + in-place bytes) AND directory
        # entries inside the pinned dir, then re-walk from `/` to prove neither directory
        # nor files were swapped or rewritten in place between reads.
        for name, fd, data, expected_fp in (
            (cfg_name, cfg_fd, cfg_bytes, cfg_fp),
            (lock_name, lock_fd, lock_bytes, lock_fp),
        ):
            if fd is None or expected_fp is None or data is None:
                continue
            try:
                fst_after = os.fstat(fd)
                lst_after = os.lstat(name, dir_fd=dir_fd)
            except OSError as exc:
                errs.append(f"file {name!r} changed or disappeared during verification: {exc}")
                continue
            if (
                not stat.S_ISREG(fst_after.st_mode)
                or not stat.S_ISREG(lst_after.st_mode)
                or _stat_fingerprint(fst_after) != expected_fp
                or _stat_fingerprint(lst_after) != expected_fp
            ):
                errs.append(f"file {name!r} identity or metadata changed during verification")
                continue
            try:
                os.lseek(fd, 0, os.SEEK_SET)
                reread_bytes, reread_err = _read_all_from_fd(fd, name, max_bytes=max_bytes)
                fst_reread = os.fstat(fd)
            except OSError as exc:
                errs.append(f"cannot revalidate file {name!r} during verification: {exc}")
                continue
            if (
                reread_err is not None
                or reread_bytes != data
                or _stat_fingerprint(fst_reread) != expected_fp
            ):
                errs.append(f"file {name!r} content changed in place during verification")

        re_fd, re_dir_id, re_dir_err = _open_pinned_dir_nofollow(full_dir_parts)
        try:
            if re_dir_err is not None:
                errs.append(f"toolchain directory changed during verification: {re_dir_err}")
            elif re_dir_id != dir_id:
                errs.append("toolchain directory path identity changed during verification")
        finally:
            if re_fd is not None:
                try:
                    os.close(re_fd)
                except OSError:
                    pass

        return cfg_bytes, lock_bytes, errs
    finally:
        for open_fd in (lock_fd, cfg_fd, dir_fd):
            if open_fd is not None:
                try:
                    os.close(open_fd)
                except OSError:
                    pass


def verify_toolchain_files_on_disk(
    home_dir: str | Path,
    *,
    expected_config_sha256: str,
    expected_lock_sha256: str,
    toolchain_root_rel: str = DEFAULT_TOOLCHAIN_ROOT_REL,
    config_filename: str = DEFAULT_CONFIG_FILENAME,
    lock_filename: str = DEFAULT_LOCK_FILENAME,
    strict: bool = False,
) -> LockVerificationResult:
    """Read-only verification of `<home_dir>/<toolchain_root_rel>/{config,lock}` against expected digests.

    Performs zero mutations, refuses symlinks across every ancestor and leaf, pins the
    common toolchain directory once before reading both files, revalidates identities
    after reading, and enforces the privileged home path floor (`E9`).
    """
    exp_cfg = validate_sha256_checksum(expected_config_sha256, label="expected_config_sha256")
    exp_lock = validate_sha256_checksum(expected_lock_sha256, label="expected_lock_sha256")

    home_str = os.fspath(home_dir)
    if not isinstance(home_str, str) or not home_str:
        raise UnsafePathError("home_dir must be a non-empty path")
    if "\x00" in home_str or "\\" in home_str:
        raise UnsafePathError(f"home_dir {home_str!r} contains forbidden NUL or backslash")
    raw_home_segs = [s for s in home_str.split("/") if s]
    if any(seg in (".", "..") for seg in raw_home_segs):
        raise UnsafePathError(f"home_dir {home_str!r} must not contain '.' or '..' traversal segments")
    if not home_str.startswith("/"):
        raise UnsafePathError(f"home_dir {home_str!r} must be an absolute path")
    if is_darwin_unresolved_alias(home_str):
        raise UnsafePathError(f"home_dir {home_str!r} uses an unresolved Darwin alias prefix")
    root_err = validate_rel_path(toolchain_root_rel, label="toolchain_root_rel")
    if root_err is not None:
        raise UnsafePathError(root_err)
    if "\\" in toolchain_root_rel:
        raise UnsafePathError(f"toolchain_root_rel {toolchain_root_rel!r} must not contain backslashes")
    if _rel_hits_home_floor(canonical_casefold(toolchain_root_rel)):
        raise UnsafePathError(
            f"toolchain_root_rel {toolchain_root_rel!r} intersects privileged home path floor (E9)"
        )
    cfg_name = _validate_single_filename(config_filename, label="config_filename")
    lock_name = _validate_single_filename(lock_filename, label="lock_filename")
    if canonical_casefold(cfg_name) == canonical_casefold(lock_name):
        raise UnsafePathError("config_filename and lock_filename collide")

    root_parts = tuple(toolchain_root_rel.split("/"))
    cfg_bytes, lock_bytes, errs = _read_pair_pinned_nofollow(
        home_str, root_parts, cfg_name, lock_name
    )

    if errs:
        res = LockVerificationResult(
            ok=False,
            status="invalid",
            config_sha256=(f"sha256:{hashlib.sha256(cfg_bytes).hexdigest()}" if cfg_bytes is not None else None),
            lock_sha256=(f"sha256:{hashlib.sha256(lock_bytes).hexdigest()}" if lock_bytes is not None else None),
            expected_config_sha256=exp_cfg,
            expected_lock_sha256=exp_lock,
            findings=tuple(errs),
        )
        if strict:
            res.assert_verified()
        return res

    return verify_rendered_lock_bytes(
        cfg_bytes,
        lock_bytes,
        expected_config_sha256=exp_cfg,
        expected_lock_sha256=exp_lock,
        strict=strict,
    )


# ---------------------------------------------------------------------------
# Safe bounded YAML/JSON loader with duplicate-key refusal
# ---------------------------------------------------------------------------


class _UniqueKeySafeLoader(yaml.SafeLoader):
    """YAML SafeLoader that refuses duplicate mapping keys fail-closed."""


def _construct_unique_mapping(
    loader: _UniqueKeySafeLoader, node: yaml.MappingNode, deep: bool = False
) -> dict[Any, Any]:
    mapping: dict[Any, Any] = {}
    for key_node, value_node in node.value:
        key = loader.construct_object(key_node, deep=deep)
        if not isinstance(key, str):
            raise ToolchainMiseError(
                f"YAML mapping key must be a string at line {key_node.start_mark.line + 1} "
                f"(got {type(key).__name__})"
            )
        if key in mapping:
            raise ToolConflictError(f"duplicate YAML key {key!r} at line {key_node.start_mark.line + 1}")
        mapping[key] = loader.construct_object(value_node, deep=deep)
    return mapping


_UniqueKeySafeLoader.add_constructor(
    yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _construct_unique_mapping
)


def _json_unique_pairs_hook(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise ToolConflictError(f"duplicate JSON key {k!r}")
        out[k] = v
    return out


def load_declarations_file(path: Path) -> Any:
    """Read a JSON or YAML tool-declarations file safely (`O_NOFOLLOW`, bounded, duplicate-key refusal)."""
    if not isinstance(path, Path):
        path = Path(path)
    if not str(path):
        raise UnsafePathError("declarations file path must not be empty")
    file_flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    try:
        fd = os.open(os.fspath(path), file_flags)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise UnsafePathError(f"refused symlink declarations file: {path}") from exc
        raise ToolchainMiseError(f"cannot open declarations file {path}: {exc}") from exc
    try:
        fst = os.fstat(fd)
        if not stat.S_ISREG(fst.st_mode):
            raise UnsafePathError(f"refused non-regular declarations file: {path}")
        if fst.st_size > _MAX_DECLARATIONS_FILE_BYTES:
            raise ToolchainMiseError(
                f"declarations file {path} exceeds {_MAX_DECLARATIONS_FILE_BYTES} bytes"
            )
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            total += len(chunk)
            if total > _MAX_DECLARATIONS_FILE_BYTES:
                raise ToolchainMiseError(
                    f"declarations file {path} grew past {_MAX_DECLARATIONS_FILE_BYTES} bytes"
                )
            chunks.append(chunk)
        raw = b"".join(chunks)
    except OSError as exc:
        raise ToolchainMiseError(f"cannot read declarations file {path}: {exc}") from exc
    finally:
        os.close(fd)

    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ToolchainMiseError(f"declarations file {path} is not valid UTF-8: {exc}") from exc

    suffix = path.suffix.lower()
    if suffix == ".json":
        try:
            return json.loads(text, object_pairs_hook=_json_unique_pairs_hook)
        except json.JSONDecodeError as exc:
            raise ToolchainMiseError(f"invalid JSON in {path}: {exc}") from exc
    if suffix in (".yml", ".yaml"):
        try:
            return yaml.load(text, Loader=_UniqueKeySafeLoader)
        except yaml.YAMLError as exc:
            raise ToolchainMiseError(f"invalid YAML in {path}: {exc}") from exc
    raise ToolchainMiseError(
        f"unsupported declarations file extension {suffix!r} (expected .json, .yml, or .yaml)"
    )


# ---------------------------------------------------------------------------
# Self-contained CLI (`python -m tendcf.toolchain_mise`)
# ---------------------------------------------------------------------------


class _StoreOnce(argparse.Action):
    """Fail closed if a single-value option is repeated with a conflicting value."""

    def __call__(self, parser: argparse.ArgumentParser, namespace: argparse.Namespace, values: Any, option_string: str | None = None) -> None:
        previous = getattr(namespace, self.dest, None)
        if previous is not None and previous != values:
            parser.error(f"argument {option_string}: conflicting values {previous!r} and {values!r}")
        setattr(namespace, self.dest, values)


def _cmd_render(args: argparse.Namespace) -> int:
    try:
        data = load_declarations_file(Path(args.input))
        target = ToolchainTarget(
            owner=args.owner,
            group=args.group,
            home=args.home,
            domain=args.domain if args.domain is not None else DEFAULT_DOMAIN,
            bundle=args.bundle if args.bundle is not None else DEFAULT_BUNDLE,
            toolchain_root_rel=args.root_rel if args.root_rel is not None else DEFAULT_TOOLCHAIN_ROOT_REL,
            config_filename=args.config_filename if args.config_filename is not None else DEFAULT_CONFIG_FILENAME,
            lock_filename=args.lock_filename if args.lock_filename is not None else DEFAULT_LOCK_FILENAME,
            mode=args.mode if args.mode is not None else DEFAULT_MODE,
            conflict_policy=args.conflict_policy if args.conflict_policy is not None else DEFAULT_CONFLICT_POLICY,
            coverage=args.coverage if args.coverage is not None else DEFAULT_COVERAGE,
            verified_locked_convergence=False,
            link_writer_relpath=args.link_writer_rel,
        )
        rendered = compile_toolchain_mise(
            data,
            target,
            required_platforms=args.require_platform or None,
        )
        if args.out_dir is not None:
            if not args.out_dir:
                raise UnsafePathError("--out-dir must not be empty")
            with PinnedOutputDir(Path(args.out_dir)) as pinned:
                pinned.write_rel(target.config_filename, rendered.mise_toml_bytes, mode=0o644)
                pinned.write_rel(target.lock_filename, rendered.mise_lock_bytes, mode=0o644)
                domain_bytes = (
                    json.dumps(build_v11_goal_fragment(rendered), indent=2, sort_keys=True) + "\n"
                ).encode("utf-8")
                pinned.write_rel("domain.json", domain_bytes, mode=0o644)
                for bkey, bdata in sorted(rendered.blobs.items()):
                    pinned.write_rel(bkey, bdata, mode=0o644)
                pinned.verify_root_unchanged()
    except (ToolchainMiseError, OSError) as exc:
        print(f"toolchain_mise render: ERROR: {exc}", file=sys.stderr)
        return 2

    if args.json:
        json.dump(rendered.to_summary_dict(), sys.stdout, indent=2, sort_keys=True)
        sys.stdout.write("\n")
    else:
        print(
            f"rendered {rendered.tool_count} tool(s) across {len(rendered.platforms)} platform(s): "
            f"{rendered.config_path} ({rendered.mise_toml_sha256}), "
            f"{rendered.lock_path} ({rendered.mise_lock_sha256}) "
            f"[domain={rendered.domain_name}, coverage={rendered.domain_doc['coverage']}]"
        )
    return 0


def _cmd_verify(args: argparse.Namespace) -> int:
    try:
        result = verify_toolchain_files_on_disk(
            Path(args.home),
            expected_config_sha256=args.expected_config_sha256,
            expected_lock_sha256=args.expected_lock_sha256,
            toolchain_root_rel=args.root_rel if args.root_rel is not None else DEFAULT_TOOLCHAIN_ROOT_REL,
            config_filename=args.config_filename if args.config_filename is not None else DEFAULT_CONFIG_FILENAME,
            lock_filename=args.lock_filename if args.lock_filename is not None else DEFAULT_LOCK_FILENAME,
        )
    except (ToolchainMiseError, OSError) as exc:
        print(f"toolchain_mise verify: ERROR: {exc}", file=sys.stderr)
        return 2

    if args.json:
        json.dump(result.to_dict(), sys.stdout, indent=2, sort_keys=True)
        sys.stdout.write("\n")
    else:
        if result.ok:
            print(f"verified: config={result.config_sha256} lock={result.lock_sha256}")
        else:
            print(f"{result.status}: " + "; ".join(result.findings), file=sys.stderr)
    return 0 if result.ok else 1


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m tendcf.toolchain_mise",
        description="Deterministic compiler renderer and read-only lock verifier for mise.toml + mise.lock (#167).",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_render = sub.add_parser("render", help="render pinned mise.toml, mise.lock, and Schema v11 file artifacts")
    p_render.add_argument("--input", action=_StoreOnce, required=True, help="JSON or YAML tool declarations file")
    p_render.add_argument("--owner", action=_StoreOnce, required=True, help="target POSIX owner username")
    p_render.add_argument("--group", action=_StoreOnce, required=True, help="target POSIX group name")
    p_render.add_argument("--home", action=_StoreOnce, required=True, help="canonical user home (/Users/<u|home/<u>)")
    p_render.add_argument("--domain", action=_StoreOnce, default=None, help=f"goal-file domain (default: {DEFAULT_DOMAIN})")
    p_render.add_argument("--bundle", action=_StoreOnce, default=None, help=f"bundle identifier (default: {DEFAULT_BUNDLE})")
    p_render.add_argument(
        "--root-rel",
        dest="root_rel",
        action=_StoreOnce,
        default=None,
        help=f"relative toolchain root under home (default: {DEFAULT_TOOLCHAIN_ROOT_REL})",
    )
    p_render.add_argument(
        "--config-filename",
        dest="config_filename",
        action=_StoreOnce,
        default=None,
        help=f"config filename (default: {DEFAULT_CONFIG_FILENAME})",
    )
    p_render.add_argument(
        "--lock-filename",
        dest="lock_filename",
        action=_StoreOnce,
        default=None,
        help=f"lock filename (default: {DEFAULT_LOCK_FILENAME})",
    )
    p_render.add_argument("--mode", action=_StoreOnce, default=None, help=f"file mode (default: {DEFAULT_MODE})")
    p_render.add_argument(
        "--conflict-policy",
        dest="conflict_policy",
        action=_StoreOnce,
        default=None,
        help=f"v11 conflict_policy (default: {DEFAULT_CONFLICT_POLICY})",
    )
    p_render.add_argument(
        "--coverage",
        action=_StoreOnce,
        default=None,
        help=f"domain coverage (default: {DEFAULT_COVERAGE}; comprehensive refused until verified)",
    )
    p_render.add_argument(
        "--link-writer-rel",
        dest="link_writer_rel",
        action=_StoreOnce,
        default=None,
        help="optional relative link-writer claim owned by 'mise' (disjoint from config/lock)",
    )
    p_render.add_argument(
        "--require-platform",
        dest="require_platform",
        action="append",
        default=[],
        help="require every tool to lock this platform (repeatable)",
    )
    p_render.add_argument("--out-dir", dest="out_dir", action=_StoreOnce, default=None, help="optional output directory")
    p_render.add_argument("--json", action="store_true", help="emit JSON summary to stdout")
    p_render.set_defaults(func=_cmd_render)

    p_verify = sub.add_parser("verify", help="read-only verification of on-disk mise config + mise.lock")
    p_verify.add_argument("--home", action=_StoreOnce, required=True, help="user home directory to inspect")
    p_verify.add_argument(
        "--root-rel",
        dest="root_rel",
        action=_StoreOnce,
        default=None,
        help=f"relative toolchain root under home (default: {DEFAULT_TOOLCHAIN_ROOT_REL})",
    )
    p_verify.add_argument(
        "--config-filename",
        dest="config_filename",
        action=_StoreOnce,
        default=None,
        help=f"config filename (default: {DEFAULT_CONFIG_FILENAME})",
    )
    p_verify.add_argument(
        "--lock-filename",
        dest="lock_filename",
        action=_StoreOnce,
        default=None,
        help=f"lock filename (default: {DEFAULT_LOCK_FILENAME})",
    )
    p_verify.add_argument(
        "--expected-config-sha256",
        dest="expected_config_sha256",
        action=_StoreOnce,
        required=True,
        help="expected SHA-256 digest for mise config",
    )
    p_verify.add_argument(
        "--expected-lock-sha256",
        dest="expected_lock_sha256",
        action=_StoreOnce,
        required=True,
        help="expected SHA-256 digest for mise.lock",
    )
    p_verify.add_argument("--json", action="store_true", help="emit JSON verification report to stdout")
    p_verify.set_defaults(func=_cmd_verify)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
