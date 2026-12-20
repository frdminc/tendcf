# SPDX-FileCopyrightText: 2026 Freedom Included / Daniel Joseph Barnhart Clark
# SPDX-License-Identifier: GPL-3.0-or-later
"""One-shot pure-data NixOS / nix-darwin option importer (`D49`, `B7`).

Consumes a pre-evaluated pure-data JSON snapshot exported from a NixOS or
`nix-darwin` configuration (zero Nix subprocess execution) and deterministically
produces:

1. Canonical tendcf Site Model documents (`services`, `roles`,
   `launchd_writers`, and optional `user_scope`) that conform to `schema/`.
2. An optional pure-Nix module snippet aligned with
   `plugins/frontends/nix/modules/{services,roles,launchd-writers}.nix`.
3. A deterministic, sorted `not_carried` ledger naming every unsupported,
   impure, privileged-scope, secret-bearing, or unknown option path with a
   typed reason code so nothing is ever silently dropped.

Security invariants:
- Fail-closed strict JSON parsing: rejects duplicate keys, `NaN`/`Infinity`,
  floats/booleans where exact integers are required, and excessive nesting
  depth (`RecursionError` or depth > `MAX_JSON_DEPTH`).
- Path safety: refuses traversals (`..`, `.`), NUL/control bytes, symlinks,
  system validator state paths, privileged `/etc` escalation paths, importer
  credential-file denylist paths, and `E9` privileged home paths
  (`HOME_PRIVILEGED_RELPATHS_FOLDED`, canonical casefold matching
  `tools/v11_contract.py`).
- `L6` diagnostic opacity: secret-shaped environment/password/argv/metadata/file
  values are refused fail-closed (or excluded into `not_carried` when opted in)
  without ever echoing raw secret values into exceptions, logs, or output.
- Snapshot provenance & limits: operators produce input snapshots out of band
  (for example `nix eval --json` on chosen pure-data attribute paths under
  `D46(9)` restricted evaluation); this importer treats every snapshot as
  untrusted input. Real evaluated Home Manager / NixOS `home.file` and
  `environment.etc` entries that carry a `/nix/store/...` `source` fail closed
  into `not_carried` (`impure_or_script_option`) rather than being silently
  adopted.
- Alignment with 2026-12-19 `#262` Mode 1 / `B6` / Homebrew rulings: on darwin,
  root `launchd.daemons` are refused in every scope (individually opted-in
  system daemons remain `nix-darwin`-owned and VM-only until Stage 10 / `D4`),
  `homebrew.*` is never adopted (deferred to Stage 10 with explicit
  pinned/floating casks and `Unattested external installs` disclosure), and
  carrying `launchd.user.agents` or `home.file` emits an explicit
  `single_writer_disclosure` requiring retirement of the Nix-side writer before
  activation.
"""

from __future__ import annotations

import argparse
from collections.abc import Mapping
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import stat
import sys
import tomllib
from typing import Any
import unicodedata

import rfc8785
import yaml

# ---------------------------------------------------------------------------
# Constants & schema-aligned patterns
# ---------------------------------------------------------------------------

IMPORTER_VERSION = 1
MAX_SNAPSHOT_BYTES = 16 * 1024 * 1024  # 16 MiB (matches v11 MAX_FILE_BLOB_BYTES)
MAX_JSON_DEPTH = 64
MAX_SAFE_INT = 2**53 - 1
MAX_OPTION_PATH_LEN = 256

SUPPORTED_PLATFORMS: frozenset[str] = frozenset({"darwin", "linux"})
SUPPORTED_SCOPES: frozenset[str] = frozenset({"user", "host"})
SUPPORTED_SECRET_POLICIES: frozenset[str] = frozenset({"refuse", "not_carried"})
SUPPORTED_LAUNCHD_USER_DOMAINS: frozenset[str] = frozenset({"user-gui", "user-background"})

NOT_CARRIED_REASONS: frozenset[str] = frozenset(
    {
        "unsupported_family",
        "privileged_scope_refused",
        "impure_or_script_option",
        "secret_field_refused",
        "unknown_option",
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

SYSTEM_VALIDATOR_ETC_RELPATHS_FOLDED: tuple[str, ...] = ("tendcf",)

# Additional importer-local credential file denylist (separate from E9 parity tuple above).
IMPORTER_CREDENTIAL_HOME_RELPATHS_FOLDED: tuple[str, ...] = (
    ".netrc",
    ".pgpass",
    ".docker/config.json",
    ".kube/config",
    ".git-credentials",
    ".pypirc",
    ".vault-token",
    ".config/hub",
    ".m2/settings.xml",
    ".terraformrc",
    ".terraform.d/credentials.tfrc.json",
)

# Privileged /etc escalation or trust paths refused in host-scope environment.etc import.
HOST_PRIVILEGED_ETC_RELPATHS_FOLDED: tuple[str, ...] = (
    "sudoers",
    "sudoers.d",
    "sudo.conf",
    "doas.conf",
    "pam.d",
    "polkit-1",
    "security",
    "ssh",
    "shadow",
    "gshadow",
    "master.passwd",
    "passwd",
    "group",
    "nix",
    "launchd.conf",
    "paths.d",
    "ssl/private",
    "ld.so.preload",
    "ld.so.conf",
    "systemd",
    "zshenv",
    "zprofile",
    "bashrc",
    "krb5.keytab",
)

# First-segment prefixes refused under /etc (covers sudoers*, ld.so.conf*, cron*, profile*).
HOST_PRIVILEGED_ETC_PREFIXES_FOLDED: tuple[str, ...] = (
    "sudoers",
    "ld.so.conf",
    "cron",
    "profile",
)

RESERVED_PRIVILEGED_DOMAINS: frozenset[str] = frozenset({"device-trust", "supervision"})

OUTPUT_OWNERSHIP_MARKER = ".tendcf-nix-import.json"
_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}\Z")

SINGLE_WRITER_DISCLOSURE_TEXT = (
    "Imported launchd.user.agents, darwin host /etc files, systemd.user.services, and/or "
    "home.file entries assume the corresponding nix-darwin or Home Manager writers are retired "
    "before activation (Mode 1 single-writer rule, 2026-12-19 #262 rulings); running two active "
    "writers on the same host is forbidden."
)

FORBIDDEN_USER_SCOPE_NAMES_FOLDED: frozenset[str] = frozenset(
    {"root", "shared", "guest", "deleted users", "nobody", "daemon"}
)

DARWIN_UNRESOLVED_ALIAS_PREFIXES: tuple[str, ...] = (
    "/system/volumes/data",
    "/volumes",
    "/.vol",
)

_IDENTIFIER_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}\Z")
_HOST_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}\Z")
_UNIX_NAME_RE = re.compile(r"^[a-z_][a-z0-9_-]*\Z")
_ENV_KEY_RE = re.compile(r"^[A-Z][A-Z0-9_]*\Z")
_LAUNCHD_LABEL_RE = re.compile(r"^[a-z][a-z0-9]*(?:\.[A-Za-z0-9][A-Za-z0-9_-]*)+\Z")
_SYSTEMD_UNIT_RE = re.compile(r"^[A-Za-z0-9@._-]+\.(?:service|timer|socket)\Z")
_FILE_MODE_4_RE = re.compile(r"^0[0-7]{3}\Z")
_FILE_MODE_3_RE = re.compile(r"^[0-7]{3}\Z")
_CONTROL_OR_NONCHAR_RE = re.compile(r"[\u0000-\u001f\u007f\ufffe\uffff]")
_NIX_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_'-]*\Z")
_NIX_KEYWORDS: frozenset[str] = frozenset(
    {"assert", "else", "if", "in", "inherit", "let", "or", "rec", "then", "with"}
)
_NIX_STORE_PATH_RE = re.compile(r"(?:^|[\s\"'=])/nix/store/[A-Za-z0-9._+-]+")
_NIX_PLACEHOLDER_RE = re.compile(
    r"^(?:«(?:derivation|lambda|function|primop|repeated|code)\b.*»|<(?:\s*derivation\b|\s*function\s*|\s*lambda\s*|\s*CODE\s*)>)\Z",
    re.IGNORECASE,
)
_SHELL_META_RE = re.compile(r"[|;&$`><\n\r()*?~]")
_SHELL_EXECUTABLES: frozenset[str] = frozenset(
    {"sh", "bash", "zsh", "dash", "ash", "ksh", "fish", "csh", "tcsh"}
)
_PASSWORD_SHORT_FLAG_CLIENTS: frozenset[str] = frozenset(
    {"mysql", "mariadb", "sshpass", "redis-cli"}
)
_ARGV_WRAPPER_EXECUTABLES: frozenset[str] = frozenset(
    {"env", "timeout", "nice", "nohup", "stdbuf", "ionice"}
)
_CURL_BOOL_SHORT_FLAGS: frozenset[str] = frozenset("fsSLkviINgG46qOJR")
_PW_CLIENT_ARG_SHORT_FLAGS: dict[str, frozenset[str]] = {
    "mysql": frozenset({"u", "h", "P", "D", "S", "e", "O"}),
    "mariadb": frozenset({"u", "h", "P", "D", "S", "e", "O"}),
    "sshpass": frozenset({"f", "d", "P"}),
    "redis-cli": frozenset({"h", "n", "s", "u"}),
}
_PATH_REF_FLAG_SUFFIXES: tuple[str, ...] = ("-file", "_file", "-path", "_path", "-dir", "_dir")
_PATH_REF_EXACT_FLAGS: frozenset[str] = frozenset({"ssh-key", "ssh_key"})

# Secret detection patterns (`L6` opacity: matched values are NEVER echoed).
_SECRET_KEY_TOKEN_RE = re.compile(
    r"(?:^|_)(?:"
    r"SECRET|SECRETS|TOKEN|TOKENS|PASSWORD|PASSWD|PASSPHRASE|"
    r"PASS|PWD|PASSIN|COOKIE|COOKIES|PGPASSWORD|SSHPASS|DBPASSWORD|"
    r"APIKEY|PRIVKEY|CREDENTIAL|CREDENTIALS|BEARER|JWT|PAT|"
    r"DSN|DATABASE_URL|AUTH|AUTH_HEADER"
    r")(?:_|\Z)"
    r"|(?:API|PRIVATE|ACCESS|SECRET|CLIENT|SIGNING|ENCRYPTION|MASTER|SESSION|COOKIE|WEBHOOK|AUTH|SSH|GPG|TLS|SSL|CERT|LICENSE)_(?:KEY|SECRET|TOKEN|PASS|PWD)(?:_|\Z)"
    r"|_(?:PASS|PWD)\Z"
)

_NON_PUBLIC_SECRET_TOKEN_RE = re.compile(
    r"(?:^|_)(?:SECRET|SECRETS|TOKEN|TOKENS|PASSWORD|PASSWD|PASSPHRASE|PRIVKEY|PRIVATE|CREDENTIAL|CREDENTIALS)(?:_|\Z)"
)

_HIGH_ENTROPY_KEY_VALUE_RE = re.compile(r"^(?:[0-9a-fA-F]{24,}|[A-Za-z0-9+/_=-]{24,})\Z")

_SECRET_VALUE_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile("-----" + r"BEGIN [A-Z0-9 ]*PRIVATE KEY" + "-----"),
    re.compile(r"(?:github_pat_|gh[pour]_|(?<![A-Za-z0-9])ghs_)[A-Za-z0-9_]{8,}"),
    re.compile(
        r"(?<![A-Za-z0-9])sk-[A-Za-z0-9_-]{12,}"
        r"|sk-(?:(?:proj|ant)-[A-Za-z0-9_-]{8,}|(?=[A-Za-z0-9_]*[0-9_A-Z])[A-Za-z0-9_]{12,})"
    ),
    re.compile(r"(?:AKIA|ASIA)[0-9A-Z]{16}(?![0-9A-Z])"),
    re.compile(r"xox[baprs]-[A-Za-z0-9-]{8,}"),
    re.compile(r"(?i)(?<![A-Za-z0-9])(?:Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{8,}"),
    re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"),
    re.compile(r"[a-z][a-z0-9+.-]*://[^/\s:@]{1,64}:[^/\s@]{3,}@"),
)

# Redaction patterns for option paths (also redact `ghs_` when glued to word characters).
_OPAQUE_SECRET_VALUE_PATTERNS: tuple[re.Pattern[str], ...] = (
    _SECRET_VALUE_PATTERNS[0],
    re.compile(r"(?:gh[pousr]_|github_pat_)[A-Za-z0-9_]{8,}"),
    *_SECRET_VALUE_PATTERNS[2:],
)

_CAMEL_BOUNDARY_1_RE = re.compile(r"([a-z0-9])([A-Z])")
_CAMEL_BOUNDARY_2_RE = re.compile(r"([A-Z]+)([A-Z][a-z])")
_NON_ALNUM_RUN_RE = re.compile(r"[^A-Za-z0-9]+")

_SECRET_CONTAINER_KEYS: frozenset[str] = frozenset(
    {
        "SECRET",
        "SECRETS",
        "TOKEN",
        "TOKENS",
        "PASSWORD",
        "PASSWORDS",
        "CREDENTIAL",
        "CREDENTIALS",
        "API_KEY",
        "API_KEYS",
        "AUTH_KEY",
        "AUTH_KEYS",
        "PRIVATE_KEY",
        "PRIVATE_KEYS",
    }
)

_NON_SECRET_UNQUOTED_LITERALS: frozenset[str] = frozenset({"true", "false", "null", "none"})

_SECRET_FILE_ASSIGN_RE = re.compile(
    r"(?m)(?:^\s*(?:-\s+)?(?:export\s+)?|[{,\[;]\s*)"
    r"(?:(?:[A-Za-z0-9_-]+\.)*(?:\"([^\r\n\"]{1,128})\"|'([^\r\n']{1,128})')|([A-Za-z0-9_.-]{1,128}))"
    r"\s*[:=]\s*"
    r"(?:\"((?:[^\"\\\r\n]|\\.){1,})\"|'((?:[^'\\\r\n]|\\.){1,})'|([^\s\"'#,;}\]]{4,}))"
)

_OPAQUE_SECRET_ASSIGN_RE = re.compile(
    r"(?m)(^\s*(?:-\s+)?(?:export\s+)?|[\s{,\[;/\]]+)"
    r"((?:[A-Za-z0-9_.-]*\.)?)"
    r"(?:\"([^\r\n\"]{1,128})\"|'([^\r\n']{1,128})'|([A-Za-z0-9_-]{1,128}))"
    r"\s*[:=]\s*"
    r"(?:\"((?:[^\"\\\r\n]|\\.){1,})\"|'((?:[^'\\\r\n]|\\.){1,})'|([^\s\"'#,;}\]]{4,}))"
)

# Calendar interval ranges per launchd.plist(5).
_CALENDAR_INTERVAL_BOUNDS: dict[str, tuple[int, int]] = {
    "Minute": (0, 59),
    "Hour": (0, 23),
    "Day": (1, 31),
    "Weekday": (0, 7),
    "Month": (1, 12),
}

_VALID_SYSTEMD_RESTARTS: frozenset[str] = frozenset(
    {"no", "on-success", "on-failure", "on-abnormal", "on-watchdog", "on-abort", "always"}
)

# Known NixOS / nix-darwin / Home Manager option classifications for zero silent drops.
_LAUNCHD_IMPURE_ENTRY_KEYS: frozenset[str] = frozenset({"script", "command", "path"})
_LAUNCHD_UNSUPPORTED_SERVICE_CONFIG_KEYS: frozenset[str] = frozenset(
    {
        "StandardOutPath",
        "StandardErrorPath",
        "StandardInPath",
        "Nice",
        "ProcessType",
        "ThrottleInterval",
        "Umask",
        "Sockets",
        "WatchPaths",
        "QueueDirectories",
        "MachServices",
        "LimitLoadToSessionType",
        "AbandonProcessGroup",
        "LowPriorityIO",
        "SoftResourceLimits",
        "HardResourceLimits",
        "GroupName",
        "InitGroups",
        "RootDirectory",
        "ExitTimeOut",
        "TimeOut",
        "EnableGlobbing",
        "EnableTransactions",
        "StartOnMount",
        "LaunchOnlyOnce",
    }
)

_SYSTEMD_IMPURE_ENTRY_KEYS: frozenset[str] = frozenset(
    {"script", "preStart", "postStart", "preStop", "postStop", "reload", "scriptArgs", "path"}
)
_SYSTEMD_IMPURE_SERVICE_CONFIG_KEYS: frozenset[str] = frozenset(
    {"ExecStartPre", "ExecStartPost", "ExecReload", "ExecStop", "ExecStopPost", "ExecCondition"}
)
_SYSTEMD_UNSUPPORTED_ENTRY_KEYS: frozenset[str] = frozenset(
    {
        "wantedBy",
        "requiredBy",
        "partOf",
        "bindsTo",
        "before",
        "conflicts",
        "requires",
        "requisite",
        "unitConfig",
        "installConfig",
        "aliases",
        "restartTriggers",
        "reloadTriggers",
        "startAt",
        "confinement",
        "onFailure",
        "overrideStrategy",
        "restartIfChanged",
        "reloadIfChanged",
        "stopIfChanged",
    }
)
_SYSTEMD_UNSUPPORTED_SERVICE_CONFIG_KEYS: frozenset[str] = frozenset(
    {
        "Type",
        "RestartSec",
        "Group",
        "DynamicUser",
        "ProtectSystem",
        "ProtectHome",
        "PrivateTmp",
        "PrivateDevices",
        "NoNewPrivileges",
        "StateDirectory",
        "RuntimeDirectory",
        "CacheDirectory",
        "LogsDirectory",
        "ConfigurationDirectory",
        "CapabilityBoundingSet",
        "AmbientCapabilities",
        "LimitNOFILE",
        "TimeoutStartSec",
        "TimeoutStopSec",
        "StandardOutput",
        "StandardError",
        "UMask",
        "Nice",
        "EnvironmentFile",
        "RemainAfterExit",
        "KillMode",
        "KillSignal",
    }
)

_SYSTEMD_ROOT_UNIT_FAMILIES: frozenset[str] = frozenset(
    {
        "timers",
        "sockets",
        "targets",
        "mounts",
        "automounts",
        "tmpfiles",
        "slices",
        "paths",
        "packages",
        "extraConfig",
        "coredump",
        "network",
        "oomd",
        "sleep",
        "generators",
        "shutdown",
        "globalEnvironment",
    }
)
_SYSTEMD_USER_UNSUPPORTED_FAMILIES: frozenset[str] = frozenset(
    {"timers", "sockets", "targets", "paths", "slices", "extraConfig", "tmpfiles"}
)

_USER_SECRET_FIELDS: frozenset[str] = frozenset(
    {
        "hashedPassword",
        "hashedPasswordFile",
        "initialHashedPassword",
        "initialPassword",
        "password",
        "passwordFile",
    }
)

_TOP_LEVEL_SECRET_FAMILIES: frozenset[str] = frozenset({"sops", "age", "agenix"})

_TOP_LEVEL_UNSUPPORTED_FAMILIES: frozenset[str] = frozenset(
    {
        "boot",
        "homebrew",
        "hardware",
        "fileSystems",
        "swapDevices",
        "nix",
        "nixpkgs",
        "programs",
        "services",
        "system",
        "fonts",
        "i18n",
        "time",
        "console",
        "sound",
        "virtualisation",
        "containers",
        "documentation",
        "powerManagement",
        "xdg",
        "targets",
        "qt",
        "gtk",
        "accounts",
        "dconf",
    }
)

_TOP_LEVEL_PRIVILEGED_FAMILIES: frozenset[str] = frozenset({"security", "networking", "users"})

_ENVIRONMENT_IMPURE_KEYS: frozenset[str] = frozenset(
    {"extraInit", "loginShellInit", "interactiveShellInit", "shellInit", "extraOutputsToInstall"}
)
_ENVIRONMENT_UNSUPPORTED_KEYS: frozenset[str] = frozenset(
    {
        "systemPackages",
        "variables",
        "pathsToLink",
        "shells",
        "defaultPackages",
        "sessionVariables",
        "profiles",
        "localBinInPath",
        "systemPath",
        "darwinConfig",
    }
)

_HOME_IMPURE_KEYS: frozenset[str] = frozenset({"activation"})
_HOME_UNSUPPORTED_KEYS: frozenset[str] = frozenset(
    {
        "packages",
        "stateVersion",
        "username",
        "homeDirectory",
        "sessionVariables",
        "sessionPath",
        "shellAliases",
        "language",
        "keyboard",
        "pointerCursor",
        "extraOutputsToInstall",
        "enableNixpkgsReleaseCheck",
    }
)

_HOMEBREW_KNOWN_KEYS: frozenset[str] = frozenset(
    {
        "enable",
        "casks",
        "brews",
        "taps",
        "masApps",
        "whalebrews",
        "onActivation",
        "global",
        "caskArgs",
        "brewPrefix",
        "extraConfig",
        "user",
    }
)


# ---------------------------------------------------------------------------
# Typed fail-closed exceptions
# ---------------------------------------------------------------------------


class NixImportError(ValueError):
    """Base error raised whenever snapshot parsing, validation, or import fails closed."""

    code: str = "nix_import_error"

    def __init__(self, message: str, *, code: str | None = None) -> None:
        super().__init__(message)
        if code is not None:
            self.code = code


class SnapshotParseError(NixImportError):
    """Raised on malformed, non-strict, oversized, or deeply nested JSON snapshots."""

    code: str = "invalid_json"


class UnsafePathError(NixImportError):
    """Raised on path traversal, control bytes, non-NFC paths, or symlink refusal."""

    code: str = "unsafe_path"


class PrivilegedPathError(UnsafePathError):
    """Raised when an imported file targets an E9 privileged home or validator state path."""

    code: str = "privileged_home_path_refused"


class SecretFieldRefusedError(NixImportError):
    """Raised fail-closed (`L6`-opaque) when a carried option contains a secret-shaped value."""

    code: str = "secret_field_refused"


# ---------------------------------------------------------------------------
# Data models
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class NotCarriedEntry:
    """One option path explicitly not carried into the tendcf Site Model (`B7`)."""

    option_path: str
    reason: str
    detail: str

    def __post_init__(self) -> None:
        if self.reason not in NOT_CARRIED_REASONS:
            raise ValueError(f"invalid not_carried reason: {self.reason!r}")

    def to_dict(self) -> dict[str, str]:
        return {
            "option_path": self.option_path,
            "reason": self.reason,
            "detail": self.detail,
        }


@dataclass(frozen=True)
class ImportOptions:
    """Configuration controlling how a pure-data Nix snapshot maps to tendcf."""

    platform: str
    scope: str = "user"
    host: str = "imported-host"
    user: str = "alice"
    domain: str | None = None
    bundle: str = "imported-services"
    role: str | None = None
    launchd_domain: str = "user-gui"
    user_scope_domain: str = "imported-files"
    user_scope_bundle: str = "imported-files"
    secret_policy: str = "refuse"
    emit_nix: bool = True

    def validated(self) -> ImportOptions:
        if self.platform not in SUPPORTED_PLATFORMS:
            raise NixImportError(
                f"unsupported platform {self.platform!r}; expected one of {sorted(SUPPORTED_PLATFORMS)}",
                code="invalid_option",
            )
        if self.scope not in SUPPORTED_SCOPES:
            raise NixImportError(
                f"unsupported scope {self.scope!r}; expected one of {sorted(SUPPORTED_SCOPES)}",
                code="invalid_option",
            )
        if self.secret_policy not in SUPPORTED_SECRET_POLICIES:
            raise NixImportError(
                f"unsupported secret_policy {self.secret_policy!r}",
                code="invalid_option",
            )
        if self.launchd_domain not in SUPPORTED_LAUNCHD_USER_DOMAINS:
            raise NixImportError(
                f"unsupported launchd_domain {self.launchd_domain!r}",
                code="invalid_option",
            )
        if not _HOST_NAME_RE.match(self.host):
            raise NixImportError(f"invalid host name {self.host!r}", code="invalid_option")
        if not _UNIX_NAME_RE.match(self.user):
            raise NixImportError(f"invalid default user {self.user!r}", code="invalid_option")
        if self.scope == "user" and _canonical_casefold(self.user) in FORBIDDEN_USER_SCOPE_NAMES_FOLDED:
            raise NixImportError(
                f"user-scope default user may not be a system/shared account ({self.user!r})",
                code="invalid_option",
            )
        effective_domain = (
            self.domain
            if self.domain is not None
            else ("imported-darwin-services" if self.platform == "darwin" else "imported-linux-services")
        )
        effective_role = (
            self.role
            if self.role is not None
            else ("imported-darwin" if self.platform == "darwin" else "imported-linux")
        )
        for label, ident in (
            ("domain", effective_domain),
            ("bundle", self.bundle),
            ("role", effective_role),
            ("user_scope_domain", self.user_scope_domain),
            ("user_scope_bundle", self.user_scope_bundle),
        ):
            if not _IDENTIFIER_RE.match(ident):
                raise NixImportError(
                    f"invalid {label} identifier {ident!r} (must match lowercase kebab <= 64 chars)",
                    code="invalid_option",
                )
        for label, ident in (
            ("domain", effective_domain),
            ("bundle", self.bundle),
            ("role", effective_role),
            ("user_scope_domain", self.user_scope_domain),
            ("user_scope_bundle", self.user_scope_bundle),
        ):
            if ident in RESERVED_PRIVILEGED_DOMAINS:
                raise NixImportError(
                    f"{label} may not use reserved privileged identifier {ident!r}",
                    code="reserved_privileged_name",
                )
        return ImportOptions(
            platform=self.platform,
            scope=self.scope,
            host=self.host,
            user=self.user,
            domain=effective_domain,
            bundle=self.bundle,
            role=effective_role,
            launchd_domain=self.launchd_domain,
            user_scope_domain=self.user_scope_domain,
            user_scope_bundle=self.user_scope_bundle,
            secret_policy=self.secret_policy,
            emit_nix=self.emit_nix,
        )


@dataclass(frozen=True)
class NixImportResult:
    """Deterministic result of a one-shot NixOS / nix-darwin pure-data import."""

    platform: str
    scope: str
    services_doc: dict[str, Any]
    roles_doc: dict[str, Any]
    launchd_writers_doc: dict[str, Any]
    user_scope_doc: dict[str, Any] | None
    staged_files: dict[str, str]
    schedules: dict[str, dict[str, Any]]
    systemd_metadata: dict[str, dict[str, Any]]
    not_carried: tuple[NotCarriedEntry, ...]
    nix_module: str | None
    single_writer_disclosure: str | None = None

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "importer_version": IMPORTER_VERSION,
            "platform": self.platform,
            "scope": self.scope,
            "site_model": {
                "services": self.services_doc,
                "roles": self.roles_doc,
                "launchd_writers": self.launchd_writers_doc,
            },
            "not_carried": [entry.to_dict() for entry in self.not_carried],
        }
        if self.single_writer_disclosure is not None:
            out["single_writer_disclosure"] = self.single_writer_disclosure
        if self.user_scope_doc is not None:
            out["site_model"]["user_scope"] = self.user_scope_doc
        if self.schedules:
            out["schedules"] = self.schedules
        if self.systemd_metadata:
            out["systemd_metadata"] = self.systemd_metadata
        if self.staged_files:
            out["staged_files"] = dict(sorted(self.staged_files.items()))
        if self.nix_module is not None:
            out["nix_module"] = self.nix_module
        return out

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), sort_keys=True, indent=2, ensure_ascii=False) + "\n"

    def to_canonical_json_bytes(self) -> bytes:
        return rfc8785.dumps(self.to_dict())

    def to_yaml(self) -> str:
        return yaml.safe_dump(self.to_dict(), sort_keys=True, allow_unicode=True)


# ---------------------------------------------------------------------------
# Strict JSON parsing & path/secret safety helpers
# ---------------------------------------------------------------------------


def _canonical_casefold(text: str) -> str:
    """Full Unicode canonical caseless closure matching `tools/v11_contract.py`."""
    return unicodedata.normalize("NFC", unicodedata.normalize("NFD", text).casefold())


def _is_exact_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_strict_bool(value: Any) -> bool:
    return isinstance(value, bool)


def _redact_opaque_secret_assignments(text: str) -> str:
    """Redact inline `key=secret` / `key:secret` assignments in option paths (including dotted values)."""
    if "=" not in text and ":" not in text:
        return text

    def _replace(match: re.Match[str]) -> str:
        raw_key = match.group(3) or match.group(4) or match.group(5)
        if raw_key is None:
            return match.group(0)
        dot_prefix = match.group(2) or ""
        full_key = f"{dot_prefix}{raw_key}" if match.group(5) is not None else raw_key
        quoted_val = match.group(6) or match.group(7)
        unquoted_val = match.group(8)
        raw_val = quoted_val if quoted_val is not None else unquoted_val
        if raw_val is None:
            return match.group(0)
        is_secret = False
        if _looks_like_secret_key(raw_key) or _looks_like_secret_key(full_key):
            if quoted_val is not None:
                is_secret = bool(quoted_val.strip())
            else:
                is_secret = unquoted_val.lower() not in _NON_SECRET_UNQUOTED_LITERALS
        elif any(
            _is_high_entropy_key_assignment(raw_key, cand)
            or _is_high_entropy_key_assignment(full_key, cand)
            for cand in (raw_val, raw_val.replace(".", ""), *raw_val.split("."))
        ):
            is_secret = True
        if not is_secret:
            return match.group(0)
        lead = match.group(1)
        if dot_prefix:
            prefix_parts = dot_prefix[:-1].split(".")
            keep: list[str] = []
            for part in prefix_parts:
                if part and _looks_like_secret_key(part):
                    break
                keep.append(part)
            if keep:
                return f"{lead}{'.'.join(keep)}.<redacted-segment>"
        return f"{lead}<redacted-segment>"

    return _OPAQUE_SECRET_ASSIGN_RE.sub(_replace, text)


def _opaque_option_path(path: str) -> str:
    """Bound and sanitize an option path for diagnostics (redacts secret-shaped segments per L6)."""
    pre_redacted = _redact_opaque_secret_assignments(path)
    cleaned = _CONTROL_OR_NONCHAR_RE.sub("?", pre_redacted)
    segments = [
        "<redacted-segment>"
        if (
            "<redacted-segment>" in seg
            or _looks_like_secret_value(seg)
            or _regex_file_assign_contains_secret(seg)
            or any(p.search(seg) for p in _OPAQUE_SECRET_VALUE_PATTERNS)
        )
        else seg
        for seg in cleaned.split(".")
    ]
    rebuilt = _redact_opaque_secret_assignments(".".join(segments))
    for pattern in _OPAQUE_SECRET_VALUE_PATTERNS:
        if pattern.search(rebuilt):
            rebuilt = pattern.sub("<redacted-segment>", rebuilt)
    return rebuilt[:MAX_OPTION_PATH_LEN]


def _reject_duplicate_json_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise SnapshotParseError(
                f"duplicate JSON object key {_opaque_option_path(key)!r}",
                code="duplicate_json_key",
            )
        out[key] = value
    return out


def _reject_json_constant(token: str) -> Any:
    raise SnapshotParseError(
        f"non-standard JSON constant {token!r} is forbidden",
        code="non_standard_json_constant",
    )


def _check_max_depth(root: Any, *, max_depth: int = MAX_JSON_DEPTH) -> None:
    """Iterative depth check so deeply nested payloads never hit Python RecursionError."""
    stack: list[tuple[Any, int]] = [(root, 1)]
    while stack:
        node, depth = stack.pop()
        if depth > max_depth:
            raise SnapshotParseError(
                f"JSON nesting depth exceeds maximum allowed depth ({max_depth})",
                code="excessive_nesting_depth",
            )
        if isinstance(node, dict):
            next_depth = depth + 1
            for val in node.values():
                if isinstance(val, (dict, list)):
                    stack.append((val, next_depth))
        elif isinstance(node, list):
            next_depth = depth + 1
            for item in node:
                if isinstance(item, (dict, list)):
                    stack.append((item, next_depth))


def parse_snapshot_json(text: str) -> dict[str, Any]:
    """Strict, fail-closed parse of a pre-evaluated Nix pure-data JSON snapshot."""
    if not isinstance(text, str):
        raise SnapshotParseError("snapshot JSON input must be a string", code="invalid_json")
    raw_len = len(text.encode("utf-8", errors="surrogatepass"))
    if raw_len > MAX_SNAPSHOT_BYTES:
        raise SnapshotParseError(
            f"snapshot exceeds maximum allowed size ({MAX_SNAPSHOT_BYTES} bytes)",
            code="snapshot_too_large",
        )
    try:
        data = json.loads(
            text,
            object_pairs_hook=_reject_duplicate_json_keys,
            parse_constant=_reject_json_constant,
        )
    except SnapshotParseError:
        raise
    except RecursionError as exc:
        raise SnapshotParseError(
            f"JSON nesting depth exceeds parser recursion limit (max {MAX_JSON_DEPTH})",
            code="excessive_nesting_depth",
        ) from exc
    except (json.JSONDecodeError, ValueError) as exc:
        # L6: do not echo raw document excerpts from JSONDecodeError.
        raise SnapshotParseError(
            f"snapshot is not strict JSON (line {getattr(exc, 'lineno', '?')}, col {getattr(exc, 'colno', '?')})",
            code="invalid_json",
        ) from exc

    _check_max_depth(data, max_depth=MAX_JSON_DEPTH)
    if not isinstance(data, dict):
        raise SnapshotParseError("snapshot root must be a JSON object", code="invalid_root_type")
    return data


def parse_snapshot_bytes(raw: bytes) -> dict[str, Any]:
    """Bounded UTF-8 decode + strict JSON snapshot parse."""
    if not isinstance(raw, (bytes, bytearray)):
        raise SnapshotParseError("snapshot bytes must be bytes", code="invalid_json")
    if len(raw) > MAX_SNAPSHOT_BYTES:
        raise SnapshotParseError(
            f"snapshot exceeds maximum allowed size ({MAX_SNAPSHOT_BYTES} bytes)",
            code="snapshot_too_large",
        )
    try:
        text = bytes(raw).decode("utf-8")
    except UnicodeDecodeError as exc:
        raise SnapshotParseError("snapshot input is not valid UTF-8", code="invalid_json") from exc
    return parse_snapshot_json(text)


def load_snapshot_file(path: Path | str) -> dict[str, Any]:
    """Safely read a regular non-symlink JSON snapshot file (O_NOFOLLOW, bounded)."""
    path_str = str(path)
    if not path_str.strip() or "\x00" in path_str:
        raise UnsafePathError("snapshot path is empty or contains NUL", code="unsafe_path")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(path_str, flags)
    except OSError as exc:
        # Check if symlink triggered ELOOP.
        try:
            st_check = os.lstat(path_str)
            if stat.S_ISLNK(st_check.st_mode):
                raise UnsafePathError(
                    "snapshot input path must not be a symlink", code="symlink_refused"
                ) from exc
        except OSError:
            pass
        raise SnapshotParseError(f"cannot open snapshot file: {exc.strerror or 'os error'}", code="invalid_json") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise UnsafePathError("snapshot input must be a regular file", code="unsafe_path")
        if st.st_size > MAX_SNAPSHOT_BYTES:
            raise SnapshotParseError(
                f"snapshot exceeds maximum allowed size ({MAX_SNAPSHOT_BYTES} bytes)",
                code="snapshot_too_large",
            )
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            total += len(chunk)
            if total > MAX_SNAPSHOT_BYTES:
                raise SnapshotParseError(
                    f"snapshot exceeds maximum allowed size ({MAX_SNAPSHOT_BYTES} bytes)",
                    code="snapshot_too_large",
                )
            chunks.append(chunk)
    finally:
        os.close(fd)
    return parse_snapshot_bytes(b"".join(chunks))


def _is_impure_nix_value(value: Any) -> bool:
    """True iff `value` is a serialized Nix store path, derivation, or function placeholder."""
    if isinstance(value, str):
        if _NIX_STORE_PATH_RE.search(value):
            return True
        if _NIX_PLACEHOLDER_RE.match(value.strip()):
            return True
        return False
    if isinstance(value, dict):
        if value.get("type") == "derivation":
            return True
        if value.get("__type") in {"derivation", "lambda", "function", "primop"}:
            return True
        if "drvPath" in value and "outPath" in value:
            return True
    return False


def _validate_rel_path(raw: Any, *, option_path: str) -> str:
    """Validate a strict relative path (no traversal, NUL, leading slash, backslash, or non-NFC)."""
    if not isinstance(raw, str) or not raw:
        raise UnsafePathError(
            f"relative path at {_opaque_option_path(option_path)} must be a non-empty string",
            code="unsafe_path",
        )
    if "\x00" in raw or _CONTROL_OR_NONCHAR_RE.search(raw):
        raise UnsafePathError(
            f"relative path at {_opaque_option_path(option_path)} contains forbidden control/NUL byte",
            code="unsafe_path",
        )
    if "\\" in raw or raw.startswith("/") or raw.startswith("~") or raw.endswith("/"):
        raise UnsafePathError(
            f"relative path at {_opaque_option_path(option_path)} must be a normalized relative POSIX path",
            code="unsafe_path",
        )
    if unicodedata.normalize("NFC", raw) != raw:
        raise UnsafePathError(
            f"relative path at {_opaque_option_path(option_path)} must be NFC-normalized",
            code="unsafe_path",
        )
    parts = raw.split("/")
    for seg in parts:
        if not seg or seg in (".", ".."):
            raise UnsafePathError(
                f"relative path at {_opaque_option_path(option_path)} contains path traversal or empty segment",
                code="unsafe_path",
            )
    if len(raw) > 1024:
        raise UnsafePathError(
            f"relative path at {_opaque_option_path(option_path)} exceeds 1024 chars",
            code="unsafe_path",
        )
    return raw


def _validate_abs_path(raw: Any, *, option_path: str, allow_root: bool = False) -> str:
    """Validate a strict normalized absolute path (no traversal, NUL, alias, or backslash)."""
    if not isinstance(raw, str) or not raw:
        raise UnsafePathError(
            f"absolute path at {_opaque_option_path(option_path)} must be a non-empty string",
            code="unsafe_path",
        )
    if "\x00" in raw or _CONTROL_OR_NONCHAR_RE.search(raw):
        raise UnsafePathError(
            f"absolute path at {_opaque_option_path(option_path)} contains forbidden control/NUL byte",
            code="unsafe_path",
        )
    if "\\" in raw or not raw.startswith("/"):
        raise UnsafePathError(
            f"path at {_opaque_option_path(option_path)} must be an absolute POSIX path",
            code="unsafe_path",
        )
    if raw == "/":
        if allow_root:
            return raw
        raise UnsafePathError(
            f"path at {_opaque_option_path(option_path)} may not be filesystem root '/'",
            code="unsafe_path",
        )
    if raw.endswith("/"):
        raise UnsafePathError(
            f"path at {_opaque_option_path(option_path)} must not have a trailing slash",
            code="unsafe_path",
        )
    for seg in raw[1:].split("/"):
        if not seg or seg in (".", ".."):
            raise UnsafePathError(
                f"path at {_opaque_option_path(option_path)} contains traversal or empty segment",
                code="unsafe_path",
            )
    folded = _canonical_casefold(raw)
    for alias in DARWIN_UNRESOLVED_ALIAS_PREFIXES:
        if folded == alias or folded.startswith(alias + "/"):
            raise UnsafePathError(
                f"path at {_opaque_option_path(option_path)} uses forbidden unresolved Darwin volume alias",
                code="unsafe_path",
            )
    return raw


def is_privileged_home_relpath(relpath: str) -> bool:
    """Return True iff `relpath` intersects `HOME_PRIVILEGED_RELPATHS_FOLDED` (E9 floor)."""
    folded = _canonical_casefold(relpath)
    if not folded:
        return True
    for hrel in HOME_PRIVILEGED_RELPATHS_FOLDED:
        if folded == hrel or folded.startswith(hrel + "/") or hrel.startswith(folded + "/"):
            return True
    return False


def is_credential_home_relpath(relpath: str) -> bool:
    """Return True iff `relpath` intersects the importer-local credential file denylist."""
    folded = _canonical_casefold(relpath)
    if not folded:
        return True
    for cred_rel in IMPORTER_CREDENTIAL_HOME_RELPATHS_FOLDED:
        if folded == cred_rel or folded.startswith(cred_rel + "/") or cred_rel.startswith(folded + "/"):
            return True
    return False


def _is_validator_etc_relpath(relpath: str) -> bool:
    folded = _canonical_casefold(relpath)
    for target in SYSTEM_VALIDATOR_ETC_RELPATHS_FOLDED:
        if folded == target or folded.startswith(target + "/") or target.startswith(folded + "/"):
            return True
    return False


def _is_privileged_etc_relpath(relpath: str) -> bool:
    """Return True iff `/etc/<relpath>` targets a privileged escalation or trust path."""
    folded = _canonical_casefold(relpath)
    if not folded:
        return True
    first_seg = folded.split("/", 1)[0]
    if any(first_seg.startswith(prefix) for prefix in HOST_PRIVILEGED_ETC_PREFIXES_FOLDED):
        return True
    for target in HOST_PRIVILEGED_ETC_RELPATHS_FOLDED:
        if folded == target or folded.startswith(target + "/") or target.startswith(folded + "/"):
            return True
    return False


class _NoAliasSafeLoader(yaml.SafeLoader):
    """YAML SafeLoader subclass that refuses anchors/aliases and caps node count during secret scanning."""

    _max_nodes = 10_000

    def __init__(self, stream: str) -> None:
        super().__init__(stream)
        self._node_count = 0

    def compose_node(self, parent: yaml.Node | None, index: Any) -> yaml.Node:
        if self.check_event(yaml.AliasEvent):
            raise yaml.YAMLError("YAML aliases are disallowed during secret scan")
        self._node_count += 1
        if self._node_count > self._max_nodes:
            raise yaml.YAMLError("YAML node limit exceeded during secret scan")
        return super().compose_node(parent, index)


def _normalize_secret_key(key: str) -> str:
    split_camel = _CAMEL_BOUNDARY_1_RE.sub(r"\1_\2", key)
    split_camel = _CAMEL_BOUNDARY_2_RE.sub(r"\1_\2", split_camel)
    return _NON_ALNUM_RUN_RE.sub("_", split_camel).strip("_").upper()


def _is_public_key_name(norm: str) -> bool:
    return norm == "PUBLIC_KEY" or norm.endswith("_PUBLIC_KEY") or "_PUBLIC_KEY_" in norm


def _looks_like_secret_key(key: str) -> bool:
    normalized = _normalize_secret_key(key)
    if not normalized:
        return False
    if _is_public_key_name(normalized) and not _NON_PUBLIC_SECRET_TOKEN_RE.search(normalized):
        return False
    return bool(_SECRET_KEY_TOKEN_RE.search(normalized))


def _is_secret_container_key(key: str) -> bool:
    return _normalize_secret_key(key) in _SECRET_CONTAINER_KEYS


def _looks_like_secret_value(value: str) -> bool:
    for pattern in _SECRET_VALUE_PATTERNS:
        if pattern.search(value):
            return True
    return False


def _is_high_entropy_key_assignment(key: str, value: str) -> bool:
    """Catch bare `key = <high-entropy token/hex>` without false-positiving short labels."""
    norm = _normalize_secret_key(key)
    if _is_public_key_name(norm) and not _NON_PUBLIC_SECRET_TOKEN_RE.search(norm):
        return False
    if norm != "KEY" and not norm.endswith("_KEY"):
        return False
    stripped = value.strip()
    if len(stripped) < 24 or stripped.lower() in _NON_SECRET_UNQUOTED_LITERALS:
        return False
    if not _HIGH_ENTROPY_KEY_VALUE_RE.match(stripped):
        return False
    # Require mixed digits+letters or pure hex >= 32 chars to avoid plain English words/paths.
    has_digit = any(ch.isdigit() for ch in stripped)
    has_alpha = any(ch.isalpha() for ch in stripped)
    return (has_digit and has_alpha) or (len(stripped) >= 32 and all(ch in "0123456789abcdefABCDEF" for ch in stripped))


def _is_user_pass_value(value: str) -> bool:
    """True iff `value` carries a non-empty password after `:` (e.g. `user:pass` or `:token`)."""
    _user_part, sep, pass_part = value.partition(":")
    return bool(sep) and bool(pass_part.strip())


def _is_password_short_flag_client(exe_base: str) -> bool:
    return exe_base.lower() in _PASSWORD_SHORT_FLAG_CLIENTS


def _unwrap_argv_executable_base(argv: list[str]) -> str:
    """Scan past leading command wrappers (`env`, `timeout`, `nice`, `nohup`, `stdbuf`, `ionice`)."""
    if not argv:
        return ""
    idx = 0
    n = len(argv)
    while idx < n:
        base = os.path.basename(argv[idx])
        lower = base.lower()
        if lower not in _ARGV_WRAPPER_EXECUTABLES:
            return base
        idx += 1
        if lower == "env":
            while idx < n:
                t = argv[idx]
                if t == "--":
                    idx += 1
                    while idx < n and "=" in argv[idx] and not argv[idx].startswith("-"):
                        idx += 1
                    break
                if t.startswith("--"):
                    idx += 2 if t in {"--unset", "--chdir", "--split-string", "--argv0"} else 1
                elif t.startswith("-") and len(t) > 1:
                    cluster = t[1:]
                    takes_next = False
                    for pos, ch in enumerate(cluster):
                        if ch in "uCSPa":
                            takes_next = pos == len(cluster) - 1
                            break
                    idx += 2 if takes_next else 1
                elif "=" in t:
                    idx += 1
                else:
                    break
        elif lower == "timeout":
            while idx < n:
                t = argv[idx]
                if t == "--":
                    idx += 1
                    break
                if t.startswith("--"):
                    idx += 2 if t in {"--kill-after", "--signal"} else 1
                elif t.startswith("-") and len(t) > 1:
                    cluster = t[1:]
                    takes_next = False
                    for pos, ch in enumerate(cluster):
                        if ch in "ks":
                            takes_next = pos == len(cluster) - 1
                            break
                    idx += 2 if takes_next else 1
                else:
                    break
            if idx < n:
                idx += 1
        elif lower == "nice":
            while idx < n:
                t = argv[idx]
                if t == "--":
                    idx += 1
                    break
                if t in {"-n", "--adjustment"}:
                    idx += 2
                elif t.startswith("-") and len(t) > 1:
                    idx += 1
                else:
                    break
        elif lower == "nohup":
            if idx < n and argv[idx] == "--":
                idx += 1
        elif lower == "stdbuf":
            while idx < n:
                t = argv[idx]
                if t == "--":
                    idx += 1
                    break
                if t in {"-i", "-o", "-e", "--input", "--output", "--error"}:
                    idx += 2
                elif t.startswith("-") and len(t) > 1:
                    idx += 1
                else:
                    break
        elif lower == "ionice":
            while idx < n:
                t = argv[idx]
                if t == "--":
                    idx += 1
                    break
                if t.startswith("--"):
                    idx += 2 if t in {"--class", "--classdata", "--pid", "--pgid", "--uid"} else 1
                elif t.startswith("-") and len(t) > 1:
                    cluster = t[1:]
                    takes_next = False
                    for pos, ch in enumerate(cluster):
                        if ch in "cnpPu":
                            takes_next = pos == len(cluster) - 1
                            break
                    idx += 2 if takes_next else 1
                else:
                    break
    return os.path.basename(argv[0])


def _is_path_reference_flag(flag_name: str, value: str) -> bool:
    """True iff a secret-named flag points to a clean absolute path rather than a literal secret."""
    lower_name = flag_name.lower()
    if not (lower_name in _PATH_REF_EXACT_FLAGS or lower_name.endswith(_PATH_REF_FLAG_SUFFIXES)):
        return False
    if not value or "=" in value or any(ch.isspace() for ch in value):
        return False
    try:
        validated = _validate_abs_path(value, option_path=flag_name)
    except UnsafePathError:
        return False
    if _carried_string_contains_secret(validated):
        return False
    segs = validated[1:].split("/")
    return not (len(segs) == 1 and _is_high_entropy_key_assignment("key", segs[0]))


def _argv_contains_secret(argv: list[str]) -> bool:
    """Scan command argv for inline secret values, headers, short-flag creds, or secret flag pairs."""
    exe_base = _unwrap_argv_executable_base(argv)
    is_pw_client = _is_password_short_flag_client(exe_base)
    pw_arg_flags = _PW_CLIENT_ARG_SHORT_FLAGS.get(exe_base.lower(), frozenset())

    for idx, tok in enumerate(argv):
        if _looks_like_secret_value(tok):
            return True
        if tok.startswith("--") and "=" in tok and len(tok) > 3:
            flag_name, flag_val = tok[2:].split("=", 1)
            if _is_path_reference_flag(flag_name, flag_val):
                continue
        elif tok.startswith("-") and not tok.startswith("--") and "=" in tok and len(tok) > 2:
            flag_name, flag_val = tok[1:].split("=", 1)
            if _is_path_reference_flag(flag_name, flag_val):
                continue
        if _regex_file_assign_contains_secret(tok):
            return True
        if tok.startswith("-") and not tok.startswith("--") and len(tok) >= 2:
            cluster = tok[1:]
            if cluster == "u" or (cluster.isalpha() and cluster.endswith("u")):
                if idx + 1 < len(argv):
                    next_tok = argv[idx + 1].strip()
                    if next_tok and not next_tok.startswith("-") and _is_user_pass_value(next_tok):
                        return True
                continue
            if "=" in cluster:
                c_head, _, c_val = cluster.partition("=")
                if (
                    (c_head == "u" or (c_head.isalpha() and c_head.endswith("u")))
                    and _is_user_pass_value(c_val.strip())
                ):
                    return True
            else:
                u_pos = 0
                while u_pos < len(cluster) and cluster[u_pos] in _CURL_BOOL_SHORT_FLAGS:
                    u_pos += 1
                if (
                    u_pos < len(cluster)
                    and cluster[u_pos] == "u"
                    and u_pos + 1 < len(cluster)
                    and _is_user_pass_value(cluster[u_pos + 1 :].removeprefix("=").strip())
                ):
                    return True
        if is_pw_client and tok.startswith("-") and not tok.startswith("--") and len(tok) >= 2:
            cluster = tok[1:]
            pos = 0
            while (
                pos < len(cluster)
                and cluster[pos].isalpha()
                and cluster[pos] not in ("p", "a")
                and cluster[pos] not in pw_arg_flags
            ):
                pos += 1
            if pos < len(cluster) and cluster[pos] in ("p", "a"):
                rest = cluster[pos + 1 :]
                if not rest:
                    if idx + 1 < len(argv):
                        next_tok = argv[idx + 1].strip()
                        if next_tok and not next_tok.startswith("-"):
                            return True
                    continue
                if rest.removeprefix("=").strip():
                    return True
                continue
        if tok.startswith("--") and len(tok) > 2:
            body = tok[2:]
        elif tok.startswith("-") and len(tok) > 2:
            body = tok[1:]
        else:
            continue
        if "=" in body:
            flag_name, flag_val = body.split("=", 1)
            val_clean = flag_val.strip()
            if val_clean and val_clean.lower() not in _NON_SECRET_UNQUOTED_LITERALS:
                if flag_name.lower() in {"user", "proxy-user", "u"} and _is_user_pass_value(val_clean):
                    return True
                if _is_path_reference_flag(flag_name, flag_val):
                    continue
                if _looks_like_secret_key(flag_name) or _is_high_entropy_key_assignment(flag_name, val_clean):
                    return True
        else:
            if idx + 1 < len(argv):
                raw_next_tok = argv[idx + 1]
                next_tok = raw_next_tok.strip()
                if (
                    next_tok
                    and not next_tok.startswith("-")
                    and next_tok.lower() not in _NON_SECRET_UNQUOTED_LITERALS
                ):
                    if body.lower() in {"user", "proxy-user", "u"} and _is_user_pass_value(next_tok):
                        return True
                    if _is_path_reference_flag(body, raw_next_tok):
                        continue
                    if _looks_like_secret_key(body) or _is_high_entropy_key_assignment(body, next_tok):
                        return True
    return False


def _carried_string_contains_secret(value: str) -> bool:
    """Scan any carried scalar string (description, Label, WorkingDirectory, unit token, notes)."""
    return _looks_like_secret_value(value) or _regex_file_assign_contains_secret(value)


def _structured_has_nonempty_str(value: Any, *, depth: int = 0) -> bool:
    if depth > MAX_JSON_DEPTH:
        return True
    if isinstance(value, str):
        return bool(value.strip())
    if isinstance(value, (list, tuple)):
        return any(_structured_has_nonempty_str(item, depth=depth + 1) for item in value)
    if isinstance(value, Mapping):
        return any(_structured_has_nonempty_str(v, depth=depth + 1) for v in value.values())
    return False


def _structured_pair_contains_secret(key: Any, value: Any, *, depth: int = 0) -> bool:
    if depth > MAX_JSON_DEPTH:
        return True
    if isinstance(key, str):
        if _looks_like_secret_key(key):
            if isinstance(value, str) and value.strip():
                return True
            if isinstance(value, (list, tuple)) and _structured_has_nonempty_str(value, depth=depth + 1):
                return True
            if isinstance(value, Mapping) and _is_secret_container_key(key):
                if _structured_has_nonempty_str(value, depth=depth + 1):
                    return True
        elif isinstance(value, str) and _is_high_entropy_key_assignment(key, value):
            return True
    return _structured_value_contains_secret(value, depth=depth + 1)


def _structured_value_contains_secret(value: Any, *, depth: int = 0) -> bool:
    if depth > MAX_JSON_DEPTH:
        return True
    if isinstance(value, str):
        return _looks_like_secret_value(value)
    if isinstance(value, (list, tuple)):
        return any(_structured_value_contains_secret(item, depth=depth + 1) for item in value)
    if isinstance(value, Mapping):
        return any(
            _structured_pair_contains_secret(k, v, depth=depth + 1)
            for k, v in value.items()
        )
    return False


def _json_text_contains_secret(text: str) -> bool:
    stripped = text.lstrip()
    if not stripped or stripped[0] not in "{[":
        return False
    found = False

    def _inspect_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        nonlocal found
        if not found:
            for key, val in pairs:
                if _structured_pair_contains_secret(key, val):
                    found = True
                    break
        return dict(pairs)

    try:
        parsed = json.loads(text, object_pairs_hook=_inspect_pairs)
    except (json.JSONDecodeError, ValueError, RecursionError):
        return False
    if found:
        return True
    return _structured_value_contains_secret(parsed)


def _toml_text_contains_secret(text: str) -> bool:
    if "=" not in text:
        return False
    try:
        parsed = tomllib.loads(text)
    except (tomllib.TOMLDecodeError, ValueError, RecursionError):
        return False
    return _structured_value_contains_secret(parsed)


def _yaml_node_has_nonempty_str(node: yaml.Node, *, depth: int = 0) -> bool:
    if depth > MAX_JSON_DEPTH:
        return True
    if isinstance(node, yaml.ScalarNode):
        return node.tag == "tag:yaml.org,2002:str" and bool(node.value.strip())
    if isinstance(node, yaml.SequenceNode):
        return any(_yaml_node_has_nonempty_str(item, depth=depth + 1) for item in node.value)
    if isinstance(node, yaml.MappingNode):
        return any(_yaml_node_has_nonempty_str(val, depth=depth + 1) for _, val in node.value)
    return False


def _yaml_node_contains_secret(node: yaml.Node, *, depth: int = 0) -> bool:
    if depth > MAX_JSON_DEPTH:
        return True
    if isinstance(node, yaml.ScalarNode):
        return node.tag == "tag:yaml.org,2002:str" and _looks_like_secret_value(node.value)
    if isinstance(node, yaml.SequenceNode):
        return any(_yaml_node_contains_secret(item, depth=depth + 1) for item in node.value)
    if isinstance(node, yaml.MappingNode):
        for key_node, val_node in node.value:
            if isinstance(key_node, yaml.ScalarNode) and key_node.tag == "tag:yaml.org,2002:str":
                key_str = key_node.value
                if _looks_like_secret_key(key_str):
                    if isinstance(val_node, yaml.ScalarNode):
                        if val_node.tag == "tag:yaml.org,2002:str" and val_node.value.strip():
                            return True
                    elif isinstance(val_node, yaml.SequenceNode):
                        if _yaml_node_has_nonempty_str(val_node, depth=depth + 1):
                            return True
                    elif isinstance(val_node, yaml.MappingNode) and _is_secret_container_key(key_str):
                        if _yaml_node_has_nonempty_str(val_node, depth=depth + 1):
                            return True
                elif (
                    isinstance(val_node, yaml.ScalarNode)
                    and val_node.tag == "tag:yaml.org,2002:str"
                    and _is_high_entropy_key_assignment(key_str, val_node.value)
                ):
                    return True
            if _yaml_node_contains_secret(key_node, depth=depth + 1):
                return True
            if _yaml_node_contains_secret(val_node, depth=depth + 1):
                return True
    return False


def _yaml_text_contains_secret(text: str) -> bool:
    if ":" not in text:
        return False
    try:
        for doc_node in yaml.compose_all(text, Loader=_NoAliasSafeLoader):
            if doc_node is not None and _yaml_node_contains_secret(doc_node):
                return True
    except (yaml.YAMLError, ValueError, RecursionError):
        return False
    return False


def _regex_file_assign_contains_secret(text: str) -> bool:
    for match in _SECRET_FILE_ASSIGN_RE.finditer(text):
        key = match.group(1) or match.group(2) or match.group(3)
        if key is None:
            continue
        quoted_val = match.group(4) or match.group(5)
        unquoted_val = match.group(6)
        raw_val = quoted_val if quoted_val is not None else unquoted_val
        if raw_val is None:
            continue
        if _looks_like_secret_key(key):
            if quoted_val is not None:
                if quoted_val.strip():
                    return True
                continue
            if unquoted_val.lower() not in _NON_SECRET_UNQUOTED_LITERALS:
                return True
        elif _is_high_entropy_key_assignment(key, raw_val):
            return True
    return False


def _file_text_contains_secret(text: str) -> bool:
    if _looks_like_secret_value(text):
        return True
    if _json_text_contains_secret(text):
        return True
    if _toml_text_contains_secret(text):
        return True
    if _yaml_text_contains_secret(text):
        return True
    return _regex_file_assign_contains_secret(text)


def _sanitize_identifier(raw_name: str, *, option_path: str) -> str:
    """Convert a Nix attribute name into a valid tendcf lowercase kebab identifier."""
    if not isinstance(raw_name, str) or not raw_name or "\x00" in raw_name or _CONTROL_OR_NONCHAR_RE.search(raw_name):
        raise SnapshotParseError(
            f"invalid identifier at {_opaque_option_path(option_path)}",
            code="invalid_identifier",
        )
    candidate = re.sub(r"[^a-z0-9-]+", "-", raw_name.lower()).strip("-")
    candidate = re.sub(r"-{2,}", "-", candidate)
    if not candidate or len(candidate) > 64 or not _IDENTIFIER_RE.match(candidate):
        raise SnapshotParseError(
            f"cannot normalize option name at {_opaque_option_path(option_path)} to a valid tendcf identifier",
            code="invalid_identifier",
        )
    return candidate


def _require_strict_int(value: Any, *, option_path: str, minimum: int, maximum: int = MAX_SAFE_INT) -> int:
    if not _is_exact_int(value):
        raise SnapshotParseError(
            f"expected exact integer at {_opaque_option_path(option_path)} (floats and booleans are refused)",
            code="invalid_integer_field",
        )
    if value < minimum or value > maximum:
        raise SnapshotParseError(
            f"integer out of range [{minimum}, {maximum}] at {_opaque_option_path(option_path)}",
            code="invalid_integer_field",
        )
    return value


def _require_strict_bool(value: Any, *, option_path: str) -> bool:
    if not _is_strict_bool(value):
        raise SnapshotParseError(
            f"expected boolean at {_opaque_option_path(option_path)}",
            code="invalid_field_type",
        )
    return value


def _require_clean_str(value: Any, *, option_path: str, allow_newlines: bool = False) -> str:
    if not isinstance(value, str):
        raise SnapshotParseError(
            f"expected string at {_opaque_option_path(option_path)}",
            code="invalid_field_type",
        )
    if "\x00" in value:
        raise UnsafePathError(
            f"string at {_opaque_option_path(option_path)} contains NUL byte",
            code="unsafe_path",
        )
    if not allow_newlines and _CONTROL_OR_NONCHAR_RE.search(value):
        raise SnapshotParseError(
            f"string at {_opaque_option_path(option_path)} contains forbidden control character",
            code="invalid_field_type",
        )
    return value


# ---------------------------------------------------------------------------
# Importer engine
# ---------------------------------------------------------------------------


class _ImporterState:
    def __init__(self, opts: ImportOptions) -> None:
        self.opts = opts
        self.services_by_name: dict[str, dict[str, Any]] = {}
        self.service_kind: dict[str, str] = {}  # name -> "launchd_agent" | "launchd_daemon" | "systemd"
        self.launchd_labels: set[str] = set()
        self.schedules: dict[str, dict[str, Any]] = {}
        self.systemd_metadata: dict[str, dict[str, Any]] = {}
        self.systemd_pending_deps: dict[str, tuple[list[str], list[str]]] = {}
        self.user_scope_files: list[dict[str, Any]] = []
        self.user_scope_seen_targets: set[tuple[str, str]] = set()
        self.staged_files: dict[str, str] = {}
        self._not_carried: list[NotCarriedEntry] = []

    def add_not_carried(self, option_path: str, reason: str, detail: str) -> None:
        self._not_carried.append(
            NotCarriedEntry(
                option_path=_opaque_option_path(option_path),
                reason=reason,
                detail=detail,
            )
        )

    def _handle_secret_hit(self, option_path: str, detail: str) -> None:
        """Apply `secret_policy` on a detected secret without echoing raw values (L6)."""
        opaque = _opaque_option_path(option_path)
        if self.opts.secret_policy == "not_carried":
            self.add_not_carried(opaque, "secret_field_refused", detail)
            return
        raise SecretFieldRefusedError(
            f"REFUSED (secret_field_refused): secret-shaped value at {opaque} (value omitted per L6)",
            code="secret_field_refused",
        )

    def record_subtree_not_carried(
        self,
        prefix: str,
        value: Any,
        *,
        reason: str,
        detail: str,
        descend: bool = True,
    ) -> None:
        """Record an unsupported/privileged/secret/unknown subtree without silent drops."""
        if not descend or not isinstance(value, dict) or not value or _is_impure_nix_value(value):
            self.add_not_carried(prefix, reason, detail)
            return
        for key in sorted(value.keys()):
            child_path = f"{prefix}.{key}"
            child_val = value[key]
            if isinstance(child_val, dict) and child_val and not _is_impure_nix_value(child_val):
                self.record_subtree_not_carried(
                    child_path,
                    child_val,
                    reason=reason,
                    detail=detail,
                    descend=True,
                )
            else:
                self.add_not_carried(child_path, reason, detail)

    def _register_service(self, name: str, svc: dict[str, Any], *, kind: str, option_path: str) -> None:
        if name in self.services_by_name:
            raise SnapshotParseError(
                f"duplicate normalized service identifier {name!r} at {_opaque_option_path(option_path)}",
                code="duplicate_service_name",
            )
        self.services_by_name[name] = svc
        self.service_kind[name] = kind

    # --- Environment variable scrubbing & secret refusal (L6) ---

    def _process_env_mapping(
        self,
        raw_env: Mapping[str, Any],
        *,
        option_path: str,
    ) -> dict[str, str]:
        env_out: dict[str, str] = {}
        for key in sorted(raw_env.keys()):
            val = raw_env[key]
            key_path = f"{option_path}.{key}"
            if not isinstance(key, str) or not _ENV_KEY_RE.match(key):
                self.add_not_carried(
                    key_path,
                    "unsupported_family",
                    "environment variable name does not match tendcf env_map pattern ^[A-Z][A-Z0-9_]*$",
                )
                continue
            if _is_impure_nix_value(val):
                self.add_not_carried(
                    key_path,
                    "impure_or_script_option",
                    "impure Nix store path or derivation placeholder in environment variable",
                )
                continue
            if not isinstance(val, str):
                raise SnapshotParseError(
                    f"environment variable at {_opaque_option_path(key_path)} must be a string",
                    code="invalid_field_type",
                )
            if "\x00" in val:
                raise UnsafePathError(
                    f"environment variable at {_opaque_option_path(key_path)} contains NUL byte",
                    code="unsafe_path",
                )
            is_secretspec_ref = val == key
            if is_secretspec_ref:
                if _looks_like_secret_value(val):
                    self._handle_secret_hit(
                        key_path,
                        "secret-shaped environment variable excluded (value omitted per L6)",
                    )
                    continue
                env_out[key] = key
                continue
            secret_hit = (
                _looks_like_secret_key(key)
                or _looks_like_secret_value(val)
                or _is_high_entropy_key_assignment(key, val)
            )
            if secret_hit:
                self._handle_secret_hit(
                    key_path,
                    "secret-shaped environment variable excluded (value omitted per L6)",
                )
                continue
            # M3 / B7 zero silent drops: tendcf env_map only represents secretspec key names,
            # never raw literal values. Record dropped literals in not_carried instead of
            # inventing a bogus `secret:KEY` dependency.
            self.add_not_carried(
                key_path,
                "unsupported_family",
                "literal environment value not representable in tendcf env_map (values are secretspec key names); value omitted",
            )
        return env_out

    def _parse_systemd_environment_field(
        self,
        raw: Any,
        *,
        option_path: str,
    ) -> dict[str, Any]:
        """Normalize systemd `serviceConfig.Environment` (list[str] | str | dict) to mapping."""
        if isinstance(raw, dict):
            return dict(raw)
        entries: list[str]
        if isinstance(raw, str):
            entries = [raw]
        elif isinstance(raw, list):
            entries = []
            for idx, item in enumerate(raw):
                if _is_impure_nix_value(item):
                    self.add_not_carried(
                        f"{option_path}[{idx}]",
                        "impure_or_script_option",
                        "impure Nix derivation or store path in systemd Environment entry",
                    )
                    continue
                if not isinstance(item, str):
                    raise SnapshotParseError(
                        f"systemd Environment item at {_opaque_option_path(option_path)}[{idx}] must be a string",
                        code="invalid_field_type",
                    )
                entries.append(item)
        else:
            raise SnapshotParseError(
                f"systemd Environment at {_opaque_option_path(option_path)} must be a list, string, or mapping",
                code="invalid_field_type",
            )
        parsed: dict[str, Any] = {}
        for idx, item in enumerate(entries):
            if _is_impure_nix_value(item):
                self.add_not_carried(
                    f"{option_path}[{idx}]",
                    "impure_or_script_option",
                    "impure Nix store path in systemd Environment entry",
                )
                continue
            if "=" not in item:
                raise SnapshotParseError(
                    f"systemd Environment entry at {_opaque_option_path(option_path)}[{idx}] must be KEY=VALUE",
                    code="invalid_field_type",
                )
            key, val = item.split("=", 1)
            parsed[key] = val
        return parsed

    # --- Argv / command validation ---

    def _validate_argv(self, raw_argv: Any, *, option_path: str) -> list[str] | None:
        """Validate a pure argv list; return None if impure (already logged in not_carried)."""
        if _is_impure_nix_value(raw_argv):
            self.add_not_carried(
                option_path,
                "impure_or_script_option",
                "impure Nix derivation or store path in command argv",
            )
            return None
        if not isinstance(raw_argv, list) or not raw_argv:
            raise SnapshotParseError(
                f"command argv at {_opaque_option_path(option_path)} must be a non-empty list of strings",
                code="invalid_field_type",
            )
        out: list[str] = []
        for idx, arg in enumerate(raw_argv):
            if _is_impure_nix_value(arg):
                self.add_not_carried(
                    option_path,
                    "impure_or_script_option",
                    "impure Nix store path or derivation placeholder in command argv",
                )
                return None
            clean = _require_clean_str(arg, option_path=f"{option_path}[{idx}]")
            out.append(clean)
        _validate_abs_path(out[0], option_path=f"{option_path}[0]")
        # Refuse inline shell invocations (`sh -c ...`) as impure script options.
        exe_base = os.path.basename(out[0])
        if exe_base in _SHELL_EXECUTABLES and len(out) >= 2 and out[1] in {"-c", "-lc", "-ec"}:
            self.add_not_carried(
                option_path,
                "impure_or_script_option",
                "inline shell invocation (-c) cannot be carried as a pure-data argv command",
            )
            return None
        if _argv_contains_secret(out):
            self._handle_secret_hit(
                option_path,
                "secret-shaped token or flag value in command argv excluded (value omitted per L6)",
            )
            return None
        return out

    def _parse_systemd_exec_start(self, raw: Any, *, option_path: str) -> list[str] | None:
        if _is_impure_nix_value(raw):
            self.add_not_carried(
                option_path,
                "impure_or_script_option",
                "impure Nix store path or derivation placeholder in ExecStart",
            )
            return None
        if isinstance(raw, list):
            return self._validate_argv(raw, option_path=option_path)
        if not isinstance(raw, str) or not raw.strip():
            raise SnapshotParseError(
                f"ExecStart at {_opaque_option_path(option_path)} must be a non-empty string or argv list",
                code="invalid_field_type",
            )
        clean = _require_clean_str(raw, option_path=option_path)
        if clean[0] in "-+@!:":
            self.add_not_carried(
                option_path,
                "impure_or_script_option",
                "systemd ExecStart special prefix modifier is not carried in pure-data mode",
            )
            return None
        if _SHELL_META_RE.search(clean):
            self.add_not_carried(
                option_path,
                "impure_or_script_option",
                "ExecStart contains shell metacharacters and cannot be carried as pure argv",
            )
            return None
        try:
            argv = shlex.split(clean)
        except ValueError as exc:
            raise SnapshotParseError(
                f"ExecStart at {_opaque_option_path(option_path)} has malformed quoting",
                code="invalid_field_type",
            ) from exc
        if not argv:
            raise SnapshotParseError(
                f"ExecStart at {_opaque_option_path(option_path)} resolved to empty argv",
                code="invalid_field_type",
            )
        return self._validate_argv(argv, option_path=option_path)

    # --- Calendar interval validation ---

    def _validate_calendar_interval_dict(self, raw: Any, *, option_path: str) -> dict[str, int]:
        if not isinstance(raw, dict) or not raw:
            raise SnapshotParseError(
                f"StartCalendarInterval entry at {_opaque_option_path(option_path)} must be a non-empty object",
                code="invalid_field_type",
            )
        out: dict[str, int] = {}
        for key in sorted(raw.keys()):
            if key not in _CALENDAR_INTERVAL_BOUNDS:
                raise SnapshotParseError(
                    f"unknown StartCalendarInterval field at {_opaque_option_path(option_path)}.{_opaque_option_path(str(key))}",
                    code="invalid_field_type",
                )
            lo, hi = _CALENDAR_INTERVAL_BOUNDS[key]
            out[key] = _require_strict_int(raw[key], option_path=f"{option_path}.{key}", minimum=lo, maximum=hi)
        return out

    def _parse_start_calendar_interval(self, raw: Any, *, option_path: str) -> list[dict[str, int]]:
        if isinstance(raw, dict):
            return [self._validate_calendar_interval_dict(raw, option_path=option_path)]
        if isinstance(raw, list) and raw:
            entries = [
                self._validate_calendar_interval_dict(item, option_path=f"{option_path}[{idx}]")
                for idx, item in enumerate(raw)
            ]
            return sorted(
                entries,
                key=lambda d: (
                    d.get("Month", -1),
                    d.get("Day", -1),
                    d.get("Weekday", -1),
                    d.get("Hour", -1),
                    d.get("Minute", -1),
                ),
            )
        raise SnapshotParseError(
            f"StartCalendarInterval at {_opaque_option_path(option_path)} must be an object or non-empty list",
            code="invalid_field_type",
        )

    # --- Family 1: launchd.user.agents / launchd.daemons ---

    def _import_launchd_map(self, entries: Any, *, prefix: str, is_user_agent: bool) -> None:
        if not isinstance(entries, dict):
            raise SnapshotParseError(
                f"{_opaque_option_path(prefix)} must be a mapping",
                code="invalid_field_type",
            )
        for raw_name in sorted(entries.keys()):
            entry_path = f"{prefix}.{raw_name}"
            entry = entries[raw_name]
            if isinstance(raw_name, str) and _carried_string_contains_secret(raw_name):
                self._handle_secret_hit(
                    entry_path,
                    "secret-shaped launchd service name excluded (value omitted per L6)",
                )
                continue
            if _is_impure_nix_value(entry):
                self.add_not_carried(
                    entry_path,
                    "impure_or_script_option",
                    "impure Nix derivation or function placeholder in launchd job definition",
                )
                continue
            if not isinstance(entry, dict):
                raise SnapshotParseError(
                    f"launchd job at {_opaque_option_path(entry_path)} must be a mapping",
                    code="invalid_field_type",
                )
            svc_name = _sanitize_identifier(raw_name, option_path=entry_path)
            if _carried_string_contains_secret(svc_name):
                self._handle_secret_hit(
                    entry_path,
                    "secret-shaped launchd service name excluded (value omitted per L6)",
                )
                continue

            enabled = True
            if "enable" in entry:
                enabled = _require_strict_bool(entry["enable"], option_path=f"{entry_path}.enable")

            description: str | None = None
            if "description" in entry and entry["description"] is not None:
                desc_candidate = _require_clean_str(entry["description"], option_path=f"{entry_path}.description")
                if _carried_string_contains_secret(desc_candidate):
                    self._handle_secret_hit(
                        f"{entry_path}.description",
                        "secret-shaped service description excluded (value omitted per L6)",
                    )
                else:
                    description = desc_candidate

            # Walk all keys on the launchd entry so zero keys are silently dropped.
            has_impure_script = False
            for k in sorted(entry.keys()):
                if k in {"enable", "description", "serviceConfig"}:
                    continue
                k_path = f"{entry_path}.{k}"
                if k in _LAUNCHD_IMPURE_ENTRY_KEYS:
                    has_impure_script = True
                    self.add_not_carried(
                        k_path,
                        "impure_or_script_option",
                        "nix-darwin shell script or package path option cannot be carried as pure data",
                    )
                else:
                    self.add_not_carried(
                        k_path,
                        "unknown_option",
                        "unrecognized option under launchd job entry",
                    )

            if not enabled:
                self.add_not_carried(
                    entry_path,
                    "unsupported_family",
                    "disabled launchd job (enable=false) not emitted to active Site Model",
                )
                continue

            if "serviceConfig" not in entry or entry["serviceConfig"] is None:
                if not has_impure_script:
                    self.add_not_carried(
                        entry_path,
                        "unsupported_family",
                        "launchd job missing pure-data serviceConfig",
                    )
                continue

            sc = entry["serviceConfig"]
            sc_path = f"{entry_path}.serviceConfig"
            if _is_impure_nix_value(sc):
                self.add_not_carried(
                    sc_path,
                    "impure_or_script_option",
                    "impure Nix placeholder in launchd serviceConfig",
                )
                continue
            if not isinstance(sc, dict):
                raise SnapshotParseError(
                    f"serviceConfig at {_opaque_option_path(sc_path)} must be a mapping",
                    code="invalid_field_type",
                )

            # Classify unknown/unsupported serviceConfig keys first (zero silent drops).
            supported_sc_keys = {
                "Label",
                "ProgramArguments",
                "Program",
                "RunAtLoad",
                "KeepAlive",
                "StartInterval",
                "StartCalendarInterval",
                "WorkingDirectory",
                "EnvironmentVariables",
                "UserName",
            }
            for sc_key in sorted(sc.keys()):
                if sc_key in supported_sc_keys:
                    continue
                k_path = f"{sc_path}.{sc_key}"
                if sc_key in _LAUNCHD_UNSUPPORTED_SERVICE_CONFIG_KEYS:
                    self.add_not_carried(
                        k_path,
                        "unsupported_family",
                        "launchd serviceConfig option is not yet modeled in tendcf Site Model",
                    )
                else:
                    self.add_not_carried(
                        k_path,
                        "unknown_option",
                        "unrecognized key under launchd serviceConfig",
                    )

            # Validate ProgramArguments / Program.
            argv: list[str] | None = None
            if "ProgramArguments" in sc and sc["ProgramArguments"] is not None:
                argv = self._validate_argv(sc["ProgramArguments"], option_path=f"{sc_path}.ProgramArguments")
            elif "Program" in sc and sc["Program"] is not None:
                if _is_impure_nix_value(sc["Program"]):
                    self.add_not_carried(
                        f"{sc_path}.Program",
                        "impure_or_script_option",
                        "impure Nix store path or derivation placeholder in Program",
                    )
                else:
                    prog = _require_clean_str(sc["Program"], option_path=f"{sc_path}.Program")
                    argv = self._validate_argv([prog], option_path=f"{sc_path}.Program")
            else:
                if not has_impure_script:
                    self.add_not_carried(
                        entry_path,
                        "unsupported_family",
                        "launchd serviceConfig lacks ProgramArguments/Program",
                    )
                continue

            if argv is None:
                continue

            # Label.
            if "Label" in sc and sc["Label"] is not None:
                label = _require_clean_str(sc["Label"], option_path=f"{sc_path}.Label")
                if _carried_string_contains_secret(label):
                    self._handle_secret_hit(
                        f"{sc_path}.Label",
                        "secret-shaped launchd Label excluded (value omitted per L6)",
                    )
                    continue
                if not _LAUNCHD_LABEL_RE.match(label):
                    raise SnapshotParseError(
                        f"invalid reverse-DNS launchd Label at {_opaque_option_path(sc_path)}.Label",
                        code="invalid_field_type",
                    )
            else:
                label = f"org.tendcf.imported.{svc_name}"

            # UserName.
            if "UserName" in sc and sc["UserName"] is not None:
                runs_as = _require_clean_str(sc["UserName"], option_path=f"{sc_path}.UserName")
                if not _UNIX_NAME_RE.match(runs_as):
                    raise SnapshotParseError(
                        f"invalid UserName at {_opaque_option_path(sc_path)}.UserName",
                        code="invalid_field_type",
                    )
                if is_user_agent and _canonical_casefold(runs_as) in FORBIDDEN_USER_SCOPE_NAMES_FOLDED:
                    self.add_not_carried(
                        f"{sc_path}.UserName",
                        "privileged_scope_refused",
                        "system/privileged UserName refused on user LaunchAgent",
                    )
                    continue
                if is_user_agent and self.opts.scope == "user" and runs_as != self.opts.user:
                    self.add_not_carried(
                        f"{sc_path}.UserName",
                        "privileged_scope_refused",
                        "LaunchAgent UserName differs from target user (launchd ignores UserName for per-user agents; cross-user agent refused in user scope)",
                    )
                    continue
            else:
                runs_as = self.opts.user if is_user_agent else "root"

            launchd_block: dict[str, Any] = {
                "label": label,
                "domain": self.opts.launchd_domain if is_user_agent else "system",
            }
            if "RunAtLoad" in sc and sc["RunAtLoad"] is not None:
                launchd_block["run_at_load"] = _require_strict_bool(
                    sc["RunAtLoad"], option_path=f"{sc_path}.RunAtLoad"
                )
            if "KeepAlive" in sc and sc["KeepAlive"] is not None:
                ka = sc["KeepAlive"]
                if _is_strict_bool(ka):
                    launchd_block["keep_alive"] = ka
                elif isinstance(ka, dict):
                    self.add_not_carried(
                        f"{sc_path}.KeepAlive",
                        "unsupported_family",
                        "structured launchd KeepAlive condition attrset is not modeled as a boolean",
                    )
                else:
                    raise SnapshotParseError(
                        f"KeepAlive at {_opaque_option_path(sc_path)}.KeepAlive must be a boolean or object",
                        code="invalid_field_type",
                    )

            notes_parts: list[str] = []
            sched_entry: dict[str, Any] = {}
            if "StartInterval" in sc and sc["StartInterval"] is not None:
                interval = _require_strict_int(
                    sc["StartInterval"], option_path=f"{sc_path}.StartInterval", minimum=1
                )
                sched_entry["start_interval"] = interval
                notes_parts.append(f"start_interval={interval}")
                self.add_not_carried(
                    f"{sc_path}.StartInterval",
                    "unsupported_family",
                    "launchd StartInterval schedule is not modeled in services.schema.json and does not survive compilation into a launchd plist",
                )

            if "StartCalendarInterval" in sc and sc["StartCalendarInterval"] is not None:
                cal = self._parse_start_calendar_interval(
                    sc["StartCalendarInterval"], option_path=f"{sc_path}.StartCalendarInterval"
                )
                sched_entry["start_calendar_interval"] = cal
                notes_parts.append(
                    "start_calendar_interval=" + json.dumps(cal, sort_keys=True, separators=(",", ":"))
                )
                self.add_not_carried(
                    f"{sc_path}.StartCalendarInterval",
                    "unsupported_family",
                    "launchd StartCalendarInterval schedule is not modeled in services.schema.json and does not survive compilation into a launchd plist",
                )

            working_dir: str | None = None
            if "WorkingDirectory" in sc and sc["WorkingDirectory"] is not None:
                if _is_impure_nix_value(sc["WorkingDirectory"]):
                    self.add_not_carried(
                        f"{sc_path}.WorkingDirectory",
                        "impure_or_script_option",
                        "impure Nix store path in WorkingDirectory",
                    )
                else:
                    wd_candidate = _validate_abs_path(
                        sc["WorkingDirectory"],
                        option_path=f"{sc_path}.WorkingDirectory",
                        allow_root=True,
                    )
                    if _carried_string_contains_secret(wd_candidate):
                        self._handle_secret_hit(
                            f"{sc_path}.WorkingDirectory",
                            "secret-shaped WorkingDirectory excluded (value omitted per L6)",
                        )
                    else:
                        working_dir = wd_candidate

            env_map: dict[str, str] = {}
            if "EnvironmentVariables" in sc and sc["EnvironmentVariables"] is not None:
                raw_ev = sc["EnvironmentVariables"]
                if not isinstance(raw_ev, dict):
                    raise SnapshotParseError(
                        f"EnvironmentVariables at {_opaque_option_path(sc_path)}.EnvironmentVariables must be a mapping",
                        code="invalid_field_type",
                    )
                env_map = self._process_env_mapping(raw_ev, option_path=f"{sc_path}.EnvironmentVariables")

            assert self.opts.domain is not None
            svc_doc: dict[str, Any] = {
                "name": svc_name,
                "domain": self.opts.domain,
                "bundle": self.opts.bundle,
                "platform": "macos",
                "hosts": [self.opts.host],
                "runs_as": runs_as,
                "command": argv,
                "managed_by": "cfengine",
                "launchd": launchd_block,
                "provides": [f"service:{svc_name}"],
            }
            if description is not None:
                svc_doc["description"] = description
            if working_dir is not None:
                svc_doc["working_dir"] = working_dir
            if env_map:
                svc_doc["env"] = env_map
                svc_doc["requires"] = [f"secret:{k}" for k in sorted(env_map.keys())]
            if notes_parts:
                svc_doc["platform_notes"] = "; ".join(notes_parts)

            self._register_service(
                svc_name,
                svc_doc,
                kind="launchd_agent" if is_user_agent else "launchd_daemon",
                option_path=entry_path,
            )
            self.launchd_labels.add(label)
            if sched_entry:
                self.schedules[svc_name] = sched_entry

    def _import_launchd(self, launchd_obj: Any) -> None:
        if not isinstance(launchd_obj, dict):
            raise SnapshotParseError("launchd must be a mapping", code="invalid_field_type")
        for key in sorted(launchd_obj.keys()):
            val = launchd_obj[key]
            if key == "user":
                if not isinstance(val, dict):
                    raise SnapshotParseError("launchd.user must be a mapping", code="invalid_field_type")
                for ukey in sorted(val.keys()):
                    uval = val[ukey]
                    if ukey == "agents":
                        if self.opts.platform != "darwin":
                            self.record_subtree_not_carried(
                                "launchd.user.agents",
                                uval,
                                reason="unsupported_family",
                                detail="launchd options are only carried for darwin platform imports",
                            )
                        else:
                            self._import_launchd_map(uval, prefix="launchd.user.agents", is_user_agent=True)
                    else:
                        self.record_subtree_not_carried(
                            f"launchd.user.{ukey}",
                            uval,
                            reason="unknown_option",
                            detail="unrecognized option under launchd.user",
                        )
            elif key == "daemons":
                if self.opts.platform != "darwin":
                    self.record_subtree_not_carried(
                        "launchd.daemons",
                        val,
                        reason="unsupported_family",
                        detail="launchd options are only carried for darwin platform imports",
                    )
                else:
                    # M4 / #262 Mode 1 & B6 alignment: on darwin, individually opted-in root
                    # system LaunchDaemons stay nix-darwin-owned and VM-only until Stage 10 / D4.
                    detail = (
                        "root system LaunchDaemon refused in user-scope import"
                        if self.opts.scope == "user"
                        else (
                            "root system LaunchDaemon refused per 2026-12-19 Mode 1 / B6 rulings "
                            "(#262): system daemons remain nix-darwin-owned and VM-only until Stage 10 / D4"
                        )
                    )
                    if isinstance(val, dict) and val:
                        for dname in sorted(val.keys()):
                            self.add_not_carried(
                                f"launchd.daemons.{dname}",
                                "privileged_scope_refused",
                                detail,
                            )
                    else:
                        self.add_not_carried(
                            "launchd.daemons",
                            "privileged_scope_refused",
                            detail,
                        )
            elif key == "agents":
                reason = "privileged_scope_refused" if self.opts.scope == "user" else "unsupported_family"
                self.record_subtree_not_carried(
                    "launchd.agents",
                    val,
                    reason=reason,
                    detail="system-wide /Library/LaunchAgents family is not carried",
                )
            else:
                self.record_subtree_not_carried(
                    f"launchd.{key}",
                    val,
                    reason="unknown_option",
                    detail="unrecognized option under launchd",
                )

    # --- Family 2: systemd.services / systemd.user.services ---

    def _import_systemd_map(self, entries: Any, *, prefix: str, is_user_service: bool) -> None:
        if not isinstance(entries, dict):
            raise SnapshotParseError(
                f"{_opaque_option_path(prefix)} must be a mapping",
                code="invalid_field_type",
            )
        for raw_name in sorted(entries.keys()):
            entry_path = f"{prefix}.{raw_name}"
            entry = entries[raw_name]
            if isinstance(raw_name, str) and _carried_string_contains_secret(raw_name):
                self._handle_secret_hit(
                    entry_path,
                    "secret-shaped systemd service name excluded (value omitted per L6)",
                )
                continue
            if _is_impure_nix_value(entry):
                self.add_not_carried(
                    entry_path,
                    "impure_or_script_option",
                    "impure Nix derivation or function placeholder in systemd service definition",
                )
                continue
            if not isinstance(entry, dict):
                raise SnapshotParseError(
                    f"systemd service at {_opaque_option_path(entry_path)} must be a mapping",
                    code="invalid_field_type",
                )
            svc_name = _sanitize_identifier(raw_name, option_path=entry_path)
            if _carried_string_contains_secret(svc_name):
                self._handle_secret_hit(
                    entry_path,
                    "secret-shaped systemd service name excluded (value omitted per L6)",
                )
                continue

            enabled = True
            if "enable" in entry:
                enabled = _require_strict_bool(entry["enable"], option_path=f"{entry_path}.enable")

            description: str | None = None
            if "description" in entry and entry["description"] is not None:
                desc_candidate = _require_clean_str(entry["description"], option_path=f"{entry_path}.description")
                if _carried_string_contains_secret(desc_candidate):
                    self._handle_secret_hit(
                        f"{entry_path}.description",
                        "secret-shaped service description excluded (value omitted per L6)",
                    )
                else:
                    description = desc_candidate

            after_units: list[str] = []
            if "after" in entry and entry["after"] is not None:
                after_units = self._parse_unit_list(entry["after"], option_path=f"{entry_path}.after")

            wants_units: list[str] = []
            if "wants" in entry and entry["wants"] is not None:
                wants_units = self._parse_unit_list(entry["wants"], option_path=f"{entry_path}.wants")

            # Walk all keys on systemd service entry (zero silent drops).
            has_impure_script = False
            supported_entry_keys = {"enable", "description", "serviceConfig", "after", "wants", "environment"}
            for k in sorted(entry.keys()):
                if k in supported_entry_keys:
                    continue
                k_path = f"{entry_path}.{k}"
                if k in _SYSTEMD_IMPURE_ENTRY_KEYS:
                    has_impure_script = True
                    self.add_not_carried(
                        k_path,
                        "impure_or_script_option",
                        "NixOS systemd shell script or package path option cannot be carried as pure data",
                    )
                elif k in _SYSTEMD_UNSUPPORTED_ENTRY_KEYS:
                    self.add_not_carried(
                        k_path,
                        "unsupported_family",
                        "systemd unit option is not modeled in tendcf Site Model",
                    )
                else:
                    self.add_not_carried(
                        k_path,
                        "unknown_option",
                        "unrecognized option under systemd service entry",
                    )

            if not enabled:
                self.add_not_carried(
                    entry_path,
                    "unsupported_family",
                    "disabled systemd service (enable=false) not emitted to active Site Model",
                )
                continue

            env_combined: dict[str, str] = {}
            if "environment" in entry and entry["environment"] is not None:
                raw_top_env = entry["environment"]
                if not isinstance(raw_top_env, dict):
                    raise SnapshotParseError(
                        f"environment at {_opaque_option_path(entry_path)}.environment must be a mapping",
                        code="invalid_field_type",
                    )
                env_combined.update(
                    self._process_env_mapping(raw_top_env, option_path=f"{entry_path}.environment")
                )

            if "serviceConfig" not in entry or entry["serviceConfig"] is None:
                if not has_impure_script:
                    self.add_not_carried(
                        entry_path,
                        "unsupported_family",
                        "systemd service override lacks pure-data serviceConfig.ExecStart",
                    )
                continue

            sc = entry["serviceConfig"]
            sc_path = f"{entry_path}.serviceConfig"
            if _is_impure_nix_value(sc):
                self.add_not_carried(
                    sc_path,
                    "impure_or_script_option",
                    "impure Nix placeholder in systemd serviceConfig",
                )
                continue
            if not isinstance(sc, dict):
                raise SnapshotParseError(
                    f"serviceConfig at {_opaque_option_path(sc_path)} must be a mapping",
                    code="invalid_field_type",
                )

            supported_sc_keys = {"ExecStart", "WorkingDirectory", "Restart", "Environment", "User"}
            for sc_key in sorted(sc.keys()):
                if sc_key in supported_sc_keys:
                    continue
                k_path = f"{sc_path}.{sc_key}"
                if sc_key in _SYSTEMD_IMPURE_SERVICE_CONFIG_KEYS:
                    self.add_not_carried(
                        k_path,
                        "impure_or_script_option",
                        "systemd hook command option is not carried in pure-data mode",
                    )
                elif sc_key in _SYSTEMD_UNSUPPORTED_SERVICE_CONFIG_KEYS:
                    self.add_not_carried(
                        k_path,
                        "unsupported_family",
                        "systemd serviceConfig option is not yet modeled in tendcf Site Model",
                    )
                else:
                    self.add_not_carried(
                        k_path,
                        "unknown_option",
                        "unrecognized key under systemd serviceConfig",
                    )

            if "ExecStart" not in sc or sc["ExecStart"] is None:
                if not has_impure_script:
                    self.add_not_carried(
                        entry_path,
                        "unsupported_family",
                        "systemd service lacks pure-data serviceConfig.ExecStart",
                    )
                continue

            argv = self._parse_systemd_exec_start(sc["ExecStart"], option_path=f"{sc_path}.ExecStart")
            if argv is None:
                continue

            working_dir: str | None = None
            if "WorkingDirectory" in sc and sc["WorkingDirectory"] is not None:
                if _is_impure_nix_value(sc["WorkingDirectory"]):
                    self.add_not_carried(
                        f"{sc_path}.WorkingDirectory",
                        "impure_or_script_option",
                        "impure Nix store path in WorkingDirectory",
                    )
                else:
                    wd_candidate = _validate_abs_path(
                        sc["WorkingDirectory"],
                        option_path=f"{sc_path}.WorkingDirectory",
                        allow_root=True,
                    )
                    if _carried_string_contains_secret(wd_candidate):
                        self._handle_secret_hit(
                            f"{sc_path}.WorkingDirectory",
                            "secret-shaped WorkingDirectory excluded (value omitted per L6)",
                        )
                    else:
                        working_dir = wd_candidate

            restart: str | None = None
            if "Restart" in sc and sc["Restart"] is not None:
                restart = _require_clean_str(sc["Restart"], option_path=f"{sc_path}.Restart")
                if restart not in _VALID_SYSTEMD_RESTARTS:
                    raise SnapshotParseError(
                        f"invalid systemd Restart policy at {_opaque_option_path(sc_path)}.Restart",
                        code="invalid_field_type",
                    )

            if "Environment" in sc and sc["Environment"] is not None:
                parsed_env = self._parse_systemd_environment_field(
                    sc["Environment"], option_path=f"{sc_path}.Environment"
                )
                env_combined.update(
                    self._process_env_mapping(parsed_env, option_path=f"{sc_path}.Environment")
                )

            if "User" in sc and sc["User"] is not None:
                runs_as = _require_clean_str(sc["User"], option_path=f"{sc_path}.User")
                if not _UNIX_NAME_RE.match(runs_as):
                    raise SnapshotParseError(
                        f"invalid User at {_opaque_option_path(sc_path)}.User",
                        code="invalid_field_type",
                    )
                if is_user_service and _canonical_casefold(runs_as) in FORBIDDEN_USER_SCOPE_NAMES_FOLDED:
                    self.add_not_carried(
                        f"{sc_path}.User",
                        "privileged_scope_refused",
                        "system/privileged User refused on systemd user service",
                    )
                    continue
                if is_user_service and self.opts.scope == "user" and runs_as != self.opts.user:
                    self.add_not_carried(
                        f"{sc_path}.User",
                        "privileged_scope_refused",
                        "systemd user service User differs from target user (cross-user service refused in user scope)",
                    )
                    continue
            else:
                runs_as = self.opts.user if is_user_service else "root"

            unit_name = raw_name if raw_name.endswith(".service") else f"{raw_name}.service"
            if not _SYSTEMD_UNIT_RE.match(unit_name):
                unit_name = f"{svc_name}.service"
            if _carried_string_contains_secret(unit_name):
                self._handle_secret_hit(
                    entry_path,
                    "secret-shaped systemd unit name excluded (value omitted per L6)",
                )
                continue

            notes_parts: list[str] = [f"systemd_scope={'user' if is_user_service else 'system'}"]
            if restart is not None:
                notes_parts.append(f"restart={restart}")
            if after_units:
                notes_parts.append("after=" + ",".join(after_units))
            if wants_units:
                notes_parts.append("wants=" + ",".join(wants_units))

            assert self.opts.domain is not None
            svc_doc: dict[str, Any] = {
                "name": svc_name,
                "domain": self.opts.domain,
                "bundle": self.opts.bundle,
                "platform": "linux",
                "hosts": [self.opts.host],
                "runs_as": runs_as,
                "command": argv,
                "managed_by": "cfengine",
                "systemd": {"unit": unit_name},
                "provides": [f"service:{svc_name}"],
                "platform_notes": "; ".join(notes_parts),
            }
            if description is not None:
                svc_doc["description"] = description
            if working_dir is not None:
                svc_doc["working_dir"] = working_dir
            if env_combined:
                svc_doc["env"] = dict(sorted(env_combined.items()))

            self._register_service(svc_name, svc_doc, kind="systemd", option_path=entry_path)
            self.systemd_pending_deps[svc_name] = (after_units, wants_units)
            meta: dict[str, Any] = {
                "scope": "user" if is_user_service else "system",
                "unit": unit_name,
            }
            if restart is not None:
                meta["restart"] = restart
            if after_units:
                meta["after"] = list(after_units)
            if wants_units:
                meta["wants"] = list(wants_units)
            self.systemd_metadata[svc_name] = meta

    def _parse_unit_list(self, raw: Any, *, option_path: str) -> list[str]:
        if not isinstance(raw, list):
            raise SnapshotParseError(
                f"unit list at {_opaque_option_path(option_path)} must be a list of strings",
                code="invalid_field_type",
            )
        units: list[str] = []
        for idx, item in enumerate(raw):
            clean = _require_clean_str(item, option_path=f"{option_path}[{idx}]")
            if not clean or any(ch.isspace() for ch in clean):
                raise SnapshotParseError(
                    f"invalid systemd unit token at {_opaque_option_path(option_path)}[{idx}]",
                    code="invalid_field_type",
                )
            if _carried_string_contains_secret(clean):
                self._handle_secret_hit(
                    f"{option_path}[{idx}]",
                    "secret-shaped systemd unit token excluded (value omitted per L6)",
                )
                continue
            units.append(clean)
        return sorted(set(units))

    def _finalize_systemd_dependencies(self) -> None:
        """Map validated systemd `after`/`wants` into Site Model `depends_on` and `requires`."""
        for svc_name in sorted(self.systemd_pending_deps.keys()):
            after_units, wants_units = self.systemd_pending_deps[svc_name]
            svc = self.services_by_name[svc_name]
            depends_on: set[str] = set()
            requires: set[str] = set()
            if "env" in svc:
                for env_k in svc["env"]:
                    requires.add(f"secret:{env_k}")
            for unit in sorted(set(after_units) | set(wants_units)):
                if unit.endswith(".service"):
                    stem = unit[: -len(".service")]
                    try:
                        dep_id = _sanitize_identifier(stem, option_path=f"systemd.{svc_name}.{unit}")
                    except SnapshotParseError:
                        continue
                    if dep_id != svc_name:
                        requires.add(f"service:{dep_id}")
                        if dep_id in self.services_by_name and unit in after_units:
                            depends_on.add(dep_id)
                elif unit.endswith(".target"):
                    if "network" in unit.lower():
                        requires.add(f"network:{unit}")
                    else:
                        requires.add(f"class:{unit}")
                else:
                    requires.add(f"class:{unit}")
            if depends_on:
                svc["depends_on"] = sorted(depends_on)
            if requires:
                svc["requires"] = sorted(requires)

    def _import_systemd(self, systemd_obj: Any) -> None:
        if not isinstance(systemd_obj, dict):
            raise SnapshotParseError("systemd must be a mapping", code="invalid_field_type")
        for key in sorted(systemd_obj.keys()):
            val = systemd_obj[key]
            if key == "user":
                if not isinstance(val, dict):
                    raise SnapshotParseError("systemd.user must be a mapping", code="invalid_field_type")
                for ukey in sorted(val.keys()):
                    uval = val[ukey]
                    if ukey == "services":
                        if self.opts.platform != "linux":
                            self.record_subtree_not_carried(
                                "systemd.user.services",
                                uval,
                                reason="unsupported_family",
                                detail="systemd options are only carried for linux platform imports",
                            )
                        else:
                            self._import_systemd_map(uval, prefix="systemd.user.services", is_user_service=True)
                    elif ukey in _SYSTEMD_USER_UNSUPPORTED_FAMILIES:
                        self.record_subtree_not_carried(
                            f"systemd.user.{ukey}",
                            uval,
                            reason="unsupported_family",
                            detail="systemd user unit family is not carried in pure-data mode",
                        )
                    else:
                        self.record_subtree_not_carried(
                            f"systemd.user.{ukey}",
                            uval,
                            reason="unknown_option",
                            detail="unrecognized option under systemd.user",
                        )
            elif key == "services":
                if self.opts.scope == "user":
                    if isinstance(val, dict) and val:
                        for sname in sorted(val.keys()):
                            self.add_not_carried(
                                f"systemd.services.{sname}",
                                "privileged_scope_refused",
                                "root systemd service or unit override refused in user-scope import",
                            )
                    else:
                        self.add_not_carried(
                            "systemd.services",
                            "privileged_scope_refused",
                            "root systemd services refused in user-scope import",
                        )
                elif self.opts.platform != "linux":
                    self.record_subtree_not_carried(
                        "systemd.services",
                        val,
                        reason="unsupported_family",
                        detail="systemd options are only carried for linux platform imports",
                    )
                else:
                    self._import_systemd_map(val, prefix="systemd.services", is_user_service=False)
            elif key in _SYSTEMD_ROOT_UNIT_FAMILIES:
                reason = "privileged_scope_refused" if self.opts.scope == "user" else "unsupported_family"
                self.record_subtree_not_carried(
                    f"systemd.{key}",
                    val,
                    reason=reason,
                    detail=(
                        "root systemd unit family refused in user-scope import"
                        if self.opts.scope == "user"
                        else "systemd unit family is not carried in pure-data mode"
                    ),
                )
            else:
                self.record_subtree_not_carried(
                    f"systemd.{key}",
                    val,
                    reason="unknown_option",
                    detail="unrecognized option under systemd",
                )

    # --- Family 3: home.file.<relpath> & environment.etc.<relpath> ---

    def _parse_file_mode(self, raw_mode: Any, *, executable: bool, option_path: str) -> str:
        if raw_mode is None:
            return "0755" if executable else "0644"
        if not isinstance(raw_mode, str):
            raise SnapshotParseError(
                f"file mode at {_opaque_option_path(option_path)} must be an octal mode string",
                code="invalid_field_type",
            )
        if raw_mode.strip().lower() == "symlink":
            raise UnsafePathError(
                f"symlink file mode refused at {_opaque_option_path(option_path)}",
                code="symlink_refused",
            )
        if _FILE_MODE_4_RE.match(raw_mode):
            return raw_mode
        if _FILE_MODE_3_RE.match(raw_mode):
            return "0" + raw_mode
        raise SnapshotParseError(
            f"invalid file mode at {_opaque_option_path(option_path)} (expected 0000..0777 octal)",
            code="invalid_field_type",
        )

    def _import_file_entries(self, entries: Any, *, prefix: str, is_home_file: bool) -> None:
        if not isinstance(entries, dict):
            raise SnapshotParseError(
                f"{_opaque_option_path(prefix)} must be a mapping",
                code="invalid_field_type",
            )
        tendcf_platform = "macos" if self.opts.platform == "darwin" else "linux"
        default_group = "wheel" if self.opts.platform == "darwin" else "root"

        for raw_rel in sorted(entries.keys()):
            entry_path = f"{prefix}.{raw_rel}"
            entry = entries[raw_rel]
            validated_key_rel = _validate_rel_path(raw_rel, option_path=entry_path)

            if _is_impure_nix_value(entry):
                self.add_not_carried(
                    entry_path,
                    "impure_or_script_option",
                    "impure Nix derivation or function placeholder in file entry",
                )
                continue
            if not isinstance(entry, dict):
                raise SnapshotParseError(
                    f"file entry at {_opaque_option_path(entry_path)} must be a mapping",
                    code="invalid_field_type",
                )

            # Check symlink indicators fail-closed before anything else.
            if "symlink" in entry and entry["symlink"] is not None:
                raise UnsafePathError(
                    f"symlink entry refused at {_opaque_option_path(entry_path)}.symlink",
                    code="symlink_refused",
                )
            if entry.get("type") == "symlink":
                raise UnsafePathError(
                    f"symlink entry refused at {_opaque_option_path(entry_path)}.type",
                    code="symlink_refused",
                )

            # Resolve destination path (target overrides key relpath in Home Manager / NixOS).
            if "target" in entry and entry["target"] is not None:
                dest_rel = _validate_rel_path(entry["target"], option_path=f"{entry_path}.target")
            else:
                dest_rel = validated_key_rel

            # Enforce E9 privileged home floor / importer credential-file denylist / system validator & /etc escalation floors.
            if is_home_file:
                if is_privileged_home_relpath(dest_rel):
                    raise PrivilegedPathError(
                        f"REFUSED (privileged_home_path_refused): E9 privileged home path at {_opaque_option_path(entry_path)}",
                        code="privileged_home_path_refused",
                    )
                if is_credential_home_relpath(dest_rel):
                    self._handle_secret_hit(
                        entry_path,
                        "well-known credential file path excluded (content omitted per L6)",
                    )
                    continue
            else:
                if _is_validator_etc_relpath(dest_rel):
                    raise PrivilegedPathError(
                        f"REFUSED (validator_state_path_refused): system validator state path at {_opaque_option_path(entry_path)}",
                        code="validator_state_path_refused",
                    )
                if _is_privileged_etc_relpath(dest_rel):
                    self.add_not_carried(
                        entry_path,
                        "privileged_scope_refused",
                        "privileged /etc escalation or trust path refused by importer floor",
                    )
                    continue

            staged_rel_check = f"files/home/{dest_rel}" if is_home_file else f"files/etc/{dest_rel}"
            dest_check_values = (
                (validated_key_rel, dest_rel, staged_rel_check)
                if is_home_file
                else (validated_key_rel, dest_rel, staged_rel_check, f"/etc/{dest_rel}")
            )
            if any(_carried_string_contains_secret(val) for val in dest_check_values):
                self._handle_secret_hit(
                    entry_path,
                    "secret-shaped file destination path excluded (value omitted per L6)",
                )
                continue

            enabled = True
            if "enable" in entry:
                enabled = _require_strict_bool(entry["enable"], option_path=f"{entry_path}.enable")

            executable = False
            if "executable" in entry and entry["executable"] is not None:
                executable = _require_strict_bool(entry["executable"], option_path=f"{entry_path}.executable")

            # Walk all keys on file entry (zero silent drops).
            supported_keys = {"text", "enable", "executable", "mode", "target", "source"}
            if not is_home_file:
                supported_keys |= {"user", "group"}
            for fk in sorted(entry.keys()):
                if fk in supported_keys:
                    continue
                fk_path = f"{entry_path}.{fk}"
                if fk == "onChange":
                    self.add_not_carried(
                        fk_path,
                        "impure_or_script_option",
                        "file onChange activation script cannot be carried in pure-data mode",
                    )
                elif fk in {"recursive", "force"}:
                    self.add_not_carried(
                        fk_path,
                        "unsupported_family",
                        "file option is not modeled in tendcf pure-data import",
                    )
                else:
                    self.add_not_carried(
                        fk_path,
                        "unknown_option",
                        "unrecognized key under file entry",
                    )

            # Handle `source`: Nix store derivation -> impure_or_script_option;
            # traversal -> unsafe_path; any local path -> symlink_refused.
            if "source" in entry and entry["source"] is not None:
                src_val = entry["source"]
                if isinstance(src_val, str) and ("\x00" in src_val or ".." in src_val.split("/")):
                    raise UnsafePathError(
                        f"unsafe file source path at {_opaque_option_path(entry_path)}.source",
                        code="unsafe_path",
                    )
                if _is_impure_nix_value(src_val):
                    self.add_not_carried(
                        f"{entry_path}.source",
                        "impure_or_script_option",
                        "Nix store derivation file source cannot be carried in pure-data mode",
                    )
                    continue
                raise UnsafePathError(
                    f"external file source / symlink refused at {_opaque_option_path(entry_path)}.source",
                    code="symlink_refused",
                )

            if not enabled:
                self.add_not_carried(
                    entry_path,
                    "unsupported_family",
                    "disabled file entry (enable=false) not emitted to Site Model",
                )
                continue

            if "text" not in entry or entry["text"] is None:
                self.add_not_carried(
                    entry_path,
                    "unsupported_family",
                    "file entry without pure-data text content cannot be carried",
                )
                continue

            text_val = entry["text"]
            if _is_impure_nix_value(text_val):
                self.add_not_carried(
                    f"{entry_path}.text",
                    "impure_or_script_option",
                    "file text references an impure Nix store path or derivation",
                )
                continue
            text = _require_clean_str(text_val, option_path=f"{entry_path}.text", allow_newlines=True)

            # L6 secret scanning on file content: never copy raw secret values into public output.
            if _file_text_contains_secret(text):
                self._handle_secret_hit(
                    f"{entry_path}.text",
                    "secret-shaped file text excluded (content omitted per L6)",
                )
                continue

            mode = self._parse_file_mode(
                entry.get("mode"), executable=executable, option_path=f"{entry_path}.mode"
            )

            if is_home_file:
                target_key = ("home", _canonical_casefold(dest_rel))
                if target_key in self.user_scope_seen_targets:
                    raise SnapshotParseError(
                        f"duplicate home.file destination at {_opaque_option_path(entry_path)}",
                        code="duplicate_file_target",
                    )
                self.user_scope_seen_targets.add(target_key)
                staged_rel = f"files/home/{dest_rel}"
                self.staged_files[staged_rel] = text
                self.user_scope_files.append(
                    {
                        "state": "present",
                        "domain": self.opts.user_scope_domain,
                        "bundle": self.opts.user_scope_bundle,
                        "platforms": [tendcf_platform],
                        "hosts": [self.opts.host],
                        "home_path": dest_rel,
                        "user": self.opts.user,
                        "mode": mode,
                        "source": staged_rel,
                        "conflict_policy": "refuse",
                    }
                )
            else:
                abs_dest = f"/etc/{dest_rel}"
                target_key = ("etc", _canonical_casefold(abs_dest))
                if target_key in self.user_scope_seen_targets:
                    raise SnapshotParseError(
                        f"duplicate environment.etc destination at {_opaque_option_path(entry_path)}",
                        code="duplicate_file_target",
                    )
                self.user_scope_seen_targets.add(target_key)
                owner = "root"
                if "user" in entry and entry["user"] is not None:
                    owner = _require_clean_str(entry["user"], option_path=f"{entry_path}.user")
                    if not _UNIX_NAME_RE.match(owner):
                        raise SnapshotParseError(
                            f"invalid file owner at {_opaque_option_path(entry_path)}.user",
                            code="invalid_field_type",
                        )
                group = default_group
                if "group" in entry and entry["group"] is not None:
                    group = _require_clean_str(entry["group"], option_path=f"{entry_path}.group")
                    if not _UNIX_NAME_RE.match(group):
                        raise SnapshotParseError(
                            f"invalid file group at {_opaque_option_path(entry_path)}.group",
                            code="invalid_field_type",
                        )
                staged_rel = f"files/etc/{dest_rel}"
                self.staged_files[staged_rel] = text
                self.user_scope_files.append(
                    {
                        "state": "present",
                        "domain": self.opts.user_scope_domain,
                        "bundle": self.opts.user_scope_bundle,
                        "platforms": [tendcf_platform],
                        "hosts": [self.opts.host],
                        "path": abs_dest,
                        "owner": owner,
                        "group": group,
                        "mode": mode,
                        "source": staged_rel,
                        "conflict_policy": "refuse",
                    }
                )

    # --- Top-level option dispatchers (zero silent drops) ---

    def _import_environment(self, env_obj: Any) -> None:
        if not isinstance(env_obj, dict):
            raise SnapshotParseError("environment must be a mapping", code="invalid_field_type")
        for key in sorted(env_obj.keys()):
            val = env_obj[key]
            if key == "etc":
                if self.opts.scope == "user":
                    if isinstance(val, dict) and val:
                        for rel in sorted(val.keys()):
                            self.add_not_carried(
                                f"environment.etc.{rel}",
                                "privileged_scope_refused",
                                "system /etc file entry refused in user-scope import",
                            )
                    else:
                        self.add_not_carried(
                            "environment.etc",
                            "privileged_scope_refused",
                            "system /etc files refused in user-scope import",
                        )
                else:
                    self._import_file_entries(val, prefix="environment.etc", is_home_file=False)
            elif key in _ENVIRONMENT_IMPURE_KEYS:
                self.record_subtree_not_carried(
                    f"environment.{key}",
                    val,
                    reason="impure_or_script_option",
                    detail="shell initialization script option cannot be carried as pure data",
                )
            elif key in _ENVIRONMENT_UNSUPPORTED_KEYS:
                self.record_subtree_not_carried(
                    f"environment.{key}",
                    val,
                    reason="unsupported_family",
                    detail="environment option family is not carried in pure-data mode",
                )
            else:
                self.record_subtree_not_carried(
                    f"environment.{key}",
                    val,
                    reason="unknown_option",
                    detail="unrecognized option under environment",
                )

    def _import_home(self, home_obj: Any) -> None:
        if not isinstance(home_obj, dict):
            raise SnapshotParseError("home must be a mapping", code="invalid_field_type")
        for key in sorted(home_obj.keys()):
            val = home_obj[key]
            if key == "file":
                self._import_file_entries(val, prefix="home.file", is_home_file=True)
            elif key in _HOME_IMPURE_KEYS:
                self.record_subtree_not_carried(
                    f"home.{key}",
                    val,
                    reason="impure_or_script_option",
                    detail="Home Manager activation script cannot be carried as pure data",
                )
            elif key in _HOME_UNSUPPORTED_KEYS:
                self.record_subtree_not_carried(
                    f"home.{key}",
                    val,
                    reason="unsupported_family",
                    detail="Home Manager option family is not carried in pure-data mode",
                )
            else:
                self.record_subtree_not_carried(
                    f"home.{key}",
                    val,
                    reason="unknown_option",
                    detail="unrecognized option under home",
                )

    def _classify_users(self, users_obj: Any) -> None:
        if not isinstance(users_obj, dict):
            self.add_not_carried(
                "users",
                "privileged_scope_refused" if self.opts.scope == "user" else "unsupported_family",
                "users configuration is not carried in pure-data mode",
            )
            return
        for key in sorted(users_obj.keys()):
            val = users_obj[key]
            if key == "users" and isinstance(val, dict):
                for uname in sorted(val.keys()):
                    uval = val[uname]
                    upath = f"users.users.{uname}"
                    if isinstance(uval, dict) and uval:
                        for field_name in sorted(uval.keys()):
                            fpath = f"{upath}.{field_name}"
                            if field_name in _USER_SECRET_FIELDS or _looks_like_secret_key(field_name):
                                self.add_not_carried(
                                    fpath,
                                    "secret_field_refused",
                                    "password or credential field refused (value omitted per L6)",
                                )
                            else:
                                self.add_not_carried(
                                    fpath,
                                    "privileged_scope_refused" if self.opts.scope == "user" else "unsupported_family",
                                    "account management option is not carried in pure-data mode",
                                )
                    else:
                        self.add_not_carried(
                            upath,
                            "privileged_scope_refused" if self.opts.scope == "user" else "unsupported_family",
                            "account management option is not carried in pure-data mode",
                        )
            else:
                self.record_subtree_not_carried(
                    f"users.{key}",
                    val,
                    reason="privileged_scope_refused" if self.opts.scope == "user" else "unsupported_family",
                    detail="users option family is not carried in pure-data mode",
                )

    def _classify_networking(self, net_obj: Any) -> None:
        if not isinstance(net_obj, dict):
            self.add_not_carried(
                "networking",
                "privileged_scope_refused" if self.opts.scope == "user" else "unsupported_family",
                "networking option family is not carried in pure-data mode",
            )
            return
        for key in sorted(net_obj.keys()):
            val = net_obj[key]
            if key == "firewall" and isinstance(val, dict):
                for fkey in sorted(val.keys()):
                    fval = val[fkey]
                    fpath = f"networking.firewall.{fkey}"
                    if fkey in {"extraCommands", "extraStopCommands"}:
                        self.add_not_carried(
                            fpath,
                            "impure_or_script_option",
                            "imperative firewall shell commands cannot be carried as pure data",
                        )
                    else:
                        self.record_subtree_not_carried(
                            fpath,
                            fval,
                            reason="privileged_scope_refused" if self.opts.scope == "user" else "unsupported_family",
                            detail="networking firewall option is not carried in pure-data mode",
                        )
            else:
                self.record_subtree_not_carried(
                    f"networking.{key}",
                    val,
                    reason="privileged_scope_refused" if self.opts.scope == "user" else "unsupported_family",
                    detail="networking option family is not carried in pure-data mode",
                )

    def _classify_system(self, sys_obj: Any) -> None:
        if not isinstance(sys_obj, dict):
            self.add_not_carried("system", "unsupported_family", "system option family is not carried")
            return
        for key in sorted(sys_obj.keys()):
            val = sys_obj[key]
            if key == "activationScripts":
                self.record_subtree_not_carried(
                    "system.activationScripts",
                    val,
                    reason="impure_or_script_option",
                    detail="activation shell script cannot be carried as pure data",
                )
            else:
                self.record_subtree_not_carried(
                    f"system.{key}",
                    val,
                    reason="unsupported_family",
                    detail="system option family is not carried in pure-data mode",
                )

    def _classify_boot(self, boot_obj: Any) -> None:
        if not isinstance(boot_obj, dict):
            self.add_not_carried("boot", "unsupported_family", "boot option family is not carried")
            return
        for key in sorted(boot_obj.keys()):
            val = boot_obj[key]
            if key == "postBootCommands":
                self.add_not_carried(
                    "boot.postBootCommands",
                    "impure_or_script_option",
                    "boot shell command script cannot be carried as pure data",
                )
            elif key == "initrd" and isinstance(val, dict):
                for ikey in sorted(val.keys()):
                    ival = val[ikey]
                    if ikey in {"postDeviceCommands", "preLVMCommands", "postMountCommands", "preDeviceCommands"}:
                        self.add_not_carried(
                            f"boot.initrd.{ikey}",
                            "impure_or_script_option",
                            "initrd shell script cannot be carried as pure data",
                        )
                    else:
                        self.record_subtree_not_carried(
                            f"boot.initrd.{ikey}",
                            ival,
                            reason="unsupported_family",
                            detail="boot option family is not carried in pure-data mode",
                        )
            else:
                self.record_subtree_not_carried(
                    f"boot.{key}",
                    val,
                    reason="unsupported_family",
                    detail="boot option family is not carried in pure-data mode",
                )

    def _classify_homebrew(self, brew_obj: Any) -> None:
        detail = (
            "homebrew package manager family is not carried in pure-data mode "
            "(deferred to Stage 10 per 2026-12-19 #262 rulings: explicit pinned/floating "
            "cask design with 'Unattested external installs' disclosure)"
        )
        if not isinstance(brew_obj, dict):
            self.add_not_carried("homebrew", "unsupported_family", detail)
            return
        for key in sorted(brew_obj.keys()):
            val = brew_obj[key]
            if key in _HOMEBREW_KNOWN_KEYS:
                self.record_subtree_not_carried(
                    f"homebrew.{key}",
                    val,
                    reason="unsupported_family",
                    detail=detail,
                )
            else:
                self.record_subtree_not_carried(
                    f"homebrew.{key}",
                    val,
                    reason="unknown_option",
                    detail="unrecognized option under homebrew",
                )

    def _classify_nixpkgs(self, np_obj: Any) -> None:
        if not isinstance(np_obj, dict):
            self.add_not_carried("nixpkgs", "unsupported_family", "nixpkgs option family is not carried")
            return
        for key in sorted(np_obj.keys()):
            val = np_obj[key]
            if key == "overlays":
                self.add_not_carried(
                    "nixpkgs.overlays",
                    "impure_or_script_option",
                    "Nix overlays contain functions/derivations and cannot be carried as pure data",
                )
            else:
                self.record_subtree_not_carried(
                    f"nixpkgs.{key}",
                    val,
                    reason="unsupported_family",
                    detail="nixpkgs option family is not carried in pure-data mode",
                )

    def _classify_programs(self, prog_obj: Any) -> None:
        if not isinstance(prog_obj, dict):
            self.add_not_carried("programs", "unsupported_family", "programs option family is not carried")
            return
        for prog_name in sorted(prog_obj.keys()):
            pval = prog_obj[prog_name]
            ppath = f"programs.{prog_name}"
            if isinstance(pval, dict) and pval:
                for pkey in sorted(pval.keys()):
                    cval = pval[pkey]
                    cpath = f"{ppath}.{pkey}"
                    if pkey in {"initExtra", "bashrcExtra", "profileExtra", "initContent", "shellInit", "loginExtra"}:
                        self.add_not_carried(
                            cpath,
                            "impure_or_script_option",
                            "shell init script option cannot be carried as pure data",
                        )
                    else:
                        self.record_subtree_not_carried(
                            cpath,
                            cval,
                            reason="unsupported_family",
                            detail="programs option family is not carried in pure-data mode",
                        )
            else:
                self.add_not_carried(
                    ppath,
                    "unsupported_family",
                    "programs option family is not carried in pure-data mode",
                )

    def ingest_root(self, snapshot: Mapping[str, Any]) -> None:
        for key in sorted(snapshot.keys()):
            val = snapshot[key]
            if key == "launchd":
                self._import_launchd(val)
            elif key == "systemd":
                self._import_systemd(val)
            elif key == "environment":
                self._import_environment(val)
            elif key == "home":
                self._import_home(val)
            elif key == "users":
                self._classify_users(val)
            elif key == "networking":
                self._classify_networking(val)
            elif key == "system":
                self._classify_system(val)
            elif key == "boot":
                self._classify_boot(val)
            elif key == "homebrew":
                self._classify_homebrew(val)
            elif key == "nixpkgs":
                self._classify_nixpkgs(val)
            elif key == "programs":
                self._classify_programs(val)
            elif key in _TOP_LEVEL_SECRET_FAMILIES:
                self.record_subtree_not_carried(
                    key,
                    val,
                    reason="secret_field_refused",
                    detail="secret management option family refused (values omitted per L6)",
                    descend=False,
                )
            elif key in _TOP_LEVEL_PRIVILEGED_FAMILIES:
                self.record_subtree_not_carried(
                    key,
                    val,
                    reason="privileged_scope_refused" if self.opts.scope == "user" else "unsupported_family",
                    detail="privileged host option family is not carried",
                )
            elif key in _TOP_LEVEL_UNSUPPORTED_FAMILIES:
                self.record_subtree_not_carried(
                    key,
                    val,
                    reason="unsupported_family",
                    detail="NixOS/nix-darwin option family is not carried in pure-data mode",
                )
            else:
                self.record_subtree_not_carried(
                    key,
                    val,
                    reason="unknown_option",
                    detail="unrecognized top-level option",
                )

        self._finalize_systemd_dependencies()

    def build_result(self) -> NixImportResult:
        assert self.opts.domain is not None
        assert self.opts.role is not None

        sorted_services = [self.services_by_name[k] for k in sorted(self.services_by_name.keys())]

        services_doc: dict[str, Any] = {
            "contract_version": 4,
            "domains": {
                self.opts.domain: {
                    "description": f"Imported {self.opts.platform} {self.opts.scope}-scope services (one-shot B7 import)",
                    "comprehensive": False,
                    "opt_out_reason": "not-yet-migrated",
                }
            },
            "bundles": {
                self.opts.bundle: {
                    "description": f"Imported {self.opts.platform} services bundle",
                    "domain": self.opts.domain,
                }
            },
            "services": sorted_services,
        }

        role_entry: dict[str, Any] = {
            "description": f"Imported {self.opts.platform} {self.opts.scope}-scope host role",
            "main": self.opts.host,
        }
        if sorted_services:
            role_entry["provides"] = [f"service:{s['name']}" for s in sorted_services]
        roles_doc: dict[str, Any] = {
            "contract_version": 1,
            "roles": {
                self.opts.role: role_entry,
            },
        }

        if self.launchd_labels:
            writers: list[dict[str, Any]] = [
                {
                    "label": lbl,
                    "writer": "cfengine",
                    "note": "Imported from nix-darwin pure-data snapshot (B7).",
                }
                for lbl in sorted(self.launchd_labels)
            ]
        else:
            writers = [
                {
                    "label": "org.tendcf.execd",
                    "writer": "tendcf-install",
                    "note": "Placeholder launchd writer entry for non-launchd import.",
                }
            ]
        launchd_writers_doc: dict[str, Any] = {
            "contract_version": 2,
            "domain": {
                "description": "Launchd label namespace (one-shot B7 import)",
                "comprehensive": False,
                "opt_out_reason": "not-yet-migrated",
            },
            "writers": writers,
        }

        user_scope_doc: dict[str, Any] | None = None
        if self.user_scope_files:
            sorted_files = sorted(
                self.user_scope_files,
                key=lambda item: (
                    str(item.get("home_path", "")),
                    str(item.get("path", "")),
                    str(item.get("user", "")),
                ),
            )
            user_scope_doc = {
                "contract_version": 1,
                "domains": {
                    self.opts.user_scope_domain: {
                        "description": f"Imported {self.opts.platform} pure-data managed files (one-shot B7 import)",
                        "comprehensive": False,
                        "opt_out_reason": "not-yet-migrated",
                    }
                },
                "bundles": {
                    self.opts.user_scope_bundle: {
                        "description": "Imported pure-data managed files bundle",
                        "domain": self.opts.user_scope_domain,
                    }
                },
                "files": sorted_files,
            }

        sorted_not_carried = tuple(
            sorted(self._not_carried, key=lambda e: (e.option_path, e.reason, e.detail))
        )

        has_launchd_agents = any(kind == "launchd_agent" for kind in self.service_kind.values())
        has_home_files = any(k.startswith("files/home/") for k in self.staged_files)
        has_darwin_host_etc_files = (
            self.opts.platform == "darwin"
            and self.opts.scope == "host"
            and any(k.startswith("files/etc/") for k in self.staged_files)
        )
        has_linux_systemd_user_services = (
            self.opts.platform == "linux"
            and any(meta.get("scope") == "user" for meta in self.systemd_metadata.values())
        )
        disclosure = (
            SINGLE_WRITER_DISCLOSURE_TEXT
            if (
                has_launchd_agents
                or has_home_files
                or has_darwin_host_etc_files
                or has_linux_systemd_user_services
            )
            else None
        )

        partial = NixImportResult(
            platform=self.opts.platform,
            scope=self.opts.scope,
            services_doc=services_doc,
            roles_doc=roles_doc,
            launchd_writers_doc=launchd_writers_doc,
            user_scope_doc=user_scope_doc,
            staged_files=dict(sorted(self.staged_files.items())),
            schedules=dict(sorted(self.schedules.items())),
            systemd_metadata=dict(sorted(self.systemd_metadata.items())),
            not_carried=sorted_not_carried,
            nix_module=None,
            single_writer_disclosure=disclosure,
        )
        if not self.opts.emit_nix:
            return partial
        nix_text = render_nix_module(partial, service_kinds=self.service_kind)
        return NixImportResult(
            platform=partial.platform,
            scope=partial.scope,
            services_doc=partial.services_doc,
            roles_doc=partial.roles_doc,
            launchd_writers_doc=partial.launchd_writers_doc,
            user_scope_doc=partial.user_scope_doc,
            staged_files=partial.staged_files,
            schedules=partial.schedules,
            systemd_metadata=partial.systemd_metadata,
            not_carried=partial.not_carried,
            nix_module=nix_text,
            single_writer_disclosure=partial.single_writer_disclosure,
        )


# ---------------------------------------------------------------------------
# Pure-Nix module emitter aligned with `plugins/frontends/nix/modules/`
# ---------------------------------------------------------------------------


def _nix_escape_str(value: str) -> str:
    escaped = (
        value.replace("\\", "\\\\")
        .replace('"', '\\"')
        .replace("${", "\\${")
        .replace("\n", "\\n")
        .replace("\r", "\\r")
        .replace("\t", "\\t")
    )
    return f'"{escaped}"'


def _nix_attr_key(key: str) -> str:
    if _NIX_IDENT_RE.match(key) and key not in _NIX_KEYWORDS:
        return key
    return _nix_escape_str(key)


def _nix_str_list(items: list[str]) -> str:
    if not items:
        return "[ ]"
    return "[ " + " ".join(_nix_escape_str(item) for item in items) + " ]"


def _nix_bool(val: bool) -> str:
    return "true" if val else "false"


def _render_nix_domain_coverage(dom: dict[str, Any], indent: str) -> list[str]:
    lines = [f"{indent}description = {_nix_escape_str(dom['description'])};"]
    if "comprehensive" in dom:
        lines.append(f"{indent}comprehensive = {_nix_bool(dom['comprehensive'])};")
    if "opt_out_reason" in dom:
        lines.append(f"{indent}optOutReason = {_nix_escape_str(dom['opt_out_reason'])};")
    if "note" in dom:
        lines.append(f"{indent}note = {_nix_escape_str(dom['note'])};")
    return lines


def render_nix_module(
    result: NixImportResult,
    *,
    service_kinds: Mapping[str, str] | None = None,
) -> str:
    """Render a deterministic pure-Nix module aligned with `plugins/frontends/nix/modules/`."""
    # REUSE-IgnoreStart
    lines: list[str] = [
        "# SPDX-" + "FileCopyrightText: 2026 Freedom Included / Daniel Joseph Barnhart Clark",
        "# SPDX-" + "License-Identifier: GPL-3.0-or-later",
        "#",
        f"# Generated by tendcf.nix_importer (B7, platform={result.platform}, scope={result.scope}).",
        "{",
    ]
    # REUSE-IgnoreEnd

    # domains
    lines.append("  domains = {")
    for dname in sorted(result.services_doc["domains"].keys()):
        dom = result.services_doc["domains"][dname]
        lines.append(f"    {_nix_attr_key(dname)} = {{")
        lines.extend(_render_nix_domain_coverage(dom, "      "))
        lines.append("    };")
    lines.append("  };")
    lines.append("")

    # bundles
    lines.append("  bundles = {")
    for bname in sorted(result.services_doc["bundles"].keys()):
        b = result.services_doc["bundles"][bname]
        lines.append(f"    {_nix_attr_key(bname)} = {{")
        lines.append(f"      description = {_nix_escape_str(b['description'])};")
        lines.append(f"      domain = {_nix_escape_str(b['domain'])};")
        lines.append("    };")
    lines.append("  };")
    lines.append("")

    # roles
    lines.append("  roles = {")
    for rname in sorted(result.roles_doc["roles"].keys()):
        role = result.roles_doc["roles"][rname]
        lines.append(f"    {_nix_attr_key(rname)} = {{")
        lines.append(f"      description = {_nix_escape_str(role['description'])};")
        lines.append(f"      main = {_nix_escape_str(role['main'])};")
        if "provides" in role:
            lines.append(f"      provides = {_nix_str_list(role['provides'])};")
        lines.append("    };")
    lines.append("  };")
    lines.append("")

    # Partition services into nix-darwin `launchd.user.agents`, `launchd.daemons`,
    # and NixOS-aligned generic `services`.
    agents: list[dict[str, Any]] = []
    daemons: list[dict[str, Any]] = []
    generic: list[dict[str, Any]] = []
    for svc in result.services_doc["services"]:
        kind = (service_kinds or {}).get(svc["name"])
        if kind == "launchd_agent" or (
            kind is None and svc["platform"] == "macos" and svc.get("launchd", {}).get("domain") != "system"
        ):
            agents.append(svc)
        elif kind == "launchd_daemon" or (
            kind is None and svc["platform"] == "macos" and svc.get("launchd", {}).get("domain") == "system"
        ):
            daemons.append(svc)
        else:
            generic.append(svc)

    if generic:
        lines.append("  services = {")
        for svc in generic:
            lines.append(f"    {_nix_attr_key(svc['name'])} = {{")
            if "description" in svc:
                lines.append(f"      description = {_nix_escape_str(svc['description'])};")
            lines.append(f"      domain = {_nix_escape_str(svc['domain'])};")
            lines.append(f"      bundle = {_nix_escape_str(svc['bundle'])};")
            lines.append(f"      platform = {_nix_escape_str(svc['platform'])};")
            if "hosts" in svc:
                lines.append(f"      hosts = {_nix_str_list(svc['hosts'])};")
            if "role" in svc:
                lines.append(f"      role = {_nix_escape_str(svc['role'])};")
            lines.append(f"      user = {_nix_escape_str(svc['runs_as'])};")
            lines.append(f"      command = {_nix_str_list(svc['command'])};")
            if "working_dir" in svc:
                lines.append(f"      workingDirectory = {_nix_escape_str(svc['working_dir'])};")
            if "env" in svc:
                lines.append("      environment = {")
                for ek in sorted(svc["env"].keys()):
                    lines.append(f"        {_nix_attr_key(ek)} = {_nix_escape_str(svc['env'][ek])};")
                lines.append("      };")
            lines.append(f"      managedBy = {_nix_escape_str(svc['managed_by'])};")
            if "systemd" in svc:
                lines.append("      systemd = {")
                lines.append(f"        unit = {_nix_escape_str(svc['systemd']['unit'])};")
                lines.append("      };")
            if "provides" in svc:
                lines.append(f"      provides = {_nix_str_list(svc['provides'])};")
            if "requires" in svc:
                lines.append(f"      requires = {_nix_str_list(svc['requires'])};")
            if "depends_on" in svc:
                lines.append(f"      dependsOn = {_nix_str_list(svc['depends_on'])};")
            if "platform_notes" in svc:
                lines.append(f"      platformNotes = {_nix_escape_str(svc['platform_notes'])};")
            lines.append("    };")
        lines.append("  };")
        lines.append("")

    if daemons:
        lines.append("  launchd.daemons = {")
        for svc in daemons:
            lines.extend(_render_nix_launchd_service(svc, is_user_agent=False))
        lines.append("  };")
        lines.append("")

    if agents:
        lines.append("  launchd.user.agents = {")
        for svc in agents:
            lines.extend(_render_nix_launchd_service(svc, is_user_agent=True))
        lines.append("  };")
        lines.append("")

    # launchd.writers
    lines.append("  launchd.writers = {")
    lines.append("    domain = {")
    lines.extend(_render_nix_domain_coverage(result.launchd_writers_doc["domain"], "      "))
    lines.append("    };")
    lines.append("    entries = [")
    for w in result.launchd_writers_doc["writers"]:
        lines.append("      {")
        if "prefix" in w:
            lines.append(f"        prefix = {_nix_escape_str(w['prefix'])};")
        if "label" in w:
            lines.append(f"        label = {_nix_escape_str(w['label'])};")
        lines.append(f"        writer = {_nix_escape_str(w['writer'])};")
        if "note" in w:
            lines.append(f"        note = {_nix_escape_str(w['note'])};")
        lines.append("      }")
    lines.append("    ];")
    lines.append("  };")
    lines.append("}")
    return "\n".join(lines) + "\n"


def _render_nix_launchd_service(svc: dict[str, Any], *, is_user_agent: bool) -> list[str]:
    ld = svc["launchd"]
    lines = [f"    {_nix_attr_key(svc['name'])} = {{"]
    if "description" in svc:
        lines.append(f"      description = {_nix_escape_str(svc['description'])};")
    lines.append(f"      domain = {_nix_escape_str(svc['domain'])};")
    lines.append(f"      bundle = {_nix_escape_str(svc['bundle'])};")
    if "hosts" in svc:
        lines.append(f"      hosts = {_nix_str_list(svc['hosts'])};")
    if is_user_agent and "domain" in ld:
        lines.append(f"      launchdDomain = {_nix_escape_str(ld['domain'])};")
    lines.append(f"      managedBy = {_nix_escape_str(svc['managed_by'])};")
    lines.append("      serviceConfig = {")
    lines.append(f"        Label = {_nix_escape_str(ld['label'])};")
    lines.append(f"        ProgramArguments = {_nix_str_list(svc['command'])};")
    lines.append(f"        UserName = {_nix_escape_str(svc['runs_as'])};")
    if "working_dir" in svc:
        lines.append(f"        WorkingDirectory = {_nix_escape_str(svc['working_dir'])};")
    if "env" in svc:
        lines.append("        EnvironmentVariables = {")
        for ek in sorted(svc["env"].keys()):
            lines.append(f"          {_nix_attr_key(ek)} = {_nix_escape_str(svc['env'][ek])};")
        lines.append("        };")
    if "run_at_load" in ld:
        lines.append(f"        RunAtLoad = {_nix_bool(ld['run_at_load'])};")
    if "keep_alive" in ld:
        lines.append(f"        KeepAlive = {_nix_bool(ld['keep_alive'])};")
    lines.append("      };")
    if "provides" in svc:
        lines.append(f"      provides = {_nix_str_list(svc['provides'])};")
    if "requires" in svc:
        lines.append(f"      requires = {_nix_str_list(svc['requires'])};")
    if "platform_notes" in svc:
        lines.append(f"      platformNotes = {_nix_escape_str(svc['platform_notes'])};")
    lines.append("    };")
    return lines


# ---------------------------------------------------------------------------
# Public entry points & file writer
# ---------------------------------------------------------------------------


def import_nix_snapshot(
    snapshot: Mapping[str, Any],
    *,
    options: ImportOptions | None = None,
    platform: str | None = None,
    scope: str = "user",
    host: str = "imported-host",
    user: str = "alice",
    domain: str | None = None,
    bundle: str = "imported-services",
    role: str | None = None,
    launchd_domain: str = "user-gui",
    user_scope_domain: str = "imported-files",
    user_scope_bundle: str = "imported-files",
    secret_policy: str = "refuse",
    emit_nix: bool = True,
) -> NixImportResult:
    """Import a pre-evaluated NixOS / nix-darwin pure-data snapshot mapping."""
    if not isinstance(snapshot, Mapping):
        raise SnapshotParseError("snapshot must be a mapping", code="invalid_root_type")
    _check_max_depth(snapshot, max_depth=MAX_JSON_DEPTH)

    if options is None:
        if platform is None:
            raise NixImportError("platform ('darwin' or 'linux') is required", code="invalid_option")
        options = ImportOptions(
            platform=platform,
            scope=scope,
            host=host,
            user=user,
            domain=domain,
            bundle=bundle,
            role=role,
            launchd_domain=launchd_domain,
            user_scope_domain=user_scope_domain,
            user_scope_bundle=user_scope_bundle,
            secret_policy=secret_policy,
            emit_nix=emit_nix,
        )
    validated_opts = options.validated()
    state = _ImporterState(validated_opts)
    state.ingest_root(snapshot)
    return state.build_result()


def import_nix_json(
    raw_json: str | bytes,
    *,
    options: ImportOptions | None = None,
    platform: str | None = None,
    scope: str = "user",
    host: str = "imported-host",
    user: str = "alice",
    domain: str | None = None,
    bundle: str = "imported-services",
    role: str | None = None,
    launchd_domain: str = "user-gui",
    user_scope_domain: str = "imported-files",
    user_scope_bundle: str = "imported-files",
    secret_policy: str = "refuse",
    emit_nix: bool = True,
) -> NixImportResult:
    """Parse strict JSON snapshot string/bytes and run one-shot import."""
    snapshot = parse_snapshot_bytes(raw_json) if isinstance(raw_json, (bytes, bytearray)) else parse_snapshot_json(raw_json)
    return import_nix_snapshot(
        snapshot,
        options=options,
        platform=platform,
        scope=scope,
        host=host,
        user=user,
        domain=domain,
        bundle=bundle,
        role=role,
        launchd_domain=launchd_domain,
        user_scope_domain=user_scope_domain,
        user_scope_bundle=user_scope_bundle,
        secret_policy=secret_policy,
        emit_nix=emit_nix,
    )


def import_nix_file(
    path: Path | str,
    *,
    options: ImportOptions | None = None,
    platform: str | None = None,
    scope: str = "user",
    host: str = "imported-host",
    user: str = "alice",
    domain: str | None = None,
    bundle: str = "imported-services",
    role: str | None = None,
    launchd_domain: str = "user-gui",
    user_scope_domain: str = "imported-files",
    user_scope_bundle: str = "imported-files",
    secret_policy: str = "refuse",
    emit_nix: bool = True,
) -> NixImportResult:
    """Safely load a pre-evaluated JSON snapshot file and run one-shot import."""
    snapshot = load_snapshot_file(path)
    return import_nix_snapshot(
        snapshot,
        options=options,
        platform=platform,
        scope=scope,
        host=host,
        user=user,
        domain=domain,
        bundle=bundle,
        role=role,
        launchd_domain=launchd_domain,
        user_scope_domain=user_scope_domain,
        user_scope_bundle=user_scope_bundle,
        secret_policy=secret_policy,
        emit_nix=emit_nix,
    )


def _assert_no_symlink_components(root: Path, rel_path: str) -> None:
    """Refuse any existing symlink component along `root / rel_path`."""
    current = root
    for part in Path(rel_path).parts:
        current = current / part
        if current.is_symlink():
            raise UnsafePathError(
                f"refusing to traverse or write through symlink: {rel_path}",
                code="symlink_refused",
            )


def _verify_regular_output_path(path: Path) -> None:
    """Fail closed if an importer output file path is a symlink or directory."""
    if path.is_symlink():
        raise UnsafePathError(
            f"refusing to touch symlinked output path: {path.name}",
            code="symlink_refused",
        )
    if path.exists() and path.is_dir():
        raise UnsafePathError(
            f"refusing to overwrite directory at output file path: {path.name}",
            code="unsafe_path",
        )


def _remove_verified_file(path: Path) -> None:
    _verify_regular_output_path(path)
    if path.exists():
        path.unlink()


def _sha256_regular_file(path: Path) -> str:
    """Compute SHA-256 hex digest of a regular non-symlink file via O_NOFOLLOW."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(str(path), flags)
    except OSError as exc:
        try:
            if stat.S_ISLNK(os.lstat(str(path)).st_mode):
                raise UnsafePathError(
                    f"refusing to hash symlinked output path: {path.name}",
                    code="symlink_refused",
                ) from exc
        except OSError:
            pass
        raise UnsafePathError(
            f"cannot open managed output file for integrity check: {path.name}",
            code="unsafe_path",
        ) from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise UnsafePathError(
                f"managed output path is not a regular file: {path.name}",
                code="unsafe_path",
            )
        digest = hashlib.sha256()
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            digest.update(chunk)
    finally:
        os.close(fd)
    return digest.hexdigest()


def _write_regular_file(path: Path, content: str) -> str:
    path.parent.mkdir(parents=True, exist_ok=True)
    _verify_regular_output_path(path)
    raw = content.encode("utf-8")
    path.write_bytes(raw)
    return hashlib.sha256(raw).hexdigest()


def _read_ownership_marker(marker_path: Path, resolved_root: Path) -> tuple[set[str], dict[str, str]]:
    """Read and strictly validate `.tendcf-nix-import.json` ownership marker (O_NOFOLLOW)."""
    if marker_path.is_symlink():
        raise UnsafePathError(
            f"refusing to read symlinked ownership marker: {OUTPUT_OWNERSHIP_MARKER}",
            code="symlink_refused",
        )
    data = load_snapshot_file(marker_path)
    if data.get("importer_version") != IMPORTER_VERSION:
        raise NixImportError(
            f"unsupported or invalid importer_version in {OUTPUT_OWNERSHIP_MARKER}",
            code="invalid_ownership_marker",
        )
    raw_files = data.get("managed_files")
    if not isinstance(raw_files, list) or not all(isinstance(x, str) for x in raw_files):
        raise NixImportError(
            f"{OUTPUT_OWNERSHIP_MARKER} managed_files must be a list of relative file paths",
            code="invalid_ownership_marker",
        )
    managed: set[str] = set()
    for rel in raw_files:
        validated = _validate_rel_path(rel, option_path=f"{OUTPUT_OWNERSHIP_MARKER}.managed_files")
        if validated == OUTPUT_OWNERSHIP_MARKER:
            raise NixImportError(
                f"{OUTPUT_OWNERSHIP_MARKER} may not list itself in managed_files",
                code="invalid_ownership_marker",
            )
        _assert_no_symlink_components(resolved_root, validated)
        dest = (resolved_root / validated).resolve(strict=False)
        try:
            dest.relative_to(resolved_root)
        except ValueError as exc:
            raise UnsafePathError(
                f"managed path in {OUTPUT_OWNERSHIP_MARKER} escapes output directory: {validated}",
                code="unsafe_path",
            ) from exc
        _verify_regular_output_path(dest)
        managed.add(validated)

    managed_hashes: dict[str, str] = {}
    if "managed_file_hashes" in data:
        raw_hashes = data["managed_file_hashes"]
        if not isinstance(raw_hashes, dict):
            raise NixImportError(
                f"{OUTPUT_OWNERSHIP_MARKER} managed_file_hashes must be a mapping of path to SHA-256 hex digest",
                code="invalid_ownership_marker",
            )
        for rel, digest in raw_hashes.items():
            if not isinstance(rel, str) or not isinstance(digest, str) or not _SHA256_HEX_RE.match(digest):
                raise NixImportError(
                    f"invalid entry in {OUTPUT_OWNERSHIP_MARKER} managed_file_hashes",
                    code="invalid_ownership_marker",
                )
            validated = _validate_rel_path(rel, option_path=f"{OUTPUT_OWNERSHIP_MARKER}.managed_file_hashes")
            if validated == OUTPUT_OWNERSHIP_MARKER:
                raise NixImportError(
                    f"{OUTPUT_OWNERSHIP_MARKER} may not list itself in managed_file_hashes",
                    code="invalid_ownership_marker",
                )
            managed_hashes[validated] = digest
        if set(managed_hashes.keys()) != managed:
            raise NixImportError(
                f"{OUTPUT_OWNERSHIP_MARKER} managed_file_hashes keys must match managed_files exactly",
                code="invalid_ownership_marker",
            )

    return managed, managed_hashes


def _prune_empty_staged_parents(removed_file: Path, resolved_root: Path) -> None:
    """Remove empty parent directories strictly under `resolved_root / 'files'`."""
    files_root = resolved_root / "files"
    current = removed_file.parent
    while current != resolved_root:
        if current.is_symlink():
            raise UnsafePathError(
                f"refusing to prune symlinked directory: {current.name}",
                code="symlink_refused",
            )
        try:
            current.relative_to(files_root)
        except ValueError:
            break
        if not current.exists() or not current.is_dir():
            break
        if any(current.iterdir()):
            break
        current.rmdir()
        current = current.parent


def write_import_output(
    result: NixImportResult,
    output_dir: Path | str,
    *,
    output_format: str = "yaml",
    write_nix: bool = True,
) -> dict[str, Path]:
    """Write Site Model documents, `not-carried.json`, staged files, and optional `site.nix`.

    Requires `output_dir` to be nonexistent, empty, containing only a lone
    regular `.DS_Store`, or already owned by this importer via
    `.tendcf-nix-import.json`. Only reconciles unmodified paths recorded in that
    ownership marker (verified by SHA-256) so hand-authored or hand-edited files
    are never overwritten or deleted.
    """
    if output_format not in {"yaml", "json"}:
        raise NixImportError(f"unsupported output format {output_format!r}", code="invalid_option")
    out_root = Path(output_dir)
    if out_root.is_symlink():
        raise UnsafePathError("output directory must not be a symlink", code="symlink_refused")
    if out_root.exists() and not out_root.is_dir():
        raise UnsafePathError("output directory path is not a directory", code="unsafe_path")

    existed_before = out_root.exists()
    existing_entries = list(out_root.iterdir()) if existed_before else []
    marker_path = out_root / OUTPUT_OWNERSHIP_MARKER
    only_regular_ds_store = (
        len(existing_entries) == 1
        and existing_entries[0].name == ".DS_Store"
        and not existing_entries[0].is_symlink()
        and existing_entries[0].is_file()
    )

    if existing_entries and not only_regular_ds_store:
        if marker_path.is_symlink():
            raise UnsafePathError(
                f"refusing to touch symlinked ownership marker: {OUTPUT_OWNERSHIP_MARKER}",
                code="symlink_refused",
            )
        if not marker_path.exists():
            raise NixImportError(
                f"refusing to write into non-empty directory without {OUTPUT_OWNERSHIP_MARKER}; "
                "choose an empty directory or an importer-managed output directory",
                code="unmanaged_output_dir",
            )

    out_root.mkdir(parents=True, exist_ok=True)
    resolved_root = out_root.resolve(strict=True)
    resolved_marker = resolved_root / OUTPUT_OWNERSHIP_MARKER

    if existing_entries and not only_regular_ds_store:
        previous_managed, previous_hashes = _read_ownership_marker(resolved_marker, resolved_root)
    else:
        previous_managed, previous_hashes = set(), {}

    ext = "yml" if output_format == "yaml" else "json"

    def _serialize(doc: dict[str, Any]) -> str:
        if output_format == "yaml":
            return yaml.safe_dump(doc, sort_keys=True, allow_unicode=True)
        return json.dumps(doc, sort_keys=True, indent=2, ensure_ascii=False) + "\n"

    not_carried_payload: dict[str, Any] = {
        "importer_version": IMPORTER_VERSION,
        "platform": result.platform,
        "scope": result.scope,
        "not_carried": [e.to_dict() for e in result.not_carried],
    }
    if result.single_writer_disclosure is not None:
        not_carried_payload["single_writer_disclosure"] = result.single_writer_disclosure

    # Build the complete planned output map before mutating disk state.
    planned_writes: list[tuple[str, str, str]] = [
        ("services", f"services.{ext}", _serialize(result.services_doc)),
        ("roles", f"roles.{ext}", _serialize(result.roles_doc)),
        ("launchd_writers", f"launchd-writers.{ext}", _serialize(result.launchd_writers_doc)),
    ]
    if result.user_scope_doc is not None:
        planned_writes.append(("user_scope", f"user-scope.{ext}", _serialize(result.user_scope_doc)))
    planned_writes.append(
        (
            "not_carried",
            "not-carried.json",
            json.dumps(not_carried_payload, sort_keys=True, indent=2, ensure_ascii=False) + "\n",
        )
    )
    if write_nix and result.nix_module is not None:
        planned_writes.append(("site_nix", "site.nix", result.nix_module))
    for rel_path, content in sorted(result.staged_files.items()):
        _validate_rel_path(rel_path, option_path=f"staged_files.{rel_path}")
        planned_writes.append((f"staged:{rel_path}", rel_path, content))

    new_managed: set[str] = {rel for _, rel, _ in planned_writes}

    # Fail-closed preflight before any write or removal:
    # 1. Verify every planned write target is symlink-free, stays inside resolved_root,
    #    does not clobber a pre-existing unmanaged file, and (when previously managed with
    #    a recorded SHA-256) has not been hand-edited.
    resolved_targets: list[tuple[str, str, Path, str]] = []
    for key, rel_path, content in planned_writes:
        _assert_no_symlink_components(resolved_root, rel_path)
        dest = (resolved_root / rel_path).resolve(strict=False)
        try:
            dest.relative_to(resolved_root)
        except ValueError as exc:
            raise UnsafePathError(
                f"output file escapes output directory: {rel_path}",
                code="unsafe_path",
            ) from exc
        _verify_regular_output_path(dest)
        if dest.exists():
            if rel_path not in previous_managed:
                raise NixImportError(
                    f"refusing to overwrite unmanaged existing file in output directory: {rel_path}",
                    code="unmanaged_output_dir",
                )
            expected_hash = previous_hashes.get(rel_path)
            if expected_hash is not None and _sha256_regular_file(dest) != expected_hash:
                raise NixImportError(
                    f"refusing to overwrite hand-edited managed file: {rel_path}",
                    code="managed_file_modified",
                )
        resolved_targets.append((key, rel_path, dest, content))

    # 2. Verify every stale marker-listed file scheduled for removal is symlink-free
    #    and (when a SHA-256 was recorded) has not been hand-edited.
    stale_relpaths = sorted(previous_managed - new_managed)
    stale_paths: list[Path] = []
    for rel_path in stale_relpaths:
        _assert_no_symlink_components(resolved_root, rel_path)
        dest = (resolved_root / rel_path).resolve(strict=False)
        _verify_regular_output_path(dest)
        if dest.exists():
            expected_hash = previous_hashes.get(rel_path)
            if expected_hash is not None and _sha256_regular_file(dest) != expected_hash:
                raise NixImportError(
                    f"refusing to remove hand-edited managed file: {rel_path}",
                    code="managed_file_modified",
                )
        stale_paths.append(dest)

    # Reconcile strictly the stale paths previously owned by this importer.
    for stale_path in stale_paths:
        _remove_verified_file(stale_path)
        _prune_empty_staged_parents(stale_path, resolved_root)

    written: dict[str, Path] = {}
    new_hashes: dict[str, str] = {}
    for key, rel_path, dest, content in resolved_targets:
        _assert_no_symlink_components(resolved_root, rel_path)
        new_hashes[rel_path] = _write_regular_file(dest, content)
        written[key] = dest

    marker_doc = {
        "importer_version": IMPORTER_VERSION,
        "managed_files": sorted(new_managed),
        "managed_file_hashes": dict(sorted(new_hashes.items())),
    }
    _write_regular_file(
        resolved_marker,
        json.dumps(marker_doc, sort_keys=True, indent=2, ensure_ascii=False) + "\n",
    )
    written["ownership_marker"] = resolved_marker

    return written


# ---------------------------------------------------------------------------
# CLI (`python -m tendcf.nix_importer import ...`)
# ---------------------------------------------------------------------------


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m tendcf.nix_importer",
        description="One-shot pure-data NixOS / nix-darwin option importer (D49, B7).",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    imp = sub.add_parser(
        "import",
        help="Import a pre-evaluated pure-data JSON snapshot into tendcf Site Model + not_carried ledger.",
    )
    imp.add_argument("--input", required=True, help="Path to pre-evaluated pure-data JSON snapshot file.")
    imp.add_argument(
        "--platform",
        required=True,
        choices=sorted(SUPPORTED_PLATFORMS),
        help="Target platform of the Nix snapshot (darwin or linux).",
    )
    imp.add_argument(
        "--scope",
        default="user",
        choices=sorted(SUPPORTED_SCOPES),
        help="Import privilege scope (default: user).",
    )
    imp.add_argument("--host", default="imported-host", help="Host name for emitted Site Model entries.")
    imp.add_argument(
        "--user",
        required=True,
        help="Target local OS user for user-scope services and home.file entries.",
    )
    imp.add_argument("--domain", default=None, help="Override Site Model service domain identifier.")
    imp.add_argument("--bundle", default="imported-services", help="Override Site Model service bundle identifier.")
    imp.add_argument("--role", default=None, help="Override Site Model role identifier.")
    imp.add_argument(
        "--user-scope-domain",
        default="imported-files",
        help="Override Site Model user_scope domain identifier (default: imported-files).",
    )
    imp.add_argument(
        "--user-scope-bundle",
        default="imported-files",
        help="Override Site Model user_scope bundle identifier (default: imported-files).",
    )
    imp.add_argument(
        "--secret-policy",
        default="refuse",
        choices=sorted(SUPPORTED_SECRET_POLICIES),
        help="Policy when a carried field contains a secret-shaped value (default: refuse).",
    )
    imp.add_argument(
        "--launchd-domain",
        default="user-gui",
        choices=sorted(SUPPORTED_LAUNCHD_USER_DOMAINS),
        help="launchd domain for imported user agents (default: user-gui).",
    )
    imp.add_argument(
        "--format",
        default="json",
        choices=["json", "yaml"],
        help="Output format for stdout or --output-dir files (default: json).",
    )
    imp.add_argument(
        "--no-nix",
        action="store_true",
        help="Omit optional pure-Nix module snippet generation.",
    )
    imp.add_argument(
        "--output-dir",
        default=None,
        help="Optional directory to write Site Model files, not-carried.json, staged files, and site.nix.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    if args.command != "import":
        return 2

    opts = ImportOptions(
        platform=args.platform,
        scope=args.scope,
        host=args.host,
        user=args.user,
        domain=args.domain,
        bundle=args.bundle,
        role=args.role,
        user_scope_domain=args.user_scope_domain,
        user_scope_bundle=args.user_scope_bundle,
        secret_policy=args.secret_policy,
        launchd_domain=args.launchd_domain,
        emit_nix=not args.no_nix,
    )
    try:
        result = import_nix_file(Path(args.input), options=opts)
        if args.output_dir is not None:
            written = write_import_output(
                result,
                Path(args.output_dir),
                output_format=args.format,
                write_nix=not args.no_nix,
            )
            summary = {
                "importer_version": IMPORTER_VERSION,
                "platform": result.platform,
                "scope": result.scope,
                "services_imported": len(result.services_doc["services"]),
                "files_imported": len(result.staged_files),
                "not_carried_count": len(result.not_carried),
                "written": {k: str(v) for k, v in sorted(written.items())},
            }
            sys.stdout.write(json.dumps(summary, sort_keys=True, indent=2) + "\n")
        elif args.format == "yaml":
            sys.stdout.write(result.to_yaml())
        else:
            sys.stdout.write(result.to_json())
    except NixImportError as exc:
        sys.stderr.write(f"tendcf.nix_importer: ERROR ({exc.code}): {exc}\n")
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
