"""Stage 12 legacy scheduled-job migration and retirement planner (master-implementation-plan §3.2).

Offline, deterministic, fail-closed compiler module that converts legacy
user-scoped scheduled jobs (`launchd` user-agent plists, `systemd` user
timer+service unit pairs, and POSIX user `crontab` entries) into a 3-stage
single-writer `tendcf` Schema v11 migration plan:

1. `adopt_entries`: canonical Schema v11-compatible `user-scope` and `service`
   Site Model declarations plus content-addressed unit descriptor blobs
   (`targets/blobs/sha256-<hex>`) with deterministic SHA-256 digests and sorted
   keys for jobs whose runtime triggers Schema v11 can execute faithfully,
   alongside an explicit `not_migrated` list for any unsupported features or
   periodic schedule triggers (`StartInterval`, `StartCalendarInterval`,
   `OnCalendar`, `OnUnitActiveSec`, and POSIX `crontab` 5-field schedules) that
   Schema v11 `service` entries cannot actuate (never silent drops).
2. `legacy_handback_checklist`: explicit `N5` / Stage 12 single-writer handback
   steps (freeze/disable legacy writer first, verify `doctor` clean, commit new
   capsule generation, verify legacy writer quiesced, then issue a separate
   signed `state: "absent"` retirement release for distinct retired legacy
   resources only).
3. `retirement_tombstones`: canonical `state: "absent"` tombstone entries ready
   for a separate signed retirement release once migration is verified,
   strictly excluding in-place adopted service identities and gating legacy
   unmanaged file retirement on successful migration.

Security & correctness invariants enforced fail-closed:
- Pure offline compiler planner: zero host command execution (`launchctl`,
  `systemctl`, `crontab` are never invoked).
- Privileged/system schedule refusal: refuses root `UserName`/`User=root`,
  forbidden system accounts, `LaunchDaemons`, `/etc/systemd/system`,
  `/etc/cron.*`, privileged systemd `ExecStart` prefixes (`+`, `!`, `|`),
  `sudo`/`su`/`doas` wrappers, and system install targets.
- E9 / Schema v11 destination parity: refuses any output destination
  intersecting the validator-held privileged home path floor
  (`HOME_PRIVILEGED_RELPATHS_FOLDED`), validator state directories, unresolved
  Darwin aliases (`/System/Volumes/Data`, `/Volumes`, `/.vol`), path traversal,
  symlinks, non-NFC strings, or codepoints outside Unicode 14.0 safe repertoire.
- L6 diagnostic opacity: refuses literal secret-shaped environment values
  fail-closed without ever echoing secret values or raw secret-bearing lines.
- Determinism: identical logical job batches in any input ordering produce
  byte-for-byte identical RFC 8785 canonical JSON, digests, and blobs.
"""

from __future__ import annotations

import argparse
import errno
import hashlib
import json
import os
import plistlib
import re
import shlex
import stat
import sys
import unicodedata
import xml.parsers.expat as expat
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import rfc8785
import yaml

from .user_scope import (
    EMBEDDED_TRUST_LITERAL_RE,
    FILE_MODE_RE,
    IDENTIFIER_RE,
    MAX_FILE_BLOB_BYTES,
    RESERVED_USER_DOMAINS,
    UNIX_NAME_RE,
    VALID_CONFLICT_POLICIES,
    PinnedOutputDir,
    canonical_casefold,
    darwin_norm_key,
    find_unsafe_path_char,
    is_darwin_unresolved_alias,
    validate_canonical_abs_path,
    validate_rel_path,
)

PLAN_SCHEMA_VERSION = 1
GOAL_FILE_SCHEMA_VERSION = 11
DEFAULT_MODE = "0644"
DEFAULT_CONFLICT_POLICY = "refuse"
DEFAULT_COVERAGE = "not-yet-migrated"

MAX_INPUT_BYTES = 1 * 1024 * 1024  # 1 MiB per legacy schedule input
MAX_JOBS_PER_PLAN = 256
MAX_IDENTIFIER_LENGTH = 64
MAX_SERVICE_ID_LENGTH = 128

ALLOWED_PLATFORMS: frozenset[str] = frozenset({"darwin", "linux"})
ALLOWED_COVERAGES: frozenset[str] = frozenset({"not-yet-migrated", "comprehensive"})
ALLOWED_SYSTEMD_RESTARTS: frozenset[str] = frozenset({"no", "on-failure", "always"})
# Note: systemd user-scope schedules currently route to `not_migrated` until Linux user-scope channel exists.

PLATFORM_TO_SITE_PLATFORM: Mapping[str, str] = {
    "darwin": "macos",
    "linux": "linux",
}
PLATFORM_TO_SUPERVISOR: Mapping[str, str] = {
    "darwin": "launchd",
    "linux": "systemd",
}

# Installer-owned scheduler units reserved exclusively for `tendcf-install` (#102).
RESERVED_LAUNCHD_UNITS: frozenset[str] = frozenset({"org.tendcf.execd"})
RESERVED_SYSTEMD_UNITS: frozenset[str] = frozenset(
    {
        "tendcf-execd",
        "tendcf-execd.service",
        "tendcf-execd.timer",
        "tendcf-execd.socket",
        "tendcf-execd.path",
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

FORBIDDEN_GROUP_NAMES_FOLDED: frozenset[str] = frozenset(
    {"root", "wheel", "admin", "daemon", "nobody"}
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

# Privileged system schedule source paths refused fail-closed.
PRIVILEGED_SYSTEM_SOURCE_PREFIXES_FOLDED: tuple[str, ...] = (
    "/library/launchdaemons",
    "/library/launchagents",
    "/system/library/launchdaemons",
    "/system/library/launchagents",
    "/private/etc/systemd/system",
    "/usr/lib/systemd/system",
    "/lib/systemd/system",
    "/run/systemd/system",
    "/private/etc/crontab",
    "/private/etc/cron.d",
    "/private/etc/cron.daily",
    "/private/etc/cron.hourly",
    "/private/etc/cron.weekly",
    "/private/etc/cron.monthly",
    "/private/var/spool/cron/crontabs/root",
    "/private/var/spool/cron/root",
)

# System directories forbidden for user-job StandardOutPath/StandardErrorPath logs.
PRIVILEGED_LOG_PREFIXES_FOLDED: tuple[str, ...] = (
    "/private/etc",
    "/system",
    "/library",
    "/usr",
    "/bin",
    "/sbin",
    "/opt/tendcf",
    "/private/var/root",
    "/root",
)

PRIVILEGED_SYSTEMD_TARGETS: frozenset[str] = frozenset(
    {
        "multi-user.target",
        "graphical.target",
        "sysinit.target",
        "basic.target",
        "rescue.target",
        "emergency.target",
        "reboot.target",
        "poweroff.target",
        "halt.target",
        "network-online.target",
        "network.target",
    }
)

PRIVILEGED_EXECUTABLES: frozenset[str] = frozenset({"sudo", "su", "doas", "pkexec"})
SHELL_EXECUTABLES: frozenset[str] = frozenset({"sh", "bash", "zsh", "dash", "ksh", "fish", "csh", "tcsh"})

SUPPORTED_LAUNCHD_KEYS: frozenset[str] = frozenset(
    {
        "Label",
        "ProgramArguments",
        "StartInterval",
        "StartCalendarInterval",
        "WorkingDirectory",
        "EnvironmentVariables",
        "StandardOutPath",
        "StandardErrorPath",
        "RunAtLoad",
        "KeepAlive",
        "LimitLoadToSessionType",
    }
)

PRIVILEGED_LAUNCHD_KEYS: frozenset[str] = frozenset(
    {
        "UserName",
        "GroupName",
        "RootDirectory",
        "InitGroups",
    }
)

PRIVILEGED_SYSTEMD_SERVICE_KEYS: frozenset[str] = frozenset(
    {
        "User",
        "Group",
        "RootDirectory",
        "AmbientCapabilities",
        "CapabilityBoundingSet",
        "DynamicUser",
        "SupplementaryGroups",
        "PAMName",
    }
)

SUPPORTED_SYSTEMD_UNIT_KEYS: frozenset[str] = frozenset({"Description", "Documentation", "After", "Wants"})
SUPPORTED_SYSTEMD_TIMER_KEYS: frozenset[str] = frozenset(
    {"OnCalendar", "OnUnitActiveSec", "Persistent", "Unit"}
)
SUPPORTED_SYSTEMD_SERVICE_KEYS: frozenset[str] = frozenset(
    {"Type", "ExecStart", "WorkingDirectory", "Environment", "Restart"}
)
SUPPORTED_SYSTEMD_INSTALL_KEYS: frozenset[str] = frozenset({"WantedBy"})

HOST_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}\Z")
ENV_KEY_RE = re.compile(r"^[A-Z][A-Z0-9_]*\Z")
SECRETSPEC_REF_RE = re.compile(r"^secretspec:([A-Z][A-Z0-9_]*)\Z")
LAUNCHD_LABEL_RE = re.compile(r"^[a-z][a-z0-9]*(?:\.[A-Za-z0-9][A-Za-z0-9_-]*)+\Z")
SYSTEMD_UNIT_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,120}\.(service|timer)\Z")
SYSTEMD_CMD0_RE = re.compile(r'^/[^"\\$%\u0000-\u001f\u007f\ufffe\uffff]*[^/"\\$%\u0000-\u001f\u007f\ufffe\uffff]\Z')
SYSTEMD_ARG_RE = re.compile(r'^[^"\\$%\u0000-\u001f\u007f\ufffe\uffff]+\Z')
SYSTEMD_WORKDIR_RE = re.compile(r"^(?:/|(?:/[A-Za-z0-9._+@:-]+)+)\Z")
SYSTEMD_TARGET_RE = re.compile(r"^[a-z][a-z0-9-]{0,56}\.target\Z")
SYSTEMD_TIMESPAN_RE = re.compile(
    r"^(?:\d+\s*(?:usec|us|msec|ms|seconds|second|sec|s|minutes|minute|min|m|hours|hour|hr|h|days|day|d|weeks|week|w)(?:\s+|$))+\Z"
)
SERVICE_ARG_FORBIDDEN_RE = re.compile(r"[\u0000-\u001f\u007f\ufffe\uffff]")
HOME_USER_RE = re.compile(r"^/(?:users|home)/([^/]+)(?:/(.*))?\Z")
OPAQUE_SAFE_TOKEN_RE = re.compile(r"[^A-Za-z0-9._:@-]")
CRON_ENV_LINE_RE = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)\Z")
CRON_NON_PORTABLE_FIELD_RE = re.compile(r"[A-Za-z?#]")
CRON_NUMERIC_ITEM_RE = re.compile(r"^(?:\*|\d+(?:-\d+)?)(?:/(\d+))?\Z")

# Secret-shaped environment key name patterns (intentionally excludes POSIX `PWD`).
_SECRET_KEY_TOKENS: frozenset[str] = frozenset(
    {
        "SECRET",
        "TOKEN",
        "PASSWORD",
        "PASSWD",
        "APIKEY",
        "PRIVKEY",
        "CREDENTIAL",
        "CREDENTIALS",
        "BEARER",
        "AUTHORIZATION",
        "COOKIE",
        "JWT",
        "PEM",
        "PASSPHRASE",
        "WEBHOOK",
        "DSN",
    }
)
_SECRET_KEY_SUBSTRINGS: tuple[str, ...] = (
    "API_KEY",
    "ACCESS_KEY",
    "PRIVATE_KEY",
    "SIGNING_KEY",
    "ENCRYPTION_KEY",
    "MASTER_KEY",
    "CLIENT_SECRET",
    "SESSION_KEY",
    "SESSION_SECRET",
    "SESSION_TOKEN",
    "AUTH_KEY",
    "AUTH_TOKEN",
    "AUTH_HEADER",
    "DATABASE_URL",
    "DB_URL",
    "CONNECTION_STRING",
)

# Value-shape secret detectors (built without embedding live credential examples).
_SECRET_VALUE_REGEXES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("pem_block", re.compile(r"-----BEGIN [A-Z0-9 ]+-----")),
    ("auth_header_scheme", re.compile(r"^(?:Bearer|Basic|Token)\s+\S{8,}\Z", re.IGNORECASE)),
    ("uri_embedded_credentials", re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*://[^/\s:@]+:[^/\s@]+@")),
    ("jwt_compact", re.compile(r"^eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\Z")),
    (
        "known_token_prefix",
        re.compile(
            r"^(?:gh[pousr]_[A-Za-z0-9]{16,}|github_pat_[A-Za-z0-9_]{16,}"
            r"|sk-[A-Za-z0-9_-]{16,}|xox[baprs]-[A-Za-z0-9-]{10,}"
            r"|(?:AKIA|ASIA)[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{20,}"
            r"|ya29\.[0-9A-Za-z_-]{16,}|glpat-[A-Za-z0-9_-]{16,}"
            r"|npm_[A-Za-z0-9]{16,}|pypi-[A-Za-z0-9_-]{16,})\Z"
        ),
    ),
)
_HEX_SECRET_RE = re.compile(r"^[0-9a-fA-F]{32,}\Z")
_OPAQUE_TOKEN_RE = re.compile(r"^[A-Za-z0-9+/=_-]{28,}\Z")

_CALENDAR_RANGES: Mapping[str, tuple[int, int]] = {
    "Month": (1, 12),
    "Day": (1, 31),
    "Weekday": (0, 7),
    "Hour": (0, 23),
    "Minute": (0, 59),
}


# ---------------------------------------------------------------------------
# Typed fail-closed exceptions (L6 error codes)
# ---------------------------------------------------------------------------


class SchedMigrateError(ValueError):
    """Base error raised whenever Stage 12 schedule migration fails closed."""

    code: str = "sched_migrate_error"

    def __init__(self, message: str, *, code: str | None = None) -> None:
        super().__init__(message)
        if code is not None:
            self.code = code


class TargetConfigError(SchedMigrateError):
    """Raised when the target host, platform, domain, or user inventory is invalid."""

    code: str = "invalid_target_config"


class MalformedScheduleError(SchedMigrateError):
    """Raised when a legacy launchd plist, systemd unit, or crontab is malformed."""

    code: str = "malformed_schedule"


class PrivilegedScheduleError(SchedMigrateError):
    """Raised when a legacy schedule targets root, system daemons, or privileged exec."""

    code: str = "privileged_schedule_refused"


class PrivilegedDestinationError(SchedMigrateError):
    """Raised when an output destination intersects the E9 privileged path floor."""

    code: str = "privileged_destination_refused"


class EmbeddedSecretError(SchedMigrateError):
    """Raised when an embedded credential/secret value is detected (L6-opaque)."""

    code: str = "embedded_secret_value"


class DuplicateScheduleError(SchedMigrateError):
    """Raised when duplicate job labels, unit names, service names, or paths collide."""

    code: str = "duplicate_schedule_id"


class UnsafePathError(SchedMigrateError):
    """Raised on path traversal, symlinks, non-absolute executables, or invalid paths."""

    code: str = "unsafe_path"


# ---------------------------------------------------------------------------
# Data models
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class MigrationTarget:
    """Validated target host and user-scope placement for a Stage 12 migration batch."""

    host_id: str
    platform: str
    domain: str
    user_home_rel_root: str
    owner: str
    group: str
    user_home: str
    bundle: str | None = None
    mode: str = DEFAULT_MODE
    conflict_policy: str = DEFAULT_CONFLICT_POLICY
    coverage: str = DEFAULT_COVERAGE

    def __post_init__(self) -> None:
        if not isinstance(self.host_id, str) or not HOST_NAME_RE.match(self.host_id):
            raise TargetConfigError(f"invalid host_id {self.host_id!r} (expected common host_name)")
        if self.platform not in ALLOWED_PLATFORMS:
            raise TargetConfigError(
                f"unsupported platform {self.platform!r} (expected one of {sorted(ALLOWED_PLATFORMS)})"
            )
        if (
            not isinstance(self.domain, str)
            or not (1 <= len(self.domain) <= MAX_IDENTIFIER_LENGTH)
            or not IDENTIFIER_RE.match(self.domain)
        ):
            raise TargetConfigError(f"invalid domain identifier {self.domain!r}")
        if self.domain in RESERVED_USER_DOMAINS:
            raise TargetConfigError(
                f"domain {self.domain!r} is reserved (cannot be in {sorted(RESERVED_USER_DOMAINS)})"
            )
        if not isinstance(self.owner, str) or not (1 <= len(self.owner) <= 32) or not UNIX_NAME_RE.match(self.owner):
            raise TargetConfigError(f"invalid owner {self.owner!r} (expected POSIX unix_name)")
        owner_cf = canonical_casefold(self.owner)
        if owner_cf in FORBIDDEN_HOME_USER_NAMES_FOLDED or self.owner.startswith("_"):
            raise PrivilegedScheduleError(
                f"refused privileged or system owner {self.owner!r} for user-scoped migration"
            )
        if not isinstance(self.group, str) or not (1 <= len(self.group) <= 32) or not UNIX_NAME_RE.match(self.group):
            raise TargetConfigError(f"invalid group {self.group!r} (expected POSIX unix_name)")
        if canonical_casefold(self.group) in FORBIDDEN_GROUP_NAMES_FOLDED or self.group.startswith("_"):
            raise PrivilegedScheduleError(
                f"refused privileged or system group {self.group!r} for user-scoped migration"
            )

        _validate_user_home(self.user_home, owner=self.owner, platform=self.platform)
        _validate_non_privileged_home_rel_root(self.user_home_rel_root)

        eff_bundle = self.effective_bundle
        if not (1 <= len(eff_bundle) <= MAX_IDENTIFIER_LENGTH) or not IDENTIFIER_RE.match(eff_bundle):
            raise TargetConfigError(f"invalid bundle identifier {eff_bundle!r}")

        if not isinstance(self.mode, str) or not FILE_MODE_RE.match(self.mode):
            raise TargetConfigError(f"invalid file mode {self.mode!r} (expected ^0[0-7]{{3}}$)")
        if int(self.mode, 8) & 0o002:
            raise TargetConfigError(f"world-writable file mode {self.mode!r} is forbidden")
        if self.conflict_policy not in VALID_CONFLICT_POLICIES:
            raise TargetConfigError(
                f"invalid conflict_policy {self.conflict_policy!r} (expected {sorted(VALID_CONFLICT_POLICIES)})"
            )
        if self.coverage not in ALLOWED_COVERAGES:
            raise TargetConfigError(
                f"invalid coverage {self.coverage!r} (expected {sorted(ALLOWED_COVERAGES)})"
            )

    @property
    def site_platform(self) -> str:
        return PLATFORM_TO_SITE_PLATFORM[self.platform]

    @property
    def supervisor(self) -> str:
        return PLATFORM_TO_SUPERVISOR[self.platform]

    @property
    def effective_bundle(self) -> str:
        if self.bundle is not None:
            return self.bundle
        candidate = f"{self.domain}-schedules"
        return candidate[:MAX_IDENTIFIER_LENGTH].rstrip("-")

    @property
    def dest_root_abs(self) -> str:
        return f"{self.user_home}/{self.user_home_rel_root}"


@dataclass(frozen=True)
class LegacyScheduleInput:
    """One synthetic legacy schedule input for Stage 12 migration planning."""

    kind: str  # "launchd" | "systemd" | "crontab"
    source_path: str | None = None
    plist_bytes: bytes | None = None
    unit_name: str | None = None
    timer_text: str | None = None
    service_text: str | None = None
    timer_source_path: str | None = None
    service_source_path: str | None = None
    crontab_text: str | None = None
    job_id_prefix: str | None = None
    legacy_unmanaged_files: tuple[str, ...] = ()


@dataclass(frozen=True)
class ParsedLaunchdJob:
    """Normalized representation of a user-scoped macOS launchd XML plist."""

    label: str
    program_arguments: tuple[str, ...]
    working_directory: str
    start_interval: int | None
    start_calendar_intervals: tuple[dict[str, int], ...]
    run_at_load: bool
    keep_alive: bool
    launchd_domain: str
    env_var_names: tuple[str, ...]
    env_secretspec_map: Mapping[str, str]
    standard_out_path: str | None
    standard_error_path: str | None
    source_path: str | None
    unsupported_features: tuple[str, ...] = ()


@dataclass(frozen=True)
class ParsedSystemdJob:
    """Normalized representation of a Linux systemd user timer + service unit pair."""

    unit_stem: str
    timer_unit: str | None
    service_unit: str
    description: str | None
    exec_start: tuple[str, ...]
    working_directory: str
    on_calendar: tuple[str, ...]
    on_unit_active_sec: str | None
    persistent: bool
    restart: str
    wanted_by: str
    env_var_names: tuple[str, ...]
    env_secretspec_map: Mapping[str, str]
    source_paths: tuple[str, ...]
    unsupported_features: tuple[str, ...] = ()


@dataclass(frozen=True)
class ParsedCrontabEntry:
    """Normalized representation of one user crontab line (migratable or flagged)."""

    entry_id: str
    schedule_expr: str
    command_argv: tuple[str, ...]
    env_var_names: tuple[str, ...]
    env_secretspec_map: Mapping[str, str]
    source_path: str | None
    unsupported_reason: str | None = None
    unsupported_features: tuple[str, ...] = ()


@dataclass(frozen=True)
class MigrationPlan:
    """Deterministic 3-stage single-writer Stage 12 migration and retirement plan."""

    plan_version: int
    schema_version: int
    host_id: str
    platform: str
    site_platform: str
    supervisor: str
    domain: str
    bundle: str
    owner: str
    group: str
    user_home: str
    user_home_rel_root: str
    coverage: str
    adopt_entries: dict[str, Any]
    not_migrated: tuple[dict[str, Any], ...]
    legacy_handback_checklist: tuple[dict[str, Any], ...]
    retirement_tombstones: dict[str, Any]
    blobs: Mapping[str, bytes] = field(repr=False)
    plan_sha256: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "plan_version": self.plan_version,
            "schema_version": self.schema_version,
            "target": {
                "host_id": self.host_id,
                "platform": self.platform,
                "site_platform": self.site_platform,
                "supervisor": self.supervisor,
                "domain": self.domain,
                "bundle": self.bundle,
                "owner": self.owner,
                "group": self.group,
                "user_home": self.user_home,
                "user_home_rel_root": self.user_home_rel_root,
                "coverage": self.coverage,
            },
            "adopt_entries": self.adopt_entries,
            "not_migrated": list(self.not_migrated),
            "legacy_handback_checklist": list(self.legacy_handback_checklist),
            "retirement_tombstones": self.retirement_tombstones,
            "plan_sha256": self.plan_sha256,
        }

    def canonical_json_bytes(self) -> bytes:
        return bytes(rfc8785.dumps(self.to_dict()))

    def to_json(self, *, compact: bool = False) -> str:
        if compact:
            return self.canonical_json_bytes().decode("utf-8")
        return json.dumps(self.to_dict(), indent=2, sort_keys=True, ensure_ascii=False) + "\n"


# ---------------------------------------------------------------------------
# Path, E9 privilege, and L6 secret safety validators
# ---------------------------------------------------------------------------


def _opaque_token(raw: Any, *, max_len: int = 48) -> str:
    """Bound and charset-restrict a diagnostic identifier (never secret values)."""
    return OPAQUE_SAFE_TOKEN_RE.sub("?", str(raw))[:max_len]


def _is_exact_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _rel_hits_home_floor(rel_folded: str) -> bool:
    if not rel_folded:
        return True
    for hrel in HOME_PRIVILEGED_RELPATHS_FOLDED:
        if rel_folded == hrel or rel_folded.startswith(hrel + "/") or hrel.startswith(rel_folded + "/"):
            return True
    return False


def _validate_user_home(user_home: str, *, owner: str, platform: str) -> None:
    if not isinstance(user_home, str) or "\\" in user_home:
        raise UnsafePathError(f"invalid user_home {user_home!r}")
    err = validate_canonical_abs_path(user_home, label="user_home")
    if err is not None:
        raise UnsafePathError(err)
    norm_home = darwin_norm_key(user_home)
    if norm_home in HOME_ROOT_ANCESTORS_FOLDED:
        raise PrivilegedDestinationError(f"user_home {user_home!r} is a forbidden home root ancestor")
    parts = norm_home.strip("/").split("/")
    expected_root = "users" if platform == "darwin" else "home"
    if len(parts) != 2 or parts[0] != expected_root:
        raise TargetConfigError(
            f"user_home {user_home!r} must be an exact two-segment '/{'Users' if platform == 'darwin' else 'home'}/<owner>' path"
        )
    owner_cf = canonical_casefold(owner)
    if parts[1] in FORBIDDEN_HOME_USER_NAMES_FOLDED or parts[1].startswith("_") or parts[1] != owner_cf:
        raise PrivilegedDestinationError(
            f"user_home {user_home!r} does not match non-privileged owner {owner!r}"
        )


def _validate_non_privileged_home_rel_root(rel_root: str) -> None:
    if not isinstance(rel_root, str) or "\\" in rel_root:
        raise UnsafePathError(f"user_home_rel_root {rel_root!r} must be a canonical relative POSIX path")
    err = validate_rel_path(rel_root, label="user_home_rel_root")
    if err is not None:
        raise UnsafePathError(err)
    if _rel_hits_home_floor(canonical_casefold(rel_root)):
        raise PrivilegedDestinationError(
            f"user_home_rel_root {rel_root!r} intersects validator-held privileged home path floor (E9)"
        )


def _validate_non_privileged_destination(abs_path: str, *, target: MigrationTarget, label: str) -> None:
    """Enforce E9 / v11 non-privileged home destination floor on any emitted `file` path."""
    if not isinstance(abs_path, str) or "\\" in abs_path:
        raise UnsafePathError(f"{label}: invalid path {abs_path!r}")
    err = validate_canonical_abs_path(abs_path, label=label)
    if err is not None:
        raise UnsafePathError(err)
    norm = darwin_norm_key(abs_path)
    for sp in SYSTEM_VALIDATOR_STATE_PATHS_FOLDED:
        if norm == sp or norm.startswith(sp + "/") or sp.startswith(norm + "/"):
            raise PrivilegedDestinationError(f"{label}: destination {abs_path!r} hits validator state path (E9)")
    norm_home = darwin_norm_key(target.user_home)
    if norm == norm_home or not norm.startswith(norm_home + "/"):
        raise PrivilegedDestinationError(
            f"{label}: destination {abs_path!r} lies outside target user_home {target.user_home!r} (E9)"
        )
    rel = norm[len(norm_home) + 1 :]
    if _rel_hits_home_floor(rel):
        raise PrivilegedDestinationError(
            f"{label}: destination {abs_path!r} intersects validator-held privileged home path floor (E9)"
        )


def _validate_source_path_unprivileged(
    source_path: str | None,
    *,
    kind: str,
    target: MigrationTarget | None = None,
    required: bool = False,
) -> str | None:
    """Validate legacy `source_path` and refuse system/privileged schedule locations."""
    if source_path is None:
        if required:
            raise MalformedScheduleError(
                f"{kind}: source_path is required to verify unprivileged user-home origin"
            )
        return None
    if not isinstance(source_path, str) or not source_path or "\\" in source_path:
        raise UnsafePathError(f"{kind} source_path is invalid")
    if is_darwin_unresolved_alias(source_path):
        raise UnsafePathError(f"{kind} source_path {source_path!r} uses an unresolved Darwin alias")
    err = validate_canonical_abs_path(source_path, label=f"{kind} source_path")
    if err is not None:
        raise UnsafePathError(err)
    norm = darwin_norm_key(source_path)
    for pref in PRIVILEGED_SYSTEM_SOURCE_PREFIXES_FOLDED:
        if norm == pref or norm.startswith(pref + "/"):
            raise PrivilegedScheduleError(
                f"refused privileged system {kind} schedule source_path (code=privileged_schedule_refused)"
            )
    for sp in SYSTEM_VALIDATOR_STATE_PATHS_FOLDED:
        if norm == sp or norm.startswith(sp + "/"):
            raise PrivilegedScheduleError(
                f"refused validator-state {kind} schedule source_path (code=privileged_schedule_refused)"
            )
    m = HOME_USER_RE.match(norm)
    if m is None:
        raise PrivilegedScheduleError(
            f"refused non-user-home {kind} schedule source_path (code=privileged_schedule_refused)"
        )
    path_user = m.group(1)
    if path_user in FORBIDDEN_HOME_USER_NAMES_FOLDED or path_user.startswith("_"):
        raise PrivilegedScheduleError(
            f"refused privileged user {kind} schedule source_path (code=privileged_schedule_refused)"
        )
    if target is not None and path_user != canonical_casefold(target.owner):
        raise PrivilegedScheduleError(
            f"refused cross-user {kind} schedule source_path (code=privileged_schedule_refused)"
        )
    return source_path


def _validate_log_path(path: Any, *, field_name: str, target: MigrationTarget | None = None) -> str:
    if not isinstance(path, str) or "\\" in path:
        raise MalformedScheduleError(f"{field_name} must be a canonical POSIX path string")
    err = validate_canonical_abs_path(path, label=field_name)
    if err is not None:
        raise UnsafePathError(err)
    norm = darwin_norm_key(path)
    for pref in (*PRIVILEGED_LOG_PREFIXES_FOLDED, *SYSTEM_VALIDATOR_STATE_PATHS_FOLDED):
        if norm == pref or norm.startswith(pref + "/"):
            raise PrivilegedDestinationError(
                f"{field_name} targets privileged system directory (E9)"
            )
    m = HOME_USER_RE.match(norm)
    if m is not None:
        path_user, rel = m.group(1), m.group(2) or ""
        if path_user in FORBIDDEN_HOME_USER_NAMES_FOLDED or path_user.startswith("_"):
            raise PrivilegedDestinationError(f"{field_name} targets privileged user home (E9)")
        if target is not None and path_user != canonical_casefold(target.owner):
            raise PrivilegedDestinationError(f"{field_name} targets another user's home (E9)")
        if _rel_hits_home_floor(rel):
            raise PrivilegedDestinationError(
                f"{field_name} intersects validator-held privileged home path floor (E9)"
            )
    return path


def _validate_working_dir(path: Any, *, field_name: str, for_systemd: bool = False) -> str:
    if not isinstance(path, str) or not path or "\\" in path:
        raise MalformedScheduleError(f"{field_name} must be a non-empty POSIX path string")
    if path != "/":
        err = validate_canonical_abs_path(path, label=field_name)
        if err is not None:
            raise UnsafePathError(err)
    if for_systemd and not SYSTEMD_WORKDIR_RE.match(path):
        raise UnsafePathError(
            f"{field_name} violates Schema v11 systemd working_dir safe alphabet"
        )
    return path


def _validate_executable_argv0(argv0: str, *, field_name: str, for_systemd: bool = False) -> None:
    if not isinstance(argv0, str) or not argv0:
        raise UnsafePathError(f"{field_name}[0] must be a non-empty absolute executable path")
    if SERVICE_ARG_FORBIDDEN_RE.search(argv0):
        raise UnsafePathError(f"{field_name}[0] contains forbidden control or noncharacter codepoints")
    base_name = argv0.rsplit("/", 1)[-1]
    if base_name in PRIVILEGED_EXECUTABLES:
        raise PrivilegedScheduleError(
            f"refused privileged escalation executable {base_name!r} in {field_name}[0]"
        )
    if not argv0.startswith("/") or argv0.endswith("/") or "\\" in argv0:
        raise UnsafePathError(
            f"{field_name}[0] must be a canonical absolute non-directory path"
        )
    err = validate_canonical_abs_path(argv0, label=f"{field_name}[0]")
    if err is not None:
        raise UnsafePathError(err)
    if for_systemd and not SYSTEMD_CMD0_RE.match(argv0):
        raise UnsafePathError(f"{field_name}[0] violates Schema v11 systemd command[0] safe alphabet")


def _is_secret_env_key(key: str) -> bool:
    upper = key.upper().replace("-", "_")
    if upper == "PWD" or upper == "OLDPWD":
        return False
    tokens = set(re.split(r"[^A-Z0-9]+", upper))
    if tokens & _SECRET_KEY_TOKENS:
        return True
    return any(sub in upper for sub in _SECRET_KEY_SUBSTRINGS)


def _detect_secret_value_rule(value: str) -> str | None:
    for rule_name, pattern in _SECRET_VALUE_REGEXES:
        if pattern.search(value):
            return rule_name
    stripped = value.strip()
    # Skip standard filesystem paths or colon-separated PATH values.
    if stripped.startswith("/") or (":" in stripped and all(p.startswith("/") for p in stripped.split(":") if p)):
        return None
    if _HEX_SECRET_RE.match(stripped):
        return "long_hex_secret_shape"
    if _OPAQUE_TOKEN_RE.match(stripped):
        classes = sum(
            1
            for check in (
                any(c.islower() for c in stripped),
                any(c.isupper() for c in stripped),
                any(c.isdigit() for c in stripped),
                any(c in "+/=_-." for c in stripped),
            )
            if check
        )
        if classes >= 3:
            return "high_entropy_token_shape"
    return None


def _sanitize_env_vars(
    raw_env: Mapping[str, str],
    *,
    job_ref: str,
) -> tuple[tuple[str, ...], dict[str, str], tuple[str, ...]]:
    """Validate env vars, refuse embedded secret values with L6-opaque diagnostics.

    Returns `(env_var_names, env_secretspec_map, literal_env_unsupported)`:
    - Explicit `secretspec:<KEY_NAME>` references are carried in `env_secretspec_map`.
    - Secret-shaped keys/values raise `EmbeddedSecretError` fail-closed.
    - Non-secret literal env values are NOT silently rewritten into secretspec lookups (F1);
      they are recorded in `literal_env_unsupported` so the job routes to `not_migrated`.
    Never includes any environment value or value substring in raised errors or returned data.
    """
    safe_job_ref = _opaque_token(job_ref)
    env_secretspec_map: dict[str, str] = {}
    all_env_names: list[str] = []
    literal_unsupported: list[str] = []
    for key in sorted(raw_env):
        val = raw_env[key]
        if not isinstance(key, str) or not isinstance(val, str):
            raise MalformedScheduleError(
                f"job {safe_job_ref}: environment entries must be string key/value pairs"
            )
        safe_key = key if ENV_KEY_RE.match(key) and len(key) <= 64 else "<redacted-key>"
        if SERVICE_ARG_FORBIDDEN_RE.search(key) or SERVICE_ARG_FORBIDDEN_RE.search(val):
            raise MalformedScheduleError(
                f"job {safe_job_ref}: environment entry {safe_key!r} contains forbidden control characters"
            )

        # Check explicit `secretspec:<KEY_NAME>` reference first.
        ref_match = SECRETSPEC_REF_RE.match(val)
        if ref_match is not None:
            if not ENV_KEY_RE.match(key):
                raise MalformedScheduleError(
                    f"job {safe_job_ref}: invalid environment key name {safe_key!r} (expected ^[A-Z][A-Z0-9_]*$)"
                )
            env_secretspec_map[key] = ref_match.group(1)
            all_env_names.append(key)
            continue

        if _is_secret_env_key(key) and val != "":
            raise EmbeddedSecretError(
                f"job {safe_job_ref}: refused embedded secret-shaped environment value for key "
                f"{safe_key!r} (rule=secret_key_literal_value); use secretspec key-name references only"
            )
        val_rule = _detect_secret_value_rule(val)
        if val_rule is not None:
            raise EmbeddedSecretError(
                f"job {safe_job_ref}: refused embedded secret-shaped environment value for key "
                f"{safe_key!r} (rule={val_rule}); use secretspec key-name references only"
            )
        if not ENV_KEY_RE.match(key):
            raise MalformedScheduleError(
                f"job {safe_job_ref}: invalid environment key name {safe_key!r} (expected ^[A-Z][A-Z0-9_]*$)"
            )
        # F1: never silently rewrite literal env values into secretspec key lookups.
        all_env_names.append(key)
        literal_unsupported.append(f"literal_env_value_requires_manual_conversion:{safe_key}")

    return (
        tuple(sorted(all_env_names)),
        dict(sorted(env_secretspec_map.items())),
        tuple(sorted(set(literal_unsupported))),
    )


def _check_argv_for_embedded_secrets(argv: Sequence[str], *, job_ref: str) -> None:
    """Refuse embedded secret tokens inside command arguments (both KEY=VAL and --flag VAL) with L6-opaque diagnostics."""
    safe_job_ref = _opaque_token(job_ref)
    n = len(argv)
    for idx, arg in enumerate(argv):
        if "=" in arg:
            lhs, rhs = arg.split("=", 1)
            lhs_clean = lhs.lstrip("-")
            if _is_secret_env_key(lhs_clean) and rhs and SECRETSPEC_REF_RE.match(rhs) is None:
                raise EmbeddedSecretError(
                    f"job {safe_job_ref}: refused embedded secret-shaped CLI argument at index {idx} "
                    "(rule=secret_flag_literal_value)"
                )
            val_rule = _detect_secret_value_rule(rhs)
            if val_rule is not None:
                raise EmbeddedSecretError(
                    f"job {safe_job_ref}: refused embedded secret-shaped CLI argument at index {idx} "
                    f"(rule={val_rule})"
                )
        else:
            # F5: flag-pair check (`--password <next>`, `--api-key <next>`, etc.).
            if arg.startswith("-"):
                flag_clean = arg.lstrip("-")
                if flag_clean and _is_secret_env_key(flag_clean) and idx + 1 < n:
                    nxt = argv[idx + 1]
                    if nxt and not nxt.startswith("-") and SECRETSPEC_REF_RE.match(nxt) is None:
                        raise EmbeddedSecretError(
                            f"job {safe_job_ref}: refused embedded secret-shaped CLI argument pair at index {idx + 1} "
                            "(rule=secret_flag_next_arg_value)"
                        )
            val_rule = _detect_secret_value_rule(arg)
            if val_rule is not None:
                raise EmbeddedSecretError(
                    f"job {safe_job_ref}: refused embedded secret-shaped CLI argument at index {idx} "
                    f"(rule={val_rule})"
                )


def _check_plist_xml_no_duplicate_dict_keys(raw_bytes: bytes) -> None:
    """Reject XML entities and duplicate `<key>` siblings inside any plist `<dict>` (F7)."""
    parser = expat.ParserCreate()
    dict_stack: list[set[str]] = []
    in_key = False
    key_chunks: list[str] = []

    def _forbid_entity(*_args: Any, **_kwargs: Any) -> None:
        raise MalformedScheduleError("launchd plist XML entity/DTD declarations are forbidden")

    def _start_elem(name: str, _attrs: dict[str, str]) -> None:
        nonlocal in_key, key_chunks
        if name == "dict":
            dict_stack.append(set())
        elif name == "key" and dict_stack:
            in_key = True
            key_chunks = []

    def _end_elem(name: str) -> None:
        nonlocal in_key
        if name == "dict":
            if dict_stack:
                dict_stack.pop()
        elif name == "key" and in_key:
            in_key = False
            key_text = "".join(key_chunks)
            if dict_stack:
                if key_text in dict_stack[-1]:
                    raise DuplicateScheduleError(
                        f"launchd plist contains duplicate <key> {_opaque_token(key_text)!r} in <dict>"
                    )
                dict_stack[-1].add(key_text)

    def _char_data(data: str) -> None:
        if in_key:
            key_chunks.append(data)

    parser.EntityDeclHandler = _forbid_entity
    parser.UnparsedEntityDeclHandler = _forbid_entity
    parser.NotationDeclHandler = _forbid_entity
    parser.ExternalEntityRefHandler = lambda *_a, **_k: (_forbid_entity(), 0)[1]
    parser.StartElementHandler = _start_elem
    parser.EndElementHandler = _end_elem
    parser.CharacterDataHandler = _char_data

    try:
        parser.Parse(raw_bytes, True)
    except SchedMigrateError:
        raise
    except (expat.ExpatError, ValueError, RecursionError) as exc:
        raise MalformedScheduleError(f"malformed launchd XML plist: {type(exc).__name__}") from exc


def _check_safe_nfc_text(text: str, *, label: str) -> None:
    unsafe = find_unsafe_path_char(text)
    if unsafe is not None:
        raise UnsafePathError(f"{label}: contains disallowed codepoint {unsafe}")
    if unicodedata.normalize("NFC", text) != text:
        raise UnsafePathError(f"{label}: string is not NFC-normalized")
    if EMBEDDED_TRUST_LITERAL_RE.search(text):
        raise UnsafePathError(f"{label}: embeds a trust literal (sha256:/ed25519:)")


# ---------------------------------------------------------------------------
# Parser 1: macOS launchd user-agent XML plist
# ---------------------------------------------------------------------------


def parse_launchd_plist(
    raw_bytes: bytes,
    *,
    source_path: str | None = None,
    target: MigrationTarget | None = None,
    require_source_path: bool = False,
) -> ParsedLaunchdJob:
    """Parse and validate a synthetic macOS `launchd` user-agent XML plist."""
    if not isinstance(raw_bytes, (bytes, bytearray)):
        raise MalformedScheduleError("launchd plist input must be bytes")
    if len(raw_bytes) == 0 or len(raw_bytes) > MAX_INPUT_BYTES:
        raise MalformedScheduleError(
            f"launchd plist size must be within 1..{MAX_INPUT_BYTES} bytes"
        )
    if b"<!ENTITY" in raw_bytes or b"<!entity" in raw_bytes:
        raise MalformedScheduleError("launchd plist XML entity declarations are forbidden")

    validated_source = _validate_source_path_unprivileged(
        source_path, kind="launchd", target=target, required=require_source_path
    )

    try:
        raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise MalformedScheduleError(f"launchd plist is not valid UTF-8: {exc}") from exc

    _check_plist_xml_no_duplicate_dict_keys(bytes(raw_bytes))

    try:
        plist = plistlib.loads(bytes(raw_bytes), fmt=plistlib.FMT_XML)
    except Exception as exc:
        raise MalformedScheduleError(f"malformed launchd XML plist: {type(exc).__name__}") from exc

    if not isinstance(plist, dict):
        raise MalformedScheduleError("launchd plist top-level element must be a <dict>")

    label = plist.get("Label")
    if (
        not isinstance(label, str)
        or not (1 <= len(label) <= MAX_SERVICE_ID_LENGTH)
        or not LAUNCHD_LABEL_RE.match(label)
    ):
        raise MalformedScheduleError("launchd plist missing valid reverse-DNS 'Label'")
    _check_safe_nfc_text(label, label="launchd Label")
    if label.lower() in RESERVED_LAUNCHD_UNITS or label in RESERVED_SYSTEMD_UNITS:
        raise PrivilegedScheduleError(
            f"launchd label {label!r} targets reserved installer-owned scheduler unit"
        )

    # Privileged launchd key checks (fail closed before extracting anything else).
    for priv_key in sorted(PRIVILEGED_LAUNCHD_KEYS):
        if priv_key not in plist:
            continue
        val = plist[priv_key]
        if priv_key == "UserName":
            if (
                not isinstance(val, str)
                or canonical_casefold(val) in FORBIDDEN_HOME_USER_NAMES_FOLDED
                or val.startswith("_")
                or (target is not None and val != target.owner)
            ):
                raise PrivilegedScheduleError(
                    f"launchd job {label!r}: refused privileged or mismatched 'UserName'"
                )
            # Even matching UserName is a LaunchDaemon-only key; refuse fail-closed on user agents.
            raise PrivilegedScheduleError(
                f"launchd job {label!r}: 'UserName' is privileged LaunchDaemon-only and forbidden for user agents"
            )
        if priv_key == "GroupName":
            raise PrivilegedScheduleError(
                f"launchd job {label!r}: 'GroupName' is privileged LaunchDaemon-only and forbidden for user agents"
            )
        if priv_key == "RootDirectory":
            raise PrivilegedScheduleError(
                f"launchd job {label!r}: 'RootDirectory' chroot is privileged and refused"
            )
        if priv_key == "InitGroups" and bool(val):
            raise PrivilegedScheduleError(
                f"launchd job {label!r}: 'InitGroups' is privileged and refused"
            )

    # LimitLoadToSessionType -> user-gui (default for ~/Library/LaunchAgents Aqua) vs user-background;
    # System/LoginWindow refused (F4).
    session_type = plist.get("LimitLoadToSessionType")
    launchd_domain = "user-gui"
    unsupported: list[str] = []
    if session_type is not None:
        if not isinstance(session_type, str):
            raise MalformedScheduleError(f"launchd job {label!r}: LimitLoadToSessionType must be a string")
        st_cf = session_type.strip().lower()
        if st_cf in ("system", "loginwindow"):
            raise PrivilegedScheduleError(
                f"launchd job {label!r}: refused privileged LimitLoadToSessionType {session_type!r}"
            )
        if st_cf == "aqua":
            launchd_domain = "user-gui"
        elif st_cf == "background":
            launchd_domain = "user-background"
        else:
            unsupported.append(f"unsupported_session_type:{_opaque_token(session_type)}")

    # EnvironmentVariables checked BEFORE emitting anything (L6 fail-closed on secrets; F1 literal env -> not_migrated).
    raw_env = plist.get("EnvironmentVariables")
    env_names: tuple[str, ...] = ()
    env_map: dict[str, str] = {}
    if raw_env is not None:
        if not isinstance(raw_env, dict):
            raise MalformedScheduleError(f"launchd job {label!r}: EnvironmentVariables must be a dict")
        env_names, env_map, literal_env_feats = _sanitize_env_vars(raw_env, job_ref=label)
        unsupported.extend(literal_env_feats)

    # ProgramArguments
    prog_args = plist.get("ProgramArguments")
    if (
        not isinstance(prog_args, list)
        or not prog_args
        or not all(isinstance(a, str) and len(a) >= 1 for a in prog_args)
    ):
        raise MalformedScheduleError(
            f"launchd job {label!r}: ProgramArguments must be a non-empty array of non-empty strings"
        )
    for idx, arg in enumerate(prog_args):
        if SERVICE_ARG_FORBIDDEN_RE.search(arg):
            raise UnsafePathError(
                f"launchd job {label!r}: ProgramArguments[{idx}] contains forbidden control characters"
            )
        _check_safe_nfc_text(arg, label=f"launchd {label} ProgramArguments[{idx}]")
    _validate_executable_argv0(prog_args[0], field_name=f"launchd {label} ProgramArguments")
    _check_argv_for_embedded_secrets(prog_args, job_ref=label)

    # WorkingDirectory
    working_dir = "/"
    if "WorkingDirectory" in plist:
        working_dir = _validate_working_dir(plist["WorkingDirectory"], field_name=f"launchd {label} WorkingDirectory")

    # StandardOutPath / StandardErrorPath (still validate E9; route to not_migrated since v11 unit.launchd omits log redirection, F4)
    stdout_path: str | None = None
    stderr_path: str | None = None
    if "StandardOutPath" in plist:
        stdout_path = _validate_log_path(
            plist["StandardOutPath"], field_name=f"launchd {label} StandardOutPath", target=target
        )
        unsupported.append("unsupported_launchd_log_redirection")
    if "StandardErrorPath" in plist:
        stderr_path = _validate_log_path(
            plist["StandardErrorPath"], field_name=f"launchd {label} StandardErrorPath", target=target
        )
        unsupported.append("unsupported_launchd_log_redirection")

    # StartInterval
    start_interval: int | None = None
    if "StartInterval" in plist:
        si = plist["StartInterval"]
        if not _is_exact_int(si) or si < 1 or si > 31536000:
            raise MalformedScheduleError(
                f"launchd job {label!r}: StartInterval must be an integer in 1..31536000"
            )
        start_interval = si

    # StartCalendarInterval
    cal_intervals: list[dict[str, int]] = []
    if "StartCalendarInterval" in plist:
        raw_cal = plist["StartCalendarInterval"]
        cal_list = [raw_cal] if isinstance(raw_cal, dict) else raw_cal
        if not isinstance(cal_list, list) or not cal_list:
            raise MalformedScheduleError(
                f"launchd job {label!r}: StartCalendarInterval must be a dict or non-empty list of dicts"
            )
        for item in cal_list:
            if not isinstance(item, dict) or not item:
                raise MalformedScheduleError(
                    f"launchd job {label!r}: each StartCalendarInterval entry must be a non-empty dict"
                )
            normalized_cal: dict[str, int] = {}
            for ck, cv in sorted(item.items()):
                if ck not in _CALENDAR_RANGES:
                    raise MalformedScheduleError(
                        f"launchd job {label!r}: unknown StartCalendarInterval key {ck!r}"
                    )
                lo, hi = _CALENDAR_RANGES[ck]
                if not _is_exact_int(cv) or not (lo <= cv <= hi):
                    raise MalformedScheduleError(
                        f"launchd job {label!r}: StartCalendarInterval[{ck!r}] must be an int in {lo}..{hi}"
                    )
                normalized_cal[ck] = cv
            cal_intervals.append(normalized_cal)

    # RunAtLoad
    run_at_load = False
    if "RunAtLoad" in plist:
        if not isinstance(plist["RunAtLoad"], bool):
            raise MalformedScheduleError(f"launchd job {label!r}: RunAtLoad must be a boolean")
        run_at_load = plist["RunAtLoad"]

    # KeepAlive
    keep_alive = False
    if "KeepAlive" in plist:
        ka = plist["KeepAlive"]
        if isinstance(ka, bool):
            keep_alive = ka
        elif isinstance(ka, dict):
            unsupported.append("complex_keep_alive_dict")
        else:
            raise MalformedScheduleError(f"launchd job {label!r}: KeepAlive must be a boolean or dict")

    # Any other unmodeled launchd keys -> flag explicitly in unsupported_features (never silent drop).
    for key in sorted(plist):
        if key not in SUPPORTED_LAUNCHD_KEYS and key not in PRIVILEGED_LAUNCHD_KEYS:
            unsupported.append(f"unsupported_plist_key:{_opaque_token(key)}")

    # Sort calendar intervals deterministically for order-independent canonical output.
    cal_intervals.sort(key=lambda d: tuple(sorted(d.items())))

    return ParsedLaunchdJob(
        label=label,
        program_arguments=tuple(prog_args),
        working_directory=working_dir,
        start_interval=start_interval,
        start_calendar_intervals=tuple(cal_intervals),
        run_at_load=run_at_load,
        keep_alive=keep_alive,
        launchd_domain=launchd_domain,
        env_var_names=env_names,
        env_secretspec_map=env_map,
        standard_out_path=stdout_path,
        standard_error_path=stderr_path,
        source_path=validated_source,
        unsupported_features=tuple(sorted(set(unsupported))),
    )


# ---------------------------------------------------------------------------
# Parser 2: Linux systemd user timer + service unit pair (strict INI parser)
# ---------------------------------------------------------------------------


def parse_systemd_unit_text(text: str, *, label: str) -> dict[str, list[tuple[str, str]]]:
    """Strict INI/systemd unit parser preserving repeated keys and failing closed on syntax errors."""
    if not isinstance(text, str):
        raise MalformedScheduleError(f"{label}: unit text must be a string")
    raw_bytes = text.encode("utf-8")
    if len(raw_bytes) == 0 or len(raw_bytes) > MAX_INPUT_BYTES:
        raise MalformedScheduleError(f"{label}: unit size must be within 1..{MAX_INPUT_BYTES} bytes")
    for ch in text:
        cp = ord(ch)
        if cp < 0x20 and ch not in ("\n", "\t"):
            raise MalformedScheduleError(f"{label}: unit contains forbidden control character")
        if cp in (0x7F, 0xFFFE, 0xFFFF):
            raise MalformedScheduleError(f"{label}: unit contains forbidden noncharacter")

    sections: dict[str, list[tuple[str, str]]] = {}
    current_section: str | None = None
    for line_no, raw_line in enumerate(text.splitlines(), start=1):
        line = raw_line.strip()
        if not line or line.startswith("#") or line.startswith(";"):
            continue
        if line.startswith("["):
            if not line.endswith("]") or len(line) < 3:
                raise MalformedScheduleError(f"{label}:{line_no}: malformed section header")
            sec_name = line[1:-1].strip()
            if not sec_name or not re.match(r"^[A-Za-z][A-Za-z0-9_-]*\Z", sec_name):
                raise MalformedScheduleError(f"{label}:{line_no}: invalid section name")
            current_section = sec_name
            sections.setdefault(sec_name, [])
            continue
        if current_section is None:
            raise MalformedScheduleError(f"{label}:{line_no}: directive outside any [Section]")
        if "=" not in line:
            raise MalformedScheduleError(f"{label}:{line_no}: expected Key=Value directive")
        key, val = line.split("=", 1)
        key = key.strip()
        val = val.strip()
        if not key or not re.match(r"^[A-Za-z][A-Za-z0-9_-]*\Z", key):
            raise MalformedScheduleError(f"{label}:{line_no}: invalid directive key")
        sections[current_section].append((key, val))

    if not sections:
        raise MalformedScheduleError(f"{label}: unit contains no sections")
    return sections


def _parse_systemd_bool(val: str, *, label: str) -> bool:
    low = val.strip().lower()
    if low in ("true", "yes", "1", "on"):
        return True
    if low in ("false", "no", "0", "off"):
        return False
    raise MalformedScheduleError(f"{label}: invalid systemd boolean value")


def _parse_systemd_environment_values(
    env_lines: Sequence[str], *, job_ref: str
) -> dict[str, str]:
    parsed: dict[str, str] = {}
    safe_job_ref = _opaque_token(job_ref)
    for raw_line in env_lines:
        try:
            tokens = shlex.split(raw_line, posix=True)
        except ValueError as exc:
            raise MalformedScheduleError(
                f"job {safe_job_ref}: malformed Environment= quoting"
            ) from exc
        if not tokens:
            raise MalformedScheduleError(f"job {safe_job_ref}: empty Environment= directive")
        for tok in tokens:
            if "=" not in tok:
                raise MalformedScheduleError(
                    f"job {safe_job_ref}: Environment= entry missing '='"
                )
            k, v = tok.split("=", 1)
            if k in parsed:
                raise DuplicateScheduleError(
                    f"job {safe_job_ref}: duplicate Environment= key {_opaque_token(k)!r}"
                )
            parsed[k] = v
    return parsed


def parse_systemd_user_units(
    *,
    unit_name: str,
    service_text: str,
    timer_text: str | None = None,
    service_source_path: str | None = None,
    timer_source_path: str | None = None,
    target: MigrationTarget | None = None,
    require_source_path: bool = False,
) -> ParsedSystemdJob:
    """Parse and validate a synthetic Linux systemd user timer + service unit pair."""
    if not isinstance(unit_name, str) or not unit_name:
        raise MalformedScheduleError("systemd unit_name must be a non-empty string")
    _check_safe_nfc_text(unit_name, label="systemd unit_name")

    if unit_name.endswith(".timer"):
        unit_stem = unit_name[: -len(".timer")]
        timer_unit_name: str | None = unit_name
        service_unit_name = f"{unit_stem}.service"
    elif unit_name.endswith(".service"):
        unit_stem = unit_name[: -len(".service")]
        service_unit_name = unit_name
        timer_unit_name = f"{unit_stem}.timer" if timer_text is not None else None
    else:
        raise MalformedScheduleError(
            f"systemd unit_name {unit_name!r} must end with '.timer' or '.service'"
        )

    if not SYSTEMD_UNIT_NAME_RE.match(service_unit_name):
        raise MalformedScheduleError(f"invalid systemd service unit name {service_unit_name!r}")
    if timer_unit_name is not None and not SYSTEMD_UNIT_NAME_RE.match(timer_unit_name):
        raise MalformedScheduleError(f"invalid systemd timer unit name {timer_unit_name!r}")
    if (
        service_unit_name in RESERVED_SYSTEMD_UNITS
        or (timer_unit_name is not None and timer_unit_name in RESERVED_SYSTEMD_UNITS)
        or unit_stem in RESERVED_SYSTEMD_UNITS
    ):
        raise PrivilegedScheduleError(
            f"systemd unit {unit_name!r} targets reserved installer-owned scheduler unit"
        )

    src_paths: list[str] = []
    if timer_text is not None or timer_source_path is not None:
        v_tp = _validate_source_path_unprivileged(
            timer_source_path, kind="systemd-timer", target=target, required=require_source_path and timer_text is not None
        )
        if v_tp is not None:
            src_paths.append(v_tp)
    v_sp = _validate_source_path_unprivileged(
        service_source_path, kind="systemd-service", target=target, required=require_source_path
    )
    if v_sp is not None:
        src_paths.append(v_sp)

    svc_sections = parse_systemd_unit_text(service_text, label=service_unit_name)
    if "Service" not in svc_sections:
        raise MalformedScheduleError(f"{service_unit_name}: missing required [Service] section")

    unsupported: list[str] = []
    description: str | None = None

    for sec_name in svc_sections:
        if sec_name not in ("Unit", "Service", "Install"):
            unsupported.append(f"unsupported_service_section:{_opaque_token(sec_name)}")

    for k, v in svc_sections.get("Unit", []):
        if k == "Description":
            description = v
        elif k not in SUPPORTED_SYSTEMD_UNIT_KEYS:
            unsupported.append(f"unsupported_unit_directive:{_opaque_token(k)}")

    # Parse [Service] directives.
    exec_starts: list[str] = []
    env_lines: list[str] = []
    working_dir = "/"
    restart = "no"
    for k, v in svc_sections["Service"]:
        if k in PRIVILEGED_SYSTEMD_SERVICE_KEYS:
            raise PrivilegedScheduleError(
                f"systemd unit {service_unit_name!r}: refused privileged [Service] directive {k!r}"
            )
        if k == "ExecStart":
            exec_starts.append(v)
        elif k == "WorkingDirectory":
            working_dir = _validate_working_dir(
                v, field_name=f"{service_unit_name} WorkingDirectory", for_systemd=True
            )
        elif k == "Environment":
            env_lines.append(v)
        elif k == "EnvironmentFile":
            unsupported.append("environment_file_requires_secretspec_migration")
        elif k == "Restart":
            if v in ALLOWED_SYSTEMD_RESTARTS:
                restart = v
            else:
                unsupported.append(f"unsupported_restart_policy:{_opaque_token(v)}")
        elif k == "Type":
            # F3: Schema v11 `unit.systemd` renders default `simple` only; non-simple types must not silently change semantics.
            if v != "simple":
                unsupported.append(f"unsupported_service_type:{_opaque_token(v)}")
        elif k not in SUPPORTED_SYSTEMD_SERVICE_KEYS:
            unsupported.append(f"unsupported_service_directive:{_opaque_token(k)}")

    # Check Environment= secrets BEFORE anything else (L6 fail-closed; F1 literal env -> not_migrated).
    raw_env = _parse_systemd_environment_values(env_lines, job_ref=service_unit_name) if env_lines else {}
    env_names, env_map, literal_env_feats = _sanitize_env_vars(raw_env, job_ref=service_unit_name)
    unsupported.extend(literal_env_feats)

    if not exec_starts:
        raise MalformedScheduleError(f"{service_unit_name}: missing required [Service] ExecStart=")
    if len(exec_starts) > 1:
        unsupported.append("multiple_exec_start_directives")

    raw_exec = exec_starts[0]
    if not raw_exec:
        raise MalformedScheduleError(f"{service_unit_name}: empty ExecStart=")
    if raw_exec.startswith(("+", "!", "|")):
        raise PrivilegedScheduleError(
            f"systemd unit {service_unit_name!r}: refused privileged ExecStart prefix"
        )
    if raw_exec.startswith(("@", "-", ":")):
        unsupported.append("unsupported_exec_start_prefix")
        raw_exec_clean = raw_exec.lstrip("@-:")
    else:
        raw_exec_clean = raw_exec

    try:
        argv = shlex.split(raw_exec_clean, posix=True)
    except ValueError as exc:
        raise MalformedScheduleError(f"{service_unit_name}: malformed ExecStart quoting") from exc
    if not argv:
        raise MalformedScheduleError(f"{service_unit_name}: ExecStart yielded empty argv")
    _validate_executable_argv0(argv[0], field_name=f"{service_unit_name} ExecStart", for_systemd=True)
    for idx, arg in enumerate(argv[1:], start=1):
        _check_safe_nfc_text(arg, label=f"{service_unit_name} ExecStart[{idx}]")
        if not SYSTEMD_ARG_RE.match(arg):
            unsupported.append("systemd_exec_arg_requires_manual_conversion")
    _check_argv_for_embedded_secrets(argv, job_ref=service_unit_name)

    # Parse [Timer] if supplied.
    on_calendars: list[str] = []
    on_unit_active_sec: str | None = None
    persistent = False
    wanted_by: str | None = None

    if timer_text is not None:
        if timer_unit_name is None:
            timer_unit_name = f"{unit_stem}.timer"
        timer_sections = parse_systemd_unit_text(timer_text, label=timer_unit_name)
        if "Timer" not in timer_sections:
            raise MalformedScheduleError(f"{timer_unit_name}: missing required [Timer] section")
        for sec_name in timer_sections:
            if sec_name not in ("Unit", "Timer", "Install"):
                unsupported.append(f"unsupported_timer_section:{_opaque_token(sec_name)}")
        for k, v in timer_sections.get("Unit", []):
            if k == "Description" and description is None:
                description = v
            elif k not in SUPPORTED_SYSTEMD_UNIT_KEYS:
                unsupported.append(f"unsupported_timer_unit_directive:{_opaque_token(k)}")
        for k, v in timer_sections["Timer"]:
            if k == "OnCalendar":
                if not v:
                    raise MalformedScheduleError(f"{timer_unit_name}: empty OnCalendar=")
                _check_safe_nfc_text(v, label=f"{timer_unit_name} OnCalendar")
                on_calendars.append(v)
            elif k == "OnUnitActiveSec":
                if not v or not SYSTEMD_TIMESPAN_RE.match(v):
                    raise MalformedScheduleError(f"{timer_unit_name}: invalid OnUnitActiveSec timespan")
                on_unit_active_sec = " ".join(v.split())
            elif k == "Persistent":
                persistent = _parse_systemd_bool(v, label=f"{timer_unit_name} Persistent")
            elif k == "Unit":
                if v != service_unit_name:
                    raise MalformedScheduleError(
                        f"{timer_unit_name}: [Timer] Unit={v!r} does not match service unit {service_unit_name!r}"
                    )
            elif k not in SUPPORTED_SYSTEMD_TIMER_KEYS:
                unsupported.append(f"unsupported_timer_directive:{_opaque_token(k)}")
        if not on_calendars and on_unit_active_sec is None and not unsupported:
            raise MalformedScheduleError(
                f"{timer_unit_name}: [Timer] must declare OnCalendar= or OnUnitActiveSec="
            )
        for k, v in timer_sections.get("Install", []):
            if k == "WantedBy":
                if v in PRIVILEGED_SYSTEMD_TARGETS:
                    raise PrivilegedScheduleError(
                        f"systemd unit {timer_unit_name!r}: refused system-level WantedBy={v!r}"
                    )
                if not SYSTEMD_TARGET_RE.match(v):
                    raise MalformedScheduleError(f"{timer_unit_name}: invalid WantedBy target {v!r}")
                wanted_by = v
            elif k not in SUPPORTED_SYSTEMD_INSTALL_KEYS:
                unsupported.append(f"unsupported_install_directive:{_opaque_token(k)}")

    for k, v in svc_sections.get("Install", []):
        if k == "WantedBy":
            if v in PRIVILEGED_SYSTEMD_TARGETS:
                raise PrivilegedScheduleError(
                    f"systemd unit {service_unit_name!r}: refused system-level WantedBy={v!r}"
                )
            if not SYSTEMD_TARGET_RE.match(v):
                raise MalformedScheduleError(f"{service_unit_name}: invalid WantedBy target {v!r}")
            if wanted_by is None:
                wanted_by = v
        elif k not in SUPPORTED_SYSTEMD_INSTALL_KEYS:
            unsupported.append(f"unsupported_install_directive:{_opaque_token(k)}")

    if wanted_by is None:
        unsupported.append("missing_install_wanted_by")
        wanted_by = "timers.target" if timer_unit_name is not None else "default.target"

    if description is not None:
        _check_safe_nfc_text(description, label=f"{service_unit_name} Description")

    return ParsedSystemdJob(
        unit_stem=unit_stem,
        timer_unit=timer_unit_name,
        service_unit=service_unit_name,
        description=description,
        exec_start=tuple(argv),
        working_directory=working_dir,
        on_calendar=tuple(sorted(on_calendars)),
        on_unit_active_sec=on_unit_active_sec,
        persistent=persistent,
        restart=restart,
        wanted_by=wanted_by,
        env_var_names=env_names,
        env_secretspec_map=env_map,
        source_paths=tuple(sorted(src_paths)),
        unsupported_features=tuple(sorted(set(unsupported))),
    )


# ---------------------------------------------------------------------------
# Parser 3: POSIX user crontab (read-only parser)
# ---------------------------------------------------------------------------


_CRON_FIELD_LIMITS: tuple[tuple[str, int, int], ...] = (
    ("minute", 0, 59),
    ("hour", 0, 23),
    ("day_of_month", 1, 31),
    ("month", 1, 12),
    ("day_of_week", 0, 7),
)


def _validate_cron_field(field_text: str, *, field_name: str, lo: int, hi: int, line_no: int) -> str | None:
    """Validate one POSIX 5-field cron component.

    Returns an unsupported-feature tag if it uses a non-portable extension (e.g.
    `L`, `W`, `#`, `?`, or named months/days), `None` if valid portable POSIX,
    or raises `MalformedScheduleError` if syntactically invalid.
    """
    if not field_text:
        raise MalformedScheduleError(f"crontab:{line_no}: empty {field_name} field")
    if CRON_NON_PORTABLE_FIELD_RE.search(field_text):
        # Accept recognizable non-portable cron tokens like MON/JAN/L/W/?/# as unsupported extensions,
        # while rejecting garbage tokens with weird symbols.
        if re.match(r"^[A-Za-z0-9*,/#?-]+\Z", field_text):
            return f"non_portable_cron_field:{field_name}"
        raise MalformedScheduleError(f"crontab:{line_no}: malformed {field_name} field")

    for part in field_text.split(","):
        if not part:
            raise MalformedScheduleError(f"crontab:{line_no}: empty list element in {field_name}")
        m = CRON_NUMERIC_ITEM_RE.match(part)
        if not m:
            raise MalformedScheduleError(f"crontab:{line_no}: invalid {field_name} syntax")
        step_str = m.group(1)
        if step_str is not None:
            step = int(step_str)
            if step <= 0 or step > (hi - lo + 1):
                raise MalformedScheduleError(f"crontab:{line_no}: out-of-range step in {field_name}")
        base = part.split("/", 1)[0]
        if base == "*":
            continue
        if "-" in base:
            a_s, b_s = base.split("-", 1)
            a, b = int(a_s), int(b_s)
            if not (lo <= a <= hi and lo <= b <= hi and a <= b):
                raise MalformedScheduleError(f"crontab:{line_no}: out-of-range interval in {field_name}")
        else:
            v = int(base)
            if not (lo <= v <= hi):
                raise MalformedScheduleError(f"crontab:{line_no}: value out of range in {field_name}")
    return None


def _detect_shell_metacharacters(command: str) -> list[str]:
    """Detect shell pipelines, chains, command substitution, redirects, and glob/var expansions."""
    reasons: list[str] = []
    if "&&" in command:
        reasons.append("shell_and_chain")
    if "||" in command:
        reasons.append("shell_or_chain")
    if re.search(r"(?<!\|)\|(?!\|)", command):
        reasons.append("shell_pipe")
    if ";" in command:
        reasons.append("shell_semicolon")
    if "`" in command:
        reasons.append("shell_backtick_substitution")
    if "$(" in command:
        reasons.append("shell_command_substitution")
    if re.search(r"(?:>>|<<|2>&1|>&|&>|>|<)", command):
        reasons.append("shell_redirect")
    if re.search(r"(?<![>&])&(?![>&])", command):
        reasons.append("shell_background")
    if re.search(r"\$(?!\()[A-Za-z_{]", command):
        reasons.append("shell_variable_expansion")
    if any(ch in command for ch in ("*", "?", "[", "]", "~", "(", ")", "{", "}")):
        reasons.append("shell_glob_or_subshell")
    # Unescaped `%` in Vixie/POSIX crontab is translated to newline stdin.
    if re.search(r"(?<!\\)%", command):
        reasons.append("cron_percent_stdin")
    return sorted(set(reasons))


def _slugify(text: str, *, max_len: int = 32) -> str:
    cleaned = re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")
    if not cleaned or not cleaned[0].isalnum():
        cleaned = f"job-{cleaned}" if cleaned else "job"
    return cleaned[:max_len].rstrip("-") or "job"


def _deterministic_cron_entry_id(prefix: str, schedule_expr: str, command_norm: str) -> str:
    digest = hashlib.sha256(f"{schedule_expr}\n{command_norm}".encode("utf-8")).hexdigest()[:8]
    first_tok = command_norm.split(None, 1)[0] if command_norm.strip() else "cmd"
    cmd_base = _slugify(first_tok.rsplit("/", 1)[-1], max_len=24)
    pfx = _slugify(prefix, max_len=16)
    return f"{pfx}-{cmd_base}-{digest}"


def _find_privileged_cron_executable(cmd_str: str) -> str | None:
    """Detect sudo/su/doas/pkexec at the start of a command or after shell chaining operators."""
    for seg in re.split(r"(?:\|\||&&|[|;&])", cmd_str):
        seg = seg.strip()
        if not seg:
            continue
        first = seg.split(None, 1)[0].strip("'\"")
        base = first.rsplit("/", 1)[-1]
        if base in PRIVILEGED_EXECUTABLES:
            return base
    return None


def parse_crontab(
    crontab_text: str,
    *,
    source_path: str | None = None,
    job_id_prefix: str = "cron",
    target: MigrationTarget | None = None,
    require_source_path: bool = False,
) -> list[ParsedCrontabEntry]:
    """Read-only parser for user POSIX crontab text.

    Portable 5-field schedules with direct commands parse cleanly with
    `unsupported_reason=None` (and are held in `not_migrated` by the Schema v11
    planner until native periodic schedule triggers are supported);
    non-portable extensions (`@reboot`, `L`/`W`/`#`, `%` stdin) and shell
    metacharacters (`|`, `;`, `&&`, `` ` ``, `$(`, redirects, shell wrappers)
    are explicitly flagged with `unsupported_reason` instead of silently dropped.
    """
    if not isinstance(crontab_text, str):
        raise MalformedScheduleError("crontab input must be a string")
    if not isinstance(job_id_prefix, str) or not job_id_prefix:
        raise MalformedScheduleError("crontab job_id_prefix must be a non-empty string")
    raw_bytes = crontab_text.encode("utf-8")
    if len(raw_bytes) > MAX_INPUT_BYTES:
        raise MalformedScheduleError(f"crontab exceeds maximum {MAX_INPUT_BYTES} bytes")
    for ch in crontab_text:
        cp = ord(ch)
        if cp < 0x20 and ch not in ("\n", "\t"):
            raise MalformedScheduleError("crontab contains forbidden control character")
        if cp in (0x7F, 0xFFFE, 0xFFFF):
            raise MalformedScheduleError("crontab contains forbidden noncharacter")

    validated_source = _validate_source_path_unprivileged(
        source_path, kind="crontab", target=target, required=require_source_path
    )

    entries: list[ParsedCrontabEntry] = []
    active_env: dict[str, str] = {}

    for line_no, raw_line in enumerate(crontab_text.splitlines(), start=1):
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue

        # Environment assignment line (KEY=VALUE) in crontab.
        env_match = CRON_ENV_LINE_RE.match(stripped)
        if env_match is not None and not stripped.startswith("@"):
            ek, ev = env_match.group(1), env_match.group(2).strip()
            if len(ev) >= 2 and ev[0] == ev[-1] and ev[0] in ("'", '"'):
                ev = ev[1:-1]
            if ek.upper() == "USER" and canonical_casefold(ev) in FORBIDDEN_HOME_USER_NAMES_FOLDED:
                raise PrivilegedScheduleError(
                    f"crontab:{line_no}: refused privileged USER assignment"
                )
            # Validate secret safety immediately (L6-opaque).
            _sanitize_env_vars({ek: ev}, job_ref=f"crontab-line-{line_no}")
            active_env[ek] = ev
            continue

        # Check raw line for obvious secret shapes (including F5 flag-value pairs) before routing to `not_migrated`.
        raw_toks = stripped.split()
        for t_idx, tok in enumerate(raw_toks):
            if "=" in tok:
                lhs, rhs = tok.split("=", 1)
                if _is_secret_env_key(lhs.lstrip("-")) and rhs and SECRETSPEC_REF_RE.match(rhs) is None:
                    raise EmbeddedSecretError(
                        f"job crontab-line-{line_no}: refused embedded secret-shaped token "
                        "(rule=secret_flag_literal_value)"
                    )
                val_rule = _detect_secret_value_rule(rhs)
                if val_rule is not None:
                    raise EmbeddedSecretError(
                        f"job crontab-line-{line_no}: refused embedded secret-shaped token (rule={val_rule})"
                    )
            else:
                if tok.startswith("-"):
                    flag_clean = tok.lstrip("-")
                    if flag_clean and _is_secret_env_key(flag_clean) and t_idx + 1 < len(raw_toks):
                        nxt = raw_toks[t_idx + 1]
                        if nxt and not nxt.startswith("-") and SECRETSPEC_REF_RE.match(nxt) is None:
                            raise EmbeddedSecretError(
                                f"job crontab-line-{line_no}: refused embedded secret-shaped flag value "
                                "(rule=secret_flag_next_arg_value)"
                            )
                val_rule = _detect_secret_value_rule(tok)
                if val_rule is not None:
                    raise EmbeddedSecretError(
                        f"job crontab-line-{line_no}: refused embedded secret-shaped token (rule={val_rule})"
                    )

        env_names, env_map, _ = _sanitize_env_vars(active_env, job_ref=f"crontab-line-{line_no}")

        # Non-portable Vixie/BSD `@` nicknames (`@reboot`, `@daily`, etc.).
        if stripped.startswith("@"):
            parts = stripped.split(None, 1)
            if len(parts) < 2 or not parts[1].strip():
                raise MalformedScheduleError(f"crontab:{line_no}: '@' schedule missing command")
            macro, cmd_str = parts[0], parts[1].strip()
            if not re.match(r"^@[a-z]+\Z", macro):
                raise MalformedScheduleError(f"crontab:{line_no}: malformed '@' schedule token")
            priv_exe = _find_privileged_cron_executable(cmd_str)
            if priv_exe is not None:
                raise PrivilegedScheduleError(
                    f"crontab:{line_no}: refused privileged escalation command {priv_exe!r}"
                )
            entry_id = _deterministic_cron_entry_id(job_id_prefix, macro, cmd_str)
            shell_feats = _detect_shell_metacharacters(cmd_str)
            feats = tuple(sorted({f"at_macro:{macro}", *shell_feats}))
            entries.append(
                ParsedCrontabEntry(
                    entry_id=entry_id,
                    schedule_expr=macro,
                    command_argv=(),
                    env_var_names=env_names,
                    env_secretspec_map=env_map,
                    source_path=validated_source,
                    unsupported_reason="non_portable_cron_extension",
                    unsupported_features=feats,
                )
            )
            continue

        # Standard 5-field POSIX schedule + command.
        tokens = stripped.split(None, 5)
        if len(tokens) < 6 or not tokens[5].strip():
            raise MalformedScheduleError(
                f"crontab:{line_no}: expected 5 schedule fields followed by a command"
            )
        sched_fields = tokens[:5]
        cmd_str = tokens[5].strip()

        # Refuse 6-field /etc/crontab system-format entries targeting privileged users.
        cmd_head_parts = cmd_str.split(None, 1)
        if (
            len(cmd_head_parts) == 2
            and canonical_casefold(cmd_head_parts[0]) in FORBIDDEN_HOME_USER_NAMES_FOLDED
            and cmd_head_parts[1].lstrip().startswith("/")
        ):
            raise PrivilegedScheduleError(
                f"crontab:{line_no}: refused system-crontab privileged user field {cmd_head_parts[0]!r}"
            )

        unsupported_feats: list[str] = []
        for idx, (fname, lo, hi) in enumerate(_CRON_FIELD_LIMITS):
            ext = _validate_cron_field(sched_fields[idx], field_name=fname, lo=lo, hi=hi, line_no=line_no)
            if ext is not None:
                unsupported_feats.append(ext)

        schedule_expr = " ".join(sched_fields)
        shell_feats = _detect_shell_metacharacters(cmd_str)
        unsupported_feats.extend(shell_feats)

        # Refuse `sudo` / `su` / `doas` / `pkexec` anywhere in the command chain.
        priv_exe = _find_privileged_cron_executable(cmd_str)
        if priv_exe is not None:
            raise PrivilegedScheduleError(
                f"crontab:{line_no}: refused privileged escalation command {priv_exe!r}"
            )

        if unsupported_feats:
            reason = (
                "shell_metacharacters_require_manual_conversion"
                if shell_feats
                else "non_portable_cron_extension"
            )
            entry_id = _deterministic_cron_entry_id(job_id_prefix, schedule_expr, cmd_str)
            entries.append(
                ParsedCrontabEntry(
                    entry_id=entry_id,
                    schedule_expr=schedule_expr,
                    command_argv=(),
                    env_var_names=env_names,
                    env_secretspec_map=env_map,
                    source_path=validated_source,
                    unsupported_reason=reason,
                    unsupported_features=tuple(sorted(set(unsupported_feats))),
                )
            )
            continue

        try:
            argv = shlex.split(cmd_str, posix=True)
        except ValueError as exc:
            raise MalformedScheduleError(f"crontab:{line_no}: malformed command quoting") from exc
        if not argv:
            raise MalformedScheduleError(f"crontab:{line_no}: empty command")

        exe_base = argv[0].rsplit("/", 1)[-1]
        if exe_base in SHELL_EXECUTABLES and "-c" in argv[1:]:
            entry_id = _deterministic_cron_entry_id(job_id_prefix, schedule_expr, cmd_str)
            entries.append(
                ParsedCrontabEntry(
                    entry_id=entry_id,
                    schedule_expr=schedule_expr,
                    command_argv=(),
                    env_var_names=env_names,
                    env_secretspec_map=env_map,
                    source_path=validated_source,
                    unsupported_reason="shell_wrapper_requires_manual_conversion",
                    unsupported_features=(f"shell_wrapper:{exe_base}",),
                )
            )
            continue

        for_systemd = target is not None and target.platform == "linux"
        _validate_executable_argv0(argv[0], field_name=f"crontab:{line_no} command", for_systemd=for_systemd)
        for idx, arg in enumerate(argv[1:], start=1):
            if SERVICE_ARG_FORBIDDEN_RE.search(arg):
                raise UnsafePathError(
                    f"crontab:{line_no}: command arg[{idx}] contains forbidden control characters"
                )
            _check_safe_nfc_text(arg, label=f"crontab:{line_no} command[{idx}]")
            if for_systemd and not SYSTEMD_ARG_RE.match(arg):
                entry_id = _deterministic_cron_entry_id(job_id_prefix, schedule_expr, cmd_str)
                entries.append(
                    ParsedCrontabEntry(
                        entry_id=entry_id,
                        schedule_expr=schedule_expr,
                        command_argv=(),
                        env_var_names=env_names,
                        env_secretspec_map=env_map,
                        source_path=validated_source,
                        unsupported_reason="systemd_exec_arg_requires_manual_conversion",
                        unsupported_features=("systemd_unsafe_arg_charset",),
                    )
                )
                break
        else:
            _check_argv_for_embedded_secrets(argv, job_ref=f"crontab-line-{line_no}")
            canon_cmd = " ".join(argv)
            entry_id = _deterministic_cron_entry_id(job_id_prefix, schedule_expr, canon_cmd)
            entries.append(
                ParsedCrontabEntry(
                    entry_id=entry_id,
                    schedule_expr=schedule_expr,
                    command_argv=tuple(argv),
                    env_var_names=env_names,
                    env_secretspec_map=env_map,
                    source_path=validated_source,
                )
            )

    return entries


# ---------------------------------------------------------------------------
# Stage 12 3-stage single-writer migration planner
# ---------------------------------------------------------------------------


def _derive_service_name(unit_id: str) -> str:
    """Derive a deterministic `common.schema.json#/$defs/identifier` service name."""
    stem = unit_id
    for suffix in (".service", ".timer"):
        if stem.endswith(suffix):
            stem = stem[: -len(suffix)]
            break
    slug = re.sub(r"[^a-z0-9]+", "-", stem.lower()).strip("-")
    if not slug or not slug[0].isalnum():
        slug = f"sched-{slug}" if slug else "sched"
    if len(slug) > MAX_IDENTIFIER_LENGTH:
        digest = hashlib.sha256(unit_id.encode("utf-8")).hexdigest()[:8]
        slug = f"{slug[: MAX_IDENTIFIER_LENGTH - 9].rstrip('-')}-{digest}"
    return slug


def _descriptor_artifact_filename(unit_id: str) -> str:
    safe = re.sub(r"[^A-Za-z0-9._-]+", "-", unit_id).strip(".-") or "schedule"
    return f"{safe}.schedule.json"


def _site_model_domain_coverage(target: MigrationTarget) -> dict[str, Any]:
    desc = f"Stage 12 migrated scheduled jobs for domain {target.domain!r} on host {target.host_id!r}."
    if target.coverage == "comprehensive":
        return {"description": desc, "comprehensive": True}
    return {
        "description": desc,
        "comprehensive": False,
        "opt_out_reason": target.coverage,
    }


def _build_handback_checklist(
    *,
    target: MigrationTarget,
    migrated_unit_ids: list[str],
    not_migrated: list[dict[str, Any]],
    tombstone_file_paths: list[str],
) -> tuple[dict[str, Any], ...]:
    steps: list[dict[str, Any]] = [
        {
            "step": 1,
            "id": "freeze_legacy_writer",
            "stage": "handback-pre-cutover",
            "gate": "N5",
            "description": (
                f"Disable/freeze legacy ade_sched writer for domain {target.domain!r} on host "
                f"{target.host_id!r} before proposing adoption, and confirm no legacy "
                "`launchd-writers.yml` entry still claims any adopted label so two writers never race."
            ),
            "targets": list(migrated_unit_ids),
        },
        {
            "step": 2,
            "id": "verify_doctor_pre_cutover",
            "stage": "handback-pre-cutover",
            "gate": "N5",
            "description": (
                "Run read-only `tendcf-validate doctor` and confirm clean baseline state "
                "(zero `integrity` findings) before staging the Schema v11 adoption release."
            ),
            "targets": [target.host_id],
        },
        {
            "step": 3,
            "id": "commit_capsule_generation",
            "stage": "adopt",
            "gate": "E4",
            "description": (
                f"Apply the emitted `launchd_writers_delta` (assigning `writer: cfengine` per adopted label), "
                f"sign and apply the Schema v11 adoption release for domain {target.domain!r} "
                "(Job A -> Job B + per-change owner consent), commit the "
                "new capsule generation, and verify `tendcf-validate doctor` stays clean across "
                "reconvergence and restart."
            ),
            "targets": list(migrated_unit_ids),
        },
        {
            "step": 4,
            "id": "verify_legacy_writer_quiesced",
            "stage": "handback-post-cutover",
            "gate": "N5",
            "description": (
                "Confirm the legacy ade_sched/cron writer is no longer rewriting or re-bootstrapping "
                "any migrated unit (single-writer handback observed)."
            ),
            "targets": list(migrated_unit_ids),
        },
        {
            "step": 5,
            "id": "issue_separate_retirement_tombstones",
            "stage": "retire",
            "gate": "E4",
            "description": (
                "Issue a SEPARATE signed Schema v11 retirement release containing `retirement_tombstones` "
                "(`state: \"absent\"`) with fresh per-change owner consent to remove distinct retired legacy "
                "unmanaged files (in-place adopted service identities are preserved and never tombstoned)."
            ),
            "targets": sorted(set(tombstone_file_paths)),
        },
    ]
    if not_migrated:
        steps.append(
            {
                "step": 6,
                "id": "resolve_not_migrated_before_comprehensive",
                "stage": "coverage-gate",
                "gate": "E3",
                "description": (
                    f"{len(not_migrated)} legacy schedule(s) require manual conversion before domain "
                    f"{target.domain!r} can promote from `not-yet-migrated` to `comprehensive`."
                ),
                "targets": [item["job_id"] for item in not_migrated],
            }
        )
    else:
        steps.append(
            {
                "step": 6,
                "id": "verify_comprehensive_promotion_readiness",
                "stage": "coverage-gate",
                "gate": "E3",
                "description": (
                    f"Zero unmigrated schedules remain in this batch; after Step 5 retirement completes "
                    f"and `doctor` is clean, domain {target.domain!r} may promote to `comprehensive`."
                ),
                "targets": [target.domain],
            }
        )
    return tuple(steps)


def plan_schedule_migration(
    inputs: Sequence[LegacyScheduleInput],
    target: MigrationTarget,
) -> MigrationPlan:
    """Build a deterministic 3-stage single-writer Stage 12 migration plan.

    Refuses privileged/system schedules, E9 privileged destinations, duplicate
    labels/unit names, traversal/symlinks, embedded secret values, and malformed
    inputs fail-closed. Jobs with periodic schedule triggers that Schema v11
    `service` entries cannot execute (`StartInterval`, `StartCalendarInterval`,
    systemd `.timer`/`OnCalendar`/`OnUnitActiveSec`, and POSIX `crontab`
    5-field schedules) are routed to `not_migrated` instead of silently dropping
    their triggers. In-place adopted service identities are excluded from
    `retirement_tombstones`, and legacy unmanaged files are retired only when
    every job referencing them migrated cleanly. Output is byte-identical
    regardless of input ordering.
    """
    if not isinstance(target, MigrationTarget):
        raise TargetConfigError("target must be a MigrationTarget instance")
    if not inputs:
        raise MalformedScheduleError("migration batch must contain at least one legacy schedule input")
    if len(inputs) > MAX_JOBS_PER_PLAN:
        raise MalformedScheduleError(
            f"migration batch exceeds maximum {MAX_JOBS_PER_PLAN} inputs"
        )

    # Canonical intermediate records keyed for deterministic ordering & duplicate checks.
    migrated_jobs: list[dict[str, Any]] = []
    not_migrated_items: list[dict[str, Any]] = []
    seen_job_ids_folded: set[str] = set()
    seen_service_names: set[str] = set()
    seen_dest_paths_folded: set[str] = set()
    tombstone_files: dict[str, dict[str, str]] = {}
    tombstone_files_folded: set[str] = set()
    retained_legacy_files_folded: set[str] = set()

    def _register_unique_id(raw_id: str, *, context: str) -> None:
        folded = canonical_casefold(raw_id)
        if folded in seen_job_ids_folded:
            raise DuplicateScheduleError(
                f"duplicate schedule identifier {_opaque_token(raw_id)!r} ({context})"
            )
        seen_job_ids_folded.add(folded)

    def _validate_legacy_files(paths: Sequence[str], *, job_ref: str) -> None:
        local_seen: set[str] = set()
        for fp in paths:
            _validate_non_privileged_destination(
                fp, target=target, label=f"legacy_unmanaged_file for {_opaque_token(job_ref)}"
            )
            norm = darwin_norm_key(fp)
            if norm in local_seen:
                raise DuplicateScheduleError(
                    f"duplicate legacy unmanaged retirement file path {fp!r}"
                )
            local_seen.add(norm)

    def _retain_legacy_files(paths: Sequence[str]) -> None:
        for fp in paths:
            retained_legacy_files_folded.add(darwin_norm_key(fp))

    def _register_legacy_files(paths: Sequence[str]) -> None:
        for fp in paths:
            norm = darwin_norm_key(fp)
            if norm in tombstone_files_folded:
                raise DuplicateScheduleError(
                    f"duplicate legacy unmanaged retirement file path {fp!r}"
                )
            tombstone_files_folded.add(norm)
            tombstone_files[fp] = {"state": "absent"}

    for idx, inp in enumerate(inputs):
        if not isinstance(inp, LegacyScheduleInput):
            raise MalformedScheduleError(f"input[{idx}] must be a LegacyScheduleInput instance")

        if inp.kind == "launchd":
            if target.platform != "darwin":
                raise TargetConfigError(
                    f"launchd input[{idx}] is incompatible with target platform {target.platform!r} (expected 'darwin')"
                )
            if inp.plist_bytes is None:
                raise MalformedScheduleError(f"launchd input[{idx}] missing plist_bytes")
            parsed_l = parse_launchd_plist(
                inp.plist_bytes,
                source_path=inp.source_path,
                target=target,
                require_source_path=True,
            )
            _register_unique_id(parsed_l.label, context="launchd")
            _validate_legacy_files(inp.legacy_unmanaged_files, job_ref=parsed_l.label)

            # Schema v11 `unit.launchd` renders only `domain`, `run_at_load`, and `keep_alive`.
            # Any periodic schedule trigger (`StartInterval`, `StartCalendarInterval`) cannot be
            # actuated by Schema v11 `service` entries and must be routed to `not_migrated`
            # rather than silently dropped.
            schedule_unsupported_l: list[str] = []
            if parsed_l.start_interval is not None:
                schedule_unsupported_l.append("uncompilable_schedule_trigger:StartInterval")
            if parsed_l.start_calendar_intervals:
                schedule_unsupported_l.append("uncompilable_schedule_trigger:StartCalendarInterval")
            all_unsupported_l = sorted(set(parsed_l.unsupported_features) | set(schedule_unsupported_l))

            if all_unsupported_l:
                _retain_legacy_files(inp.legacy_unmanaged_files)
                reason_l = (
                    "unsupported_launchd_features"
                    if parsed_l.unsupported_features
                    else "uncompilable_schedule_trigger"
                )
                not_migrated_items.append(
                    {
                        "action_required": "manual_conversion",
                        "job_id": parsed_l.label,
                        "source_kind": "launchd",
                        "source_path": parsed_l.source_path,
                        "unsupported_features": all_unsupported_l,
                        "unsupported_reason": reason_l,
                    }
                )
                continue

            descriptor: dict[str, Any] = {
                "command": list(parsed_l.program_arguments),
                "domain": target.domain,
                "env_var_names": list(parsed_l.env_var_names),
                "host_id": target.host_id,
                "keep_alive": parsed_l.keep_alive,
                "launchd_domain": parsed_l.launchd_domain,
                "platform": target.platform,
                "run_at_load": parsed_l.run_at_load,
                "schedule": {},
                "schema_version": GOAL_FILE_SCHEMA_VERSION,
                "source_kind": "launchd",
                "unit_id": parsed_l.label,
                "working_dir": parsed_l.working_directory,
            }
            if parsed_l.standard_out_path is not None:
                descriptor["standard_out_path"] = parsed_l.standard_out_path
            if parsed_l.standard_error_path is not None:
                descriptor["standard_error_path"] = parsed_l.standard_error_path

            svc_name = _derive_service_name(parsed_l.label)
            if svc_name in seen_service_names:
                raise DuplicateScheduleError(
                    f"derived service name {svc_name!r} collides for launchd label {parsed_l.label!r}"
                )
            seen_service_names.add(svc_name)

            site_service: dict[str, Any] = {
                "bundle": target.effective_bundle,
                "command": list(parsed_l.program_arguments),
                "domain": target.domain,
                "hosts": [target.host_id],
                "launchd": {
                    "domain": parsed_l.launchd_domain,
                    "keep_alive": parsed_l.keep_alive,
                    "label": parsed_l.label,
                    "run_at_load": parsed_l.run_at_load,
                },
                "managed_by": "cfengine",
                "name": svc_name,
                "platform": target.site_platform,
                "runs_as": target.owner,
                "working_dir": parsed_l.working_directory,
            }
            goal_service: dict[str, Any] = {
                "bundle": target.effective_bundle,
                "command": list(parsed_l.program_arguments),
                "run_as": target.owner,
                "state": "present",
                "unit": {
                    "launchd": {
                        "domain": parsed_l.launchd_domain,
                        "keep_alive": parsed_l.keep_alive,
                        "run_at_load": parsed_l.run_at_load,
                    }
                },
                "working_dir": parsed_l.working_directory,
            }
            if parsed_l.env_secretspec_map:
                site_service["env"] = dict(parsed_l.env_secretspec_map)
                goal_service["env"] = dict(parsed_l.env_secretspec_map)

            # In-place adoption preserves `parsed_l.label` as the active service identity;
            # never emit a `state: "absent"` service tombstone for an adopted service.
            _register_legacy_files(inp.legacy_unmanaged_files)
            migrated_jobs.append(
                {
                    "unit_id": parsed_l.label,
                    "service_name": svc_name,
                    "descriptor": descriptor,
                    "site_service": site_service,
                    "goal_service": goal_service,
                }
            )

        elif inp.kind == "systemd":
            if target.platform != "linux":
                raise TargetConfigError(
                    f"systemd input[{idx}] is incompatible with target platform {target.platform!r} (expected 'linux')"
                )
            if inp.unit_name is None or inp.service_text is None:
                raise MalformedScheduleError(
                    f"systemd input[{idx}] requires unit_name and service_text"
                )
            parsed_s = parse_systemd_user_units(
                unit_name=inp.unit_name,
                service_text=inp.service_text,
                timer_text=inp.timer_text,
                service_source_path=inp.service_source_path or inp.source_path,
                timer_source_path=inp.timer_source_path,
                target=target,
                require_source_path=True,
            )
            _register_unique_id(parsed_s.service_unit, context="systemd-service")
            if parsed_s.timer_unit is not None:
                _register_unique_id(parsed_s.timer_unit, context="systemd-timer")
            _validate_legacy_files(inp.legacy_unmanaged_files, job_ref=parsed_s.service_unit)

            # F3: Schema v11 has no user-scope systemd manager channel yet (`user_scope_v11_linux_gated`),
            # and timer triggers / non-simple types / static units cannot be faithfully actuated as
            # system-level `unit.systemd` entries. Route every systemd user unit to `not_migrated`.
            schedule_unsupported_s: list[str] = ["systemd_user_scope_channel_unavailable"]
            if parsed_s.timer_unit is not None:
                schedule_unsupported_s.append("uncompilable_schedule_trigger:systemd_timer")
            if parsed_s.on_calendar:
                schedule_unsupported_s.append("uncompilable_schedule_trigger:OnCalendar")
            if parsed_s.on_unit_active_sec is not None:
                schedule_unsupported_s.append("uncompilable_schedule_trigger:OnUnitActiveSec")
            all_unsupported_s = sorted(set(parsed_s.unsupported_features) | set(schedule_unsupported_s))

            _retain_legacy_files(inp.legacy_unmanaged_files)
            if parsed_s.timer_unit is not None or parsed_s.on_calendar or parsed_s.on_unit_active_sec is not None:
                reason_s = (
                    "unsupported_systemd_features"
                    if parsed_s.unsupported_features
                    else "uncompilable_schedule_trigger"
                )
            elif parsed_s.unsupported_features:
                reason_s = "unsupported_systemd_features"
            else:
                reason_s = "systemd_user_scope_channel_unavailable"
            not_migrated_items.append(
                {
                    "action_required": "manual_conversion",
                    "job_id": parsed_s.timer_unit or parsed_s.service_unit,
                    "source_kind": "systemd",
                    "source_path": parsed_s.source_paths[0] if parsed_s.source_paths else None,
                    "unsupported_features": all_unsupported_s,
                    "unsupported_reason": reason_s,
                }
            )
            continue

        elif inp.kind == "crontab":
            if inp.crontab_text is None:
                raise MalformedScheduleError(f"crontab input[{idx}] missing crontab_text")
            parsed_cron_list = parse_crontab(
                inp.crontab_text,
                source_path=inp.source_path,
                job_id_prefix=inp.job_id_prefix or "cron",
                target=target,
                require_source_path=True,
            )
            if not parsed_cron_list:
                raise MalformedScheduleError(f"crontab input[{idx}] contains no schedule entries")
            _validate_legacy_files(
                inp.legacy_unmanaged_files, job_ref=inp.job_id_prefix or f"crontab-{idx}"
            )
            # Schema v11 `service` entries have no executable periodic cron trigger; retain every
            # crontab entry in `not_migrated` and never retire legacy crontab files while any
            # contained entry remains unmigrated.
            _retain_legacy_files(inp.legacy_unmanaged_files)

            for centry in parsed_cron_list:
                _register_unique_id(centry.entry_id, context="crontab")
                if centry.unsupported_reason is not None:
                    not_migrated_items.append(
                        {
                            "action_required": "manual_conversion",
                            "job_id": centry.entry_id,
                            "source_kind": "crontab",
                            "source_path": centry.source_path,
                            "unsupported_features": list(centry.unsupported_features),
                            "unsupported_reason": centry.unsupported_reason,
                        }
                    )
                    continue

                not_migrated_items.append(
                    {
                        "action_required": "manual_conversion",
                        "job_id": centry.entry_id,
                        "source_kind": "crontab",
                        "source_path": centry.source_path,
                        "unsupported_features": ["uncompilable_schedule_trigger:cron_5field"],
                        "unsupported_reason": "uncompilable_schedule_trigger",
                    }
                )
        else:
            raise MalformedScheduleError(
                f"input[{idx}]: unsupported legacy schedule kind {_opaque_token(inp.kind)!r}"
            )

    # Coverage honesty: refuse `comprehensive` if any schedule remains unmigrated.
    if target.coverage == "comprehensive" and not_migrated_items:
        raise TargetConfigError(
            f"cannot declare coverage='comprehensive' for domain {target.domain!r} while "
            f"{len(not_migrated_items)} schedule(s) remain in not_migrated"
        )

    # Order-independent retirement safety invariant:
    # Never tombstone any legacy file still referenced by any unmigrated job.
    for fp in list(tombstone_files):
        norm = darwin_norm_key(fp)
        if norm in retained_legacy_files_folded:
            del tombstone_files[fp]
            tombstone_files_folded.discard(norm)

    # Canonical deterministic sorting across all migrated and unmigrated entries.
    migrated_jobs.sort(key=lambda item: item["unit_id"].encode("utf-8"))
    not_migrated_items.sort(
        key=lambda item: (
            item["source_kind"],
            item["job_id"],
            item["unsupported_reason"],
        )
    )

    blobs: dict[str, bytes] = {}
    v11_file_entries: dict[str, dict[str, Any]] = {}
    user_scope_site_files: list[dict[str, Any]] = []
    services_site_list: list[dict[str, Any]] = []
    goal_service_entries: dict[str, dict[str, Any]] = {}
    unit_descriptors: dict[str, dict[str, Any]] = {}

    for item in migrated_jobs:
        unit_id: str = item["unit_id"]
        descriptor_doc: dict[str, Any] = item["descriptor"]
        desc_bytes = bytes(rfc8785.dumps(descriptor_doc))
        if len(desc_bytes) > MAX_FILE_BLOB_BYTES:
            raise MalformedScheduleError(f"descriptor for {unit_id!r} exceeds 16 MiB v11 blob cap")
        desc_hex = hashlib.sha256(desc_bytes).hexdigest()
        desc_sha = f"sha256:{desc_hex}"
        blob_rel = f"targets/blobs/sha256-{desc_hex}"
        if blob_rel in blobs and blobs[blob_rel] != desc_bytes:
            raise DuplicateScheduleError(f"content-addressed blob collision on {blob_rel}")
        blobs[blob_rel] = desc_bytes

        filename = _descriptor_artifact_filename(unit_id)
        artifact_abs = f"{target.dest_root_abs}/{filename}"
        _validate_non_privileged_destination(
            artifact_abs, target=target, label=f"descriptor destination for {unit_id!r}"
        )
        norm_dest = darwin_norm_key(artifact_abs)
        if norm_dest in seen_dest_paths_folded:
            raise DuplicateScheduleError(
                f"duplicate destination path {artifact_abs!r} (case-folded collision)"
            )
        if norm_dest in tombstone_files_folded:
            raise DuplicateScheduleError(
                f"adopted descriptor destination {artifact_abs!r} collides with legacy_unmanaged_files tombstone"
            )
        seen_dest_paths_folded.add(norm_dest)

        v11_file_entries[artifact_abs] = {
            "bundle": target.effective_bundle,
            "conflict_policy": target.conflict_policy,
            "content": {
                "blob": {
                    "sha256": desc_sha,
                    "size_bytes": len(desc_bytes),
                }
            },
            "group": target.group,
            "mode": target.mode,
            "owner": target.owner,
            "state": "present",
        }
        user_scope_site_files.append(
            {
                "bundle": target.effective_bundle,
                "conflict_policy": target.conflict_policy,
                "domain": target.domain,
                "group": target.group,
                "hosts": [target.host_id],
                "mode": target.mode,
                "owner": target.owner,
                "path": artifact_abs,
                "platforms": [target.site_platform],
                "source": f"schedules/{target.domain}/{filename}",
                "state": "present",
            }
        )
        services_site_list.append(item["site_service"])
        goal_service_entries[unit_id] = item["goal_service"]
        unit_descriptors[unit_id] = {
            "artifact_path": artifact_abs,
            "blob_target": blob_rel,
            "descriptor": descriptor_doc,
            "sha256": desc_sha,
            "size_bytes": len(desc_bytes),
        }

    # Sort all emitted maps deterministically by UTF-8 key order.
    v11_file_entries = dict(sorted(v11_file_entries.items(), key=lambda kv: kv[0].encode("utf-8")))
    goal_service_entries = dict(sorted(goal_service_entries.items(), key=lambda kv: kv[0].encode("utf-8")))
    unit_descriptors = dict(sorted(unit_descriptors.items(), key=lambda kv: kv[0].encode("utf-8")))
    user_scope_site_files.sort(key=lambda rec: rec["path"].encode("utf-8"))
    services_site_list.sort(key=lambda rec: rec["name"].encode("utf-8"))

    domain_cov_site = _site_model_domain_coverage(target)
    bundle_meta = {
        "description": f"Stage 12 migrated schedule bundle for {target.domain!r}.",
        "domain": target.domain,
    }

    user_scope_site_model: dict[str, Any] = {
        "bundles": {target.effective_bundle: bundle_meta},
        "contract_version": 1,
        "domains": {target.domain: domain_cov_site},
        "files": user_scope_site_files,
    }
    services_site_model: dict[str, Any] = {
        "bundles": {target.effective_bundle: bundle_meta},
        "contract_version": 4,
        "domains": {target.domain: domain_cov_site},
        "services": services_site_list,
    }

    user_scope_domain: dict[str, Any] = {}
    if v11_file_entries:
        user_scope_domain[target.domain] = {
            "coverage": target.coverage,
            "entries": {
                "file": v11_file_entries,
            },
        }

    # F6 / N2: Emit explicit `launchd-writers.yml` contract_version=2 fragment for adopted
    # Darwin labels so N5 single-writer handback is schema-valid alongside checklist Steps 1 and 3.
    # Note: exact labels under an existing site prefix still require operator merge review.
    launchd_writers_delta: dict[str, Any] = {
        "advisory_legacy_writer_must_not_cover": True,
        "contract_version": 2,
        "domain": dict(domain_cov_site),
        "writers": [
            {
                "label": uid,
                "writer": "cfengine",
            }
            for uid in sorted(goal_service_entries, key=lambda s: s.encode("utf-8"))
        ]
        if target.platform == "darwin"
        else [],
    }

    adopt_entries: dict[str, Any] = {
        "launchd_writers_delta": launchd_writers_delta,
        "service_goal_entries": goal_service_entries,
        "services_site_model": services_site_model,
        "unit_descriptors": unit_descriptors,
        "user_scope_domain": user_scope_domain,
        "user_scope_site_model": user_scope_site_model,
        "user_scope_v11_linux_gated": target.platform == "linux",
    }

    tombstone_entries: dict[str, Any] = {}
    if tombstone_files:
        tombstone_entries["file"] = dict(
            sorted(tombstone_files.items(), key=lambda kv: kv[0].encode("utf-8"))
        )

    retirement_tombstones: dict[str, Any] = {
        "domain": target.domain,
        "entries": tombstone_entries,
        "schema_version": GOAL_FILE_SCHEMA_VERSION,
        "separate_signed_release_required": True,
    }

    checklist = _build_handback_checklist(
        target=target,
        migrated_unit_ids=[item["unit_id"] for item in migrated_jobs],
        not_migrated=not_migrated_items,
        tombstone_file_paths=sorted(tombstone_files),
    )

    body_for_hash = {
        "adopt_entries": adopt_entries,
        "legacy_handback_checklist": list(checklist),
        "not_migrated": not_migrated_items,
        "plan_version": PLAN_SCHEMA_VERSION,
        "retirement_tombstones": retirement_tombstones,
        "schema_version": GOAL_FILE_SCHEMA_VERSION,
        "target": {
            "bundle": target.effective_bundle,
            "coverage": target.coverage,
            "domain": target.domain,
            "group": target.group,
            "host_id": target.host_id,
            "owner": target.owner,
            "platform": target.platform,
            "site_platform": target.site_platform,
            "supervisor": target.supervisor,
            "user_home": target.user_home,
            "user_home_rel_root": target.user_home_rel_root,
        },
    }
    plan_sha = f"sha256:{hashlib.sha256(bytes(rfc8785.dumps(body_for_hash))).hexdigest()}"

    return MigrationPlan(
        plan_version=PLAN_SCHEMA_VERSION,
        schema_version=GOAL_FILE_SCHEMA_VERSION,
        host_id=target.host_id,
        platform=target.platform,
        site_platform=target.site_platform,
        supervisor=target.supervisor,
        domain=target.domain,
        bundle=target.effective_bundle,
        owner=target.owner,
        group=target.group,
        user_home=target.user_home,
        user_home_rel_root=target.user_home_rel_root,
        coverage=target.coverage,
        adopt_entries=adopt_entries,
        not_migrated=tuple(not_migrated_items),
        legacy_handback_checklist=checklist,
        retirement_tombstones=retirement_tombstones,
        blobs=dict(sorted(blobs.items())),
        plan_sha256=plan_sha,
    )


# ---------------------------------------------------------------------------
# Safe bounded file I/O (O_NOFOLLOW, regular-file only, zero symlinks)
# ---------------------------------------------------------------------------


def _read_regular_file_bounded(path: Path, *, max_bytes: int = MAX_INPUT_BYTES, label: str) -> bytes:
    if not isinstance(path, Path):
        path = Path(path)
    raw_str = os.fspath(path)
    if not raw_str or "\x00" in raw_str:
        raise UnsafePathError(f"{label}: empty or NUL path")
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    try:
        fd = os.open(raw_str, flags)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise UnsafePathError(f"{label}: refused symlink input file") from exc
        raise MalformedScheduleError(f"{label}: cannot open input file ({exc.strerror or type(exc).__name__})") from exc
    try:
        fst = os.fstat(fd)
        if not stat.S_ISREG(fst.st_mode):
            raise UnsafePathError(f"{label}: input must be a regular file")
        if fst.st_size > max_bytes:
            raise MalformedScheduleError(f"{label}: input file exceeds {max_bytes} bytes")
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise MalformedScheduleError(f"{label}: input file grew past {max_bytes} bytes")
            chunks.append(chunk)
        return b"".join(chunks)
    except OSError as exc:
        raise MalformedScheduleError(f"{label}: cannot read input file ({exc.strerror or type(exc).__name__})") from exc
    finally:
        os.close(fd)


class _UniqueKeySafeLoader(yaml.SafeLoader):
    """YAML SafeLoader that refuses duplicate mapping keys fail-closed."""


def _construct_unique_mapping(
    loader: _UniqueKeySafeLoader, node: yaml.MappingNode, deep: bool = False
) -> dict[Any, Any]:
    mapping: dict[Any, Any] = {}
    for key_node, value_node in node.value:
        key = loader.construct_object(key_node, deep=deep)
        if not isinstance(key, str):
            raise MalformedScheduleError("manifest mapping keys must be strings")
        if key in mapping:
            raise DuplicateScheduleError(f"duplicate manifest key {_opaque_token(key)!r}")
        mapping[key] = loader.construct_object(value_node, deep=deep)
    return mapping


_UniqueKeySafeLoader.add_constructor(
    yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _construct_unique_mapping
)


def _json_unique_pairs_hook(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise DuplicateScheduleError(f"duplicate JSON key {_opaque_token(k)!r}")
        out[k] = v
    return out


def _reject_json_constant(token: str) -> Any:
    raise MalformedScheduleError(f"manifest contains forbidden JSON constant {token!r}")


def _optional_str_field(entry: Mapping[str, Any], key: str, *, idx: int) -> str | None:
    val = entry.get(key)
    if val is not None and not isinstance(val, str):
        raise MalformedScheduleError(f"manifest jobs[{idx}].{key} must be a string or null")
    return val


def load_batch_manifest(path: Path) -> list[LegacyScheduleInput]:
    """Load a synthetic JSON or YAML batch manifest of legacy schedule inputs (`O_NOFOLLOW`)."""
    raw = _read_regular_file_bounded(path, label="manifest")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise MalformedScheduleError("manifest is not valid UTF-8") from exc
    suffix = path.suffix.lower()
    if suffix == ".json":
        try:
            doc = json.loads(
                text,
                object_pairs_hook=_json_unique_pairs_hook,
                parse_constant=_reject_json_constant,
            )
        except SchedMigrateError:
            raise
        except (json.JSONDecodeError, ValueError, RecursionError) as exc:
            raise MalformedScheduleError(f"invalid JSON manifest: {type(exc).__name__}") from exc
    elif suffix in (".yml", ".yaml"):
        try:
            doc = yaml.load(text, Loader=_UniqueKeySafeLoader)
        except SchedMigrateError:
            raise
        except (yaml.YAMLError, ValueError, RecursionError) as exc:
            raise MalformedScheduleError(f"invalid YAML manifest: {type(exc).__name__}") from exc
    else:
        raise MalformedScheduleError("manifest must have .json, .yml, or .yaml extension")

    if not isinstance(doc, dict) or not isinstance(doc.get("jobs"), list):
        raise MalformedScheduleError("manifest must be a mapping containing a 'jobs' list")

    out: list[LegacyScheduleInput] = []
    for idx, entry in enumerate(doc["jobs"]):
        if not isinstance(entry, dict):
            raise MalformedScheduleError(f"manifest jobs[{idx}] must be a mapping")
        kind = entry.get("kind")
        if not isinstance(kind, str):
            raise MalformedScheduleError(f"manifest jobs[{idx}] missing string 'kind'")
        legacy_files_raw = entry.get("legacy_unmanaged_files") or []
        if not isinstance(legacy_files_raw, list) or not all(isinstance(p, str) for p in legacy_files_raw):
            raise MalformedScheduleError(f"manifest jobs[{idx}].legacy_unmanaged_files must be a list of strings")

        plist_bytes: bytes | None = None
        if "plist_xml" in entry and entry["plist_xml"] is not None:
            if not isinstance(entry["plist_xml"], str):
                raise MalformedScheduleError(f"manifest jobs[{idx}].plist_xml must be a string")
            plist_bytes = entry["plist_xml"].encode("utf-8")

        out.append(
            LegacyScheduleInput(
                kind=kind,
                source_path=_optional_str_field(entry, "source_path", idx=idx),
                plist_bytes=plist_bytes,
                unit_name=_optional_str_field(entry, "unit_name", idx=idx),
                timer_text=_optional_str_field(entry, "timer_text", idx=idx),
                service_text=_optional_str_field(entry, "service_text", idx=idx),
                timer_source_path=_optional_str_field(entry, "timer_source_path", idx=idx),
                service_source_path=_optional_str_field(entry, "service_source_path", idx=idx),
                crontab_text=_optional_str_field(entry, "crontab_text", idx=idx),
                job_id_prefix=_optional_str_field(entry, "job_id_prefix", idx=idx),
                legacy_unmanaged_files=tuple(legacy_files_raw),
            )
        )
    return out


# ---------------------------------------------------------------------------
# Self-contained CLI (`python -m tendcf.sched_migrate plan ...`)
# ---------------------------------------------------------------------------


class _StoreOnce(argparse.Action):
    """Fail closed if a single-value CLI flag is repeated with a conflicting value."""

    def __call__(
        self,
        parser: argparse.ArgumentParser,
        namespace: argparse.Namespace,
        values: Any,
        option_string: str | None = None,
    ) -> None:
        previous = getattr(namespace, self.dest, None)
        if previous is not None and previous != values:
            parser.error(f"argument {option_string}: conflicting values {previous!r} and {values!r}")
        setattr(namespace, self.dest, values)


def _cmd_plan(args: argparse.Namespace) -> int:
    try:
        target = MigrationTarget(
            host_id=args.host_id,
            platform=args.platform,
            domain=args.domain,
            user_home_rel_root=args.user_home_rel_root,
            owner=args.owner,
            group=args.group,
            user_home=args.user_home,
            bundle=args.bundle,
            mode=args.mode if args.mode is not None else DEFAULT_MODE,
            conflict_policy=(
                args.conflict_policy if args.conflict_policy is not None else DEFAULT_CONFLICT_POLICY
            ),
            coverage=args.coverage if args.coverage is not None else DEFAULT_COVERAGE,
        )

        inputs: list[LegacyScheduleInput] = []
        for plist_path_str in args.launchd_plist:
            # F2: Validate pre-open absolute path (without resolving symlinks) so LaunchDaemons/system paths
            # are refused fail-closed even before opening, and propagate real source_path into the planner.
            abs_plist = os.path.abspath(plist_path_str)
            _validate_source_path_unprivileged(abs_plist, kind="launchd", target=target, required=True)
            p = Path(plist_path_str)
            raw = _read_regular_file_bounded(p, label="launchd-plist")
            inputs.append(LegacyScheduleInput(kind="launchd", source_path=abs_plist, plist_bytes=raw))

        for pair_spec in args.systemd_pair:
            if ":" not in pair_spec:
                raise MalformedScheduleError(
                    "--systemd-pair requires 'TIMER_PATH:SERVICE_PATH'"
                )
            timer_p_str, svc_p_str = pair_spec.split(":", 1)
            abs_timer = os.path.abspath(timer_p_str)
            abs_svc = os.path.abspath(svc_p_str)
            _validate_source_path_unprivileged(abs_timer, kind="systemd-timer", target=target, required=True)
            _validate_source_path_unprivileged(abs_svc, kind="systemd-service", target=target, required=True)
            timer_p = Path(timer_p_str)
            svc_p = Path(svc_p_str)
            timer_raw = _read_regular_file_bounded(timer_p, label="systemd-timer")
            svc_raw = _read_regular_file_bounded(svc_p, label="systemd-service")
            try:
                timer_txt = timer_raw.decode("utf-8")
                svc_txt = svc_raw.decode("utf-8")
            except UnicodeDecodeError as exc:
                raise MalformedScheduleError("systemd unit file is not valid UTF-8") from exc
            inputs.append(
                LegacyScheduleInput(
                    kind="systemd",
                    unit_name=timer_p.name,
                    timer_text=timer_txt,
                    service_text=svc_txt,
                    timer_source_path=abs_timer,
                    service_source_path=abs_svc,
                )
            )

        for cron_path_str in args.crontab:
            abs_cron = os.path.abspath(cron_path_str)
            _validate_source_path_unprivileged(abs_cron, kind="crontab", target=target, required=True)
            p = Path(cron_path_str)
            raw = _read_regular_file_bounded(p, label="crontab")
            try:
                cron_txt = raw.decode("utf-8")
            except UnicodeDecodeError as exc:
                raise MalformedScheduleError("crontab file is not valid UTF-8") from exc
            inputs.append(LegacyScheduleInput(kind="crontab", source_path=abs_cron, crontab_text=cron_txt))

        for manifest_path_str in args.manifest:
            inputs.extend(load_batch_manifest(Path(manifest_path_str)))

        plan = plan_schedule_migration(inputs, target)

        if args.out_dir is not None:
            if not args.out_dir:
                raise UnsafePathError("--out-dir must not be empty")
            with PinnedOutputDir(Path(args.out_dir)) as pinned:
                pinned.write_rel("migration-plan.json", plan.to_json().encode("utf-8"), mode=0o644)
                pinned.write_rel(
                    "launchd-writers-delta.json",
                    (
                        json.dumps(
                            plan.adopt_entries["launchd_writers_delta"],
                            indent=2,
                            sort_keys=True,
                            ensure_ascii=False,
                        )
                        + "\n"
                    ).encode("utf-8"),
                    mode=0o644,
                )
                pinned.write_rel(
                    "services-site-model.json",
                    (
                        json.dumps(
                            plan.adopt_entries["services_site_model"],
                            indent=2,
                            sort_keys=True,
                            ensure_ascii=False,
                        )
                        + "\n"
                    ).encode("utf-8"),
                    mode=0o644,
                )
                pinned.write_rel(
                    "user-scope-site-model.json",
                    (
                        json.dumps(
                            plan.adopt_entries["user_scope_site_model"],
                            indent=2,
                            sort_keys=True,
                            ensure_ascii=False,
                        )
                        + "\n"
                    ).encode("utf-8"),
                    mode=0o644,
                )
                pinned.write_rel(
                    "retirement-tombstones.json",
                    (
                        json.dumps(
                            plan.retirement_tombstones,
                            indent=2,
                            sort_keys=True,
                            ensure_ascii=False,
                        )
                        + "\n"
                    ).encode("utf-8"),
                    mode=0o644,
                )
                for blob_rel, blob_bytes in sorted(plan.blobs.items()):
                    pinned.write_rel(blob_rel, blob_bytes, mode=0o644)
                pinned.verify_root_unchanged()
    except SchedMigrateError as exc:
        print(f"sched_migrate plan: ERROR [{exc.code}]: {exc}", file=sys.stderr)
        return 2
    except (RecursionError, ValueError) as exc:
        print(f"sched_migrate plan: ERROR [malformed_schedule]: {type(exc).__name__}", file=sys.stderr)
        return 2
    except OSError as exc:
        print(f"sched_migrate plan: ERROR [io_error]: {exc.strerror or type(exc).__name__}", file=sys.stderr)
        return 2

    sys.stdout.write(plan.to_json(compact=args.compact))
    if args.compact:
        sys.stdout.write("\n")
    return 0


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m tendcf.sched_migrate",
        description=(
            "Offline deterministic Stage 12 legacy scheduled-job migration and "
            "retirement planner (launchd, systemd user units, POSIX crontab)."
        ),
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_plan = sub.add_parser("plan", help="generate a 3-stage single-writer migration plan")
    p_plan.add_argument("--host-id", dest="host_id", action=_StoreOnce, required=True, help="target host_id")
    p_plan.add_argument(
        "--platform",
        action=_StoreOnce,
        required=True,
        choices=sorted(ALLOWED_PLATFORMS),
        help="target platform (darwin | linux)",
    )
    p_plan.add_argument("--domain", action=_StoreOnce, required=True, help="target Site Model domain id")
    p_plan.add_argument(
        "--user-home-rel-root",
        dest="user_home_rel_root",
        action=_StoreOnce,
        required=True,
        help="non-privileged relative path under user home for capsule descriptors",
    )
    p_plan.add_argument("--owner", action=_StoreOnce, required=True, help="target POSIX owner username")
    p_plan.add_argument("--group", action=_StoreOnce, required=True, help="target POSIX group name")
    p_plan.add_argument(
        "--user-home",
        dest="user_home",
        action=_StoreOnce,
        required=True,
        help="canonical user home (/Users/<owner> or /home/<owner>)",
    )
    p_plan.add_argument("--bundle", action=_StoreOnce, default=None, help="optional bundle identifier")
    p_plan.add_argument("--mode", action=_StoreOnce, default=None, help=f"file mode (default: {DEFAULT_MODE})")
    p_plan.add_argument(
        "--conflict-policy",
        dest="conflict_policy",
        action=_StoreOnce,
        default=None,
        help=f"v11 conflict_policy (default: {DEFAULT_CONFLICT_POLICY})",
    )
    p_plan.add_argument(
        "--coverage",
        action=_StoreOnce,
        default=None,
        help=f"domain coverage (default: {DEFAULT_COVERAGE})",
    )
    p_plan.add_argument(
        "--launchd-plist",
        dest="launchd_plist",
        action="append",
        default=[],
        help="path to a synthetic launchd XML plist file (repeatable)",
    )
    p_plan.add_argument(
        "--systemd-pair",
        dest="systemd_pair",
        action="append",
        default=[],
        help="TIMER_PATH:SERVICE_PATH pair of synthetic systemd user units (repeatable)",
    )
    p_plan.add_argument(
        "--crontab",
        dest="crontab",
        action="append",
        default=[],
        help="path to a synthetic POSIX user crontab file (repeatable)",
    )
    p_plan.add_argument(
        "--manifest",
        dest="manifest",
        action="append",
        default=[],
        help="path to a synthetic JSON/YAML batch manifest (repeatable)",
    )
    p_plan.add_argument(
        "--out-dir",
        dest="out_dir",
        action=_StoreOnce,
        default=None,
        help="optional output directory for plan, Site Model docs, tombstones, and blobs",
    )
    p_plan.add_argument(
        "--compact",
        action="store_true",
        help="emit canonical RFC 8785 compact JSON to stdout",
    )
    p_plan.set_defaults(func=_cmd_plan)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
