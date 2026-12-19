#!/usr/bin/env python3
"""Pure-stdlib `mise --locked` device verifier and read-only `doctor` drift check (frdminc/tendcf#167).

Runs under `python3 -I -S -B -W error` with zero third-party packages and zero imports
from `compiler/`, `plugins/`, or `contrib/` (D46 structural device boundary).

Implements Issue #167 Acceptance Criteria 2, 3, and 4 on target hosts:
  1. Read-only `doctor` verification (`verify_toolchain_state`):
     - Pins the toolchain root directory from `/` with `O_NOFOLLOW | O_DIRECTORY`,
       enumerates the pinned directory FD to refuse any unverified sibling config,
       hook, or version-override file (`mise.local.toml`, `.mise.toml`, `conf.d/`,
       `.tool-versions`, etc.), and reads `config.toml` / `mise.toml` and `mise.lock`
       via retained `O_NOFOLLOW | O_NONBLOCK` regular-file descriptors with post-read
       identity, metadata, directory-inventory, and reread revalidation.
     - Refuses symlinks, FIFOs/devices/directories, hardlinked config/lock files,
       group/world-writable toolchain roots, world-writable files/parents, special
       mode bits, oversized files (>16 MiB), path traversal, unresolved Darwin
       aliases, and E9 privileged home path floor intersections.
     - Verifies exact SHA-256 content digests (and optional `size_bytes`) against
       caller-provided digests or a caller-verified Schema v11 Goal File (note:
       this standalone verifier does NOT verify TUF/Ed25519 signatures on a
       `--goal-file`; the caller must pass an already-verified Goal File) and parses
       both files with stdlib `tomllib` to enforce `[settings]` `locked = true` &
       `lockfile = true`, allowed backends (`core:`, `aqua:`, `github:`, `vfox:`),
       exact pinned versions (zero floating specs), canonical lock keys, HTTPS-only
       FQDN URLs, and lowercase `sha256:<64-hex>` checksums.
     - Optionally inspects live installed tools via `mise ls --current --json`
       with `MISE_OFFLINE=1`, a clean allowlisted environment, and an ephemeral
       `0o700` scratch directory for writable state/cache/data/system-config/cwd
       (no persistent writes outside the ephemeral scratch dir; read-only behavior
       against the operator's `MISE_INSTALLS_DIR`/`MISE_PLUGINS_DIR` relies on
       upstream `mise ls`; inspection verifies installed version strings and active
       status, not installed binary content digests). Fails closed on missing
       `installed`/`active` booleans, malformed JSON, or non-zero `mise` exit.
     - Emits a structured report with `status` in `{"clean", "needs-reconverge", "integrity"}`
       and `halt_status` aligned with `schema/doctor-report.schema.json` (`None` iff
       clean; else `"needs-reconverge"` or `"integrity"`), leaking zero host secrets.
  2. Locked convergence runner (`run_mise_install_locked`):
     - Pre-verifies `mise.toml` + `mise.lock` digests/sizes/directory-inventory/integrity
       AND validates the explicit absolute `mise` executable before spawning anything
       (fails closed with zero subprocess calls on any pre-check failure).
     - Invokes exact `[mise_bin, "install", "--locked"]` (never `mise bootstrap`,
       never `--yes`, never unlocking) from an empty ephemeral scratch `cwd` with a
       minimal allowlisted environment (`MISE_LOCKED=1`, `MISE_PARANOID=1`,
       `MISE_GLOBAL_CONFIG_FILE=<cfg>`, `MISE_TRUSTED_CONFIG_PATHS=<cfg>`,
       `MISE_CEILING_PATHS=<root>`, isolated empty `MISE_CONFIG_DIR` and
       `MISE_SYSTEM_CONFIG_DIR`/`MISE_SYSTEM_CONFIG_FILE`, zero inherited host
       secrets) and bounded timeout killing the process group (`SIGKILL`) on timeout
       or output overflow. Note: because `mise` reopens the config by path, a
       same-user swap-and-restore during execution is bounded by the same-user
       threat model and caught by pre/post verification when persistent.
     - Supports `dry_run=True` (runs full pre-verification and reports planned
       command without spawning `mise` or mutating disk).
     - Post-verifies `mise.toml` and `mise.lock` digests, sizes, directory inventory,
       and integrity after `mise install --locked`, failing closed on any drift or tampering.
"""

from __future__ import annotations

import argparse
import contextlib
import errno
import hashlib
import hmac
import importlib.util
import json
import math
import os
import re
import selectors
import signal
import stat
import subprocess
import sys
import tempfile
import time
import tomllib
import unicodedata
from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, NoReturn
from urllib.parse import urlsplit


class ToolchainCheckError(ValueError):
    """Base fail-closed error for device-side `mise` toolchain checks."""

    def __init__(self, message: str, *, code: str = "toolchain_check_error") -> None:
        super().__init__(message)
        self.code = code
        self.detail = message


class ToolchainCheckUsageError(ToolchainCheckError):
    """Raised on invalid caller/CLI arguments or unreadable expected-digest inputs (exit 2)."""

    def __init__(self, message: str, *, code: str = "invalid_arguments") -> None:
        super().__init__(message, code=code)


def _load_sibling_contract() -> Any:
    module_name = "_toolchain_mise_v11_contract"
    existing = sys.modules.get(module_name)
    if existing is not None:
        return existing
    path = Path(__file__).resolve().with_name("v11_contract.py")
    try:
        st = os.lstat(os.fspath(path))
    except OSError as exc:
        raise ToolchainCheckError(
            f"missing sibling contract module at {path}: {exc}", code="missing_sibling"
        ) from exc
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise ToolchainCheckError(
            f"sibling contract module {path} must be a regular non-symlink file",
            code="missing_sibling",
        )
    spec = importlib.util.spec_from_file_location(module_name, path)
    if spec is None or spec.loader is None:
        raise ToolchainCheckError(f"cannot load sibling contract module {path}", code="missing_sibling")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = mod
    try:
        spec.loader.exec_module(mod)
    except BaseException:
        sys.modules.pop(module_name, None)
        raise
    return mod


_V11C = _load_sibling_contract()

DEFAULT_DOMAIN = "toolchains"
DEFAULT_TOOLCHAIN_ROOT_REL = ".config/mise"
DEFAULT_CONFIG_FILENAME = "config.toml"
DEFAULT_LOCK_FILENAME = "mise.lock"
DEFAULT_SAFE_PATH = "/usr/local/bin:/usr/bin:/bin"
DEFAULT_INSPECT_TIMEOUT_SECONDS = 30.0
DEFAULT_INSTALL_TIMEOUT_SECONDS = 300.0
MAX_TIMEOUT_SECONDS = 3600.0

MAX_FILE_BLOB_BYTES: int = int(_V11C.MAX_FILE_BLOB_BYTES)  # 16 MiB
MAX_GOAL_FILE_BYTES: int = 16 * 1024 * 1024
MAX_CMD_OUTPUT_BYTES: int = 4 * 1024 * 1024
MAX_DETAIL_CHARS: int = 300
_MAX_URL_LENGTH: int = 2048

SUPPORTED_BACKENDS: frozenset[str] = frozenset({"core", "aqua", "github", "vfox"})

_CORE_TOOL_ALIASES: Mapping[str, str] = {
    "nodejs": "node",
    "golang": "go",
    "dotnet-core": "dotnet",
}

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

_ALLOWED_EXTRA_XDG_KEYS: frozenset[str] = frozenset(
    {
        "XDG_CONFIG_HOME",
        "XDG_DATA_HOME",
        "XDG_CACHE_HOME",
        "XDG_STATE_HOME",
        "TMPDIR",
    }
)

HOME_PRIVILEGED_RELPATHS_FOLDED: tuple[str, ...] = tuple(_V11C.HOME_PRIVILEGED_RELPATHS_FOLDED)
SYSTEM_VALIDATOR_STATE_PATHS_FOLDED: tuple[str, ...] = tuple(_V11C.SYSTEM_VALIDATOR_STATE_PATHS_FOLDED)
HOME_ROOT_ANCESTORS_FOLDED: frozenset[str] = frozenset(_V11C.HOME_ROOT_ANCESTORS_FOLDED)
_HOME_USER_RE = _V11C.HOME_USER_RE
_EMBEDDED_TRUST_LITERAL_RE = _V11C.EMBEDDED_TRUST_LITERAL_RE

_SEGMENT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z")
_SHA256_PREFIXED_RE = re.compile(r"^sha256:([0-9a-f]{64})\Z")
_SHA256_BARE_RE = re.compile(r"^([0-9a-f]{64})\Z")
_PINNED_VERSION_RE = re.compile(
    r"^v?[0-9]+(?:\.[0-9]+){2,3}"
    r"(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?"
    r"(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?\Z"
)
_HOSTNAME_LABEL_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\Z")
_SINGLE_FILENAME_RE = re.compile(r"^[^/\u0000-\u001f\u007f\ufffe\uffff]{1,255}\Z")

_O_DIR_NOFOLLOW = (
    os.O_RDONLY
    | getattr(os, "O_DIRECTORY", 0)
    | getattr(os, "O_NOFOLLOW", 0)
    | getattr(os, "O_CLOEXEC", 0)
)
_O_FILE_NOFOLLOW = (
    os.O_RDONLY
    | getattr(os, "O_NOFOLLOW", 0)
    | getattr(os, "O_NONBLOCK", 0)
    | getattr(os, "O_CLOEXEC", 0)
)

# Codes that represent live drift on an intact host state (resolvable by re-converging).
# Every other finding code — including any unknown code — fails closed as `"integrity"`.
RECONVERGE_FINDING_CODES: frozenset[str] = frozenset(
    {
        "missing_toolchain_root",
        "missing_config_file",
        "missing_lock_file",
        "tool_not_installed",
        "tool_version_drift",
        "tool_not_active",
        "unexpected_extra_tool",
    }
)


# ---------------------------------------------------------------------------
# Data models
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ToolchainFinding:
    """One typed finding emitted by read-only `doctor` or `converge`."""

    code: str
    severity: str  # "needs-reconverge" | "integrity"
    detail: str
    path: str | None = None
    tool: str | None = None

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "code": self.code,
            "severity": self.severity,
            "detail": _sanitize_detail(self.detail),
        }
        if self.path is not None:
            out["path"] = self.path
        if self.tool is not None:
            out["tool"] = self.tool
        return out


@dataclass(frozen=True)
class CommandResult:
    """Bounded result of a single subprocess invocation."""

    argv: tuple[str, ...]
    returncode: int | None
    stdout: str
    stderr: str
    timed_out: bool = False
    error: str | None = None


RunCmdFn = Callable[[Sequence[str], str, Mapping[str, str], float], CommandResult]


@dataclass(frozen=True)
class ToolchainDoctorReport:
    """Structured read-only `doctor` report for a host's `mise` toolchain state."""

    status: str  # "clean" | "needs-reconverge" | "integrity"
    halt_status: str | None  # None | "needs-reconverge" | "integrity"
    ok: bool
    toolchain_root: str
    config_path: str
    lock_path: str
    expected_config_sha256: str
    expected_lock_sha256: str
    observed_config_sha256: str | None
    observed_lock_sha256: str | None
    expected_tools: Mapping[str, str]
    observed_tools: Mapping[str, tuple[str, ...]] | None
    live_inspection: str  # "disabled" | "verified" | "drifted" | "failed" | "skipped_unverified_files"
    findings: tuple[ToolchainFinding, ...]

    def to_dict(self) -> dict[str, Any]:
        observed_tools_dict: dict[str, list[str]] | None = None
        if self.observed_tools is not None:
            observed_tools_dict = {k: list(v) for k, v in sorted(self.observed_tools.items())}
        return {
            "status": self.status,
            "halt_status": self.halt_status,
            "ok": self.ok,
            "toolchain_root": self.toolchain_root,
            "config_path": self.config_path,
            "lock_path": self.lock_path,
            "expected_config_sha256": self.expected_config_sha256,
            "expected_lock_sha256": self.expected_lock_sha256,
            "observed_config_sha256": self.observed_config_sha256,
            "observed_lock_sha256": self.observed_lock_sha256,
            "expected_tools": dict(sorted(self.expected_tools.items())),
            "observed_tools": observed_tools_dict,
            "live_inspection": self.live_inspection,
            "finding_count": len(self.findings),
            "findings": [f.to_dict() for f in self.findings],
        }


@dataclass(frozen=True)
class ToolchainConvergeReport:
    """Structured report for `run_mise_install_locked`."""

    status: str  # "converged" | "dry-run" | "refused" | "failed" | "integrity"
    halt_status: str | None  # None | "needs-reconverge" | "integrity"
    ok: bool
    dry_run: bool
    invoked: bool
    planned_argv: tuple[str, ...]
    toolchain_root: str
    config_path: str
    lock_path: str
    pre_check: ToolchainDoctorReport
    post_check: ToolchainDoctorReport | None
    command_returncode: int | None
    command_timed_out: bool
    findings: tuple[ToolchainFinding, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "halt_status": self.halt_status,
            "ok": self.ok,
            "dry_run": self.dry_run,
            "invoked": self.invoked,
            "planned_argv": list(self.planned_argv),
            "toolchain_root": self.toolchain_root,
            "config_path": self.config_path,
            "lock_path": self.lock_path,
            "pre_check": self.pre_check.to_dict(),
            "post_check": self.post_check.to_dict() if self.post_check is not None else None,
            "command_returncode": self.command_returncode,
            "command_timed_out": self.command_timed_out,
            "finding_count": len(self.findings),
            "findings": [f.to_dict() for f in self.findings],
        }


# ---------------------------------------------------------------------------
# Primitive validators (fail closed, exact parity with toolchain_mise & v11)
# ---------------------------------------------------------------------------


def _is_exact_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _canonical_casefold(text: str) -> str:
    return unicodedata.normalize("NFC", unicodedata.normalize("NFD", text).casefold())


def _sanitize_detail(text: str, *, max_chars: int = MAX_DETAIL_CHARS) -> str:
    """Strip control characters and bound diagnostic detail length."""
    cleaned = "".join(ch if (0x20 <= ord(ch) <= 0x7E or ord(ch) >= 0xA0) else " " for ch in str(text))
    cleaned = " ".join(cleaned.split())
    if len(cleaned) > max_chars:
        return cleaned[: max_chars - 3] + "..."
    return cleaned


def _finding(
    code: str,
    detail: str,
    *,
    path: str | None = None,
    tool: str | None = None,
) -> ToolchainFinding:
    severity = "needs-reconverge" if code in RECONVERGE_FINDING_CODES else "integrity"
    return ToolchainFinding(code=code, severity=severity, detail=_sanitize_detail(detail), path=path, tool=tool)


def _classify_findings(findings: Sequence[ToolchainFinding]) -> tuple[str, str | None, bool]:
    """Return `(status, halt_status, ok)` obeying fail-closed severity precedence."""
    if not findings:
        return "clean", None, True
    for item in findings:
        if item.severity != "needs-reconverge" or item.code not in RECONVERGE_FINDING_CODES:
            return "integrity", "integrity", False
    return "needs-reconverge", "needs-reconverge", False


def _check_safe_nfc_repertoire(text: str, *, label: str) -> str | None:
    if "\x00" in text:
        return f"{label}: contains NUL byte"
    unsafe = _V11C.find_unsafe_path_char(text)
    if unsafe is not None:
        return f"{label}: contains disallowed codepoint {unsafe}"
    if unicodedata.normalize("NFC", text) != text:
        return f"{label}: string {text!r} is not NFC-normalized"
    return None


def canonicalize_sha256(digest: Any, *, label: str = "sha256") -> str:
    """Validate and canonicalize a SHA-256 digest to `sha256:<64-lowercase-hex>`."""
    if not isinstance(digest, str) or not digest:
        raise ToolchainCheckUsageError(f"{label}: missing or non-string SHA-256 digest", code="invalid_digest")
    m = _SHA256_PREFIXED_RE.match(digest)
    if m is not None:
        return f"sha256:{m.group(1)}"
    m_bare = _SHA256_BARE_RE.match(digest)
    if m_bare is not None:
        return f"sha256:{m_bare.group(1)}"
    raise ToolchainCheckUsageError(
        f"{label}: invalid SHA-256 digest {digest!r} "
        "(expected 'sha256:<64-lowercase-hex>' or 64-char lowercase hex)",
        code="invalid_digest",
    )


def canonicalize_platform(platform: Any, *, label: str = "platform") -> str:
    """Validate and canonicalize a platform name to mise's canonical `mise.lock` platform key."""
    if not isinstance(platform, str) or not platform:
        raise ToolchainCheckUsageError(f"{label}: platform must be a non-empty string", code="invalid_platform")
    err = _check_safe_nfc_repertoire(platform, label=label)
    if err is not None:
        raise ToolchainCheckUsageError(err, code="invalid_platform")
    if platform not in ALLOWED_PLATFORMS:
        raise ToolchainCheckUsageError(
            f"{label}: unsupported platform {platform!r}; allowed: {sorted(ALLOWED_PLATFORMS)}",
            code="invalid_platform",
        )
    return _PLATFORM_CANONICAL_GROUP[platform]


def _validate_timeout(timeout_seconds: Any, *, label: str = "timeout_seconds") -> float:
    if isinstance(timeout_seconds, bool) or not isinstance(timeout_seconds, (int, float)):
        raise ToolchainCheckUsageError(f"{label}: must be a finite positive number", code="invalid_timeout")
    val = float(timeout_seconds)
    if not math.isfinite(val) or val <= 0.0 or val > MAX_TIMEOUT_SECONDS:
        raise ToolchainCheckUsageError(
            f"{label}: must be in (0, {MAX_TIMEOUT_SECONDS}] (got {timeout_seconds!r})",
            code="invalid_timeout",
        )
    return val


def _rel_hits_home_floor(rel_folded: str) -> bool:
    if not rel_folded:
        return True
    for hrel in HOME_PRIVILEGED_RELPATHS_FOLDED:
        if rel_folded == hrel or rel_folded.startswith(hrel + "/") or hrel.startswith(rel_folded + "/"):
            return True
    return False


def _path_hits_privileged_floor(abs_path: str) -> str | None:
    """Return an error message iff `abs_path` intersects system validator state or E9 home floor."""
    norm = _V11C.darwin_norm_key(abs_path)
    if norm in HOME_ROOT_ANCESTORS_FOLDED:
        return f"path {abs_path!r} is a system/home root ancestor"
    for sp in SYSTEM_VALIDATOR_STATE_PATHS_FOLDED:
        if norm == sp or norm.startswith(sp + "/") or sp.startswith(norm + "/"):
            return f"path {abs_path!r} intersects validator state path {sp!r}"
    m = _HOME_USER_RE.match(norm)
    if m is not None:
        rel = m.group(2) or ""
        if _rel_hits_home_floor(rel):
            return f"path {abs_path!r} intersects validator-held privileged home path floor (E9)"
    return None


def _validate_abs_path_arg(raw: str | Path, *, label: str, enforce_privileged_floor: bool = False) -> str:
    if not isinstance(raw, (str, Path)):
        raise ToolchainCheckUsageError(f"{label}: path must be str or Path", code="invalid_path")
    text = os.fspath(raw)
    if not isinstance(text, str) or not text:
        raise ToolchainCheckUsageError(f"{label}: path must not be empty", code="invalid_path")
    if "\x00" in text or "\\" in text:
        raise ToolchainCheckUsageError(f"{label}: path {text!r} contains NUL or backslash", code="invalid_path")
    if not text.startswith("/") or text == "/":
        raise ToolchainCheckUsageError(
            f"{label}: path {text!r} must be a non-root absolute POSIX path", code="invalid_path"
        )
    if text.endswith("/") or "//" in text:
        raise ToolchainCheckUsageError(
            f"{label}: path {text!r} must be canonical (no trailing or duplicate '/')", code="invalid_path"
        )
    rep_err = _check_safe_nfc_repertoire(text, label=label)
    if rep_err is not None:
        raise ToolchainCheckUsageError(rep_err, code="invalid_path")
    segs = text[1:].split("/")
    if any(not s or s in (".", "..") for s in segs):
        raise ToolchainCheckUsageError(
            f"{label}: path {text!r} contains '.' or '..' traversal segment", code="invalid_path"
        )
    if _V11C.is_darwin_unresolved_alias(text):
        raise ToolchainCheckUsageError(
            f"{label}: path {text!r} uses an unresolved Darwin alias prefix", code="invalid_path"
        )
    if enforce_privileged_floor:
        floor_err = _path_hits_privileged_floor(text)
        if floor_err is not None:
            raise ToolchainCheckUsageError(floor_err, code="privileged_path_refused")
    return text


def _validate_rel_root_arg(rel: str, *, label: str = "toolchain_root_rel") -> str:
    if not isinstance(rel, str) or not rel:
        raise ToolchainCheckUsageError(f"{label}: must be a non-empty relative path", code="invalid_path")
    if "\x00" in rel or "\\" in rel or rel.startswith("/") or rel.endswith("/") or "//" in rel:
        raise ToolchainCheckUsageError(f"{label}: invalid relative path {rel!r}", code="invalid_path")
    rep_err = _check_safe_nfc_repertoire(rel, label=label)
    if rep_err is not None:
        raise ToolchainCheckUsageError(rep_err, code="invalid_path")
    segs = rel.split("/")
    if any(not s or s in (".", "..") for s in segs):
        raise ToolchainCheckUsageError(f"{label}: traversal segment in {rel!r}", code="invalid_path")
    if _rel_hits_home_floor(_canonical_casefold(rel)):
        raise ToolchainCheckUsageError(
            f"{label}: {rel!r} intersects validator-held privileged home path floor (E9)",
            code="privileged_path_refused",
        )
    return rel


def _validate_single_filename(filename: Any, *, label: str) -> str:
    if not isinstance(filename, str) or not filename or filename in (".", ".."):
        raise ToolchainCheckUsageError(f"{label}: invalid filename {filename!r}", code="invalid_filename")
    if not _SINGLE_FILENAME_RE.match(filename) or "\\" in filename:
        raise ToolchainCheckUsageError(
            f"{label}: filename {filename!r} contains path separators or disallowed chars",
            code="invalid_filename",
        )
    rep_err = _check_safe_nfc_repertoire(filename, label=label)
    if rep_err is not None:
        raise ToolchainCheckUsageError(rep_err, code="invalid_filename")
    if _EMBEDDED_TRUST_LITERAL_RE.search(filename):
        raise ToolchainCheckUsageError(
            f"{label}: filename {filename!r} embeds a trust literal", code="invalid_filename"
        )
    return filename


def _validate_safe_path_env(path_env: str) -> str:
    if not isinstance(path_env, str) or not path_env:
        raise ToolchainCheckUsageError("safe_path must be a non-empty PATH string", code="invalid_env")
    if "\x00" in path_env or any(ord(c) < 0x20 or ord(c) == 0x7F for c in path_env):
        raise ToolchainCheckUsageError("safe_path contains control characters", code="invalid_env")
    entries = path_env.split(":")
    for entry in entries:
        if not entry or not entry.startswith("/") or any(s in (".", "..") for s in entry.split("/")):
            raise ToolchainCheckUsageError(
                f"safe_path entry {entry!r} must be a canonical absolute directory", code="invalid_env"
            )
    return path_env


def _validate_tool_spec(spec: Any, *, label: str) -> tuple[str, str, str] | tuple[None, None, str]:
    """Validate `<backend>:<package>` against the 4 allowed backends (`core`, `aqua`, `github`, `vfox`).

    Returns `(canonical_spec, backend, package)` on success, or `(None, None, error_message)` on failure.
    """
    if not isinstance(spec, str) or not spec:
        return None, None, f"{label}: tool specification must be a non-empty string"
    rep_err = _check_safe_nfc_repertoire(spec, label=label)
    if rep_err is not None:
        return None, None, rep_err
    if any(ch.isspace() for ch in spec):
        return None, None, f"{label}: tool specification {spec!r} must not contain whitespace"
    if _EMBEDDED_TRUST_LITERAL_RE.search(spec):
        return None, None, f"{label}: tool specification {spec!r} embeds a trust literal"
    if ":" not in spec:
        return (
            None,
            None,
            f"{label}: tool {spec!r} must declare an explicit backend prefix "
            f"({', '.join(f'{b}:' for b in sorted(SUPPORTED_BACKENDS))})",
        )
    backend, package = spec.split(":", 1)
    if backend not in SUPPORTED_BACKENDS:
        return (
            None,
            None,
            f"{label}: unsupported backend {backend!r} in {spec!r}; allowed: {sorted(SUPPORTED_BACKENDS)}",
        )
    if not package or ":" in package or "\\" in package:
        return None, None, f"{label}: malformed package identifier {package!r} in {spec!r}"
    parts = package.split("/")
    if any(not p or p in (".", "..") or not _SEGMENT_RE.match(p) for p in parts):
        return None, None, f"{label}: invalid package segments in {spec!r}"
    if backend == "core":
        if len(parts) != 1:
            return None, None, f"{label}: 'core:' tool {spec!r} must be a single name (no '/')"
        alias_target = _CORE_TOOL_ALIASES.get(package.lower())
        if alias_target is not None:
            return f"core:{alias_target}", backend, alias_target
    if backend == "aqua" and not (2 <= len(parts) <= 4):
        return None, None, f"{label}: 'aqua:' tool {spec!r} must be '<owner>/<repo>' or '<owner>/<repo>/<subpath>'"
    if backend == "github" and len(parts) != 2:
        return None, None, f"{label}: 'github:' tool {spec!r} must be '<owner>/<repo>'"
    if backend == "vfox" and not (1 <= len(parts) <= 2):
        return None, None, f"{label}: 'vfox:' tool {spec!r} must be '<plugin>' or '<owner>/<repo>'"
    return spec, backend, package


def _canonical_lock_tool_key(spec: str, backend: str, package: str) -> str:
    if backend == "core":
        return package
    return spec


def _validate_pinned_version(version: Any, *, label: str) -> str | None:
    """Return error message if `version` is not an exact pinned version, else None."""
    if not isinstance(version, str) or not version:
        return f"{label}: version must be a non-empty string"
    rep_err = _check_safe_nfc_repertoire(version, label=label)
    if rep_err is not None:
        return rep_err
    if len(version) > 128:
        return f"{label}: version {version!r} exceeds 128 characters"
    if any(ch.isspace() for ch in version):
        return f"{label}: version {version!r} must not contain whitespace"
    if version.lower() in _FLOATING_VERSION_WORDS:
        return f"{label}: floating version keyword {version!r} is forbidden"
    if ":" in version:
        return f"{label}: dynamic/prefixed version spec {version!r} is forbidden"
    if any(ch in version for ch in "*^~><=,&|?[](){}$`';\"\\"):
        return f"{label}: range/wildcard version spec {version!r} is forbidden"
    if not _PINNED_VERSION_RE.match(version):
        return (
            f"{label}: version {version!r} is not an exact pinned version "
            "(requires at least MAJOR.MINOR.PATCH, e.g. '1.2.3')"
        )
    if "-" in version:
        prerelease = version.split("-", 1)[1].split("+", 1)[0]
        for tok in re.split(r"[.-]", prerelease.lower()):
            if tok in ("latest", "lts", "stable", "nightly", "canary", "rolling", "head"):
                return f"{label}: version {version!r} contains floating pre-release token {tok!r}"
    return None


def _validate_artifact_url(url: Any, *, label: str) -> str | None:
    """Return error message if `url` is not a safe HTTPS-only FQDN resource URL, else None."""
    if not isinstance(url, str) or not url:
        return f"{label}: artifact URL must be a non-empty string"
    if len(url) > _MAX_URL_LENGTH:
        return f"{label}: artifact URL exceeds {_MAX_URL_LENGTH} characters"
    rep_err = _check_safe_nfc_repertoire(url, label=label)
    if rep_err is not None:
        return rep_err
    if any(ch.isspace() for ch in url) or "\\" in url:
        return f"{label}: artifact URL contains whitespace or backslash"
    if not url.startswith("https://"):
        return f"{label}: artifact URL {url!r} must use lowercase 'https://'"
    try:
        parsed = urlsplit(url)
    except ValueError as exc:
        return f"{label}: malformed artifact URL: {exc}"
    if parsed.scheme != "https":
        return f"{label}: artifact URL must use 'https://' (got {parsed.scheme!r})"
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        return f"{label}: artifact URL must not embed credentials"
    if parsed.fragment:
        return f"{label}: artifact URL must not include a '#' fragment"
    try:
        port = parsed.port
    except ValueError as exc:
        return f"{label}: artifact URL has invalid port: {exc}"
    if port is not None and not (1 <= port <= 65535):
        return f"{label}: artifact URL port {port} out of range"
    hostname = parsed.hostname
    if not hostname or len(hostname) > 253:
        return f"{label}: artifact URL has missing or invalid hostname"
    host_labels = hostname.split(".")
    if len(host_labels) < 2 or any(not _HOSTNAME_LABEL_RE.match(lbl) for lbl in host_labels):
        return f"{label}: artifact URL hostname {hostname!r} must be a valid FQDN"
    if not parsed.path or not parsed.path.startswith("/") or parsed.path == "/":
        return f"{label}: artifact URL must have a non-root resource path"
    path_segs = parsed.path.split("/")[1:]
    if any(seg in (".", "..") for seg in path_segs):
        return f"{label}: artifact URL contains dot-segment path traversal"
    return None


# ---------------------------------------------------------------------------
# Pinned O_NOFOLLOW filesystem readers & mode checks (strictly read-only)
# ---------------------------------------------------------------------------


def _stat_fingerprint(st: os.stat_result) -> tuple[int, int, int, int, int]:
    return (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns)


def _check_ancestor_dir_mode(st: os.stat_result, path_desc: str, *, is_leaf_root: bool) -> ToolchainFinding | None:
    mode = stat.S_IMODE(st.st_mode)
    if is_leaf_root:
        if mode & 0o022:
            return _finding(
                "unsafe_directory_mode",
                f"toolchain root {path_desc!r} is group- or world-writable (mode {oct(mode)})",
                path=path_desc,
            )
        if mode & 0o6000:
            return _finding(
                "unsafe_directory_mode",
                f"toolchain root {path_desc!r} has setuid/setgid bits (mode {oct(mode)})",
                path=path_desc,
            )
        return None

    # Strict ancestor above toolchain root: reject world-writable directories EXCEPT
    # standard root-owned sticky directories like `/tmp` or `/var/tmp` (`0o1777`, uid 0).
    if mode & 0o002:
        is_root_sticky = bool(mode & stat.S_ISVTX) and st.st_uid == 0
        if not is_root_sticky:
            return _finding(
                "unsafe_parent_mode",
                f"ancestor directory {path_desc!r} is world-writable (mode {oct(mode)}, uid={st.st_uid})",
                path=path_desc,
            )
    return None


def _open_pinned_dir_nofollow(
    abs_dir: str,
    *,
    check_leaf_root_mode: bool = True,
) -> tuple[int | None, tuple[int, int] | None, ToolchainFinding | None, bool]:
    """Walk `abs_dir` from `/` using `O_NOFOLLOW | O_DIRECTORY` on every component.

    Returns `(dir_fd, (st_dev, st_ino), finding, missing)`.
    """
    parts = tuple(p for p in abs_dir.split("/") if p)
    open_fds: list[int] = []
    try:
        try:
            cur_fd = os.open("/", _O_DIR_NOFOLLOW)
        except OSError as exc:
            return None, None, _finding("io_error", f"cannot open '/': {exc}", path="/"), False
        open_fds.append(cur_fd)

        cur_path = ""
        last_idx = len(parts) - 1
        for idx, comp in enumerate(parts):
            cur_path = f"{cur_path}/{comp}"
            try:
                nxt_fd = os.open(comp, _O_DIR_NOFOLLOW, dir_fd=cur_fd)
            except FileNotFoundError:
                return None, None, None, True
            except OSError as exc:
                if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                    return (
                        None,
                        None,
                        _finding(
                            "symlink_refused",
                            f"refused symlink or non-directory component {cur_path!r}",
                            path=cur_path,
                        ),
                        False,
                    )
                return (
                    None,
                    None,
                    _finding("io_error", f"cannot open directory {cur_path!r}: {exc}", path=cur_path),
                    False,
                )
            open_fds.append(nxt_fd)
            cur_fd = nxt_fd

            try:
                fst = os.fstat(cur_fd)
            except OSError as exc:
                return (
                    None,
                    None,
                    _finding("io_error", f"cannot stat directory {cur_path!r}: {exc}", path=cur_path),
                    False,
                )
            if not stat.S_ISDIR(fst.st_mode):
                return (
                    None,
                    None,
                    _finding("non_directory", f"{cur_path!r} is not a directory", path=cur_path),
                    False,
                )
            is_leaf = check_leaf_root_mode and (idx == last_idx)
            mode_finding = _check_ancestor_dir_mode(fst, cur_path, is_leaf_root=is_leaf)
            if mode_finding is not None:
                return None, None, mode_finding, False

        try:
            final_st = os.fstat(cur_fd)
        except OSError as exc:
            return (
                None,
                None,
                _finding("io_error", f"cannot stat directory {abs_dir!r}: {exc}", path=abs_dir),
                False,
            )
        open_fds.pop()  # Transfer ownership of final dir_fd to caller.
        return cur_fd, (final_st.st_dev, final_st.st_ino), None, False
    finally:
        for fd in reversed(open_fds):
            try:
                os.close(fd)
            except OSError:
                pass


def _read_all_from_fd(
    leaf_fd: int,
    leaf_path: str,
    *,
    max_bytes: int,
) -> tuple[bytes | None, ToolchainFinding | None]:
    chunks: list[bytes] = []
    total = 0
    while True:
        chunk = os.read(leaf_fd, 65536)
        if not chunk:
            break
        total += len(chunk)
        if total > max_bytes:
            return (
                None,
                _finding(
                    "size_cap_exceeded",
                    f"file {leaf_path!r} grew past maximum {max_bytes} bytes while reading",
                    path=leaf_path,
                ),
            )
        chunks.append(chunk)
    return b"".join(chunks), None


def _open_and_read_regular_leaf_in_dir(
    dir_fd: int,
    leaf: str,
    leaf_path: str,
    *,
    missing_code: str,
    max_bytes: int = MAX_FILE_BLOB_BYTES,
) -> tuple[int | None, bytes | None, tuple[int, int, int, int, int] | None, ToolchainFinding | None]:
    """Open and read regular file `leaf` in pinned `dir_fd`, retaining `leaf_fd` on success."""
    try:
        leaf_fd = os.open(leaf, _O_FILE_NOFOLLOW, dir_fd=dir_fd)
    except FileNotFoundError:
        return (
            None,
            None,
            None,
            _finding(missing_code, f"required toolchain file {leaf_path!r} is missing", path=leaf_path),
        )
    except OSError as exc:
        if exc.errno in (errno.ELOOP, getattr(errno, "EMLINK", errno.ELOOP)):
            return (
                None,
                None,
                None,
                _finding("symlink_refused", f"refused symlink file {leaf_path!r}", path=leaf_path),
            )
        return (
            None,
            None,
            None,
            _finding("io_error", f"cannot open file {leaf_path!r}: {exc}", path=leaf_path),
        )

    keep_open = False
    try:
        fst = os.fstat(leaf_fd)
        if not stat.S_ISREG(fst.st_mode):
            return (
                None,
                None,
                None,
                _finding("non_regular_file", f"refused non-regular file {leaf_path!r}", path=leaf_path),
            )
        if fst.st_nlink != 1:
            return (
                None,
                None,
                None,
                _finding(
                    "hardlinked_file",
                    f"refused hardlinked toolchain file {leaf_path!r} (st_nlink={fst.st_nlink})",
                    path=leaf_path,
                ),
            )
        mode = stat.S_IMODE(fst.st_mode)
        if mode & 0o002:
            return (
                None,
                None,
                None,
                _finding(
                    "unsafe_file_mode",
                    f"toolchain file {leaf_path!r} is world-writable (mode {oct(mode)})",
                    path=leaf_path,
                ),
            )
        if mode & 0o7000:
            return (
                None,
                None,
                None,
                _finding(
                    "unsafe_file_mode",
                    f"toolchain file {leaf_path!r} has special mode bits (mode {oct(mode)})",
                    path=leaf_path,
                ),
            )
        if fst.st_size > max_bytes:
            return (
                None,
                None,
                None,
                _finding(
                    "size_cap_exceeded",
                    f"file {leaf_path!r} ({fst.st_size} bytes) exceeds {max_bytes}-byte cap",
                    path=leaf_path,
                ),
            )
        data, read_finding = _read_all_from_fd(leaf_fd, leaf_path, max_bytes=max_bytes)
        if read_finding is not None or data is None:
            return None, None, None, read_finding
        fst_end = os.fstat(leaf_fd)
        fp_start = _stat_fingerprint(fst)
        if _stat_fingerprint(fst_end) != fp_start or len(data) != fst.st_size:
            return (
                None,
                None,
                None,
                _finding(
                    "concurrent_modification",
                    f"file {leaf_path!r} changed while reading",
                    path=leaf_path,
                ),
            )
        keep_open = True
        return leaf_fd, data, fp_start, None
    except OSError as exc:
        return (
            None,
            None,
            None,
            _finding("io_error", f"cannot read file {leaf_path!r}: {exc}", path=leaf_path),
        )
    finally:
        if not keep_open:
            try:
                os.close(leaf_fd)
            except OSError:
                pass


def _read_pair_pinned_nofollow(
    toolchain_root: str,
    cfg_name: str,
    lock_name: str,
    *,
    max_bytes: int = MAX_FILE_BLOB_BYTES,
) -> tuple[bytes | None, bytes | None, list[ToolchainFinding]]:
    """Pin `toolchain_root` once from `/`, read both files with retained FDs, and revalidate."""
    cfg_path = f"{toolchain_root}/{cfg_name}"
    lock_path = f"{toolchain_root}/{lock_name}"

    dir_fd, dir_id, dir_finding, dir_missing = _open_pinned_dir_nofollow(toolchain_root)
    if dir_finding is not None:
        return None, None, [dir_finding]
    if dir_missing or dir_fd is None:
        return (
            None,
            None,
            [
                _finding(
                    "missing_toolchain_root",
                    f"toolchain root directory {toolchain_root!r} does not exist",
                    path=toolchain_root,
                )
            ],
        )

    cfg_fd: int | None = None
    lock_fd: int | None = None
    findings: list[ToolchainFinding] = []
    allowed_names = frozenset({cfg_name, lock_name})

    def _check_unexpected_entries(pinned_dfd: int) -> list[ToolchainFinding]:
        extra_findings: list[ToolchainFinding] = []
        try:
            entries = sorted(os.listdir(pinned_dfd))
        except OSError as exc:
            return [
                _finding(
                    "io_error",
                    f"cannot enumerate toolchain directory {toolchain_root!r}: {exc}",
                    path=toolchain_root,
                )
            ]
        for entry_name in entries:
            if entry_name not in allowed_names:
                extra_findings.append(
                    _finding(
                        "unexpected_toolchain_entry",
                        f"unverified sibling entry {entry_name!r} in toolchain root {toolchain_root!r} "
                        "(only the verified config and lock files are permitted)",
                        path=f"{toolchain_root}/{entry_name}",
                    )
                )
        return extra_findings

    try:
        findings.extend(_check_unexpected_entries(dir_fd))

        cfg_fd, cfg_bytes, cfg_fp, cfg_finding = _open_and_read_regular_leaf_in_dir(
            dir_fd,
            cfg_name,
            cfg_path,
            missing_code="missing_config_file",
            max_bytes=max_bytes,
        )
        if cfg_finding is not None:
            findings.append(cfg_finding)

        lock_fd, lock_bytes, lock_fp, lock_finding = _open_and_read_regular_leaf_in_dir(
            dir_fd,
            lock_name,
            lock_path,
            missing_code="missing_lock_file",
            max_bytes=max_bytes,
        )
        if lock_finding is not None:
            findings.append(lock_finding)

        if findings:
            return cfg_bytes, lock_bytes, findings

        # Revalidate both retained descriptors (metadata + in-place bytes) AND dir_fd entries,
        # then re-walk from `/` to prove neither directory nor files changed mid-read.
        for name, full_path, fd, data, expected_fp in (
            (cfg_name, cfg_path, cfg_fd, cfg_bytes, cfg_fp),
            (lock_name, lock_path, lock_fd, lock_bytes, lock_fp),
        ):
            if fd is None or expected_fp is None or data is None:
                continue
            try:
                fst_after = os.fstat(fd)
                lst_after = os.lstat(name, dir_fd=dir_fd)
            except OSError as exc:
                findings.append(
                    _finding(
                        "concurrent_modification",
                        f"file {full_path!r} changed or disappeared during verification: {exc}",
                        path=full_path,
                    )
                )
                continue
            if (
                not stat.S_ISREG(fst_after.st_mode)
                or not stat.S_ISREG(lst_after.st_mode)
                or fst_after.st_nlink != 1
                or lst_after.st_nlink != 1
                or _stat_fingerprint(fst_after) != expected_fp
                or _stat_fingerprint(lst_after) != expected_fp
            ):
                findings.append(
                    _finding(
                        "concurrent_modification",
                        f"file {full_path!r} identity or metadata changed during verification",
                        path=full_path,
                    )
                )
                continue
            try:
                os.lseek(fd, 0, os.SEEK_SET)
                reread_bytes, reread_finding = _read_all_from_fd(fd, full_path, max_bytes=max_bytes)
                fst_reread = os.fstat(fd)
            except OSError as exc:
                findings.append(
                    _finding(
                        "concurrent_modification",
                        f"cannot revalidate file {full_path!r}: {exc}",
                        path=full_path,
                    )
                )
                continue
            if (
                reread_finding is not None
                or reread_bytes != data
                or _stat_fingerprint(fst_reread) != expected_fp
            ):
                findings.append(
                    _finding(
                        "concurrent_modification",
                        f"file {full_path!r} content changed in place during verification",
                        path=full_path,
                    )
                )

        re_fd, re_dir_id, re_finding, re_missing = _open_pinned_dir_nofollow(toolchain_root)
        try:
            if re_finding is not None:
                findings.append(re_finding)
            elif re_missing or re_dir_id != dir_id:
                findings.append(
                    _finding(
                        "concurrent_modification",
                        f"toolchain directory {toolchain_root!r} identity changed during verification",
                        path=toolchain_root,
                    )
                )
            elif re_fd is not None:
                findings.extend(_check_unexpected_entries(re_fd))
        finally:
            if re_fd is not None:
                try:
                    os.close(re_fd)
                except OSError:
                    pass

        return cfg_bytes, lock_bytes, findings
    finally:
        for open_fd in (lock_fd, cfg_fd, dir_fd):
            if open_fd is not None:
                try:
                    os.close(open_fd)
                except OSError:
                    pass


def validate_mise_executable(mise_bin: str | Path) -> tuple[str | None, ToolchainFinding | None]:
    """Validate that `mise_bin` is an explicit absolute, non-symlink, non-world-writable executable.

    Raises `ToolchainCheckUsageError` on syntactically invalid path strings; returns
    `(None, ToolchainFinding)` on on-disk safety failures (missing, symlink, world-writable,
    setuid/setgid, non-executable, unsafe parent).
    """
    abs_bin = _validate_abs_path_arg(mise_bin, label="mise_bin", enforce_privileged_floor=False)
    parent_str, _, leaf = abs_bin.rpartition("/")
    if not leaf or leaf in (".", ".."):
        raise ToolchainCheckUsageError(f"mise_bin: invalid executable name in {abs_bin!r}", code="invalid_path")

    parent_dir = parent_str if parent_str else "/"
    if parent_dir == "/":
        try:
            dir_fd = os.open("/", _O_DIR_NOFOLLOW)
        except OSError as exc:
            return None, _finding("unsafe_mise_binary", f"cannot open '/': {exc}", path=abs_bin)
        dir_finding = None
        dir_missing = False
    else:
        dir_fd, _dir_id, dir_finding, dir_missing = _open_pinned_dir_nofollow(
            parent_dir, check_leaf_root_mode=False
        )

    if dir_finding is not None:
        return None, _finding(
            "unsafe_mise_binary",
            f"mise executable parent check failed: {dir_finding.detail}",
            path=abs_bin,
        )
    if dir_missing or dir_fd is None:
        return None, _finding(
            "unsafe_mise_binary",
            f"mise executable parent directory {parent_dir!r} does not exist",
            path=abs_bin,
        )

    try:
        try:
            bin_fd = os.open(leaf, _O_FILE_NOFOLLOW, dir_fd=dir_fd)
        except FileNotFoundError:
            return None, _finding(
                "unsafe_mise_binary", f"mise executable {abs_bin!r} does not exist", path=abs_bin
            )
        except OSError as exc:
            if exc.errno in (errno.ELOOP, getattr(errno, "EMLINK", errno.ELOOP)):
                return None, _finding(
                    "unsafe_mise_binary",
                    f"refused symlinked mise executable {abs_bin!r}",
                    path=abs_bin,
                )
            return None, _finding(
                "unsafe_mise_binary",
                f"cannot open mise executable {abs_bin!r}: {exc}",
                path=abs_bin,
            )
        try:
            fst = os.fstat(bin_fd)
            if not stat.S_ISREG(fst.st_mode):
                return None, _finding(
                    "unsafe_mise_binary",
                    f"mise executable {abs_bin!r} is not a regular file",
                    path=abs_bin,
                )
            mode = stat.S_IMODE(fst.st_mode)
            if mode & 0o002:
                return None, _finding(
                    "unsafe_mise_binary",
                    f"mise executable {abs_bin!r} is world-writable (mode {oct(mode)})",
                    path=abs_bin,
                )
            if mode & 0o6000:
                return None, _finding(
                    "unsafe_mise_binary",
                    f"mise executable {abs_bin!r} has setuid/setgid bits (mode {oct(mode)})",
                    path=abs_bin,
                )
            if (mode & 0o111) == 0:
                return None, _finding(
                    "unsafe_mise_binary",
                    f"mise executable {abs_bin!r} is not executable (mode {oct(mode)})",
                    path=abs_bin,
                )
            return abs_bin, None
        finally:
            try:
                os.close(bin_fd)
            except OSError:
                pass
    finally:
        try:
            os.close(dir_fd)
        except OSError:
            pass


# ---------------------------------------------------------------------------
# Strict `mise.toml` + `mise.lock` structural verification (stdlib tomllib)
# ---------------------------------------------------------------------------


def verify_toml_and_lock_consistency(
    config_bytes: bytes,
    lock_bytes: bytes,
    *,
    config_path: str,
    lock_path: str,
    required_platform: str | None = None,
) -> tuple[dict[str, str], dict[str, str], list[ToolchainFinding]]:
    """Structurally verify `mise.toml` and `mise.lock` bytes.

    Returns `(expected_tools_by_spec, lock_key_to_spec, findings)`.
    """
    req_plat: str | None = None
    if required_platform is not None:
        req_plat = canonicalize_platform(required_platform, label="required_platform")

    findings: list[ToolchainFinding] = []
    expected_tools: dict[str, str] = {}
    lock_key_to_spec: dict[str, str] = {}

    try:
        cfg_doc = tomllib.loads(config_bytes.decode("utf-8"))
    except (UnicodeDecodeError, tomllib.TOMLDecodeError, RecursionError, MemoryError, ValueError) as exc:
        findings.append(
            _finding("invalid_mise_toml", f"mise config is not valid UTF-8 TOML: {exc}", path=config_path)
        )
        return expected_tools, lock_key_to_spec, findings

    try:
        lock_doc = tomllib.loads(lock_bytes.decode("utf-8"))
    except (UnicodeDecodeError, tomllib.TOMLDecodeError, RecursionError, MemoryError, ValueError) as exc:
        findings.append(
            _finding("invalid_mise_lock", f"mise.lock is not valid UTF-8 TOML: {exc}", path=lock_path)
        )
        return expected_tools, lock_key_to_spec, findings

    # Check mise.toml top-level keys (strict allowlist + explicit D13/R5 refusal).
    for key in sorted(cfg_doc):
        if key in FORBIDDEN_D13_R5_KEYS:
            findings.append(
                _finding(
                    "invalid_mise_toml",
                    f"mise config contains forbidden D13/R5 key {key!r}",
                    path=config_path,
                )
            )
    extra_cfg_top = sorted(set(cfg_doc) - {"settings", "tools"} - FORBIDDEN_D13_R5_KEYS)
    if extra_cfg_top:
        findings.append(
            _finding(
                "invalid_mise_toml",
                f"mise config contains unexpected top-level keys: {extra_cfg_top}",
                path=config_path,
            )
        )

    settings = cfg_doc.get("settings")
    if (
        not isinstance(settings, dict)
        or set(settings) != {"locked", "lockfile"}
        or settings.get("locked") is not True
        or settings.get("lockfile") is not True
    ):
        findings.append(
            _finding(
                "invalid_mise_toml",
                "mise config [settings] must contain exact keys locked = true and lockfile = true",
                path=config_path,
            )
        )

    cfg_tools = cfg_doc.get("tools")
    if not isinstance(cfg_tools, dict) or not cfg_tools:
        findings.append(
            _finding("invalid_mise_toml", "mise config [tools] must be a non-empty table", path=config_path)
        )
        return expected_tools, lock_key_to_spec, findings

    # Check mise.lock top-level keys.
    extra_lock_top = sorted(set(lock_doc) - {"tools"})
    if extra_lock_top:
        findings.append(
            _finding(
                "invalid_mise_lock",
                f"mise.lock contains unexpected top-level keys: {extra_lock_top}",
                path=lock_path,
            )
        )

    lock_tools = lock_doc.get("tools")
    if not isinstance(lock_tools, dict) or not lock_tools:
        findings.append(
            _finding("invalid_mise_lock", "mise.lock [tools] must be a non-empty table", path=lock_path)
        )
        return expected_tools, lock_key_to_spec, findings

    seen_specs_cf: dict[str, str] = {}
    seen_logical_cf: dict[str, str] = {}
    seen_lock_keys_cf: dict[str, str] = {}
    expected_lock_keys: set[str] = set()

    for spec, ver in sorted(cfg_tools.items()):
        canon_spec, backend, package_or_err = _validate_tool_spec(spec, label=f"mise.toml tools[{spec!r}]")
        if canon_spec is None or backend is None:
            findings.append(_finding("invalid_mise_toml", package_or_err, path=config_path, tool=str(spec)))
            continue
        if canon_spec != spec:
            findings.append(
                _finding(
                    "invalid_mise_toml",
                    f"non-canonical core alias {spec!r} (expected {canon_spec!r})",
                    path=config_path,
                    tool=spec,
                )
            )
            continue

        ver_err = _validate_pinned_version(ver, label=f"mise.toml tools[{spec!r}]")
        if ver_err is not None:
            findings.append(_finding("invalid_mise_toml", ver_err, path=config_path, tool=spec))
            continue

        spec_cf = _canonical_casefold(spec)
        if spec_cf in seen_specs_cf:
            findings.append(
                _finding(
                    "invalid_mise_toml",
                    f"case-colliding tool spec {spec!r} vs {seen_specs_cf[spec_cf]!r}",
                    path=config_path,
                    tool=spec,
                )
            )
            continue
        seen_specs_cf[spec_cf] = spec

        logical = package_or_err.rsplit("/", 1)[-1]
        logical_cf = _canonical_casefold(logical)
        if logical_cf in seen_logical_cf:
            findings.append(
                _finding(
                    "invalid_mise_toml",
                    f"logical tool collision on {logical!r}: {spec!r} vs {seen_logical_cf[logical_cf]!r}",
                    path=config_path,
                    tool=spec,
                )
            )
            continue
        seen_logical_cf[logical_cf] = spec

        lock_key = _canonical_lock_tool_key(spec, backend, package_or_err)
        lock_key_cf = _canonical_casefold(lock_key)
        if lock_key_cf in seen_lock_keys_cf:
            findings.append(
                _finding(
                    "invalid_mise_lock",
                    f"lockfile key collision on {lock_key!r}: {spec!r} vs {seen_lock_keys_cf[lock_key_cf]!r}",
                    path=lock_path,
                    tool=spec,
                )
            )
            continue
        seen_lock_keys_cf[lock_key_cf] = spec

        expected_tools[spec] = ver
        lock_key_to_spec[lock_key] = spec
        expected_lock_keys.add(lock_key)

        lock_entries = lock_tools.get(lock_key)
        if not isinstance(lock_entries, list) or len(lock_entries) != 1 or not isinstance(lock_entries[0], dict):
            findings.append(
                _finding(
                    "invalid_mise_lock",
                    f"mise.lock missing exact single lock entry for tool {spec!r} (key {lock_key!r})",
                    path=lock_path,
                    tool=spec,
                )
            )
            continue

        entry = lock_entries[0]
        extra_entry_keys = sorted(set(entry) - {"version", "backend", "platforms"})
        if extra_entry_keys:
            findings.append(
                _finding(
                    "invalid_mise_lock",
                    f"tool {spec!r}: mise.lock entry contains unexpected keys {extra_entry_keys}",
                    path=lock_path,
                    tool=spec,
                )
            )
        if entry.get("version") != ver:
            findings.append(
                _finding(
                    "invalid_mise_lock",
                    f"tool {spec!r}: mise.lock version {entry.get('version')!r} != mise.toml version {ver!r}",
                    path=lock_path,
                    tool=spec,
                )
            )
        if entry.get("backend") != spec:
            findings.append(
                _finding(
                    "invalid_mise_lock",
                    f"tool {spec!r}: mise.lock backend {entry.get('backend')!r} != {spec!r}",
                    path=lock_path,
                    tool=spec,
                )
            )

        plats = entry.get("platforms")
        if not isinstance(plats, dict) or not plats:
            findings.append(
                _finding(
                    "invalid_mise_lock",
                    f"tool {spec!r}: mise.lock has no platform lock entries",
                    path=lock_path,
                    tool=spec,
                )
            )
            continue

        if req_plat is not None and req_plat not in plats:
            findings.append(
                _finding(
                    "invalid_mise_lock",
                    f"tool {spec!r}: mise.lock missing required platform {req_plat!r} (present: {sorted(plats)})",
                    path=lock_path,
                    tool=spec,
                )
            )

        for plat, pbody in sorted(plats.items()):
            if not isinstance(pbody, dict):
                findings.append(
                    _finding(
                        "invalid_mise_lock",
                        f"tool {spec!r}[{plat}]: lock platform entry must be a table",
                        path=lock_path,
                        tool=spec,
                    )
                )
                continue
            if plat not in CANONICAL_MISE_PLATFORMS:
                findings.append(
                    _finding(
                        "invalid_mise_lock",
                        f"tool {spec!r}: non-canonical or unsupported platform key {plat!r} in mise.lock",
                        path=lock_path,
                        tool=spec,
                    )
                )
            extra_plat_keys = sorted(set(pbody) - {"url", "checksum", "size"})
            if extra_plat_keys:
                findings.append(
                    _finding(
                        "invalid_mise_lock",
                        f"tool {spec!r}[{plat}]: unexpected platform lock keys {extra_plat_keys}",
                        path=lock_path,
                        tool=spec,
                    )
                )
            if "size" in pbody:
                sz = pbody["size"]
                if not _is_exact_int(sz) or sz <= 0:
                    findings.append(
                        _finding(
                            "invalid_mise_lock",
                            f"tool {spec!r}[{plat}].size must be a positive integer",
                            path=lock_path,
                            tool=spec,
                        )
                    )
            url_err = _validate_artifact_url(pbody.get("url"), label=f"mise.lock {spec}[{plat}].url")
            if url_err is not None:
                findings.append(_finding("invalid_mise_lock", url_err, path=lock_path, tool=spec))
            raw_ck = pbody.get("checksum")
            if not isinstance(raw_ck, str) or not _SHA256_PREFIXED_RE.match(raw_ck):
                findings.append(
                    _finding(
                        "invalid_mise_lock",
                        f"tool {spec!r}[{plat}].checksum must be canonical 'sha256:<64-lowercase-hex>'",
                        path=lock_path,
                        tool=spec,
                    )
                )

    extra_locked = sorted(set(lock_tools) - expected_lock_keys)
    if extra_locked:
        findings.append(
            _finding(
                "invalid_mise_lock",
                f"mise.lock contains undeclared tool(s) absent from mise config: {extra_locked}",
                path=lock_path,
            )
        )

    return expected_tools, lock_key_to_spec, findings


# ---------------------------------------------------------------------------
# Goal File digest extraction (Schema v11 `file` artifacts)
# ---------------------------------------------------------------------------


def _json_unique_pairs_hook(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise ToolchainCheckUsageError(f"duplicate JSON key {k!r}", code="invalid_json")
        out[k] = v
    return out


def load_goal_file(goal_path: str | Path) -> dict[str, Any]:
    """Read a Schema v11 Goal File safely (`O_NOFOLLOW`, regular file, bounded, duplicate-key refusal)."""
    abs_goal = _validate_abs_path_arg(goal_path, label="goal_file", enforce_privileged_floor=False)
    parent_str, _, leaf = abs_goal.rpartition("/")
    parent_dir = parent_str if parent_str else "/"
    if parent_dir == "/":
        try:
            dir_fd = os.open("/", _O_DIR_NOFOLLOW)
        except OSError as exc:
            raise ToolchainCheckUsageError(f"cannot open '/': {exc}", code="invalid_goal_file") from exc
        dir_finding = None
        dir_missing = False
    else:
        dir_fd, _dir_id, dir_finding, dir_missing = _open_pinned_dir_nofollow(
            parent_dir, check_leaf_root_mode=False
        )
    if dir_finding is not None:
        raise ToolchainCheckUsageError(
            f"goal_file parent check failed: {dir_finding.detail}", code="invalid_goal_file"
        )
    if dir_missing or dir_fd is None:
        raise ToolchainCheckUsageError(f"goal_file directory {parent_dir!r} does not exist", code="invalid_goal_file")

    try:
        try:
            fd = os.open(leaf, _O_FILE_NOFOLLOW, dir_fd=dir_fd)
        except OSError as exc:
            if exc.errno in (errno.ELOOP, getattr(errno, "EMLINK", errno.ELOOP)):
                raise ToolchainCheckUsageError(
                    f"refused symlinked goal_file {abs_goal!r}", code="invalid_goal_file"
                ) from exc
            raise ToolchainCheckUsageError(
                f"cannot open goal_file {abs_goal!r}: {exc}", code="invalid_goal_file"
            ) from exc
        try:
            fst = os.fstat(fd)
            if not stat.S_ISREG(fst.st_mode):
                raise ToolchainCheckUsageError(
                    f"goal_file {abs_goal!r} is not a regular file", code="invalid_goal_file"
                )
            if stat.S_IMODE(fst.st_mode) & 0o002:
                raise ToolchainCheckUsageError(
                    f"goal_file {abs_goal!r} is world-writable", code="invalid_goal_file"
                )
            if fst.st_size > MAX_GOAL_FILE_BYTES:
                raise ToolchainCheckUsageError(
                    f"goal_file {abs_goal!r} exceeds {MAX_GOAL_FILE_BYTES}-byte cap",
                    code="invalid_goal_file",
                )
            data, read_finding = _read_all_from_fd(fd, abs_goal, max_bytes=MAX_GOAL_FILE_BYTES)
            if read_finding is not None or data is None:
                raise ToolchainCheckUsageError(
                    f"cannot read goal_file {abs_goal!r}: {read_finding.detail if read_finding else 'read failed'}",
                    code="invalid_goal_file",
                )
        finally:
            try:
                os.close(fd)
            except OSError:
                pass
    finally:
        try:
            os.close(dir_fd)
        except OSError:
            pass

    try:
        parsed = json.loads(data.decode("utf-8"), object_pairs_hook=_json_unique_pairs_hook)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ToolchainCheckUsageError(
            f"goal_file {abs_goal!r} is not valid UTF-8 JSON: {exc}", code="invalid_goal_file"
        ) from exc
    if not isinstance(parsed, dict):
        raise ToolchainCheckUsageError(f"goal_file {abs_goal!r} top-level JSON must be an object", code="invalid_goal_file")
    return parsed


def extract_expected_digests_and_sizes_from_goal(
    goal_doc: Mapping[str, Any],
    *,
    config_path: str,
    lock_path: str,
    domain: str = DEFAULT_DOMAIN,
) -> tuple[str, str, int | None, int | None]:
    """Extract `(cfg_sha256, lock_sha256, cfg_size_bytes, lock_size_bytes)` from a caller-verified Goal File.

    Note: this standalone helper does NOT verify TUF or Ed25519 signatures on `goal_doc`; the
    caller MUST supply an already-verified Schema v11 Goal File.
    """
    if not isinstance(goal_doc, Mapping):
        raise ToolchainCheckUsageError("goal_doc must be a mapping", code="invalid_goal_file")
    domains = goal_doc.get("domains")
    if not isinstance(domains, Mapping):
        raise ToolchainCheckUsageError("goal_doc missing 'domains' mapping", code="invalid_goal_file")
    dom = domains.get(domain)
    if not isinstance(dom, Mapping):
        raise ToolchainCheckUsageError(f"goal_doc missing domain {domain!r}", code="invalid_goal_file")
    entries = dom.get("entries")
    if not isinstance(entries, Mapping):
        raise ToolchainCheckUsageError(f"goal_doc domain {domain!r} missing 'entries'", code="invalid_goal_file")
    file_entries = entries.get("file")
    if not isinstance(file_entries, Mapping):
        raise ToolchainCheckUsageError(
            f"goal_doc domain {domain!r} missing 'entries.file' mapping", code="invalid_goal_file"
        )

    def _extract_one(target_path: str, label: str) -> tuple[str, int | None]:
        entry = file_entries.get(target_path)
        if not isinstance(entry, Mapping):
            raise ToolchainCheckUsageError(
                f"goal_doc domain {domain!r} missing file artifact for {label} ({target_path!r})",
                code="missing_goal_artifact",
            )
        if entry.get("state") != "present":
            raise ToolchainCheckUsageError(
                f"goal_doc file artifact {target_path!r} state must be 'present' (got {entry.get('state')!r})",
                code="invalid_goal_artifact",
            )
        content = entry.get("content")
        if not isinstance(content, Mapping):
            raise ToolchainCheckUsageError(
                f"goal_doc file artifact {target_path!r} missing 'content' mapping",
                code="invalid_goal_artifact",
            )
        blob = content.get("blob")
        if not isinstance(blob, Mapping):
            raise ToolchainCheckUsageError(
                f"goal_doc file artifact {target_path!r} missing 'content.blob' mapping",
                code="invalid_goal_artifact",
            )
        size_bytes = blob.get("size_bytes")
        if size_bytes is not None and (not _is_exact_int(size_bytes) or size_bytes < 0 or size_bytes > MAX_FILE_BLOB_BYTES):
            raise ToolchainCheckUsageError(
                f"goal_doc file artifact {target_path!r} has invalid size_bytes {size_bytes!r}",
                code="invalid_goal_artifact",
            )
        sha = canonicalize_sha256(blob.get("sha256"), label=f"goal_doc[{target_path!r}].sha256")
        return sha, size_bytes

    cfg_sha, cfg_size = _extract_one(config_path, "config")
    lock_sha, lock_size = _extract_one(lock_path, "lock")
    return cfg_sha, lock_sha, cfg_size, lock_size


def extract_expected_digests_from_goal(
    goal_doc: Mapping[str, Any],
    *,
    config_path: str,
    lock_path: str,
    domain: str = DEFAULT_DOMAIN,
) -> tuple[str, str]:
    """Extract `(expected_config_sha256, expected_lock_sha256)` from a caller-verified Schema v11 Goal File."""
    cfg_sha, lock_sha, _cfg_size, _lock_size = extract_expected_digests_and_sizes_from_goal(
        goal_doc, config_path=config_path, lock_path=lock_path, domain=domain
    )
    return cfg_sha, lock_sha


# ---------------------------------------------------------------------------
# Allowlisted clean environment & bounded process-group subprocess runner
# ---------------------------------------------------------------------------


def build_clean_mise_env(
    *,
    home_dir: str | Path,
    toolchain_root: str,
    config_path: str,
    safe_path: str = DEFAULT_SAFE_PATH,
    extra_xdg: Mapping[str, str] | None = None,
) -> dict[str, str]:
    """Construct a minimal allowlisted environment for `mise` (zero inherited host secrets).

    Trusts ONLY the single verified config file path (`MISE_TRUSTED_CONFIG_PATHS=config_path`)
    and sets `MISE_CEILING_PATHS=toolchain_root` so mise's project walk never loads unverified
    sibling files inside `toolchain_root`.
    """
    home_str = _validate_abs_path_arg(home_dir, label="home_dir", enforce_privileged_floor=False)
    root_str = _validate_abs_path_arg(toolchain_root, label="toolchain_root", enforce_privileged_floor=False)
    cfg_str = _validate_abs_path_arg(config_path, label="config_path", enforce_privileged_floor=False)
    clean_path = _validate_safe_path_env(safe_path)
    env: dict[str, str] = {
        "HOME": home_str,
        "PATH": clean_path,
        "LANG": "C.UTF-8",
        "LC_ALL": "C",
        "MISE_LOCKED": "1",
        "MISE_LOCKFILE": "1",
        "MISE_PARANOID": "1",
        "MISE_GLOBAL_CONFIG_FILE": cfg_str,
        "MISE_TRUSTED_CONFIG_PATHS": cfg_str,
        "MISE_CEILING_PATHS": root_str,
        "MISE_YES": "0",
        "MISE_AUTO_INSTALL": "0",
        "MISE_NOT_FOUND_AUTO_INSTALL": "0",
    }
    if extra_xdg is not None:
        if not isinstance(extra_xdg, Mapping):
            raise ToolchainCheckUsageError("extra_xdg must be a mapping", code="invalid_env")
        for key, val in sorted(extra_xdg.items()):
            if key not in _ALLOWED_EXTRA_XDG_KEYS:
                raise ToolchainCheckUsageError(
                    f"disallowed env key {key!r} in extra_xdg (allowed: {sorted(_ALLOWED_EXTRA_XDG_KEYS)})",
                    code="invalid_env",
                )
            env[key] = _validate_abs_path_arg(val, label=f"extra_xdg[{key!r}]", enforce_privileged_floor=False)
    return env


@contextlib.contextmanager
def _isolated_mise_converge_env(base_env: Mapping[str, str]) -> Iterator[tuple[dict[str, str], str]]:
    """Overlay empty ephemeral `MISE_CONFIG_DIR`, `MISE_SYSTEM_CONFIG_DIR`/`FILE`, and `cwd` for `converge`.

    Prevents `mise install --locked` from loading unverified `/etc/mise/*` system config or
    project-walk sibling files while keeping `MISE_GLOBAL_CONFIG_FILE` pinned to the verified config.
    """
    with tempfile.TemporaryDirectory(prefix="tendcf-mise-converge-") as scratch_dir:
        os.chmod(scratch_dir, 0o700)
        scratch_config = os.path.join(scratch_dir, "config")
        scratch_sys_config = os.path.join(scratch_dir, "sys-config")
        scratch_cwd = os.path.join(scratch_dir, "cwd")
        for subdir in (scratch_config, scratch_sys_config, scratch_cwd):
            os.mkdir(subdir, 0o700)
        isolated = dict(base_env)
        isolated.update(
            {
                "MISE_CONFIG_DIR": scratch_config,
                "MISE_SYSTEM_CONFIG_DIR": scratch_sys_config,
                "MISE_SYSTEM_CONFIG_FILE": os.path.join(scratch_sys_config, "config.toml"),
            }
        )
        yield isolated, scratch_cwd


@contextlib.contextmanager
def _readonly_mise_inspect_env(base_env: Mapping[str, str]) -> Iterator[tuple[dict[str, str], str]]:
    """Overlay a private temporary workspace onto `base_env` for read-only offline `mise ls --current --json`.

    Enforces `MISE_OFFLINE=1` (zero HTTP requests), isolates `MISE_CONFIG_DIR` /
    `MISE_SYSTEM_CONFIG_DIR` / `MISE_SYSTEM_CONFIG_FILE` / `cwd` / writable data/cache/state/temp
    dirs into an ephemeral `0o700` scratch directory removed on exit, and preserves read access to
    the operator's `MISE_INSTALLS_DIR` and `MISE_PLUGINS_DIR`.
    """
    home_str = base_env["HOME"]
    operator_xdg_data = base_env.get("XDG_DATA_HOME") or os.path.join(home_str, ".local", "share")
    operator_data_dir = os.path.join(operator_xdg_data, "mise")

    with tempfile.TemporaryDirectory(prefix="tendcf-mise-inspect-") as scratch_dir:
        os.chmod(scratch_dir, 0o700)
        scratch_data = os.path.join(scratch_dir, "data")
        scratch_migrations = os.path.join(scratch_data, "migrations")
        scratch_cache = os.path.join(scratch_dir, "cache")
        scratch_state = os.path.join(scratch_dir, "state")
        scratch_config = os.path.join(scratch_dir, "config")
        scratch_sys_config = os.path.join(scratch_dir, "sys-config")
        scratch_cwd = os.path.join(scratch_dir, "cwd")
        scratch_tmp = os.path.join(scratch_dir, "tmp")
        scratch_xdg_data = os.path.join(scratch_dir, "xdg-data")
        scratch_xdg_cache = os.path.join(scratch_dir, "xdg-cache")
        scratch_xdg_state = os.path.join(scratch_dir, "xdg-state")
        scratch_xdg_config = os.path.join(scratch_dir, "xdg-config")

        for subdir in (
            scratch_data,
            scratch_migrations,
            scratch_cache,
            scratch_state,
            scratch_config,
            scratch_sys_config,
            scratch_cwd,
            scratch_tmp,
            scratch_xdg_data,
            scratch_xdg_cache,
            scratch_xdg_state,
            scratch_xdg_config,
        ):
            os.mkdir(subdir, 0o700)

        marker_path = os.path.join(scratch_migrations, "runtime-symlink-dirs-v2")
        marker_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_CLOEXEC", 0)
        marker_fd = os.open(marker_path, marker_flags, 0o600)
        try:
            os.write(marker_fd, b"ok\n")
        finally:
            os.close(marker_fd)

        isolated = dict(base_env)
        isolated.update(
            {
                "MISE_OFFLINE": "1",
                "MISE_INSTALLS_DIR": os.path.join(operator_data_dir, "installs"),
                "MISE_PLUGINS_DIR": os.path.join(operator_data_dir, "plugins"),
                "MISE_DATA_DIR": scratch_data,
                "MISE_DOWNLOADS_DIR": os.path.join(scratch_data, "downloads"),
                "MISE_SHIMS_DIR": os.path.join(scratch_data, "shims"),
                "MISE_CACHE_DIR": scratch_cache,
                "MISE_STATE_DIR": scratch_state,
                "MISE_CONFIG_DIR": scratch_config,
                "MISE_SYSTEM_CONFIG_DIR": scratch_sys_config,
                "MISE_SYSTEM_CONFIG_FILE": os.path.join(scratch_sys_config, "config.toml"),
                "MISE_TMP_DIR": scratch_tmp,
                "XDG_DATA_HOME": scratch_xdg_data,
                "XDG_CACHE_HOME": scratch_xdg_cache,
                "XDG_STATE_HOME": scratch_xdg_state,
                "XDG_CONFIG_HOME": scratch_xdg_config,
                "TMPDIR": scratch_tmp,
            }
        )
        yield isolated, scratch_cwd


def _kill_process_group(proc: subprocess.Popen[bytes]) -> None:
    """Terminate the child process group (`SIGKILL`), falling back to `proc.kill()`."""
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError, OSError):
        try:
            proc.kill()
        except OSError:
            pass


def default_run_cmd(
    argv: Sequence[str],
    cwd: str,
    env: Mapping[str, str],
    timeout_seconds: float,
) -> CommandResult:
    """Run an explicit argv with clean env, `start_new_session=True`, bounded output, and pgid kill on timeout."""
    timeout = _validate_timeout(timeout_seconds, label="timeout_seconds")
    argv_tuple = tuple(argv)
    if not argv_tuple or any(not isinstance(a, str) or not a or "\x00" in a for a in argv_tuple):
        raise ToolchainCheckUsageError("argv must be a non-empty sequence of non-empty strings without NUL", code="invalid_argv")

    try:
        proc = subprocess.Popen(
            list(argv_tuple),
            cwd=cwd,
            env=dict(env),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            start_new_session=True,
            close_fds=True,
        )
    except OSError as exc:
        return CommandResult(
            argv=argv_tuple,
            returncode=None,
            stdout="",
            stderr="",
            timed_out=False,
            error=f"failed to spawn {argv_tuple[0]!r}: {exc}",
        )

    assert proc.stdout is not None and proc.stderr is not None
    sel = selectors.DefaultSelector()
    out_chunks: list[bytes] = []
    err_chunks: list[bytes] = []
    out_size = 0
    err_size = 0
    timed_out = False
    overflow_error: str | None = None
    deadline = time.monotonic() + timeout

    try:
        sel.register(proc.stdout, selectors.EVENT_READ, data="stdout")
        sel.register(proc.stderr, selectors.EVENT_READ, data="stderr")

        while sel.get_map():
            remaining = deadline - time.monotonic()
            if remaining <= 0.0:
                timed_out = True
                _kill_process_group(proc)
                break
            events = sel.select(timeout=min(remaining, 0.25))
            if not events:
                continue
            for key, _mask in events:
                fd = key.fd
                try:
                    chunk = os.read(fd, 65536)
                except OSError:
                    chunk = b""
                if not chunk:
                    sel.unregister(key.fileobj)
                    continue
                if key.data == "stdout":
                    out_size += len(chunk)
                    if out_size > MAX_CMD_OUTPUT_BYTES:
                        overflow_error = f"command stdout exceeded {MAX_CMD_OUTPUT_BYTES} bytes"
                        _kill_process_group(proc)
                        break
                    out_chunks.append(chunk)
                else:
                    err_size += len(chunk)
                    if err_size > MAX_CMD_OUTPUT_BYTES:
                        overflow_error = f"command stderr exceeded {MAX_CMD_OUTPUT_BYTES} bytes"
                        _kill_process_group(proc)
                        break
                    err_chunks.append(chunk)
            if overflow_error is not None:
                break

        if timed_out or overflow_error is not None:
            try:
                proc.wait(timeout=2.0)
            except subprocess.TimeoutExpired:
                _kill_process_group(proc)
                try:
                    proc.wait(timeout=2.0)
                except subprocess.TimeoutExpired:
                    pass
        else:
            remaining = max(0.0, deadline - time.monotonic())
            try:
                proc.wait(timeout=remaining)
            except subprocess.TimeoutExpired:
                timed_out = True
                _kill_process_group(proc)
                try:
                    proc.wait(timeout=2.0)
                except subprocess.TimeoutExpired:
                    pass
    finally:
        sel.close()
        for pipe in (proc.stdout, proc.stderr):
            try:
                pipe.close()
            except OSError:
                pass

    raw_out = b"".join(out_chunks)
    raw_err = b"".join(err_chunks)
    return CommandResult(
        argv=argv_tuple,
        returncode=proc.returncode,
        stdout=raw_out.decode("utf-8", errors="replace"),
        stderr=raw_err.decode("utf-8", errors="replace"),
        timed_out=timed_out,
        error=overflow_error,
    )


# ---------------------------------------------------------------------------
# Live read-only `mise ls --json` parsing & drift comparison
# ---------------------------------------------------------------------------


def _normalize_mise_ls_key(raw_key: str) -> str:
    """Map a `mise ls --json` tool key to canonical `mise.lock` tool key."""
    if raw_key.startswith("core:"):
        pkg = raw_key.split(":", 1)[1]
        return _CORE_TOOL_ALIASES.get(pkg.lower(), pkg)
    if ":" not in raw_key:
        return _CORE_TOOL_ALIASES.get(raw_key.lower(), raw_key)
    return raw_key


def _parse_and_compare_mise_ls_json(
    stdout_text: str,
    *,
    expected_tools: Mapping[str, str],
    lock_key_to_spec: Mapping[str, str],
    config_path: str,
) -> tuple[dict[str, tuple[str, ...]] | None, list[ToolchainFinding]]:
    """Parse `mise ls --json` fail-closed and compare installed versions against signed lock."""
    if len(stdout_text.encode("utf-8")) > MAX_CMD_OUTPUT_BYTES:
        return None, [
            _finding(
                "mise_inspect_malformed",
                f"mise ls JSON output exceeds {MAX_CMD_OUTPUT_BYTES} bytes",
                path=config_path,
            )
        ]
    try:
        raw_doc = json.loads(stdout_text, object_pairs_hook=_json_unique_pairs_hook)
    except (json.JSONDecodeError, ToolchainCheckUsageError) as exc:
        return None, [
            _finding("mise_inspect_malformed", f"mise ls output is not valid JSON: {exc}", path=config_path)
        ]

    if not isinstance(raw_doc, dict):
        return None, [
            _finding(
                "mise_inspect_malformed",
                f"mise ls JSON root must be an object (got {type(raw_doc).__name__})",
                path=config_path,
            )
        ]

    findings: list[ToolchainFinding] = []
    # Map canonical lock_key -> list of validated entries
    parsed_entries: dict[str, list[dict[str, Any]]] = {}
    for raw_key, raw_list in sorted(raw_doc.items()):
        if not isinstance(raw_key, str) or not raw_key:
            return None, [
                _finding("mise_inspect_malformed", "mise ls JSON contains empty or non-string tool key", path=config_path)
            ]
        key_rep_err = _check_safe_nfc_repertoire(raw_key, label="mise ls key")
        if key_rep_err is not None:
            return None, [_finding("mise_inspect_malformed", key_rep_err, path=config_path)]
        if not isinstance(raw_list, list):
            return None, [
                _finding(
                    "mise_inspect_malformed",
                    f"mise ls JSON value for {raw_key!r} must be a list",
                    path=config_path,
                    tool=raw_key,
                )
            ]
        norm_key = _normalize_mise_ls_key(raw_key)
        if norm_key in parsed_entries:
            return None, [
                _finding(
                    "mise_inspect_malformed",
                    f"mise ls JSON contains duplicate/conflicting keys normalizing to {norm_key!r}",
                    path=config_path,
                    tool=raw_key,
                )
            ]
        validated_list: list[dict[str, Any]] = []
        for idx, rec in enumerate(raw_list):
            if not isinstance(rec, dict):
                return None, [
                    _finding(
                        "mise_inspect_malformed",
                        f"mise ls JSON entry {raw_key}[{idx}] must be an object",
                        path=config_path,
                        tool=raw_key,
                    )
                ]
            ver = rec.get("version")
            if not isinstance(ver, str) or not ver:
                return None, [
                    _finding(
                        "mise_inspect_malformed",
                        f"mise ls JSON entry {raw_key}[{idx}] missing non-empty string 'version'",
                        path=config_path,
                        tool=raw_key,
                    )
                ]
            ver_rep_err = _check_safe_nfc_repertoire(ver, label=f"mise ls {raw_key}[{idx}].version")
            if ver_rep_err is not None:
                return None, [_finding("mise_inspect_malformed", ver_rep_err, path=config_path, tool=raw_key)]
            if "installed" not in rec or not isinstance(rec["installed"], bool):
                return None, [
                    _finding(
                        "mise_inspect_malformed",
                        f"mise ls JSON entry {raw_key}[{idx}] missing required boolean 'installed'",
                        path=config_path,
                        tool=raw_key,
                    )
                ]
            if "active" not in rec or not isinstance(rec["active"], bool):
                return None, [
                    _finding(
                        "mise_inspect_malformed",
                        f"mise ls JSON entry {raw_key}[{idx}] missing required boolean 'active'",
                        path=config_path,
                        tool=raw_key,
                    )
                ]
            if "missing" in rec and not isinstance(rec["missing"], bool):
                return None, [
                    _finding(
                        "mise_inspect_malformed",
                        f"mise ls JSON entry {raw_key}[{idx}] 'missing' must be boolean",
                        path=config_path,
                        tool=raw_key,
                    )
                ]
            validated_list.append(rec)
        parsed_entries[norm_key] = validated_list

    observed_tools: dict[str, tuple[str, ...]] = {}

    for lock_key, spec in sorted(lock_key_to_spec.items()):
        expected_ver = expected_tools[spec]
        recs = parsed_entries.get(lock_key)
        if not recs:
            observed_tools[spec] = ()
            findings.append(
                _finding(
                    "tool_not_installed",
                    f"locked tool {spec!r}@{expected_ver} is not installed",
                    path=config_path,
                    tool=spec,
                )
            )
            continue

        installed_recs = [
            r for r in recs if r["installed"] is True and r.get("missing", False) is False
        ]
        installed_versions = tuple(sorted({str(r["version"]) for r in installed_recs}))
        observed_tools[spec] = installed_versions

        if not installed_recs:
            findings.append(
                _finding(
                    "tool_not_installed",
                    f"locked tool {spec!r}@{expected_ver} is not installed",
                    path=config_path,
                    tool=spec,
                )
            )
            continue

        if installed_versions != (expected_ver,):
            findings.append(
                _finding(
                    "tool_version_drift",
                    f"tool {spec!r}: installed version(s) {list(installed_versions)} != locked version {expected_ver!r}",
                    path=config_path,
                    tool=spec,
                )
            )
            continue

        # Exact version installed; ensure it is active in the current config.
        if all(r["active"] is False for r in installed_recs):
            findings.append(
                _finding(
                    "tool_not_active",
                    f"tool {spec!r}@{expected_ver} is installed but not active in toolchain root",
                    path=config_path,
                    tool=spec,
                )
            )

    # Detect unexpected extra active/requested tools outside signed mise.lock.
    for norm_key, recs in sorted(parsed_entries.items()):
        if norm_key in lock_key_to_spec:
            continue
        extra_installed = tuple(
            sorted({str(r["version"]) for r in recs if r["installed"] is True and r.get("missing", False) is False})
        )
        observed_tools[norm_key] = extra_installed
        findings.append(
            _finding(
                "unexpected_extra_tool",
                f"unexpected extra tool {norm_key!r} (versions {list(extra_installed)}) present outside signed mise.lock",
                path=config_path,
                tool=norm_key,
            )
        )

    return observed_tools, findings


# ---------------------------------------------------------------------------
# Public API 1: Strictly read-only `doctor` verifier (`verify_toolchain_state`)
# ---------------------------------------------------------------------------


def verify_toolchain_state(
    toolchain_root: str | Path,
    *,
    expected_config_sha256: str,
    expected_lock_sha256: str,
    expected_config_size_bytes: int | None = None,
    expected_lock_size_bytes: int | None = None,
    config_filename: str = DEFAULT_CONFIG_FILENAME,
    lock_filename: str = DEFAULT_LOCK_FILENAME,
    required_platform: str | None = None,
    inspect_installed: bool = False,
    mise_bin: str | Path | None = None,
    home_dir: str | Path | None = None,
    safe_path: str = DEFAULT_SAFE_PATH,
    extra_xdg: Mapping[str, str] | None = None,
    timeout_seconds: float = DEFAULT_INSPECT_TIMEOUT_SECONDS,
    run_cmd: RunCmdFn | None = None,
    max_file_bytes: int = MAX_FILE_BLOB_BYTES,
) -> ToolchainDoctorReport:
    """Read-only verification of a host's `mise` config, lockfile, and optional installed tools.

    Performs no persistent filesystem writes outside an ephemeral private `0o700` scratch
    directory (created only when `inspect_installed=True` and removed on exit) and performs
    ZERO `mise install` mutations. Never passes an unverified config path to
    `MISE_TRUSTED_CONFIG_PATHS`.
    """
    exp_cfg = canonicalize_sha256(expected_config_sha256, label="expected_config_sha256")
    exp_lock = canonicalize_sha256(expected_lock_sha256, label="expected_lock_sha256")
    if expected_config_size_bytes is not None and (
        not _is_exact_int(expected_config_size_bytes)
        or expected_config_size_bytes < 0
        or expected_config_size_bytes > MAX_FILE_BLOB_BYTES
    ):
        raise ToolchainCheckUsageError(
            f"expected_config_size_bytes must be an int in [0, {MAX_FILE_BLOB_BYTES}]",
            code="invalid_arguments",
        )
    if expected_lock_size_bytes is not None and (
        not _is_exact_int(expected_lock_size_bytes)
        or expected_lock_size_bytes < 0
        or expected_lock_size_bytes > MAX_FILE_BLOB_BYTES
    ):
        raise ToolchainCheckUsageError(
            f"expected_lock_size_bytes must be an int in [0, {MAX_FILE_BLOB_BYTES}]",
            code="invalid_arguments",
        )
    root_str = _validate_abs_path_arg(toolchain_root, label="toolchain_root", enforce_privileged_floor=True)
    cfg_name = _validate_single_filename(config_filename, label="config_filename")
    lock_name = _validate_single_filename(lock_filename, label="lock_filename")
    if _canonical_casefold(cfg_name) == _canonical_casefold(lock_name):
        raise ToolchainCheckUsageError(
            f"config_filename {cfg_name!r} and lock_filename {lock_name!r} collide under case-folding",
            code="invalid_filename",
        )
    req_plat: str | None = None
    if required_platform is not None:
        req_plat = canonicalize_platform(required_platform, label="required_platform")
    if not _is_exact_int(max_file_bytes) or max_file_bytes <= 0 or max_file_bytes > MAX_FILE_BLOB_BYTES:
        raise ToolchainCheckUsageError(
            f"max_file_bytes must be an int in [1, {MAX_FILE_BLOB_BYTES}]", code="invalid_arguments"
        )
    timeout = _validate_timeout(timeout_seconds, label="timeout_seconds")

    if inspect_installed:
        if mise_bin is None:
            raise ToolchainCheckUsageError(
                "mise_bin is required when inspect_installed=True", code="missing_mise_bin"
            )
        if home_dir is None:
            raise ToolchainCheckUsageError(
                "home_dir is required when inspect_installed=True", code="missing_home_dir"
            )
        # Validate syntactic path/env inputs eagerly (usage error on bad args).
        _validate_abs_path_arg(mise_bin, label="mise_bin", enforce_privileged_floor=False)
        _validate_abs_path_arg(home_dir, label="home_dir", enforce_privileged_floor=False)
        _validate_safe_path_env(safe_path)

    cfg_path = f"{root_str}/{cfg_name}"
    lock_path = f"{root_str}/{lock_name}"

    cfg_bytes, lock_bytes, fs_findings = _read_pair_pinned_nofollow(
        root_str, cfg_name, lock_name, max_bytes=max_file_bytes
    )

    obs_cfg_sha = f"sha256:{hashlib.sha256(cfg_bytes).hexdigest()}" if cfg_bytes is not None else None
    obs_lock_sha = f"sha256:{hashlib.sha256(lock_bytes).hexdigest()}" if lock_bytes is not None else None

    findings: list[ToolchainFinding] = list(fs_findings)
    expected_tools: dict[str, str] = {}
    lock_key_to_spec: dict[str, str] = {}

    if not fs_findings and cfg_bytes is not None and lock_bytes is not None:
        assert obs_cfg_sha is not None and obs_lock_sha is not None
        cfg_digest_ok = hmac.compare_digest(obs_cfg_sha, exp_cfg)
        lock_digest_ok = hmac.compare_digest(obs_lock_sha, exp_lock)
        cfg_size_ok = expected_config_size_bytes is None or len(cfg_bytes) == expected_config_size_bytes
        lock_size_ok = expected_lock_size_bytes is None or len(lock_bytes) == expected_lock_size_bytes
        if not cfg_digest_ok:
            findings.append(
                _finding(
                    "config_digest_mismatch",
                    f"mise config digest mismatch: observed {obs_cfg_sha} != expected {exp_cfg}",
                    path=cfg_path,
                )
            )
        if not lock_digest_ok:
            findings.append(
                _finding(
                    "lock_digest_mismatch",
                    f"mise.lock digest mismatch: observed {obs_lock_sha} != expected {exp_lock}",
                    path=lock_path,
                )
            )
        if not cfg_size_ok:
            findings.append(
                _finding(
                    "config_size_mismatch",
                    f"mise config size mismatch: observed {len(cfg_bytes)} bytes != expected {expected_config_size_bytes}",
                    path=cfg_path,
                )
            )
        if not lock_size_ok:
            findings.append(
                _finding(
                    "lock_size_mismatch",
                    f"mise.lock size mismatch: observed {len(lock_bytes)} bytes != expected {expected_lock_size_bytes}",
                    path=lock_path,
                )
            )

        # Always run structural verification on readable bytes so tampering reasons
        # (floating versions, non-HTTPS URLs, bad checksums, etc.) are explicitly surfaced,
        # but only expose expected_tools when digests and sizes match the Goal File.
        parsed_tools, parsed_lock_map, struct_findings = verify_toml_and_lock_consistency(
            cfg_bytes,
            lock_bytes,
            config_path=cfg_path,
            lock_path=lock_path,
            required_platform=req_plat,
        )
        if cfg_digest_ok and lock_digest_ok and cfg_size_ok and lock_size_ok:
            expected_tools = parsed_tools
            lock_key_to_spec = parsed_lock_map
        findings.extend(struct_findings)

    observed_tools: dict[str, tuple[str, ...]] | None = None
    live_inspection = "disabled"

    if inspect_installed:
        if findings:
            # Never trust or invoke `mise` on an unverified/tampered/missing toolchain root!
            live_inspection = "skipped_unverified_files"
        else:
            assert mise_bin is not None and home_dir is not None
            valid_bin, bin_finding = validate_mise_executable(mise_bin)
            if bin_finding is not None or valid_bin is None:
                live_inspection = "failed"
                findings.append(
                    bin_finding
                    if bin_finding is not None
                    else _finding("unsafe_mise_binary", "invalid mise binary", path=os.fspath(mise_bin))
                )
            else:
                base_env = build_clean_mise_env(
                    home_dir=home_dir,
                    toolchain_root=root_str,
                    config_path=cfg_path,
                    safe_path=safe_path,
                    extra_xdg=extra_xdg,
                )
                runner = run_cmd if run_cmd is not None else default_run_cmd
                inspect_argv = (valid_bin, "ls", "--current", "--json")
                cmd_res: CommandResult | None = None
                try:
                    with _readonly_mise_inspect_env(base_env) as (inspect_env, inspect_cwd):
                        cmd_res = runner(inspect_argv, inspect_cwd, inspect_env, timeout)
                except OSError as exc:
                    live_inspection = "failed"
                    findings.append(
                        _finding(
                            "mise_inspect_failed",
                            f"read-only 'mise ls --current --json' scratch isolation failed: {exc}",
                            path=cfg_path,
                        )
                    )
                if cmd_res is not None:
                    if cmd_res.timed_out:
                        live_inspection = "failed"
                        findings.append(
                            _finding(
                                "mise_inspect_timeout",
                                f"read-only 'mise ls --current --json' timed out after {timeout}s",
                                path=cfg_path,
                            )
                        )
                    elif cmd_res.error is not None:
                        live_inspection = "failed"
                        findings.append(
                            _finding(
                                "mise_inspect_failed",
                                f"read-only 'mise ls --current --json' failed: {cmd_res.error}",
                                path=cfg_path,
                            )
                        )
                    elif cmd_res.returncode != 0:
                        live_inspection = "failed"
                        findings.append(
                            _finding(
                                "mise_inspect_failed",
                                f"read-only 'mise ls --current --json' exited with code {cmd_res.returncode}",
                                path=cfg_path,
                            )
                        )
                    else:
                        parsed_obs, drift_findings = _parse_and_compare_mise_ls_json(
                            cmd_res.stdout,
                            expected_tools=expected_tools,
                            lock_key_to_spec=lock_key_to_spec,
                            config_path=cfg_path,
                        )
                        observed_tools = parsed_obs
                        findings.extend(drift_findings)
                        if not drift_findings:
                            live_inspection = "verified"
                        elif any(f.severity != "needs-reconverge" for f in drift_findings):
                            live_inspection = "failed"
                        else:
                            live_inspection = "drifted"

    status, halt_status, ok = _classify_findings(findings)
    return ToolchainDoctorReport(
        status=status,
        halt_status=halt_status,
        ok=ok,
        toolchain_root=root_str,
        config_path=cfg_path,
        lock_path=lock_path,
        expected_config_sha256=exp_cfg,
        expected_lock_sha256=exp_lock,
        observed_config_sha256=obs_cfg_sha,
        observed_lock_sha256=obs_lock_sha,
        expected_tools=expected_tools,
        observed_tools=observed_tools,
        live_inspection=live_inspection,
        findings=tuple(findings),
    )


# ---------------------------------------------------------------------------
# Public API 2: Locked convergence runner (`run_mise_install_locked`)
# ---------------------------------------------------------------------------


def run_mise_install_locked(
    toolchain_root: str | Path,
    *,
    expected_config_sha256: str,
    expected_lock_sha256: str,
    expected_config_size_bytes: int | None = None,
    expected_lock_size_bytes: int | None = None,
    mise_bin: str | Path,
    home_dir: str | Path,
    config_filename: str = DEFAULT_CONFIG_FILENAME,
    lock_filename: str = DEFAULT_LOCK_FILENAME,
    required_platform: str | None = None,
    safe_path: str = DEFAULT_SAFE_PATH,
    extra_xdg: Mapping[str, str] | None = None,
    timeout_seconds: float = DEFAULT_INSTALL_TIMEOUT_SECONDS,
    dry_run: bool = False,
    post_inspect_installed: bool = False,
    run_cmd: RunCmdFn | None = None,
    max_file_bytes: int = MAX_FILE_BLOB_BYTES,
) -> ToolchainConvergeReport:
    """Pre-verify signed `mise.toml` + `mise.lock`, execute `mise install --locked`, and post-verify.

    Invariants (Issue #167 criteria 2 & 3; D10 / D13 / R5):
      - Pre-verifies `mise.toml` + `mise.lock` digests/sizes/directory-inventory/structure AND
        `mise_bin` BEFORE invoking any subprocess; fails closed with ZERO subprocess calls on
        any mismatch or integrity violation.
      - Never runs `mise bootstrap`, never passes `--yes`, never unlocks.
      - Runs from an empty ephemeral scratch `cwd` with minimal allowlisted env (`MISE_LOCKED=1`,
        `MISE_PARANOID=1`, `MISE_TRUSTED_CONFIG_PATHS=<config_path>`, `MISE_CEILING_PATHS=<root>`,
        isolated empty `MISE_CONFIG_DIR`/`MISE_SYSTEM_CONFIG_DIR`/`MISE_SYSTEM_CONFIG_FILE`,
        explicit `HOME`/`PATH`, zero leaked host secrets) and bounded timeout with process-group kill.
      - Post-verifies after install that `mise.toml` and `mise.lock` digests, sizes, directory
        inventory, and integrity were NOT mutated during install (fails closed on post-install
        drift/tampering).
    """
    timeout = _validate_timeout(timeout_seconds, label="timeout_seconds")
    abs_bin_arg = _validate_abs_path_arg(mise_bin, label="mise_bin", enforce_privileged_floor=False)
    _validate_abs_path_arg(home_dir, label="home_dir", enforce_privileged_floor=False)
    _validate_safe_path_env(safe_path)

    # 1. Pre-verify files on disk (strictly read-only, zero subprocesses).
    pre_check = verify_toolchain_state(
        toolchain_root,
        expected_config_sha256=expected_config_sha256,
        expected_lock_sha256=expected_lock_sha256,
        expected_config_size_bytes=expected_config_size_bytes,
        expected_lock_size_bytes=expected_lock_size_bytes,
        config_filename=config_filename,
        lock_filename=lock_filename,
        required_platform=required_platform,
        inspect_installed=False,
        max_file_bytes=max_file_bytes,
    )

    planned_argv = (abs_bin_arg, "install", "--locked")

    # 2. Validate mise executable on disk before invoking anything.
    valid_bin, bin_finding = validate_mise_executable(abs_bin_arg)
    pre_findings: list[ToolchainFinding] = list(pre_check.findings)
    if bin_finding is not None or valid_bin is None:
        pre_findings.append(
            bin_finding
            if bin_finding is not None
            else _finding("unsafe_mise_binary", "invalid mise binary", path=abs_bin_arg)
        )

    if pre_findings:
        _st, halt_status, _ok = _classify_findings(pre_findings)
        return ToolchainConvergeReport(
            status="refused",
            halt_status=halt_status,
            ok=False,
            dry_run=dry_run,
            invoked=False,
            planned_argv=planned_argv,
            toolchain_root=pre_check.toolchain_root,
            config_path=pre_check.config_path,
            lock_path=pre_check.lock_path,
            pre_check=pre_check,
            post_check=None,
            command_returncode=None,
            command_timed_out=False,
            findings=tuple(pre_findings),
        )

    assert valid_bin is not None
    planned_argv = (valid_bin, "install", "--locked")

    # 3. Dry-run returns planned action without invoking `mise` or mutating disk.
    if dry_run:
        return ToolchainConvergeReport(
            status="dry-run",
            halt_status=None,
            ok=True,
            dry_run=True,
            invoked=False,
            planned_argv=planned_argv,
            toolchain_root=pre_check.toolchain_root,
            config_path=pre_check.config_path,
            lock_path=pre_check.lock_path,
            pre_check=pre_check,
            post_check=None,
            command_returncode=None,
            command_timed_out=False,
            findings=(),
        )

    # 4. Invoke exact `mise install --locked` from an empty isolated scratch `cwd` with
    #    clean allowlisted environment and empty `MISE_CONFIG_DIR`/`MISE_SYSTEM_CONFIG_DIR`/`FILE`.
    env = build_clean_mise_env(
        home_dir=home_dir,
        toolchain_root=pre_check.toolchain_root,
        config_path=pre_check.config_path,
        safe_path=safe_path,
        extra_xdg=extra_xdg,
    )
    runner = run_cmd if run_cmd is not None else default_run_cmd
    cmd_res: CommandResult | None = None
    cmd_findings: list[ToolchainFinding] = []
    invoked = False
    try:
        with _isolated_mise_converge_env(env) as (converge_env, converge_cwd):
            invoked = True
            cmd_res = runner(planned_argv, converge_cwd, converge_env, timeout)
    except OSError as exc:
        cmd_findings.append(
            _finding(
                "mise_install_failed",
                f"'mise install --locked' scratch isolation failed: {exc}",
                path=pre_check.config_path,
            )
        )

    if cmd_res is not None:
        if cmd_res.timed_out:
            cmd_findings.append(
                _finding(
                    "mise_install_timeout",
                    f"'mise install --locked' timed out after {timeout}s",
                    path=pre_check.config_path,
                )
            )
        elif cmd_res.error is not None:
            cmd_findings.append(
                _finding(
                    "mise_install_failed",
                    f"'mise install --locked' failed: {cmd_res.error}",
                    path=pre_check.config_path,
                )
            )
        elif cmd_res.returncode != 0:
            cmd_findings.append(
                _finding(
                    "mise_install_failed",
                    f"'mise install --locked' exited with code {cmd_res.returncode}",
                    path=pre_check.config_path,
                )
            )

    # 5. ALWAYS post-verify `mise.toml` + `mise.lock` after `mise` ran so any tampering
    #    or lockfile mutation during install is caught fail-closed even on non-zero exit.
    post_check = verify_toolchain_state(
        pre_check.toolchain_root,
        expected_config_sha256=expected_config_sha256,
        expected_lock_sha256=expected_lock_sha256,
        expected_config_size_bytes=expected_config_size_bytes,
        expected_lock_size_bytes=expected_lock_size_bytes,
        config_filename=config_filename,
        lock_filename=lock_filename,
        required_platform=required_platform,
        inspect_installed=(post_inspect_installed and not cmd_findings),
        mise_bin=valid_bin if (post_inspect_installed and not cmd_findings) else None,
        home_dir=home_dir if (post_inspect_installed and not cmd_findings) else None,
        safe_path=safe_path,
        extra_xdg=extra_xdg,
        timeout_seconds=min(timeout, DEFAULT_INSPECT_TIMEOUT_SECONDS),
        run_cmd=run_cmd,
        max_file_bytes=max_file_bytes,
    )

    all_findings: list[ToolchainFinding] = list(cmd_findings)
    if not post_check.ok:
        # Any post-install config/lock mutation or missing file is an integrity failure
        # because `mise install --locked` must never modify or delete signed lockfiles.
        file_mutated = (
            post_check.observed_config_sha256 != pre_check.expected_config_sha256
            or post_check.observed_lock_sha256 != pre_check.expected_lock_sha256
            or post_check.status == "integrity"
        )
        if file_mutated:
            all_findings.append(
                _finding(
                    "post_install_lock_tampered",
                    "post-install verification detected mutation or integrity failure on signed mise config/lock",
                    path=pre_check.lock_path,
                )
            )
        all_findings.extend(post_check.findings)

    cmd_rc = cmd_res.returncode if cmd_res is not None else None
    cmd_timed_out = cmd_res.timed_out if cmd_res is not None else False

    if not all_findings:
        return ToolchainConvergeReport(
            status="converged",
            halt_status=None,
            ok=True,
            dry_run=False,
            invoked=invoked,
            planned_argv=planned_argv,
            toolchain_root=pre_check.toolchain_root,
            config_path=pre_check.config_path,
            lock_path=pre_check.lock_path,
            pre_check=pre_check,
            post_check=post_check,
            command_returncode=cmd_rc,
            command_timed_out=cmd_timed_out,
            findings=(),
        )

    _cls_status, halt_status, _ok = _classify_findings(all_findings)
    has_post_integrity = any(f.code == "post_install_lock_tampered" for f in all_findings) or (
        post_check.status == "integrity"
    )
    final_status = "integrity" if has_post_integrity else "failed"
    return ToolchainConvergeReport(
        status=final_status,
        halt_status=halt_status,
        ok=False,
        dry_run=False,
        invoked=invoked,
        planned_argv=planned_argv,
        toolchain_root=pre_check.toolchain_root,
        config_path=pre_check.config_path,
        lock_path=pre_check.lock_path,
        pre_check=pre_check,
        post_check=post_check,
        command_returncode=cmd_rc,
        command_timed_out=cmd_timed_out,
        findings=tuple(all_findings),
    )


# ---------------------------------------------------------------------------
# CLI (`python3 -I -S tools/toolchain_mise_check.py doctor|converge ...`)
# ---------------------------------------------------------------------------


class _SafeArgumentParser(argparse.ArgumentParser):
    """ArgumentParser that raises `ToolchainCheckUsageError` so CLI usage errors emit JSON refusal."""

    def error(self, message: str) -> NoReturn:
        raise ToolchainCheckUsageError(message, code="invalid_arguments")


class _StoreOnce(argparse.Action):
    """Fail closed if a single-value CLI option is repeated with a conflicting value."""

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


def _emit_json(doc: Mapping[str, Any], stream: Any) -> None:
    json.dump(doc, stream, indent=2, sort_keys=True)
    stream.write("\n")


def _emit_cli_refusal(code: str, error: str) -> int:
    _emit_json(
        {
            "status": "refused",
            "code": code,
            "error": _sanitize_detail(error),
            "halt_status": "integrity",
        },
        sys.stderr,
    )
    return 2


def _resolve_root_and_digests(
    args: argparse.Namespace,
) -> tuple[str, str, str, str, str, int | None, int | None, str | None]:
    cfg_name = _validate_single_filename(
        args.config_filename if args.config_filename is not None else DEFAULT_CONFIG_FILENAME,
        label="config_filename",
    )
    lock_name = _validate_single_filename(
        args.lock_filename if args.lock_filename is not None else DEFAULT_LOCK_FILENAME,
        label="lock_filename",
    )
    if _canonical_casefold(cfg_name) == _canonical_casefold(lock_name):
        raise ToolchainCheckUsageError("config_filename and lock_filename collide", code="invalid_filename")

    if args.toolchain_root is not None and args.root_rel is not None:
        raise ToolchainCheckUsageError(
            "specify either --toolchain-root or --home + --root-rel, not both --toolchain-root and --root-rel",
            code="conflicting_arguments",
        )

    resolved_home: str | None = None
    if args.home is not None:
        resolved_home = _validate_abs_path_arg(args.home, label="--home", enforce_privileged_floor=False)

    if args.toolchain_root is not None:
        root_str = _validate_abs_path_arg(
            args.toolchain_root, label="--toolchain-root", enforce_privileged_floor=True
        )
    elif resolved_home is not None:
        root_rel = _validate_rel_root_arg(
            args.root_rel if args.root_rel is not None else DEFAULT_TOOLCHAIN_ROOT_REL,
            label="--root-rel",
        )
        root_str = _validate_abs_path_arg(
            f"{resolved_home}/{root_rel}", label="toolchain_root", enforce_privileged_floor=True
        )
    else:
        raise ToolchainCheckUsageError(
            "must provide --toolchain-root (or --home with optional --root-rel)",
            code="missing_toolchain_root",
        )

    cfg_path = f"{root_str}/{cfg_name}"
    lock_path = f"{root_str}/{lock_name}"

    has_goal = args.goal_file is not None
    has_explicit = args.expected_config_sha256 is not None or args.expected_lock_sha256 is not None
    if has_goal and has_explicit:
        raise ToolchainCheckUsageError(
            "specify either --goal-file OR --expected-config-sha256/--expected-lock-sha256, not both",
            code="conflicting_arguments",
        )
    exp_cfg_size: int | None = None
    exp_lock_size: int | None = None
    if has_goal:
        goal_doc = load_goal_file(args.goal_file)
        domain = args.domain if args.domain is not None else DEFAULT_DOMAIN
        exp_cfg, exp_lock, exp_cfg_size, exp_lock_size = extract_expected_digests_and_sizes_from_goal(
            goal_doc, config_path=cfg_path, lock_path=lock_path, domain=domain
        )
    elif args.expected_config_sha256 is not None and args.expected_lock_sha256 is not None:
        exp_cfg = canonicalize_sha256(args.expected_config_sha256, label="--expected-config-sha256")
        exp_lock = canonicalize_sha256(args.expected_lock_sha256, label="--expected-lock-sha256")
    else:
        raise ToolchainCheckUsageError(
            "must provide either --goal-file or both --expected-config-sha256 and --expected-lock-sha256",
            code="missing_expected_digests",
        )

    return root_str, cfg_name, lock_name, exp_cfg, exp_lock, exp_cfg_size, exp_lock_size, resolved_home


def _cmd_doctor(args: argparse.Namespace) -> int:
    try:
        (
            root_str,
            cfg_name,
            lock_name,
            exp_cfg,
            exp_lock,
            exp_cfg_size,
            exp_lock_size,
            resolved_home,
        ) = _resolve_root_and_digests(args)
        timeout = _validate_timeout(
            args.timeout if args.timeout is not None else DEFAULT_INSPECT_TIMEOUT_SECONDS,
            label="--timeout",
        )
        safe_path = _validate_safe_path_env(args.safe_path if args.safe_path is not None else DEFAULT_SAFE_PATH)
        report = verify_toolchain_state(
            root_str,
            expected_config_sha256=exp_cfg,
            expected_lock_sha256=exp_lock,
            expected_config_size_bytes=exp_cfg_size,
            expected_lock_size_bytes=exp_lock_size,
            config_filename=cfg_name,
            lock_filename=lock_name,
            required_platform=args.required_platform,
            inspect_installed=bool(args.inspect_installed),
            mise_bin=args.mise_bin,
            home_dir=resolved_home,
            safe_path=safe_path,
            timeout_seconds=timeout,
        )
    except ToolchainCheckUsageError as exc:
        return _emit_cli_refusal(exc.code, exc.detail)
    except ToolchainCheckError as exc:
        return _emit_cli_refusal(exc.code, exc.detail)

    _emit_json(report.to_dict(), sys.stdout)
    return 0 if report.ok else 1


def _cmd_converge(args: argparse.Namespace) -> int:
    try:
        (
            root_str,
            cfg_name,
            lock_name,
            exp_cfg,
            exp_lock,
            exp_cfg_size,
            exp_lock_size,
            resolved_home,
        ) = _resolve_root_and_digests(args)
        if args.mise_bin is None:
            raise ToolchainCheckUsageError("--mise-bin is required for converge", code="missing_mise_bin")
        if resolved_home is None:
            raise ToolchainCheckUsageError("--home is required for converge", code="missing_home_dir")
        timeout = _validate_timeout(
            args.timeout if args.timeout is not None else DEFAULT_INSTALL_TIMEOUT_SECONDS,
            label="--timeout",
        )
        safe_path = _validate_safe_path_env(args.safe_path if args.safe_path is not None else DEFAULT_SAFE_PATH)
        report = run_mise_install_locked(
            root_str,
            expected_config_sha256=exp_cfg,
            expected_lock_sha256=exp_lock,
            expected_config_size_bytes=exp_cfg_size,
            expected_lock_size_bytes=exp_lock_size,
            mise_bin=args.mise_bin,
            home_dir=resolved_home,
            config_filename=cfg_name,
            lock_filename=lock_name,
            required_platform=args.required_platform,
            safe_path=safe_path,
            timeout_seconds=timeout,
            dry_run=bool(args.dry_run),
            post_inspect_installed=bool(args.post_inspect),
        )
    except ToolchainCheckUsageError as exc:
        return _emit_cli_refusal(exc.code, exc.detail)
    except ToolchainCheckError as exc:
        return _emit_cli_refusal(exc.code, exc.detail)

    _emit_json(report.to_dict(), sys.stdout)
    return 0 if report.ok else 1


def _add_common_args(subparser: argparse.ArgumentParser) -> None:
    subparser.add_argument(
        "--toolchain-root",
        dest="toolchain_root",
        action=_StoreOnce,
        default=None,
        help="absolute path to target host toolchain root (e.g. /home/alice/.config/mise)",
    )
    subparser.add_argument(
        "--home",
        dest="home",
        action=_StoreOnce,
        default=None,
        help="explicit user HOME directory (also combines with --root-rel if --toolchain-root is omitted)",
    )
    subparser.add_argument(
        "--root-rel",
        dest="root_rel",
        action=_StoreOnce,
        default=None,
        help=f"relative toolchain root under --home (default: {DEFAULT_TOOLCHAIN_ROOT_REL})",
    )
    subparser.add_argument(
        "--config-filename",
        dest="config_filename",
        action=_StoreOnce,
        default=None,
        help=f"mise config filename (default: {DEFAULT_CONFIG_FILENAME})",
    )
    subparser.add_argument(
        "--lock-filename",
        dest="lock_filename",
        action=_StoreOnce,
        default=None,
        help=f"mise lock filename (default: {DEFAULT_LOCK_FILENAME})",
    )
    subparser.add_argument(
        "--expected-config-sha256",
        dest="expected_config_sha256",
        action=_StoreOnce,
        default=None,
        help="expected SHA-256 digest of verified mise config file",
    )
    subparser.add_argument(
        "--expected-lock-sha256",
        dest="expected_lock_sha256",
        action=_StoreOnce,
        default=None,
        help="expected SHA-256 digest of verified mise.lock file",
    )
    subparser.add_argument(
        "--goal-file",
        dest="goal_file",
        action=_StoreOnce,
        default=None,
        help=(
            "path to caller-verified Schema v11 Goal File JSON to extract expected file digests "
            "and size_bytes from (signatures are NOT verified by this standalone tool)"
        ),
    )
    subparser.add_argument(
        "--domain",
        dest="domain",
        action=_StoreOnce,
        default=None,
        help=f"Goal File domain name when using --goal-file (default: {DEFAULT_DOMAIN})",
    )
    subparser.add_argument(
        "--required-platform",
        dest="required_platform",
        action=_StoreOnce,
        default=None,
        help="require every locked tool to carry an entry for this platform",
    )
    subparser.add_argument(
        "--mise-bin",
        dest="mise_bin",
        action=_StoreOnce,
        default=None,
        help="explicit absolute path to non-symlink, non-world-writable mise executable",
    )
    subparser.add_argument(
        "--safe-path",
        dest="safe_path",
        action=_StoreOnce,
        default=None,
        help=f"explicit allowlisted PATH for mise subprocess (default: {DEFAULT_SAFE_PATH})",
    )
    subparser.add_argument(
        "--timeout",
        dest="timeout",
        action=_StoreOnce,
        type=float,
        default=None,
        help="bounded subprocess timeout in seconds",
    )


def _build_parser() -> argparse.ArgumentParser:
    parser = _SafeArgumentParser(
        prog="toolchain_mise_check.py",
        description="Pure-stdlib mise --locked device verifier and read-only doctor drift check (#167).",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_doctor = sub.add_parser("doctor", help="read-only lock & drift verification (no persistent mutation)")
    _add_common_args(p_doctor)
    p_doctor.add_argument(
        "--inspect-installed",
        dest="inspect_installed",
        action="store_true",
        help=(
            "also run read-only offline 'mise ls --current --json' (MISE_OFFLINE=1, ephemeral "
            "scratch state/cache/system-config/cwd) to detect installed-tool drift"
        ),
    )
    p_doctor.set_defaults(func=_cmd_doctor)

    p_converge = sub.add_parser("converge", help="pre-verify, run 'mise install --locked', and post-verify")
    _add_common_args(p_converge)
    p_converge.add_argument(
        "--dry-run",
        dest="dry_run",
        action="store_true",
        help="run pre-verification and print planned command without invoking mise or mutating disk",
    )
    p_converge.add_argument(
        "--post-inspect",
        dest="post_inspect",
        action="store_true",
        help="after locked install and post-digest check, run offline 'mise ls --current --json' (MISE_OFFLINE=1)",
    )
    p_converge.set_defaults(func=_cmd_converge)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_parser()
    try:
        args = parser.parse_args(list(argv) if argv is not None else None)
        return int(args.func(args))
    except ToolchainCheckUsageError as exc:
        return _emit_cli_refusal(exc.code, exc.detail)
    except ToolchainCheckError as exc:
        return _emit_cli_refusal(exc.code, exc.detail)
    except Exception as exc:  # pragma: no cover - defensive top-level JSON refusal boundary
        return _emit_cli_refusal("unexpected_error", f"{type(exc).__name__}: {exc}")


if __name__ == "__main__":
    raise SystemExit(main())
