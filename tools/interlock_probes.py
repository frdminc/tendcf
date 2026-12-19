#!/usr/bin/env python3
"""Pure-stdlib typed defer-only interlock probe evaluator (Stage 11-12, §7, Paper 3).

Runs under `python3 -I -S` with zero third-party dependencies and zero imports from
`compiler/`, `plugins/`, `contrib/`, or `tendcf` (enforced by `tools/device_boundary_lint.py`).

Note on spec format (distinct from `schema/goal-file.schema.json#/$defs/interlock_entry`):
This module defines a standalone Stage 11-12 bundle probe-spec format
(`{schema_version: 1, bundle, probes[], blocks, report}`) for the five typed defer-only
probes below. It is not yet wired into `schema/goal-file.schema.json` (which uses
`interlock_entry` with `state`, `pre_action.{command, expect_exit, timeout_seconds}`, and
`defines_class`) and requires a dedicated schema & two-frontier design review before any
goal-file integration (in particular for `signed-peer-attestation` and its peer keyring).

Implements `docs/architecture/architecture-DEFINITIVE-v3.md` §7 and
`docs/architecture/master-implementation-plan-2026-12-10.md` §3 Phase 3.2 / §4 Paper 3
(`DIaC + ProTI` anti-`when_context` red lines):

1. **Defer-ONLY verdicts:**
   - Every probe evaluates strictly to `ProbeVerdict = Literal["satisfied", "defer", "inconclusive"]`.
   - Aggregate bundle evaluation reduces strictly to `InterlockAction = Literal["proceed", "defer"]`.
   - Any `inconclusive` probe verdict (including any unexpected internal error) ALWAYS maps
     fail-closed to bundle `defer`.
2. **Zero `when_context` variant selection:**
   - Structurally refuses any spec or probe containing `when_context`, `select_variant`,
     `branch`, `alt_goal`, `override_goal`, `remediate`, `on_fail_exec`, or any other
     alternate configuration or remediation payload.
   - An interlock probe NEVER selects an alternate configuration variant and NEVER executes
     remediation; it ONLY gates whether an already-approved bundle may proceed or must defer.
3. **Bundle-scoped refusal & unsilenceable reporting (§7):**
   - `blocks` is fixed to `"enclosing-bundle"` and `report` is fixed to `True`.
   - Every probe in the bundle is evaluated (no short-circuit silencing); if ANY probe
     returns `defer` or `inconclusive`, the entire bundle defers and EVERY failing or
     inconclusive probe ID + opaque reason code (`L6`) is emitted in the report.
4. **Closed set of five typed defer-only probes:**
   - `file-exists` (read-only)
   - `unix-socket-listening` (zero-byte non-blocking connect probe; on Linux connects via
     `/proc/self/fd/<dir_fd>/<leaf>` when `no_follow=True` and path fits `AF_UNIX` bounds;
     on non-Linux platforms or overlong `/proc` paths falls back to path-string `connect()`
     after the `O_NOFOLLOW` walk, which has a residual ancestor-directory swap window)
   - `tcp-loopback-listening` (`127.0.0.1` or `::1` ONLY — zero DNS / external hosts)
   - `command-exit` (`shell=False`, explicit argv list restricted to the `interlock_argv`
     ASCII alphabet `^[A-Za-z0-9._+@:=,/-]+$`, static caller `CommandAllowlist` pinning
     EXACT full argv tuples and defaulting to EMPTY / fail-closed, clean minimal env,
     `cwd="/"`, process-group `start_new_session=True` + `SIGKILL` on timeout, zero
     stdout/stderr leakage). Like `common.schema.json#/$defs/interlock_argv`, this probe
     is NOT a sandbox: read-only behavior is enforced by the caller's exact-argv allowlist.
   - `signed-peer-attestation` (local Ed25519-signed apply-attestation verified against an
     explicit caller `PeerTrustKeyring` defaulting to EMPTY / fail-closed with required
     non-empty `allowed_roles`, bounded attestation TTL, and checks on `peer_id`, `role`,
     `release_digest`, and freshness `expires_utc > now_utc`)

CLI exit codes:
  - 0  : bundle action `proceed` (or `validate` succeeded)
  - 10 : bundle action `defer` (one or more probes `defer` or `inconclusive`)
  - 2  : invalid spec, invalid keyring, invalid CLI arguments, unreadable input, or internal error
"""

from __future__ import annotations

import argparse
import dataclasses
import datetime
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
import socket
import stat
import subprocess
import sys
import types
from pathlib import Path
from typing import Any, Literal, Mapping, Sequence, Union


def _load_sibling_tool(module_name: str, filename: str) -> Any:
    tool_path = Path(__file__).resolve().with_name(filename)
    existing = sys.modules.get(module_name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(module_name, tool_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"unable to load sibling tool {tool_path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    try:
        spec.loader.exec_module(mod)
    except BaseException:
        sys.modules.pop(spec.name, None)
        raise
    return mod


_PROJECTOR = _load_sibling_tool("_tendcf_interlock_projector", "projector.py")
_APPROVAL = _load_sibling_tool("_tendcf_interlock_approval", "approval_enforce.py")

# ---------------------------------------------------------------------------
# Public types, constants, and structural red-line sets
# ---------------------------------------------------------------------------

ProbeVerdict = Literal["satisfied", "defer", "inconclusive"]
InterlockAction = Literal["proceed", "defer"]
ProbeKind = Literal[
    "file-exists",
    "unix-socket-listening",
    "tcp-loopback-listening",
    "command-exit",
    "signed-peer-attestation",
]

SPEC_SCHEMA_VERSION = 1
ATTESTATION_SCHEMA_VERSION = 1
ATTESTATION_KIND = "peer-apply-attestation"
PEER_ATTESTATION_DOMAIN_PREFIX = b"tendcf-peer-attestation-v1\x00"

EXIT_PROCEED = 0
EXIT_DEFER = 10
EXIT_INVALID = 2

MAX_PROBES = 64
MAX_SPEC_BYTES = 1 * 1024 * 1024
MAX_KEYRING_BYTES = 1 * 1024 * 1024
MAX_ATTESTATION_BYTES = 64 * 1024
MAX_FILE_HASH_BYTES = 64 * 1024 * 1024
DEFAULT_FILE_HASH_BYTES = 16 * 1024 * 1024
MAX_PATH_LENGTH = 4096
MAX_UNIX_SOCKET_PATH_BYTES = 104
MAX_SOCKET_TIMEOUT_SECONDS = 10.0
DEFAULT_SOCKET_TIMEOUT_SECONDS = 1.0
MAX_COMMAND_TIMEOUT_SECONDS = 10.0
DEFAULT_COMMAND_TIMEOUT_SECONDS = 5.0
MAX_ARGV_ITEMS = 64
MAX_ARG_LENGTH = 1024
MAX_CLOCK_SKEW_SECONDS = 300
DEFAULT_MAX_ATTESTATION_TTL_SECONDS = 86400
MAX_ATTESTATION_TTL_SECONDS = 7 * 86400

PROBE_KINDS: frozenset[str] = frozenset(
    {
        "file-exists",
        "unix-socket-listening",
        "tcp-loopback-listening",
        "command-exit",
        "signed-peer-attestation",
    }
)

# Paper 3 / §7 anti-when_context structural denylist (checked recursively across every object).
FORBIDDEN_VARIANT_SELECTION_KEYS: frozenset[str] = frozenset(
    {
        "when_context",
        "select_variant",
        "variant",
        "variants",
        "branch",
        "branches",
        "alt_goal",
        "alternate_goal",
        "override_goal",
        "alt_config",
        "alternate_config",
        "select_config",
        "fallback",
        "fallback_goal",
        "fallback_config",
        "context_table",
        "remediate",
        "remediation",
        "candidate_remediation",
        "on_fail_exec",
        "on_defer",
        "on_defer_exec",
        "else",
        "if_else",
    }
)

ALLOWED_LOOPBACK_HOSTS: frozenset[str] = frozenset({"127.0.0.1", "::1"})

FORBIDDEN_SHELL_BASENAMES: frozenset[str] = frozenset(
    {
        "sh",
        "bash",
        "dash",
        "zsh",
        "ash",
        "csh",
        "tcsh",
        "ksh",
        "mksh",
        "fish",
        "cmd",
        "cmd.exe",
        "powershell",
        "pwsh",
    }
)

SAFE_MINIMAL_ENV: Mapping[str, str] = {
    "PATH": "/usr/bin:/bin",
    "LC_ALL": "C",
    "LANG": "C",
    "TZ": "UTC",
}

IDENTIFIER_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}\Z")
PEER_ID_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}\Z")
EXEC_PATH_RE = re.compile(r"^/[A-Za-z0-9._+@:=,/-]+\Z")
# Matches `schema/common.schema.json#/$defs/interlock_argv` strict ASCII alphabet.
INTERLOCK_ARGV_RE = re.compile(r"^[A-Za-z0-9._+@:=,/-]+\Z")
RAW_SHA256_RE = re.compile(r"^[0-9a-f]{64}\Z")
PREFIXED_SHA256_RE = re.compile(r"^sha256:([0-9a-f]{64})\Z")
ED25519_KEY_ID_RE = re.compile(r"^ed25519:([0-9a-f]{64})\Z")
ED25519_SIG_RE = re.compile(r"^ed25519-sig:([0-9a-f]{128})\Z")
UTC_TS_RE = re.compile(
    r"^([0-9]{4})-(0[1-9]|1[0-2])-(0[1-9]|[12][0-9]|3[01])"
    r"T([01][0-9]|2[0-3]):([0-5][0-9]):([0-5][0-9])Z\Z"
)

REASON_CODES: frozenset[str] = frozenset(
    {
        "ok",
        # file-exists
        "file_not_found",
        "file_empty",
        "file_digest_mismatch",
        "file_too_large",
        "file_io_error",
        "not_regular_file",
        "parent_not_directory",
        "symlink_traversal_refused",
        # unix-socket-listening
        "socket_not_found",
        "socket_not_listening",
        "socket_timeout",
        "socket_connect_error",
        "socket_stat_error",
        "not_unix_socket",
        # tcp-loopback-listening
        "tcp_port_not_listening",
        "tcp_connect_timeout",
        "tcp_connect_error",
        # command-exit
        "command_not_allowlisted",
        "command_not_found",
        "command_not_executable",
        "command_timeout",
        "command_exec_error",
        "command_terminated_by_signal",
        "command_exit_mismatch",
        # signed-peer-attestation
        "untrusted_peer",
        "peer_role_not_authorized",
        "attestation_not_found",
        "attestation_too_large",
        "attestation_io_error",
        "attestation_malformed",
        "attestation_untrusted_key",
        "attestation_invalid_signature",
        "attestation_peer_mismatch",
        "attestation_role_mismatch",
        "attestation_release_mismatch",
        "attestation_expired",
        "attestation_future_issued",
        "attestation_lifetime_exceeded",
        # unexpected probe failure (fail-closed)
        "probe_internal_error",
    }
)


# ---------------------------------------------------------------------------
# Exceptions
# ---------------------------------------------------------------------------


class InterlockSpecError(ValueError):
    """Spec, keyring, or allowlist validation failed closed."""

    def __init__(self, message: str, *, reason_code: str = "invalid_spec") -> None:
        super().__init__(message)
        self.reason_code = reason_code


class ForbiddenVariantSelectionError(InterlockSpecError):
    """Spec attempted forbidden `when_context` / variant-selection / remediation semantics."""

    def __init__(self, key: str, *, path: str = "$") -> None:
        super().__init__(
            f"REFUSED: forbidden variant-selection or remediation key {key!r} at {path} "
            "(Paper 3 / §7: interlock probes are defer-only and never select variants or remediate)",
            reason_code="forbidden_variant_selection_key",
        )
        self.forbidden_key = key
        self.spec_path = path


class _ProbeOutcome(Exception):
    """Internal fail-closed control flow returning a typed probe verdict."""

    def __init__(
        self,
        verdict: ProbeVerdict,
        reason_code: str,
        detail: Mapping[str, Any] | None = None,
    ) -> None:
        super().__init__(reason_code)
        self.verdict: ProbeVerdict = verdict
        self.reason_code = reason_code
        self.detail: dict[str, Any] = dict(detail) if detail else {}


# ---------------------------------------------------------------------------
# Strict JSON, JCS, timestamp, and Ed25519 helpers
# ---------------------------------------------------------------------------


def jcs_bytes(obj: Any) -> bytes:
    """Serialize `obj` as canonical RFC 8785 JCS UTF-8 bytes via `tools/projector.py`."""
    return bytes(_PROJECTOR._jcs_dumps(obj))


def parse_utc_timestamp(ts: Any, *, label: str) -> datetime.datetime:
    """Parse strict RFC 3339 UTC timestamp `YYYY-MM-DDTHH:MM:SSZ`."""
    if not isinstance(ts, str) or not UTC_TS_RE.match(ts):
        raise InterlockSpecError(
            f"REFUSED: {label} must be RFC 3339 UTC YYYY-MM-DDTHH:MM:SSZ",
            reason_code="invalid_timestamp",
        )
    try:
        dt = datetime.datetime.strptime(ts, "%Y-%m-%dT%H:%M:%SZ")
    except ValueError as exc:
        raise InterlockSpecError(
            f"REFUSED: {label} has invalid calendar date",
            reason_code="invalid_timestamp",
        ) from exc
    return dt.replace(tzinfo=datetime.timezone.utc)


def format_utc_timestamp(dt: datetime.datetime) -> str:
    if dt.tzinfo is None:
        raise InterlockSpecError(
            "REFUSED: timestamp must be timezone-aware UTC",
            reason_code="invalid_timestamp",
        )
    utc = dt.astimezone(datetime.timezone.utc)
    return (
        f"{utc.year:04d}-{utc.month:02d}-{utc.day:02d}"
        f"T{utc.hour:02d}:{utc.minute:02d}:{utc.second:02d}Z"
    )


def _parse_strict_json_bytes(raw: bytes, *, max_bytes: int, label: str) -> Any:
    if not isinstance(raw, (bytes, bytearray)):
        raise InterlockSpecError(f"REFUSED: {label} must be bytes", reason_code="invalid_json")
    if len(raw) == 0 or len(raw) > max_bytes:
        raise InterlockSpecError(
            f"REFUSED: {label} size {len(raw)} outside (0, {max_bytes}]",
            reason_code="size_limit_exceeded",
        )
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise InterlockSpecError(
            f"REFUSED: {label} is not valid UTF-8",
            reason_code="invalid_json",
        ) from exc

    def _no_dup_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for k, v in pairs:
            if k in out:
                raise InterlockSpecError(
                    f"REFUSED: {label} contains duplicate JSON key {k!r}",
                    reason_code="duplicate_json_key",
                )
            out[k] = v
        return out

    def _reject_const(token: str) -> Any:
        raise InterlockSpecError(
            f"REFUSED: {label} contains forbidden JSON constant {token!r}",
            reason_code="invalid_json_constant",
        )

    try:
        return json.loads(
            text,
            object_pairs_hook=_no_dup_pairs,
            parse_constant=_reject_const,
        )
    except InterlockSpecError:
        raise
    except (json.JSONDecodeError, ValueError, RecursionError) as exc:
        raise InterlockSpecError(
            f"REFUSED: {label} is not valid JSON",
            reason_code="invalid_json",
        ) from exc


def parse_ed25519_keyid(keyid: Any, *, label: str = "keyid") -> bytes:
    """Strictly validate `'ed25519:<64 lowercase hex>'` and reject small-order/non-canonical points."""
    if not isinstance(keyid, str):
        raise InterlockSpecError(f"REFUSED: {label} must be a string", reason_code="invalid_keyid")
    m = ED25519_KEY_ID_RE.match(keyid)
    if not m:
        raise InterlockSpecError(
            f"REFUSED: {label} must match ed25519:<64 lowercase hex>",
            reason_code="invalid_keyid",
        )
    raw = bytes.fromhex(m.group(1))
    pt = _APPROVAL.ed25519_decompress_point(raw)
    if pt is None:
        raise InterlockSpecError(
            f"REFUSED: {label} is not a valid canonical Ed25519 public key",
            reason_code="invalid_keyid",
        )
    if _APPROVAL._point_equal(_APPROVAL._point_mul(8, pt), _APPROVAL._NEUTRAL_POINT):
        raise InterlockSpecError(
            f"REFUSED: {label} is a forbidden small-order Ed25519 point",
            reason_code="invalid_keyid",
        )
    return raw


def _parse_ed25519_sig(sig: Any) -> bytes | None:
    if not isinstance(sig, str):
        return None
    m = ED25519_SIG_RE.match(sig)
    if not m:
        return None
    return bytes.fromhex(m.group(1))


def peer_attestation_signing_payload(unsigned_doc: Mapping[str, Any]) -> bytes:
    """Return the domain-separated RFC 8785 JCS signing payload for a peer attestation."""
    if not isinstance(unsigned_doc, Mapping):
        raise InterlockSpecError(
            "REFUSED: unsigned attestation must be a JSON object",
            reason_code="invalid_attestation",
        )
    body = {k: v for k, v in unsigned_doc.items() if k != "signature"}
    return PEER_ATTESTATION_DOMAIN_PREFIX + jcs_bytes(body)


# ---------------------------------------------------------------------------
# Caller-supplied static trust configurations (fail-closed empty defaults)
# ---------------------------------------------------------------------------


def _validate_canonical_abs_path(
    value: Any,
    *,
    label: str,
    max_len: int = MAX_PATH_LENGTH,
    allow_exec_charset_only: bool = False,
) -> str:
    if not isinstance(value, str) or not value:
        raise InterlockSpecError(
            f"REFUSED: {label} must be a non-empty string",
            reason_code="invalid_path",
        )
    if len(value) > max_len:
        raise InterlockSpecError(
            f"REFUSED: {label} exceeds maximum length {max_len}",
            reason_code="invalid_path",
        )
    if not value.startswith("/") or value == "/" or value.endswith("/"):
        raise InterlockSpecError(
            f"REFUSED: {label} must be a canonical absolute file/socket path",
            reason_code="invalid_path",
        )
    if "\x00" in value or "\n" in value or "\r" in value:
        raise InterlockSpecError(
            f"REFUSED: {label} contains forbidden control characters",
            reason_code="invalid_path",
        )
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value):
        raise InterlockSpecError(
            f"REFUSED: {label} contains forbidden control characters",
            reason_code="invalid_path",
        )
    try:
        value.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise InterlockSpecError(
            f"REFUSED: {label} is not valid UTF-8 (lone surrogates forbidden)",
            reason_code="invalid_path",
        ) from exc
    parts = value.split("/")[1:]
    if any(p in ("", ".", "..") for p in parts):
        raise InterlockSpecError(
            f"REFUSED: {label} must be normalized with no empty, '.', or '..' segments",
            reason_code="invalid_path",
        )
    if allow_exec_charset_only and not EXEC_PATH_RE.match(value):
        raise InterlockSpecError(
            f"REFUSED: {label} contains characters outside the allowed executable path alphabet",
            reason_code="invalid_executable_path",
        )
    return value


def _validate_argv_sequence(raw_argv: Any, *, label: str) -> tuple[str, ...]:
    if not isinstance(raw_argv, (list, tuple)) or not raw_argv:
        raise InterlockSpecError(
            f"REFUSED: {label} must be a non-empty sequence of strings (shell strings forbidden)",
            reason_code="invalid_argv",
        )
    if len(raw_argv) > MAX_ARGV_ITEMS:
        raise InterlockSpecError(
            f"REFUSED: {label} exceeds maximum length {MAX_ARGV_ITEMS}",
            reason_code="invalid_argv",
        )
    exe = _validate_canonical_abs_path(
        raw_argv[0],
        label=f"{label}[0]",
        allow_exec_charset_only=True,
    )
    if os.path.basename(exe).lower() in FORBIDDEN_SHELL_BASENAMES:
        raise InterlockSpecError(
            f"REFUSED: {label}[0] invokes forbidden shell interpreter",
            reason_code="shell_interpreter_refused",
        )
    checked: list[str] = [exe]
    for arg_idx, arg in enumerate(raw_argv[1:], start=1):
        if not isinstance(arg, str) or not arg or len(arg) > MAX_ARG_LENGTH:
            raise InterlockSpecError(
                f"REFUSED: {label}[{arg_idx}] must be a non-empty string <= {MAX_ARG_LENGTH} chars",
                reason_code="invalid_argv",
            )
        if not INTERLOCK_ARGV_RE.match(arg):
            raise InterlockSpecError(
                f"REFUSED: {label}[{arg_idx}] contains characters outside interlock_argv ASCII alphabet",
                reason_code="invalid_argv",
            )
        checked.append(arg)
    return tuple(checked)


@dataclasses.dataclass(frozen=True)
class CommandAllowlist:
    """Static caller-supplied allowlist pinning EXACT full `argv` tuples `(abs_path, *args)`.

    Defaults to EMPTY (fail-closed: `command-exit` probes never execute any command unless
    the exact `argv` tuple is explicitly allowlisted by the caller). Shell interpreters are
    structurally refused. Like `common.schema.json#/$defs/interlock_argv`, this allowlist is
    not a sandbox: read-only behavior is enforced by the caller pinning exact safe argv tuples.
    """

    entries: frozenset[tuple[str, ...]] = frozenset()

    def __post_init__(self) -> None:
        if not isinstance(self.entries, frozenset):
            raise InterlockSpecError(
                "REFUSED: CommandAllowlist.entries must be a frozenset",
                reason_code="invalid_allowlist",
            )
        for item in self.entries:
            if not isinstance(item, tuple) or not item:
                raise InterlockSpecError(
                    "REFUSED: CommandAllowlist entries must be non-empty argv string tuples",
                    reason_code="invalid_allowlist",
                )
            _validate_argv_sequence(item, label="allowlisted argv")

    @classmethod
    def from_paths(cls, paths: Sequence[str]) -> CommandAllowlist:
        """Pin exact zero-argument executable invocations `(abs_path,)`."""
        argvs: set[tuple[str, ...]] = set()
        for raw in paths:
            checked = _validate_argv_sequence([raw], label="allowlisted executable path")
            argvs.add(checked)
        return cls(frozenset(argvs))

    @classmethod
    def from_argvs(cls, argvs: Sequence[Sequence[str]]) -> CommandAllowlist:
        """Pin exact full-argv invocations `(abs_path, arg1, ...)`."""
        pinned: set[tuple[str, ...]] = set()
        for raw_argv in argvs:
            pinned.add(_validate_argv_sequence(raw_argv, label="allowlisted argv"))
        return cls(frozenset(pinned))

    def is_allowed(self, argv: Sequence[str] | str) -> bool:
        if isinstance(argv, str):
            norm = (argv,)
        elif isinstance(argv, (list, tuple)) and argv and all(isinstance(x, str) for x in argv):
            norm = tuple(argv)
        else:
            return False
        exe = norm[0]
        if not exe.startswith("/"):
            return False
        if os.path.basename(exe).lower() in FORBIDDEN_SHELL_BASENAMES:
            return False
        return norm in self.entries


EMPTY_COMMAND_ALLOWLIST = CommandAllowlist()


@dataclasses.dataclass(frozen=True)
class TrustedPeer:
    """Explicitly trusted peer entry in a caller-supplied `PeerTrustKeyring`.

    Both `keyids` and `allowed_roles` MUST be non-empty (fail-closed: an entry with no
    authorized roles is rejected).
    """

    peer_id: str
    keyids: frozenset[str]
    allowed_roles: frozenset[str]

    def __post_init__(self) -> None:
        if not isinstance(self.peer_id, str) or not PEER_ID_RE.match(self.peer_id):
            raise InterlockSpecError(
                "REFUSED: invalid trusted peer_id",
                reason_code="invalid_keyring",
            )
        if not isinstance(self.keyids, frozenset) or not self.keyids:
            raise InterlockSpecError(
                "REFUSED: trusted peer must specify at least one Ed25519 keyid",
                reason_code="invalid_keyring",
            )
        for kid in self.keyids:
            parse_ed25519_keyid(kid, label=f"peer {self.peer_id!r} keyid")
        if not isinstance(self.allowed_roles, frozenset) or not self.allowed_roles:
            raise InterlockSpecError(
                "REFUSED: trusted peer must specify a non-empty allowed_roles set",
                reason_code="invalid_keyring",
            )
        for role in self.allowed_roles:
            if not isinstance(role, str) or not IDENTIFIER_RE.match(role):
                raise InterlockSpecError(
                    "REFUSED: invalid role in trusted peer allowed_roles",
                    reason_code="invalid_keyring",
                )


@dataclasses.dataclass(frozen=True)
class PeerTrustKeyring:
    """Explicit caller-supplied trust keyring for `signed-peer-attestation` probes.

    Defaults to EMPTY (fail-closed: no peer attestation is accepted without an explicit
    caller-supplied keyring entry).
    """

    peers: Mapping[str, TrustedPeer] = dataclasses.field(default_factory=dict)

    def __post_init__(self) -> None:
        normalized: dict[str, TrustedPeer] = {}
        for peer_id, entry in self.peers.items():
            if not isinstance(entry, TrustedPeer) or entry.peer_id != peer_id:
                raise InterlockSpecError(
                    "REFUSED: PeerTrustKeyring key must match TrustedPeer.peer_id",
                    reason_code="invalid_keyring",
                )
            normalized[peer_id] = entry
        object.__setattr__(self, "peers", types.MappingProxyType(normalized))

    def get(self, peer_id: str) -> TrustedPeer | None:
        return self.peers.get(peer_id)

    @classmethod
    def from_dict(cls, doc: Any) -> PeerTrustKeyring:
        if not isinstance(doc, dict):
            raise InterlockSpecError(
                "REFUSED: peer keyring must be a JSON object",
                reason_code="invalid_keyring",
            )
        allowed_top = {"schema_version", "peers"}
        unknown_top = set(doc.keys()) - allowed_top
        if unknown_top:
            raise InterlockSpecError(
                f"REFUSED: unknown keyring keys: {sorted(unknown_top)}",
                reason_code="invalid_keyring",
            )
        sv = doc.get("schema_version", 1)
        if type(sv) is not int or sv != 1:
            raise InterlockSpecError(
                "REFUSED: peer keyring schema_version must be integer 1",
                reason_code="invalid_keyring",
            )
        raw_peers = doc.get("peers")
        if not isinstance(raw_peers, dict):
            raise InterlockSpecError(
                "REFUSED: peer keyring 'peers' must be an object",
                reason_code="invalid_keyring",
            )
        out: dict[str, TrustedPeer] = {}
        for peer_id, pdoc in raw_peers.items():
            if not isinstance(pdoc, dict):
                raise InterlockSpecError(
                    f"REFUSED: peer keyring entry {peer_id!r} must be an object",
                    reason_code="invalid_keyring",
                )
            unknown_p = set(pdoc.keys()) - {"keyids", "allowed_roles"}
            if unknown_p:
                raise InterlockSpecError(
                    f"REFUSED: unknown keys in peer {peer_id!r}: {sorted(unknown_p)}",
                    reason_code="invalid_keyring",
                )
            raw_keyids = pdoc.get("keyids")
            if not isinstance(raw_keyids, list) or not raw_keyids:
                raise InterlockSpecError(
                    f"REFUSED: peer {peer_id!r} 'keyids' must be a non-empty list",
                    reason_code="invalid_keyring",
                )
            for kid in raw_keyids:
                if type(kid) is not str or not kid:
                    raise InterlockSpecError(
                        f"REFUSED: peer {peer_id!r} 'keyids' entries must be non-empty strings",
                        reason_code="invalid_keyring",
                    )
            if len(raw_keyids) != len(set(raw_keyids)):
                raise InterlockSpecError(
                    f"REFUSED: peer {peer_id!r} contains duplicate keyids",
                    reason_code="invalid_keyring",
                )
            raw_roles = pdoc.get("allowed_roles")
            if not isinstance(raw_roles, list) or not raw_roles:
                raise InterlockSpecError(
                    f"REFUSED: peer {peer_id!r} 'allowed_roles' must be a non-empty list",
                    reason_code="invalid_keyring",
                )
            for role in raw_roles:
                if type(role) is not str or not role:
                    raise InterlockSpecError(
                        f"REFUSED: peer {peer_id!r} 'allowed_roles' entries must be non-empty strings",
                        reason_code="invalid_keyring",
                    )
            out[peer_id] = TrustedPeer(
                peer_id=peer_id,
                keyids=frozenset(raw_keyids),
                allowed_roles=frozenset(raw_roles),
            )
        return cls(peers=out)

    @classmethod
    def from_json_bytes(cls, raw: bytes) -> PeerTrustKeyring:
        doc = _parse_strict_json_bytes(raw, max_bytes=MAX_KEYRING_BYTES, label="peer keyring")
        return cls.from_dict(doc)

    @classmethod
    def from_file(cls, path: Path) -> PeerTrustKeyring:
        raw = _read_cli_input_file(path, max_bytes=MAX_KEYRING_BYTES, label="peer keyring")
        return cls.from_json_bytes(raw)


EMPTY_PEER_KEYRING = PeerTrustKeyring()


# ---------------------------------------------------------------------------
# Typed probe spec dataclasses
# ---------------------------------------------------------------------------


@dataclasses.dataclass(frozen=True)
class FileExistsProbe:
    id: str
    path: str
    no_follow: bool = True
    non_empty: bool = False
    sha256: str | None = None
    max_bytes: int = DEFAULT_FILE_HASH_BYTES
    kind: Literal["file-exists"] = "file-exists"


@dataclasses.dataclass(frozen=True)
class UnixSocketListeningProbe:
    id: str
    path: str
    timeout_seconds: float = DEFAULT_SOCKET_TIMEOUT_SECONDS
    no_follow: bool = True
    kind: Literal["unix-socket-listening"] = "unix-socket-listening"


@dataclasses.dataclass(frozen=True)
class TcpLoopbackListeningProbe:
    id: str
    host: Literal["127.0.0.1", "::1"]
    port: int
    timeout_seconds: float = DEFAULT_SOCKET_TIMEOUT_SECONDS
    kind: Literal["tcp-loopback-listening"] = "tcp-loopback-listening"


@dataclasses.dataclass(frozen=True)
class CommandExitProbe:
    id: str
    argv: tuple[str, ...]
    expected_exit_code: int = 0
    timeout_seconds: float = DEFAULT_COMMAND_TIMEOUT_SECONDS
    kind: Literal["command-exit"] = "command-exit"


@dataclasses.dataclass(frozen=True)
class SignedPeerAttestationProbe:
    id: str
    path: str
    peer_id: str
    role: str
    release_digest: str
    no_follow: bool = True
    max_clock_skew_seconds: int = 0
    max_ttl_seconds: int = DEFAULT_MAX_ATTESTATION_TTL_SECONDS
    kind: Literal["signed-peer-attestation"] = "signed-peer-attestation"


ProbeSpec = Union[
    FileExistsProbe,
    UnixSocketListeningProbe,
    TcpLoopbackListeningProbe,
    CommandExitProbe,
    SignedPeerAttestationProbe,
]


@dataclasses.dataclass(frozen=True)
class BundleInterlockSpec:
    bundle: str
    probes: tuple[ProbeSpec, ...]
    schema_version: Literal[1] = 1
    blocks: Literal["enclosing-bundle"] = "enclosing-bundle"
    report: Literal[True] = True


# ---------------------------------------------------------------------------
# Evaluation report dataclasses
# ---------------------------------------------------------------------------


@dataclasses.dataclass(frozen=True)
class ProbeResult:
    id: str
    kind: ProbeKind
    verdict: ProbeVerdict
    reason_code: str
    detail: Mapping[str, Any] = dataclasses.field(default_factory=dict)

    def __post_init__(self) -> None:
        if self.verdict not in ("satisfied", "defer", "inconclusive"):
            raise ValueError(f"illegal probe verdict {self.verdict!r}")
        if self.reason_code not in REASON_CODES:
            raise ValueError(f"illegal opaque reason_code {self.reason_code!r}")
        object.__setattr__(self, "detail", dict(self.detail))

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "id": self.id,
            "kind": self.kind,
            "verdict": self.verdict,
            "reason_code": self.reason_code,
        }
        if self.detail:
            out["detail"] = dict(self.detail)
        return out


@dataclasses.dataclass(frozen=True)
class BundleEvaluationReport:
    bundle: str
    action: InterlockAction
    evaluated_utc: str
    probes: tuple[ProbeResult, ...]
    deferrals: tuple[dict[str, str], ...]
    schema_version: Literal[1] = 1
    blocks: Literal["enclosing-bundle"] = "enclosing-bundle"
    report: Literal[True] = True

    def __post_init__(self) -> None:
        if self.action not in ("proceed", "defer"):
            raise ValueError(f"illegal interlock action {self.action!r}")

    def to_dict(self) -> dict[str, Any]:
        satisfied_count = sum(1 for p in self.probes if p.verdict == "satisfied")
        defer_count = sum(1 for p in self.probes if p.verdict == "defer")
        inconclusive_count = sum(1 for p in self.probes if p.verdict == "inconclusive")
        return {
            "schema_version": self.schema_version,
            "bundle": self.bundle,
            "blocks": self.blocks,
            "report": self.report,
            "action": self.action,
            "evaluated_utc": self.evaluated_utc,
            "probe_count": len(self.probes),
            "satisfied_count": satisfied_count,
            "defer_count": defer_count,
            "inconclusive_count": inconclusive_count,
            "probes": [p.to_dict() for p in self.probes],
            "deferrals": [dict(d) for d in self.deferrals],
        }


# ---------------------------------------------------------------------------
# Strict spec validation (Paper 3 / §7 anti-when_context + closed schemas)
# ---------------------------------------------------------------------------


def _scan_forbidden_variant_keys(obj: Any, *, path: str = "$", depth: int = 0) -> None:
    """Recursively refuse any forbidden `when_context` / variant-selection / remediation key."""
    if depth > 32:
        raise InterlockSpecError(
            "REFUSED: interlock spec nesting depth exceeded",
            reason_code="spec_depth_exceeded",
        )
    if isinstance(obj, dict):
        for k, v in obj.items():
            if not isinstance(k, str):
                raise InterlockSpecError(
                    f"REFUSED: non-string key at {path}",
                    reason_code="invalid_spec",
                )
            if k in FORBIDDEN_VARIANT_SELECTION_KEYS:
                raise ForbiddenVariantSelectionError(k, path=path)
            _scan_forbidden_variant_keys(v, path=f"{path}.{k}", depth=depth + 1)
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            _scan_forbidden_variant_keys(item, path=f"{path}[{idx}]", depth=depth + 1)


def _check_bool(val: Any, *, label: str) -> bool:
    if not isinstance(val, bool):
        raise InterlockSpecError(
            f"REFUSED: {label} must be a boolean",
            reason_code="invalid_type",
        )
    return val


def _check_int_range(val: Any, *, label: str, minimum: int, maximum: int) -> int:
    if type(val) is not int:
        raise InterlockSpecError(
            f"REFUSED: {label} must be an integer",
            reason_code="invalid_type",
        )
    if val < minimum or val > maximum:
        raise InterlockSpecError(
            f"REFUSED: {label} must be in [{minimum}, {maximum}]",
            reason_code="out_of_range",
        )
    return val


def _check_timeout(val: Any, *, label: str, maximum: float) -> float:
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        raise InterlockSpecError(
            f"REFUSED: {label} must be a finite number",
            reason_code="invalid_type",
        )
    if isinstance(val, float) and not math.isfinite(val):
        raise InterlockSpecError(
            f"REFUSED: {label} must be in (0, {maximum}]",
            reason_code="out_of_range",
        )
    if val <= 0 or val > maximum:
        raise InterlockSpecError(
            f"REFUSED: {label} must be in (0, {maximum}]",
            reason_code="out_of_range",
        )
    return float(val)


def _check_const_blocks_and_report(doc: Mapping[str, Any], *, label: str) -> None:
    if "blocks" in doc:
        if doc["blocks"] != "enclosing-bundle":
            raise InterlockSpecError(
                f"REFUSED: {label}.blocks must be 'enclosing-bundle' (§7: blast radius cannot be narrowed)",
                reason_code="blast_radius_narrowing_refused",
            )
    if "report" in doc:
        if doc["report"] is not True:
            raise InterlockSpecError(
                f"REFUSED: {label}.report must be true (§7: reporting cannot be silenced)",
                reason_code="report_silencing_refused",
            )


def _check_allowed_keys(doc: Mapping[str, Any], allowed: frozenset[str], *, label: str) -> None:
    for k in doc:
        if k in FORBIDDEN_VARIANT_SELECTION_KEYS:
            raise ForbiddenVariantSelectionError(k, path=label)
    unknown = set(doc.keys()) - allowed
    if unknown:
        raise InterlockSpecError(
            f"REFUSED: unknown key(s) in {label}: {sorted(unknown)}",
            reason_code="unknown_field",
        )


def _parse_optional_sha256(val: Any, *, label: str) -> str | None:
    if val is None:
        return None
    if not isinstance(val, str):
        raise InterlockSpecError(
            f"REFUSED: {label} must be a sha256 hex string",
            reason_code="invalid_digest",
        )
    m = PREFIXED_SHA256_RE.match(val)
    if m:
        return m.group(1)
    if RAW_SHA256_RE.match(val):
        return val
    raise InterlockSpecError(
        f"REFUSED: {label} must match sha256:<64 lowercase hex> or <64 lowercase hex>",
        reason_code="invalid_digest",
    )


def _parse_probe(raw: Any, *, index: int) -> ProbeSpec:
    label = f"probes[{index}]"
    if not isinstance(raw, dict):
        raise InterlockSpecError(
            f"REFUSED: {label} must be a JSON object",
            reason_code="invalid_spec",
        )
    _scan_forbidden_variant_keys(raw, path=label)
    _check_const_blocks_and_report(raw, label=label)

    probe_id = raw.get("id")
    if not isinstance(probe_id, str) or not IDENTIFIER_RE.match(probe_id):
        raise InterlockSpecError(
            f"REFUSED: {label}.id must be a lowercase kebab identifier",
            reason_code="invalid_identifier",
        )

    kind = raw.get("kind")
    if not isinstance(kind, str) or kind not in PROBE_KINDS:
        raise InterlockSpecError(
            f"REFUSED: {label}.kind {kind!r} is not in closed probe kind set {sorted(PROBE_KINDS)}",
            reason_code="unknown_probe_kind",
        )

    common_keys = frozenset({"id", "kind", "blocks", "report"})

    if kind == "file-exists":
        _check_allowed_keys(
            raw,
            common_keys | {"path", "no_follow", "non_empty", "sha256", "max_bytes"},
            label=label,
        )
        path = _validate_canonical_abs_path(raw.get("path"), label=f"{label}.path")
        no_follow = _check_bool(raw.get("no_follow", True), label=f"{label}.no_follow")
        non_empty = _check_bool(raw.get("non_empty", False), label=f"{label}.non_empty")
        sha256_hex = (
            _parse_optional_sha256(raw["sha256"], label=f"{label}.sha256")
            if "sha256" in raw
            else None
        )
        max_bytes = _check_int_range(
            raw.get("max_bytes", DEFAULT_FILE_HASH_BYTES),
            label=f"{label}.max_bytes",
            minimum=1,
            maximum=MAX_FILE_HASH_BYTES,
        )
        return FileExistsProbe(
            id=probe_id,
            path=path,
            no_follow=no_follow,
            non_empty=non_empty,
            sha256=sha256_hex,
            max_bytes=max_bytes,
        )

    if kind == "unix-socket-listening":
        _check_allowed_keys(
            raw,
            common_keys | {"path", "timeout_seconds", "no_follow"},
            label=label,
        )
        path = _validate_canonical_abs_path(raw.get("path"), label=f"{label}.path")
        if len(path.encode("utf-8")) > MAX_UNIX_SOCKET_PATH_BYTES:
            raise InterlockSpecError(
                f"REFUSED: {label}.path exceeds POSIX AF_UNIX path byte limit ({MAX_UNIX_SOCKET_PATH_BYTES})",
                reason_code="invalid_path",
            )
        timeout_seconds = _check_timeout(
            raw.get("timeout_seconds", DEFAULT_SOCKET_TIMEOUT_SECONDS),
            label=f"{label}.timeout_seconds",
            maximum=MAX_SOCKET_TIMEOUT_SECONDS,
        )
        no_follow = _check_bool(raw.get("no_follow", True), label=f"{label}.no_follow")
        return UnixSocketListeningProbe(
            id=probe_id,
            path=path,
            timeout_seconds=timeout_seconds,
            no_follow=no_follow,
        )

    if kind == "tcp-loopback-listening":
        _check_allowed_keys(
            raw,
            common_keys | {"host", "port", "timeout_seconds"},
            label=label,
        )
        host = raw.get("host")
        if not isinstance(host, str) or host not in ALLOWED_LOOPBACK_HOSTS:
            raise InterlockSpecError(
                f"REFUSED: {label}.host must be literal loopback '127.0.0.1' or '::1' "
                "(Paper 3: non-loopback / external network-trust sensors are forbidden)",
                reason_code="non_loopback_host_refused",
            )
        port = _check_int_range(raw.get("port"), label=f"{label}.port", minimum=1, maximum=65535)
        timeout_seconds = _check_timeout(
            raw.get("timeout_seconds", DEFAULT_SOCKET_TIMEOUT_SECONDS),
            label=f"{label}.timeout_seconds",
            maximum=MAX_SOCKET_TIMEOUT_SECONDS,
        )
        return TcpLoopbackListeningProbe(
            id=probe_id,
            host=host,  # type: ignore[arg-type]
            port=port,
            timeout_seconds=timeout_seconds,
        )

    if kind == "command-exit":
        _check_allowed_keys(
            raw,
            common_keys | {"argv", "expected_exit_code", "timeout_seconds"},
            label=label,
        )
        raw_argv = raw.get("argv")
        if not isinstance(raw_argv, list):
            raise InterlockSpecError(
                f"REFUSED: {label}.argv must be a non-empty list of strings (shell strings forbidden)",
                reason_code="invalid_argv",
            )
        checked_argv = _validate_argv_sequence(raw_argv, label=f"{label}.argv")
        expected_exit = _check_int_range(
            raw.get("expected_exit_code", 0),
            label=f"{label}.expected_exit_code",
            minimum=0,
            maximum=255,
        )
        timeout_seconds = _check_timeout(
            raw.get("timeout_seconds", DEFAULT_COMMAND_TIMEOUT_SECONDS),
            label=f"{label}.timeout_seconds",
            maximum=MAX_COMMAND_TIMEOUT_SECONDS,
        )
        return CommandExitProbe(
            id=probe_id,
            argv=checked_argv,
            expected_exit_code=expected_exit,
            timeout_seconds=timeout_seconds,
        )

    if kind == "signed-peer-attestation":
        _check_allowed_keys(
            raw,
            common_keys
            | {
                "path",
                "peer_id",
                "role",
                "release_digest",
                "no_follow",
                "max_clock_skew_seconds",
                "max_ttl_seconds",
            },
            label=label,
        )
        path = _validate_canonical_abs_path(raw.get("path"), label=f"{label}.path")
        peer_id = raw.get("peer_id")
        if not isinstance(peer_id, str) or not PEER_ID_RE.match(peer_id):
            raise InterlockSpecError(
                f"REFUSED: {label}.peer_id must be a valid peer identifier",
                reason_code="invalid_identifier",
            )
        role = raw.get("role")
        if not isinstance(role, str) or not IDENTIFIER_RE.match(role):
            raise InterlockSpecError(
                f"REFUSED: {label}.role must be a lowercase kebab identifier",
                reason_code="invalid_identifier",
            )
        release_digest = raw.get("release_digest")
        if not isinstance(release_digest, str) or not PREFIXED_SHA256_RE.match(release_digest):
            raise InterlockSpecError(
                f"REFUSED: {label}.release_digest must match sha256:<64 lowercase hex>",
                reason_code="invalid_digest",
            )
        no_follow = _check_bool(raw.get("no_follow", True), label=f"{label}.no_follow")
        max_skew = _check_int_range(
            raw.get("max_clock_skew_seconds", 0),
            label=f"{label}.max_clock_skew_seconds",
            minimum=0,
            maximum=MAX_CLOCK_SKEW_SECONDS,
        )
        max_ttl = _check_int_range(
            raw.get("max_ttl_seconds", DEFAULT_MAX_ATTESTATION_TTL_SECONDS),
            label=f"{label}.max_ttl_seconds",
            minimum=1,
            maximum=MAX_ATTESTATION_TTL_SECONDS,
        )
        return SignedPeerAttestationProbe(
            id=probe_id,
            path=path,
            peer_id=peer_id,
            role=role,
            release_digest=release_digest,
            no_follow=no_follow,
            max_clock_skew_seconds=max_skew,
            max_ttl_seconds=max_ttl,
        )

    raise InterlockSpecError(
        f"REFUSED: unsupported probe kind {kind!r}",
        reason_code="unknown_probe_kind",
    )


def parse_bundle_spec(doc: Any) -> BundleInterlockSpec:
    """Validate and parse an in-memory bundle interlock specification dict."""
    if not isinstance(doc, dict):
        raise InterlockSpecError(
            "REFUSED: bundle interlock spec must be a JSON object",
            reason_code="invalid_spec",
        )
    _scan_forbidden_variant_keys(doc, path="$")
    _check_allowed_keys(
        doc,
        frozenset({"schema_version", "bundle", "blocks", "report", "probes"}),
        label="$",
    )
    _check_const_blocks_and_report(doc, label="$")

    sv = doc.get("schema_version", SPEC_SCHEMA_VERSION)
    if type(sv) is not int or sv != SPEC_SCHEMA_VERSION:
        raise InterlockSpecError(
            f"REFUSED: schema_version must be integer {SPEC_SCHEMA_VERSION}",
            reason_code="invalid_schema_version",
        )

    bundle = doc.get("bundle")
    if not isinstance(bundle, str) or not IDENTIFIER_RE.match(bundle):
        raise InterlockSpecError(
            "REFUSED: bundle must be a lowercase kebab identifier",
            reason_code="invalid_identifier",
        )

    raw_probes = doc.get("probes")
    if not isinstance(raw_probes, list):
        raise InterlockSpecError(
            "REFUSED: probes must be a list",
            reason_code="invalid_type",
        )
    if len(raw_probes) < 1 or len(raw_probes) > MAX_PROBES:
        raise InterlockSpecError(
            f"REFUSED: probes count {len(raw_probes)} must be in [1, {MAX_PROBES}]",
            reason_code="probe_count_out_of_range",
        )

    parsed_probes: list[ProbeSpec] = []
    seen_ids: set[str] = set()
    for idx, raw_probe in enumerate(raw_probes):
        probe = _parse_probe(raw_probe, index=idx)
        if probe.id in seen_ids:
            raise InterlockSpecError(
                f"REFUSED: duplicate probe id {probe.id!r} in bundle {bundle!r}",
                reason_code="duplicate_probe_id",
            )
        seen_ids.add(probe.id)
        parsed_probes.append(probe)

    return BundleInterlockSpec(bundle=bundle, probes=tuple(parsed_probes))


def parse_bundle_spec_bytes(raw: bytes) -> BundleInterlockSpec:
    """Strictly parse JSON bytes (rejecting duplicate keys and NaN/Inf) into a `BundleInterlockSpec`."""
    doc = _parse_strict_json_bytes(raw, max_bytes=MAX_SPEC_BYTES, label="interlock spec")
    return parse_bundle_spec(doc)


def _read_cli_input_file(path: Path, *, max_bytes: int, label: str) -> bytes:
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    try:
        os.fspath(path).encode("utf-8")
    except UnicodeEncodeError as exc:
        raise InterlockSpecError(
            f"REFUSED: {label} path is not valid UTF-8",
            reason_code="unreadable_input",
        ) from exc
    try:
        st_pre = os.lstat(os.fspath(path))
    except OSError as exc:
        raise InterlockSpecError(
            f"REFUSED: cannot stat {label}: {exc.strerror or type(exc).__name__}",
            reason_code="unreadable_input",
        ) from exc
    if stat.S_ISLNK(st_pre.st_mode):
        raise InterlockSpecError(
            f"REFUSED: {label} symlink refused",
            reason_code="unreadable_input",
        )
    if not stat.S_ISREG(st_pre.st_mode):
        raise InterlockSpecError(
            f"REFUSED: {label} must be a regular file",
            reason_code="unreadable_input",
        )
    try:
        fd = os.open(os.fspath(path), flags)
    except OSError as exc:
        raise InterlockSpecError(
            f"REFUSED: cannot open {label}: {exc.strerror or type(exc).__name__}",
            reason_code="unreadable_input",
        ) from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise InterlockSpecError(
                f"REFUSED: {label} must be a regular file",
                reason_code="unreadable_input",
            )
        if st.st_size > max_bytes:
            raise InterlockSpecError(
                f"REFUSED: {label} exceeds maximum {max_bytes} bytes",
                reason_code="size_limit_exceeded",
            )
        chunks: list[bytes] = []
        total = 0
        while True:
            buf = os.read(fd, 65536)
            if not buf:
                break
            total += len(buf)
            if total > max_bytes:
                raise InterlockSpecError(
                    f"REFUSED: {label} exceeded maximum {max_bytes} bytes while reading",
                    reason_code="size_limit_exceeded",
                )
            chunks.append(buf)
        return b"".join(chunks)
    finally:
        os.close(fd)


def load_bundle_spec(path: Path) -> BundleInterlockSpec:
    """Load and strictly validate a `BundleInterlockSpec` JSON file from disk."""
    raw = _read_cli_input_file(path, max_bytes=MAX_SPEC_BYTES, label="interlock spec")
    return parse_bundle_spec_bytes(raw)


# ---------------------------------------------------------------------------
# Safe read-only filesystem & socket helpers
# ---------------------------------------------------------------------------


def _walk_parent_dir_nofollow(
    path_str: str,
    *,
    missing_reason: str,
    io_error_reason: str,
) -> tuple[int, str]:
    """Walk intermediate path components from `/` with `O_NOFOLLOW | O_DIRECTORY`.

    Returns `(parent_dir_fd, leaf_name)`. Caller owns closing `parent_dir_fd`.
    """
    parts = path_str.split("/")[1:]
    dir_flags = (
        os.O_RDONLY
        | getattr(os, "O_DIRECTORY", 0)
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    try:
        cur_fd = os.open("/", os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_CLOEXEC", 0))
    except OSError as exc:
        raise _ProbeOutcome("inconclusive", io_error_reason) from exc

    try:
        for part in parts[:-1]:
            try:
                st = os.lstat(part, dir_fd=cur_fd)
            except FileNotFoundError as exc:
                raise _ProbeOutcome("defer", missing_reason) from exc
            except OSError as exc:
                raise _ProbeOutcome("inconclusive", io_error_reason) from exc
            if stat.S_ISLNK(st.st_mode):
                raise _ProbeOutcome("inconclusive", "symlink_traversal_refused")
            if not stat.S_ISDIR(st.st_mode):
                raise _ProbeOutcome("inconclusive", "parent_not_directory")
            try:
                nxt_fd = os.open(part, dir_flags, dir_fd=cur_fd)
            except OSError as exc:
                if exc.errno == errno.ELOOP:
                    raise _ProbeOutcome("inconclusive", "symlink_traversal_refused") from exc
                if exc.errno == errno.ENOENT:
                    raise _ProbeOutcome("defer", missing_reason) from exc
                if exc.errno == errno.ENOTDIR:
                    raise _ProbeOutcome("inconclusive", "parent_not_directory") from exc
                raise _ProbeOutcome("inconclusive", io_error_reason) from exc
            os.close(cur_fd)
            cur_fd = nxt_fd
        return cur_fd, parts[-1]
    except BaseException:
        os.close(cur_fd)
        raise


def _open_regular_file_safe(
    path_str: str,
    *,
    no_follow: bool,
    missing_reason: str,
    io_error_reason: str,
) -> tuple[int, os.stat_result]:
    """Open a regular file read-only + non-blocking without touching devices/FIFOs."""
    if no_follow:
        parent_fd, leaf = _walk_parent_dir_nofollow(
            path_str,
            missing_reason=missing_reason,
            io_error_reason=io_error_reason,
        )
        try:
            try:
                st_pre = os.lstat(leaf, dir_fd=parent_fd)
            except FileNotFoundError as exc:
                raise _ProbeOutcome("defer", missing_reason) from exc
            except OSError as exc:
                raise _ProbeOutcome("inconclusive", io_error_reason) from exc
            if stat.S_ISLNK(st_pre.st_mode):
                raise _ProbeOutcome("inconclusive", "symlink_traversal_refused")
            if not stat.S_ISREG(st_pre.st_mode):
                raise _ProbeOutcome("inconclusive", "not_regular_file")

            file_flags = (
                os.O_RDONLY
                | getattr(os, "O_NOFOLLOW", 0)
                | getattr(os, "O_NONBLOCK", 0)
                | getattr(os, "O_CLOEXEC", 0)
            )
            try:
                fd = os.open(leaf, file_flags, dir_fd=parent_fd)
            except OSError as exc:
                if exc.errno in (errno.ELOOP, getattr(errno, "EMLINK", -1)):
                    raise _ProbeOutcome("inconclusive", "symlink_traversal_refused") from exc
                if exc.errno == errno.ENOENT:
                    raise _ProbeOutcome("defer", missing_reason) from exc
                raise _ProbeOutcome("inconclusive", io_error_reason) from exc
        finally:
            os.close(parent_fd)
    else:
        try:
            st_pre = os.stat(path_str)
        except FileNotFoundError as exc:
            raise _ProbeOutcome("defer", missing_reason) from exc
        except NotADirectoryError as exc:
            raise _ProbeOutcome("inconclusive", "parent_not_directory") from exc
        except OSError as exc:
            raise _ProbeOutcome("inconclusive", io_error_reason) from exc
        if not stat.S_ISREG(st_pre.st_mode):
            raise _ProbeOutcome("inconclusive", "not_regular_file")

        file_flags = (
            os.O_RDONLY
            | getattr(os, "O_NONBLOCK", 0)
            | getattr(os, "O_CLOEXEC", 0)
        )
        try:
            fd = os.open(path_str, file_flags)
        except FileNotFoundError as exc:
            raise _ProbeOutcome("defer", missing_reason) from exc
        except OSError as exc:
            raise _ProbeOutcome("inconclusive", io_error_reason) from exc

    try:
        st_open = os.fstat(fd)
        if not stat.S_ISREG(st_open.st_mode):
            raise _ProbeOutcome("inconclusive", "not_regular_file")
        return fd, st_open
    except BaseException:
        os.close(fd)
        raise


def _read_fd_bounded(
    fd: int,
    *,
    max_bytes: int,
    too_large_reason: str,
    io_error_reason: str,
) -> bytes:
    chunks: list[bytes] = []
    total = 0
    while True:
        try:
            buf = os.read(fd, 65536)
        except OSError as exc:
            raise _ProbeOutcome("inconclusive", io_error_reason) from exc
        if not buf:
            break
        total += len(buf)
        if total > max_bytes:
            raise _ProbeOutcome("inconclusive", too_large_reason)
        chunks.append(buf)
    return b"".join(chunks)


def _connect_probe_nonblocking(
    family: int,
    address: Any,
    *,
    timeout_seconds: float,
    refused_reason: str,
    timeout_reason: str,
    error_reason: str,
) -> None:
    """Perform a bounded-timeout non-blocking connect probe, writing zero bytes and closing immediately."""
    sock: socket.socket | None = None
    try:
        sock = socket.socket(family, socket.SOCK_STREAM)
        sock.setblocking(False)
        err = sock.connect_ex(address)
        if err == 0:
            return
        if err in (errno.EINPROGRESS, errno.EAGAIN, errno.EWOULDBLOCK):
            with selectors.DefaultSelector() as selector:
                selector.register(sock, selectors.EVENT_WRITE)
                events = selector.select(timeout=timeout_seconds)
            if not events:
                raise _ProbeOutcome("inconclusive", timeout_reason)
            so_err = sock.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
            if so_err == 0:
                return
            err = so_err
        if err in (errno.ECONNREFUSED, errno.ENOENT):
            raise _ProbeOutcome("defer", refused_reason)
        raise _ProbeOutcome("inconclusive", error_reason)
    except _ProbeOutcome:
        raise
    except OSError as exc:
        if exc.errno in (errno.ECONNREFUSED, errno.ENOENT):
            raise _ProbeOutcome("defer", refused_reason) from exc
        raise _ProbeOutcome("inconclusive", error_reason) from exc
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass


# ---------------------------------------------------------------------------
# Individual probe evaluators (strictly read-only, defer-only)
# ---------------------------------------------------------------------------


def _eval_file_exists(probe: FileExistsProbe) -> ProbeResult:
    try:
        fd, st = _open_regular_file_safe(
            probe.path,
            no_follow=probe.no_follow,
            missing_reason="file_not_found",
            io_error_reason="file_io_error",
        )
        try:
            if probe.sha256 is not None:
                if st.st_size > probe.max_bytes:
                    return ProbeResult(
                        id=probe.id,
                        kind=probe.kind,
                        verdict="inconclusive",
                        reason_code="file_too_large",
                    )
                hasher = hashlib.sha256()
                total = 0
                while True:
                    try:
                        chunk = os.read(fd, 65536)
                    except OSError:
                        return ProbeResult(
                            id=probe.id,
                            kind=probe.kind,
                            verdict="inconclusive",
                            reason_code="file_io_error",
                        )
                    if not chunk:
                        break
                    total += len(chunk)
                    if total > probe.max_bytes:
                        return ProbeResult(
                            id=probe.id,
                            kind=probe.kind,
                            verdict="inconclusive",
                            reason_code="file_too_large",
                        )
                    hasher.update(chunk)
                if probe.non_empty and total == 0:
                    return ProbeResult(
                        id=probe.id,
                        kind=probe.kind,
                        verdict="defer",
                        reason_code="file_empty",
                    )
                if not hmac.compare_digest(hasher.hexdigest(), probe.sha256):
                    return ProbeResult(
                        id=probe.id,
                        kind=probe.kind,
                        verdict="defer",
                        reason_code="file_digest_mismatch",
                    )
            elif probe.non_empty and st.st_size == 0:
                try:
                    sample = os.read(fd, 1)
                except OSError:
                    return ProbeResult(
                        id=probe.id,
                        kind=probe.kind,
                        verdict="inconclusive",
                        reason_code="file_io_error",
                    )
                if not sample:
                    return ProbeResult(
                        id=probe.id,
                        kind=probe.kind,
                        verdict="defer",
                        reason_code="file_empty",
                    )
        finally:
            os.close(fd)
        return ProbeResult(id=probe.id, kind=probe.kind, verdict="satisfied", reason_code="ok")
    except _ProbeOutcome as out:
        return ProbeResult(
            id=probe.id,
            kind=probe.kind,
            verdict=out.verdict,
            reason_code=out.reason_code,
            detail=out.detail,
        )


def _eval_unix_socket_listening(probe: UnixSocketListeningProbe) -> ProbeResult:
    try:
        if probe.no_follow:
            parent_fd, leaf = _walk_parent_dir_nofollow(
                probe.path,
                missing_reason="socket_not_found",
                io_error_reason="socket_stat_error",
            )
            try:
                try:
                    st = os.lstat(leaf, dir_fd=parent_fd)
                except FileNotFoundError as exc:
                    raise _ProbeOutcome("defer", "socket_not_found") from exc
                except OSError as exc:
                    raise _ProbeOutcome("inconclusive", "socket_stat_error") from exc
                if stat.S_ISLNK(st.st_mode):
                    raise _ProbeOutcome("inconclusive", "symlink_traversal_refused")
                if not stat.S_ISSOCK(st.st_mode):
                    raise _ProbeOutcome("inconclusive", "not_unix_socket")

                # On Linux, connect via `/proc/self/fd/<parent_fd>/<leaf>` while holding
                # `parent_fd` open so ancestor directory swaps cannot redirect `connect()`.
                connect_target = probe.path
                if sys.platform.startswith("linux") and os.path.isdir("/proc/self/fd"):
                    proc_candidate = f"/proc/self/fd/{parent_fd}/{leaf}"
                    if len(proc_candidate.encode("utf-8")) <= MAX_UNIX_SOCKET_PATH_BYTES:
                        connect_target = proc_candidate

                _connect_probe_nonblocking(
                    socket.AF_UNIX,
                    connect_target,
                    timeout_seconds=probe.timeout_seconds,
                    refused_reason="socket_not_listening",
                    timeout_reason="socket_timeout",
                    error_reason="socket_connect_error",
                )
            finally:
                os.close(parent_fd)
        else:
            try:
                st = os.stat(probe.path)
            except FileNotFoundError as exc:
                raise _ProbeOutcome("defer", "socket_not_found") from exc
            except NotADirectoryError as exc:
                raise _ProbeOutcome("inconclusive", "parent_not_directory") from exc
            except OSError as exc:
                raise _ProbeOutcome("inconclusive", "socket_stat_error") from exc
            if not stat.S_ISSOCK(st.st_mode):
                raise _ProbeOutcome("inconclusive", "not_unix_socket")

            _connect_probe_nonblocking(
                socket.AF_UNIX,
                probe.path,
                timeout_seconds=probe.timeout_seconds,
                refused_reason="socket_not_listening",
                timeout_reason="socket_timeout",
                error_reason="socket_connect_error",
            )
        return ProbeResult(id=probe.id, kind=probe.kind, verdict="satisfied", reason_code="ok")
    except _ProbeOutcome as out:
        return ProbeResult(
            id=probe.id,
            kind=probe.kind,
            verdict=out.verdict,
            reason_code=out.reason_code,
            detail=out.detail,
        )


def _eval_tcp_loopback_listening(probe: TcpLoopbackListeningProbe) -> ProbeResult:
    # Defense in depth: re-check loopback invariant even if constructed programmatically.
    if probe.host not in ALLOWED_LOOPBACK_HOSTS:
        raise InterlockSpecError(
            "REFUSED: tcp-loopback-listening host must be '127.0.0.1' or '::1'",
            reason_code="non_loopback_host_refused",
        )
    family = socket.AF_INET if probe.host == "127.0.0.1" else socket.AF_INET6
    address: Any = (probe.host, probe.port) if family == socket.AF_INET else (probe.host, probe.port, 0, 0)
    try:
        _connect_probe_nonblocking(
            family,
            address,
            timeout_seconds=probe.timeout_seconds,
            refused_reason="tcp_port_not_listening",
            timeout_reason="tcp_connect_timeout",
            error_reason="tcp_connect_error",
        )
        return ProbeResult(id=probe.id, kind=probe.kind, verdict="satisfied", reason_code="ok")
    except _ProbeOutcome as out:
        return ProbeResult(
            id=probe.id,
            kind=probe.kind,
            verdict=out.verdict,
            reason_code=out.reason_code,
            detail=out.detail,
        )


def _kill_process_group_best_effort(proc: subprocess.Popen[Any]) -> None:
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError, OSError):
        try:
            proc.kill()
        except OSError:
            pass
    try:
        proc.wait(timeout=5.0)
    except subprocess.TimeoutExpired:
        pass


def _eval_command_exit(
    probe: CommandExitProbe,
    *,
    command_allowlist: CommandAllowlist,
) -> ProbeResult:
    if not probe.argv or not command_allowlist.is_allowed(probe.argv):
        return ProbeResult(
            id=probe.id,
            kind=probe.kind,
            verdict="inconclusive",
            reason_code="command_not_allowlisted",
        )
    exe = probe.argv[0]
    try:
        st = os.stat(exe)
    except FileNotFoundError:
        return ProbeResult(
            id=probe.id,
            kind=probe.kind,
            verdict="inconclusive",
            reason_code="command_not_found",
        )
    except OSError:
        return ProbeResult(
            id=probe.id,
            kind=probe.kind,
            verdict="inconclusive",
            reason_code="command_exec_error",
        )
    if not stat.S_ISREG(st.st_mode) or not os.access(exe, os.X_OK):
        return ProbeResult(
            id=probe.id,
            kind=probe.kind,
            verdict="inconclusive",
            reason_code="command_not_executable",
        )
    if os.path.basename(os.path.realpath(exe)).lower() in FORBIDDEN_SHELL_BASENAMES:
        return ProbeResult(
            id=probe.id,
            kind=probe.kind,
            verdict="inconclusive",
            reason_code="command_not_allowlisted",
        )

    proc: subprocess.Popen[Any] | None = None
    try:
        # L6 opacity: stdout/stderr go directly to DEVNULL so raw process output can never
        # leak into reports or stall pipes; shell=False always; clean minimal env; cwd="/";
        # start_new_session=True so timeout kills the entire process group (zero survivors).
        proc = subprocess.Popen(
            list(probe.argv),
            shell=False,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            env=dict(SAFE_MINIMAL_ENV),
            cwd="/",
            close_fds=True,
            start_new_session=True,
        )
        rc = proc.wait(timeout=probe.timeout_seconds)
    except subprocess.TimeoutExpired:
        if proc is not None:
            _kill_process_group_best_effort(proc)
        return ProbeResult(
            id=probe.id,
            kind=probe.kind,
            verdict="inconclusive",
            reason_code="command_timeout",
        )
    except FileNotFoundError:
        return ProbeResult(
            id=probe.id,
            kind=probe.kind,
            verdict="inconclusive",
            reason_code="command_not_found",
        )
    except OSError:
        if proc is not None and proc.poll() is None:
            _kill_process_group_best_effort(proc)
        return ProbeResult(
            id=probe.id,
            kind=probe.kind,
            verdict="inconclusive",
            reason_code="command_exec_error",
        )
    except BaseException:
        if proc is not None and proc.poll() is None:
            _kill_process_group_best_effort(proc)
        raise

    if rc < 0:
        return ProbeResult(
            id=probe.id,
            kind=probe.kind,
            verdict="inconclusive",
            reason_code="command_terminated_by_signal",
            detail={"signal": -rc},
        )
    detail: dict[str, Any] = {"exit_code": rc, "expected_exit_code": probe.expected_exit_code}
    if probe.expected_exit_code != 0:
        detail["nonzero_expected_exit"] = True
    if rc == probe.expected_exit_code:
        return ProbeResult(
            id=probe.id,
            kind=probe.kind,
            verdict="satisfied",
            reason_code="ok",
            detail=detail,
        )
    return ProbeResult(
        id=probe.id,
        kind=probe.kind,
        verdict="defer",
        reason_code="command_exit_mismatch",
        detail=detail,
    )


def _eval_signed_peer_attestation(
    probe: SignedPeerAttestationProbe,
    *,
    peer_keyring: PeerTrustKeyring,
    now_utc: datetime.datetime,
) -> ProbeResult:
    trusted_peer = peer_keyring.get(probe.peer_id)
    if trusted_peer is None:
        return ProbeResult(
            id=probe.id,
            kind=probe.kind,
            verdict="inconclusive",
            reason_code="untrusted_peer",
        )
    if not trusted_peer.allowed_roles or probe.role not in trusted_peer.allowed_roles:
        return ProbeResult(
            id=probe.id,
            kind=probe.kind,
            verdict="inconclusive",
            reason_code="peer_role_not_authorized",
        )

    try:
        fd, st = _open_regular_file_safe(
            probe.path,
            no_follow=probe.no_follow,
            missing_reason="attestation_not_found",
            io_error_reason="attestation_io_error",
        )
        try:
            if st.st_size == 0 or st.st_size > MAX_ATTESTATION_BYTES:
                reason = "attestation_malformed" if st.st_size == 0 else "attestation_too_large"
                return ProbeResult(
                    id=probe.id,
                    kind=probe.kind,
                    verdict="inconclusive",
                    reason_code=reason,
                )
            raw = _read_fd_bounded(
                fd,
                max_bytes=MAX_ATTESTATION_BYTES,
                too_large_reason="attestation_too_large",
                io_error_reason="attestation_io_error",
            )
        finally:
            os.close(fd)
    except _ProbeOutcome as out:
        return ProbeResult(
            id=probe.id,
            kind=probe.kind,
            verdict=out.verdict,
            reason_code=out.reason_code,
            detail=out.detail,
        )

    try:
        doc = _parse_strict_json_bytes(raw, max_bytes=MAX_ATTESTATION_BYTES, label="peer attestation")
    except InterlockSpecError:
        return ProbeResult(
            id=probe.id,
            kind=probe.kind,
            verdict="inconclusive",
            reason_code="attestation_malformed",
        )

    expected_keys = frozenset(
        {
            "schema_version",
            "kind",
            "peer_id",
            "role",
            "release_digest",
            "issued_utc",
            "expires_utc",
            "keyid",
            "signature",
        }
    )
    if not isinstance(doc, dict) or set(doc.keys()) != expected_keys:
        return ProbeResult(
            id=probe.id,
            kind=probe.kind,
            verdict="inconclusive",
            reason_code="attestation_malformed",
        )
    if type(doc["schema_version"]) is not int or doc["schema_version"] != ATTESTATION_SCHEMA_VERSION:
        return ProbeResult(
            id=probe.id,
            kind=probe.kind,
            verdict="inconclusive",
            reason_code="attestation_malformed",
        )
    if doc["kind"] != ATTESTATION_KIND:
        return ProbeResult(
            id=probe.id,
            kind=probe.kind,
            verdict="inconclusive",
            reason_code="attestation_malformed",
        )

    for str_field in ("peer_id", "role", "release_digest", "issued_utc", "expires_utc", "keyid", "signature"):
        if not isinstance(doc[str_field], str):
            return ProbeResult(
                id=probe.id,
                kind=probe.kind,
                verdict="inconclusive",
                reason_code="attestation_malformed",
            )

    if (
        not PEER_ID_RE.match(doc["peer_id"])
        or not IDENTIFIER_RE.match(doc["role"])
        or not PREFIXED_SHA256_RE.match(doc["release_digest"])
    ):
        return ProbeResult(
            id=probe.id,
            kind=probe.kind,
            verdict="inconclusive",
            reason_code="attestation_malformed",
        )

    try:
        issued_dt = parse_utc_timestamp(doc["issued_utc"], label="issued_utc")
        expires_dt = parse_utc_timestamp(doc["expires_utc"], label="expires_utc")
    except InterlockSpecError:
        return ProbeResult(
            id=probe.id,
            kind=probe.kind,
            verdict="inconclusive",
            reason_code="attestation_malformed",
        )

    if expires_dt <= issued_dt:
        return ProbeResult(
            id=probe.id,
            kind=probe.kind,
            verdict="inconclusive",
            reason_code="attestation_malformed",
        )

    keyid = doc["keyid"]
    if keyid not in trusted_peer.keyids:
        return ProbeResult(
            id=probe.id,
            kind=probe.kind,
            verdict="inconclusive",
            reason_code="attestation_untrusted_key",
        )
    try:
        pub_raw = parse_ed25519_keyid(keyid, label="attestation keyid")
    except InterlockSpecError:
        return ProbeResult(
            id=probe.id,
            kind=probe.kind,
            verdict="inconclusive",
            reason_code="attestation_untrusted_key",
        )

    sig_raw = _parse_ed25519_sig(doc["signature"])
    if sig_raw is None:
        return ProbeResult(
            id=probe.id,
            kind=probe.kind,
            verdict="inconclusive",
            reason_code="attestation_invalid_signature",
        )

    # Verify Ed25519 signature over canonical JCS payload BEFORE accepting any claimed fields.
    try:
        payload = peer_attestation_signing_payload(doc)
    except (InterlockSpecError, ValueError, TypeError):
        return ProbeResult(
            id=probe.id,
            kind=probe.kind,
            verdict="inconclusive",
            reason_code="attestation_malformed",
        )

    if not _APPROVAL.verify_ed25519(pub_raw, payload, sig_raw):
        return ProbeResult(
            id=probe.id,
            kind=probe.kind,
            verdict="inconclusive",
            reason_code="attestation_invalid_signature",
        )

    # Semantic bindings against expected peer_id, role, release_digest, and freshness.
    if doc["peer_id"] != probe.peer_id:
        return ProbeResult(
            id=probe.id,
            kind=probe.kind,
            verdict="inconclusive",
            reason_code="attestation_peer_mismatch",
        )
    if doc["role"] != probe.role:
        return ProbeResult(
            id=probe.id,
            kind=probe.kind,
            verdict="defer",
            reason_code="attestation_role_mismatch",
        )
    if not hmac.compare_digest(doc["release_digest"], probe.release_digest):
        return ProbeResult(
            id=probe.id,
            kind=probe.kind,
            verdict="defer",
            reason_code="attestation_release_mismatch",
        )

    if (expires_dt - issued_dt).total_seconds() > probe.max_ttl_seconds:
        return ProbeResult(
            id=probe.id,
            kind=probe.kind,
            verdict="inconclusive",
            reason_code="attestation_lifetime_exceeded",
        )

    now_checked = now_utc.astimezone(datetime.timezone.utc)
    if expires_dt <= now_checked:
        return ProbeResult(
            id=probe.id,
            kind=probe.kind,
            verdict="defer",
            reason_code="attestation_expired",
        )
    skew = datetime.timedelta(seconds=probe.max_clock_skew_seconds)
    if issued_dt > now_checked + skew:
        return ProbeResult(
            id=probe.id,
            kind=probe.kind,
            verdict="inconclusive",
            reason_code="attestation_future_issued",
        )

    return ProbeResult(
        id=probe.id,
        kind=probe.kind,
        verdict="satisfied",
        reason_code="ok",
        detail={"peer_id": probe.peer_id, "role": probe.role},
    )


# ---------------------------------------------------------------------------
# Public evaluation API
# ---------------------------------------------------------------------------


def evaluate_probe(
    probe: ProbeSpec,
    *,
    command_allowlist: CommandAllowlist = EMPTY_COMMAND_ALLOWLIST,
    peer_keyring: PeerTrustKeyring = EMPTY_PEER_KEYRING,
    now_utc: datetime.datetime | None = None,
) -> ProbeResult:
    """Evaluate a single typed read-only probe, returning `satisfied | defer | inconclusive`."""
    now = now_utc if now_utc is not None else datetime.datetime.now(datetime.timezone.utc)
    if now.tzinfo is None:
        raise InterlockSpecError(
            "REFUSED: now_utc must be timezone-aware",
            reason_code="invalid_timestamp",
        )
    if isinstance(probe, FileExistsProbe):
        return _eval_file_exists(probe)
    if isinstance(probe, UnixSocketListeningProbe):
        return _eval_unix_socket_listening(probe)
    if isinstance(probe, TcpLoopbackListeningProbe):
        return _eval_tcp_loopback_listening(probe)
    if isinstance(probe, CommandExitProbe):
        return _eval_command_exit(probe, command_allowlist=command_allowlist)
    if isinstance(probe, SignedPeerAttestationProbe):
        return _eval_signed_peer_attestation(probe, peer_keyring=peer_keyring, now_utc=now)
    raise InterlockSpecError(
        f"REFUSED: unknown probe object {type(probe).__name__}",
        reason_code="unknown_probe_kind",
    )


def evaluate_bundle(
    spec: BundleInterlockSpec,
    *,
    command_allowlist: CommandAllowlist = EMPTY_COMMAND_ALLOWLIST,
    peer_keyring: PeerTrustKeyring = EMPTY_PEER_KEYRING,
    now_utc: datetime.datetime | None = None,
) -> BundleEvaluationReport:
    """Evaluate all probes in a bundle with bundle-scoped refusal and unsilenceable reporting.

    - Evaluates EVERY probe in `spec.probes` (never short-circuits or suppresses failures).
    - `action` is `"proceed"` iff EVERY probe returns `"satisfied"`.
    - Any `"defer"` or `"inconclusive"` verdict maps fail-closed to `action = "defer"`.
    """
    if not isinstance(spec, BundleInterlockSpec) or not spec.probes:
        raise InterlockSpecError(
            "REFUSED: BundleInterlockSpec must contain at least one probe",
            reason_code="invalid_spec",
        )
    now = now_utc if now_utc is not None else datetime.datetime.now(datetime.timezone.utc)
    if now.tzinfo is None:
        raise InterlockSpecError(
            "REFUSED: now_utc must be timezone-aware",
            reason_code="invalid_timestamp",
        )

    results: list[ProbeResult] = []
    deferrals: list[dict[str, str]] = []
    for probe in spec.probes:
        try:
            res = evaluate_probe(
                probe,
                command_allowlist=command_allowlist,
                peer_keyring=peer_keyring,
                now_utc=now,
            )
        except Exception:  # noqa: BLE001 — fail-closed bundle isolation (§7/B1): never abort sibling probes
            res = ProbeResult(
                id=probe.id,
                kind=probe.kind,
                verdict="inconclusive",
                reason_code="probe_internal_error",
            )
        results.append(res)
        if res.verdict != "satisfied":
            deferrals.append(
                {
                    "id": res.id,
                    "kind": res.kind,
                    "verdict": res.verdict,
                    "reason_code": res.reason_code,
                }
            )

    action: InterlockAction = "proceed" if not deferrals else "defer"
    return BundleEvaluationReport(
        bundle=spec.bundle,
        action=action,
        evaluated_utc=format_utc_timestamp(now),
        probes=tuple(results),
        deferrals=tuple(deferrals),
    )


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def _build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="interlock_probes",
        description="Evaluate typed read-only defer-only interlock probes (§7, Paper 3).",
    )
    sub = parser.add_subparsers(dest="subcommand", required=True)

    p_eval = sub.add_parser("evaluate", help="Evaluate a bundle interlock spec JSON file.")
    p_eval.add_argument("--spec", required=True, help="Path to bundle interlock spec JSON file.")
    p_eval.add_argument(
        "--allow-cmd",
        action="append",
        default=[],
        help="Allowlist an exact zero-argument canonical absolute executable path for command-exit probes (repeatable).",
    )
    p_eval.add_argument(
        "--allow-argv-json",
        action="append",
        default=[],
        help="Allowlist an exact full argv JSON array for command-exit probes (repeatable).",
    )
    p_eval.add_argument(
        "--peer-keyring",
        default=None,
        help="Path to JSON peer trust keyring file for signed-peer-attestation probes.",
    )
    p_eval.add_argument(
        "--now-utc",
        default=None,
        help="Override evaluation clock (RFC 3339 UTC YYYY-MM-DDTHH:MM:SSZ).",
    )

    p_val = sub.add_parser("validate", help="Validate a bundle interlock spec JSON file without executing probes.")
    p_val.add_argument("--spec", required=True, help="Path to bundle interlock spec JSON file.")
    return parser


def _emit_json(obj: Mapping[str, Any], *, stream: Any) -> None:
    stream.write(json.dumps(obj, sort_keys=True, separators=(",", ":")) + "\n")


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_arg_parser()
    try:
        args = parser.parse_args(list(argv) if argv is not None else None)
    except SystemExit as exc:
        code = exc.code if isinstance(exc.code, int) else EXIT_INVALID
        return EXIT_INVALID if code != 0 else 0

    try:
        spec = load_bundle_spec(Path(args.spec))
        if args.subcommand == "validate":
            _emit_json(
                {
                    "schema_version": spec.schema_version,
                    "bundle": spec.bundle,
                    "blocks": spec.blocks,
                    "report": spec.report,
                    "probe_count": len(spec.probes),
                    "valid": True,
                },
                stream=sys.stdout,
            )
            return EXIT_PROCEED

        allow_argvs: list[list[str]] = [[p] for p in args.allow_cmd]
        for raw_json in args.allow_argv_json:
            try:
                raw_json_bytes = raw_json.encode("utf-8")
            except UnicodeEncodeError as exc:
                raise InterlockSpecError(
                    "REFUSED: --allow-argv-json is not valid UTF-8",
                    reason_code="invalid_allowlist",
                ) from exc
            parsed_argv = _parse_strict_json_bytes(
                raw_json_bytes,
                max_bytes=MAX_ARGV_ITEMS * (MAX_ARG_LENGTH + 4),
                label="--allow-argv-json",
            )
            if not isinstance(parsed_argv, list):
                raise InterlockSpecError(
                    "REFUSED: --allow-argv-json must decode to a JSON array of strings",
                    reason_code="invalid_allowlist",
                )
            allow_argvs.append(parsed_argv)
        allowlist = CommandAllowlist.from_argvs(allow_argvs) if allow_argvs else EMPTY_COMMAND_ALLOWLIST
        keyring = PeerTrustKeyring.from_file(Path(args.peer_keyring)) if args.peer_keyring else EMPTY_PEER_KEYRING
        now_utc = (
            parse_utc_timestamp(args.now_utc, label="--now-utc")
            if args.now_utc is not None
            else datetime.datetime.now(datetime.timezone.utc)
        )
        report = evaluate_bundle(
            spec,
            command_allowlist=allowlist,
            peer_keyring=keyring,
            now_utc=now_utc,
        )
        _emit_json(report.to_dict(), stream=sys.stdout)
        return EXIT_PROCEED if report.action == "proceed" else EXIT_DEFER
    except InterlockSpecError as exc:
        _emit_json(
            {
                "error": "interlock_spec_error",
                "reason_code": exc.reason_code,
            },
            stream=sys.stderr,
        )
        return EXIT_INVALID
    except Exception:  # noqa: BLE001 — CLI fail-closed 0/10/2 contract (B1): never emit raw traceback
        _emit_json(
            {
                "error": "interlock_internal_error",
                "reason_code": "internal_error",
            },
            stream=sys.stderr,
        )
        return EXIT_INVALID


if __name__ == "__main__":
    sys.exit(main())
