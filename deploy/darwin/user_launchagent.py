#!/usr/bin/env -S python3 -I -S
"""User-scope `LaunchAgent` installer, pre-first-write inspector and unattended runner (U2a / U2b).

`docs/architecture/architecture-DEFINITIVE-v3.md` §12 erratum item 6 (operator-absent mode) and
`docs/architecture/master-implementation-plan-2026-12-10.md` §3 / §3.1 (row `LaunchAgent`).

Scope and non-goals
-------------------
* NON-ROOT USER `LaunchAgent` ONLY. Every subcommand refuses `os.geteuid() == 0`. The only plist directory is
  `<account home>/Library/LaunchAgents` (the account home comes from the password database, never from `$HOME`);
  `/Library/LaunchAgents` and `/Library/LaunchDaemons` are never written. The VM-only root `launchd` units in
  `deploy/darwin/tendcf-install.sh` are a different thing and untouched.
* Pure Python 3 stdlib, no third-party imports, and it runs under `python3 -I -S` (no environment, no user site).
  It avoids syntax newer than Python 3.8 so the system interpreter on macOS can run it.
* Schema stays `v11`: nothing here changes a schema, goal file, release format or validator behavior.

Subcommands
-----------
`digest`    print the SHA-256 pins of the interpreter, wrapper and validator bundle (operator copies them).
`render`    run every install check and print the plist to stdout; writes nothing.
`install`   run every install check, write the plist atomically, write an `installed` record, optionally
            `launchctl bootstrap` (darwin only, never implied).
`uninstall` optionally `launchctl bootout`, then remove the plist. Never touches `--state-dir`.
`inspect`   strictly read-only structured `U2a` audit artifact (`u2a_ready`, `findings`). Writes nothing.
`run-once`  what the plist runs: re-verify, then Step A (committed-generation `apply-user`) and optional Step B
            (non-persisting `preview` of a pending release, halting at `needs-owner`).

What is pinned (and why more than one file)
-------------------------------------------
`tools/tendcf_validate.py` loads its siblings (`tuf_release.py`, `projector.py`, `approval_enforce.py`,
`v11_contract.py`, `v11_device_stage4.py`) from its own directory with `importlib`. A digest of the entry script
alone would leave that code unpinned, so the pin is the entry script's SHA-256 (`--expected-validator-sha256`) AND a
bundle digest over every sibling the (already digest-pinned) script names in `_load_sibling_tool("...", "x.py")`
calls (`--expected-bundle-sha256`). A new sibling in a later validator changes the script digest, so it can never be
silently unpinned. The interpreter is pinned by resolved regular-file path (and optionally by digest).

Residual risks stated plainly (see also the report): a same-UID process that can rewrite the pinned files can also
rewrite this wrapper and the plist, so the digests detect swaps and accidents but are not a defence against a
same-UID attacker who controls the wrapper; there is a hash-then-exec window; the invocation record is a
user-writable file, so it is evidence of behavior, not tamper-proof.
"""

from __future__ import annotations

import argparse
import dataclasses
import errno
import hashlib
import json
import os
import plistlib
import pwd
import re
import stat
import subprocess
import sys
import tempfile
import time
from typing import Any, Dict, List, Optional, Sequence, Tuple

DEFAULT_LABEL = "org.tendcf.user-converge"
LABEL_RE = re.compile(r"^[a-z0-9][a-z0-9.-]{1,126}[a-z0-9]$")
SESSION_TYPES = ("Aqua", "Background")
DEFAULT_SESSION_TYPE = "Aqua"
DEFAULT_INTERVAL = 900
MIN_INTERVAL = 60
MAX_INTERVAL = 86400
PLIST_ENV_PATH = "/usr/bin:/bin"
PLIST_MODES = (0o600, 0o644)
DEFAULT_PLIST_MODE = 0o600
MAX_FILE_BYTES = 32 * 1024 * 1024
MAX_PLIST_BYTES = 64 * 1024
MAX_DEVICE_CONFIG_BYTES = 64 * 1024
MAX_CHILD_OUTPUT_BYTES = 4 * 1024 * 1024
MAX_RECORD_LINE_BYTES = 4096
RECORD_ROTATE_BYTES = 8 * 1024 * 1024
MAX_SNAPSHOT_ENTRIES = 20000
DEFAULT_CHILD_TIMEOUT = 900.0
RECORD_FILE = "invocations.jsonl"
RECORD_SCHEMA = "tendcf-launchagent-record/1"
INSPECTION_SCHEMA = "tendcf-u2a-launchagent-inspection/1"
LAUNCHCTL = "/bin/launchctl"
SYSCTL = "/usr/sbin/sysctl"
PIN_NAMES = (
    "disallow_simulated_anchor",  # N1
    "disallow_standing_grants",  # E4
    "require_briefing_sha256",  # N2
    "require_complete_display",  # N6 / E10
)
SIBLING_RE = re.compile(rb'_load_sibling_tool\(\s*"[A-Za-z0-9_]+"\s*,\s*"([a-z0-9_]+\.py)"\s*\)')
SIBLING_NAME_RE = re.compile(r"^[a-z0-9_]+\.py$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
SAFE_TOKEN_RE = re.compile(r"^[A-Za-z0-9._-]{1,128}$")
STATUS_RE = re.compile(r"^[a-z0-9_]{1,48}$")
FORBIDDEN_ENV_MARKER = b"TENDCF_ALLOW_SIMULATED_ANCHOR"

_DIR_FLAGS = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
_FILE_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NONBLOCK", 0)


class LaunchAgentError(Exception):
    """A fail-closed refusal with a short machine-readable `code` (no raw file or process output)."""

    def __init__(self, code: str, message: str, exit_code: int = 1) -> None:
        super().__init__(message)
        self.code = code
        self.exit_code = exit_code


# --------------------------------------------------------------------------------------------------------------------
# Environment seams (tests patch these two functions, never `$HOME`).
# --------------------------------------------------------------------------------------------------------------------


def _account_home() -> str:
    """The account home of the effective user from the password database (never `$HOME`)."""
    return pwd.getpwuid(os.geteuid()).pw_dir


def _refuse_root() -> None:
    if os.geteuid() == 0:
        raise LaunchAgentError(
            "euid_root", "REFUSED: user-scope LaunchAgent only; refusing to run as root (never root launchd)", 1
        )


def _utc_now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


# --------------------------------------------------------------------------------------------------------------------
# No-follow path walking.
# --------------------------------------------------------------------------------------------------------------------


def _split_abs(path: str, what: str) -> List[str]:
    if not isinstance(path, str) or not path.startswith("/") or "\x00" in path or len(path) > 1024:
        raise LaunchAgentError("path_invalid", "REFUSED: %s must be an absolute path" % what)
    parts = [p for p in path.split("/") if p]
    if any(p in (".", "..") for p in parts) or ("/" + "/".join(parts) != path.rstrip("/") and path != "/"):
        raise LaunchAgentError("path_invalid", "REFUSED: %s must be a normalized absolute path" % what)
    return parts


def _check_dir_stat(st: os.stat_result, *, immediate: bool, what: str) -> None:
    """Ancestor policy: owned by the user or root; not group/world writable unless it is a sticky non-immediate dir."""
    if not stat.S_ISDIR(st.st_mode):
        raise LaunchAgentError("path_unsafe", "REFUSED: %s: component is not a directory" % what)
    if st.st_uid not in (0, os.geteuid()):
        raise LaunchAgentError("path_unsafe", "REFUSED: %s: directory owned by another user" % what)
    if st.st_mode & 0o022:
        if immediate or not (st.st_mode & stat.S_ISVTX):
            raise LaunchAgentError("path_unsafe", "REFUSED: %s: directory is group/world writable" % what)


def _open_chain(path: str, *, leaf_flags: int, what: str) -> Tuple[int, os.stat_result]:
    """Open `path` component by component with `O_NOFOLLOW`, applying the ancestor policy to every directory.

    Returns the leaf fd and its fstat. Any symlink component (including a symlinked leaf) is refused.
    """
    parts = _split_abs(path, what)
    if not parts:
        raise LaunchAgentError("path_invalid", "REFUSED: %s must not be the filesystem root" % what)
    fd = os.open("/", _DIR_FLAGS)
    try:
        for i, comp in enumerate(parts):
            last = i == len(parts) - 1
            _check_dir_stat(os.fstat(fd), immediate=last, what=what)
            try:
                nfd = os.open(comp, (leaf_flags if last else _DIR_FLAGS) | os.O_NOFOLLOW, dir_fd=fd)
            except OSError as exc:
                if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                    raise LaunchAgentError("path_symlink", "REFUSED: %s: symlink or non-directory component" % what) from None
                if exc.errno == errno.ENOENT:
                    raise LaunchAgentError("path_missing", "REFUSED: %s: path does not exist" % what) from None
                raise LaunchAgentError("path_unsafe", "REFUSED: %s: cannot open (errno %d)" % (what, exc.errno)) from None
            os.close(fd)
            fd = nfd
        st = os.fstat(fd)
        return fd, st
    except BaseException:
        os.close(fd)
        raise


def _read_fd(fd: int, cap: int, what: str) -> bytes:
    chunks: List[bytes] = []
    total = 0
    while True:
        chunk = os.read(fd, 1 << 20)
        if not chunk:
            break
        total += len(chunk)
        if total > cap:
            raise LaunchAgentError("file_too_large", "REFUSED: %s exceeds the size cap" % what)
        chunks.append(chunk)
    return b"".join(chunks)


def _read_regular(
    path: str, *, cap: int, what: str, executable: bool = False, private: bool = False, single_link: bool = True
) -> bytes:
    """Read a no-follow regular file owned by the user/root, not group/world writable, with `st_nlink == 1`."""
    fd, st = _open_chain(path, leaf_flags=_FILE_FLAGS, what=what)
    try:
        if not stat.S_ISREG(st.st_mode):
            raise LaunchAgentError("file_not_regular", "REFUSED: %s is not a regular file" % what)
        if st.st_uid not in (0, os.geteuid()):
            raise LaunchAgentError("file_unsafe", "REFUSED: %s is owned by another user" % what)
        if st.st_mode & 0o022:
            raise LaunchAgentError("file_unsafe", "REFUSED: %s is group/world writable" % what)
        if private and st.st_mode & 0o077:
            raise LaunchAgentError("file_unsafe", "REFUSED: %s must be owner-only" % what)
        if single_link and st.st_nlink != 1:
            raise LaunchAgentError("file_unsafe", "REFUSED: %s has more than one hard link" % what)
        if executable and not st.st_mode & 0o100:
            raise LaunchAgentError("file_unsafe", "REFUSED: %s is not executable" % what)
        return _read_fd(fd, cap, what)
    finally:
        os.close(fd)


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _real_path_equals(path: str, what: str) -> None:
    """Require the path be its own `realpath` (no symlink anywhere), the 'exact resolved path' rule."""
    if os.path.realpath(path) != path.rstrip("/"):
        raise LaunchAgentError("path_symlink", "REFUSED: %s must be a resolved path (no symlinks); use %s" % (what, os.path.realpath(path)))


# --------------------------------------------------------------------------------------------------------------------
# Job description, plist render and strict parse.
# --------------------------------------------------------------------------------------------------------------------


@dataclasses.dataclass(frozen=True)
class JobParams:
    label: str
    python: str
    wrapper: str
    state_dir: str
    record_dir: str
    validator_path: str
    validator_sha256: str
    bundle_sha256: str
    python_sha256: Optional[str] = None
    pending_release_dir: Optional[str] = None
    rollback_anchor: Optional[str] = None
    interval: int = DEFAULT_INTERVAL
    session_type: str = DEFAULT_SESSION_TYPE


def validate_label(label: Any) -> str:
    if (
        not isinstance(label, str)
        or not LABEL_RE.match(label)
        or ".." in label
        or "." not in label
        or ".-" in label
        or "-." in label
    ):
        raise LaunchAgentError("label_invalid", "REFUSED: label must be a reverse-DNS name matching %s" % LABEL_RE.pattern, 2)
    return label


def validate_interval(value: Any) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not MIN_INTERVAL <= value <= MAX_INTERVAL:
        raise LaunchAgentError("interval_invalid", "REFUSED: StartInterval must be an integer in [%d, %d]" % (MIN_INTERVAL, MAX_INTERVAL), 2)
    return value


def validate_params(p: JobParams) -> None:
    validate_label(p.label)
    validate_interval(p.interval)
    if p.session_type not in SESSION_TYPES:
        raise LaunchAgentError("session_type_invalid", "REFUSED: session type must be one of %s" % (SESSION_TYPES,), 2)
    for name in ("validator_sha256", "bundle_sha256"):
        if not SHA256_RE.match(getattr(p, name)):
            raise LaunchAgentError("digest_invalid", "REFUSED: %s must be 64 lowercase hex characters" % name, 2)
    if p.python_sha256 is not None and not SHA256_RE.match(p.python_sha256):
        raise LaunchAgentError("digest_invalid", "REFUSED: python_sha256 must be 64 lowercase hex characters", 2)
    for name in ("python", "wrapper", "state_dir", "record_dir", "validator_path"):
        _split_abs(getattr(p, name), name)
    for name in ("pending_release_dir", "rollback_anchor"):
        if getattr(p, name) is not None:
            _split_abs(getattr(p, name), name)


def _job_args(p: JobParams) -> List[str]:
    args = [
        "--label", p.label,
        "--state-dir", p.state_dir,
        "--record-dir", p.record_dir,
        "--validator-path", p.validator_path,
        "--expected-validator-sha256", p.validator_sha256,
        "--expected-bundle-sha256", p.bundle_sha256,
    ]  # fmt: skip
    if p.python_sha256 is not None:
        args += ["--expected-python-sha256", p.python_sha256]
    if p.pending_release_dir is not None:
        args += ["--pending-release-dir", p.pending_release_dir]
    if p.rollback_anchor is not None:
        args += ["--rollback-anchor", p.rollback_anchor]
    return args


def log_paths(record_dir: str) -> Tuple[str, str]:
    return record_dir.rstrip("/") + "/launchd.out.log", record_dir.rstrip("/") + "/launchd.err.log"


def render_plist(p: JobParams) -> bytes:
    validate_params(p)
    out_path, err_path = log_paths(p.record_dir)
    doc: Dict[str, Any] = {
        "Label": p.label,
        "ProgramArguments": [p.python, "-I", "-S", p.wrapper, "run-once"] + _job_args(p),
        "StartInterval": p.interval,
        "RunAtLoad": True,
        "LimitLoadToSessionType": p.session_type,
        "EnvironmentVariables": {"PATH": PLIST_ENV_PATH},
        "StandardOutPath": out_path,
        "StandardErrorPath": err_path,
    }
    return plistlib.dumps(doc, fmt=plistlib.FMT_XML, sort_keys=True)


_OPTION_FIELDS = {
    "--label": "label",
    "--state-dir": "state_dir",
    "--record-dir": "record_dir",
    "--validator-path": "validator_path",
    "--expected-validator-sha256": "validator_sha256",
    "--expected-bundle-sha256": "bundle_sha256",
    "--expected-python-sha256": "python_sha256",
    "--pending-release-dir": "pending_release_dir",
    "--rollback-anchor": "rollback_anchor",
}
_REQUIRED_FIELDS = ("label", "state_dir", "record_dir", "validator_path", "validator_sha256", "bundle_sha256")


def params_from_plist(doc: Any) -> JobParams:
    """Strictly rebuild `JobParams` from a parsed plist; anything unexpected is a refusal."""
    if not isinstance(doc, dict):
        raise LaunchAgentError("plist_unparseable", "REFUSED: plist root is not a dictionary")
    pa = doc.get("ProgramArguments")
    if (
        not isinstance(pa, list)
        or len(pa) < 5
        or not all(isinstance(x, str) for x in pa)
        or pa[1:3] != ["-I", "-S"]
        or pa[4] != "run-once"
    ):
        raise LaunchAgentError("plist_not_canonical", "REFUSED: ProgramArguments are not the canonical run-once invocation")
    rest = pa[5:]
    if len(rest) % 2:
        raise LaunchAgentError("plist_not_canonical", "REFUSED: ProgramArguments option/value pairs are unbalanced")
    fields: Dict[str, str] = {}
    for i in range(0, len(rest), 2):
        field = _OPTION_FIELDS.get(rest[i])
        if field is None or field in fields:
            raise LaunchAgentError("plist_not_canonical", "REFUSED: unknown or repeated ProgramArguments option")
        fields[field] = rest[i + 1]
    if any(f not in fields for f in _REQUIRED_FIELDS):
        raise LaunchAgentError("plist_not_canonical", "REFUSED: ProgramArguments lack a required pin")
    interval = doc.get("StartInterval")
    session = doc.get("LimitLoadToSessionType")
    params = JobParams(
        python=pa[0],
        wrapper=pa[3],
        interval=interval if isinstance(interval, int) and not isinstance(interval, bool) else -1,
        session_type=session if isinstance(session, str) else "",
        **fields,
    )
    validate_params(params)
    return params


# --------------------------------------------------------------------------------------------------------------------
# Artifact (interpreter, wrapper, validator bundle) checks.
# --------------------------------------------------------------------------------------------------------------------


def validator_bundle(validator_path: str) -> Dict[str, Any]:
    """Hash the entry script and every sibling module it loads; return digests and the bundle digest."""
    _real_path_equals(validator_path, "validator path")
    script = _read_regular(validator_path, cap=MAX_FILE_BYTES, what="validator script")
    names = sorted({m.group(1).decode("ascii") for m in SIBLING_RE.finditer(script)})
    if not names:
        raise LaunchAgentError("validator_siblings_unresolved", "REFUSED: validator names no sibling modules; refusing an unrecognized layout")
    directory = os.path.dirname(validator_path)
    siblings: Dict[str, str] = {}
    for name in names:
        if not SIBLING_NAME_RE.match(name) or name == os.path.basename(validator_path):
            raise LaunchAgentError("validator_siblings_unresolved", "REFUSED: unexpected sibling module name")
        siblings[name] = _sha256(_read_regular(directory + "/" + name, cap=MAX_FILE_BYTES, what="validator sibling %s" % name))
    manifest = "".join("%s %s\n" % (n, siblings[n]) for n in names).encode("ascii")
    return {
        "validator_sha256": _sha256(script),
        "siblings": siblings,
        "bundle_sha256": _sha256(manifest),
    }


def check_artifacts(p: JobParams) -> Tuple[Dict[str, Any], List[Dict[str, str]]]:
    """Verify interpreter, wrapper and validator bundle against the pinned digests; return facts and findings."""
    facts: Dict[str, Any] = {"python": p.python, "wrapper": {"path": p.wrapper}, "validator": {"path": p.validator_path}}
    findings: List[Dict[str, str]] = []

    def add(code: str, exc: LaunchAgentError) -> None:
        findings.append({"code": code, "detail": str(exc)[:200]})

    try:
        _real_path_equals(p.python, "python path")
        py = _read_regular(p.python, cap=MAX_FILE_BYTES, what="python interpreter", executable=True, single_link=False)
        facts["python_sha256"] = _sha256(py)
        if p.python_sha256 is not None and facts["python_sha256"] != p.python_sha256:
            findings.append({"code": "python_digest_mismatch", "detail": "interpreter digest differs from the pin"})
    except LaunchAgentError as exc:
        add("python_unsafe", exc)
    try:
        _real_path_equals(p.wrapper, "wrapper path")
        wrapper = _read_regular(p.wrapper, cap=MAX_FILE_BYTES, what="wrapper script")
        facts["wrapper"]["sha256"] = _sha256(wrapper)
    except LaunchAgentError as exc:
        add("wrapper_unsafe", exc)
    try:
        info = validator_bundle(p.validator_path)
        facts["validator"].update({"sha256": info["validator_sha256"], "bundle_sha256": info["bundle_sha256"], "siblings": sorted(info["siblings"])})
        if info["validator_sha256"] != p.validator_sha256:
            findings.append({"code": "validator_digest_mismatch", "detail": "validator script digest differs from the pin"})
        if info["bundle_sha256"] != p.bundle_sha256:
            findings.append({"code": "validator_bundle_digest_mismatch", "detail": "validator sibling bundle digest differs from the pin"})
    except LaunchAgentError as exc:
        add("validator_siblings_unresolved" if exc.code == "validator_siblings_unresolved" else "validator_unsafe", exc)
    return facts, findings


# --------------------------------------------------------------------------------------------------------------------
# State directory: device-config pins and committed-generation markers (read-only, zero writes).
# --------------------------------------------------------------------------------------------------------------------


def _no_dup_pairs(pairs: List[Tuple[str, Any]]) -> Dict[str, Any]:
    out: Dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise ValueError("duplicate key")
        out[k] = v
    return out


def read_device_config(state_dir: str) -> Dict[str, Any]:
    raw = _read_regular(state_dir.rstrip("/") + "/device-config.json", cap=MAX_DEVICE_CONFIG_BYTES, what="device-config.json", private=False)
    try:
        doc = json.loads(raw.decode("utf-8"), object_pairs_hook=_no_dup_pairs)
    except (ValueError, UnicodeDecodeError):
        raise LaunchAgentError("device_config_unreadable", "REFUSED: device-config.json is not strict JSON") from None
    if not isinstance(doc, dict):
        raise LaunchAgentError("device_config_unreadable", "REFUSED: device-config.json root is not an object")
    return doc


def committed_markers(state_dir: str) -> List[str]:
    """Names of committed-generation markers present: `current` (symlink), `hwm.json`, a non-empty `gen/`."""
    fd, _st = _open_chain(state_dir, leaf_flags=_DIR_FLAGS, what="state dir")
    found: List[str] = []
    try:
        for name in ("current", "hwm.json"):
            try:
                os.stat(name, dir_fd=fd, follow_symlinks=False)
                found.append(name)
            except FileNotFoundError:
                pass
        try:
            gfd = os.open("gen", _DIR_FLAGS, dir_fd=fd)
        except FileNotFoundError:
            gfd = -1
        except OSError:
            found.append("gen")  # present but not a plain directory: treat as committed (conservative)
            gfd = -1
        if gfd >= 0:
            try:
                if os.listdir(gfd):
                    found.append("gen")
            finally:
                os.close(gfd)
    finally:
        os.close(fd)
    return sorted(found)


def check_state(state_dir: str, expected_supervisor: str = "launchd") -> Tuple[Dict[str, Any], List[Dict[str, str]]]:
    facts: Dict[str, Any] = {"path": state_dir}
    findings: List[Dict[str, str]] = []
    try:
        fd, st = _open_chain(state_dir, leaf_flags=_DIR_FLAGS, what="state dir")
        os.close(fd)
        if st.st_uid != os.geteuid() or st.st_mode & 0o077:
            raise LaunchAgentError("state_dir_unsafe", "REFUSED: state dir must be owned by the user and mode 0700")
        facts.update({"dev": st.st_dev, "ino": st.st_ino})
    except LaunchAgentError as exc:
        findings.append({"code": "state_dir_unsafe", "detail": str(exc)[:200]})
        facts["committed_generation_present"] = None
        facts["pins"] = {n: False for n in PIN_NAMES}
        return facts, findings
    try:
        cfg = read_device_config(state_dir)
    except LaunchAgentError as exc:
        findings.append({"code": "device_config_unreadable", "detail": str(exc)[:200]})
        cfg = {}
    pins = {n: cfg.get(n) is True for n in PIN_NAMES}
    facts["pins"] = pins
    for n in PIN_NAMES:
        if not pins[n]:
            findings.append({"code": "pin_%s_missing" % n, "detail": "device-config.json does not pin %s to true" % n})
    msv = cfg.get("max_schema_version")
    facts["max_schema_version"] = msv if isinstance(msv, int) and not isinstance(msv, bool) else None
    if facts["max_schema_version"] is None or facts["max_schema_version"] < 11:
        findings.append({"code": "schema_version_below_11", "detail": "device-config.json max_schema_version must be >= 11"})
    sup = cfg.get("expected_supervisor")
    facts["expected_supervisor"] = sup if isinstance(sup, str) else None
    if sup != expected_supervisor:
        findings.append({"code": "supervisor_mismatch", "detail": "device-config.json expected_supervisor must be %s" % expected_supervisor})
    try:
        markers = committed_markers(state_dir)
    except LaunchAgentError as exc:
        findings.append({"code": "state_dir_unsafe", "detail": str(exc)[:200]})
        markers = ["unreadable"]
    facts["committed_markers"] = markers
    facts["committed_generation_present"] = bool(markers)
    return facts, findings


# --------------------------------------------------------------------------------------------------------------------
# Private directories and the invocation record.
# --------------------------------------------------------------------------------------------------------------------


def ensure_private_dir(path: str, *, create_below: str, what: str) -> int:
    """Open (creating `0700` levels strictly below `create_below`) a private directory; return its fd.

    The leaf must be owned by the user with mode exactly `0700`.
    """
    parts = _split_abs(path, what)
    base_len = len(_split_abs(create_below, "home"))
    fd = os.open("/", _DIR_FLAGS)
    try:
        for i, comp in enumerate(parts):
            last = i == len(parts) - 1
            _check_dir_stat(os.fstat(fd), immediate=last, what=what)
            try:
                nfd = os.open(comp, _DIR_FLAGS, dir_fd=fd)
            except FileNotFoundError:
                if i < base_len or parts[:base_len] != _split_abs(create_below, "home"):
                    raise LaunchAgentError("path_missing", "REFUSED: %s: parent path does not exist" % what) from None
                os.mkdir(comp, 0o700, dir_fd=fd)
                nfd = os.open(comp, _DIR_FLAGS, dir_fd=fd)
            except OSError as exc:
                raise LaunchAgentError("path_symlink" if exc.errno in (errno.ELOOP, errno.ENOTDIR) else "path_unsafe", "REFUSED: %s: unsafe component" % what) from None
            os.close(fd)
            fd = nfd
        st = os.fstat(fd)
        if st.st_uid != os.geteuid() or stat.S_IMODE(st.st_mode) != 0o700:
            raise LaunchAgentError("dir_not_private", "REFUSED: %s must be owned by the user with mode 0700" % what)
        return fd
    except BaseException:
        os.close(fd)
        raise


class RecordWriter:
    """Appends one bounded JSON line per event to `<record_dir>/invocations.jsonl` (`0600`, `O_NOFOLLOW`)."""

    def __init__(self, record_dir: str, home: str) -> None:
        self.record_dir = record_dir
        self.home = home
        self.dir_fd = ensure_private_dir(record_dir, create_below=home, what="record dir")

    def close(self) -> None:
        os.close(self.dir_fd)

    def write(self, fields: Dict[str, Any]) -> None:
        line = (json.dumps(fields, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")
        if len(line) > MAX_RECORD_LINE_BYTES:
            raise LaunchAgentError("record_too_large", "REFUSED: invocation record line exceeds its bound")
        self._rotate_if_needed()
        flags = os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
        try:
            fd = os.open(RECORD_FILE, flags, 0o600, dir_fd=self.dir_fd)
        except OSError as exc:
            raise LaunchAgentError("record_unwritable", "REFUSED: cannot open invocation record (errno %d)" % exc.errno) from None
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid() or st.st_mode & 0o077 or st.st_nlink != 1:
                raise LaunchAgentError("record_unsafe", "REFUSED: invocation record is not a private regular file")
            if os.write(fd, line) != len(line):
                raise LaunchAgentError("record_unwritable", "REFUSED: short write to invocation record")
            os.fsync(fd)
        finally:
            os.close(fd)

    def _rotate_if_needed(self) -> None:
        try:
            st = os.stat(RECORD_FILE, dir_fd=self.dir_fd, follow_symlinks=False)
        except FileNotFoundError:
            return
        if st.st_size >= RECORD_ROTATE_BYTES:
            stamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
            os.rename(RECORD_FILE, "%s.%s" % (RECORD_FILE, stamp), src_dir_fd=self.dir_fd, dst_dir_fd=self.dir_fd)


# --------------------------------------------------------------------------------------------------------------------
# Atomic plist write / removal under a held directory fd.
# --------------------------------------------------------------------------------------------------------------------


def launchagents_dir_for(home: str, override: Optional[str]) -> str:
    return override if override is not None else home.rstrip("/") + "/Library/LaunchAgents"


def _open_launchagents_dir(path: str, home: str, *, create: bool) -> int:
    parts_ok = path.startswith(home.rstrip("/") + "/")
    if create and parts_ok:
        fd = ensure_private_dir_or_safe(path, home)
        return fd
    fd, st = _open_chain(path, leaf_flags=_DIR_FLAGS, what="LaunchAgents dir")
    if st.st_uid != os.geteuid() or st.st_mode & 0o022:
        os.close(fd)
        raise LaunchAgentError("path_unsafe", "REFUSED: LaunchAgents dir must be owned by the user and not group/world writable")
    return fd


def ensure_private_dir_or_safe(path: str, home: str) -> int:
    """Open `<home>/Library/LaunchAgents`; create missing levels `0700`; accept an existing user-owned non-writable dir."""
    parts = _split_abs(path, "LaunchAgents dir")
    base = _split_abs(home, "home")
    fd = os.open("/", _DIR_FLAGS)
    try:
        for i, comp in enumerate(parts):
            last = i == len(parts) - 1
            _check_dir_stat(os.fstat(fd), immediate=last, what="LaunchAgents dir")
            try:
                nfd = os.open(comp, _DIR_FLAGS, dir_fd=fd)
            except FileNotFoundError:
                if i < len(base):
                    raise LaunchAgentError("path_missing", "REFUSED: LaunchAgents dir: home path does not exist") from None
                os.mkdir(comp, 0o700, dir_fd=fd)
                nfd = os.open(comp, _DIR_FLAGS, dir_fd=fd)
            except OSError as exc:
                raise LaunchAgentError("path_symlink" if exc.errno in (errno.ELOOP, errno.ENOTDIR) else "path_unsafe", "REFUSED: LaunchAgents dir: unsafe component") from None
            os.close(fd)
            fd = nfd
        st = os.fstat(fd)
        if st.st_uid != os.geteuid() or st.st_mode & 0o022:
            raise LaunchAgentError("path_unsafe", "REFUSED: LaunchAgents dir must be owned by the user and not group/world writable")
        return fd
    except BaseException:
        os.close(fd)
        raise


def write_plist_atomic(dir_fd: int, filename: str, data: bytes, mode: int, *, replace: bool) -> None:
    if mode not in PLIST_MODES:
        raise LaunchAgentError("plist_mode_invalid", "REFUSED: plist mode must be 0600 or 0644", 2)
    try:
        existing = os.stat(filename, dir_fd=dir_fd, follow_symlinks=False)
    except FileNotFoundError:
        existing = None
    if existing is not None:
        if stat.S_ISLNK(existing.st_mode) or not stat.S_ISREG(existing.st_mode):
            raise LaunchAgentError("plist_unsafe", "REFUSED: existing plist path is a symlink or not a regular file")
        if not replace:
            raise LaunchAgentError("plist_exists", "REFUSED: plist already exists; pass --replace to overwrite it")
    tmp = ".%s.%s.tmp" % (filename, os.urandom(6).hex())
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0), 0o600, dir_fd=dir_fd)
    try:
        try:
            os.write(fd, data)
            os.fchmod(fd, mode)
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(tmp, filename, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
    except BaseException:
        try:
            os.unlink(tmp, dir_fd=dir_fd)
        except OSError:
            pass
        raise
    os.fsync(dir_fd)


# --------------------------------------------------------------------------------------------------------------------
# Inspect (strictly read-only).
# --------------------------------------------------------------------------------------------------------------------


def inspect_job(
    label: str,
    *,
    home: str,
    launchagents_override: Optional[str] = None,
    expected_validator_sha256: Optional[str] = None,
    expected_bundle_sha256: Optional[str] = None,
    expected_wrapper_sha256: Optional[str] = None,
    expected_supervisor: str = "launchd",
) -> Dict[str, Any]:
    """Build the canonical `U2a` inspection report. Writes nothing and spawns nothing."""
    validate_label(label)
    la_dir = launchagents_dir_for(home, launchagents_override)
    plist_path = la_dir.rstrip("/") + "/" + label + ".plist"
    findings: List[Dict[str, str]] = []
    report: Dict[str, Any] = {
        "schema": INSPECTION_SCHEMA,
        "label": label,
        "plist_path": plist_path,
        "euid_nonroot": os.geteuid() != 0,
        "root_launchd": False,
    }
    if launchagents_override is not None and la_dir != launchagents_dir_for(home, None):
        findings.append({"code": "launchagents_dir_override", "detail": "plist directory is not <home>/Library/LaunchAgents"})
    params: Optional[JobParams] = None
    raw = b""
    try:
        raw = _read_regular(plist_path, cap=MAX_PLIST_BYTES, what="plist")
        fd, st = _open_chain(plist_path, leaf_flags=_FILE_FLAGS, what="plist")
        os.close(fd)
        mode = stat.S_IMODE(st.st_mode)
        report["plist_mode"] = "%04o" % mode
        report["plist_sha256"] = _sha256(raw)
        if mode not in PLIST_MODES:
            findings.append({"code": "plist_unsafe", "detail": "plist mode must be 0600 or 0644"})
    except LaunchAgentError as exc:
        findings.append({"code": "plist_unsafe", "detail": str(exc)[:200]})
    if raw:
        if FORBIDDEN_ENV_MARKER in raw:
            findings.append({"code": "simulated_anchor_env_in_plist", "detail": "plist mentions TENDCF_ALLOW_SIMULATED_ANCHOR"})
        try:
            doc = plistlib.loads(raw)
        except Exception:  # noqa: BLE001 - plistlib raises many types for malformed input
            doc = None
            findings.append({"code": "plist_unparseable", "detail": "plist is not valid XML property-list data"})
        if doc is not None:
            if isinstance(doc, dict):
                env = doc.get("EnvironmentVariables")
                env_keys = sorted(env) if isinstance(env, dict) else []
                report["environment_keys"] = env_keys
                if env != {"PATH": PLIST_ENV_PATH}:
                    findings.append({"code": "environment_not_minimal", "detail": "EnvironmentVariables must be exactly PATH=/usr/bin:/bin"})
                if doc.get("Label") != label:
                    findings.append({"code": "plist_label_mismatch", "detail": "plist Label differs from the file name"})
            try:
                params = params_from_plist(doc)
                if render_plist(params) != raw:
                    findings.append({"code": "plist_not_canonical", "detail": "plist is not byte-identical to the canonical render of its own parameters"})
                report.update(
                    {
                        "start_interval": params.interval,
                        "limit_load_to_session_type": params.session_type,
                        "run_at_load": bool(doc.get("RunAtLoad")) if isinstance(doc, dict) else False,
                        "pending_release_dir": params.pending_release_dir,
                    }
                )
            except LaunchAgentError as exc:
                findings.append({"code": exc.code if exc.code.startswith("plist_") else "plist_not_canonical", "detail": str(exc)[:200]})
    if params is not None:
        facts, art_findings = check_artifacts(params)
        findings.extend(art_findings)
        report["python"] = facts["python"]
        report["python_sha256"] = facts.get("python_sha256")
        report["wrapper"] = facts["wrapper"]
        report["validator"] = facts["validator"]
        pinned = {"validator_sha256": params.validator_sha256, "bundle_sha256": params.bundle_sha256}
        report["pinned"] = pinned
        for exp, actual, code in (
            (expected_validator_sha256, params.validator_sha256, "expected_validator_digest_mismatch"),
            (expected_bundle_sha256, params.bundle_sha256, "expected_bundle_digest_mismatch"),
            (expected_wrapper_sha256, facts["wrapper"].get("sha256"), "expected_wrapper_digest_mismatch"),
        ):
            if exp is not None and exp != actual:
                findings.append({"code": code, "detail": "operator-supplied expectation differs from the installed value"})
        state_facts, state_findings = check_state(params.state_dir, expected_supervisor)
        findings.extend(state_findings)
        report["state_dir"] = {k: state_facts.get(k) for k in ("path", "dev", "ino")}
        report["pins"] = state_facts["pins"]
        report["max_schema_version"] = state_facts.get("max_schema_version")
        report["expected_supervisor"] = state_facts.get("expected_supervisor")
        report["committed_generation_present"] = state_facts.get("committed_generation_present")
        report["committed_markers"] = state_facts.get("committed_markers", [])
        if state_facts.get("committed_generation_present") is not False:
            findings.append({"code": "committed_generation_present", "detail": "a generation is committed (or unreadable); U2a requires none before the first actuation"})
        for must in (params.state_dir, params.record_dir):
            if not must.startswith(home.rstrip("/") + "/"):
                findings.append({"code": "path_outside_home", "detail": "state or record dir is outside the account home"})
                break
    else:
        report["committed_generation_present"] = None
        report["pins"] = {n: False for n in PIN_NAMES}
    # De-duplicate and order deterministically.
    uniq: Dict[Tuple[str, str], Dict[str, str]] = {}
    for f in findings:
        uniq[(f["code"], f["detail"])] = f
    findings = [uniq[k] for k in sorted(uniq)]
    non_committed = [f for f in findings if f["code"] != "committed_generation_present"]
    report["findings"] = findings
    report["installed_job_consistent"] = not non_committed and params is not None
    report["u2a_ready"] = not findings and params is not None
    return report


def canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"))


# --------------------------------------------------------------------------------------------------------------------
# Child process handling for `run-once`.
# --------------------------------------------------------------------------------------------------------------------


def child_env(home: str) -> Dict[str, str]:
    """The only environment a validator child receives: no `TENDCF_*`, no secrets, no caller `TMPDIR`."""
    return {"PATH": PLIST_ENV_PATH, "HOME": home}


def _run_child(argv: List[str], env: Dict[str, str], record_dir: str, timeout: float) -> Dict[str, Any]:
    """Run one validator invocation with bounded output; return typed results only (never raw output)."""
    import signal

    out = tempfile.TemporaryFile(dir=record_dir)
    err = tempfile.TemporaryFile(dir=record_dir)
    timed_out = False
    try:
        proc = subprocess.Popen(
            argv, env=env, stdin=subprocess.DEVNULL, stdout=out, stderr=err, close_fds=True, start_new_session=True
        )
        try:
            rc = proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            timed_out = True
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except OSError:
                pass
            proc.wait()
            rc = proc.returncode
        parsed: Dict[str, Any] = {}
        for label, f in (("stdout", out), ("stderr", err)):
            size = os.fstat(f.fileno()).st_size
            f.seek(0)
            data = f.read(MAX_CHILD_OUTPUT_BYTES + 1)
            if size > MAX_CHILD_OUTPUT_BYTES:
                parsed[label] = None
                parsed[label + "_truncated"] = True
                continue
            try:
                doc = json.loads(data.decode("utf-8"))
                parsed[label] = doc if isinstance(doc, dict) else None
            except (ValueError, UnicodeDecodeError):
                parsed[label] = None
        return {"exit_code": rc, "timed_out": timed_out, "stdout": parsed.get("stdout"), "stderr": parsed.get("stderr")}
    finally:
        out.close()
        err.close()


def _typed_token(value: Any, pattern: "re.Pattern[str]") -> Optional[str]:
    return value if isinstance(value, str) and pattern.match(value) else None


def snapshot_state(state_dir: str) -> Optional[Dict[str, Tuple[Any, ...]]]:
    """Best-effort no-follow listing of the state dir (excluding the lock file); `None` if not boundable."""
    snap: Dict[str, Tuple[Any, ...]] = {}
    root = state_dir.rstrip("/")
    stack = [root]
    while stack:
        cur = stack.pop()
        try:
            entries = list(os.scandir(cur))
        except OSError:
            return None
        for e in entries:
            rel = e.path[len(root) + 1 :]
            if rel == "lock":
                continue
            try:
                st = e.stat(follow_symlinks=False)
            except OSError:
                return None
            if stat.S_ISDIR(st.st_mode):
                snap[rel] = ("d", stat.S_IMODE(st.st_mode), st.st_ino)
                stack.append(e.path)
            elif stat.S_ISLNK(st.st_mode):
                snap[rel] = ("l", os.readlink(e.path))
            else:
                snap[rel] = ("f", stat.S_IMODE(st.st_mode), st.st_size, st.st_mtime_ns, st.st_ino)
            if len(snap) > MAX_SNAPSHOT_ENTRIES:
                return None
    return snap


def boot_epoch() -> Optional[int]:
    """Kernel boot time (epoch seconds) on darwin, to correlate a record with a restart; `None` elsewhere."""
    if sys.platform != "darwin":
        return None
    try:
        r = subprocess.run([SYSCTL, "-n", "kern.boottime"], capture_output=True, text=True, timeout=5, env={"PATH": PLIST_ENV_PATH}, check=False)
        m = re.search(r"sec\s*=\s*(\d+)", r.stdout)
        return int(m.group(1)) if m else None
    except (OSError, subprocess.SubprocessError):
        return None


def trigger_kind(label: str) -> Tuple[str, Dict[str, bool]]:
    """`scheduled` only when launchd started us: `XPC_SERVICE_NAME == label` AND parent pid is launchd (1)."""
    xpc = os.environ.get("XPC_SERVICE_NAME") == label
    ppid1 = os.getppid() == 1
    return ("scheduled" if xpc and ppid1 else "manual"), {"xpc_service_name_matches": xpc, "ppid_is_launchd": ppid1}


# --------------------------------------------------------------------------------------------------------------------
# Subcommands.
# --------------------------------------------------------------------------------------------------------------------


def _params_from_args(args: argparse.Namespace, *, home: str, wrapper: Optional[str] = None) -> JobParams:
    wrapper_path = wrapper if wrapper is not None else getattr(args, "wrapper_path", None) or os.path.realpath(os.path.abspath(__file__))
    record_dir = args.record_dir or home.rstrip("/") + "/.local/state/tendcf/launchagent"
    python = getattr(args, "python", None) or os.path.realpath(sys.executable)
    return JobParams(
        label=args.label,
        python=python,
        wrapper=wrapper_path,
        state_dir=args.state_dir,
        record_dir=record_dir,
        validator_path=args.validator_path,
        validator_sha256=args.expected_validator_sha256,
        bundle_sha256=args.expected_bundle_sha256,
        python_sha256=args.expected_python_sha256,
        pending_release_dir=args.pending_release_dir,
        rollback_anchor=args.rollback_anchor,
        interval=args.interval if hasattr(args, "interval") else DEFAULT_INTERVAL,
        session_type=args.session_type if hasattr(args, "session_type") else DEFAULT_SESSION_TYPE,
    )


def _blocking(findings: Sequence[Dict[str, str]], *, allow_committed: bool) -> List[Dict[str, str]]:
    return [f for f in findings if not (allow_committed and f["code"] == "committed_generation_present")]


def _install_checks(p: JobParams, *, home: str, allow_committed: bool) -> Dict[str, Any]:
    validate_params(p)
    facts, findings = check_artifacts(p)
    state_facts, state_findings = check_state(p.state_dir, "launchd")
    findings += state_findings
    if state_facts.get("committed_generation_present") is not False:
        findings.append({"code": "committed_generation_present", "detail": "a generation is committed (or unreadable); install refused without --allow-committed"})
    bad = _blocking(findings, allow_committed=allow_committed)
    if bad:
        raise LaunchAgentError(bad[0]["code"], "REFUSED: %s (%d blocking finding(s): %s)" % (bad[0]["detail"], len(bad), ",".join(sorted({f["code"] for f in bad}))))
    if p.pending_release_dir is not None:
        _check_release_dir(p.pending_release_dir)
    facts["state"] = state_facts
    return facts


def _check_release_dir(path: str) -> None:
    fd, st = _open_chain(path, leaf_flags=_DIR_FLAGS, what="pending release dir")
    os.close(fd)
    if st.st_uid != os.geteuid() or st.st_mode & 0o022:
        raise LaunchAgentError("path_unsafe", "REFUSED: pending release dir must be owned by the user and not group/world writable")


def cmd_digest(args: argparse.Namespace) -> int:
    _refuse_root()
    info = validator_bundle(args.validator_path)
    out: Dict[str, Any] = {
        "validator_path": args.validator_path,
        "validator_sha256": info["validator_sha256"],
        "bundle_sha256": info["bundle_sha256"],
        "siblings": info["siblings"],
    }
    if args.python:
        _real_path_equals(args.python, "python path")
        out["python"] = args.python
        out["python_sha256"] = _sha256(_read_regular(args.python, cap=MAX_FILE_BYTES, what="python interpreter", executable=True, single_link=False))
    wrapper = os.path.realpath(os.path.abspath(__file__))
    out["wrapper"] = wrapper
    out["wrapper_sha256"] = _sha256(_read_regular(wrapper, cap=MAX_FILE_BYTES, what="wrapper script"))
    print(canonical_json(out))
    return 0


def cmd_render(args: argparse.Namespace) -> int:
    _refuse_root()
    home = _account_home()
    p = _params_from_args(args, home=home)
    _install_checks(p, home=home, allow_committed=args.allow_committed)
    sys.stdout.write(render_plist(p).decode("utf-8"))
    return 0


def _launchctl(argv: List[str]) -> int:
    if sys.platform != "darwin":
        raise LaunchAgentError("not_darwin", "REFUSED: launchctl actions are only available on darwin", 2)
    r = subprocess.run([LAUNCHCTL] + argv, env={"PATH": PLIST_ENV_PATH}, stdin=subprocess.DEVNULL, capture_output=True, timeout=60, check=False)
    return r.returncode


def _domain(session_type: str) -> str:
    return ("gui/%d" if session_type == "Aqua" else "user/%d") % os.geteuid()


def cmd_install(args: argparse.Namespace) -> int:
    _refuse_root()
    home = _account_home()
    p = _params_from_args(args, home=home)
    if args.bootstrap and sys.platform != "darwin":
        raise LaunchAgentError("not_darwin", "REFUSED: --bootstrap is only available on darwin", 2)
    facts = _install_checks(p, home=home, allow_committed=args.allow_committed)
    data = render_plist(p)
    la_dir = launchagents_dir_for(home, args.launchagents_dir)
    filename = p.label + ".plist"
    writer = RecordWriter(p.record_dir, home)
    out_path, err_path = log_paths(p.record_dir)
    try:
        dir_fd = _open_launchagents_dir(la_dir, home, create=args.launchagents_dir is None)
        try:
            write_plist_atomic(dir_fd, filename, data, args.plist_mode, replace=args.replace)
        finally:
            os.close(dir_fd)
        report = inspect_job(
            p.label,
            home=home,
            launchagents_override=args.launchagents_dir,
            expected_validator_sha256=p.validator_sha256,
            expected_bundle_sha256=p.bundle_sha256,
        )
        gate = [f for f in report["findings"] if f["code"] not in ("launchagents_dir_override",) and not (args.allow_committed and f["code"] == "committed_generation_present")]
        ok = not gate and report.get("plist_sha256") is not None
        if not ok:
            _remove_plist(la_dir, filename, home)
            raise LaunchAgentError("post_install_inspect_failed", "REFUSED: post-install inspection failed (%s); plist removed" % ",".join(sorted({f['code'] for f in report['findings']})))
        record = {
            "schema": RECORD_SCHEMA,
            "ts": _utc_now(),
            "event": "installed",
            "label": p.label,
            "trigger": "manual",
            "actuated": False,
            "nonce_issued": False,
            "touch_id_prompted": False,
            "consent_method": "none",
            "committed_generation_present": report["committed_generation_present"],
            "plist_sha256": report["plist_sha256"],
            "validator_sha256": p.validator_sha256,
            "bundle_sha256": p.bundle_sha256,
            "wrapper_sha256": facts["wrapper"].get("sha256"),
            "state_dir_dev": facts["state"].get("dev"),
            "state_dir_ino": facts["state"].get("ino"),
            "pins": report["pins"],
            "launchagents_dir_override": args.launchagents_dir is not None,
        }
        writer.write(record)
        result: Dict[str, Any] = {"status": "installed", "plist_path": report["plist_path"], "plist_sha256": report["plist_sha256"], "bootstrapped": False, "stdout_log": out_path, "stderr_log": err_path}
        if args.bootstrap:
            again = committed_markers(p.state_dir)
            if again and not args.allow_committed:
                raise LaunchAgentError("committed_generation_present", "REFUSED: a generation was committed before bootstrap")
            rc = _launchctl(["bootstrap", _domain(p.session_type), report["plist_path"]])
            writer.write({**record, "ts": _utc_now(), "event": "bootstrapped" if rc == 0 else "bootstrap_failed", "launchctl_exit_code": rc})
            if rc != 0:
                raise LaunchAgentError("bootstrap_failed", "REFUSED: launchctl bootstrap exited %d (plist remains installed, not loaded)" % rc)
            result["bootstrapped"] = True
        print(canonical_json(result))
        return 0
    finally:
        writer.close()


def _remove_plist(la_dir: str, filename: str, home: str) -> bool:
    try:
        dir_fd = _open_launchagents_dir(la_dir, home, create=False)
    except LaunchAgentError:
        return False
    try:
        try:
            st = os.stat(filename, dir_fd=dir_fd, follow_symlinks=False)
        except FileNotFoundError:
            return False
        if not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid():
            raise LaunchAgentError("plist_unsafe", "REFUSED: plist is not a regular file owned by the user; not removing")
        os.unlink(filename, dir_fd=dir_fd)
        os.fsync(dir_fd)
        return True
    finally:
        os.close(dir_fd)


def cmd_uninstall(args: argparse.Namespace) -> int:
    _refuse_root()
    home = _account_home()
    validate_label(args.label)
    la_dir = launchagents_dir_for(home, args.launchagents_dir)
    if args.bootout:
        sess = args.session_type
        rc = _launchctl(["bootout", "%s/%s" % (_domain(sess), args.label)])
        if rc != 0:
            raise LaunchAgentError("bootout_failed", "REFUSED: launchctl bootout exited %d; plist left in place" % rc)
    removed = _remove_plist(la_dir, args.label + ".plist", home)
    print(canonical_json({"status": "uninstalled" if removed else "absent", "label": args.label, "plist_removed": removed, "state_dir_touched": False}))
    return 0


def cmd_inspect(args: argparse.Namespace) -> int:
    _refuse_root()
    home = _account_home()
    report = inspect_job(
        args.label,
        home=home,
        launchagents_override=args.launchagents_dir,
        expected_validator_sha256=args.expected_validator_sha256,
        expected_bundle_sha256=args.expected_bundle_sha256,
        expected_wrapper_sha256=args.expected_wrapper_sha256,
        expected_supervisor=args.expected_supervisor,
    )
    print(canonical_json(report))
    return 0 if report["u2a_ready"] else 1


def cmd_run_once(args: argparse.Namespace) -> int:
    _refuse_root()
    home = _account_home()
    p = _params_from_args(args, home=home)
    validate_params(p)
    writer = RecordWriter(p.record_dir, home)
    trigger, trig_facts = trigger_kind(p.label)
    base: Dict[str, Any] = {
        "schema": RECORD_SCHEMA,
        "label": p.label,
        "trigger": trigger,
        "boot_epoch": boot_epoch(),
        "validator_sha256": p.validator_sha256,
        "actuated": False,
        "nonce_issued": False,
        "touch_id_prompted": False,
        "consent_method": "none",
        **trig_facts,
    }
    rc_total = 0
    try:
        facts, findings = check_artifacts(p)
        state_facts, state_findings = check_state(p.state_dir, "launchd")
        findings += state_findings
        if findings:
            writer.write({**base, "ts": _utc_now(), "event": "integrity_failure", "halt_status": "integrity", "status": "refused", "exit_code": None, "finding_codes": sorted({f["code"] for f in findings})[:16]})
            return 1
        env = child_env(home)
        base["pins_verified"] = True
        base["state_dir_dev"] = state_facts.get("dev")
        base["state_dir_ino"] = state_facts.get("ino")
        # ---- Step A: committed-generation reconvergence --------------------------------------------------------
        if not state_facts.get("committed_markers"):
            writer.write({**base, "ts": _utc_now(), "event": "no_committed_generation", "mode": "apply-user", "committed_generation_present": False, "generation_id": None, "status": None, "exit_code": None, "halt_status": None})
        else:
            argv = [p.python, "-I", "-S", p.validator_path, "apply-user", "--state-dir", p.state_dir]
            if p.rollback_anchor:
                argv += ["--rollback-anchor", p.rollback_anchor]
            res = _run_child(argv, env, p.record_dir, args.child_timeout)
            doc = res["stdout"] if isinstance(res["stdout"], dict) else None
            err = res["stderr"] if isinstance(res["stderr"], dict) else None
            status = _typed_token(doc.get("status"), STATUS_RE) if doc else None
            gen = _typed_token(doc.get("generation"), SAFE_TOKEN_RE) if doc else None
            code = _typed_token(err.get("code"), STATUS_RE) if err else None
            rc = res["exit_code"]
            writer.write(
                {
                    **base,
                    "ts": _utc_now(),
                    "event": "apply_user",
                    "mode": "apply-user",
                    "committed_generation_present": True,
                    "actuated": status in ("applied", "incomplete"),
                    "exit_code": rc,
                    "timed_out": res["timed_out"],
                    "status": status if status is not None else ("refused" if rc not in (0, None) else "unparsed"),
                    "refusal_code": code,
                    "generation_id": gen,
                    "halt_status": None,
                }
            )
            if rc != 0:
                rc_total = 1
        # ---- Step B: absent-owner new-release check (non-persisting preview only) ------------------------------
        if p.pending_release_dir is not None:
            rc_b = _step_b(p, env, writer, base, args.child_timeout)
            rc_total = rc_total or rc_b
        return rc_total
    finally:
        writer.close()


def _step_b(p: JobParams, env: Dict[str, str], writer: RecordWriter, base: Dict[str, Any], timeout: float) -> int:
    try:
        _check_release_dir(p.pending_release_dir or "")
    except LaunchAgentError as exc:
        writer.write({**base, "ts": _utc_now(), "event": "pending_release_unsafe", "mode": "preview", "halt_status": "integrity", "status": "refused", "exit_code": None, "refusal_code": exc.code})
        return 1
    before = snapshot_state(p.state_dir)
    argv = [p.python, "-I", "-S", p.validator_path, "preview", "--state-dir", p.state_dir, "--release-dir", p.pending_release_dir or ""]
    if p.rollback_anchor:
        argv += ["--rollback-anchor", p.rollback_anchor]
    res = _run_child(argv, env, p.record_dir, timeout)
    after = snapshot_state(p.state_dir)
    rc = res["exit_code"]
    doc = res["stdout"] if isinstance(res["stdout"], dict) else None
    err = res["stderr"] if isinstance(res["stderr"], dict) else None
    rec: Dict[str, Any] = {**base, "ts": _utc_now(), "mode": "preview", "exit_code": rc, "timed_out": res["timed_out"], "committed_generation_present": None, "generation_id": None}
    state_unchanged: Optional[bool] = None if before is None or after is None else before == after
    rec["state_unchanged_verified"] = state_unchanged
    if rc != 0 or doc is None:
        rec.update({"event": "preview_refused", "status": "refused", "refusal_code": _typed_token(err.get("code"), STATUS_RE) if err else None, "halt_status": None, "nonce_issued": False})
        writer.write(rec)
        return 1
    nonce_issued = doc.get("nonce") is not None
    persisted = doc.get("persisted") is not False
    status = _typed_token(doc.get("status"), STATUS_RE)
    briefing = _typed_token(doc.get("briefing_sha256"), SHA256_RE)
    rec.update({"status": status, "nonce_issued": nonce_issued, "persisted": persisted, "briefing_sha256": briefing})
    if nonce_issued or persisted or state_unchanged is False or doc.get("preview_only") is not True:
        rec.update({"event": "preview_contract_violation", "halt_status": "integrity", "state_unchanged_verified": state_unchanged})
        writer.write(rec)
        return 1
    if status == "previewed":
        rec.update({"event": "preview_halt_needs_owner", "halt_status": "needs-owner"})
    else:
        rec.update({"event": "preview_no_owner_action", "halt_status": None})
    writer.write(rec)
    return 0


# --------------------------------------------------------------------------------------------------------------------
# CLI.
# --------------------------------------------------------------------------------------------------------------------


def _add_job_args(sp: argparse.ArgumentParser, *, run: bool = False) -> None:
    sp.add_argument("--label", default=DEFAULT_LABEL)
    sp.add_argument("--state-dir", required=True)
    sp.add_argument("--record-dir", default=None, help="default: <home>/.local/state/tendcf/launchagent (mode 0700)")
    sp.add_argument("--validator-path", required=True, help="resolved path of tendcf_validate.py (siblings are pinned too)")
    sp.add_argument("--expected-validator-sha256", required=True)
    sp.add_argument("--expected-bundle-sha256", required=True, help="digest over the validator's sibling modules (see `digest`)")
    sp.add_argument("--expected-python-sha256", default=None)
    sp.add_argument("--pending-release-dir", default=None, help="enable Step B: non-persisting preview of this release dir")
    sp.add_argument("--rollback-anchor", default=None)
    sp.add_argument("--python", default=None, help="resolved interpreter path (default: this interpreter)")
    if run:
        sp.add_argument("--child-timeout", type=float, default=DEFAULT_CHILD_TIMEOUT)
        sp.add_argument("--wrapper-path", default=None, help=argparse.SUPPRESS)
    else:
        sp.add_argument("--interval", type=int, default=DEFAULT_INTERVAL)
        sp.add_argument(
            "--session-type",
            choices=SESSION_TYPES,
            default=DEFAULT_SESSION_TYPE,
            help="Aqua: runs in the user's GUI login session (gui/<uid>), so it starts after login and needs no GUI of its own;"
            " Background: user/<uid> domain, also usable without a GUI login",
        )
        sp.add_argument("--allow-committed", action="store_true", help="install even though a generation is already committed (never for U2a)")
        sp.add_argument("--launchagents-dir", default=None, help="test seam; any other directory makes `inspect` report launchagents_dir_override")


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="user_launchagent", description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    sp = sub.add_parser("digest", help="print the SHA-256 pins")
    sp.add_argument("--validator-path", required=True)
    sp.add_argument("--python", default=None)
    sp.set_defaults(func=cmd_digest)
    sp = sub.add_parser("render", help="run install checks and print the plist")
    _add_job_args(sp)
    sp.set_defaults(func=cmd_render)
    sp = sub.add_parser("install", help="install the user LaunchAgent plist")
    _add_job_args(sp)
    sp.add_argument("--plist-mode", type=lambda s: int(s, 8), default=DEFAULT_PLIST_MODE, help="octal; 0600 (default) or 0644")
    sp.add_argument("--replace", action="store_true")
    sp.add_argument("--bootstrap", action="store_true", help="darwin only: launchctl bootstrap after a clean post-install inspection")
    sp.set_defaults(func=cmd_install)
    sp = sub.add_parser("uninstall", help="remove the plist (never touches the state dir)")
    sp.add_argument("--label", default=DEFAULT_LABEL)
    sp.add_argument("--launchagents-dir", default=None)
    sp.add_argument("--bootout", action="store_true", help="darwin only: launchctl bootout first")
    sp.add_argument("--session-type", choices=SESSION_TYPES, default=DEFAULT_SESSION_TYPE)
    sp.set_defaults(func=cmd_uninstall)
    sp = sub.add_parser("inspect", help="strictly read-only U2a audit artifact")
    sp.add_argument("--label", default=DEFAULT_LABEL)
    sp.add_argument("--launchagents-dir", default=None)
    sp.add_argument("--expected-validator-sha256", default=None)
    sp.add_argument("--expected-bundle-sha256", default=None)
    sp.add_argument("--expected-wrapper-sha256", default=None)
    sp.add_argument("--expected-supervisor", default="launchd")
    sp.set_defaults(func=cmd_inspect)
    sp = sub.add_parser("run-once", help="what the LaunchAgent runs")
    _add_job_args(sp, run=True)
    sp.set_defaults(func=cmd_run_once)
    return ap


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = build_parser()
    try:
        args = ap.parse_args(list(argv) if argv is not None else None)
    except SystemExit as exc:
        return int(exc.code) if isinstance(exc.code, int) else 2
    try:
        return int(args.func(args))
    except LaunchAgentError as exc:
        print(canonical_json({"status": "refused", "code": exc.code, "error": str(exc)}), file=sys.stderr)
        return exc.exit_code
    except OSError as exc:
        print(canonical_json({"status": "refused", "code": "os_error", "error": "REFUSED: operating-system error (errno %s)" % exc.errno}), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
