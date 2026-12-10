"""Bounded, read-only host probes for `tendcf darwin-target drift`.

The only module of the darwin-target feature that starts a process. A probe is
accepted only if its argv has exactly one of the shapes below: a fixed absolute
executable (not "any path with a matching basename"), a fixed read-only
subcommand and nothing after it that the shape does not name, so a write flag
hidden later in an argv (`hidutil property --get UserKeyMapping --set ...`) is
refused. No shell, stdin closed, fixed environment (Homebrew auto-update,
cleanup, analytics and hints off).

Capture is capped while reading, not after: stdout and stderr are read in
bounded chunks against one shared deadline, and the moment either exceeds
`MAX_OUTPUT_BYTES` the process is killed and every captured byte is discarded.
Rejected output therefore never reaches a digest or a report. Timeout does the
same. Callers get raw bytes only for parsing; a report carries a length and a
SHA-256 of bytes that passed the cap.

The probe never runs as a child of the observer: a dedicated single-owner supervisor
(`_probe_supervisor.py`) starts, bounds, signals and reaps it, and sends back one bounded
status record, so the observer's own threads and signal dispositions cannot race the
reaping or a process-group signal.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import platform
import pwd
import queue
import re
import selectors
import stat
import subprocess
import sys
import threading
import time
from dataclasses import dataclass
from pathlib import Path

from ._probe_supervisor import MAX_TIMEOUT_SECONDS

PROBE_TIMEOUT_SECONDS = 10.0
MAX_OUTPUT_BYTES = 64 * 1024
EXPORT_MAX_OUTPUT_BYTES = 1024 * 1024  # a whole preferences domain (`defaults export`); anything larger is unverified
_CHUNK = 16 * 1024

DEFAULTS = "/usr/bin/defaults"
LAUNCHCTL = "/bin/launchctl"
HIDUTIL = "/usr/bin/hidutil"
BREW_BY_SYSTEM = {"aarch64-darwin": "/opt/homebrew/bin/brew", "x86_64-darwin": "/usr/local/bin/brew"}
BREW_PATHS = frozenset(BREW_BY_SYSTEM.values())
# The conventional prefix of a target system is only meaningful on a host of that machine type: an
# arm64 host has no Intel prefix to speak of, and a Rosetta-translated Python reports x86_64.
MACHINE_BY_BREW = {"/opt/homebrew/bin/brew": "arm64", "/usr/local/bin/brew": "x86_64"}
ADMIN_GID = 80  # macOS `admin`: the group Homebrew's installer makes the prefix group-writable for

PROBE_ENV = {
    "PATH": "/usr/bin:/bin:/usr/sbin:/sbin",
    "LC_ALL": "C",
    "HOMEBREW_NO_AUTO_UPDATE": "1",
    "HOMEBREW_NO_INSTALL_CLEANUP": "1",
    "HOMEBREW_NO_ANALYTICS": "1",
    "HOMEBREW_NO_ENV_HINTS": "1",
}

_DOMAIN_KEY = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z")
_GUI_TARGET = re.compile(r"^gui/[0-9]{1,10}/[A-Za-z0-9][A-Za-z0-9._-]{0,254}\Z")


def account_home(uid: int) -> str | None:
    """Absolute home of `uid`, from the account database only.

    Never from the caller's environment or arguments. None when the account is
    unknown, or its home is not a plain absolute existing directory (the caller
    then reports `home-undetermined` or `account-home-undetermined`, an unverified
    observation). Homebrew's launcher exits 1 with "$HOME must be set to run
    brew." without a HOME (installed launcher, lines 38-42), so only the brew
    cask listing gets HOME; every other probe keeps the strict HOME-less
    environment.
    """
    try:
        home = pwd.getpwuid(uid).pw_dir
    except (KeyError, OSError, OverflowError):
        return None
    if (
        not isinstance(home, str)
        or not home.startswith("/")
        or "\x00" in home
        or home == "/"
        or os.path.normpath(home) != home
        or not os.path.isdir(home)
    ):
        return None
    return home


def effective_home() -> str | None:
    """`account_home` of the effective uid."""
    return account_home(os.geteuid())


def _component_trusted(st: os.stat_result, uid: int) -> bool:
    """One link of the launch path: owned by root or the intended user, never world-writable,
    group-writable only for the `admin` group (Homebrew's own installer layout)."""
    if st.st_uid not in (0, uid) or st.st_mode & stat.S_IWOTH:
        return False
    return not st.st_mode & stat.S_IWGRP or st.st_gid == ADMIN_GID


MAX_LINK_HOPS = 16  # symlinks followed while resolving one launch path; more is refused, not trusted


def brew_executable_trusted(path: str, uid: int, *, lstat=os.lstat, readlink=os.readlink) -> bool:
    """Is every part of the Homebrew launch path under no one's authority but root's or the intended user's?

    The path is resolved here, one component at a time, never by `realpath`, so nothing in the
    resolution chain goes unseen. The one rule (`_component_trusted`: owner root or `uid`, no
    world-write bit, group-write only for group `admin`, gid 80) is applied to the root, to every
    directory entered, to every symlink followed (checked as a link: whoever may rewrite a link
    chooses the code that runs) and to the final file, which must be a regular file. A link target,
    absolute or relative, is spliced into the walk and its own components are checked in turn, so
    a link chain through directories outside the requested path and the final real path is checked
    throughout. `..` in a link target pops an already-checked real directory; more than
    `MAX_LINK_HOPS` links, a loop, an empty or NUL-bearing target, an unreadable component or any
    kind other than directory (inside) or regular file (last) is refused. A stat before the exec
    is not atomic with it (the argv path is exec'd, as the allow-list requires); the caller must
    also run only as the unprivileged intended user. The interpreter and the files the launcher
    sources are Homebrew's own and are not inspected.
    """
    try:
        if not path.startswith("/") or "\x00" in path:
            return False
        root = lstat("/")
        if not stat.S_ISDIR(root.st_mode) or not _component_trusted(root, uid):
            return False
        todo = [p for p in path.split("/") if p][::-1]  # next component last
        real: list[str] = []  # the resolved directory entered so far (links already replaced)
        hops = 0
        while todo:
            name = todo.pop()
            if name == ".":
                continue
            if name == "..":
                if real:
                    real.pop()
                continue
            here = "/" + "/".join([*real, name])
            st = lstat(here)
            if stat.S_ISLNK(st.st_mode):
                hops += 1
                if hops > MAX_LINK_HOPS or not _component_trusted(st, uid):
                    return False
                target = readlink(here)
                if not isinstance(target, str) or not target or "\x00" in target:
                    return False
                if target.startswith("/"):
                    real = []
                todo.extend([p for p in target.split("/") if p][::-1])
                continue
            if todo:  # inside the path: a directory
                if not stat.S_ISDIR(st.st_mode) or not _component_trusted(st, uid):
                    return False
                real.append(name)
            else:  # the launcher itself
                return stat.S_ISREG(st.st_mode) and _component_trusted(st, uid)
        return False  # the path resolved to a directory (or nothing): not a launcher
    except OSError:
        return False


@dataclass(frozen=True)
class ProbeResult:
    argv: tuple[str, ...]
    returncode: int | None  # None: never ran, timed out or killed at the cap
    stdout: bytes
    stderr: bytes
    error: str | None = None  # not-allowed, executable-missing, timeout, output-too-large, os-error, reaped-elsewhere, ...

    @property
    def ok(self) -> bool:
        return self.error is None and self.returncode == 0

    def audit(self) -> dict[str, object]:
        """What a report may carry: argv, exit, and size and digest of accepted bytes only."""
        return {
            "argv": list(self.argv),
            "exit": self.returncode,
            "error": self.error,
            "stdout_bytes": len(self.stdout),
            "stdout_sha256": hashlib.sha256(self.stdout).hexdigest(),
            "stderr_bytes": len(self.stderr),
        }


def probe_shape_ok(argv: list[str]) -> bool:
    """Exactly one of the allowed read-only argv shapes; nothing else is a probe."""
    if not argv or any(not isinstance(a, str) or "\x00" in a for a in argv):
        return False
    exe = argv[0]
    if exe == DEFAULTS:
        # One read of one domain, typed by the plist it is exported as (never a separate type and value read).
        return len(argv) == 4 and argv[1] == "export" and bool(_DOMAIN_KEY.match(argv[2])) and argv[3] == "-"
    if exe == LAUNCHCTL:
        return len(argv) == 3 and argv[1] == "print" and bool(_GUI_TARGET.match(argv[2]))
    if exe == HIDUTIL:
        return argv == [HIDUTIL, "property", "--get", "UserKeyMapping"]
    if exe in BREW_PATHS:
        return argv == [exe, "list", "--cask"]
    return False


def _refuse(argv: list[str], error: str) -> ProbeResult:
    return ProbeResult(tuple(argv), None, b"", b"", error)


_SUPERVISOR_SCRIPT = Path(__file__).with_name("_probe_supervisor.py")
SUPERVISOR_GRACE_SECONDS = 5.0  # beyond the probe's own deadline, for the supervisor to answer
SUPERVISOR_EXIT_SECONDS = 2.0  # after its answer, for the supervisor to exit before a reaper thread takes it
_SUPERVISOR_ERRORS = frozenset({"timeout", "output-too-large", "os-error", "reaped-elsewhere", "bad-config"})
_SUPERVISOR_ENV = {"PATH": "/usr/bin:/bin"}
_reaper_lock = threading.Lock()
_reaper_queue: queue.SimpleQueue[subprocess.Popen[bytes]] | None = None


def _reset_reaper_after_fork() -> None:
    """A forked Python child inherits neither the reaper thread nor its children."""
    global _reaper_lock, _reaper_queue
    _reaper_lock = threading.Lock()
    _reaper_queue = None


os.register_at_fork(after_in_child=_reset_reaper_after_fork)


def _reap_supervisors(handoffs: queue.SimpleQueue[subprocess.Popen[bytes]]) -> None:
    pending: list[subprocess.Popen[bytes]] = []
    while True:
        try:
            pending.append(handoffs.get(timeout=0.05 if pending else None))
        except queue.Empty:
            pass
        # Poll each child so a stuck supervisor cannot hold up collection of the others.
        pending = [sup for sup in pending if sup.poll() is None]


def _start_reaper() -> queue.SimpleQueue[subprocess.Popen[bytes]] | None:
    """Return the shared collection queue only after its worker has started."""
    global _reaper_queue
    with _reaper_lock:
        if _reaper_queue is None:
            handoffs: queue.SimpleQueue[subprocess.Popen[bytes]] = queue.SimpleQueue()
            try:
                threading.Thread(
                    target=_reap_supervisors, args=(handoffs,), name="probe-supervisor-reaper", daemon=True
                ).start()
            except RuntimeError:  # no thread available: callers must refuse before launching
                return None
            _reaper_queue = handoffs
        return _reaper_queue


def _parse_status(line: bytes, argv: list[str], max_output: int) -> ProbeResult:
    """One strict status record from the supervisor, or `supervisor-protocol`. Nothing it says is
    trusted beyond its shape: sizes, types and the error vocabulary are all checked here."""
    try:
        rec = json.loads(line.decode("ascii"))
        if not isinstance(rec, dict) or set(rec) != {"v", "error", "rc", "out", "err"}:
            raise ValueError("shape")
        if type(rec["v"]) is not int or rec["v"] != 1:  # `true` == 1 in Python: the type is checked first
            raise ValueError("version")
        error, rc, out_b64, err_b64 = rec["error"], rec["rc"], rec["out"], rec["err"]
        if not isinstance(out_b64, str) or not isinstance(err_b64, str):
            raise ValueError("payload")
        out = base64.b64decode(out_b64, validate=True)
        err = base64.b64decode(err_b64, validate=True)
        if len(out) > max_output or len(err) > max_output:
            raise ValueError("size")
        if error is not None:
            if type(error) is not str or error not in _SUPERVISOR_ERRORS or rc is not None or out or err:
                raise ValueError("error record")
            return _refuse(argv, error)
        if isinstance(rc, bool) or not isinstance(rc, int):
            raise ValueError("rc")
    except (ValueError, UnicodeDecodeError):  # json.JSONDecodeError and binascii.Error are ValueErrors
        return _refuse(argv, "supervisor-protocol")
    return ProbeResult(tuple(argv), rc, out, err)


def run_bounded(
    argv: list[str],
    *,
    timeout: float = PROBE_TIMEOUT_SECONDS,
    env: dict[str, str] | None = None,
    max_output: int = MAX_OUTPUT_BYTES,
) -> ProbeResult:
    """Run `argv` with capped capture and one shared deadline. Callers validate the shape first.
    `env` defaults to the strict fixed PROBE_ENV (no HOME).

    The probe runs under a dedicated single-owner supervisor (`_probe_supervisor.py`, a fresh
    `python3 -I -S` process that sets SIGCHLD itself): it alone starts, observes, signals and
    reaps the probe, kills its group on timeout and overflow while the leader is unreaped, and
    reports one bounded status record. The deadline is one absolute monotonic instant fixed before
    the supervisor launches, so its start-up counts and a late start runs nothing. This process
    never signals or reaps the probe. It starts a shared fallback collector before launch, so it can
    hand off the supervisor's own exit if the bounded collection window ends. A lost probe wait status is
    `reaped-elsewhere`, never exit 0. If the supervisor cannot start, answers late or answers
    outside the protocol, the result is an error (`supervisor-unavailable`, `supervisor-timeout`,
    `supervisor-failed`, `supervisor-protocol`), never a success.
    """
    if not sys.executable:
        return _refuse(argv, "supervisor-unavailable")
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or not 0 < timeout <= MAX_TIMEOUT_SECONDS:
        return _refuse(argv, "bad-config")
    # One absolute instant for the whole run, taken before the supervisor is launched, so its start-up
    # is inside the budget; a supervisor that starts after it starts nothing (monotonic time is system-wide).
    probe_deadline = time.monotonic() + timeout
    cfg = {"argv": list(argv), "env": dict(PROBE_ENV if env is None else env), "deadline": probe_deadline, "max_output": int(max_output)}
    try:
        line = (json.dumps(cfg) + "\n").encode("ascii")
    except (TypeError, ValueError, UnicodeEncodeError):
        return _refuse(argv, "supervisor-protocol")
    handoffs = _start_reaper()
    if handoffs is None:
        return _refuse(argv, "supervisor-unavailable")
    max_status = 2 * (4 * ((max_output + 2) // 3)) + 2048
    status_r = status_w = None
    sup = None
    try:
        status_r, status_w = os.pipe()  # EMFILE and the like land in the OSError handler below
        try:
            sup = subprocess.Popen(  # noqa: S603 - fixed interpreter and script, no shell
                [sys.executable, "-I", "-S", str(_SUPERVISOR_SCRIPT), "--status-fd", str(status_w)],
                stdin=subprocess.PIPE,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                env=dict(_SUPERVISOR_ENV),
                shell=False,
                close_fds=True,
                pass_fds=(status_w,),
                start_new_session=True,
            )
        except (OSError, ValueError, subprocess.SubprocessError):
            return _refuse(argv, "supervisor-unavailable")
        finally:
            os.close(status_w)  # only the supervisor holds the write end now (or nobody, if Popen failed)
            status_w = None
        assert sup.stdin is not None
        try:
            sup.stdin.write(line)
            sup.stdin.close()
        except OSError:
            return _refuse(argv, "supervisor-failed")
        os.set_blocking(status_r, False)
        deadline = probe_deadline + SUPERVISOR_GRACE_SECONDS
        data = bytearray()
        with selectors.DefaultSelector() as sel:
            sel.register(status_r, selectors.EVENT_READ)
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return _refuse(argv, "supervisor-timeout")
                if not sel.select(remaining):
                    continue
                try:
                    chunk = os.read(status_r, _CHUNK)
                except BlockingIOError:
                    continue
                if not chunk:
                    break
                data += chunk
                if len(data) > max_status:
                    return _refuse(argv, "supervisor-protocol")
    except OSError:  # the status channel itself failed (pipe, select, read): unverified for this probe only
        return _refuse(argv, "supervisor-unavailable")
    finally:
        if status_w is not None:
            os.close(status_w)
        if status_r is not None:
            os.close(status_r)
        if sup is not None:
            _collect_supervisor(sup, handoffs)
    if not data.endswith(b"\n") or data.count(b"\n") != 1:
        return _refuse(argv, "supervisor-failed" if not data else "supervisor-protocol")
    return _parse_status(bytes(data[:-1]), argv, max_output)


def _collect_supervisor(
    sup: subprocess.Popen[bytes], handoffs: queue.SimpleQueue[subprocess.Popen[bytes]]
) -> None:
    """Poll briefly, then transfer sole ownership to the collector that was started before launch."""
    try:
        if sup.stdin is not None and not sup.stdin.closed:
            sup.stdin.close()
    except OSError:
        pass
    end = time.monotonic() + SUPERVISOR_EXIT_SECONDS
    while True:
        if sup.poll() is not None:
            return
        if time.monotonic() >= end:
            handoffs.put(sup)
            return
        time.sleep(0.005)


def _executable_available(path: str) -> bool:
    """The existence gate before any exec: a regular file the caller may execute."""
    return os.path.isfile(path) and os.access(path, os.X_OK)


def run_probe(
    argv: list[str], *, timeout: float = PROBE_TIMEOUT_SECONDS, expected_uid: int | None = None
) -> ProbeResult:
    """Run one allow-listed read-only probe. Never raises for host failures.

    A Homebrew probe runs only as the intended, unprivileged user: `expected_uid`
    must be given, equal the effective uid and not be root, and the launcher must
    pass `brew_executable_trusted`. Otherwise it is refused before any exec.
    """
    if not probe_shape_ok(argv):
        return _refuse(argv, "not-allowed")
    if not _executable_available(argv[0]):
        return _refuse(argv, "executable-missing")
    if argv[0] in BREW_PATHS:
        euid = os.geteuid()
        if expected_uid is None or expected_uid != euid:
            return _refuse(argv, "identity-refused")
        if euid == 0:
            return _refuse(argv, "privileged-refused")
        if platform.machine() != MACHINE_BY_BREW[argv[0]]:
            return _refuse(argv, "architecture-mismatch")
        if not brew_executable_trusted(argv[0], euid):
            return _refuse(argv, "brew-untrusted-owner")
        home = account_home(euid)
        if home is None:
            return _refuse(argv, "home-undetermined")
        return run_bounded(argv, timeout=timeout, env={**PROBE_ENV, "HOME": home})
    if argv[0] == DEFAULTS:
        return run_bounded(argv, timeout=timeout, max_output=EXPORT_MAX_OUTPUT_BYTES)
    return run_bounded(argv, timeout=timeout)
