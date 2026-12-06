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
"""

from __future__ import annotations

import hashlib
import os
import platform
import pwd
import re
import selectors
import signal
import stat
import subprocess
import threading
import time
from dataclasses import dataclass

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


def _have_unreaped_wait() -> bool:
    return hasattr(os, "waitid") and hasattr(os, "WNOWAIT")


def _sigchld_default() -> bool:
    """Only the default disposition keeps a child's status for its parent: an ignored SIGCHLD lets
    the kernel discard it (ECHILD), and a Python handler may reap on its own."""
    sig = getattr(signal, "SIGCHLD", None)
    return sig is not None and signal.getsignal(sig) == signal.SIG_DFL


def _single_threaded() -> bool:
    """No other thread of this process can wait for the probe's child."""
    return threading.active_count() == 1


def _owns_children() -> bool:
    return _sigchld_default() and _single_threaded()


def _set_status(proc: subprocess.Popen, status: int) -> None:  # type: ignore[type-arg]
    proc.returncode = os.waitstatus_to_exitcode(status)


def _poll_reap(proc: subprocess.Popen) -> str:  # type: ignore[type-arg]
    """Reap the leader if it has exited, with our own `wait4`, never `Popen.wait`.

    `Popen.wait` maps ECHILD (status lost or taken by another reaper) to exit status 0; that is never
    accepted here. Returns "running", "reaped" (status recorded in `proc.returncode`) or "gone"
    (status unobtainable)."""
    if proc.returncode is not None:
        return "reaped"
    try:
        pid, status = os.waitpid(proc.pid, os.WNOHANG)[:2]
    except ChildProcessError:
        return "gone"
    if pid == 0:
        return "running"
    _set_status(proc, status)
    return "reaped"


def _leader_state(proc: subprocess.Popen) -> str:  # type: ignore[type-arg]
    """"running", "zombie" (exited, unreaped; waitid only), "reaped" or "gone" for the leader.

    The group number is reserved only while the leader is unreaped. `waitid(WNOWAIT)` shows an exit
    without reaping; without it the check itself reaps an exited leader (state "reaped"), so no
    signal ever follows a reap. "gone" means the status was lost: the number is not ours."""
    if proc.returncode is not None:
        return "reaped"
    if _have_unreaped_wait():
        try:
            done = os.waitid(os.P_PID, proc.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
        except ChildProcessError:
            return "gone"
        return "running" if done is None else "zombie"
    return _poll_reap(proc)


def _kill_group(proc: subprocess.Popen) -> bool:  # type: ignore[type-arg]
    """SIGKILL the probe's own process group only while the leader still reserves its number
    ("running" or "zombie"). Returns whether a signal was sent."""
    if _leader_state(proc) not in ("running", "zombie"):
        return False
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError):
        pass
    return True


def _reap_blocking(proc: subprocess.Popen) -> bool:  # type: ignore[type-arg]
    """Wait for the leader with `waitpid`; False when its status was lost (never read as success)."""
    if proc.returncode is not None:
        return True
    try:
        _, status = os.waitpid(proc.pid, 0)[:2]
    except ChildProcessError:
        return False
    _set_status(proc, status)
    return True


def _wait_exited(proc: subprocess.Popen, deadline: float) -> str:  # type: ignore[type-arg]
    """"zombie" (exited, unreaped), "reaped" (exited, reaped by us), "timeout" or "gone"."""
    while True:
        state = _leader_state(proc)
        if state != "running":
            return state
        if time.monotonic() >= deadline:
            return "timeout"
        time.sleep(0.005)


def run_bounded(
    argv: list[str],
    *,
    timeout: float = PROBE_TIMEOUT_SECONDS,
    env: dict[str, str] | None = None,
    max_output: int = MAX_OUTPUT_BYTES,
) -> ProbeResult:
    """Run `argv` with capped capture and one shared deadline. Callers validate the shape first.
    `env` defaults to the strict fixed PROBE_ENV (no HOME).

    Nothing starts unless this process can own its child: SIGCHLD at its default disposition and no
    other thread (else `unsupported-runtime`, unverified). The child is a session leader; its group
    is killed on timeout and overflow while the leader is still unreaped, and swept after a normal
    exit only where the exit can be seen without reaping (`waitid(WNOWAIT)`). The exit status comes
    from our own `waitpid`; a lost status is `reaped-elsewhere`, never exit 0.
    """
    if not _owns_children():
        return _refuse(argv, "unsupported-runtime")
    try:
        proc = subprocess.Popen(  # noqa: S603 - validated absolute argv list, no shell
            argv,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=dict(PROBE_ENV if env is None else env),
            shell=False,
            close_fds=True,
            start_new_session=True,
        )
    except OSError:
        return _refuse(argv, "os-error")
    assert proc.stdout is not None and proc.stderr is not None
    deadline = time.monotonic() + timeout
    bufs = {"out": bytearray(), "err": bytearray()}
    sel = selectors.DefaultSelector()
    for name, stream in (("out", proc.stdout), ("err", proc.stderr)):
        os.set_blocking(stream.fileno(), False)
        sel.register(stream, selectors.EVENT_READ, name)

    def close() -> None:
        sel.close()
        proc.stdout.close()  # type: ignore[union-attr]
        proc.stderr.close()  # type: ignore[union-attr]

    def abort(error: str) -> ProbeResult:
        if _kill_group(proc):  # leader not yet reaped: its number still names our group
            _reap_blocking(proc)
        close()
        return _refuse(argv, error)  # every captured byte is dropped here

    while sel.get_map():
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return abort("timeout")
        for key, _ in sel.select(remaining):
            try:
                chunk = os.read(key.fd, _CHUNK)
            except BlockingIOError:
                continue
            if not chunk:
                sel.unregister(key.fileobj)
                continue
            buf = bufs[key.data]
            buf += chunk
            if len(buf) > max_output:
                return abort("output-too-large")
    state = _wait_exited(proc, deadline)
    if state == "timeout":
        return abort("timeout")
    if state == "gone":  # the status was lost: not a success, and the group number is not ours
        close()
        return _refuse(argv, "reaped-elsewhere")
    if state == "zombie":
        _kill_group(proc)  # sweep helpers that outlived the leader, before it is reaped
        if not _reap_blocking(proc):
            close()
            return _refuse(argv, "reaped-elsewhere")
    close()
    return ProbeResult(tuple(argv), proc.returncode, bytes(bufs["out"]), bytes(bufs["err"]))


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
