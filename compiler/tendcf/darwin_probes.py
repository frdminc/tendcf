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


def brew_executable_trusted(path: str, uid: int, *, lstat=os.lstat, realpath=os.path.realpath) -> bool:
    """Is every part of the Homebrew launch path under no one's authority but root's or the intended user's?

    Accepted write authority (the one rule, applied to every path component): owner root or
    `uid`; no world-write bit; a group-write bit only for group `admin` (gid 80). It is applied to
    each directory from `/` down to the launcher, to the launcher entry itself (a symlink is
    checked as a link) and, when it resolves elsewhere, to the resolved file and each directory of
    its real path. A launcher in a prefix another unprivileged user owns therefore fails: running it
    would execute that user's code as `uid`. A stat before the exec is not atomic with it (the argv
    path is exec'd, as the allow-list requires); the caller must also run only as the unprivileged
    intended user. The interpreter and the files the launcher sources are Homebrew's own
    and are not inspected.
    """
    try:
        real = realpath(path)
        checked: set[str] = set()
        for start in (path, real):
            parts = [p for p in start.split("/") if p]
            for i in range(len(parts) + 1):
                here = "/" + "/".join(parts[:i])
                if here in checked:
                    continue
                checked.add(here)
                st = lstat(here)
                last = i == len(parts)
                if stat.S_ISLNK(st.st_mode):
                    if not last:  # a symlinked directory component is reached through realpath instead
                        continue
                elif last and not stat.S_ISREG(st.st_mode):
                    return False
                elif not last and not stat.S_ISDIR(st.st_mode):
                    return False
                if not _component_trusted(st, uid):
                    return False
        return True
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


def _leader_state(proc: subprocess.Popen) -> str:  # type: ignore[type-arg]
    """Is the group leader's pid still ours? "running", "zombie" (exited, not reaped) or "gone".

    The process-group number is only reserved while the leader is unreaped: once it is waited for
    the number can be handed to an unrelated process. `waitid(WNOWAIT)` reports an exit without
    reaping (Python 3.13+ on macOS, always on Linux). Without it nothing can distinguish "exited,
    not yet reaped" from "running", and no signal is ever sent to a group after a reap.
    """
    if proc.returncode is not None:  # Python reaped it
        return "gone"
    if not _have_unreaped_wait():
        return "running"
    try:
        done = os.waitid(os.P_PID, proc.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
    except ChildProcessError:
        return "gone"  # reaped by someone else: the number is no longer ours
    return "running" if done is None else "zombie"


def _kill_group(proc: subprocess.Popen) -> bool:  # type: ignore[type-arg]
    """SIGKILL the probe's own process group, only while the leader still reserves its number.

    Returns whether a signal was sent. After the leader is reaped (here or elsewhere) nothing is
    signalled: the group number may belong to an unrelated process by then.
    """
    if _leader_state(proc) == "gone":
        return False
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError):
        pass
    return True


def _wait_exited_unreaped(proc: subprocess.Popen, deadline: float) -> str:  # type: ignore[type-arg]
    """Wait for the leader to exit without reaping it. Returns "zombie", "timeout" or "gone".

    Where `waitid(WNOWAIT)` is unavailable the leader is reaped by a plain wait and "reaped" is
    returned, so the caller sends no signal afterwards."""
    if not _have_unreaped_wait():
        try:
            proc.wait(timeout=max(deadline - time.monotonic(), 0.001))
        except subprocess.TimeoutExpired:
            return "timeout"
        return "reaped"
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

    The child is a session leader, so it and every helper it starts share one
    process group, and that whole group is killed on timeout and overflow while the
    leader is still unreaped. After a normal exit the group is swept only where the exit can
    be observed without reaping (`waitid(WNOWAIT)`); on a runtime without it (macOS before
    Python 3.13) a helper that closed its pipes and outlived the leader is left alone, because a
    signal after the reap could reach an unrelated process.
    """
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
        _kill_group(proc)  # leader not yet waited for: its number still names our group
        proc.kill()
        proc.wait()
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
    state = _wait_exited_unreaped(proc, deadline)
    if state == "timeout":
        return abort("timeout")
    if state == "gone":  # the leader was reaped by someone else: its status and group number are not ours
        close()
        return _refuse(argv, "reaped-elsewhere")
    if state == "zombie":
        _kill_group(proc)  # sweep helpers that outlived the leader, before it is reaped
    proc.wait()
    close()
    return ProbeResult(tuple(argv), proc.returncode, bytes(bufs["out"]), bytes(bufs["err"]))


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
    if not (os.path.isfile(argv[0]) and os.access(argv[0], os.X_OK)):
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
