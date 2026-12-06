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
_CHUNK = 16 * 1024

DEFAULTS = "/usr/bin/defaults"
LAUNCHCTL = "/bin/launchctl"
HIDUTIL = "/usr/bin/hidutil"
BREW_BY_SYSTEM = {"aarch64-darwin": "/opt/homebrew/bin/brew", "x86_64-darwin": "/usr/local/bin/brew"}
BREW_PATHS = frozenset(BREW_BY_SYSTEM.values())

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


def brew_executable_trusted(path: str, uid: int) -> bool:
    """Is the Homebrew launcher plausibly the intended user's own, or the system's?

    The resolved file must be a regular file owned by root or by `uid`, with no
    world-write bit, in a directory that is likewise owned by root or `uid` and
    not world-writable. An argv path alone does not establish who can change the
    code that will run. Group-writable admin installs (an Intel `/usr/local`
    prefix) are accepted, and a stat before the exec is not atomic with it; the
    caller must still run only as the unprivileged intended user.
    """
    try:
        real = os.path.realpath(path)
        st = os.stat(real)
        parent = os.stat(os.path.dirname(real))
    except OSError:
        return False
    return (
        stat.S_ISREG(st.st_mode)
        and st.st_uid in (0, uid)
        and not st.st_mode & stat.S_IWOTH
        and stat.S_ISDIR(parent.st_mode)
        and parent.st_uid in (0, uid)
        and not parent.st_mode & stat.S_IWOTH
    )


@dataclass(frozen=True)
class ProbeResult:
    argv: tuple[str, ...]
    returncode: int | None  # None: never ran, timed out or killed at the cap
    stdout: bytes
    stderr: bytes
    error: str | None = None  # not-allowed, executable-missing, timeout, output-too-large, os-error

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
        return len(argv) == 4 and argv[1] in ("read-type", "read") and all(_DOMAIN_KEY.match(a) for a in argv[2:])
    if exe == LAUNCHCTL:
        return len(argv) == 3 and argv[1] == "print" and bool(_GUI_TARGET.match(argv[2]))
    if exe == HIDUTIL:
        return argv == [HIDUTIL, "property", "--get", "UserKeyMapping"]
    if exe in BREW_PATHS:
        return argv == [exe, "list", "--cask"]
    return False


def _refuse(argv: list[str], error: str) -> ProbeResult:
    return ProbeResult(tuple(argv), None, b"", b"", error)


def _kill_group(proc: subprocess.Popen) -> None:  # type: ignore[type-arg]
    """SIGKILL the probe's own process group (it was started as a session leader).

    Called while the leader is still unreaped, so its pid still names the group
    and cannot have been recycled by an unrelated process.
    """
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError):
        pass


def _exited_unreaped(proc: subprocess.Popen, deadline: float) -> bool:  # type: ignore[type-arg]
    """Wait for the leader to exit without reaping it, so the group id stays reserved.

    Falls back to a plain wait (reaping) where `waitid(WNOWAIT)` is unavailable,
    in which case leftover group members are not swept on the success path."""
    if not hasattr(os, "waitid") or not hasattr(os, "WNOWAIT"):
        try:
            proc.wait(timeout=max(deadline - time.monotonic(), 0.001))
        except subprocess.TimeoutExpired:
            return False
        return True
    while True:
        try:
            if os.waitid(os.P_PID, proc.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT) is not None:
                return True
        except ChildProcessError:
            return True  # already reaped elsewhere
        if time.monotonic() >= deadline:
            return False
        time.sleep(0.005)


def run_bounded(
    argv: list[str], *, timeout: float = PROBE_TIMEOUT_SECONDS, env: dict[str, str] | None = None
) -> ProbeResult:
    """Run `argv` with capped capture and one shared deadline. Callers validate the shape first.
    `env` defaults to the strict fixed PROBE_ENV (no HOME).

    The child is a session leader, so it and every helper it starts share one
    process group, and that whole group is killed on timeout, overflow and after
    a normal exit (a helper that closed its pipes and lingers is swept too).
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

    def abort(error: str) -> ProbeResult:
        _kill_group(proc)
        proc.kill()
        proc.wait()
        sel.close()
        proc.stdout.close()  # type: ignore[union-attr]
        proc.stderr.close()  # type: ignore[union-attr]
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
            if len(buf) > MAX_OUTPUT_BYTES:
                return abort("output-too-large")
    if not _exited_unreaped(proc, deadline):
        return abort("timeout")
    _kill_group(proc)  # sweep helpers that outlived the leader, before it is reaped
    proc.wait()
    sel.close()
    proc.stdout.close()
    proc.stderr.close()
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
        if not brew_executable_trusted(argv[0], euid):
            return _refuse(argv, "brew-untrusted-owner")
        home = account_home(euid)
        if home is None:
            return _refuse(argv, "home-undetermined")
        return run_bounded(argv, timeout=timeout, env={**PROBE_ENV, "HOME": home})
    return run_bounded(argv, timeout=timeout)
