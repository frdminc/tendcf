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


def effective_home() -> str | None:
    """Absolute home of the *effective* uid, from the account database only.

    Never from the caller's environment or arguments. None when it cannot be
    determined or is not a plain absolute existing directory (the probe is then
    `home-undetermined`, an unverified observation). Homebrew's launcher exits 1
    with "$HOME must be set to run brew." without it (installed launcher, lines
    38-42), so only the brew cask listing gets HOME; every other probe keeps the
    strict HOME-less environment.
    """
    try:
        home = pwd.getpwuid(os.geteuid()).pw_dir
    except (KeyError, OSError):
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


def run_bounded(
    argv: list[str], *, timeout: float = PROBE_TIMEOUT_SECONDS, env: dict[str, str] | None = None
) -> ProbeResult:
    """Run `argv` with capped capture and one shared deadline. Callers validate the shape first.
    `env` defaults to the strict fixed PROBE_ENV (no HOME)."""
    try:
        proc = subprocess.Popen(  # noqa: S603 - validated absolute argv list, no shell
            argv,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=dict(PROBE_ENV if env is None else env),
            shell=False,
            close_fds=True,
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
    try:
        proc.wait(timeout=max(deadline - time.monotonic(), 0.001))
    except subprocess.TimeoutExpired:
        return abort("timeout")
    sel.close()
    proc.stdout.close()
    proc.stderr.close()
    return ProbeResult(tuple(argv), proc.returncode, bytes(bufs["out"]), bytes(bufs["err"]))


def run_probe(argv: list[str], *, timeout: float = PROBE_TIMEOUT_SECONDS) -> ProbeResult:
    """Run one allow-listed read-only probe. Never raises for host failures."""
    if not probe_shape_ok(argv):
        return _refuse(argv, "not-allowed")
    if not (os.path.isfile(argv[0]) and os.access(argv[0], os.X_OK)):
        return _refuse(argv, "executable-missing")
    if argv[0] in BREW_PATHS:
        home = effective_home()
        if home is None:
            return _refuse(argv, "home-undetermined")
        return run_bounded(argv, timeout=timeout, env={**PROBE_ENV, "HOME": home})
    return run_bounded(argv, timeout=timeout)
