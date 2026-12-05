"""Bounded, read-only host probes for `tendcf darwin-target drift`.

The only module of the darwin-target feature that starts a process. Every probe
is an argv list over a fixed absolute executable, no shell, stdin closed, a
fixed environment (Homebrew auto-update, cleanup, analytics and hints off), a
timeout and an output cap. Nothing here writes, repairs, updates or applies;
the command set is the allow-list below and nothing else is accepted.

Raw output never leaves this module in a report: callers get the bytes for
parsing and the report carries only a length and a SHA-256.
"""

from __future__ import annotations

import hashlib
import os
import subprocess
from dataclasses import dataclass

PROBE_TIMEOUT_SECONDS = 10.0
MAX_OUTPUT_BYTES = 64 * 1024

DEFAULTS = "/usr/bin/defaults"
LAUNCHCTL = "/bin/launchctl"
HIDUTIL = "/usr/bin/hidutil"
BREW_BY_SYSTEM = {"aarch64-darwin": "/opt/homebrew/bin/brew", "x86_64-darwin": "/usr/local/bin/brew"}

# (executable basename, first argument) pairs that may ever run.
ALLOWED = frozenset(
    {
        ("defaults", "read-type"),
        ("defaults", "read"),
        ("launchctl", "print"),
        ("hidutil", "property"),
        ("brew", "list"),
    }
)

PROBE_ENV = {
    "PATH": "/usr/bin:/bin:/usr/sbin:/sbin",
    "LC_ALL": "C",
    "HOMEBREW_NO_AUTO_UPDATE": "1",
    "HOMEBREW_NO_INSTALL_CLEANUP": "1",
    "HOMEBREW_NO_ANALYTICS": "1",
    "HOMEBREW_NO_ENV_HINTS": "1",
}


@dataclass(frozen=True)
class ProbeResult:
    argv: tuple[str, ...]
    returncode: int | None  # None: never ran or timed out
    stdout: bytes
    stderr: bytes
    error: str | None = None  # executable-missing, timeout, output-too-large, not-allowed, os-error

    @property
    def ok(self) -> bool:
        return self.error is None and self.returncode == 0

    def audit(self) -> dict[str, object]:
        """What a report may carry: no raw output, only its size and digest."""
        return {
            "argv": list(self.argv),
            "exit": self.returncode,
            "error": self.error,
            "stdout_bytes": len(self.stdout),
            "stdout_sha256": hashlib.sha256(self.stdout).hexdigest(),
            "stderr_bytes": len(self.stderr),
        }


def run_probe(argv: list[str], *, timeout: float = PROBE_TIMEOUT_SECONDS) -> ProbeResult:
    """Run one allow-listed read-only probe. Never raises for host failures."""
    key = (os.path.basename(argv[0]), argv[1] if len(argv) > 1 else "")
    # `hidutil property --set` writes: only the read form is allowed.
    read_only_hid = key != ("hidutil", "property") or argv[2:3] == ["--get"]
    if not os.path.isabs(argv[0]) or key not in ALLOWED or not read_only_hid:
        return ProbeResult(tuple(argv), None, b"", b"", "not-allowed")
    if not (os.path.isfile(argv[0]) and os.access(argv[0], os.X_OK)):
        return ProbeResult(tuple(argv), None, b"", b"", "executable-missing")
    try:
        proc = subprocess.Popen(  # noqa: S603 - fixed absolute path, argv list, no shell
            argv,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=dict(PROBE_ENV),
            shell=False,
            close_fds=True,
        )
    except OSError:
        return ProbeResult(tuple(argv), None, b"", b"", "os-error")
    try:
        out, err = proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.communicate()
        return ProbeResult(tuple(argv), None, b"", b"", "timeout")
    if len(out) > MAX_OUTPUT_BYTES or len(err) > MAX_OUTPUT_BYTES:
        return ProbeResult(tuple(argv), proc.returncode, b"", b"", "output-too-large")
    return ProbeResult(tuple(argv), proc.returncode, out, err)
