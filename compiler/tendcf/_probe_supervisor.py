"""Dedicated single-owner supervisor for one read-only drift probe.

Invoked by `darwin_probes.run_bounded` as `python3 -I -S _probe_supervisor.py
--status-fd N`, so the probe is the child of a fresh, single-threaded interpreter
that sets `SIGCHLD = SIG_DFL` itself (an ignored disposition is inherited across
`exec`, a handler is not). Nothing else in that process can wait for the probe, so
the supervisor's own observation of the leader and its `killpg` are not racing
any other reaper, and no thread count of the caller is consulted. This is the
isolation pattern of `_fetch_supervisor.py`, with a much smaller protocol.

Protocol (bounded on both sides):
  - The parent writes one newline-terminated JSON config line on stdin:
    `{"argv": [str, ...], "env": {str: str}, "deadline": float, "max_output": int}`, where `deadline`
    is one absolute `time.monotonic()` instant (the clock is system-wide) set by the observer before
    it launches this process, so supervisor start-up is inside the budget. A supervisor that reads its
    config after the deadline starts nothing and reports `timeout`.
  - The supervisor writes one JSON line on `--status-fd`:
    `{"v": 1, "error": str | null, "rc": int | null, "out": base64, "err": base64}`.
    On any error `rc` is null and `out` and `err` are empty: output that failed a
    cap or a deadline never leaves this process. The parent never signals or reaps
    the probe and sends no signal to anything.

Ownership rules, all inside `Probe` and nowhere else:
  - A numeric process-group id is signalled only while the leader is provably
    unreaped by us ("running", or "zombie" seen with `waitid(WNOWAIT)`).
  - Without `waitid` (macOS before Python 3.13) the exit can only be observed by
    reaping it, so no group is signalled after an exit: a normal exit then gets no
    sweep of leftover helper processes, as the module documents.
  - A wait status that is missing (`ChildProcessError`: ECHILD) is `reaped-elsewhere`.
    It is never read as exit 0, and no signal follows it, because the number may
    belong to an unrelated group by then.

Every operating-system call that signals or reaps goes through `Host`, so tests can
supply a synthetic one and never touch a real process group.
"""

from __future__ import annotations

import base64
import json
import os
import selectors
import signal
import subprocess
import sys
import time
from typing import Any

PROTOCOL_VERSION = 1
MAX_CONFIG_BYTES = 64 * 1024
MAX_TIMEOUT_SECONDS = 60.0
MAX_OUTPUT_LIMIT = 4 * 1024 * 1024
STARTUP_CONFIG_SECONDS = 10.0
STATUS_WRITE_SECONDS = 10.0
CHUNK = 16 * 1024
POLL_SECONDS = 0.005
# What the supervisor may report; the parent accepts nothing else from it.
SUPERVISOR_ERRORS = frozenset({"timeout", "output-too-large", "os-error", "reaped-elsewhere", "bad-config"})


class Host:
    """The operating-system calls this module makes to start, observe, signal and reap the probe."""

    has_waitid = hasattr(os, "waitid") and hasattr(os, "WNOWAIT")

    def spawn(self, argv: list[str], env: dict[str, str]) -> Any:
        return subprocess.Popen(  # noqa: S603 - validated argv list, no shell
            argv,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=env,
            shell=False,
            close_fds=True,
            start_new_session=True,
        )

    def exited_unreaped(self, pid: int) -> bool:
        """True if the child has exited and is still unreaped. Needs `has_waitid`."""
        return os.waitid(os.P_PID, pid, os.WEXITED | os.WNOHANG | os.WNOWAIT) is not None

    def reap_nohang(self, pid: int) -> int | None:
        done, status = os.waitpid(pid, os.WNOHANG)[:2]
        return status if done else None

    def reap_wait(self, pid: int) -> int:
        return os.waitpid(pid, 0)[1]

    def kill_group(self, pgid: int) -> None:
        try:
            os.killpg(pgid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            pass


class Probe:
    """The one owner of a probe leader's wait status and of the signal to its group."""

    def __init__(self, host: Any, child: Any) -> None:
        self.host = host
        self.child = child
        self.pid: int = child.pid
        self.status: int | None = None  # the raw wait status, once we have reaped it
        self.lost = False  # the status is gone: never signal, never read it as success

    def state(self) -> str:
        """"running", "zombie" (exited, unreaped; waitid only), "reaped" or "gone"."""
        if self.status is not None:
            return "reaped"
        if self.lost:
            return "gone"
        try:
            if self.host.has_waitid:
                return "zombie" if self.host.exited_unreaped(self.pid) else "running"
            status = self.host.reap_nohang(self.pid)
        except ChildProcessError:
            self.lost = True
            return "gone"
        if status is None:
            return "running"
        self.status = status
        return "reaped"

    def kill_group(self) -> bool:
        """SIGKILL the probe's group while the leader still reserves its number. Whether a signal went out.

        With `waitid` the exit is peeked without consuming it. Without it a poll would itself reap an
        exited leader and the helpers holding its pipes would escape, so nothing is polled first: this
        supervisor is the leader's only parent (SIGCHLD default, one thread) and has issued no wait that
        returned a status, so the number is still reserved. A status already collected or already
        reported lost is never followed by a signal."""
        if self.status is not None or self.lost:
            return False
        if self.host.has_waitid and self.state() not in ("running", "zombie"):
            return False
        self.host.kill_group(self.pid)
        return True

    def reap(self) -> bool:
        """Collect the leader's status (blocking). False when it is lost."""
        if self.status is not None:
            return True
        if self.lost:
            return False
        try:
            self.status = self.host.reap_wait(self.pid)
        except ChildProcessError:
            self.lost = True
            return False
        return True

    def returncode(self) -> int:
        assert self.status is not None
        return os.waitstatus_to_exitcode(self.status)


def _fail(error: str) -> dict[str, Any]:
    return {"v": PROTOCOL_VERSION, "error": error, "rc": None, "out": "", "err": ""}


def _validate(cfg: Any) -> tuple[list[str], dict[str, str], float, int]:
    if not isinstance(cfg, dict) or set(cfg) != {"argv", "env", "deadline", "max_output"}:
        raise ValueError("config keys")
    argv, env, deadline, cap = cfg["argv"], cfg["env"], cfg["deadline"], cfg["max_output"]
    if not (
        isinstance(argv, list)
        and argv
        and all(isinstance(a, str) and "\x00" not in a for a in argv)
        and argv[0].startswith("/")
    ):
        raise ValueError("argv")
    if not (
        isinstance(env, dict)
        and all(isinstance(k, str) and isinstance(v, str) and "\x00" not in k + v and "=" not in k for k, v in env.items())
    ):
        raise ValueError("env")
    if isinstance(deadline, bool) or not isinstance(deadline, (int, float)) or not float("-inf") < deadline < float("inf"):
        raise ValueError("deadline")
    if deadline > time.monotonic() + MAX_TIMEOUT_SECONDS:
        raise ValueError("deadline too far")
    if isinstance(cap, bool) or not isinstance(cap, int) or not 0 < cap <= MAX_OUTPUT_LIMIT:
        raise ValueError("max_output")
    return argv, env, float(deadline), cap


def run(cfg: Any, host: Any = None) -> dict[str, Any]:
    """Run one probe under one deadline and return the status record. Never raises for probe failures."""
    host = host or Host()
    try:
        argv, env, deadline, cap = _validate(cfg)
    except ValueError:
        return _fail("bad-config")
    if time.monotonic() >= deadline:  # a late start is refused: nothing is spawned after the budget ended
        return _fail("timeout")
    try:
        child = host.spawn(argv, env)
    except OSError:
        return _fail("os-error")
    probe = Probe(host, child)
    bufs = {"out": bytearray(), "err": bytearray()}
    sel = selectors.DefaultSelector()
    for name, stream in (("out", child.stdout), ("err", child.stderr)):
        os.set_blocking(stream.fileno(), False)
        sel.register(stream, selectors.EVENT_READ, name)

    def close() -> None:
        sel.close()
        child.stdout.close()
        child.stderr.close()

    def abort(error: str) -> dict[str, Any]:
        if probe.kill_group():  # leader not yet reaped: its number still names our group
            probe.reap()
        if probe.status is not None:
            child.returncode = probe.returncode()
        close()
        return _fail(error)  # every captured byte is dropped here

    while sel.get_map():
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return abort("timeout")
        for key, _ in sel.select(remaining):
            try:
                chunk = os.read(key.fd, CHUNK)
            except BlockingIOError:
                continue
            if not chunk:
                sel.unregister(key.fileobj)
                continue
            buf = bufs[key.data]
            buf += chunk
            if len(buf) > cap:
                return abort("output-too-large")
    while True:  # both pipes are closed: wait for the leader's exit, still under the deadline
        # An already-expired budget must abort before a fallback poll can consume the status.
        if time.monotonic() >= deadline:
            return abort("timeout")
        state = probe.state()
        if state != "running":
            break
        time.sleep(POLL_SECONDS)
    if state == "gone":  # the status was lost: not a success, and the group number is not ours
        close()
        return _fail("reaped-elsewhere")
    # The wait observation itself may cross the deadline. If it consumed a status, abort
    # drops the output but does not signal the group.
    if time.monotonic() >= deadline:
        return abort("timeout")
    if state == "zombie":
        probe.kill_group()  # sweep helpers that outlived the leader, before it is reaped
        if not probe.reap():
            close()
            return _fail("reaped-elsewhere")
    close()
    child.returncode = probe.returncode()  # keeps the Popen finalizer from waiting again
    return {
        "v": PROTOCOL_VERSION,
        "error": None,
        "rc": probe.returncode(),
        "out": base64.b64encode(bytes(bufs["out"])).decode("ascii"),
        "err": base64.b64encode(bytes(bufs["err"])).decode("ascii"),
    }


def _read_config(deadline: float) -> Any:
    """One bounded JSON line from stdin."""
    fd = sys.stdin.fileno()
    os.set_blocking(fd, False)
    sel = selectors.DefaultSelector()
    sel.register(fd, selectors.EVENT_READ)
    data = bytearray()
    while b"\n" not in data:
        remaining = deadline - time.monotonic()
        if remaining <= 0 or len(data) > MAX_CONFIG_BYTES:
            raise ValueError("config line")
        if not sel.select(remaining):
            continue
        try:
            chunk = os.read(fd, 4096)
        except BlockingIOError:
            continue
        if not chunk:
            raise ValueError("config eof")
        data += chunk
    line = bytes(data).split(b"\n", 1)[0]
    if len(line) > MAX_CONFIG_BYTES:
        raise ValueError("config line")
    return json.loads(line.decode("utf-8"))


def _write_status(fd: int, payload: bytes) -> None:
    """Bounded write of the status line; a parent that stopped reading cannot hold this process."""
    os.set_blocking(fd, False)
    sel = selectors.DefaultSelector()
    sel.register(fd, selectors.EVENT_WRITE)
    deadline = time.monotonic() + STATUS_WRITE_SECONDS
    view = memoryview(payload)
    while view:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return
        if not sel.select(remaining):
            continue
        try:
            view = view[os.write(fd, view) :]
        except BlockingIOError:
            continue
        except OSError:  # the parent closed its end
            return


def main(argv: list[str]) -> int:
    if len(argv) != 3 or argv[1] != "--status-fd" or not argv[2].isdigit():
        return 2
    status_fd = int(argv[2])
    # The disposition is set here, never assumed: an ignored SIGCHLD is inherited across exec and
    # would let the kernel discard the probe's status.
    if hasattr(signal, "SIGCHLD"):
        signal.signal(signal.SIGCHLD, signal.SIG_DFL)
    try:
        cfg = _read_config(time.monotonic() + STARTUP_CONFIG_SECONDS)
    except (ValueError, OSError, UnicodeDecodeError):
        record = _fail("bad-config")
    else:
        record = run(cfg)
    _write_status(status_fd, (json.dumps(record, sort_keys=True) + "\n").encode("ascii"))
    return 0


if __name__ == "__main__":  # pragma: no cover - exercised through darwin_probes.run_bounded
    sys.exit(main(sys.argv))
