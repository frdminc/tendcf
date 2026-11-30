"""Dedicated single-owner POSIX subprocess supervisor for `tendcf.lock_fetch`.

Invoked as `python3 -I -S _fetch_supervisor.py` so the Git child process is
exclusively parented by a fresh single-threaded process with `SIGCHLD = SIG_DFL`.
No thread or signal handler in the caller's process can race `waitpid()` against
this supervisor's non-reaping exit observation and `os.killpg()` teardown.

Protocol:
  - Parent sends one newline-terminated JSON config line on stdin, then keeps
    stdin open as a cancellation / parent-death EOF channel.
  - Supervisor forwards bounded child stdout/stderr to its own stdout/stderr.
  - Supervisor writes one JSON status line to `status_fd` (passed via `pass_fds`)
    reporting `{"ok": bool, "rc": int | null, "teardown_confirmed": bool, "error": str | null}`.
    Parent defaults to `teardown_confirmed=False` unless it explicitly reads
    `teardown_confirmed: true`.
"""

from __future__ import annotations

import errno
import json
import os
import select
import selectors
import signal
import subprocess
import sys
import time
from typing import Any


def _dir_storage_bytes(root: str) -> int:
    """Measure regular-file byte usage under `root` without following symlinks."""
    total = 0
    stack = [root]
    while stack:
        cur = stack.pop()
        try:
            with os.scandir(cur) as it:
                for entry in it:
                    try:
                        st = entry.stat(follow_symlinks=False)
                    except OSError:
                        continue
                    if os.path.isdir(entry.path) and not entry.is_symlink():
                        stack.append(entry.path)
                    else:
                        total += st.st_size
        except OSError:
            continue
    return total


def _select_supervision_backend(label: str) -> str:
    """Choose a non-reaping process supervision primitive or raise RuntimeError."""
    if hasattr(os, "waitid") and hasattr(os, "WNOWAIT"):
        return "waitid"
    if (
        hasattr(select, "kqueue")
        and hasattr(select, "KQ_FILTER_PROC")
        and hasattr(select, "KQ_NOTE_EXIT")
    ):
        return "kqueue"
    raise RuntimeError(
        f"{label}: no non-reaping process supervision primitive (waitid or kqueue) is available"
    )


class _LeaderExitWatcher:
    """Observe child exit WITHOUT reaping so its PID/PGID stays pinned."""

    def __init__(self, pid: int, backend: str) -> None:
        self.pid = pid
        self.backend = backend
        self._kq: Any = None
        self._exited = False
        self.pre_exited = False
        if backend == "kqueue":
            kq = select.kqueue()
            self._kq = kq
            ev = select.kevent(
                pid,
                filter=select.KQ_FILTER_PROC,
                flags=select.KQ_EV_ADD | select.KQ_EV_ONESHOT,
                fflags=select.KQ_NOTE_EXIT,
            )
            evs = kq.control([ev], 1, 0)
            for res in evs:
                if res.flags & select.KQ_EV_ERROR:
                    if res.data == errno.ESRCH:
                        # In this single-threaded SIG_DFL supervisor, ESRCH on EV_ADD
                        # means our own child already exited into an unreaped zombie.
                        self._exited = True
                        self.pre_exited = True
                    else:
                        raise OSError(res.data, os.strerror(res.data))
                elif res.fflags & select.KQ_NOTE_EXIT:
                    self._exited = True

    def probe(self) -> bool:
        if self._exited:
            return True
        if self.backend == "waitid":
            si = os.waitid(os.P_PID, self.pid, os.WEXITED | os.WNOWAIT | os.WNOHANG)
            if si is not None:
                self._exited = True
                return True
            return False
        assert self._kq is not None
        evs = self._kq.control(None, 1, 0)
        for res in evs:
            if res.flags & select.KQ_EV_ERROR:
                if res.data == errno.ESRCH:
                    self._exited = True
                    return True
                raise OSError(res.data, os.strerror(res.data))
            if res.fflags & select.KQ_NOTE_EXIT:
                self._exited = True
                return True
        return False

    def close(self) -> None:
        if self._kq is not None:
            try:
                self._kq.close()
            finally:
                self._kq = None


def _darwin_pgid_has_only_zombie_leader(pid: int) -> bool:
    """Authoritatively verify via Darwin `/bin/ps` that only unreaped zombie `pid` remains in pgid."""
    if sys.platform != "darwin":
        return False
    try:
        res = subprocess.run(
            ["/bin/ps", "-o", "pid=,stat=", "-g", str(pid)],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=5.0,
        )
    except (OSError, subprocess.SubprocessError):
        return False
    if res.returncode != 0 or res.stderr:
        return False
    lines = [line.strip() for line in res.stdout.splitlines() if line.strip()]
    if not lines:
        return False
    for line in lines:
        parts = line.split(None, 1)
        if len(parts) != 2:
            return False
        try:
            row_pid = int(parts[0])
        except ValueError:
            return False
        if row_pid != pid or not parts[1].startswith("Z"):
            return False
    return True


def _signal_owned_group(pid: int, *, label: str) -> str | None:
    """Send SIGKILL to our exclusively owned process group `pid`; return error str on failure."""
    try:
        os.killpg(pid, signal.SIGKILL)
        return None
    except ProcessLookupError:
        return None
    except PermissionError as exc:
        if sys.platform == "darwin" and _darwin_pgid_has_only_zombie_leader(pid):
            return None
        return f"{label}: failed to terminate process group {pid} ({exc}); teardown unconfirmed"
    except OSError as exc:
        return f"{label}: failed to terminate process group {pid} ({exc}); teardown unconfirmed"


def _write_all(fd: int, data: bytes) -> None:
    view = memoryview(data)
    written = 0
    while written < len(view):
        try:
            n = os.write(fd, view[written:])
        except BlockingIOError:
            select.select([], [fd], [], 0.05)
            continue
        except OSError:
            break
        if n <= 0:
            break
        written += n


def _abort_process_group(
    proc: subprocess.Popen[bytes],
    sel: selectors.BaseSelector | None,
    *,
    sentinel_r: int,
    sentinel_eof: bool,
    label: str,
    teardown_timeout: float = 5.0,
) -> tuple[bool, str | None]:
    """Terminate owned process group, reap leader, and verify sentinel EOF independently of `sel`."""
    unconfirmed = False
    reason: str | None = None
    deadline = time.monotonic() + teardown_timeout

    if proc.returncode is None:
        sig_err = _signal_owned_group(proc.pid, label=label)
        if sig_err is not None:
            unconfirmed = True
            reason = sig_err

        sleep_s = 0.002
        while proc.returncode is None:
            try:
                waited_pid, status = os.waitpid(proc.pid, os.WNOHANG)
            except ChildProcessError as exc:
                unconfirmed = True
                reason = reason or f"ECHILD while reaping pid {proc.pid}: {exc}"
                break
            if waited_pid == proc.pid:
                proc.returncode = os.waitstatus_to_exitcode(status)
                break
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                unconfirmed = True
                reason = reason or f"timed out reaping leader pid {proc.pid}"
                break
            time.sleep(min(sleep_s, remaining))
            sleep_s = min(sleep_s * 2.0, 0.02)

    if sel is not None:
        while True:
            non_stdin = [k for k in sel.get_map().values() if k.data != "stdin"]
            if not non_stdin:
                break
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                unconfirmed = True
                reason = reason or "helper process(es) kept inherited pipes open after SIGKILL"
                break
            events = sel.select(timeout=min(remaining, 0.05))
            for key, _ in events:
                if key.data == "stdin":
                    sel.unregister(key.fileobj)
                    continue
                try:
                    chunk = os.read(key.fd, 65536)
                except BlockingIOError:
                    continue
                except OSError as exc:
                    sel.unregister(key.fileobj)
                    unconfirmed = True
                    reason = reason or f"descriptor read error during teardown ({exc})"
                    continue
                if not chunk:
                    if key.data == "sentinel":
                        sentinel_eof = True
                    sel.unregister(key.fileobj)

    while not sentinel_eof:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            unconfirmed = True
            reason = reason or "helper process(es) kept sentinel pipe open after SIGKILL"
            break
        ready, _, _ = select.select([sentinel_r], [], [], min(remaining, 0.05))
        if not ready:
            continue
        try:
            chunk = os.read(sentinel_r, 65536)
        except BlockingIOError:
            continue
        except OSError as exc:
            unconfirmed = True
            reason = reason or f"sentinel read error during teardown ({exc})"
            break
        if not chunk:
            sentinel_eof = True
            break

    return unconfirmed, reason


def run_supervised(cfg: dict[str, Any], *, stdin_fd: int, stdout_fd: int, stderr_fd: int) -> dict[str, Any]:
    """Run one child process with exclusive single-owner POSIX supervision."""
    if hasattr(signal, "SIGCHLD"):
        signal.signal(signal.SIGCHLD, signal.SIG_DFL)

    cmd: list[str] = cfg["cmd"]
    env: dict[str, str] = cfg["env"]
    timeout: float = float(cfg["timeout"])
    label: str = str(cfg["label"])
    max_stdout_bytes: int = int(cfg["max_stdout_bytes"])
    max_stderr_bytes: int = int(cfg["max_stderr_bytes"])
    watch_dir: str | None = cfg.get("watch_dir")
    max_watch_bytes: int | None = cfg.get("max_watch_bytes")

    try:
        backend = _select_supervision_backend(label)
    except RuntimeError as exc:
        return {"ok": False, "rc": None, "teardown_confirmed": True, "error": str(exc)}

    deadline = time.monotonic() + timeout
    sentinel_r, sentinel_w = os.pipe()
    try:
        os.set_blocking(sentinel_r, False)
        proc = subprocess.Popen(
            cmd,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=env,
            start_new_session=True,
            pass_fds=(sentinel_w,),
        )
    except OSError as exc:
        os.close(sentinel_r)
        return {
            "ok": False,
            "rc": None,
            "teardown_confirmed": True,
            "error": f"{label}: failed to launch git: {exc}",
        }
    finally:
        # Single closing site for parent's write end of sentinel pipe.
        os.close(sentinel_w)

    out_bytes = 0
    err_bytes = 0
    sel: selectors.BaseSelector | None = None
    watcher: _LeaderExitWatcher | None = None
    sentinel_eof = False
    teardown_done = False

    def _drain_ready(events: list[tuple[selectors.SelectorKey, int]]) -> bool:
        """Bounded single-read drain per ready FD. Returns True if parent cancelled via stdin EOF."""
        nonlocal out_bytes, err_bytes, sentinel_eof
        assert sel is not None
        cancelled = False
        for key, _ in events:
            tag = key.data
            try:
                chunk = os.read(key.fd, 65536)
            except BlockingIOError:
                continue
            except OSError:
                sel.unregister(key.fileobj)
                continue
            if not chunk:
                if tag == "sentinel":
                    sentinel_eof = True
                elif tag == "stdin":
                    cancelled = True
                sel.unregister(key.fileobj)
                continue
            if tag == "out":
                if out_bytes < max_stdout_bytes:
                    take = chunk[: max_stdout_bytes - out_bytes]
                    _write_all(stdout_fd, take)
                    out_bytes += len(take)
            elif tag == "err":
                if err_bytes < max_stderr_bytes:
                    take = chunk[: max_stderr_bytes - err_bytes]
                    _write_all(stderr_fd, take)
                    err_bytes += len(take)
        return cancelled

    try:
        assert proc.stdout is not None and proc.stderr is not None
        os.set_blocking(stdin_fd, False)
        os.set_blocking(proc.stdout.fileno(), False)
        os.set_blocking(proc.stderr.fileno(), False)
        sel = selectors.DefaultSelector()
        sel.register(stdin_fd, selectors.EVENT_READ, "stdin")
        sel.register(proc.stdout, selectors.EVENT_READ, "out")
        sel.register(proc.stderr, selectors.EVENT_READ, "err")
        sel.register(sentinel_r, selectors.EVENT_READ, "sentinel")

        watcher = _LeaderExitWatcher(proc.pid, backend)
        leader_exited = False
        while not leader_exited:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                teardown_done = True
                unconfirmed, _reason = _abort_process_group(
                    proc, sel, sentinel_r=sentinel_r, sentinel_eof=sentinel_eof, label=label
                )
                return {
                    "ok": False,
                    "rc": None,
                    "teardown_confirmed": not unconfirmed,
                    "error": f"{label}: timed out after {timeout}s",
                }
            if watch_dir is not None and max_watch_bytes is not None:
                used = _dir_storage_bytes(watch_dir)
                if used > max_watch_bytes:
                    teardown_done = True
                    unconfirmed, _reason = _abort_process_group(
                        proc, sel, sentinel_r=sentinel_r, sentinel_eof=sentinel_eof, label=label
                    )
                    return {
                        "ok": False,
                        "rc": None,
                        "teardown_confirmed": not unconfirmed,
                        "error": (
                            f"{label}: fetched pack/object storage ({used} bytes) exceeded "
                            f"limit ({max_watch_bytes} bytes)"
                        ),
                    }
            if sel.get_map():
                events = sel.select(timeout=min(remaining, 0.05))
                if _drain_ready(events):
                    teardown_done = True
                    unconfirmed, reason = _abort_process_group(
                        proc, sel, sentinel_r=sentinel_r, sentinel_eof=sentinel_eof, label=label
                    )
                    return {
                        "ok": False,
                        "rc": None,
                        "teardown_confirmed": not unconfirmed,
                        "error": reason or f"{label}: cancelled by caller",
                    }
            else:
                time.sleep(min(remaining, 0.01))
            leader_exited = watcher.probe()

        # One bounded read pass before signaling so normal fast output is forwarded without starving killpg.
        if sel.get_map():
            _drain_ready(sel.select(timeout=0))

        # Exclusive single-owner supervisor: child is guaranteed to be our unreaped zombie!
        sig_err = _signal_owned_group(proc.pid, label=label)
        if sig_err is not None:
            teardown_done = True
            try:
                waited_pid, status = os.waitpid(proc.pid, os.WNOHANG)
                if waited_pid == proc.pid:
                    proc.returncode = os.waitstatus_to_exitcode(status)
            except ChildProcessError:
                pass
            return {
                "ok": False,
                "rc": None,
                "teardown_confirmed": False,
                "error": sig_err,
            }

        # Drain remaining buffered stdout/stderr and confirm sentinel EOF.
        teardown_deadline = time.monotonic() + min(max(deadline - time.monotonic(), 1.0), 5.0)
        while True:
            non_stdin = [k for k in sel.get_map().values() if k.data != "stdin"]
            if not non_stdin and sentinel_eof:
                break
            teardown_rem = teardown_deadline - time.monotonic()
            if teardown_rem <= 0:
                teardown_done = True
                try:
                    waited_pid, status = os.waitpid(proc.pid, os.WNOHANG)
                    if waited_pid == proc.pid:
                        proc.returncode = os.waitstatus_to_exitcode(status)
                except ChildProcessError:
                    pass
                return {
                    "ok": False,
                    "rc": None,
                    "teardown_confirmed": False,
                    "error": f"{label}: helper process(es) did not terminate after SIGKILL; teardown unconfirmed",
                }
            if non_stdin:
                _drain_ready(sel.select(timeout=min(teardown_rem, 0.05)))
            else:
                ready, _, _ = select.select([sentinel_r], [], [], min(teardown_rem, 0.05))
                if ready:
                    try:
                        chunk = os.read(sentinel_r, 65536)
                    except BlockingIOError:
                        continue
                    except OSError as exc:
                        teardown_done = True
                        return {
                            "ok": False,
                            "rc": None,
                            "teardown_confirmed": False,
                            "error": f"{label}: sentinel read error ({exc}); teardown unconfirmed",
                        }
                    if not chunk:
                        sentinel_eof = True

        teardown_done = True
        waited_pid, status = os.waitpid(proc.pid, 0)
        if waited_pid != proc.pid:
            return {
                "ok": False,
                "rc": None,
                "teardown_confirmed": False,
                "error": f"{label}: unexpected waitpid result {waited_pid} != {proc.pid}",
            }
        rc = os.waitstatus_to_exitcode(status)
        proc.returncode = rc
        if watch_dir is not None and max_watch_bytes is not None:
            used = _dir_storage_bytes(watch_dir)
            if used > max_watch_bytes:
                return {
                    "ok": False,
                    "rc": None,
                    "teardown_confirmed": True,
                    "error": (
                        f"{label}: fetched pack/object storage ({used} bytes) exceeded "
                        f"limit ({max_watch_bytes} bytes)"
                    ),
                }
        return {"ok": True, "rc": rc, "teardown_confirmed": True, "error": None}
    except BaseException as exc:
        unconfirmed = True
        abort_reason: str | None = None
        if not teardown_done and proc.returncode is None:
            try:
                unconfirmed, abort_reason = _abort_process_group(
                    proc, sel, sentinel_r=sentinel_r, sentinel_eof=sentinel_eof, label=label
                )
            except Exception as abort_exc:
                unconfirmed = True
                abort_reason = f"abort failed: {abort_exc}"
        return {
            "ok": False,
            "rc": None,
            "teardown_confirmed": not unconfirmed,
            "error": abort_reason or f"{label}: supervisor error ({type(exc).__name__}: {exc})",
        }
    finally:
        if watcher is not None:
            watcher.close()
        if sel is not None:
            sel.close()
        os.close(sentinel_r)
        if proc.stdout is not None:
            proc.stdout.close()
        if proc.stderr is not None:
            proc.stderr.close()


def main() -> int:
    if hasattr(signal, "SIGCHLD"):
        signal.signal(signal.SIGCHLD, signal.SIG_DFL)
    # Ignore SIGINT/SIGTERM only? No: handle SIGTERM cleanly via KeyboardInterrupt so abort runs!
    def _on_sigterm(_signum: int, _frame: Any) -> None:
        raise KeyboardInterrupt("supervisor received SIGTERM")

    if hasattr(signal, "SIGTERM"):
        signal.signal(signal.SIGTERM, _on_sigterm)

    stdin_fd = sys.stdin.fileno()
    stdout_fd = sys.stdout.fileno()
    stderr_fd = sys.stderr.fileno()

    buf = bytearray()
    while True:
        ch = os.read(stdin_fd, 1)
        if not ch or ch == b"\n":
            break
        buf.extend(ch)
    cfg = json.loads(buf.decode("utf-8"))
    status_fd = int(cfg["status_fd"])
    try:
        result = run_supervised(cfg, stdin_fd=stdin_fd, stdout_fd=stdout_fd, stderr_fd=stderr_fd)
    except BaseException as exc:
        result = {
            "ok": False,
            "rc": None,
            "teardown_confirmed": False,
            "error": f"supervisor fatal ({type(exc).__name__}: {exc})",
        }
    try:
        _write_all(status_fd, (json.dumps(result) + "\n").encode("utf-8"))
    finally:
        os.close(status_fd)
    return 0 if result.get("ok") else 1


if __name__ == "__main__":
    raise SystemExit(main())
