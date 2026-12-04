"""Dedicated single-owner POSIX subprocess supervisor for `tendcf.lock_fetch`.

Invoked as `python3 -I -S _fetch_supervisor.py --status-fd N` so the Git child
process is exclusively parented by a fresh single-threaded process with
`SIGCHLD = SIG_DFL`. No thread or signal handler in the caller's process can
race `waitpid()` against this supervisor's non-reaping exit observation and
`os.killpg()` teardown.

Protocol:
  - Parent sends one newline-terminated JSON config line on stdin, then keeps
    stdin open as a cancellation / parent-death EOF channel.
  - Supervisor forwards bounded child stdout/stderr to its own stdout/stderr
    using non-blocking writes decoupled from the deadline, storage-cap, and
    cancellation loop.
  - Supervisor writes one JSON status line to `status_fd` (passed via
    `pass_fds` and `--status-fd`) reporting:
    `{"ok": bool, "rc": int | null, "teardown_confirmed": bool, "error": str | null}`.
    Parent defaults to `teardown_confirmed=False` unless it explicitly reads
    literal `teardown_confirmed: true`.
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

_CHILD_READ_TAGS = frozenset({"out", "err", "sentinel"})
_STARTUP_CONFIG_TIMEOUT = 10.0
_MAX_CONFIG_BYTES = 4 * 1024 * 1024

_term_requested = False
_defer_term = False
_term_signal_name = "SIGTERM"


def _on_term_signal(signum: int, _frame: Any) -> None:
    global _term_requested, _term_signal_name
    _term_requested = True
    try:
        _term_signal_name = signal.Signals(signum).name
    except ValueError:
        _term_signal_name = f"signal {signum}"
    if not _defer_term:
        raise KeyboardInterrupt(f"supervisor received {_term_signal_name}")


# Backward-compatible alias for tests invoking `_on_sigterm` directly.
_on_sigterm = _on_term_signal


def _combine_errors(primary: str, abort_reason: str | None) -> str:
    """Preserve both a primary failure cause and any secondary teardown failure."""
    if abort_reason and abort_reason not in primary:
        return f"{primary}; teardown error: {abort_reason}"
    return primary


class _ScanInterrupted(Exception):
    """Internal control-flow signal when a watch-dir scan detects cancel or deadline."""

    def __init__(self, kind: str, exc: OSError | None = None) -> None:
        super().__init__(kind)
        self.kind = kind
        self.exc = exc


def _poll_cancel_pipe(fd: int) -> tuple[bool, OSError | None]:
    """Non-blocking probe of the identity-stable stdin EOF cancellation pipe."""
    try:
        ready, _, _ = select.select([fd], [], [], 0)
    except OSError as exc:
        return False, exc
    if not ready:
        return False, None
    try:
        chunk = os.read(fd, 65536)
    except BlockingIOError:
        return False, None
    except OSError as exc:
        return False, exc
    return (not chunk), None


def _dir_storage_bytes(
    root: str,
    *,
    cancel_fd: int | None = None,
    deadline: float | None = None,
    check_every: int = 32,
) -> int:
    """Measure regular-file byte usage under `root` without following symlinks.

    When `cancel_fd` or `deadline` is provided, cooperatively checks both across
    directories and every `check_every` entries so long scans cannot stall
    cancellation or deadline enforcement without needing numeric-PID signals.
    """
    total = 0
    seen = 0
    stack = [root]

    def _check_interrupt() -> None:
        if deadline is not None and time.monotonic() >= deadline:
            raise _ScanInterrupted("timeout")
        if cancel_fd is not None:
            eof, err = _poll_cancel_pipe(cancel_fd)
            if err is not None:
                raise _ScanInterrupted("stdin_error", err)
            if eof:
                raise _ScanInterrupted("cancelled")

    while stack:
        _check_interrupt()
        cur = stack.pop()
        try:
            with os.scandir(cur) as it:
                for entry in it:
                    seen += 1
                    if seen % check_every == 0:
                        _check_interrupt()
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
    _check_interrupt()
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
            check=False,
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


def _write_all(fd: int, data: bytes, *, timeout: float = 5.0) -> None:
    """Bounded write for tiny final status payload on `status_fd`."""
    try:
        os.set_blocking(fd, False)
    except OSError:
        pass
    view = memoryview(data)
    written = 0
    deadline = time.monotonic() + timeout
    while written < len(view):
        try:
            n = os.write(fd, view[written:])
        except BlockingIOError:
            rem = deadline - time.monotonic()
            if rem <= 0:
                break
            try:
                select.select([], [fd], [], min(rem, 0.05))
            except OSError:
                break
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
    allow_signal: bool = True,
) -> tuple[bool, str | None]:
    """Terminate owned process group (when `allow_signal`), reap leader, and verify sentinel EOF."""
    unconfirmed = False
    reason: str | None = None
    deadline = time.monotonic() + teardown_timeout

    if proc.returncode is None:
        if allow_signal:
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
        # Unregister non-child FDs (stdin / host write queues) before draining child pipes.
        for key in list(sel.get_map().values()):
            if key.data not in _CHILD_READ_TAGS:
                try:
                    sel.unregister(key.fileobj)
                except (KeyError, OSError, ValueError):
                    pass
        while True:
            child_keys = [k for k in sel.get_map().values() if k.data in _CHILD_READ_TAGS]
            if not child_keys:
                break
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                unconfirmed = True
                reason = reason or "helper process(es) kept inherited pipes open after SIGKILL"
                break
            events = sel.select(timeout=min(remaining, 0.05))
            for key, _ in events:
                if key.data not in _CHILD_READ_TAGS:
                    try:
                        sel.unregister(key.fileobj)
                    except (KeyError, OSError, ValueError):
                        pass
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


def run_supervised(
    cfg: dict[str, Any], *, stdin_fd: int, stdout_fd: int, stderr_fd: int
) -> dict[str, Any]:
    """Run one child process with exclusive single-owner POSIX supervision."""
    global _defer_term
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

    if _term_requested:
        return {
            "ok": False,
            "rc": None,
            "teardown_confirmed": True,
            "error": f"{label}: supervisor received {_term_signal_name} before launch",
        }

    try:
        backend = _select_supervision_backend(label)
    except RuntimeError as exc:
        return {"ok": False, "rc": None, "teardown_confirmed": True, "error": str(exc)}

    for fd_name, fd in (("stdin", stdin_fd), ("stdout", stdout_fd), ("stderr", stderr_fd)):
        try:
            os.set_blocking(fd, False)
        except OSError as exc:
            return {
                "ok": False,
                "rc": None,
                "teardown_confirmed": True,
                "error": f"{label}: failed to set non-blocking mode on {fd_name} pipe ({exc})",
            }

    deadline = time.monotonic() + timeout

    proc: subprocess.Popen[bytes] | None = None
    popen_entered = False
    sentinel_r_fd: int | None = None
    sentinel_w_fd: int | None = None
    sel: selectors.BaseSelector | None = None
    watcher: _LeaderExitWatcher | None = None
    sentinel_eof = False
    teardown_done = False
    teardown_confirmed_already = False
    teardown_failed_reason: str | None = None
    may_signal_pgid = True

    out_bytes = 0
    err_bytes = 0
    out_pending = bytearray()
    err_pending = bytearray()
    out_write_open = True
    err_write_open = True
    out_write_registered = False
    err_write_registered = False
    write_error: tuple[str, Exception] | None = None
    broken_pipe_error: tuple[str, OSError] | None = None

    def _close_sentinel_w() -> None:
        nonlocal sentinel_w_fd
        if sentinel_w_fd is not None:
            fd = sentinel_w_fd
            sentinel_w_fd = None
            os.close(fd)

    def _close_sentinel_r() -> None:
        nonlocal sentinel_r_fd
        if sentinel_r_fd is not None:
            fd = sentinel_r_fd
            sentinel_r_fd = None
            os.close(fd)

    def _sync_write_watchers() -> None:
        nonlocal out_write_registered, err_write_registered
        nonlocal out_write_open, err_write_open, write_error
        if sel is None:
            return
        want_out = bool(out_pending) and out_write_open
        if want_out and not out_write_registered:
            try:
                sel.register(stdout_fd, selectors.EVENT_WRITE, "write_out")
                out_write_registered = True
            except (KeyError, ValueError, OSError) as exc:
                out_pending.clear()
                out_write_open = False
                if write_error is None:
                    write_error = ("out", exc)
        elif not want_out and out_write_registered:
            try:
                sel.unregister(stdout_fd)
            except (KeyError, ValueError, OSError):
                pass
            out_write_registered = False

        want_err = bool(err_pending) and err_write_open
        if want_err and not err_write_registered:
            try:
                sel.register(stderr_fd, selectors.EVENT_WRITE, "write_err")
                err_write_registered = True
            except (KeyError, ValueError, OSError) as exc:
                err_pending.clear()
                err_write_open = False
                if write_error is None:
                    write_error = ("err", exc)
        elif not want_err and err_write_registered:
            try:
                sel.unregister(stderr_fd)
            except (KeyError, ValueError, OSError):
                pass
            err_write_registered = False

    def _try_flush_stream(stream: str) -> None:
        """Perform a single non-blocking write attempt without ever stalling the loop."""
        nonlocal out_write_open, err_write_open, write_error, broken_pipe_error
        if stream == "out":
            fd = stdout_fd
            buf = out_pending
            is_open = out_write_open
        else:
            fd = stderr_fd
            buf = err_pending
            is_open = err_write_open
        if not is_open or not buf:
            _sync_write_watchers()
            return
        try:
            n = os.write(fd, buf[:65536])
        except BlockingIOError:
            _sync_write_watchers()
            return
        except BrokenPipeError as exc:
            buf.clear()
            if stream == "out":
                out_write_open = False
            else:
                err_write_open = False
            if broken_pipe_error is None:
                broken_pipe_error = (stream, exc)
            _sync_write_watchers()
            return
        except OSError as exc:
            buf.clear()
            if stream == "out":
                out_write_open = False
            else:
                err_write_open = False
            if write_error is None:
                write_error = (stream, exc)
            _sync_write_watchers()
            return
        if n <= 0:
            buf.clear()
            if stream == "out":
                out_write_open = False
            else:
                err_write_open = False
            if write_error is None:
                write_error = (stream, OSError(errno.EIO, f"zero-byte write on {stream} pipe"))
        else:
            del buf[:n]
        _sync_write_watchers()

    def _safe_abort() -> tuple[bool, str | None]:
        """Run `_abort_process_group` while shielding teardown from SIGTERM/exception masking."""
        global _defer_term
        nonlocal may_signal_pgid, teardown_done
        assert proc is not None and sentinel_r_fd is not None
        prev_defer = _defer_term
        _defer_term = True
        try:
            _close_sentinel_w()
            allow_sig = may_signal_pgid
            may_signal_pgid = False
            result = _abort_process_group(
                proc,
                sel,
                sentinel_r=sentinel_r_fd,
                sentinel_eof=sentinel_eof,
                label=label,
                allow_signal=allow_sig,
            )
            teardown_done = True
            return result
        except BaseException as abort_exc:  # noqa: BLE001  Abort failures must be returned to the caller as unconfirmed teardown.
            teardown_done = True
            return True, f"abort failed ({type(abort_exc).__name__}: {abort_exc})"
        finally:
            _defer_term = prev_defer

    def _drain_ready(
        events: list[tuple[selectors.SelectorKey, int]],
    ) -> tuple[bool, tuple[str, OSError] | None]:
        """Bounded single-read/write pass per ready FD.

        Returns `(cancelled, read_error)` where `read_error` is `(stream_tag, exc)`
        on any non-would-block read `OSError`.
        """
        nonlocal out_bytes, err_bytes, sentinel_eof
        assert sel is not None
        cancelled = False
        read_error: tuple[str, OSError] | None = None
        for key, _mask in events:
            tag = key.data
            if tag == "write_out":
                _try_flush_stream("out")
                continue
            if tag == "write_err":
                _try_flush_stream("err")
                continue
            try:
                chunk = os.read(key.fd, 65536)
            except BlockingIOError:
                continue
            except OSError as exc:
                try:
                    sel.unregister(key.fileobj)
                except (KeyError, OSError, ValueError):
                    pass
                read_error = (str(tag), exc)
                break
            if not chunk:
                if tag == "sentinel":
                    sentinel_eof = True
                elif tag == "stdin":
                    cancelled = True
                try:
                    sel.unregister(key.fileobj)
                except (KeyError, OSError, ValueError):
                    pass
                continue
            if tag == "out":
                if out_bytes < max_stdout_bytes:
                    take = chunk[: max_stdout_bytes - out_bytes]
                    out_bytes += len(take)
                    if out_write_open:
                        out_pending.extend(take)
                        _try_flush_stream("out")
            elif tag == "err":
                if err_bytes < max_stderr_bytes:
                    take = chunk[: max_stderr_bytes - err_bytes]
                    err_bytes += len(take)
                    if err_write_open:
                        err_pending.extend(take)
                        _try_flush_stream("err")
        return cancelled, read_error

    try:
        sentinel_r_fd, sentinel_w_fd = os.pipe()
        os.set_blocking(sentinel_r_fd, False)

        # Defer SIGTERM/SIGINT delivery across Popen + closing parent sentinel_w so an
        # asynchronous signal cannot escape after spawn before `proc` is guarded.
        _defer_term = True
        try:
            popen_entered = True
            proc = subprocess.Popen(
                cmd,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                env=env,
                start_new_session=True,
                pass_fds=(sentinel_w_fd,),
            )
        except OSError as exc:
            return {
                "ok": False,
                "rc": None,
                "teardown_confirmed": True,
                "error": f"{label}: failed to launch git: {exc}",
            }
        finally:
            _close_sentinel_w()
            _defer_term = False

        if _term_requested:
            raise KeyboardInterrupt(f"supervisor received {_term_signal_name}")

        assert proc.stdout is not None and proc.stderr is not None
        os.set_blocking(proc.stdout.fileno(), False)
        os.set_blocking(proc.stderr.fileno(), False)
        sel = selectors.DefaultSelector()
        sel.register(stdin_fd, selectors.EVENT_READ, "stdin")
        sel.register(proc.stdout, selectors.EVENT_READ, "out")
        sel.register(proc.stderr, selectors.EVENT_READ, "err")
        sel.register(sentinel_r_fd, selectors.EVENT_READ, "sentinel")

        watcher = _LeaderExitWatcher(proc.pid, backend)
        leader_exited = False
        while not leader_exited:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                unconfirmed, abort_reason = _safe_abort()
                return {
                    "ok": False,
                    "rc": None,
                    "teardown_confirmed": not unconfirmed,
                    "error": _combine_errors(
                        f"{label}: timed out after {timeout}s", abort_reason
                    ),
                }
            if watch_dir is not None and max_watch_bytes is not None:
                try:
                    used = _dir_storage_bytes(
                        watch_dir, cancel_fd=stdin_fd, deadline=deadline
                    )
                except _ScanInterrupted as scan_int:
                    unconfirmed, abort_reason = _safe_abort()
                    if scan_int.kind == "timeout":
                        scan_primary = f"{label}: timed out after {timeout}s"
                    elif scan_int.kind == "stdin_error":
                        scan_primary = f"{label}: failed reading stdin stream ({scan_int.exc})"
                    else:
                        scan_primary = f"{label}: cancelled by caller"
                    return {
                        "ok": False,
                        "rc": None,
                        "teardown_confirmed": not unconfirmed,
                        "error": _combine_errors(scan_primary, abort_reason),
                    }
                if used > max_watch_bytes:
                    unconfirmed, abort_reason = _safe_abort()
                    return {
                        "ok": False,
                        "rc": None,
                        "teardown_confirmed": not unconfirmed,
                        "error": _combine_errors(
                            f"{label}: fetched pack/object storage ({used} bytes) exceeded "
                            f"limit ({max_watch_bytes} bytes)",
                            abort_reason,
                        ),
                    }
            if sel.get_map():
                events = sel.select(timeout=min(remaining, 0.05))
                cancelled, read_error = _drain_ready(events)
                if read_error is not None:
                    tag, read_exc = read_error
                    unconfirmed, abort_reason = _safe_abort()
                    return {
                        "ok": False,
                        "rc": None,
                        "teardown_confirmed": not unconfirmed,
                        "error": _combine_errors(
                            f"{label}: failed reading {tag} stream ({read_exc})",
                            abort_reason,
                        ),
                    }
                if cancelled:
                    unconfirmed, abort_reason = _safe_abort()
                    return {
                        "ok": False,
                        "rc": None,
                        "teardown_confirmed": not unconfirmed,
                        "error": _combine_errors(
                            f"{label}: cancelled by caller", abort_reason
                        ),
                    }
            else:
                time.sleep(min(remaining, 0.01))
            leader_exited = watcher.probe()

        # One bounded read pass before signaling so normal fast output is queued without starving killpg.
        if sel.get_map():
            cancelled, read_error = _drain_ready(sel.select(timeout=0))
            if read_error is not None:
                tag, read_exc = read_error
                unconfirmed, abort_reason = _safe_abort()
                return {
                    "ok": False,
                    "rc": None,
                    "teardown_confirmed": not unconfirmed,
                    "error": _combine_errors(
                        f"{label}: failed reading {tag} stream ({read_exc})",
                        abort_reason,
                    ),
                }
            if cancelled:
                unconfirmed, abort_reason = _safe_abort()
                return {
                    "ok": False,
                    "rc": None,
                    "teardown_confirmed": not unconfirmed,
                    "error": _combine_errors(
                        f"{label}: cancelled by caller", abort_reason
                    ),
                }

        # Exclusive single-owner supervisor: child is guaranteed to be our unreaped zombie!
        sig_err = _signal_owned_group(proc.pid, label=label)
        if sig_err is not None:
            teardown_failed_reason = sig_err
            may_signal_pgid = False
            try:
                waited_pid, status = os.waitpid(proc.pid, os.WNOHANG)
                if waited_pid == proc.pid:
                    proc.returncode = os.waitstatus_to_exitcode(status)
            except ChildProcessError:
                pass
            teardown_done = True
            return {
                "ok": False,
                "rc": None,
                "teardown_confirmed": False,
                "error": sig_err,
            }

        # Drain remaining child stdout/stderr and confirm sentinel EOF.
        teardown_deadline = time.monotonic() + min(max(deadline - time.monotonic(), 1.0), 5.0)
        while True:
            child_keys = [k for k in sel.get_map().values() if k.data in _CHILD_READ_TAGS]
            if not child_keys and sentinel_eof:
                break
            teardown_rem = teardown_deadline - time.monotonic()
            if teardown_rem <= 0:
                teardown_failed_reason = (
                    f"{label}: helper process(es) did not terminate after SIGKILL; teardown unconfirmed"
                )
                may_signal_pgid = False
                try:
                    waited_pid, status = os.waitpid(proc.pid, os.WNOHANG)
                    if waited_pid == proc.pid:
                        proc.returncode = os.waitstatus_to_exitcode(status)
                except ChildProcessError:
                    pass
                teardown_done = True
                return {
                    "ok": False,
                    "rc": None,
                    "teardown_confirmed": False,
                    "error": teardown_failed_reason,
                }
            if child_keys:
                cancelled, read_error = _drain_ready(
                    sel.select(timeout=min(teardown_rem, 0.05))
                )
                if read_error is not None:
                    tag, read_exc = read_error
                    primary = f"{label}: failed reading {tag} stream ({read_exc})"
                    if tag == "sentinel":
                        teardown_failed_reason = f"{primary}; teardown unconfirmed"
                        may_signal_pgid = False
                        try:
                            waited_pid, status = os.waitpid(proc.pid, os.WNOHANG)
                            if waited_pid == proc.pid:
                                proc.returncode = os.waitstatus_to_exitcode(status)
                        except ChildProcessError:
                            pass
                        teardown_done = True
                        return {
                            "ok": False,
                            "rc": None,
                            "teardown_confirmed": False,
                            "error": teardown_failed_reason,
                        }
                    unconfirmed, abort_reason = _safe_abort()
                    return {
                        "ok": False,
                        "rc": None,
                        "teardown_confirmed": not unconfirmed,
                        "error": _combine_errors(primary, abort_reason),
                    }
                if cancelled:
                    unconfirmed, abort_reason = _safe_abort()
                    return {
                        "ok": False,
                        "rc": None,
                        "teardown_confirmed": not unconfirmed,
                        "error": _combine_errors(
                            f"{label}: cancelled by caller", abort_reason
                        ),
                    }
            else:
                ready, _, _ = select.select(
                    [sentinel_r_fd], [], [], min(teardown_rem, 0.05)
                )
                if ready:
                    try:
                        chunk = os.read(sentinel_r_fd, 65536)
                    except BlockingIOError:
                        continue
                    except OSError as exc:
                        teardown_failed_reason = (
                            f"{label}: sentinel read error ({exc}); teardown unconfirmed"
                        )
                        may_signal_pgid = False
                        try:
                            waited_pid, status = os.waitpid(proc.pid, os.WNOHANG)
                            if waited_pid == proc.pid:
                                proc.returncode = os.waitstatus_to_exitcode(status)
                        except ChildProcessError:
                            pass
                        teardown_done = True
                        return {
                            "ok": False,
                            "rc": None,
                            "teardown_confirmed": False,
                            "error": teardown_failed_reason,
                        }
                    if not chunk:
                        sentinel_eof = True

        # Irreversible transition: from this point on we may ONLY reap, NEVER signal proc.pid's pgid.
        may_signal_pgid = False
        waited_pid, status = os.waitpid(proc.pid, 0)
        if waited_pid != proc.pid:
            teardown_done = True
            return {
                "ok": False,
                "rc": None,
                "teardown_confirmed": False,
                "error": f"{label}: unexpected waitpid result {waited_pid} != {proc.pid}",
            }
        rc = os.waitstatus_to_exitcode(status)
        proc.returncode = rc
        teardown_done = True
        teardown_confirmed_already = True

        # Flush any remaining buffered diagnostics to the host (child teardown is already confirmed).
        _sync_write_watchers()
        flush_deadline = time.monotonic() + min(max(deadline - time.monotonic(), 1.0), 5.0)
        while (out_pending and out_write_open) or (err_pending and err_write_open):
            flush_rem = flush_deadline - time.monotonic()
            if flush_rem <= 0:
                return {
                    "ok": False,
                    "rc": rc,
                    "teardown_confirmed": True,
                    "error": (
                        f"{label}: timed out flushing diagnostics to caller "
                        f"(child exit status {rc})"
                    ),
                }
            if not sel.get_map():
                break
            cancelled, read_error = _drain_ready(
                sel.select(timeout=min(flush_rem, 0.05))
            )
            if read_error is not None:
                tag, read_exc = read_error
                return {
                    "ok": False,
                    "rc": rc,
                    "teardown_confirmed": True,
                    "error": (
                        f"{label}: failed reading {tag} stream ({read_exc}) "
                        f"(child exit status {rc})"
                    ),
                }
            if cancelled:
                return {
                    "ok": False,
                    "rc": rc,
                    "teardown_confirmed": True,
                    "error": f"{label}: cancelled by caller",
                }

        transport_err = write_error or broken_pipe_error
        if transport_err is not None:
            w_stream, w_exc = transport_err
            return {
                "ok": False,
                "rc": rc,
                "teardown_confirmed": True,
                "error": (
                    f"{label}: failed forwarding {w_stream} diagnostics ({w_exc}) "
                    f"(child exit status {rc})"
                ),
            }

        if watch_dir is not None and max_watch_bytes is not None:
            try:
                used = _dir_storage_bytes(
                    watch_dir, cancel_fd=stdin_fd, deadline=deadline
                )
            except _ScanInterrupted as scan_int:
                if scan_int.kind == "timeout":
                    scan_err = f"{label}: timed out after {timeout}s"
                elif scan_int.kind == "stdin_error":
                    scan_err = f"{label}: failed reading stdin stream ({scan_int.exc})"
                else:
                    scan_err = f"{label}: cancelled by caller"
                return {
                    "ok": False,
                    "rc": rc,
                    "teardown_confirmed": True,
                    "error": scan_err,
                }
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
    except BaseException as exc:  # noqa: BLE001  Any supervisor failure must trigger child cleanup and an error result.
        primary = f"{label}: supervisor error ({type(exc).__name__}: {exc})"
        if teardown_failed_reason is not None:
            primary = _combine_errors(teardown_failed_reason, primary)
        if proc is None:
            return {
                "ok": False,
                "rc": None,
                "teardown_confirmed": not popen_entered,
                "error": primary,
            }
        unconfirmed = (teardown_failed_reason is not None) or (not teardown_confirmed_already)
        abort_reason: str | None = None
        if not teardown_done:
            abort_unconfirmed, abort_reason = _safe_abort()
            unconfirmed = (teardown_failed_reason is not None) or abort_unconfirmed
            teardown_done = True
        return {
            "ok": False,
            "rc": None,
            "teardown_confirmed": not unconfirmed,
            "error": _combine_errors(primary, abort_reason),
        }
    finally:
        if watcher is not None:
            watcher.close()
        if sel is not None:
            sel.close()
        _close_sentinel_w()
        _close_sentinel_r()
        if proc is not None:
            if proc.stdout is not None:
                proc.stdout.close()
            if proc.stderr is not None:
                proc.stderr.close()


def _parse_status_fd_arg(argv: list[str]) -> int | None:
    for idx, arg in enumerate(argv):
        if arg == "--status-fd" and idx + 1 < len(argv):
            return int(argv[idx + 1])
    return None


def _read_config_line(stdin_fd: int, *, timeout: float = _STARTUP_CONFIG_TIMEOUT) -> bytes:
    """Read one newline-terminated JSON config line with a bounded startup deadline."""
    try:
        os.set_blocking(stdin_fd, False)
    except OSError:
        pass
    buf = bytearray()
    deadline = time.monotonic() + timeout
    while True:
        rem = deadline - time.monotonic()
        if rem <= 0:
            raise TimeoutError(f"timed out waiting for supervisor config after {timeout}s")
        ready, _, _ = select.select([stdin_fd], [], [], min(rem, 0.05))
        if not ready:
            continue
        while len(buf) < _MAX_CONFIG_BYTES:
            try:
                ch = os.read(stdin_fd, 1)
            except BlockingIOError:
                break
            if not ch:
                return bytes(buf)
            if ch == b"\n":
                return bytes(buf)
            buf.extend(ch)
        if len(buf) >= _MAX_CONFIG_BYTES:
            raise ValueError("supervisor config line exceeded maximum allowed size")


def main(argv: list[str] | None = None) -> int:
    global _term_requested, _defer_term
    _term_requested = False
    _defer_term = False

    if hasattr(signal, "SIGCHLD"):
        signal.signal(signal.SIGCHLD, signal.SIG_DFL)
    if hasattr(signal, "SIGPIPE"):
        signal.signal(signal.SIGPIPE, signal.SIG_IGN)
    if hasattr(signal, "SIGTERM"):
        signal.signal(signal.SIGTERM, _on_term_signal)
    if hasattr(signal, "SIGINT"):
        signal.signal(signal.SIGINT, _on_term_signal)

    args = sys.argv[1:] if argv is None else argv
    status_fd: int | None = _parse_status_fd_arg(args)

    stdin_fd = sys.stdin.fileno()
    stdout_fd = sys.stdout.fileno()
    stderr_fd = sys.stderr.fileno()

    entered_run = False
    try:
        raw_cfg = _read_config_line(stdin_fd)
        if not raw_cfg:
            result: dict[str, Any] = {
                "ok": False,
                "rc": None,
                "teardown_confirmed": True,
                "error": "supervisor cancelled before config",
            }
        else:
            cfg = json.loads(raw_cfg.decode("utf-8"))
            if status_fd is None:
                status_fd = int(cfg["status_fd"])
            entered_run = True
            result = run_supervised(
                cfg, stdin_fd=stdin_fd, stdout_fd=stdout_fd, stderr_fd=stderr_fd
            )
    except BaseException as exc:  # noqa: BLE001  The status pipe is the caller’s only failure channel.
        result = {
            "ok": False,
            "rc": None,
            "teardown_confirmed": not entered_run,
            "error": f"supervisor fatal ({type(exc).__name__}: {exc})",
        }

    if status_fd is not None:
        _defer_term = True
        try:
            _write_all(status_fd, (json.dumps(result) + "\n").encode("utf-8"))
        finally:
            try:
                os.close(status_fd)
            except OSError:
                pass
            _defer_term = False
    return 0 if result.get("ok") is True else 1


if __name__ == "__main__":
    raise SystemExit(main())
