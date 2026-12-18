"""In-tree Nix frontend (`nix2cf`, `plugins/frontends/nix/eval.py`).

Loaded exclusively through tendcf's static in-tree plugin table
(`compiler/tendcf/plugins.py`).

Evaluates a Nix expression to Site Model JSON via `nix-instantiate` under the
restricted evaluation limits proven in `tests/nix/run_nix_eval.py` and required
by `docs/architecture/plugin-layout.md` §4 item 3 (decision D-b):

  nix-instantiate --eval --strict --json \
    --option restrict-eval true \
    --option allow-import-from-derivation false \
    --option allowed-uris '' \
    --option allow-unsafe-native-code-during-evaluation false \
    -I <RECIPE_DIR> <RECIPE_FILE>

Hardening enforced before launching `nix-instantiate`:
- Rejects empty/whitespace/NUL paths (never lets `Path("")` silently become CWD).
- Rejects `=` and `:` in `allowed_dir` so Nix `-I` (`<prefix>=<path>` / `:` list
  syntax) can never widen `restrict-eval`'s `allowedPaths`.
- Refuses symlinked `recipe_dir`, symlinked `candidate.parent`, and any symlink
  along the path from `allowed_dir` down to the target recipe file.
- Launches Nix with an allowlisted environment and private home, temp and
  configuration paths, closes stdin (`DEVNULL`), and bounds execution with a
  finite timeout (default 300 s, matching `tests/nix/run_nix_eval.py`) and byte
  limits on stdout and stderr.
- Runs `nix-instantiate` under a dedicated single-owner supervisor (this file run
  as `python -I -S eval.py --supervise`; see "Single-owner supervisor" below), so
  the caller's threads, `SIGCHLD` disposition and `waitpid(-1)` reapers can never
  discard, steal or race the child's exit status or its process-group cleanup.
"""

from __future__ import annotations

import json
import math
import os
import re
import secrets
import selectors
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import threading
import time
from collections.abc import Callable, Iterator, Mapping
from contextlib import contextmanager, suppress
from pathlib import Path
from typing import Any

PLUGIN_KIND = "frontend"
PLUGIN_NAME = "nix"
FRONTEND_DISPLAY_NAME = "nix2cf"

DEFAULT_TIMEOUT_SECONDS = 300.0
MAX_STDOUT_BYTES = 16 * 1024 * 1024
MAX_STDERR_BYTES = 256 * 1024

# Tested D-b Nix evaluation limits (docs/architecture/plugin-layout.md §4 item 3).
NIX_RESTRICTED_OPTIONS: tuple[tuple[str, str], ...] = (
    ("restrict-eval", "true"),
    ("allow-import-from-derivation", "false"),
    ("allowed-uris", ""),
    ("allow-unsafe-native-code-during-evaluation", "false"),
)

# Static in-tree pure-Nix module library files staged alongside a module recipe
# inside the single `-I` digested tree (`D46 (9b)` / Stage 3 / Issue #218).
NIX_MODULE_LIB_FILES: tuple[str, ...] = (
    "default.nix",
    "lib/eval-modules.nix",
    "lib/types.nix",
    "modules/services.nix",
    "modules/interlocks.nix",
    "modules/roles.nix",
    "modules/launchd-writers.nix",
)

# Allowed `output` targets for `stage_nix_module_tree` / `eval_nix_module_file`.
NIX_MODULE_OUTPUTS: Mapping[str, str] = {
    "site": "evalSite",
    "services": "evalServices",
    "roles": "evalRoles",
    "launchd_writers": "evalLaunchdWriters",
}

_NIX_RELPATH_SEGMENT = re.compile(r"^[A-Za-z0-9._+-]+\Z")
_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)


class NixEvalError(Exception):
    """Restricted Nix evaluation could not start, failed, timed out, or returned invalid JSON."""

    def __init__(
        self, message: str, *, code: str = "nix_recipe_invalid", returncode: int | None = None
    ) -> None:
        super().__init__(message)
        self.code = code
        self.returncode = returncode


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    seen: set[str] = set()
    for key, _ in pairs:
        if key in seen:
            raise ValueError("duplicate JSON key")
        seen.add(key)
    return dict(pairs)


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"non-finite JSON constant {token}")


def _parse_finite_json_float(token: str) -> float:
    value = float(token)
    if not math.isfinite(value):
        raise ValueError("non-finite JSON number")
    return value


def build_nix_eval_argv(exe: str, allowed_dir: Path, recipe_file: Path) -> list[str]:
    """Return the exact restricted `nix-instantiate` argv (never `--impure`)."""
    argv = [exe, "--eval", "--strict", "--json"]
    for opt_name, opt_val in NIX_RESTRICTED_OPTIONS:
        argv.extend(["--option", opt_name, opt_val])
    argv.extend(["-I", str(allowed_dir), str(recipe_file)])
    return argv


def _reject_symlink_components_within(base_dir: Path, raw_target: Path) -> None:
    """Reject any symlink on the target leaf or any directory between `base_dir` and `raw_target`."""
    try:
        st_leaf = os.lstat(raw_target)
    except OSError as exc:
        raise NixEvalError(f"cannot inspect Nix recipe {raw_target}: {exc}") from exc
    if stat.S_ISLNK(st_leaf.st_mode):
        raise NixEvalError(
            f"Nix recipe must be a regular non-symlink file: {raw_target}"
        )
    if not stat.S_ISREG(st_leaf.st_mode):
        raise NixEvalError(f"Nix recipe is not a regular file: {raw_target}")

    # Walk logical parent directories up to `base_dir` (comparing resolved paths
    # to stop at `base_dir`) and reject any symlinked directory on the way.
    logical_abs = Path(os.path.abspath(str(raw_target)))
    cur = logical_abs.parent
    seen: set[Path] = set()
    while cur not in seen:
        seen.add(cur)
        try:
            st_cur = os.lstat(cur)
        except OSError as exc:
            raise NixEvalError(f"cannot inspect directory {cur}: {exc}") from exc
        if stat.S_ISLNK(st_cur.st_mode):
            raise NixEvalError(
                f"Nix recipe path traverses a symlinked directory (refused): {cur}"
            )
        try:
            if cur.resolve(strict=True) == base_dir:
                return
        except (OSError, RuntimeError) as exc:
            raise NixEvalError(f"cannot resolve directory {cur}: {exc}") from exc
        if cur.parent == cur:
            break
        cur = cur.parent


def _resolve_recipe_paths(
    file_path: Path | str,
    *,
    recipe_dir: Path | str | None = None,
) -> tuple[Path, Path]:
    """Resolve and verify `(allowed_dir, resolved_file)` without escaping or widening `-I`."""
    if isinstance(file_path, str):
        raw_file = file_path
    else:
        raw_file = str(file_path)
    if not raw_file.strip() or "\x00" in raw_file:
        raise NixEvalError("Nix recipe path must not be empty or contain NUL bytes")
    candidate = Path(raw_file)
    if ".." in candidate.parts:
        raise NixEvalError(f"Nix recipe path must not contain '..' traversal segments: {candidate}")

    if recipe_dir is not None:
        raw_dir = recipe_dir if isinstance(recipe_dir, str) else str(recipe_dir)
        if not raw_dir.strip() or "\x00" in raw_dir:
            raise NixEvalError("recipe_dir must not be empty or contain NUL bytes")
        dir_candidate = Path(raw_dir)
        if ".." in dir_candidate.parts:
            raise NixEvalError(f"recipe_dir must not contain '..' traversal segments: {dir_candidate}")
        try:
            st_dir = os.lstat(dir_candidate)
        except OSError as exc:
            raise NixEvalError(f"cannot inspect recipe directory {dir_candidate}: {exc}") from exc
        if stat.S_ISLNK(st_dir.st_mode):
            raise NixEvalError(
                f"recipe_dir must be a real non-symlink directory: {dir_candidate}"
            )
        if not stat.S_ISDIR(st_dir.st_mode):
            raise NixEvalError(f"recipe directory is not a directory: {dir_candidate}")
        try:
            allowed_dir = dir_candidate.resolve(strict=True)
        except (OSError, RuntimeError) as exc:
            raise NixEvalError(f"cannot resolve recipe directory {dir_candidate}: {exc}") from exc
    else:
        parent_candidate = candidate.parent
        try:
            st_parent = os.lstat(parent_candidate)
        except OSError as exc:
            raise NixEvalError(
                f"cannot inspect recipe directory for {candidate}: {exc}"
            ) from exc
        if stat.S_ISLNK(st_parent.st_mode):
            raise NixEvalError(
                f"Nix recipe parent directory must not be a symlink: {parent_candidate}"
            )
        if not stat.S_ISDIR(st_parent.st_mode):
            raise NixEvalError(f"recipe directory is not a directory: {parent_candidate}")
        try:
            allowed_dir = parent_candidate.resolve(strict=True)
        except (OSError, RuntimeError) as exc:
            raise NixEvalError(
                f"cannot resolve recipe directory for {candidate}: {exc}"
            ) from exc

    allowed_str = str(allowed_dir)
    if "=" in allowed_str or ":" in allowed_str:
        raise NixEvalError(
            f"recipe directory {allowed_dir} contains '=' or ':' which is forbidden "
            "in nix-instantiate -I (prefix=path / search-path delimiter injection)"
        )

    _reject_symlink_components_within(allowed_dir, candidate)

    try:
        resolved_file = candidate.resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise NixEvalError(f"cannot resolve Nix recipe {candidate}: {exc}") from exc

    if not resolved_file.is_relative_to(allowed_dir) or resolved_file == allowed_dir:
        raise NixEvalError(
            f"Nix recipe {candidate} resolves to {resolved_file}, outside allowed directory {allowed_dir}"
        )

    return allowed_dir, resolved_file


def _nix_executable(
    pinned: str | os.PathLike[str] | None, env: Mapping[str, str] | None
) -> str:
    code = "nix_executable_invalid"
    if pinned is None:
        search_path = (os.environ if env is None else env).get("PATH", os.defpath)
        exe = shutil.which("nix-instantiate", path=search_path)
        if exe is None:
            raise NixEvalError(
                "nix-instantiate not found on PATH; the Nix frontend needs a Nix install",
                code=code,
            )
        return os.path.abspath(exe)

    if not isinstance(pinned, (str, os.PathLike)):
        raise NixEvalError("pinned nix-instantiate must be a text path", code=code)
    try:
        exe = os.fspath(pinned)
    except TypeError as exc:
        raise NixEvalError("pinned nix-instantiate must be a text path", code=code) from exc
    if not isinstance(exe, str):
        raise NixEvalError("pinned nix-instantiate must be a text path", code=code)
    if not exe.strip() or "\x00" in exe or not os.path.isabs(exe):
        raise NixEvalError(
            "pinned nix-instantiate must be a non-empty absolute path without NUL bytes", code=code
        )
    if ".." in Path(exe).parts:
        raise NixEvalError("pinned nix-instantiate must not contain '..' traversal segments", code=code)
    try:
        mode = os.stat(exe).st_mode
    except OSError as exc:
        raise NixEvalError(f"cannot inspect pinned nix-instantiate {exe}: {exc}", code=code) from exc
    if not stat.S_ISREG(mode) or not os.access(exe, os.X_OK):
        raise NixEvalError(f"pinned nix-instantiate is not an executable regular file: {exe}", code=code)
    if mode & stat.S_IWOTH:
        raise NixEvalError("pinned nix-instantiate must not be world-writable", code=code)
    # Keep the symlink spelling in argv[0] for multicall Nix installations.
    return exe


class _CallerSignal(BaseException):
    """Internal: a `SIGTERM`/`SIGHUP` reached the caller while `nix-instantiate` ran.

    Derives from `BaseException` so no `except OSError`/`except NixEvalError` on
    the way out can swallow it before the process-group cleanup `finally` runs.
    It is only ever raised by ordinary code (`_CallerSignalGuard.check`), never
    from inside a signal handler.
    """

    def __init__(self, signum: int) -> None:
        super().__init__(signum)
        self.signum = signum


_CALLER_SIGNALS: tuple[int, ...] = tuple(
    getattr(signal, name) for name in ("SIGTERM", "SIGHUP") if hasattr(signal, name)
)


class _CallerSignalGuard:
    """Temporary `SIGTERM`/`SIGHUP` handlers that turn a caller signal into cleanup.

    The child runs with `start_new_session=True`, so a `SIGTERM`/`SIGHUP` aimed at
    the caller's own process group (`timeout(1)`, a job runner) never reaches it.

    The handler never touches the child and never raises: it appends the signal to
    `received` (ordered, distinct) and writes a byte to a private wake pipe that
    the evaluation loop selects on. The main flow then calls `check()`, which
    raises `_CallerSignal` from ordinary code, so the existing `finally:` is the
    only place that signals the process group, and only while the leader is
    unreaped. That gives one owner for every reap and no PID-reuse window.
    `_run_nix` replays every recorded signal, in order, once the handlers are
    restored.

    Handlers can only be installed from the main thread (`signal.signal` raises
    `ValueError` elsewhere), and a signal the caller already ignores (`nohup`
    `SIGHUP`) is left ignored; there the guard is inert for that signal.
    """

    def __init__(self) -> None:
        self.received: list[int] = []
        self.wake_fd: int | None = None  # read end; `None` when the guard is inert
        self._wake_w: int | None = None
        self._previous: dict[int, Any] = {}

    def _handler(self, signum: int, _frame: Any) -> None:
        if signum not in self.received:
            self.received.append(signum)
        if self._wake_w is not None:
            with suppress(OSError):  # full pipe: a wake byte is already pending
                os.write(self._wake_w, b"\0")

    def check(self) -> None:
        """Raise `_CallerSignal` (from ordinary code) if a caller signal was recorded."""
        if self.received:
            raise _CallerSignal(self.received[0])

    def drain_wake(self) -> None:
        if self.wake_fd is not None:
            with suppress(OSError):
                os.read(self.wake_fd, 4096)

    @contextmanager
    def installed(self) -> Iterator[_CallerSignalGuard]:
        if threading.current_thread() is not threading.main_thread():
            yield self
            return
        try:
            read_fd, write_fd = os.pipe()
            # Record ownership at once: if either `set_blocking` raises, both
            # descriptors are still closed below.
            self.wake_fd, self._wake_w = read_fd, write_fd
            os.set_blocking(read_fd, False)
            os.set_blocking(write_fd, False)
            for signum in _CALLER_SIGNALS:
                if signal.getsignal(signum) == signal.SIG_IGN:
                    continue  # the caller ignores it (nohup): nothing to propagate
                self._previous[signum] = signal.signal(signum, self._handler)
        except (ValueError, OSError):
            # Never run the evaluator with cancellation silently disabled.
            self._restore()
            self._close_wake()
            raise NixEvalError(
                "failed to prepare caller-signal handling", code="nix_eval_failed"
            ) from None
        try:
            yield self
        finally:
            self._restore()
            self._close_wake()

    def _restore(self) -> None:
        for signum, previous in self._previous.items():
            with suppress(ValueError, OSError):
                signal.signal(signum, previous if previous is not None else signal.SIG_DFL)
        self._previous = {}

    def _close_wake(self) -> None:
        for fd in (self.wake_fd, self._wake_w):
            if fd is not None:
                with suppress(OSError):
                    os.close(fd)
        self.wake_fd = self._wake_w = None

    def redeliver(self, signum: int) -> None:
        """After handlers are restored: let the caller's own disposition see the signal.

        `raise_signal` runs a Python handler with a real stack frame, and the
        default action terminates the process as it would have without us.
        """
        signal.raise_signal(signum)


def _replay_signals(guard: _CallerSignalGuard, pending: list[int]) -> None:
    """Replay `pending` in order; a handler that raises must not drop the later ones."""
    if not pending:
        return
    try:
        guard.redeliver(pending[0])
    finally:
        _replay_signals(guard, pending[1:])


# --- Single-owner supervisor -------------------------------------------------------------------
#
# `nix-instantiate` never runs as a child of the caller's process. It runs under a
# dedicated supervisor: this very file executed as `python -I -S eval.py --supervise`,
# a fresh single-threaded interpreter that sets `SIGCHLD = SIG_DFL` itself (the
# pattern of `compiler/tendcf/_probe_supervisor.py`). Nothing else in that process can
# wait for the child, so the supervisor's `returncode is None` check really proves the
# process group is unreaped, and `os.killpg` runs only then. The caller (this process,
# any thread, any `SIGCHLD` disposition, any `waitpid(-1)` reaper) never reaps, signals
# or changes the disposition for `nix-instantiate` or its group, and sends no signal to
# anything: cancelling is closing the supervisor's control pipe (stdin EOF), which also
# fires if the caller dies.
#
# Protocol. Parent -> supervisor stdin: one JSON config line, then the pipe stays open
# as the control channel. Supervisor -> parent stdout: one JSON header line, then
# `out_len` raw bytes of `nix-instantiate`'s stdout (only for a clean exit 0).

_FRAME_VERSION = 1
_SUPERVISOR_ERRORS = frozenset({"timeout", "output_limit", "interrupted", "os_error", "bad_config"})
_SUPERVISOR_GRACE_SECONDS = 15.0
_SUPERVISOR_CONFIG_SECONDS = 10.0
_MAX_CONFIG_BYTES = 1024 * 1024
_MAX_HEADER_BYTES = 4096
_SUPERVISOR_FLAG = "--supervise"
_PARENT_POLL_SECONDS = 0.1
_MAX_HELLO_BYTES = 128
_HELLO_ALPHABET = frozenset(b"0123456789abcdef")


def _supervise(
    cfg: Mapping[str, Any], ctl_fd: int | None, wake_fd: int | None
) -> tuple[dict[str, Any], bytes]:
    """Run `cfg["argv"]` to completion as its only waiter; return `(header, stdout)`.

    Single-owner rules: the leader is reaped here and nowhere else; the group is
    signalled only while `returncode is None`; `EOF` on `ctl_fd` (the parent
    cancelled or died) and any byte on `wake_fd` (a signal reached the supervisor)
    cancel the run. Output over its cap or past the deadline never leaves this
    function.
    """
    header: dict[str, Any] = {"v": _FRAME_VERSION, "error": None, "rc": None, "stream": None}
    deadline = time.monotonic() + float(cfg["timeout"])
    parent_pid = cfg.get("parent_pid")  # `None`: no liveness check (in-process tests)
    limits = {"stdout": int(cfg["max_stdout"]), "stderr": int(cfg["max_stderr"])}
    sizes = {"stdout": 0, "stderr": 0}
    stdout = bytearray()
    try:
        exe = cfg.get("exe")
        exe_fd = cfg.get("exe_fd")
        pass_fds: tuple[int, ...] = ()
        if exe_fd is not None:
            # Execute the authenticated OBJECT, not a pathname that could be replaced meanwhile: the
            # descriptor was opened by the caller after verification and is inherited here.
            if isinstance(exe_fd, bool) or not isinstance(exe_fd, int) or exe_fd < 3:
                raise ValueError("bad exe_fd")
            exe = f"/proc/self/fd/{exe_fd}"
            pass_fds = (exe_fd,)
        proc = subprocess.Popen(
            list(cfg["argv"]), executable=exe, stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=dict(cfg["env"]), cwd=cfg["cwd"],
            start_new_session=True, pass_fds=pass_fds,
        )
    except (OSError, ValueError):
        header["error"] = "os_error"
        return header, b""
    error: str | None = None
    try:
        with selectors.DefaultSelector() as selector:
            selector.register(proc.stdout, selectors.EVENT_READ, "stdout")
            selector.register(proc.stderr, selectors.EVENT_READ, "stderr")
            open_streams = 2
            if ctl_fd is not None:
                selector.register(ctl_fd, selectors.EVENT_READ, "ctl")
            if wake_fd is not None:
                selector.register(wake_fd, selectors.EVENT_READ, "wake")
            while error is None:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    error = "timeout"
                    break
                if parent_pid is not None and os.getppid() != parent_pid:
                    # The caller is gone but a forked sibling may still hold the
                    # control pipe's write end open, so EOF alone cannot be relied on.
                    error = "interrupted"
                    break
                wait_for = remaining if parent_pid is None else min(remaining, _PARENT_POLL_SECONDS)
                if open_streams == 0:
                    returncode = proc.poll()
                    if returncode is not None:
                        header["rc"] = returncode
                        break
                    wait_for = min(wait_for, 0.05)
                for key, _ in selector.select(wait_for):
                    kind = key.data
                    if kind == "wake":
                        error = "interrupted"
                    elif kind == "ctl":
                        if not os.read(key.fd, 4096):
                            error = "interrupted"
                    else:
                        chunk = os.read(key.fd, min(64 * 1024, limits[kind] - sizes[kind] + 1))
                        if not chunk:
                            selector.unregister(key.fileobj)
                            open_streams -= 1
                            continue
                        sizes[kind] += len(chunk)
                        if sizes[kind] > limits[kind]:
                            error, header["stream"] = "output_limit", kind
                        elif kind == "stdout":
                            stdout.extend(chunk)
                    if error is not None:
                        break
    finally:
        # The only place the group is signalled: this process is the only waiter,
        # so `returncode is None` proves the leader is unreaped and its pid (the
        # group id) cannot have been recycled. XNU `killpg` can return EPERM when
        # only zombies remain in the group; that must never replace the error
        # already decided above.
        if proc.returncode is None:
            with suppress(ProcessLookupError, PermissionError):
                os.killpg(proc.pid, signal.SIGKILL)
        with suppress(subprocess.TimeoutExpired):
            proc.wait(timeout=10)
        for stream in (proc.stdout, proc.stderr):
            with suppress(OSError):
                stream.close()
    header["error"] = error
    if error is not None:
        header["rc"] = None
        return header, b""
    return header, (bytes(stdout) if header["rc"] == 0 else b"")


def _read_hello_line(fd: int, deadline: float, parent_pid: int) -> bytes:
    """Read the caller's identity nonce (one short hex line), consuming exactly that line.

    The caller sends it only after it has opened its pidfd on this process; echoing
    it back proves to the caller that this process was alive after that moment, so
    the pidfd cannot be bound to a recycled pid.
    """
    os.set_blocking(fd, False)
    data = bytearray()
    with selectors.DefaultSelector() as selector:
        selector.register(fd, selectors.EVENT_READ)
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0 or os.getppid() != parent_pid:
                raise ValueError("hello")
            if not selector.select(min(remaining, _PARENT_POLL_SECONDS)):
                continue
            try:
                byte = os.read(fd, 1)
            except BlockingIOError:
                continue
            if not byte:
                raise ValueError("hello eof")
            if byte == b"\n":
                break
            data.extend(byte)
            if len(data) >= _MAX_HELLO_BYTES:
                raise ValueError("hello too long")
    if not data or not all(c in _HELLO_ALPHABET for c in data):
        raise ValueError("hello")
    return bytes(data)


def _read_config_line(fd: int, deadline: float, parent_pid: int | None = None) -> dict[str, Any]:
    """Read the one-line JSON config; give up on EOF, the deadline, or a vanished parent.

    `parent_pid` (when given) is the pid the supervisor was started under; the
    wait is sliced so a parent that died without closing the pipe (a forked sibling
    may hold its write end) is noticed.
    """
    data = bytearray()
    os.set_blocking(fd, False)  # a stalled upload must never block past the poll slice
    with selectors.DefaultSelector() as selector:
        selector.register(fd, selectors.EVENT_READ)
        while b"\n" not in data:
            remaining = deadline - time.monotonic()
            if remaining <= 0 or len(data) > _MAX_CONFIG_BYTES:
                raise ValueError("config")
            if parent_pid is not None and os.getppid() != parent_pid:
                raise ValueError("config parent gone")
            if not selector.select(min(remaining, _PARENT_POLL_SECONDS)):
                continue
            try:
                chunk = os.read(fd, 65536)
            except BlockingIOError:
                continue
            if not chunk:
                raise ValueError("config eof")
            data.extend(chunk)
    cfg = json.loads(bytes(data).split(b"\n", 1)[0].decode("utf-8"))
    version = cfg.get("v") if isinstance(cfg, dict) else None
    if not isinstance(version, int) or isinstance(version, bool) or version != _FRAME_VERSION:
        raise ValueError("config version")
    parent_pid = cfg.get("parent_pid")
    if not isinstance(parent_pid, int) or isinstance(parent_pid, bool) or parent_pid <= 0:
        raise ValueError("config parent_pid")
    return cfg


def _write_report(fd: int, payload: bytes, parent_pid: int | None, deadline: float) -> None:
    """Deliver the report without ever blocking on a reader that may never come.

    The pipe is non-blocking and written from a selector loop in short slices that
    also watch the parent (a forked sibling can keep the read end open after the
    caller died) and a delivery deadline. A closed reader, a vanished parent or an
    expired deadline just end the write: there is nobody left to report to.
    """
    os.set_blocking(fd, False)
    view = memoryview(payload)
    with selectors.DefaultSelector() as selector:
        selector.register(fd, selectors.EVENT_WRITE)
        while view:
            remaining = deadline - time.monotonic()
            if remaining <= 0 or (parent_pid is not None and os.getppid() != parent_pid):
                return
            if not selector.select(min(remaining, _PARENT_POLL_SECONDS)):
                continue
            try:
                view = view[os.write(fd, view):]
            except (BlockingIOError, InterruptedError):
                continue
            except OSError:  # the reader closed its end
                return


def _supervisor_main() -> int:
    """Entry point of the supervisor process (`python -I -S eval.py --supervise`)."""
    if hasattr(signal, "SIGCHLD"):
        # Set, never assumed: an ignored SIGCHLD is inherited across exec and would
        # let the kernel discard the child's status.
        signal.signal(signal.SIGCHLD, signal.SIG_DFL)
    started_under = os.getppid()
    wake_r, wake_w = os.pipe()
    os.set_blocking(wake_r, False)
    os.set_blocking(wake_w, False)

    def on_signal(_signum: int, _frame: Any) -> None:
        with suppress(OSError):
            os.write(wake_w, b"\0")

    for signum in _CALLER_SIGNALS:
        signal.signal(signum, on_signal)
    parent_pid: int | None = started_under
    try:
        hello = _read_hello_line(0, time.monotonic() + _SUPERVISOR_CONFIG_SECONDS, started_under)
        _write_report(1, hello + b"\n", started_under, time.monotonic() + _SUPERVISOR_CONFIG_SECONDS)
        cfg = _read_config_line(0, time.monotonic() + _SUPERVISOR_CONFIG_SECONDS, started_under)
        parent_pid = cfg["parent_pid"]
        header, out = _supervise(cfg, 0, wake_r)
    except (ValueError, OSError, KeyError, TypeError, UnicodeDecodeError):
        header, out = {"v": _FRAME_VERSION, "error": "bad_config", "rc": None, "stream": None}, b""
    header["out_len"] = len(out)
    _write_report(
        1, json.dumps(header, sort_keys=True).encode("ascii") + b"\n" + out, parent_pid,
        time.monotonic() + _SUPERVISOR_GRACE_SECONDS,
    )
    return 0


def _supervisor_command() -> list[str]:
    return [sys.executable, "-I", "-S", os.path.realpath(__file__), _SUPERVISOR_FLAG]


def _decode_frame(frame: bytes, timeout: float) -> bytearray:
    """Turn the supervisor's report into stdout bytes or the matching `NixEvalError`."""
    failed = NixEvalError("nix-instantiate supervisor returned an invalid report", code="nix_eval_failed")
    newline = frame.find(b"\n", 0, _MAX_HEADER_BYTES)
    if newline < 0:
        raise failed
    try:
        header = json.loads(frame[:newline].decode("ascii"))
    except (ValueError, UnicodeDecodeError, RecursionError):
        raise failed from None
    out = frame[newline + 1:]

    def is_int(value: Any) -> bool:
        return isinstance(value, int) and not isinstance(value, bool)

    if not isinstance(header, dict) or not is_int(header.get("v")) or header["v"] != _FRAME_VERSION:
        raise failed
    if "error" not in header:
        raise failed
    error, rc, stream = header["error"], header.get("rc"), header.get("stream")
    if not (error is None or (isinstance(error, str) and error in _SUPERVISOR_ERRORS)):
        raise failed
    if not (rc is None or is_int(rc)) or not (stream is None or isinstance(stream, str)):
        raise failed
    if not is_int(header.get("out_len")) or header["out_len"] != len(out):
        raise failed
    if error == "timeout":
        raise NixEvalError(f"nix-instantiate timed out after {timeout}s", code="nix_eval_timeout")
    if error == "output_limit":
        stream = header.get("stream")
        if stream not in ("stdout", "stderr"):
            raise failed
        limit = MAX_STDOUT_BYTES if stream == "stdout" else MAX_STDERR_BYTES
        raise NixEvalError(
            f"nix-instantiate exceeded its {stream} limit of {limit} bytes", code="nix_eval_output_limit"
        )
    if error == "interrupted":
        raise NixEvalError("nix-instantiate was interrupted", code="nix_eval_interrupted")
    if error == "os_error":
        raise NixEvalError("failed to run nix-instantiate", code="nix_eval_failed")
    if error is not None or header.get("rc") is None:
        raise failed
    if header["rc"] != 0:
        raise NixEvalError(
            f"nix-instantiate exited {header['rc']}", code="nix_eval_failed", returncode=header["rc"]
        )
    return bytearray(out)


def _open_pidfd(pid: int) -> int | None:
    """A kernel handle on the supervisor child, immune to pid reuse (Linux); else `None`."""
    if hasattr(os, "pidfd_open") and hasattr(signal, "pidfd_send_signal"):
        with suppress(OSError):
            return os.pidfd_open(pid, 0)
    return None


def _kill_stalled_supervisor(proc: subprocess.Popen[bytes], pidfd: int | None) -> None:
    """SIGKILL a supervisor that never read a complete config (no `nix-instantiate` exists).

    This is the only signal the caller ever sends, and only in that case: there is
    no evaluator or process group to protect, so nothing else is lost. `pidfd` is
    passed only once the identity handshake has proved the supervisor was alive
    after the pidfd was opened (so the pidfd cannot name a recycled pid); the kernel
    then guarantees the signal reaches that process, even under `SIGCHLD=SIG_IGN` or
    a `waitpid(-1)` reaper on any thread. With `pidfd` `None` (no pidfd on this
    platform, `pidfd_open` failed, or identity not proved yet) no pid signal of any
    kind is sent, not even `Popen.kill`: the caller has already closed the control
    pipe, so a real supervisor exits on that EOF, and every wait is bounded.
    """
    if pidfd is not None:
        with suppress(OSError):
            signal.pidfd_send_signal(pidfd, signal.SIGKILL)


def _finish_supervisor(
    proc: subprocess.Popen[bytes],
    pidfd: int | None = None,
    config_delivered: bool = True,
    grace: float | None = None,
) -> None:
    """Cancel (close the control pipe), drain the report, and reap the supervisor.

    Closing stdin is the only cancellation signal; the supervisor then kills and
    reaps `nix-instantiate` itself. A supervisor that never received the whole
    config (`config_delivered` false) has not started anything, so if it does not
    exit promptly on the EOF it is killed through its pidfd (`_kill_stalled_supervisor`).
    Every wait here is bounded; `grace` (default: the full grace period) is shortened by the
    caller when the supervisor's identity was never proved.
    """
    if grace is None:
        grace = _SUPERVISOR_GRACE_SECONDS
    with suppress(OSError):
        proc.stdin.close()
    if not config_delivered:
        with suppress(subprocess.TimeoutExpired, OSError):
            proc.wait(timeout=min(1.0, grace))
        if proc.returncode is None:
            _kill_stalled_supervisor(proc, pidfd)
    deadline = time.monotonic() + grace  # a fresh budget for drain and reap
    with selectors.DefaultSelector() as selector:
        with suppress(OSError, ValueError):
            selector.register(proc.stdout, selectors.EVENT_READ)
            while selector.get_map() and time.monotonic() < deadline:
                for key, _ in selector.select(0.5):
                    try:
                        chunk = os.read(key.fd, 65536)
                    except OSError:
                        chunk = b""
                    if not chunk:
                        selector.unregister(key.fileobj)
    with suppress(subprocess.TimeoutExpired, OSError):
        proc.wait(timeout=max(0.0, deadline - time.monotonic()))
    with suppress(OSError):
        proc.stdout.close()


def _run_nix(
    argv: list[str], env: Mapping[str, str], cwd: str, timeout: float, executable: str | None = None,
    executable_fd: int | None = None,
) -> bytearray:
    """Run `nix-instantiate` under the single-owner supervisor and return its stdout.

    A `SIGTERM`/`SIGHUP` delivered to the caller cancels the supervisor (control
    pipe closed), which kills the child's process group. Once the handlers are
    restored, on every exit path (success, `NixEvalError`, interruption), every
    recorded signal is passed on, in arrival order, to the caller's own
    disposition; if that does not terminate the process, an interrupted
    evaluation still fails closed with `nix_eval_interrupted`.
    """
    guard = _CallerSignalGuard()
    try:
        try:
            with guard.installed():
                if executable is None and executable_fd is None:
                    return _run_nix_guarded(argv, env, cwd, timeout, guard)
                return _run_nix_guarded(argv, env, cwd, timeout, guard, executable, executable_fd)
        finally:
            _replay_signals(guard, list(guard.received))
    except _CallerSignal as caught:
        raise NixEvalError(
            f"nix-instantiate interrupted by signal {caught.signum}", code="nix_eval_interrupted"
        ) from None


def _run_nix_guarded(
    argv: list[str], env: Mapping[str, str], cwd: str, timeout: float, guard: _CallerSignalGuard,
    executable: str | None = None, executable_fd: int | None = None,
) -> bytearray:
    guard.check()  # already signalled: do not spawn anything
    config = json.dumps(
        {
            "v": _FRAME_VERSION, "argv": list(argv), "exe": executable, "exe_fd": executable_fd, "env": dict(env), "cwd": cwd,
            "timeout": timeout, "max_stdout": MAX_STDOUT_BYTES, "max_stderr": MAX_STDERR_BYTES,
            "parent_pid": os.getpid(),
        }
    ).encode("ascii") + b"\n"
    deadline = time.monotonic() + timeout  # also bounds the config upload, which the supervisor cannot police yet
    hard_deadline = deadline + _SUPERVISOR_GRACE_SECONDS
    try:
        proc = subprocess.Popen(
            _supervisor_command(), stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL, env={"PATH": os.defpath, "LC_ALL": "C"}, cwd=cwd,
            close_fds=True, start_new_session=True,
            pass_fds=(executable_fd,) if executable_fd is not None else (),
        )
    except OSError as exc:
        raise NixEvalError("failed to run nix-instantiate", code="nix_eval_failed") from exc
    frame = bytearray()
    pidfd = _open_pidfd(proc.pid)
    # Identity handshake, strictly after the pidfd exists: the supervisor echoes this
    # nonce, which proves it was alive after `pidfd_open` returned, so the pidfd names
    # it and not a recycled pid. Only then may the pidfd be used to signal.
    hello = secrets.token_hex(16).encode("ascii") + b"\n"
    hello_out = memoryview(hello)
    pending = memoryview(config)  # sent only once the handshake completed
    handshaken = False
    stdin_fd = -1
    try:
        limit = MAX_STDOUT_BYTES + _MAX_HEADER_BYTES
        try:
            stdin_fd = proc.stdin.fileno()
            os.set_blocking(stdin_fd, False)  # a supervisor that never reads cannot block us
        except OSError as exc:
            raise NixEvalError("failed to run nix-instantiate", code="nix_eval_failed") from exc
        with selectors.DefaultSelector() as selector:
            selector.register(proc.stdout, selectors.EVENT_READ, "frame")
            selector.register(stdin_fd, selectors.EVENT_WRITE, "stdin")
            stdin_registered = True
            if guard.wake_fd is not None:
                selector.register(guard.wake_fd, selectors.EVENT_READ, "wake")
            guard.check()  # delivered between spawn and here
            eof = False
            while not eof:
                now = time.monotonic()
                # Until the handshake and the whole config are delivered the supervisor
                # has not started the evaluation, so the caller's own deadline applies;
                # afterwards the supervisor enforces it and gets a grace period to report.
                incomplete = bool(hello_out) or bool(pending) or not handshaken
                limit_at = deadline if incomplete else hard_deadline
                if limit_at - now <= 0:
                    raise NixEvalError(
                        f"nix-instantiate timed out after {timeout}s", code="nix_eval_timeout"
                    )
                for key, _ in selector.select(limit_at - now):
                    kind = key.data
                    if kind == "wake":
                        guard.drain_wake()
                    elif kind == "stdin":
                        outbound = hello_out if hello_out else pending
                        try:
                            sent = os.write(stdin_fd, outbound)
                        except (BlockingIOError, InterruptedError):
                            continue
                        except OSError as exc:
                            raise NixEvalError(
                                "failed to run nix-instantiate", code="nix_eval_failed"
                            ) from exc
                        if hello_out:
                            hello_out = hello_out[sent:]
                        else:
                            pending = pending[sent:]
                        if not hello_out and not (handshaken and pending):
                            selector.unregister(stdin_fd)  # keep the pipe open as the control channel
                            stdin_registered = False
                    else:
                        chunk = os.read(key.fd, 64 * 1024)
                        if not chunk:
                            eof = True
                            continue
                        frame.extend(chunk)
                        if len(frame) > limit:
                            raise NixEvalError(
                                "nix-instantiate supervisor report exceeded its limit",
                                code="nix_eval_failed",
                            )
                        if not handshaken:
                            newline = frame.find(b"\n")
                            if newline < 0 and len(frame) < len(hello) and hello.startswith(bytes(frame)):
                                continue  # a proper prefix of the nonce so far
                            if newline < 0 or bytes(frame[: newline + 1]) != hello:
                                # Not the echo: identity is unproved, so fail at once. The line
                                # is never kept or decoded (it could be a forged success frame).
                                raise NixEvalError(
                                    "supervisor handshake mismatch", code="nix_eval_failed"
                                )
                            del frame[: newline + 1]
                            handshaken = True
                            hello_out = hello_out[len(hello_out):]
                            if pending and not stdin_registered:
                                selector.register(stdin_fd, selectors.EVENT_WRITE, "stdin")
                                stdin_registered = True
                guard.check()
            if not handshaken:  # the supervisor closed its report pipe without ever echoing
                raise NixEvalError("supervisor handshake mismatch", code="nix_eval_failed")
    finally:
        try:
            # The pidfd may signal only once the handshake proved the supervisor's identity.
            _finish_supervisor(
                proc, pidfd if handshaken else None,
                config_delivered=handshaken and not pending,
                grace=_SUPERVISOR_GRACE_SECONDS if handshaken else min(1.0, _SUPERVISOR_GRACE_SECONDS),
            )
        finally:
            if pidfd is not None:
                with suppress(OSError):
                    os.close(pidfd)
    return _decode_frame(bytes(frame), timeout)


def eval_nix_file(
    file_path: Path | str,
    *,
    recipe_dir: Path | str | None = None,
    nix_instantiate: str | os.PathLike[str] | None = None,
    env: Mapping[str, str] | None = None,
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
    exec_path: str | os.PathLike[str] | None = None,
    exec_fd: int | None = None,
    argv_validator: Callable[[list[str], dict[str, str]], None] | None = None,
) -> Any:
    """Return parsed JSON from restricted Nix. `env` supplies only the executable search PATH.

    `argv_validator(argv, env)` (Job A) is called with the exact concrete argv and
    child environment immediately before the supervisor is spawned; whatever it
    raises propagates and nothing is spawned. `exec_path` (an absolute, already
    authenticated path) is the file actually executed, while `argv[0]` keeps the
    pinned spelling so a multicall `nix` still dispatches on its invoked name.
    `exec_fd` (Linux, `/proc/self/fd` available) is an open descriptor of the
    authenticated executable: it is inherited by the supervisor and executed as
    `/proc/self/fd/<n>`, so the object that was verified is the object that runs
    even if its path is replaced meanwhile; it takes precedence over `exec_path`.
    The caller keeps ownership of the descriptor and closes it.
    """
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or not math.isfinite(timeout) or timeout <= 0:
        raise NixEvalError(f"timeout must be a positive finite number, got {timeout!r}")

    exe = _nix_executable(nix_instantiate, env)

    allowed_dir, resolved_file = _resolve_recipe_paths(file_path, recipe_dir=recipe_dir)

    with tempfile.TemporaryDirectory(prefix="tendcf-nix-conf.") as td:
        empty_dir = Path(td) / "conf.d"
        empty_dir.mkdir(mode=0o700)
        os.chmod(empty_dir, 0o700)  # `mkdir(mode=)` is masked by the umask; the directory must be exactly 0700
        empty_conf = Path(td) / "empty.conf"
        empty_conf.write_text("", encoding="utf-8")

        run_env = {
            "PATH": os.defpath,
            "HOME": td,
            "TMPDIR": td,
            "LC_ALL": "C",
            "LANG": "C",
            "TZ": "UTC",
            "NIX_PATH": "",
            "NIX_CONF_DIR": str(empty_dir),
            "NIX_USER_CONF_FILES": str(empty_conf),
        }

        argv = build_nix_eval_argv(exe, allowed_dir, resolved_file)
        exec_real: str | None = None
        if exec_path is not None:
            exec_real = os.fspath(exec_path)
            if not isinstance(exec_real, str) or not os.path.isabs(exec_real) or "\x00" in exec_real:
                raise NixEvalError("exec_path must be an absolute path", code="nix_executable_invalid")
        if exec_fd is not None:
            if (
                isinstance(exec_fd, bool)
                or not isinstance(exec_fd, int)
                or exec_fd < 3
                or not os.path.isdir("/proc/self/fd")
            ):
                raise NixEvalError("exec_fd requires an open descriptor and /proc/self/fd", code="nix_executable_invalid")
            exec_real = None
        if argv_validator is not None:
            argv_validator(list(argv), dict(run_env))
        stdout = _run_nix(argv, run_env, td, timeout, exec_real, exec_fd)

    try:
        return json.loads(
            stdout.decode("utf-8"),
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=_reject_json_constant,
            parse_float=_parse_finite_json_float,
        )
    except (ValueError, RecursionError) as exc:
        raise NixEvalError(
            f"nix-instantiate did not return JSON: {exc}", code="nix_eval_invalid_json"
        ) from None


def _read_regular_file_nofollow(path: Path, *, max_bytes: int = MAX_STDOUT_BYTES) -> bytes:
    """Read a regular non-symlink file strictly via `O_NOFOLLOW`, rejecting special files."""
    try:
        fd = os.open(path, os.O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK)
    except OSError as exc:
        raise NixEvalError(f"cannot open file {path}: {exc}") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise NixEvalError(f"expected a regular file (not symlink/special): {path}")
        if st.st_size > max_bytes:
            raise NixEvalError(f"file exceeds size cap ({max_bytes} bytes): {path}")
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise NixEvalError(f"file exceeds size cap ({max_bytes} bytes): {path}")
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        with suppress(OSError):
            os.close(fd)


def nix_module_lib_dir() -> Path:
    """Return the verified in-tree directory holding the pure-Nix module library."""
    plugin_file = Path(os.path.realpath(__file__))
    lib_dir = plugin_file.parent
    try:
        st_dir = os.lstat(lib_dir)
    except OSError as exc:
        raise NixEvalError(f"cannot inspect Nix module library directory {lib_dir}: {exc}") from exc
    if stat.S_ISLNK(st_dir.st_mode) or not stat.S_ISDIR(st_dir.st_mode):
        raise NixEvalError(f"Nix module library directory must be a real directory: {lib_dir}")
    resolved_dir = lib_dir.resolve(strict=True)
    for rel in NIX_MODULE_LIB_FILES:
        target = resolved_dir / rel
        _reject_symlink_components_within(resolved_dir, target)
        resolved = target.resolve(strict=True)
        if not resolved.is_relative_to(resolved_dir):
            raise NixEvalError(f"Nix module library file escapes plugin directory: {rel}")
    return resolved_dir


def _paths_overlap(a: Path, b: Path) -> bool:
    """Return True if resolved paths `a` and `b` are equal or one contains the other."""
    return a == b or a.is_relative_to(b) or b.is_relative_to(a)


def _copy_confined_tree(src_root: Path, dst_root: Path) -> None:
    """Copy a regular-file tree strictly under `src_root` into `dst_root`, refusing symlinks."""
    resolved_src = src_root.resolve(strict=True)
    resolved_dst = dst_root.resolve(strict=False)
    if _paths_overlap(resolved_src, resolved_dst):
        raise NixEvalError(
            f"staging destination {resolved_dst} must not overlap recipe directory {resolved_src}"
        )
    dst_root.mkdir(parents=True, mode=0o700, exist_ok=True)
    os.chmod(dst_root, 0o700)
    stack: list[tuple[Path, Path]] = [(src_root, dst_root)]
    while stack:
        cur_src, cur_dst = stack.pop()
        try:
            entries = sorted(os.listdir(cur_src))
        except OSError as exc:
            raise NixEvalError(f"cannot list recipe directory {cur_src}: {exc}") from exc
        for name in entries:
            src_entry = cur_src / name
            dst_entry = cur_dst / name
            try:
                st = os.lstat(src_entry)
            except OSError as exc:
                raise NixEvalError(f"cannot inspect recipe entry {src_entry}: {exc}") from exc
            if stat.S_ISLNK(st.st_mode):
                raise NixEvalError(
                    f"symlink forbidden inside staged Nix module tree: {src_entry}"
                )
            if stat.S_ISDIR(st.st_mode):
                dst_entry.mkdir(mode=0o700)
                os.chmod(dst_entry, 0o700)
                stack.append((src_entry, dst_entry))
            elif stat.S_ISREG(st.st_mode):
                data = _read_regular_file_nofollow(src_entry)
                dst_entry.write_bytes(data)
            else:
                raise NixEvalError(
                    f"non-regular file forbidden inside staged Nix module tree: {src_entry}"
                )


def _validate_nix_relpath(rel_posix: str) -> str:
    """Ensure a staged relative path is a safe bare Nix relative path literal."""
    parts = rel_posix.split("/")
    if not parts or any(p in ("", ".", "..") or not _NIX_RELPATH_SEGMENT.match(p) for p in parts):
        raise NixEvalError(
            f"Nix module entry relative path {rel_posix!r} contains unsupported path characters"
        )
    return "/".join(parts)


def stage_nix_module_tree(
    module_file: Path | str,
    *,
    recipe_dir: Path | str | None = None,
    output: str = "site",
    staging_root: Path,
) -> tuple[Path, Path]:
    """Stage the in-tree pure-Nix module library and recipe tree into one digested root.

    Keeps `-I` strictly scoped to a single directory (`staging_root`) containing
    only verified non-symlink copies of `plugins/frontends/nix/*.nix` and the
    caller's recipe tree, plus a minimal generated `entry.nix`.
    """
    if output not in NIX_MODULE_OUTPUTS:
        raise NixEvalError(
            f"unknown Nix module output target {output!r} "
            f"(expected one of {sorted(NIX_MODULE_OUTPUTS)})"
        )
    try:
        st_stage = os.lstat(staging_root)
    except OSError as exc:
        raise NixEvalError(f"cannot inspect staging directory {staging_root}: {exc}") from exc
    if stat.S_ISLNK(st_stage.st_mode) or not stat.S_ISDIR(st_stage.st_mode):
        raise NixEvalError(f"staging_root must be a real non-symlink directory: {staging_root}")
    resolved_stage = staging_root.resolve(strict=True)
    if "=" in str(resolved_stage) or ":" in str(resolved_stage):
        raise NixEvalError(
            f"staging directory {resolved_stage} contains '=' or ':' which is forbidden in -I"
        )

    allowed_dir, resolved_file = _resolve_recipe_paths(module_file, recipe_dir=recipe_dir)
    rel_entry = _validate_nix_relpath(resolved_file.relative_to(allowed_dir).as_posix())
    lib_dir = nix_module_lib_dir()
    if _paths_overlap(resolved_stage, allowed_dir):
        raise NixEvalError(
            f"staging_root {resolved_stage} must not overlap recipe directory {allowed_dir}"
        )
    if _paths_overlap(resolved_stage, lib_dir):
        raise NixEvalError(
            f"staging_root {resolved_stage} must not overlap Nix module library directory {lib_dir}"
        )

    lib_dst = resolved_stage / "tendcf-nix"
    lib_dst.mkdir(mode=0o700)
    os.chmod(lib_dst, 0o700)
    for rel in NIX_MODULE_LIB_FILES:
        src = lib_dir / rel
        dst = lib_dst / rel
        dst.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
        os.chmod(dst.parent, 0o700)
        dst.write_bytes(_read_regular_file_nofollow(src))

    recipe_dst = resolved_stage / "recipe"
    _copy_confined_tree(allowed_dir, recipe_dst)

    eval_fn = NIX_MODULE_OUTPUTS[output]
    entry_nix = resolved_stage / "entry.nix"
    entry_nix.write_text(
        "let\n"
        "  tendcf = import ./tendcf-nix/default.nix;\n"
        "in\n"
        f"tendcf.{eval_fn} {{ modules = [ (import ./recipe/{rel_entry}) ]; }}\n",
        encoding="utf-8",
    )
    return resolved_stage, entry_nix


def eval_nix_module_file(
    module_file: Path | str,
    *,
    recipe_dir: Path | str | None = None,
    output: str = "site",
    nix_instantiate: str | os.PathLike[str] | None = None,
    env: Mapping[str, str] | None = None,
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
    exec_path: str | os.PathLike[str] | None = None,
    exec_fd: int | None = None,
    argv_validator: Callable[[list[str], dict[str, str]], None] | None = None,
) -> Any:
    """Evaluate a tendcf Nix module under the restricted evaluation sandbox.

    Stages the verified in-tree pure-Nix module library alongside the recipe
    inside one private `0700` directory and runs `eval_nix_file` with `-I`
    strictly scoped to that single staged tree.
    """
    allowed_dir, _ = _resolve_recipe_paths(module_file, recipe_dir=recipe_dir)
    temp_base = Path(tempfile.gettempdir()).resolve()
    if _paths_overlap(temp_base, allowed_dir):
        raise NixEvalError(
            f"temporary staging directory {temp_base} overlaps recipe directory {allowed_dir}; "
            "place the recipe in its own subdirectory or set TMPDIR outside the recipe tree"
        )
    with tempfile.TemporaryDirectory(prefix="tendcf-nix-mod.") as td:
        os.chmod(td, 0o700)
        staged_root, entry_nix = stage_nix_module_tree(
            module_file,
            recipe_dir=recipe_dir,
            output=output,
            staging_root=Path(td),
        )
        return eval_nix_file(
            entry_nix,
            recipe_dir=staged_root,
            nix_instantiate=nix_instantiate,
            env=env,
            timeout=timeout,
            exec_path=exec_path,
            exec_fd=exec_fd,
            argv_validator=argv_validator,
        )


if __name__ == "__main__" and sys.argv[1:] == [_SUPERVISOR_FLAG]:  # pragma: no cover - runs in the supervisor process
    sys.exit(_supervisor_main())
