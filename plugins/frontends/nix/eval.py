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
"""

from __future__ import annotations

import json
import math
import os
import selectors
import shutil
import signal
import stat
import subprocess
import tempfile
import threading
import time
from collections.abc import Iterator, Mapping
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
_WAIT_SLICE_SECONDS = 0.1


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


@contextmanager
def _exclusive_child_reaping() -> Iterator[None]:
    """Keep `SIGCHLD` at `SIG_DFL` while the child runs, so only `Popen` reaps it.

    Same rule as `compiler/tendcf/_probe_supervisor.py`: the disposition is set,
    never assumed. An inherited `SIGCHLD=SIG_IGN` makes the kernel discard the
    child's status (`Popen.wait` then reports exit 0 after `ECHILD`), and a
    caller `SIGCHLD` reaper can steal it the same way; either also leaves the
    process-group id free for reuse while `returncode` is still `None`. A
    caller handler is restored afterwards and nudged once, so it can collect
    any of its own children that exited meanwhile. Off the main thread the
    disposition cannot be changed, so an ignored `SIGCHLD` fails closed.
    """
    chld = getattr(signal, "SIGCHLD", None)
    if chld is None:
        yield
        return
    if threading.current_thread() is not threading.main_thread():
        if signal.getsignal(chld) == signal.SIG_IGN:
            raise NixEvalError(
                "SIGCHLD is ignored and cannot be reset off the main thread", code="nix_eval_failed"
            )
        yield
        return
    previous = signal.getsignal(chld)
    if previous == signal.SIG_DFL:
        yield
        return
    signal.signal(chld, signal.SIG_DFL)
    try:
        yield
    finally:
        signal.signal(chld, previous if previous is not None else signal.SIG_DFL)
        if callable(previous):
            signal.raise_signal(chld)


def _run_nix(argv: list[str], env: Mapping[str, str], cwd: str, timeout: float) -> bytearray:
    """Drain both POSIX pipes under one deadline, retaining only bounded stdout.

    A `SIGTERM`/`SIGHUP` delivered to the caller makes the loop kill the child's
    process group (the child sits in its own session). Once the handlers are
    restored, on every exit path (success, `NixEvalError`, interruption), every
    recorded signal is passed on, in arrival order, to the caller's own
    disposition; if that does not terminate the process, an interrupted
    evaluation still fails closed with `nix_eval_interrupted`.
    """
    guard = _CallerSignalGuard()
    try:
        try:
            with _exclusive_child_reaping(), guard.installed():
                return _run_nix_guarded(argv, env, cwd, timeout, guard)
        finally:
            _replay_signals(guard, list(guard.received))
    except _CallerSignal as caught:
        raise NixEvalError(
            f"nix-instantiate interrupted by signal {caught.signum}", code="nix_eval_interrupted"
        ) from None


def _run_nix_guarded(
    argv: list[str], env: Mapping[str, str], cwd: str, timeout: float, guard: _CallerSignalGuard
) -> bytearray:
    deadline = time.monotonic() + timeout
    stdout = bytearray()
    sizes = {"stdout": 0, "stderr": 0}
    guard.check()  # already signalled: do not spawn a child
    try:
        with subprocess.Popen(
            argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            env=env, cwd=cwd, start_new_session=True,
        ) as proc:
            try:
                with selectors.DefaultSelector() as selector:
                    selector.register(proc.stdout, selectors.EVENT_READ, ("stdout", MAX_STDOUT_BYTES))
                    selector.register(proc.stderr, selectors.EVENT_READ, ("stderr", MAX_STDERR_BYTES))
                    open_streams = 2
                    if guard.wake_fd is not None:
                        selector.register(guard.wake_fd, selectors.EVENT_READ, ("wake", 0))
                    guard.check()  # delivered between spawn and here
                    while open_streams:
                        remaining = deadline - time.monotonic()
                        if remaining <= 0:
                            raise subprocess.TimeoutExpired(argv, timeout)
                        for key, _ in selector.select(remaining):
                            stream, limit = key.data
                            if stream == "wake":
                                guard.drain_wake()
                                continue
                            chunk = os.read(key.fd, min(64 * 1024, limit - sizes[stream] + 1))
                            if not chunk:
                                selector.unregister(key.fileobj)
                                open_streams -= 1
                                continue
                            sizes[stream] += len(chunk)
                            if sizes[stream] > limit:
                                raise NixEvalError(
                                    f"nix-instantiate exceeded its {stream} limit of {limit} bytes",
                                    code="nix_eval_output_limit",
                                )
                            if stream == "stdout":
                                stdout.extend(chunk)
                        guard.check()
                # Pipes are closed. Wait in short slices so a caller signal is seen
                # promptly; the signal handler never reaps or signals the child.
                while True:
                    guard.check()
                    remaining = max(0.0, deadline - time.monotonic())
                    wait_for = min(remaining, _WAIT_SLICE_SECONDS) if guard.wake_fd is not None else remaining
                    try:
                        returncode = proc.wait(timeout=wait_for)
                        break
                    except subprocess.TimeoutExpired:
                        if deadline - time.monotonic() <= 0:
                            raise
            finally:
                # The leader may already have exited while descendants hold
                # the pipes. Check without polling so its PID stays reserved
                # until Popen reaps it; this is the only place the group is
                # signalled, so no reap can interleave with it. XNU `killpg`
                # can return EPERM when only zombies remain in the group; that
                # must never replace the timeout / output-limit / interrupt
                # error already in flight.
                if proc.returncode is None:
                    with suppress(ProcessLookupError, PermissionError):
                        os.killpg(proc.pid, signal.SIGKILL)
    except subprocess.TimeoutExpired:
        raise NixEvalError(
            f"nix-instantiate timed out after {timeout}s", code="nix_eval_timeout"
        ) from None
    except OSError as exc:
        raise NixEvalError("failed to run nix-instantiate", code="nix_eval_failed") from exc
    guard.check()
    if returncode != 0:
        raise NixEvalError(
            f"nix-instantiate exited {returncode}", code="nix_eval_failed", returncode=returncode
        )
    return stdout


def eval_nix_file(
    file_path: Path | str,
    *,
    recipe_dir: Path | str | None = None,
    nix_instantiate: str | os.PathLike[str] | None = None,
    env: Mapping[str, str] | None = None,
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
) -> Any:
    """Return parsed JSON from restricted Nix. `env` supplies only the executable search PATH."""
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or not math.isfinite(timeout) or timeout <= 0:
        raise NixEvalError(f"timeout must be a positive finite number, got {timeout!r}")

    exe = _nix_executable(nix_instantiate, env)

    allowed_dir, resolved_file = _resolve_recipe_paths(file_path, recipe_dir=recipe_dir)

    with tempfile.TemporaryDirectory(prefix="tendcf-nix-conf.") as td:
        empty_dir = Path(td) / "conf.d"
        empty_dir.mkdir()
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
        stdout = _run_nix(argv, run_env, td, timeout)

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
