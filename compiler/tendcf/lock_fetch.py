"""Opt-in online HTTPS-only `site.lock` network fetcher and Gate 1 provenance verifier.

Implements Step 6c (`docs/architecture/change-process.md` §2 rules 2, 3, 6; §6 gate 1):
  - **Strictly opt-in:** never imported or called by `tendcf compile`,
    `tendcf lock verify`, or `tendcf lock cache-input` (all of which remain
    100% offline).
  - **Pre-fetch Gate 1 enforcement:** rejects non-HTTPS URLs, malformed refs,
    and any `tendcf` pin whose `url` or `ref` disagrees with the site trust root
    BEFORE opening any network connection. For `tendcf`, fetches the exact
    approved `trust_root.tendcf_url`.
  - **Hardened ephemeral bare-repo fetch:** fetches strictly over HTTPS
    (`GIT_ALLOW_PROTOCOL=https`, `protocol.allow=never`,
    `protocol.https.allow=always`, `http.followRedirects=false`,
    `transfer.fsckObjects=true`, `fetch.fsckObjects=true`,
    `core.hooksPath=/dev/null`, `core.symlinks=false`, `submodule.recurse=false`,
    `maintenance.auto=false`, `maintenance.autoDetach=false`, `gc.auto=0`,
    `gc.autoDetach=false`, `fetch.writeCommitGraph=false`,
    `GIT_TERMINAL_PROMPT=0`, `--no-tags`, `--no-replace-objects`, ambient `GIT_*`
    stripped) into a private `0700` temporary bare repository inside a dedicated
    process group (`start_new_session=True`), terminating any lingering same-pgid
    children before reaping the leader (issue #139: observed on Ubuntu 24.04 ARM
    run 46336960638 and reproduced via Git 2.56.1 Trace2 on macOS ARM64 where
    default `git fetch` spawned detached `git maintenance run --auto --detach`)
    and killing the entire process tree on timeout or pack-storage budget breach
    (`MAX_FETCH_REPO_BYTES`). Temporary-directory cleanup preserves any primary
    fetch/verification exception while also reporting cleanup failures.
  - **Gate 1 Rule 3 provenance + descent proof:** verifies offline inside the
    ephemeral bare repo that `locked.rev` exists, is an ancestor of the fetched
    `ref` tip (`git merge-base --is-ancestor`), has `rev^{tree} == locked.tree`,
    and (when `previous_rev` is supplied) whether `locked.rev` descends from
    `previous_rev` (detecting rollbacks / non-descendant moves).
  - **Offline cache promotion:** promotes verified foreign inputs into
    `$XDG_CACHE_HOME/tendcf/inputs/<tree>/` via Step 6b's
    `cache_input_from_local_git_repo`.
"""

from __future__ import annotations

import contextvars
import errno
import hmac
import math
import os
import select
import selectors
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .input_cache import (
    MAX_GIT_STDERR_BYTES,
    InputCacheError,
    VerifiedCachedInput,
    _hash_factory,
    _run_git_bounded,
    _run_git_stdout,
    cache_input_from_local_git_repo,
)
from .lockfile import LockedInput, LockfileError, validate_site_lock_ref
from .trust_root import (
    DEFAULT_TRUST_ROOT,
    SiteTrustRoot,
    canonicalize_git_https_url,
    verify_gate1_tendcf_pin,
)

DEFAULT_FETCH_TIMEOUT = 120.0
MAX_FETCH_STDOUT_BYTES = 256 * 1024
MAX_FETCH_REPO_BYTES = 256 * 1024 * 1024  # 256 MiB bounded pack/object storage
_PINNED_FETCH_LOCAL_REF = "refs/remotes/tendcf/pinned-ref"

_SAFE_FETCH_ENV_PASSTHROUGH = (
    "PATH",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    "CURL_CA_BUNDLE",
    "HTTPS_PROXY",
    "https_proxy",
    "NO_PROXY",
    "no_proxy",
)


_ACTIVE_TEARDOWN_STATE: contextvars.ContextVar[dict[str, Any] | None] = contextvars.ContextVar(
    "_ACTIVE_TEARDOWN_STATE", default=None
)


class LockFetchError(LockfileError):
    """Online `site.lock` fetch or Gate 1 provenance verification failed closed."""

    def __init__(self, message: str, *, teardown_unconfirmed: bool = False) -> None:
        super().__init__(message)
        self.teardown_unconfirmed = teardown_unconfirmed


@dataclass(frozen=True)
class FetchedInputResult:
    """Result of fetching and Gate-1-verifying one pinned `site.lock` input."""

    input_name: str
    namespace: str | None
    url: str
    ref: str
    ref_tip_commit: str
    rev: str
    tree: str
    is_descendant_of_previous: bool | None = None
    verified_cache: VerifiedCachedInput | None = None


def _build_fetch_refspec(ref: str) -> str:
    err = validate_site_lock_ref(ref)
    if err is not None:
        raise LockFetchError(f"invalid locked ref {ref!r}: {err}")
    if ref.startswith("refs/"):
        return f"+{ref}:{_PINNED_FETCH_LOCAL_REF}"
    return f"+refs/heads/{ref}:{_PINNED_FETCH_LOCAL_REF}"


def _online_https_git_env(bare_repo: Path) -> dict[str, str]:
    """Minimal sanitized env for online HTTPS-only git fetch (strips all ambient `GIT_*`)."""
    env: dict[str, str] = {}
    for key in _SAFE_FETCH_ENV_PASSTHROUGH:
        val = os.environ.get(key)
        if val is not None:
            env[key] = val
    env.setdefault("PATH", os.defpath)
    env["GIT_ALLOW_PROTOCOL"] = "https"
    env["GIT_NO_REPLACE_OBJECTS"] = "1"
    env["GIT_TERMINAL_PROMPT"] = "0"
    env["GIT_CONFIG_NOSYSTEM"] = "1"
    env["GIT_CONFIG_GLOBAL"] = os.devnull
    env["GIT_CEILING_DIRECTORIES"] = str(bare_repo.parent)
    return env


_NO_AUTO_MAINTENANCE_GIT_CONFIG = (
    "maintenance.auto=false",
    "maintenance.autoDetach=false",
    "gc.auto=0",
    "gc.autoDetach=false",
    "fetch.writeCommitGraph=false",
)

_EPHEMERAL_REPO_CONFIG_FOOTER = (
    "\n[maintenance]\n"
    "\tauto = false\n"
    "\tautoDetach = false\n"
    "[gc]\n"
    "\tauto = 0\n"
    "\tautoDetach = false\n"
    "[fetch]\n"
    "\twriteCommitGraph = false\n"
)


def _online_https_git_cmd(bare_repo: Path, url: str, refspec: str) -> list[str]:
    """Hardened HTTPS-only `git fetch` argv with no redirects, fsck, hooks, symlinks, tags, or auto-maintenance."""
    cmd = [
        "git",
        "-C",
        str(bare_repo),
        "--no-replace-objects",
        "-c",
        "protocol.allow=never",
        "-c",
        "protocol.https.allow=always",
        "-c",
        "http.followRedirects=false",
        "-c",
        "transfer.fsckObjects=true",
        "-c",
        "fetch.fsckObjects=true",
        "-c",
        f"core.hooksPath={os.devnull}",
        "-c",
        "core.fsmonitor=false",
        "-c",
        "core.symlinks=false",
        "-c",
        "submodule.recurse=false",
    ]
    for cfg in _NO_AUTO_MAINTENANCE_GIT_CONFIG:
        cmd.extend(["-c", cfg])
    cmd.extend(
        [
            "fetch",
            "--no-tags",
            "--no-recurse-submodules",
            "--",
            url,
            refspec,
        ]
    )
    return cmd


def _dir_storage_bytes(root: Path) -> int:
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
                        stack.append(Path(entry.path))
                    else:
                        total += st.st_size
        except OSError:
            continue
    return total


def _select_supervision_backend(label: str) -> str:
    """Choose a non-reaping process supervision primitive or fail closed before spawning."""
    if hasattr(os, "waitid") and hasattr(os, "WNOWAIT"):
        return "waitid"
    if (
        hasattr(select, "kqueue")
        and hasattr(select, "KQ_FILTER_PROC")
        and hasattr(select, "KQ_NOTE_EXIT")
    ):
        return "kqueue"
    raise LockFetchError(
        f"{label}: no non-reaping process supervision primitive (waitid or kqueue) is available"
    )


class _LeaderExitWatcher:
    """Observe leader process exit WITHOUT reaping so its PID/PGID stays pinned."""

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
                        self._exited = True
                        self.pre_exited = True
                    else:
                        raise OSError(res.data, os.strerror(res.data))
                elif res.fflags & select.KQ_NOTE_EXIT:
                    self._exited = True

    def probe(self) -> bool:
        """Return True once the leader has exited (still unreaped); raises ChildProcessError on ECHILD."""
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
    """Independently check OS process table on Darwin when `killpg` raises EPERM.

    Darwin returns EPERM when signaling a process group whose only remaining member
    is an unreaped zombie leader. Unlike pipe EOF, inspecting the process group via
    `/bin/ps` detects live helpers even if they closed all inherited descriptors
    (`close_fds=True`). Requires rc == 0, empty stderr, and at least one row
    authoritatively identifying `pid` as a zombie (`Z`); any error, diagnostic,
    empty output, or non-zombie member fails closed (False).
    """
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
        row_stat = parts[1]
        if row_pid != pid or not row_stat.startswith("Z"):
            return False
    return True


def _signal_process_group(pid: int, *, label: str) -> None:
    """Send SIGKILL to owned process group `pid`; fail closed on unconfirmed signal errors."""
    try:
        os.killpg(pid, signal.SIGKILL)
    except ProcessLookupError:
        return
    except PermissionError as exc:
        if sys.platform == "darwin" and _darwin_pgid_has_only_zombie_leader(pid):
            return
        raise LockFetchError(
            f"{label}: failed to terminate process group {pid} ({exc}); teardown unconfirmed",
            teardown_unconfirmed=True,
        ) from exc
    except OSError as exc:
        raise LockFetchError(
            f"{label}: failed to terminate process group {pid} ({exc}); teardown unconfirmed",
            teardown_unconfirmed=True,
        ) from exc


def _reap_owned_child(
    proc: subprocess.Popen[bytes], *, label: str, nonblocking: bool = False
) -> int:
    """Reap `proc` directly via `os.waitpid` so ECHILD fails closed instead of returning 0."""
    flags = os.WNOHANG if nonblocking else 0
    try:
        waited_pid, status = os.waitpid(proc.pid, flags)
    except ChildProcessError as exc:
        raise LockFetchError(
            f"{label}: lost child process ownership during reap (ECHILD for pid {proc.pid})",
            teardown_unconfirmed=True,
        ) from exc
    if waited_pid == 0:
        raise LockFetchError(
            f"{label}: child pid {proc.pid} was not reapable after exit notification",
            teardown_unconfirmed=True,
        )
    rc = os.waitstatus_to_exitcode(status)
    proc.returncode = rc
    return rc


def _abort_process_group(
    proc: subprocess.Popen[bytes],
    sel: selectors.BaseSelector | None,
    *,
    sentinel_r: int,
    sentinel_eof: bool = False,
    label: str,
    teardown_timeout: float = 5.0,
) -> tuple[bool, str | None]:
    """Terminate an owned process group and wait for leader reap + sentinel EOF.

    Works even if `sel` was never created or only partially registered (partial setup
    failure). Always checks `sentinel_r` EOF independently of selector registration
    and distinguishes read `OSError` from genuine EOF (`b""`).
    Returns `(unconfirmed, reason)` where `unconfirmed` is True whenever teardown
    could not be verified (e.g. killpg failure, ECHILD, read error, or helper still holding pipes).
    """
    unconfirmed = False
    reason: str | None = None
    deadline = time.monotonic() + teardown_timeout

    if proc.returncode is None:
        try:
            _signal_process_group(proc.pid, label=label)
        except LockFetchError as exc:
            unconfirmed = True
            reason = str(exc)

        # Wait up to deadline for leader reap without falling back to Popen._try_wait's ECHILD->0.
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

    # Drain any descriptors that were registered on `sel` without treating OSError as clean EOF.
    if sel is not None:
        while sel.get_map():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                unconfirmed = True
                reason = reason or "helper process(es) kept inherited pipes open after SIGKILL"
                break
            events = sel.select(timeout=min(remaining, 0.05))
            for key, _ in events:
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

    # Unconditionally confirm sentinel_r EOF independently of selector registration progress (R3 M4).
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


def _run_bounded_process(
    cmd: list[str],
    *,
    env: dict[str, str],
    timeout: float,
    label: str,
    max_stdout_bytes: int = MAX_FETCH_STDOUT_BYTES,
    max_stderr_bytes: int = MAX_GIT_STDERR_BYTES,
    watch_dir: Path | None = None,
    max_watch_bytes: int | None = None,
    teardown_state: dict[str, Any] | None = None,
) -> tuple[int, bytes, bytes]:
    """Run subprocess in its own process group with bounded diagnostics, timeout, and pack storage."""
    if hasattr(signal, "SIGCHLD"):
        sigchld_handler = signal.getsignal(signal.SIGCHLD)
        if sigchld_handler != signal.SIG_DFL:
            raise LockFetchError(
                f"{label}: SIGCHLD handler is not SIG_DFL ({sigchld_handler!r}); "
                "cannot guarantee exclusive child process ownership"
            )
    backend = _select_supervision_backend(label)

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
        raise LockFetchError(f"{label}: failed to launch git: {exc}") from exc
    finally:
        # Single closing site for parent's write end (prevents double-close in multithreaded callers).
        os.close(sentinel_w)

    out_chunks: list[bytes] = []
    err_chunks: list[bytes] = []
    out_bytes = 0
    err_bytes = 0
    sel: selectors.BaseSelector | None = None
    watcher: _LeaderExitWatcher | None = None
    ownership_lost = False
    teardown_handled = False
    sentinel_eof = False

    def _active_teardown_state() -> dict[str, Any] | None:
        return teardown_state if teardown_state is not None else _ACTIVE_TEARDOWN_STATE.get()

    def _mark_unconfirmed(reason: str) -> None:
        active = _active_teardown_state()
        if active is not None:
            active["unconfirmed"] = True
            active["reason"] = active.get("reason") or reason

    def _run_conservative_abort(default_reason: str) -> tuple[bool, str | None]:
        """Mark retention conservatively BEFORE abort; clear only on confirmed completion (R3 M3)."""
        active = _active_teardown_state()
        previously_unconfirmed = bool(active.get("unconfirmed")) if active is not None else False
        previous_reason = active.get("reason") if active is not None else None
        if active is not None:
            active["unconfirmed"] = True
            active["reason"] = previous_reason or default_reason
        try:
            unconfirmed, reason = _abort_process_group(
                proc,
                sel,
                sentinel_r=sentinel_r,
                sentinel_eof=sentinel_eof,
                label=label,
            )
        except Exception as abort_exc:
            abort_reason = f"abort failed ({type(abort_exc).__name__}: {abort_exc})"
            if active is not None:
                active["unconfirmed"] = True
                active["reason"] = previous_reason or abort_reason
            return True, abort_reason
        if unconfirmed:
            if active is not None:
                active["unconfirmed"] = True
                active["reason"] = previous_reason or reason or default_reason
            return True, reason or default_reason
        if active is not None and not previously_unconfirmed:
            active["unconfirmed"] = False
            active["reason"] = None
        return False, None

    def _drain_ready(events: list[tuple[selectors.SelectorKey, int]]) -> None:
        """Bounded single-read drain per ready FD so continuous writers cannot starve supervision."""
        nonlocal out_bytes, err_bytes, sentinel_eof
        assert sel is not None
        for key, _ in events:
            tag = key.data
            try:
                chunk = os.read(key.fd, 65536)
            except BlockingIOError:
                continue
            if not chunk:
                if tag == "sentinel":
                    sentinel_eof = True
                sel.unregister(key.fileobj)
                continue
            if tag == "out":
                if out_bytes < max_stdout_bytes:
                    take = chunk[: max_stdout_bytes - out_bytes]
                    out_chunks.append(take)
                    out_bytes += len(take)
            elif tag == "err":
                if err_bytes < max_stderr_bytes:
                    take = chunk[: max_stderr_bytes - err_bytes]
                    err_chunks.append(take)
                    err_bytes += len(take)

    # Guard immediately after successful spawn so setup failures still terminate/reap proc and close FDs.
    try:
        assert proc.stdout is not None and proc.stderr is not None
        os.set_blocking(proc.stdout.fileno(), False)
        os.set_blocking(proc.stderr.fileno(), False)
        sel = selectors.DefaultSelector()
        sel.register(proc.stdout, selectors.EVENT_READ, "out")
        sel.register(proc.stderr, selectors.EVENT_READ, "err")
        sel.register(sentinel_r, selectors.EVENT_READ, "sentinel")

        watcher = _LeaderExitWatcher(proc.pid, backend)
        leader_exited = False
        while not leader_exited:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                teardown_handled = True
                unconfirmed, _reason = _run_conservative_abort("unconfirmed teardown after timeout")
                raise LockFetchError(
                    f"{label}: timed out after {timeout}s",
                    teardown_unconfirmed=unconfirmed,
                )
            if watch_dir is not None and max_watch_bytes is not None:
                used = _dir_storage_bytes(watch_dir)
                if used > max_watch_bytes:
                    teardown_handled = True
                    unconfirmed, _reason = _run_conservative_abort(
                        "unconfirmed teardown after storage cap breach"
                    )
                    raise LockFetchError(
                        f"{label}: fetched pack/object storage ({used} bytes) exceeded "
                        f"limit ({max_watch_bytes} bytes)",
                        teardown_unconfirmed=unconfirmed,
                    )
            if sel.get_map():
                events = sel.select(timeout=min(remaining, 0.05))
                _drain_ready(events)
            else:
                time.sleep(min(remaining, 0.01))
            try:
                leader_exited = watcher.probe()
            except ChildProcessError as exc:
                ownership_lost = True
                teardown_handled = True
                _mark_unconfirmed(f"lost child process ownership (ECHILD for pid {proc.pid})")
                raise LockFetchError(
                    f"{label}: lost child process ownership (ECHILD for pid {proc.pid}); "
                    "refusing to signal or accept unverified status",
                    teardown_unconfirmed=True,
                ) from exc

        # On kqueue pre_exited (leader exited before EV_ADD), PGID ownership cannot be
        # verified for signaling; never signal. Only accept clean teardown if Darwin's
        # OS process table authoritatively confirms ONLY our zombie leader remains (R3 M2).
        if watcher.pre_exited:
            teardown_handled = True
            zombie_only = _darwin_pgid_has_only_zombie_leader(proc.pid)
            if not zombie_only:
                _mark_unconfirmed(
                    f"pre-exited kqueue child pid {proc.pid} could not confirm process-group teardown"
                )
                try:
                    waited_pid, status = os.waitpid(proc.pid, os.WNOHANG)
                    if waited_pid == proc.pid:
                        proc.returncode = os.waitstatus_to_exitcode(status)
                except ChildProcessError:
                    ownership_lost = True
                raise LockFetchError(
                    f"{label}: leader exited before kqueue attachment and process-group teardown "
                    "could not be positively confirmed; teardown unconfirmed",
                    teardown_unconfirmed=True,
                )
            rc = _reap_owned_child(proc, label=label, nonblocking=True)
            teardown_deadline = time.monotonic() + min(max(deadline - time.monotonic(), 0.25), 2.0)
            while sel.get_map():
                teardown_rem = teardown_deadline - time.monotonic()
                if teardown_rem <= 0:
                    _mark_unconfirmed(
                        f"inherited pipes remained open after pre-exited kqueue child pid {proc.pid}"
                    )
                    raise LockFetchError(
                        f"{label}: inherited pipes remained open after leader exit without "
                        "confirmed process-group ownership; teardown unconfirmed",
                        teardown_unconfirmed=True,
                    )
                _drain_ready(sel.select(timeout=min(teardown_rem, 0.05)))
        else:
            # One bounded read pass before signaling so normal fast output is collected without starving killpg.
            if sel.get_map():
                _drain_ready(sel.select(timeout=0))

            # Re-verify unreaped child ownership immediately before signaling on waitid (R3 H1).
            if backend == "waitid":
                try:
                    pre_sig_si = os.waitid(
                        os.P_PID, proc.pid, os.WEXITED | os.WNOWAIT | os.WNOHANG
                    )
                except ChildProcessError as exc:
                    ownership_lost = True
                    teardown_handled = True
                    _mark_unconfirmed(
                        f"lost child process ownership before signaling (ECHILD for pid {proc.pid})"
                    )
                    raise LockFetchError(
                        f"{label}: lost child process ownership before signaling "
                        f"(ECHILD for pid {proc.pid}); refusing to signal",
                        teardown_unconfirmed=True,
                    ) from exc
                if pre_sig_si is None:
                    teardown_handled = True
                    _mark_unconfirmed(
                        f"child pid {proc.pid} no longer reported exited before signaling"
                    )
                    raise LockFetchError(
                        f"{label}: child pid {proc.pid} exit state vanished before signaling; "
                        "teardown unconfirmed",
                        teardown_unconfirmed=True,
                    )

            try:
                _signal_process_group(proc.pid, label=label)
            except LockFetchError as sig_exc:
                teardown_handled = True
                _mark_unconfirmed(str(sig_exc))
                # Reap the already-exited leader non-blockingly so it doesn't leak as a zombie,
                # while keeping teardown_unconfirmed=True so callers do not delete live storage.
                try:
                    waited_pid, status = os.waitpid(proc.pid, os.WNOHANG)
                    if waited_pid == proc.pid:
                        proc.returncode = os.waitstatus_to_exitcode(status)
                except ChildProcessError:
                    pass
                raise

            # Bounded drain of remaining buffered stdout/stderr AND wait for sentinel EOF confirming helper exit.
            teardown_deadline = time.monotonic() + min(max(deadline - time.monotonic(), 1.0), 5.0)
            while sel.get_map():
                teardown_rem = teardown_deadline - time.monotonic()
                if teardown_rem <= 0:
                    teardown_handled = True
                    _mark_unconfirmed("helper process(es) did not terminate after SIGKILL")
                    try:
                        waited_pid, status = os.waitpid(proc.pid, os.WNOHANG)
                        if waited_pid == proc.pid:
                            proc.returncode = os.waitstatus_to_exitcode(status)
                    except ChildProcessError:
                        pass
                    raise LockFetchError(
                        f"{label}: helper process(es) did not terminate after SIGKILL; teardown unconfirmed",
                        teardown_unconfirmed=True,
                    )
                _drain_ready(sel.select(timeout=min(teardown_rem, 0.05)))

            # Mark teardown_handled BEFORE reaping so a direct-reap ECHILD never triggers a second killpg!
            teardown_handled = True
            try:
                rc = _reap_owned_child(proc, label=label, nonblocking=False)
            except LockFetchError as reap_exc:
                ownership_lost = True
                if reap_exc.teardown_unconfirmed:
                    _mark_unconfirmed(str(reap_exc))
                raise

        if watch_dir is not None and max_watch_bytes is not None:
            used = _dir_storage_bytes(watch_dir)
            if used > max_watch_bytes:
                raise LockFetchError(
                    f"{label}: fetched pack/object storage ({used} bytes) exceeded "
                    f"limit ({max_watch_bytes} bytes)"
                )
        return rc, b"".join(out_chunks), b"".join(err_chunks)
    except BaseException:
        if not ownership_lost and not teardown_handled and proc.returncode is None:
            _run_conservative_abort("unconfirmed teardown during abort")
        raise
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


def _init_ephemeral_bare_repo(bare_repo: Path, *, hash_len: int, timeout: float) -> None:
    cmd = ["git"]
    for cfg in _NO_AUTO_MAINTENANCE_GIT_CONFIG:
        cmd.extend(["-c", cfg])
    cmd.extend(["init", "--bare", "--template="])
    if hash_len == 64:
        cmd.append("--object-format=sha256")
    cmd.append(str(bare_repo))
    env = {
        "PATH": os.environ.get("PATH", os.defpath),
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_CEILING_DIRECTORIES": str(bare_repo.parent),
    }
    rc, out, err = _run_bounded_process(
        cmd, env=env, timeout=min(timeout, 30.0), label=f"init bare repo {bare_repo}"
    )
    if rc != 0:
        detail = (err or out).decode("utf-8", errors="replace").strip()
        raise LockFetchError(f"cannot initialize ephemeral bare git repo: {detail}")
    # Also persist the no-auto-maintenance settings in the ephemeral bare repo's
    # local config so no subsequent git subcommand can spawn detached maintenance.
    with (bare_repo / "config").open("a", encoding="utf-8") as cfg_fp:
        cfg_fp.write(_EPHEMERAL_REPO_CONFIG_FOOTER)


def _cleanup_ephemeral_dir(path: Path) -> None:
    """Remove the ephemeral fetch directory tree."""
    shutil.rmtree(path)


def _run_https_fetch(
    bare_repo: Path,
    url: str,
    refspec: str,
    *,
    timeout: float,
    label: str,
    max_repo_bytes: int = MAX_FETCH_REPO_BYTES,
) -> None:
    env = _online_https_git_env(bare_repo)
    cmd = _online_https_git_cmd(bare_repo, url, refspec)
    rc, out, err = _run_bounded_process(
        cmd,
        env=env,
        timeout=timeout,
        label=label,
        watch_dir=bare_repo,
        max_watch_bytes=max_repo_bytes,
    )
    if rc != 0:
        detail = (err or out).decode("utf-8", errors="replace").strip()
        raise LockFetchError(f"{label}: git fetch failed (exit {rc}): {detail}")


def fetch_locked_input_from_remote(
    locked: LockedInput,
    input_cache_dir: Path,
    *,
    trust_root: SiteTrustRoot = DEFAULT_TRUST_ROOT,
    previous_rev: str | None = None,
    site_root: Path | None = None,
    site_root_fd: int | None = None,
    timeout: float = DEFAULT_FETCH_TIMEOUT,
    max_repo_bytes: int = MAX_FETCH_REPO_BYTES,
) -> FetchedInputResult:
    """Fetch `locked` strictly over HTTPS (no redirects), verify Gate 1 rules & descent, and cache foreign trees."""
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or not math.isfinite(timeout) or timeout <= 0:
        raise LockFetchError(f"timeout must be a positive finite number, got {timeout!r}")

    _hash_factory(locked.rev)
    _hash_factory(locked.tree)
    if len(locked.rev) != len(locked.tree):
        raise LockFetchError(f"pinned input {locked.name!r}: rev/tree hash length mismatch")
    if previous_rev is not None:
        _hash_factory(previous_rev)

    canonicalize_git_https_url(locked.url)
    refspec = _build_fetch_refspec(locked.ref)

    fetch_url = locked.url
    if locked.name == "tendcf":
        verify_gate1_tendcf_pin(locked, trust_root)
        # Always contact the exact approved endpoint declared by the site trust root.
        fetch_url = trust_root.tendcf_url

    td_path = Path(tempfile.mkdtemp(prefix="tendcf-fetch-"))
    primary_exc: BaseException | None = None
    result: FetchedInputResult | None = None
    teardown_state: dict[str, Any] = {"unconfirmed": False, "reason": None}
    teardown_token = _ACTIVE_TEARDOWN_STATE.set(teardown_state)
    try:
        os.chmod(td_path, 0o700)
        bare_repo = td_path / "repo.git"
        _init_ephemeral_bare_repo(bare_repo, hash_len=len(locked.rev), timeout=timeout)

        label = f"fetch pinned input {locked.name!r} ({fetch_url} ref {locked.ref!r})"
        _run_https_fetch(
            bare_repo,
            fetch_url,
            refspec,
            timeout=timeout,
            label=label,
            max_repo_bytes=max_repo_bytes,
        )

        # Strictly offline verification inside bare_repo from here on.
        try:
            ref_tip_commit = _run_git_stdout(
                bare_repo,
                ["rev-parse", "--verify", "--end-of-options", f"{_PINNED_FETCH_LOCAL_REF}^{{commit}}"],
                label=f"resolve fetched ref tip for {locked.name!r}",
            )
            actual_rev = _run_git_stdout(
                bare_repo,
                ["rev-parse", "--verify", "--end-of-options", f"{locked.rev}^{{commit}}"],
                label=f"verify fetched commit {locked.rev}",
            )
        except InputCacheError as exc:
            raise LockFetchError(
                f"Gate 1 REFUSED: pinned input {locked.name!r}: commit {locked.rev} not reachable "
                f"from fetched ref {locked.ref!r} at {fetch_url}: {exc}"
            ) from exc

        if not hmac.compare_digest(actual_rev, locked.rev):
            raise LockFetchError(
                f"Gate 1 REFUSED: pinned input {locked.name!r}: resolved commit {actual_rev} "
                f"!= locked.rev {locked.rev}"
            )

        rc, out, err = _run_git_bounded(
            bare_repo,
            ["merge-base", "--is-ancestor", "--", locked.rev, ref_tip_commit],
            label=f"Gate 1 ancestry check for {locked.name!r}",
        )
        if rc == 1:
            raise LockFetchError(
                f"Gate 1 REFUSED: pinned input {locked.name!r}: rev {locked.rev} is NOT an "
                f"ancestor of fetched ref {locked.ref!r} ({ref_tip_commit}) at {fetch_url} "
                "(change-process.md §2 rule 3)"
            )
        if rc != 0:
            detail = (err or out).decode("utf-8", errors="replace").strip()
            raise LockFetchError(
                f"Gate 1 REFUSED: git merge-base failed for {locked.name!r} (exit {rc}): {detail}"
            )

        try:
            actual_tree = _run_git_stdout(
                bare_repo,
                ["rev-parse", "--verify", "--end-of-options", f"{locked.rev}^{{tree}}"],
                label=f"verify tree of {locked.rev}",
            )
        except InputCacheError as exc:
            raise LockFetchError(
                f"Gate 1 REFUSED: cannot inspect tree of {locked.rev} for {locked.name!r}: {exc}"
            ) from exc

        if not hmac.compare_digest(actual_tree, locked.tree):
            raise LockFetchError(
                f"Gate 1 REFUSED: pinned input {locked.name!r}: commit {locked.rev} has tree "
                f"{actual_tree}, expected {locked.tree}"
            )

        # Descent check against previous release pin (detects rollbacks / non-descendant moves).
        # Distinguish exit 0 (proven descendant), exit 1 (proven non-descendant), and exit >= 2
        # (git error or missing old object -> unresolved None, never silently mapped to False!).
        is_descendant: bool | None = None
        if previous_rev is not None:
            if hmac.compare_digest(previous_rev, locked.rev):
                is_descendant = True
            else:
                rc_desc, _out_d, _err_d = _run_git_bounded(
                    bare_repo,
                    ["merge-base", "--is-ancestor", "--", previous_rev, locked.rev],
                    label=f"Gate 1 descent check for {locked.name!r}",
                )
                if rc_desc == 0:
                    is_descendant = True
                elif rc_desc == 1:
                    is_descendant = False
                else:
                    is_descendant = None

        verified_cache: VerifiedCachedInput | None = None
        if locked.namespace is not None:
            verified_cache = cache_input_from_local_git_repo(
                bare_repo,
                locked,
                input_cache_dir,
                verify_ref=False,
                site_root=site_root,
                site_root_fd=site_root_fd,
            )

        result = FetchedInputResult(
            input_name=locked.name,
            namespace=locked.namespace,
            url=fetch_url,
            ref=locked.ref,
            ref_tip_commit=ref_tip_commit,
            rev=locked.rev,
            tree=locked.tree,
            is_descendant_of_previous=is_descendant,
            verified_cache=verified_cache,
        )
    except BaseException as exc:
        primary_exc = exc
        raise
    finally:
        _ACTIVE_TEARDOWN_STATE.reset(teardown_token)
        unconfirmed = bool(teardown_state.get("unconfirmed")) or (
            isinstance(primary_exc, LockFetchError) and primary_exc.teardown_unconfirmed
        )
        if unconfirmed:
            # Do not delete temporary storage when child/helper teardown could not be confirmed.
            reason = teardown_state.get("reason") or (
                str(primary_exc) if primary_exc is not None else "unconfirmed child teardown"
            )
            if primary_exc is not None and not isinstance(primary_exc, Exception):
                primary_exc.add_note(
                    f"temporary fetch directory {td_path} was retained because child process "
                    f"teardown could not be confirmed ({reason})"
                )
            else:
                raise LockFetchError(
                    f"{primary_exc or reason}; temporary fetch directory {td_path} was retained "
                    "because child process teardown could not be confirmed",
                    teardown_unconfirmed=True,
                ) from primary_exc
        else:
            cleanup_exc: OSError | None = None
            try:
                _cleanup_ephemeral_dir(td_path)
            except OSError as exc:
                cleanup_exc = exc
            if cleanup_exc is not None:
                if primary_exc is None:
                    raise LockFetchError(
                        f"fetch and verification of {locked.name!r} succeeded, "
                        f"but temporary fetch directory cleanup failed: {cleanup_exc}"
                    ) from cleanup_exc
                if isinstance(primary_exc, LockfileError):
                    raise type(primary_exc)(
                        f"{primary_exc}; additionally, temporary fetch directory "
                        f"cleanup failed: {cleanup_exc}"
                    ) from primary_exc
                if isinstance(primary_exc, Exception):
                    raise LockFetchError(
                        f"fetch failed ({type(primary_exc).__name__}: {primary_exc}); "
                        f"additionally, temporary fetch directory cleanup failed: {cleanup_exc}"
                    ) from primary_exc
                # Non-Exception BaseException (e.g. KeyboardInterrupt): keep cancellation semantics
                # while attaching the cleanup diagnostic and retained temporary path.
                primary_exc.add_note(
                    f"additionally, temporary fetch directory {td_path} cleanup failed: {cleanup_exc}"
                )
    assert result is not None
    return result
