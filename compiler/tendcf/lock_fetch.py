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
    stripped) into a private `0700` temporary bare repository supervised by a
    dedicated single-threaded `python3 -I -S _fetch_supervisor.py` helper
    (`SIGCHLD = SIG_DFL`, exclusive process-group ownership, zero host-process
    `killpg` calls, issue #139: observed on Ubuntu 24.04 ARM run 46336960638 and
    reproduced via Git 2.56.1 Trace2 on macOS ARM64 where default `git fetch`
    spawned detached `git maintenance run --auto --detach`). Temporary-directory
    cleanup retains storage if teardown is not explicitly confirmed and
    preserves any primary fetch/verification exception while also reporting
    cleanup failures.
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
import hmac
import json
import math
import os
import select
import selectors
import shutil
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


_SUPERVISOR_SCRIPT = Path(__file__).with_name("_fetch_supervisor.py")
_MAX_SUPERVISOR_STATUS_BYTES = 64 * 1024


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
    """Run subprocess under a dedicated single-owner supervisor (`_fetch_supervisor.py`).

    Because the Git child is parented exclusively by the fresh single-threaded
    `SIGCHLD = SIG_DFL` supervisor process, no thread or signal handler in the
    caller process can race `waitpid()` against process-group signaling. The
    caller never invokes `os.killpg()` directly and defaults to unconfirmed
    teardown unless the supervisor explicitly reports `teardown_confirmed: true`.
    """
    active = teardown_state if teardown_state is not None else _ACTIVE_TEARDOWN_STATE.get()
    previously_unconfirmed = bool(active.get("unconfirmed")) if active is not None else False
    previous_reason = active.get("reason") if active is not None else None

    def _set_unconfirmed(reason: str) -> None:
        if active is not None:
            active["unconfirmed"] = True
            active["reason"] = previous_reason or reason

    def _clear_unconfirmed_if_safe() -> None:
        if active is not None and not previously_unconfirmed:
            active["unconfirmed"] = False
            active["reason"] = None

    # Conservative default: mark unconfirmed before spawning, clear only on explicit confirmation.
    _set_unconfirmed("supervised child teardown not yet confirmed")

    status_r_fd: int | None = None
    status_w_fd: int | None = None
    sup: subprocess.Popen[bytes] | None = None
    sel: selectors.BaseSelector | None = None

    out_chunks: list[bytes] = []
    err_chunks: list[bytes] = []
    status_chunks: list[bytes] = []
    out_bytes = 0
    err_bytes = 0
    status_bytes = 0
    status_eof = False
    sup_teardown_confirmed = False
    outer_deadline = time.monotonic() + timeout + 10.0

    def _close_status_w() -> None:
        nonlocal status_w_fd
        if status_w_fd is not None:
            fd = status_w_fd
            status_w_fd = None
            os.close(fd)

    def _close_status_r() -> None:
        nonlocal status_r_fd
        if status_r_fd is not None:
            fd = status_r_fd
            status_r_fd = None
            os.close(fd)

    def _close_sup_stdin() -> None:
        if sup is not None and sup.stdin is not None and not sup.stdin.closed:
            try:
                sup.stdin.close()
            except OSError:
                pass

    def _close_sup_diag_pipes() -> None:
        """Unregister and close supervisor stdout/stderr so backpressured pipes cannot stall cancel."""
        if sup is None:
            return
        for pipe in (sup.stdout, sup.stderr):
            if pipe is None:
                continue
            if sel is not None:
                try:
                    sel.unregister(pipe)
                except Exception:
                    pass
            if not pipe.closed:
                try:
                    pipe.close()
                except OSError:
                    pass

    def _drain_status_on_cancel(wait_s: float = 5.0) -> dict[str, Any] | None:
        """Close supervisor stdin and diagnostic pipes, escalate via SIGTERM if delayed, and read status."""
        nonlocal status_bytes, status_eof
        _close_sup_stdin()
        _close_sup_diag_pipes()
        if status_r_fd is None:
            return None
        now = time.monotonic()
        cancel_deadline = now + wait_s
        term_at = now + min(wait_s / 3.0, 1.0)
        term_sent = False
        while not status_eof:
            now = time.monotonic()
            rem = cancel_deadline - now
            if rem <= 0:
                break
            if not term_sent and now >= term_at and sup is not None and sup.poll() is None:
                term_sent = True
                try:
                    sup.terminate()
                except OSError:
                    pass
            try:
                ready, _, _ = select.select([status_r_fd], [], [], min(rem, 0.05))
            except Exception:
                break
            if not ready:
                continue
            try:
                chunk = os.read(status_r_fd, 65536)
            except BlockingIOError:
                continue
            except OSError:
                break
            if not chunk:
                status_eof = True
                break
            if status_bytes < _MAX_SUPERVISOR_STATUS_BYTES:
                take = chunk[: _MAX_SUPERVISOR_STATUS_BYTES - status_bytes]
                status_chunks.append(take)
                status_bytes += len(take)
        raw = b"".join(status_chunks).strip()
        if not raw:
            return None
        try:
            parsed = json.loads(raw.decode("utf-8"))
        except Exception:
            return None
        return parsed if isinstance(parsed, dict) else None

    def _drain_ready(events: list[tuple[selectors.SelectorKey, int]]) -> None:
        nonlocal out_bytes, err_bytes, status_bytes, status_eof
        assert sel is not None
        for key, _ in events:
            tag = key.data
            try:
                chunk = os.read(key.fd, 65536)
            except BlockingIOError:
                continue
            if not chunk:
                if tag == "status":
                    status_eof = True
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
            elif tag == "status":
                if status_bytes < _MAX_SUPERVISOR_STATUS_BYTES:
                    take = chunk[: _MAX_SUPERVISOR_STATUS_BYTES - status_bytes]
                    status_chunks.append(take)
                    status_bytes += len(take)

    status_r_fd, status_w_fd = os.pipe()
    try:
        os.set_blocking(status_r_fd, False)
        cfg = {
            "cmd": list(cmd),
            "env": dict(env),
            "timeout": float(timeout),
            "label": label,
            "max_stdout_bytes": int(max_stdout_bytes),
            "max_stderr_bytes": int(max_stderr_bytes),
            "watch_dir": str(watch_dir) if watch_dir is not None else None,
            "max_watch_bytes": int(max_watch_bytes) if max_watch_bytes is not None else None,
            "status_fd": status_w_fd,
        }
        cfg_line = (json.dumps(cfg) + "\n").encode("utf-8")
        sup_env = {"PATH": os.environ.get("PATH", os.defpath)}
        try:
            sup = subprocess.Popen(
                [
                    sys.executable,
                    "-I",
                    "-S",
                    str(_SUPERVISOR_SCRIPT),
                    "--status-fd",
                    str(status_w_fd),
                ],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                env=sup_env,
                start_new_session=True,
                pass_fds=(status_w_fd,),
            )
        except OSError as exc:
            _clear_unconfirmed_if_safe()
            raise LockFetchError(f"{label}: failed to launch fetch supervisor: {exc}") from exc
        finally:
            # Single closing site for parent's write end of status pipe.
            _close_status_w()

        assert sup.stdin is not None and sup.stdout is not None and sup.stderr is not None
        sup.stdin.write(cfg_line)
        sup.stdin.flush()

        os.set_blocking(sup.stdout.fileno(), False)
        os.set_blocking(sup.stderr.fileno(), False)
        sel = selectors.DefaultSelector()
        sel.register(sup.stdout, selectors.EVENT_READ, "out")
        sel.register(sup.stderr, selectors.EVENT_READ, "err")
        sel.register(status_r_fd, selectors.EVENT_READ, "status")

        while sel.get_map():
            rem = outer_deadline - time.monotonic()
            if rem <= 0:
                verdict = _drain_status_on_cancel(wait_s=3.0)
                confirmed = bool(verdict and verdict.get("teardown_confirmed") is True)
                sup_teardown_confirmed = confirmed
                if confirmed:
                    _clear_unconfirmed_if_safe()
                else:
                    _set_unconfirmed(
                        str(verdict.get("error"))
                        if isinstance(verdict, dict) and verdict.get("error")
                        else "supervisor did not confirm teardown before outer deadline"
                    )
                err_msg = f"{label}: timed out after {timeout}s"
                if isinstance(verdict, dict) and verdict.get("error") and str(verdict["error"]) not in err_msg:
                    err_msg = f"{err_msg}; teardown error: {verdict['error']}"
                raise LockFetchError(
                    err_msg,
                    teardown_unconfirmed=not confirmed,
                )
            _drain_ready(sel.select(timeout=min(rem, 0.05)))

        raw_status = b"".join(status_chunks).strip()
        if not raw_status:
            _set_unconfirmed("fetch supervisor exited without reporting teardown status")
            raise LockFetchError(
                f"{label}: fetch supervisor exited without status; teardown unconfirmed",
                teardown_unconfirmed=True,
            )
        try:
            verdict = json.loads(raw_status.decode("utf-8"))
        except Exception as exc:
            _set_unconfirmed(f"malformed supervisor status ({exc})")
            raise LockFetchError(
                f"{label}: malformed fetch supervisor status; teardown unconfirmed",
                teardown_unconfirmed=True,
            ) from exc

        if not isinstance(verdict, dict):
            _set_unconfirmed("supervisor status record is not a JSON object")
            raise LockFetchError(
                f"{label}: invalid fetch supervisor status; teardown unconfirmed",
                teardown_unconfirmed=True,
            )

        confirmed = verdict.get("teardown_confirmed") is True
        sup_teardown_confirmed = confirmed
        if confirmed:
            _clear_unconfirmed_if_safe()
        else:
            err_msg = (
                str(verdict.get("error"))
                if verdict.get("error")
                else "supervisor reported unconfirmed teardown"
            )
            _set_unconfirmed(err_msg)

        if verdict.get("ok") is not True:
            err_msg = (
                str(verdict.get("error"))
                if verdict.get("error")
                else f"{label}: supervised process failed"
            )
            raise LockFetchError(err_msg, teardown_unconfirmed=not confirmed)

        if not confirmed:
            err_msg = (
                str(verdict.get("error"))
                if verdict.get("error")
                else f"{label}: fetch supervisor reported ok without confirming teardown"
            )
            raise LockFetchError(err_msg, teardown_unconfirmed=True)

        rc = verdict.get("rc")
        if not isinstance(rc, int) or isinstance(rc, bool):
            _set_unconfirmed("supervisor returned non-integer exit status")
            raise LockFetchError(
                f"{label}: invalid exit status from fetch supervisor",
                teardown_unconfirmed=True,
            )
        return rc, b"".join(out_chunks), b"".join(err_chunks)
    except LockFetchError:
        raise
    except BaseException as exc:
        if sup is None:
            _clear_unconfirmed_if_safe()
            raise
        # Cancel supervisor cleanly via stdin EOF + closing diagnostic pipes; never mask primary exc.
        try:
            verdict = _drain_status_on_cancel(wait_s=5.0)
            if verdict is not None and verdict.get("teardown_confirmed") is True:
                sup_teardown_confirmed = True
                _clear_unconfirmed_if_safe()
            else:
                reason = (
                    str(verdict.get("error"))
                    if isinstance(verdict, dict) and verdict.get("error")
                    else f"teardown not confirmed after {type(exc).__name__}"
                )
                _set_unconfirmed(reason)
        except Exception as cancel_exc:
            _set_unconfirmed(f"cancel check failed ({cancel_exc})")
        raise
    finally:
        _close_sup_stdin()
        _close_sup_diag_pipes()
        if sel is not None:
            try:
                sel.close()
            except Exception:
                pass
        try:
            _close_status_w()
        except OSError:
            pass
        try:
            _close_status_r()
        except OSError:
            pass
        if sup is not None:
            try:
                sup.wait(timeout=2.0)
            except subprocess.TimeoutExpired:
                # Never SIGKILL a supervisor while child teardown is unconfirmed: the supervisor
                # is the sole owner of the sessioned Git process group, its deadline, and byte cap.
                try:
                    sup.terminate()
                except OSError:
                    pass
                try:
                    sup.wait(timeout=2.0)
                except subprocess.TimeoutExpired:
                    if sup_teardown_confirmed:
                        try:
                            sup.kill()
                        except OSError:
                            pass
                        try:
                            sup.wait(timeout=1.0)
                        except Exception:
                            pass
                except Exception:
                    pass
            except Exception:
                pass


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
                detail = str(primary_exc) if primary_exc is not None else str(reason)
                extra = (
                    f" ({reason})"
                    if primary_exc is not None and reason and str(reason) not in detail
                    else ""
                )
                raise LockFetchError(
                    f"{detail}; temporary fetch directory {td_path} was retained "
                    f"because child process teardown could not be confirmed{extra}",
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
