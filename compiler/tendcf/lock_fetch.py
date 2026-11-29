"""Opt-in online HTTPS-only `site.lock` network fetcher and Gate 1 provenance verifier.

Implements Step 6c (`docs/architecture/change-process.md` §2 rules 2, 3, 6; §6 gate 1):
  - **Strictly opt-in:** never imported or called by `tendcf compile`,
    `tendcf lock verify`, or `tendcf lock cache-input` (all of which remain
    100% offline).
  - **Pre-fetch Gate 1 enforcement:** rejects non-HTTPS URLs, malformed refs,
    and any `tendcf` pin whose `url` or `ref` disagrees with the site trust root
    BEFORE opening any network connection.
  - **Hardened ephemeral bare-repo fetch:** fetches strictly over HTTPS
    (`GIT_ALLOW_PROTOCOL=https`, `protocol.allow=never`,
    `protocol.https.allow=always`, `http.followRedirects=initial`,
    `transfer.fsckObjects=true`, `fetch.fsckObjects=true`,
    `core.hooksPath=/dev/null`, `core.symlinks=false`, `submodule.recurse=false`,
    `GIT_TERMINAL_PROMPT=0`, `--no-tags`, `--no-replace-objects`, ambient `GIT_*`
    stripped) into a private `0700` temporary bare repository with bounded
    monotonic timeout and concurrent stdout/stderr draining.
  - **Gate 1 Rule 3 provenance proof:** verifies offline inside the ephemeral
    bare repo that `locked.rev` exists, is an ancestor of the fetched `ref` tip
    (`git merge-base --is-ancestor`), and has `rev^{tree} == locked.tree`.
  - **Offline cache promotion:** promotes verified foreign inputs into
    `$XDG_CACHE_HOME/tendcf/inputs/<tree>/` via Step 6b's
    `cache_input_from_local_git_repo` (strictly offline raw-blob extraction,
    pure-Python dir-fd Git tree re-verification, and exclusive `0700`/ACL-free
    writer boundary).
"""

from __future__ import annotations

import hmac
import math
import os
import selectors
import subprocess
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path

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


class LockFetchError(LockfileError):
    """Online `site.lock` fetch or Gate 1 provenance verification failed closed."""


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


def _online_https_git_cmd(bare_repo: Path, url: str, refspec: str) -> list[str]:
    """Hardened HTTPS-only `git fetch` argv with fsck, no hooks, no symlinks, no tags."""
    return [
        "git",
        "-C",
        str(bare_repo),
        "--no-replace-objects",
        "-c",
        "protocol.allow=never",
        "-c",
        "protocol.https.allow=always",
        "-c",
        "http.followRedirects=initial",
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
        "fetch",
        "--no-tags",
        "--no-recurse-submodules",
        "--",
        url,
        refspec,
    ]


def _run_bounded_process(
    cmd: list[str],
    *,
    env: dict[str, str],
    timeout: float,
    label: str,
    max_stdout_bytes: int = MAX_FETCH_STDOUT_BYTES,
    max_stderr_bytes: int = MAX_GIT_STDERR_BYTES,
) -> tuple[int, bytes, bytes]:
    """Run subprocess with concurrent non-blocking stdout/stderr draining under one monotonic deadline."""
    deadline = time.monotonic() + timeout
    try:
        proc = subprocess.Popen(
            cmd,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=env,
        )
    except OSError as exc:
        raise LockFetchError(f"{label}: failed to launch git: {exc}") from exc

    assert proc.stdout is not None and proc.stderr is not None
    os.set_blocking(proc.stdout.fileno(), False)
    os.set_blocking(proc.stderr.fileno(), False)

    out_chunks: list[bytes] = []
    err_chunks: list[bytes] = []
    out_bytes = 0
    err_bytes = 0
    sel = selectors.DefaultSelector()
    sel.register(proc.stdout, selectors.EVENT_READ, "out")
    sel.register(proc.stderr, selectors.EVENT_READ, "err")
    try:
        while sel.get_map():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                proc.kill()
                proc.wait(timeout=5.0)
                raise LockFetchError(f"{label}: timed out after {timeout}s")
            events = sel.select(timeout=min(remaining, 0.25))
            for key, _ in events:
                stream = key.fileobj
                tag = key.data
                try:
                    chunk = os.read(stream.fileno(), 65536)
                except BlockingIOError:
                    continue
                if not chunk:
                    sel.unregister(stream)
                    continue
                if tag == "out":
                    if out_bytes < max_stdout_bytes:
                        take = chunk[: max_stdout_bytes - out_bytes]
                        out_chunks.append(take)
                        out_bytes += len(take)
                else:
                    if err_bytes < max_stderr_bytes:
                        take = chunk[: max_stderr_bytes - err_bytes]
                        err_chunks.append(take)
                        err_bytes += len(take)
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            proc.kill()
            proc.wait(timeout=5.0)
            raise LockFetchError(f"{label}: timed out after {timeout}s")
        try:
            rc = proc.wait(timeout=remaining)
        except subprocess.TimeoutExpired as exc:
            proc.kill()
            proc.wait(timeout=5.0)
            raise LockFetchError(f"{label}: timed out after {timeout}s") from exc
        return rc, b"".join(out_chunks), b"".join(err_chunks)
    except BaseException:
        if proc.poll() is None:
            proc.kill()
            try:
                proc.wait(timeout=5.0)
            except subprocess.TimeoutExpired:
                pass
        raise
    finally:
        sel.close()
        proc.stdout.close()
        proc.stderr.close()


def _init_ephemeral_bare_repo(bare_repo: Path, *, hash_len: int, timeout: float) -> None:
    cmd = ["git", "init", "--bare", "--template=", str(bare_repo)]
    if hash_len == 64:
        cmd.insert(3, "--object-format=sha256")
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


def _run_https_fetch(bare_repo: Path, url: str, refspec: str, *, timeout: float, label: str) -> None:
    env = _online_https_git_env(bare_repo)
    cmd = _online_https_git_cmd(bare_repo, url, refspec)
    rc, out, err = _run_bounded_process(cmd, env=env, timeout=timeout, label=label)
    if rc != 0:
        detail = (err or out).decode("utf-8", errors="replace").strip()
        raise LockFetchError(f"{label}: git fetch failed (exit {rc}): {detail}")


def fetch_locked_input_from_remote(
    locked: LockedInput,
    input_cache_dir: Path,
    *,
    trust_root: SiteTrustRoot = DEFAULT_TRUST_ROOT,
    site_root: Path | None = None,
    site_root_fd: int | None = None,
    timeout: float = DEFAULT_FETCH_TIMEOUT,
) -> FetchedInputResult:
    """Fetch `locked` strictly over HTTPS, verify Gate 1 rules, and cache verified foreign trees.

    Verification sequence:
      1. Validate `locked.url` (strict HTTPS), `locked.ref`, and `rev`/`tree` hashes.
      2. For `tendcf`, enforce Gate 1 `trust_root` `url` and `branches` allowlist BEFORE network.
      3. Fetch `locked.ref` into a private `0700` ephemeral bare repo with HTTPS-only flags.
      4. Verify offline in that bare repo: `locked.rev` exists, `locked.rev` is an ancestor of
         the fetched `ref` tip (Gate 1 Rule 3), and `locked.rev^{tree} == locked.tree`.
      5. For foreign inputs (`locked.namespace is not None`), stage & re-verify the full tree
         into `input_cache_dir` via `cache_input_from_local_git_repo`.
    """
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or not math.isfinite(timeout) or timeout <= 0:
        raise LockFetchError(f"timeout must be a positive finite number, got {timeout!r}")

    _hash_factory(locked.rev)
    _hash_factory(locked.tree)
    if len(locked.rev) != len(locked.tree):
        raise LockFetchError(f"pinned input {locked.name!r}: rev/tree hash length mismatch")

    canonicalize_git_https_url(locked.url)
    refspec = _build_fetch_refspec(locked.ref)

    if locked.name == "tendcf":
        verify_gate1_tendcf_pin(locked, trust_root)

    with tempfile.TemporaryDirectory(prefix="tendcf-fetch-") as td:
        os.chmod(td, 0o700)
        bare_repo = Path(td) / "repo.git"
        _init_ephemeral_bare_repo(bare_repo, hash_len=len(locked.rev), timeout=timeout)

        label = f"fetch pinned input {locked.name!r} ({locked.url} ref {locked.ref!r})"
        _run_https_fetch(bare_repo, locked.url, refspec, timeout=timeout, label=label)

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
                f"from fetched ref {locked.ref!r} at {locked.url}: {exc}"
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
                f"ancestor of fetched ref {locked.ref!r} ({ref_tip_commit}) at {locked.url} "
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

        verified_cache: VerifiedCachedInput | None = None
        if locked.namespace is not None:
            verified_cache = cache_input_from_local_git_repo(
                bare_repo,
                locked,
                input_cache_dir,
                verify_ref=False,  # Already proven ancestor of fetched ref above.
                site_root=site_root,
                site_root_fd=site_root_fd,
            )

        return FetchedInputResult(
            input_name=locked.name,
            namespace=locked.namespace,
            url=locked.url,
            ref=locked.ref,
            ref_tip_commit=ref_tip_commit,
            rev=locked.rev,
            tree=locked.tree,
            verified_cache=verified_cache,
        )
