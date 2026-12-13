#!/usr/bin/env python3
"""Plugin-free Job B' and Job B release gate & TUF signing pipeline (Step 6e).

Runs under `python3 -I -S` with zero third-party dependencies and zero imports from
`compiler/`, `plugins/`, `contrib/`, or `tendcf` (enforced by `tools/device_boundary_lint.py`).

Implements `docs/architecture/change-process.md` §3/§6/§8 and
`docs/architecture/plugin-layout.md` §4 ("Gates 3 to 6 run apart from plugin code" and
"Signed is what was reviewed"):
  1. `preflight` (Job B' pre-Job-A): verifies every `site.lock` pin's Git commit/tree
     identity and protected-branch ancestry (`H1`), anchors Gate 1 to protected-base
     `site-trust-root.json`, derives canonical `plugins.toml` digest with keyring files
     (`H7`, exact parity with `compiler/tendcf/plugin_manifest.py`), and enforces Job A
     hold rules against external verified Gate 5 ceremony markers (`H6`).
  2. `job-b-prime` (PR gate, plugin-free, no release signing keys): authenticates prior
     release baseline via `tools/tuf_release.py` (or verified `first-release-bootstrap.json`
     on release 1, `H2`/`H3`), re-hashes Job A's targets, enforces Gates 3–5 (schema lint,
     projector + per-host private-value isolation `M1`, authoritative per-host diffs +
     recipe verdicts embedded in `preview.json` `H8`, mandatory per-host ceilings,
     derived non-descendant pins / tools-bump / workflow changes `H6`), and signs
     `job-b-prime-approval.json`.
  3. `job-b` (protected merge signing, plugin-free): separates `approved_head_commit` from
     actual `merge_commit` while verifying `merged_tree == approved head_tree` (`H5`),
     verifies independent `--expected-job-a-run-id` (`H4`), authenticates the prior
     release baseline (`H2`/`H3`), re-runs Gates 3–5 independently to confirm
     `preview_sha256` and `derived_plugin_set` match the approved record (or enforces
     explicit `--break-glass` ceremony marker), and signs TUF `targets.json`,
     `snapshot.json`, `timestamp.json` via `tools/tuf_release.py`.
  4. Synthesized/repaired releases (issue #205, `V1`-`V4` / `E6`): when the TRUSTED caller passes a
     `VerifyPatchPolicy`, Job B' and Job B refuse unless a signed `verify-patch-receipt` (issued by
     `compiler/tendcf/verify_patch.py` `run_trusted_verify_patch` under the caller's custody) is `VERIFIED`
     on all four gates, bound to this release and to the AUTHENTICATED previous release (`E6`), recorded in the
     trusted attempt ledger within the `<= 2` retry budget, and role-separated from the proposer, the human
     preview approver and the TUF release signers.  Job B' binds the receipt digest into the signed approval,
     so Job B cannot be downgraded to the ordinary path.  Releases without a policy are unchanged.
"""

from __future__ import annotations

import argparse
import ast
import contextlib
import ctypes
import dataclasses
import datetime
import errno
import fnmatch
import hashlib
import hmac
import importlib.util
import io
import json
import os
import posixpath
import re
import secrets
import selectors
import shlex
import shutil
import signal
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
import tokenize
import tomllib
import zipfile
from pathlib import Path
from typing import Any, Callable, Iterator, Mapping, NamedTuple, Sequence


def _load_sibling_tool(module_name: str, filename: str) -> Any:
    tool_path = Path(__file__).resolve().with_name(filename)
    spec = importlib.util.spec_from_file_location(module_name, tool_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"unable to load sibling tool {tool_path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    try:
        spec.loader.exec_module(mod)
    except BaseException:
        sys.modules.pop(spec.name, None)
        raise
    return mod


_PROJECTOR = _load_sibling_tool("_tendcf_rp_projector", "projector.py")
_APPROVAL = _load_sibling_tool("_tendcf_rp_approval", "approval_enforce.py")
_TUF = _load_sibling_tool("_tendcf_rp_tuf", "tuf_release.py")
_NIX_SCAN = _load_sibling_tool("_tendcf_rp_nix_scan", "nix_static_scan.py")
_V11_CONTRACT_CACHE: Any | None = None
_V11_STAGE4_CACHE: Any | None = None


def _get_v11_contract() -> Any:
    """Lazily load sibling `v11_contract.py` only when Schema v11 artifacts/goals are processed."""
    global _V11_CONTRACT_CACHE
    if _V11_CONTRACT_CACHE is None:
        try:
            _V11_CONTRACT_CACHE = _load_sibling_tool("_tendcf_v11_contract", "v11_contract.py")
        except Exception as exc:
            raise ReleasePipelineError(
                f"REFUSED: Schema v11 support requires sibling v11_contract.py: {exc}"
            ) from exc
    return _V11_CONTRACT_CACHE


def _get_v11_stage4() -> Any:
    """Lazily load sibling `v11_device_stage4.py` only when Schema v11 artifacts/goals are processed."""
    global _V11_STAGE4_CACHE
    if _V11_STAGE4_CACHE is None:
        try:
            _V11_STAGE4_CACHE = _load_sibling_tool("_tendcf_v11_device_stage4", "v11_device_stage4.py")
        except Exception as exc:
            raise ReleasePipelineError(
                f"REFUSED: Schema v11 support requires sibling v11_device_stage4.py: {exc}"
            ) from exc
    return _V11_STAGE4_CACHE


MAX_FILE_BYTES = 16 * 1024 * 1024
MAX_TARGET_BYTES = 1024 * 1024 * 1024
MAX_V11_BLOB_BYTES = 16 * 1024 * 1024
MAX_V11_TREE_ARCHIVE_BYTES = 512 * 1024 * 1024
MAX_RELEASE_V11_TOTAL_BYTES = 512 * 1024 * 1024
_V11_BLOB_TARGET_RE = re.compile(r"^targets/blobs/sha256-([0-9a-f]{64})\Z")
_V11_TREE_TARGET_RE = re.compile(r"^targets/trees/sha256-([0-9a-f]{64})\.tar\Z")
_V11_DRY_RUN_STAGED_ROOT = "/var/db/tendcf"
MAX_KEY_DIGEST_FILE_BYTES = 1024 * 1024
WITHOUT_AI_STRICTNESS: dict[str, int] = {
    "warn": 0,
    "require-human-ack": 1,
    "refuse": 2,
}
FORBIDDEN_EXTERNAL_DISTS = frozenset({"tendcf", "nix2cf"})
KEYRING_FILE_EXTS = frozenset({".asc", ".gpg", ".pgp", ".pub", ".rev"})
ALLOWED_PLUGIN_KINDS = frozenset({"frontend", "importer"})
ALLOWED_PLUGIN_SOURCES = frozenset({"in-tree", "contrib", "out-of-tree"})
ALLOWED_ANCHOR_ROLES = frozenset({"root", "direct"})
ALLOWED_REVOCATION_MODES = frozenset({"soft", "hard"})
ALLOWED_BACKENDS = frozenset({"auto", "sequoia", "gpg"})
PLUGIN_NAME_RE = re.compile(r"^[a-z][a-z0-9]*(?:[-_][a-z0-9]+)*\Z")
PLUGIN_DIST_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?\Z")
PLUGIN_VER_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.+!_-]*\Z")
ENTRY_POINT_RE = re.compile(
    r"^[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*:[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*\Z"
)
WHEEL_FILENAME_RE = re.compile(
    r"^(?P<dist>[A-Za-z0-9](?:[A-Za-z0-9._]*[A-Za-z0-9])?)-(?P<ver>[A-Za-z0-9._+!]+)(?:-[0-9][A-Za-z0-9._]*)?-(?P<py>[A-Za-z0-9._]+)-(?P<abi>[A-Za-z0-9._]+)-(?P<plat>[A-Za-z0-9._]+)\.whl\Z"
)
RAW_SHA256_RE = re.compile(r"^[0-9a-f]{64}\Z")
FINGERPRINT_RE = re.compile(r"^(?:[0-9A-F]{40}|[0-9A-F]{64})\Z")
SAFE_FILENAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+-]{0,254}\Z")
_DIST_NORM_RE = re.compile(r"[-_.]+")
MAX_SAFE_RELEASE_SEQ = (1 << 53) - 1
BUILTIN_IN_TREE_PLUGINS: dict[str, frozenset[str]] = {
    "frontend": frozenset({"yaml", "nix"}),
    "importer": frozenset(),
}


class ReleasePipelineError(ValueError):
    """Job B' or Job B release gate failed closed."""


def _normalize_dist_name(name: str) -> str:
    return _DIST_NORM_RE.sub("-", name).lower()


# ---------------------------------------------------------------------------
# Pure-stdlib trust-root, site.lock, Git pin verification, and plugins.toml
# ---------------------------------------------------------------------------


def load_trust_root_plugin_free(path: Path) -> tuple[dict[str, Any], bytes]:
    """Load and strictly validate canonical `site-trust-root.json` without importing `tendcf`."""
    try:
        raw = _TUF.read_regular_file_nofollow(path, max_bytes=1024 * 1024, label="site-trust-root.json")
        doc = _TUF.parse_canonical_json_bytes(raw, label="site-trust-root.json")
    except _TUF.TufReleaseError as exc:
        raise ReleasePipelineError(str(exc)) from exc
    if doc.get("schema_version") != 1:
        raise ReleasePipelineError("REFUSED: site-trust-root.json schema_version must be 1")
    tendcf = doc.get("tendcf")
    if not isinstance(tendcf, dict):
        raise ReleasePipelineError("REFUSED: site-trust-root.json missing tendcf object")
    url = tendcf.get("url")
    branches = tendcf.get("branches")
    if not isinstance(url, str) or not url.startswith("https://"):
        raise ReleasePipelineError(f"REFUSED: site-trust-root.json invalid tendcf.url {url!r}")
    if not isinstance(branches, list) or not branches or not all(isinstance(b, str) and b for b in branches):
        raise ReleasePipelineError("REFUSED: site-trust-root.json tendcf.branches must be non-empty strings")
    ext = doc.get("external_import")
    if not isinstance(ext, dict) or ext.get("without_ai") not in WITHOUT_AI_STRICTNESS:
        raise ReleasePipelineError("REFUSED: site-trust-root.json invalid external_import.without_ai")
    ckeys = doc.get("ceremony_keys", [])
    akeys = doc.get("attestation_keys", [])
    if not isinstance(ckeys, list) or not isinstance(akeys, list):
        raise ReleasePipelineError("REFUSED: site-trust-root.json key lists must be arrays")
    for k in (*ckeys, *akeys):
        try:
            _TUF.parse_ed25519_keyid(k, label="site-trust-root key")
        except _TUF.TufReleaseError as exc:
            raise ReleasePipelineError(str(exc)) from exc
    overlap = sorted(set(ckeys).intersection(akeys))
    if overlap:
        raise ReleasePipelineError(
            f"REFUSED: site-trust-root ceremony_keys and attestation_keys must be disjoint (overlap: {overlap!r})"
        )
    return doc, raw


def _parse_site_lock_bytes(raw: bytes, *, label: str = "site.lock") -> tuple[dict[str, Any], bytes, str]:
    """Parse canonical `site.lock` bytes and return `(doc, raw_bytes, sha256_prefixed)`."""
    try:
        doc = _TUF.parse_canonical_json_bytes(raw, label=label)
    except _TUF.TufReleaseError as exc:
        raise ReleasePipelineError(str(exc)) from exc
    if doc.get("schema_version") != 1 or not isinstance(doc.get("inputs"), dict):
        raise ReleasePipelineError(f"REFUSED: {label} must have schema_version=1 and inputs object")
    inputs = doc["inputs"]
    if "tendcf" not in inputs or not isinstance(inputs["tendcf"], dict):
        raise ReleasePipelineError(f"REFUSED: {label} missing required 'tendcf' input")
    for name, entry in inputs.items():
        if not isinstance(entry, dict):
            raise ReleasePipelineError(f"REFUSED: {label} input {name!r} must be an object")
        if entry.get("type") != "git":
            raise ReleasePipelineError(
                f"REFUSED: {label} input {name!r} must declare type='git' (got {entry.get('type')!r})"
            )
        for fld in ("url", "ref", "rev", "tree"):
            val = entry.get(fld)
            if not isinstance(val, str) or not val:
                raise ReleasePipelineError(f"REFUSED: {label} input {name!r} missing {fld}")
        if not _TUF.GIT_HASH_RE.match(entry["rev"]) or not _TUF.GIT_HASH_RE.match(entry["tree"]):
            raise ReleasePipelineError(f"REFUSED: {label} input {name!r} has invalid rev/tree hash")
    return doc, raw, _TUF.sha256_prefixed(raw)


def load_site_lock_plugin_free(path: Path) -> tuple[dict[str, Any], bytes, str]:
    """Load canonical `site.lock` and return `(doc, raw_bytes, sha256_prefixed)`."""
    try:
        raw = _TUF.read_regular_file_nofollow(path, max_bytes=1024 * 1024, label="site.lock")
    except _TUF.TufReleaseError as exc:
        raise ReleasePipelineError(str(exc)) from exc
    return _parse_site_lock_bytes(raw, label="site.lock")


_STRIP_GIT_ENV_PREFIXES: tuple[str, ...] = (
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "GIT_INDEX_FILE",
    "GIT_COMMON_DIR",
    "GIT_CONFIG",
    "GIT_SSH",
    "GIT_ASKPASS",
    "GIT_PROXY",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "http_proxy",
    "https_proxy",
    "all_proxy",
)


def _git_offline_env() -> dict[str, str]:
    """Build a strictly offline, replacement-disabled Git environment (`M6`)."""
    env = {
        k: v
        for k, v in os.environ.items()
        if not any(k == p or k.startswith(p + "_") for p in _STRIP_GIT_ENV_PREFIXES)
    }
    env["GIT_NO_LAZY_FETCH"] = "1"
    env["GIT_NO_REPLACE_OBJECTS"] = "1"
    env["GIT_ALLOW_PROTOCOL"] = "none"
    env["GIT_TERMINAL_PROMPT"] = "0"
    env["GIT_CONFIG_NOSYSTEM"] = "1"
    return env


def _git_offline_argv(repo_dir: Path, *args: str) -> list[str]:
    return [
        "git",
        "--no-replace-objects",
        "--no-lazy-fetch",
        "-c",
        "protocol.allow=never",
        "-C",
        os.fspath(repo_dir),
        *args,
    ]


def _run_git(repo_dir: Path, args: Sequence[str], *, label: str) -> subprocess.CompletedProcess[str]:
    try:
        return subprocess.run(
            _git_offline_argv(repo_dir, *args),
            capture_output=True,
            text=True,
            env=_git_offline_env(),
            timeout=30,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise ReleasePipelineError(f"REFUSED: git failed for {label}: {exc}") from exc


@dataclasses.dataclass(frozen=True)
class GitPinVerificationResult:
    verified_inputs: tuple[str, ...]
    non_descendant_pins: tuple[tuple[str, str, str], ...]
    tools_changed: bool


# Inclusive policy maxima + 1 for Git's exclusive `--filter=blob:limit=<N>` (`M2`):
# Git omits blobs >= limit, so 4 MiB + 1 includes exact 4,194,304-byte valid files while
# omitting >= 4,194,305-byte blobs!
GIT_FOREIGN_BLOB_FILTER_LIMIT = (4 * 1024 * 1024) + 1  # 4,194,305
GIT_TENDCF_BLOB_FILTER_LIMIT = (16 * 1024 * 1024) + 1  # 16,777,217


def _dir_tree_bytes(root: Path) -> int:
    total = 0
    for dp, _, fns in os.walk(root):
        for fn in fns:
            try:
                total += os.lstat(os.path.join(dp, fn)).st_size
            except OSError:
                pass
    return total


def _kill_process_group_and_reap(proc: subprocess.Popen[bytes], *, wait_seconds: float = 5.0) -> None:
    """Terminate the ENTIRE process group (`start_new_session=True`) and CONFIRM all members exited (`M2`, `M5`).

    Raises `ReleasePipelineError` if the leader cannot be reaped OR if `os.killpg(pgid, 0)` does not
    confirm `ProcessLookupError` (including `PermissionError`, other probe `OSError`, or timeout while
    any process remains alive in `pgid`), so callers NEVER delete a staging dir underneath surviving processes!
    """
    pgid = proc.pid
    kill_err: OSError | None = None
    try:
        os.killpg(pgid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    except OSError as exc:
        kill_err = exc
        try:
            proc.kill()
        except OSError:
            pass

    leader_reaped = False
    reap_deadline = time.monotonic() + wait_seconds
    try:
        proc.wait(timeout=max(0.05, reap_deadline - time.monotonic()))
        leader_reaped = True
    except subprocess.TimeoutExpired:
        leader_reaped = proc.poll() is not None
    except OSError as exc:
        raise ReleasePipelineError(
            f"REFUSED: failed waiting on process-group leader pid={pgid}: {exc} (M2/M5)"
        ) from exc

    last_probe_err: OSError | None = kill_err
    group_gone = False
    while True:
        try:
            os.killpg(pgid, 0)
        except ProcessLookupError:
            group_gone = True
            break
        except OSError as exc:
            # M2: Never mistake EPERM or other probe errors for confirmed group termination!
            raise ReleasePipelineError(
                f"REFUSED: could not confirm process group {pgid} termination (probe error: {exc}, "
                f"leader_rc={proc.poll()!r}, M2/M5)"
            ) from exc
        if time.monotonic() >= reap_deadline:
            break
        try:
            os.killpg(pgid, signal.SIGKILL)
        except ProcessLookupError:
            group_gone = True
            break
        except OSError as exc:
            last_probe_err = exc
        if not leader_reaped:
            leader_reaped = proc.poll() is not None
        time.sleep(0.05)

    if not leader_reaped:
        leader_reaped = proc.poll() is not None
    if not group_gone or not leader_reaped:
        detail = f"; last_err={last_probe_err}" if last_probe_err is not None else ""
        raise ReleasePipelineError(
            f"REFUSED: process group {pgid} did not terminate within {wait_seconds:.1f}s "
            f"(group_gone={group_gone}, leader_reaped={leader_reaped}, leader_rc={proc.poll()!r}{detail}, M2/M5)"
        )


def _rename_noreplace_atomic(src: Path, dst: Path) -> None:
    """Atomically publish directory `src` to `dst` failing with EEXIST if `dst` exists (even an empty dir, M1)."""
    libc = ctypes.CDLL(None, use_errno=True)
    src_b = os.fsencode(src)
    dst_b = os.fsencode(dst)
    if sys.platform == "darwin":
        renamex_np = getattr(libc, "renamex_np", None)
        if renamex_np is None:
            raise ReleasePipelineError("REFUSED: atomic non-replacing rename (renamex_np) unavailable on macOS (M1)")
        renamex_np.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_uint]
        renamex_np.restype = ctypes.c_int
        RENAME_EXCL = 0x00000004
        rc = renamex_np(src_b, dst_b, RENAME_EXCL)
    elif sys.platform.startswith("linux"):
        renameat2 = getattr(libc, "renameat2", None)
        if renameat2 is None:
            raise ReleasePipelineError("REFUSED: atomic non-replacing rename (renameat2) unavailable on Linux (M1)")
        renameat2.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
        renameat2.restype = ctypes.c_int
        AT_FDCWD = -100
        RENAME_NOREPLACE = 1
        rc = renameat2(AT_FDCWD, src_b, AT_FDCWD, dst_b, RENAME_NOREPLACE)
    else:
        raise ReleasePipelineError(
            f"REFUSED: atomic non-replacing directory publication unsupported on platform {sys.platform!r} (M1)"
        )
    if rc != 0:
        err = ctypes.get_errno()
        raise OSError(err, os.strerror(err), os.fspath(src), None, os.fspath(dst))


def fetch_git_mirror_bounded(
    *,
    url: str,
    output_dir: Path,
    refs: Sequence[str] = (),
    rev: str | None = None,
    branch_only: bool = False,
    blob_filter_limit: int = GIT_FOREIGN_BLOB_FILTER_LIMIT,
    max_bytes: int = 64 * 1024 * 1024,
    timeout_seconds: float = 120.0,
    auth_token_env: str | None = None,
    allow_file_url: bool = False,
) -> dict[str, Any]:
    """Bounded, deadline-enforced bare Git mirror fetcher with private exclusive staging, full-process-group supervision, canonical origin URL, and ephemeral auth (`H1`, `H2`, `M1`-`M3`, `M5`).

    - Claims an exclusive sibling private staging dir (`.fetch-mirror-<hex>`) via `0700` mkdir so
      concurrent callers NEVER share or delete each other's mirror (`M3`).
    - Sets `remote.origin.url` strictly to the canonical URL (NEVER embedding credentials in `.git/config`!).
    - Spawns `git fetch` in its own session/process group (`start_new_session=True`), monitors live
      on-disk byte usage AND wall-clock deadline WHILE running, and kills + waits on the ENTIRE
      process group before deleting ONLY our own staging dir (`M1`, `M5`).
    - Publishes the completed mirror to `output_dir` non-replacingly (`M3`).
    """
    if not isinstance(url, str) or not url.strip():
        raise ReleasePipelineError("REFUSED: fetch-mirror requires non-empty URL")
    if not (url.startswith("https://") or (allow_file_url and url.startswith("file://"))):
        raise ReleasePipelineError(f"REFUSED: fetch-mirror requires https:// URL (got {url!r})")
    if "@" in url.split("://", 1)[1].split("/", 1)[0]:
        raise ReleasePipelineError("REFUSED: fetch-mirror URL must not embed credentials (H1/H2)")
    if blob_filter_limit < 1 or max_bytes < 1024 or timeout_seconds <= 0:
        raise ReleasePipelineError("REFUSED: fetch-mirror invalid limit/timeout parameter")
    if rev is not None and not _TUF.GIT_HASH_RE.match(rev):
        raise ReleasePipelineError(f"REFUSED: fetch-mirror invalid --rev {rev!r}")
    if not refs and rev is None:
        raise ReleasePipelineError("REFUSED: fetch-mirror requires at least one --ref or --rev")
    for rf in refs:
        if not rf or rf.startswith("-") or ".." in rf or "\x00" in rf or "\n" in rf:
            raise ReleasePipelineError(f"REFUSED: fetch-mirror unsafe ref {rf!r}")

    output_dir.parent.mkdir(parents=True, exist_ok=True)
    if output_dir.exists() or output_dir.is_symlink():
        raise ReleasePipelineError(f"REFUSED: fetch-mirror output_dir already exists: {output_dir} (M3)")

    # Build ephemeral HTTP extraheader ONLY in process memory for `git fetch` (never written to .git/config!).
    auth_args: list[str] = []
    if auth_token_env:
        tok = os.environ.get(auth_token_env, "").strip()
        if tok:
            import base64

            b64 = base64.b64encode(f"x-access-token:{tok}".encode("utf-8")).decode("ascii")
            origin_prefix = "/".join(url.split("/", 3)[:3]) + "/"
            auth_args = ["-c", f"http.{origin_prefix}.extraheader=AUTHORIZATION: basic {b64}"]

    fetch_env = {
        k: v
        for k, v in os.environ.items()
        if not any(k == p or k.startswith(p + "_") for p in _STRIP_GIT_ENV_PREFIXES)
    }
    fetch_env["GIT_TERMINAL_PROMPT"] = "0"
    fetch_env["GIT_CONFIG_NOSYSTEM"] = "1"
    deadline = time.monotonic() + timeout_seconds

    # M1/M2/M3: Exclusively claim a private sibling staging directory; cleanup ONLY ever deletes `stage_dir`,
    # and ONLY when child process-group termination is confirmed (covering setup errors, timeouts, byte caps,
    # AND BaseException/KeyboardInterrupt cancellation)!
    stage_dir = output_dir.parent / f".fetch-mirror-{secrets.token_hex(12)}"
    os.mkdir(os.fspath(stage_dir), 0o700)
    cleanup_confirmed = True

    def _terminate_or_preserve(proc: subprocess.Popen[bytes], reason: str) -> None:
        nonlocal cleanup_confirmed
        try:
            _kill_process_group_and_reap(proc)
        except ReleasePipelineError as cleanup_exc:
            cleanup_confirmed = False
            raise ReleasePipelineError(
                f"{reason}; additionally process-group cleanup UNCONFIRMED "
                f"(retained stage_dir={stage_dir}, pgid={proc.pid}): {cleanup_exc}"
            ) from cleanup_exc
        cleanup_confirmed = True

    def _run_monitored_fetch(fetch_args: list[str]) -> tuple[int, str]:
        nonlocal cleanup_confirmed
        argv = [
            "git",
            "-C",
            os.fspath(stage_dir),
            "-c",
            "fetch.fsckObjects=true",
            "-c",
            "transfer.fsckObjects=true",
            "-c",
            "core.bigFileThreshold=4m",
            *auth_args,
            *fetch_args,
        ]
        proc = subprocess.Popen(
            argv,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=fetch_env,
            start_new_session=True,
        )
        # M1: Mark cleanup unconfirmed IMMEDIATELY on spawn, BEFORE any pipe/selector setup!
        cleanup_confirmed = False
        err_buf = bytearray()
        try:
            assert proc.stdout is not None and proc.stderr is not None
            out_fd = proc.stdout.fileno()
            err_fd = proc.stderr.fileno()
            os.set_blocking(out_fd, False)
            os.set_blocking(err_fd, False)
            with selectors.DefaultSelector() as sel:
                sel.register(out_fd, selectors.EVENT_READ, data="out")
                sel.register(err_fd, selectors.EVENT_READ, data="err")
                while True:
                    if time.monotonic() >= deadline:
                        reason = (
                            f"REFUSED: fetch-mirror wall-clock deadline ({timeout_seconds}s) exceeded for {url!r} (M1/M5)"
                        )
                        _terminate_or_preserve(proc, reason)
                        raise ReleasePipelineError(reason)
                    cur_bytes = _dir_tree_bytes(stage_dir)
                    if cur_bytes > max_bytes:
                        reason = (
                            f"REFUSED: fetch-mirror disk usage ({cur_bytes} bytes) exceeded {max_bytes} byte cap "
                            f"in progress for {url!r} (M1/M5)"
                        )
                        _terminate_or_preserve(proc, reason)
                        raise ReleasePipelineError(reason)
                    if sel.get_map():
                        for key, _ in sel.select(timeout=0.25):
                            fd = key.fileobj
                            assert isinstance(fd, int)
                            try:
                                chunk = os.read(fd, 65536)
                            except BlockingIOError:
                                continue
                            except OSError as exc:
                                if exc.errno == errno.EINTR:
                                    continue
                                raise
                            if not chunk:
                                sel.unregister(fd)
                            elif key.data == "err" and len(err_buf) < MAX_GIT_STDERR_BYTES:
                                err_buf.extend(chunk[: MAX_GIT_STDERR_BYTES - len(err_buf)])
                    else:
                        if proc.poll() is not None:
                            break
                        time.sleep(0.05)
            rc = proc.wait(timeout=max(0.5, deadline - time.monotonic()))
            # M4: Confirm no lingering child remains in process group before re-enabling stage_dir cleanup;
            # route ANY non-ESRCH probe error or surviving descendant through `_terminate_or_preserve`!
            try:
                os.killpg(proc.pid, 0)
            except ProcessLookupError:
                cleanup_confirmed = True
            except OSError as probe_exc:
                reason = (
                    f"REFUSED: could not confirm process group {proc.pid} exited after fetch: {probe_exc} (M1/M2/M4)"
                )
                _terminate_or_preserve(proc, reason)
                raise ReleasePipelineError(reason) from probe_exc
            else:
                reason = (
                    f"REFUSED: fetch-mirror process group {proc.pid} retained live descendants after exit (M1/M2/M4)"
                )
                _terminate_or_preserve(proc, reason)
                raise ReleasePipelineError(reason)
        except ReleasePipelineError as exc:
            if not cleanup_confirmed and "cleanup UNCONFIRMED" not in str(exc):
                _terminate_or_preserve(proc, str(exc))
            raise
        except BaseException as exc:
            # M1: Covers pipe setup errors, KeyboardInterrupt, SystemExit, and unexpected failures!
            if not cleanup_confirmed:
                _terminate_or_preserve(proc, f"REFUSED: fetch-mirror interrupted/failed for {url!r}: {exc!r}")
            if isinstance(exc, (KeyboardInterrupt, SystemExit)):
                raise
            raise ReleasePipelineError(f"REFUSED: fetch-mirror failed for {url!r}: {exc}") from exc
        finally:
            if proc.stdout is not None:
                try:
                    proc.stdout.close()
                except OSError:
                    pass
            if proc.stderr is not None:
                try:
                    proc.stderr.close()
                except OSError:
                    pass
        final_bytes = _dir_tree_bytes(stage_dir)
        if final_bytes > max_bytes:
            raise ReleasePipelineError(
                f"REFUSED: fetch-mirror final disk usage ({final_bytes} bytes) exceeded {max_bytes} byte cap (M1)"
            )
        return rc, err_buf.decode("utf-8", errors="replace").strip()

    try:
        subprocess.run(["git", "init", "--bare", os.fspath(stage_dir)], check=True, capture_output=True, env=fetch_env, timeout=15)
        subprocess.run(["git", "-C", os.fspath(stage_dir), "remote", "add", "origin", url], check=True, capture_output=True, env=fetch_env, timeout=15)

        fetched_specs: list[str] = []
        if rev is not None and not refs:
            rc, err = _run_monitored_fetch(
                ["fetch", "--depth=1", "--no-tags", f"--filter=blob:limit={blob_filter_limit}", "origin", rev]
            )
            if rc != 0:
                raise ReleasePipelineError(f"REFUSED: fetch-mirror single-commit fetch failed for {url!r} ({rev}): {err[:300]}")
            fetched_specs.append(rev)
        else:
            seen_refs: list[str] = []
            for rf in refs:
                if rf not in seen_refs:
                    seen_refs.append(rf)
            for rf in seen_refs:
                if rf.startswith(("refs/heads/", "refs/tags/")):
                    candidates = [f"+{rf}:{rf}"]
                elif branch_only:
                    candidates = [f"+refs/heads/{rf}:refs/heads/{rf}"]
                else:
                    candidates = [f"+refs/heads/{rf}:refs/heads/{rf}", f"+refs/tags/{rf}:refs/tags/{rf}"]
                last_err = ""
                ok = False
                for spec in candidates:
                    rc, err = _run_monitored_fetch(
                        ["fetch", "--no-tags", f"--filter=blob:limit={blob_filter_limit}", "origin", spec]
                    )
                    if rc == 0:
                        fetched_specs.append(spec)
                        ok = True
                        break
                    last_err = err
                if not ok:
                    raise ReleasePipelineError(
                        f"REFUSED: fetch-mirror failed for {url!r} ref {rf!r}: {last_err[:300]}"
                    )
            if rev is not None:
                r_chk = _run_git(stage_dir, ["rev-parse", "--verify", f"{rev}^{{commit}}"], label="fetch-mirror check rev")
                if r_chk.returncode != 0:
                    rc, err = _run_monitored_fetch(
                        ["fetch", "--depth=1", "--no-tags", f"--filter=blob:limit={blob_filter_limit}", "origin", rev]
                    )
                    if rc != 0:
                        raise ReleasePipelineError(
                            f"REFUSED: fetch-mirror failed fetching commit {rev} from {url!r}: {err[:300]}"
                        )
                    fetched_specs.append(rev)
        total_bytes = _dir_tree_bytes(stage_dir)
        os.chmod(os.fspath(stage_dir), 0o755)
        # M1/M3: Atomic kernel-enforced non-replacing publication (`RENAME_EXCL` on macOS, `RENAME_NOREPLACE`
        # on Linux) — guaranteed to fail with EEXIST even if a concurrent creator created an EMPTY directory!
        try:
            _rename_noreplace_atomic(stage_dir, output_dir)
        except OSError as exc:
            raise ReleasePipelineError(
                f"REFUSED: fetch-mirror could not publish atomically non-replacingly to {output_dir}: {exc} (M1/M3)"
            ) from exc
        return {"ok": True, "url": url, "output_dir": os.fspath(output_dir), "fetched": fetched_specs, "bytes": total_bytes}
    except BaseException:
        if cleanup_confirmed:
            shutil.rmtree(stage_dir, ignore_errors=True)
        raise


def _normalize_git_url(url: str) -> str:
    cleaned = url.strip().rstrip("/")
    if cleaned.endswith(".git"):
        cleaned = cleaned[:-4]
    return cleaned


def _verify_single_git_pin(
    repo_path: Path,
    *,
    name: str,
    url: str,
    ref: str,
    rev: str,
    tree: str,
    branch_only: bool,
) -> None:
    """Verify mirror remote URL, commit existence, exact tree hash, and exact branch/ref ancestry (H8)."""
    if not repo_path.exists():
        raise ReleasePipelineError(f"REFUSED: Gate 1 pin repo for {name!r} does not exist: {repo_path}")

    # 0. Bind mirror remote.origin.url to declared entry.url (H8)!
    r_url = _run_git(repo_path, ["config", "--get", "remote.origin.url"], label=f"{name} remote.origin.url")
    if r_url.returncode != 0 or not r_url.stdout.strip():
        raise ReleasePipelineError(
            f"REFUSED: Gate 1 pin repo {repo_path} for {name!r} has no remote.origin.url "
            f"(cannot bind mirror source to {url!r})"
        )
    actual_url = _normalize_git_url(r_url.stdout)
    expected_url = _normalize_git_url(url)
    if actual_url != expected_url:
        raise ReleasePipelineError(
            f"REFUSED: Gate 1 pin repo {repo_path} remote.origin.url ({actual_url!r}) != "
            f"declared site.lock url ({expected_url!r})"
        )

    # 1. Verify commit exists.
    r_commit = _run_git(repo_path, ["rev-parse", "--verify", f"{rev}^{{commit}}"], label=f"{name} commit")
    if r_commit.returncode != 0 or r_commit.stdout.strip() != rev:
        raise ReleasePipelineError(
            f"REFUSED: Gate 1 pin {name!r} commit {rev} not found in verified repo {repo_path}"
        )

    # 2. Verify commit's tree matches declared tree hash!
    r_tree = _run_git(repo_path, ["rev-parse", "--verify", f"{rev}^{{tree}}"], label=f"{name} tree")
    if r_tree.returncode != 0 or r_tree.stdout.strip() != tree:
        raise ReleasePipelineError(
            f"REFUSED: Gate 1 pin {name!r} tree mismatch: commit {rev} has tree "
            f"{r_tree.stdout.strip()!r}, site.lock declares {tree!r}"
        )

    # 3. Resolve exact allowed ref namespace (tendcf: branch refs ONLY, never tags!; NEVER bare commit SHAs!).
    if branch_only:
        if ref.startswith("refs/"):
            if not ref.startswith(("refs/heads/", "refs/remotes/origin/")):
                raise ReleasePipelineError(
                    f"REFUSED: Gate 1 pin {name!r} requires a protected branch ref (got {ref!r})"
                )
            ref_candidates: tuple[str, ...] = (ref,)
        else:
            ref_candidates = (f"refs/remotes/origin/{ref}", f"refs/heads/{ref}")
    else:
        if ref.startswith(("refs/heads/", "refs/tags/", "refs/remotes/")):
            ref_candidates = (ref,)
        else:
            ref_candidates = (f"refs/remotes/origin/{ref}", f"refs/heads/{ref}")

    ref_commit: str | None = None
    for cand_ref in ref_candidates:
        r_ref = _run_git(repo_path, ["rev-parse", "--verify", f"{cand_ref}^{{commit}}"], label=f"{name} ref {cand_ref}")
        if r_ref.returncode == 0 and _TUF.GIT_HASH_RE.match(r_ref.stdout.strip()):
            ref_commit = r_ref.stdout.strip()
            break
    if ref_commit is None:
        raise ReleasePipelineError(
            f"REFUSED: Gate 1 pin {name!r} ref {ref!r} could not be resolved in {repo_path} "
            f"(checked {ref_candidates!r})"
        )
    r_anc = _run_git(repo_path, ["merge-base", "--is-ancestor", rev, ref_commit], label=f"{name} ancestry")
    if r_anc.returncode != 0:
        raise ReleasePipelineError(
            f"REFUSED: Gate 1 pin {name!r} commit {rev} is NOT an ancestor of declared ref {ref!r} ({ref_commit})"
        )


def verify_site_lock_git_pins(
    head_lock: Mapping[str, Any],
    *,
    pin_repos: Mapping[str, Path],
    previous_lock: Mapping[str, Any] | None = None,
) -> GitPinVerificationResult:
    """Verify every `site.lock` pin against real Git objects: URL binding, commit, tree, and exact ref ancestry (`H1`, `H8`).

    Also derives `non_descendant_pins` (for any shared input whose new rev is not a descendant
    of the previous release's rev) and `tools_changed` (whether `tendcf` moved across any change
    to `tools/`, `schema/`, or `tools/projector.py`) directly from verified Git history (`H6`).
    """
    inputs = head_lock["inputs"]
    verified_inputs: list[str] = []
    non_descendant: list[tuple[str, str, str]] = []
    tools_changed = False

    for name, entry in sorted(inputs.items()):
        repo_path = pin_repos.get(name)
        if repo_path is None:
            raise ReleasePipelineError(
                f"REFUSED: Gate 1 pin verification requires --pin-repo {name}=<git-dir> "
                f"to verify url={entry['url']!r}, rev={entry['rev']}, tree={entry['tree']}, and ref={entry['ref']!r}"
            )
        rev = entry["rev"]
        tree = entry["tree"]
        ref = entry["ref"]
        _verify_single_git_pin(
            repo_path,
            name=name,
            url=entry["url"],
            ref=ref,
            rev=rev,
            tree=tree,
            branch_only=(name == "tendcf"),
        )
        verified_inputs.append(name)

        # 4. Compare against previous lock for non-descendant pin moves and tendcf tools changes.
        if previous_lock is not None and name in previous_lock.get("inputs", {}):
            prev_entry = previous_lock["inputs"][name]
            prev_rev = prev_entry["rev"]
            if prev_rev != rev:
                r_prev_ok = _run_git(
                    repo_path, ["rev-parse", "--verify", f"{prev_rev}^{{commit}}"], label=f"{name} prev commit"
                )
                if r_prev_ok.returncode != 0:
                    raise ReleasePipelineError(
                        f"REFUSED: Gate 1 previous pin {name!r} commit {prev_rev} not present in {repo_path} "
                        "(cannot establish ancestry or tools diff)"
                    )
                r_desc = _run_git(
                    repo_path, ["merge-base", "--is-ancestor", prev_rev, rev], label=f"{name} descendant check"
                )
                if r_desc.returncode != 0:
                    non_descendant.append((name, rev, tree))
                if name == "tendcf":
                    if detect_tendcf_tools_changed(repo_path, prev_rev, rev):
                        tools_changed = True

    return GitPinVerificationResult(
        verified_inputs=tuple(verified_inputs),
        non_descendant_pins=tuple(non_descendant),
        tools_changed=tools_changed,
    )


_TENDCF_TOOLS_CHANGE_PATHS = (
    "tools/",
    "schema/",
    "deploy/ci/site-private-release.yml",
)


def detect_tendcf_tools_changed(repo_path: Path, prev_rev: str, rev: str) -> bool:
    """True iff `tools/`, `schema/`, or `deploy/ci/site-private-release.yml` changed between `prev_rev` and `rev`."""
    if not _TUF.GIT_HASH_RE.match(prev_rev) or not _TUF.GIT_HASH_RE.match(rev):
        raise ReleasePipelineError("REFUSED: invalid git revision in detect_tendcf_tools_changed")
    if prev_rev == rev:
        return False
    r_diff = _run_git(
        repo_path,
        ["diff", "--name-only", prev_rev, rev, "--", *_TENDCF_TOOLS_CHANGE_PATHS],
        label="tendcf tools/schema/release-template diff",
    )
    if r_diff.returncode != 0:
        raise ReleasePipelineError(
            f"REFUSED: Gate 5 cannot diff tendcf tools/schema/release-template between {prev_rev} and {rev}"
        )
    return bool(r_diff.stdout.strip())


def detect_tendcf_policy_changed(repo_path: Path, prev_rev: str, rev: str) -> bool:
    """True iff `policy/` changed between `prev_rev` and `rev` (PR #161 R3 H3)."""
    if not _TUF.GIT_HASH_RE.match(prev_rev) or not _TUF.GIT_HASH_RE.match(rev):
        raise ReleasePipelineError("REFUSED: invalid git revision in detect_tendcf_policy_changed")
    if prev_rev == rev:
        return False
    r_diff = _run_git(
        repo_path,
        ["diff", "--name-only", prev_rev, rev, "--", "policy/"],
        label="tendcf policy/ diff",
    )
    if r_diff.returncode != 0:
        raise ReleasePipelineError(
            f"REFUSED: Gate 5 cannot diff tendcf policy/ between {prev_rev} and {rev}"
        )
    return bool(r_diff.stdout.strip())


def _verify_pin_only_site_locks(
    previous_lock_doc: Mapping[str, Any],
    candidate_lock_doc: Mapping[str, Any],
) -> None:
    """Refuse a pin-only tools/schema bump if ANY site.lock input or field outside `inputs.tendcf` changed (PR #161 R3/R4 H1)."""
    if not isinstance(previous_lock_doc, Mapping) or not isinstance(candidate_lock_doc, Mapping):
        raise ReleasePipelineError("REFUSED: pin-only lock comparison requires parsed site.lock objects")
    prev_inputs = previous_lock_doc.get("inputs")
    cand_inputs = candidate_lock_doc.get("inputs")
    if not isinstance(prev_inputs, Mapping) or not isinstance(cand_inputs, Mapping):
        raise ReleasePipelineError("REFUSED: pin-only lock comparison requires site.lock.inputs objects")
    if "tendcf" not in prev_inputs or "tendcf" not in cand_inputs:
        raise ReleasePipelineError("REFUSED: pin-only lock comparison requires inputs.tendcf in both locks")
    prev_t = prev_inputs["tendcf"]
    cand_t = cand_inputs["tendcf"]
    if not isinstance(prev_t, Mapping) or not isinstance(cand_t, Mapping):
        raise ReleasePipelineError("REFUSED: pin-only lock comparison requires object inputs.tendcf")
    if prev_t.get("type") != "git" or cand_t.get("type") != "git":
        raise ReleasePipelineError(
            f"REFUSED: pin-only tendcf tools/schema release requires inputs.tendcf.type='git' "
            f"(got prev={prev_t.get('type')!r}, cand={cand_t.get('type')!r})"
        )
    if prev_t.get("url") != cand_t.get("url"):
        raise ReleasePipelineError(
            "REFUSED: pin-only tendcf tools/schema release cannot change inputs.tendcf.url"
        )
    extra_t_keys = sorted((set(cand_t.keys()) | set(prev_t.keys())) - {"type", "url", "ref", "rev", "tree"})
    if extra_t_keys:
        raise ReleasePipelineError(
            f"REFUSED: unexpected field(s) {extra_t_keys!r} in inputs.tendcf during pin-only check"
        )

    prev_other = dict(previous_lock_doc)
    prev_other["inputs"] = {k: v for k, v in prev_inputs.items() if k != "tendcf"}
    cand_other = dict(candidate_lock_doc)
    cand_other["inputs"] = {k: v for k, v in cand_inputs.items() if k != "tendcf"}
    if _TUF.jcs_bytes(prev_other) != _TUF.jcs_bytes(cand_other):
        changed_inputs = sorted(
            (set(prev_other["inputs"]) ^ set(cand_other["inputs"]))
            | {
                k
                for k in (set(prev_other["inputs"]) & set(cand_other["inputs"]))
                if _TUF.jcs_bytes(prev_other["inputs"][k]) != _TUF.jcs_bytes(cand_other["inputs"][k])
            }
        )
        changed_fields = sorted(
            k
            for k in (set(prev_other) | set(cand_other)) - {"inputs"}
            if _TUF.jcs_bytes(prev_other.get(k)) != _TUF.jcs_bytes(cand_other.get(k))
        )
        raise ReleasePipelineError(
            "REFUSED: tendcf tools/schema bump requires a pin-only release with all non-tendcf site.lock "
            f"inputs and fields unchanged (changed inputs={changed_inputs!r}, fields={changed_fields!r})"
        )


def _resolve_git_tree_hash(repo_dir: Path, ref: str = "HEAD") -> str:
    r = _run_git(repo_dir, ["rev-parse", "--verify", f"{ref}^{{tree}}"], label=f"{repo_dir} {ref} tree")
    tree = r.stdout.strip()
    if r.returncode != 0 or not _TUF.GIT_HASH_RE.match(tree):
        raise ReleasePipelineError(f"REFUSED: cannot resolve immutable Git tree for {ref!r} in {repo_dir}")
    return tree


def _list_git_tree_entries_excluding_lock(
    repo_dir: Path, tree_hash: str
) -> tuple[dict[str, tuple[str, str, str]], str | None]:
    """List immutable Git tree entries `(mode, obj_type, oid)` excluding `site.lock`, plus `site.lock` blob OID (PR #161 R3 M2)."""
    if not _TUF.GIT_HASH_RE.match(tree_hash):
        raise ReleasePipelineError(f"REFUSED: invalid Git tree hash {tree_hash!r}")
    try:
        proc = subprocess.run(
            _git_offline_argv(repo_dir, "ls-tree", "-r", "-z", tree_hash),
            capture_output=True,
            text=False,
            env=_git_offline_env(),
            timeout=30,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise ReleasePipelineError(f"REFUSED: git ls-tree failed for {repo_dir}: {exc}") from exc
    if proc.returncode != 0:
        raise ReleasePipelineError(
            f"REFUSED: git ls-tree -r -z {tree_hash} failed in {repo_dir}: {proc.stderr.decode('utf-8', 'replace').strip()}"
        )
    entries: dict[str, tuple[str, str, str]] = {}
    lock_oid: str | None = None
    for raw_rec in proc.stdout.split(b"\x00"):
        if not raw_rec:
            continue
        if b"\t" not in raw_rec:
            raise ReleasePipelineError(f"REFUSED: malformed git ls-tree record in {repo_dir}")
        meta_b, path_b = raw_rec.split(b"\t", 1)
        parts = meta_b.decode("ascii").split(" ")
        if len(parts) != 3:
            raise ReleasePipelineError(f"REFUSED: malformed git ls-tree metadata {meta_b!r}")
        mode_str, obj_type, oid = parts
        rel_path = path_b.decode("utf-8", "surrogateescape")
        if rel_path == "site.lock":
            if obj_type != "blob" or mode_str not in ("100644", "100755"):
                raise ReleasePipelineError(
                    f"REFUSED: site.lock in {repo_dir} must be a regular Git blob (got {mode_str} {obj_type})"
                )
            lock_oid = oid
            continue
        entries[rel_path] = (mode_str, obj_type, oid)
    return entries, lock_oid


def _open_existing_dir_nofollow(dir_path: Path, *, label: str) -> int:
    """Open an existing directory walking EVERY component with `O_DIRECTORY | O_NOFOLLOW` (refusing symlink roots/ancestors, PR #161 R4 M2)."""
    raw_str = os.fspath(dir_path)
    if not raw_str or "\x00" in raw_str:
        raise ReleasePipelineError(f"REFUSED: invalid directory path {dir_path!r} for {label}")
    dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    parts = list(dir_path.parts)
    if dir_path.is_absolute():
        rel_parts = parts[1:]
        if sys.platform == "darwin" and rel_parts and rel_parts[0] in ("var", "tmp"):
            rel_parts = ["private", *rel_parts]
        cur_fd = os.open("/", os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_CLOEXEC", 0))
    else:
        rel_parts = [p for p in parts if p not in ("", ".")]
        cur_fd = os.open(".", os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_CLOEXEC", 0))
    if any(p in ("", ".", "..") for p in rel_parts):
        os.close(cur_fd)
        raise ReleasePipelineError(f"REFUSED: traversal segment in {label}: {dir_path!r}")
    try:
        for comp in rel_parts:
            try:
                nxt_fd = os.open(comp, dir_flags, dir_fd=cur_fd)
            except OSError as exc:
                raise ReleasePipelineError(
                    f"REFUSED: symlink or non-directory component {comp!r} in {label} ({dir_path}): {exc}"
                ) from exc
            os.close(cur_fd)
            cur_fd = nxt_fd
        st = os.fstat(cur_fd)
        if not stat.S_ISDIR(st.st_mode):
            raise ReleasePipelineError(f"REFUSED: {label} is not a directory: {dir_path}")
        return cur_fd
    except BaseException:
        os.close(cur_fd)
        raise


def _snapshot_site_dir_strict(site_dir: Path) -> dict[str, tuple[Any, ...]]:
    """Pinned no-follow directory snapshot using descriptor-relative `O_NOFOLLOW | O_NONBLOCK` opens and `fstat` validation (PR #161 R4 M2)."""
    snap: dict[str, tuple[Any, ...]] = {}
    dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    file_flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    root_fd = _open_existing_dir_nofollow(site_dir, label="site directory")

    def _walk(cur_fd: int, rel_prefix: str) -> None:
        saw_child = False
        for name in sorted(os.listdir(cur_fd)):
            rel = name if not rel_prefix else f"{rel_prefix}/{name}"
            if rel in (".git", "site.lock"):
                continue
            saw_child = True
            try:
                st = os.stat(name, dir_fd=cur_fd, follow_symlinks=False)
            except OSError as exc:
                raise ReleasePipelineError(f"REFUSED: cannot lstat {rel!r} in {site_dir}: {exc}") from exc
            if stat.S_ISLNK(st.st_mode):
                try:
                    target = os.readlink(name, dir_fd=cur_fd)
                except OSError as exc:
                    raise ReleasePipelineError(f"REFUSED: symlink {rel!r} changed during snapshot: {exc}") from exc
                snap[rel] = ("L", target)
            elif stat.S_ISDIR(st.st_mode):
                try:
                    sub_fd = os.open(name, dir_flags, dir_fd=cur_fd)
                except OSError as exc:
                    raise ReleasePipelineError(
                        f"REFUSED: directory {rel!r} became non-directory or symlink during snapshot: {exc}"
                    ) from exc
                try:
                    if not stat.S_ISDIR(os.fstat(sub_fd).st_mode):
                        raise ReleasePipelineError(f"REFUSED: {rel!r} is not a directory after open")
                    _walk(sub_fd, rel)
                finally:
                    os.close(sub_fd)
            elif stat.S_ISREG(st.st_mode):
                try:
                    ffd = os.open(name, file_flags, dir_fd=cur_fd)
                except OSError as exc:
                    raise ReleasePipelineError(
                        f"REFUSED: regular file {rel!r} became symlink or unreadable during snapshot: {exc}"
                    ) from exc
                try:
                    fst = os.fstat(ffd)
                    if not stat.S_ISREG(fst.st_mode):
                        raise ReleasePipelineError(
                            f"REFUSED: entry {rel!r} changed from regular file to mode {oct(fst.st_mode)} during snapshot"
                        )
                    h = hashlib.sha256()
                    while True:
                        chunk = os.read(ffd, 65536)
                        if not chunk:
                            break
                        h.update(chunk)
                    norm_mode = 0o755 if (fst.st_mode & stat.S_IXUSR) else 0o644
                    snap[rel] = ("F", norm_mode, h.hexdigest())
                finally:
                    os.close(ffd)
            else:
                snap[rel] = ("O", st.st_mode)
        if rel_prefix and not saw_child:
            snap[rel_prefix] = ("D",)

    try:
        _walk(root_fd, "")
    finally:
        os.close(root_fd)
    return snap


def _hash_site_tree_single_pass(
    site_dir: Path,
    *,
    hash_len: int = 40,
    require_lock: bool = False,
    label: str = "site tree root",
) -> tuple[str, str, str | None, dict[str, Any] | None]:
    """Single-pass pinned no-follow traversal returning `(full_tree_oid, tree_without_lock_oid, lock_sha256, lock_doc)` (PR #161 R5 M1/L1).

    Reads each file and directory ONCE under pinned `O_DIRECTORY|O_NOFOLLOW` / `O_RDONLY|O_NOFOLLOW|O_NONBLOCK`
    descriptors with `fstat` validation, uses Git's exact owner-execute bit (`stat.S_IXUSR`) for `100755` vs `100644`,
    and derives both the full Git tree OID and the lock-excluded Git tree OID from the exact same entry records.
    """
    if hash_len == 40:
        new_hash = hashlib.sha1
    elif hash_len == 64:
        new_hash = hashlib.sha256
    else:
        raise ReleasePipelineError(f"REFUSED: unsupported Git tree hash length {hash_len}")

    dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    file_flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    root_fd = _open_existing_dir_nofollow(site_dir, label=label)
    lock_sha256: str | None = None
    lock_doc: dict[str, Any] | None = None

    def _serialize_tree(entries: list[tuple[bytes, bytes, bytes, bytes]]) -> bytes:
        entries.sort(key=lambda item: item[0])
        payload = b"".join(mode_b + b" " + name_b + b"\x00" + oid_b for _, mode_b, name_b, oid_b in entries)
        th = new_hash(f"tree {len(payload)}\x00".encode("ascii"))
        th.update(payload)
        return th.digest()

    def _hash_dir(cur_fd: int, rel_prefix: str) -> tuple[bytes, bytes | None]:
        nonlocal lock_sha256, lock_doc
        entries: list[tuple[bytes, bytes, bytes, bytes]] = []
        nolock_entries: list[tuple[bytes, bytes, bytes, bytes]] = []
        for name in os.listdir(cur_fd):
            rel = name if not rel_prefix else f"{rel_prefix}/{name}"
            if not rel_prefix and name == ".git":
                continue
            name_b = os.fsencode(name)
            try:
                st = os.stat(name, dir_fd=cur_fd, follow_symlinks=False)
            except OSError as exc:
                raise ReleasePipelineError(f"REFUSED: cannot lstat {rel!r} while hashing site tree: {exc}") from exc
            if stat.S_ISLNK(st.st_mode):
                if not rel_prefix and name == "site.lock" and require_lock:
                    raise ReleasePipelineError(f"REFUSED: {label}/site.lock must be a regular non-symlink file")
                target_b = os.fsencode(os.readlink(name, dir_fd=cur_fd))
                bh = new_hash(f"blob {len(target_b)}\x00".encode("ascii"))
                bh.update(target_b)
                rec = (name_b, b"120000", name_b, bh.digest())
                entries.append(rec)
                if rel_prefix or name != "site.lock":
                    nolock_entries.append(rec)
            elif stat.S_ISDIR(st.st_mode):
                if not rel_prefix and name == "site.lock" and require_lock:
                    raise ReleasePipelineError(f"REFUSED: {label}/site.lock must be a regular file, not a directory")
                try:
                    sub_fd = os.open(name, dir_flags, dir_fd=cur_fd)
                except OSError as exc:
                    raise ReleasePipelineError(
                        f"REFUSED: directory {rel!r} changed to symlink/non-dir while hashing site tree: {exc}"
                    ) from exc
                try:
                    if not stat.S_ISDIR(os.fstat(sub_fd).st_mode):
                        raise ReleasePipelineError(f"REFUSED: {rel!r} is not a directory after open")
                    sub_oid, _ = _hash_dir(sub_fd, rel)
                finally:
                    os.close(sub_fd)
                rec = (name_b + b"/", b"40000", name_b, sub_oid)
                entries.append(rec)
                if rel_prefix or name != "site.lock":
                    nolock_entries.append(rec)
            elif stat.S_ISREG(st.st_mode):
                is_root_lock = (not rel_prefix) and (name == "site.lock")
                try:
                    ffd = os.open(name, file_flags, dir_fd=cur_fd)
                except OSError as exc:
                    raise ReleasePipelineError(
                        f"REFUSED: regular file {rel!r} changed during site tree hash: {exc}"
                    ) from exc
                try:
                    fst = os.fstat(ffd)
                    if not stat.S_ISREG(fst.st_mode):
                        raise ReleasePipelineError(
                            f"REFUSED: entry {rel!r} changed from regular file to mode {oct(fst.st_mode)} while hashing site tree"
                        )
                    fsize = fst.st_size
                    if is_root_lock and require_lock and fsize > 1024 * 1024:
                        raise ReleasePipelineError(f"REFUSED: {label}/site.lock exceeds 1 MiB")
                    bh = new_hash(f"blob {fsize}\x00".encode("ascii"))
                    lock_chunks: list[bytes] | None = [] if (is_root_lock and require_lock) else None
                    total = 0
                    while True:
                        chunk = os.read(ffd, 65536)
                        if not chunk:
                            break
                        total += len(chunk)
                        if lock_chunks is not None:
                            if total > 1024 * 1024:
                                raise ReleasePipelineError(f"REFUSED: {label}/site.lock exceeds 1 MiB")
                            lock_chunks.append(chunk)
                        bh.update(chunk)
                    if total != fsize:
                        raise ReleasePipelineError(
                            f"REFUSED: regular file {rel!r} changed size ({fsize} -> {total}) during site tree hash"
                        )
                    # Git indexes regular files as 100755 iff the owner execute bit (0o100 / S_IXUSR) is set (R5 L1).
                    mode_b = b"100755" if (fst.st_mode & stat.S_IXUSR) else b"100644"
                    rec = (name_b, mode_b, name_b, bh.digest())
                    entries.append(rec)
                    if is_root_lock:
                        if lock_chunks is not None:
                            lock_raw = b"".join(lock_chunks)
                            lock_doc, _, lock_sha256 = _parse_site_lock_bytes(lock_raw, label=f"{label}/site.lock")
                    else:
                        nolock_entries.append(rec)
                finally:
                    os.close(ffd)
            else:
                raise ReleasePipelineError(
                    f"REFUSED: special non-Git entry {rel!r} (mode {oct(st.st_mode)}) forbidden in site tree"
                )
        if rel_prefix and not entries:
            raise ReleasePipelineError(
                f"REFUSED: empty directory {rel_prefix!r} cannot belong to a materialized Git tree"
            )
        full_oid = _serialize_tree(entries)
        nolock_oid = _serialize_tree(nolock_entries) if not rel_prefix else None
        return full_oid, nolock_oid

    try:
        full_b, nolock_b = _hash_dir(root_fd, "")
    finally:
        os.close(root_fd)
    if require_lock and (lock_sha256 is None or lock_doc is None):
        raise ReleasePipelineError(f"REFUSED: {label} missing required regular file site.lock")
    assert nolock_b is not None
    return full_b.hex(), nolock_b.hex(), lock_sha256, lock_doc


def _compute_git_tree_oid_nofollow(site_dir: Path, *, hash_len: int = 40) -> str:
    """Compute exact Git tree OID (SHA-1 40-hex or SHA-256 64-hex) strictly via pinned no-follow descriptors (PR #161 R4/R5 M1/M2/L1)."""
    full_oid, _, _, _ = _hash_site_tree_single_pass(site_dir, hash_len=hash_len, require_lock=False)
    return full_oid


def _verify_pin_only_site_dirs_equal(published_site_dir: Path, head_site_dir: Path) -> None:
    """Refuse a pin-only tools/schema bump if ANY file, mode bit, or file/dir symlink outside `site.lock` differs (PR #161 R3/R4 H2/M2)."""
    pub_snap = _snapshot_site_dir_strict(published_site_dir)
    head_snap = _snapshot_site_dir_strict(head_site_dir)
    if pub_snap != head_snap:
        changed = sorted(
            (set(pub_snap) ^ set(head_snap))
            | {k for k in (set(pub_snap) & set(head_snap)) if pub_snap[k] != head_snap[k]}
        )
        raise ReleasePipelineError(
            "REFUSED: tendcf tools/schema bump requires a pin-only release with unchanged site data "
            f"(split site data changes {changed[:10]!r} into a separate PR)"
        )


def decide_job_a_mode(
    *,
    tendcf_repo: Path,
    prev_tendcf_rev: str,
    head_tendcf_rev: str,
    published_site_dir: Path | None = None,
    head_site_dir: Path,
    published_site_tree: str | None = None,
    head_site_tree: str | None = None,
    previous_release_dir: Path | None = None,
    trusted_tuf_root_path: Path | None = None,
    previous_hwm_path: Path | None = None,
    now: datetime.datetime | None = None,
    base_site_dir: Path | None = None,
) -> str:
    """Select `'compile'` vs `'carry-forward-pin-only'` for Job A against the authenticated published site tree (PR #161 R3 H1/H2/H3/M2)."""
    pub_dir = published_site_dir if published_site_dir is not None else base_site_dir
    if pub_dir is None:
        raise ReleasePipelineError("REFUSED: decide_job_a_mode requires published_site_dir")

    expected_prev_lock_sha256: str | None = None
    if previous_release_dir is not None:
        if trusted_tuf_root_path is None or previous_hwm_path is None:
            raise ReleasePipelineError(
                "REFUSED: decide_job_a_mode with previous_release_dir requires trusted_tuf_root_path and previous_hwm_path"
            )
        try:
            trusted_root_bytes = _TUF.read_regular_file_nofollow(
                trusted_tuf_root_path, max_bytes=MAX_FILE_BYTES, label="trusted TUF root.json"
            )
        except _TUF.TufReleaseError as exc:
            raise ReleasePipelineError(str(exc)) from exc
        prev_hwm = _TUF.load_high_water_mark(previous_hwm_path)
        if prev_hwm is None:
            raise ReleasePipelineError(f"REFUSED: missing durable HWM at {previous_hwm_path}")
        baseline = load_authenticated_previous_release(
            previous_release_dir,
            trusted_tuf_root_bytes=trusted_root_bytes,
            previous_release_version=prev_hwm.targets_version,
            previous_hwm=prev_hwm,
            now=now,
        )
        assert baseline.verified_release is not None
        custom = baseline.verified_release.targets.custom
        auth_tendcf_rev = custom.get("tendcf_rev")
        auth_site_tree = custom.get("site_private_tree")
        auth_lock_sha = custom.get("site_lock_sha256")
        if auth_tendcf_rev != prev_tendcf_rev:
            raise ReleasePipelineError(
                f"REFUSED: prev_tendcf_rev ({prev_tendcf_rev}) != authenticated published tendcf_rev ({auth_tendcf_rev})"
            )
        if not isinstance(auth_site_tree, str) or not _TUF.GIT_HASH_RE.match(auth_site_tree):
            raise ReleasePipelineError("REFUSED: authenticated prior release missing valid site_private_tree")
        if published_site_tree is not None and published_site_tree != auth_site_tree:
            raise ReleasePipelineError(
                f"REFUSED: published_site_tree ({published_site_tree}) != authenticated published site_private_tree ({auth_site_tree})"
            )
        published_site_tree = auth_site_tree
        if isinstance(auth_lock_sha, str) and auth_lock_sha:
            expected_prev_lock_sha256 = auth_lock_sha

    if prev_tendcf_rev == head_tendcf_rev:
        return "compile"
    if not detect_tendcf_tools_changed(tendcf_repo, prev_tendcf_rev, head_tendcf_rev):
        return "compile"

    # R3 H3: Refuse combined tools/schema + policy/ pin moves so policy-tree.tar is never silently stale!
    if detect_tendcf_policy_changed(tendcf_repo, prev_tendcf_rev, head_tendcf_rev):
        raise ReleasePipelineError(
            "REFUSED: tendcf pin range modifies both tools/schema/release-template and policy/ "
            "(split policy changes into an independent release; change-process.md §4/§6, H3)"
        )

    use_git_trees = (pub_dir / ".git").exists() and (head_site_dir / ".git").exists()
    if use_git_trees:
        actual_pub_tree = _resolve_git_tree_hash(pub_dir, "HEAD")
        actual_head_tree = _resolve_git_tree_hash(head_site_dir, "HEAD")
        if published_site_tree is not None and actual_pub_tree != published_site_tree:
            raise ReleasePipelineError(
                f"REFUSED: published site tree ({actual_pub_tree}) != expected published_site_tree ({published_site_tree})"
            )
        if head_site_tree is not None and actual_head_tree != head_site_tree:
            raise ReleasePipelineError(
                f"REFUSED: candidate site tree ({actual_head_tree}) != expected head_site_tree ({head_site_tree})"
            )
        pub_entries, pub_lock_oid = _list_git_tree_entries_excluding_lock(pub_dir, actual_pub_tree)
        head_entries, head_lock_oid = _list_git_tree_entries_excluding_lock(head_site_dir, actual_head_tree)
        if pub_lock_oid is None or head_lock_oid is None:
            raise ReleasePipelineError("REFUSED: site.lock missing from published or candidate Git tree")
        deadline = time.monotonic() + 30.0
        pub_lock_raw = _read_git_blob_bounded(
            pub_dir, pub_lock_oid, max_bytes=1024 * 1024, label="published site.lock", deadline=deadline
        )
        head_lock_raw = _read_git_blob_bounded(
            head_site_dir, head_lock_oid, max_bytes=1024 * 1024, label="candidate site.lock", deadline=deadline
        )
        pub_lock_doc, _, pub_lock_sha = _parse_site_lock_bytes(pub_lock_raw, label="published site.lock")
        head_lock_doc, _, _ = _parse_site_lock_bytes(head_lock_raw, label="candidate site.lock")
    else:
        if published_site_tree is not None or head_site_tree is not None:
            raise ReleasePipelineError(
                "REFUSED: expected site tree hash provided but site directory is not a Git repository"
            )
        pub_entries = _snapshot_site_dir_strict(pub_dir)
        head_entries = _snapshot_site_dir_strict(head_site_dir)
        pub_lock_doc, _, pub_lock_sha = load_site_lock_plugin_free(pub_dir / "site.lock")
        head_lock_doc, _, _ = load_site_lock_plugin_free(head_site_dir / "site.lock")

    if expected_prev_lock_sha256 is not None and not hmac.compare_digest(pub_lock_sha, expected_prev_lock_sha256):
        raise ReleasePipelineError(
            f"REFUSED: published site.lock SHA-256 ({pub_lock_sha}) != authenticated prior release "
            f"site_lock_sha256 ({expected_prev_lock_sha256})"
        )
    if pub_lock_doc["inputs"]["tendcf"]["rev"] != prev_tendcf_rev:
        raise ReleasePipelineError(
            f"REFUSED: published site.lock tendcf rev ({pub_lock_doc['inputs']['tendcf']['rev']}) != prev_tendcf_rev ({prev_tendcf_rev})"
        )
    if head_lock_doc["inputs"]["tendcf"]["rev"] != head_tendcf_rev:
        raise ReleasePipelineError(
            f"REFUSED: candidate site.lock tendcf rev ({head_lock_doc['inputs']['tendcf']['rev']}) != head_tendcf_rev ({head_tendcf_rev})"
        )

    # R3 H1: Compare parsed site.lock objects with ONLY inputs.tendcf allowed to change!
    _verify_pin_only_site_locks(pub_lock_doc, head_lock_doc)

    # R3 H2 + M2: Compare published vs candidate site trees (mode bits, symlinks incl. dir symlinks, blobs/submodules)!
    if pub_entries != head_entries:
        changed = sorted(
            (set(pub_entries) ^ set(head_entries))
            | {k for k in (set(pub_entries) & set(head_entries)) if pub_entries[k] != head_entries[k]}
        )
        raise ReleasePipelineError(
            "REFUSED: tendcf tools/schema bump requires a pin-only release with unchanged site data "
            f"(split site data changes {changed[:10]!r} into a separate PR)"
        )
    return "carry-forward-pin-only"


def _open_verified_parent_dir_fd(
    output_dir: Path,
    *,
    flush_existing_ancestors: bool = False,
) -> tuple[int, str]:
    """Walk EVERY ancestor component of `output_dir` with `O_NOFOLLOW` and return `(parent_fd, leaf_name)` (M3).

    Refuses any symlink anywhere in the ancestor chain or at `output_dir` itself, and refuses
    a non-empty existing `output_dir`. On macOS, normalizes only the OS root aliases `/var`
    -> `/private/var` and `/tmp` -> `/private/tmp` before walking every component with `O_NOFOLLOW`.
    """
    raw_str = os.fspath(output_dir)
    if not raw_str or "\x00" in raw_str:
        raise ReleasePipelineError(f"REFUSED: invalid materialize destination {output_dir!r}")
    dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)

    is_abs = output_dir.is_absolute()
    parts = list(output_dir.parts)
    if is_abs:
        if len(parts) < 2:
            raise ReleasePipelineError(f"REFUSED: cannot materialize directly onto filesystem root {output_dir!r}")
        rel_parts = parts[1:]
        if sys.platform == "darwin" and rel_parts and rel_parts[0] in ("var", "tmp"):
            rel_parts = ["private", *rel_parts]
        cur_fd = os.open("/", os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_CLOEXEC", 0))
    else:
        rel_parts = [p for p in parts if p not in ("", ".")]
        if not rel_parts:
            raise ReleasePipelineError(f"REFUSED: invalid relative materialize destination {output_dir!r}")
        cur_fd = os.open(".", os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_CLOEXEC", 0))

    if any(p in ("", ".", "..") for p in rel_parts):
        os.close(cur_fd)
        raise ReleasePipelineError(f"REFUSED: materialize destination contains traversal segment: {output_dir!r}")

    parent_parts = rel_parts[:-1]
    leaf_name = rel_parts[-1]
    try:
        for _idx, comp in enumerate(parent_parts):
            created_ancestor = False
            try:
                st = os.stat(comp, dir_fd=cur_fd, follow_symlinks=False)
            except FileNotFoundError:
                try:
                    os.mkdir(comp, 0o755, dir_fd=cur_fd)
                except OSError as exc:
                    raise ReleasePipelineError(
                        f"REFUSED: cannot create materialize ancestor component {comp!r} of {output_dir}: {exc}"
                    ) from exc
                created_ancestor = True
            except OSError as exc:
                raise ReleasePipelineError(
                    f"REFUSED: cannot inspect materialize ancestor component {comp!r} of {output_dir}: {exc}"
                ) from exc
            else:
                if stat.S_ISLNK(st.st_mode):
                    raise ReleasePipelineError(
                        f"REFUSED: symlinked ancestor component {comp!r} forbidden in materialize destination {output_dir} (M3)"
                    )
                if not stat.S_ISDIR(st.st_mode):
                    raise ReleasePipelineError(
                        f"REFUSED: non-directory ancestor component {comp!r} in materialize destination {output_dir}"
                    )
            if created_ancestor:
                # PR #161 R7 M2 + R8 M1: durably flush the containing directory after each newly created ancestor mkdir
                # before releasing its descriptor. If that flush fails, remove the just-created empty directory under
                # pinned cur_fd (surfacing any rollback error) so a retry cannot skip confirming this ancestor entry.
                try:
                    _TUF._durable_fsync_fd(cur_fd)
                except OSError as fsync_exc:
                    cleanup_note = ""
                    try:
                        os.rmdir(comp, dir_fd=cur_fd)
                    except OSError as rm_exc:
                        cleanup_note = (
                            f"; rollback rmdir of newly created ancestor {comp!r} failed ({rm_exc}); "
                            f"ancestor durability uncertain"
                        )
                    else:
                        try:
                            _TUF._durable_fsync_fd(cur_fd)
                        except OSError as rec_exc:
                            cleanup_note = f"; rollback parent fsync after removing {comp!r} failed ({rec_exc})"
                    raise ReleasePipelineError(
                        f"REFUSED: durable directory fsync failed after creating ancestor {comp!r} of {output_dir}: "
                        f"{fsync_exc}{cleanup_note}"
                    ) from fsync_exc
            elif flush_existing_ancestors:
                # PR #161 R8 M1 + R9 M1: durably flush existing containing directories too so even an ancestor
                # retained after a prior failed mkdir+rmdir sequence cannot reach publication without a confirmed
                # base fsync. Only suppress read-only-mount fsync refusals when `cur_fd` is positively identified
                # as a read-only mount via `fstatvfs(ST_RDONLY)` (a read-only mount can never hold a newly created
                # or retained ancestor); any writable directory fails closed on EINVAL/ENOTSUP/EOPNOTSUPP/EIO.
                try:
                    _TUF._durable_fsync_fd(cur_fd)
                except OSError as exc:
                    is_ro_mount = False
                    st_rdonly = getattr(os, "ST_RDONLY", 0)
                    if st_rdonly and hasattr(os, "fstatvfs"):
                        try:
                            is_ro_mount = bool(os.fstatvfs(cur_fd).f_flag & st_rdonly)
                        except OSError:
                            is_ro_mount = False
                    if not (
                        is_ro_mount
                        and exc.errno
                        in (
                            errno.EROFS,
                            errno.EINVAL,
                            errno.ENOTSUP,
                            getattr(errno, "EOPNOTSUPP", errno.ENOTSUP),
                        )
                    ):
                        raise ReleasePipelineError(
                            f"REFUSED: durable directory fsync failed for existing ancestor containing {comp!r} "
                            f"of {output_dir}: {exc}"
                        ) from exc
            try:
                nxt_fd = os.open(comp, dir_flags, dir_fd=cur_fd)
            except OSError as exc:
                raise ReleasePipelineError(
                    f"REFUSED: cannot safely open materialize ancestor {comp!r} of {output_dir}: {exc}"
                ) from exc
            os.close(cur_fd)
            cur_fd = nxt_fd

        # Inspect leaf inside anchored parent_fd.
        try:
            st_leaf = os.stat(leaf_name, dir_fd=cur_fd, follow_symlinks=False)
        except FileNotFoundError:
            pass
        except OSError as exc:
            raise ReleasePipelineError(f"REFUSED: cannot inspect materialize destination {output_dir}: {exc}") from exc
        else:
            if stat.S_ISLNK(st_leaf.st_mode):
                raise ReleasePipelineError(f"REFUSED: materialize destination must not be a symlink: {output_dir}")
            if not stat.S_ISDIR(st_leaf.st_mode):
                raise ReleasePipelineError(f"REFUSED: materialize destination exists and is not a directory: {output_dir}")
            leaf_fd = os.open(leaf_name, dir_flags, dir_fd=cur_fd)
            try:
                if os.listdir(leaf_fd):
                    raise ReleasePipelineError(
                        f"REFUSED: materialize destination {output_dir} already exists and is non-empty "
                        "(stale files from a previous tree would break exact materialization, M2)"
                    )
            finally:
                os.close(leaf_fd)
        return cur_fd, leaf_name
    except BaseException:
        os.close(cur_fd)
        raise


def _rmtree_dir_fd(parent_fd: int, name: str, *, _prefix: str = "") -> list[str]:
    """Best-effort unlink/rmdir of a private staging directory strictly under `parent_fd`, returning any cleanup errors (PR #161 R7 L1)."""
    dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    rel_self = f"{_prefix}/{name}" if _prefix else name
    errors: list[str] = []
    try:
        sub_fd = os.open(name, dir_flags, dir_fd=parent_fd)
    except FileNotFoundError:
        return errors
    except OSError as exc:
        errors.append(f"open {rel_self}: {exc}")
        return errors
    try:
        try:
            entries = sorted(os.listdir(sub_fd))
        except OSError as exc:
            errors.append(f"listdir {rel_self}: {exc}")
            entries = []
        for entry in entries:
            rel_entry = f"{rel_self}/{entry}"
            try:
                st = os.stat(entry, dir_fd=sub_fd, follow_symlinks=False)
            except FileNotFoundError:
                continue
            except OSError as exc:
                errors.append(f"stat {rel_entry}: {exc}")
                continue
            if stat.S_ISDIR(st.st_mode):
                errors.extend(_rmtree_dir_fd(sub_fd, entry, _prefix=rel_self))
            else:
                try:
                    os.unlink(entry, dir_fd=sub_fd)
                except FileNotFoundError:
                    pass
                except OSError as exc:
                    errors.append(f"unlink {rel_entry}: {exc}")
    finally:
        os.close(sub_fd)
    try:
        os.rmdir(name, dir_fd=parent_fd)
    except FileNotFoundError:
        pass
    except OSError as exc:
        errors.append(f"rmdir {rel_self}: {exc}")
    return errors


MAX_MATERIALIZE_ENTRIES = 16384
MAX_MATERIALIZE_FILE_BYTES = 16 * 1024 * 1024  # 16 MiB per file for site/tendcf materialization
MAX_MATERIALIZE_TOTAL_BYTES = 128 * 1024 * 1024  # 128 MiB total tree payload for materialization


def materialize_git_tree_exact(
    repo_path: Path,
    commit_or_tree: str,
    output_dir: Path,
    *,
    expected_tree: str | None = None,
    max_entries: int = MAX_MATERIALIZE_ENTRIES,
    max_file_bytes: int = MAX_MATERIALIZE_FILE_BYTES,
    max_total_bytes: int = MAX_MATERIALIZE_TOTAL_BYTES,
    timeout_seconds: float = 30.0,
) -> str:
    """Materialize raw Git blob bytes into a dir-fd-anchored private staging dir, then publish atomically (H4, M2-M6).

    Never invokes `git archive` or `git checkout`, uses `--no-replace-objects --no-lazy-fetch`
    with bounded streaming readers under a single monotonic wall-clock deadline, verifies EVERY
    ancestor component with `O_NOFOLLOW`, refuses symlinked/case-colliding/non-empty destinations,
    and writes + renames strictly anchored to `parent_fd`.
    Returns the verified Git tree hash.
    """
    if not _TUF.GIT_HASH_RE.match(commit_or_tree):
        raise ReleasePipelineError(f"REFUSED: materialize-tree invalid git hash {commit_or_tree!r}")

    deadline = time.monotonic() + timeout_seconds
    r_tree = _run_git(repo_path, ["rev-parse", "--verify", f"{commit_or_tree}^{{tree}}"], label="materialize-tree rev-parse")
    if r_tree.returncode != 0 or not _TUF.GIT_HASH_RE.match(r_tree.stdout.strip()):
        raise ReleasePipelineError(f"REFUSED: materialize-tree cannot resolve {commit_or_tree} in {repo_path}")
    actual_tree = r_tree.stdout.strip()
    if expected_tree is not None and actual_tree != expected_tree:
        raise ReleasePipelineError(
            f"REFUSED: materialize-tree {commit_or_tree} has tree {actual_tree} != expected {expected_tree}"
        )

    entries = _iter_git_ls_tree_long_bounded(
        repo_path,
        actual_tree,
        max_entries=max_entries,
        max_file_bytes=max_file_bytes,
        max_total_bytes=max_total_bytes,
        deadline=deadline,
    )

    dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    write_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)

    parent_fd, leaf_name = _open_verified_parent_dir_fd(output_dir)
    stage_name = f".materialize-tree-{secrets.token_hex(12)}"
    stage_created = False
    total_written = 0
    try:
        os.mkdir(stage_name, 0o700, dir_fd=parent_fd)
        stage_created = True
        stage_fd = os.open(stage_name, dir_flags, dir_fd=parent_fd)
        try:
            for mode_str, _obj_type, oid, size_val, rel_path in entries:
                parts = rel_path.split("/")
                blob_bytes = _read_git_blob_bounded(
                    repo_path,
                    oid,
                    max_bytes=max_file_bytes,
                    label=rel_path,
                    deadline=deadline,
                )
                if size_val is not None and len(blob_bytes) != size_val:
                    raise ReleasePipelineError(f"REFUSED: git blob size mismatch while materializing {rel_path!r}")
                total_written += len(blob_bytes)
                if total_written > max_total_bytes:
                    raise ReleasePipelineError(
                        f"REFUSED: materialize-tree {actual_tree} exceeded {max_total_bytes} total bytes (M3)"
                    )

                # Walk/create subdirectories strictly inside stage_fd via O_NOFOLLOW dir-fds.
                cur_fd = os.dup(stage_fd)
                try:
                    for sub in parts[:-1]:
                        try:
                            os.mkdir(sub, 0o755, dir_fd=cur_fd)
                        except FileExistsError:
                            pass
                        nxt = os.open(sub, dir_flags, dir_fd=cur_fd)
                        os.close(cur_fd)
                        cur_fd = nxt
                    file_mode = 0o755 if mode_str == "100755" else 0o644
                    ffd = os.open(parts[-1], write_flags, mode=file_mode, dir_fd=cur_fd)
                    try:
                        os.fchmod(ffd, file_mode)
                        view = memoryview(blob_bytes)
                        written = 0
                        while written < len(view):
                            n = os.write(ffd, view[written:])
                            if n <= 0:
                                raise OSError("short write returning 0 bytes")
                            written += n
                    finally:
                        os.close(ffd)
                finally:
                    os.close(cur_fd)
            os.fchmod(stage_fd, 0o755)
        finally:
            os.close(stage_fd)

        # Re-verify empty destination directly inside parent_fd right before atomic rename.
        try:
            st_leaf = os.stat(leaf_name, dir_fd=parent_fd, follow_symlinks=False)
        except FileNotFoundError:
            pass
        else:
            if stat.S_ISLNK(st_leaf.st_mode) or not stat.S_ISDIR(st_leaf.st_mode):
                raise ReleasePipelineError(f"REFUSED: materialize destination changed to non-directory/symlink: {output_dir}")
            lfd = os.open(leaf_name, dir_flags, dir_fd=parent_fd)
            try:
                if os.listdir(lfd):
                    raise ReleasePipelineError(f"REFUSED: materialize destination became non-empty: {output_dir}")
            finally:
                os.close(lfd)
            os.rmdir(leaf_name, dir_fd=parent_fd)

        os.rename(stage_name, leaf_name, src_dir_fd=parent_fd, dst_dir_fd=parent_fd)
        stage_created = False
    except BaseException:
        if stage_created:
            _rmtree_dir_fd(parent_fd, stage_name)
        raise
    finally:
        os.close(parent_fd)
    return actual_tree


# Strict non-executable site-data allowlist (`change-process.md` §6, H5/H6):
# ONLY files whose exact name or data-directory extension matches a dedicated data-only
# parser are exempt — `.gitattributes` and any non-matching extension under `policy/`,
# `device-trust/`, or `plugins/keyring/` (e.g. `.py`, `.sh`, `.yml`, `.json` helper) are
# ALWAYS included, ANY executable (`0o111`) file is ALWAYS included, AND any exempt path
# referenced by `.github/**` in base or head is FORCE-INCLUDED in the sensitive digest!
_ORDINARY_NONEXEC_SITE_DATA_FILES: frozenset[str] = frozenset(
    {
        "services.yml",
        "roles.yml",
        "launchd-writers.yml",
        "fleet.yml",
        "site.lock",
        "plugins.toml",
        ".gitignore",
        "README.md",
    }
)
_KEYRING_DATA_SUFFIXES: tuple[str, ...] = (".asc", ".gpg", ".pgp", ".rev")
# H5: Match BOTH exact exempt file paths (including root data files like `fleet.yml`) AND
# directory-level references (`device-trust`, `policy`, `plugins/keyring`) in ANY non-exempt
# privileged file anywhere in `site_root` (not just `.github/**`!).
_PRIV_EXACT_REF_RE = re.compile(
    r"(?:^|(?<=[\s\"'`=(:,]))((?:/|\./)?(?:[A-Za-z0-9._${}%+-]+/)*(?:"
    r"(?:policy|device-trust|plugins/keyring)/[A-Za-z0-9._/@+-]+"
    r"|[A-Za-z0-9._-]+-trust\.json"
    r"|fleet\.yml|services\.yml|roles\.yml|launchd-writers\.yml|site\.lock|plugins\.toml|README\.md|\.gitignore"
    r"))(?=$|[\s\"'`)=:,;\]}])"
)
_PRIV_DIR_REF_RE = re.compile(
    r"(?:^|(?<=[\s\"'`=(:,]))((?:/|\./)?(?:[A-Za-z0-9._${}%+-]+/)*(?:device-trust|policy|plugins/keyring))/?(?=$|[\s\"'`)=:,;\]}*])"
)
# Untrusted Job A workflow reads ordinary site data by design (never privileged); all other
# non-exempt files in `site_root` (privileged workflows, actions, signer/helper scripts) bind
# any exempt data file or directory they reference!
_UNTRUSTED_JOB_A_WORKFLOW_PATHS: frozenset[str] = frozenset(
    {
        ".github/workflows/tendcf-job-a.yml",
    }
)
# Standard protected release workflow passes `site.lock` and `plugins.toml` to dedicated Gate 1/5
# verifiers; those two files are still bound whenever referenced by ANY other privileged file!
_STANDARD_RELEASE_WORKFLOW_PATHS: frozenset[str] = frozenset(
    {
        ".github/workflows/tendcf-release.yml",
    }
)


def _is_ordinary_nonexec_site_data(rel_path: str, is_exec: bool) -> bool:
    if is_exec:
        return False
    if rel_path in _ORDINARY_NONEXEC_SITE_DATA_FILES:
        return True
    lower = rel_path.lower()
    if rel_path.startswith("device-trust/") and lower.endswith(".json"):
        return True
    if rel_path.startswith("plugins/keyring/") and lower.endswith(_KEYRING_DATA_SUFFIXES):
        return True
    if rel_path.startswith("policy/") and lower.endswith(".cf"):
        return True
    # Host device-trust JSON files at site root (e.g. `mac-trust.json`, never `tuf-root.json` or `site-trust-root.json`).
    if "/" not in rel_path and rel_path.endswith("-trust.json"):
        return True
    return False


def _canonical_release_workflow_sha256() -> str | None:
    """Return exact SHA-256 of canonical in-tree `deploy/ci/site-private-release.yml` (H3)."""
    tpl = Path(__file__).resolve().parent.parent / "deploy" / "ci" / "site-private-release.yml"
    try:
        data = _TUF.read_regular_file_nofollow(tpl, max_bytes=MAX_FILE_BYTES, label="site-private-release.yml")
    except Exception:  # noqa: BLE001
        return None
    return hashlib.sha256(data).hexdigest()


MAX_PRIV_DEP_SCAN_BYTES = 16 * 1024 * 1024
MAX_PRIV_DEP_SCAN_FILES = 512
MAX_PRIV_DEP_MAX_ENUM_FILES = 16384
MAX_PRIV_DEP_JSON_BYTES = 1 * 1024 * 1024
MAX_PRIV_DEP_JSON_NODES = 50000
MAX_PRIV_DEP_PYTHON_BYTES = 512 * 1024
MAX_PRIV_DEP_PYTHON_TOKENS = 50000
MAX_PRIV_DEP_YAML_LINES = 50000
MAX_PRIV_DEP_GLOB_COMPARISONS = 100000
MAX_PRIV_DEP_RESOLVE_STEPS = 200000
MAX_PRIV_DEP_ACTION_DEPTH = 32
MAX_PRIV_DEP_ALIAS_STEPS = 16384
MAX_PRIV_DEP_FSTRING_KEYS = 256
MAX_PRIV_DEP_FSTRING_PATS_PER_KEY = 16
MAX_PRIV_DEP_INPUT_EXPANSION_BYTES = 2 * 1024 * 1024
MAX_PRIV_DEP_SINGLE_EXPANSION_BYTES = 256 * 1024
_PRIV_QUOTED_STR_RE = re.compile(r'"((?:[^"\\\r\n]|\\.){1,512})"|\'((?:[^\'\\\r\n]|\\.){1,512})\'')
_PRIV_YAML_VAL_RE = re.compile(r":\s+([^\r\n#]+)")
_PRIV_NONSPACE_RE = re.compile(r"\S+")
_WF_REF_FILTER_EVENTS: frozenset[str] = frozenset(
    {"push", "pull_request", "pull_request_target", "workflow_run"}
)
_WF_REF_FILTER_KEYS: frozenset[str] = frozenset(
    {"branches", "branches-ignore", "tags", "tags-ignore"}
)
_WF_GITHUB_REPO_EXPR_RE = re.compile(r"^\$\{\{\s*github\.repository\s*\}\}$", re.IGNORECASE)
_WF_ACTION_PATH_PREFIX_RE = re.compile(r"^\$\{\{\s*github\.action_path\s*\}\}/+", re.IGNORECASE)
_WF_INPUT_EXPR_RE = re.compile(r"^\$\{\{\s*inputs\.([A-Za-z0-9_-]+)\s*\}\}$", re.IGNORECASE)
_WF_INPUT_INLINE_RE = re.compile(r"\$\{\{\s*inputs\.([A-Za-z0-9_-]+)\s*\}\}", re.IGNORECASE)
_CHECKOUT_PREFIX_NAMES: frozenset[str] = frozenset(
    {
        "head",
        "base",
        "merged",
        "site",
        "site-root",
        "site-private",
        "prev",
        "prev-published",
        "candidate",
        "workspace",
        "checkout",
        "repo",
        "src",
    }
)


def _normalize_site_repo_slug(site_repo: str | None) -> str | None:
    """Normalize a repository URL or `owner/repo` string to lowercase `owner/repo` (R18 H1)."""
    if not site_repo:
        return None
    s = site_repo.strip()
    if "://" in s:
        s = s.split("://", 1)[1]
        if "/" in s:
            s = s.split("/", 1)[1]
    s = s.strip("/")
    if s.lower().endswith(".git"):
        s = s[:-4]
    return s.lower() if s else None


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"forbidden non-JSON numeric constant {token!r}")


def _strip_leading_dot_slashes(s: str) -> str:
    """Strip leading `./` segments in a single O(n) pass with at most one slice (R19 M2)."""
    i = 0
    n = len(s)
    while i + 1 < n and s[i] == "." and s[i + 1] == "/":
        i += 2
    return s[i:] if i else s


_PY_QUALIFIED_ALWAYS_SHELL: frozenset[tuple[str, str]] = frozenset(
    {
        ("os", "system"),
        ("os", "popen"),
        ("posix", "system"),
        ("posix", "popen"),
        ("nt", "system"),
        ("nt", "popen"),
        ("subprocess", "getoutput"),
        ("subprocess", "getstatusoutput"),
        ("asyncio", "create_subprocess_shell"),
        ("asyncio.subprocess", "create_subprocess_shell"),
    }
)
_PY_QUALIFIED_SUBPROCESS: frozenset[tuple[str, str]] = frozenset(
    {
        ("subprocess", "run"),
        ("subprocess", "Popen"),
        ("subprocess", "call"),
        ("subprocess", "check_call"),
        ("subprocess", "check_output"),
    }
)
_PY_QUALIFIED_SPAWN_V: frozenset[tuple[str, str]] = frozenset(
    (mod, fn) for mod in ("os", "posix", "nt") for fn in ("spawnv", "spawnve", "spawnvp", "spawnvpe")
)
_PY_QUALIFIED_SPAWN_L: frozenset[tuple[str, str]] = frozenset(
    (mod, fn) for mod in ("os", "posix", "nt") for fn in ("spawnl", "spawnlp")
)
_PY_QUALIFIED_SPAWN_LE: frozenset[tuple[str, str]] = frozenset(
    (mod, fn) for mod in ("os", "posix", "nt") for fn in ("spawnle", "spawnlpe")
)
_PY_QUALIFIED_EXEC_V: frozenset[tuple[str, str]] = frozenset(
    (mod, fn) for mod in ("os", "posix", "nt") for fn in ("execv", "execve", "execvp", "execvpe")
)
_PY_QUALIFIED_EXEC_L: frozenset[tuple[str, str]] = frozenset(
    (mod, fn) for mod in ("os", "posix", "nt") for fn in ("execl", "execlp")
)
_PY_QUALIFIED_EXEC_LE: frozenset[tuple[str, str]] = frozenset(
    (mod, fn) for mod in ("os", "posix", "nt") for fn in ("execle", "execlpe")
)
_PY_QUALIFIED_ASYNC_EXEC: frozenset[tuple[str, str]] = frozenset(
    {("asyncio", "create_subprocess_exec"), ("asyncio.subprocess", "create_subprocess_exec")}
)
_PY_QUALIFIED_PTY_SPAWN: frozenset[tuple[str, str]] = frozenset({("pty", "spawn")})
_PY_QUALIFIED_EXEC_FUNCS: frozenset[tuple[str, str]] = (
    _PY_QUALIFIED_SPAWN_V
    | _PY_QUALIFIED_SPAWN_L
    | _PY_QUALIFIED_SPAWN_LE
    | _PY_QUALIFIED_EXEC_V
    | _PY_QUALIFIED_EXEC_L
    | _PY_QUALIFIED_EXEC_LE
    | _PY_QUALIFIED_ASYNC_EXEC
    | _PY_QUALIFIED_PTY_SPAWN
)


def _utf8_span_bytes_bounded(s: str, start: int, end: int, limit: int) -> tuple[int, bool]:
    """Count exact UTF-8 byte length of `s[start:end]` without slicing or encoding past `limit` (R24 M1)."""
    n_chars = end - start
    if n_chars <= 0:
        return 0, False
    if n_chars > limit:
        return n_chars, True
    if s.isascii():
        return n_chars, False
    total = 0
    for idx in range(start, end):
        cp = ord(s[idx])
        if cp < 0x80:
            total += 1
        elif cp < 0x800:
            total += 2
        elif cp < 0x10000:
            total += 3
        else:
            total += 4
        if total > limit:
            return total, True
    return total, False


def _interpolate_workflow_inputs_bounded(
    s: str,
    inputs_map: Mapping[str, str] | None,
    *,
    budget_left: int = MAX_PRIV_DEP_INPUT_EXPANSION_BYTES,
    single_cap: int = MAX_PRIV_DEP_SINGLE_EXPANSION_BYTES,
    inputs_index: tuple[dict[str, str], dict[str, int]] | None = None,
) -> tuple[str, int, bool]:
    """Expand inline `${{ inputs.<name> }}` references lazily charging UTF-8 bytes BEFORE slicing or allocating (R22-R24 M1).

    Returns `(expanded_str, expanded_utf8_bytes_charged, exhausted)`.
    """
    if "${{" not in s or (not inputs_map and inputs_index is None):
        return s, 0, False
    cap = min(budget_left, single_cap)
    if cap < 0:
        return "", 0, True
    if inputs_index is not None:
        lower_vals, size_cache = inputs_index
    else:
        assert inputs_map is not None
        lower_vals = {k.lower(): v for k, v in inputs_map.items()}
        size_cache = {}
    pieces: list[str] = []
    out_bytes = 0
    last_end = 0
    matched_any = False
    for m in _WF_INPUT_INLINE_RE.finditer(s):
        lit_b, lit_ex = _utf8_span_bytes_bounded(s, last_end, m.start(), cap - out_bytes)
        if lit_ex:
            return "", out_bytes + lit_b, True
        if m.start() > last_end:
            pieces.append(s[last_end : m.start()])
            out_bytes += lit_b
        key_low = m.group(1).lower()
        val = lower_vals.get(key_low)
        if val is not None:
            matched_any = True
            cached_b = size_cache.get(key_low)
            if cached_b is not None:
                repl_b = cached_b
                if repl_b > cap - out_bytes:
                    return "", out_bytes + repl_b, True
            else:
                repl_b, repl_ex = _utf8_span_bytes_bounded(val, 0, len(val), cap - out_bytes)
                if repl_ex:
                    return "", out_bytes + repl_b, True
                size_cache[key_low] = repl_b
            pieces.append(val)
            out_bytes += repl_b
        else:
            m_b, m_ex = _utf8_span_bytes_bounded(s, m.start(), m.end(), cap - out_bytes)
            if m_ex:
                return "", out_bytes + m_b, True
            pieces.append(s[m.start() : m.end()])
            out_bytes += m_b
        last_end = m.end()
    if not matched_any:
        return s, 0, False
    tail_b, tail_ex = _utf8_span_bytes_bounded(s, last_end, len(s), cap - out_bytes)
    if tail_ex:
        return "", out_bytes + tail_b, True
    if last_end < len(s):
        pieces.append(s[last_end:])
        out_bytes += tail_b
    return "".join(pieces), out_bytes, False
_PY_SHELL_MODULES: frozenset[str] = frozenset(
    {"os", "posix", "nt", "subprocess", "asyncio", "asyncio.subprocess", "pty"}
)
_PY_LOG_METHOD_NAMES: frozenset[str] = frozenset(
    {"debug", "info", "warning", "warn", "error", "critical", "exception", "fatal", "log"}
)
_PY_NON_FILE_LOG_SINKS: frozenset[tuple[str, str]] = frozenset(
    {
        ("builtins", "print"),
        ("warnings", "warn"),
        ("sys", "exit"),
    }
    | {("logging", m) for m in _PY_LOG_METHOD_NAMES}
)
_PY_FILE_CONSUMER_QUALIFIED: frozenset[tuple[str, str]] = frozenset(
    {
        ("builtins", "open"),
        ("io", "open"),
        ("glob", "glob"),
        ("glob", "iglob"),
        ("fnmatch", "fnmatch"),
        ("fnmatch", "fnmatchcase"),
        ("fnmatch", "filter"),
        ("fileinput", "input"),
        ("linecache", "getline"),
        ("zipfile", "ZipFile"),
        ("tarfile", "open"),
        ("sqlite3", "connect"),
        ("importlib.util", "spec_from_file_location"),
        ("runpy", "run_path"),
    }
    | {("pathlib", m) for m in ("Path", "PurePath", "PosixPath", "WindowsPath")}
    | {
        (mod, fn)
        for mod in ("os", "posix", "nt")
        for fn in (
            "open",
            "stat",
            "lstat",
            "listdir",
            "scandir",
            "walk",
            "access",
            "readlink",
            "realpath",
            "remove",
            "unlink",
            "rename",
            "replace",
            "chdir",
            "chmod",
            "chown",
            "link",
            "symlink",
            "mkdir",
            "makedirs",
        )
    }
    | {
        (mod, fn)
        for mod in ("os.path", "posixpath", "ntpath")
        for fn in (
            "join",
            "normpath",
            "abspath",
            "realpath",
            "exists",
            "isfile",
            "isdir",
            "islink",
            "getsize",
            "getmtime",
            "expanduser",
            "expandvars",
        )
    }
    | {
        ("shutil", fn)
        for fn in (
            "copy",
            "copy2",
            "copyfile",
            "copytree",
            "move",
            "rmtree",
            "unpack_archive",
            "make_archive",
        )
    }
)
_PY_PATH_CONSUMER_METHODS: frozenset[str] = frozenset(
    {
        "open",
        "read_text",
        "read_bytes",
        "write_text",
        "write_bytes",
        "glob",
        "rglob",
        "iterdir",
        "stat",
        "lstat",
        "exists",
        "is_file",
        "is_dir",
        "resolve",
        "joinpath",
        "with_name",
        "with_suffix",
        "read_file",
    }
)
_SHELL_INTERPRETER_BASENAMES: frozenset[str] = frozenset(
    {"sh", "bash", "zsh", "dash", "ash", "ksh", "fish", "csh", "tcsh", "cmd", "cmd.exe", "powershell", "pwsh"}
)


def _strip_token_punctuation(raw_tok: str) -> str:
    clean = raw_tok.strip("\"'`(),;{}")
    while len(clean) >= 2 and clean[0] == "[" and clean[1] in "\"'":
        clean = clean[1:].lstrip("\"'")
    while len(clean) >= 2 and clean[-1] == "]" and clean[-2] in "\"'":
        clean = clean[:-1].rstrip("\"'")
    return clean


def _stream_shlex_tokens(text: str) -> Any:
    """Stream POSIX shell tokens in O(1) memory without materializing a token list (R17 M4)."""
    lex = shlex.shlex(text, posix=True)
    lex.whitespace_split = True
    lex.commenters = ""
    while True:
        tok = lex.get_token()
        if tok is None:
            break
        yield tok


class _WorkflowYamlUnsupported(Exception):
    """Raised when a workflow YAML uses unsupported/invalid syntax or exceeds node budget (fail-closed)."""


def _parse_workflow_yaml_strict(
    text: str,
    *,
    max_nodes: int = MAX_PRIV_DEP_JSON_NODES,
    max_lines: int = MAX_PRIV_DEP_YAML_LINES,
) -> dict[str, Any]:
    """Bounded, pure-stdlib structural YAML parser for GitHub Actions workflows (R17 H2/M1/M2, R18 M1).

    Supports block mappings, indented & indentless block sequences, single/multiline flow `{...}` & `[...]`,
    single/double quoted strings, and literal/folded block scalars (`|`, `>`). Raises `_WorkflowYamlUnsupported`
    on anchors/aliases/tags/tabs/duplicate keys/syntax errors/line or node overflow so callers fail closed cleanly.
    """
    n_len = len(text)
    nodes = 0
    max_depth = 64

    def _tick(extra: int = 1) -> None:
        nonlocal nodes
        nodes += extra
        if nodes > max_nodes:
            raise _WorkflowYamlUnsupported("workflow YAML node budget exceeded")

    # Precompute line start/end offsets with strict cap BEFORE appending (R18 M1).
    line_bounds: list[tuple[int, int]] = []
    pos = 0
    while pos <= n_len:
        if len(line_bounds) >= max_lines:
            raise _WorkflowYamlUnsupported(f"workflow YAML exceeds maximum {max_lines} physical lines")
        nl = text.find("\n", pos)
        if nl == -1:
            end = n_len - 1 if (n_len > pos and text[n_len - 1] == "\r") else n_len
            line_bounds.append((pos, end))
            break
        end = nl - 1 if (nl > pos and text[nl - 1] == "\r") else nl
        line_bounds.append((pos, end))
        pos = nl + 1

    def _find_line_after(char_pos: int) -> int:
        # Binary search for first line whose start offset >= char_pos (or containing char_pos if remainder is blank/comment).
        lo, hi = 0, len(line_bounds)
        while lo < hi:
            mid = (lo + hi) // 2
            if line_bounds[mid][1] < char_pos:
                lo = mid + 1
            else:
                hi = mid
        if lo < len(line_bounds):
            _, lend = line_bounds[lo]
            rem = text[char_pos:lend].strip()
            if not rem or rem.startswith("#"):
                return lo + 1
            raise _WorkflowYamlUnsupported(f"unexpected trailing content after flow value: {rem!r}")
        return lo

    def _parse_quoted_at(p: int) -> tuple[str, int]:
        q = text[p]
        if q == "'":
            i = p + 1
            buf: list[str] = []
            while i < n_len:
                ch = text[i]
                if ch == "'":
                    if i + 1 < n_len and text[i + 1] == "'":
                        buf.append("'")
                        i += 2
                        continue
                    return "".join(buf), i + 1
                buf.append(ch)
                i += 1
            raise _WorkflowYamlUnsupported("unterminated single-quoted string")
        # Double-quoted
        i = p + 1
        while i < n_len:
            ch = text[i]
            if ch == "\\":
                i += 2
                continue
            if ch == '"':
                raw_inner = text[p + 1 : i]
                return _decode_quoted_literal(raw_inner, is_double=True), i + 1
            i += 1
        raise _WorkflowYamlUnsupported("unterminated double-quoted string")

    def _skip_flow_ws(p: int) -> int:
        while p < n_len:
            ch = text[p]
            if ch in " \t\r\n":
                p += 1
            elif ch == "#":
                nl = text.find("\n", p)
                p = n_len if nl == -1 else nl + 1
            else:
                break
        return p

    def _parse_flow_value(p: int, depth: int) -> tuple[Any, int]:
        if depth > max_depth:
            raise _WorkflowYamlUnsupported("flow nesting depth exceeded")
        _tick()
        p = _skip_flow_ws(p)
        if p >= n_len:
            raise _WorkflowYamlUnsupported("unexpected EOF in flow collection")
        ch = text[p]
        if ch in "&*!":
            raise _WorkflowYamlUnsupported(f"unsupported YAML directive/alias {ch!r}")
        if ch in ("'", '"'):
            return _parse_quoted_at(p)
        if ch == "[":
            p += 1
            items: list[Any] = []
            while True:
                p = _skip_flow_ws(p)
                if p >= n_len:
                    raise _WorkflowYamlUnsupported("unterminated flow sequence")
                if text[p] == "]":
                    return items, p + 1
                val, p = _parse_flow_value(p, depth + 1)
                items.append(val)
                p = _skip_flow_ws(p)
                if p < n_len and text[p] == ",":
                    p += 1
                    continue
                if p < n_len and text[p] == "]":
                    return items, p + 1
                raise _WorkflowYamlUnsupported("expected ',' or ']' in flow sequence")
        if ch == "{":
            p += 1
            mapping: dict[str, Any] = {}
            while True:
                p = _skip_flow_ws(p)
                if p >= n_len:
                    raise _WorkflowYamlUnsupported("unterminated flow mapping")
                if text[p] == "}":
                    return mapping, p + 1
                if text[p] in ("'", '"'):
                    key, p = _parse_quoted_at(p)
                else:
                    kstart = p
                    while p < n_len and text[p] not in ":{}[],\r\n":
                        p += 1
                    key = text[kstart:p].strip()
                if not key or key.startswith(("&", "*", "!")):
                    raise _WorkflowYamlUnsupported(f"invalid flow mapping key {key!r}")
                p = _skip_flow_ws(p)
                if p >= n_len or text[p] != ":":
                    raise _WorkflowYamlUnsupported(f"expected ':' after flow key {key!r}")
                p += 1
                p = _skip_flow_ws(p)
                if p < n_len and text[p] in (",", "}"):
                    val: Any = None
                else:
                    val, p = _parse_flow_value(p, depth + 1)
                if key in mapping:
                    raise _WorkflowYamlUnsupported(f"duplicate flow mapping key {key!r}")
                mapping[key] = val
                p = _skip_flow_ws(p)
                if p < n_len and text[p] == ",":
                    p += 1
                    continue
                if p < n_len and text[p] == "}":
                    return mapping, p + 1
                raise _WorkflowYamlUnsupported("expected ',' or '}' in flow mapping")
        # Plain flow scalar
        start = p
        while p < n_len:
            c = text[p]
            if c in ",]}\r\n":
                break
            if c == "#" and p > start and text[p - 1] in " \t":
                break
            p += 1
        return text[start:p].strip(), p

    def _strip_unquoted_comment(s: str) -> str:
        for idx_c, ch in enumerate(s):
            if ch == "#" and (idx_c == 0 or s[idx_c - 1] in " \t"):
                return s[:idx_c].rstrip()
        return s.rstrip()

    def _split_mapping_line(s: str) -> tuple[str, str] | None:
        if not s:
            return None
        if s[0] in ("'", '"'):
            q = s[0]
            i = 1
            while i < len(s):
                if q == '"' and s[i] == "\\":
                    i += 2
                    continue
                if q == "'" and s[i] == "'" and i + 1 < len(s) and s[i + 1] == "'":
                    i += 2
                    continue
                if s[i] == q:
                    after = s[i + 1 :].lstrip(" ")
                    if after.startswith(":"):
                        rest = after[1:]
                        if rest == "" or rest[0] == " ":
                            raw_k = s[1:i]
                            key = raw_k.replace("''", "'") if q == "'" else _decode_quoted_literal(raw_k, is_double=True)
                            return key, rest.lstrip(" ")
                    return None
                i += 1
            return None
        for idx_c, ch in enumerate(s):
            if ch == "#":
                return None
            if ch == ":":
                if idx_c + 1 == len(s) or s[idx_c + 1] == " ":
                    key = s[:idx_c].strip()
                    if key:
                        return key, s[idx_c + 1 :].lstrip(" ")
        return None

    def _is_block_scalar_header(rest: str) -> bool:
        core = _strip_unquoted_comment(rest).strip()
        if not core or core[0] not in ("|", ">"):
            return False
        tail = core[1:]
        return all(ch in "+-0123456789" for ch in tail) and len(tail) <= 2

    def _parse_single_scalar(rest: str) -> str:
        r = rest.strip()
        if not r:
            return ""
        if r[0] in ("&", "*", "!"):
            raise _WorkflowYamlUnsupported(f"unsupported YAML alias/anchor/tag in scalar: {r!r}")
        if r[0] in ("'", '"'):
            q = r[0]
            i = 1
            while i < len(r):
                if q == '"' and r[i] == "\\":
                    i += 2
                    continue
                if q == "'" and r[i] == "'" and i + 1 < len(r) and r[i + 1] == "'":
                    i += 2
                    continue
                if r[i] == q:
                    trailing = r[i + 1 :].strip()
                    if trailing and not trailing.startswith("#"):
                        raise _WorkflowYamlUnsupported(f"unexpected trailing content after quoted scalar: {trailing!r}")
                    inner = r[1:i]
                    return inner.replace("''", "'") if q == "'" else _decode_quoted_literal(inner, is_double=True)
                i += 1
            raise _WorkflowYamlUnsupported("unterminated quoted scalar")
        return _strip_unquoted_comment(r)

    def _line_info(lidx: int) -> tuple[int, str, int]:
        s, e = line_bounds[lidx]
        line = text[s:e]
        ind = 0
        while ind < len(line) and line[ind] == " ":
            ind += 1
        if ind < len(line) and line[ind] == "\t":
            raise _WorkflowYamlUnsupported("tab indentation in workflow YAML")
        return ind, line[ind:], s + ind

    def _next_content_line(lidx: int) -> int:
        while lidx < len(line_bounds):
            _, content, _ = _line_info(lidx)
            if not content or content.startswith("#") or content in ("---", "..."):
                lidx += 1
                continue
            break
        return lidx

    def _parse_block_scalar(lidx: int, parent_indent: int) -> tuple[str, int]:
        collected: list[str] = []
        block_indent: int | None = None
        while lidx < len(line_bounds):
            s, e = line_bounds[lidx]
            raw_line = text[s:e]
            if not raw_line.strip():
                collected.append("")
                lidx += 1
                continue
            ind = 0
            while ind < len(raw_line) and raw_line[ind] == " ":
                ind += 1
            if ind <= parent_indent:
                break
            if block_indent is None:
                block_indent = ind
            collected.append(raw_line[min(ind, block_indent) :])
            lidx += 1
        return "\n".join(collected), lidx

    def _parse_value_from_rest(rest: str, rest_abs_pos: int, lidx: int, parent_indent: int, depth: int) -> tuple[Any, int]:
        r_clean = rest.strip()
        if not r_clean or r_clean.startswith("#"):
            nxt = _next_content_line(lidx + 1)
            if nxt >= len(line_bounds):
                return None, nxt
            n_ind, n_content, _ = _line_info(nxt)
            if n_ind > parent_indent:
                return _parse_block_node(nxt, n_ind, depth + 1)
            if n_ind == parent_indent and (n_content == "-" or n_content.startswith("- ")):
                return _parse_block_sequence(nxt, n_ind, depth + 1)
            return None, nxt
        if r_clean[0] in ("{", "["):
            val, end_pos = _parse_flow_value(rest_abs_pos, depth + 1)
            return val, _find_line_after(end_pos)
        if _is_block_scalar_header(r_clean):
            return _parse_block_scalar(lidx + 1, parent_indent)
        return _parse_single_scalar(r_clean), lidx + 1

    def _parse_block_sequence(lidx: int, seq_indent: int, depth: int) -> tuple[list[Any], int]:
        if depth > max_depth:
            raise _WorkflowYamlUnsupported("block sequence depth exceeded")
        _tick()
        out: list[Any] = []
        while True:
            lidx = _next_content_line(lidx)
            if lidx >= len(line_bounds):
                break
            ind, content, abs_pos = _line_info(lidx)
            if ind != seq_indent or not (content == "-" or content.startswith("- ")):
                break
            _tick()
            after_dash = content[1:]
            ws_len = len(after_dash) - len(after_dash.lstrip(" "))
            item_rest = after_dash[ws_len:]
            item_abs_pos = abs_pos + 1 + ws_len
            item_col = seq_indent + 1 + ws_len
            if not item_rest or item_rest.startswith("#"):
                nxt = _next_content_line(lidx + 1)
                if nxt >= len(line_bounds):
                    out.append(None)
                    lidx = nxt
                    break
                n_ind, _, _ = _line_info(nxt)
                if n_ind > seq_indent:
                    val, lidx = _parse_block_node(nxt, n_ind, depth + 1)
                    out.append(val)
                else:
                    out.append(None)
                    lidx = nxt
                continue
            if item_rest[0] in ("{", "["):
                val, end_pos = _parse_flow_value(item_abs_pos, depth + 1)
                out.append(val)
                lidx = _find_line_after(end_pos)
                continue
            if _is_block_scalar_header(item_rest):
                val, lidx = _parse_block_scalar(lidx + 1, seq_indent)
                out.append(val)
                continue
            kv = _split_mapping_line(item_rest)
            if kv is not None:
                k0, r0 = kv
                if k0.startswith(("&", "*", "!")) or k0 == "<<":
                    raise _WorkflowYamlUnsupported(f"unsupported mapping key {k0!r}")
                item_map: dict[str, Any] = {}
                r0_pos = item_abs_pos + item_rest.find(r0) if r0 else item_abs_pos + len(item_rest)
                v0, lidx = _parse_value_from_rest(r0, r0_pos, lidx, item_col, depth + 1)
                item_map[k0] = v0
                # Continue reading sibling keys of this sequence-item mapping at `item_col`
                while True:
                    lidx = _next_content_line(lidx)
                    if lidx >= len(line_bounds):
                        break
                    k_ind, k_content, k_abs = _line_info(lidx)
                    if k_ind != item_col or k_content == "-" or k_content.startswith("- "):
                        break
                    kv_n = _split_mapping_line(k_content)
                    if kv_n is None:
                        raise _WorkflowYamlUnsupported(f"expected mapping key at line {lidx + 1}")
                    kn, rn = kv_n
                    if kn in item_map or kn.startswith(("&", "*", "!")) or kn == "<<":
                        raise _WorkflowYamlUnsupported(f"duplicate/unsupported key {kn!r}")
                    _tick()
                    rn_pos = k_abs + k_content.find(rn) if rn else k_abs + len(k_content)
                    vn, lidx = _parse_value_from_rest(rn, rn_pos, lidx, item_col, depth + 1)
                    item_map[kn] = vn
                out.append(item_map)
                continue
            out.append(_parse_single_scalar(item_rest))
            lidx += 1
        return out, lidx

    def _parse_block_mapping(lidx: int, map_indent: int, depth: int) -> tuple[dict[str, Any], int]:
        if depth > max_depth:
            raise _WorkflowYamlUnsupported("block mapping depth exceeded")
        _tick()
        out: dict[str, Any] = {}
        while True:
            lidx = _next_content_line(lidx)
            if lidx >= len(line_bounds):
                break
            ind, content, abs_pos = _line_info(lidx)
            if ind < map_indent:
                break
            if ind > map_indent:
                raise _WorkflowYamlUnsupported(f"unexpected indentation at line {lidx + 1}")
            if content == "-" or content.startswith("- "):
                break
            kv = _split_mapping_line(content)
            if kv is None:
                raise _WorkflowYamlUnsupported(f"expected mapping entry at line {lidx + 1}")
            key, rest = kv
            if key in out or key.startswith(("&", "*", "!")) or key == "<<":
                raise _WorkflowYamlUnsupported(f"duplicate/unsupported mapping key {key!r}")
            _tick()
            rest_pos = abs_pos + content.find(rest) if rest else abs_pos + len(content)
            val, lidx = _parse_value_from_rest(rest, rest_pos, lidx, map_indent, depth + 1)
            out[key] = val
        return out, lidx

    def _parse_block_node(lidx: int, node_indent: int, depth: int) -> tuple[Any, int]:
        ind, content, abs_pos = _line_info(lidx)
        if content == "-" or content.startswith("- "):
            return _parse_block_sequence(lidx, ind, depth)
        if content[0] in ("{", "["):
            val, end_pos = _parse_flow_value(abs_pos, depth + 1)
            return val, _find_line_after(end_pos)
        if _split_mapping_line(content) is not None:
            return _parse_block_mapping(lidx, ind, depth)
        return _parse_single_scalar(content), lidx + 1

    start_lidx = _next_content_line(0)
    if start_lidx >= len(line_bounds):
        return {}
    top_ind, _, _ = _line_info(start_lidx)
    if top_ind != 0:
        raise _WorkflowYamlUnsupported("top-level workflow mapping must start at column 0")
    doc, end_lidx = _parse_block_node(start_lidx, 0, 0)
    if _next_content_line(end_lidx) < len(line_bounds):
        raise _WorkflowYamlUnsupported("unparsed trailing content in workflow YAML")
    if not isinstance(doc, dict):
        raise _WorkflowYamlUnsupported("workflow YAML top-level document must be a mapping")
    return doc


def _build_checkout_trie(prefixes: Sequence[str] | set[str] | frozenset[str]) -> dict[str, Any]:
    """Build a component-indexed prefix trie for O(path-depth) checkout-prefix resolution (R17 M3)."""
    trie: dict[str, Any] = {}
    for p in prefixes:
        norm = posixpath.normpath(p.strip().strip("/"))
        if not norm or norm in (".", "..") or norm.startswith("../"):
            continue
        node = trie
        for comp in norm.split("/"):
            node = node.setdefault(comp, {})
        node[None] = True
    return trie


_DEFAULT_CHECKOUT_TRIE: dict[str, Any] = _build_checkout_trie(_CHECKOUT_PREFIX_NAMES)


def _checkout_stripped_candidates(
    cand_root: str,
    *,
    trie: Mapping[str, Any],
    foreign_prefixes: frozenset[str] | set[str] = frozenset(),
    budget_left: int = MAX_PRIV_DEP_RESOLVE_STEPS,
) -> tuple[list[str], int, bool]:
    """Return `(candidates, steps_used, exhausted)` by peeling indexed checkout/env prefixes in O(depth) (R15 M1, R16 H2, R17 M1/M3, R18 M2).

    Enforces a strict 1,024-char path cap before component indexing and charges BOTH trie steps AND
    every allocated suffix character against `budget_left` BEFORE slicing.
    """
    if len(cand_root) > 1024:
        return [], 1, True
    out: list[str] = [cand_root]
    slash0 = cand_root.find("/")
    if slash0 == -1:
        return out, 0, False
    n_len = len(cand_root)
    comp_bounds: list[tuple[int, int]] = []
    pos_c = 0
    steps = 0
    while True:
        steps += 1
        if steps > budget_left:
            return out, steps, True
        sl = cand_root.find("/", pos_c)
        if sl == -1:
            comp_bounds.append((pos_c, n_len))
            break
        comp_bounds.append((pos_c, sl))
        pos_c = sl + 1
    n_parts = len(comp_bounds)
    pending: list[int] = [0]
    seen_pos: set[int] = {0}

    def _enqueue(nxt: int) -> bool:
        nonlocal steps
        if nxt < n_parts and nxt not in seen_pos:
            seen_pos.add(nxt)
            suffix_start = comp_bounds[nxt][0]
            alloc_chars = n_len - suffix_start
            steps += max(1, alloc_chars)
            if steps > budget_left:
                return True
            pending.append(nxt)
            if alloc_chars > 0:
                out.append(cand_root[suffix_start:])
        return False

    p_idx = 0
    while p_idx < len(pending):
        pos = pending[p_idx]
        p_idx += 1
        steps += 1
        if steps > budget_left:
            return out, steps, True
        if pos >= n_parts - 1:
            continue
        cs, ce = comp_bounds[pos]
        comp = cand_root[cs:ce]
        comp_low = comp.lower()
        # 1. Leading slash, dynamic env prefix (`${WORKSPACE}`, `$SITE_ROOT`), or `github/workspace`
        if comp == "" or any(ch in comp for ch in "${}%"):
            if _enqueue(pos + 1):
                return out, steps, True
        elif comp_low == "github" and pos + 1 < n_parts - 1:
            ns, ne = comp_bounds[pos + 1]
            if cand_root[ns:ne].lower() == "workspace":
                if _enqueue(pos + 2):
                    return out, steps, True
        # 2. Component-indexed trie walk for declared + built-in checkout prefixes (zero scan over destination list!)
        node: Mapping[str, Any] | None = trie
        j = pos
        while node is not None and j < n_parts - 1:
            steps += 1
            if steps > budget_left:
                return out, steps, True
            js, je = comp_bounds[j]
            c_part = cand_root[js:je]
            nxt_node = node.get(c_part)
            if nxt_node is None and j == pos:
                c_low = c_part.lower()
                if c_low not in foreign_prefixes:
                    nxt_node = node.get(c_low)
            if nxt_node is None:
                break
            if None in nxt_node:
                if _enqueue(j + 1):
                    return out, steps, True
            node = nxt_node
            j += 1
    return out, steps, False


def _extract_step_checkout(
    step: Any,
    *,
    site_repo_slug: str | None = None,
    inputs_map: Mapping[str, str] | None = None,
    expansion_budget_left: int = MAX_PRIV_DEP_INPUT_EXPANSION_BYTES,
    inputs_index_getter: Callable[[], tuple[tuple[dict[str, str], dict[str, int]] | None, bool]] | None = None,
) -> tuple[str | None, bool, int, bool]:
    """Return `(norm_checkout_path, is_confirmed_foreign, expansion_bytes, unresolved_or_exhausted)` for an `actions/checkout` step (R17-R25)."""
    if not isinstance(step, dict):
        return None, False, 0, False
    uses = step.get("uses")
    if not isinstance(uses, str):
        return None, False, 0, False
    uses_low = uses.strip().lower()
    if not (uses_low == "actions/checkout" or uses_low.startswith("actions/checkout@")):
        return None, False, 0, False
    with_map = step.get("with")
    if not isinstance(with_map, dict):
        return None, False, 0, False

    used_bytes = 0
    resolved_index: tuple[dict[str, str], dict[str, int]] | None = None
    index_loaded = False

    def _lazy_index() -> tuple[tuple[dict[str, str], dict[str, int]] | None, bool]:
        nonlocal resolved_index, index_loaded
        if not index_loaded:
            index_loaded = True
            if inputs_index_getter is not None:
                resolved_index, idx_ex = inputs_index_getter()
                if idx_ex:
                    return None, True
        return resolved_index, False

    raw_repo_val = with_map.get("repository")
    raw_repo: str | None = None
    if isinstance(raw_repo_val, str):
        repo_s = raw_repo_val.strip()
        if "${{" in repo_s and inputs_map:
            idx_r, idx_ex = _lazy_index()
            if idx_ex:
                return None, False, used_bytes, True
            exp_repo, b_repo, ex_repo = _interpolate_workflow_inputs_bounded(
                repo_s,
                inputs_map,
                budget_left=expansion_budget_left,
                inputs_index=idx_r,
            )
            used_bytes += b_repo
            if ex_repo:
                return None, False, used_bytes, True
            raw_repo = exp_repo.strip()
        else:
            raw_repo = repo_s
    is_confirmed_foreign = False
    if raw_repo and not _WF_GITHUB_REPO_EXPR_RE.match(raw_repo) and "${{" not in raw_repo:
        repo_slug = _normalize_site_repo_slug(raw_repo)
        # R18 H1: Only classify as foreign when `site_repo_slug` is known AND differs from `repo_slug`.
        # Explicit self-checkouts (matching `site_repo_slug`) and unknown-site calls fail closed as candidate!
        if site_repo_slug is not None and repo_slug is not None and repo_slug != site_repo_slug:
            is_confirmed_foreign = True

    raw_path_val = with_map.get("path")
    if not isinstance(raw_path_val, str):
        return None, is_confirmed_foreign, used_bytes, False
    path_s = raw_path_val.strip()
    if "${{" in path_s and inputs_map:
        idx_p, idx_ex = _lazy_index()
        if idx_ex:
            return None, is_confirmed_foreign, used_bytes, True
        exp_path, b_path, ex_path = _interpolate_workflow_inputs_bounded(
            path_s,
            inputs_map,
            budget_left=max(0, expansion_budget_left - used_bytes),
            inputs_index=idx_p,
        )
        used_bytes += b_path
        if ex_path:
            return None, is_confirmed_foreign, used_bytes, True
        raw_path = exp_path.strip()
    else:
        raw_path = path_s
    if not raw_path:
        return None, is_confirmed_foreign, used_bytes, False
    # R22 H1: An unresolved `${{ ... }}` expression in a candidate checkout destination cannot be matched
    # reliably against later reads; fail closed conservatively!
    if "${{" in raw_path:
        return None, is_confirmed_foreign, used_bytes, (not is_confirmed_foreign)
    cleaned_p = _strip_leading_dot_slashes(raw_path)
    norm_p = posixpath.normpath(cleaned_p.strip("/"))
    if not norm_p or norm_p in (".", "..") or norm_p.startswith("../"):
        return None, is_confirmed_foreign, used_bytes, False
    return norm_p, is_confirmed_foreign, used_bytes, False


def _extract_job_checkout_scope(
    job_obj: Any, *, site_repo_slug: str | None = None
) -> tuple[set[str], set[str]]:
    """Return `(candidate_paths, foreign_paths)` for all `actions/checkout` steps in one workflow job (R17 H2/M1, R18 H1)."""
    cand_paths: set[str] = set()
    foreign_paths: set[str] = set()
    if not isinstance(job_obj, dict):
        return cand_paths, foreign_paths
    steps = job_obj.get("steps")
    if not isinstance(steps, list):
        return cand_paths, foreign_paths
    for step in steps:
        norm_p, is_confirmed_foreign, _used, _unres = _extract_step_checkout(step, site_repo_slug=site_repo_slug)
        if norm_p is None:
            continue
        if is_confirmed_foreign:
            foreign_paths.add(norm_p)
            foreign_paths.add(norm_p.lower())
        else:
            cand_paths.add(norm_p)
    return cand_paths, foreign_paths


def _decode_quoted_literal(raw_inner: str, *, is_double: bool) -> str:
    if "\\" not in raw_inner:
        return raw_inner
    if is_double:
        try:
            decoded = json.loads(f'"{raw_inner}"')
            if isinstance(decoded, str):
                return decoded
        except Exception:  # noqa: BLE001
            pass
    try:
        return bytes(raw_inner, "utf-8").decode("unicode_escape")
    except Exception:  # noqa: BLE001
        return raw_inner


def _extract_privileged_referenced_site_paths(
    site_root: Path,
    *,
    site_repo: str | None = None,
) -> tuple[set[str], set[str], bool]:
    """Deterministic, bounded, O(bytes), format-aware transitive scan of privileged site dependencies (H1, H2, M1-M3).

    Returns `(exact_paths, dir_prefixes, include_all)` to feed into `_snapshot_sensitive_site_files`.
    - Strictly deterministic (ZERO wall-clock dependence, M1).
    - Streams directory enumeration with `os.scandir` and REFUSES loudly on `> MAX_PRIV_DEP_MAX_ENUM_FILES`
      entries rather than silently truncating or omitting root-level files (M1).
    - Enforces cumulative file, byte, and JSON-size/node budgets BEFORE reading/parsing/extending,
      immediately returning `include_all=True` when a deterministic budget or malformed/empty/non-UTF-8
      JSON is encountered (M1, M2, M3).
    - Treats glob/dynamic expressions (`$*?{%[]`) as dynamic BEFORE any exact-match shortcut (H1).
    - Raises `ReleasePipelineError` on unreadable privileged files rather than skipping silently (M2).
    - Authenticates `.github/workflows/tendcf-release.yml`'s `site.lock`/`plugins.toml` exemption
      strictly by exact SHA-256 match against canonical `deploy/ci/site-private-release.yml`.
    """
    exact_refs: set[str] = set()
    dir_refs: set[str] = set()
    canon_release_wf_sha = _canonical_release_workflow_sha256()
    dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    file_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        root_fd = os.open(os.fspath(site_root), dir_flags)
    except OSError as exc:
        raise ReleasePipelineError(
            f"REFUSED: cannot open site root {site_root} for privileged dependency scan: {exc} (M2)"
        ) from exc
    try:
        # Phase 1: Stream directory enumeration via `os.scandir` with strict cap BEFORE sorting (M1).
        all_files: dict[str, tuple[bool, int]] = {}  # rel_path -> (is_exec, size)
        total_entries = 0

        def _collect_dir(cur_fd: int, prefix: str) -> None:
            nonlocal total_entries
            child_names: list[tuple[str, bool, bool, int]] = []  # (name, is_dir, is_exec, size)
            dup_fd = os.dup(cur_fd)
            try:
                with os.scandir(dup_fd) as it:
                    for entry in it:
                        name = entry.name
                        if prefix == "" and name == ".git":
                            continue
                        total_entries += 1
                        if total_entries > MAX_PRIV_DEP_MAX_ENUM_FILES:
                            raise ReleasePipelineError(
                                f"REFUSED: site tree {site_root} exceeds maximum {MAX_PRIV_DEP_MAX_ENUM_FILES} "
                                "entries during sensitive-diff classification (M1)"
                            )
                        st = entry.stat(follow_symlinks=False)
                        if stat.S_ISDIR(st.st_mode):
                            child_names.append((name, True, False, 0))
                        elif stat.S_ISREG(st.st_mode):
                            is_exec = bool(st.st_mode & (stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH))
                            child_names.append((name, False, is_exec, st.st_size))
            finally:
                try:
                    os.fstat(dup_fd)
                except OSError:
                    pass
                else:
                    os.close(dup_fd)

            child_names.sort(key=lambda item: item[0])
            for name, is_dir, is_exec, fsize in child_names:
                rel = f"{prefix}/{name}" if prefix else name
                if is_dir:
                    sub_fd = os.open(name, dir_flags, dir_fd=cur_fd)
                    try:
                        _collect_dir(sub_fd, rel)
                    finally:
                        os.close(sub_fd)
                else:
                    all_files[rel] = (is_exec, fsize)

        _collect_dir(root_fd, "")
        exempt_exact_set: set[str] = {
            rel
            for rel, (is_exec, _) in all_files.items()
            if rel not in _UNTRUSTED_JOB_A_WORKFLOW_PATHS and _is_ordinary_nonexec_site_data(rel, is_exec)
        }
        ordered_all_files: tuple[str, ...] = tuple(sorted(all_files.keys()))
        ordered_exempt_all: tuple[str, ...] = tuple(sorted(exempt_exact_set))
        ordered_exempt_root: tuple[str, ...] = tuple(p for p in ordered_exempt_all if "/" not in p)
        seen_glob_patterns: set[tuple[str, bool]] = set()
        glob_comparisons = 0

        def _bind_all_conservatively() -> tuple[set[str], set[str], bool]:
            exact_refs.update(exempt_exact_set)
            dir_refs.update({"device-trust/", "policy/", "plugins/keyring/"})
            return exact_refs, dir_refs, True

        def _read_rel_bytes_pinned(rel_path: str, *, max_read_bytes: int) -> bytes | None:
            """Read exact file bytes via pinned O_NOFOLLOW fds; returns None iff size exceeds `max_read_bytes`, raises on I/O error (M2, M3)."""
            parts = rel_path.split("/")
            cur_fd = root_fd
            opened_dirs: list[int] = []
            try:
                for comp in parts[:-1]:
                    nxt = os.open(comp, dir_flags, dir_fd=cur_fd)
                    opened_dirs.append(nxt)
                    cur_fd = nxt
                ffd = os.open(parts[-1], file_flags, dir_fd=cur_fd)
                try:
                    st_f = os.fstat(ffd)
                    if not stat.S_ISREG(st_f.st_mode):
                        raise ReleasePipelineError(
                            f"REFUSED: privileged site dependency {rel_path!r} is not a regular file (M2)"
                        )
                    if st_f.st_size > max_read_bytes:
                        return None
                    chunks: list[bytes] = []
                    total = 0
                    while True:
                        c = os.read(ffd, 65536)
                        if not c:
                            break
                        total += len(c)
                        if total > max_read_bytes:
                            return None
                        chunks.append(c)
                    return b"".join(chunks)
                finally:
                    os.close(ffd)
            except ReleasePipelineError:
                raise
            except OSError as exc:
                raise ReleasePipelineError(
                    f"REFUSED: cannot read privileged site file {rel_path!r} during sensitive-diff classification: {exc} (M2)"
                ) from exc
            finally:
                for dfd in reversed(opened_dirs):
                    os.close(dfd)

        # Phase 2: Deterministic bounded O(bytes) fixed-point worklist seeded with every non-exempt privileged file.
        queue: list[str] = []
        queued: set[str] = set()
        for rel in ordered_all_files:
            is_exec, _ = all_files[rel]
            if rel in _UNTRUSTED_JOB_A_WORKFLOW_PATHS or _is_ordinary_nonexec_site_data(rel, is_exec):
                continue
            queued.add(rel)
            queue.append(rel)

        def _record_exact(cand: str, *, is_authenticated_canon_release_wf: bool) -> None:
            if not cand or cand == "." or cand.startswith(".."):
                return
            if cand in _UNTRUSTED_JOB_A_WORKFLOW_PATHS:
                return
            if is_authenticated_canon_release_wf and cand in ("site.lock", "plugins.toml"):
                return
            exact_refs.add(cand)
            if cand in all_files and cand not in queued:
                queued.add(cand)
                queue.append(cand)

        site_repo_slug = _normalize_site_repo_slug(site_repo)
        resolve_steps = 0
        file_cand_prefixes: dict[str, frozenset[str]] = {}
        file_foreign_prefixes: dict[str, frozenset[str]] = {}
        file_has_scope: set[str] = set()
        seen_scope_edges: set[tuple[str, frozenset[str], frozenset[str]]] = set()
        scanned_files: set[str] = set()
        scoped_pending: list[str] = []
        in_scoped_pending: set[str] = set()

        def _propagate_scope(
            target: str,
            cand_paths: frozenset[str],
            foreign_paths: frozenset[str],
        ) -> bool:
            """Propagate candidate prefixes (union) & foreign exclusions (intersection) transitively; returns True iff resolve budget exhausted (R18 H2, R19 H1/M3)."""
            nonlocal resolve_steps
            edge = (target, cand_paths, foreign_paths)
            if edge in seen_scope_edges:
                return False
            seen_scope_edges.add(edge)
            old_c = file_cand_prefixes.get(target, frozenset())
            old_f = file_foreign_prefixes.get(target, frozenset())
            # R19 M3: Charge deterministic scope-merge work BEFORE constructing merged sets!
            resolve_steps += 1 + len(cand_paths) + len(foreign_paths) + len(old_c) + len(old_f)
            if resolve_steps > MAX_PRIV_DEP_RESOLVE_STEPS:
                return True
            if target not in file_has_scope:
                file_has_scope.add(target)
                file_cand_prefixes[target] = cand_paths
                file_foreign_prefixes[target] = foreign_paths
                changed = True
            else:
                new_c = old_c | cand_paths
                new_f = old_f & foreign_paths
                changed = (new_c != old_c) or (new_f != old_f)
                if changed:
                    file_cand_prefixes[target] = new_c
                    file_foreign_prefixes[target] = new_f
            if changed and target not in in_scoped_pending:
                in_scoped_pending.add(target)
                scoped_pending.append(target)
            return False

        def _record_dir(dname: str) -> None:
            prefix_slash = dname.strip("/") + "/"
            if prefix_slash != "/" and prefix_slash not in dir_refs:
                dir_refs.add(prefix_slash)
                for fpath in ordered_all_files:
                    if fpath.startswith(prefix_slash) and fpath not in queued:
                        queued.add(fpath)
                        queue.append(fpath)

        def _peel_checkout_budgeted(
            cand_root: str,
            *,
            trie: Mapping[str, Any],
            foreign_prefixes: frozenset[str],
        ) -> tuple[list[str], bool]:
            nonlocal resolve_steps
            if len(cand_root) > 1024:
                return [], True
            budget_left = MAX_PRIV_DEP_RESOLVE_STEPS - resolve_steps
            if budget_left <= 0:
                resolve_steps = MAX_PRIV_DEP_RESOLVE_STEPS + 1
                return [], True
            cands, used, exhausted = _checkout_stripped_candidates(
                cand_root,
                trie=trie,
                foreign_prefixes=foreign_prefixes,
                budget_left=budget_left,
            )
            resolve_steps += used
            if exhausted or resolve_steps > MAX_PRIV_DEP_RESOLVE_STEPS:
                return [], True
            return cands, False

        def _record_resolved_exact_ref(
            raw_cand: str,
            *,
            rel_dir: str,
            source_rel: str,
            is_canon_wf: bool,
            trie: Mapping[str, Any],
            foreign_prefixes: frozenset[str],
        ) -> bool:
            """Resolve a regex-matched path through indexed checkout-prefix stripping; returns True iff raw cap or resolve budget exhausted (R16 M1, R17 M3, R18/R19 M2)."""
            if len(raw_cand) > 1024:
                return True
            trimmed = _strip_leading_dot_slashes(raw_cand.strip())
            cand_root = posixpath.normpath(trimmed)
            cand_rel = posixpath.normpath(posixpath.join(rel_dir, trimmed)) if rel_dir else None
            cands, exhausted = _peel_checkout_budgeted(
                cand_root, trie=trie, foreign_prefixes=foreign_prefixes
            )
            if exhausted:
                return True
            if cand_rel is not None and not cand_rel.startswith("..") and cand_rel not in cands:
                cands.append(cand_rel)
            for cand_opt in cands:
                if cand_opt != source_rel and (
                    cand_opt in exempt_exact_set or _is_ordinary_nonexec_site_data(cand_opt, False)
                ):
                    _record_exact(cand_opt, is_authenticated_canon_release_wf=is_canon_wf)
            return False

        def _record_resolved_dir_ref(
            raw_dir: str,
            *,
            rel_dir: str,
            trie: Mapping[str, Any],
            foreign_prefixes: frozenset[str],
        ) -> bool:
            if len(raw_dir) > 1024:
                return True
            trimmed = _strip_leading_dot_slashes(raw_dir.strip().rstrip("/"))
            cand_root = posixpath.normpath(trimmed)
            cand_rel = posixpath.normpath(posixpath.join(rel_dir, trimmed)) if rel_dir else None
            cands, exhausted = _peel_checkout_budgeted(
                cand_root, trie=trie, foreign_prefixes=foreign_prefixes
            )
            if exhausted:
                return True
            if cand_rel is not None and not cand_rel.startswith("..") and cand_rel not in cands:
                cands.append(cand_rel)
            for cand_opt in cands:
                if cand_opt in ("device-trust", "policy", "plugins/keyring"):
                    _record_dir(cand_opt)
            return False

        def _match_candidate_str(
            cand_raw: str,
            *,
            rel_dir: str,
            source_rel: str,
            is_canon_wf: bool,
            trie: Mapping[str, Any],
            foreign_prefixes: frozenset[str],
            from_structured: bool = False,
            scope_cand_paths: frozenset[str] = frozenset(),
            propagate_scope: bool = True,
        ) -> bool:
            """Match `cand_raw` against exempt site files/dirs; returns True iff any deterministic budget exhausted (R14-R19)."""
            nonlocal glob_comparisons
            if len(cand_raw) > 1024:
                return False
            s = cand_raw.strip()
            if not s or "\x00" in s or "\n" in s or "\r" in s:
                return False
            trimmed = _strip_leading_dot_slashes(s)
            cand_root = posixpath.normpath(trimmed)
            cand_rel = posixpath.normpath(posixpath.join(rel_dir, s)) if rel_dir else None
            stripped_candidates, exhausted = _peel_checkout_budgeted(
                cand_root, trie=trie, foreign_prefixes=foreign_prefixes
            )
            if exhausted:
                return True

            if propagate_scope:
                # R19 H1 & H2: ALWAYS record observed calls (even with empty scope so foreign intersections
                # drop exclusions!), and resolve BOTH regular-file helpers AND local composite action dirs
                # (`<dir>/action.yml`, `<dir>/action.yaml`) plus action-relative siblings!
                helper_targets = list(stripped_candidates)
                if cand_rel is not None and not cand_rel.startswith("..") and cand_rel not in helper_targets:
                    helper_targets.append(cand_rel)
                if rel_dir:
                    for c_opt in stripped_candidates:
                        if c_opt != cand_root and not c_opt.startswith("/"):
                            rel_opt = posixpath.normpath(posixpath.join(rel_dir, c_opt))
                            if not rel_opt.startswith("..") and rel_opt not in helper_targets:
                                helper_targets.append(rel_opt)
                for cand_opt in helper_targets:
                    if cand_opt in all_files and cand_opt not in exempt_exact_set and cand_opt != source_rel:
                        if _propagate_scope(cand_opt, scope_cand_paths, foreign_prefixes):
                            return True
                    for meta_name in ("action.yml", "action.yaml"):
                        meta_rel = meta_name if cand_opt == "." else f"{cand_opt}/{meta_name}"
                        if meta_rel in all_files and meta_rel != source_rel:
                            if _propagate_scope(meta_rel, scope_cand_paths, foreign_prefixes):
                                return True

            if any(ch in cand_root for ch in "$*?{%[]"):
                matched_dyn_dir = False
                for data_dir in ("device-trust", "policy", "plugins/keyring"):
                    needle = f"{data_dir}/"
                    if (
                        any(c.startswith(needle) for c in stripped_candidates)
                        or (cand_rel is not None and cand_rel.startswith(needle))
                    ):
                        _record_dir(data_dir)
                        matched_dyn_dir = True
                if not matched_dyn_dir and any(ch in cand_root for ch in "*?["):
                    patterns = list(stripped_candidates)
                    if cand_rel is not None and cand_rel not in patterns:
                        patterns.append(cand_rel)
                    for pat in patterns:
                        if not pat or not any(ch in pat for ch in "*?["):
                            continue
                        if not from_structured and (
                            pat in ("[", "]") or any(ch in pat for ch in "=\"'():")
                        ):
                            continue
                        if "/" in pat and "**" not in pat:
                            first_comp = pat.split("/", 1)[0]
                            if not any(ch in first_comp for ch in "*?[") and first_comp not in (
                                "device-trust",
                                "policy",
                                "plugins",
                            ):
                                continue
                        pat_key = (pat, is_canon_wf)
                        if pat_key in seen_glob_patterns:
                            continue
                        seen_glob_patterns.add(pat_key)
                        candidates = (
                            ordered_exempt_all
                            if ("**" in pat or "/" in pat)
                            else ordered_exempt_root
                        )
                        if not candidates:
                            glob_comparisons += 1
                            if glob_comparisons > MAX_PRIV_DEP_GLOB_COMPARISONS:
                                return True
                            continue
                        if glob_comparisons + len(candidates) > MAX_PRIV_DEP_GLOB_COMPARISONS:
                            glob_comparisons = MAX_PRIV_DEP_GLOB_COMPARISONS + 1
                            return True
                        for fpath in candidates:
                            glob_comparisons += 1
                            if fpath != source_rel and fnmatch.fnmatchcase(fpath, pat):
                                _record_exact(fpath, is_authenticated_canon_release_wf=is_canon_wf)

            matched_exact = False
            for cand_opt in stripped_candidates:
                if cand_opt != source_rel and cand_opt in exempt_exact_set:
                    _record_exact(cand_opt, is_authenticated_canon_release_wf=is_canon_wf)
                    matched_exact = True
            if cand_rel is not None and cand_rel != source_rel and cand_rel in exempt_exact_set:
                _record_exact(cand_rel, is_authenticated_canon_release_wf=is_canon_wf)
                matched_exact = True
            if not matched_exact and from_structured:
                for data_dir in ("device-trust", "policy", "plugins/keyring"):
                    needle = f"{data_dir}/"
                    for cand_opt in stripped_candidates:
                        if cand_opt.startswith(needle):
                            _record_exact(cand_opt, is_authenticated_canon_release_wf=is_canon_wf)
            return False

        def _scan_command_string_tokens(
            cmd_str: str,
            *,
            rel_dir: str,
            source_rel: str,
            is_canon_wf: bool,
            trie: Mapping[str, Any],
            foreign_prefixes: frozenset[str],
            scope_cand_paths: frozenset[str],
        ) -> bool:
            """Extract nested quotes and streaming shell/whitespace tokens from a shell command string (R15 H2, R18 H3, R19 H3/M1)."""
            for m in _PRIV_QUOTED_STR_RE.finditer(cmd_str):
                decoded_sub = (
                    _decode_quoted_literal(m.group(1), is_double=True)
                    if m.group(1) is not None
                    else _decode_quoted_literal(m.group(2), is_double=False)
                )
                if _match_candidate_str(
                    decoded_sub,
                    rel_dir=rel_dir,
                    source_rel=source_rel,
                    is_canon_wf=is_canon_wf,
                    trie=trie,
                    foreign_prefixes=foreign_prefixes,
                    from_structured=True,
                    scope_cand_paths=scope_cand_paths,
                ):
                    return True
            try:
                for tok in _stream_shlex_tokens(cmd_str):
                    if tok and tok != cmd_str and (
                        "." in tok or "/" in tok or any(ch in tok for ch in "$*?{%[]")
                    ):
                        if _match_candidate_str(
                            tok,
                            rel_dir=rel_dir,
                            source_rel=source_rel,
                            is_canon_wf=is_canon_wf,
                            trie=trie,
                            foreign_prefixes=foreign_prefixes,
                            scope_cand_paths=scope_cand_paths,
                        ):
                            return True
            except ValueError:
                pass
            for m in _PRIV_NONSPACE_RE.finditer(cmd_str):
                clean = _strip_token_punctuation(m.group(0))
                if clean and clean != cmd_str and (
                    "." in clean or "/" in clean or any(ch in clean for ch in "$*?{%[]")
                ):
                    if _match_candidate_str(
                        clean,
                        rel_dir=rel_dir,
                        source_rel=source_rel,
                        is_canon_wf=is_canon_wf,
                        trie=trie,
                        foreign_prefixes=foreign_prefixes,
                        scope_cand_paths=scope_cand_paths,
                    ):
                        return True
            return False

        def _scan_python_ast(
            py_source: str,
            *,
            rel_dir: str,
            source_rel: str,
            trie: Mapping[str, Any],
            foreign_prefixes: frozenset[str],
            scope_cand_paths: frozenset[str],
        ) -> bool:
            """Bounded AST-based scan for Python helpers (R19 H3/M1, R20 H2/M1/M2).

            - Enforces pre-parse byte and streaming token budgets BEFORE `ast.parse` (R20 M2).
            - Charges every queued AST child BEFORE appending to the worklist (R20 M2).
            - Resolves imported module/symbol identities & local aliases so renamed shell APIs are
              tokenized while unrelated methods like `platform.system()` do not false-hold (R20 H2, M1).
            - Conservatively handles unpacked `**kwargs` / positional `shell` on subprocess calls (R20 H2).
            - Restricts synthesized f-string (`JoinedStr`) wildcard globs to potential file/path/shell
              consumers so status-only formatted logs do not overbind ordinary root files (R20 M1).
            """
            if len(py_source) > MAX_PRIV_DEP_PYTHON_BYTES:
                return True
            tok_count = 0
            try:
                for _tok in tokenize.generate_tokens(io.StringIO(py_source).readline):
                    tok_count += 1
                    if tok_count > MAX_PRIV_DEP_PYTHON_TOKENS:
                        return True
            except (tokenize.TokenError, IndentationError, SyntaxError, ValueError):
                return True
            try:
                tree = ast.parse(py_source, filename=source_rel)
            except (SyntaxError, ValueError, RecursionError):
                return True

            # Pre-enqueue budgeted AST collection (R20 M2).
            parent_map: dict[ast.AST, ast.AST] = {}
            all_nodes: list[ast.AST] = []
            worklist: list[ast.AST] = [tree]
            enqueued = 1
            while worklist:
                cur = worklist.pop()
                all_nodes.append(cur)
                for child in ast.iter_child_nodes(cur):
                    enqueued += 1
                    if enqueued > MAX_PRIV_DEP_JSON_NODES:
                        return True
                    parent_map[child] = cur
                    worklist.append(child)

            # Pass 1: Collect imports and propagate local module/symbol aliases (R20 H2, M1).
            mod_aliases: dict[str, set[str]] = {}
            sym_aliases: dict[str, set[tuple[str, str]]] = {}
            star_modules: set[str] = set()
            assign_pairs: list[tuple[ast.AST, ast.AST]] = []

            for node in all_nodes:
                if isinstance(node, ast.Import):
                    for al in node.names:
                        if al.asname:
                            mod_aliases.setdefault(al.asname, set()).add(al.name)
                        else:
                            top = al.name.split(".", 1)[0]
                            mod_aliases.setdefault(top, set()).add(top)
                elif isinstance(node, ast.ImportFrom):
                    if node.level == 0 and node.module:
                        for al in node.names:
                            if al.name == "*":
                                star_modules.add(node.module)
                            else:
                                lname = al.asname or al.name
                                sym_aliases.setdefault(lname, set()).add((node.module, al.name))
                                mod_aliases.setdefault(lname, set()).add(f"{node.module}.{al.name}")
                elif isinstance(node, ast.Assign):
                    for tgt in node.targets:
                        assign_pairs.append((tgt, node.value))
                elif isinstance(node, ast.AnnAssign) and node.value is not None:
                    assign_pairs.append((node.target, node.value))
                elif isinstance(node, ast.NamedExpr):
                    assign_pairs.append((node.target, node.value))

            def _resolve_mod_expr(expr: ast.AST, _depth: int = 0) -> tuple[set[str], bool]:
                """Resolve possible module names for `expr`, carrying an exhaustion/uncertainty flag (R23 H1)."""
                if _depth > 12:
                    return set(), True
                if isinstance(expr, ast.Name):
                    return set(mod_aliases.get(expr.id, ())), False
                if isinstance(expr, ast.IfExp):
                    mb, hb = _resolve_mod_expr(expr.body, _depth + 1)
                    mo, ho = _resolve_mod_expr(expr.orelse, _depth + 1)
                    return mb | mo, hb or ho
                if isinstance(expr, ast.Attribute):
                    base_mods, base_h = _resolve_mod_expr(expr.value, _depth + 1)
                    return {f"{m}.{expr.attr}" for m in base_mods}, base_h
                if isinstance(expr, ast.Call):
                    callees, call_h = _resolve_call_targets(expr.func, _depth + 1)
                    if ("builtins", "__import__") in callees or ("importlib", "import_module") in callees:
                        if expr.args and isinstance(expr.args[0], ast.Constant) and isinstance(expr.args[0].value, str):
                            return {expr.args[0].value}, call_h
                        return set(), True
                    return set(), call_h
                return set(), False

            def _resolve_call_targets(
                func_expr: ast.AST, _depth: int = 0
            ) -> tuple[set[tuple[str, str]], bool]:
                if _depth > 12:
                    return set(), True
                if isinstance(func_expr, ast.IfExp):
                    tb, hb = _resolve_call_targets(func_expr.body, _depth + 1)
                    to, ho = _resolve_call_targets(func_expr.orelse, _depth + 1)
                    return tb | to, hb or ho
                if isinstance(func_expr, ast.Name):
                    name = func_expr.id
                    targets: set[tuple[str, str]] = set(sym_aliases.get(name, ()))
                    for sm in star_modules:
                        targets.add((sm, name))
                    if not targets:
                        targets.add(("builtins", name))
                    return targets, False
                if isinstance(func_expr, ast.Attribute):
                    mods, mod_h = _resolve_mod_expr(func_expr.value, _depth + 1)
                    if mods:
                        return {(m, func_expr.attr) for m in mods}, mod_h
                    return set(), mod_h
                if isinstance(func_expr, ast.Call):
                    callees, call_h = _resolve_call_targets(func_expr.func, _depth + 1)
                    if ("builtins", "getattr") in callees and len(func_expr.args) >= 2:
                        base_mods, base_h = _resolve_mod_expr(func_expr.args[0], _depth + 1)
                        if base_mods:
                            attr_arg = func_expr.args[1]
                            if isinstance(attr_arg, ast.Constant) and isinstance(attr_arg.value, str):
                                return {(m, attr_arg.value) for m in base_mods}, (call_h or base_h)
                            if base_mods & _PY_SHELL_MODULES:
                                return set(), True
                        return set(), (call_h or base_h)
                    return set(), call_h
                if isinstance(func_expr, ast.Subscript):
                    base_mods = set()
                    base_h = False
                    if isinstance(func_expr.value, ast.Attribute) and func_expr.value.attr == "__dict__":
                        base_mods, base_h = _resolve_mod_expr(func_expr.value.value, _depth + 1)
                    elif isinstance(func_expr.value, ast.Call):
                        callees, call_h = _resolve_call_targets(func_expr.value.func, _depth + 1)
                        base_h = call_h
                        if ("builtins", "vars") in callees and func_expr.value.args:
                            bm2, bh2 = _resolve_mod_expr(func_expr.value.args[0], _depth + 1)
                            base_mods = bm2
                            base_h = base_h or bh2
                    if base_mods:
                        if isinstance(func_expr.slice, ast.Constant) and isinstance(func_expr.slice.value, str):
                            return {(m, func_expr.slice.value) for m in base_mods}, base_h
                        if base_mods & _PY_SHELL_MODULES:
                            return set(), True
                    return set(), base_h
                return set(), False

            # R21 H3: Budgeted dependency-driven worklist for alias propagation through full convergence
            # (handles arbitrarily long sequential/reverse-ordered alias chains; fails closed on budget exhaustion).
            flat_assigns: list[tuple[str, ast.AST]] = []
            for tgt, rhs in assign_pairs:
                if isinstance(tgt, ast.Name):
                    flat_assigns.append((tgt.id, rhs))
                elif (
                    isinstance(tgt, (ast.Tuple, ast.List))
                    and isinstance(rhs, (ast.Tuple, ast.List))
                    and len(tgt.elts) == len(rhs.elts)
                ):
                    for te, re_node in zip(tgt.elts, rhs.elts, strict=False):
                        if isinstance(te, ast.Name):
                            flat_assigns.append((te.id, re_node))

            # R21 H3 & R22 H2: Complete dependency discovery under the shared AST node budget (failing closed
            # if exhausted; never silently truncating RHS name discovery at a fixed node limit).
            dep_walk_nodes = 0

            def _expr_referenced_names(expr: ast.AST) -> tuple[set[str], bool]:
                nonlocal dep_walk_nodes
                names: set[str] = set()
                wl: list[ast.AST] = [expr]
                dep_walk_nodes += 1
                if dep_walk_nodes > MAX_PRIV_DEP_JSON_NODES:
                    return set(), True
                while wl:
                    nd = wl.pop()
                    if isinstance(nd, ast.Name):
                        names.add(nd.id)
                    for ch in ast.iter_child_nodes(nd):
                        dep_walk_nodes += 1
                        if dep_walk_nodes > MAX_PRIV_DEP_JSON_NODES:
                            return set(), True
                        wl.append(ch)
                return names, False

            alias_dependents: dict[str, list[int]] = {}
            for aidx, (_tname, arhs) in enumerate(flat_assigns):
                rnames, dep_exhausted = _expr_referenced_names(arhs)
                if dep_exhausted:
                    return True
                for rname in rnames:
                    alias_dependents.setdefault(rname, []).append(aidx)

            alias_pending: list[int] = list(range(len(flat_assigns)))
            alias_in_pending: set[int] = set(alias_pending)
            alias_head = 0
            alias_steps = 0
            alias_additions = 0

            while alias_head < len(alias_pending):
                aidx = alias_pending[alias_head]
                alias_head += 1
                alias_in_pending.discard(aidx)
                alias_steps += 1
                if alias_steps > MAX_PRIV_DEP_ALIAS_STEPS:
                    return True
                tname, rhs = flat_assigns[aidx]
                grew = False
                new_mods, mod_h = _resolve_mod_expr(rhs)
                if mod_h:
                    return True
                if new_mods:
                    cur_m = mod_aliases.setdefault(tname, set())
                    before = len(cur_m)
                    cur_m.update(new_mods)
                    delta = len(cur_m) - before
                    if delta > 0:
                        grew = True
                        alias_additions += delta
                if isinstance(rhs, (ast.Name, ast.Attribute, ast.Call, ast.Subscript, ast.IfExp)):
                    new_syms, dyn_h = _resolve_call_targets(rhs)
                    if dyn_h:
                        return True
                    # Do not record fallback `("builtins", x)` unless `rhs` actually resolved to a known API or builtin.
                    if isinstance(rhs, ast.Name) and rhs.id not in sym_aliases and not star_modules:
                        new_syms = {
                            s for s in new_syms if s in _PY_FILE_CONSUMER_QUALIFIED or s in _PY_NON_FILE_LOG_SINKS
                        }
                    if new_syms:
                        cur_s = sym_aliases.setdefault(tname, set())
                        before = len(cur_s)
                        cur_s.update(new_syms)
                        delta = len(cur_s) - before
                        if delta > 0:
                            grew = True
                            alias_additions += delta
                if alias_additions > 4096:
                    return True
                if grew:
                    for dep_idx in alias_dependents.get(tname, ()):
                        if dep_idx not in alias_in_pending:
                            alias_in_pending.add(dep_idx)
                            alias_pending.append(dep_idx)

            def _call_kind(call_node: ast.Call) -> str:
                targets, dyn_hazard = _resolve_call_targets(call_node.func)
                if dyn_hazard:
                    return "shell_hazard"
                if targets & _PY_QUALIFIED_ALWAYS_SHELL:
                    return "always_shell"
                if targets & _PY_QUALIFIED_SUBPROCESS:
                    return "subprocess"
                if targets & _PY_QUALIFIED_EXEC_FUNCS:
                    return "exec"
                if targets & _PY_FILE_CONSUMER_QUALIFIED:
                    return "file"
                if targets & _PY_NON_FILE_LOG_SINKS:
                    return "log"
                if isinstance(call_node.func, ast.Attribute):
                    attr_n = call_node.func.attr
                    if attr_n in _PY_PATH_CONSUMER_METHODS:
                        return "file"
                    if attr_n in _PY_LOG_METHOD_NAMES:
                        return "log"
                    if (
                        attr_n == "write"
                        and isinstance(call_node.func.value, ast.Attribute)
                        and call_node.func.value.attr in ("stdout", "stderr")
                    ):
                        return "log"
                return "other"

            # Pass 2: Identify local functions that call file/path/shell consumers (R20 M1).
            local_file_or_shell_funcs: set[str] = set()
            func_enclosing: dict[ast.AST, str] = {}
            for node in all_nodes:
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    func_enclosing[node] = node.name

            def _enclosing_func_name(n: ast.AST) -> str | None:
                p = parent_map.get(n)
                while p is not None:
                    if p in func_enclosing:
                        return func_enclosing[p]
                    p = parent_map.get(p)
                return None

            for node in all_nodes:
                if isinstance(node, ast.Call):
                    ck = _call_kind(node)
                    if ck in ("always_shell", "subprocess", "exec", "shell_hazard", "file"):
                        encl = _enclosing_func_name(node)
                        if encl:
                            local_file_or_shell_funcs.add(encl)
                elif isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div):
                    # Path `/` operator inside a helper function may construct a file path.
                    if isinstance(node.right, (ast.Constant, ast.JoinedStr, ast.Name)):
                        encl = _enclosing_func_name(node)
                        if encl:
                            local_file_or_shell_funcs.add(encl)

            # Budgeted convergence for transitive local file/shell helper wrappers.
            fn_callers: dict[str, set[str]] = {}
            for node in all_nodes:
                if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                    encl = _enclosing_func_name(node)
                    if encl:
                        fn_callers.setdefault(node.func.id, set()).add(encl)
            fn_wl: list[str] = list(local_file_or_shell_funcs)
            fn_head = 0
            while fn_head < len(fn_wl):
                callee_n = fn_wl[fn_head]
                fn_head += 1
                for caller_n in fn_callers.get(callee_n, ()):
                    if caller_n not in local_file_or_shell_funcs:
                        local_file_or_shell_funcs.add(caller_n)
                        fn_wl.append(caller_n)

            def _synthesize_fstring_pat(jnode: ast.JoinedStr) -> tuple[str | None, bool]:
                parts_f: list[str] = []
                total_f = 0
                for fv in jnode.values:
                    if isinstance(fv, ast.Constant) and isinstance(fv.value, str):
                        parts_f.append(fv.value)
                        total_f += len(fv.value)
                    else:
                        if not parts_f or parts_f[-1] != "*":
                            parts_f.append("*")
                            total_f += 1
                    if total_f > 1024:
                        return None, True
                return "".join(parts_f), False

            def _is_path_shaped_fstring_pat(pat: str) -> bool:
                return (
                    ("/" in pat or "." in pat)
                    and pat.strip("*?/.") != ""
                    and not any(ch.isspace() for ch in pat)
                )

            # Collect variable-assigned f-string patterns AND function-returned f-string patterns (R20 M1, R21 H4, R22 H3).
            var_fstring_pats: dict[str, list[str]] = {}
            func_return_fstring_pats: dict[str, list[str]] = {}

            def _add_pat(store: dict[str, list[str]], key: str, pat_s: str) -> tuple[bool, bool]:
                """Insert `pat_s` under `key`, distinguishing `(inserted, exhausted)` so store limits fail closed (R22 H3)."""
                bucket = store.get(key)
                if bucket is not None:
                    if pat_s in bucket:
                        return False, False
                    if len(bucket) >= MAX_PRIV_DEP_FSTRING_PATS_PER_KEY:
                        return False, True
                    bucket.append(pat_s)
                    return True, False
                if len(store) >= MAX_PRIV_DEP_FSTRING_KEYS:
                    return False, True
                store[key] = [pat_s]
                return True, False

            for tname, rhs in flat_assigns:
                if isinstance(rhs, ast.JoinedStr):
                    pat_s, pat_exhausted = _synthesize_fstring_pat(rhs)
                    if pat_exhausted:
                        return True
                    if pat_s is not None:
                        _ins, store_exhausted = _add_pat(var_fstring_pats, tname, pat_s)
                        if store_exhausted:
                            return True

            # Propagate f-string patterns across variable copies (`q = p`), function returns (`return f"..."` / `return p`),
            # and call assignments (`p = trust_path(i)`), converged with a budgeted worklist (R21 H4, R22 H3).
            f_edges_var: dict[str, list[tuple[str, str]]] = {}  # src_var -> [(kind: "var"|"fn", dst_name)]
            f_edges_fn: dict[str, list[tuple[str, str]]] = {}  # src_fn -> [(kind: "var"|"fn", dst_name)]
            for tname, rhs in flat_assigns:
                if isinstance(rhs, ast.Name):
                    f_edges_var.setdefault(rhs.id, []).append(("var", tname))
                elif isinstance(rhs, ast.Call) and isinstance(rhs.func, ast.Name):
                    f_edges_fn.setdefault(rhs.func.id, []).append(("var", tname))
            for node in all_nodes:
                if isinstance(node, ast.Return) and node.value is not None:
                    encl = _enclosing_func_name(node)
                    if encl:
                        if isinstance(node.value, ast.JoinedStr):
                            pat_s, pat_exhausted = _synthesize_fstring_pat(node.value)
                            if pat_exhausted:
                                return True
                            if pat_s is not None:
                                _ins, store_exhausted = _add_pat(func_return_fstring_pats, encl, pat_s)
                                if store_exhausted:
                                    return True
                        elif isinstance(node.value, ast.Name):
                            f_edges_var.setdefault(node.value.id, []).append(("fn", encl))
                        elif isinstance(node.value, ast.Call) and isinstance(node.value.func, ast.Name):
                            f_edges_fn.setdefault(node.value.func.id, []).append(("fn", encl))

            f_wl: list[tuple[str, str]] = [
                ("var", k) for k in var_fstring_pats
            ] + [
                ("fn", k) for k in func_return_fstring_pats
            ]
            f_in_wl: set[tuple[str, str]] = set(f_wl)
            f_head = 0
            f_steps = 0
            while f_head < len(f_wl):
                f_kind, f_key = f_wl[f_head]
                f_head += 1
                f_in_wl.discard((f_kind, f_key))
                f_steps += 1
                if f_steps > MAX_PRIV_DEP_ALIAS_STEPS:
                    return True
                src_pats = var_fstring_pats.get(f_key, ()) if f_kind == "var" else func_return_fstring_pats.get(f_key, ())
                edges = f_edges_var.get(f_key, ()) if f_kind == "var" else f_edges_fn.get(f_key, ())
                for dst_kind, dst_name in edges:
                    dst_store = var_fstring_pats if dst_kind == "var" else func_return_fstring_pats
                    dst_grew = False
                    for ps in list(src_pats):
                        inserted, store_exhausted = _add_pat(dst_store, dst_name, ps)
                        if store_exhausted:
                            return True
                        if inserted:
                            dst_grew = True
                    if dst_grew and (dst_kind, dst_name) not in f_in_wl:
                        f_in_wl.add((dst_kind, dst_name))
                        f_wl.append((dst_kind, dst_name))

            def _fstring_consumer_class(node: ast.AST) -> str:
                """Classify the enclosing consumer of a `JoinedStr`, f-string var, or f-string-returning call (`consumer` / `log` / `return` / `other` / `none`)."""
                cur_n = node
                p = parent_map.get(cur_n)
                while p is not None:
                    if isinstance(p, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Module)):
                        return "none"
                    if isinstance(p, ast.Raise):
                        return "log"
                    if isinstance(p, ast.Assert) and p.msg is cur_n:
                        return "log"
                    if isinstance(p, ast.Return):
                        return "return"
                    if isinstance(p, ast.BinOp) and isinstance(p.op, ast.Div):
                        return "consumer"
                    if isinstance(p, ast.Call):
                        if p.func is cur_n:
                            # Transparent string-transform call (e.g. `f"host-{i}-trust.json".strip()`) forwards to outer consumer!
                            if isinstance(cur_n, ast.Attribute) and cur_n.attr in (
                                "strip",
                                "lstrip",
                                "rstrip",
                                "lower",
                                "upper",
                                "replace",
                                "format",
                            ):
                                cur_n = p
                                p = parent_map.get(cur_n)
                                continue
                            return "none"
                        ck = _call_kind(p)
                        if ck in ("always_shell", "subprocess", "exec", "shell_hazard", "file"):
                            return "consumer"
                        if ck == "log":
                            return "log"
                        if isinstance(p.func, ast.Name) and p.func.id in local_file_or_shell_funcs:
                            return "consumer"
                        return "other"
                    if isinstance(p, (ast.Assign, ast.AnnAssign)):
                        return "none"
                    cur_n = p
                    p = parent_map.get(cur_n)
                return "none"

            def _scan_argv_shell_invocation(elts: Sequence[ast.AST]) -> bool:
                """Check whether argv list launches a shell (handling `env` flags/assignments/computed programs); tokenize literal args or fail closed (R21 H5, R24 H2)."""
                if not elts:
                    return False
                e0 = elts[0]
                if not (isinstance(e0, ast.Constant) and isinstance(e0.value, str)):
                    # Non-literal executable (`[prog_var, ...]`, `[*args, ...]`, etc.) cannot be proven non-shell -> fail closed!
                    return True
                invokes_shell = False
                b0 = posixpath.basename(e0.value).lower()
                if b0 in _SHELL_INTERPRETER_BASENAMES:
                    invokes_shell = True
                elif b0 == "env":
                    idx_e = 1
                    after_ddash = False
                    while idx_e < len(elts):
                        cur_e = elts[idx_e]
                        if not (isinstance(cur_e, ast.Constant) and isinstance(cur_e.value, str)):
                            # Computed/non-literal argument before the launched executable is resolved -> fail closed!
                            return True
                        tok_s = cur_e.value
                        if not after_ddash:
                            if tok_s == "--":
                                after_ddash = True
                                idx_e += 1
                                continue
                            if tok_s == "-":
                                # POSIX synonym for `-i`
                                idx_e += 1
                                continue
                            if tok_s.startswith("--"):
                                if tok_s == "--split-string" or tok_s.startswith("--split-string="):
                                    invokes_shell = True
                                    break
                                if tok_s in ("--unset", "--chdir", "--argv0"):
                                    if idx_e + 1 < len(elts):
                                        nxt_e = elts[idx_e + 1]
                                        if not (isinstance(nxt_e, ast.Constant) and isinstance(nxt_e.value, str)):
                                            return True
                                    idx_e += 2
                                    continue
                                # GNU `env` signal options are `optional_argument`: bare forms consume NO
                                # following argv element; only `=SIG` carries a signal list (R26 H1)!
                                if tok_s in (
                                    "--ignore-environment",
                                    "--null",
                                    "--debug",
                                    "--block-signal",
                                    "--default-signal",
                                    "--ignore-signal",
                                ) or tok_s.startswith(
                                    (
                                        "--unset=",
                                        "--chdir=",
                                        "--block-signal=",
                                        "--default-signal=",
                                        "--ignore-signal=",
                                        "--argv0=",
                                    )
                                ):
                                    idx_e += 1
                                    continue
                                # Unknown long option: cannot determine whether next token is an operand -> fail closed!
                                return True
                            if tok_s.startswith("-") and len(tok_s) >= 2:
                                # Parse short option clusters per POSIX/BSD/GNU `env` (R25 H1):
                                # `-i`/`-0`/`-v` take no operand; `-u`/`-C`/`-P`/`-a` take an operand (either
                                # the remainder of the cluster or the next argv element if at cluster end);
                                # `-S` splits a command string; unknown short flags fail closed!
                                flags = tok_s[1:]
                                consumed_next = False
                                found_split = False
                                for fi, fch in enumerate(flags):
                                    if fch == "S":
                                        found_split = True
                                        break
                                    if fch in ("i", "0", "v"):
                                        continue
                                    if fch in ("u", "C", "P", "a"):
                                        if fi + 1 == len(flags):
                                            if idx_e + 1 < len(elts):
                                                nxt_e = elts[idx_e + 1]
                                                if not (isinstance(nxt_e, ast.Constant) and isinstance(nxt_e.value, str)):
                                                    return True
                                            consumed_next = True
                                        break
                                    return True
                                if found_split:
                                    invokes_shell = True
                                    break
                                idx_e += 2 if consumed_next else 1
                                continue
                        # Both macOS/BSD and GNU `env` continue consuming `NAME=VALUE` assignments AFTER `--` (R25 H1)!
                        if "=" in tok_s and not tok_s.startswith("="):
                            idx_e += 1
                            continue
                        prog_base = posixpath.basename(tok_s).lower()
                        if prog_base == "env":
                            after_ddash = False
                            idx_e += 1
                            continue
                        if prog_base in _SHELL_INTERPRETER_BASENAMES:
                            invokes_shell = True
                        break
                if not invokes_shell:
                    return False
                if all(isinstance(e, ast.Constant) and isinstance(e.value, str) for e in elts):
                    for e in elts:
                        assert isinstance(e, ast.Constant) and isinstance(e.value, str)
                        if _scan_command_string_tokens(
                            e.value,
                            rel_dir=rel_dir,
                            source_rel=source_rel,
                            is_canon_wf=False,
                            trie=trie,
                            foreign_prefixes=foreign_prefixes,
                            scope_cand_paths=scope_cand_paths,
                        ):
                            return True
                    return False
                return True

            def _is_shell_or_env_prog(prog_node: ast.AST) -> bool:
                if isinstance(prog_node, ast.Constant) and isinstance(prog_node.value, str):
                    b = posixpath.basename(prog_node.value).lower()
                    return b in _SHELL_INTERPRETER_BASENAMES or b == "env"
                return False

            def _scan_prog_and_argv_vec(prog_node: ast.AST, argv_node: ast.AST | None) -> bool:
                """Decode `(executable, argv_sequence)` for `os.spawnv*` and `os.execv*` (R21 H5)."""
                if not (isinstance(prog_node, ast.Constant) and isinstance(prog_node.value, str)):
                    return True
                if isinstance(argv_node, (ast.List, ast.Tuple)):
                    # Effective invocation uses `prog_node` as executable and `argv_node.elts[1:]` as arguments
                    # (handling renamed argv[0] AND `env <shell> -c ...`).
                    tail_elts = list(argv_node.elts[1:]) if argv_node.elts else []
                    if _scan_argv_shell_invocation([prog_node, *tail_elts]):
                        return True
                    if (
                        argv_node.elts
                        and isinstance(argv_node.elts[0], ast.Constant)
                        and isinstance(argv_node.elts[0].value, str)
                        and _scan_argv_shell_invocation(argv_node.elts)
                    ):
                        return True
                    return False
                if _is_shell_or_env_prog(prog_node):
                    # Shell/env executable with non-literal argv sequence -> fail closed!
                    return True
                return False

            def _scan_exec_or_spawn_call(call_node: ast.Call, targets: set[tuple[str, str]]) -> bool:
                """Decode `os.spawn*`, `os.exec*`, `asyncio.create_subprocess_exec`, and `pty.spawn` using exact parameter positions, keyword bindings, and independent signature unions (R21 H5, R22 H4)."""
                if any(kw.arg is None for kw in call_node.keywords):
                    return True
                args = call_node.args
                if targets & _PY_QUALIFIED_SPAWN_V:
                    # os.spawnv(mode, path, args), spawnvp(mode, file, args), spawnve/spawnvpe(..., env)
                    if any(isinstance(a, ast.Starred) for a in args[:3]):
                        return True
                    prog_n: ast.AST | None = args[1] if len(args) >= 2 else None
                    argv_n: ast.AST | None = args[2] if len(args) >= 3 else None
                    for kw in call_node.keywords:
                        if kw.arg in ("path", "file") and prog_n is None:
                            prog_n = kw.value
                        elif kw.arg == "args" and argv_n is None:
                            argv_n = kw.value
                    if prog_n is None and call_node.keywords:
                        return True
                    if prog_n is not None and _scan_prog_and_argv_vec(prog_n, argv_n):
                        return True
                # R22 H4: Check ordinary variadic and env-variadic families INDEPENDENTLY so unioned
                # callables (e.g. `spawnl if cond else spawnle`) never drop the last argument for `spawnl`!
                if targets & _PY_QUALIFIED_SPAWN_L:
                    # os.spawnl(mode, path, arg0, ...) / os.spawnlp(mode, file, arg0, ...)
                    if any(isinstance(a, ast.Starred) for a in args[:3]) or call_node.keywords:
                        return True
                    if len(args) >= 2:
                        if _scan_argv_shell_invocation([args[1], *args[3:]]):
                            return True
                if targets & _PY_QUALIFIED_SPAWN_LE:
                    # os.spawnle(mode, path, arg0, ..., env) / os.spawnlpe(mode, file, arg0, ..., env)
                    if any(isinstance(a, ast.Starred) for a in args) or call_node.keywords:
                        return True
                    if len(args) >= 2:
                        if _scan_argv_shell_invocation([args[1], *args[3:-1]]):
                            return True
                if targets & _PY_QUALIFIED_EXEC_V:
                    # os.execv(path, args), execvp(file, args), execve/execvpe(..., env)
                    if any(isinstance(a, ast.Starred) for a in args[:2]):
                        return True
                    prog_n = args[0] if len(args) >= 1 else None
                    argv_n = args[1] if len(args) >= 2 else None
                    for kw in call_node.keywords:
                        if kw.arg in ("path", "file") and prog_n is None:
                            prog_n = kw.value
                        elif kw.arg == "args" and argv_n is None:
                            argv_n = kw.value
                    if prog_n is None and call_node.keywords:
                        return True
                    if prog_n is not None and _scan_prog_and_argv_vec(prog_n, argv_n):
                        return True
                if targets & _PY_QUALIFIED_EXEC_L:
                    # os.execl(path, arg0, ...) / os.execlp(file, arg0, ...)
                    if any(isinstance(a, ast.Starred) for a in args[:2]) or call_node.keywords:
                        return True
                    if len(args) >= 1:
                        if _scan_argv_shell_invocation([args[0], *args[2:]]):
                            return True
                if targets & _PY_QUALIFIED_EXEC_LE:
                    # os.execle(path, arg0, ..., env) / os.execlpe(file, arg0, ..., env)
                    if any(isinstance(a, ast.Starred) for a in args) or call_node.keywords:
                        return True
                    if len(args) >= 1:
                        if _scan_argv_shell_invocation([args[0], *args[2:-1]]):
                            return True
                if targets & _PY_QUALIFIED_ASYNC_EXEC:
                    # asyncio.create_subprocess_exec(program, *args, ...)
                    if args:
                        if _scan_argv_shell_invocation(args):
                            return True
                    else:
                        prog_kw = next((kw.value for kw in call_node.keywords if kw.arg == "program"), None)
                        if prog_kw is not None and _scan_argv_shell_invocation([prog_kw]):
                            return True
                if targets & _PY_QUALIFIED_PTY_SPAWN:
                    # pty.spawn(argv, master_read=..., stdin_read=...) — supports positional OR `argv=` keyword;
                    # fail closed conservatively whenever `argv` (or its executable element) is non-literal (R22 H4, R23 H2)!
                    argv_node_pty: ast.AST | None = args[0] if args else None
                    if argv_node_pty is None:
                        for kw in call_node.keywords:
                            if kw.arg == "argv":
                                argv_node_pty = kw.value
                                break
                    if argv_node_pty is not None:
                        if isinstance(argv_node_pty, (ast.List, ast.Tuple)):
                            if argv_node_pty.elts:
                                if not (
                                    isinstance(argv_node_pty.elts[0], ast.Constant)
                                    and isinstance(argv_node_pty.elts[0].value, str)
                                ):
                                    return True
                                if _scan_argv_shell_invocation(argv_node_pty.elts):
                                    return True
                        elif isinstance(argv_node_pty, ast.Constant) and isinstance(argv_node_pty.value, str):
                            if _scan_argv_shell_invocation([argv_node_pty]):
                                return True
                        else:
                            return True
                    elif call_node.keywords:
                        return True
                return False

            # Pass 3: Scan literals, consumer-scoped/returned f-strings, and resolved shell/subprocess/exec/spawn calls.
            for node in all_nodes:
                if isinstance(node, ast.Constant) and isinstance(node.value, str):
                    sv = node.value
                    if _match_candidate_str(
                        sv,
                        rel_dir=rel_dir,
                        source_rel=source_rel,
                        is_canon_wf=False,
                        trie=trie,
                        foreign_prefixes=foreign_prefixes,
                        from_structured=True,
                        scope_cand_paths=scope_cand_paths,
                    ):
                        return True
                    for m in _PRIV_EXACT_REF_RE.finditer(sv):
                        if _record_resolved_exact_ref(
                            m.group(1),
                            rel_dir=rel_dir,
                            source_rel=source_rel,
                            is_canon_wf=False,
                            trie=trie,
                            foreign_prefixes=foreign_prefixes,
                        ):
                            return True
                    for m in _PRIV_DIR_REF_RE.finditer(sv):
                        if _record_resolved_dir_ref(
                            m.group(1),
                            rel_dir=rel_dir,
                            trie=trie,
                            foreign_prefixes=foreign_prefixes,
                        ):
                            return True
                elif isinstance(node, ast.JoinedStr):
                    cclass = _fstring_consumer_class(node)
                    if cclass in ("consumer", "other", "return"):
                        joined_pat, pat_exhausted = _synthesize_fstring_pat(node)
                        if pat_exhausted:
                            return True
                        if joined_pat is not None:
                            # For file/shell consumers emit any synthesized glob; for returned values and
                            # unknown calls retain path-shaped patterns (R20 M1, R21 H4).
                            if cclass == "consumer" or _is_path_shaped_fstring_pat(joined_pat):
                                if _match_candidate_str(
                                    joined_pat,
                                    rel_dir=rel_dir,
                                    source_rel=source_rel,
                                    is_canon_wf=False,
                                    trie=trie,
                                    foreign_prefixes=foreign_prefixes,
                                    from_structured=True,
                                    scope_cand_paths=scope_cand_paths,
                                ):
                                    return True
                elif isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load) and node.id in var_fstring_pats:
                    cclass = _fstring_consumer_class(node)
                    if cclass in ("consumer", "other", "return"):
                        for joined_pat in var_fstring_pats[node.id]:
                            if cclass == "consumer" or _is_path_shaped_fstring_pat(joined_pat):
                                if _match_candidate_str(
                                    joined_pat,
                                    rel_dir=rel_dir,
                                    source_rel=source_rel,
                                    is_canon_wf=False,
                                    trie=trie,
                                    foreign_prefixes=foreign_prefixes,
                                    from_structured=True,
                                    scope_cand_paths=scope_cand_paths,
                                ):
                                    return True
                elif isinstance(node, ast.Call):
                    # R21 H4: Propagate f-string patterns returned by local filename helpers into their callers!
                    if isinstance(node.func, ast.Name) and node.func.id in func_return_fstring_pats:
                        cclass_ret = _fstring_consumer_class(node)
                        if cclass_ret in ("consumer", "other", "return"):
                            for joined_pat in func_return_fstring_pats[node.func.id]:
                                if cclass_ret == "consumer" or _is_path_shaped_fstring_pat(joined_pat):
                                    if _match_candidate_str(
                                        joined_pat,
                                        rel_dir=rel_dir,
                                        source_rel=source_rel,
                                        is_canon_wf=False,
                                        trie=trie,
                                        foreign_prefixes=foreign_prefixes,
                                        from_structured=True,
                                        scope_cand_paths=scope_cand_paths,
                                    ):
                                        return True
                    targets_c, dyn_hazard_c = _resolve_call_targets(node.func)
                    if dyn_hazard_c:
                        return True
                    # R24 H1: Evaluate EVERY applicable shell/subprocess/exec/PTY family independently
                    # so mixed callable sets (e.g. `subprocess.run if cond else pty.spawn`) never shadow
                    # another applicable family!
                    if targets_c & _PY_QUALIFIED_ALWAYS_SHELL:
                        has_starred_args = any(isinstance(a, ast.Starred) for a in node.args)
                        has_unpacked_kw = any(kw.arg is None for kw in node.keywords)
                        cmd_node: ast.AST | None = (
                            node.args[0] if (node.args and not isinstance(node.args[0], ast.Starred)) else None
                        )
                        if cmd_node is None:
                            for kw in node.keywords:
                                if kw.arg in ("cmd", "command"):
                                    cmd_node = kw.value
                                    break
                        if cmd_node is None and (has_starred_args or has_unpacked_kw):
                            return True
                        if isinstance(cmd_node, ast.Constant) and isinstance(cmd_node.value, str):
                            if _scan_command_string_tokens(
                                cmd_node.value,
                                rel_dir=rel_dir,
                                source_rel=source_rel,
                                is_canon_wf=False,
                                trie=trie,
                                foreign_prefixes=foreign_prefixes,
                                scope_cand_paths=scope_cand_paths,
                            ):
                                return True
                        else:
                            return True
                    if targets_c & _PY_QUALIFIED_SUBPROCESS:
                        explicit_shell_false = False
                        could_be_shell = False
                        has_dynamic_kw = False
                        dict_args_node: ast.AST | None = None
                        exec_kw_node: ast.AST | None = None
                        for kw in node.keywords:
                            if kw.arg == "shell":
                                if isinstance(kw.value, ast.Constant) and kw.value.value is False:
                                    explicit_shell_false = True
                                else:
                                    could_be_shell = True
                            elif kw.arg == "executable":
                                if not (isinstance(kw.value, ast.Constant) and kw.value.value is None):
                                    exec_kw_node = kw.value
                            elif kw.arg is None:
                                # R20 H2: Conservatively inspect unpacked `**kwargs` mappings!
                                if isinstance(kw.value, ast.Dict) and all(
                                    isinstance(k, ast.Constant) and isinstance(k.value, str) for k in kw.value.keys
                                ):
                                    for dk, dv in zip(kw.value.keys, kw.value.values, strict=False):
                                        assert isinstance(dk, ast.Constant) and isinstance(dk.value, str)
                                        if dk.value == "shell":
                                            if not (isinstance(dv, ast.Constant) and dv.value is False):
                                                could_be_shell = True
                                        elif dk.value == "args" and dict_args_node is None:
                                            dict_args_node = dv
                                        elif dk.value == "executable" and exec_kw_node is None:
                                            if not (isinstance(dv, ast.Constant) and dv.value is None):
                                                exec_kw_node = dv
                                else:
                                    has_dynamic_kw = True
                                    could_be_shell = True
                        if explicit_shell_false:
                            could_be_shell = False
                        elif len(node.args) >= 9 or any(isinstance(a, ast.Starred) for a in node.args):
                            could_be_shell = True

                        cmd_node = (
                            node.args[0] if (node.args and not isinstance(node.args[0], ast.Starred)) else None
                        )
                        if cmd_node is None:
                            for kw in node.keywords:
                                if kw.arg == "args":
                                    cmd_node = kw.value
                                    break
                        if cmd_node is None:
                            cmd_node = dict_args_node

                        if could_be_shell:
                            if isinstance(cmd_node, ast.Constant) and isinstance(cmd_node.value, str):
                                if _scan_command_string_tokens(
                                    cmd_node.value,
                                    rel_dir=rel_dir,
                                    source_rel=source_rel,
                                    is_canon_wf=False,
                                    trie=trie,
                                    foreign_prefixes=foreign_prefixes,
                                    scope_cand_paths=scope_cand_paths,
                                ):
                                    return True
                            elif isinstance(cmd_node, (ast.List, ast.Tuple)) and all(
                                isinstance(e, ast.Constant) and isinstance(e.value, str) for e in cmd_node.elts
                            ):
                                for e in cmd_node.elts:
                                    assert isinstance(e, ast.Constant) and isinstance(e.value, str)
                                    if _scan_command_string_tokens(
                                        e.value,
                                        rel_dir=rel_dir,
                                        source_rel=source_rel,
                                        is_canon_wf=False,
                                        trie=trie,
                                        foreign_prefixes=foreign_prefixes,
                                        scope_cand_paths=scope_cand_paths,
                                    ):
                                        return True
                            else:
                                return True
                        else:
                            if (node.args and isinstance(node.args[0], ast.Starred)) or (
                                cmd_node is None and has_dynamic_kw
                            ):
                                return True
                            if cmd_node is None:
                                if node.keywords:
                                    return True
                            elif isinstance(cmd_node, (ast.List, ast.Tuple)):
                                if cmd_node.elts:
                                    if exec_kw_node is not None:
                                        if _scan_argv_shell_invocation([exec_kw_node, *cmd_node.elts[1:]]):
                                            return True
                                        if (
                                            isinstance(cmd_node.elts[0], ast.Constant)
                                            and isinstance(cmd_node.elts[0].value, str)
                                            and _scan_argv_shell_invocation(cmd_node.elts)
                                        ):
                                            return True
                                    elif _scan_argv_shell_invocation(cmd_node.elts):
                                        return True
                                elif exec_kw_node is not None and _scan_argv_shell_invocation([exec_kw_node]):
                                    return True
                            elif isinstance(cmd_node, ast.Constant) and isinstance(cmd_node.value, str):
                                if exec_kw_node is not None and _scan_argv_shell_invocation([exec_kw_node]):
                                    return True
                                if _scan_argv_shell_invocation([cmd_node]):
                                    return True
                            else:
                                # Non-literal argv (e.g. `argv = [...]; subprocess.run(argv)` or `subprocess.run(get_cmd())`)
                                # cannot be proven non-shell statically -> fail closed (consistent with `pty.spawn` R23 H2)!
                                return True
                    if targets_c & _PY_QUALIFIED_EXEC_FUNCS:
                        if _scan_exec_or_spawn_call(node, targets_c):
                            return True
            return False

        def _scan_text_chunk(
            chunk: str,
            *,
            rel_dir: str,
            source_rel: str,
            is_canon_wf: bool,
            trie: Mapping[str, Any],
            foreign_prefixes: frozenset[str],
            is_yaml: bool,
            scope_cand_paths: frozenset[str] = frozenset(),
            propagate_scope: bool = True,
        ) -> bool:
            """Streaming O(1)-memory dependency scan of one non-Python text chunk; returns True iff a deterministic budget exhausted (R17-R19)."""
            for m in _PRIV_EXACT_REF_RE.finditer(chunk):
                if _record_resolved_exact_ref(
                    m.group(1),
                    rel_dir=rel_dir,
                    source_rel=source_rel,
                    is_canon_wf=is_canon_wf,
                    trie=trie,
                    foreign_prefixes=foreign_prefixes,
                ):
                    return True
            for m in _PRIV_DIR_REF_RE.finditer(chunk):
                if _record_resolved_dir_ref(
                    m.group(1),
                    rel_dir=rel_dir,
                    trie=trie,
                    foreign_prefixes=foreign_prefixes,
                ):
                    return True
            for m in _PRIV_QUOTED_STR_RE.finditer(chunk):
                decoded = (
                    _decode_quoted_literal(m.group(1), is_double=True)
                    if m.group(1) is not None
                    else _decode_quoted_literal(m.group(2), is_double=False)
                )
                if _match_candidate_str(
                    decoded,
                    rel_dir=rel_dir,
                    source_rel=source_rel,
                    is_canon_wf=is_canon_wf,
                    trie=trie,
                    foreign_prefixes=foreign_prefixes,
                    from_structured=True,
                    scope_cand_paths=scope_cand_paths,
                    propagate_scope=propagate_scope,
                ):
                    return True
            if is_yaml:
                for m in _PRIV_YAML_VAL_RE.finditer(chunk):
                    if _match_candidate_str(
                        m.group(1),
                        rel_dir=rel_dir,
                        source_rel=source_rel,
                        is_canon_wf=is_canon_wf,
                        trie=trie,
                        foreign_prefixes=foreign_prefixes,
                        scope_cand_paths=scope_cand_paths,
                        propagate_scope=propagate_scope,
                    ):
                        return True
            for m in _PRIV_NONSPACE_RE.finditer(chunk):
                clean = _strip_token_punctuation(m.group(0))
                if not clean:
                    continue
                if "." in clean or "/" in clean or any(ch in clean for ch in "*?["):
                    if _match_candidate_str(
                        clean,
                        rel_dir=rel_dir,
                        source_rel=source_rel,
                        is_canon_wf=is_canon_wf,
                        trie=trie,
                        foreign_prefixes=foreign_prefixes,
                        scope_cand_paths=scope_cand_paths,
                        propagate_scope=propagate_scope,
                    ):
                        return True
            return False

        input_expansion_bytes = 0

        def _make_lazy_inputs_index_getter(
            inputs_map: Mapping[str, str] | None,
        ) -> Callable[[], tuple[tuple[dict[str, str], dict[str, int]] | None, bool]]:
            """Build a per-invocation lazy, budgeted index getter (zero work on non-interpolating steps; O(1) reuse across all steps without capacity cliff; R25 M1)."""
            box: list[tuple[dict[str, str], dict[str, int]] | None] = [None]

            def _get() -> tuple[tuple[dict[str, str], dict[str, int]] | None, bool]:
                nonlocal resolve_steps
                if not inputs_map:
                    return None, False
                if box[0] is not None:
                    return box[0], False
                resolve_steps += len(inputs_map) + 1
                if resolve_steps > MAX_PRIV_DEP_RESOLVE_STEPS:
                    return None, True
                idx_pair: tuple[dict[str, str], dict[str, int]] = (
                    {k.lower(): v for k, v in inputs_map.items()},
                    {},
                )
                box[0] = idx_pair
                return idx_pair, False

            return _get

        def _expand_inputs_budgeted(
            raw: str,
            inputs_map: Mapping[str, str] | None,
            *,
            inputs_index_getter: Callable[[], tuple[tuple[dict[str, str], dict[str, int]] | None, bool]] | None = None,
        ) -> tuple[str, bool]:
            """Expand `${{ inputs.<k> }}` lazily under the shared cumulative `MAX_PRIV_DEP_INPUT_EXPANSION_BYTES` budget (R22-R25 M1)."""
            nonlocal input_expansion_bytes
            if "${{" not in raw or not inputs_map:
                return raw, False
            idx_pair: tuple[dict[str, str], dict[str, int]] | None = None
            if inputs_index_getter is not None:
                idx_pair, idx_ex = inputs_index_getter()
                if idx_ex:
                    return "", True
            budget_left = MAX_PRIV_DEP_INPUT_EXPANSION_BYTES - input_expansion_bytes
            expanded, used_b, exhausted = _interpolate_workflow_inputs_bounded(
                raw,
                inputs_map,
                budget_left=budget_left,
                inputs_index=idx_pair,
            )
            input_expansion_bytes += used_b
            if exhausted or input_expansion_bytes > MAX_PRIV_DEP_INPUT_EXPANSION_BYTES:
                return "", True
            return expanded, False

        def _scan_workflow_node(
            root_obj: Any,
            *,
            rel_dir: str,
            source_rel: str,
            trie: Mapping[str, Any],
            foreign_prefixes: frozenset[str],
            scope_cand_paths: frozenset[str] = frozenset(),
            propagate_scope: bool = True,
            inputs_map: Mapping[str, str] | None = None,
            inputs_index_getter: Callable[[], tuple[tuple[dict[str, str], dict[str, int]] | None, bool]] | None = None,
        ) -> bool:
            local_getter = (
                inputs_index_getter
                if inputs_index_getter is not None
                else (_make_lazy_inputs_index_getter(inputs_map) if inputs_map else None)
            )
            stack: list[Any] = [root_obj]
            wf_nodes = 0
            while stack:
                wf_nodes += 1
                if wf_nodes > MAX_PRIV_DEP_JSON_NODES:
                    return True
                cur = stack.pop()
                if isinstance(cur, str):
                    to_scan = [cur]
                    if inputs_map and "${{" in cur:
                        subst, exp_exhausted = _expand_inputs_budgeted(
                            cur, inputs_map, inputs_index_getter=local_getter
                        )
                        if exp_exhausted:
                            return True
                        if subst != cur:
                            to_scan.append(subst)
                    for sval in to_scan:
                        if _match_candidate_str(
                            sval,
                            rel_dir=rel_dir,
                            source_rel=source_rel,
                            is_canon_wf=False,
                            trie=trie,
                            foreign_prefixes=foreign_prefixes,
                            from_structured=True,
                            scope_cand_paths=scope_cand_paths,
                            propagate_scope=propagate_scope,
                        ):
                            return True
                        if _scan_text_chunk(
                            sval,
                            rel_dir=rel_dir,
                            source_rel=source_rel,
                            is_canon_wf=False,
                            trie=trie,
                            foreign_prefixes=foreign_prefixes,
                            is_yaml=False,
                            scope_cand_paths=scope_cand_paths,
                            propagate_scope=propagate_scope,
                        ):
                            return True
                elif isinstance(cur, dict):
                    if wf_nodes + len(stack) + len(cur) * 2 > MAX_PRIV_DEP_JSON_NODES:
                        return True
                    for _k, v in cur.items():
                        stack.append(v)
                elif isinstance(cur, list):
                    if wf_nodes + len(stack) + len(cur) > MAX_PRIV_DEP_JSON_NODES:
                        return True
                    stack.extend(cur)
            return False

        def _scan_workflow_on_section(
            on_obj: Any, *, rel_dir: str, source_rel: str
        ) -> bool:
            """Scan workflow `on:` section, excluding ONLY actual event-filter (`branches*`/`tags*`) and `schedule[].cron` fields (R18 H4)."""
            if not isinstance(on_obj, dict):
                return _scan_workflow_node(
                    on_obj,
                    rel_dir=rel_dir,
                    source_rel=source_rel,
                    trie=_DEFAULT_CHECKOUT_TRIE,
                    foreign_prefixes=frozenset(),
                    propagate_scope=False,
                )
            for ev_name, ev_val in on_obj.items():
                ev_low = ev_name.lower() if isinstance(ev_name, str) else ""
                if ev_low in _WF_REF_FILTER_EVENTS and isinstance(ev_val, dict):
                    for k, v in ev_val.items():
                        if isinstance(k, str) and k.lower() in _WF_REF_FILTER_KEYS:
                            continue
                        if _scan_workflow_node(
                            v,
                            rel_dir=rel_dir,
                            source_rel=source_rel,
                            trie=_DEFAULT_CHECKOUT_TRIE,
                            foreign_prefixes=frozenset(),
                            propagate_scope=False,
                        ):
                            return True
                elif ev_low == "schedule" and isinstance(ev_val, list):
                    for item in ev_val:
                        if isinstance(item, dict):
                            for k, v in item.items():
                                if isinstance(k, str) and k.lower() == "cron":
                                    continue
                                if _scan_workflow_node(
                                    v,
                                    rel_dir=rel_dir,
                                    source_rel=source_rel,
                                    trie=_DEFAULT_CHECKOUT_TRIE,
                                    foreign_prefixes=frozenset(),
                                    propagate_scope=False,
                                ):
                                    return True
                        elif _scan_workflow_node(
                            item,
                            rel_dir=rel_dir,
                            source_rel=source_rel,
                            trie=_DEFAULT_CHECKOUT_TRIE,
                            foreign_prefixes=frozenset(),
                            propagate_scope=False,
                        ):
                            return True
                else:
                    if _scan_workflow_node(
                        ev_val,
                        rel_dir=rel_dir,
                        source_rel=source_rel,
                        trie=_DEFAULT_CHECKOUT_TRIE,
                        foreign_prefixes=frozenset(),
                        propagate_scope=False,
                    ):
                        return True
            return False

        # Scan `.github/workflows/` first, then scoped helpers/actions (so inherited candidate+foreign checkout
        # scopes propagate transitively before unscoped helpers run), then remaining files (R16-R20).
        wf_queue: list[str] = [r for r in queue if r.startswith(".github/workflows/")]
        rest_queue: list[str] = [r for r in queue if not r.startswith(".github/workflows/")]
        wf_idx = 0
        rest_idx = 0
        scoped_idx = 0
        files_scanned = 0
        scanned_bytes = 0
        parsed_action_cache: dict[str, dict[str, Any]] = {}
        bytes_charged_files: set[str] = set()
        action_effect_cache: dict[
            tuple[str, frozenset[str], frozenset[str], tuple[tuple[str, str], ...]],
            tuple[frozenset[str], frozenset[str], frozenset[str]],
        ] = {}
        scanned_action_calls: set[
            tuple[str, frozenset[str], frozenset[str], tuple[tuple[str, str], ...]]
        ] = set()
        invoked_actions: set[str] = set()
        invoked_action_union: dict[str, tuple[frozenset[str], frozenset[str]]] = {}
        trie_cache: dict[tuple[frozenset[str], frozenset[str]], Mapping[str, Any]] = {}

        def _build_checkout_trie_budgeted(
            cand_paths: frozenset[str], foreign_prefixes: frozenset[str]
        ) -> tuple[Mapping[str, Any], bool]:
            """Build or reuse a checkout-prefix trie, charging `resolve_steps` BEFORE rebuilding (R21 M2)."""
            nonlocal resolve_steps
            if not cand_paths and not foreign_prefixes:
                return _DEFAULT_CHECKOUT_TRIE, False
            key = (cand_paths, foreign_prefixes)
            cached = trie_cache.get(key)
            if cached is not None:
                return cached, False
            seg_cost = sum(p.count("/") + 1 for p in cand_paths)
            resolve_steps += 1 + len(_CHECKOUT_PREFIX_NAMES) + len(cand_paths) + len(foreign_prefixes) + seg_cost
            if resolve_steps > MAX_PRIV_DEP_RESOLVE_STEPS:
                return _DEFAULT_CHECKOUT_TRIE, True
            built = _build_checkout_trie((_CHECKOUT_PREFIX_NAMES - foreign_prefixes) | cand_paths)
            if len(trie_cache) < 1024:
                trie_cache[key] = built
            return built, False

        def _load_action_doc_cached(action_rel: str) -> tuple[dict[str, Any] | None, bool]:
            """Read and strictly parse a local composite action YAML once, sharing the global byte budget (R20 H1)."""
            nonlocal scanned_bytes
            if action_rel in parsed_action_cache:
                return parsed_action_cache[action_rel], False
            if action_rel not in all_files:
                return None, False
            _, dec_sz = all_files[action_rel]
            rem_b = MAX_PRIV_DEP_SCAN_BYTES - scanned_bytes
            if dec_sz > MAX_FILE_BYTES or dec_sz > rem_b:
                return None, True
            raw_b = _read_rel_bytes_pinned(action_rel, max_read_bytes=min(MAX_FILE_BYTES, rem_b))
            if raw_b is None:
                return None, True
            if action_rel not in bytes_charged_files:
                bytes_charged_files.add(action_rel)
                scanned_bytes += len(raw_b)
            if not raw_b:
                parsed_action_cache[action_rel] = {}
                return {}, False
            act_text = raw_b.decode("utf-8", errors="ignore")
            try:
                doc = _parse_workflow_yaml_strict(
                    act_text, max_nodes=MAX_PRIV_DEP_JSON_NODES, max_lines=MAX_PRIV_DEP_YAML_LINES
                )
            except _WorkflowYamlUnsupported:
                return None, True
            parsed_action_cache[action_rel] = doc
            return doc, False

        def _resolve_local_action_targets(
            uses_str: str,
            *,
            rel_dir: str,
            trie: Mapping[str, Any],
            foreign_prefixes: frozenset[str],
        ) -> tuple[list[str], bool]:
            """Resolve a step's local `uses:` reference (including repo root `./`) to `action.yml`/`action.yaml` path(s) (R20 H1, R21 H2)."""
            s = uses_str.strip()
            if not s or len(s) > 1024:
                return [], len(s) > 1024
            m_act = _WF_ACTION_PATH_PREFIX_RE.match(s)
            if m_act is not None:
                tail = s[m_act.end() :]
                cand_root = posixpath.normpath(posixpath.join(rel_dir, tail) if rel_dir else tail)
                raw_cands = [cand_root] if not cand_root.startswith("..") else []
            elif s == "." or s.startswith("./") or s.startswith("../"):
                trimmed = _strip_leading_dot_slashes(s)
                cand_root = posixpath.normpath(trimmed) if trimmed else "."
                raw_cands, exhausted = _peel_checkout_budgeted(
                    cand_root, trie=trie, foreign_prefixes=foreign_prefixes
                )
                if exhausted:
                    return [], True
                if cand_root == "." and "." not in raw_cands:
                    raw_cands.append(".")
                if rel_dir and s.startswith("../"):
                    rel_opt = posixpath.normpath(posixpath.join(rel_dir, s))
                    if not rel_opt.startswith("..") and rel_opt not in raw_cands:
                        raw_cands.append(rel_opt)
            else:
                return [], False

            found: list[str] = []
            for cand in raw_cands:
                if not cand or cand.startswith(".."):
                    continue
                if cand == ".":
                    for meta_name in ("action.yml", "action.yaml"):
                        if meta_name in all_files and meta_name not in found:
                            found.append(meta_name)
                    continue
                if cand in all_files and posixpath.basename(cand).lower() in ("action.yml", "action.yaml"):
                    if cand not in found:
                        found.append(cand)
                for meta_name in ("action.yml", "action.yaml"):
                    meta_rel = f"{cand}/{meta_name}"
                    if meta_rel in all_files and meta_rel not in found:
                        found.append(meta_rel)
            return found, False

        def _build_child_action_inputs(
            act_doc: Mapping[str, Any],
            step_with: Any,
            parent_inputs: Mapping[str, str] | None,
            *,
            parent_inputs_getter: Callable[[], tuple[tuple[dict[str, str], dict[str, int]] | None, bool]] | None = None,
        ) -> tuple[dict[str, str], bool]:
            """Resolve declared defaults + caller `with:` using bounded inline interpolation (R22-R25)."""
            out_inputs: dict[str, str] = {}
            declared_inputs = act_doc.get("inputs")
            if isinstance(declared_inputs, dict):
                for ik, iv in declared_inputs.items():
                    if isinstance(ik, str) and isinstance(iv, dict):
                        dval = iv.get("default")
                        if isinstance(dval, str):
                            out_inputs[ik] = dval
            if isinstance(step_with, dict):
                for wk, wv in step_with.items():
                    if isinstance(wk, str) and isinstance(wv, str):
                        resolved, exp_exhausted = _expand_inputs_budgeted(
                            wv, parent_inputs, inputs_index_getter=parent_inputs_getter
                        )
                        if exp_exhausted:
                            return {}, True
                        out_inputs[wk] = resolved.strip()
            return out_inputs, False

        def _apply_steps_with_composite_effects(
            steps: list[Any],
            *,
            rel_dir: str,
            source_rel: str,
            init_cand: frozenset[str],
            init_foreign: frozenset[str],
            inputs_map: Mapping[str, str] | None = None,
            depth: int = 0,
            visiting: frozenset[str] = frozenset(),
            scan_steps: bool = True,
        ) -> tuple[frozenset[str], frozenset[str], frozenset[str], bool]:
            """Execute steps in order with immutable scope reuse, budgeted trie rebuilds, exact unconditional/conditional composite merges, and lazy budgeted input indexing (R20-R25)."""
            nonlocal resolve_steps, input_expansion_bytes
            fc_state: frozenset[str] = init_cand
            ff_state: frozenset[str] = init_foreign
            union_cand_state: frozenset[str] = init_cand
            trie_state, init_exhausted = _build_checkout_trie_budgeted(fc_state, ff_state)
            if init_exhausted:
                return frozenset(), frozenset(), frozenset(), True
            lazy_inputs_getter = _make_lazy_inputs_index_getter(inputs_map) if inputs_map else None

            for step in steps:
                if not isinstance(step, dict):
                    continue
                resolve_steps += 1
                if resolve_steps > MAX_PRIV_DEP_RESOLVE_STEPS:
                    return frozenset(), frozenset(), frozenset(), True
                step_is_cond = "if" in step and step.get("if") is not None
                fc_next = fc_state
                ff_next = ff_state

                exp_left = MAX_PRIV_DEP_INPUT_EXPANSION_BYTES - input_expansion_bytes
                co_path, is_foreign, co_exp_bytes, co_unresolved = _extract_step_checkout(
                    step,
                    site_repo_slug=site_repo_slug,
                    inputs_map=inputs_map,
                    expansion_budget_left=exp_left,
                    inputs_index_getter=lazy_inputs_getter,
                )
                input_expansion_bytes += co_exp_bytes
                if co_unresolved or input_expansion_bytes > MAX_PRIV_DEP_INPUT_EXPANSION_BYTES:
                    return frozenset(), frozenset(), frozenset(), True
                if co_path is not None:
                    if is_foreign:
                        if not step_is_cond:
                            ff_next = ff_state | frozenset((co_path, co_path.lower()))
                            fc_next = fc_state - frozenset((co_path,))
                    else:
                        fc_next = fc_state | frozenset((co_path,))
                        ff_next = ff_state - frozenset((co_path, co_path.lower()))
                        if co_path not in union_cand_state:
                            union_cand_state = union_cand_state | frozenset((co_path,))
                else:
                    raw_uses = step.get("uses")
                    if isinstance(raw_uses, str):
                        uses_expanded, uses_exp_exhausted = _expand_inputs_budgeted(
                            raw_uses, inputs_map, inputs_index_getter=lazy_inputs_getter
                        )
                        if uses_exp_exhausted:
                            return frozenset(), frozenset(), frozenset(), True
                        act_rels, exhausted = _resolve_local_action_targets(
                            uses_expanded, rel_dir=rel_dir, trie=trie_state, foreign_prefixes=ff_state
                        )
                        if exhausted:
                            return frozenset(), frozenset(), frozenset(), True
                        for act_rel in act_rels:
                            resolve_steps += 1
                            if resolve_steps > MAX_PRIV_DEP_RESOLVE_STEPS:
                                return frozenset(), frozenset(), frozenset(), True
                            if act_rel in visiting:
                                continue
                            if depth >= MAX_PRIV_DEP_ACTION_DEPTH:
                                return frozenset(), frozenset(), frozenset(), True
                            act_doc, load_failed = _load_action_doc_cached(act_rel)
                            if load_failed:
                                return frozenset(), frozenset(), frozenset(), True
                            sub_cand: frozenset[str] = fc_next
                            sub_foreign: frozenset[str] = ff_next
                            sub_union: frozenset[str] = fc_next
                            if (
                                isinstance(act_doc, dict)
                                and isinstance(act_doc.get("runs"), dict)
                                and isinstance(act_doc["runs"].get("steps"), list)
                            ):
                                child_inputs, ci_exhausted = _build_child_action_inputs(
                                    act_doc,
                                    step.get("with"),
                                    inputs_map,
                                    parent_inputs_getter=lazy_inputs_getter,
                                )
                                if ci_exhausted:
                                    return frozenset(), frozenset(), frozenset(), True
                                cache_key = (
                                    act_rel,
                                    fc_next,
                                    ff_next,
                                    tuple(sorted(child_inputs.items())),
                                )
                                need_scan_child = scan_steps and (cache_key not in scanned_action_calls)
                                cached_eff = None if need_scan_child else action_effect_cache.get(cache_key)
                                if cached_eff is not None:
                                    sub_cand, sub_foreign, sub_union = cached_eff
                                else:
                                    if need_scan_child:
                                        if len(scanned_action_calls) >= 4096:
                                            return frozenset(), frozenset(), frozenset(), True
                                        scanned_action_calls.add(cache_key)
                                    sub_cand, sub_foreign, sub_union, sub_failed = _apply_steps_with_composite_effects(
                                        act_doc["runs"]["steps"],
                                        rel_dir=posixpath.dirname(act_rel),
                                        source_rel=act_rel,
                                        init_cand=fc_next,
                                        init_foreign=ff_next,
                                        inputs_map=child_inputs,
                                        depth=depth + 1,
                                        visiting=visiting | {act_rel},
                                        scan_steps=need_scan_child,
                                    )
                                    if sub_failed:
                                        return frozenset(), frozenset(), frozenset(), True
                                    if len(action_effect_cache) < 4096:
                                        action_effect_cache[cache_key] = (sub_cand, sub_foreign, sub_union)
                                if scan_steps:
                                    invoked_actions.add(act_rel)
                                    prev_eff = invoked_action_union.get(act_rel)
                                    if prev_eff is None:
                                        invoked_action_union[act_rel] = (sub_union, sub_foreign)
                                    else:
                                        invoked_action_union[act_rel] = (
                                            prev_eff[0] | sub_union,
                                            prev_eff[1] & sub_foreign,
                                        )
                            if scan_steps:
                                # R21 H1: Always propagate both incoming scope AND resolved checkout dirs
                                # (including default-input checkouts) to the action's manifest scan!
                                prop_cand = fc_next | sub_union
                                if _propagate_scope(act_rel, prop_cand, ff_next):
                                    return frozenset(), frozenset(), frozenset(), True
                            # R21 M1: Unconditional calls adopt the child's exact post-call scope (including
                            # foreign replacements of prior candidate dirs); conditional calls conservatively
                            # join pre-call and post-call states (union candidate, intersect foreign).
                            if not step_is_cond:
                                fc_next = sub_cand
                                ff_next = sub_foreign
                            else:
                                fc_next = fc_next | sub_cand
                                cand_low = {c.lower() for c in fc_next}
                                ff_next = frozenset(
                                    fp for fp in (ff_next & sub_foreign) if fp not in fc_next and fp.lower() not in cand_low
                                )
                            union_cand_state = union_cand_state | sub_union

                if fc_next != fc_state or ff_next != ff_state:
                    fc_state = fc_next
                    ff_state = ff_next
                    trie_state, trie_exhausted = _build_checkout_trie_budgeted(fc_state, ff_state)
                    if trie_exhausted:
                        return frozenset(), frozenset(), frozenset(), True

                if scan_steps:
                    if _scan_workflow_node(
                        step,
                        rel_dir=rel_dir,
                        source_rel=source_rel,
                        trie=trie_state,
                        foreign_prefixes=ff_state,
                        scope_cand_paths=fc_state,
                        propagate_scope=True,
                        inputs_map=inputs_map,
                        inputs_index_getter=lazy_inputs_getter,
                    ):
                        return frozenset(), frozenset(), frozenset(), True

            return fc_state, ff_state, union_cand_state, False

        while True:
            rel: str | None = None
            if wf_idx < len(wf_queue):
                rel = wf_queue[wf_idx]
                wf_idx += 1
            elif scoped_idx < len(scoped_pending):
                rel = scoped_pending[scoped_idx]
                scoped_idx += 1
                in_scoped_pending.discard(rel)
            else:
                while rest_idx < len(rest_queue) and rest_queue[rest_idx] in scanned_files:
                    rest_idx += 1
                if rest_idx < len(rest_queue):
                    rel = rest_queue[rest_idx]
                    rest_idx += 1
                else:
                    while len(wf_queue) + len(rest_queue) < len(queue):
                        new_r = queue[len(wf_queue) + len(rest_queue)]
                        if new_r.startswith(".github/workflows/"):
                            wf_queue.append(new_r)
                        else:
                            rest_queue.append(new_r)
                    if wf_idx < len(wf_queue):
                        continue
                    while rest_idx < len(rest_queue) and rest_queue[rest_idx] in scanned_files:
                        rest_idx += 1
                    if rest_idx < len(rest_queue):
                        rel = rest_queue[rest_idx]
                        rest_idx += 1
            if rel is None:
                break
            if files_scanned >= MAX_PRIV_DEP_SCAN_FILES:
                return _bind_all_conservatively()
            files_scanned += 1
            scanned_files.add(rel)

            is_json_file = rel.lower().endswith(".json")
            is_python_file = rel.lower().endswith(".py")
            is_action_manifest = posixpath.basename(rel).lower() in ("action.yml", "action.yaml")
            rel_dir = posixpath.dirname(rel)

            if is_action_manifest and rel in parsed_action_cache:
                raw_bytes = b""
                text = ""
                parsed_json = None
                is_canon_wf = False
            else:
                _, declared_size = all_files[rel]
                remaining_bytes = MAX_PRIV_DEP_SCAN_BYTES - scanned_bytes
                # R20 M2: Enforce per-type size caps BEFORE reading/decoding oversized Python or JSON helpers!
                if is_python_file and declared_size > MAX_PRIV_DEP_PYTHON_BYTES:
                    return _bind_all_conservatively()
                if is_json_file and declared_size > MAX_PRIV_DEP_JSON_BYTES:
                    return _bind_all_conservatively()
                if declared_size > MAX_FILE_BYTES or declared_size > remaining_bytes:
                    return _bind_all_conservatively()
                max_rb = min(MAX_FILE_BYTES, remaining_bytes)
                if is_python_file:
                    max_rb = min(max_rb, MAX_PRIV_DEP_PYTHON_BYTES)
                elif is_json_file:
                    max_rb = min(max_rb, MAX_PRIV_DEP_JSON_BYTES)
                raw_bytes = _read_rel_bytes_pinned(rel, max_read_bytes=max_rb)
                if raw_bytes is None:
                    return _bind_all_conservatively()
                if rel not in bytes_charged_files:
                    bytes_charged_files.add(rel)
                    scanned_bytes += len(raw_bytes)

                # M2 + R14 M3: Validate `.json` sources strictly (rejecting empty, non-UTF-8, and non-JSON
                # numeric constants `NaN`/`Infinity`/`-Infinity`) BEFORE empty-file skip OR lossy decoding!
                parsed_json = None
                if is_json_file:
                    if not raw_bytes or len(raw_bytes) > MAX_PRIV_DEP_JSON_BYTES:
                        return _bind_all_conservatively()
                    try:
                        strict_json_text = raw_bytes.decode("utf-8")
                        parsed_json = json.loads(strict_json_text, parse_constant=_reject_json_constant)
                    except Exception:  # noqa: BLE001
                        return _bind_all_conservatively()
                elif not raw_bytes:
                    continue

                is_canon_wf = bool(
                    rel in _STANDARD_RELEASE_WORKFLOW_PATHS
                    and canon_release_wf_sha is not None
                    and hmac.compare_digest(hashlib.sha256(raw_bytes).hexdigest(), canon_release_wf_sha)
                )
                if is_canon_wf:
                    continue

                text = strict_json_text if is_json_file else raw_bytes.decode("utf-8", errors="ignore")

            is_workflow_yaml = rel.startswith(".github/workflows/") and rel.lower().endswith((".yml", ".yaml"))

            if is_workflow_yaml:
                try:
                    wf_doc = _parse_workflow_yaml_strict(
                        text, max_nodes=MAX_PRIV_DEP_JSON_NODES, max_lines=MAX_PRIV_DEP_YAML_LINES
                    )
                except _WorkflowYamlUnsupported:
                    return _bind_all_conservatively()
                for top_k, top_v in wf_doc.items():
                    if top_k == "on":
                        if _scan_workflow_on_section(top_v, rel_dir=rel_dir, source_rel=rel):
                            return _bind_all_conservatively()
                    elif top_k == "jobs" and isinstance(top_v, dict):
                        for _job_id, job_obj in top_v.items():
                            if isinstance(job_obj, dict) and isinstance(job_obj.get("steps"), list):
                                _f_cand, f_foreign, u_cand, failed_steps = _apply_steps_with_composite_effects(
                                    job_obj["steps"],
                                    rel_dir=rel_dir,
                                    source_rel=rel,
                                    init_cand=frozenset(),
                                    init_foreign=frozenset(),
                                    scan_steps=True,
                                )
                                if failed_steps:
                                    return _bind_all_conservatively()
                                rem_foreign = frozenset(
                                    fp for fp in f_foreign if fp not in u_cand and fp.lower() not in {c.lower() for c in u_cand}
                                )
                                rem_trie, rem_exhausted = _build_checkout_trie_budgeted(u_cand, rem_foreign)
                                if rem_exhausted:
                                    return _bind_all_conservatively()
                                non_step_job = {jk: jv for jk, jv in job_obj.items() if jk != "steps"}
                                if non_step_job and _scan_workflow_node(
                                    non_step_job,
                                    rel_dir=rel_dir,
                                    source_rel=rel,
                                    trie=rem_trie,
                                    foreign_prefixes=rem_foreign,
                                    scope_cand_paths=u_cand,
                                    propagate_scope=True,
                                ):
                                    return _bind_all_conservatively()
                            else:
                                if _scan_workflow_node(
                                    job_obj,
                                    rel_dir=rel_dir,
                                    source_rel=rel,
                                    trie=_DEFAULT_CHECKOUT_TRIE,
                                    foreign_prefixes=frozenset(),
                                    scope_cand_paths=frozenset(),
                                    propagate_scope=True,
                                ):
                                    return _bind_all_conservatively()
                    else:
                        if _scan_workflow_node(
                            top_v,
                            rel_dir=rel_dir,
                            source_rel=rel,
                            trie=_DEFAULT_CHECKOUT_TRIE,
                            foreign_prefixes=frozenset(),
                            propagate_scope=False,
                        ):
                            return _bind_all_conservatively()
                continue

            inherited_cand = file_cand_prefixes.get(rel, frozenset())
            inherited_foreign = file_foreign_prefixes.get(rel, frozenset())
            file_trie, ft_exhausted = _build_checkout_trie_budgeted(inherited_cand, inherited_foreign)
            if ft_exhausted:
                return _bind_all_conservatively()

            if is_json_file:
                stack: list[Any] = [parsed_json]
                nodes = 0
                while stack:
                    nodes += 1
                    if nodes > MAX_PRIV_DEP_JSON_NODES:
                        return _bind_all_conservatively()
                    obj = stack.pop()
                    if isinstance(obj, str):
                        if _match_candidate_str(
                            obj,
                            rel_dir=rel_dir,
                            source_rel=rel,
                            is_canon_wf=False,
                            trie=file_trie,
                            foreign_prefixes=inherited_foreign,
                            from_structured=True,
                            scope_cand_paths=inherited_cand,
                        ):
                            return _bind_all_conservatively()
                        for m in _PRIV_EXACT_REF_RE.finditer(obj):
                            if _record_resolved_exact_ref(
                                m.group(1),
                                rel_dir=rel_dir,
                                source_rel=rel,
                                is_canon_wf=False,
                                trie=file_trie,
                                foreign_prefixes=inherited_foreign,
                            ):
                                return _bind_all_conservatively()
                        for m in _PRIV_DIR_REF_RE.finditer(obj):
                            if _record_resolved_dir_ref(
                                m.group(1),
                                rel_dir=rel_dir,
                                trie=file_trie,
                                foreign_prefixes=inherited_foreign,
                            ):
                                return _bind_all_conservatively()
                        if any(ch.isspace() for ch in obj):
                            if _scan_command_string_tokens(
                                obj,
                                rel_dir=rel_dir,
                                source_rel=rel,
                                is_canon_wf=False,
                                trie=file_trie,
                                foreign_prefixes=inherited_foreign,
                                scope_cand_paths=inherited_cand,
                            ):
                                return _bind_all_conservatively()
                    elif isinstance(obj, dict):
                        if nodes + len(stack) + len(obj) * 2 > MAX_PRIV_DEP_JSON_NODES:
                            return _bind_all_conservatively()
                        for k, v in obj.items():
                            if isinstance(k, str):
                                stack.append(k)
                            stack.append(v)
                    elif isinstance(obj, list):
                        if nodes + len(stack) + len(obj) > MAX_PRIV_DEP_JSON_NODES:
                            return _bind_all_conservatively()
                        stack.extend(obj)
            elif is_python_file:
                if _scan_python_ast(
                    text,
                    rel_dir=rel_dir,
                    source_rel=rel,
                    trie=file_trie,
                    foreign_prefixes=inherited_foreign,
                    scope_cand_paths=inherited_cand,
                ):
                    return _bind_all_conservatively()
            elif is_action_manifest:
                if rel in parsed_action_cache:
                    act_doc = parsed_action_cache[rel]
                else:
                    try:
                        act_doc = _parse_workflow_yaml_strict(
                            text, max_nodes=MAX_PRIV_DEP_JSON_NODES, max_lines=MAX_PRIV_DEP_YAML_LINES
                        )
                    except _WorkflowYamlUnsupported:
                        return _bind_all_conservatively()
                    parsed_action_cache[rel] = act_doc
                default_inputs, di_exhausted = _build_child_action_inputs(act_doc, None, None)
                if di_exhausted:
                    return _bind_all_conservatively()
                runs_obj = act_doc.get("runs")
                if isinstance(runs_obj, dict) and isinstance(runs_obj.get("steps"), list):
                    if rel in invoked_actions:
                        # R23 M2: All real caller invocations already scanned `runs.steps` under their
                        # effective `with:` inputs and incoming scopes; do not synthesize a defaults-only
                        # invocation that would invent a missing required input!
                        inv_u, inv_f = invoked_action_union.get(rel, (inherited_cand, inherited_foreign))
                        a_union = inherited_cand | inv_u
                        a_foreign = inherited_foreign & inv_f
                    else:
                        standalone_key = (
                            rel,
                            inherited_cand,
                            inherited_foreign,
                            tuple(sorted(default_inputs.items())),
                        )
                        cached_act_eff = action_effect_cache.get(standalone_key)
                        if standalone_key in scanned_action_calls and cached_act_eff is not None:
                            _a_cand, a_foreign, a_union = cached_act_eff
                        else:
                            if len(scanned_action_calls) >= 4096:
                                return _bind_all_conservatively()
                            scanned_action_calls.add(standalone_key)
                            _a_cand, a_foreign, a_union, act_failed = _apply_steps_with_composite_effects(
                                runs_obj["steps"],
                                rel_dir=rel_dir,
                                source_rel=rel,
                                init_cand=inherited_cand,
                                init_foreign=inherited_foreign,
                                inputs_map=default_inputs,
                                visiting=frozenset({rel}),
                                scan_steps=True,
                            )
                            if act_failed:
                                return _bind_all_conservatively()
                            if len(action_effect_cache) < 4096:
                                action_effect_cache[standalone_key] = (_a_cand, a_foreign, a_union)
                    rem_act_foreign = frozenset(
                        fp for fp in a_foreign if fp not in a_union and fp.lower() not in {c.lower() for c in a_union}
                    )
                    eff_trie, eff_exhausted = _build_checkout_trie_budgeted(a_union, rem_act_foreign)
                    if eff_exhausted:
                        return _bind_all_conservatively()
                    non_step_act = {
                        ak: ({rk: rv for rk, rv in av.items() if rk != "steps"} if ak == "runs" else av)
                        for ak, av in act_doc.items()
                    }
                    if _scan_workflow_node(
                        non_step_act,
                        rel_dir=rel_dir,
                        source_rel=rel,
                        trie=eff_trie,
                        foreign_prefixes=rem_act_foreign,
                        scope_cand_paths=a_union,
                        propagate_scope=True,
                        inputs_map=default_inputs,
                    ):
                        return _bind_all_conservatively()
                else:
                    if _scan_workflow_node(
                        act_doc,
                        rel_dir=rel_dir,
                        source_rel=rel,
                        trie=file_trie,
                        foreign_prefixes=inherited_foreign,
                        scope_cand_paths=inherited_cand,
                        propagate_scope=True,
                        inputs_map=default_inputs,
                    ):
                        return _bind_all_conservatively()
            else:
                if _scan_text_chunk(
                    text,
                    rel_dir=rel_dir,
                    source_rel=rel,
                    is_canon_wf=False,
                    trie=file_trie,
                    foreign_prefixes=inherited_foreign,
                    is_yaml=rel.lower().endswith((".yml", ".yaml")),
                    scope_cand_paths=inherited_cand,
                ):
                    return _bind_all_conservatively()
    finally:
        os.close(root_fd)
    return exact_refs, dir_refs, False


def _snapshot_sensitive_site_files(
    site_root: Path,
    *,
    force_include: frozenset[str] | set[str] = frozenset(),
    force_include_prefixes: frozenset[str] | set[str] = frozenset(),
    include_all: bool = False,
) -> dict[str, str]:
    """Conservative pinned `O_NOFOLLOW` digest + mode snapshot of ALL privileged/executable site files (H4, H5, H6).

    Walks the entire `site_root` via pinned `O_DIRECTORY | O_NOFOLLOW` dir-fds (skipping `.git`)
    and hashes BOTH the Git executable bit (`100755` vs `100644`) AND file bytes for EVERY file
    outside the strict extension-matched data allowlist, PLUS any exact file (`force_include`) or
    directory (`force_include_prefixes`) referenced by ANY non-exempt privileged file anywhere
    under `site_root`.
    """
    try:
        st_root = os.lstat(os.fspath(site_root))
    except OSError as exc:
        raise ReleasePipelineError(f"REFUSED: cannot inspect site root {site_root}: {exc}") from exc
    if stat.S_ISLNK(st_root.st_mode) or not stat.S_ISDIR(st_root.st_mode):
        raise ReleasePipelineError(f"REFUSED: site root must be a non-symlink directory: {site_root}")

    dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    file_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    out: dict[str, str] = {}

    def _hash_fd_with_mode(fd: int, label: str, is_exec: bool) -> str:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > MAX_FILE_BYTES:
            raise ReleasePipelineError(f"REFUSED: sensitive site file {label} must be a regular bounded file")
        h = hashlib.sha256()
        total = 0
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            total += len(chunk)
            if total > MAX_FILE_BYTES:
                raise ReleasePipelineError(f"REFUSED: sensitive site file {label} exceeded size limit")
            h.update(chunk)
        mode_tag = "100755" if is_exec else "100644"
        return f"{mode_tag}:sha256:{h.hexdigest()}"

    def _walk_all(cur_fd: int, prefix: str) -> None:
        for name in sorted(os.listdir(cur_fd)):
            if prefix == "" and name == ".git":
                continue
            rel = f"{prefix}/{name}" if prefix else name
            st = os.stat(name, dir_fd=cur_fd, follow_symlinks=False)
            if stat.S_ISLNK(st.st_mode):
                raise ReleasePipelineError(f"REFUSED: symlink forbidden under site tree path {rel!r}")
            if stat.S_ISDIR(st.st_mode):
                sub_fd = os.open(name, dir_flags, dir_fd=cur_fd)
                try:
                    _walk_all(sub_fd, rel)
                finally:
                    os.close(sub_fd)
            elif stat.S_ISREG(st.st_mode):
                is_exec = bool(st.st_mode & (stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH))
                forced = include_all or rel in force_include or any(rel.startswith(p) for p in force_include_prefixes)
                if not forced and _is_ordinary_nonexec_site_data(rel, is_exec):
                    continue
                ffd = os.open(name, file_flags, dir_fd=cur_fd)
                try:
                    out[rel] = _hash_fd_with_mode(ffd, rel, is_exec)
                finally:
                    os.close(ffd)
            else:
                raise ReleasePipelineError(f"REFUSED: special file forbidden under site tree path {rel!r}")

    root_fd = os.open(os.fspath(site_root), dir_flags)
    try:
        _walk_all(root_fd, "")
    finally:
        os.close(root_fd)
    return out


def classify_site_diff_plugin_free(
    base_site_root: Path | None,
    head_site_root: Path | None,
    *,
    site_repo: str | None = None,
) -> str | None:
    """Independently classify workflow/signer/executable changes between base and head site roots (H4, H5, H6, R18 H1)."""
    if base_site_root is None or head_site_root is None:
        return None
    b_exact, b_dirs, b_all = _extract_privileged_referenced_site_paths(base_site_root, site_repo=site_repo)
    h_exact, h_dirs, h_all = _extract_privileged_referenced_site_paths(head_site_root, site_repo=site_repo)
    forced_exact = b_exact | h_exact
    forced_dirs = b_dirs | h_dirs
    inc_all = b_all or h_all
    base_map = _snapshot_sensitive_site_files(
        base_site_root, force_include=forced_exact, force_include_prefixes=forced_dirs, include_all=inc_all
    )
    head_map = _snapshot_sensitive_site_files(
        head_site_root, force_include=forced_exact, force_include_prefixes=forced_dirs, include_all=inc_all
    )
    if base_map == head_map:
        return None
    diff_obj = {
        "schema_version": 1,
        "base": base_map,
        "head": head_map,
    }
    return _TUF.sha256_prefixed(_TUF.jcs_bytes(diff_obj))


def _compute_keyring_file_digests_plugin_free(site_root: Path, keyring_rel: str) -> list[dict[str, str]]:
    """Plugin-free exact mirror of `compiler/tendcf/plugin_manifest.py:compute_keyring_file_digests` (`H7`)."""
    try:
        st_site = os.lstat(os.fspath(site_root))
    except OSError as exc:
        raise ReleasePipelineError(f"REFUSED: cannot inspect site directory {site_root}: {exc}") from exc
    if stat.S_ISLNK(st_site.st_mode) or not stat.S_ISDIR(st_site.st_mode):
        raise ReleasePipelineError(f"REFUSED: site directory must be a non-symlink directory: {site_root}")

    if not keyring_rel or keyring_rel.startswith("/") or "\\" in keyring_rel or "\x00" in keyring_rel:
        raise ReleasePipelineError(f"REFUSED: unsafe keyring_dir {keyring_rel!r}")
    parts = keyring_rel.split("/")
    if any(p in ("", ".", "..") for p in parts):
        raise ReleasePipelineError(f"REFUSED: traversal in keyring_dir {keyring_rel!r}")

    dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    file_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    cur_fd = os.open(os.fspath(site_root), dir_flags)
    try:
        for part in parts:
            try:
                nxt = os.open(part, dir_flags, dir_fd=cur_fd)
            except FileNotFoundError:
                return []
            except OSError as exc:
                raise ReleasePipelineError(f"REFUSED: unsafe keyring_dir component {part!r}: {exc}") from exc
            os.close(cur_fd)
            cur_fd = nxt

        digests: list[dict[str, str]] = []
        seen_folded: dict[str, str] = {}
        for name in sorted(os.listdir(cur_fd)):
            if name.startswith("."):
                continue
            st = os.stat(name, dir_fd=cur_fd, follow_symlinks=False)
            if stat.S_ISLNK(st.st_mode):
                raise ReleasePipelineError(f"REFUSED: symlink forbidden inside site-private keyring: {name}")
            if not stat.S_ISREG(st.st_mode):
                continue
            if Path(name).suffix.lower() not in KEYRING_FILE_EXTS:
                continue
            folded = name.casefold()
            if folded in seen_folded:
                raise ReleasePipelineError(
                    f"REFUSED: case-colliding keyring filenames {seen_folded[folded]!r} and {name!r}"
                )
            seen_folded[folded] = name
            ffd = os.open(name, file_flags, dir_fd=cur_fd)
            try:
                fst = os.fstat(ffd)
                if not stat.S_ISREG(fst.st_mode) or fst.st_size > MAX_KEY_DIGEST_FILE_BYTES:
                    raise ReleasePipelineError(f"REFUSED: invalid keyring file {name!r}")
                h = hashlib.sha256()
                total = 0
                while True:
                    chunk = os.read(ffd, 65536)
                    if not chunk:
                        break
                    total += len(chunk)
                    if total > MAX_KEY_DIGEST_FILE_BYTES:
                        raise ReleasePipelineError(f"REFUSED: keyring file {name!r} exceeds size limit")
                    h.update(chunk)
                digests.append({"filename": name, "sha256": h.hexdigest()})
            finally:
                os.close(ffd)
        return digests
    finally:
        os.close(cur_fd)


def _reject_extra_toml_keys(tbl: Mapping[str, Any], allowed: frozenset[str], *, context: str) -> None:
    extra = sorted(set(tbl.keys()) - allowed)
    if extra:
        raise ReleasePipelineError(f"REFUSED: {context} contains unexpected key(s): {extra!r}")


def _require_toml_int(value: Any, *, label: str, minimum: int, maximum: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < minimum or value > maximum:
        raise ReleasePipelineError(f"REFUSED: {label} must be an integer in {minimum}..{maximum} (got {value!r})")
    return value


def _normalize_fingerprint(value: Any, *, label: str) -> str:
    if not isinstance(value, str):
        raise ReleasePipelineError(f"REFUSED: {label} must be a string")
    cleaned = value.strip().upper()
    if not FINGERPRINT_RE.match(cleaned):
        raise ReleasePipelineError(f"REFUSED: invalid {label} {value!r}")
    return cleaned


def _validate_keyring_filename(value: Any, *, label: str) -> str:
    if not isinstance(value, str) or not SAFE_FILENAME_RE.match(value) or Path(value).suffix.lower() not in KEYRING_FILE_EXTS:
        raise ReleasePipelineError(f"REFUSED: invalid {label} {value!r}")
    return value


def _validate_single_line_nonempty(value: Any, *, label: str) -> str:
    if not isinstance(value, str) or not value.strip() or "\n" in value or "\r" in value or "\x00" in value:
        raise ReleasePipelineError(f"REFUSED: {label} must be a non-empty single-line string")
    return value.strip()


def _validate_wheel_filename(value: Any, *, dist: str, ver: str, label: str) -> str:
    """Exact mirror of `compiler/tendcf/plugin_manifest.py:validate_wheel_filename` (permits PEP 440 `!` epochs, M5)."""
    if (
        not isinstance(value, str)
        or not value
        or len(value) > 255
        or value.startswith(".")
        or "/" in value
        or "\\" in value
        or "\x00" in value
    ):
        raise ReleasePipelineError(f"REFUSED: invalid {label} {value!r}")
    m = WHEEL_FILENAME_RE.match(value)
    if m is None:
        raise ReleasePipelineError(f"REFUSED: {label} {value!r} is not a valid PEP 427 wheel filename")
    if _normalize_dist_name(m.group("dist")) != _normalize_dist_name(dist) or m.group("ver") != ver:
        raise ReleasePipelineError(
            f"REFUSED: {label} {value!r} does not match distribution={dist!r} version={ver!r}"
        )
    return value


def derive_plugin_set_plugin_free(
    plugins_toml_path: Path | None,
    *,
    site_root: Path | None = None,
) -> tuple[dict[str, Any], str]:
    """Derive canonical plugin set & full `SitePluginsConfig.plugin_set_digest(site_root=...)` (`H7`, `M2`).

    100% plugin-free (`tomllib` + pure-stdlib JCS), exact canonicalization AND rejection parity
    with `compiler/tendcf/plugin_manifest.py:parse_site_plugins_toml`.
    """
    effective_site_root = site_root
    if effective_site_root is None and plugins_toml_path is not None and plugins_toml_path.exists():
        effective_site_root = plugins_toml_path.parent

    if plugins_toml_path is None or not plugins_toml_path.exists():
        keyring_files = (
            _compute_keyring_file_digests_plugin_free(effective_site_root, "plugins/keyring")
            if effective_site_root is not None
            else None
        )
        trust_dict: dict[str, Any] = {
            "keyring_dir": "plugins/keyring",
            "max_depth": 1,
            "marginal_threshold": 2,
            "full_threshold": 1,
            "max_validity_days": 365,
            "backend": "auto",
            "anchors": [],
            "revocations": [],
        }
        if keyring_files is not None:
            trust_dict["keyring_files"] = keyring_files
        canon = {
            "schema_version": 1,
            "external_import": {"without_ai": "require-human-ack"},
            "trust": trust_dict,
            "plugins": [],
            "plugin_floors": [],
        }
        digest = _TUF.sha256_prefixed(_TUF.jcs_bytes(canon))
        return {"canonical_digest": digest, "in_tree": [], "out_of_tree": []}, digest

    try:
        raw = _TUF.read_regular_file_nofollow(plugins_toml_path, max_bytes=1024 * 1024, label="plugins.toml")
    except _TUF.TufReleaseError as exc:
        raise ReleasePipelineError(str(exc)) from exc
    try:
        parsed = tomllib.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        raise ReleasePipelineError(f"REFUSED: invalid plugins.toml: {exc}") from exc

    _reject_extra_toml_keys(
        parsed,
        frozenset({"schema_version", "external_import", "trust", "plugins", "plugin_floors"}),
        context="plugins.toml",
    )
    sv = _require_toml_int(parsed.get("schema_version", 1), label="plugins.toml.schema_version", minimum=1, maximum=1)

    ext_tbl = parsed.get("external_import", {})
    if not isinstance(ext_tbl, dict):
        raise ReleasePipelineError("REFUSED: plugins.toml [external_import] must be a table")
    _reject_extra_toml_keys(ext_tbl, frozenset({"without_ai"}), context="plugins.toml.external_import")
    without_ai = ext_tbl.get("without_ai", "require-human-ack")
    if without_ai not in WITHOUT_AI_STRICTNESS:
        raise ReleasePipelineError(f"REFUSED: plugins.toml invalid without_ai {without_ai!r}")

    trust_tbl = parsed.get("trust", {})
    if not isinstance(trust_tbl, dict):
        raise ReleasePipelineError("REFUSED: plugins.toml [trust] must be a table")
    _reject_extra_toml_keys(
        trust_tbl,
        frozenset(
            {
                "keyring_dir",
                "max_depth",
                "marginal_threshold",
                "full_threshold",
                "max_validity_days",
                "backend",
                "anchors",
                "revocations",
            }
        ),
        context="plugins.toml.trust",
    )
    keyring_dir = trust_tbl.get("keyring_dir", "plugins/keyring")
    if not isinstance(keyring_dir, str) or not keyring_dir or keyring_dir.startswith("/") or "\\" in keyring_dir or "\x00" in keyring_dir or any(p in ("", ".", "..") for p in keyring_dir.split("/")):
        raise ReleasePipelineError(f"REFUSED: plugins.toml invalid trust.keyring_dir {keyring_dir!r}")
    max_depth = _require_toml_int(trust_tbl.get("max_depth", 1), label="plugins.toml.trust.max_depth", minimum=0, maximum=2)
    marginal_threshold = _require_toml_int(
        trust_tbl.get("marginal_threshold", 2), label="plugins.toml.trust.marginal_threshold", minimum=1, maximum=10
    )
    full_threshold = _require_toml_int(
        trust_tbl.get("full_threshold", 1), label="plugins.toml.trust.full_threshold", minimum=1, maximum=10
    )
    max_validity_days = _require_toml_int(
        trust_tbl.get("max_validity_days", 365), label="plugins.toml.trust.max_validity_days", minimum=1, maximum=3650
    )
    backend = trust_tbl.get("backend", "auto")
    if backend not in ALLOWED_BACKENDS:
        raise ReleasePipelineError(f"REFUSED: plugins.toml invalid trust.backend {backend!r}")

    raw_anchors = trust_tbl.get("anchors", [])
    if not isinstance(raw_anchors, list):
        raise ReleasePipelineError("REFUSED: plugins.toml trust.anchors must be an array of tables")
    anchors_out: list[dict[str, Any]] = []
    seen_anchor_fps: set[str] = set()
    for idx, a in enumerate(raw_anchors):
        ctx = f"plugins.toml.trust.anchors[{idx}]"
        if not isinstance(a, dict):
            raise ReleasePipelineError(f"REFUSED: {ctx} must be a table")
        _reject_extra_toml_keys(a, frozenset({"fingerprint", "label", "role", "key_file"}), context=ctx)
        fp = _normalize_fingerprint(a.get("fingerprint"), label=f"{ctx}.fingerprint")
        if fp in seen_anchor_fps:
            raise ReleasePipelineError(f"REFUSED: {ctx} duplicate trust anchor fingerprint {fp}")
        seen_anchor_fps.add(fp)
        label = _validate_single_line_nonempty(a.get("label"), label=f"{ctx}.label")
        role = a.get("role", "root")
        if role not in ALLOWED_ANCHOR_ROLES:
            raise ReleasePipelineError(f"REFUSED: {ctx} invalid role {role!r}")
        key_file = _validate_keyring_filename(a.get("key_file"), label=f"{ctx}.key_file")
        anchors_out.append({"fingerprint": fp, "label": label, "role": role, "key_file": key_file})
    anchors_out.sort(key=lambda x: x["fingerprint"])

    raw_revs = trust_tbl.get("revocations", [])
    if not isinstance(raw_revs, list):
        raise ReleasePipelineError("REFUSED: plugins.toml trust.revocations must be an array of tables")
    revs_out: list[dict[str, Any]] = []
    seen_rev_fps: set[str] = set()
    for idx, r in enumerate(raw_revs):
        ctx = f"plugins.toml.trust.revocations[{idx}]"
        if not isinstance(r, dict):
            raise ReleasePipelineError(f"REFUSED: {ctx} must be a table")
        _reject_extra_toml_keys(r, frozenset({"fingerprint", "mode", "revoked_at", "reason", "cert_file"}), context=ctx)
        fp = _normalize_fingerprint(r.get("fingerprint"), label=f"{ctx}.fingerprint")
        if fp in seen_rev_fps:
            raise ReleasePipelineError(f"REFUSED: {ctx} duplicate revocation fingerprint {fp}")
        seen_rev_fps.add(fp)
        mode = r.get("mode")
        if mode not in ALLOWED_REVOCATION_MODES:
            raise ReleasePipelineError(f"REFUSED: {ctx} invalid mode {mode!r}")
        try:
            rev_dt = _TUF.parse_utc_timestamp(r.get("revoked_at"), label=f"{ctx}.revoked_at")
        except _TUF.TufReleaseError as exc:
            raise ReleasePipelineError(str(exc)) from exc
        reason = _validate_single_line_nonempty(r.get("reason"), label=f"{ctx}.reason")
        ro: dict[str, Any] = {
            "fingerprint": fp,
            "mode": mode,
            "revoked_at": _TUF.format_utc_timestamp(rev_dt),
            "reason": reason,
        }
        if "cert_file" in r and r["cert_file"] is not None:
            ro["cert_file"] = _validate_keyring_filename(r["cert_file"], label=f"{ctx}.cert_file")
        revs_out.append(ro)
    revs_out.sort(key=lambda x: x["fingerprint"])

    keyring_files = (
        _compute_keyring_file_digests_plugin_free(effective_site_root, keyring_dir)
        if effective_site_root is not None
        else None
    )
    trust_dict = {
        "keyring_dir": keyring_dir,
        "max_depth": max_depth,
        "marginal_threshold": marginal_threshold,
        "full_threshold": full_threshold,
        "max_validity_days": max_validity_days,
        "backend": backend,
        "anchors": anchors_out,
        "revocations": revs_out,
    }
    if keyring_files is not None:
        trust_dict["keyring_files"] = keyring_files

    raw_plugins = parsed.get("plugins", [])
    if not isinstance(raw_plugins, list):
        raise ReleasePipelineError("REFUSED: plugins.toml [[plugins]] must be an array of tables")

    canon_plugins: list[dict[str, Any]] = []
    in_tree: list[str] = []
    out_of_tree: list[dict[str, str]] = []
    seen_pairs: set[tuple[str, str]] = set()
    for idx, item in enumerate(raw_plugins):
        ctx = f"plugins.toml.plugins[{idx}]"
        if not isinstance(item, dict):
            raise ReleasePipelineError(f"REFUSED: {ctx} must be a table")
        source = item.get("source")
        if source not in ALLOWED_PLUGIN_SOURCES:
            raise ReleasePipelineError(f"REFUSED: {ctx} invalid source {source!r}")
        kind = item.get("kind")
        if kind not in ALLOWED_PLUGIN_KINDS:
            raise ReleasePipelineError(f"REFUSED: {ctx} invalid kind {kind!r} (must be 'frontend' or 'importer')")
        name = item.get("name")
        if not isinstance(name, str) or not PLUGIN_NAME_RE.match(name) or len(name) > 64:
            raise ReleasePipelineError(f"REFUSED: {ctx} invalid name {name!r}")
        if source == "in-tree" and name not in BUILTIN_IN_TREE_PLUGINS.get(kind, frozenset()):
            raise ReleasePipelineError(f"REFUSED: {ctx} unknown in-tree {kind} plugin {name!r}")
        if source in ("contrib", "out-of-tree") and name in BUILTIN_IN_TREE_PLUGINS.get(kind, frozenset()):
            raise ReleasePipelineError(f"REFUSED: {ctx} reserved built-in plugin name {name!r} forbidden for {source}")
        if (kind, name) in seen_pairs:
            raise ReleasePipelineError(f"REFUSED: {ctx} duplicate plugin ({kind!r}, {name!r})")
        seen_pairs.add((kind, name))

        p_canon: dict[str, Any] = {"name": name, "kind": kind, "source": source}
        if source == "in-tree":
            _reject_extra_toml_keys(item, frozenset({"name", "kind", "source"}), context=ctx)
            in_tree.append(name)
        elif source == "contrib":
            _reject_extra_toml_keys(item, frozenset({"name", "kind", "source", "relpath"}), context=ctx)
            relpath = item.get("relpath")
            if (
                not isinstance(relpath, str)
                or not relpath
                or relpath.startswith("/")
                or "\\" in relpath
                or "\x00" in relpath
            ):
                raise ReleasePipelineError(f"REFUSED: {ctx} invalid contrib relpath {relpath!r}")
            rparts = relpath.split("/")
            if any(p in ("", ".", "..") for p in rparts) or rparts[0] != "contrib" or len(rparts) < 2 or not rparts[-1].endswith(".py"):
                raise ReleasePipelineError(f"REFUSED: {ctx} contrib relpath {relpath!r} must be a .py file under 'contrib/'")
            p_canon["relpath"] = relpath
            in_tree.append(name)
        else:
            _reject_extra_toml_keys(
                item,
                frozenset(
                    {
                        "name",
                        "kind",
                        "source",
                        "distribution",
                        "version",
                        "entry_point",
                        "wheel_filename",
                        "wheel_sha256",
                        "release_seq",
                        "issued_at",
                        "expires_at",
                        "manifest_sha256",
                        "signer_fingerprint",
                        "signing_subkey_fingerprint",
                        "verified_at",
                        "dependencies",
                    }
                ),
                context=ctx,
            )
            dist = item.get("distribution")
            ver = item.get("version")
            ep = item.get("entry_point")
            wsha = item.get("wheel_sha256")
            msha = item.get("manifest_sha256")
            if not isinstance(dist, str) or not PLUGIN_DIST_RE.match(dist):
                raise ReleasePipelineError(f"REFUSED: {ctx} invalid distribution {dist!r}")
            if _normalize_dist_name(dist) in FORBIDDEN_EXTERNAL_DISTS:
                raise ReleasePipelineError(f"REFUSED: {ctx} forbids external distribution {dist!r}")
            if not isinstance(ver, str) or not PLUGIN_VER_RE.match(ver):
                raise ReleasePipelineError(f"REFUSED: {ctx} invalid version {ver!r}")
            if not isinstance(ep, str) or not ENTRY_POINT_RE.match(ep):
                raise ReleasePipelineError(f"REFUSED: {ctx} invalid entry_point {ep!r}")
            wfn = _validate_wheel_filename(item.get("wheel_filename"), dist=dist, ver=ver, label=f"{ctx}.wheel_filename")
            if not isinstance(wsha, str) or not RAW_SHA256_RE.match(wsha):
                raise ReleasePipelineError(f"REFUSED: {ctx} invalid wheel_sha256 {wsha!r}")
            rseq = _require_toml_int(item.get("release_seq"), label=f"{ctx}.release_seq", minimum=1, maximum=MAX_SAFE_RELEASE_SEQ)
            try:
                issued_dt = _TUF.parse_utc_timestamp(item.get("issued_at"), label=f"{ctx}.issued_at")
                expires_dt = _TUF.parse_utc_timestamp(item.get("expires_at"), label=f"{ctx}.expires_at")
                verified_dt = _TUF.parse_utc_timestamp(item.get("verified_at"), label=f"{ctx}.verified_at")
            except _TUF.TufReleaseError as exc:
                raise ReleasePipelineError(str(exc)) from exc
            if expires_dt <= issued_dt:
                raise ReleasePipelineError(f"REFUSED: {ctx} expires_at must be strictly after issued_at")
            if not isinstance(msha, str) or not RAW_SHA256_RE.match(msha):
                raise ReleasePipelineError(f"REFUSED: {ctx} invalid manifest_sha256 {msha!r}")
            sfp = _normalize_fingerprint(item.get("signer_fingerprint"), label=f"{ctx}.signer_fingerprint")
            sub_raw = item.get("signing_subkey_fingerprint")
            ssfp = _normalize_fingerprint(sub_raw, label=f"{ctx}.signing_subkey_fingerprint") if sub_raw is not None else sfp

            raw_deps = item.get("dependencies", [])
            if not isinstance(raw_deps, list):
                raise ReleasePipelineError(f"REFUSED: {ctx}.dependencies must be a list")
            deps_out: list[dict[str, str]] = []
            seen_d: set[str] = {_normalize_dist_name(dist)}
            seen_f: set[str] = {wfn}
            for didx, dep in enumerate(raw_deps):
                dctx = f"{ctx}.dependencies[{didx}]"
                if not isinstance(dep, dict):
                    raise ReleasePipelineError(f"REFUSED: {dctx} must be a table")
                _reject_extra_toml_keys(dep, frozenset({"distribution", "version", "filename", "sha256"}), context=dctx)
                ddist = dep.get("distribution")
                dver = dep.get("version")
                dsha = dep.get("sha256")
                if not isinstance(ddist, str) or not PLUGIN_DIST_RE.match(ddist) or _normalize_dist_name(ddist) in FORBIDDEN_EXTERNAL_DISTS:
                    raise ReleasePipelineError(f"REFUSED: {dctx} invalid/forbidden distribution {ddist!r}")
                if not isinstance(dver, str) or not PLUGIN_VER_RE.match(dver):
                    raise ReleasePipelineError(f"REFUSED: {dctx} invalid version {dver!r}")
                dfn = _validate_wheel_filename(dep.get("filename"), dist=ddist, ver=dver, label=f"{dctx}.filename")
                if not isinstance(dsha, str) or not RAW_SHA256_RE.match(dsha):
                    raise ReleasePipelineError(f"REFUSED: {dctx} invalid sha256 {dsha!r}")
                nd = _normalize_dist_name(ddist)
                if nd in seen_d or dfn in seen_f:
                    raise ReleasePipelineError(f"REFUSED: {dctx} duplicate dependency {ddist!r}/{dfn!r}")
                seen_d.add(nd)
                seen_f.add(dfn)
                deps_out.append({"distribution": ddist, "version": dver, "filename": dfn, "sha256": dsha})
            deps_out.sort(key=lambda x: _normalize_dist_name(x["distribution"]))
            p_canon.update(
                {
                    "distribution": dist,
                    "version": ver,
                    "entry_point": ep,
                    "wheel_filename": wfn,
                    "wheel_sha256": wsha,
                    "release_seq": rseq,
                    "issued_at": _TUF.format_utc_timestamp(issued_dt),
                    "expires_at": _TUF.format_utc_timestamp(expires_dt),
                    "manifest_sha256": msha,
                    "signer_fingerprint": sfp,
                    "signing_subkey_fingerprint": ssfp,
                    "verified_at": _TUF.format_utc_timestamp(verified_dt),
                    "dependencies": deps_out,
                }
            )
            out_of_tree.append(
                {
                    "name": name,
                    "distribution": dist,
                    "version": ver,
                    "sha256": f"sha256:{wsha}",
                }
            )
        canon_plugins.append(p_canon)

    canon_plugins.sort(key=lambda x: (x["kind"], x["name"]))

    raw_floors = parsed.get("plugin_floors", [])
    if not isinstance(raw_floors, list):
        raise ReleasePipelineError("REFUSED: plugins.toml [[plugin_floors]] must be an array of tables")
    floors_out: list[dict[str, Any]] = []
    seen_floors: set[tuple[str, str]] = set()
    for idx, f in enumerate(raw_floors):
        ctx = f"plugins.toml.plugin_floors[{idx}]"
        if not isinstance(f, dict):
            raise ReleasePipelineError(f"REFUSED: {ctx} must be a table")
        _reject_extra_toml_keys(
            f, frozenset({"name", "kind", "distribution", "min_release_seq", "signer_fingerprint"}), context=ctx
        )
        fkind = f.get("kind")
        fname = f.get("name")
        fdist = f.get("distribution")
        if fkind not in ALLOWED_PLUGIN_KINDS:
            raise ReleasePipelineError(f"REFUSED: {ctx} invalid kind {fkind!r}")
        if not isinstance(fname, str) or not PLUGIN_NAME_RE.match(fname) or len(fname) > 64 or fname in BUILTIN_IN_TREE_PLUGINS.get(fkind, frozenset()):
            raise ReleasePipelineError(f"REFUSED: {ctx} invalid name {fname!r}")
        if (fkind, fname) in seen_floors:
            raise ReleasePipelineError(f"REFUSED: {ctx} duplicate plugin_floor ({fkind!r}, {fname!r})")
        seen_floors.add((fkind, fname))
        if not isinstance(fdist, str) or not PLUGIN_DIST_RE.match(fdist) or _normalize_dist_name(fdist) in FORBIDDEN_EXTERNAL_DISTS:
            raise ReleasePipelineError(f"REFUSED: {ctx} invalid distribution {fdist!r}")
        fmin = _require_toml_int(f.get("min_release_seq"), label=f"{ctx}.min_release_seq", minimum=1, maximum=MAX_SAFE_RELEASE_SEQ)
        ffp = _normalize_fingerprint(f.get("signer_fingerprint"), label=f"{ctx}.signer_fingerprint")
        floors_out.append(
            {
                "name": fname,
                "kind": fkind,
                "distribution": fdist,
                "min_release_seq": fmin,
                "signer_fingerprint": ffp,
            }
        )
    floors_out.sort(key=lambda x: (x["kind"], x["name"]))

    canon_doc = {
        "schema_version": sv,
        "external_import": {"without_ai": without_ai},
        "trust": trust_dict,
        "plugins": canon_plugins,
        "plugin_floors": floors_out,
    }
    canonical_digest = _TUF.sha256_prefixed(_TUF.jcs_bytes(canon_doc))

    in_tree_sorted = sorted(set(in_tree))
    out_of_tree.sort(key=lambda e: (e["name"], e["distribution"], e["version"]))
    pset = {
        "canonical_digest": canonical_digest,
        "in_tree": in_tree_sorted,
        "out_of_tree": out_of_tree,
    }
    return pset, canonical_digest


# ---------------------------------------------------------------------------
# Signed JCS Attestation Verification (ceremony-marker, bootstrap, approval)
# ---------------------------------------------------------------------------


def _verify_signed_attestation_jcs(
    raw: bytes,
    *,
    expected_kind: str,
    allowed_signers: Sequence[str],
    label: str,
    allowed_schema_versions: tuple[int, ...] = (1,),
) -> dict[str, Any]:
    """Verify a Step 6d/6e signed JCS attestation (matching `compiler/tendcf/ed25519_verify.py`)."""
    try:
        doc = _TUF.parse_canonical_json_bytes(raw, label=label)
    except _TUF.TufReleaseError as exc:
        raise ReleasePipelineError(str(exc)) from exc
    sv = doc.get("schema_version")
    if isinstance(sv, bool) or sv not in allowed_schema_versions:
        raise ReleasePipelineError(
            f"REFUSED: {label} schema_version must be one of {list(allowed_schema_versions)} (got {sv!r})"
        )
    kind = doc.get("attestation_kind")
    if not isinstance(kind, str) or not hmac.compare_digest(kind, expected_kind):
        raise ReleasePipelineError(f"REFUSED: {label} attestation_kind {kind!r} != {expected_kind!r}")
    if doc.get("sig_alg") != "ed25519":
        raise ReleasePipelineError(f"REFUSED: {label} sig_alg must be 'ed25519'")
    signer = doc.get("signer")
    try:
        pub_raw = _TUF.parse_ed25519_keyid(signer, label=f"{label} signer")
        sig_raw = _TUF.parse_ed25519_sig(doc.get("signature"), label=f"{label} signature")
    except _TUF.TufReleaseError as exc:
        raise ReleasePipelineError(str(exc)) from exc
    if not allowed_signers:
        raise ReleasePipelineError(
            f"REFUSED: protected-base site-trust-root enrolls no authorized keys for {expected_kind!r}"
        )
    if not any(isinstance(k, str) and hmac.compare_digest(k, signer) for k in allowed_signers):
        raise ReleasePipelineError(
            f"REFUSED: {label} signer {signer!r} is not enrolled in protected-base trust root"
        )
    unsigned = {k: v for k, v in doc.items() if k != "signature"}
    payload = _TUF.jcs_bytes(unsigned)
    if not _APPROVAL.verify_ed25519(pub_raw, payload, sig_raw):
        raise ReleasePipelineError(f"REFUSED: {label} cryptographic Ed25519 verification failed")
    return doc


def verify_ceremony_marker_plugin_free(
    path: Path,
    *,
    base_trust_root: Mapping[str, Any],
    expected_site_repo: str,
    expected_head_commit: str,
    now: datetime.datetime | None = None,
) -> dict[str, Any]:
    """Verify Gate 5 external `ceremony-marker.json` strictly against protected-base `ceremony_keys`."""
    current_time = now or datetime.datetime.now(datetime.timezone.utc)
    try:
        raw = _TUF.read_regular_file_nofollow(path, max_bytes=1024 * 1024, label="ceremony-marker.json")
    except _TUF.TufReleaseError as exc:
        raise ReleasePipelineError(str(exc)) from exc
    doc = _verify_signed_attestation_jcs(
        raw,
        expected_kind="gate5-ceremony-marker",
        allowed_signers=base_trust_root.get("ceremony_keys", ()),
        label="ceremony-marker.json",
    )
    marker_id = doc.get("marker_id")
    if not isinstance(marker_id, str) or not _TUF.MARKER_ID_RE.match(marker_id):
        raise ReleasePipelineError("REFUSED: ceremony-marker.json invalid marker_id")
    if doc.get("site_repo") != expected_site_repo:
        raise ReleasePipelineError(
            f"REFUSED: ceremony-marker site_repo {doc.get('site_repo')!r} != {expected_site_repo!r}"
        )
    if doc.get("head_commit") != expected_head_commit:
        raise ReleasePipelineError(
            f"REFUSED: ceremony-marker head_commit {doc.get('head_commit')!r} != {expected_head_commit!r}"
        )
    try:
        issued = _TUF.parse_utc_timestamp(doc.get("issued_at"), label="ceremony-marker.issued_at")
        expires = _TUF.parse_utc_timestamp(doc.get("expires_at"), label="ceremony-marker.expires_at")
    except _TUF.TufReleaseError as exc:
        raise ReleasePipelineError(str(exc)) from exc
    if expires <= issued:
        raise ReleasePipelineError("REFUSED: ceremony-marker expires_at must be strictly after issued_at")
    if current_time < issued:
        raise ReleasePipelineError("REFUSED: ceremony-marker is not yet valid (issued_at in the future)")
    if current_time >= expires:
        raise ReleasePipelineError("REFUSED: ceremony-marker has expired")
    admits = doc.get("admits")
    if not isinstance(admits, dict) or not admits:
        raise ReleasePipelineError("REFUSED: ceremony-marker admits must be a non-empty object")
    return doc


def verify_first_release_bootstrap_plugin_free(
    path: Path,
    *,
    base_trust_root: Mapping[str, Any],
    expected_site_repo: str,
    expected_head_commit: str,
    expected_gate_tools_rev: str | None = None,
    expected_gate_tools_tree: str | None = None,
    expected_job_b_prime_run_id: str | None = None,
    pin_repos: Mapping[str, Path] | None = None,
    max_age_seconds: int = 24 * 3600,
    now: datetime.datetime | None = None,
) -> dict[str, Any]:
    """Verify Ed25519-signed `first-release-bootstrap.json` binding release 1 gate tools (`C1`, `H2`)."""
    current_time = now or datetime.datetime.now(datetime.timezone.utc)
    try:
        raw = _TUF.read_regular_file_nofollow(path, max_bytes=1024 * 1024, label="first-release-bootstrap.json")
    except _TUF.TufReleaseError as exc:
        raise ReleasePipelineError(str(exc)) from exc
    doc = _verify_signed_attestation_jcs(
        raw,
        expected_kind="job-b-prime-first-release-bootstrap",
        allowed_signers=base_trust_root.get("attestation_keys", ()),
        label="first-release-bootstrap.json",
    )
    required_keys = {
        "schema_version",
        "attestation_kind",
        "site_repo",
        "head_commit",
        "job_b_prime_run_id",
        "tendcf_url",
        "tendcf_branch",
        "resolved_tendcf_rev",
        "resolved_tendcf_tree",
        "resolved_at",
        "signer",
        "sig_alg",
        "signature",
    }
    if set(doc.keys()) != required_keys:
        raise ReleasePipelineError(f"REFUSED: first-release-bootstrap.json unexpected keys: {sorted(doc.keys())}")
    if not isinstance(doc["job_b_prime_run_id"], str) or not _TUF.RUN_ID_RE.match(doc["job_b_prime_run_id"]):
        raise ReleasePipelineError("REFUSED: first-release-bootstrap.json invalid job_b_prime_run_id")
    if not isinstance(doc["resolved_tendcf_rev"], str) or not _TUF.GIT_HASH_RE.match(doc["resolved_tendcf_rev"]):
        raise ReleasePipelineError("REFUSED: first-release-bootstrap.json invalid resolved_tendcf_rev")
    if not isinstance(doc["resolved_tendcf_tree"], str) or not _TUF.GIT_HASH_RE.match(doc["resolved_tendcf_tree"]):
        raise ReleasePipelineError("REFUSED: first-release-bootstrap.json invalid resolved_tendcf_tree")
    if doc.get("site_repo") != expected_site_repo:
        raise ReleasePipelineError(
            f"REFUSED: first-release-bootstrap site_repo {doc.get('site_repo')!r} != {expected_site_repo!r}"
        )
    if doc.get("head_commit") != expected_head_commit:
        raise ReleasePipelineError(
            f"REFUSED: first-release-bootstrap head_commit {doc.get('head_commit')!r} != {expected_head_commit!r}"
        )
    if doc.get("tendcf_url") != base_trust_root["tendcf"]["url"]:
        raise ReleasePipelineError("REFUSED: first-release-bootstrap tendcf_url != protected-base trust root")
    if doc.get("tendcf_branch") not in base_trust_root["tendcf"]["branches"]:
        raise ReleasePipelineError("REFUSED: first-release-bootstrap tendcf_branch not in protected-base trust root")
    if expected_gate_tools_rev is not None and doc["resolved_tendcf_rev"] != expected_gate_tools_rev:
        raise ReleasePipelineError(
            f"REFUSED: first-release-bootstrap resolved_tendcf_rev {doc['resolved_tendcf_rev']!r} "
            f"!= gate_tools_tendcf_rev {expected_gate_tools_rev!r}"
        )
    if expected_gate_tools_tree is not None and doc["resolved_tendcf_tree"] != expected_gate_tools_tree:
        raise ReleasePipelineError(
            f"REFUSED: first-release-bootstrap resolved_tendcf_tree {doc['resolved_tendcf_tree']!r} "
            f"!= expected gate_tools_tree {expected_gate_tools_tree!r}"
        )
    if expected_job_b_prime_run_id is not None and doc["job_b_prime_run_id"] != expected_job_b_prime_run_id:
        raise ReleasePipelineError(
            f"REFUSED: first-release-bootstrap job_b_prime_run_id {doc['job_b_prime_run_id']!r} "
            f"!= expected {expected_job_b_prime_run_id!r}"
        )
    # C1: Independently verify bootstrap rev/tree/branch against the real tendcf Git mirror!
    if pin_repos is None or "tendcf" not in pin_repos:
        raise ReleasePipelineError(
            "REFUSED: first-release-bootstrap verification requires --pin-repo tendcf=<git-dir> "
            "to independently prove resolved_tendcf_rev, resolved_tendcf_tree, and protected-branch ancestry"
        )
    _verify_single_git_pin(
        pin_repos["tendcf"],
        name="tendcf (bootstrap)",
        url=doc["tendcf_url"],
        ref=doc["tendcf_branch"],
        rev=doc["resolved_tendcf_rev"],
        tree=doc["resolved_tendcf_tree"],
        branch_only=True,
    )
    try:
        resolved_at = _TUF.parse_utc_timestamp(doc.get("resolved_at"), label="first-release-bootstrap.resolved_at")
    except _TUF.TufReleaseError as exc:
        raise ReleasePipelineError(str(exc)) from exc
    age = (current_time - resolved_at).total_seconds()
    if age < -300 or age > max_age_seconds:
        raise ReleasePipelineError(
            f"REFUSED: first-release-bootstrap resolved_at outside freshness window (age={age:.0f}s)"
        )
    return doc


# Match `compiler/tendcf/input_cache.py` limits & entry-counting semantics identically (`M2`).
MAX_FOREIGN_TREE_ENTRIES = 4096  # total files + subdirectories across the tree
MAX_FOREIGN_TREE_DEPTH = 32
MAX_FOREIGN_TREE_COMPONENT_BYTES = 255
MAX_FOREIGN_TREE_FILE_BYTES = 4 * 1024 * 1024  # 4 MiB per file
MAX_FOREIGN_TREE_TOTAL_BYTES = 32 * 1024 * 1024  # 32 MiB total tree payload
MAX_LS_TREE_RECORD_BYTES = 16 * 1024
MAX_GIT_STDERR_BYTES = 64 * 1024

# Strict non-executable file allowlist for `"data-only"` namespaced foreign inputs (`H7`):
# ONLY `services.yml` + standard documentation/license/ignore metadata with `100644` mode.
# Any other file (`.nix`, `.expr`, `.scm`, `.py`, `.sh`, arbitrary files, or `100755` mode)
# disqualifies the data-only exemption and forces full static scan + AI review!
_DATA_ONLY_FOREIGN_EXACT: frozenset[str] = frozenset(
    {
        "services.yml",
        "README",
        "README.md",
        "LICENSE",
        "LICENSE.md",
        "LICENSE.txt",
        ".gitignore",
    }
)


def _is_strict_data_only_foreign_file(rel_path: str, mode_str: str) -> bool:
    if mode_str != "100644":
        return False
    if rel_path in _DATA_ONLY_FOREIGN_EXACT:
        return True
    if rel_path.startswith("docs/") and rel_path.lower().endswith(".md"):
        return True
    return False


def _validate_entry_relpath_strict(val: Any, *, label: str) -> str:
    """Validate normalized relative POSIX recipe entrypoint path identically to schema & compiler (M2)."""
    if (
        not isinstance(val, str)
        or not val
        or len(val) > 512
        or val.startswith("/")
        or "\\" in val
        or "\x00" in val
        or "\n" in val
        or "\r" in val
        or any(p in ("", ".", "..") for p in val.split("/"))
        or posixpath.normpath(val) != val
    ):
        raise ReleasePipelineError(f"REFUSED: unsafe/invalid entrypoint path in {label}: {val!r} (M2)")
    return val


def load_recipe_entrypoints_plugin_free(
    site_root: Path | None,
    *,
    overrides: Mapping[str, str] | None = None,
    allowed_input_names: frozenset[str] | set[str] | None = None,
) -> dict[str, str]:
    """Load optional committed `recipe-entrypoints.json` (`{input_name: relpath}`) via exact-name dir-fd lookup, rejecting case-only aliases, merge overrides, and reject unknown inputs (H4, H7, M2, M4)."""
    out: dict[str, str] = {}
    if site_root is not None:
        dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
        file_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
        try:
            root_fd = os.open(os.fspath(site_root), dir_flags)
        except OSError as exc:
            raise ReleasePipelineError(f"REFUSED: cannot open site_root {site_root} for recipe-entrypoints.json: {exc}") from exc
        try:
            names = os.listdir(root_fd)
            ep_name = "recipe-entrypoints.json"
            if ep_name in names:
                try:
                    ffd = os.open(ep_name, file_flags, dir_fd=root_fd)
                    try:
                        st = os.fstat(ffd)
                        if not stat.S_ISREG(st.st_mode) or st.st_size > 256 * 1024:
                            raise ReleasePipelineError("REFUSED: recipe-entrypoints.json must be a regular file <= 256 KiB")
                        chunks: list[bytes] = []
                        total = 0
                        while True:
                            c = os.read(ffd, 65536)
                            if not c:
                                break
                            total += len(c)
                            if total > 256 * 1024:
                                raise ReleasePipelineError("REFUSED: recipe-entrypoints.json exceeded 256 KiB limit")
                            chunks.append(c)
                        raw = b"".join(chunks)
                    finally:
                        os.close(ffd)
                    doc = json.loads(raw.decode("utf-8"))
                except ReleasePipelineError:
                    raise
                except Exception as exc:  # noqa: BLE001
                    raise ReleasePipelineError(f"REFUSED: invalid recipe-entrypoints.json: {exc}") from exc
                if not isinstance(doc, dict):
                    raise ReleasePipelineError("REFUSED: recipe-entrypoints.json must be a JSON object mapping input -> relpath")
                for k, v in sorted(doc.items()):
                    if not isinstance(k, str) or not k:
                        raise ReleasePipelineError(f"REFUSED: invalid recipe-entrypoints.json key {k!r}")
                    out[k] = _validate_entry_relpath_strict(v, label="recipe-entrypoints.json")
            else:
                case_alias = next((n for n in sorted(names) if n.lower() == ep_name), None)
                if case_alias is not None:
                    raise ReleasePipelineError(
                        f"REFUSED: recipe-entrypoints file under {site_root} has wrong casing: "
                        f"found {case_alias!r}, expected exact {ep_name!r} (M4)"
                    )
        finally:
            os.close(root_fd)
    if overrides:
        for k, v in sorted(overrides.items()):
            out[k] = _validate_entry_relpath_strict(v, label="--recipe-entrypoint")
    if allowed_input_names is not None:
        unknown = sorted(set(out.keys()) - set(allowed_input_names))
        if unknown:
            raise ReleasePipelineError(
                f"REFUSED: recipe-entrypoints declares unknown/non-foreign input name(s) not in site.lock: {unknown} (H7)"
            )
    return out


def _kill_and_reap(proc: subprocess.Popen[bytes]) -> None:
    try:
        proc.kill()
    except OSError:
        pass
    try:
        proc.wait(timeout=5)
    except (OSError, subprocess.SubprocessError):
        pass


def _stream_git_stdout_bounded(
    argv: list[str],
    *,
    label: str,
    on_stdout_chunk: Callable[[bytes], None],
    deadline: float,
) -> tuple[int, bytes]:
    """Run an offline Git subprocess draining stdout & stderr concurrently under a strict wall-clock deadline (`M5`, `M6`)."""
    with subprocess.Popen(
        argv,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=_git_offline_env(),
    ) as proc:
        assert proc.stdout is not None and proc.stderr is not None
        out_fd = proc.stdout.fileno()
        err_fd = proc.stderr.fileno()
        os.set_blocking(out_fd, False)
        os.set_blocking(err_fd, False)
        stderr_buf = bytearray()
        try:
            with selectors.DefaultSelector() as sel:
                sel.register(out_fd, selectors.EVENT_READ, data="stdout")
                sel.register(err_fd, selectors.EVENT_READ, data="stderr")
                while sel.get_map():
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        _kill_and_reap(proc)
                        raise ReleasePipelineError(f"REFUSED: git wall-clock deadline exceeded for {label} (M5)")
                    events = sel.select(timeout=min(remaining, 1.0))
                    if not events:
                        continue
                    for key, _ in events:
                        fd = key.fileobj
                        assert isinstance(fd, int)
                        try:
                            chunk = os.read(fd, 65536)
                        except BlockingIOError:
                            continue
                        except OSError as exc:
                            if exc.errno == errno.EINTR:
                                continue
                            raise
                        if not chunk:
                            sel.unregister(fd)
                            continue
                        if key.data == "stdout":
                            on_stdout_chunk(chunk)
                        else:
                            if len(stderr_buf) < MAX_GIT_STDERR_BYTES:
                                stderr_buf.extend(chunk[: MAX_GIT_STDERR_BYTES - len(stderr_buf)])
            remaining = max(0.1, deadline - time.monotonic())
            rc = proc.wait(timeout=remaining)
        except ReleasePipelineError:
            _kill_and_reap(proc)
            raise
        except Exception as exc:  # noqa: BLE001
            _kill_and_reap(proc)
            raise ReleasePipelineError(f"REFUSED: bounded git stream failed for {label}: {exc}") from exc
    return rc, bytes(stderr_buf)


def _read_git_blob_bounded(
    repo_path: Path,
    oid: str,
    *,
    max_bytes: int,
    label: str,
    deadline: float | None = None,
) -> bytes:
    """Stream `git --no-replace-objects --no-lazy-fetch cat-file blob <oid>` under byte ceiling + deadline (`M2`, `M5`, `M6`)."""
    eff_deadline = deadline if deadline is not None else (time.monotonic() + 30.0)
    chunks: list[bytes] = []
    total = 0

    def _on_chunk(chunk: bytes) -> None:
        nonlocal total
        total += len(chunk)
        if total > max_bytes:
            raise ReleasePipelineError(
                f"REFUSED: git blob {label} exceeded {max_bytes} bytes while streaming (M2/M3)"
            )
        chunks.append(chunk)

    rc, stderr_data = _stream_git_stdout_bounded(
        _git_offline_argv(repo_path, "cat-file", "blob", oid),
        label=f"cat-file blob {label}",
        on_stdout_chunk=_on_chunk,
        deadline=eff_deadline,
    )
    if rc != 0:
        raise ReleasePipelineError(
            f"REFUSED: failed to read blob {oid} ({label}): {stderr_data.decode('utf-8', errors='replace').strip()}"
        )
    return b"".join(chunks)


def _iter_git_ls_tree_long_bounded(
    repo_path: Path,
    tree_sha: str,
    *,
    max_entries: int = MAX_FOREIGN_TREE_ENTRIES,
    max_file_bytes: int = MAX_FOREIGN_TREE_FILE_BYTES,
    max_total_bytes: int = MAX_FOREIGN_TREE_TOTAL_BYTES,
    deadline: float | None = None,
) -> list[tuple[str, str, str, int | None, str]]:
    """Stream `git ls-tree -r -l -z <tree_sha>` under strict caps, deadline & `input_cache.py` path parity (`M2`-`M6`)."""
    eff_deadline = deadline if deadline is not None else (time.monotonic() + 30.0)
    entries: list[tuple[str, str, str, int | None, str]] = []
    seen_files: set[tuple[str, ...]] = set()
    seen_dirs: set[tuple[str, ...]] = set()
    seen_folded_by_dir: dict[tuple[str, ...], dict[str, str]] = {}
    entry_count = 0
    buf = bytearray()
    total_blob_bytes = 0

    def _consume_record(raw_rec: bytes) -> None:
        nonlocal total_blob_bytes, entry_count
        if not raw_rec:
            return
        meta_part, sep, rel_bytes = raw_rec.partition(b"\t")
        if not sep:
            raise ReleasePipelineError(f"REFUSED: malformed git ls-tree -l record on {tree_sha}")
        meta_fields = meta_part.decode("ascii").split()
        if len(meta_fields) != 4:
            raise ReleasePipelineError(f"REFUSED: unexpected git ls-tree -l metadata {meta_part!r}")
        mode_str, obj_type, oid, size_str = meta_fields
        try:
            rel_path = rel_bytes.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ReleasePipelineError(
                f"REFUSED: undecodable non-UTF-8 path in Git tree {tree_sha} (M2): {exc}"
            ) from exc
        if mode_str not in ("100644", "100755") or obj_type != "blob":
            raise ReleasePipelineError(
                f"REFUSED: Git tree {tree_sha} contains forbidden symlink/non-blob entry {rel_path!r} "
                f"(mode={mode_str}, type={obj_type}; plugin-layout.md §4 item 1.1, H4/M4)"
            )
        if not _TUF.GIT_HASH_RE.match(oid):
            raise ReleasePipelineError(f"REFUSED: invalid blob oid {oid!r} in Git tree {tree_sha}")
        parts = tuple(rel_path.split("/"))
        if rel_path.startswith("/") or "\\" in rel_path or "\x00" in rel_path or any(p in ("", ".", "..") for p in parts):
            raise ReleasePipelineError(f"REFUSED: unsafe path in Git tree {tree_sha}: {rel_path!r}")
        if any(p.casefold() == ".git" for p in parts):
            raise ReleasePipelineError(f"REFUSED: forbidden '.git' path component in Git tree {tree_sha}: {rel_path!r} (M4)")
        if len(parts) - 1 > MAX_FOREIGN_TREE_DEPTH:
            raise ReleasePipelineError(
                f"REFUSED: Git tree {tree_sha} exceeds maximum depth {MAX_FOREIGN_TREE_DEPTH}: {rel_path!r}"
            )
        for comp in parts:
            if len(comp.encode("utf-8")) > MAX_FOREIGN_TREE_COMPONENT_BYTES:
                raise ReleasePipelineError(
                    f"REFUSED: path component {comp!r} exceeds {MAX_FOREIGN_TREE_COMPONENT_BYTES} bytes"
                )
        if parts in seen_files:
            raise ReleasePipelineError(f"REFUSED: duplicate path {rel_path!r} in Git tree {tree_sha} (M4)")
        seen_files.add(parts)

        # M4: Exact parity with `compiler/tendcf/input_cache.py:881-908` (per-dir case folding + file+dir cap).
        for idx in range(len(parts)):
            parent_key = parts[:idx]
            comp = parts[idx]
            folded = comp.casefold()
            dir_map = seen_folded_by_dir.setdefault(parent_key, {})
            prev = dir_map.get(folded)
            if prev is not None and prev != comp:
                raise ReleasePipelineError(
                    f"REFUSED: case-colliding entries {prev!r} and {comp!r} under "
                    f"{'/'.join(parent_key) or '<root>'} in Git tree {tree_sha} (M4)"
                )
            dir_map[folded] = comp
            if idx < len(parts) - 1:
                dir_key = parts[: idx + 1]
                if dir_key not in seen_dirs:
                    seen_dirs.add(dir_key)
                    entry_count += 1
                    if entry_count > max_entries:
                        raise ReleasePipelineError(
                            f"REFUSED: Git tree {tree_sha} exceeds {max_entries} total file+dir entries (M2/M3)"
                        )
        entry_count += 1
        if entry_count > max_entries:
            raise ReleasePipelineError(
                f"REFUSED: Git tree {tree_sha} exceeds {max_entries} total file+dir entries (M2/M3)"
            )

        size_val: int | None = None
        if size_str != "-":
            try:
                size_val = int(size_str)
            except ValueError as exc:
                raise ReleasePipelineError(f"REFUSED: invalid blob size {size_str!r} in ls-tree for {rel_path!r}") from exc
            if size_val < 0 or size_val > max_file_bytes:
                raise ReleasePipelineError(
                    f"REFUSED: file {rel_path!r} size {size_val} exceeds {max_file_bytes} bytes (M2/M3)"
                )
            total_blob_bytes += size_val
            if total_blob_bytes > max_total_bytes:
                raise ReleasePipelineError(
                    f"REFUSED: Git tree {tree_sha} total size exceeds {max_total_bytes} bytes (M2/M3)"
                )
        entries.append((mode_str, obj_type, oid, size_val, rel_path))

    def _on_chunk(chunk: bytes) -> None:
        buf.extend(chunk)
        while True:
            nul = buf.find(0)
            if nul == -1:
                if len(buf) > MAX_LS_TREE_RECORD_BYTES:
                    raise ReleasePipelineError(
                        f"REFUSED: git ls-tree record exceeded {MAX_LS_TREE_RECORD_BYTES} bytes on {tree_sha}"
                    )
                break
            rec = bytes(buf[:nul])
            del buf[: nul + 1]
            _consume_record(rec)

    rc, stderr_data = _stream_git_stdout_bounded(
        _git_offline_argv(repo_path, "ls-tree", "-r", "-l", "-z", tree_sha),
        label=f"ls-tree {tree_sha}",
        on_stdout_chunk=_on_chunk,
        deadline=eff_deadline,
    )
    if buf:
        _consume_record(bytes(buf))
    if rc != 0:
        raise ReleasePipelineError(
            f"REFUSED: failed to list Git tree {tree_sha} in {repo_path}: "
            f"{stderr_data.decode('utf-8', errors='replace').strip()}"
        )
    return entries


def classify_and_scan_foreign_git_tree_plugin_free(
    repo_path: Path,
    tree_sha: str,
    *,
    entry_relpath: str | None = None,
    allow_data_only: bool = False,
) -> tuple[str, str, tuple[str, ...]]:
    """Classify & run bounded shared D-b static scan over verified Git tree blobs (H4, H7, H8, M2-M6).

    Returns `(kind, status, findings)` where:
      - `kind == "data-only"`, `status == "pass"` ONLY when `allow_data_only=True` (namespaced
        YAML services input in `site.lock`), `entry_relpath is None`, `services.yml` is present,
        AND EVERY file in the tree is a non-executable (`100644`) allowlisted data/doc file.
      - `kind == "nix-recipe"`, `status in ("pass", "fail")` otherwise (delegating to shared
        `tools/nix_static_scan.py`).
    Hard-refuses (`ReleasePipelineError`) symlinks/non-blobs, Guix/Guile files, `.git` components,
    case collisions, undecodable paths, and entry/depth/size/deadline violations.
    """
    deadline = time.monotonic() + 30.0
    entries = _iter_git_ls_tree_long_bounded(repo_path, tree_sha, deadline=deadline)

    raw_bytes_map: dict[str, bytes] = {}
    dir_set: set[str] = set()
    total_bytes = 0
    all_strict_data_only = True

    for mode_str, _, oid, size_val, rel_path in entries:
        lower_rel = rel_path.lower()
        if lower_rel.endswith((".scm", ".guix")) or Path(lower_rel).name == "guix.scm":
            raise ReleasePipelineError(
                f"REFUSED: Guix/Guile recipe file {rel_path!r} in tree {tree_sha} is unconditionally forbidden"
            )
        if not _is_strict_data_only_foreign_file(rel_path, mode_str):
            all_strict_data_only = False
        blob = _read_git_blob_bounded(
            repo_path, oid, max_bytes=MAX_FOREIGN_TREE_FILE_BYTES, label=rel_path, deadline=deadline
        )
        if size_val is not None and len(blob) != size_val:
            raise ReleasePipelineError(f"REFUSED: git blob size mismatch on {rel_path!r}")
        total_bytes += len(blob)
        if total_bytes > MAX_FOREIGN_TREE_TOTAL_BYTES:
            raise ReleasePipelineError(
                f"REFUSED: foreign recipe tree {tree_sha} exceeds {MAX_FOREIGN_TREE_TOTAL_BYTES} total bytes (M2)"
            )
        raw_bytes_map[rel_path] = blob
        parts = rel_path.split("/")
        for idx in range(1, len(parts)):
            dir_set.add("/".join(parts[:idx]))

    # H7/H8: Data-only exemption ONLY for namespaced inputs whose ENTIRE tree consists of
    # `services.yml` + non-executable docs/metadata (zero `.nix`, zero unregistered `.expr`, zero scripts!).
    if allow_data_only and all_strict_data_only and entry_relpath is None and "services.yml" in raw_bytes_map:
        return "data-only", "pass", ()

    try:
        _, scan_findings = _NIX_SCAN.scan_nix_files_map(
            raw_bytes_map, dir_set, entry_relpath=entry_relpath
        )
    except ValueError as exc:
        raise ReleasePipelineError(f"REFUSED: live static scan entrypoint error on {tree_sha}: {exc}") from exc

    formatted = [f"{f.rule}:{f.file}:{f.line}:{f.detail}" for f in scan_findings]
    if formatted:
        return "nix-recipe", "fail", tuple(formatted)
    return "nix-recipe", "pass", ()


def scan_foreign_git_tree_plugin_free(
    repo_path: Path,
    tree_sha: str,
    *,
    entry_relpath: str | None = None,
) -> tuple[str, tuple[str, ...]]:
    """Run shared pure-stdlib deterministic D-b static scan directly over verified Git tree blobs (H4, H5, M2)."""
    _, status, findings = classify_and_scan_foreign_git_tree_plugin_free(
        repo_path, tree_sha, entry_relpath=entry_relpath, allow_data_only=False
    )
    return status, findings


def verify_human_preview_approval_plugin_free(
    path: Path,
    *,
    base_trust_root: Mapping[str, Any],
    expected_site_repo: str,
    expected_head_commit: str,
    expected_head_tree: str,
    expected_job_a_run_id: str | None = None,
    expected_job_b_prime_run_id: str | None = None,
    expected_preview_sha256: str | None = None,
    now: datetime.datetime | None = None,
) -> dict[str, Any]:
    """Verify Ed25519-signed human preview approval under protected-base `ceremony_keys` (H3)."""
    current_time = now or datetime.datetime.now(datetime.timezone.utc)
    try:
        raw = _TUF.read_regular_file_nofollow(path, max_bytes=1024 * 1024, label="human-preview-approval.json")
    except _TUF.TufReleaseError as exc:
        raise ReleasePipelineError(str(exc)) from exc
    doc = _verify_signed_attestation_jcs(
        raw,
        expected_kind="human-preview-approval",
        allowed_signers=base_trust_root.get("ceremony_keys", ()),
        label="human-preview-approval.json",
    )
    required_keys = {
        "schema_version",
        "attestation_kind",
        "site_repo",
        "head_commit",
        "head_tree",
        "job_a_run_id",
        "job_b_prime_run_id",
        "preview_sha256",
        "approved_at",
        "expires_at",
        "signer",
        "sig_alg",
        "signature",
    }
    if set(doc.keys()) != required_keys:
        raise ReleasePipelineError(f"REFUSED: human-preview-approval.json unexpected keys: {sorted(doc.keys())}")
    for rk in ("job_a_run_id", "job_b_prime_run_id"):
        if not isinstance(doc[rk], str) or not _TUF.RUN_ID_RE.match(doc[rk]):
            raise ReleasePipelineError(f"REFUSED: human-preview-approval.json invalid {rk}")
    if not isinstance(doc["preview_sha256"], str) or not _TUF.PREFIXED_SHA256_RE.match(doc["preview_sha256"]):
        raise ReleasePipelineError("REFUSED: human-preview-approval.json invalid preview_sha256")
    try:
        approved_at = _TUF.parse_utc_timestamp(doc["approved_at"], label="human-preview-approval.approved_at")
        expires_at = _TUF.parse_utc_timestamp(doc["expires_at"], label="human-preview-approval.expires_at")
    except _TUF.TufReleaseError as exc:
        raise ReleasePipelineError(str(exc)) from exc
    if expires_at <= approved_at or current_time < approved_at or current_time >= expires_at:
        raise ReleasePipelineError("REFUSED: human-preview-approval.json expired or not yet valid")
    checks: list[tuple[str, Any, Any]] = [
        ("site_repo", doc["site_repo"], expected_site_repo),
        ("head_commit", doc["head_commit"], expected_head_commit),
        ("head_tree", doc["head_tree"], expected_head_tree),
    ]
    if expected_job_a_run_id is not None:
        checks.append(("job_a_run_id", doc["job_a_run_id"], expected_job_a_run_id))
    if expected_job_b_prime_run_id is not None:
        checks.append(("job_b_prime_run_id", doc["job_b_prime_run_id"], expected_job_b_prime_run_id))
    if expected_preview_sha256 is not None:
        checks.append(("preview_sha256", doc["preview_sha256"], expected_preview_sha256))
    for field_name, actual, expected in checks:
        if actual != expected:
            raise ReleasePipelineError(
                f"REFUSED: human-preview-approval {field_name} mismatch ({actual!r} != {expected!r})"
            )
    return doc


def write_preflight_authorization_plugin_free(
    output_path: Path,
    *,
    preflight_run_id: str,
    pr_number: int,
    base_commit: str,
    head_commit: str,
    head_tree: str,
    tendcf_rev: str,
    ceremony_marker_path: Path | None = None,
    ttl_seconds: int = 3600,
    dispatch_nonce: str | None = None,
    now: datetime.datetime | None = None,
) -> dict[str, Any]:
    """Write canonical RFC 8785 JCS preflight authorization record with cryptographic dispatch nonce (H1, H2)."""
    if not _TUF.RUN_ID_RE.match(preflight_run_id):
        raise ReleasePipelineError(f"REFUSED: invalid preflight_run_id {preflight_run_id!r}")
    if not isinstance(pr_number, int) or isinstance(pr_number, bool) or pr_number < 1:
        raise ReleasePipelineError(f"REFUSED: invalid pr_number {pr_number!r}")
    for fname, val in (
        ("base_commit", base_commit),
        ("head_commit", head_commit),
        ("head_tree", head_tree),
        ("tendcf_rev", tendcf_rev),
    ):
        if not _TUF.GIT_HASH_RE.match(val):
            raise ReleasePipelineError(f"REFUSED: invalid {fname} {val!r}")
    if ttl_seconds < 60 or ttl_seconds > 24 * 3600:
        raise ReleasePipelineError(f"REFUSED: invalid preflight ttl_seconds {ttl_seconds}")
    current_time = (now or datetime.datetime.now(datetime.timezone.utc)).replace(microsecond=0)
    exp_dt = current_time + datetime.timedelta(seconds=ttl_seconds)
    cm_id: str | None = None
    if ceremony_marker_path is not None and ceremony_marker_path.is_file():
        raw_cm = _TUF.read_regular_file_nofollow(ceremony_marker_path, max_bytes=1024 * 1024, label="ceremony marker")
        cm_doc = json.loads(raw_cm.decode("utf-8"))
        if isinstance(cm_doc, dict):
            if isinstance(cm_doc.get("marker_id"), str):
                cm_id = cm_doc["marker_id"]
            if isinstance(cm_doc.get("expires_at"), str):
                cm_exp = _TUF.parse_utc_timestamp(cm_doc["expires_at"], label="ceremony_marker.expires_at")
                if cm_exp < exp_dt:
                    exp_dt = cm_exp
    if exp_dt <= current_time:
        raise ReleasePipelineError("REFUSED: ceremony marker already expired; cannot issue preflight authorization (H1)")
    nonce = dispatch_nonce or secrets.token_hex(32)
    if not re.match(r"^[0-9a-f]{32,128}\Z", nonce):
        raise ReleasePipelineError("REFUSED: invalid dispatch_nonce")

    rec: dict[str, Any] = {
        "preflight_run_id": preflight_run_id,
        "pr_number": pr_number,
        "base_commit": base_commit,
        "head_commit": head_commit,
        "head_tree": head_tree,
        "tendcf_rev": tendcf_rev,
        "ceremony_marker_id": cm_id,
        "dispatch_nonce": nonce,
        "issued_at": _TUF.format_utc_timestamp(current_time),
        "expires_at": _TUF.format_utc_timestamp(exp_dt),
    }
    output_path.parent.mkdir(parents=True, exist_ok=True)
    _TUF.atomic_write_bytes(output_path, _TUF.jcs_bytes(rec), mode=0o644)
    return rec


def bind_preflight_dispatch_plugin_free(
    auth_record_path: Path,
    bound_record_path: Path,
    *,
    expected_preflight_run_id: str,
    authorized_job_a_run_id: str,
    now: datetime.datetime | None = None,
) -> dict[str, Any]:
    """Exclusively create-if-absent bind a preflight authorization to ONE exact Job A run+attempt BEFORE Job A compiles (H2, M2)."""
    if not _TUF.RUN_ID_RE.match(expected_preflight_run_id) or not _TUF.RUN_ID_RE.match(authorized_job_a_run_id):
        raise ReleasePipelineError("REFUSED: invalid preflight_run_id or authorized_job_a_run_id")
    current_time = (now or datetime.datetime.now(datetime.timezone.utc)).replace(microsecond=0)
    try:
        raw = _TUF.read_regular_file_nofollow(auth_record_path, max_bytes=1024 * 1024, label="preflight auth record")
        rec = _TUF.parse_canonical_json_bytes(raw, label="preflight auth record")
    except _TUF.TufReleaseError as exc:
        raise ReleasePipelineError(f"REFUSED: cannot read preflight auth record for binding: {exc}") from exc
    if rec.get("preflight_run_id") != expected_preflight_run_id:
        raise ReleasePipelineError("REFUSED: preflight auth record run_id mismatch during binding")
    nonce = rec.get("dispatch_nonce")
    if not isinstance(nonce, str) or not re.match(r"^[0-9a-f]{32,128}\Z", nonce):
        raise ReleasePipelineError("REFUSED: preflight auth record missing valid dispatch_nonce")
    pr_num = rec.get("pr_number")
    if isinstance(pr_num, bool) or not isinstance(pr_num, int) or pr_num < 1:
        raise ReleasePipelineError("REFUSED: preflight auth record missing valid pr_number")
    for k in ("base_commit", "head_commit", "head_tree", "tendcf_rev"):
        if not isinstance(rec.get(k), str) or not _TUF.GIT_HASH_RE.match(rec[k]):
            raise ReleasePipelineError(f"REFUSED: preflight auth record missing valid {k}")

    expected_identity = {
        "schema_version": 1,
        "record_kind": "preflight-dispatch-binding",
        "preflight_run_id": expected_preflight_run_id,
        "pr_number": pr_num,
        "base_commit": rec["base_commit"],
        "head_commit": rec["head_commit"],
        "head_tree": rec["head_tree"],
        "tendcf_rev": rec["tendcf_rev"],
        "dispatch_nonce": nonce,
        "authorized_job_a_run_id": authorized_job_a_run_id,
    }
    bound_doc = {
        **expected_identity,
        "bound_at": _TUF.format_utc_timestamp(current_time),
    }

    # M2: Exclusive create-if-absent publication via temp file + fsync + os.link (NEVER overwrites an existing claim!).
    bound_record_path.parent.mkdir(parents=True, exist_ok=True)
    payload_bytes = _TUF.jcs_bytes(bound_doc)
    tmp_path = bound_record_path.parent / f".bind-tmp-{secrets.token_hex(12)}.json"
    tmp_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(os.fspath(tmp_path), tmp_flags, 0o644)
        try:
            os.fchmod(fd, 0o644)
            view = memoryview(payload_bytes)
            written = 0
            while written < len(view):
                n = os.write(fd, view[written:])
                if n <= 0:
                    raise OSError("short write")
                written += n
            os.fsync(fd)
        finally:
            os.close(fd)
        try:
            os.link(os.fspath(tmp_path), os.fspath(bound_record_path))
            return bound_doc
        except FileExistsError:
            pass
    finally:
        try:
            os.unlink(os.fspath(tmp_path))
        except FileNotFoundError:
            pass

    # Existing claim found: idempotent retry succeeds ONLY if ALL immutable identity fields match!
    try:
        b_raw = _TUF.read_regular_file_nofollow(bound_record_path, max_bytes=256 * 1024, label="preflight bound record")
        b_doc = _TUF.parse_canonical_json_bytes(b_raw, label="preflight bound record")
    except _TUF.TufReleaseError as exc:
        raise ReleasePipelineError(f"REFUSED: invalid existing preflight bound record: {exc}") from exc
    if set(b_doc.keys()) != set(bound_doc.keys()):
        raise ReleasePipelineError("REFUSED: existing preflight bound record has unexpected field set (M2)")
    for k, expected_val in expected_identity.items():
        actual_val = b_doc.get(k)
        if k == "dispatch_nonce":
            if not isinstance(actual_val, str) or not hmac.compare_digest(actual_val, expected_val):
                raise ReleasePipelineError("REFUSED: existing preflight bound record dispatch_nonce mismatch (M2)")
        elif actual_val != expected_val:
            raise ReleasePipelineError(
                f"REFUSED: preflight {expected_preflight_run_id} is ALREADY bound with conflicting {k} "
                f"({actual_val!r} != {expected_val!r}, H2/M2)"
            )
    _TUF.parse_utc_timestamp(b_doc.get("bound_at"), label="preflight.bound_at")
    return b_doc


def verify_preflight_authorization_plugin_free(
    auth_record_path: Path,
    *,
    stage: str,  # "job-a" | "job-b-prime"
    expected_preflight_run_id: str,
    preflight_workflow_name: str,
    preflight_event: str,
    preflight_status: str,
    preflight_conclusion: str | None,
    pr_state: str,
    pr_head_sha: str,
    pr_base_sha: str,
    job_a_run_id: str,
    job_a_event: str,
    job_a_triggering_actor: str,
    job_a_created_at: str,
    job_a_conclusion: str | None = None,
    expected_head_commit: str | None = None,
    expected_base_commit: str | None = None,
    expected_tendcf_rev: str | None = None,
    expected_dispatch_nonce: str | None = None,
    bound_record_path: Path | None = None,
    expected_preflight_workflow_name: str = "tendcf Protected Release Pipeline",
    expected_dispatch_actor: str = "github-actions[bot]",
    now: datetime.datetime | None = None,
) -> dict[str, Any]:
    """Independently verify canonical preflight auth, pre-compile single-attempt binding, expiry, PR liveness & actor (H1, H2)."""
    if stage not in ("job-a", "job-b-prime"):
        raise ReleasePipelineError(f"REFUSED: unknown preflight authorization stage {stage!r}")
    if not _TUF.RUN_ID_RE.match(expected_preflight_run_id) or not _TUF.RUN_ID_RE.match(job_a_run_id):
        raise ReleasePipelineError("REFUSED: invalid preflight_run_id or job_a_run_id format")
    current_time = now or datetime.datetime.now(datetime.timezone.utc)

    try:
        raw = _TUF.read_regular_file_nofollow(auth_record_path, max_bytes=1024 * 1024, label="preflight auth record")
        rec = _TUF.parse_canonical_json_bytes(raw, label="preflight auth record")
    except _TUF.TufReleaseError as exc:
        raise ReleasePipelineError(f"REFUSED: missing or invalid protected preflight record: {exc}") from exc

    required = {
        "preflight_run_id",
        "pr_number",
        "base_commit",
        "head_commit",
        "head_tree",
        "tendcf_rev",
        "dispatch_nonce",
        "issued_at",
        "expires_at",
    }
    if not required.issubset(set(rec.keys())):
        raise ReleasePipelineError("REFUSED: protected preflight record missing required fields")
    if rec["preflight_run_id"] != expected_preflight_run_id:
        raise ReleasePipelineError(
            f"REFUSED: preflight record run_id ({rec['preflight_run_id']!r}) != {expected_preflight_run_id!r}"
        )
    for field in ("base_commit", "head_commit", "head_tree", "tendcf_rev"):
        if not isinstance(rec[field], str) or not _TUF.GIT_HASH_RE.match(rec[field]):
            raise ReleasePipelineError(f"REFUSED: preflight record invalid {field}")
    if not isinstance(rec["pr_number"], int) or isinstance(rec["pr_number"], bool) or rec["pr_number"] < 1:
        raise ReleasePipelineError("REFUSED: preflight record invalid pr_number")
    rec_nonce = rec["dispatch_nonce"]
    if not isinstance(rec_nonce, str) or not re.match(r"^[0-9a-f]{32,128}\Z", rec_nonce):
        raise ReleasePipelineError("REFUSED: preflight record invalid dispatch_nonce")
    if expected_dispatch_nonce is not None and not hmac.compare_digest(rec_nonce, expected_dispatch_nonce):
        raise ReleasePipelineError("REFUSED: dispatch_nonce does not match protected preflight record (H2)")

    if expected_head_commit is not None and rec["head_commit"] != expected_head_commit:
        raise ReleasePipelineError("REFUSED: dispatch head_commit does not match protected preflight record")
    if expected_base_commit is not None and rec["base_commit"] != expected_base_commit:
        raise ReleasePipelineError("REFUSED: dispatch base_commit does not match protected preflight record")
    if expected_tendcf_rev is not None and rec["tendcf_rev"] != expected_tendcf_rev:
        raise ReleasePipelineError("REFUSED: dispatch tendcf_rev does not match protected preflight record")

    # 1. Strict validity window: issued_at <= current_time < expires_at (H2: exact expiry instant refused!).
    issued_at = _TUF.parse_utc_timestamp(rec["issued_at"], label="preflight.issued_at")
    expires_at = _TUF.parse_utc_timestamp(rec["expires_at"], label="preflight.expires_at")
    if expires_at <= issued_at:
        raise ReleasePipelineError("REFUSED: preflight authorization has expires_at <= issued_at")
    if current_time >= expires_at:
        raise ReleasePipelineError(
            f"REFUSED: preflight authorization {expected_preflight_run_id} expired at {rec['expires_at']} (H1, H2)"
        )
    if current_time < issued_at:
        raise ReleasePipelineError("REFUSED: preflight authorization issued_at is in the future")

    # 2. Enforce preflight workflow identity, trigger event, status, and conclusion (never failed/cancelled!).
    if preflight_workflow_name != expected_preflight_workflow_name or preflight_event != "pull_request_target":
        raise ReleasePipelineError(
            f"REFUSED: preflight run {expected_preflight_run_id} is not an authorized pull_request_target "
            f"run of {expected_preflight_workflow_name!r} (got name={preflight_workflow_name!r}, event={preflight_event!r})"
        )
    if stage == "job-a":
        if preflight_status == "in_progress":
            pass
        elif preflight_status == "completed" and preflight_conclusion == "success":
            pass
        else:
            raise ReleasePipelineError(
                f"REFUSED: preflight run {expected_preflight_run_id} did not authorize compile "
                f"(status={preflight_status!r}, conclusion={preflight_conclusion!r}, H1)"
            )
    else:
        if preflight_status != "completed" or preflight_conclusion != "success":
            raise ReleasePipelineError(
                f"REFUSED: preflight run {expected_preflight_run_id} did not succeed "
                f"(status={preflight_status!r}, conclusion={preflight_conclusion!r}, H1)"
            )

    # 3. Enforce PR is still OPEN at exact head_commit and base_commit!
    if pr_state.lower() != "open":
        raise ReleasePipelineError(
            f"REFUSED: PR #{rec['pr_number']} is not open (state={pr_state!r}); preflight authorization invalidated (H1)"
        )
    if pr_head_sha != rec["head_commit"] or pr_base_sha != rec["base_commit"]:
        raise ReleasePipelineError(
            f"REFUSED: PR #{rec['pr_number']} head/base moved since preflight "
            f"(pr=({pr_base_sha}, {pr_head_sha}) != auth=({rec['base_commit']}, {rec['head_commit']}), H1)"
        )

    # 4. Bind Job A dispatch provenance strictly within [issued_at, expires_at) (ZERO pre-issue slack, H2)!
    if job_a_event != "workflow_dispatch":
        raise ReleasePipelineError(f"REFUSED: Job A run {job_a_run_id} event must be workflow_dispatch (got {job_a_event!r})")
    if job_a_triggering_actor != expected_dispatch_actor:
        raise ReleasePipelineError(
            f"REFUSED: Job A run {job_a_run_id} triggering actor {job_a_triggering_actor!r} != "
            f"protected preflight dispatcher {expected_dispatch_actor!r} (manual dispatch refused, H1)"
        )
    ja_created = _TUF.parse_utc_timestamp(job_a_created_at, label="job_a_created_at")
    if ja_created < issued_at or ja_created >= expires_at:
        raise ReleasePipelineError(
            f"REFUSED: Job A run {job_a_run_id} created_at ({job_a_created_at}) outside strict preflight validity window "
            f"[{rec['issued_at']}, {rec['expires_at']}) (H2)"
        )
    if stage == "job-b-prime" and job_a_conclusion != "success":
        raise ReleasePipelineError(
            f"REFUSED: Job A run {job_a_run_id} did not succeed (conclusion={job_a_conclusion!r})"
        )

    # 5. Enforce pre-compile single-attempt binding (`preflight/<pf_id>.bound.json`, H2)!
    if bound_record_path is None:
        raise ReleasePipelineError(
            f"REFUSED: preflight authorization {expected_preflight_run_id} requires pre-compile --bound-record binding (H2)"
        )
    try:
        b_raw = _TUF.read_regular_file_nofollow(
            bound_record_path, max_bytes=256 * 1024, label="preflight bound record"
        )
        b_doc = _TUF.parse_canonical_json_bytes(b_raw, label="preflight bound record")
    except _TUF.TufReleaseError as exc:
        raise ReleasePipelineError(
            f"REFUSED: missing or invalid pre-compile preflight bound record ({bound_record_path}): {exc} (H2)"
        ) from exc
    if b_doc.get("preflight_run_id") != expected_preflight_run_id:
        raise ReleasePipelineError("REFUSED: preflight bound record preflight_run_id mismatch (H2)")
    if not isinstance(b_doc.get("dispatch_nonce"), str) or not hmac.compare_digest(b_doc["dispatch_nonce"], rec_nonce):
        raise ReleasePipelineError("REFUSED: preflight bound record dispatch_nonce mismatch (H2)")
    for k in ("pr_number", "base_commit", "head_commit", "head_tree", "tendcf_rev"):
        if b_doc.get(k) != rec.get(k):
            raise ReleasePipelineError(f"REFUSED: preflight bound record {k} mismatch ({b_doc.get(k)!r} != {rec.get(k)!r}, M2)")
    if b_doc.get("authorized_job_a_run_id") != job_a_run_id:
        raise ReleasePipelineError(
            f"REFUSED: preflight authorization {expected_preflight_run_id} is bound exclusively to Job A run "
            f"{b_doc.get('authorized_job_a_run_id')!r}; cannot authorize {job_a_run_id!r} (H2)"
        )
    bound_at = _TUF.parse_utc_timestamp(b_doc.get("bound_at"), label="preflight.bound_at")
    if bound_at < issued_at or bound_at >= expires_at:
        raise ReleasePipelineError("REFUSED: preflight bound_at timestamp outside preflight validity window (H2)")

    return rec


_SECRET_ENV_SUBSTRINGS = ("KEY", "SECRET", "TOKEN", "PEM", "PASS", "CREDENTIAL", "AUTH")
MAX_SINGLE_REVIEW_BYTES = 64 * 1024  # 64 KiB per single AI reviewer JSON response (M4)
MAX_RAW_REVIEWS_TOTAL_BYTES = 1024 * 1024  # 1 MiB shared aggregate raw-reviews budget (producer + consumer, M4)
DEFAULT_RAW_REVIEW_MAX_AGE_SECONDS = 3600  # 60 min queue + multi-review batch window (M5)
_RAW_REVIEW_EXACT_KEYS: frozenset[str] = frozenset(
    {
        "tree",
        "entry_relpath",
        "frontend",
        "static_scan_status",
        "ai_status",
        "reviewer",
        "summary",
        "run_id",
        "gate_tools_tendcf_rev",
        "reviewed_at",
    }
)


def _sanitized_keyless_env() -> dict[str, str]:
    """Return a minimal scrubbed subprocess env stripped of ALL signing/token secrets (`H3`)."""
    clean: dict[str, str] = {}
    for k, v in os.environ.items():
        ku = k.upper()
        if any(s in ku for s in _SECRET_ENV_SUBSTRINGS):
            continue
        if k in ("PATH", "HOME", "LANG", "LC_ALL", "LC_CTYPE", "TMPDIR", "USER", "LOGNAME"):
            clean[k] = v
    return clean


def _dedupe_executable_foreign_trees(
    site_lock_doc: Mapping[str, Any],
    *,
    pin_repos: Mapping[str, Path],
    recipe_entrypoints: Mapping[str, str] | None = None,
) -> list[tuple[str, tuple[str, ...], str | None, str, tuple[str, ...]]]:
    """Deduplicate executable foreign inputs by distinct tree + entrypoint set, skipping ONLY strictly data-only namespaced trees (H4, H7, H8, M4).

    Returns sorted list of `(tree, input_names, entry_relpath, static_scan_status, findings)`.
    Raises `ReleasePipelineError` on unknown entrypoint input names or conflicting entrypoints for a shared tree.
    """
    foreign_inputs = {
        name: entry for name, entry in sorted(site_lock_doc["inputs"].items()) if name != "tendcf"
    }
    ep_map = recipe_entrypoints or {}
    unknown_ep = sorted(set(ep_map.keys()) - set(foreign_inputs.keys()))
    if unknown_ep:
        raise ReleasePipelineError(
            f"REFUSED: recipe-entrypoints declares unknown/non-foreign input name(s) not in site.lock: {unknown_ep} (H7)"
        )
    grouped_names: dict[str, list[str]] = {}
    tree_entry: dict[str, str | None] = {}
    tree_repo: dict[str, Path] = {}
    for name, entry in foreign_inputs.items():
        if name not in pin_repos:
            raise ReleasePipelineError(f"REFUSED: missing --pin-repo for foreign input {name!r}")
        tree = str(entry["tree"])
        ep = ep_map.get(name)
        if tree in tree_entry and tree_entry[tree] != ep:
            raise ReleasePipelineError(
                f"REFUSED: foreign inputs sharing tree {tree} declare conflicting recipe entrypoints "
                f"({tree_entry[tree]!r} vs {ep!r}, M4)"
            )
        tree_entry[tree] = ep
        tree_repo[tree] = pin_repos[name]
        grouped_names.setdefault(tree, []).append(name)

    results: list[tuple[str, tuple[str, ...], str | None, str, tuple[str, ...]]] = []
    for tree in sorted(grouped_names.keys()):
        names = tuple(sorted(grouped_names[tree]))
        ep = tree_entry[tree]
        # H7: Data-only exemption is ONLY eligible when EVERY input referencing this tree is a
        # namespaced services input (`namespace` set in site.lock), so Job A consumes ONLY `services.yml`!
        all_namespaced = all(
            isinstance(foreign_inputs[n].get("namespace"), str) and bool(foreign_inputs[n]["namespace"].strip())
            for n in names
        )
        kind, status, findings = classify_and_scan_foreign_git_tree_plugin_free(
            tree_repo[tree], tree, entry_relpath=ep, allow_data_only=all_namespaced
        )
        if kind == "data-only":
            continue
        results.append((tree, names, ep, status, findings))
    return results


def extract_raw_reviews_zip_bounded(
    zip_path: Path,
    output_path: Path,
    *,
    max_bytes: int = MAX_RAW_REVIEWS_TOTAL_BYTES,
) -> dict[str, Any]:
    """Extract `raw-recipe-reviews.json` from a zip archive under strict single-file & streaming byte limits (M4).

    Defends against zip bombs, symlink entries, extra files, and forged uncompressed-size headers by:
      1. Reading the zip file itself via `O_NOFOLLOW` bounded to `max_bytes`.
      2. Requiring EXACTLY one archive member named `raw-recipe-reviews.json`, non-dir, non-symlink.
      3. Streaming decompressed bytes in 64 KiB chunks and failing closed immediately if cumulative
         decompressed bytes exceed `max_bytes`.
      4. Writing the extracted payload atomically to `output_path`.
    """
    if max_bytes < 16 or max_bytes > MAX_RAW_REVIEWS_TOTAL_BYTES:
        raise ReleasePipelineError(
            f"REFUSED: invalid extract-raw-reviews max_bytes={max_bytes} (limit {MAX_RAW_REVIEWS_TOTAL_BYTES})"
        )
    try:
        zip_bytes = _TUF.read_regular_file_nofollow(zip_path, max_bytes=max_bytes, label="raw-reviews.zip")
    except _TUF.TufReleaseError as exc:
        raise ReleasePipelineError(str(exc)) from exc
    try:
        with zipfile.ZipFile(io.BytesIO(zip_bytes), "r") as zf:
            infos = zf.infolist()
            if len(infos) != 1:
                raise ReleasePipelineError(
                    f"REFUSED: raw-reviews zip must contain exactly 1 entry (got {len(infos)}, M4)"
                )
            info = infos[0]
            if info.is_dir() or info.filename != "raw-recipe-reviews.json":
                raise ReleasePipelineError(
                    f"REFUSED: raw-reviews zip member must be 'raw-recipe-reviews.json' (got {info.filename!r}, M4)"
                )
            unix_mode = (info.external_attr >> 16) & 0o170000
            if unix_mode == stat.S_IFLNK or (unix_mode != 0 and unix_mode != stat.S_IFREG):
                raise ReleasePipelineError(
                    f"REFUSED: raw-reviews zip member has forbidden mode {oct(unix_mode)} (M4)"
                )
            if info.file_size < 0 or info.file_size > max_bytes:
                raise ReleasePipelineError(
                    f"REFUSED: raw-reviews zip member declared size {info.file_size} exceeds {max_bytes} bytes (M4)"
                )
            chunks: list[bytes] = []
            total = 0
            with zf.open(info, "r") as member:
                while True:
                    chunk = member.read(65536)
                    if not chunk:
                        break
                    total += len(chunk)
                    if total > max_bytes:
                        raise ReleasePipelineError(
                            f"REFUSED: raw-reviews zip decompressed stream exceeded {max_bytes} bytes (zip bomb refused, M4)"
                        )
                    chunks.append(chunk)
            payload = b"".join(chunks)
    except ReleasePipelineError:
        raise
    except (zipfile.BadZipFile, OSError, RuntimeError, ValueError) as exc:
        raise ReleasePipelineError(f"REFUSED: invalid raw-reviews zip archive: {exc} (M4)") from exc

    output_path.parent.mkdir(parents=True, exist_ok=True)
    _TUF.atomic_write_bytes(output_path, payload, mode=0o644)
    return {
        "ok": True,
        "output": os.fspath(output_path),
        "bytes": len(payload),
        "sha256": _TUF.sha256_prefixed(payload),
    }


def run_keyless_foreign_recipe_reviewers_plugin_free(
    *,
    site_lock_path: Path,
    pin_repos: Mapping[str, Path],
    job_b_prime_run_id: str,
    output_path: Path,
    ai_review_cmd: str | None = None,
    site_root: Path | None = None,
    recipe_entrypoints: Mapping[str, str] | None = None,
    gate_tools_tendcf_rev: str | None = None,
    now: datetime.datetime | None = None,
) -> list[dict[str, Any]]:
    """Run live static scan + keyless AI reviewer in a ZERO-SECRET scrubbed env; binds run_id/gate_tools_rev/entry/static/completion-time under shared 1 MiB budget (H3, H4, M1, M4-M6)."""
    if not _TUF.RUN_ID_RE.match(job_b_prime_run_id):
        raise ReleasePipelineError(f"REFUSED: invalid job_b_prime_run_id {job_b_prime_run_id!r}")
    if not isinstance(gate_tools_tendcf_rev, str) or not _TUF.GIT_HASH_RE.match(gate_tools_tendcf_rev):
        raise ReleasePipelineError(
            f"REFUSED: --gate-tools-tendcf-rev is required and must be a valid Git commit hash (got {gate_tools_tendcf_rev!r}, M1)"
        )
    site_lock_doc, _, _ = load_site_lock_plugin_free(site_lock_path)
    allowed_foreign = set(site_lock_doc["inputs"].keys()) - {"tendcf"}
    merged_ep = load_recipe_entrypoints_plugin_free(
        site_root, overrides=recipe_entrypoints, allowed_input_names=allowed_foreign
    )
    exec_trees = _dedupe_executable_foreign_trees(
        site_lock_doc, pin_repos=pin_repos, recipe_entrypoints=merged_ep
    )

    raw_reviews: list[dict[str, Any]] = []
    cmd_prefix = shlex.split(ai_review_cmd) if (ai_review_cmd and ai_review_cmd.strip()) else []
    if exec_trees and cmd_prefix:
        clean_env = _sanitized_keyless_env()
        with tempfile.TemporaryDirectory(prefix="tendcf-keyless-ai-") as td:
            td_path = Path(td)
            for idx, (tree, names, ep, actual_static_status, _) in enumerate(exec_trees):
                primary_name = names[0]
                resp_path = td_path / f"tree-{idx}.verdict.json"
                argv = [
                    *cmd_prefix,
                    "--input-name",
                    primary_name,
                    "--repo",
                    os.fspath(pin_repos[primary_name]),
                    "--tree",
                    tree,
                    "--static-scan-status",
                    actual_static_status,
                    "--run-id",
                    job_b_prime_run_id,
                    "--output",
                    os.fspath(resp_path),
                ]
                if ep is not None:
                    argv.extend(["--entry-relpath", ep])
                try:
                    res = subprocess.run(
                        argv, capture_output=True, text=True, env=clean_env, timeout=300, check=False
                    )
                except (OSError, subprocess.TimeoutExpired) as exc:
                    raise ReleasePipelineError(
                        f"REFUSED: keyless AI recipe reviewer failed for {primary_name!r} (tree {tree}): {exc}"
                    ) from exc
                if res.returncode != 0:
                    raise ReleasePipelineError(
                        f"REFUSED: keyless AI recipe reviewer exited {res.returncode} for {primary_name!r}: "
                        f"{res.stderr.strip()[:300]}"
                    )
                # M5: Capture actual completion timestamp AFTER each response returns (or deterministic `now` in tests)!
                completed_at = (now or datetime.datetime.now(datetime.timezone.utc)).replace(microsecond=0)
                try:
                    raw_resp = _TUF.read_regular_file_nofollow(
                        resp_path, max_bytes=MAX_SINGLE_REVIEW_BYTES, label=f"AI reviewer output for {primary_name}"
                    )
                    resp = json.loads(raw_resp.decode("utf-8"))
                except Exception as exc:  # noqa: BLE001
                    raise ReleasePipelineError(
                        f"REFUSED: invalid keyless AI reviewer JSON output for {primary_name!r}: {exc}"
                    ) from exc
                if not isinstance(resp, dict):
                    raise ReleasePipelineError(f"REFUSED: AI reviewer output for {primary_name!r} must be a JSON object")
                frontend = resp.get("frontend", "nix")
                ai_status = resp.get("ai_status")
                reviewer = resp.get("reviewer")
                summary = resp.get("summary")
                if frontend != "nix":
                    raise ReleasePipelineError(f"REFUSED: AI reviewer returned unsupported frontend {frontend!r}")
                if ai_status not in ("accept", "reject", "unavailable"):
                    raise ReleasePipelineError(f"REFUSED: AI reviewer returned invalid ai_status {ai_status!r}")
                if not isinstance(reviewer, str) or not reviewer.strip() or not isinstance(summary, str) or not summary.strip():
                    raise ReleasePipelineError(f"REFUSED: AI reviewer output missing reviewer/summary for {primary_name!r}")
                if ai_status == "unavailable":
                    continue
                raw_reviews.append(
                    {
                        "tree": tree,
                        "entry_relpath": ep,
                        "frontend": frontend,
                        "static_scan_status": actual_static_status,
                        "ai_status": ai_status,
                        "reviewer": reviewer.strip(),
                        "summary": summary.strip(),
                        "run_id": job_b_prime_run_id,
                        "gate_tools_tendcf_rev": gate_tools_tendcf_rev,
                        "reviewed_at": _TUF.format_utc_timestamp(completed_at),
                    }
                )

    # M4 + M6: Enforce shared aggregate 1 MiB budget on producer AND always atomically write current list!
    payload_bytes = _TUF.jcs_bytes(raw_reviews)
    if len(payload_bytes) > MAX_RAW_REVIEWS_TOTAL_BYTES:
        raise ReleasePipelineError(
            f"REFUSED: aggregated raw-recipe-reviews.json ({len(payload_bytes)} bytes) exceeds shared "
            f"{MAX_RAW_REVIEWS_TOTAL_BYTES} byte budget (M4)"
        )
    output_path.parent.mkdir(parents=True, exist_ok=True)
    _TUF.atomic_write_bytes(output_path, payload_bytes, mode=0o644)
    return raw_reviews


def sign_foreign_recipe_verdicts_plugin_free(
    *,
    site_lock_path: Path,
    pin_repos: Mapping[str, Path],
    raw_reviews_path: Path,
    job_b_prime_run_id: str,
    output_path: Path,
    attestation_signer: _TUF.SignerBackend | None = None,
    attestation_key_pem: Path | None = None,
    site_root: Path | None = None,
    recipe_entrypoints: Mapping[str, str] | None = None,
    expected_gate_tools_tendcf_rev: str | None = None,
    max_age_seconds: int = DEFAULT_RAW_REVIEW_MAX_AGE_SECONDS,
    now: datetime.datetime | None = None,
) -> list[dict[str, Any]]:
    """Protected pure-stdlib signer for keyless AI reviews: authenticates run_id/gate_tools_rev/entry/static/freshness before loading key (H2, H3, H4, H6, M1, M4-M6)."""
    if not _TUF.RUN_ID_RE.match(job_b_prime_run_id):
        raise ReleasePipelineError(f"REFUSED: invalid job_b_prime_run_id {job_b_prime_run_id!r}")
    if not isinstance(expected_gate_tools_tendcf_rev, str) or not _TUF.GIT_HASH_RE.match(expected_gate_tools_tendcf_rev):
        raise ReleasePipelineError(
            f"REFUSED: --expected-gate-tools-tendcf-rev is required and must be a valid Git commit hash "
            f"(got {expected_gate_tools_tendcf_rev!r}, M1)"
        )
    current_time = (now or datetime.datetime.now(datetime.timezone.utc)).replace(microsecond=0)
    site_lock_doc, _, _ = load_site_lock_plugin_free(site_lock_path)
    allowed_foreign = set(site_lock_doc["inputs"].keys()) - {"tendcf"}
    merged_ep = load_recipe_entrypoints_plugin_free(
        site_root, overrides=recipe_entrypoints, allowed_input_names=allowed_foreign
    )
    exec_trees = _dedupe_executable_foreign_trees(
        site_lock_doc, pin_repos=pin_repos, recipe_entrypoints=merged_ep
    )
    exec_by_tree = {tree: (names, ep, status) for tree, names, ep, status, _ in exec_trees}

    try:
        raw_bytes = _TUF.read_regular_file_nofollow(
            raw_reviews_path, max_bytes=MAX_RAW_REVIEWS_TOTAL_BYTES, label="raw-recipe-reviews.json"
        )
        raw_list = json.loads(raw_bytes.decode("utf-8"))
    except Exception as exc:  # noqa: BLE001
        raise ReleasePipelineError(f"REFUSED: cannot read keyless raw-recipe-reviews.json: {exc}") from exc
    if not isinstance(raw_list, list):
        raise ReleasePipelineError("REFUSED: raw-recipe-reviews.json must be a JSON array")

    # H3 + H4 + H6 + M4 + M5: Strictly verify run_id, gate_tools_tendcf_rev, entry_relpath, static_scan_status, and freshness BEFORE signing!
    by_tree: dict[str, dict[str, Any]] = {}
    for idx, item in enumerate(raw_list):
        if not isinstance(item, dict) or set(item.keys()) != _RAW_REVIEW_EXACT_KEYS:
            raise ReleasePipelineError(
                f"REFUSED: raw_reviews[{idx}] must be an object with exact keys {sorted(_RAW_REVIEW_EXACT_KEYS)} (H4)"
            )
        tree = item.get("tree")
        if not isinstance(tree, str) or tree not in exec_by_tree:
            raise ReleasePipelineError(f"REFUSED: raw_reviews[{idx}] references unknown/non-executable tree {tree!r}")
        _, expected_ep, actual_static_status = exec_by_tree[tree]
        if item.get("run_id") != job_b_prime_run_id:
            raise ReleasePipelineError(
                f"REFUSED: raw_reviews[{idx}] run_id ({item.get('run_id')!r}) != current run "
                f"({job_b_prime_run_id!r}); cross-run replay refused (H4)"
            )
        if item.get("gate_tools_tendcf_rev") != expected_gate_tools_tendcf_rev:
            raise ReleasePipelineError(
                f"REFUSED: raw_reviews[{idx}] gate_tools_tendcf_rev ({item.get('gate_tools_tendcf_rev')!r}) != "
                f"authenticated signer gate_tools ({expected_gate_tools_tendcf_rev!r}) (H3, M1)"
            )
        if item.get("entry_relpath") != expected_ep:
            raise ReleasePipelineError(
                f"REFUSED: raw_reviews[{idx}] entry_relpath ({item.get('entry_relpath')!r}) != "
                f"expected ({expected_ep!r}) (H4/H6)"
            )
        if item.get("static_scan_status") != actual_static_status:
            raise ReleasePipelineError(
                f"REFUSED: raw_reviews[{idx}] static_scan_status ({item.get('static_scan_status')!r}) != "
                f"verified static scan ({actual_static_status!r}) (H4)"
            )
        try:
            rev_dt = _TUF.parse_utc_timestamp(item.get("reviewed_at"), label=f"raw_reviews[{idx}].reviewed_at")
        except _TUF.TufReleaseError as exc:
            raise ReleasePipelineError(f"REFUSED: raw_reviews[{idx}] invalid reviewed_at: {exc} (H4)") from exc
        if rev_dt > current_time + datetime.timedelta(seconds=30):
            raise ReleasePipelineError(f"REFUSED: raw_reviews[{idx}] reviewed_at is in the future (H4)")
        if current_time - rev_dt > datetime.timedelta(seconds=max_age_seconds):
            raise ReleasePipelineError(
                f"REFUSED: raw_reviews[{idx}] reviewed_at ({item.get('reviewed_at')}) is stale "
                f"(exceeds {max_age_seconds}s freshness window, H4/M5)"
            )
        frontend = item.get("frontend")
        ai_status = item.get("ai_status")
        reviewer = item.get("reviewer")
        summary = item.get("summary")
        if frontend != "nix" or ai_status not in ("accept", "reject"):
            raise ReleasePipelineError(f"REFUSED: raw_reviews[{idx}] invalid frontend/ai_status")
        if not isinstance(reviewer, str) or not reviewer.strip() or not isinstance(summary, str) or not summary.strip():
            raise ReleasePipelineError(f"REFUSED: raw_reviews[{idx}] missing reviewer/summary")
        if tree in by_tree:
            raise ReleasePipelineError(f"REFUSED: duplicate keyless review for tree {tree} (M4)")
        by_tree[tree] = {
            "tree": tree,
            "entry_relpath": expected_ep,
            "frontend": frontend,
            "static_scan_status": actual_static_status,
            "ai_status": ai_status,
            "reviewer": reviewer.strip(),
            "summary": summary.strip(),
            "reviewed_at": _TUF.format_utc_timestamp(rev_dt),
        }

    signed_attestations: list[dict[str, Any]] = []
    if by_tree:
        # M5: Defer signer initialization until there is actually an attestation to sign!
        signer = attestation_signer
        if signer is None:
            if attestation_key_pem is None:
                raise ReleasePipelineError(
                    "REFUSED: --attestation-key-pem required to sign non-empty foreign recipe reviews (M5)"
                )
            signer = _TUF.OpenSSLEd25519Signer(attestation_key_pem)
        for tree in sorted(by_tree.keys()):
            rev = by_tree[tree]
            ep_val = rev["entry_relpath"]
            if ep_val is not None:
                ep_val = _validate_entry_relpath_strict(ep_val, label=f"sign-recipe-verdicts[{tree}].entry_relpath")
            unsigned_att = {
                "schema_version": 2,
                "attestation_kind": "job-b-prime-ai-review",
                "tree": tree,
                "entry_relpath": ep_val,
                "frontend": rev["frontend"],
                "static_scan_status": rev["static_scan_status"],
                "ai_status": rev["ai_status"],
                "reviewer": rev["reviewer"],
                "summary": rev["summary"],
                "run_id": job_b_prime_run_id,
                "reviewed_at": rev["reviewed_at"],
            }
            signed_bytes = sign_job_b_prime_approval(unsigned_att, signer)
            signed_attestations.append(json.loads(signed_bytes.decode("utf-8")))

    # M6: ALWAYS atomically write output (including `[]`) so an earlier acceptance cannot survive!
    output_path.parent.mkdir(parents=True, exist_ok=True)
    _TUF.atomic_write_bytes(output_path, _TUF.jcs_bytes(signed_attestations), mode=0o644)
    return signed_attestations


def verify_signer_admission_plugin_free(
    *,
    site_repo: str,
    site_mirror_path: Path,
    release_store_path: Path,
    merge_commit: str,
    approved_head_commit: str,
    now: datetime.datetime | None = None,
) -> dict[str, Any]:
    """Independent external pre-signer admission verifier for `tendcf-release-signer` protection rules (H5, H6).

    Executes OUTSIDE the newly merged workflow BEFORE releasing TUF targets-signing secrets:
      1. Materializes immutable `HEAD~1` (protected base) and `merge_commit` via exact Git blobs.
      2. Loads protected-base `site-trust-root.json` (never from merged commit).
      3. Verifies signed `reviewed-previews/<head>-<tree>.json` under protected-base `ceremony_keys`.
      4. Fully verifies exact immutable `approvals/<head>-<tree>/<jbp_run_id>/job-b-prime-approval.json`
         via `verify_job_b_prime_approval_bytes(..., now=current_time)` (rejecting expired approvals, H6!).
      5. Classifies ALL non-data/executable diffs (`classify_site_diff_plugin_free` incl. mode bits);
         if ANY protected execution/workflow/signer file changed, REQUIRES a verified external
         `ceremony-markers/<head>.json` admitting that EXACT `workflow_or_signer_change_sha256`!
    """
    current_time = now or datetime.datetime.now(datetime.timezone.utc)
    if not _TUF.GIT_HASH_RE.match(merge_commit) or not _TUF.GIT_HASH_RE.match(approved_head_commit):
        raise ReleasePipelineError("REFUSED: verify-signer-admission requires valid git commit hashes")
    r_parent = _run_git(site_mirror_path, ["rev-parse", "--verify", f"{merge_commit}~1"], label="signer-admission HEAD~1")
    if r_parent.returncode != 0 or not _TUF.GIT_HASH_RE.match(r_parent.stdout.strip()):
        raise ReleasePipelineError(f"REFUSED: cannot resolve pre-merge parent {merge_commit}~1")
    pre_merge_base = r_parent.stdout.strip()

    with tempfile.TemporaryDirectory(prefix="tendcf-signer-adm-") as td:
        td_path = Path(td)
        base_dir = td_path / "base"
        merged_dir = td_path / "merged"
        materialize_git_tree_exact(site_mirror_path, pre_merge_base, base_dir)
        merged_tree = materialize_git_tree_exact(site_mirror_path, merge_commit, merged_dir)

        base_tr, _ = load_trust_root_plugin_free(base_dir / "site-trust-root.json")
        hr_path = release_store_path / "reviewed-previews" / f"{approved_head_commit}-{merged_tree}.json"
        hr = verify_human_preview_approval_plugin_free(
            hr_path,
            base_trust_root=base_tr,
            expected_site_repo=site_repo,
            expected_head_commit=approved_head_commit,
            expected_head_tree=merged_tree,
            now=current_time,
        )
        jbp_run_id = str(hr["job_b_prime_run_id"])
        ja_run_id = str(hr["job_a_run_id"])
        app_path = (
            release_store_path
            / "approvals"
            / f"{approved_head_commit}-{merged_tree}"
            / jbp_run_id
            / "job-b-prime-approval.json"
        )
        try:
            app_raw = _TUF.read_regular_file_nofollow(app_path, max_bytes=MAX_FILE_BYTES, label="job-b-prime-approval.json")
        except _TUF.TufReleaseError as exc:
            raise ReleasePipelineError(str(exc)) from exc
        merged_lock_doc, _, merged_lock_sha = load_site_lock_plugin_free(merged_dir / "site.lock")

        # Peek manifest/prev-version/gate-tools from the signed envelope, then enforce FULL schema + expiry checks via verify_job_b_prime_approval_bytes (H6)!
        try:
            peek = _TUF.parse_canonical_json_bytes(app_raw, label="job-b-prime-approval.json")
        except _TUF.TufReleaseError as exc:
            raise ReleasePipelineError(str(exc)) from exc
        if not isinstance(peek.get("job_a_manifest_sha256"), str) or not isinstance(peek.get("previous_release_version"), int) or not isinstance(peek.get("gate_tools_tendcf_rev"), str):
            raise ReleasePipelineError("REFUSED: signer-admission approval missing required identity fields (H6)")

        verify_job_b_prime_approval_bytes(
            app_raw,
            base_trust_root=base_tr,
            expected_site_repo=site_repo,
            expected_approved_head_commit=approved_head_commit,
            expected_merged_tree=merged_tree,
            expected_job_a_run_id=ja_run_id,
            expected_site_lock_sha256=merged_lock_sha,
            expected_job_a_manifest_sha256=peek["job_a_manifest_sha256"],
            expected_previous_release_version=peek["previous_release_version"],
            expected_gate_tools_tendcf_rev=peek["gate_tools_tendcf_rev"],
            expected_base_commit=pre_merge_base,
            expected_job_b_prime_run_id=jbp_run_id,
            expected_reviewed_preview_sha256=str(hr["preview_sha256"]),
            now=current_time,
        )

        wf_change_sha = classify_site_diff_plugin_free(base_dir, merged_dir, site_repo=site_repo)
        marker_id: str | None = None
        if wf_change_sha is not None:
            cm_path = release_store_path / "ceremony-markers" / f"{approved_head_commit}.json"
            if not cm_path.exists():
                raise ReleasePipelineError(
                    f"REFUSED: signer-admission BLOCKED — merged commit modifies protected workflow/action/signer/env "
                    f"files ({wf_change_sha}) without external verified ceremony marker {cm_path.name} (H5)"
                )
            cm = verify_ceremony_marker_plugin_free(
                cm_path,
                base_trust_root=base_tr,
                expected_site_repo=site_repo,
                expected_head_commit=approved_head_commit,
                now=current_time,
            )
            if cm["admits"].get("workflow_or_signer_change_sha256") != wf_change_sha:
                raise ReleasePipelineError(
                    f"REFUSED: signer-admission ceremony marker {cm['marker_id']!r} workflow_or_signer_change_sha256 "
                    f"mismatch (expected {wf_change_sha}, H5)"
                )
            marker_id = str(cm["marker_id"])

        return {
            "ok": True,
            "merge_commit": merge_commit,
            "pre_merge_base": pre_merge_base,
            "approved_head_commit": approved_head_commit,
            "merged_tree": merged_tree,
            "job_a_run_id": ja_run_id,
            "job_b_prime_run_id": jbp_run_id,
            "preview_sha256": str(hr["preview_sha256"]),
            "workflow_or_signer_change_sha256": wf_change_sha,
            "ceremony_marker_id": marker_id,
            "tendcf_rev": str(merged_lock_doc["inputs"]["tendcf"]["rev"]),
        }


def verify_refresh_admission_plugin_free(
    *,
    trusted_tuf_root_path: Path,
    release_dir: Path,
    hwm_path: Path,
    site_repo: str,
    site_mirror_path: Path,
    deployment_sha: str,
    workflow_name: str,
    event_name: str,
    verifier_tendcf_rev: str,
    expected_workflow_name: str = "tendcf Protected Release Pipeline",
    now: datetime.datetime | None = None,
) -> dict[str, Any]:
    """External admission verifier for `tendcf-timestamp-refresher` (online snapshot/timestamp keys ONLY, H5/H7).

    Authenticates BOTH:
      1. The exact HWM-pinned published TUF release state (`allow_expired_online_metadata=True`), AND
      2. The requesting deployment's repository, workflow, trigger event (`schedule`), verifier revision
         (`== published tendcf_rev`), and exact site commit (`deployment_sha` has ZERO protected
         workflow/signer/trust-root/lockfile drift relative to the published `site_private_commit`)!
    """
    current_time = now or datetime.datetime.now(datetime.timezone.utc)
    if not _TUF.GIT_HASH_RE.match(deployment_sha) or not _TUF.GIT_HASH_RE.match(verifier_tendcf_rev):
        raise ReleasePipelineError("REFUSED: refresh-admission requires valid git hashes for deployment_sha and verifier_tendcf_rev (H5)")
    if event_name != "schedule":
        raise ReleasePipelineError(
            f"REFUSED: refresh-admission only permits scheduled refresh events (got event={event_name!r}, H5)"
        )
    if not workflow_name or workflow_name != expected_workflow_name:
        raise ReleasePipelineError(
            f"REFUSED: refresh-admission workflow_name ({workflow_name!r}) != authorized ({expected_workflow_name!r}, H5)"
        )
    try:
        root_bytes = _TUF.read_regular_file_nofollow(
            trusted_tuf_root_path, max_bytes=MAX_FILE_BYTES, label="trusted TUF root.json"
        )
        hwm = _TUF.load_high_water_mark(hwm_path)
        if hwm is None:
            raise ReleasePipelineError(f"REFUSED: refresh-admission missing durable HWM at {hwm_path}")
        baseline = load_authenticated_previous_release(
            release_dir,
            trusted_tuf_root_bytes=root_bytes,
            previous_release_version=hwm.targets_version,
            previous_hwm=hwm,
            now=current_time,
        )
    except _TUF.TufReleaseError as exc:
        raise ReleasePipelineError(f"REFUSED: refresh-admission TUF/HWM verification failed: {exc}") from exc
    assert baseline.verified_release is not None
    custom = baseline.verified_release.targets.custom
    pub_site_repo = str(custom.get("site_repo", ""))
    pub_commit = str(custom.get("site_private_commit", ""))
    pub_tree = str(custom.get("site_private_tree", ""))
    pub_lock_sha = str(custom.get("site_lock_sha256", ""))
    pub_tendcf_rev = str(custom.get("tendcf_rev", ""))

    if _normalize_git_url(site_repo) != _normalize_git_url(pub_site_repo):
        raise ReleasePipelineError(
            f"REFUSED: refresh-admission site_repo ({site_repo!r}) != published TUF release site_repo ({pub_site_repo!r}, H5)"
        )
    if verifier_tendcf_rev != pub_tendcf_rev:
        raise ReleasePipelineError(
            f"REFUSED: refresh-admission verifier_tendcf_rev ({verifier_tendcf_rev}) != "
            f"published TUF release tendcf_rev ({pub_tendcf_rev}, H5)"
        )
    if not _TUF.GIT_HASH_RE.match(pub_commit) or not _TUF.GIT_HASH_RE.match(pub_tree):
        raise ReleasePipelineError("REFUSED: published TUF release missing valid site_private_commit/site_private_tree (H5)")

    r_url = _run_git(site_mirror_path, ["config", "--get", "remote.origin.url"], label="refresh-admission mirror url")
    if r_url.returncode != 0 or _normalize_git_url(r_url.stdout) != _normalize_git_url(pub_site_repo):
        raise ReleasePipelineError(
            f"REFUSED: refresh-admission site_mirror remote.origin.url does not match published site_repo {pub_site_repo!r} (H5)"
        )

    with tempfile.TemporaryDirectory(prefix="tendcf-refresh-adm-") as td:
        td_path = Path(td)
        pub_dir = td_path / "published"
        dep_dir = td_path / "deployment"
        materialize_git_tree_exact(site_mirror_path, pub_commit, pub_dir, expected_tree=pub_tree)
        dep_tree = materialize_git_tree_exact(site_mirror_path, deployment_sha, dep_dir)

        wf_diff = classify_site_diff_plugin_free(pub_dir, dep_dir, site_repo=pub_site_repo)
        if wf_diff is not None:
            raise ReleasePipelineError(
                f"REFUSED: refresh-admission deployment_sha ({deployment_sha}) modifies protected workflow/signer/trust-root "
                f"files relative to published release commit {pub_commit} ({wf_diff}, H5)"
            )
        _, _, dep_lock_sha = load_site_lock_plugin_free(dep_dir / "site.lock")
        if dep_lock_sha != pub_lock_sha:
            raise ReleasePipelineError(
                f"REFUSED: refresh-admission deployment_sha ({deployment_sha}) site.lock ({dep_lock_sha}) != "
                f"published TUF release site.lock ({pub_lock_sha}, H5)"
            )
        _, pub_tr_raw = load_trust_root_plugin_free(pub_dir / "site-trust-root.json")
        _, dep_tr_raw = load_trust_root_plugin_free(dep_dir / "site-trust-root.json")
        if dep_tr_raw != pub_tr_raw:
            raise ReleasePipelineError(
                f"REFUSED: refresh-admission deployment_sha ({deployment_sha}) site-trust-root.json differs from published release (H5)"
            )

    return {
        "ok": True,
        "release_version": baseline.version,
        "site_repo": pub_site_repo,
        "published_commit": pub_commit,
        "deployment_sha": deployment_sha,
        "deployment_tree": dep_tree,
        "verifier_tendcf_rev": pub_tendcf_rev,
        "targets_sha256": baseline.verified_release.next_high_water_mark.targets_sha256,
        "snapshot_version": baseline.verified_release.snapshot_version,
        "timestamp_version": baseline.verified_release.timestamp_version,
    }

def verify_recipe_verdicts_plugin_free(
    site_lock_doc: Mapping[str, Any],
    *,
    base_trust_root: Mapping[str, Any],
    pin_repos: Mapping[str, Path],
    recipe_verdicts_raw: Any,
    ceremony_marker: Mapping[str, Any] | None = None,
    expected_ai_review_run_id: str | None = None,
    recipe_entrypoints: Mapping[str, str] | None = None,
    max_age_seconds: int = 24 * 3600,
    now: datetime.datetime | None = None,
) -> list[dict[str, Any]]:
    """Run live static scan & authenticate D-b recipe verdicts covering EVERY foreign input tree (H5, H6).

    - Runs live deterministic static scan directly against each foreign input's verified Git tree.
    - Rejects duplicate AI review attestations for the same tree.
    - Binds `att["run_id"]` to `expected_ai_review_run_id` when provided (proving live review for this run).
    - Requires exact `CeremonyOverrideVerifier` matching (`tree`, `static_scan_status`, `ai_status`,
      and preserved signed `reason`), with deterministic signed timestamps (never `current_time`).
    """
    current_time = now or datetime.datetime.now(datetime.timezone.utc)
    foreign_inputs = {
        name: entry for name, entry in sorted(site_lock_doc["inputs"].items()) if name != "tendcf"
    }
    if not foreign_inputs:
        if recipe_verdicts_raw:
            if not isinstance(recipe_verdicts_raw, list):
                raise ReleasePipelineError("REFUSED: --recipe-verdicts must be a JSON array of signed attestations")
        else:
            return []

    if recipe_verdicts_raw is not None and not isinstance(recipe_verdicts_raw, list):
        raise ReleasePipelineError("REFUSED: --recipe-verdicts must be a JSON array of signed attestations")

    required_att_keys_v1 = {
        "schema_version",
        "attestation_kind",
        "tree",
        "frontend",
        "static_scan_status",
        "ai_status",
        "reviewer",
        "summary",
        "run_id",
        "reviewed_at",
        "signer",
        "sig_alg",
        "signature",
    }
    required_att_keys_v2 = required_att_keys_v1 | {"entry_relpath"}
    verified_by_tree: dict[str, dict[str, Any]] = {}
    for idx, item in enumerate(recipe_verdicts_raw or []):
        if not isinstance(item, dict):
            raise ReleasePipelineError(f"REFUSED: recipe_verdicts[{idx}] must be an object")
        raw_bytes = _TUF.jcs_bytes(item)
        doc = _verify_signed_attestation_jcs(
            raw_bytes,
            expected_kind="job-b-prime-ai-review",
            allowed_signers=base_trust_root.get("attestation_keys", ()),
            label=f"recipe_verdicts[{idx}]",
            allowed_schema_versions=(1, 2),
        )
        sv = doc["schema_version"]
        expected_keys = required_att_keys_v2 if sv == 2 else required_att_keys_v1
        if set(doc.keys()) != expected_keys:
            raise ReleasePipelineError(
                f"REFUSED: recipe_verdicts[{idx}] (schema_version={sv}) unexpected keys: {sorted(doc.keys())}"
            )
        if sv == 2:
            att_ep = doc["entry_relpath"]
            if att_ep is not None:
                _validate_entry_relpath_strict(att_ep, label=f"recipe_verdicts[{idx}].entry_relpath")
        if doc["frontend"] != "nix":
            raise ReleasePipelineError(
                f"REFUSED: recipe_verdicts[{idx}] unsupported/forbidden frontend {doc['frontend']!r} (only 'nix' allowed)"
            )
        if not isinstance(doc["tree"], str) or not _TUF.GIT_HASH_RE.match(doc["tree"]):
            raise ReleasePipelineError(f"REFUSED: recipe_verdicts[{idx}] invalid tree hash")
        if doc["tree"] in verified_by_tree:
            raise ReleasePipelineError(
                f"REFUSED: duplicate AI review attestation for tree {doc['tree']} (ambiguous verdicts forbidden, H5)"
            )
        if doc["static_scan_status"] not in ("pass", "fail") or doc["ai_status"] not in ("accept", "reject"):
            raise ReleasePipelineError(f"REFUSED: recipe_verdicts[{idx}] invalid status fields")
        if not isinstance(doc["run_id"], str) or not _TUF.RUN_ID_RE.match(doc["run_id"]):
            raise ReleasePipelineError(f"REFUSED: recipe_verdicts[{idx}] invalid run_id")
        if expected_ai_review_run_id is not None and doc["run_id"] != expected_ai_review_run_id:
            raise ReleasePipelineError(
                f"REFUSED: recipe_verdicts[{idx}] run_id ({doc['run_id']!r}) != current Job B' run "
                f"({expected_ai_review_run_id!r}); stale or cross-run AI review refused (H5)"
            )
        try:
            reviewed_at = _TUF.parse_utc_timestamp(doc["reviewed_at"], label=f"recipe_verdicts[{idx}].reviewed_at")
        except _TUF.TufReleaseError as exc:
            raise ReleasePipelineError(str(exc)) from exc
        age = (current_time - reviewed_at).total_seconds()
        if age < -300 or age > max_age_seconds:
            raise ReleasePipelineError(f"REFUSED: recipe_verdicts[{idx}] reviewed_at outside freshness window")
        verified_by_tree[doc["tree"]] = doc

    override_by_tree: dict[str, Mapping[str, Any]] = {}
    if ceremony_marker is not None:
        for ov in ceremony_marker.get("admits", {}).get("recipe_overrides", ()):
            if isinstance(ov, dict) and isinstance(ov.get("tree"), str):
                if ov["tree"] in override_by_tree:
                    raise ReleasePipelineError(
                        f"REFUSED: duplicate ceremony marker recipe_override for tree {ov['tree']}"
                    )
                override_by_tree[ov["tree"]] = ov

    exec_trees = _dedupe_executable_foreign_trees(
        site_lock_doc, pin_repos=pin_repos, recipe_entrypoints=recipe_entrypoints
    )
    embedded_verdicts: list[dict[str, Any]] = []
    for tree, names, expected_ep, actual_static_status, scan_findings in exec_trees:
        primary_name = names[0]
        att = verified_by_tree.get(tree)
        if att is not None:
            if att["schema_version"] == 1:
                if expected_ep is not None:
                    raise ReleasePipelineError(
                        f"REFUSED: legacy schema_version=1 AI review attestation for {primary_name!r} (tree {tree}) "
                        f"cannot bind custom entry_relpath={expected_ep!r}; re-sign with schema_version=2 (H2)"
                    )
            elif att["entry_relpath"] != expected_ep:
                raise ReleasePipelineError(
                    f"REFUSED: AI review attestation for {primary_name!r} (tree {tree}) binds entry_relpath="
                    f"{att['entry_relpath']!r}, expected {expected_ep!r} (H2, H6)"
                )
        if att is not None and att["static_scan_status"] != actual_static_status:
            raise ReleasePipelineError(
                f"REFUSED: AI review attestation for {primary_name!r} (tree {tree}) claims static_scan_status="
                f"{att['static_scan_status']!r}, but live static scan returned {actual_static_status!r}"
            )
        actual_ai_status = att["ai_status"] if att is not None else "unavailable"

        if actual_static_status == "pass" and att is not None and actual_ai_status == "accept":
            for name in names:
                embedded_verdicts.append(
                    {
                        "input": name,
                        "tree": tree,
                        "entry_relpath": expected_ep,
                        "frontend": att["frontend"],
                        "static_scan_status": "pass",
                        "ai_status": "accept",
                        "reviewer": att["reviewer"],
                        "run_id": att["run_id"],
                        "reviewed_at": att["reviewed_at"],
                        "attestation_sha256": _TUF.sha256_prefixed(_TUF.jcs_bytes(att)),
                        "ceremony_override": False,
                        "override_reason": None,
                    }
                )
            continue

        # Negative result (failed static scan, rejected AI, or unavailable AI): requires exact Gate 5 override (H6, M1)!
        # Note (`plugin-layout.md` §4 item 5): `external_import.without_ai` governs ONLY the import step;
        # at Job B'/B an unavailable AI review always fails closed unless an exact signed Gate 5 ceremony marker
        # `recipe_overrides` entry matches `(tree, static_scan_status, ai_status, reason)`.
        ov = override_by_tree.get(tree)
        if ov is None or ceremony_marker is None:
            raise ReleasePipelineError(
                f"REFUSED: foreign input {primary_name!r} (tree {tree}) has live static_scan_status={actual_static_status!r}, "
                f"ai_status={actual_ai_status!r} (findings={list(scan_findings)[:3]!r}) and lacks a verified "
                "Gate 5 ceremony marker recipe_overrides admission"
            )
        # Exact CeremonyOverrideVerifier contract: tree + exact static_scan_status + exact ai_status + verbatim signed reason!
        if ov.get("static_scan_status") != actual_static_status or ov.get("ai_status") != actual_ai_status:
            raise ReleasePipelineError(
                f"REFUSED: Gate 5 recipe_override for {primary_name!r} (tree {tree}) authorizes "
                f"(static={ov.get('static_scan_status')!r}, ai={ov.get('ai_status')!r}), "
                f"which does not match verified (static={actual_static_status!r}, ai={actual_ai_status!r}) (H6)"
            )
        raw_ov_reason = ov.get("reason")
        _validate_single_line_nonempty(raw_ov_reason, label=f"recipe_override[{primary_name}].reason")
        assert isinstance(raw_ov_reason, str)
        ov_reason = raw_ov_reason  # preserve authenticated reason verbatim (`attestation.py:568-577`, M1)
        # Deterministic signed timestamp (att.reviewed_at if present, else ceremony_marker.issued_at — NEVER current_time!).
        det_ts = att["reviewed_at"] if att is not None else str(ceremony_marker["issued_at"])
        for name in names:
            embedded_verdicts.append(
                {
                    "input": name,
                    "tree": tree,
                    "entry_relpath": expected_ep,
                    "frontend": att["frontend"] if att is not None else "nix",
                    "static_scan_status": actual_static_status,
                    "ai_status": actual_ai_status,
                    "reviewer": att["reviewer"] if att is not None else "ceremony-override",
                    "run_id": att["run_id"] if att is not None else str(ceremony_marker["marker_id"]),
                    "reviewed_at": det_ts,
                    "attestation_sha256": _TUF.sha256_prefixed(_TUF.jcs_bytes(att)) if att is not None else None,
                    "ceremony_override": True,
                    "override_reason": ov_reason,
                }
            )
    embedded_verdicts.sort(key=lambda item: item["input"])
    return embedded_verdicts


def sign_job_b_prime_approval(
    unsigned_doc: Mapping[str, Any],
    signer: _TUF.SignerBackend,
) -> bytes:
    """Sign canonical `job-b-prime-approval.json` under an enrolled `attestation_keys` signer."""
    body = {k: v for k, v in unsigned_doc.items() if k != "signature"}
    body["signer"] = signer.keyid
    body["sig_alg"] = "ed25519"
    payload = _TUF.jcs_bytes(body)
    sig = signer.sign(payload)
    body["signature"] = sig
    return _TUF.jcs_bytes(body)


def verify_job_b_prime_approval_bytes(
    raw: bytes,
    *,
    base_trust_root: Mapping[str, Any],
    expected_site_repo: str,
    expected_approved_head_commit: str,
    expected_merged_tree: str,
    expected_job_a_run_id: str,
    expected_site_lock_sha256: str,
    expected_job_a_manifest_sha256: str,
    expected_previous_release_version: int,
    expected_gate_tools_tendcf_rev: str,
    expected_base_commit: str | None = None,
    expected_job_b_prime_run_id: str | None = None,
    expected_reviewed_preview_sha256: str | None = None,
    now: datetime.datetime | None = None,
) -> dict[str, Any]:
    """Verify signed `job-b-prime-approval.json` binding against merge-time state (`H3`, `H4`, `H5`, `H8`, `M3`)."""
    current_time = now or datetime.datetime.now(datetime.timezone.utc)
    doc = _verify_signed_attestation_jcs(
        raw,
        expected_kind="job-b-prime-approval",
        allowed_signers=base_trust_root.get("attestation_keys", ()),
        label="job-b-prime-approval.json",
    )
    required_keys = {
        "schema_version",
        "attestation_kind",
        "site_repo",
        "head_commit",
        "head_tree",
        "job_a_run_id",
        "job_b_prime_run_id",
        "site_lock_sha256",
        "job_a_manifest_sha256",
        "previous_release_version",
        "gate_tools_tendcf_rev",
        "derived_plugin_set",
        "preview_sha256",
        "privileged_hunks_present",
        "ceremony_marker_id",
        "migration",
        "issued_at",
        "expires_at",
        "signer",
        "sig_alg",
        "signature",
    }
    optional_keys = {"base_commit", "verify_patch_receipt_sha256", "verify_patch_proposer_key_ids", "change_origin"}
    actual_keys = set(doc.keys())
    if not required_keys.issubset(actual_keys) or not actual_keys.issubset(required_keys | optional_keys):
        raise ReleasePipelineError(f"REFUSED: job-b-prime-approval has unexpected keys: {sorted(doc.keys())}")
    vp_markers = ("verify_patch_receipt_sha256", "verify_patch_proposer_key_ids", "change_origin")
    if any(k in doc for k in vp_markers):
        # The generated-change declaration is all-or-nothing: receipt digest, proposer set and origin.
        if not all(k in doc for k in vp_markers):
            raise ReleasePipelineError(
                "REFUSED: job-b-prime-approval generated-change markers (receipt digest, proposer keys, change_origin) must be given together"
            )
        if not isinstance(doc["verify_patch_receipt_sha256"], str) or not _TUF.PREFIXED_SHA256_RE.match(
            doc["verify_patch_receipt_sha256"]
        ):
            raise ReleasePipelineError("REFUSED: job-b-prime-approval invalid verify_patch_receipt_sha256")
        if doc["change_origin"] != "generated":
            raise ReleasePipelineError("REFUSED: job-b-prime-approval change_origin marker must be 'generated'")
        if doc["verify_patch_proposer_key_ids"] != list(_canonical_proposer_keys(doc["verify_patch_proposer_key_ids"])):
            raise ReleasePipelineError("REFUSED: job-b-prime-approval verify_patch_proposer_key_ids not canonical")
    if "base_commit" in doc and doc["base_commit"] is not None:
        if not isinstance(doc["base_commit"], str) or not _TUF.GIT_HASH_RE.match(doc["base_commit"]):
            raise ReleasePipelineError("REFUSED: job-b-prime-approval invalid base_commit")
    try:
        issued = _TUF.parse_utc_timestamp(doc["issued_at"], label="approval.issued_at")
        expires = _TUF.parse_utc_timestamp(doc["expires_at"], label="approval.expires_at")
    except _TUF.TufReleaseError as exc:
        raise ReleasePipelineError(str(exc)) from exc
    if expires <= issued:
        raise ReleasePipelineError("REFUSED: job-b-prime-approval expires_at <= issued_at")
    if current_time < issued or current_time >= expires:
        raise ReleasePipelineError("REFUSED: job-b-prime-approval expired or not yet valid")

    checks: list[tuple[str, Any, Any]] = [
        ("site_repo", doc["site_repo"], expected_site_repo),
        ("head_commit (approved PR head)", doc["head_commit"], expected_approved_head_commit),
        ("head_tree (vs merged_tree)", doc["head_tree"], expected_merged_tree),
        ("job_a_run_id", doc["job_a_run_id"], expected_job_a_run_id),
        ("site_lock_sha256", doc["site_lock_sha256"], expected_site_lock_sha256),
        ("job_a_manifest_sha256", doc["job_a_manifest_sha256"], expected_job_a_manifest_sha256),
        ("previous_release_version", doc["previous_release_version"], expected_previous_release_version),
        ("gate_tools_tendcf_rev", doc["gate_tools_tendcf_rev"], expected_gate_tools_tendcf_rev),
    ]
    if expected_base_commit is not None:
        checks.append(("base_commit (immutable base)", doc.get("base_commit"), expected_base_commit))
    if expected_job_b_prime_run_id is not None:
        checks.append(("job_b_prime_run_id", doc["job_b_prime_run_id"], expected_job_b_prime_run_id))
    if expected_reviewed_preview_sha256 is not None:
        checks.append(("preview_sha256 (human-reviewed)", doc["preview_sha256"], expected_reviewed_preview_sha256))
    for field_name, actual, expected in checks:
        if actual != expected:
            raise ReleasePipelineError(
                f"REFUSED: job-b-prime-approval {field_name} mismatch ({actual!r} != {expected!r}); "
                "approval does not carry — re-run gates and re-review"
            )
    return doc


# ---------------------------------------------------------------------------
# Job A manifest & target artifact verification
# ---------------------------------------------------------------------------


def load_and_verify_job_a_artifacts(
    manifest_path: Path,
    artifacts_dir: Path,
    *,
    expected_site_repo: str,
    expected_head_commit: str,
    expected_head_tree: str,
    expected_site_lock_sha256: str,
    expected_tendcf_rev: str,
    expected_tendcf_tree: str,
    expected_job_a_run_id: str | None = None,
) -> tuple[dict[str, Any], str, dict[str, bytes]]:
    """Verify `job-a-manifest.json` and independently re-hash every file under `artifacts_dir/targets/`."""
    try:
        raw_manifest = _TUF.read_regular_file_nofollow(
            manifest_path, max_bytes=MAX_FILE_BYTES, label="job-a-manifest.json"
        )
        manifest = _TUF.parse_canonical_json_bytes(raw_manifest, label="job-a-manifest.json")
    except _TUF.TufReleaseError as exc:
        raise ReleasePipelineError(str(exc)) from exc

    expected_keys = {
        "schema_version",
        "artifact_kind",
        "site_repo",
        "head_commit",
        "head_tree",
        "job_a_run_id",
        "site_lock_sha256",
        "tendcf_rev",
        "tendcf_tree",
        "artifacts",
    }
    if set(manifest.keys()) != expected_keys or manifest["schema_version"] != 1 or manifest["artifact_kind"] != "job-a-manifest":
        raise ReleasePipelineError("REFUSED: job-a-manifest.json invalid structure")

    for k, expected in (
        ("site_repo", expected_site_repo),
        ("head_commit", expected_head_commit),
        ("head_tree", expected_head_tree),
        ("site_lock_sha256", expected_site_lock_sha256),
        ("tendcf_rev", expected_tendcf_rev),
        ("tendcf_tree", expected_tendcf_tree),
    ):
        if manifest[k] != expected:
            raise ReleasePipelineError(
                f"REFUSED: job-a-manifest {k} ({manifest[k]!r}) does not match expected ({expected!r})"
            )
    if not isinstance(manifest["job_a_run_id"], str) or not _TUF.RUN_ID_RE.match(manifest["job_a_run_id"]):
        raise ReleasePipelineError("REFUSED: job-a-manifest invalid job_a_run_id")
    if expected_job_a_run_id is not None and manifest["job_a_run_id"] != expected_job_a_run_id:
        raise ReleasePipelineError(
            f"REFUSED: job-a-manifest job_a_run_id ({manifest['job_a_run_id']!r}) != "
            f"independently verified CI run id ({expected_job_a_run_id!r})"
        )

    art_map = manifest["artifacts"]
    if not isinstance(art_map, dict) or len(art_map) < 2:
        raise ReleasePipelineError("REFUSED: job-a-manifest.artifacts must contain policy-tree.tar and >=1 goal file")

    targets_subdir = artifacts_dir / "targets"
    dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    disk_paths: set[str] = set()
    try:
        t_fd = os.open(os.fspath(targets_subdir), dir_flags)
    except OSError as exc:
        raise ReleasePipelineError(f"REFUSED: missing or invalid targets/ directory in {artifacts_dir}: {exc}") from exc
    try:
        st_sub = os.fstat(t_fd)
        if not stat.S_ISDIR(st_sub.st_mode):
            raise ReleasePipelineError(f"REFUSED: {targets_subdir} must be a real non-symlink directory")
        for name in sorted(os.listdir(t_fd)):
            try:
                st_ent = os.lstat(name, dir_fd=t_fd)
            except OSError as exc:
                raise ReleasePipelineError(f"REFUSED: cannot stat targets/{name}: {exc}") from exc
            if stat.S_ISLNK(st_ent.st_mode):
                raise ReleasePipelineError(f"REFUSED: symlink forbidden in Job A targets/: targets/{name}")
            if stat.S_ISDIR(st_ent.st_mode):
                if name not in ("blobs", "trees"):
                    raise ReleasePipelineError(
                        f"REFUSED: unexpected subdirectory in Job A targets/: targets/{name}"
                    )
                try:
                    sub_fd = os.open(name, dir_flags, dir_fd=t_fd)
                except OSError as exc:
                    raise ReleasePipelineError(f"REFUSED: cannot open targets/{name}: {exc}") from exc
                try:
                    for sub_name in sorted(os.listdir(sub_fd)):
                        try:
                            st_child = os.lstat(sub_name, dir_fd=sub_fd)
                        except OSError as exc:
                            raise ReleasePipelineError(
                                f"REFUSED: cannot stat targets/{name}/{sub_name}: {exc}"
                            ) from exc
                        if stat.S_ISLNK(st_child.st_mode) or not stat.S_ISREG(st_child.st_mode):
                            raise ReleasePipelineError(
                                f"REFUSED: non-regular entry forbidden in Job A targets/{name}/: {sub_name}"
                            )
                        disk_paths.add(f"targets/{name}/{sub_name}")
                finally:
                    os.close(sub_fd)
            elif stat.S_ISREG(st_ent.st_mode):
                disk_paths.add(f"targets/{name}")
            else:
                raise ReleasePipelineError(
                    f"REFUSED: non-regular entry forbidden in Job A targets/: targets/{name}"
                )
    finally:
        os.close(t_fd)

    manifest_paths = set(art_map.keys())
    if disk_paths != manifest_paths:
        extra = sorted(disk_paths - manifest_paths)
        missing = sorted(manifest_paths - disk_paths)
        raise ReleasePipelineError(
            f"REFUSED: Job A targets/ mismatch against manifest (extra={extra!r}, missing={missing!r})"
        )

    # Pass 1 (metadata-only, PR #161 M2): validate all paths, entry shapes, per-kind length caps,
    # content-addressed digest-name matches, required targets, and aggregate v11 budget BEFORE reading any bytes!
    validated_entries: list[tuple[str, int, str]] = []
    has_policy = False
    goal_count = 0
    total_v11_bytes = 0
    for tpath, entry in sorted(art_map.items()):
        if not isinstance(tpath, str) or not _TUF.TARGET_PATH_RE.match(tpath):
            raise ReleasePipelineError(f"REFUSED: invalid target path {tpath!r} in job-a-manifest")
        if not isinstance(entry, dict) or set(entry.keys()) != {"length", "sha256"}:
            raise ReleasePipelineError(f"REFUSED: invalid artifact entry for {tpath!r}")
        expected_len = entry["length"]
        expected_sha = entry["sha256"]
        if not isinstance(expected_sha, str) or not _TUF.PREFIXED_SHA256_RE.match(expected_sha):
            raise ReleasePipelineError(f"REFUSED: invalid sha256 for {tpath!r}")
        if isinstance(expected_len, bool) or not isinstance(expected_len, int):
            raise ReleasePipelineError(f"REFUSED: invalid length for {tpath!r}")

        m_blob = _V11_BLOB_TARGET_RE.match(tpath)
        m_tree = _V11_TREE_TARGET_RE.match(tpath)
        if m_blob is not None:
            if expected_len < 0 or expected_len > MAX_V11_BLOB_BYTES:
                raise ReleasePipelineError(f"REFUSED: invalid v11 blob length {expected_len} for {tpath!r}")
            if not hmac.compare_digest(expected_sha, f"sha256:{m_blob.group(1)}"):
                raise ReleasePipelineError(
                    f"REFUSED: v11 blob target path {tpath!r} digest does not match manifest sha256 {expected_sha!r}"
                )
            total_v11_bytes += expected_len
        elif m_tree is not None:
            if expected_len < 1 or expected_len > MAX_V11_TREE_ARCHIVE_BYTES:
                raise ReleasePipelineError(f"REFUSED: invalid v11 tree archive length {expected_len} for {tpath!r}")
            if not hmac.compare_digest(expected_sha, f"sha256:{m_tree.group(1)}"):
                raise ReleasePipelineError(
                    f"REFUSED: v11 tree target path {tpath!r} digest does not match manifest sha256 {expected_sha!r}"
                )
            total_v11_bytes += expected_len
        else:
            if expected_len < 1 or expected_len > MAX_TARGET_BYTES:
                raise ReleasePipelineError(f"REFUSED: invalid length for {tpath!r}")

        if total_v11_bytes > MAX_RELEASE_V11_TOTAL_BYTES:
            raise ReleasePipelineError(
                f"REFUSED: aggregate v11 blob/tree target bytes ({total_v11_bytes}) exceed "
                f"MAX_RELEASE_V11_TOTAL_BYTES ({MAX_RELEASE_V11_TOTAL_BYTES})"
            )

        validated_entries.append((tpath, expected_len, expected_sha))
        if tpath == "targets/policy-tree.tar":
            has_policy = True
        elif tpath.endswith(".goal.json"):
            goal_count += 1

    if not has_policy or goal_count < 1:
        raise ReleasePipelineError(
            "REFUSED: job-a-manifest must include 'targets/policy-tree.tar' and >=1 '*.goal.json'"
        )

    # Pass 2: read and verify every target file under strict O_NOFOLLOW bounds.
    loaded_bytes: dict[str, bytes] = {}
    for tpath, expected_len, expected_sha in validated_entries:
        try:
            data = _TUF.read_file_in_dir_nofollow(
                artifacts_dir, tuple(tpath.split("/")), max_bytes=expected_len, label=f"Job A artifact {tpath}"
            )
        except _TUF.TufReleaseError as exc:
            raise ReleasePipelineError(str(exc)) from exc
        if len(data) != expected_len:
            raise ReleasePipelineError(f"REFUSED: Job A artifact {tpath!r} length {len(data)} != {expected_len}")
        actual_sha = _TUF.sha256_prefixed(data)
        if not hmac.compare_digest(actual_sha, expected_sha):
            raise ReleasePipelineError(
                f"REFUSED: Job A artifact {tpath!r} SHA-256 {actual_sha} != manifest {expected_sha}"
            )
        loaded_bytes[tpath] = data

    return manifest, _TUF.sha256_prefixed(raw_manifest), loaded_bytes


def _atomic_write_rel_nofollow(
    root_dir: Path,
    rel_parts: Sequence[str],
    data: bytes,
    *,
    mode: int = 0o644,
    label: str = "output target",
) -> None:
    """Create intermediate dirs and atomically write `rel_parts` strictly under `root_dir` via pinned `O_NOFOLLOW` dir-fds (PR #161 M3)."""
    if not rel_parts:
        raise ReleasePipelineError(f"REFUSED: empty relative path for {label}")
    for part in rel_parts:
        if not part or part in (".", "..") or "/" in part or "\\" in part or "\x00" in part:
            raise ReleasePipelineError(f"REFUSED: unsafe path component {part!r} for {label}")
    dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        st_root = os.lstat(os.fspath(root_dir))
    except FileNotFoundError:
        root_dir.mkdir(parents=True, exist_ok=True)
        st_root = os.lstat(os.fspath(root_dir))
    except OSError as exc:
        raise ReleasePipelineError(f"REFUSED: cannot stat output root {root_dir}: {exc}") from exc
    if stat.S_ISLNK(st_root.st_mode) or not stat.S_ISDIR(st_root.st_mode):
        raise ReleasePipelineError(f"REFUSED: output root {root_dir} must be a real non-symlink directory")

    try:
        cur_fd = os.open(os.fspath(root_dir), dir_flags)
    except OSError as exc:
        raise ReleasePipelineError(f"REFUSED: cannot open output root {root_dir} with O_NOFOLLOW: {exc}") from exc
    try:
        for part in rel_parts[:-1]:
            created_dir = False
            try:
                os.mkdir(part, 0o755, dir_fd=cur_fd)
                created_dir = True
            except FileExistsError:
                pass
            except OSError as exc:
                raise ReleasePipelineError(f"REFUSED: cannot create directory {part!r} for {label}: {exc}") from exc
            if created_dir:
                try:
                    _TUF._durable_fsync_fd(cur_fd)
                except OSError as exc:
                    raise ReleasePipelineError(
                        f"REFUSED: durable directory fsync failed after creating {part!r} for {label}: {exc}"
                    ) from exc
            try:
                nxt_fd = os.open(part, dir_flags, dir_fd=cur_fd)
            except OSError as exc:
                raise ReleasePipelineError(
                    f"REFUSED: directory component {part!r} for {label} is a symlink or non-directory: {exc}"
                ) from exc
            os.close(cur_fd)
            cur_fd = nxt_fd

        leaf = rel_parts[-1]
        tmp_name = f".{leaf}.tmp-{os.getpid()}-{secrets.token_hex(8)}"
        file_flags = (
            os.O_WRONLY
            | os.O_CREAT
            | os.O_EXCL
            | getattr(os, "O_NOFOLLOW", 0)
            | getattr(os, "O_CLOEXEC", 0)
        )
        fd = -1
        try:
            fd = os.open(tmp_name, file_flags, 0o600, dir_fd=cur_fd)
            view = memoryview(data)
            written = 0
            while written < len(view):
                n = os.write(fd, view[written:])
                if n <= 0:
                    raise OSError(errno.EIO, "short write")
                written += n
            os.fchmod(fd, mode)
            _TUF._durable_fsync_fd(fd)
            os.close(fd)
            fd = -1
            os.replace(tmp_name, leaf, src_dir_fd=cur_fd, dst_dir_fd=cur_fd)
            _TUF._durable_fsync_fd(cur_fd)
        except BaseException as exc:
            if fd >= 0:
                try:
                    os.close(fd)
                except OSError:
                    pass
            try:
                os.unlink(tmp_name, dir_fd=cur_fd)
            except OSError:
                pass
            if isinstance(exc, ReleasePipelineError):
                raise
            raise ReleasePipelineError(f"REFUSED: atomic write failed for {label}: {exc}") from exc
    finally:
        os.close(cur_fd)


_PRIOR_STAGE_ROOT_FILE_RE = re.compile(r"^(?:root|[1-9][0-9]*\.root)\.json\Z")
_PRIOR_STAGE_SHA256_RE = re.compile(r"^[0-9a-f]{64}\Z")
MAX_PRIOR_STAGE_METADATA_BYTES = MAX_FILE_BYTES  # 16 MiB for TUF metadata, HWM, and *.goal.json
MAX_PRIOR_STAGE_TOTAL_BYTES = 2 * 1024 * 1024 * 1024  # 2 GiB release-wide staging bound (policy <= 1 GiB + v11 aggregate <= 1 GiB)


def _prior_stage_target_bounds(tpath: str, meta: Any) -> tuple[int, str]:
    """Validate canonical TUF target grammar, path-specific length bounds, and declared sha256 BEFORE reading bytes (PR #161 R4 H2, R5 L2)."""
    if not isinstance(tpath, str) or not _TUF.TARGET_PATH_RE.match(tpath):
        raise ReleasePipelineError(f"REFUSED: target path outside canonical TUF grammar: {tpath!r}")
    if not isinstance(meta, Mapping):
        raise ReleasePipelineError(f"REFUSED: targets.json entry {tpath!r} must be an object")
    raw_len = meta.get("length")
    hashes = meta.get("hashes")
    raw_sha = hashes.get("sha256") if isinstance(hashes, Mapping) else None
    if isinstance(raw_len, bool) or not isinstance(raw_len, int):
        raise ReleasePipelineError(f"REFUSED: targets.json entry {tpath!r} missing integer length")
    if not isinstance(raw_sha, str) or not _PRIOR_STAGE_SHA256_RE.match(raw_sha):
        raise ReleasePipelineError(f"REFUSED: targets.json entry {tpath!r} missing valid sha256 digest")

    m_blob = _TUF.CONTENT_BLOB_TARGET_RE.match(tpath)
    if m_blob is not None:
        if raw_len < 0 or raw_len > _TUF.MAX_V11_BLOB_BYTES:
            raise ReleasePipelineError(
                f"REFUSED: target blob {tpath!r} length {raw_len} outside [0, {_TUF.MAX_V11_BLOB_BYTES}]"
            )
        if not hmac.compare_digest(raw_sha, m_blob.group(1)):
            raise ReleasePipelineError(f"REFUSED: target blob {tpath!r} digest does not match path")
        return raw_len, raw_sha

    m_tree = _TUF.CONTENT_TREE_TARGET_RE.match(tpath)
    if m_tree is not None:
        if raw_len < 1 or raw_len > _TUF.MAX_V11_TREE_BYTES:
            raise ReleasePipelineError(
                f"REFUSED: target tree {tpath!r} length {raw_len} outside [1, {_TUF.MAX_V11_TREE_BYTES}]"
            )
        if not hmac.compare_digest(raw_sha, m_tree.group(1)):
            raise ReleasePipelineError(f"REFUSED: target tree {tpath!r} digest does not match path")
        return raw_len, raw_sha

    if tpath == "targets/policy-tree.tar":
        if raw_len < 1 or raw_len > _TUF.MAX_TARGET_BYTES:
            raise ReleasePipelineError(
                f"REFUSED: target {tpath!r} length {raw_len} outside [1, {_TUF.MAX_TARGET_BYTES}]"
            )
        return raw_len, raw_sha

    # Canonical goal file matched by _TUF.TARGET_PATH_RE (`targets/<host>.goal.json`, 1..128 host chars).
    if raw_len < 1 or raw_len > MAX_PRIOR_STAGE_METADATA_BYTES:
        raise ReleasePipelineError(
            f"REFUSED: target goal {tpath!r} length {raw_len} outside [1, {MAX_PRIOR_STAGE_METADATA_BYTES}]"
        )
    return raw_len, raw_sha


def _read_regular_rel_under_fd(
    root_fd: int,
    rel_parts: Sequence[str],
    *,
    max_bytes: int,
    label: str,
) -> bytes:
    """Read a regular non-symlink file strictly under `root_fd` using `O_NOFOLLOW | O_NONBLOCK` + `fstat` (PR #161 R3/R4 M3)."""
    if not rel_parts or any(not p or p in (".", "..") or "/" in p or "\\" in p or "\x00" in p for p in rel_parts):
        raise ReleasePipelineError(f"REFUSED: invalid relative path {rel_parts!r} for {label}")
    dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    file_flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    cur_fd = os.dup(root_fd)
    try:
        for part in rel_parts[:-1]:
            try:
                nxt_fd = os.open(part, dir_flags, dir_fd=cur_fd)
            except OSError as exc:
                raise ReleasePipelineError(
                    f"REFUSED: symlink or non-directory component {part!r} while reading {label}: {exc}"
                ) from exc
            os.close(cur_fd)
            cur_fd = nxt_fd
        try:
            ffd = os.open(rel_parts[-1], file_flags, dir_fd=cur_fd)
        except OSError as exc:
            raise ReleasePipelineError(f"REFUSED: cannot open regular non-symlink file {label}: {exc}") from exc
        try:
            st = os.fstat(ffd)
            if not stat.S_ISREG(st.st_mode):
                raise ReleasePipelineError(f"REFUSED: {label} is not a regular file (mode={oct(st.st_mode)})")
            if st.st_size > max_bytes:
                raise ReleasePipelineError(f"REFUSED: {label} size {st.st_size} exceeds {max_bytes} bytes")
            chunks: list[bytes] = []
            total = 0
            while True:
                buf = os.read(ffd, 65536)
                if not buf:
                    break
                total += len(buf)
                if total > max_bytes:
                    raise ReleasePipelineError(f"REFUSED: {label} exceeds {max_bytes} bytes")
                chunks.append(buf)
            return b"".join(chunks)
        finally:
            os.close(ffd)
    finally:
        os.close(cur_fd)


def _stream_copy_regular_rel_between_fds(
    src_root_fd: int,
    src_parts: Sequence[str],
    dst_root_fd: int,
    dst_parts: Sequence[str],
    *,
    expected_length: int,
    expected_sha256: str,
    label: str,
) -> int:
    """Stream a regular file directly between pinned no-follow dir-fds while verifying exact length and SHA-256 (PR #161 R4 H2/M3)."""
    if not src_parts or not dst_parts:
        raise ReleasePipelineError(f"REFUSED: empty path for {label}")
    for seq in (src_parts, dst_parts):
        if any(not p or p in (".", "..") or "/" in p or "\\" in p or "\x00" in p for p in seq):
            raise ReleasePipelineError(f"REFUSED: unsafe path {seq!r} for {label}")
    dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    src_file_flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    dst_file_flags = (
        os.O_WRONLY
        | os.O_CREAT
        | os.O_EXCL
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )

    s_dir = os.dup(src_root_fd)
    d_dir = os.dup(dst_root_fd)
    src_fd = -1
    dst_fd = -1
    try:
        for part in src_parts[:-1]:
            try:
                nxt = os.open(part, dir_flags, dir_fd=s_dir)
            except OSError as exc:
                raise ReleasePipelineError(f"REFUSED: source path component {part!r} for {label}: {exc}") from exc
            os.close(s_dir)
            s_dir = nxt
        try:
            src_fd = os.open(src_parts[-1], src_file_flags, dir_fd=s_dir)
        except OSError as exc:
            raise ReleasePipelineError(f"REFUSED: cannot open source regular file {label}: {exc}") from exc
        st = os.fstat(src_fd)
        if not stat.S_ISREG(st.st_mode):
            raise ReleasePipelineError(f"REFUSED: source {label} is not a regular file (mode={oct(st.st_mode)})")
        if st.st_size != expected_length:
            raise ReleasePipelineError(
                f"REFUSED: staged target {label} size {st.st_size} != declared {expected_length}"
            )

        for part in dst_parts[:-1]:
            try:
                os.mkdir(part, 0o755, dir_fd=d_dir)
            except FileExistsError:
                pass
            nxt = os.open(part, dir_flags, dir_fd=d_dir)
            os.close(d_dir)
            d_dir = nxt
        dst_fd = os.open(dst_parts[-1], dst_file_flags, 0o644, dir_fd=d_dir)
        hasher = hashlib.sha256()
        total = 0
        while True:
            buf = os.read(src_fd, 65536)
            if not buf:
                break
            total += len(buf)
            if total > expected_length:
                raise ReleasePipelineError(
                    f"REFUSED: staged target {label} exceeded declared length {expected_length} while streaming"
                )
            hasher.update(buf)
            view = memoryview(buf)
            written = 0
            while written < len(view):
                n = os.write(dst_fd, view[written:])
                if n <= 0:
                    raise ReleasePipelineError(f"REFUSED: short write staging {label}")
                written += n
        if total != expected_length:
            raise ReleasePipelineError(
                f"REFUSED: staged target {label} length {total} != declared {expected_length}"
            )
        if not hmac.compare_digest(hasher.hexdigest(), expected_sha256):
            raise ReleasePipelineError(f"REFUSED: staged target {label} sha256 mismatch")
        os.fchmod(dst_fd, 0o644)
        _TUF._durable_fsync_fd(dst_fd)
        return total
    finally:
        if src_fd >= 0:
            os.close(src_fd)
        if dst_fd >= 0:
            os.close(dst_fd)
        os.close(s_dir)
        os.close(d_dir)


def _assert_only_regular_files_under_fd(dir_fd: int, *, label: str) -> None:
    """Recursively verify EVERY entry under `dir_fd` is a regular file or real directory (ZERO symlinks/specials, PR #161 R3 M3)."""
    dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    for name in sorted(os.listdir(dir_fd)):
        try:
            st = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
        except OSError as exc:
            raise ReleasePipelineError(f"REFUSED: cannot lstat {name!r} inside {label}: {exc}") from exc
        if stat.S_ISLNK(st.st_mode):
            raise ReleasePipelineError(f"REFUSED: symlink {name!r} forbidden inside {label} (M3)")
        if stat.S_ISDIR(st.st_mode):
            sub_fd = os.open(name, dir_flags, dir_fd=dir_fd)
            try:
                _assert_only_regular_files_under_fd(sub_fd, label=f"{label}/{name}")
            finally:
                os.close(sub_fd)
        elif not stat.S_ISREG(st.st_mode):
            raise ReleasePipelineError(f"REFUSED: non-regular entry {name!r} forbidden inside {label} (M3)")


def _durable_fsync_tree_dirs_under_fd(dir_fd: int, *, label: str) -> None:
    """Durably flush EVERY descendant directory and `dir_fd` in strict bottom-up order under pinned `O_NOFOLLOW` descriptors (PR #161 R6 M2)."""
    dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    for name in sorted(os.listdir(dir_fd)):
        st = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
        if stat.S_ISDIR(st.st_mode):
            sub_fd = os.open(name, dir_flags, dir_fd=dir_fd)
            try:
                _durable_fsync_tree_dirs_under_fd(sub_fd, label=f"{label}/{name}")
            finally:
                os.close(sub_fd)
    try:
        _TUF._durable_fsync_fd(dir_fd)
    except OSError as exc:
        raise ReleasePipelineError(f"REFUSED: durable directory fsync failed for {label}: {exc}") from exc


def _rollback_published_prior_stage(
    parent_fd: int,
    *,
    leaf_name: str,
    tmp_stage_name: str,
    stage_dir: Path,
    tmp_stage_path: Path,
) -> list[str]:
    """Single rollback path after `os.rename(tmp_stage_name, leaf_name)` when post-rename durability fails (PR #161 R7 M1/L1).

    Deletes private contents ONLY after BOTH rename-back and parent directory fsync succeed.
    If either step cannot be confirmed, preserves the complete tree intact without unlinking and
    returns diagnostics naming the uncertain state and location. If both succeed and private cleanup
    encounters errors, returns those errors together with the residual private path.
    """
    notes: list[str] = []
    try:
        os.rename(leaf_name, tmp_stage_name, src_dir_fd=parent_fd, dst_dir_fd=parent_fd)
    except OSError as move_exc:
        notes.append(
            f"rename-back failed ({move_exc}); publication state of {stage_dir} is uncertain and tree preserved intact"
        )
        return notes
    try:
        _TUF._durable_fsync_fd(parent_fd)
    except OSError as rec_fsync_exc:
        notes.append(
            f"rollback parent fsync failed ({rec_fsync_exc}); rollback durability uncertain, "
            f"complete tree preserved at {tmp_stage_path} without deletion"
        )
        return notes
    cleanup_errs = _rmtree_dir_fd(parent_fd, tmp_stage_name)
    if cleanup_errs:
        notes.append(f"private cleanup incomplete at {tmp_stage_path}: {'; '.join(cleanup_errs)}")
    return notes


def stage_prior_release_nofollow(
    release_store_dir: Path,
    stage_dir: Path,
    *,
    max_total_bytes: int = MAX_PRIOR_STAGE_TOTAL_BYTES,
) -> dict[str, Any]:
    """Stream ONLY enumerated regular prior-release metadata, listed targets, and HWM under pinned `O_NOFOLLOW | O_NONBLOCK` descriptors (PR #161 R3-R6).

    Debits every metadata and root file from a shared `remaining_budget` BEFORE reading (capped at `MAX_PRIOR_STAGE_TOTAL_BYTES`),
    refuses empty target maps, applies canonical TUF target grammar and path-specific bounds, streams every target directly
    into a private sibling staging directory while hashing, flushes every modified descendant directory bottom-up up to the
    stage root before rename, and on post-rename parent-flush failure atomically moves the public name back to the private
    sibling before deleting (surfacing any recovery error) so the public namespace is never left partially dismantled.
    """
    if (
        isinstance(max_total_bytes, bool)
        or not isinstance(max_total_bytes, int)
        or max_total_bytes < 1
        or max_total_bytes > MAX_PRIOR_STAGE_TOTAL_BYTES
    ):
        raise ReleasePipelineError(
            f"REFUSED: invalid max_total_bytes {max_total_bytes!r} (must be in [1, {MAX_PRIOR_STAGE_TOTAL_BYTES}])"
        )
    dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    store_fd = _open_existing_dir_nofollow(release_store_dir, label="release-store")

    meta_files: list[tuple[tuple[str, ...], bytes]] = []
    target_plan: list[tuple[str, tuple[str, ...], int, str]] = []
    staged_paths: list[str] = []
    remaining_budget = max_total_bytes
    cur_fd = -1

    def _debit_meta_read(root_fd: int, rel_parts: Sequence[str], label: str) -> bytes:
        nonlocal remaining_budget
        cap = min(MAX_PRIOR_STAGE_METADATA_BYTES, remaining_budget)
        if cap <= 0:
            raise ReleasePipelineError(
                f"REFUSED: prior-release total staging budget ({max_total_bytes} bytes) exhausted before {label} (M2)"
            )
        data = _read_regular_rel_under_fd(root_fd, rel_parts, max_bytes=cap, label=label)
        remaining_budget -= len(data)
        if remaining_budget < 0:
            raise ReleasePipelineError(
                f"REFUSED: prior-release total staging budget ({max_total_bytes} bytes) exceeded at {label} (M2)"
            )
        return data

    try:
        hwm_bytes = _debit_meta_read(store_fd, ("hwm.json",), "release-store/hwm.json")
        meta_files.append((("hwm.json",), hwm_bytes))

        try:
            cur_fd = os.open("current", dir_flags, dir_fd=store_fd)
        except OSError as exc:
            raise ReleasePipelineError(
                f"REFUSED: release-store/current is missing or a symlink/non-directory: {exc}"
            ) from exc
        if not stat.S_ISDIR(os.fstat(cur_fd).st_mode):
            raise ReleasePipelineError("REFUSED: release-store/current is not a directory")

        # Refuse any stray symlink or special file anywhere under release-store/current BEFORE staging a single byte!
        _assert_only_regular_files_under_fd(cur_fd, label="release-store/current")

        for meta_name in ("timestamp.json", "snapshot.json", "targets.json"):
            meta_bytes = _debit_meta_read(cur_fd, (meta_name,), f"release-store/current/{meta_name}")
            meta_files.append((("current", meta_name), meta_bytes))
            if meta_name == "targets.json":
                targets_raw = meta_bytes

        for entry in sorted(os.listdir(cur_fd)):
            if _PRIOR_STAGE_ROOT_FILE_RE.match(entry):
                root_bytes = _debit_meta_read(cur_fd, (entry,), f"release-store/current/{entry}")
                meta_files.append((("current", entry), root_bytes))

        try:
            targets_doc = json.loads(targets_raw.decode("utf-8"))
        except Exception as exc:  # noqa: BLE001
            raise ReleasePipelineError(f"REFUSED: invalid release-store/current/targets.json: {exc}") from exc
        signed = targets_doc.get("signed") if isinstance(targets_doc, dict) else None
        targets_map = signed.get("targets") if isinstance(signed, dict) else None
        custom = signed.get("custom") if isinstance(signed, dict) else None
        if not isinstance(targets_map, dict) or not isinstance(custom, dict):
            raise ReleasePipelineError("REFUSED: release-store/current/targets.json missing signed.targets or signed.custom")
        if not targets_map:
            raise ReleasePipelineError("REFUSED: release-store/current/targets.json has empty signed.targets (M2)")

        prev_tendcf_rev = custom.get("tendcf_rev")
        prev_site_commit = custom.get("site_private_commit")
        prev_site_tree = custom.get("site_private_tree")
        for k, v in (
            ("tendcf_rev", prev_tendcf_rev),
            ("site_private_commit", prev_site_commit),
            ("site_private_tree", prev_site_tree),
        ):
            if not isinstance(v, str) or not _TUF.GIT_HASH_RE.match(v):
                raise ReleasePipelineError(f"REFUSED: release-store/current/targets.json invalid custom.{k}={v!r}")

        meta_total = sum(len(b) for _, b in meta_files)
        if meta_total > max_total_bytes:
            raise ReleasePipelineError(
                f"REFUSED: prior-release metadata bytes ({meta_total}) exceed release-wide cap ({max_total_bytes}) (M2)"
            )
        declared_total = meta_total
        for tpath, meta in sorted(targets_map.items()):
            decl_len, decl_sha = _prior_stage_target_bounds(tpath, meta)
            declared_total += decl_len
            if declared_total > max_total_bytes:
                raise ReleasePipelineError(
                    f"REFUSED: prior-release staged bytes ({declared_total}) exceed release-wide cap ({max_total_bytes})"
                )
            target_plan.append((tpath, tuple(tpath.split("/")), decl_len, decl_sha))

        parent_fd, leaf_name = _open_verified_parent_dir_fd(stage_dir, flush_existing_ancestors=True)
        tmp_stage_name = f".prior-stage-{secrets.token_hex(12)}"
        tmp_stage_path = stage_dir.parent / tmp_stage_name
        stage_created = False
        published_leaf = False
        try:
            os.mkdir(tmp_stage_name, 0o700, dir_fd=parent_fd)
            stage_created = True
            for rel_parts, data in meta_files:
                _atomic_write_rel_nofollow(
                    tmp_stage_path,
                    rel_parts,
                    data,
                    mode=0o644,
                    label=f"prior-release-stage/{'/'.join(rel_parts)}",
                )
                staged_paths.append("/".join(rel_parts))
            tmp_stage_fd = os.open(tmp_stage_name, dir_flags, dir_fd=parent_fd)
            try:
                copied_total = meta_total
                for tpath, parts, decl_len, decl_sha in target_plan:
                    copied_total += _stream_copy_regular_rel_between_fds(
                        cur_fd,
                        parts,
                        tmp_stage_fd,
                        ("current", *parts),
                        expected_length=decl_len,
                        expected_sha256=decl_sha,
                        label=tpath,
                    )
                    if copied_total > max_total_bytes:
                        raise ReleasePipelineError(
                            f"REFUSED: prior-release streamed bytes ({copied_total}) exceeded cap ({max_total_bytes})"
                        )
                    staged_paths.append(f"current/{tpath}")
                os.fchmod(tmp_stage_fd, 0o755)
                # R6 M2: Flush EVERY modified descendant directory bottom-up (current/targets/blobs, current/targets,
                # current, and stage root) BEFORE exposing stage_dir via rename!
                _durable_fsync_tree_dirs_under_fd(tmp_stage_fd, label=f"prior-release-stage({tmp_stage_name})")
            finally:
                os.close(tmp_stage_fd)

            try:
                st_leaf = os.stat(leaf_name, dir_fd=parent_fd, follow_symlinks=False)
            except FileNotFoundError:
                pass
            else:
                if stat.S_ISLNK(st_leaf.st_mode) or not stat.S_ISDIR(st_leaf.st_mode):
                    raise ReleasePipelineError(f"REFUSED: stage destination is a symlink or non-directory: {stage_dir}")
                os.rmdir(leaf_name, dir_fd=parent_fd)
            os.rename(tmp_stage_name, leaf_name, src_dir_fd=parent_fd, dst_dir_fd=parent_fd)
            stage_created = False
            published_leaf = True
            try:
                _TUF._durable_fsync_fd(parent_fd)
            except OSError as fsync_exc:
                # PR #161 R7 M1/L1: single rollback path — delete private contents ONLY after both
                # rename-back and parent fsync succeed; surface uncertain state or residual private path.
                published_leaf = False
                stage_created = False
                recovery_errs = _rollback_published_prior_stage(
                    parent_fd,
                    leaf_name=leaf_name,
                    tmp_stage_name=tmp_stage_name,
                    stage_dir=stage_dir,
                    tmp_stage_path=tmp_stage_path,
                )
                detail = f"; recovery note: {'; '.join(recovery_errs)}" if recovery_errs else ""
                raise ReleasePipelineError(
                    f"REFUSED: durable directory fsync failed after publishing prior-release stage {stage_dir}: "
                    f"{fsync_exc}{detail}"
                ) from fsync_exc
            published_leaf = False
        except BaseException as exc:
            recovery_notes: list[str] = []
            if stage_created:
                stage_created = False
                cleanup_errs = _rmtree_dir_fd(parent_fd, tmp_stage_name)
                if cleanup_errs:
                    recovery_notes.append(
                        f"private cleanup incomplete at {tmp_stage_path}: {'; '.join(cleanup_errs)}"
                    )
            elif published_leaf:
                published_leaf = False
                recovery_notes.extend(
                    _rollback_published_prior_stage(
                        parent_fd,
                        leaf_name=leaf_name,
                        tmp_stage_name=tmp_stage_name,
                        stage_dir=stage_dir,
                        tmp_stage_path=tmp_stage_path,
                    )
                )
            if recovery_notes:
                note_text = f"recovery note: {'; '.join(recovery_notes)}"
                if isinstance(exc, ReleasePipelineError) and note_text not in str(exc):
                    exc.args = (f"{exc}; {note_text}", *exc.args[1:])
                if hasattr(exc, "add_note"):
                    exc.add_note(note_text)
            raise
        finally:
            os.close(parent_fd)
    finally:
        if cur_fd >= 0:
            os.close(cur_fd)
        os.close(store_fd)

    return {
        "prev_tendcf_rev": prev_tendcf_rev,
        "prev_site_commit": prev_site_commit,
        "prev_site_tree": prev_site_tree,
        "staged_files": staged_paths,
    }


def carry_forward_pin_only_job_a(
    *,
    previous_release_dir: Path,
    trusted_tuf_root_path: Path,
    previous_hwm_path: Path,
    site_lock_path: Path,
    output_dir: Path,
    site_repo: str,
    head_commit: str,
    head_tree: str,
    job_a_run_id: str,
    now: datetime.datetime | None = None,
) -> dict[str, Any]:
    """Emit Job A artifacts + manifest for a pin-only `tendcf` tools/schema bump by carrying forward authenticated prior release targets byte-for-byte (PR #161 H1)."""
    if not site_repo.startswith("https://"):
        raise ReleasePipelineError(f"REFUSED: --site-repo must be an https:// URL (got {site_repo!r})")
    if not _TUF.GIT_HASH_RE.match(head_commit) or not _TUF.GIT_HASH_RE.match(head_tree):
        raise ReleasePipelineError("REFUSED: --head-commit and --head-tree must be valid git hashes")
    if not _TUF.RUN_ID_RE.match(job_a_run_id):
        raise ReleasePipelineError(f"REFUSED: invalid --job-a-run-id {job_a_run_id!r}")

    site_lock_doc, _, site_lock_sha256 = load_site_lock_plugin_free(site_lock_path)
    tendcf_in = site_lock_doc["inputs"]["tendcf"]
    try:
        trusted_root_bytes = _TUF.read_regular_file_nofollow(
            trusted_tuf_root_path, max_bytes=MAX_FILE_BYTES, label="trusted TUF root.json"
        )
    except _TUF.TufReleaseError as exc:
        raise ReleasePipelineError(str(exc)) from exc
    prev_hwm = _TUF.load_high_water_mark(previous_hwm_path)
    if prev_hwm is None:
        raise ReleasePipelineError(f"REFUSED: missing durable HWM at {previous_hwm_path}")

    baseline = load_authenticated_previous_release(
        previous_release_dir,
        trusted_tuf_root_bytes=trusted_root_bytes,
        previous_release_version=prev_hwm.targets_version,
        previous_hwm=prev_hwm,
        now=now,
    )
    assert baseline.verified_release is not None
    artifacts_meta: dict[str, dict[str, Any]] = {}
    for tpath in sorted(baseline.verified_release.targets.targets.keys()):
        data = baseline.verified_release.target_bytes.get(tpath)
        if data is None:
            raise ReleasePipelineError(f"REFUSED: authenticated prior release missing target bytes for {tpath!r}")
        _atomic_write_rel_nofollow(
            output_dir,
            tuple(tpath.split("/")),
            data,
            mode=0o644,
            label=f"carry-forward {tpath}",
        )
        artifacts_meta[tpath] = {
            "length": len(data),
            "sha256": _TUF.sha256_prefixed(data),
        }

    manifest = {
        "schema_version": 1,
        "artifact_kind": "job-a-manifest",
        "site_repo": site_repo,
        "head_commit": head_commit,
        "head_tree": head_tree,
        "job_a_run_id": job_a_run_id,
        "site_lock_sha256": site_lock_sha256,
        "tendcf_rev": tendcf_in["rev"],
        "tendcf_tree": tendcf_in["tree"],
        "artifacts": artifacts_meta,
    }
    _atomic_write_rel_nofollow(
        output_dir,
        ("job-a-manifest.json",),
        _TUF.jcs_bytes(manifest),
        mode=0o644,
        label="carry-forward job-a-manifest.json",
    )
    return manifest


# ---------------------------------------------------------------------------
# Gate 1 + Pre-Job-A Hold Check (`preflight`)
# ---------------------------------------------------------------------------


@dataclasses.dataclass(frozen=True)
class PreflightResult:
    ok: bool
    hold_triggers: tuple[str, ...]
    added_inputs: tuple[str, ...]
    changed_urls: tuple[tuple[str, str], ...]
    trust_root_changed: bool
    trust_root_head_sha256: str | None
    without_ai_lowered_to: str | None
    plugin_set_changed: bool
    workflow_or_signer_change_sha256: str | None
    derived_plugin_set: Mapping[str, Any]
    plugin_set_sha256: str
    verified_git_pins: tuple[str, ...]
    non_descendant_pins: tuple[tuple[str, str, str], ...]
    tools_changed: bool
    ceremony_marker_id: str | None


def run_job_b_prime_preflight(
    *,
    site_repo: str,
    head_commit: str,
    base_trust_root_path: Path,
    head_trust_root_path: Path | None,
    base_site_lock_path: Path | None,
    head_site_lock_path: Path,
    base_plugins_toml_path: Path | None = None,
    head_plugins_toml_path: Path | None = None,
    base_site_root: Path | None = None,
    head_site_root: Path | None = None,
    pin_repos: Mapping[str, Path] | None = None,
    recipe_entrypoints: Mapping[str, str] | None = None,
    ceremony_marker_path: Path | None = None,
    now: datetime.datetime | None = None,
) -> PreflightResult:
    """Plugin-free Job B' preflight: Gate 1 trust-root + Git pin verification (`H1`, `H8`) + Job A hold (`H4`, `H6`, `H7`)."""
    base_tr, base_tr_raw = load_trust_root_plugin_free(base_trust_root_path)
    head_lock, _, _ = load_site_lock_plugin_free(head_site_lock_path)
    base_lock = load_site_lock_plugin_free(base_site_lock_path)[0] if (base_site_lock_path and base_site_lock_path.exists()) else None

    # 1. Gate 1 hard refusal (NEVER held for marker): tendcf pin MUST match protected-base trust root.
    head_tendcf = head_lock["inputs"]["tendcf"]
    if head_tendcf["url"] != base_tr["tendcf"]["url"]:
        raise ReleasePipelineError(
            f"REFUSED: Gate 1 tendcf url {head_tendcf['url']!r} != protected-base trust root "
            f"{base_tr['tendcf']['url']!r} (a ceremony marker never admits a tendcf fork)"
        )
    if head_tendcf["ref"] not in base_tr["tendcf"]["branches"]:
        raise ReleasePipelineError(
            f"REFUSED: Gate 1 tendcf ref {head_tendcf['ref']!r} not in protected-base trust root branches "
            f"{base_tr['tendcf']['branches']!r}"
        )

    # 2. Gate 1 independent Git URL, commit, tree, and protected-branch ancestry verification (`H1`, `H8`).
    if pin_repos is None:
        raise ReleasePipelineError(
            "REFUSED: Gate 1 preflight requires verified --pin-repo NAME=DIR mappings for every site.lock input"
        )
    pin_check = verify_site_lock_git_pins(head_lock, pin_repos=pin_repos, previous_lock=base_lock)

    # 3. Trust-root change detection (and hard refusal if combined with moving tendcf pin!).
    trust_root_changed = False
    trust_root_head_sha: str | None = None
    without_ai_lowered_to: str | None = None
    if head_trust_root_path is not None and head_trust_root_path.exists():
        head_tr, head_tr_raw = load_trust_root_plugin_free(head_trust_root_path)
        if head_tr_raw != base_tr_raw:
            trust_root_changed = True
            trust_root_head_sha = _TUF.sha256_prefixed(head_tr_raw)
            base_wai = WITHOUT_AI_STRICTNESS[base_tr["external_import"]["without_ai"]]
            head_wai = WITHOUT_AI_STRICTNESS[head_tr["external_import"]["without_ai"]]
            if head_wai < base_wai:
                without_ai_lowered_to = head_tr["external_import"]["without_ai"]
    elif head_trust_root_path is not None and not head_trust_root_path.exists():
        trust_root_changed = True
        trust_root_head_sha = "absent"

    if trust_root_changed and base_lock is not None:
        base_tendcf = base_lock["inputs"]["tendcf"]
        if (head_tendcf["rev"], head_tendcf["tree"]) != (base_tendcf["rev"], base_tendcf["tree"]):
            raise ReleasePipelineError(
                "REFUSED: Gate 1 forbids changing site-trust-root.json and moving the tendcf pin "
                "in the same pull request (change-process.md §2 rule 6)"
            )

    # 4. Added inputs & changed URLs vs base site.lock.
    added_inputs: list[str] = []
    changed_urls: list[tuple[str, str]] = []
    if base_lock is not None:
        base_inputs = base_lock["inputs"]
        for name, entry in sorted(head_lock["inputs"].items()):
            if name not in base_inputs:
                added_inputs.append(name)
            elif entry["url"] != base_inputs[name]["url"]:
                changed_urls.append((name, entry["url"]))

    # 5. Plugin-free canonical plugins.toml + keyring digest derivation (`H7`, `M2`) & workflow/signer diff (`H4`).
    _, base_pset_sha = derive_plugin_set_plugin_free(base_plugins_toml_path, site_root=base_site_root)
    head_pset, head_pset_sha = derive_plugin_set_plugin_free(head_plugins_toml_path, site_root=head_site_root)
    plugin_set_changed = head_pset_sha != base_pset_sha
    workflow_change_sha = classify_site_diff_plugin_free(base_site_root, head_site_root, site_repo=site_repo)

    # 6. Compile-side static scan hold for EVERY executable foreign input tree BEFORE Job A compiles (`H4`, `H5`, `H7`, `H8`, `plugin-layout.md` §4 D-b 2.4).
    allowed_foreign_pf = set(head_lock["inputs"].keys()) - {"tendcf"}
    merged_ep = load_recipe_entrypoints_plugin_free(
        head_site_root, overrides=recipe_entrypoints, allowed_input_names=allowed_foreign_pf
    )
    failed_foreign_scans: list[tuple[str, str]] = []
    for tree, names, _ep, scan_status, _ in _dedupe_executable_foreign_trees(
        head_lock, pin_repos=pin_repos, recipe_entrypoints=merged_ep
    ):
        if scan_status != "pass":
            for name in names:
                failed_foreign_scans.append((name, tree))

    hold_triggers: list[str] = []
    if added_inputs:
        hold_triggers.append(f"added_inputs={added_inputs}")
    if changed_urls:
        hold_triggers.append(f"changed_urls={[n for n, _ in changed_urls]}")
    if trust_root_changed:
        hold_triggers.append("trust_root_changed")
    if without_ai_lowered_to is not None:
        hold_triggers.append(f"without_ai_lowered_to={without_ai_lowered_to}")
    if plugin_set_changed:
        hold_triggers.append("plugin_set_changed")
    if workflow_change_sha is not None:
        hold_triggers.append("workflow_or_signer_change")
    if failed_foreign_scans:
        hold_triggers.append(f"failed_foreign_static_scan={[n for n, _ in failed_foreign_scans]}")

    marker_id: str | None = None
    if hold_triggers:
        if ceremony_marker_path is None:
            raise ReleasePipelineError(
                "REFUSED: Job A HELD — privileged preflight change(s) require an external Gate 5 ceremony marker "
                f"before throwaway Job A may compile: {', '.join(hold_triggers)}"
            )
        cm = verify_ceremony_marker_plugin_free(
            ceremony_marker_path,
            base_trust_root=base_tr,
            expected_site_repo=site_repo,
            expected_head_commit=head_commit,
            now=now,
        )
        admits = cm["admits"]
        if added_inputs:
            admitted_added = set(admits.get("added_inputs", ()))
            missing_added = [n for n in added_inputs if n not in admitted_added]
            if missing_added:
                raise ReleasePipelineError(
                    f"REFUSED: ceremony marker {cm['marker_id']!r} does not admit added_inputs {missing_added!r}"
                )
        if changed_urls:
            admitted_urls = {
                (e["input"], e["url"]) for e in admits.get("changed_urls", ()) if isinstance(e, dict)
            }
            missing_urls = [pair for pair in changed_urls if pair not in admitted_urls]
            if missing_urls:
                raise ReleasePipelineError(
                    f"REFUSED: ceremony marker {cm['marker_id']!r} does not admit changed_urls {missing_urls!r}"
                )
        if trust_root_changed and admits.get("trust_root_change_sha256") != trust_root_head_sha:
            raise ReleasePipelineError(
                f"REFUSED: ceremony marker {cm['marker_id']!r} trust_root_change_sha256 mismatch"
            )
        if without_ai_lowered_to is not None and admits.get("without_ai_lowered_to") != without_ai_lowered_to:
            raise ReleasePipelineError(
                f"REFUSED: ceremony marker {cm['marker_id']!r} does not admit without_ai_lowered_to={without_ai_lowered_to!r}"
            )
        if plugin_set_changed and admits.get("plugin_set_sha256") != head_pset_sha:
            raise ReleasePipelineError(
                f"REFUSED: ceremony marker {cm['marker_id']!r} plugin_set_sha256 mismatch "
                f"(expected {head_pset_sha})"
            )
        if workflow_change_sha is not None and admits.get("workflow_or_signer_change_sha256") != workflow_change_sha:
            raise ReleasePipelineError(
                f"REFUSED: ceremony marker {cm['marker_id']!r} workflow_or_signer_change_sha256 mismatch "
                f"(expected {workflow_change_sha})"
            )
        if failed_foreign_scans:
            admitted_failed_trees = {
                e.get("tree")
                for e in admits.get("recipe_overrides", ())
                if isinstance(e, dict)
                and e.get("static_scan_status") == "fail"
                and isinstance(e.get("reason"), str)
                and bool(e["reason"].strip())
                and "\n" not in e["reason"]
                and "\r" not in e["reason"]
            }
            missing_scans = [(n, t) for n, t in failed_foreign_scans if t not in admitted_failed_trees]
            if missing_scans:
                raise ReleasePipelineError(
                    f"REFUSED: ceremony marker {cm['marker_id']!r} does not admit failed foreign static scan "
                    f"for {missing_scans!r} (H5)"
                )
        marker_id = str(cm["marker_id"])

    return PreflightResult(
        ok=True,
        hold_triggers=tuple(hold_triggers),
        added_inputs=tuple(added_inputs),
        changed_urls=tuple(changed_urls),
        trust_root_changed=trust_root_changed,
        trust_root_head_sha256=trust_root_head_sha,
        without_ai_lowered_to=without_ai_lowered_to,
        plugin_set_changed=plugin_set_changed,
        workflow_or_signer_change_sha256=workflow_change_sha,
        derived_plugin_set=head_pset,
        plugin_set_sha256=head_pset_sha,
        verified_git_pins=pin_check.verified_inputs,
        non_descendant_pins=pin_check.non_descendant_pins,
        tools_changed=pin_check.tools_changed,
        ceremony_marker_id=marker_id,
    )


# ---------------------------------------------------------------------------
# Authenticated Prior Release Baseline Loader & Pre-Execution Gate-Tools Resolver (C1, H5, H6)
# ---------------------------------------------------------------------------


@dataclasses.dataclass(frozen=True)
class AuthenticatedBaseline:
    version: int
    goals: Mapping[str, dict[str, Any]]
    policy_sha256: str | None
    gate_tools_tendcf_rev: str | None
    gate_tools_tendcf_tree: str | None
    verified_release: _TUF.VerifiedRelease | None


def load_authenticated_previous_release(
    previous_release_dir: Path | None,
    *,
    trusted_tuf_root_bytes: bytes,
    previous_release_version: int,
    previous_hwm: _TUF.HighWaterMarkState | None,
    root_updates: Sequence[bytes] = (),
    now: datetime.datetime | None = None,
) -> AuthenticatedBaseline:
    """Authenticate prior release via TUF bound to durable HWM & consume verified bytes in memory (`H5`, `H6`).

    Uses `allow_expired_online_metadata=True` strictly with mandatory `previous_hwm` so the
    publisher can advance after >6h idle stretches without relaxing client expiry or weakening
    root expiry, signatures, HWM metadata digests, or target hashes.
    """
    if previous_release_version == 0:
        if previous_release_dir is not None:
            raise ReleasePipelineError(
                "REFUSED: --previous-release-dir cannot be combined with --previous-release-version 0"
            )
        if previous_hwm is not None:
            raise ReleasePipelineError(
                "REFUSED: --previous-hwm cannot be combined with --previous-release-version 0"
            )
        return AuthenticatedBaseline(
            version=0,
            goals={},
            policy_sha256=None,
            gate_tools_tendcf_rev=None,
            gate_tools_tendcf_tree=None,
            verified_release=None,
        )
    if previous_release_dir is None:
        raise ReleasePipelineError(
            f"REFUSED: previous_release_version={previous_release_version} requires --previous-release-dir"
        )
    if previous_hwm is None:
        raise ReleasePipelineError(
            f"REFUSED: previous_release_version={previous_release_version} requires durable --previous-hwm "
            "binding the prior release's exact metadata digests (H5)"
        )
    if previous_hwm.targets_version != previous_release_version:
        raise ReleasePipelineError(
            f"REFUSED: previous_hwm.targets_version ({previous_hwm.targets_version}) != "
            f"previous_release_version ({previous_release_version})"
        )
    try:
        ts_b = _TUF.read_file_in_dir_nofollow(
            previous_release_dir, ("timestamp.json",), max_bytes=MAX_FILE_BYTES, label="previous timestamp.json"
        )
        snap_b = _TUF.read_file_in_dir_nofollow(
            previous_release_dir, ("snapshot.json",), max_bytes=MAX_FILE_BYTES, label="previous snapshot.json"
        )
        tgt_b = _TUF.read_file_in_dir_nofollow(
            previous_release_dir, ("targets.json",), max_bytes=MAX_FILE_BYTES, label="previous targets.json"
        )
        prev_verified = _TUF.verify_tuf_release(
            trusted_root_bytes=trusted_tuf_root_bytes,
            timestamp_bytes=ts_b,
            snapshot_bytes=snap_b,
            targets_bytes=tgt_b,
            release_dir=previous_release_dir,
            root_updates=root_updates,
            high_water_mark=previous_hwm,
            allow_expired_online_metadata=True,
            return_target_bytes=True,
            now=now,
        )
    except _TUF.TufReleaseError as exc:
        raise ReleasePipelineError(
            f"REFUSED: authenticated prior release baseline failed TUF/HWM verification: {exc}"
        ) from exc

    if prev_verified.targets.version != previous_release_version:
        raise ReleasePipelineError(
            f"REFUSED: authenticated prior release version ({prev_verified.targets.version}) != "
            f"expected previous_release_version ({previous_release_version})"
        )

    # H5: Consume ONLY the exact in-memory bytes just verified by verify_tuf_release (zero second disk read!).
    prev_goals: dict[str, dict[str, Any]] = {}
    prev_policy_sha: str | None = None
    for tpath in sorted(prev_verified.targets.targets.keys()):
        data = prev_verified.target_bytes.get(tpath)
        if data is None:
            raise ReleasePipelineError(f"REFUSED: verified prior release missing in-memory bytes for {tpath!r}")
        if tpath == "targets/policy-tree.tar":
            prev_policy_sha = _TUF.sha256_prefixed(data)
        elif tpath.endswith(".goal.json"):
            prev_goals[tpath] = _TUF.parse_canonical_json_bytes(data, label=f"authenticated prior {tpath}")

    return AuthenticatedBaseline(
        version=prev_verified.targets.version,
        goals=prev_goals,
        policy_sha256=prev_policy_sha,
        gate_tools_tendcf_rev=str(prev_verified.targets.custom["tendcf_rev"]),
        gate_tools_tendcf_tree=str(prev_verified.targets.custom["tendcf_tree"]),
        verified_release=prev_verified,
    )


def resolve_authenticated_gate_tools(
    *,
    site_repo: str,
    head_commit: str,
    base_trust_root_path: Path,
    trusted_tuf_root_path: Path,
    previous_release_dir: Path | None,
    previous_hwm_path: Path | None,
    first_release_bootstrap_path: Path | None,
    pin_repos: Mapping[str, Path],
    expected_bootstrap_run_id: str | None = None,
    now: datetime.datetime | None = None,
) -> dict[str, Any]:
    """Authenticate release-store state BEFORE checking out or running selected `gate-tools` (C1)."""
    base_tr, _ = load_trust_root_plugin_free(base_trust_root_path)
    try:
        trusted_root_bytes = _TUF.read_regular_file_nofollow(
            trusted_tuf_root_path, max_bytes=MAX_FILE_BYTES, label="trusted TUF root.json"
        )
    except _TUF.TufReleaseError as exc:
        raise ReleasePipelineError(str(exc)) from exc

    has_prev = previous_release_dir is not None and (previous_release_dir / "targets.json").exists()
    if has_prev:
        assert previous_release_dir is not None
        if previous_hwm_path is None:
            raise ReleasePipelineError(
                "REFUSED: resolve-gate-tools requires --previous-hwm when a prior release exists"
            )
        prev_hwm = _TUF.load_high_water_mark(previous_hwm_path)
        if prev_hwm is None:
            raise ReleasePipelineError(f"REFUSED: missing durable HWM at {previous_hwm_path}")
        baseline = load_authenticated_previous_release(
            previous_release_dir,
            trusted_tuf_root_bytes=trusted_root_bytes,
            previous_release_version=prev_hwm.targets_version,
            previous_hwm=prev_hwm,
            now=now,
        )
        assert baseline.gate_tools_tendcf_rev is not None and baseline.gate_tools_tendcf_tree is not None
        assert baseline.verified_release is not None
        # Verify the authenticated prior release's tendcf rev/tree against ANY explicitly allowed branch (M4)!
        if "tendcf" not in pin_repos:
            raise ReleasePipelineError("REFUSED: resolve-gate-tools requires --pin-repo tendcf=<git-dir>")
        branch_ok = False
        last_err: Exception | None = None
        for allowed_branch in base_tr["tendcf"]["branches"]:
            try:
                _verify_single_git_pin(
                    pin_repos["tendcf"],
                    name=f"tendcf (authenticated prior release, branch {allowed_branch})",
                    url=base_tr["tendcf"]["url"],
                    ref=allowed_branch,
                    rev=baseline.gate_tools_tendcf_rev,
                    tree=baseline.gate_tools_tendcf_tree,
                    branch_only=True,
                )
                branch_ok = True
                break
            except ReleasePipelineError as exc:
                last_err = exc
        if not branch_ok:
            raise ReleasePipelineError(
                f"REFUSED: authenticated prior release tendcf rev {baseline.gate_tools_tendcf_rev} "
                f"did not match any allowed protected branch in {base_tr['tendcf']['branches']!r}: {last_err}"
            )
        prev_custom = baseline.verified_release.targets.custom
        return {
            "ok": True,
            "previous_release_version": baseline.version,
            "gate_tools_tendcf_rev": baseline.gate_tools_tendcf_rev,
            "gate_tools_tendcf_tree": baseline.gate_tools_tendcf_tree,
            "previous_site_private_commit": str(prev_custom["site_private_commit"]),
            "previous_site_private_tree": str(prev_custom["site_private_tree"]),
            "source": "authenticated-tuf-release",
        }

    # First release (v0): authenticate signed first-release-bootstrap.json + real tendcf mirror!
    if first_release_bootstrap_path is None:
        raise ReleasePipelineError(
            "REFUSED: no prior release found; resolve-gate-tools requires signed --first-release-bootstrap"
        )
    bs = verify_first_release_bootstrap_plugin_free(
        first_release_bootstrap_path,
        base_trust_root=base_tr,
        expected_site_repo=site_repo,
        expected_head_commit=head_commit,
        expected_job_b_prime_run_id=expected_bootstrap_run_id,
        pin_repos=pin_repos,
        now=now,
    )
    return {
        "ok": True,
        "previous_release_version": 0,
        "gate_tools_tendcf_rev": bs["resolved_tendcf_rev"],
        "gate_tools_tendcf_tree": bs["resolved_tendcf_tree"],
        "source": "authenticated-first-release-bootstrap",
    }


# ---------------------------------------------------------------------------
# Plugin-Free Gates 3, 4, and 5 (shared by Job B' and Job B!)
# ---------------------------------------------------------------------------


@dataclasses.dataclass(frozen=True)
class GateEvaluationResult:
    manifest: Mapping[str, Any]
    manifest_sha256: str
    artifacts: Mapping[str, bytes]
    derived_plugin_set: Mapping[str, Any]
    plugin_set_sha256: str
    preview_doc: Mapping[str, Any]
    preview_bytes: bytes
    preview_sha256: str
    privileged_hunks_present: bool
    ceremony_marker_id: str | None
    previous_verified_release: _TUF.VerifiedRelease | None


def _iter_decoded_json_strings(obj: Any, prefix: str = "$") -> list[tuple[str, str]]:
    """Recursively collect decoded JSON keys and string values with strictly redacted structural paths (M1).

    Never interpolates arbitrary map key names into the diagnostic path so a leaked private value
    appearing in a map key cannot be echoed in refusal messages.
    """
    results: list[tuple[str, str]] = []
    if isinstance(obj, str):
        results.append((prefix, obj))
    elif isinstance(obj, dict):
        for idx, (k, v) in enumerate(sorted(obj.items())):
            results.append((f"{prefix}.key[{idx}]", k))
            results.extend(_iter_decoded_json_strings(v, f"{prefix}.val[{idx}]"))
    elif isinstance(obj, list):
        for i, item in enumerate(obj):
            results.extend(_iter_decoded_json_strings(item, f"{prefix}[{i}]"))
    return results


def _verify_migration_semantic_equivalence(
    prev_goal: Mapping[str, Any],
    new_goal: Mapping[str, Any],
    new_proj_bytes: bytes,
    tpath: str,
) -> None:
    """Prove a schema-version migration carries ZERO semantic change beyond schema_version (H7)."""
    if prev_goal.get("host") != new_goal.get("host"):
        raise ReleasePipelineError(f"REFUSED: Gate 5 migration changed host key on {tpath}")
    prev_domains = prev_goal.get("domains")
    new_domains = new_goal.get("domains")
    if prev_domains != new_domains:
        raise ReleasePipelineError(
            f"REFUSED: Gate 5 migration release alters semantic domain/entry content on {tpath} "
            "(schema migration must carry zero semantic changes)"
        )
    try:
        prev_sv = prev_goal.get("schema_version")
        if isinstance(prev_sv, int) and not isinstance(prev_sv, bool) and prev_sv >= 11:
            v11s4 = _get_v11_stage4()
            p_blobs, p_trees = v11s4._collect_goal_v11_refs(prev_goal)
            if p_blobs or p_trees:
                sb, st = _build_dry_run_v11_staged_maps(p_blobs, p_trees)
                prev_projected = _PROJECTOR.project(
                    prev_goal,
                    staged_blobs=sb,
                    staged_trees=st,
                    staged_root=_V11_DRY_RUN_STAGED_ROOT,
                )
            else:
                prev_projected = _PROJECTOR.project(prev_goal)
        else:
            prev_projected = _PROJECTOR.project(prev_goal)
        prev_proj_bytes = (
            bytes(prev_projected) if isinstance(prev_projected, (bytes, bytearray)) else _TUF.jcs_bytes(prev_projected)
        )
    except Exception as exc:  # noqa: BLE001
        raise ReleasePipelineError(f"REFUSED: Gate 5 migration projector check failed on prior {tpath}: {exc}") from exc
    if not hmac.compare_digest(prev_proj_bytes, new_proj_bytes):
        raise ReleasePipelineError(
            f"REFUSED: Gate 5 migration release alters projected host_specific output on {tpath}"
        )


def _validate_host_v11_facts(
    raw_facts: Any,
) -> tuple[dict[str, dict[str, Any]] | None, str | None]:
    """Validate optional per-host v11 account & protected-path facts for Gate 5 (PR #161 R2 H3).

    Expected shape:
      `{host_key_or_target_path: {"user_homes": {owner: {"home": abs_pw_dir, "uid": int}, ...}, "extra_state_dirs": [abs_path, ...]}}`
    Carrying each account's trusted `uid` alongside `home` allows Gate 5 to enforce the exact same
    non-system UID floor (`uid >= 501` on Darwin `launchd`, matching `v11_contract.py:412,427`) while
    still retaining ALL accounts (including low-UID/system accounts) for pairwise home overlap checks.
    Returns `(canonical_facts, canonical_sha256)` bound into `preview_doc` across Job B' and Job B.
    When `raw_facts is None`, returns `(None, None)` and Gate 5 conservatively fails closed to `"privileged"`.
    """
    if raw_facts is None:
        return None, None
    if not isinstance(raw_facts, Mapping):
        raise ReleasePipelineError("REFUSED: host_v11_facts must be a JSON object mapping host -> facts")
    v11c = _get_v11_contract()
    canonical: dict[str, dict[str, Any]] = {}
    for host_id, entry in sorted(raw_facts.items()):
        if not isinstance(host_id, str) or not host_id:
            raise ReleasePipelineError("REFUSED: host_v11_facts keys must be non-empty strings")
        if not isinstance(entry, Mapping) or set(entry.keys()) != {"user_homes", "extra_state_dirs"}:
            raise ReleasePipelineError(
                f"REFUSED: host_v11_facts[{host_id!r}] must have exact keys 'user_homes' and 'extra_state_dirs'"
            )
        raw_homes = entry["user_homes"]
        raw_extra = entry["extra_state_dirs"]
        if not isinstance(raw_homes, Mapping):
            raise ReleasePipelineError(f"REFUSED: host_v11_facts[{host_id!r}].user_homes must be an object")
        homes_clean: dict[str, dict[str, Any]] = {}
        for uname, uinfo in sorted(raw_homes.items()):
            if not isinstance(uname, str) or not uname:
                raise ReleasePipelineError(
                    f"REFUSED: host_v11_facts[{host_id!r}].user_homes contains invalid username {uname!r}"
                )
            if not isinstance(uinfo, Mapping) or set(uinfo.keys()) != {"home", "uid"}:
                raise ReleasePipelineError(
                    f"REFUSED: host_v11_facts[{host_id!r}].user_homes[{uname!r}] must have exact keys 'home' and 'uid'"
                )
            hdir = uinfo["home"]
            uid = uinfo["uid"]
            if not isinstance(hdir, str) or not hdir.startswith("/") or "\x00" in hdir:
                raise ReleasePipelineError(
                    f"REFUSED: host_v11_facts[{host_id!r}].user_homes[{uname!r}].home invalid"
                )
            if isinstance(uid, bool) or not isinstance(uid, int) or uid < 0 or uid > 0xFFFFFFFF:
                raise ReleasePipelineError(
                    f"REFUSED: host_v11_facts[{host_id!r}].user_homes[{uname!r}].uid must be a non-negative 32-bit int"
                )
            homes_clean[uname] = {"home": hdir, "uid": uid}
        if not isinstance(raw_extra, (list, tuple)):
            raise ReleasePipelineError(f"REFUSED: host_v11_facts[{host_id!r}].extra_state_dirs must be a list")
        extra_clean: list[str] = []
        for sp in raw_extra:
            if not isinstance(sp, str) or not v11c.is_valid_non_root_abs_path(sp):
                raise ReleasePipelineError(
                    f"REFUSED: host_v11_facts[{host_id!r}].extra_state_dirs contains invalid path {sp!r}"
                )
            extra_clean.append(sp)
        canonical[host_id] = {
            "user_homes": homes_clean,
            "extra_state_dirs": sorted(set(extra_clean)),
        }
    return canonical, _TUF.sha256_prefixed(_TUF.jcs_bytes(canonical))


def _build_gate5_v11_host_context(
    goal_doc: Mapping[str, Any],
    tpath: str,
    canonical_facts: Mapping[str, Mapping[str, Any]] | None,
) -> tuple[Callable[[str], str | None], tuple[str, ...]]:
    """Build conservative Gate 5 `(pw_dir_resolver, extra_state_dirs)` from authenticated per-host v11 facts (PR #161 R2 H3).

    Fails closed (`resolver -> None`, classifying user-scope paths as `"privileged"`) whenever:
      - per-host facts are unavailable,
      - the supervisor is not `launchd`,
      - the owner is absent from `user_homes`, has `uid < 501` (Darwin human-UID floor, matching `v11_contract.py:412,427`),
        is forbidden or `_`-prefixed, or fails `_is_safe_user_home_dir`,
      - the home path does not match `/Users/<owner>` on `launchd`, OR
      - any two declared entries in `user_homes` (including low-UID/system entries) share, contain, or overlap each other.
    """
    if canonical_facts is None:
        return (lambda _owner: None), ()
    host_key = goal_doc.get("host")
    entry = canonical_facts.get(host_key) if isinstance(host_key, str) else None
    if entry is None:
        entry = canonical_facts.get(tpath)
    if entry is None:
        return (lambda _owner: None), ()

    v11c = _get_v11_contract()
    sup_name = v11c.extract_supervisor_name(goal_doc)
    extra_dirs = tuple(entry["extra_state_dirs"])
    if sup_name != "launchd":
        return (lambda _owner: None), extra_dirs

    min_darwin_human_uid = 501
    user_homes: Mapping[str, Mapping[str, Any]] = entry["user_homes"]
    # Retain ALL declared accounts (including low-UID/system accounts) for pairwise overlap detection!
    norm_by_user: dict[str, tuple[str, str]] = {}
    all_norms: list[tuple[str, str]] = []
    for uname, uinfo in user_homes.items():
        raw_dir = uinfo["home"]
        uid = uinfo["uid"]
        if isinstance(raw_dir, str) and raw_dir.startswith("/") and raw_dir != "/":
            all_norms.append((uname, v11c.darwin_norm_key(raw_dir.rstrip("/"))))
        if uid == 0 or uid < min_darwin_human_uid:
            continue
        if not v11c.is_valid_unix_name(uname):
            continue
        uname_cf = v11c._canonical_casefold(uname)
        if uname_cf in v11c.FORBIDDEN_HOME_USER_NAMES_FOLDED or uname.startswith("_"):
            continue
        norm_pw = v11c._is_safe_user_home_dir(raw_dir)
        if norm_pw is None or norm_pw != f"/users/{uname_cf}":
            continue
        norm_by_user[uname] = (raw_dir, norm_pw)

    valid_homes: dict[str, str] = {}
    for uname, (raw_dir, norm_pw) in norm_by_user.items():
        overlaps = False
        for other_name, norm_other in all_norms:
            if other_name == uname:
                continue
            if (
                norm_other == norm_pw
                or norm_other.startswith(norm_pw + "/")
                or norm_pw.startswith(norm_other + "/")
            ):
                overlaps = True
                break
        if not overlaps:
            valid_homes[uname] = raw_dir

    def _resolve(owner: str) -> str | None:
        if not isinstance(owner, str):
            return None
        return valid_homes.get(owner)

    return _resolve, extra_dirs


def _build_dry_run_v11_staged_maps(
    blob_refs: Mapping[str, int],
    tree_refs: Mapping[str, tuple[int, int, set[str]]],
) -> tuple[dict[str, str], dict[str, str]]:
    """Build deterministic dry-run staging maps for Gate 4 v11 projection."""
    staged_blobs: dict[str, str] = {}
    for bsha in sorted(blob_refs.keys()):
        bhex = bsha.split(":", 1)[1]
        staged_blobs[bsha] = f"{_V11_DRY_RUN_STAGED_ROOT}/blobs/sha256-{bhex}"
    staged_trees: dict[str, str] = {}
    for tsha in sorted(tree_refs.keys()):
        thex = tsha.split(":", 1)[1]
        staged_trees[tsha] = f"{_V11_DRY_RUN_STAGED_ROOT}/generations/sha256-{thex}"
    return staged_blobs, staged_trees


def _scan_tree_archive_once_for_secrets(
    tar_bytes: bytes,
    secret_str_attribution: Mapping[str, tuple[str, str]],
    secret_bytes_attribution: Mapping[bytes, tuple[str, str]],
    *,
    chunk_size: int = 65536,
) -> tuple[str, str] | None:
    """Open & stream a validated USTAR archive ONCE, scanning ALL member paths (files & dirs) and chunk-bounded regular payloads (PR #161 R2 H4 + M3).

    Returns `(other_owner, target_path)` on the first matched private value, or `None` if clean.
    Never returns or echoes member names, member bytes, or secret values.
    """
    if not secret_str_attribution and not secret_bytes_attribution:
        return None
    overlap = max((len(sb) for sb in secret_bytes_attribution), default=1) - 1
    try:
        with tarfile.open(fileobj=io.BytesIO(tar_bytes), mode="r:") as tf:
            for member in tf.getmembers():
                mname = member.name
                for s_str, attr in secret_str_attribution.items():
                    if s_str in mname:
                        return attr
                if not member.isfile() or not secret_bytes_attribution:
                    continue
                fh = tf.extractfile(member)
                if fh is None:
                    continue
                try:
                    tail = b""
                    while True:
                        chunk = fh.read(chunk_size)
                        if not chunk:
                            break
                        window = tail + chunk
                        for sb, attr in secret_bytes_attribution.items():
                            if sb in window:
                                return attr
                        tail = window[-overlap:] if overlap > 0 else b""
                finally:
                    fh.close()
    except (tarfile.TarError, OSError) as exc:
        raise ReleasePipelineError(f"REFUSED: Gate 4 failed streaming artifact-tree for isolation check: {exc}") from exc
    return None


def _check_cross_host_isolation(
    goals_by_path: Mapping[str, Mapping[str, Any]],
    projections_by_path: Mapping[str, bytes],
    *,
    host_private_values: Mapping[str, Sequence[str]] | None = None,
    artifacts: Mapping[str, bytes] | None = None,
    host_blob_targets: Mapping[str, Sequence[str]] | None = None,
    host_tree_targets: Mapping[str, Sequence[str]] | None = None,
) -> None:
    """Gate 4 cross-host leak check (`plugin-layout.md` §4 item 4, `M1`).

    1. Rejects duplicate host public keys independently across compiled targets.
    2. Covers the FULL trusted inventory (`goals_by_path` union all hosts in `host_private_values`,
       including hosts absent from the candidate).
    3. Keeps all non-empty private values (no silent short-value drop) and inspects decoded JSON
       keys & string values of BOTH goal files and projected host_specific documents.
    4. Reports ONLY owning host and affected target/path — NEVER echoes the private value!
    """
    host_keys_by_path: dict[str, str] = {}
    seen_host_keys: dict[str, str] = {}
    for tpath, goal in sorted(goals_by_path.items()):
        host_key = goal.get("host")
        if not isinstance(host_key, str) or not _TUF.ED25519_KEY_ID_RE.match(host_key):
            raise ReleasePipelineError(f"REFUSED: Gate 3 {tpath} missing valid ed25519 host key")
        if host_key in seen_host_keys:
            raise ReleasePipelineError(
                f"REFUSED: Gate 4 duplicate host identity {host_key!r} declared by both "
                f"{seen_host_keys[host_key]!r} and {tpath!r}"
            )
        seen_host_keys[host_key] = tpath
        host_keys_by_path[tpath] = host_key

    # Build complete inventory private-value sets keyed by owner id (host key or target path).
    owner_values: dict[str, set[str]] = {}
    for tpath, hkey in host_keys_by_path.items():
        vals: set[str] = {hkey}
        if host_private_values is not None:
            for lookup in (hkey, tpath):
                for v in host_private_values.get(lookup, ()):
                    if isinstance(v, str) and v != "":
                        vals.add(v)
        owner_values[hkey] = vals

    if host_private_values is not None:
        for owner_id, raw_vals in sorted(host_private_values.items()):
            # Map target-path keyed entries to their host key if compiled; otherwise keep as absent inventory host!
            canonical_owner = host_keys_by_path.get(owner_id, owner_id)
            bucket = owner_values.setdefault(canonical_owner, set())
            if _TUF.ED25519_KEY_ID_RE.match(canonical_owner):
                bucket.add(canonical_owner)
            for v in raw_vals:
                if isinstance(v, str) and v != "":
                    bucket.add(v)

    for target_path, proj_bytes in sorted(projections_by_path.items()):
        target_owner = host_keys_by_path[target_path]
        own_values = owner_values[target_owner]
        try:
            proj_obj = json.loads(proj_bytes.decode("utf-8"))
        except Exception as exc:  # noqa: BLE001
            raise ReleasePipelineError(f"REFUSED: Gate 4 invalid projection JSON for {target_path}: {exc}") from exc
        decoded_strings = (
            _iter_decoded_json_strings(goals_by_path[target_path], "goal")
            + _iter_decoded_json_strings(proj_obj, "projection")
        )
        for other_owner, other_vals in sorted(owner_values.items()):
            if other_owner == target_owner:
                continue
            exclusive_other = sorted(other_vals - own_values)
            if not exclusive_other:
                continue
            for jpath, text_val in decoded_strings:
                for secret_val in exclusive_other:
                    if secret_val in text_val:
                        raise ReleasePipelineError(
                            f"REFUSED: Gate 4 cross-host isolation failure — private value owned by "
                            f"{other_owner!r} leaked into {target_path} at {jpath}"
                        )
            if artifacts is not None and host_blob_targets is not None:
                for bpath in host_blob_targets.get(target_path, ()):
                    bdata = artifacts.get(bpath)
                    if not bdata:
                        continue
                    for secret_val in exclusive_other:
                        if secret_val.encode("utf-8") in bdata:
                            raise ReleasePipelineError(
                                f"REFUSED: Gate 4 cross-host isolation failure — private value owned by "
                                f"{other_owner!r} leaked into {target_path} blob {bpath}"
                            )

    # PR #161 R2 H4 + M3: Scan EACH unique referenced artifact-tree archive EXACTLY ONCE across
    # all consuming hosts, checking both member paths (files & dirs) and chunk-bounded regular payloads.
    if artifacts is not None and host_tree_targets is not None:
        tree_consumers: dict[str, list[str]] = {}
        for target_path in sorted(projections_by_path.keys()):
            for tree_tpath in host_tree_targets.get(target_path, ()):
                tree_consumers.setdefault(tree_tpath, []).append(target_path)
        for tree_tpath, consumers in sorted(tree_consumers.items()):
            tdata = artifacts.get(tree_tpath)
            if not tdata:
                continue
            secret_str_attr: dict[str, tuple[str, str]] = {}
            secret_bytes_attr: dict[bytes, tuple[str, str]] = {}
            for target_path in consumers:
                target_owner = host_keys_by_path[target_path]
                own_values = owner_values[target_owner]
                for other_owner, other_vals in sorted(owner_values.items()):
                    if other_owner == target_owner:
                        continue
                    for secret_val in sorted(other_vals - own_values):
                        if secret_val not in secret_str_attr:
                            secret_str_attr[secret_val] = (other_owner, target_path)
                        sb = secret_val.encode("utf-8")
                        if sb not in secret_bytes_attr:
                            secret_bytes_attr[sb] = (other_owner, target_path)
            hit = _scan_tree_archive_once_for_secrets(tdata, secret_str_attr, secret_bytes_attr)
            if hit is not None:
                leak_owner, leak_target = hit
                raise ReleasePipelineError(
                    f"REFUSED: Gate 4 cross-host isolation failure — private value owned by "
                    f"{leak_owner!r} leaked into {leak_target} artifact-tree {tree_tpath}"
                )


def make_schema_lint_goal_validator(
    schema_lint_path: Path, *, python_bin: Path | None = None
) -> Callable[[str, Path], None]:
    """Build a Gate 3 `goal_validator` that invokes `tools/schema_lint.py --check-goal-file`."""
    resolved = schema_lint_path.resolve()
    # Keep venv python path un-dereferenced (abspath, not resolve) so Python locates pyvenv.cfg!
    cmd_prefix = (
        [os.path.abspath(os.fspath(python_bin)), "-I", os.fspath(resolved)]
        if python_bin is not None
        else [os.fspath(resolved)]
    )

    def _validate(tpath: str, file_path: Path) -> None:
        res = subprocess.run(
            [*cmd_prefix, "--check-goal-file", os.fspath(file_path)],
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        if res.returncode != 0:
            detail = (res.stdout + "\n" + res.stderr).strip()[:400]
            raise ReleasePipelineError(f"REFUSED: Gate 3 schema_lint failed on {tpath}: {detail}")

    return _validate


def evaluate_gates_3_to_5(
    *,
    site_repo: str,
    approved_head_commit: str,
    head_tree: str,
    gate_tools_tendcf_rev: str,
    base_trust_root: Mapping[str, Any],
    trusted_tuf_root_bytes: bytes,
    site_lock_doc: Mapping[str, Any],
    site_lock_sha256: str,
    manifest_path: Path,
    artifacts_dir: Path,
    previous_release_version: int,
    previous_release_dir: Path | None,
    previous_hwm: _TUF.HighWaterMarkState | None = None,
    first_release_bootstrap_path: Path | None = None,
    expected_gate_tools_tree: str | None = None,
    expected_bootstrap_run_id: str | None = None,
    expected_job_a_run_id: str | None = None,
    expected_ai_review_run_id: str | None = None,
    plugins_toml_path: Path | None = None,
    previous_plugins_toml_path: Path | None = None,
    site_root: Path | None = None,
    previous_site_root: Path | None = None,
    pin_repos: Mapping[str, Path] | None = None,
    previous_site_lock_doc: Mapping[str, Any] | None = None,
    previous_site_lock_sha256: str | None = None,
    ceremony_marker_path: Path | None = None,
    host_ceilings: Mapping[str, int] | None = None,
    require_host_ceilings: bool = False,
    host_private_values: Mapping[str, Sequence[str]] | None = None,
    recipe_verdicts: Any = None,
    recipe_entrypoints: Mapping[str, str] | None = None,
    migration: bool = False,
    tools_changed: bool = False,
    workflow_or_signer_change_sha256: str | None = None,
    non_descendant_pins: Sequence[tuple[str, str, str]] = (),
    break_glass: bool = False,
    goal_validator: Callable[[str, Path], None] | None = None,
    host_v11_facts: Mapping[str, Mapping[str, Any]] | None = None,
    root_updates: Sequence[bytes] = (),
    now: datetime.datetime | None = None,
) -> GateEvaluationResult:
    """Execute plugin-free Gates 1/3/4/5 over Job A's artifacts and emit full authoritative preview (`C1`, `H1`–`H8`, `M1`–`M3`)."""
    # 0. Mandatory Git pin repos (`H8`): every release evaluation requires real mirrors for every declared input!
    if pin_repos is None:
        raise ReleasePipelineError(
            "REFUSED: Gate 1 requires independently sourced --pin-repo NAME=DIR mirrors for every site.lock input (H8)"
        )

    # 1. Authenticate prior release baseline bound to durable HWM OR verify signed first-release-bootstrap.json (`C1`, `H2`, `H5`, `H6`).
    baseline = load_authenticated_previous_release(
        previous_release_dir,
        trusted_tuf_root_bytes=trusted_tuf_root_bytes,
        previous_release_version=previous_release_version,
        previous_hwm=previous_hwm,
        root_updates=root_updates,
        now=now,
    )
    if previous_release_version == 0:
        if not break_glass:
            if first_release_bootstrap_path is None:
                raise ReleasePipelineError(
                    "REFUSED: first release (previous_release_version=0) requires an authenticated "
                    "--first-release-bootstrap record signed under protected-base attestation_keys"
                )
            verify_first_release_bootstrap_plugin_free(
                first_release_bootstrap_path,
                base_trust_root=base_trust_root,
                expected_site_repo=site_repo,
                expected_head_commit=approved_head_commit,
                expected_gate_tools_rev=gate_tools_tendcf_rev,
                expected_gate_tools_tree=expected_gate_tools_tree,
                expected_job_b_prime_run_id=expected_bootstrap_run_id,
                pin_repos=pin_repos,
                now=now,
            )
    else:
        if baseline.gate_tools_tendcf_rev != gate_tools_tendcf_rev:
            raise ReleasePipelineError(
                f"REFUSED: gate_tools_tendcf_rev ({gate_tools_tendcf_rev}) != authenticated prior "
                f"release v{previous_release_version} tendcf_rev ({baseline.gate_tools_tendcf_rev})"
            )
        if expected_gate_tools_tree is not None and baseline.gate_tools_tendcf_tree != expected_gate_tools_tree:
            raise ReleasePipelineError(
                f"REFUSED: expected_gate_tools_tree ({expected_gate_tools_tree}) != authenticated prior "
                f"release v{previous_release_version} tendcf_tree ({baseline.gate_tools_tendcf_tree})"
            )
        # H4 + R5 M4: Authenticate BOTH any supplied previous_site_lock_sha256 AND the canonical JCS digest
        # of the previous_site_lock_doc actually consumed by Gate 1/Gate 5 against the last published release!
        assert baseline.verified_release is not None
        prev_pub_lock_sha = baseline.verified_release.targets.custom["site_lock_sha256"]
        if previous_site_lock_sha256 is not None and not hmac.compare_digest(previous_site_lock_sha256, prev_pub_lock_sha):
            raise ReleasePipelineError(
                f"REFUSED: --previous-site-lock SHA-256 ({previous_site_lock_sha256}) != last authenticated "
                f"published release v{previous_release_version} site_lock_sha256 ({prev_pub_lock_sha}); "
                "compare against the last published release inputs, not drifted branch files (H4)"
            )
        if previous_site_lock_doc is not None:
            actual_prev_doc_sha = _TUF.sha256_prefixed(_TUF.jcs_bytes(previous_site_lock_doc))
            if not hmac.compare_digest(actual_prev_doc_sha, prev_pub_lock_sha):
                raise ReleasePipelineError(
                    f"REFUSED: previous_site_lock_doc canonical JCS SHA-256 ({actual_prev_doc_sha}) != "
                    f"authenticated published release v{previous_release_version} site_lock_sha256 ({prev_pub_lock_sha}) (M4)"
                )
            if previous_site_lock_sha256 is not None and not hmac.compare_digest(previous_site_lock_sha256, actual_prev_doc_sha):
                raise ReleasePipelineError(
                    f"REFUSED: previous_site_lock_sha256 ({previous_site_lock_sha256}) != "
                    f"previous_site_lock_doc canonical JCS SHA-256 ({actual_prev_doc_sha}) (M4)"
                )
    actual_cand_doc_sha = _TUF.sha256_prefixed(_TUF.jcs_bytes(site_lock_doc))
    if not hmac.compare_digest(actual_cand_doc_sha, site_lock_sha256):
        raise ReleasePipelineError(
            f"REFUSED: site_lock_doc canonical JCS SHA-256 ({actual_cand_doc_sha}) != "
            f"supplied site_lock_sha256 ({site_lock_sha256}) (M4)"
        )

    # 2. Gate 1 trust-root + mandatory Git pin verification & automatic derivation of non-descendant / tools_changed (`H1`, `H6`, `H8`).
    tendcf_in = site_lock_doc["inputs"]["tendcf"]
    if tendcf_in["url"] != base_trust_root["tendcf"]["url"]:
        raise ReleasePipelineError(
            f"REFUSED: Gate 1 tendcf url {tendcf_in['url']!r} != protected-base trust root {base_trust_root['tendcf']['url']!r}"
        )
    if tendcf_in["ref"] not in base_trust_root["tendcf"]["branches"]:
        raise ReleasePipelineError(
            f"REFUSED: Gate 1 tendcf ref {tendcf_in['ref']!r} not in protected-base trust root branches"
        )

    effective_non_descendant: list[tuple[str, str, str]] = list(non_descendant_pins)
    effective_tools_changed = tools_changed
    pin_res = verify_site_lock_git_pins(
        site_lock_doc, pin_repos=pin_repos, previous_lock=previous_site_lock_doc
    )
    for nd in pin_res.non_descendant_pins:
        if nd not in effective_non_descendant:
            effective_non_descendant.append(nd)
    if pin_res.tools_changed:
        effective_tools_changed = True

    # R4 H3: Derive tendcf tools-change & non-descendant status directly from the authenticated prior release's
    # tendcf_rev even when --previous-site-lock is omitted, and require --previous-site-lock whenever site.lock changed!
    if previous_release_version > 0:
        assert baseline.verified_release is not None
        auth_prev_rev = baseline.gate_tools_tendcf_rev
        curr_tendcf_rev = tendcf_in["rev"]
        if auth_prev_rev is not None and auth_prev_rev != curr_tendcf_rev:
            t_repo = pin_repos["tendcf"]
            r_prev_ok = _run_git(
                t_repo, ["rev-parse", "--verify", f"{auth_prev_rev}^{{commit}}"], label="tendcf authenticated prev commit"
            )
            if r_prev_ok.returncode != 0:
                raise ReleasePipelineError(
                    f"REFUSED: Gate 1 authenticated prior tendcf commit {auth_prev_rev} not present in {t_repo} "
                    "(cannot establish ancestry or tools diff, H3)"
                )
            r_desc = _run_git(
                t_repo, ["merge-base", "--is-ancestor", auth_prev_rev, curr_tendcf_rev], label="tendcf authenticated descendant check"
            )
            if r_desc.returncode != 0:
                nd_entry = ("tendcf", curr_tendcf_rev, tendcf_in["tree"])
                if nd_entry not in effective_non_descendant:
                    effective_non_descendant.append(nd_entry)
            if detect_tendcf_tools_changed(t_repo, auth_prev_rev, curr_tendcf_rev):
                effective_tools_changed = True
        prev_pub_lock_sha = baseline.verified_release.targets.custom["site_lock_sha256"]
        if (not hmac.compare_digest(site_lock_sha256, prev_pub_lock_sha) or effective_tools_changed) and previous_site_lock_doc is None:
            raise ReleasePipelineError(
                "REFUSED: Gate 5 candidate site.lock differs from authenticated prior release (or tools changed); "
                "--previous-site-lock matching the published release is required (H3)"
            )

    # 3. Independently verify Job A manifest & re-hash every artifact byte (`H4`).
    manifest, manifest_sha256, artifacts = load_and_verify_job_a_artifacts(
        manifest_path,
        artifacts_dir,
        expected_site_repo=site_repo,
        expected_head_commit=approved_head_commit,
        expected_head_tree=head_tree,
        expected_site_lock_sha256=site_lock_sha256,
        expected_tendcf_rev=tendcf_in["rev"],
        expected_tendcf_tree=tendcf_in["tree"],
        expected_job_a_run_id=expected_job_a_run_id,
    )

    # 4. Plugin-free canonical plugin-set derivation (`H7`, `M2`) & independent workflow/signer diff (`H4`).
    derived_pset, pset_sha256 = derive_plugin_set_plugin_free(plugins_toml_path, site_root=site_root)
    if previous_release_version > 0:
        assert baseline.verified_release is not None
        pub_prev_digest = baseline.verified_release.targets.custom["plugin_set"].get("canonical_digest")
        if previous_plugins_toml_path is not None:
            _, supplied_prev_pset_sha = derive_plugin_set_plugin_free(
                previous_plugins_toml_path, site_root=previous_site_root
            )
            if pub_prev_digest is not None and not hmac.compare_digest(supplied_prev_pset_sha, pub_prev_digest):
                raise ReleasePipelineError(
                    f"REFUSED: --previous-plugins-toml digest ({supplied_prev_pset_sha}) != last authenticated "
                    f"published release v{previous_release_version} plugin_set.canonical_digest ({pub_prev_digest}) (H4)"
                )
            prev_pset_sha: str | None = supplied_prev_pset_sha
        else:
            prev_pset_sha = pub_prev_digest
    else:
        prev_pset_sha = (
            derive_plugin_set_plugin_free(previous_plugins_toml_path, site_root=previous_site_root)[1]
            if previous_plugins_toml_path is not None
            else None
        )
    plugin_set_changed = prev_pset_sha is not None and pset_sha256 != prev_pset_sha

    effective_workflow_change_sha = workflow_or_signer_change_sha256
    auto_wf_sha = classify_site_diff_plugin_free(previous_site_root, site_root, site_repo=site_repo)
    if auto_wf_sha is not None:
        if effective_workflow_change_sha is not None and effective_workflow_change_sha != auto_wf_sha:
            raise ReleasePipelineError(
                f"REFUSED: caller workflow_or_signer_change_sha256 ({effective_workflow_change_sha}) != "
                f"independently classified site diff ({auto_wf_sha})"
            )
        effective_workflow_change_sha = auto_wf_sha

    # Verify optional external ceremony marker once if present (used by both H7 recipe overrides and Gate 5).
    verified_cm: dict[str, Any] | None = None
    if ceremony_marker_path is not None:
        verified_cm = verify_ceremony_marker_plugin_free(
            ceremony_marker_path,
            base_trust_root=base_trust_root,
            expected_site_repo=site_repo,
            expected_head_commit=approved_head_commit,
            now=now,
        )

    # 4b. Live static scan + authenticate D-b recipe verdicts covering EVERY foreign input tree (`H5`, `H6`, `H7`)!
    allowed_foreign_eval = set(site_lock_doc["inputs"].keys()) - {"tendcf"}
    merged_ep = load_recipe_entrypoints_plugin_free(
        site_root, overrides=recipe_entrypoints, allowed_input_names=allowed_foreign_eval
    )
    verified_recipe_verdicts = verify_recipe_verdicts_plugin_free(
        site_lock_doc,
        base_trust_root=base_trust_root,
        pin_repos=pin_repos,
        recipe_verdicts_raw=recipe_verdicts,
        ceremony_marker=verified_cm,
        expected_ai_review_run_id=expected_ai_review_run_id,
        recipe_entrypoints=merged_ep,
        now=now,
    )

    # 5. Gate 3 + Gate 4: canonical JCS, schema_version, mandatory ceilings, schema_lint, v11 target/tree checks, projector, cross-host isolation (`M1`).
    canonical_v11_facts, v11_host_facts_sha256 = _validate_host_v11_facts(host_v11_facts)
    goals_by_path: dict[str, dict[str, Any]] = {}
    projections_by_path: dict[str, bytes] = {}
    artifact_target_entries: dict[str, _TUF.VerifiedTargetEntry] = {
        tp: _TUF.VerifiedTargetEntry(path=tp, length=len(raw), sha256=_TUF.sha256_hex(raw))
        for tp, raw in artifacts.items()
    }
    referenced_v11_targets: set[str] = set()
    host_blob_targets: dict[str, tuple[str, ...]] = {}
    host_tree_targets: dict[str, tuple[str, ...]] = {}
    tree_check_reqs: dict[str, tuple[int, int, set[str]]] = {}
    for tpath, raw_bytes in sorted(artifacts.items()):
        if not tpath.endswith(".goal.json"):
            continue
        try:
            goal_doc = _TUF.parse_canonical_json_bytes(raw_bytes, label=f"Gate 3 {tpath}")
        except _TUF.TufReleaseError as exc:
            raise ReleasePipelineError(f"REFUSED: Gate 3 {tpath}: {exc}") from exc
        sv = goal_doc.get("schema_version")
        if isinstance(sv, bool) or not isinstance(sv, int) or sv < 1:
            raise ReleasePipelineError(f"REFUSED: Gate 3 {tpath} invalid schema_version {sv!r}")
        if sv not in _APPROVAL.SUPPORTED_SCHEMA_VERSIONS:
            raise ReleasePipelineError(
                f"REFUSED: Gate 3 {tpath} schema_version {sv} not in supported {sorted(_APPROVAL.SUPPORTED_SCHEMA_VERSIONS)}"
            )
        host_key = goal_doc.get("host")
        if not isinstance(host_key, str) or not _TUF.ED25519_KEY_ID_RE.match(host_key):
            raise ReleasePipelineError(f"REFUSED: Gate 3 {tpath} missing valid ed25519 host key")

        # Gate 5 schema ceiling check (`H6`: when ceilings are required or provided, require coverage for EVERY host!).
        if host_ceilings is not None or require_host_ceilings:
            if host_ceilings is None:
                raise ReleasePipelineError(
                    f"REFUSED: Gate 5 requires --host-ceilings covering every compiled host (missing {host_key!r})"
                )
            ceiling = host_ceilings.get(host_key, host_ceilings.get(tpath))
            if ceiling is None:
                raise ReleasePipelineError(
                    f"REFUSED: Gate 5 host {host_key!r} ({tpath}) has no declared schema_ceiling in --host-ceilings"
                )
            if sv > ceiling:
                raise ReleasePipelineError(
                    f"REFUSED: Gate 5 host {host_key!r} ({tpath}) goal schema_version {sv} "
                    f"exceeds reported schema_ceiling {ceiling}"
                )

        if goal_validator is not None:
            goal_validator(tpath, artifacts_dir / Path(*tpath.split("/")))

        blob_refs: dict[str, int] = {}
        tree_refs: dict[str, tuple[int, int, set[str]]] = {}
        if sv >= 11:
            v11c = _get_v11_contract()
            v11_errors = v11c.validate_v11_goal_structure(goal_doc)
            if v11_errors:
                code, msg = v11_errors[0]
                raise ReleasePipelineError(
                    f"REFUSED: Gate 3 {tpath} v11 structural validation failed ({code}): {msg}"
                )
            try:
                req_v11 = _TUF.verify_v11_goal_targets(
                    goal_doc, artifact_target_entries, goal_raw=raw_bytes
                )
            except _TUF.TufReleaseError as exc:
                raise ReleasePipelineError(f"REFUSED: Gate 3 {tpath}: {exc}") from exc
            referenced_v11_targets.update(req_v11)
            v11s4 = _get_v11_stage4()
            try:
                blob_refs, tree_refs = v11s4._collect_goal_v11_refs(goal_doc)
            except Exception as exc:  # noqa: BLE001
                raise ReleasePipelineError(f"REFUSED: Gate 3 {tpath} v11 ref collection failed: {exc}") from exc
            host_v11_bytes = sum(blob_refs.values()) + sum(tb for _fc, tb, _rels in tree_refs.values())
            if host_v11_bytes > MAX_RELEASE_V11_TOTAL_BYTES:
                raise ReleasePipelineError(
                    f"REFUSED: Gate 3 {tpath} v11 payload bytes ({host_v11_bytes}) exceed "
                    f"MAX_RELEASE_V11_TOTAL_BYTES ({MAX_RELEASE_V11_TOTAL_BYTES})"
                )
            host_blob_targets[tpath] = tuple(
                f"targets/blobs/sha256-{bsha.split(':', 1)[1]}" for bsha in sorted(blob_refs)
            )
            host_tree_targets[tpath] = tuple(
                f"targets/trees/sha256-{tsha.split(':', 1)[1]}.tar" for tsha in sorted(tree_refs)
            )
            for tsha, (fc, tb, rels) in tree_refs.items():
                prev_req = tree_check_reqs.get(tsha)
                if prev_req is not None:
                    prev_fc, prev_tb, prev_rels = prev_req
                    if prev_fc != fc or prev_tb != tb:
                        raise ReleasePipelineError(
                            f"REFUSED: Gate 3 conflicting artifact-tree metadata across hosts for {tsha}"
                        )
                    prev_rels.update(rels)
                else:
                    tree_check_reqs[tsha] = (fc, tb, set(rels))

        try:
            if sv >= 11 and (blob_refs or tree_refs):
                staged_blobs, staged_trees = _build_dry_run_v11_staged_maps(blob_refs, tree_refs)
                projected = _PROJECTOR.project(
                    goal_doc,
                    staged_blobs=staged_blobs,
                    staged_trees=staged_trees,
                    staged_root=_V11_DRY_RUN_STAGED_ROOT,
                )
            else:
                projected = _PROJECTOR.project(goal_doc)
            proj_bytes = bytes(projected) if isinstance(projected, (bytes, bytearray)) else _TUF.jcs_bytes(projected)
        except Exception as exc:  # noqa: BLE001
            raise ReleasePipelineError(f"REFUSED: Gate 4 projector failed on {tpath}: {exc}") from exc

        goals_by_path[tpath] = goal_doc
        projections_by_path[tpath] = proj_bytes

    # Gate 3: validate every referenced v11 artifact-tree USTAR archive stream and forbid unreferenced orphan targets.
    if tree_check_reqs:
        v11s4 = _get_v11_stage4()
        for tsha, (fc, tb, req_rels) in sorted(tree_check_reqs.items()):
            thex = tsha.split(":", 1)[1]
            tkey = f"targets/trees/sha256-{thex}.tar"
            tar_bytes = artifacts.get(tkey)
            if tar_bytes is None:
                raise ReleasePipelineError(f"REFUSED: Gate 3 missing referenced v11 tree archive {tkey!r}")
            try:
                v11s4._validate_tree_archive_stream(
                    tar_bytes,
                    expected_sha256=tsha,
                    expected_file_count=fc,
                    expected_total_bytes=tb,
                    required_relpaths=req_rels,
                    retain_payloads=False,
                )
            except Exception as exc:  # noqa: BLE001
                raise ReleasePipelineError(
                    f"REFUSED: Gate 3 v11 tree archive {tkey!r} failed validation: {exc}"
                ) from exc

    present_v11_targets = {
        tp for tp in artifacts if tp.startswith("targets/blobs/") or tp.startswith("targets/trees/")
    }
    if present_v11_targets != referenced_v11_targets:
        orphan = sorted(present_v11_targets - referenced_v11_targets)
        missing_v11 = sorted(referenced_v11_targets - present_v11_targets)
        raise ReleasePipelineError(
            f"REFUSED: Gate 3 v11 blob/tree targets mismatch against goal references "
            f"(orphan={orphan!r}, missing={missing_v11!r})"
        )

    _check_cross_host_isolation(
        goals_by_path,
        projections_by_path,
        host_private_values=host_private_values,
        artifacts=artifacts,
        host_blob_targets=host_blob_targets,
        host_tree_targets=host_tree_targets,
    )

    # 6. Gate 5: full authoritative per-host diffs embedded in preview (`H8`) + policy-tree diff + migration & privileged rules.
    prev_goals = baseline.goals
    prev_policy_sha = baseline.policy_sha256
    policy_sha = _TUF.sha256_prefixed(artifacts["targets/policy-tree.tar"])
    policy_tree_changed = prev_policy_sha is not None and not hmac.compare_digest(policy_sha, prev_policy_sha)

    per_host_previews: dict[str, dict[str, Any]] = {}
    any_goal_changed = False
    schema_version_bumped = False
    privileged_hunks_present = policy_tree_changed

    for tpath, goal_doc in sorted(goals_by_path.items()):
        prev_goal = prev_goals.get(tpath)
        if prev_goal is not None:
            prev_sv = prev_goal.get("schema_version")
            curr_sv = goal_doc.get("schema_version")
            if isinstance(prev_sv, int) and isinstance(curr_sv, int):
                if curr_sv < prev_sv:
                    raise ReleasePipelineError(
                        f"REFUSED: Gate 5 FORBIDS moving backwards across a schema_version bump "
                        f"on {tpath} ({prev_sv} -> {curr_sv}; roll forward instead)"
                    )
                if curr_sv > prev_sv:
                    schema_version_bumped = True
            byte_identical = _TUF.jcs_bytes(prev_goal) == _TUF.jcs_bytes(goal_doc)
            if byte_identical:
                per_host_previews[tpath] = {
                    "status": "unchanged",
                    "ceremony_class": "ordinary",
                    "hunk_count": 0,
                    "diff_sha256": None,
                    "diff": None,
                    "goal_sha256": _TUF.sha256_prefixed(artifacts[tpath]),
                    "projection_sha256": _TUF.sha256_prefixed(projections_by_path[tpath]),
                }
            else:
                any_goal_changed = True
                try:
                    diff_doc = _APPROVAL.compute_authoritative_diff(prev_goal, goal_doc, goal_doc["host"])
                    if goal_doc.get("schema_version", 0) >= 11:
                        eff_pw_resolver, eff_extra_state_dirs = _build_gate5_v11_host_context(
                            goal_doc, tpath, canonical_v11_facts
                        )
                    else:
                        eff_pw_resolver, eff_extra_state_dirs = None, ()
                    ceremony_class, _ = _APPROVAL.analyze_diff_classes(
                        diff_doc,
                        baseline_goal=prev_goal,
                        proposed_goal=goal_doc,
                        pw_dir_resolver=eff_pw_resolver,
                        extra_state_dirs=eff_extra_state_dirs,
                    )
                except Exception as exc:  # noqa: BLE001
                    raise ReleasePipelineError(
                        f"REFUSED: Gate 5 authoritative diff failed on {tpath}: {exc}"
                    ) from exc
                hunks_map = diff_doc.get("hunks", {})
                cov_map = diff_doc.get("coverage_changes", {})
                hunk_count = (
                    sum(len(ids) for kinds in hunks_map.values() for ids in kinds.values())
                    + len(cov_map)
                )
                if ceremony_class in ("privileged", "baseline"):
                    privileged_hunks_present = True
                if migration or schema_version_bumped:
                    if hunk_count > 0:
                        raise ReleasePipelineError(
                            f"REFUSED: Gate 5 migration release has non-empty semantic diff ({hunk_count} hunk(s)) on {tpath}"
                        )
                    _verify_migration_semantic_equivalence(prev_goal, goal_doc, projections_by_path[tpath], tpath)
                per_host_previews[tpath] = {
                    "status": "changed",
                    "ceremony_class": ceremony_class,
                    "hunk_count": hunk_count,
                    "diff_sha256": _TUF.sha256_prefixed(_TUF.jcs_bytes(diff_doc)),
                    "diff": diff_doc,
                    "goal_sha256": _TUF.sha256_prefixed(artifacts[tpath]),
                    "projection_sha256": _TUF.sha256_prefixed(projections_by_path[tpath]),
                }
        else:
            if previous_release_version > 0:
                any_goal_changed = True
                privileged_hunks_present = True
            if migration and previous_release_version > 0:
                raise ReleasePipelineError(
                    f"REFUSED: Gate 5 migration release cannot add new host {tpath}"
                )
            per_host_previews[tpath] = {
                "status": "initial" if previous_release_version == 0 else "added",
                "ceremony_class": "baseline",
                "hunk_count": 0,
                "diff_sha256": None,
                "diff": None,
                "goal_sha256": _TUF.sha256_prefixed(artifacts[tpath]),
                "projection_sha256": _TUF.sha256_prefixed(projections_by_path[tpath]),
            }

    if schema_version_bumped and not migration:
        raise ReleasePipelineError(
            "REFUSED: Gate 5 detected a goal schema_version bump without explicit --migration classification (H4)"
        )

    removed_hosts = sorted(set(prev_goals.keys()) - set(goals_by_path.keys()))
    if removed_hosts:
        any_goal_changed = True
        privileged_hunks_present = True
        if migration:
            raise ReleasePipelineError(
                f"REFUSED: Gate 5 migration release cannot remove hosts {removed_hosts!r}"
            )

    if (migration or schema_version_bumped) and policy_tree_changed:
        raise ReleasePipelineError(
            "REFUSED: Gate 5 schema_version migration release alters policy-tree.tar digest "
            "(adopt bundle changes before migrating so the version bump is the sole change; change-process.md §4/§6, H6)"
        )

    if effective_tools_changed and previous_release_version > 0:
        if any_goal_changed or policy_tree_changed:
            raise ReleasePipelineError(
                "REFUSED: Gate 5 tools/schema/projector tendcf bump MUST ship as a pin-only release "
                "with byte-identical goal files and unchanged policy-tree.tar"
            )
        # R3 H1: Enforce parsed site.lock equality outside inputs.tendcf on the trusted B'/B boundary!
        if previous_site_lock_doc is None:
            raise ReleasePipelineError(
                "REFUSED: Gate 5 tools/schema bump requires --previous-site-lock matching the authenticated "
                "prior release to verify pin-only lockfile scope (H1)"
            )
        _verify_pin_only_site_locks(previous_site_lock_doc, site_lock_doc)
        # R3 H3: Refuse combined tools/schema + policy/ tendcf pin moves on the trusted B'/B boundary!
        prev_tendcf_rev = baseline.gate_tools_tendcf_rev
        if prev_tendcf_rev is None or not _TUF.GIT_HASH_RE.match(prev_tendcf_rev):
            raise ReleasePipelineError(
                "REFUSED: Gate 5 tools/schema bump missing authenticated prior tendcf_rev for policy/ diff check (H3)"
            )
        if detect_tendcf_policy_changed(pin_repos["tendcf"], prev_tendcf_rev, tendcf_in["rev"]):
            raise ReleasePipelineError(
                "REFUSED: Gate 5 tendcf pin range modifies both tools/schema/release-template and policy/ "
                "(split policy changes into an independent release; change-process.md §4/§6, H3)"
            )
        # R3 H2 + R4 M1/M2 + R5 M1: Single-pass pinned no-follow authentication and comparison!
        # Compute full Git tree OID, lock-excluded Git tree OID, and on-disk site.lock digest in ONE traversal
        # per directory, verify against authenticated published site_private_tree & approved head_tree, and compare
        # ONLY the lock-excluded tree OIDs derived from those exact authenticated traversals (zero second read!).
        if previous_site_root is None or site_root is None:
            raise ReleasePipelineError(
                "REFUSED: Gate 5 tools/schema bump requires --previous-site-root and --site-root "
                "to prove candidate site data is unchanged relative to the authenticated published release (H2)"
            )
        assert baseline.verified_release is not None
        pub_lock_sha = baseline.verified_release.targets.custom["site_lock_sha256"]
        pub_site_tree = baseline.verified_release.targets.custom.get("site_private_tree")
        if not isinstance(pub_site_tree, str) or not _TUF.GIT_HASH_RE.match(pub_site_tree):
            raise ReleasePipelineError(
                "REFUSED: Gate 5 authenticated prior release missing valid custom.site_private_tree (M1)"
            )
        prev_full_oid, prev_nolock_oid, prev_root_lock_sha, _ = _hash_site_tree_single_pass(
            previous_site_root, hash_len=len(pub_site_tree), require_lock=True, label="--previous-site-root"
        )
        assert prev_root_lock_sha is not None
        if not hmac.compare_digest(prev_root_lock_sha, pub_lock_sha):
            raise ReleasePipelineError(
                f"REFUSED: --previous-site-root site.lock SHA-256 ({prev_root_lock_sha}) != "
                f"authenticated prior release site_lock_sha256 ({pub_lock_sha}) (M1)"
            )
        if not hmac.compare_digest(prev_full_oid, pub_site_tree):
            raise ReleasePipelineError(
                f"REFUSED: --previous-site-root Git tree ({prev_full_oid}) != "
                f"authenticated published release site_private_tree ({pub_site_tree}) (M1)"
            )
        cand_full_oid, cand_nolock_oid, cand_root_lock_sha, _ = _hash_site_tree_single_pass(
            site_root, hash_len=len(head_tree), require_lock=True, label="--site-root"
        )
        assert cand_root_lock_sha is not None
        if not hmac.compare_digest(cand_root_lock_sha, site_lock_sha256):
            raise ReleasePipelineError(
                f"REFUSED: --site-root site.lock SHA-256 ({cand_root_lock_sha}) != "
                f"--site-lock SHA-256 ({site_lock_sha256}) (M1)"
            )
        if not hmac.compare_digest(cand_full_oid, head_tree):
            raise ReleasePipelineError(
                f"REFUSED: --site-root Git tree ({cand_full_oid}) != "
                f"approved candidate head_tree ({head_tree}) (M1)"
            )
        if not hmac.compare_digest(prev_nolock_oid, cand_nolock_oid):
            raise ReleasePipelineError(
                "REFUSED: tendcf tools/schema bump requires a pin-only release with unchanged site data "
                f"(authenticated non-lock site tree {cand_nolock_oid} != published {prev_nolock_oid})"
            )

    preview_doc: dict[str, Any] = {
        "schema_version": 1,
        "preview_kind": "job-b-prime-preview",
        "site_repo": site_repo,
        "head_commit": approved_head_commit,
        "head_tree": head_tree,
        "job_a_run_id": manifest["job_a_run_id"],
        "previous_release_version": previous_release_version,
        "gate_tools_tendcf_rev": gate_tools_tendcf_rev,
        "site_lock_sha256": site_lock_sha256,
        "job_a_manifest_sha256": manifest_sha256,
        "derived_plugin_set": derived_pset,
        "policy_tree_sha256": policy_sha,
        "policy_tree_changed": policy_tree_changed,
        "workflow_or_signer_change_sha256": effective_workflow_change_sha,
        "migration": migration or schema_version_bumped,
        "v11_host_facts_sha256": v11_host_facts_sha256,
        "recipe_verdicts": verified_recipe_verdicts,
        "removed_hosts": removed_hosts,
        "hosts": per_host_previews,
    }
    preview_bytes = _TUF.jcs_bytes(preview_doc)
    preview_sha256 = _TUF.sha256_prefixed(preview_bytes)

    needs_marker = (
        privileged_hunks_present
        or effective_tools_changed
        or plugin_set_changed
        or effective_workflow_change_sha is not None
        or bool(effective_non_descendant)
        or break_glass
    )
    marker_id: str | None = None
    if needs_marker:
        if verified_cm is None:
            reasons: list[str] = []
            if privileged_hunks_present:
                reasons.append("privileged_hunks_or_policy_tree_changed")
            if effective_tools_changed:
                reasons.append("tools_bump")
            if plugin_set_changed:
                reasons.append("plugin_set_changed")
            if effective_workflow_change_sha is not None:
                reasons.append("workflow_or_signer_change")
            if effective_non_descendant:
                reasons.append("non_descendant_pins")
            if break_glass:
                reasons.append("break_glass")
            raise ReleasePipelineError(
                f"REFUSED: Gate 5 requires a verified external ceremony marker for: {', '.join(reasons)}"
            )
        admits = verified_cm["admits"]
        if privileged_hunks_present and admits.get("privileged_preview_sha256") != preview_sha256:
            raise ReleasePipelineError(
                f"REFUSED: Gate 5 ceremony marker {verified_cm['marker_id']!r} privileged_preview_sha256 mismatch "
                f"(expected {preview_sha256})"
            )
        if effective_tools_changed and admits.get("tools_bump_tendcf_rev") != tendcf_in["rev"]:
            raise ReleasePipelineError(
                f"REFUSED: Gate 5 ceremony marker {verified_cm['marker_id']!r} tools_bump_tendcf_rev mismatch "
                f"(expected {tendcf_in['rev']})"
            )
        if plugin_set_changed and admits.get("plugin_set_sha256") != pset_sha256:
            raise ReleasePipelineError(
                f"REFUSED: Gate 5 ceremony marker {verified_cm['marker_id']!r} plugin_set_sha256 mismatch "
                f"(expected {pset_sha256})"
            )
        if (
            effective_workflow_change_sha is not None
            and admits.get("workflow_or_signer_change_sha256") != effective_workflow_change_sha
        ):
            raise ReleasePipelineError(
                f"REFUSED: Gate 5 ceremony marker {verified_cm['marker_id']!r} workflow_or_signer_change_sha256 mismatch "
                f"(expected {effective_workflow_change_sha})"
            )
        if effective_non_descendant:
            admitted_nd = {
                (e["input"], e["rev"], e["tree"])
                for e in admits.get("non_descendant_pins", ())
                if isinstance(e, dict)
            }
            missing_nd = [p for p in effective_non_descendant if p not in admitted_nd]
            if missing_nd:
                raise ReleasePipelineError(
                    f"REFUSED: Gate 5 ceremony marker {verified_cm['marker_id']!r} missing non_descendant_pins {missing_nd!r}"
                )
        if break_glass:
            bg = admits.get("break_glass")
            if not isinstance(bg, dict) or bg.get("enabled") is not True or not isinstance(bg.get("reason"), str) or not bg["reason"].strip():
                raise ReleasePipelineError(
                    "REFUSED: Gate 5 break-glass release requires ceremony marker admitting break_glass.enabled=true"
                )
        marker_id = str(verified_cm["marker_id"])
    elif verified_cm is not None:
        marker_id = str(verified_cm["marker_id"])

    return GateEvaluationResult(
        manifest=manifest,
        manifest_sha256=manifest_sha256,
        artifacts=artifacts,
        derived_plugin_set=derived_pset,
        plugin_set_sha256=pset_sha256,
        preview_doc=preview_doc,
        preview_bytes=preview_bytes,
        preview_sha256=preview_sha256,
        privileged_hunks_present=privileged_hunks_present,
        ceremony_marker_id=marker_id,
        previous_verified_release=baseline.verified_release,
    )


# ---------------------------------------------------------------------------
# Synthesized / repaired releases: mandatory trusted `verify_patch` handoff gate (issue #205, `V1`-`V4` / `E6`)
# ---------------------------------------------------------------------------
#
# `compiler/tendcf/verify_patch.py` (which needs third-party libraries and so cannot be imported here)
# runs the authoring verifier under the trusted caller's custody (baseline snapshot, oracle, approved
# coordinates, expected handoff digest, durable retry ledger) and signs a `verify-patch-receipt` under an
# enrolled `attestation_keys` key.  Job B' and Job B refuse to continue a release declared synthesized or
# repaired (`VerifyPatchPolicy` supplied) unless that receipt is `VERIFIED`, fresh, signed, bound to the
# release being signed and to the AUTHENTICATED previous release (never anything the proposer wrote), and
# recorded in the trusted ledger with an attempt number inside the retry budget.  Ordinary human-authored
# releases pass no policy and are unchanged.

VERIFY_PATCH_RECEIPT_KIND = "verify-patch-receipt"
VERIFY_PATCH_LEDGER_KIND = "verify-patch-attempt-ledger"
VERIFY_PATCH_MAX_RETRIES = 2
VERIFY_PATCH_GATES = ("V1", "V2", "V3", "V4")
VERIFY_PATCH_MAX_RECEIPT_TTL_SECONDS = 24 * 3600
MAX_VERIFY_PATCH_LEDGER_BYTES = 1024 * 1024
CHANGE_ORIGINS = ("human", "generated")
_VERIFY_PATCH_RECEIPT_KEYS = frozenset(
    {
        "schema_version",
        "attestation_kind",
        "site_repo",
        "head_commit",
        "head_tree",
        "job_a_run_id",
        "site_lock_sha256",
        "job_a_manifest_sha256",
        "previous_release_version",
        "baseline_head_tree",
        "baseline_goals",
        "candidate_goals",
        "custody_sha256",
        "oracle_sha256",
        "proposer_key_ids",
        "chain_id",
        "attempt",
        "verdict",
        "gates",
        "result_sha256",
        "issued_at",
        "expires_at",
        "signer",
        "sig_alg",
        "signature",
    }
)
_VERIFY_PATCH_LEDGER_CHAIN_KEYS = frozenset({"attempts_started", "receipts"})


@dataclasses.dataclass(frozen=True)
class VerifyPatchPolicy:
    """Trusted-caller declaration that a release is synthesized/repaired (never proposer-supplied).

    `expected_custody_sha256` is the custody commitment the trusted caller computed for the inputs it
    holds (`TrustedVerifyPatchCustody.commitment_sha256()`); `proposer_key_ids` names every key that
    authored or repaired the change (canonical `ed25519:<64 hex>` ids, a real collection, not a string), so
    self-approval and covered-signer reuse can be refused."""

    receipt_path: Path
    ledger_path: Path
    expected_custody_sha256: str
    proposer_key_ids: tuple[str, ...]


@dataclasses.dataclass(frozen=True)
class VerifyPatchGateResult:
    raw: bytes
    receipt_sha256: str
    receipt: Mapping[str, Any]
    proposer_key_ids: tuple[str, ...]


def _canonical_proposer_keys(value: Any) -> tuple[str, ...]:
    """Validated, sorted, duplicate-free proposer key ids (a bare string or bytes is never a collection)."""
    if isinstance(value, (str, bytes, bytearray)) or not isinstance(value, (list, tuple, set, frozenset)):
        raise ReleasePipelineError("REFUSED: verify_patch proposer_key_ids must be a collection of key ids")
    keys = list(value)
    if not keys:
        raise ReleasePipelineError("REFUSED: verify_patch policy must name the proposer key ids (self-approval check)")
    for k in keys:
        try:
            _TUF.parse_ed25519_keyid(k, label="verify_patch proposer key id")
        except _TUF.TufReleaseError as exc:
            raise ReleasePipelineError(str(exc)) from exc
    if len(set(keys)) != len(keys):
        raise ReleasePipelineError("REFUSED: verify_patch proposer_key_ids contains duplicates")
    return tuple(sorted(keys))


def enforce_change_origin(change_origin: str, policy: VerifyPatchPolicy | None, break_glass: bool) -> None:
    """Authoritative decision, taken BEFORE any break-glass branch: a generated change always needs the gate."""
    if change_origin not in CHANGE_ORIGINS:
        raise ReleasePipelineError(f"REFUSED: change_origin must be one of {CHANGE_ORIGINS}")
    if change_origin == "generated":
        if break_glass:
            raise ReleasePipelineError("REFUSED: a synthesized/repaired (generated) release can never use break-glass")
        if policy is None:
            raise ReleasePipelineError(
                "REFUSED: a generated change must supply the verify_patch policy (receipt, ledger, custody commitment)"
            )
    elif policy is not None:
        raise ReleasePipelineError(
            "REFUSED: verify_patch policy supplied for a change not declared generated (change_origin must be 'generated')"
        )


def _real_clock() -> datetime.datetime:
    return datetime.datetime.now(datetime.timezone.utc)


def _aware_utc(value: Any, *, label: str) -> datetime.datetime:
    if not isinstance(value, datetime.datetime) or value.tzinfo is None or value.utcoffset() is None:
        raise ReleasePipelineError(f"REFUSED: {label} must be a timezone-aware datetime")
    return value


def _resolve_clock(
    now: datetime.datetime | None, now_fn: Callable[[], datetime.datetime] | None
) -> Callable[[], datetime.datetime]:
    """The boundary clock: an injected `now_fn`, else a fixed test `now`, else the LIVE UTC clock.

    Production signing (`now` unset) therefore re-reads wall-clock time at every boundary; a naive datetime
    from an injected clock is a `ReleasePipelineError`, never a raw `TypeError`.  A supplied `now` is validated
    even when `now_fn` is also given: callers use it as the initial gate time, so it is never left unchecked."""
    fixed = _aware_utc(now, label="now") if now is not None else None
    if now_fn is not None:
        source: Callable[[], datetime.datetime] = now_fn
    elif fixed is not None:
        source = lambda: fixed  # noqa: E731
    else:
        source = _real_clock
    return lambda: _aware_utc(source(), label="signing clock")


# ---- protected change-origin attestation (who decided "human" vs "generated" is never the invoker's flag)

CHANGE_ORIGIN_ATTESTATION_KIND = "change-origin-attestation"
_CHANGE_ORIGIN_ATTESTATION_KEYS = frozenset(
    {
        "schema_version",
        "attestation_kind",
        "site_repo",
        "head_commit",
        "head_tree",
        "job_a_run_id",
        "change_origin",
        "signer",
        "sig_alg",
        "signature",
    }
)


def sign_change_origin_attestation(
    *,
    site_repo: str,
    head_commit: str,
    head_tree: str,
    job_a_run_id: str,
    change_origin: str,
    signer: _TUF.SignerBackend,
) -> bytes:
    """Sign the origin decision for exactly one release identity under an enrolled `attestation_keys` key."""
    if change_origin not in CHANGE_ORIGINS:
        raise ReleasePipelineError(f"REFUSED: change_origin must be one of {CHANGE_ORIGINS}")
    body: dict[str, Any] = {
        "schema_version": 1,
        "attestation_kind": CHANGE_ORIGIN_ATTESTATION_KIND,
        "site_repo": site_repo,
        "head_commit": head_commit,
        "head_tree": head_tree,
        "job_a_run_id": job_a_run_id,
        "change_origin": change_origin,
        "signer": signer.keyid,
        "sig_alg": "ed25519",
    }
    body["signature"] = signer.sign(_TUF.jcs_bytes(body))
    return _TUF.jcs_bytes(body)


def verify_change_origin_attestation(
    raw: bytes,
    *,
    base_trust_root: Mapping[str, Any],
    expected_site_repo: str,
    expected_head_commit: str,
    expected_head_tree: str,
    expected_job_a_run_id: str,
) -> dict[str, Any]:
    doc = _verify_signed_attestation_jcs(
        raw,
        expected_kind=CHANGE_ORIGIN_ATTESTATION_KIND,
        allowed_signers=base_trust_root.get("attestation_keys", ()),
        label="change-origin-attestation.json",
    )
    if set(doc) != _CHANGE_ORIGIN_ATTESTATION_KEYS:
        raise ReleasePipelineError(f"REFUSED: change-origin-attestation has unexpected keys: {sorted(doc)}")
    if doc["change_origin"] not in CHANGE_ORIGINS:
        raise ReleasePipelineError(f"REFUSED: change-origin-attestation change_origin must be one of {CHANGE_ORIGINS}")
    for name, expected in (
        ("site_repo", expected_site_repo),
        ("head_commit", expected_head_commit),
        ("head_tree", expected_head_tree),
        ("job_a_run_id", expected_job_a_run_id),
    ):
        if doc[name] != expected:
            raise ReleasePipelineError(
                f"REFUSED: change-origin-attestation {name} mismatch; the origin decision belongs to another release"
            )
    return doc


class ResolvedChangeOrigin(NamedTuple):
    change_origin: str
    origin_signer: str | None


def resolve_change_origin(
    *,
    explicit: str | None,
    origin_attestation_path: Path | None,
    require_origin_attestation: bool,
    base_trust_root: Mapping[str, Any],
    site_repo: str,
    head_commit: str,
    head_tree: str,
    job_a_run_id: str | None,
    policy: VerifyPatchPolicy | None,
    break_glass: bool,
) -> ResolvedChangeOrigin:
    """The one authoritative origin decision, taken before any approval/break-glass branch.

    With an attestation the signed value wins and a contradicting explicit value is refused; when attestation
    is required (every shipped invocation) its absence is a refusal, break-glass included.  Only the legacy
    (not-required) path may fall back to the caller's own value, defaulting to `human`.  The verified
    attestation signer key id is returned with the origin (`None` without an attestation) so the generated-change
    gate can keep it inside role separation."""
    if explicit is not None and explicit not in CHANGE_ORIGINS:
        raise ReleasePipelineError(f"REFUSED: change_origin must be one of {CHANGE_ORIGINS}")
    attested: str | None = None
    origin_signer: str | None = None
    if origin_attestation_path is not None:
        if job_a_run_id is None:
            raise ReleasePipelineError(
                "REFUSED: a change-origin attestation binds the Job A run id; --expected-job-a-run-id is required"
            )
        try:
            raw = _TUF.read_regular_file_nofollow(
                origin_attestation_path, max_bytes=MAX_FILE_BYTES, label="change-origin-attestation.json"
            )
        except _TUF.TufReleaseError as exc:
            raise ReleasePipelineError(f"REFUSED: change-origin attestation unreadable: {exc}") from exc
        attestation_doc = verify_change_origin_attestation(
            raw,
            base_trust_root=base_trust_root,
            expected_site_repo=site_repo,
            expected_head_commit=head_commit,
            expected_head_tree=head_tree,
            expected_job_a_run_id=job_a_run_id,
        )
        attested = attestation_doc["change_origin"]
        origin_signer = attestation_doc["signer"]
    elif require_origin_attestation:
        raise ReleasePipelineError(
            "REFUSED: a protected change-origin attestation is required (--require-origin-attestation) but none was supplied"
        )
    if attested is not None and explicit is not None and explicit != attested:
        raise ReleasePipelineError(
            f"REFUSED: caller change_origin {explicit!r} contradicts the signed change-origin attestation ({attested!r})"
        )
    origin = attested or explicit or "human"
    enforce_change_origin(origin, policy, break_glass)
    return ResolvedChangeOrigin(origin, origin_signer)


def assert_verify_patch_receipt_fresh(receipt: Mapping[str, Any], at: datetime.datetime) -> None:
    """Re-check a verified receipt's validity window at the instant a signature is about to be made."""
    try:
        issued = _TUF.parse_utc_timestamp(receipt["issued_at"], label="receipt.issued_at")
        expires = _TUF.parse_utc_timestamp(receipt["expires_at"], label="receipt.expires_at")
    except (_TUF.TufReleaseError, KeyError) as exc:
        raise ReleasePipelineError("REFUSED: verify-patch-receipt validity window unreadable") from exc
    if at < issued or at >= expires:
        raise ReleasePipelineError("REFUSED: verify-patch-receipt expired before signing (stale evidence)")


def _goal_targets(files: Mapping[str, bytes], *, label: str) -> dict[str, tuple[bytes, dict[str, Any]]]:
    """`{slug: (bytes, doc)}` for `targets/<slug>.goal.json` entries; every goal must name a canonical host key."""
    out: dict[str, tuple[bytes, dict[str, Any]]] = {}
    hosts: set[str] = set()
    for tpath in sorted(files):
        if not (tpath.startswith("targets/") and tpath.endswith(".goal.json")) or tpath.count("/") != 1:
            continue
        slug = tpath[len("targets/") : -len(".goal.json")]
        data = files[tpath]
        try:
            doc = json.loads(data.decode("utf-8"))
        except (ValueError, UnicodeDecodeError) as exc:
            raise ReleasePipelineError(f"REFUSED: {label} Goal-File {tpath!r} is not valid JSON") from exc
        host = doc.get("host") if isinstance(doc, dict) else None
        if not isinstance(host, str) or not _TUF.ED25519_KEY_ID_RE.match(host) or host in hosts:
            raise ReleasePipelineError(f"REFUSED: {label} Goal-File {tpath!r} lacks a unique canonical host key")
        hosts.add(host)
        out[slug] = (data, doc)
    return out


def _goal_identities(goals: Mapping[str, tuple[bytes, dict[str, Any]]]) -> dict[str, dict[str, str]]:
    return {s: {"host_key": d["host"], "sha256": _TUF.sha256_prefixed(b)} for s, (b, d) in sorted(goals.items())}


def _device_trust_keys(goals: Mapping[str, tuple[bytes, dict[str, Any]]]) -> dict[str, set[str]]:
    """Schema v11 `device-trust` `advisor-key` enrollments (any state): `{role: {key id}}`."""
    roles: dict[str, set[str]] = {"owner": set(), "covered-signer": set()}
    for slug, (_, doc) in goals.items():
        try:
            entries = doc["domains"]["device-trust"]["entries"]
            ak = entries.get("advisor-key", {}) if isinstance(entries, dict) else None
        except (KeyError, TypeError):
            ak = None
        if not isinstance(ak, dict):
            raise ReleasePipelineError(f"REFUSED: Goal-File {slug!r} has no readable device-trust entries")
        for kid, val in ak.items():
            role = val.get("role") if isinstance(val, dict) else None
            if role not in roles or not isinstance(kid, str) or not _TUF.ED25519_KEY_ID_RE.match(kid):
                raise ReleasePipelineError(f"REFUSED: Goal-File {slug!r} has a malformed advisor-key entry")
            roles[role].add(kid)
    return roles


def _previous_goals(previous: _TUF.VerifiedRelease | None) -> dict[str, tuple[bytes, dict[str, Any]]]:
    if previous is None:
        raise ReleasePipelineError("REFUSED: verify_patch gate requires an authenticated previous release (E6)")
    files: dict[str, bytes] = {}
    for tpath in sorted(previous.targets.targets):
        if tpath.startswith("targets/") and tpath.endswith(".goal.json") and tpath.count("/") == 1:
            data = previous.target_bytes.get(tpath)
            if data is None:
                raise ReleasePipelineError(f"REFUSED: authenticated previous release missing in-memory bytes for {tpath!r}")
            files[tpath] = data
    goals = _goal_targets(files, label="authenticated previous release")
    if not goals:
        raise ReleasePipelineError("REFUSED: authenticated previous release carries no goal baseline (E6)")
    return goals


def derive_verify_patch_baseline(previous: _TUF.VerifiedRelease | None) -> tuple[dict[str, dict[str, str]], str]:
    """Baseline of the AUTHENTICATED previous release: `({slug: {"host_key", "sha256"}}, source tree id)`.

    Slug and Ed25519 host key form ONE key space across custody, `verify_patch` and the receipt.  This is the
    only legitimate source of the `approved_baseline_goals` / `approved_baseline_head_tree` custody inputs
    (`E6`); the bytes are the ones `verify_tuf_release` already authenticated."""
    goals = _previous_goals(previous)
    assert previous is not None
    tree = previous.targets.custom.get("site_private_tree")
    if not isinstance(tree, str) or not _TUF.GIT_HASH_RE.match(tree):
        raise ReleasePipelineError("REFUSED: authenticated previous release carries no valid source tree (E6)")
    return _goal_identities(goals), tree


def _tuf_role_keyids(
    trusted_root_bytes: bytes, previous: _TUF.VerifiedRelease | None, now: datetime.datetime
) -> set[str]:
    try:
        root = _TUF.verify_root_chain(trusted_root_bytes, now=now)
    except _TUF.TufReleaseError as exc:
        raise ReleasePipelineError(str(exc)) from exc
    keys: set[str] = set()
    for spec in root.roles.values():
        keys |= set(spec.keyids)
    if previous is not None:
        for spec in previous.root.roles.values():
            keys |= set(spec.keyids)
    return keys


_VERIFY_PATCH_ALIAS_MAX_HOPS = 8


def _close_fd_quietly(fd: int) -> None:
    """Release a descriptor on a cleanup path; a failing close never masks the original outcome."""
    try:
        os.close(fd)
    except OSError:
        pass


def _open_verify_patch_ledger_dir(path: Path | str) -> int:
    """Walk the ORIGINAL ledger path from `/` component by component with no-follow opens (no `realpath`).

    Absolute, below `/`, no `..`.  Ancestors: owned by the account or root and not group/other-writable (a
    sticky directory excepted); leaf: owned by the account and closed to group/other.  Only exact root-owned
    system aliases (macOS `/var`, `/tmp`, `/etc`) in a root-owned closed directory are followed, never as the
    leaf and at most `_VERIFY_PATCH_ALIAS_MAX_HOPS` times; every other symlink is refused.  An alias target may
    use `..` (Linux `/var/run -> ../run`): it is the real parent of an already-verified directory."""
    raw = os.fspath(path)
    if "\x00" in raw or not os.path.isabs(raw):
        raise ReleasePipelineError("REFUSED: verify_patch ledger directory path must be absolute")
    comps = [c for c in raw.split(os.sep) if c not in ("", ".")]
    if not comps or ".." in comps:
        raise ReleasePipelineError(
            "REFUSED: verify_patch ledger directory must be below / and its path may not contain '..'"
        )
    pending = list(reversed(comps))
    euid = os.geteuid()
    hops = 0
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)

    def check_ancestor(st: os.stat_result) -> None:
        if st.st_uid not in (0, euid) or (st.st_mode & 0o022 and not st.st_mode & stat.S_ISVTX):
            raise ReleasePipelineError("REFUSED: verify_patch ledger path has an untrusted or writable ancestor")

    try:
        fd = os.open(os.sep, flags)
    except OSError as exc:
        raise ReleasePipelineError("REFUSED: verify_patch attempt ledger directory unavailable") from exc
    try:
        check_ancestor(os.fstat(fd))
        while pending:
            part = pending.pop()
            last = not pending
            try:
                nxt = os.open(part, flags, dir_fd=fd)
            except OSError as exc:
                if exc.errno not in (errno.ELOOP, errno.ENOTDIR) or last:
                    raise
                parent = os.fstat(fd)
                lst = os.lstat(part, dir_fd=fd)
                if not (stat.S_ISLNK(lst.st_mode) and lst.st_uid == 0 and parent.st_uid == 0 and not parent.st_mode & 0o022):
                    raise ReleasePipelineError(
                        "REFUSED: verify_patch ledger path contains a symlink or a non-directory"
                    ) from exc
                hops += 1
                target = os.readlink(part, dir_fd=fd)
                tparts = [c for c in target.split(os.sep) if c not in ("", ".")]
                if hops > _VERIFY_PATCH_ALIAS_MAX_HOPS or "\x00" in target or not tparts:
                    raise ReleasePipelineError("REFUSED: verify_patch ledger path alias is not acceptable") from exc
                pending.extend(reversed(tparts))
                if target.startswith(os.sep):
                    # Open the replacement BEFORE releasing the current descriptor: if this open fails the handlers
                    # below still own exactly one live `fd`, never a stale (possibly reused) number.
                    root_fd = os.open(os.sep, flags)
                    stale, fd = fd, root_fd
                    _close_fd_quietly(stale)
                continue
            stale, fd = fd, nxt
            _close_fd_quietly(stale)
            st = os.fstat(fd)
            if not stat.S_ISDIR(st.st_mode):
                raise ReleasePipelineError("REFUSED: verify_patch ledger path component is not a directory")
            if last:
                if st.st_uid != euid or st.st_mode & 0o077:
                    raise ReleasePipelineError(
                        "REFUSED: verify_patch ledger directory must be owned by the verifying account and closed to group/other"
                    )
            else:
                check_ancestor(st)
        return fd
    except ReleasePipelineError:
        _close_fd_quietly(fd)
        raise
    except OSError as exc:
        _close_fd_quietly(fd)
        raise ReleasePipelineError(f"REFUSED: verify_patch attempt ledger directory unavailable ({type(exc).__name__})") from exc


@contextlib.contextmanager
def _owned_ledger_fd(fd: int, what: str) -> Iterator[int]:
    """Own `fd` for the block.  An exception already in flight is preserved (the close is then best-effort);
    on a clean exit a failing `close` is a `ReleasePipelineError`, never silently discarded."""
    try:
        yield fd
    except BaseException:
        _close_fd_quietly(fd)
        raise
    try:
        os.close(fd)
    except OSError as exc:
        raise ReleasePipelineError(
            f"REFUSED: verify_patch attempt ledger {what} could not be released ({type(exc).__name__})"
        ) from exc


def _read_verify_patch_ledger(path: Path) -> dict[str, Any]:
    raw_path = os.fspath(path)
    path = Path(raw_path)
    name = path.name
    if name in ("", ".", "..") or "\x00" in raw_path or raw_path.endswith(os.sep) or raw_path.endswith(os.sep + "."):
        raise ReleasePipelineError("REFUSED: invalid verify_patch attempt ledger file name")
    dir_fd = _open_verify_patch_ledger_dir(path.parent)
    with _owned_ledger_fd(dir_fd, "directory"):
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NONBLOCK", 0)
        try:
            fd = os.open(name, flags, dir_fd=dir_fd)
        except OSError as exc:
            raise ReleasePipelineError(
                f"REFUSED: verify_patch attempt ledger unavailable ({type(exc).__name__}); a missing ledger is never an empty one"
            ) from exc
        with _owned_ledger_fd(fd, "file"):
            try:
                st = os.fstat(fd)
            except OSError as exc:
                raise ReleasePipelineError(
                    f"REFUSED: verify_patch attempt ledger unreadable ({type(exc).__name__})"
                ) from exc
            if not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid() or st.st_mode & 0o077:
                raise ReleasePipelineError(
                    "REFUSED: verify_patch attempt ledger must be a private regular file owned by the verifying account"
                )
            chunks: list[bytes] = []
            total = 0
            while True:
                try:
                    buf = os.read(fd, 1 << 16)
                except OSError as exc:
                    raise ReleasePipelineError(f"REFUSED: verify_patch attempt ledger unreadable ({type(exc).__name__})") from exc
                if not buf:
                    break
                total += len(buf)
                if total > MAX_VERIFY_PATCH_LEDGER_BYTES:
                    raise ReleasePipelineError("REFUSED: verify_patch attempt ledger too large")
                chunks.append(buf)
            raw = b"".join(chunks)
    try:
        doc = _TUF.parse_canonical_json_bytes(raw, label="verify-patch attempt ledger")
    except _TUF.TufReleaseError as exc:
        raise ReleasePipelineError(str(exc)) from exc
    if (
        set(doc) != {"schema_version", "ledger_kind", "chains"}
        or isinstance(doc["schema_version"], bool)
        or doc["schema_version"] != 1
        or doc["ledger_kind"] != VERIFY_PATCH_LEDGER_KIND
        or not isinstance(doc["chains"], dict)
    ):
        raise ReleasePipelineError("REFUSED: verify_patch attempt ledger malformed")
    for cid, rec in doc["chains"].items():
        if not isinstance(cid, str) or not _TUF.PREFIXED_SHA256_RE.match(cid) or not isinstance(rec, dict):
            raise ReleasePipelineError("REFUSED: verify_patch attempt ledger malformed (chain)")
        if set(rec) != _VERIFY_PATCH_LEDGER_CHAIN_KEYS:
            raise ReleasePipelineError("REFUSED: verify_patch attempt ledger malformed (chain keys)")
        started, receipts = rec["attempts_started"], rec["receipts"]
        if isinstance(started, bool) or not isinstance(started, int) or not 0 <= started <= VERIFY_PATCH_MAX_RETRIES + 1:
            raise ReleasePipelineError("REFUSED: verify_patch attempt ledger malformed (attempts_started)")
        if not isinstance(receipts, dict) or len(receipts) > started:
            raise ReleasePipelineError("REFUSED: verify_patch attempt ledger malformed (receipts)")
        seen: set[int] = set()
        for sha, att in receipts.items():
            if (
                not isinstance(sha, str)
                or not _TUF.PREFIXED_SHA256_RE.match(sha)
                or isinstance(att, bool)
                or not isinstance(att, int)
                or not 0 <= att < started
                or att in seen
            ):
                raise ReleasePipelineError("REFUSED: verify_patch attempt ledger malformed (receipt record)")
            seen.add(att)
    return doc


def verify_verify_patch_receipt(
    raw: bytes,
    *,
    base_trust_root: Mapping[str, Any],
    policy: VerifyPatchPolicy,
    expected_site_repo: str,
    expected_head_commit: str,
    expected_head_tree: str,
    expected_job_a_run_id: str,
    expected_site_lock_sha256: str,
    expected_job_a_manifest_sha256: str,
    expected_previous_release_version: int,
    previous_verified_release: _TUF.VerifiedRelease | None,
    candidate_artifacts: Mapping[str, bytes],
    now: datetime.datetime | None = None,
) -> tuple[dict[str, Any], str]:
    """Verify the signed receipt against THIS pipeline's own recomputed state; returns `(receipt, sha256)`."""
    current_time = now or datetime.datetime.now(datetime.timezone.utc)
    doc = _verify_signed_attestation_jcs(
        raw,
        expected_kind=VERIFY_PATCH_RECEIPT_KIND,
        allowed_signers=base_trust_root.get("attestation_keys", ()),
        label="verify-patch-receipt.json",
    )
    if set(doc) != _VERIFY_PATCH_RECEIPT_KEYS:
        raise ReleasePipelineError(f"REFUSED: verify-patch-receipt has unexpected keys: {sorted(doc)}")
    receipt_sha = _TUF.sha256_prefixed(raw)
    try:
        issued = _TUF.parse_utc_timestamp(doc["issued_at"], label="receipt.issued_at")
        expires = _TUF.parse_utc_timestamp(doc["expires_at"], label="receipt.expires_at")
    except _TUF.TufReleaseError as exc:
        raise ReleasePipelineError(str(exc)) from exc
    if expires <= issued or (expires - issued).total_seconds() > VERIFY_PATCH_MAX_RECEIPT_TTL_SECONDS:
        raise ReleasePipelineError("REFUSED: verify-patch-receipt validity window is empty or longer than 24h")
    if current_time < issued or current_time >= expires:
        raise ReleasePipelineError("REFUSED: verify-patch-receipt expired or not yet valid")

    # Field shapes (a signed receipt is still data this code interprets).
    for name in ("result_sha256", "chain_id", "oracle_sha256", "custody_sha256"):
        if not isinstance(doc[name], str) or not _TUF.PREFIXED_SHA256_RE.match(doc[name]):
            raise ReleasePipelineError(f"REFUSED: verify-patch-receipt {name} is not a canonical sha256 digest")
    if not isinstance(doc["baseline_head_tree"], str) or not _TUF.GIT_HASH_RE.match(doc["baseline_head_tree"]):
        raise ReleasePipelineError("REFUSED: verify-patch-receipt baseline_head_tree is not a git object id")

    # Verdict: only a complete VERIFIED run passes; INCONCLUSIVE / FAILED / missing gates never do.
    verdict = doc["verdict"]
    if verdict != "VERIFIED":
        raise ReleasePipelineError(
            f"REFUSED: verify_patch verdict is {verdict!r}, not 'VERIFIED' (INCONCLUSIVE and FAILED never pass)"
        )
    gates = doc["gates"]
    if not isinstance(gates, dict) or gates != {g: "VERIFIED" for g in VERIFY_PATCH_GATES}:
        raise ReleasePipelineError("REFUSED: verify_patch receipt does not show V1-V4 all VERIFIED")

    # Release identity bound to this very release.
    for name, expected in (
        ("site_repo", expected_site_repo),
        ("head_commit", expected_head_commit),
        ("head_tree", expected_head_tree),
        ("job_a_run_id", expected_job_a_run_id),
        ("site_lock_sha256", expected_site_lock_sha256),
        ("job_a_manifest_sha256", expected_job_a_manifest_sha256),
        ("custody_sha256", policy.expected_custody_sha256),
    ):
        if doc[name] != expected:
            raise ReleasePipelineError(
                f"REFUSED: verify-patch-receipt {name} mismatch; verification does not carry to this release "
                "(stale, re-targeted or tampered handoff)"
            )

    # The proposers the receipt was issued for are exactly the ones this gate is told about.
    if doc["proposer_key_ids"] != list(_canonical_proposer_keys(policy.proposer_key_ids)):
        raise ReleasePipelineError(
            "REFUSED: verify-patch-receipt proposer_key_ids differ from the declared proposer set"
        )

    # E6: the baseline the verifier compared against must be the AUTHENTICATED previous release.
    if (
        isinstance(doc["previous_release_version"], bool)
        or doc["previous_release_version"] != expected_previous_release_version
        or expected_previous_release_version < 1
    ):
        raise ReleasePipelineError(
            "REFUSED: verify-patch-receipt previous_release_version does not match the authenticated previous release (stale baseline)"
        )
    auth_goals, auth_tree = derive_verify_patch_baseline(previous_verified_release)
    if doc["baseline_goals"] != auth_goals or doc["baseline_head_tree"] != auth_tree:
        raise ReleasePipelineError(
            "REFUSED: verify-patch-receipt baseline does not match the authenticated previous release (stale baseline, E6)"
        )
    actual_goals = _goal_identities(_goal_targets(candidate_artifacts, label="Job A artifacts"))
    if not actual_goals or doc["candidate_goals"] != actual_goals:
        raise ReleasePipelineError(
            "REFUSED: verify-patch-receipt candidate Goal-Files (slug, host key, digest) differ from the Job A artifacts being signed (handoff digest mismatch)"
        )

    # Retry budget comes from the trusted ledger, never from the receipt alone.
    attempt = doc["attempt"]
    if isinstance(attempt, bool) or not isinstance(attempt, int) or not 0 <= attempt <= VERIFY_PATCH_MAX_RETRIES:
        raise ReleasePipelineError(
            f"REFUSED: verify-patch-receipt attempt {attempt!r} outside the retry budget (<= {VERIFY_PATCH_MAX_RETRIES} retries)"
        )
    ledger = _read_verify_patch_ledger(policy.ledger_path)
    chain = ledger["chains"].get(doc["chain_id"])
    if chain is None or not 1 <= chain["attempts_started"]:
        raise ReleasePipelineError(
            "REFUSED: verify_patch attempt ledger has no in-budget record for this chain (retry budget spent or unknown chain)"
        )
    recorded = chain["receipts"].get(receipt_sha)
    if recorded is None or recorded != attempt or attempt >= chain["attempts_started"]:
        raise ReleasePipelineError(
            "REFUSED: verify-patch-receipt is not recorded in the trusted attempt ledger with this attempt number "
            "(a proposer-supplied or reset attempt count is never trusted)"
        )
    return doc, receipt_sha


def enforce_verify_patch_gate(
    policy: VerifyPatchPolicy,
    *,
    base_trust_root: Mapping[str, Any],
    trusted_tuf_root_bytes: bytes,
    site_repo: str,
    head_commit: str,
    head_tree: str,
    job_a_run_id: str,
    site_lock_sha256: str,
    previous_release_version: int,
    eval_res: GateEvaluationResult,
    approval_signer: str | None,
    human_review_signer: str | None = None,
    release_signer_keyids: Sequence[str] = (),
    change_origin: str = "generated",
    origin_signer: str | None = None,
    break_glass: bool = False,
    now: datetime.datetime | None = None,
) -> VerifyPatchGateResult:
    """Mandatory Job B'/Job B gate for a synthesized/repaired release."""
    enforce_change_origin(change_origin, policy, break_glass)
    if change_origin != "generated":
        raise ReleasePipelineError("REFUSED: verify_patch gate applies to generated changes only")
    if previous_release_version < 1:
        raise ReleasePipelineError(
            "REFUSED: a synthesized/repaired release needs an authenticated previous release baseline (E6)"
        )
    if not isinstance(policy.expected_custody_sha256, str) or not _TUF.PREFIXED_SHA256_RE.match(policy.expected_custody_sha256):
        raise ReleasePipelineError("REFUSED: verify_patch policy needs the trusted caller's custody commitment")
    proposers = _canonical_proposer_keys(policy.proposer_key_ids)
    current_time = now or datetime.datetime.now(datetime.timezone.utc)
    try:
        raw = _TUF.read_regular_file_nofollow(policy.receipt_path, max_bytes=MAX_FILE_BYTES, label="verify-patch-receipt.json")
    except _TUF.TufReleaseError as exc:
        raise ReleasePipelineError(f"REFUSED: synthesized/repaired release lacks verify_patch evidence: {exc}") from exc
    doc, receipt_sha = verify_verify_patch_receipt(
        raw,
        base_trust_root=base_trust_root,
        policy=policy,
        expected_site_repo=site_repo,
        expected_head_commit=head_commit,
        expected_head_tree=head_tree,
        expected_job_a_run_id=job_a_run_id,
        expected_site_lock_sha256=site_lock_sha256,
        expected_job_a_manifest_sha256=eval_res.manifest_sha256,
        expected_previous_release_version=previous_release_version,
        previous_verified_release=eval_res.previous_verified_release,
        candidate_artifacts=eval_res.artifacts,
        now=current_time,
    )

    # L3/L4: role separation.  The proposer never signs, approves or releases its own change.
    attest = set(base_trust_root.get("attestation_keys", ()))
    ceremony = set(base_trust_root.get("ceremony_keys", ()))
    if attest & ceremony:
        raise ReleasePipelineError(
            "REFUSED: attestation_keys and ceremony_keys overlap; synthesized/repaired releases need independent roles"
        )
    tuf_roles = _tuf_role_keyids(trusted_tuf_root_bytes, eval_res.previous_verified_release, current_time)
    prior = _device_trust_keys(_previous_goals(eval_res.previous_verified_release))
    cand = _device_trust_keys(_goal_targets(eval_res.artifacts, label="Job A artifacts"))
    device_keys = prior["owner"] | prior["covered-signer"] | cand["owner"] | cand["covered-signer"]
    covered = attest | ceremony
    signers = {k for k in (doc["signer"], approval_signer, human_review_signer, origin_signer) if k} | set(
        release_signer_keyids
    )
    if set(proposers) & (covered | signers):
        raise ReleasePipelineError(
            "REFUSED: a proposer key is enrolled as, or acts as, a verifier/approver/release signer "
            "(self-approval or covered-signer use on synthesized/repaired changes)"
        )
    if set(proposers) & tuf_roles:
        raise ReleasePipelineError("REFUSED: a proposer key is enrolled in a TUF root role (root/targets/snapshot/timestamp)")
    if set(proposers) & device_keys:
        raise ReleasePipelineError(
            "REFUSED: a proposer key is enrolled as a Schema v11 owner/covered-signer device-trust key (covered-signer use)"
        )
    if set(release_signer_keyids) & covered:
        raise ReleasePipelineError(
            "REFUSED: TUF release signers must not be attestation or ceremony keys (covered-signer use)"
        )
    # An explicitly enrolled `owner` may review; a `covered-signer` (an automation/organisational key whose
    # updates a grant covers) may neither sit in ceremony_keys nor authorize the human preview.
    covered_signers = prior["covered-signer"] | cand["covered-signer"]
    if ceremony & covered_signers:
        raise ReleasePipelineError(
            "REFUSED: a ceremony key is enrolled as a Schema v11 covered-signer device-trust key (covered-signer use)"
        )
    if human_review_signer and human_review_signer in covered_signers:
        raise ReleasePipelineError(
            "REFUSED: the human-preview signer is a Schema v11 covered-signer device-trust key (covered-signer use)"
        )
    machine_signers = {k for k in (doc["signer"], approval_signer, origin_signer) if k} | set(release_signer_keyids)
    if machine_signers & device_keys:
        raise ReleasePipelineError(
            "REFUSED: a verifier/approver/release signer is a Schema v11 owner/covered-signer device-trust key (covered-signer use)"
        )
    return VerifyPatchGateResult(raw, receipt_sha, doc, proposers)


# ---------------------------------------------------------------------------
# Job B' (produce preview + signed approval) & Job B (verify + TUF sign)
# ---------------------------------------------------------------------------


def run_job_b_prime(
    *,
    site_repo: str,
    head_commit: str,
    head_tree: str,
    job_b_prime_run_id: str,
    gate_tools_tendcf_rev: str,
    base_trust_root_path: Path,
    trusted_tuf_root_path: Path,
    site_lock_path: Path,
    manifest_path: Path,
    artifacts_dir: Path,
    output_dir: Path,
    attestation_signer: _TUF.SignerBackend,
    base_commit: str | None = None,
    previous_release_version: int = 0,
    previous_release_dir: Path | None = None,
    previous_hwm: _TUF.HighWaterMarkState | None = None,
    first_release_bootstrap_path: Path | None = None,
    expected_gate_tools_tree: str | None = None,
    expected_bootstrap_run_id: str | None = None,
    expected_job_a_run_id: str | None = None,
    expected_ai_review_run_id: str | None = None,
    plugins_toml_path: Path | None = None,
    previous_plugins_toml_path: Path | None = None,
    site_root: Path | None = None,
    previous_site_root: Path | None = None,
    pin_repos: Mapping[str, Path] | None = None,
    previous_site_lock_path: Path | None = None,
    ceremony_marker_path: Path | None = None,
    host_ceilings: Mapping[str, int] | None = None,
    require_host_ceilings: bool = False,
    host_private_values: Mapping[str, Sequence[str]] | None = None,
    recipe_verdicts: Any = None,
    recipe_entrypoints: Mapping[str, str] | None = None,
    migration: bool = False,
    tools_changed: bool = False,
    workflow_or_signer_change_sha256: str | None = None,
    non_descendant_pins: Sequence[tuple[str, str, str]] = (),
    approval_ttl_seconds: int = 24 * 3600,
    goal_validator: Callable[[str, Path], None] | None = None,
    host_v11_facts: Mapping[str, Mapping[str, Any]] | None = None,
    verify_patch_policy: VerifyPatchPolicy | None = None,
    change_origin: str | None = None,
    origin_attestation_path: Path | None = None,
    require_origin_attestation: bool = False,
    now_fn: Callable[[], datetime.datetime] | None = None,
    now: datetime.datetime | None = None,
) -> tuple[GateEvaluationResult, bytes]:
    """Run plugin-free Job B': evaluate Gates 1/3–5, write `preview.json` and signed `job-b-prime-approval.json`."""
    if require_origin_attestation and origin_attestation_path is None:  # before anything is read
        resolve_change_origin(
            explicit=change_origin,
            origin_attestation_path=None,
            require_origin_attestation=True,
            base_trust_root={},
            site_repo=site_repo,
            head_commit=head_commit,
            head_tree=head_tree,
            job_a_run_id=expected_job_a_run_id,
            policy=verify_patch_policy,
            break_glass=False,
        )
    clock = _resolve_clock(now, now_fn)
    current_time = _aware_utc(now, label="now") if now is not None else clock()
    if not _TUF.RUN_ID_RE.match(job_b_prime_run_id):
        raise ReleasePipelineError(f"REFUSED: invalid job_b_prime_run_id {job_b_prime_run_id!r}")
    if not _TUF.GIT_HASH_RE.match(gate_tools_tendcf_rev):
        raise ReleasePipelineError(f"REFUSED: invalid gate_tools_tendcf_rev {gate_tools_tendcf_rev!r}")
    if base_commit is not None and not _TUF.GIT_HASH_RE.match(base_commit):
        raise ReleasePipelineError(f"REFUSED: invalid base_commit {base_commit!r}")
    if approval_ttl_seconds < 60:
        raise ReleasePipelineError("REFUSED: approval_ttl_seconds must be >= 60")

    base_tr, _ = load_trust_root_plugin_free(base_trust_root_path)
    change_origin, origin_signer = resolve_change_origin(  # authoritative origin, bound to this release identity
        explicit=change_origin,
        origin_attestation_path=origin_attestation_path,
        require_origin_attestation=require_origin_attestation,
        base_trust_root=base_tr,
        site_repo=site_repo,
        head_commit=head_commit,
        head_tree=head_tree,
        job_a_run_id=expected_job_a_run_id,
        policy=verify_patch_policy,
        break_glass=False,
    )
    if attestation_signer.keyid not in base_tr.get("attestation_keys", ()):
        raise ReleasePipelineError(
            f"REFUSED: attestation signer {attestation_signer.keyid!r} is not enrolled in "
            "protected-base site-trust-root.json attestation_keys"
        )
    site_lock_doc, _, site_lock_sha256 = load_site_lock_plugin_free(site_lock_path)
    if previous_site_lock_path is not None:
        prev_lock_doc, _, prev_lock_sha256 = load_site_lock_plugin_free(previous_site_lock_path)
    else:
        prev_lock_doc, prev_lock_sha256 = None, None
    try:
        trusted_root_bytes = _TUF.read_regular_file_nofollow(
            trusted_tuf_root_path, max_bytes=MAX_FILE_BYTES, label="trusted TUF root.json"
        )
    except _TUF.TufReleaseError as exc:
        raise ReleasePipelineError(str(exc)) from exc

    eval_res = evaluate_gates_3_to_5(
        site_repo=site_repo,
        approved_head_commit=head_commit,
        head_tree=head_tree,
        gate_tools_tendcf_rev=gate_tools_tendcf_rev,
        base_trust_root=base_tr,
        trusted_tuf_root_bytes=trusted_root_bytes,
        site_lock_doc=site_lock_doc,
        site_lock_sha256=site_lock_sha256,
        manifest_path=manifest_path,
        artifacts_dir=artifacts_dir,
        previous_release_version=previous_release_version,
        previous_release_dir=previous_release_dir,
        previous_hwm=previous_hwm,
        first_release_bootstrap_path=first_release_bootstrap_path,
        expected_gate_tools_tree=expected_gate_tools_tree,
        expected_bootstrap_run_id=expected_bootstrap_run_id,
        expected_job_a_run_id=expected_job_a_run_id,
        expected_ai_review_run_id=job_b_prime_run_id,
        plugins_toml_path=plugins_toml_path,
        previous_plugins_toml_path=previous_plugins_toml_path,
        site_root=site_root,
        previous_site_root=previous_site_root,
        pin_repos=pin_repos,
        previous_site_lock_doc=prev_lock_doc,
        previous_site_lock_sha256=prev_lock_sha256,
        ceremony_marker_path=ceremony_marker_path,
        host_ceilings=host_ceilings,
        require_host_ceilings=require_host_ceilings,
        host_private_values=host_private_values,
        recipe_verdicts=recipe_verdicts,
        recipe_entrypoints=recipe_entrypoints,
        migration=migration,
        tools_changed=tools_changed,
        workflow_or_signer_change_sha256=workflow_or_signer_change_sha256,
        non_descendant_pins=non_descendant_pins,
        break_glass=False,
        goal_validator=goal_validator,
        host_v11_facts=host_v11_facts,
        now=current_time,
    )

    unsigned_approval: dict[str, Any] = {
        "schema_version": 1,
        "attestation_kind": "job-b-prime-approval",
        "site_repo": site_repo,
        "head_commit": head_commit,
        "head_tree": head_tree,
        "job_a_run_id": eval_res.manifest["job_a_run_id"],
        "job_b_prime_run_id": job_b_prime_run_id,
        "site_lock_sha256": site_lock_sha256,
        "job_a_manifest_sha256": eval_res.manifest_sha256,
        "previous_release_version": previous_release_version,
        "gate_tools_tendcf_rev": gate_tools_tendcf_rev,
        "derived_plugin_set": eval_res.derived_plugin_set,
        "preview_sha256": eval_res.preview_sha256,
        "privileged_hunks_present": eval_res.privileged_hunks_present,
        "ceremony_marker_id": eval_res.ceremony_marker_id,
        "migration": migration,
        "issued_at": _TUF.format_utc_timestamp(current_time),
        "expires_at": _TUF.format_utc_timestamp(current_time + datetime.timedelta(seconds=approval_ttl_seconds)),
    }
    if base_commit is not None:
        unsigned_approval["base_commit"] = base_commit
    receipt_bytes: bytes | None = None
    if verify_patch_policy is not None:
        # Synthesized/repaired release: no approval is signed without a trusted, VERIFIED, ledger-recorded receipt.
        gate = enforce_verify_patch_gate(
            verify_patch_policy,
            base_trust_root=base_tr,
            trusted_tuf_root_bytes=trusted_root_bytes,
            site_repo=site_repo,
            head_commit=head_commit,
            head_tree=head_tree,
            job_a_run_id=str(eval_res.manifest["job_a_run_id"]),
            site_lock_sha256=site_lock_sha256,
            previous_release_version=previous_release_version,
            eval_res=eval_res,
            approval_signer=attestation_signer.keyid,
            change_origin=change_origin,
            origin_signer=origin_signer,
            now=current_time,
        )
        receipt_bytes = gate.raw
        unsigned_approval["verify_patch_receipt_sha256"] = gate.receipt_sha256
        unsigned_approval["verify_patch_proposer_key_ids"] = list(gate.proposer_key_ids)
        unsigned_approval["change_origin"] = "generated"
        # The clock may have advanced since the gate ran: re-check at the signing boundary.
        assert_verify_patch_receipt_fresh(gate.receipt, clock())
    approval_bytes = sign_job_b_prime_approval(unsigned_approval, attestation_signer)
    verify_job_b_prime_approval_bytes(
        approval_bytes,
        base_trust_root=base_tr,
        expected_site_repo=site_repo,
        expected_approved_head_commit=head_commit,
        expected_merged_tree=head_tree,
        expected_job_a_run_id=eval_res.manifest["job_a_run_id"],
        expected_site_lock_sha256=site_lock_sha256,
        expected_job_a_manifest_sha256=eval_res.manifest_sha256,
        expected_previous_release_version=previous_release_version,
        expected_gate_tools_tendcf_rev=gate_tools_tendcf_rev,
        expected_base_commit=base_commit,
        expected_job_b_prime_run_id=job_b_prime_run_id,
        now=current_time,
    )
    output_dir.mkdir(parents=True, exist_ok=True)
    _TUF.atomic_write_bytes(output_dir / "preview.json", eval_res.preview_bytes, mode=0o644)
    if receipt_bytes is not None:
        _TUF.atomic_write_bytes(output_dir / "verify-patch-receipt.json", receipt_bytes, mode=0o644)
    _TUF.atomic_write_bytes(output_dir / "job-b-prime-approval.json", approval_bytes, mode=0o644)
    return eval_res, approval_bytes


def run_job_b(
    *,
    site_repo: str,
    approved_head_commit: str,
    merge_commit: str,
    merged_tree: str,
    gate_tools_tendcf_rev: str,
    base_trust_root_path: Path,
    trusted_tuf_root_path: Path,
    site_lock_path: Path,
    manifest_path: Path,
    artifacts_dir: Path,
    output_release_dir: Path,
    targets_signers: Sequence[_TUF.SignerBackend],
    snapshot_signers: Sequence[_TUF.SignerBackend],
    timestamp_signers: Sequence[_TUF.SignerBackend],
    expected_base_commit: str | None = None,
    expected_job_a_run_id: str | None = None,
    expected_job_b_prime_run_id: str | None = None,
    expected_reviewed_preview_sha256: str | None = None,
    human_review_path: Path | None = None,
    expected_gate_tools_tree: str | None = None,
    expected_bootstrap_run_id: str | None = None,
    signer_backend: str = "ci-env-secret",
    signer_path: str = "job-b-ci",
    approval_path: Path | None = None,
    previous_release_version: int = 0,
    previous_release_dir: Path | None = None,
    first_release_bootstrap_path: Path | None = None,
    previous_hwm: _TUF.HighWaterMarkState | None = None,
    plugins_toml_path: Path | None = None,
    previous_plugins_toml_path: Path | None = None,
    site_root: Path | None = None,
    previous_site_root: Path | None = None,
    pin_repos: Mapping[str, Path] | None = None,
    previous_site_lock_path: Path | None = None,
    ceremony_marker_path: Path | None = None,
    host_ceilings: Mapping[str, int] | None = None,
    require_host_ceilings: bool = False,
    host_private_values: Mapping[str, Sequence[str]] | None = None,
    recipe_verdicts: Any = None,
    recipe_entrypoints: Mapping[str, str] | None = None,
    migration: bool = False,
    tools_changed: bool = False,
    workflow_or_signer_change_sha256: str | None = None,
    non_descendant_pins: Sequence[tuple[str, str, str]] = (),
    break_glass: bool = False,
    goal_validator: Callable[[str, Path], None] | None = None,
    host_v11_facts: Mapping[str, Mapping[str, Any]] | None = None,
    verify_patch_policy: VerifyPatchPolicy | None = None,
    change_origin: str | None = None,
    origin_attestation_path: Path | None = None,
    require_origin_attestation: bool = False,
    now_fn: Callable[[], datetime.datetime] | None = None,
    now: datetime.datetime | None = None,
) -> _TUF.VerifiedRelease:
    """Run protected plugin-free Job B: verify PR approval + merged tree (`C1`, `H3`–`H8`, `M3`), re-run Gates 3–5, sign TUF release."""
    if require_origin_attestation and origin_attestation_path is None:  # before anything is read; break-glass included
        resolve_change_origin(
            explicit=change_origin,
            origin_attestation_path=None,
            require_origin_attestation=True,
            base_trust_root={},
            site_repo=site_repo,
            head_commit=approved_head_commit,
            head_tree=merged_tree,
            job_a_run_id=expected_job_a_run_id,
            policy=verify_patch_policy,
            break_glass=break_glass,
        )
    clock = _resolve_clock(now, now_fn)
    current_time = _aware_utc(now, label="now") if now is not None else clock()
    if not _TUF.GIT_HASH_RE.match(gate_tools_tendcf_rev):
        raise ReleasePipelineError(f"REFUSED: invalid gate_tools_tendcf_rev {gate_tools_tendcf_rev!r}")
    if not _TUF.GIT_HASH_RE.match(approved_head_commit) or not _TUF.GIT_HASH_RE.match(merge_commit):
        raise ReleasePipelineError("REFUSED: approved_head_commit and merge_commit must be valid git hashes")
    if previous_release_version > 0 and previous_hwm is None:
        raise ReleasePipelineError(
            f"REFUSED: Job B requires explicit durable --previous-hwm for previous_release_version={previous_release_version} "
            "(never reconstructed silently from the release directory, H5)"
        )
    if previous_hwm is not None and previous_hwm.targets_version != previous_release_version:
        raise ReleasePipelineError(
            f"REFUSED: previous_hwm.targets_version ({previous_hwm.targets_version}) != "
            f"previous_release_version ({previous_release_version})"
        )
    if not break_glass and expected_job_a_run_id is None:
        raise ReleasePipelineError(
            "REFUSED: non-break-glass Job B requires independent --expected-job-a-run-id from CI run provenance"
        )

    base_tr, _ = load_trust_root_plugin_free(base_trust_root_path)
    # The origin decision comes BEFORE the break-glass / approval branches and before any gate is evaluated.
    change_origin, origin_signer = resolve_change_origin(
        explicit=change_origin,
        origin_attestation_path=origin_attestation_path,
        require_origin_attestation=require_origin_attestation,
        base_trust_root=base_tr,
        site_repo=site_repo,
        head_commit=approved_head_commit,
        head_tree=merged_tree,
        job_a_run_id=expected_job_a_run_id,
        policy=verify_patch_policy,
        break_glass=break_glass,
    )
    if break_glass and approval_path is not None:
        # an emergency signing request may not carry a generated-change approval along
        try:
            peek = json.loads(
                _TUF.read_regular_file_nofollow(approval_path, max_bytes=MAX_FILE_BYTES, label="job-b-prime-approval.json")
            )
        except (_TUF.TufReleaseError, ValueError) as exc:
            raise ReleasePipelineError("REFUSED: break-glass supplied an unreadable approval file") from exc
        if not isinstance(peek, dict) or any(
            k in peek for k in ("verify_patch_receipt_sha256", "verify_patch_proposer_key_ids", "change_origin")
        ):
            raise ReleasePipelineError("REFUSED: break-glass with an approval that declares a generated change")
    site_lock_doc, _, site_lock_sha256 = load_site_lock_plugin_free(site_lock_path)
    if previous_site_lock_path is not None:
        prev_lock_doc, _, prev_lock_sha256 = load_site_lock_plugin_free(previous_site_lock_path)
    else:
        prev_lock_doc, prev_lock_sha256 = None, None
    try:
        trusted_root_bytes = _TUF.read_regular_file_nofollow(
            trusted_tuf_root_path, max_bytes=MAX_FILE_BYTES, label="trusted TUF root.json"
        )
    except _TUF.TufReleaseError as exc:
        raise ReleasePipelineError(str(exc)) from exc

    eval_res = evaluate_gates_3_to_5(
        site_repo=site_repo,
        approved_head_commit=approved_head_commit,
        head_tree=merged_tree,
        gate_tools_tendcf_rev=gate_tools_tendcf_rev,
        base_trust_root=base_tr,
        trusted_tuf_root_bytes=trusted_root_bytes,
        site_lock_doc=site_lock_doc,
        site_lock_sha256=site_lock_sha256,
        manifest_path=manifest_path,
        artifacts_dir=artifacts_dir,
        previous_release_version=previous_release_version,
        previous_release_dir=previous_release_dir,
        previous_hwm=previous_hwm,
        first_release_bootstrap_path=first_release_bootstrap_path,
        expected_gate_tools_tree=expected_gate_tools_tree,
        expected_bootstrap_run_id=expected_bootstrap_run_id,
        expected_job_a_run_id=expected_job_a_run_id,
        expected_ai_review_run_id=expected_job_b_prime_run_id,
        plugins_toml_path=plugins_toml_path,
        previous_plugins_toml_path=previous_plugins_toml_path,
        site_root=site_root,
        previous_site_root=previous_site_root,
        pin_repos=pin_repos,
        previous_site_lock_doc=prev_lock_doc,
        previous_site_lock_sha256=prev_lock_sha256,
        ceremony_marker_path=ceremony_marker_path,
        host_ceilings=host_ceilings,
        require_host_ceilings=require_host_ceilings,
        host_private_values=host_private_values,
        recipe_verdicts=recipe_verdicts,
        recipe_entrypoints=recipe_entrypoints,
        migration=migration,
        tools_changed=tools_changed,
        workflow_or_signer_change_sha256=workflow_or_signer_change_sha256,
        non_descendant_pins=non_descendant_pins,
        break_glass=break_glass,
        goal_validator=goal_validator,
        host_v11_facts=host_v11_facts,
        now=current_time,
    )

    job_b_prime_run_id: str | None = None
    verify_patch_receipt_doc: Mapping[str, Any] | None = None
    if not break_glass:
        if approval_path is None:
            raise ReleasePipelineError(
                "REFUSED: non-break-glass Job B signing requires signed job-b-prime-approval.json "
                "('Signed is what was reviewed')"
            )
        try:
            approval_raw = _TUF.read_regular_file_nofollow(
                approval_path, max_bytes=MAX_FILE_BYTES, label="job-b-prime-approval.json"
            )
        except _TUF.TufReleaseError as exc:
            raise ReleasePipelineError(str(exc)) from exc
        assert expected_job_a_run_id is not None
        if human_review_path is None:
            raise ReleasePipelineError(
                "REFUSED: non-break-glass Job B signing requires signed human_review_path "
                "(human-preview-approval.json under base ceremony_keys; expected_reviewed_preview_sha256 alone "
                "cannot substitute for authenticated human approval, H2/H3)"
            )
        hr = verify_human_preview_approval_plugin_free(
            human_review_path,
            base_trust_root=base_tr,
            expected_site_repo=site_repo,
            expected_head_commit=approved_head_commit,
            expected_head_tree=merged_tree,
            expected_job_a_run_id=expected_job_a_run_id,
            expected_job_b_prime_run_id=expected_job_b_prime_run_id,
            expected_preview_sha256=expected_reviewed_preview_sha256,
            now=current_time,
        )
        effective_reviewed_sha = str(hr["preview_sha256"])
        effective_expected_bp_id = str(hr["job_b_prime_run_id"])
        approval = verify_job_b_prime_approval_bytes(
            approval_raw,
            base_trust_root=base_tr,
            expected_site_repo=site_repo,
            expected_approved_head_commit=approved_head_commit,
            expected_merged_tree=merged_tree,
            expected_job_a_run_id=expected_job_a_run_id,
            expected_site_lock_sha256=site_lock_sha256,
            expected_job_a_manifest_sha256=eval_res.manifest_sha256,
            expected_previous_release_version=previous_release_version,
            expected_gate_tools_tendcf_rev=gate_tools_tendcf_rev,
            expected_base_commit=expected_base_commit,
            expected_job_b_prime_run_id=effective_expected_bp_id,
            expected_reviewed_preview_sha256=effective_reviewed_sha,
            now=current_time,
        )
        if approval["preview_sha256"] != eval_res.preview_sha256:
            raise ReleasePipelineError(
                f"REFUSED: Job B recomputed preview_sha256 ({eval_res.preview_sha256}) != "
                f"approved ({approval['preview_sha256']}); approval does not carry"
            )
        if approval["derived_plugin_set"] != eval_res.derived_plugin_set:
            raise ReleasePipelineError(
                "REFUSED: Job B recomputed derived_plugin_set != approved derived_plugin_set"
            )
        if approval["ceremony_marker_id"] != eval_res.ceremony_marker_id:
            raise ReleasePipelineError(
                f"REFUSED: Job B ceremony_marker_id ({eval_res.ceremony_marker_id!r}) != "
                f"approved ({approval['ceremony_marker_id']!r})"
            )
        if approval["migration"] != migration:
            raise ReleasePipelineError("REFUSED: Job B migration flag != approved migration flag")
        job_b_prime_run_id = str(approval["job_b_prime_run_id"])
        approved_receipt_sha = approval.get("verify_patch_receipt_sha256")
        approval_declares_generated = any(
            k in approval for k in ("verify_patch_receipt_sha256", "verify_patch_proposer_key_ids", "change_origin")
        )
        if verify_patch_policy is None and approval_declares_generated:
            raise ReleasePipelineError(
                "REFUSED: the signed approval declares a synthesized/repaired release (verify_patch receipt bound) "
                "but Job B was not given the verify_patch policy; the gate cannot be dropped at signing time"
            )
        if verify_patch_policy is not None:
            if not approval_declares_generated or approved_receipt_sha is None:
                raise ReleasePipelineError(
                    "REFUSED: synthesized/repaired release but the signed approval binds no verify_patch receipt"
                )
            gate = enforce_verify_patch_gate(
                verify_patch_policy,
                base_trust_root=base_tr,
                trusted_tuf_root_bytes=trusted_root_bytes,
                site_repo=site_repo,
                head_commit=approved_head_commit,
                head_tree=merged_tree,
                job_a_run_id=expected_job_a_run_id,
                site_lock_sha256=site_lock_sha256,
                previous_release_version=previous_release_version,
                eval_res=eval_res,
                approval_signer=str(approval["signer"]),
                human_review_signer=str(hr["signer"]),
                release_signer_keyids=tuple(
                    s.keyid for s in (*targets_signers, *snapshot_signers, *timestamp_signers)
                ),
                change_origin=change_origin,
                origin_signer=origin_signer,
                now=current_time,
            )
            if gate.receipt_sha256 != approved_receipt_sha:
                raise ReleasePipelineError(
                    "REFUSED: verify_patch receipt differs from the one bound into the signed Job B' approval"
                )
            if approval["verify_patch_proposer_key_ids"] != list(gate.proposer_key_ids):
                raise ReleasePipelineError(
                    "REFUSED: proposer key set differs from the one bound into the signed Job B' approval"
                )
            verify_patch_receipt_doc = gate.receipt
    else:
        if signer_path != "break-glass":
            raise ReleasePipelineError("REFUSED: break_glass=True requires signer_path='break-glass'")

    if verify_patch_receipt_doc is not None:
        assert_verify_patch_receipt_fresh(verify_patch_receipt_doc, clock())
    target_digests: dict[str, tuple[int, str]] = {}
    for tpath, data in sorted(eval_res.artifacts.items()):
        _atomic_write_rel_nofollow(
            output_release_dir,
            tuple(tpath.split("/")),
            data,
            mode=0o644,
            label=f"Job B release {tpath}",
        )
        target_digests[tpath] = (len(data), _TUF.sha256_hex(data))

    tendcf_in = site_lock_doc["inputs"]["tendcf"]
    next_version = previous_release_version + 1
    custom = {
        "release_number": next_version,
        "site_repo": site_repo,
        "site_private_commit": merge_commit,
        "approved_head_commit": None if break_glass else approved_head_commit,
        "site_private_tree": merged_tree,
        "site_lock_sha256": site_lock_sha256,
        "tendcf_rev": tendcf_in["rev"],
        "tendcf_tree": tendcf_in["tree"],
        "gate_tools_tendcf_rev": gate_tools_tendcf_rev,
        "plugin_set": eval_res.derived_plugin_set,
        "signer_backend": signer_backend,
        "signer_path": signer_path,
        "break_glass": break_glass,
        "job_a_run_id": None if break_glass else expected_job_a_run_id,
        "job_b_prime_run_id": None if break_glass else job_b_prime_run_id,
        "ceremony_marker_id": eval_res.ceremony_marker_id,
    }
    if verify_patch_receipt_doc is not None:
        assert_verify_patch_receipt_fresh(verify_patch_receipt_doc, clock())  # immediately before TUF signing
    try:
        verified = _TUF.build_and_sign_tuf_release(
            trusted_root_bytes=trusted_root_bytes,
            release_dir=output_release_dir,
            target_digests=target_digests,
            custom=custom,
            release_version=next_version,
            targets_signers=targets_signers,
            snapshot_signers=snapshot_signers,
            timestamp_signers=timestamp_signers,
            previous_hwm=previous_hwm,
            now=current_time,
        )
    except _TUF.TufReleaseError as exc:
        raise ReleasePipelineError(str(exc)) from exc
    return verified


# ---------------------------------------------------------------------------
# CLI (`python3 -I -S tools/release_pipeline.py resolve-gate-tools|preflight|job-b-prime|job-b`)
# ---------------------------------------------------------------------------


def _load_ceilings_file(path: Path | None) -> dict[str, int] | None:
    if path is None:
        return None
    try:
        raw = _TUF.read_regular_file_nofollow(path, max_bytes=1024 * 1024, label="--host-ceilings")
        doc = json.loads(raw.decode("utf-8"))
    except Exception as exc:  # noqa: BLE001
        raise ReleasePipelineError(f"REFUSED: invalid --host-ceilings file: {exc}") from exc
    if not isinstance(doc, dict) or not all(isinstance(k, str) and isinstance(v, int) and not isinstance(v, bool) for k, v in doc.items()):
        raise ReleasePipelineError("REFUSED: --host-ceilings must be a JSON object mapping host -> integer ceiling")
    return doc


def _load_json_optional(path: Path | None, *, label: str) -> Any:
    if path is None:
        return None
    try:
        raw = _TUF.read_regular_file_nofollow(path, max_bytes=MAX_FILE_BYTES, label=label)
        return json.loads(raw.decode("utf-8"))
    except Exception as exc:  # noqa: BLE001
        raise ReleasePipelineError(f"REFUSED: invalid {label}: {exc}") from exc


def _load_required_hwm_if_set(path: Path | None) -> _TUF.HighWaterMarkState | None:
    """Refuse a missing explicitly requested `--previous-hwm` instead of returning None silently (H5)."""
    if path is None:
        return None
    hwm = _TUF.load_high_water_mark(path)
    if hwm is None:
        raise ReleasePipelineError(f"REFUSED: explicitly requested --previous-hwm does not exist: {path}")
    return hwm


def _parse_pin_repos(entries: Sequence[str] | None) -> dict[str, Path] | None:
    if not entries:
        return None
    out: dict[str, Path] = {}
    for item in entries:
        if "=" not in item:
            raise ReleasePipelineError(f"REFUSED: --pin-repo must be NAME=DIR (got {item!r})")
        name, raw_dir = item.split("=", 1)
        if not name or not raw_dir:
            raise ReleasePipelineError(f"REFUSED: --pin-repo must be NAME=DIR (got {item!r})")
        out[name] = Path(raw_dir)
    return out


def _parse_non_descendant_pins(entries: Sequence[str] | None) -> tuple[tuple[str, str, str], ...]:
    if not entries:
        return ()
    out: list[tuple[str, str, str]] = []
    for item in entries:
        if "=" not in item or ":" not in item.split("=", 1)[1]:
            raise ReleasePipelineError(f"REFUSED: --non-descendant-pin must be INPUT=REV:TREE (got {item!r})")
        name, rest = item.split("=", 1)
        rev, tree = rest.split(":", 1)
        if not name or not _TUF.GIT_HASH_RE.match(rev) or not _TUF.GIT_HASH_RE.match(tree):
            raise ReleasePipelineError(f"REFUSED: invalid --non-descendant-pin {item!r}")
        out.append((name, rev, tree))
    return tuple(out)


def _parse_recipe_entrypoints(entries: Sequence[str] | None) -> dict[str, str] | None:
    if not entries:
        return None
    out: dict[str, str] = {}
    for item in entries:
        if "=" not in item:
            raise ReleasePipelineError(f"REFUSED: --recipe-entrypoint must be INPUT=RELPATH (got {item!r})")
        name, rel = item.split("=", 1)
        if not name or not rel:
            raise ReleasePipelineError(f"REFUSED: invalid --recipe-entrypoint {item!r}")
        out[name] = rel
    return out


def _add_verify_patch_args(parser: argparse.ArgumentParser) -> None:
    """Flags declaring a synthesized/repaired release (all four together, or none)."""
    parser.add_argument("--verify-patch-receipt", type=Path, default=None)
    parser.add_argument("--verify-patch-ledger", type=Path, default=None)
    parser.add_argument("--verify-patch-custody-sha256", default=None)
    parser.add_argument("--verify-patch-proposer-key", action="append", default=[])
    parser.add_argument(
        "--change-origin",
        choices=CHANGE_ORIGINS,
        default=None,
        help="legacy/dev only: caller-asserted origin (a signed --origin-attestation overrides and may not be contradicted)",
    )
    parser.add_argument(
        "--origin-attestation",
        type=Path,
        default=None,
        help="signed change-origin-attestation.json bound to this release identity (decides human vs generated)",
    )
    parser.add_argument(
        "--require-origin-attestation",
        action="store_true",
        help="fail closed unless --origin-attestation is supplied and valid (break-glass included); the shipped workflow sets it",
    )


def _verify_patch_policy_from_args(args: argparse.Namespace) -> VerifyPatchPolicy | None:
    given = (
        args.verify_patch_receipt is not None,
        args.verify_patch_ledger is not None,
        args.verify_patch_custody_sha256 is not None,
        bool(args.verify_patch_proposer_key),
    )
    if not any(given):
        return None
    if not all(given):
        raise ReleasePipelineError(
            "REFUSED: --verify-patch-receipt, --verify-patch-ledger, --verify-patch-custody-sha256 and "
            "--verify-patch-proposer-key must be given together"
        )
    return VerifyPatchPolicy(
        receipt_path=args.verify_patch_receipt,
        ledger_path=args.verify_patch_ledger,
        expected_custody_sha256=args.verify_patch_custody_sha256,
        proposer_key_ids=tuple(args.verify_patch_proposer_key),
    )


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="release_pipeline.py",
        description="Plugin-free Job B' and Job B release gate & TUF signing pipeline (Step 6e).",
    )
    sub = p.add_subparsers(dest="cmd", required=True)

    wpa = sub.add_parser(
        "write-preflight-auth",
        help="Write canonical RFC 8785 JCS preflight authorization record with cryptographic dispatch nonce (H1, H2).",
    )
    wpa.add_argument("--output", type=Path, required=True)
    wpa.add_argument("--preflight-run-id", required=True)
    wpa.add_argument("--pr-number", type=int, required=True)
    wpa.add_argument("--base-commit", required=True)
    wpa.add_argument("--head-commit", required=True)
    wpa.add_argument("--head-tree", required=True)
    wpa.add_argument("--tendcf-rev", required=True)
    wpa.add_argument("--ceremony-marker", type=Path, default=None)
    wpa.add_argument("--ttl-seconds", type=int, default=3600)
    wpa.add_argument("--dispatch-nonce", default=None)
    wpa.add_argument("--now", default=None)
    wpa.add_argument("--json", action="store_true", dest="as_json")

    bpd = sub.add_parser(
        "bind-preflight-dispatch",
        help="Atomically bind a preflight authorization to ONE exact Job A run+attempt before compilation (H2).",
    )
    bpd.add_argument("--auth-record", type=Path, required=True)
    bpd.add_argument("--bound-record", type=Path, required=True)
    bpd.add_argument("--expected-preflight-run-id", required=True)
    bpd.add_argument("--authorized-job-a-run-id", required=True)
    bpd.add_argument("--now", default=None)
    bpd.add_argument("--json", action="store_true", dest="as_json")

    vpa = sub.add_parser(
        "verify-preflight-auth",
        help="Independently verify canonical preflight auth, pre-compile attempt binding, expiry, PR state & actor (H1, H2).",
    )
    vpa.add_argument("--auth-record", type=Path, required=True)
    vpa.add_argument("--bound-record", type=Path, required=True)
    vpa.add_argument("--stage", choices=("job-a", "job-b-prime"), required=True)
    vpa.add_argument("--expected-preflight-run-id", required=True)
    vpa.add_argument("--preflight-workflow-name", required=True)
    vpa.add_argument("--preflight-event", required=True)
    vpa.add_argument("--preflight-status", required=True)
    vpa.add_argument("--preflight-conclusion", default=None)
    vpa.add_argument("--pr-state", required=True)
    vpa.add_argument("--pr-head-sha", required=True)
    vpa.add_argument("--pr-base-sha", required=True)
    vpa.add_argument("--job-a-run-id", required=True)
    vpa.add_argument("--job-a-event", required=True)
    vpa.add_argument("--job-a-triggering-actor", required=True)
    vpa.add_argument("--job-a-created-at", required=True)
    vpa.add_argument("--job-a-conclusion", default=None)
    vpa.add_argument("--expected-head-commit", default=None)
    vpa.add_argument("--expected-base-commit", default=None)
    vpa.add_argument("--expected-tendcf-rev", default=None)
    vpa.add_argument("--expected-dispatch-nonce", default=None)
    vpa.add_argument("--now", default=None)
    vpa.add_argument("--json", action="store_true", dest="as_json")

    fm = sub.add_parser(
        "fetch-mirror",
        help="Bounded, deadline-enforced bare Git mirror fetch with canonical origin URL and ephemeral auth (H1, H2, M1-M3).",
    )
    fm.add_argument("--url", required=True)
    fm.add_argument("--output-dir", type=Path, required=True)
    fm.add_argument("--ref", action="append", default=[])
    fm.add_argument("--rev", default=None)
    fm.add_argument("--branch-only", action="store_true")
    fm.add_argument("--blob-limit", type=int, default=GIT_FOREIGN_BLOB_FILTER_LIMIT)
    fm.add_argument("--max-bytes", type=int, default=64 * 1024 * 1024)
    fm.add_argument("--timeout-seconds", type=float, default=120.0)
    fm.add_argument("--auth-token-env", default=None)
    fm.add_argument("--json", action="store_true", dest="as_json")

    kfr = sub.add_parser(
        "run-foreign-reviewers",
        help="Run keyless AI recipe reviewers in a scrubbed zero-secret env (binds run_id/gate_tools_rev/entry/static/time, shared 1 MiB cap, H3/H4/M4-M6).",
    )
    kfr.add_argument("--site-lock", type=Path, required=True)
    kfr.add_argument("--site-root", type=Path, default=None)
    kfr.add_argument("--pin-repo", action="append", default=[])
    kfr.add_argument("--recipe-entrypoint", action="append", default=[])
    kfr.add_argument("--job-b-prime-run-id", required=True)
    kfr.add_argument("--gate-tools-tendcf-rev", required=True)
    kfr.add_argument("--ai-review-cmd", default=None)
    kfr.add_argument("--output", type=Path, required=True)
    kfr.add_argument("--now", default=None)
    kfr.add_argument("--json", action="store_true", dest="as_json")

    errz = sub.add_parser(
        "extract-raw-reviews",
        help="Bounded streaming extractor for raw-reviews.zip (single regular file raw-recipe-reviews.json, <=1 MiB uncompressed, M4).",
    )
    errz.add_argument("--zip", type=Path, required=True, dest="zip_path")
    errz.add_argument("--output", type=Path, required=True)
    errz.add_argument("--max-bytes", type=int, default=MAX_RAW_REVIEWS_TOTAL_BYTES)
    errz.add_argument("--json", action="store_true", dest="as_json")

    srv = sub.add_parser(
        "sign-recipe-verdicts",
        help="Protected pure-stdlib signer for keyless AI reviews (verifies run_id/gate_tools_rev/entry/static/freshness before key load, H2-H4/H6/M1/M4-M6).",
    )
    srv.add_argument("--site-lock", type=Path, required=True)
    srv.add_argument("--site-root", type=Path, default=None)
    srv.add_argument("--pin-repo", action="append", default=[])
    srv.add_argument("--recipe-entrypoint", action="append", default=[])
    srv.add_argument("--raw-reviews", type=Path, required=True)
    srv.add_argument("--job-b-prime-run-id", required=True)
    srv.add_argument("--expected-gate-tools-tendcf-rev", required=True)
    srv.add_argument("--attestation-key-pem", type=Path, default=None)
    srv.add_argument("--output", type=Path, required=True)
    srv.add_argument("--now", default=None)
    srv.add_argument("--json", action="store_true", dest="as_json")

    vsa = sub.add_parser(
        "verify-signer-admission",
        help="Independent external pre-signer admission verifier for tendcf-release-signer deployment protection rules (H5, H6).",
    )
    vsa.add_argument("--site-repo", required=True)
    vsa.add_argument("--site-mirror", type=Path, required=True)
    vsa.add_argument("--release-store", type=Path, required=True)
    vsa.add_argument("--merge-commit", required=True)
    vsa.add_argument("--approved-head-commit", required=True)
    vsa.add_argument("--now", default=None)
    vsa.add_argument("--json", action="store_true", dest="as_json")

    vra = sub.add_parser(
        "verify-refresh-admission",
        help="Independent external admission verifier for tendcf-timestamp-refresher binding repo/workflow/event/commit/verifier-rev (H5, H7).",
    )
    vra.add_argument("--tuf-root", type=Path, required=True)
    vra.add_argument("--release-dir", type=Path, required=True)
    vra.add_argument("--hwm", type=Path, required=True)
    vra.add_argument("--site-repo", required=True)
    vra.add_argument("--site-mirror", type=Path, required=True)
    vra.add_argument("--deployment-sha", required=True)
    vra.add_argument("--workflow-name", required=True)
    vra.add_argument("--event-name", required=True)
    vra.add_argument("--verifier-tendcf-rev", required=True)
    vra.add_argument("--expected-workflow-name", default="tendcf Protected Release Pipeline")
    vra.add_argument("--now", default=None)
    vra.add_argument("--json", action="store_true", dest="as_json")

    rg = sub.add_parser(
        "resolve-gate-tools",
        help="Authenticate release-store TUF/bootstrap state BEFORE checking out selected gate-tools (C1).",
    )
    rg.add_argument("--site-repo", required=True)
    rg.add_argument("--head-commit", required=True)
    rg.add_argument("--base-trust-root", type=Path, required=True)
    rg.add_argument("--tuf-root", type=Path, required=True)
    rg.add_argument("--previous-release-dir", type=Path, default=None)
    rg.add_argument("--previous-hwm", type=Path, default=None)
    rg.add_argument("--first-release-bootstrap", type=Path, default=None)
    rg.add_argument("--expected-bootstrap-run-id", default=None)
    rg.add_argument("--pin-repo", action="append", default=[])
    rg.add_argument("--now", default=None)
    rg.add_argument("--json", action="store_true", dest="as_json")

    mt = sub.add_parser(
        "materialize-tree",
        help="Materialize exact Git tree blobs via bounded --no-replace-objects ls-tree/cat-file (H4, M2-M6).",
    )
    mt.add_argument("--repo", type=Path, required=True)
    mt.add_argument("--commit", required=True)
    mt.add_argument("--expected-tree", default=None)
    mt.add_argument("--output-dir", type=Path, required=True)
    mt.add_argument("--foreign-limits", action="store_true")
    mt.add_argument("--json", action="store_true", dest="as_json")

    pf = sub.add_parser("preflight", help="Job B' pre-Job-A Gate 1 trust-root + Git pin + hold check.")
    pf.add_argument("--site-repo", required=True)
    pf.add_argument("--head-commit", required=True)
    pf.add_argument("--base-trust-root", type=Path, required=True)
    pf.add_argument("--head-trust-root", type=Path, default=None)
    pf.add_argument("--base-site-lock", type=Path, default=None)
    pf.add_argument("--head-site-lock", type=Path, required=True)
    pf.add_argument("--base-plugins-toml", type=Path, default=None)
    pf.add_argument("--head-plugins-toml", type=Path, default=None)
    pf.add_argument("--base-site-root", type=Path, default=None)
    pf.add_argument("--head-site-root", type=Path, default=None)
    pf.add_argument("--pin-repo", action="append", default=[], help="NAME=DIR git mirror/checkout for Gate 1 pin verification.")
    pf.add_argument("--recipe-entrypoint", action="append", default=[])
    pf.add_argument("--ceremony-marker", type=Path, default=None)
    pf.add_argument("--now", default=None)
    pf.add_argument("--json", action="store_true", dest="as_json")

    bp = sub.add_parser("job-b-prime", help="Plugin-free Job B' Gates 1/3-5 + signed approval record.")
    bp.add_argument("--site-repo", required=True)
    bp.add_argument("--base-commit", default=None)
    bp.add_argument("--head-commit", required=True)
    bp.add_argument("--head-tree", required=True)
    bp.add_argument("--job-b-prime-run-id", required=True)
    bp.add_argument("--expected-job-a-run-id", default=None)
    bp.add_argument("--gate-tools-tendcf-rev", required=True)
    bp.add_argument("--expected-gate-tools-tree", default=None)
    bp.add_argument("--expected-bootstrap-run-id", default=None)
    bp.add_argument("--base-trust-root", type=Path, required=True)
    bp.add_argument("--tuf-root", type=Path, required=True)
    bp.add_argument("--site-lock", type=Path, required=True)
    bp.add_argument("--previous-site-lock", type=Path, default=None)
    bp.add_argument("--manifest", type=Path, required=True)
    bp.add_argument("--artifacts-dir", type=Path, required=True)
    bp.add_argument("--output-dir", type=Path, required=True)
    bp.add_argument("--attestation-key-pem", type=Path, required=True)
    bp.add_argument("--previous-release-version", type=int, default=0)
    bp.add_argument("--previous-release-dir", type=Path, default=None)
    bp.add_argument("--previous-hwm", type=Path, default=None)
    bp.add_argument("--first-release-bootstrap", type=Path, default=None)
    bp.add_argument("--plugins-toml", type=Path, default=None)
    bp.add_argument("--previous-plugins-toml", type=Path, default=None)
    bp.add_argument("--site-root", type=Path, default=None)
    bp.add_argument("--previous-site-root", type=Path, default=None)
    bp.add_argument("--pin-repo", action="append", default=[])
    bp.add_argument("--non-descendant-pin", action="append", default=[])
    bp.add_argument("--ceremony-marker", type=Path, default=None)
    bp.add_argument("--host-ceilings", type=Path, default=None)
    bp.add_argument("--require-host-ceilings", action="store_true")
    bp.add_argument("--host-private-values", type=Path, default=None)
    bp.add_argument("--host-v11-facts", type=Path, default=None)
    bp.add_argument("--recipe-verdicts", type=Path, default=None)
    bp.add_argument("--recipe-entrypoint", action="append", default=[])
    bp.add_argument("--migration", action="store_true")
    bp.add_argument("--tools-changed", action="store_true")
    bp.add_argument("--workflow-or-signer-change-sha256", default=None)
    bp.add_argument("--schema-lint-bin", type=Path, default=None)
    bp.add_argument("--schema-lint-python", type=Path, default=None)
    _add_verify_patch_args(bp)
    bp.add_argument("--now", default=None)
    bp.add_argument("--json", action="store_true", dest="as_json")

    jb = sub.add_parser("job-b", help="Protected plugin-free Job B merge verification + TUF release signing.")
    jb.add_argument("--site-repo", required=True)
    jb.add_argument("--expected-base-commit", default=None)
    jb.add_argument("--approved-head-commit", required=True)
    jb.add_argument("--merge-commit", required=True)
    jb.add_argument("--merged-tree", required=True)
    jb.add_argument("--expected-job-a-run-id", default=None)
    jb.add_argument("--expected-job-b-prime-run-id", default=None)
    jb.add_argument("--expected-reviewed-preview-sha256", default=None)
    jb.add_argument("--human-review", type=Path, default=None)
    jb.add_argument("--gate-tools-tendcf-rev", required=True)
    jb.add_argument("--expected-gate-tools-tree", default=None)
    jb.add_argument("--expected-bootstrap-run-id", default=None)
    jb.add_argument("--base-trust-root", type=Path, required=True)
    jb.add_argument("--tuf-root", type=Path, required=True)
    jb.add_argument("--site-lock", type=Path, required=True)
    jb.add_argument("--previous-site-lock", type=Path, default=None)
    jb.add_argument("--manifest", type=Path, required=True)
    jb.add_argument("--artifacts-dir", type=Path, required=True)
    jb.add_argument("--output-release-dir", type=Path, required=True)
    jb.add_argument("--approval", type=Path, default=None)
    jb.add_argument("--targets-key-pem", type=Path, required=True)
    jb.add_argument("--snapshot-key-pem", type=Path, required=True)
    jb.add_argument("--timestamp-key-pem", type=Path, required=True)
    jb.add_argument("--signer-backend", default="ci-env-secret", choices=sorted(_TUF.SIGNER_BACKENDS))
    jb.add_argument("--signer-path", default="job-b-ci", choices=sorted(_TUF.SIGNER_PATHS))
    jb.add_argument("--previous-release-version", type=int, default=0)
    jb.add_argument("--previous-release-dir", type=Path, default=None)
    jb.add_argument("--first-release-bootstrap", type=Path, default=None)
    jb.add_argument("--previous-hwm", type=Path, default=None)
    jb.add_argument("--write-hwm", type=Path, default=None)
    jb.add_argument("--plugins-toml", type=Path, default=None)
    jb.add_argument("--previous-plugins-toml", type=Path, default=None)
    jb.add_argument("--site-root", type=Path, default=None)
    jb.add_argument("--previous-site-root", type=Path, default=None)
    jb.add_argument("--pin-repo", action="append", default=[])
    jb.add_argument("--non-descendant-pin", action="append", default=[])
    jb.add_argument("--ceremony-marker", type=Path, default=None)
    jb.add_argument("--host-ceilings", type=Path, default=None)
    jb.add_argument("--require-host-ceilings", action="store_true")
    jb.add_argument("--host-private-values", type=Path, default=None)
    jb.add_argument("--host-v11-facts", type=Path, default=None)
    jb.add_argument("--recipe-verdicts", type=Path, default=None)
    jb.add_argument("--recipe-entrypoint", action="append", default=[])
    jb.add_argument("--migration", action="store_true")
    jb.add_argument("--tools-changed", action="store_true")
    jb.add_argument("--workflow-or-signer-change-sha256", default=None)
    jb.add_argument("--schema-lint-bin", type=Path, default=None)
    jb.add_argument("--schema-lint-python", type=Path, default=None)
    jb.add_argument("--break-glass", action="store_true")
    _add_verify_patch_args(jb)
    jb.add_argument("--now", default=None)
    jb.add_argument("--json", action="store_true", dest="as_json")

    cf = sub.add_parser(
        "carry-forward-pin-only",
        help="Emit pin-only Job A artifacts carrying forward authenticated prior release targets byte-for-byte.",
    )
    cf.add_argument("--previous-release-dir", type=Path, required=True)
    cf.add_argument("--tuf-root", type=Path, required=True)
    cf.add_argument("--previous-hwm", type=Path, required=True)
    cf.add_argument("--site-lock", type=Path, required=True)
    cf.add_argument("--output-dir", type=Path, required=True)
    cf.add_argument("--site-repo", required=True)
    cf.add_argument("--head-commit", required=True)
    cf.add_argument("--head-tree", required=True)
    cf.add_argument("--job-a-run-id", required=True)
    cf.add_argument("--now", default=None)
    cf.add_argument("--json", action="store_true", dest="as_json")

    dm = sub.add_parser(
        "decide-job-a-mode",
        help="Select 'compile' vs 'carry-forward-pin-only' for Job A against the authenticated published site tree.",
    )
    dm.add_argument("--tendcf-repo", type=Path, required=True)
    dm.add_argument("--prev-tendcf-rev", required=True)
    dm.add_argument("--head-tendcf-rev", required=True)
    dm.add_argument("--published-site-dir", type=Path, default=None)
    dm.add_argument("--base-site-dir", type=Path, default=None, help="Deprecated alias for --published-site-dir.")
    dm.add_argument("--head-site-dir", type=Path, required=True)
    dm.add_argument("--published-site-tree", default=None)
    dm.add_argument("--head-site-tree", default=None)
    dm.add_argument("--previous-release-dir", type=Path, default=None)
    dm.add_argument("--tuf-root", type=Path, default=None)
    dm.add_argument("--previous-hwm", type=Path, default=None)
    dm.add_argument("--now", default=None)
    dm.add_argument("--json", action="store_true", dest="as_json")

    sp = sub.add_parser(
        "stage-prior-release",
        help="Stage enumerated regular prior-release files and HWM using pinned O_NOFOLLOW descriptors (M3).",
    )
    sp.add_argument("--release-store", type=Path, required=True)
    sp.add_argument("--output-dir", type=Path, required=True)
    sp.add_argument("--json", action="store_true", dest="as_json")
    return p


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    try:
        now_dt = _TUF.parse_utc_timestamp(args.now, label="--now") if getattr(args, "now", None) else None
        if now_dt is not None and args.cmd in ("job-b-prime", "job-b") and os.environ.get("TENDCF_ALLOW_TEST_CLOCK") != "1":
            raise ReleasePipelineError(
                "REFUSED: --now clock override is disabled for signing commands (requires TENDCF_ALLOW_TEST_CLOCK=1)"
            )
        if args.cmd == "write-preflight-auth":
            rec = write_preflight_authorization_plugin_free(
                args.output,
                preflight_run_id=args.preflight_run_id,
                pr_number=args.pr_number,
                base_commit=args.base_commit,
                head_commit=args.head_commit,
                head_tree=args.head_tree,
                tendcf_rev=args.tendcf_rev,
                ceremony_marker_path=args.ceremony_marker,
                ttl_seconds=args.ttl_seconds,
                dispatch_nonce=args.dispatch_nonce,
                now=now_dt,
            )
            payload = {"ok": True, **rec}
            if args.as_json:
                sys.stdout.write(json.dumps(payload, indent=2, sort_keys=True) + "\n")
            else:
                sys.stdout.write(f"write-preflight-auth: OK ({rec['preflight_run_id']})\n")
            return 0

        if args.cmd == "bind-preflight-dispatch":
            bound = bind_preflight_dispatch_plugin_free(
                args.auth_record,
                args.bound_record,
                expected_preflight_run_id=args.expected_preflight_run_id,
                authorized_job_a_run_id=args.authorized_job_a_run_id,
                now=now_dt,
            )
            payload = {"ok": True, **bound}
            if args.as_json:
                sys.stdout.write(json.dumps(payload, indent=2, sort_keys=True) + "\n")
            else:
                sys.stdout.write(f"bind-preflight-dispatch: OK ({bound['authorized_job_a_run_id']})\n")
            return 0

        if args.cmd == "verify-preflight-auth":
            rec = verify_preflight_authorization_plugin_free(
                args.auth_record,
                stage=args.stage,
                expected_preflight_run_id=args.expected_preflight_run_id,
                preflight_workflow_name=args.preflight_workflow_name,
                preflight_event=args.preflight_event,
                preflight_status=args.preflight_status,
                preflight_conclusion=args.preflight_conclusion or None,
                pr_state=args.pr_state,
                pr_head_sha=args.pr_head_sha,
                pr_base_sha=args.pr_base_sha,
                job_a_run_id=args.job_a_run_id,
                job_a_event=args.job_a_event,
                job_a_triggering_actor=args.job_a_triggering_actor,
                job_a_created_at=args.job_a_created_at,
                job_a_conclusion=args.job_a_conclusion or None,
                expected_head_commit=args.expected_head_commit,
                expected_base_commit=args.expected_base_commit,
                expected_tendcf_rev=args.expected_tendcf_rev,
                expected_dispatch_nonce=args.expected_dispatch_nonce,
                bound_record_path=args.bound_record,
                now=now_dt,
            )
            payload = {"ok": True, **rec}
            if args.as_json:
                sys.stdout.write(json.dumps(payload, indent=2, sort_keys=True) + "\n")
            else:
                sys.stdout.write(f"verify-preflight-auth: OK ({rec['preflight_run_id']})\n")
            return 0

        if args.cmd == "fetch-mirror":
            payload = fetch_git_mirror_bounded(
                url=args.url,
                output_dir=args.output_dir,
                refs=args.ref,
                rev=args.rev,
                branch_only=args.branch_only,
                blob_filter_limit=args.blob_limit,
                max_bytes=args.max_bytes,
                timeout_seconds=args.timeout_seconds,
                auth_token_env=args.auth_token_env,
            )
            if args.as_json:
                sys.stdout.write(json.dumps(payload, indent=2, sort_keys=True) + "\n")
            else:
                sys.stdout.write(f"fetch-mirror: OK ({payload['bytes']} bytes)\n")
            return 0

        if args.cmd == "run-foreign-reviewers":
            pins = _parse_pin_repos(args.pin_repo) or {}
            revs = run_keyless_foreign_recipe_reviewers_plugin_free(
                site_lock_path=args.site_lock,
                pin_repos=pins,
                job_b_prime_run_id=args.job_b_prime_run_id,
                output_path=args.output,
                ai_review_cmd=args.ai_review_cmd,
                site_root=args.site_root,
                recipe_entrypoints=_parse_recipe_entrypoints(args.recipe_entrypoint),
                gate_tools_tendcf_rev=args.gate_tools_tendcf_rev,
                now=now_dt,
            )
            payload = {"ok": True, "reviews": len(revs), "output": os.fspath(args.output)}
            if args.as_json:
                sys.stdout.write(json.dumps(payload, indent=2, sort_keys=True) + "\n")
            else:
                sys.stdout.write(f"run-foreign-reviewers: OK ({len(revs)} review(s))\n")
            return 0

        if args.cmd == "extract-raw-reviews":
            payload = extract_raw_reviews_zip_bounded(
                args.zip_path,
                args.output,
                max_bytes=args.max_bytes,
            )
            if args.as_json:
                sys.stdout.write(json.dumps(payload, indent=2, sort_keys=True) + "\n")
            else:
                sys.stdout.write(f"extract-raw-reviews: OK ({payload['bytes']} bytes)\n")
            return 0

        if args.cmd == "sign-recipe-verdicts":
            pins = _parse_pin_repos(args.pin_repo) or {}
            atts = sign_foreign_recipe_verdicts_plugin_free(
                site_lock_path=args.site_lock,
                pin_repos=pins,
                raw_reviews_path=args.raw_reviews,
                job_b_prime_run_id=args.job_b_prime_run_id,
                output_path=args.output,
                attestation_key_pem=args.attestation_key_pem,
                site_root=args.site_root,
                recipe_entrypoints=_parse_recipe_entrypoints(args.recipe_entrypoint),
                expected_gate_tools_tendcf_rev=args.expected_gate_tools_tendcf_rev,
                now=now_dt,
            )
            payload = {"ok": True, "attestations": len(atts), "output": os.fspath(args.output)}
            if args.as_json:
                sys.stdout.write(json.dumps(payload, indent=2, sort_keys=True) + "\n")
            else:
                sys.stdout.write(f"sign-recipe-verdicts: OK ({len(atts)} attestation(s))\n")
            return 0

        if args.cmd == "verify-signer-admission":
            payload = verify_signer_admission_plugin_free(
                site_repo=args.site_repo,
                site_mirror_path=args.site_mirror,
                release_store_path=args.release_store,
                merge_commit=args.merge_commit,
                approved_head_commit=args.approved_head_commit,
                now=now_dt,
            )
            if args.as_json:
                sys.stdout.write(json.dumps(payload, indent=2, sort_keys=True) + "\n")
            else:
                sys.stdout.write(f"verify-signer-admission: OK ({payload['merge_commit']})\n")
            return 0

        if args.cmd == "verify-refresh-admission":
            payload = verify_refresh_admission_plugin_free(
                trusted_tuf_root_path=args.tuf_root,
                release_dir=args.release_dir,
                hwm_path=args.hwm,
                site_repo=args.site_repo,
                site_mirror_path=args.site_mirror,
                deployment_sha=args.deployment_sha,
                workflow_name=args.workflow_name,
                event_name=args.event_name,
                verifier_tendcf_rev=args.verifier_tendcf_rev,
                expected_workflow_name=args.expected_workflow_name,
                now=now_dt,
            )
            if args.as_json:
                sys.stdout.write(json.dumps(payload, indent=2, sort_keys=True) + "\n")
            else:
                sys.stdout.write(f"verify-refresh-admission: OK (v{payload['release_version']})\n")
            return 0

        if args.cmd == "materialize-tree":
            if args.foreign_limits:
                actual_tree = materialize_git_tree_exact(
                    args.repo,
                    args.commit,
                    args.output_dir,
                    expected_tree=args.expected_tree,
                    max_entries=MAX_FOREIGN_TREE_ENTRIES,
                    max_file_bytes=MAX_FOREIGN_TREE_FILE_BYTES,
                    max_total_bytes=MAX_FOREIGN_TREE_TOTAL_BYTES,
                )
            else:
                actual_tree = materialize_git_tree_exact(
                    args.repo,
                    args.commit,
                    args.output_dir,
                    expected_tree=args.expected_tree,
                )
            payload = {"ok": True, "commit": args.commit, "tree": actual_tree}
            if args.as_json:
                sys.stdout.write(json.dumps(payload, indent=2, sort_keys=True) + "\n")
            else:
                sys.stdout.write(f"materialize-tree: OK ({actual_tree})\n")
            return 0

        if args.cmd == "resolve-gate-tools":
            pins = _parse_pin_repos(args.pin_repo)
            if not pins:
                raise ReleasePipelineError("REFUSED: resolve-gate-tools requires --pin-repo tendcf=<git-dir>")
            payload = resolve_authenticated_gate_tools(
                site_repo=args.site_repo,
                head_commit=args.head_commit,
                base_trust_root_path=args.base_trust_root,
                trusted_tuf_root_path=args.tuf_root,
                previous_release_dir=args.previous_release_dir,
                previous_hwm_path=args.previous_hwm,
                first_release_bootstrap_path=args.first_release_bootstrap,
                pin_repos=pins,
                expected_bootstrap_run_id=args.expected_bootstrap_run_id,
                now=now_dt,
            )
            if args.as_json:
                sys.stdout.write(json.dumps(payload, indent=2, sort_keys=True) + "\n")
            else:
                sys.stdout.write(
                    f"resolve-gate-tools: OK (v{payload['previous_release_version']}, "
                    f"rev={payload['gate_tools_tendcf_rev']})\n"
                )
            return 0

        if args.cmd == "preflight":
            res = run_job_b_prime_preflight(
                site_repo=args.site_repo,
                head_commit=args.head_commit,
                base_trust_root_path=args.base_trust_root,
                head_trust_root_path=args.head_trust_root,
                base_site_lock_path=args.base_site_lock,
                head_site_lock_path=args.head_site_lock,
                base_plugins_toml_path=args.base_plugins_toml,
                head_plugins_toml_path=args.head_plugins_toml,
                base_site_root=args.base_site_root,
                head_site_root=args.head_site_root,
                pin_repos=_parse_pin_repos(args.pin_repo),
                recipe_entrypoints=_parse_recipe_entrypoints(args.recipe_entrypoint),
                ceremony_marker_path=args.ceremony_marker,
                now=now_dt,
            )
            payload = {
                "ok": res.ok,
                "hold_triggers": list(res.hold_triggers),
                "verified_git_pins": list(res.verified_git_pins),
                "non_descendant_pins": [list(x) for x in res.non_descendant_pins],
                "tools_changed": res.tools_changed,
                "workflow_or_signer_change_sha256": res.workflow_or_signer_change_sha256,
                "plugin_set_sha256": res.plugin_set_sha256,
                "ceremony_marker_id": res.ceremony_marker_id,
            }
            if args.as_json:
                sys.stdout.write(json.dumps(payload, indent=2, sort_keys=True) + "\n")
            else:
                sys.stdout.write(f"preflight: OK (pins={len(res.verified_git_pins)}, holds={len(res.hold_triggers)})\n")
            return 0

        if args.cmd == "decide-job-a-mode":
            mode = decide_job_a_mode(
                tendcf_repo=args.tendcf_repo,
                prev_tendcf_rev=args.prev_tendcf_rev,
                head_tendcf_rev=args.head_tendcf_rev,
                published_site_dir=args.published_site_dir,
                base_site_dir=args.base_site_dir,
                head_site_dir=args.head_site_dir,
                published_site_tree=args.published_site_tree,
                head_site_tree=args.head_site_tree,
                previous_release_dir=args.previous_release_dir,
                trusted_tuf_root_path=args.tuf_root,
                previous_hwm_path=args.previous_hwm,
                now=now_dt,
            )
            payload = {"ok": True, "mode": mode}
            if args.as_json:
                sys.stdout.write(json.dumps(payload, indent=2, sort_keys=True) + "\n")
            else:
                sys.stdout.write(f"{mode}\n")
            return 0

        if args.cmd == "stage-prior-release":
            staged = stage_prior_release_nofollow(args.release_store, args.output_dir)
            payload = {"ok": True, **staged}
            if args.as_json:
                sys.stdout.write(json.dumps(payload, indent=2, sort_keys=True) + "\n")
            else:
                sys.stdout.write(
                    f"stage-prior-release: OK ({staged['prev_tendcf_rev']}, {len(staged['staged_files'])} file(s))\n"
                )
            return 0

        if args.cmd == "carry-forward-pin-only":
            manifest = carry_forward_pin_only_job_a(
                previous_release_dir=args.previous_release_dir,
                trusted_tuf_root_path=args.tuf_root,
                previous_hwm_path=args.previous_hwm,
                site_lock_path=args.site_lock,
                output_dir=args.output_dir,
                site_repo=args.site_repo,
                head_commit=args.head_commit,
                head_tree=args.head_tree,
                job_a_run_id=args.job_a_run_id,
                now=now_dt,
            )
            payload = {
                "ok": True,
                "artifacts": sorted(manifest["artifacts"].keys()),
                "tendcf_rev": manifest["tendcf_rev"],
            }
            if args.as_json:
                sys.stdout.write(json.dumps(payload, indent=2, sort_keys=True) + "\n")
            else:
                sys.stdout.write(f"carry-forward-pin-only: OK ({len(payload['artifacts'])} target(s))\n")
            return 0

        if args.cmd == "job-b-prime":
            att_signer = _TUF.OpenSSLEd25519Signer(args.attestation_key_pem)
            prev_hwm = _load_required_hwm_if_set(args.previous_hwm)
            gv = (
                make_schema_lint_goal_validator(args.schema_lint_bin, python_bin=args.schema_lint_python)
                if args.schema_lint_bin
                else None
            )
            eval_res, _ = run_job_b_prime(
                site_repo=args.site_repo,
                base_commit=args.base_commit,
                head_commit=args.head_commit,
                head_tree=args.head_tree,
                job_b_prime_run_id=args.job_b_prime_run_id,
                expected_job_a_run_id=args.expected_job_a_run_id,
                gate_tools_tendcf_rev=args.gate_tools_tendcf_rev,
                expected_gate_tools_tree=args.expected_gate_tools_tree,
                expected_bootstrap_run_id=args.expected_bootstrap_run_id,
                base_trust_root_path=args.base_trust_root,
                trusted_tuf_root_path=args.tuf_root,
                site_lock_path=args.site_lock,
                previous_site_lock_path=args.previous_site_lock,
                manifest_path=args.manifest,
                artifacts_dir=args.artifacts_dir,
                output_dir=args.output_dir,
                attestation_signer=att_signer,
                previous_release_version=args.previous_release_version,
                previous_release_dir=args.previous_release_dir,
                previous_hwm=prev_hwm,
                first_release_bootstrap_path=args.first_release_bootstrap,
                plugins_toml_path=args.plugins_toml,
                previous_plugins_toml_path=args.previous_plugins_toml,
                site_root=args.site_root,
                previous_site_root=args.previous_site_root,
                pin_repos=_parse_pin_repos(args.pin_repo),
                non_descendant_pins=_parse_non_descendant_pins(args.non_descendant_pin),
                ceremony_marker_path=args.ceremony_marker,
                host_ceilings=_load_ceilings_file(args.host_ceilings),
                require_host_ceilings=args.require_host_ceilings,
                host_private_values=_load_json_optional(args.host_private_values, label="--host-private-values"),
                host_v11_facts=_load_json_optional(args.host_v11_facts, label="--host-v11-facts"),
                recipe_verdicts=_load_json_optional(args.recipe_verdicts, label="--recipe-verdicts"),
                recipe_entrypoints=_parse_recipe_entrypoints(args.recipe_entrypoint),
                migration=args.migration,
                tools_changed=args.tools_changed,
                workflow_or_signer_change_sha256=args.workflow_or_signer_change_sha256,
                goal_validator=gv,
                verify_patch_policy=_verify_patch_policy_from_args(args),
                change_origin=args.change_origin,
                origin_attestation_path=args.origin_attestation,
                require_origin_attestation=args.require_origin_attestation,
                now=now_dt,
            )
            payload = {
                "ok": True,
                "preview_sha256": eval_res.preview_sha256,
                "plugin_set_sha256": eval_res.plugin_set_sha256,
                "privileged_hunks_present": eval_res.privileged_hunks_present,
                "ceremony_marker_id": eval_res.ceremony_marker_id,
            }
            if args.as_json:
                sys.stdout.write(json.dumps(payload, indent=2, sort_keys=True) + "\n")
            else:
                sys.stdout.write(f"job-b-prime: OK (preview={eval_res.preview_sha256})\n")
            return 0

        if args.cmd == "job-b":
            if not args.break_glass and args.human_review is None:
                raise ReleasePipelineError(
                    "REFUSED: non-break-glass `job-b` CLI requires signed --human-review (human-preview-approval.json, H3)"
                )
            t_signer = _TUF.OpenSSLEd25519Signer(args.targets_key_pem)
            s_signer = _TUF.OpenSSLEd25519Signer(args.snapshot_key_pem)
            ts_signer = _TUF.OpenSSLEd25519Signer(args.timestamp_key_pem)
            prev_hwm = _load_required_hwm_if_set(args.previous_hwm)
            gv = (
                make_schema_lint_goal_validator(args.schema_lint_bin, python_bin=args.schema_lint_python)
                if args.schema_lint_bin
                else None
            )
            verified = run_job_b(
                site_repo=args.site_repo,
                expected_base_commit=args.expected_base_commit,
                approved_head_commit=args.approved_head_commit,
                merge_commit=args.merge_commit,
                merged_tree=args.merged_tree,
                expected_job_a_run_id=args.expected_job_a_run_id,
                expected_job_b_prime_run_id=args.expected_job_b_prime_run_id,
                expected_reviewed_preview_sha256=args.expected_reviewed_preview_sha256,
                human_review_path=args.human_review,
                gate_tools_tendcf_rev=args.gate_tools_tendcf_rev,
                expected_gate_tools_tree=args.expected_gate_tools_tree,
                expected_bootstrap_run_id=args.expected_bootstrap_run_id,
                base_trust_root_path=args.base_trust_root,
                trusted_tuf_root_path=args.tuf_root,
                site_lock_path=args.site_lock,
                previous_site_lock_path=args.previous_site_lock,
                manifest_path=args.manifest,
                artifacts_dir=args.artifacts_dir,
                output_release_dir=args.output_release_dir,
                targets_signers=(t_signer,),
                snapshot_signers=(s_signer,),
                timestamp_signers=(ts_signer,),
                signer_backend=args.signer_backend,
                signer_path=args.signer_path,
                approval_path=args.approval,
                previous_release_version=args.previous_release_version,
                previous_release_dir=args.previous_release_dir,
                first_release_bootstrap_path=args.first_release_bootstrap,
                previous_hwm=prev_hwm,
                plugins_toml_path=args.plugins_toml,
                previous_plugins_toml_path=args.previous_plugins_toml,
                site_root=args.site_root,
                previous_site_root=args.previous_site_root,
                pin_repos=_parse_pin_repos(args.pin_repo),
                non_descendant_pins=_parse_non_descendant_pins(args.non_descendant_pin),
                ceremony_marker_path=args.ceremony_marker,
                host_ceilings=_load_ceilings_file(args.host_ceilings),
                require_host_ceilings=args.require_host_ceilings,
                host_private_values=_load_json_optional(args.host_private_values, label="--host-private-values"),
                host_v11_facts=_load_json_optional(args.host_v11_facts, label="--host-v11-facts"),
                recipe_verdicts=_load_json_optional(args.recipe_verdicts, label="--recipe-verdicts"),
                recipe_entrypoints=_parse_recipe_entrypoints(args.recipe_entrypoint),
                migration=args.migration,
                tools_changed=args.tools_changed,
                workflow_or_signer_change_sha256=args.workflow_or_signer_change_sha256,
                break_glass=args.break_glass,
                goal_validator=gv,
                verify_patch_policy=_verify_patch_policy_from_args(args),
                change_origin=args.change_origin,
                origin_attestation_path=args.origin_attestation,
                require_origin_attestation=args.require_origin_attestation,
                now=now_dt,
            )
            if args.write_hwm is not None:
                _TUF.save_high_water_mark(
                    args.write_hwm,
                    verified.next_high_water_mark,
                    expected_previous=prev_hwm,
                    require_expected_match=prev_hwm is not None,
                )
            payload = {
                "ok": True,
                "release_version": verified.targets.version,
                "targets_verified": list(verified.verified_target_paths),
                "signer_backend": verified.targets.custom["signer_backend"],
                "signer_path": verified.targets.custom["signer_path"],
                "break_glass": verified.targets.custom["break_glass"],
            }
            if args.as_json:
                sys.stdout.write(json.dumps(payload, indent=2, sort_keys=True) + "\n")
            else:
                sys.stdout.write(
                    f"job-b: OK (signed release v{verified.targets.version}, "
                    f"{len(verified.verified_target_paths)} target(s))\n"
                )
            return 0
    except (ReleasePipelineError, _TUF.TufReleaseError) as exc:
        msg = str(exc)
        sys.stderr.write(f"{msg}\n")
        for note in getattr(exc, "__notes__", ()):
            if note not in msg:
                sys.stderr.write(f"note: {note}\n")
        return 1
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
