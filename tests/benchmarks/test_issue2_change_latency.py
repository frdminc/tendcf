#!/usr/bin/env python3
"""Issue #2 atomic edit-to-apply latency benchmark and structural-invariant suite.

Measures real end-to-end phase timings (`time.perf_counter_ns()`) across a single-host
Schema v11 user-scope change lifecycle in an isolated temporary workspace:

  1. `site_edit_to_job_a`: single-file Site Model edit -> commit -> Job A `compile-fleet`
  2. `job_b_tuf_sign`: plugin-free Job B' / Job B gate verification + TUF release signing
  3. `device_verify_and_preview`: on-device `tendcf_validate` `verify_current_generation` +
     non-persisting Step-9 `preview_release` (proving zero state-dir mutation before owner consent)
  4. `owner_consent_sign`: `propose_release` nonce + canonical Schema v11 Ed25519 approval
     over `briefing_sha256` -> `accept_release`
  5. `device_apply_and_doctor`: `apply-user` convergence + read-only `doctor` clean

Also proves two Issue #2 structural invariants:
  - Zero multi-repo tag lockstep: editing one file in the site repo produces a deployable
    signed ChangePlan in a single linear pass with zero git tags and zero sibling-repo edits.
  - Atomic all-or-nothing refusal: injecting a tampered content-addressed blob or a
    mid-change consent/verification error leaves the previously committed generation, HWM,
    and live target tree 100% byte-identical (zero partial apply).

Runs cleanly under BOTH `python3 -I -S -W error` (pure-stdlib harness invoking the real compiler
via `compiler/.venv` or `uv`, or skipping compiler benchmarks via `unittest.SkipTest` when no real
compiler backend is available) and `uv run --locked pytest` (in-process compiler venv).

CLI benchmark report mode:
    python3 -I -S tests/benchmarks/test_issue2_change_latency.py --benchmark-report --runs 3
"""

from __future__ import annotations

import argparse
import contextlib
import datetime
import grp
import hashlib
import importlib.util
import io
import json
import math
import os
import platform
import pwd
import re
import shutil
import stat
import statistics
import subprocess
import sys
import tempfile
import textwrap
import time
import unittest
from pathlib import Path
from typing import Any, Iterator
from unittest import mock

REPO = Path(__file__).resolve().parents[2]
COMPILER_DIR = REPO / "compiler"
TOOLS_DIR = REPO / "tools"
VMDIR = REPO / "deploy" / "darwin" / "state1-vm"


def _load(name: str, path: Path) -> Any:
    existing = sys.modules.get(name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


_SIGNER = _load("_bench_i2_signer", REPO / "tests" / "approval" / "_ed25519_test_signer.py")
_TUF = _load("_bench_i2_tuf", TOOLS_DIR / "tuf_release.py")
_RP = _load("_bench_i2_rp", TOOLS_DIR / "release_pipeline.py")
_AE = _load("_bench_i2_ae", TOOLS_DIR / "approval_enforce.py")
_DV = _load("_bench_i2_dv", TOOLS_DIR / "tendcf_validate.py")
_PACK = _load("_bench_i2_pack", VMDIR / "v11_canary_pack.py")

NOW = datetime.datetime(2026, 12, 18, 18, 0, 0, tzinfo=datetime.timezone.utc)
SITE_REPO = "https://github.com/example/tendcf-bench-site"
TENDCF_URL = "https://github.com/frdminc/tendcf"
HOST_ID = "bench-mac"
DOMAIN = "dotfiles"
BUNDLE = "bench-capsule"
TARGET_REL = ".config/bench/app.conf"
BLOB_REL = "blobs/app.conf"

SEED_HOST = bytes([0x61] * 32)
SEED_OWNER = bytes([0x62] * 32)
HOST_KEY = "ed25519:" + _SIGNER.public_key_from_seed(SEED_HOST).hex()
OWNER_KEY = "ed25519:" + _SIGNER.public_key_from_seed(SEED_OWNER).hex()

CUR_UID = os.geteuid()
CUR_GID = os.getegid()
CUR_USER = pwd.getpwuid(CUR_UID).pw_name
CUR_GROUP = grp.getgrgid(CUR_GID).gr_name

PHASE_NAMES: tuple[str, ...] = (
    "site_edit_to_job_a",
    "job_b_tuf_sign",
    "device_verify_and_preview",
    "owner_consent_sign",
    "device_apply_and_doctor",
)

# Generous sanity ceiling (2 minutes) for CI so tests never flake on loaded runners,
# while still staying well below Issue #2's proposed 5 min + 10 min end-to-end target.
CI_TOTAL_CEILING_MS = 120_000.0

_GIT_ENV_FIXED = {
    "GIT_AUTHOR_NAME": "tendcf-bench",
    "GIT_AUTHOR_EMAIL": "bench@example.invalid",
    "GIT_COMMITTER_NAME": "tendcf-bench",
    "GIT_COMMITTER_EMAIL": "bench@example.invalid",
    "GIT_AUTHOR_DATE": "2026-12-18T12:00:00Z",
    "GIT_COMMITTER_DATE": "2026-12-18T12:00:00Z",
    "GIT_CONFIG_NOSYSTEM": "1",
    "GIT_CONFIG_GLOBAL": os.devnull,
}


def _mk_signer(tag: int) -> tuple[Any, str]:
    seed = bytes([tag] * 32)
    pub = _SIGNER.public_key_from_seed(seed)
    kid = "ed25519:" + pub.hex()
    return _TUF.CallbackSigner(kid, lambda msg, s=seed: _SIGNER.sign(s, msg)), kid


def _sign_jcs_doc(doc: dict[str, Any], signer_obj: Any) -> bytes:
    body = {k: v for k, v in doc.items() if k != "signature"}
    body["signer"] = signer_obj.keyid
    body["sig_alg"] = "ed25519"
    body["signature"] = signer_obj.sign(_TUF.jcs_bytes(body))
    return _TUF.jcs_bytes(body)


def _sign_approval_record(rec: dict[str, Any], seed: bytes) -> bytes:
    body = {k: v for k, v in rec.items() if k != "signature"}
    payload = _AE.jcs_dumps(body)
    sig_hex = _SIGNER.sign(seed, payload).hex()
    full = dict(body)
    full["signature"] = "ed25519-sig:" + sig_hex
    return _AE.jcs_dumps(full)


def _git(repo: Path, *args: str) -> str:
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": os.fspath(repo.parent),
        **_GIT_ENV_FIXED,
    }
    res = subprocess.run(
        ["git", "-C", os.fspath(repo), *args],
        capture_output=True,
        text=True,
        env=env,
        check=True,
    )
    return res.stdout.strip()


def _snapshot_tree(root: Path) -> dict[str, tuple[Any, ...]]:
    """Byte-exact structural snapshot (kind, mode, size, sha256 / link target); ignores mtimes."""
    out: dict[str, tuple[Any, ...]] = {}
    if not os.path.lexists(root):
        return out
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames.sort()
        for name in sorted(dirnames) + sorted(filenames):
            p = Path(dirpath) / name
            rel = os.fspath(p.relative_to(root))
            st = os.lstat(p)
            if stat.S_ISLNK(st.st_mode):
                out[rel] = ("link", os.readlink(p))
            elif stat.S_ISDIR(st.st_mode):
                out[rel] = ("dir", stat.S_IMODE(st.st_mode))
            else:
                data = p.read_bytes()
                out[rel] = ("file", stat.S_IMODE(st.st_mode), len(data), hashlib.sha256(data).hexdigest())
    return out


def _independent_tmp_parent(ref: Path) -> Path | None:
    """Return a writable directory on a distinct filesystem (`st_dev`) from `ref`, or `None`."""
    ref_dev = os.stat(ref).st_dev
    for cand in ("/dev/shm", f"/run/user/{os.getuid()}", "/var/tmp", "/tmp"):
        if os.path.isdir(cand) and os.access(cand, os.W_OK | os.X_OK) and os.stat(cand).st_dev != ref_dev:
            return Path(cand)
    return None


@contextlib.contextmanager
def _hermetic_env() -> Iterator[None]:
    """Isolate the process from host ambient anchor/TENDCF_DIR variables and `/etc/tendcf`."""
    with (
        mock.patch.dict(os.environ),
        mock.patch.object(
            _DV, "DEFAULT_ANCHOR_LOCATOR_FILE", Path("/nonexistent-tendcf-bench/rollback-anchor.path")
        ),
    ):
        for key in (
            "TENDCF_DIR",
            "TENDCF_ROLLBACK_ANCHOR",
            "TENDCF_ANCHOR_LOCATOR_FILE",
            "TENDCF_ALLOW_SIMULATED_ANCHOR",
            "TENDCF_ALLOW_TEST_CLOCK",
        ):
            os.environ.pop(key, None)
        yield


class CompilerBackendUnavailableError(RuntimeError):
    """Raised when no real Job A compiler backend is available in this environment."""


REAL_JOB_A_BACKENDS: frozenset[str] = frozenset(
    {"in-process-compiler", "subprocess-compiler-venv", "subprocess-compiler-uv"}
)

_UV_OFFLINE_MARKERS: tuple[str, ...] = (
    "dns error",
    "could not resolve",
    "temporary failure in name resolution",
    "network is unreachable",
    "connection refused",
    "connection reset",
    "connection timed out",
    "operation timed out",
    "network connectivity is disabled",
    "wasn't found in the cache",
    "offline mode",
)
_UV_INTEGRITY_MARKERS: tuple[str, ...] = (
    "hash",
    "checksum",
    "integrity",
    "digest",
    "mismatch",
    "sha256",
    "sha512",
)
_UV_BROKEN_PROJECT_MARKERS: tuple[str, ...] = (
    "modulenotfounderror",
    "importerror",
    "syntaxerror",
    "traceback",
    "lockfile",
    "uv.lock",
    "needs to be updated",
    "failed to parse",
    "invalid pyproject",
    "no `project` table",
    "build backend",
)


def _classify_uv_probe(returncode: int, stderr: str) -> str:
    """Return `ok`, `skip` (offline/missing wheels), or `fail` (repo/integrity defect)."""
    if returncode == 0:
        return "ok"
    low = stderr.lower()
    if any(marker in low for marker in _UV_BROKEN_PROJECT_MARKERS):
        return "fail"
    if any(marker in low for marker in _UV_INTEGRITY_MARKERS):
        return "fail"
    if any(marker in low for marker in _UV_OFFLINE_MARKERS):
        return "skip"
    return "fail"


def _detect_job_a_backend() -> tuple[str, Any]:
    """Select a real compiler backend for Job A, or fail closed if none is available.

    Preference order:
      1. `in-process-compiler`: compiler third-party deps are already importable (e.g. pytest in compiler venv).
      2. `subprocess-compiler-venv`: real `compiler/.venv/bin/python -m tendcf.cli release compile-fleet`.
      3. `subprocess-compiler-uv`: real `uv run --locked --project compiler python -m tendcf.cli release compile-fleet`.

    Never falls back to a synthetic fixture builder: raises `CompilerBackendUnavailableError` when
    no real compiler backend is available so unittest skips cleanly and CLI `--benchmark-report` fails closed.
    """
    if all(importlib.util.find_spec(m) is not None for m in ("yaml", "jsonschema", "rfc8785")):
        compiler_str = os.fspath(COMPILER_DIR)
        if compiler_str not in sys.path:
            sys.path.insert(0, compiler_str)
        from tendcf.release_job_a import compile_fleet_job_a

        return "in-process-compiler", compile_fleet_job_a

    venv_py = COMPILER_DIR / ".venv" / "bin" / "python"
    if venv_py.is_file() and os.access(venv_py, os.X_OK):
        return "subprocess-compiler-venv", venv_py

    uv_bin = shutil.which("uv")
    if uv_bin is not None and (COMPILER_DIR / "pyproject.toml").is_file():
        probe_env = {k: v for k, v in os.environ.items() if not k.startswith("TENDCF_")}
        probe_env["PYTHONPATH"] = os.fspath(COMPILER_DIR)
        probe = subprocess.run(
            [
                uv_bin,
                "run",
                "--locked",
                "--project",
                os.fspath(COMPILER_DIR),
                "python",
                "-c",
                "import tendcf.release_job_a, yaml, jsonschema, rfc8785",
            ],
            cwd=os.fspath(REPO),
            env=probe_env,
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
        )
        verdict = _classify_uv_probe(probe.returncode, probe.stderr)
        if verdict == "ok":
            return "subprocess-compiler-uv", Path(uv_bin)
        if verdict == "skip":
            raise CompilerBackendUnavailableError(
                f"real compiler backend unavailable (uv offline/uncached wheels): {probe.stderr.strip()[-200:]}"
            )
        raise RuntimeError(f"locked compiler project probe failed: {probe.stderr.strip()[-400:]}")

    raise CompilerBackendUnavailableError(
        "No real Job A compiler backend available: need importable compiler dependencies "
        "(yaml, jsonschema, rfc8785), compiler/.venv/bin/python, or uv on PATH with compiler/pyproject.toml."
    )


def _require_job_a_backend_or_skip() -> tuple[str, Any]:
    """Return a real Job A compiler backend or raise `unittest.SkipTest` when unavailable."""
    try:
        return _detect_job_a_backend()
    except CompilerBackendUnavailableError as exc:
        raise unittest.SkipTest(str(exc)) from exc


def _run_job_a(
    *,
    backend_kind: str,
    backend_handle: Any,
    site_dir: Path,
    fleet_path: Path,
    site_lock_path: Path,
    output_dir: Path,
    head_commit: str,
    head_tree: str,
    job_a_run_id: str,
) -> Path:
    """Run real Job A (`compile-fleet`) and return the emitted `job-a-manifest.json` path."""
    if backend_kind == "in-process-compiler":
        backend_handle(
            site_dir=site_dir,
            fleet_manifest_path=fleet_path,
            site_lock_path=site_lock_path,
            output_dir=output_dir,
            site_repo=SITE_REPO,
            head_commit=head_commit,
            head_tree=head_tree,
            job_a_run_id=job_a_run_id,
        )
        return output_dir / "job-a-manifest.json"

    cli_args = [
        "release",
        "compile-fleet",
        "--site",
        os.fspath(site_dir),
        "--fleet",
        os.fspath(fleet_path),
        "--site-lock",
        os.fspath(site_lock_path),
        "--output-dir",
        os.fspath(output_dir),
        "--site-repo",
        SITE_REPO,
        "--head-commit",
        head_commit,
        "--head-tree",
        head_tree,
        "--job-a-run-id",
        job_a_run_id,
    ]
    sub_env = {k: v for k, v in os.environ.items() if not k.startswith("TENDCF_")}
    sub_env["PYTHONPATH"] = os.fspath(COMPILER_DIR)

    if backend_kind == "subprocess-compiler-venv":
        proc = subprocess.run(
            [os.fspath(backend_handle), "-m", "tendcf.cli", *cli_args],
            cwd=os.fspath(REPO),
            env=sub_env,
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
        )
        if proc.returncode != 0:
            raise RuntimeError(f"Job A subprocess failed ({proc.returncode}): {proc.stderr.strip()}")
        return output_dir / "job-a-manifest.json"

    if backend_kind == "subprocess-compiler-uv":
        proc = subprocess.run(
            [
                os.fspath(backend_handle),
                "run",
                "--locked",
                "--project",
                os.fspath(COMPILER_DIR),
                "python",
                "-m",
                "tendcf.cli",
                *cli_args,
            ],
            cwd=os.fspath(REPO),
            env=sub_env,
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
        )
        if proc.returncode != 0:
            raise RuntimeError(f"Job A uv subprocess failed ({proc.returncode}): {proc.stderr.strip()}")
        return output_dir / "job-a-manifest.json"

    raise ValueError(f"unsupported real Job A compiler backend: {backend_kind!r}")


class _BenchHarness:
    """Isolated single-host Schema v11 edit-to-apply harness (Release 1 baseline -> Release 2 edit)."""

    def __init__(
        self,
        root: Path,
        *,
        anchor_dir: Path | None,
        backend: tuple[str, Any] | None = None,
    ) -> None:
        self.root = root.resolve()
        self.backend_kind, self.backend_handle = backend if backend is not None else _detect_job_a_backend()
        self.policy_bytes: bytes = _PACK.build_deterministic_policy_tar_bytes()
        self.policy_sha: str = _TUF.sha256_prefixed(self.policy_bytes)

        self.home = self.root / "home"
        self.home.mkdir(mode=0o755)
        self.target_file = self.home / TARGET_REL
        self.state_dir = self.root / "state"
        self.distinct_fs_anchor = anchor_dir is not None
        if anchor_dir is not None:
            self.anchor_path = anchor_dir.resolve() / "anchor.json"
        else:
            anc_parent = self.root / "anchor"
            anc_parent.mkdir(mode=0o700)
            self.anchor_path = anc_parent / "anchor.json"

        # Deterministic synthetic TUF + pipeline signers (public test seeds only).
        self.root_s1, self.root_k1 = _mk_signer(0x11)
        self.root_s2, self.root_k2 = _mk_signer(0x12)
        self.tgt_s, self.tgt_k = _mk_signer(0x21)
        self.snap_s, self.snap_k = _mk_signer(0x22)
        self.ts_s, self.ts_k = _mk_signer(0x23)
        self.att_s, self.att_k = _mk_signer(0x31)
        self.cer_s, self.cer_k = _mk_signer(0x41)

        self.tuf_root_bytes = _TUF.build_root_metadata(
            version=1,
            expires=NOW + datetime.timedelta(days=365),
            roles={
                "root": _TUF.TufRoleSpec(keyids=(self.root_k1, self.root_k2), threshold=2),
                "targets": _TUF.TufRoleSpec(keyids=(self.tgt_k,), threshold=1),
                "snapshot": _TUF.TufRoleSpec(keyids=(self.snap_k,), threshold=1),
                "timestamp": _TUF.TufRoleSpec(keyids=(self.ts_k,), threshold=1),
            },
            signers=(self.root_s1, self.root_s2),
        )
        self.tuf_root_path = self.root / "tuf-root.json"
        self.tuf_root_path.write_bytes(self.tuf_root_bytes)

        self.trust_root_path = self.root / "site-trust-root.json"
        self.trust_root_path.write_bytes(
            _TUF.jcs_bytes(
                {
                    "schema_version": 1,
                    "tendcf": {"url": TENDCF_URL, "branches": ["master"]},
                    "external_import": {"without_ai": "require-human-ack"},
                    "ceremony_keys": [self.cer_k],
                    "attestation_keys": [self.att_k],
                }
            )
        )

        # Synthetic local tendcf git mirror (pinned in site.lock; NEVER edited or tagged).
        self.tendcf_git = self.root / "tendcf-git"
        self.tendcf_git.mkdir()
        _git(self.tendcf_git, "init", "-b", "master")
        (self.tendcf_git / "README.md").write_text("tendcf benchmark pin mirror\n", encoding="utf-8")
        _git(self.tendcf_git, "add", "README.md")
        _git(self.tendcf_git, "commit", "-m", "pin baseline")
        self.tendcf_rev = _git(self.tendcf_git, "rev-parse", "HEAD")
        self.tendcf_tree = _git(self.tendcf_git, "rev-parse", "HEAD^{tree}")
        _git(self.tendcf_git, "remote", "add", "origin", TENDCF_URL)
        _git(self.tendcf_git, "update-ref", "refs/remotes/origin/master", self.tendcf_rev)

        # Isolated site-private git repo (one commit per release, zero tags).
        self.site_dir = self.root / "site-private"
        self.site_dir.mkdir()
        self._write_initial_site_files(b"version = 1\nmode = baseline\n")
        _git(self.site_dir, "init", "-b", "main")
        _git(self.site_dir, "add", "-A")
        _git(self.site_dir, "commit", "-m", "site baseline v1")
        self.rel1_head = _git(self.site_dir, "rev-parse", "HEAD")
        self.rel1_tree = _git(self.site_dir, "rev-parse", "HEAD^{tree}")

        self.host_v11_facts = {
            HOST_KEY: {
                "user_homes": {CUR_USER: {"home": os.fspath(self.home), "uid": max(CUR_UID, 501)}},
                "extra_state_dirs": [],
            }
        }
        self.confirmed_domains = ("device-trust", DOMAIN)
        self.rel1_dir: Path | None = None
        self.rel1_hwm: Any = None
        self.rel1_merge = "1" * 40
        self.rel1_lock_bytes = (self.site_dir / "site.lock").read_bytes()

    def _anc_kw(self) -> dict[str, Any]:
        return {} if self.distinct_fs_anchor else {"allow_same_fs_anchor": True}

    def _write_initial_site_files(self, blob_bytes: bytes) -> None:
        (self.site_dir / "blobs").mkdir(parents=True, exist_ok=True)
        (self.site_dir / BLOB_REL).write_bytes(blob_bytes)
        (self.site_dir / "services.yml").write_text(
            textwrap.dedent(
                """\
                contract_version: 4
                domains:
                  macos-launchd:
                    description: Launchd services
                bundles:
                  base:
                    description: Base bundle
                    domain: macos-launchd
                services: []
                """
            ),
            encoding="utf-8",
        )
        (self.site_dir / "roles.yml").write_text(
            textwrap.dedent(
                f"""\
                contract_version: 1
                roles:
                  workstation:
                    description: Single-host benchmark workstation
                    main: {HOST_ID}
                """
            ),
            encoding="utf-8",
        )
        (self.site_dir / "launchd-writers.yml").write_text(
            textwrap.dedent(
                """\
                contract_version: 2
                domain:
                  description: Launchd writers
                writers:
                  - prefix: com.tendcf.bench.*
                    writer: cfengine
                """
            ),
            encoding="utf-8",
        )
        (self.site_dir / "user-scope.yml").write_text(
            textwrap.dedent(
                f"""\
                contract_version: 1
                domains:
                  {DOMAIN}:
                    description: User-scope benchmark files
                bundles:
                  {BUNDLE}:
                    description: Single-file benchmark capsule
                    domain: {DOMAIN}
                files:
                  - state: present
                    domain: {DOMAIN}
                    bundle: {BUNDLE}
                    platforms: [macos]
                    hosts: [{HOST_ID}]
                    user: primary
                    home_path: {TARGET_REL}
                    mode: "0644"
                    conflict_policy: overwrite
                    source: {BLOB_REL}
                """
            ),
            encoding="utf-8",
        )
        (self.site_dir / "device-trust.json").write_bytes(
            _TUF.jcs_bytes(
                {
                    "coverage": "comprehensive",
                    "entries": {
                        "advisor-key": {OWNER_KEY: {"role": "owner", "state": "present"}},
                        "agent": {
                            "tendcf-agent": {
                                "sha256": "sha256:" + ("cc" * 32),
                                "state": "present",
                                "version": "2026-12-18.1",
                            }
                        },
                        "policy-tree": {"tree": {"sha256": self.policy_sha, "state": "present"}},
                        "supervisor": {"host": {"name": "launchd", "state": "present"}},
                        "trust-policy": {
                            "consent": {"local_yes_required": True, "state": "present", "tier": "consented"}
                        },
                    },
                }
            )
        )
        (self.site_dir / "fleet.yml").write_text(
            textwrap.dedent(
                f"""\
                hosts:
                  - host: {HOST_ID}
                    target_slug: {HOST_ID}
                    platform: macos
                    supervisor: launchd
                    host_key: "{HOST_KEY}"
                    device_trust: device-trust.json
                    users:
                      primary:
                        owner: "{CUR_USER}"
                        group: "{CUR_GROUP}"
                        home: "{os.fspath(self.home)}"
                """
            ),
            encoding="utf-8",
        )
        (self.site_dir / "site.lock").write_bytes(
            _TUF.jcs_bytes(
                {
                    "schema_version": 1,
                    "inputs": {
                        "tendcf": {
                            "type": "git",
                            "url": TENDCF_URL,
                            "ref": "master",
                            "rev": self.tendcf_rev,
                            "tree": self.tendcf_tree,
                        }
                    },
                }
            )
        )
        (self.site_dir / "plugins.toml").write_text(
            'schema_version = 1\n[[plugins]]\nname = "yaml"\nkind = "frontend"\nsource = "in-tree"\n',
            encoding="utf-8",
        )

    def _write_ceremony_marker(self, path: Path, *, version: int, head_commit: str, preview_sha: str) -> Path:
        doc = {
            "schema_version": 1,
            "attestation_kind": "gate5-ceremony-marker",
            "marker_id": f"bench-v{version}-{preview_sha[-8:]}",
            "site_repo": SITE_REPO,
            "head_commit": head_commit,
            "issued_at": _TUF.format_utc_timestamp(NOW - datetime.timedelta(minutes=1)),
            "expires_at": _TUF.format_utc_timestamp(NOW + datetime.timedelta(hours=12)),
            "admits": {"privileged_preview_sha256": preview_sha},
        }
        path.write_bytes(_sign_jcs_doc(doc, self.cer_s))
        return path

    def _run_job_b_stage(
        self,
        *,
        version: int,
        ja_dir: Path,
        manifest_path: Path,
        head_commit: str,
        head_tree: str,
        base_commit: str,
        merge_commit: str,
        ja_run_id: str,
        bp_run_id: str,
    ) -> tuple[Path, Any]:
        common: dict[str, Any] = {
            "site_repo": SITE_REPO,
            "gate_tools_tendcf_rev": self.tendcf_rev,
            "expected_gate_tools_tree": self.tendcf_tree,
            "base_trust_root_path": self.trust_root_path,
            "trusted_tuf_root_path": self.tuf_root_path,
            "site_lock_path": self.site_dir / "site.lock",
            "manifest_path": manifest_path,
            "artifacts_dir": ja_dir,
            "previous_release_version": version - 1,
            "plugins_toml_path": self.site_dir / "plugins.toml",
            "pin_repos": {"tendcf": self.tendcf_git},
            "host_ceilings": {HOST_KEY: 11},
            "require_host_ceilings": True,
            "host_v11_facts": self.host_v11_facts,
            "expected_job_a_run_id": ja_run_id,
            "now": NOW,
        }
        if version == 1:
            bs_path = self.root / "bootstrap-v1.json"
            bs_path.write_bytes(
                _sign_jcs_doc(
                    {
                        "schema_version": 1,
                        "attestation_kind": "job-b-prime-first-release-bootstrap",
                        "site_repo": SITE_REPO,
                        "head_commit": head_commit,
                        "job_b_prime_run_id": bp_run_id,
                        "tendcf_url": TENDCF_URL,
                        "tendcf_branch": "master",
                        "resolved_tendcf_rev": self.tendcf_rev,
                        "resolved_tendcf_tree": self.tendcf_tree,
                        "resolved_at": _TUF.format_utc_timestamp(NOW - datetime.timedelta(minutes=2)),
                    },
                    self.att_s,
                )
            )
            common["first_release_bootstrap_path"] = bs_path
            common["expected_bootstrap_run_id"] = bp_run_id
        else:
            assert self.rel1_dir is not None and self.rel1_hwm is not None
            common["previous_release_dir"] = self.rel1_dir
            common["previous_hwm"] = self.rel1_hwm
            common["previous_site_lock_path"] = self.site_dir / "site.lock"
            common["previous_plugins_toml_path"] = self.site_dir / "plugins.toml"

        def _invoke_bp(out_dir: Path, marker: Path | None) -> Any:
            return _RP.run_job_b_prime(
                head_commit=head_commit,
                head_tree=head_tree,
                base_commit=base_commit,
                job_b_prime_run_id=bp_run_id,
                output_dir=out_dir,
                attestation_signer=self.att_s,
                ceremony_marker_path=marker,
                **common,
            )

        marker_path: Path | None = None
        bp_out = self.root / f"jbp-v{version}"
        try:
            evaluation, _ = _invoke_bp(bp_out, None)
        except _RP.ReleasePipelineError as exc:
            if "privileged_hunks_or_policy_tree_changed" not in str(exc):
                raise
            # Isolated temp homes under `/tmp/...` fail closed to privileged in Gate 5 (v11_contract
            # requires exact two-segment `/home/<user>` or `/Users/<user>`). Bind an explicit signed
            # Gate 5 ceremony marker to the exact preview digest.
            probe = self._write_ceremony_marker(
                self.root / f"cm-v{version}-probe.json",
                version=version,
                head_commit=head_commit,
                preview_sha="sha256:" + ("00" * 32),
            )
            try:
                _invoke_bp(self.root / f"jbp-v{version}-probe", probe)
            except _RP.ReleasePipelineError as probe_exc:
                match = re.search(r"expected sha256:([0-9a-f]{64})", str(probe_exc))
                if match is None:
                    raise
                expected_sha = "sha256:" + match.group(1)
            else:  # pragma: no cover - probe with zero digest must always be refused
                raise AssertionError("Gate 5 accepted dummy zero preview digest")
            marker_path = self._write_ceremony_marker(
                self.root / f"cm-v{version}.json",
                version=version,
                head_commit=head_commit,
                preview_sha=expected_sha,
            )
            bp_out = self.root / f"jbp-v{version}-marked"
            evaluation, _ = _invoke_bp(bp_out, marker_path)

        review_path = self.root / f"human-review-v{version}.json"
        review_path.write_bytes(
            _sign_jcs_doc(
                {
                    "schema_version": 1,
                    "attestation_kind": "human-preview-approval",
                    "site_repo": SITE_REPO,
                    "head_commit": head_commit,
                    "head_tree": head_tree,
                    "job_a_run_id": ja_run_id,
                    "job_b_prime_run_id": bp_run_id,
                    "preview_sha256": evaluation.preview_sha256,
                    "approved_at": _TUF.format_utc_timestamp(NOW - datetime.timedelta(minutes=1)),
                    "expires_at": _TUF.format_utc_timestamp(NOW + datetime.timedelta(hours=12)),
                },
                self.cer_s,
            )
        )
        rel_dir = self.root / f"release-v{version}"
        b_common = {k: v for k, v in common.items() if k != "now"}
        verified = _RP.run_job_b(
            approved_head_commit=head_commit,
            merge_commit=merge_commit,
            merged_tree=head_tree,
            output_release_dir=rel_dir,
            targets_signers=(self.tgt_s,),
            snapshot_signers=(self.snap_s,),
            timestamp_signers=(self.ts_s,),
            expected_base_commit=base_commit,
            expected_job_b_prime_run_id=bp_run_id,
            approval_path=bp_out / "job-b-prime-approval.json",
            human_review_path=review_path,
            ceremony_marker_path=marker_path,
            now=NOW,
            **b_common,
        )
        assert verified.targets.version == version
        return rel_dir, verified

    def _build_per_change_record(
        self,
        prop: dict[str, Any],
        *,
        seq: int,
        baseline: bool,
        briefing_override: str | None = None,
    ) -> bytes:
        rec: dict[str, Any] = {
            "schema_version": 11,
            "record_kind": "per-change",
            "host": HOST_KEY,
            "signer": OWNER_KEY,
            "sig_alg": "ed25519",
            "nonce": prop["nonce"],
            "approval_seq": seq,
            "proposed_sha256": prop["proposed_sha256"],
            "briefing_sha256": briefing_override if briefing_override is not None else prop["briefing_sha256"],
            "verdict": "accept",
            "ceremony_class": "baseline" if baseline else prop["ceremony_class"],
        }
        if not baseline:
            rec["baseline_sha256"] = prop["baseline_sha256"]
        return _sign_approval_record(rec, SEED_OWNER)

    def bootstrap_release1(self) -> None:
        """Compile, TUF-sign, consent, apply, and doctor-verify Release 1 baseline."""
        ja1 = self.root / "ja-v1"
        m1 = _run_job_a(
            backend_kind=self.backend_kind,
            backend_handle=self.backend_handle,
            site_dir=self.site_dir,
            fleet_path=self.site_dir / "fleet.yml",
            site_lock_path=self.site_dir / "site.lock",
            output_dir=ja1,
            head_commit=self.rel1_head,
            head_tree=self.rel1_tree,
            job_a_run_id="bench-ja-v1",
        )
        rel1, ver1 = self._run_job_b_stage(
            version=1,
            ja_dir=ja1,
            manifest_path=m1,
            head_commit=self.rel1_head,
            head_tree=self.rel1_tree,
            base_commit="0" * 40,
            merge_commit=self.rel1_merge,
            ja_run_id="bench-ja-v1",
            bp_run_id="bench-bp-v1",
        )
        self.rel1_dir = rel1
        self.rel1_hwm = ver1.next_high_water_mark

        init_flags: dict[str, bool] = {
            "disallow_standing_grants": True,
            "require_briefing_sha256": True,
            "require_complete_display": True,
        }
        if self.distinct_fs_anchor:
            init_flags["disallow_simulated_anchor"] = True

        _DV.init_device_state(
            self.state_dir,
            bootstrap_root_bytes=self.tuf_root_bytes,
            host_id=HOST_ID,
            host_key=HOST_KEY,
            max_schema_version=11,
            expected_supervisor="launchd",
            bootstrap_owner_keys=(OWNER_KEY,),
            rollback_anchor_path=self.anchor_path,
            now=NOW,
            **init_flags,
        )
        prop1 = _DV.propose_release(
            self.state_dir,
            release_source=rel1,
            confirmed_domains=self.confirmed_domains,
            now=NOW,
            **self._anc_kw(),
        )
        rec1 = self._build_per_change_record(prop1, seq=1, baseline=True)
        _DV.accept_release(
            self.state_dir,
            release_source=rel1,
            record_bytes=rec1,
            confirmed_domains=self.confirmed_domains,
            now=NOW,
            **self._anc_kw(),
        )
        _DV.apply_v11_user_state(self.state_dir, now=NOW, **self._anc_kw())
        doc1 = _DV.doctor_device_state(self.state_dir, now=NOW, **self._anc_kw())
        assert doc1["status"] == "ok" and doc1["halt_status"] is None, doc1
        assert self.target_file.read_bytes() == b"version = 1\nmode = baseline\n"

    def run_timed_single_file_change(self, *, run_index: int = 1) -> dict[str, Any]:
        """Measure all 5 phases for a single-file Site Model edit -> applied + doctor-clean ChangePlan."""
        new_payload = f"version = 2\nmode = updated\nrun = {run_index}\n".encode()
        ja2 = self.root / f"ja-v2-r{run_index}"

        # Phase 1: Single-file Site Model edit -> commit -> Job A compile-fleet
        t0 = time.perf_counter_ns()
        (self.site_dir / BLOB_REL).write_bytes(new_payload)
        _git(self.site_dir, "add", BLOB_REL)
        _git(self.site_dir, "commit", "-m", f"update {BLOB_REL} run {run_index}")
        head2 = _git(self.site_dir, "rev-parse", "HEAD")
        tree2 = _git(self.site_dir, "rev-parse", "HEAD^{tree}")
        m2 = _run_job_a(
            backend_kind=self.backend_kind,
            backend_handle=self.backend_handle,
            site_dir=self.site_dir,
            fleet_path=self.site_dir / "fleet.yml",
            site_lock_path=self.site_dir / "site.lock",
            output_dir=ja2,
            head_commit=head2,
            head_tree=tree2,
            job_a_run_id=f"bench-ja-v2-r{run_index}",
        )
        t1 = time.perf_counter_ns()

        # Phase 2: Job B' / Job B verification + TUF release signing
        rel2, _ = self._run_job_b_stage(
            version=2,
            ja_dir=ja2,
            manifest_path=m2,
            head_commit=head2,
            head_tree=tree2,
            base_commit=self.rel1_merge,
            merge_commit="2" * 40,
            ja_run_id=f"bench-ja-v2-r{run_index}",
            bp_run_id=f"bench-bp-v2-r{run_index}",
        )
        t2 = time.perf_counter_ns()

        # Phase 3: On-device current-generation verify + Release 2 TUF/blob verify & non-persisting Step-9 preview
        state_before_preview = _snapshot_tree(self.state_dir)
        t3_start = time.perf_counter_ns()
        cur_hwm = _TUF.load_high_water_mark(self.state_dir / "hwm.json")
        cur_ver = _DV.verify_current_generation(self.state_dir, hwm=cur_hwm)
        preview2 = _DV.preview_release(
            self.state_dir,
            release_source=rel2,
            now=NOW,
            **self._anc_kw(),
        )
        t3_end = time.perf_counter_ns()
        state_after_preview = _snapshot_tree(self.state_dir)

        # Phase 4: Owner consent sign (propose nonce + canonical Ed25519 approval over briefing_sha256 + accept)
        t4_start = time.perf_counter_ns()
        prop2 = _DV.propose_release(
            self.state_dir,
            release_source=rel2,
            now=NOW,
            **self._anc_kw(),
        )
        rec2 = self._build_per_change_record(prop2, seq=2, baseline=False)
        acc2 = _DV.accept_release(
            self.state_dir,
            release_source=rel2,
            record_bytes=rec2,
            now=NOW,
            **self._anc_kw(),
        )
        t4_end = time.perf_counter_ns()

        # Phase 5: apply-user convergence + read-only doctor clean
        t5_start = time.perf_counter_ns()
        apply2 = _DV.apply_v11_user_state(self.state_dir, now=NOW, **self._anc_kw())
        doc2 = _DV.doctor_device_state(self.state_dir, now=NOW, **self._anc_kw())
        t5_end = time.perf_counter_ns()

        # Structural invariants verification (Issue #2)
        site_tags = [line for line in _git(self.site_dir, "tag", "-l").splitlines() if line]
        tendcf_tags = [line for line in _git(self.tendcf_git, "tag", "-l").splitlines() if line]
        changed_files = [
            line for line in _git(self.site_dir, "diff", "--name-only", "HEAD~1", "HEAD").splitlines() if line
        ]
        tendcf_rev_after = _git(self.tendcf_git, "rev-parse", "HEAD")
        tendcf_tree_after = _git(self.tendcf_git, "rev-parse", "HEAD^{tree}")
        lock_unchanged = (self.site_dir / "site.lock").read_bytes() == self.rel1_lock_bytes

        phase_ms = {
            "site_edit_to_job_a": (t1 - t0) / 1_000_000.0,
            "job_b_tuf_sign": (t2 - t1) / 1_000_000.0,
            "device_verify_and_preview": (t3_end - t3_start) / 1_000_000.0,
            "owner_consent_sign": (t4_end - t4_start) / 1_000_000.0,
            "device_apply_and_doctor": (t5_end - t5_start) / 1_000_000.0,
        }
        phase_ms["total_ms"] = sum(phase_ms[name] for name in PHASE_NAMES)

        display_completeness = (
            preview2.get("briefing", {}).get("v11_briefing", {}).get("display_completeness", {})
        )

        return {
            "phase_ms": phase_ms,
            "release_dir": rel2,
            "current_verify": cur_ver,
            "preview": preview2,
            "accept": acc2,
            "apply": apply2,
            "doctor": doc2,
            "live_bytes_match": self.target_file.read_bytes() == new_payload,
            "invariants": {
                "zero_site_tags": site_tags == [],
                "zero_sibling_repo_tags": tendcf_tags == [],
                "single_file_site_edit": changed_files == [BLOB_REL],
                "sibling_repo_untouched": (
                    tendcf_rev_after == self.tendcf_rev and tendcf_tree_after == self.tendcf_tree
                ),
                "site_lock_unchanged": lock_unchanged,
                "preview_zero_state_mutation": state_before_preview == state_after_preview,
                "display_complete": display_completeness.get("complete") is True,
                "doctor_clean": doc2.get("status") == "ok" and doc2.get("halt_status") is None,
            },
        }


def run_single_measurement(
    run_index: int = 1,
    *,
    backend: tuple[str, Any] | None = None,
) -> dict[str, Any]:
    """Run one complete isolated baseline + single-file edit-to-apply measurement."""
    resolved_backend = backend if backend is not None else _detect_job_a_backend()
    with _hermetic_env(), contextlib.ExitStack() as stack:
        td = stack.enter_context(tempfile.TemporaryDirectory(prefix="tendcf-i2-bench-"))
        root = Path(td).resolve()
        os.chmod(root, 0o700)
        anc_parent = _independent_tmp_parent(root)
        anchor_dir: Path | None = None
        if anc_parent is not None:
            anc_td = stack.enter_context(tempfile.TemporaryDirectory(prefix="tendcf-i2-anc-", dir=anc_parent))
            anchor_dir = Path(anc_td).resolve()
            os.chmod(anchor_dir, 0o700)
        harness = _BenchHarness(root, anchor_dir=anchor_dir, backend=resolved_backend)
        harness.bootstrap_release1()
        result = harness.run_timed_single_file_change(run_index=run_index)
        return {
            "job_a_backend": harness.backend_kind,
            "distinct_fs_anchor": harness.distinct_fs_anchor,
            "phase_ms": result["phase_ms"],
            "live_bytes_match": result["live_bytes_match"],
            "invariants": result["invariants"],
        }


def run_benchmark(
    runs: int = 3,
    *,
    backend: tuple[str, Any] | None = None,
) -> dict[str, Any]:
    """Execute `runs` independent hermetic measurements and aggregate min/median/max ms."""
    if runs < 1:
        raise ValueError("runs must be >= 1")
    resolved_backend = backend if backend is not None else _detect_job_a_backend()
    samples: list[dict[str, Any]] = [
        run_single_measurement(run_index=i + 1, backend=resolved_backend) for i in range(runs)
    ]
    metrics: dict[str, dict[str, float]] = {}
    for key in (*PHASE_NAMES, "total_ms"):
        vals = [s["phase_ms"][key] for s in samples]
        metrics[key] = {
            "min_ms": round(min(vals), 3),
            "median_ms": round(statistics.median(vals), 3),
            "max_ms": round(max(vals), 3),
        }
    all_invariants: dict[str, bool] = {}
    for inv_key in sorted(samples[0]["invariants"]):
        all_invariants[inv_key] = all(bool(s["invariants"][inv_key]) for s in samples)
    all_invariants["live_bytes_match"] = all(bool(s["live_bytes_match"]) for s in samples)

    return {
        "schema_version": 1,
        "benchmark": "issue2_atomic_edit_to_apply_latency",
        "runs": runs,
        "environment": {
            "platform": platform.platform(),
            "system": platform.system(),
            "machine": platform.machine(),
            "python_version": platform.python_version(),
            "isolated_no_site": bool(sys.flags.isolated and sys.flags.no_site),
            "job_a_backend": samples[0]["job_a_backend"],
            "distinct_fs_anchor": samples[0]["distinct_fs_anchor"],
            "hardware_note": (
                "Hermetic local/sandbox single-host measurement; does not measure physical macOS Touch ID "
                "ceremony or Android/network transport latency."
            ),
        },
        "phases_ms": metrics,
        "invariants": all_invariants,
    }


class TestIssue2AtomicChangeLatency(unittest.TestCase):
    """Issue #2 latency harness and structural invariants (zero tag lockstep + atomic refusal)."""

    def test_zero_multi_repo_tag_lockstep_and_end_to_end_timings(self) -> None:
        backend = _require_job_a_backend_or_skip()
        sample = run_single_measurement(run_index=1, backend=backend)
        self.assertIn(sample["job_a_backend"], REAL_JOB_A_BACKENDS)
        phase_ms = sample["phase_ms"]

        for name in (*PHASE_NAMES, "total_ms"):
            val = phase_ms[name]
            self.assertIsInstance(val, float)
            self.assertTrue(math.isfinite(val), f"{name} not finite: {val!r}")
            self.assertGreater(val, 0.0, f"{name} must be strictly positive")

        self.assertLess(
            phase_ms["total_ms"],
            CI_TOTAL_CEILING_MS,
            f"total_ms exceeded generous CI sanity ceiling: {phase_ms}",
        )
        self.assertTrue(sample["live_bytes_match"])
        for inv_name, ok in sample["invariants"].items():
            self.assertTrue(ok, f"Issue #2 invariant failed: {inv_name}")

    def test_atomic_all_or_nothing_refusal_on_tampered_blob(self) -> None:
        """Tampering a single byte of a Release 2 blob leaves Release 1 generation & live tree byte-identical."""
        backend = _require_job_a_backend_or_skip()
        with _hermetic_env(), contextlib.ExitStack() as stack:
            td = stack.enter_context(tempfile.TemporaryDirectory(prefix="tendcf-i2-tamper-"))
            root = Path(td).resolve()
            os.chmod(root, 0o700)
            anc_parent = _independent_tmp_parent(root)
            anchor_dir: Path | None = None
            if anc_parent is not None:
                anc_td = stack.enter_context(tempfile.TemporaryDirectory(prefix="tendcf-i2-anc-", dir=anc_parent))
                anchor_dir = Path(anc_td).resolve()
                os.chmod(anchor_dir, 0o700)

            h = _BenchHarness(root, anchor_dir=anchor_dir, backend=backend)
            h.bootstrap_release1()

            home_before = _snapshot_tree(h.home)
            current_before = os.readlink(h.state_dir / "current")
            hwm_before = (h.state_dir / "hwm.json").read_bytes()

            # Build valid TUF-signed Release 2.
            (h.site_dir / BLOB_REL).write_bytes(b"version = 2\nmode = tampered-test\n")
            _git(h.site_dir, "add", BLOB_REL)
            _git(h.site_dir, "commit", "-m", "v2 tamper test")
            head2 = _git(h.site_dir, "rev-parse", "HEAD")
            tree2 = _git(h.site_dir, "rev-parse", "HEAD^{tree}")
            ja2 = root / "ja-v2-tamper"
            m2 = _run_job_a(
                backend_kind=h.backend_kind,
                backend_handle=h.backend_handle,
                site_dir=h.site_dir,
                fleet_path=h.site_dir / "fleet.yml",
                site_lock_path=h.site_dir / "site.lock",
                output_dir=ja2,
                head_commit=head2,
                head_tree=tree2,
                job_a_run_id="bench-ja-tamper",
            )
            rel2, _ = h._run_job_b_stage(
                version=2,
                ja_dir=ja2,
                manifest_path=m2,
                head_commit=head2,
                head_tree=tree2,
                base_commit=h.rel1_merge,
                merge_commit="3" * 40,
                ja_run_id="bench-ja-tamper",
                bp_run_id="bench-bp-tamper",
            )

            # Corrupt 1 byte of the staged content-addressed blob in Release 2.
            blobs = sorted((rel2 / "targets" / "blobs").glob("sha256-*"))
            self.assertEqual(len(blobs), 1)
            raw = bytearray(blobs[0].read_bytes())
            raw[0] ^= 0x01
            blobs[0].write_bytes(bytes(raw))

            state_before_tamper = _snapshot_tree(h.state_dir)
            with self.assertRaises(_DV.DeviceValidateError) as prev_ctx:
                _DV.preview_release(h.state_dir, release_source=rel2, now=NOW, **h._anc_kw())
            self.assertNotEqual(prev_ctx.exception.code, "consent_required")
            self.assertEqual(_snapshot_tree(h.state_dir), state_before_tamper)

            with self.assertRaises(_DV.DeviceValidateError) as prop_ctx:
                _DV.propose_release(h.state_dir, release_source=rel2, now=NOW, **h._anc_kw())
            self.assertNotEqual(prop_ctx.exception.code, "consent_required")

            self.assertEqual(_snapshot_tree(h.home), home_before)
            self.assertEqual(os.readlink(h.state_dir / "current"), current_before)
            self.assertEqual((h.state_dir / "hwm.json").read_bytes(), hwm_before)
            self.assertEqual(h.target_file.read_bytes(), b"version = 1\nmode = baseline\n")
            doc = _DV.doctor_device_state(h.state_dir, now=NOW, **h._anc_kw())
            self.assertEqual(doc["status"], "ok")
            self.assertIsNone(doc["halt_status"])

    def test_atomic_all_or_nothing_refusal_on_mid_change_consent_error(self) -> None:
        """A mismatched briefing digest or post-propose blob tamper aborts accept with zero partial apply."""
        backend = _require_job_a_backend_or_skip()
        with _hermetic_env(), contextlib.ExitStack() as stack:
            td = stack.enter_context(tempfile.TemporaryDirectory(prefix="tendcf-i2-miderr-"))
            root = Path(td).resolve()
            os.chmod(root, 0o700)
            anc_parent = _independent_tmp_parent(root)
            anchor_dir: Path | None = None
            if anc_parent is not None:
                anc_td = stack.enter_context(tempfile.TemporaryDirectory(prefix="tendcf-i2-anc-", dir=anc_parent))
                anchor_dir = Path(anc_td).resolve()
                os.chmod(anchor_dir, 0o700)

            h = _BenchHarness(root, anchor_dir=anchor_dir, backend=backend)
            h.bootstrap_release1()

            home_before = _snapshot_tree(h.home)
            current_before = os.readlink(h.state_dir / "current")
            hwm_before = (h.state_dir / "hwm.json").read_bytes()

            (h.site_dir / BLOB_REL).write_bytes(b"version = 2\nmode = consent-mismatch\n")
            _git(h.site_dir, "add", BLOB_REL)
            _git(h.site_dir, "commit", "-m", "v2 consent mismatch test")
            head2 = _git(h.site_dir, "rev-parse", "HEAD")
            tree2 = _git(h.site_dir, "rev-parse", "HEAD^{tree}")
            ja2 = root / "ja-v2-miderr"
            m2 = _run_job_a(
                backend_kind=h.backend_kind,
                backend_handle=h.backend_handle,
                site_dir=h.site_dir,
                fleet_path=h.site_dir / "fleet.yml",
                site_lock_path=h.site_dir / "site.lock",
                output_dir=ja2,
                head_commit=head2,
                head_tree=tree2,
                job_a_run_id="bench-ja-miderr",
            )
            rel2, _ = h._run_job_b_stage(
                version=2,
                ja_dir=ja2,
                manifest_path=m2,
                head_commit=head2,
                head_tree=tree2,
                base_commit=h.rel1_merge,
                merge_commit="4" * 40,
                ja_run_id="bench-ja-miderr",
                bp_run_id="bench-bp-miderr",
            )

            prop2 = _DV.propose_release(h.state_dir, release_source=rel2, now=NOW, **h._anc_kw())
            bad_rec = h._build_per_change_record(
                prop2, seq=2, baseline=False, briefing_override="sha256:" + ("ff" * 32)
            )
            with self.assertRaises(_DV.DeviceValidateError) as bad_ctx:
                _DV.accept_release(
                    h.state_dir, release_source=rel2, record_bytes=bad_rec, now=NOW, **h._anc_kw()
                )
            self.assertIn("briefing", bad_ctx.exception.code)

            # Now tamper the blob AFTER propose_release and attempt accept with a valid-briefing record.
            prop2b = _DV.propose_release(h.state_dir, release_source=rel2, now=NOW, **h._anc_kw())
            good_rec = h._build_per_change_record(prop2b, seq=2, baseline=False)
            blobs = sorted((rel2 / "targets" / "blobs").glob("sha256-*"))
            self.assertEqual(len(blobs), 1)
            raw = bytearray(blobs[0].read_bytes())
            raw[-1] ^= 0xFF
            blobs[0].write_bytes(bytes(raw))
            with self.assertRaises(_DV.DeviceValidateError) as tamper_ctx:
                _DV.accept_release(
                    h.state_dir, release_source=rel2, record_bytes=good_rec, now=NOW, **h._anc_kw()
                )
            self.assertNotEqual(tamper_ctx.exception.code, "consent_required")

            # Previously committed generation and live home tree remain 100% byte-identical.
            self.assertEqual(_snapshot_tree(h.home), home_before)
            self.assertEqual(os.readlink(h.state_dir / "current"), current_before)
            self.assertEqual((h.state_dir / "hwm.json").read_bytes(), hwm_before)
            self.assertEqual(h.target_file.read_bytes(), b"version = 1\nmode = baseline\n")
            doc = _DV.doctor_device_state(h.state_dir, now=NOW, **h._anc_kw())
            self.assertEqual(doc["status"], "ok")
            self.assertIsNone(doc["halt_status"])

    def test_benchmark_report_structure_and_determinism(self) -> None:
        backend = _require_job_a_backend_or_skip()
        report = run_benchmark(runs=2, backend=backend)
        self.assertEqual(report["schema_version"], 1)
        self.assertEqual(report["runs"], 2)
        self.assertIn(report["environment"]["job_a_backend"], REAL_JOB_A_BACKENDS)
        for key in (*PHASE_NAMES, "total_ms"):
            entry = report["phases_ms"][key]
            self.assertLessEqual(entry["min_ms"], entry["median_ms"])
            self.assertLessEqual(entry["median_ms"], entry["max_ms"])
            self.assertGreater(entry["min_ms"], 0.0)
        for inv_name, ok in report["invariants"].items():
            self.assertTrue(ok, f"benchmark invariant failed: {inv_name}")
        encoded = json.dumps(report, indent=2, sort_keys=True)
        self.assertEqual(json.loads(encoded), report)

    def test_missing_compiler_backend_skips_instead_of_synthetic_fallback(self) -> None:
        """Missing compiler backends must skip unittest cleanly and fail closed in CLI mode."""
        with (
            tempfile.TemporaryDirectory(prefix="tendcf-i2-nobackend-") as td,
            mock.patch.object(importlib.util, "find_spec", return_value=None),
            mock.patch.dict(globals(), {"COMPILER_DIR": Path(td)}),
            mock.patch.object(shutil, "which", return_value=None),
        ):
            with self.assertRaises(CompilerBackendUnavailableError):
                _detect_job_a_backend()
            with self.assertRaises(CompilerBackendUnavailableError):
                run_single_measurement(run_index=1)
            with self.assertRaises(CompilerBackendUnavailableError):
                run_benchmark(runs=1)
            for test_fn in (
                self.test_zero_multi_repo_tag_lockstep_and_end_to_end_timings,
                self.test_atomic_all_or_nothing_refusal_on_tampered_blob,
                self.test_atomic_all_or_nothing_refusal_on_mid_change_consent_error,
                self.test_benchmark_report_structure_and_determinism,
            ):
                with self.assertRaises(unittest.SkipTest):
                    test_fn()

            out_buf = io.StringIO()
            err_buf = io.StringIO()
            with contextlib.redirect_stdout(out_buf), contextlib.redirect_stderr(err_buf):
                rc = _cli_main(["--benchmark-report", "--runs", "1"])
            self.assertEqual(rc, 2)
            self.assertEqual(out_buf.getvalue(), "")
            self.assertIn("No real Job A compiler backend available", err_buf.getvalue())

        # Offline uv probe must skip; broken-project / integrity errors must fail loudly.
        with tempfile.TemporaryDirectory(prefix="tendcf-i2-uvprobe-") as td:
            fake_compiler = Path(td)
            (fake_compiler / "pyproject.toml").write_text("[project]\nname = 'stub'\n", encoding="utf-8")
            offline_proc = subprocess.CompletedProcess(
                args=["uv"], returncode=2, stdout="", stderr="error: offline mode: wheel wasn't found in the cache"
            )
            broken_proc = subprocess.CompletedProcess(
                args=["uv"], returncode=1, stdout="", stderr="ModuleNotFoundError: No module named 'tendcf'"
            )
            with (
                mock.patch.object(importlib.util, "find_spec", return_value=None),
                mock.patch.dict(globals(), {"COMPILER_DIR": fake_compiler}),
                mock.patch.object(shutil, "which", return_value="/fake/uv"),
                mock.patch.object(subprocess, "run", return_value=offline_proc),
            ):
                with self.assertRaises(CompilerBackendUnavailableError):
                    _detect_job_a_backend()
                with self.assertRaises(unittest.SkipTest):
                    _require_job_a_backend_or_skip()

            with (
                mock.patch.object(importlib.util, "find_spec", return_value=None),
                mock.patch.dict(globals(), {"COMPILER_DIR": fake_compiler}),
                mock.patch.object(shutil, "which", return_value="/fake/uv"),
                mock.patch.object(subprocess, "run", return_value=broken_proc),
            ):
                with self.assertRaises(RuntimeError) as broken_ctx:
                    _detect_job_a_backend()
                self.assertNotIsInstance(broken_ctx.exception, CompilerBackendUnavailableError)

        with self.assertRaises(ValueError):
            _run_job_a(
                backend_kind="stdlib-fallback",
                backend_handle=None,
                site_dir=REPO,
                fleet_path=REPO / "fleet.yml",
                site_lock_path=REPO / "site.lock",
                output_dir=REPO,
                head_commit="0" * 40,
                head_tree="0" * 40,
                job_a_run_id="bad",
            )

        self.assertEqual(_classify_uv_probe(0, ""), "ok")
        self.assertEqual(_classify_uv_probe(2, "error: failed to download: dns error"), "skip")
        self.assertEqual(_classify_uv_probe(2, "error: hash mismatch for wheel"), "fail")
        self.assertEqual(_classify_uv_probe(1, "ModuleNotFoundError: No module named 'tendcf'"), "fail")
        self.assertEqual(_classify_uv_probe(1, "unexpected error"), "fail")


def _cli_main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description="Issue #2 atomic edit-to-apply latency benchmark")
    parser.add_argument(
        "--benchmark-report",
        action="store_true",
        help="Run N hermetic measurements and print deterministic JSON phase timings to stdout.",
    )
    parser.add_argument(
        "--runs",
        type=int,
        default=3,
        help="Number of independent benchmark runs (default: 3).",
    )
    args, remaining = parser.parse_known_args(argv)
    if args.benchmark_report:
        if remaining:
            parser.error(f"unrecognized arguments with --benchmark-report: {' '.join(remaining)}")
        try:
            report = run_benchmark(runs=args.runs)
        except CompilerBackendUnavailableError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        print(json.dumps(report, indent=2, sort_keys=True))
        return 0
    unittest.main(argv=[sys.argv[0], *remaining])
    return 0


if __name__ == "__main__":
    raise SystemExit(_cli_main(sys.argv[1:]))
