"""End-to-end tests for the trusted `verify_patch` handoff into Job B' / Job B (issue #205, `V1`-`V4` / `E6`).

A synthesized or repaired release is declared to the pipeline by the TRUSTED caller (`VerifyPatchPolicy`).
Nothing is mocked around the verifier or the pipeline: the sites are real two-host fixtures compiled by the real
compiler (`compile_fleet_job_a`), the baseline is a real TUF-signed previous release produced by this
repository's own Job B' / Job B, `V1`-`V4` run for real under `run_trusted_verify_patch` (ledger-owned retry
counter, signed receipt), and Job B' / Job B then consume that receipt.

Needs the compiler's third-party dependencies (`rfc8785`, `jsonschema`, `pyyaml`) and `pytest` (for the shared
site fixtures of `compiler/tests/test_verify_patch.py`).  They are probed with `importlib.util.find_spec` BEFORE
`sys.path` is touched, and ONLY their absence skips this module (the stdlib-only `python3 -I -S` release job);
an internal import error is a real failure, never a skip.  `compiler/tests/test_issue205_release_handoff_e2e.py`
re-exports it into the compiler's pytest run, where a skip is turned into a failure.
"""

from __future__ import annotations

import contextlib
import copy
import datetime
import importlib.util
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

REPO = Path(__file__).resolve().parent.parent.parent
_THIRD_PARTY = ("rfc8785", "yaml", "jsonschema", "pytest")
_MISSING = [m for m in _THIRD_PARTY if importlib.util.find_spec(m) is None]  # before sys.path is modified
if _MISSING:  # pragma: no cover - stdlib-only job
    raise unittest.SkipTest(f"third-party dependencies unavailable: {', '.join(_MISSING)}")

sys.path.insert(0, str(REPO / "compiler"))
sys.path.insert(0, str(REPO / "compiler" / "tests"))

from tendcf import verify_patch as vp  # noqa: E402  (an ImportError here is a failure, not a skip)
from tendcf.release_job_a import compile_fleet_job_a  # noqa: E402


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


_TUF = _load("_i205_tuf", REPO / "tools" / "tuf_release.py")
_RP = _load("_i205_rp", REPO / "tools" / "release_pipeline.py")
_SIGNER = _load("_i205_signer", REPO / "tests" / "approval" / "_ed25519_test_signer.py")
_FX = _load("_i205_vp_fixtures", REPO / "compiler" / "tests" / "test_verify_patch.py")

NOW = datetime.datetime(2026, 12, 13, 16, 0, 0, tzinfo=datetime.timezone.utc)
SITE_REPO = _FX.SITE_REPO
TENDCF_URL = "https://github.com/frdminc/tendcf"
BASE_COMMIT = "1" * 40
HEAD1 = "2" * 40  # release 1 (human-authored baseline)
MERGE1 = "3" * 40
HEAD2 = "4" * 40  # release 2 (synthesized / repaired candidate)
MERGE2 = "5" * 40

OPENSSL_ENV = {"PATH": os.environ.get("PATH", "/usr/bin:/bin")}


def _empty_oracle(side: str, goals: Any) -> Any:
    return None  # an oracle that evaluated nothing


vp.register_oracle("keepalive-oracle-v1", _FX.keepalive_oracle)
vp.register_oracle("empty-oracle-v1", _empty_oracle)


def _mk_signer(tag: int) -> tuple[Any, str]:
    seed = bytes([tag]) * 32
    pub = _SIGNER.public_key_from_seed(seed)
    kid = "ed25519:" + pub.hex()
    return _TUF.CallbackSigner(kid, lambda msg, s=seed: _SIGNER.sign(s, msg)), kid


def _sign_doc(doc: dict[str, Any], signer_obj: Any) -> bytes:
    body = {k: v for k, v in doc.items() if k != "signature"}
    body["signer"] = signer_obj.keyid
    body["sig_alg"] = "ed25519"
    body["signature"] = signer_obj.sign(_TUF.jcs_bytes(body))
    return _TUF.jcs_bytes(body)


def _git(repo: Path, *args: str) -> str:
    env = {
        **OPENSSL_ENV,
        "GIT_AUTHOR_NAME": "tendcf-test",
        "GIT_AUTHOR_EMAIL": "test@example.invalid",
        "GIT_COMMITTER_NAME": "tendcf-test",
        "GIT_COMMITTER_EMAIL": "test@example.invalid",
        "GIT_AUTHOR_DATE": "2026-12-02T12:00:00Z",
        "GIT_COMMITTER_DATE": "2026-12-02T12:00:00Z",
        "GIT_CONFIG_GLOBAL": "/dev/null",
        "GIT_CONFIG_SYSTEM": "/dev/null",
    }
    res = subprocess.run(["git", "-C", os.fspath(repo), *args], capture_output=True, text=True, env=env, check=True)
    return res.stdout.strip()


def _init_tendcf_mirror(repo: Path) -> tuple[str, str]:
    repo.mkdir(parents=True, exist_ok=True)
    _git(repo, "init", "-b", "master")
    (repo / "README.md").write_text("tendcf issue 205 test mirror\n", encoding="utf-8")
    _git(repo, "add", "README.md")
    _git(repo, "commit", "-m", "init")
    rev = _git(repo, "rev-parse", "HEAD")
    tree = _git(repo, "rev-parse", "HEAD^{tree}")
    _git(repo, "remote", "add", "origin", TENDCF_URL)
    _git(repo, "update-ref", "refs/remotes/origin/master", rev)
    return rev, tree


class _World:
    """Shared, expensive fixtures: keys, trust roots, mirror, snapshot, and a signed release 1 (the baseline)."""

    def __init__(self, root: Path) -> None:
        self.root = root
        self.root_s1, self.root_k1 = _mk_signer(0x11)
        self.root_s2, self.root_k2 = _mk_signer(0x12)
        self.tgt_s, self.tgt_k = _mk_signer(0x21)
        self.snap_s, self.snap_k = _mk_signer(0x22)
        self.ts_s, self.ts_k = _mk_signer(0x23)
        self.att_s, self.att_k = _mk_signer(0x31)  # Job B' approval signer
        self.ver_s, self.ver_k = _mk_signer(0x32)  # trusted verify_patch runner
        self.cer_s, self.cer_k = _mk_signer(0x41)  # human preview approver
        self.prop_s, self.prop_k = _mk_signer(0x51)  # the proposer (agent that synthesized the change)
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
        self.base_tr_doc = {
            "schema_version": 1,
            "tendcf": {"url": TENDCF_URL, "branches": ["master"]},
            "external_import": {"without_ai": "require-human-ack"},
            "ceremony_keys": [self.cer_k],
            "attestation_keys": [self.att_k, self.ver_k],
        }
        self.tr_path = self.write("site-trust-root.json", _TUF.jcs_bytes(self.base_tr_doc))
        self.tuf_root_path = self.write("tuf-root.json", self.tuf_root_bytes)
        self.rev, self.tree = _init_tendcf_mirror(root / "tendcf-git")
        self.pins = {"tendcf": root / "tendcf-git"}
        self.plugins = root / "plugins.toml"
        self.plugins.write_text(
            'schema_version = 1\n[[plugins]]\nname = "yaml"\nkind = "frontend"\nsource = "in-tree"\n', encoding="utf-8"
        )
        # Pinned baseline snapshot of the verifier's own authority (schemas, plugins, policy, tools).
        snap = root / "baseline-snapshot"
        for sub in ("schema", "plugins", "policy"):
            shutil.copytree(REPO / sub, snap / sub, ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
        (snap / "tools").mkdir()
        for name in ("approval_enforce.py", "v11_contract.py", "projector.py"):
            shutil.copy2(REPO / "tools" / name, snap / "tools" / name)
        self.snapshot = snap
        self.snapshot_sha = vp._snapshot_digest(snap)
        self._counter = 0

        # Release 1: an ordinary human-authored release from the base site (no verify_patch policy at all).
        self.base_site = self.site("base", _FX.services_yml(alpha_keep=False))
        self.rel1, self.hwm1 = self.human_release_1(self.base_site, "rel1", head=HEAD1, merge=MERGE1)

    # ---- helpers
    def write(self, name: str, data: bytes) -> Path:
        p = self.root / name
        p.write_bytes(data)
        return p

    def site(self, name: str, services: str, advisors: dict[str, str] | None = None, *, slug_a: str | None = None) -> "_Site":
        d = self.root / "sites" / name
        pin = vp._sha(vp._build_deterministic_policy_tar_bytes(REPO / "policy"))  # the pipeline pins the real policy tar
        trust = json.loads((REPO / "compiler" / "examples" / "site" / "device-trust.json").read_text(encoding="utf-8"))
        trust["entries"]["policy-tree"]["tree"]["sha256"] = pin
        for key, role in (advisors or {}).items():  # Schema v11 device-trust `advisor-key` enrollments
            trust["entries"]["advisor-key"][key] = {"role": role, "state": "present"}
        _FX.write_site(d / "site", services, trust_a=trust, slug_a=slug_a)
        (d / "site" / "host-b-trust.json").write_text(json.dumps(trust), encoding="utf-8")
        lock = _TUF.jcs_bytes(
            {
                "schema_version": 1,
                "inputs": {"tendcf": {"type": "git", "url": TENDCF_URL, "ref": "master", "rev": self.rev, "tree": self.tree}},
            }
        )
        (d / "site" / "site.lock").write_bytes(lock)
        tree = _FX.git_tree(d / "site", d)
        return _Site(d / "site", d, tree, lock)

    def job_a(self, site: "_Site", name: str, *, head: str, run_id: str) -> "_JobA":
        saved = os.environ.pop("TENDCF_DIR", None)
        try:
            out = site.work / f"ja-{name}"
            returned = compile_fleet_job_a(
                site_dir=site.dir,
                fleet_manifest_path=site.dir / "fleet.yml",
                site_lock_path=site.dir / "site.lock",
                output_dir=out,
                site_repo=SITE_REPO,
                head_commit=head,
                head_tree=site.tree,
                job_a_run_id=run_id,
            )
        finally:
            if saved is not None:
                os.environ["TENDCF_DIR"] = saved
        manifest = out / "job-a-manifest.json"
        return _JobA(site, out, manifest, vp._sha(manifest.read_bytes()), run_id, head, vp._sha(vp.rfc8785.dumps(returned)))

    def human_release_1(self, site: "_Site", name: str, *, head: str, merge: str) -> tuple[Path, Any]:
        ja = self.job_a(site, name, head=head, run_id=f"gha-ja-{name}")
        bs = self.write(
            f"bs-{name}.json",
            _sign_doc(
                {
                    "schema_version": 1,
                    "attestation_kind": "job-b-prime-first-release-bootstrap",
                    "site_repo": SITE_REPO,
                    "head_commit": head,
                    "job_b_prime_run_id": f"gha-bp-{name}",
                    "tendcf_url": TENDCF_URL,
                    "tendcf_branch": "master",
                    "resolved_tendcf_rev": self.rev,
                    "resolved_tendcf_tree": self.tree,
                    "resolved_at": _TUF.format_utc_timestamp(NOW - datetime.timedelta(minutes=2)),
                },
                self.att_s,
            ),
        )
        out = self.root / f"jbp-{name}"
        eval1, _ = _RP.run_job_b_prime(
            site_repo=SITE_REPO,
            base_commit=BASE_COMMIT,
            head_commit=head,
            head_tree=site.tree,
            job_b_prime_run_id=f"gha-bp-{name}",
            expected_job_a_run_id=ja.run_id,
            expected_bootstrap_run_id=f"gha-bp-{name}",
            gate_tools_tendcf_rev=self.rev,
            base_trust_root_path=self.tr_path,
            trusted_tuf_root_path=self.tuf_root_path,
            site_lock_path=site.dir / "site.lock",
            manifest_path=ja.manifest,
            artifacts_dir=ja.out,
            output_dir=out,
            attestation_signer=self.att_s,
            previous_release_version=0,
            first_release_bootstrap_path=bs,
            plugins_toml_path=self.plugins,
            pin_repos=self.pins,
            now=NOW,
        )
        hr = self.human_review(name, head, site.tree, ja.run_id, f"gha-bp-{name}", eval1.preview_sha256)
        rel = self.root / f"rel-{name}"
        ver = _RP.run_job_b(
            site_repo=SITE_REPO,
            approved_head_commit=head,
            merge_commit=merge,
            merged_tree=site.tree,
            gate_tools_tendcf_rev=self.rev,
            base_trust_root_path=self.tr_path,
            trusted_tuf_root_path=self.tuf_root_path,
            site_lock_path=site.dir / "site.lock",
            manifest_path=ja.manifest,
            artifacts_dir=ja.out,
            output_release_dir=rel,
            targets_signers=(self.tgt_s,),
            snapshot_signers=(self.snap_s,),
            timestamp_signers=(self.ts_s,),
            expected_base_commit=BASE_COMMIT,
            expected_job_a_run_id=ja.run_id,
            expected_job_b_prime_run_id=f"gha-bp-{name}",
            expected_bootstrap_run_id=f"gha-bp-{name}",
            approval_path=out / "job-b-prime-approval.json",
            human_review_path=hr,
            previous_release_version=0,
            first_release_bootstrap_path=bs,
            plugins_toml_path=self.plugins,
            pin_repos=self.pins,
            now=NOW,
        )
        return rel, ver.next_high_water_mark

    def human_review(self, name: str, head: str, tree: str, ja_run: str, bp_run: str, preview: str, *, signer: Any = None) -> Path:
        return self.write(
            f"hr-{name}.json",
            _sign_doc(
                {
                    "schema_version": 1,
                    "attestation_kind": "human-preview-approval",
                    "site_repo": SITE_REPO,
                    "head_commit": head,
                    "head_tree": tree,
                    "job_a_run_id": ja_run,
                    "job_b_prime_run_id": bp_run,
                    "preview_sha256": preview,
                    "approved_at": _TUF.format_utc_timestamp(NOW - datetime.timedelta(minutes=1)),
                    "expires_at": _TUF.format_utc_timestamp(NOW + datetime.timedelta(hours=12)),
                },
                signer or self.cer_s,
            ),
        )

    def previous_baseline(self, rel: Path, hwm: Any, version: int = 1) -> tuple[dict[str, dict[str, str]], str]:
        base = _RP.load_authenticated_previous_release(
            rel,
            trusted_tuf_root_bytes=self.tuf_root_bytes,
            previous_release_version=version,
            previous_hwm=hwm,
            now=NOW,
        )
        return _RP.derive_verify_patch_baseline(base.verified_release)

    def custody(
        self,
        cand: "_JobA",
        *,
        base: "_Site",
        rel: Path,
        hwm: Any,
        previous_release_version: int = 1,
        oracle_id: str = "keepalive-oracle-v1",
        approved: tuple[Any, ...] = (_FX.FIX_ALPHA,),
        proposers: tuple[str, ...] | None = None,
        **over: Any,
    ) -> Any:
        goals, base_tree = self.previous_baseline(rel, hwm)
        args: dict[str, Any] = {
            "site_repo": SITE_REPO,
            "head_commit": cand.head,
            "head_tree": cand.site.tree,
            "job_a_run_id": cand.run_id,
            "site_lock_sha256": _TUF.sha256_prefixed(cand.site.lock),
            "previous_release_version": previous_release_version,
            "baseline_tendcf_snapshot": self.snapshot,
            "expected_baseline_snapshot_sha256": self.snapshot_sha,
            "base_site_dir": base.dir,
            "candidate_site_dir": cand.site.dir,
            "target": _FX.TARGET,
            "oracle_id": oracle_id,
            "approved_coordinates": approved,
            "approved_baseline_goals": goals,
            "approved_baseline_head_tree": base_tree,
            "job_a_manifest_path": cand.manifest,
            "job_b_handoff_manifest_sha256": cand.handoff,
            "proposer_key_ids": proposers or (self.prop_k,),
            "approved_source_changes": ("services.yml",),
            "fallback_home_dirs": {"djbclark": _FX.HOME_A},
        }
        args.update(over)
        return vp.TrustedVerifyPatchCustody(**args)

    def ledger(self, name: str) -> Path:
        d = self.root / f"ledger-{name}"
        d.mkdir(mode=0o700)
        os.chmod(d, 0o700)
        path = d / "attempts.json"
        vp.VerifyAttemptLedger(path).initialize()  # explicit first enrollment; a missing ledger is never an empty one
        return path


class _Site:
    def __init__(self, dir: Path, work: Path, tree: str, lock: bytes) -> None:
        self.dir, self.work, self.tree, self.lock = dir, work, tree, lock


class _JobA:
    def __init__(self, site: _Site, out: Path, manifest: Path, handoff: str, run_id: str, head: str, returned: str) -> None:
        self.site, self.out, self.manifest, self.handoff, self.run_id, self.head, self.returned = (
            site,
            out,
            manifest,
            handoff,
            run_id,
            head,
            returned,
        )


class VerifyPatchHandoffTests(unittest.TestCase):
    world: _World
    _tmp: tempfile.TemporaryDirectory[str]
    _n = 0

    @classmethod
    def setUpClass(cls) -> None:
        cls._tmp = tempfile.TemporaryDirectory(prefix="i205-")
        os.chmod(cls._tmp.name, 0o700)
        cls.world = _World(Path(cls._tmp.name))
        cls.cand_site = cls.world.site("cand", _FX.services_yml(alpha_keep=True))
        cls.cand = cls.world.job_a(cls.cand_site, "cand", head=HEAD2, run_id="gha-ja-cand")

    @classmethod
    def tearDownClass(cls) -> None:
        cls._tmp.cleanup()

    def setUp(self) -> None:
        type(self)._n += 1
        self.tag = f"t{self._n}"

    # ---- flow helpers
    def issue(self, *, cand: _JobA | None = None, ledger: Path | None = None, signer: Any = None, **kw: Any) -> tuple[Any, Path]:
        w = self.world
        cand = cand or self.cand
        ledger = ledger or w.ledger(self.tag)
        custody = w.custody(cand, base=w.base_site, rel=w.rel1, hwm=w.hwm1, **kw)
        out = vp.run_trusted_verify_patch(custody, ledger_path=ledger, signer=signer or w.ver_s, now=NOW)
        return (out, custody), ledger

    def policy(self, out: Any, custody: Any, ledger: Path, *, proposers: tuple[str, ...] | None = None, name: str | None = None) -> Any:
        assert out.receipt is not None, out.result.to_dict()
        path = self.world.write(f"receipt-{name or self.tag}.json", out.receipt)
        return _RP.VerifyPatchPolicy(
            receipt_path=path,
            ledger_path=ledger,
            expected_custody_sha256=custody.commitment_sha256(),
            proposer_key_ids=proposers or custody.proposer_key_ids,
        )

    def b_prime(
        self,
        policy: Any,
        *,
        cand: _JobA | None = None,
        tr_path: Path | None = None,
        signer: Any = None,
        tag: str = "",
        origin: str | None = None,
        now_fn: Any = None,
        prev: Any = None,
        attestation: Path | None = None,
        require_attestation: bool = False,
        no_origin_flag: bool = False,
        fixed_now: Any = NOW,
    ) -> tuple[Any, Path]:
        w = self.world
        cand = cand or self.cand
        prev_rel, prev_hwm, prev_site = prev or (w.rel1, w.hwm1, w.base_site)
        if origin is None:
            origin = "generated" if policy is not None else "human"
        if no_origin_flag:
            origin = None  # the caller passes no origin of its own: only the attestation (if any) decides
        out_dir = w.root / f"jbp-{self.tag}{tag}"
        eval_res, _ = _RP.run_job_b_prime(
            site_repo=SITE_REPO,
            base_commit=MERGE1,
            head_commit=cand.head,
            head_tree=cand.site.tree,
            job_b_prime_run_id=f"gha-bp-{self.tag}{tag}",
            expected_job_a_run_id=cand.run_id,
            gate_tools_tendcf_rev=w.rev,
            base_trust_root_path=tr_path or w.tr_path,
            trusted_tuf_root_path=w.tuf_root_path,
            site_lock_path=cand.site.dir / "site.lock",
            previous_site_lock_path=prev_site.dir / "site.lock",
            manifest_path=cand.manifest,
            artifacts_dir=cand.out,
            output_dir=out_dir,
            attestation_signer=signer or w.att_s,
            previous_release_version=1,
            previous_release_dir=prev_rel,
            previous_hwm=prev_hwm,
            plugins_toml_path=w.plugins,
            previous_plugins_toml_path=w.plugins,
            pin_repos=w.pins,
            verify_patch_policy=policy,
            change_origin=origin,
            origin_attestation_path=attestation,
            require_origin_attestation=require_attestation,
            now_fn=now_fn,
            now=fixed_now,
        )
        return eval_res, out_dir

    def job_b(
        self,
        policy: Any,
        eval_res: Any,
        bprime_dir: Path,
        *,
        cand: _JobA | None = None,
        human_signer: Any = None,
        targets_signers: Any = None,
        tr_path: Path | None = None,
        tag: str = "",
        break_glass: bool = False,
        origin: str | None = None,
        now_fn: Any = None,
        prev: Any = None,
        attestation: Path | None = None,
        require_attestation: bool = False,
        no_origin_flag: bool = False,
        approval: Path | None = None,
        fixed_now: Any = NOW,
    ) -> tuple[Any, Path]:
        w = self.world
        cand = cand or self.cand
        prev_rel, prev_hwm, prev_site = prev or (w.rel1, w.hwm1, w.base_site)
        if origin is None:
            origin = "generated" if policy is not None else "human"
        if no_origin_flag:
            origin = None
        hr = w.human_review(
            f"{self.tag}{tag}", cand.head, cand.site.tree, cand.run_id, f"gha-bp-{self.tag}{tag}", eval_res.preview_sha256, signer=human_signer
        )
        rel = w.root / f"rel-{self.tag}{tag}"
        ver = _RP.run_job_b(
            site_repo=SITE_REPO,
            approved_head_commit=cand.head,
            merge_commit=MERGE2,
            merged_tree=cand.site.tree,
            gate_tools_tendcf_rev=w.rev,
            base_trust_root_path=tr_path or w.tr_path,
            trusted_tuf_root_path=w.tuf_root_path,
            site_lock_path=cand.site.dir / "site.lock",
            previous_site_lock_path=prev_site.dir / "site.lock",
            manifest_path=cand.manifest,
            artifacts_dir=cand.out,
            output_release_dir=rel,
            targets_signers=targets_signers or (w.tgt_s,),
            snapshot_signers=(w.snap_s,),
            timestamp_signers=(w.ts_s,),
            expected_base_commit=MERGE1,
            expected_job_a_run_id=cand.run_id,
            expected_job_b_prime_run_id=f"gha-bp-{self.tag}{tag}",
            approval_path=approval or bprime_dir / "job-b-prime-approval.json",
            human_review_path=hr,
            previous_release_version=1,
            previous_release_dir=prev_rel,
            previous_hwm=prev_hwm,
            plugins_toml_path=w.plugins,
            previous_plugins_toml_path=w.plugins,
            pin_repos=w.pins,
            verify_patch_policy=policy,
            break_glass=break_glass,
            change_origin=origin,
            origin_attestation_path=attestation,
            require_origin_attestation=require_attestation,
            now_fn=now_fn,
            now=fixed_now,
        )
        return ver, rel

    def assert_nothing_signed(self, rel: Path) -> None:
        self.assertFalse(rel.exists() and any(rel.rglob("*")), f"signed release material written under {rel}")

    def assert_no_approval(self, out_dir: Path) -> None:
        self.assertFalse((out_dir / "job-b-prime-approval.json").exists())

    def refused_at_b_prime(self, policy: Any, pattern: str, **kw: Any) -> None:
        with self.assertRaisesRegex(_RP.ReleasePipelineError, pattern):
            self.b_prime(policy, **kw)
        self.assert_no_approval(self.world.root / f"jbp-{self.tag}{kw.get('tag', '')}")

    def passing_bprime(self, *, proposers: tuple[str, ...] | None = None) -> tuple[Any, Any, Path, Any, Path]:
        (out, custody), ledger = self.issue(proposers=proposers)
        self.assertEqual(out.result.verdict, vp.Verdict.VERIFIED, out.result.to_dict())
        policy = self.policy(out, custody, ledger)
        eval_res, bdir = self.b_prime(policy)
        return out, policy, bdir, eval_res, ledger

    # ================================================================= positive
    def test_clean_synthesized_release_flows_job_b_prime_human_preview_job_b(self) -> None:
        out, policy, bdir, eval_res, ledger = self.passing_bprime()
        self.assertEqual(out.result.attempt, 0)
        self.assertTrue((bdir / "verify-patch-receipt.json").is_file())
        approval = json.loads((bdir / "job-b-prime-approval.json").read_bytes())
        self.assertEqual(approval["verify_patch_receipt_sha256"], out.receipt_sha256)
        self.assertEqual(approval["change_origin"], "generated")
        self.assertEqual(approval["verify_patch_proposer_key_ids"], [self.world.prop_k])
        receipt = json.loads(out.receipt)
        # one key space: slug AND the goal's own Ed25519 host key (a slug is never a host key)
        for slug in ("host-a", "host-b"):
            for side in ("baseline_goals", "candidate_goals"):
                ident = receipt[side][slug]
                self.assertEqual(set(ident), {"host_key", "sha256"})
                self.assertRegex(ident["host_key"], r"^ed25519:[0-9a-f]{64}$")
                self.assertNotEqual(ident["host_key"], slug)
            self.assertEqual(receipt["baseline_goals"][slug]["host_key"], receipt["candidate_goals"][slug]["host_key"])
        self.assertNotEqual(receipt["candidate_goals"]["host-a"]["host_key"], receipt["candidate_goals"]["host-b"]["host_key"])
        ver, rel = self.job_b(policy, eval_res, bdir)
        self.assertEqual(ver.targets.version, 2)
        self.assertTrue((rel / "targets" / "host-a.goal.json").is_file())
        # the signed release is the very Job A output the verifier bound
        self.assertEqual(
            _TUF.sha256_prefixed((rel / "targets" / "host-a.goal.json").read_bytes()),
            out.result.digests["candidate_goal_sha256_by_slug"]["host-a"],
        )

    def test_retry_within_budget_still_signs(self) -> None:
        w = self.world
        ledger = w.ledger(self.tag)
        bad_site = w.site(f"bad-{self.tag}", _FX.services_yml(alpha_keep=False))  # does not fix the defect
        bad = w.job_a(bad_site, f"bad-{self.tag}", head=HEAD2, run_id=f"gha-ja-bad-{self.tag}")
        for expected_attempt in (0, 1):
            (out, _), _ = self.issue(cand=bad, ledger=ledger)
            self.assertEqual(out.result.verdict, vp.Verdict.FAILED)
            self.assertEqual(out.result.attempt, expected_attempt)
        (good, custody), _ = self.issue(ledger=ledger)
        self.assertEqual(good.result.verdict, vp.Verdict.VERIFIED, good.result.to_dict())
        self.assertEqual(good.result.attempt, 2)  # the last permitted attempt (<= 2 retries)
        policy = self.policy(good, custody, ledger)
        eval_res, bdir = self.b_prime(policy)
        ver, _ = self.job_b(policy, eval_res, bdir)
        self.assertEqual(ver.targets.version, 2)

    def test_ordinary_human_authored_release_is_unchanged_without_a_policy(self) -> None:
        # Release 1 in the shared world was built with no policy; a policy-free release 2 also signs.
        eval_res, bdir = self.b_prime(None)
        self.assertNotIn("verify_patch_receipt_sha256", json.loads((bdir / "job-b-prime-approval.json").read_bytes()))
        ver, _ = self.job_b(None, eval_res, bdir)
        self.assertEqual(ver.targets.version, 2)

    # ================================================================= (1) missing / INCONCLUSIVE / FAILED evidence
    def test_missing_receipt_file_is_refused(self) -> None:
        policy = _RP.VerifyPatchPolicy(
            receipt_path=self.world.root / "no-such-receipt.json",
            ledger_path=self.world.ledger(self.tag),
            expected_custody_sha256="sha256:" + "0" * 64,
            proposer_key_ids=(self.world.prop_k,),
        )
        self.refused_at_b_prime(policy, "lacks verify_patch evidence")

    def test_inconclusive_verdict_never_passes(self) -> None:
        (out, custody), ledger = self.issue(oracle_id="empty-oracle-v1")
        self.assertEqual(out.result.verdict, vp.Verdict.INCONCLUSIVE)
        policy = self.policy(out, custody, ledger)  # a genuinely signed, recorded INCONCLUSIVE receipt
        self.refused_at_b_prime(policy, "not 'VERIFIED'")

    def test_failed_verdict_never_passes(self) -> None:
        w = self.world
        bad_site = w.site(f"bad-{self.tag}", _FX.services_yml(alpha_keep=False))
        bad = w.job_a(bad_site, f"bad-{self.tag}", head=HEAD2, run_id=f"gha-ja-bad-{self.tag}")
        (out, custody), ledger = self.issue(cand=bad)
        self.assertEqual(out.result.verdict, vp.Verdict.FAILED)
        self.refused_at_b_prime(self.policy(out, custody, ledger), "not 'VERIFIED'", cand=bad)

    def test_unsigned_or_unenrolled_receipt_is_refused(self) -> None:
        stranger, _ = _mk_signer(0x77)
        (out, custody), ledger = self.issue(signer=stranger)
        self.assertEqual(out.result.verdict, vp.Verdict.VERIFIED)
        self.refused_at_b_prime(self.policy(out, custody, ledger), "not enrolled in protected-base trust root")

    def test_receipt_bytes_altered_after_signing_are_refused(self) -> None:
        (out, custody), ledger = self.issue()
        doc = json.loads(out.receipt)
        doc["gates"]["V2"] = "VERIFIED"  # same value; flip something that changes the bytes
        doc["attempt"] = 1
        forged = _TUF.jcs_bytes(doc)  # signature no longer matches
        path = self.world.write(f"receipt-forged-{self.tag}.json", forged)
        policy = _RP.VerifyPatchPolicy(path, ledger, custody.commitment_sha256(), (self.world.prop_k,))
        self.refused_at_b_prime(policy, "cryptographic Ed25519 verification failed")

    # ================================================================= (2) stale / mismatched authenticated baseline (E6)
    def test_receipt_for_a_different_previous_release_version_is_stale(self) -> None:
        (out, custody), ledger = self.issue(previous_release_version=2)  # verifier was told the baseline is v2
        self.assertEqual(out.result.verdict, vp.Verdict.VERIFIED)
        self.refused_at_b_prime(self.policy(out, custody, ledger), "previous_release_version does not match")

    def test_receipt_verified_against_a_different_baseline_than_the_authenticated_release_is_stale(self) -> None:
        w = self.world
        alt_site = w.site(f"alt-{self.tag}", _FX.services_yml(alpha_keep=False, gamma_keep=False))
        alt_rel, alt_hwm = w.human_release_1(alt_site, f"alt-{self.tag}", head=HEAD1, merge=MERGE1)
        alt_cand_site = w.site(f"altc-{self.tag}", _FX.services_yml(alpha_keep=True, gamma_keep=False))
        alt_cand = w.job_a(alt_cand_site, f"altc-{self.tag}", head=HEAD2, run_id=f"gha-ja-altc-{self.tag}")
        ledger = w.ledger(self.tag)
        custody = w.custody(alt_cand, base=alt_site, rel=alt_rel, hwm=alt_hwm)  # verified against ANOTHER release 1
        out = vp.run_trusted_verify_patch(custody, ledger_path=ledger, signer=w.ver_s, now=NOW)
        self.assertEqual(out.result.verdict, vp.Verdict.VERIFIED, out.result.to_dict())
        # ... but the pipeline's authenticated previous release is the shared world's release 1.
        policy = self.policy(out, custody, ledger)
        with self.assertRaises(_RP.ReleasePipelineError) as cm:
            self.b_prime(policy, cand=alt_cand)
        self.assertRegex(str(cm.exception), "baseline does not match the authenticated previous release|receipt .* mismatch")

    def test_proposer_cannot_supply_a_baseline_to_the_custody_gate(self) -> None:
        # E6: baseline digests come from the authenticated release; a forged map fails V4 inside the verifier.
        goals, tree = self.world.previous_baseline(self.world.rel1, self.world.hwm1)
        forged = dict(goals, **{"host-a": dict(goals["host-a"], sha256="sha256:" + "ab" * 32)})
        (out, _), _ = self.issue(approved_baseline_goals=forged)
        self.assertEqual(out.result.verdict, vp.Verdict.FAILED)
        self.assertIn("E_V4_BASELINE_DIGEST_MISMATCH", {d.code for d in out.result.diagnostics})

    def test_custody_commitment_binds_the_trusted_callers_own_inputs(self) -> None:
        (out, custody), ledger = self.issue()
        policy = self.policy(out, custody, ledger)
        wrong = _RP.VerifyPatchPolicy(policy.receipt_path, ledger, "sha256:" + "9" * 64, policy.proposer_key_ids)
        self.refused_at_b_prime(wrong, "custody_sha256 mismatch")

    def _resigned(self, mutate: Any, pattern: str) -> None:
        """A receipt the verifier key genuinely signed, but whose body differs from what THIS pipeline recomputes."""
        w = self.world
        (out, custody), ledger = self.issue()
        doc = json.loads(out.receipt)
        doc.pop("signature")
        mutate(doc)
        path = w.write(f"receipt-mut-{self.tag}.json", _sign_doc(doc, w.ver_s))
        policy = _RP.VerifyPatchPolicy(path, ledger, custody.commitment_sha256(), (w.prop_k,))
        self.refused_at_b_prime(policy, pattern)

    def test_receipt_with_any_gate_not_verified_is_refused(self) -> None:
        self._resigned(lambda d: d["gates"].__setitem__("V3", "INCONCLUSIVE"), "does not show V1-V4 all VERIFIED")

    def test_receipt_with_a_missing_gate_is_refused(self) -> None:
        self._resigned(lambda d: d["gates"].pop("V4"), "does not show V1-V4 all VERIFIED")

    def test_receipt_baseline_goal_digest_must_equal_the_authenticated_release(self) -> None:
        def mut(d: dict[str, Any]) -> None:
            d["baseline_goals"]["host-a"]["sha256"] = "sha256:" + "cd" * 32

        self._resigned(mut, "baseline does not match the authenticated previous release")

    def test_receipt_baseline_source_tree_must_equal_the_authenticated_release(self) -> None:
        self._resigned(lambda d: d.__setitem__("baseline_head_tree", "f" * 40), "baseline does not match the authenticated previous release")

    def test_receipt_candidate_goal_digests_must_equal_the_artifacts_being_signed(self) -> None:
        def mut(d: dict[str, Any]) -> None:
            d["candidate_goals"]["host-b"]["sha256"] = "sha256:" + "ef" * 32

        self._resigned(mut, "candidate Goal-Files .* differ")

    def test_receipt_for_a_different_release_identity_is_refused(self) -> None:
        for field, value in (("head_commit", "9" * 40), ("head_tree", "8" * 40), ("job_a_run_id", "gha-other"), ("site_repo", "https://example.invalid/x")):
            with self.subTest(field=field):
                self.tag += "x"
                self._resigned(lambda d, f=field, v=value: d.__setitem__(f, v), "does not carry to this release")

    # ================================================================= (3) handoff artifact digest
    def test_swapped_job_a_artifacts_after_verification_are_refused(self) -> None:
        w = self.world
        (out, custody), ledger = self.issue()
        other_site = w.site(f"other-{self.tag}", _FX.services_yml(alpha_keep=True, beta_keep=False))
        other = w.job_a(other_site, f"other-{self.tag}", head=HEAD2, run_id=self.cand.run_id)  # same run id, other bytes
        self.refused_at_b_prime(self.policy(out, custody, ledger), "does not carry to this release", cand=other)

    def test_goal_file_tampered_after_verification_is_refused(self) -> None:
        w = self.world
        (out, custody), ledger = self.issue()
        policy = self.policy(out, custody, ledger)
        # re-issue a manifest that blesses edited goal bytes, as an attacker with write access to Job A output would
        work = w.root / f"tamper-{self.tag}"
        shutil.copytree(self.cand.out, work)
        goal = work / "targets" / "host-b.goal.json"
        doc = json.loads(goal.read_bytes())
        doc["domains"]["supervision"]["entries"]["service"][_FX.BETA]["unit"]["launchd"]["keep_alive"] = False
        goal.write_bytes(_TUF.jcs_bytes(doc))
        man = json.loads((work / "job-a-manifest.json").read_bytes())
        man["artifacts"]["targets/host-b.goal.json"] = {
            "length": goal.stat().st_size,
            "sha256": _TUF.sha256_prefixed(goal.read_bytes()),
        }
        (work / "job-a-manifest.json").write_bytes(_TUF.jcs_bytes(man))
        tampered = _JobA(self.cand.site, work, work / "job-a-manifest.json", "", self.cand.run_id, self.cand.head, "")
        self.refused_at_b_prime(policy, "does not carry to this release", cand=tampered)

    def test_job_b_refuses_artifacts_that_changed_between_job_b_prime_and_job_b(self) -> None:
        w = self.world
        out, policy, bdir, eval_res, _ = self.passing_bprime()
        other_site = w.site(f"other-{self.tag}", _FX.services_yml(alpha_keep=True, beta_keep=False))
        other = w.job_a(other_site, f"other-{self.tag}", head=HEAD2, run_id=self.cand.run_id)
        with self.assertRaises(_RP.ReleasePipelineError):
            self.job_b(policy, eval_res, bdir, cand=other)
        self.assert_nothing_signed(w.root / f"rel-{self.tag}")

    # ================================================================= (4) retry counter
    def test_retry_budget_exhaustion_blocks_further_runs_and_never_yields_a_receipt(self) -> None:
        w = self.world
        ledger = w.ledger(self.tag)
        bad_site = w.site(f"bad-{self.tag}", _FX.services_yml(alpha_keep=False))
        bad = w.job_a(bad_site, f"bad-{self.tag}", head=HEAD2, run_id=f"gha-ja-bad-{self.tag}")
        for n in range(3):  # attempts 0, 1, 2 == the first try plus two retries
            (out, _), _ = self.issue(cand=bad, ledger=ledger)
            self.assertEqual((out.result.verdict, out.result.attempt), (vp.Verdict.FAILED, n))
        # the fourth run is refused before any work, even for a perfectly good candidate
        (out, custody), _ = self.issue(ledger=ledger)
        self.assertEqual(out.result.verdict, vp.Verdict.FAILED)
        self.assertEqual({d.code for d in out.result.diagnostics}, {"E_RETRY_BUDGET_EXCEEDED"})
        self.assertIsNone(out.receipt)
        # ... and no receipt means no signed release
        missing = _RP.VerifyPatchPolicy(w.root / "never-issued.json", ledger, custody.commitment_sha256(), (w.prop_k,))
        self.refused_at_b_prime(missing, "lacks verify_patch evidence")

    def test_proposer_supplied_attempt_count_is_never_trusted(self) -> None:
        w = self.world
        ledger = w.ledger(self.tag)
        bad_site = w.site(f"bad-{self.tag}", _FX.services_yml(alpha_keep=False))
        bad = w.job_a(bad_site, f"bad-{self.tag}", head=HEAD2, run_id=f"gha-ja-bad-{self.tag}")
        for _ in range(3):
            self.issue(cand=bad, ledger=ledger)
        custody = w.custody(self.cand, base=w.base_site, rel=w.rel1, hwm=w.hwm1)
        # the proposer claims "this is attempt 0" to reset the budget: refused, no work, no receipt
        out = vp.run_trusted_verify_patch(custody, ledger_path=ledger, signer=w.ver_s, claimed_attempt=0, now=NOW)
        self.assertEqual(out.result.verdict, vp.Verdict.FAILED)
        self.assertIsNone(out.receipt)
        # and a deleted/replaced ledger is not a way back to a usable receipt either: the pipeline reads the ledger
        (good_out, good_custody), good_ledger = self.issue(ledger=w.ledger(self.tag + "-fresh"))  # genuine attempt 0 receipt
        policy = self.policy(good_out, good_custody, good_ledger)
        os.unlink(good_ledger)
        self.refused_at_b_prime(policy, "attempt ledger unavailable")

    def test_forged_low_attempt_number_in_a_receipt_is_not_recorded_in_the_ledger(self) -> None:
        w = self.world
        ledger = w.ledger(self.tag)
        bad_site = w.site(f"bad-{self.tag}", _FX.services_yml(alpha_keep=False))
        bad = w.job_a(bad_site, f"bad-{self.tag}", head=HEAD2, run_id=f"gha-ja-bad-{self.tag}")
        for _ in range(2):
            self.issue(cand=bad, ledger=ledger)
        (out, custody), _ = self.issue(ledger=ledger)  # genuine attempt 2
        self.assertEqual((out.result.verdict, out.result.attempt), (vp.Verdict.VERIFIED, 2))
        doc = json.loads(out.receipt)
        doc["attempt"] = 0  # reset below the trusted counter, then re-sign (worst case: the signing key is abused)
        doc.pop("signature")
        forged = _sign_doc(doc, w.ver_s)
        path = w.write(f"receipt-reset-{self.tag}.json", forged)
        policy = _RP.VerifyPatchPolicy(path, ledger, custody.commitment_sha256(), (w.prop_k,))
        self.refused_at_b_prime(policy, "not recorded in the trusted attempt ledger")

    def test_receipt_beyond_the_retry_budget_is_refused_even_if_signed(self) -> None:
        w = self.world
        (out, custody), ledger = self.issue()
        doc = json.loads(out.receipt)
        doc["attempt"] = 3
        doc.pop("signature")
        path = w.write(f"receipt-over-{self.tag}.json", _sign_doc(doc, w.ver_s))
        policy = _RP.VerifyPatchPolicy(path, ledger, custody.commitment_sha256(), (w.prop_k,))
        self.refused_at_b_prime(policy, "outside the retry budget")

    def test_ledger_showing_an_overrun_chain_is_refused_even_with_a_recorded_receipt(self) -> None:
        (out, custody), ledger = self.issue()
        policy = self.policy(out, custody, ledger)
        doc = json.loads(ledger.read_bytes())
        for rec in doc["chains"].values():
            rec["attempts_started"] = 4  # more admitted runs than the budget (first try + 2 retries) allows
        ledger.write_bytes(_TUF.jcs_bytes(doc))
        os.chmod(ledger, 0o600)
        self.refused_at_b_prime(policy, "attempt ledger malformed")

    def test_ledger_replaced_by_another_users_or_world_writable_file_is_refused(self) -> None:
        (out, custody), ledger = self.issue()
        policy = self.policy(out, custody, ledger)
        os.chmod(ledger, 0o666)
        self.refused_at_b_prime(policy, "private regular file")

    def test_unwritable_ledger_directory_fails_closed_in_the_runner(self) -> None:
        w = self.world
        d = w.root / f"open-ledger-{self.tag}"
        d.mkdir()
        os.chmod(d, 0o777)
        custody = w.custody(self.cand, base=w.base_site, rel=w.rel1, hwm=w.hwm1)
        out = vp.run_trusted_verify_patch(custody, ledger_path=d / "attempts.json", signer=w.ver_s, now=NOW)
        self.assertEqual(out.result.verdict, vp.Verdict.INCONCLUSIVE)
        self.assertIsNone(out.receipt)

    # ================================================================= (5) self-approval / covered signers / downgrade
    def test_proposer_key_that_is_the_human_approver_is_refused_at_job_b_prime(self) -> None:
        w = self.world
        (out, custody), ledger = self.issue(proposers=(w.cer_k,))  # the proposer would approve its own preview
        policy = self.policy(out, custody, ledger)
        self.refused_at_b_prime(policy, "self-approval or covered-signer")

    def test_proposer_key_that_is_a_release_signer_is_refused_at_job_b(self) -> None:
        w = self.world
        # the proposer's key is not enrolled anywhere B' can see; Job B is handed its key as a TUF release signer
        out, policy, bdir, eval_res, _ = self.passing_bprime()
        with self.assertRaisesRegex(_RP.ReleasePipelineError, "self-approval or covered-signer"):
            self.job_b(policy, eval_res, bdir, targets_signers=(w.prop_s,))
        self.assert_nothing_signed(w.root / f"rel-{self.tag}")

    def test_proposer_key_in_a_tuf_root_role_is_refused_at_job_b_prime(self) -> None:
        w = self.world
        for i, key in enumerate((w.tgt_k, w.snap_k, w.ts_k, w.root_k1)):
            with self.subTest(key=key):
                self.tag = f"{self.tag}r{i}"
                (out, custody), ledger = self.issue(proposers=(key,))
                self.refused_at_b_prime(self.policy(out, custody, ledger), "TUF root role")

    def test_proposer_key_in_a_tuf_root_role_is_refused_by_the_gate_job_b_runs(self) -> None:
        w = self.world
        out, policy, bdir, eval_res, _ = self.passing_bprime()
        alt_root = _TUF.build_root_metadata(
            version=1,
            expires=NOW + datetime.timedelta(days=365),
            roles={
                "root": _TUF.TufRoleSpec(keyids=(w.root_k1, w.root_k2), threshold=2),
                "targets": _TUF.TufRoleSpec(keyids=(w.tgt_k,), threshold=1),
                "snapshot": _TUF.TufRoleSpec(keyids=(w.snap_k,), threshold=1),
                "timestamp": _TUF.TufRoleSpec(keyids=(w.ts_k, w.prop_k), threshold=1),  # the proposer holds a role here
            },
            signers=(w.root_s1, w.root_s2),
        )
        with self.assertRaisesRegex(_RP.ReleasePipelineError, "TUF root role"):
            self._gate(policy, eval_res, trusted_tuf_root_bytes=alt_root, approval_signer=w.att_k)

    def _gate(self, policy: Any, eval_res: Any, **over: Any) -> Any:
        w = self.world
        kw: dict[str, Any] = {
            "base_trust_root": w.base_tr_doc,
            "trusted_tuf_root_bytes": w.tuf_root_bytes,
            "site_repo": SITE_REPO,
            "head_commit": self.cand.head,
            "head_tree": self.cand.site.tree,
            "job_a_run_id": self.cand.run_id,
            "site_lock_sha256": _TUF.sha256_prefixed(self.cand.site.lock),
            "previous_release_version": 1,
            "eval_res": eval_res,
            "approval_signer": w.att_k,
            "change_origin": "generated",
            "now": NOW,
        }
        kw.update(over)
        return _RP.enforce_verify_patch_gate(policy, **kw)

    def test_proposer_key_enrolled_as_a_verifier_or_attestation_key_is_refused_at_job_b_prime(self) -> None:
        w = self.world
        for i, key in enumerate((w.ver_k, w.att_k)):
            (out, custody), ledger = self.issue(proposers=(key,), ledger=w.ledger(f"{self.tag}-{i}"))
            policy = self.policy(out, custody, ledger, name=f"{self.tag}-{i}")
            self.refused_at_b_prime(policy, "self-approval or covered-signer", tag=f"-{i}")

    def test_release_signing_key_that_is_a_covered_attestation_key_is_refused_at_job_b(self) -> None:
        w = self.world
        out, policy, bdir, eval_res, _ = self.passing_bprime()
        with self.assertRaisesRegex(_RP.ReleasePipelineError, "self-approval or covered-signer|covered-signer use"):
            self.job_b(policy, eval_res, bdir, targets_signers=(w.att_s,))
        self.assert_nothing_signed(w.root / f"rel-{self.tag}")

    def test_human_preview_signed_by_the_automated_verifier_key_is_refused_at_job_b(self) -> None:
        w = self.world
        # enroll the verifier as a ceremony key too (overlapping roles) -> independence check must trip
        doc = copy.deepcopy(w.base_tr_doc)
        doc["ceremony_keys"] = [w.cer_k, w.ver_k]
        tr = w.write(f"tr-overlap-{self.tag}.json", _TUF.jcs_bytes(doc))
        (out, custody), ledger = self.issue()
        policy = self.policy(out, custody, ledger)
        self.refused_at_b_prime(policy, "ceremony_keys and attestation_keys must be disjoint", tr_path=tr)

    def test_dropping_the_policy_at_job_b_cannot_downgrade_a_synthesized_approval(self) -> None:
        w = self.world
        out, policy, bdir, eval_res, _ = self.passing_bprime()
        with self.assertRaisesRegex(_RP.ReleasePipelineError, "gate cannot be dropped at signing time"):
            self.job_b(None, eval_res, bdir)
        self.assert_nothing_signed(w.root / f"rel-{self.tag}")

    def test_policy_at_job_b_without_a_bound_approval_is_refused(self) -> None:
        w = self.world
        (out, custody), ledger = self.issue()
        policy = self.policy(out, custody, ledger)
        eval_res, bdir = self.b_prime(None)  # approval minted as an ordinary release
        with self.assertRaisesRegex(_RP.ReleasePipelineError, "binds no verify_patch receipt"):
            self.job_b(policy, eval_res, bdir)
        self.assert_nothing_signed(w.root / f"rel-{self.tag}")

    def test_approval_bound_to_a_different_receipt_is_refused_at_job_b(self) -> None:
        w = self.world
        out, policy, bdir, eval_res, ledger = self.passing_bprime()
        (out2, custody2), _ = self.issue(ledger=ledger)  # a second genuine VERIFIED receipt (attempt 1)
        policy2 = self.policy(out2, custody2, ledger, name=f"{self.tag}-2")
        with self.assertRaisesRegex(_RP.ReleasePipelineError, "differs from the one bound into the signed Job B' approval"):
            self.job_b(policy2, eval_res, bdir)
        self.assert_nothing_signed(w.root / f"rel-{self.tag}")

    def test_break_glass_can_never_carry_a_synthesized_release(self) -> None:
        w = self.world
        out, policy, bdir, eval_res, _ = self.passing_bprime()
        with self.assertRaisesRegex(_RP.ReleasePipelineError, "never use break-glass"):
            self.job_b(policy, eval_res, bdir, break_glass=True)
        self.assertFalse((w.root / f"rel-{self.tag}").exists())
        self.assert_nothing_signed(w.root / f"rel-{self.tag}")

    def test_synthesized_release_without_an_authenticated_baseline_is_refused(self) -> None:
        (out, custody), ledger = self.issue()
        policy = self.policy(out, custody, ledger)
        with self.assertRaises(_RP.ReleasePipelineError):
            # previous_release_version=0 (first release) cannot be a repair
            self._gate(policy, None, previous_release_version=0)

    def test_gate_itself_refuses_overlapping_attestation_and_ceremony_roles(self) -> None:
        w = self.world
        (out, custody), ledger = self.issue()
        policy = self.policy(out, custody, ledger)
        eval_res, _ = self.b_prime(policy)
        doc = copy.deepcopy(w.base_tr_doc)
        doc["ceremony_keys"] = [w.cer_k, w.ver_k]  # bypasses the trust-root loader: direct call of the gate
        with self.assertRaisesRegex(_RP.ReleasePipelineError, "attestation_keys and ceremony_keys overlap"):
            self._gate(policy, eval_res, base_trust_root=doc, human_review_signer=w.ver_k)

    def test_policy_requires_named_proposer_keys(self) -> None:
        (out, custody), ledger = self.issue()
        policy = self.policy(out, custody, ledger)
        empty = _RP.VerifyPatchPolicy(policy.receipt_path, ledger, custody.commitment_sha256(), ())
        self.refused_at_b_prime(empty, "must name the proposer key ids")

    # ================================================================= (1) canonical slug + host key identity, exact equality
    def test_swapped_goal_digests_between_hosts_are_refused_in_the_baseline(self) -> None:
        def mut(d: dict[str, Any]) -> None:
            a, b = d["baseline_goals"]["host-a"], d["baseline_goals"]["host-b"]
            a["sha256"], b["sha256"] = b["sha256"], a["sha256"]  # same multiset of digests, wrong hosts

        self._resigned(mut, "baseline does not match the authenticated previous release")

    def test_swapped_goal_digests_between_hosts_are_refused_in_the_candidate(self) -> None:
        def mut(d: dict[str, Any]) -> None:
            a, b = d["candidate_goals"]["host-a"], d["candidate_goals"]["host-b"]
            a["sha256"], b["sha256"] = b["sha256"], a["sha256"]

        self._resigned(mut, "candidate Goal-Files .* differ")

    def test_swapped_host_keys_between_slugs_are_refused(self) -> None:
        for side, pattern in (("baseline_goals", "baseline does not match"), ("candidate_goals", "candidate Goal-Files")):
            with self.subTest(side=side):
                self.tag += "k"

                def mut(d: dict[str, Any], side: str = side) -> None:
                    a, b = d[side]["host-a"], d[side]["host-b"]
                    a["host_key"], b["host_key"] = b["host_key"], a["host_key"]

                self._resigned(mut, pattern)

    def test_receipt_identity_maps_must_equal_exactly_not_by_value_multiset(self) -> None:
        def extra_slug(d: dict[str, Any]) -> None:
            d["candidate_goals"]["host-z"] = dict(d["candidate_goals"]["host-a"])

        self._resigned(extra_slug, "candidate Goal-Files")
        self.tag += "b"
        self._resigned(lambda d: d["baseline_goals"].pop("host-b"), "baseline does not match")
        self.tag += "c"

        def host_key_keyspace(d: dict[str, Any]) -> None:  # keyed by host key instead of slug
            d["candidate_goals"] = {v["host_key"]: v for v in d["candidate_goals"].values()}

        self._resigned(host_key_keyspace, "candidate Goal-Files")
        self.tag += "d"
        self._resigned(lambda d: d["candidate_goals"]["host-a"].pop("host_key"), "candidate Goal-Files")

    # ================================================================= receipt field validation
    def test_receipt_field_shapes_and_lifetime_are_validated(self) -> None:
        cases = (
            ("result_sha256", lambda d: d.__setitem__("result_sha256", "not-a-digest"), "canonical sha256 digest"),
            ("chain_id", lambda d: d.__setitem__("chain_id", "sha256:" + "A" * 64), "canonical sha256 digest"),
            ("oracle_sha256", lambda d: d.__setitem__("oracle_sha256", None), "canonical sha256 digest"),
            ("baseline_head_tree", lambda d: d.__setitem__("baseline_head_tree", "xyz"), "git object id"),
            (
                "ttl",
                lambda d: d.__setitem__("expires_at", _TUF.format_utc_timestamp(NOW + datetime.timedelta(hours=25))),
                "longer than 24h",
            ),
        )
        for name, mut, pattern in cases:
            with self.subTest(field=name):
                self.tag += "f"
                self._resigned(mut, pattern)

    # ================================================================= (2) proposer identity
    def test_proposer_key_ids_must_be_a_collection_of_canonical_ed25519_ids(self) -> None:
        w = self.world
        (out, custody), ledger = self.issue()
        base = self.policy(out, custody, ledger)
        bad: list[Any] = [
            w.prop_k,  # a bare string is not a collection
            w.prop_k.encode(),
            ("ed25519:" + "AB" * 32,),  # uppercase hex
            ("ed25519:" + "5" * 63,),
            ("sha256:" + "51" * 32,),
            (w.prop_k, w.prop_k),  # duplicate
            (1,),
            "ed25519:short",
        ]
        for i, proposers in enumerate(bad):
            with self.subTest(proposers=proposers):
                policy = _RP.VerifyPatchPolicy(base.receipt_path, ledger, base.expected_custody_sha256, proposers)
                self.refused_at_b_prime(policy, "proposer", tag=f"-{i}")

    def test_incomplete_proposer_list_at_job_b_is_refused(self) -> None:
        w = self.world
        second, second_k = _mk_signer(0x52)
        (out, custody), ledger = self.issue(proposers=(w.prop_k, second_k))
        full = self.policy(out, custody, ledger)
        eval_res, bdir = self.b_prime(full)
        approval = json.loads((bdir / "job-b-prime-approval.json").read_bytes())
        self.assertEqual(approval["verify_patch_proposer_key_ids"], sorted((w.prop_k, second_k)))
        partial = _RP.VerifyPatchPolicy(full.receipt_path, ledger, full.expected_custody_sha256, (w.prop_k,))
        with self.assertRaisesRegex(_RP.ReleasePipelineError, "proposer_key_ids differ from the declared proposer set"):
            self.job_b(partial, eval_res, bdir)
        self.assert_nothing_signed(w.root / f"rel-{self.tag}")

    def test_approval_with_a_different_proposer_set_than_the_receipt_is_refused_at_job_b(self) -> None:
        w = self.world
        out, policy, bdir, eval_res, _ = self.passing_bprime()
        path = bdir / "job-b-prime-approval.json"
        doc = json.loads(path.read_bytes())
        doc.pop("signature")
        doc["verify_patch_proposer_key_ids"] = sorted((w.prop_k, w.cer_k))  # re-signed by the genuine attestation key
        path.write_bytes(_sign_doc(doc, w.att_s))
        with self.assertRaisesRegex(_RP.ReleasePipelineError, "proposer key set differs"):
            self.job_b(policy, eval_res, bdir)
        self.assert_nothing_signed(w.root / f"rel-{self.tag}")

    def test_partial_or_wrong_generated_markers_in_the_approval_are_refused(self) -> None:
        w = self.world
        for i, (drop, setv, pattern) in enumerate(
            (
                ("change_origin", None, "must be given together"),
                ("verify_patch_proposer_key_ids", None, "must be given together"),
                ("verify_patch_receipt_sha256", None, "must be given together"),
                (None, ("change_origin", "human"), "must be 'generated'"),
                (None, ("verify_patch_proposer_key_ids", sorted((w.prop_k, w.cer_k), reverse=True)), "not canonical"),
            )
        ):
            with self.subTest(drop=drop, setv=setv):
                self.tag = f"{self.tag}m{i}"
                out, policy, bdir, eval_res, _ = self.passing_bprime()
                path = bdir / "job-b-prime-approval.json"
                doc = json.loads(path.read_bytes())
                doc.pop("signature")
                if drop:
                    doc.pop(drop)
                if setv:
                    doc[setv[0]] = setv[1]
                path.write_bytes(_sign_doc(doc, w.att_s))
                with self.assertRaisesRegex(_RP.ReleasePipelineError, pattern):
                    self.job_b(policy, eval_res, bdir)
                self.assert_nothing_signed(w.root / f"rel-{self.tag}")

    def _advisor_world(self, key: str, role: str) -> tuple[Any, _JobA, tuple[Path, Any, _Site]]:
        """A previous release whose per-host Goal-Files enroll `key` as a Schema v11 `advisor-key` of `role`."""
        w = self.world
        adv = {key: role}
        base_site = w.site(f"advb-{self.tag}", _FX.services_yml(alpha_keep=False), advisors=adv)
        rel, hwm = w.human_release_1(base_site, f"adv-{self.tag}", head=HEAD1, merge=MERGE1)
        cand_site = w.site(f"advc-{self.tag}", _FX.services_yml(alpha_keep=True), advisors=adv)
        cand = w.job_a(cand_site, f"advc-{self.tag}", head=HEAD2, run_id=f"gha-ja-advc-{self.tag}")
        return base_site, cand, (rel, hwm, base_site)

    def _issue_in(self, cand: _JobA, prev: tuple[Path, Any, _Site], **kw: Any) -> tuple[Any, Any, Path]:
        w = self.world
        rel, hwm, base_site = prev
        ledger = w.ledger(self.tag)
        custody = w.custody(cand, base=base_site, rel=rel, hwm=hwm, **kw)
        out = vp.run_trusted_verify_patch(custody, ledger_path=ledger, signer=w.ver_s, now=NOW)
        self.assertEqual(out.result.verdict, vp.Verdict.VERIFIED, out.result.to_dict())
        return out, custody, ledger

    def test_proposer_key_enrolled_in_a_prior_goal_as_covered_signer_or_owner_is_refused(self) -> None:
        w = self.world
        for role in ("covered-signer", "owner"):
            with self.subTest(role=role):
                self.tag = f"{self.tag}-{role[:3]}"
                _, cand, prev = self._advisor_world(w.prop_k, role)
                out, custody, ledger = self._issue_in(cand, prev)
                policy = self.policy(out, custody, ledger)
                self.refused_at_b_prime(policy, "Schema v11 owner/covered-signer", cand=cand, prev=prev)

    def test_release_signer_enrolled_in_a_prior_goal_as_covered_signer_is_refused_at_job_b(self) -> None:
        w = self.world
        _, cand, prev = self._advisor_world(w.tgt_k, "covered-signer")  # the TUF targets key is also a covered signer
        out, custody, ledger = self._issue_in(cand, prev)
        policy = self.policy(out, custody, ledger)
        eval_res, bdir = self.b_prime(policy, cand=cand, prev=prev)  # B' does not know the release signers
        with self.assertRaisesRegex(_RP.ReleasePipelineError, "Schema v11 owner/covered-signer device-trust key"):
            self.job_b(policy, eval_res, bdir, cand=cand, prev=prev)
        self.assert_nothing_signed(w.root / f"rel-{self.tag}")

    # ================================================================= (3) authoritative generated-origin decision
    def test_generated_change_without_a_policy_is_refused_at_both_jobs(self) -> None:
        w = self.world
        with self.assertRaisesRegex(_RP.ReleasePipelineError, "must supply the verify_patch policy"):
            self.b_prime(None, origin="generated")
        self.assert_no_approval(w.root / f"jbp-{self.tag}")
        eval_res, bdir = self.b_prime(None, tag="-h")  # an ordinary approval...
        with self.assertRaisesRegex(_RP.ReleasePipelineError, "must supply the verify_patch policy"):
            self.job_b(None, eval_res, bdir, tag="-h", origin="generated")  # ...cannot be re-labelled away at signing
        self.assert_nothing_signed(w.root / f"rel-{self.tag}-h")

    def test_generated_break_glass_is_refused_before_any_break_glass_branch(self) -> None:
        w = self.world
        eval_res, bdir = self.b_prime(None)
        for policy in (None, "policy"):
            with self.subTest(policy=policy):
                pol = None
                if policy:
                    (out, custody), ledger = self.issue(ledger=w.ledger(f"{self.tag}-bg"))
                    pol = self.policy(out, custody, ledger)
                with self.assertRaisesRegex(_RP.ReleasePipelineError, "never use break-glass"):
                    self.job_b(pol, eval_res, bdir, break_glass=True, origin="generated", tag="-bg")
                self.assertFalse((w.root / f"rel-{self.tag}-bg").exists())

    def test_policy_on_a_change_not_declared_generated_and_unknown_origins_are_refused(self) -> None:
        (out, custody), ledger = self.issue()
        policy = self.policy(out, custody, ledger)
        self.refused_at_b_prime(policy, "not declared generated", origin="human")
        self.refused_at_b_prime(policy, "change_origin must be one of", origin="robot", tag="-r")
        eval_res, bdir = self.b_prime(policy, tag="-ok")
        with self.assertRaisesRegex(_RP.ReleasePipelineError, "not declared generated"):
            self.job_b(policy, eval_res, bdir, tag="-ok", origin="human")

    # ================================================================= (4) freshness at the signing boundary
    def test_receipt_that_expires_between_the_gate_and_signing_is_refused_at_job_b_prime(self) -> None:
        (out, custody), ledger = self.issue()
        policy = self.policy(out, custody, ledger)
        late = NOW + datetime.timedelta(hours=1, seconds=1)  # the receipt (ttl 3600s) lapses after the gate ran at NOW
        self.refused_at_b_prime(policy, "expired before signing", now_fn=lambda: late)

    def test_receipt_that_expires_before_the_tuf_signing_step_is_refused_at_job_b(self) -> None:
        w = self.world
        out, policy, bdir, eval_res, _ = self.passing_bprime()
        late = NOW + datetime.timedelta(hours=1, seconds=1)
        first = iter([NOW])

        def clock_expiring_after_the_first_look() -> datetime.datetime:
            return next(first, late)

        with self.assertRaisesRegex(_RP.ReleasePipelineError, "expired before signing"):
            self.job_b(policy, eval_res, bdir, now_fn=clock_expiring_after_the_first_look)
        rel = w.root / f"rel-{self.tag}"
        # the Job A artifacts may already sit in the output directory, but no TUF metadata was signed
        meta = [p.name for p in rel.rglob("*") if any(k in p.name for k in ("root", "snapshot", "timestamp"))]
        self.assertEqual(meta, [])
        self.assertFalse(any(p.name.startswith("targets") and p.suffix == ".json" for p in rel.glob("*")))

    def test_receipt_already_lapsed_at_the_first_signing_look_writes_nothing(self) -> None:
        w = self.world
        out, policy, bdir, eval_res, _ = self.passing_bprime()
        late = NOW + datetime.timedelta(hours=1, seconds=1)
        with self.assertRaisesRegex(_RP.ReleasePipelineError, "expired before signing"):
            self.job_b(policy, eval_res, bdir, now_fn=lambda: late)
        self.assert_nothing_signed(w.root / f"rel-{self.tag}")

    def test_default_signing_clock_is_the_fixed_now_when_given(self) -> None:
        # now=NOW with no now_fn: the signing-boundary check uses NOW (fresh), so the flow still signs
        out, policy, bdir, eval_res, _ = self.passing_bprime()
        ver, _ = self.job_b(policy, eval_res, bdir)
        self.assertEqual(ver.targets.version, 2)

    # ================================================================= (5) protected change-origin attestation
    def attest(self, origin: str, *, cand: _JobA | None = None, signer: Any = None, name: str = "", **over: Any) -> Path:
        w = self.world
        cand = cand or self.cand
        args: dict[str, Any] = {
            "site_repo": SITE_REPO,
            "head_commit": cand.head,
            "head_tree": cand.site.tree,
            "job_a_run_id": cand.run_id,
            "change_origin": origin,
            "signer": signer or w.att_s,
        }
        args.update(over)
        return w.write(f"origin-{self.tag}{name}.json", _RP.sign_change_origin_attestation(**args))

    def _origin_kw(self, cand: _JobA | None = None) -> dict[str, Any]:
        cand = cand or self.cand
        return {
            "base_trust_root": self.world.base_tr_doc,
            "expected_site_repo": SITE_REPO,
            "expected_head_commit": cand.head,
            "expected_head_tree": cand.site.tree,
            "expected_job_a_run_id": cand.run_id,
        }

    def test_origin_attestation_is_bound_to_one_release_identity_and_an_enrolled_signer(self) -> None:
        w = self.world
        raw = self.attest("generated").read_bytes()
        kw = self._origin_kw()
        self.assertEqual(_RP.verify_change_origin_attestation(raw, **kw)["change_origin"], "generated")
        for field, other in (
            ("expected_site_repo", "https://github.com/example/other"),
            ("expected_head_commit", "9" * 40),
            ("expected_head_tree", "8" * 40),
            ("expected_job_a_run_id", "gha-ja-other"),
        ):
            with self.subTest(field=field):
                with self.assertRaisesRegex(_RP.ReleasePipelineError, "mismatch"):
                    _RP.verify_change_origin_attestation(raw, **{**kw, field: other})
        rogue_s, _ = _mk_signer(0x77)
        for who, signer in (("unenrolled", rogue_s), ("ceremony key", w.cer_s)):
            with self.subTest(signer=who):
                bad = self.attest("human", signer=signer, name=f"-{who[:3]}").read_bytes()
                with self.assertRaises(_RP.ReleasePipelineError):
                    _RP.verify_change_origin_attestation(bad, **kw)
        flipped = json.loads(raw)
        flipped["change_origin"] = "human"
        with self.assertRaises(_RP.ReleasePipelineError):  # content changed after signing
            _RP.verify_change_origin_attestation(_TUF.jcs_bytes(flipped), **kw)
        with self.assertRaisesRegex(_RP.ReleasePipelineError, "unexpected keys"):
            _RP.verify_change_origin_attestation(_sign_doc({**json.loads(raw), "extra": 1}, w.att_s), **kw)
        with self.assertRaises(_RP.ReleasePipelineError):
            _RP.sign_change_origin_attestation(
                site_repo=SITE_REPO, head_commit=HEAD2, head_tree=HEAD2, job_a_run_id="x", change_origin="robot", signer=w.att_s
            )

    def test_attested_generated_release_flows_with_no_caller_supplied_origin(self) -> None:
        (out, custody), ledger = self.issue()
        policy = self.policy(out, custody, ledger)
        att = self.attest("generated")
        kw = {"attestation": att, "require_attestation": True, "no_origin_flag": True}
        eval_res, bdir = self.b_prime(policy, **kw)
        ver, _ = self.job_b(policy, eval_res, bdir, **kw)
        self.assertEqual(ver.targets.version, 2)

    def _origin_world(self) -> tuple[Any, str, Path]:
        """A distinct, ENROLLED attestation key (`org_k`) that signs only the change-origin attestation."""
        w = self.world
        org_s, org_k = _mk_signer(0x34)
        doc = copy.deepcopy(w.base_tr_doc)
        doc["attestation_keys"] = [*doc["attestation_keys"], org_k]
        return org_s, org_k, w.write(f"tr-origin-{self.tag}.json", _TUF.jcs_bytes(doc))

    def test_origin_signer_enrolled_as_covered_signer_is_refused_at_both_jobs(self) -> None:
        w = self.world
        org_s, org_k, tr = self._origin_world()
        for role in ("covered-signer", "owner"):
            with self.subTest(role=role):
                self.tag = f"{self.tag}-{role[:3]}"
                _, cand, prev = self._advisor_world(org_k, role)
                out, custody, ledger = self._issue_in(cand, prev)
                policy = self.policy(out, custody, ledger)
                gen = self.attest("generated", cand=cand, signer=org_s, name="-org")
                ok = self.attest("generated", cand=cand, name="-ok")  # the ordinary enrolled attestation key
                kw: dict[str, Any] = {"cand": cand, "prev": prev, "tr_path": tr, "require_attestation": True, "no_origin_flag": True}
                self.refused_at_b_prime(policy, "Schema v11 owner/covered-signer", attestation=gen, tag="-org", **kw)
                # control: identical evidence with an origin attestation from a non-device key passes B' ...
                eval_res, bdir = self.b_prime(policy, attestation=ok, tag="-ok", **kw)
                # ... and Job B refuses the origin signer on its own, with the approval otherwise valid
                with self.assertRaisesRegex(_RP.ReleasePipelineError, "Schema v11 owner/covered-signer"):
                    self.job_b(policy, eval_res, bdir, attestation=gen, tag="-ok", **kw)
                self.assert_nothing_signed(w.root / f"rel-{self.tag}-ok")
                ver, _ = self.job_b(policy, eval_res, bdir, attestation=ok, tag="-ok", **kw)  # the control signs
                self.assertEqual(ver.targets.version, 2)

    def test_origin_signer_that_is_also_a_proposer_is_refused_at_both_jobs(self) -> None:
        w = self.world
        org_s, org_k, tr = self._origin_world()
        (out, custody), ledger = self.issue(proposers=(org_k,))
        policy = self.policy(out, custody, ledger)
        gen = self.attest("generated", signer=org_s, name="-org")
        kw: dict[str, Any] = {"require_attestation": True, "no_origin_flag": True}
        self.refused_at_b_prime(policy, "proposer key is enrolled as, or acts as", tr_path=tr, attestation=gen, tag="-org", **kw)
        # Job B: the approval comes from a root that does NOT enroll the proposer; the origin signer is still refused
        ok = self.attest("generated", name="-ok")
        eval_res, bdir = self.b_prime(policy, attestation=ok, tag="-ok", **kw)
        with self.assertRaisesRegex(_RP.ReleasePipelineError, "proposer key is enrolled as, or acts as"):
            self.job_b(policy, eval_res, bdir, tr_path=tr, attestation=gen, tag="-ok", **kw)
        self.assert_nothing_signed(w.root / f"rel-{self.tag}-ok")

    def test_the_gate_receives_the_verified_origin_signer_from_both_jobs(self) -> None:
        org_s, org_k, tr = self._origin_world()
        (out, custody), ledger = self.issue()
        policy = self.policy(out, custody, ledger)
        gen = self.attest("generated", signer=org_s, name="-org")
        kw: dict[str, Any] = {"tr_path": tr, "attestation": gen, "require_attestation": True, "no_origin_flag": True}
        real = _RP.enforce_verify_patch_gate
        seen: list[Any] = []

        def spy(*a: Any, **k: Any) -> Any:
            seen.append(k.get("origin_signer"))
            return real(*a, **k)

        with mock.patch.object(_RP, "enforce_verify_patch_gate", spy):
            eval_res, bdir = self.b_prime(policy, **kw)
            self.job_b(policy, eval_res, bdir, **kw)
        self.assertEqual(seen, [org_k, org_k])
        _, signer = _RP.resolve_change_origin(
            explicit=None, origin_attestation_path=gen, require_origin_attestation=True, base_trust_root=_RP.load_trust_root_plugin_free(tr)[0],
            site_repo=SITE_REPO, head_commit=self.cand.head, head_tree=self.cand.site.tree, job_a_run_id=self.cand.run_id,
            policy=policy, break_glass=False,
        )
        self.assertEqual(signer, org_k)
        _, none_signer = _RP.resolve_change_origin(  # no attestation: no verified signer to carry
            explicit="generated", origin_attestation_path=None, require_origin_attestation=False, base_trust_root={},
            site_repo=SITE_REPO, head_commit=self.cand.head, head_tree=self.cand.site.tree, job_a_run_id=None,
            policy=policy, break_glass=False,
        )
        self.assertIsNone(none_signer)

    def test_required_origin_attestation_that_is_omitted_is_refused_at_both_jobs_even_for_break_glass(self) -> None:
        w = self.world
        (out, custody), ledger = self.issue()
        policy = self.policy(out, custody, ledger)
        for origin in (None, "human", "generated"):  # a caller's own flag never substitutes for the attestation
            with self.subTest(job="b-prime", origin=origin):
                with self.assertRaisesRegex(_RP.ReleasePipelineError, "attestation is required"):
                    self.b_prime(policy if origin == "generated" else None, require_attestation=True, origin=origin,
                                 no_origin_flag=origin is None, tag=f"-{origin}")
                self.assert_no_approval(w.root / f"jbp-{self.tag}-{origin}")
        eval_res, bdir = self.b_prime(None, tag="-h")  # an ordinary, valid human approval
        for bg in (False, True):
            with self.subTest(job="job-b", break_glass=bg):
                with self.assertRaisesRegex(_RP.ReleasePipelineError, "attestation is required"):
                    self.job_b(None, eval_res, bdir, tag=f"-h{int(bg)}", require_attestation=True, break_glass=bg)
                self.assertFalse((w.root / f"rel-{self.tag}-h{int(bg)}").exists())

    def test_break_glass_refuses_an_attested_generated_change_and_a_generated_approval(self) -> None:
        w = self.world
        (out, custody), ledger = self.issue()
        policy = self.policy(out, custody, ledger)
        gen = self.attest("generated", name="-gen")
        hum = self.attest("human", name="-hum")
        eval_h, bdir_h = self.b_prime(None, tag="-h", attestation=hum, require_attestation=True, no_origin_flag=True)
        for pol in (None, policy):  # the signed origin is generated whatever the caller's flag or policy says
            with self.subTest(policy=pol is not None):
                with self.assertRaisesRegex(_RP.ReleasePipelineError, "never use break-glass"):
                    self.job_b(pol, eval_h, bdir_h, tag="-bg1", break_glass=True, attestation=gen,
                               require_attestation=True, no_origin_flag=True)
        # an otherwise-valid human attestation cannot launder a synthesized approval through break-glass
        gen_eval, gen_bdir = self.b_prime(policy, tag="-gen")  # a synthesized approval (carries the generated markers)
        with self.assertRaisesRegex(_RP.ReleasePipelineError, "approval that declares a generated change"):
            self.job_b(None, gen_eval, gen_bdir, tag="-bg2", break_glass=True, attestation=hum,
                       require_attestation=True, no_origin_flag=True)
        for tag in ("-bg1", "-bg2"):
            self.assertFalse((w.root / f"rel-{self.tag}{tag}").exists())

    def test_origin_attestation_overrides_or_contradicts_the_callers_flag(self) -> None:
        (out, custody), ledger = self.issue()
        policy = self.policy(out, custody, ledger)
        gen, hum = self.attest("generated", name="-gen"), self.attest("human", name="-hum")
        # signed "generated" + a caller who says "human": contradiction, never a quiet downgrade
        self.refused_at_b_prime(policy, "contradicts the signed", attestation=gen, origin="human", tag="-a")
        self.refused_at_b_prime(None, "contradicts the signed", attestation=gen, origin="human", tag="-b")
        # signed "human" + a caller who says "generated"
        self.refused_at_b_prime(policy, "contradicts the signed", attestation=hum, origin="generated", tag="-c")
        # the signed value alone decides: generated with no policy, human with a policy
        self.refused_at_b_prime(None, "must supply the verify_patch policy", attestation=gen, no_origin_flag=True, tag="-d")
        self.refused_at_b_prime(policy, "not declared generated", attestation=hum, no_origin_flag=True, tag="-e")
        # the same at Job B: an ordinary approval cannot be signed once the origin is attested generated
        eval_h, bdir_h = self.b_prime(None, tag="-h", attestation=hum, no_origin_flag=True)
        with self.assertRaisesRegex(_RP.ReleasePipelineError, "must supply the verify_patch policy"):
            self.job_b(None, eval_h, bdir_h, tag="-h", attestation=gen, no_origin_flag=True)
        with self.assertRaisesRegex(_RP.ReleasePipelineError, "contradicts the signed"):
            self.job_b(None, eval_h, bdir_h, tag="-h2", attestation=gen, origin="human")

    def test_origin_attestation_for_another_release_or_signer_is_refused_at_both_jobs(self) -> None:
        w = self.world
        rogue_s, _ = _mk_signer(0x77)
        eval_h, bdir_h = self.b_prime(None, tag="-h", attestation=self.attest("human", name="-ok"), require_attestation=True)
        cases = {
            "other-run": self.attest("human", name="-run", job_a_run_id="gha-ja-other"),
            "other-commit": self.attest("human", name="-com", head_commit="9" * 40),
            "other-tree": self.attest("human", name="-tre", head_tree="8" * 40),
            "other-repo": self.attest("human", name="-rep", site_repo="https://github.com/example/other"),
            "unenrolled": self.attest("human", name="-rog", signer=rogue_s),
            "ceremony-key": self.attest("human", name="-cer", signer=w.cer_s),
        }
        for label, att in cases.items():
            with self.subTest(label=label):
                with self.assertRaises(_RP.ReleasePipelineError):
                    self.b_prime(None, attestation=att, require_attestation=True, tag=f"-{label}")
                self.assert_no_approval(w.root / f"jbp-{self.tag}-{label}")
                with self.assertRaises(_RP.ReleasePipelineError):
                    self.job_b(None, eval_h, bdir_h, tag=f"-h{label}", attestation=att, require_attestation=True)
                self.assertFalse((w.root / f"rel-{self.tag}-h{label}").exists())

    def test_attested_human_release_signs_and_an_attestation_without_a_job_a_run_id_is_refused(self) -> None:
        hum = self.attest("human")
        eval_h, bdir_h = self.b_prime(None, tag="-h", attestation=hum, require_attestation=True, no_origin_flag=True)
        ver, _ = self.job_b(None, eval_h, bdir_h, tag="-h", attestation=hum, require_attestation=True, no_origin_flag=True)
        self.assertEqual(ver.targets.version, 2)
        with self.assertRaisesRegex(_RP.ReleasePipelineError, "binds the Job A run id"):
            _RP.resolve_change_origin(
                explicit=None, origin_attestation_path=hum, require_origin_attestation=True,
                base_trust_root=self.world.base_tr_doc, site_repo=SITE_REPO, head_commit=self.cand.head,
                head_tree=self.cand.site.tree, job_a_run_id=None, policy=None, break_glass=False,
            )

    # ================================================================= (6) human_review_signer / ceremony vs covered-signer
    def test_ceremony_key_enrolled_as_covered_signer_is_refused_at_job_b_prime(self) -> None:
        w = self.world
        _, cand, prev = self._advisor_world(w.cer_k, "covered-signer")
        out, custody, ledger = self._issue_in(cand, prev)
        policy = self.policy(out, custody, ledger)
        self.refused_at_b_prime(policy, "ceremony key is enrolled as a Schema v11 covered-signer", cand=cand, prev=prev)

    def test_human_preview_signer_enrolled_as_covered_signer_is_refused_in_the_gate_at_job_b(self) -> None:
        w = self.world
        _, rk = _mk_signer(0x42)  # a reviewer key that is NOT one of the ceremony keys
        for role, ok in (("covered-signer", False), ("owner", True)):
            with self.subTest(role=role):
                self.tag = f"{self.tag}-{role[:3]}"
                _, cand, prev = self._advisor_world(rk, role)
                out, custody, ledger = self._issue_in(cand, prev)
                policy = self.policy(out, custody, ledger)
                eval_res, _ = self.b_prime(policy, cand=cand, prev=prev)
                over: dict[str, Any] = {
                    "head_commit": cand.head,
                    "head_tree": cand.site.tree,
                    "job_a_run_id": cand.run_id,
                    "site_lock_sha256": _TUF.sha256_prefixed(cand.site.lock),
                    "eval_res": eval_res,
                    "human_review_signer": rk,
                }
                kw = {
                    "base_trust_root": w.base_tr_doc,
                    "trusted_tuf_root_bytes": w.tuf_root_bytes,
                    "site_repo": SITE_REPO,
                    "previous_release_version": 1,
                    "approval_signer": w.att_k,
                    "change_origin": "generated",
                    "now": NOW,
                    **over,
                }
                if ok:  # owner-only key: allowed to review (positive control for the covered-signer refusal)
                    _RP.enforce_verify_patch_gate(policy, **kw)
                else:
                    with self.assertRaisesRegex(_RP.ReleasePipelineError, "human-preview signer is a Schema v11 covered-signer"):
                        _RP.enforce_verify_patch_gate(policy, **kw)

    def test_owner_enrolled_ceremony_key_still_reviews_and_the_release_signs(self) -> None:
        w = self.world
        _, cand, prev = self._advisor_world(w.cer_k, "owner")  # an owner-only human reviewer is allowed
        out, custody, ledger = self._issue_in(cand, prev)
        policy = self.policy(out, custody, ledger)
        eval_res, bdir = self.b_prime(policy, cand=cand, prev=prev)
        ver, _ = self.job_b(policy, eval_res, bdir, cand=cand, prev=prev)
        self.assertEqual(ver.targets.version, 2)

    # ================================================================= (7) live clock at production signing
    def test_signing_clock_is_live_unless_a_test_clock_is_injected_and_rejects_naive_datetimes(self) -> None:
        live = _RP._resolve_clock(None, None)()
        self.assertIsNotNone(live.utcoffset())
        self.assertLess(abs((datetime.datetime.now(datetime.timezone.utc) - live).total_seconds()), 30)
        self.assertEqual(_RP._resolve_clock(NOW, None)(), NOW)
        later = NOW + datetime.timedelta(hours=2)
        self.assertEqual(_RP._resolve_clock(NOW, lambda: later)(), later)  # an injected clock wins
        naive = datetime.datetime(2026, 12, 13, 16, 0, 0)
        with self.assertRaisesRegex(_RP.ReleasePipelineError, "timezone-aware"):
            _RP._resolve_clock(naive, None)
        with self.assertRaisesRegex(_RP.ReleasePipelineError, "timezone-aware"):
            _RP._resolve_clock(None, lambda: naive)()
        with self.assertRaisesRegex(_RP.ReleasePipelineError, "timezone-aware"):
            _RP._resolve_clock(naive, lambda: NOW)  # a naive `now` is refused even beside a valid `now_fn`

    def test_naive_now_beside_a_valid_now_fn_is_refused_at_both_jobs(self) -> None:
        (out, custody), ledger = self.issue()
        policy = self.policy(out, custody, ledger)
        naive = datetime.datetime(2026, 12, 13, 16, 0, 0)
        for pol in (None, policy):
            with self.subTest(job="b-prime", policy=pol is not None):
                with self.assertRaisesRegex(_RP.ReleasePipelineError, "timezone-aware"):
                    self.b_prime(pol, fixed_now=naive, now_fn=lambda: NOW, tag=f"-n{pol is not None}")
                self.assert_no_approval(self.world.root / f"jbp-{self.tag}-n{pol is not None}")
        eval_res, bdir = self.b_prime(policy, tag="-ok")
        with self.assertRaisesRegex(_RP.ReleasePipelineError, "timezone-aware"):
            self.job_b(policy, eval_res, bdir, fixed_now=naive, now_fn=lambda: NOW, tag="-ok")
        self.assertFalse((self.world.root / f"rel-{self.tag}-ok").exists())

    def test_unset_now_makes_job_b_prime_and_job_b_read_the_live_clock(self) -> None:
        (out, custody), ledger = self.issue()
        policy = self.policy(out, custody, ledger)
        late = NOW + datetime.timedelta(hours=1, seconds=1)
        with mock.patch.object(_RP, "_real_clock", return_value=late):
            with self.assertRaisesRegex(_RP.ReleasePipelineError, "expired"):
                self.b_prime(policy, fixed_now=None, tag="-late")
        self.assert_no_approval(self.world.root / f"jbp-{self.tag}-late")
        with mock.patch.object(_RP, "_real_clock", return_value=NOW):
            eval_res, bdir = self.b_prime(policy, fixed_now=None, tag="-ok")
            ver, _ = self.job_b(policy, eval_res, bdir, fixed_now=None, tag="-ok")
        self.assertEqual(ver.targets.version, 2)
        eval2, bdir2 = self.b_prime(policy, tag="-ok2")
        with mock.patch.object(_RP, "_real_clock", return_value=late):
            with self.assertRaisesRegex(_RP.ReleasePipelineError, "expired"):
                self.job_b(policy, eval2, bdir2, fixed_now=None, tag="-ok2")

    # ================================================================= (8) multi-host: target_slug != host name
    def test_multi_host_release_whose_target_slug_differs_from_the_host_name_flows(self) -> None:
        w = self.world
        base_site = w.site(f"slugb-{self.tag}", _FX.services_yml(alpha_keep=False), slug_a="alpha-mac")
        rel, hwm = w.human_release_1(base_site, f"slug-{self.tag}", head=HEAD1, merge=MERGE1)
        cand_site = w.site(f"slugc-{self.tag}", _FX.services_yml(alpha_keep=True), slug_a="alpha-mac")
        cand = w.job_a(cand_site, f"slugc-{self.tag}", head=HEAD2, run_id=f"gha-ja-slugc-{self.tag}")
        prev = (rel, hwm, base_site)
        out, custody, ledger = self._issue_in(cand, prev)
        receipt = json.loads(out.receipt)
        self.assertEqual(sorted(receipt["candidate_goals"]), ["alpha-mac", "host-b"])  # keyed by slug, not host name
        self.assertEqual(sorted(receipt["baseline_goals"]), ["alpha-mac", "host-b"])
        self.assertNotEqual(receipt["candidate_goals"]["alpha-mac"]["host_key"], receipt["candidate_goals"]["host-b"]["host_key"])
        self.assertTrue((cand.out / "targets" / "alpha-mac.goal.json").exists() or any(cand.out.rglob("alpha-mac.goal.json")))
        policy = self.policy(out, custody, ledger)
        eval_res, bdir = self.b_prime(policy, cand=cand, prev=prev)
        ver, _ = self.job_b(policy, eval_res, bdir, cand=cand, prev=prev)
        self.assertEqual(ver.targets.version, 2)
        # a receipt whose slug and host-name keys are crossed over is refused by the exact identity comparison
        crossed = copy.deepcopy(receipt)
        crossed["candidate_goals"] = {
            "host-a": crossed["candidate_goals"]["alpha-mac"],
            "host-b": crossed["candidate_goals"]["host-b"],
        }
        bad = w.write(f"receipt-crossed-{self.tag}.json", _sign_doc(crossed, w.ver_s))
        bad_policy = _RP.VerifyPatchPolicy(
            receipt_path=bad, ledger_path=ledger, expected_custody_sha256=custody.commitment_sha256(),
            proposer_key_ids=custody.proposer_key_ids,
        )
        with self.assertRaises(_RP.ReleasePipelineError):
            self.b_prime(bad_policy, cand=cand, prev=prev, tag="-crossed")

    # ================================================================= shipped CLI wiring (real argv -> run_job_b_prime / run_job_b)
    def _cli_common(self, cand: _JobA) -> list[str]:
        w = self.world
        return [
            "--site-repo", SITE_REPO,
            "--gate-tools-tendcf-rev", w.rev,
            "--base-trust-root", str(w.tr_path),
            "--tuf-root", str(w.tuf_root_path),
            "--site-lock", str(cand.site.dir / "site.lock"),
            "--previous-site-lock", str(w.base_site.dir / "site.lock"),
            "--manifest", str(cand.manifest),
            "--artifacts-dir", str(cand.out),
            "--previous-release-version", "1",
            "--previous-release-dir", str(w.rel1),
            "--previous-hwm", "/unused/hwm.json",
            "--plugins-toml", str(w.plugins),
            "--previous-plugins-toml", str(w.plugins),
            "--pin-repo", f"tendcf={w.pins['tendcf']}",
        ]

    def _cli(self, argv: list[str], *, test_clock: bool = True) -> tuple[int, str]:
        w = self.world
        keys = {"/unused/att.pem": w.att_s, "/unused/t.pem": w.tgt_s, "/unused/s.pem": w.snap_s, "/unused/ts.pem": w.ts_s}
        err = io.StringIO()
        env = {"TENDCF_ALLOW_TEST_CLOCK": "1"} if test_clock else {}
        with contextlib.ExitStack() as stack:
            stack.enter_context(mock.patch.dict(os.environ, env))
            if not test_clock:
                os.environ.pop("TENDCF_ALLOW_TEST_CLOCK", None)
            stack.enter_context(mock.patch.object(_RP._TUF, "OpenSSLEd25519Signer", side_effect=lambda p, *a, **k: keys[str(p)]))
            stack.enter_context(mock.patch.object(_RP, "_load_required_hwm_if_set", return_value=w.hwm1))
            stack.enter_context(contextlib.redirect_stderr(err))
            stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
            rc = _RP.main(argv)
        return rc, err.getvalue()

    def _cli_bprime(self, policy: Any, tag: str, *, attestation: Path | None, require: bool = True, test_clock: bool = True, extra: tuple[str, ...] = ()) -> tuple[int, str, Path]:
        cand = self.cand
        out_dir = self.world.root / f"jbp-cli-{self.tag}{tag}"
        argv = [
            "job-b-prime", *self._cli_common(cand),
            "--base-commit", MERGE1, "--head-commit", cand.head, "--head-tree", cand.site.tree,
            "--job-b-prime-run-id", f"gha-bp-cli-{self.tag}{tag}", "--expected-job-a-run-id", cand.run_id,
            "--output-dir", str(out_dir), "--attestation-key-pem", "/unused/att.pem",
            "--now", NOW.strftime("%Y-%m-%dT%H:%M:%SZ"),
        ]
        if require:
            argv.append("--require-origin-attestation")
        if attestation is not None:
            argv += ["--origin-attestation", str(attestation)]
        if policy is not None:
            argv += [
                "--verify-patch-receipt", str(policy.receipt_path), "--verify-patch-ledger", str(policy.ledger_path),
                "--verify-patch-custody-sha256", policy.expected_custody_sha256,
            ]
            for k in policy.proposer_key_ids:
                argv += ["--verify-patch-proposer-key", k]
        argv += list(extra)
        rc, err = self._cli(argv, test_clock=test_clock)
        return rc, err, out_dir

    def _cli_job_b(self, policy: Any, eval_res: Any, bdir: Path, tag: str, *, attestation: Path | None, bp_run_id: str, require: bool = True, break_glass: bool = False) -> tuple[int, str, Path]:
        w, cand = self.world, self.cand
        hr = w.human_review(f"cli-{self.tag}{tag}", cand.head, cand.site.tree, cand.run_id, bp_run_id, eval_res.preview_sha256)
        rel = w.root / f"rel-cli-{self.tag}{tag}"
        argv = [
            "job-b", *self._cli_common(cand),
            "--expected-base-commit", MERGE1, "--approved-head-commit", cand.head, "--merge-commit", MERGE2,
            "--merged-tree", cand.site.tree, "--expected-job-a-run-id", cand.run_id,
            "--expected-job-b-prime-run-id", bp_run_id,
            "--human-review", str(hr), "--approval", str(bdir / "job-b-prime-approval.json"),
            "--output-release-dir", str(rel),
            "--targets-key-pem", "/unused/t.pem", "--snapshot-key-pem", "/unused/s.pem", "--timestamp-key-pem", "/unused/ts.pem",
            "--now", NOW.strftime("%Y-%m-%dT%H:%M:%SZ"),
        ]
        if break_glass:
            argv.append("--break-glass")
        if require:
            argv.append("--require-origin-attestation")
        if attestation is not None:
            argv += ["--origin-attestation", str(attestation)]
        if policy is not None:
            argv += [
                "--verify-patch-receipt", str(policy.receipt_path), "--verify-patch-ledger", str(policy.ledger_path),
                "--verify-patch-custody-sha256", policy.expected_custody_sha256,
            ]
            for k in policy.proposer_key_ids:
                argv += ["--verify-patch-proposer-key", k]
        rc, err = self._cli(argv)
        return rc, err, rel

    def test_cli_requires_the_attestation_when_asked_even_for_break_glass_and_runs_with_it(self) -> None:
        (out, custody), ledger = self.issue()
        policy = self.policy(out, custody, ledger)
        gen = self.attest("generated")
        # omission through the shipped CLI flags: refused before anything is signed
        rc, err, odir = self._cli_bprime(policy, "-omit", attestation=None)
        self.assertEqual(rc, 1, err)
        self.assertIn("attestation is required", err)
        self.assert_no_approval(odir)
        # with the attestation the real CLI path produces a signed approval
        rc, err, odir = self._cli_bprime(policy, "-ok", attestation=gen)
        self.assertEqual(rc, 0, err)
        self.assertTrue((odir / "job-b-prime-approval.json").exists())
        # a generated attestation with the verify_patch flags omitted is refused at the CLI too
        rc, err, odir = self._cli_bprime(None, "-nopol", attestation=gen)
        self.assertEqual((rc, "must supply the verify_patch policy" in err), (1, True), err)
        # Job B through the CLI, break-glass included
        eval_h, bdir_h = self.b_prime(None, tag="-h")
        for bg in (False, True):
            rc, err, rel = self._cli_job_b(None, eval_h, bdir_h, f"-omit{int(bg)}", attestation=None, break_glass=bg, bp_run_id=f"gha-bp-{self.tag}-h")
            self.assertEqual(rc, 1, err)
            self.assertIn("attestation is required", err)
            self.assertFalse(rel.exists())
        rc, err, rel = self._cli_job_b(policy, eval_h, bdir_h, "-bg", attestation=gen, break_glass=True, bp_run_id=f"gha-bp-{self.tag}-h")
        self.assertEqual(rc, 1, err)
        self.assertIn("never use break-glass", err)
        self.assertFalse(rel.exists())
        eval_ok, bdir_ok = self.b_prime(policy, tag="-ok2", attestation=gen, no_origin_flag=True)
        rc, err, rel = self._cli_job_b(policy, eval_ok, bdir_ok, "-ok", attestation=gen, bp_run_id=f"gha-bp-{self.tag}-ok2")
        self.assertEqual(rc, 0, err)
        self.assertTrue((rel / "targets.json").exists() or any(rel.glob("*targets*.json")))

    def test_cli_now_override_is_refused_for_signing_commands_without_the_test_clock_env(self) -> None:
        hum = self.attest("human")
        rc, err, odir = self._cli_bprime(None, "-clock", attestation=hum, test_clock=False)
        self.assertEqual(rc, 1, err)
        self.assertIn("TENDCF_ALLOW_TEST_CLOCK", err)
        self.assert_no_approval(odir)
        rc, err, _ = self._cli_bprime(None, "-clock-ok", attestation=hum, test_clock=True)
        self.assertEqual(rc, 0, err)
        saved = os.environ.pop("TENDCF_ALLOW_TEST_CLOCK", None)
        try:
            with mock.patch.object(_RP, "run_job_b") as run_b:
                rc, err = self._cli(
                    ["job-b", *self._cli_common(self.cand), "--approved-head-commit", self.cand.head, "--merge-commit", MERGE2,
                     "--merged-tree", self.cand.site.tree, "--output-release-dir", str(self.world.root / "x-rel"),
                     "--human-review", "/unused/hr.json", "--targets-key-pem", "/unused/t.pem",
                     "--snapshot-key-pem", "/unused/s.pem", "--timestamp-key-pem", "/unused/ts.pem",
                     "--now", NOW.strftime("%Y-%m-%dT%H:%M:%SZ")],
                    test_clock=False,
                )
            run_b.assert_not_called()
            self.assertEqual(rc, 1, err)
            self.assertIn("TENDCF_ALLOW_TEST_CLOCK", err)
        finally:
            if saved is not None:
                os.environ["TENDCF_ALLOW_TEST_CLOCK"] = saved


class ShippedWorkflowTests(unittest.TestCase):
    """The embedded `job-b-prime` / `job-b` snippets of `deploy/ci/site-private-release.yml`, executed for real
    (only the final `subprocess.call` is intercepted) against fixture release-store trees."""

    HEAD = "d" * 40

    @classmethod
    def setUpClass(cls) -> None:
        import yaml

        raw = (REPO / "deploy" / "ci" / "site-private-release.yml").read_text(encoding="utf-8")
        doc = yaml.safe_load(raw)
        cls.snippets: dict[str, str] = {}
        for job in doc["jobs"].values():
            for step in job["steps"]:
                run = str(step.get("run", ""))
                for sn in re.findall(r"python3(?:\s+-[IS])*\s+-c\s+'(.*?)'", run, re.DOTALL):
                    for cmd in ("job-b-prime", "job-b"):
                        if f'"gate-tools/tools/release_pipeline.py", "{cmd}",' in sn:
                            cls.snippets[cmd] = sn
        assert set(cls.snippets) == {"job-b-prime", "job-b"}, sorted(cls.snippets)

    def run_snippet(self, which: str, files: dict[str, str], extra_env: dict[str, str] | None = None) -> tuple[list[str] | None, Any]:
        env = {
            "PREV_VER": "1", "SITE_REPO": SITE_REPO, "BASE_COMMIT": MERGE1, "HEAD_COMMIT": self.HEAD, "HEAD_TREE": "e" * 40,
            "JOB_BP_RUN_ID": "gha-1-1", "JOB_A_RUN_ID": "gha-ja", "GATE_TOOLS_REV": "f" * 40, "GATE_TOOLS_TREE": "a" * 40,
            "BOOTSTRAP_RUN_ID": "gha-bs", "KEY_FILE": "/k.pem", "APPROVED_HEAD_COMMIT": self.HEAD, "PRE_MERGE_BASE": MERGE1,
            "MERGE_COMMIT": MERGE2, "MERGED_TREE": "e" * 40, "EXPECTED_JOB_A_RUN_ID": "gha-ja", "EXPECTED_JOB_BP_RUN_ID": "gha-1-1",
            "EXPECTED_PREVIEW_SHA": "sha256:" + "0" * 64, "APPROVAL_FILE": "release-store/approvals/x/approval.json",
            "HUMAN_REVIEW_FILE": "hr.json", "T_KEY": "/t", "S_KEY": "/s", "TS_KEY": "/ts",
        }
        env.update(extra_env or {})
        files = {"head/site.lock": '{"inputs": {"tendcf": {}}}', "merged/site.lock": '{"inputs": {"tendcf": {}}}', **files}
        calls: list[list[str]] = []
        with tempfile.TemporaryDirectory(prefix="i205-wf-") as tmp:
            for name, data in files.items():
                path = Path(tmp) / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(data, encoding="utf-8")
            cwd = os.getcwd()
            os.chdir(tmp)
            try:
                with mock.patch.dict(os.environ, env, clear=False):
                    os.environ.pop("TENDCF_VERIFY_PATCH_LEDGER", None)
                    os.environ.update(extra_env or {})
                    with mock.patch("subprocess.call", side_effect=lambda cmd, *a, **k: calls.append(list(cmd)) or 0):
                        try:
                            exec(compile(self.snippets[which], f"<workflow {which}>", "exec"), {"__name__": "__main__"})
                            code: Any = None
                        except SystemExit as exc:
                            code = exc.code
            finally:
                os.chdir(cwd)
        return (calls[0] if calls else None), code

    def origin_files(self, origin: str | None, *, evidence: bool = True) -> dict[str, str]:
        files: dict[str, str] = {}
        if origin is not None:
            files[f"release-store/origin-attestations/{self.HEAD}.json"] = json.dumps({"change_origin": origin})
        if origin == "generated" and evidence:
            d = f"release-store/verify-patch/{self.HEAD}"
            files[f"{d}/verify-patch-receipt.json"] = "{}"
            files[f"{d}/custody.sha256"] = "sha256:" + "c" * 64 + "\n"
            files[f"{d}/proposer-keys.txt"] = "ed25519:" + "1" * 64 + "\ned25519:" + "2" * 64 + "\n"
        return files

    def test_both_invocations_always_require_the_attestation_and_pass_it_when_present(self) -> None:
        for which in ("job-b-prime", "job-b"):
            for origin in (None, "human"):
                with self.subTest(job=which, origin=origin):
                    cmd, code = self.run_snippet(which, self.origin_files(origin))
                    self.assertEqual(code, 0)
                    assert cmd is not None
                    self.assertEqual(cmd.count("--require-origin-attestation"), 1)
                    if origin is None:  # absent attestation: the tool itself refuses (flag still present)
                        self.assertNotIn("--origin-attestation", cmd)
                    else:
                        i = cmd.index("--origin-attestation")
                        self.assertEqual(cmd[i + 1], f"release-store/origin-attestations/{self.HEAD}.json")
                    self.assertFalse([a for a in cmd if a.startswith("--verify-patch-")], cmd)
                    self.assertNotIn("--change-origin", cmd)  # no caller-chosen flag substitutes for the attestation

    def test_generated_attestation_adds_the_verify_patch_evidence_and_needs_the_private_ledger(self) -> None:
        for which in ("job-b-prime", "job-b"):
            with self.subTest(job=which):
                cmd, code = self.run_snippet(which, self.origin_files("generated"), {"TENDCF_VERIFY_PATCH_LEDGER": "/priv/ledger/attempts.json"})
                self.assertEqual(code, 0)
                assert cmd is not None
                d = f"release-store/verify-patch/{self.HEAD}"
                for flag, val in (
                    ("--verify-patch-receipt", f"{d}/verify-patch-receipt.json"),
                    ("--verify-patch-ledger", "/priv/ledger/attempts.json"),
                    ("--verify-patch-custody-sha256", "sha256:" + "c" * 64),
                ):
                    self.assertEqual(cmd[cmd.index(flag) + 1], val)
                keys = [cmd[i + 1] for i, a in enumerate(cmd) if a == "--verify-patch-proposer-key"]
                self.assertEqual(keys, ["ed25519:" + "1" * 64, "ed25519:" + "2" * 64])
                self.assertIn("--require-origin-attestation", cmd)
                # no operator-private ledger configured: the step fails closed before invoking the tool
                cmd, code = self.run_snippet(which, self.origin_files("generated"))
                self.assertIsNone(cmd)
                self.assertIn("TENDCF_VERIFY_PATCH_LEDGER", str(code))
                # evidence missing: the step fails (never silently drops to the human path)
                with self.assertRaises(FileNotFoundError):
                    self.run_snippet(which, self.origin_files("generated", evidence=False), {"TENDCF_VERIFY_PATCH_LEDGER": "/l"})

    def test_the_shipped_workflow_never_passes_a_caller_chosen_change_origin_or_break_glass(self) -> None:
        raw = (REPO / "deploy" / "ci" / "site-private-release.yml").read_text(encoding="utf-8")
        self.assertNotIn("--change-origin", raw)
        self.assertNotIn("--break-glass", raw)
        self.assertEqual(raw.count('cmd.append("--require-origin-attestation")'), 2)


class LedgerReaderTests(unittest.TestCase):
    """`_read_verify_patch_ledger`: the pipeline's own hardened, no-follow reader of the trusted ledger."""

    CHAIN = "sha256:" + "ab" * 32

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="i205-ledger-")
        self.addCleanup(self._tmp.cleanup)
        self.dir = Path(self._tmp.name) / "ledger"
        self.dir.mkdir(mode=0o700)
        os.chmod(self.dir, 0o700)
        self.path = self.dir / "attempts.json"

    def doc(self, chains: dict[str, Any]) -> bytes:
        return _TUF.jcs_bytes({"schema_version": 1, "ledger_kind": _RP.VERIFY_PATCH_LEDGER_KIND, "chains": chains})

    def write(self, raw: bytes, mode: int = 0o600) -> None:
        self.path.write_bytes(raw)
        os.chmod(self.path, mode)

    def test_valid_ledger_reads_and_large_ledgers_use_the_bounded_read_loop(self) -> None:
        self.write(self.doc({self.CHAIN: {"attempts_started": 1, "receipts": {"sha256:" + "01" * 32: 0}}}))
        self.assertEqual(_RP._read_verify_patch_ledger(self.path)["chains"][self.CHAIN]["attempts_started"], 1)
        chains = {f"sha256:{i:064x}": {"attempts_started": 1, "receipts": {}} for i in range(1500)}  # > one 64 KiB read
        self.write(self.doc(chains))
        self.assertGreater(self.path.stat().st_size, 1 << 16)
        self.assertEqual(len(_RP._read_verify_patch_ledger(self.path)["chains"]), 1500)

    def test_missing_symlinked_fifo_oversized_and_loose_ledgers_are_refused(self) -> None:
        with self.assertRaisesRegex(_RP.ReleasePipelineError, "unavailable"):
            _RP._read_verify_patch_ledger(self.path)  # missing is never "empty"
        real = self.dir / "real.json"
        real.write_bytes(self.doc({}))
        os.chmod(real, 0o600)
        self.path.symlink_to(real)
        with self.assertRaisesRegex(_RP.ReleasePipelineError, "unavailable"):
            _RP._read_verify_patch_ledger(self.path)
        self.path.unlink()
        os.mkfifo(self.path, 0o600)
        with self.assertRaisesRegex(_RP.ReleasePipelineError, "private regular file"):
            _RP._read_verify_patch_ledger(self.path)  # opened O_NONBLOCK: must not hang waiting for a writer
        self.path.unlink()
        self.write(b"x" * (_RP.MAX_VERIFY_PATCH_LEDGER_BYTES + 1))
        with self.assertRaisesRegex(_RP.ReleasePipelineError, "too large"):
            _RP._read_verify_patch_ledger(self.path)
        self.write(self.doc({}), mode=0o640)
        with self.assertRaisesRegex(_RP.ReleasePipelineError, "private regular file"):
            _RP._read_verify_patch_ledger(self.path)

    def test_directory_and_ancestor_trust_is_checked_from_the_root_down(self) -> None:
        self.write(self.doc({}))
        os.chmod(self.dir, 0o770)
        with self.assertRaisesRegex(_RP.ReleasePipelineError, "closed to group/other"):
            _RP._read_verify_patch_ledger(self.path)
        os.chmod(self.dir, 0o700)
        parent = self.dir.parent
        os.chmod(parent, 0o777)  # non-sticky, world-writable ancestor: another user could swap the leaf directory
        try:
            with self.assertRaisesRegex(_RP.ReleasePipelineError, "writable ancestor"):
                _RP._read_verify_patch_ledger(self.path)
        finally:
            os.chmod(parent, 0o700)
        _RP._read_verify_patch_ledger(self.path)

    def test_invalid_ledger_file_names_are_refused(self) -> None:
        for bad in ("/", "", "..", str(self.dir) + "/", str(self.dir) + "/.", str(self.dir / "..")):
            with self.subTest(path=bad):
                with self.assertRaisesRegex(_RP.ReleasePipelineError, "invalid verify_patch attempt ledger file name"):
                    _RP._read_verify_patch_ledger(Path(bad) if bad.startswith(("/.", "..")) or bad in ("", "/") else bad)  # type: ignore[arg-type]

    def test_strict_structure_one_receipt_per_attempt_no_extra_keys_no_bools(self) -> None:
        r1, r2 = "sha256:" + "01" * 32, "sha256:" + "02" * 32
        bad_chains: list[dict[str, Any]] = [
            {self.CHAIN: {"attempts_started": 2, "receipts": {r1: 0, r2: 0}}},  # two receipts, one attempt
            {self.CHAIN: {"attempts_started": 2, "receipts": {r1: True}}},
            {self.CHAIN: {"attempts_started": True, "receipts": {}}},
            {self.CHAIN: {"attempts_started": 4, "receipts": {}}},
            {self.CHAIN: {"attempts_started": 1, "receipts": {r1: 0, r2: 1}}},  # more receipts than attempts
            {self.CHAIN: {"attempts_started": 1, "receipts": {r1: 1}}},  # attempt never reserved
            {self.CHAIN: {"attempts_started": 1, "receipts": {"nope": 0}}},
            {self.CHAIN: {"attempts_started": 1, "receipts": {}, "extra": 1}},
            {self.CHAIN: {"attempts_started": 1}},
            {"not-a-chain": {"attempts_started": 1, "receipts": {}}},
        ]
        for chains in bad_chains:
            with self.subTest(chains=chains):
                self.write(self.doc(chains))
                with self.assertRaisesRegex(_RP.ReleasePipelineError, "malformed"):
                    _RP._read_verify_patch_ledger(self.path)

    # ---- Round 3: the walk never follows a symlink the invoker could have planted (no upfront realpath)
    def test_symlinked_leaf_directory_pointing_at_a_valid_private_directory_is_refused(self) -> None:
        self.write(self.doc({}))
        link = Path(self._tmp.name) / "ledger-link"
        link.symlink_to(self.dir, target_is_directory=True)
        with self.assertRaisesRegex(_RP.ReleasePipelineError, "unavailable|symlink|refused"):
            _RP._read_verify_patch_ledger(link / "attempts.json")

    def test_ancestor_symlink_into_a_valid_private_directory_is_refused_in_an_own_or_world_writable_parent(self) -> None:
        self.write(self.doc({}))
        base = Path(self._tmp.name)
        for label, mode in (("own", 0o700), ("world", 0o777)):
            with self.subTest(parent=label):
                parent = base / f"parent-{label}"
                parent.mkdir()
                alias = parent / "alias"
                alias.symlink_to(base)  # alias -> base, so alias/ledger is the real private directory
                os.chmod(parent, mode)
                try:
                    with self.assertRaises(_RP.ReleasePipelineError):
                        _RP._read_verify_patch_ledger(alias / "ledger" / "attempts.json")
                finally:
                    os.chmod(parent, 0o700)

    def test_root_level_file_name_and_non_canonical_paths_are_refused(self) -> None:
        with self.assertRaisesRegex(_RP.ReleasePipelineError, "below /"):  # the path rule, not "file not found"
            _RP._read_verify_patch_ledger(Path("/attempts.json"))
        for bad in (Path("attempts.json"), Path("relative/attempts.json"), self.dir / ".." / "ledger" / "attempts.json"):
            with self.subTest(path=str(bad)):
                with self.assertRaises(_RP.ReleasePipelineError):
                    _RP._read_verify_patch_ledger(bad)
        with self.assertRaises(_RP.ReleasePipelineError):
            _RP._read_verify_patch_ledger(Path(str(self.path) + "\0x"))

    def test_fstat_oserror_on_the_ledger_file_is_a_pipeline_error_and_every_fd_is_closed_once(self) -> None:
        self.write(self.doc({}))
        real_open, real_fstat, real_close = os.open, os.fstat, os.close
        file_fds: set[int] = set()
        opened: list[int] = []
        closed: list[int] = []

        def spy_open(p: Any, *a: Any, **k: Any) -> int:
            fd = real_open(p, *a, **k)
            opened.append(fd)
            if p == "attempts.json":
                file_fds.add(fd)
            return fd

        def flaky_fstat(fd: Any) -> Any:
            if fd in file_fds:
                raise OSError(5, "Input/output error")
            return real_fstat(fd)

        def spy_close(fd: int) -> None:
            closed.append(fd)
            real_close(fd)

        with mock.patch.object(os, "open", spy_open), mock.patch.object(os, "fstat", flaky_fstat), mock.patch.object(os, "close", spy_close):
            with self.assertRaisesRegex(_RP.ReleasePipelineError, "unreadable"):
                _RP._read_verify_patch_ledger(self.path)
        self.assertTrue(file_fds)  # the fault really hit the ledger file's descriptor
        self.assertEqual(sorted(closed), sorted(opened))  # every descriptor released exactly once per open (fd numbers are reused)

    def _accounting(self, *, fail_close: Any, fail_fstat: Any = None) -> tuple[list[int], list[int], Any]:
        """Spy os.open/os.close; `fail_close(fd, name)` closes then raises ENOSPC, `fail_fstat(fd, name)` raises EIO."""
        import errno

        real_open, real_close, real_fstat = os.open, os.close, os.fstat
        opened: list[int] = []
        closed: list[int] = []
        names: dict[int, Any] = {}

        def spy_open(p: Any, *a: Any, **k: Any) -> int:
            fd = real_open(p, *a, **k)
            opened.append(fd)
            names[fd] = p
            return fd

        def spy_close(fd: int) -> None:
            closed.append(fd)
            real_close(fd)
            if fail_close(fd, names.get(fd)):
                raise OSError(errno.ENOSPC, "No space left on device")

        def spy_fstat(fd: Any) -> Any:
            if fail_fstat is not None and fail_fstat(fd, names.get(fd)):
                raise OSError(errno.EIO, "Input/output error")
            return real_fstat(fd)

        patches = contextlib.ExitStack()
        for attr, fn in (("open", spy_open), ("close", spy_close), ("fstat", spy_fstat)):
            patches.enter_context(mock.patch.object(os, attr, fn))
        return opened, closed, patches

    def test_standalone_close_error_after_a_successful_read_is_a_pipeline_error_and_every_fd_is_closed(self) -> None:
        self.write(self.doc({}))
        for label, pred in (
            ("file", lambda fd, n: n == "attempts.json"),
            ("directory", lambda fd, n: n == "ledger"),  # the leaf directory descriptor of the walk
        ):
            with self.subTest(fd=label):
                opened, closed, patches = self._accounting(fail_close=pred)
                with patches:
                    with self.assertRaisesRegex(_RP.ReleasePipelineError, "could not be released"):
                        _RP._read_verify_patch_ledger(self.path)
                self.assertEqual(sorted(closed), sorted(opened))  # the other descriptor was still closed, none twice
        self.assertEqual(_RP._read_verify_patch_ledger(self.path)["chains"], {})  # and the ledger is undisturbed

    def test_close_error_during_an_existing_eio_refusal_preserves_the_original_refusal(self) -> None:
        import errno

        self.write(self.doc({}))
        opened, closed, patches = self._accounting(fail_close=lambda fd, n: True, fail_fstat=lambda fd, n: n == "attempts.json")
        with patches:
            with self.assertRaisesRegex(_RP.ReleasePipelineError, r"attempt ledger unreadable \(OSError\)") as info:
                _RP._read_verify_patch_ledger(self.path)
        cause = info.exception.__cause__
        self.assertIsInstance(cause, OSError)
        self.assertEqual(cause.errno, errno.EIO)  # the original EIO, not a close failure (ENOSPC)
        self.assertNotIn("released", str(info.exception))
        self.assertEqual(sorted(closed), sorted(opened))

    def test_root_reopen_failure_in_an_absolute_alias_never_double_closes(self) -> None:
        import errno
        import stat as _stat

        real_open, real_close, real_lstat, real_readlink = os.open, os.close, os.lstat, os.readlink
        root_opens: list[int] = []
        closed: list[int] = []

        def fake_open(p: Any, flags: int, *a: Any, **k: Any) -> int:
            if p == "fakealias" and k.get("dir_fd") is not None:
                raise OSError(errno.ELOOP, "Too many levels of symbolic links")
            if p == os.sep:
                if root_opens:
                    raise OSError(errno.EMFILE, "Too many open files")  # the SECOND `/` open (the alias reopen) fails
                root_opens.append(real_open(p, flags))
                return root_opens[0]
            return real_open(p, flags, *a, **k)

        def fake_lstat(p: Any, *a: Any, **k: Any) -> Any:
            if p == "fakealias":
                return os.stat_result((_stat.S_IFLNK | 0o777, 0, 0, 1, 0, 0, 0, 0, 0, 0))  # root-owned symlink
            return real_lstat(p, *a, **k)

        def fake_readlink(p: Any, *a: Any, **k: Any) -> str:
            return "/elsewhere" if p == "fakealias" else real_readlink(p, *a, **k)

        def spy_close(fd: int) -> None:
            closed.append(fd)
            real_close(fd)

        with mock.patch.object(os, "open", fake_open), mock.patch.object(os, "lstat", fake_lstat), \
                mock.patch.object(os, "readlink", fake_readlink), mock.patch.object(os, "close", spy_close):
            with self.assertRaisesRegex(_RP.ReleasePipelineError, "unavailable"):
                _RP._open_verify_patch_ledger_dir("/fakealias/ledger")
        if not root_opens:
            self.skipTest("the walk never opened `/` here")
        self.assertEqual(closed, root_opens)  # the one live descriptor was closed exactly once

    def test_boolean_schema_version_is_refused(self) -> None:
        raw = _TUF.jcs_bytes({"schema_version": True, "ledger_kind": _RP.VERIFY_PATCH_LEDGER_KIND, "chains": {}})
        self.write(raw)
        with self.assertRaisesRegex(_RP.ReleasePipelineError, "malformed|schema"):
            _RP._read_verify_patch_ledger(self.path)

    def test_root_owned_alias_symlinks_in_root_owned_parents_are_the_only_ones_followed(self) -> None:
        # e.g. /var/run -> /run on Linux: a non-leaf, root-owned link inside a root-owned, non-writable parent
        try:
            st_link, st_parent = os.lstat("/var/run"), os.lstat("/var")
        except OSError:
            self.skipTest("no /var/run alias on this host")
        import stat as _stat

        if not (_stat.S_ISLNK(st_link.st_mode) and st_link.st_uid == 0 and st_parent.st_uid == 0 and not st_parent.st_mode & 0o022):
            self.skipTest("/var/run is not a root-owned alias in a root-owned parent here")
        uid_dir = Path("/run/user") / str(os.getuid())
        if not uid_dir.is_dir():
            self.skipTest("no per-user runtime directory")
        ledger = Path(tempfile.mkdtemp(prefix="i205-alias-", dir=uid_dir))
        self.addCleanup(shutil.rmtree, ledger, True)
        os.chmod(ledger, 0o700)
        f = ledger / "attempts.json"
        f.write_bytes(self.doc({}))
        os.chmod(f, 0o600)
        via_alias = Path("/var/run/user") / str(os.getuid()) / ledger.name / "attempts.json"
        self.assertEqual(_RP._read_verify_patch_ledger(via_alias)["chains"], {})


class CliFlagTests(unittest.TestCase):
    def test_policy_flags_are_all_or_nothing(self) -> None:
        parser = _RP._build_parser()
        base = [
            "job-b-prime",
            "--site-repo", SITE_REPO,
            "--head-commit", HEAD2,
            "--head-tree", HEAD2,
            "--job-b-prime-run-id", "gha-bp-cli",
            "--gate-tools-tendcf-rev", HEAD2,
            "--base-trust-root", "/x",
            "--tuf-root", "/x",
            "--site-lock", "/x",
            "--manifest", "/x",
            "--artifacts-dir", "/x",
            "--output-dir", "/x",
            "--attestation-key-pem", "/x",
        ]
        ns = parser.parse_args(base + ["--verify-patch-receipt", "/x"])
        with self.assertRaisesRegex(_RP.ReleasePipelineError, "must be given together"):
            _RP._verify_patch_policy_from_args(ns)
        ns = parser.parse_args(base)
        self.assertIsNone(_RP._verify_patch_policy_from_args(ns))
        ns = parser.parse_args(
            base
            + [
                "--verify-patch-receipt", "/r",
                "--verify-patch-ledger", "/l",
                "--verify-patch-custody-sha256", "sha256:" + "0" * 64,
                "--verify-patch-proposer-key", "ed25519:" + "1" * 64,
            ]
        )
        pol = _RP._verify_patch_policy_from_args(ns)
        self.assertEqual(pol.proposer_key_ids, ("ed25519:" + "1" * 64,))
        self.assertIsNone(ns.change_origin)  # no caller-supplied origin: the signed attestation (or legacy "human") decides
        self.assertIsNone(ns.origin_attestation)
        self.assertFalse(ns.require_origin_attestation)
        ns = parser.parse_args(base + ["--origin-attestation", "/o.json", "--require-origin-attestation"])
        self.assertEqual(ns.origin_attestation, Path("/o.json"))
        self.assertTrue(ns.require_origin_attestation)
        ns = parser.parse_args(base + ["--change-origin", "generated"])
        self.assertEqual(ns.change_origin, "generated")
        with self.assertRaises(SystemExit):
            parser.parse_args(base + ["--change-origin", "robot"])


if __name__ == "__main__":
    unittest.main()
