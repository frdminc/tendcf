"""End-to-end tests for the trusted `verify_patch` handoff into Job B' / Job B (issue #205, `V1`-`V4` / `E6`).

A synthesized or repaired release is declared to the pipeline by the TRUSTED caller (`VerifyPatchPolicy`).
Nothing is mocked around the verifier or the pipeline: the sites are real two-host fixtures compiled by the real
compiler (`compile_fleet_job_a`), the baseline is a real TUF-signed previous release produced by this
repository's own Job B' / Job B, `V1`-`V4` run for real under `run_trusted_verify_patch` (ledger-owned retry
counter, signed receipt), and Job B' / Job B then consume that receipt.

Needs the compiler's third-party dependencies (`rfc8785`, `jsonschema`, `pyyaml`) and `pytest` (for the shared
site fixtures of `compiler/tests/test_verify_patch.py`).  Under the stdlib-only `python3 -I -S` release job
this module skips itself; `compiler/tests/test_issue205_release_handoff_e2e.py` re-exports it into the
compiler's pytest run.
"""

from __future__ import annotations

import copy
import datetime
import importlib.util
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any

REPO = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(REPO / "compiler"))
sys.path.insert(0, str(REPO / "compiler" / "tests"))

try:
    import rfc8785  # noqa: F401
    import yaml  # noqa: F401
    import pytest  # noqa: F401
    from tendcf import verify_patch as vp
    from tendcf.release_job_a import compile_fleet_job_a
except ImportError as _exc:  # pragma: no cover - stdlib-only job
    raise unittest.SkipTest(f"compiler dependencies unavailable: {_exc}") from _exc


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

    def site(self, name: str, services: str) -> "_Site":
        d = self.root / "sites" / name
        pin = vp._sha(vp._build_deterministic_policy_tar_bytes(REPO / "policy"))  # the pipeline pins the real policy tar
        trust = json.loads((REPO / "compiler" / "examples" / "site" / "device-trust.json").read_text(encoding="utf-8"))
        trust["entries"]["policy-tree"]["tree"]["sha256"] = pin
        _FX.write_site(d / "site", services, trust_a=trust)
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

    def previous_baseline(self, rel: Path, hwm: Any, version: int = 1) -> tuple[dict[str, str], str]:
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
        oracle: Any = _FX.keepalive_oracle,
        approved: tuple[Any, ...] = (_FX.FIX_ALPHA,),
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
            "oracle": oracle,
            "oracle_id": "keepalive-oracle-v1",
            "approved_coordinates": approved,
            "approved_baseline_goal_sha256": goals,
            "approved_baseline_head_tree": base_tree,
            "job_a_manifest_path": cand.manifest,
            "job_b_handoff_manifest_sha256": cand.handoff,
            "approved_source_changes": ("services.yml",),
            "pw_dir_resolver": _FX.resolver,
        }
        args.update(over)
        return vp.TrustedVerifyPatchCustody(**args)

    def ledger(self, name: str) -> Path:
        d = self.root / f"ledger-{name}"
        d.mkdir(mode=0o700)
        os.chmod(d, 0o700)
        return d / "attempts.json"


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
            proposer_key_ids=proposers or (self.world.prop_k,),
        )

    def b_prime(self, policy: Any, *, cand: _JobA | None = None, tr_path: Path | None = None, signer: Any = None, tag: str = "") -> tuple[Any, Path]:
        w = self.world
        cand = cand or self.cand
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
            previous_site_lock_path=w.base_site.dir / "site.lock",
            manifest_path=cand.manifest,
            artifacts_dir=cand.out,
            output_dir=out_dir,
            attestation_signer=signer or w.att_s,
            previous_release_version=1,
            previous_release_dir=w.rel1,
            previous_hwm=w.hwm1,
            plugins_toml_path=w.plugins,
            previous_plugins_toml_path=w.plugins,
            pin_repos=w.pins,
            verify_patch_policy=policy,
            now=NOW,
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
    ) -> tuple[Any, Path]:
        w = self.world
        cand = cand or self.cand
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
            previous_site_lock_path=w.base_site.dir / "site.lock",
            manifest_path=cand.manifest,
            artifacts_dir=cand.out,
            output_release_dir=rel,
            targets_signers=targets_signers or (w.tgt_s,),
            snapshot_signers=(w.snap_s,),
            timestamp_signers=(w.ts_s,),
            expected_base_commit=MERGE1,
            expected_job_a_run_id=cand.run_id,
            expected_job_b_prime_run_id=f"gha-bp-{self.tag}{tag}",
            approval_path=bprime_dir / "job-b-prime-approval.json",
            human_review_path=hr,
            previous_release_version=1,
            previous_release_dir=w.rel1,
            previous_hwm=w.hwm1,
            plugins_toml_path=w.plugins,
            previous_plugins_toml_path=w.plugins,
            pin_repos=w.pins,
            verify_patch_policy=policy,
            break_glass=break_glass,
            now=NOW,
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
        (out, custody), ledger = self.issue()
        self.assertEqual(out.result.verdict, vp.Verdict.VERIFIED, out.result.to_dict())
        policy = self.policy(out, custody, ledger, proposers=proposers)
        eval_res, bdir = self.b_prime(policy)
        return out, policy, bdir, eval_res, ledger

    # ================================================================= positive
    def test_clean_synthesized_release_flows_job_b_prime_human_preview_job_b(self) -> None:
        out, policy, bdir, eval_res, ledger = self.passing_bprime()
        self.assertEqual(out.result.attempt, 0)
        self.assertTrue((bdir / "verify-patch-receipt.json").is_file())
        approval = json.loads((bdir / "job-b-prime-approval.json").read_bytes())
        self.assertEqual(approval["verify_patch_receipt_sha256"], out.receipt_sha256)
        ver, rel = self.job_b(policy, eval_res, bdir)
        self.assertEqual(ver.targets.version, 2)
        self.assertTrue((rel / "targets" / "host-a.goal.json").is_file())
        # the signed release is the very Job A output the verifier bound
        self.assertEqual(
            _TUF.sha256_prefixed((rel / "targets" / "host-a.goal.json").read_bytes()),
            out.result.digests["candidate_goal_sha256"]["host-a"],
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
        def empty_oracle(side: str, goals: Any) -> Any:
            return None  # an oracle that evaluated nothing

        (out, custody), ledger = self.issue(oracle=empty_oracle)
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
        forged = dict(goals, **{"host-a": "sha256:" + "ab" * 32})
        (out, _), _ = self.issue(approved_baseline_goal_sha256=forged)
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
            d["baseline_goal_sha256"]["host-a"] = "sha256:" + "cd" * 32

        self._resigned(mut, "baseline does not match the authenticated previous release")

    def test_receipt_baseline_source_tree_must_equal_the_authenticated_release(self) -> None:
        self._resigned(lambda d: d.__setitem__("baseline_head_tree", "f" * 40), "baseline does not match the authenticated previous release")

    def test_receipt_candidate_goal_digests_must_equal_the_artifacts_being_signed(self) -> None:
        def mut(d: dict[str, Any]) -> None:
            d["candidate_goal_sha256"]["host-b"] = "sha256:" + "ef" * 32

        self._resigned(mut, "candidate Goal-Files differ")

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
        self.refused_at_b_prime(policy, "no in-budget record for this chain")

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
        (out, custody), ledger = self.issue()
        policy = self.policy(out, custody, ledger, proposers=(w.cer_k,))  # the proposer would approve its own preview
        self.refused_at_b_prime(policy, "self-approval or covered-signer")

    def test_proposer_key_that_is_a_release_signer_is_refused_at_job_b(self) -> None:
        w = self.world
        # the proposer's key is the TUF targets key: invisible to B' (no release signers yet), caught at signing time
        out, policy, bdir, eval_res, _ = self.passing_bprime(proposers=(w.tgt_k,))
        with self.assertRaisesRegex(_RP.ReleasePipelineError, "self-approval or covered-signer"):
            self.job_b(policy, eval_res, bdir)
        self.assert_nothing_signed(w.root / f"rel-{self.tag}")

    def test_proposer_key_enrolled_as_a_verifier_or_attestation_key_is_refused_at_job_b_prime(self) -> None:
        w = self.world
        (out, custody), ledger = self.issue()
        for key in (w.ver_k, w.att_k):
            policy = self.policy(out, custody, ledger, proposers=(key,), name=f"{self.tag}-{key[-4:]}")
            self.refused_at_b_prime(policy, "self-approval or covered-signer", tag=key[-4:])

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
        w = self.world
        (out, custody), ledger = self.issue()
        policy = self.policy(out, custody, ledger)
        with self.assertRaises(_RP.ReleasePipelineError):
            # previous_release_version=0 (first release) cannot be a repair
            _RP.enforce_verify_patch_gate(
                policy,
                base_trust_root=w.base_tr_doc,
                site_repo=SITE_REPO,
                head_commit=self.cand.head,
                head_tree=self.cand.site.tree,
                job_a_run_id=self.cand.run_id,
                site_lock_sha256=_TUF.sha256_prefixed(self.cand.site.lock),
                previous_release_version=0,
                eval_res=None,  # type: ignore[arg-type]
                approval_signer=w.att_k,
                now=NOW,
            )

    def test_gate_itself_refuses_overlapping_attestation_and_ceremony_roles(self) -> None:
        w = self.world
        (out, custody), ledger = self.issue()
        policy = self.policy(out, custody, ledger)
        eval_res, _ = self.b_prime(policy)
        doc = copy.deepcopy(w.base_tr_doc)
        doc["ceremony_keys"] = [w.cer_k, w.ver_k]  # bypasses the trust-root loader: direct call of the gate
        with self.assertRaisesRegex(_RP.ReleasePipelineError, "attestation_keys and ceremony_keys overlap"):
            _RP.enforce_verify_patch_gate(
                policy,
                base_trust_root=doc,
                site_repo=SITE_REPO,
                head_commit=self.cand.head,
                head_tree=self.cand.site.tree,
                job_a_run_id=self.cand.run_id,
                site_lock_sha256=_TUF.sha256_prefixed(self.cand.site.lock),
                previous_release_version=1,
                eval_res=eval_res,
                approval_signer=w.att_k,
                human_review_signer=w.ver_k,
                now=NOW,
            )

    def test_policy_requires_named_proposer_keys(self) -> None:
        (out, custody), ledger = self.issue()
        policy = self.policy(out, custody, ledger)
        empty = _RP.VerifyPatchPolicy(policy.receipt_path, ledger, custody.commitment_sha256(), ())
        self.refused_at_b_prime(empty, "must name the proposer key ids")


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


if __name__ == "__main__":
    unittest.main()
