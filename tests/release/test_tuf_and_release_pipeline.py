"""Pure-stdlib isolated tests (`python3 -I -S`) for Step 6e TUF & Job B'/Job B release pipeline."""

from __future__ import annotations

import copy
import datetime
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent.parent


def _load_mod(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


_TEST_SIGNER = _load_mod("_t6e_ed_signer", REPO / "tests" / "approval" / "_ed25519_test_signer.py")
_TUF = _load_mod("_t6e_tuf", REPO / "tools" / "tuf_release.py")
_RP = _load_mod("_t6e_rp", REPO / "tools" / "release_pipeline.py")

NOW = datetime.datetime(2026, 11, 29, 14, 0, 0, tzinfo=datetime.timezone.utc)
SITE_REPO = "https://github.com/example/tendcf-private-home"
TENDCF_URL = "https://github.com/frdminc/tendcf"
ACME_URL = "https://github.com/example/acme-recipes"
BASE_COMMIT = "0" * 40
HEAD_COMMIT = "1" * 40
SYNTH_MERGE_COMMIT = "e" * 40
HEAD_TREE = "2" * 40


def _mk_signer(seed_byte: int):
    seed = bytes([seed_byte] * 32)
    pub = _TEST_SIGNER.public_key_from_seed(seed)
    kid = "ed25519:" + pub.hex()
    return _TUF.CallbackSigner(kid, lambda msg, s=seed: _TEST_SIGNER.sign(s, msg)), kid


def _sign_jcs_doc(doc: dict, seed_byte: int) -> bytes:
    signer_obj, kid = _mk_signer(seed_byte)
    body = {k: v for k, v in doc.items() if k != "signature"}
    body["signer"] = kid
    body["sig_alg"] = "ed25519"
    body["signature"] = signer_obj.sign(_TUF.jcs_bytes(body))
    return _TUF.jcs_bytes(body)


def _git(repo: Path, *args: str) -> str:
    env = {
        **os.environ,
        "GIT_AUTHOR_NAME": "tendcf-test",
        "GIT_AUTHOR_EMAIL": "test@example.invalid",
        "GIT_COMMITTER_NAME": "tendcf-test",
        "GIT_COMMITTER_EMAIL": "test@example.invalid",
        "GIT_AUTHOR_DATE": "2026-11-29T12:00:00Z",
        "GIT_COMMITTER_DATE": "2026-11-29T12:00:00Z",
    }
    res = subprocess.run(["git", "-C", os.fspath(repo), *args], capture_output=True, text=True, env=env, check=True)
    return res.stdout.strip()


def _create_test_tendcf_repo(repo: Path, *, origin_url: str = TENDCF_URL) -> dict[str, tuple[str, str]]:
    """Create a real local Git repo with origin URL, master commits (c1, c2, c3 tools), and side branch."""
    repo.mkdir(parents=True, exist_ok=True)
    _git(repo, "init", "-b", "master")
    _git(repo, "remote", "add", "origin", origin_url + ".git")
    (repo / "tools").mkdir()
    (repo / "compiler").mkdir()
    (repo / "tools" / "projector.py").write_text("# v1\n", encoding="utf-8")
    (repo / "compiler" / "app.py").write_text("# v1\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "c1: initial")
    c1 = (_git(repo, "rev-parse", "HEAD"), _git(repo, "rev-parse", "HEAD^{tree}"))

    _git(repo, "checkout", "-b", "side")
    (repo / "compiler" / "side.py").write_text("# side\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "side: unmerged commit")
    c_side = (_git(repo, "rev-parse", "HEAD"), _git(repo, "rev-parse", "HEAD^{tree}"))

    _git(repo, "checkout", "master")
    (repo / "compiler" / "app.py").write_text("# v2\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "c2: compiler-only update")
    c2 = (_git(repo, "rev-parse", "HEAD"), _git(repo, "rev-parse", "HEAD^{tree}"))

    (repo / "tools" / "projector.py").write_text("# v2\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "c3: tools update")
    c3 = (_git(repo, "rev-parse", "HEAD"), _git(repo, "rev-parse", "HEAD^{tree}"))

    return {"c1": c1, "c2": c2, "c3": c3, "side": c_side}


def _create_test_foreign_repo(
    repo: Path,
    *,
    origin_url: str = ACME_URL,
    nix_source: str = "{ services = []; }\n",
) -> tuple[str, str]:
    repo.mkdir(parents=True, exist_ok=True)
    _git(repo, "init", "-b", "main")
    _git(repo, "remote", "add", "origin", origin_url)
    (repo / "services.yml").write_text("services: []\n", encoding="utf-8")
    (repo / "recipe.nix").write_text(nix_source, encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "acme v1")
    return _git(repo, "rev-parse", "HEAD"), _git(repo, "rev-parse", "HEAD^{tree}")


def _example_goal(
    host_name: str,
    host_key: str,
    *,
    extra_service_cmd: str = "/usr/bin/true",
    privilege_drop: bool = False,
    policy_bytes: bytes | None = b"policy-v1",
) -> dict:
    goal = json.loads((REPO / "examples" / "goal-file.json").read_text(encoding="utf-8"))
    goal["host"] = host_key
    if policy_bytes is not None:
        goal["domains"]["device-trust"]["entries"]["policy-tree"]["tree"]["sha256"] = _TUF.sha256_prefixed(policy_bytes)
    sup_entries = goal["domains"]["supervision"]["entries"]["service"]
    for svc_id in sorted(sup_entries.keys()):
        if sup_entries[svc_id].get("state") == "present":
            sup_entries[svc_id]["command"] = [extra_service_cmd]
            break
    if privilege_drop:
        goal["domains"]["device-trust"]["entries"]["agent"]["tendcf-agent"]["version"] = "ops-v2.0.0"
    return goal


class TufReleaseTests(unittest.TestCase):
    def setUp(self) -> None:
        self.root_s1, self.root_k1 = _mk_signer(0x11)
        self.root_s2, self.root_k2 = _mk_signer(0x12)
        self.root_s3, self.root_k3 = _mk_signer(0x13)
        self.root_s4, self.root_k4 = _mk_signer(0x14)
        self.tgt_s, self.tgt_k = _mk_signer(0x21)
        self.snap_s, self.snap_k = _mk_signer(0x22)
        self.ts_s, self.ts_k = _mk_signer(0x23)

        self.root_v1 = _TUF.build_root_metadata(
            version=1,
            expires=NOW + datetime.timedelta(days=365),
            roles={
                "root": _TUF.TufRoleSpec(keyids=(self.root_k1, self.root_k2, self.root_k3), threshold=2),
                "targets": _TUF.TufRoleSpec(keyids=(self.tgt_k,), threshold=1),
                "snapshot": _TUF.TufRoleSpec(keyids=(self.snap_k,), threshold=1),
                "timestamp": _TUF.TufRoleSpec(keyids=(self.ts_k,), threshold=1),
            },
            signers=(self.root_s1, self.root_s2),
        )

    def _stage_release(
        self,
        rel_dir: Path,
        version: int,
        *,
        root_bytes: bytes | None = None,
        prev_hwm=None,
        custom_overrides=None,
        policy_body: bytes | None = None,
        now: datetime.datetime = NOW,
    ):
        tdir = rel_dir / "targets"
        tdir.mkdir(parents=True, exist_ok=True)
        g_bytes = (REPO / "examples" / "goal-file.json").read_bytes()
        p_bytes = policy_body if policy_body is not None else f"deterministic-policy-v{version}".encode("utf-8")
        (tdir / "host-a.goal.json").write_bytes(g_bytes)
        (tdir / "policy-tree.tar").write_bytes(p_bytes)
        digests = {
            "targets/host-a.goal.json": (len(g_bytes), _TUF.sha256_hex(g_bytes)),
            "targets/policy-tree.tar": (len(p_bytes), _TUF.sha256_hex(p_bytes)),
        }
        custom = {
            "release_number": version,
            "site_repo": SITE_REPO,
            "site_private_commit": HEAD_COMMIT,
            "approved_head_commit": HEAD_COMMIT,
            "site_private_tree": HEAD_TREE,
            "site_lock_sha256": "sha256:" + ("a" * 64),
            "tendcf_rev": "3" * 40,
            "tendcf_tree": "4" * 40,
            "gate_tools_tendcf_rev": "3" * 40,
            "plugin_set": {"in_tree": ["launchd", "yaml"], "out_of_tree": []},
            "signer_backend": "ci-env-secret",
            "signer_path": "job-b-ci",
            "break_glass": False,
            "job_a_run_id": f"gha-a-{version}",
            "job_b_prime_run_id": f"gha-bp-{version}",
            "ceremony_marker_id": None,
        }
        if custom_overrides:
            custom.update(custom_overrides)
        return _TUF.build_and_sign_tuf_release(
            trusted_root_bytes=root_bytes or self.root_v1,
            release_dir=rel_dir,
            target_digests=digests,
            custom=custom,
            release_version=version,
            targets_signers=(self.tgt_s,),
            snapshot_signers=(self.snap_s,),
            timestamp_signers=(self.ts_s,),
            previous_hwm=prev_hwm,
            now=now,
        )

    def test_tuf_root_rotation_and_h10_chain_continuity(self) -> None:
        root_v2_good = _TUF.build_root_metadata(
            version=2,
            expires=NOW + datetime.timedelta(days=365),
            roles={
                "root": _TUF.TufRoleSpec(keyids=(self.root_k1, self.root_k2, self.root_k4), threshold=2),
                "targets": _TUF.TufRoleSpec(keyids=(self.tgt_k,), threshold=1),
                "snapshot": _TUF.TufRoleSpec(keyids=(self.snap_k,), threshold=1),
                "timestamp": _TUF.TufRoleSpec(keyids=(self.ts_k,), threshold=1),
            },
            signers=(self.root_s1, self.root_s2, self.root_s4),
        )
        verified_v2 = _TUF.verify_root_chain(self.root_v1, root_updates=(root_v2_good,), now=NOW)
        self.assertEqual(verified_v2.version, 2)
        self.assertEqual(verified_v2.chain_digests[2], _TUF.sha256_hex(root_v2_good))

        root_v2_evil = _TUF.build_root_metadata(
            version=2,
            expires=NOW + datetime.timedelta(days=366),
            roles={
                "root": _TUF.TufRoleSpec(keyids=(self.root_k1, self.root_k2, self.root_k3), threshold=2),
                "targets": _TUF.TufRoleSpec(keyids=(self.tgt_k,), threshold=1),
                "snapshot": _TUF.TufRoleSpec(keyids=(self.snap_k,), threshold=1),
                "timestamp": _TUF.TufRoleSpec(keyids=(self.ts_k,), threshold=1),
            },
            signers=(self.root_s1, self.root_s2),
        )
        root_v3_from_evil = _TUF.build_root_metadata(
            version=3,
            expires=NOW + datetime.timedelta(days=367),
            roles={
                "root": _TUF.TufRoleSpec(keyids=(self.root_k1, self.root_k2, self.root_k3), threshold=2),
                "targets": _TUF.TufRoleSpec(keyids=(self.tgt_k,), threshold=1),
                "snapshot": _TUF.TufRoleSpec(keyids=(self.snap_k,), threshold=1),
                "timestamp": _TUF.TufRoleSpec(keyids=(self.ts_k,), threshold=1),
            },
            signers=(self.root_s1, self.root_s2),
        )
        root_v3_from_good = _TUF.build_root_metadata(
            version=3,
            expires=NOW + datetime.timedelta(days=367),
            roles={
                "root": _TUF.TufRoleSpec(keyids=(self.root_k1, self.root_k2, self.root_k4), threshold=2),
                "targets": _TUF.TufRoleSpec(keyids=(self.tgt_k,), threshold=1),
                "snapshot": _TUF.TufRoleSpec(keyids=(self.snap_k,), threshold=1),
                "timestamp": _TUF.TufRoleSpec(keyids=(self.ts_k,), threshold=1),
            },
            signers=(self.root_s1, self.root_s2, self.root_s4),
        )

        with tempfile.TemporaryDirectory() as td:
            r1_dir = Path(td) / "rel-1"
            r2_dir = Path(td) / "rel-2"
            v1 = self._stage_release(r1_dir, 1, root_bytes=root_v2_good)
            hwm_at_v2 = v1.next_high_water_mark
            self._stage_release(r2_dir, 2, root_bytes=root_v3_from_evil)

            with self.assertRaisesRegex(_TUF.TufReleaseError, "root continuity failure"):
                _TUF.verify_tuf_release(
                    trusted_root_bytes=self.root_v1,
                    timestamp_bytes=(r2_dir / "timestamp.json").read_bytes(),
                    snapshot_bytes=(r2_dir / "snapshot.json").read_bytes(),
                    targets_bytes=(r2_dir / "targets.json").read_bytes(),
                    release_dir=r2_dir,
                    root_updates=(root_v2_evil, root_v3_from_evil),
                    high_water_mark=hwm_at_v2,
                    now=NOW,
                )

            v2_ok = _TUF.verify_tuf_release(
                trusted_root_bytes=self.root_v1,
                timestamp_bytes=(r2_dir / "timestamp.json").read_bytes(),
                snapshot_bytes=(r2_dir / "snapshot.json").read_bytes(),
                targets_bytes=(r2_dir / "targets.json").read_bytes(),
                release_dir=r2_dir,
                root_updates=(root_v2_good, root_v3_from_good),
                high_water_mark=hwm_at_v2,
                now=NOW,
            )
            self.assertEqual(v2_ok.root.version, 3)

    def test_tuf_hwm_locking_cas_refresh_timestamp_and_client_expiry(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            r1_dir = Path(td) / "rel-1"
            r1_alt_dir = Path(td) / "rel-1-alt"
            hwm_p = Path(td) / "hwm.json"

            self._stage_release(r1_dir, 1)
            v1_adv = _TUF.verify_and_advance_high_water_mark(
                hwm_p,
                trusted_root_bytes=self.root_v1,
                timestamp_bytes=(r1_dir / "timestamp.json").read_bytes(),
                snapshot_bytes=(r1_dir / "snapshot.json").read_bytes(),
                targets_bytes=(r1_dir / "targets.json").read_bytes(),
                release_dir=r1_dir,
                now=NOW,
            )
            hwm1 = _TUF.load_high_water_mark(hwm_p)
            self.assertEqual(hwm1, v1_adv.next_high_water_mark)

            # Same-version equivocation -> REFUSED!
            v1_alt = self._stage_release(r1_alt_dir, 1, policy_body=b"alternate-v1-equivocation")
            with self.assertRaisesRegex(_TUF.TufReleaseError, "equivocation"):
                _TUF.save_high_water_mark(hwm_p, v1_alt.next_high_water_mark)

            # H6: 24 hours later, client STILL refuses expired timestamp (freeze attack rejected),
            # and allow_expired_online_metadata=True WITHOUT HWM is REFUSED!
            day_later = NOW + datetime.timedelta(hours=24)
            with self.assertRaisesRegex(_TUF.TufReleaseError, "freeze attack rejected"):
                _TUF.verify_tuf_release(
                    trusted_root_bytes=self.root_v1,
                    timestamp_bytes=(r1_dir / "timestamp.json").read_bytes(),
                    snapshot_bytes=(r1_dir / "snapshot.json").read_bytes(),
                    targets_bytes=(r1_dir / "targets.json").read_bytes(),
                    release_dir=r1_dir,
                    high_water_mark=hwm1,
                    now=day_later,
                )
            with self.assertRaisesRegex(_TUF.TufReleaseError, "requires a durable high_water_mark"):
                _TUF.verify_tuf_release(
                    trusted_root_bytes=self.root_v1,
                    timestamp_bytes=(r1_dir / "timestamp.json").read_bytes(),
                    snapshot_bytes=(r1_dir / "snapshot.json").read_bytes(),
                    targets_bytes=(r1_dir / "targets.json").read_bytes(),
                    release_dir=r1_dir,
                    allow_expired_online_metadata=True,
                    now=day_later,
                )

            # M3: allow_expired_online_metadata=True REFUSES metadata ahead of durable HWM!
            r2_dir = Path(td) / "rel-2"
            self._stage_release(r2_dir, 2, prev_hwm=hwm1, now=day_later)
            with self.assertRaisesRegex(_TUF.TufReleaseError, "exact durable HWM"):
                _TUF.verify_tuf_release(
                    trusted_root_bytes=self.root_v1,
                    timestamp_bytes=(r2_dir / "timestamp.json").read_bytes(),
                    snapshot_bytes=(r2_dir / "snapshot.json").read_bytes(),
                    targets_bytes=(r2_dir / "targets.json").read_bytes(),
                    release_dir=r2_dir,
                    high_water_mark=hwm1,
                    allow_expired_online_metadata=True,
                    now=day_later,
                )
            with self.assertRaisesRegex(_TUF.TufReleaseError, "exact durable HWM"):
                _TUF.refresh_online_metadata(
                    trusted_root_bytes=self.root_v1,
                    release_dir=r2_dir,
                    hwm_path=hwm_p,
                    timestamp_signers=(self.ts_s,),
                    snapshot_signers=(self.snap_s,),
                    now=day_later,
                )

            # H6: refresh_online_metadata refreshes timestamp + snapshot after 24h idle -> client accepts!
            refreshed = _TUF.refresh_online_metadata(
                trusted_root_bytes=self.root_v1,
                release_dir=r1_dir,
                hwm_path=hwm_p,
                timestamp_signers=(self.ts_s,),
                snapshot_signers=(self.snap_s,),
                now=day_later,
            )
            self.assertEqual(refreshed.timestamp_version, 2)
            self.assertEqual(refreshed.snapshot_version, 2)
            client_ok = _TUF.verify_tuf_release(
                trusted_root_bytes=self.root_v1,
                timestamp_bytes=(r1_dir / "timestamp.json").read_bytes(),
                snapshot_bytes=(r1_dir / "snapshot.json").read_bytes(),
                targets_bytes=(r1_dir / "targets.json").read_bytes(),
                release_dir=r1_dir,
                high_water_mark=hwm1,
                now=day_later,
            )
            self.assertEqual(client_ok.targets.version, 1)

    def test_openssl_constant_time_signer_and_mode_enforcement(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            key_p = Path(td) / "ed.pem"
            openssl_bin = _TUF._find_openssl_ed25519()
            subprocess.run([openssl_bin, "genpkey", "-algorithm", "ED25519", "-out", str(key_p)], check=True)
            os.chmod(key_p, 0o644)
            with self.assertRaisesRegex(_TUF.TufReleaseError, "overly permissive mode"):
                _TUF.OpenSSLEd25519Signer(key_p, openssl_bin=openssl_bin)

            os.chmod(key_p, 0o600)
            signer_obj = _TUF.OpenSSLEd25519Signer(key_p, openssl_bin=openssl_bin)
            sig = signer_obj.sign(b"tendcf-tuf-targets-v1\x00test-payload")
            self.assertTrue(sig.startswith("ed25519-sig:"))


class ReleasePipelineTests(unittest.TestCase):
    def setUp(self) -> None:
        self.cer_s, self.cer_k = _mk_signer(0x41)
        self.att_s, self.att_k = _mk_signer(0x42)
        self.root_s1, self.root_k1 = _mk_signer(0x51)
        self.root_s2, self.root_k2 = _mk_signer(0x52)
        self.tgt_s, self.tgt_k = _mk_signer(0x53)
        self.snap_s, self.snap_k = _mk_signer(0x54)
        self.ts_s, self.ts_k = _mk_signer(0x55)

        self.base_tr_doc = {
            "schema_version": 1,
            "tendcf": {"url": TENDCF_URL, "branches": ["master"]},
            "external_import": {"without_ai": "require-human-ack"},
            "ceremony_keys": [self.cer_k],
            "attestation_keys": [self.att_k],
        }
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

    def _lock_doc(
        self,
        rev: str,
        tree: str,
        *,
        ref: str = "master",
        url: str = TENDCF_URL,
        extra_inputs: dict | None = None,
    ) -> dict:
        inputs = {"tendcf": {"type": "git", "url": url, "ref": ref, "rev": rev, "tree": tree}}
        if extra_inputs:
            inputs.update(extra_inputs)
        return {"schema_version": 1, "inputs": inputs}

    def _write_bootstrap(self, path: Path, *, head_commit: str, rev: str, tree: str, run_id: str = "gha-bp-bs-1") -> Path:
        path.write_bytes(
            _sign_jcs_doc(
                {
                    "schema_version": 1,
                    "attestation_kind": "job-b-prime-first-release-bootstrap",
                    "site_repo": SITE_REPO,
                    "head_commit": head_commit,
                    "job_b_prime_run_id": run_id,
                    "tendcf_url": TENDCF_URL,
                    "tendcf_branch": "master",
                    "resolved_tendcf_rev": rev,
                    "resolved_tendcf_tree": tree,
                    "resolved_at": _TUF.format_utc_timestamp(NOW - datetime.timedelta(minutes=2)),
                },
                0x42,
            )
        )
        return path

    def _signed_ai_verdict(
        self,
        tree: str,
        *,
        entry_relpath: str | None = None,
        schema_version: int = 2,
        seed_byte: int = 0x42,
        static_scan_status: str = "pass",
        ai_status: str = "accept",
        run_id: str = "gha-bp-101-1",
        now: datetime.datetime = NOW,
    ) -> dict:
        doc: dict = {
            "schema_version": schema_version,
            "attestation_kind": "job-b-prime-ai-review",
            "tree": tree,
            "frontend": "nix",
            "static_scan_status": static_scan_status,
            "ai_status": ai_status,
            "reviewer": "codex-frontier",
            "summary": "Verified D-b recipe tree.",
            "run_id": run_id,
            "reviewed_at": _TUF.format_utc_timestamp(now - datetime.timedelta(minutes=3)),
        }
        if schema_version == 2:
            doc["entry_relpath"] = entry_relpath
        raw = _sign_jcs_doc(doc, seed_byte)
        return json.loads(raw.decode("utf-8"))

    def _write_human_review(
        self,
        path: Path,
        *,
        head_commit: str,
        head_tree: str,
        job_a_run_id: str,
        job_b_prime_run_id: str,
        preview_sha256: str,
        seed_byte: int = 0x41,
        now: datetime.datetime = NOW,
    ) -> Path:
        path.write_bytes(
            _sign_jcs_doc(
                {
                    "schema_version": 1,
                    "attestation_kind": "human-preview-approval",
                    "site_repo": SITE_REPO,
                    "head_commit": head_commit,
                    "head_tree": head_tree,
                    "job_a_run_id": job_a_run_id,
                    "job_b_prime_run_id": job_b_prime_run_id,
                    "preview_sha256": preview_sha256,
                    "approved_at": _TUF.format_utc_timestamp(now - datetime.timedelta(minutes=1)),
                    "expires_at": _TUF.format_utc_timestamp(now + datetime.timedelta(hours=12)),
                },
                seed_byte,
            )
        )
        return path

    def _write_job_a_dir(
        self,
        art_dir: Path,
        lock_bytes: bytes,
        goals: dict[str, dict],
        policy_bytes: bytes,
        *,
        tendcf_rev: str,
        tendcf_tree: str,
        head_commit: str = HEAD_COMMIT,
        head_tree: str = HEAD_TREE,
        run_id: str = "gha-job-a-1",
    ) -> Path:
        tdir = art_dir / "targets"
        tdir.mkdir(parents=True, exist_ok=True)
        artifacts = {}
        for slug, gdoc in sorted(goals.items()):
            gb = _TUF.jcs_bytes(gdoc)
            (tdir / f"{slug}.goal.json").write_bytes(gb)
            artifacts[f"targets/{slug}.goal.json"] = {"length": len(gb), "sha256": _TUF.sha256_prefixed(gb)}
        (tdir / "policy-tree.tar").write_bytes(policy_bytes)
        artifacts["targets/policy-tree.tar"] = {
            "length": len(policy_bytes),
            "sha256": _TUF.sha256_prefixed(policy_bytes),
        }
        manifest = {
            "schema_version": 1,
            "artifact_kind": "job-a-manifest",
            "site_repo": SITE_REPO,
            "head_commit": head_commit,
            "head_tree": head_tree,
            "job_a_run_id": run_id,
            "site_lock_sha256": _TUF.sha256_prefixed(lock_bytes),
            "tendcf_rev": tendcf_rev,
            "tendcf_tree": tendcf_tree,
            "artifacts": artifacts,
        }
        mpath = art_dir / "job-a-manifest.json"
        mpath.write_bytes(_TUF.jcs_bytes(manifest))
        return mpath

    def test_c1_h4_h8_resolve_gate_tools_mirror_url_branch_only_and_workflow_diff(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            repo = d / "tendcf-git"
            commits = _create_test_tendcf_repo(repo)
            rev1, tree1 = commits["c1"]
            rev2, tree2 = commits["c2"]

            base_site = d / "base"
            head_site = d / "head"
            (base_site / ".github" / "workflows").mkdir(parents=True)
            (head_site / ".github" / "workflows").mkdir(parents=True)
            (base_site / ".github" / "workflows" / "tendcf-release.yml").write_text("name: v1\n", encoding="utf-8")
            (head_site / ".github" / "workflows" / "tendcf-release.yml").write_text("name: v1\n", encoding="utf-8")

            base_tr = base_site / "site-trust-root.json"
            head_tr = head_site / "site-trust-root.json"
            tuf_root = base_site / "tuf-root.json"
            base_lock = base_site / "site.lock"
            head_lock = head_site / "site.lock"
            base_pl = base_site / "plugins.toml"
            head_pl = head_site / "plugins.toml"

            base_tr.write_bytes(_TUF.jcs_bytes(self.base_tr_doc))
            head_tr.write_bytes(_TUF.jcs_bytes(self.base_tr_doc))
            tuf_root.write_bytes(self.tuf_root_bytes)
            base_lock.write_bytes(_TUF.jcs_bytes(self._lock_doc(rev1, tree1)))
            head_lock.write_bytes(_TUF.jcs_bytes(self._lock_doc(rev2, tree2)))
            pl_text = 'schema_version = 1\n[[plugins]]\nname = "yaml"\nkind = "frontend"\nsource = "in-tree"\n'
            base_pl.write_text(pl_text, encoding="utf-8")
            head_pl.write_text(pl_text, encoding="utf-8")

            # C1: resolve_authenticated_gate_tools verifies signed bootstrap + real Git tree/branch BEFORE execution!
            bs_bad_tree = self._write_bootstrap(d / "bs-bad.json", head_commit=HEAD_COMMIT, rev=rev1, tree="f" * 40)
            with self.assertRaisesRegex(_RP.ReleasePipelineError, "tree mismatch"):
                _RP.resolve_authenticated_gate_tools(
                    site_repo=SITE_REPO,
                    head_commit=HEAD_COMMIT,
                    base_trust_root_path=base_tr,
                    trusted_tuf_root_path=tuf_root,
                    previous_release_dir=None,
                    previous_hwm_path=None,
                    first_release_bootstrap_path=bs_bad_tree,
                    pin_repos={"tendcf": repo},
                    now=NOW,
                )

            bs_good = self._write_bootstrap(d / "bs-good.json", head_commit=HEAD_COMMIT, rev=rev1, tree=tree1, run_id="gha-bp-bs-9")
            with self.assertRaisesRegex(_RP.ReleasePipelineError, "job_b_prime_run_id"):
                _RP.resolve_authenticated_gate_tools(
                    site_repo=SITE_REPO,
                    head_commit=HEAD_COMMIT,
                    base_trust_root_path=base_tr,
                    trusted_tuf_root_path=tuf_root,
                    previous_release_dir=None,
                    previous_hwm_path=None,
                    first_release_bootstrap_path=bs_good,
                    expected_bootstrap_run_id="gha-bp-WRONG",
                    pin_repos={"tendcf": repo},
                    now=NOW,
                )
            resolved = _RP.resolve_authenticated_gate_tools(
                site_repo=SITE_REPO,
                head_commit=HEAD_COMMIT,
                base_trust_root_path=base_tr,
                trusted_tuf_root_path=tuf_root,
                previous_release_dir=None,
                previous_hwm_path=None,
                first_release_bootstrap_path=bs_good,
                expected_bootstrap_run_id="gha-bp-bs-9",
                pin_repos={"tendcf": repo},
                now=NOW,
            )
            self.assertEqual(resolved["gate_tools_tendcf_rev"], rev1)
            self.assertEqual(resolved["gate_tools_tendcf_tree"], tree1)

            # H8: Mirror remote.origin.url mismatch -> REFUSED!
            evil_repo = d / "evil-mirror"
            _create_test_tendcf_repo(evil_repo, origin_url="https://github.com/evil/tendcf")
            with self.assertRaisesRegex(_RP.ReleasePipelineError, "remote.origin.url"):
                _RP.run_job_b_prime_preflight(
                    site_repo=SITE_REPO,
                    head_commit=HEAD_COMMIT,
                    base_trust_root_path=base_tr,
                    head_trust_root_path=head_tr,
                    base_site_lock_path=base_lock,
                    head_site_lock_path=head_lock,
                    pin_repos={"tendcf": evil_repo},
                    now=NOW,
                )

            # H8: Tag fallback forbidden for tendcf! (Repo has tag 'master' pointing to commit, NO branch 'master')
            tag_repo = d / "tag-only-mirror"
            tag_commits = _create_test_tendcf_repo(tag_repo)
            t_rev, t_tree = tag_commits["c1"]
            _git(tag_repo, "checkout", "--detach", t_rev)
            _git(tag_repo, "branch", "-D", "master")
            _git(tag_repo, "tag", "master", t_rev)
            head_lock.write_bytes(_TUF.jcs_bytes(self._lock_doc(t_rev, t_tree)))
            with self.assertRaisesRegex(_RP.ReleasePipelineError, "could not be resolved"):
                _RP.run_job_b_prime_preflight(
                    site_repo=SITE_REPO,
                    head_commit=HEAD_COMMIT,
                    base_trust_root_path=base_tr,
                    head_trust_root_path=head_tr,
                    base_site_lock_path=base_lock,
                    head_site_lock_path=head_lock,
                    pin_repos={"tendcf": tag_repo},
                    now=NOW,
                )
            head_lock.write_bytes(_TUF.jcs_bytes(self._lock_doc(rev2, tree2)))

            # H4: Touching .github/workflows/ automatically holds Job A in preflight until ceremony marker admits exact digest!
            (head_site / ".github" / "workflows" / "tendcf-release.yml").write_text("name: v2-hack\n", encoding="utf-8")
            with self.assertRaisesRegex(_RP.ReleasePipelineError, "Job A HELD.*workflow_or_signer_change"):
                _RP.run_job_b_prime_preflight(
                    site_repo=SITE_REPO,
                    head_commit=HEAD_COMMIT,
                    base_trust_root_path=base_tr,
                    head_trust_root_path=head_tr,
                    base_site_lock_path=base_lock,
                    head_site_lock_path=head_lock,
                    base_plugins_toml_path=base_pl,
                    head_plugins_toml_path=head_pl,
                    base_site_root=base_site,
                    head_site_root=head_site,
                    pin_repos={"tendcf": repo},
                    now=NOW,
                )
            wf_sha = _RP.classify_site_diff_plugin_free(base_site, head_site)
            assert wf_sha is not None
            cm_wf = d / "cm-wf.json"
            cm_wf.write_bytes(
                _sign_jcs_doc(
                    {
                        "schema_version": 1,
                        "attestation_kind": "gate5-ceremony-marker",
                        "marker_id": "ceremony-wf-1",
                        "site_repo": SITE_REPO,
                        "head_commit": HEAD_COMMIT,
                        "issued_at": _TUF.format_utc_timestamp(NOW - datetime.timedelta(minutes=1)),
                        "expires_at": _TUF.format_utc_timestamp(NOW + datetime.timedelta(hours=1)),
                        "admits": {"workflow_or_signer_change_sha256": wf_sha},
                    },
                    0x41,
                )
            )
            pf_ok = _RP.run_job_b_prime_preflight(
                site_repo=SITE_REPO,
                head_commit=HEAD_COMMIT,
                base_trust_root_path=base_tr,
                head_trust_root_path=head_tr,
                base_site_lock_path=base_lock,
                head_site_lock_path=head_lock,
                base_plugins_toml_path=base_pl,
                head_plugins_toml_path=head_pl,
                base_site_root=base_site,
                head_site_root=head_site,
                pin_repos={"tendcf": repo},
                ceremony_marker_path=cm_wf,
                now=NOW,
            )
            self.assertEqual(pf_ok.workflow_or_signer_change_sha256, wf_sha)
            self.assertEqual(pf_ok.ceremony_marker_id, "ceremony-wf-1")

    def test_h2_h3_h4_h5_h6_h7_m1_m3_two_releases_24h_idle_foreign_verdicts_and_isolation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            tendcf_repo = d / "tendcf-git"
            acme_repo = d / "acme-git"
            commits = _create_test_tendcf_repo(tendcf_repo)
            rev1, tree1 = commits["c1"]
            acme_rev, acme_tree = _create_test_foreign_repo(acme_repo)
            pin_repos = {"tendcf": tendcf_repo, "acme": acme_repo}

            base_tr = d / "base-tr.json"
            tuf_root = d / "tuf-root.json"
            lock_v1 = d / "site-v1.lock"
            pl_p = d / "plugins.toml"

            base_tr.write_bytes(_TUF.jcs_bytes(self.base_tr_doc))
            tuf_root.write_bytes(self.tuf_root_bytes)
            lock_doc_multi = self._lock_doc(
                rev1,
                tree1,
                extra_inputs={
                    "acme": {"type": "git", "url": ACME_URL, "ref": "main", "rev": acme_rev, "tree": acme_tree}
                },
            )
            lock_v1_bytes = _TUF.jcs_bytes(lock_doc_multi)
            lock_v1.write_bytes(lock_v1_bytes)
            pl_p.write_text('schema_version = 1\n[[plugins]]\nname = "yaml"\nkind = "frontend"\nsource = "in-tree"\n', encoding="utf-8")

            k_host_a = "ed25519:" + ("aa" * 32)
            k_host_b = "ed25519:" + ("bb" * 32)
            k_host_absent = "ed25519:" + ("cc" * 32)
            g_a_v1 = _example_goal("host-a", k_host_a, extra_service_cmd="/usr/bin/true")
            g_b_v1 = _example_goal("host-b", k_host_b, extra_service_cmd="/usr/bin/true")

            ja1 = d / "ja-1"
            m1 = self._write_job_a_dir(
                ja1, lock_v1_bytes, {"host-a": g_a_v1, "host-b": g_b_v1}, b"policy-v1", tendcf_rev=rev1, tendcf_tree=tree1
            )
            bs1 = self._write_bootstrap(d / "first-release-bootstrap.json", head_commit=HEAD_COMMIT, rev=rev1, tree=tree1)

            # H8: Missing pin_repos -> REFUSED!
            with self.assertRaisesRegex(_RP.ReleasePipelineError, "independently sourced --pin-repo"):
                _RP.run_job_b_prime(
                    site_repo=SITE_REPO,
                    base_commit=BASE_COMMIT,
                    head_commit=HEAD_COMMIT,
                    head_tree=HEAD_TREE,
                    job_b_prime_run_id="gha-bp-1",
                    expected_job_a_run_id="gha-job-a-1",
                    gate_tools_tendcf_rev=rev1,
                    base_trust_root_path=base_tr,
                    trusted_tuf_root_path=tuf_root,
                    site_lock_path=lock_v1,
                    manifest_path=m1,
                    artifacts_dir=ja1,
                    output_dir=d / "jbp-nopins",
                    attestation_signer=self.att_s,
                    previous_release_version=0,
                    first_release_bootstrap_path=bs1,
                    plugins_toml_path=pl_p,
                    now=NOW,
                )

            # H7: Multi-input lock WITHOUT authenticated recipe verdicts or ceremony override -> REFUSED!
            with self.assertRaisesRegex(_RP.ReleasePipelineError, "ai_status='unavailable'.*recipe_overrides"):
                _RP.run_job_b_prime(
                    site_repo=SITE_REPO,
                    base_commit=BASE_COMMIT,
                    head_commit=HEAD_COMMIT,
                    head_tree=HEAD_TREE,
                    job_b_prime_run_id="gha-bp-1",
                    expected_job_a_run_id="gha-job-a-1",
                    gate_tools_tendcf_rev=rev1,
                    base_trust_root_path=base_tr,
                    trusted_tuf_root_path=tuf_root,
                    site_lock_path=lock_v1,
                    manifest_path=m1,
                    artifacts_dir=ja1,
                    output_dir=d / "jbp-noverd",
                    attestation_signer=self.att_s,
                    previous_release_version=0,
                    first_release_bootstrap_path=bs1,
                    plugins_toml_path=pl_p,
                    pin_repos=pin_repos,
                    now=NOW,
                )

            # H7: Unsigned / wrong-signer recipe verdict -> REFUSED!
            bad_verdict = [self._signed_ai_verdict(acme_tree, seed_byte=0x99, run_id="gha-bp-1")]
            with self.assertRaisesRegex(_RP.ReleasePipelineError, "not enrolled"):
                _RP.run_job_b_prime(
                    site_repo=SITE_REPO,
                    base_commit=BASE_COMMIT,
                    head_commit=HEAD_COMMIT,
                    head_tree=HEAD_TREE,
                    job_b_prime_run_id="gha-bp-1",
                    expected_job_a_run_id="gha-job-a-1",
                    gate_tools_tendcf_rev=rev1,
                    base_trust_root_path=base_tr,
                    trusted_tuf_root_path=tuf_root,
                    site_lock_path=lock_v1,
                    manifest_path=m1,
                    artifacts_dir=ja1,
                    output_dir=d / "jbp-badverd",
                    attestation_signer=self.att_s,
                    previous_release_version=0,
                    first_release_bootstrap_path=bs1,
                    plugins_toml_path=pl_p,
                    pin_repos=pin_repos,
                    recipe_verdicts=bad_verdict,
                    now=NOW,
                )

            # Valid signed AI review verdict covering exact acme_tree -> Release v1 PASSES!
            good_verdicts = [self._signed_ai_verdict(acme_tree, run_id="gha-bp-101-1")]
            jbp1_out = d / "jbp-1"
            eval1, _ = _RP.run_job_b_prime(
                site_repo=SITE_REPO,
                base_commit=BASE_COMMIT,
                head_commit=HEAD_COMMIT,
                head_tree=HEAD_TREE,
                job_b_prime_run_id="gha-bp-101-1",
                expected_job_a_run_id="gha-job-a-1",
                gate_tools_tendcf_rev=rev1,
                expected_gate_tools_tree=tree1,
                base_trust_root_path=base_tr,
                trusted_tuf_root_path=tuf_root,
                site_lock_path=lock_v1,
                manifest_path=m1,
                artifacts_dir=ja1,
                output_dir=jbp1_out,
                attestation_signer=self.att_s,
                previous_release_version=0,
                first_release_bootstrap_path=bs1,
                plugins_toml_path=pl_p,
                pin_repos=pin_repos,
                host_ceilings={k_host_a: 11, k_host_b: 11},
                require_host_ceilings=True,
                host_private_values={k_host_a: ["a-secret"], k_host_b: ["b-secret"], k_host_absent: ["z9"]},
                recipe_verdicts=good_verdicts,
                now=NOW,
            )
            self.assertEqual(len(eval1.preview_doc["recipe_verdicts"]), 1)
            self.assertEqual(eval1.preview_doc["recipe_verdicts"][0]["tree"], acme_tree)

            # H2 + H3 + M3: Distinct synthetic merge != PR head != final merge commit; drifted base_commit or wrong B' run_id or human review REFUSED!
            final_merge_1 = "9" * 40
            self.assertEqual(len({SYNTH_MERGE_COMMIT, HEAD_COMMIT, final_merge_1}), 3)
            # H3: Non-break-glass run_job_b WITHOUT human_review_path -> REFUSED!
            with self.assertRaisesRegex(_RP.ReleasePipelineError, "requires signed human_review_path"):
                _RP.run_job_b(
                    site_repo=SITE_REPO,
                    expected_base_commit=BASE_COMMIT,
                    approved_head_commit=HEAD_COMMIT,
                    merge_commit=final_merge_1,
                    merged_tree=HEAD_TREE,
                    expected_job_a_run_id="gha-job-a-1",
                    expected_job_b_prime_run_id="gha-bp-101-1",
                    gate_tools_tendcf_rev=rev1,
                    base_trust_root_path=base_tr,
                    trusted_tuf_root_path=tuf_root,
                    site_lock_path=lock_v1,
                    manifest_path=m1,
                    artifacts_dir=ja1,
                    output_release_dir=d / "rel-1-nohr",
                    targets_signers=(self.tgt_s,),
                    snapshot_signers=(self.snap_s,),
                    timestamp_signers=(self.ts_s,),
                    approval_path=jbp1_out / "job-b-prime-approval.json",
                    previous_release_version=0,
                    first_release_bootstrap_path=bs1,
                    plugins_toml_path=pl_p,
                    pin_repos=pin_repos,
                    recipe_verdicts=good_verdicts,
                    now=NOW,
                )

            # R4 H2: Supplying the EXACT matching expected_reviewed_preview_sha256 + valid automated approval
            # WITHOUT signed human_review_path -> STILL REFUSED!
            with self.assertRaisesRegex(_RP.ReleasePipelineError, "requires signed human_review_path"):
                _RP.run_job_b(
                    site_repo=SITE_REPO,
                    expected_base_commit=BASE_COMMIT,
                    approved_head_commit=HEAD_COMMIT,
                    merge_commit=final_merge_1,
                    merged_tree=HEAD_TREE,
                    expected_job_a_run_id="gha-job-a-1",
                    expected_job_b_prime_run_id="gha-bp-101-1",
                    expected_reviewed_preview_sha256=eval1.preview_sha256,
                    human_review_path=None,
                    gate_tools_tendcf_rev=rev1,
                    base_trust_root_path=base_tr,
                    trusted_tuf_root_path=tuf_root,
                    site_lock_path=lock_v1,
                    manifest_path=m1,
                    artifacts_dir=ja1,
                    output_release_dir=d / "rel-1-digest-only",
                    targets_signers=(self.tgt_s,),
                    snapshot_signers=(self.snap_s,),
                    timestamp_signers=(self.ts_s,),
                    approval_path=jbp1_out / "job-b-prime-approval.json",
                    previous_release_version=0,
                    first_release_bootstrap_path=bs1,
                    plugins_toml_path=pl_p,
                    pin_repos=pin_repos,
                    recipe_verdicts=good_verdicts,
                    now=NOW,
                )

            hr1_bad_signer = self._write_human_review(
                d / "hr-1-bad-signer.json",
                head_commit=HEAD_COMMIT,
                head_tree=HEAD_TREE,
                job_a_run_id="gha-job-a-1",
                job_b_prime_run_id="gha-bp-101-1",
                preview_sha256=eval1.preview_sha256,
                seed_byte=0x42,  # attestation key, NOT ceremony key!
            )
            with self.assertRaisesRegex(_RP.ReleasePipelineError, "not enrolled in protected-base trust root"):
                _RP.run_job_b(
                    site_repo=SITE_REPO,
                    expected_base_commit=BASE_COMMIT,
                    approved_head_commit=HEAD_COMMIT,
                    merge_commit=final_merge_1,
                    merged_tree=HEAD_TREE,
                    expected_job_a_run_id="gha-job-a-1",
                    expected_job_b_prime_run_id="gha-bp-101-1",
                    human_review_path=hr1_bad_signer,
                    gate_tools_tendcf_rev=rev1,
                    base_trust_root_path=base_tr,
                    trusted_tuf_root_path=tuf_root,
                    site_lock_path=lock_v1,
                    manifest_path=m1,
                    artifacts_dir=ja1,
                    output_release_dir=d / "rel-1-badhrsigner",
                    targets_signers=(self.tgt_s,),
                    snapshot_signers=(self.snap_s,),
                    timestamp_signers=(self.ts_s,),
                    approval_path=jbp1_out / "job-b-prime-approval.json",
                    previous_release_version=0,
                    first_release_bootstrap_path=bs1,
                    plugins_toml_path=pl_p,
                    pin_repos=pin_repos,
                    recipe_verdicts=good_verdicts,
                    now=NOW,
                )

            hr1_bad_prev = self._write_human_review(
                d / "hr-1-bad-prev.json",
                head_commit=HEAD_COMMIT,
                head_tree=HEAD_TREE,
                job_a_run_id="gha-job-a-1",
                job_b_prime_run_id="gha-bp-101-1",
                preview_sha256="sha256:" + ("0" * 64),
                seed_byte=0x41,
            )
            with self.assertRaisesRegex(_RP.ReleasePipelineError, "preview_sha256"):
                _RP.run_job_b(
                    site_repo=SITE_REPO,
                    expected_base_commit=BASE_COMMIT,
                    approved_head_commit=HEAD_COMMIT,
                    merge_commit=final_merge_1,
                    merged_tree=HEAD_TREE,
                    expected_job_a_run_id="gha-job-a-1",
                    expected_job_b_prime_run_id="gha-bp-101-1",
                    human_review_path=hr1_bad_prev,
                    gate_tools_tendcf_rev=rev1,
                    base_trust_root_path=base_tr,
                    trusted_tuf_root_path=tuf_root,
                    site_lock_path=lock_v1,
                    manifest_path=m1,
                    artifacts_dir=ja1,
                    output_release_dir=d / "rel-1-badhrprev",
                    targets_signers=(self.tgt_s,),
                    snapshot_signers=(self.snap_s,),
                    timestamp_signers=(self.ts_s,),
                    approval_path=jbp1_out / "job-b-prime-approval.json",
                    previous_release_version=0,
                    first_release_bootstrap_path=bs1,
                    plugins_toml_path=pl_p,
                    pin_repos=pin_repos,
                    recipe_verdicts=good_verdicts,
                    now=NOW,
                )

            hr1 = self._write_human_review(
                d / "hr-1.json",
                head_commit=HEAD_COMMIT,
                head_tree=HEAD_TREE,
                job_a_run_id="gha-job-a-1",
                job_b_prime_run_id="gha-bp-101-1",
                preview_sha256=eval1.preview_sha256,
                seed_byte=0x41,
            )
            with self.assertRaisesRegex(_RP.ReleasePipelineError, "base_commit"):
                _RP.run_job_b(
                    site_repo=SITE_REPO,
                    expected_base_commit="f" * 40,
                    approved_head_commit=HEAD_COMMIT,
                    merge_commit=final_merge_1,
                    merged_tree=HEAD_TREE,
                    expected_job_a_run_id="gha-job-a-1",
                    expected_job_b_prime_run_id="gha-bp-101-1",
                    human_review_path=hr1,
                    gate_tools_tendcf_rev=rev1,
                    base_trust_root_path=base_tr,
                    trusted_tuf_root_path=tuf_root,
                    site_lock_path=lock_v1,
                    manifest_path=m1,
                    artifacts_dir=ja1,
                    output_release_dir=d / "rel-1-badbase",
                    targets_signers=(self.tgt_s,),
                    snapshot_signers=(self.snap_s,),
                    timestamp_signers=(self.ts_s,),
                    approval_path=jbp1_out / "job-b-prime-approval.json",
                    previous_release_version=0,
                    first_release_bootstrap_path=bs1,
                    plugins_toml_path=pl_p,
                    pin_repos=pin_repos,
                    recipe_verdicts=good_verdicts,
                    now=NOW,
                )

            with self.assertRaisesRegex(_RP.ReleasePipelineError, "human-preview-approval preview_sha256 mismatch"):
                _RP.run_job_b(
                    site_repo=SITE_REPO,
                    expected_base_commit=BASE_COMMIT,
                    approved_head_commit=HEAD_COMMIT,
                    merge_commit=final_merge_1,
                    merged_tree=HEAD_TREE,
                    expected_job_a_run_id="gha-job-a-1",
                    expected_job_b_prime_run_id="gha-bp-101-1",
                    expected_reviewed_preview_sha256="sha256:" + ("0" * 64),
                    human_review_path=hr1,
                    gate_tools_tendcf_rev=rev1,
                    base_trust_root_path=base_tr,
                    trusted_tuf_root_path=tuf_root,
                    site_lock_path=lock_v1,
                    manifest_path=m1,
                    artifacts_dir=ja1,
                    output_release_dir=d / "rel-1-badprev",
                    targets_signers=(self.tgt_s,),
                    snapshot_signers=(self.snap_s,),
                    timestamp_signers=(self.ts_s,),
                    approval_path=jbp1_out / "job-b-prime-approval.json",
                    previous_release_version=0,
                    first_release_bootstrap_path=bs1,
                    plugins_toml_path=pl_p,
                    pin_repos=pin_repos,
                    recipe_verdicts=good_verdicts,
                    now=NOW,
                )

            rel1_dir = d / "rel-1"
            v1 = _RP.run_job_b(
                site_repo=SITE_REPO,
                expected_base_commit=BASE_COMMIT,
                approved_head_commit=HEAD_COMMIT,
                merge_commit=final_merge_1,
                merged_tree=HEAD_TREE,
                expected_job_a_run_id="gha-job-a-1",
                expected_job_b_prime_run_id="gha-bp-101-1",
                human_review_path=hr1,
                gate_tools_tendcf_rev=rev1,
                expected_gate_tools_tree=tree1,
                base_trust_root_path=base_tr,
                trusted_tuf_root_path=tuf_root,
                site_lock_path=lock_v1,
                manifest_path=m1,
                artifacts_dir=ja1,
                output_release_dir=rel1_dir,
                targets_signers=(self.tgt_s,),
                snapshot_signers=(self.snap_s,),
                timestamp_signers=(self.ts_s,),
                approval_path=jbp1_out / "job-b-prime-approval.json",
                previous_release_version=0,
                first_release_bootstrap_path=bs1,
                plugins_toml_path=pl_p,
                pin_repos=pin_repos,
                host_ceilings={k_host_a: 11, k_host_b: 11},
                require_host_ceilings=True,
                host_private_values={k_host_a: ["a-secret"], k_host_b: ["b-secret"], k_host_absent: ["z9"]},
                recipe_verdicts=good_verdicts,
                now=NOW,
            )
            self.assertEqual(v1.targets.version, 1)

            # M1: Absent inventory host's short secret ("z9") leaked into host-b -> REFUSED without echoing "z9"!
            g_b_leak = _example_goal("host-b", k_host_b, extra_service_cmd="/usr/bin/tok-z9-leak")
            ja_leak = d / "ja-leak"
            m_leak = self._write_job_a_dir(
                ja_leak, lock_v1_bytes, {"host-a": g_a_v1, "host-b": g_b_leak}, b"policy-v1", tendcf_rev=rev1, tendcf_tree=tree1
            )
            with self.assertRaises(_RP.ReleasePipelineError) as ctx_leak:
                _RP.run_job_b_prime(
                    site_repo=SITE_REPO,
                    head_commit=HEAD_COMMIT,
                    head_tree=HEAD_TREE,
                    job_b_prime_run_id="gha-bp-leak",
                    expected_job_a_run_id="gha-job-a-1",
                    gate_tools_tendcf_rev=rev1,
                    base_trust_root_path=base_tr,
                    trusted_tuf_root_path=tuf_root,
                    site_lock_path=lock_v1,
                    manifest_path=m_leak,
                    artifacts_dir=ja_leak,
                    output_dir=d / "jbp-leak",
                    attestation_signer=self.att_s,
                    previous_release_version=1,
                    previous_release_dir=rel1_dir,
                    previous_hwm=v1.next_high_water_mark,
                    plugins_toml_path=pl_p,
                    pin_repos=pin_repos,
                    host_private_values={k_host_a: ["a-secret"], k_host_b: ["b-secret"], k_host_absent: ["z9"]},
                    recipe_verdicts=[self._signed_ai_verdict(acme_tree, run_id="gha-bp-leak")],
                    now=NOW,
                )
            err_msg = str(ctx_leak.exception)
            self.assertIn("cross-host isolation failure", err_msg)
            self.assertIn(k_host_absent, err_msg)
            self.assertNotIn("z9", err_msg)

            # M1: Duplicate host key across two compiled targets -> REFUSED independently!
            ja_dup = d / "ja-dup"
            m_dup = self._write_job_a_dir(
                ja_dup, lock_v1_bytes, {"host-a": g_a_v1, "host-a-clone": g_a_v1}, b"policy-v1", tendcf_rev=rev1, tendcf_tree=tree1
            )
            with self.assertRaisesRegex(_RP.ReleasePipelineError, "duplicate host identity"):
                _RP.run_job_b_prime(
                    site_repo=SITE_REPO,
                    head_commit=HEAD_COMMIT,
                    head_tree=HEAD_TREE,
                    job_b_prime_run_id="gha-bp-dup",
                    expected_job_a_run_id="gha-job-a-1",
                    gate_tools_tendcf_rev=rev1,
                    base_trust_root_path=base_tr,
                    trusted_tuf_root_path=tuf_root,
                    site_lock_path=lock_v1,
                    manifest_path=m_dup,
                    artifacts_dir=ja_dup,
                    output_dir=d / "jbp-dup",
                    attestation_signer=self.att_s,
                    previous_release_version=1,
                    previous_release_dir=rel1_dir,
                    previous_hwm=v1.next_high_water_mark,
                    plugins_toml_path=pl_p,
                    pin_repos=pin_repos,
                    recipe_verdicts=[self._signed_ai_verdict(acme_tree, run_id="gha-bp-dup")],
                    now=NOW,
                )

            # H5: Missing previous_hwm on v2 -> REFUSED (never silently reconstructed)!
            day_later = NOW + datetime.timedelta(hours=24)
            c2_head = "5" * 40
            c2_merge = "a" * 40
            t2_tree = "6" * 40
            g_b_v2 = _example_goal("host-b", k_host_b, extra_service_cmd="/usr/bin/env")
            ja2 = d / "ja-2"
            m2 = self._write_job_a_dir(
                ja2,
                lock_v1_bytes,
                {"host-a": g_a_v1, "host-b": g_b_v2},
                b"policy-v1",
                tendcf_rev=rev1,
                tendcf_tree=tree1,
                head_commit=c2_head,
                head_tree=t2_tree,
                run_id="gha-job-a-2",
            )
            with self.assertRaisesRegex(_RP.ReleasePipelineError, "requires durable --previous-hwm"):
                _RP.run_job_b_prime(
                    site_repo=SITE_REPO,
                    head_commit=c2_head,
                    head_tree=t2_tree,
                    job_b_prime_run_id="gha-bp-2",
                    expected_job_a_run_id="gha-job-a-2",
                    gate_tools_tendcf_rev=rev1,
                    base_trust_root_path=base_tr,
                    trusted_tuf_root_path=tuf_root,
                    site_lock_path=lock_v1,
                    manifest_path=m2,
                    artifacts_dir=ja2,
                    output_dir=d / "jbp-2-nohwm",
                    attestation_signer=self.att_s,
                    previous_release_version=1,
                    previous_release_dir=rel1_dir,
                    previous_hwm=None,
                    plugins_toml_path=pl_p,
                    pin_repos=pin_repos,
                    recipe_verdicts=[self._signed_ai_verdict(acme_tree, run_id="gha-bp-2")],
                    now=day_later,
                )

            # H4: Drifted previous_site_lock (not matching published v1 site_lock_sha256) -> REFUSED!
            drifted_lock = d / "drifted.lock"
            drifted_lock.write_bytes(_TUF.jcs_bytes(self._lock_doc(rev1, tree1)))
            with self.assertRaisesRegex(_RP.ReleasePipelineError, "--previous-site-lock SHA-256"):
                _RP.run_job_b_prime(
                    site_repo=SITE_REPO,
                    head_commit=c2_head,
                    head_tree=t2_tree,
                    job_b_prime_run_id="gha-bp-2-drift",
                    expected_job_a_run_id="gha-job-a-2",
                    gate_tools_tendcf_rev=rev1,
                    base_trust_root_path=base_tr,
                    trusted_tuf_root_path=tuf_root,
                    site_lock_path=lock_v1,
                    previous_site_lock_path=drifted_lock,
                    manifest_path=m2,
                    artifacts_dir=ja2,
                    output_dir=d / "jbp-2-drift",
                    attestation_signer=self.att_s,
                    previous_release_version=1,
                    previous_release_dir=rel1_dir,
                    previous_hwm=v1.next_high_water_mark,
                    plugins_toml_path=pl_p,
                    pin_repos=pin_repos,
                    recipe_verdicts=[self._signed_ai_verdict(acme_tree, run_id="gha-bp-2-drift")],
                    now=day_later,
                )

            # H6: Publisher SUCCEEDS releasing v2 24 hours (1 full day) after v1 using HWM-pinned v1 baseline!
            good_verdicts_v2 = [self._signed_ai_verdict(acme_tree, run_id="gha-bp-202-1", now=day_later)]
            jbp2_out = d / "jbp-2"
            eval2, _ = _RP.run_job_b_prime(
                site_repo=SITE_REPO,
                base_commit=final_merge_1,
                head_commit=c2_head,
                head_tree=t2_tree,
                job_b_prime_run_id="gha-bp-202-1",
                expected_job_a_run_id="gha-job-a-2",
                gate_tools_tendcf_rev=rev1,
                base_trust_root_path=base_tr,
                trusted_tuf_root_path=tuf_root,
                site_lock_path=lock_v1,
                previous_site_lock_path=lock_v1,
                manifest_path=m2,
                artifacts_dir=ja2,
                output_dir=jbp2_out,
                attestation_signer=self.att_s,
                previous_release_version=1,
                previous_release_dir=rel1_dir,
                previous_hwm=v1.next_high_water_mark,
                plugins_toml_path=pl_p,
                previous_plugins_toml_path=pl_p,
                pin_repos=pin_repos,
                recipe_verdicts=good_verdicts_v2,
                now=day_later,
            )
            hr2 = self._write_human_review(
                d / "hr-2.json",
                head_commit=c2_head,
                head_tree=t2_tree,
                job_a_run_id="gha-job-a-2",
                job_b_prime_run_id="gha-bp-202-1",
                preview_sha256=eval2.preview_sha256,
                seed_byte=0x41,
                now=day_later,
            )
            rel2_dir = d / "rel-2"
            v2 = _RP.run_job_b(
                site_repo=SITE_REPO,
                expected_base_commit=final_merge_1,
                approved_head_commit=c2_head,
                merge_commit=c2_merge,
                merged_tree=t2_tree,
                expected_job_a_run_id="gha-job-a-2",
                expected_job_b_prime_run_id="gha-bp-202-1",
                human_review_path=hr2,
                gate_tools_tendcf_rev=rev1,
                base_trust_root_path=base_tr,
                trusted_tuf_root_path=tuf_root,
                site_lock_path=lock_v1,
                previous_site_lock_path=lock_v1,
                manifest_path=m2,
                artifacts_dir=ja2,
                output_release_dir=rel2_dir,
                targets_signers=(self.tgt_s,),
                snapshot_signers=(self.snap_s,),
                timestamp_signers=(self.ts_s,),
                approval_path=jbp2_out / "job-b-prime-approval.json",
                previous_release_version=1,
                previous_release_dir=rel1_dir,
                previous_hwm=v1.next_high_water_mark,
                plugins_toml_path=pl_p,
                previous_plugins_toml_path=pl_p,
                pin_repos=pin_repos,
                recipe_verdicts=good_verdicts_v2,
                now=day_later,
            )
            self.assertEqual(v2.targets.version, 2)

            # And a client verifying fresh v2 at day_later passes strictly!
            client_v2 = _TUF.verify_tuf_release(
                trusted_root_bytes=self.tuf_root_bytes,
                timestamp_bytes=(rel2_dir / "timestamp.json").read_bytes(),
                snapshot_bytes=(rel2_dir / "snapshot.json").read_bytes(),
                targets_bytes=(rel2_dir / "targets.json").read_bytes(),
                release_dir=rel2_dir,
                high_water_mark=v1.next_high_water_mark,
                require_advance=True,
                now=day_later,
            )
            self.assertEqual(client_v2.targets.version, 2)

    def test_r4_h1_h4_h5_h6_h7_m1_m2_m4_regressions(self) -> None:
        import re
        import textwrap

        # H1: Every embedded python3 -c '...' snippet in BOTH workflow templates MUST compile cleanly!
        for wf_name in ("site-private-job-a.yml", "site-private-release.yml"):
            wf_path = REPO / "deploy" / "ci" / wf_name
            wf_text = wf_path.read_text(encoding="utf-8")
            snippets = re.findall(r"python3(?:\s+-[IS])*\s+-c\s+'(.*?)'", wf_text, re.DOTALL)
            self.assertGreater(len(snippets), 0, f"expected embedded python snippets in {wf_name}")
            self.assertEqual(
                len(snippets),
                wf_text.count("python3 -I -S -c '"),
                f"unmatched python3 -I -S -c snippet in {wf_name}",
            )
            for idx, snippet in enumerate(snippets):
                compile(textwrap.dedent(snippet), f"{wf_name}#snippet-{idx}", "exec")

        with tempfile.TemporaryDirectory() as td:
            d = Path(td)

            # H4: materialize_git_tree_exact ignores .gitattributes export-ignore AND refuses symlinks!
            site_git = d / "site-git"
            site_git.mkdir()
            _git(site_git, "init", "-b", "master")
            (site_git / ".gitattributes").write_text(".github/workflows/* export-ignore\n", encoding="utf-8")
            (site_git / ".github" / "workflows").mkdir(parents=True)
            wf_content = "name: secret-workflow-edit\n"
            (site_git / ".github" / "workflows" / "tendcf-release.yml").write_text(wf_content, encoding="utf-8")
            _git(site_git, "add", ".")
            _git(site_git, "commit", "-m", "add export-ignore workflow")
            rev_wf = _git(site_git, "rev-parse", "HEAD")
            tree_wf = _git(site_git, "rev-parse", "HEAD^{tree}")
            mat_out = d / "mat-out"
            mat_tree = _RP.materialize_git_tree_exact(site_git, rev_wf, mat_out, expected_tree=tree_wf)
            self.assertEqual(mat_tree, tree_wf)
            self.assertEqual(
                (mat_out / ".github" / "workflows" / "tendcf-release.yml").read_text(encoding="utf-8"),
                wf_content,
            )
            os.symlink("target.txt", site_git / "evil-link")
            _git(site_git, "add", "evil-link")
            _git(site_git, "commit", "-m", "add symlink")
            with self.assertRaisesRegex(_RP.ReleasePipelineError, "non-blob Git tree entry|symlink"):
                _RP.materialize_git_tree_exact(site_git, _git(site_git, "rev-parse", "HEAD"), d / "mat-sym")

            # H5 + H6: live static scan, duplicate attestation, stale run_id, exact CeremonyOverrideVerifier + deterministic replay!
            bad_nix_repo = d / "bad-nix"
            bad_nix_repo.mkdir()
            _git(bad_nix_repo, "init", "-b", "main")
            _git(bad_nix_repo, "remote", "add", "origin", ACME_URL)
            (bad_nix_repo / "recipe.nix").write_text('{ out = builtins.exec [ "/bin/sh" ]; }\n', encoding="utf-8")
            _git(bad_nix_repo, "add", ".")
            _git(bad_nix_repo, "commit", "-m", "impure nix")
            bad_nix_rev = _git(bad_nix_repo, "rev-parse", "HEAD")
            bad_nix_tree = _git(bad_nix_repo, "rev-parse", "HEAD^{tree}")

            scan_status, scan_findings = _RP.scan_foreign_git_tree_plugin_free(bad_nix_repo, bad_nix_tree)
            self.assertEqual(scan_status, "fail")
            self.assertTrue(any("disallowed-builtin" in f and "exec" in f for f in scan_findings))

            guix_repo = d / "guix-repo"
            guix_repo.mkdir()
            _git(guix_repo, "init", "-b", "main")
            (guix_repo / "guix.scm").write_text("(define x 1)\n", encoding="utf-8")
            _git(guix_repo, "add", ".")
            _git(guix_repo, "commit", "-m", "guix")
            with self.assertRaisesRegex(_RP.ReleasePipelineError, "unconditionally forbidden"):
                _RP.scan_foreign_git_tree_plugin_free(guix_repo, _git(guix_repo, "rev-parse", "HEAD^{tree}"))

            tendcf_repo = d / "tendcf-multi-branch"
            commits = _create_test_tendcf_repo(tendcf_repo)
            rev1, tree1 = commits["c1"]
            lock_impure = self._lock_doc(
                rev1,
                tree1,
                extra_inputs={
                    "acme": {"type": "git", "url": ACME_URL, "ref": "main", "rev": bad_nix_rev, "tree": bad_nix_tree}
                },
            )
            pin_impure = {"tendcf": tendcf_repo, "acme": bad_nix_repo}

            # H5 compile-side hold: preflight HOLDS Job A on failed foreign static scan until ceremony marker admits it!
            tr_pf_p = d / "tr-pf-impure.json"
            tr_pf_p.write_bytes(_TUF.jcs_bytes(self.base_tr_doc))
            lock_impure_p = d / "lock-impure.json"
            lock_impure_p.write_bytes(_TUF.jcs_bytes(lock_impure))
            with self.assertRaisesRegex(_RP.ReleasePipelineError, "Job A HELD.*failed_foreign_static_scan"):
                _RP.run_job_b_prime_preflight(
                    site_repo=SITE_REPO,
                    head_commit=HEAD_COMMIT,
                    base_trust_root_path=tr_pf_p,
                    head_trust_root_path=tr_pf_p,
                    base_site_lock_path=lock_impure_p,
                    head_site_lock_path=lock_impure_p,
                    pin_repos=pin_impure,
                    now=NOW,
                )
            cm_pf_ov_p = d / "cm-pf-ov.json"
            cm_pf_ov_p.write_bytes(
                _sign_jcs_doc(
                    {
                        "schema_version": 1,
                        "attestation_kind": "gate5-ceremony-marker",
                        "marker_id": "cer-pf-ov-1",
                        "site_repo": SITE_REPO,
                        "head_commit": HEAD_COMMIT,
                        "issued_at": _TUF.format_utc_timestamp(NOW - datetime.timedelta(minutes=1)),
                        "expires_at": _TUF.format_utc_timestamp(NOW + datetime.timedelta(hours=1)),
                        "admits": {
                            "recipe_overrides": [
                                {
                                    "tree": bad_nix_tree,
                                    "static_scan_status": "fail",
                                    "ai_status": "reject",
                                    "reason": "Audited impure helper",
                                }
                            ]
                        },
                    },
                    0x41,
                )
            )
            pf_ov_res = _RP.run_job_b_prime_preflight(
                site_repo=SITE_REPO,
                head_commit=HEAD_COMMIT,
                base_trust_root_path=tr_pf_p,
                head_trust_root_path=tr_pf_p,
                base_site_lock_path=lock_impure_p,
                head_site_lock_path=lock_impure_p,
                pin_repos=pin_impure,
                ceremony_marker_path=cm_pf_ov_p,
                now=NOW,
            )
            self.assertEqual(pf_ov_res.ceremony_marker_id, "cer-pf-ov-1")

            # Duplicate AI review attestations -> REFUSED!
            dup_att = self._signed_ai_verdict(bad_nix_tree, static_scan_status="fail", ai_status="reject", run_id="gha-bp-5")
            with self.assertRaisesRegex(_RP.ReleasePipelineError, "duplicate AI review attestation"):
                _RP.verify_recipe_verdicts_plugin_free(
                    lock_impure,
                    base_trust_root=self.base_tr_doc,
                    pin_repos=pin_impure,
                    recipe_verdicts_raw=[dup_att, dup_att],
                    expected_ai_review_run_id="gha-bp-5",
                    now=NOW,
                )

            # Stale / mismatched run_id -> REFUSED!
            stale_att = self._signed_ai_verdict(bad_nix_tree, static_scan_status="fail", ai_status="reject", run_id="gha-bp-OLD")
            with self.assertRaisesRegex(_RP.ReleasePipelineError, "stale or cross-run AI review refused"):
                _RP.verify_recipe_verdicts_plugin_free(
                    lock_impure,
                    base_trust_root=self.base_tr_doc,
                    pin_repos=pin_impure,
                    recipe_verdicts_raw=[stale_att],
                    expected_ai_review_run_id="gha-bp-5",
                    now=NOW,
                )

            # AI attestation falsely claiming static_scan_status='pass' -> REFUSED!
            lying_att = self._signed_ai_verdict(bad_nix_tree, static_scan_status="pass", ai_status="accept", run_id="gha-bp-5")
            with self.assertRaisesRegex(_RP.ReleasePipelineError, "static_scan_status"):
                _RP.verify_recipe_verdicts_plugin_free(
                    lock_impure,
                    base_trust_root=self.base_tr_doc,
                    pin_repos=pin_impure,
                    recipe_verdicts_raw=[lying_att],
                    expected_ai_review_run_id="gha-bp-5",
                    now=NOW,
                )

            # Ceremony override with mismatched static_scan_status -> REFUSED!
            cm_bad_ov = {
                "marker_id": "cer-ov-bad",
                "issued_at": _TUF.format_utc_timestamp(NOW - datetime.timedelta(minutes=2)),
                "admits": {
                    "recipe_overrides": [
                        {
                            "tree": bad_nix_tree,
                            "static_scan_status": "pass",
                            "ai_status": "reject",
                            "reason": "Wrong static status",
                        }
                    ]
                },
            }
            with self.assertRaisesRegex(_RP.ReleasePipelineError, "does not match verified \\(static='fail', ai='reject'\\)"):
                _RP.verify_recipe_verdicts_plugin_free(
                    lock_impure,
                    base_trust_root=self.base_tr_doc,
                    pin_repos=pin_impure,
                    recipe_verdicts_raw=[dup_att],
                    ceremony_marker=cm_bad_ov,
                    expected_ai_review_run_id="gha-bp-5",
                    now=NOW,
                )

            # Exact CeremonyOverrideVerifier match -> PASSES, preserves override_reason, deterministic across timestamps!
            cm_good_ov = {
                "marker_id": "cer-ov-ok",
                "issued_at": _TUF.format_utc_timestamp(NOW - datetime.timedelta(minutes=2)),
                "admits": {
                    "recipe_overrides": [
                        {
                            "tree": bad_nix_tree,
                            "static_scan_status": "fail",
                            "ai_status": "reject",
                            "reason": "Audited impure helper",
                        }
                    ]
                },
            }
            v_t1 = _RP.verify_recipe_verdicts_plugin_free(
                lock_impure,
                base_trust_root=self.base_tr_doc,
                pin_repos=pin_impure,
                recipe_verdicts_raw=[dup_att],
                ceremony_marker=cm_good_ov,
                expected_ai_review_run_id="gha-bp-5",
                now=NOW,
            )
            v_t2 = _RP.verify_recipe_verdicts_plugin_free(
                lock_impure,
                base_trust_root=self.base_tr_doc,
                pin_repos=pin_impure,
                recipe_verdicts_raw=[dup_att],
                ceremony_marker=cm_good_ov,
                expected_ai_review_run_id="gha-bp-5",
                now=NOW + datetime.timedelta(minutes=10),
            )
            self.assertEqual(v_t1, v_t2)
            self.assertEqual(v_t1[0]["override_reason"], "Audited impure helper")
            self.assertIs(v_t1[0]["ceremony_override"], True)
            self.assertEqual(v_t1[0]["static_scan_status"], "fail")
            self.assertEqual(v_t1[0]["ai_status"], "reject")

            # H7: _verify_migration_semantic_equivalence catches semantic mutation hidden by version_bump!
            k_host = "ed25519:" + ("aa" * 32)
            g_v1 = _example_goal("host-m", k_host, extra_service_cmd="/usr/bin/true")
            g_v2_same = json.loads(json.dumps(g_v1))
            g_v2_same["schema_version"] = 2
            proj_same = _RP._PROJECTOR.project(g_v2_same)
            proj_same_bytes = bytes(proj_same) if isinstance(proj_same, (bytes, bytearray)) else _TUF.jcs_bytes(proj_same)
            _RP._verify_migration_semantic_equivalence(g_v1, g_v2_same, proj_same_bytes, "targets/host-m.goal.json")

            g_v2_mut = _example_goal("host-m", k_host, extra_service_cmd="/usr/bin/false")
            g_v2_mut["schema_version"] = 2
            proj_mut = _RP._PROJECTOR.project(g_v2_mut)
            proj_mut_bytes = bytes(proj_mut) if isinstance(proj_mut, (bytes, bytearray)) else _TUF.jcs_bytes(proj_mut)
            with self.assertRaisesRegex(_RP.ReleasePipelineError, "alters semantic domain/entry content"):
                _RP._verify_migration_semantic_equivalence(g_v1, g_v2_mut, proj_mut_bytes, "targets/host-m.goal.json")

            # M1: Short private value leaked inside a JSON map KEY -> refused WITHOUT echoing secret!
            k_a = "ed25519:" + ("aa" * 32)
            k_b = "ed25519:" + ("bb" * 32)
            g_ka = _example_goal("host-a", k_a)
            g_kb = _example_goal("host-b", k_b)
            first_svc = sorted(g_kb["domains"]["supervision"]["entries"]["service"].keys())[0]
            g_kb["domains"]["supervision"]["entries"]["service"][first_svc]["environment"] = {"k7": "1"}
            with self.assertRaises(_RP.ReleasePipelineError) as ctx_key:
                _RP._check_cross_host_isolation(
                    {"targets/host-a.goal.json": g_ka, "targets/host-b.goal.json": g_kb},
                    {"targets/host-a.goal.json": b"{}", "targets/host-b.goal.json": b"{}"},
                    host_private_values={k_a: ["k7"], k_b: ["other"]},
                )
            self.assertIn("cross-host isolation failure", str(ctx_key.exception))
            self.assertNotIn("k7", str(ctx_key.exception))

            # M2 + M4: resolve_authenticated_gate_tools accepts commit on SECOND allowed branch & returns TUF-authenticated previous_site_private_commit/tree!
            multi_repo = d / "tendcf-second-branch"
            multi_commits = _create_test_tendcf_repo(multi_repo)
            m_rev1, m_tree1 = multi_commits["c1"]
            m_rev2, m_tree2 = multi_commits["c2"]
            # Move master to an orphan branch that does NOT contain m_rev1; keep m_rev1 only on release-v1!
            _git(multi_repo, "branch", "release-v1", m_rev1)
            _git(multi_repo, "checkout", "--orphan", "new-master")
            (multi_repo / "tools" / "projector.py").write_text("# orphan\n", encoding="utf-8")
            _git(multi_repo, "add", ".")
            _git(multi_repo, "commit", "-m", "orphan master")
            _git(multi_repo, "branch", "-M", "new-master", "master")

            tr_multi = json.loads(json.dumps(self.base_tr_doc))
            tr_multi["tendcf"]["branches"] = ["master", "release-v1"]
            tr_multi_p = d / "tr-multi.json"
            tr_multi_p.write_bytes(_TUF.jcs_bytes(tr_multi))
            tuf_root_p = d / "tuf-root-multi.json"
            tuf_root_p.write_bytes(self.tuf_root_bytes)

            # Build a real TUF-signed previous release pointing to m_rev1 / m_tree1
            prev_rel = d / "prev-rel-multi"
            prev_rel.mkdir()
            (prev_rel / "targets").mkdir()
            g_bytes = _TUF.jcs_bytes(g_ka)
            (prev_rel / "targets" / "host-a.goal.json").write_bytes(g_bytes)
            (prev_rel / "targets" / "policy-tree.tar").write_bytes(b"tar")
            pub_res = _TUF.build_and_sign_tuf_release(
                trusted_root_bytes=self.tuf_root_bytes,
                release_dir=prev_rel,
                target_digests={
                    "targets/host-a.goal.json": (len(g_bytes), _TUF.sha256_hex(g_bytes)),
                    "targets/policy-tree.tar": (3, _TUF.sha256_hex(b"tar")),
                },
                custom={
                    "release_number": 1,
                    "site_repo": SITE_REPO,
                    "site_private_commit": "7" * 40,
                    "approved_head_commit": HEAD_COMMIT,
                    "site_private_tree": "8" * 40,
                    "site_lock_sha256": "sha256:" + ("1" * 64),
                    "tendcf_rev": m_rev1,
                    "tendcf_tree": m_tree1,
                    "gate_tools_tendcf_rev": m_rev1,
                    "plugin_set": {"in_tree": ["yaml"], "out_of_tree": []},
                    "signer_backend": "ci-env-secret",
                    "signer_path": "job-b-ci",
                    "break_glass": False,
                    "job_a_run_id": "gha-ja-prev",
                    "job_b_prime_run_id": "gha-jbp-prev",
                    "ceremony_marker_id": None,
                },
                release_version=1,
                targets_signers=(self.tgt_s,),
                snapshot_signers=(self.snap_s,),
                timestamp_signers=(self.ts_s,),
                previous_hwm=None,
                now=NOW,
            )
            hwm_multi_p = d / "hwm-multi.json"
            _TUF.save_high_water_mark(hwm_multi_p, pub_res.next_high_water_mark)

            res_multi = _RP.resolve_authenticated_gate_tools(
                site_repo=SITE_REPO,
                head_commit=HEAD_COMMIT,
                base_trust_root_path=tr_multi_p,
                trusted_tuf_root_path=tuf_root_p,
                previous_release_dir=prev_rel,
                previous_hwm_path=hwm_multi_p,
                first_release_bootstrap_path=None,
                pin_repos={"tendcf": multi_repo},
                now=NOW + datetime.timedelta(hours=24),
            )
            self.assertEqual(res_multi["gate_tools_tendcf_rev"], m_rev1)
            self.assertEqual(res_multi["gate_tools_tendcf_tree"], m_tree1)
            self.assertEqual(res_multi["previous_site_private_commit"], "7" * 40)
            self.assertEqual(res_multi["previous_site_private_tree"], "8" * 40)
            self.assertNotEqual(m_rev1, m_rev2)

    def test_r5_h1_h2_h3_h4_h5_h6_m1_m2_regressions(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)

            # H1 + H2 (R5): Canonical JCS preflight writer -> pre-compile attempt binding -> strict verifier!
            pf_auth = d / "pf-auth.json"
            pf_bound = d / "pf-auth.bound.json"
            pf_issued = NOW - datetime.timedelta(minutes=5)
            pf_rec = _RP.write_preflight_authorization_plugin_free(
                pf_auth,
                preflight_run_id="gha-500-1",
                pr_number=42,
                base_commit=BASE_COMMIT,
                head_commit=HEAD_COMMIT,
                head_tree=HEAD_TREE,
                tendcf_rev="3" * 40,
                ttl_seconds=3600,
                now=pf_issued,
            )
            pf_nonce = pf_rec["dispatch_nonce"]
            _RP.bind_preflight_dispatch_plugin_free(
                pf_auth,
                pf_bound,
                expected_preflight_run_id="gha-500-1",
                authorized_job_a_run_id="gha-501-1",
                now=pf_issued + datetime.timedelta(seconds=5),
            )
            # Rebinding to a second overlapping attempt -> REFUSED!
            with self.assertRaisesRegex(_RP.ReleasePipelineError, "ALREADY bound"):
                _RP.bind_preflight_dispatch_plugin_free(
                    pf_auth,
                    pf_bound,
                    expected_preflight_run_id="gha-500-1",
                    authorized_job_a_run_id="gha-501-2",
                    now=pf_issued + datetime.timedelta(seconds=6),
                )
            ja_ts = _TUF.format_utc_timestamp(NOW - datetime.timedelta(minutes=4))
            # Valid at job-a (in_progress) and at job-b-prime (completed/success)!
            _RP.verify_preflight_authorization_plugin_free(
                pf_auth,
                stage="job-a",
                expected_preflight_run_id="gha-500-1",
                preflight_workflow_name="tendcf Protected Release Pipeline",
                preflight_event="pull_request_target",
                preflight_status="in_progress",
                preflight_conclusion=None,
                pr_state="open",
                pr_head_sha=HEAD_COMMIT,
                pr_base_sha=BASE_COMMIT,
                job_a_run_id="gha-501-1",
                job_a_event="workflow_dispatch",
                job_a_triggering_actor="github-actions[bot]",
                job_a_created_at=ja_ts,
                expected_head_commit=HEAD_COMMIT,
                expected_base_commit=BASE_COMMIT,
                expected_tendcf_rev="3" * 40,
                expected_dispatch_nonce=pf_nonce,
                bound_record_path=pf_bound,
                now=NOW,
            )
            # Failed preflight (completed/failure) -> REFUSED at job-a!
            with self.assertRaisesRegex(_RP.ReleasePipelineError, "did not authorize compile"):
                _RP.verify_preflight_authorization_plugin_free(
                    pf_auth,
                    stage="job-a",
                    expected_preflight_run_id="gha-500-1",
                    preflight_workflow_name="tendcf Protected Release Pipeline",
                    preflight_event="pull_request_target",
                    preflight_status="completed",
                    preflight_conclusion="failure",
                    pr_state="open",
                    pr_head_sha=HEAD_COMMIT,
                    pr_base_sha=BASE_COMMIT,
                    job_a_run_id="gha-501-1",
                    job_a_event="workflow_dispatch",
                    job_a_triggering_actor="github-actions[bot]",
                    job_a_created_at=ja_ts,
                    bound_record_path=pf_bound,
                    now=NOW,
                )
            # Exact expiry instant (now == expires_at) -> REFUSED (strict <, H2)!
            pf_exp_dt = _TUF.parse_utc_timestamp(pf_rec["expires_at"], label="exp")
            with self.assertRaisesRegex(_RP.ReleasePipelineError, "expired"):
                _RP.verify_preflight_authorization_plugin_free(
                    pf_auth,
                    stage="job-a",
                    expected_preflight_run_id="gha-500-1",
                    preflight_workflow_name="tendcf Protected Release Pipeline",
                    preflight_event="pull_request_target",
                    preflight_status="completed",
                    preflight_conclusion="success",
                    pr_state="open",
                    pr_head_sha=HEAD_COMMIT,
                    pr_base_sha=BASE_COMMIT,
                    job_a_run_id="gha-501-1",
                    job_a_event="workflow_dispatch",
                    job_a_triggering_actor="github-actions[bot]",
                    job_a_created_at=ja_ts,
                    bound_record_path=pf_bound,
                    now=pf_exp_dt,
                )
            # Pre-issue dispatch timestamp (issued_at - 5s) -> REFUSED (zero 30s slack, H2)!
            with self.assertRaisesRegex(_RP.ReleasePipelineError, "outside strict preflight validity window"):
                _RP.verify_preflight_authorization_plugin_free(
                    pf_auth,
                    stage="job-a",
                    expected_preflight_run_id="gha-500-1",
                    preflight_workflow_name="tendcf Protected Release Pipeline",
                    preflight_event="pull_request_target",
                    preflight_status="completed",
                    preflight_conclusion="success",
                    pr_state="open",
                    pr_head_sha=HEAD_COMMIT,
                    pr_base_sha=BASE_COMMIT,
                    job_a_run_id="gha-501-1",
                    job_a_event="workflow_dispatch",
                    job_a_triggering_actor="github-actions[bot]",
                    job_a_created_at=_TUF.format_utc_timestamp(pf_issued - datetime.timedelta(seconds=5)),
                    bound_record_path=pf_bound,
                    now=NOW,
                )
            # Closed PR -> REFUSED!
            with self.assertRaisesRegex(_RP.ReleasePipelineError, "not open"):
                _RP.verify_preflight_authorization_plugin_free(
                    pf_auth,
                    stage="job-a",
                    expected_preflight_run_id="gha-500-1",
                    preflight_workflow_name="tendcf Protected Release Pipeline",
                    preflight_event="pull_request_target",
                    preflight_status="completed",
                    preflight_conclusion="success",
                    pr_state="closed",
                    pr_head_sha=HEAD_COMMIT,
                    pr_base_sha=BASE_COMMIT,
                    job_a_run_id="gha-501-1",
                    job_a_event="workflow_dispatch",
                    job_a_triggering_actor="github-actions[bot]",
                    job_a_created_at=ja_ts,
                    bound_record_path=pf_bound,
                    now=NOW,
                )
            # Manual human workflow_dispatch -> REFUSED!
            with self.assertRaisesRegex(_RP.ReleasePipelineError, "manual dispatch refused"):
                _RP.verify_preflight_authorization_plugin_free(
                    pf_auth,
                    stage="job-a",
                    expected_preflight_run_id="gha-500-1",
                    preflight_workflow_name="tendcf Protected Release Pipeline",
                    preflight_event="pull_request_target",
                    preflight_status="completed",
                    preflight_conclusion="success",
                    pr_state="open",
                    pr_head_sha=HEAD_COMMIT,
                    pr_base_sha=BASE_COMMIT,
                    job_a_run_id="gha-501-1",
                    job_a_event="workflow_dispatch",
                    job_a_triggering_actor="attacker-user",
                    job_a_created_at=ja_ts,
                    bound_record_path=pf_bound,
                    now=NOW,
                )
            # Overlapping attempt OR retry attempt 2 (gha-501-2) -> REFUSED BEFORE compiling (H2)!
            with self.assertRaisesRegex(_RP.ReleasePipelineError, "bound exclusively to"):
                _RP.verify_preflight_authorization_plugin_free(
                    pf_auth,
                    stage="job-a",
                    expected_preflight_run_id="gha-500-1",
                    preflight_workflow_name="tendcf Protected Release Pipeline",
                    preflight_event="pull_request_target",
                    preflight_status="completed",
                    preflight_conclusion="success",
                    pr_state="open",
                    pr_head_sha=HEAD_COMMIT,
                    pr_base_sha=BASE_COMMIT,
                    job_a_run_id="gha-501-2",
                    job_a_event="workflow_dispatch",
                    job_a_triggering_actor="github-actions[bot]",
                    job_a_created_at=ja_ts,
                    bound_record_path=pf_bound,
                    now=NOW,
                )
            # Job B' verifies pre-compile binding for gha-501-1 and refuses gha-501-2!
            _RP.verify_preflight_authorization_plugin_free(
                pf_auth,
                stage="job-b-prime",
                expected_preflight_run_id="gha-500-1",
                preflight_workflow_name="tendcf Protected Release Pipeline",
                preflight_event="pull_request_target",
                preflight_status="completed",
                preflight_conclusion="success",
                pr_state="open",
                pr_head_sha=HEAD_COMMIT,
                pr_base_sha=BASE_COMMIT,
                job_a_run_id="gha-501-1",
                job_a_event="workflow_dispatch",
                job_a_triggering_actor="github-actions[bot]",
                job_a_created_at=ja_ts,
                job_a_conclusion="success",
                bound_record_path=pf_bound,
                now=NOW,
            )
            with self.assertRaisesRegex(_RP.ReleasePipelineError, "bound exclusively to"):
                _RP.verify_preflight_authorization_plugin_free(
                    pf_auth,
                    stage="job-b-prime",
                    expected_preflight_run_id="gha-500-1",
                    preflight_workflow_name="tendcf Protected Release Pipeline",
                    preflight_event="pull_request_target",
                    preflight_status="completed",
                    preflight_conclusion="success",
                    pr_state="open",
                    pr_head_sha=HEAD_COMMIT,
                    pr_base_sha=BASE_COMMIT,
                    job_a_run_id="gha-501-2",
                    job_a_event="workflow_dispatch",
                    job_a_triggering_actor="github-actions[bot]",
                    job_a_created_at=ja_ts,
                    job_a_conclusion="success",
                    bound_record_path=pf_bound,
                    now=NOW,
                )

            # M1: external_import.without_ai='refuse' governs IMPORT ONLY — B'/B still accepts exact signed Gate 5 ceremony override
            # AND preserves authenticated reason verbatim (without stripping)!
            tendcf_repo = d / "tendcf-m1"
            commits = _create_test_tendcf_repo(tendcf_repo)
            rev1, tree1 = commits["c1"]
            acme_repo = d / "acme-m1"
            acme_rev, acme_tree = _create_test_foreign_repo(acme_repo)
            tr_refuse = json.loads(json.dumps(self.base_tr_doc))
            tr_refuse["external_import"]["without_ai"] = "refuse"
            lock_m1 = self._lock_doc(
                rev1,
                tree1,
                extra_inputs={"acme": {"type": "git", "url": ACME_URL, "ref": "main", "rev": acme_rev, "tree": acme_tree}},
            )
            cm_unavail = {
                "marker_id": "cer-offline-1",
                "issued_at": _TUF.format_utc_timestamp(NOW - datetime.timedelta(minutes=2)),
                "admits": {
                    "recipe_overrides": [
                        {
                            "tree": acme_tree,
                            "static_scan_status": "pass",
                            "ai_status": "unavailable",
                            "reason": "  Audited offline verbatim  ",
                        }
                    ]
                },
            }
            m1_verdicts = _RP.verify_recipe_verdicts_plugin_free(
                lock_m1,
                base_trust_root=tr_refuse,
                pin_repos={"tendcf": tendcf_repo, "acme": acme_repo},
                recipe_verdicts_raw=[],
                ceremony_marker=cm_unavail,
                expected_ai_review_run_id="gha-bp-m1",
                now=NOW,
            )
            self.assertEqual(len(m1_verdicts), 1)
            self.assertIs(m1_verdicts[0]["ceremony_override"], True)
            self.assertEqual(m1_verdicts[0]["override_reason"], "  Audited offline verbatim  ")

            # H3: Protected live foreign recipe reviewer produces signed per-run recipe-verdicts.json!
            reviewer_py = d / "fake_ai_reviewer.py"
            reviewer_py.write_text(
                "import argparse, json\n"
                "p = argparse.ArgumentParser()\n"
                "for a in ('--input-name','--repo','--tree','--static-scan-status','--run-id','--output'):\n"
                "    p.add_argument(a, required=True)\n"
                "args = p.parse_args()\n"
                "with open(args.output, 'w', encoding='utf-8') as fh:\n"
                "    json.dump({'frontend': 'nix', 'ai_status': 'accept', 'reviewer': 'live-test-bot', 'summary': 'Clean pure recipe.'}, fh)\n",
                encoding="utf-8",
            )
            lock_h3_p = d / "lock-h3.json"
            lock_h3_p.write_bytes(_TUF.jcs_bytes(lock_m1))
            rv_out = d / "recipe-verdicts.json"
            raw_h3_out = d / "raw-reviews-h3.json"
            _RP.run_keyless_foreign_recipe_reviewers_plugin_free(
                site_lock_path=lock_h3_p,
                pin_repos={"tendcf": tendcf_repo, "acme": acme_repo},
                job_b_prime_run_id="gha-bp-777-1",
                output_path=raw_h3_out,
                ai_review_cmd=f"{sys.executable} -I -S {reviewer_py}",
                gate_tools_tendcf_rev=rev1,
                now=NOW,
            )
            produced = _RP.sign_foreign_recipe_verdicts_plugin_free(
                site_lock_path=lock_h3_p,
                pin_repos={"tendcf": tendcf_repo, "acme": acme_repo},
                raw_reviews_path=raw_h3_out,
                job_b_prime_run_id="gha-bp-777-1",
                output_path=rv_out,
                attestation_signer=self.att_s,
                expected_gate_tools_tendcf_rev=rev1,
                now=NOW,
            )
            self.assertEqual(len(produced), 1)
            self.assertEqual(produced[0]["run_id"], "gha-bp-777-1")
            checked_h3 = _RP.verify_recipe_verdicts_plugin_free(
                lock_m1,
                base_trust_root=tr_refuse,
                pin_repos={"tendcf": tendcf_repo, "acme": acme_repo},
                recipe_verdicts_raw=json.loads(rv_out.read_text(encoding="utf-8")),
                expected_ai_review_run_id="gha-bp-777-1",
                now=NOW,
            )
            self.assertEqual(checked_h3[0]["ai_status"], "accept")
            self.assertIs(checked_h3[0]["ceremony_override"], False)

            # M2: materialize_git_tree_exact refuses symlinked & non-empty existing destinations AND omits removed files on fresh dir!
            m2_repo = d / "m2-git"
            m2_repo.mkdir()
            _git(m2_repo, "init", "-b", "master")
            (m2_repo / "keep.txt").write_text("v1\n", encoding="utf-8")
            (m2_repo / "remove-me.txt").write_text("gone\n", encoding="utf-8")
            _git(m2_repo, "add", ".")
            _git(m2_repo, "commit", "-m", "v1")
            c_m2_1 = _git(m2_repo, "rev-parse", "HEAD")
            (m2_repo / "remove-me.txt").unlink()
            _git(m2_repo, "add", "-A")
            _git(m2_repo, "commit", "-m", "v2 remove file")
            c_m2_2 = _git(m2_repo, "rev-parse", "HEAD")

            dst1 = d / "mat-m2-1"
            _RP.materialize_git_tree_exact(m2_repo, c_m2_1, dst1)
            self.assertTrue((dst1 / "remove-me.txt").exists())
            with self.assertRaisesRegex(_RP.ReleasePipelineError, "non-empty"):
                _RP.materialize_git_tree_exact(m2_repo, c_m2_2, dst1)
            sym_dst = d / "mat-m2-sym"
            os.symlink(d, sym_dst)
            with self.assertRaisesRegex(_RP.ReleasePipelineError, "must not be a symlink"):
                _RP.materialize_git_tree_exact(m2_repo, c_m2_2, sym_dst)
            dst2 = d / "mat-m2-2"
            _RP.materialize_git_tree_exact(m2_repo, c_m2_2, dst2)
            self.assertTrue((dst2 / "keep.txt").exists())
            self.assertFalse((dst2 / "remove-me.txt").exists())

            # H5: Expanded workflow/action/signer/env classifier + external verify_signer_admission_plugin_free!
            s_repo = d / "site-h5.git"
            s_repo.mkdir()
            _git(s_repo, "init", "-b", "master")
            (s_repo / ".github" / "workflows").mkdir(parents=True)
            (s_repo / ".github" / "actions" / "helper").mkdir(parents=True)
            (s_repo / "custom-signer").mkdir(parents=True)
            (s_repo / ".github" / "workflows" / "tendcf-release.yml").write_text(
                "name: rel\nsteps:\n  - uses: ./.github/actions/helper\n  - run: ./custom-signer/sign.sh\n",
                encoding="utf-8",
            )
            (s_repo / ".github" / "actions" / "helper" / "action.yml").write_text("name: helper v1\n", encoding="utf-8")
            (s_repo / "custom-signer" / "sign.sh").write_text("#!/bin/sh\necho v1\n", encoding="utf-8")
            (s_repo / "site-trust-root.json").write_bytes(_TUF.jcs_bytes(self.base_tr_doc))
            (s_repo / "tuf-root.json").write_bytes(self.tuf_root_bytes)
            lock_s_bytes = _TUF.jcs_bytes(self._lock_doc(rev1, tree1))
            (s_repo / "site.lock").write_bytes(lock_s_bytes)
            _git(s_repo, "add", ".")
            _git(s_repo, "commit", "-m", "base")
            s_base = _git(s_repo, "rev-parse", "HEAD")

            # Mutate ONLY custom-signer/sign.sh referenced by an UNCHANGED workflow!
            (s_repo / "custom-signer" / "sign.sh").write_text("#!/bin/sh\necho evil\n", encoding="utf-8")
            _git(s_repo, "add", ".")
            _git(s_repo, "commit", "-m", "mutate helper")
            s_merge = _git(s_repo, "rev-parse", "HEAD")
            s_tree = _git(s_repo, "rev-parse", "HEAD^{tree}")

            d_base_mat = d / "h5-base"
            d_merge_mat = d / "h5-merge"
            _RP.materialize_git_tree_exact(s_repo, s_base, d_base_mat)
            _RP.materialize_git_tree_exact(s_repo, s_merge, d_merge_mat)
            wf_sha_h5 = _RP.classify_site_diff_plugin_free(d_base_mat, d_merge_mat)
            self.assertIsNotNone(wf_sha_h5)

            rstore = d / "rstore-h5"
            app_dir = rstore / "approvals" / f"{s_merge}-{s_tree}" / "gha-bp-h5-1"
            app_dir.mkdir(parents=True)
            prev_sha_h5 = "sha256:" + ("7" * 64)
            (app_dir / "job-b-prime-approval.json").write_bytes(
                _sign_jcs_doc(
                    {
                        "schema_version": 1,
                        "attestation_kind": "job-b-prime-approval",
                        "site_repo": SITE_REPO,
                        "base_commit": s_base,
                        "head_commit": s_merge,
                        "head_tree": s_tree,
                        "job_a_run_id": "gha-ja-h5-1",
                        "job_b_prime_run_id": "gha-bp-h5-1",
                        "site_lock_sha256": _TUF.sha256_prefixed(lock_s_bytes),
                        "job_a_manifest_sha256": "sha256:" + ("8" * 64),
                        "previous_release_version": 0,
                        "gate_tools_tendcf_rev": rev1,
                        "derived_plugin_set": {"in_tree": ["yaml"], "out_of_tree": []},
                        "preview_sha256": prev_sha_h5,
                        "privileged_hunks_present": False,
                        "ceremony_marker_id": "cer-h5-1",
                        "migration": False,
                        "issued_at": _TUF.format_utc_timestamp(NOW - datetime.timedelta(minutes=2)),
                        "expires_at": _TUF.format_utc_timestamp(NOW + datetime.timedelta(hours=1)),
                    },
                    0x42,
                )
            )
            (rstore / "reviewed-previews").mkdir(parents=True)
            self._write_human_review(
                rstore / "reviewed-previews" / f"{s_merge}-{s_tree}.json",
                head_commit=s_merge,
                head_tree=s_tree,
                job_a_run_id="gha-ja-h5-1",
                job_b_prime_run_id="gha-bp-h5-1",
                preview_sha256=prev_sha_h5,
                seed_byte=0x41,
            )
            # Without ceremony marker -> external verify_signer_admission BLOCKS!
            with self.assertRaisesRegex(_RP.ReleasePipelineError, "signer-admission BLOCKED"):
                _RP.verify_signer_admission_plugin_free(
                    site_repo=SITE_REPO,
                    site_mirror_path=s_repo,
                    release_store_path=rstore,
                    merge_commit=s_merge,
                    approved_head_commit=s_merge,
                    now=NOW,
                )
            # With exact ceremony marker -> external verify_signer_admission PASSES!
            (rstore / "ceremony-markers").mkdir(parents=True)
            (rstore / "ceremony-markers" / f"{s_merge}.json").write_bytes(
                _sign_jcs_doc(
                    {
                        "schema_version": 1,
                        "attestation_kind": "gate5-ceremony-marker",
                        "marker_id": "cer-h5-1",
                        "site_repo": SITE_REPO,
                        "head_commit": s_merge,
                        "issued_at": _TUF.format_utc_timestamp(NOW - datetime.timedelta(minutes=1)),
                        "expires_at": _TUF.format_utc_timestamp(NOW + datetime.timedelta(hours=1)),
                        "admits": {"workflow_or_signer_change_sha256": wf_sha_h5},
                    },
                    0x41,
                )
            )
            adm = _RP.verify_signer_admission_plugin_free(
                site_repo=SITE_REPO,
                site_mirror_path=s_repo,
                release_store_path=rstore,
                merge_commit=s_merge,
                approved_head_commit=s_merge,
                now=NOW,
            )
            self.assertEqual(adm["workflow_or_signer_change_sha256"], wf_sha_h5)
            self.assertEqual(adm["ceremony_marker_id"], "cer-h5-1")

            # H6: Schema migration (8 -> 9) with unchanged host projections + valid ceremony marker + changed policy-tree.tar -> REFUSED!
            k_h6 = "ed25519:" + ("aa" * 32)
            g_h6_v2 = _example_goal("host-a", k_h6)
            g_h6_v2["schema_version"] = 9
            g_h6_v1 = json.loads(json.dumps(g_h6_v2))
            g_h6_v1["schema_version"] = 8
            rel_h6_prev = d / "rel-h6-prev"
            (rel_h6_prev / "targets").mkdir(parents=True)
            gb_v1 = _TUF.jcs_bytes(g_h6_v1)
            (rel_h6_prev / "targets" / "host-a.goal.json").write_bytes(gb_v1)
            (rel_h6_prev / "targets" / "policy-tree.tar").write_bytes(b"policy-v1")
            lock_h6_bytes = _TUF.jcs_bytes(self._lock_doc(rev1, tree1))
            lock_h6_p = d / "lock-h6.json"
            lock_h6_p.write_bytes(lock_h6_bytes)
            tr_h6_p = d / "tr-h6.json"
            tr_h6_p.write_bytes(_TUF.jcs_bytes(self.base_tr_doc))
            tuf_h6_p = d / "tuf-h6.json"
            tuf_h6_p.write_bytes(self.tuf_root_bytes)
            pub_h6 = _TUF.build_and_sign_tuf_release(
                trusted_root_bytes=self.tuf_root_bytes,
                release_dir=rel_h6_prev,
                target_digests={
                    "targets/host-a.goal.json": (len(gb_v1), _TUF.sha256_hex(gb_v1)),
                    "targets/policy-tree.tar": (len(b"policy-v1"), _TUF.sha256_hex(b"policy-v1")),
                },
                custom={
                    "release_number": 1,
                    "site_repo": SITE_REPO,
                    "site_private_commit": BASE_COMMIT,
                    "approved_head_commit": BASE_COMMIT,
                    "site_private_tree": HEAD_TREE,
                    "site_lock_sha256": _TUF.sha256_prefixed(lock_h6_bytes),
                    "tendcf_rev": rev1,
                    "tendcf_tree": tree1,
                    "gate_tools_tendcf_rev": rev1,
                    "plugin_set": {"in_tree": ["yaml"], "out_of_tree": []},
                    "signer_backend": "ci-env-secret",
                    "signer_path": "job-b-ci",
                    "break_glass": False,
                    "job_a_run_id": "gha-ja-h6-1",
                    "job_b_prime_run_id": "gha-bp-h6-1",
                    "ceremony_marker_id": None,
                },
                release_version=1,
                targets_signers=(self.tgt_s,),
                snapshot_signers=(self.snap_s,),
                timestamp_signers=(self.ts_s,),
                previous_hwm=None,
                now=NOW,
            )
            ja_h6 = d / "ja-h6"
            m_h6 = self._write_job_a_dir(
                ja_h6,
                lock_h6_bytes,
                {"host-a": g_h6_v2},
                b"policy-v2-CHANGED",
                tendcf_rev=rev1,
                tendcf_tree=tree1,
            )
            pl_h6 = d / "plugins-h6.toml"
            pl_h6.write_text('schema_version = 1\n[[plugins]]\nname = "yaml"\nkind = "frontend"\nsource = "in-tree"\n', encoding="utf-8")
            with self.assertRaisesRegex(_RP.ReleasePipelineError, "alters policy-tree.tar digest"):
                _RP.run_job_b_prime(
                    site_repo=SITE_REPO,
                    base_commit=BASE_COMMIT,
                    head_commit=HEAD_COMMIT,
                    head_tree=HEAD_TREE,
                    job_b_prime_run_id="gha-bp-h6-2",
                    expected_job_a_run_id="gha-job-a-1",
                    gate_tools_tendcf_rev=rev1,
                    base_trust_root_path=tr_h6_p,
                    trusted_tuf_root_path=tuf_h6_p,
                    site_lock_path=lock_h6_p,
                    previous_site_lock_path=lock_h6_p,
                    manifest_path=m_h6,
                    artifacts_dir=ja_h6,
                    output_dir=d / "jbp-h6-out",
                    attestation_signer=self.att_s,
                    previous_release_version=1,
                    previous_release_dir=rel_h6_prev,
                    previous_hwm=pub_h6.next_high_water_mark,
                    plugins_toml_path=pl_h6,
                    previous_plugins_toml_path=pl_h6,
                    pin_repos={"tendcf": tendcf_repo},
                    migration=True,
                    now=NOW,
                )

    def test_r6_h3_h4_h5_h6_h7_h8_m2_m3_m4_m5_m6_regressions(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            tendcf_repo = d / "tendcf-r6"
            commits = _create_test_tendcf_repo(tendcf_repo)
            rev1, tree1 = commits["c1"]
            acme_repo = d / "acme-r6"
            acme_rev, acme_tree = _create_test_foreign_repo(acme_repo)

            # H3 (keyless reviewer scrubbed env) + M4 (two input names sharing ONE tree) + M5 (deferred key) + M6 (atomic empty overwrite)!
            secret_probe_py = d / "secret_probe_reviewer.py"
            secret_probe_py.write_text(
                "import argparse, json, os, sys\n"
                "for k in os.environ:\n"
                "    if any(w in k.upper() for w in ('KEY', 'SECRET', 'TOKEN', 'PEM')):\n"
                "        sys.exit(f'SECRET_LEAK:{k}')\n"
                "p = argparse.ArgumentParser()\n"
                "for a in ('--input-name','--repo','--tree','--static-scan-status','--run-id','--output'):\n"
                "    p.add_argument(a, required=True)\n"
                "p.add_argument('--mode', default='accept')\n"
                "args = p.parse_args()\n"
                "with open(args.output, 'w', encoding='utf-8') as fh:\n"
                "    json.dump({'frontend': 'nix', 'ai_status': args.mode, 'reviewer': 'keyless-bot', 'summary': 'Scrubbed.'}, fh)\n",
                encoding="utf-8",
            )
            lock_dup_tree = self._lock_doc(
                rev1,
                tree1,
                extra_inputs={
                    "acme-a": {"type": "git", "url": ACME_URL, "ref": "main", "rev": acme_rev, "tree": acme_tree},
                    "acme-b": {"type": "git", "url": ACME_URL, "ref": "main", "rev": acme_rev, "tree": acme_tree},
                },
            )
            lock_dup_p = d / "lock-dup.json"
            lock_dup_p.write_bytes(_TUF.jcs_bytes(lock_dup_tree))
            raw_out = d / "raw-reviews.json"
            signed_out = d / "signed-verdicts.json"

            # Inject a dummy secret into parent env and prove child reviewer CANNOT see it (H3)!
            old_secret = os.environ.get("TENDCF_ATTESTATION_KEY_PEM")
            os.environ["TENDCF_ATTESTATION_KEY_PEM"] = "SHOULD-NOT-BE-VISIBLE"
            try:
                raw_revs = _RP.run_keyless_foreign_recipe_reviewers_plugin_free(
                    site_lock_path=lock_dup_p,
                    pin_repos={"tendcf": tendcf_repo, "acme-a": acme_repo, "acme-b": acme_repo},
                    job_b_prime_run_id="gha-bp-r6-1",
                    output_path=raw_out,
                    ai_review_cmd=f"{sys.executable} -I -S {secret_probe_py} --mode accept",
                    gate_tools_tendcf_rev=rev1,
                    now=NOW,
                )
            finally:
                if old_secret is None:
                    os.environ.pop("TENDCF_ATTESTATION_KEY_PEM", None)
                else:
                    os.environ["TENDCF_ATTESTATION_KEY_PEM"] = old_secret
            # M4: TWO input names sharing one tree -> ONE review & ONE signed attestation, verified for BOTH inputs!
            self.assertEqual(len(raw_revs), 1)
            signed_atts = _RP.sign_foreign_recipe_verdicts_plugin_free(
                site_lock_path=lock_dup_p,
                pin_repos={"tendcf": tendcf_repo, "acme-a": acme_repo, "acme-b": acme_repo},
                raw_reviews_path=raw_out,
                job_b_prime_run_id="gha-bp-r6-1",
                output_path=signed_out,
                attestation_signer=self.att_s,
                expected_gate_tools_tendcf_rev=rev1,
                now=NOW,
            )
            self.assertEqual(len(signed_atts), 1)
            verified_both = _RP.verify_recipe_verdicts_plugin_free(
                lock_dup_tree,
                base_trust_root=self.base_tr_doc,
                pin_repos={"tendcf": tendcf_repo, "acme-a": acme_repo, "acme-b": acme_repo},
                recipe_verdicts_raw=json.loads(signed_out.read_text(encoding="utf-8")),
                expected_ai_review_run_id="gha-bp-r6-1",
                now=NOW,
            )
            self.assertEqual([v["input"] for v in verified_both], ["acme-a", "acme-b"])

            # M5 + M6: Unavailable review against the SAME output paths overwrites with `[]` AND succeeds WITHOUT any key!
            raw_unavail = _RP.run_keyless_foreign_recipe_reviewers_plugin_free(
                site_lock_path=lock_dup_p,
                pin_repos={"tendcf": tendcf_repo, "acme-a": acme_repo, "acme-b": acme_repo},
                job_b_prime_run_id="gha-bp-r6-1",
                output_path=raw_out,
                ai_review_cmd=f"{sys.executable} -I -S {secret_probe_py} --mode unavailable",
                gate_tools_tendcf_rev=rev1,
                now=NOW,
            )
            self.assertEqual(raw_unavail, [])
            self.assertEqual(json.loads(raw_out.read_text(encoding="utf-8")), [])
            signed_empty = _RP.sign_foreign_recipe_verdicts_plugin_free(
                site_lock_path=lock_dup_p,
                pin_repos={"tendcf": tendcf_repo, "acme-a": acme_repo, "acme-b": acme_repo},
                raw_reviews_path=raw_out,
                job_b_prime_run_id="gha-bp-r6-1",
                output_path=signed_out,
                attestation_signer=None,
                attestation_key_pem=None,  # M5: deferred key load!
                expected_gate_tools_tendcf_rev=rev1,
                now=NOW,
            )
            self.assertEqual(signed_empty, [])
            self.assertEqual(json.loads(signed_out.read_text(encoding="utf-8")), [])

            # H4: Symlink in foreign recipe tree is HARD-REFUSED (never overridable 'fail'), and recipe-entrypoints.json is auto-loaded!
            sym_recipe = d / "sym-recipe"
            sym_recipe.mkdir()
            _git(sym_recipe, "init", "-b", "main")
            (sym_recipe / "recipe.nix").write_text("{ ok = 1; }\n", encoding="utf-8")
            os.symlink("recipe.nix", sym_recipe / "link.nix")
            _git(sym_recipe, "add", ".")
            _git(sym_recipe, "commit", "-m", "add symlink")
            with self.assertRaisesRegex(_RP.ReleasePipelineError, "forbidden symlink/non-blob"):
                _RP.scan_foreign_git_tree_plugin_free(sym_recipe, _git(sym_recipe, "rev-parse", "HEAD^{tree}"))

            # H8: Data-only foreign services.yml tree (zero .nix) is classified as 'data-only', NOT 'empty-recipe-tree'!
            data_foreign = d / "data-foreign"
            data_foreign.mkdir()
            _git(data_foreign, "init", "-b", "main")
            (data_foreign / "services.yml").write_text("schema_version: 1\nservices: []\n", encoding="utf-8")
            _git(data_foreign, "add", ".")
            _git(data_foreign, "commit", "-m", "data only")
            df_tree = _git(data_foreign, "rev-parse", "HEAD^{tree}")
            kind_df, status_df, findings_df = _RP.classify_and_scan_foreign_git_tree_plugin_free(
                data_foreign, df_tree, allow_data_only=True
            )
            self.assertEqual((kind_df, status_df, findings_df), ("data-only", "pass", ()))

            # H5: Transitive helper script outside .github/ AND mode-only change (100644 -> 100755) BOTH caught!
            s_a = d / "site-mode-a"
            s_b = d / "site-mode-b"
            (s_a / "deep" / "nested").mkdir(parents=True)
            (s_b / "deep" / "nested").mkdir(parents=True)
            (s_a / "deep" / "nested" / "helper.py").write_text("print(1)\n", encoding="utf-8")
            (s_b / "deep" / "nested" / "helper.py").write_text("print(1)\n", encoding="utf-8")
            os.chmod(s_a / "deep" / "nested" / "helper.py", 0o644)
            os.chmod(s_b / "deep" / "nested" / "helper.py", 0o755)  # mode-only change!
            self.assertIsNotNone(_RP.classify_site_diff_plugin_free(s_a, s_b))
            os.chmod(s_b / "deep" / "nested" / "helper.py", 0o644)
            self.assertIsNone(_RP.classify_site_diff_plugin_free(s_a, s_b))
            (s_b / "deep" / "nested" / "helper.py").write_text("print(2)\n", encoding="utf-8")  # transitive content change!
            self.assertIsNotNone(_RP.classify_site_diff_plugin_free(s_a, s_b))

            # H6 + H7: Current human review + EXPIRED automated approval REFUSED by verify_signer_admission;
            # meanwhile verify_refresh_admission + refresh_online_metadata SUCCEEDS 24h later!
            s_repo = d / "site-h67.git"
            s_repo.mkdir()
            _git(s_repo, "init", "-b", "master")
            _git(s_repo, "remote", "add", "origin", SITE_REPO + ".git")
            (s_repo / "site-trust-root.json").write_bytes(_TUF.jcs_bytes(self.base_tr_doc))
            (s_repo / "tuf-root.json").write_bytes(self.tuf_root_bytes)
            lock_b = _TUF.jcs_bytes(self._lock_doc(rev1, tree1))
            (s_repo / "site.lock").write_bytes(lock_b)
            (s_repo / "services.yml").write_text("schema_version: 1\nservices: []\n", encoding="utf-8")
            _git(s_repo, "add", ".")
            _git(s_repo, "commit", "-m", "base")
            s_base = _git(s_repo, "rev-parse", "HEAD")
            (s_repo / "services.yml").write_text("schema_version: 1\nservices: []\n# bump\n", encoding="utf-8")
            _git(s_repo, "add", ".")
            _git(s_repo, "commit", "-m", "merge")
            s_merge = _git(s_repo, "rev-parse", "HEAD")
            s_tree = _git(s_repo, "rev-parse", "HEAD^{tree}")

            rs67 = d / "rstore-h67"
            app_dir67 = rs67 / "approvals" / f"{s_merge}-{s_tree}" / "gha-bp-h67-1"
            app_dir67.mkdir(parents=True)
            prev_sha67 = "sha256:" + ("9" * 64)
            # Automated approval ALREADY expired 1 minute ago, while human review is still valid!
            (app_dir67 / "job-b-prime-approval.json").write_bytes(
                _sign_jcs_doc(
                    {
                        "schema_version": 1,
                        "attestation_kind": "job-b-prime-approval",
                        "site_repo": SITE_REPO,
                        "base_commit": s_base,
                        "head_commit": s_merge,
                        "head_tree": s_tree,
                        "job_a_run_id": "gha-ja-h67-1",
                        "job_b_prime_run_id": "gha-bp-h67-1",
                        "site_lock_sha256": _TUF.sha256_prefixed(lock_b),
                        "job_a_manifest_sha256": "sha256:" + ("8" * 64),
                        "previous_release_version": 0,
                        "gate_tools_tendcf_rev": rev1,
                        "derived_plugin_set": {"in_tree": ["yaml"], "out_of_tree": []},
                        "preview_sha256": prev_sha67,
                        "privileged_hunks_present": False,
                        "ceremony_marker_id": None,
                        "migration": False,
                        "issued_at": _TUF.format_utc_timestamp(NOW - datetime.timedelta(hours=2)),
                        "expires_at": _TUF.format_utc_timestamp(NOW - datetime.timedelta(minutes=1)),
                    },
                    0x42,
                )
            )
            (rs67 / "reviewed-previews").mkdir(parents=True)
            self._write_human_review(
                rs67 / "reviewed-previews" / f"{s_merge}-{s_tree}.json",
                head_commit=s_merge,
                head_tree=s_tree,
                job_a_run_id="gha-ja-h67-1",
                job_b_prime_run_id="gha-bp-h67-1",
                preview_sha256=prev_sha67,
                seed_byte=0x41,
                now=NOW,
            )
            with self.assertRaisesRegex(_RP.ReleasePipelineError, "expired"):
                _RP.verify_signer_admission_plugin_free(
                    site_repo=SITE_REPO,
                    site_mirror_path=s_repo,
                    release_store_path=rs67,
                    merge_commit=s_merge,
                    approved_head_commit=s_merge,
                    now=NOW,
                )

            # H7: Publish v1 at NOW, advance 24h past ALL PR/human/approval expiries -> target signing CLOSED, refresh admission + refresh SUCCEEDS!
            rel67 = d / "rel-h67"
            (rel67 / "targets").mkdir(parents=True)
            g_b = _TUF.jcs_bytes(_example_goal("host-a", "ed25519:" + ("aa" * 32)))
            (rel67 / "targets" / "host-a.goal.json").write_bytes(g_b)
            (rel67 / "targets" / "policy-tree.tar").write_bytes(b"tar")
            pub67 = _TUF.build_and_sign_tuf_release(
                trusted_root_bytes=self.tuf_root_bytes,
                release_dir=rel67,
                target_digests={
                    "targets/host-a.goal.json": (len(g_b), _TUF.sha256_hex(g_b)),
                    "targets/policy-tree.tar": (3, _TUF.sha256_hex(b"tar")),
                },
                custom={
                    "release_number": 1,
                    "site_repo": SITE_REPO,
                    "site_private_commit": s_merge,
                    "approved_head_commit": s_merge,
                    "site_private_tree": s_tree,
                    "site_lock_sha256": _TUF.sha256_prefixed(lock_b),
                    "tendcf_rev": rev1,
                    "tendcf_tree": tree1,
                    "gate_tools_tendcf_rev": rev1,
                    "plugin_set": {"in_tree": ["yaml"], "out_of_tree": []},
                    "signer_backend": "ci-env-secret",
                    "signer_path": "job-b-ci",
                    "break_glass": False,
                    "job_a_run_id": "gha-ja-h67-1",
                    "job_b_prime_run_id": "gha-bp-h67-1",
                    "ceremony_marker_id": None,
                },
                release_version=1,
                targets_signers=(self.tgt_s,),
                snapshot_signers=(self.snap_s,),
                timestamp_signers=(self.ts_s,),
                previous_hwm=None,
                now=NOW,
            )
            hwm67_p = d / "hwm67.json"
            _TUF.save_high_water_mark(hwm67_p, pub67.next_high_water_mark)
            tuf_root67_p = d / "tuf-root67.json"
            tuf_root67_p.write_bytes(self.tuf_root_bytes)

            later_24h = NOW + datetime.timedelta(hours=24)
            # Target signing stays CLOSED after approval expiry!
            with self.assertRaises(_RP.ReleasePipelineError):
                _RP.verify_signer_admission_plugin_free(
                    site_repo=SITE_REPO,
                    site_mirror_path=s_repo,
                    release_store_path=rs67,
                    merge_commit=s_merge,
                    approved_head_commit=s_merge,
                    now=later_24h,
                )
            # Separately scoped refresh admission + online refresh SUCCEEDS when full deployment identity matches!
            ref_adm = _RP.verify_refresh_admission_plugin_free(
                trusted_tuf_root_path=tuf_root67_p,
                release_dir=rel67,
                hwm_path=hwm67_p,
                site_repo=SITE_REPO,
                site_mirror_path=s_repo,
                deployment_sha=s_merge,
                workflow_name="tendcf Protected Release Pipeline",
                event_name="schedule",
                verifier_tendcf_rev=rev1,
                now=later_24h,
            )
            self.assertEqual(ref_adm["release_version"], 1)
            # H5: Wrong event, wrong workflow, wrong site_repo, wrong verifier_tendcf_rev, or drifted deployment_sha -> REFUSED!
            with self.assertRaisesRegex(_RP.ReleasePipelineError, "scheduled refresh"):
                _RP.verify_refresh_admission_plugin_free(
                    trusted_tuf_root_path=tuf_root67_p, release_dir=rel67, hwm_path=hwm67_p,
                    site_repo=SITE_REPO, site_mirror_path=s_repo, deployment_sha=s_merge,
                    workflow_name="tendcf Protected Release Pipeline", event_name="workflow_dispatch",
                    verifier_tendcf_rev=rev1, now=later_24h,
                )
            with self.assertRaisesRegex(_RP.ReleasePipelineError, "workflow_name"):
                _RP.verify_refresh_admission_plugin_free(
                    trusted_tuf_root_path=tuf_root67_p, release_dir=rel67, hwm_path=hwm67_p,
                    site_repo=SITE_REPO, site_mirror_path=s_repo, deployment_sha=s_merge,
                    workflow_name="Rogue Workflow", event_name="schedule",
                    verifier_tendcf_rev=rev1, now=later_24h,
                )
            with self.assertRaisesRegex(_RP.ReleasePipelineError, "site_repo"):
                _RP.verify_refresh_admission_plugin_free(
                    trusted_tuf_root_path=tuf_root67_p, release_dir=rel67, hwm_path=hwm67_p,
                    site_repo="https://github.com/evil/other", site_mirror_path=s_repo, deployment_sha=s_merge,
                    workflow_name="tendcf Protected Release Pipeline", event_name="schedule",
                    verifier_tendcf_rev=rev1, now=later_24h,
                )
            with self.assertRaisesRegex(_RP.ReleasePipelineError, "verifier_tendcf_rev"):
                _RP.verify_refresh_admission_plugin_free(
                    trusted_tuf_root_path=tuf_root67_p, release_dir=rel67, hwm_path=hwm67_p,
                    site_repo=SITE_REPO, site_mirror_path=s_repo, deployment_sha=s_merge,
                    workflow_name="tendcf Protected Release Pipeline", event_name="schedule",
                    verifier_tendcf_rev="f" * 40, now=later_24h,
                )
            (s_repo / ".github" / "workflows").mkdir(parents=True)
            (s_repo / ".github" / "workflows" / "tendcf-release.yml").write_text("# drifted\n", encoding="utf-8")
            _git(s_repo, "add", ".")
            _git(s_repo, "commit", "-m", "drift workflow on master")
            s_drifted = _git(s_repo, "rev-parse", "HEAD")
            with self.assertRaisesRegex(_RP.ReleasePipelineError, "modifies protected workflow"):
                _RP.verify_refresh_admission_plugin_free(
                    trusted_tuf_root_path=tuf_root67_p, release_dir=rel67, hwm_path=hwm67_p,
                    site_repo=SITE_REPO, site_mirror_path=s_repo, deployment_sha=s_drifted,
                    workflow_name="tendcf Protected Release Pipeline", event_name="schedule",
                    verifier_tendcf_rev=rev1, now=later_24h,
                )

            refreshed = _TUF.refresh_online_metadata(
                trusted_root_bytes=self.tuf_root_bytes,
                release_dir=rel67,
                hwm_path=hwm67_p,
                timestamp_signers=(self.ts_s,),
                snapshot_signers=(self.snap_s,),
                now=later_24h,
            )
            self.assertEqual(refreshed.targets.version, 1)

            # M3: Symlinked GRANDPARENT ancestor directory in materialize_git_tree_exact -> REFUSED!
            real_base = d / "real-grandparent"
            real_base.mkdir()
            sym_gp = d / "sym-grandparent"
            os.symlink(real_base, sym_gp)
            with self.assertRaisesRegex(_RP.ReleasePipelineError, "symlinked ancestor"):
                _RP.materialize_git_tree_exact(tendcf_repo, rev1, sym_gp / "child" / "out")

    def test_r7_h4_h6_h7_m2_m3_m4_m5_m6_regressions(self) -> None:
        """Direct regression suite for ALL Round 6 findings: H4, H6, H7, M2, M3, M4, M5, M6."""
        import time

        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            tendcf_repo = d / "tendcf-r7"
            commits = _create_test_tendcf_repo(tendcf_repo)
            rev1, tree1 = commits["c1"]

            # H4: Cross-run replay, stale reviewed_at, mismatched entry_relpath, and forged static_scan_status REFUSED before signing!
            acme_r7 = d / "acme-r7"
            acme_r7.mkdir()
            _git(acme_r7, "init", "-b", "main")
            _git(acme_r7, "remote", "add", "origin", ACME_URL)
            (acme_r7 / "recipe.nix").write_text("{ ok = 1; }\n", encoding="utf-8")
            _git(acme_r7, "add", ".")
            _git(acme_r7, "commit", "-m", "clean")
            a_rev = _git(acme_r7, "rev-parse", "HEAD")
            a_tree = _git(acme_r7, "rev-parse", "HEAD^{tree}")
            lock_r7 = self._lock_doc(
                rev1, tree1,
                extra_inputs={"acme": {"type": "git", "url": ACME_URL, "ref": "main", "rev": a_rev, "tree": a_tree}},
            )
            lock_r7_p = d / "lock-r7.json"
            lock_r7_p.write_bytes(_TUF.jcs_bytes(lock_r7))
            rev_py = d / "rev-r7.py"
            rev_py.write_text(
                "import argparse, json\n"
                "p = argparse.ArgumentParser()\n"
                "for a in ('--input-name','--repo','--tree','--static-scan-status','--run-id','--output'):\n"
                "    p.add_argument(a, required=True)\n"
                "args = p.parse_args()\n"
                "with open(args.output, 'w', encoding='utf-8') as fh:\n"
                "    json.dump({'frontend': 'nix', 'ai_status': 'accept', 'reviewer': 'live', 'summary': 'ok'}, fh)\n",
                encoding="utf-8",
            )
            raw_old = d / "raw-old.json"
            _RP.run_keyless_foreign_recipe_reviewers_plugin_free(
                site_lock_path=lock_r7_p,
                pin_repos={"tendcf": tendcf_repo, "acme": acme_r7},
                job_b_prime_run_id="gha-bp-old-1",
                output_path=raw_old,
                ai_review_cmd=f"{sys.executable} -I -S {rev_py}",
                gate_tools_tendcf_rev=rev1,
                now=NOW,
            )
            # Offering prior run's valid raw result to a LATER run -> REFUSED (H4)!
            with self.assertRaisesRegex(_RP.ReleasePipelineError, "cross-run replay refused"):
                _RP.sign_foreign_recipe_verdicts_plugin_free(
                    site_lock_path=lock_r7_p,
                    pin_repos={"tendcf": tendcf_repo, "acme": acme_r7},
                    raw_reviews_path=raw_old,
                    job_b_prime_run_id="gha-bp-new-1",
                    output_path=d / "signed-replay.json",
                    attestation_signer=self.att_s,
                    expected_gate_tools_tendcf_rev=rev1,
                    now=NOW,
                )
            # Stale reviewed_at (2 hours old > 1800s) -> REFUSED (H4)!
            with self.assertRaisesRegex(_RP.ReleasePipelineError, "stale"):
                _RP.sign_foreign_recipe_verdicts_plugin_free(
                    site_lock_path=lock_r7_p,
                    pin_repos={"tendcf": tendcf_repo, "acme": acme_r7},
                    raw_reviews_path=raw_old,
                    job_b_prime_run_id="gha-bp-old-1",
                    output_path=d / "signed-stale.json",
                    attestation_signer=self.att_s,
                    expected_gate_tools_tendcf_rev=rev1,
                    now=NOW + datetime.timedelta(hours=2),
                )
            # Forged static_scan_status / mismatched entry_relpath -> REFUSED (H4)!
            tampered_raw = json.loads(raw_old.read_text(encoding="utf-8"))
            tampered_raw[0]["static_scan_status"] = "fail"
            raw_bad_stat = d / "raw-bad-stat.json"
            raw_bad_stat.write_bytes(_TUF.jcs_bytes(tampered_raw))
            with self.assertRaisesRegex(_RP.ReleasePipelineError, "static_scan_status"):
                _RP.sign_foreign_recipe_verdicts_plugin_free(
                    site_lock_path=lock_r7_p,
                    pin_repos={"tendcf": tendcf_repo, "acme": acme_r7},
                    raw_reviews_path=raw_bad_stat,
                    job_b_prime_run_id="gha-bp-old-1",
                    output_path=d / "signed-bad-stat.json",
                    attestation_signer=self.att_s,
                    expected_gate_tools_tendcf_rev=rev1,
                    now=NOW,
                )
            tampered_ep = json.loads(raw_old.read_text(encoding="utf-8"))
            tampered_ep[0]["entry_relpath"] = "other.nix"
            raw_bad_ep = d / "raw-bad-ep.json"
            raw_bad_ep.write_bytes(_TUF.jcs_bytes(tampered_ep))
            with self.assertRaisesRegex(_RP.ReleasePipelineError, "entry_relpath"):
                _RP.sign_foreign_recipe_verdicts_plugin_free(
                    site_lock_path=lock_r7_p,
                    pin_repos={"tendcf": tendcf_repo, "acme": acme_r7},
                    raw_reviews_path=raw_bad_ep,
                    job_b_prime_run_id="gha-bp-old-1",
                    output_path=d / "signed-bad-ep.json",
                    attestation_signer=self.att_s,
                    expected_gate_tools_tendcf_rev=rev1,
                    now=NOW,
                )

            # H6: `.gitattributes`, non-data helper inside `policy/`/`device-trust/`/`plugins/keyring/`, AND `.github`-referenced `policy/boot.cf` ALL detected!
            sa, sb = d / "h6-a", d / "h6-b"
            for root in (sa, sb):
                (root / ".github" / "workflows").mkdir(parents=True)
                (root / "policy").mkdir()
                (root / "device-trust").mkdir()
                (root / "plugins" / "keyring").mkdir(parents=True)
                (root / ".github" / "workflows" / "ci.yml").write_text("run: cat policy/boot.cf\n", encoding="utf-8")
                (root / "policy" / "boot.cf").write_text("# v1\n", encoding="utf-8")
                (root / "policy" / "ordinary.cf").write_text("# v1\n", encoding="utf-8")
                (root / "device-trust" / "mac.json").write_text("{}\n", encoding="utf-8")
                (root / "plugins" / "keyring" / "k.asc").write_text("PGP\n", encoding="utf-8")
            self.assertIsNone(_RP.classify_site_diff_plugin_free(sa, sb))
            # Unreferenced ordinary data files remain exempt:
            (sb / "policy" / "ordinary.cf").write_text("# v2\n", encoding="utf-8")
            (sb / "device-trust" / "mac.json").write_text('{"a":1}\n', encoding="utf-8")
            self.assertIsNone(_RP.classify_site_diff_plugin_free(sa, sb))
            # Workflow-referenced `policy/boot.cf` change IS detected (H6)!
            (sb / "policy" / "boot.cf").write_text("# v2\n", encoding="utf-8")
            self.assertIsNotNone(_RP.classify_site_diff_plugin_free(sa, sb))
            (sb / "policy" / "boot.cf").write_text("# v1\n", encoding="utf-8")
            # `.gitattributes` change IS detected (H6)!
            (sb / ".gitattributes").write_text("* text=auto\n", encoding="utf-8")
            self.assertIsNotNone(_RP.classify_site_diff_plugin_free(sa, sb))
            (sb / ".gitattributes").unlink()
            # Non-data `.py` helper dropped in `device-trust/` or `policy/` (even mode 0644!) IS detected (H6)!
            (sb / "device-trust" / "helper.py").write_text("print(1)\n", encoding="utf-8")
            self.assertIsNotNone(_RP.classify_site_diff_plugin_free(sa, sb))
            (sb / "device-trust" / "helper.py").unlink()
            (sb / "plugins" / "keyring" / "shim.py").write_text("print(1)\n", encoding="utf-8")
            self.assertIsNotNone(_RP.classify_site_diff_plugin_free(sa, sb))

            # H7: Mixed tree (`services.yml` + unregistered `hidden.expr`), non-namespaced data tree, and unknown entrypoint name ALL REFUSED!
            mixed_repo = d / "mixed-foreign"
            mixed_repo.mkdir()
            _git(mixed_repo, "init", "-b", "main")
            _git(mixed_repo, "remote", "add", "origin", "https://github.com/acme/mixed")
            (mixed_repo / "services.yml").write_text("contract_version: 4\nservices: []\n", encoding="utf-8")
            (mixed_repo / "hidden.expr").write_text("{ x = 1; }\n", encoding="utf-8")
            _git(mixed_repo, "add", ".")
            _git(mixed_repo, "commit", "-m", "mixed")
            m_rev = _git(mixed_repo, "rev-parse", "HEAD")
            m_tree = _git(mixed_repo, "rev-parse", "HEAD^{tree}")
            m_kind, m_status, _ = _RP.classify_and_scan_foreign_git_tree_plugin_free(
                mixed_repo, m_tree, allow_data_only=True
            )
            self.assertEqual(m_kind, "nix-recipe")
            self.assertEqual(m_status, "fail")  # Not data-only AND no .nix / no registered entrypoint!

            # Non-namespaced `services.yml`-only input is NOT data-only!
            non_ns_lock = self._lock_doc(
                rev1, tree1,
                extra_inputs={"bare": {"type": "git", "url": "https://github.com/acme/bare", "ref": "main", "rev": m_rev, "tree": m_tree}},
            )
            with self.assertRaisesRegex(_RP.ReleasePipelineError, "unknown/non-foreign input"):
                _RP._dedupe_executable_foreign_trees(
                    non_ns_lock,
                    pin_repos={"tendcf": tendcf_repo, "bare": mixed_repo},
                    recipe_entrypoints={"ghost": "recipe.nix"},
                )

            # M2: Exclusive create-if-absent binder verifies ALL immutable identity fields on retry and NEVER overwrites!
            pf_a = d / "pf-m2.json"
            pf_b = d / "pf-m2.bound.json"
            _RP.write_preflight_authorization_plugin_free(
                pf_a, preflight_run_id="gha-700-1", pr_number=70,
                base_commit=BASE_COMMIT, head_commit=HEAD_COMMIT, head_tree=HEAD_TREE,
                tendcf_rev=rev1, now=NOW,
            )
            b1 = _RP.bind_preflight_dispatch_plugin_free(
                pf_a, pf_b, expected_preflight_run_id="gha-700-1", authorized_job_a_run_id="gha-701-1", now=NOW,
            )
            # Identical retry is idempotent!
            b1_again = _RP.bind_preflight_dispatch_plugin_free(
                pf_a, pf_b, expected_preflight_run_id="gha-700-1", authorized_job_a_run_id="gha-701-1", now=NOW + datetime.timedelta(seconds=5),
            )
            self.assertEqual(b1_again, b1)
            # Conflicting attempt OR conflicting immutable field (e.g. different head_commit in auth record) -> REFUSED without overwrite!
            pf_a2 = d / "pf-m2-diff.json"
            _RP.write_preflight_authorization_plugin_free(
                pf_a2, preflight_run_id="gha-700-1", pr_number=70,
                base_commit=BASE_COMMIT, head_commit="9" * 40, head_tree=HEAD_TREE,
                tendcf_rev=rev1, dispatch_nonce=b1["dispatch_nonce"], now=NOW,
            )
            with self.assertRaisesRegex(_RP.ReleasePipelineError, "conflicting head_commit"):
                _RP.bind_preflight_dispatch_plugin_free(
                    pf_a2, pf_b, expected_preflight_run_id="gha-700-1", authorized_job_a_run_id="gha-701-1", now=NOW,
                )
            self.assertEqual(json.loads(pf_b.read_text(encoding="utf-8"))["head_commit"], HEAD_COMMIT)

            # M3 + M4 + M5 + M6: Bounded materializer caps, `.git` / case-collision refusal, deadline, and `--no-replace-objects`!
            with self.assertRaisesRegex(_RP.ReleasePipelineError, "exceeds 1 total file\\+dir"):
                _RP.materialize_git_tree_exact(tendcf_repo, rev1, d / "mat-cap", max_entries=1)

            cc_repo = d / "case-collide"
            cc_repo.mkdir()
            _git(cc_repo, "init", "-b", "main")
            b_oid = _git(cc_repo, "hash-object", "-w", "--stdin") if False else None
            # Build raw Git tree containing case-colliding `Recipe.nix` and `recipe.nix` (works even on case-insensitive macOS FS!)
            p_hash = subprocess.run(
                ["git", "-C", str(cc_repo), "hash-object", "-w", "--stdin"],
                input="{ ok = 1; }\n", text=True, capture_output=True, check=True,
            ).stdout.strip()
            p_tree = subprocess.run(
                ["git", "-C", str(cc_repo), "mktree"],
                input=f"100644 blob {p_hash}\tRecipe.nix\n100644 blob {p_hash}\trecipe.nix\n",
                text=True, capture_output=True, check=True,
            ).stdout.strip()
            with self.assertRaisesRegex(_RP.ReleasePipelineError, "case-colliding"):
                _RP._iter_git_ls_tree_long_bounded(cc_repo, p_tree)

            # M5: Expired wall-clock deadline refuses immediately!
            with self.assertRaisesRegex(_RP.ReleasePipelineError, "wall-clock deadline exceeded"):
                _RP._iter_git_ls_tree_long_bounded(tendcf_repo, tree1, deadline=time.monotonic() - 1.0)

            # M6: `git replace` on a blob is ignored by `materialize_git_tree_exact` (`--no-replace-objects`)!
            rep_repo = d / "rep-repo"
            rep_repo.mkdir()
            _git(rep_repo, "init", "-b", "main")
            (rep_repo / "file.txt").write_text("REAL-CONTENT\n", encoding="utf-8")
            _git(rep_repo, "add", ".")
            _git(rep_repo, "commit", "-m", "real")
            real_rev = _git(rep_repo, "rev-parse", "HEAD")
            real_blob = _git(rep_repo, "rev-parse", "HEAD:file.txt")
            fake_blob = subprocess.run(
                ["git", "-C", str(rep_repo), "hash-object", "-w", "--stdin"],
                input="TAMPERED-REPLACE-OBJECT\n", text=True, capture_output=True, check=True,
            ).stdout.strip()
            _git(rep_repo, "replace", real_blob, fake_blob)
            mat_rep = d / "mat-rep"
            _RP.materialize_git_tree_exact(rep_repo, real_rev, mat_rep)
            self.assertEqual((mat_rep / "file.txt").read_text(encoding="utf-8"), "REAL-CONTENT\n")

    def test_r8_h1_to_h6_m1_to_m5_regressions(self) -> None:
        """Direct regression suite for ALL Round 7 findings: H1-H6, M1-M5."""
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            tendcf_repo = d / "tendcf-r8"
            commits = _create_test_tendcf_repo(tendcf_repo)
            rev1, tree1 = commits["c1"]

            # H3 + H4 + H6 + M4 + M5: gate_tools_tendcf_rev binding, combined CLI removed, entry_relpath preserved
            # in signed AI attestation, 64 KiB/1 MiB producer budget, and per-response completion timestamps!
            self.assertFalse(hasattr(_RP, "run_live_foreign_recipe_review_plugin_free"))
            res_removed = subprocess.run(
                [sys.executable, "-I", "-S", str(REPO / "tools" / "release_pipeline.py"), "review-foreign-recipes"],
                capture_output=True, text=True, check=False,
            )
            self.assertNotEqual(res_removed.returncode, 0)

            acme_r8 = d / "acme-r8"
            acme_r8.mkdir()
            _git(acme_r8, "init", "-b", "main")
            _git(acme_r8, "remote", "add", "origin", ACME_URL)
            (acme_r8 / "custom.expr").write_text("{ ok = 1; }\n", encoding="utf-8")
            _git(acme_r8, "add", ".")
            _git(acme_r8, "commit", "-m", "custom expr")
            a_rev = _git(acme_r8, "rev-parse", "HEAD")
            a_tree = _git(acme_r8, "rev-parse", "HEAD^{tree}")
            lock_r8 = self._lock_doc(
                rev1, tree1,
                extra_inputs={"acme": {"type": "git", "url": ACME_URL, "ref": "main", "rev": a_rev, "tree": a_tree}},
            )
            lock_r8_p = d / "lock-r8.json"
            lock_r8_p.write_bytes(_TUF.jcs_bytes(lock_r8))
            rev_ok = d / "rev-ok.py"
            rev_ok.write_text(
                "import argparse, json\n"
                "p = argparse.ArgumentParser()\n"
                "for a in ('--input-name','--repo','--tree','--static-scan-status','--run-id','--output'):\n"
                "    p.add_argument(a, required=True)\n"
                "p.add_argument('--entry-relpath', default=None)\n"
                "args = p.parse_args()\n"
                "with open(args.output, 'w', encoding='utf-8') as fh:\n"
                "    json.dump({'frontend': 'nix', 'ai_status': 'accept', 'reviewer': 'live', 'summary': 'ok'}, fh)\n",
                encoding="utf-8",
            )
            raw_r8 = d / "raw-r8.json"
            _RP.run_keyless_foreign_recipe_reviewers_plugin_free(
                site_lock_path=lock_r8_p,
                pin_repos={"tendcf": tendcf_repo, "acme": acme_r8},
                job_b_prime_run_id="gha-bp-r8-1",
                output_path=raw_r8,
                ai_review_cmd=f"{sys.executable} -I -S {rev_ok}",
                recipe_entrypoints={"acme": "custom.expr"},
                gate_tools_tendcf_rev=rev1,
                now=NOW,
            )
            # H3: Signer REFUSES mismatched gate_tools_tendcf_rev!
            with self.assertRaisesRegex(_RP.ReleasePipelineError, "gate_tools_tendcf_rev"):
                _RP.sign_foreign_recipe_verdicts_plugin_free(
                    site_lock_path=lock_r8_p,
                    pin_repos={"tendcf": tendcf_repo, "acme": acme_r8},
                    raw_reviews_path=raw_r8,
                    job_b_prime_run_id="gha-bp-r8-1",
                    output_path=d / "signed-bad-gt.json",
                    attestation_signer=self.att_s,
                    recipe_entrypoints={"acme": "custom.expr"},
                    expected_gate_tools_tendcf_rev="f" * 40,
                    now=NOW,
                )
            # Matching gate_tools_tendcf_rev signs AND preserves entry_relpath in the signed attestation (H6)!
            signed_r8_p = d / "signed-r8.json"
            signed_r8 = _RP.sign_foreign_recipe_verdicts_plugin_free(
                site_lock_path=lock_r8_p,
                pin_repos={"tendcf": tendcf_repo, "acme": acme_r8},
                raw_reviews_path=raw_r8,
                job_b_prime_run_id="gha-bp-r8-1",
                output_path=signed_r8_p,
                attestation_signer=self.att_s,
                recipe_entrypoints={"acme": "custom.expr"},
                expected_gate_tools_tendcf_rev=rev1,
                now=NOW,
            )
            self.assertEqual(signed_r8[0]["entry_relpath"], "custom.expr")
            # H6: A signed AI attestation bound to entry_relpath=None is REFUSED for custom.expr!
            wrong_ep_att = self._signed_ai_verdict(a_tree, entry_relpath=None, run_id="gha-bp-r8-1", now=NOW)
            with self.assertRaisesRegex(_RP.ReleasePipelineError, "binds entry_relpath"):
                _RP.verify_recipe_verdicts_plugin_free(
                    lock_r8,
                    base_trust_root=self.base_tr_doc,
                    pin_repos={"tendcf": tendcf_repo, "acme": acme_r8},
                    recipe_verdicts_raw=[wrong_ep_att],
                    expected_ai_review_run_id="gha-bp-r8-1",
                    recipe_entrypoints={"acme": "custom.expr"},
                    now=NOW,
                )
            # M4: Oversized >64 KiB single reviewer response REFUSED on producer!
            rev_huge = d / "rev-huge.py"
            rev_huge.write_text(
                "import argparse, json\n"
                "p = argparse.ArgumentParser()\n"
                "for a in ('--input-name','--repo','--tree','--static-scan-status','--run-id','--output'):\n"
                "    p.add_argument(a, required=True)\n"
                "p.add_argument('--entry-relpath', default=None)\n"
                "args = p.parse_args()\n"
                "with open(args.output, 'w', encoding='utf-8') as fh:\n"
                "    json.dump({'frontend': 'nix', 'ai_status': 'accept', 'reviewer': 'live', 'summary': 'A' * 70000}, fh)\n",
                encoding="utf-8",
            )
            with self.assertRaisesRegex(_RP.ReleasePipelineError, "invalid keyless AI reviewer JSON output"):
                _RP.run_keyless_foreign_recipe_reviewers_plugin_free(
                    site_lock_path=lock_r8_p,
                    pin_repos={"tendcf": tendcf_repo, "acme": acme_r8},
                    job_b_prime_run_id="gha-bp-r8-1",
                    output_path=d / "raw-huge.json",
                    ai_review_cmd=f"{sys.executable} -I -S {rev_huge}",
                    recipe_entrypoints={"acme": "custom.expr"},
                    gate_tools_tendcf_rev=rev1,
                    now=NOW,
                )
            # M5: Default signer freshness window is 3600s (tolerates 45-min batch/queue, rejects 70-min stale)!
            signed_45m = _RP.sign_foreign_recipe_verdicts_plugin_free(
                site_lock_path=lock_r8_p,
                pin_repos={"tendcf": tendcf_repo, "acme": acme_r8},
                raw_reviews_path=raw_r8,
                job_b_prime_run_id="gha-bp-r8-1",
                output_path=d / "signed-45m.json",
                attestation_signer=self.att_s,
                recipe_entrypoints={"acme": "custom.expr"},
                expected_gate_tools_tendcf_rev=rev1,
                now=NOW + datetime.timedelta(minutes=45),
            )
            self.assertEqual(len(signed_45m), 1)

            # H5: Direct root `fleet.yml` ref in privileged workflow AND non-.github helper opening
            # `device-trust/signer-cfg.json` (and dynamic `device-trust` dir ref) ALL detected;
            # untrusted `.github/workflows/tendcf-job-a.yml` referencing `fleet.yml` does NOT false-hold!
            sa, sb = d / "h5-a", d / "h5-b"
            for root in (sa, sb):
                (root / ".github" / "workflows").mkdir(parents=True)
                (root / "scripts").mkdir()
                (root / "device-trust").mkdir()
                (root / ".github" / "workflows" / "tendcf-job-a.yml").write_text("run: tendcf --fleet fleet.yml\n", encoding="utf-8")
                (root / "fleet.yml").write_text("hosts: []\n", encoding="utf-8")
                (root / "device-trust" / "mac.json").write_text("{}\n", encoding="utf-8")
            # Untrusted Job A ref to fleet.yml -> ordinary fleet.yml edit does NOT trigger privileged hold:
            (sb / "fleet.yml").write_text("hosts: [mac]\n", encoding="utf-8")
            self.assertIsNone(_RP.classify_site_diff_plugin_free(sa, sb))
            # Privileged workflow referencing `fleet.yml` -> fleet.yml edit IS caught (H5)!
            for root in (sa, sb):
                (root / ".github" / "workflows" / "tendcf-release.yml").write_text("run: cat fleet.yml\n", encoding="utf-8")
            self.assertIsNotNone(_RP.classify_site_diff_plugin_free(sa, sb))
            for root in (sa, sb):
                (root / ".github" / "workflows" / "tendcf-release.yml").unlink()
                (root / "fleet.yml").write_text("hosts: []\n", encoding="utf-8")
            # Unchanged non-.github helper opening `device-trust/signer-cfg.json` -> editing ONLY that JSON IS caught (H5)!
            for root in (sa, sb):
                (root / "scripts" / "signer.py").write_text('cfg = open("device-trust/signer-cfg.json").read()\n', encoding="utf-8")
                (root / "device-trust" / "signer-cfg.json").write_text('{"v":1}\n', encoding="utf-8")
            self.assertIsNone(_RP.classify_site_diff_plugin_free(sa, sb))
            (sb / "device-trust" / "signer-cfg.json").write_text('{"v":2}\n', encoding="utf-8")
            self.assertIsNotNone(_RP.classify_site_diff_plugin_free(sa, sb))

            # H1 + M1 + M2 + M3: Bounded `fetch_git_mirror_bounded` with exact 4 MiB inclusive filter (`4194305`),
            # refusal of credential-embedded URLs, disk-cap enforcement, and multi-branch trust-root resolution!
            with self.assertRaisesRegex(_RP.ReleasePipelineError, "must not embed credentials"):
                _RP.fetch_git_mirror_bounded(
                    url="https://x-access-token:secret@github.com/example/site.git",
                    output_dir=d / "bad-cred.git",
                    refs=["master"],
                )
            src_4m = d / "src-4m"
            src_4m.mkdir()
            _git(src_4m, "init", "-b", "main")
            _git(src_4m, "config", "uploadpack.allowFilter", "true")
            exact_4m = b"x" * (4 * 1024 * 1024)  # EXACTLY 4,194,304 bytes (largest valid foreign blob, M2!)
            (src_4m / "exact4m.dat").write_bytes(exact_4m)
            _git(src_4m, "add", ".")
            _git(src_4m, "commit", "-m", "exact 4 MiB")
            rev_4m = _git(src_4m, "rev-parse", "HEAD")
            tree_4m = _git(src_4m, "rev-parse", "HEAD^{tree}")
            m_4m = d / "mirror-4m.git"
            _RP.fetch_git_mirror_bounded(
                url=f"file://{src_4m}",
                output_dir=m_4m,
                rev=rev_4m,
                blob_filter_limit=_RP.GIT_FOREIGN_BLOB_FILTER_LIMIT,
                max_bytes=64 * 1024 * 1024,
                allow_file_url=True,
            )
            # Exact 4 MiB blob IS present offline with --no-lazy-fetch and materializes cleanly (M2)!
            mat_4m = d / "mat-4m"
            self.assertEqual(
                _RP.materialize_git_tree_exact(
                    m_4m, rev_4m, mat_4m, expected_tree=tree_4m,
                    max_entries=_RP.MAX_FOREIGN_TREE_ENTRIES,
                    max_file_bytes=_RP.MAX_FOREIGN_TREE_FILE_BYTES,
                    max_total_bytes=_RP.MAX_FOREIGN_TREE_TOTAL_BYTES,
                ),
                tree_4m,
            )
            self.assertEqual((mat_4m / "exact4m.dat").stat().st_size, 4 * 1024 * 1024)
            # M1: Disk ceiling refuses when exceeded (and deletes output_dir)!
            with self.assertRaisesRegex(_RP.ReleasePipelineError, "byte cap"):
                _RP.fetch_git_mirror_bounded(
                    url=f"file://{src_4m}",
                    output_dir=d / "mirror-tiny-cap.git",
                    rev=rev_4m,
                    max_bytes=2048,
                    allow_file_url=True,
                )
            self.assertFalse((d / "mirror-tiny-cap.git").exists())

            # M3: Published pin on a separate allowed trust-root branch (`release-v1`) is fetched when all trust-root branches are passed!
            _git(tendcf_repo, "config", "uploadpack.allowFilter", "true")
            _git(tendcf_repo, "branch", "release-v1", rev1)
            m_mb = d / "mirror-multibranch.git"
            _RP.fetch_git_mirror_bounded(
                url=f"file://{tendcf_repo}",
                output_dir=m_mb,
                refs=["master", "release-v1"],
                branch_only=True,
                blob_filter_limit=_RP.GIT_TENDCF_BLOB_FILTER_LIMIT,
                max_bytes=256 * 1024 * 1024,
                allow_file_url=True,
            )
            r_br = _RP._run_git(m_mb, ["rev-parse", "--verify", "refs/heads/release-v1"], label="check release-v1")
            self.assertEqual(r_br.returncode, 0)
            self.assertEqual(r_br.stdout.strip(), rev1)

    def test_r9_h2_h3_m1_to_m5_regressions(self) -> None:
        """Direct regression suite for Round 8 findings: H2, H3, M1, M2, M3, M4, M5."""
        import stat
        import time
        import zipfile

        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            tendcf_repo = d / "tendcf-r9"
            commits = _create_test_tendcf_repo(tendcf_repo)
            rev1, tree1 = commits["c1"]

            # H2: Coordinated schema_version=2 (with entry_relpath) & legacy v1 (without entry_relpath) handling!
            acme_r9 = d / "acme-r9"
            acme_r9.mkdir()
            _git(acme_r9, "init", "-b", "main")
            _git(acme_r9, "remote", "add", "origin", ACME_URL)
            (acme_r9 / "recipe.nix").write_text("{ ok = 1; }\n", encoding="utf-8")
            (acme_r9 / "custom.expr").write_text("{ ok = 2; }\n", encoding="utf-8")
            _git(acme_r9, "add", ".")
            _git(acme_r9, "commit", "-m", "v1+v2")
            a_rev = _git(acme_r9, "rev-parse", "HEAD")
            a_tree = _git(acme_r9, "rev-parse", "HEAD^{tree}")
            lock_r9 = self._lock_doc(
                rev1, tree1,
                extra_inputs={"acme": {"type": "git", "url": ACME_URL, "ref": "main", "rev": a_rev, "tree": a_tree}},
            )
            lock_r9_p = d / "lock-r9.json"
            lock_r9_p.write_bytes(_TUF.jcs_bytes(lock_r9))

            # Legacy schema_version=1 (13 keys, no entry_relpath): accepted for default discovery (expected_ep=None)...
            v1_att = self._signed_ai_verdict(a_tree, schema_version=1, run_id="gha-bp-r9-1", now=NOW)
            self.assertNotIn("entry_relpath", v1_att)
            v1_ok = _RP.verify_recipe_verdicts_plugin_free(
                lock_r9,
                base_trust_root=self.base_tr_doc,
                pin_repos={"tendcf": tendcf_repo, "acme": acme_r9},
                recipe_verdicts_raw=[v1_att],
                expected_ai_review_run_id="gha-bp-r9-1",
                now=NOW,
            )
            self.assertEqual(len(v1_ok), 1)
            # ...and REFUSED when a custom entrypoint is required!
            with self.assertRaisesRegex(_RP.ReleasePipelineError, "legacy schema_version=1"):
                _RP.verify_recipe_verdicts_plugin_free(
                    lock_r9,
                    base_trust_root=self.base_tr_doc,
                    pin_repos={"tendcf": tendcf_repo, "acme": acme_r9},
                    recipe_verdicts_raw=[v1_att],
                    expected_ai_review_run_id="gha-bp-r9-1",
                    recipe_entrypoints={"acme": "custom.expr"},
                    now=NOW,
                )
            # Schema v2 signed by sign_foreign_recipe_verdicts_plugin_free emits schema_version=2 + entry_relpath!
            rev_ok = d / "rev-r9.py"
            rev_ok.write_text(
                "import argparse, json\n"
                "p = argparse.ArgumentParser()\n"
                "for a in ('--input-name','--repo','--tree','--static-scan-status','--run-id','--output'):\n"
                "    p.add_argument(a, required=True)\n"
                "p.add_argument('--entry-relpath', default=None)\n"
                "args = p.parse_args()\n"
                "with open(args.output, 'w', encoding='utf-8') as fh:\n"
                "    json.dump({'frontend': 'nix', 'ai_status': 'accept', 'reviewer': 'live', 'summary': 'ok'}, fh)\n",
                encoding="utf-8",
            )
            raw_r9 = d / "raw-r9.json"
            _RP.run_keyless_foreign_recipe_reviewers_plugin_free(
                site_lock_path=lock_r9_p,
                pin_repos={"tendcf": tendcf_repo, "acme": acme_r9},
                job_b_prime_run_id="gha-bp-r9-1",
                output_path=raw_r9,
                ai_review_cmd=f"{sys.executable} -I -S {rev_ok}",
                recipe_entrypoints={"acme": "custom.expr"},
                gate_tools_tendcf_rev=rev1,
                now=NOW,
            )
            signed_r9 = _RP.sign_foreign_recipe_verdicts_plugin_free(
                site_lock_path=lock_r9_p,
                pin_repos={"tendcf": tendcf_repo, "acme": acme_r9},
                raw_reviews_path=raw_r9,
                job_b_prime_run_id="gha-bp-r9-1",
                output_path=d / "signed-r9.json",
                attestation_signer=self.att_s,
                recipe_entrypoints={"acme": "custom.expr"},
                expected_gate_tools_tendcf_rev=rev1,
                now=NOW,
            )
            self.assertEqual(signed_r9[0]["schema_version"], 2)
            self.assertEqual(signed_r9[0]["entry_relpath"], "custom.expr")

            # M1: Omitting gate_tools_tendcf_rev / expected_gate_tools_tendcf_rev is unconditionally REFUSED (Python + CLI)!
            with self.assertRaisesRegex(_RP.ReleasePipelineError, "gate-tools-tendcf-rev is required"):
                _RP.run_keyless_foreign_recipe_reviewers_plugin_free(
                    site_lock_path=lock_r9_p,
                    pin_repos={"tendcf": tendcf_repo, "acme": acme_r9},
                    job_b_prime_run_id="gha-bp-r9-1",
                    output_path=d / "raw-no-rev.json",
                    ai_review_cmd=f"{sys.executable} -I -S {rev_ok}",
                    gate_tools_tendcf_rev=None,
                    now=NOW,
                )
            with self.assertRaisesRegex(_RP.ReleasePipelineError, "expected-gate-tools-tendcf-rev is required"):
                _RP.sign_foreign_recipe_verdicts_plugin_free(
                    site_lock_path=lock_r9_p,
                    pin_repos={"tendcf": tendcf_repo, "acme": acme_r9},
                    raw_reviews_path=raw_r9,
                    job_b_prime_run_id="gha-bp-r9-1",
                    output_path=d / "signed-no-rev.json",
                    attestation_signer=self.att_s,
                    expected_gate_tools_tendcf_rev=None,
                    now=NOW,
                )
            cli_no_rev = subprocess.run(
                [
                    sys.executable, "-I", "-S", str(REPO / "tools" / "release_pipeline.py"), "run-foreign-reviewers",
                    "--site-lock", str(lock_r9_p), "--job-b-prime-run-id", "gha-bp-r9-1",
                    "--output", str(d / "raw-cli-no-rev.json"),
                ],
                capture_output=True, text=True, check=False,
            )
            self.assertNotEqual(cli_no_rev.returncode, 0)
            self.assertIn("--gate-tools-tendcf-rev", cli_no_rev.stderr)

            # H3: Transitive data-file references (script -> a.json -> b.json) AND dotfile `.gitignore` ref are BOTH detected!
            sa, sb = d / "h3-a", d / "h3-b"
            for root in (sa, sb):
                (root / ".github" / "workflows").mkdir(parents=True)
                (root / "scripts").mkdir()
                (root / "device-trust").mkdir()
                (root / ".github" / "workflows" / "ci.yml").write_text("run: cat .gitignore\n", encoding="utf-8")
                (root / ".gitignore").write_text("*.tmp\n", encoding="utf-8")
                (root / "scripts" / "signer.py").write_text('cfg = open("device-trust/a.json").read()\n', encoding="utf-8")
                (root / "device-trust" / "a.json").write_text('{"next": "device-trust/b.json"}\n', encoding="utf-8")
                (root / "device-trust" / "b.json").write_text('{"secret_setting": 1}\n', encoding="utf-8")
                (root / "device-trust" / "unrelated.json").write_text('{"x": 1}\n', encoding="utf-8")
            self.assertIsNone(_RP.classify_site_diff_plugin_free(sa, sb))
            # Unrelated exempt file still does not false-hold:
            (sb / "device-trust" / "unrelated.json").write_text('{"x": 2}\n', encoding="utf-8")
            self.assertIsNone(_RP.classify_site_diff_plugin_free(sa, sb))
            # Editing ONLY transitive target `device-trust/b.json` IS detected (H3)!
            (sb / "device-trust" / "b.json").write_text('{"secret_setting": 2}\n', encoding="utf-8")
            self.assertIsNotNone(_RP.classify_site_diff_plugin_free(sa, sb))
            (sb / "device-trust" / "b.json").write_text('{"secret_setting": 1}\n', encoding="utf-8")
            # Editing ONLY referenced dotfile `.gitignore` IS detected (H3)!
            (sb / ".gitignore").write_text("*.tmp\n*.log\n", encoding="utf-8")
            self.assertIsNotNone(_RP.classify_site_diff_plugin_free(sa, sb))

            # M3: `fetch_git_mirror_bounded` NEVER deletes or overwrites a pre-existing `output_dir`!
            pre_existing = d / "existing-dir"
            pre_existing.mkdir()
            sentinel = pre_existing / "keep.txt"
            sentinel.write_text("DO-NOT-DELETE\n", encoding="utf-8")
            with self.assertRaisesRegex(_RP.ReleasePipelineError, "already exists"):
                _RP.fetch_git_mirror_bounded(
                    url=f"file://{tendcf_repo}",
                    output_dir=pre_existing,
                    refs=["master"],
                    allow_file_url=True,
                )
            self.assertTrue(sentinel.is_file())
            self.assertEqual(sentinel.read_text(encoding="utf-8"), "DO-NOT-DELETE\n")

            # M4: `extract_raw_reviews_zip_bounded` accepts valid <=1 MiB zip and refuses zip bomb, extra files, wrong name, symlink!
            ok_zip = d / "ok-reviews.zip"
            with zipfile.ZipFile(ok_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                zf.writestr("raw-recipe-reviews.json", b"[]")
            out_ok = d / "extracted" / "raw-recipe-reviews.json"
            ex_res = _RP.extract_raw_reviews_zip_bounded(ok_zip, out_ok)
            self.assertEqual(ex_res["bytes"], 2)
            self.assertEqual(out_ok.read_bytes(), b"[]")

            bomb_zip = d / "bomb.zip"
            with zipfile.ZipFile(bomb_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                zf.writestr("raw-recipe-reviews.json", b"\x00" * (2 * 1024 * 1024))  # 2 MiB zeros -> tiny compressed zip!
            self.assertLess(bomb_zip.stat().st_size, 16384)
            with self.assertRaisesRegex(_RP.ReleasePipelineError, "exceeds|zip bomb"):
                _RP.extract_raw_reviews_zip_bounded(bomb_zip, d / "bomb-out.json")

            multi_zip = d / "multi.zip"
            with zipfile.ZipFile(multi_zip, "w") as zf:
                zf.writestr("raw-recipe-reviews.json", b"[]")
                zf.writestr("extra.txt", b"hi")
            with self.assertRaisesRegex(_RP.ReleasePipelineError, "exactly 1 entry"):
                _RP.extract_raw_reviews_zip_bounded(multi_zip, d / "multi-out.json")

            wrong_zip = d / "wrong.zip"
            with zipfile.ZipFile(wrong_zip, "w") as zf:
                zf.writestr("other.json", b"[]")
            with self.assertRaisesRegex(_RP.ReleasePipelineError, "raw-recipe-reviews.json"):
                _RP.extract_raw_reviews_zip_bounded(wrong_zip, d / "wrong-out.json")

            sym_zip = d / "sym.zip"
            with zipfile.ZipFile(sym_zip, "w") as zf:
                zi = zipfile.ZipInfo("raw-recipe-reviews.json")
                zi.external_attr = (stat.S_IFLNK | 0o777) << 16
                zf.writestr(zi, b"/etc/passwd")
            with self.assertRaisesRegex(_RP.ReleasePipelineError, "forbidden mode"):
                _RP.extract_raw_reviews_zip_bounded(sym_zip, d / "sym-out.json")

            # M5: `_kill_process_group_and_reap` terminates BOTH parent AND forked child processes!
            child_pid_file = d / "child.pid"
            spawner = (
                "import os, sys, time\n"
                "pid = os.fork()\n"
                "if pid == 0:\n"
                "    time.sleep(60)\n"
                "else:\n"
                f"    open({str(child_pid_file)!r}, 'w').write(str(pid))\n"
                "    time.sleep(60)\n"
            )
            proc = subprocess.Popen(
                [sys.executable, "-I", "-S", "-c", spawner],
                start_new_session=True,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            deadline = time.monotonic() + 5.0
            while not child_pid_file.exists() or not child_pid_file.read_text(encoding="utf-8").strip():
                if time.monotonic() > deadline:
                    _RP._kill_process_group_and_reap(proc)
                    self.fail("spawner did not write child pid")
                time.sleep(0.02)
            child_pid = int(child_pid_file.read_text(encoding="utf-8").strip())
            _RP._kill_process_group_and_reap(proc)
            with self.assertRaises(ProcessLookupError):
                os.kill(child_pid, 0)

    def test_r10_h4_m1_m2_regressions(self) -> None:
        """Direct regression suite for Round 9 findings: H4 (relative/sibling + lock/plugins refs), M1 (atomic RENAME_EXCL), M2 (confirmed process-group cleanup)."""
        import errno
        import shutil
        import unittest.mock as mock

        with tempfile.TemporaryDirectory() as td:
            d = Path(td)

            # H4: Relative sibling basename (`device-trust/a.json` -> `b.json`), parent relative (`../mac-trust.json`),
            # AND literal `site.lock` / `plugins.toml` referenced by a custom privileged helper are ALL detected!
            sa, sb = d / "h4-a", d / "h4-b"
            for root in (sa, sb):
                (root / ".github" / "workflows").mkdir(parents=True)
                (root / "scripts").mkdir()
                (root / "device-trust").mkdir()
                (root / "scripts" / "signer.py").write_text(
                    'a = open("device-trust/a.json").read()\n'
                    'lk = open("site.lock").read()\n'
                    'pl = open("plugins.toml").read()\n',
                    encoding="utf-8",
                )
                (root / "device-trust" / "a.json").write_text(
                    '{"sibling": "b.json", "parent": "../mac-trust.json"}\n', encoding="utf-8"
                )
                (root / "device-trust" / "b.json").write_text('{"secret": 1}\n', encoding="utf-8")
                (root / "device-trust" / "unused.json").write_text('{"u": 1}\n', encoding="utf-8")
                (root / "mac-trust.json").write_text('{"m": 1}\n', encoding="utf-8")
                (root / "site.lock").write_text('{"v": 1}\n', encoding="utf-8")
                (root / "plugins.toml").write_text("schema_version = 1\n", encoding="utf-8")
            self.assertIsNone(_RP.classify_site_diff_plugin_free(sa, sb))
            # Unreferenced sibling remains exempt:
            (sb / "device-trust" / "unused.json").write_text('{"u": 2}\n', encoding="utf-8")
            self.assertIsNone(_RP.classify_site_diff_plugin_free(sa, sb))
            # Relative sibling basename `b.json` IS detected (H4)!
            (sb / "device-trust" / "b.json").write_text('{"secret": 2}\n', encoding="utf-8")
            self.assertIsNotNone(_RP.classify_site_diff_plugin_free(sa, sb))
            (sb / "device-trust" / "b.json").write_text('{"secret": 1}\n', encoding="utf-8")
            # Parent relative `../mac-trust.json` IS detected (H4)!
            (sb / "mac-trust.json").write_text('{"m": 2}\n', encoding="utf-8")
            self.assertIsNotNone(_RP.classify_site_diff_plugin_free(sa, sb))
            (sb / "mac-trust.json").write_text('{"m": 1}\n', encoding="utf-8")
            # Custom privileged helper referencing `site.lock` or `plugins.toml` IS detected (H4)!
            (sb / "site.lock").write_text('{"v": 2}\n', encoding="utf-8")
            self.assertIsNotNone(_RP.classify_site_diff_plugin_free(sa, sb))
            (sb / "site.lock").write_text('{"v": 1}\n', encoding="utf-8")
            (sb / "plugins.toml").write_text("schema_version = 1\n# edit\n", encoding="utf-8")
            self.assertIsNotNone(_RP.classify_site_diff_plugin_free(sa, sb))
            (sb / "plugins.toml").write_text("schema_version = 1\n", encoding="utf-8")
            # H3 + R11 H2: Relative sibling with SPACES & UTF-8 (`my host café.json`) is detected BOTH when
            # serialized literally AND when JSON-encoded with Unicode escape `caf\u00e9`!
            for json_payload in (
                '{"sibling": "b.json", "parent": "../mac-trust.json", "spaced": "my host café.json"}\n',
                '{"sibling": "b.json", "parent": "../mac-trust.json", "spaced": "my host caf\\u00e9.json"}\n',
            ):
                for root in (sa, sb):
                    (root / "device-trust" / "a.json").write_text(json_payload, encoding="utf-8")
                    (root / "device-trust" / "my host café.json").write_text('{"c": 1}\n', encoding="utf-8")
                self.assertIsNone(_RP.classify_site_diff_plugin_free(sa, sb))
                (sb / "device-trust" / "my host café.json").write_text('{"c": 2}\n', encoding="utf-8")
                self.assertIsNotNone(_RP.classify_site_diff_plugin_free(sa, sb))
                (sb / "device-trust" / "my host café.json").write_text('{"c": 1}\n', encoding="utf-8")

            # R12 H1: Custom workflow referencing checkout-prefixed `"head/device-trust/my host café.json"` IS detected!
            wf_a, wf_b = d / "r12-h1-a", d / "r12-h1-b"
            for root in (wf_a, wf_b):
                (root / ".github" / "workflows").mkdir(parents=True)
                (root / "device-trust").mkdir()
                (root / ".github" / "workflows" / "custom-signer.yml").write_text(
                    'run: cat "head/device-trust/my host café.json"\n', encoding="utf-8"
                )
                (root / "device-trust" / "my host café.json").write_text('{"k": 1}\n', encoding="utf-8")
                (root / "device-trust" / "unrelated.json").write_text('{"u": 1}\n', encoding="utf-8")
            self.assertIsNone(_RP.classify_site_diff_plugin_free(wf_a, wf_b))
            (wf_b / "device-trust" / "unrelated.json").write_text('{"u": 2}\n', encoding="utf-8")
            self.assertIsNone(_RP.classify_site_diff_plugin_free(wf_a, wf_b))
            (wf_b / "device-trust" / "my host café.json").write_text('{"k": 2}\n', encoding="utf-8")
            self.assertIsNotNone(_RP.classify_site_diff_plugin_free(wf_a, wf_b))

            # R11 M1 + R12 M2/M3: Deterministic limits & malformed JSON outside data dirs activate full conservative fallback;
            # unreadable privileged file raises ReleasePipelineError (never silently skipped)!
            with mock.patch.object(_RP, "MAX_PRIV_DEP_SCAN_FILES", 1):
                (sb / "device-trust" / "unused.json").write_text('{"u": 99}\n', encoding="utf-8")
                self.assertIsNotNone(_RP.classify_site_diff_plugin_free(sa, sb))
                (sb / "device-trust" / "unused.json").write_text('{"u": 1}\n', encoding="utf-8")

            # Malformed JSON under `ci/` (outside the 3 data dirs) -> full conservative fallback binds `device-trust/unused.json`!
            ci_a, ci_b = d / "r12-m2-a", d / "r12-m2-b"
            for root in (ci_a, ci_b):
                (root / "ci").mkdir(parents=True)
                (root / "device-trust").mkdir()
                (root / "ci" / "cfg.json").write_text("{not-valid-json\n", encoding="utf-8")
                (root / "device-trust" / "unused.json").write_text('{"u": 1}\n', encoding="utf-8")
            (ci_b / "device-trust" / "unused.json").write_text('{"u": 2}\n', encoding="utf-8")
            self.assertIsNotNone(_RP.classify_site_diff_plugin_free(ci_a, ci_b))

            # Wide JSON array exceeding `MAX_PRIV_DEP_JSON_NODES` triggers conservative fallback immediately (M3)!
            (ci_a / "ci" / "cfg.json").write_text(json.dumps(list(range(25))), encoding="utf-8")
            (ci_b / "ci" / "cfg.json").write_text(json.dumps(list(range(25))), encoding="utf-8")
            with mock.patch.object(_RP, "MAX_PRIV_DEP_JSON_NODES", 10):
                self.assertIsNotNone(_RP.classify_site_diff_plugin_free(ci_a, ci_b))

            # Unreadable privileged file refuses classification (never silently skipped as empty, M2)!
            if os.geteuid() != 0:
                unr_file = ci_b / "ci" / "cfg.json"
                unr_file.chmod(0o000)
                try:
                    with self.assertRaisesRegex(_RP.ReleasePipelineError, "cannot read privileged site file"):
                        _RP.classify_site_diff_plugin_free(ci_a, ci_b)
                finally:
                    unr_file.chmod(0o644)

            # R13 H1: Bracket glob (`device-trust/host-[0-9].json`) in privileged helper binds selected files!
            bg_a, bg_b = d / "r13-h1-a", d / "r13-h1-b"
            for root in (bg_a, bg_b):
                (root / "scripts").mkdir(parents=True)
                (root / "device-trust").mkdir()
                (root / "scripts" / "load.py").write_text(
                    'import glob; files = glob.glob("device-trust/host-[0-9].json")\n', encoding="utf-8"
                )
                (root / "device-trust" / "host-1.json").write_text('{"v": 1}\n', encoding="utf-8")
            self.assertIsNone(_RP.classify_site_diff_plugin_free(bg_a, bg_b))
            (bg_b / "device-trust" / "host-1.json").write_text('{"v": 2}\n', encoding="utf-8")
            self.assertIsNotNone(_RP.classify_site_diff_plugin_free(bg_a, bg_b))

            # R13 M1: Enumeration overflow refuses loudly rather than omitting later root-level files!
            with mock.patch.object(_RP, "MAX_PRIV_DEP_MAX_ENUM_FILES", 2):
                with self.assertRaisesRegex(_RP.ReleasePipelineError, "exceeds maximum 2 entries"):
                    _RP.classify_site_diff_plugin_free(sa, sb)

            # R13 M2: Empty 0-byte JSON AND invalid-UTF-8 JSON (that would parse under errors='ignore')
            # BOTH activate full conservative binding!
            for label_m2, raw_payload in (
                ("empty", b""),
                ("bad-utf8", b'{"a": "\xff1"}\n'),
            ):
                ea, eb = d / f"r13-m2-{label_m2}-a", d / f"r13-m2-{label_m2}-b"
                for root in (ea, eb):
                    (root / "ci").mkdir(parents=True)
                    (root / "device-trust").mkdir()
                    (root / "ci" / "cfg.json").write_bytes(raw_payload)
                    (root / "device-trust" / "unused.json").write_text('{"u": 1}\n', encoding="utf-8")
                (eb / "device-trust" / "unused.json").write_text('{"u": 2}\n', encoding="utf-8")
                self.assertIsNotNone(_RP.classify_site_diff_plugin_free(ea, eb))

            # R13 M4: Release `load_recipe_entrypoints_plugin_free` refuses case-only alias (`Recipe-Entrypoints.json`)!
            case_dir = d / "r13-m4-case"
            case_dir.mkdir()
            (case_dir / "Recipe-Entrypoints.json").write_text('{"acme": "custom.nix"}\n', encoding="utf-8")
            with self.assertRaisesRegex(_RP.ReleasePipelineError, "wrong casing"):
                _RP.load_recipe_entrypoints_plugin_free(case_dir)

            # R14 M1 + R15 H1 + R15 M1: Workflow `on:` Git ref (`branches*`/`tags*`) and `cron:` wildcards AND
            # unrelated output-directory globs (`reports/*.yml`) MUST NOT bind ordinary `services.yml`, while a real
            # unquoted shell glob (`cat host-[0-9]-trust.json`) AND a prefix glob (`services*`) in privileged code DO!
            wc_a, wc_b = d / "r14-m1-a", d / "r14-m1-b"
            for root in (wc_a, wc_b):
                (root / ".github" / "workflows").mkdir(parents=True)
                (root / ".github" / "workflows" / "ci-wildcard.yml").write_text(
                    "name: Wildcard CI\n"
                    "on:\n"
                    "  push:\n"
                    "    branches: ['*', 'release/*']\n"
                    "    tags:\n"
                    "      - 'v*'\n"
                    "      - '*.*'\n"
                    "  schedule:\n"
                    "    - cron: '0 */3 * * *'\n"
                    "jobs:\n"
                    "  check:\n"
                    "    runs-on: ubuntu-latest\n"
                    "    steps:\n"
                    "      - run: cat host-[0-9]-trust.json\n"
                    "      - run: cat reports/*.yml\n",
                    encoding="utf-8",
                )
                (root / "services.yml").write_text("schema_version: 1\nservices: []\n", encoding="utf-8")
                (root / "host-1-trust.json").write_text('{"k": 1}\n', encoding="utf-8")
            self.assertIsNone(_RP.classify_site_diff_plugin_free(wc_a, wc_b))
            # Ordinary service declaration change under wildcard triggers + `reports/*.yml` -> NO signer-admission hold!
            (wc_b / "services.yml").write_text("schema_version: 1\nservices: []\n# ordinary edit\n", encoding="utf-8")
            self.assertIsNone(_RP.classify_site_diff_plugin_free(wc_a, wc_b))
            (wc_b / "services.yml").write_text("schema_version: 1\nservices: []\n", encoding="utf-8")
            # Positive real unquoted shell bracket-glob target change -> MUST produce workflow-change digest!
            (wc_b / "host-1-trust.json").write_text('{"k": 2}\n', encoding="utf-8")
            self.assertIsNotNone(_RP.classify_site_diff_plugin_free(wc_a, wc_b))

            # R15 H1: Prefix glob (`services*`) in a privileged helper (both quoted Python & unquoted shell) MUST bind `services.yml`!
            for label_h1, fname_h1, body_h1 in (
                ("py", "load.py", 'import glob; files = glob.glob("services*")\n'),
                ("sh", "load.sh", "cat services*\n"),
            ):
                pg_a, pg_b = d / f"r15-h1-{label_h1}-a", d / f"r15-h1-{label_h1}-b"
                for root in (pg_a, pg_b):
                    (root / "scripts").mkdir(parents=True)
                    (root / "scripts" / fname_h1).write_text(body_h1, encoding="utf-8")
                    (root / "services.yml").write_text("schema_version: 1\nservices: []\n", encoding="utf-8")
                self.assertIsNone(_RP.classify_site_diff_plugin_free(pg_a, pg_b))
                (pg_b / "services.yml").write_text("schema_version: 1\nservices: []\n# bump\n", encoding="utf-8")
                self.assertIsNotNone(_RP.classify_site_diff_plugin_free(pg_a, pg_b))

            # R15 H2: Command-bearing JSON string (e.g. `package.json` scripts with bracket glob) MUST bind matched trust file!
            pj_a, pj_b = d / "r15-h2-a", d / "r15-h2-b"
            for root in (pj_a, pj_b):
                root.mkdir(parents=True)
                (root / "package.json").write_text(
                    json.dumps({"name": "site-ci", "scripts": {"build": "cat host-[0-9]-trust.json"}}) + "\n",
                    encoding="utf-8",
                )
                (root / "host-1-trust.json").write_text('{"k": 1}\n', encoding="utf-8")
                (root / "services.yml").write_text("schema_version: 1\nservices: []\n", encoding="utf-8")
            self.assertIsNone(_RP.classify_site_diff_plugin_free(pj_a, pj_b))
            (pj_b / "services.yml").write_text("schema_version: 1\nservices: []\n# unrelated\n", encoding="utf-8")
            self.assertIsNone(_RP.classify_site_diff_plugin_free(pj_a, pj_b))
            (pj_b / "host-1-trust.json").write_text('{"k": 2}\n', encoding="utf-8")
            self.assertIsNotNone(_RP.classify_site_diff_plugin_free(pj_a, pj_b))

            # R16 H1 + R17 H1: Standalone `*` wildcard in file-consuming commands (including numeric option +
            # numbered stderr redirection `head -n 5 * 2>/dev/null` in shell & package.json) MUST bind ordinary
            # root files (`services.yml`), whereas `*` in workflow branch filters OR Python arithmetic MUST NOT!
            for label_star, rel_star, body_star in (
                ("sh", "scripts/dump.sh", "cat *\n"),
                ("sh-num-redir", "scripts/head.sh", "head -n 5 * 2>/dev/null\n"),
                ("pkg", "package.json", json.dumps({"scripts": {"build": "cat *"}}) + "\n"),
                ("pkg-num-redir", "package.json", json.dumps({"scripts": {"build": "head -n 5 * 2>/dev/null"}}) + "\n"),
                (
                    "wf-cmd",
                    ".github/workflows/dump.yml",
                    "name: Dump\non:\n  push:\n    branches: ['*']\njobs:\n  j:\n    runs-on: ubuntu-latest\n    steps:\n      - run: head -n 5 * 2>/dev/null\n",
                ),
            ):
                sa_st, sb_st = d / f"r16-h1-{label_star}-a", d / f"r16-h1-{label_star}-b"
                for root in (sa_st, sb_st):
                    (root / rel_star).parent.mkdir(parents=True, exist_ok=True)
                    (root / rel_star).write_text(body_star, encoding="utf-8")
                    (root / "services.yml").write_text("schema_version: 1\nservices: []\n", encoding="utf-8")
                self.assertIsNone(_RP.classify_site_diff_plugin_free(sa_st, sb_st))
                (sb_st / "services.yml").write_text("schema_version: 1\nservices: []\n# bump\n", encoding="utf-8")
                self.assertIsNotNone(_RP.classify_site_diff_plugin_free(sa_st, sb_st))

            # R17 H1 arithmetic control: Python multiplication (`384 * 1024 * 1024`) does NOT bind `services.yml`!
            py_a, py_b = d / "r17-h1-pymath-a", d / "r17-h1-pymath-b"
            for root in (py_a, py_b):
                (root / "scripts").mkdir(parents=True)
                (root / "scripts" / "calc.py").write_text("LIMIT = 384 * 1024 * 1024\n", encoding="utf-8")
                (root / "services.yml").write_text("schema_version: 1\nservices: []\n", encoding="utf-8")
            (py_b / "services.yml").write_text("schema_version: 1\nservices: []\n# ordinary\n", encoding="utf-8")
            self.assertIsNone(_RP.classify_site_diff_plugin_free(py_a, py_b))

            # R16 H2 + R16 M1 + R17 H2: Both block AND inline-flow `with: {path: custom-site-checkout}` bind root
            # trust files read via bracket glob under that declared directory and produce the SAME workflow-change
            # digest (while `reports/*.yml` and `reports/services.yml` leave ordinary root `services.yml` unbound)!
            block_co_wf = (
                "name: Custom Checkout\n"
                "on:\n"
                "  push:\n"
                "    branches: ['*']\n"
                "jobs:\n"
                "  build:\n"
                "    runs-on: ubuntu-latest\n"
                "    steps:\n"
                "      - uses: actions/checkout@v4\n"
                "        with:\n"
                "          path: custom-site-checkout\n"
                "      - run: cat custom-site-checkout/host-[0-9]-trust.json\n"
                "      - run: cat reports/*.yml reports/services.yml\n"
            )
            flow_co_wf = (
                "name: Custom Checkout\n"
                "on:\n"
                "  push:\n"
                "    branches: ['*']\n"
                "jobs:\n"
                "  build:\n"
                "    runs-on: ubuntu-latest\n"
                "    steps:\n"
                "      - uses: actions/checkout@v4\n"
                "        with: {path: custom-site-checkout}\n"
                "      - run: cat custom-site-checkout/host-[0-9]-trust.json\n"
                "      - run: cat reports/*.yml reports/services.yml\n"
            )
            co_digests: list[str] = []
            for label_co, wf_body in (("block", block_co_wf), ("flow", flow_co_wf)):
                cc_a, cc_b = d / f"r16-h2-{label_co}-a", d / f"r16-h2-{label_co}-b"
                for root in (cc_a, cc_b):
                    (root / ".github" / "workflows").mkdir(parents=True)
                    (root / ".github" / "workflows" / "custom-co.yml").write_text(wf_body, encoding="utf-8")
                    (root / "host-1-trust.json").write_text('{"k": 1}\n', encoding="utf-8")
                    (root / "services.yml").write_text("schema_version: 1\nservices: []\n", encoding="utf-8")
                self.assertIsNone(_RP.classify_site_diff_plugin_free(cc_a, cc_b))
                (cc_b / "services.yml").write_text("schema_version: 1\nservices: []\n# ordinary\n", encoding="utf-8")
                self.assertIsNone(_RP.classify_site_diff_plugin_free(cc_a, cc_b))
                (cc_b / "services.yml").write_text("schema_version: 1\nservices: []\n", encoding="utf-8")
                (cc_b / "host-1-trust.json").write_text('{"k": 2}\n', encoding="utf-8")
                dig = _RP.classify_site_diff_plugin_free(cc_a, cc_b)
                self.assertIsNotNone(dig)
                wf_entry = f"100644:{_TUF.sha256_prefixed(wf_body.encode('utf-8'))}"
                h1_a_bytes = b'{"k": 1}\n'
                h1_b_bytes = b'{"k": 2}\n'
                h1_base_entry = f"100644:{_TUF.sha256_prefixed(h1_a_bytes)}"
                h1_head_entry = f"100644:{_TUF.sha256_prefixed(h1_b_bytes)}"
                expected_dig = _TUF.sha256_prefixed(
                    _TUF.jcs_bytes(
                        {
                            "schema_version": 1,
                            "base": {
                                ".github/workflows/custom-co.yml": wf_entry,
                                "host-1-trust.json": h1_base_entry,
                            },
                            "head": {
                                ".github/workflows/custom-co.yml": wf_entry,
                                "host-1-trust.json": h1_head_entry,
                            },
                        }
                    )
                )
                self.assertEqual(dig, expected_dig)
                assert dig is not None
                co_digests.append(dig)
            # Both block and inline-flow declarations bind the exact same sensitive file set (`host-1-trust.json`)!
            refs_block, dirs_block, inc_block = _RP._extract_privileged_referenced_site_paths(d / "r16-h2-block-a")
            refs_flow, dirs_flow, inc_flow = _RP._extract_privileged_referenced_site_paths(d / "r16-h2-flow-a")
            self.assertEqual((refs_block, dirs_block, inc_block), (refs_flow, dirs_flow, inc_flow))
            self.assertEqual(refs_flow, {"host-1-trust.json"})
            self.assertFalse(inc_flow)

            # R17 M1 + R18 H1: Confirmed foreign checkouts (`repository: org/other-repo` with authenticated `site_repo`)
            # and other jobs' checkout destinations MUST NOT be treated as candidate-site roots in unrelated jobs,
            # while an EXPLICIT self-checkout of the site's own repository (`repository: <site_owner/site_repo>`) IS!
            fr_a, fr_b = d / "r17-m1-a", d / "r17-m1-b"
            for root in (fr_a, fr_b):
                (root / ".github" / "workflows").mkdir(parents=True)
                (root / ".github" / "workflows" / "multi-job.yml").write_text(
                    "name: Multi Job\n"
                    "on:\n"
                    "  push:\n"
                    "    branches: ['*']\n"
                    "jobs:\n"
                    "  tools:\n"
                    "    runs-on: ubuntu-latest\n"
                    "    steps:\n"
                    "      - uses: actions/checkout@v4\n"
                    "        with:\n"
                    "          repository: org/other-repo\n"
                    "          path: other-tools\n"
                    "      - uses: actions/checkout@v4\n"
                    "        with:\n"
                    "          repository: org/another-repo\n"
                    "          path: site\n"
                    "      - run: cat other-tools/services.yml site/services.yml job2-only/host-1-trust.json\n"
                    "  cand:\n"
                    "    runs-on: ubuntu-latest\n"
                    "    steps:\n"
                    "      - uses: actions/checkout@v4\n"
                    "        with: {path: job2-only}\n"
                    "      - run: echo ok\n",
                    encoding="utf-8",
                )
                (root / "services.yml").write_text("schema_version: 1\nservices: []\n", encoding="utf-8")
                (root / "host-1-trust.json").write_text('{"k": 1}\n', encoding="utf-8")
            (fr_b / "services.yml").write_text("schema_version: 1\nservices: []\n# ordinary\n", encoding="utf-8")
            (fr_b / "host-1-trust.json").write_text('{"k": 2}\n', encoding="utf-8")
            self.assertIsNone(_RP.classify_site_diff_plugin_free(fr_a, fr_b, site_repo=SITE_REPO))

            # R18 H1: Explicit self-checkout naming the site's own `owner/repo` binds root trust files under that path!
            self_slug = _RP._normalize_site_repo_slug(SITE_REPO)
            assert self_slug is not None
            sc_a, sc_b = d / "r18-h1-a", d / "r18-h1-b"
            for root in (sc_a, sc_b):
                (root / ".github" / "workflows").mkdir(parents=True)
                (root / ".github" / "workflows" / "self-co.yml").write_text(
                    "name: Explicit Self Checkout\n"
                    "on:\n  push:\n    branches: ['*']\n"
                    "jobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n"
                    "      - uses: actions/checkout@v4\n"
                    "        with:\n"
                    f"          repository: {self_slug}\n"
                    "          path: explicit-self-dest\n"
                    "      - run: cat explicit-self-dest/host-[0-9]-trust.json\n",
                    encoding="utf-8",
                )
                (root / "host-1-trust.json").write_text('{"k": 1}\n', encoding="utf-8")
                (root / "services.yml").write_text("schema_version: 1\nservices: []\n", encoding="utf-8")
            (sc_b / "services.yml").write_text("schema_version: 1\nservices: []\n# ordinary\n", encoding="utf-8")
            self.assertIsNone(_RP.classify_site_diff_plugin_free(sc_a, sc_b, site_repo=SITE_REPO))
            (sc_b / "services.yml").write_text("schema_version: 1\nservices: []\n", encoding="utf-8")
            (sc_b / "host-1-trust.json").write_text('{"k": 2}\n', encoding="utf-8")
            self.assertIsNotNone(_RP.classify_site_diff_plugin_free(sc_a, sc_b, site_repo=SITE_REPO))

            # R18 H2: BOTH candidate checkout prefixes AND foreign exclusions propagate transitively through
            # nested helper chains (`workflow -> scripts/b_helper1.sh -> scripts/a_helper2.sh`, regardless of
            # alphabetical sort order!), binding `host-1-trust.json` while leaving foreign `site/services.yml` unbound!
            nh_a, nh_b = d / "r18-h2-a", d / "r18-h2-b"
            for root in (nh_a, nh_b):
                (root / ".github" / "workflows").mkdir(parents=True)
                (root / "scripts").mkdir(parents=True)
                (root / ".github" / "workflows" / "nested.yml").write_text(
                    "name: Nested Helpers\n"
                    "on:\n  push:\n    branches: ['*']\n"
                    "jobs:\n  run:\n    runs-on: ubuntu-latest\n    steps:\n"
                    "      - uses: actions/checkout@v4\n"
                    "        with: {path: nested-site-dest}\n"
                    "      - uses: actions/checkout@v4\n"
                    "        with: {repository: org/other-repo, path: site}\n"
                    "      - run: sh scripts/b_helper1.sh\n",
                    encoding="utf-8",
                )
                (root / "scripts" / "b_helper1.sh").write_text("sh ./a_helper2.sh\n", encoding="utf-8")
                (root / "scripts" / "a_helper2.sh").write_text(
                    "cat nested-site-dest/host-[0-9]-trust.json\ncat site/services.yml\n", encoding="utf-8"
                )
                (root / "host-1-trust.json").write_text('{"k": 1}\n', encoding="utf-8")
                (root / "services.yml").write_text("schema_version: 1\nservices: []\n", encoding="utf-8")
            (nh_b / "services.yml").write_text("schema_version: 1\nservices: []\n# ordinary\n", encoding="utf-8")
            self.assertIsNone(_RP.classify_site_diff_plugin_free(nh_a, nh_b, site_repo=SITE_REPO))
            (nh_b / "services.yml").write_text("schema_version: 1\nservices: []\n", encoding="utf-8")
            (nh_b / "host-1-trust.json").write_text('{"k": 2}\n', encoding="utf-8")
            self.assertIsNotNone(_RP.classify_site_diff_plugin_free(nh_a, nh_b, site_repo=SITE_REPO))

            # R18 H3 + R19 H3 + R19 M1: Python AST scan binds BOTH single-line AND >512-char multiline triple-quoted
            # shell commands AND fails closed on dynamic shell commands, while logging strings with `*`
            # (`logging.info("area = a * b")`) and multiplication (`384 * 1024`) MUST NOT bind `services.yml`!
            for label_py_pos, py_src_pos in (
                (
                    "single",
                    'import subprocess\nsubprocess.run("head -n 5 * 2>/dev/null", shell=True)\n',
                ),
                (
                    "multiline-long",
                    'import subprocess\nsubprocess.run("""\n'
                    + ("# padding line to exceed 512 chars\n" * 20)
                    + 'head -n 5 * 2>/dev/null\n""", shell=True)\n',
                ),
                (
                    "dynamic-shell",
                    'import subprocess\ncmd = "echo ok"\nsubprocess.run(cmd, shell=True)\n',
                ),
            ):
                pyc_a, pyc_b = d / f"r19-h3-{label_py_pos}-a", d / f"r19-h3-{label_py_pos}-b"
                for root in (pyc_a, pyc_b):
                    (root / "scripts").mkdir(parents=True)
                    (root / "scripts" / "run.py").write_text(py_src_pos, encoding="utf-8")
                    (root / "services.yml").write_text("schema_version: 1\nservices: []\n", encoding="utf-8")
                (pyc_b / "services.yml").write_text("schema_version: 1\nservices: []\n# bump\n", encoding="utf-8")
                self.assertIsNotNone(_RP.classify_site_diff_plugin_free(pyc_a, pyc_b))

            # R19 M1 control: Python logging string with space-delimited `*` does NOT bind `services.yml`!
            pylog_a, pylog_b = d / "r19-m1-pylog-a", d / "r19-m1-pylog-b"
            for root in (pylog_a, pylog_b):
                (root / "scripts").mkdir(parents=True)
                (root / "scripts" / "log.py").write_text(
                    'import logging\nlogging.info("area = a * b")\nLIMIT = 384 * 1024 * 1024\n',
                    encoding="utf-8",
                )
                (root / "services.yml").write_text("schema_version: 1\nservices: []\n", encoding="utf-8")
            (pylog_b / "services.yml").write_text("schema_version: 1\nservices: []\n# ordinary\n", encoding="utf-8")
            self.assertIsNone(_RP.classify_site_diff_plugin_free(pylog_a, pylog_b))

            # R19 H1: Shared helper called by Job 1 (with foreign `head`) AND Job 2 (empty scope, candidate in `head`)
            # MUST intersect foreign exclusions to empty so `head/services.yml` IS bound!
            sh_a, sh_b = d / "r19-h1-a", d / "r19-h1-b"
            for root in (sh_a, sh_b):
                (root / ".github" / "workflows").mkdir(parents=True)
                (root / "scripts").mkdir(parents=True)
                (root / ".github" / "workflows" / "shared.yml").write_text(
                    "name: Shared Helper\n"
                    "on:\n  push:\n    branches: ['*']\n"
                    "jobs:\n"
                    "  foreign_job:\n"
                    "    runs-on: ubuntu-latest\n"
                    "    steps:\n"
                    "      - uses: actions/checkout@v4\n"
                    "        with: {repository: org/other-repo, path: head}\n"
                    "      - run: sh scripts/shared.sh\n"
                    "  cand_job:\n"
                    "    runs-on: ubuntu-latest\n"
                    "    steps:\n"
                    "      - run: sh scripts/shared.sh\n",
                    encoding="utf-8",
                )
                (root / "scripts" / "shared.sh").write_text("cat head/services.yml\n", encoding="utf-8")
                (root / "services.yml").write_text("schema_version: 1\nservices: []\n", encoding="utf-8")
            (sh_b / "services.yml").write_text("schema_version: 1\nservices: []\n# bump\n", encoding="utf-8")
            self.assertIsNotNone(_RP.classify_site_diff_plugin_free(sh_a, sh_b, site_repo=SITE_REPO))

            # R19 H2: Local composite action (`uses: ./.github/actions/my-act`) resolves to `action.yml` and
            # propagates job checkout scope into both `action.yml` AND a helper script invoked by the action!
            ca_a, ca_b = d / "r19-h2-a", d / "r19-h2-b"
            for root in (ca_a, ca_b):
                (root / ".github" / "workflows").mkdir(parents=True)
                (root / ".github" / "actions" / "my-act").mkdir(parents=True)
                (root / "scripts").mkdir(parents=True)
                (root / ".github" / "workflows" / "use-act.yml").write_text(
                    "name: Use Local Action\n"
                    "on:\n  push:\n    branches: ['*']\n"
                    "jobs:\n  run:\n    runs-on: ubuntu-latest\n    steps:\n"
                    "      - uses: actions/checkout@v4\n"
                    "        with: {path: action-site-dest}\n"
                    "      - uses: ./.github/actions/my-act\n",
                    encoding="utf-8",
                )
                (root / ".github" / "actions" / "my-act" / "action.yml").write_text(
                    "name: My Composite Action\n"
                    "runs:\n"
                    "  using: composite\n"
                    "  steps:\n"
                    "    - shell: bash\n"
                    "      run: sh scripts/act_helper.sh\n",
                    encoding="utf-8",
                )
                (root / "scripts" / "act_helper.sh").write_text(
                    "cat action-site-dest/host-[0-9]-trust.json\n", encoding="utf-8"
                )
                (root / "host-1-trust.json").write_text('{"k": 1}\n', encoding="utf-8")
                (root / "services.yml").write_text("schema_version: 1\nservices: []\n", encoding="utf-8")
            (ca_b / "services.yml").write_text("schema_version: 1\nservices: []\n# ordinary\n", encoding="utf-8")
            self.assertIsNone(_RP.classify_site_diff_plugin_free(ca_a, ca_b, site_repo=SITE_REPO))
            (ca_b / "services.yml").write_text("schema_version: 1\nservices: []\n", encoding="utf-8")
            (ca_b / "host-1-trust.json").write_text('{"k": 2}\n', encoding="utf-8")
            self.assertIsNotNone(_RP.classify_site_diff_plugin_free(ca_a, ca_b, site_repo=SITE_REPO))

            # R18 H4: `workflow_dispatch.inputs.tags.default` / `workflow_call.inputs.branches.default` MUST NOT be
            # stripped as Git ref filters — a default naming `services.yml` or `host-[0-9]-trust.json` binds the file!
            wd_a, wd_b = d / "r18-h4-a", d / "r18-h4-b"
            for root in (wd_a, wd_b):
                (root / ".github" / "workflows").mkdir(parents=True)
                (root / ".github" / "workflows" / "dispatch.yml").write_text(
                    "name: Dispatch Input Tags\n"
                    "on:\n"
                    "  workflow_dispatch:\n"
                    "    inputs:\n"
                    "      tags:\n"
                    "        default: services.yml\n"
                    "jobs:\n"
                    "  use:\n"
                    "    runs-on: ubuntu-latest\n"
                    "    steps:\n"
                    "      - run: cat ${{ inputs.tags }}\n",
                    encoding="utf-8",
                )
                (root / "services.yml").write_text("schema_version: 1\nservices: []\n", encoding="utf-8")
            (wd_b / "services.yml").write_text("schema_version: 1\nservices: []\n# bump\n", encoding="utf-8")
            self.assertIsNotNone(_RP.classify_site_diff_plugin_free(wd_a, wd_b))

            # R16 M2 + R17 M2: Equivalent YAML `on:` trigger forms (single-line flow, MULTILINE flow sequence,
            # AND indentless block sequence) MUST NOT bind ordinary `services.yml`!
            for label_m2_wf, wf_yaml in (
                (
                    "flow-on",
                    "name: Flow On\n"
                    "on: { push: { branches: ['*'], tags: ['v*'] }, schedule: [{ cron: '0 */3 * * *' }] }\n"
                    "jobs:\n  ok:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo ok\n",
                ),
                (
                    "multiline-flow-on",
                    "name: Multiline Flow On\n"
                    "on: {\n"
                    "  push: {\n"
                    "    branches: [\n"
                    "      'main',\n"
                    "      '*'\n"
                    "    ],\n"
                    "    tags: [\n"
                    "      'v*'\n"
                    "    ]\n"
                    "  }\n"
                    "}\n"
                    "jobs:\n  ok:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo ok\n",
                ),
                (
                    "indentless-seq",
                    "name: Indentless Seq\n"
                    "on:\n"
                    "  push:\n"
                    "    branches:\n"
                    "    - '*'\n"
                    "    - 'release/*'\n"
                    "jobs:\n  ok:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo ok\n",
                ),
            ):
                fa, fb = d / f"r16-m2-{label_m2_wf}-a", d / f"r16-m2-{label_m2_wf}-b"
                for root in (fa, fb):
                    (root / ".github" / "workflows").mkdir(parents=True)
                    (root / ".github" / "workflows" / "ci.yml").write_text(wf_yaml, encoding="utf-8")
                    (root / "services.yml").write_text("schema_version: 1\nservices: []\n", encoding="utf-8")
                (fb / "services.yml").write_text("schema_version: 1\nservices: []\n# ordinary\n", encoding="utf-8")
                self.assertIsNone(_RP.classify_site_diff_plugin_free(fa, fb))

            # R18 M1: Physical YAML line cap (`MAX_PRIV_DEP_YAML_LINES`) triggers fail-closed fallback BEFORE indexing huge blank/comment files!
            yl_a, yl_b = d / "r18-m1-a", d / "r18-m1-b"
            for root in (yl_a, yl_b):
                (root / ".github" / "workflows").mkdir(parents=True)
                (root / ".github" / "workflows" / "many-lines.yml").write_text(
                    ("# comment\n" * 25) + "name: Ok\non: push\njobs:\n  j:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo ok\n",
                    encoding="utf-8",
                )
                (root / "services.yml").write_text("schema_version: 1\nservices: []\n", encoding="utf-8")
            (yl_b / "services.yml").write_text("schema_version: 1\nservices: []\n# bump\n", encoding="utf-8")
            with mock.patch.object(_RP, "MAX_PRIV_DEP_YAML_LINES", 15):
                _, _, inc_yl = _RP._extract_privileged_referenced_site_paths(yl_a)
                self.assertTrue(inc_yl)
                self.assertIsNotNone(_RP.classify_site_diff_plugin_free(yl_a, yl_b))

            # R17 M3 + R18 M2: Deterministic exhaustion of `MAX_PRIV_DEP_RESOLVE_STEPS` (including suffix char
            # allocation and >1024-char regex-matched paths!) activates conservative fallback (`include_all=True`)!
            rs_a, rs_b = d / "r17-m3-a", d / "r17-m3-b"
            for root in (rs_a, rs_b):
                (root / "scripts").mkdir(parents=True)
                (root / "scripts" / "many.sh").write_text(
                    "cat head/head/head/head/head/file.txt\n", encoding="utf-8"
                )
                (root / "services.yml").write_text("schema_version: 1\nservices: []\n", encoding="utf-8")
            (rs_b / "services.yml").write_text("schema_version: 1\nservices: []\n# bump\n", encoding="utf-8")
            with mock.patch.object(_RP, "MAX_PRIV_DEP_RESOLVE_STEPS", 20):
                _, _, inc_rs = _RP._extract_privileged_referenced_site_paths(rs_a)
                self.assertTrue(inc_rs)
                self.assertIsNotNone(_RP.classify_site_diff_plugin_free(rs_a, rs_b))

            # R18 M2 + R19 M2 (>1024-char exact-regex path match — both `head/`-prefixed AND `./`-prefixed —
            # hits the raw length cap BEFORE prefix stripping and fails closed cleanly):
            for label_lp, long_pref in (
                ("head", ("head/" * 220) + "services.yml"),
                ("dotslash", ("./" * 600) + "services.yml"),
            ):
                lp_a, lp_b = d / f"r18-m2-{label_lp}-a", d / f"r18-m2-{label_lp}-b"
                for root in (lp_a, lp_b):
                    (root / "scripts").mkdir(parents=True)
                    (root / "scripts" / "long.sh").write_text(f"cat {long_pref}\n", encoding="utf-8")
                    (root / "services.yml").write_text("schema_version: 1\nservices: []\n", encoding="utf-8")
                    (root / "fleet.yml").write_text("schema_version: 1\n", encoding="utf-8")
                (lp_b / "fleet.yml").write_text("schema_version: 1\n# bump\n", encoding="utf-8")
                _, _, inc_lp = _RP._extract_privileged_referenced_site_paths(lp_a)
                self.assertTrue(inc_lp)
                self.assertIsNotNone(_RP.classify_site_diff_plugin_free(lp_a, lp_b))

            # R14 M2: Deterministic glob comparison budget exhaustion activates include-all fallback (no wall-clock reliance),
            # while repeated submissions of the same glob pattern across passes are deduplicated!
            gb_a, gb_b = d / "r14-m2-a", d / "r14-m2-b"
            for root in (gb_a, gb_b):
                (root / "ci").mkdir(parents=True)
                (root / "services.yml").write_text("schema_version: 1\nservices: []\n", encoding="utf-8")
                for i_h in range(4):
                    (root / f"host-{i_h}-trust.json").write_text(f'{{"h": {i_h}}}\n', encoding="utf-8")
                # Same pattern repeated 20 times in JSON: deduplication evaluates it ONCE (5 root exempt files = 5 comparisons).
                (root / "ci" / "dedup.json").write_text(
                    json.dumps({"globs": ["host-[0-1]-trust.json"] * 20}), encoding="utf-8"
                )
            (gb_b / "services.yml").write_text("schema_version: 1\nservices: []\n# unrelated\n", encoding="utf-8")
            with mock.patch.object(_RP, "MAX_PRIV_DEP_GLOB_COMPARISONS", 8):
                _, _, inc_dedup = _RP._extract_privileged_referenced_site_paths(gb_a)
                self.assertFalse(inc_dedup)
                self.assertIsNone(_RP.classify_site_diff_plugin_free(gb_a, gb_b))
                # Adding distinct glob patterns so total comparisons (3 * 5 = 15) exceed budget (8) -> include_all=True!
                for root in (gb_a, gb_b):
                    (root / "ci" / "dedup.json").write_text(
                        json.dumps({"globs": ["host-[0-1]-trust.json", "host-[2-3]-trust.json", "host-[4-5]-trust.json"]}),
                        encoding="utf-8",
                    )
                _, _, inc_over = _RP._extract_privileged_referenced_site_paths(gb_a)
                self.assertTrue(inc_over)
                self.assertIsNotNone(_RP.classify_site_diff_plugin_free(gb_a, gb_b))

            # R14 M3: Non-JSON numeric constants (`NaN`, `Infinity`, `-Infinity`) in privileged JSON activate full conservative binding!
            for label_m3, raw_const in (
                ("nan", b'{"n": NaN}\n'),
                ("inf", b'{"n": Infinity}\n'),
                ("neginf", b'{"n": -Infinity}\n'),
            ):
                ca, cb = d / f"r14-m3-{label_m3}-a", d / f"r14-m3-{label_m3}-b"
                for root in (ca, cb):
                    (root / "ci").mkdir(parents=True)
                    (root / "ci" / "cfg.json").write_bytes(raw_const)
                    (root / "services.yml").write_text("schema_version: 1\nservices: []\n", encoding="utf-8")
                (cb / "services.yml").write_text("schema_version: 1\nservices: []\n# change\n", encoding="utf-8")
                _, _, inc_m3 = _RP._extract_privileged_referenced_site_paths(ca)
                self.assertTrue(inc_m3)
                self.assertIsNotNone(_RP.classify_site_diff_plugin_free(ca, cb))

            # R11 H1: Template-only tendcf update touching `deploy/ci/site-private-release.yml` sets `tools_changed=True`!
            t_repo = d / "tendcf-tpl-h1"
            t_commits = _create_test_tendcf_repo(t_repo)
            t_rev1, t_tree1 = t_commits["c1"]
            (t_repo / "deploy" / "ci").mkdir(parents=True, exist_ok=True)
            (t_repo / "deploy" / "ci" / "site-private-release.yml").write_text("# v1\n", encoding="utf-8")
            _git(t_repo, "add", ".")
            _git(t_repo, "commit", "-m", "add template")
            t_rev_tpl1 = _git(t_repo, "rev-parse", "HEAD")
            t_tree_tpl1 = _git(t_repo, "rev-parse", "HEAD^{tree}")
            (t_repo / "deploy" / "ci" / "site-private-release.yml").write_text("# v2\n", encoding="utf-8")
            _git(t_repo, "add", ".")
            _git(t_repo, "commit", "-m", "template-only update")
            t_rev_tpl2 = _git(t_repo, "rev-parse", "HEAD")
            t_tree_tpl2 = _git(t_repo, "rev-parse", "HEAD^{tree}")
            prev_tpl_lock = self._lock_doc(t_rev_tpl1, t_tree_tpl1)
            head_tpl_lock = self._lock_doc(t_rev_tpl2, t_tree_tpl2)
            pin_res_tpl = _RP.verify_site_lock_git_pins(
                head_tpl_lock,
                pin_repos={"tendcf": t_repo},
                previous_lock=prev_tpl_lock,
            )
            self.assertTrue(pin_res_tpl.tools_changed)

            # H3: ONLY exact canonical `deploy/ci/site-private-release.yml` bytes at `.github/workflows/tendcf-release.yml`
            # exempt `site.lock`/`plugins.toml`; ANY customized workflow at that path DOES catch `site.lock` edits!
            canon_wf_bytes = (REPO / "deploy" / "ci" / "site-private-release.yml").read_bytes()
            rc_a, rc_b = d / "std-a", d / "std-b"
            for root in (rc_a, rc_b):
                (root / ".github" / "workflows").mkdir(parents=True)
                (root / ".github" / "workflows" / "tendcf-release.yml").write_bytes(canon_wf_bytes)
                (root / "site.lock").write_text('{"v": 1}\n', encoding="utf-8")
                (root / "plugins.toml").write_text("schema_version = 1\n", encoding="utf-8")
                (root / "services.yml").write_text("schema_version: 1\nservices: []\n", encoding="utf-8")
            (rc_b / "site.lock").write_text('{"v": 2}\n', encoding="utf-8")
            (rc_b / "services.yml").write_text("schema_version: 1\nservices: []\n# bump\n", encoding="utf-8")
            self.assertIsNone(_RP.classify_site_diff_plugin_free(rc_a, rc_b))
            # Custom (non-canonical) `.github/workflows/tendcf-release.yml` reading `site.lock` IS caught (H3)!
            for root in (rc_a, rc_b):
                (root / ".github" / "workflows" / "tendcf-release.yml").write_text(
                    'lock = open("head/site.lock")\n', encoding="utf-8"
                )
            self.assertIsNotNone(_RP.classify_site_diff_plugin_free(rc_a, rc_b))

            # M2: Unified entrypoint validation rejects newline, CR, NUL, and >512-char paths in loader AND reader!
            for bad_ep in ("a\nb.nix", "a\rb.nix", "a\x00b.nix", "a" * 513):
                with self.assertRaisesRegex(_RP.ReleasePipelineError, "unsafe/invalid entrypoint path"):
                    _RP.load_recipe_entrypoints_plugin_free(None, overrides={"acme": bad_ep})

            # M1: Atomic non-replacing publication (`_rename_noreplace_atomic`) refuses to replace even an EMPTY directory!
            src_d = d / "pub-src"
            dst_empty = d / "pub-dst-empty"
            src_d.mkdir()
            (src_d / "HEAD").write_text("ref: refs/heads/master\n", encoding="utf-8")
            dst_empty.mkdir()  # EMPTY concurrent directory!
            with self.assertRaises(FileExistsError):
                _RP._rename_noreplace_atomic(src_d, dst_empty)
            self.assertTrue((src_d / "HEAD").is_file())
            self.assertEqual(list(dst_empty.iterdir()), [])
            dst_empty.rmdir()
            _RP._rename_noreplace_atomic(src_d, dst_empty)
            self.assertFalse(src_d.exists())
            self.assertTrue((dst_empty / "HEAD").is_file())

            # M2: `_kill_process_group_and_reap` surfaces explicit cleanup error on EPERM OR timeout (NEVER silently succeeds)!
            class _FakeProc:
                pid = 999999

                def wait(self, timeout: float | None = None) -> int:
                    return -9

                def poll(self) -> int:
                    return -9

                def kill(self) -> None:
                    pass

            with mock.patch("os.killpg", side_effect=[None, PermissionError(errno.EPERM, "not permitted")]):
                with self.assertRaisesRegex(_RP.ReleasePipelineError, "could not confirm process group 999999"):
                    _RP._kill_process_group_and_reap(_FakeProc(), wait_seconds=0.1)  # type: ignore[arg-type]

            with mock.patch("os.killpg", return_value=None):
                with self.assertRaisesRegex(_RP.ReleasePipelineError, "did not terminate within"):
                    _RP._kill_process_group_and_reap(_FakeProc(), wait_seconds=0.1)  # type: ignore[arg-type]

            # M2: When `_kill_process_group_and_reap` fails inside `fetch_git_mirror_bounded`, error names `stage_dir` & `pgid` AND preserves `stage_dir`!
            src_m2 = d / "src-m2"
            src_m2.mkdir()
            _git(src_m2, "init", "-b", "main")
            _git(src_m2, "config", "uploadpack.allowFilter", "true")
            (src_m2 / "a.txt").write_text("hi\n", encoding="utf-8")
            _git(src_m2, "add", ".")
            _git(src_m2, "commit", "-m", "init")
            m2_out = d / "m2-out.git"
            orig_reap = _RP._kill_process_group_and_reap

            def _sim_unconfirmed(proc: subprocess.Popen[bytes], *, wait_seconds: float = 5.0) -> None:
                orig_reap(proc, wait_seconds=wait_seconds)
                raise _RP.ReleasePipelineError("group still alive")

            with mock.patch.object(_RP, "_kill_process_group_and_reap", side_effect=_sim_unconfirmed):
                with self.assertRaises(_RP.ReleasePipelineError) as ctx:
                    _RP.fetch_git_mirror_bounded(
                        url=f"file://{src_m2}",
                        output_dir=m2_out,
                        refs=["main"],
                        timeout_seconds=0.0001,
                        allow_file_url=True,
                    )
            err_msg = str(ctx.exception)
            self.assertIn("UNCONFIRMED", err_msg)
            self.assertIn("retained stage_dir=", err_msg)
            self.assertIn("pgid=", err_msg)
            staged_dirs = [p for p in d.iterdir() if p.name.startswith(".fetch-mirror-")]
            self.assertEqual(len(staged_dirs), 1)
            shutil.rmtree(staged_dirs[0], ignore_errors=True)

            # M1 (R10): Setup OSError (os.set_blocking) AND KeyboardInterrupt during monitoring BOTH invoke
            # `_kill_process_group_and_reap` (and preserve `stage_dir` if cleanup is unconfirmed)!
            reap_calls = {"n": 0}

            def _counting_reap(proc: subprocess.Popen[bytes], *, wait_seconds: float = 5.0) -> None:
                reap_calls["n"] += 1
                orig_reap(proc, wait_seconds=wait_seconds)

            with (
                mock.patch("os.set_blocking", side_effect=OSError(errno.EBADF, "setup boom")),
                mock.patch.object(_RP, "_kill_process_group_and_reap", side_effect=_counting_reap),
            ):
                with self.assertRaisesRegex(_RP.ReleasePipelineError, "setup boom"):
                    _RP.fetch_git_mirror_bounded(
                        url=f"file://{src_m2}",
                        output_dir=d / "m1-setup-err.git",
                        refs=["main"],
                        allow_file_url=True,
                    )
            self.assertEqual(reap_calls["n"], 1)
            self.assertEqual([p for p in d.iterdir() if p.name.startswith(".fetch-mirror-")], [])

            reap_calls["n"] = 0
            with (
                mock.patch.object(_RP, "_dir_tree_bytes", side_effect=KeyboardInterrupt("ctrl-c")),
                mock.patch.object(_RP, "_kill_process_group_and_reap", side_effect=_counting_reap),
            ):
                with self.assertRaises(KeyboardInterrupt):
                    _RP.fetch_git_mirror_bounded(
                        url=f"file://{src_m2}",
                        output_dir=d / "m1-kbint.git",
                        refs=["main"],
                        allow_file_url=True,
                    )
            self.assertEqual(reap_calls["n"], 1)
            self.assertEqual([p for p in d.iterdir() if p.name.startswith(".fetch-mirror-")], [])

            # R11 M4: Completed Git leader whose final post-wait `os.killpg(pgid, 0)` raises EPERM STILL attempts
            # `_kill_process_group_and_reap`, preserves `stage_dir`, and names both `retained stage_dir=` and `pgid=`!
            reap_m4_calls = {"n": 0}

            def _eperm_reap(proc: subprocess.Popen[bytes], *, wait_seconds: float = 5.0) -> None:
                reap_m4_calls["n"] += 1
                proc.wait(timeout=wait_seconds)
                raise _RP.ReleasePipelineError(f"could not confirm process group {proc.pid} termination")

            with (
                mock.patch("os.killpg", side_effect=PermissionError(errno.EPERM, "final probe denied")),
                mock.patch.object(_RP, "_kill_process_group_and_reap", side_effect=_eperm_reap),
            ):
                with self.assertRaises(_RP.ReleasePipelineError) as ctx_m4:
                    _RP.fetch_git_mirror_bounded(
                        url=f"file://{src_m2}",
                        output_dir=d / "m4-postwait.git",
                        refs=["main"],
                        allow_file_url=True,
                    )
            self.assertEqual(reap_m4_calls["n"], 1)
            m4_err = str(ctx_m4.exception)
            self.assertIn("cleanup UNCONFIRMED", m4_err)
            self.assertIn("retained stage_dir=", m4_err)
            self.assertIn("pgid=", m4_err)
            m4_staged = [p for p in d.iterdir() if p.name.startswith(".fetch-mirror-")]
            self.assertEqual(len(m4_staged), 1)
            shutil.rmtree(m4_staged[0], ignore_errors=True)

    def test_r20_composite_checkout_python_alias_fstring_and_preparse_budget_regressions(self) -> None:
        """Direct regression suite for Round 20 findings: H1, H2, M1, M2."""
        import ast
        from unittest import mock

        with tempfile.TemporaryDirectory() as td:
            d = Path(td)

            # R20 H1 (direct & nested composite checkout persistence + separate-job negative control):
            # 1) Direct composite action checks out candidate into `custom-dir`; later caller step reads it.
            s1a, s1b = d / "h1-dir-a", d / "h1-dir-b"
            for root, trust_val in ((s1a, '{"v": 1}\n'), (s1b, '{"v": 2}\n')):
                (root / ".github" / "workflows").mkdir(parents=True)
                (root / ".github" / "actions" / "prep").mkdir(parents=True)
                (root / "host-1-trust.json").write_text(trust_val, encoding="utf-8")
                (root / ".github" / "actions" / "prep" / "action.yml").write_text(
                    "name: prep\n"
                    "runs:\n"
                    "  using: composite\n"
                    "  steps:\n"
                    "    - uses: actions/checkout@v4\n"
                    "      with:\n"
                    "        path: custom-dir\n",
                    encoding="utf-8",
                )
                (root / ".github" / "workflows" / "ci.yml").write_text(
                    "on: [push]\n"
                    "jobs:\n"
                    "  caller:\n"
                    "    steps:\n"
                    "      - uses: ./.github/actions/prep\n"
                    "      - run: cat custom-dir/host-1-trust.json\n",
                    encoding="utf-8",
                )
            self.assertIsNotNone(
                _RP.classify_site_diff_plugin_free(s1a, s1b, site_repo="org/site-private"),
                "R20 H1: checkout made by composite action must persist into later caller steps",
            )

            # 2) Nested composite actions: outer -> inner checks out candidate into `deep-dir`;
            # later caller step reads `deep-dir/host-1-trust.json`.
            s2a, s2b = d / "h1-nest-a", d / "h1-nest-b"
            for root, trust_val in ((s2a, '{"v": 1}\n'), (s2b, '{"v": 2}\n')):
                (root / ".github" / "workflows").mkdir(parents=True)
                (root / ".github" / "actions" / "outer").mkdir(parents=True)
                (root / ".github" / "actions" / "inner").mkdir(parents=True)
                (root / "host-1-trust.json").write_text(trust_val, encoding="utf-8")
                (root / ".github" / "actions" / "inner" / "action.yml").write_text(
                    "name: inner\n"
                    "runs:\n"
                    "  using: composite\n"
                    "  steps:\n"
                    "    - uses: actions/checkout@v4\n"
                    "      with:\n"
                    "        path: deep-dir\n",
                    encoding="utf-8",
                )
                (root / ".github" / "actions" / "outer" / "action.yml").write_text(
                    "name: outer\n"
                    "runs:\n"
                    "  using: composite\n"
                    "  steps:\n"
                    "    - uses: ./.github/actions/inner\n",
                    encoding="utf-8",
                )
                (root / ".github" / "workflows" / "ci.yml").write_text(
                    "on: [push]\n"
                    "jobs:\n"
                    "  caller:\n"
                    "    steps:\n"
                    "      - uses: ./.github/actions/outer\n"
                    "      - run: cat deep-dir/host-1-trust.json\n",
                    encoding="utf-8",
                )
            self.assertIsNotNone(
                _RP.classify_site_diff_plugin_free(s2a, s2b, site_repo="org/site-private"),
                "R20 H1: checkout made by nested composite action must persist into later caller steps",
            )

            # 3) Negative control for R20 H1: a separate job in the same workflow that does NOT call
            # the composite action must NOT inherit `custom-dir` as a candidate checkout prefix!
            s3a, s3b = d / "h1-neg-a", d / "h1-neg-b"
            for root, trust_val in ((s3a, '{"v": 1}\n'), (s3b, '{"v": 2}\n')):
                (root / ".github" / "workflows").mkdir(parents=True)
                (root / ".github" / "actions" / "prep").mkdir(parents=True)
                (root / "host-1-trust.json").write_text(trust_val, encoding="utf-8")
                (root / ".github" / "actions" / "prep" / "action.yml").write_text(
                    "name: prep\n"
                    "runs:\n"
                    "  using: composite\n"
                    "  steps:\n"
                    "    - uses: actions/checkout@v4\n"
                    "      with:\n"
                    "        path: custom-dir\n",
                    encoding="utf-8",
                )
                (root / ".github" / "workflows" / "ci.yml").write_text(
                    "on: [push]\n"
                    "jobs:\n"
                    "  prep_job:\n"
                    "    steps:\n"
                    "      - uses: ./.github/actions/prep\n"
                    "      - run: echo prep done\n"
                    "  other_job:\n"
                    "    steps:\n"
                    "      - run: cat custom-dir/host-1-trust.json\n",
                    encoding="utf-8",
                )
            self.assertIsNone(
                _RP.classify_site_diff_plugin_free(s3a, s3b, site_repo="org/site-private"),
                "R20 H1 negative control: separate job must not inherit composite checkout prefix",
            )

            # R20 H2: Renamed Python shell API imports, local aliases, and unpacked `**kwargs` on subprocess!
            for case_name, py_body in (
                (
                    "renamed_os_system",
                    'from os import system as run_cmd\nrun_cmd("cat *")\n',
                ),
                (
                    "renamed_mod_local_alias",
                    'import subprocess as sp\nrunner = sp.run\nrunner("cat *", shell=True)\n',
                ),
                (
                    "unpacked_kwargs_shell",
                    'import subprocess as sp\nopts = {"shell": True}\nsp.run("cat *", **opts)\n',
                ),
                (
                    "unpacked_kwargs_dynamic_args",
                    'import subprocess as sp\nopts = {"args": "cat *", "shell": True}\nsp.run(**opts)\n',
                ),
            ):
                sa, sb = d / f"h2-{case_name}-a", d / f"h2-{case_name}-b"
                for root, trust_val in ((sa, '{"v": 1}\n'), (sb, '{"v": 2}\n')):
                    (root / "scripts").mkdir(parents=True)
                    (root / "host-1-trust.json").write_text(trust_val, encoding="utf-8")
                    (root / "scripts" / "helper.py").write_text(py_body, encoding="utf-8")
                self.assertIsNotNone(
                    _RP.classify_site_diff_plugin_free(sa, sb),
                    f"R20 H2 failed to bind root trust file for case {case_name}",
                )

            # R20 M1: Informational Python negative controls (`platform.system()` & formatted status-only log)
            # must NOT overbind ordinary root files, while file-consuming f-strings STILL bind!
            m1_neg_a, m1_neg_b = d / "m1-neg-a", d / "m1-neg-b"
            info_py = (
                "import logging\n"
                "import platform\n"
                "from platform import system\n"
                "logger = logging.getLogger(__name__)\n"
                "status = 'ok'\n"
                "os_name = platform.system()\n"
                "os_name2 = system()\n"
                "logging.info(f'{status}')\n"
                "logger.info(f'{status}')\n"
                "msg = f'{status}'\n"
                "logging.info(msg)\n"
                "print(f'os={os_name} ({os_name2}) status={status}')\n"
            )
            for root, trust_val in ((m1_neg_a, '{"v": 1}\n'), (m1_neg_b, '{"v": 2}\n')):
                (root / "scripts").mkdir(parents=True)
                (root / "host-1-trust.json").write_text(trust_val, encoding="utf-8")
                (root / "scripts" / "info.py").write_text(info_py, encoding="utf-8")
            exact_neg, dir_neg, inc_neg = _RP._extract_privileged_referenced_site_paths(m1_neg_a)
            self.assertFalse(inc_neg)
            self.assertNotIn("host-1-trust.json", exact_neg)
            self.assertIsNone(
                _RP.classify_site_diff_plugin_free(m1_neg_a, m1_neg_b),
                "R20 M1 negative control: platform.system() and status-only formatted logs must not trigger hold",
            )

            # R20 M1 positive controls: f-strings flowing into file/path consumers MUST still bind!
            for pos_name, pos_py in (
                ("open_fstring", 'idx = 1\nwith open(f"host-{idx}-trust.json") as fh:\n    fh.read()\n'),
                ("var_to_path", 'from pathlib import Path\nidx = 1\np = f"host-{idx}-trust.json"\nPath(p).read_text()\n'),
                ("open_bare_fstring", 'name = "host-1-trust.json"\nopen(f"{name}").read()\n'),
            ):
                pa, pb = d / f"m1-pos-{pos_name}-a", d / f"m1-pos-{pos_name}-b"
                for root, trust_val in ((pa, '{"v": 1}\n'), (pb, '{"v": 2}\n')):
                    (root / "scripts").mkdir(parents=True)
                    (root / "host-1-trust.json").write_text(trust_val, encoding="utf-8")
                    (root / "scripts" / "reader.py").write_text(pos_py, encoding="utf-8")
                self.assertIsNotNone(
                    _RP.classify_site_diff_plugin_free(pa, pb),
                    f"R20 M1 positive control {pos_name} must still bind host-1-trust.json",
                )

            # R20 M2: Pre-parse Python byte cap, pre-parse token cap (BOTH before `ast.parse`),
            # and pre-enqueue AST child cap on wide nodes!
            m2_bytes = d / "m2-bytes"
            (m2_bytes / "scripts").mkdir(parents=True)
            (m2_bytes / "host-1-trust.json").write_text('{"v": 1}\n', encoding="utf-8")
            (m2_bytes / "scripts" / "big.py").write_text("x = 1\n" * 200, encoding="utf-8")
            with (
                mock.patch.object(_RP, "MAX_PRIV_DEP_PYTHON_BYTES", 64),
                mock.patch.object(ast, "parse", side_effect=AssertionError("ast.parse must not run on oversized .py")),
            ):
                _ex, _dr, inc_b = _RP._extract_privileged_referenced_site_paths(m2_bytes)
            self.assertTrue(inc_b)

            m2_toks = d / "m2-toks"
            (m2_toks / "scripts").mkdir(parents=True)
            (m2_toks / "host-1-trust.json").write_text('{"v": 1}\n', encoding="utf-8")
            (m2_toks / "scripts" / "dense.py").write_text("x = (" + "1," * 80 + ")\n", encoding="utf-8")
            with (
                mock.patch.object(_RP, "MAX_PRIV_DEP_PYTHON_TOKENS", 30),
                mock.patch.object(ast, "parse", side_effect=AssertionError("ast.parse must not run over token cap")),
            ):
                _ex, _dr, inc_t = _RP._extract_privileged_referenced_site_paths(m2_toks)
            self.assertTrue(inc_t)

            m2_wide = d / "m2-wide"
            (m2_wide / "scripts").mkdir(parents=True)
            (m2_wide / "host-1-trust.json").write_text('{"v": 1}\n', encoding="utf-8")
            (m2_wide / "scripts" / "wide.py").write_text("x = (" + "1," * 40 + ")\n", encoding="utf-8")
            with mock.patch.object(_RP, "MAX_PRIV_DEP_JSON_NODES", 20):
                _ex, _dr, inc_w = _RP._extract_privileged_referenced_site_paths(m2_wide)
            self.assertTrue(inc_w)

    def test_r21_h1_to_h5_m1_m2_regressions(self) -> None:
        """Direct regression suite for ALL Round 21 findings: H1, H2, H3, H4, H5, M1, M2."""
        from unittest import mock

        with tempfile.TemporaryDirectory() as td:
            d = Path(td)

            # R21 H1: Action input default used for checkout + internal read when caller omits `with:`
            # (both literal default dir read AND `${{ inputs.dest }}` inline read)!
            for variant, read_cmd in (
                ("literal", "cat default-co/host-1-trust.json"),
                ("expr", "cat ${{ inputs.dest }}/host-1-trust.json"),
            ):
                sa, sb = d / f"r21-h1-{variant}-a", d / f"r21-h1-{variant}-b"
                for root, tv in ((sa, '{"v": 1}\n'), (sb, '{"v": 2}\n')):
                    (root / ".github" / "workflows").mkdir(parents=True)
                    (root / ".github" / "actions" / "prep").mkdir(parents=True)
                    (root / "host-1-trust.json").write_text(tv, encoding="utf-8")
                    (root / ".github" / "actions" / "prep" / "action.yml").write_text(
                        "name: prep\n"
                        "inputs:\n"
                        "  dest:\n"
                        "    default: default-co\n"
                        "runs:\n"
                        "  using: composite\n"
                        "  steps:\n"
                        "    - uses: actions/checkout@v4\n"
                        "      with:\n"
                        "        path: ${{ inputs.dest }}\n"
                        f"    - run: {read_cmd}\n",
                        encoding="utf-8",
                    )
                    (root / ".github" / "workflows" / "ci.yml").write_text(
                        "on: [push]\n"
                        "jobs:\n"
                        "  caller:\n"
                        "    steps:\n"
                        "      - uses: ./.github/actions/prep\n",
                        encoding="utf-8",
                    )
                self.assertIsNotNone(
                    _RP.classify_site_diff_plugin_free(sa, sb, site_repo="org/site-private"),
                    f"R21 H1 ({variant}): action input default must be visible to internal reads",
                )

            # R21 H2: Repo-root composite action (`uses: ./`) exports checkout effects to later caller steps
            # (with separate-job negative control)!
            s2a, s2b = d / "r21-h2-pos-a", d / "r21-h2-pos-b"
            for root, tv in ((s2a, '{"v": 1}\n'), (s2b, '{"v": 2}\n')):
                (root / ".github" / "workflows").mkdir(parents=True)
                (root / "host-1-trust.json").write_text(tv, encoding="utf-8")
                (root / "action.yml").write_text(
                    "name: root-act\n"
                    "runs:\n"
                    "  using: composite\n"
                    "  steps:\n"
                    "    - uses: actions/checkout@v4\n"
                    "      with:\n"
                    "        path: root-co\n",
                    encoding="utf-8",
                )
                (root / ".github" / "workflows" / "ci.yml").write_text(
                    "on: [push]\n"
                    "jobs:\n"
                    "  caller:\n"
                    "    steps:\n"
                    "      - uses: ./\n"
                    "      - run: cat root-co/host-1-trust.json\n",
                    encoding="utf-8",
                )
            self.assertIsNotNone(
                _RP.classify_site_diff_plugin_free(s2a, s2b, site_repo="org/site-private"),
                "R21 H2: repo-root action (`uses: ./`) must export checkout effects to caller",
            )

            s2na, s2nb = d / "r21-h2-neg-a", d / "r21-h2-neg-b"
            for root, tv in ((s2na, '{"v": 1}\n'), (s2nb, '{"v": 2}\n')):
                (root / ".github" / "workflows").mkdir(parents=True)
                (root / "host-1-trust.json").write_text(tv, encoding="utf-8")
                (root / "action.yml").write_text(
                    "name: root-act\n"
                    "runs:\n"
                    "  using: composite\n"
                    "  steps:\n"
                    "    - uses: actions/checkout@v4\n"
                    "      with:\n"
                    "        path: root-co\n",
                    encoding="utf-8",
                )
                (root / ".github" / "workflows" / "ci.yml").write_text(
                    "on: [push]\n"
                    "jobs:\n"
                    "  j1:\n"
                    "    steps:\n"
                    "      - uses: ./\n"
                    "  j2:\n"
                    "    steps:\n"
                    "      - run: cat root-co/host-1-trust.json\n",
                    encoding="utf-8",
                )
            self.assertIsNone(
                _RP.classify_site_diff_plugin_free(s2na, s2nb, site_repo="org/site-private"),
                "R21 H2 negative control: separate job must not inherit repo-root action checkout",
            )

            # R21 H3: Long alias chain (>4 hops) converges via worklist, and budget exhaustion fails closed!
            h3a, h3b = d / "r21-h3-a", d / "r21-h3-b"
            long_chain_py = (
                "import os\n"
                "m0 = os\n"
                "m1 = m0\n"
                "m2 = m1\n"
                "m3 = m2\n"
                "m4 = m3\n"
                "m5 = m4\n"
                "m6 = m5\n"
                "f0 = m6.system\n"
                "f1 = f0\n"
                "f2 = f1\n"
                "f3 = f2\n"
                "f4 = f3\n"
                "f5 = f4\n"
                'f5("cat *")\n'
            )
            for root, tv in ((h3a, '{"v": 1}\n'), (h3b, '{"v": 2}\n')):
                (root / "scripts").mkdir(parents=True)
                (root / "host-1-trust.json").write_text(tv, encoding="utf-8")
                (root / "scripts" / "chain.py").write_text(long_chain_py, encoding="utf-8")
            self.assertIsNotNone(
                _RP.classify_site_diff_plugin_free(h3a, h3b),
                "R21 H3: 12-hop alias chain must converge and tokenize shell call",
            )
            with mock.patch.object(_RP, "MAX_PRIV_DEP_ALIAS_STEPS", 5):
                _ex, _dr, inc_h3 = _RP._extract_privileged_referenced_site_paths(h3a)
            self.assertTrue(inc_h3, "R21 H3: alias worklist exhaustion must fail closed")

            # R21 H4: Returned formatted filename helper binds trust file (both local caller & library return),
            # while status-only returned log helper stays negative control!
            for case_n, py_src in (
                (
                    "local_caller",
                    'def trust_path(i):\n    return f"host-{i}-trust.json"\nopen(trust_path(1)).read()\n',
                ),
                (
                    "library_return",
                    'def trust_path(i):\n    return f"host-{i}-trust.json"\n',
                ),
                (
                    "bare_return_to_open",
                    'def pick(x):\n    return f"{x}"\nopen(pick("a")).read()\n',
                ),
            ):
                pa, pb = d / f"r21-h4-{case_n}-a", d / f"r21-h4-{case_n}-b"
                for root, tv in ((pa, '{"v": 1}\n'), (pb, '{"v": 2}\n')):
                    (root / "scripts").mkdir(parents=True)
                    (root / "host-1-trust.json").write_text(tv, encoding="utf-8")
                    (root / "scripts" / "paths.py").write_text(py_src, encoding="utf-8")
                self.assertIsNotNone(
                    _RP.classify_site_diff_plugin_free(pa, pb),
                    f"R21 H4 ({case_n}): returned formatted filename must bind trust file",
                )

            h4_na, h4_nb = d / "r21-h4-logneg-a", d / "r21-h4-logneg-b"
            log_helper_py = (
                "import logging\n"
                "def fmt_status(s):\n"
                "    return f'{s}'\n"
                "logging.info(fmt_status('ok'))\n"
            )
            for root, tv in ((h4_na, '{"v": 1}\n'), (h4_nb, '{"v": 2}\n')):
                (root / "scripts").mkdir(parents=True)
                (root / "host-1-trust.json").write_text(tv, encoding="utf-8")
                (root / "scripts" / "log_only.py").write_text(log_helper_py, encoding="utf-8")
            self.assertIsNone(
                _RP.classify_site_diff_plugin_free(h4_na, h4_nb),
                "R21 H4 negative control: logging-only returned f-string must not trigger hold",
            )

            # R21 H5: `os.spawn*` (mode first, executable second!) & `os.exec*` vector and variadic forms!
            for sp_name, sp_py in (
                ("spawnv", 'import os\nos.spawnv(os.P_WAIT, "/bin/sh", ["sh", "-c", "cat *"])\n'),
                ("spawnvp_env", 'import os\nos.spawnvp(os.P_WAIT, "env", ["env", "bash", "-c", "cat *"])\n'),
                ("spawnl", 'import os\nos.spawnl(os.P_WAIT, "/bin/sh", "sh", "-c", "cat *")\n'),
                ("spawnle", 'import os\nenv = {}\nos.spawnle(os.P_WAIT, "/bin/sh", "sh", "-c", "cat *", env)\n'),
                ("execv", 'import os\nos.execv("/bin/sh", ["sh", "-c", "cat *"])\n'),
                ("execl", 'import os\nos.execl("/bin/sh", "sh", "-c", "cat *")\n'),
            ):
                sa, sb = d / f"r21-h5-{sp_name}-a", d / f"r21-h5-{sp_name}-b"
                for root, tv in ((sa, '{"v": 1}\n'), (sb, '{"v": 2}\n')):
                    (root / "scripts").mkdir(parents=True)
                    (root / "host-1-trust.json").write_text(tv, encoding="utf-8")
                    (root / "scripts" / "run.py").write_text(sp_py, encoding="utf-8")
                self.assertIsNotNone(
                    _RP.classify_site_diff_plugin_free(sa, sb),
                    f"R21 H5 ({sp_name}): must decode spawn/exec signature and tokenize shell command",
                )
            # Negative control for R21 H5: non-shell `os.spawnle` with dynamic `env` dict does not false-hold!
            h5_na, h5_nb = d / "r21-h5-neg-a", d / "r21-h5-neg-b"
            for root, tv in ((h5_na, '{"v": 1}\n'), (h5_nb, '{"v": 2}\n')):
                (root / "scripts").mkdir(parents=True)
                (root / "host-1-trust.json").write_text(tv, encoding="utf-8")
                (root / "scripts" / "echo.py").write_text(
                    'import os\nenv = os.environ.copy()\nos.spawnle(os.P_WAIT, "/bin/echo", "echo", "ok", env)\n',
                    encoding="utf-8",
                )
            self.assertIsNone(_RP.classify_site_diff_plugin_free(h5_na, h5_nb))

            # R21 M1: Unconditional foreign replacement inside composite clears stale candidate dir in caller;
            # conditional foreign replacement conservatively preserves candidate dir!
            for mode_name, cond_line, expect_bound in (
                ("unconditional", "", False),
                ("conditional", "        if: always()\n", True),
            ):
                ma, mb = d / f"r21-m1-{mode_name}-a", d / f"r21-m1-{mode_name}-b"
                for root, tv in ((ma, '{"v": 1}\n'), (mb, '{"v": 2}\n')):
                    (root / ".github" / "workflows").mkdir(parents=True)
                    (root / ".github" / "actions" / "swap").mkdir(parents=True)
                    (root / "host-1-trust.json").write_text(tv, encoding="utf-8")
                    (root / ".github" / "actions" / "swap" / "action.yml").write_text(
                        "name: swap\n"
                        "runs:\n"
                        "  using: composite\n"
                        "  steps:\n"
                        "    - uses: actions/checkout@v4\n"
                        "      with:\n"
                        "        repository: other/foreign-repo\n"
                        "        path: work\n",
                        encoding="utf-8",
                    )
                    (root / ".github" / "workflows" / "ci.yml").write_text(
                        "on: [push]\n"
                        "jobs:\n"
                        "  caller:\n"
                        "    steps:\n"
                        "      - uses: actions/checkout@v4\n"
                        "        with:\n"
                        "          path: work\n"
                        "      - uses: ./.github/actions/swap\n"
                        f"{cond_line}"
                        "      - run: cat work/host-1-trust.json\n",
                        encoding="utf-8",
                    )
                res_m1 = _RP.classify_site_diff_plugin_free(ma, mb, site_repo="org/site-private")
                if expect_bound:
                    self.assertIsNotNone(res_m1, "R21 M1: conditional foreign replacement must stay conservative")
                else:
                    self.assertIsNone(res_m1, "R21 M1: unconditional foreign replacement must clear stale candidate dir")

            # R21 M2: Sequence of distinct checkouts charges `MAX_PRIV_DEP_RESOLVE_STEPS` before trie rebuilds!
            m2_dir = d / "r21-m2-trie"
            (m2_dir / ".github" / "workflows").mkdir(parents=True)
            (m2_dir / "host-1-trust.json").write_text('{"v": 1}\n', encoding="utf-8")
            co_steps = "".join(
                f"      - uses: actions/checkout@v4\n        with:\n          path: dir-{i}\n"
                for i in range(40)
            )
            (m2_dir / ".github" / "workflows" / "ci.yml").write_text(
                "on: [push]\njobs:\n  many:\n    steps:\n" + co_steps,
                encoding="utf-8",
            )
            with mock.patch.object(_RP, "MAX_PRIV_DEP_RESOLVE_STEPS", 100):
                _ex, _dr, inc_m2 = _RP._extract_privileged_referenced_site_paths(
                    m2_dir, site_repo="org/site-private"
                )
            self.assertTrue(inc_m2, "R21 M2: repeated trie rebuilds must charge MAX_PRIV_DEP_RESOLVE_STEPS and fail closed")

    def test_r22_h1_to_h4_m1_regressions(self) -> None:
        """Direct regression suite for ALL Round 22 findings: H1, H2, H3, H4, M1."""
        from unittest import mock

        with tempfile.TemporaryDirectory() as td:
            d = Path(td)

            # R22 H1: Embedded `${{ inputs.* }}` in checkout path & nested action forwarding, plus
            # fail-closed on unresolved candidate checkout destination!
            h1a, h1b = d / "r22-h1-emb-a", d / "r22-h1-emb-b"
            for root, tv in ((h1a, '{"v": 1}\n'), (h1b, '{"v": 2}\n')):
                (root / ".github" / "workflows").mkdir(parents=True)
                (root / ".github" / "actions" / "outer").mkdir(parents=True)
                (root / ".github" / "actions" / "inner").mkdir(parents=True)
                (root / "host-1-trust.json").write_text(tv, encoding="utf-8")
                (root / ".github" / "actions" / "inner" / "action.yml").write_text(
                    "name: inner\n"
                    "inputs:\n"
                    "  sub:\n"
                    "    default: fallback\n"
                    "runs:\n"
                    "  using: composite\n"
                    "  steps:\n"
                    "    - uses: actions/checkout@v4\n"
                    "      with:\n"
                    "        path: pkg-${{ inputs.sub }}\n",
                    encoding="utf-8",
                )
                (root / ".github" / "actions" / "outer" / "action.yml").write_text(
                    "name: outer\n"
                    "inputs:\n"
                    "  dest:\n"
                    "    default: docs\n"
                    "runs:\n"
                    "  using: composite\n"
                    "  steps:\n"
                    "    - uses: ./.github/actions/inner\n"
                    "      with:\n"
                    "        sub: sub-${{ inputs.dest }}\n",
                    encoding="utf-8",
                )
                (root / ".github" / "workflows" / "ci.yml").write_text(
                    "on: [push]\n"
                    "jobs:\n"
                    "  caller:\n"
                    "    steps:\n"
                    "      - uses: ./.github/actions/outer\n"
                    "      - run: cat pkg-sub-docs/host-1-trust.json\n",
                    encoding="utf-8",
                )
            self.assertIsNotNone(
                _RP.classify_site_diff_plugin_free(h1a, h1b, site_repo="org/site-private"),
                "R22 H1: embedded input interpolation must match across forwarding, checkout state, and caller reads",
            )

            h1ua, h1ub = d / "r22-h1-unres-a", d / "r22-h1-unres-b"
            for root, tv in ((h1ua, '{"v": 1}\n'), (h1ub, '{"v": 2}\n')):
                (root / ".github" / "workflows").mkdir(parents=True)
                (root / "host-1-trust.json").write_text(tv, encoding="utf-8")
                (root / ".github" / "workflows" / "ci.yml").write_text(
                    "on: [push]\n"
                    "jobs:\n"
                    "  caller:\n"
                    "    steps:\n"
                    "      - uses: actions/checkout@v4\n"
                    "        with:\n"
                    "          path: pkg-${{ env.DYNAMIC_OUT }}\n"
                    "      - run: echo ok\n",
                    encoding="utf-8",
                )
            _ex, _dr, inc_unres = _RP._extract_privileged_referenced_site_paths(
                h1ua, site_repo="org/site-private"
            )
            self.assertTrue(inc_unres, "R22 H1: unresolved candidate checkout path must fail closed")

            # R22 H2 & R23 M3: Valid Python fixture whose alias dependency `late_fn` sits past AST node 64
            # (node 270 in LIFO order) AND whose dependent `chosen` is evaluated BEFORE `late_fn` in LIFO order!
            h2a, h2b = d / "r22-h2-a", d / "r22-h2-b"
            big_branch = " + ".join(["1"] * 90)
            h2_py = (
                "import os\n"
                "late_fn = os.system\n"
                "def invoke(flag):\n"
                f"    chosen = late_fn if flag else ({big_branch})\n"
                '    chosen("cat *")\n'
                "invoke(True)\n"
            )
            for root, tv in ((h2a, '{"v": 1}\n'), (h2b, '{"v": 2}\n')):
                (root / "scripts").mkdir(parents=True)
                (root / "host-1-trust.json").write_text(tv, encoding="utf-8")
                (root / "scripts" / "cond_alias.py").write_text(h2_py, encoding="utf-8")
            self.assertIsNotNone(
                _RP.classify_site_diff_plugin_free(h2a, h2b),
                "R22 H2 / R23 M3: dependency graph walk must not stop at 64 AST nodes before reaching alias branch",
            )

            # R22 H3: F-string store overflow (BOTH >16 patterns/key AND >256 distinct keys) must fail closed
            # rather than silently dropping the extra pattern; duplicates must NOT trigger overflow!
            h3_perkey_a, h3_perkey_b = d / "r22-h3-pk-a", d / "r22-h3-pk-b"
            pk_lines = ["def pick(idx, sel):\n"]
            for k in range(1, 18):
                kw = "if" if k == 1 else "elif"
                pk_lines.append(f"    {kw} sel == {k}:\n        p = f'host-{{idx}}-m{k}-trust.json'\n")
            pk_lines.append("    return p\nopen(pick(1, 17)).read()\n")
            pk_py = "".join(pk_lines)
            for root, tv in ((h3_perkey_a, '{"v": 1}\n'), (h3_perkey_b, '{"v": 2}\n')):
                (root / "scripts").mkdir(parents=True)
                (root / "host-1-m17-trust.json").write_text(tv, encoding="utf-8")
                (root / "scripts" / "many_pats.py").write_text(pk_py, encoding="utf-8")
            _ex, _dr, inc_pk = _RP._extract_privileged_referenced_site_paths(h3_perkey_a)
            self.assertTrue(inc_pk, "R22 H3: >16 distinct f-string patterns for one name must fail closed")
            self.assertIsNotNone(_RP.classify_site_diff_plugin_free(h3_perkey_a, h3_perkey_b))

            h3_keys_a, h3_keys_b = d / "r22-h3-k-a", d / "r22-h3-k-b"
            keys_lines = ["idx = 1\n"]
            for k in range(1, 258):
                keys_lines.append(f"v{k} = f'host-{{idx}}-k{k}-trust.json'\n")
            keys_lines.append("open(v257).read()\n")
            keys_py = "".join(keys_lines)
            for root, tv in ((h3_keys_a, '{"v": 1}\n'), (h3_keys_b, '{"v": 2}\n')):
                (root / "scripts").mkdir(parents=True)
                (root / "host-1-k257-trust.json").write_text(tv, encoding="utf-8")
                (root / "scripts" / "many_keys.py").write_text(keys_py, encoding="utf-8")
            _ex, _dr, inc_keys = _RP._extract_privileged_referenced_site_paths(h3_keys_a)
            self.assertTrue(inc_keys, "R22 H3: >256 distinct f-string variable names must fail closed")
            self.assertIsNotNone(_RP.classify_site_diff_plugin_free(h3_keys_a, h3_keys_b))

            # Duplicate pattern repeated 20 times on one variable does NOT spuriously fail closed!
            h3_dup = d / "r22-h3-dup"
            (h3_dup / "scripts").mkdir(parents=True)
            (h3_dup / "host-1-trust.json").write_text('{"v": 1}\n', encoding="utf-8")
            (h3_dup / "scripts" / "dup.py").write_text(
                "import logging\ns = 'ok'\n" + "msg = f'{s}'\n" * 20 + "logging.info(msg)\n",
                encoding="utf-8",
            )
            _ex, _dr, inc_dup = _RP._extract_privileged_referenced_site_paths(h3_dup)
            self.assertFalse(inc_dup, "R22 H3: duplicate f-string patterns must not trigger overflow")

            # R22 H4: `pty.spawn(argv=...)` keyword binding AND unioned variadic `spawnl`/`spawnle` & `execl`/`execle`!
            for h4_name, h4_py in (
                ("pty_kw_argv", 'import pty\npty.spawn(argv=["sh", "-c", "cat *"])\n'),
                (
                    "union_spawnl_spawnle",
                    'import os\ncond = True\nfn = os.spawnl if cond else os.spawnle\nfn(os.P_WAIT, "/bin/sh", "sh", "-c", "cat *")\n',
                ),
                (
                    "union_execl_execle",
                    'import os\ncond = True\nfn = os.execl if cond else os.execle\nfn("/bin/sh", "sh", "-c", "cat *")\n',
                ),
            ):
                sa, sb = d / f"r22-h4-{h4_name}-a", d / f"r22-h4-{h4_name}-b"
                for root, tv in ((sa, '{"v": 1}\n'), (sb, '{"v": 2}\n')):
                    (root / "scripts").mkdir(parents=True)
                    (root / "host-1-trust.json").write_text(tv, encoding="utf-8")
                    (root / "scripts" / "call.py").write_text(h4_py, encoding="utf-8")
                self.assertIsNotNone(
                    _RP.classify_site_diff_plugin_free(sa, sb),
                    f"R22 H4 ({h4_name}): must bind root file from shell command",
                )

            # R22 M1: Input interpolation enforces cumulative expansion budget BEFORE allocating full result!
            exp_out, _used_b, exp_ex = _RP._interpolate_workflow_inputs_bounded(
                "${{ inputs.x }}" * 50,
                {"x": "A" * 100},
                budget_left=512,
                single_cap=512,
            )
            self.assertTrue(exp_ex)
            self.assertEqual(exp_out, "")

            m1_dir = d / "r22-m1-exp"
            (m1_dir / ".github" / "workflows").mkdir(parents=True)
            (m1_dir / ".github" / "actions" / "bomb").mkdir(parents=True)
            (m1_dir / "host-1-trust.json").write_text('{"v": 1}\n', encoding="utf-8")
            (m1_dir / ".github" / "actions" / "bomb" / "action.yml").write_text(
                "name: bomb\n"
                "inputs:\n"
                "  pad:\n"
                f"    default: {'A' * 200}\n"
                "runs:\n"
                "  using: composite\n"
                "  steps:\n"
                f"    - run: echo {'${{ inputs.pad }}' * 20}\n",
                encoding="utf-8",
            )
            (m1_dir / ".github" / "workflows" / "ci.yml").write_text(
                "on: [push]\njobs:\n  j:\n    steps:\n      - uses: ./.github/actions/bomb\n",
                encoding="utf-8",
            )
            with mock.patch.object(_RP, "MAX_PRIV_DEP_INPUT_EXPANSION_BYTES", 512):
                _ex, _dr, inc_m1 = _RP._extract_privileged_referenced_site_paths(
                    m1_dir, site_repo="org/site-private"
                )
            self.assertTrue(inc_m1, "R22 M1: exceeding cumulative input expansion budget must fail closed")

    def test_r23_h1_h2_m1_m2_regressions(self) -> None:
        """Direct regression suite for Round 23 findings: H1, H2, M1, M2 (M3 verified in R22 H2 fixture)."""
        from unittest import mock

        with tempfile.TemporaryDirectory() as td:
            d = Path(td)

            # R23 H1: Depth-limited module receiver AND depth-limited direct callable BOTH propagate exhaustion!
            deep_mod = "os"
            deep_call = "os.system"
            for _ in range(15):
                deep_mod = f"(os if cond else {deep_mod})"
                deep_call = f"(os.system if cond else {deep_call})"
            for case_n, py_body in (
                ("depth_mod_receiver", f'import os\ncond = False\n{deep_mod}.system("cat *")\n'),
                ("depth_direct_callable", f'import os\ncond = False\n({deep_call})("cat *")\n'),
            ):
                sa, sb = d / f"r23-h1-{case_n}-a", d / f"r23-h1-{case_n}-b"
                for root, tv in ((sa, '{"v": 1}\n'), (sb, '{"v": 2}\n')):
                    (root / "scripts").mkdir(parents=True)
                    (root / "host-1-trust.json").write_text(tv, encoding="utf-8")
                    (root / "scripts" / "deep.py").write_text(py_body, encoding="utf-8")
                _ex, _dr, inc_h1 = _RP._extract_privileged_referenced_site_paths(sa)
                self.assertTrue(inc_h1, f"R23 H1 ({case_n}): resolver depth exhaustion must fail closed")
                self.assertIsNotNone(_RP.classify_site_diff_plugin_free(sa, sb))

            # R23 H2: Named PTY argument vector (`pty.spawn(cmd)` & `pty.spawn(argv=cmd)`) fails closed,
            # while literal non-shell PTY calls stay negative controls!
            for pty_case, pty_py in (
                ("pos_var", 'import pty\ncmd = ["sh", "-c", "cat *"]\npty.spawn(cmd)\n'),
                ("kw_var", 'import pty\ncmd = ["sh", "-c", "cat *"]\npty.spawn(argv=cmd)\n'),
            ):
                sa, sb = d / f"r23-h2-{pty_case}-a", d / f"r23-h2-{pty_case}-b"
                for root, tv in ((sa, '{"v": 1}\n'), (sb, '{"v": 2}\n')):
                    (root / "scripts").mkdir(parents=True)
                    (root / "host-1-trust.json").write_text(tv, encoding="utf-8")
                    (root / "scripts" / "pty_run.py").write_text(pty_py, encoding="utf-8")
                self.assertIsNotNone(
                    _RP.classify_site_diff_plugin_free(sa, sb),
                    f"R23 H2 ({pty_case}): non-literal pty.spawn vector must fail closed",
                )

            pty_na, pty_nb = d / "r23-h2-neg-a", d / "r23-h2-neg-b"
            for root, tv in ((pty_na, '{"v": 1}\n'), (pty_nb, '{"v": 2}\n')):
                (root / "scripts").mkdir(parents=True)
                (root / "host-1-trust.json").write_text(tv, encoding="utf-8")
                (root / "scripts" / "pty_echo.py").write_text(
                    'import pty\npty.spawn(["/bin/echo", "ok"])\npty.spawn(argv=["/bin/echo", "ok"])\n',
                    encoding="utf-8",
                )
            self.assertIsNone(
                _RP.classify_site_diff_plugin_free(pty_na, pty_nb),
                "R23 H2 negative control: literal non-shell pty.spawn must not trigger hold",
            )

            # R23 M1: Multibyte UTF-8 boundary (`é` = 2 bytes, 1 code point) AND cumulative two-step expansion overflow!
            out_1b, used_1b, ex_1b = _RP._interpolate_workflow_inputs_bounded(
                "${{ inputs.x }}", {"x": "é"}, budget_left=1, single_cap=1
            )
            self.assertTrue(ex_1b, "R23 M1: 2-byte UTF-8 'é' must exceed 1-byte cap")
            self.assertEqual(out_1b, "")
            self.assertEqual(used_1b, 2)

            out_2b, used_2b, ex_2b = _RP._interpolate_workflow_inputs_bounded(
                "${{ inputs.x }}", {"x": "é"}, budget_left=2, single_cap=2
            )
            self.assertFalse(ex_2b)
            self.assertEqual(out_2b, "é")
            self.assertEqual(used_2b, 2)

            m1_cum = d / "r23-m1-cum"
            (m1_cum / ".github" / "workflows").mkdir(parents=True)
            (m1_cum / ".github" / "actions" / "two").mkdir(parents=True)
            (m1_cum / "host-1-trust.json").write_text('{"v": 1}\n', encoding="utf-8")
            # Each step expands `echo ` (5 bytes) + 30 x 'é' (60 UTF-8 bytes) = 65 UTF-8 bytes (35 chars):
            # individually < 100 bytes, together 130 > 100 bytes!
            (m1_cum / ".github" / "actions" / "two" / "action.yml").write_text(
                "name: two\n"
                "inputs:\n"
                "  val:\n"
                f"    default: {'é' * 30}\n"
                "runs:\n"
                "  using: composite\n"
                "  steps:\n"
                "    - run: echo ${{ inputs.val }}\n"
                "    - run: echo ${{ inputs.val }}\n",
                encoding="utf-8",
            )
            (m1_cum / ".github" / "workflows" / "ci.yml").write_text(
                "on: [push]\njobs:\n  j:\n    steps:\n      - uses: ./.github/actions/two\n",
                encoding="utf-8",
            )
            with (
                mock.patch.object(_RP, "MAX_PRIV_DEP_SINGLE_EXPANSION_BYTES", 100),
                mock.patch.object(_RP, "MAX_PRIV_DEP_INPUT_EXPANSION_BYTES", 100),
            ):
                _ex, _dr, inc_cum_fail = _RP._extract_privileged_referenced_site_paths(
                    m1_cum, site_repo="org/site-private"
                )
            self.assertTrue(inc_cum_fail, "R23 M1: two individually valid UTF-8 expansions exceeding cumulative budget must fail closed")
            with (
                mock.patch.object(_RP, "MAX_PRIV_DEP_SINGLE_EXPANSION_BYTES", 100),
                mock.patch.object(_RP, "MAX_PRIV_DEP_INPUT_EXPANSION_BYTES", 200),
            ):
                _ex, _dr, inc_cum_ok = _RP._extract_privileged_referenced_site_paths(
                    m1_cum, site_repo="org/site-private"
                )
            self.assertFalse(inc_cum_ok)

            # R23 M2: Fully supplied required action input (no default) must NOT trigger an unrelated hold,
            # while a genuinely unresolved call (omitting the required input) STILL fails closed!
            m2_a, m2_b_rel, m2_b_unrel = d / "r23-m2-a", d / "r23-m2-b-rel", d / "r23-m2-b-unrel"
            for root, h1_v, h2_v in (
                (m2_a, '{"v": 1}\n', '{"u": 1}\n'),
                (m2_b_rel, '{"v": 2}\n', '{"u": 1}\n'),
                (m2_b_unrel, '{"v": 1}\n', '{"u": 2}\n'),
            ):
                (root / ".github" / "workflows").mkdir(parents=True)
                (root / ".github" / "actions" / "req").mkdir(parents=True)
                (root / "host-1-trust.json").write_text(h1_v, encoding="utf-8")
                (root / "host-2-trust.json").write_text(h2_v, encoding="utf-8")
                (root / ".github" / "actions" / "req" / "action.yml").write_text(
                    "name: req\n"
                    "inputs:\n"
                    "  dest:\n"
                    "    required: true\n"
                    "runs:\n"
                    "  using: composite\n"
                    "  steps:\n"
                    "    - uses: actions/checkout@v4\n"
                    "      with:\n"
                    "        path: ${{ inputs.dest }}\n"
                    "    - run: cat ${{ inputs.dest }}/host-1-trust.json\n",
                    encoding="utf-8",
                )
                (root / ".github" / "workflows" / "ci.yml").write_text(
                    "on: [push]\n"
                    "jobs:\n"
                    "  caller:\n"
                    "    steps:\n"
                    "      - uses: ./.github/actions/req\n"
                    "        with:\n"
                    "          dest: custom-co\n",
                    encoding="utf-8",
                )
            self.assertIsNotNone(
                _RP.classify_site_diff_plugin_free(m2_a, m2_b_rel, site_repo="org/site-private"),
                "R23 M2: referenced file inside required-input action must still bind",
            )
            self.assertIsNone(
                _RP.classify_site_diff_plugin_free(m2_a, m2_b_unrel, site_repo="org/site-private"),
                "R23 M2 negative control: fully supplied required input must not cause false hold on unrelated file",
            )

            # Genuinely unresolved call (caller omits required input) MUST still fail closed!
            m2_missing = d / "r23-m2-missing"
            (m2_missing / ".github" / "workflows").mkdir(parents=True)
            (m2_missing / ".github" / "actions" / "req").mkdir(parents=True)
            (m2_missing / "host-1-trust.json").write_text('{"v": 1}\n', encoding="utf-8")
            (m2_missing / ".github" / "actions" / "req" / "action.yml").write_text(
                "name: req\n"
                "inputs:\n"
                "  dest:\n"
                "    required: true\n"
                "runs:\n"
                "  using: composite\n"
                "  steps:\n"
                "    - uses: actions/checkout@v4\n"
                "      with:\n"
                "        path: ${{ inputs.dest }}\n",
                encoding="utf-8",
            )
            (m2_missing / ".github" / "workflows" / "ci.yml").write_text(
                "on: [push]\njobs:\n  caller:\n    steps:\n      - uses: ./.github/actions/req\n",
                encoding="utf-8",
            )
            _ex, _dr, inc_missing = _RP._extract_privileged_referenced_site_paths(
                m2_missing, site_repo="org/site-private"
            )
            self.assertTrue(inc_missing, "R23 M2: genuinely omitted required checkout input must still fail closed")

    def test_r24_h1_h2_m1_regressions(self) -> None:
        """Direct regression suite for ALL Round 24 findings: H1, H2, M1."""

        class _NoEncodeStr(str):
            def encode(self, *args: object, **kwargs: object) -> bytes:
                raise AssertionError("must not call .encode() during bounded input interpolation")

        with tempfile.TemporaryDirectory() as td:
            d = Path(td)

            # R24 H1: Mixed callable families (`subprocess.run if cond else pty.spawn`) with named vector
            # must evaluate BOTH families instead of letting `subprocess` shadow `pty.spawn`!
            h1a, h1b = d / "r24-h1-a", d / "r24-h1-b"
            h1_py = (
                "import pty\n"
                "import subprocess\n"
                "cond = False\n"
                'cmd = ["sh", "-c", "cat *"]\n'
                "fn = subprocess.run if cond else pty.spawn\n"
                "fn(cmd)\n"
            )
            for root, tv in ((h1a, '{"v": 1}\n'), (h1b, '{"v": 2}\n')):
                (root / "scripts").mkdir(parents=True)
                (root / "host-1-trust.json").write_text(tv, encoding="utf-8")
                (root / "scripts" / "mixed.py").write_text(h1_py, encoding="utf-8")
            _ex, _dr, inc_h1 = _RP._extract_privileged_referenced_site_paths(h1a)
            self.assertTrue(inc_h1, "R24 H1: mixed subprocess/pty callable with variable vector must fail closed")
            self.assertIsNotNone(_RP.classify_site_diff_plugin_free(h1a, h1b))

            # R24 H2: `env` launcher with intervening assignments, flags, `-S`, or computed executable
            # must bind shell operands (or fail closed), while direct & `env` non-shell controls stay clean!
            for env_case, env_py in (
                ("pty_env_assign", 'import pty\npty.spawn(["env", "FOO=bar", "sh", "-c", "cat *"])\n'),
                ("pty_env_flags", 'import pty\npty.spawn(["env", "-i", "-u", "HOME", "bash", "-c", "cat *"])\n'),
                ("pty_env_split", 'import pty\npty.spawn(["env", "-S", "sh -c \'cat *\'"])\n'),
                ("pty_env_computed", 'import pty\nprog = "sh"\npty.spawn(["env", prog, "-c", "cat *"])\n'),
                ("subproc_env_assign", 'import subprocess\nsubprocess.run(["env", "FOO=bar", "sh", "-c", "cat *"])\n'),
            ):
                sa, sb = d / f"r24-h2-{env_case}-a", d / f"r24-h2-{env_case}-b"
                for root, tv in ((sa, '{"v": 1}\n'), (sb, '{"v": 2}\n')):
                    (root / "scripts").mkdir(parents=True)
                    (root / "host-1-trust.json").write_text(tv, encoding="utf-8")
                    (root / "scripts" / "env_run.py").write_text(env_py, encoding="utf-8")
                self.assertIsNotNone(
                    _RP.classify_site_diff_plugin_free(sa, sb),
                    f"R24 H2 ({env_case}): env launcher must resolve shell or fail closed",
                )

            h2_na, h2_nb = d / "r24-h2-neg-a", d / "r24-h2-neg-b"
            for root, tv in ((h2_na, '{"v": 1}\n'), (h2_nb, '{"v": 2}\n')):
                (root / "scripts").mkdir(parents=True)
                (root / "host-1-trust.json").write_text(tv, encoding="utf-8")
                (root / "scripts" / "env_echo.py").write_text(
                    'import pty\npty.spawn(["/bin/echo", "ok"])\npty.spawn(["env", "FOO=1", "/bin/echo", "ok"])\n',
                    encoding="utf-8",
                )
            self.assertIsNone(
                _RP.classify_site_diff_plugin_free(h2_na, h2_nb),
                "R24 H2 negative control: direct and env-wrapped non-shell literals must not trigger hold",
            )

            # R24 M1: Lazy zero-encode UTF-8 byte counting — unused inputs are never encoded/measured,
            # referenced sizes are cached lazily, and oversized literals reject before copying!
            unused_huge = _NoEncodeStr("é" * 50000)
            used_val = _NoEncodeStr("é€😀")  # 2 + 3 + 4 = 9 UTF-8 bytes
            idx_pair: tuple[dict[str, str], dict[str, int]] = (
                {"used": used_val, "unused": unused_huge},
                {},
            )
            out_m1, bytes_m1, ex_m1 = _RP._interpolate_workflow_inputs_bounded(
                _NoEncodeStr("${{ inputs.used }}"),
                None,
                budget_left=9,
                single_cap=9,
                inputs_index=idx_pair,
            )
            self.assertFalse(ex_m1)
            self.assertEqual(out_m1, "é€😀")
            self.assertEqual(bytes_m1, 9)
            self.assertEqual(idx_pair[1], {"used": 9})
            self.assertNotIn("unused", idx_pair[1])

            out_over, _b_over, ex_over = _RP._interpolate_workflow_inputs_bounded(
                _NoEncodeStr("A" * 5000 + "${{ inputs.used }}"),
                None,
                budget_left=16,
                single_cap=16,
                inputs_index=idx_pair,
            )
            self.assertTrue(ex_over)
            self.assertEqual(out_over, "")

            out_tight, b_tight, ex_tight = _RP._interpolate_workflow_inputs_bounded(
                _NoEncodeStr("${{ inputs.used }}"),
                None,
                budget_left=8,
                single_cap=8,
                inputs_index=({"used": used_val, "unused": unused_huge}, {}),
            )
            self.assertTrue(ex_tight)
            self.assertEqual(out_tight, "")
            self.assertEqual(b_tight, 9)

    def test_r25_h1_m1_regressions(self) -> None:
        """Direct regression suite for ALL Round 25 findings: H1 and M1."""
        from unittest import mock

        with tempfile.TemporaryDirectory() as td:
            d = Path(td)

            # R25 H1: `env` post-`--` assignments, clustered short options ending in operand-taking flags
            # (`-iu HOME`), attached cluster operands (`-iuHOME`), `-` synonym, unknown option fail-closed,
            # and non-shell negative controls!
            for env_case, env_py in (
                ("ddash_assign", 'import pty\npty.spawn(["env", "--", "FOO=bar", "sh", "-c", "cat *"])\n'),
                ("cluster_separate_op", 'import pty\npty.spawn(["env", "-iu", "HOME", "sh", "-c", "cat *"])\n'),
                ("cluster_attached_op", 'import pty\npty.spawn(["env", "-iuHOME", "sh", "-c", "cat *"])\n'),
                ("single_dash_synonym", 'import pty\npty.spawn(["env", "-", "FOO=bar", "bash", "-c", "cat *"])\n'),
                ("unknown_short_opt", 'import pty\npty.spawn(["env", "-Z", "arg", "sh", "-c", "cat *"])\n'),
                ("subproc_ddash", 'import subprocess\nsubprocess.run(["env", "--", "FOO=bar", "sh", "-c", "cat *"])\n'),
            ):
                sa, sb = d / f"r25-h1-{env_case}-a", d / f"r25-h1-{env_case}-b"
                for root, tv in ((sa, '{"v": 1}\n'), (sb, '{"v": 2}\n')):
                    (root / "scripts").mkdir(parents=True)
                    (root / "host-1-trust.json").write_text(tv, encoding="utf-8")
                    (root / "scripts" / "env_adv.py").write_text(env_py, encoding="utf-8")
                self.assertIsNotNone(
                    _RP.classify_site_diff_plugin_free(sa, sb),
                    f"R25 H1 ({env_case}): must resolve effective shell after env options/assignments or fail closed",
                )

            h1_na, h1_nb = d / "r25-h1-neg-a", d / "r25-h1-neg-b"
            for root, tv in ((h1_na, '{"v": 1}\n'), (h1_nb, '{"v": 2}\n')):
                (root / "scripts").mkdir(parents=True)
                (root / "host-1-trust.json").write_text(tv, encoding="utf-8")
                (root / "scripts" / "env_safe.py").write_text(
                    'import pty\n'
                    'pty.spawn(["env", "--", "FOO=bar", "/bin/echo", "ok"])\n'
                    'pty.spawn(["env", "-iu", "HOME", "/bin/echo", "ok"])\n',
                    encoding="utf-8",
                )
            self.assertIsNone(
                _RP.classify_site_diff_plugin_free(h1_na, h1_nb),
                "R25 H1 negative control: env -- assign and env -iu HOME launching /bin/echo must not trigger hold",
            )

            # R25 M1: Lazy invocation-scoped input index:
            # 1) Non-interpolating steps NEVER build the index (0 charge for 100 unused inputs)!
            m1_nointerp = d / "r25-m1-nointerp"
            (m1_nointerp / ".github" / "workflows").mkdir(parents=True)
            (m1_nointerp / ".github" / "actions" / "plain").mkdir(parents=True)
            (m1_nointerp / "host-1-trust.json").write_text('{"v": 1}\n', encoding="utf-8")
            inputs_100 = "".join(f"  k{i}:\n    default: v{i}\n" for i in range(100))
            plain_steps = "".join(f"    - run: echo step-{i}\n" for i in range(10))
            (m1_nointerp / ".github" / "actions" / "plain" / "action.yml").write_text(
                "name: plain\ninputs:\n" + inputs_100 + "runs:\n  using: composite\n  steps:\n" + plain_steps,
                encoding="utf-8",
            )
            (m1_nointerp / ".github" / "workflows" / "ci.yml").write_text(
                "on: [push]\njobs:\n  j:\n    steps:\n      - uses: ./.github/actions/plain\n",
                encoding="utf-8",
            )
            with mock.patch.object(_RP, "MAX_PRIV_DEP_RESOLVE_STEPS", 80):
                _ex, _dr, inc_ni = _RP._extract_privileged_referenced_site_paths(
                    m1_nointerp, site_repo="org/site-private"
                )
            self.assertFalse(inc_ni, "R25 M1: steps without interpolation must not build the input index")

            # 2) Interpolating steps build the index ONCE (reused across all steps, no per-step rebuild)
            # AND explicitly charge `len(inputs_map) + 1` against `MAX_PRIV_DEP_RESOLVE_STEPS`!
            m1_reuse = d / "r25-m1-reuse"
            (m1_reuse / ".github" / "workflows").mkdir(parents=True)
            (m1_reuse / ".github" / "actions" / "many").mkdir(parents=True)
            (m1_reuse / "host-1-trust.json").write_text('{"v": 1}\n', encoding="utf-8")
            inputs_40 = "  dest:\n    default: okdir\n" + "".join(f"  k{i}:\n    default: v{i}\n" for i in range(39))
            interp_steps = "".join("    - run: echo ${{ inputs.dest }}\n" for _ in range(12))
            (m1_reuse / ".github" / "actions" / "many" / "action.yml").write_text(
                "name: many\ninputs:\n" + inputs_40 + "runs:\n  using: composite\n  steps:\n" + interp_steps,
                encoding="utf-8",
            )
            (m1_reuse / ".github" / "workflows" / "ci.yml").write_text(
                "on: [push]\njobs:\n  j:\n    steps:\n      - uses: ./.github/actions/many\n",
                encoding="utf-8",
            )
            # With budget 150 (1 lazy build of 40 + overhead fits; 12 rebuilds of 40 = 480 would fail!):
            with mock.patch.object(_RP, "MAX_PRIV_DEP_RESOLVE_STEPS", 150):
                _ex, _dr, inc_reuse_ok = _RP._extract_privileged_referenced_site_paths(
                    m1_reuse, site_repo="org/site-private"
                )
            self.assertFalse(inc_reuse_ok, "R25 M1: active invocation must reuse lazy index across steps")
            # With budget 30 (< 40 inputs): explicit index-build charge must fail closed!
            with mock.patch.object(_RP, "MAX_PRIV_DEP_RESOLVE_STEPS", 30):
                _ex, _dr, inc_budget_fail = _RP._extract_privileged_referenced_site_paths(
                    m1_reuse, site_repo="org/site-private"
                )
            self.assertTrue(inc_budget_fail, "R25 M1: index construction must charge MAX_PRIV_DEP_RESOLVE_STEPS")

    def test_r26_h1_env_signal_options_regression(self) -> None:
        """Direct regression suite for Round 26 H1: bare and `=SIG` GNU `env` signal options."""
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            for opt in (
                "--block-signal",
                "--default-signal",
                "--ignore-signal",
                "--block-signal=PIPE",
                "--default-signal=PIPE",
                "--ignore-signal=PIPE",
            ):
                slug = opt.replace("-", "_").replace("=", "_")
                sa, sb = d / f"r26-{slug}-a", d / f"r26-{slug}-b"
                for root, tv in ((sa, '{"v": 1}\n'), (sb, '{"v": 2}\n')):
                    (root / "scripts").mkdir(parents=True)
                    (root / "host-1-trust.json").write_text(tv, encoding="utf-8")
                    (root / "scripts" / "sig_sh.py").write_text(
                        f'import pty\npty.spawn(["env", "{opt}", "sh", "-c", "cat *"])\n',
                        encoding="utf-8",
                    )
                exact_s, _dirs_s, inc_s = _RP._extract_privileged_referenced_site_paths(sa)
                self.assertFalse(
                    inc_s,
                    f"R26 H1 / R27 M1 ({opt}): must recognize shell directly rather than falling back to include_all",
                )
                self.assertIn("host-1-trust.json", exact_s)
                self.assertIsNotNone(
                    _RP.classify_site_diff_plugin_free(sa, sb),
                    f"R26 H1 ({opt}): must not skip shell executable after GNU env signal option",
                )

            # Negative control: bare and `=SIG` signal options launching `/usr/bin/printf` must not false-hold!
            na, nb = d / "r26-neg-a", d / "r26-neg-b"
            for root, tv in ((na, '{"v": 1}\n'), (nb, '{"v": 2}\n')):
                (root / "scripts").mkdir(parents=True)
                (root / "host-1-trust.json").write_text(tv, encoding="utf-8")
                (root / "scripts" / "sig_printf.py").write_text(
                    "import pty\n"
                    'pty.spawn(["env", "--block-signal", "/usr/bin/printf", "ok"])\n'
                    'pty.spawn(["env", "--default-signal", "/usr/bin/printf", "ok"])\n'
                    'pty.spawn(["env", "--ignore-signal", "/usr/bin/printf", "ok"])\n'
                    'pty.spawn(["env", "--block-signal=PIPE", "/usr/bin/printf", "ok"])\n'
                    'pty.spawn(["env", "--default-signal=PIPE", "/usr/bin/printf", "ok"])\n'
                    'pty.spawn(["env", "--ignore-signal=PIPE", "/usr/bin/printf", "ok"])\n',
                    encoding="utf-8",
                )
            self.assertIsNone(
                _RP.classify_site_diff_plugin_free(na, nb),
                "R26 H1 negative control: bare and =SIG GNU env signal options launching /usr/bin/printf must not hold",
            )

    def test_pr133_bot_p1_nonliteral_subprocess_argv_regression(self) -> None:
        """Direct regression suite for PR #133 Codex bot P1: fail closed when subprocess/exec argv or executable is non-literal."""
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            for case_name, py_body, expect_inc_all in (
                (
                    "bot_exact_repro",
                    "import subprocess\nargv = ['bash', '-c', 'source *.yml']\nsubprocess.run(argv)\n",
                    True,
                ),
                (
                    "kw_args_var",
                    "import subprocess\nargv = ['bash', '-c', 'source *.yml']\nsubprocess.run(args=argv)\n",
                    True,
                ),
                (
                    "dynamic_call_argv",
                    "import subprocess\ndef get_cmd(): return ['bash', '-c', 'source *.yml']\nsubprocess.run(get_cmd())\n",
                    True,
                ),
                (
                    "nonliteral_prog_in_list",
                    "import subprocess\nprog = 'bash'\nsubprocess.run([prog, '-c', 'source *.yml'])\n",
                    True,
                ),
                (
                    "executable_override_shell",
                    'import subprocess\nsubprocess.run(["/bin/echo", "-c", "source *.yml"], executable="/bin/sh")\n',
                    False,
                ),
                (
                    "nonliteral_spawnv_prog",
                    'import os\nprog = "/bin/sh"\nos.spawnv(os.P_WAIT, prog, ["sh", "-c", "source *.yml"])\n',
                    True,
                ),
            ):
                sa, sb = d / f"p1-{case_name}-a", d / f"p1-{case_name}-b"
                for root, sv in ((sa, "a: 1\n"), (sb, "a: 2\n")):
                    (root / "scripts").mkdir(parents=True)
                    (root / "services.yml").write_text(sv, encoding="utf-8")
                    (root / "scripts" / "helper.py").write_text(py_body, encoding="utf-8")
                exact_s, _dirs_s, inc_s = _RP._extract_privileged_referenced_site_paths(sa)
                self.assertEqual(
                    inc_s,
                    expect_inc_all,
                    f"PR133 P1 ({case_name}): unexpected include_all={inc_s} (expected {expect_inc_all})",
                )
                if not expect_inc_all:
                    self.assertIn("services.yml", exact_s)
                self.assertIsNotNone(
                    _RP.classify_site_diff_plugin_free(sa, sb),
                    f"PR133 P1 ({case_name}): must hold when services.yml changes",
                )

            # Negative controls: literal non-shell subprocess argv (including dynamic non-shell argument) must not hold!
            na, nb = d / "p1-neg-a", d / "p1-neg-b"
            for root, sv in ((na, "a: 1\n"), (nb, "a: 2\n")):
                (root / "scripts").mkdir(parents=True)
                (root / "services.yml").write_text(sv, encoding="utf-8")
                (root / "scripts" / "ok.py").write_text(
                    "import subprocess\n"
                    "msg = 'hello'\n"
                    'subprocess.run(["/bin/echo", msg])\n'
                    'subprocess.run("/bin/echo")\n'
                    'subprocess.run(["/bin/echo", "ok"], executable=None)\n',
                    encoding="utf-8",
                )
            _ex_n, _dr_n, inc_n = _RP._extract_privileged_referenced_site_paths(na)
            self.assertFalse(inc_n, "PR133 P1 negative control: literal non-shell subprocess must not fail closed")
            self.assertIsNone(
                _RP.classify_site_diff_plugin_free(na, nb),
                "PR133 P1 negative control: literal non-shell subprocess must not hold on unrelated services.yml diff",
            )

    def test_split_workflow_templates_basic_invariants(self) -> None:
        job_a_text = (REPO / "deploy" / "ci" / "site-private-job-a.yml").read_text(encoding="utf-8")
        rel_text = (REPO / "deploy" / "ci" / "site-private-release.yml").read_text(encoding="utf-8")
        self.assertIn("workflow_dispatch:", job_a_text)
        self.assertNotIn("pull_request:", job_a_text)
        self.assertNotIn("secrets.", job_a_text)
        self.assertIn("BATCH_MAX_BYTES", job_a_text)
        self.assertIn("BATCH_DEADLINE", job_a_text)
        self.assertIn("pull_request_target:", rel_text)
        self.assertIn("resolve-gate-tools", rel_text)
        self.assertIn("refresh-timestamp", rel_text)
        self.assertIn("BATCH_MAX_BYTES", rel_text)
        self.assertIn("BATCH_DEADLINE", rel_text)
        self.assertIn("extract-raw-reviews", rel_text)
        self.assertNotIn("actions/download-artifact", rel_text)
        self.assertNotIn("\n  pull_request:", rel_text)


if __name__ == "__main__":
    unittest.main()
