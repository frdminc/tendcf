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
HEAD_COMMIT = "1" * 40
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


def _create_test_tendcf_repo(repo: Path) -> dict[str, tuple[str, str]]:
    """Create a real local Git repo with master commits (c1, c2 ordinary, c3 tools-bump) and side branch."""
    repo.mkdir(parents=True, exist_ok=True)
    _git(repo, "init", "-b", "master")
    (repo / "tools").mkdir()
    (repo / "compiler").mkdir()
    (repo / "tools" / "projector.py").write_text("# v1\n", encoding="utf-8")
    (repo / "compiler" / "app.py").write_text("# v1\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "c1: initial")
    c1 = (_git(repo, "rev-parse", "HEAD"), _git(repo, "rev-parse", "HEAD^{tree}"))

    # Side branch off c1 (NOT an ancestor of master!).
    _git(repo, "checkout", "-b", "side")
    (repo / "compiler" / "side.py").write_text("# side\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "side: unmerged commit")
    c_side = (_git(repo, "rev-parse", "HEAD"), _git(repo, "rev-parse", "HEAD^{tree}"))

    # Ordinary non-tools commit on master.
    _git(repo, "checkout", "master")
    (repo / "compiler" / "app.py").write_text("# v2\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "c2: compiler-only update")
    c2 = (_git(repo, "rev-parse", "HEAD"), _git(repo, "rev-parse", "HEAD^{tree}"))

    # Tools-touching commit on master.
    (repo / "tools" / "projector.py").write_text("# v2\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "c3: tools update")
    c3 = (_git(repo, "rev-parse", "HEAD"), _git(repo, "rev-parse", "HEAD^{tree}"))

    return {"c1": c1, "c2": c2, "c3": c3, "side": c_side}


def _example_goal(
    host_name: str,
    host_key: str,
    *,
    extra_service_cmd: str = "/usr/bin/true",
    privilege_drop: bool = False,
) -> dict:
    goal = json.loads((REPO / "examples" / "goal-file.json").read_text(encoding="utf-8"))
    goal["host"] = host_key
    sup_entries = goal["domains"]["supervision"]["entries"]["service"]
    for svc_id in sorted(sup_entries.keys()):
        if sup_entries[svc_id].get("state") == "present":
            sup_entries[svc_id]["command"] = [extra_service_cmd]
            break
    if privilege_drop:
        # Changing device-trust/agent is a schema-valid privileged hunk!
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
            now=NOW,
        )

    def test_tuf_root_rotation_and_h10_chain_continuity(self) -> None:
        # Legitimate root v2 replacing root_k3 with root_k4.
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
        self.assertEqual(verified_v2.chain_digests[1], _TUF.sha256_hex(self.root_v1))
        self.assertEqual(verified_v2.chain_digests[2], _TUF.sha256_hex(root_v2_good))

        # Alternate root v2' signed by compromised old keys (1,2) leading to v3 -> MUST be refused against HWM at v2_good! (H10)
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
            self.assertEqual(hwm_at_v2.root_version, 2)

            # Build release 2 under v3_from_evil, verify from stale bootstrap root v1:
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

            # Valid continuation v1 -> v2_good -> v3_from_good passes HWM root continuity check!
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

        # Rotation signed ONLY by new keys (missing old threshold) -> REFUSED!
        root_v2_no_old = _TUF.build_root_metadata(
            version=2,
            expires=NOW + datetime.timedelta(days=365),
            roles={
                "root": _TUF.TufRoleSpec(keyids=(self.root_k1, self.root_k4), threshold=2),
                "targets": _TUF.TufRoleSpec(keyids=(self.tgt_k,), threshold=1),
                "snapshot": _TUF.TufRoleSpec(keyids=(self.snap_k,), threshold=1),
                "timestamp": _TUF.TufRoleSpec(keyids=(self.ts_k,), threshold=1),
            },
            signers=(self.root_s1, self.root_s4),
        )
        with self.assertRaisesRegex(_TUF.TufReleaseError, "against prior root v1"):
            _TUF.verify_root_chain(self.root_v1, root_updates=(root_v2_no_old,), now=NOW)

        # Duplicate keyid double-counting attempt -> REFUSED!
        dup_doc = json.loads(self.root_v1.decode("utf-8"))
        dup_doc["signatures"] = [dup_doc["signatures"][0], copy.deepcopy(dup_doc["signatures"][0])]
        with self.assertRaisesRegex(_TUF.TufReleaseError, "duplicate keyid"):
            _TUF.verify_root_chain(_TUF.jcs_bytes(dup_doc), now=NOW)

    def test_tuf_hwm_locking_cas_equivocation_freeze_rollback_and_symlinks(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            r1_dir = Path(td) / "rel-1"
            r1_alt_dir = Path(td) / "rel-1-alt"
            r2_dir = Path(td) / "rel-2"
            hwm_p = Path(td) / "hwm.json"

            v1 = self._stage_release(r1_dir, 1)
            # Transactional verify_and_advance_high_water_mark (H11)!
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

            # Same-version equivocation (different v1 targets digest) -> REFUSED by save_high_water_mark (H11)!
            v1_alt = self._stage_release(r1_alt_dir, 1, policy_body=b"alternate-v1-equivocation")
            with self.assertRaisesRegex(_TUF.TufReleaseError, "equivocation"):
                _TUF.save_high_water_mark(hwm_p, v1_alt.next_high_water_mark)

            # Advance to v2 cleanly via transactional helper.
            v2 = self._stage_release(r2_dir, 2, prev_hwm=hwm1)
            _TUF.verify_and_advance_high_water_mark(
                hwm_p,
                trusted_root_bytes=self.root_v1,
                timestamp_bytes=(r2_dir / "timestamp.json").read_bytes(),
                snapshot_bytes=(r2_dir / "snapshot.json").read_bytes(),
                targets_bytes=(r2_dir / "targets.json").read_bytes(),
                release_dir=r2_dir,
                now=NOW,
            )
            hwm2 = _TUF.load_high_water_mark(hwm_p)
            assert hwm2 is not None

            # Stale CAS expected_previous -> REFUSED (H11)!
            with self.assertRaisesRegex(_TUF.TufReleaseError, "CAS mismatch"):
                _TUF.save_high_water_mark(
                    hwm_p,
                    v2.next_high_water_mark,
                    expected_previous=hwm1,
                    require_expected_match=True,
                )

            # Rollback to v1 against hwm2 -> REFUSED!
            with self.assertRaisesRegex(_TUF.TufReleaseError, "rollback detected"):
                _TUF.verify_tuf_release(
                    trusted_root_bytes=self.root_v1,
                    timestamp_bytes=(r1_dir / "timestamp.json").read_bytes(),
                    snapshot_bytes=(r1_dir / "snapshot.json").read_bytes(),
                    targets_bytes=(r1_dir / "targets.json").read_bytes(),
                    release_dir=r1_dir,
                    high_water_mark=hwm2,
                    now=NOW,
                )

            # Freeze / expired timestamp -> REFUSED!
            with self.assertRaisesRegex(_TUF.TufReleaseError, "freeze attack rejected"):
                _TUF.verify_tuf_release(
                    trusted_root_bytes=self.root_v1,
                    timestamp_bytes=(r2_dir / "timestamp.json").read_bytes(),
                    snapshot_bytes=(r2_dir / "snapshot.json").read_bytes(),
                    targets_bytes=(r2_dir / "targets.json").read_bytes(),
                    release_dir=r2_dir,
                    high_water_mark=hwm2,
                    now=NOW + datetime.timedelta(hours=7),
                )

            # Emergency revocation -> REFUSED!
            with self.assertRaisesRegex(_TUF.TufReleaseError, "revoked by emergency policy"):
                _TUF.verify_tuf_release(
                    trusted_root_bytes=self.root_v1,
                    timestamp_bytes=(r2_dir / "timestamp.json").read_bytes(),
                    snapshot_bytes=(r2_dir / "snapshot.json").read_bytes(),
                    targets_bytes=(r2_dir / "targets.json").read_bytes(),
                    release_dir=r2_dir,
                    revoked_versions=(2,),
                    now=NOW,
                )

            # Symlink target escape -> REFUSED!
            sym_dir = Path(td) / "rel-2-sym"
            (sym_dir / "targets").mkdir(parents=True)
            for fn in ("timestamp.json", "snapshot.json", "targets.json"):
                (sym_dir / fn).write_bytes((r2_dir / fn).read_bytes())
            (sym_dir / "targets" / "host-a.goal.json").write_bytes((r2_dir / "targets" / "host-a.goal.json").read_bytes())
            os.symlink(r2_dir / "targets" / "policy-tree.tar", sym_dir / "targets" / "policy-tree.tar")
            with self.assertRaisesRegex(_TUF.TufReleaseError, "cannot safely read"):
                _TUF.verify_tuf_release(
                    trusted_root_bytes=self.root_v1,
                    timestamp_bytes=(sym_dir / "timestamp.json").read_bytes(),
                    snapshot_bytes=(sym_dir / "snapshot.json").read_bytes(),
                    targets_bytes=(sym_dir / "targets.json").read_bytes(),
                    release_dir=sym_dir,
                    now=NOW,
                )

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
            "tendcf": {"url": "https://github.com/frdminc/tendcf", "branches": ["master"]},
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

    def _lock_doc(self, rev: str, tree: str, *, ref: str = "master", url: str = "https://github.com/frdminc/tendcf") -> dict:
        return {
            "schema_version": 1,
            "inputs": {
                "tendcf": {
                    "type": "git",
                    "url": url,
                    "ref": ref,
                    "rev": rev,
                    "tree": tree,
                }
            },
        }

    def _write_bootstrap(self, path: Path, *, head_commit: str, rev: str, tree: str) -> Path:
        path.write_bytes(
            _sign_jcs_doc(
                {
                    "schema_version": 1,
                    "attestation_kind": "job-b-prime-first-release-bootstrap",
                    "site_repo": SITE_REPO,
                    "head_commit": head_commit,
                    "job_b_prime_run_id": "gha-bp-bootstrap-1",
                    "tendcf_url": "https://github.com/frdminc/tendcf",
                    "tendcf_branch": "master",
                    "resolved_tendcf_rev": rev,
                    "resolved_tendcf_tree": tree,
                    "resolved_at": _TUF.format_utc_timestamp(NOW - datetime.timedelta(minutes=2)),
                },
                0x42,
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

    def test_preflight_real_git_pin_ancestry_tools_diff_and_keyring_hold(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            repo = d / "tendcf-git"
            commits = _create_test_tendcf_repo(repo)
            rev1, tree1 = commits["c1"]
            rev2, tree2 = commits["c2"]
            rev3, tree3 = commits["c3"]
            rev_side, tree_side = commits["side"]

            base_site = d / "base"
            head_site = d / "head"
            (base_site / "plugins" / "keyring").mkdir(parents=True)
            (head_site / "plugins" / "keyring").mkdir(parents=True)
            (base_site / "plugins" / "keyring" / "k1.asc").write_text("KEY-V1\n", encoding="utf-8")
            (head_site / "plugins" / "keyring" / "k1.asc").write_text("KEY-V1\n", encoding="utf-8")

            base_tr = base_site / "site-trust-root.json"
            head_tr = head_site / "site-trust-root.json"
            base_lock = base_site / "site.lock"
            head_lock = head_site / "site.lock"
            base_pl = base_site / "plugins.toml"
            head_pl = head_site / "plugins.toml"

            base_tr.write_bytes(_TUF.jcs_bytes(self.base_tr_doc))
            head_tr.write_bytes(_TUF.jcs_bytes(self.base_tr_doc))
            base_lock.write_bytes(_TUF.jcs_bytes(self._lock_doc(rev1, tree1)))
            head_lock.write_bytes(_TUF.jcs_bytes(self._lock_doc(rev2, tree2)))
            base_pl.write_text('schema_version = 1\n[[plugins]]\nname = "yaml"\nsource = "in-tree"\n', encoding="utf-8")
            head_pl.write_text('schema_version = 1\n[[plugins]]\nname = "yaml"\nsource = "in-tree"\n', encoding="utf-8")

            # 1. Missing --pin-repo -> REFUSED (H1)!
            with self.assertRaisesRegex(_RP.ReleasePipelineError, "requires verified --pin-repo"):
                _RP.run_job_b_prime_preflight(
                    site_repo=SITE_REPO,
                    head_commit=HEAD_COMMIT,
                    base_trust_root_path=base_tr,
                    head_trust_root_path=head_tr,
                    base_site_lock_path=base_lock,
                    head_site_lock_path=head_lock,
                    now=NOW,
                )

            # 2. Valid ordinary c1 -> c2 advance on master passes with tools_changed=False!
            res = _RP.run_job_b_prime_preflight(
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
            self.assertTrue(res.ok)
            self.assertFalse(res.tools_changed)
            self.assertEqual(res.non_descendant_pins, ())

            # 3. Wrong tree hash -> REFUSED (H1)!
            head_lock.write_bytes(_TUF.jcs_bytes(self._lock_doc(rev2, "f" * 40)))
            with self.assertRaisesRegex(_RP.ReleasePipelineError, "tree mismatch"):
                _RP.run_job_b_prime_preflight(
                    site_repo=SITE_REPO,
                    head_commit=HEAD_COMMIT,
                    base_trust_root_path=base_tr,
                    head_trust_root_path=head_tr,
                    base_site_lock_path=base_lock,
                    head_site_lock_path=head_lock,
                    pin_repos={"tendcf": repo},
                    now=NOW,
                )

            # 4. Commit not an ancestor of declared ref master -> REFUSED (H1)!
            head_lock.write_bytes(_TUF.jcs_bytes(self._lock_doc(rev_side, tree_side)))
            with self.assertRaisesRegex(_RP.ReleasePipelineError, "NOT an ancestor"):
                _RP.run_job_b_prime_preflight(
                    site_repo=SITE_REPO,
                    head_commit=HEAD_COMMIT,
                    base_trust_root_path=base_tr,
                    head_trust_root_path=head_tr,
                    base_site_lock_path=base_lock,
                    head_site_lock_path=head_lock,
                    pin_repos={"tendcf": repo},
                    now=NOW,
                )

            # 5. c1 -> c3 auto-detects tools_changed=True; c2 -> c1 auto-detects non_descendant_pins (H1/H6)!
            head_lock.write_bytes(_TUF.jcs_bytes(self._lock_doc(rev3, tree3)))
            res_tools = _RP.run_job_b_prime_preflight(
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
            self.assertTrue(res_tools.tools_changed)

            base_lock.write_bytes(_TUF.jcs_bytes(self._lock_doc(rev2, tree2)))
            head_lock.write_bytes(_TUF.jcs_bytes(self._lock_doc(rev1, tree1)))
            res_nd = _RP.run_job_b_prime_preflight(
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
            self.assertEqual(res_nd.non_descendant_pins, (("tendcf", rev1, tree1),))
            head_lock.write_bytes(_TUF.jcs_bytes(self._lock_doc(rev2, tree2)))

            # 6. Keyring-only file change under plugins/keyring/ triggers Job A HELD (H7)!
            (head_site / "plugins" / "keyring" / "k1.asc").write_text("KEY-V2-TAMPERED\n", encoding="utf-8")
            with self.assertRaisesRegex(_RP.ReleasePipelineError, "Job A HELD.*plugin_set_changed"):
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

            # 7. External ceremony marker matching full canonical digest (including keyring!) unblocks preflight!
            _, new_pset_sha = _RP.derive_plugin_set_plugin_free(head_pl, site_root=head_site)
            cm_path = d / "external-cm.json"
            cm_path.write_bytes(
                _sign_jcs_doc(
                    {
                        "schema_version": 1,
                        "attestation_kind": "gate5-ceremony-marker",
                        "marker_id": "ceremony-keyring-1",
                        "site_repo": SITE_REPO,
                        "head_commit": HEAD_COMMIT,
                        "issued_at": _TUF.format_utc_timestamp(NOW - datetime.timedelta(minutes=5)),
                        "expires_at": _TUF.format_utc_timestamp(NOW + datetime.timedelta(hours=1)),
                        "admits": {"plugin_set_sha256": new_pset_sha},
                    },
                    0x41,
                )
            )
            res_ok = _RP.run_job_b_prime_preflight(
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
                ceremony_marker_path=cm_path,
                now=NOW,
            )
            self.assertEqual(res_ok.ceremony_marker_id, "ceremony-keyring-1")

            # 8. Out-of-tree plugin using real `wheel_sha256` field parses cleanly (H7)!
            head_pl.write_text(
                'schema_version = 1\n'
                '[[plugins]]\nname = "yaml"\nsource = "in-tree"\n'
                '[[plugins]]\nname = "custom_fe"\nkind = "frontend"\nsource = "out-of-tree"\n'
                'distribution = "tendcf-custom"\nversion = "1.2.3"\n'
                f'wheel_sha256 = "{"c" * 64}"\n',
                encoding="utf-8",
            )
            pset_oot, _ = _RP.derive_plugin_set_plugin_free(head_pl, site_root=head_site)
            self.assertEqual(pset_oot["out_of_tree"][0]["sha256"], "sha256:" + ("c" * 64))

    def test_two_releases_authenticated_baseline_merge_commit_split_preview_and_private_isolation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            repo = d / "tendcf-git"
            commits = _create_test_tendcf_repo(repo)
            rev1, tree1 = commits["c1"]
            rev2, tree2 = commits["c2"]

            base_tr = d / "base-tr.json"
            tuf_root = d / "tuf-root.json"
            lock_v1 = d / "site-v1.lock"
            pl_p = d / "plugins.toml"

            base_tr.write_bytes(_TUF.jcs_bytes(self.base_tr_doc))
            tuf_root.write_bytes(self.tuf_root_bytes)
            lock_v1_bytes = _TUF.jcs_bytes(self._lock_doc(rev1, tree1))
            lock_v1.write_bytes(lock_v1_bytes)
            pl_p.write_text('schema_version = 1\n[[plugins]]\nname = "yaml"\nsource = "in-tree"\n', encoding="utf-8")

            k_host_a = "ed25519:" + ("aa" * 32)
            k_host_b = "ed25519:" + ("bb" * 32)
            g_a_v1 = _example_goal("host-a", k_host_a, extra_service_cmd="/usr/bin/true")
            g_b_v1 = _example_goal("host-b", k_host_b, extra_service_cmd="/usr/bin/true")

            ja1 = d / "ja-1"
            m1 = self._write_job_a_dir(
                ja1, lock_v1_bytes, {"host-a": g_a_v1, "host-b": g_b_v1}, b"policy-v1", tendcf_rev=rev1, tendcf_tree=tree1
            )

            # Release 1 without signed first-release-bootstrap.json -> REFUSED (H2)!
            with self.assertRaisesRegex(_RP.ReleasePipelineError, "first-release-bootstrap"):
                _RP.run_job_b_prime(
                    site_repo=SITE_REPO,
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
                    output_dir=d / "jbp-no-bs",
                    attestation_signer=self.att_s,
                    previous_release_version=0,
                    plugins_toml_path=pl_p,
                    now=NOW,
                )

            bs1 = self._write_bootstrap(d / "first-release-bootstrap.json", head_commit=HEAD_COMMIT, rev=rev1, tree=tree1)

            # Missing host coverage when --require-host-ceilings -> REFUSED (H6)!
            with self.assertRaisesRegex(_RP.ReleasePipelineError, "has no declared schema_ceiling"):
                _RP.run_job_b_prime(
                    site_repo=SITE_REPO,
                    head_commit=HEAD_COMMIT,
                    head_tree=HEAD_TREE,
                    job_b_prime_run_id="gha-bp-ceil-miss",
                    expected_job_a_run_id="gha-job-a-1",
                    gate_tools_tendcf_rev=rev1,
                    base_trust_root_path=base_tr,
                    trusted_tuf_root_path=tuf_root,
                    site_lock_path=lock_v1,
                    manifest_path=m1,
                    artifacts_dir=ja1,
                    output_dir=d / "jbp-ceil-miss",
                    attestation_signer=self.att_s,
                    previous_release_version=0,
                    first_release_bootstrap_path=bs1,
                    plugins_toml_path=pl_p,
                    host_ceilings={k_host_a: 9},
                    require_host_ceilings=True,
                    now=NOW,
                )

            # Release 1 Job B' passes with signed bootstrap + complete host ceilings + recipe verdicts (H2, H6, H8)!
            jbp1_out = d / "jbp-1"
            verdicts = [{"input": "acme", "status": "pass", "tree": "a" * 40}]
            eval1, _ = _RP.run_job_b_prime(
                site_repo=SITE_REPO,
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
                output_dir=jbp1_out,
                attestation_signer=self.att_s,
                previous_release_version=0,
                first_release_bootstrap_path=bs1,
                plugins_toml_path=pl_p,
                pin_repos={"tendcf": repo},
                host_ceilings={k_host_a: 9, k_host_b: 9},
                require_host_ceilings=True,
                recipe_verdicts=verdicts,
                now=NOW,
            )
            self.assertEqual(eval1.preview_doc["recipe_verdicts"], verdicts)

            # Job B refuses missing or mismatched expected_job_a_run_id (H4)!
            merge_commit_1 = "9" * 40  # Distinct from HEAD_COMMIT ("1"*40), same merged_tree (H5)!
            with self.assertRaisesRegex(_RP.ReleasePipelineError, "expected-job-a-run-id"):
                _RP.run_job_b(
                    site_repo=SITE_REPO,
                    approved_head_commit=HEAD_COMMIT,
                    merge_commit=merge_commit_1,
                    merged_tree=HEAD_TREE,
                    gate_tools_tendcf_rev=rev1,
                    base_trust_root_path=base_tr,
                    trusted_tuf_root_path=tuf_root,
                    site_lock_path=lock_v1,
                    manifest_path=m1,
                    artifacts_dir=ja1,
                    output_release_dir=d / "rel-1-norun",
                    targets_signers=(self.tgt_s,),
                    snapshot_signers=(self.snap_s,),
                    timestamp_signers=(self.ts_s,),
                    approval_path=jbp1_out / "job-b-prime-approval.json",
                    previous_release_version=0,
                    first_release_bootstrap_path=bs1,
                    plugins_toml_path=pl_p,
                    recipe_verdicts=verdicts,
                    now=NOW,
                )

            with self.assertRaisesRegex(_RP.ReleasePipelineError, "independently verified CI run id"):
                _RP.run_job_b(
                    site_repo=SITE_REPO,
                    approved_head_commit=HEAD_COMMIT,
                    merge_commit=merge_commit_1,
                    merged_tree=HEAD_TREE,
                    expected_job_a_run_id="gha-job-a-WRONG",
                    gate_tools_tendcf_rev=rev1,
                    base_trust_root_path=base_tr,
                    trusted_tuf_root_path=tuf_root,
                    site_lock_path=lock_v1,
                    manifest_path=m1,
                    artifacts_dir=ja1,
                    output_release_dir=d / "rel-1-badrun",
                    targets_signers=(self.tgt_s,),
                    snapshot_signers=(self.snap_s,),
                    timestamp_signers=(self.ts_s,),
                    approval_path=jbp1_out / "job-b-prime-approval.json",
                    previous_release_version=0,
                    first_release_bootstrap_path=bs1,
                    plugins_toml_path=pl_p,
                    recipe_verdicts=verdicts,
                    now=NOW,
                )

            # Job B succeeds with merge_commit != approved_head_commit when merged_tree == head_tree (H5)!
            rel1_dir = d / "rel-1"
            v1 = _RP.run_job_b(
                site_repo=SITE_REPO,
                approved_head_commit=HEAD_COMMIT,
                merge_commit=merge_commit_1,
                merged_tree=HEAD_TREE,
                expected_job_a_run_id="gha-job-a-1",
                gate_tools_tendcf_rev=rev1,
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
                pin_repos={"tendcf": repo},
                host_ceilings={k_host_a: 9, k_host_b: 9},
                require_host_ceilings=True,
                recipe_verdicts=verdicts,
                now=NOW,
            )
            self.assertEqual(v1.targets.version, 1)
            self.assertEqual(v1.targets.custom["site_private_commit"], merge_commit_1)
            self.assertEqual(v1.targets.custom["approved_head_commit"], HEAD_COMMIT)

            # M1: Per-host private-value isolation catches leaked private value even WITHOUT host public key!
            g_b_priv_leak = _example_goal("host-b", k_host_b, extra_service_cmd="/usr/bin/use-db-secret-alpha-999")
            ja_leak = d / "ja-priv-leak"
            m_leak = self._write_job_a_dir(
                ja_leak,
                lock_v1_bytes,
                {"host-a": g_a_v1, "host-b": g_b_priv_leak},
                b"policy-v1",
                tendcf_rev=rev1,
                tendcf_tree=tree1,
            )
            with self.assertRaisesRegex(_RP.ReleasePipelineError, "cross-host isolation failure"):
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
                    plugins_toml_path=pl_p,
                    host_private_values={k_host_a: ["db-secret-alpha-999"], k_host_b: ["db-secret-beta-888"]},
                    now=NOW,
                )

            # H3: Tampered prior release baseline (modified goal byte in rel1) -> REFUSED by TUF verification!
            rel1_tampered = d / "rel-1-tampered"
            (rel1_tampered / "targets").mkdir(parents=True)
            for fn in ("timestamp.json", "snapshot.json", "targets.json"):
                (rel1_tampered / fn).write_bytes((rel1_dir / fn).read_bytes())
            for fn in ("host-a.goal.json", "host-b.goal.json", "policy-tree.tar"):
                (rel1_tampered / "targets" / fn).write_bytes((rel1_dir / "targets" / fn).read_bytes())
            (rel1_tampered / "targets" / "policy-tree.tar").write_bytes(b"TAMPERED!")
            with self.assertRaisesRegex(_RP.ReleasePipelineError, "authenticated prior release baseline failed TUF verification"):
                _RP.run_job_b_prime(
                    site_repo=SITE_REPO,
                    head_commit=HEAD_COMMIT,
                    head_tree=HEAD_TREE,
                    job_b_prime_run_id="gha-bp-tamp",
                    expected_job_a_run_id="gha-job-a-1",
                    gate_tools_tendcf_rev=rev1,
                    base_trust_root_path=base_tr,
                    trusted_tuf_root_path=tuf_root,
                    site_lock_path=lock_v1,
                    manifest_path=m1,
                    artifacts_dir=ja1,
                    output_dir=d / "jbp-tamp",
                    attestation_signer=self.att_s,
                    previous_release_version=1,
                    previous_release_dir=rel1_tampered,
                    plugins_toml_path=pl_p,
                    now=NOW,
                )

            # H2: Mismatched gate_tools_tendcf_rev against authenticated prior release -> REFUSED!
            with self.assertRaisesRegex(_RP.ReleasePipelineError, "gate_tools_tendcf_rev"):
                _RP.run_job_b_prime(
                    site_repo=SITE_REPO,
                    head_commit=HEAD_COMMIT,
                    head_tree=HEAD_TREE,
                    job_b_prime_run_id="gha-bp-badrev",
                    expected_job_a_run_id="gha-job-a-1",
                    gate_tools_tendcf_rev=rev2,
                    base_trust_root_path=base_tr,
                    trusted_tuf_root_path=tuf_root,
                    site_lock_path=lock_v1,
                    manifest_path=m1,
                    artifacts_dir=ja1,
                    output_dir=d / "jbp-badrev",
                    attestation_signer=self.att_s,
                    previous_release_version=1,
                    previous_release_dir=rel1_dir,
                    plugins_toml_path=pl_p,
                    now=NOW,
                )

            # Release 2 (v1 -> v2): privileged change on host-a (device-trust supervisor change) + ordinary change on host-b!
            # Verifies full diff embedded in preview.json (H8), refuses without ceremony marker, passes with external marker!
            c2_head = "5" * 40
            c2_merge = "a" * 40
            t2_tree = "6" * 40
            g_a_v2_priv = _example_goal("host-a", k_host_a, extra_service_cmd="/usr/bin/false", privilege_drop=True)
            g_b_v2_ord = _example_goal("host-b", k_host_b, extra_service_cmd="/usr/bin/env")
            ja2 = d / "ja-2"
            m2 = self._write_job_a_dir(
                ja2,
                lock_v1_bytes,
                {"host-a": g_a_v2_priv, "host-b": g_b_v2_ord},
                b"policy-v1",
                tendcf_rev=rev1,
                tendcf_tree=tree1,
                head_commit=c2_head,
                head_tree=t2_tree,
                run_id="gha-job-a-2",
            )
            # Without ceremony marker -> REFUSED!
            with self.assertRaisesRegex(_RP.ReleasePipelineError, "external ceremony marker.*privileged_hunks"):
                _RP.run_job_b_prime(
                    site_repo=SITE_REPO,
                    head_commit=c2_head,
                    head_tree=t2_tree,
                    job_b_prime_run_id="gha-bp-2-nomark",
                    expected_job_a_run_id="gha-job-a-2",
                    gate_tools_tendcf_rev=rev1,
                    base_trust_root_path=base_tr,
                    trusted_tuf_root_path=tuf_root,
                    site_lock_path=lock_v1,
                    manifest_path=m2,
                    artifacts_dir=ja2,
                    output_dir=d / "jbp-2-nomark",
                    attestation_signer=self.att_s,
                    previous_release_version=1,
                    previous_release_dir=rel1_dir,
                    plugins_toml_path=pl_p,
                    previous_plugins_toml_path=pl_p,
                    now=NOW,
                )

            # Compute exact authoritative preview_sha256 by running preview on a valid external ceremony marker!
            # First run a dry diff to get the exact preview_sha256 (same preview structure).
            # In real ops, Job B' prints preview.json and operator signs ceremony marker over preview_sha256.
            # Let's verify the full embedded diff and build the exact external ceremony marker:
            try:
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
                    output_dir=d / "jbp-2-probe",
                    attestation_signer=self.att_s,
                    previous_release_version=1,
                    previous_release_dir=rel1_dir,
                    plugins_toml_path=pl_p,
                    previous_plugins_toml_path=pl_p,
                    ceremony_marker_path=self._write_dummy_cm(d / "dummy-cm.json", c2_head),
                    now=NOW,
                )
            except _RP.ReleasePipelineError as exc:
                msg = str(exc)
                self.assertIn("expected sha256:", msg)
                expected_preview_sha = msg.split("expected ", 1)[1].rstrip(")")
            else:
                self.fail("dummy ceremony marker should have been refused")

            cm2 = d / "external-cm-v2.json"
            cm2.write_bytes(
                _sign_jcs_doc(
                    {
                        "schema_version": 1,
                        "attestation_kind": "gate5-ceremony-marker",
                        "marker_id": "ceremony-priv-v2",
                        "site_repo": SITE_REPO,
                        "head_commit": c2_head,
                        "issued_at": _TUF.format_utc_timestamp(NOW - datetime.timedelta(minutes=2)),
                        "expires_at": _TUF.format_utc_timestamp(NOW + datetime.timedelta(hours=1)),
                        "admits": {"privileged_preview_sha256": expected_preview_sha},
                    },
                    0x41,
                )
            )
            jbp2_out = d / "jbp-2"
            eval2, _ = _RP.run_job_b_prime(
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
                output_dir=jbp2_out,
                attestation_signer=self.att_s,
                previous_release_version=1,
                previous_release_dir=rel1_dir,
                plugins_toml_path=pl_p,
                previous_plugins_toml_path=pl_p,
                ceremony_marker_path=cm2,
                now=NOW,
            )
            self.assertTrue(eval2.privileged_hunks_present)
            self.assertEqual(eval2.ceremony_marker_id, "ceremony-priv-v2")
            # H8: Preview embeds full authoritative diff objects (hunks, coverage_changes)!
            host_a_prev = eval2.preview_doc["hosts"]["targets/host-a.goal.json"]
            self.assertEqual(host_a_prev["ceremony_class"], "privileged")
            self.assertIsInstance(host_a_prev["diff"], dict)
            self.assertIn("device-trust", host_a_prev["diff"]["hunks"])

            rel2_dir = d / "rel-2"
            v2 = _RP.run_job_b(
                site_repo=SITE_REPO,
                approved_head_commit=c2_head,
                merge_commit=c2_merge,
                merged_tree=t2_tree,
                expected_job_a_run_id="gha-job-a-2",
                gate_tools_tendcf_rev=rev1,
                base_trust_root_path=base_tr,
                trusted_tuf_root_path=tuf_root,
                site_lock_path=lock_v1,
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
                ceremony_marker_path=cm2,
                now=NOW,
            )
            self.assertEqual(v2.targets.version, 2)
            self.assertEqual(v2.targets.custom["site_private_commit"], c2_merge)
            self.assertEqual(v2.targets.custom["approved_head_commit"], c2_head)
            self.assertEqual(v2.targets.custom["ceremony_marker_id"], "ceremony-priv-v2")

            # Break-glass route v2 -> v3: refused without marker, passes with break_glass ceremony marker!
            c3 = "7" * 40
            t3 = "8" * 40
            ja3 = d / "ja-3"
            m3 = self._write_job_a_dir(
                ja3,
                lock_v1_bytes,
                {"host-a": g_a_v2_priv, "host-b": g_b_v2_ord},
                b"policy-v1",
                tendcf_rev=rev1,
                tendcf_tree=tree1,
                head_commit=c3,
                head_tree=t3,
                run_id="gha-job-a-3",
            )
            bg_cm = d / "bg-cm.json"
            bg_cm.write_bytes(
                _sign_jcs_doc(
                    {
                        "schema_version": 1,
                        "attestation_kind": "gate5-ceremony-marker",
                        "marker_id": "ceremony-break-glass-3",
                        "site_repo": SITE_REPO,
                        "head_commit": c3,
                        "issued_at": _TUF.format_utc_timestamp(NOW - datetime.timedelta(minutes=1)),
                        "expires_at": _TUF.format_utc_timestamp(NOW + datetime.timedelta(hours=1)),
                        "admits": {"break_glass": {"enabled": True, "reason": "Emergency recovery"}},
                    },
                    0x41,
                )
            )
            v3 = _RP.run_job_b(
                site_repo=SITE_REPO,
                approved_head_commit=c3,
                merge_commit=c3,
                merged_tree=t3,
                gate_tools_tendcf_rev=rev1,
                base_trust_root_path=base_tr,
                trusted_tuf_root_path=tuf_root,
                site_lock_path=lock_v1,
                manifest_path=m3,
                artifacts_dir=ja3,
                output_release_dir=d / "rel-3-bg",
                targets_signers=(self.tgt_s,),
                snapshot_signers=(self.snap_s,),
                timestamp_signers=(self.ts_s,),
                signer_backend="hardware-token",
                signer_path="break-glass",
                previous_release_version=2,
                previous_release_dir=rel2_dir,
                previous_hwm=v2.next_high_water_mark,
                plugins_toml_path=pl_p,
                previous_plugins_toml_path=pl_p,
                ceremony_marker_path=bg_cm,
                break_glass=True,
                now=NOW,
            )
            self.assertEqual(v3.targets.version, 3)
            self.assertTrue(v3.targets.custom["break_glass"])
            self.assertIsNone(v3.targets.custom["approved_head_commit"])
            self.assertEqual(v3.targets.custom["ceremony_marker_id"], "ceremony-break-glass-3")

    def _write_dummy_cm(self, path: Path, head_commit: str) -> Path:
        path.write_bytes(
            _sign_jcs_doc(
                {
                    "schema_version": 1,
                    "attestation_kind": "gate5-ceremony-marker",
                    "marker_id": "ceremony-dummy",
                    "site_repo": SITE_REPO,
                    "head_commit": head_commit,
                    "issued_at": _TUF.format_utc_timestamp(NOW - datetime.timedelta(minutes=2)),
                    "expires_at": _TUF.format_utc_timestamp(NOW + datetime.timedelta(hours=1)),
                    "admits": {"privileged_preview_sha256": "sha256:" + ("0" * 64)},
                },
                0x41,
            )
        )
        return path

    def test_split_workflow_templates_basic_invariants(self) -> None:
        job_a_text = (REPO / "deploy" / "ci" / "site-private-job-a.yml").read_text(encoding="utf-8")
        rel_text = (REPO / "deploy" / "ci" / "site-private-release.yml").read_text(encoding="utf-8")
        self.assertIn("pull_request:", job_a_text)
        self.assertNotIn("secrets.", job_a_text)
        self.assertIn("persist-credentials: false", job_a_text)
        self.assertIn("workflow_run:", rel_text)
        self.assertNotIn("pull_request:", rel_text)
        self.assertIn("--require-hashes", rel_text)
        self.assertIn("python3 -I -S gate-tools/tools/release_pipeline.py job-b-prime", rel_text)
        self.assertIn("python3 -I -S gate-tools/tools/release_pipeline.py job-b", rel_text)


if __name__ == "__main__":
    unittest.main()
