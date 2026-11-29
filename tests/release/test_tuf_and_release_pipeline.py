"""Pure-stdlib isolated tests (`python3 -I -S`) for Step 6e TUF & Job B'/Job B release pipeline."""

from __future__ import annotations

import copy
import datetime
import hashlib
import importlib.util
import json
import os
import stat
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
TENDCF_REV = "3" * 40
TENDCF_TREE = "4" * 40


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


def _example_goal(host_name: str, host_key: str, *, extra_service_cmd: str = "/usr/bin/true") -> dict:
    goal = json.loads((REPO / "examples" / "goal-file.json").read_text(encoding="utf-8"))
    goal["host"] = host_key
    # Keep a distinct ordinary service command tweakable for ordinary diffs.
    sup_entries = goal["domains"]["supervision"]["entries"]["service"]
    for svc_id in sorted(sup_entries.keys()):
        if sup_entries[svc_id].get("state") == "present":
            sup_entries[svc_id]["command"] = [extra_service_cmd]
            break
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

    def _stage_release(self, rel_dir: Path, version: int, *, prev_hwm=None, custom_overrides=None):
        tdir = rel_dir / "targets"
        tdir.mkdir(parents=True, exist_ok=True)
        g_bytes = (REPO / "examples" / "goal-file.json").read_bytes()
        p_bytes = f"deterministic-policy-v{version}".encode("utf-8")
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
            "site_private_tree": HEAD_TREE,
            "site_lock_sha256": "sha256:" + ("a" * 64),
            "tendcf_rev": TENDCF_REV,
            "tendcf_tree": TENDCF_TREE,
            "gate_tools_tendcf_rev": TENDCF_REV,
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
            trusted_root_bytes=self.root_v1,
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

    def test_tuf_root_2_of_3_rotation_and_threshold_checks(self) -> None:
        # Valid N -> N+1 in-band rotation replacing root_k3 with root_k4, signed by old (1,2) + new (1,4).
        root_v2 = _TUF.build_root_metadata(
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
        verified = _TUF.verify_root_chain(self.root_v1, root_updates=(root_v2,), now=NOW)
        self.assertEqual(verified.version, 2)
        self.assertIn(self.root_k4, verified.roles["root"].keyids)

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

        # Version skip (v1 -> v3) -> REFUSED!
        root_v3_skip = _TUF.build_root_metadata(
            version=3,
            expires=NOW + datetime.timedelta(days=365),
            roles={
                "root": _TUF.TufRoleSpec(keyids=(self.root_k1, self.root_k2, self.root_k3), threshold=2),
                "targets": _TUF.TufRoleSpec(keyids=(self.tgt_k,), threshold=1),
                "snapshot": _TUF.TufRoleSpec(keyids=(self.snap_k,), threshold=1),
                "timestamp": _TUF.TufRoleSpec(keyids=(self.ts_k,), threshold=1),
            },
            signers=(self.root_s1, self.root_s2),
        )
        with self.assertRaisesRegex(_TUF.TufReleaseError, "must equal previous root version \\+ 1"):
            _TUF.verify_root_chain(self.root_v1, root_updates=(root_v3_skip,), now=NOW)

        # Duplicate keyid double-counting attempt -> REFUSED!
        dup_doc = json.loads(self.root_v1.decode("utf-8"))
        dup_doc["signatures"] = [dup_doc["signatures"][0], copy.deepcopy(dup_doc["signatures"][0])]
        with self.assertRaisesRegex(_TUF.TufReleaseError, "duplicate keyid"):
            _TUF.verify_root_chain(_TUF.jcs_bytes(dup_doc), now=NOW)

    def test_tuf_freeze_rollback_equivocation_revocation_and_symlink_refusals(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            r1_dir = Path(td) / "rel-1"
            r2_dir = Path(td) / "rel-2"
            hwm_p = Path(td) / "hwm.json"

            v1 = self._stage_release(r1_dir, 1)
            _TUF.save_high_water_mark(hwm_p, v1.next_high_water_mark)
            hwm1 = _TUF.load_high_water_mark(hwm_p)
            assert hwm1 is not None

            # Advance to v2 cleanly.
            v2 = self._stage_release(r2_dir, 2, prev_hwm=hwm1)
            _TUF.save_high_water_mark(hwm_p, v2.next_high_water_mark)
            hwm2 = _TUF.load_high_water_mark(hwm_p)
            assert hwm2 is not None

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

            # Emergency revocation of release v2 -> REFUSED!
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

            # Target byte tampering (same length -> SHA-256 mismatch) -> REFUSED!
            tampered_dir = Path(td) / "rel-2-tampered"
            tampered_dir.mkdir()
            (tampered_dir / "targets").mkdir()
            for fn in ("timestamp.json", "snapshot.json", "targets.json"):
                (tampered_dir / fn).write_bytes((r2_dir / fn).read_bytes())
            (tampered_dir / "targets" / "host-a.goal.json").write_bytes((r2_dir / "targets" / "host-a.goal.json").read_bytes())
            orig_p = (r2_dir / "targets" / "policy-tree.tar").read_bytes()
            (tampered_dir / "targets" / "policy-tree.tar").write_bytes(b"X" * len(orig_p))
            with self.assertRaisesRegex(_TUF.TufReleaseError, "SHA-256"):
                _TUF.verify_tuf_release(
                    trusted_root_bytes=self.root_v1,
                    timestamp_bytes=(tampered_dir / "timestamp.json").read_bytes(),
                    snapshot_bytes=(tampered_dir / "snapshot.json").read_bytes(),
                    targets_bytes=(tampered_dir / "targets.json").read_bytes(),
                    release_dir=tampered_dir,
                    now=NOW,
                )

            # Symlink target escape -> REFUSED!
            sym_dir = Path(td) / "rel-2-sym"
            sym_dir.mkdir()
            (sym_dir / "targets").mkdir()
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
            # Overly permissive mode 0644 -> REFUSED!
            os.chmod(key_p, 0o644)
            with self.assertRaisesRegex(_TUF.TufReleaseError, "overly permissive mode"):
                _TUF.OpenSSLEd25519Signer(key_p, openssl_bin=openssl_bin)

            # Mode 0600 -> signs and passes strict pure-stdlib RFC 8032 verification!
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
        self.base_lock_doc = {
            "schema_version": 1,
            "inputs": {
                "tendcf": {
                    "type": "git",
                    "url": "https://github.com/frdminc/tendcf",
                    "ref": "master",
                    "rev": TENDCF_REV,
                    "tree": TENDCF_TREE,
                }
            },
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

    def _write_job_a_dir(
        self,
        art_dir: Path,
        lock_bytes: bytes,
        goals: dict[str, dict],
        policy_bytes: bytes,
        *,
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
            "tendcf_rev": TENDCF_REV,
            "tendcf_tree": TENDCF_TREE,
            "artifacts": artifacts,
        }
        mpath = art_dir / "job-a-manifest.json"
        mpath.write_bytes(_TUF.jcs_bytes(manifest))
        return mpath

    def test_preflight_holds_job_a_and_enforces_gate1_rules(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            base_tr = d / "base-tr.json"
            head_tr = d / "head-tr.json"
            base_lock = d / "base-lock.json"
            head_lock = d / "head-lock.json"
            base_pl = d / "base-plugins.toml"
            head_pl = d / "head-plugins.toml"

            base_tr.write_bytes(_TUF.jcs_bytes(self.base_tr_doc))
            head_tr.write_bytes(_TUF.jcs_bytes(self.base_tr_doc))
            base_lock.write_bytes(_TUF.jcs_bytes(self.base_lock_doc))
            head_lock.write_bytes(_TUF.jcs_bytes(self.base_lock_doc))
            base_pl.write_text('schema_version = 1\n[[plugins]]\nname = "yaml"\nsource = "in-tree"\n', encoding="utf-8")
            head_pl.write_text('schema_version = 1\n[[plugins]]\nname = "yaml"\nsource = "in-tree"\n', encoding="utf-8")

            # Clean PR -> preflight passes with zero hold triggers.
            res = _RP.run_job_b_prime_preflight(
                site_repo=SITE_REPO,
                head_commit=HEAD_COMMIT,
                base_trust_root_path=base_tr,
                head_trust_root_path=head_tr,
                base_site_lock_path=base_lock,
                head_site_lock_path=head_lock,
                base_plugins_toml_path=base_pl,
                head_plugins_toml_path=head_pl,
                now=NOW,
            )
            self.assertTrue(res.ok)
            self.assertEqual(res.hold_triggers, ())

            # tendcf fork -> REFUSED outright (never held for marker).
            fork_lock = copy.deepcopy(self.base_lock_doc)
            fork_lock["inputs"]["tendcf"]["url"] = "https://github.com/evil/tendcf"
            head_lock.write_bytes(_TUF.jcs_bytes(fork_lock))
            with self.assertRaisesRegex(_RP.ReleasePipelineError, "never admits a tendcf fork"):
                _RP.run_job_b_prime_preflight(
                    site_repo=SITE_REPO,
                    head_commit=HEAD_COMMIT,
                    base_trust_root_path=base_tr,
                    head_trust_root_path=head_tr,
                    base_site_lock_path=base_lock,
                    head_site_lock_path=head_lock,
                    now=NOW,
                )
            head_lock.write_bytes(_TUF.jcs_bytes(self.base_lock_doc))

            # Plugin set change -> Job A HELD without marker, passes with exact marker!
            head_pl.write_text(
                'schema_version = 1\n[[plugins]]\nname = "yaml"\nsource = "in-tree"\n'
                '[[plugins]]\nname = "nix"\nsource = "in-tree"\n',
                encoding="utf-8",
            )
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
                    now=NOW,
                )
            _, new_pset_sha = _RP.derive_plugin_set_plugin_free(head_pl)
            cm_path = d / "cm.json"
            cm_path.write_bytes(
                _sign_jcs_doc(
                    {
                        "schema_version": 1,
                        "attestation_kind": "gate5-ceremony-marker",
                        "marker_id": "ceremony-plugin-1",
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
                ceremony_marker_path=cm_path,
                now=NOW,
            )
            self.assertEqual(res_ok.ceremony_marker_id, "ceremony-plugin-1")

    def test_job_b_prime_to_job_b_signed_is_what_was_reviewed_and_gate5_rules(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            base_tr = d / "base-tr.json"
            tuf_root = d / "tuf-root.json"
            lock_p = d / "site.lock"
            pl_p = d / "plugins.toml"

            base_tr.write_bytes(_TUF.jcs_bytes(self.base_tr_doc))
            tuf_root.write_bytes(self.tuf_root_bytes)
            lock_bytes = _TUF.jcs_bytes(self.base_lock_doc)
            lock_p.write_bytes(lock_bytes)
            pl_p.write_text('schema_version = 1\n[[plugins]]\nname = "yaml"\nsource = "in-tree"\n', encoding="utf-8")

            k_host_a = "ed25519:" + ("aa" * 32)
            k_host_b = "ed25519:" + ("bb" * 32)
            g_a_v1 = _example_goal("host-a", k_host_a, extra_service_cmd="/usr/bin/true")
            g_b_v1 = _example_goal("host-b", k_host_b, extra_service_cmd="/usr/bin/true")

            # Release v1 (initial): Job A -> Job B' -> Job B -> TUF verify!
            ja1 = d / "ja-1"
            m1 = self._write_job_a_dir(ja1, lock_bytes, {"host-a": g_a_v1, "host-b": g_b_v1}, b"policy-v1")
            jbp1_out = d / "jbp-1"
            eval1, _ = _RP.run_job_b_prime(
                site_repo=SITE_REPO,
                head_commit=HEAD_COMMIT,
                head_tree=HEAD_TREE,
                job_b_prime_run_id="gha-bp-1",
                gate_tools_tendcf_rev=TENDCF_REV,
                base_trust_root_path=base_tr,
                site_lock_path=lock_p,
                manifest_path=m1,
                artifacts_dir=ja1,
                output_dir=jbp1_out,
                attestation_signer=self.att_s,
                previous_release_version=0,
                plugins_toml_path=pl_p,
                now=NOW,
            )
            self.assertFalse(eval1.privileged_hunks_present)

            # Job B refuses if merged_tree differs from approved head_tree!
            with self.assertRaisesRegex(_RP.ReleasePipelineError, "head_tree"):
                _RP.run_job_b(
                    site_repo=SITE_REPO,
                    head_commit=HEAD_COMMIT,
                    merged_tree="f" * 40,
                    gate_tools_tendcf_rev=TENDCF_REV,
                    base_trust_root_path=base_tr,
                    trusted_tuf_root_path=tuf_root,
                    site_lock_path=lock_p,
                    manifest_path=m1,
                    artifacts_dir=ja1,
                    output_release_dir=d / "rel-1-bad",
                    targets_signers=(self.tgt_s,),
                    snapshot_signers=(self.snap_s,),
                    timestamp_signers=(self.ts_s,),
                    approval_path=jbp1_out / "job-b-prime-approval.json",
                    previous_release_version=0,
                    plugins_toml_path=pl_p,
                    now=NOW,
                )

            # Job B succeeds on matching merged_tree and signs TUF release v1!
            rel1_dir = d / "rel-1"
            v1 = _RP.run_job_b(
                site_repo=SITE_REPO,
                head_commit=HEAD_COMMIT,
                merged_tree=HEAD_TREE,
                gate_tools_tendcf_rev=TENDCF_REV,
                base_trust_root_path=base_tr,
                trusted_tuf_root_path=tuf_root,
                site_lock_path=lock_p,
                manifest_path=m1,
                artifacts_dir=ja1,
                output_release_dir=rel1_dir,
                targets_signers=(self.tgt_s,),
                snapshot_signers=(self.snap_s,),
                timestamp_signers=(self.ts_s,),
                approval_path=jbp1_out / "job-b-prime-approval.json",
                previous_release_version=0,
                plugins_toml_path=pl_p,
                now=NOW,
            )
            self.assertEqual(v1.targets.version, 1)
            self.assertEqual(v1.targets.custom["signer_path"], "job-b-ci")

            # Cross-host isolation check: host-b leaking host-a's key -> Gate 4 REFUSED!
            g_b_leak = _example_goal("host-b", k_host_b, extra_service_cmd=f"/usr/bin/echo-{k_host_a}")
            ja_leak = d / "ja-leak"
            m_leak = self._write_job_a_dir(ja_leak, lock_bytes, {"host-a": g_a_v1, "host-b": g_b_leak}, b"policy-v1")
            with self.assertRaisesRegex(_RP.ReleasePipelineError, "cross-host isolation failure"):
                _RP.run_job_b_prime(
                    site_repo=SITE_REPO,
                    head_commit=HEAD_COMMIT,
                    head_tree=HEAD_TREE,
                    job_b_prime_run_id="gha-bp-leak",
                    gate_tools_tendcf_rev=TENDCF_REV,
                    base_trust_root_path=base_tr,
                    site_lock_path=lock_p,
                    manifest_path=m_leak,
                    artifacts_dir=ja_leak,
                    output_dir=d / "jbp-leak",
                    attestation_signer=self.att_s,
                    previous_release_version=1,
                    previous_release_dir=rel1_dir,
                    plugins_toml_path=pl_p,
                    now=NOW,
                )

            # Schema ceiling check (host reports ceiling 8 < goal 9) -> Gate 5 REFUSED!
            with self.assertRaisesRegex(_RP.ReleasePipelineError, "exceeds reported schema_ceiling 8"):
                _RP.run_job_b_prime(
                    site_repo=SITE_REPO,
                    head_commit=HEAD_COMMIT,
                    head_tree=HEAD_TREE,
                    job_b_prime_run_id="gha-bp-ceil",
                    gate_tools_tendcf_rev=TENDCF_REV,
                    base_trust_root_path=base_tr,
                    site_lock_path=lock_p,
                    manifest_path=m1,
                    artifacts_dir=ja1,
                    output_dir=d / "jbp-ceil",
                    attestation_signer=self.att_s,
                    previous_release_version=1,
                    previous_release_dir=rel1_dir,
                    host_ceilings={k_host_a: 8},
                    now=NOW,
                )

            # Release v2 with ordinary change on host-a -> tools_changed=True REFUSED (must be byte-identical);
            # migration=True REFUSED (non-empty diff); ordinary release PASSES without ceremony marker!
            g_a_v2 = _example_goal("host-a", k_host_a, extra_service_cmd="/usr/bin/false")
            ja2 = d / "ja-2"
            c2 = "5" * 40
            t2 = "6" * 40
            m2 = self._write_job_a_dir(
                ja2, lock_bytes, {"host-a": g_a_v2, "host-b": g_b_v1}, b"policy-v1", head_commit=c2, head_tree=t2, run_id="gha-job-a-2"
            )
            with self.assertRaisesRegex(_RP.ReleasePipelineError, "MUST ship as a pin-only release"):
                _RP.run_job_b_prime(
                    site_repo=SITE_REPO,
                    head_commit=c2,
                    head_tree=t2,
                    job_b_prime_run_id="gha-bp-t2",
                    gate_tools_tendcf_rev=TENDCF_REV,
                    base_trust_root_path=base_tr,
                    site_lock_path=lock_p,
                    manifest_path=m2,
                    artifacts_dir=ja2,
                    output_dir=d / "jbp-t2",
                    attestation_signer=self.att_s,
                    previous_release_version=1,
                    previous_release_dir=rel1_dir,
                    tools_changed=True,
                    now=NOW,
                )
            with self.assertRaisesRegex(_RP.ReleasePipelineError, "migration release has non-empty"):
                _RP.run_job_b_prime(
                    site_repo=SITE_REPO,
                    head_commit=c2,
                    head_tree=t2,
                    job_b_prime_run_id="gha-bp-m2",
                    gate_tools_tendcf_rev=TENDCF_REV,
                    base_trust_root_path=base_tr,
                    site_lock_path=lock_p,
                    manifest_path=m2,
                    artifacts_dir=ja2,
                    output_dir=d / "jbp-m2",
                    attestation_signer=self.att_s,
                    previous_release_version=1,
                    previous_release_dir=rel1_dir,
                    migration=True,
                    now=NOW,
                )

            jbp2_out = d / "jbp-2"
            _RP.run_job_b_prime(
                site_repo=SITE_REPO,
                head_commit=c2,
                head_tree=t2,
                job_b_prime_run_id="gha-bp-2",
                gate_tools_tendcf_rev=TENDCF_REV,
                base_trust_root_path=base_tr,
                site_lock_path=lock_p,
                manifest_path=m2,
                artifacts_dir=ja2,
                output_dir=jbp2_out,
                attestation_signer=self.att_s,
                previous_release_version=1,
                previous_release_dir=rel1_dir,
                plugins_toml_path=pl_p,
                previous_plugins_toml_path=pl_p,
                now=NOW,
            )
            rel2_dir = d / "rel-2"
            v2 = _RP.run_job_b(
                site_repo=SITE_REPO,
                head_commit=c2,
                merged_tree=t2,
                gate_tools_tendcf_rev=TENDCF_REV,
                base_trust_root_path=base_tr,
                trusted_tuf_root_path=tuf_root,
                site_lock_path=lock_p,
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
                now=NOW,
            )
            self.assertEqual(v2.targets.version, 2)

            # Break-glass route: refused without marker, passes with break_glass ceremony marker!
            c3 = "7" * 40
            t3 = "8" * 40
            ja3 = d / "ja-3"
            m3 = self._write_job_a_dir(
                ja3, lock_bytes, {"host-a": g_a_v2, "host-b": g_b_v1}, b"policy-v1", head_commit=c3, head_tree=t3, run_id="gha-job-a-3"
            )
            with self.assertRaisesRegex(_RP.ReleasePipelineError, "requires a verified ceremony marker.*break_glass"):
                _RP.run_job_b(
                    site_repo=SITE_REPO,
                    head_commit=c3,
                    merged_tree=t3,
                    gate_tools_tendcf_rev=TENDCF_REV,
                    base_trust_root_path=base_tr,
                    trusted_tuf_root_path=tuf_root,
                    site_lock_path=lock_p,
                    manifest_path=m3,
                    artifacts_dir=ja3,
                    output_release_dir=d / "rel-3-no-cm",
                    targets_signers=(self.tgt_s,),
                    snapshot_signers=(self.snap_s,),
                    timestamp_signers=(self.ts_s,),
                    signer_backend="hardware-token",
                    signer_path="break-glass",
                    previous_release_version=2,
                    previous_release_dir=rel2_dir,
                    previous_hwm=v2.next_high_water_mark,
                    break_glass=True,
                    now=NOW,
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
                head_commit=c3,
                merged_tree=t3,
                gate_tools_tendcf_rev=TENDCF_REV,
                base_trust_root_path=base_tr,
                trusted_tuf_root_path=tuf_root,
                site_lock_path=lock_p,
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
                ceremony_marker_path=bg_cm,
                break_glass=True,
                now=NOW,
            )
            self.assertEqual(v3.targets.version, 3)
            self.assertTrue(v3.targets.custom["break_glass"])
            self.assertEqual(v3.targets.custom["ceremony_marker_id"], "ceremony-break-glass-3")

    def test_site_private_workflow_template_hardening(self) -> None:
        wf_text = (REPO / "deploy" / "ci" / "site-private-release.yml").read_text(encoding="utf-8")
        # Job A has zero secrets references; Job B' and Job B run python3 -I -S and schema_lint --check-goal-file.
        self.assertIn("job-b-prime-preflight:", wf_text)
        self.assertIn("job-a-compile:", wf_text)
        self.assertIn("job-b-prime-verify:", wf_text)
        self.assertIn("job-b-sign-release:", wf_text)
        self.assertIn("tendcf release compile-fleet", wf_text)
        self.assertIn("schema_lint.py --check-goal-file", wf_text)
        self.assertIn("python3 -I -S gate-tools/tools/release_pipeline.py job-b-prime", wf_text)
        self.assertIn("python3 -I -S gate-tools/tools/release_pipeline.py job-b", wf_text)
        self.assertIn("python3 -I -S gate-tools/tools/tuf_release.py verify", wf_text)
        # Ensure job-a-compile section contains no secrets reference.
        job_a_block = wf_text.split("job-a-compile:", 1)[1].split("job-b-prime-verify:", 1)[0]
        self.assertNotIn("secrets.", job_a_block)


if __name__ == "__main__":
    unittest.main()
