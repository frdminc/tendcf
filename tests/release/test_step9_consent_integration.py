"""Pure-stdlib isolated tests (`python3 -I -S -W error`) for Step 9 consent integration in tools/tendcf_validate.py."""

from __future__ import annotations

import datetime
import hashlib
import importlib.util
import io
import json
import os
import shutil
import subprocess
import sys
import tarfile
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


_SIGNER = _load_mod("_s9_ed_signer", REPO / "tests" / "approval" / "_ed25519_test_signer.py")
_TUF = _load_mod("_s9_tuf", REPO / "tools" / "tuf_release.py")
_AE = _load_mod("_s9_ae", REPO / "tools" / "approval_enforce.py")
_DV = _load_mod("_s9_dv", REPO / "tools" / "tendcf_validate.py")

NOW = datetime.datetime(2026, 12, 1, 3, 0, 0, tzinfo=datetime.timezone.utc)
HOST_KEY = "ed25519:" + "a" * 64


def _mk_keypair(seed_byte: int):
    seed = bytes([seed_byte] * 32)
    pub = _SIGNER.public_key_from_seed(seed)
    kid = "ed25519:" + pub.hex()
    return seed, kid


def _mk_tuf_signer(seed_byte: int):
    seed, kid = _mk_keypair(seed_byte)
    return _TUF.CallbackSigner(kid, lambda msg, s=seed: _SIGNER.sign(s, msg)), kid


def _sign_approval_record(seed: bytes, record: dict) -> bytes:
    unsigned = dict(record)
    unsigned.pop("signature", None)
    payload = _AE.signing_payload_bytes({**unsigned, "signature": "ed25519-sig:" + "0" * 128})
    sig_hex = _SIGNER.sign(seed, payload).hex()
    signed = {**unsigned, "signature": f"ed25519-sig:{sig_hex}"}
    return _AE.jcs_dumps(signed)


def _policy_tar(marker: bytes = b"bundle agent tendcf_services {}\n") -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.USTAR_FORMAT) as tf:
        fi = tarfile.TarInfo(name="policy/tendcf_services.cf")
        fi.type = tarfile.REGTYPE
        fi.mode = 0o644
        fi.uid = 0
        fi.gid = 0
        fi.mtime = 0
        fi.size = len(marker)
        tf.addfile(fi, io.BytesIO(marker))
    return buf.getvalue()


def _goal_bytes(
    *,
    policy_tar_bytes: bytes,
    service_cmd: list[str],
    tier: str = "consented",
    local_yes_required: bool = True,
    owner_key: str | None = None,
    advisor_key: str | None = None,
) -> bytes:
    pt_sha = "sha256:" + hashlib.sha256(policy_tar_bytes).hexdigest()
    dt_entries: dict[str, object] = {
        "agent": {
            "tendcf-agent": {
                "sha256": "sha256:" + "d" * 64,
                "state": "present",
                "version": "ops-v1.0.0",
            }
        },
        "policy-tree": {
            "tree": {
                "sha256": pt_sha,
                "state": "present",
            }
        },
        "supervisor": {
            "host": {
                "name": "systemd",
                "state": "present",
            }
        },
        "trust-policy": {
            "consent": {
                "local_yes_required": local_yes_required,
                "state": "present",
                "tier": tier,
            }
        },
    }
    adv: dict[str, dict[str, str]] = {}
    if owner_key is not None:
        adv[owner_key] = {"role": "owner", "state": "present"}
    if advisor_key is not None:
        adv[advisor_key] = {"role": "covered-signer", "state": "present"}
    if adv:
        dt_entries["advisor-key"] = adv

    doc = {
        "domains": {
            "device-trust": {
                "coverage": "comprehensive",
                "entries": dt_entries,
            },
            "supervision": {
                "coverage": "comprehensive",
                "entries": {
                    "service": {
                        "com.tendcf.demo.main": {
                            "bundle": "demo",
                            "command": service_cmd,
                            "run_as": "demo",
                            "state": "present",
                            "unit": {
                                "systemd": {
                                    "enabled": True,
                                    "restart": "on-failure",
                                    "wanted_by": "multi-user.target",
                                }
                            },
                            "working_dir": "/",
                        }
                    }
                },
            },
        },
        "host": HOST_KEY,
        "schema_version": 9,
    }
    return _TUF.jcs_bytes(doc)


def _make_tuf_keyring():
    r1, r1k = _mk_tuf_signer(11)
    r2, r2k = _mk_tuf_signer(12)
    r3, r3k = _mk_tuf_signer(13)
    ts, tsk = _mk_tuf_signer(21)
    sn, snk = _mk_tuf_signer(22)
    tg, tgk = _mk_tuf_signer(23)
    roles = {
        "root": _TUF.TufRoleSpec(keyids=(r1k, r2k, r3k), threshold=2),
        "timestamp": _TUF.TufRoleSpec(keyids=(tsk,), threshold=1),
        "snapshot": _TUF.TufRoleSpec(keyids=(snk,), threshold=1),
        "targets": _TUF.TufRoleSpec(keyids=(tgk,), threshold=1),
    }
    root_v1 = _TUF.build_root_metadata(
        version=1,
        expires=NOW + datetime.timedelta(days=365),
        roles=roles,
        signers=(r1, r2),
    )
    return {"ts": ts, "sn": sn, "tg": tg, "root_v1": root_v1}


def _cut_release(
    release_dir: Path,
    *,
    kr: dict,
    release_version: int,
    policy_tar_bytes: bytes,
    goal_bytes: bytes,
    host_id: str = "laptop1",
    now: datetime.datetime = NOW,
) -> Path:
    targets_dir = release_dir / "targets"
    targets_dir.mkdir(parents=True, exist_ok=True)
    _TUF.atomic_write_bytes(release_dir / "root.json", kr["root_v1"], mode=0o644)
    _TUF.atomic_write_bytes(targets_dir / "policy-tree.tar", policy_tar_bytes, mode=0o644)
    _TUF.atomic_write_bytes(targets_dir / f"{host_id}.goal.json", goal_bytes, mode=0o644)
    custom = {
        "release_number": release_version,
        "site_repo": "https://github.com/example/tendcf-private-home",
        "site_private_commit": "1" * 40,
        "site_private_tree": "2" * 40,
        "site_lock_sha256": "sha256:" + "3" * 64,
        "tendcf_rev": "4" * 40,
        "tendcf_tree": "5" * 40,
        "gate_tools_tendcf_rev": "4" * 40,
        "plugin_set": {
            "in_tree": [],
            "out_of_tree": [],
            "canonical_digest": "sha256:" + "6" * 64,
        },
        "signer_backend": "ci-env-secret",
        "signer_path": "job-b-ci",
        "break_glass": False,
        "job_a_run_id": f"gha-run-{release_version}",
        "job_b_prime_run_id": f"gha-bp-{release_version}",
        "ceremony_marker_id": None,
    }
    target_digests = {
        "targets/policy-tree.tar": (len(policy_tar_bytes), _TUF.sha256_hex(policy_tar_bytes)),
        f"targets/{host_id}.goal.json": (len(goal_bytes), _TUF.sha256_hex(goal_bytes)),
    }
    _TUF.build_and_sign_tuf_release(
        trusted_root_bytes=kr["root_v1"],
        release_dir=release_dir,
        target_digests=target_digests,
        custom=custom,
        release_version=release_version,
        targets_signers=(kr["tg"],),
        snapshot_signers=(kr["sn"],),
        timestamp_signers=(kr["ts"],),
        now=now,
    )
    return release_dir


class TestStep9ConsentIntegration(unittest.TestCase):
    def setUp(self) -> None:
        self.td = Path(tempfile.mkdtemp(prefix="tendcf-step9-"))
        self.addCleanup(lambda: shutil.rmtree(self.td, ignore_errors=True))
        self.kr = _make_tuf_keyring()
        self.owner_seed, self.owner_key = _mk_keypair(51)
        self.other_seed, self.other_key = _mk_keypair(52)
        self.advisor_seed, self.advisor_key = _mk_keypair(53)
        self.pt = _policy_tar()

    def _init_consented_device(self, name: str = "state") -> Path:
        st = self.td / name
        _DV.init_device_state(
            st,
            bootstrap_root_bytes=self.kr["root_v1"],
            host_id="laptop1",
            host_key=HOST_KEY,
            expected_supervisor="systemd",
            bootstrap_owner_keys=(self.owner_key,),
            now=NOW,
        )
        return st

    def test_first_adoption_propose_accept_reject_replay_and_run(self) -> None:
        st = self._init_consented_device()
        proj_out = self.td / "host_specific.json"
        pol_link = self.td / "policy-active"
        g1 = _goal_bytes(
            policy_tar_bytes=self.pt,
            service_cmd=["/usr/bin/demo", "--v1"],
            owner_key=self.owner_key,
        )
        r1 = _cut_release(self.td / "rel1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)

        # Step 6 push-only apply MUST still refuse consented release.
        with self.assertRaises(_DV.DeviceValidateError) as cm_push:
            _DV.verify_and_apply_release(st, release_source=r1, projection_out=proj_out, now=NOW)
        self.assertEqual(cm_push.exception.code, "consent_required")
        self.assertFalse(proj_out.exists())

        # Step 9 propose verifies TUF + goal, issues single-use nonce, mutates NO active state.
        prop1 = _DV.propose_release(st, release_source=r1, now=NOW)
        self.assertEqual(prop1["status"], "proposed")
        self.assertTrue(prop1["is_first_adoption"])
        self.assertEqual(prop1["ceremony_class"], "baseline")
        self.assertFalse((st / "current").exists())
        self.assertFalse((st / "hwm.json").exists())
        self.assertFalse(proj_out.exists())

        # Unauthorized signer fails closed without touching disk.
        bad_rec = _sign_approval_record(
            self.other_seed,
            {
                "schema_version": 9,
                "record_kind": "per-change",
                "host": HOST_KEY,
                "signer": self.other_key,
                "sig_alg": "ed25519",
                "proposed_sha256": prop1["proposed_sha256"],
                "nonce": prop1["nonce"],
                "approval_seq": 1,
                "briefing_sha256": prop1["briefing_sha256"],
                "verdict": "accept",
                "ceremony_class": "baseline",
            },
        )
        with self.assertRaises(_DV.DeviceValidateError) as cm_unauth:
            _DV.accept_release(st, release_source=r1, record_bytes=bad_rec, projection_out=proj_out, now=NOW)
        self.assertEqual(cm_unauth.exception.code, "signer_not_owner")
        self.assertFalse((st / "current").exists())

        # Authorized bootstrap owner accepts first adoption -> activates v1 atomically.
        good_rec1 = _sign_approval_record(
            self.owner_seed,
            {
                "schema_version": 9,
                "record_kind": "per-change",
                "host": HOST_KEY,
                "signer": self.owner_key,
                "sig_alg": "ed25519",
                "proposed_sha256": prop1["proposed_sha256"],
                "nonce": prop1["nonce"],
                "approval_seq": 1,
                "briefing_sha256": prop1["briefing_sha256"],
                "verdict": "accept",
                "ceremony_class": "baseline",
            },
        )
        acc1 = _DV.accept_release(
            st,
            release_source=r1,
            record_bytes=good_rec1,
            projection_out=proj_out,
            policy_symlink=pol_link,
            now=NOW,
        )
        self.assertEqual(acc1["status"], "applied")
        self.assertEqual(acc1["decision"], "applied")
        self.assertEqual(acc1["approval_seq"], 1)
        self.assertTrue(proj_out.exists())
        self.assertTrue(pol_link.is_symlink())
        self.assertIn("--v1", proj_out.read_text(encoding="utf-8"))

        # Status & run succeed with full approval parity.
        st_rep = _DV.get_device_status(st)
        self.assertTrue(st_rep["integrity_verified"])
        self.assertTrue(st_rep["approval_store"]["provisioned"])
        self.assertEqual(st_rep["approval_store"]["applied_baseline_sha256"], prop1["proposed_sha256"])
        rc_run, run_rep = _DV.run_converge(
            st,
            projection_out=proj_out,
            command=[sys.executable, "-I", "-S", "-c", "import sys; sys.exit(0)"],
        )
        self.assertEqual(rc_run, 0)
        self.assertEqual(run_rep["status"], "ok")

        # Replay of accepted record MUST fail closed.
        with self.assertRaises(_DV.DeviceValidateError):
            _DV.accept_release(st, release_source=r1, record_bytes=good_rec1, projection_out=proj_out, now=NOW)

        # v2 update: owner rejects -> DC-2 refusal recorded, disk/current stay on v1!
        t2 = NOW + datetime.timedelta(minutes=5)
        g2 = _goal_bytes(
            policy_tar_bytes=self.pt,
            service_cmd=["/usr/bin/demo", "--v2"],
            owner_key=self.owner_key,
        )
        r2 = _cut_release(self.td / "rel2", kr=self.kr, release_version=2, policy_tar_bytes=self.pt, goal_bytes=g2, now=t2)
        prop2 = _DV.propose_release(st, release_source=r2, now=t2)
        self.assertEqual(prop2["ceremony_class"], "ordinary")
        self.assertEqual(prop2["baseline_sha256"], prop1["proposed_sha256"])

        v1_proj_bytes = proj_out.read_bytes()
        rej_rec = _sign_approval_record(
            self.owner_seed,
            {
                "schema_version": 9,
                "record_kind": "per-change",
                "host": HOST_KEY,
                "signer": self.owner_key,
                "sig_alg": "ed25519",
                "baseline_sha256": prop2["baseline_sha256"],
                "proposed_sha256": prop2["proposed_sha256"],
                "nonce": prop2["nonce"],
                "approval_seq": 2,
                "briefing_sha256": prop2["briefing_sha256"],
                "verdict": "reject",
                "refused": ["demo v2 rejected by owner"],
                "ceremony_class": "ordinary",
            },
        )
        rej_out = _DV.accept_release(st, release_source=r2, record_bytes=rej_rec, projection_out=proj_out, now=t2)
        self.assertEqual(rej_out["decision"], "rejected")
        self.assertEqual(proj_out.read_bytes(), v1_proj_bytes)
        self.assertEqual(_DV.get_device_status(st)["high_water_mark"]["targets_version"], 1)
        self.assertEqual(_DV.get_device_status(st)["approval_store"]["persisted_rejects"], 1)

        # Redelivering rejected record fails closed.
        with self.assertRaises(_DV.DeviceValidateError) as cm_dup_rej:
            _DV.accept_release(st, release_source=r2, record_bytes=rej_rec, projection_out=proj_out, now=t2)
        self.assertEqual(cm_dup_rej.exception.code, "unknown_or_consumed_nonce")

    def test_step6_operator_transition_to_step9_and_push_lockout(self) -> None:
        st = self._init_consented_device("state_op")
        proj_out = self.td / "op_host_specific.json"
        g1 = _goal_bytes(
            policy_tar_bytes=self.pt,
            service_cmd=["/usr/bin/demo", "--op"],
            tier="operator",
            local_yes_required=False,
            owner_key=self.owner_key,
        )
        r1 = _cut_release(self.td / "op1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)
        res1 = _DV.verify_and_apply_release(st, release_source=r1, projection_out=proj_out, now=NOW)
        self.assertEqual(res1["status"], "applied")

        t2 = NOW + datetime.timedelta(minutes=5)
        g2 = _goal_bytes(
            policy_tar_bytes=self.pt,
            service_cmd=["/usr/bin/demo", "--consented"],
            tier="consented",
            local_yes_required=True,
            owner_key=self.owner_key,
        )
        r2 = _cut_release(self.td / "op2", kr=self.kr, release_version=2, policy_tar_bytes=self.pt, goal_bytes=g2, now=t2)
        with self.assertRaises(_DV.DeviceValidateError) as cm:
            _DV.verify_and_apply_release(st, release_source=r2, projection_out=proj_out, now=t2)
        self.assertEqual(cm.exception.code, "consent_required")

        # Propose auto-provisions ReplayStore from verified v1 operator baseline!
        prop2 = _DV.propose_release(st, release_source=r2, now=t2)
        self.assertFalse(prop2["is_first_adoption"])
        self.assertEqual(prop2["ceremony_class"], "privileged")
        rec2 = _sign_approval_record(
            self.owner_seed,
            {
                "schema_version": 9,
                "record_kind": "per-change",
                "host": HOST_KEY,
                "signer": self.owner_key,
                "sig_alg": "ed25519",
                "baseline_sha256": prop2["baseline_sha256"],
                "proposed_sha256": prop2["proposed_sha256"],
                "nonce": prop2["nonce"],
                "approval_seq": 1,
                "briefing_sha256": prop2["briefing_sha256"],
                "verdict": "accept",
                "ceremony_class": "privileged",
            },
        )
        acc2 = _DV.accept_release(st, release_source=r2, record_bytes=rec2, projection_out=proj_out, now=t2)
        self.assertEqual(acc2["status"], "applied")
        self.assertIn("--consented", proj_out.read_text(encoding="utf-8"))

        # Once Step 9 approval store exists, push-only `apply` is locked out even for an operator release.
        t3 = t2 + datetime.timedelta(minutes=5)
        g3 = _goal_bytes(
            policy_tar_bytes=self.pt,
            service_cmd=["/usr/bin/demo", "--op3"],
            tier="operator",
            local_yes_required=False,
            owner_key=self.owner_key,
        )
        r3 = _cut_release(self.td / "op3", kr=self.kr, release_version=3, policy_tar_bytes=self.pt, goal_bytes=g3, now=t3)
        with self.assertRaises(_DV.DeviceValidateError) as cm_lock:
            _DV.verify_and_apply_release(st, release_source=r3, projection_out=proj_out, now=t3)
        self.assertEqual(cm_lock.exception.code, "consent_required")

    def test_interrupted_actuation_auto_reconcile_before_and_after_current_swap_and_ambiguous(self) -> None:
        st = self._init_consented_device("state_crash")
        proj_out = self.td / "crash_host_specific.json"
        pol_link = self.td / "crash_policy"
        g1 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v1"], owner_key=self.owner_key)
        r1 = _cut_release(self.td / "c1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)
        p1 = _DV.propose_release(st, release_source=r1, now=NOW)
        rec1 = _sign_approval_record(
            self.owner_seed,
            {
                "schema_version": 9,
                "record_kind": "per-change",
                "host": HOST_KEY,
                "signer": self.owner_key,
                "sig_alg": "ed25519",
                "proposed_sha256": p1["proposed_sha256"],
                "nonce": p1["nonce"],
                "approval_seq": 1,
                "briefing_sha256": p1["briefing_sha256"],
                "verdict": "accept",
                "ceremony_class": "baseline",
            },
        )
        _DV.accept_release(st, release_source=r1, record_bytes=rec1, projection_out=proj_out, policy_symlink=pol_link, now=NOW)

        # Case A: Interrupt BEFORE apply commits anything -> pending_actuation blocks run/propose, auto-reconcile aborts!
        t2 = NOW + datetime.timedelta(minutes=5)
        g2 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v2"], owner_key=self.owner_key)
        r2 = _cut_release(self.td / "c2", kr=self.kr, release_version=2, policy_tar_bytes=self.pt, goal_bytes=g2, now=t2)
        p2 = _DV.propose_release(st, release_source=r2, now=t2)
        rec2 = _sign_approval_record(
            self.owner_seed,
            {
                "schema_version": 9,
                "record_kind": "per-change",
                "host": HOST_KEY,
                "signer": self.owner_key,
                "sig_alg": "ed25519",
                "baseline_sha256": p2["baseline_sha256"],
                "proposed_sha256": p2["proposed_sha256"],
                "nonce": p2["nonce"],
                "approval_seq": 2,
                "briefing_sha256": p2["briefing_sha256"],
                "verdict": "accept",
                "ceremony_class": "ordinary",
            },
        )

        def boom_before_apply() -> None:
            raise RuntimeError("simulated power loss before apply")

        with self.assertRaises(RuntimeError):
            _DV.accept_release(
                st,
                release_source=r2,
                record_bytes=rec2,
                projection_out=proj_out,
                now=t2,
                before_apply_hook=boom_before_apply,
            )

        # `run` and `propose` MUST fail closed while pending_actuation is unreconciled.
        with self.assertRaises(_DV.DeviceValidateError) as cm_run:
            _DV.run_converge(st, projection_out=proj_out, command=[sys.executable, "-I", "-S", "-c", "pass"])
        self.assertEqual(cm_run.exception.code, "pending_actuation_unreconciled")
        with self.assertRaises(_DV.DeviceValidateError) as cm_prop:
            _DV.propose_release(st, release_source=r2, now=t2)
        self.assertEqual(cm_prop.exception.code, "pending_actuation_unreconciled")

        # Ambiguous state test: tamper projection_out so it diverges from baseline -> auto-reconcile MUST refuse!
        orig_v1_proj = proj_out.read_bytes()
        proj_out.write_bytes(b'{"tampered": true}')
        with self.assertRaises(_DV.DeviceValidateError) as cm_amb:
            _DV.reconcile_device_actuation(st, applied="auto", projection_out=proj_out)
        self.assertEqual(cm_amb.exception.code, "reconcile_ambiguous")
        proj_out.write_bytes(orig_v1_proj)

        # Clean baseline -> auto-reconcile aborts pending actuation; old nonce stays consumed.
        rec_a = _DV.reconcile_device_actuation(st, applied="auto", projection_out=proj_out)
        self.assertEqual(rec_a["status"], "aborted")
        self.assertFalse(rec_a["applied_on_device"])
        self.assertEqual(rec_a["observed_basis"], "verified_current_matches_baseline")

        # Case B: Fresh propose/accept interrupted AFTER `current` swap, BEFORE `projection_out` & baseline publish!
        t3 = t2 + datetime.timedelta(minutes=5)
        p3 = _DV.propose_release(st, release_source=r2, now=t3)
        rec3 = _sign_approval_record(
            self.owner_seed,
            {
                "schema_version": 9,
                "record_kind": "per-change",
                "host": HOST_KEY,
                "signer": self.owner_key,
                "sig_alg": "ed25519",
                "baseline_sha256": p3["baseline_sha256"],
                "proposed_sha256": p3["proposed_sha256"],
                "nonce": p3["nonce"],
                "approval_seq": 3,
                "briefing_sha256": p3["briefing_sha256"],
                "verdict": "accept",
                "ceremony_class": "ordinary",
            },
        )

        def boom_after_swap() -> None:
            raise RuntimeError("simulated power loss after current swap before projection_out")

        with self.assertRaises(RuntimeError):
            _DV.accept_release(
                st,
                release_source=r2,
                record_bytes=rec3,
                projection_out=proj_out,
                policy_symlink=pol_link,
                now=t3,
                after_current_swap_hook=boom_after_swap,
            )
        # Notice `projection_out` is still stale v1 while `current` is already verified v2!
        self.assertIn("--v1", proj_out.read_text(encoding="utf-8"))
        rec_b = _DV.reconcile_device_actuation(st, applied="auto", projection_out=proj_out, policy_symlink=pol_link)
        self.assertEqual(rec_b["status"], "promoted")
        self.assertTrue(rec_b["applied_on_device"])
        self.assertEqual(rec_b["observed_basis"], "verified_current_matches_proposed")
        # Reconcile converged stale `projection_out` to v2 AND promoted ReplayStore baseline!
        self.assertIn("--v2", proj_out.read_text(encoding="utf-8"))
        rc_after, _ = _DV.run_converge(st, projection_out=proj_out, command=[sys.executable, "-I", "-S", "-c", "pass"])
        self.assertEqual(rc_after, 0)

    def test_deleted_or_rolled_back_approval_store_blocks_run_and_status(self) -> None:
        st = self._init_consented_device("state_del")
        proj_out = self.td / "del_host_specific.json"
        g1 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v1"], owner_key=self.owner_key)
        r1 = _cut_release(self.td / "d1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)
        p1 = _DV.propose_release(st, release_source=r1, now=NOW)
        rec1 = _sign_approval_record(
            self.owner_seed,
            {
                "schema_version": 9,
                "record_kind": "per-change",
                "host": HOST_KEY,
                "signer": self.owner_key,
                "sig_alg": "ed25519",
                "proposed_sha256": p1["proposed_sha256"],
                "nonce": p1["nonce"],
                "approval_seq": 1,
                "briefing_sha256": p1["briefing_sha256"],
                "verdict": "accept",
                "ceremony_class": "baseline",
            },
        )
        _DV.accept_release(st, release_source=r1, record_bytes=rec1, projection_out=proj_out, now=NOW)

        # Tampering the rollback anchor fails `run`.
        anchor_file = st / "approval" / "anchor" / "anchor.json"
        saved_anchor = anchor_file.read_bytes()
        anchor_file.write_bytes(b'{"store_generation": 0, "store_sha256": "sha256:' + b"0" * 64 + b'"}')
        with self.assertRaises(_DV.DeviceValidateError):
            _DV.run_converge(st, projection_out=proj_out, command=[sys.executable, "-I", "-S", "-c", "pass"])
        anchor_file.write_bytes(saved_anchor)

        # Deleting `<state_dir>/approval/` entirely fails BOTH `status` and `run` with `consent_required`!
        shutil.rmtree(st / "approval")
        with self.assertRaises(_DV.DeviceValidateError) as cm_st:
            _DV.get_device_status(st)
        self.assertEqual(cm_st.exception.code, "consent_required")
        with self.assertRaises(_DV.DeviceValidateError) as cm_rn:
            _DV.run_converge(st, projection_out=proj_out, command=[sys.executable, "-I", "-S", "-c", "pass"])
        self.assertEqual(cm_rn.exception.code, "consent_required")

    def test_standing_enrollment_and_standing_application_via_validator(self) -> None:
        st = self._init_consented_device("state_stand")
        proj_out = self.td / "stand_host_specific.json"
        g1 = _goal_bytes(
            policy_tar_bytes=self.pt,
            service_cmd=["/usr/bin/demo", "--v1"],
            owner_key=self.owner_key,
            advisor_key=self.advisor_key,
        )
        r1 = _cut_release(self.td / "s1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)
        p1 = _DV.propose_release(st, release_source=r1, now=NOW)
        rec1 = _sign_approval_record(
            self.owner_seed,
            {
                "schema_version": 9,
                "record_kind": "per-change",
                "host": HOST_KEY,
                "signer": self.owner_key,
                "sig_alg": "ed25519",
                "proposed_sha256": p1["proposed_sha256"],
                "nonce": p1["nonce"],
                "approval_seq": 1,
                "briefing_sha256": p1["briefing_sha256"],
                "verdict": "accept",
                "ceremony_class": "baseline",
            },
        )
        _DV.accept_release(st, release_source=r1, record_bytes=rec1, projection_out=proj_out, now=NOW)

        t2 = NOW + datetime.timedelta(minutes=5)
        en = _DV.issue_enrollment_nonce_for_device(
            st,
            grant_id="advisor-ordinary",
            mode="standing-approval",
            covered_signers=[self.advisor_key],
            grant_class="ordinary",
            developer_mode=False,
            ceremony_level="ordinary",
            not_after="2027-01-01T00:00:00Z",
            now=t2,
        )
        en_rec = _sign_approval_record(
            self.owner_seed,
            {
                "schema_version": 9,
                "record_kind": "standing-enrollment",
                "host": HOST_KEY,
                "signer": self.owner_key,
                "sig_alg": "ed25519",
                "grant_id": "advisor-ordinary",
                "generation": 1,
                "grant_state": "active",
                "nonce": en["nonce"],
                "mode": "standing-approval",
                "covered_signers": [self.advisor_key],
                "class": "ordinary",
                "developer_mode": False,
                "not_after": "2027-01-01T00:00:00Z",
            },
        )
        en_out = _DV.enroll_standing_grant(st, record_bytes=en_rec, now=t2)
        self.assertEqual(en_out["status"], "accepted")

        # Advisor applies an ordinary service update using standing-application!
        t3 = t2 + datetime.timedelta(minutes=5)
        g2 = _goal_bytes(
            policy_tar_bytes=self.pt,
            service_cmd=["/usr/bin/demo", "--advisor-v2"],
            owner_key=self.owner_key,
            advisor_key=self.advisor_key,
        )
        r2 = _cut_release(self.td / "s2", kr=self.kr, release_version=2, policy_tar_bytes=self.pt, goal_bytes=g2, now=t3)
        app_rec = _sign_approval_record(
            self.advisor_seed,
            {
                "schema_version": 9,
                "record_kind": "standing-application",
                "host": HOST_KEY,
                "signer": self.advisor_key,
                "sig_alg": "ed25519",
                "grant_id": "advisor-ordinary",
                "generation": 1,
                "application_seq": 1,
                "enrollment_nonce": en["nonce"],
                "baseline_sha256": p1["proposed_sha256"],
                "proposed_sha256": _AE.canonical_sha256(json.loads(g2.decode("utf-8"))),
                "ceremony_class": "ordinary",
            },
        )
        app_out = _DV.accept_release(st, release_source=r2, record_bytes=app_rec, projection_out=proj_out, now=t3)
        self.assertEqual(app_out["status"], "applied")
        self.assertEqual(app_out["decision"], "applied")
        self.assertIn("--advisor-v2", proj_out.read_text(encoding="utf-8"))

    def test_cli_end_to_end_isolated_python(self) -> None:
        st = self.td / "cli_state"
        root_f = self.td / "root.json"
        root_f.write_bytes(self.kr["root_v1"])
        proj_out = self.td / "cli_host_specific.json"
        g1 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--cli"], owner_key=self.owner_key)
        r1 = _cut_release(self.td / "cli_rel1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)

        env = dict(os.environ)
        env["TENDCF_ALLOW_TEST_CLOCK"] = "1"
        now_s = _TUF.format_utc_timestamp(NOW)

        def run_cli(*args: str) -> dict:
            p = subprocess.run(
                [sys.executable, "-I", "-S", "-W", "error", str(REPO / "tools" / "tendcf_validate.py"), *args],
                capture_output=True,
                text=True,
                env=env,
                timeout=30,
            )
            self.assertEqual(p.returncode, 0, msg=f"args={args}\nstdout={p.stdout}\nstderr={p.stderr}")
            return json.loads(p.stdout)

        init_out = run_cli(
            "init",
            "--state-dir", str(st),
            "--bootstrap-root", str(root_f),
            "--host-id", "laptop1",
            "--host-key", HOST_KEY,
            "--expected-supervisor", "systemd",
            "--bootstrap-owner-key", self.owner_key,
            "--now", now_s,
        )
        self.assertEqual(init_out["bootstrap_owner_keys"], [self.owner_key])

        prop_out = run_cli("propose", "--state-dir", str(st), "--release-dir", str(r1), "--now", now_s)
        rec_f = self.td / "accept.json"
        rec_f.write_bytes(
            _sign_approval_record(
                self.owner_seed,
                {
                    "schema_version": 9,
                    "record_kind": "per-change",
                    "host": HOST_KEY,
                    "signer": self.owner_key,
                    "sig_alg": "ed25519",
                    "proposed_sha256": prop_out["proposed_sha256"],
                    "nonce": prop_out["nonce"],
                    "approval_seq": 1,
                    "briefing_sha256": prop_out["briefing_sha256"],
                    "verdict": "accept",
                    "ceremony_class": "baseline",
                },
            )
        )
        acc_out = run_cli(
            "accept",
            "--state-dir", str(st),
            "--release-dir", str(r1),
            "--record", str(rec_f),
            "--projection-out", str(proj_out),
            "--now", now_s,
        )
        self.assertEqual(acc_out["status"], "applied")
        status_out = run_cli("status", "--state-dir", str(st))
        self.assertTrue(status_out["approval_store"]["provisioned"])
        reconcile_out = run_cli("reconcile", "--state-dir", str(st), "--applied", "auto")
        self.assertEqual(reconcile_out["status"], "none")


if __name__ == "__main__":
    unittest.main()
