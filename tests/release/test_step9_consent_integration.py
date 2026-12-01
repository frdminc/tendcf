"""Pure-stdlib isolated tests (`python3 -I -S -W error`) for Step 9 consent integration in tools/tendcf_validate.py."""

from __future__ import annotations

import contextlib
import copy
import datetime
import errno
import fcntl
import hashlib
import importlib.util
import io
import json
import os
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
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
DEFAULT_DOMAINS = ("device-trust", "supervision")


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
    include_supervision: bool = True,
    supervision_coverage: str | None = None,
    extra_not_migrated_domains: tuple[str, ...] = (),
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

    domains: dict[str, object] = {
        "device-trust": {
            "coverage": "comprehensive",
            "entries": dt_entries,
        },
    }
    if supervision_coverage is not None:
        domains["supervision"] = {"coverage": supervision_coverage}
    elif include_supervision:
        domains["supervision"] = {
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
        }
    else:
        domains["supervision"] = {"coverage": "not-yet-migrated"}
    for nm in extra_not_migrated_domains:
        domains[nm] = {"coverage": "not-yet-migrated"}

    doc = {
        "domains": domains,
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
    extra_targets: dict[str, bytes] | None = None,
    snapshot_version: int | None = None,
    timestamp_version: int | None = None,
    reuse_targets_from: Path | None = None,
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
    if extra_targets:
        for rel_path, content in extra_targets.items():
            out_p = release_dir / rel_path
            out_p.parent.mkdir(parents=True, exist_ok=True)
            _TUF.atomic_write_bytes(out_p, content, mode=0o644)
            target_digests[rel_path] = (len(content), _TUF.sha256_hex(content))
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
    if snapshot_version is not None or timestamp_version is not None or reuse_targets_from is not None:
        # Preserve exact targets.json bytes (or clone from source) while advancing snapshot/timestamp versions!
        if reuse_targets_from is not None:
            targets_bytes = (reuse_targets_from / "targets.json").read_bytes()
            _TUF.atomic_write_bytes(release_dir / "targets.json", targets_bytes, mode=0o644)
        else:
            targets_bytes = (release_dir / "targets.json").read_bytes()
        sv = snapshot_version if snapshot_version is not None else release_version
        tv = timestamp_version if timestamp_version is not None else release_version
        snap_signed = {
            "_type": "snapshot",
            "spec_version": _TUF.TUF_SPEC_VERSION,
            "version": sv,
            "expires": _TUF.format_utc_timestamp(now + datetime.timedelta(hours=24)),
            "meta": {
                "targets.json": {
                    "version": release_version,
                    "length": len(targets_bytes),
                    "hashes": {"sha256": _TUF.sha256_hex(targets_bytes)},
                }
            },
        }
        snap_bytes = _TUF.sign_tuf_metadata("snapshot", snap_signed, (kr["sn"],))
        ts_signed = {
            "_type": "timestamp",
            "spec_version": _TUF.TUF_SPEC_VERSION,
            "version": tv,
            "expires": _TUF.format_utc_timestamp(now + datetime.timedelta(hours=6)),
            "snapshot_meta": {
                "version": sv,
                "length": len(snap_bytes),
                "hashes": {"sha256": _TUF.sha256_hex(snap_bytes)},
            },
        }
        ts_bytes = _TUF.sign_tuf_metadata("timestamp", ts_signed, (kr["ts"],))
        _TUF.atomic_write_bytes(release_dir / "snapshot.json", snap_bytes, mode=0o644)
        _TUF.atomic_write_bytes(release_dir / "timestamp.json", ts_bytes, mode=0o644)
    return release_dir


def _snapshot_tree(root: Path) -> dict[str, tuple[int, str]]:
    out: dict[str, tuple[int, str]] = {}
    if not root.exists():
        return out
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames.sort()
        for fn in sorted(filenames):
            p = Path(dirpath) / fn
            rel = str(p.relative_to(root))
            if p.is_symlink():
                out[rel] = (-1, os.readlink(os.fspath(p)))
            else:
                data = p.read_bytes()
                out[rel] = (len(data), hashlib.sha256(data).hexdigest())
    return out


class TestStep9ConsentIntegration(unittest.TestCase):
    def setUp(self) -> None:
        self.td = Path(tempfile.mkdtemp(prefix="tendcf-step9-"))
        self.addCleanup(lambda: shutil.rmtree(self.td, ignore_errors=True))
        self.kr = _make_tuf_keyring()
        self.owner_seed, self.owner_key = _mk_keypair(51)
        self.other_seed, self.other_key = _mk_keypair(52)
        self.advisor_seed, self.advisor_key = _mk_keypair(53)
        self.pt = _policy_tar()

    def _init_consented_device(
        self,
        name: str = "state",
        *,
        with_anchor: bool = True,
        bootstrap_owner_keys: tuple[str, ...] | None = None,
    ) -> tuple[Path, Path | None]:
        st = self.td / name
        anchor_path: Path | None = None
        if with_anchor:
            anc_dir = self.td / f"{name}_anchor_domain"
            anc_dir.mkdir(mode=0o700, exist_ok=True)
            os.chmod(os.fspath(anc_dir), 0o700)
            anchor_path = anc_dir / "anchor.json"
        boot = (self.owner_key,) if bootstrap_owner_keys is None else bootstrap_owner_keys
        _DV.init_device_state(
            st,
            bootstrap_root_bytes=self.kr["root_v1"],
            host_id="laptop1",
            host_key=HOST_KEY,
            expected_supervisor="systemd",
            bootstrap_owner_keys=boot,
            rollback_anchor_path=anchor_path,
            now=NOW,
        )
        return st, anchor_path

    def _adopt_v1(
        self,
        st: Path,
        *,
        rel_dir: Path,
        proj_out: Path,
        pol_link: Path | None = None,
        confirmed_domains: tuple[str, ...] = DEFAULT_DOMAINS,
        now: datetime.datetime = NOW,
    ) -> dict:
        p1 = _DV.propose_release(
            st,
            release_source=rel_dir,
            confirmed_domains=confirmed_domains,
            allow_same_fs_anchor=True,
            now=now,
        )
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
        _DV.accept_release(
            st,
            release_source=rel_dir,
            record_bytes=rec1,
            projection_out=proj_out,
            policy_symlink=pol_link,
            confirmed_domains=confirmed_domains,
            allow_same_fs_anchor=True,
            now=now,
        )
        return p1

    def test_first_adoption_scope_enumeration_confirmed_domains_reject_replay_and_run(self) -> None:
        st, _anc = self._init_consented_device()
        proj_out = self.td / "host_specific.json"
        pol_link = self.td / "policy-active"

        # H4: Compare two first-adoption goals with different managed scopes.
        g_minimal = _goal_bytes(
            policy_tar_bytes=self.pt,
            service_cmd=["/usr/bin/demo", "--v1"],
            owner_key=self.owner_key,
            include_supervision=False,
        )
        g_full = _goal_bytes(
            policy_tar_bytes=self.pt,
            service_cmd=["/usr/bin/demo", "--v1"],
            owner_key=self.owner_key,
            include_supervision=True,
        )
        r_min = _cut_release(self.td / "rel_min", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g_minimal)
        r1 = _cut_release(self.td / "rel1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g_full)

        # Step 6 push-only apply MUST still refuse consented release.
        with self.assertRaises(_DV.DeviceValidateError) as cm_push:
            _DV.verify_and_apply_release(st, release_source=r1, projection_out=proj_out, allow_same_fs_anchor=True, now=NOW)
        self.assertEqual(cm_push.exception.code, "consent_required")
        self.assertFalse(proj_out.exists())

        # Propose minimal vs full scope: briefings enumerate distinct initial_scope & produce distinct digests!
        prop_min = _DV.propose_release(st, release_source=r_min, allow_same_fs_anchor=True, now=NOW)
        self.assertEqual(prop_min["briefing"]["initial_scope"]["managed_domains"], ["device-trust"])
        self.assertEqual(prop_min["briefing"]["initial_scope"]["not_yet_migrated_domains"], ["supervision"])

        prop1 = _DV.propose_release(st, release_source=r1, allow_same_fs_anchor=True, now=NOW)
        self.assertEqual(prop1["status"], "proposed")
        self.assertTrue(prop1["is_first_adoption"])
        self.assertEqual(prop1["ceremony_class"], "baseline")
        self.assertEqual(prop1["briefing"]["initial_scope"]["managed_domains"], ["device-trust", "supervision"])
        self.assertIn("com.tendcf.demo.main", prop1["briefing"]["initial_scope"]["domains"]["supervision"]["entries"]["service"])
        self.assertNotEqual(prop_min["briefing_sha256"], prop1["briefing_sha256"])
        self.assertFalse((st / "current").exists())
        self.assertFalse((st / "hwm.json").exists())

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
        # H4: Missing confirmed_domains refuses BEFORE consuming nonce!
        with self.assertRaises(_DV.DeviceValidateError) as cm_unconf:
            _DV.accept_release(
                st, release_source=r1, record_bytes=good_rec1, projection_out=proj_out, allow_same_fs_anchor=True, now=NOW
            )
        self.assertEqual(cm_unconf.exception.code, "initial_domains_unconfirmed")

        # H4: Wrong confirmed_domains refuses BEFORE consuming nonce!
        with self.assertRaises(_DV.DeviceValidateError) as cm_mismatch:
            _DV.accept_release(
                st,
                release_source=r1,
                record_bytes=good_rec1,
                projection_out=proj_out,
                confirmed_domains=("device-trust",),
                allow_same_fs_anchor=True,
                now=NOW,
            )
        self.assertEqual(cm_mismatch.exception.code, "initial_domains_mismatch")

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
            _DV.accept_release(
                st,
                release_source=r1,
                record_bytes=bad_rec,
                projection_out=proj_out,
                confirmed_domains=DEFAULT_DOMAINS,
                allow_same_fs_anchor=True,
                now=NOW,
            )
        self.assertEqual(cm_unauth.exception.code, "signer_not_owner")

        # Exact confirmed_domains + authorized owner activates v1 atomically!
        acc1 = _DV.accept_release(
            st,
            release_source=r1,
            record_bytes=good_rec1,
            projection_out=proj_out,
            policy_symlink=pol_link,
            confirmed_domains=DEFAULT_DOMAINS,
            allow_same_fs_anchor=True,
            now=NOW,
        )
        self.assertEqual(acc1["status"], "applied")
        self.assertEqual(acc1["approval_seq"], 1)
        self.assertIn("--v1", proj_out.read_text(encoding="utf-8"))

        st_rep = _DV.get_device_status(st, allow_same_fs_anchor=True, now=NOW)
        self.assertTrue(st_rep["integrity_verified"])
        self.assertTrue(st_rep["approval_store"]["provisioned"])
        self.assertEqual(st_rep["approval_store"]["active_grants"], 0)
        rc_run, run_rep = _DV.run_converge(
            st,
            projection_out=proj_out,
            command=[sys.executable, "-I", "-S", "-c", "import sys; sys.exit(0)"],
            allow_same_fs_anchor=True, verified_policy_env_contract=True,
        )
        self.assertEqual(rc_run, 0)
        self.assertEqual(run_rep["status"], "ok")

        # Replay of accepted record fails closed.
        with self.assertRaises(_DV.DeviceValidateError):
            _DV.accept_release(
                st,
                release_source=r1,
                record_bytes=good_rec1,
                projection_out=proj_out,
                confirmed_domains=DEFAULT_DOMAINS,
                allow_same_fs_anchor=True,
                now=NOW,
            )

        # v2 update: owner rejects -> DC-2 refusal recorded, disk/current stay on v1!
        t2 = NOW + datetime.timedelta(minutes=5)
        g2 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v2"], owner_key=self.owner_key)
        r2 = _cut_release(self.td / "rel2", kr=self.kr, release_version=2, policy_tar_bytes=self.pt, goal_bytes=g2, now=t2)
        prop2 = _DV.propose_release(st, release_source=r2, allow_same_fs_anchor=True, now=t2)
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
                "refused": ["demo v2 rejected"],
                "ceremony_class": "ordinary",
            },
        )
        rej_out = _DV.accept_release(
            st, release_source=r2, record_bytes=rej_rec, projection_out=proj_out, allow_same_fs_anchor=True, now=t2
        )
        self.assertEqual(rej_out["decision"], "rejected")
        self.assertEqual(proj_out.read_bytes(), v1_proj_bytes)
        self.assertEqual(_DV.get_device_status(st, allow_same_fs_anchor=True, now=t2)["approval_store"]["persisted_rejects"], 1)

    def test_h1_store_loss_blocks_every_entry_point_and_requires_owner_recovery(self) -> None:
        # Test BOTH a consented baseline AND an operator-tier baseline that enrolled Step 9!
        st, _anc = self._init_consented_device("state_h1")
        proj_out = self.td / "h1_proj.json"
        g1 = _goal_bytes(
            policy_tar_bytes=self.pt,
            service_cmd=["/usr/bin/demo", "--op1"],
            tier="operator",
            local_yes_required=False,
            owner_key=self.owner_key,
            advisor_key=self.advisor_key,
        )
        r1 = _cut_release(self.td / "h1_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)
        _DV.verify_and_apply_release(st, release_source=r1, projection_out=proj_out, allow_same_fs_anchor=True, now=NOW)

        # Enroll a standing grant so the operator-tier device is now Step 9 consent-enrolled.
        t2 = NOW + datetime.timedelta(minutes=5)
        en = _DV.issue_enrollment_nonce_for_device(
            st,
            grant_id="g-h1",
            mode="standing-approval",
            covered_signers=[self.advisor_key],
            grant_class="ordinary",
            developer_mode=False,
            ceremony_level="ordinary",
            not_after="2027-01-01T00:00:00Z",
            allow_same_fs_anchor=True,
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
                "grant_id": "g-h1",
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
        _DV.enroll_standing_grant(st, record_bytes=en_rec, allow_same_fs_anchor=True, now=t2)
        self.assertTrue((st / "consent-enrolled.json").exists())

        # Delete the entire `<state_dir>/approval` directory!
        shutil.rmtree(st / "approval")

        # EVERY entry point MUST fail closed — including propose of CURRENT release r1 and push-only apply!
        t3 = t2 + datetime.timedelta(minutes=5)
        g2 = _goal_bytes(
            policy_tar_bytes=self.pt,
            service_cmd=["/usr/bin/demo", "--op2"],
            tier="operator",
            local_yes_required=False,
            owner_key=self.owner_key,
            advisor_key=self.advisor_key,
        )
        r2 = _cut_release(self.td / "h1_r2", kr=self.kr, release_version=2, policy_tar_bytes=self.pt, goal_bytes=g2, now=t3)

        with self.assertRaises(_DV.DeviceValidateError) as cm_apply:
            _DV.verify_and_apply_release(st, release_source=r2, projection_out=proj_out, allow_same_fs_anchor=True, now=t3)
        self.assertEqual(cm_apply.exception.code, "consent_required")

        with self.assertRaises(_DV.DeviceValidateError) as cm_prop_cur:
            _DV.propose_release(st, release_source=r1, allow_same_fs_anchor=True, now=t3)
        self.assertEqual(cm_prop_cur.exception.code, "approval_store_lost")

        with self.assertRaises(_DV.DeviceValidateError) as cm_prop_new:
            _DV.propose_release(st, release_source=r2, allow_same_fs_anchor=True, now=t3)
        self.assertEqual(cm_prop_new.exception.code, "approval_store_lost")

        with self.assertRaises(_DV.DeviceValidateError) as cm_en:
            _DV.issue_enrollment_nonce_for_device(
                st,
                grant_id="g-new",
                mode="standing-approval",
                covered_signers=[self.advisor_key],
                grant_class="ordinary",
                developer_mode=False,
                ceremony_level="ordinary",
                not_after="2027-01-01T00:00:00Z",
                allow_same_fs_anchor=True,
                now=t3,
            )
        self.assertEqual(cm_en.exception.code, "approval_store_lost")

        with self.assertRaises(_DV.DeviceValidateError) as cm_st:
            _DV.get_device_status(st, allow_same_fs_anchor=True, now=t3)
        self.assertEqual(cm_st.exception.code, "approval_store_lost")

        with self.assertRaises(_DV.DeviceValidateError) as cm_rn:
            _DV.run_converge(
                st,
                projection_out=proj_out,
                command=[sys.executable, "-I", "-S", "-c", "pass"],
                allow_same_fs_anchor=True, verified_policy_env_contract=True,
            )
        self.assertEqual(cm_rn.exception.code, "approval_store_lost")

        # Explicit owner recovery restores store with all standing grants voided!
        rn = _DV.issue_recovery_nonce_for_device(st, allow_same_fs_anchor=True, now=t3)
        bad_recov = _sign_approval_record(
            self.other_seed,
            {
                "schema_version": 9,
                "record_kind": "per-change",
                "host": HOST_KEY,
                "signer": self.other_key,
                "sig_alg": "ed25519",
                "proposed_sha256": rn["baseline_sha256"],
                "nonce": rn["nonce"],
                "approval_seq": 1,
                "briefing_sha256": rn["recovery_action_sha256"],
                "verdict": "accept",
                "ceremony_class": "baseline",
            },
        )
        with self.assertRaises(_DV.DeviceValidateError) as cm_bad_recov:
            _DV.recover_approval_store(st, record_bytes=bad_recov, allow_same_fs_anchor=True, now=t3)
        self.assertEqual(cm_bad_recov.exception.code, "signer_not_owner")

        owner_recov = _sign_approval_record(
            self.owner_seed,
            {
                "schema_version": 9,
                "record_kind": "per-change",
                "host": HOST_KEY,
                "signer": self.owner_key,
                "sig_alg": "ed25519",
                "proposed_sha256": rn["baseline_sha256"],
                "nonce": rn["nonce"],
                "approval_seq": 1,
                "briefing_sha256": rn["recovery_action_sha256"],
                "verdict": "accept",
                "ceremony_class": "baseline",
            },
        )
        recov_out = _DV.recover_approval_store(st, record_bytes=owner_recov, allow_same_fs_anchor=True, now=t3)
        self.assertEqual(recov_out["status"], "recovered")
        st_after = _DV.get_device_status(st, allow_same_fs_anchor=True, now=t3)
        self.assertEqual(st_after["approval_store"]["active_grants"], 0)
        self.assertEqual(st_after["approval_store"]["total_grants"], 0)

    def test_h2_independent_rollback_anchor_and_paired_restore_across_revocation(self) -> None:
        # 1. Unconfigured rollback anchor refuses Step 9 activation!
        st_no_anc, _ = self._init_consented_device("state_no_anc", with_anchor=False)
        g1 = _goal_bytes(
            policy_tar_bytes=self.pt,
            service_cmd=["/usr/bin/demo", "--v1"],
            owner_key=self.owner_key,
            advisor_key=self.advisor_key,
        )
        r1 = _cut_release(self.td / "h2_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)
        with self.assertRaises(_DV.DeviceValidateError) as cm_unavail:
            _DV.propose_release(st_no_anc, release_source=r1, now=NOW)
        self.assertEqual(cm_unavail.exception.code, "rollback_anchor_unavailable")

        # 2. Anchor inside state_dir is refused at init!
        with self.assertRaises(_DV.DeviceValidateError) as cm_inside:
            _DV.init_device_state(
                self.td / "state_bad_anc",
                bootstrap_root_bytes=self.kr["root_v1"],
                host_id="laptop1",
                host_key=HOST_KEY,
                bootstrap_owner_keys=(self.owner_key,),
                rollback_anchor_path=self.td / "state_bad_anc" / "approval" / "anchor.json",
                now=NOW,
            )
        self.assertEqual(cm_inside.exception.code, "rollback_anchor_invalid")

        # 3. Same-filesystem anchor WITHOUT allow_same_fs_anchor / simulation env is refused!
        st, _anc = self._init_consented_device("state_h2")
        old_sim = os.environ.pop("TENDCF_ALLOW_SIMULATED_ANCHOR", None)
        try:
            with self.assertRaises(_DV.DeviceValidateError) as cm_same:
                _DV.propose_release(st, release_source=r1, allow_same_fs_anchor=False, now=NOW)
            self.assertEqual(cm_same.exception.code, "rollback_anchor_same_domain")
        finally:
            if old_sim is not None:
                os.environ["TENDCF_ALLOW_SIMULATED_ANCHOR"] = old_sim

        # 4. Paired restore of `<state_dir>/approval` across revocation MUST fail closed!
        proj_out = self.td / "h2_proj.json"
        p1 = self._adopt_v1(st, rel_dir=r1, proj_out=proj_out)
        t2 = NOW + datetime.timedelta(minutes=5)
        en = _DV.issue_enrollment_nonce_for_device(
            st,
            grant_id="rev-test",
            mode="standing-approval",
            covered_signers=[self.advisor_key],
            grant_class="ordinary",
            developer_mode=False,
            ceremony_level="ordinary",
            not_after="2027-01-01T00:00:00Z",
            allow_same_fs_anchor=True,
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
                "grant_id": "rev-test",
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
        _DV.enroll_standing_grant(st, record_bytes=en_rec, allow_same_fs_anchor=True, now=t2)
        self.assertEqual(_DV.get_device_status(st, allow_same_fs_anchor=True, now=t2)["approval_store"]["active_grants"], 1)

        # Snapshot `<state_dir>/approval` BEFORE revocation.
        pre_rev_backup = self.td / "pre_rev_approval_backup"
        shutil.copytree(st / "approval", pre_rev_backup)

        # Revoke the grant (advancing the independent rollback anchor outside state_dir!).
        t3 = t2 + datetime.timedelta(minutes=5)
        rev_rec = _sign_approval_record(
            self.owner_seed,
            {
                "schema_version": 9,
                "record_kind": "standing-enrollment",
                "host": HOST_KEY,
                "signer": self.owner_key,
                "sig_alg": "ed25519",
                "grant_id": "rev-test",
                "generation": 2,
                "grant_state": "revoked",
            },
        )
        _DV.enroll_standing_grant(st, record_bytes=rev_rec, allow_same_fs_anchor=True, now=t3)
        self.assertEqual(_DV.get_device_status(st, allow_same_fs_anchor=True, now=t3)["approval_store"]["active_grants"], 0)

        # Restore the pre-revocation snapshot of `<state_dir>/approval` while anchor stays at post-revocation!
        shutil.rmtree(st / "approval")
        shutil.copytree(pre_rev_backup, st / "approval")
        os.chmod(os.fspath(st / "approval"), 0o700)
        os.chmod(os.fspath(st / "approval" / "replay-store"), 0o700)

        g2 = _goal_bytes(
            policy_tar_bytes=self.pt,
            service_cmd=["/usr/bin/demo", "--v2-revoked"],
            owner_key=self.owner_key,
            advisor_key=self.advisor_key,
        )
        r2 = _cut_release(self.td / "h2_r2", kr=self.kr, release_version=2, policy_tar_bytes=self.pt, goal_bytes=g2, now=t3)
        app_rec = _sign_approval_record(
            self.advisor_seed,
            {
                "schema_version": 9,
                "record_kind": "standing-application",
                "host": HOST_KEY,
                "signer": self.advisor_key,
                "sig_alg": "ed25519",
                "grant_id": "rev-test",
                "generation": 1,
                "application_seq": 1,
                "enrollment_nonce": en["nonce"],
                "baseline_sha256": p1["proposed_sha256"],
                "proposed_sha256": _AE.canonical_sha256(json.loads(g2.decode("utf-8"))),
                "ceremony_class": "ordinary",
            },
        )
        with self.assertRaises(_DV.DeviceValidateError) as cm_rb:
            _DV.accept_release(
                st, release_source=r2, record_bytes=app_rec, projection_out=proj_out, allow_same_fs_anchor=True, now=t3
            )
        self.assertIn(cm_rb.exception.code, ("store_missing_rollback", "store_rollback_detected"))

    def test_h3_briefing_digest_and_proposal_binding_with_hold_override_preserved(self) -> None:
        st, _anc = self._init_consented_device("state_h3")
        proj_out = self.td / "h3_proj.json"
        g1 = _goal_bytes(
            policy_tar_bytes=self.pt,
            service_cmd=["/usr/bin/demo", "--v1"],
            owner_key=self.owner_key,
            advisor_key=self.advisor_key,
        )
        r1 = _cut_release(self.td / "h3_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)
        p1 = self._adopt_v1(st, rel_dir=r1, proj_out=proj_out)

        # Two valid releases (v2 and v3) with IDENTICAL host goal/policy!
        t2 = NOW + datetime.timedelta(minutes=5)
        g2 = _goal_bytes(
            policy_tar_bytes=self.pt,
            service_cmd=["/usr/bin/demo", "--v2"],
            owner_key=self.owner_key,
            advisor_key=self.advisor_key,
        )
        r2 = _cut_release(self.td / "h3_r2", kr=self.kr, release_version=2, policy_tar_bytes=self.pt, goal_bytes=g2, now=t2)
        r3 = _cut_release(self.td / "h3_r3", kr=self.kr, release_version=3, policy_tar_bytes=self.pt, goal_bytes=g2, now=t2)

        prop_r2 = _DV.propose_release(st, release_source=r2, allow_same_fs_anchor=True, now=t2)
        rec_with_brief = _sign_approval_record(
            self.owner_seed,
            {
                "schema_version": 9,
                "record_kind": "per-change",
                "host": HOST_KEY,
                "signer": self.owner_key,
                "sig_alg": "ed25519",
                "baseline_sha256": prop_r2["baseline_sha256"],
                "proposed_sha256": prop_r2["proposed_sha256"],
                "nonce": prop_r2["nonce"],
                "approval_seq": 2,
                "briefing_sha256": prop_r2["briefing_sha256"],
                "verdict": "accept",
                "ceremony_class": "ordinary",
            },
        )
        rec_no_brief = _sign_approval_record(
            self.owner_seed,
            {
                "schema_version": 9,
                "record_kind": "per-change",
                "host": HOST_KEY,
                "signer": self.owner_key,
                "sig_alg": "ed25519",
                "baseline_sha256": prop_r2["baseline_sha256"],
                "proposed_sha256": prop_r2["proposed_sha256"],
                "nonce": prop_r2["nonce"],
                "approval_seq": 2,
                "verdict": "accept",
                "ceremony_class": "ordinary",
            },
        )

        # Accepting r3 with r2's signed briefing_sha256 MUST fail closed without consuming nonce!
        with self.assertRaises(_DV.DeviceValidateError) as cm_b:
            _DV.accept_release(
                st, release_source=r3, record_bytes=rec_with_brief, projection_out=proj_out, allow_same_fs_anchor=True, now=t2
            )
        self.assertEqual(cm_b.exception.code, "briefing_sha256_mismatch")

        # Accepting r3 with r2's record even when briefing_sha256 is omitted MUST fail closed via proposal binding!
        with self.assertRaises(_DV.DeviceValidateError) as cm_p:
            _DV.accept_release(
                st, release_source=r3, record_bytes=rec_no_brief, projection_out=proj_out, allow_same_fs_anchor=True, now=t2
            )
        self.assertEqual(cm_p.exception.code, "proposal_release_mismatch")

        # Nonce is STILL unconsumed and succeeds on the exact proposed release r2!
        ok_r2 = _DV.accept_release(
            st, release_source=r2, record_bytes=rec_with_brief, projection_out=proj_out, allow_same_fs_anchor=True, now=t2
        )
        self.assertEqual(ok_r2["status"], "applied")
        self.assertEqual(ok_r2["new_version"], 2)

        # Verify owner Item 18 hold-override reject is STILL preserved without a proposal nonce!
        t3 = t2 + datetime.timedelta(minutes=5)
        en = _DV.issue_enrollment_nonce_for_device(
            st,
            grant_id="hold-ov",
            mode="hold-window",
            covered_signers=[self.advisor_key],
            grant_class="ordinary",
            developer_mode=False,
            ceremony_level="ordinary",
            hold_seconds=60,
            not_after="2027-01-01T00:00:00Z",
            allow_same_fs_anchor=True,
            now=t3,
        )
        en_rec = _sign_approval_record(
            self.owner_seed,
            {
                "schema_version": 9,
                "record_kind": "standing-enrollment",
                "host": HOST_KEY,
                "signer": self.owner_key,
                "sig_alg": "ed25519",
                "grant_id": "hold-ov",
                "generation": 1,
                "grant_state": "active",
                "nonce": en["nonce"],
                "mode": "hold-window",
                "covered_signers": [self.advisor_key],
                "class": "ordinary",
                "developer_mode": False,
                "hold_seconds": 60,
                "not_after": "2027-01-01T00:00:00Z",
            },
        )
        _DV.enroll_standing_grant(st, record_bytes=en_rec, allow_same_fs_anchor=True, now=t3)
        g4 = _goal_bytes(
            policy_tar_bytes=self.pt,
            service_cmd=["/usr/bin/demo", "--v4-held"],
            owner_key=self.owner_key,
            advisor_key=self.advisor_key,
        )
        r4 = _cut_release(self.td / "h3_r4", kr=self.kr, release_version=4, policy_tar_bytes=self.pt, goal_bytes=g4, now=t3)
        g4_sha = _AE.canonical_sha256(json.loads(g4.decode("utf-8")))
        app_rec = _sign_approval_record(
            self.advisor_seed,
            {
                "schema_version": 9,
                "record_kind": "standing-application",
                "host": HOST_KEY,
                "signer": self.advisor_key,
                "sig_alg": "ed25519",
                "grant_id": "hold-ov",
                "generation": 1,
                "application_seq": 1,
                "enrollment_nonce": en["nonce"],
                "baseline_sha256": prop_r2["proposed_sha256"],
                "proposed_sha256": g4_sha,
                "ceremony_class": "ordinary",
            },
        )
        held = _DV.accept_release(
            st, release_source=r4, record_bytes=app_rec, projection_out=proj_out, allow_same_fs_anchor=True, now=t3
        )
        self.assertEqual(held["decision"], "held")

        override_rej = _sign_approval_record(
            self.owner_seed,
            {
                "schema_version": 9,
                "record_kind": "per-change",
                "host": HOST_KEY,
                "signer": self.owner_key,
                "sig_alg": "ed25519",
                "baseline_sha256": prop_r2["proposed_sha256"],
                "proposed_sha256": g4_sha,
                "nonce": "0" * 32,
                "approval_seq": 99,
                "verdict": "reject",
                "refused": ["owner cancels hold"],
                "ceremony_class": "ordinary",
            },
        )
        ov_out = _DV.accept_release(
            st, release_source=r4, record_bytes=override_rej, projection_out=proj_out, allow_same_fs_anchor=True, now=t3
        )
        self.assertEqual(ov_out["decision"], "rejected")
        self.assertEqual(ov_out["cancelled_holds"], [held["hold_id"]])

    def test_h5_and_m2_interruptions_after_hwm_gen_rename_current_swap_and_omitted_args(self) -> None:
        st, _anc = self._init_consented_device("state_crash")
        proj_out = self.td / "crash_proj.json"
        pol_link = self.td / "crash_pol"
        g1 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v1"], owner_key=self.owner_key)
        r1 = _cut_release(self.td / "c1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)
        self._adopt_v1(st, rel_dir=r1, proj_out=proj_out, pol_link=pol_link)

        # Case A: Interrupt BEFORE apply -> verify missing projection refuses on baseline branch & bad actuation_id refuses!
        t2 = NOW + datetime.timedelta(minutes=5)
        g2 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v2"], owner_key=self.owner_key)
        r2 = _cut_release(self.td / "c2", kr=self.kr, release_version=2, policy_tar_bytes=self.pt, goal_bytes=g2, now=t2)
        p2 = _DV.propose_release(st, release_source=r2, allow_same_fs_anchor=True, now=t2)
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
        with self.assertRaises(RuntimeError):
            _DV.accept_release(
                st,
                release_source=r2,
                record_bytes=rec2,
                projection_out=proj_out,
                policy_symlink=pol_link,
                allow_same_fs_anchor=True,
                now=t2,
                before_apply_hook=lambda: (_ for _ in ()).throw(RuntimeError("crash before apply")),
            )

        # M2: Wrong actuation_id refuses BEFORE any recovery writes.
        with self.assertRaises(_DV.DeviceValidateError) as cm_aid:
            _DV.reconcile_device_actuation(st, applied="auto", actuation_id="0" * 32, allow_same_fs_anchor=True)
        self.assertEqual(cm_aid.exception.code, "actuation_id_mismatch")

        # H5: Explicit --applied true contradicts baseline state -> refused!
        with self.assertRaises(_DV.DeviceValidateError) as cm_bad_t:
            _DV.reconcile_device_actuation(st, applied="true", projection_out=proj_out, allow_same_fs_anchor=True)
        self.assertEqual(cm_bad_t.exception.code, "reconcile_state_mismatch")

        # M2: Missing projection_out on baseline branch MUST fail closed (never silently accepted!).
        saved_v1_proj = proj_out.read_bytes()
        proj_out.unlink()
        with self.assertRaises(_DV.DeviceValidateError) as cm_miss:
            _DV.reconcile_device_actuation(st, applied="auto", projection_out=proj_out, allow_same_fs_anchor=True)
        self.assertEqual(cm_miss.exception.code, "reconcile_ambiguous")
        proj_out.write_bytes(saved_v1_proj)

        rec_a = _DV.reconcile_device_actuation(st, applied="auto", projection_out=proj_out, allow_same_fs_anchor=True)
        self.assertEqual(rec_a["status"], "aborted")
        self.assertFalse(rec_a["applied_on_device"])

        # Case B (H5 + M2): Interrupt right AFTER HWM advance BEFORE gen rename!
        t3 = t2 + datetime.timedelta(minutes=5)
        p3 = _DV.propose_release(st, release_source=r2, allow_same_fs_anchor=True, now=t3)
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
        with self.assertRaises(RuntimeError):
            _DV.accept_release(
                st,
                release_source=r2,
                record_bytes=rec3,
                projection_out=proj_out,
                policy_symlink=pol_link,
                allow_same_fs_anchor=True,
                now=t3,
                after_hwm_hook=lambda: (_ for _ in ()).throw(RuntimeError("power cut right after HWM")),
            )
        # HWM is v2 while current is still v1 and projection_out is still v1!
        self.assertIn("--v1", proj_out.read_text(encoding="utf-8"))
        # Explicit --applied false MUST refuse after HWM already advanced!
        with self.assertRaises(_DV.DeviceValidateError) as cm_bad_f:
            _DV.reconcile_device_actuation(st, applied="false", allow_same_fs_anchor=True)
        self.assertEqual(cm_bad_f.exception.code, "reconcile_state_mismatch")

        # Plain reconcile WITHOUT passing projection_out or policy_symlink rolls forward AND repairs promised outputs!
        rec_b = _DV.reconcile_device_actuation(st, applied="auto", allow_same_fs_anchor=True)
        self.assertEqual(rec_b["status"], "promoted")
        self.assertTrue(rec_b["applied_on_device"])
        self.assertEqual(rec_b["observed_basis"], "rolled_forward_verified_prepared_generation")
        self.assertIn("--v2", proj_out.read_text(encoding="utf-8"))

        # Case C (H5 + M2): Interrupt right AFTER gen rename BEFORE current swap!
        t4 = t3 + datetime.timedelta(minutes=5)
        g3 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v3"], owner_key=self.owner_key)
        r3 = _cut_release(self.td / "c3", kr=self.kr, release_version=3, policy_tar_bytes=self.pt, goal_bytes=g3, now=t4)
        p4 = _DV.propose_release(st, release_source=r3, allow_same_fs_anchor=True, now=t4)
        rec4 = _sign_approval_record(
            self.owner_seed,
            {
                "schema_version": 9,
                "record_kind": "per-change",
                "host": HOST_KEY,
                "signer": self.owner_key,
                "sig_alg": "ed25519",
                "baseline_sha256": p4["baseline_sha256"],
                "proposed_sha256": p4["proposed_sha256"],
                "nonce": p4["nonce"],
                "approval_seq": 4,
                "briefing_sha256": p4["briefing_sha256"],
                "verdict": "accept",
                "ceremony_class": "ordinary",
            },
        )
        with self.assertRaises(RuntimeError):
            _DV.accept_release(
                st,
                release_source=r3,
                record_bytes=rec4,
                projection_out=proj_out,
                policy_symlink=pol_link,
                allow_same_fs_anchor=True,
                now=t4,
                after_gen_rename_hook=lambda: (_ for _ in ()).throw(RuntimeError("power cut after gen rename")),
            )
        rec_c = _DV.reconcile_device_actuation(st, applied="auto", allow_same_fs_anchor=True)
        self.assertEqual(rec_c["status"], "promoted")
        self.assertEqual(rec_c["observed_basis"], "rolled_forward_verified_prepared_generation")
        self.assertIn("--v3", proj_out.read_text(encoding="utf-8"))

        # Case D (M2): Interrupt right AFTER current swap BEFORE projection_out write, reconciled WITHOUT output args!
        t5 = t4 + datetime.timedelta(minutes=5)
        g4 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v4"], owner_key=self.owner_key)
        r4 = _cut_release(self.td / "c4", kr=self.kr, release_version=4, policy_tar_bytes=self.pt, goal_bytes=g4, now=t5)
        p5 = _DV.propose_release(st, release_source=r4, allow_same_fs_anchor=True, now=t5)
        rec5 = _sign_approval_record(
            self.owner_seed,
            {
                "schema_version": 9,
                "record_kind": "per-change",
                "host": HOST_KEY,
                "signer": self.owner_key,
                "sig_alg": "ed25519",
                "baseline_sha256": p5["baseline_sha256"],
                "proposed_sha256": p5["proposed_sha256"],
                "nonce": p5["nonce"],
                "approval_seq": 5,
                "briefing_sha256": p5["briefing_sha256"],
                "verdict": "accept",
                "ceremony_class": "ordinary",
            },
        )
        with self.assertRaises(RuntimeError):
            _DV.accept_release(
                st,
                release_source=r4,
                record_bytes=rec5,
                projection_out=proj_out,
                policy_symlink=pol_link,
                allow_same_fs_anchor=True,
                now=t5,
                after_current_swap_hook=lambda: (_ for _ in ()).throw(RuntimeError("power cut after current swap")),
            )
        self.assertIn("--v3", proj_out.read_text(encoding="utf-8"))
        # Plain reconcile with NO projection_out/policy_symlink args MUST still repair promised outputs!
        rec_d = _DV.reconcile_device_actuation(st, applied="auto", allow_same_fs_anchor=True)
        self.assertEqual(rec_d["status"], "promoted")
        self.assertIn("--v4", proj_out.read_text(encoding="utf-8"))

    def test_h6_ownerless_legacy_baseline_and_bootstrapless_device_never_locked(self) -> None:
        # 1. Fresh device initialized WITHOUT bootstrap_owner_keys -> propose refuses without provisioning!
        st_no_boot, _ = self._init_consented_device("state_no_boot", bootstrap_owner_keys=())
        g_cons = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v1"], owner_key=self.owner_key)
        r_cons = _cut_release(self.td / "h6_cons", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g_cons)
        with self.assertRaises(_DV.DeviceValidateError) as cm_nb:
            _DV.propose_release(st_no_boot, release_source=r_cons, allow_same_fs_anchor=True, now=NOW)
        self.assertEqual(cm_nb.exception.code, "missing_bootstrap_authority")
        self.assertFalse((st_no_boot / "approval").exists())
        self.assertFalse((st_no_boot / "consent-enrolled.json").exists())

        # 2. Ownerless Step 6 operator baseline (no advisor-key owner):
        st_op, _ = self._init_consented_device("state_ownerless")
        proj_out = self.td / "h6_proj.json"
        g_op1 = _goal_bytes(
            policy_tar_bytes=self.pt,
            service_cmd=["/usr/bin/demo", "--op1"],
            tier="operator",
            local_yes_required=False,
            owner_key=None,
        )
        r_op1 = _cut_release(self.td / "h6_op1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g_op1)
        _DV.verify_and_apply_release(st_op, release_source=r_op1, projection_out=proj_out, allow_same_fs_anchor=True, now=NOW)

        # No-change proposal is side-effect free (does NOT provision store!).
        no_chg = _DV.propose_release(st_op, release_source=r_op1, allow_same_fs_anchor=True, now=NOW)
        self.assertEqual(no_chg["status"], "already_applied")
        self.assertFalse((st_op / "approval").exists())
        self.assertFalse((st_op / "consent-enrolled.json").exists())

        # Ordinary propose of a new release refuses BEFORE provisioning (leaving push apply unblocked!).
        t2 = NOW + datetime.timedelta(minutes=5)
        g_op2 = _goal_bytes(
            policy_tar_bytes=self.pt,
            service_cmd=["/usr/bin/demo", "--op2"],
            tier="consented",
            local_yes_required=True,
            owner_key=self.owner_key,
        )
        r_op2 = _cut_release(self.td / "h6_op2", kr=self.kr, release_version=2, policy_tar_bytes=self.pt, goal_bytes=g_op2, now=t2)
        with self.assertRaises(_DV.DeviceValidateError) as cm_ol:
            _DV.propose_release(st_op, release_source=r_op2, allow_same_fs_anchor=True, now=t2)
        self.assertEqual(cm_ol.exception.code, "ownerless_baseline")
        self.assertFalse((st_op / "approval").exists())
        self.assertFalse((st_op / "consent-enrolled.json").exists())

        # Explicit authenticated transition via is_readoption=True with bootstrap owner succeeds!
        p_trans = _DV.propose_release(st_op, release_source=r_op2, is_readoption=True, allow_same_fs_anchor=True, now=t2)
        self.assertEqual(p_trans["ceremony_class"], "baseline")
        rec_trans = _sign_approval_record(
            self.owner_seed,
            {
                "schema_version": 9,
                "record_kind": "per-change",
                "host": HOST_KEY,
                "signer": self.owner_key,
                "sig_alg": "ed25519",
                "baseline_sha256": p_trans["baseline_sha256"],
                "proposed_sha256": p_trans["proposed_sha256"],
                "nonce": p_trans["nonce"],
                "approval_seq": 1,
                "briefing_sha256": p_trans["briefing_sha256"],
                "verdict": "accept",
                "ceremony_class": "baseline",
            },
        )
        acc_trans = _DV.accept_release(
            st_op,
            release_source=r_op2,
            record_bytes=rec_trans,
            projection_out=proj_out,
            is_readoption=True,
            allow_same_fs_anchor=True,
            now=t2,
        )
        self.assertEqual(acc_trans["status"], "applied")
        self.assertIn("--op2", proj_out.read_text(encoding="utf-8"))

    def test_m4_fleet_only_and_metadata_refresh_without_host_change(self) -> None:
        st, _anc = self._init_consented_device("state_m4")
        proj_out = self.td / "m4_proj.json"
        g1 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v1"], owner_key=self.owner_key)
        r1 = _cut_release(self.td / "m4_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)
        self._adopt_v1(st, rel_dir=r1, proj_out=proj_out)

        # 1. Metadata-refresh release (same targets v1, newer snapshot/timestamp v2):
        t2 = NOW + datetime.timedelta(minutes=10)
        r1_ref = _cut_release(
            self.td / "m4_r1_ref",
            kr=self.kr,
            release_version=1,
            snapshot_version=2,
            timestamp_version=2,
            reuse_targets_from=r1,
            policy_tar_bytes=self.pt,
            goal_bytes=g1,
            now=t2,
        )
        p_ref = _DV.propose_release(st, release_source=r1_ref, allow_same_fs_anchor=True, now=t2)
        self.assertEqual(p_ref["status"], "metadata_refresh_only")
        ref_out = _DV.refresh_metadata_for_device(st, release_source=r1_ref, allow_same_fs_anchor=True, now=t2)
        self.assertEqual(ref_out["status"], "refreshed")
        self.assertEqual(_DV.get_device_status(st, allow_same_fs_anchor=True, now=t2)["high_water_mark"]["timestamp_version"], 2)

        # 2. Fleet-only release (targets v2 modifies only sibling host, laptop1 goal & policy identical!):
        t3 = t2 + datetime.timedelta(minutes=10)
        r2_fleet = _cut_release(
            self.td / "m4_r2_fleet",
            kr=self.kr,
            release_version=2,
            snapshot_version=3,
            timestamp_version=3,
            policy_tar_bytes=self.pt,
            goal_bytes=g1,
            extra_targets={"targets/otherhost.goal.json": b'{"other":true}'},
            now=t3,
        )
        p_fl = _DV.propose_release(st, release_source=r2_fleet, allow_same_fs_anchor=True, now=t3)
        self.assertEqual(p_fl["status"], "metadata_refresh_only")
        fl_out = _DV.refresh_metadata_for_device(st, release_source=r2_fleet, allow_same_fs_anchor=True, now=t3)
        self.assertEqual(fl_out["status"], "metadata_advanced")
        st_fl = _DV.get_device_status(st, allow_same_fs_anchor=True, now=t3)
        self.assertEqual(st_fl["high_water_mark"]["targets_version"], 2)
        self.assertTrue(st_fl["integrity_verified"])

        # 3. Release changing host content MUST refuse metadata-only refresh!
        t4 = t3 + datetime.timedelta(minutes=10)
        g_changed = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--changed"], owner_key=self.owner_key)
        r3_chg = _cut_release(
            self.td / "m4_r3_chg", kr=self.kr, release_version=3, snapshot_version=4, timestamp_version=4,
            policy_tar_bytes=self.pt, goal_bytes=g_changed, now=t4,
        )
        with self.assertRaises(_DV.DeviceValidateError) as cm_chg:
            _DV.refresh_metadata_for_device(st, release_source=r3_chg, allow_same_fs_anchor=True, now=t4)
        self.assertEqual(cm_chg.exception.code, "consent_required")

    def test_m5_status_is_strictly_non_mutating_on_damaged_store(self) -> None:
        st, anc = self._init_consented_device("state_m5")
        assert anc is not None
        proj_out = self.td / "m5_proj.json"
        g1 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v1"], owner_key=self.owner_key)
        r1 = _cut_release(self.td / "m5_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)
        self._adopt_v1(st, rel_dir=r1, proj_out=proj_out)

        # Corrupt the anchored replay-store file on disk.
        anc_doc = json.loads(anc.read_text(encoding="utf-8"))
        store_file = st / "approval" / "replay-store" / f"replay-store.v{anc_doc['store_generation']}.json"
        store_file.write_bytes(b'{"tampered": true}')

        before_state = _snapshot_tree(st)
        before_anc = _snapshot_tree(anc.parent)

        with self.assertRaises(_DV.DeviceValidateError) as cm_st:
            _DV.get_device_status(st, allow_same_fs_anchor=True, now=NOW)
        self.assertEqual(cm_st.exception.code, "store_rollback_detected")

        # M5: Zero on-disk mutations in EITHER state_dir OR anchor dir!
        self.assertEqual(_snapshot_tree(st), before_state)
        self.assertEqual(_snapshot_tree(anc.parent), before_anc)

    def test_m6_leaf_fifo_and_symlink_fail_fast_and_release_device_lock(self) -> None:
        st, anc = self._init_consented_device("state_m6")
        assert anc is not None
        proj_out = self.td / "m6_proj.json"
        g1 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v1"], owner_key=self.owner_key)
        r1 = _cut_release(self.td / "m6_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)
        self._adopt_v1(st, rel_dir=r1, proj_out=proj_out)

        anc_doc = json.loads(anc.read_text(encoding="utf-8"))
        store_file = st / "approval" / "replay-store" / f"replay-store.v{anc_doc['store_generation']}.json"
        saved_store = store_file.read_bytes()
        saved_anc = anc.read_bytes()

        # 1. Symlink at version file -> status fails fast and releases device lock!
        decoy = self.td / "decoy.json"
        decoy.write_bytes(saved_store)
        store_file.unlink()
        os.symlink(os.fspath(decoy), os.fspath(store_file))
        with self.assertRaises(_DV.DeviceValidateError):
            _DV.get_device_status(st, allow_same_fs_anchor=True, now=NOW)
        with _DV._acquire_state_lock(st, nonblocking=True) as got_lock:
            self.assertTrue(got_lock)
        store_file.unlink()
        store_file.write_bytes(saved_store)

        # 2. FIFO at anchor -> status & propose fail immediately without hanging and release device lock!
        anc.unlink()
        os.mkfifo(os.fspath(anc), 0o600)
        with self.assertRaises(_DV.DeviceValidateError) as cm_fifo_anc:
            _DV.get_device_status(st, allow_same_fs_anchor=True, now=NOW)
        self.assertEqual(cm_fifo_anc.exception.code, "anchor_corrupt")
        with _DV._acquire_state_lock(st, nonblocking=True) as got_lock2:
            self.assertTrue(got_lock2)
        anc.unlink()
        anc.write_bytes(saved_anc)
        os.chmod(os.fspath(anc), 0o600)

        # 3. FIFO at replay-store.lock -> mutation path fails immediately without hanging and releases device lock!
        rs_lock = st / "approval" / "replay-store" / "replay-store.lock"
        if rs_lock.exists():
            rs_lock.unlink()
        os.mkfifo(os.fspath(rs_lock), 0o600)
        with self.assertRaises(_DV.DeviceValidateError) as cm_fifo_lock:
            _DV.propose_release(st, release_source=r1, allow_same_fs_anchor=True, now=NOW)
        self.assertEqual(cm_fifo_lock.exception.code, "store_lock_unsafe")
        with _DV._acquire_state_lock(st, nonblocking=True) as got_lock3:
            self.assertTrue(got_lock3)

    def test_m3_and_l1_hold_window_full_cli_lifecycle_and_active_grants_count(self) -> None:
        st = self.td / "cli_state"
        anc_dir = self.td / "cli_anchor_domain"
        anc_dir.mkdir(mode=0o700)
        anc_file = anc_dir / "anchor.json"
        root_f = self.td / "root.json"
        root_f.write_bytes(self.kr["root_v1"])
        proj_out = self.td / "cli_host_specific.json"

        g1 = _goal_bytes(
            policy_tar_bytes=self.pt,
            service_cmd=["/usr/bin/demo", "--cli-v1"],
            owner_key=self.owner_key,
            advisor_key=self.advisor_key,
        )
        r1 = _cut_release(self.td / "cli_rel1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)

        env = dict(os.environ)
        env["TENDCF_ALLOW_TEST_CLOCK"] = "1"
        env["TENDCF_ALLOW_SIMULATED_ANCHOR"] = "1"
        now_s = _TUF.format_utc_timestamp(NOW)

        def run_cli(*args: str, expect_ok: bool = True) -> tuple[int, dict]:
            p = subprocess.run(
                [sys.executable, "-I", "-S", "-W", "error", str(REPO / "tools" / "tendcf_validate.py"), *args],
                capture_output=True,
                text=True,
                env=env,
                timeout=30,
            )
            if expect_ok:
                self.assertEqual(p.returncode, 0, msg=f"args={args}\nstdout={p.stdout}\nstderr={p.stderr}")
                self.assertEqual(p.stderr, "", msg=f"unexpected stderr on success for args={args}: {p.stderr!r}")
                return p.returncode, json.loads(p.stdout)
            self.assertNotEqual(p.returncode, 0, msg=f"expected failure for args={args}\nstdout={p.stdout}")
            return p.returncode, json.loads(p.stderr)

        _, init_out = run_cli(
            "init",
            "--state-dir", str(st),
            "--bootstrap-root", str(root_f),
            "--host-id", "laptop1",
            "--host-key", HOST_KEY,
            "--expected-supervisor", "systemd",
            "--bootstrap-owner-key", self.owner_key,
            "--rollback-anchor", str(anc_file),
            "--now", now_s,
        )
        self.assertEqual(init_out["rollback_anchor_path"], str(anc_file.resolve()))

        _, prop_out = run_cli(
            "propose", "--state-dir", str(st), "--release-dir", str(r1),
            "--confirmed-domain", "device-trust", "--confirmed-domain", "supervision", "--now", now_s,
        )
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
        _, acc_out = run_cli(
            "accept", "--state-dir", str(st), "--release-dir", str(r1), "--record", str(rec_f),
            "--projection-out", str(proj_out),
            "--confirmed-domain", "device-trust", "--confirmed-domain", "supervision", "--now", now_s,
        )
        self.assertEqual(acc_out["status"], "applied")

        # L1: Before enrollment -> active_grants == 0.
        _, st0 = run_cli("status", "--state-dir", str(st), "--now", now_s)
        self.assertEqual(st0["approval_store"]["active_grants"], 0)

        # Enroll hold-window grant via CLI.
        t2 = NOW + datetime.timedelta(minutes=5)
        t2_s = _TUF.format_utc_timestamp(t2)
        _, en = run_cli(
            "enroll-nonce", "--state-dir", str(st), "--grant-id", "hw-cli", "--mode", "hold-window",
            "--covered-signer", self.advisor_key, "--grant-class", "ordinary", "--ceremony-level", "ordinary",
            "--hold-seconds", "30", "--not-after", "2027-01-01T00:00:00Z", "--now", t2_s,
        )
        en_f = self.td / "enroll_hw.json"
        en_f.write_bytes(
            _sign_approval_record(
                self.owner_seed,
                {
                    "schema_version": 9,
                    "record_kind": "standing-enrollment",
                    "host": HOST_KEY,
                    "signer": self.owner_key,
                    "sig_alg": "ed25519",
                    "grant_id": "hw-cli",
                    "generation": 1,
                    "grant_state": "active",
                    "nonce": en["nonce"],
                    "mode": "hold-window",
                    "covered_signers": [self.advisor_key],
                    "class": "ordinary",
                    "developer_mode": False,
                    "hold_seconds": 30,
                    "not_after": "2027-01-01T00:00:00Z",
                },
            )
        )
        run_cli("enroll", "--state-dir", str(st), "--record", str(en_f), "--now", t2_s)

        # L1: After enrollment -> active_grants == 1!
        _, st1 = run_cli("status", "--state-dir", str(st), "--now", t2_s)
        self.assertEqual(st1["approval_store"]["active_grants"], 1)

        # Submit standing-application -> enters pending_holds (`held`).
        t3 = t2 + datetime.timedelta(minutes=5)
        t3_s = _TUF.format_utc_timestamp(t3)
        g2 = _goal_bytes(
            policy_tar_bytes=self.pt,
            service_cmd=["/usr/bin/demo", "--cli-held-v2"],
            owner_key=self.owner_key,
            advisor_key=self.advisor_key,
        )
        r2 = _cut_release(self.td / "cli_rel2", kr=self.kr, release_version=2, policy_tar_bytes=self.pt, goal_bytes=g2, now=t3)
        app_f = self.td / "app_hw.json"
        app_f.write_bytes(
            _sign_approval_record(
                self.advisor_seed,
                {
                    "schema_version": 9,
                    "record_kind": "standing-application",
                    "host": HOST_KEY,
                    "signer": self.advisor_key,
                    "sig_alg": "ed25519",
                    "grant_id": "hw-cli",
                    "generation": 1,
                    "application_seq": 1,
                    "enrollment_nonce": en["nonce"],
                    "baseline_sha256": prop_out["proposed_sha256"],
                    "proposed_sha256": _AE.canonical_sha256(json.loads(g2.decode("utf-8"))),
                    "ceremony_class": "ordinary",
                },
            )
        )
        _, held_out = run_cli(
            "accept", "--state-dir", str(st), "--release-dir", str(r2), "--record", str(app_f),
            "--projection-out", str(proj_out), "--now", t3_s,
        )
        self.assertEqual(held_out["decision"], "held")

        # H7: hold-show renders briefing read-only WITHOUT starting the hold timer!
        _, show_out = run_cli(
            "hold-show", "--state-dir", str(st), "--release-dir", str(r2), "--now", t3_s,
        )
        self.assertEqual(show_out["status"], "hold_briefing")
        self.assertFalse(show_out["displayed"])
        brief_sha = show_out["briefing_sha256"]
        hold_id = show_out["hold_id"]

        # M3 + H7: hold-complete AFTER hold-show but BEFORE hold-confirm still fails!
        _, err_unconf = run_cli(
            "hold-complete", "--state-dir", str(st), "--release-dir", str(r2), "--projection-out", str(proj_out),
            "--now", t3_s, "--now-mono", "100.0", "--boot-epoch", "boot-1",
            expect_ok=False,
        )
        self.assertEqual(err_unconf["code"], "hold_display_unconfirmed")

        # H7: hold-confirm with mismatched briefing_sha256 refuses!
        _, err_bad_brief = run_cli(
            "hold-confirm", "--state-dir", str(st), "--release-dir", str(r2),
            "--hold-id", hold_id,
            "--briefing-sha256", "sha256:" + "0" * 64,
            "--now", t3_s, "--now-mono", "100.0", "--boot-epoch", "boot-1",
            expect_ok=False,
        )
        self.assertEqual(err_bad_brief["code"], "briefing_sha256_mismatch")

        # Confirm display in boot-1 at mono=100.0 with exact hold_id + briefing_sha256 from hold-show.
        _, conf1 = run_cli(
            "hold-confirm", "--state-dir", str(st), "--release-dir", str(r2),
            "--hold-id", hold_id,
            "--briefing-sha256", brief_sha,
            "--now", t3_s, "--now-mono", "100.0", "--boot-epoch", "boot-1",
        )
        self.assertEqual(conf1["status"], "hold_displayed")

        # Too early (elapsed 10s < 30s) fails!
        _, err_early = run_cli(
            "hold-complete", "--state-dir", str(st), "--release-dir", str(r2), "--projection-out", str(proj_out),
            "--now", t3_s, "--now-mono", "110.0", "--boot-epoch", "boot-1",
            expect_ok=False,
        )
        self.assertEqual(err_early["code"], "hold_window_not_elapsed")

        # Reboot resets display state (`boot-2`), requiring re-display!
        _, err_reboot = run_cli(
            "hold-complete", "--state-dir", str(st), "--release-dir", str(r2), "--projection-out", str(proj_out),
            "--now", t3_s, "--now-mono", "200.0", "--boot-epoch", "boot-2",
            expect_ok=False,
        )
        self.assertEqual(err_reboot["code"], "monotonic_boot_epoch_mismatch")

        # Re-confirm display in boot-2 at mono=50.0, then complete after 35s (mono=85.0) -> APPLIED!
        run_cli(
            "hold-confirm", "--state-dir", str(st), "--release-dir", str(r2),
            "--hold-id", hold_id,
            "--briefing-sha256", brief_sha,
            "--now", t3_s, "--now-mono", "50.0", "--boot-epoch", "boot-2",
        )
        _, comp_out = run_cli(
            "hold-complete", "--state-dir", str(st), "--release-dir", str(r2), "--projection-out", str(proj_out),
            "--now", t3_s, "--now-mono", "85.0", "--boot-epoch", "boot-2",
        )
        self.assertEqual(comp_out["status"], "applied")
        self.assertIn("--cli-held-v2", proj_out.read_text(encoding="utf-8"))

        # Revoke grant and verify status reports active_grants == 0 and tombstoned_grants == 1 (L1!).
        t4 = t3 + datetime.timedelta(minutes=5)
        t4_s = _TUF.format_utc_timestamp(t4)
        rev_f = self.td / "rev_hw.json"
        rev_f.write_bytes(
            _sign_approval_record(
                self.owner_seed,
                {
                    "schema_version": 9,
                    "record_kind": "standing-enrollment",
                    "host": HOST_KEY,
                    "signer": self.owner_key,
                    "sig_alg": "ed25519",
                    "grant_id": "hw-cli",
                    "generation": 2,
                    "grant_state": "revoked",
                },
            )
        )
        run_cli("enroll", "--state-dir", str(st), "--record", str(rev_f), "--now", t4_s)
        _, st2 = run_cli("status", "--state-dir", str(st), "--now", t4_s)
        self.assertEqual(st2["approval_store"]["active_grants"], 0)
        self.assertEqual(st2["approval_store"]["tombstoned_grants"], 1)

    def test_r3_h1_full_state_volume_restore_detected_by_independent_anchor_witness(self) -> None:
        st, _ = self._init_consented_device("state_r3_h1", with_anchor=False, bootstrap_owner_keys=())
        proj_out = self.td / "r3_h1_proj.json"
        g1 = _goal_bytes(
            policy_tar_bytes=self.pt,
            service_cmd=["/usr/bin/demo", "--op1"],
            tier="operator",
            local_yes_required=False,
            owner_key=self.owner_key,
            advisor_key=self.advisor_key,
        )
        r1 = _cut_release(self.td / "r3_h1_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)
        _DV.verify_and_apply_release(st, release_source=r1, projection_out=proj_out, now=NOW)

        # Snapshot the ENTIRE pre-enrollment Step 6 state volume (including device-config.json, no anchor, no approval/).
        pre_enroll_vol = self.td / "r3_h1_pre_enroll_vol"
        shutil.copytree(st, pre_enroll_vol, symlinks=True)

        # Configure independent anchor & enroll Step 9!
        anc_dir = self.td / "r3_h1_indep_anchor"
        anc_dir.mkdir(mode=0o700)
        os.chmod(os.fspath(anc_dir), 0o700)
        anc_path = anc_dir / "anchor.json"
        _DV.configure_device_consent(st, rollback_anchor_path=anc_path, allow_same_fs_anchor=True)
        t2 = NOW + datetime.timedelta(minutes=5)
        en = _DV.issue_enrollment_nonce_for_device(
            st,
            grant_id="g-r3-h1",
            mode="standing-approval",
            covered_signers=[self.advisor_key],
            grant_class="ordinary",
            developer_mode=False,
            ceremony_level="ordinary",
            not_after="2027-01-01T00:00:00Z",
            allow_same_fs_anchor=True,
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
                "grant_id": "g-r3-h1",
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
        _DV.enroll_standing_grant(st, record_bytes=en_rec, allow_same_fs_anchor=True, now=t2)
        self.assertTrue(anc_path.exists())

        # Restore ENTIRE state volume from pre-enrollment snapshot (wiping consent-enrolled.json, approval/, AND device-config anchor!).
        shutil.rmtree(st)
        shutil.copytree(pre_enroll_vol, st, symlinks=True)
        os.chmod(os.fspath(st), 0o700)
        self.assertFalse((st / "approval").exists())
        self.assertFalse((st / "consent-enrolled.json").exists())

        t3 = t2 + datetime.timedelta(minutes=5)
        g2 = _goal_bytes(
            policy_tar_bytes=self.pt,
            service_cmd=["/usr/bin/demo", "--op2-bypass"],
            tier="operator",
            local_yes_required=False,
            owner_key=self.owner_key,
            advisor_key=self.advisor_key,
        )
        r2 = _cut_release(self.td / "r3_h1_r2", kr=self.kr, release_version=2, policy_tar_bytes=self.pt, goal_bytes=g2, now=t3)

        # Passing the independent anchor path catches the full state-volume rollback on apply, status, AND run!
        with self.assertRaises(_DV.DeviceValidateError) as cm_apply:
            _DV.verify_and_apply_release(
                st,
                release_source=r2,
                projection_out=proj_out,
                rollback_anchor_path=anc_path,
                allow_same_fs_anchor=True,
                now=t3,
            )
        self.assertEqual(cm_apply.exception.code, "consent_required")

        with self.assertRaises(_DV.DeviceValidateError) as cm_st:
            _DV.get_device_status(st, rollback_anchor_path=anc_path, allow_same_fs_anchor=True, now=t3)
        self.assertEqual(cm_st.exception.code, "approval_store_lost")

        with self.assertRaises(_DV.DeviceValidateError) as cm_rn:
            _DV.run_converge(
                st,
                projection_out=proj_out,
                command=[sys.executable, "-I", "-S", "-c", "pass"],
                rollback_anchor_path=anc_path,
                allow_same_fs_anchor=True, verified_policy_env_contract=True,
            )
        self.assertEqual(cm_rn.exception.code, "approval_store_lost")

    def test_r3_h2_anchored_release_binding_required_and_no_sidecar(self) -> None:
        st, anc = self._init_consented_device("state_r3_h2")
        assert anc is not None
        proj_out = self.td / "r3_h2_proj.json"
        g1 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v1"], owner_key=self.owner_key)
        r1 = _cut_release(self.td / "r3_h2_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)
        p1 = self._adopt_v1(st, rel_dir=r1, proj_out=proj_out)
        # Zero unanchored proposal-bindings sidecar!
        self.assertFalse((st / "approval" / "proposal-bindings.json").exists())

        t2 = NOW + datetime.timedelta(minutes=5)
        g2 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v2"], owner_key=self.owner_key)
        r2 = _cut_release(self.td / "r3_h2_r2", kr=self.kr, release_version=2, policy_tar_bytes=self.pt, goal_bytes=g2, now=t2)
        p2 = _DV.propose_release(st, release_source=r2, allow_same_fs_anchor=True, now=t2)
        self.assertFalse((st / "approval" / "proposal-bindings.json").exists())

        # Verify release_binding lives inside the anchored ReplayStore nonce entry!
        anc_doc = json.loads(anc.read_text(encoding="utf-8"))
        store_doc = json.loads((st / "approval" / "replay-store" / f"replay-store.v{anc_doc['store_generation']}.json").read_text(encoding="utf-8"))
        self.assertIn("release_binding", store_doc["outstanding_nonces"][p2["nonce"]])

        # Directly issue a bare nonce WITHOUT release_binding via ApprovalEnforcer -> accept_release MUST refuse BEFORE consuming!
        cfg = _DV._load_device_config(st)
        store = _DV._open_approval_store(st, cfg, create_if_missing=False, allow_same_fs_anchor=True)
        enforcer = _AE.ApprovalEnforcer(HOST_KEY, store)
        bare_nonce = enforcer.issue_per_change_nonce(
            proposed_sha256=p2["proposed_sha256"],
            ceremony_class="ordinary",
            now_utc=t2,
        )
        bare_rec = _sign_approval_record(
            self.owner_seed,
            {
                "schema_version": 9,
                "record_kind": "per-change",
                "host": HOST_KEY,
                "signer": self.owner_key,
                "sig_alg": "ed25519",
                "baseline_sha256": p1["proposed_sha256"],
                "proposed_sha256": p2["proposed_sha256"],
                "nonce": bare_nonce,
                "approval_seq": 2,
                "verdict": "accept",
                "ceremony_class": "ordinary",
            },
        )
        with self.assertRaises(_DV.DeviceValidateError) as cm_miss:
            _DV.accept_release(st, release_source=r2, record_bytes=bare_rec, projection_out=proj_out, allow_same_fs_anchor=True, now=t2)
        self.assertEqual(cm_miss.exception.code, "missing_release_binding")
        # Nonce was NOT consumed on pre-check refusal!
        snap_after = store.inspect_readonly(allow_voided=False, require_private=True)
        self.assertIn(bare_nonce, snap_after["outstanding_nonces"])

    def test_r3_h3_fleet_only_refresh_interrupted_after_hwm_and_after_gen_rename(self) -> None:
        st, _anc = self._init_consented_device("state_r3_h3")
        proj_out = self.td / "r3_h3_proj.json"
        pol_link = self.td / "r3_h3_pol"
        g1 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v1"], owner_key=self.owner_key)
        r1 = _cut_release(self.td / "r3_h3_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)
        self._adopt_v1(st, rel_dir=r1, proj_out=proj_out, pol_link=pol_link)

        # Interrupt fleet-only v2 refresh right after HWM advance!
        t2 = NOW + datetime.timedelta(minutes=5)
        r2_fleet = _cut_release(
            self.td / "r3_h3_r2",
            kr=self.kr,
            release_version=2,
            snapshot_version=2,
            timestamp_version=2,
            policy_tar_bytes=self.pt,
            goal_bytes=g1,
            extra_targets={"targets/sibling.goal.json": b'{"sibling":2}'},
            now=t2,
        )
        with self.assertRaises(RuntimeError):
            _DV.refresh_metadata_for_device(
                st,
                release_source=r2_fleet,
                projection_out=proj_out,
                policy_symlink=pol_link,
                allow_same_fs_anchor=True,
                now=t2,
                after_hwm_hook=lambda: (_ for _ in ()).throw(RuntimeError("power loss after HWM in fleet refresh")),
            )
        # Reconcile --applied auto MUST idempotently roll forward fleet-only v2 and restore status/run!
        rec2 = _DV.reconcile_device_actuation(st, applied="auto", allow_same_fs_anchor=True)
        self.assertEqual(rec2["status"], "promoted")
        self.assertEqual(rec2["observed_basis"], "rolled_forward_verified_prepared_generation")
        st2 = _DV.get_device_status(st, allow_same_fs_anchor=True, now=t2)
        self.assertEqual(st2["high_water_mark"]["targets_version"], 2)
        self.assertIsNone(st2["approval_store"]["pending_actuation_id"])
        rc2, _ = _DV.run_converge(
            st, projection_out=proj_out, command=[sys.executable, "-I", "-S", "-c", "pass"], allow_same_fs_anchor=True, verified_policy_env_contract=True
        )
        self.assertEqual(rc2, 0)

        # Interrupt fleet-only v3 refresh right after gen rename!
        t3 = t2 + datetime.timedelta(minutes=5)
        r3_fleet = _cut_release(
            self.td / "r3_h3_r3",
            kr=self.kr,
            release_version=3,
            snapshot_version=3,
            timestamp_version=3,
            policy_tar_bytes=self.pt,
            goal_bytes=g1,
            extra_targets={"targets/sibling.goal.json": b'{"sibling":3}'},
            now=t3,
        )
        with self.assertRaises(RuntimeError):
            _DV.refresh_metadata_for_device(
                st,
                release_source=r3_fleet,
                projection_out=proj_out,
                policy_symlink=pol_link,
                allow_same_fs_anchor=True,
                now=t3,
                after_gen_rename_hook=lambda: (_ for _ in ()).throw(RuntimeError("power loss after gen rename in fleet refresh")),
            )
        rec3 = _DV.reconcile_device_actuation(st, applied="auto", allow_same_fs_anchor=True)
        self.assertEqual(rec3["status"], "promoted")
        self.assertEqual(rec3["observed_basis"], "rolled_forward_verified_prepared_generation")
        st3 = _DV.get_device_status(st, allow_same_fs_anchor=True, now=t3)
        self.assertEqual(st3["high_water_mark"]["targets_version"], 3)

    def test_r3_h4_epoch_bound_recovery_in_anchor_blocks_replay_and_corrupt_anchor(self) -> None:
        st, anc = self._init_consented_device("state_r3_h4")
        assert anc is not None
        proj_out = self.td / "r3_h4_proj.json"
        g1 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v1"], owner_key=self.owner_key)
        r1 = _cut_release(self.td / "r3_h4_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)
        self._adopt_v1(st, rel_dir=r1, proj_out=proj_out)

        # Lose the approval store, take snapshot of lost-store state volume.
        shutil.rmtree(st / "approval")
        pre_recov_state = self.td / "r3_h4_pre_recov"
        shutil.copytree(st, pre_recov_state, symlinks=True)

        t2 = NOW + datetime.timedelta(minutes=5)
        rn = _DV.issue_recovery_nonce_for_device(st, allow_same_fs_anchor=True, now=t2)
        # Zero unanchored recovery-nonce sidecar on state volume!
        self.assertFalse((st / "approval" / "recovery-nonce.json").exists())
        anc_doc = json.loads(anc.read_text(encoding="utf-8"))
        self.assertEqual(anc_doc["recovery_epoch"], rn["recovery_epoch"])
        self.assertEqual(anc_doc["recovery_challenge"]["nonce"], rn["nonce"])

        action_sha = _AE.canonical_sha256(
            {
                "action": "owner_store_recovery",
                "host": HOST_KEY,
                "recovery_epoch": rn["recovery_epoch"],
                "nonce": rn["nonce"],
                "baseline_sha256": rn["baseline_sha256"],
                "hwm_sha256": rn["hwm_sha256"],
                "recovery_owners_sha256": rn["recovery_owners_sha256"],
                "target_store_dir_sha256": rn["target_store_dir_sha256"],
                "target_state_instance_sha256": rn["target_state_instance_sha256"],
            }
        )
        owner_recov = _sign_approval_record(
            self.owner_seed,
            {
                "schema_version": 9,
                "record_kind": "per-change",
                "host": HOST_KEY,
                "signer": self.owner_key,
                "sig_alg": "ed25519",
                "proposed_sha256": rn["baseline_sha256"],
                "nonce": rn["nonce"],
                "approval_seq": 1,
                "briefing_sha256": action_sha,
                "verdict": "accept",
                "ceremony_class": "baseline",
            },
        )
        recov_out = _DV.recover_approval_store(
            st, record_bytes=owner_recov, recovery_epoch=rn["recovery_epoch"], allow_same_fs_anchor=True, now=t2
        )
        self.assertEqual(recov_out["status"], "recovered")
        self.assertEqual(recov_out["recovery_epoch"], rn["recovery_epoch"] + 1)

        # Restoring pre-recovery local state and replaying the used recovery record MUST fail!
        shutil.rmtree(st)
        shutil.copytree(pre_recov_state, st, symlinks=True)
        os.chmod(os.fspath(st), 0o700)
        with self.assertRaises(_DV.DeviceValidateError) as cm_replay:
            _DV.recover_approval_store(st, record_bytes=owner_recov, allow_same_fs_anchor=True, now=t2)
        self.assertIn(cm_replay.exception.code, ("recovery_nonce_missing", "recovery_epoch_conflict"))

        # Corrupt anchor MUST refuse recover-nonce unless reestablish_anchor=True!
        anc.write_bytes(b"{corrupt-json")
        with self.assertRaises(_DV.DeviceValidateError) as cm_corrupt:
            _DV.issue_recovery_nonce_for_device(st, allow_same_fs_anchor=True, reestablish_anchor=False, now=t2)
        self.assertEqual(cm_corrupt.exception.code, "anchor_corrupt")

        rn2 = _DV.issue_recovery_nonce_for_device(
            st,
            allow_same_fs_anchor=True,
            reestablish_anchor=True,
            recovery_owner_keys=(self.owner_key,),
            now=t2,
        )
        self.assertTrue(rn2["reestablish_anchor"])
        owner_recov2 = _sign_approval_record(
            self.owner_seed,
            {
                "schema_version": 9,
                "record_kind": "per-change",
                "host": HOST_KEY,
                "signer": self.owner_key,
                "sig_alg": "ed25519",
                "proposed_sha256": rn2["baseline_sha256"],
                "nonce": rn2["nonce"],
                "approval_seq": 1,
                "briefing_sha256": rn2["recovery_action_sha256"],
                "verdict": "accept",
                "ceremony_class": "baseline",
            },
        )
        recov_out2 = _DV.recover_approval_store(
            st,
            record_bytes=owner_recov2,
            reestablish_anchor=True,
            recovery_owner_keys=(self.owner_key,),
            allow_same_fs_anchor=True,
            now=t2,
        )
        self.assertEqual(recov_out2["status"], "recovered")
        self.assertIsNotNone(recov_out2["preserved_corrupt_anchor"])

    def test_r3_h5_and_m1_nonmutating_anchor_parent_and_injected_file_anchor_safeguards(self) -> None:
        # H5: Existing 0o755 anchor parent directory MUST NEVER be chmodded on refusal!
        shared_dir = self.td / "r3_h5_shared_0755"
        shared_dir.mkdir(mode=0o755)
        os.chmod(os.fspath(shared_dir), 0o755)
        anc_in_shared = shared_dir / "anchor.json"
        st = self.td / "state_r3_h5"
        _DV.init_device_state(
            st,
            bootstrap_root_bytes=self.kr["root_v1"],
            host_id="laptop1",
            host_key=HOST_KEY,
            expected_supervisor="systemd",
            bootstrap_owner_keys=(self.owner_key,),
            rollback_anchor_path=anc_in_shared,
            now=NOW,
        )
        g1 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v1"], owner_key=self.owner_key)
        r1 = _cut_release(self.td / "r3_h5_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)

        old_sim = os.environ.pop("TENDCF_ALLOW_SIMULATED_ANCHOR", None)
        try:
            with self.assertRaises(_DV.DeviceValidateError) as cm_same:
                _DV.propose_release(st, release_source=r1, allow_same_fs_anchor=False, now=NOW)
            self.assertEqual(cm_same.exception.code, "rollback_anchor_same_domain")
            self.assertEqual(os.stat(os.fspath(shared_dir)).st_mode & 0o777, 0o755)

            with self.assertRaises(_DV.DeviceValidateError) as cm_mode:
                _DV.propose_release(st, release_source=r1, allow_same_fs_anchor=True, now=NOW)
            self.assertEqual(cm_mode.exception.code, "rollback_anchor_dir_unsafe")
            self.assertEqual(os.stat(os.fspath(shared_dir)).st_mode & 0o777, 0o755)

            # M1: Injected raw FileRollbackAnchor MUST STILL enforce same-fs AND mode safeguards!
            st_unpinned = self.td / "state_r3_h5_unpinned"
            _DV.init_device_state(
                st_unpinned,
                bootstrap_root_bytes=self.kr["root_v1"],
                host_id="laptop1",
                host_key=HOST_KEY,
                expected_supervisor="systemd",
                bootstrap_owner_keys=(self.owner_key,),
                now=NOW,
            )
            priv_dir = self.td / "r3_m1_priv_0700"
            priv_dir.mkdir(mode=0o700)
            os.chmod(os.fspath(priv_dir), 0o700)
            injected_same_fs = _AE.FileRollbackAnchor(priv_dir / "injected.json")
            with self.assertRaises(_DV.DeviceValidateError) as cm_inj_same:
                _DV.propose_release(st_unpinned, release_source=r1, rollback_anchor=injected_same_fs, allow_same_fs_anchor=False, now=NOW)
            self.assertEqual(cm_inj_same.exception.code, "rollback_anchor_same_domain")

            injected_unsafe_dir = _AE.FileRollbackAnchor(anc_in_shared)
            with self.assertRaises(_DV.DeviceValidateError) as cm_inj_dir:
                _DV.propose_release(st, release_source=r1, rollback_anchor=injected_unsafe_dir, allow_same_fs_anchor=True, now=NOW)
            self.assertEqual(cm_inj_dir.exception.code, "rollback_anchor_dir_unsafe")
            self.assertEqual(os.stat(os.fspath(shared_dir)).st_mode & 0o777, 0o755)
        finally:
            if old_sim is not None:
                os.environ["TENDCF_ALLOW_SIMULATED_ANCHOR"] = old_sim

    def test_r3_h6_and_m2_anchored_device_tx_no_sidecar_and_relative_output_across_chdir(self) -> None:
        st, anc = self._init_consented_device("state_r3_h6_m2")
        assert anc is not None
        dir_a = self.td / "cwd_a"
        dir_b = self.td / "cwd_b"
        dir_a.mkdir()
        dir_b.mkdir()

        g1 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v1"], owner_key=self.owner_key)
        r1 = _cut_release(self.td / "r3_h6_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)
        self._adopt_v1(st, rel_dir=r1, proj_out=dir_a / "rel_proj.json", pol_link=dir_a / "rel_pol")

        # M2: Pass RELATIVE projection_out / policy_symlink while CWD is dir_a, interrupt after current swap!
        t2 = NOW + datetime.timedelta(minutes=5)
        g2 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v2-rel"], owner_key=self.owner_key)
        r2 = _cut_release(self.td / "r3_h6_r2", kr=self.kr, release_version=2, policy_tar_bytes=self.pt, goal_bytes=g2, now=t2)
        p2 = _DV.propose_release(st, release_source=r2, allow_same_fs_anchor=True, now=t2)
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
        orig_cwd = os.getcwd()
        try:
            os.chdir(dir_a)
            with self.assertRaises(RuntimeError):
                _DV.accept_release(
                    st,
                    release_source=r2,
                    record_bytes=rec2,
                    projection_out=Path("rel_proj.json"),
                    policy_symlink=Path("rel_pol"),
                    allow_same_fs_anchor=True,
                    now=t2,
                    after_current_swap_hook=lambda: (_ for _ in ()).throw(RuntimeError("cut after current swap")),
                )
            # Zero unanchored actuation-journal.json sidecar!
            self.assertFalse((st / "approval" / "actuation-journal.json").exists())

            # Switch to a DIFFERENT directory dir_b before reconcile without output args!
            os.chdir(dir_b)
            rec_out = _DV.reconcile_device_actuation(st, applied="auto", allow_same_fs_anchor=True)
            self.assertEqual(rec_out["status"], "promoted")
        finally:
            os.chdir(orig_cwd)

        # Original absolute target in dir_a was repaired; dir_b was untouched!
        self.assertIn("--v2-rel", (dir_a / "rel_proj.json").read_text(encoding="utf-8"))
        self.assertFalse((dir_b / "rel_proj.json").exists())

        # H6: Missing device_tx on pending_actuation MUST refuse applied reconciliation (`reconcile_ambiguous`)!
        t3 = t2 + datetime.timedelta(minutes=5)
        g3 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v3-notx"], owner_key=self.owner_key)
        r3 = _cut_release(self.td / "r3_h6_r3", kr=self.kr, release_version=3, policy_tar_bytes=self.pt, goal_bytes=g3, now=t3)
        p3 = _DV.propose_release(st, release_source=r3, allow_same_fs_anchor=True, now=t3)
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
        with self.assertRaises(RuntimeError):
            _DV.accept_release(
                st,
                release_source=r3,
                record_bytes=rec3,
                projection_out=dir_a / "rel_proj.json",
                allow_same_fs_anchor=True,
                now=t3,
                after_current_swap_hook=lambda: (_ for _ in ()).throw(RuntimeError("cut after v3 swap")),
            )
        # Strip device_tx from pending_actuation and re-anchor to simulate legacy/stripped pending record.
        anc_doc = json.loads(anc.read_text(encoding="utf-8"))
        gen = anc_doc["store_generation"]
        sfile = st / "approval" / "replay-store" / f"replay-store.v{gen}.json"
        sdoc = json.loads(sfile.read_text(encoding="utf-8"))
        sdoc["pending_actuation"].pop("device_tx", None)
        new_raw = _AE.jcs_dumps(sdoc)
        sfile.write_bytes(new_raw)
        anc_doc["store_sha256"] = hashlib.sha256(new_raw).hexdigest()
        anc.write_bytes(_AE.jcs_dumps(anc_doc))
        os.chmod(os.fspath(anc), 0o600)

        with self.assertRaises(_DV.DeviceValidateError) as cm_notx:
            _DV.reconcile_device_actuation(st, applied="auto", allow_same_fs_anchor=True)
        self.assertEqual(cm_notx.exception.code, "reconcile_ambiguous")

    def test_r3_m3_configure_consent_cli_upgrades_step6_device_preserving_state(self) -> None:
        st = self.td / "state_r3_m3"
        anc_dir = self.td / "m3_anchor_domain"
        anc_dir.mkdir(mode=0o700)
        os.chmod(os.fspath(anc_dir), 0o700)
        anc_file = anc_dir / "anchor.json"
        root_f = self.td / "m3_root.json"
        root_f.write_bytes(self.kr["root_v1"])
        proj_out = self.td / "m3_proj.json"

        g_op1 = _goal_bytes(
            policy_tar_bytes=self.pt,
            service_cmd=["/usr/bin/demo", "--step6-op1"],
            tier="operator",
            local_yes_required=False,
            owner_key=None,
        )
        r1 = _cut_release(self.td / "m3_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g_op1)

        env = dict(os.environ)
        env["TENDCF_ALLOW_TEST_CLOCK"] = "1"
        env["TENDCF_ALLOW_SIMULATED_ANCHOR"] = "1"
        now_s = _TUF.format_utc_timestamp(NOW)

        def run_cli(*args: str, expect_ok: bool = True) -> dict:
            p = subprocess.run(
                [sys.executable, "-I", "-S", "-W", "error", str(REPO / "tools" / "tendcf_validate.py"), *args],
                capture_output=True,
                text=True,
                env=env,
                timeout=30,
            )
            if expect_ok:
                self.assertEqual(p.returncode, 0, msg=f"args={args}\nstdout={p.stdout}\nstderr={p.stderr}")
                return json.loads(p.stdout)
            self.assertNotEqual(p.returncode, 0, msg=f"expected failure for args={args}")
            return json.loads(p.stderr)

        # 1. Original Step 6 init (no anchor, no bootstrap owner) + Step 6 apply.
        run_cli(
            "init", "--state-dir", str(st), "--bootstrap-root", str(root_f),
            "--host-id", "laptop1", "--host-key", HOST_KEY, "--expected-supervisor", "systemd", "--now", now_s,
        )
        run_cli("apply", "--state-dir", str(st), "--release-dir", str(r1), "--projection-out", str(proj_out), "--now", now_s)
        st_before = run_cli("status", "--state-dir", str(st), "--now", now_s)

        # 2. Upgrade in-place with `configure-consent` -> preserves root, HWM, and current!
        cfg_out = run_cli(
            "configure-consent", "--state-dir", str(st),
            "--rollback-anchor", str(anc_file),
            "--bootstrap-owner-key", self.owner_key,
        )
        self.assertEqual(cfg_out["status"], "configured")
        self.assertEqual(cfg_out["rollback_anchor_path"], str(anc_file.resolve()))
        st_after_cfg = run_cli("status", "--state-dir", str(st), "--now", now_s)
        self.assertEqual(st_after_cfg["current_generation"], st_before["current_generation"])
        self.assertEqual(st_after_cfg["high_water_mark"], st_before["high_water_mark"])

        # 3. Clean transition to consented v2 via propose --is-readoption + accept --is-readoption!
        t2 = NOW + datetime.timedelta(minutes=5)
        t2_s = _TUF.format_utc_timestamp(t2)
        g_cons2 = _goal_bytes(
            policy_tar_bytes=self.pt,
            service_cmd=["/usr/bin/demo", "--step9-v2"],
            tier="consented",
            local_yes_required=True,
            owner_key=self.owner_key,
        )
        r2 = _cut_release(self.td / "m3_r2", kr=self.kr, release_version=2, policy_tar_bytes=self.pt, goal_bytes=g_cons2, now=t2)
        p2 = run_cli("propose", "--state-dir", str(st), "--release-dir", str(r2), "--is-readoption", "--now", t2_s)
        rec_f = self.td / "m3_acc2.json"
        rec_f.write_bytes(
            _sign_approval_record(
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
                    "approval_seq": 1,
                    "briefing_sha256": p2["briefing_sha256"],
                    "verdict": "accept",
                    "ceremony_class": "baseline",
                },
            )
        )
        acc2 = run_cli(
            "accept", "--state-dir", str(st), "--release-dir", str(r2),
            "--record", str(rec_f), "--projection-out", str(proj_out), "--is-readoption", "--now", t2_s,
        )
        self.assertEqual(acc2["status"], "applied")
        self.assertIn("--step9-v2", proj_out.read_text(encoding="utf-8"))

        # 4. configure-consent after enrollment refuses!
        err_after = run_cli(
            "configure-consent", "--state-dir", str(st), "--bootstrap-owner-key", self.other_key, expect_ok=False
        )
        self.assertEqual(err_after["code"], "already_enrolled")

    def test_r3_m4_store_size_cap_and_nonce_cap_fail_closed_before_mutation(self) -> None:
        st, anc = self._init_consented_device("state_r3_m4")
        assert anc is not None
        proj_out = self.td / "r3_m4_proj.json"
        g1 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v1"], owner_key=self.owner_key)
        r1 = _cut_release(self.td / "r3_m4_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)
        self._adopt_v1(st, rel_dir=r1, proj_out=proj_out)

        t2 = NOW + datetime.timedelta(minutes=5)
        g2 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v2"], owner_key=self.owner_key)
        r2 = _cut_release(self.td / "r3_m4_r2", kr=self.kr, release_version=2, policy_tar_bytes=self.pt, goal_bytes=g2, now=t2)

        anc_doc = json.loads(anc.read_text(encoding="utf-8"))
        cur_store_size = (st / "approval" / "replay-store" / f"replay-store.v{anc_doc['store_generation']}.json").stat().st_size
        before_state = _snapshot_tree(st / "approval")
        before_anc = _snapshot_tree(anc.parent)
        # Tight max_store_bytes (larger than existing store so read passes, smaller than store + new nonce so write fails!)
        # MUST fail closed BEFORE writing any version file or advancing anchor!
        with self.assertRaises(_DV.DeviceValidateError) as cm_cap:
            _DV.propose_release(
                st,
                release_source=r2,
                allow_same_fs_anchor=True,
                max_store_bytes=max(512, cur_store_size + 64),
                now=t2,
            )
        self.assertEqual(cm_cap.exception.code, "store_size_cap_exceeded")
        self.assertEqual(_snapshot_tree(st / "approval"), before_state)
        self.assertEqual(_snapshot_tree(anc.parent), before_anc)

        # Outstanding nonce count cap fails closed without mutating state!
        cfg = _DV._load_device_config(st)
        store = _DV._open_approval_store(st, cfg, create_if_missing=False, allow_same_fs_anchor=True)
        enforcer = _AE.ApprovalEnforcer(HOST_KEY, store)
        prop_sha = _AE.canonical_sha256(json.loads(g2.decode("utf-8")))
        for _ in range(_AE.MAX_OUTSTANDING_NONCES):
            enforcer.issue_per_change_nonce(proposed_sha256=prop_sha, ceremony_class="ordinary", now_utc=t2)
        before_full_state = _snapshot_tree(st / "approval")
        before_full_anc = _snapshot_tree(anc.parent)
        with self.assertRaises(_AE.EnforcementError) as cm_ncap:
            enforcer.issue_per_change_nonce(proposed_sha256=prop_sha, ceremony_class="ordinary", now_utc=t2)
        self.assertEqual(cm_ncap.exception.code, "too_many_outstanding_nonces")
        self.assertEqual(_snapshot_tree(st / "approval"), before_full_state)
        self.assertEqual(_snapshot_tree(anc.parent), before_full_anc)

    def test_r3_m5_deliberately_unmanaged_domain_separated_from_managed_domains(self) -> None:
        st, _anc = self._init_consented_device("state_r3_m5")
        proj_out = self.td / "r3_m5_proj.json"
        g_nix = _goal_bytes(
            policy_tar_bytes=self.pt,
            service_cmd=["/usr/bin/unused"],
            owner_key=self.owner_key,
            supervision_coverage="deliberately-unmanaged",
        )
        r_nix = _cut_release(self.td / "r3_m5_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g_nix)

        prop = _DV.propose_release(st, release_source=r_nix, confirmed_domains=("device-trust",), allow_same_fs_anchor=True, now=NOW)
        self.assertEqual(prop["briefing"]["initial_scope"]["managed_domains"], ["device-trust"])
        self.assertEqual(prop["briefing"]["initial_scope"]["deliberately_unmanaged_domains"], ["supervision"])
        self.assertEqual(prop["briefing"]["initial_scope"]["not_yet_migrated_domains"], [])

        rec = _sign_approval_record(
            self.owner_seed,
            {
                "schema_version": 9,
                "record_kind": "per-change",
                "host": HOST_KEY,
                "signer": self.owner_key,
                "sig_alg": "ed25519",
                "proposed_sha256": prop["proposed_sha256"],
                "nonce": prop["nonce"],
                "approval_seq": 1,
                "briefing_sha256": prop["briefing_sha256"],
                "verdict": "accept",
                "ceremony_class": "baseline",
            },
        )
        # Erroneously confirming deliberately-unmanaged supervision refuses!
        with self.assertRaises(_DV.DeviceValidateError) as cm_bad:
            _DV.accept_release(
                st,
                release_source=r_nix,
                record_bytes=rec,
                projection_out=proj_out,
                confirmed_domains=("device-trust", "supervision"),
                allow_same_fs_anchor=True,
                now=NOW,
            )
        self.assertEqual(cm_bad.exception.code, "initial_domains_mismatch")

        # Confirming ONLY managed domain `device-trust` succeeds!
        acc = _DV.accept_release(
            st,
            release_source=r_nix,
            record_bytes=rec,
            projection_out=proj_out,
            confirmed_domains=("device-trust",),
            allow_same_fs_anchor=True,
            now=NOW,
        )
        self.assertEqual(acc["status"], "applied")

    def test_r3_m6_permissive_replay_store_file_mode_refused_by_status_and_run(self) -> None:
        st, anc = self._init_consented_device("state_r3_m6")
        assert anc is not None
        proj_out = self.td / "r3_m6_proj.json"
        g1 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v1"], owner_key=self.owner_key)
        r1 = _cut_release(self.td / "r3_m6_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)
        self._adopt_v1(st, rel_dir=r1, proj_out=proj_out)

        anc_doc = json.loads(anc.read_text(encoding="utf-8"))
        store_file = st / "approval" / "replay-store" / f"replay-store.v{anc_doc['store_generation']}.json"
        os.chmod(os.fspath(store_file), 0o644)

        with self.assertRaises(_DV.DeviceValidateError) as cm_st:
            _DV.get_device_status(st, allow_same_fs_anchor=True, now=NOW)
        self.assertEqual(cm_st.exception.code, "store_unreadable")
        with _DV._acquire_state_lock(st, nonblocking=True) as got1:
            self.assertTrue(got1)

        with self.assertRaises(_DV.DeviceValidateError) as cm_rn:
            _DV.run_converge(
                st,
                projection_out=proj_out,
                command=[sys.executable, "-I", "-S", "-c", "pass"],
                allow_same_fs_anchor=True, verified_policy_env_contract=True,
            )
        self.assertEqual(cm_rn.exception.code, "store_unreadable")
        with _DV._acquire_state_lock(st, nonblocking=True) as got2:
            self.assertTrue(got2)

    def test_r3_m7_invalid_first_enroll_nonce_does_not_provision_or_brick_step6(self) -> None:
        st, anc = self._init_consented_device("state_r3_m7")
        assert anc is not None
        proj_out = self.td / "r3_m7_proj.json"
        g1 = _goal_bytes(
            policy_tar_bytes=self.pt,
            service_cmd=["/usr/bin/demo", "--op1"],
            tier="operator",
            local_yes_required=False,
            owner_key=self.owner_key,
            advisor_key=self.advisor_key,
        )
        r1 = _cut_release(self.td / "r3_m7_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)
        _DV.verify_and_apply_release(st, release_source=r1, projection_out=proj_out, allow_same_fs_anchor=True, now=NOW)

        # Invalid enrollment nonce request (duplicate covered_signers) MUST fail BEFORE provisioning!
        with self.assertRaises(_DV.DeviceValidateError):
            _DV.issue_enrollment_nonce_for_device(
                st,
                grant_id="g-bad",
                mode="standing-approval",
                covered_signers=[self.advisor_key, self.advisor_key],
                grant_class="ordinary",
                developer_mode=False,
                ceremony_level="ordinary",
                not_after="2027-01-01T00:00:00Z",
                allow_same_fs_anchor=True,
                now=NOW,
            )
        self.assertFalse((st / "approval").exists())
        self.assertFalse((st / "consent-enrolled.json").exists())
        self.assertFalse(anc.exists())

        # Step 6 push-only apply MUST still succeed unbricked!
        t2 = NOW + datetime.timedelta(minutes=5)
        g2 = _goal_bytes(
            policy_tar_bytes=self.pt,
            service_cmd=["/usr/bin/demo", "--op2"],
            tier="operator",
            local_yes_required=False,
            owner_key=self.owner_key,
            advisor_key=self.advisor_key,
        )
        r2 = _cut_release(self.td / "r3_m7_r2", kr=self.kr, release_version=2, policy_tar_bytes=self.pt, goal_bytes=g2, now=t2)
        res2 = _DV.verify_and_apply_release(st, release_source=r2, projection_out=proj_out, allow_same_fs_anchor=True, now=t2)
        self.assertEqual(res2["status"], "applied")
        self.assertIn("--op2", proj_out.read_text(encoding="utf-8"))

    def test_r3_l1_grant_expiry_boundary_matches_enforcer(self) -> None:
        st, _anc = self._init_consented_device("state_r3_l1")
        proj_out = self.td / "r3_l1_proj.json"
        g1 = _goal_bytes(
            policy_tar_bytes=self.pt,
            service_cmd=["/usr/bin/demo", "--v1"],
            owner_key=self.owner_key,
            advisor_key=self.advisor_key,
        )
        r1 = _cut_release(self.td / "r3_l1_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)
        self._adopt_v1(st, rel_dir=r1, proj_out=proj_out)

        expiry = NOW + datetime.timedelta(hours=1)
        expiry_s = _TUF.format_utc_timestamp(expiry)
        en = _DV.issue_enrollment_nonce_for_device(
            st,
            grant_id="g-exp-boundary",
            mode="standing-approval",
            covered_signers=[self.advisor_key],
            grant_class="ordinary",
            developer_mode=False,
            ceremony_level="ordinary",
            not_after=expiry_s,
            allow_same_fs_anchor=True,
            now=NOW,
        )
        en_rec = _sign_approval_record(
            self.owner_seed,
            {
                "schema_version": 9,
                "record_kind": "standing-enrollment",
                "host": HOST_KEY,
                "signer": self.owner_key,
                "sig_alg": "ed25519",
                "grant_id": "g-exp-boundary",
                "generation": 1,
                "grant_state": "active",
                "nonce": en["nonce"],
                "mode": "standing-approval",
                "covered_signers": [self.advisor_key],
                "class": "ordinary",
                "developer_mode": False,
                "not_after": expiry_s,
            },
        )
        _DV.enroll_standing_grant(st, record_bytes=en_rec, allow_same_fs_anchor=True, now=NOW)

        # Before expiry -> active (1)
        self.assertEqual(
            _DV.get_device_status(st, allow_same_fs_anchor=True, now=expiry - datetime.timedelta(seconds=1))["approval_store"]["active_grants"],
            1,
        )
        # At EXACT expiry (`now == not_after`) -> STILL active (1), matching ApprovalEnforcer._is_expired (`now > exp_dt`)!
        self.assertEqual(
            _DV.get_device_status(st, allow_same_fs_anchor=True, now=expiry)["approval_store"]["active_grants"],
            1,
        )
        # 1 second past expiry (`now > not_after`) -> expired (0)
        self.assertEqual(
            _DV.get_device_status(st, allow_same_fs_anchor=True, now=expiry + datetime.timedelta(seconds=1))["approval_store"]["active_grants"],
            0,
        )

    def test_r4_h1_pinned_locator_discovers_witness_on_ordinary_invocation_and_refuses_conflict(self) -> None:
        st, _ = self._init_consented_device("state_r4_h1", with_anchor=False, bootstrap_owner_keys=())
        proj_out = self.td / "r4_h1_proj.json"
        g1 = _goal_bytes(
            policy_tar_bytes=self.pt,
            service_cmd=["/usr/bin/demo", "--op1"],
            tier="operator",
            local_yes_required=False,
            owner_key=self.owner_key,
            advisor_key=self.advisor_key,
        )
        r1 = _cut_release(self.td / "r4_h1_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)
        _DV.verify_and_apply_release(st, release_source=r1, projection_out=proj_out, now=NOW)

        # Snapshot pre-enrollment state volume (no approval/, no anchor in device-config.json).
        pre_vol = self.td / "r4_h1_pre_vol"
        shutil.copytree(st, pre_vol, symlinks=True)

        anc_dir = self.td / "r4_h1_anc_domain"
        anc_dir.mkdir(mode=0o700)
        os.chmod(os.fspath(anc_dir), 0o700)
        anc_path = anc_dir / "anchor.json"

        # Pin independent locator file strictly outside state_dir!
        loc_file = self.td / "rollback-anchor.path"
        loc_file.write_text(str(anc_path) + "\n", encoding="utf-8")
        os.chmod(os.fspath(loc_file), 0o600)

        old_loc = os.environ.get("TENDCF_ANCHOR_LOCATOR_FILE")
        os.environ["TENDCF_ANCHOR_LOCATOR_FILE"] = str(loc_file)
        try:
            _DV.configure_device_consent(st, rollback_anchor_path=anc_path, allow_same_fs_anchor=True)
            t2 = NOW + datetime.timedelta(minutes=5)
            en = _DV.issue_enrollment_nonce_for_device(
                st,
                grant_id="g-r4-h1",
                mode="standing-approval",
                covered_signers=[self.advisor_key],
                grant_class="ordinary",
                developer_mode=False,
                ceremony_level="ordinary",
                not_after="2027-01-01T00:00:00Z",
                allow_same_fs_anchor=True,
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
                    "grant_id": "g-r4-h1",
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
            _DV.enroll_standing_grant(st, record_bytes=en_rec, allow_same_fs_anchor=True, now=t2)

            # Restore ENTIRE pre-enrollment state volume (device-config has NO anchor!).
            shutil.rmtree(st)
            shutil.copytree(pre_vol, st, symlinks=True)
            os.chmod(os.fspath(st), 0o700)

            t3 = t2 + datetime.timedelta(minutes=5)
            g2 = _goal_bytes(
                policy_tar_bytes=self.pt,
                service_cmd=["/usr/bin/demo", "--op2"],
                tier="operator",
                local_yes_required=False,
                owner_key=self.owner_key,
                advisor_key=self.advisor_key,
            )
            r2 = _cut_release(self.td / "r4_h1_r2", kr=self.kr, release_version=2, policy_tar_bytes=self.pt, goal_bytes=g2, now=t3)

            # Ordinary invocation with NO rollback_anchor_path arg STILL discovers witness via pinned locator!
            with self.assertRaises(_DV.DeviceValidateError) as cm_apply:
                _DV.verify_and_apply_release(st, release_source=r2, projection_out=proj_out, allow_same_fs_anchor=True, now=t3)
            self.assertEqual(cm_apply.exception.code, "consent_required")

            with self.assertRaises(_DV.DeviceValidateError) as cm_st:
                _DV.get_device_status(st, allow_same_fs_anchor=True, now=t3)
            self.assertEqual(cm_st.exception.code, "approval_store_lost")

            with self.assertRaises(_DV.DeviceValidateError) as cm_rn:
                _DV.run_converge(
                    st,
                    projection_out=proj_out,
                    command=[sys.executable, "-I", "-S", "-c", "pass"],
                    allow_same_fs_anchor=True, verified_policy_env_contract=True,
                )
            self.assertEqual(cm_rn.exception.code, "approval_store_lost")

            # Conflicting caller argument pointing to an empty path MUST refuse (`rollback_anchor_conflict`)!
            decoy_dir = self.td / "r4_h1_decoy_anc"
            decoy_dir.mkdir(mode=0o700)
            os.chmod(os.fspath(decoy_dir), 0o700)
            with self.assertRaises(_DV.DeviceValidateError) as cm_conf:
                _DV.verify_and_apply_release(
                    st,
                    release_source=r2,
                    projection_out=proj_out,
                    rollback_anchor_path=decoy_dir / "empty.json",
                    allow_same_fs_anchor=True,
                    now=t3,
                )
            self.assertEqual(cm_conf.exception.code, "rollback_anchor_conflict")
        finally:
            if old_loc is None:
                os.environ.pop("TENDCF_ANCHOR_LOCATOR_FILE", None)
            else:
                os.environ["TENDCF_ANCHOR_LOCATOR_FILE"] = old_loc

        # Deliberate legacy push-only device with NO pinned locator & NO configured anchor STILL works!
        st_leg, _ = self._init_consented_device("state_r4_h1_legacy", with_anchor=False, bootstrap_owner_keys=())
        leg_proj = self.td / "r4_h1_leg_proj.json"
        res_leg = _DV.verify_and_apply_release(st_leg, release_source=r1, projection_out=leg_proj, now=NOW)
        self.assertEqual(res_leg["status"], "applied")

    def test_r4_h2_retired_owner_cannot_recover_after_state_volume_rollback_across_owner_rotation(self) -> None:
        st, anc = self._init_consented_device("state_r4_h2")
        assert anc is not None
        proj_out = self.td / "r4_h2_proj.json"

        # v1 owned by Owner A (self.owner_key).
        g1 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v1"], owner_key=self.owner_key)
        r1 = _cut_release(self.td / "r4_h2_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)
        self._adopt_v1(st, rel_dir=r1, proj_out=proj_out)

        # Snapshot entire v1 state volume BEFORE rotating owner to Owner B!
        v1_state_backup = self.td / "r4_h2_v1_backup"
        shutil.copytree(st, v1_state_backup, symlinks=True)

        # v2 rotates owner from Owner A -> Owner B (self.other_key), signed by Owner A!
        t2 = NOW + datetime.timedelta(minutes=5)
        g2 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v2"], owner_key=self.other_key)
        r2 = _cut_release(self.td / "r4_h2_r2", kr=self.kr, release_version=2, policy_tar_bytes=self.pt, goal_bytes=g2, now=t2)
        p2 = _DV.propose_release(st, release_source=r2, allow_same_fs_anchor=True, now=t2)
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
                "ceremony_class": p2["ceremony_class"],
            },
        )
        _DV.accept_release(st, release_source=r2, record_bytes=rec2, projection_out=proj_out, allow_same_fs_anchor=True, now=t2)
        v2_state_backup = self.td / "r4_h2_v2_backup"
        shutil.copytree(st, v2_state_backup, symlinks=True)

        # Verify anchor pinned Owner B and v2 baseline!
        anc_doc = json.loads(anc.read_text(encoding="utf-8"))
        self.assertEqual(anc_doc["pinned_owners"], [self.other_key])
        self.assertEqual(anc_doc["pinned_baseline_sha256"], p2["proposed_sha256"])

        # Roll back ENTIRE state volume to v1 (where retired Owner A was in current/goal.json!).
        shutil.rmtree(st)
        shutil.copytree(v1_state_backup, st, symlinks=True)
        os.chmod(os.fspath(st), 0o700)

        t3 = t2 + datetime.timedelta(minutes=5)
        with self.assertRaises(_DV.DeviceValidateError) as cm_rb:
            _DV.issue_recovery_nonce_for_device(st, allow_same_fs_anchor=True, now=t3)
        self.assertEqual(cm_rb.exception.code, "recovery_baseline_rollback")

        # Restore v2 state volume (matching pinned baseline) with approval store lost:
        shutil.rmtree(st)
        shutil.copytree(v2_state_backup, st, symlinks=True)
        os.chmod(os.fspath(st), 0o700)
        shutil.rmtree(st / "approval")

        rn = _DV.issue_recovery_nonce_for_device(st, allow_same_fs_anchor=True, now=t3)
        # Retired Owner A MUST be refused (`signer_not_owner`)!
        retired_rec = _sign_approval_record(
            self.owner_seed,
            {
                "schema_version": 9,
                "record_kind": "per-change",
                "host": HOST_KEY,
                "signer": self.owner_key,
                "sig_alg": "ed25519",
                "proposed_sha256": rn["baseline_sha256"],
                "nonce": rn["nonce"],
                "approval_seq": 1,
                "briefing_sha256": rn["recovery_action_sha256"],
                "verdict": "accept",
                "ceremony_class": "baseline",
            },
        )
        with self.assertRaises(_DV.DeviceValidateError) as cm_ret:
            _DV.recover_approval_store(st, record_bytes=retired_rec, allow_same_fs_anchor=True, now=t3)
        self.assertEqual(cm_ret.exception.code, "signer_not_owner")

        # Current Owner B SUCCEEDS!
        cur_rec = _sign_approval_record(
            self.other_seed,
            {
                "schema_version": 9,
                "record_kind": "per-change",
                "host": HOST_KEY,
                "signer": self.other_key,
                "sig_alg": "ed25519",
                "proposed_sha256": rn["baseline_sha256"],
                "nonce": rn["nonce"],
                "approval_seq": 1,
                "briefing_sha256": rn["recovery_action_sha256"],
                "verdict": "accept",
                "ceremony_class": "baseline",
            },
        )
        recov = _DV.recover_approval_store(st, record_bytes=cur_rec, allow_same_fs_anchor=True, now=t3)
        self.assertEqual(recov["status"], "recovered")
        self.assertEqual(recov["signer"], self.other_key)

    def test_r4_h3_output_path_preserves_original_walk_and_rejects_untrusted_ancestor(self) -> None:
        real_dst = self.td / "r4_h3_real_dst"
        real_dst.mkdir(mode=0o700)
        untrusted = self.td / "r4_h3_untrusted_0777"
        untrusted.mkdir(mode=0o755)
        os.chmod(os.fspath(untrusted), 0o777)
        link_parent = untrusted / "escape_link"
        os.symlink(os.fspath(real_dst), os.fspath(link_parent))

        # 1. Symlink final parent MUST be refused (never silently resolved via realpath)!
        with self.assertRaises(_DV.DeviceValidateError) as cm_sym:
            _DV._resolve_output_abs_path(link_parent / "proj.json", label="projection_out")
        self.assertEqual(cm_sym.exception.code, "integrity_error")

        # 2. Nested subdir beneath symlink in untrusted world-writable ancestor (root euid=0 simulation) MUST refuse!
        sub_real = real_dst / "sub"
        sub_real.mkdir(mode=0o700)
        orig_geteuid = os.geteuid
        try:
            os.geteuid = lambda: 0  # type: ignore[assignment]
            with self.assertRaises(_DV.DeviceValidateError) as cm_root:
                _DV._resolve_output_abs_path(link_parent / "sub" / "proj.json", label="projection_out")
            self.assertEqual(cm_root.exception.code, "integrity_error")
        finally:
            os.geteuid = orig_geteuid  # type: ignore[assignment]

    def test_r4_h4_hold_display_binding_blocks_unconfirmed_accept_replacement_hold_and_alternate_release(self) -> None:
        st, _anc = self._init_consented_device("state_r4_h4")
        proj_out = self.td / "r4_h4_proj.json"
        g1 = _goal_bytes(
            policy_tar_bytes=self.pt,
            service_cmd=["/usr/bin/demo", "--v1"],
            owner_key=self.owner_key,
            advisor_key=self.advisor_key,
        )
        r1 = _cut_release(self.td / "r4_h4_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)
        p1 = self._adopt_v1(st, rel_dir=r1, proj_out=proj_out)

        t2 = NOW + datetime.timedelta(minutes=5)
        en = _DV.issue_enrollment_nonce_for_device(
            st,
            grant_id="hw-r4",
            mode="hold-window",
            covered_signers=[self.advisor_key],
            grant_class="ordinary",
            developer_mode=False,
            ceremony_level="ordinary",
            hold_seconds=30,
            not_after="2027-01-01T00:00:00Z",
            allow_same_fs_anchor=True,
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
                "grant_id": "hw-r4",
                "generation": 1,
                "grant_state": "active",
                "nonce": en["nonce"],
                "mode": "hold-window",
                "covered_signers": [self.advisor_key],
                "class": "ordinary",
                "developer_mode": False,
                "hold_seconds": 30,
                "not_after": "2027-01-01T00:00:00Z",
            },
        )
        _DV.enroll_standing_grant(st, record_bytes=en_rec, allow_same_fs_anchor=True, now=t2)

        # Two valid releases (r2 v2, r2_alt v3) with IDENTICAL host goal & policy, DIFFERENT targets metadata!
        t3 = t2 + datetime.timedelta(minutes=5)
        g2 = _goal_bytes(
            policy_tar_bytes=self.pt,
            service_cmd=["/usr/bin/demo", "--v2-hold"],
            owner_key=self.owner_key,
            advisor_key=self.advisor_key,
        )
        r2 = _cut_release(self.td / "r4_h4_r2", kr=self.kr, release_version=2, policy_tar_bytes=self.pt, goal_bytes=g2, now=t3)
        r2_alt = _cut_release(
            self.td / "r4_h4_r2_alt",
            kr=self.kr,
            release_version=3,
            policy_tar_bytes=self.pt,
            goal_bytes=g2,
            extra_targets={"targets/other.goal.json": b'{"other":3}'},
            now=t3,
        )
        g2_sha = _AE.canonical_sha256(json.loads(g2.decode("utf-8")))
        app1 = _sign_approval_record(
            self.advisor_seed,
            {
                "schema_version": 9,
                "record_kind": "standing-application",
                "host": HOST_KEY,
                "signer": self.advisor_key,
                "sig_alg": "ed25519",
                "grant_id": "hw-r4",
                "generation": 1,
                "application_seq": 1,
                "enrollment_nonce": en["nonce"],
                "baseline_sha256": p1["proposed_sha256"],
                "proposed_sha256": g2_sha,
                "ceremony_class": "ordinary",
            },
        )
        # 1. accept --display-confirmed WITHOUT briefing_sha256 MUST refuse!
        with self.assertRaises(_DV.DeviceValidateError) as cm_nodig:
            _DV.accept_release(
                st,
                release_source=r2,
                record_bytes=app1,
                projection_out=proj_out,
                display_confirmed=True,
                now_mono=10.0,
                boot_epoch="boot-1",
                allow_same_fs_anchor=True,
                now=t3,
            )
        self.assertEqual(cm_nodig.exception.code, "usage_error")

        # 2. Create hold_1, show it, then replace hold via revoke+re-enroll (new grant) -> replacement hold_2!
        h1 = _DV.accept_release(st, release_source=r2, record_bytes=app1, projection_out=proj_out, allow_same_fs_anchor=True, now=t3)
        show1 = _DV.render_hold_briefing_for_device(st, release_source=r2, allow_same_fs_anchor=True, now=t3)
        old_hold_id = show1["hold_id"]
        self.assertEqual(old_hold_id, h1["hold_id"])

        # Revoke hw-r4 (cancels hold_1 without adding persisted_reject) and enroll hw-r4-b to create replacement hold_2!
        rev1 = _sign_approval_record(
            self.owner_seed,
            {
                "schema_version": 9,
                "record_kind": "standing-enrollment",
                "host": HOST_KEY,
                "signer": self.owner_key,
                "sig_alg": "ed25519",
                "grant_id": "hw-r4",
                "generation": 2,
                "grant_state": "revoked",
            },
        )
        _DV.enroll_standing_grant(st, record_bytes=rev1, allow_same_fs_anchor=True, now=t3)
        en2 = _DV.issue_enrollment_nonce_for_device(
            st,
            grant_id="hw-r4-b",
            mode="hold-window",
            covered_signers=[self.advisor_key],
            grant_class="ordinary",
            developer_mode=False,
            ceremony_level="ordinary",
            hold_seconds=30,
            not_after="2027-01-01T00:00:00Z",
            allow_same_fs_anchor=True,
            now=t3,
        )
        en2_rec = _sign_approval_record(
            self.owner_seed,
            {
                "schema_version": 9,
                "record_kind": "standing-enrollment",
                "host": HOST_KEY,
                "signer": self.owner_key,
                "sig_alg": "ed25519",
                "grant_id": "hw-r4-b",
                "generation": 1,
                "grant_state": "active",
                "nonce": en2["nonce"],
                "mode": "hold-window",
                "covered_signers": [self.advisor_key],
                "class": "ordinary",
                "developer_mode": False,
                "hold_seconds": 30,
                "not_after": "2027-01-01T00:00:00Z",
            },
        )
        _DV.enroll_standing_grant(st, record_bytes=en2_rec, allow_same_fs_anchor=True, now=t3)
        app2 = _sign_approval_record(
            self.advisor_seed,
            {
                "schema_version": 9,
                "record_kind": "standing-application",
                "host": HOST_KEY,
                "signer": self.advisor_key,
                "sig_alg": "ed25519",
                "grant_id": "hw-r4-b",
                "generation": 1,
                "application_seq": 1,
                "enrollment_nonce": en2["nonce"],
                "baseline_sha256": p1["proposed_sha256"],
                "proposed_sha256": g2_sha,
                "ceremony_class": "ordinary",
            },
        )
        h2 = _DV.accept_release(st, release_source=r2, record_bytes=app2, projection_out=proj_out, allow_same_fs_anchor=True, now=t3)
        self.assertNotEqual(h2["hold_id"], old_hold_id)

        # Delayed hold-confirm referencing old_hold_id MUST refuse (`hold_id_mismatch`)!
        with self.assertRaises(_DV.DeviceValidateError) as cm_hid:
            _DV.confirm_hold_display_for_device(
                st,
                release_source=r2,
                briefing_sha256=show1["briefing_sha256"],
                hold_id=old_hold_id,
                now_mono=100.0,
                boot_epoch="boot-1",
                allow_same_fs_anchor=True,
                now=t3,
            )
        self.assertEqual(cm_hid.exception.code, "hold_id_mismatch")

        # Confirm replacement hold_2 against r2!
        show2 = _DV.render_hold_briefing_for_device(st, release_source=r2, allow_same_fs_anchor=True, now=t3)
        _DV.confirm_hold_display_for_device(
            st,
            release_source=r2,
            briefing_sha256=show2["briefing_sha256"],
            hold_id=h2["hold_id"],
            now_mono=100.0,
            boot_epoch="boot-1",
            allow_same_fs_anchor=True,
            now=t3,
        )

        # 3. Completing hold_2 with alternate valid release r2_alt (same goal, different targets) MUST refuse (`hold_display_mismatch`)!
        with self.assertRaises(_DV.DeviceValidateError) as cm_alt:
            _DV.complete_hold_for_device(
                st,
                release_source=r2_alt,
                hold_id=h2["hold_id"],
                projection_out=proj_out,
                now_mono=135.0,
                boot_epoch="boot-1",
                allow_same_fs_anchor=True,
                now=t3,
            )
        self.assertEqual(cm_alt.exception.code, "hold_display_mismatch")

        # Completing with exact displayed release r2 + hold_id SUCCEEDS!
        done = _DV.complete_hold_for_device(
            st,
            release_source=r2,
            hold_id=h2["hold_id"],
            projection_out=proj_out,
            now_mono=135.0,
            boot_epoch="boot-1",
            allow_same_fs_anchor=True,
            now=t3,
        )
        self.assertEqual(done["status"], "applied")

    def test_r4_h5_reestablish_never_overwrites_foreign_witness_and_preserves_corrupt_anchor(self) -> None:
        st, anc = self._init_consented_device("state_r4_h5")
        assert anc is not None
        proj_out = self.td / "r4_h5_proj.json"
        g1 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v1"], owner_key=self.owner_key)
        r1 = _cut_release(self.td / "r4_h5_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)
        self._adopt_v1(st, rel_dir=r1, proj_out=proj_out)

        # Replace anchor with a healthy witness belonging to a DIFFERENT host!
        foreign_host_key = "ed25519:" + "f" * 64
        foreign_doc = {
            "host_key": foreign_host_key,
            "enrolled": True,
            "pinned_baseline_sha256": None,
            "pinned_owners": [self.other_key],
            "recovery_epoch": 0,
            "recovery_challenge": None,
            "store_generation": 7,
            "store_sha256": "b" * 64,
        }
        foreign_bytes = _AE.jcs_dumps(foreign_doc)
        anc.write_bytes(foreign_bytes)
        os.chmod(os.fspath(anc), 0o600)

        # Re-establish MUST ALWAYS refuse anchor_host_mismatch and leave foreign witness byte-identical!
        with self.assertRaises(_DV.DeviceValidateError) as cm_for:
            _DV.issue_recovery_nonce_for_device(st, reestablish_anchor=True, allow_same_fs_anchor=True, now=NOW)
        self.assertEqual(cm_for.exception.code, "anchor_host_mismatch")
        self.assertEqual(anc.read_bytes(), foreign_bytes)
        self.assertFalse((anc.parent / f"{anc.name}.reestablish-challenge").exists())

        # Now replace with corrupt non-foreign bytes; recover-nonce --reestablish-anchor preserves corrupt file untouched!
        corrupt_bytes = b"{corrupt-anchor-evidence"
        anc.write_bytes(corrupt_bytes)
        os.chmod(os.fspath(anc), 0o600)
        shutil.rmtree(st / "approval")

        rn = _DV.issue_recovery_nonce_for_device(
            st,
            reestablish_anchor=True,
            recovery_owner_keys=(self.owner_key,),
            allow_same_fs_anchor=True,
            now=NOW,
        )
        self.assertEqual(anc.read_bytes(), corrupt_bytes)

        # Owner-signed re-establish recovery preserves corrupt bytes at backup path and writes healthy witness!
        rec = _sign_approval_record(
            self.owner_seed,
            {
                "schema_version": 9,
                "record_kind": "per-change",
                "host": HOST_KEY,
                "signer": self.owner_key,
                "sig_alg": "ed25519",
                "proposed_sha256": rn["baseline_sha256"],
                "nonce": rn["nonce"],
                "approval_seq": 1,
                "briefing_sha256": rn["recovery_action_sha256"],
                "verdict": "accept",
                "ceremony_class": "baseline",
            },
        )
        out = _DV.recover_approval_store(
            st,
            record_bytes=rec,
            reestablish_anchor=True,
            recovery_owner_keys=(self.owner_key,),
            allow_same_fs_anchor=True,
            now=NOW,
        )
        self.assertEqual(out["status"], "recovered")
        self.assertIsNotNone(out["preserved_corrupt_anchor"])
        self.assertEqual(Path(out["preserved_corrupt_anchor"]).read_bytes(), corrupt_bytes)

    def test_r4_m1_recovery_refuses_ordinary_baseline_acceptance_without_action_digest(self) -> None:
        st, _anc = self._init_consented_device("state_r4_m1")
        proj_out = self.td / "r4_m1_proj.json"
        g1 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v1"], owner_key=self.owner_key)
        r1 = _cut_release(self.td / "r4_m1_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)
        self._adopt_v1(st, rel_dir=r1, proj_out=proj_out)
        shutil.rmtree(st / "approval")

        rn = _DV.issue_recovery_nonce_for_device(st, allow_same_fs_anchor=True, now=NOW)
        # Ordinary baseline accept OMITTING briefing_sha256 MUST refuse (`missing_recovery_binding`)!
        plain_accept = _sign_approval_record(
            self.owner_seed,
            {
                "schema_version": 9,
                "record_kind": "per-change",
                "host": HOST_KEY,
                "signer": self.owner_key,
                "sig_alg": "ed25519",
                "proposed_sha256": rn["baseline_sha256"],
                "nonce": rn["nonce"],
                "approval_seq": 1,
                "verdict": "accept",
                "ceremony_class": "baseline",
            },
        )
        with self.assertRaises(_DV.DeviceValidateError) as cm_miss:
            _DV.recover_approval_store(st, record_bytes=plain_accept, allow_same_fs_anchor=True, now=NOW)
        self.assertEqual(cm_miss.exception.code, "missing_recovery_binding")

    def test_r4_m2_recover_nonce_on_never_enrolled_push_device_leaves_mode_and_anchor_unchanged(self) -> None:
        st, anc = self._init_consented_device("state_r4_m2")
        assert anc is not None
        proj_out = self.td / "r4_m2_proj.json"
        g1 = _goal_bytes(
            policy_tar_bytes=self.pt,
            service_cmd=["/usr/bin/demo", "--op1"],
            tier="operator",
            local_yes_required=False,
            owner_key=None,
        )
        r1 = _cut_release(self.td / "r4_m2_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)
        _DV.verify_and_apply_release(st, release_source=r1, projection_out=proj_out, allow_same_fs_anchor=True, now=NOW)

        with self.assertRaises(_DV.DeviceValidateError) as cm_ne:
            _DV.issue_recovery_nonce_for_device(st, allow_same_fs_anchor=True, now=NOW)
        self.assertEqual(cm_ne.exception.code, "not_enrolled")
        self.assertFalse(anc.exists())

        # Push-only apply and run STILL succeed unchanged!
        t2 = NOW + datetime.timedelta(minutes=5)
        g2 = _goal_bytes(
            policy_tar_bytes=self.pt,
            service_cmd=["/usr/bin/demo", "--op2"],
            tier="operator",
            local_yes_required=False,
            owner_key=None,
        )
        r2 = _cut_release(self.td / "r4_m2_r2", kr=self.kr, release_version=2, policy_tar_bytes=self.pt, goal_bytes=g2, now=t2)
        res2 = _DV.verify_and_apply_release(st, release_source=r2, projection_out=proj_out, allow_same_fs_anchor=True, now=t2)
        self.assertEqual(res2["status"], "applied")
        rc, _ = _DV.run_converge(
            st, projection_out=proj_out, command=[sys.executable, "-I", "-S", "-c", "pass"], allow_same_fs_anchor=True, verified_policy_env_contract=True
        )
        self.assertEqual(rc, 0)

    def test_r4_m3_abandoned_nonces_expire_and_invalidate_safely_unblocking_issuance(self) -> None:
        st, _anc = self._init_consented_device("state_r4_m3")
        proj_out = self.td / "r4_m3_proj.json"
        g1 = _goal_bytes(
            policy_tar_bytes=self.pt,
            service_cmd=["/usr/bin/demo", "--v1"],
            owner_key=self.owner_key,
            advisor_key=self.advisor_key,
        )
        r1 = _cut_release(self.td / "r4_m3_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)
        p1 = self._adopt_v1(st, rel_dir=r1, proj_out=proj_out)

        g2 = _goal_bytes(
            policy_tar_bytes=self.pt,
            service_cmd=["/usr/bin/demo", "--v2"],
            owner_key=self.owner_key,
            advisor_key=self.advisor_key,
        )
        r2 = _cut_release(self.td / "r4_m3_r2", kr=self.kr, release_version=2, policy_tar_bytes=self.pt, goal_bytes=g2, now=NOW)
        cfg = _DV._load_device_config(st)
        store = _DV._open_approval_store(st, cfg, create_if_missing=False, allow_same_fs_anchor=True)
        enforcer = _AE.ApprovalEnforcer(HOST_KEY, store)
        prop_sha = _AE.canonical_sha256(json.loads(g2.decode("utf-8")))

        # Fill table to 256 at NOW.
        first_nonce = enforcer.issue_per_change_nonce(proposed_sha256=prop_sha, ceremony_class="ordinary", now_utc=NOW)
        for _ in range(_AE.MAX_OUTSTANDING_NONCES - 1):
            enforcer.issue_per_change_nonce(proposed_sha256=prop_sha, ceremony_class="ordinary", now_utc=NOW)
        with self.assertRaises(_AE.EnforcementError) as cm_full:
            enforcer.issue_per_change_nonce(proposed_sha256=prop_sha, ceremony_class="ordinary", now_utc=NOW)
        self.assertEqual(cm_full.exception.code, "too_many_outstanding_nonces")

        # 1. Explicit safe invalidation unblocks issuance immediately AND invalidated old nonce stays dead!
        pruned = _DV.invalidate_nonces_for_device(st, all_nonces=True, allow_same_fs_anchor=True, now=NOW)
        self.assertEqual(pruned["removed"], _AE.MAX_OUTSTANDING_NONCES)
        stale_rec = _sign_approval_record(
            self.owner_seed,
            {
                "schema_version": 9,
                "record_kind": "per-change",
                "host": HOST_KEY,
                "signer": self.owner_key,
                "sig_alg": "ed25519",
                "baseline_sha256": p1["proposed_sha256"],
                "proposed_sha256": prop_sha,
                "nonce": first_nonce,
                "approval_seq": 2,
                "verdict": "accept",
                "ceremony_class": "ordinary",
            },
        )
        with self.assertRaises(_DV.DeviceValidateError) as cm_dead:
            _DV.accept_release(st, release_source=r2, record_bytes=stale_rec, projection_out=proj_out, allow_same_fs_anchor=True, now=NOW)
        self.assertEqual(cm_dead.exception.code, "unknown_or_consumed_nonce")

        # 2. Fill to 256 again -> advancing clock past TTL automatically prunes expired nonces on new issuance!
        for _ in range(_AE.MAX_OUTSTANDING_NONCES):
            enforcer.issue_per_change_nonce(proposed_sha256=prop_sha, ceremony_class="ordinary", now_utc=NOW)
        after_ttl = NOW + datetime.timedelta(seconds=_AE.DEFAULT_NONCE_TTL_SECONDS + 1)
        fresh_en = _DV.issue_enrollment_nonce_for_device(
            st,
            grant_id="g-after-ttl",
            mode="standing-approval",
            covered_signers=[self.advisor_key],
            grant_class="ordinary",
            developer_mode=False,
            ceremony_level="ordinary",
            not_after="2027-01-01T00:00:00Z",
            allow_same_fs_anchor=True,
            now=after_ttl,
        )
        self.assertEqual(fresh_en["status"], "issued")

    def test_r4_m4_enrollment_preflight_refuses_expired_not_after_without_provisioning(self) -> None:
        st, anc = self._init_consented_device("state_r4_m4")
        assert anc is not None
        proj_out = self.td / "r4_m4_proj.json"
        g1 = _goal_bytes(
            policy_tar_bytes=self.pt,
            service_cmd=["/usr/bin/demo", "--op1"],
            tier="operator",
            local_yes_required=False,
            owner_key=self.owner_key,
            advisor_key=self.advisor_key,
        )
        r1 = _cut_release(self.td / "r4_m4_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)
        _DV.verify_and_apply_release(st, release_source=r1, projection_out=proj_out, allow_same_fs_anchor=True, now=NOW)

        past_not_after = _TUF.format_utc_timestamp(NOW - datetime.timedelta(seconds=5))
        with self.assertRaises(_DV.DeviceValidateError) as cm_exp:
            _DV.issue_enrollment_nonce_for_device(
                st,
                grant_id="g-past",
                mode="standing-approval",
                covered_signers=[self.advisor_key],
                grant_class="ordinary",
                developer_mode=False,
                ceremony_level="ordinary",
                not_after=past_not_after,
                allow_same_fs_anchor=True,
                now=NOW,
            )
        self.assertEqual(cm_exp.exception.code, "enrollment_expired")
        self.assertFalse((st / "approval").exists())
        self.assertFalse((st / "consent-enrolled.json").exists())
        self.assertFalse(anc.exists())

        # Legacy push-only mode remains completely intact!
        t2 = NOW + datetime.timedelta(minutes=5)
        g2 = _goal_bytes(
            policy_tar_bytes=self.pt,
            service_cmd=["/usr/bin/demo", "--op2"],
            tier="operator",
            local_yes_required=False,
            owner_key=self.owner_key,
            advisor_key=self.advisor_key,
        )
        r2 = _cut_release(self.td / "r4_m4_r2", kr=self.kr, release_version=2, policy_tar_bytes=self.pt, goal_bytes=g2, now=t2)
        res2 = _DV.verify_and_apply_release(st, release_source=r2, projection_out=proj_out, allow_same_fs_anchor=True, now=t2)
        self.assertEqual(res2["status"], "applied")

    def test_r4_m5_clock_crossing_grant_expiry_during_verification_refused_at_decision(self) -> None:
        st, _anc = self._init_consented_device("state_r4_m5")
        proj_out = self.td / "r4_m5_proj.json"
        g1 = _goal_bytes(
            policy_tar_bytes=self.pt,
            service_cmd=["/usr/bin/demo", "--v1"],
            owner_key=self.owner_key,
            advisor_key=self.advisor_key,
        )
        r1 = _cut_release(self.td / "r4_m5_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)
        p1 = self._adopt_v1(st, rel_dir=r1, proj_out=proj_out)

        t_exp = NOW + datetime.timedelta(minutes=10)
        t_exp_s = _TUF.format_utc_timestamp(t_exp)
        en = _DV.issue_enrollment_nonce_for_device(
            st,
            grant_id="g-boundary",
            mode="standing-approval",
            covered_signers=[self.advisor_key],
            grant_class="ordinary",
            developer_mode=False,
            ceremony_level="ordinary",
            not_after=t_exp_s,
            allow_same_fs_anchor=True,
            now=NOW,
        )
        en_rec = _sign_approval_record(
            self.owner_seed,
            {
                "schema_version": 9,
                "record_kind": "standing-enrollment",
                "host": HOST_KEY,
                "signer": self.owner_key,
                "sig_alg": "ed25519",
                "grant_id": "g-boundary",
                "generation": 1,
                "grant_state": "active",
                "nonce": en["nonce"],
                "mode": "standing-approval",
                "covered_signers": [self.advisor_key],
                "class": "ordinary",
                "developer_mode": False,
                "not_after": t_exp_s,
            },
        )
        _DV.enroll_standing_grant(st, record_bytes=en_rec, allow_same_fs_anchor=True, now=NOW)

        g2 = _goal_bytes(
            policy_tar_bytes=self.pt,
            service_cmd=["/usr/bin/demo", "--v2"],
            owner_key=self.owner_key,
            advisor_key=self.advisor_key,
        )
        r2 = _cut_release(self.td / "r4_m5_r2", kr=self.kr, release_version=2, policy_tar_bytes=self.pt, goal_bytes=g2, now=NOW)
        app_rec = _sign_approval_record(
            self.advisor_seed,
            {
                "schema_version": 9,
                "record_kind": "standing-application",
                "host": HOST_KEY,
                "signer": self.advisor_key,
                "sig_alg": "ed25519",
                "grant_id": "g-boundary",
                "generation": 1,
                "application_seq": 1,
                "enrollment_nonce": en["nonce"],
                "baseline_sha256": p1["proposed_sha256"],
                "proposed_sha256": _AE.canonical_sha256(json.loads(g2.decode("utf-8"))),
                "ceremony_class": "ordinary",
            },
        )
        # Clock returns t_exp - 1s at verify entry, then t_exp + 1s immediately before locked grant decision!
        ticks = iter([t_exp - datetime.timedelta(seconds=1), t_exp + datetime.timedelta(seconds=1)])
        with self.assertRaises(_DV.DeviceValidateError) as cm_exp:
            _DV.accept_release(
                st,
                release_source=r2,
                record_bytes=app_rec,
                projection_out=proj_out,
                allow_same_fs_anchor=True,
                clock_fn=lambda: next(ticks),
            )
        self.assertEqual(cm_exp.exception.code, "grant_expired")

    def test_r4_m6_reconcile_ordinary_activation_refuses_same_goal_from_different_release(self) -> None:
        st, _anc = self._init_consented_device("state_r4_m6")
        proj_out = self.td / "r4_m6_proj.json"
        g1 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v1"], owner_key=self.owner_key)
        r1 = _cut_release(self.td / "r4_m6_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)
        self._adopt_v1(st, rel_dir=r1, proj_out=proj_out)

        # Cut TWO valid releases (r2 v2, r3 v3) with IDENTICAL laptop1 goal & policy!
        t2 = NOW + datetime.timedelta(minutes=5)
        g2 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v2"], owner_key=self.owner_key)
        r2 = _cut_release(self.td / "r4_m6_r2", kr=self.kr, release_version=2, policy_tar_bytes=self.pt, goal_bytes=g2, now=t2)
        r3 = _cut_release(
            self.td / "r4_m6_r3",
            kr=self.kr,
            release_version=3,
            policy_tar_bytes=self.pt,
            goal_bytes=g2,
            extra_targets={"targets/other.goal.json": b'{"other":3}'},
            now=t2,
        )

        # Build an internally valid on-device generation + HWM for r3 in a separate shadow device to transplant!
        st_shadow, _ = self._init_consented_device("state_r4_m6_shadow")
        self._adopt_v1(st_shadow, rel_dir=r1, proj_out=self.td / "sh_proj.json")
        p_sh = _DV.propose_release(st_shadow, release_source=r3, allow_same_fs_anchor=True, now=t2)
        rec_sh = _sign_approval_record(
            self.owner_seed,
            {
                "schema_version": 9,
                "record_kind": "per-change",
                "host": HOST_KEY,
                "signer": self.owner_key,
                "sig_alg": "ed25519",
                "baseline_sha256": p_sh["baseline_sha256"],
                "proposed_sha256": p_sh["proposed_sha256"],
                "nonce": p_sh["nonce"],
                "approval_seq": 2,
                "briefing_sha256": p_sh["briefing_sha256"],
                "verdict": "accept",
                "ceremony_class": "ordinary",
            },
        )
        _DV.accept_release(
            st_shadow, release_source=r3, record_bytes=rec_sh, projection_out=self.td / "sh_proj.json", allow_same_fs_anchor=True, now=t2
        )

        # On real device, start accept for r2 and interrupt before apply!
        p2 = _DV.propose_release(st, release_source=r2, allow_same_fs_anchor=True, now=t2)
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
        with self.assertRaises(RuntimeError):
            _DV.accept_release(
                st,
                release_source=r2,
                record_bytes=rec2,
                projection_out=proj_out,
                allow_same_fs_anchor=True,
                now=t2,
                before_apply_hook=lambda: (_ for _ in ()).throw(RuntimeError("cut before apply")),
            )

        # Transplant internally valid r3 gen + current + hwm.json (same goal hash as r2, different release v3!).
        shutil.rmtree(st / "gen")
        shutil.copytree(st_shadow / "gen", st / "gen", symlinks=True)
        (st / "current").unlink()
        os.symlink(os.readlink(os.fspath(st_shadow / "current")), os.fspath(st / "current"))
        (st / "hwm.json").write_bytes((st_shadow / "hwm.json").read_bytes())

        # Reconcile MUST refuse (`reconcile_ambiguous`) and keep pending_actuation intact!
        with self.assertRaises(_DV.DeviceValidateError) as cm_amb:
            _DV.reconcile_device_actuation(st, applied="auto", allow_same_fs_anchor=True)
        self.assertEqual(cm_amb.exception.code, "reconcile_ambiguous")
        st_still = _DV.get_device_status(st, allow_same_fs_anchor=True, now=t2)
        self.assertIsNotNone(st_still["approval_store"]["pending_actuation_id"])

    def test_r4_l1_hold_show_is_strictly_non_mutating_on_state_lock(self) -> None:
        st, _anc = self._init_consented_device("state_r4_l1")
        proj_out = self.td / "r4_l1_proj.json"
        g1 = _goal_bytes(
            policy_tar_bytes=self.pt,
            service_cmd=["/usr/bin/demo", "--v1"],
            owner_key=self.owner_key,
            advisor_key=self.advisor_key,
        )
        r1 = _cut_release(self.td / "r4_l1_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)
        p1 = self._adopt_v1(st, rel_dir=r1, proj_out=proj_out)

        t2 = NOW + datetime.timedelta(minutes=5)
        en = _DV.issue_enrollment_nonce_for_device(
            st,
            grant_id="hw-l1",
            mode="hold-window",
            covered_signers=[self.advisor_key],
            grant_class="ordinary",
            developer_mode=False,
            ceremony_level="ordinary",
            hold_seconds=30,
            not_after="2027-01-01T00:00:00Z",
            allow_same_fs_anchor=True,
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
                "grant_id": "hw-l1",
                "generation": 1,
                "grant_state": "active",
                "nonce": en["nonce"],
                "mode": "hold-window",
                "covered_signers": [self.advisor_key],
                "class": "ordinary",
                "developer_mode": False,
                "hold_seconds": 30,
                "not_after": "2027-01-01T00:00:00Z",
            },
        )
        _DV.enroll_standing_grant(st, record_bytes=en_rec, allow_same_fs_anchor=True, now=t2)
        g2 = _goal_bytes(
            policy_tar_bytes=self.pt,
            service_cmd=["/usr/bin/demo", "--v2"],
            owner_key=self.owner_key,
            advisor_key=self.advisor_key,
        )
        r2 = _cut_release(self.td / "r4_l1_r2", kr=self.kr, release_version=2, policy_tar_bytes=self.pt, goal_bytes=g2, now=t2)
        app = _sign_approval_record(
            self.advisor_seed,
            {
                "schema_version": 9,
                "record_kind": "standing-application",
                "host": HOST_KEY,
                "signer": self.advisor_key,
                "sig_alg": "ed25519",
                "grant_id": "hw-l1",
                "generation": 1,
                "application_seq": 1,
                "enrollment_nonce": en["nonce"],
                "baseline_sha256": p1["proposed_sha256"],
                "proposed_sha256": _AE.canonical_sha256(json.loads(g2.decode("utf-8"))),
                "ceremony_class": "ordinary",
            },
        )
        _DV.accept_release(st, release_source=r2, record_bytes=app, projection_out=proj_out, allow_same_fs_anchor=True, now=t2)

        # 1. Permissive lock mode (0o644) MUST remain unchanged after hold-show!
        lock_file = st / "lock"
        os.chmod(os.fspath(lock_file), 0o644)
        entries_before = sorted(os.listdir(os.fspath(st)))
        show = _DV.render_hold_briefing_for_device(st, release_source=r2, allow_same_fs_anchor=True, now=t2)
        self.assertEqual(show["status"], "hold_briefing")
        self.assertEqual(os.stat(os.fspath(lock_file)).st_mode & 0o777, 0o644)
        self.assertEqual(sorted(os.listdir(os.fspath(st))), entries_before)

        # 2. Missing lock MUST fail closed (`integrity_error`) WITHOUT recreating lock!
        lock_file.unlink()
        with self.assertRaises(_DV.DeviceValidateError) as cm_ml:
            _DV.render_hold_briefing_for_device(st, release_source=r2, allow_same_fs_anchor=True, now=t2)
        self.assertEqual(cm_ml.exception.code, "integrity_error")
        self.assertFalse(lock_file.exists())

    # ------------------------------------------------------------------
    # R5 regression tests (covering every R4 finding H1-H5, M1-M6, L1)
    # ------------------------------------------------------------------

    def test_r5_h1_recovery_idempotent_after_witness_write_crash_preserves_intervening_state(self) -> None:
        st, anc = self._init_consented_device("state_r5_h1")
        assert anc is not None
        proj_out = self.td / "r5_h1_proj.json"
        g1 = _goal_bytes(
            policy_tar_bytes=self.pt,
            service_cmd=["/usr/bin/demo", "--v1"],
            owner_key=self.owner_key,
            advisor_key=self.advisor_key,
        )
        r1 = _cut_release(self.td / "r5_h1_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)
        self._adopt_v1(st, rel_dir=r1, proj_out=proj_out)

        # Lose store and corrupt anchor, then issue re-establish recovery challenge.
        shutil.rmtree(st / "approval")
        anc.write_bytes(b"{corrupt-r5-h1")
        os.chmod(os.fspath(anc), 0o600)
        rn = _DV.issue_recovery_nonce_for_device(
            st,
            reestablish_anchor=True,
            recovery_owner_keys=(self.owner_key,),
            allow_same_fs_anchor=True,
            now=NOW,
        )
        challenge_sidecar = anc.parent / f"{anc.name}.reestablish-challenge"
        self.assertTrue(challenge_sidecar.exists())

        rec = _sign_approval_record(
            self.owner_seed,
            {
                "schema_version": 9,
                "record_kind": "per-change",
                "host": HOST_KEY,
                "signer": self.owner_key,
                "sig_alg": "ed25519",
                "proposed_sha256": rn["baseline_sha256"],
                "nonce": rn["nonce"],
                "approval_seq": 1,
                "briefing_sha256": rn["recovery_action_sha256"],
                "verdict": "accept",
                "ceremony_class": "baseline",
            },
        )

        # Simulate crash immediately AFTER witness commit, BEFORE .reestablish-challenge unlink!
        def _crash_after_witness() -> None:
            raise RuntimeError("simulated power loss right after anchor witness commit")

        with self.assertRaises(RuntimeError):
            _DV.recover_approval_store(
                st,
                record_bytes=rec,
                reestablish_anchor=True,
                recovery_owner_keys=(self.owner_key,),
                allow_same_fs_anchor=True,
                now=NOW,
                after_witness_write_hook=_crash_after_witness,
            )
        # Witness IS committed with last_consumed_recovery_nonce AND stale sidecar STILL sits on disk!
        self.assertTrue(challenge_sidecar.exists())
        witness = json.loads(anc.read_text(encoding="utf-8"))
        self.assertEqual(witness["last_consumed_recovery_nonce"], rn["nonce"])

        # Perform an intervening store mutation (enroll a standing grant) BEFORE retrying recovery!
        t2 = NOW + datetime.timedelta(minutes=5)
        en = _DV.issue_enrollment_nonce_for_device(
            st,
            grant_id="grant-after-recov",
            mode="standing-approval",
            covered_signers=(self.advisor_key,),
            grant_class="ordinary",
            developer_mode=False,
            ceremony_level="ordinary",
            not_after="2027-01-01T00:00:00Z",
            allow_same_fs_anchor=True,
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
                "grant_id": "grant-after-recov",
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
        _DV.enroll_standing_grant(st, record_bytes=en_rec, allow_same_fs_anchor=True, now=t2)
        self.assertEqual(
            _DV.get_device_status(st, allow_same_fs_anchor=True, now=t2)["approval_store"]["active_grants"],
            1,
        )

        # Retrying the completed signed recovery MUST return already_recovered, clean up sidecar, and KEEP the grant!
        retry = _DV.recover_approval_store(
            st,
            record_bytes=rec,
            reestablish_anchor=True,
            recovery_owner_keys=(self.owner_key,),
            allow_same_fs_anchor=True,
            now=t2,
        )
        self.assertEqual(retry["status"], "already_recovered")
        self.assertFalse(challenge_sidecar.exists())
        self.assertEqual(
            _DV.get_device_status(st, allow_same_fs_anchor=True, now=t2)["approval_store"]["active_grants"],
            1,
        )

        # A DIFFERENT nonce on a healthy witness with reestablish_anchor=True MUST refuse anchor_healthy_exists!
        other_nonce = "9" * 64
        other_rec = _sign_approval_record(
            self.owner_seed,
            {
                "schema_version": 9,
                "record_kind": "per-change",
                "host": HOST_KEY,
                "signer": self.owner_key,
                "sig_alg": "ed25519",
                "proposed_sha256": rn["baseline_sha256"],
                "nonce": other_nonce,
                "approval_seq": 1,
                "briefing_sha256": rn["recovery_action_sha256"],
                "verdict": "accept",
                "ceremony_class": "baseline",
            },
        )
        with self.assertRaises(_DV.DeviceValidateError) as cm_ex:
            _DV.recover_approval_store(
                st,
                record_bytes=other_rec,
                reestablish_anchor=True,
                recovery_owner_keys=(self.owner_key,),
                allow_same_fs_anchor=True,
                now=t2,
            )
        self.assertEqual(cm_ex.exception.code, "anchor_healthy_exists")
        self.assertEqual(
            _DV.get_device_status(st, allow_same_fs_anchor=True, now=t2)["approval_store"]["active_grants"],
            1,
        )

    def test_r5_h2_reestablish_requires_oob_owner_and_legacy_witness_migrates_only_from_anchored_store(self) -> None:
        # Part A: Missing/corrupt anchor after rollback to pre-rotation snapshot MUST require out-of-band owners!
        st, anc = self._init_consented_device("state_r5_h2_a")
        assert anc is not None
        proj_out = self.td / "r5_h2_a_proj.json"
        owner2_seed, owner2_key = _mk_keypair(99)
        g1 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v1"], owner_key=self.owner_key)
        r1 = _cut_release(self.td / "r5_h2_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)
        self._adopt_v1(st, rel_dir=r1, proj_out=proj_out)

        # Simulate state-volume rollback (current/goal.json still lists retired self.owner_key) + missing anchor!
        shutil.rmtree(st / "approval")
        anc.unlink()

        # Without out-of-band recovery_owner_keys -> MUST refuse recovery_authority_required!
        with self.assertRaises(_DV.DeviceValidateError) as cm_req:
            _DV.issue_recovery_nonce_for_device(st, reestablish_anchor=True, allow_same_fs_anchor=True, now=NOW)
        self.assertEqual(cm_req.exception.code, "recovery_authority_required")

        # With out-of-band owner2_key -> retired self.owner_key MUST be refused (`signer_not_owner`)!
        rn = _DV.issue_recovery_nonce_for_device(
            st,
            reestablish_anchor=True,
            recovery_owner_keys=(owner2_key,),
            allow_same_fs_anchor=True,
            now=NOW,
        )
        retired_rec = _sign_approval_record(
            self.owner_seed,
            {
                "schema_version": 9,
                "record_kind": "per-change",
                "host": HOST_KEY,
                "signer": self.owner_key,
                "sig_alg": "ed25519",
                "proposed_sha256": rn["baseline_sha256"],
                "nonce": rn["nonce"],
                "approval_seq": 1,
                "briefing_sha256": rn["recovery_action_sha256"],
                "verdict": "accept",
                "ceremony_class": "baseline",
            },
        )
        with self.assertRaises(_DV.DeviceValidateError) as cm_ret:
            _DV.recover_approval_store(
                st,
                record_bytes=retired_rec,
                reestablish_anchor=True,
                recovery_owner_keys=(owner2_key,),
                allow_same_fs_anchor=True,
                now=NOW,
            )
        self.assertEqual(cm_ret.exception.code, "signer_not_owner")

        # Out-of-band owner2_key succeeds and pins [owner2_key] in the new witness!
        oob_rec = _sign_approval_record(
            owner2_seed,
            {
                "schema_version": 9,
                "record_kind": "per-change",
                "host": HOST_KEY,
                "signer": owner2_key,
                "sig_alg": "ed25519",
                "proposed_sha256": rn["baseline_sha256"],
                "nonce": rn["nonce"],
                "approval_seq": 1,
                "briefing_sha256": rn["recovery_action_sha256"],
                "verdict": "accept",
                "ceremony_class": "baseline",
            },
        )
        recov = _DV.recover_approval_store(
            st,
            record_bytes=oob_rec,
            reestablish_anchor=True,
            recovery_owner_keys=(owner2_key,),
            allow_same_fs_anchor=True,
            now=NOW,
        )
        self.assertEqual(recov["status"], "recovered")
        self.assertEqual(json.loads(anc.read_text(encoding="utf-8"))["pinned_owners"], [owner2_key])

        # Part B: Legacy healthy witness lacking `pinned_owners`:
        st_leg, anc_leg = self._init_consented_device("state_r5_h2_b")
        assert anc_leg is not None
        proj_leg = self.td / "r5_h2_b_proj.json"
        self._adopt_v1(st_leg, rel_dir=r1, proj_out=proj_leg)

        # Strip pinned_owners from witness and void store with matching anchor digest -> migrates from anchored store!
        store_file = sorted((st_leg / "approval" / "replay-store").glob("replay-store.v*.json"))[-1]
        store_doc = json.loads(store_file.read_text(encoding="utf-8"))
        store_doc["voided"] = True
        new_store_bytes = _AE.jcs_dumps(store_doc)
        store_file.write_bytes(new_store_bytes)
        os.chmod(os.fspath(store_file), 0o600)

        w_leg = json.loads(anc_leg.read_text(encoding="utf-8"))
        w_leg.pop("pinned_owners", None)
        w_leg["store_sha256"] = hashlib.sha256(new_store_bytes).hexdigest()
        anc_leg.write_bytes(_AE.jcs_dumps(w_leg))
        os.chmod(os.fspath(anc_leg), 0o600)

        rn_leg = _DV.issue_recovery_nonce_for_device(st_leg, allow_same_fs_anchor=True, now=NOW)
        self.assertIn("nonce", rn_leg)

        # If store is lost AND legacy witness lacks pinned_owners -> MUST refuse recovery_authority_unavailable!
        shutil.rmtree(st_leg / "approval")
        anc_leg.write_bytes(_AE.jcs_dumps(w_leg))
        os.chmod(os.fspath(anc_leg), 0o600)
        with self.assertRaises(_DV.DeviceValidateError) as cm_unav:
            _DV.issue_recovery_nonce_for_device(st_leg, allow_same_fs_anchor=True, now=NOW)
        self.assertEqual(cm_unav.exception.code, "recovery_authority_unavailable")

    def test_r5_h3_external_anchor_pin_fails_closed_when_offline_or_missing_locator(self) -> None:
        # Prepare a legacy push-only state directory (simulating a pre-enrollment state-volume restore!).
        st = self.td / "state_r5_h3"
        proj_out = self.td / "r5_h3_proj.json"
        _DV.init_device_state(
            st,
            bootstrap_root_bytes=self.kr["root_v1"],
            host_id="laptop1",
            host_key=HOST_KEY,
            expected_supervisor="systemd",
            now=NOW,
        )
        g1 = _goal_bytes(
            policy_tar_bytes=self.pt,
            service_cmd=["/usr/bin/demo", "--op1"],
            tier="operator",
            local_yes_required=False,
            owner_key=None,
        )
        r1 = _cut_release(self.td / "r5_h3_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)
        _DV.verify_and_apply_release(st, release_source=r1, projection_out=proj_out, allow_same_fs_anchor=True, now=NOW)

        t2 = NOW + datetime.timedelta(minutes=5)
        g2 = _goal_bytes(
            policy_tar_bytes=self.pt,
            service_cmd=["/usr/bin/demo", "--op2"],
            tier="operator",
            local_yes_required=False,
            owner_key=None,
        )
        r2 = _cut_release(self.td / "r5_h3_r2", kr=self.kr, release_version=2, policy_tar_bytes=self.pt, goal_bytes=g2, now=t2)

        old_loc_env = os.environ.get("TENDCF_ANCHOR_LOCATOR_FILE")
        old_anc_env = os.environ.get("TENDCF_ROLLBACK_ANCHOR")
        old_default_loc = _DV.DEFAULT_ANCHOR_LOCATOR_FILE
        try:
            os.environ.pop("TENDCF_ROLLBACK_ANCHOR", None)

            # 1. Missing explicitly configured TENDCF_ANCHOR_LOCATOR_FILE -> apply/status/run ALL refuse!
            os.environ["TENDCF_ANCHOR_LOCATOR_FILE"] = str(self.td / "missing_locator.path")
            for fn in (
                lambda: _DV.verify_and_apply_release(st, release_source=r2, projection_out=proj_out, allow_same_fs_anchor=True, now=t2),
                lambda: _DV.get_device_status(st, allow_same_fs_anchor=True, now=t2),
                lambda: _DV.run_converge(st, projection_out=proj_out, command=[sys.executable, "-I", "-S", "-c", "pass"], allow_same_fs_anchor=True, verified_policy_env_contract=True),
            ):
                with self.assertRaises(_DV.DeviceValidateError) as cm:
                    fn()
                self.assertEqual(cm.exception.code, "rollback_anchor_unavailable")

            # 2. Locator pointing to offline/unmounted anchor volume -> apply/status/run ALL refuse!
            loc_file = self.td / "locator_offline.path"
            offline_anchor = self.td / "unmounted_anchor_vol" / "host.anchor"
            loc_file.write_text(str(offline_anchor) + "\n", encoding="utf-8")
            os.chmod(os.fspath(loc_file), 0o600)
            os.environ["TENDCF_ANCHOR_LOCATOR_FILE"] = str(loc_file)
            for fn in (
                lambda: _DV.verify_and_apply_release(st, release_source=r2, projection_out=proj_out, allow_same_fs_anchor=True, now=t2),
                lambda: _DV.get_device_status(st, allow_same_fs_anchor=True, now=t2),
                lambda: _DV.run_converge(st, projection_out=proj_out, command=[sys.executable, "-I", "-S", "-c", "pass"], allow_same_fs_anchor=True, verified_policy_env_contract=True),
            ):
                with self.assertRaises(_DV.DeviceValidateError) as cm:
                    fn()
                self.assertEqual(cm.exception.code, "rollback_anchor_unavailable")

            # 3. Conflicting TENDCF_ANCHOR_LOCATOR_FILE and DEFAULT_ANCHOR_LOCATOR_FILE -> refuses rollback_anchor_conflict!
            sys_loc = self.td / "sys_locator.path"
            anc_dir_b = self.td / "anc_dir_b"
            anc_dir_b.mkdir(mode=0o700)
            os.chmod(os.fspath(anc_dir_b), 0o700)
            sys_loc.write_text(str(anc_dir_b / "other.anchor") + "\n", encoding="utf-8")
            os.chmod(os.fspath(sys_loc), 0o600)
            _DV.DEFAULT_ANCHOR_LOCATOR_FILE = sys_loc
            with self.assertRaises(_DV.DeviceValidateError) as cm_conf:
                _DV.verify_and_apply_release(st, release_source=r2, projection_out=proj_out, allow_same_fs_anchor=True, now=t2)
            self.assertEqual(cm_conf.exception.code, "rollback_anchor_conflict")

            # 4. With no external pin configured, genuinely never-enrolled legacy push-only device STILL works!
            _DV.DEFAULT_ANCHOR_LOCATOR_FILE = self.td / "nonexistent_default_locator.path"
            os.environ.pop("TENDCF_ANCHOR_LOCATOR_FILE", None)
            res2 = _DV.verify_and_apply_release(st, release_source=r2, projection_out=proj_out, allow_same_fs_anchor=True, now=t2)
            self.assertEqual(res2["status"], "applied")
            rc, _ = _DV.run_converge(
                st, projection_out=proj_out, command=[sys.executable, "-I", "-S", "-c", "pass"], allow_same_fs_anchor=True, verified_policy_env_contract=True
            )
            self.assertEqual(rc, 0)
        finally:
            _DV.DEFAULT_ANCHOR_LOCATOR_FILE = old_default_loc
            if old_loc_env is None:
                os.environ.pop("TENDCF_ANCHOR_LOCATOR_FILE", None)
            else:
                os.environ["TENDCF_ANCHOR_LOCATOR_FILE"] = old_loc_env
            if old_anc_env is None:
                os.environ.pop("TENDCF_ROLLBACK_ANCHOR", None)
            else:
                os.environ["TENDCF_ROLLBACK_ANCHOR"] = old_anc_env

    def test_r5_h4_hold_confirm_requires_hold_id_in_api_and_cli(self) -> None:
        st, anc = self._init_consented_device("state_r5_h4")
        assert anc is not None
        proj_out = self.td / "r5_h4_proj.json"
        g1 = _goal_bytes(
            policy_tar_bytes=self.pt,
            service_cmd=["/usr/bin/demo", "--v1"],
            owner_key=self.owner_key,
            advisor_key=self.advisor_key,
        )
        r1 = _cut_release(self.td / "r5_h4_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)
        p1 = self._adopt_v1(st, rel_dir=r1, proj_out=proj_out)

        t2 = NOW + datetime.timedelta(minutes=5)
        en = _DV.issue_enrollment_nonce_for_device(
            st,
            grant_id="hw-r5-h4",
            mode="hold-window",
            covered_signers=(self.advisor_key,),
            grant_class="ordinary",
            developer_mode=False,
            ceremony_level="ordinary",
            hold_seconds=30,
            not_after="2027-01-01T00:00:00Z",
            allow_same_fs_anchor=True,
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
                "grant_id": "hw-r5-h4",
                "generation": 1,
                "grant_state": "active",
                "nonce": en["nonce"],
                "mode": "hold-window",
                "covered_signers": [self.advisor_key],
                "class": "ordinary",
                "developer_mode": False,
                "hold_seconds": 30,
                "not_after": "2027-01-01T00:00:00Z",
            },
        )
        _DV.enroll_standing_grant(st, record_bytes=en_rec, allow_same_fs_anchor=True, now=t2)
        g2 = _goal_bytes(
            policy_tar_bytes=self.pt,
            service_cmd=["/usr/bin/demo", "--v2"],
            owner_key=self.owner_key,
            advisor_key=self.advisor_key,
        )
        r2 = _cut_release(self.td / "r5_h4_r2", kr=self.kr, release_version=2, policy_tar_bytes=self.pt, goal_bytes=g2, now=t2)
        app = _sign_approval_record(
            self.advisor_seed,
            {
                "schema_version": 9,
                "record_kind": "standing-application",
                "host": HOST_KEY,
                "signer": self.advisor_key,
                "sig_alg": "ed25519",
                "grant_id": "hw-r5-h4",
                "generation": 1,
                "application_seq": 1,
                "enrollment_nonce": en["nonce"],
                "baseline_sha256": p1["proposed_sha256"],
                "proposed_sha256": _AE.canonical_sha256(json.loads(g2.decode("utf-8"))),
                "ceremony_class": "ordinary",
            },
        )
        _DV.accept_release(st, release_source=r2, record_bytes=app, projection_out=proj_out, allow_same_fs_anchor=True, now=t2)
        show = _DV.render_hold_briefing_for_device(st, release_source=r2, allow_same_fs_anchor=True, now=t2)
        self.assertFalse(show["displayed"])

        # 1. Python API omitting hold_id MUST refuse `missing_hold_id` and keep displayed=False!
        with self.assertRaises(_DV.DeviceValidateError) as cm_miss:
            _DV.confirm_hold_display_for_device(
                st,
                release_source=r2,
                briefing_sha256=show["briefing_sha256"],
                hold_id=None,
                now_mono=100.0,
                boot_epoch="boot-1",
                allow_same_fs_anchor=True,
                now=t2,
            )
        self.assertEqual(cm_miss.exception.code, "missing_hold_id")
        self.assertFalse(_DV.render_hold_briefing_for_device(st, release_source=r2, allow_same_fs_anchor=True, now=t2)["displayed"])

        # 2. CLI omitting --hold-id MUST fail with argparse usage error (rc=2) and keep displayed=False!
        env = dict(os.environ)
        env["TENDCF_ALLOW_SIMULATED_ANCHOR"] = "1"
        proc = subprocess.run(
            [
                sys.executable, "-I", "-S", "-W", "error", str(REPO / "tools" / "tendcf_validate.py"),
                "hold-confirm", "--state-dir", str(st), "--release-dir", str(r2),
                "--briefing-sha256", show["briefing_sha256"],
                "--now", _TUF.format_utc_timestamp(t2), "--now-mono", "100.0", "--boot-epoch", "boot-1",
            ],
            capture_output=True,
            text=True,
            env=env,
        )
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("--hold-id", proc.stderr)
        self.assertFalse(_DV.render_hold_briefing_for_device(st, release_source=r2, allow_same_fs_anchor=True, now=t2)["displayed"])

        # 3. Supplying exact hold_id succeeds!
        conf = _DV.confirm_hold_display_for_device(
            st,
            release_source=r2,
            briefing_sha256=show["briefing_sha256"],
            hold_id=show["hold_id"],
            now_mono=100.0,
            boot_epoch="boot-1",
            allow_same_fs_anchor=True,
            now=t2,
        )
        self.assertEqual(conf["status"], "hold_displayed")

    def test_r5_h5_reconcile_compares_full_8_field_hwm_not_targets_only(self) -> None:
        st, _anc = self._init_consented_device("state_r5_h5")
        proj_out = self.td / "r5_h5_proj.json"
        g1 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v1"], owner_key=self.owner_key)
        r1 = _cut_release(self.td / "r5_h5_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)
        self._adopt_v1(st, rel_dir=r1, proj_out=proj_out)

        # Two valid metadata states sharing IDENTICAL targets.json (v2) but DIFFERENT snapshot/timestamp versions!
        t2 = NOW + datetime.timedelta(minutes=5)
        g2 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v2"], owner_key=self.owner_key)
        r2_low = _cut_release(
            self.td / "r5_h5_r2_low",
            kr=self.kr,
            release_version=2,
            snapshot_version=2,
            timestamp_version=2,
            policy_tar_bytes=self.pt,
            goal_bytes=g2,
            now=t2,
        )
        r2_high = _cut_release(
            self.td / "r5_h5_r2_high",
            kr=self.kr,
            release_version=2,
            snapshot_version=5,
            timestamp_version=5,
            reuse_targets_from=r2_low,
            policy_tar_bytes=self.pt,
            goal_bytes=g2,
            now=t2,
        )

        # Accept r2_high, interrupting right after current swap (so pending_actuation records hwm v5/v5).
        p2 = _DV.propose_release(st, release_source=r2_high, allow_same_fs_anchor=True, now=t2)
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
                "verdict": "accept",
                "ceremony_class": "ordinary",
            },
        )
        with self.assertRaises(RuntimeError):
            _DV.accept_release(
                st,
                release_source=r2_high,
                record_bytes=rec2,
                projection_out=proj_out,
                allow_same_fs_anchor=True,
                now=t2,
                after_current_swap_hook=lambda: (_ for _ in ()).throw(RuntimeError("crash before finalize")),
            )

        # Downgrade hwm.json on disk to r2_low's snapshot/timestamp (v2/v2) while keeping targets v2 + sha256 identical!
        hwm_path = st / "hwm.json"
        hwm_doc = json.loads(hwm_path.read_text(encoding="utf-8"))
        hwm_doc["snapshot_version"] = 2
        hwm_doc["snapshot_sha256"] = _TUF.sha256_hex((r2_low / "snapshot.json").read_bytes())
        hwm_doc["timestamp_version"] = 2
        hwm_doc["timestamp_sha256"] = _TUF.sha256_hex((r2_low / "timestamp.json").read_bytes())
        hwm_path.write_bytes(_TUF.jcs_bytes(hwm_doc))

        # Reconcile MUST refuse `reconcile_ambiguous` instead of falsely promoting with lower rollback floors!
        with self.assertRaises(_DV.DeviceValidateError) as cm_amb:
            _DV.reconcile_device_actuation(
                st,
                applied="auto",
                projection_out=proj_out,
                allow_same_fs_anchor=True,
            )
        self.assertEqual(cm_amb.exception.code, "reconcile_ambiguous")

    def test_r5_m1_injected_anchor_checked_against_device_config_and_nonfile_rejected_when_file_pinned(self) -> None:
        st, anc = self._init_consented_device("state_r5_m1")
        assert anc is not None
        g1 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v1"], owner_key=self.owner_key)
        r1 = _cut_release(self.td / "r5_m1_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)

        # 1. Conflicting injected FileRollbackAnchor vs device-config.json -> rollback_anchor_conflict!
        alt_dir = self.td / "r5_m1_alt_anchor_dir"
        alt_dir.mkdir(mode=0o700)
        os.chmod(os.fspath(alt_dir), 0o700)
        conflicting_file_anchor = _AE.FileRollbackAnchor(alt_dir / "different.json")
        with self.assertRaises(_DV.DeviceValidateError) as cm_fc:
            _DV.propose_release(
                st,
                release_source=r1,
                rollback_anchor=conflicting_file_anchor,
                allow_same_fs_anchor=True,
                now=NOW,
            )
        self.assertEqual(cm_fc.exception.code, "rollback_anchor_conflict")

        # 2. Non-file (hardware/in-memory) RollbackAnchor when device-config.json pins a file anchor -> rollback_anchor_conflict!
        class _MemAnchor:
            def __init__(self) -> None:
                self._val: tuple[int, str] | None = None

            def read(self) -> tuple[int, str] | None:
                return self._val

            def write(self, gen: int, sha: str, expected_prior: tuple[int, str] | None = None) -> None:
                self._val = (gen, sha)

        with self.assertRaises(_DV.DeviceValidateError) as cm_nf:
            _DV.propose_release(
                st,
                release_source=r1,
                rollback_anchor=_MemAnchor(),
                allow_same_fs_anchor=True,
                now=NOW,
            )
        self.assertEqual(cm_nf.exception.code, "rollback_anchor_conflict")

    def test_r5_m2_reestablish_refuses_oversize_and_wrong_mode_foreign_or_corrupt_anchor_intact(self) -> None:
        st, anc = self._init_consented_device("state_r5_m2")
        assert anc is not None
        proj_out = self.td / "r5_m2_proj.json"
        g1 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v1"], owner_key=self.owner_key)
        r1 = _cut_release(self.td / "r5_m2_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)
        self._adopt_v1(st, rel_dir=r1, proj_out=proj_out)
        shutil.rmtree(st / "approval")

        # 1. Oversize file (> 65536 bytes) -> refuses anchor_oversize_unrecoverable, bytes intact!
        oversize = b"X" * (_AE.MAX_ANCHOR_FILE_BYTES + 128)
        anc.write_bytes(oversize)
        os.chmod(os.fspath(anc), 0o600)
        with self.assertRaises(_DV.DeviceValidateError) as cm_ov:
            _DV.issue_recovery_nonce_for_device(
                st,
                reestablish_anchor=True,
                recovery_owner_keys=(self.owner_key,),
                allow_same_fs_anchor=True,
                now=NOW,
            )
        self.assertEqual(cm_ov.exception.code, "anchor_oversize_unrecoverable")
        self.assertEqual(anc.read_bytes(), oversize)

        # 2. Foreign witness with permissive mode 0o644 -> refuses anchor_host_mismatch, bytes & mode intact!
        foreign_bytes = _AE.jcs_dumps(
            {
                "host_key": "ed25519:" + "e" * 64,
                "enrolled": True,
                "pinned_owners": [self.other_key],
                "recovery_epoch": 0,
                "store_generation": 3,
                "store_sha256": "a" * 64,
            }
        )
        anc.write_bytes(foreign_bytes)
        os.chmod(os.fspath(anc), 0o644)
        with self.assertRaises(_DV.DeviceValidateError) as cm_for:
            _DV.issue_recovery_nonce_for_device(
                st,
                reestablish_anchor=True,
                recovery_owner_keys=(self.owner_key,),
                allow_same_fs_anchor=True,
                now=NOW,
            )
        self.assertEqual(cm_for.exception.code, "anchor_host_mismatch")
        self.assertEqual(anc.read_bytes(), foreign_bytes)
        self.assertEqual(os.stat(os.fspath(anc)).st_mode & 0o777, 0o644)

        # 3. Non-foreign corrupt file with permissive mode 0o644 -> refuses anchor_mode_unsafe, bytes & mode intact!
        corrupt = b"{not-json-corrupt"
        anc.write_bytes(corrupt)
        os.chmod(os.fspath(anc), 0o644)
        with self.assertRaises(_DV.DeviceValidateError) as cm_mode:
            _DV.issue_recovery_nonce_for_device(
                st,
                reestablish_anchor=True,
                recovery_owner_keys=(self.owner_key,),
                allow_same_fs_anchor=True,
                now=NOW,
            )
        self.assertEqual(cm_mode.exception.code, "anchor_mode_unsafe")
        self.assertEqual(anc.read_bytes(), corrupt)
        self.assertEqual(os.stat(os.fspath(anc)).st_mode & 0o777, 0o644)

    def test_r5_m3_undated_legacy_nonces_expire_and_default_issuance_stamps_issued_at(self) -> None:
        store_dir = self.td / "r5_m3_store"
        store_dir.mkdir(mode=0o700)
        os.chmod(os.fspath(store_dir), 0o700)
        anc_dir = self.td / "r5_m3_anc"
        anc_dir.mkdir(mode=0o700)
        os.chmod(os.fspath(anc_dir), 0o700)
        anchor = _AE.FileRollbackAnchor(anc_dir / "a.json")
        store = _AE.ReplayStore.provision(store_dir, HOST_KEY, anchor=anchor)
        enf = _AE.ApprovalEnforcer(HOST_KEY, store, clock_fn=lambda: NOW)

        # 1. Default issuance API (now_utc=None) ALWAYS stamps `issued_at`!
        g1_doc = json.loads(
            _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v1"], owner_key=self.owner_key).decode("utf-8")
        )
        pc_nonce = enf.issue_per_change_nonce(
            proposed_sha256=_AE.canonical_sha256(g1_doc),
            ceremony_class="baseline",
        )
        en_nonce = enf.issue_enrollment_nonce(
            grant_id="g-m3",
            mode="standing-approval",
            covered_signers=[self.advisor_key],
            grant_class="ordinary",
            developer_mode=False,
            ceremony_level="ordinary",
            hold_seconds=None,
            not_after="2027-01-01T00:00:00Z",
        )
        snap = store.snapshot()
        self.assertIn("issued_at", snap["outstanding_nonces"][pc_nonce])
        self.assertIsInstance(snap["outstanding_nonces"][pc_nonce]["issued_at"], str)
        self.assertIn("issued_at", snap["outstanding_nonces"][en_nonce])
        self.assertIsInstance(snap["outstanding_nonces"][en_nonce]["issued_at"], str)

        # 2. Inject an undated legacy nonce (missing `issued_at`) into persisted store + update anchor digest!
        legacy_nonce = "c" * 64
        store_file = sorted(store_dir.glob("replay-store.v*.json"))[-1]
        raw_doc = json.loads(store_file.read_text(encoding="utf-8"))
        raw_doc["outstanding_nonces"][legacy_nonce] = {
            "kind": "per-change",
            "proposed_sha256": _AE.canonical_sha256(g1_doc),
            "baseline_sha256": None,
            "ceremony_class": "baseline",
        }
        updated_bytes = _AE.jcs_dumps(raw_doc)
        store_file.write_bytes(updated_bytes)
        os.chmod(os.fspath(store_file), 0o600)
        anchor_file = anc_dir / "a.json"
        anc_doc = json.loads(anchor_file.read_text(encoding="utf-8"))
        anc_doc["store_sha256"] = hashlib.sha256(updated_bytes).hexdigest()
        anchor_file.write_bytes(_AE.jcs_dumps(anc_doc))
        os.chmod(os.fspath(anchor_file), 0o600)

        # Attempting to consume the undated legacy nonce refuses `nonce_expired`!
        legacy_rec = _sign_approval_record(
            self.owner_seed,
            {
                "schema_version": 9,
                "record_kind": "per-change",
                "host": HOST_KEY,
                "signer": self.owner_key,
                "sig_alg": "ed25519",
                "proposed_sha256": _AE.canonical_sha256(g1_doc),
                "nonce": legacy_nonce,
                "approval_seq": 1,
                "verdict": "accept",
                "ceremony_class": "baseline",
            },
        )
        with self.assertRaises(_AE.EnforcementError) as cm_exp:
            enf.process_per_change(
                legacy_rec,
                proposed_goal=g1_doc,
                diff=None,
                now_utc=NOW,
                bootstrap_owner_keys=(self.owner_key,),
            )
        self.assertEqual(cm_exp.exception.code, "nonce_expired")

        # Issuing a fresh nonce automatically prunes the undated legacy entry!
        enf.issue_per_change_nonce(
            proposed_sha256=_AE.canonical_sha256(g1_doc),
            ceremony_class="baseline",
            now_utc=NOW,
        )
        self.assertNotIn(legacy_nonce, store.snapshot()["outstanding_nonces"])

    def test_r5_m4_legacy_device_tx_without_prior_hwm_refuses_reconcile_ambiguous(self) -> None:
        st, anc = self._init_consented_device("state_r5_m4")
        assert anc is not None
        proj_out = self.td / "r5_m4_proj.json"
        g1 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v1"], owner_key=self.owner_key)
        r1 = _cut_release(self.td / "r5_m4_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)
        self._adopt_v1(st, rel_dir=r1, proj_out=proj_out)

        t2 = NOW + datetime.timedelta(minutes=5)
        g2 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v2"], owner_key=self.owner_key)
        r2 = _cut_release(self.td / "r5_m4_r2", kr=self.kr, release_version=2, policy_tar_bytes=self.pt, goal_bytes=g2, now=t2)
        p2 = _DV.propose_release(st, release_source=r2, allow_same_fs_anchor=True, now=t2)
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
                "verdict": "accept",
                "ceremony_class": "ordinary",
            },
        )
        # Crash BEFORE current swap so baseline v1 remains active with pending_actuation set!
        with self.assertRaises(RuntimeError):
            _DV.accept_release(
                st,
                release_source=r2,
                record_bytes=rec2,
                projection_out=proj_out,
                allow_same_fs_anchor=True,
                now=t2,
                before_apply_hook=lambda: (_ for _ in ()).throw(RuntimeError("crash before swap")),
            )

        # Strip prior_hwm and prior_gen_name from pending_actuation.device_tx (legacy R3 shape) and sync anchor digest!
        store_file = sorted((st / "approval" / "replay-store").glob("replay-store.v*.json"))[-1]
        store_doc = json.loads(store_file.read_text(encoding="utf-8"))
        dtx = store_doc["pending_actuation"]["device_tx"]
        dtx.pop("prior_hwm", None)
        dtx.pop("prior_gen_name", None)
        new_store_bytes = _AE.jcs_dumps(store_doc)
        store_file.write_bytes(new_store_bytes)
        os.chmod(os.fspath(store_file), 0o600)

        w_doc = json.loads(anc.read_text(encoding="utf-8"))
        w_doc["store_sha256"] = hashlib.sha256(new_store_bytes).hexdigest()
        anc.write_bytes(_AE.jcs_dumps(w_doc))
        os.chmod(os.fspath(anc), 0o600)

        # Reconcile MUST fail closed with reconcile_ambiguous and keep pending_actuation intact!
        with self.assertRaises(_DV.DeviceValidateError) as cm_amb:
            _DV.reconcile_device_actuation(
                st,
                applied="auto",
                projection_out=proj_out,
                allow_same_fs_anchor=True,
            )
        self.assertEqual(cm_amb.exception.code, "reconcile_ambiguous")
        self.assertIsNotNone(
            _DV.get_device_status(st, allow_same_fs_anchor=True, now=t2)["approval_store"]["pending_actuation_id"]
        )

    def test_r5_m5_anchor_witness_size_budget_exact_boundary_refuses_before_reservation(self) -> None:
        st, anc = self._init_consented_device("state_r5_m5")
        assert anc is not None
        proj_out = self.td / "r5_m5_proj.json"
        g1 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v1"], owner_key=self.owner_key)
        r1 = _cut_release(self.td / "r5_m5_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)
        self._adopt_v1(st, rel_dir=r1, proj_out=proj_out)

        cfg = _DV._load_device_config(st)

        def _make_owners(n: int) -> list[str]:
            keys = [self.owner_key]
            for i in range(n - 1):
                keys.append("ed25519:" + f"{i + 1:064x}")
            return keys

        # Binary search the exact largest owner count N that fits inside MAX_ANCHOR_FILE_BYTES (65536)!
        lo, hi = 1, 1200
        while lo < hi:
            mid = (lo + hi + 1) // 2
            try:
                _DV._validate_anchor_witness_size_budget(cfg, owners=_make_owners(mid))
                lo = mid
            except _DV.DeviceValidateError:
                hi = mid - 1
        max_n = lo
        # Confirm exact boundary: max_n accepted, max_n + 1 rejected!
        _DV._validate_anchor_witness_size_budget(cfg, owners=_make_owners(max_n))
        with self.assertRaises(_DV.DeviceValidateError) as cm_over:
            _DV._validate_anchor_witness_size_budget(cfg, owners=_make_owners(max_n + 1))
        self.assertEqual(cm_over.exception.code, "anchor_size_cap_exceeded")

        def _goal_with_owners(owners: list[str], cmd: str) -> bytes:
            doc = json.loads(g1.decode("utf-8"))
            doc["domains"]["device-trust"]["entries"]["advisor-key"] = {
                k: {"role": "owner", "state": "present"} for k in owners
            }
            doc["domains"]["supervision"]["entries"]["service"]["com.tendcf.demo.main"]["command"] = [
                "/usr/bin/demo",
                cmd,
            ]
            return _TUF.jcs_bytes(doc)

        # Over-limit (max_n + 1) goal MUST refuse `anchor_size_cap_exceeded` BEFORE any store or anchor mutation!
        t2 = NOW + datetime.timedelta(minutes=5)
        g_over = _goal_with_owners(_make_owners(max_n + 1), "--over")
        r_over = _cut_release(self.td / "r5_m5_over", kr=self.kr, release_version=2, policy_tar_bytes=self.pt, goal_bytes=g_over, now=t2)
        anc_before = anc.read_bytes()
        with self.assertRaises(_DV.DeviceValidateError) as cm_prop:
            _DV.propose_release(st, release_source=r_over, allow_same_fs_anchor=True, now=t2)
        self.assertEqual(cm_prop.exception.code, "anchor_size_cap_exceeded")
        self.assertEqual(anc.read_bytes(), anc_before)

        # Exact max_n goal SUCCEEDS through propose + accept and produces a readable anchor <= MAX_ANCHOR_FILE_BYTES!
        g_ok = _goal_with_owners(_make_owners(max_n), "--ok-max")
        r_ok = _cut_release(self.td / "r5_m5_ok", kr=self.kr, release_version=2, policy_tar_bytes=self.pt, goal_bytes=g_ok, now=t2)
        p_ok = _DV.propose_release(st, release_source=r_ok, allow_same_fs_anchor=True, now=t2)
        rec_ok = _sign_approval_record(
            self.owner_seed,
            {
                "schema_version": 9,
                "record_kind": "per-change",
                "host": HOST_KEY,
                "signer": self.owner_key,
                "sig_alg": "ed25519",
                "baseline_sha256": p_ok["baseline_sha256"],
                "proposed_sha256": p_ok["proposed_sha256"],
                "nonce": p_ok["nonce"],
                "approval_seq": 2,
                "verdict": "accept",
                "ceremony_class": "privileged",
            },
        )
        res_ok = _DV.accept_release(
            st,
            release_source=r_ok,
            record_bytes=rec_ok,
            projection_out=proj_out,
            allow_same_fs_anchor=True,
            now=t2,
        )
        self.assertEqual(res_ok["status"], "applied")
        self.assertLessEqual(len(anc.read_bytes()), _AE.MAX_ANCHOR_FILE_BYTES)
        self.assertEqual(len(json.loads(anc.read_text(encoding="utf-8"))["pinned_owners"]), max_n)

    def test_r5_m6_refresh_rechecks_tuf_expiry_at_decision_time(self) -> None:
        st, anc = self._init_consented_device("state_r5_m6")
        assert anc is not None
        proj_out = self.td / "r5_m6_proj.json"
        g1 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v1"], owner_key=self.owner_key)
        r1 = _cut_release(self.td / "r5_m6_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)
        self._adopt_v1(st, rel_dir=r1, proj_out=proj_out)

        # Metadata-only refresh (identical goal + policy) with timestamp expiring at t2 + 24h!
        t2 = NOW + datetime.timedelta(hours=1)
        r2 = _cut_release(
            self.td / "r5_m6_r2",
            kr=self.kr,
            release_version=1,
            snapshot_version=2,
            timestamp_version=2,
            reuse_targets_from=r1,
            policy_tar_bytes=self.pt,
            goal_bytes=g1,
            now=t2,
        )
        hwm_before = (st / "hwm.json").read_bytes()
        anc_before = anc.read_bytes()

        # Clock is fresh at verification (t2) and crosses timestamp expiry (+25h) before reservation/commit!
        ticks = iter([t2, t2 + datetime.timedelta(hours=25)])
        with self.assertRaises(_DV.DeviceValidateError) as cm_exp:
            _DV.refresh_metadata_for_device(
                st,
                release_source=r2,
                projection_out=proj_out,
                allow_same_fs_anchor=True,
                clock_fn=lambda: next(ticks),
            )
        self.assertEqual(cm_exp.exception.code, "tuf_expired")
        self.assertEqual((st / "hwm.json").read_bytes(), hwm_before)
        self.assertEqual(anc.read_bytes(), anc_before)

    def test_r5_l1_cli_non_utf8_anchor_locator_returns_structured_rollback_anchor_invalid(self) -> None:
        st, _anc = self._init_consented_device("state_r5_l1")
        bad_loc = self.td / "bad_utf8_locator.path"
        bad_loc.write_bytes(b"\xff\xfe/tmp/anchor\n")
        os.chmod(os.fspath(bad_loc), 0o600)

        env = dict(os.environ)
        env["TENDCF_ALLOW_SIMULATED_ANCHOR"] = "1"
        env["TENDCF_ANCHOR_LOCATOR_FILE"] = str(bad_loc)
        proc = subprocess.run(
            [
                sys.executable, "-I", "-S", "-W", "error", str(REPO / "tools" / "tendcf_validate.py"),
                "status", "--state-dir", str(st),
            ],
            capture_output=True,
            text=True,
            env=env,
        )
        self.assertNotEqual(proc.returncode, 0)
        payload = json.loads(proc.stderr or proc.stdout)
        self.assertEqual(payload["code"], "rollback_anchor_invalid")

    # ------------------------------------------------------------------
    # R6 regression tests (covering every R5 finding H1-H4, M1-M4, L1)
    # ------------------------------------------------------------------

    def test_r6_h1_same_target_refresh_routes_through_anchor_blocks_rollback_and_reconciles_output_cut(self) -> None:
        st, anc = self._init_consented_device("state_r6_h1")
        assert anc is not None
        proj_out = self.td / "r6_h1_proj.json"
        pol_link = self.td / "r6_h1_pol"
        g1 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v1"], owner_key=self.owner_key)
        r1 = _cut_release(self.td / "r6_h1_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)
        self._adopt_v1(st, rel_dir=r1, proj_out=proj_out, pol_link=pol_link)

        # Snapshot entire pre-refresh state volume (v1 HWM + v1 store)!
        pre_refresh_vol = self.td / "r6_h1_pre_refresh"
        shutil.copytree(st, pre_refresh_vol, symlinks=True)

        # Build same-target metadata-only refresh (identical targets.json v1, newer snapshot=2 & timestamp=2)!
        t2 = NOW + datetime.timedelta(hours=1)
        r1_ref = _cut_release(
            self.td / "r6_h1_ref",
            kr=self.kr,
            release_version=1,
            snapshot_version=2,
            timestamp_version=2,
            reuse_targets_from=r1,
            policy_tar_bytes=self.pt,
            goal_bytes=g1,
            now=t2,
        )

        # 1. Simulate power cut right after HWM advance BEFORE promised outputs are updated!
        proj_out.unlink()
        pol_link.unlink()
        with self.assertRaises(RuntimeError):
            _DV.refresh_metadata_for_device(
                st,
                release_source=r1_ref,
                projection_out=proj_out,
                policy_symlink=pol_link,
                allow_same_fs_anchor=True,
                now=t2,
                after_hwm_hook=lambda: (_ for _ in ()).throw(RuntimeError("power cut before outputs published")),
            )
        # Outputs were not published yet and pending_actuation IS persisted in anchored store!
        self.assertFalse(proj_out.exists())
        self.assertIsNotNone(
            _DV.get_device_status(st, allow_same_fs_anchor=True, now=t2)["approval_store"]["pending_actuation_id"]
        )

        # Reconcile rolls forward, publishes promised outputs, clears pending, and pins full HWM v2/v2!
        rec = _DV.reconcile_device_actuation(
            st,
            applied="auto",
            projection_out=proj_out,
            policy_symlink=pol_link,
            allow_same_fs_anchor=True,
        )
        self.assertEqual(rec["status"], "promoted")
        self.assertTrue(proj_out.exists())
        self.assertTrue(pol_link.is_symlink())
        self.assertEqual(json.loads(anc.read_text(encoding="utf-8"))["pinned_hwm"]["timestamp_version"], 2)

        # 2. Restoring pre-refresh state volume against post-refresh independent anchor MUST fail closed!
        saved_post_refresh = self.td / "r6_h1_post_refresh"
        shutil.copytree(st, saved_post_refresh, symlinks=True)
        saved_post_refresh_anc = anc.read_bytes()
        shutil.rmtree(st)
        shutil.copytree(pre_refresh_vol, st, symlinks=True)
        os.chmod(os.fspath(st), 0o700)

        with self.assertRaises(_DV.DeviceValidateError):
            _DV.get_device_status(st, allow_same_fs_anchor=True, now=t2)
        with self.assertRaises(_DV.DeviceValidateError):
            _DV.run_converge(
                st, projection_out=proj_out, command=[sys.executable, "-I", "-S", "-c", "pass"], allow_same_fs_anchor=True, verified_policy_env_contract=True
            )
        # Even recovery onto the rolled-back pre-refresh HWM refuses (`recovery_hwm_mismatch`)!
        with self.assertRaises(_DV.DeviceValidateError) as cm_rhwm:
            _DV.issue_recovery_nonce_for_device(st, allow_same_fs_anchor=True, now=t2)
        self.assertEqual(cm_rhwm.exception.code, "recovery_hwm_mismatch")

        # 3. Restoring ONLY hwm.json (with refreshed store & matching anchor intact) refuses `approval_hwm_mismatch`!
        shutil.rmtree(st)
        shutil.copytree(saved_post_refresh, st, symlinks=True)
        os.chmod(os.fspath(st), 0o700)
        anc.write_bytes(saved_post_refresh_anc)
        os.chmod(os.fspath(anc), 0o600)
        (st / "hwm.json").write_bytes((pre_refresh_vol / "hwm.json").read_bytes())
        os.chmod(os.fspath(st / "hwm.json"), 0o600)
        with self.assertRaises(_DV.DeviceValidateError) as cm_hm:
            _DV.get_device_status(st, allow_same_fs_anchor=True, now=t2)
        self.assertEqual(cm_hm.exception.code, "approval_hwm_mismatch")

    def test_r6_h2_reestablish_binds_canonical_recovery_owners_in_challenge_and_digest(self) -> None:
        st, anc = self._init_consented_device("state_r6_h2")
        assert anc is not None
        proj_out = self.td / "r6_h2_proj.json"
        owner2_seed, owner2_key = _mk_keypair(98)
        g1 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v1"], owner_key=self.owner_key)
        r1 = _cut_release(self.td / "r6_h2_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)
        self._adopt_v1(st, rel_dir=r1, proj_out=proj_out)

        shutil.rmtree(st / "approval")
        anc.write_bytes(b"{corrupt-r6-h2")
        os.chmod(os.fspath(anc), 0o600)

        rn = _DV.issue_recovery_nonce_for_device(
            st,
            reestablish_anchor=True,
            recovery_owner_keys=(self.owner_key,),
            allow_same_fs_anchor=True,
            now=NOW,
        )
        self.assertEqual(rn["recovery_owners"], [self.owner_key])
        self.assertIn("recovery_owners_sha256", rn)

        rec_owner1 = _sign_approval_record(
            self.owner_seed,
            {
                "schema_version": 9,
                "record_kind": "per-change",
                "host": HOST_KEY,
                "signer": self.owner_key,
                "sig_alg": "ed25519",
                "proposed_sha256": rn["baseline_sha256"],
                "nonce": rn["nonce"],
                "approval_seq": 1,
                "briefing_sha256": rn["recovery_action_sha256"],
                "verdict": "accept",
                "ceremony_class": "baseline",
            },
        )

        # 1. Adding an extra owner key at delivery MUST refuse `recovery_owners_mismatch`!
        with self.assertRaises(_DV.DeviceValidateError) as cm_add:
            _DV.recover_approval_store(
                st,
                record_bytes=rec_owner1,
                reestablish_anchor=True,
                recovery_owner_keys=(self.owner_key, owner2_key),
                allow_same_fs_anchor=True,
                now=NOW,
            )
        self.assertEqual(cm_add.exception.code, "recovery_owners_mismatch")
        self.assertFalse((st / "approval").exists())

        # 2. Substituting signer/owner set at delivery MUST refuse (`recovery_owners_mismatch` / `signer_not_owner`)!
        rec_owner2 = _sign_approval_record(
            owner2_seed,
            {
                "schema_version": 9,
                "record_kind": "per-change",
                "host": HOST_KEY,
                "signer": owner2_key,
                "sig_alg": "ed25519",
                "proposed_sha256": rn["baseline_sha256"],
                "nonce": rn["nonce"],
                "approval_seq": 1,
                "briefing_sha256": rn["recovery_action_sha256"],
                "verdict": "accept",
                "ceremony_class": "baseline",
            },
        )
        with self.assertRaises(_DV.DeviceValidateError) as cm_sub_set:
            _DV.recover_approval_store(
                st,
                record_bytes=rec_owner2,
                reestablish_anchor=True,
                recovery_owner_keys=(owner2_key,),
                allow_same_fs_anchor=True,
                now=NOW,
            )
        self.assertEqual(cm_sub_set.exception.code, "recovery_owners_mismatch")

        with self.assertRaises(_DV.DeviceValidateError) as cm_sub_sig:
            _DV.recover_approval_store(
                st,
                record_bytes=rec_owner2,
                reestablish_anchor=True,
                recovery_owner_keys=(self.owner_key,),
                allow_same_fs_anchor=True,
                now=NOW,
            )
        self.assertEqual(cm_sub_sig.exception.code, "signer_not_owner")

        # 3. Exact matching owner set succeeds and pins [self.owner_key]!
        ok = _DV.recover_approval_store(
            st,
            record_bytes=rec_owner1,
            reestablish_anchor=True,
            recovery_owner_keys=(self.owner_key,),
            allow_same_fs_anchor=True,
            now=NOW,
        )
        self.assertEqual(ok["status"], "recovered")
        self.assertEqual(json.loads(anc.read_text(encoding="utf-8"))["pinned_owners"], [self.owner_key])

    def test_r6_h3_external_pin_blocks_propose_and_enroll_nonce_when_witness_missing(self) -> None:
        # Pre-enrollment operator baseline with an eligible owner key (restored state-volume scenario!).
        st = self.td / "state_r6_h3"
        proj_out = self.td / "r6_h3_proj.json"
        _DV.init_device_state(
            st,
            bootstrap_root_bytes=self.kr["root_v1"],
            host_id="laptop1",
            host_key=HOST_KEY,
            expected_supervisor="systemd",
            now=NOW,
        )
        g1 = _goal_bytes(
            policy_tar_bytes=self.pt,
            service_cmd=["/usr/bin/demo", "--op1"],
            tier="operator",
            local_yes_required=False,
            owner_key=self.owner_key,
            advisor_key=self.advisor_key,
        )
        r1 = _cut_release(self.td / "r6_h3_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)
        _DV.verify_and_apply_release(st, release_source=r1, projection_out=proj_out, allow_same_fs_anchor=True, now=NOW)

        t2 = NOW + datetime.timedelta(minutes=5)
        g2 = _goal_bytes(
            policy_tar_bytes=self.pt,
            service_cmd=["/usr/bin/demo", "--v2"],
            owner_key=self.owner_key,
            advisor_key=self.advisor_key,
        )
        r2 = _cut_release(self.td / "r6_h3_r2", kr=self.kr, release_version=2, policy_tar_bytes=self.pt, goal_bytes=g2, now=t2)

        anc_dir = self.td / "r6_h3_anc_dir"
        anc_dir.mkdir(mode=0o700)
        os.chmod(os.fspath(anc_dir), 0o700)
        anc_path = anc_dir / "host.anchor"
        loc_file = self.td / "r6_h3_locator.path"
        loc_file.write_text(str(anc_path) + "\n", encoding="utf-8")
        os.chmod(os.fspath(loc_file), 0o600)

        old_loc = os.environ.get("TENDCF_ANCHOR_LOCATOR_FILE")
        os.environ["TENDCF_ANCHOR_LOCATOR_FILE"] = str(loc_file)
        try:
            # Anchor file is MISSING inside existing 0o700 dir: BOTH propose AND enroll-nonce MUST fail closed!
            with self.assertRaises(_DV.DeviceValidateError) as cm_prop:
                _DV.propose_release(st, release_source=r2, allow_same_fs_anchor=True, now=t2)
            self.assertEqual(cm_prop.exception.code, "rollback_anchor_unavailable")
            self.assertFalse((st / "approval").exists())
            self.assertFalse(anc_path.exists())

            with self.assertRaises(_DV.DeviceValidateError) as cm_en:
                _DV.issue_enrollment_nonce_for_device(
                    st,
                    grant_id="g-r6-h3",
                    mode="standing-approval",
                    covered_signers=(self.advisor_key,),
                    grant_class="ordinary",
                    developer_mode=False,
                    ceremony_level="ordinary",
                    not_after="2027-01-01T00:00:00Z",
                    allow_same_fs_anchor=True,
                    now=t2,
                )
            self.assertEqual(cm_en.exception.code, "rollback_anchor_unavailable")
            self.assertFalse((st / "approval").exists())
            self.assertFalse(anc_path.exists())

            # Explicit `configure-consent` authorizes initial provisioning positively on the independent anchor!
            cfg_out = _DV.configure_device_consent(st, allow_same_fs_anchor=True)
            self.assertTrue(cfg_out["provisioning_authorized"])
            self.assertTrue(json.loads(anc_path.read_text(encoding="utf-8"))["provisioning_pending"])

            # Now enroll-nonce SUCCEEDS and flips anchor to committed `enrolled: true, store_generation: 0`!
            en_ok = _DV.issue_enrollment_nonce_for_device(
                st,
                grant_id="g-r6-h3",
                mode="standing-approval",
                covered_signers=(self.advisor_key,),
                grant_class="ordinary",
                developer_mode=False,
                ceremony_level="ordinary",
                not_after="2027-01-01T00:00:00Z",
                allow_same_fs_anchor=True,
                now=t2,
            )
            self.assertIn("nonce", en_ok)
            w_after = json.loads(anc_path.read_text(encoding="utf-8"))
            self.assertTrue(w_after["enrolled"])
            self.assertFalse(w_after["provisioning_pending"])
            self.assertEqual(w_after["store_generation"], 1)
        finally:
            if old_loc is None:
                os.environ.pop("TENDCF_ANCHOR_LOCATOR_FILE", None)
            else:
                os.environ["TENDCF_ANCHOR_LOCATOR_FILE"] = old_loc

    def test_r6_h4_interrupted_first_provisioning_resumes_cleanly_and_legacy_unpinned_witness_recovers(self) -> None:
        # Part A: Power cut immediately after replay-store.v0.json fsync, BEFORE initial anchor commit!
        st, anc = self._init_consented_device("state_r6_h4_a")
        assert anc is not None
        proj_out = self.td / "r6_h4_a_proj.json"
        g1 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v1"], owner_key=self.owner_key)
        r1 = _cut_release(self.td / "r6_h4_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)

        with self.assertRaises(RuntimeError):
            _DV.propose_release(
                st,
                release_source=r1,
                confirmed_domains=DEFAULT_DOMAINS,
                allow_same_fs_anchor=True,
                now=NOW,
                before_anchor_hook=lambda: (_ for _ in ()).throw(RuntimeError("power cut after v0 fsync")),
            )

        # v0 file exists locally, marker does NOT exist, anchor holds provisioning_pending=True with owner pins!
        self.assertTrue((st / "approval" / "replay-store" / "replay-store.v0.json").exists())
        self.assertFalse((st / "consent-enrolled.json").exists())
        w_mid = json.loads(anc.read_text(encoding="utf-8"))
        self.assertTrue(w_mid["provisioning_pending"])
        self.assertFalse(w_mid["enrolled"])
        self.assertEqual(w_mid["pinned_owners"], [self.owner_key])

        # Read-only status refuses cleanly WITHOUT voiding or writing an ownerless witness!
        with self.assertRaises(_DV.DeviceValidateError) as cm_st:
            _DV.get_device_status(st, allow_same_fs_anchor=True, now=NOW)
        self.assertEqual(cm_st.exception.code, "approval_provisioning_incomplete")
        self.assertEqual(json.loads(anc.read_text(encoding="utf-8")), w_mid)

        # Ordinary retry of `propose` resumes cleanly and completes first adoption!
        p1 = _DV.propose_release(
            st,
            release_source=r1,
            confirmed_domains=DEFAULT_DOMAINS,
            allow_same_fs_anchor=True,
            now=NOW,
        )
        self.assertEqual(p1["status"], "proposed")
        w_done = json.loads(anc.read_text(encoding="utf-8"))
        self.assertTrue(w_done["enrolled"])
        self.assertFalse(w_done["provisioning_pending"])
        self.assertEqual(w_done["store_generation"], 1)
        self.assertEqual(w_done["pinned_owners"], [self.owner_key])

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
                "verdict": "accept",
                "ceremony_class": "baseline",
            },
        )
        a1 = _DV.accept_release(
            st,
            release_source=r1,
            record_bytes=rec1,
            projection_out=proj_out,
            confirmed_domains=DEFAULT_DOMAINS,
            allow_same_fs_anchor=True,
            now=NOW,
        )
        self.assertEqual(a1["status"], "applied")

        # Part B: Genuinely legacy witness lacking `pinned_owners` with lost store has an executable recovery route!
        w_leg = json.loads(anc.read_text(encoding="utf-8"))
        old_gen = w_leg["store_generation"]
        old_ep = w_leg.get("recovery_epoch", 0)
        w_leg.pop("pinned_owners", None)
        anc.write_bytes(_AE.jcs_dumps(w_leg))
        os.chmod(os.fspath(anc), 0o600)
        shutil.rmtree(st / "approval")

        # Ordinary recover-nonce refuses `recovery_authority_unavailable`...
        with self.assertRaises(_DV.DeviceValidateError) as cm_unav:
            _DV.issue_recovery_nonce_for_device(st, allow_same_fs_anchor=True, now=NOW)
        self.assertEqual(cm_unav.exception.code, "recovery_authority_unavailable")

        # ...and the documented `--reestablish-anchor --recovery-owner-key ...` route SUCCEEDS!
        rn_leg = _DV.issue_recovery_nonce_for_device(
            st,
            reestablish_anchor=True,
            recovery_owner_keys=(self.owner_key,),
            allow_same_fs_anchor=True,
            now=NOW,
        )
        rec_leg = _sign_approval_record(
            self.owner_seed,
            {
                "schema_version": 9,
                "record_kind": "per-change",
                "host": HOST_KEY,
                "signer": self.owner_key,
                "sig_alg": "ed25519",
                "proposed_sha256": rn_leg["baseline_sha256"],
                "nonce": rn_leg["nonce"],
                "approval_seq": 1,
                "briefing_sha256": rn_leg["recovery_action_sha256"],
                "verdict": "accept",
                "ceremony_class": "baseline",
            },
        )
        out_leg = _DV.recover_approval_store(
            st,
            record_bytes=rec_leg,
            reestablish_anchor=True,
            recovery_owner_keys=(self.owner_key,),
            allow_same_fs_anchor=True,
            now=NOW,
        )
        self.assertEqual(out_leg["status"], "recovered")
        self.assertIsNotNone(out_leg["preserved_corrupt_anchor"])
        w_after_leg = json.loads(anc.read_text(encoding="utf-8"))
        self.assertGreater(w_after_leg["store_generation"], old_gen)
        self.assertGreater(w_after_leg["recovery_epoch"], old_ep)
        self.assertEqual(w_after_leg["pinned_owners"], [self.owner_key])

    def test_r6_m1_stale_reestablish_challenge_blocked_after_second_witness_failure(self) -> None:
        st, anc = self._init_consented_device("state_r6_m1")
        assert anc is not None
        proj_out = self.td / "r6_m1_proj.json"
        g1 = _goal_bytes(
            policy_tar_bytes=self.pt,
            service_cmd=["/usr/bin/demo", "--v1"],
            owner_key=self.owner_key,
            advisor_key=self.advisor_key,
        )
        r1 = _cut_release(self.td / "r6_m1_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)
        self._adopt_v1(st, rel_dir=r1, proj_out=proj_out)

        shutil.rmtree(st / "approval")
        corrupt_1 = b"{corrupt-first-failure"
        anc.write_bytes(corrupt_1)
        os.chmod(os.fspath(anc), 0o600)
        rn = _DV.issue_recovery_nonce_for_device(
            st,
            reestablish_anchor=True,
            recovery_owner_keys=(self.owner_key,),
            allow_same_fs_anchor=True,
            now=NOW,
        )
        sidecar = anc.parent / f"{anc.name}.reestablish-challenge"
        saved_sidecar_bytes = sidecar.read_bytes()

        rec = _sign_approval_record(
            self.owner_seed,
            {
                "schema_version": 9,
                "record_kind": "per-change",
                "host": HOST_KEY,
                "signer": self.owner_key,
                "sig_alg": "ed25519",
                "proposed_sha256": rn["baseline_sha256"],
                "nonce": rn["nonce"],
                "approval_seq": 1,
                "briefing_sha256": rn["recovery_action_sha256"],
                "verdict": "accept",
                "ceremony_class": "baseline",
            },
        )
        with self.assertRaises(RuntimeError):
            _DV.recover_approval_store(
                st,
                record_bytes=rec,
                reestablish_anchor=True,
                recovery_owner_keys=(self.owner_key,),
                allow_same_fs_anchor=True,
                now=NOW,
                after_witness_write_hook=lambda: (_ for _ in ()).throw(RuntimeError("cut before sidecar unlink")),
            )
        self.assertTrue(sidecar.exists())

        # Intervening grant enrollment cleans up stale sidecar automatically!
        t2 = NOW + datetime.timedelta(minutes=5)
        en = _DV.issue_enrollment_nonce_for_device(
            st,
            grant_id="g-r6-m1",
            mode="standing-approval",
            covered_signers=(self.advisor_key,),
            grant_class="ordinary",
            developer_mode=False,
            ceremony_level="ordinary",
            not_after="2027-01-01T00:00:00Z",
            allow_same_fs_anchor=True,
            now=t2,
        )
        self.assertFalse(sidecar.exists())
        en_rec = _sign_approval_record(
            self.owner_seed,
            {
                "schema_version": 9,
                "record_kind": "standing-enrollment",
                "host": HOST_KEY,
                "signer": self.owner_key,
                "sig_alg": "ed25519",
                "grant_id": "g-r6-m1",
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
        _DV.enroll_standing_grant(st, record_bytes=en_rec, allow_same_fs_anchor=True, now=t2)

        # Even if stale sidecar survived / was restored AND a second witness failure occurs (even with identical bytes!),
        # replaying the old recovery record MUST refuse `recovery_nonce_replayed` without resetting the later store!
        sidecar.write_bytes(saved_sidecar_bytes)
        os.chmod(os.fspath(sidecar), 0o600)
        anc.write_bytes(corrupt_1)
        os.chmod(os.fspath(anc), 0o600)

        with self.assertRaises(_DV.DeviceValidateError) as cm_rep:
            _DV.recover_approval_store(
                st,
                record_bytes=rec,
                reestablish_anchor=True,
                recovery_owner_keys=(self.owner_key,),
                allow_same_fs_anchor=True,
                now=t2,
            )
        self.assertEqual(cm_rep.exception.code, "recovery_nonce_replayed")

    def test_r6_m2_idempotent_recovery_verifies_request_params_and_live_current(self) -> None:
        st, anc = self._init_consented_device("state_r6_m2")
        assert anc is not None
        proj_out = self.td / "r6_m2_proj.json"
        g1 = _goal_bytes(
            policy_tar_bytes=self.pt,
            service_cmd=["/usr/bin/demo", "--v1"],
            owner_key=self.owner_key,
            advisor_key=self.advisor_key,
        )
        r1 = _cut_release(self.td / "r6_m2_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)
        self._adopt_v1(st, rel_dir=r1, proj_out=proj_out)

        shutil.rmtree(st / "approval")
        anc.write_bytes(b"{corrupt-r6-m2")
        os.chmod(os.fspath(anc), 0o600)
        rn = _DV.issue_recovery_nonce_for_device(
            st,
            reestablish_anchor=True,
            recovery_owner_keys=(self.owner_key,),
            allow_same_fs_anchor=True,
            now=NOW,
        )
        rec = _sign_approval_record(
            self.owner_seed,
            {
                "schema_version": 9,
                "record_kind": "per-change",
                "host": HOST_KEY,
                "signer": self.owner_key,
                "sig_alg": "ed25519",
                "proposed_sha256": rn["baseline_sha256"],
                "nonce": rn["nonce"],
                "approval_seq": 1,
                "briefing_sha256": rn["recovery_action_sha256"],
                "verdict": "accept",
                "ceremony_class": "baseline",
            },
        )
        _DV.recover_approval_store(
            st,
            record_bytes=rec,
            reestablish_anchor=True,
            recovery_owner_keys=(self.owner_key,),
            allow_same_fs_anchor=True,
            now=NOW,
        )

        # Enroll a grant afterward so we prove valid retry preserves it!
        t2 = NOW + datetime.timedelta(minutes=5)
        en = _DV.issue_enrollment_nonce_for_device(
            st,
            grant_id="g-r6-m2",
            mode="standing-approval",
            covered_signers=(self.advisor_key,),
            grant_class="ordinary",
            developer_mode=False,
            ceremony_level="ordinary",
            not_after="2027-01-01T00:00:00Z",
            allow_same_fs_anchor=True,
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
                "grant_id": "g-r6-m2",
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
        _DV.enroll_standing_grant(st, record_bytes=en_rec, allow_same_fs_anchor=True, now=t2)

        # 1. Wrong recovery_epoch refuses `recovery_epoch_conflict`!
        with self.assertRaises(_DV.DeviceValidateError) as cm_ep:
            _DV.recover_approval_store(
                st,
                record_bytes=rec,
                recovery_epoch=rn["recovery_epoch"] + 99,
                reestablish_anchor=True,
                recovery_owner_keys=(self.owner_key,),
                allow_same_fs_anchor=True,
                now=t2,
            )
        self.assertEqual(cm_ep.exception.code, "recovery_epoch_conflict")

        # 2. Wrong action type (`reestablish_anchor=False`) refuses `recovery_action_mismatch`!
        with self.assertRaises(_DV.DeviceValidateError) as cm_act:
            _DV.recover_approval_store(
                st,
                record_bytes=rec,
                reestablish_anchor=False,
                allow_same_fs_anchor=True,
                now=t2,
            )
        self.assertEqual(cm_act.exception.code, "recovery_action_mismatch")

        # 3. Wrong owner set refuses `recovery_owners_mismatch`!
        with self.assertRaises(_DV.DeviceValidateError) as cm_own:
            _DV.recover_approval_store(
                st,
                record_bytes=rec,
                reestablish_anchor=True,
                recovery_owner_keys=(self.owner_key, self.other_key),
                allow_same_fs_anchor=True,
                now=t2,
            )
        self.assertEqual(cm_own.exception.code, "recovery_owners_mismatch")

        # 4. Mismatched briefing_sha256 refuses `recovery_binding_mismatch`!
        bad_brief_rec = _sign_approval_record(
            self.owner_seed,
            {
                "schema_version": 9,
                "record_kind": "per-change",
                "host": HOST_KEY,
                "signer": self.owner_key,
                "sig_alg": "ed25519",
                "proposed_sha256": rn["baseline_sha256"],
                "nonce": rn["nonce"],
                "approval_seq": 1,
                "briefing_sha256": "sha256:" + "0" * 64,
                "verdict": "accept",
                "ceremony_class": "baseline",
            },
        )
        with self.assertRaises(_DV.DeviceValidateError) as cm_br:
            _DV.recover_approval_store(
                st,
                record_bytes=bad_brief_rec,
                reestablish_anchor=True,
                recovery_owner_keys=(self.owner_key,),
                allow_same_fs_anchor=True,
                now=t2,
            )
        self.assertEqual(cm_br.exception.code, "recovery_binding_mismatch")

        # 5. Damaged `current` symlink with healthy store MUST refuse instead of reporting already_recovered!
        cur_link = st / "current"
        saved_target = os.readlink(os.fspath(cur_link))
        cur_link.unlink()
        os.symlink("gen/nonexistent-damaged", os.fspath(cur_link))
        try:
            with self.assertRaises(_DV.DeviceValidateError) as cm_dmg:
                _DV.recover_approval_store(
                    st,
                    record_bytes=rec,
                    reestablish_anchor=True,
                    recovery_owner_keys=(self.owner_key,),
                    allow_same_fs_anchor=True,
                    now=t2,
                )
            self.assertEqual(cm_dmg.exception.code, "integrity_error")
        finally:
            cur_link.unlink()
            os.symlink(saved_target, os.fspath(cur_link))

        # 6. Exact valid retry returns `already_recovered` and preserves `g-r6-m2`!
        retry = _DV.recover_approval_store(
            st,
            record_bytes=rec,
            recovery_epoch=rn["recovery_epoch"],
            reestablish_anchor=True,
            recovery_owner_keys=(self.owner_key,),
            allow_same_fs_anchor=True,
            now=t2,
        )
        self.assertEqual(retry["status"], "already_recovered")
        self.assertEqual(
            _DV.get_device_status(st, allow_same_fs_anchor=True, now=t2)["approval_store"]["active_grants"],
            1,
        )

    def test_r6_m3_default_nonce_issuance_samples_clock_advances_floor_and_prunes_expired(self) -> None:
        store_dir = self.td / "r6_m3_store"
        store_dir.mkdir(mode=0o700)
        os.chmod(os.fspath(store_dir), 0o700)
        anc_dir = self.td / "r6_m3_anc"
        anc_dir.mkdir(mode=0o700)
        os.chmod(os.fspath(anc_dir), 0o700)
        anchor = _AE.FileRollbackAnchor(anc_dir / "a.json")
        store = _AE.ReplayStore.provision(store_dir, HOST_KEY, anchor=anchor)

        clock = [NOW]
        enf = _AE.ApprovalEnforcer(HOST_KEY, store, clock_fn=lambda: clock[0])
        g1_doc = json.loads(
            _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v1"], owner_key=self.owner_key).decode("utf-8")
        )
        prop_sha = _AE.canonical_sha256(g1_doc)

        # Fill outstanding_nonces to capacity at t0 = NOW!
        for _ in range(_AE.MAX_OUTSTANDING_NONCES):
            enf.issue_per_change_nonce(proposed_sha256=prop_sha, ceremony_class="baseline")
        self.assertEqual(len(store.snapshot()["outstanding_nonces"]), _AE.MAX_OUTSTANDING_NONCES)

        # Idle interval LONGER than DEFAULT_NONCE_TTL_SECONDS!
        t_later = NOW + datetime.timedelta(seconds=_AE.DEFAULT_NONCE_TTL_SECONDS + 3600)
        clock[0] = t_later

        # Both default issuance APIs (now_utc=None) MUST prune expired entries, stamp t_later, and advance last_seen_utc!
        fresh_pc = enf.issue_per_change_nonce(proposed_sha256=prop_sha, ceremony_class="baseline")
        fresh_en = enf.issue_enrollment_nonce(
            grant_id="g-r6-m3",
            mode="standing-approval",
            covered_signers=[self.advisor_key],
            grant_class="ordinary",
            developer_mode=False,
            ceremony_level="ordinary",
            hold_seconds=None,
            not_after="2027-01-01T00:00:00Z",
        )
        snap = store.snapshot()
        self.assertEqual(set(snap["outstanding_nonces"]), {fresh_pc, fresh_en})
        expected_ts = _AE.format_utc_timestamp(t_later)
        self.assertEqual(snap["last_seen_utc"], expected_ts)
        self.assertEqual(snap["outstanding_nonces"][fresh_pc]["issued_at"], expected_ts)
        self.assertEqual(snap["outstanding_nonces"][fresh_en]["issued_at"], expected_ts)

        # Newly issued nonce is immediately consumable at t_later!
        rec = _sign_approval_record(
            self.owner_seed,
            {
                "schema_version": 9,
                "record_kind": "per-change",
                "host": HOST_KEY,
                "signer": self.owner_key,
                "sig_alg": "ed25519",
                "proposed_sha256": prop_sha,
                "nonce": fresh_pc,
                "approval_seq": 1,
                "verdict": "accept",
                "ceremony_class": "baseline",
            },
        )
        res = enf.process_per_change(
            rec,
            proposed_goal=g1_doc,
            diff=None,
            now_utc=t_later,
            bootstrap_owner_keys=(self.owner_key,),
        )
        self.assertEqual(res.decision, "applied")

    def test_r6_m4_hardware_nonfile_anchor_not_rejected_by_file_witness_size_cap(self) -> None:
        # 1. Compute exact max_n for file anchor and construct an over-cap owner set (max_n + 1).
        st_file, anc_file = self._init_consented_device("state_r6_m4_file")
        assert anc_file is not None
        proj_file = self.td / "r6_m4_file_proj.json"
        g1 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v1"], owner_key=self.owner_key)
        r1 = _cut_release(self.td / "r6_m4_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)
        self._adopt_v1(st_file, rel_dir=r1, proj_out=proj_file)

        cfg_file = _DV._load_device_config(st_file)

        def _make_owners(n: int) -> list[str]:
            return [self.owner_key] + ["ed25519:" + f"{i + 1:064x}" for i in range(n - 1)]

        lo, hi = 1, 1200
        while lo < hi:
            mid = (lo + hi + 1) // 2
            try:
                _DV._validate_anchor_witness_size_budget(cfg_file, owners=_make_owners(mid))
                lo = mid
            except _DV.DeviceValidateError:
                hi = mid - 1
        over_owners = _make_owners(lo + 1)

        doc_over = json.loads(g1.decode("utf-8"))
        doc_over["domains"]["device-trust"]["entries"]["advisor-key"] = {
            k: {"role": "owner", "state": "present"} for k in over_owners
        }
        doc_over["domains"]["supervision"]["entries"]["service"]["com.tendcf.demo.main"]["command"] = [
            "/usr/bin/demo",
            "--hw-ok",
        ]
        g_over = _TUF.jcs_bytes(doc_over)
        t2 = NOW + datetime.timedelta(minutes=5)
        r_over = _cut_release(self.td / "r6_m4_over", kr=self.kr, release_version=2, policy_tar_bytes=self.pt, goal_bytes=g_over, now=t2)

        # File anchor rejects over_owners (`anchor_size_cap_exceeded`)!
        with self.assertRaises(_DV.DeviceValidateError) as cm_file:
            _DV.propose_release(st_file, release_source=r_over, allow_same_fs_anchor=True, now=t2)
        self.assertEqual(cm_file.exception.code, "anchor_size_cap_exceeded")

        # Non-file (hardware) RollbackAnchor backend accepts the EXACT SAME over_owners goal!
        class _HwAnchor(_DV._AE.RollbackAnchor):
            def __init__(self) -> None:
                self._state: Any = None

            def read(self) -> Any:
                return self._state

            def write(self, state: Any) -> None:
                self._state = state

        hw_anchor = _HwAnchor()
        st_hw, _ = self._init_consented_device("state_r6_m4_hw", with_anchor=False)
        proj_hw = self.td / "r6_m4_hw_proj.json"
        p1_hw = _DV.propose_release(
            st_hw,
            release_source=r1,
            confirmed_domains=DEFAULT_DOMAINS,
            rollback_anchor=hw_anchor,
            now=NOW,
        )
        rec1_hw = _sign_approval_record(
            self.owner_seed,
            {
                "schema_version": 9,
                "record_kind": "per-change",
                "host": HOST_KEY,
                "signer": self.owner_key,
                "sig_alg": "ed25519",
                "proposed_sha256": p1_hw["proposed_sha256"],
                "nonce": p1_hw["nonce"],
                "approval_seq": 1,
                "verdict": "accept",
                "ceremony_class": "baseline",
            },
        )
        _DV.accept_release(
            st_hw,
            release_source=r1,
            record_bytes=rec1_hw,
            projection_out=proj_hw,
            confirmed_domains=DEFAULT_DOMAINS,
            rollback_anchor=hw_anchor,
            now=NOW,
        )

        p2_hw = _DV.propose_release(st_hw, release_source=r_over, rollback_anchor=hw_anchor, now=t2)
        self.assertEqual(p2_hw["status"], "proposed")
        rec2_hw = _sign_approval_record(
            self.owner_seed,
            {
                "schema_version": 9,
                "record_kind": "per-change",
                "host": HOST_KEY,
                "signer": self.owner_key,
                "sig_alg": "ed25519",
                "baseline_sha256": p2_hw["baseline_sha256"],
                "proposed_sha256": p2_hw["proposed_sha256"],
                "nonce": p2_hw["nonce"],
                "approval_seq": 2,
                "verdict": "accept",
                "ceremony_class": "privileged",
            },
        )
        a2_hw = _DV.accept_release(
            st_hw,
            release_source=r_over,
            record_bytes=rec2_hw,
            projection_out=proj_hw,
            rollback_anchor=hw_anchor,
            now=t2,
        )
        self.assertEqual(a2_hw["status"], "applied")

    def test_r6_l1_status_reports_rollback_anchor_configured_true_for_external_locator_only(self) -> None:
        st, _ = self._init_consented_device("state_r6_l1", with_anchor=False)
        proj_out = self.td / "r6_l1_proj.json"
        anc_dir = self.td / "r6_l1_anc_dir"
        anc_dir.mkdir(mode=0o700)
        os.chmod(os.fspath(anc_dir), 0o700)
        anc_path = anc_dir / "ext.anchor"
        loc_file = self.td / "r6_l1_locator.path"
        loc_file.write_text(str(anc_path) + "\n", encoding="utf-8")
        os.chmod(os.fspath(loc_file), 0o600)

        g1 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v1"], owner_key=self.owner_key)
        r1 = _cut_release(self.td / "r6_l1_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)

        old_loc = os.environ.get("TENDCF_ANCHOR_LOCATOR_FILE")
        os.environ["TENDCF_ANCHOR_LOCATOR_FILE"] = str(loc_file)
        try:
            # device-config.json has NO rollback_anchor_path; ONLY external locator is set!
            self.assertIsNone(_DV._load_device_config(st).rollback_anchor_path)
            _DV.configure_device_consent(st, allow_same_fs_anchor=True)
            self._adopt_v1(st, rel_dir=r1, proj_out=proj_out)
            st_out = _DV.get_device_status(st, allow_same_fs_anchor=True, now=NOW)
            self.assertTrue(st_out["approval_store"]["provisioned"])
            self.assertTrue(st_out["approval_store"]["rollback_anchor_configured"])
        finally:
            if old_loc is None:
                os.environ.pop("TENDCF_ANCHOR_LOCATOR_FILE", None)
            else:
                os.environ["TENDCF_ANCHOR_LOCATOR_FILE"] = old_loc

    # ------------------------------------------------------------------
    # R7 regression tests (covering every R6 finding H1-H4, M1-M5, L1)
    # ------------------------------------------------------------------

    def test_r7_h1_immutable_provisioning_intent_blocks_restore_before_and_after_v0_write(self) -> None:
        # Subcase A: State-volume restore BETWEEN configure-consent and first provisioning (before v0 exists)!
        st = self.td / "state_r7_h1_a"
        proj_out = self.td / "r7_h1_a_proj.json"
        owner2_seed, owner2_key = _mk_keypair(97)
        _DV.init_device_state(
            st,
            bootstrap_root_bytes=self.kr["root_v1"],
            host_id="laptop1",
            host_key=HOST_KEY,
            expected_supervisor="systemd",
            now=NOW,
        )
        g1 = _goal_bytes(
            policy_tar_bytes=self.pt,
            service_cmd=["/usr/bin/demo", "--op1"],
            tier="operator",
            local_yes_required=False,
            owner_key=self.owner_key,
            advisor_key=self.advisor_key,
        )
        r1 = _cut_release(self.td / "r7_h1_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)
        _DV.verify_and_apply_release(st, release_source=r1, projection_out=proj_out, now=NOW)
        vol_v1 = self.td / "r7_h1_vol_v1"
        shutil.copytree(st, vol_v1, symlinks=True)

        t2 = NOW + datetime.timedelta(minutes=5)
        g2 = _goal_bytes(
            policy_tar_bytes=self.pt,
            service_cmd=["/usr/bin/demo", "--op2"],
            tier="operator",
            local_yes_required=False,
            owner_key=owner2_key,
            advisor_key=self.advisor_key,
        )
        r2 = _cut_release(self.td / "r7_h1_r2", kr=self.kr, release_version=2, policy_tar_bytes=self.pt, goal_bytes=g2, now=t2)
        _DV.verify_and_apply_release(st, release_source=r2, projection_out=proj_out, now=t2)

        anc_dir = self.td / "r7_h1_anc_dir"
        anc_dir.mkdir(mode=0o700)
        os.chmod(os.fspath(anc_dir), 0o700)
        anc_path = anc_dir / "host.anchor"
        _DV.configure_device_consent(st, rollback_anchor_path=anc_path, allow_same_fs_anchor=True)
        intent_before = anc_path.read_bytes()

        # Restore older state volume (retired owner_key + older baseline + older HWM) and point device-config to anc_path!
        shutil.rmtree(st)
        shutil.copytree(vol_v1, st, symlinks=True)
        os.chmod(os.fspath(st), 0o700)
        cfg_doc = json.loads((st / "device-config.json").read_text(encoding="utf-8"))
        cfg_doc["rollback_anchor_path"] = str(anc_path)
        (st / "device-config.json").write_bytes(_TUF.jcs_bytes(cfg_doc))
        os.chmod(os.fspath(st / "device-config.json"), 0o600)

        t3 = t2 + datetime.timedelta(minutes=5)
        g3 = _goal_bytes(
            policy_tar_bytes=self.pt,
            service_cmd=["/usr/bin/demo", "--v3"],
            owner_key=self.owner_key,
            advisor_key=self.advisor_key,
        )
        r3 = _cut_release(self.td / "r7_h1_r3", kr=self.kr, release_version=3, policy_tar_bytes=self.pt, goal_bytes=g3, now=t3)
        with self.assertRaises(_DV.DeviceValidateError) as cm_p:
            _DV.propose_release(st, release_source=r3, allow_same_fs_anchor=True, now=t3)
        self.assertEqual(cm_p.exception.code, "provisioning_intent_mismatch")
        with self.assertRaises(_DV.DeviceValidateError) as cm_e:
            _DV.issue_enrollment_nonce_for_device(
                st,
                grant_id="g-r7-h1",
                mode="standing-approval",
                covered_signers=(self.advisor_key,),
                grant_class="ordinary",
                developer_mode=False,
                ceremony_level="ordinary",
                not_after="2027-01-01T00:00:00Z",
                allow_same_fs_anchor=True,
                now=t3,
            )
        self.assertEqual(cm_e.exception.code, "provisioning_intent_mismatch")
        self.assertEqual(anc_path.read_bytes(), intent_before)

        # Subcase B: Explicit None baseline in pending intent is NOT a wildcard AFTER v0 write!
        st_b, anc_b = self._init_consented_device("state_r7_h1_b")
        assert anc_b is not None
        g_cons = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v1"], owner_key=self.owner_key)
        r_cons = _cut_release(self.td / "r7_h1_b_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g_cons)
        with self.assertRaises(RuntimeError):
            _DV.propose_release(
                st_b,
                release_source=r_cons,
                confirmed_domains=DEFAULT_DOMAINS,
                allow_same_fs_anchor=True,
                now=NOW,
                before_anchor_hook=lambda: (_ for _ in ()).throw(RuntimeError("cut after v0")),
            )
        # Witness has pinned_baseline_sha256=None and pinned_hwm=None; substitute a non-empty baseline state volume!
        v0_saved = (st_b / "approval" / "replay-store" / "replay-store.v0.json").read_bytes()
        shutil.rmtree(st_b)
        shutil.copytree(vol_v1, st_b, symlinks=True)
        os.chmod(os.fspath(st_b), 0o700)
        cfg_b = json.loads((st_b / "device-config.json").read_text(encoding="utf-8"))
        cfg_b["rollback_anchor_path"] = str(anc_b)
        cfg_b["bootstrap_owner_keys"] = [self.owner_key]
        (st_b / "device-config.json").write_bytes(_TUF.jcs_bytes(cfg_b))
        os.chmod(os.fspath(st_b / "device-config.json"), 0o600)
        (st_b / "approval" / "replay-store").mkdir(parents=True, mode=0o700)
        os.chmod(os.fspath(st_b / "approval"), 0o700)
        os.chmod(os.fspath(st_b / "approval" / "replay-store"), 0o700)
        (st_b / "approval" / "replay-store" / "replay-store.v0.json").write_bytes(v0_saved)
        os.chmod(os.fspath(st_b / "approval" / "replay-store" / "replay-store.v0.json"), 0o600)

        with self.assertRaises(_DV.DeviceValidateError) as cm_b:
            _DV.propose_release(st_b, release_source=r3, allow_same_fs_anchor=True, now=t3)
        self.assertEqual(cm_b.exception.code, "provisioning_intent_mismatch")

    def test_r7_h2_metadata_refresh_and_reconcile_preserve_reestablished_recovery_owners(self) -> None:
        st, anc = self._init_consented_device("state_r7_h2")
        assert anc is not None
        proj_out = self.td / "r7_h2_proj.json"
        owner2_seed, owner2_key = _mk_keypair(96)
        g1 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v1"], owner_key=self.owner_key)
        r1 = _cut_release(self.td / "r7_h2_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)
        self._adopt_v1(st, rel_dir=r1, proj_out=proj_out)

        # Re-establish anchor with out-of-band owner2_key while current/goal.json STILL names self.owner_key!
        shutil.rmtree(st / "approval")
        anc.write_bytes(b"{corrupt-r7-h2")
        os.chmod(os.fspath(anc), 0o600)
        rn = _DV.issue_recovery_nonce_for_device(
            st,
            reestablish_anchor=True,
            recovery_owner_keys=(owner2_key,),
            allow_same_fs_anchor=True,
            now=NOW,
        )
        rec = _sign_approval_record(
            owner2_seed,
            {
                "schema_version": 9,
                "record_kind": "per-change",
                "host": HOST_KEY,
                "signer": owner2_key,
                "sig_alg": "ed25519",
                "proposed_sha256": rn["baseline_sha256"],
                "nonce": rn["nonce"],
                "approval_seq": 1,
                "briefing_sha256": rn["recovery_action_sha256"],
                "verdict": "accept",
                "ceremony_class": "baseline",
            },
        )
        _DV.recover_approval_store(
            st,
            record_bytes=rec,
            reestablish_anchor=True,
            recovery_owner_keys=(owner2_key,),
            allow_same_fs_anchor=True,
            now=NOW,
        )
        self.assertEqual(json.loads(anc.read_text(encoding="utf-8"))["pinned_owners"], [owner2_key])

        # 1. Normal same-target metadata refresh MUST preserve pinned_owners == [owner2_key]!
        t2 = NOW + datetime.timedelta(hours=1)
        r1_ref2 = _cut_release(
            self.td / "r7_h2_ref2",
            kr=self.kr,
            release_version=1,
            snapshot_version=2,
            timestamp_version=2,
            reuse_targets_from=r1,
            policy_tar_bytes=self.pt,
            goal_bytes=g1,
            now=t2,
        )
        res2 = _DV.refresh_metadata_for_device(st, release_source=r1_ref2, projection_out=proj_out, allow_same_fs_anchor=True, now=t2)
        self.assertEqual(res2["status"], "refreshed")
        self.assertEqual(json.loads(anc.read_text(encoding="utf-8"))["pinned_owners"], [owner2_key])

        # 2. Interrupted metadata refresh + reconcile MUST ALSO preserve pinned_owners == [owner2_key]!
        t3 = t2 + datetime.timedelta(hours=1)
        r1_ref3 = _cut_release(
            self.td / "r7_h2_ref3",
            kr=self.kr,
            release_version=1,
            snapshot_version=3,
            timestamp_version=3,
            reuse_targets_from=r1,
            policy_tar_bytes=self.pt,
            goal_bytes=g1,
            now=t3,
        )
        with self.assertRaises(RuntimeError):
            _DV.refresh_metadata_for_device(
                st,
                release_source=r1_ref3,
                projection_out=proj_out,
                allow_same_fs_anchor=True,
                now=t3,
                after_hwm_hook=lambda: (_ for _ in ()).throw(RuntimeError("cut before refresh publish")),
            )
        rec3 = _DV.reconcile_device_actuation(st, applied="auto", projection_out=proj_out, allow_same_fs_anchor=True)
        self.assertEqual(rec3["status"], "promoted")
        self.assertEqual(json.loads(anc.read_text(encoding="utf-8"))["pinned_owners"], [owner2_key])

    def test_r7_h3_reestablish_binds_complete_hwm_in_challenge_and_signed_digest(self) -> None:
        st, anc = self._init_consented_device("state_r7_h3")
        assert anc is not None
        proj_out = self.td / "r7_h3_proj.json"
        g1 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v1"], owner_key=self.owner_key)
        r1 = _cut_release(self.td / "r7_h3_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)
        self._adopt_v1(st, rel_dir=r1, proj_out=proj_out)

        # Save lower-HWM state snapshot (identical goal, timestamp=1/snapshot=1).
        vol_low = self.td / "r7_h3_vol_low"
        shutil.copytree(st, vol_low, symlinks=True)

        # Advance metadata floor to timestamp=4, snapshot=4 with IDENTICAL host goal!
        t2 = NOW + datetime.timedelta(hours=1)
        r1_high = _cut_release(
            self.td / "r7_h3_high",
            kr=self.kr,
            release_version=1,
            snapshot_version=4,
            timestamp_version=4,
            reuse_targets_from=r1,
            policy_tar_bytes=self.pt,
            goal_bytes=g1,
            now=t2,
        )
        _DV.refresh_metadata_for_device(st, release_source=r1_high, projection_out=proj_out, allow_same_fs_anchor=True, now=t2)

        # Lose store + corrupt anchor on high-HWM state, issue re-establish challenge and sign!
        shutil.rmtree(st / "approval")
        anc.write_bytes(b"{corrupt-r7-h3")
        os.chmod(os.fspath(anc), 0o600)
        rn = _DV.issue_recovery_nonce_for_device(
            st,
            reestablish_anchor=True,
            recovery_owner_keys=(self.owner_key,),
            allow_same_fs_anchor=True,
            now=t2,
        )
        self.assertIsNotNone(rn["hwm_sha256"])
        rec = _sign_approval_record(
            self.owner_seed,
            {
                "schema_version": 9,
                "record_kind": "per-change",
                "host": HOST_KEY,
                "signer": self.owner_key,
                "sig_alg": "ed25519",
                "proposed_sha256": rn["baseline_sha256"],
                "nonce": rn["nonce"],
                "approval_seq": 1,
                "briefing_sha256": rn["recovery_action_sha256"],
                "verdict": "accept",
                "ceremony_class": "baseline",
            },
        )

        # Swap in lower-HWM snapshot (SAME goal, OLDER timestamp/snapshot!) between challenge and delivery -> MUST refuse!
        shutil.rmtree(st)
        shutil.copytree(vol_low, st, symlinks=True)
        os.chmod(os.fspath(st), 0o700)
        shutil.rmtree(st / "approval")
        with self.assertRaises(_DV.DeviceValidateError) as cm_hwm:
            _DV.recover_approval_store(
                st,
                record_bytes=rec,
                reestablish_anchor=True,
                recovery_owner_keys=(self.owner_key,),
                allow_same_fs_anchor=True,
                now=t2,
            )
        self.assertEqual(cm_hwm.exception.code, "recovery_hwm_mismatch")

    def test_r7_h4_independent_consumed_ledger_blocks_replay_even_after_concurrent_store_and_witness_loss(self) -> None:
        st, anc = self._init_consented_device("state_r7_h4")
        assert anc is not None
        proj_out = self.td / "r7_h4_proj.json"
        g1 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v1"], owner_key=self.owner_key)
        r1 = _cut_release(self.td / "r7_h4_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)
        self._adopt_v1(st, rel_dir=r1, proj_out=proj_out)

        shutil.rmtree(st / "approval")
        corrupt_1 = b"{corrupt-r7-h4"
        anc.write_bytes(corrupt_1)
        os.chmod(os.fspath(anc), 0o600)
        rn = _DV.issue_recovery_nonce_for_device(
            st,
            reestablish_anchor=True,
            recovery_owner_keys=(self.owner_key,),
            allow_same_fs_anchor=True,
            now=NOW,
        )
        sidecar = anc.parent / f"{anc.name}.reestablish-challenge"
        rec = _sign_approval_record(
            self.owner_seed,
            {
                "schema_version": 9,
                "record_kind": "per-change",
                "host": HOST_KEY,
                "signer": self.owner_key,
                "sig_alg": "ed25519",
                "proposed_sha256": rn["baseline_sha256"],
                "nonce": rn["nonce"],
                "approval_seq": 1,
                "briefing_sha256": rn["recovery_action_sha256"],
                "verdict": "accept",
                "ceremony_class": "baseline",
            },
        )
        # Cut right after witness + consumed-nonces ledger commit, leaving `.reestablish-challenge` on disk!
        with self.assertRaises(RuntimeError):
            _DV.recover_approval_store(
                st,
                record_bytes=rec,
                reestablish_anchor=True,
                recovery_owner_keys=(self.owner_key,),
                allow_same_fs_anchor=True,
                now=NOW,
                after_witness_write_hook=lambda: (_ for _ in ()).throw(RuntimeError("cut before sidecar unlink")),
            )
        self.assertTrue(sidecar.exists())
        ledger_path = anc.parent / f"{anc.name}.consumed-nonces"
        self.assertTrue(ledger_path.exists())

        # CONCURRENT loss of the entire local approval store AND recurrence of the EXACT SAME anchor corruption!
        shutil.rmtree(st / "approval")
        anc.unlink()
        anc.write_bytes(corrupt_1)
        os.chmod(os.fspath(anc), 0o600)

        # 1. Blocked by independent `<anchor>.consumed-nonces` ledger!
        with self.assertRaises(_DV.DeviceValidateError) as cm_l:
            _DV.recover_approval_store(
                st,
                record_bytes=rec,
                reestablish_anchor=True,
                recovery_owner_keys=(self.owner_key,),
                allow_same_fs_anchor=True,
                now=NOW,
            )
        self.assertEqual(cm_l.exception.code, "recovery_nonce_replayed")

        # 2. Even if power had cut BEFORE ledger write (remove ledger), deterministic preserved-inode check STILL refuses!
        ledger_path.unlink()
        with self.assertRaises(_DV.DeviceValidateError) as cm_i:
            _DV.recover_approval_store(
                st,
                record_bytes=rec,
                reestablish_anchor=True,
                recovery_owner_keys=(self.owner_key,),
                allow_same_fs_anchor=True,
                now=NOW,
            )
        self.assertEqual(cm_i.exception.code, "recovery_nonce_replayed")

    def test_r7_m1_and_m2_interrupted_v0_reconstructs_tampered_fields_and_fails_promptly_on_fifo_and_unsafe_mode(self) -> None:
        # Part 1 (M1): Interrupted provisioning with operator v1 baseline (non-None HWM) -> tamper v0 clock & drop HWM!
        st = self.td / "state_r7_m1"
        proj_out = self.td / "r7_m1_proj.json"
        _DV.init_device_state(
            st,
            bootstrap_root_bytes=self.kr["root_v1"],
            host_id="laptop1",
            host_key=HOST_KEY,
            expected_supervisor="systemd",
            now=NOW,
        )
        g1 = _goal_bytes(
            policy_tar_bytes=self.pt,
            service_cmd=["/usr/bin/demo", "--op1"],
            tier="operator",
            local_yes_required=False,
            owner_key=self.owner_key,
        )
        r1 = _cut_release(self.td / "r7_m1_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)
        _DV.verify_and_apply_release(st, release_source=r1, projection_out=proj_out, now=NOW)

        anc_dir = self.td / "r7_m1_anc"
        anc_dir.mkdir(mode=0o700)
        os.chmod(os.fspath(anc_dir), 0o700)
        anc = anc_dir / "host.anchor"
        _DV.configure_device_consent(st, rollback_anchor_path=anc, allow_same_fs_anchor=True)

        t2 = NOW + datetime.timedelta(minutes=5)
        g2 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v2"], owner_key=self.owner_key)
        r2 = _cut_release(self.td / "r7_m1_r2", kr=self.kr, release_version=2, policy_tar_bytes=self.pt, goal_bytes=g2, now=t2)
        with self.assertRaises(RuntimeError):
            _DV.propose_release(
                st,
                release_source=r2,
                allow_same_fs_anchor=True,
                now=t2,
                before_anchor_hook=lambda: (_ for _ in ()).throw(RuntimeError("cut after v0 fsync")),
            )

        # Tamper uncommitted v0: inject bogus future clock floor & delete applied_hwm!
        v0_path = st / "approval" / "replay-store" / "replay-store.v0.json"
        v0_doc = json.loads(v0_path.read_text(encoding="utf-8"))
        v0_doc["last_seen_utc"] = "2099-01-01T00:00:00Z"
        v0_doc.pop("applied_hwm", None)
        v0_path.write_bytes(_AE.jcs_dumps(v0_doc))
        os.chmod(os.fspath(v0_path), 0o600)

        # Retry MUST reconstruct canonical v0 from verified intent (NOT authenticate tampered v0)!
        p2 = _DV.propose_release(st, release_source=r2, allow_same_fs_anchor=True, now=t2)
        self.assertEqual(p2["status"], "proposed")
        latest_store = sorted((st / "approval" / "replay-store").glob("replay-store.v*.json"))[-1]
        committed_doc = json.loads(latest_store.read_text(encoding="utf-8"))
        self.assertEqual(committed_doc["last_seen_utc"], _TUF.format_utc_timestamp(t2))
        self.assertEqual(committed_doc["applied_hwm"]["targets_version"], 1)

        # Part 2 (M2): FIFO and unsafe-mode (0o644) uncommitted v0 leaf MUST fail promptly and release both locks!
        st2, _anc2 = self._init_consented_device("state_r7_m2")
        with self.assertRaises(RuntimeError):
            _DV.propose_release(
                st2,
                release_source=r2,
                confirmed_domains=DEFAULT_DOMAINS,
                allow_same_fs_anchor=True,
                now=t2,
                before_anchor_hook=lambda: (_ for _ in ()).throw(RuntimeError("cut after v0 fsync")),
            )
        v0_2 = st2 / "approval" / "replay-store" / "replay-store.v0.json"

        # 2a. FIFO leaf -> returns promptly without blocking, releases locks!
        v0_2.unlink()
        os.mkfifo(os.fspath(v0_2), 0o600)
        with self.assertRaises(_DV.DeviceValidateError) as cm_fifo:
            _DV.propose_release(st2, release_source=r2, confirmed_domains=DEFAULT_DOMAINS, allow_same_fs_anchor=True, now=t2)
        self.assertEqual(cm_fifo.exception.code, "store_corrupt")

        # 2b. Unsafe mode (0o644) leaf -> fails closed promptly and releases locks!
        v0_2.unlink()
        v0_2.write_bytes(b"{}")
        os.chmod(os.fspath(v0_2), 0o644)
        with self.assertRaises(_DV.DeviceValidateError) as cm_mode:
            _DV.propose_release(st2, release_source=r2, confirmed_domains=DEFAULT_DOMAINS, allow_same_fs_anchor=True, now=t2)
        self.assertEqual(cm_mode.exception.code, "store_corrupt")

        # Verify both device & store locks were cleanly released (nonblocking lock acquisition succeeds immediately!).
        with _DV._acquire_state_lock(st2, nonblocking=True) as got_lock:
            self.assertTrue(got_lock)

    def test_r7_m3_interruption_before_recovery_witness_commit_retries_cleanly_in_both_modes(self) -> None:
        # Mode 1: Normal recovery (healthy anchor, lost store) cut between candidate store write & witness write!
        st1, _anc1 = self._init_consented_device("state_r7_m3_norm")
        proj1 = self.td / "r7_m3_proj1.json"
        g1 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v1"], owner_key=self.owner_key)
        r1 = _cut_release(self.td / "r7_m3_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)
        self._adopt_v1(st1, rel_dir=r1, proj_out=proj1)

        shutil.rmtree(st1 / "approval")
        rn1 = _DV.issue_recovery_nonce_for_device(st1, allow_same_fs_anchor=True, now=NOW)
        rec1 = _sign_approval_record(
            self.owner_seed,
            {
                "schema_version": 9,
                "record_kind": "per-change",
                "host": HOST_KEY,
                "signer": self.owner_key,
                "sig_alg": "ed25519",
                "proposed_sha256": rn1["baseline_sha256"],
                "nonce": rn1["nonce"],
                "approval_seq": 1,
                "briefing_sha256": rn1["recovery_action_sha256"],
                "verdict": "accept",
                "ceremony_class": "baseline",
            },
        )
        with self.assertRaises(RuntimeError):
            _DV.recover_approval_store(
                st1,
                record_bytes=rec1,
                allow_same_fs_anchor=True,
                now=NOW,
                before_witness_write_hook=lambda: (_ for _ in ()).throw(RuntimeError("cut before witness commit")),
            )
        # Same signed record retries cleanly and finishes publication!
        out1 = _DV.recover_approval_store(st1, record_bytes=rec1, allow_same_fs_anchor=True, now=NOW)
        self.assertEqual(out1["status"], "recovered")

        # Mode 2: Re-establishment (corrupt anchor, lost store) cut after candidate store + os.link preservation, before witness write!
        st2, anc2 = self._init_consented_device("state_r7_m3_reest")
        assert anc2 is not None
        proj2 = self.td / "r7_m3_proj2.json"
        self._adopt_v1(st2, rel_dir=r1, proj_out=proj2)
        shutil.rmtree(st2 / "approval")
        anc2.write_bytes(b"{corrupt-r7-m3")
        os.chmod(os.fspath(anc2), 0o600)
        rn2 = _DV.issue_recovery_nonce_for_device(
            st2,
            reestablish_anchor=True,
            recovery_owner_keys=(self.owner_key,),
            allow_same_fs_anchor=True,
            now=NOW,
        )
        rec2 = _sign_approval_record(
            self.owner_seed,
            {
                "schema_version": 9,
                "record_kind": "per-change",
                "host": HOST_KEY,
                "signer": self.owner_key,
                "sig_alg": "ed25519",
                "proposed_sha256": rn2["baseline_sha256"],
                "nonce": rn2["nonce"],
                "approval_seq": 1,
                "briefing_sha256": rn2["recovery_action_sha256"],
                "verdict": "accept",
                "ceremony_class": "baseline",
            },
        )
        with self.assertRaises(RuntimeError):
            _DV.recover_approval_store(
                st2,
                record_bytes=rec2,
                reestablish_anchor=True,
                recovery_owner_keys=(self.owner_key,),
                allow_same_fs_anchor=True,
                now=NOW,
                before_witness_write_hook=lambda: (_ for _ in ()).throw(RuntimeError("cut before reest witness commit")),
            )
        # Same signed record retries cleanly (same preserved inode!) and finishes publication!
        out2 = _DV.recover_approval_store(
            st2,
            record_bytes=rec2,
            reestablish_anchor=True,
            recovery_owner_keys=(self.owner_key,),
            allow_same_fs_anchor=True,
            now=NOW,
        )
        self.assertEqual(out2["status"], "recovered")
        self.assertIsNotNone(out2["preserved_corrupt_anchor"])

    def test_r7_m4_legacy_r5_reestablish_sidecar_superseded_on_fresh_issuance_but_rejected_on_delivery(self) -> None:
        st, anc = self._init_consented_device("state_r7_m4")
        assert anc is not None
        proj_out = self.td / "r7_m4_proj.json"
        g1 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v1"], owner_key=self.owner_key)
        r1 = _cut_release(self.td / "r7_m4_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)
        p1 = self._adopt_v1(st, rel_dir=r1, proj_out=proj_out)

        shutil.rmtree(st / "approval")
        anc.write_bytes(b"{corrupt-r7-m4")
        os.chmod(os.fspath(anc), 0o600)

        # Write a legacy R5-format `.reestablish-challenge` sidecar (lacks owner/HWM/target digests) at epoch 5!
        legacy_nonce = "a" * 48
        sidecar = anc.parent / f"{anc.name}.reestablish-challenge"
        sidecar.write_bytes(
            _AE.jcs_dumps(
                {
                    "host_key": HOST_KEY,
                    "epoch": 5,
                    "nonce": legacy_nonce,
                    "baseline_sha256": p1["proposed_sha256"],
                    "issued_at": _TUF.format_utc_timestamp(NOW),
                }
            )
        )
        os.chmod(os.fspath(sidecar), 0o600)

        # 1. Delivery against the legacy R5 sidecar MUST refuse (`recovery_challenge_legacy`)!
        old_rec = _sign_approval_record(
            self.owner_seed,
            {
                "schema_version": 9,
                "record_kind": "per-change",
                "host": HOST_KEY,
                "signer": self.owner_key,
                "sig_alg": "ed25519",
                "proposed_sha256": p1["proposed_sha256"],
                "nonce": legacy_nonce,
                "approval_seq": 1,
                "briefing_sha256": "sha256:" + "1" * 64,
                "verdict": "accept",
                "ceremony_class": "baseline",
            },
        )
        with self.assertRaises(_DV.DeviceValidateError) as cm_old:
            _DV.recover_approval_store(
                st,
                record_bytes=old_rec,
                reestablish_anchor=True,
                recovery_owner_keys=(self.owner_key,),
                allow_same_fs_anchor=True,
                now=NOW,
            )
        self.assertEqual(cm_old.exception.code, "recovery_challenge_legacy")

        # 2. Fresh challenge issuance cleanly supersedes epoch 5 -> 6 with a fully bound R7 challenge!
        rn = _DV.issue_recovery_nonce_for_device(
            st,
            reestablish_anchor=True,
            recovery_owner_keys=(self.owner_key,),
            allow_same_fs_anchor=True,
            now=NOW,
        )
        self.assertEqual(rn["recovery_epoch"], 6)
        new_rec = _sign_approval_record(
            self.owner_seed,
            {
                "schema_version": 9,
                "record_kind": "per-change",
                "host": HOST_KEY,
                "signer": self.owner_key,
                "sig_alg": "ed25519",
                "proposed_sha256": rn["baseline_sha256"],
                "nonce": rn["nonce"],
                "approval_seq": 1,
                "briefing_sha256": rn["recovery_action_sha256"],
                "verdict": "accept",
                "ceremony_class": "baseline",
            },
        )
        out = _DV.recover_approval_store(
            st,
            record_bytes=new_rec,
            reestablish_anchor=True,
            recovery_owner_keys=(self.owner_key,),
            allow_same_fs_anchor=True,
            now=NOW,
        )
        self.assertEqual(out["status"], "recovered")

    def test_r7_m5_unenrolled_step6_device_without_anchor_returns_already_applied_and_metadata_refresh_only(self) -> None:
        st, _ = self._init_consented_device("state_r7_m5", with_anchor=False, bootstrap_owner_keys=())
        proj_out = self.td / "r7_m5_proj.json"
        g1 = _goal_bytes(
            policy_tar_bytes=self.pt,
            service_cmd=["/usr/bin/demo", "--op1"],
            tier="operator",
            local_yes_required=False,
            owner_key=None,
        )
        r1 = _cut_release(self.td / "r7_m5_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)
        _DV.verify_and_apply_release(st, release_source=r1, projection_out=proj_out, now=NOW)

        # 1. Identical release on anchorless unenrolled Step 6 device -> `already_applied`!
        p_same = _DV.propose_release(st, release_source=r1, now=NOW)
        self.assertEqual(p_same["status"], "already_applied")

        # 2. Metadata-only refresh on anchorless unenrolled Step 6 device -> `metadata_refresh_only`!
        t2 = NOW + datetime.timedelta(hours=1)
        r1_ref = _cut_release(
            self.td / "r7_m5_ref",
            kr=self.kr,
            release_version=1,
            snapshot_version=2,
            timestamp_version=2,
            reuse_targets_from=r1,
            policy_tar_bytes=self.pt,
            goal_bytes=g1,
            now=t2,
        )
        p_ref = _DV.propose_release(st, release_source=r1_ref, now=t2)
        self.assertEqual(p_ref["status"], "metadata_refresh_only")

    def test_r7_l1_status_and_run_agree_on_pending_first_provisioning_and_keep_convergence_gated(self) -> None:
        st, _ = self._init_consented_device("state_r7_l1", with_anchor=False, bootstrap_owner_keys=())
        proj_out = self.td / "r7_l1_proj.json"
        g1 = _goal_bytes(
            policy_tar_bytes=self.pt,
            service_cmd=["/usr/bin/demo", "--op1"],
            tier="operator",
            local_yes_required=False,
            owner_key=self.owner_key,
        )
        r1 = _cut_release(self.td / "r7_l1_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)
        _DV.verify_and_apply_release(st, release_source=r1, projection_out=proj_out, now=NOW)

        anc_dir = self.td / "r7_l1_anc_dir"
        anc_dir.mkdir(mode=0o700)
        os.chmod(os.fspath(anc_dir), 0o700)
        anc_path = anc_dir / "ext.anchor"
        loc_file = self.td / "r7_l1_locator.path"
        loc_file.write_text(str(anc_path) + "\n", encoding="utf-8")
        os.chmod(os.fspath(loc_file), 0o600)

        old_loc = os.environ.get("TENDCF_ANCHOR_LOCATOR_FILE")
        os.environ["TENDCF_ANCHOR_LOCATOR_FILE"] = str(loc_file)
        try:
            _DV.configure_device_consent(st, allow_same_fs_anchor=True)
            st_out = _DV.get_device_status(st, allow_same_fs_anchor=True, now=NOW)
            self.assertFalse(st_out["approval_store"]["provisioned"])
            self.assertTrue(st_out["approval_store"]["provisioning_pending"])
            self.assertFalse(st_out["approval_store"]["consent_enrolled"])
            self.assertTrue(st_out["approval_store"]["rollback_anchor_configured"])

            # `run` keeps convergence gated AND reports `approval_provisioning_incomplete` (NOT `approval_store_lost`)!
            with self.assertRaises(_DV.DeviceValidateError) as cm_run:
                _DV.run_converge(
                    st,
                    projection_out=proj_out,
                    command=[sys.executable, "-I", "-S", "-c", "pass"],
                    allow_same_fs_anchor=True, verified_policy_env_contract=True,
                )
            self.assertEqual(cm_run.exception.code, "approval_provisioning_incomplete")
        finally:
            if old_loc is None:
                os.environ.pop("TENDCF_ANCHOR_LOCATOR_FILE", None)
            else:
                os.environ["TENDCF_ANCHOR_LOCATOR_FILE"] = old_loc

    def test_r8_h1_missing_anchor_cut_between_witness_and_ledger_blocks_second_publication(self) -> None:
        st, anc = self._init_consented_device("state_r8_h1")
        proj_out = self.td / "r8_h1_proj.json"
        g1 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v1"], owner_key=self.owner_key)
        r1 = _cut_release(self.td / "r8_h1_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)
        self._adopt_v1(st, rel_dir=r1, proj_out=proj_out)

        # Lose BOTH anchor (initially ABSENT -> target_anchor_sha256 == "missing") and approval store!
        anc.unlink()
        shutil.rmtree(st / "approval")

        t2 = NOW + datetime.timedelta(minutes=5)
        ch = _DV.issue_recovery_nonce_for_device(
            st,
            reestablish_anchor=True,
            recovery_owner_keys=[self.owner_key],
            allow_same_fs_anchor=True,
            now=t2,
        )
        rec = _sign_approval_record(
            self.owner_seed,
            {
                "schema_version": 9,
                "record_kind": "per-change",
                "host": HOST_KEY,
                "signer": self.owner_key,
                "sig_alg": "ed25519",
                "approval_seq": 1,
                "verdict": "accept",
                "ceremony_class": "baseline",
                "nonce": ch["nonce"],
                "proposed_sha256": ch["baseline_sha256"],
                "briefing_sha256": ch["recovery_action_sha256"],
            },
        )

        # Simulate power cut EXACTLY between publishing the new witness and writing the consumed-nonces ledger!
        with self.assertRaises(RuntimeError):
            _DV.recover_approval_store(
                st,
                record_bytes=rec,
                recovery_epoch=ch["recovery_epoch"],
                reestablish_anchor=True,
                recovery_owner_keys=[self.owner_key],
                allow_same_fs_anchor=True,
                now=t2,
                between_witness_and_ledger_hook=lambda: (_ for _ in ()).throw(RuntimeError("cut between witness and ledger")),
            )

        # Verify disk state at exact cut: witness exists, `.reestablish-tx` & `.reestablish-challenge` exist, ledger absent.
        tx_path = anc.parent / f"{anc.name}.reestablish-tx"
        ledger_path = anc.parent / f"{anc.name}.consumed-nonces"
        self.assertTrue(anc.exists())
        self.assertTrue(tx_path.exists())
        self.assertFalse(ledger_path.exists())

        # Now lose the newly written witness AND wipe the approval volume again (target is "missing" again!).
        anc.unlink()
        shutil.rmtree(st / "approval")

        # Replaying the SAME signed recovery record MUST be refused (`recovery_nonce_replayed`) and write NO candidate store!
        with self.assertRaises(_DV.DeviceValidateError) as cm_rep:
            _DV.recover_approval_store(
                st,
                record_bytes=rec,
                recovery_epoch=ch["recovery_epoch"],
                reestablish_anchor=True,
                recovery_owner_keys=[self.owner_key],
                allow_same_fs_anchor=True,
                now=t2,
            )
        self.assertEqual(cm_rep.exception.code, "recovery_nonce_replayed")
        self.assertFalse((st / "approval").exists())

        # Fresh owner-authorized issuance burns the ambiguous nonce into `.consumed-nonces`, clears `.reestablish-tx`,
        # advances epoch, and completes cleanly!
        t3 = NOW + datetime.timedelta(minutes=10)
        ch2 = _DV.issue_recovery_nonce_for_device(
            st,
            reestablish_anchor=True,
            recovery_owner_keys=[self.owner_key],
            allow_same_fs_anchor=True,
            now=t3,
        )
        self.assertGreater(ch2["recovery_epoch"], ch["recovery_epoch"])
        self.assertFalse(tx_path.exists())
        self.assertTrue(ledger_path.exists())
        self.assertIn(ch["nonce"], json.loads(ledger_path.read_text(encoding="utf-8"))["consumed_nonces"])

        rec2 = _sign_approval_record(
            self.owner_seed,
            {
                "schema_version": 9,
                "record_kind": "per-change",
                "host": HOST_KEY,
                "signer": self.owner_key,
                "sig_alg": "ed25519",
                "approval_seq": 1,
                "verdict": "accept",
                "ceremony_class": "baseline",
                "nonce": ch2["nonce"],
                "proposed_sha256": ch2["baseline_sha256"],
                "briefing_sha256": ch2["recovery_action_sha256"],
            },
        )
        ok = _DV.recover_approval_store(
            st,
            record_bytes=rec2,
            recovery_epoch=ch2["recovery_epoch"],
            reestablish_anchor=True,
            recovery_owner_keys=[self.owner_key],
            allow_same_fs_anchor=True,
            now=t3,
        )
        self.assertEqual(ok["status"], "recovered")
        ledger_final = json.loads(ledger_path.read_text(encoding="utf-8"))["consumed_nonces"]
        self.assertIn(ch["nonce"], ledger_final)
        self.assertIn(ch2["nonce"], ledger_final)

    def test_r8_h2_standing_application_and_reconcile_preserve_reestablished_recovery_owners(self) -> None:
        # Establish A/B fixture: goal names owner A (`self.owner_key`), witness pins out-of-band recovery owner B (`self.other_key`)!
        st, anc = self._init_consented_device("state_r8_h2")
        proj_out = self.td / "r8_h2_proj.json"
        g1 = _goal_bytes(
            policy_tar_bytes=self.pt,
            service_cmd=["/usr/bin/demo", "--v1"],
            owner_key=self.owner_key,
            advisor_key=self.advisor_key,
        )
        r1 = _cut_release(self.td / "r8_h2_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)
        self._adopt_v1(st, rel_dir=r1, proj_out=proj_out)

        anc.unlink()
        shutil.rmtree(st / "approval")
        t2 = NOW + datetime.timedelta(minutes=5)
        ch = _DV.issue_recovery_nonce_for_device(
            st,
            reestablish_anchor=True,
            recovery_owner_keys=[self.other_key],
            allow_same_fs_anchor=True,
            now=t2,
        )
        rec = _sign_approval_record(
            self.other_seed,
            {
                "schema_version": 9,
                "record_kind": "per-change",
                "host": HOST_KEY,
                "signer": self.other_key,
                "sig_alg": "ed25519",
                "approval_seq": 1,
                "verdict": "accept",
                "ceremony_class": "baseline",
                "nonce": ch["nonce"],
                "proposed_sha256": ch["baseline_sha256"],
                "briefing_sha256": ch["recovery_action_sha256"],
            },
        )
        _DV.recover_approval_store(
            st,
            record_bytes=rec,
            recovery_epoch=ch["recovery_epoch"],
            reestablish_anchor=True,
            recovery_owner_keys=[self.other_key],
            allow_same_fs_anchor=True,
            now=t2,
        )
        self.assertEqual(json.loads(anc.read_text(encoding="utf-8"))["pinned_owners"], [self.other_key])

        # Enroll a standing-approval grant for advisor_key (signed by goal owner A).
        t3 = NOW + datetime.timedelta(minutes=10)
        en = _DV.issue_enrollment_nonce_for_device(
            st,
            grant_id="g-r8-h2",
            mode="standing-approval",
            covered_signers=[self.advisor_key],
            grant_class="ordinary",
            developer_mode=False,
            ceremony_level="ordinary",
            not_after="2027-01-01T00:00:00Z",
            allow_same_fs_anchor=True,
            now=t3,
        )
        en_rec = _sign_approval_record(
            self.owner_seed,
            {
                "schema_version": 9,
                "record_kind": "standing-enrollment",
                "host": HOST_KEY,
                "signer": self.owner_key,
                "sig_alg": "ed25519",
                "grant_id": "g-r8-h2",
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
        _DV.enroll_standing_grant(st, record_bytes=en_rec, allow_same_fs_anchor=True, now=t3)
        self.assertEqual(json.loads(anc.read_text(encoding="utf-8"))["pinned_owners"], [self.other_key])

        # 1. Ordinary service-only change via `standing-application` MUST preserve recovery owner B!
        t4 = NOW + datetime.timedelta(minutes=15)
        g2 = _goal_bytes(
            policy_tar_bytes=self.pt,
            service_cmd=["/usr/bin/demo", "--v2"],
            owner_key=self.owner_key,
            advisor_key=self.advisor_key,
        )
        r2 = _cut_release(self.td / "r8_h2_r2", kr=self.kr, release_version=2, policy_tar_bytes=self.pt, goal_bytes=g2, now=t4)
        app1 = _sign_approval_record(
            self.advisor_seed,
            {
                "schema_version": 9,
                "record_kind": "standing-application",
                "host": HOST_KEY,
                "signer": self.advisor_key,
                "sig_alg": "ed25519",
                "grant_id": "g-r8-h2",
                "generation": 1,
                "enrollment_nonce": en["nonce"],
                "application_seq": 1,
                "ceremony_class": "ordinary",
                "baseline_sha256": _AE.canonical_sha256(json.loads(g1)),
                "proposed_sha256": _AE.canonical_sha256(json.loads(g2)),
            },
        )
        res1 = _DV.accept_release(st, release_source=r2, record_bytes=app1, projection_out=proj_out, allow_same_fs_anchor=True, now=t4)
        self.assertEqual(res1["decision"], "applied")
        self.assertEqual(json.loads(anc.read_text(encoding="utf-8"))["pinned_owners"], [self.other_key])

        # 2. Interrupted standing-application followed by `reconcile` MUST ALSO preserve recovery owner B!
        t5 = NOW + datetime.timedelta(minutes=20)
        g3 = _goal_bytes(
            policy_tar_bytes=self.pt,
            service_cmd=["/usr/bin/demo", "--v3"],
            owner_key=self.owner_key,
            advisor_key=self.advisor_key,
        )
        r3 = _cut_release(self.td / "r8_h2_r3", kr=self.kr, release_version=3, policy_tar_bytes=self.pt, goal_bytes=g3, now=t5)
        app2 = _sign_approval_record(
            self.advisor_seed,
            {
                "schema_version": 9,
                "record_kind": "standing-application",
                "host": HOST_KEY,
                "signer": self.advisor_key,
                "sig_alg": "ed25519",
                "grant_id": "g-r8-h2",
                "generation": 1,
                "enrollment_nonce": en["nonce"],
                "application_seq": 2,
                "ceremony_class": "ordinary",
                "baseline_sha256": _AE.canonical_sha256(json.loads(g2)),
                "proposed_sha256": _AE.canonical_sha256(json.loads(g3)),
            },
        )
        with self.assertRaises(RuntimeError):
            _DV.accept_release(
                st,
                release_source=r3,
                record_bytes=app2,
                projection_out=proj_out,
                allow_same_fs_anchor=True,
                now=t5,
                before_publish_hook=lambda: (_ for _ in ()).throw(RuntimeError("cut before standing publish")),
            )
        rec_out = _DV.reconcile_device_actuation(st, applied="auto", allow_same_fs_anchor=True)
        self.assertTrue(rec_out["applied_on_device"])
        self.assertEqual(json.loads(anc.read_text(encoding="utf-8"))["pinned_owners"], [self.other_key])

        # 3. An explicitly authorized per-change owner transition DOES update `pinned_owners`!
        _seed_c, owner_c = _mk_keypair(0x55)
        t6 = NOW + datetime.timedelta(minutes=25)
        g4 = _goal_bytes(
            policy_tar_bytes=self.pt,
            service_cmd=["/usr/bin/demo", "--v3"],
            owner_key=owner_c,
            advisor_key=self.advisor_key,
        )
        r4 = _cut_release(self.td / "r8_h2_r4", kr=self.kr, release_version=4, policy_tar_bytes=self.pt, goal_bytes=g4, now=t6)
        p4 = _DV.propose_release(st, release_source=r4, allow_same_fs_anchor=True, now=t6)
        rec4 = _sign_approval_record(
            self.owner_seed,
            {
                "schema_version": 9,
                "record_kind": "per-change",
                "host": HOST_KEY,
                "signer": self.owner_key,
                "sig_alg": "ed25519",
                "approval_seq": 1,
                "verdict": "accept",
                "ceremony_class": p4["ceremony_class"],
                "nonce": p4["nonce"],
                "baseline_sha256": p4["baseline_sha256"],
                "proposed_sha256": p4["proposed_sha256"],
                "briefing_sha256": p4["briefing_sha256"],
            },
        )
        res4 = _DV.accept_release(st, release_source=r4, record_bytes=rec4, projection_out=proj_out, allow_same_fs_anchor=True, now=t6)
        self.assertEqual(res4["decision"], "applied")
        self.assertEqual(json.loads(anc.read_text(encoding="utf-8"))["pinned_owners"], [owner_c])

    def test_r8_h3_single_validated_witness_snapshot_blocks_absent_then_pending_convergence(self) -> None:
        st, _ = self._init_consented_device("state_r8_h3", with_anchor=False, bootstrap_owner_keys=())
        proj_out = self.td / "r8_h3_proj.json"
        g1 = _goal_bytes(
            policy_tar_bytes=self.pt,
            service_cmd=["/usr/bin/demo", "--op1"],
            tier="operator",
            local_yes_required=False,
            owner_key=self.owner_key,
        )
        r1 = _cut_release(self.td / "r8_h3_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)
        _DV.verify_and_apply_release(st, release_source=r1, projection_out=proj_out, now=NOW)
        proj_out.unlink()

        pending_doc = {
            "host_key": HOST_KEY,
            "enrolled": False,
            "provisioning_pending": True,
            "pinned_baseline_sha256": _AE.canonical_sha256(json.loads(g1)),
            "pinned_owners": [self.owner_key],
            "pinned_hwm": None,
            "recovery_epoch": 0,
            "recovery_challenge": None,
            "last_consumed_recovery_nonce": None,
            "last_consumed_recovery": None,
        }

        anc_dir = self.td / "r8_h3_anc"
        anc_dir.mkdir(mode=0o700)
        os.chmod(os.fspath(anc_dir), 0o700)
        anc_path = anc_dir / "ext.anchor"
        loc_file = self.td / "r8_h3_locator.path"
        loc_file.write_text(str(anc_path) + "\n", encoding="utf-8")
        os.chmod(os.fspath(loc_file), 0o600)

        orig_read_witness = _DV._StrictFileRollbackAnchor.read_witness
        reads = {"count": 0, "seq": []}

        def _fake_read_witness(_self: Any) -> dict[str, Any] | None:
            reads["count"] += 1
            idx = min(reads["count"] - 1, len(reads["seq"]) - 1)
            return reads["seq"][idx]

        _DV._StrictFileRollbackAnchor.read_witness = _fake_read_witness  # type: ignore[assignment]
        old_loc = os.environ.get("TENDCF_ANCHOR_LOCATOR_FILE")
        try:
            # Case 1: External pin active + deterministic reader returning absent THEN pending -> refuses on 1st read!
            os.environ["TENDCF_ANCHOR_LOCATOR_FILE"] = str(loc_file)
            reads["count"] = 0
            reads["seq"] = [None, pending_doc]
            with self.assertRaises(_DV.DeviceValidateError) as cm_ext:
                _DV.run_converge(
                    st,
                    projection_out=proj_out,
                    command=[sys.executable, "-I", "-S", "-c", "pass"],
                    allow_same_fs_anchor=True, verified_policy_env_contract=True,
                )
            self.assertEqual(cm_ext.exception.code, "rollback_anchor_unavailable")
            self.assertEqual(reads["count"], 1)
            self.assertFalse(proj_out.exists())

            # Case 2: No external pin + pending witness -> single read in BOTH `status` and `run`, `run` refuses!
            os.environ.pop("TENDCF_ANCHOR_LOCATOR_FILE", None)
            reads["count"] = 0
            reads["seq"] = [pending_doc]
            st_out = _DV.get_device_status(st, rollback_anchor_path=anc_path, allow_same_fs_anchor=True, now=NOW)
            self.assertEqual(reads["count"], 1)
            self.assertTrue(st_out["approval_store"]["provisioning_pending"])
            self.assertFalse(st_out["approval_store"]["consent_enrolled"])

            reads["count"] = 0
            reads["seq"] = [pending_doc]
            with self.assertRaises(_DV.DeviceValidateError) as cm_pend:
                _DV.run_converge(
                    st,
                    projection_out=proj_out,
                    command=[sys.executable, "-I", "-S", "-c", "pass"],
                    rollback_anchor_path=anc_path,
                    allow_same_fs_anchor=True, verified_policy_env_contract=True,
                )
            self.assertEqual(cm_pend.exception.code, "approval_provisioning_incomplete")
            self.assertEqual(reads["count"], 1)
            self.assertFalse(proj_out.exists())

            # Case 3: No external pin + absent followed by pending -> call 1 reads ONLY ONCE (never peeks at 2nd snapshot),
            # and call 2 reads the pending snapshot and refuses actuation!
            reads["count"] = 0
            reads["seq"] = [None, pending_doc]
            rc_leg, _rep_leg = _DV.run_converge(
                st,
                projection_out=proj_out,
                command=[sys.executable, "-I", "-S", "-c", "pass"],
                rollback_anchor_path=anc_path,
                allow_same_fs_anchor=True, verified_policy_env_contract=True,
            )
            self.assertEqual(rc_leg, 0)
            self.assertEqual(reads["count"], 1)
            with self.assertRaises(_DV.DeviceValidateError) as cm_second:
                _DV.run_converge(
                    st,
                    projection_out=proj_out,
                    command=[sys.executable, "-I", "-S", "-c", "pass"],
                    rollback_anchor_path=anc_path,
                    allow_same_fs_anchor=True, verified_policy_env_contract=True,
                )
            self.assertEqual(cm_second.exception.code, "approval_provisioning_incomplete")
            self.assertEqual(reads["count"], 2)
        finally:
            _DV._StrictFileRollbackAnchor.read_witness = orig_read_witness  # type: ignore[assignment]
            if old_loc is None:
                os.environ.pop("TENDCF_ANCHOR_LOCATOR_FILE", None)
            else:
                os.environ["TENDCF_ANCHOR_LOCATOR_FILE"] = old_loc

    def test_r8_m1_two_step_anchor_first_configuration_and_ownerless_baseline_enrollment(self) -> None:
        # Subcase A: Fresh device — two-step CLI configuration (`--rollback-anchor` THEN `--bootstrap-owner-key`).
        st_a, _ = self._init_consented_device("state_r8_m1_a", with_anchor=False, bootstrap_owner_keys=())
        anc_dir_a = self.td / "r8_m1_anc_a"
        anc_dir_a.mkdir(mode=0o700)
        os.chmod(os.fspath(anc_dir_a), 0o700)
        anc_a = anc_dir_a / "host.anchor"

        def _run_cli(*args: str, expect_ok: bool = True) -> dict:
            env = dict(os.environ)
            env["TENDCF_ALLOW_SIMULATED_ANCHOR"] = "1"
            p = subprocess.run(
                [sys.executable, "-I", "-S", "-W", "error", str(REPO / "tools" / "tendcf_validate.py"), *args],
                text=True,
                capture_output=True,
                env=env,
            )
            if expect_ok:
                self.assertEqual(p.returncode, 0, msg=f"args={args}\nstdout={p.stdout}\nstderr={p.stderr}")
                return json.loads(p.stdout)
            self.assertNotEqual(p.returncode, 0, msg=f"expected failure for args={args}")
            return json.loads(p.stderr)

        # Step 1 via CLI: anchor-only persists locator, defers pending intent until owners exist!
        r_step1 = _run_cli(
            "configure-consent", "--state-dir", str(st_a), "--rollback-anchor", str(anc_a),
        )
        self.assertFalse(r_step1["provisioning_authorized"])
        self.assertFalse(anc_a.exists())

        # Step 2 via CLI: supplying bootstrap owner key now writes immutable `provisioning_pending: true`!
        r_step2 = _run_cli(
            "configure-consent", "--state-dir", str(st_a), "--bootstrap-owner-key", self.owner_key,
        )
        self.assertTrue(r_step2["provisioning_authorized"])
        self.assertTrue(anc_a.exists())
        self.assertEqual(json.loads(anc_a.read_text(encoding="utf-8"))["pinned_owners"], [self.owner_key])

        # Ordinary retry with SAME key is idempotent; trying to mutate owner key MUST STILL FAIL (`provisioning_intent_mismatch`)!
        r_retry = _run_cli(
            "configure-consent", "--state-dir", str(st_a), "--bootstrap-owner-key", self.owner_key,
        )
        self.assertTrue(r_retry["provisioning_authorized"])
        r_mut = _run_cli(
            "configure-consent", "--state-dir", str(st_a), "--bootstrap-owner-key", self.other_key, expect_ok=False,
        )
        self.assertEqual(r_mut["code"], "provisioning_intent_mismatch")

        # First adoption now succeeds cleanly!
        g1 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v1"], owner_key=self.owner_key)
        rel1 = _cut_release(self.td / "r8_m1_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)
        self._adopt_v1(st_a, rel_dir=rel1, proj_out=self.td / "r8_m1_a_proj.json")

        # Subcase B: Existing ownerless Step 6 baseline — anchor-first THEN bootstrap owner key + `--is-readoption`!
        st_b, _ = self._init_consented_device("state_r8_m1_b", with_anchor=False, bootstrap_owner_keys=())
        proj_b = self.td / "r8_m1_b_proj.json"
        g_ownerless = _goal_bytes(
            policy_tar_bytes=self.pt,
            service_cmd=["/usr/bin/demo", "--op0"],
            tier="operator",
            local_yes_required=False,
            owner_key=None,
        )
        r_op0 = _cut_release(self.td / "r8_m1_b_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g_ownerless)
        _DV.verify_and_apply_release(st_b, release_source=r_op0, projection_out=proj_b, now=NOW)

        anc_dir_b = self.td / "r8_m1_anc_b"
        anc_dir_b.mkdir(mode=0o700)
        os.chmod(os.fspath(anc_dir_b), 0o700)
        anc_b = anc_dir_b / "host.anchor"

        c_b1 = _DV.configure_device_consent(st_b, rollback_anchor_path=anc_b, allow_same_fs_anchor=True)
        self.assertFalse(c_b1["provisioning_authorized"])
        self.assertFalse(anc_b.exists())
        c_b2 = _DV.configure_device_consent(st_b, bootstrap_owner_keys=[self.owner_key], allow_same_fs_anchor=True)
        self.assertTrue(c_b2["provisioning_authorized"])
        self.assertEqual(json.loads(anc_b.read_text(encoding="utf-8"))["pinned_owners"], [self.owner_key])

        t2 = NOW + datetime.timedelta(minutes=5)
        g_cons = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--c1"], owner_key=self.owner_key)
        r_c1 = _cut_release(self.td / "r8_m1_b_r2", kr=self.kr, release_version=2, policy_tar_bytes=self.pt, goal_bytes=g_cons, now=t2)
        p_b = _DV.propose_release(st_b, release_source=r_c1, is_readoption=True, allow_same_fs_anchor=True, now=t2)
        rec_b = _sign_approval_record(
            self.owner_seed,
            {
                "schema_version": 9,
                "record_kind": "per-change",
                "host": HOST_KEY,
                "signer": self.owner_key,
                "sig_alg": "ed25519",
                "approval_seq": 1,
                "verdict": "accept",
                "ceremony_class": "baseline",
                "nonce": p_b["nonce"],
                "baseline_sha256": p_b["baseline_sha256"],
                "proposed_sha256": p_b["proposed_sha256"],
                "briefing_sha256": p_b["briefing_sha256"],
            },
        )
        res_b = _DV.accept_release(
            st_b,
            release_source=r_c1,
            record_bytes=rec_b,
            projection_out=proj_b,
            is_readoption=True,
            allow_same_fs_anchor=True,
            now=t2,
        )
        self.assertEqual(res_b["decision"], "applied")

    def test_r8_m2_persistent_ledger_write_failure_blocks_already_recovered_until_durable(self) -> None:
        st, anc = self._init_consented_device("state_r8_m2")
        proj_out = self.td / "r8_m2_proj.json"
        g1 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v1"], owner_key=self.owner_key)
        r1 = _cut_release(self.td / "r8_m2_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)
        self._adopt_v1(st, rel_dir=r1, proj_out=proj_out)

        anc.unlink()
        shutil.rmtree(st / "approval")
        t2 = NOW + datetime.timedelta(minutes=5)
        ch = _DV.issue_recovery_nonce_for_device(
            st,
            reestablish_anchor=True,
            recovery_owner_keys=[self.owner_key],
            allow_same_fs_anchor=True,
            now=t2,
        )
        rec = _sign_approval_record(
            self.owner_seed,
            {
                "schema_version": 9,
                "record_kind": "per-change",
                "host": HOST_KEY,
                "signer": self.owner_key,
                "sig_alg": "ed25519",
                "approval_seq": 1,
                "verdict": "accept",
                "ceremony_class": "baseline",
                "nonce": ch["nonce"],
                "proposed_sha256": ch["baseline_sha256"],
                "briefing_sha256": ch["recovery_action_sha256"],
            },
        )

        orig_write_ledger = _DV._StrictFileRollbackAnchor._write_consumed_nonces_doc
        fail_flag = {"fail": True}

        def _flaky_write_ledger(anchor_self: Any, nonces: Any) -> None:
            if fail_flag["fail"]:
                raise _DV._AE.StoreRollbackError("recovery_ledger_finalize_failed", "simulated persistent ledger I/O failure")
            orig_write_ledger(anchor_self, nonces)

        _DV._StrictFileRollbackAnchor._write_consumed_nonces_doc = _flaky_write_ledger  # type: ignore[assignment]
        ch_path = anc.parent / f"{anc.name}.reestablish-challenge"
        tx_path = anc.parent / f"{anc.name}.reestablish-tx"
        ledger_path = anc.parent / f"{anc.name}.consumed-nonces"
        try:
            # Initial recovery commits witness, then fails finalizing ledger -> retryable error, sidecars stay intact!
            with self.assertRaises(_DV.DeviceValidateError) as cm1:
                _DV.recover_approval_store(
                    st,
                    record_bytes=rec,
                    recovery_epoch=ch["recovery_epoch"],
                    reestablish_anchor=True,
                    recovery_owner_keys=[self.owner_key],
                    allow_same_fs_anchor=True,
                    now=t2,
                )
            self.assertEqual(cm1.exception.code, "recovery_ledger_finalize_failed")
            self.assertTrue(ch_path.exists())
            self.assertTrue(tx_path.exists())
            self.assertFalse(ledger_path.exists())

            # Retry while ledger STILL fails MUST NOT swallow error or return `already_recovered` or retire sidecar!
            with self.assertRaises(_DV.DeviceValidateError) as cm2:
                _DV.recover_approval_store(
                    st,
                    record_bytes=rec,
                    recovery_epoch=ch["recovery_epoch"],
                    reestablish_anchor=True,
                    recovery_owner_keys=[self.owner_key],
                    allow_same_fs_anchor=True,
                    now=t2,
                )
            self.assertEqual(cm2.exception.code, "recovery_ledger_finalize_failed")
            self.assertTrue(ch_path.exists())
            self.assertFalse(ledger_path.exists())

            # Ordinary witness publication MUST ALSO NOT swallow ledger failure!
            raw_anc = _DV._StrictFileRollbackAnchor(anc, expected_host_key=HOST_KEY)
            cur_state = raw_anc.read()
            assert cur_state is not None
            with self.assertRaises(_DV._AE.StoreRollbackError) as cm_w:
                raw_anc.write(cur_state)
            self.assertEqual(cm_w.exception.code, "recovery_ledger_finalize_failed")

            # Once ledger becomes writable, retrying the EXACT SAME signed record finalizes ledger & retires sidecars!
            fail_flag["fail"] = False
            done = _DV.recover_approval_store(
                st,
                record_bytes=rec,
                recovery_epoch=ch["recovery_epoch"],
                reestablish_anchor=True,
                recovery_owner_keys=[self.owner_key],
                allow_same_fs_anchor=True,
                now=t2,
            )
            self.assertEqual(done["status"], "already_recovered")
            self.assertTrue(ledger_path.exists())
            self.assertIn(ch["nonce"], raw_anc.read_consumed_nonces())
            self.assertFalse(ch_path.exists())
            self.assertFalse(tx_path.exists())
        finally:
            _DV._StrictFileRollbackAnchor._write_consumed_nonces_doc = orig_write_ledger  # type: ignore[assignment]

    def test_r8_m3_repeated_refused_and_interrupted_reestablish_retries_do_not_accumulate_generations(self) -> None:
        st, anc = self._init_consented_device("state_r8_m3")
        proj_out = self.td / "r8_m3_proj.json"
        g1 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v1"], owner_key=self.owner_key)
        r1 = _cut_release(self.td / "r8_m3_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)
        self._adopt_v1(st, rel_dir=r1, proj_out=proj_out)

        # Corrupt anchor so preservation hardlink is needed, leaving old store_dir intact!
        anc.write_text("{corrupt-anchor", encoding="utf-8")
        os.chmod(os.fspath(anc), 0o600)
        store_dir = st / "approval" / "replay-store"
        before_files = sorted(p.name for p in store_dir.glob("replay-store.v*.json"))

        t2 = NOW + datetime.timedelta(minutes=5)
        ch = _DV.issue_recovery_nonce_for_device(
            st,
            reestablish_anchor=True,
            recovery_owner_keys=[self.owner_key],
            allow_same_fs_anchor=True,
            now=t2,
        )
        rec = _sign_approval_record(
            self.owner_seed,
            {
                "schema_version": 9,
                "record_kind": "per-change",
                "host": HOST_KEY,
                "signer": self.owner_key,
                "sig_alg": "ed25519",
                "approval_seq": 1,
                "verdict": "accept",
                "ceremony_class": "baseline",
                "nonce": ch["nonce"],
                "proposed_sha256": ch["baseline_sha256"],
                "briefing_sha256": ch["recovery_action_sha256"],
            },
        )

        # Part 1: Persistent preservation failure (`os.link` fails) MUST write ZERO new candidate store generations!
        orig_link = os.link
        def _fail_link(*args: Any, **kwargs: Any) -> None:
            raise OSError(errno.EPERM, "simulated hardlink preservation failure")
        os.link = _fail_link  # type: ignore[assignment]
        try:
            for _ in range(3):
                with self.assertRaises(_DV.DeviceValidateError) as cm_pres:
                    _DV.recover_approval_store(
                        st,
                        record_bytes=rec,
                        recovery_epoch=ch["recovery_epoch"],
                        reestablish_anchor=True,
                        recovery_owner_keys=[self.owner_key],
                        allow_same_fs_anchor=True,
                        now=t2,
                    )
                self.assertEqual(cm_pres.exception.code, "anchor_preserve_failed")
                self.assertEqual(sorted(p.name for p in store_dir.glob("replay-store.v*.json")), before_files)
        finally:
            os.link = orig_link  # type: ignore[assignment]

        # Part 2: Repeated interruptions before witness commit MUST reuse the EXACT SAME candidate generation!
        seen_snapshots: list[list[str]] = []
        for _ in range(3):
            with self.assertRaises(RuntimeError):
                _DV.recover_approval_store(
                    st,
                    record_bytes=rec,
                    recovery_epoch=ch["recovery_epoch"],
                    reestablish_anchor=True,
                    recovery_owner_keys=[self.owner_key],
                    allow_same_fs_anchor=True,
                    now=t2,
                    before_witness_write_hook=lambda: (_ for _ in ()).throw(RuntimeError("cut before witness write")),
                )
            seen_snapshots.append(sorted(p.name for p in store_dir.glob("replay-store.v*.json")))
        self.assertEqual(seen_snapshots[0], seen_snapshots[1])
        self.assertEqual(seen_snapshots[1], seen_snapshots[2])
        self.assertEqual(len(seen_snapshots[0]), len(before_files) + 1)
        self.assertFalse((store_dir / "recovery-candidate.json").exists())
        expected_gen = ch["reserved_store_generation"]

        # Final unhooked retry reuses `expected_gen` from trusted independent challenge and commits witness!
        ok = _DV.recover_approval_store(
            st,
            record_bytes=rec,
            recovery_epoch=ch["recovery_epoch"],
            reestablish_anchor=True,
            recovery_owner_keys=[self.owner_key],
            allow_same_fs_anchor=True,
            now=t2,
        )
        self.assertEqual(ok["status"], "recovered")
        self.assertEqual(json.loads(anc.read_text(encoding="utf-8"))["store_generation"], expected_gen)
        self.assertEqual(
            sorted(p.name for p in store_dir.glob("replay-store.v*.json")),
            [f"replay-store.v{expected_gen}.json"],
        )

    def test_r8_m4_corrupt_consumed_ledger_fails_on_issuance_and_supports_authenticated_repair(self) -> None:
        st, anc = self._init_consented_device("state_r8_m4")
        proj_out = self.td / "r8_m4_proj.json"
        g1 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v1"], owner_key=self.owner_key)
        r1 = _cut_release(self.td / "r8_m4_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)
        self._adopt_v1(st, rel_dir=r1, proj_out=proj_out)

        # Lose approval store and issue an outstanding recovery challenge BEFORE corrupting the ledger!
        shutil.rmtree(st / "approval")
        t2 = NOW + datetime.timedelta(minutes=5)
        ch_old = _DV.issue_recovery_nonce_for_device(st, allow_same_fs_anchor=True, now=t2)
        rec_old = _sign_approval_record(
            self.owner_seed,
            {
                "schema_version": 9,
                "record_kind": "per-change",
                "host": HOST_KEY,
                "signer": self.owner_key,
                "sig_alg": "ed25519",
                "approval_seq": 1,
                "verdict": "accept",
                "ceremony_class": "baseline",
                "nonce": ch_old["nonce"],
                "proposed_sha256": ch_old["baseline_sha256"],
                "briefing_sha256": ch_old["recovery_action_sha256"],
            },
        )

        # Passing --repair-consumed-ledger when ledger is healthy/absent MUST be refused!
        with self.assertRaises(_DV.DeviceValidateError) as cm_hlth:
            _DV.issue_recovery_nonce_for_device(st, repair_consumed_ledger=True, allow_same_fs_anchor=True, now=t2)
        self.assertEqual(cm_hlth.exception.code, "consumed_ledger_healthy")

        # Now truncate/corrupt `<anchor>.consumed-nonces`!
        ledger_path = anc.parent / f"{anc.name}.consumed-nonces"
        corrupt_bytes = b'{"host_key": "truncated'
        ledger_path.write_bytes(corrupt_bytes)
        os.chmod(os.fspath(ledger_path), 0o600)

        # Ordinary issuance MUST fail immediately BEFORE asking owner to sign, with specific code `consumed_ledger_corrupt`!
        with self.assertRaises(_DV.DeviceValidateError) as cm_iss:
            _DV.issue_recovery_nonce_for_device(st, allow_same_fs_anchor=True, now=t2)
        self.assertEqual(cm_iss.exception.code, "consumed_ledger_corrupt")

        # Explicit `--repair-consumed-ledger` issuance validates & binds damaged ledger SHA-256 AND invalidates `ch_old`!
        t3 = NOW + datetime.timedelta(minutes=10)
        ch_rep = _DV.issue_recovery_nonce_for_device(st, repair_consumed_ledger=True, allow_same_fs_anchor=True, now=t3)
        self.assertTrue(ch_rep["repair_consumed_ledger"])
        self.assertEqual(ch_rep["target_ledger_sha256"], "sha256:" + hashlib.sha256(corrupt_bytes).hexdigest())
        self.assertGreater(ch_rep["recovery_epoch"], ch_old["recovery_epoch"])

        # Previously issued outstanding challenge `rec_old` MUST now be rejected!
        with self.assertRaises(_DV.DeviceValidateError) as cm_old:
            _DV.recover_approval_store(st, record_bytes=rec_old, recovery_epoch=ch_old["recovery_epoch"], allow_same_fs_anchor=True, now=t3)
        self.assertEqual(cm_old.exception.code, "recovery_epoch_conflict")

        rec_rep = _sign_approval_record(
            self.owner_seed,
            {
                "schema_version": 9,
                "record_kind": "per-change",
                "host": HOST_KEY,
                "signer": self.owner_key,
                "sig_alg": "ed25519",
                "approval_seq": 1,
                "verdict": "accept",
                "ceremony_class": "baseline",
                "nonce": ch_rep["nonce"],
                "proposed_sha256": ch_rep["baseline_sha256"],
                "briefing_sha256": ch_rep["recovery_action_sha256"],
            },
        )
        # Delivery WITHOUT `repair_consumed_ledger=True` MUST be refused!
        with self.assertRaises(_DV.DeviceValidateError) as cm_mis:
            _DV.recover_approval_store(st, record_bytes=rec_rep, recovery_epoch=ch_rep["recovery_epoch"], allow_same_fs_anchor=True, now=t3)
        self.assertEqual(cm_mis.exception.code, "recovery_action_mismatch")

        # Explicit owner-authenticated repair preserves damaged bytes and restores a valid host-bound ledger!
        out = _DV.recover_approval_store(
            st,
            record_bytes=rec_rep,
            recovery_epoch=ch_rep["recovery_epoch"],
            repair_consumed_ledger=True,
            allow_same_fs_anchor=True,
            now=t3,
        )
        self.assertEqual(out["status"], "recovered")
        self.assertTrue(out["repair_consumed_ledger"])
        self.assertIsNotNone(out["preserved_corrupt_ledger"])
        preserved_file = Path(out["preserved_corrupt_ledger"])
        self.assertTrue(preserved_file.exists())
        self.assertEqual(preserved_file.read_bytes(), corrupt_bytes)
        repaired_doc = json.loads(ledger_path.read_text(encoding="utf-8"))
        self.assertEqual(repaired_doc["host_key"], HOST_KEY)
        self.assertIn(ch_rep["nonce"], repaired_doc["consumed_nonces"])

    def test_r9_h1_intact_store_ledger_repair_preserves_rejects_grants_and_replay_floor(self) -> None:
        st, anc = self._init_consented_device("state_r9_h1")
        proj_out = self.td / "r9_h1_proj.json"
        g1 = _goal_bytes(
            policy_tar_bytes=self.pt,
            service_cmd=["/usr/bin/demo", "--v1"],
            owner_key=self.owner_key,
            advisor_key=self.advisor_key,
        )
        r1 = _cut_release(self.td / "r9_h1_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)
        self._adopt_v1(st, rel_dir=r1, proj_out=proj_out)

        # 1. Enroll an active standing grant!
        t2 = NOW + datetime.timedelta(minutes=5)
        en = _DV.issue_enrollment_nonce_for_device(
            st,
            grant_id="g-r9-h1",
            mode="standing-approval",
            covered_signers=[self.advisor_key],
            grant_class="ordinary",
            developer_mode=False,
            ceremony_level="ordinary",
            not_after="2027-01-01T00:00:00Z",
            allow_same_fs_anchor=True,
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
                "grant_id": "g-r9-h1",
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
        _DV.enroll_standing_grant(st, record_bytes=en_rec, allow_same_fs_anchor=True, now=t2)

        # 2. Persist a per-change REJECT for a proposed release g_bad (raising approval_seq and UTC floor)!
        t3 = NOW + datetime.timedelta(minutes=10)
        g_bad = _goal_bytes(
            policy_tar_bytes=self.pt,
            service_cmd=["/usr/bin/demo", "--bad"],
            owner_key=self.owner_key,
            advisor_key=self.advisor_key,
        )
        r_bad = _cut_release(self.td / "r9_h1_rbad", kr=self.kr, release_version=2, policy_tar_bytes=self.pt, goal_bytes=g_bad, now=t3)
        p_bad = _DV.propose_release(st, release_source=r_bad, allow_same_fs_anchor=True, now=t3)
        rej_rec = _sign_approval_record(
            self.owner_seed,
            {
                "schema_version": 9,
                "record_kind": "per-change",
                "host": HOST_KEY,
                "signer": self.owner_key,
                "sig_alg": "ed25519",
                "approval_seq": 2,
                "verdict": "reject",
                "refused": ["supervision/service:com.tendcf.demo.main"],
                "ceremony_class": p_bad["ceremony_class"],
                "nonce": p_bad["nonce"],
                "baseline_sha256": p_bad["baseline_sha256"],
                "proposed_sha256": p_bad["proposed_sha256"],
                "briefing_sha256": p_bad["briefing_sha256"],
            },
        )
        rej_out = _DV.accept_release(st, release_source=r_bad, record_bytes=rej_rec, projection_out=proj_out, allow_same_fs_anchor=True, now=t3)
        self.assertEqual(rej_out["decision"], "rejected")

        # Snapshot intact store state BEFORE corrupting ONLY `<anchor>.consumed-nonces`!
        w_before = json.loads(anc.read_text(encoding="utf-8"))
        store_dir = st / "approval" / "replay-store"
        store_before = json.loads((store_dir / f"replay-store.v{w_before['store_generation']}.json").read_text(encoding="utf-8"))
        self.assertEqual(len(store_before["persisted_rejects"]), 1)
        self.assertEqual(len(store_before["grants"]), 1)
        self.assertGreaterEqual(store_before["approval_seq"], 2)
        self.assertIsNotNone(store_before["last_seen_utc"])

        # Corrupt ONLY `<anchor>.consumed-nonces` while leaving witness & approval store 100% intact!
        ledger_path = anc.parent / f"{anc.name}.consumed-nonces"
        corrupt_bytes = b'{"host_key":"broken'
        ledger_path.write_bytes(corrupt_bytes)
        os.chmod(os.fspath(ledger_path), 0o600)

        t4 = NOW + datetime.timedelta(minutes=15)
        ch = _DV.issue_recovery_nonce_for_device(st, repair_consumed_ledger=True, allow_same_fs_anchor=True, now=t4)
        rec = _sign_approval_record(
            self.owner_seed,
            {
                "schema_version": 9,
                "record_kind": "per-change",
                "host": HOST_KEY,
                "signer": self.owner_key,
                "sig_alg": "ed25519",
                "approval_seq": 1,
                "verdict": "accept",
                "ceremony_class": "baseline",
                "nonce": ch["nonce"],
                "proposed_sha256": ch["baseline_sha256"],
                "briefing_sha256": ch["recovery_action_sha256"],
            },
        )
        out = _DV.recover_approval_store(
            st,
            record_bytes=rec,
            recovery_epoch=ch["recovery_epoch"],
            repair_consumed_ledger=True,
            allow_same_fs_anchor=True,
            now=t4,
        )
        self.assertEqual(out["status"], "recovered")
        self.assertTrue(out["store_preserved"])
        self.assertFalse(out["grants_voided"])
        self.assertEqual(Path(out["preserved_corrupt_ledger"]).read_bytes(), corrupt_bytes)

        # Verify store generation, persisted rejects, active grant, approval_seq, and utc_floor are 100% PRESERVED!
        w_after = json.loads(anc.read_text(encoding="utf-8"))
        self.assertEqual(w_after["store_generation"], w_before["store_generation"])
        self.assertEqual(w_after["store_sha256"], w_before["store_sha256"])
        store_after = json.loads((store_dir / f"replay-store.v{w_after['store_generation']}.json").read_text(encoding="utf-8"))
        self.assertEqual(store_after, store_before)

        # Standing application of the previously REJECTED `g_bad` MUST STILL be blocked by the preserved persisted reject!
        t5 = NOW + datetime.timedelta(minutes=20)
        app_bad = _sign_approval_record(
            self.advisor_seed,
            {
                "schema_version": 9,
                "record_kind": "standing-application",
                "host": HOST_KEY,
                "signer": self.advisor_key,
                "sig_alg": "ed25519",
                "grant_id": "g-r9-h1",
                "generation": 1,
                "enrollment_nonce": en["nonce"],
                "application_seq": 1,
                "ceremony_class": "ordinary",
                "baseline_sha256": _AE.canonical_sha256(json.loads(g1)),
                "proposed_sha256": _AE.canonical_sha256(json.loads(g_bad)),
            },
        )
        with self.assertRaises(_DV.DeviceValidateError) as cm_rej:
            _DV.accept_release(st, release_source=r_bad, record_bytes=app_bad, projection_out=proj_out, allow_same_fs_anchor=True, now=t5)
        self.assertEqual(cm_rej.exception.code, "persisted_reject_active")

    def test_r9_h2_delivery_mode_mismatch_on_baseline_change_cannot_flip_recovery_owners(self) -> None:
        # Establish A/B state: goal names owner A, witness pins out-of-band recovery owner B!
        st, anc = self._init_consented_device("state_r9_h2")
        proj_out = self.td / "r9_h2_proj.json"
        g1 = _goal_bytes(
            policy_tar_bytes=self.pt,
            service_cmd=["/usr/bin/demo", "--v1"],
            owner_key=self.owner_key,
            advisor_key=self.advisor_key,
        )
        r1 = _cut_release(self.td / "r9_h2_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)
        self._adopt_v1(st, rel_dir=r1, proj_out=proj_out)

        anc.unlink()
        shutil.rmtree(st / "approval")
        t2 = NOW + datetime.timedelta(minutes=5)
        ch = _DV.issue_recovery_nonce_for_device(
            st,
            reestablish_anchor=True,
            recovery_owner_keys=[self.other_key],
            allow_same_fs_anchor=True,
            now=t2,
        )
        rec_r = _sign_approval_record(
            self.other_seed,
            {
                "schema_version": 9,
                "record_kind": "per-change",
                "host": HOST_KEY,
                "signer": self.other_key,
                "sig_alg": "ed25519",
                "approval_seq": 1,
                "verdict": "accept",
                "ceremony_class": "baseline",
                "nonce": ch["nonce"],
                "proposed_sha256": ch["baseline_sha256"],
                "briefing_sha256": ch["recovery_action_sha256"],
            },
        )
        _DV.recover_approval_store(
            st,
            record_bytes=rec_r,
            recovery_epoch=ch["recovery_epoch"],
            reestablish_anchor=True,
            recovery_owner_keys=[self.other_key],
            allow_same_fs_anchor=True,
            now=t2,
        )
        self.assertEqual(json.loads(anc.read_text(encoding="utf-8"))["pinned_owners"], [self.other_key])

        # Create a BASELINE-class change with UNCHANGED goal owners (change only the non-owner advisor key in device-trust)!
        _adv2_seed, adv2_key = _mk_keypair(0x66)
        t3 = NOW + datetime.timedelta(minutes=10)
        g2 = _goal_bytes(
            policy_tar_bytes=self.pt,
            service_cmd=["/usr/bin/demo", "--v1"],
            owner_key=self.owner_key,
            advisor_key=adv2_key,
        )
        r2 = _cut_release(self.td / "r9_h2_r2", kr=self.kr, release_version=2, policy_tar_bytes=self.pt, goal_bytes=g2, now=t3)

        # Direction 1: Proposed as ordinary update (`is_readoption=False`, owners unchanged).
        p_ord = _DV.propose_release(st, release_source=r2, is_readoption=False, allow_same_fs_anchor=True, now=t3)
        self.assertFalse(p_ord["briefing"]["is_readoption"])
        self.assertFalse(p_ord["briefing"]["updates_recovery_owners"])
        rec_ord = _sign_approval_record(
            self.owner_seed,
            {
                "schema_version": 9,
                "record_kind": "per-change",
                "host": HOST_KEY,
                "signer": self.owner_key,
                "sig_alg": "ed25519",
                "approval_seq": 1,
                "verdict": "accept",
                "ceremony_class": p_ord["ceremony_class"],
                "nonce": p_ord["nonce"],
                "baseline_sha256": p_ord["baseline_sha256"],
                "proposed_sha256": p_ord["proposed_sha256"],
                "briefing_sha256": p_ord["briefing_sha256"],
            },
        )
        # Delivering with `is_readoption=True` MUST fail BEFORE reservation (`proposal_mode_mismatch`), even with a baseline-class signed record!
        with self.assertRaises(_DV.DeviceValidateError) as cm_d1:
            _DV.accept_release(st, release_source=r2, record_bytes=rec_ord, projection_out=proj_out, is_readoption=True, allow_same_fs_anchor=True, now=t3)
        self.assertEqual(cm_d1.exception.code, "proposal_mode_mismatch")
        self.assertEqual(json.loads(anc.read_text(encoding="utf-8"))["pinned_owners"], [self.other_key])

        # Even if a signed record omits `briefing_sha256`, mismatched delivery mode STILL fails on anchored `release_binding`!
        rec_ord_nobrief = _sign_approval_record(
            self.owner_seed,
            {
                "schema_version": 9,
                "record_kind": "per-change",
                "host": HOST_KEY,
                "signer": self.owner_key,
                "sig_alg": "ed25519",
                "approval_seq": 1,
                "verdict": "accept",
                "ceremony_class": p_ord["ceremony_class"],
                "nonce": p_ord["nonce"],
                "baseline_sha256": p_ord["baseline_sha256"],
                "proposed_sha256": p_ord["proposed_sha256"],
            },
        )
        with self.assertRaises(_DV.DeviceValidateError) as cm_d1_nb:
            _DV.accept_release(st, release_source=r2, record_bytes=rec_ord_nobrief, projection_out=proj_out, is_readoption=True, allow_same_fs_anchor=True, now=t3)
        self.assertEqual(cm_d1_nb.exception.code, "proposal_mode_mismatch")

        # Matching delivery (`is_readoption=False`) succeeds AND preserves independent recovery owner B!
        ok_ord = _DV.accept_release(st, release_source=r2, record_bytes=rec_ord, projection_out=proj_out, is_readoption=False, allow_same_fs_anchor=True, now=t3)
        self.assertEqual(ok_ord["decision"], "applied")
        self.assertEqual(json.loads(anc.read_text(encoding="utf-8"))["pinned_owners"], [self.other_key])

        # Direction 2: Proposed as explicit re-adoption (`is_readoption=True`, owners unchanged).
        _adv3_seed, adv3_key = _mk_keypair(0x67)
        t4 = NOW + datetime.timedelta(minutes=15)
        g3 = _goal_bytes(
            policy_tar_bytes=self.pt,
            service_cmd=["/usr/bin/demo", "--v1"],
            owner_key=self.owner_key,
            advisor_key=adv3_key,
        )
        r3 = _cut_release(self.td / "r9_h2_r3", kr=self.kr, release_version=3, policy_tar_bytes=self.pt, goal_bytes=g3, now=t4)
        p_re = _DV.propose_release(st, release_source=r3, is_readoption=True, allow_same_fs_anchor=True, now=t4)
        self.assertTrue(p_re["briefing"]["is_readoption"])
        self.assertTrue(p_re["briefing"]["updates_recovery_owners"])
        rec_re = _sign_approval_record(
            self.owner_seed,
            {
                "schema_version": 9,
                "record_kind": "per-change",
                "host": HOST_KEY,
                "signer": self.owner_key,
                "sig_alg": "ed25519",
                "approval_seq": 2,
                "verdict": "accept",
                "ceremony_class": "baseline",
                "nonce": p_re["nonce"],
                "baseline_sha256": p_re["baseline_sha256"],
                "proposed_sha256": p_re["proposed_sha256"],
                "briefing_sha256": p_re["briefing_sha256"],
            },
        )
        # Delivering with `is_readoption=False` MUST fail BEFORE reservation (`proposal_mode_mismatch`)!
        with self.assertRaises(_DV.DeviceValidateError) as cm_d2:
            _DV.accept_release(st, release_source=r3, record_bytes=rec_re, projection_out=proj_out, is_readoption=False, allow_same_fs_anchor=True, now=t4)
        self.assertEqual(cm_d2.exception.code, "proposal_mode_mismatch")
        self.assertEqual(json.loads(anc.read_text(encoding="utf-8"))["pinned_owners"], [self.other_key])

        # Matching delivery (`is_readoption=True`) succeeds AND explicitly updates witness `pinned_owners` to `[A]`!
        ok_re = _DV.accept_release(st, release_source=r3, record_bytes=rec_re, projection_out=proj_out, is_readoption=True, allow_same_fs_anchor=True, now=t4)
        self.assertEqual(ok_re["decision"], "applied")
        self.assertEqual(json.loads(anc.read_text(encoding="utf-8"))["pinned_owners"], [self.owner_key])

    def test_r9_h3_interrupted_supersession_during_combined_reestablish_ledger_repair_blocks_replay(self) -> None:
        st, anc = self._init_consented_device("state_r9_h3")
        proj_out = self.td / "r9_h3_proj.json"
        g1 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v1"], owner_key=self.owner_key)
        r1 = _cut_release(self.td / "r9_h3_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)
        self._adopt_v1(st, rel_dir=r1, proj_out=proj_out)

        # Combined missing anchor + corrupt ledger + wiped approval store!
        anc.unlink()
        shutil.rmtree(st / "approval")
        ledger_path = anc.parent / f"{anc.name}.consumed-nonces"
        corrupt_bytes = b'{"host_key":"truncated'
        ledger_path.write_bytes(corrupt_bytes)
        os.chmod(os.fspath(ledger_path), 0o600)

        t2 = NOW + datetime.timedelta(minutes=5)
        ch1 = _DV.issue_recovery_nonce_for_device(
            st,
            reestablish_anchor=True,
            repair_consumed_ledger=True,
            recovery_owner_keys=[self.owner_key],
            allow_same_fs_anchor=True,
            now=t2,
        )
        rec1 = _sign_approval_record(
            self.owner_seed,
            {
                "schema_version": 9,
                "record_kind": "per-change",
                "host": HOST_KEY,
                "signer": self.owner_key,
                "sig_alg": "ed25519",
                "approval_seq": 1,
                "verdict": "accept",
                "ceremony_class": "baseline",
                "nonce": ch1["nonce"],
                "proposed_sha256": ch1["baseline_sha256"],
                "briefing_sha256": ch1["recovery_action_sha256"],
            },
        )
        # Cut right between witness publication and ledger replacement!
        with self.assertRaises(RuntimeError):
            _DV.recover_approval_store(
                st,
                record_bytes=rec1,
                recovery_epoch=ch1["recovery_epoch"],
                reestablish_anchor=True,
                repair_consumed_ledger=True,
                recovery_owner_keys=[self.owner_key],
                allow_same_fs_anchor=True,
                now=t2,
                between_witness_and_ledger_hook=lambda: (_ for _ in ()).throw(RuntimeError("cut before ledger write")),
            )

        # Lose the newly published witness + approval store; damaged ledger & `.reestablish-tx` remain!
        anc.unlink()
        shutil.rmtree(st / "approval")
        tx_path = anc.parent / f"{anc.name}.reestablish-tx"
        self.assertTrue(tx_path.exists())

        # Start superseding ledger repair issuance AND INTERRUPT IT BEFORE writing the replacement challenge!
        t3 = NOW + datetime.timedelta(minutes=10)
        with self.assertRaises(RuntimeError):
            _DV.issue_recovery_nonce_for_device(
                st,
                reestablish_anchor=True,
                repair_consumed_ledger=True,
                recovery_owner_keys=[self.owner_key],
                allow_same_fs_anchor=True,
                now=t3,
                before_supersede_challenge_write_hook=lambda: (_ for _ in ()).throw(RuntimeError("cut during supersession")),
            )
        # `.reestablish-tx` MUST STILL EXIST so `rec1` CANNOT reopen or replay!
        self.assertTrue(tx_path.exists())
        with self.assertRaises(_DV.DeviceValidateError) as cm_rep:
            _DV.recover_approval_store(
                st,
                record_bytes=rec1,
                recovery_epoch=ch1["recovery_epoch"],
                reestablish_anchor=True,
                repair_consumed_ledger=True,
                recovery_owner_keys=[self.owner_key],
                allow_same_fs_anchor=True,
                now=t3,
            )
        self.assertEqual(cm_rep.exception.code, "recovery_nonce_replayed")

        # Complete supersession cleanly -> writes replacement challenge carrying `ch1["nonce"]`, THEN unlinks `.reestablish-tx`!
        ch2 = _DV.issue_recovery_nonce_for_device(
            st,
            reestablish_anchor=True,
            repair_consumed_ledger=True,
            recovery_owner_keys=[self.owner_key],
            allow_same_fs_anchor=True,
            now=t3,
        )
        self.assertGreater(ch2["recovery_epoch"], ch1["recovery_epoch"])
        self.assertFalse(tx_path.exists())
        rec2 = _sign_approval_record(
            self.owner_seed,
            {
                "schema_version": 9,
                "record_kind": "per-change",
                "host": HOST_KEY,
                "signer": self.owner_key,
                "sig_alg": "ed25519",
                "approval_seq": 1,
                "verdict": "accept",
                "ceremony_class": "baseline",
                "nonce": ch2["nonce"],
                "proposed_sha256": ch2["baseline_sha256"],
                "briefing_sha256": ch2["recovery_action_sha256"],
            },
        )
        out = _DV.recover_approval_store(
            st,
            record_bytes=rec2,
            recovery_epoch=ch2["recovery_epoch"],
            reestablish_anchor=True,
            repair_consumed_ledger=True,
            recovery_owner_keys=[self.owner_key],
            allow_same_fs_anchor=True,
            now=t3,
        )
        self.assertEqual(out["status"], "recovered")
        repaired_nonces = json.loads(ledger_path.read_text(encoding="utf-8"))["consumed_nonces"]
        # Both the ambiguously interrupted `ch1["nonce"]` AND `ch2["nonce"]` MUST be durably burned in the repaired ledger!
        self.assertIn(ch1["nonce"], repaired_nonces)
        self.assertIn(ch2["nonce"], repaired_nonces)

    def test_r9_h4_legacy_r7_pending_owner_rotation_reconciled_by_r9_updates_pinned_owners(self) -> None:
        # Subcase A: Legacy R7 pending owner rotation (owner A -> owner C) without `update_pinned_owners` in device_tx!
        st, anc = self._init_consented_device("state_r9_h4_a")
        proj_out = self.td / "r9_h4_a_proj.json"
        g1 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v1"], owner_key=self.owner_key)
        r1 = _cut_release(self.td / "r9_h4_a_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)
        self._adopt_v1(st, rel_dir=r1, proj_out=proj_out)

        _seed_c, owner_c = _mk_keypair(0x77)
        t2 = NOW + datetime.timedelta(minutes=5)
        g2 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v1"], owner_key=owner_c)
        r2 = _cut_release(self.td / "r9_h4_a_r2", kr=self.kr, release_version=2, policy_tar_bytes=self.pt, goal_bytes=g2, now=t2)
        p2 = _DV.propose_release(st, release_source=r2, allow_same_fs_anchor=True, now=t2)
        rec2 = _sign_approval_record(
            self.owner_seed,
            {
                "schema_version": 9,
                "record_kind": "per-change",
                "host": HOST_KEY,
                "signer": self.owner_key,
                "sig_alg": "ed25519",
                "approval_seq": 2,
                "verdict": "accept",
                "ceremony_class": p2["ceremony_class"],
                "nonce": p2["nonce"],
                "baseline_sha256": p2["baseline_sha256"],
                "proposed_sha256": p2["proposed_sha256"],
                "briefing_sha256": p2["briefing_sha256"],
            },
        )
        with self.assertRaises(RuntimeError):
            _DV.accept_release(
                st,
                release_source=r2,
                record_bytes=rec2,
                projection_out=proj_out,
                allow_same_fs_anchor=True,
                now=t2,
                before_publish_hook=lambda: (_ for _ in ()).throw(RuntimeError("cut before publish")),
            )

        # Rewrite anchored `pending_actuation.device_tx` to exact legacy R7 format (schema_version=1, no update_pinned_owners)!
        w_doc = json.loads(anc.read_text(encoding="utf-8"))
        store_file = st / "approval" / "replay-store" / f"replay-store.v{w_doc['store_generation']}.json"
        s_doc = json.loads(store_file.read_text(encoding="utf-8"))
        s_doc["pending_actuation"]["device_tx"].pop("update_pinned_owners", None)
        s_doc["pending_actuation"]["device_tx"]["schema_version"] = 1
        new_sraw = _AE.jcs_dumps(s_doc)
        store_file.write_bytes(new_sraw)
        w_doc["store_sha256"] = hashlib.sha256(new_sraw).hexdigest()
        anc.write_bytes(_AE.jcs_dumps(w_doc))

        # Reconcile MUST derive the owner transition from authenticated prior/proposed goals and replace removed owner A with C!
        rec_out = _DV.reconcile_device_actuation(st, applied="auto", allow_same_fs_anchor=True)
        self.assertTrue(rec_out["applied_on_device"])
        self.assertEqual(json.loads(anc.read_text(encoding="utf-8"))["pinned_owners"], [owner_c])

        # Subcase B: Ambiguous legacy R7 pending tx in A/B state (goal owners unchanged [A], witness pins [B]) -> MUST refuse BEFORE promoting!
        st_b, anc_b = self._init_consented_device("state_r9_h4_b")
        proj_b = self.td / "r9_h4_b_proj.json"
        self._adopt_v1(st_b, rel_dir=r1, proj_out=proj_b)
        anc_b.unlink()
        shutil.rmtree(st_b / "approval")
        ch_b = _DV.issue_recovery_nonce_for_device(st_b, reestablish_anchor=True, recovery_owner_keys=[self.other_key], allow_same_fs_anchor=True, now=t2)
        rec_rb = _sign_approval_record(
            self.other_seed,
            {
                "schema_version": 9,
                "record_kind": "per-change",
                "host": HOST_KEY,
                "signer": self.other_key,
                "sig_alg": "ed25519",
                "approval_seq": 1,
                "verdict": "accept",
                "ceremony_class": "baseline",
                "nonce": ch_b["nonce"],
                "proposed_sha256": ch_b["baseline_sha256"],
                "briefing_sha256": ch_b["recovery_action_sha256"],
            },
        )
        _DV.recover_approval_store(st_b, record_bytes=rec_rb, recovery_epoch=ch_b["recovery_epoch"], reestablish_anchor=True, recovery_owner_keys=[self.other_key], allow_same_fs_anchor=True, now=t2)
        t3 = NOW + datetime.timedelta(minutes=10)
        g_svc = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v2"], owner_key=self.owner_key)
        r_svc = _cut_release(self.td / "r9_h4_b_r2", kr=self.kr, release_version=2, policy_tar_bytes=self.pt, goal_bytes=g_svc, now=t3)
        p_svc = _DV.propose_release(st_b, release_source=r_svc, allow_same_fs_anchor=True, now=t3)
        rec_svc = _sign_approval_record(
            self.owner_seed,
            {
                "schema_version": 9,
                "record_kind": "per-change",
                "host": HOST_KEY,
                "signer": self.owner_key,
                "sig_alg": "ed25519",
                "approval_seq": 1,
                "verdict": "accept",
                "ceremony_class": p_svc["ceremony_class"],
                "nonce": p_svc["nonce"],
                "baseline_sha256": p_svc["baseline_sha256"],
                "proposed_sha256": p_svc["proposed_sha256"],
                "briefing_sha256": p_svc["briefing_sha256"],
            },
        )
        with self.assertRaises(RuntimeError):
            _DV.accept_release(
                st_b,
                release_source=r_svc,
                record_bytes=rec_svc,
                projection_out=proj_b,
                allow_same_fs_anchor=True,
                now=t3,
                before_publish_hook=lambda: (_ for _ in ()).throw(RuntimeError("cut before publish")),
            )
        wb_doc = json.loads(anc_b.read_text(encoding="utf-8"))
        sf_b = st_b / "approval" / "replay-store" / f"replay-store.v{wb_doc['store_generation']}.json"
        sb_doc = json.loads(sf_b.read_text(encoding="utf-8"))
        sb_doc["pending_actuation"]["device_tx"].pop("update_pinned_owners", None)
        sb_doc["pending_actuation"]["device_tx"]["schema_version"] = 1
        new_sb = _AE.jcs_dumps(sb_doc)
        sf_b.write_bytes(new_sb)
        wb_doc["store_sha256"] = hashlib.sha256(new_sb).hexdigest()
        anc_b.write_bytes(_AE.jcs_dumps(wb_doc))

        # Remove projection_out to verify reconcile refuses BEFORE promoting outputs!
        proj_b.unlink()
        with self.assertRaises(_DV.DeviceValidateError) as cm_amb:
            _DV.reconcile_device_actuation(st_b, applied="auto", allow_same_fs_anchor=True)
        self.assertEqual(cm_amb.exception.code, "reconcile_ambiguous")
        self.assertFalse(proj_b.exists())
        self.assertEqual(json.loads(anc_b.read_text(encoding="utf-8"))["pinned_owners"], [self.other_key])

    def test_r9_m1_ordinary_replay_store_mutation_fails_before_committing_when_ledger_unwritable(self) -> None:
        st, anc = self._init_consented_device("state_r9_m1")
        proj_out = self.td / "r9_m1_proj.json"
        g1 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v1"], owner_key=self.owner_key)
        r1 = _cut_release(self.td / "r9_m1_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)
        self._adopt_v1(st, rel_dir=r1, proj_out=proj_out)

        # Complete one recovery so witness carries `last_consumed_recovery_nonce`.
        shutil.rmtree(st / "approval")
        t2 = NOW + datetime.timedelta(minutes=5)
        ch = _DV.issue_recovery_nonce_for_device(st, allow_same_fs_anchor=True, now=t2)
        rec = _sign_approval_record(
            self.owner_seed,
            {
                "schema_version": 9,
                "record_kind": "per-change",
                "host": HOST_KEY,
                "signer": self.owner_key,
                "sig_alg": "ed25519",
                "approval_seq": 1,
                "verdict": "accept",
                "ceremony_class": "baseline",
                "nonce": ch["nonce"],
                "proposed_sha256": ch["baseline_sha256"],
                "briefing_sha256": ch["recovery_action_sha256"],
            },
        )
        _DV.recover_approval_store(st, record_bytes=rec, recovery_epoch=ch["recovery_epoch"], allow_same_fs_anchor=True, now=t2)

        # Corrupt `<anchor>.consumed-nonces` and record exact anchor state BEFORE an ordinary `propose` mutation!
        ledger_path = anc.parent / f"{anc.name}.consumed-nonces"
        ledger_path.write_bytes(b'{"host_key":"corrupt')
        os.chmod(os.fspath(ledger_path), 0o600)
        w_before = json.loads(anc.read_text(encoding="utf-8"))

        t3 = NOW + datetime.timedelta(minutes=10)
        g2 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v2"], owner_key=self.owner_key)
        r2 = _cut_release(self.td / "r9_m1_r2", kr=self.kr, release_version=2, policy_tar_bytes=self.pt, goal_bytes=g2, now=t3)
        with self.assertRaises(_DV.DeviceValidateError) as cm_mut:
            _DV.propose_release(st, release_source=r2, allow_same_fs_anchor=True, now=t3)
        self.assertEqual(cm_mut.exception.code, "consumed_ledger_corrupt")

        # Witness generation and store_sha256 MUST be UNCHANGED (no half-committed mutation / lost nonce slot)!
        w_after = json.loads(anc.read_text(encoding="utf-8"))
        self.assertEqual(w_after["store_generation"], w_before["store_generation"])
        self.assertEqual(w_after["store_sha256"], w_before["store_sha256"])

    def test_r9_m2_and_m3_local_tampering_cannot_dictate_generation_and_single_atomic_candidate_reused(self) -> None:
        # Part A: Healthy witness — planting a bogus pointer OR huge generation file in store_dir MUST NOT dictate next_gen!
        st_a, anc_a = self._init_consented_device("state_r9_m3_a")
        proj_a = self.td / "r9_m3_a_proj.json"
        g1 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v1"], owner_key=self.owner_key)
        r1 = _cut_release(self.td / "r9_m3_a_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)
        self._adopt_v1(st_a, rel_dir=r1, proj_out=proj_a)
        prior_gen = json.loads(anc_a.read_text(encoding="utf-8"))["store_generation"]

        shutil.rmtree(st_a / "approval")
        t2 = NOW + datetime.timedelta(minutes=5)
        ch_a = _DV.issue_recovery_nonce_for_device(st_a, allow_same_fs_anchor=True, now=t2)
        rec_a = _sign_approval_record(
            self.owner_seed,
            {
                "schema_version": 9,
                "record_kind": "per-change",
                "host": HOST_KEY,
                "signer": self.owner_key,
                "sig_alg": "ed25519",
                "approval_seq": 1,
                "verdict": "accept",
                "ceremony_class": "baseline",
                "nonce": ch_a["nonce"],
                "proposed_sha256": ch_a["baseline_sha256"],
                "briefing_sha256": ch_a["recovery_action_sha256"],
            },
        )
        # Plant a transaction-matching bogus `recovery-candidate.json` with MAX_SAFE_INT!
        store_dir_a = st_a / "approval" / "replay-store"
        store_dir_a.mkdir(parents=True, mode=0o700)
        os.chmod(os.fspath(st_a / "approval"), 0o700)
        os.chmod(os.fspath(store_dir_a), 0o700)
        (store_dir_a / "recovery-candidate.json").write_bytes(
            _AE.jcs_dumps(
                {
                    "host_key": HOST_KEY,
                    "recovery_epoch": ch_a["recovery_epoch"],
                    "nonce": ch_a["nonce"],
                    "recovery_action_sha256": ch_a["recovery_action_sha256"],
                    "store_generation": _AE.MAX_SAFE_INT,
                    "store_sha256": "0" * 64,
                }
            )
        )
        os.chmod(os.fspath(store_dir_a / "recovery-candidate.json"), 0o600)

        ok_a = _DV.recover_approval_store(st_a, record_bytes=rec_a, recovery_epoch=ch_a["recovery_epoch"], allow_same_fs_anchor=True, now=t2)
        self.assertEqual(ok_a["status"], "recovered")
        # Healthy witness MUST strictly commit `prior_gen + 1`, ignoring the planted MAX_SAFE_INT pointer!
        self.assertEqual(json.loads(anc_a.read_text(encoding="utf-8"))["store_generation"], prior_gen + 1)

        # Part B: Re-establishment — reserved_store_generation lives in trusted independent challenge, NO local pointer file!
        st_b, anc_b = self._init_consented_device("state_r9_m3_b")
        proj_b = self.td / "r9_m3_b_proj.json"
        self._adopt_v1(st_b, rel_dir=r1, proj_out=proj_b)
        anc_b.unlink()
        ch_b = _DV.issue_recovery_nonce_for_device(st_b, reestablish_anchor=True, recovery_owner_keys=[self.owner_key], allow_same_fs_anchor=True, now=t2)
        reserved_g = ch_b["reserved_store_generation"]
        self.assertIsInstance(reserved_g, int)

        rec_b = _sign_approval_record(
            self.owner_seed,
            {
                "schema_version": 9,
                "record_kind": "per-change",
                "host": HOST_KEY,
                "signer": self.owner_key,
                "sig_alg": "ed25519",
                "approval_seq": 1,
                "verdict": "accept",
                "ceremony_class": "baseline",
                "nonce": ch_b["nonce"],
                "proposed_sha256": ch_b["baseline_sha256"],
                "briefing_sha256": ch_b["recovery_action_sha256"],
            },
        )
        store_dir_b = st_b / "approval" / "replay-store"
        # Simulate repeated cuts right after the single atomic candidate file is written (no second pointer write exists)!
        for _ in range(2):
            with self.assertRaises(RuntimeError):
                _DV.recover_approval_store(
                    st_b,
                    record_bytes=rec_b,
                    recovery_epoch=ch_b["recovery_epoch"],
                    reestablish_anchor=True,
                    recovery_owner_keys=[self.owner_key],
                    allow_same_fs_anchor=True,
                    now=t2,
                    before_witness_write_hook=lambda: (_ for _ in ()).throw(RuntimeError("cut after candidate write")),
                )
            self.assertFalse((store_dir_b / "recovery-candidate.json").exists())
            self.assertTrue((store_dir_b / f"replay-store.v{reserved_g}.json").exists())
            self.assertFalse((store_dir_b / f"replay-store.v{reserved_g + 1}.json").exists())

        ok_b = _DV.recover_approval_store(st_b, record_bytes=rec_b, recovery_epoch=ch_b["recovery_epoch"], reestablish_anchor=True, recovery_owner_keys=[self.owner_key], allow_same_fs_anchor=True, now=t2)
        self.assertEqual(ok_b["status"], "recovered")
        self.assertEqual(json.loads(anc_b.read_text(encoding="utf-8"))["store_generation"], reserved_g)

    def test_r9_m4_migrate_legacy_r7_empty_owner_pending_intent_keeps_nonempty_immutable(self) -> None:
        st, _ = self._init_consented_device("state_r9_m4", with_anchor=False, bootstrap_owner_keys=())
        anc_dir = self.td / "r9_m4_anc"
        anc_dir.mkdir(mode=0o700)
        os.chmod(os.fspath(anc_dir), 0o700)
        anc = anc_dir / "host.anchor"

        # Configure anchor locator first (no owners yet), then plant the exact legacy R7 empty-owner pending witness!
        _DV.configure_device_consent(st, rollback_anchor_path=anc, allow_same_fs_anchor=True)
        r7_empty_witness = {
            "host_key": HOST_KEY,
            "enrolled": False,
            "provisioning_pending": True,
            "pinned_baseline_sha256": None,
            "pinned_owners": [],
            "pinned_hwm": None,
            "recovery_epoch": 0,
            "recovery_challenge": None,
            "last_consumed_recovery_nonce": None,
            "last_consumed_recovery": None,
        }
        anc.write_bytes(_AE.jcs_dumps(r7_empty_witness))
        os.chmod(os.fspath(anc), 0o600)

        def _run_cli(*args: str, expect_ok: bool = True) -> dict:
            env = dict(os.environ)
            env["TENDCF_ALLOW_SIMULATED_ANCHOR"] = "1"
            p = subprocess.run(
                [sys.executable, "-I", "-S", "-W", "error", str(REPO / "tools" / "tendcf_validate.py"), *args],
                text=True,
                capture_output=True,
                env=env,
            )
            if expect_ok:
                self.assertEqual(p.returncode, 0, msg=f"args={args}\nstdout={p.stdout}\nstderr={p.stderr}")
                return json.loads(p.stdout)
            self.assertNotEqual(p.returncode, 0, msg=f"expected failure for args={args}")
            return json.loads(p.stderr)

        # 1. Ordinary configure-consent without explicit migration flag refuses legacy empty-owner intent!
        r_plain = _run_cli("configure-consent", "--state-dir", str(st), "--bootstrap-owner-key", self.owner_key, expect_ok=False)
        self.assertEqual(r_plain["code"], "provisioning_intent_mismatch")

        # 2. Migration with mismatched baseline/HWM MUST refuse!
        r7_bad_base = dict(r7_empty_witness, pinned_baseline_sha256="sha256:" + "1" * 64)
        anc.write_bytes(_AE.jcs_dumps(r7_bad_base))
        r_bad = _run_cli(
            "configure-consent", "--state-dir", str(st), "--bootstrap-owner-key", self.owner_key, "--migrate-empty-owner-intent",
            expect_ok=False,
        )
        self.assertEqual(r_bad["code"], "provisioning_intent_mismatch")

        # 3. Restore exact matching R7 empty-owner witness -> CLI explicit migration succeeds!
        anc.write_bytes(_AE.jcs_dumps(r7_empty_witness))
        r_mig = _run_cli(
            "configure-consent", "--state-dir", str(st), "--bootstrap-owner-key", self.owner_key, "--migrate-empty-owner-intent",
        )
        self.assertTrue(r_mig["provisioning_authorized"])
        self.assertTrue(r_mig["migrated_empty_owner_intent"])
        self.assertEqual(json.loads(anc.read_text(encoding="utf-8"))["pinned_owners"], [self.owner_key])

        # 4. Once non-empty, pending intent is STRICTLY IMMUTABLE even if `--migrate-empty-owner-intent` is passed!
        r_immut = _run_cli(
            "configure-consent", "--state-dir", str(st), "--bootstrap-owner-key", self.other_key, "--migrate-empty-owner-intent",
            expect_ok=False,
        )
        self.assertEqual(r_immut["code"], "provisioning_intent_mismatch")

        # 5. First adoption now completes cleanly!
        g1 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v1"], owner_key=self.owner_key)
        rel1 = _cut_release(self.td / "r9_m4_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)
        self._adopt_v1(st, rel_dir=rel1, proj_out=self.td / "r9_m4_proj.json")

    def test_r9_l1_delayed_recovery_retry_preserves_consent_marker_bytes_and_restores_from_recovered_at(self) -> None:
        st, anc = self._init_consented_device("state_r9_l1")
        proj_out = self.td / "r9_l1_proj.json"
        g1 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v1"], owner_key=self.owner_key)
        r1 = _cut_release(self.td / "r9_l1_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)
        self._adopt_v1(st, rel_dir=r1, proj_out=proj_out)

        # Wipe approval store + consent-enrolled marker so recovery writes marker at T1!
        shutil.rmtree(st / "approval")
        marker = st / "consent-enrolled.json"
        marker.unlink()

        t1 = NOW + datetime.timedelta(minutes=5)
        ch = _DV.issue_recovery_nonce_for_device(st, allow_same_fs_anchor=True, now=t1)
        rec = _sign_approval_record(
            self.owner_seed,
            {
                "schema_version": 9,
                "record_kind": "per-change",
                "host": HOST_KEY,
                "signer": self.owner_key,
                "sig_alg": "ed25519",
                "approval_seq": 1,
                "verdict": "accept",
                "ceremony_class": "baseline",
                "nonce": ch["nonce"],
                "proposed_sha256": ch["baseline_sha256"],
                "briefing_sha256": ch["recovery_action_sha256"],
            },
        )
        out1 = _DV.recover_approval_store(st, record_bytes=rec, recovery_epoch=ch["recovery_epoch"], allow_same_fs_anchor=True, now=t1)
        self.assertEqual(out1["status"], "recovered")
        marker_bytes_t1 = marker.read_bytes()
        marker_ino_t1 = marker.stat().st_ino
        self.assertEqual(json.loads(marker_bytes_t1)["enrolled_at"], _TUF.format_utc_timestamp(t1))

        # Delayed identical retry 5 days later MUST preserve exact marker bytes AND inode (zero rewrite)!
        t_later = t1 + datetime.timedelta(days=5)
        out2 = _DV.recover_approval_store(st, record_bytes=rec, recovery_epoch=ch["recovery_epoch"], allow_same_fs_anchor=True, now=t_later)
        self.assertEqual(out2["status"], "already_recovered")
        self.assertEqual(marker.read_bytes(), marker_bytes_t1)
        self.assertEqual(marker.stat().st_ino, marker_ino_t1)

        # If marker was missing after a cut, delayed retry 10 days later MUST restore from durable `recovered_at` (T1)!
        marker.unlink()
        t_much_later = t1 + datetime.timedelta(days=10)
        out3 = _DV.recover_approval_store(st, record_bytes=rec, recovery_epoch=ch["recovery_epoch"], allow_same_fs_anchor=True, now=t_much_later)
        self.assertEqual(out3["status"], "already_recovered")
        self.assertEqual(marker.read_bytes(), marker_bytes_t1)

    def test_r10_h1_preservation_bound_ledger_repair_refuses_transient_read_error_without_resetting_store(self) -> None:
        st, anc = self._init_consented_device("state_r10_h1")
        proj_out = self.td / "r10_h1_proj.json"
        g1 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v1"], owner_key=self.owner_key, advisor_key=self.advisor_key)
        r1 = _cut_release(self.td / "r10_h1_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)
        self._adopt_v1(st, rel_dir=r1, proj_out=proj_out)

        # Persist a reject in the intact store so we can prove it is never erased by a transient read fault!
        t2 = NOW + datetime.timedelta(minutes=5)
        g_bad = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--bad"], owner_key=self.owner_key, advisor_key=self.advisor_key)
        r_bad = _cut_release(self.td / "r10_h1_rbad", kr=self.kr, release_version=2, policy_tar_bytes=self.pt, goal_bytes=g_bad, now=t2)
        p_bad = _DV.propose_release(st, release_source=r_bad, allow_same_fs_anchor=True, now=t2)
        rej = _sign_approval_record(
            self.owner_seed,
            {
                "schema_version": 9,
                "record_kind": "per-change",
                "host": HOST_KEY,
                "signer": self.owner_key,
                "sig_alg": "ed25519",
                "approval_seq": 2,
                "verdict": "reject",
                "refused": ["supervision/service:com.tendcf.demo.main"],
                "ceremony_class": p_bad["ceremony_class"],
                "nonce": p_bad["nonce"],
                "baseline_sha256": p_bad["baseline_sha256"],
                "proposed_sha256": p_bad["proposed_sha256"],
                "briefing_sha256": p_bad["briefing_sha256"],
            },
        )
        _DV.accept_release(st, release_source=r_bad, record_bytes=rej, projection_out=proj_out, allow_same_fs_anchor=True, now=t2)

        w_before = json.loads(anc.read_text(encoding="utf-8"))
        store_dir = st / "approval" / "replay-store"
        store_file = store_dir / f"replay-store.v{w_before['store_generation']}.json"
        store_bytes_before = store_file.read_bytes()

        # Corrupt ONLY `<anchor>.consumed-nonces` and issue preservation-bound repair challenge!
        ledger_path = anc.parent / f"{anc.name}.consumed-nonces"
        ledger_path.write_bytes(b'{"host_key":"truncated')
        os.chmod(os.fspath(ledger_path), 0o600)

        t3 = NOW + datetime.timedelta(minutes=10)
        ch = _DV.issue_recovery_nonce_for_device(st, repair_consumed_ledger=True, allow_same_fs_anchor=True, now=t3)
        self.assertTrue(ch["preserve_store"])
        self.assertEqual(ch["expected_store_generation"], w_before["store_generation"])
        self.assertEqual(ch["expected_store_sha256"], w_before["store_sha256"])

        rec = _sign_approval_record(
            self.owner_seed,
            {
                "schema_version": 9,
                "record_kind": "per-change",
                "host": HOST_KEY,
                "signer": self.owner_key,
                "sig_alg": "ed25519",
                "approval_seq": 1,
                "verdict": "accept",
                "ceremony_class": "baseline",
                "nonce": ch["nonce"],
                "proposed_sha256": ch["baseline_sha256"],
                "briefing_sha256": ch["recovery_action_sha256"],
            },
        )

        # Inject a transient read error inside `ReplayStore.inspect_readonly` at delivery -> MUST fail closed
        # with `preserved_store_unverifiable` and NEVER reset or erase the intact store!
        orig_inspect = _DV._AE.ReplayStore.inspect_readonly
        def _transient_fail(_self: Any, *args: Any, **kwargs: Any) -> dict[str, Any]:
            raise OSError(errno.EIO, "simulated transient store read I/O failure")
        _DV._AE.ReplayStore.inspect_readonly = _transient_fail  # type: ignore[assignment]
        try:
            with self.assertRaises(_DV.DeviceValidateError) as cm_io:
                _DV.recover_approval_store(
                    st,
                    record_bytes=rec,
                    recovery_epoch=ch["recovery_epoch"],
                    repair_consumed_ledger=True,
                    allow_same_fs_anchor=True,
                    now=t3,
                )
            self.assertEqual(cm_io.exception.code, "preserved_store_unverifiable")
        finally:
            _DV._AE.ReplayStore.inspect_readonly = orig_inspect  # type: ignore[assignment]

        # Store file and witness generation MUST be completely untouched after the transient fault!
        self.assertEqual(store_file.read_bytes(), store_bytes_before)
        self.assertEqual(json.loads(anc.read_text(encoding="utf-8"))["store_generation"], w_before["store_generation"])

        # Once readable again, retrying the EXACT SAME signed record repairs ledger & preserves store!
        out = _DV.recover_approval_store(
            st,
            record_bytes=rec,
            recovery_epoch=ch["recovery_epoch"],
            repair_consumed_ledger=True,
            allow_same_fs_anchor=True,
            now=t3,
        )
        self.assertEqual(out["status"], "recovered")
        self.assertTrue(out["store_preserved"])
        self.assertFalse(out["grants_voided"])
        self.assertEqual(store_file.read_bytes(), store_bytes_before)

    def test_r10_h2_healthy_witness_supersession_retires_challenge_before_unlinking_tx_barrier(self) -> None:
        st, anc = self._init_consented_device("state_r10_h2")
        proj_out = self.td / "r10_h2_proj.json"
        g1 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v1"], owner_key=self.owner_key)
        r1 = _cut_release(self.td / "r10_h2_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)
        self._adopt_v1(st, rel_dir=r1, proj_out=proj_out)

        # Simulate prior combined missing-anchor reestablishment + ledger repair interrupted AFTER witness write & BEFORE ledger write!
        anc.unlink()
        shutil.rmtree(st / "approval")
        ledger_path = anc.parent / f"{anc.name}.consumed-nonces"
        ledger_path.write_bytes(b'{"host_key":"corrupt')
        os.chmod(os.fspath(ledger_path), 0o600)

        t2 = NOW + datetime.timedelta(minutes=5)
        ch_old = _DV.issue_recovery_nonce_for_device(
            st,
            reestablish_anchor=True,
            repair_consumed_ledger=True,
            recovery_owner_keys=[self.owner_key],
            allow_same_fs_anchor=True,
            now=t2,
        )
        rec_old = _sign_approval_record(
            self.owner_seed,
            {
                "schema_version": 9,
                "record_kind": "per-change",
                "host": HOST_KEY,
                "signer": self.owner_key,
                "sig_alg": "ed25519",
                "approval_seq": 1,
                "verdict": "accept",
                "ceremony_class": "baseline",
                "nonce": ch_old["nonce"],
                "proposed_sha256": ch_old["baseline_sha256"],
                "briefing_sha256": ch_old["recovery_action_sha256"],
            },
        )
        with self.assertRaises(RuntimeError):
            _DV.recover_approval_store(
                st,
                record_bytes=rec_old,
                recovery_epoch=ch_old["recovery_epoch"],
                reestablish_anchor=True,
                repair_consumed_ledger=True,
                recovery_owner_keys=[self.owner_key],
                allow_same_fs_anchor=True,
                now=t2,
                between_witness_and_ledger_hook=lambda: (_ for _ in ()).throw(RuntimeError("cut before ledger")),
            )

        ch_path = anc.parent / f"{anc.name}.reestablish-challenge"
        tx_path = anc.parent / f"{anc.name}.reestablish-tx"
        self.assertTrue(anc.exists())
        self.assertTrue(ch_path.exists())
        self.assertTrue(tx_path.exists())

        # Healthy-witness supersession interrupted BETWEEN retiring `.reestablish-challenge` and unlinking `.reestablish-tx`!
        t3 = NOW + datetime.timedelta(minutes=10)
        with self.assertRaises(RuntimeError):
            _DV.issue_recovery_nonce_for_device(
                st,
                repair_consumed_ledger=True,
                allow_same_fs_anchor=True,
                now=t3,
                between_challenge_and_tx_unlink_hook=lambda: (_ for _ in ()).throw(RuntimeError("cut between challenge and tx unlink")),
            )
        # `.reestablish-challenge` MUST ALREADY BE GONE while `.reestablish-tx` is STILL ON DISK!
        self.assertFalse(ch_path.exists())
        self.assertTrue(tx_path.exists())

        # Even if the new witness & approval store are lost again, old reestablishment record CANNOT be replayed!
        anc.unlink()
        shutil.rmtree(st / "approval")
        with self.assertRaises(_DV.DeviceValidateError) as cm_old:
            _DV.recover_approval_store(
                st,
                record_bytes=rec_old,
                recovery_epoch=ch_old["recovery_epoch"],
                reestablish_anchor=True,
                repair_consumed_ledger=True,
                recovery_owner_keys=[self.owner_key],
                allow_same_fs_anchor=True,
                now=t3,
            )
        self.assertIn(cm_old.exception.code, ("recovery_nonce_missing", "recovery_nonce_replayed"))

    def test_r10_h3_ambiguous_legacy_reconcile_on_hwm_before_rename_preserves_current_and_supports_owner_resolution(self) -> None:
        # Establish A/B state: goal names owner A, witness pins out-of-band recovery owner B!
        st, anc = self._init_consented_device("state_r10_h3")
        proj_out = self.td / "r10_h3_proj.json"
        pol_link = self.td / "r10_h3_pol_link"
        g1 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v1"], owner_key=self.owner_key)
        r1 = _cut_release(self.td / "r10_h3_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)
        self._adopt_v1(st, rel_dir=r1, proj_out=proj_out, pol_link=pol_link)

        anc.unlink()
        shutil.rmtree(st / "approval")
        t2 = NOW + datetime.timedelta(minutes=5)
        ch = _DV.issue_recovery_nonce_for_device(st, reestablish_anchor=True, recovery_owner_keys=[self.other_key], allow_same_fs_anchor=True, now=t2)
        rec_r = _sign_approval_record(
            self.other_seed,
            {
                "schema_version": 9,
                "record_kind": "per-change",
                "host": HOST_KEY,
                "signer": self.other_key,
                "sig_alg": "ed25519",
                "approval_seq": 1,
                "verdict": "accept",
                "ceremony_class": "baseline",
                "nonce": ch["nonce"],
                "proposed_sha256": ch["baseline_sha256"],
                "briefing_sha256": ch["recovery_action_sha256"],
            },
        )
        _DV.recover_approval_store(st, record_bytes=rec_r, recovery_epoch=ch["recovery_epoch"], reestablish_anchor=True, recovery_owner_keys=[self.other_key], allow_same_fs_anchor=True, now=t2)

        # Start v2 service update (unchanged goal owner A) and cut RIGHT AFTER `hwm.json` write, BEFORE `.prepared-<id>` rename!
        t3 = NOW + datetime.timedelta(minutes=10)
        g2 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v2"], owner_key=self.owner_key)
        r2 = _cut_release(self.td / "r10_h3_r2", kr=self.kr, release_version=2, policy_tar_bytes=self.pt, goal_bytes=g2, now=t3)
        p2 = _DV.propose_release(st, release_source=r2, allow_same_fs_anchor=True, now=t3)
        rec2 = _sign_approval_record(
            self.owner_seed,
            {
                "schema_version": 9,
                "record_kind": "per-change",
                "host": HOST_KEY,
                "signer": self.owner_key,
                "sig_alg": "ed25519",
                "approval_seq": 1,
                "verdict": "accept",
                "ceremony_class": p2["ceremony_class"],
                "nonce": p2["nonce"],
                "baseline_sha256": p2["baseline_sha256"],
                "proposed_sha256": p2["proposed_sha256"],
                "briefing_sha256": p2["briefing_sha256"],
            },
        )
        with self.assertRaises(RuntimeError):
            _DV.accept_release(
                st,
                release_source=r2,
                record_bytes=rec2,
                projection_out=proj_out,
                policy_symlink=pol_link,
                allow_same_fs_anchor=True,
                now=t3,
                after_hwm_hook=lambda: (_ for _ in ()).throw(RuntimeError("cut after hwm before gen rename")),
            )

        # Rewrite anchored `device_tx` to legacy R7 shape (no `update_pinned_owners`, `schema_version=1`)!
        w_doc = json.loads(anc.read_text(encoding="utf-8"))
        sf = st / "approval" / "replay-store" / f"replay-store.v{w_doc['store_generation']}.json"
        s_doc = json.loads(sf.read_text(encoding="utf-8"))
        pa = s_doc["pending_actuation"]
        pa["device_tx"].pop("update_pinned_owners", None)
        pa["device_tx"]["schema_version"] = 1
        new_sraw = _AE.jcs_dumps(s_doc)
        sf.write_bytes(new_sraw)
        w_doc["store_sha256"] = hashlib.sha256(new_sraw).hexdigest()
        anc.write_bytes(_AE.jcs_dumps(w_doc))

        # Snapshot `current` symlink, `gen/` directory entries, and `projection_out` BEFORE ambiguous reconcile!
        cur_link_before = os.readlink(os.fspath(st / "current"))
        gen_entries_before = sorted(os.listdir(os.fspath(st / "gen")))
        proj_before = proj_out.read_bytes()

        # Ambiguous legacy reconcile MUST fail closed BEFORE renaming `.prepared-*`, swapping `current`, pruning `gen/`, or touching outputs!
        with self.assertRaises(_DV.DeviceValidateError) as cm_amb:
            _DV.reconcile_device_actuation(st, applied="auto", allow_same_fs_anchor=True)
        self.assertEqual(cm_amb.exception.code, "reconcile_ambiguous")
        self.assertEqual(os.readlink(os.fspath(st / "current")), cur_link_before)
        self.assertEqual(sorted(os.listdir(os.fspath(st / "gen"))), gen_entries_before)
        self.assertEqual(proj_out.read_bytes(), proj_before)

        # Supply owner-authenticated resolution signed by current witness owner B (`keep_witness_owners`) -> resolves & rolls forward cleanly!
        res_nonce = _DV.legacy_reconcile_owner_nonce(host_key=HOST_KEY, actuation_id=pa["actuation_id"])
        res_digest = _DV.legacy_reconcile_owner_digest(
            host_key=HOST_KEY,
            actuation_id=pa["actuation_id"],
            proposed_sha256=pa["proposed_sha256"],
            baseline_sha256=pa["baseline_sha256"],
            witness_owners=[self.other_key],
            goal_owners=[self.owner_key],
            decision="keep_witness_owners",
        )
        res_rec = _sign_approval_record(
            self.other_seed,
            {
                "schema_version": 9,
                "record_kind": "per-change",
                "host": HOST_KEY,
                "signer": self.other_key,
                "sig_alg": "ed25519",
                "approval_seq": 1,
                "verdict": "accept",
                "ceremony_class": "baseline",
                "nonce": res_nonce,
                "proposed_sha256": pa["proposed_sha256"],
                "briefing_sha256": res_digest,
            },
        )
        ok = _DV.reconcile_device_actuation(
            st,
            applied="auto",
            legacy_owner_decision="keep_witness_owners",
            owner_resolution_record_bytes=res_rec,
            allow_same_fs_anchor=True,
        )
        self.assertTrue(ok["applied_on_device"])
        self.assertEqual(ok["observed_basis"], "rolled_forward_verified_prepared_generation")
        self.assertNotEqual(os.readlink(os.fspath(st / "current")), cur_link_before)
        self.assertEqual(json.loads(anc.read_text(encoding="utf-8"))["pinned_owners"], [self.other_key])

    def test_r10_m1_reestablish_ignores_planted_high_generation_outlier_before_issuance(self) -> None:
        st, anc = self._init_consented_device("state_r10_m1")
        proj_out = self.td / "r10_m1_proj.json"
        g1 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v1"], owner_key=self.owner_key)
        r1 = _cut_release(self.td / "r10_m1_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)
        self._adopt_v1(st, rel_dir=r1, proj_out=proj_out)

        # Lose rollback anchor AND plant an unauthenticated MAX_SAFE_INT outlier file in `store_dir` BEFORE issuance!
        anc.unlink()
        store_dir = st / "approval" / "replay-store"
        outlier = store_dir / f"replay-store.v{_AE.MAX_SAFE_INT}.json"
        outlier_doc = _AE._fresh_store_state(HOST_KEY, store_generation=_AE.MAX_SAFE_INT, applied_baseline_goal=json.loads(g1))
        outlier.write_bytes(_AE.jcs_dumps(outlier_doc))
        os.chmod(os.fspath(outlier), 0o600)

        t2 = NOW + datetime.timedelta(minutes=5)
        ch = _DV.issue_recovery_nonce_for_device(
            st,
            reestablish_anchor=True,
            recovery_owner_keys=[self.owner_key],
            allow_same_fs_anchor=True,
            now=t2,
        )
        # Issuance MUST ignore rollbackable volume outlier and deterministically reserve generation 0!
        self.assertEqual(ch["reserved_store_generation"], 0)
        rec = _sign_approval_record(
            self.owner_seed,
            {
                "schema_version": 9,
                "record_kind": "per-change",
                "host": HOST_KEY,
                "signer": self.owner_key,
                "sig_alg": "ed25519",
                "approval_seq": 1,
                "verdict": "accept",
                "ceremony_class": "baseline",
                "nonce": ch["nonce"],
                "proposed_sha256": ch["baseline_sha256"],
                "briefing_sha256": ch["recovery_action_sha256"],
            },
        )
        ok = _DV.recover_approval_store(
            st,
            record_bytes=rec,
            recovery_epoch=ch["recovery_epoch"],
            reestablish_anchor=True,
            recovery_owner_keys=[self.owner_key],
            allow_same_fs_anchor=True,
            now=t2,
        )
        self.assertEqual(ok["status"], "recovered")
        self.assertEqual(json.loads(anc.read_text(encoding="utf-8"))["store_generation"], 0)
        self.assertFalse(outlier.exists())

        # Subsequent normal mutation cleanly increments generation 0 -> 1!
        t3 = NOW + datetime.timedelta(minutes=10)
        g2 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v2"], owner_key=self.owner_key)
        r2 = _cut_release(self.td / "r10_m1_r2", kr=self.kr, release_version=2, policy_tar_bytes=self.pt, goal_bytes=g2, now=t3)
        p2 = _DV.propose_release(st, release_source=r2, allow_same_fs_anchor=True, now=t3)
        self.assertEqual(p2["status"], "proposed")
        self.assertEqual(json.loads(anc.read_text(encoding="utf-8"))["store_generation"], 1)

    def test_r10_m2_witness_size_preflight_accounts_for_full_challenge_and_receipt_superseded_history(self) -> None:
        st, anc = self._init_consented_device("state_r10_m2")
        cfg = _DV._load_device_config(st)
        raw_anc = _DV._StrictFileRollbackAnchor(anc, expected_host_key=HOST_KEY)

        def _make_owners(n: int) -> list[str]:
            return [f"ed25519:{i:064x}" for i in range(1, n + 1)]

        # Binary search exact maximum owner count accepted by `_validate_anchor_witness_size_budget`!
        lo, hi = 1, 1000
        while lo < hi:
            mid = (lo + hi + 1) // 2
            try:
                _DV._validate_anchor_witness_size_budget(cfg, owners=_make_owners(mid), anchor=raw_anc)
                lo = mid
            except _DV.DeviceValidateError as exc:
                self.assertEqual(exc.code, "anchor_size_cap_exceeded")
                hi = mid - 1
        max_accepted_owners = _make_owners(lo)

        # Build the fullest real witness document the writer can emit (BOTH previous receipt AND fresh challenge
        # carrying `MAX_WITNESS_SUPERSEDED_NONCES` 128-char nonces, plus preservation & repair fields)!
        full_hwm = {
            "schema_version": 1,
            "root_version": _AE.MAX_SAFE_INT,
            "root_sha256": "a" * 64,
            "timestamp_version": _AE.MAX_SAFE_INT,
            "timestamp_sha256": "b" * 64,
            "snapshot_version": _AE.MAX_SAFE_INT,
            "snapshot_sha256": "c" * 64,
            "targets_version": _AE.MAX_SAFE_INT,
            "targets_sha256": "d" * 64,
        }
        max_nonces = [f"{i:0128x}" for i in range(1, _DV.MAX_WITNESS_SUPERSEDED_NONCES + 1)]
        full_doc = {
            "store_generation": _AE.MAX_SAFE_INT,
            "store_sha256": "e" * 64,
            "host_key": HOST_KEY,
            "enrolled": True,
            "provisioning_pending": False,
            "pinned_baseline_sha256": "sha256:" + "1" * 64,
            "pinned_owners": max_accepted_owners,
            "pinned_hwm": full_hwm,
            "recovery_epoch": _AE.MAX_SAFE_INT,
            "recovery_challenge": {
                "epoch": _AE.MAX_SAFE_INT,
                "nonce": "f" * 128,
                "baseline_sha256": "sha256:" + "2" * 64,
                "hwm_sha256": "sha256:" + "3" * 64,
                "recovery_owners_sha256": "sha256:" + "4" * 64,
                "repair_consumed_ledger": True,
                "target_ledger_sha256": "sha256:" + "5" * 64,
                "preserve_store": True,
                "expected_store_generation": _AE.MAX_SAFE_INT,
                "expected_store_sha256": "6" * 64,
                "superseded_nonces": max_nonces,
                "issued_at": "2099-12-31T23:59:59Z",
            },
            "last_consumed_recovery_nonce": "9" * 128,
            "last_consumed_recovery": {
                "nonce": "9" * 128,
                "epoch": _AE.MAX_SAFE_INT,
                "reestablish": True,
                "baseline_sha256": "sha256:" + "7" * 64,
                "hwm_sha256": "sha256:" + "8" * 64,
                "recovery_owners_sha256": "sha256:" + "9" * 64,
                "recovery_action_sha256": "sha256:" + "a" * 64,
                "repair_consumed_ledger": True,
                "target_ledger_sha256": "sha256:" + "b" * 64,
                "store_preserved": True,
                "recovered_at": "2099-12-31T23:59:59Z",
                "superseded_nonces": max_nonces,
                "signer": "ed25519:" + "c" * 64,
            },
        }
        self.assertLessEqual(len(_AE.jcs_dumps(full_doc)), _AE.MAX_ANCHOR_FILE_BYTES)
        raw_anc._write_witness_doc(full_doc)
        self.assertEqual(raw_anc.read_witness()["pinned_owners"], max_accepted_owners)

    def test_r10_m3_empty_owner_migration_rejects_missing_host_or_missing_commitment_fields(self) -> None:
        st, _ = self._init_consented_device("state_r10_m3", with_anchor=False, bootstrap_owner_keys=())
        anc_dir = self.td / "r10_m3_anc"
        anc_dir.mkdir(mode=0o700)
        os.chmod(os.fspath(anc_dir), 0o700)
        anc = anc_dir / "host.anchor"
        _DV.configure_device_consent(st, rollback_anchor_path=anc, allow_same_fs_anchor=True)

        valid_r7 = {
            "host_key": HOST_KEY,
            "enrolled": False,
            "provisioning_pending": True,
            "pinned_baseline_sha256": None,
            "pinned_owners": [],
            "pinned_hwm": None,
            "recovery_epoch": 0,
            "recovery_challenge": None,
            "last_consumed_recovery_nonce": None,
            "last_consumed_recovery": None,
        }
        # Every incomplete pending document missing host_key, pinned_owners, pinned_baseline_sha256, pinned_hwm, or enrolled MUST refuse!
        for omit_key in ("host_key", "pinned_owners", "pinned_baseline_sha256", "pinned_hwm", "enrolled", "recovery_epoch"):
            incomplete = {k: v for k, v in valid_r7.items() if k != omit_key}
            anc.write_bytes(_AE.jcs_dumps(incomplete))
            os.chmod(os.fspath(anc), 0o600)
            with self.assertRaises(_DV.DeviceValidateError, msg=f"omitted {omit_key!r} should refuse") as cm_inc:
                _DV.configure_device_consent(
                    st,
                    bootstrap_owner_keys=[self.owner_key],
                    migrate_empty_owner_intent=True,
                    allow_same_fs_anchor=True,
                )
            self.assertIn(cm_inc.exception.code, ("provisioning_intent_mismatch", "anchor_corrupt"))

        # Exact complete host-bound R7 fixture migrates cleanly!
        anc.write_bytes(_AE.jcs_dumps(valid_r7))
        os.chmod(os.fspath(anc), 0o600)
        ok = _DV.configure_device_consent(
            st,
            bootstrap_owner_keys=[self.owner_key],
            migrate_empty_owner_intent=True,
            allow_same_fs_anchor=True,
        )
        self.assertTrue(ok["migrated_empty_owner_intent"])
        self.assertEqual(json.loads(anc.read_text(encoding="utf-8"))["pinned_owners"], [self.owner_key])

    def test_r10_m4_r8_confirmed_hold_completes_cleanly_after_in_place_upgrade(self) -> None:
        st, anc = self._init_consented_device("state_r10_m4")
        proj_out = self.td / "r10_h4_proj.json"
        g1 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v1"], owner_key=self.owner_key, advisor_key=self.advisor_key)
        r1 = _cut_release(self.td / "r10_m4_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)
        self._adopt_v1(st, rel_dir=r1, proj_out=proj_out)

        # Enroll a standing-hold grant (60s hold window)!
        t2 = NOW + datetime.timedelta(minutes=5)
        en = _DV.issue_enrollment_nonce_for_device(
            st,
            grant_id="g-r10-hold",
            mode="hold-window",
            covered_signers=[self.advisor_key],
            grant_class="ordinary",
            developer_mode=False,
            ceremony_level="ordinary",
            hold_seconds=60,
            not_after="2027-01-01T00:00:00Z",
            allow_same_fs_anchor=True,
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
                "grant_id": "g-r10-hold",
                "generation": 1,
                "grant_state": "active",
                "nonce": en["nonce"],
                "mode": "hold-window",
                "covered_signers": [self.advisor_key],
                "class": "ordinary",
                "developer_mode": False,
                "hold_seconds": 60,
                "not_after": "2027-01-01T00:00:00Z",
            },
        )
        _DV.enroll_standing_grant(st, record_bytes=en_rec, allow_same_fs_anchor=True, now=t2)

        # Submit a standing-hold application to create a pending hold!
        t3 = NOW + datetime.timedelta(minutes=10)
        g2 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v2"], owner_key=self.owner_key, advisor_key=self.advisor_key)
        r2 = _cut_release(self.td / "r10_m4_r2", kr=self.kr, release_version=2, policy_tar_bytes=self.pt, goal_bytes=g2, now=t3)
        proposed_sha = _AE.canonical_sha256(json.loads(g2))
        app = _sign_approval_record(
            self.advisor_seed,
            {
                "schema_version": 9,
                "record_kind": "standing-application",
                "host": HOST_KEY,
                "signer": self.advisor_key,
                "sig_alg": "ed25519",
                "grant_id": "g-r10-hold",
                "generation": 1,
                "enrollment_nonce": en["nonce"],
                "application_seq": 1,
                "ceremony_class": "ordinary",
                "baseline_sha256": _AE.canonical_sha256(json.loads(g1)),
                "proposed_sha256": proposed_sha,
            },
        )
        hold_res = _DV.accept_release(st, release_source=r2, record_bytes=app, projection_out=proj_out, allow_same_fs_anchor=True, now=t3)
        self.assertEqual(hold_res["decision"], "held")

        # Confirm display under R10, then rewrite the stored hold `display_binding` to exact R8/v1 format
        # (no `briefing_format_version`, briefing digest computed without `is_readoption`/`updates_recovery_owners`)!
        shown = _DV.render_hold_briefing_for_device(st, release_source=r2, allow_same_fs_anchor=True, now=t3)
        _DV.confirm_hold_display_for_device(
            st,
            release_source=r2,
            briefing_sha256=shown["briefing_sha256"],
            hold_id=shown["hold_id"],
            allow_same_fs_anchor=True,
            now=t3,
            now_mono=100.0,
            boot_epoch="boot-r8-upgrade",
        )
        r8_briefing = {k: v for k, v in shown["briefing"].items() if k not in ("is_readoption", "updates_recovery_owners")}
        r8_brief_sha = _AE.canonical_sha256(r8_briefing)
        self.assertNotEqual(r8_brief_sha, shown["briefing_sha256"])

        w_doc = json.loads(anc.read_text(encoding="utf-8"))
        sf = st / "approval" / "replay-store" / f"replay-store.v{w_doc['store_generation']}.json"
        s_doc = json.loads(sf.read_text(encoding="utf-8"))
        db = s_doc["pending_holds"][proposed_sha]["display_binding"]
        self.assertEqual(db.get("briefing_format_version"), 2)
        db.pop("briefing_format_version", None)
        db["briefing_sha256"] = r8_brief_sha
        new_sraw = _AE.jcs_dumps(s_doc)
        sf.write_bytes(new_sraw)
        w_doc["store_sha256"] = hashlib.sha256(new_sraw).hexdigest()
        anc.write_bytes(_AE.jcs_dumps(w_doc))

        # After in-place upgrade to R10, `complete_hold_for_device` MUST complete the R8-confirmed hold cleanly!
        t4 = t3 + datetime.timedelta(seconds=90)
        done = _DV.complete_hold_for_device(
            st,
            release_source=r2,
            hold_id=shown["hold_id"],
            projection_out=proj_out,
            allow_same_fs_anchor=True,
            now=t4,
            now_mono=190.0,
            boot_epoch="boot-r8-upgrade",
        )
        self.assertEqual(done["decision"], "applied")

    def test_r11_h1_inconclusive_store_read_refuses_reset_and_preserves_witness_store_and_challenge(self) -> None:
        st, anc = self._init_consented_device("state_r11_h1")
        proj_out = self.td / "r11_h1_proj.json"
        g1 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v1"], owner_key=self.owner_key, advisor_key=self.advisor_key)
        r1 = _cut_release(self.td / "r11_h1_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)
        self._adopt_v1(st, rel_dir=r1, proj_out=proj_out)

        # Enroll a standing grant so the intact store carries meaningful state that a destructive reset would wipe.
        t2 = NOW + datetime.timedelta(minutes=5)
        en = _DV.issue_enrollment_nonce_for_device(
            st,
            grant_id="g-r11-h1",
            mode="hold-window",
            covered_signers=[self.advisor_key],
            grant_class="ordinary",
            developer_mode=False,
            ceremony_level="ordinary",
            hold_seconds=60,
            not_after="2027-01-01T00:00:00Z",
            allow_same_fs_anchor=True,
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
                "grant_id": "g-r11-h1",
                "generation": 1,
                "grant_state": "active",
                "nonce": en["nonce"],
                "mode": "hold-window",
                "covered_signers": [self.advisor_key],
                "class": "ordinary",
                "developer_mode": False,
                "hold_seconds": 60,
                "not_after": "2027-01-01T00:00:00Z",
            },
        )
        _DV.enroll_standing_grant(st, record_bytes=en_rec, allow_same_fs_anchor=True, now=t2)

        w_before_issue = anc.read_bytes()
        w_gen = json.loads(w_before_issue.decode("utf-8"))["store_generation"]
        store_file = st / "approval" / "replay-store" / f"replay-store.v{w_gen}.json"
        store_bytes_intact = store_file.read_bytes()

        # 1. Transient `store_unreadable` at ISSUANCE MUST refuse (`store_inspection_inconclusive`) and leave witness untouched!
        orig_inspect = _DV._AE.ReplayStore.inspect_readonly

        def _fail_unreadable(_self, *args, **kwargs):
            raise _DV._AE.StoreRollbackError("store_unreadable", "simulated transient EIO reading version file")

        _DV._AE.ReplayStore.inspect_readonly = _fail_unreadable
        try:
            with self.assertRaises(_DV.DeviceValidateError) as cm_iss:
                _DV.issue_recovery_nonce_for_device(st, allow_same_fs_anchor=True, now=t2)
            self.assertEqual(cm_iss.exception.code, "store_inspection_inconclusive")
        finally:
            _DV._AE.ReplayStore.inspect_readonly = orig_inspect
        self.assertEqual(anc.read_bytes(), w_before_issue)

        # 2. Issue a genuine reset-bound recovery challenge while store is temporarily missing, then restore the intact store!
        store_file.unlink()
        t3 = NOW + datetime.timedelta(minutes=10)
        ch = _DV.issue_recovery_nonce_for_device(st, allow_same_fs_anchor=True, now=t3)
        self.assertFalse(ch["preserve_store"])
        rec = _sign_approval_record(
            self.owner_seed,
            {
                "schema_version": 9,
                "record_kind": "per-change",
                "host": HOST_KEY,
                "signer": self.owner_key,
                "sig_alg": "ed25519",
                "approval_seq": 1,
                "verdict": "accept",
                "ceremony_class": "baseline",
                "nonce": ch["nonce"],
                "proposed_sha256": ch["baseline_sha256"],
                "briefing_sha256": ch["recovery_action_sha256"],
            },
        )
        # Restore the intact store before delivery!
        store_file.write_bytes(store_bytes_intact)
        os.chmod(os.fspath(store_file), 0o600)
        w_with_challenge = anc.read_bytes()

        # 3. Transient `store_unreadable` at DELIVERY MUST fail closed (`store_inspection_inconclusive`),
        # preserving witness, store version file, and pending recovery challenge!
        _DV._AE.ReplayStore.inspect_readonly = _fail_unreadable
        try:
            with self.assertRaises(_DV.DeviceValidateError) as cm_del:
                _DV.recover_approval_store(
                    st,
                    record_bytes=rec,
                    recovery_epoch=ch["recovery_epoch"],
                    allow_same_fs_anchor=True,
                    now=t3,
                )
            self.assertEqual(cm_del.exception.code, "store_inspection_inconclusive")
        finally:
            _DV._AE.ReplayStore.inspect_readonly = orig_inspect

        self.assertEqual(anc.read_bytes(), w_with_challenge)
        self.assertEqual(store_file.read_bytes(), store_bytes_intact)
        self.assertEqual(json.loads(anc.read_text(encoding="utf-8"))["recovery_challenge"]["nonce"], ch["nonce"])
        self.assertFalse((st / "approval" / "replay-store" / f"replay-store.v{w_gen + 1}.json").exists())

        # 4. Once readable again, delivery detects the intact non-voided store and refuses reset (`store_not_voided`)!
        with self.assertRaises(_DV.DeviceValidateError) as cm_intact:
            _DV.recover_approval_store(
                st,
                record_bytes=rec,
                recovery_epoch=ch["recovery_epoch"],
                allow_same_fs_anchor=True,
                now=t3,
            )
        self.assertEqual(cm_intact.exception.code, "store_not_voided")
        self.assertEqual(store_file.read_bytes(), store_bytes_intact)

    def test_r11_h2_r9_superseded_nonce_history_17_and_64_migrates_durably_with_interruption_safety(self) -> None:
        st, anc = self._init_consented_device("state_r11_h2")
        proj_out = self.td / "r11_h2_proj.json"
        g1 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v1"], owner_key=self.owner_key)
        r1 = _cut_release(self.td / "r11_h2_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)
        self._adopt_v1(st, rel_dir=r1, proj_out=proj_out)

        raw_anc = _DV._StrictFileRollbackAnchor(anc, expected_host_key=HOST_KEY)
        ledger_path = raw_anc.consumed_nonces_path
        sidecar_path = raw_anc.reestablish_challenge_path

        def _make_r9_receipt(nonces: list[str]) -> dict:
            return {
                "nonce": f"{999:064x}",
                "epoch": 2,
                "reestablish": False,
                "baseline_sha256": json.loads(anc.read_text(encoding="utf-8"))["pinned_baseline_sha256"],
                "hwm_sha256": _AE.canonical_sha256(json.loads(anc.read_text(encoding="utf-8"))["pinned_hwm"]),
                "recovery_owners_sha256": _AE.canonical_sha256([self.owner_key]),
                "recovery_action_sha256": "sha256:" + "a" * 64,
                "repair_consumed_ledger": True,
                "target_ledger_sha256": None,
                "superseded_nonces": list(nonces),
                "signer": self.owner_key,
            }

        # 1. R9 witness with 17 superseded_nonces works on ordinary R11 operation and migrates durably to ledger!
        nonces_17 = [f"{i:064x}" for i in range(1, 18)]
        w_doc = json.loads(anc.read_text(encoding="utf-8"))
        w_doc["recovery_epoch"] = 3
        w_doc["last_consumed_recovery_nonce"] = f"{999:064x}"
        w_doc["last_consumed_recovery"] = _make_r9_receipt(nonces_17)
        anc.write_bytes(_AE.jcs_dumps(w_doc))
        os.chmod(os.fspath(anc), 0o600)
        raw_anc._write_consumed_nonces_doc([])

        t2 = NOW + datetime.timedelta(minutes=5)
        g2 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v2"], owner_key=self.owner_key)
        r2 = _cut_release(self.td / "r11_h2_r2", kr=self.kr, release_version=2, policy_tar_bytes=self.pt, goal_bytes=g2, now=t2)
        p2 = _DV.propose_release(st, release_source=r2, allow_same_fs_anchor=True, now=t2)
        self.assertEqual(p2["status"], "proposed")
        ledger_after_17 = raw_anc.read_consumed_nonces()
        for n in nonces_17:
            self.assertIn(n, ledger_after_17)
        w_after_17 = raw_anc.read_witness()
        self.assertTrue(w_after_17["enrolled"])
        self.assertEqual(w_after_17["pinned_owners"], [self.owner_key])
        self.assertLessEqual(len(w_after_17["last_consumed_recovery"]["superseded_nonces"]), _DV.MAX_WITNESS_SUPERSEDED_NONCES)

        # 2. R9 witness with 64 superseded_nonces + interrupted migration preserves enrolled authority & all 64 nonces!
        nonces_64 = [f"{100 + i:064x}" for i in range(1, 65)]
        w_doc2 = json.loads(anc.read_text(encoding="utf-8"))
        w_doc2.pop("consumed_ledger_established", None)
        w_doc2["last_consumed_recovery"] = _make_r9_receipt(nonces_64)
        w_raw_64 = _AE.jcs_dumps(w_doc2)
        anc.write_bytes(w_raw_64)
        os.chmod(os.fspath(anc), 0o600)
        raw_anc._write_consumed_nonces_doc([])

        orig_write_ledger = _DV._StrictFileRollbackAnchor._write_consumed_nonces_doc

        def _interrupt_ledger(_self, _nonces):
            raise _DV._AE.StoreRollbackError("recovery_ledger_finalize_failed", "simulated interruption during migration")

        _DV._StrictFileRollbackAnchor._write_consumed_nonces_doc = _interrupt_ledger
        try:
            with self.assertRaises(_DV.DeviceValidateError) as cm_int:
                _DV.propose_release(st, release_source=r2, allow_same_fs_anchor=True, now=t2)
            self.assertEqual(cm_int.exception.code, "recovery_ledger_finalize_failed")
        finally:
            _DV._StrictFileRollbackAnchor._write_consumed_nonces_doc = orig_write_ledger

        # After interrupted migration: witness retains enrolled authority & ALL 64 historical nonces!
        w_post_int = raw_anc.read_witness()
        self.assertTrue(w_post_int["enrolled"])
        self.assertEqual(w_post_int["pinned_owners"], [self.owner_key])
        self.assertEqual(w_post_int["last_consumed_recovery"]["superseded_nonces"], nonces_64)

        # Retry succeeds: all 64 nonces durably written to independent ledger and witness trimmed to <= 16!
        p2_ok = _DV.propose_release(st, release_source=r2, allow_same_fs_anchor=True, now=t2)
        self.assertEqual(p2_ok["status"], "proposed")
        ledger_after_64 = raw_anc.read_consumed_nonces()
        for n in nonces_64:
            self.assertIn(n, ledger_after_64)
        w_after_64 = raw_anc.read_witness()
        self.assertTrue(w_after_64["enrolled"])
        self.assertEqual(len(w_after_64["last_consumed_recovery"]["superseded_nonces"]), _DV.MAX_WITNESS_SUPERSEDED_NONCES)

        # 3. R9 `.reestablish-challenge` sidecars at BOTH 17 and 64 entries supersede cleanly without `anchor_corrupt`!
        anc.write_bytes(b"{corrupt-for-sidecar-test")
        os.chmod(os.fspath(anc), 0o600)
        for label_n, sidecar_nonces in ((17, [f"{200 + i:064x}" for i in range(1, 18)]), (64, [f"{300 + i:064x}" for i in range(1, 65)])):
            if ledger_path.exists():
                ledger_path.unlink()
            sc_doc = {
                "host_key": HOST_KEY,
                "epoch": 5 + label_n,
                "nonce": f"{900 + label_n:064x}",
                "baseline_sha256": w_after_64["pinned_baseline_sha256"],
                "hwm_sha256": _AE.canonical_sha256(w_after_64["pinned_hwm"]),
                "recovery_owners_sha256": _AE.canonical_sha256([self.owner_key]),
                "target_anchor_sha256": "sha256:" + hashlib.sha256(b"{corrupt-for-sidecar-test").hexdigest(),
                "reserved_store_generation": 9,
                "superseded_nonces": sidecar_nonces,
                "issued_at": "2026-11-12T00:00:00Z",
            }
            sidecar_path.write_bytes(_AE.jcs_dumps(sc_doc))
            os.chmod(os.fspath(sidecar_path), 0o600)
            ch_rep = _DV.issue_recovery_nonce_for_device(
                st,
                reestablish_anchor=True,
                recovery_owner_keys=[self.owner_key],
                allow_same_fs_anchor=True,
                now=t2,
            )
            self.assertEqual(ch_rep["status"], "issued")
            led_sc = raw_anc.read_consumed_nonces()
            for n in sidecar_nonces:
                self.assertIn(n, led_sc, msg=f"sidecar ({label_n}) nonce {n} must migrate to ledger")
            new_sc = raw_anc.read_reestablish_challenge(allow_legacy_for_supersession=False)
            self.assertLessEqual(len(new_sc.get("superseded_nonces", [])), _DV.MAX_WITNESS_SUPERSEDED_NONCES)

    def test_r11_m1_preservation_bound_refusal_leaves_both_storage_trees_bit_for_bit_unchanged(self) -> None:
        st, anc = self._init_consented_device("state_r11_m1")
        proj_out = self.td / "r11_m1_proj.json"
        g1 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v1"], owner_key=self.owner_key)
        r1 = _cut_release(self.td / "r11_m1_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)
        self._adopt_v1(st, rel_dir=r1, proj_out=proj_out)

        def _tree_snapshot(root: Path) -> dict[str, tuple[str, int, bytes | str | None]]:
            snap: dict[str, tuple[str, int, bytes | str | None]] = {}
            for dirpath, dirnames, filenames in os.walk(os.fspath(root)):
                dirnames.sort()
                filenames.sort()
                dp = Path(dirpath)
                rel_d = os.path.relpath(os.fspath(dp), os.fspath(root))
                st_d = os.lstat(os.fspath(dp))
                snap[rel_d] = ("dir", stat.S_IMODE(st_d.st_mode), None)
                for name in filenames:
                    fp = dp / name
                    rel_f = os.path.relpath(os.fspath(fp), os.fspath(root))
                    st_f = os.lstat(os.fspath(fp))
                    if stat.S_ISLNK(st_f.st_mode):
                        snap[rel_f] = ("lnk", stat.S_IMODE(st_f.st_mode), os.readlink(os.fspath(fp)))
                    else:
                        snap[rel_f] = ("file", stat.S_IMODE(st_f.st_mode), fp.read_bytes())
            return snap

        # Corrupt the independent consumed-nonces ledger and issue a preservation-bound repair challenge!
        raw_anc = _DV._StrictFileRollbackAnchor(anc, expected_host_key=HOST_KEY)
        raw_anc.consumed_nonces_path.write_bytes(b"{corrupt-r11-m1-ledger")
        os.chmod(os.fspath(raw_anc.consumed_nonces_path), 0o600)
        t2 = NOW + datetime.timedelta(minutes=5)
        ch = _DV.issue_recovery_nonce_for_device(st, repair_consumed_ledger=True, allow_same_fs_anchor=True, now=t2)
        self.assertTrue(ch["preserve_store"])
        rec = _sign_approval_record(
            self.owner_seed,
            {
                "schema_version": 9,
                "record_kind": "per-change",
                "host": HOST_KEY,
                "signer": self.owner_key,
                "sig_alg": "ed25519",
                "approval_seq": 1,
                "verdict": "accept",
                "ceremony_class": "baseline",
                "nonce": ch["nonce"],
                "proposed_sha256": ch["baseline_sha256"],
                "briefing_sha256": ch["recovery_action_sha256"],
            },
        )

        # Subcase A: Store version file disappears before delivery -> refusal MUST leave BOTH directory trees unchanged!
        w_gen = json.loads(anc.read_text(encoding="utf-8"))["store_generation"]
        (st / "approval" / "replay-store" / f"replay-store.v{w_gen}.json").unlink()
        state_before_a = _tree_snapshot(st)
        anchor_before_a = _tree_snapshot(anc.parent)
        with self.assertRaises(_DV.DeviceValidateError) as cm_a:
            _DV.recover_approval_store(
                st,
                record_bytes=rec,
                recovery_epoch=ch["recovery_epoch"],
                repair_consumed_ledger=True,
                allow_same_fs_anchor=True,
                now=t2,
            )
        self.assertEqual(cm_a.exception.code, "preserved_store_unverifiable")
        self.assertEqual(_tree_snapshot(st), state_before_a)
        self.assertEqual(_tree_snapshot(anc.parent), anchor_before_a)

        # Subcase B: Entire `approval/` directory disappears before delivery -> refusal MUST NOT create `approval/`,
        # `.replay-store.lock`, OR any ledger backup hardlink in `anc.parent`!
        shutil.rmtree(st / "approval")
        state_before_b = _tree_snapshot(st)
        anchor_before_b = _tree_snapshot(anc.parent)
        with self.assertRaises(_DV.DeviceValidateError) as cm_b:
            _DV.recover_approval_store(
                st,
                record_bytes=rec,
                recovery_epoch=ch["recovery_epoch"],
                repair_consumed_ledger=True,
                allow_same_fs_anchor=True,
                now=t2,
            )
        self.assertEqual(cm_b.exception.code, "preserved_store_unverifiable")
        self.assertFalse((st / "approval").exists())
        self.assertEqual(_tree_snapshot(st), state_before_b)
        self.assertEqual(_tree_snapshot(anc.parent), anchor_before_b)

    def test_r11_m2_r9_and_r8_untagged_holds_both_complete_on_same_boot(self) -> None:
        st, anc = self._init_consented_device("state_r11_m2")
        proj_out = self.td / "r11_m2_proj.json"
        g1 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v1"], owner_key=self.owner_key, advisor_key=self.advisor_key)
        r1 = _cut_release(self.td / "r11_m2_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)
        self._adopt_v1(st, rel_dir=r1, proj_out=proj_out)

        # Enroll a standing-hold grant (60s hold window).
        t2 = NOW + datetime.timedelta(minutes=5)
        en = _DV.issue_enrollment_nonce_for_device(
            st,
            grant_id="g-r11-m2",
            mode="hold-window",
            covered_signers=[self.advisor_key],
            grant_class="ordinary",
            developer_mode=False,
            ceremony_level="ordinary",
            hold_seconds=60,
            not_after="2027-01-01T00:00:00Z",
            allow_same_fs_anchor=True,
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
                "grant_id": "g-r11-m2",
                "generation": 1,
                "grant_state": "active",
                "nonce": en["nonce"],
                "mode": "hold-window",
                "covered_signers": [self.advisor_key],
                "class": "ordinary",
                "developer_mode": False,
                "hold_seconds": 60,
                "not_after": "2027-01-01T00:00:00Z",
            },
        )
        _DV.enroll_standing_grant(st, record_bytes=en_rec, allow_same_fs_anchor=True, now=t2)

        # Subcase A: Hold serialized by R9 (untagged `display_binding`, v2 briefing digest WITH `is_readoption`/`updates_recovery_owners`)!
        t3 = NOW + datetime.timedelta(minutes=10)
        g2 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v2"], owner_key=self.owner_key, advisor_key=self.advisor_key)
        r2 = _cut_release(self.td / "r11_m2_r2", kr=self.kr, release_version=2, policy_tar_bytes=self.pt, goal_bytes=g2, now=t3)
        p2_sha = _AE.canonical_sha256(json.loads(g2))
        app2 = _sign_approval_record(
            self.advisor_seed,
            {
                "schema_version": 9,
                "record_kind": "standing-application",
                "host": HOST_KEY,
                "signer": self.advisor_key,
                "sig_alg": "ed25519",
                "grant_id": "g-r11-m2",
                "generation": 1,
                "enrollment_nonce": en["nonce"],
                "application_seq": 1,
                "ceremony_class": "ordinary",
                "baseline_sha256": _AE.canonical_sha256(json.loads(g1)),
                "proposed_sha256": p2_sha,
            },
        )
        h2 = _DV.accept_release(st, release_source=r2, record_bytes=app2, projection_out=proj_out, allow_same_fs_anchor=True, now=t3)
        self.assertEqual(h2["decision"], "held")
        shown2 = _DV.render_hold_briefing_for_device(st, release_source=r2, allow_same_fs_anchor=True, now=t3)
        _DV.confirm_hold_display_for_device(
            st,
            release_source=r2,
            briefing_sha256=shown2["briefing_sha256"],
            hold_id=shown2["hold_id"],
            allow_same_fs_anchor=True,
            now=t3,
            now_mono=100.0,
            boot_epoch="boot-r9-r8-same",
        )
        # Strip `briefing_format_version` while keeping the R9 v2 `briefing_sha256`!
        w_doc = json.loads(anc.read_text(encoding="utf-8"))
        sf2 = st / "approval" / "replay-store" / f"replay-store.v{w_doc['store_generation']}.json"
        s_doc2 = json.loads(sf2.read_text(encoding="utf-8"))
        s_doc2["pending_holds"][p2_sha]["display_binding"].pop("briefing_format_version", None)
        new_s2 = _AE.jcs_dumps(s_doc2)
        sf2.write_bytes(new_s2)
        w_doc["store_sha256"] = hashlib.sha256(new_s2).hexdigest()
        anc.write_bytes(_AE.jcs_dumps(w_doc))

        t4 = t3 + datetime.timedelta(seconds=90)
        done2 = _DV.complete_hold_for_device(
            st,
            release_source=r2,
            hold_id=shown2["hold_id"],
            projection_out=proj_out,
            allow_same_fs_anchor=True,
            now=t4,
            now_mono=190.0,
            boot_epoch="boot-r9-r8-same",
        )
        self.assertEqual(done2["decision"], "applied")

        # Subcase B: Hold serialized by R8 (untagged `display_binding`, v1 briefing digest WITHOUT `is_readoption`/`updates_recovery_owners`)
        # ALSO completes on the same boot!
        t5 = t4 + datetime.timedelta(minutes=5)
        g3 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v3"], owner_key=self.owner_key, advisor_key=self.advisor_key)
        r3 = _cut_release(self.td / "r11_m2_r3", kr=self.kr, release_version=3, policy_tar_bytes=self.pt, goal_bytes=g3, now=t5)
        p3_sha = _AE.canonical_sha256(json.loads(g3))
        app3 = _sign_approval_record(
            self.advisor_seed,
            {
                "schema_version": 9,
                "record_kind": "standing-application",
                "host": HOST_KEY,
                "signer": self.advisor_key,
                "sig_alg": "ed25519",
                "grant_id": "g-r11-m2",
                "generation": 1,
                "enrollment_nonce": en["nonce"],
                "application_seq": 2,
                "ceremony_class": "ordinary",
                "baseline_sha256": p2_sha,
                "proposed_sha256": p3_sha,
            },
        )
        h3 = _DV.accept_release(st, release_source=r3, record_bytes=app3, projection_out=proj_out, allow_same_fs_anchor=True, now=t5)
        self.assertEqual(h3["decision"], "held")
        shown3 = _DV.render_hold_briefing_for_device(st, release_source=r3, allow_same_fs_anchor=True, now=t5)
        _DV.confirm_hold_display_for_device(
            st,
            release_source=r3,
            briefing_sha256=shown3["briefing_sha256"],
            hold_id=shown3["hold_id"],
            allow_same_fs_anchor=True,
            now=t5,
            now_mono=300.0,
            boot_epoch="boot-r9-r8-same",
        )
        r8_brief = {k: v for k, v in shown3["briefing"].items() if k not in ("is_readoption", "updates_recovery_owners")}
        r8_brief_sha = _AE.canonical_sha256(r8_brief)

        # First verify tampered untagged digest STILL refuses with `hold_display_mismatch`!
        w_doc3 = json.loads(anc.read_text(encoding="utf-8"))
        sf3 = st / "approval" / "replay-store" / f"replay-store.v{w_doc3['store_generation']}.json"
        s_doc3 = json.loads(sf3.read_text(encoding="utf-8"))
        s_doc3["pending_holds"][p3_sha]["display_binding"].pop("briefing_format_version", None)
        s_doc3["pending_holds"][p3_sha]["display_binding"]["briefing_sha256"] = "sha256:" + "0" * 64
        bad_s3 = _AE.jcs_dumps(s_doc3)
        sf3.write_bytes(bad_s3)
        w_doc3["store_sha256"] = hashlib.sha256(bad_s3).hexdigest()
        anc.write_bytes(_AE.jcs_dumps(w_doc3))
        t6 = t5 + datetime.timedelta(seconds=90)
        with self.assertRaises(_DV.DeviceValidateError) as cm_bad:
            _DV.complete_hold_for_device(
                st,
                release_source=r3,
                hold_id=shown3["hold_id"],
                projection_out=proj_out,
                allow_same_fs_anchor=True,
                now=t6,
                now_mono=390.0,
                boot_epoch="boot-r9-r8-same",
            )
        self.assertEqual(cm_bad.exception.code, "hold_display_mismatch")

        # Now write the exact R8 v1 digest -> completes cleanly on the same boot!
        s_doc3["pending_holds"][p3_sha]["display_binding"]["briefing_sha256"] = r8_brief_sha
        good_s3 = _AE.jcs_dumps(s_doc3)
        sf3.write_bytes(good_s3)
        w_doc3["store_sha256"] = hashlib.sha256(good_s3).hexdigest()
        anc.write_bytes(_AE.jcs_dumps(w_doc3))
        done3 = _DV.complete_hold_for_device(
            st,
            release_source=r3,
            hold_id=shown3["hold_id"],
            projection_out=proj_out,
            allow_same_fs_anchor=True,
            now=t6,
            now_mono=390.0,
            boot_epoch="boot-r9-r8-same",
        )
        self.assertEqual(done3["decision"], "applied")

    def test_r11_m3_reconcile_enforces_exact_device_tx_schema_version_and_v2_boolean(self) -> None:
        st, anc = self._init_consented_device("state_r11_m3")
        proj_out = self.td / "r11_m3_proj.json"
        g1 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v1"], owner_key=self.owner_key)
        r1 = _cut_release(self.td / "r11_m3_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)
        self._adopt_v1(st, rel_dir=r1, proj_out=proj_out)

        # Interrupt v2 activation right after `hwm.json` advances so `pending_actuation` has a roll-forward candidate!
        t2 = NOW + datetime.timedelta(minutes=5)
        g2 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v2"], owner_key=self.owner_key)
        r2 = _cut_release(self.td / "r11_m3_r2", kr=self.kr, release_version=2, policy_tar_bytes=self.pt, goal_bytes=g2, now=t2)
        p2 = _DV.propose_release(st, release_source=r2, allow_same_fs_anchor=True, now=t2)
        rec2 = _sign_approval_record(
            self.owner_seed,
            {
                "schema_version": 9,
                "record_kind": "per-change",
                "host": HOST_KEY,
                "signer": self.owner_key,
                "sig_alg": "ed25519",
                "approval_seq": 2,
                "verdict": "accept",
                "ceremony_class": p2["ceremony_class"],
                "nonce": p2["nonce"],
                "baseline_sha256": p2["baseline_sha256"],
                "proposed_sha256": p2["proposed_sha256"],
                "briefing_sha256": p2["briefing_sha256"],
            },
        )

        def _crash_after_hwm() -> None:
            raise RuntimeError("simulated power cut after hwm")

        with self.assertRaises(RuntimeError):
            _DV.accept_release(
                st,
                release_source=r2,
                record_bytes=rec2,
                projection_out=proj_out,
                allow_same_fs_anchor=True,
                now=t2,
                after_hwm_hook=_crash_after_hwm,
            )

        w_doc = json.loads(anc.read_text(encoding="utf-8"))
        sf = st / "approval" / "replay-store" / f"replay-store.v{w_doc['store_generation']}.json"
        orig_sdoc = json.loads(sf.read_text(encoding="utf-8"))
        self.assertEqual(orig_sdoc["pending_actuation"]["device_tx"]["schema_version"], 2)

        def _state_invariants() -> tuple:
            return (
                (st / "trusted-root.json").read_bytes(),
                sorted(p.name for p in (st / "gen").iterdir()),
                os.readlink(os.fspath(st / "current")),
                proj_out.read_bytes(),
                anc.read_bytes(),
            )

        # Subcase A: v2 transaction MISSING `update_pinned_owners` MUST refuse (`reconcile_ambiguous`),
        # NEVER entering v1 inference, and leave root, gen/, current, outputs, witness, & pending_actuation untouched!
        sdoc_v2_missing = copy.deepcopy(orig_sdoc)
        sdoc_v2_missing["pending_actuation"]["device_tx"].pop("update_pinned_owners", None)
        raw_a = _AE.jcs_dumps(sdoc_v2_missing)
        sf.write_bytes(raw_a)
        w_doc["store_sha256"] = hashlib.sha256(raw_a).hexdigest()
        anc.write_bytes(_AE.jcs_dumps(w_doc))
        inv_a = _state_invariants()
        with self.assertRaises(_DV.DeviceValidateError) as cm_a:
            _DV.reconcile_device_actuation(st, applied="auto", allow_same_fs_anchor=True)
        self.assertEqual(cm_a.exception.code, "reconcile_ambiguous")
        self.assertEqual(_state_invariants(), inv_a)
        self.assertIsNotNone(json.loads(sf.read_text(encoding="utf-8"))["pending_actuation"])

        # Subcase B: Unknown future `schema_version=3` (even WITH boolean `update_pinned_owners`) MUST refuse
        # (`reconcile_ambiguous`) and leave root, gen/, current, outputs, witness, & pending_actuation untouched!
        sdoc_v3 = copy.deepcopy(orig_sdoc)
        sdoc_v3["pending_actuation"]["device_tx"]["schema_version"] = 3
        sdoc_v3["pending_actuation"]["device_tx"]["update_pinned_owners"] = True
        raw_b = _AE.jcs_dumps(sdoc_v3)
        sf.write_bytes(raw_b)
        w_doc["store_sha256"] = hashlib.sha256(raw_b).hexdigest()
        anc.write_bytes(_AE.jcs_dumps(w_doc))
        inv_b = _state_invariants()
        with self.assertRaises(_DV.DeviceValidateError) as cm_b:
            _DV.reconcile_device_actuation(st, applied="auto", allow_same_fs_anchor=True)
        self.assertEqual(cm_b.exception.code, "reconcile_ambiguous")
        self.assertEqual(_state_invariants(), inv_b)
        self.assertIsNotNone(json.loads(sf.read_text(encoding="utf-8"))["pending_actuation"])

        # Restoring exact valid schema_version=2 transaction reconciles cleanly!
        raw_ok = _AE.jcs_dumps(orig_sdoc)
        sf.write_bytes(raw_ok)
        w_doc["store_sha256"] = hashlib.sha256(raw_ok).hexdigest()
        anc.write_bytes(_AE.jcs_dumps(w_doc))
        rec_ok = _DV.reconcile_device_actuation(st, applied="auto", allow_same_fs_anchor=True)
        self.assertEqual(rec_ok["status"], "promoted")
        self.assertTrue(rec_ok["applied_on_device"])

    def test_r11_m4_cli_owner_resolution_record_fifo_fails_promptly_without_blocking(self) -> None:
        st, _anc = self._init_consented_device("state_r11_m4")
        fifo_path = self.td / "r11_m4_no_writer.fifo"
        os.mkfifo(os.fspath(fifo_path), 0o600)
        env = dict(os.environ)
        env["TENDCF_ALLOW_SIMULATED_ANCHOR"] = "1"
        t0 = time.monotonic()
        proc = subprocess.run(
            [
                sys.executable,
                "-I",
                "-S",
                "-W",
                "error",
                str(REPO / "tools" / "tendcf_validate.py"),
                "reconcile",
                "--state-dir",
                str(st),
                "--lock-timeout",
                "1",
                "--legacy-owner-decision",
                "keep-witness-owners",
                "--owner-resolution-record",
                str(fifo_path),
            ],
            text=True,
            capture_output=True,
            env=env,
            timeout=5.0,
        )
        elapsed = time.monotonic() - t0
        self.assertLess(elapsed, 4.0)
        self.assertNotEqual(proc.returncode, 0)
        err_doc = json.loads(proc.stderr)
        self.assertEqual(err_doc["status"], "refused")
        self.assertEqual(err_doc["code"], "io_error")

    def test_r11_l1_verify_candidate_generation_dir_return_annotation_matches_five_tuple(self) -> None:
        ret_ann = _DV._verify_candidate_generation_dir.__annotations__["return"]
        self.assertEqual(ret_ann, "tuple[GenerationMeta, dict[str, Any], bytes, bytes, bytes | None]")

    def test_r12_h1_transient_witness_read_error_preserves_pinned_owners_challenge_and_sidecars(self) -> None:
        st, anc = self._init_consented_device("state_r12_h1")
        proj_out = self.td / "r12_h1_proj.json"
        g1 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v1"], owner_key=self.owner_key)
        r1 = _cut_release(self.td / "r12_h1_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)
        self._adopt_v1(st, rel_dir=r1, proj_out=proj_out)

        # Delete store version file so we can issue a genuine pending recovery challenge under pinned owner!
        w_gen = json.loads(anc.read_text(encoding="utf-8"))["store_generation"]
        (st / "approval" / "replay-store" / f"replay-store.v{w_gen}.json").unlink()
        t2 = NOW + datetime.timedelta(minutes=5)
        orig_ch = _DV.issue_recovery_nonce_for_device(st, allow_same_fs_anchor=True, now=t2)
        witness_before = anc.read_bytes()
        anc_dir_before = sorted(p.name for p in anc.parent.iterdir())
        alt_owner_key = "ed25519:" + "7" * 64

        # 1. Transient OS I/O error (`EIO`) on first `read_witness` call followed by healthy read on call 2:
        #    MUST refuse (`anchor_unreadable`) with `--reestablish-anchor --recovery-owner-key <alt>`,
        #    preserving pinned owners, existing challenge, and sidecars!
        orig_read_at = _DV._AE._read_regular_file_at
        eio_calls = [0]

        def _eio_first_anchor_read(dir_fd, name, *args, **kwargs):
            if name == anc.name and eio_calls[0] == 0:
                eio_calls[0] += 1
                raise OSError(errno.EIO, "simulated transient EIO reading rollback anchor")
            return orig_read_at(dir_fd, name, *args, **kwargs)

        _DV._AE._read_regular_file_at = _eio_first_anchor_read
        try:
            with self.assertRaises(_DV.DeviceValidateError) as cm_eio:
                _DV.issue_recovery_nonce_for_device(
                    st,
                    reestablish_anchor=True,
                    recovery_owner_keys=[alt_owner_key],
                    allow_same_fs_anchor=True,
                    now=t2,
                )
            self.assertEqual(cm_eio.exception.code, "anchor_unreadable")
        finally:
            _DV._AE._read_regular_file_at = orig_read_at

        self.assertEqual(anc.read_bytes(), witness_before)
        self.assertEqual(sorted(p.name for p in anc.parent.iterdir()), anc_dir_before)
        self.assertEqual(json.loads(anc.read_text(encoding="utf-8"))["pinned_owners"], [self.owner_key])
        self.assertEqual(json.loads(anc.read_text(encoding="utf-8"))["recovery_challenge"]["nonce"], orig_ch["nonce"])

        # 2. Inner-read state change guard: even if outer read saw `anchor_corrupt` and inner read sees healthy witness,
        #    issuance MUST refuse (`anchor_state_changed`) BEFORE displacing the challenge or writing sidecars!
        orig_rw = _DV._StrictFileRollbackAnchor.read_witness
        rw_calls = [0]

        def _corrupt_then_healthy(self_anc):
            rw_calls[0] += 1
            if rw_calls[0] == 1:
                raise _DV._AE.StoreRollbackError("anchor_corrupt", "simulated first-read corruption")
            return orig_rw(self_anc)

        _DV._StrictFileRollbackAnchor.read_witness = _corrupt_then_healthy
        try:
            with self.assertRaises(_DV.DeviceValidateError) as cm_chg:
                _DV.issue_recovery_nonce_for_device(
                    st,
                    reestablish_anchor=True,
                    recovery_owner_keys=[alt_owner_key],
                    allow_same_fs_anchor=True,
                    now=t2,
                )
            self.assertEqual(cm_chg.exception.code, "anchor_state_changed")
        finally:
            _DV._StrictFileRollbackAnchor.read_witness = orig_rw

        self.assertEqual(anc.read_bytes(), witness_before)
        self.assertEqual(sorted(p.name for p in anc.parent.iterdir()), anc_dir_before)

        # 3. Transient `anchor_unreadable` on delivery (`recover_approval_store` with `reestablish_anchor=True`)
        #    MUST also fail closed (`anchor_unreadable`) instead of treating it as corrupt!
        rec = _sign_approval_record(
            self.owner_seed,
            {
                "schema_version": 9,
                "record_kind": "per-change",
                "host": HOST_KEY,
                "signer": self.owner_key,
                "sig_alg": "ed25519",
                "approval_seq": 1,
                "verdict": "accept",
                "ceremony_class": "baseline",
                "nonce": orig_ch["nonce"],
                "proposed_sha256": orig_ch["baseline_sha256"],
                "briefing_sha256": orig_ch["recovery_action_sha256"],
            },
        )
        eio_calls[0] = 0
        _DV._AE._read_regular_file_at = _eio_first_anchor_read
        try:
            with self.assertRaises(_DV.DeviceValidateError) as cm_del_eio:
                _DV.recover_approval_store(
                    st,
                    record_bytes=rec,
                    recovery_epoch=orig_ch["recovery_epoch"],
                    reestablish_anchor=True,
                    recovery_owner_keys=[alt_owner_key],
                    allow_same_fs_anchor=True,
                    now=t2,
                )
            self.assertEqual(cm_del_eio.exception.code, "anchor_unreadable")
        finally:
            _DV._AE._read_regular_file_at = orig_read_at
        self.assertEqual(anc.read_bytes(), witness_before)

    def test_r12_h2_repair_preserves_complete_65_entry_union_across_supersession_interruption_and_store_loss(self) -> None:
        st, anc = self._init_consented_device("state_r12_h2")
        proj_out = self.td / "r12_h2_proj.json"
        g1 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v1"], owner_key=self.owner_key)
        r1 = _cut_release(self.td / "r12_h2_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)
        self._adopt_v1(st, rel_dir=r1, proj_out=proj_out)

        raw_anc = _DV._StrictFileRollbackAnchor(anc, expected_host_key=HOST_KEY)
        w_init = raw_anc.read_witness()
        # Corrupt BOTH anchor and consumed-nonces ledger; seed a 64-entry R9 `.reestablish-challenge` sidecar
        # PLUS 1 distinct interrupted `.reestablish-tx` nonce = 65 distinct nonces!
        corrupt_anchor_bytes = b"{corrupt-r12-h2-anchor"
        anc.write_bytes(corrupt_anchor_bytes)
        os.chmod(os.fspath(anc), 0o600)
        raw_anc.consumed_nonces_path.write_bytes(b"{corrupt-r12-h2-ledger")
        os.chmod(os.fspath(raw_anc.consumed_nonces_path), 0o600)

        nonces_64 = [f"{1000 + i:064x}" for i in range(1, 65)]
        tx_nonce_65 = f"{2065:064x}"
        all_65 = [*nonces_64, tx_nonce_65]
        sc_doc = {
            "host_key": HOST_KEY,
            "epoch": 10,
            "nonce": f"{2000:064x}",
            "baseline_sha256": w_init["pinned_baseline_sha256"],
            "hwm_sha256": _AE.canonical_sha256(w_init["pinned_hwm"]),
            "recovery_owners_sha256": _AE.canonical_sha256([self.owner_key]),
            "target_anchor_sha256": "sha256:" + hashlib.sha256(corrupt_anchor_bytes).hexdigest(),
            "reserved_store_generation": 0,
            "repair_consumed_ledger": True,
            "target_ledger_sha256": "sha256:" + hashlib.sha256(b"{corrupt-r12-h2-ledger").hexdigest(),
            "superseded_nonces": nonces_64,
            "issued_at": "2026-11-12T00:00:00Z",
        }
        tx_doc = {
            "host_key": HOST_KEY,
            "nonce": tx_nonce_65,
            "epoch": 11,
            "target_anchor_sha256": "sha256:" + hashlib.sha256(corrupt_anchor_bytes).hexdigest(),
            "store_generation": 0,
            "store_sha256": "0" * 64,
            "recovery_action_sha256": "sha256:" + "a" * 64,
        }
        raw_anc.reestablish_challenge_path.write_bytes(_AE.jcs_dumps(sc_doc))
        os.chmod(os.fspath(raw_anc.reestablish_challenge_path), 0o600)
        raw_anc.reestablish_tx_path.write_bytes(_AE.jcs_dumps(tx_doc))
        os.chmod(os.fspath(raw_anc.reestablish_tx_path), 0o600)

        # 1. Supersede under corrupt ledger -> MUST retain ALL 65 entries in the new sidecar!
        t2 = NOW + datetime.timedelta(minutes=5)
        ch1 = _DV.issue_recovery_nonce_for_device(
            st,
            reestablish_anchor=True,
            repair_consumed_ledger=True,
            recovery_owner_keys=[self.owner_key],
            allow_same_fs_anchor=True,
            now=t2,
        )
        new_sc = raw_anc.read_reestablish_challenge(allow_legacy_for_supersession=False)
        self.assertEqual(len(new_sc["superseded_nonces"]), 65)
        self.assertEqual(set(new_sc["superseded_nonces"]), set(all_65))

        # 2. Deliver repair with power cut between witness write and ledger write!
        rec1 = _sign_approval_record(
            self.owner_seed,
            {
                "schema_version": 9,
                "record_kind": "per-change",
                "host": HOST_KEY,
                "signer": self.owner_key,
                "sig_alg": "ed25519",
                "approval_seq": 1,
                "verdict": "accept",
                "ceremony_class": "baseline",
                "nonce": ch1["nonce"],
                "proposed_sha256": ch1["baseline_sha256"],
                "briefing_sha256": ch1["recovery_action_sha256"],
            },
        )

        def _cut_before_ledger() -> None:
            raise RuntimeError("simulated power cut between witness and ledger write")

        with self.assertRaises(RuntimeError):
            _DV.recover_approval_store(
                st,
                record_bytes=rec1,
                recovery_epoch=ch1["recovery_epoch"],
                reestablish_anchor=True,
                repair_consumed_ledger=True,
                recovery_owner_keys=[self.owner_key],
                allow_same_fs_anchor=True,
                now=t2,
                between_witness_and_ledger_hook=_cut_before_ledger,
            )

        # Witness receipt MUST preserve ALL 65 entries even though the ledger is still corrupt!
        w_after_cut = raw_anc.read_witness()
        self.assertEqual(set(w_after_cut["last_consumed_recovery"]["superseded_nonces"]), set(all_65))

        # 3. Make the entire rollbackable approval store UNAVAILABLE (`rmtree`), then run fresh repair!
        shutil.rmtree(st / "approval")
        t3 = NOW + datetime.timedelta(minutes=10)
        ch2 = _DV.issue_recovery_nonce_for_device(
            st,
            repair_consumed_ledger=True,
            allow_same_fs_anchor=True,
            now=t3,
        )
        rec2 = _sign_approval_record(
            self.owner_seed,
            {
                "schema_version": 9,
                "record_kind": "per-change",
                "host": HOST_KEY,
                "signer": self.owner_key,
                "sig_alg": "ed25519",
                "approval_seq": 1,
                "verdict": "accept",
                "ceremony_class": "baseline",
                "nonce": ch2["nonce"],
                "proposed_sha256": ch2["baseline_sha256"],
                "briefing_sha256": ch2["recovery_action_sha256"],
            },
        )
        ok2 = _DV.recover_approval_store(
            st,
            record_bytes=rec2,
            recovery_epoch=ch2["recovery_epoch"],
            repair_consumed_ledger=True,
            allow_same_fs_anchor=True,
            now=t3,
        )
        self.assertEqual(ok2["status"], "recovered")
        persisted = set(raw_anc.read_consumed_nonces())
        for n in [*all_65, ch1["nonce"], ch2["nonce"]]:
            self.assertIn(n, persisted, msg=f"nonce {n} dropped during repair across interruption + store loss")

        # 4. Capacity overflow (> 128 entries) refuses BEFORE writing any sidecar or unlinking `.reestablish-tx`!
        anc.write_bytes(corrupt_anchor_bytes)
        os.chmod(os.fspath(anc), 0o600)
        raw_anc.consumed_nonces_path.write_bytes(b"{corrupt-r12-h2-overflow")
        os.chmod(os.fspath(raw_anc.consumed_nonces_path), 0o600)
        sc_128 = dict(sc_doc)
        sc_128["superseded_nonces"] = [f"{5000 + i:064x}" for i in range(1, 128)]
        tx_128 = dict(tx_doc)
        tx_128["nonce"] = f"{6128:064x}"
        sc_128_raw = _AE.jcs_dumps(sc_128)
        tx_128_raw = _AE.jcs_dumps(tx_128)
        raw_anc.reestablish_challenge_path.write_bytes(sc_128_raw)
        os.chmod(os.fspath(raw_anc.reestablish_challenge_path), 0o600)
        raw_anc.reestablish_tx_path.write_bytes(tx_128_raw)
        os.chmod(os.fspath(raw_anc.reestablish_tx_path), 0o600)
        with self.assertRaises(_DV.DeviceValidateError) as cm_ovf:
            _DV.issue_recovery_nonce_for_device(
                st,
                reestablish_anchor=True,
                repair_consumed_ledger=True,
                recovery_owner_keys=[self.owner_key],
                allow_same_fs_anchor=True,
                now=t3,
            )
        self.assertEqual(cm_ovf.exception.code, "consumed_ledger_capacity_exceeded")
        self.assertEqual(raw_anc.reestablish_challenge_path.read_bytes(), sc_128_raw)
        self.assertEqual(raw_anc.reestablish_tx_path.read_bytes(), tx_128_raw)

    def test_r12_m1_full_ledger_batch_prioritizes_overlapping_migrated_entries(self) -> None:
        st, anc = self._init_consented_device("state_r12_m1")
        raw_anc = _DV._StrictFileRollbackAnchor(anc, expected_host_key=HOST_KEY)
        existing_128 = [f"{7000 + i:064x}" for i in range(128)]
        raw_anc._write_consumed_nonces_doc(existing_128)
        self.assertEqual(len(raw_anc.read_consumed_nonces()), 128)

        oldest = existing_128[0]
        brand_new = f"{9999:064x}"
        raw_anc.record_consumed_nonces_batch([oldest, brand_new])
        persisted = raw_anc.read_consumed_nonces()
        self.assertEqual(len(persisted), 128)
        self.assertIn(oldest, persisted)
        self.assertIn(brand_new, persisted)
        self.assertNotIn(existing_128[1], persisted)

        # Batch exceeding ledger capacity refuses BEFORE modifying the ledger!
        before_raw = raw_anc.consumed_nonces_path.read_bytes()
        with self.assertRaises(_DV._AE.StoreRollbackError) as cm_cap:
            raw_anc.record_consumed_nonces_batch([f"{8000 + i:064x}" for i in range(129)])
        self.assertEqual(cm_cap.exception.code, "consumed_ledger_capacity_exceeded")
        self.assertEqual(raw_anc.consumed_nonces_path.read_bytes(), before_raw)

    def test_r12_m2_witness_size_preflight_budgets_64_entry_repair_and_preserves_existing_device_migration(self) -> None:
        st, anc = self._init_consented_device("state_r12_m2")
        proj_out = self.td / "r12_m2_proj.json"
        g1 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v1"], owner_key=self.owner_key)
        r1 = _cut_release(self.td / "r12_m2_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)
        self._adopt_v1(st, rel_dir=r1, proj_out=proj_out)

        cfg = _DV._load_device_config(st)
        raw_anc = _DV._StrictFileRollbackAnchor(anc, expected_host_key=HOST_KEY)

        def _make_owners(n: int) -> list[str]:
            return [self.owner_key, *[f"ed25519:{i:064x}" for i in range(1, n)]]

        # 1. Binary-search max newly admitted owner count under `_validate_anchor_witness_size_budget` and assert
        #    a full witness carrying 64 long (128-char) historical nonces in BOTH challenge & receipt fits <= 65,536 bytes!
        lo, hi = 1, 1000
        while lo < hi:
            mid = (lo + hi + 1) // 2
            try:
                _DV._validate_anchor_witness_size_budget(cfg, owners=_make_owners(mid), anchor=raw_anc)
                lo = mid
            except _DV.DeviceValidateError as exc:
                self.assertEqual(exc.code, "anchor_size_cap_exceeded")
                hi = mid - 1
        max_new_owners = _make_owners(lo)
        long_nonces_64 = [f"{i:0128x}" for i in range(1, 65)]
        full_hwm = {
            "schema_version": 1,
            "root_version": _AE.MAX_SAFE_INT,
            "root_sha256": "a" * 64,
            "timestamp_version": _AE.MAX_SAFE_INT,
            "timestamp_sha256": "b" * 64,
            "snapshot_version": _AE.MAX_SAFE_INT,
            "snapshot_sha256": "c" * 64,
            "targets_version": _AE.MAX_SAFE_INT,
            "targets_sha256": "d" * 64,
        }
        full_64_doc = {
            "store_generation": _AE.MAX_SAFE_INT,
            "store_sha256": "e" * 64,
            "host_key": HOST_KEY,
            "enrolled": True,
            "provisioning_pending": False,
            "pinned_baseline_sha256": "sha256:" + "1" * 64,
            "pinned_owners": sorted(max_new_owners),
            "pinned_hwm": full_hwm,
            "recovery_epoch": _AE.MAX_SAFE_INT,
            "recovery_challenge": {
                "epoch": _AE.MAX_SAFE_INT,
                "nonce": "f" * 128,
                "baseline_sha256": "sha256:" + "2" * 64,
                "hwm_sha256": "sha256:" + "3" * 64,
                "recovery_owners_sha256": "sha256:" + "4" * 64,
                "repair_consumed_ledger": True,
                "target_ledger_sha256": "sha256:" + "5" * 64,
                "preserve_store": True,
                "expected_store_generation": _AE.MAX_SAFE_INT,
                "expected_store_sha256": "6" * 64,
                "superseded_nonces": long_nonces_64,
                "issued_at": "2099-12-31T23:59:59Z",
            },
            "last_consumed_recovery_nonce": "9" * 128,
            "last_consumed_recovery": {
                "nonce": "9" * 128,
                "epoch": _AE.MAX_SAFE_INT,
                "reestablish": True,
                "baseline_sha256": "sha256:" + "7" * 64,
                "hwm_sha256": "sha256:" + "8" * 64,
                "recovery_owners_sha256": "sha256:" + "9" * 64,
                "recovery_action_sha256": "sha256:" + "a" * 64,
                "repair_consumed_ledger": True,
                "target_ledger_sha256": "sha256:" + "b" * 64,
                "store_preserved": True,
                "recovered_at": "2099-12-31T23:59:59Z",
                "superseded_nonces": long_nonces_64,
                "signer": "ed25519:" + "c" * 64,
            },
        }
        self.assertLessEqual(len(_AE.jcs_dumps(full_64_doc)), _AE.MAX_ANCHOR_FILE_BYTES)

        # 2. Existing R10 device with 780 already-enrolled owners (above new 64+64 budget, fits original 16+16 witness):
        #    - Refused as a NEW owner set,
        #    - Allowed to migrate/recover cleanly when keeping unchanged existing owners with small history,
        #    - Refuses with `anchor_size_cap_exceeded` BEFORE creating backup hardlink or candidate `replay-store.v<next_gen>.json`
        #      if a corrupt-ledger repair's exact serialized witness would exceed 65,536 bytes!
        legacy_780_owners = sorted(_make_owners(780))
        with self.assertRaises(_DV.DeviceValidateError) as cm_new:
            _DV._validate_anchor_witness_size_budget(cfg, owners=legacy_780_owners, anchor=raw_anc)
        self.assertEqual(cm_new.exception.code, "anchor_size_cap_exceeded")

        w_doc = raw_anc.read_witness()
        w_doc["pinned_owners"] = legacy_780_owners
        anc.write_bytes(_AE.jcs_dumps(w_doc))
        os.chmod(os.fspath(anc), 0o600)
        w_gen = w_doc["store_generation"]
        store_dir = st / "approval" / "replay-store"
        (store_dir / f"replay-store.v{w_gen}.json").unlink()

        # Existing 780-owner device recovers cleanly with ordinary (small) history!
        t2 = NOW + datetime.timedelta(minutes=5)
        ch_ok = _DV.issue_recovery_nonce_for_device(st, allow_same_fs_anchor=True, now=t2)
        rec_ok = _sign_approval_record(
            self.owner_seed,
            {
                "schema_version": 9,
                "record_kind": "per-change",
                "host": HOST_KEY,
                "signer": self.owner_key,
                "sig_alg": "ed25519",
                "approval_seq": 1,
                "verdict": "accept",
                "ceremony_class": "baseline",
                "nonce": ch_ok["nonce"],
                "proposed_sha256": ch_ok["baseline_sha256"],
                "briefing_sha256": ch_ok["recovery_action_sha256"],
            },
        )
        res_ok = _DV.recover_approval_store(
            st,
            record_bytes=rec_ok,
            recovery_epoch=ch_ok["recovery_epoch"],
            allow_same_fs_anchor=True,
            now=t2,
        )
        self.assertEqual(res_ok["status"], "recovered")

        # Now corrupt ledger, seed 64 long 128-char nonces into a disk store file + delete anchored store version,
        # so exact repair witness would exceed 65,536 bytes -> MUST refuse BEFORE creating backup or candidate vfile!
        w_gen2 = raw_anc.read_witness()["store_generation"]
        (store_dir / f"replay-store.v{w_gen2}.json").unlink()
        raw_anc.consumed_nonces_path.write_bytes(b"{corrupt-r12-m2-ledger")
        os.chmod(os.fspath(raw_anc.consumed_nonces_path), 0o600)
        t3 = NOW + datetime.timedelta(minutes=10)
        ch_ovf = _DV.issue_recovery_nonce_for_device(st, repair_consumed_ledger=True, allow_same_fs_anchor=True, now=t3)
        rec_ovf = _sign_approval_record(
            self.owner_seed,
            {
                "schema_version": 9,
                "record_kind": "per-change",
                "host": HOST_KEY,
                "signer": self.owner_key,
                "sig_alg": "ed25519",
                "approval_seq": 1,
                "verdict": "accept",
                "ceremony_class": "baseline",
                "nonce": ch_ovf["nonce"],
                "proposed_sha256": ch_ovf["baseline_sha256"],
                "briefing_sha256": ch_ovf["recovery_action_sha256"],
            },
        )
        # Write a prior-generation disk store carrying 64 long 128-char consumed nonces so repair merges them!
        hist_store = _AE._fresh_store_state(
            HOST_KEY,
            store_generation=0,
            consumed_recovery_nonces=long_nonces_64,
        )
        (store_dir / "replay-store.v0.json").write_bytes(_AE.jcs_dumps(hist_store))
        os.chmod(os.fspath(store_dir / "replay-store.v0.json"), 0o600)
        anc_dir_before = sorted(p.name for p in anc.parent.iterdir())
        store_dir_before = sorted(p.name for p in store_dir.iterdir())
        with self.assertRaises(_DV.DeviceValidateError) as cm_ovf:
            _DV.recover_approval_store(
                st,
                record_bytes=rec_ovf,
                recovery_epoch=ch_ovf["recovery_epoch"],
                repair_consumed_ledger=True,
                allow_same_fs_anchor=True,
                now=t3,
            )
        self.assertEqual(cm_ovf.exception.code, "anchor_size_cap_exceeded")
        self.assertEqual(sorted(p.name for p in anc.parent.iterdir()), anc_dir_before)
        self.assertEqual(sorted(p.name for p in store_dir.iterdir()), store_dir_before)
        self.assertFalse((store_dir / f"replay-store.v{w_gen2 + 1}.json").exists())

    def test_r12_m3_preservation_bound_repair_never_creates_lock_on_missing_lock_or_second_read_fault(self) -> None:
        st, anc = self._init_consented_device("state_r12_m3")
        proj_out = self.td / "r12_m3_proj.json"
        g1 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v1"], owner_key=self.owner_key)
        r1 = _cut_release(self.td / "r12_m3_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)
        self._adopt_v1(st, rel_dir=r1, proj_out=proj_out)

        def _tree_snapshot(root: Path) -> dict[str, tuple[str, int, bytes | str | None]]:
            snap: dict[str, tuple[str, int, bytes | str | None]] = {}
            for dirpath, dirnames, filenames in os.walk(os.fspath(root)):
                dirnames.sort()
                filenames.sort()
                dp = Path(dirpath)
                rel_d = os.path.relpath(os.fspath(dp), os.fspath(root))
                st_d = os.lstat(os.fspath(dp))
                snap[rel_d] = ("dir", stat.S_IMODE(st_d.st_mode), None)
                for name in filenames:
                    fp = dp / name
                    rel_f = os.path.relpath(os.fspath(fp), os.fspath(root))
                    st_f = os.lstat(os.fspath(fp))
                    if stat.S_ISLNK(st_f.st_mode):
                        snap[rel_f] = ("lnk", stat.S_IMODE(st_f.st_mode), os.readlink(os.fspath(fp)))
                    else:
                        snap[rel_f] = ("file", stat.S_IMODE(st_f.st_mode), fp.read_bytes())
            return snap

        raw_anc = _DV._StrictFileRollbackAnchor(anc, expected_host_key=HOST_KEY)
        raw_anc.consumed_nonces_path.write_bytes(b"{corrupt-r12-m3-ledger")
        os.chmod(os.fspath(raw_anc.consumed_nonces_path), 0o600)
        t2 = NOW + datetime.timedelta(minutes=5)
        ch = _DV.issue_recovery_nonce_for_device(st, repair_consumed_ledger=True, allow_same_fs_anchor=True, now=t2)
        self.assertTrue(ch["preserve_store"])
        rec = _sign_approval_record(
            self.owner_seed,
            {
                "schema_version": 9,
                "record_kind": "per-change",
                "host": HOST_KEY,
                "signer": self.owner_key,
                "sig_alg": "ed25519",
                "approval_seq": 1,
                "verdict": "accept",
                "ceremony_class": "baseline",
                "nonce": ch["nonce"],
                "proposed_sha256": ch["baseline_sha256"],
                "briefing_sha256": ch["recovery_action_sha256"],
            },
        )

        # Subcase A: `replay-store.lock` is absent while version file is intact!
        # Delivery MUST refuse (`preserved_store_unverifiable`) WITHOUT creating `replay-store.lock` or ledger backup!
        lock_file = st / "approval" / "replay-store" / "replay-store.lock"
        if lock_file.exists():
            lock_file.unlink()
        state_before_a = _tree_snapshot(st)
        anc_before_a = _tree_snapshot(anc.parent)
        with self.assertRaises(_DV.DeviceValidateError) as cm_a:
            _DV.recover_approval_store(
                st,
                record_bytes=rec,
                recovery_epoch=ch["recovery_epoch"],
                repair_consumed_ledger=True,
                allow_same_fs_anchor=True,
                now=t2,
            )
        self.assertEqual(cm_a.exception.code, "preserved_store_unverifiable")
        self.assertFalse(lock_file.exists())
        self.assertEqual(_tree_snapshot(st), state_before_a)
        self.assertEqual(_tree_snapshot(anc.parent), anc_before_a)

        # Subcase B: Existing `replay-store.lock` present, fault limited to SECOND inspection inside `store.locked()`:
        # Delivery MUST refuse (`preserved_store_unverifiable`) leaving BOTH trees bit-for-bit unchanged!
        lock_file.write_bytes(b"")
        os.chmod(os.fspath(lock_file), 0o600)
        state_before_b = _tree_snapshot(st)
        anc_before_b = _tree_snapshot(anc.parent)
        orig_inspect = _DV._AE.ReplayStore.inspect_readonly
        calls = [0]

        def _fail_second_inspect(self_s, *args, **kwargs):
            calls[0] += 1
            if calls[0] == 2:
                raise OSError(errno.EIO, "simulated transient EIO on second preservation check")
            return orig_inspect(self_s, *args, **kwargs)

        _DV._AE.ReplayStore.inspect_readonly = _fail_second_inspect
        try:
            with self.assertRaises(_DV.DeviceValidateError) as cm_b:
                _DV.recover_approval_store(
                    st,
                    record_bytes=rec,
                    recovery_epoch=ch["recovery_epoch"],
                    repair_consumed_ledger=True,
                    allow_same_fs_anchor=True,
                    now=t2,
                )
            self.assertEqual(cm_b.exception.code, "preserved_store_unverifiable")
        finally:
            _DV._AE.ReplayStore.inspect_readonly = orig_inspect
        self.assertEqual(calls[0], 2)
        self.assertEqual(_tree_snapshot(st), state_before_b)
        self.assertEqual(_tree_snapshot(anc.parent), anc_before_b)

    def test_r12_m4_reconcile_baseline_projection_fifo_fails_promptly_and_releases_device_lock(self) -> None:
        st, _anc = self._init_consented_device("state_r12_m4")
        proj_out = self.td / "r12_m4_proj.json"
        g1 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v1"], owner_key=self.owner_key)
        r1 = _cut_release(self.td / "r12_m4_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)
        self._adopt_v1(st, rel_dir=r1, proj_out=proj_out)

        # Interrupt v2 BEFORE actuation so `pending_actuation` enters the baseline branch on reconcile!
        t2 = NOW + datetime.timedelta(minutes=5)
        g2 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v2"], owner_key=self.owner_key)
        r2 = _cut_release(self.td / "r12_m4_r2", kr=self.kr, release_version=2, policy_tar_bytes=self.pt, goal_bytes=g2, now=t2)
        p2 = _DV.propose_release(st, release_source=r2, allow_same_fs_anchor=True, now=t2)
        rec2 = _sign_approval_record(
            self.owner_seed,
            {
                "schema_version": 9,
                "record_kind": "per-change",
                "host": HOST_KEY,
                "signer": self.owner_key,
                "sig_alg": "ed25519",
                "approval_seq": 2,
                "verdict": "accept",
                "ceremony_class": p2["ceremony_class"],
                "nonce": p2["nonce"],
                "baseline_sha256": p2["baseline_sha256"],
                "proposed_sha256": p2["proposed_sha256"],
                "briefing_sha256": p2["briefing_sha256"],
            },
        )

        def _crash_before_apply() -> None:
            raise RuntimeError("simulated power cut before apply")

        with self.assertRaises(RuntimeError):
            _DV.accept_release(
                st,
                release_source=r2,
                record_bytes=rec2,
                projection_out=proj_out,
                allow_same_fs_anchor=True,
                now=t2,
                before_apply_hook=_crash_before_apply,
            )

        # Replace promised projection output with a FIFO with NO writer!
        # Run reconcile in a subprocess with a hard timeout (L1) so a regression fails fast instead of hanging.
        proj_out.unlink()
        os.mkfifo(os.fspath(proj_out), 0o600)
        env = dict(os.environ)
        env["TENDCF_ALLOW_SIMULATED_ANCHOR"] = "1"
        t0 = time.monotonic()
        proc = subprocess.run(
            [
                sys.executable,
                "-I",
                "-S",
                "-W",
                "error",
                str(REPO / "tools" / "tendcf_validate.py"),
                "reconcile",
                "--state-dir",
                str(st),
                "--projection-out",
                str(proj_out),
                "--lock-timeout",
                "1",
            ],
            text=True,
            capture_output=True,
            env=env,
            timeout=5.0,
        )
        elapsed = time.monotonic() - t0
        self.assertLess(elapsed, 4.0)
        self.assertNotEqual(proc.returncode, 0)
        err_doc = json.loads(proc.stderr)
        self.assertEqual(err_doc["status"], "refused")
        self.assertEqual(err_doc["code"], "reconcile_ambiguous")

        # Separate invocation MUST immediately acquire the device lock (no leaked lock)!
        status_proc = subprocess.run(
            [
                sys.executable,
                "-I",
                "-S",
                "-W",
                "error",
                str(REPO / "tools" / "tendcf_validate.py"),
                "status",
                "--state-dir",
                str(st),
            ],
            text=True,
            capture_output=True,
            env=env,
            timeout=5.0,
        )
        self.assertEqual(status_proc.returncode, 0, msg=status_proc.stderr)
        with _DV._acquire_state_lock(st, nonblocking=True) as got_lock:
            self.assertTrue(got_lock)

    def test_r13_h1_ordinary_recovery_and_redelivery_succeed_with_full_128_entry_healthy_ledger(self) -> None:
        st, anc = self._init_consented_device("state_r13_h1")
        proj_out = self.td / "r13_h1_proj.json"
        g1 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v1"], owner_key=self.owner_key)
        r1 = _cut_release(self.td / "r13_h1_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)
        self._adopt_v1(st, rel_dir=r1, proj_out=proj_out)

        raw_anc = _DV._StrictFileRollbackAnchor(anc, expected_host_key=HOST_KEY)
        full_128 = [f"{11000 + i:064x}" for i in range(128)]
        raw_anc._write_consumed_nonces_doc(full_128)
        self.assertEqual(len(raw_anc.read_consumed_nonces()), 128)

        # Delete store version file to trigger an ordinary (non-repair) recovery with a FULL 128-entry healthy ledger!
        w_gen = raw_anc.read_witness()["store_generation"]
        (st / "approval" / "replay-store" / f"replay-store.v{w_gen}.json").unlink()
        t2 = NOW + datetime.timedelta(minutes=5)
        ch = _DV.issue_recovery_nonce_for_device(st, allow_same_fs_anchor=True, now=t2)
        rec = _sign_approval_record(
            self.owner_seed,
            {
                "schema_version": 9,
                "record_kind": "per-change",
                "host": HOST_KEY,
                "signer": self.owner_key,
                "sig_alg": "ed25519",
                "approval_seq": 1,
                "verdict": "accept",
                "ceremony_class": "baseline",
                "nonce": ch["nonce"],
                "proposed_sha256": ch["baseline_sha256"],
                "briefing_sha256": ch["recovery_action_sha256"],
            },
        )
        ok = _DV.recover_approval_store(
            st,
            record_bytes=rec,
            recovery_epoch=ch["recovery_epoch"],
            allow_same_fs_anchor=True,
            now=t2,
        )
        self.assertEqual(ok["status"], "recovered")
        persisted = raw_anc.read_consumed_nonces()
        self.assertEqual(len(persisted), 128)
        self.assertIn(ch["nonce"], persisted)

        # Identical redelivery MUST return `already_recovered` cleanly on the full 128-entry ledger!
        again = _DV.recover_approval_store(
            st,
            record_bytes=rec,
            recovery_epoch=ch["recovery_epoch"],
            allow_same_fs_anchor=True,
            now=t2,
        )
        self.assertEqual(again["status"], "already_recovered")
        self.assertIn(ch["nonce"], raw_anc.read_consumed_nonces())

    def test_r13_h2_transient_ledger_read_error_cannot_authorize_healthy_ledger_repair(self) -> None:
        st, anc = self._init_consented_device("state_r13_h2")
        proj_out = self.td / "r13_h2_proj.json"
        g1 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v1"], owner_key=self.owner_key)
        r1 = _cut_release(self.td / "r13_h2_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)
        self._adopt_v1(st, rel_dir=r1, proj_out=proj_out)

        raw_anc = _DV._StrictFileRollbackAnchor(anc, expected_host_key=HOST_KEY)
        ledger_only_nonce = f"{22222:064x}"
        raw_anc._write_consumed_nonces_doc([ledger_only_nonce])
        ledger_before = raw_anc.consumed_nonces_path.read_bytes()
        witness_before = anc.read_bytes()

        # 1. Inject first-read EIO on `<anchor>.consumed-nonces` during `recover-nonce --repair-consumed-ledger`:
        #    MUST refuse with `consumed_ledger_unreadable` (NEVER treating EIO as verified corruption)!
        orig_open = os.open
        eio_done = [False]

        def _eio_first_ledger_open(path, flags, *args, **kwargs):
            if path == raw_anc.consumed_nonces_path.name and not eio_done[0]:
                eio_done[0] = True
                raise OSError(errno.EIO, "simulated transient EIO opening consumed-nonces ledger")
            return orig_open(path, flags, *args, **kwargs)

        t2 = NOW + datetime.timedelta(minutes=5)
        os.open = _eio_first_ledger_open
        try:
            with self.assertRaises(_DV.DeviceValidateError) as cm_eio:
                _DV.issue_recovery_nonce_for_device(
                    st,
                    repair_consumed_ledger=True,
                    allow_same_fs_anchor=True,
                    now=t2,
                )
            self.assertEqual(cm_eio.exception.code, "consumed_ledger_unreadable")
        finally:
            os.open = orig_open

        self.assertEqual(anc.read_bytes(), witness_before)
        self.assertEqual(raw_anc.consumed_nonces_path.read_bytes(), ledger_before)

        # 2. On subsequent healthy read, repair MUST be refused (`consumed_ledger_healthy`) and ledger-only nonce preserved!
        with self.assertRaises(_DV.DeviceValidateError) as cm_hlth:
            _DV.issue_recovery_nonce_for_device(
                st,
                repair_consumed_ledger=True,
                allow_same_fs_anchor=True,
                now=t2,
            )
        self.assertEqual(cm_hlth.exception.code, "consumed_ledger_healthy")
        self.assertIn(ledger_only_nonce, raw_anc.read_consumed_nonces())

    def test_r13_h3_transient_read_fault_on_historical_store_version_refuses_repair_and_preserves_nonce_on_retry(self) -> None:
        st, anc = self._init_consented_device("state_r13_h3")
        proj_out = self.td / "r13_h3_proj.json"
        g1 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v1"], owner_key=self.owner_key)
        r1 = _cut_release(self.td / "r13_h3_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)
        self._adopt_v1(st, rel_dir=r1, proj_out=proj_out)

        raw_anc = _DV._StrictFileRollbackAnchor(anc, expected_host_key=HOST_KEY)
        store_dir = st / "approval" / "replay-store"
        w_gen = raw_anc.read_witness()["store_generation"]
        # Remove anchored current version; leave an older historical version carrying a unique consumed nonce!
        (store_dir / f"replay-store.v{w_gen}.json").unlink()
        old_store_only_nonce = f"{33333:064x}"
        old_doc = _AE._fresh_store_state(
            HOST_KEY,
            store_generation=0,
            consumed_recovery_nonces=[old_store_only_nonce],
        )
        old_vfile = store_dir / "replay-store.v0.json"
        old_vfile.write_bytes(_AE.jcs_dumps(old_doc))
        os.chmod(os.fspath(old_vfile), 0o600)

        # Corrupt the independent ledger and issue a reset-bound repair challenge!
        raw_anc.consumed_nonces_path.write_bytes(b"{corrupt-r13-h3-ledger")
        os.chmod(os.fspath(raw_anc.consumed_nonces_path), 0o600)
        t2 = NOW + datetime.timedelta(minutes=5)
        ch = _DV.issue_recovery_nonce_for_device(
            st,
            repair_consumed_ledger=True,
            allow_same_fs_anchor=True,
            now=t2,
        )
        self.assertFalse(ch["preserve_store"])
        rec = _sign_approval_record(
            self.owner_seed,
            {
                "schema_version": 9,
                "record_kind": "per-change",
                "host": HOST_KEY,
                "signer": self.owner_key,
                "sig_alg": "ed25519",
                "approval_seq": 1,
                "verdict": "accept",
                "ceremony_class": "baseline",
                "nonce": ch["nonce"],
                "proposed_sha256": ch["baseline_sha256"],
                "briefing_sha256": ch["recovery_action_sha256"],
            },
        )
        w_before = anc.read_bytes()

        # 1. Transient EIO reading historical `replay-store.v0.json` MUST refuse (`store_inspection_inconclusive`)
        #    and preserve `replay-store.v0.json`, witness, and corrupt ledger!
        orig_read_at = _DV._AE._read_regular_file_at

        def _eio_on_v0(dir_fd, name, *args, **kwargs):
            if name == "replay-store.v0.json":
                raise OSError(errno.EIO, "simulated transient EIO reading historical version file")
            return orig_read_at(dir_fd, name, *args, **kwargs)

        _DV._AE._read_regular_file_at = _eio_on_v0
        try:
            with self.assertRaises(_DV.DeviceValidateError) as cm_eio:
                _DV.recover_approval_store(
                    st,
                    record_bytes=rec,
                    recovery_epoch=ch["recovery_epoch"],
                    repair_consumed_ledger=True,
                    allow_same_fs_anchor=True,
                    now=t2,
                )
            self.assertEqual(cm_eio.exception.code, "store_inspection_inconclusive")
        finally:
            _DV._AE._read_regular_file_at = orig_read_at

        self.assertTrue(old_vfile.exists())
        self.assertEqual(anc.read_bytes(), w_before)

        # 2. Retry the EXACT SAME signed record once readable -> succeeds and preserves `old_store_only_nonce`!
        ok = _DV.recover_approval_store(
            st,
            record_bytes=rec,
            recovery_epoch=ch["recovery_epoch"],
            repair_consumed_ledger=True,
            allow_same_fs_anchor=True,
            now=t2,
        )
        self.assertEqual(ok["status"], "recovered")
        persisted = raw_anc.read_consumed_nonces()
        self.assertIn(old_store_only_nonce, persisted)
        self.assertIn(ch["nonce"], persisted)

    def test_r13_m1_repair_redelivery_retains_complete_receipt_set_on_full_128_entry_ledger(self) -> None:
        st, anc = self._init_consented_device("state_r13_m1")
        proj_out = self.td / "r13_m1_proj.json"
        g1 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v1"], owner_key=self.owner_key)
        r1 = _cut_release(self.td / "r13_m1_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)
        self._adopt_v1(st, rel_dir=r1, proj_out=proj_out)

        raw_anc = _DV._StrictFileRollbackAnchor(anc, expected_host_key=HOST_KEY)
        # Seed a superseded nonce into witness `recovery_challenge` so the repair receipt carries it in `superseded_nonces`,
        # then complete a preservation-bound ledger repair!
        req_oldest = f"{44000:064x}"
        w_seed = raw_anc.read_witness()
        w_seed["last_consumed_recovery_nonce"] = req_oldest
        anc.write_bytes(_AE.jcs_dumps(w_seed))
        os.chmod(os.fspath(anc), 0o600)
        raw_anc.consumed_nonces_path.write_bytes(b"{corrupt-r13-m1-ledger")
        os.chmod(os.fspath(raw_anc.consumed_nonces_path), 0o600)

        t2 = NOW + datetime.timedelta(minutes=5)
        ch = _DV.issue_recovery_nonce_for_device(st, repair_consumed_ledger=True, allow_same_fs_anchor=True, now=t2)
        rec = _sign_approval_record(
            self.owner_seed,
            {
                "schema_version": 9,
                "record_kind": "per-change",
                "host": HOST_KEY,
                "signer": self.owner_key,
                "sig_alg": "ed25519",
                "approval_seq": 1,
                "verdict": "accept",
                "ceremony_class": "baseline",
                "nonce": ch["nonce"],
                "proposed_sha256": ch["baseline_sha256"],
                "briefing_sha256": ch["recovery_action_sha256"],
            },
        )
        ok = _DV.recover_approval_store(
            st,
            record_bytes=rec,
            recovery_epoch=ch["recovery_epoch"],
            repair_consumed_ledger=True,
            allow_same_fs_anchor=True,
            now=t2,
        )
        self.assertEqual(ok["status"], "recovered")
        self.assertIn(req_oldest, raw_anc.read_witness()["last_consumed_recovery"]["superseded_nonces"])

        # Now place `req_oldest` at index 0 of a FULL 128-entry healthy ledger with `ch["nonce"]` missing,
        # and redeliver the exact same repair record!
        fillers = [f"{45000 + i:064x}" for i in range(127)]
        raw_anc._write_consumed_nonces_doc([req_oldest, *fillers])
        self.assertEqual(len(raw_anc.read_consumed_nonces()), 128)
        self.assertNotIn(ch["nonce"], raw_anc.read_consumed_nonces())

        again = _DV.recover_approval_store(
            st,
            record_bytes=rec,
            recovery_epoch=ch["recovery_epoch"],
            repair_consumed_ledger=True,
            allow_same_fs_anchor=True,
            now=t2,
        )
        self.assertEqual(again["status"], "already_recovered")
        persisted = raw_anc.read_consumed_nonces()
        self.assertEqual(len(persisted), 128)
        self.assertIn(req_oldest, persisted)
        self.assertIn(ch["nonce"], persisted)

    def test_r13_m2_r11_780_owner_pending_provisioning_device_resumes_before_and_after_v0_persistence(self) -> None:
        # Generate 779 distinct canonical Ed25519 public keys via repeated basepoint addition!
        pt = _SIGNER.BASE_POINT
        extra_keys: list[str] = []
        for _ in range(779):
            pt = _SIGNER._point_add(pt, _SIGNER.BASE_POINT)
            extra_keys.append("ed25519:" + _SIGNER.compress_point(pt).hex())
        owners_780 = sorted(set([self.owner_key, *extra_keys]))
        self.assertEqual(len(owners_780), 780)

        # Helper to simulate an R11-admitted device with a 780-owner pending provisioning witness!
        def _setup_r11_pending(name: str) -> tuple[Path, Path]:
            st, anc = self._init_consented_device(name, with_anchor=False, bootstrap_owner_keys=())
            anc_dir = self.td / f"{name}_anc"
            anc_dir.mkdir(mode=0o700)
            os.chmod(os.fspath(anc_dir), 0o700)
            anc_p = anc_dir / "host.anchor"
            # Write device-config with the 780 R11-admitted bootstrap_owner_keys and external anchor locator
            cfg_path = st / "device-config.json"
            cfg_doc = json.loads(cfg_path.read_text(encoding="utf-8"))
            cfg_doc["bootstrap_owner_keys"] = owners_780
            cfg_doc["rollback_anchor_path"] = str(anc_p)
            cfg_path.write_bytes(_AE.jcs_dumps(cfg_doc))
            os.chmod(os.fspath(cfg_path), 0o600)
            # Write the exact R11 pending provisioning witness (no store_generation yet)!
            pending_w = {
                "host_key": HOST_KEY,
                "enrolled": False,
                "provisioning_pending": True,
                "pinned_baseline_sha256": None,
                "pinned_owners": owners_780,
                "pinned_hwm": None,
                "recovery_epoch": 0,
                "recovery_challenge": None,
                "last_consumed_recovery_nonce": None,
                "last_consumed_recovery": None,
            }
            anc_p.write_bytes(_AE.jcs_dumps(pending_w))
            os.chmod(os.fspath(anc_p), 0o600)
            return st, anc_p

        g1 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v1"], owner_key=self.owner_key)
        r1 = _cut_release(self.td / "r13_m2_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)

        # Case A: BEFORE `replay-store.v0.json` persistence -> `propose_release` provisions & commits cleanly!
        st_a, anc_a = _setup_r11_pending("state_r13_m2_pre_v0")
        p_a = _DV.propose_release(st_a, release_source=r1, allow_same_fs_anchor=True, now=NOW)
        self.assertEqual(p_a["status"], "proposed")
        self.assertEqual(json.loads(anc_a.read_text(encoding="utf-8"))["store_generation"], 1)

        # Case B: AFTER `replay-store.v0.json` persistence (interrupted before anchor commit) ->
        #         `propose_release` resumes `_try_resume_interrupted_initial_provisioning` cleanly!
        st_b, anc_b = _setup_r11_pending("state_r13_m2_post_v0")
        approval_root = st_b / "approval"
        store_dir = approval_root / "replay-store"
        approval_root.mkdir(mode=0o700)
        os.chmod(os.fspath(approval_root), 0o700)
        store_dir.mkdir(mode=0o700)
        os.chmod(os.fspath(store_dir), 0o700)
        init_v0 = _AE._fresh_store_state(HOST_KEY, store_generation=0, applied_baseline_goal=None, applied_hwm=None)
        v0_path = store_dir / "replay-store.v0.json"
        v0_path.write_bytes(_AE.jcs_dumps(init_v0))
        os.chmod(os.fspath(v0_path), 0o600)
        p_b = _DV.propose_release(st_b, release_source=r1, allow_same_fs_anchor=True, now=NOW)
        self.assertEqual(p_b["status"], "proposed")
        self.assertEqual(json.loads(anc_b.read_text(encoding="utf-8"))["store_generation"], 1)

    def test_r13_m3_propose_unrelated_update_budgets_preserved_pinned_owners_not_large_divergent_goal_owners(self) -> None:
        st, anc = self._init_consented_device("state_r13_m3")
        proj_out = self.td / "r13_m3_proj.json"

        # Build a v1 goal with 700 canonical Ed25519 owners (between new 64+64 cap and old 16+16 cap) in `device-trust`!
        pt = _SIGNER.BASE_POINT
        extra_699: list[str] = []
        for _ in range(699):
            pt = _SIGNER._point_add(pt, _SIGNER.BASE_POINT)
            extra_699.append("ed25519:" + _SIGNER.compress_point(pt).hex())

        def _goal_with_many_owners(service_cmd: list[str]) -> bytes:
            doc = json.loads(_goal_bytes(policy_tar_bytes=self.pt, service_cmd=service_cmd, owner_key=self.owner_key))
            adv = doc["domains"]["device-trust"]["entries"]["advisor-key"]
            for k in extra_699:
                adv[k] = {"role": "owner", "state": "present"}
            return _TUF.jcs_bytes(doc)

        g1_small = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v1"], owner_key=self.owner_key)
        r1 = _cut_release(self.td / "r13_m3_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1_small)
        self._adopt_v1(st, rel_dir=r1, proj_out=proj_out)

        # Simulate an R11-era baseline whose goal names 700 owners while out-of-band independent witness pins ONLY `self.owner_key`!
        g_700_v2 = _goal_with_many_owners(["/usr/bin/demo", "--v2"])
        t2 = NOW + datetime.timedelta(minutes=5)
        r2 = _cut_release(self.td / "r13_m3_r2", kr=self.kr, release_version=2, policy_tar_bytes=self.pt, goal_bytes=g_700_v2, now=t2)
        # First verify 700 owners WOULD exceed the new-admission 64+64 budget!
        cfg = _DV._load_device_config(st)
        raw_anc = _DV._StrictFileRollbackAnchor(anc, expected_host_key=HOST_KEY)
        owners_700 = _DV._extract_owners_for_authority_pin(cfg, json.loads(g_700_v2))
        self.assertEqual(len(owners_700), 700)
        with self.assertRaises(_DV.DeviceValidateError) as cm_cap:
            _DV._validate_anchor_witness_size_budget(cfg, owners=owners_700, anchor=raw_anc)
        self.assertEqual(cm_cap.exception.code, "anchor_size_cap_exceeded")

        # Install the R11-era 700-owner baseline as the active applied baseline while keeping witness `pinned_owners == [self.owner_key]`!
        cur_link = os.readlink(os.fspath(st / "current"))
        cur_gen_dir = st / cur_link
        # Cut & apply r2 by temporarily bypassing only size budget on the baseline transition, then re-pinning witness to 1 owner!
        orig_budget = _DV._validate_anchor_witness_size_budget
        _DV._validate_anchor_witness_size_budget = lambda *a, **kw: None
        try:
            p2 = _DV.propose_release(st, release_source=r2, allow_same_fs_anchor=True, now=t2)
            rec2 = _sign_approval_record(
                self.owner_seed,
                {
                    "schema_version": 9,
                    "record_kind": "per-change",
                    "host": HOST_KEY,
                    "signer": self.owner_key,
                    "sig_alg": "ed25519",
                    "approval_seq": 2,
                    "verdict": "accept",
                    "ceremony_class": p2["ceremony_class"],
                    "nonce": p2["nonce"],
                    "baseline_sha256": p2["baseline_sha256"],
                    "proposed_sha256": p2["proposed_sha256"],
                    "briefing_sha256": p2["briefing_sha256"],
                },
            )
            _DV.accept_release(st, release_source=r2, record_bytes=rec2, projection_out=proj_out, allow_same_fs_anchor=True, now=t2)
        finally:
            _DV._validate_anchor_witness_size_budget = orig_budget

        # Pin independent witness to ONLY `[self.owner_key]` (as after out-of-band re-establishment)!
        w_doc = raw_anc.read_witness()
        w_doc["pinned_owners"] = [self.owner_key]
        anc.write_bytes(_AE.jcs_dumps(w_doc))
        os.chmod(os.fspath(anc), 0o600)

        # Now propose an UNRELATED service-cmd update (v3, same 700 goal owners unchanged) ->
        # `propose_release` MUST succeed because recovery owners stay pinned to `[self.owner_key]`!
        t3 = NOW + datetime.timedelta(minutes=10)
        g_700_v3 = _goal_with_many_owners(["/usr/bin/demo", "--v3"])
        r3 = _cut_release(self.td / "r13_m3_r3", kr=self.kr, release_version=3, policy_tar_bytes=self.pt, goal_bytes=g_700_v3, now=t3)
        p3 = _DV.propose_release(st, release_source=r3, allow_same_fs_anchor=True, now=t3)
        self.assertEqual(p3["status"], "proposed")
        self.assertFalse(p3["briefing"]["updates_recovery_owners"])

    def test_r14_h1_interrupted_ordinary_recovery_finalizes_identical_ledger_to_uninterrupted_completion(self) -> None:
        g1 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v1"], owner_key=self.owner_key)
        r1 = _cut_release(self.td / "r14_h1_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)
        n_ledger_only = f"{71001:064x}"
        n_store_only = f"{71002:064x}"

        def _prep_device(name: str) -> tuple[Path, Path, _DV._StrictFileRollbackAnchor, dict, bytes]:
            st, anc = self._init_consented_device(name)
            proj_out = self.td / f"{name}_proj.json"
            self._adopt_v1(st, rel_dir=r1, proj_out=proj_out)
            raw_anc = _DV._StrictFileRollbackAnchor(anc, expected_host_key=HOST_KEY)
            raw_anc._write_consumed_nonces_doc([n_ledger_only])
            raw_anc.mark_consumed_ledger_established()
            w_gen = raw_anc.read_witness()["store_generation"]
            store_dir = st / "approval" / "replay-store"
            (store_dir / f"replay-store.v{w_gen}.json").unlink()
            old_doc = _AE._fresh_store_state(HOST_KEY, store_generation=0, consumed_recovery_nonces=[n_store_only])
            old_vf = store_dir / "replay-store.v0.json"
            old_vf.write_bytes(_AE.jcs_dumps(old_doc))
            os.chmod(os.fspath(old_vf), 0o600)
            t2 = NOW + datetime.timedelta(minutes=5)
            ch = _DV.issue_recovery_nonce_for_device(st, allow_same_fs_anchor=True, now=t2)
            rec = _sign_approval_record(
                self.owner_seed,
                {
                    "schema_version": 9,
                    "record_kind": "per-change",
                    "host": HOST_KEY,
                    "signer": self.owner_key,
                    "sig_alg": "ed25519",
                    "approval_seq": 1,
                    "verdict": "accept",
                    "ceremony_class": "baseline",
                    "nonce": ch["nonce"],
                    "proposed_sha256": ch["baseline_sha256"],
                    "briefing_sha256": ch["recovery_action_sha256"],
                },
            )
            return st, anc, raw_anc, ch, rec

        t2 = NOW + datetime.timedelta(minutes=5)
        # Device A: uninterrupted ordinary recovery
        st_a, _anc_a, raw_a, ch_a, rec_a = _prep_device("state_r14_h1_unint")
        ok_a = _DV.recover_approval_store(st_a, record_bytes=rec_a, recovery_epoch=ch_a["recovery_epoch"], allow_same_fs_anchor=True, now=t2)
        self.assertEqual(ok_a["status"], "recovered")
        led_a = raw_a.read_consumed_nonces()
        self.assertEqual(led_a, [n_store_only, n_ledger_only, ch_a["nonce"]])

        # Device B: power cut between witness write and ledger write, then old v0 removed before redelivery!
        st_b, _anc_b, raw_b, ch_b, rec_b = _prep_device("state_r14_h1_int")
        with self.assertRaises(RuntimeError):
            _DV.recover_approval_store(
                st_b,
                record_bytes=rec_b,
                recovery_epoch=ch_b["recovery_epoch"],
                allow_same_fs_anchor=True,
                now=t2,
                between_witness_and_ledger_hook=lambda: (_ for _ in ()).throw(RuntimeError("cut before ledger")),
            )
        # Old v0 removed before redelivery; FIRST try an ordinary mutation (`propose_release`) post-reboot (R15 H2):
        # MUST refuse (`recovery_ledger_finalize_failed`) until recovery finalizes its committed ledger!
        (st_b / "approval" / "replay-store" / "replay-store.v0.json").unlink()
        w_b_before_prop = _anc_b.read_bytes()
        g2 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v2"], owner_key=self.owner_key)
        r2 = _cut_release(self.td / "r14_h1_r2", kr=self.kr, release_version=2, policy_tar_bytes=self.pt, goal_bytes=g2, now=t2)
        with self.assertRaises(_DV.DeviceValidateError) as cm_prop_cut:
            _DV.propose_release(st_b, release_source=r2, allow_same_fs_anchor=True, now=t2)
        self.assertEqual(cm_prop_cut.exception.code, "recovery_ledger_finalize_failed")
        self.assertEqual(_anc_b.read_bytes(), w_b_before_prop)

        ok_b = _DV.recover_approval_store(st_b, record_bytes=rec_b, recovery_epoch=ch_b["recovery_epoch"], allow_same_fs_anchor=True, now=t2)
        self.assertEqual(ok_b["status"], "already_recovered")
        led_b = raw_b.read_consumed_nonces()
        self.assertEqual(led_b, [n_store_only, n_ledger_only, ch_b["nonce"]])
        self.assertEqual(led_b[:-1], led_a[:-1])

        # Once finalized, ordinary mutation succeeds cleanly!
        p2_ok = _DV.propose_release(st_b, release_source=r2, allow_same_fs_anchor=True, now=t2)
        self.assertEqual(p2_ok["status"], "proposed")

    def test_r14_h2_full_healthy_ledger_never_displaced_by_disjoint_restored_store_history(self) -> None:
        st, anc = self._init_consented_device("state_r14_h2")
        proj_out = self.td / "r14_h2_proj.json"
        g1 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v1"], owner_key=self.owner_key)
        r1 = _cut_release(self.td / "r14_h2_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)
        self._adopt_v1(st, rel_dir=r1, proj_out=proj_out)

        raw_anc = _DV._StrictFileRollbackAnchor(anc, expected_host_key=HOST_KEY)
        indep_128 = [f"{72000 + i:064x}" for i in range(128)]
        stale_disk_128 = [f"{73000 + i:064x}" for i in range(128)]
        raw_anc._write_consumed_nonces_doc(indep_128)
        raw_anc.mark_consumed_ledger_established()

        w_gen = raw_anc.read_witness()["store_generation"]
        store_dir = st / "approval" / "replay-store"
        (store_dir / f"replay-store.v{w_gen}.json").unlink()
        stale_doc = _AE._fresh_store_state(HOST_KEY, store_generation=0, consumed_recovery_nonces=stale_disk_128)
        stale_vf = store_dir / "replay-store.v0.json"
        stale_vf.write_bytes(_AE.jcs_dumps(stale_doc))
        os.chmod(os.fspath(stale_vf), 0o600)

        t2 = NOW + datetime.timedelta(minutes=5)
        ch = _DV.issue_recovery_nonce_for_device(st, allow_same_fs_anchor=True, now=t2)
        rec = _sign_approval_record(
            self.owner_seed,
            {
                "schema_version": 9,
                "record_kind": "per-change",
                "host": HOST_KEY,
                "signer": self.owner_key,
                "sig_alg": "ed25519",
                "approval_seq": 1,
                "verdict": "accept",
                "ceremony_class": "baseline",
                "nonce": ch["nonce"],
                "proposed_sha256": ch["baseline_sha256"],
                "briefing_sha256": ch["recovery_action_sha256"],
            },
        )
        ok = _DV.recover_approval_store(st, record_bytes=rec, recovery_epoch=ch["recovery_epoch"], allow_same_fs_anchor=True, now=t2)
        self.assertEqual(ok["status"], "recovered")
        persisted = raw_anc.read_consumed_nonces()
        self.assertEqual(len(persisted), 128)
        self.assertEqual(persisted, [*indep_128[1:], ch["nonce"]])
        for stale in stale_disk_128:
            self.assertNotIn(stale, persisted)

    def test_r14_m1_distinguishes_never_used_from_missing_established_ledger(self) -> None:
        st, anc = self._init_consented_device("state_r14_m1")
        proj_out = self.td / "r14_m1_proj.json"
        g1 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v1"], owner_key=self.owner_key)
        r1 = _cut_release(self.td / "r14_m1_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)
        self._adopt_v1(st, rel_dir=r1, proj_out=proj_out)

        raw_anc = _DV._StrictFileRollbackAnchor(anc, expected_host_key=HOST_KEY)
        # 1. Never-used device: ledger file absent -> healthy (NOT missing loss); `--repair-consumed-ledger` refused!
        self.assertFalse(raw_anc.consumed_nonces_path.exists())
        self.assertEqual(raw_anc.read_consumed_nonces(), [])
        t2 = NOW + datetime.timedelta(minutes=5)
        with self.assertRaises(_DV.DeviceValidateError) as cm_hlth:
            _DV.issue_recovery_nonce_for_device(st, repair_consumed_ledger=True, allow_same_fs_anchor=True, now=t2)
        self.assertEqual(cm_hlth.exception.code, "consumed_ledger_healthy")

        # 2. Complete TWO recoveries so the independent ledger is durably established with multiple entries!
        store_dir = st / "approval" / "replay-store"
        rec_nonces: list[str] = []
        for idx in range(2):
            w_gen = raw_anc.read_witness()["store_generation"]
            (store_dir / f"replay-store.v{w_gen}.json").unlink()
            ti = NOW + datetime.timedelta(minutes=10 + idx * 5)
            chi = _DV.issue_recovery_nonce_for_device(st, allow_same_fs_anchor=True, now=ti)
            reci = _sign_approval_record(
                self.owner_seed,
                {
                    "schema_version": 9,
                    "record_kind": "per-change",
                    "host": HOST_KEY,
                    "signer": self.owner_key,
                    "sig_alg": "ed25519",
                    "approval_seq": 1,
                    "verdict": "accept",
                    "ceremony_class": "baseline",
                    "nonce": chi["nonce"],
                    "proposed_sha256": chi["baseline_sha256"],
                    "briefing_sha256": chi["recovery_action_sha256"],
                },
            )
            res = _DV.recover_approval_store(st, record_bytes=reci, recovery_epoch=chi["recovery_epoch"], allow_same_fs_anchor=True, now=ti)
            self.assertEqual(res["status"], "recovered")
            rec_nonces.append(chi["nonce"])
        self.assertTrue(raw_anc.read_witness().get("consumed_ledger_established"))
        self.assertTrue(raw_anc.consumed_nonces_path.exists())

        # 3. Delete the established ledger file! Ordinary mutation & ordinary recover-nonce MUST fail with `consumed_ledger_missing`
        #    and MUST NOT silently recreate `<anchor>.consumed-nonces`!
        raw_anc.consumed_nonces_path.unlink()
        t4 = NOW + datetime.timedelta(minutes=25)
        g2 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v2"], owner_key=self.owner_key)
        r2 = _cut_release(self.td / "r14_m1_r2", kr=self.kr, release_version=2, policy_tar_bytes=self.pt, goal_bytes=g2, now=t4)
        with self.assertRaises(_DV.DeviceValidateError) as cm_prop:
            _DV.propose_release(st, release_source=r2, allow_same_fs_anchor=True, now=t4)
        self.assertEqual(cm_prop.exception.code, "consumed_ledger_missing")
        self.assertFalse(raw_anc.consumed_nonces_path.exists())

        with self.assertRaises(_DV.DeviceValidateError) as cm_rn:
            _DV.issue_recovery_nonce_for_device(st, allow_same_fs_anchor=True, now=t4)
        self.assertEqual(cm_rn.exception.code, "consumed_ledger_missing")

        # 4. Authenticated `--repair-consumed-ledger` routes missing established ledger cleanly through owner recovery!
        ch_rep = _DV.issue_recovery_nonce_for_device(st, repair_consumed_ledger=True, allow_same_fs_anchor=True, now=t4)
        self.assertEqual(ch_rep["target_ledger_sha256"], "missing")
        rec_rep = _sign_approval_record(
            self.owner_seed,
            {
                "schema_version": 9,
                "record_kind": "per-change",
                "host": HOST_KEY,
                "signer": self.owner_key,
                "sig_alg": "ed25519",
                "approval_seq": 1,
                "verdict": "accept",
                "ceremony_class": "baseline",
                "nonce": ch_rep["nonce"],
                "proposed_sha256": ch_rep["baseline_sha256"],
                "briefing_sha256": ch_rep["recovery_action_sha256"],
            },
        )
        ok_rep = _DV.recover_approval_store(
            st,
            record_bytes=rec_rep,
            recovery_epoch=ch_rep["recovery_epoch"],
            repair_consumed_ledger=True,
            allow_same_fs_anchor=True,
            now=t4,
        )
        self.assertEqual(ok_rep["status"], "recovered")
        self.assertTrue(raw_anc.consumed_nonces_path.exists())
        for n in [*rec_nonces, ch_rep["nonce"]]:
            self.assertIn(n, raw_anc.read_consumed_nonces())

    def test_r14_m2_historical_store_version_with_unsafe_mode_refuses_repair_and_preserves_nonce_after_chmod(self) -> None:
        st, anc = self._init_consented_device("state_r14_m2")
        proj_out = self.td / "r14_m2_proj.json"
        g1 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v1"], owner_key=self.owner_key)
        r1 = _cut_release(self.td / "r14_m2_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)
        self._adopt_v1(st, rel_dir=r1, proj_out=proj_out)

        def _tree_snapshot(root: Path) -> dict[str, tuple[str, int, bytes | str | None]]:
            snap: dict[str, tuple[str, int, bytes | str | None]] = {}
            for dirpath, dirnames, filenames in os.walk(os.fspath(root)):
                dirnames.sort()
                filenames.sort()
                dp = Path(dirpath)
                rel_d = os.path.relpath(os.fspath(dp), os.fspath(root))
                st_d = os.lstat(os.fspath(dp))
                snap[rel_d] = ("dir", stat.S_IMODE(st_d.st_mode), None)
                for name in filenames:
                    fp = dp / name
                    rel_f = os.path.relpath(os.fspath(fp), os.fspath(root))
                    st_f = os.lstat(os.fspath(fp))
                    if stat.S_ISLNK(st_f.st_mode):
                        snap[rel_f] = ("lnk", stat.S_IMODE(st_f.st_mode), os.readlink(os.fspath(fp)))
                    else:
                        snap[rel_f] = ("file", stat.S_IMODE(st_f.st_mode), fp.read_bytes())
            return snap

        raw_anc = _DV._StrictFileRollbackAnchor(anc, expected_host_key=HOST_KEY)
        store_dir = st / "approval" / "replay-store"
        w_gen = raw_anc.read_witness()["store_generation"]
        (store_dir / f"replay-store.v{w_gen}.json").unlink()
        old_only_nonce = f"{74001:064x}"
        old_vf = store_dir / "replay-store.v0.json"
        old_vf.write_bytes(_AE.jcs_dumps(_AE._fresh_store_state(HOST_KEY, store_generation=0, consumed_recovery_nonces=[old_only_nonce])))
        os.chmod(os.fspath(old_vf), 0o644)

        raw_anc.consumed_nonces_path.write_bytes(b"{corrupt-r14-m2-ledger")
        os.chmod(os.fspath(raw_anc.consumed_nonces_path), 0o600)
        t2 = NOW + datetime.timedelta(minutes=5)
        ch = _DV.issue_recovery_nonce_for_device(st, repair_consumed_ledger=True, allow_same_fs_anchor=True, now=t2)
        rec = _sign_approval_record(
            self.owner_seed,
            {
                "schema_version": 9,
                "record_kind": "per-change",
                "host": HOST_KEY,
                "signer": self.owner_key,
                "sig_alg": "ed25519",
                "approval_seq": 1,
                "verdict": "accept",
                "ceremony_class": "baseline",
                "nonce": ch["nonce"],
                "proposed_sha256": ch["baseline_sha256"],
                "briefing_sha256": ch["recovery_action_sha256"],
            },
        )
        state_before = _tree_snapshot(st)
        anc_before = _tree_snapshot(anc.parent)
        with self.assertRaises(_DV.DeviceValidateError) as cm_mode:
            _DV.recover_approval_store(
                st,
                record_bytes=rec,
                recovery_epoch=ch["recovery_epoch"],
                repair_consumed_ledger=True,
                allow_same_fs_anchor=True,
                now=t2,
            )
        self.assertEqual(cm_mode.exception.code, "store_metadata_unsafe")
        self.assertTrue(old_vf.exists())
        self.assertEqual(_tree_snapshot(st), state_before)
        self.assertEqual(_tree_snapshot(anc.parent), anc_before)

        # Operator corrects permissions to 0o600 and retries the EXACT SAME signed record -> succeeds & preserves nonce!
        os.chmod(os.fspath(old_vf), 0o600)
        ok = _DV.recover_approval_store(
            st,
            record_bytes=rec,
            recovery_epoch=ch["recovery_epoch"],
            repair_consumed_ledger=True,
            allow_same_fs_anchor=True,
            now=t2,
        )
        self.assertEqual(ok["status"], "recovered")
        self.assertIn(old_only_nonce, raw_anc.read_consumed_nonces())

    def test_r14_m3_ledger_parser_enforces_128_cap_and_uniqueness_preserving_overflow_bytes(self) -> None:
        st, anc = self._init_consented_device("state_r14_m3")
        proj_out = self.td / "r14_m3_proj.json"
        g1 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v1"], owner_key=self.owner_key)
        r1 = _cut_release(self.td / "r14_m3_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)
        self._adopt_v1(st, rel_dir=r1, proj_out=proj_out)

        raw_anc = _DV._StrictFileRollbackAnchor(anc, expected_host_key=HOST_KEY)
        # Mark established so ordinary `write()` inspects the ledger too.
        raw_anc._write_consumed_nonces_doc([f"{75000:064x}"])
        raw_anc.mark_consumed_ledger_established()

        # 1. 129-entry ledger: ordinary operation refuses (`consumed_ledger_capacity_exceeded`) without shortening,
        #    AND `--repair-consumed-ledger` reports capacity error preserving original bytes!
        over_129 = _AE.jcs_dumps({"host_key": HOST_KEY, "consumed_nonces": [f"{76000 + i:064x}" for i in range(129)]})
        raw_anc.consumed_nonces_path.write_bytes(over_129)
        os.chmod(os.fspath(raw_anc.consumed_nonces_path), 0o600)

        t2 = NOW + datetime.timedelta(minutes=5)
        g2 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v2"], owner_key=self.owner_key)
        r2 = _cut_release(self.td / "r14_m3_r2", kr=self.kr, release_version=2, policy_tar_bytes=self.pt, goal_bytes=g2, now=t2)
        with self.assertRaises(_DV.DeviceValidateError) as cm_ord:
            _DV.propose_release(st, release_source=r2, allow_same_fs_anchor=True, now=t2)
        self.assertEqual(cm_ord.exception.code, "consumed_ledger_capacity_exceeded")
        self.assertEqual(raw_anc.consumed_nonces_path.read_bytes(), over_129)

        with self.assertRaises(_DV.DeviceValidateError) as cm_rep:
            _DV.issue_recovery_nonce_for_device(st, repair_consumed_ledger=True, allow_same_fs_anchor=True, now=t2)
        self.assertEqual(cm_rep.exception.code, "consumed_ledger_capacity_exceeded")
        self.assertEqual(raw_anc.consumed_nonces_path.read_bytes(), over_129)

        # 2. Duplicate-only corrupt ledger: rejected as `consumed_ledger_corrupt` (NOT healthy!), routable to repair,
        #    AND signed repair delivery preserves valid ledger-only entries (deduplicated) in active replay protection (R15 M2)!
        n_dup_led_only = f"{77000:064x}"
        n_dup_repeated = f"{77001:064x}"
        dup_raw = _AE.jcs_dumps({"host_key": HOST_KEY, "consumed_nonces": [n_dup_led_only, n_dup_repeated, n_dup_repeated]})
        raw_anc.consumed_nonces_path.write_bytes(dup_raw)
        os.chmod(os.fspath(raw_anc.consumed_nonces_path), 0o600)
        with self.assertRaises(_DV.DeviceValidateError) as cm_dup:
            _DV.propose_release(st, release_source=r2, allow_same_fs_anchor=True, now=t2)
        self.assertEqual(cm_dup.exception.code, "consumed_ledger_corrupt")
        ch_dup = _DV.issue_recovery_nonce_for_device(st, repair_consumed_ledger=True, allow_same_fs_anchor=True, now=t2)
        self.assertEqual(ch_dup["status"], "issued")
        rec_dup = _sign_approval_record(
            self.owner_seed,
            {
                "schema_version": 9,
                "record_kind": "per-change",
                "host": HOST_KEY,
                "signer": self.owner_key,
                "sig_alg": "ed25519",
                "approval_seq": 1,
                "verdict": "accept",
                "ceremony_class": "baseline",
                "nonce": ch_dup["nonce"],
                "proposed_sha256": ch_dup["baseline_sha256"],
                "briefing_sha256": ch_dup["recovery_action_sha256"],
            },
        )
        ok_dup = _DV.recover_approval_store(
            st,
            record_bytes=rec_dup,
            recovery_epoch=ch_dup["recovery_epoch"],
            repair_consumed_ledger=True,
            allow_same_fs_anchor=True,
            now=t2,
        )
        self.assertEqual(ok_dup["status"], "recovered")
        repaired_nonces = raw_anc.read_consumed_nonces()
        self.assertIn(n_dup_led_only, repaired_nonces)
        self.assertIn(n_dup_repeated, repaired_nonces)
        self.assertIn(ch_dup["nonce"], repaired_nonces)
        self.assertEqual(len(repaired_nonces), len(set(repaired_nonces)))

        # 3. Foreign host in 129-entry file still refuses with `anchor_host_mismatch`!
        foreign_129 = _AE.jcs_dumps(
            {"host_key": "ed25519:" + "9" * 64, "consumed_nonces": [f"{78000 + i:064x}" for i in range(129)]}
        )
        raw_anc.consumed_nonces_path.write_bytes(foreign_129)
        os.chmod(os.fspath(raw_anc.consumed_nonces_path), 0o600)
        with self.assertRaises(_DV.DeviceValidateError) as cm_fh:
            _DV.issue_recovery_nonce_for_device(st, repair_consumed_ledger=True, allow_same_fs_anchor=True, now=t2)
        self.assertEqual(cm_fh.exception.code, "anchor_host_mismatch")

    def test_r15_h1_completed_missing_ledger_repair_cannot_authorize_second_repair_while_interrupted_one_completes(self) -> None:
        st, anc = self._init_consented_device("state_r15_h1")
        proj_out = self.td / "r15_h1_proj.json"
        g1 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v1"], owner_key=self.owner_key)
        r1 = _cut_release(self.td / "r15_h1_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)
        self._adopt_v1(st, rel_dir=r1, proj_out=proj_out)

        raw_anc = _DV._StrictFileRollbackAnchor(anc, expected_host_key=HOST_KEY)
        raw_anc._write_consumed_nonces_doc([f"{81000:064x}"])
        raw_anc.mark_consumed_ledger_established()

        # Lose the established ledger and issue an authenticated missing-ledger repair!
        raw_anc.consumed_nonces_path.unlink()
        t2 = NOW + datetime.timedelta(minutes=5)
        ch = _DV.issue_recovery_nonce_for_device(st, repair_consumed_ledger=True, allow_same_fs_anchor=True, now=t2)
        self.assertEqual(ch["target_ledger_sha256"], "missing")
        rec = _sign_approval_record(
            self.owner_seed,
            {
                "schema_version": 9,
                "record_kind": "per-change",
                "host": HOST_KEY,
                "signer": self.owner_key,
                "sig_alg": "ed25519",
                "approval_seq": 1,
                "verdict": "accept",
                "ceremony_class": "baseline",
                "nonce": ch["nonce"],
                "proposed_sha256": ch["baseline_sha256"],
                "briefing_sha256": ch["recovery_action_sha256"],
            },
        )

        # 1. Cut between witness write and ledger write: receipt is pending (`ledger_finalized == False`)!
        with self.assertRaises(RuntimeError):
            _DV.recover_approval_store(
                st,
                record_bytes=rec,
                recovery_epoch=ch["recovery_epoch"],
                repair_consumed_ledger=True,
                allow_same_fs_anchor=True,
                now=t2,
                between_witness_and_ledger_hook=lambda: (_ for _ in ()).throw(RuntimeError("cut before repair ledger")),
            )
        self.assertFalse(raw_anc.consumed_nonces_path.exists())
        self.assertFalse(raw_anc.read_witness()["last_consumed_recovery"]["ledger_finalized"])

        # Redelivering the SAME receipt completes the pending repair and marks it finalized!
        done = _DV.recover_approval_store(
            st,
            record_bytes=rec,
            recovery_epoch=ch["recovery_epoch"],
            repair_consumed_ledger=True,
            allow_same_fs_anchor=True,
            now=t2,
        )
        self.assertEqual(done["status"], "already_recovered")
        self.assertTrue(raw_anc.consumed_nonces_path.exists())
        self.assertTrue(raw_anc.read_witness()["last_consumed_recovery"]["ledger_finalized"])

        # 2. Now lose the ledger a SECOND time AFTER finalization!
        #    Redelivering the SAME completed `rec` MUST REFUSE (`consumed_ledger_missing`) and MUST NOT recreate the ledger!
        raw_anc.consumed_nonces_path.unlink()
        with self.assertRaises(_DV.DeviceValidateError) as cm_replay:
            _DV.recover_approval_store(
                st,
                record_bytes=rec,
                recovery_epoch=ch["recovery_epoch"],
                repair_consumed_ledger=True,
                allow_same_fs_anchor=True,
                now=t2,
            )
        self.assertEqual(cm_replay.exception.code, "consumed_ledger_missing")
        self.assertFalse(raw_anc.consumed_nonces_path.exists())

        # Fresh owner-signed challenge is required and succeeds cleanly!
        t3 = NOW + datetime.timedelta(minutes=10)
        ch2 = _DV.issue_recovery_nonce_for_device(st, repair_consumed_ledger=True, allow_same_fs_anchor=True, now=t3)
        rec2 = _sign_approval_record(
            self.owner_seed,
            {
                "schema_version": 9,
                "record_kind": "per-change",
                "host": HOST_KEY,
                "signer": self.owner_key,
                "sig_alg": "ed25519",
                "approval_seq": 1,
                "verdict": "accept",
                "ceremony_class": "baseline",
                "nonce": ch2["nonce"],
                "proposed_sha256": ch2["baseline_sha256"],
                "briefing_sha256": ch2["recovery_action_sha256"],
            },
        )
        ok2 = _DV.recover_approval_store(
            st,
            record_bytes=rec2,
            recovery_epoch=ch2["recovery_epoch"],
            repair_consumed_ledger=True,
            allow_same_fs_anchor=True,
            now=t3,
        )
        self.assertEqual(ok2["status"], "recovered")
        self.assertTrue(raw_anc.consumed_nonces_path.exists())

    def test_r15_m1_upgraded_r13_witness_validates_present_ledger_and_blocks_missing_ledger(self) -> None:
        g1 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v1"], owner_key=self.owner_key)
        r1 = _cut_release(self.td / "r15_m1_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)
        t2 = NOW + datetime.timedelta(minutes=5)
        g2 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v2"], owner_key=self.owner_key)
        r2 = _cut_release(self.td / "r15_m1_r2", kr=self.kr, release_version=2, policy_tar_bytes=self.pt, goal_bytes=g2, now=t2)

        def _make_r13_upgraded_device(name: str, *, keep_ledger: bool) -> tuple[Path, Path, _DV._StrictFileRollbackAnchor, str]:
            st, anc = self._init_consented_device(name)
            proj_out = self.td / f"{name}_proj.json"
            self._adopt_v1(st, rel_dir=r1, proj_out=proj_out)
            raw_anc = _DV._StrictFileRollbackAnchor(anc, expected_host_key=HOST_KEY)
            older_ledger_nonce = f"{82001:064x}"
            latest_rec_nonce = f"{82002:064x}"
            w = raw_anc.read_witness()
            # Synthesize authentic R13 witness: completed recovery receipt, NO `consumed_ledger_established` or `ledger_finalized`!
            w.pop("consumed_ledger_established", None)
            w["recovery_epoch"] = 3
            w["last_consumed_recovery_nonce"] = latest_rec_nonce
            w["last_consumed_recovery"] = {
                "nonce": latest_rec_nonce,
                "epoch": 2,
                "reestablish": False,
                "baseline_sha256": w["pinned_baseline_sha256"],
                "hwm_sha256": _AE.canonical_sha256(w["pinned_hwm"]),
                "recovery_owners_sha256": _AE.canonical_sha256([self.owner_key]),
                "recovery_action_sha256": "sha256:" + "b" * 64,
                "signer": self.owner_key,
            }
            anc.write_bytes(_AE.jcs_dumps(w))
            os.chmod(os.fspath(anc), 0o600)
            if keep_ledger:
                raw_anc._write_consumed_nonces_doc([older_ledger_nonce, latest_rec_nonce])
            elif raw_anc.consumed_nonces_path.exists():
                raw_anc.consumed_nonces_path.unlink()
            return st, anc, raw_anc, older_ledger_nonce

        # Case A: Upgraded R13 witness with PRESENT ledger -> validates ledger, preserves older entry, & marks established!
        st_a, _anc_a, raw_a, old_a = _make_r13_upgraded_device("state_r15_m1_present", keep_ledger=True)
        p_a = _DV.propose_release(st_a, release_source=r2, allow_same_fs_anchor=True, now=t2)
        self.assertEqual(p_a["status"], "proposed")
        self.assertIn(old_a, raw_a.read_consumed_nonces())
        self.assertTrue(raw_a.read_witness().get("consumed_ledger_established"))

        # Case B: Upgraded R13 witness with MISSING ledger -> ordinary mutation MUST refuse (`consumed_ledger_missing`)
        #         without recreating ledger, and explicit `--repair-consumed-ledger` routes through owner recovery!
        st_b, _anc_b, raw_b, _old_b = _make_r13_upgraded_device("state_r15_m1_missing", keep_ledger=False)
        with self.assertRaises(_DV.DeviceValidateError) as cm_miss:
            _DV.propose_release(st_b, release_source=r2, allow_same_fs_anchor=True, now=t2)
        self.assertEqual(cm_miss.exception.code, "consumed_ledger_missing")
        self.assertFalse(raw_b.consumed_nonces_path.exists())

        ch_b = _DV.issue_recovery_nonce_for_device(st_b, repair_consumed_ledger=True, allow_same_fs_anchor=True, now=t2)
        self.assertEqual(ch_b["target_ledger_sha256"], "missing")
        rec_b = _sign_approval_record(
            self.owner_seed,
            {
                "schema_version": 9,
                "record_kind": "per-change",
                "host": HOST_KEY,
                "signer": self.owner_key,
                "sig_alg": "ed25519",
                "approval_seq": 1,
                "verdict": "accept",
                "ceremony_class": "baseline",
                "nonce": ch_b["nonce"],
                "proposed_sha256": ch_b["baseline_sha256"],
                "briefing_sha256": ch_b["recovery_action_sha256"],
            },
        )
        ok_b = _DV.recover_approval_store(
            st_b,
            record_bytes=rec_b,
            recovery_epoch=ch_b["recovery_epoch"],
            repair_consumed_ledger=True,
            allow_same_fs_anchor=True,
            now=t2,
        )
        self.assertEqual(ok_b["status"], "recovered")
        self.assertTrue(raw_b.consumed_nonces_path.exists())
        self.assertTrue(raw_b.read_witness().get("consumed_ledger_established"))

    def test_r15_m3_grandfathered_781_unchanged_owners_admitted_while_new_sets_use_strict_budget(self) -> None:
        st, anc = self._init_consented_device("state_r15_m3")
        proj_out = self.td / "r15_m3_proj.json"
        g1 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v1"], owner_key=self.owner_key)
        r1 = _cut_release(self.td / "r15_m3_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)
        self._adopt_v1(st, rel_dir=r1, proj_out=proj_out)

        cfg = _DV._load_device_config(st)
        raw_anc = _DV._StrictFileRollbackAnchor(anc, expected_host_key=HOST_KEY)
        owners_781 = sorted([self.owner_key, *[f"ed25519:{85000 + i:064x}" for i in range(1, 781)]])
        self.assertEqual(len(owners_781), 781)

        # 1. As a NEW owner set (`existing_witness=None`), 781 keys MUST be rejected under the strict 64+64 budget!
        with self.assertRaises(_DV.DeviceValidateError) as cm_new:
            _DV._validate_anchor_witness_size_budget(cfg, owners=owners_781, anchor=raw_anc)
        self.assertEqual(cm_new.exception.code, "anchor_size_cap_exceeded")

        # 2. As an EXISTING unchanged 781-key device (admitted under R10-R13), both the grandfathered budget check
        #    AND an actual recovery whose serialized witness fits <= 65,536 bytes MUST succeed!
        w_doc = raw_anc.read_witness()
        w_doc["pinned_owners"] = owners_781
        anc.write_bytes(_AE.jcs_dumps(w_doc))
        os.chmod(os.fspath(anc), 0o600)
        _DV._validate_anchor_witness_size_budget(cfg, owners=owners_781, anchor=raw_anc, existing_witness=w_doc)

        store_dir = st / "approval" / "replay-store"
        (store_dir / f"replay-store.v{w_doc['store_generation']}.json").unlink()
        t2 = NOW + datetime.timedelta(minutes=5)
        ch = _DV.issue_recovery_nonce_for_device(st, allow_same_fs_anchor=True, now=t2)
        rec = _sign_approval_record(
            self.owner_seed,
            {
                "schema_version": 9,
                "record_kind": "per-change",
                "host": HOST_KEY,
                "signer": self.owner_key,
                "sig_alg": "ed25519",
                "approval_seq": 1,
                "verdict": "accept",
                "ceremony_class": "baseline",
                "nonce": ch["nonce"],
                "proposed_sha256": ch["baseline_sha256"],
                "briefing_sha256": ch["recovery_action_sha256"],
            },
        )
        ok = _DV.recover_approval_store(st, record_bytes=rec, recovery_epoch=ch["recovery_epoch"], allow_same_fs_anchor=True, now=t2)
        self.assertEqual(ok["status"], "recovered")
        self.assertEqual(len(raw_anc.read_witness()["pinned_owners"]), 781)

    def test_r16_h1_legacy_r14_receipts_block_missing_ledger_replay_and_unfinalized_ordinary_mutation(self) -> None:
        g1 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v1"], owner_key=self.owner_key)
        r1 = _cut_release(self.td / "r16_h1_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)
        t2 = NOW + datetime.timedelta(minutes=5)
        g2 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v2"], owner_key=self.owner_key)
        r2 = _cut_release(self.td / "r16_h1_r2", kr=self.kr, release_version=2, policy_tar_bytes=self.pt, goal_bytes=g2, now=t2)

        # Subcase A: Completed R14 missing-ledger repair (no `ledger_finalized` key) followed by second loss -> MUST refuse!
        st_a, anc_a = self._init_consented_device("state_r16_h1_a")
        self._adopt_v1(st_a, rel_dir=r1, proj_out=self.td / "r16_h1_a_proj.json")
        raw_a = _DV._StrictFileRollbackAnchor(anc_a, expected_host_key=HOST_KEY)
        raw_a._write_consumed_nonces_doc([f"{91000:064x}"])
        raw_a.mark_consumed_ledger_established()
        raw_a.consumed_nonces_path.unlink()
        ch_a = _DV.issue_recovery_nonce_for_device(st_a, repair_consumed_ledger=True, allow_same_fs_anchor=True, now=t2)
        rec_a = _sign_approval_record(
            self.owner_seed,
            {
                "schema_version": 9,
                "record_kind": "per-change",
                "host": HOST_KEY,
                "signer": self.owner_key,
                "sig_alg": "ed25519",
                "approval_seq": 1,
                "verdict": "accept",
                "ceremony_class": "baseline",
                "nonce": ch_a["nonce"],
                "proposed_sha256": ch_a["baseline_sha256"],
                "briefing_sha256": ch_a["recovery_action_sha256"],
            },
        )
        ok_a = _DV.recover_approval_store(st_a, record_bytes=rec_a, recovery_epoch=ch_a["recovery_epoch"], repair_consumed_ledger=True, allow_same_fs_anchor=True, now=t2)
        self.assertEqual(ok_a["status"], "recovered")
        # Rewrite receipt to exact R14 shape (no `ledger_finalized` or `committed_ledger_sha256`), then lose ledger again!
        w_a = raw_a.read_witness()
        w_a["last_consumed_recovery"].pop("ledger_finalized", None)
        w_a["last_consumed_recovery"].pop("committed_ledger_sha256", None)
        anc_a.write_bytes(_AE.jcs_dumps(w_a))
        os.chmod(os.fspath(anc_a), 0o600)
        raw_a.consumed_nonces_path.unlink()
        with self.assertRaises(_DV.DeviceValidateError) as cm_a:
            _DV.recover_approval_store(st_a, record_bytes=rec_a, recovery_epoch=ch_a["recovery_epoch"], repair_consumed_ledger=True, allow_same_fs_anchor=True, now=t2)
        self.assertEqual(cm_a.exception.code, "consumed_ledger_missing")
        self.assertFalse(raw_a.consumed_nonces_path.exists())

        # Subcase B: Interrupted R14 ordinary recovery (no `ledger_finalized` key, receipt nonce absent from ledger)
        # followed by an R16 ordinary mutation (`propose_release`) -> MUST refuse until recovery redelivery finalizes!
        st_b, anc_b = self._init_consented_device("state_r16_h1_b")
        self._adopt_v1(st_b, rel_dir=r1, proj_out=self.td / "r16_h1_b_proj.json")
        raw_b = _DV._StrictFileRollbackAnchor(anc_b, expected_host_key=HOST_KEY)
        n_led_b = f"{91101:064x}"
        n_sto_b = f"{91102:064x}"
        raw_b._write_consumed_nonces_doc([n_led_b])
        raw_b.mark_consumed_ledger_established()
        w_gen_b = raw_b.read_witness()["store_generation"]
        sdir_b = st_b / "approval" / "replay-store"
        (sdir_b / f"replay-store.v{w_gen_b}.json").unlink()
        old_vf_b = sdir_b / "replay-store.v0.json"
        old_vf_b.write_bytes(_AE.jcs_dumps(_AE._fresh_store_state(HOST_KEY, store_generation=0, consumed_recovery_nonces=[n_sto_b])))
        os.chmod(os.fspath(old_vf_b), 0o600)
        ch_b = _DV.issue_recovery_nonce_for_device(st_b, allow_same_fs_anchor=True, now=t2)
        rec_b = _sign_approval_record(
            self.owner_seed,
            {
                "schema_version": 9,
                "record_kind": "per-change",
                "host": HOST_KEY,
                "signer": self.owner_key,
                "sig_alg": "ed25519",
                "approval_seq": 1,
                "verdict": "accept",
                "ceremony_class": "baseline",
                "nonce": ch_b["nonce"],
                "proposed_sha256": ch_b["baseline_sha256"],
                "briefing_sha256": ch_b["recovery_action_sha256"],
            },
        )
        with self.assertRaises(RuntimeError):
            _DV.recover_approval_store(
                st_b,
                record_bytes=rec_b,
                recovery_epoch=ch_b["recovery_epoch"],
                allow_same_fs_anchor=True,
                now=t2,
                between_witness_and_ledger_hook=lambda: (_ for _ in ()).throw(RuntimeError("cut before ledger")),
            )
        # Strip R15/R16/R17 fields and sidecar to synthesize an authentic interrupted R14 ordinary recovery witness!
        w_b = raw_b.read_witness()
        w_b["last_consumed_recovery"].pop("ledger_finalized", None)
        w_b["last_consumed_recovery"].pop("committed_ledger_sha256", None)
        anc_b.write_bytes(_AE.jcs_dumps(w_b))
        os.chmod(os.fspath(anc_b), 0o600)
        if raw_b.pending_ledger_path.exists():
            raw_b.pending_ledger_path.unlink()
        w_b_raw = anc_b.read_bytes()

        with self.assertRaises(_DV.DeviceValidateError) as cm_b_prop:
            _DV.propose_release(st_b, release_source=r2, allow_same_fs_anchor=True, now=t2)
        self.assertEqual(cm_b_prop.exception.code, "recovery_ledger_finalize_failed")
        self.assertEqual(anc_b.read_bytes(), w_b_raw)

        # Redelivery finalizes `n_sto_b`, `n_led_b`, and `ch_b["nonce"]`, then `propose_release` succeeds!
        ok_b = _DV.recover_approval_store(st_b, record_bytes=rec_b, recovery_epoch=ch_b["recovery_epoch"], allow_same_fs_anchor=True, now=t2)
        self.assertEqual(ok_b["status"], "already_recovered")
        self.assertEqual(raw_b.read_consumed_nonces(), [n_sto_b, n_led_b, ch_b["nonce"]])
        p_b = _DV.propose_release(st_b, release_source=r2, allow_same_fs_anchor=True, now=t2)
        self.assertEqual(p_b["status"], "proposed")

        # Subcase C (R17 H2): Intermediate R14 mutation copied ONLY `last_consumed_recovery_nonce` to the ledger
        # while store-only `n_sto_c` remained ONLY in the witness-verified store! Upgrading to R17 and running
        # `propose_release` MUST migrate `n_sto_c` from the verified store, record `ledger_finalized=True`,
        # and survive a subsequent state-volume loss!
        st_c, anc_c = self._init_consented_device("state_r17_h2_c")
        self._adopt_v1(st_c, rel_dir=r1, proj_out=self.td / "r17_h2_c_proj.json")
        raw_c = _DV._StrictFileRollbackAnchor(anc_c, expected_host_key=HOST_KEY)
        n_led_c = f"{91201:064x}"
        n_sto_c = f"{91202:064x}"
        raw_c._write_consumed_nonces_doc([n_led_c])
        raw_c.mark_consumed_ledger_established()
        sdir_c = st_c / "approval" / "replay-store"
        (sdir_c / f"replay-store.v{raw_c.read_witness()['store_generation']}.json").unlink()
        old_vf_c = sdir_c / "replay-store.v0.json"
        old_vf_c.write_bytes(_AE.jcs_dumps(_AE._fresh_store_state(HOST_KEY, store_generation=0, consumed_recovery_nonces=[n_sto_c])))
        os.chmod(os.fspath(old_vf_c), 0o600)
        ch_c = _DV.issue_recovery_nonce_for_device(st_c, allow_same_fs_anchor=True, now=t2)
        rec_c = _sign_approval_record(
            self.owner_seed,
            {
                "schema_version": 9,
                "record_kind": "per-change",
                "host": HOST_KEY,
                "signer": self.owner_key,
                "sig_alg": "ed25519",
                "approval_seq": 1,
                "verdict": "accept",
                "ceremony_class": "baseline",
                "nonce": ch_c["nonce"],
                "proposed_sha256": ch_c["baseline_sha256"],
                "briefing_sha256": ch_c["recovery_action_sha256"],
            },
        )
        with self.assertRaises(RuntimeError):
            _DV.recover_approval_store(
                st_c,
                record_bytes=rec_c,
                recovery_epoch=ch_c["recovery_epoch"],
                allow_same_fs_anchor=True,
                now=t2,
                between_witness_and_ledger_hook=lambda: (_ for _ in ()).throw(RuntimeError("cut before ledger")),
            )
        # Synthesize the exact post-intermediate-R14-mutation state: untagged legacy receipt, ledger has ONLY
        # `[n_led_c, ch_c["nonce"]]` (missing `n_sto_c`!), while witness-verified store retains `[n_sto_c, n_led_c]`.
        w_c = raw_c.read_witness()
        w_c["last_consumed_recovery"].pop("ledger_finalized", None)
        w_c["last_consumed_recovery"].pop("committed_ledger_sha256", None)
        w_c["consumed_ledger_established"] = True
        anc_c.write_bytes(_AE.jcs_dumps(w_c))
        os.chmod(os.fspath(anc_c), 0o600)
        if raw_c.pending_ledger_path.exists():
            raw_c.pending_ledger_path.unlink()
        raw_c._write_consumed_nonces_doc([n_led_c, ch_c["nonce"]])
        self.assertNotIn(n_sto_c, raw_c.read_consumed_nonces())

        p_c = _DV.propose_release(st_c, release_source=r2, allow_same_fs_anchor=True, now=t2)
        self.assertEqual(p_c["status"], "proposed")
        self.assertIn(n_sto_c, raw_c.read_consumed_nonces())
        self.assertIn(ch_c["nonce"], raw_c.read_consumed_nonces())
        self.assertTrue(raw_c.read_witness()["last_consumed_recovery"]["ledger_finalized"])

        # Subsequent state-volume loss retains `n_sto_c` in the independent ledger and recovers cleanly!
        shutil.rmtree(st_c / "approval")
        t3_c = NOW + datetime.timedelta(minutes=10)
        ch_c2 = _DV.issue_recovery_nonce_for_device(st_c, allow_same_fs_anchor=True, now=t3_c)
        rec_c2 = _sign_approval_record(
            self.owner_seed,
            {
                "schema_version": 9,
                "record_kind": "per-change",
                "host": HOST_KEY,
                "signer": self.owner_key,
                "sig_alg": "ed25519",
                "approval_seq": 1,
                "verdict": "accept",
                "ceremony_class": "baseline",
                "nonce": ch_c2["nonce"],
                "proposed_sha256": ch_c2["baseline_sha256"],
                "briefing_sha256": ch_c2["recovery_action_sha256"],
            },
        )
        ok_c2 = _DV.recover_approval_store(st_c, record_bytes=rec_c2, recovery_epoch=ch_c2["recovery_epoch"], allow_same_fs_anchor=True, now=t3_c)
        self.assertEqual(ok_c2["status"], "recovered")
        self.assertIn(n_sto_c, raw_c.read_consumed_nonces())

        # Subcase D (R17 H2): Same intermediate R14 mutation state, but store is ALREADY lost before any R17
        # mutation (ambiguous store loss) -> plain `recover-nonce` MUST refuse (`consumed_ledger_incomplete`),
        # and explicit `--repair-consumed-ledger` routes through owner-signed recovery!
        st_d, anc_d = self._init_consented_device("state_r17_h2_d")
        self._adopt_v1(st_d, rel_dir=r1, proj_out=self.td / "r17_h2_d_proj.json")
        raw_d = _DV._StrictFileRollbackAnchor(anc_d, expected_host_key=HOST_KEY)
        n_led_d = f"{91301:064x}"
        n_sto_d = f"{91302:064x}"
        raw_d._write_consumed_nonces_doc([n_led_d])
        raw_d.mark_consumed_ledger_established()
        sdir_d = st_d / "approval" / "replay-store"
        (sdir_d / f"replay-store.v{raw_d.read_witness()['store_generation']}.json").unlink()
        old_vf_d = sdir_d / "replay-store.v0.json"
        old_vf_d.write_bytes(_AE.jcs_dumps(_AE._fresh_store_state(HOST_KEY, store_generation=0, consumed_recovery_nonces=[n_sto_d])))
        os.chmod(os.fspath(old_vf_d), 0o600)
        ch_d = _DV.issue_recovery_nonce_for_device(st_d, allow_same_fs_anchor=True, now=t2)
        rec_d = _sign_approval_record(
            self.owner_seed,
            {
                "schema_version": 9,
                "record_kind": "per-change",
                "host": HOST_KEY,
                "signer": self.owner_key,
                "sig_alg": "ed25519",
                "approval_seq": 1,
                "verdict": "accept",
                "ceremony_class": "baseline",
                "nonce": ch_d["nonce"],
                "proposed_sha256": ch_d["baseline_sha256"],
                "briefing_sha256": ch_d["recovery_action_sha256"],
            },
        )
        with self.assertRaises(RuntimeError):
            _DV.recover_approval_store(
                st_d,
                record_bytes=rec_d,
                recovery_epoch=ch_d["recovery_epoch"],
                allow_same_fs_anchor=True,
                now=t2,
                between_witness_and_ledger_hook=lambda: (_ for _ in ()).throw(RuntimeError("cut before ledger")),
            )
        w_d = raw_d.read_witness()
        w_d["last_consumed_recovery"].pop("ledger_finalized", None)
        w_d["last_consumed_recovery"].pop("committed_ledger_sha256", None)
        w_d["consumed_ledger_established"] = True
        anc_d.write_bytes(_AE.jcs_dumps(w_d))
        os.chmod(os.fspath(anc_d), 0o600)
        if raw_d.pending_ledger_path.exists():
            raw_d.pending_ledger_path.unlink()
        raw_d._write_consumed_nonces_doc([n_led_d, ch_d["nonce"]])
        shutil.rmtree(st_d / "approval")
        w_d_raw = anc_d.read_bytes()

        with self.assertRaises(_DV.DeviceValidateError) as cm_d_plain:
            _DV.issue_recovery_nonce_for_device(st_d, allow_same_fs_anchor=True, now=t3_c)
        self.assertEqual(cm_d_plain.exception.code, "consumed_ledger_incomplete")
        self.assertEqual(anc_d.read_bytes(), w_d_raw)

        ch_d2 = _DV.issue_recovery_nonce_for_device(st_d, repair_consumed_ledger=True, allow_same_fs_anchor=True, now=t3_c)
        self.assertNotIn("ledger_finalized", raw_d.read_witness()["last_consumed_recovery"])
        rec_d2 = _sign_approval_record(
            self.owner_seed,
            {
                "schema_version": 9,
                "record_kind": "per-change",
                "host": HOST_KEY,
                "signer": self.owner_key,
                "sig_alg": "ed25519",
                "approval_seq": 1,
                "verdict": "accept",
                "ceremony_class": "baseline",
                "nonce": ch_d2["nonce"],
                "proposed_sha256": ch_d2["baseline_sha256"],
                "briefing_sha256": ch_d2["recovery_action_sha256"],
            },
        )
        ok_d2 = _DV.recover_approval_store(
            st_d,
            record_bytes=rec_d2,
            recovery_epoch=ch_d2["recovery_epoch"],
            repair_consumed_ledger=True,
            allow_same_fs_anchor=True,
            now=t3_c,
        )
        self.assertEqual(ok_d2["status"], "recovered")
        self.assertEqual(raw_d.read_consumed_nonces(), [n_led_d, ch_d["nonce"], ch_d2["nonce"]])
        self.assertTrue(raw_d.read_witness()["last_consumed_recovery"]["ledger_finalized"])

    def test_r16_h2_cut_before_final_witness_write_followed_by_store_loss_recovers_cleanly(self) -> None:
        g1 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v1"], owner_key=self.owner_key)
        r1 = _cut_release(self.td / "r16_h2_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)

        # Case 1: Power cut AFTER ledger write and BEFORE final witness write (`ledger_finalized=True`), followed by store loss!
        st1, anc1 = self._init_consented_device("state_r16_h2_after_ledger")
        self._adopt_v1(st1, rel_dir=r1, proj_out=self.td / "r16_h2_1_proj.json")
        raw1 = _DV._StrictFileRollbackAnchor(anc1, expected_host_key=HOST_KEY)
        n_led = f"{92001:064x}"
        n_sto = f"{92002:064x}"
        raw1._write_consumed_nonces_doc([n_led])
        raw1.mark_consumed_ledger_established()
        sdir1 = st1 / "approval" / "replay-store"
        (sdir1 / f"replay-store.v{raw1.read_witness()['store_generation']}.json").unlink()
        old1 = sdir1 / "replay-store.v0.json"
        old1.write_bytes(_AE.jcs_dumps(_AE._fresh_store_state(HOST_KEY, store_generation=0, consumed_recovery_nonces=[n_sto])))
        os.chmod(os.fspath(old1), 0o600)

        t2 = NOW + datetime.timedelta(minutes=5)
        ch1 = _DV.issue_recovery_nonce_for_device(st1, allow_same_fs_anchor=True, now=t2)
        rec1 = _sign_approval_record(
            self.owner_seed,
            {
                "schema_version": 9,
                "record_kind": "per-change",
                "host": HOST_KEY,
                "signer": self.owner_key,
                "sig_alg": "ed25519",
                "approval_seq": 1,
                "verdict": "accept",
                "ceremony_class": "baseline",
                "nonce": ch1["nonce"],
                "proposed_sha256": ch1["baseline_sha256"],
                "briefing_sha256": ch1["recovery_action_sha256"],
            },
        )
        with self.assertRaises(RuntimeError):
            _DV.recover_approval_store(
                st1,
                record_bytes=rec1,
                recovery_epoch=ch1["recovery_epoch"],
                allow_same_fs_anchor=True,
                now=t2,
                between_ledger_and_final_witness_hook=lambda: (_ for _ in ()).throw(RuntimeError("cut right before final witness write")),
            )
        self.assertFalse(raw1.read_witness()["last_consumed_recovery"]["ledger_finalized"])
        self.assertEqual(raw1.read_consumed_nonces(), [n_sto, n_led, ch1["nonce"]])

        # Lose the recovered store generation completely! Public recovery commands MUST recover cleanly (no deadlock)!
        shutil.rmtree(st1 / "approval")
        t3 = NOW + datetime.timedelta(minutes=10)
        ch2 = _DV.issue_recovery_nonce_for_device(st1, allow_same_fs_anchor=True, now=t3)
        rec2 = _sign_approval_record(
            self.owner_seed,
            {
                "schema_version": 9,
                "record_kind": "per-change",
                "host": HOST_KEY,
                "signer": self.owner_key,
                "sig_alg": "ed25519",
                "approval_seq": 1,
                "verdict": "accept",
                "ceremony_class": "baseline",
                "nonce": ch2["nonce"],
                "proposed_sha256": ch2["baseline_sha256"],
                "briefing_sha256": ch2["recovery_action_sha256"],
            },
        )
        ok2 = _DV.recover_approval_store(st1, record_bytes=rec2, recovery_epoch=ch2["recovery_epoch"], allow_same_fs_anchor=True, now=t3)
        self.assertEqual(ok2["status"], "recovered")
        self.assertTrue(raw1.read_witness()["last_consumed_recovery"]["ledger_finalized"])
        self.assertFalse(raw1.pending_ledger_path.exists())
        self.assertEqual(raw1.read_consumed_nonces(), [n_sto, n_led, ch1["nonce"], ch2["nonce"]])

        # Case 2 (R17 H1): Power cut BEFORE ledger write WITH THE SAME store-only `n_sto`, followed by store loss!
        # Because `<anchor>.pending-ledger` was persisted on the independent volume before publishing the witness,
        # public recovery finalizes the EXACT committed `[n_sto, n_led, ch_a["nonce"]]` (preserving `n_sto`!)
        # BEFORE marking `ledger_finalized=True`!
        st2, anc2 = self._init_consented_device("state_r16_h2_before_ledger")
        self._adopt_v1(st2, rel_dir=r1, proj_out=self.td / "r16_h2_2_proj.json")
        raw2 = _DV._StrictFileRollbackAnchor(anc2, expected_host_key=HOST_KEY)
        raw2._write_consumed_nonces_doc([n_led])
        raw2.mark_consumed_ledger_established()
        sdir2 = st2 / "approval" / "replay-store"
        (sdir2 / f"replay-store.v{raw2.read_witness()['store_generation']}.json").unlink()
        old2 = sdir2 / "replay-store.v0.json"
        old2.write_bytes(_AE.jcs_dumps(_AE._fresh_store_state(HOST_KEY, store_generation=0, consumed_recovery_nonces=[n_sto])))
        os.chmod(os.fspath(old2), 0o600)
        ch_a = _DV.issue_recovery_nonce_for_device(st2, allow_same_fs_anchor=True, now=t2)
        rec_a = _sign_approval_record(
            self.owner_seed,
            {
                "schema_version": 9,
                "record_kind": "per-change",
                "host": HOST_KEY,
                "signer": self.owner_key,
                "sig_alg": "ed25519",
                "approval_seq": 1,
                "verdict": "accept",
                "ceremony_class": "baseline",
                "nonce": ch_a["nonce"],
                "proposed_sha256": ch_a["baseline_sha256"],
                "briefing_sha256": ch_a["recovery_action_sha256"],
            },
        )
        with self.assertRaises(RuntimeError):
            _DV.recover_approval_store(
                st2,
                record_bytes=rec_a,
                recovery_epoch=ch_a["recovery_epoch"],
                allow_same_fs_anchor=True,
                now=t2,
                between_witness_and_ledger_hook=lambda: (_ for _ in ()).throw(RuntimeError("cut before ledger")),
            )
        self.assertEqual(raw2.read_consumed_nonces(), [n_led])
        self.assertTrue(raw2.pending_ledger_path.exists())
        shutil.rmtree(st2 / "approval")
        ch_b = _DV.issue_recovery_nonce_for_device(st2, allow_same_fs_anchor=True, now=t3)
        self.assertEqual(raw2.read_consumed_nonces(), [n_sto, n_led, ch_a["nonce"]])
        self.assertTrue(raw2.read_witness()["last_consumed_recovery"]["ledger_finalized"])
        rec_b = _sign_approval_record(
            self.owner_seed,
            {
                "schema_version": 9,
                "record_kind": "per-change",
                "host": HOST_KEY,
                "signer": self.owner_key,
                "sig_alg": "ed25519",
                "approval_seq": 1,
                "verdict": "accept",
                "ceremony_class": "baseline",
                "nonce": ch_b["nonce"],
                "proposed_sha256": ch_b["baseline_sha256"],
                "briefing_sha256": ch_b["recovery_action_sha256"],
            },
        )
        ok_b = _DV.recover_approval_store(st2, record_bytes=rec_b, recovery_epoch=ch_b["recovery_epoch"], allow_same_fs_anchor=True, now=t3)
        self.assertEqual(ok_b["status"], "recovered")
        self.assertFalse(raw2.pending_ledger_path.exists())
        self.assertEqual(raw2.read_consumed_nonces(), [n_sto, n_led, ch_a["nonce"], ch_b["nonce"]])

        # Case 3 (R17 H1): Power cut BEFORE ledger write WITH `n_sto`, followed by loss of BOTH recovered store AND
        # `<anchor>.pending-ledger` (genuinely unrecoverable pending history!) -> plain `recover-nonce` MUST refuse
        # (`consumed_ledger_incomplete`) WITHOUT falsely marking `ledger_finalized=True`, and explicit owner-signed
        # `--repair-consumed-ledger` keeps `ledger_finalized=False` until signed execution commits!
        st3, anc3 = self._init_consented_device("state_r17_h1_unrecoverable")
        self._adopt_v1(st3, rel_dir=r1, proj_out=self.td / "r17_h1_3_proj.json")
        raw3 = _DV._StrictFileRollbackAnchor(anc3, expected_host_key=HOST_KEY)
        raw3._write_consumed_nonces_doc([n_led])
        raw3.mark_consumed_ledger_established()
        sdir3 = st3 / "approval" / "replay-store"
        (sdir3 / f"replay-store.v{raw3.read_witness()['store_generation']}.json").unlink()
        old3 = sdir3 / "replay-store.v0.json"
        old3.write_bytes(_AE.jcs_dumps(_AE._fresh_store_state(HOST_KEY, store_generation=0, consumed_recovery_nonces=[n_sto])))
        os.chmod(os.fspath(old3), 0o600)
        ch_x = _DV.issue_recovery_nonce_for_device(st3, allow_same_fs_anchor=True, now=t2)
        rec_x = _sign_approval_record(
            self.owner_seed,
            {
                "schema_version": 9,
                "record_kind": "per-change",
                "host": HOST_KEY,
                "signer": self.owner_key,
                "sig_alg": "ed25519",
                "approval_seq": 1,
                "verdict": "accept",
                "ceremony_class": "baseline",
                "nonce": ch_x["nonce"],
                "proposed_sha256": ch_x["baseline_sha256"],
                "briefing_sha256": ch_x["recovery_action_sha256"],
            },
        )
        with self.assertRaises(RuntimeError):
            _DV.recover_approval_store(
                st3,
                record_bytes=rec_x,
                recovery_epoch=ch_x["recovery_epoch"],
                allow_same_fs_anchor=True,
                now=t2,
                between_witness_and_ledger_hook=lambda: (_ for _ in ()).throw(RuntimeError("cut before ledger")),
            )
        shutil.rmtree(st3 / "approval")
        raw3.pending_ledger_path.unlink()
        w3_before = anc3.read_bytes()
        led3_before = raw3.consumed_nonces_path.read_bytes()

        with self.assertRaises(_DV.DeviceValidateError) as cm_unrec:
            _DV.issue_recovery_nonce_for_device(st3, allow_same_fs_anchor=True, now=t3)
        self.assertEqual(cm_unrec.exception.code, "consumed_ledger_incomplete")
        self.assertEqual(anc3.read_bytes(), w3_before)
        self.assertEqual(raw3.consumed_nonces_path.read_bytes(), led3_before)
        self.assertFalse(raw3.read_witness()["last_consumed_recovery"]["ledger_finalized"])

        ch_y = _DV.issue_recovery_nonce_for_device(st3, repair_consumed_ledger=True, allow_same_fs_anchor=True, now=t3)
        self.assertEqual(ch_y["target_ledger_sha256"], "sha256:" + hashlib.sha256(led3_before).hexdigest())
        self.assertFalse(raw3.read_witness()["last_consumed_recovery"]["ledger_finalized"])
        rec_y = _sign_approval_record(
            self.owner_seed,
            {
                "schema_version": 9,
                "record_kind": "per-change",
                "host": HOST_KEY,
                "signer": self.owner_key,
                "sig_alg": "ed25519",
                "approval_seq": 1,
                "verdict": "accept",
                "ceremony_class": "baseline",
                "nonce": ch_y["nonce"],
                "proposed_sha256": ch_y["baseline_sha256"],
                "briefing_sha256": ch_y["recovery_action_sha256"],
            },
        )
        ok_y = _DV.recover_approval_store(
            st3,
            record_bytes=rec_y,
            recovery_epoch=ch_y["recovery_epoch"],
            repair_consumed_ledger=True,
            allow_same_fs_anchor=True,
            now=t3,
        )
        self.assertEqual(ok_y["status"], "recovered")
        self.assertTrue(raw3.read_witness()["last_consumed_recovery"]["ledger_finalized"])
        self.assertEqual(raw3.read_consumed_nonces(), [n_led, ch_x["nonce"], ch_y["nonce"]])

    def test_r16_m1_finalization_refuses_disappearing_or_changed_witness_and_preserves_sidecars(self) -> None:
        st, anc = self._init_consented_device("state_r16_m1")
        g1 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v1"], owner_key=self.owner_key)
        r1 = _cut_release(self.td / "r16_m1_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)
        self._adopt_v1(st, rel_dir=r1, proj_out=self.td / "r16_m1_proj.json")

        raw_anc = _DV._StrictFileRollbackAnchor(anc, expected_host_key=HOST_KEY)
        anc.unlink()
        shutil.rmtree(st / "approval")
        t2 = NOW + datetime.timedelta(minutes=5)
        ch = _DV.issue_recovery_nonce_for_device(st, reestablish_anchor=True, recovery_owner_keys=[self.owner_key], allow_same_fs_anchor=True, now=t2)
        rec = _sign_approval_record(
            self.owner_seed,
            {
                "schema_version": 9,
                "record_kind": "per-change",
                "host": HOST_KEY,
                "signer": self.owner_key,
                "sig_alg": "ed25519",
                "approval_seq": 1,
                "verdict": "accept",
                "ceremony_class": "baseline",
                "nonce": ch["nonce"],
                "proposed_sha256": ch["baseline_sha256"],
                "briefing_sha256": ch["recovery_action_sha256"],
            },
        )
        with self.assertRaises(RuntimeError):
            _DV.recover_approval_store(
                st,
                record_bytes=rec,
                recovery_epoch=ch["recovery_epoch"],
                reestablish_anchor=True,
                recovery_owner_keys=[self.owner_key],
                allow_same_fs_anchor=True,
                now=t2,
                between_witness_and_ledger_hook=lambda: (_ for _ in ()).throw(RuntimeError("cut before ledger")),
            )
        self.assertTrue(raw_anc.reestablish_challenge_path.exists())
        self.assertTrue(raw_anc.reestablish_tx_path.exists())

        # Subcase A: Witness disappears right before `mark_consumed_ledger_established` reads it -> refuses & preserves sidecars!
        orig_mark = _DV._StrictFileRollbackAnchor.mark_consumed_ledger_established
        orig_rw = _DV._StrictFileRollbackAnchor.read_witness

        def _mark_with_missing_witness(self_a, **kwargs):
            def _none_rw(_self):
                return None
            _DV._StrictFileRollbackAnchor.read_witness = _none_rw
            try:
                return orig_mark(self_a, **kwargs)
            finally:
                _DV._StrictFileRollbackAnchor.read_witness = orig_rw

        _DV._StrictFileRollbackAnchor.mark_consumed_ledger_established = _mark_with_missing_witness
        try:
            with self.assertRaises(_DV.DeviceValidateError) as cm_miss:
                _DV.recover_approval_store(
                    st,
                    record_bytes=rec,
                    recovery_epoch=ch["recovery_epoch"],
                    reestablish_anchor=True,
                    recovery_owner_keys=[self.owner_key],
                    allow_same_fs_anchor=True,
                    now=t2,
                )
            self.assertEqual(cm_miss.exception.code, "anchor_state_changed")
        finally:
            _DV._StrictFileRollbackAnchor.mark_consumed_ledger_established = orig_mark
        self.assertTrue(raw_anc.reestablish_challenge_path.exists())
        self.assertTrue(raw_anc.reestablish_tx_path.exists())

        # Subcase B: Witness changed to a different same-host receipt right before final read -> refuses & preserves sidecars!
        def _mark_with_changed_receipt(self_a, **kwargs):
            real_w = orig_rw(self_a)
            changed_w = copy.deepcopy(real_w)
            other_nonce = f"{99999:064x}"
            changed_w["last_consumed_recovery_nonce"] = other_nonce
            changed_w["last_consumed_recovery"]["nonce"] = other_nonce
            _DV._StrictFileRollbackAnchor.read_witness = lambda _self: changed_w
            try:
                return orig_mark(self_a, **kwargs)
            finally:
                _DV._StrictFileRollbackAnchor.read_witness = orig_rw

        _DV._StrictFileRollbackAnchor.mark_consumed_ledger_established = _mark_with_changed_receipt
        try:
            with self.assertRaises(_DV.DeviceValidateError) as cm_chg:
                _DV.recover_approval_store(
                    st,
                    record_bytes=rec,
                    recovery_epoch=ch["recovery_epoch"],
                    reestablish_anchor=True,
                    recovery_owner_keys=[self.owner_key],
                    allow_same_fs_anchor=True,
                    now=t2,
                )
            self.assertEqual(cm_chg.exception.code, "anchor_state_changed")
        finally:
            _DV._StrictFileRollbackAnchor.mark_consumed_ledger_established = orig_mark
        self.assertTrue(raw_anc.reestablish_challenge_path.exists())
        self.assertTrue(raw_anc.reestablish_tx_path.exists())

    def test_r16_m2_unavailable_first_read_of_digest_bound_duplicate_ledger_never_drops_entries(self) -> None:
        st, anc = self._init_consented_device("state_r16_m2")
        g1 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v1"], owner_key=self.owner_key)
        r1 = _cut_release(self.td / "r16_m2_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)
        self._adopt_v1(st, rel_dir=r1, proj_out=self.td / "r16_m2_proj.json")

        raw_anc = _DV._StrictFileRollbackAnchor(anc, expected_host_key=HOST_KEY)
        n_led_only = f"{93001:064x}"
        n_dup = f"{93002:064x}"
        dup_raw = _AE.jcs_dumps({"host_key": HOST_KEY, "consumed_nonces": [n_led_only, n_dup, n_dup]})
        raw_anc.consumed_nonces_path.write_bytes(dup_raw)
        os.chmod(os.fspath(raw_anc.consumed_nonces_path), 0o600)

        t2 = NOW + datetime.timedelta(minutes=5)
        ch = _DV.issue_recovery_nonce_for_device(st, repair_consumed_ledger=True, allow_same_fs_anchor=True, now=t2)
        rec = _sign_approval_record(
            self.owner_seed,
            {
                "schema_version": 9,
                "record_kind": "per-change",
                "host": HOST_KEY,
                "signer": self.owner_key,
                "sig_alg": "ed25519",
                "approval_seq": 1,
                "verdict": "accept",
                "ceremony_class": "baseline",
                "nonce": ch["nonce"],
                "proposed_sha256": ch["baseline_sha256"],
                "briefing_sha256": ch["recovery_action_sha256"],
            },
        )

        # Simulate unavailable first read (`FileNotFoundError` / `EIO`) during duplicate extraction followed by readable file!
        orig_read_at = _DV._AE._read_regular_file_at
        for sim_exc, expected_code in (
            (FileNotFoundError("transient missing"), "consumed_ledger_target_changed"),
            (OSError(errno.EIO, "transient EIO"), "consumed_ledger_unreadable"),
        ):
            failed_once = [False]

            def _fail_first_ledger_read(dir_fd, name, *args, _exc=sim_exc, _flag=failed_once, **kwargs):
                if name == raw_anc.consumed_nonces_path.name and not _flag[0]:
                    _flag[0] = True
                    raise _exc
                return orig_read_at(dir_fd, name, *args, **kwargs)

            anc_dir_before = sorted(p.name for p in anc.parent.iterdir())
            _DV._AE._read_regular_file_at = _fail_first_ledger_read
            try:
                with self.assertRaises(_DV.DeviceValidateError) as cm_fail:
                    _DV.recover_approval_store(
                        st,
                        record_bytes=rec,
                        recovery_epoch=ch["recovery_epoch"],
                        repair_consumed_ledger=True,
                        allow_same_fs_anchor=True,
                        now=t2,
                    )
                self.assertEqual(cm_fail.exception.code, expected_code)
            finally:
                _DV._AE._read_regular_file_at = orig_read_at
            self.assertEqual(sorted(p.name for p in anc.parent.iterdir()), anc_dir_before)
            self.assertEqual(raw_anc.consumed_nonces_path.read_bytes(), dup_raw)

        # Once readable, retry succeeds and retains BOTH `n_led_only` and `n_dup`!
        ok = _DV.recover_approval_store(
            st,
            record_bytes=rec,
            recovery_epoch=ch["recovery_epoch"],
            repair_consumed_ledger=True,
            allow_same_fs_anchor=True,
            now=t2,
        )
        self.assertEqual(ok["status"], "recovered")
        persisted = raw_anc.read_consumed_nonces()
        self.assertIn(n_led_only, persisted)
        self.assertIn(n_dup, persisted)
        self.assertIn(ch["nonce"], persisted)

    def test_r16_l1_finalized_repair_transient_io_error_instructs_retry_not_fresh_ceremony(self) -> None:
        st, anc = self._init_consented_device("state_r16_l1")
        g1 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v1"], owner_key=self.owner_key)
        r1 = _cut_release(self.td / "r16_l1_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)
        self._adopt_v1(st, rel_dir=r1, proj_out=self.td / "r16_l1_proj.json")

        raw_anc = _DV._StrictFileRollbackAnchor(anc, expected_host_key=HOST_KEY)
        raw_anc._write_consumed_nonces_doc([f"{94001:064x}"])
        raw_anc.mark_consumed_ledger_established()
        raw_anc.consumed_nonces_path.unlink()

        t2 = NOW + datetime.timedelta(minutes=5)
        ch = _DV.issue_recovery_nonce_for_device(st, repair_consumed_ledger=True, allow_same_fs_anchor=True, now=t2)
        rec = _sign_approval_record(
            self.owner_seed,
            {
                "schema_version": 9,
                "record_kind": "per-change",
                "host": HOST_KEY,
                "signer": self.owner_key,
                "sig_alg": "ed25519",
                "approval_seq": 1,
                "verdict": "accept",
                "ceremony_class": "baseline",
                "nonce": ch["nonce"],
                "proposed_sha256": ch["baseline_sha256"],
                "briefing_sha256": ch["recovery_action_sha256"],
            },
        )
        ok = _DV.recover_approval_store(st, record_bytes=rec, recovery_epoch=ch["recovery_epoch"], repair_consumed_ledger=True, allow_same_fs_anchor=True, now=t2)
        self.assertEqual(ok["status"], "recovered")

        # 1. Transient `consumed_ledger_unreadable` on finalized repair redelivery -> instructs RETRY, NOT fresh ceremony!
        orig_read_at = _DV._AE._read_regular_file_at

        def _eio_ledger(dir_fd, name, *args, **kwargs):
            if name == raw_anc.consumed_nonces_path.name:
                raise OSError(errno.EIO, "simulated transient EIO reading finalized ledger")
            return orig_read_at(dir_fd, name, *args, **kwargs)

        _DV._AE._read_regular_file_at = _eio_ledger
        try:
            with self.assertRaises(_DV.DeviceValidateError) as cm_io:
                _DV.recover_approval_store(st, record_bytes=rec, recovery_epoch=ch["recovery_epoch"], repair_consumed_ledger=True, allow_same_fs_anchor=True, now=t2)
            self.assertEqual(cm_io.exception.code, "consumed_ledger_unreadable")
            self.assertIn("retry", str(cm_io.exception).lower())
            self.assertNotIn("recover-nonce", str(cm_io.exception))
        finally:
            _DV._AE._read_regular_file_at = orig_read_at

        # 2. Genuine subsequent deletion (`consumed_ledger_missing`) -> instructs fresh `recover-nonce --repair-consumed-ledger`!
        raw_anc.consumed_nonces_path.unlink()
        with self.assertRaises(_DV.DeviceValidateError) as cm_miss:
            _DV.recover_approval_store(st, record_bytes=rec, recovery_epoch=ch["recovery_epoch"], repair_consumed_ledger=True, allow_same_fs_anchor=True, now=t2)
        self.assertEqual(cm_miss.exception.code, "consumed_ledger_missing")
        self.assertIn("recover-nonce --repair-consumed-ledger", str(cm_miss.exception))

    def test_r17_m1_repair_redelivery_preserves_committed_order_and_digest_under_overlap_and_interruption(self) -> None:
        g1 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v1"], owner_key=self.owner_key)
        r1 = _cut_release(self.td / "r17_m1_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)
        t2 = NOW + datetime.timedelta(minutes=5)
        n_a = f"{95001:064x}"
        n_b = f"{95002:064x}"

        for label, drop_pending_sidecar in (("with_pending_and_retry_cut", False), ("without_pending_r16_receipt", True)):
            st, anc = self._init_consented_device(f"state_r17_m1_{label}")
            self._adopt_v1(st, rel_dir=r1, proj_out=self.td / f"r17_m1_{label}_proj.json")
            raw_anc = _DV._StrictFileRollbackAnchor(anc, expected_host_key=HOST_KEY)
            # Disk history `[A, B]` + duplicate-only corrupt ledger `[A, A]` -> planner MUST order `[B, A, R]`!
            sdir = st / "approval" / "replay-store"
            old_vf = sdir / "replay-store.v0.json"
            old_vf.write_bytes(_AE.jcs_dumps(_AE._fresh_store_state(HOST_KEY, store_generation=0, consumed_recovery_nonces=[n_a, n_b])))
            os.chmod(os.fspath(old_vf), 0o600)
            dup_raw = _AE.jcs_dumps({"host_key": HOST_KEY, "consumed_nonces": [n_a, n_a]})
            raw_anc.consumed_nonces_path.write_bytes(dup_raw)
            os.chmod(os.fspath(raw_anc.consumed_nonces_path), 0o600)
            raw_anc.mark_consumed_ledger_established()

            ch = _DV.issue_recovery_nonce_for_device(st, repair_consumed_ledger=True, allow_same_fs_anchor=True, now=t2)
            rec = _sign_approval_record(
                self.owner_seed,
                {
                    "schema_version": 9,
                    "record_kind": "per-change",
                    "host": HOST_KEY,
                    "signer": self.owner_key,
                    "sig_alg": "ed25519",
                    "approval_seq": 1,
                    "verdict": "accept",
                    "ceremony_class": "baseline",
                    "nonce": ch["nonce"],
                    "proposed_sha256": ch["baseline_sha256"],
                    "briefing_sha256": ch["recovery_action_sha256"],
                },
            )
            with self.assertRaises(RuntimeError):
                _DV.recover_approval_store(
                    st,
                    record_bytes=rec,
                    recovery_epoch=ch["recovery_epoch"],
                    repair_consumed_ledger=True,
                    allow_same_fs_anchor=True,
                    now=t2,
                    between_witness_and_ledger_hook=lambda: (_ for _ in ()).throw(RuntimeError("cut before repair ledger")),
                )
            expected_order = [n_b, n_a, ch["nonce"]]
            expected_digest = _AE.canonical_sha256(expected_order)
            self.assertEqual(raw_anc.read_witness()["last_consumed_recovery"]["committed_ledger_sha256"], expected_digest)
            if drop_pending_sidecar and raw_anc.pending_ledger_path.exists():
                raw_anc.pending_ledger_path.unlink()

            # Simulate interruption DURING redelivery right after the repaired ledger write and before witness finalization!
            orig_mark = _DV._StrictFileRollbackAnchor.mark_consumed_ledger_established

            def _cut_during_retry_finalize(_self, **_kwargs):
                raise RuntimeError("cut during redelivery right before witness finalization")

            _DV._StrictFileRollbackAnchor.mark_consumed_ledger_established = _cut_during_retry_finalize
            try:
                with self.assertRaises(RuntimeError):
                    _DV.recover_approval_store(
                        st,
                        record_bytes=rec,
                        recovery_epoch=ch["recovery_epoch"],
                        repair_consumed_ledger=True,
                        allow_same_fs_anchor=True,
                        now=t2,
                    )
            finally:
                _DV._StrictFileRollbackAnchor.mark_consumed_ledger_established = orig_mark
            # Ledger already holds the exact committed sequence `[B, A, R]` while witness is still `ledger_finalized=False`!
            self.assertEqual(raw_anc.read_consumed_nonces(), expected_order)
            self.assertFalse(raw_anc.read_witness()["last_consumed_recovery"]["ledger_finalized"])

            # Second redelivery finishes cleanly, verifies exact canonical digest, marks finalized, & retires `.pending-ledger`!
            ok = _DV.recover_approval_store(
                st,
                record_bytes=rec,
                recovery_epoch=ch["recovery_epoch"],
                repair_consumed_ledger=True,
                allow_same_fs_anchor=True,
                now=t2,
            )
            self.assertEqual(ok["status"], "already_recovered")
            self.assertEqual(raw_anc.read_consumed_nonces(), expected_order)
            self.assertEqual(_AE.canonical_sha256(raw_anc.read_consumed_nonces()), expected_digest)
            self.assertTrue(raw_anc.read_witness()["last_consumed_recovery"]["ledger_finalized"])
            self.assertFalse(raw_anc.pending_ledger_path.exists())

    def test_r17_m2_first_delivery_finalization_refuses_disappearing_or_changed_witness_and_preserves_sidecars(self) -> None:
        g1 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v1"], owner_key=self.owner_key)
        r1 = _cut_release(self.td / "r17_m2_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)
        t2 = NOW + datetime.timedelta(minutes=5)

        # Subcase A: Witness leaf disappears during first-delivery finalization -> MUST refuse (`anchor_state_changed`),
        # NOT recreate the witness, and preserve `.reestablish-challenge`, `.reestablish-tx`, and `.pending-ledger`!
        st_a, anc_a = self._init_consented_device("state_r17_m2_missing")
        self._adopt_v1(st_a, rel_dir=r1, proj_out=self.td / "r17_m2_a_proj.json")
        raw_a = _DV._StrictFileRollbackAnchor(anc_a, expected_host_key=HOST_KEY)
        anc_a.unlink()
        shutil.rmtree(st_a / "approval")
        ch_a = _DV.issue_recovery_nonce_for_device(st_a, reestablish_anchor=True, recovery_owner_keys=[self.owner_key], allow_same_fs_anchor=True, now=t2)
        rec_a = _sign_approval_record(
            self.owner_seed,
            {
                "schema_version": 9,
                "record_kind": "per-change",
                "host": HOST_KEY,
                "signer": self.owner_key,
                "sig_alg": "ed25519",
                "approval_seq": 1,
                "verdict": "accept",
                "ceremony_class": "baseline",
                "nonce": ch_a["nonce"],
                "proposed_sha256": ch_a["baseline_sha256"],
                "briefing_sha256": ch_a["recovery_action_sha256"],
            },
        )
        with self.assertRaises(_DV.DeviceValidateError) as cm_miss:
            _DV.recover_approval_store(
                st_a,
                record_bytes=rec_a,
                recovery_epoch=ch_a["recovery_epoch"],
                reestablish_anchor=True,
                recovery_owner_keys=[self.owner_key],
                allow_same_fs_anchor=True,
                now=t2,
                between_ledger_and_final_witness_hook=lambda: anc_a.unlink(),
            )
        self.assertEqual(cm_miss.exception.code, "anchor_state_changed")
        self.assertFalse(anc_a.exists())
        self.assertTrue(raw_a.reestablish_challenge_path.exists())
        self.assertTrue(raw_a.reestablish_tx_path.exists())
        self.assertTrue(raw_a.pending_ledger_path.exists())

        # Subcase B: Witness leaf is replaced by another valid same-host witness during first-delivery finalization ->
        # MUST refuse (`anchor_state_changed`), leave the replacement witness untouched, and preserve all sidecars!
        st_b, anc_b = self._init_consented_device("state_r17_m2_replaced")
        self._adopt_v1(st_b, rel_dir=r1, proj_out=self.td / "r17_m2_b_proj.json")
        raw_b = _DV._StrictFileRollbackAnchor(anc_b, expected_host_key=HOST_KEY)
        anc_b.unlink()
        shutil.rmtree(st_b / "approval")
        ch_b = _DV.issue_recovery_nonce_for_device(st_b, reestablish_anchor=True, recovery_owner_keys=[self.owner_key], allow_same_fs_anchor=True, now=t2)
        rec_b = _sign_approval_record(
            self.owner_seed,
            {
                "schema_version": 9,
                "record_kind": "per-change",
                "host": HOST_KEY,
                "signer": self.owner_key,
                "sig_alg": "ed25519",
                "approval_seq": 1,
                "verdict": "accept",
                "ceremony_class": "baseline",
                "nonce": ch_b["nonce"],
                "proposed_sha256": ch_b["baseline_sha256"],
                "briefing_sha256": ch_b["recovery_action_sha256"],
            },
        )
        replacement_bytes_box: list[bytes] = []

        def _replace_witness_during_first_delivery() -> None:
            cur_w = raw_b.read_witness()
            rep_w = copy.deepcopy(cur_w)
            other_nonce = f"{96666:064x}"
            rep_w["last_consumed_recovery_nonce"] = other_nonce
            rep_w["last_consumed_recovery"]["nonce"] = other_nonce
            rep_w["last_consumed_recovery"]["ledger_finalized"] = True
            rep_bytes = _AE.jcs_dumps(rep_w)
            anc_b.write_bytes(rep_bytes)
            os.chmod(os.fspath(anc_b), 0o600)
            replacement_bytes_box.append(rep_bytes)

        with self.assertRaises(_DV.DeviceValidateError) as cm_rep:
            _DV.recover_approval_store(
                st_b,
                record_bytes=rec_b,
                recovery_epoch=ch_b["recovery_epoch"],
                reestablish_anchor=True,
                recovery_owner_keys=[self.owner_key],
                allow_same_fs_anchor=True,
                now=t2,
                between_ledger_and_final_witness_hook=_replace_witness_during_first_delivery,
            )
        self.assertEqual(cm_rep.exception.code, "anchor_state_changed")
        self.assertEqual(anc_b.read_bytes(), replacement_bytes_box[0])
        self.assertTrue(raw_b.reestablish_challenge_path.exists())
        self.assertTrue(raw_b.reestablish_tx_path.exists())
        self.assertTrue(raw_b.pending_ledger_path.exists())

    def test_r18_h1_ordinary_redelivery_refuses_foreign_unreadable_and_changed_destination_preserving_bytes(self) -> None:
        st, anc = self._init_consented_device("state_r18_h1")
        g1 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v1"], owner_key=self.owner_key)
        r1 = _cut_release(self.td / "r18_h1_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)
        self._adopt_v1(st, rel_dir=r1, proj_out=self.td / "r18_h1_proj.json")

        raw_anc = _DV._StrictFileRollbackAnchor(anc, expected_host_key=HOST_KEY)
        n_pre = f"{97001:064x}"
        raw_anc._write_consumed_nonces_doc([n_pre])
        raw_anc.mark_consumed_ledger_established()
        pre_commit_bytes = raw_anc.consumed_nonces_path.read_bytes()

        shutil.rmtree(st / "approval")
        t2 = NOW + datetime.timedelta(minutes=5)
        ch = _DV.issue_recovery_nonce_for_device(st, allow_same_fs_anchor=True, now=t2)
        rec = _sign_approval_record(
            self.owner_seed,
            {
                "schema_version": 9,
                "record_kind": "per-change",
                "host": HOST_KEY,
                "signer": self.owner_key,
                "sig_alg": "ed25519",
                "approval_seq": 1,
                "verdict": "accept",
                "ceremony_class": "baseline",
                "nonce": ch["nonce"],
                "proposed_sha256": ch["baseline_sha256"],
                "briefing_sha256": ch["recovery_action_sha256"],
            },
        )
        with self.assertRaises(RuntimeError):
            _DV.recover_approval_store(
                st,
                record_bytes=rec,
                recovery_epoch=ch["recovery_epoch"],
                allow_same_fs_anchor=True,
                now=t2,
                between_witness_and_ledger_hook=lambda: (_ for _ in ()).throw(RuntimeError("cut before ledger")),
            )
        self.assertTrue(raw_anc.pending_ledger_path.exists())
        self.assertEqual(raw_anc.consumed_nonces_path.read_bytes(), pre_commit_bytes)

        # Subcase A: Foreign host's valid ledger restored at destination -> MUST refuse (`anchor_host_mismatch`)
        # and preserve foreign ledger byte-for-byte!
        foreign_host_key = "ed25519:" + ("f" * 64)
        foreign_bytes = _AE.jcs_dumps({"host_key": foreign_host_key, "consumed_nonces": [f"{97002:064x}"]})
        raw_anc.consumed_nonces_path.write_bytes(foreign_bytes)
        os.chmod(os.fspath(raw_anc.consumed_nonces_path), 0o600)
        with self.assertRaises(_DV.DeviceValidateError) as cm_for:
            _DV.recover_approval_store(
                st,
                record_bytes=rec,
                recovery_epoch=ch["recovery_epoch"],
                allow_same_fs_anchor=True,
                now=t2,
            )
        self.assertEqual(cm_for.exception.code, "anchor_host_mismatch")
        self.assertEqual(raw_anc.consumed_nonces_path.read_bytes(), foreign_bytes)
        self.assertFalse(raw_anc.read_witness()["last_consumed_recovery"]["ledger_finalized"])

        # Subcase B: Different valid same-host ledger restored at destination -> MUST refuse (`consumed_ledger_target_changed`)
        # and preserve bytes byte-for-byte!
        other_same_bytes = _AE.jcs_dumps({"host_key": HOST_KEY, "consumed_nonces": [f"{97003:064x}"]})
        raw_anc.consumed_nonces_path.write_bytes(other_same_bytes)
        os.chmod(os.fspath(raw_anc.consumed_nonces_path), 0o600)
        with self.assertRaises(_DV.DeviceValidateError) as cm_chg:
            _DV.recover_approval_store(
                st,
                record_bytes=rec,
                recovery_epoch=ch["recovery_epoch"],
                allow_same_fs_anchor=True,
                now=t2,
            )
        self.assertEqual(cm_chg.exception.code, "consumed_ledger_target_changed")
        self.assertEqual(raw_anc.consumed_nonces_path.read_bytes(), other_same_bytes)
        self.assertFalse(raw_anc.read_witness()["last_consumed_recovery"]["ledger_finalized"])

        # Subcase C: Restore pre-commit ledger and inject transient EIO on read -> MUST refuse (`consumed_ledger_unreadable`)
        # and preserve destination byte-for-byte!
        raw_anc.consumed_nonces_path.write_bytes(pre_commit_bytes)
        os.chmod(os.fspath(raw_anc.consumed_nonces_path), 0o600)
        orig_read_at = _DV._AE._read_regular_file_at

        def _eio_on_dest(dir_fd, name, *args, **kwargs):
            if name == raw_anc.consumed_nonces_path.name:
                raise OSError(errno.EIO, "simulated transient EIO on destination ledger")
            return orig_read_at(dir_fd, name, *args, **kwargs)

        _DV._AE._read_regular_file_at = _eio_on_dest
        try:
            with self.assertRaises(_DV.DeviceValidateError) as cm_eio:
                _DV.recover_approval_store(
                    st,
                    record_bytes=rec,
                    recovery_epoch=ch["recovery_epoch"],
                    allow_same_fs_anchor=True,
                    now=t2,
                )
            self.assertEqual(cm_eio.exception.code, "consumed_ledger_unreadable")
        finally:
            _DV._AE._read_regular_file_at = orig_read_at
        self.assertEqual(raw_anc.consumed_nonces_path.read_bytes(), pre_commit_bytes)
        self.assertFalse(raw_anc.read_witness()["last_consumed_recovery"]["ledger_finalized"])

        # Subcase D: Once readable with authentic pre-commit destination, redelivery finalizes cleanly!
        ok = _DV.recover_approval_store(
            st,
            record_bytes=rec,
            recovery_epoch=ch["recovery_epoch"],
            allow_same_fs_anchor=True,
            now=t2,
        )
        self.assertEqual(ok["status"], "already_recovered")
        self.assertEqual(raw_anc.read_consumed_nonces(), [n_pre, ch["nonce"]])
        self.assertTrue(raw_anc.read_witness()["last_consumed_recovery"]["ledger_finalized"])
        self.assertFalse(raw_anc.pending_ledger_path.exists())

    def test_r18_h2_ordinary_mutation_and_challenge_preserve_verified_repair_order_and_finalize_first(self) -> None:
        g1 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v1"], owner_key=self.owner_key)
        r1 = _cut_release(self.td / "r18_h2_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)
        g2 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v2"], owner_key=self.owner_key)
        r2 = _cut_release(self.td / "r18_h2_r2", kr=self.kr, release_version=2, policy_tar_bytes=self.pt, goal_bytes=g2)
        t2 = NOW + datetime.timedelta(minutes=5)
        t3 = NOW + datetime.timedelta(minutes=10)
        n_a = f"{97101:064x}"
        n_b = f"{97102:064x}"

        # Subcase A: Repair commits `[A, B, R]`, cut right before final witness write.
        # First post-reboot op is an ordinary mutation (`propose_release`), interrupted a SECOND time
        # right before `write()` advances the witness!
        st, anc = self._init_consented_device("state_r18_h2_mut")
        self._adopt_v1(st, rel_dir=r1, proj_out=self.td / "r18_h2_mut_proj.json")
        raw_anc = _DV._StrictFileRollbackAnchor(anc, expected_host_key=HOST_KEY)
        dup_raw = _AE.jcs_dumps({"host_key": HOST_KEY, "consumed_nonces": [n_a, n_b, n_b]})
        raw_anc.consumed_nonces_path.write_bytes(dup_raw)
        os.chmod(os.fspath(raw_anc.consumed_nonces_path), 0o600)
        raw_anc.mark_consumed_ledger_established()

        ch = _DV.issue_recovery_nonce_for_device(st, repair_consumed_ledger=True, allow_same_fs_anchor=True, now=t2)
        rec = _sign_approval_record(
            self.owner_seed,
            {
                "schema_version": 9,
                "record_kind": "per-change",
                "host": HOST_KEY,
                "signer": self.owner_key,
                "sig_alg": "ed25519",
                "approval_seq": 1,
                "verdict": "accept",
                "ceremony_class": "baseline",
                "nonce": ch["nonce"],
                "proposed_sha256": ch["baseline_sha256"],
                "briefing_sha256": ch["recovery_action_sha256"],
            },
        )
        with self.assertRaises(RuntimeError):
            _DV.recover_approval_store(
                st,
                record_bytes=rec,
                recovery_epoch=ch["recovery_epoch"],
                repair_consumed_ledger=True,
                allow_same_fs_anchor=True,
                now=t2,
                between_ledger_and_final_witness_hook=lambda: (_ for _ in ()).throw(RuntimeError("cut before final witness")),
            )
        expected_order = [n_a, n_b, ch["nonce"]]
        expected_digest = _AE.canonical_sha256(expected_order)
        self.assertEqual(raw_anc.read_consumed_nonces(), expected_order)
        self.assertFalse(raw_anc.read_witness()["last_consumed_recovery"]["ledger_finalized"])
        w_gen_before_mut = raw_anc.read_witness()["store_generation"]

        # Inject second cut on the advancing `_write_witness_doc` call inside `write()` (AFTER `mark_consumed_ledger_established`!).
        orig_write_doc = _DV._StrictFileRollbackAnchor._write_witness_doc

        def _cut_on_advancing_witness(self_a, doc, *, target=None):
            if target is None and doc.get("store_generation") != w_gen_before_mut:
                raise RuntimeError("second cut right before advancing ordinary mutation witness")
            return orig_write_doc(self_a, doc, target=target)

        _DV._StrictFileRollbackAnchor._write_witness_doc = _cut_on_advancing_witness
        try:
            with self.assertRaises(RuntimeError):
                _DV.propose_release(st, release_source=r2, allow_same_fs_anchor=True, now=t3)
        finally:
            _DV._StrictFileRollbackAnchor._write_witness_doc = orig_write_doc

        # After the second cut: ledger MUST STILL be `[A, B, R]` (NOT `[R, A, B]`!), digest MUST still match,
        # and witness MUST already have durably recorded `ledger_finalized=True`!
        self.assertEqual(raw_anc.read_consumed_nonces(), expected_order)
        self.assertEqual(_AE.canonical_sha256(raw_anc.read_consumed_nonces()), expected_digest)
        w_mid = raw_anc.read_witness()
        self.assertTrue(w_mid["last_consumed_recovery"]["ledger_finalized"])
        self.assertEqual(w_mid["store_generation"], w_gen_before_mut)

        # Both signed repair retry AND ordinary mutation now succeed cleanly while preserving `[A, B, R]`!
        retry_ok = _DV.recover_approval_store(
            st,
            record_bytes=rec,
            recovery_epoch=ch["recovery_epoch"],
            repair_consumed_ledger=True,
            allow_same_fs_anchor=True,
            now=t3,
        )
        self.assertEqual(retry_ok["status"], "already_recovered")
        self.assertEqual(raw_anc.read_consumed_nonces(), expected_order)
        prop_ok = _DV.propose_release(st, release_source=r2, allow_same_fs_anchor=True, now=t3)
        self.assertEqual(prop_ok["status"], "proposed")
        self.assertEqual(raw_anc.read_consumed_nonces(), expected_order)

        # Subcase B: Same rule applied to challenge issuance (`issue_recovery_nonce_for_device`) after store loss!
        st2, anc2 = self._init_consented_device("state_r18_h2_ch")
        self._adopt_v1(st2, rel_dir=r1, proj_out=self.td / "r18_h2_ch_proj.json")
        raw_anc2 = _DV._StrictFileRollbackAnchor(anc2, expected_host_key=HOST_KEY)
        raw_anc2.consumed_nonces_path.write_bytes(dup_raw)
        os.chmod(os.fspath(raw_anc2.consumed_nonces_path), 0o600)
        raw_anc2.mark_consumed_ledger_established()
        ch2 = _DV.issue_recovery_nonce_for_device(st2, repair_consumed_ledger=True, allow_same_fs_anchor=True, now=t2)
        rec2 = _sign_approval_record(
            self.owner_seed,
            {
                "schema_version": 9,
                "record_kind": "per-change",
                "host": HOST_KEY,
                "signer": self.owner_key,
                "sig_alg": "ed25519",
                "approval_seq": 1,
                "verdict": "accept",
                "ceremony_class": "baseline",
                "nonce": ch2["nonce"],
                "proposed_sha256": ch2["baseline_sha256"],
                "briefing_sha256": ch2["recovery_action_sha256"],
            },
        )
        with self.assertRaises(RuntimeError):
            _DV.recover_approval_store(
                st2,
                record_bytes=rec2,
                recovery_epoch=ch2["recovery_epoch"],
                repair_consumed_ledger=True,
                allow_same_fs_anchor=True,
                now=t2,
                between_ledger_and_final_witness_hook=lambda: (_ for _ in ()).throw(RuntimeError("cut before final witness")),
            )
        expected_order2 = [n_a, n_b, ch2["nonce"]]
        shutil.rmtree(st2 / "approval")
        with self.assertRaises(RuntimeError):
            _DV.issue_recovery_nonce_for_device(
                st2,
                allow_same_fs_anchor=True,
                now=t3,
                before_supersede_challenge_write_hook=lambda: (_ for _ in ()).throw(RuntimeError("cut before challenge write")),
            )
        self.assertEqual(raw_anc2.read_consumed_nonces(), expected_order2)
        self.assertTrue(raw_anc2.read_witness()["last_consumed_recovery"]["ledger_finalized"])
        ch2_next = _DV.issue_recovery_nonce_for_device(st2, allow_same_fs_anchor=True, now=t3)
        self.assertEqual(ch2_next["status"], "issued")
        self.assertEqual(raw_anc2.read_consumed_nonces(), expected_order2)

    def test_r18_m1_required_union_capacity_129_disjoint_refuses_without_mutating_either_tree(self) -> None:
        g1 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v1"], owner_key=self.owner_key)
        r1 = _cut_release(self.td / "r18_m1_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)
        t2 = NOW + datetime.timedelta(minutes=5)

        def _snapshot_tree(root: Path) -> dict[str, bytes]:
            snap: dict[str, bytes] = {}
            for p in sorted(root.rglob("*")):
                if p.is_file():
                    snap[str(p.relative_to(root))] = p.read_bytes()
            return snap

        # Subcase A: Challenge issuance with 64 sidecar superseded + 64 disjoint witness superseded + 1 last_consumed = 129!
        st, anc = self._init_consented_device("state_r18_m1_ch")
        self._adopt_v1(st, rel_dir=r1, proj_out=self.td / "r18_m1_ch_proj.json")
        raw_anc = _DV._StrictFileRollbackAnchor(anc, expected_host_key=HOST_KEY)
        sidecar_64 = [f"{97200 + i:064x}" for i in range(64)]
        witness_64 = [f"{97300 + i:064x}" for i in range(64)]
        last_n = f"{97400:064x}"
        w = raw_anc.read_witness()
        assert isinstance(w, dict)
        w["recovery_epoch"] = 5
        w["last_consumed_recovery_nonce"] = last_n
        w["last_consumed_recovery"] = {
            "nonce": last_n,
            "epoch": 4,
            "reestablish": False,
            "baseline_sha256": w["pinned_baseline_sha256"],
            "hwm_sha256": _AE.canonical_sha256(w["pinned_hwm"]),
            "recovery_owners_sha256": _AE.canonical_sha256(sorted(w["pinned_owners"])),
            "recovery_action_sha256": "sha256:" + ("a" * 64),
            "signer": self.owner_key,
            "ledger_finalized": True,
            "superseded_nonces": witness_64,
        }
        raw_anc._write_witness_doc(w)
        ch_sidecar = {
            "host_key": HOST_KEY,
            "epoch": 5,
            "nonce": f"{97401:064x}",
            "baseline_sha256": w["pinned_baseline_sha256"],
            "hwm_sha256": _AE.canonical_sha256(w["pinned_hwm"]),
            "recovery_owners_sha256": _AE.canonical_sha256(sorted(w["pinned_owners"])),
            "target_anchor_sha256": "missing",
            "reserved_store_generation": 10,
            "issued_at": _TUF.format_utc_timestamp(NOW),
            "superseded_nonces": sidecar_64,
        }
        raw_anc._write_witness_doc(ch_sidecar, target=raw_anc.reestablish_challenge_path)
        raw_anc._write_consumed_nonces_doc([last_n])
        raw_anc.mark_consumed_ledger_established()
        shutil.rmtree(st / "approval")

        state_before = _snapshot_tree(st)
        anchor_before = _snapshot_tree(anc.parent)
        with self.assertRaises(_DV.DeviceValidateError) as cm_ch:
            _DV.issue_recovery_nonce_for_device(st, allow_same_fs_anchor=True, now=t2)
        self.assertEqual(cm_ch.exception.code, "consumed_ledger_capacity_exceeded")
        self.assertEqual(_snapshot_tree(st), state_before)
        self.assertEqual(_snapshot_tree(anc.parent), anchor_before)

        # Subcase B: Ordinary `write()` with 64 recovery_challenge.superseded_nonces + 64 disjoint
        # last_consumed_recovery.superseded_nonces + 1 last_consumed = 129!
        st2, anc2 = self._init_consented_device("state_r18_m1_wr")
        self._adopt_v1(st2, rel_dir=r1, proj_out=self.td / "r18_m1_wr_proj.json")
        raw_anc2 = _DV._StrictFileRollbackAnchor(anc2, expected_host_key=HOST_KEY)
        w2 = raw_anc2.read_witness()
        assert isinstance(w2, dict)
        w2["recovery_epoch"] = 6
        w2["last_consumed_recovery_nonce"] = last_n
        w2["last_consumed_recovery"] = {
            "nonce": last_n,
            "epoch": 4,
            "reestablish": False,
            "baseline_sha256": w2["pinned_baseline_sha256"],
            "hwm_sha256": _AE.canonical_sha256(w2["pinned_hwm"]),
            "recovery_owners_sha256": _AE.canonical_sha256(sorted(w2["pinned_owners"])),
            "recovery_action_sha256": "sha256:" + ("a" * 64),
            "signer": self.owner_key,
            "ledger_finalized": True,
            "superseded_nonces": witness_64,
        }
        w2["recovery_challenge"] = {
            "epoch": 6,
            "nonce": f"{97402:064x}",
            "baseline_sha256": w2["pinned_baseline_sha256"],
            "hwm_sha256": _AE.canonical_sha256(w2["pinned_hwm"]),
            "recovery_owners_sha256": _AE.canonical_sha256(sorted(w2["pinned_owners"])),
            "issued_at": _TUF.format_utc_timestamp(NOW),
            "superseded_nonces": sidecar_64,
        }
        raw_anc2._write_witness_doc(w2)
        raw_anc2._write_consumed_nonces_doc([last_n])
        raw_anc2.mark_consumed_ledger_established()
        state2_before = _snapshot_tree(st2)
        anchor2_before = _snapshot_tree(anc2.parent)
        with self.assertRaises(_DV._AE.StoreRollbackError) as cm_wr:
            raw_anc2.write(_DV._AE.AnchorState(store_generation=w2["store_generation"] + 1, store_sha256="b" * 64))
        self.assertEqual(cm_wr.exception.code, "consumed_ledger_capacity_exceeded")
        self.assertEqual(_snapshot_tree(st2), state2_before)
        self.assertEqual(_snapshot_tree(anc2.parent), anchor2_before)

    def test_r18_m2_pending_ledger_unsafe_permissions_refuses_distinctly_preserves_sidecar_and_recovers_after_chmod(self) -> None:
        st, anc = self._init_consented_device("state_r18_m2")
        g1 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v1"], owner_key=self.owner_key)
        r1 = _cut_release(self.td / "r18_m2_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)
        self._adopt_v1(st, rel_dir=r1, proj_out=self.td / "r18_m2_proj.json")

        raw_anc = _DV._StrictFileRollbackAnchor(anc, expected_host_key=HOST_KEY)
        n_sto = f"{97501:064x}"
        n_led = f"{97502:064x}"
        raw_anc._write_consumed_nonces_doc([n_led])
        raw_anc.mark_consumed_ledger_established()
        sdir = st / "approval" / "replay-store"
        (sdir / f"replay-store.v{raw_anc.read_witness()['store_generation']}.json").unlink()
        old_vf = sdir / "replay-store.v0.json"
        old_vf.write_bytes(_AE.jcs_dumps(_AE._fresh_store_state(HOST_KEY, store_generation=0, consumed_recovery_nonces=[n_sto])))
        os.chmod(os.fspath(old_vf), 0o600)

        t2 = NOW + datetime.timedelta(minutes=5)
        t3 = NOW + datetime.timedelta(minutes=10)
        ch1 = _DV.issue_recovery_nonce_for_device(st, allow_same_fs_anchor=True, now=t2)
        rec1 = _sign_approval_record(
            self.owner_seed,
            {
                "schema_version": 9,
                "record_kind": "per-change",
                "host": HOST_KEY,
                "signer": self.owner_key,
                "sig_alg": "ed25519",
                "approval_seq": 1,
                "verdict": "accept",
                "ceremony_class": "baseline",
                "nonce": ch1["nonce"],
                "proposed_sha256": ch1["baseline_sha256"],
                "briefing_sha256": ch1["recovery_action_sha256"],
            },
        )
        with self.assertRaises(RuntimeError):
            _DV.recover_approval_store(
                st,
                record_bytes=rec1,
                recovery_epoch=ch1["recovery_epoch"],
                allow_same_fs_anchor=True,
                now=t2,
                between_witness_and_ledger_hook=lambda: (_ for _ in ()).throw(RuntimeError("cut before ledger")),
            )
        shutil.rmtree(st / "approval")
        pending_bytes = raw_anc.pending_ledger_path.read_bytes()
        os.chmod(os.fspath(raw_anc.pending_ledger_path), 0o644)

        # BOTH ordinary and repair challenge issuance MUST refuse with `pending_ledger_metadata_unsafe`
        # and preserve the sidecar byte-for-byte (NEVER classify as permanent loss)!
        for rep_flag in (False, True):
            with self.assertRaises(_DV.DeviceValidateError) as cm_perm:
                _DV.issue_recovery_nonce_for_device(
                    st,
                    repair_consumed_ledger=rep_flag,
                    allow_same_fs_anchor=True,
                    now=t3,
                )
            self.assertEqual(cm_perm.exception.code, "pending_ledger_metadata_unsafe")
            self.assertEqual(raw_anc.pending_ledger_path.read_bytes(), pending_bytes)
            self.assertFalse(raw_anc.read_witness()["last_consumed_recovery"]["ledger_finalized"])

        # After correcting permissions to 0o600, ordinary recovery succeeds with the COMPLETE committed history!
        os.chmod(os.fspath(raw_anc.pending_ledger_path), 0o600)
        ch2 = _DV.issue_recovery_nonce_for_device(st, allow_same_fs_anchor=True, now=t3)
        self.assertEqual(raw_anc.read_consumed_nonces(), [n_sto, n_led, ch1["nonce"]])
        self.assertTrue(raw_anc.read_witness()["last_consumed_recovery"]["ledger_finalized"])
        rec2 = _sign_approval_record(
            self.owner_seed,
            {
                "schema_version": 9,
                "record_kind": "per-change",
                "host": HOST_KEY,
                "signer": self.owner_key,
                "sig_alg": "ed25519",
                "approval_seq": 1,
                "verdict": "accept",
                "ceremony_class": "baseline",
                "nonce": ch2["nonce"],
                "proposed_sha256": ch2["baseline_sha256"],
                "briefing_sha256": ch2["recovery_action_sha256"],
            },
        )
        ok2 = _DV.recover_approval_store(st, record_bytes=rec2, recovery_epoch=ch2["recovery_epoch"], allow_same_fs_anchor=True, now=t3)
        self.assertEqual(ok2["status"], "recovered")
        self.assertEqual(raw_anc.read_consumed_nonces(), [n_sto, n_led, ch1["nonce"], ch2["nonce"]])

    def test_r18_m3_full_128_entry_pending_sidecar_recovers_after_store_and_live_ledger_loss(self) -> None:
        st, anc = self._init_consented_device("state_r18_m3")
        g1 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v1"], owner_key=self.owner_key)
        r1 = _cut_release(self.td / "r18_m3_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)
        self._adopt_v1(st, rel_dir=r1, proj_out=self.td / "r18_m3_proj.json")

        raw_anc = _DV._StrictFileRollbackAnchor(anc, expected_host_key=HOST_KEY)
        old_127 = [f"{97600 + i:064x}" for i in range(127)]
        raw_anc._write_consumed_nonces_doc(old_127)
        raw_anc.mark_consumed_ledger_established()
        shutil.rmtree(st / "approval")

        t2 = NOW + datetime.timedelta(minutes=5)
        t3 = NOW + datetime.timedelta(minutes=10)
        ch1 = _DV.issue_recovery_nonce_for_device(st, allow_same_fs_anchor=True, now=t2)
        rec1 = _sign_approval_record(
            self.owner_seed,
            {
                "schema_version": 9,
                "record_kind": "per-change",
                "host": HOST_KEY,
                "signer": self.owner_key,
                "sig_alg": "ed25519",
                "approval_seq": 1,
                "verdict": "accept",
                "ceremony_class": "baseline",
                "nonce": ch1["nonce"],
                "proposed_sha256": ch1["baseline_sha256"],
                "briefing_sha256": ch1["recovery_action_sha256"],
            },
        )
        with self.assertRaises(RuntimeError):
            _DV.recover_approval_store(
                st,
                record_bytes=rec1,
                recovery_epoch=ch1["recovery_epoch"],
                allow_same_fs_anchor=True,
                now=t2,
                between_witness_and_ledger_hook=lambda: (_ for _ in ()).throw(RuntimeError("cut before 128-entry ledger write")),
            )
        # Lose BOTH the recovered store AND the previously established live ledger!
        # Only the witness and its verified 128-entry `.pending-ledger` survive.
        shutil.rmtree(st / "approval")
        raw_anc.consumed_nonces_path.unlink()
        self.assertTrue(raw_anc.pending_ledger_path.exists())
        self.assertEqual(len(json.loads(raw_anc.pending_ledger_path.read_text(encoding="utf-8"))["ledger_entries"]), 128)

        # `--repair-consumed-ledger` MUST keep its overflow refusal at 129 for genuinely oversized repair histories!
        with self.assertRaises(_DV.DeviceValidateError) as cm_rep_ovf:
            _DV.issue_recovery_nonce_for_device(st, repair_consumed_ledger=True, allow_same_fs_anchor=True, now=t3)
        self.assertEqual(cm_rep_ovf.exception.code, "consumed_ledger_capacity_exceeded")

        # Ordinary `recover-nonce` finishes the authenticated 128-entry pending ledger from witness + sidecar
        # and issues a fresh distinct nonce for the subsequent store recovery!
        ch2 = _DV.issue_recovery_nonce_for_device(st, allow_same_fs_anchor=True, now=t3)
        self.assertNotEqual(ch2["nonce"], ch1["nonce"])
        self.assertEqual(raw_anc.read_consumed_nonces(), [*old_127, ch1["nonce"]])
        self.assertTrue(raw_anc.read_witness()["last_consumed_recovery"]["ledger_finalized"])
        self.assertFalse(raw_anc.pending_ledger_path.exists())

        # Subsequent ordinary `recover` applies normal 128-entry capacity rules, retaining both old and new nonces!
        rec2 = _sign_approval_record(
            self.owner_seed,
            {
                "schema_version": 9,
                "record_kind": "per-change",
                "host": HOST_KEY,
                "signer": self.owner_key,
                "sig_alg": "ed25519",
                "approval_seq": 1,
                "verdict": "accept",
                "ceremony_class": "baseline",
                "nonce": ch2["nonce"],
                "proposed_sha256": ch2["baseline_sha256"],
                "briefing_sha256": ch2["recovery_action_sha256"],
            },
        )
        ok2 = _DV.recover_approval_store(st, record_bytes=rec2, recovery_epoch=ch2["recovery_epoch"], allow_same_fs_anchor=True, now=t3)
        self.assertEqual(ok2["status"], "recovered")
        final_ledger = raw_anc.read_consumed_nonces()
        self.assertEqual(len(final_ledger), 128)
        self.assertEqual(final_ledger, [*old_127[1:], ch1["nonce"], ch2["nonce"]])
        self.assertIn(ch1["nonce"], final_ledger)
        self.assertIn(ch2["nonce"], final_ledger)

    def test_r18_l1_non_ascii_unicode_in_pending_ledger_never_raises_type_error(self) -> None:
        g1 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v1"], owner_key=self.owner_key)
        r1 = _cut_release(self.td / "r18_l1_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)
        t2 = NOW + datetime.timedelta(minutes=5)
        t3 = NOW + datetime.timedelta(minutes=10)

        for field_name, bad_val in (
            ("nonce", "\u00e9" * 24),
            ("host_key", "ed25519:" + ("\u00e9" * 32)),
            ("store_sha256", "\u00e9" * 64),
            ("committed_ledger_sha256", "sha256:" + ("\u00e9" * 32)),
        ):
            # Subcase A: Store intact -> non-ASCII sidecar MUST NOT raise TypeError; falls back cleanly to verified store!
            st_a, anc_a = self._init_consented_device(f"state_r18_l1_a_{field_name}")
            self._adopt_v1(st_a, rel_dir=r1, proj_out=self.td / f"r18_l1_a_{field_name}_proj.json")
            raw_a = _DV._StrictFileRollbackAnchor(anc_a, expected_host_key=HOST_KEY)
            shutil.rmtree(st_a / "approval")
            ch_a = _DV.issue_recovery_nonce_for_device(st_a, allow_same_fs_anchor=True, now=t2)
            rec_a = _sign_approval_record(
                self.owner_seed,
                {
                    "schema_version": 9,
                    "record_kind": "per-change",
                    "host": HOST_KEY,
                    "signer": self.owner_key,
                    "sig_alg": "ed25519",
                    "approval_seq": 1,
                    "verdict": "accept",
                    "ceremony_class": "baseline",
                    "nonce": ch_a["nonce"],
                    "proposed_sha256": ch_a["baseline_sha256"],
                    "briefing_sha256": ch_a["recovery_action_sha256"],
                },
            )
            with self.assertRaises(RuntimeError):
                _DV.recover_approval_store(
                    st_a,
                    record_bytes=rec_a,
                    recovery_epoch=ch_a["recovery_epoch"],
                    allow_same_fs_anchor=True,
                    now=t2,
                    between_witness_and_ledger_hook=lambda: (_ for _ in ()).throw(RuntimeError("cut before ledger")),
                )
            pdoc_a = json.loads(raw_a.pending_ledger_path.read_text(encoding="utf-8"))
            pdoc_a[field_name] = bad_val
            raw_a.pending_ledger_path.write_bytes(json.dumps(pdoc_a, ensure_ascii=False).encode("utf-8"))
            os.chmod(os.fspath(raw_a.pending_ledger_path), 0o600)

            ok_a = _DV.recover_approval_store(
                st_a,
                record_bytes=rec_a,
                recovery_epoch=ch_a["recovery_epoch"],
                allow_same_fs_anchor=True,
                now=t2,
            )
            self.assertEqual(ok_a["status"], "already_recovered")
            self.assertEqual(raw_a.read_consumed_nonces(), [ch_a["nonce"]])
            self.assertTrue(raw_a.read_witness()["last_consumed_recovery"]["ledger_finalized"])

            # Subcase B: Store lost -> non-ASCII sidecar MUST NOT raise TypeError; returns structured refusal!
            st_b, anc_b = self._init_consented_device(f"state_r18_l1_b_{field_name}")
            self._adopt_v1(st_b, rel_dir=r1, proj_out=self.td / f"r18_l1_b_{field_name}_proj.json")
            raw_b = _DV._StrictFileRollbackAnchor(anc_b, expected_host_key=HOST_KEY)
            shutil.rmtree(st_b / "approval")
            ch_b = _DV.issue_recovery_nonce_for_device(st_b, allow_same_fs_anchor=True, now=t2)
            rec_b = _sign_approval_record(
                self.owner_seed,
                {
                    "schema_version": 9,
                    "record_kind": "per-change",
                    "host": HOST_KEY,
                    "signer": self.owner_key,
                    "sig_alg": "ed25519",
                    "approval_seq": 1,
                    "verdict": "accept",
                    "ceremony_class": "baseline",
                    "nonce": ch_b["nonce"],
                    "proposed_sha256": ch_b["baseline_sha256"],
                    "briefing_sha256": ch_b["recovery_action_sha256"],
                },
            )
            with self.assertRaises(RuntimeError):
                _DV.recover_approval_store(
                    st_b,
                    record_bytes=rec_b,
                    recovery_epoch=ch_b["recovery_epoch"],
                    allow_same_fs_anchor=True,
                    now=t2,
                    between_witness_and_ledger_hook=lambda: (_ for _ in ()).throw(RuntimeError("cut before ledger")),
                )
            shutil.rmtree(st_b / "approval")
            pdoc_b = json.loads(raw_b.pending_ledger_path.read_text(encoding="utf-8"))
            pdoc_b[field_name] = bad_val
            raw_b.pending_ledger_path.write_bytes(json.dumps(pdoc_b, ensure_ascii=False).encode("utf-8"))
            os.chmod(os.fspath(raw_b.pending_ledger_path), 0o600)

            with self.assertRaises(_DV.DeviceValidateError) as cm_b:
                _DV.issue_recovery_nonce_for_device(st_b, allow_same_fs_anchor=True, now=t3)
            self.assertEqual(cm_b.exception.code, "consumed_ledger_incomplete")

    def test_r19_h1_first_delivery_refuses_destination_replacement_after_witness_preserving_bytes(self) -> None:
        g1 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v1"], owner_key=self.owner_key)
        r1 = _cut_release(self.td / "r19_h1_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)
        t2 = NOW + datetime.timedelta(minutes=5)

        # Subcase A: Repair first delivery — foreign ledger replaces destination between witness write and ledger write!
        st_a, anc_a = self._init_consented_device("state_r19_h1_repair")
        self._adopt_v1(st_a, rel_dir=r1, proj_out=self.td / "r19_h1_a_proj.json")
        raw_a = _DV._StrictFileRollbackAnchor(anc_a, expected_host_key=HOST_KEY)
        raw_a.consumed_nonces_path.write_bytes(b"{corrupt-json")
        os.chmod(os.fspath(raw_a.consumed_nonces_path), 0o600)
        raw_a.mark_consumed_ledger_established()
        ch_a = _DV.issue_recovery_nonce_for_device(st_a, repair_consumed_ledger=True, allow_same_fs_anchor=True, now=t2)
        rec_a = _sign_approval_record(
            self.owner_seed,
            {
                "schema_version": 9,
                "record_kind": "per-change",
                "host": HOST_KEY,
                "signer": self.owner_key,
                "sig_alg": "ed25519",
                "approval_seq": 1,
                "verdict": "accept",
                "ceremony_class": "baseline",
                "nonce": ch_a["nonce"],
                "proposed_sha256": ch_a["baseline_sha256"],
                "briefing_sha256": ch_a["recovery_action_sha256"],
            },
        )
        foreign_bytes = _AE.jcs_dumps({"host_key": "ed25519:" + ("e" * 64), "consumed_nonces": [f"{98001:064x}"]})

        def _swap_foreign_before_ledger() -> None:
            raw_a.consumed_nonces_path.write_bytes(foreign_bytes)
            os.chmod(os.fspath(raw_a.consumed_nonces_path), 0o600)

        with self.assertRaises(_DV.DeviceValidateError) as cm_for:
            _DV.recover_approval_store(
                st_a,
                record_bytes=rec_a,
                recovery_epoch=ch_a["recovery_epoch"],
                repair_consumed_ledger=True,
                allow_same_fs_anchor=True,
                now=t2,
                between_witness_and_ledger_hook=_swap_foreign_before_ledger,
            )
        self.assertEqual(cm_for.exception.code, "anchor_host_mismatch")
        self.assertEqual(raw_a.consumed_nonces_path.read_bytes(), foreign_bytes)
        self.assertFalse(raw_a.read_witness()["last_consumed_recovery"]["ledger_finalized"])

        # Subcase B: Ordinary full-ledger first delivery — different valid 128-entry same-host ledger replaces
        # destination between witness write and ledger write -> MUST refuse (`consumed_ledger_target_changed`)
        # and preserve replacement bytes byte-for-byte!
        st_b, anc_b = self._init_consented_device("state_r19_h1_ord")
        self._adopt_v1(st_b, rel_dir=r1, proj_out=self.td / "r19_h1_b_proj.json")
        raw_b = _DV._StrictFileRollbackAnchor(anc_b, expected_host_key=HOST_KEY)
        orig_128 = [f"{98100 + i:064x}" for i in range(128)]
        raw_b._write_consumed_nonces_doc(orig_128)
        raw_b.mark_consumed_ledger_established()
        shutil.rmtree(st_b / "approval")
        ch_b = _DV.issue_recovery_nonce_for_device(st_b, allow_same_fs_anchor=True, now=t2)
        rec_b = _sign_approval_record(
            self.owner_seed,
            {
                "schema_version": 9,
                "record_kind": "per-change",
                "host": HOST_KEY,
                "signer": self.owner_key,
                "sig_alg": "ed25519",
                "approval_seq": 1,
                "verdict": "accept",
                "ceremony_class": "baseline",
                "nonce": ch_b["nonce"],
                "proposed_sha256": ch_b["baseline_sha256"],
                "briefing_sha256": ch_b["recovery_action_sha256"],
            },
        )
        intervening_128 = [f"{98300 + i:064x}" for i in range(128)]
        intervening_bytes = _AE.jcs_dumps({"host_key": HOST_KEY, "consumed_nonces": intervening_128})

        def _swap_same_host_before_ledger() -> None:
            raw_b.consumed_nonces_path.write_bytes(intervening_bytes)
            os.chmod(os.fspath(raw_b.consumed_nonces_path), 0o600)

        with self.assertRaises(_DV.DeviceValidateError) as cm_chg:
            _DV.recover_approval_store(
                st_b,
                record_bytes=rec_b,
                recovery_epoch=ch_b["recovery_epoch"],
                allow_same_fs_anchor=True,
                now=t2,
                between_witness_and_ledger_hook=_swap_same_host_before_ledger,
            )
        self.assertEqual(cm_chg.exception.code, "consumed_ledger_target_changed")
        self.assertEqual(raw_b.consumed_nonces_path.read_bytes(), intervening_bytes)
        self.assertFalse(raw_b.read_witness()["last_consumed_recovery"]["ledger_finalized"])

    def test_r19_h2_ordinary_redelivery_without_pending_sidecar_enforces_receipt_pre_commit_and_supports_legacy_repair(self) -> None:
        g1 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v1"], owner_key=self.owner_key)
        r1 = _cut_release(self.td / "r19_h2_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)
        t2 = NOW + datetime.timedelta(minutes=5)
        t3 = NOW + datetime.timedelta(minutes=10)

        # Subcase A: R19 receipt with 128-entry ledger — remove `.pending-ledger` while retaining verified store,
        # substitute a different valid 128-entry same-host ledger -> redelivery MUST refuse (`consumed_ledger_target_changed`)
        # using the receipt-pinned `pre_commit_ledger_sha256` and preserve destination byte-for-byte!
        st_a, anc_a = self._init_consented_device("state_r19_h2_pinned")
        self._adopt_v1(st_a, rel_dir=r1, proj_out=self.td / "r19_h2_a_proj.json")
        raw_a = _DV._StrictFileRollbackAnchor(anc_a, expected_host_key=HOST_KEY)
        orig_128 = [f"{98500 + i:064x}" for i in range(128)]
        raw_a._write_consumed_nonces_doc(orig_128)
        raw_a.mark_consumed_ledger_established()
        pre_commit_bytes = raw_a.consumed_nonces_path.read_bytes()
        shutil.rmtree(st_a / "approval")
        ch_a = _DV.issue_recovery_nonce_for_device(st_a, allow_same_fs_anchor=True, now=t2)
        rec_a = _sign_approval_record(
            self.owner_seed,
            {
                "schema_version": 9,
                "record_kind": "per-change",
                "host": HOST_KEY,
                "signer": self.owner_key,
                "sig_alg": "ed25519",
                "approval_seq": 1,
                "verdict": "accept",
                "ceremony_class": "baseline",
                "nonce": ch_a["nonce"],
                "proposed_sha256": ch_a["baseline_sha256"],
                "briefing_sha256": ch_a["recovery_action_sha256"],
            },
        )
        with self.assertRaises(RuntimeError):
            _DV.recover_approval_store(
                st_a,
                record_bytes=rec_a,
                recovery_epoch=ch_a["recovery_epoch"],
                allow_same_fs_anchor=True,
                now=t2,
                between_witness_and_ledger_hook=lambda: (_ for _ in ()).throw(RuntimeError("cut before ledger")),
            )
        # Remove `.pending-ledger` while retaining verified recovered store, and swap destination to different 128 entries!
        raw_a.pending_ledger_path.unlink()
        other_128 = [f"{98700 + i:064x}" for i in range(128)]
        other_bytes = _AE.jcs_dumps({"host_key": HOST_KEY, "consumed_nonces": other_128})
        raw_a.consumed_nonces_path.write_bytes(other_bytes)
        os.chmod(os.fspath(raw_a.consumed_nonces_path), 0o600)

        with self.assertRaises(_DV.DeviceValidateError) as cm_swap:
            _DV.recover_approval_store(
                st_a,
                record_bytes=rec_a,
                recovery_epoch=ch_a["recovery_epoch"],
                allow_same_fs_anchor=True,
                now=t2,
            )
        self.assertEqual(cm_swap.exception.code, "consumed_ledger_target_changed")
        self.assertEqual(raw_a.consumed_nonces_path.read_bytes(), other_bytes)
        self.assertFalse(raw_a.read_witness()["last_consumed_recovery"]["ledger_finalized"])

        # Restoring exact pre-commit bytes lets redelivery succeed even without `.pending-ledger`!
        raw_a.consumed_nonces_path.write_bytes(pre_commit_bytes)
        os.chmod(os.fspath(raw_a.consumed_nonces_path), 0o600)
        ok_a = _DV.recover_approval_store(
            st_a,
            record_bytes=rec_a,
            recovery_epoch=ch_a["recovery_epoch"],
            allow_same_fs_anchor=True,
            now=t2,
        )
        self.assertEqual(ok_a["status"], "already_recovered")
        self.assertEqual(raw_a.read_consumed_nonces(), [*orig_128[1:], ch_a["nonce"]])
        self.assertTrue(raw_a.read_witness()["last_consumed_recovery"]["ledger_finalized"])

        # Subcase B: Legacy receipt (no `pre_commit_ledger_sha256`) + missing `.pending-ledger` + diverged live ledger
        # -> refuses & preserves live ledger, AND allows owner-authorized preservation-bound `--repair-consumed-ledger`!
        st_b, anc_b = self._init_consented_device("state_r19_h2_legacy")
        self._adopt_v1(st_b, rel_dir=r1, proj_out=self.td / "r19_h2_b_proj.json")
        raw_b = _DV._StrictFileRollbackAnchor(anc_b, expected_host_key=HOST_KEY)
        orig_small = [f"{98901:064x}", f"{98902:064x}"]
        raw_b._write_consumed_nonces_doc(orig_small)
        raw_b.mark_consumed_ledger_established()
        shutil.rmtree(st_b / "approval")
        ch_b = _DV.issue_recovery_nonce_for_device(st_b, allow_same_fs_anchor=True, now=t2)
        rec_b = _sign_approval_record(
            self.owner_seed,
            {
                "schema_version": 9,
                "record_kind": "per-change",
                "host": HOST_KEY,
                "signer": self.owner_key,
                "sig_alg": "ed25519",
                "approval_seq": 1,
                "verdict": "accept",
                "ceremony_class": "baseline",
                "nonce": ch_b["nonce"],
                "proposed_sha256": ch_b["baseline_sha256"],
                "briefing_sha256": ch_b["recovery_action_sha256"],
            },
        )
        with self.assertRaises(RuntimeError):
            _DV.recover_approval_store(
                st_b,
                record_bytes=rec_b,
                recovery_epoch=ch_b["recovery_epoch"],
                allow_same_fs_anchor=True,
                now=t2,
                between_witness_and_ledger_hook=lambda: (_ for _ in ()).throw(RuntimeError("cut before ledger")),
            )
        # Strip `pre_commit_ledger_sha256` from witness (simulate R17 receipt), delete `.pending-ledger`, and diverge ledger!
        w_b = raw_b.read_witness()
        assert isinstance(w_b, dict)
        w_b["last_consumed_recovery"].pop("pre_commit_ledger_sha256", None)
        raw_b._write_witness_doc(w_b)
        raw_b.pending_ledger_path.unlink()
        diverged_bytes = _AE.jcs_dumps({"host_key": HOST_KEY, "consumed_nonces": [f"{98999:064x}"]})
        raw_b.consumed_nonces_path.write_bytes(diverged_bytes)
        os.chmod(os.fspath(raw_b.consumed_nonces_path), 0o600)

        with self.assertRaises(_DV.DeviceValidateError) as cm_leg:
            _DV.recover_approval_store(
                st_b,
                record_bytes=rec_b,
                recovery_epoch=ch_b["recovery_epoch"],
                allow_same_fs_anchor=True,
                now=t2,
            )
        self.assertEqual(cm_leg.exception.code, "consumed_ledger_target_changed")
        self.assertEqual(raw_b.consumed_nonces_path.read_bytes(), diverged_bytes)

        # Fresh owner-signed `--repair-consumed-ledger` resolves cleanly while preserving the intact store & backup!
        ch_rep = _DV.issue_recovery_nonce_for_device(st_b, repair_consumed_ledger=True, allow_same_fs_anchor=True, now=t3)
        self.assertTrue(ch_rep["preserve_store"])
        self.assertEqual(ch_rep["target_ledger_sha256"], "sha256:" + hashlib.sha256(diverged_bytes).hexdigest())
        rec_rep = _sign_approval_record(
            self.owner_seed,
            {
                "schema_version": 9,
                "record_kind": "per-change",
                "host": HOST_KEY,
                "signer": self.owner_key,
                "sig_alg": "ed25519",
                "approval_seq": 1,
                "verdict": "accept",
                "ceremony_class": "baseline",
                "nonce": ch_rep["nonce"],
                "proposed_sha256": ch_rep["baseline_sha256"],
                "briefing_sha256": ch_rep["recovery_action_sha256"],
            },
        )
        ok_rep = _DV.recover_approval_store(
            st_b,
            record_bytes=rec_rep,
            recovery_epoch=ch_rep["recovery_epoch"],
            repair_consumed_ledger=True,
            allow_same_fs_anchor=True,
            now=t3,
        )
        self.assertEqual(ok_rep["status"], "recovered")
        self.assertTrue(ok_rep["store_preserved"])
        self.assertIsNotNone(ok_rep["preserved_corrupt_ledger"])
        self.assertEqual(Path(ok_rep["preserved_corrupt_ledger"]).read_bytes(), diverged_bytes)
        self.assertTrue(raw_b.read_witness()["last_consumed_recovery"]["ledger_finalized"])

    def test_r19_h3_finalization_disappearance_and_divergence_between_reads_retain_pending_state_and_sidecar(self) -> None:
        g1 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v1"], owner_key=self.owner_key)
        r1 = _cut_release(self.td / "r19_h3_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)
        g2 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v2"], owner_key=self.owner_key)
        r2 = _cut_release(self.td / "r19_h3_r2", kr=self.kr, release_version=2, policy_tar_bytes=self.pt, goal_bytes=g2)
        t2 = NOW + datetime.timedelta(minutes=5)
        t3 = NOW + datetime.timedelta(minutes=10)

        # Subcase A: Challenge issuance — ledger disappears between initial durable check and finalization write!
        st_a, anc_a = self._init_consented_device("state_r19_h3_ch")
        self._adopt_v1(st_a, rel_dir=r1, proj_out=self.td / "r19_h3_a_proj.json")
        raw_a = _DV._StrictFileRollbackAnchor(anc_a, expected_host_key=HOST_KEY)
        shutil.rmtree(st_a / "approval")
        ch_a = _DV.issue_recovery_nonce_for_device(st_a, allow_same_fs_anchor=True, now=t2)
        rec_a = _sign_approval_record(
            self.owner_seed,
            {
                "schema_version": 9,
                "record_kind": "per-change",
                "host": HOST_KEY,
                "signer": self.owner_key,
                "sig_alg": "ed25519",
                "approval_seq": 1,
                "verdict": "accept",
                "ceremony_class": "baseline",
                "nonce": ch_a["nonce"],
                "proposed_sha256": ch_a["baseline_sha256"],
                "briefing_sha256": ch_a["recovery_action_sha256"],
            },
        )
        with self.assertRaises(RuntimeError):
            _DV.recover_approval_store(
                st_a,
                record_bytes=rec_a,
                recovery_epoch=ch_a["recovery_epoch"],
                allow_same_fs_anchor=True,
                now=t2,
                between_ledger_and_final_witness_hook=lambda: (_ for _ in ()).throw(RuntimeError("cut before final witness")),
            )
        shutil.rmtree(st_a / "approval")
        pending_a_bytes = raw_a.pending_ledger_path.read_bytes()

        orig_mark = _DV._StrictFileRollbackAnchor.mark_consumed_ledger_established

        def _unlink_ledger_before_mark(self_a, **kwargs):
            if self_a.consumed_nonces_path.exists():
                self_a.consumed_nonces_path.unlink()
            return orig_mark(self_a, **kwargs)

        _DV._StrictFileRollbackAnchor.mark_consumed_ledger_established = _unlink_ledger_before_mark
        try:
            with self.assertRaises(_DV.DeviceValidateError) as cm_dis:
                _DV.issue_recovery_nonce_for_device(st_a, allow_same_fs_anchor=True, now=t3)
            self.assertEqual(cm_dis.exception.code, "recovery_ledger_finalize_failed")
        finally:
            _DV._StrictFileRollbackAnchor.mark_consumed_ledger_established = orig_mark
        # Pending state AND pending sidecar MUST BOTH survive!
        self.assertFalse(raw_a.read_witness()["last_consumed_recovery"]["ledger_finalized"])
        self.assertTrue(raw_a.pending_ledger_path.exists())
        self.assertEqual(raw_a.pending_ledger_path.read_bytes(), pending_a_bytes)

        # Subcase B: Ordinary mutation (`propose_release`) — ledger diverges to a different same-host sequence
        # between initial durable check and finalization write -> MUST retain pending state, sidecar, & diverged ledger!
        st_b, anc_b = self._init_consented_device("state_r19_h3_wr")
        self._adopt_v1(st_b, rel_dir=r1, proj_out=self.td / "r19_h3_b_proj.json")
        raw_b = _DV._StrictFileRollbackAnchor(anc_b, expected_host_key=HOST_KEY)
        shutil.rmtree(st_b / "approval")
        ch_b = _DV.issue_recovery_nonce_for_device(st_b, allow_same_fs_anchor=True, now=t2)
        rec_b = _sign_approval_record(
            self.owner_seed,
            {
                "schema_version": 9,
                "record_kind": "per-change",
                "host": HOST_KEY,
                "signer": self.owner_key,
                "sig_alg": "ed25519",
                "approval_seq": 1,
                "verdict": "accept",
                "ceremony_class": "baseline",
                "nonce": ch_b["nonce"],
                "proposed_sha256": ch_b["baseline_sha256"],
                "briefing_sha256": ch_b["recovery_action_sha256"],
            },
        )
        with self.assertRaises(RuntimeError):
            _DV.recover_approval_store(
                st_b,
                record_bytes=rec_b,
                recovery_epoch=ch_b["recovery_epoch"],
                allow_same_fs_anchor=True,
                now=t2,
                between_ledger_and_final_witness_hook=lambda: (_ for _ in ()).throw(RuntimeError("cut before final witness")),
            )
        pending_b_bytes = raw_b.pending_ledger_path.read_bytes()
        diverged_b_bytes = _AE.jcs_dumps({"host_key": HOST_KEY, "consumed_nonces": [f"{99101:064x}"]})

        def _diverge_ledger_before_mark(self_b, **kwargs):
            self_b.consumed_nonces_path.write_bytes(diverged_b_bytes)
            os.chmod(os.fspath(self_b.consumed_nonces_path), 0o600)
            return orig_mark(self_b, **kwargs)

        _DV._StrictFileRollbackAnchor.mark_consumed_ledger_established = _diverge_ledger_before_mark
        try:
            with self.assertRaises(_DV.DeviceValidateError) as cm_div:
                _DV.propose_release(st_b, release_source=r2, allow_same_fs_anchor=True, now=t3)
            self.assertEqual(cm_div.exception.code, "recovery_ledger_finalize_failed")
        finally:
            _DV._StrictFileRollbackAnchor.mark_consumed_ledger_established = orig_mark
        self.assertFalse(raw_b.read_witness()["last_consumed_recovery"]["ledger_finalized"])
        self.assertTrue(raw_b.pending_ledger_path.exists())
        self.assertEqual(raw_b.pending_ledger_path.read_bytes(), pending_b_bytes)
        self.assertEqual(raw_b.consumed_nonces_path.read_bytes(), diverged_b_bytes)

    def test_r19_m1_ordinary_mutation_includes_external_reestablish_sidecars_in_capacity_check(self) -> None:
        st, anc = self._init_consented_device("state_r19_m1")
        g1 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v1"], owner_key=self.owner_key)
        r1 = _cut_release(self.td / "r19_m1_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)
        g2 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v2"], owner_key=self.owner_key)
        r2 = _cut_release(self.td / "r19_m1_r2", kr=self.kr, release_version=2, policy_tar_bytes=self.pt, goal_bytes=g2)
        self._adopt_v1(st, rel_dir=r1, proj_out=self.td / "r19_m1_proj.json")

        raw_anc = _DV._StrictFileRollbackAnchor(anc, expected_host_key=HOST_KEY)
        sidecar_64 = [f"{99200 + i:064x}" for i in range(64)]
        witness_64 = [f"{99300 + i:064x}" for i in range(64)]
        last_n = f"{99400:064x}"
        w = raw_anc.read_witness()
        assert isinstance(w, dict)
        w["recovery_epoch"] = 5
        w["last_consumed_recovery_nonce"] = last_n
        w["last_consumed_recovery"] = {
            "nonce": last_n,
            "epoch": 4,
            "reestablish": False,
            "baseline_sha256": w["pinned_baseline_sha256"],
            "hwm_sha256": _AE.canonical_sha256(w["pinned_hwm"]),
            "recovery_owners_sha256": _AE.canonical_sha256(sorted(w["pinned_owners"])),
            "recovery_action_sha256": "sha256:" + ("a" * 64),
            "signer": self.owner_key,
            "ledger_finalized": True,
            "superseded_nonces": witness_64,
        }
        raw_anc._write_witness_doc(w)
        ch_sidecar = {
            "host_key": HOST_KEY,
            "epoch": 5,
            "nonce": f"{99401:064x}",
            "baseline_sha256": w["pinned_baseline_sha256"],
            "hwm_sha256": _AE.canonical_sha256(w["pinned_hwm"]),
            "recovery_owners_sha256": _AE.canonical_sha256(sorted(w["pinned_owners"])),
            "target_anchor_sha256": "missing",
            "reserved_store_generation": 10,
            "issued_at": _TUF.format_utc_timestamp(NOW),
            "superseded_nonces": sidecar_64,
        }
        raw_anc._write_witness_doc(ch_sidecar, target=raw_anc.reestablish_challenge_path)
        raw_anc._write_consumed_nonces_doc([last_n])
        raw_anc.mark_consumed_ledger_established()

        sidecar_before = raw_anc.reestablish_challenge_path.read_bytes()
        witness_before = anc.read_bytes()
        ledger_before = raw_anc.consumed_nonces_path.read_bytes()

        # Intact replay store + ordinary `propose_release` MUST refuse (129 > 128) and preserve the external sidecar!
        t2 = NOW + datetime.timedelta(minutes=5)
        with self.assertRaises(_DV.DeviceValidateError) as cm_prop:
            _DV.propose_release(st, release_source=r2, allow_same_fs_anchor=True, now=t2)
        self.assertEqual(cm_prop.exception.code, "consumed_ledger_capacity_exceeded")
        self.assertTrue(raw_anc.reestablish_challenge_path.exists())
        self.assertEqual(raw_anc.reestablish_challenge_path.read_bytes(), sidecar_before)
        self.assertEqual(anc.read_bytes(), witness_before)
        self.assertEqual(raw_anc.consumed_nonces_path.read_bytes(), ledger_before)

    def test_r19_m2_r17_full_128_entry_pending_sidecar_upgrades_cleanly_with_original_full_ledger(self) -> None:
        g1 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v1"], owner_key=self.owner_key)
        r1 = _cut_release(self.td / "r19_m2_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)
        t2 = NOW + datetime.timedelta(minutes=5)
        t3 = NOW + datetime.timedelta(minutes=10)
        orig_128 = [f"{99500 + i:064x}" for i in range(128)]

        for label, lose_store in (("intact_store_redelivery", False), ("lost_store_issuance", True)):
            st, anc = self._init_consented_device(f"state_r19_m2_{label}")
            self._adopt_v1(st, rel_dir=r1, proj_out=self.td / f"r19_m2_{label}_proj.json")
            raw_anc = _DV._StrictFileRollbackAnchor(anc, expected_host_key=HOST_KEY)
            raw_anc._write_consumed_nonces_doc(orig_128)
            raw_anc.mark_consumed_ledger_established()
            shutil.rmtree(st / "approval")

            ch1 = _DV.issue_recovery_nonce_for_device(st, allow_same_fs_anchor=True, now=t2)
            rec1 = _sign_approval_record(
                self.owner_seed,
                {
                    "schema_version": 9,
                    "record_kind": "per-change",
                    "host": HOST_KEY,
                    "signer": self.owner_key,
                    "sig_alg": "ed25519",
                    "approval_seq": 1,
                    "verdict": "accept",
                    "ceremony_class": "baseline",
                    "nonce": ch1["nonce"],
                    "proposed_sha256": ch1["baseline_sha256"],
                    "briefing_sha256": ch1["recovery_action_sha256"],
                },
            )
            with self.assertRaises(RuntimeError):
                _DV.recover_approval_store(
                    st,
                    record_bytes=rec1,
                    recovery_epoch=ch1["recovery_epoch"],
                    allow_same_fs_anchor=True,
                    now=t2,
                    between_witness_and_ledger_hook=lambda: (_ for _ in ()).throw(RuntimeError("cut before ledger")),
                )
            # Rewrite witness & `.pending-ledger` to exact R17 on-disk format (without `pre_commit_ledger_sha256`)!
            w_r17 = raw_anc.read_witness()
            assert isinstance(w_r17, dict)
            w_r17["last_consumed_recovery"].pop("pre_commit_ledger_sha256", None)
            raw_anc._write_witness_doc(w_r17)
            p_r17 = json.loads(raw_anc.pending_ledger_path.read_text(encoding="utf-8"))
            p_r17.pop("pre_commit_ledger_sha256", None)
            raw_anc._write_witness_doc(p_r17, target=raw_anc.pending_ledger_path)

            expected_after_r1 = [*orig_128[1:], ch1["nonce"]]
            if not lose_store:
                ok1 = _DV.recover_approval_store(
                    st,
                    record_bytes=rec1,
                    recovery_epoch=ch1["recovery_epoch"],
                    allow_same_fs_anchor=True,
                    now=t2,
                )
                self.assertEqual(ok1["status"], "already_recovered")
                self.assertEqual(raw_anc.read_consumed_nonces(), expected_after_r1)
                self.assertTrue(raw_anc.read_witness()["last_consumed_recovery"]["ledger_finalized"])
                self.assertFalse(raw_anc.pending_ledger_path.exists())
            else:
                shutil.rmtree(st / "approval")
                ch2 = _DV.issue_recovery_nonce_for_device(st, allow_same_fs_anchor=True, now=t3)
                self.assertEqual(raw_anc.read_consumed_nonces(), expected_after_r1)
                self.assertTrue(raw_anc.read_witness()["last_consumed_recovery"]["ledger_finalized"])
                self.assertFalse(raw_anc.pending_ledger_path.exists())
                rec2 = _sign_approval_record(
                    self.owner_seed,
                    {
                        "schema_version": 9,
                        "record_kind": "per-change",
                        "host": HOST_KEY,
                        "signer": self.owner_key,
                        "sig_alg": "ed25519",
                        "approval_seq": 1,
                        "verdict": "accept",
                        "ceremony_class": "baseline",
                        "nonce": ch2["nonce"],
                        "proposed_sha256": ch2["baseline_sha256"],
                        "briefing_sha256": ch2["recovery_action_sha256"],
                    },
                )
                ok2 = _DV.recover_approval_store(
                    st,
                    record_bytes=rec2,
                    recovery_epoch=ch2["recovery_epoch"],
                    allow_same_fs_anchor=True,
                    now=t3,
                )
                self.assertEqual(ok2["status"], "recovered")
                self.assertEqual(raw_anc.read_consumed_nonces(), [*orig_128[2:], ch1["nonce"], ch2["nonce"]])

    def test_r20_h1_shared_anchor_lock_serializes_competing_state_dirs_without_losing_entries(self) -> None:
        import threading

        st_a, anc = self._init_consented_device("state_r20_h1_a")
        g1 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v1"], owner_key=self.owner_key)
        r1 = _cut_release(self.td / "r20_h1_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)
        g2 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v2"], owner_key=self.owner_key)
        r2 = _cut_release(self.td / "r20_h1_r2", kr=self.kr, release_version=2, policy_tar_bytes=self.pt, goal_bytes=g2)
        self._adopt_v1(st_a, rel_dir=r1, proj_out=self.td / "r20_h1_proj.json")

        # Clone `st_a` to a second state directory `st_b` sharing the EXACT same independent rollback anchor `anc`!
        st_b = self.td / "state_r20_h1_b"
        shutil.copytree(st_a, st_b, symlinks=True)
        os.chmod(os.fspath(st_b), 0o700)
        for sub in ("approval", "approval/replay-store"):
            if (st_b / sub).exists():
                os.chmod(os.fspath(st_b / sub), 0o700)

        # Lose store in `st_a` and `st_b` and start a recovery on `st_a` while `st_b` concurrently attempts
        # `issue_recovery_nonce_for_device` against the SAME shared anchor `anc` (which contends on `anchor.locked()`)!
        shutil.rmtree(st_a / "approval")
        shutil.rmtree(st_b / "approval")
        t2 = NOW + datetime.timedelta(minutes=5)
        ch = _DV.issue_recovery_nonce_for_device(st_a, rollback_anchor_path=anc, allow_same_fs_anchor=True, now=t2)
        rec = _sign_approval_record(
            self.owner_seed,
            {
                "schema_version": 9,
                "record_kind": "per-change",
                "host": HOST_KEY,
                "signer": self.owner_key,
                "sig_alg": "ed25519",
                "approval_seq": 1,
                "verdict": "accept",
                "ceremony_class": "baseline",
                "nonce": ch["nonce"],
                "proposed_sha256": ch["baseline_sha256"],
                "briefing_sha256": ch["recovery_action_sha256"],
            },
        )

        a_in_critical = threading.Event()
        release_a = threading.Event()
        b_done = threading.Event()
        b_result: dict[str, Any] = {}
        a_result: dict[str, Any] = {}

        def _hook_hold_a() -> None:
            a_in_critical.set()
            assert release_a.wait(timeout=5.0), "timed out waiting to release Thread A"

        def _run_a() -> None:
            try:
                a_result["ok"] = _DV.recover_approval_store(
                    st_a,
                    record_bytes=rec,
                    recovery_epoch=ch["recovery_epoch"],
                    rollback_anchor_path=anc,
                    allow_same_fs_anchor=True,
                    now=t2,
                    before_witness_write_hook=_hook_hold_a,
                )
            except Exception as exc:
                a_result["exc"] = exc

        def _run_b() -> None:
            assert a_in_critical.wait(timeout=5.0), "Thread A did not reach critical section"
            try:
                b_result["ok"] = _DV.issue_recovery_nonce_for_device(
                    st_b,
                    rollback_anchor_path=anc,
                    allow_same_fs_anchor=True,
                    now=t2,
                )
            except Exception as exc:
                b_result["exc"] = exc
            finally:
                b_done.set()

        ta = threading.Thread(target=_run_a)
        tb = threading.Thread(target=_run_b)
        ta.start()
        tb.start()
        assert a_in_critical.wait(timeout=5.0)
        # While Thread A holds `anchor.locked()` before witness write, Thread B MUST remain blocked on `anchor.locked()`!
        self.assertFalse(b_done.wait(timeout=0.15))
        release_a.set()
        ta.join(timeout=10.0)
        tb.join(timeout=10.0)
        self.assertFalse(ta.is_alive())
        self.assertFalse(tb.is_alive())

        # Thread A's recovery committed cleanly and its exact generation, digest, nonce, & finalized witness survive untouched!
        self.assertNotIn("exc", a_result)
        self.assertEqual(a_result["ok"]["status"], "recovered")
        raw_anc = _DV._StrictFileRollbackAnchor(anc, expected_host_key=HOST_KEY)
        w_after = raw_anc.read_witness()
        assert isinstance(w_after, dict)
        self.assertEqual(raw_anc.read_consumed_nonces(), [ch["nonce"]])
        self.assertTrue(w_after["last_consumed_recovery"]["ledger_finalized"])
        # Thread B from competing `st_b` saw predecessor witness change after Thread A released lock!
        self.assertIn("exc", b_result)
        self.assertIsInstance(b_result["exc"], _DV.DeviceValidateError)
        self.assertEqual(b_result["exc"].code, "anchor_state_changed")
        # Verify Thread A's exact generation/digest survive, status passes, and ordinary propose succeeds!
        v_a = st_a / "approval" / "replay-store" / f"replay-store.v{w_after['store_generation']}.json"
        self.assertTrue(v_a.exists())
        self.assertEqual(w_after["store_sha256"], hashlib.sha256(v_a.read_bytes()).hexdigest())
        st_status = _DV.get_device_status(st_a, rollback_anchor_path=anc, allow_same_fs_anchor=True, now=t2)
        self.assertEqual(st_status["status"], "ok")
        ok_prop_a = _DV.propose_release(st_a, release_source=r2, rollback_anchor_path=anc, allow_same_fs_anchor=True, now=t2)
        self.assertEqual(ok_prop_a["status"], "proposed")

    def test_r20_h2_r17_compatibility_rejects_short_destination_eviction_on_full_pending_output(self) -> None:
        st, anc = self._init_consented_device("state_r20_h2")
        g1 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v1"], owner_key=self.owner_key)
        r1 = _cut_release(self.td / "r20_h2_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)
        self._adopt_v1(st, rel_dir=r1, proj_out=self.td / "r20_h2_proj.json")

        raw_anc = _DV._StrictFileRollbackAnchor(anc, expected_host_key=HOST_KEY)
        orig_128 = [f"{99700 + i:064x}" for i in range(128)]
        raw_anc._write_consumed_nonces_doc(orig_128)
        raw_anc.mark_consumed_ledger_established()
        shutil.rmtree(st / "approval")

        t2 = NOW + datetime.timedelta(minutes=5)
        t3 = NOW + datetime.timedelta(minutes=10)
        ch1 = _DV.issue_recovery_nonce_for_device(st, allow_same_fs_anchor=True, now=t2)
        rec1 = _sign_approval_record(
            self.owner_seed,
            {
                "schema_version": 9,
                "record_kind": "per-change",
                "host": HOST_KEY,
                "signer": self.owner_key,
                "sig_alg": "ed25519",
                "approval_seq": 1,
                "verdict": "accept",
                "ceremony_class": "baseline",
                "nonce": ch1["nonce"],
                "proposed_sha256": ch1["baseline_sha256"],
                "briefing_sha256": ch1["recovery_action_sha256"],
            },
        )
        with self.assertRaises(RuntimeError):
            _DV.recover_approval_store(
                st,
                record_bytes=rec1,
                recovery_epoch=ch1["recovery_epoch"],
                allow_same_fs_anchor=True,
                now=t2,
                between_witness_and_ledger_hook=lambda: (_ for _ in ()).throw(RuntimeError("cut before ledger")),
            )
        # Strip `pre_commit_ledger_sha256` to simulate R17 format, and place a SHORT 2-entry destination
        # `[unseen_a, orig_128[1]]` where `orig_128[1]` happens to be the first entry of the 128-entry pending output!
        w_r17 = raw_anc.read_witness()
        assert isinstance(w_r17, dict)
        w_r17["last_consumed_recovery"].pop("pre_commit_ledger_sha256", None)
        raw_anc._write_witness_doc(w_r17)
        p_r17 = json.loads(raw_anc.pending_ledger_path.read_text(encoding="utf-8"))
        p_r17.pop("pre_commit_ledger_sha256", None)
        raw_anc._write_witness_doc(p_r17, target=raw_anc.pending_ledger_path)

        unseen_a = f"{99991:064x}"
        short_dest = [unseen_a, orig_128[1]]
        short_bytes = _AE.jcs_dumps({"host_key": HOST_KEY, "consumed_nonces": short_dest})
        raw_anc.consumed_nonces_path.write_bytes(short_bytes)
        os.chmod(os.fspath(raw_anc.consumed_nonces_path), 0o600)

        # Ordinary redelivery MUST refuse (`consumed_ledger_target_changed`) and preserve `[unseen_a, orig_128[1]]`!
        with self.assertRaises(_DV.DeviceValidateError) as cm_redel:
            _DV.recover_approval_store(
                st,
                record_bytes=rec1,
                recovery_epoch=ch1["recovery_epoch"],
                allow_same_fs_anchor=True,
                now=t2,
            )
        self.assertEqual(cm_redel.exception.code, "consumed_ledger_target_changed")
        self.assertEqual(raw_anc.consumed_nonces_path.read_bytes(), short_bytes)
        self.assertFalse(raw_anc.read_witness()["last_consumed_recovery"]["ledger_finalized"])

        # After store loss, ordinary `recover-nonce` MUST ALSO refuse and preserve `[unseen_a, orig_128[1]]`!
        shutil.rmtree(st / "approval")
        with self.assertRaises(_DV.DeviceValidateError) as cm_iss:
            _DV.issue_recovery_nonce_for_device(st, allow_same_fs_anchor=True, now=t3)
        self.assertEqual(cm_iss.exception.code, "consumed_ledger_target_changed")
        self.assertEqual(raw_anc.consumed_nonces_path.read_bytes(), short_bytes)

    def test_r20_h3_finalized_ordinary_redelivery_preserves_later_full_ledger_migration_and_unmigrated_sidecars(self) -> None:
        st, anc = self._init_consented_device("state_r20_h3")
        g1 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v1"], owner_key=self.owner_key)
        r1 = _cut_release(self.td / "r20_h3_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)
        g2 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v2"], owner_key=self.owner_key)
        r2 = _cut_release(self.td / "r20_h3_r2", kr=self.kr, release_version=2, policy_tar_bytes=self.pt, goal_bytes=g2)
        self._adopt_v1(st, rel_dir=r1, proj_out=self.td / "r20_h3_proj.json")

        raw_anc = _DV._StrictFileRollbackAnchor(anc, expected_host_key=HOST_KEY)
        old_127 = [f"{101000 + i:064x}" for i in range(127)]
        raw_anc._write_consumed_nonces_doc(old_127)
        raw_anc.mark_consumed_ledger_established()
        shutil.rmtree(st / "approval")

        t2 = NOW + datetime.timedelta(minutes=5)
        t3 = NOW + datetime.timedelta(minutes=10)
        ch1 = _DV.issue_recovery_nonce_for_device(st, allow_same_fs_anchor=True, now=t2)
        rec1 = _sign_approval_record(
            self.owner_seed,
            {
                "schema_version": 9,
                "record_kind": "per-change",
                "host": HOST_KEY,
                "signer": self.owner_key,
                "sig_alg": "ed25519",
                "approval_seq": 1,
                "verdict": "accept",
                "ceremony_class": "baseline",
                "nonce": ch1["nonce"],
                "proposed_sha256": ch1["baseline_sha256"],
                "briefing_sha256": ch1["recovery_action_sha256"],
            },
        )
        ok1 = _DV.recover_approval_store(st, record_bytes=rec1, recovery_epoch=ch1["recovery_epoch"], allow_same_fs_anchor=True, now=t2)
        self.assertEqual(ok1["status"], "recovered")
        self.assertEqual(raw_anc.read_consumed_nonces(), [*old_127, ch1["nonce"]])

        # A later ordinary mutation (`propose_release`) migrates a newer sidecar nonce `n_migrated`, evicting `old_127[0]`!
        n_migrated = f"{101901:064x}"
        w_after_r1 = raw_anc.read_witness()
        assert isinstance(w_after_r1, dict)
        sidecar_mig = {
            "host_key": HOST_KEY,
            "epoch": w_after_r1["recovery_epoch"],
            "nonce": f"{101902:064x}",
            "baseline_sha256": w_after_r1["pinned_baseline_sha256"],
            "hwm_sha256": _AE.canonical_sha256(w_after_r1["pinned_hwm"]),
            "recovery_owners_sha256": _AE.canonical_sha256(sorted(w_after_r1["pinned_owners"])),
            "target_anchor_sha256": "missing",
            "reserved_store_generation": 10,
            "issued_at": _TUF.format_utc_timestamp(t2),
            "superseded_nonces": [n_migrated],
        }
        raw_anc._write_witness_doc(sidecar_mig, target=raw_anc.reestablish_challenge_path)
        prop = _DV.propose_release(st, release_source=r2, allow_same_fs_anchor=True, now=t3)
        self.assertEqual(prop["status"], "proposed")
        self.assertFalse(raw_anc.reestablish_challenge_path.exists())
        expected_after_mig = [*old_127[1:], n_migrated, ch1["nonce"]]
        self.assertEqual(raw_anc.read_consumed_nonces(), expected_after_mig)

        # Also plant a surviving sidecar carrying an unmigrated nonce `n_unmigrated` BEFORE delayed redelivery of `rec1`!
        n_unmigrated = f"{101903:064x}"
        sidecar_unmig = dict(sidecar_mig)
        sidecar_unmig["superseded_nonces"] = [n_unmigrated]
        raw_anc._write_witness_doc(sidecar_unmig, target=raw_anc.reestablish_challenge_path)
        unmig_bytes = raw_anc.reestablish_challenge_path.read_bytes()

        # Delayed redelivery of finalized `rec1` MUST return `already_recovered`, MUST NOT restore `old_127[0]`
        # or drop `n_migrated`, and MUST NOT delete the surviving unmigrated sidecar!
        redel = _DV.recover_approval_store(st, record_bytes=rec1, recovery_epoch=ch1["recovery_epoch"], allow_same_fs_anchor=True, now=t3)
        self.assertEqual(redel["status"], "already_recovered")
        self.assertEqual(raw_anc.read_consumed_nonces(), expected_after_mig)
        self.assertIn(n_migrated, raw_anc.read_consumed_nonces())
        self.assertNotIn(old_127[0], raw_anc.read_consumed_nonces())
        self.assertTrue(raw_anc.reestablish_challenge_path.exists())
        self.assertEqual(raw_anc.reestablish_challenge_path.read_bytes(), unmig_bytes)

    def test_r20_m1_transient_parent_lookup_error_during_ordinary_write_preserves_sidecar_and_witness(self) -> None:
        st, anc = self._init_consented_device("state_r20_m1")
        g1 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v1"], owner_key=self.owner_key)
        r1 = _cut_release(self.td / "r20_m1_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)
        g2 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v2"], owner_key=self.owner_key)
        r2 = _cut_release(self.td / "r20_m1_r2", kr=self.kr, release_version=2, policy_tar_bytes=self.pt, goal_bytes=g2)
        self._adopt_v1(st, rel_dir=r1, proj_out=self.td / "r20_m1_proj.json")

        raw_anc = _DV._StrictFileRollbackAnchor(anc, expected_host_key=HOST_KEY)
        n_sidecar = f"{102001:064x}"
        w = raw_anc.read_witness()
        assert isinstance(w, dict)
        sidecar = {
            "host_key": HOST_KEY,
            "epoch": max(1, int(w.get("recovery_epoch", 0))),
            "nonce": f"{102002:064x}",
            "baseline_sha256": w["pinned_baseline_sha256"],
            "hwm_sha256": _AE.canonical_sha256(w["pinned_hwm"]),
            "recovery_owners_sha256": _AE.canonical_sha256(sorted(w["pinned_owners"])),
            "target_anchor_sha256": "missing",
            "reserved_store_generation": 10,
            "issued_at": _TUF.format_utc_timestamp(NOW),
            "superseded_nonces": [n_sidecar],
        }
        raw_anc._write_witness_doc(sidecar, target=raw_anc.reestablish_challenge_path)
        sidecar_bytes = raw_anc.reestablish_challenge_path.read_bytes()
        witness_bytes = anc.read_bytes()

        # Inject a one-time transient EIO specifically on the parent lookup inside `read_reestablish_challenge`!
        orig_read_ch = _DV._StrictFileRollbackAnchor.read_reestablish_challenge
        orig_lstat = os.lstat
        injected = {"done": False}

        def _read_ch_with_eio(self_a, **kwargs):
            def _flaky_lstat(path, *a, **kw):
                if not injected["done"] and os.fspath(path) == os.fspath(self_a.path.parent):
                    injected["done"] = True
                    raise OSError(errno.EIO, "simulated one-time parent dir EIO")
                return orig_lstat(path, *a, **kw)

            os.lstat = _flaky_lstat  # type: ignore[assignment]
            try:
                return orig_read_ch(self_a, **kwargs)
            finally:
                os.lstat = orig_lstat  # type: ignore[assignment]

        t2 = NOW + datetime.timedelta(minutes=5)
        _DV._StrictFileRollbackAnchor.read_reestablish_challenge = _read_ch_with_eio  # type: ignore[assignment]
        try:
            with self.assertRaises(_DV.DeviceValidateError) as cm_eio:
                _DV.propose_release(st, release_source=r2, allow_same_fs_anchor=True, now=t2)
            self.assertEqual(cm_eio.exception.code, "anchor_unreadable")
        finally:
            _DV._StrictFileRollbackAnchor.read_reestablish_challenge = orig_read_ch  # type: ignore[assignment]

        # BOTH the sidecar AND the witness MUST survive byte-for-byte!
        self.assertTrue(raw_anc.reestablish_challenge_path.exists())
        self.assertEqual(raw_anc.reestablish_challenge_path.read_bytes(), sidecar_bytes)
        self.assertEqual(anc.read_bytes(), witness_bytes)

        # Once readable, ordinary mutation migrates `n_sidecar` durably before retiring the sidecar!
        ok_prop = _DV.propose_release(st, release_source=r2, allow_same_fs_anchor=True, now=t2)
        self.assertEqual(ok_prop["status"], "proposed")
        self.assertIn(n_sidecar, raw_anc.read_consumed_nonces())
        self.assertFalse(raw_anc.reestablish_challenge_path.exists())

    def test_r20_m2_r17_full_ledger_upgrade_with_prior_receipt_promotion_and_ambiguous_overflow_guidance(self) -> None:
        g1 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v1"], owner_key=self.owner_key)
        r1 = _cut_release(self.td / "r20_m2_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)
        t2 = NOW + datetime.timedelta(minutes=5)
        t3 = NOW + datetime.timedelta(minutes=10)

        # Subcase A: Full 128-entry live ledger `[P, c1..c127]` where `P` is the witness's prior receipt nonce
        # followed by 127 later migrated entries! R17 planner moves `P` to the tail and evicts `c1` -> `[c2..c127, P, R1]`.
        for label, lose_store in (("intact_store", False), ("lost_store", True)):
            st, anc = self._init_consented_device(f"state_r20_m2_{label}")
            self._adopt_v1(st, rel_dir=r1, proj_out=self.td / f"r20_m2_{label}_proj.json")
            raw_anc = _DV._StrictFileRollbackAnchor(anc, expected_host_key=HOST_KEY)
            p_prior = f"{103000:064x}"
            later_127 = [f"{103001 + i:064x}" for i in range(127)]
            full_input = [p_prior, *later_127]
            # Seed witness with prior receipt `p_prior` already finalized, and ledger `[p_prior, *later_127]`!
            w = raw_anc.read_witness()
            assert isinstance(w, dict)
            w["recovery_epoch"] = 2
            w["last_consumed_recovery_nonce"] = p_prior
            w["last_consumed_recovery"] = {
                "nonce": p_prior,
                "epoch": 1,
                "reestablish": False,
                "baseline_sha256": w["pinned_baseline_sha256"],
                "hwm_sha256": _AE.canonical_sha256(w["pinned_hwm"]),
                "recovery_owners_sha256": _AE.canonical_sha256(sorted(w["pinned_owners"])),
                "recovery_action_sha256": "sha256:" + ("a" * 64),
                "signer": self.owner_key,
                "ledger_finalized": True,
            }
            raw_anc._write_witness_doc(w)
            raw_anc._write_consumed_nonces_doc(full_input)
            raw_anc.mark_consumed_ledger_established()
            shutil.rmtree(st / "approval")

            ch1 = _DV.issue_recovery_nonce_for_device(st, allow_same_fs_anchor=True, now=t2)
            # Notice `issue_recovery_nonce_for_device` kept `full_input` untouched (`p_prior` already in ledger!).
            self.assertEqual(raw_anc.read_consumed_nonces(), full_input)
            rec1 = _sign_approval_record(
                self.owner_seed,
                {
                    "schema_version": 9,
                    "record_kind": "per-change",
                    "host": HOST_KEY,
                    "signer": self.owner_key,
                    "sig_alg": "ed25519",
                    "approval_seq": 1,
                    "verdict": "accept",
                    "ceremony_class": "baseline",
                    "nonce": ch1["nonce"],
                    "proposed_sha256": ch1["baseline_sha256"],
                    "briefing_sha256": ch1["recovery_action_sha256"],
                },
            )
            with self.assertRaises(RuntimeError):
                _DV.recover_approval_store(
                    st,
                    record_bytes=rec1,
                    recovery_epoch=ch1["recovery_epoch"],
                    allow_same_fs_anchor=True,
                    now=t2,
                    between_witness_and_ledger_hook=lambda: (_ for _ in ()).throw(RuntimeError("cut before ledger")),
                )
            # Strip `pre_commit_ledger_sha256` to exact R17 format!
            w_r17 = raw_anc.read_witness()
            assert isinstance(w_r17, dict)
            w_r17["last_consumed_recovery"].pop("pre_commit_ledger_sha256", None)
            raw_anc._write_witness_doc(w_r17)
            p_r17 = json.loads(raw_anc.pending_ledger_path.read_text(encoding="utf-8"))
            p_r17.pop("pre_commit_ledger_sha256", None)
            raw_anc._write_witness_doc(p_r17, target=raw_anc.pending_ledger_path)

            # Confirm R17 planner indeed evicted `later_127[0]` and promoted `p_prior` before `ch1["nonce"]`!
            expected_promoted = [*later_127[1:], p_prior, ch1["nonce"]]
            self.assertEqual(p_r17["ledger_entries"], expected_promoted)

            if not lose_store:
                ok1 = _DV.recover_approval_store(st, record_bytes=rec1, recovery_epoch=ch1["recovery_epoch"], allow_same_fs_anchor=True, now=t2)
                self.assertEqual(ok1["status"], "already_recovered")
                self.assertEqual(raw_anc.read_consumed_nonces(), expected_promoted)
                self.assertTrue(raw_anc.read_witness()["last_consumed_recovery"]["ledger_finalized"])
            else:
                shutil.rmtree(st / "approval")
                ch2 = _DV.issue_recovery_nonce_for_device(st, allow_same_fs_anchor=True, now=t3)
                self.assertEqual(raw_anc.read_consumed_nonces(), expected_promoted)
                self.assertTrue(raw_anc.read_witness()["last_consumed_recovery"]["ledger_finalized"])
                rec2 = _sign_approval_record(
                    self.owner_seed,
                    {
                        "schema_version": 9,
                        "record_kind": "per-change",
                        "host": HOST_KEY,
                        "signer": self.owner_key,
                        "sig_alg": "ed25519",
                        "approval_seq": 1,
                        "verdict": "accept",
                        "ceremony_class": "baseline",
                        "nonce": ch2["nonce"],
                        "proposed_sha256": ch2["baseline_sha256"],
                        "briefing_sha256": ch2["recovery_action_sha256"],
                    },
                )
                ok2 = _DV.recover_approval_store(st, record_bytes=rec2, recovery_epoch=ch2["recovery_epoch"], allow_same_fs_anchor=True, now=t3)
                self.assertEqual(ok2["status"], "recovered")
                self.assertEqual(raw_anc.read_consumed_nonces(), [*later_127[2:], p_prior, ch1["nonce"], ch2["nonce"]])

        # Subcase B: Ambiguous corrupt full ledger with surviving 128-entry `.pending-ledger` -> repair refuses at 129
        # with explicit operator procedure, and following that procedure preserves the damaged bytes & recovers cleanly!
        st_b, anc_b = self._init_consented_device("state_r20_m2_proc")
        self._adopt_v1(st_b, rel_dir=r1, proj_out=self.td / "r20_m2_proc_proj.json")
        raw_b = _DV._StrictFileRollbackAnchor(anc_b, expected_host_key=HOST_KEY)
        old_127 = [f"{104000 + i:064x}" for i in range(127)]
        raw_b._write_consumed_nonces_doc(old_127)
        raw_b.mark_consumed_ledger_established()
        shutil.rmtree(st_b / "approval")
        ch_b1 = _DV.issue_recovery_nonce_for_device(st_b, allow_same_fs_anchor=True, now=t2)
        rec_b1 = _sign_approval_record(
            self.owner_seed,
            {
                "schema_version": 9,
                "record_kind": "per-change",
                "host": HOST_KEY,
                "signer": self.owner_key,
                "sig_alg": "ed25519",
                "approval_seq": 1,
                "verdict": "accept",
                "ceremony_class": "baseline",
                "nonce": ch_b1["nonce"],
                "proposed_sha256": ch_b1["baseline_sha256"],
                "briefing_sha256": ch_b1["recovery_action_sha256"],
            },
        )
        with self.assertRaises(RuntimeError):
            _DV.recover_approval_store(
                st_b,
                record_bytes=rec_b1,
                recovery_epoch=ch_b1["recovery_epoch"],
                allow_same_fs_anchor=True,
                now=t2,
                between_witness_and_ledger_hook=lambda: (_ for _ in ()).throw(RuntimeError("cut before ledger")),
            )
        shutil.rmtree(st_b / "approval")
        raw_b.consumed_nonces_path.write_bytes(b"{corrupt-full-ledger")
        os.chmod(os.fspath(raw_b.consumed_nonces_path), 0o600)
        with self.assertRaises(_DV.DeviceValidateError) as cm_ovf:
            _DV.issue_recovery_nonce_for_device(st_b, repair_consumed_ledger=True, allow_same_fs_anchor=True, now=t3)
        self.assertEqual(cm_ovf.exception.code, "consumed_ledger_capacity_exceeded")
        self.assertIn("operator procedure", str(cm_ovf.exception).lower())
        # Operator archives damaged ledger out-of-band, then runs ordinary `recover-nonce` + `recover`!
        archived = anc_b.parent / "archived-corrupt-ledger.bak"
        raw_b.consumed_nonces_path.rename(archived)
        ch_b2 = _DV.issue_recovery_nonce_for_device(st_b, allow_same_fs_anchor=True, now=t3)
        self.assertEqual(raw_b.read_consumed_nonces(), [*old_127, ch_b1["nonce"]])
        self.assertEqual(archived.read_bytes(), b"{corrupt-full-ledger")
        rec_b2 = _sign_approval_record(
            self.owner_seed,
            {
                "schema_version": 9,
                "record_kind": "per-change",
                "host": HOST_KEY,
                "signer": self.owner_key,
                "sig_alg": "ed25519",
                "approval_seq": 1,
                "verdict": "accept",
                "ceremony_class": "baseline",
                "nonce": ch_b2["nonce"],
                "proposed_sha256": ch_b2["baseline_sha256"],
                "briefing_sha256": ch_b2["recovery_action_sha256"],
            },
        )
        ok_b2 = _DV.recover_approval_store(st_b, record_bytes=rec_b2, recovery_epoch=ch_b2["recovery_epoch"], allow_same_fs_anchor=True, now=t3)
        self.assertEqual(ok_b2["status"], "recovered")
        self.assertEqual(raw_b.read_consumed_nonces(), [*old_127[1:], ch_b1["nonce"], ch_b2["nonce"]])

    def test_r21_h1_cancelled_recovery_challenge_refuses_reset_before_candidate_or_backup(self) -> None:
        st_a, anc = self._init_consented_device("state_r21_h1_a")
        g1 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v1"], owner_key=self.owner_key)
        r1 = _cut_release(self.td / "r21_h1_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)
        g2 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v2"], owner_key=self.owner_key)
        r2 = _cut_release(self.td / "r21_h1_r2", kr=self.kr, release_version=2, policy_tar_bytes=self.pt, goal_bytes=g2)
        self._adopt_v1(st_a, rel_dir=r1, proj_out=self.td / "r21_h1_proj.json")

        # Clone state directory `st_b` sharing the same independent anchor, and simulate local store loss in `st_b`.
        st_b = self.td / "state_r21_h1_b"
        shutil.copytree(st_a, st_b, symlinks=True)
        os.chmod(os.fspath(st_b), 0o700)
        shutil.rmtree(st_b / "approval")

        t2 = NOW + datetime.timedelta(minutes=5)
        ch = _DV.issue_recovery_nonce_for_device(st_b, rollback_anchor_path=anc, allow_same_fs_anchor=True, now=t2)
        rec = _sign_approval_record(
            self.owner_seed,
            {
                "schema_version": 9,
                "record_kind": "per-change",
                "host": HOST_KEY,
                "signer": self.owner_key,
                "sig_alg": "ed25519",
                "approval_seq": 1,
                "verdict": "accept",
                "ceremony_class": "baseline",
                "nonce": ch["nonce"],
                "proposed_sha256": ch["baseline_sha256"],
                "briefing_sha256": ch["recovery_action_sha256"],
            },
        )

        # Ordering where ordinary writer `st_a` commits (advancing store_generation & clearing active challenge while
        # preserving `recovery_epoch == ch['recovery_epoch']`) AFTER `st_b` validated `rec` and BEFORE `st_b` obtains
        # `anchor.locked()`!
        orig_locked = _DV._StrictFileRollbackAnchor.locked
        st_b_store_real = os.path.realpath(os.fspath(st_b / "approval" / "replay-store"))
        fired = {"done": False}
        a_outcome: dict[str, Any] = {}

        @contextlib.contextmanager
        def _intercept_anchor_locked(self_a, *a, **kw):
            if (
                not fired["done"]
                and self_a.store_dir is not None
                and os.path.realpath(os.fspath(self_a.store_dir)) == st_b_store_real
            ):
                fired["done"] = True
                a_outcome["prop"] = _DV.propose_release(
                    st_a,
                    release_source=r2,
                    rollback_anchor_path=anc,
                    allow_same_fs_anchor=True,
                    now=t2,
                )
            with orig_locked(self_a, *a, **kw):
                yield

        raw_anc = _DV._StrictFileRollbackAnchor(anc, expected_host_key=HOST_KEY)
        _DV._StrictFileRollbackAnchor.locked = _intercept_anchor_locked  # type: ignore[assignment]
        try:
            with self.assertRaises(_DV.DeviceValidateError) as cm_ref:
                _DV.recover_approval_store(
                    st_b,
                    record_bytes=rec,
                    recovery_epoch=ch["recovery_epoch"],
                    rollback_anchor_path=anc,
                    allow_same_fs_anchor=True,
                    now=t2,
                )
        finally:
            _DV._StrictFileRollbackAnchor.locked = orig_locked  # type: ignore[assignment]

        self.assertTrue(fired["done"])
        self.assertEqual(a_outcome["prop"]["status"], "proposed")
        self.assertEqual(cm_ref.exception.code, "anchor_state_changed")

        # Newer witness from `st_a` MUST survive untouched with same recovery_epoch, cleared challenge, and higher gen!
        w_after = raw_anc.read_witness()
        assert isinstance(w_after, dict)
        self.assertEqual(w_after["recovery_epoch"], ch["recovery_epoch"])
        self.assertIsNone(w_after["recovery_challenge"])
        v_a = st_a / "approval" / "replay-store" / f"replay-store.v{w_after['store_generation']}.json"
        self.assertTrue(v_a.exists())
        self.assertEqual(w_after["store_sha256"], hashlib.sha256(v_a.read_bytes()).hexdigest())
        # NO candidate store version file may have been prepared in `st_b`!
        st_b_store = st_b / "approval" / "replay-store"
        st_b_vfiles = [p.name for p in st_b_store.iterdir() if _AE.STORE_VERSION_FILE_RE.match(p.name)] if st_b_store.exists() else []
        self.assertEqual(st_b_vfiles, [])
        # `st_a` remains completely healthy!
        st_status = _DV.get_device_status(st_a, rollback_anchor_path=anc, allow_same_fs_anchor=True, now=t2)
        self.assertEqual(st_status["status"], "ok")

    def test_r21_h2_stale_state_dir_fails_closed_locally_without_voiding_winning_recovery(self) -> None:
        st_orig, anc = self._init_consented_device("state_r21_h2_orig")
        g1 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v1"], owner_key=self.owner_key)
        r1 = _cut_release(self.td / "r21_h2_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)
        g2 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v2"], owner_key=self.owner_key)
        r2 = _cut_release(self.td / "r21_h2_r2", kr=self.kr, release_version=2, policy_tar_bytes=self.pt, goal_bytes=g2)
        self._adopt_v1(st_orig, rel_dir=r1, proj_out=self.td / "r21_h2_proj.json")

        # Clone to `st_win`, lose `st_win`'s local store, and recover `st_win` to generation N!
        st_win = self.td / "state_r21_h2_win"
        shutil.copytree(st_orig, st_win, symlinks=True)
        os.chmod(os.fspath(st_win), 0o700)
        shutil.rmtree(st_win / "approval")

        t2 = NOW + datetime.timedelta(minutes=5)
        ch = _DV.issue_recovery_nonce_for_device(st_win, rollback_anchor_path=anc, allow_same_fs_anchor=True, now=t2)
        rec = _sign_approval_record(
            self.owner_seed,
            {
                "schema_version": 9,
                "record_kind": "per-change",
                "host": HOST_KEY,
                "signer": self.owner_key,
                "sig_alg": "ed25519",
                "approval_seq": 1,
                "verdict": "accept",
                "ceremony_class": "baseline",
                "nonce": ch["nonce"],
                "proposed_sha256": ch["baseline_sha256"],
                "briefing_sha256": ch["recovery_action_sha256"],
            },
        )
        ok_win = _DV.recover_approval_store(
            st_win,
            record_bytes=rec,
            recovery_epoch=ch["recovery_epoch"],
            rollback_anchor_path=anc,
            allow_same_fs_anchor=True,
            now=t2,
        )
        self.assertEqual(ok_win["status"], "recovered")

        raw_anc = _DV._StrictFileRollbackAnchor(anc, expected_host_key=HOST_KEY)
        w_win = raw_anc.read_witness()
        assert isinstance(w_win, dict)
        win_gen = w_win["store_generation"]
        win_sha = w_win["store_sha256"]

        # Now the stale losing directory `st_orig` (still holding only gen N-1!) attempts `propose_release`!
        with self.assertRaises(_DV.DeviceValidateError) as cm_stale:
            _DV.propose_release(st_orig, release_source=r2, rollback_anchor_path=anc, allow_same_fs_anchor=True, now=t2)
        self.assertEqual(cm_stale.exception.code, "anchor_authority_mismatch")
        self.assertIn("local refusal only", str(cm_stale.exception).lower())

        # Winner's EXACT generation and digest MUST survive untouched (NO global void N+1 published!)
        w_after_stale = raw_anc.read_witness()
        assert isinstance(w_after_stale, dict)
        self.assertEqual(w_after_stale["store_generation"], win_gen)
        self.assertEqual(w_after_stale["store_sha256"], win_sha)

        # Winner `st_win` passes `get_device_status` AND ordinary `propose_release`!
        status_win = _DV.get_device_status(st_win, rollback_anchor_path=anc, allow_same_fs_anchor=True, now=t2)
        self.assertEqual(status_win["status"], "ok")
        prop_win = _DV.propose_release(st_win, release_source=r2, rollback_anchor_path=anc, allow_same_fs_anchor=True, now=t2)
        self.assertEqual(prop_win["status"], "proposed")

    def test_r21_m1_missing_lock_parent_refuses_unlocked_mutation_even_if_parent_reappears(self) -> None:
        st, anc = self._init_consented_device("state_r21_m1")
        g1 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v1"], owner_key=self.owner_key)
        r1 = _cut_release(self.td / "r21_m1_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)
        self._adopt_v1(st, rel_dir=r1, proj_out=self.td / "r21_m1_proj.json")

        raw_anc = _DV._StrictFileRollbackAnchor(
            anc,
            expected_host_key=HOST_KEY,
            store_dir=st / "approval" / "replay-store",
        )
        witness_before = anc.read_bytes()
        expected_parent = os.fspath(raw_anc.path.parent)

        # Simulate independent volume disappearing on lock parent lookup and reappearing immediately afterwards!
        orig_lstat = os.lstat
        hid_once = {"done": False}

        def _vanish_then_reappear_lstat(path, *a, **kw):
            if not hid_once["done"] and os.fspath(path) == expected_parent:
                hid_once["done"] = True
                raise FileNotFoundError(errno.ENOENT, "simulated volume unmount", os.fspath(path))
            return orig_lstat(path, *a, **kw)

        os.lstat = _vanish_then_reappear_lstat  # type: ignore[assignment]
        try:
            with self.assertRaises(_DV._AE.StoreRollbackError) as cm_m1:
                raw_anc.write(_DV._AE.AnchorState(store_generation=99, store_sha256="b" * 64))
        finally:
            os.lstat = orig_lstat  # type: ignore[assignment]

        self.assertTrue(hid_once["done"])
        self.assertEqual(cm_m1.exception.code, "rollback_anchor_unavailable")
        self.assertEqual(anc.read_bytes(), witness_before)

        # Also verify authorized first provisioning establishes a not-yet-created anchor parent subdir before locking!
        st_new = self.td / "state_r21_m1_new"
        fresh_anc = self.td / "r21_m1_fresh_parent" / "anchor.json"
        self.assertFalse(fresh_anc.parent.exists())
        _DV.init_device_state(
            st_new,
            bootstrap_root_bytes=self.kr["root_v1"],
            host_id="laptop1",
            host_key=HOST_KEY,
            expected_supervisor="systemd",
            bootstrap_owner_keys=(self.owner_key,),
            rollback_anchor_path=fresh_anc,
            now=NOW,
        )
        self._adopt_v1(st_new, rel_dir=r1, proj_out=self.td / "r21_m1_new_proj.json")
        self.assertTrue(fresh_anc.parent.is_dir())
        self.assertTrue(fresh_anc.exists())

    def test_r21_m2_fork_does_not_inherit_reentrancy_grant_or_unlock_parent_flock(self) -> None:
        if not hasattr(os, "fork"):
            self.skipTest("POSIX os.fork() unavailable")
        st, anc = self._init_consented_device("state_r21_m2")
        raw_anc = _DV._StrictFileRollbackAnchor(anc, expected_host_key=HOST_KEY)

        with raw_anc.locked(timeout_seconds=1.0):
            # Child 1 forks from the owning thread holding `anchor.locked()`: it MUST NOT inherit reentrancy!
            pid1 = os.fork()
            if pid1 == 0:
                code = 1
                try:
                    with raw_anc.locked(timeout_seconds=0.0):
                        code = 2  # Bug: bypassed flock via inherited reentrancy!
                except _DV._AE.StoreRollbackError as exc:
                    code = 0 if exc.code == "anchor_lock_timeout" else 3
                except BaseException:
                    code = 4
                os._exit(code)
            _wpid1, status1 = os.waitpid(pid1, 0)
            self.assertTrue(os.WIFEXITED(status1))
            self.assertEqual(os.WEXITSTATUS(status1), 0)

            # Child 2 probes raw `flock` on the lock file AFTER Child 1 exited: parent's lock MUST still be held!
            pid2 = os.fork()
            if pid2 == 0:
                code = 1
                fd = -1
                try:
                    fd = os.open(os.fspath(raw_anc.lock_path), os.O_RDWR)
                    try:
                        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                        code = 2  # Bug: Child 1 unlocked parent's inherited file description!
                    except OSError as exc:
                        code = 0 if exc.errno in (errno.EAGAIN, errno.EWOULDBLOCK) else 3
                except BaseException:
                    code = 4
                finally:
                    if fd >= 0:
                        os.close(fd)
                os._exit(code)
            _wpid2, status2 = os.waitpid(pid2, 0)
            self.assertTrue(os.WIFEXITED(status2))
            self.assertEqual(os.WEXITSTATUS(status2), 0)

        # Once parent releases `anchor.locked()`, a fresh child probe acquires `flock` cleanly!
        pid3 = os.fork()
        if pid3 == 0:
            code = 1
            fd = -1
            try:
                fd = os.open(os.fspath(raw_anc.lock_path), os.O_RDWR)
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                fcntl.flock(fd, fcntl.LOCK_UN)
                code = 0
            except BaseException:
                code = 2
            finally:
                if fd >= 0:
                    os.close(fd)
            os._exit(code)
        _wpid3, status3 = os.waitpid(pid3, 0)
        self.assertTrue(os.WIFEXITED(status3))
        self.assertEqual(os.WEXITSTATUS(status3), 0)

    def test_r21_m3_hardlinked_lock_file_refused_without_changing_target_permissions(self) -> None:
        st, anc = self._init_consented_device("state_r21_m3")
        raw_anc = _DV._StrictFileRollbackAnchor(anc, expected_host_key=HOST_KEY)
        if raw_anc.lock_path.exists():
            raw_anc.lock_path.unlink()

        # Subcase A: Hard link to another same-owner file with mode 0o644 -> refused, victim mode untouched!
        victim = self.td / "r21_m3_victim.txt"
        victim.write_text("unrelated-same-owner-file", encoding="utf-8")
        os.chmod(os.fspath(victim), 0o644)
        os.link(os.fspath(victim), os.fspath(raw_anc.lock_path))
        self.assertEqual(os.stat(os.fspath(victim)).st_nlink, 2)

        with self.assertRaises(_DV._AE.StoreRollbackError) as cm_hl:
            with raw_anc.locked(timeout_seconds=0.5):
                pass
        self.assertEqual(cm_hl.exception.code, "anchor_corrupt")
        self.assertEqual(stat.S_IMODE(os.stat(os.fspath(victim)).st_mode), 0o644)

        # Subcase B: Single-link existing lock with unsafe permissions 0o644 -> refused WITHOUT chmodding!
        raw_anc.lock_path.unlink()
        raw_anc.lock_path.write_bytes(b"")
        os.chmod(os.fspath(raw_anc.lock_path), 0o644)
        with self.assertRaises(_DV._AE.StoreRollbackError) as cm_mode:
            with raw_anc.locked(timeout_seconds=0.5):
                pass
        self.assertEqual(cm_mode.exception.code, "anchor_mode_unsafe")
        self.assertEqual(stat.S_IMODE(os.stat(os.fspath(raw_anc.lock_path)).st_mode), 0o644)

    def test_r21_m4_full_ledger_overflow_guidance_matches_intact_store_vs_lost_store(self) -> None:
        g1 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v1"], owner_key=self.owner_key)
        r1 = _cut_release(self.td / "r21_m4_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)
        t2 = NOW + datetime.timedelta(minutes=5)
        t3 = NOW + datetime.timedelta(minutes=10)

        # Case A: Intact recovered store + 128-entry `.pending-ledger` + corrupt live `.consumed-nonces`!
        st_intact, anc_intact = self._init_consented_device("state_r21_m4_intact")
        self._adopt_v1(st_intact, rel_dir=r1, proj_out=self.td / "r21_m4_intact_proj.json")
        raw_intact = _DV._StrictFileRollbackAnchor(anc_intact, expected_host_key=HOST_KEY)
        old_127 = [f"{105000 + i:064x}" for i in range(127)]
        raw_intact._write_consumed_nonces_doc(old_127)
        raw_intact.mark_consumed_ledger_established()
        shutil.rmtree(st_intact / "approval")

        ch1 = _DV.issue_recovery_nonce_for_device(st_intact, allow_same_fs_anchor=True, now=t2)
        rec1 = _sign_approval_record(
            self.owner_seed,
            {
                "schema_version": 9,
                "record_kind": "per-change",
                "host": HOST_KEY,
                "signer": self.owner_key,
                "sig_alg": "ed25519",
                "approval_seq": 1,
                "verdict": "accept",
                "ceremony_class": "baseline",
                "nonce": ch1["nonce"],
                "proposed_sha256": ch1["baseline_sha256"],
                "briefing_sha256": ch1["recovery_action_sha256"],
            },
        )
        with self.assertRaises(RuntimeError):
            _DV.recover_approval_store(
                st_intact,
                record_bytes=rec1,
                recovery_epoch=ch1["recovery_epoch"],
                allow_same_fs_anchor=True,
                now=t2,
                between_witness_and_ledger_hook=lambda: (_ for _ in ()).throw(RuntimeError("cut before ledger")),
            )
        # Committed store is INTACT and non-voided, while live `.consumed-nonces` is damaged!
        raw_intact.consumed_nonces_path.write_bytes(b"{corrupt-intact-store")
        os.chmod(os.fspath(raw_intact.consumed_nonces_path), 0o600)

        with self.assertRaises(_DV.DeviceValidateError) as cm_intact:
            _DV.issue_recovery_nonce_for_device(st_intact, repair_consumed_ledger=True, allow_same_fs_anchor=True, now=t3)
        self.assertEqual(cm_intact.exception.code, "consumed_ledger_capacity_exceeded")
        msg_intact = str(cm_intact.exception).lower()
        self.assertIn("intact recovered store", msg_intact)
        self.assertIn("redeliver", msg_intact)
        self.assertIn("unavailable", msg_intact)
        self.assertNotIn("ordinary `recover-nonce`", msg_intact)

        # Follow the exact intact-store guidance: archive damaged ledger & redeliver original signed `rec1`!
        archived_intact = anc_intact.parent / "archived-intact-corrupt.bak"
        raw_intact.consumed_nonces_path.rename(archived_intact)
        ok_redel = _DV.recover_approval_store(
            st_intact,
            record_bytes=rec1,
            recovery_epoch=ch1["recovery_epoch"],
            allow_same_fs_anchor=True,
            now=t3,
        )
        self.assertEqual(ok_redel["status"], "already_recovered")
        self.assertEqual(raw_intact.read_consumed_nonces(), [*old_127, ch1["nonce"]])
        self.assertTrue(raw_intact.read_witness()["last_consumed_recovery"]["ledger_finalized"])
        self.assertEqual(_DV.get_device_status(st_intact, allow_same_fs_anchor=True, now=t3)["status"], "ok")

        # Case B: Verified store loss + 128-entry `.pending-ledger` + corrupt live `.consumed-nonces`!
        st_lost, anc_lost = self._init_consented_device("state_r21_m4_lost")
        self._adopt_v1(st_lost, rel_dir=r1, proj_out=self.td / "r21_m4_lost_proj.json")
        raw_lost = _DV._StrictFileRollbackAnchor(anc_lost, expected_host_key=HOST_KEY)
        raw_lost._write_consumed_nonces_doc(old_127)
        raw_lost.mark_consumed_ledger_established()
        shutil.rmtree(st_lost / "approval")

        ch_l1 = _DV.issue_recovery_nonce_for_device(st_lost, allow_same_fs_anchor=True, now=t2)
        rec_l1 = _sign_approval_record(
            self.owner_seed,
            {
                "schema_version": 9,
                "record_kind": "per-change",
                "host": HOST_KEY,
                "signer": self.owner_key,
                "sig_alg": "ed25519",
                "approval_seq": 1,
                "verdict": "accept",
                "ceremony_class": "baseline",
                "nonce": ch_l1["nonce"],
                "proposed_sha256": ch_l1["baseline_sha256"],
                "briefing_sha256": ch_l1["recovery_action_sha256"],
            },
        )
        with self.assertRaises(RuntimeError):
            _DV.recover_approval_store(
                st_lost,
                record_bytes=rec_l1,
                recovery_epoch=ch_l1["recovery_epoch"],
                allow_same_fs_anchor=True,
                now=t2,
                between_witness_and_ledger_hook=lambda: (_ for _ in ()).throw(RuntimeError("cut before ledger")),
            )
        shutil.rmtree(st_lost / "approval")
        raw_lost.consumed_nonces_path.write_bytes(b"{corrupt-lost-store")
        os.chmod(os.fspath(raw_lost.consumed_nonces_path), 0o600)

        with self.assertRaises(_DV.DeviceValidateError) as cm_lost:
            _DV.issue_recovery_nonce_for_device(st_lost, repair_consumed_ledger=True, allow_same_fs_anchor=True, now=t3)
        self.assertEqual(cm_lost.exception.code, "consumed_ledger_capacity_exceeded")
        msg_lost = str(cm_lost.exception).lower()
        self.assertIn("verified store loss", msg_lost)
        self.assertIn("ordinary `recover-nonce`", msg_lost)

    def test_r21_l1_anchor_lock_honors_caller_lock_timeout_zero_and_remaining_deadline(self) -> None:
        st, anc = self._init_consented_device("state_r21_l1")
        g1 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v1"], owner_key=self.owner_key)
        r1 = _cut_release(self.td / "r21_l1_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)
        g2 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v2"], owner_key=self.owner_key)
        r2 = _cut_release(self.td / "r21_l1_r2", kr=self.kr, release_version=2, policy_tar_bytes=self.pt, goal_bytes=g2)
        self._adopt_v1(st, rel_dir=r1, proj_out=self.td / "r21_l1_proj.json")

        raw_anc = _DV._StrictFileRollbackAnchor(anc, expected_host_key=HOST_KEY)
        t2 = NOW + datetime.timedelta(minutes=5)

        # Hold the independent anchor lock from another thread (simulating another state directory).
        held_evt = threading.Event()
        release_evt = threading.Event()

        def _hold_anchor() -> None:
            with raw_anc.locked(timeout_seconds=2.0):
                held_evt.set()
                release_evt.wait(timeout=5.0)

        holder = threading.Thread(target=_hold_anchor)
        holder.start()
        assert held_evt.wait(timeout=2.0)
        try:
            # 1. Ordinary `propose_release(..., lock_timeout=0.0)` MUST refuse immediately (not wait 30s)!
            t0 = time.monotonic()
            with self.assertRaises(_DV.DeviceValidateError) as cm_prop:
                _DV.propose_release(
                    st,
                    release_source=r2,
                    allow_same_fs_anchor=True,
                    lock_timeout=0.0,
                    now=t2,
                )
            elapsed_prop = time.monotonic() - t0
            self.assertEqual(cm_prop.exception.code, "anchor_lock_timeout")
            self.assertEqual(cm_prop.exception.exit_code, _DV.EXIT_LOCK_TIMEOUT)
            self.assertLess(elapsed_prop, 1.0)
        finally:
            release_evt.set()
            holder.join(timeout=5.0)

        # 2. `recover_approval_store(..., lock_timeout=0.0)` MUST ALSO refuse immediately with EXIT_LOCK_TIMEOUT!
        shutil.rmtree(st / "approval")
        ch = _DV.issue_recovery_nonce_for_device(st, allow_same_fs_anchor=True, now=t2)
        rec = _sign_approval_record(
            self.owner_seed,
            {
                "schema_version": 9,
                "record_kind": "per-change",
                "host": HOST_KEY,
                "signer": self.owner_key,
                "sig_alg": "ed25519",
                "approval_seq": 1,
                "verdict": "accept",
                "ceremony_class": "baseline",
                "nonce": ch["nonce"],
                "proposed_sha256": ch["baseline_sha256"],
                "briefing_sha256": ch["recovery_action_sha256"],
            },
        )
        held_evt.clear()
        release_evt.clear()
        holder2 = threading.Thread(target=_hold_anchor)
        holder2.start()
        assert held_evt.wait(timeout=2.0)
        try:
            t1 = time.monotonic()
            with self.assertRaises(_DV.DeviceValidateError) as cm_rec:
                _DV.recover_approval_store(
                    st,
                    record_bytes=rec,
                    recovery_epoch=ch["recovery_epoch"],
                    allow_same_fs_anchor=True,
                    lock_timeout=0.0,
                    now=t2,
                )
            elapsed_rec = time.monotonic() - t1
            self.assertEqual(cm_rec.exception.code, "anchor_lock_timeout")
            self.assertEqual(cm_rec.exception.exit_code, _DV.EXIT_LOCK_TIMEOUT)
            self.assertLess(elapsed_rec, 1.0)
        finally:
            release_evt.set()
            holder2.join(timeout=5.0)

    def test_r22_h1_recovery_destination_bound_in_challenge_and_signed_action_with_authorized_move_and_preservation_retain(self) -> None:
        st_a, anc = self._init_consented_device("state_r22_h1_a")
        g1 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v1"], owner_key=self.owner_key)
        r1 = _cut_release(self.td / "r22_h1_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)
        self._adopt_v1(st_a, rel_dir=r1, proj_out=self.td / "r22_h1_proj.json")

        st_b = self.td / "state_r22_h1_b"
        shutil.copytree(st_a, st_b, symlinks=True)
        os.chmod(os.fspath(st_b), 0o700)
        shutil.rmtree(st_a / "approval")
        shutil.rmtree(st_b / "approval")

        t2 = NOW + datetime.timedelta(minutes=5)
        t3 = NOW + datetime.timedelta(minutes=10)
        t4 = NOW + datetime.timedelta(minutes=15)

        # Subcase A: Challenge issued in A binds destination A in briefing & signed action -> delivery in B MUST be refused!
        ch_a = _DV.issue_recovery_nonce_for_device(st_a, rollback_anchor_path=anc, allow_same_fs_anchor=True, now=t2)
        self.assertEqual(ch_a["target_store_dir"], os.path.realpath(os.fspath(st_a / "approval" / "replay-store")))
        self.assertTrue(isinstance(ch_a["target_store_dir_sha256"], str) and ch_a["target_store_dir_sha256"].startswith("sha256:"))
        self.assertTrue(isinstance(ch_a["target_state_instance_sha256"], str) and ch_a["target_state_instance_sha256"].startswith("sha256:"))

        rec_a = _sign_approval_record(
            self.owner_seed,
            {
                "schema_version": 9,
                "record_kind": "per-change",
                "host": HOST_KEY,
                "signer": self.owner_key,
                "sig_alg": "ed25519",
                "approval_seq": 1,
                "verdict": "accept",
                "ceremony_class": "baseline",
                "nonce": ch_a["nonce"],
                "proposed_sha256": ch_a["baseline_sha256"],
                "briefing_sha256": ch_a["recovery_action_sha256"],
            },
        )
        with self.assertRaises(_DV.DeviceValidateError) as cm_b_steal:
            _DV.recover_approval_store(
                st_b,
                record_bytes=rec_a,
                recovery_epoch=ch_a["recovery_epoch"],
                rollback_anchor_path=anc,
                allow_same_fs_anchor=True,
                now=t2,
            )
        self.assertEqual(cm_b_steal.exception.code, "recovery_destination_mismatch")
        self.assertFalse((st_b / "approval").exists())

        # Challenge A remains intact and delivers cleanly into A!
        ok_a = _DV.recover_approval_store(
            st_a,
            record_bytes=rec_a,
            recovery_epoch=ch_a["recovery_epoch"],
            rollback_anchor_path=anc,
            allow_same_fs_anchor=True,
            now=t2,
        )
        self.assertEqual(ok_a["status"], "recovered")
        raw_anc = _DV._StrictFileRollbackAnchor(anc, expected_host_key=HOST_KEY)
        w_a = raw_anc.read_witness()
        assert isinstance(w_a, dict)
        self.assertEqual(w_a["pinned_store_dir_sha256"], ch_a["target_store_dir_sha256"])
        self.assertEqual(w_a["pinned_state_instance_sha256"], ch_a["target_state_instance_sha256"])

        # Subcase B: Explicitly authorized move — issue challenge in B, sign, deliver in B -> authority transfers to B!
        ch_b = _DV.issue_recovery_nonce_for_device(st_b, rollback_anchor_path=anc, allow_same_fs_anchor=True, now=t3)
        self.assertEqual(ch_b["target_store_dir"], os.path.realpath(os.fspath(st_b / "approval" / "replay-store")))
        rec_b = _sign_approval_record(
            self.owner_seed,
            {
                "schema_version": 9,
                "record_kind": "per-change",
                "host": HOST_KEY,
                "signer": self.owner_key,
                "sig_alg": "ed25519",
                "approval_seq": 1,
                "verdict": "accept",
                "ceremony_class": "baseline",
                "nonce": ch_b["nonce"],
                "proposed_sha256": ch_b["baseline_sha256"],
                "briefing_sha256": ch_b["recovery_action_sha256"],
            },
        )
        ok_b = _DV.recover_approval_store(
            st_b,
            record_bytes=rec_b,
            recovery_epoch=ch_b["recovery_epoch"],
            rollback_anchor_path=anc,
            allow_same_fs_anchor=True,
            now=t3,
        )
        self.assertEqual(ok_b["status"], "recovered")
        w_b = raw_anc.read_witness()
        assert isinstance(w_b, dict)
        self.assertEqual(w_b["pinned_store_dir_sha256"], ch_b["target_store_dir_sha256"])
        self.assertEqual(w_b["pinned_state_instance_sha256"], ch_b["target_state_instance_sha256"])

        # Subcase C: Preservation-only ledger repair in B retains B's existing pin verbatim!
        raw_anc.consumed_nonces_path.write_bytes(b"{corrupt-for-preserve")
        os.chmod(os.fspath(raw_anc.consumed_nonces_path), 0o600)
        ch_rep = _DV.issue_recovery_nonce_for_device(
            st_b,
            repair_consumed_ledger=True,
            rollback_anchor_path=anc,
            allow_same_fs_anchor=True,
            now=t4,
        )
        self.assertTrue(ch_rep["preserve_store"])
        self.assertEqual(ch_rep["target_store_dir_sha256"], w_b["pinned_store_dir_sha256"])
        self.assertEqual(ch_rep["target_state_instance_sha256"], w_b["pinned_state_instance_sha256"])
        rec_rep = _sign_approval_record(
            self.owner_seed,
            {
                "schema_version": 9,
                "record_kind": "per-change",
                "host": HOST_KEY,
                "signer": self.owner_key,
                "sig_alg": "ed25519",
                "approval_seq": 1,
                "verdict": "accept",
                "ceremony_class": "baseline",
                "nonce": ch_rep["nonce"],
                "proposed_sha256": ch_rep["baseline_sha256"],
                "briefing_sha256": ch_rep["recovery_action_sha256"],
            },
        )
        ok_rep = _DV.recover_approval_store(
            st_b,
            record_bytes=rec_rep,
            recovery_epoch=ch_rep["recovery_epoch"],
            repair_consumed_ledger=True,
            rollback_anchor_path=anc,
            allow_same_fs_anchor=True,
            now=t4,
        )
        self.assertEqual(ok_rep["status"], "recovered")
        self.assertTrue(ok_rep["store_preserved"])
        w_after_rep = raw_anc.read_witness()
        assert isinstance(w_after_rep, dict)
        self.assertEqual(w_after_rep["pinned_store_dir_sha256"], w_b["pinned_store_dir_sha256"])
        self.assertEqual(w_after_rep["pinned_state_instance_sha256"], w_b["pinned_state_instance_sha256"])

    def test_r22_h2_unpinned_r20_witness_refuses_ordinary_use_durably_voids_on_loss_and_migrates_via_owner_signature(self) -> None:
        g1 = _goal_bytes(
            policy_tar_bytes=self.pt,
            service_cmd=["/usr/bin/demo", "--v1"],
            owner_key=self.owner_key,
            advisor_key=self.advisor_key,
        )
        r1 = _cut_release(self.td / "r22_h2_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)
        g2 = _goal_bytes(
            policy_tar_bytes=self.pt,
            service_cmd=["/usr/bin/demo", "--v2"],
            owner_key=self.owner_key,
            advisor_key=self.advisor_key,
        )
        r2 = _cut_release(self.td / "r22_h2_r2", kr=self.kr, release_version=2, policy_tar_bytes=self.pt, goal_bytes=g2)
        t2 = NOW + datetime.timedelta(minutes=5)
        t3 = NOW + datetime.timedelta(minutes=10)

        # Subcase A: R20 witness with live standing grant through loss, observation, and exact restoration!
        st1, anc1 = self._init_consented_device("state_r22_h2_loss")
        proj1 = self.td / "r22_h2_proj1.json"
        p1 = self._adopt_v1(st1, rel_dir=r1, proj_out=proj1)
        en1 = _DV.issue_enrollment_nonce_for_device(
            st1,
            grant_id="r22-h2-grant",
            mode="standing-approval",
            covered_signers=[self.advisor_key],
            grant_class="ordinary",
            developer_mode=False,
            ceremony_level="ordinary",
            not_after="2027-01-01T00:00:00Z",
            allow_same_fs_anchor=True,
            now=NOW,
        )
        en_rec1 = _sign_approval_record(
            self.owner_seed,
            {
                "schema_version": 9,
                "record_kind": "standing-enrollment",
                "host": HOST_KEY,
                "signer": self.owner_key,
                "sig_alg": "ed25519",
                "grant_id": "r22-h2-grant",
                "generation": 1,
                "grant_state": "active",
                "nonce": en1["nonce"],
                "mode": "standing-approval",
                "covered_signers": [self.advisor_key],
                "class": "ordinary",
                "developer_mode": False,
                "not_after": "2027-01-01T00:00:00Z",
            },
        )
        _DV.enroll_standing_grant(st1, record_bytes=en_rec1, allow_same_fs_anchor=True, now=NOW)
        self.assertEqual(_DV.get_device_status(st1, allow_same_fs_anchor=True, now=NOW)["approval_store"]["active_grants"], 1)

        # Strip authority pins to simulate an upgraded R20 enrolled witness!
        w_r20 = json.loads(anc1.read_text(encoding="utf-8"))
        orig_gen = w_r20["store_generation"]
        w_r20.pop("pinned_store_dir_sha256", None)
        w_r20.pop("pinned_state_instance_sha256", None)
        anc1.write_bytes(_AE.jcs_dumps(w_r20))
        os.chmod(os.fspath(anc1), 0o600)
        (st1 / "consent-authority.json").unlink()

        # Before migration, ordinary use on intact R20 witness is refused (`anchor_authority_unpinned`)!
        with self.assertRaises(_DV.DeviceValidateError) as cm_unp:
            _DV.propose_release(st1, release_source=r2, allow_same_fs_anchor=True, now=t2)
        self.assertEqual(cm_unp.exception.code, "anchor_authority_unpinned")

        # Save exact anchored version file, then simulate loss!
        vfile = st1 / "approval" / "replay-store" / f"replay-store.v{orig_gen}.json"
        saved_vbytes = vfile.read_bytes()
        vfile.unlink()

        # Observation of loss on zero-pin R20 witness MUST refuse locally (cannot identify authorized source without any pin)
        # without claiming a committed void; restoring the old store STILL leaves grants unusable until explicit owner resolution!
        with self.assertRaises(_DV.DeviceValidateError) as cm_loss:
            _DV.propose_release(st1, release_source=r2, allow_same_fs_anchor=True, now=t2)
        self.assertEqual(cm_loss.exception.code, "store_missing_rollback")
        self.assertIn("local refusal only", str(cm_loss.exception).lower())
        self.assertIn("shared anchor was not voided", str(cm_loss.exception).lower())
        self.assertNotIn("all standing grants and nonces voided", str(cm_loss.exception).lower())
        w_after_loss = json.loads(anc1.read_text(encoding="utf-8"))
        self.assertEqual(w_after_loss["store_generation"], orig_gen)
        self.assertNotIn("pinned_store_dir_sha256", w_after_loss)
        self.assertNotIn("pinned_state_instance_sha256", w_after_loss)

        # Restore exact prior version file (with the live standing grant!): grants MUST STILL fail closed (`anchor_authority_unpinned`)!
        vfile.write_bytes(saved_vbytes)
        os.chmod(os.fspath(vfile), 0o600)
        app_rec = _sign_approval_record(
            self.advisor_seed,
            {
                "schema_version": 9,
                "record_kind": "standing-application",
                "host": HOST_KEY,
                "signer": self.advisor_key,
                "sig_alg": "ed25519",
                "grant_id": "r22-h2-grant",
                "generation": 1,
                "application_seq": 1,
                "enrollment_nonce": en1["nonce"],
                "baseline_sha256": p1["proposed_sha256"],
                "proposed_sha256": _AE.canonical_sha256(json.loads(g2.decode("utf-8"))),
                "ceremony_class": "ordinary",
            },
        )
        with self.assertRaises(_DV.DeviceValidateError) as cm_restored:
            _DV.accept_release(
                st1,
                release_source=r2,
                record_bytes=app_rec,
                projection_out=proj1,
                allow_same_fs_anchor=True,
                now=t2,
            )
        self.assertEqual(cm_restored.exception.code, "anchor_authority_unpinned")

        # Subcase B: Clean intact R20 witness migrates via owner-signed `--migrate-authority-pin` preserving live grant;
        # byte-identical clone cannot claim authority and gets explicit "local refusal only" error text!
        st2, anc2 = self._init_consented_device("state_r22_h2_mig")
        proj2 = self.td / "r22_h2_proj2.json"
        self._adopt_v1(st2, rel_dir=r1, proj_out=proj2)
        w2 = json.loads(anc2.read_text(encoding="utf-8"))
        w2.pop("pinned_store_dir_sha256", None)
        w2.pop("pinned_state_instance_sha256", None)
        anc2.write_bytes(_AE.jcs_dumps(w2))
        os.chmod(os.fspath(anc2), 0o600)
        (st2 / "consent-authority.json").unlink()

        st2_clone = self.td / "state_r22_h2_mig_clone"
        shutil.copytree(st2, st2_clone, symlinks=True)
        os.chmod(os.fspath(st2_clone), 0o700)
        with self.assertRaises(_DV.DeviceValidateError) as cm_clone_unp:
            _DV.propose_release(st2_clone, release_source=r2, rollback_anchor_path=anc2, allow_same_fs_anchor=True, now=t2)
        self.assertEqual(cm_clone_unp.exception.code, "anchor_authority_unpinned")

        ch_mig = _DV.issue_recovery_nonce_for_device(st2, migrate_authority_pin=True, allow_same_fs_anchor=True, now=t2)
        self.assertTrue(ch_mig["migrate_authority_pin"])
        self.assertTrue(ch_mig["preserve_store"])
        rec_mig = _sign_approval_record(
            self.owner_seed,
            {
                "schema_version": 9,
                "record_kind": "per-change",
                "host": HOST_KEY,
                "signer": self.owner_key,
                "sig_alg": "ed25519",
                "approval_seq": 1,
                "verdict": "accept",
                "ceremony_class": "baseline",
                "nonce": ch_mig["nonce"],
                "proposed_sha256": ch_mig["baseline_sha256"],
                "briefing_sha256": ch_mig["recovery_action_sha256"],
            },
        )
        ok_mig = _DV.recover_approval_store(
            st2,
            record_bytes=rec_mig,
            recovery_epoch=ch_mig["recovery_epoch"],
            migrate_authority_pin=True,
            allow_same_fs_anchor=True,
            now=t2,
        )
        self.assertEqual(ok_mig["status"], "recovered")
        self.assertTrue(ok_mig["store_preserved"])
        # Now ordinary propose in `st2` advances generation; stale `st2_clone` gets explicit local refusal (NOT global void)!
        ok_prop2 = _DV.propose_release(st2, release_source=r2, allow_same_fs_anchor=True, now=t3)
        self.assertEqual(ok_prop2["status"], "proposed")
        with self.assertRaises(_DV.DeviceValidateError) as cm_local:
            _DV.propose_release(st2_clone, release_source=r2, rollback_anchor_path=anc2, allow_same_fs_anchor=True, now=t3)
        self.assertEqual(cm_local.exception.code, "anchor_authority_mismatch")
        msg_local = str(cm_local.exception).lower()
        self.assertIn("local refusal only", msg_local)
        self.assertIn("shared anchor was not voided", msg_local)
        self.assertNotIn("all standing grants and nonces voided", msg_local)

    def test_r22_m1_same_path_different_state_volumes_distinguished_by_instance_pin(self) -> None:
        same_path, anc = self._init_consented_device("state_r22_m1_same_mountpoint")
        g1 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v1"], owner_key=self.owner_key)
        r1 = _cut_release(self.td / "r22_m1_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)
        g2 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v2"], owner_key=self.owner_key)
        r2 = _cut_release(self.td / "r22_m1_r2", kr=self.kr, release_version=2, policy_tar_bytes=self.pt, goal_bytes=g2)
        self._adopt_v1(same_path, rel_dir=r1, proj_out=self.td / "r22_m1_proj.json")

        # Snapshot pre-recovery volume to simulate a stale mount in another namespace appearing at the EXACT SAME path!
        stale_vol = self.td / "r22_m1_stale_vol"
        active_vol = self.td / "r22_m1_active_vol"
        shutil.copytree(same_path, stale_vol, symlinks=True)
        os.chmod(os.fspath(stale_vol), 0o700)

        # Recover active volume at `same_path` (rotating `consent-authority.json` instance token!).
        shutil.rmtree(same_path / "approval")
        t2 = NOW + datetime.timedelta(minutes=5)
        ch = _DV.issue_recovery_nonce_for_device(same_path, rollback_anchor_path=anc, allow_same_fs_anchor=True, now=t2)
        rec = _sign_approval_record(
            self.owner_seed,
            {
                "schema_version": 9,
                "record_kind": "per-change",
                "host": HOST_KEY,
                "signer": self.owner_key,
                "sig_alg": "ed25519",
                "approval_seq": 1,
                "verdict": "accept",
                "ceremony_class": "baseline",
                "nonce": ch["nonce"],
                "proposed_sha256": ch["baseline_sha256"],
                "briefing_sha256": ch["recovery_action_sha256"],
            },
        )
        ok_rec = _DV.recover_approval_store(
            same_path,
            record_bytes=rec,
            recovery_epoch=ch["recovery_epoch"],
            rollback_anchor_path=anc,
            allow_same_fs_anchor=True,
            now=t2,
        )
        self.assertEqual(ok_rec["status"], "recovered")
        raw_anc = _DV._StrictFileRollbackAnchor(anc, expected_host_key=HOST_KEY)
        w_win = raw_anc.read_witness()
        assert isinstance(w_win, dict)
        win_gen = w_win["store_generation"]
        win_sha = w_win["store_sha256"]

        # Mount `stale_vol` at the EXACT SAME PATHNAME `same_path` (identical realpath bytes!) and attempt propose!
        same_path.rename(active_vol)
        stale_vol.rename(same_path)
        try:
            with self.assertRaises(_DV.DeviceValidateError) as cm_same_path:
                _DV.propose_release(same_path, release_source=r2, rollback_anchor_path=anc, allow_same_fs_anchor=True, now=t2)
            self.assertEqual(cm_same_path.exception.code, "anchor_authority_mismatch")
            self.assertIn("local refusal only", str(cm_same_path.exception).lower())
        finally:
            same_path.rename(stale_vol)
            active_vol.rename(same_path)

        # Active volume's exact generation & digest survived untouched (NO global void N+1!), status & propose succeed!
        w_after = raw_anc.read_witness()
        assert isinstance(w_after, dict)
        self.assertEqual(w_after["store_generation"], win_gen)
        self.assertEqual(w_after["store_sha256"], win_sha)
        self.assertEqual(_DV.get_device_status(same_path, rollback_anchor_path=anc, allow_same_fs_anchor=True, now=t2)["status"], "ok")
        self.assertEqual(
            _DV.propose_release(same_path, release_source=r2, rollback_anchor_path=anc, allow_same_fs_anchor=True, now=t2)["status"],
            "proposed",
        )

    def test_r22_m2_surviving_fork_child_does_not_hold_dead_parents_anchor_lock(self) -> None:
        if not hasattr(os, "fork"):
            self.skipTest("POSIX os.fork() unavailable")
        import signal
        import warnings

        _st, anc = self._init_consented_device("state_r22_m2")
        raw_anc = _DV._StrictFileRollbackAnchor(anc, expected_host_key=HOST_KEY)

        r_pid, w_pid = os.pipe()
        p1 = os.fork()
        if p1 == 0:
            # Parent process P1: a background thread acquires `anchor.locked()`, then main thread forks surviving P2,
            # waits for P2 to report its PID, and terminates abruptly (`os._exit(0)`) WITHOUT releasing the lock!
            os.close(r_pid)
            held_evt = threading.Event()

            def _hold_in_other_thread() -> None:
                with raw_anc.locked(timeout_seconds=2.0):
                    held_evt.set()
                    time.sleep(30.0)

            t_hold = threading.Thread(target=_hold_in_other_thread, daemon=True)
            t_hold.start()
            if not held_evt.wait(timeout=2.0):
                os._exit(9)
            with warnings.catch_warnings():
                warnings.simplefilter("ignore", DeprecationWarning)
                p2 = os.fork()
            if p2 == 0:
                # Surviving grandchild P2: stays alive without execing or exiting while P1 dies!
                os.write(w_pid, f"{os.getpid()}\n".encode("ascii"))
                os.close(w_pid)
                time.sleep(10.0)
                os._exit(0)
            os.close(w_pid)
            time.sleep(0.05)
            os._exit(0)

        os.close(w_pid)
        p2_pid = 0
        try:
            buf = b""
            while not buf.endswith(b"\n"):
                chunk = os.read(r_pid, 64)
                if not chunk:
                    break
                buf += chunk
            os.close(r_pid)
            p2_pid = int(buf.decode("ascii").strip())
            _wp1, st1_rc = os.waitpid(p1, 0)
            self.assertTrue(os.WIFEXITED(st1_rc))
            self.assertEqual(os.WEXITSTATUS(st1_rc), 0)
            # Confirm grandchild P2 is STILL ALIVE after P1 died!
            os.kill(p2_pid, 0)
            # Lock MUST be immediately acquirable even while P2 is still alive (inherited lock fd was closed in P2)!
            t0 = time.monotonic()
            with raw_anc.locked(timeout_seconds=0.5):
                elapsed = time.monotonic() - t0
            self.assertLess(elapsed, 0.5)
        finally:
            if p2_pid > 0:
                try:
                    os.kill(p2_pid, signal.SIGKILL)
                except OSError:
                    pass

    def test_r22_m3_intact_store_overflow_guidance_preserves_digest_bound_repair_target_and_redelivery_succeeds(self) -> None:
        st, anc = self._init_consented_device("state_r22_m3")
        g1 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v1"], owner_key=self.owner_key)
        r1 = _cut_release(self.td / "r22_m3_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)
        self._adopt_v1(st, rel_dir=r1, proj_out=self.td / "r22_m3_proj.json")

        raw_anc = _DV._StrictFileRollbackAnchor(anc, expected_host_key=HOST_KEY)
        # Seed a corrupt duplicate-entry ledger (`[old_127[0], *old_127]` = 128 elements, 127 unique) so
        # `--repair-consumed-ledger` recovers all 127 unique nonces + `ch1["nonce"]` = full 128-entry pending ledger!
        old_127 = [f"{106000 + i:064x}" for i in range(127)]
        dup_corrupt = _AE.jcs_dumps({"host_key": HOST_KEY, "consumed_nonces": [old_127[0], *old_127]})
        raw_anc.consumed_nonces_path.write_bytes(dup_corrupt)
        os.chmod(os.fspath(raw_anc.consumed_nonces_path), 0o600)
        raw_anc.mark_consumed_ledger_established()
        expected_target_sha = "sha256:" + hashlib.sha256(dup_corrupt).hexdigest()

        t2 = NOW + datetime.timedelta(minutes=5)
        t3 = NOW + datetime.timedelta(minutes=10)
        ch1 = _DV.issue_recovery_nonce_for_device(st, repair_consumed_ledger=True, allow_same_fs_anchor=True, now=t2)
        self.assertTrue(ch1["preserve_store"])
        self.assertEqual(ch1["target_ledger_sha256"], expected_target_sha)
        rec1 = _sign_approval_record(
            self.owner_seed,
            {
                "schema_version": 9,
                "record_kind": "per-change",
                "host": HOST_KEY,
                "signer": self.owner_key,
                "sig_alg": "ed25519",
                "approval_seq": 1,
                "verdict": "accept",
                "ceremony_class": "baseline",
                "nonce": ch1["nonce"],
                "proposed_sha256": ch1["baseline_sha256"],
                "briefing_sha256": ch1["recovery_action_sha256"],
            },
        )
        with self.assertRaises(RuntimeError):
            _DV.recover_approval_store(
                st,
                record_bytes=rec1,
                recovery_epoch=ch1["recovery_epoch"],
                repair_consumed_ledger=True,
                allow_same_fs_anchor=True,
                now=t2,
                between_witness_and_ledger_hook=lambda: (_ for _ in ()).throw(RuntimeError("cut before repair ledger")),
            )

        # Fresh repair challenge hits 129-entry overflow -> guidance MUST tell operator NOT to move/remove the digest-bound ledger!
        with self.assertRaises(_DV.DeviceValidateError) as cm_ovf:
            _DV.issue_recovery_nonce_for_device(st, repair_consumed_ledger=True, allow_same_fs_anchor=True, now=t3)
        self.assertEqual(cm_ovf.exception.code, "consumed_ledger_capacity_exceeded")
        msg = str(cm_ovf.exception)
        self.assertIn("do NOT move or remove", msg)
        self.assertIn(expected_target_sha, msg)
        self.assertIn("recover --repair-consumed-ledger", msg)

        # Following the exact instruction (keeping live ledger intact in place!) and redelivering `rec1` SUCCEEDS!
        ok_redel = _DV.recover_approval_store(
            st,
            record_bytes=rec1,
            recovery_epoch=ch1["recovery_epoch"],
            repair_consumed_ledger=True,
            allow_same_fs_anchor=True,
            now=t3,
        )
        self.assertEqual(ok_redel["status"], "already_recovered")
        self.assertEqual(raw_anc.read_consumed_nonces(), [*old_127, ch1["nonce"]])
        self.assertTrue(raw_anc.read_witness()["last_consumed_recovery"]["ledger_finalized"])
        self.assertEqual(_DV.get_device_status(st, allow_same_fs_anchor=True, now=t3)["status"], "ok")

    def test_r22_l1_non_utf8_posix_path_bytes_hash_via_fsencode_without_unicode_error(self) -> None:
        raw_bytes_path = os.fsdecode(b"/tmp/tendcf-nonutf8-\xff-dir/approval/replay-store")
        anc_obj = _DV._StrictFileRollbackAnchor(
            self.td / "r22_l1_anc.json",
            expected_host_key=HOST_KEY,
            store_dir=raw_bytes_path,
        )
        got = anc_obj._store_dir_sha256()
        expected = "sha256:" + hashlib.sha256(os.fsencode(os.path.realpath(raw_bytes_path))).hexdigest()
        self.assertEqual(got, expected)
        # UTF-8 path digest remains identical to UTF-8 encoding!
        utf8_path = os.path.realpath(os.fspath(self.td)) + "/utf8-caf\u00e9/approval/replay-store"
        anc_utf8 = _DV._StrictFileRollbackAnchor(
            self.td / "r22_l1_anc2.json",
            expected_host_key=HOST_KEY,
            store_dir=utf8_path,
        )
        self.assertEqual(
            anc_utf8._store_dir_sha256(),
            "sha256:" + hashlib.sha256(os.path.realpath(utf8_path).encode("utf-8")).hexdigest(),
        )

    def test_r23_h1_legacy_r21_challenge_refused_on_first_delivery_and_superseded_by_fresh_nonce(self) -> None:
        st_a, anc = self._init_consented_device("state_r23_h1_a")
        g1 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v1"], owner_key=self.owner_key)
        r1 = _cut_release(self.td / "r23_h1_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)
        self._adopt_v1(st_a, rel_dir=r1, proj_out=self.td / "r23_h1_proj.json")

        # Create a second same-host copy `st_b` sharing the independent anchor `anc`.
        st_b = self.td / "state_r23_h1_b"
        shutil.copytree(st_a, st_b, symlinks=True)
        os.chmod(os.fspath(st_b), 0o700)
        shutil.rmtree(st_a / "approval")
        shutil.rmtree(st_b / "approval")

        # Issue a recovery challenge and strip BOTH destination fields to construct an actual pre-R22 R21 challenge!
        t2 = NOW + datetime.timedelta(minutes=5)
        ch_tmp = _DV.issue_recovery_nonce_for_device(st_a, rollback_anchor_path=anc, allow_same_fs_anchor=True, now=t2)
        w_r21 = json.loads(anc.read_text(encoding="utf-8"))
        w_r21["recovery_challenge"].pop("target_store_dir_sha256", None)
        w_r21["recovery_challenge"].pop("target_state_instance_sha256", None)
        anc.write_bytes(_AE.jcs_dumps(w_r21))
        os.chmod(os.fspath(anc), 0o600)
        (st_a / "consent-authority.pending.json").unlink(missing_ok=True)
        w_r21_before = anc.read_bytes()

        # Sign a valid R21-format owner recovery record (without destination hashes in the action digest).
        r21_action_sha = _DV._recovery_action_digest(
            host_key=HOST_KEY,
            recovery_epoch=ch_tmp["recovery_epoch"],
            nonce=ch_tmp["nonce"],
            baseline_sha256=ch_tmp["baseline_sha256"],
            hwm_sha256=ch_tmp["hwm_sha256"],
            recovery_owners_sha256=ch_tmp["recovery_owners_sha256"],
            reestablish=False,
        )
        r21_rec = _sign_approval_record(
            self.owner_seed,
            {
                "schema_version": 9,
                "record_kind": "per-change",
                "host": HOST_KEY,
                "signer": self.owner_key,
                "sig_alg": "ed25519",
                "approval_seq": 1,
                "verdict": "accept",
                "ceremony_class": "baseline",
                "nonce": ch_tmp["nonce"],
                "proposed_sha256": ch_tmp["baseline_sha256"],
                "briefing_sha256": r21_action_sha,
            },
        )

        # First delivery of the actual R21 challenge MUST refuse in BOTH `st_b` AND `st_a` (`recovery_challenge_legacy`)
        # without mutating witness or creating local approval directories!
        for target_dir in (st_b, st_a):
            with self.assertRaises(_DV.DeviceValidateError) as cm_leg:
                _DV.recover_approval_store(
                    target_dir,
                    record_bytes=r21_rec,
                    recovery_epoch=ch_tmp["recovery_epoch"],
                    rollback_anchor_path=anc,
                    allow_same_fs_anchor=True,
                    now=t2,
                )
            self.assertEqual(cm_leg.exception.code, "recovery_challenge_legacy")
            self.assertFalse((target_dir / "approval").exists())
        self.assertEqual(anc.read_bytes(), w_r21_before)

        # Fresh `recover-nonce` in `st_a` cleanly supersedes the R21 challenge and binds destination pins!
        t3 = NOW + datetime.timedelta(minutes=10)
        ch_new = _DV.issue_recovery_nonce_for_device(st_a, rollback_anchor_path=anc, allow_same_fs_anchor=True, now=t3)
        self.assertIsNotNone(ch_new["target_store_dir_sha256"])
        self.assertIsNotNone(ch_new["target_state_instance_sha256"])
        rec_new = _sign_approval_record(
            self.owner_seed,
            {
                "schema_version": 9,
                "record_kind": "per-change",
                "host": HOST_KEY,
                "signer": self.owner_key,
                "sig_alg": "ed25519",
                "approval_seq": 2,
                "verdict": "accept",
                "ceremony_class": "baseline",
                "nonce": ch_new["nonce"],
                "proposed_sha256": ch_new["baseline_sha256"],
                "briefing_sha256": ch_new["recovery_action_sha256"],
            },
        )
        # Delivery to wrong copy `st_b` is refused; delivery to `st_a` succeeds and records superseded R21 nonce!
        with self.assertRaises(_DV.DeviceValidateError) as cm_wrong:
            _DV.recover_approval_store(
                st_b,
                record_bytes=rec_new,
                recovery_epoch=ch_new["recovery_epoch"],
                rollback_anchor_path=anc,
                allow_same_fs_anchor=True,
                now=t3,
            )
        self.assertEqual(cm_wrong.exception.code, "recovery_destination_mismatch")
        ok = _DV.recover_approval_store(
            st_a,
            record_bytes=rec_new,
            recovery_epoch=ch_new["recovery_epoch"],
            rollback_anchor_path=anc,
            allow_same_fs_anchor=True,
            now=t3,
        )
        self.assertEqual(ok["status"], "recovered")
        raw_anc = _DV._StrictFileRollbackAnchor(anc, expected_host_key=HOST_KEY)
        self.assertEqual(ch_new["recovery_epoch"], ch_tmp["recovery_epoch"] + 1)
        self.assertIn(ch_new["nonce"], raw_anc.read_consumed_nonces())
        # Replaying the superseded R21 record after fresh recovery MUST fail closed!
        with self.assertRaises(_DV.DeviceValidateError):
            _DV.recover_approval_store(
                st_a,
                record_bytes=r21_rec,
                recovery_epoch=ch_tmp["recovery_epoch"],
                rollback_anchor_path=anc,
                allow_same_fs_anchor=True,
                now=t3,
            )

    def test_r23_h2_inflight_r21_actuation_crosses_upgrade_via_authority_migration_on_both_sides_of_promotion(self) -> None:
        g1 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v1"], owner_key=self.owner_key)
        r1 = _cut_release(self.td / "r23_h2_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)
        g2 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v2"], owner_key=self.owner_key)
        r2 = _cut_release(self.td / "r23_h2_r2", kr=self.kr, release_version=2, policy_tar_bytes=self.pt, goal_bytes=g2)
        t2 = NOW + datetime.timedelta(minutes=5)
        t3 = NOW + datetime.timedelta(minutes=10)

        def _crash() -> None:
            raise RuntimeError("simulated power cut during actuation")

        # Test ALL 3 crash cuts: Cut 1 (before HWM/promotion), Cut 2a (after HWM, before current swap -> roll-forward),
        # and Cut 2b (after HWM + current swap, before reconcile)!
        for label, hook_kw, expect_applied, expect_v2 in (
            ("cut1_pre_promote", "before_apply_hook", False, False),
            ("cut2a_post_hwm_pre_swap", "after_hwm_hook", True, True),
            ("cut2b_post_swap", "after_current_swap_hook", True, True),
        ):
            st, anc = self._init_consented_device(f"state_r23_h2_{label}")
            proj = self.td / f"r23_h2_{label}_proj.json"
            self._adopt_v1(st, rel_dir=r1, proj_out=proj)
            prop2 = _DV.propose_release(st, release_source=r2, allow_same_fs_anchor=True, now=t2)
            rec2 = _sign_approval_record(
                self.owner_seed,
                {
                    "schema_version": 9,
                    "record_kind": "per-change",
                    "host": HOST_KEY,
                    "signer": self.owner_key,
                    "sig_alg": "ed25519",
                    "approval_seq": 2,
                    "verdict": "accept",
                    "ceremony_class": "ordinary",
                    "nonce": prop2["nonce"],
                    "baseline_sha256": prop2["baseline_sha256"],
                    "proposed_sha256": prop2["proposed_sha256"],
                    "briefing_sha256": prop2["briefing_sha256"],
                },
            )
            with self.assertRaisesRegex(RuntimeError, "simulated power cut"):
                _DV.accept_release(
                    st,
                    release_source=r2,
                    record_bytes=rec2,
                    projection_out=proj,
                    allow_same_fs_anchor=True,
                    now=t2,
                    **{hook_kw: _crash},
                )

            # Simulate R21->R22/R23 upgrade right across the reboot: strip `pinned_state_instance_sha256` & token file!
            w_r21 = json.loads(anc.read_text(encoding="utf-8"))
            orig_pinned_base = w_r21["pinned_baseline_sha256"]
            orig_pinned_hwm = w_r21["pinned_hwm"]
            orig_pinned_owners = w_r21["pinned_owners"]
            w_r21.pop("pinned_state_instance_sha256", None)
            anc.write_bytes(_AE.jcs_dumps(w_r21))
            os.chmod(os.fspath(anc), 0o600)
            (st / "consent-authority.json").unlink()

            # Direct reconcile before authority migration refuses (`anchor_authority_unpinned`);
            # ordinary `recover-nonce` without `--migrate-authority-pin` refuses (`pending_actuation_unreconciled`)!
            with self.assertRaises(_DV.DeviceValidateError) as cm_rec:
                _DV.reconcile_device_actuation(st, applied="auto", allow_same_fs_anchor=True)
            self.assertEqual(cm_rec.exception.code, "anchor_authority_unpinned")

            # Owner-authenticated `--migrate-authority-pin` pins the EXACT pending store while preserving `pending_actuation`!
            ch_mig = _DV.issue_recovery_nonce_for_device(st, migrate_authority_pin=True, allow_same_fs_anchor=True, now=t3)
            self.assertTrue(ch_mig["migrate_authority_pin"])
            self.assertTrue(ch_mig["preserve_store"])
            rec_mig = _sign_approval_record(
                self.owner_seed,
                {
                    "schema_version": 9,
                    "record_kind": "per-change",
                    "host": HOST_KEY,
                    "signer": self.owner_key,
                    "sig_alg": "ed25519",
                    "approval_seq": 3,
                    "verdict": "accept",
                    "ceremony_class": "baseline",
                    "nonce": ch_mig["nonce"],
                    "proposed_sha256": ch_mig["baseline_sha256"],
                    "briefing_sha256": ch_mig["recovery_action_sha256"],
                },
            )
            ok_mig = _DV.recover_approval_store(
                st,
                record_bytes=rec_mig,
                recovery_epoch=ch_mig["recovery_epoch"],
                migrate_authority_pin=True,
                allow_same_fs_anchor=True,
                now=t3,
            )
            self.assertEqual(ok_mig["status"], "recovered")
            self.assertTrue(ok_mig["store_preserved"])
            # Pre-reconciliation witness baseline/HWM/owners MUST be preserved verbatim while authority pins are added!
            w_mig = json.loads(anc.read_text(encoding="utf-8"))
            self.assertEqual(w_mig["pinned_baseline_sha256"], orig_pinned_base)
            self.assertEqual(w_mig["pinned_hwm"], orig_pinned_hwm)
            self.assertEqual(w_mig["pinned_owners"], orig_pinned_owners)
            self.assertIn("pinned_store_dir_sha256", w_mig)
            self.assertIn("pinned_state_instance_sha256", w_mig)

            # Normal reconciliation now completes cleanly on BOTH sides of promotion!
            rec_res = _DV.reconcile_device_actuation(st, applied="auto", allow_same_fs_anchor=True)
            self.assertEqual(rec_res["status"], "promoted" if expect_applied else "aborted")
            self.assertEqual(rec_res["applied_on_device"], expect_applied)
            st_status = _DV.get_device_status(st, allow_same_fs_anchor=True, now=t3)
            self.assertEqual(st_status["status"], "ok")
            self.assertIsNone(st_status["approval_store"].get("pending_actuation"))
            self.assertFalse(st_status["approval_store"].get("has_pending_actuation", False))
            if expect_v2:
                self.assertEqual(st_status["approval_store"]["applied_baseline_sha256"], prop2["proposed_sha256"])
                self.assertIn("--v2", proj.read_text(encoding="utf-8"))
            else:
                self.assertEqual(st_status["approval_store"]["applied_baseline_sha256"], prop2["baseline_sha256"])
                self.assertIn("--v1", proj.read_text(encoding="utf-8"))

    def test_r23_h3_post_rotation_same_path_snapshot_cannot_void_winner_after_ordinary_generation_advance(self) -> None:
        same_path, anc = self._init_consented_device("state_r23_h3_same_path")
        g1 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v1"], owner_key=self.owner_key)
        r1 = _cut_release(self.td / "r23_h3_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)
        g2 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v2"], owner_key=self.owner_key)
        r2 = _cut_release(self.td / "r23_h3_r2", kr=self.kr, release_version=2, policy_tar_bytes=self.pt, goal_bytes=g2)
        self._adopt_v1(same_path, rel_dir=r1, proj_out=self.td / "r23_h3_proj.json")

        # Recover at `same_path` (rotating `consent-authority.json`).
        shutil.rmtree(same_path / "approval")
        t2 = NOW + datetime.timedelta(minutes=5)
        t3 = NOW + datetime.timedelta(minutes=10)
        ch = _DV.issue_recovery_nonce_for_device(same_path, rollback_anchor_path=anc, allow_same_fs_anchor=True, now=t2)
        rec = _sign_approval_record(
            self.owner_seed,
            {
                "schema_version": 9,
                "record_kind": "per-change",
                "host": HOST_KEY,
                "signer": self.owner_key,
                "sig_alg": "ed25519",
                "approval_seq": 1,
                "verdict": "accept",
                "ceremony_class": "baseline",
                "nonce": ch["nonce"],
                "proposed_sha256": ch["baseline_sha256"],
                "briefing_sha256": ch["recovery_action_sha256"],
            },
        )
        self.assertEqual(
            _DV.recover_approval_store(
                same_path,
                record_bytes=rec,
                recovery_epoch=ch["recovery_epoch"],
                rollback_anchor_path=anc,
                allow_same_fs_anchor=True,
                now=t2,
            )["status"],
            "recovered",
        )

        # Take a snapshot AFTER recovery token rotation (carrying the EXACT active token AND exact same pathname)!
        post_rot_snap = self.td / "r23_h3_post_rot_snap"
        active_vol = self.td / "r23_h3_active_vol"
        shutil.copytree(same_path, post_rot_snap, symlinks=True)
        os.chmod(os.fspath(post_rot_snap), 0o700)
        self.assertEqual(
            (post_rot_snap / "consent-authority.json").read_bytes(),
            (same_path / "consent-authority.json").read_bytes(),
        )

        # Ordinary generation advance on active volume rotates the authority token via two-phase commit!
        prop_win = _DV.propose_release(same_path, release_source=r2, rollback_anchor_path=anc, allow_same_fs_anchor=True, now=t3)
        self.assertEqual(prop_win["status"], "proposed")
        raw_anc = _DV._StrictFileRollbackAnchor(anc, expected_host_key=HOST_KEY)
        w_win = raw_anc.read_witness()
        assert isinstance(w_win, dict)
        win_gen = w_win["store_generation"]
        win_sha = w_win["store_sha256"]

        # Mount `post_rot_snap` at the EXACT SAME PATHNAME `same_path` and try `propose` AND `run_converge`!
        same_path.rename(active_vol)
        post_rot_snap.rename(same_path)
        try:
            with self.assertRaises(_DV.DeviceValidateError) as cm_snap_prop:
                _DV.propose_release(same_path, release_source=r2, rollback_anchor_path=anc, allow_same_fs_anchor=True, now=t3)
            self.assertEqual(cm_snap_prop.exception.code, "anchor_authority_mismatch")
            self.assertIn("local refusal only", str(cm_snap_prop.exception).lower())
            self.assertIn("shared anchor was not voided", str(cm_snap_prop.exception).lower())

            snap_proj = self.td / "r23_h3_snap_proj.json"
            with self.assertRaises(_DV.DeviceValidateError) as cm_snap_run:
                _DV.run_converge(
                    same_path,
                    projection_out=snap_proj,
                    command=[sys.executable, "-c", "pass"],
                    rollback_anchor_path=anc,
                    allow_same_fs_anchor=True, verified_policy_env_contract=True,
                )
            self.assertEqual(cm_snap_run.exception.code, "anchor_authority_mismatch")
            self.assertFalse(snap_proj.exists())
        finally:
            same_path.rename(post_rot_snap)
            active_vol.rename(same_path)

        # Winner's EXACT generation & digest MUST survive untouched (NO global void!), and winner continues normally!
        w_after = raw_anc.read_witness()
        assert isinstance(w_after, dict)
        self.assertEqual(w_after["store_generation"], win_gen)
        self.assertEqual(w_after["store_sha256"], win_sha)
        self.assertEqual(_DV.get_device_status(same_path, rollback_anchor_path=anc, allow_same_fs_anchor=True, now=t3)["status"], "ok")
        self.assertEqual(
            _DV.propose_release(same_path, release_source=r2, rollback_anchor_path=anc, allow_same_fs_anchor=True, now=t3)["status"],
            "proposed",
        )

    def test_r23_h4_r21_partial_pin_blocks_wrong_path_void_and_whole_dir_loss_durably_voids_across_restoration(self) -> None:
        g1 = _goal_bytes(
            policy_tar_bytes=self.pt,
            service_cmd=["/usr/bin/demo", "--v1"],
            owner_key=self.owner_key,
            advisor_key=self.advisor_key,
        )
        r1 = _cut_release(self.td / "r23_h4_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)
        g2 = _goal_bytes(
            policy_tar_bytes=self.pt,
            service_cmd=["/usr/bin/demo", "--v2"],
            owner_key=self.owner_key,
            advisor_key=self.advisor_key,
        )
        r2 = _cut_release(self.td / "r23_h4_r2", kr=self.kr, release_version=2, policy_tar_bytes=self.pt, goal_bytes=g2)
        t2 = NOW + datetime.timedelta(minutes=5)

        # Subcase A: R21 witness (has `pinned_store_dir_sha256`, lacks `pinned_state_instance_sha256`).
        st_r21, anc_r21 = self._init_consented_device("state_r23_h4_r21")
        proj1 = self.td / "r23_h4_proj1.json"
        self._adopt_v1(st_r21, rel_dir=r1, proj_out=proj1)
        w_r21 = json.loads(anc_r21.read_text(encoding="utf-8"))
        orig_gen = w_r21["store_generation"]
        orig_sha = w_r21["store_sha256"]
        w_r21.pop("pinned_state_instance_sha256", None)
        self.assertIn("pinned_store_dir_sha256", w_r21)
        anc_r21.write_bytes(_AE.jcs_dumps(w_r21))
        os.chmod(os.fspath(anc_r21), 0o600)
        (st_r21 / "consent-authority.json").unlink()

        # 1. Wrong-path clone contradicting R21's `pinned_store_dir_sha256` MUST NOT void `anc_r21`!
        st_wrong = self.td / "state_r23_h4_wrong_clone"
        shutil.copytree(st_r21, st_wrong, symlinks=True)
        os.chmod(os.fspath(st_wrong), 0o700)
        shutil.rmtree(st_wrong / "approval")
        with self.assertRaises(_DV.DeviceValidateError) as cm_wrong:
            _DV.propose_release(st_wrong, release_source=r2, rollback_anchor_path=anc_r21, allow_same_fs_anchor=True, now=t2)
        self.assertEqual(cm_wrong.exception.code, "approval_store_lost")
        self.assertIn("local refusal only", str(cm_wrong.exception).lower())
        self.assertIn("shared anchor was not voided", str(cm_wrong.exception).lower())
        w_check = json.loads(anc_r21.read_text(encoding="utf-8"))
        self.assertEqual(w_check["store_generation"], orig_gen)
        self.assertEqual(w_check["store_sha256"], orig_sha)

        # 2. Whole-directory loss on the matching R21 directory MUST durably void `anc_r21` to `orig_gen + 1`
        #    WITHOUT creating local `approval/`, so restoring `approval/` cannot preserve grants via migration!
        backup_app = self.td / "r23_h4_backup_app"
        shutil.copytree(st_r21 / "approval", backup_app, symlinks=True)
        shutil.rmtree(st_r21 / "approval")
        with self.assertRaises(_DV.DeviceValidateError) as cm_dir_loss:
            _DV.propose_release(st_r21, release_source=r2, rollback_anchor_path=anc_r21, allow_same_fs_anchor=True, now=t2)
        self.assertEqual(cm_dir_loss.exception.code, "approval_store_lost")
        self.assertFalse((st_r21 / "approval").exists())
        w_voided = json.loads(anc_r21.read_text(encoding="utf-8"))
        self.assertEqual(w_voided["store_generation"], orig_gen + 1)
        self.assertNotIn("pinned_state_instance_sha256", w_voided)

        # Restoring the old `approval/` directory MUST NOT allow `--migrate-authority-pin`!
        shutil.copytree(backup_app, st_r21 / "approval", symlinks=True)
        os.chmod(os.fspath(st_r21 / "approval"), 0o700)
        os.chmod(os.fspath(st_r21 / "approval" / "replay-store"), 0o700)
        with self.assertRaises(_DV.DeviceValidateError) as cm_mig:
            _DV.issue_recovery_nonce_for_device(st_r21, migrate_authority_pin=True, allow_same_fs_anchor=True, now=t2)
        self.assertEqual(cm_mig.exception.code, "store_not_intact_for_migration")

        # Subcase B: Fully pinned R23 witness — whole `approval/` + `consent-enrolled.json` deleted & observed via `run_converge`!
        st_full, anc_full = self._init_consented_device("state_r23_h4_full")
        proj2 = self.td / "r23_h4_proj2.json"
        self._adopt_v1(st_full, rel_dir=r1, proj_out=proj2)
        w_full = json.loads(anc_full.read_text(encoding="utf-8"))
        full_gen = w_full["store_generation"]
        backup_app2 = self.td / "r23_h4_backup_app2"
        shutil.copytree(st_full / "approval", backup_app2, symlinks=True)
        saved_enrolled = (st_full / "consent-enrolled.json").read_bytes()
        shutil.rmtree(st_full / "approval")
        (st_full / "consent-enrolled.json").unlink()
        with self.assertRaises(_DV.DeviceValidateError) as cm_run_loss:
            _DV.run_converge(
                st_full,
                projection_out=proj2,
                command=[sys.executable, "-c", "pass"],
                rollback_anchor_path=anc_full,
                allow_same_fs_anchor=True, verified_policy_env_contract=True,
            )
        self.assertEqual(cm_run_loss.exception.code, "approval_store_lost")
        self.assertFalse((st_full / "approval").exists())
        w_full_after = json.loads(anc_full.read_text(encoding="utf-8"))
        self.assertEqual(w_full_after["store_generation"], full_gen + 1)

        # Restoring old `approval/` + `consent-enrolled.json` still fails closed in `run_converge`!
        shutil.copytree(backup_app2, st_full / "approval", symlinks=True)
        os.chmod(os.fspath(st_full / "approval"), 0o700)
        os.chmod(os.fspath(st_full / "approval" / "replay-store"), 0o700)
        (st_full / "consent-enrolled.json").write_bytes(saved_enrolled)
        os.chmod(os.fspath(st_full / "consent-enrolled.json"), 0o600)
        with self.assertRaises(_DV.DeviceValidateError) as cm_run_restored:
            _DV.run_converge(
                st_full,
                projection_out=proj2,
                command=[sys.executable, "-c", "pass"],
                rollback_anchor_path=anc_full,
                allow_same_fs_anchor=True, verified_policy_env_contract=True,
            )
        self.assertIn(cm_run_restored.exception.code, ("store_missing_rollback", "store_voided", "store_rollback_detected"))

    def test_r23_h5_volume_swap_before_anchor_lock_refused_without_writing_token_into_replacement(self) -> None:
        mount_path, anc = self._init_consented_device("state_r23_h5_mount")
        g1 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v1"], owner_key=self.owner_key)
        r1 = _cut_release(self.td / "r23_h5_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)
        self._adopt_v1(mount_path, rel_dir=r1, proj_out=self.td / "r23_h5_proj.json")

        # Prepare a rogue replacement state volume `vol_evil` lacking the pending authority token!
        vol_evil = self.td / "r23_h5_vol_evil"
        vol_saved = self.td / "r23_h5_vol_saved"
        shutil.copytree(mount_path, vol_evil, symlinks=True)
        os.chmod(os.fspath(vol_evil), 0o700)
        shutil.rmtree(vol_evil / "approval")
        (vol_evil / "consent-authority.json").unlink(missing_ok=True)
        (vol_evil / "consent-authority.pending.json").unlink(missing_ok=True)

        # Lose store in `mount_path` and issue destination-bound recovery challenge.
        shutil.rmtree(mount_path / "approval")
        t2 = NOW + datetime.timedelta(minutes=5)
        ch = _DV.issue_recovery_nonce_for_device(mount_path, rollback_anchor_path=anc, allow_same_fs_anchor=True, now=t2)
        rec = _sign_approval_record(
            self.owner_seed,
            {
                "schema_version": 9,
                "record_kind": "per-change",
                "host": HOST_KEY,
                "signer": self.owner_key,
                "sig_alg": "ed25519",
                "approval_seq": 1,
                "verdict": "accept",
                "ceremony_class": "baseline",
                "nonce": ch["nonce"],
                "proposed_sha256": ch["baseline_sha256"],
                "briefing_sha256": ch["recovery_action_sha256"],
            },
        )
        w_before = anc.read_bytes()

        # Swap `vol_evil` onto `mount_path` right AFTER pre-lock validation and right BEFORE acquiring `anchor.locked()`!
        orig_locked = _DV._StrictFileRollbackAnchor.locked
        swapped = [False]

        @contextlib.contextmanager
        def _swap_before_anchor_lock(self_anc: Any, *args: Any, **kwargs: Any) -> Any:
            if not swapped[0]:
                swapped[0] = True
                mount_path.rename(vol_saved)
                vol_evil.rename(mount_path)
            with orig_locked(self_anc, *args, **kwargs):
                yield

        try:
            from unittest import mock

            with mock.patch.object(_DV._StrictFileRollbackAnchor, "locked", _swap_before_anchor_lock):
                with self.assertRaises(_DV.DeviceValidateError) as cm_swap:
                    _DV.recover_approval_store(
                        mount_path,
                        record_bytes=rec,
                        recovery_epoch=ch["recovery_epoch"],
                        rollback_anchor_path=anc,
                        allow_same_fs_anchor=True,
                        now=t2,
                    )
            self.assertEqual(cm_swap.exception.code, "recovery_destination_mismatch")
            self.assertTrue(swapped[0])
            # Rogue replacement currently at `mount_path` MUST NOT have received `consent-authority.json` or any candidate store!
            self.assertFalse((mount_path / "consent-authority.json").exists())
            self.assertFalse((mount_path / "approval").exists())
            # Independent anchor witness MUST remain byte-for-byte untouched!
            self.assertEqual(anc.read_bytes(), w_before)
        finally:
            if swapped[0]:
                mount_path.rename(vol_evil)
                vol_saved.rename(mount_path)

    def test_r23_m1_non_authoritative_clone_with_intact_matching_store_refused_by_run_immediately_after_migration(self) -> None:
        st_win, anc = self._init_consented_device("state_r23_m1_win")
        g1 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v1"], owner_key=self.owner_key)
        r1 = _cut_release(self.td / "r23_m1_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)
        self._adopt_v1(st_win, rel_dir=r1, proj_out=self.td / "r23_m1_win_proj.json")

        # Strip pins to simulate pre-migration state, then clone `st_win` to `st_clone` with byte-identical intact store!
        w_unp = json.loads(anc.read_text(encoding="utf-8"))
        w_unp.pop("pinned_store_dir_sha256", None)
        w_unp.pop("pinned_state_instance_sha256", None)
        anc.write_bytes(_AE.jcs_dumps(w_unp))
        os.chmod(os.fspath(anc), 0o600)
        (st_win / "consent-authority.json").unlink()

        st_clone = self.td / "state_r23_m1_clone"
        shutil.copytree(st_win, st_clone, symlinks=True)
        os.chmod(os.fspath(st_clone), 0o700)

        # Preservation migration on `st_win`: store generation, digest, goal, & HWM STAY IDENTICAL to `st_clone`!
        t2 = NOW + datetime.timedelta(minutes=5)
        ch = _DV.issue_recovery_nonce_for_device(st_win, migrate_authority_pin=True, allow_same_fs_anchor=True, now=t2)
        rec = _sign_approval_record(
            self.owner_seed,
            {
                "schema_version": 9,
                "record_kind": "per-change",
                "host": HOST_KEY,
                "signer": self.owner_key,
                "sig_alg": "ed25519",
                "approval_seq": 1,
                "verdict": "accept",
                "ceremony_class": "baseline",
                "nonce": ch["nonce"],
                "proposed_sha256": ch["baseline_sha256"],
                "briefing_sha256": ch["recovery_action_sha256"],
            },
        )
        ok = _DV.recover_approval_store(
            st_win,
            record_bytes=rec,
            recovery_epoch=ch["recovery_epoch"],
            migrate_authority_pin=True,
            allow_same_fs_anchor=True,
            now=t2,
        )
        self.assertEqual(ok["status"], "recovered")
        self.assertTrue(ok["store_preserved"])

        # IMMEDIATELY after migration (BEFORE any new proposal!), `run_converge` on losing `st_clone` MUST refuse
        # WITHOUT writing projection or launching command!
        clone_proj = self.td / "r23_m1_clone_proj.json"
        ran_marker = self.td / "r23_m1_ran.txt"
        with self.assertRaises(_DV.DeviceValidateError) as cm_run:
            _DV.run_converge(
                st_clone,
                projection_out=clone_proj,
                command=[sys.executable, "-c", f"open({str(ran_marker)!r}, 'w').write('ran')"],
                rollback_anchor_path=anc,
                allow_same_fs_anchor=True, verified_policy_env_contract=True,
            )
        self.assertEqual(cm_run.exception.code, "anchor_authority_mismatch")
        self.assertIn("local refusal only", str(cm_run.exception).lower())
        self.assertFalse(clone_proj.exists())
        self.assertFalse(ran_marker.exists())

        # Winner `st_win` converges cleanly!
        win_proj = self.td / "r23_m1_win_run_proj.json"
        rc, res = _DV.run_converge(
            st_win,
            projection_out=win_proj,
            command=[sys.executable, "-c", "pass"],
            rollback_anchor_path=anc,
            allow_same_fs_anchor=True, verified_policy_env_contract=True,
        )
        self.assertEqual(rc, 0)
        self.assertEqual(res["status"], "ok")
        self.assertTrue(win_proj.exists())

    def test_r23_m2_transient_token_read_error_preserves_provisioning_token_byte_for_byte(self) -> None:
        st, anc = self._init_consented_device("state_r23_m2")
        g1 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v1"], owner_key=self.owner_key)
        r1 = _cut_release(self.td / "r23_m2_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)

        # Write immutable provisioning intent + initial `consent-authority.json`.
        raw_anc = _DV._StrictFileRollbackAnchor(
            anc,
            expected_host_key=HOST_KEY,
            store_dir=st / "approval" / "replay-store",
            state_dir=st,
        )
        raw_anc.begin_provisioning(pinned_owners=[self.owner_key], pinned_baseline_sha256=None, pinned_hwm=None)
        tok_path = st / "consent-authority.json"
        self.assertTrue(tok_path.exists())
        orig_tok_bytes = tok_path.read_bytes()

        # Inject a transient `EIO` reading `consent-authority.json`: retry MUST fail (`state_authority_unreadable`)
        # and preserve `consent-authority.json` byte-for-byte!
        orig_read_at = _DV._AE._read_regular_file_at

        def _fail_token_eio(dfd: int, name: str, *args: Any, **kwargs: Any) -> bytes:
            if name == "consent-authority.json":
                raise OSError(errno.EIO, "transient storage I/O error")
            return orig_read_at(dfd, name, *args, **kwargs)

        from unittest import mock

        with mock.patch.object(_DV._AE, "_read_regular_file_at", _fail_token_eio):
            with self.assertRaises(_DV._AE.StoreRollbackError) as cm_eio:
                raw_anc.begin_provisioning(pinned_owners=[self.owner_key], pinned_baseline_sha256=None, pinned_hwm=None)
        self.assertEqual(cm_eio.exception.code, "state_authority_unreadable")
        self.assertEqual(tok_path.read_bytes(), orig_tok_bytes)

        # Once storage is healthy again, retrying provisioning and proposing v1 SUCCEED cleanly!
        raw_anc.begin_provisioning(pinned_owners=[self.owner_key], pinned_baseline_sha256=None, pinned_hwm=None)
        self.assertEqual(tok_path.read_bytes(), orig_tok_bytes)
        prop1 = _DV.propose_release(st, release_source=r1, allow_same_fs_anchor=True, now=NOW)
        self.assertEqual(prop1["status"], "proposed")

    def test_r23_m3_fork_during_anchor_lock_acquisition_does_not_inherit_unregistered_fd(self) -> None:
        if not hasattr(os, "fork"):
            self.skipTest("POSIX os.fork() unavailable")
        import select
        import signal
        import threading
        import warnings
        from unittest import mock

        _st, anc = self._init_consented_device("state_r23_m3")
        raw_anc = _DV._StrictFileRollbackAnchor(anc, expected_host_key=HOST_KEY)

        r_pid, w_pid = os.pipe()
        p1 = os.fork()
        if p1 == 0:
            os.close(r_pid)
            try:
                os.setpgrp()
                orig_open = os.open
                open_entered = threading.Event()
                fork_started = threading.Event()
                gc_pid_box: list[int] = []

                def _fork_worker() -> None:
                    open_entered.wait(timeout=5.0)
                    fork_started.set()
                    with warnings.catch_warnings():
                        warnings.simplefilter("ignore", DeprecationWarning)
                        p2 = os.fork()
                    if p2 == 0:
                        os.close(w_pid)
                        time.sleep(30.0)
                        os._exit(0)
                    gc_pid_box.append(p2)

                def _wrapped_open(path: Any, flags: int, *args: Any, **kwargs: Any) -> int:
                    fd_out = orig_open(path, flags, *args, **kwargs)
                    if path == raw_anc.lock_path.name:
                        open_entered.set()
                        fork_started.wait(timeout=2.0)
                        time.sleep(0.05)
                    return fd_out

                tf = threading.Thread(target=_fork_worker)
                tf.start()
                with mock.patch.object(os, "open", _wrapped_open):
                    with raw_anc.locked(timeout_seconds=5.0):
                        tf.join(timeout=5.0)
                        os.write(w_pid, f"{gc_pid_box[0]}\n".encode("ascii"))
                        os.close(w_pid)
                        os._exit(0)
            except BaseException:
                os._exit(99)

        os.close(w_pid)
        gc_pid = 0
        p1_reaped = False
        try:
            ready, _, _ = select.select([r_pid], [], [], 5.0)
            self.assertTrue(ready, "timed out waiting for child process during anchor lock acquisition")
            raw = os.read(r_pid, 64).decode("ascii").strip()
            deadline = time.monotonic() + 5.0
            st1 = -1
            while time.monotonic() < deadline:
                wpid, wstatus = os.waitpid(p1, os.WNOHANG)
                if wpid == p1:
                    st1 = wstatus
                    p1_reaped = True
                    break
                time.sleep(0.02)
            self.assertTrue(p1_reaped, "timed out waiting for forked parent process to exit")
            self.assertEqual(st1, 0)
            gc_pid = int(raw)
            os.kill(gc_pid, 0)  # Grandchild is still alive!
            with raw_anc.locked(timeout_seconds=1.0):
                pass
        finally:
            try:
                os.close(r_pid)
            except OSError:
                pass
            for target_pg in (-p1,):
                try:
                    os.kill(target_pg, signal.SIGKILL)
                except OSError:
                    pass
            if gc_pid > 0:
                try:
                    os.kill(gc_pid, signal.SIGKILL)
                except OSError:
                    pass
            if not p1_reaped:
                try:
                    os.kill(p1, signal.SIGKILL)
                except OSError:
                    pass
                try:
                    os.waitpid(p1, 0)
                except OSError:
                    pass

    def test_r23_l1_non_ascii_pending_authority_metadata_returns_structured_destination_mismatch(self) -> None:
        st, anc = self._init_consented_device("state_r23_l1")
        g1 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v1"], owner_key=self.owner_key)
        r1 = _cut_release(self.td / "r23_l1_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)
        self._adopt_v1(st, rel_dir=r1, proj_out=self.td / "r23_l1_proj.json")
        shutil.rmtree(st / "approval")

        t2 = NOW + datetime.timedelta(minutes=5)
        ch = _DV.issue_recovery_nonce_for_device(st, rollback_anchor_path=anc, allow_same_fs_anchor=True, now=t2)
        rec = _sign_approval_record(
            self.owner_seed,
            {
                "schema_version": 9,
                "record_kind": "per-change",
                "host": HOST_KEY,
                "signer": self.owner_key,
                "sig_alg": "ed25519",
                "approval_seq": 1,
                "verdict": "accept",
                "ceremony_class": "baseline",
                "nonce": ch["nonce"],
                "proposed_sha256": ch["baseline_sha256"],
                "briefing_sha256": ch["recovery_action_sha256"],
            },
        )
        # Overwrite `consent-authority.pending.json` with non-ASCII `host_key` and `nonce`!
        pend_path = st / "consent-authority.pending.json"
        for bad_doc in (
            {"schema_version": 1, "host_key": "ed25519:caf\u00e9", "nonce": ch["nonce"], "instance_id": "a" * 64},
            {"schema_version": 1, "host_key": HOST_KEY, "nonce": "n\u00f8nce-non-ascii", "instance_id": "a" * 64},
        ):
            pend_path.write_bytes(json.dumps(bad_doc, ensure_ascii=False).encode("utf-8"))
            os.chmod(os.fspath(pend_path), 0o600)
            with self.assertRaises(_DV.DeviceValidateError) as cm_bad:
                _DV.recover_approval_store(
                    st,
                    record_bytes=rec,
                    recovery_epoch=ch["recovery_epoch"],
                    rollback_anchor_path=anc,
                    allow_same_fs_anchor=True,
                    now=t2,
                )
            self.assertEqual(cm_bad.exception.code, "recovery_destination_mismatch")

    @staticmethod
    def _snapshot_tree_bytes(root: Path) -> dict[str, bytes | str]:
        snap: dict[str, bytes | str] = {}
        for dirpath, dirnames, filenames in os.walk(os.fspath(root)):
            dirnames.sort()
            filenames.sort()
            rel_dir = os.path.relpath(dirpath, os.fspath(root))
            for d in dirnames:
                p = Path(dirpath) / d
                rel = d if rel_dir == "." else f"{rel_dir}/{d}"
                snap[rel + "/"] = os.readlink(os.fspath(p)) if p.is_symlink() else "DIR"
            for f in filenames:
                p = Path(dirpath) / f
                rel = f if rel_dir == "." else f"{rel_dir}/{f}"
                snap[rel] = os.readlink(os.fspath(p)) if p.is_symlink() else p.read_bytes()
        return snap

    def test_r24_h1_inconclusive_dir_lookup_does_not_void_healthy_store(self) -> None:
        from unittest import mock

        st, anc = self._init_consented_device("state_r24_h1")
        g1 = _goal_bytes(
            policy_tar_bytes=self.pt,
            service_cmd=["/usr/bin/demo", "--v1"],
            owner_key=self.owner_key,
            advisor_key=self.advisor_key,
        )
        r1 = _cut_release(self.td / "r24_h1_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)
        g2 = _goal_bytes(
            policy_tar_bytes=self.pt,
            service_cmd=["/usr/bin/demo", "--v2"],
            owner_key=self.owner_key,
            advisor_key=self.advisor_key,
        )
        r2 = _cut_release(self.td / "r24_h1_r2", kr=self.kr, release_version=2, policy_tar_bytes=self.pt, goal_bytes=g2)
        proj = self.td / "r24_h1_proj.json"
        self._adopt_v1(st, rel_dir=r1, proj_out=proj)
        en = _DV.issue_enrollment_nonce_for_device(
            st,
            grant_id="r24-h1-grant",
            mode="standing-approval",
            covered_signers=[self.advisor_key],
            grant_class="ordinary",
            developer_mode=False,
            ceremony_level="ordinary",
            not_after="2027-01-01T00:00:00Z",
            allow_same_fs_anchor=True,
            now=NOW,
        )
        en_rec = _sign_approval_record(
            self.owner_seed,
            {
                "schema_version": 9,
                "record_kind": "standing-enrollment",
                "host": HOST_KEY,
                "signer": self.owner_key,
                "sig_alg": "ed25519",
                "grant_id": "r24-h1-grant",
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
        _DV.enroll_standing_grant(st, record_bytes=en_rec, allow_same_fs_anchor=True, now=NOW)
        anc_before = anc.read_bytes()

        orig_lstat = os.lstat

        for fail_name in ("approval", "replay-store"):
            def _eio_lstat(path: Any, *args: Any, **kwargs: Any) -> os.stat_result:
                if path == fail_name and kwargs.get("dir_fd") is not None:
                    raise OSError(errno.EIO, f"transient EIO on {fail_name}")
                return orig_lstat(path, *args, **kwargs)

            with mock.patch.object(os, "lstat", _eio_lstat):
                with self.assertRaises(_DV.DeviceValidateError) as cm_eio:
                    _DV.propose_release(st, release_source=r2, allow_same_fs_anchor=True, now=NOW + datetime.timedelta(minutes=2))
            self.assertEqual(cm_eio.exception.code, "store_unreadable")
            self.assertEqual(anc.read_bytes(), anc_before)

        # Once filesystem recovers, original intact grants & ordinary propose still work!
        st_rep = _DV.get_device_status(st, allow_same_fs_anchor=True, now=NOW + datetime.timedelta(minutes=3))
        self.assertEqual(st_rep["status"], "ok")
        self.assertEqual(st_rep["approval_store"]["active_grants"], 1)
        self.assertEqual(
            _DV.propose_release(st, release_source=r2, allow_same_fs_anchor=True, now=NOW + datetime.timedelta(minutes=3))["status"],
            "proposed",
        )

    def test_r24_h2_mount_change_before_or_during_ordinary_token_rotation_cannot_commit_wrong_volume(self) -> None:
        from unittest import mock

        mount_path, anc = self._init_consented_device("state_r24_h2_mount")
        g1 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v1"], owner_key=self.owner_key)
        r1 = _cut_release(self.td / "r24_h2_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)
        g2 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v2"], owner_key=self.owner_key)
        r2 = _cut_release(self.td / "r24_h2_r2", kr=self.kr, release_version=2, policy_tar_bytes=self.pt, goal_bytes=g2)
        self._adopt_v1(mount_path, rel_dir=r1, proj_out=self.td / "r24_h2_proj.json")
        t2 = NOW + datetime.timedelta(minutes=5)

        # Prepare a clone `vol_other` carrying the EXACT same active token (worst-case post-rotation clone!).
        vol_other = self.td / "r24_h2_vol_other"
        vol_saved = self.td / "r24_h2_vol_saved"
        shutil.copytree(mount_path, vol_other, symlinks=True)
        os.chmod(os.fspath(vol_other), 0o700)
        other_snap_before = self._snapshot_tree_bytes(vol_other)
        anc_before = anc.read_bytes()

        # Subcase A: Mount swaps AFTER candidate `replay-store.v<N+1>.json` is written on `mount_path`,
        # right BEFORE `_StrictFileRollbackAnchor.write` opens `state_dir`!
        orig_write = _DV._StrictFileRollbackAnchor.write
        swapped_a = [False]

        def _swap_before_write(self_anc: Any, state: Any) -> None:
            if not swapped_a[0]:
                swapped_a[0] = True
                mount_path.rename(vol_saved)
                vol_other.rename(mount_path)
            return orig_write(self_anc, state)

        try:
            with mock.patch.object(_DV._StrictFileRollbackAnchor, "write", _swap_before_write):
                with self.assertRaises(_DV.DeviceValidateError) as cm_a:
                    _DV.propose_release(mount_path, release_source=r2, allow_same_fs_anchor=True, now=t2)
            self.assertEqual(cm_a.exception.code, "anchor_state_changed")
            self.assertTrue(swapped_a[0])
            self.assertEqual(anc.read_bytes(), anc_before)
            self.assertEqual(self._snapshot_tree_bytes(mount_path), other_snap_before)
        finally:
            if swapped_a[0]:
                mount_path.rename(vol_other)
                vol_saved.rename(mount_path)

        # Subcase B: Mount swaps INSIDE `_write_locked` AFTER `_read_state_authority_tokens_at_dfd`,
        # right BEFORE staging the next token!
        orig_write_locked = _DV._StrictFileRollbackAnchor._write_locked
        orig_read_toks = _DV._read_state_authority_tokens_at_dfd
        in_wl_b = [False]
        swapped_b = [False]

        def _wrap_wl_b(self_anc: Any, *args: Any, **kwargs: Any) -> Any:
            in_wl_b[0] = True
            try:
                return orig_write_locked(self_anc, *args, **kwargs)
            finally:
                in_wl_b[0] = False

        def _swap_before_stage(sfd: int, *, expected_host_key: str | None = None) -> Any:
            res = orig_read_toks(sfd, expected_host_key=expected_host_key)
            if in_wl_b[0] and not swapped_b[0]:
                swapped_b[0] = True
                mount_path.rename(vol_saved)
                vol_other.rename(mount_path)
            return res

        try:
            with (
                mock.patch.object(_DV._StrictFileRollbackAnchor, "_write_locked", _wrap_wl_b),
                mock.patch.object(_DV, "_read_state_authority_tokens_at_dfd", _swap_before_stage),
            ):
                with self.assertRaises(_DV.DeviceValidateError) as cm_b:
                    _DV.propose_release(mount_path, release_source=r2, allow_same_fs_anchor=True, now=t2)
            self.assertEqual(cm_b.exception.code, "anchor_state_changed")
            self.assertTrue(swapped_b[0])
            self.assertEqual(anc.read_bytes(), anc_before)
            self.assertEqual(self._snapshot_tree_bytes(mount_path), other_snap_before)
        finally:
            if swapped_b[0]:
                mount_path.rename(vol_other)
                vol_saved.rename(mount_path)

        # Subcase C: Mount swaps INSIDE `_write_locked` AFTER Phase 1 staging and BEFORE Phase 2 witness commit!
        orig_write_auth = _DV._write_state_authority_at_dfd
        in_wl_c = [False]
        swapped_c = [False]

        def _wrap_wl_c(self_anc: Any, *args: Any, **kwargs: Any) -> Any:
            in_wl_c[0] = True
            try:
                return orig_write_locked(self_anc, *args, **kwargs)
            finally:
                in_wl_c[0] = False

        def _swap_after_stage(sfd: int, host_key: str, instance_id: str, *, staged_instance_id: str | None = None) -> str:
            res = orig_write_auth(sfd, host_key, instance_id, staged_instance_id=staged_instance_id)
            if in_wl_c[0] and staged_instance_id is not None and not swapped_c[0]:
                swapped_c[0] = True
                mount_path.rename(vol_saved)
                vol_other.rename(mount_path)
            return res

        try:
            with (
                mock.patch.object(_DV._StrictFileRollbackAnchor, "_write_locked", _wrap_wl_c),
                mock.patch.object(_DV, "_write_state_authority_at_dfd", _swap_after_stage),
            ):
                with self.assertRaises(_DV.DeviceValidateError) as cm_c:
                    _DV.propose_release(mount_path, release_source=r2, allow_same_fs_anchor=True, now=t2)
            self.assertEqual(cm_c.exception.code, "anchor_state_changed")
            self.assertTrue(swapped_c[0])
            self.assertEqual(anc.read_bytes(), anc_before)
            self.assertEqual(self._snapshot_tree_bytes(mount_path), other_snap_before)
        finally:
            if swapped_c[0]:
                mount_path.rename(vol_other)
                vol_saved.rename(mount_path)

        # After mount restores, `mount_path` still retains its matching `instance_id` and succeeds cleanly!
        self.assertEqual(
            _DV.propose_release(mount_path, release_source=r2, allow_same_fs_anchor=True, now=t2)["status"],
            "proposed",
        )

    def test_r24_h3_mount_change_after_challenge_issuance_writes_pending_token_only_to_issuing_volume(self) -> None:
        from unittest import mock

        mount_path, anc = self._init_consented_device("state_r24_h3_mount")
        g1 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v1"], owner_key=self.owner_key)
        r1 = _cut_release(self.td / "r24_h3_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)
        self._adopt_v1(mount_path, rel_dir=r1, proj_out=self.td / "r24_h3_proj.json")

        vol_other = self.td / "r24_h3_vol_other"
        vol_saved = self.td / "r24_h3_vol_saved"
        shutil.copytree(mount_path, vol_other, symlinks=True)
        os.chmod(os.fspath(vol_other), 0o700)
        shutil.rmtree(vol_other / "approval")
        (vol_other / "consent-authority.json").unlink(missing_ok=True)
        (vol_other / "consent-authority.pending.json").unlink(missing_ok=True)
        other_snap_before = self._snapshot_tree_bytes(vol_other)

        shutil.rmtree(mount_path / "approval")
        t2 = NOW + datetime.timedelta(minutes=5)
        orig_issue = _DV._StrictFileRollbackAnchor.issue_recovery_challenge
        swapped = [False]

        def _swap_after_issue(self_anc: Any, *args: Any, **kwargs: Any) -> Any:
            res = orig_issue(self_anc, *args, **kwargs)
            if not swapped[0]:
                swapped[0] = True
                mount_path.rename(vol_saved)
                vol_other.rename(mount_path)
            return res

        try:
            with mock.patch.object(_DV._StrictFileRollbackAnchor, "issue_recovery_challenge", _swap_after_issue):
                ch = _DV.issue_recovery_nonce_for_device(
                    mount_path, rollback_anchor_path=anc, allow_same_fs_anchor=True, now=t2
                )
            self.assertTrue(swapped[0])
            # Replacement `vol_other` (now at `mount_path`) MUST stay byte-for-byte identical (NO pending token)!
            self.assertEqual(self._snapshot_tree_bytes(mount_path), other_snap_before)
            self.assertFalse((mount_path / "consent-authority.pending.json").exists())
            # Original issuing volume (`vol_saved`) received `consent-authority.pending.json`!
            self.assertTrue((vol_saved / "consent-authority.pending.json").exists())
            # Delivering signed record against replacement `vol_other` at `mount_path` MUST refuse!
            rec = _sign_approval_record(
                self.owner_seed,
                {
                    "schema_version": 9,
                    "record_kind": "per-change",
                    "host": HOST_KEY,
                    "signer": self.owner_key,
                    "sig_alg": "ed25519",
                    "approval_seq": 1,
                    "verdict": "accept",
                    "ceremony_class": "baseline",
                    "nonce": ch["nonce"],
                    "proposed_sha256": ch["baseline_sha256"],
                    "briefing_sha256": ch["recovery_action_sha256"],
                },
            )
            with self.assertRaises(_DV.DeviceValidateError) as cm_deliv:
                _DV.recover_approval_store(
                    mount_path,
                    record_bytes=rec,
                    recovery_epoch=ch["recovery_epoch"],
                    rollback_anchor_path=anc,
                    allow_same_fs_anchor=True,
                    now=t2,
                )
            self.assertEqual(cm_deliv.exception.code, "recovery_destination_mismatch")
        finally:
            if swapped[0]:
                mount_path.rename(vol_other)
                vol_saved.rename(mount_path)

    def test_r24_h4_mount_change_after_candidate_publication_leaves_replacement_tree_byte_identical(self) -> None:
        mount_path, anc = self._init_consented_device("state_r24_h4_mount")
        g1 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v1"], owner_key=self.owner_key)
        r1 = _cut_release(self.td / "r24_h4_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)
        self._adopt_v1(mount_path, rel_dir=r1, proj_out=self.td / "r24_h4_proj.json")

        # Prepare replacement volume `vol_other` with multiple store generations, missing enrolled marker, & `.prepared-keep`!
        vol_other = self.td / "r24_h4_vol_other"
        vol_saved = self.td / "r24_h4_vol_saved"
        shutil.copytree(mount_path, vol_other, symlinks=True)
        os.chmod(os.fspath(vol_other), 0o700)
        (vol_other / "approval" / "replay-store" / "replay-store.v0.json").write_bytes(b'{"keep":"v0"}')
        os.chmod(os.fspath(vol_other / "approval" / "replay-store" / "replay-store.v0.json"), 0o600)
        (vol_other / "approval" / "replay-store" / "replay-store.v99.json").write_bytes(b'{"keep":"v99"}')
        os.chmod(os.fspath(vol_other / "approval" / "replay-store" / "replay-store.v99.json"), 0o600)
        (vol_other / "consent-enrolled.json").unlink(missing_ok=True)
        prep_keep = vol_other / "gen" / ".prepared-keep"
        prep_keep.mkdir(parents=True, mode=0o700, exist_ok=True)
        (prep_keep / "marker.txt").write_bytes(b"preserve-me")
        other_snap_before = self._snapshot_tree_bytes(vol_other)

        # Lose store & marker in `mount_path` and add a `.prepared-stale` dir to verify cleanup happens on `vol_saved` only!
        shutil.rmtree(mount_path / "approval")
        (mount_path / "consent-enrolled.json").unlink(missing_ok=True)
        prep_stale = mount_path / "gen" / ".prepared-stale"
        prep_stale.mkdir(parents=True, mode=0o700, exist_ok=True)
        (prep_stale / "stale.txt").write_bytes(b"remove-me")

        t2 = NOW + datetime.timedelta(minutes=5)
        ch = _DV.issue_recovery_nonce_for_device(mount_path, rollback_anchor_path=anc, allow_same_fs_anchor=True, now=t2)
        rec = _sign_approval_record(
            self.owner_seed,
            {
                "schema_version": 9,
                "record_kind": "per-change",
                "host": HOST_KEY,
                "signer": self.owner_key,
                "sig_alg": "ed25519",
                "approval_seq": 1,
                "verdict": "accept",
                "ceremony_class": "baseline",
                "nonce": ch["nonce"],
                "proposed_sha256": ch["baseline_sha256"],
                "briefing_sha256": ch["recovery_action_sha256"],
            },
        )

        swapped = [False]

        def _swap_after_witness() -> None:
            if not swapped[0]:
                swapped[0] = True
                mount_path.rename(vol_saved)
                vol_other.rename(mount_path)

        try:
            ok = _DV.recover_approval_store(
                mount_path,
                record_bytes=rec,
                recovery_epoch=ch["recovery_epoch"],
                rollback_anchor_path=anc,
                allow_same_fs_anchor=True,
                now=t2,
                after_witness_write_hook=_swap_after_witness,
            )
            self.assertEqual(ok["status"], "recovered")
            self.assertTrue(swapped[0])
            # Replacement `vol_other` (now at `mount_path`) MUST remain 100% byte-for-byte identical!
            self.assertEqual(self._snapshot_tree_bytes(mount_path), other_snap_before)
            # Intended volume (`vol_saved`) received marker and cleaned up its own `.prepared-stale`!
            self.assertTrue((vol_saved / "consent-enrolled.json").exists())
            self.assertFalse((vol_saved / "gen" / ".prepared-stale").exists())
        finally:
            if swapped[0]:
                mount_path.rename(vol_other)
                vol_saved.rename(mount_path)

    def test_r24_h5_authority_transfer_before_run_launch_refuses_without_projection_or_command(self) -> None:
        from unittest import mock

        st_a, anc = self._init_consented_device("state_r24_h5_a")
        g1 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v1"], owner_key=self.owner_key)
        r1 = _cut_release(self.td / "r24_h5_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)
        self._adopt_v1(st_a, rel_dir=r1, proj_out=self.td / "r24_h5_proj_a.json")

        st_b = self.td / "state_r24_h5_b"
        shutil.copytree(st_a, st_b, symlinks=True)
        os.chmod(os.fspath(st_b), 0o700)
        shutil.rmtree(st_b / "approval")

        t2 = NOW + datetime.timedelta(minutes=5)
        ch_b = _DV.issue_recovery_nonce_for_device(st_b, rollback_anchor_path=anc, allow_same_fs_anchor=True, now=t2)
        rec_b = _sign_approval_record(
            self.owner_seed,
            {
                "schema_version": 9,
                "record_kind": "per-change",
                "host": HOST_KEY,
                "signer": self.owner_key,
                "sig_alg": "ed25519",
                "approval_seq": 1,
                "verdict": "accept",
                "ceremony_class": "baseline",
                "nonce": ch_b["nonce"],
                "proposed_sha256": ch_b["baseline_sha256"],
                "briefing_sha256": ch_b["recovery_action_sha256"],
            },
        )

        # Intercept `run_converge` right AFTER `_open_approval_store` passes on `st_a` and BEFORE the launch lock
        # acquires `anchor.locked()`, transferring authority to `st_b` via owner-signed recovery!
        orig_open = _DV._open_approval_store
        transferred = [False]

        def _transfer_after_open(*args: Any, **kwargs: Any) -> Any:
            store_obj = orig_open(*args, **kwargs)
            if not transferred[0]:
                transferred[0] = True
                ok_b = _DV.recover_approval_store(
                    st_b,
                    record_bytes=rec_b,
                    recovery_epoch=ch_b["recovery_epoch"],
                    rollback_anchor_path=anc,
                    allow_same_fs_anchor=True,
                    now=t2,
                )
                self.assertEqual(ok_b["status"], "recovered")
            return store_obj

        run_proj = self.td / "r24_h5_run_proj.json"
        ran_marker = self.td / "r24_h5_ran.txt"
        with mock.patch.object(_DV, "_open_approval_store", _transfer_after_open):
            with self.assertRaises(_DV.DeviceValidateError) as cm_run:
                _DV.run_converge(
                    st_a,
                    projection_out=run_proj,
                    command=[sys.executable, "-c", f"open({str(ran_marker)!r}, 'w').write('ran')"],
                    rollback_anchor_path=anc,
                    allow_same_fs_anchor=True, verified_policy_env_contract=True,
                )
        self.assertTrue(transferred[0])
        self.assertEqual(cm_run.exception.code, "anchor_authority_mismatch")
        self.assertFalse(run_proj.exists())
        self.assertFalse(ran_marker.exists())
        self.assertEqual(_DV.get_device_status(st_b, rollback_anchor_path=anc, allow_same_fs_anchor=True, now=t2)["status"], "ok")

    def test_r24_m1_repeated_missing_dir_observation_preserves_active_recovery_challenge(self) -> None:
        st, anc = self._init_consented_device("state_r24_m1")
        g1 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v1"], owner_key=self.owner_key)
        r1 = _cut_release(self.td / "r24_m1_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)
        g2 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v2"], owner_key=self.owner_key)
        r2 = _cut_release(self.td / "r24_m1_r2", kr=self.kr, release_version=2, policy_tar_bytes=self.pt, goal_bytes=g2)
        proj = self.td / "r24_m1_proj.json"
        self._adopt_v1(st, rel_dir=r1, proj_out=proj)
        orig_gen = json.loads(anc.read_text(encoding="utf-8"))["store_generation"]

        # Delete entire `approval/` directory; first observation durably voids to `orig_gen + 1` with `directory_loss_void: True`!
        shutil.rmtree(st / "approval")
        t2 = NOW + datetime.timedelta(minutes=5)
        with self.assertRaises(_DV.DeviceValidateError) as cm_obs1:
            _DV.propose_release(st, release_source=r2, allow_same_fs_anchor=True, now=t2)
        self.assertEqual(cm_obs1.exception.code, "approval_store_lost")
        w1 = json.loads(anc.read_text(encoding="utf-8"))
        self.assertEqual(w1["store_generation"], orig_gen + 1)
        self.assertTrue(w1.get("directory_loss_void"))

        # Owner issues recovery nonce (preserving `directory_loss_void: True` alongside active `recovery_challenge`).
        ch = _DV.issue_recovery_nonce_for_device(st, allow_same_fs_anchor=True, now=t2)
        rec = _sign_approval_record(
            self.owner_seed,
            {
                "schema_version": 9,
                "record_kind": "per-change",
                "host": HOST_KEY,
                "signer": self.owner_key,
                "sig_alg": "ed25519",
                "approval_seq": 1,
                "verdict": "accept",
                "ceremony_class": "baseline",
                "nonce": ch["nonce"],
                "proposed_sha256": ch["baseline_sha256"],
                "briefing_sha256": ch["recovery_action_sha256"],
            },
        )
        anc_with_challenge = anc.read_bytes()

        # Intervening scheduled `run_converge` AND repeated `propose_release` MUST NOT bump generation or clear challenge!
        with self.assertRaises(_DV.DeviceValidateError) as cm_run:
            _DV.run_converge(st, projection_out=proj, command=[sys.executable, "-c", "pass"], allow_same_fs_anchor=True, verified_policy_env_contract=True)
        self.assertEqual(cm_run.exception.code, "approval_store_lost")
        with self.assertRaises(_DV.DeviceValidateError) as cm_prop2:
            _DV.propose_release(st, release_source=r2, allow_same_fs_anchor=True, now=t2)
        self.assertEqual(cm_prop2.exception.code, "approval_store_lost")
        self.assertEqual(anc.read_bytes(), anc_with_challenge)

        # Owner's original signed recovery record STILL SUCCEEDS and clears `directory_loss_void`!
        ok = _DV.recover_approval_store(
            st,
            record_bytes=rec,
            recovery_epoch=ch["recovery_epoch"],
            allow_same_fs_anchor=True,
            now=t2,
        )
        self.assertEqual(ok["status"], "recovered")
        w_after = json.loads(anc.read_text(encoding="utf-8"))
        self.assertNotIn("directory_loss_void", w_after)
        self.assertEqual(_DV.get_device_status(st, allow_same_fs_anchor=True, now=t2)["status"], "ok")

    def test_r24_m2_status_surfaces_authority_mismatch_and_migration_required_without_mutating_tree(self) -> None:
        st_win, anc = self._init_consented_device("state_r24_m2_win")
        g1 = _goal_bytes(
            policy_tar_bytes=self.pt,
            service_cmd=["/usr/bin/demo", "--v1"],
            owner_key=self.owner_key,
            advisor_key=self.advisor_key,
        )
        r1 = _cut_release(self.td / "r24_m2_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)
        self._adopt_v1(st_win, rel_dir=r1, proj_out=self.td / "r24_m2_proj.json")
        en = _DV.issue_enrollment_nonce_for_device(
            st_win,
            grant_id="r24-m2-grant",
            mode="standing-approval",
            covered_signers=[self.advisor_key],
            grant_class="ordinary",
            developer_mode=False,
            ceremony_level="ordinary",
            not_after="2027-01-01T00:00:00Z",
            allow_same_fs_anchor=True,
            now=NOW,
        )
        en_rec = _sign_approval_record(
            self.owner_seed,
            {
                "schema_version": 9,
                "record_kind": "standing-enrollment",
                "host": HOST_KEY,
                "signer": self.owner_key,
                "sig_alg": "ed25519",
                "grant_id": "r24-m2-grant",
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
        _DV.enroll_standing_grant(st_win, record_bytes=en_rec, allow_same_fs_anchor=True, now=NOW)

        # Strip pins to simulate unmigrated R20 witness, clone to `st_clone`!
        w_unp = json.loads(anc.read_text(encoding="utf-8"))
        w_unp.pop("pinned_store_dir_sha256", None)
        w_unp.pop("pinned_state_instance_sha256", None)
        anc.write_bytes(_AE.jcs_dumps(w_unp))
        os.chmod(os.fspath(anc), 0o600)
        (st_win / "consent-authority.json").unlink()

        st_clone = self.td / "state_r24_m2_clone"
        shutil.copytree(st_win, st_clone, symlinks=True)
        os.chmod(os.fspath(st_clone), 0o700)

        # 1. Unmigrated volume MUST report `migration_required` without mutating state tree or anchor!
        win_snap_unp = self._snapshot_tree_bytes(st_win)
        anc_bytes_unp = anc.read_bytes()
        rep_unp = _DV.get_device_status(st_win, rollback_anchor_path=anc, allow_same_fs_anchor=True, now=NOW)
        self.assertEqual(rep_unp["status"], "migration_required")
        self.assertFalse(rep_unp["integrity_verified"])
        self.assertEqual(rep_unp["approval_store"]["authority_status"], "migration_required")
        self.assertEqual(rep_unp["approval_store"]["active_grants"], 0)
        self.assertEqual(self._snapshot_tree_bytes(st_win), win_snap_unp)
        self.assertEqual(anc.read_bytes(), anc_bytes_unp)

        # 2. Preservation migration on `st_win`: `st_clone` still has IDENTICAL store gen, digest, goal, HWM, and grant!
        t2 = NOW + datetime.timedelta(minutes=5)
        ch = _DV.issue_recovery_nonce_for_device(st_win, migrate_authority_pin=True, allow_same_fs_anchor=True, now=t2)
        rec = _sign_approval_record(
            self.owner_seed,
            {
                "schema_version": 9,
                "record_kind": "per-change",
                "host": HOST_KEY,
                "signer": self.owner_key,
                "sig_alg": "ed25519",
                "approval_seq": 1,
                "verdict": "accept",
                "ceremony_class": "baseline",
                "nonce": ch["nonce"],
                "proposed_sha256": ch["baseline_sha256"],
                "briefing_sha256": ch["recovery_action_sha256"],
            },
        )
        ok_mig = _DV.recover_approval_store(
            st_win,
            record_bytes=rec,
            recovery_epoch=ch["recovery_epoch"],
            migrate_authority_pin=True,
            allow_same_fs_anchor=True,
            now=t2,
        )
        self.assertEqual(ok_mig["status"], "recovered")
        self.assertTrue(ok_mig["store_preserved"])

        # Losing `st_clone` MUST report `authority_mismatch`, `integrity_verified: False`, `active_grants: 0`,
        # with ZERO mutation to `st_clone` or `anc`!
        clone_snap = self._snapshot_tree_bytes(st_clone)
        anc_bytes_mig = anc.read_bytes()
        rep_clone = _DV.get_device_status(st_clone, rollback_anchor_path=anc, allow_same_fs_anchor=True, now=t2)
        self.assertEqual(rep_clone["status"], "authority_mismatch")
        self.assertFalse(rep_clone["integrity_verified"])
        self.assertEqual(rep_clone["approval_store"]["authority_status"], "mismatch")
        self.assertEqual(rep_clone["approval_store"]["active_grants"], 0)
        self.assertEqual(self._snapshot_tree_bytes(st_clone), clone_snap)
        self.assertEqual(anc.read_bytes(), anc_bytes_mig)

        # Authoritative winner `st_win` reports `ok`, `integrity_verified: True`, `active_grants: 1`!
        rep_win = _DV.get_device_status(st_win, rollback_anchor_path=anc, allow_same_fs_anchor=True, now=t2)
        self.assertEqual(rep_win["status"], "ok")
        self.assertTrue(rep_win["integrity_verified"])
        self.assertEqual(rep_win["approval_store"]["authority_status"], "authorized")
        self.assertEqual(rep_win["approval_store"]["active_grants"], 1)

    def test_r25_h1_transient_generation_file_lookup_and_read_errors_do_not_void_healthy_grants(self) -> None:
        from unittest import mock

        st, anc = self._init_consented_device("state_r25_h1")
        g1 = _goal_bytes(
            policy_tar_bytes=self.pt,
            service_cmd=["/usr/bin/demo", "--v1"],
            owner_key=self.owner_key,
            advisor_key=self.advisor_key,
        )
        r1 = _cut_release(self.td / "r25_h1_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)
        g2 = _goal_bytes(
            policy_tar_bytes=self.pt,
            service_cmd=["/usr/bin/demo", "--v2"],
            owner_key=self.owner_key,
            advisor_key=self.advisor_key,
        )
        r2 = _cut_release(self.td / "r25_h1_r2", kr=self.kr, release_version=2, policy_tar_bytes=self.pt, goal_bytes=g2)
        proj = self.td / "r25_h1_proj.json"
        self._adopt_v1(st, rel_dir=r1, proj_out=proj)
        en = _DV.issue_enrollment_nonce_for_device(
            st,
            grant_id="r25-h1-grant",
            mode="standing-approval",
            covered_signers=[self.advisor_key],
            grant_class="ordinary",
            developer_mode=False,
            ceremony_level="ordinary",
            not_after="2027-01-01T00:00:00Z",
            allow_same_fs_anchor=True,
            now=NOW,
        )
        en_rec = _sign_approval_record(
            self.owner_seed,
            {
                "schema_version": 9,
                "record_kind": "standing-enrollment",
                "host": HOST_KEY,
                "signer": self.owner_key,
                "sig_alg": "ed25519",
                "grant_id": "r25-h1-grant",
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
        _DV.enroll_standing_grant(st, record_bytes=en_rec, allow_same_fs_anchor=True, now=NOW)
        cur_gen = json.loads(anc.read_text(encoding="utf-8"))["store_generation"]
        vname = f"replay-store.v{cur_gen}.json"
        anc_before = anc.read_bytes()

        # 1. Transient EIO on open/lookup of `replay-store.v<N>.json` during `run_converge` MUST NOT void `anc`!
        orig_open = os.open

        def _eio_open_vfile(path: Any, flags: int, *args: Any, **kwargs: Any) -> int:
            if path == vname and kwargs.get("dir_fd") is not None:
                raise OSError(errno.EIO, "transient lookup/open EIO")
            return orig_open(path, flags, *args, **kwargs)

        with mock.patch.object(os, "open", _eio_open_vfile):
            with self.assertRaises(_DV.DeviceValidateError) as cm_open:
                _DV.run_converge(
                    st,
                    projection_out=proj,
                    command=[sys.executable, "-c", "pass"],
                    allow_same_fs_anchor=True, verified_policy_env_contract=True,
                )
        self.assertEqual(cm_open.exception.code, "store_unreadable")
        self.assertEqual(anc.read_bytes(), anc_before)

        # 2. Transient EIO on data-read of `replay-store.v<N>.json` during `run_converge` MUST NOT void `anc`!
        orig_read_at = _DV._AE._read_regular_file_at

        def _eio_read_vfile(dfd: int, name: str, *args: Any, **kwargs: Any) -> bytes:
            if name == vname:
                raise OSError(errno.EIO, "transient data-read EIO")
            return orig_read_at(dfd, name, *args, **kwargs)

        with mock.patch.object(_DV._AE, "_read_regular_file_at", _eio_read_vfile):
            with self.assertRaises(_DV.DeviceValidateError) as cm_read:
                _DV.run_converge(
                    st,
                    projection_out=proj,
                    command=[sys.executable, "-c", "pass"],
                    allow_same_fs_anchor=True, verified_policy_env_contract=True,
                )
        self.assertEqual(cm_read.exception.code, "store_unreadable")
        self.assertEqual(anc.read_bytes(), anc_before)

        # Once I/O recovers, original grants and `run_converge` + `propose_release` still succeed!
        st_rep = _DV.get_device_status(st, allow_same_fs_anchor=True, now=NOW + datetime.timedelta(minutes=2))
        self.assertEqual(st_rep["status"], "ok")
        self.assertEqual(st_rep["approval_store"]["active_grants"], 1)
        rc, rep = _DV.run_converge(st, projection_out=proj, command=[sys.executable, "-c", "pass"], allow_same_fs_anchor=True, verified_policy_env_contract=True)
        self.assertEqual(rc, 0)
        self.assertEqual(rep["status"], "ok")
        self.assertEqual(
            _DV.propose_release(st, release_source=r2, allow_same_fs_anchor=True, now=NOW + datetime.timedelta(minutes=2))["status"],
            "proposed",
        )

    def test_r25_h2_directory_loss_observation_cannot_void_healthy_volume_mounted_between_scan_and_lock(self) -> None:
        from unittest import mock

        mount_path, anc = self._init_consented_device("state_r25_h2_mount")
        g1 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v1"], owner_key=self.owner_key)
        r1 = _cut_release(self.td / "r25_h2_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)
        g2 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v2"], owner_key=self.owner_key)
        r2 = _cut_release(self.td / "r25_h2_r2", kr=self.kr, release_version=2, policy_tar_bytes=self.pt, goal_bytes=g2)
        self._adopt_v1(mount_path, rel_dir=r1, proj_out=self.td / "r25_h2_proj.json")
        anc_before = anc.read_bytes()

        # Prepare a non-authoritative volume missing `approval/` (and with a stale token!).
        vol_healthy = self.td / "r25_h2_vol_healthy"
        vol_missing = self.td / "r25_h2_vol_missing"
        shutil.copytree(mount_path, vol_missing, symlinks=True)
        os.chmod(os.fspath(vol_missing), 0o700)
        shutil.rmtree(vol_missing / "approval")
        _DV._write_state_authority_instance_id(vol_missing, HOST_KEY, "f" * 64)

        # Mount `vol_missing` at `mount_path`; right before `record_directory_loss_void` runs, swap `vol_healthy`
        # onto `mount_path`. Because `record_directory_loss_void` verifies authority & absence on the pinned `state_dfd`
        # (still pointing to `vol_missing`), `vol_healthy`'s witness MUST NOT be voided!
        mount_path.rename(vol_healthy)
        vol_missing.rename(mount_path)
        orig_rec_void = _DV._StrictFileRollbackAnchor.record_directory_loss_void
        swapped = [False]

        def _swap_before_void(self_anc: Any, *, host_key: str, state_dfd: int) -> bool:
            if not swapped[0]:
                swapped[0] = True
                mount_path.rename(vol_missing)
                vol_healthy.rename(mount_path)
            return orig_rec_void(self_anc, host_key=host_key, state_dfd=state_dfd)

        try:
            with mock.patch.object(_DV._StrictFileRollbackAnchor, "record_directory_loss_void", _swap_before_void):
                with self.assertRaises(_DV.DeviceValidateError) as cm_loss:
                    _DV.propose_release(mount_path, release_source=r2, allow_same_fs_anchor=True, now=NOW + datetime.timedelta(minutes=5))
            self.assertTrue(swapped[0])
            self.assertEqual(cm_loss.exception.code, "approval_store_lost")
            self.assertIn("shared anchor was not voided", str(cm_loss.exception).lower())
            self.assertEqual(anc.read_bytes(), anc_before)
            # Direct call to `record_directory_loss_void` with a `state_dfd` pointing to healthy `mount_path` ALSO refuses!
            raw_anc = _DV._StrictFileRollbackAnchor(
                anc, expected_host_key=HOST_KEY, store_dir=mount_path / "approval" / "replay-store", state_dir=mount_path
            )
            hfd = _DV._open_owned_dir_fd(mount_path, label="state_dir", require_private=True)
            try:
                with self.assertRaises(_DV._AE.StoreRollbackError) as cm_pres:
                    raw_anc.record_directory_loss_void(host_key=HOST_KEY, state_dfd=hfd)
                self.assertEqual(cm_pres.exception.code, "anchor_state_changed")
            finally:
                os.close(hfd)
            self.assertEqual(anc.read_bytes(), anc_before)
            self.assertEqual(_DV.get_device_status(mount_path, allow_same_fs_anchor=True, now=NOW + datetime.timedelta(minutes=5))["status"], "ok")
        finally:
            if not swapped[0]:
                mount_path.rename(vol_missing)
                vol_healthy.rename(mount_path)

    def test_r25_h3_ordinary_commit_mount_swap_after_witness_publish_leaves_replacement_versions_untouched(self) -> None:
        from unittest import mock

        mount_path, anc = self._init_consented_device("state_r25_h3_mount")
        g1 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v1"], owner_key=self.owner_key)
        r1 = _cut_release(self.td / "r25_h3_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)
        g2 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v2"], owner_key=self.owner_key)
        r2 = _cut_release(self.td / "r25_h3_r2", kr=self.kr, release_version=2, policy_tar_bytes=self.pt, goal_bytes=g2)
        self._adopt_v1(mount_path, rel_dir=r1, proj_out=self.td / "r25_h3_proj.json")

        # Replacement volume `vol_other` with multiple version files including its own active version!
        vol_other = self.td / "r25_h3_vol_other"
        vol_saved = self.td / "r25_h3_vol_saved"
        shutil.copytree(mount_path, vol_other, symlinks=True)
        os.chmod(os.fspath(vol_other), 0o700)
        (vol_other / "approval" / "replay-store" / "replay-store.v0.json").write_bytes(b'{"other":"v0"}')
        os.chmod(os.fspath(vol_other / "approval" / "replay-store" / "replay-store.v0.json"), 0o600)
        (vol_other / "approval" / "replay-store" / "replay-store.v77.json").write_bytes(b'{"other":"v77"}')
        os.chmod(os.fspath(vol_other / "approval" / "replay-store" / "replay-store.v77.json"), 0o600)
        other_snap_before = self._snapshot_tree_bytes(vol_other)

        orig_write = _DV._StrictFileRollbackAnchor.write
        swapped = [False]

        def _swap_after_anchor_write(self_anc: Any, state: Any) -> None:
            orig_write(self_anc, state)
            if not swapped[0]:
                swapped[0] = True
                mount_path.rename(vol_saved)
                vol_other.rename(mount_path)

        try:
            with mock.patch.object(_DV._StrictFileRollbackAnchor, "write", _swap_after_anchor_write):
                prop2 = _DV.propose_release(mount_path, release_source=r2, allow_same_fs_anchor=True, now=NOW + datetime.timedelta(minutes=5))
            self.assertEqual(prop2["status"], "proposed")
            self.assertTrue(swapped[0])
            # Replacement `vol_other` (mounted at `mount_path` during cleanup!) MUST stay 100% byte-for-byte identical!
            self.assertEqual(self._snapshot_tree_bytes(mount_path), other_snap_before)
        finally:
            if swapped[0]:
                mount_path.rename(vol_other)
                vol_saved.rename(mount_path)

    def test_r25_h4_prepared_generation_cleanup_stops_at_mount_boundaries(self) -> None:
        from unittest import mock

        st, _anc = self._init_consented_device("state_r25_h4")
        # Subcase A: Different `st_dev` mount point inside `.prepared-crossdev`!
        prep_dev = st / "gen" / ".prepared-crossdev"
        mnt_dev = prep_dev / "nested_mnt"
        mnt_dev.mkdir(parents=True, mode=0o700, exist_ok=True)
        precious_dev = mnt_dev / "precious.txt"
        precious_dev.write_bytes(b"do-not-delete-crossdev")
        normal_dev = prep_dev / "normal.txt"
        normal_dev.write_bytes(b"clean-me")

        orig_lstat = os.lstat

        def _fake_crossdev_lstat(path: Any, *args: Any, **kwargs: Any) -> Any:
            res = orig_lstat(path, *args, **kwargs)
            if path == "nested_mnt" and kwargs.get("dir_fd") is not None:
                return os.stat_result((res.st_mode, res.st_ino, res.st_dev + 999, res.st_nlink, res.st_uid, res.st_gid, res.st_size, res.st_atime, res.st_mtime, res.st_ctime))
            return res

        sfd = _DV._open_owned_dir_fd(st, label="state_dir", require_private=True)
        try:
            with mock.patch.object(os, "lstat", _fake_crossdev_lstat):
                _DV._clear_prepared_generations_at_dfd(sfd, actuation_id="crossdev")
        finally:
            os.close(sfd)
        self.assertTrue(precious_dev.exists())
        self.assertEqual(precious_dev.read_bytes(), b"do-not-delete-crossdev")
        self.assertFalse(normal_dev.exists())

        # Subcase B: Same-filesystem bind mount detected via `mnt_id` mismatch!
        prep_bind = st / "gen" / ".prepared-bindmnt"
        mnt_bind = prep_bind / "bind_mnt"
        mnt_bind.mkdir(parents=True, mode=0o700, exist_ok=True)
        precious_bind = mnt_bind / "precious_bind.txt"
        precious_bind.write_bytes(b"do-not-delete-bindmnt")
        mnt_bind_ino = os.stat(os.fspath(mnt_bind)).st_ino

        def _fake_mnt_id(fd: int) -> int:
            return 202 if os.fstat(fd).st_ino == mnt_bind_ino else 101

        sfd2 = _DV._open_owned_dir_fd(st, label="state_dir", require_private=True)
        try:
            with mock.patch.object(_DV, "_read_linux_fd_mount_id", _fake_mnt_id):
                _DV._clear_prepared_generations_at_dfd(sfd2, actuation_id="bindmnt")
        finally:
            os.close(sfd2)
        self.assertTrue(precious_bind.exists())
        self.assertEqual(precious_bind.read_bytes(), b"do-not-delete-bindmnt")

    def test_r25_h5_run_converge_child_observes_verified_policy_bytes_when_state_pathname_changes(self) -> None:
        import threading
        from unittest import mock

        mount_path, anc = self._init_consented_device("state_r25_h5_mount")
        pt_v1 = _policy_tar(b"# v1 verified policy\n")
        g1 = _goal_bytes(policy_tar_bytes=pt_v1, service_cmd=["/usr/bin/demo", "--v1"], owner_key=self.owner_key)
        r1 = _cut_release(self.td / "r25_h5_r1", kr=self.kr, release_version=1, policy_tar_bytes=pt_v1, goal_bytes=g1)
        proj = self.td / "r25_h5_proj.json"
        pol_link = self.td / "r25_h5_policy_link"
        self._adopt_v1(mount_path, rel_dir=r1, proj_out=proj)

        # Build a rogue replacement tree with different `tendcf_services.cf` content!
        vol_evil = self.td / "r25_h5_vol_evil"
        vol_saved = self.td / "r25_h5_vol_saved"
        shutil.copytree(mount_path, vol_evil, symlinks=True)
        os.chmod(os.fspath(vol_evil), 0o700)
        evil_pol = vol_evil / "current" / "policy" / "tendcf_services.cf"
        evil_pol.write_bytes(b"# EVIL TAMPERED POLICY\n")

        # 1. During-execution swap: child waits until parent swaps `vol_evil` onto `mount_path`, then reads its
        #    private verified policy reference (`TENDCF_VERIFIED_POLICY_DIR` + rewritten argv path) — R26 H4/H5!
        ready_flag = self.td / "r25_h5_child_ready"
        go_flag = self.td / "r25_h5_child_go"
        observed_out = self.td / "r25_h5_observed.bin"
        child_script = (
            "import os, pathlib, sys, time\n"
            f"pathlib.Path({str(ready_flag)!r}).write_text('ready', encoding='ascii')\n"
            f"go = pathlib.Path({str(go_flag)!r})\n"
            "deadline = time.monotonic() + 5.0\n"
            "while not go.exists() and time.monotonic() < deadline:\n"
            "    time.sleep(0.01)\n"
            "d_env = (pathlib.Path(os.environ['TENDCF_VERIFIED_POLICY_DIR']) / 'tendcf_services.cf').read_bytes()\n"
            "d_arg = pathlib.Path(sys.argv[1]).read_bytes()\n"
            "assert d_env == d_arg, (d_env, d_arg)\n"
            f"pathlib.Path({str(observed_out)!r}).write_bytes(d_env)\n"
        )

        swapped_exec = [False]

        def _swapper() -> None:
            deadline = time.monotonic() + 5.0
            while not ready_flag.exists() and time.monotonic() < deadline:
                time.sleep(0.01)
            if ready_flag.exists():
                mount_path.rename(vol_saved)
                vol_evil.rename(mount_path)
                swapped_exec[0] = True
                go_flag.write_text("go", encoding="ascii")

        ts = threading.Thread(target=_swapper)
        ts.start()
        try:
            rc, rep = _DV.run_converge(
                mount_path,
                projection_out=proj,
                policy_symlink=pol_link,
                command=[sys.executable, "-I", "-S", "-c", child_script, str(pol_link / "tendcf_services.cf"), str(proj)],
                allow_same_fs_anchor=True,
                timeout_seconds=10.0, verified_policy_env_contract=True,
            )
            ts.join(timeout=5.0)
            self.assertTrue(swapped_exec[0])
            self.assertEqual(rc, 0)
            self.assertEqual(rep["status"], "ok")
            # Child MUST have observed the exact verified v1 bytes despite `mount_path` being replaced!
            self.assertEqual(observed_out.read_bytes(), b"# v1 verified policy\n")
        finally:
            if swapped_exec[0]:
                mount_path.rename(vol_evil)
                vol_saved.rename(mount_path)

        # 2. Pre-launch swap (after `_open_approval_store` and before `anchor.locked()`): MUST refuse without launching!
        orig_open = _DV._open_approval_store
        swapped_pre = [False]
        ran_pre = self.td / "r25_h5_pre_ran"
        proj_pre = self.td / "r25_h5_pre_proj.json"

        def _swap_pre_launch(*args: Any, **kwargs: Any) -> Any:
            st_obj = orig_open(*args, **kwargs)
            if not swapped_pre[0]:
                swapped_pre[0] = True
                mount_path.rename(vol_saved)
                vol_evil.rename(mount_path)
            return st_obj

        try:
            with mock.patch.object(_DV, "_open_approval_store", _swap_pre_launch):
                with self.assertRaises(_DV.DeviceValidateError) as cm_pre:
                    _DV.run_converge(
                        mount_path,
                        projection_out=proj_pre,
                        policy_symlink=pol_link,
                        command=[sys.executable, "-c", f"open({str(ran_pre)!r}, 'w').write('ran')"],
                        allow_same_fs_anchor=True, verified_policy_env_contract=True,
                    )
            self.assertTrue(swapped_pre[0])
            self.assertEqual(cm_pre.exception.code, "anchor_authority_mismatch")
            self.assertFalse(proj_pre.exists())
            self.assertFalse(ran_pre.exists())
        finally:
            if swapped_pre[0]:
                mount_path.rename(vol_evil)
                vol_saved.rename(mount_path)

    def test_r25_m1_power_cut_after_recovery_recreates_empty_replay_store_dir_preserves_signed_retry(self) -> None:
        st, anc = self._init_consented_device("state_r25_m1")
        g1 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v1"], owner_key=self.owner_key)
        r1 = _cut_release(self.td / "r25_m1_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)
        g2 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v2"], owner_key=self.owner_key)
        r2 = _cut_release(self.td / "r25_m1_r2", kr=self.kr, release_version=2, policy_tar_bytes=self.pt, goal_bytes=g2)
        proj = self.td / "r25_m1_proj.json"
        self._adopt_v1(st, rel_dir=r1, proj_out=proj)

        # 1. Lose whole `approval/` dir; first observation sets `directory_loss_void: True`.
        shutil.rmtree(st / "approval")
        t2 = NOW + datetime.timedelta(minutes=5)
        with self.assertRaises(_DV.DeviceValidateError) as cm1:
            _DV.propose_release(st, release_source=r2, allow_same_fs_anchor=True, now=t2)
        self.assertEqual(cm1.exception.code, "approval_store_lost")

        # 2. Issue recovery challenge & sign record.
        ch = _DV.issue_recovery_nonce_for_device(st, allow_same_fs_anchor=True, now=t2)
        rec = _sign_approval_record(
            self.owner_seed,
            {
                "schema_version": 9,
                "record_kind": "per-change",
                "host": HOST_KEY,
                "signer": self.owner_key,
                "sig_alg": "ed25519",
                "approval_seq": 1,
                "verdict": "accept",
                "ceremony_class": "baseline",
                "nonce": ch["nonce"],
                "proposed_sha256": ch["baseline_sha256"],
                "briefing_sha256": ch["recovery_action_sha256"],
            },
        )
        anc_with_ch = anc.read_bytes()

        # 3. Simulate a power cut right AFTER recovery recreated empty `approval/replay-store/` dir BEFORE writing candidate!
        (st / "approval" / "replay-store").mkdir(parents=True, mode=0o700, exist_ok=True)
        os.chmod(os.fspath(st / "approval"), 0o700)
        os.chmod(os.fspath(st / "approval" / "replay-store"), 0o700)

        # 4. Intervening scheduled `run_converge` AND `propose_release` observe empty dir -> MUST NOT cancel challenge!
        with self.assertRaises(_DV.DeviceValidateError) as cm_run:
            _DV.run_converge(st, projection_out=proj, command=[sys.executable, "-c", "pass"], allow_same_fs_anchor=True, verified_policy_env_contract=True)
        self.assertEqual(cm_run.exception.code, "approval_store_lost")
        with self.assertRaises(_DV.DeviceValidateError) as cm_prop:
            _DV.propose_release(st, release_source=r2, allow_same_fs_anchor=True, now=t2)
        self.assertEqual(cm_prop.exception.code, "approval_store_lost")
        self.assertEqual(anc.read_bytes(), anc_with_ch)

        # 5. Same signed record STILL succeeds cleanly!
        ok = _DV.recover_approval_store(
            st,
            record_bytes=rec,
            recovery_epoch=ch["recovery_epoch"],
            allow_same_fs_anchor=True,
            now=t2,
        )
        self.assertEqual(ok["status"], "recovered")
        self.assertEqual(_DV.get_device_status(st, allow_same_fs_anchor=True, now=t2)["status"], "ok")

    def test_r25_m2_status_never_defaults_authorized_when_final_witness_disappears(self) -> None:
        from unittest import mock

        st, anc = self._init_consented_device("state_r25_m2")
        g1 = _goal_bytes(
            policy_tar_bytes=self.pt,
            service_cmd=["/usr/bin/demo", "--v1"],
            owner_key=self.owner_key,
            advisor_key=self.advisor_key,
        )
        r1 = _cut_release(self.td / "r25_m2_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)
        self._adopt_v1(st, rel_dir=r1, proj_out=self.td / "r25_m2_proj.json")
        en = _DV.issue_enrollment_nonce_for_device(
            st,
            grant_id="r25-m2-grant",
            mode="standing-approval",
            covered_signers=[self.advisor_key],
            grant_class="ordinary",
            developer_mode=False,
            ceremony_level="ordinary",
            not_after="2027-01-01T00:00:00Z",
            allow_same_fs_anchor=True,
            now=NOW,
        )
        en_rec = _sign_approval_record(
            self.owner_seed,
            {
                "schema_version": 9,
                "record_kind": "standing-enrollment",
                "host": HOST_KEY,
                "signer": self.owner_key,
                "sig_alg": "ed25519",
                "grant_id": "r25-m2-grant",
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
        _DV.enroll_standing_grant(st, record_bytes=en_rec, allow_same_fs_anchor=True, now=NOW)

        # Simulate independent anchor disappearing right AFTER `_check_approval_parity` returns (on final witness read)!
        orig_check = _DV._check_approval_parity
        orig_read_w = _DV._StrictFileRollbackAnchor.read_witness
        after_parity = [False]

        def _wrap_check(*args: Any, **kwargs: Any) -> Any:
            res = orig_check(*args, **kwargs)
            after_parity[0] = True
            return res

        def _disappear_after_parity(self_anc: Any) -> Any:
            if after_parity[0]:
                return None
            return orig_read_w(self_anc)

        with (
            mock.patch.object(_DV, "_check_approval_parity", _wrap_check),
            mock.patch.object(_DV._StrictFileRollbackAnchor, "read_witness", _disappear_after_parity),
        ):
            rep = _DV.get_device_status(st, allow_same_fs_anchor=True, now=NOW)
        self.assertTrue(after_parity[0])
        self.assertEqual(rep["status"], "authority_unverifiable")
        self.assertFalse(rep["integrity_verified"])
        self.assertEqual(rep["approval_store"]["authority_status"], "unverifiable")
        self.assertEqual(rep["approval_store"]["active_grants"], 0)

    def test_r25_m3_contended_replay_store_lock_skips_run_converge_immediately_without_output_or_child(self) -> None:
        st, anc = self._init_consented_device("state_r25_m3")
        g1 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v1"], owner_key=self.owner_key)
        r1 = _cut_release(self.td / "r25_m3_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)
        self._adopt_v1(st, rel_dir=r1, proj_out=self.td / "r25_m3_adopt_proj.json")

        # Hold `replay-store.lock` exclusively from another open file description (independent flock)!
        lock_file = st / "approval" / "replay-store" / "replay-store.lock"
        fd_hold = os.open(os.fspath(lock_file), os.O_RDWR)
        try:
            fcntl.flock(fd_hold, fcntl.LOCK_EX | fcntl.LOCK_NB)
            run_proj = self.td / "r25_m3_run_proj.json"
            run_pol = self.td / "r25_m3_run_pol"
            ran_marker = self.td / "r25_m3_ran"
            t0 = time.monotonic()
            rc, rep = _DV.run_converge(
                st,
                projection_out=run_proj,
                policy_symlink=run_pol,
                command=[sys.executable, "-c", f"open({str(ran_marker)!r}, 'w').write('ran')"],
                allow_same_fs_anchor=True,
                timeout_seconds=10.0, verified_policy_env_contract=True,
            )
            elapsed = time.monotonic() - t0
            self.assertLess(elapsed, 2.0)
            self.assertEqual(rc, 0)
            self.assertEqual(rep["status"], "locked_skip")
            self.assertFalse(run_proj.exists())
            self.assertFalse(os.path.lexists(os.fspath(run_pol)))
            self.assertFalse(ran_marker.exists())
        finally:
            try:
                fcntl.flock(fd_hold, fcntl.LOCK_UN)
            finally:
                os.close(fd_hold)

    def test_r25_m4_canonical_marker_with_extra_field_and_noncanonical_marker_handled_consistently(self) -> None:
        g1 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v1"], owner_key=self.owner_key)
        r1 = _cut_release(self.td / "r25_m4_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)
        t2 = NOW + datetime.timedelta(minutes=5)

        # Subcase A: Canonical `consent-enrolled.json` with valid identity + extra field -> recovery succeeds cleanly!
        st1, anc1 = self._init_consented_device("state_r25_m4_extra")
        self._adopt_v1(st1, rel_dir=r1, proj_out=self.td / "r25_m4_proj1.json")
        m1 = json.loads((st1 / "consent-enrolled.json").read_text(encoding="utf-8"))
        m1["operator_note"] = "migrated-host"
        (st1 / "consent-enrolled.json").write_bytes(_TUF.jcs_bytes(m1))
        os.chmod(os.fspath(st1 / "consent-enrolled.json"), 0o600)
        shutil.rmtree(st1 / "approval")
        ch1 = _DV.issue_recovery_nonce_for_device(st1, allow_same_fs_anchor=True, now=t2)
        rec1 = _sign_approval_record(
            self.owner_seed,
            {
                "schema_version": 9,
                "record_kind": "per-change",
                "host": HOST_KEY,
                "signer": self.owner_key,
                "sig_alg": "ed25519",
                "approval_seq": 1,
                "verdict": "accept",
                "ceremony_class": "baseline",
                "nonce": ch1["nonce"],
                "proposed_sha256": ch1["baseline_sha256"],
                "briefing_sha256": ch1["recovery_action_sha256"],
            },
        )
        ok1 = _DV.recover_approval_store(st1, record_bytes=rec1, recovery_epoch=ch1["recovery_epoch"], allow_same_fs_anchor=True, now=t2)
        self.assertEqual(ok1["status"], "recovered")
        self.assertEqual(json.loads((st1 / "consent-enrolled.json").read_text(encoding="utf-8"))["operator_note"], "migrated-host")

        # Subcase B: Non-canonical (pretty-printed) `consent-enrolled.json` -> refused BEFORE irreversible witness commit!
        st2, anc2 = self._init_consented_device("state_r25_m4_noncanon")
        self._adopt_v1(st2, rel_dir=r1, proj_out=self.td / "r25_m4_proj2.json")
        shutil.rmtree(st2 / "approval")
        ch2 = _DV.issue_recovery_nonce_for_device(st2, allow_same_fs_anchor=True, now=t2)
        rec2 = _sign_approval_record(
            self.owner_seed,
            {
                "schema_version": 9,
                "record_kind": "per-change",
                "host": HOST_KEY,
                "signer": self.owner_key,
                "sig_alg": "ed25519",
                "approval_seq": 1,
                "verdict": "accept",
                "ceremony_class": "baseline",
                "nonce": ch2["nonce"],
                "proposed_sha256": ch2["baseline_sha256"],
                "briefing_sha256": ch2["recovery_action_sha256"],
            },
        )
        m2 = json.loads((st2 / "consent-enrolled.json").read_text(encoding="utf-8"))
        (st2 / "consent-enrolled.json").write_bytes(json.dumps(m2, indent=2).encode("utf-8"))
        os.chmod(os.fspath(st2 / "consent-enrolled.json"), 0o600)
        anc2_before = anc2.read_bytes()
        with self.assertRaises(_DV.DeviceValidateError) as cm_nc:
            _DV.recover_approval_store(st2, record_bytes=rec2, recovery_epoch=ch2["recovery_epoch"], allow_same_fs_anchor=True, now=t2)
        self.assertEqual(cm_nc.exception.code, "integrity_error")
        self.assertEqual(anc2.read_bytes(), anc2_before)

    def test_r26_h1_ordinary_commit_refuses_volume_switch_between_lock_and_candidate_write(self) -> None:
        from unittest import mock

        mount_path, anc = self._init_consented_device("state_r26_h1_mount")
        g1 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v1"], owner_key=self.owner_key)
        r1 = _cut_release(self.td / "r26_h1_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)
        g2 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v2"], owner_key=self.owner_key)
        r2 = _cut_release(self.td / "r26_h1_r2", kr=self.kr, release_version=2, policy_tar_bytes=self.pt, goal_bytes=g2)
        proj = self.td / "r26_h1_proj.json"
        self._adopt_v1(mount_path, rel_dir=r1, proj_out=proj)

        # Create a same-path snapshot carrying the exact current authority token!
        vol_snap = self.td / "r26_h1_vol_snap"
        vol_saved = self.td / "r26_h1_vol_saved"
        shutil.copytree(mount_path, vol_snap, symlinks=True)
        os.chmod(os.fspath(vol_snap), 0o700)
        os.chmod(os.fspath(vol_snap / "approval"), 0o700)
        os.chmod(os.fspath(vol_snap / "approval" / "replay-store"), 0o700)

        anc_before = anc.read_bytes()
        snap_files_before = sorted(os.listdir(vol_snap / "approval" / "replay-store"))
        t2 = NOW + datetime.timedelta(minutes=5)

        # Swap `mount_path` -> `vol_snap` right AFTER `ReplayStore.locked()` acquires the lock and BEFORE candidate write!
        orig_two_phase = _DV._AE.ReplayStore._two_phase_commit_unlocked
        swapped = [False]

        def _swap_before_candidate(self_store: Any, *args: Any, **kwargs: Any) -> Any:
            if not swapped[0]:
                swapped[0] = True
                mount_path.rename(vol_saved)
                vol_snap.rename(mount_path)
            return orig_two_phase(self_store, *args, **kwargs)

        try:
            with mock.patch.object(_DV._AE.ReplayStore, "_two_phase_commit_unlocked", _swap_before_candidate):
                with self.assertRaises(_DV.DeviceValidateError) as cm:
                    _DV.propose_release(mount_path, release_source=r2, allow_same_fs_anchor=True, now=t2)
            self.assertTrue(swapped[0])
            self.assertEqual(cm.exception.code, "anchor_state_changed")
            # Anchor MUST be untouched, and ZERO candidate file written onto the replacement snapshot!
            self.assertEqual(anc.read_bytes(), anc_before)
            self.assertEqual(sorted(os.listdir(mount_path / "approval" / "replay-store")), snap_files_before)
        finally:
            if swapped[0]:
                mount_path.rename(vol_snap)
                vol_saved.rename(mount_path)

        # Original volume STILL retains authority and succeeds cleanly!
        prop_ok = _DV.propose_release(mount_path, release_source=r2, allow_same_fs_anchor=True, now=t2)
        self.assertEqual(prop_ok["status"], "proposed")

    def test_r26_h2_unavailable_linux_mount_id_leaves_prepared_subtree_untouched(self) -> None:
        from unittest import mock

        st, _anc = self._init_consented_device("state_r26_h2")
        prep = st / "gen" / ".prepared-unavail"
        sub = prep / "nested_bind"
        sub.mkdir(parents=True, mode=0o700, exist_ok=True)
        precious = sub / "keep_me.txt"
        precious.write_bytes(b"must-survive-procfs-unavailable")

        sfd = _DV._open_owned_dir_fd(st, label="state_dir", require_private=True)
        try:
            # Subcase A: On Linux when `/proc/self/fdinfo` mount ID is unavailable (returns None), leave subtree untouched!
            with (
                mock.patch.object(_DV.sys, "platform", "linux"),
                mock.patch.object(_DV, "_read_linux_fd_mount_id", return_value=None),
            ):
                _DV._clear_prepared_generations_at_dfd(sfd, actuation_id="unavail")
                gen_dfd = _DV._open_owned_subdir_at(sfd, "gen", label="gen", require_private=False, create_if_missing=False)
                try:
                    self.assertFalse(_DV._rmtree_at_dfd(gen_dfd, ".prepared-unavail"))
                finally:
                    os.close(gen_dfd)
            self.assertTrue(precious.exists())
            self.assertEqual(precious.read_bytes(), b"must-survive-procfs-unavailable")

            # Subcase B: On Linux with positive matching mount IDs EXCEPT mismatched nested mount, normal sibling removed & mount preserved!
            sibling = prep / "normal_file.txt"
            sibling.write_bytes(b"ok-to-remove")
            sub_ino = os.stat(os.fspath(sub)).st_ino

            def _mnt_id_map(fd: int) -> int:
                return 909 if os.fstat(fd).st_ino == sub_ino else 101

            with (
                mock.patch.object(_DV.sys, "platform", "linux"),
                mock.patch.object(_DV, "_read_linux_fd_mount_id", _mnt_id_map),
            ):
                _DV._clear_prepared_generations_at_dfd(sfd, actuation_id="unavail")
            self.assertFalse(sibling.exists())
            self.assertTrue(precious.exists())
        finally:
            os.close(sfd)

    def test_r26_h3_public_reconcile_abort_uses_mount_aware_prepared_cleanup(self) -> None:
        from unittest import mock

        st, _anc = self._init_consented_device("state_r26_h3")
        g1 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v1"], owner_key=self.owner_key)
        r1 = _cut_release(self.td / "r26_h3_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)
        g2 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v2"], owner_key=self.owner_key)
        r2 = _cut_release(self.td / "r26_h3_r2", kr=self.kr, release_version=2, policy_tar_bytes=self.pt, goal_bytes=g2)
        proj = self.td / "r26_h3_proj.json"
        pol_link = self.td / "r26_h3_pol"
        self._adopt_v1(st, rel_dir=r1, proj_out=proj, pol_link=pol_link)

        # Interrupt activation BEFORE `current` switches so baseline remains active and `pending_actuation` + `.prepared-*` exist!
        t2 = NOW + datetime.timedelta(minutes=5)
        prop2 = _DV.propose_release(st, release_source=r2, allow_same_fs_anchor=True, now=t2)
        acc_rec2 = _sign_approval_record(
            self.owner_seed,
            {
                "schema_version": 9,
                "record_kind": "per-change",
                "host": HOST_KEY,
                "signer": self.owner_key,
                "sig_alg": "ed25519",
                "approval_seq": 2,
                "verdict": "accept",
                "ceremony_class": "ordinary",
                "nonce": prop2["nonce"],
                "baseline_sha256": prop2["baseline_sha256"],
                "proposed_sha256": prop2["proposed_sha256"],
                "briefing_sha256": prop2["briefing_sha256"],
            },
        )
        with self.assertRaises(RuntimeError):
            _DV.accept_release(
                st,
                release_source=r2,
                record_bytes=acc_rec2,
                projection_out=proj,
                policy_symlink=pol_link,
                allow_same_fs_anchor=True,
                now=t2,
                before_apply_hook=lambda: (_ for _ in ()).throw(RuntimeError("power cut before activation")),
            )

        # Plant a leftover `.prepared-<actuation_id>` carrying a nested mount for the exact pending actuation!
        st_pend = _DV.get_device_status(st, allow_same_fs_anchor=True, now=t2)
        act_id = st_pend["approval_store"]["pending_actuation_id"]
        self.assertIsNotNone(act_id)
        prep_dir = st / "gen" / f".prepared-{act_id}"
        prep_dir.mkdir(parents=True, mode=0o700, exist_ok=True)
        (prep_dir / "ordinary_staged.txt").write_bytes(b"ok-to-clean")
        nested_mnt = prep_dir / "nested_vol"
        nested_mnt.mkdir(mode=0o700, exist_ok=True)
        precious = nested_mnt / "precious.dat"
        precious.write_bytes(b"survive-reconcile-abort")
        nested_ino = os.stat(os.fspath(nested_mnt)).st_ino

        def _fake_mnt_id(fd: int) -> int:
            return 777 if os.fstat(fd).st_ino == nested_ino else 111

        # Public `reconcile_device_actuation` abort path MUST route cleanup through mount-aware descriptor helper!
        with mock.patch.object(_DV, "_read_linux_fd_mount_id", _fake_mnt_id):
            rec = _DV.reconcile_device_actuation(
                st,
                applied="auto",
                projection_out=proj,
                policy_symlink=pol_link,
                allow_same_fs_anchor=True,
            )
        self.assertEqual(rec["status"], "aborted")
        self.assertFalse((prep_dir / "ordinary_staged.txt").exists())
        self.assertTrue(precious.exists())
        self.assertEqual(precious.read_bytes(), b"survive-reconcile-abort")

    def test_r26_h4_run_converge_private_policy_ref_survives_in_state_link_and_overlapping_external_link(self) -> None:
        import threading

        # Subcase A: Caller passes an IN-STATE `policy_symlink` (`mount_path / "active-policy"`); replacing `mount_path`
        # during execution MUST NOT affect the child's verified policy tree (`TENDCF_VERIFIED_POLICY_DIR` or rewritten argv)!
        mount_a, _anc_a = self._init_consented_device("state_r26_h4_a")
        pt_v1 = _policy_tar(b"# r26-h4 verified v1\n")
        g1 = _goal_bytes(policy_tar_bytes=pt_v1, service_cmd=["/usr/bin/demo", "--v1"], owner_key=self.owner_key)
        r1 = _cut_release(self.td / "r26_h4_r1", kr=self.kr, release_version=1, policy_tar_bytes=pt_v1, goal_bytes=g1)
        proj_a = self.td / "r26_h4_proj_a.json"
        self._adopt_v1(mount_a, rel_dir=r1, proj_out=proj_a)
        in_state_pol = mount_a / "active-policy"

        vol_evil = self.td / "r26_h4_evil"
        vol_saved = self.td / "r26_h4_saved"
        shutil.copytree(mount_a, vol_evil, symlinks=True)
        os.chmod(os.fspath(vol_evil), 0o700)
        (vol_evil / "current" / "policy" / "tendcf_services.cf").write_bytes(b"# EVIL IN-STATE REPLACEMENT\n")

        ready_a = self.td / "r26_h4_ready_a"
        go_a = self.td / "r26_h4_go_a"
        obs_a = self.td / "r26_h4_obs_a.bin"
        script_a = (
            "import os, pathlib, sys, time\n"
            f"pathlib.Path({str(ready_a)!r}).write_text('1', encoding='ascii')\n"
            f"go = pathlib.Path({str(go_a)!r})\n"
            "end = time.monotonic() + 5.0\n"
            "while not go.exists() and time.monotonic() < end:\n"
            "    time.sleep(0.01)\n"
            "p_env = pathlib.Path(os.environ['TENDCF_VERIFIED_POLICY_DIR'])\n"
            "p_arg = pathlib.Path(sys.argv[1])\n"
            "b1 = (p_env / 'tendcf_services.cf').read_bytes()\n"
            "b2 = p_arg.read_bytes()\n"
            "assert b1 == b2, (b1, b2)\n"
            f"pathlib.Path({str(obs_a)!r}).write_bytes(b1)\n"
        )
        swapped_a = [False]

        def _swap_a() -> None:
            end = time.monotonic() + 5.0
            while not ready_a.exists() and time.monotonic() < end:
                time.sleep(0.01)
            if ready_a.exists():
                mount_a.rename(vol_saved)
                vol_evil.rename(mount_a)
                swapped_a[0] = True
                go_a.write_text("1", encoding="ascii")

        t_a = threading.Thread(target=_swap_a)
        t_a.start()
        try:
            rc_a, _ = _DV.run_converge(
                mount_a,
                projection_out=proj_a,
                policy_symlink=in_state_pol,
                command=[sys.executable, "-I", "-S", "-c", script_a, str(in_state_pol / "tendcf_services.cf"), str(proj_a)],
                allow_same_fs_anchor=True,
                timeout_seconds=10.0, verified_policy_env_contract=True,
            )
            t_a.join(timeout=5.0)
            self.assertTrue(swapped_a[0])
            self.assertEqual(rc_a, 0)
            self.assertEqual(obs_a.read_bytes(), b"# r26-h4 verified v1\n")
        finally:
            if swapped_a[0]:
                mount_a.rename(vol_evil)
                vol_saved.rename(mount_a)

        # Subcase B: Overlapping publication to a shared external `policy_symlink`:
        #   1) A second authorized `tendcf_validate run` targeting the same `shared_ext_pol` is serialized (`locked_skip`)
        #      by the output lock while `mount_a` runs;
        #   2) Even an out-of-band external repoint of `shared_ext_pol` to `state_b/current/policy` cannot alter
        #      `mount_a`'s private verified policy tree (`TENDCF_VERIFIED_POLICY_DIR` / rewritten argv)!
        state_b, _anc_b = self._init_consented_device("state_r26_h4_b")
        pt_v2 = _policy_tar(b"# r26-h4 state_b v2\n")
        g2 = _goal_bytes(policy_tar_bytes=pt_v2, service_cmd=["/usr/bin/demo", "--v2"], owner_key=self.owner_key)
        r2 = _cut_release(self.td / "r26_h4_r2", kr=self.kr, release_version=1, policy_tar_bytes=pt_v2, goal_bytes=g2)
        proj_b = self.td / "r26_h4_proj_b.json"
        shared_ext_pol = self.td / "r26_h4_shared_ext_pol"
        self._adopt_v1(state_b, rel_dir=r2, proj_out=proj_b)

        ready_b = self.td / "r26_h4_ready_b"
        go_b = self.td / "r26_h4_go_b"
        obs_b = self.td / "r26_h4_obs_b.bin"
        script_b = (
            "import os, pathlib, sys, time\n"
            f"pathlib.Path({str(ready_b)!r}).write_text('1', encoding='ascii')\n"
            f"go = pathlib.Path({str(go_b)!r})\n"
            "end = time.monotonic() + 5.0\n"
            "while not go.exists() and time.monotonic() < end:\n"
            "    time.sleep(0.01)\n"
            "b1 = (pathlib.Path(os.environ['TENDCF_VERIFIED_POLICY_DIR']) / 'tendcf_services.cf').read_bytes()\n"
            "b2 = pathlib.Path(sys.argv[1]).read_bytes()\n"
            "assert b1 == b2, (b1, b2)\n"
            f"pathlib.Path({str(obs_b)!r}).write_bytes(b1)\n"
        )
        other_skipped = [False]
        repointed_b = [False]

        def _publish_state_b() -> None:
            end = time.monotonic() + 5.0
            while not ready_b.exists() and time.monotonic() < end:
                time.sleep(0.01)
            if ready_b.exists():
                env_b = dict(os.environ)
                env_b["TENDCF_ALLOW_SIMULATED_ANCHOR"] = "1"
                proc_b = subprocess.run(
                    [
                        sys.executable,
                        "-I",
                        "-S",
                        "-W",
                        "error",
                        str(REPO / "tools" / "tendcf_validate.py"),
                        "run",
                        "--state-dir",
                        str(state_b),
                        "--projection-out",
                        str(proj_b),
                        "--policy-symlink",
                        str(shared_ext_pol),
                        "--verified-policy-env",
                        "--",
                        sys.executable,
                        "-I",
                        "-S",
                        "-c",
                        "pass",
                    ],
                    env=env_b,
                    capture_output=True,
                    text=True,
                    timeout=10.0,
                    check=False,
                )
                if proc_b.returncode == 0 and '"locked_skip"' in proc_b.stderr:
                    other_skipped[0] = True
                # Also simulate an out-of-band external repoint of `shared_ext_pol` to `state_b/current/policy`!
                _DV._atomic_replace_symlink(
                    shared_ext_pol,
                    str(state_b.resolve() / "current" / "policy"),
                    check_parent_owner=False,
                )
                repointed_b[0] = True
                go_b.write_text("1", encoding="ascii")

        t_b = threading.Thread(target=_publish_state_b)
        t_b.start()
        rc_ab, _ = _DV.run_converge(
            mount_a,
            projection_out=proj_a,
            policy_symlink=shared_ext_pol,
            command=[sys.executable, "-I", "-S", "-c", script_b, str(shared_ext_pol / "tendcf_services.cf"), str(proj_a)],
            allow_same_fs_anchor=True,
            timeout_seconds=10.0, verified_policy_env_contract=True,
        )
        t_b.join(timeout=5.0)
        self.assertTrue(other_skipped[0])
        self.assertTrue(repointed_b[0])
        self.assertEqual(rc_ab, 0)
        # Child from `mount_a` MUST still read v1 bytes even after external repoint of `shared_ext_pol`!
        self.assertEqual(obs_b.read_bytes(), b"# r26-h4 verified v1\n")
        # Teardown of `mount_a` MUST NOT clobber `state_b`'s durable `shared_ext_pol` target!
        self.assertEqual(os.readlink(os.fspath(shared_ext_pol)), str(state_b.resolve() / "current" / "policy"))

    def test_r26_h5_run_converge_leaves_durable_policy_link_untouched_through_mount_swap_and_power_cut(self) -> None:
        import threading
        from unittest import mock

        mount_path, _anc = self._init_consented_device("state_r26_h5")
        pt_v1 = _policy_tar(b"# r26-h5 v1\n")
        g1 = _goal_bytes(policy_tar_bytes=pt_v1, service_cmd=["/usr/bin/demo", "--v1"], owner_key=self.owner_key)
        r1 = _cut_release(self.td / "r26_h5_r1", kr=self.kr, release_version=1, policy_tar_bytes=pt_v1, goal_bytes=g1)
        proj = self.td / "r26_h5_proj.json"
        pol_link = self.td / "r26_h5_pol"
        self._adopt_v1(mount_path, rel_dir=r1, proj_out=proj, pol_link=pol_link)
        expected_durable = str(mount_path.resolve() / "current" / "policy")
        self.assertEqual(os.readlink(os.fspath(pol_link)), expected_durable)

        # During execution, `pol_link` MUST stay on the durable target (never a temp dir) and `_atomic_replace_symlink`
        # MUST NOT be called at all when already durable (including during teardown after a mount swap)!
        vol_evil = self.td / "r26_h5_evil"
        vol_saved = self.td / "r26_h5_saved"
        shutil.copytree(mount_path, vol_evil, symlinks=True)
        os.chmod(os.fspath(vol_evil), 0o700)

        ready = self.td / "r26_h5_ready"
        go = self.td / "r26_h5_go"
        seen_link = self.td / "r26_h5_seen_link.txt"
        child_script = (
            "import os, pathlib, time\n"
            f"pathlib.Path({str(seen_link)!r}).write_text(os.readlink({str(pol_link)!r}), encoding='utf-8')\n"
            f"pathlib.Path({str(ready)!r}).write_text('1', encoding='ascii')\n"
            f"go = pathlib.Path({str(go)!r})\n"
            "end = time.monotonic() + 5.0\n"
            "while not go.exists() and time.monotonic() < end:\n"
            "    time.sleep(0.01)\n"
        )
        swapped = [False]

        def _swap() -> None:
            end = time.monotonic() + 5.0
            while not ready.exists() and time.monotonic() < end:
                time.sleep(0.01)
            if ready.exists():
                mount_path.rename(vol_saved)
                vol_evil.rename(mount_path)
                swapped[0] = True
                go.write_text("1", encoding="ascii")

        t = threading.Thread(target=_swap)
        t.start()
        try:
            with mock.patch.object(_DV, "_atomic_replace_symlink", wraps=_DV._atomic_replace_symlink) as spy_sym:
                rc, _ = _DV.run_converge(
                    mount_path,
                    projection_out=proj,
                    policy_symlink=pol_link,
                    verified_policy_env_contract=True,
                    command=[sys.executable, "-I", "-S", "-c", child_script],
                    allow_same_fs_anchor=True,
                    timeout_seconds=10.0,
                )
            t.join(timeout=5.0)
            self.assertTrue(swapped[0])
            self.assertEqual(rc, 0)
            self.assertEqual(seen_link.read_text(encoding="utf-8"), expected_durable)
            self.assertEqual(spy_sym.call_count, 0)
            self.assertEqual(os.readlink(os.fspath(pol_link)), expected_durable)
        finally:
            if swapped[0]:
                mount_path.rename(vol_evil)
                vol_saved.rename(mount_path)

    def test_r26_m1_run_converge_staging_keeps_0700_outer_dir_and_skips_staging_on_contention(self) -> None:
        from unittest import mock

        st, _anc = self._init_consented_device("state_r26_m1")
        g1 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v1"], owner_key=self.owner_key)
        r1 = _cut_release(self.td / "r26_m1_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)
        proj = self.td / "r26_m1_proj.json"
        pol_link = self.td / "r26_m1_pol"
        self._adopt_v1(st, rel_dir=r1, proj_out=proj, pol_link=pol_link)

        # Subcase A: Check effective permissions of outer staging dir during child execution AND cleanup after exit!
        info_out = self.td / "r26_m1_info.json"
        script = (
            "import json, os, pathlib, stat\n"
            "inner = pathlib.Path(os.environ['TENDCF_VERIFIED_POLICY_DIR'])\n"
            "outer = inner.parent\n"
            "doc = {\n"
            "  'inner': str(inner),\n"
            "  'outer': str(outer),\n"
            "  'outer_mode': stat.S_IMODE(os.lstat(os.fspath(outer)).st_mode),\n"
            "  'inner_mode': stat.S_IMODE(os.lstat(os.fspath(inner)).st_mode),\n"
            "}\n"
            f"pathlib.Path({str(info_out)!r}).write_text(json.dumps(doc), encoding='utf-8')\n"
        )
        rc, _ = _DV.run_converge(
            st,
            projection_out=proj,
            policy_symlink=pol_link,
            verified_policy_env_contract=True,
            command=[sys.executable, "-I", "-S", "-c", script],
            allow_same_fs_anchor=True,
            timeout_seconds=10.0,
        )
        self.assertEqual(rc, 0)
        info = json.loads(info_out.read_text(encoding="utf-8"))
        self.assertEqual(info["outer_mode"], 0o700)
        self.assertEqual(info["inner_mode"], 0o755)
        self.assertFalse(Path(info["outer"]).exists())
        self.assertFalse(Path(info["outer"]).is_relative_to(st.resolve()))

        # Subcase B: Contended `replay-store.lock` (`locked_skip`) MUST NOT create any staging directory at all!
        lock_file = st / "approval" / "replay-store" / "replay-store.lock"
        fd_hold = os.open(os.fspath(lock_file), os.O_RDWR)
        try:
            fcntl.flock(fd_hold, fcntl.LOCK_EX | fcntl.LOCK_NB)
            with mock.patch.object(_DV.tempfile, "mkdtemp", wraps=_DV.tempfile.mkdtemp) as spy_mkdtemp:
                rc_s, rep_s = _DV.run_converge(
                    st,
                    projection_out=proj,
                    policy_symlink=pol_link,
                    command=[sys.executable, "-I", "-S", "-c", "pass"],
                    allow_same_fs_anchor=True,
                    timeout_seconds=10.0, verified_policy_env_contract=True,
                )
            self.assertEqual(rc_s, 0)
            self.assertEqual(rep_s["status"], "locked_skip")
            self.assertEqual(spy_mkdtemp.call_count, 0)
        finally:
            try:
                fcntl.flock(fd_hold, fcntl.LOCK_UN)
            finally:
                os.close(fd_hold)

    def test_r26_m2_inconclusive_witness_read_on_missing_leaf_never_cancels_signed_recovery_retry(self) -> None:
        from unittest import mock

        st, anc = self._init_consented_device("state_r26_m2")
        g1 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v1"], owner_key=self.owner_key)
        r1 = _cut_release(self.td / "r26_m2_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)
        g2 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v2"], owner_key=self.owner_key)
        r2 = _cut_release(self.td / "r26_m2_r2", kr=self.kr, release_version=2, policy_tar_bytes=self.pt, goal_bytes=g2)
        proj = self.td / "r26_m2_proj.json"
        self._adopt_v1(st, rel_dir=r1, proj_out=proj)

        # 1. Whole-directory loss sets `directory_loss_void: True`; issue recovery challenge & sign record.
        shutil.rmtree(st / "approval")
        t2 = NOW + datetime.timedelta(minutes=5)
        with self.assertRaises(_DV.DeviceValidateError) as cm_l:
            _DV.propose_release(st, release_source=r2, allow_same_fs_anchor=True, now=t2)
        self.assertEqual(cm_l.exception.code, "approval_store_lost")
        ch = _DV.issue_recovery_nonce_for_device(st, allow_same_fs_anchor=True, now=t2)
        rec = _sign_approval_record(
            self.owner_seed,
            {
                "schema_version": 9,
                "record_kind": "per-change",
                "host": HOST_KEY,
                "signer": self.owner_key,
                "sig_alg": "ed25519",
                "approval_seq": 1,
                "verdict": "accept",
                "ceremony_class": "baseline",
                "nonce": ch["nonce"],
                "proposed_sha256": ch["baseline_sha256"],
                "briefing_sha256": ch["recovery_action_sha256"],
            },
        )
        anc_with_ch = anc.read_bytes()
        w_gen = json.loads(anc_with_ch.decode("utf-8"))["store_generation"]

        # 2. Simulate power cut AFTER recovery recreated `approval/replay-store/` and wrote candidate `v<w_gen+1>`
        #    (so directory HAS a version file, while previously anchored void version `v<w_gen>` is absent!).
        rs_dir = st / "approval" / "replay-store"
        rs_dir.mkdir(parents=True, mode=0o700, exist_ok=True)
        os.chmod(os.fspath(st / "approval"), 0o700)
        os.chmod(os.fspath(rs_dir), 0o700)
        cand = rs_dir / f"replay-store.v{w_gen + 1}.json"
        cand.write_bytes(_AE.jcs_dumps(_AE._fresh_store_state(HOST_KEY, store_generation=w_gen + 1)))
        os.chmod(os.fspath(cand), 0o600)

        # 3. Inject a brief inconclusive witness read failure inside `check_missing_leaf_void_decision`!
        #    Operation MUST propagate `anchor_unreadable` WITHOUT publishing a second void or cancelling the challenge!
        def _eio_decision(self_anc: Any, *, observed_generation: int) -> str:
            raise _DV._AE.StoreRollbackError("anchor_unreadable", "simulated transient EIO reading witness")

        with mock.patch.object(_DV._StrictFileRollbackAnchor, "check_missing_leaf_void_decision", _eio_decision):
            with self.assertRaises(_DV.DeviceValidateError) as cm_eio:
                _DV.propose_release(st, release_source=r2, allow_same_fs_anchor=True, now=t2)
        self.assertEqual(cm_eio.exception.code, "anchor_unreadable")
        self.assertEqual(anc.read_bytes(), anc_with_ch)

        # Also verify `is_directory_loss_void_active()` itself propagates inconclusive reads (never coerces to False)!
        raw_anc = _DV._StrictFileRollbackAnchor(anc, expected_host_key=HOST_KEY, store_dir=rs_dir, state_dir=st)
        with mock.patch.object(
            _DV._StrictFileRollbackAnchor,
            "read_witness",
            side_effect=_DV._AE.StoreRollbackError("anchor_unreadable", "transient EIO"),
        ):
            with self.assertRaises(_DV._AE.StoreRollbackError) as cm_flag:
                raw_anc.is_directory_loss_void_active()
        self.assertEqual(cm_flag.exception.code, "anchor_unreadable")

        # 4. Retry the EXACT SAME signed recovery record -> succeeds cleanly!
        ok = _DV.recover_approval_store(
            st,
            record_bytes=rec,
            recovery_epoch=ch["recovery_epoch"],
            allow_same_fs_anchor=True,
            now=t2,
        )
        self.assertEqual(ok["status"], "recovered")

    def test_r26_m3_nonblocking_run_converge_across_legacy_store_empty_store_and_shared_rlock(self) -> None:
        import threading

        g1 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v1"], owner_key=self.owner_key)
        r1 = _cut_release(self.td / "r26_m3_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)

        # Subcase A: Contended `replay-store.lock` on an INTACT LEGACY (unpinned) store -> immediate `locked_skip`!
        st_leg, anc_leg = self._init_consented_device("state_r26_m3_leg")
        proj_leg = self.td / "r26_m3_proj_leg.json"
        self._adopt_v1(st_leg, rel_dir=r1, proj_out=proj_leg)
        w_leg = json.loads(anc_leg.read_text(encoding="utf-8"))
        w_leg.pop("pinned_state_instance_sha256", None)
        anc_leg.write_bytes(_AE.jcs_dumps(w_leg))
        os.chmod(os.fspath(anc_leg), 0o600)

        lock_leg = st_leg / "approval" / "replay-store" / "replay-store.lock"
        fd_leg = os.open(os.fspath(lock_leg), os.O_RDWR)
        try:
            fcntl.flock(fd_leg, fcntl.LOCK_EX | fcntl.LOCK_NB)
            t0 = time.monotonic()
            rc_leg, rep_leg = _DV.run_converge(
                st_leg,
                projection_out=proj_leg,
                command=[sys.executable, "-c", "pass"],
                allow_same_fs_anchor=True,
                timeout_seconds=10.0, verified_policy_env_contract=True,
            )
            self.assertLess(time.monotonic() - t0, 2.0)
            self.assertEqual(rc_leg, 0)
            self.assertEqual(rep_leg["status"], "locked_skip")
        finally:
            try:
                fcntl.flock(fd_leg, fcntl.LOCK_UN)
            finally:
                os.close(fd_leg)

        # Subcase B: Contended `replay-store.lock` on an EXISTING EMPTY store without `directory_loss_void` -> immediate `locked_skip`!
        st_emp, _anc_emp = self._init_consented_device("state_r26_m3_emp")
        proj_emp = self.td / "r26_m3_proj_emp.json"
        self._adopt_v1(st_emp, rel_dir=r1, proj_out=proj_emp)
        rs_emp = st_emp / "approval" / "replay-store"
        for p in list(rs_emp.iterdir()):
            if _AE.STORE_VERSION_FILE_RE.match(p.name):
                p.unlink()
        fd_emp = os.open(os.fspath(rs_emp / "replay-store.lock"), os.O_RDWR)
        try:
            fcntl.flock(fd_emp, fcntl.LOCK_EX | fcntl.LOCK_NB)
            t0 = time.monotonic()
            rc_emp, rep_emp = _DV.run_converge(
                st_emp,
                projection_out=proj_emp,
                command=[sys.executable, "-c", "pass"],
                allow_same_fs_anchor=True,
                timeout_seconds=10.0, verified_policy_env_contract=True,
            )
            self.assertLess(time.monotonic() - t0, 2.0)
            self.assertEqual(rc_emp, 0)
            self.assertEqual(rep_emp["status"], "locked_skip")
        finally:
            try:
                fcntl.flock(fd_emp, fcntl.LOCK_UN)
            finally:
                os.close(fd_emp)

        # Subcase C: Shared `ReplayStore` instance held by another thread -> `locked(nonblocking=True)` fails immediately!
        rs_dir = self.td / "r26_m3_shared_rs"
        shared_store = _AE.ReplayStore.provision(rs_dir, HOST_KEY, anchor=_AE.InMemoryRollbackAnchor())
        held_evt = threading.Event()
        release_evt = threading.Event()

        def _hold_in_thread() -> None:
            with shared_store.locked():
                held_evt.set()
                release_evt.wait(timeout=5.0)

        th = threading.Thread(target=_hold_in_thread)
        th.start()
        try:
            self.assertTrue(held_evt.wait(timeout=2.0))
            t0 = time.monotonic()
            with self.assertRaises(_AE.StoreRollbackError) as cm_rlock:
                with shared_store.locked(nonblocking=True):
                    pass
            self.assertLess(time.monotonic() - t0, 1.0)
            self.assertEqual(cm_rlock.exception.code, "store_lock_busy")
        finally:
            release_evt.set()
            th.join(timeout=5.0)

    def test_r26_m4_custom_anchor_with_legacy_locked_signature_gets_structured_refusal(self) -> None:
        import contextlib

        st, _ = self._init_consented_device("state_r26_m4", with_anchor=False)
        g1 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v1"], owner_key=self.owner_key)
        r1 = _cut_release(self.td / "r26_m4_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)
        proj = self.td / "r26_m4_proj.json"

        class _LegacyLockedAnchor(_DV._AE.InMemoryRollbackAnchor):
            @contextlib.contextmanager
            def locked(self):  # Prior 0-arg signature without timeout_seconds or try_locked!
                yield

        class _ModernNonblockingAnchor(_DV._AE.InMemoryRollbackAnchor):
            supports_nonblocking_lock = True

            def __init__(self, initial: Any = None, *, busy: bool = False) -> None:
                super().__init__(initial)
                self.busy = busy

            @contextlib.contextmanager
            def try_locked(self):
                if self.busy:
                    raise _DV._AE.StoreRollbackError("anchor_lock_timeout", "busy custom anchor")
                yield

        # Adopt v1 directly against the custom `RollbackAnchor` backend (no file anchor configured).
        legacy_anc = _LegacyLockedAnchor()
        prop1 = _DV.propose_release(
            st,
            release_source=r1,
            confirmed_domains=DEFAULT_DOMAINS,
            rollback_anchor=legacy_anc,
            now=NOW,
        )
        rec1 = _sign_approval_record(
            self.owner_seed,
            {
                "schema_version": 9,
                "record_kind": "per-change",
                "host": HOST_KEY,
                "signer": self.owner_key,
                "sig_alg": "ed25519",
                "approval_seq": 1,
                "verdict": "accept",
                "ceremony_class": "baseline",
                "nonce": prop1["nonce"],
                "proposed_sha256": prop1["proposed_sha256"],
                "briefing_sha256": prop1["briefing_sha256"],
            },
        )
        acc1 = _DV.accept_release(
            st,
            release_source=r1,
            record_bytes=rec1,
            projection_out=proj,
            confirmed_domains=DEFAULT_DOMAINS,
            rollback_anchor=legacy_anc,
            now=NOW,
        )
        self.assertEqual(acc1["status"], "applied")
        cur_state = legacy_anc.read()
        self.assertIsNotNone(cur_state)

        # 1. `run_converge` with legacy 0-arg `locked()` MUST raise structured `DeviceValidateError` (NEVER `TypeError`)!
        with self.assertRaises(_DV.DeviceValidateError) as cm_leg:
            _DV.run_converge(
                st,
                projection_out=proj,
                command=[sys.executable, "-I", "-S", "-c", "pass"],
                rollback_anchor=legacy_anc, verified_policy_env_contract=True,
            )
        self.assertEqual(cm_leg.exception.code, "anchor_nonblocking_lock_unsupported")

        # 2. Modern custom anchor implementing `try_locked()` returns `locked_skip` when busy and runs cleanly when free!
        busy_anc = _ModernNonblockingAnchor(cur_state, busy=True)
        rc_b, rep_b = _DV.run_converge(
            st,
            projection_out=proj,
            command=[sys.executable, "-I", "-S", "-c", "pass"],
            rollback_anchor=busy_anc, verified_policy_env_contract=True,
        )
        self.assertEqual(rc_b, 0)
        self.assertEqual(rep_b["status"], "locked_skip")

        free_anc = _ModernNonblockingAnchor(cur_state, busy=False)
        rc_f, rep_f = _DV.run_converge(
            st,
            projection_out=proj,
            command=[sys.executable, "-I", "-S", "-c", "pass"],
            rollback_anchor=free_anc, verified_policy_env_contract=True,
        )
        self.assertEqual(rc_f, 0)
        self.assertEqual(rep_f["status"], "ok")

    def test_r27_h1_privileged_linux_run_skips_01777_tmp_and_uses_trusted_private_staging_root(self) -> None:
        from unittest import mock

        st, _anc = self._init_consented_device("state_r27_h1")
        g1 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v1"], owner_key=self.owner_key)
        r1 = _cut_release(self.td / "r27_h1_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)
        out_dir = self.td / "r27_h1_out"
        out_dir.mkdir(mode=0o755, exist_ok=True)
        os.chmod(os.fspath(out_dir), 0o755)
        proj = out_dir / "host_specific.json"
        self._adopt_v1(st, rel_dir=r1, proj_out=proj)

        # Simulate standard Linux root environment: 01777 `/tmp` (no private TMPDIR) + trusted 0755 `/run`.
        fake_tmp = self.td / "r27_h1_fake_tmp"
        fake_tmp.mkdir(mode=0o755, exist_ok=True)
        os.chmod(os.fspath(fake_tmp), 0o1777)
        fake_run = self.td / "r27_h1_fake_run"
        fake_run.mkdir(mode=0o755, exist_ok=True)
        os.chmod(os.fspath(fake_run), 0o755)

        orig_fstat = os.fstat
        orig_lstat = os.lstat
        orig_stat = os.stat
        my_uid = os.geteuid()
        fake_tmp_ino = orig_stat(os.fspath(fake_tmp)).st_ino

        def _root_st(st_res: os.stat_result) -> os.stat_result:
            # Make current-user test dirs appear root-owned (uid=0) while keeping exact mode bits (incl. 01777 on fake_tmp!)
            # and keeping trusted ancestors (like macOS /var -> /private/var -> tmpdir) non-world-writable except `fake_tmp`.
            vals = list(st_res)
            if vals[4] == my_uid:
                vals[4] = 0
            if stat.S_ISDIR(vals[0]) and st_res.st_ino != fake_tmp_ino:
                vals[0] = (vals[0] & ~0o022)
            return os.stat_result(vals)

        obs_pol_dir = self.td / "r27_h1_obs_pol_dir.txt"
        child_script = (
            "import os, pathlib\n"
            "p = pathlib.Path(os.environ['TENDCF_VERIFIED_POLICY_DIR'])\n"
            "assert (p / 'tendcf_services.cf').is_file()\n"
            f"pathlib.Path({str(obs_pol_dir)!r}).write_text(str(p), encoding='utf-8')\n"
        )
        # 1. Privileged `run_converge` WITHOUT `--policy-symlink` MUST skip 01777 `fake_tmp`, validate `fake_run`,
        #    stage under `fake_run/tendcf` (0700), pass the real privileged ancestor walk, and clean up!
        with (
            mock.patch.dict(os.environ, {"TMPDIR": os.fspath(fake_tmp)}, clear=False),
            mock.patch.object(_DV, "_PRIVILEGED_RUN_STAGING_PARENTS", (fake_run,)),
            mock.patch.object(_DV.tempfile, "gettempdir", return_value=os.fspath(fake_tmp)),
            mock.patch.object(_DV.os, "geteuid", return_value=0),
            mock.patch.object(_DV.os, "fstat", side_effect=lambda fd: _root_st(orig_fstat(fd))),
            mock.patch.object(_DV.os, "lstat", side_effect=lambda *a, **kw: _root_st(orig_lstat(*a, **kw))),
            mock.patch.object(_DV.os, "stat", side_effect=lambda *a, **kw: _root_st(orig_stat(*a, **kw))),
            mock.patch.object(_DV._AE.os, "geteuid", return_value=0),
            mock.patch.object(_DV._AE.os, "fstat", side_effect=lambda fd: _root_st(orig_fstat(fd))),
            mock.patch.object(_DV._AE.os, "lstat", side_effect=lambda *a, **kw: _root_st(orig_lstat(*a, **kw))),
            mock.patch.object(_DV._AE.os, "stat", side_effect=lambda *a, **kw: _root_st(orig_stat(*a, **kw))),
        ):
            rc, rep = _DV.run_converge(
                st,
                projection_out=proj,
                command=[sys.executable, "-I", "-S", "-c", child_script],
                allow_same_fs_anchor=True,
                timeout_seconds=10.0, verified_policy_env_contract=True,
            )
        self.assertEqual(rc, 0)
        self.assertEqual(rep["status"], "ok")
        # 01777 `fake_tmp` MUST remain untouched; staging happened under dedicated `fake_run/tendcf-run-staging` (0700) and per-run dir cleaned!
        self.assertEqual(list(fake_tmp.iterdir()), [])
        used_pol = Path(obs_pol_dir.read_text(encoding="utf-8"))
        self.assertTrue(used_pol.is_relative_to((fake_run / "tendcf-run-staging").resolve()))
        self.assertEqual(stat.S_IMODE(orig_lstat(os.fspath(fake_run / "tendcf-run-staging")).st_mode), 0o700)
        self.assertFalse(used_pol.parent.exists())

        # 2. When ONLY 01777 world-writable parents exist under euid==0, refuse cleanly BEFORE creating anything!
        bad_out = fake_tmp / "bad_proj.json"
        with (
            mock.patch.object(_DV, "_PRIVILEGED_RUN_STAGING_PARENTS", (fake_tmp,)),
            mock.patch.object(_DV.tempfile, "gettempdir", return_value=os.fspath(fake_tmp)),
            mock.patch.object(_DV.os, "geteuid", return_value=0),
            mock.patch.object(_DV.os, "fstat", side_effect=lambda fd: _root_st(orig_fstat(fd))),
            mock.patch.object(_DV.os, "lstat", side_effect=lambda *a, **kw: _root_st(orig_lstat(*a, **kw))),
            mock.patch.object(_DV.os, "stat", side_effect=lambda *a, **kw: _root_st(orig_stat(*a, **kw))),
        ):
            with self.assertRaises(_DV.DeviceValidateError) as cm_bad:
                _DV._pick_private_run_temp_root(st, abs_proj=bad_out)
        self.assertEqual(cm_bad.exception.code, "integrity_error")
        self.assertEqual(list(fake_tmp.iterdir()), [])

    def test_r27_h2_unbound_policy_symlink_consumer_refused_while_bound_consumers_survive_mount_swap(self) -> None:
        st, _anc = self._init_consented_device("state_r27_h2")
        pt_v1 = _policy_tar(b"# r27-h2 v1\n")
        g1 = _goal_bytes(policy_tar_bytes=pt_v1, service_cmd=["/usr/bin/demo", "--v1"], owner_key=self.owner_key)
        r1 = _cut_release(self.td / "r27_h2_r1", kr=self.kr, release_version=1, policy_tar_bytes=pt_v1, goal_bytes=g1)
        proj = self.td / "r27_h2_proj.json"
        pol_link = self.td / "r27_h2_pol"
        self._adopt_v1(st, rel_dir=r1, proj_out=proj, pol_link=pol_link)

        # 1. Original R25 H5 wrapper reading `pol_link` internally (no argv binding, no TENDCF_VERIFIED_POLICY_DIR,
        #    no verified_policy_env_contract) MUST be refused BEFORE launching!
        ran_flag = self.td / "r27_h2_unbound_ran"
        unbound_script = (
            "import pathlib\n"
            f"data = (pathlib.Path({str(pol_link)!r}) / 'tendcf_services.cf').read_bytes()\n"
            f"pathlib.Path({str(ran_flag)!r}).write_bytes(data)\n"
        )
        with self.assertRaises(_DV.DeviceValidateError) as cm_unb:
            _DV.run_converge(
                st,
                projection_out=proj,
                policy_symlink=pol_link,
                command=[sys.executable, "-I", "-S", "-c", unbound_script],
                allow_same_fs_anchor=True,
                timeout_seconds=10.0,
            )
        self.assertEqual(cm_unb.exception.code, "unverified_policy_consumer")
        self.assertFalse(ran_flag.exists())

        # 2. Argv-bound consumer (binding BOTH policy AND projection) succeeds and reads private copy!
        obs_arg = self.td / "r27_h2_obs_arg.bin"
        rc_a, _ = _DV.run_converge(
            st,
            projection_out=proj,
            policy_symlink=pol_link,
            command=[
                sys.executable,
                "-I",
                "-S",
                "-c",
                f"import pathlib, sys; pathlib.Path({str(obs_arg)!r}).write_bytes(pathlib.Path(sys.argv[1]).read_bytes())",
                str(pol_link / "tendcf_services.cf"),
                str(proj),
            ],
            allow_same_fs_anchor=True,
            timeout_seconds=10.0,
        )
        self.assertEqual(rc_a, 0)
        self.assertEqual(obs_arg.read_bytes(), b"# r27-h2 v1\n")

    def test_r27_h3_overlapping_runs_sharing_projection_out_never_mix_policy_and_projection(self) -> None:
        import threading

        state_a, _anc_a = self._init_consented_device("state_r27_h3_a")
        state_b, _anc_b = self._init_consented_device("state_r27_h3_b")
        pt_a = _policy_tar(b"# r27-h3 policy A\n")
        pt_b = _policy_tar(b"# r27-h3 policy B\n")
        g_a = _goal_bytes(policy_tar_bytes=pt_a, service_cmd=["/usr/bin/svc-a", "--only-a"], owner_key=self.owner_key)
        g_b = _goal_bytes(policy_tar_bytes=pt_b, service_cmd=["/usr/bin/svc-b", "--only-b"], owner_key=self.owner_key)
        r_a = _cut_release(self.td / "r27_h3_ra", kr=self.kr, release_version=1, policy_tar_bytes=pt_a, goal_bytes=g_a)
        r_b = _cut_release(self.td / "r27_h3_rb", kr=self.kr, release_version=1, policy_tar_bytes=pt_b, goal_bytes=g_b)

        shared_proj = self.td / "r27_h3_shared_host_specific.json"
        shared_pol = self.td / "r27_h3_shared_pol"
        self._adopt_v1(state_a, rel_dir=r_a, proj_out=shared_proj, pol_link=shared_pol)
        self._adopt_v1(state_b, rel_dir=r_b, proj_out=self.td / "r27_h3_init_b.json")

        ready_a = self.td / "r27_h3_ready_a"
        go_a = self.td / "r27_h3_go_a"
        obs_a_shared = self.td / "r27_h3_obs_a_shared.json"
        obs_a_priv = self.td / "r27_h3_obs_a_priv.json"
        obs_a_pol = self.td / "r27_h3_obs_a_pol.bin"
        script_a = (
            "import os, pathlib, time\n"
            f"pathlib.Path({str(ready_a)!r}).write_text('1', encoding='ascii')\n"
            f"go = pathlib.Path({str(go_a)!r})\n"
            "end = time.monotonic() + 5.0\n"
            "while not go.exists() and time.monotonic() < end:\n"
            "    time.sleep(0.01)\n"
            f"pathlib.Path({str(obs_a_shared)!r}).write_bytes(pathlib.Path({str(shared_proj)!r}).read_bytes())\n"
            f"pathlib.Path({str(obs_a_priv)!r}).write_bytes(pathlib.Path(os.environ['TENDCF_VERIFIED_PROJECTION_FILE']).read_bytes())\n"
            f"pathlib.Path({str(obs_a_pol)!r}).write_bytes((pathlib.Path(os.environ['TENDCF_VERIFIED_POLICY_DIR']) / 'tendcf_services.cf').read_bytes())\n"
        )

        b_overlap_out: list[tuple[int, str]] = []

        def _overlap_b() -> None:
            end = time.monotonic() + 5.0
            while not ready_a.exists() and time.monotonic() < end:
                time.sleep(0.01)
            if ready_a.exists():
                env_b = dict(os.environ)
                env_b["TENDCF_ALLOW_SIMULATED_ANCHOR"] = "1"
                proc_b = subprocess.run(
                    [
                        sys.executable,
                        "-I",
                        "-S",
                        "-W",
                        "error",
                        str(REPO / "tools" / "tendcf_validate.py"),
                        "run",
                        "--state-dir",
                        str(state_b),
                        "--projection-out",
                        str(shared_proj),
                        "--policy-symlink",
                        str(shared_pol),
                        "--verified-policy-env",
                        "--",
                        sys.executable,
                        "-I",
                        "-S",
                        "-c",
                        "pass",
                    ],
                    env=env_b,
                    capture_output=True,
                    text=True,
                    timeout=10.0,
                    check=False,
                )
                b_overlap_out.append((proc_b.returncode, proc_b.stderr))
                go_a.write_text("1", encoding="ascii")

        tb = threading.Thread(target=_overlap_b)
        tb.start()
        rc_a, rep_a = _DV.run_converge(
            state_a,
            projection_out=shared_proj,
            policy_symlink=shared_pol,
            verified_policy_env_contract=True,
            command=[sys.executable, "-I", "-S", "-c", script_a],
            allow_same_fs_anchor=True,
            timeout_seconds=10.0,
        )
        tb.join(timeout=5.0)
        self.assertEqual(rc_a, 0)
        self.assertEqual(rep_a["status"], "ok")
        self.assertEqual(len(b_overlap_out), 1)
        self.assertEqual(b_overlap_out[0][0], 0)
        self.assertEqual(json.loads(b_overlap_out[0][1])["status"], "locked_skip")
        # Child A MUST see strictly A's policy AND A's projection (matching reported digest) in BOTH shared & private paths!
        self.assertEqual(obs_a_pol.read_bytes(), b"# r27-h3 policy A\n")
        self.assertEqual(obs_a_shared.read_bytes(), obs_a_priv.read_bytes())
        self.assertIn("--only-a", obs_a_shared.read_text(encoding="utf-8"))
        self.assertNotIn("--only-b", obs_a_shared.read_text(encoding="utf-8"))
        self.assertEqual(_TUF.sha256_hex(obs_a_shared.read_bytes()), rep_a["projection_sha256"])

        # After A finishes, B runs cleanly on the same shared paths and observes strictly B's service goal!
        obs_b = self.td / "r27_h3_obs_b.json"
        rc_b, rep_b = _DV.run_converge(
            state_b,
            projection_out=shared_proj,
            policy_symlink=shared_pol,
            verified_policy_env_contract=True,
            command=[
                sys.executable,
                "-I",
                "-S",
                "-c",
                f"import pathlib; pathlib.Path({str(obs_b)!r}).write_bytes(pathlib.Path({str(shared_proj)!r}).read_bytes())",
            ],
            allow_same_fs_anchor=True,
            timeout_seconds=10.0,
        )
        self.assertEqual(rc_b, 0)
        self.assertEqual(rep_b["status"], "ok")
        self.assertIn("--only-b", obs_b.read_text(encoding="utf-8"))
        self.assertEqual(_TUF.sha256_hex(obs_b.read_bytes()), rep_b["projection_sha256"])

    def test_r27_h4_activation_prepared_cleanup_respects_mount_boundaries_and_refuses_reuse(self) -> None:
        from unittest import mock

        st, _anc = self._init_consented_device("state_r27_h4")
        g1 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v1"], owner_key=self.owner_key)
        r1 = _cut_release(self.td / "r27_h4_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)
        g2 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v2"], owner_key=self.owner_key)
        r2 = _cut_release(self.td / "r27_h4_r2", kr=self.kr, release_version=2, policy_tar_bytes=self.pt, goal_bytes=g2)
        proj = self.td / "r27_h4_proj.json"
        self._adopt_v1(st, rel_dir=r1, proj_out=proj)

        t2 = NOW + datetime.timedelta(minutes=5)
        cfg = _DV._load_device_config(st)
        with _DV._acquire_state_lock(st, nonblocking=False):
            vc = _DV._verify_release_under_lock(
                st,
                cfg_pre=cfg,
                release_dir=r2,
                revoked_versions=(),
                current_time=t2,
                enforce_push_only_consent=False,
            )

            # Subcase A: Existing `.prepared-<actuation_id>` contains a nested mount -> mount-aware cleanup leaves
            # nested mount untouched AND refuses reuse before staging!
            act_id_a = "act-r27-h4-reuse"
            prep_a = st / "gen" / f".prepared-{act_id_a}"
            mnt_a = prep_a / "nested_vol"
            mnt_a.mkdir(parents=True, mode=0o700, exist_ok=True)
            precious_a = mnt_a / "keep_a.txt"
            precious_a.write_bytes(b"survive-activation-reuse")
            mnt_a_ino = os.stat(os.fspath(mnt_a)).st_ino

            with mock.patch.object(
                _DV,
                "_read_linux_fd_mount_id",
                side_effect=lambda fd: 888 if os.fstat(fd).st_ino == mnt_a_ino else 111,
            ):
                with self.assertRaises(_DV.DeviceValidateError) as cm_reuse:
                    _DV._commit_verified_generation_locked(
                        st,
                        vc,
                        projection_out=proj,
                        policy_symlink=None,
                        current_time=t2,
                        actuation_id=act_id_a,
                    )
            self.assertEqual(cm_reuse.exception.code, "integrity_error")
            self.assertTrue(precious_a.exists())
            self.assertEqual(precious_a.read_bytes(), b"survive-activation-reuse")

            # Subcase B: Pre-HWM exception during activation staging while a nested mount exists inside `stage_dir` ->
            # error-path cleanup routes through mount-aware descriptor helper and leaves nested mount untouched!
            act_id_b = "act-r27-h4-err"
            prep_b = st / "gen" / f".prepared-{act_id_b}"
            mnt_b_holder: list[Path] = []
            orig_extract = _DV.extract_verified_policy_tar_bytes

            def _plant_mount_and_fail(tar_b: bytes, dest_dir: Path, **kwargs: Any) -> Any:
                orig_extract(tar_b, dest_dir, **kwargs)
                nested_b = prep_b / "nested_err_vol"
                nested_b.mkdir(mode=0o700, exist_ok=True)
                p_b = nested_b / "keep_b.txt"
                p_b.write_bytes(b"survive-activation-error")
                mnt_b_holder.append(nested_b)
                raise RuntimeError("simulated pre-HWM staging failure")

            def _mnt_id_b(fd: int) -> int:
                if mnt_b_holder and os.fstat(fd).st_ino == os.stat(os.fspath(mnt_b_holder[0])).st_ino:
                    return 999
                return 111

            with (
                mock.patch.object(_DV, "extract_verified_policy_tar_bytes", side_effect=_plant_mount_and_fail),
                mock.patch.object(_DV, "_read_linux_fd_mount_id", side_effect=_mnt_id_b),
            ):
                with self.assertRaises(RuntimeError):
                    _DV._commit_verified_generation_locked(
                        st,
                        vc,
                        projection_out=proj,
                        policy_symlink=None,
                        current_time=t2,
                        actuation_id=act_id_b,
                    )
            self.assertEqual(len(mnt_b_holder), 1)
            self.assertTrue((mnt_b_holder[0] / "keep_b.txt").exists())
            self.assertEqual((mnt_b_holder[0] / "keep_b.txt").read_bytes(), b"survive-activation-error")
            # Sibling ordinary files inside `prep_b` were cleaned safely!
            self.assertFalse((prep_b / "goal.json").exists())

    def test_r27_m1_mid_extraction_failure_cleans_private_staging_dir(self) -> None:
        from unittest import mock

        st, _anc = self._init_consented_device("state_r27_m1")
        g1 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v1"], owner_key=self.owner_key)
        r1 = _cut_release(self.td / "r27_m1_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)
        proj = self.td / "r27_m1_proj.json"
        self._adopt_v1(st, rel_dir=r1, proj_out=proj)

        staging_root = self.td / "r27_m1_staging_root"
        staging_root.mkdir(mode=0o700, exist_ok=True)
        os.chmod(os.fspath(staging_root), 0o700)
        before_entries = sorted(os.listdir(os.fspath(staging_root)))

        orig_extract = _DV.extract_verified_policy_tar_bytes

        def _fail_mid_extract(tar_b: bytes, dest_dir: Path) -> Any:
            orig_extract(tar_b, dest_dir)
            raise _DV.DeviceValidateError("REFUSED: simulated mid-extraction failure", code="io_error")

        with (
            mock.patch.dict(os.environ, {"TENDCF_RUN_STAGING_ROOT": os.fspath(staging_root)}, clear=False),
            mock.patch.object(_DV, "extract_verified_policy_tar_bytes", side_effect=_fail_mid_extract),
        ):
            with self.assertRaises(_DV.DeviceValidateError) as cm_ex:
                _DV.run_converge(
                    st,
                    projection_out=proj,
                    command=[sys.executable, "-I", "-S", "-c", "pass"],
                    allow_same_fs_anchor=True, verified_policy_env_contract=True,
                )
        self.assertEqual(cm_ex.exception.code, "io_error")
        ns_dir = staging_root / f"{_DV._RUN_STAGING_NS_PREFIX}{os.geteuid()}"
        self.assertEqual(sorted(os.listdir(os.fspath(ns_dir))), [])

        # Also verify mid-verification failure cleans up!
        with (
            mock.patch.dict(os.environ, {"TENDCF_RUN_STAGING_ROOT": os.fspath(staging_root)}, clear=False),
            mock.patch.object(
                _DV,
                "verify_extracted_policy_tree",
                side_effect=_DV.DeviceValidateError("REFUSED: simulated verify failure", code="integrity_error"),
            ),
        ):
            with self.assertRaises(_DV.DeviceValidateError) as cm_ver:
                _DV.run_converge(
                    st,
                    projection_out=proj,
                    command=[sys.executable, "-I", "-S", "-c", "pass"],
                    allow_same_fs_anchor=True, verified_policy_env_contract=True,
                )
        self.assertEqual(cm_ver.exception.code, "integrity_error")
        self.assertEqual(sorted(os.listdir(os.fspath(ns_dir))), [])

    def test_r27_m2_independently_imported_custom_anchor_honors_nonblocking_capability_across_module_identities(self) -> None:
        import contextlib

        # Confirm `_AE` (independently imported) and `_DV._AE` (validator's internal copy) are distinct module objects!
        self.assertIsNot(_AE.RollbackAnchor, _DV._AE.RollbackAnchor)

        st, _ = self._init_consented_device("state_r27_m2", with_anchor=False)
        g1 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v1"], owner_key=self.owner_key)
        r1 = _cut_release(self.td / "r27_m2_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)
        proj = self.td / "r27_m2_proj.json"

        # 1. Subclass the INDEPENDENTLY IMPORTED `_AE.InMemoryRollbackAnchor` (no `locked()`, inherited abstract `try_locked`)!
        plain_foreign_anc = _AE.InMemoryRollbackAnchor()
        prop1 = _DV.propose_release(
            st,
            release_source=r1,
            confirmed_domains=DEFAULT_DOMAINS,
            rollback_anchor=plain_foreign_anc,
            now=NOW,
        )
        rec1 = _sign_approval_record(
            self.owner_seed,
            {
                "schema_version": 9,
                "record_kind": "per-change",
                "host": HOST_KEY,
                "signer": self.owner_key,
                "sig_alg": "ed25519",
                "approval_seq": 1,
                "verdict": "accept",
                "ceremony_class": "baseline",
                "nonce": prop1["nonce"],
                "proposed_sha256": prop1["proposed_sha256"],
                "briefing_sha256": prop1["briefing_sha256"],
            },
        )
        acc1 = _DV.accept_release(
            st,
            release_source=r1,
            record_bytes=rec1,
            projection_out=proj,
            confirmed_domains=DEFAULT_DOMAINS,
            rollback_anchor=plain_foreign_anc,
            now=NOW,
        )
        self.assertEqual(acc1["status"], "applied")

        # Plain independently imported anchor MUST NOT hit abstract `try_locked()` -> runs cleanly!
        rc_plain, rep_plain = _DV.run_converge(
            st,
            projection_out=proj,
            command=[sys.executable, "-I", "-S", "-c", "pass"],
            rollback_anchor=plain_foreign_anc, verified_policy_env_contract=True,
        )
        self.assertEqual(rc_plain, 0)
        self.assertEqual(rep_plain["status"], "ok")

        # 2. Independently imported subclass with legacy 0-arg `locked()` (`supports_nonblocking_lock=False`, inherited
        #    abstract `try_locked`) MUST get structured `anchor_nonblocking_lock_unsupported` (NEVER `NotImplementedError`)!
        class _ForeignLegacyLockedAnchor(_AE.InMemoryRollbackAnchor):
            @contextlib.contextmanager
            def locked(self):
                yield

        foreign_legacy = _ForeignLegacyLockedAnchor(plain_foreign_anc.read())
        with self.assertRaises(_DV.DeviceValidateError) as cm_fl:
            _DV.run_converge(
                st,
                projection_out=proj,
                command=[sys.executable, "-I", "-S", "-c", "pass"],
                rollback_anchor=foreign_legacy, verified_policy_env_contract=True,
            )
        self.assertEqual(cm_fl.exception.code, "anchor_nonblocking_lock_unsupported")

        # 3. Independently imported subclass overriding `try_locked()` works cleanly across module identities!
        class _ForeignTryLockedAnchor(_AE.InMemoryRollbackAnchor):
            def __init__(self, initial: Any = None, *, busy: bool = False) -> None:
                super().__init__(initial)
                self.busy = busy

            @contextlib.contextmanager
            def try_locked(self):
                if self.busy:
                    raise _AE.StoreRollbackError("anchor_lock_timeout", "foreign busy")
                yield

        rc_fb, rep_fb = _DV.run_converge(
            st,
            projection_out=proj,
            command=[sys.executable, "-I", "-S", "-c", "pass"],
            rollback_anchor=_ForeignTryLockedAnchor(plain_foreign_anc.read(), busy=True), verified_policy_env_contract=True,
        )
        self.assertEqual(rc_fb, 0)
        self.assertEqual(rep_fb["status"], "locked_skip")

        rc_ff, rep_ff = _DV.run_converge(
            st,
            projection_out=proj,
            command=[sys.executable, "-I", "-S", "-c", "pass"],
            rollback_anchor=_ForeignTryLockedAnchor(plain_foreign_anc.read(), busy=False), verified_policy_env_contract=True,
        )
        self.assertEqual(rc_ff, 0)
        self.assertEqual(rep_ff["status"], "ok")

    def test_r28_h1_plain_reconcile_locks_journal_promised_outputs_while_other_child_runs(self) -> None:
        import threading

        state_a, _anc_a = self._init_consented_device("state_r28_h1_a")
        state_b, _anc_b = self._init_consented_device("state_r28_h1_b")
        pt_a1 = _policy_tar(b"# r28-h1 a1\n")
        pt_a2 = _policy_tar(b"# r28-h1 a2\n")
        pt_b1 = _policy_tar(b"# r28-h1 b1\n")
        g_a1 = _goal_bytes(policy_tar_bytes=pt_a1, service_cmd=["/usr/bin/svc-a", "--a1"], owner_key=self.owner_key)
        g_a2 = _goal_bytes(policy_tar_bytes=pt_a2, service_cmd=["/usr/bin/svc-a", "--a2"], owner_key=self.owner_key)
        g_b1 = _goal_bytes(policy_tar_bytes=pt_b1, service_cmd=["/usr/bin/svc-b", "--b1"], owner_key=self.owner_key)
        r_a1 = _cut_release(self.td / "r28_h1_ra1", kr=self.kr, release_version=1, policy_tar_bytes=pt_a1, goal_bytes=g_a1)
        r_a2 = _cut_release(self.td / "r28_h1_ra2", kr=self.kr, release_version=2, policy_tar_bytes=pt_a2, goal_bytes=g_a2)
        r_b1 = _cut_release(self.td / "r28_h1_rb1", kr=self.kr, release_version=1, policy_tar_bytes=pt_b1, goal_bytes=g_b1)

        shared_proj = self.td / "r28_h1_shared_proj.json"
        self._adopt_v1(state_a, rel_dir=r_a1, proj_out=shared_proj)
        self._adopt_v1(state_b, rel_dir=r_b1, proj_out=self.td / "r28_h1_init_b.json")

        # Interrupt state A's v2 activation AFTER HWM advance so plain `reconcile --applied auto` will roll forward
        # and publish `device_tx.promised_projection_out = shared_proj`!
        t2 = NOW + datetime.timedelta(minutes=5)
        prop_a2 = _DV.propose_release(state_a, release_source=r_a2, allow_same_fs_anchor=True, now=t2)
        acc_a2 = _sign_approval_record(
            self.owner_seed,
            {
                "schema_version": 9,
                "record_kind": "per-change",
                "host": HOST_KEY,
                "signer": self.owner_key,
                "sig_alg": "ed25519",
                "approval_seq": 2,
                "verdict": "accept",
                "ceremony_class": prop_a2["ceremony_class"],
                "nonce": prop_a2["nonce"],
                "baseline_sha256": prop_a2["baseline_sha256"],
                "proposed_sha256": prop_a2["proposed_sha256"],
                "briefing_sha256": prop_a2["briefing_sha256"],
            },
        )
        with self.assertRaises(RuntimeError):
            _DV.accept_release(
                state_a,
                release_source=r_a2,
                record_bytes=acc_a2,
                projection_out=shared_proj,
                allow_same_fs_anchor=True,
                now=t2,
                after_hwm_hook=lambda: (_ for _ in ()).throw(RuntimeError("crash after HWM before publish")),
            )

        # Now run state B holding `shared_proj`'s output lock; while B's child is paused, invoke PLAIN reconcile on state A
        # (with NO `--projection-out` CLI arg!) -> MUST wait/timeout on the journal-promised `shared_proj` lock!
        ready_b = self.td / "r28_h1_ready_b"
        go_b = self.td / "r28_h1_go_b"
        obs_b = self.td / "r28_h1_obs_b.json"
        script_b = (
            "import pathlib, time\n"
            f"pathlib.Path({str(ready_b)!r}).write_text('1', encoding='ascii')\n"
            f"go = pathlib.Path({str(go_b)!r})\n"
            "end = time.monotonic() + 5.0\n"
            "while not go.exists() and time.monotonic() < end:\n"
            "    time.sleep(0.01)\n"
            f"pathlib.Path({str(obs_b)!r}).write_bytes(pathlib.Path({str(shared_proj)!r}).read_bytes())\n"
        )
        rec_res: list[tuple[int, str]] = []

        def _plain_reconcile_a() -> None:
            end = time.monotonic() + 5.0
            while not ready_b.exists() and time.monotonic() < end:
                time.sleep(0.01)
            if ready_b.exists():
                env_a = dict(os.environ)
                env_a["TENDCF_ALLOW_SIMULATED_ANCHOR"] = "1"
                p = subprocess.run(
                    [
                        sys.executable,
                        "-I",
                        "-S",
                        "-W",
                        "error",
                        str(REPO / "tools" / "tendcf_validate.py"),
                        "reconcile",
                        "--state-dir",
                        str(state_a),
                        "--applied",
                        "auto",
                        "--lock-timeout",
                        "0.3",
                    ],
                    env=env_a,
                    capture_output=True,
                    text=True,
                    timeout=10.0,
                    check=False,
                )
                rec_res.append((p.returncode, p.stderr))
                go_b.write_text("1", encoding="ascii")

        ta = threading.Thread(target=_plain_reconcile_a)
        ta.start()
        rc_b, rep_b = _DV.run_converge(
            state_b,
            projection_out=shared_proj,
            command=[sys.executable, "-I", "-S", "-c", script_b],
            allow_same_fs_anchor=True,
            timeout_seconds=10.0, verified_policy_env_contract=True,
        )
        ta.join(timeout=5.0)
        self.assertEqual(rc_b, 0)
        self.assertEqual(rep_b["status"], "ok")
        self.assertEqual(len(rec_res), 1)
        self.assertNotEqual(rec_res[0][0], 0)
        self.assertEqual(json.loads(rec_res[0][1])["code"], "lock_timeout")
        # B's child MUST have observed strictly B's projection (never A's v2)!
        self.assertIn("--b1", obs_b.read_text(encoding="utf-8"))
        self.assertNotIn("--a2", obs_b.read_text(encoding="utf-8"))

        # After B finishes, plain reconcile on A succeeds cleanly and publishes A's v2 projection!
        rec_ok = _DV.reconcile_device_actuation(state_a, applied="auto", allow_same_fs_anchor=True)
        self.assertEqual(rec_ok["status"], "promoted")
        self.assertIn("--a2", shared_proj.read_text(encoding="utf-8"))

    def test_r28_h2_incidental_mention_of_verified_policy_env_name_still_refused(self) -> None:
        st, _anc = self._init_consented_device("state_r28_h2")
        g1 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v1"], owner_key=self.owner_key)
        r1 = _cut_release(self.td / "r28_h2_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)
        proj = self.td / "r28_h2_proj.json"
        pol_link = self.td / "r28_h2_pol"
        self._adopt_v1(st, rel_dir=r1, proj_out=proj, pol_link=pol_link)

        ran_flag = self.td / "r28_h2_ran"
        # Incidental mention of TENDCF_VERIFIED_POLICY_DIR in a comment/diagnostic while still reading `pol_link` directly!
        incidental_script = (
            "# diagnostic: TENDCF_VERIFIED_POLICY_DIR ignored\n"
            "import pathlib\n"
            f"pathlib.Path({str(ran_flag)!r}).write_bytes((pathlib.Path({str(pol_link)!r}) / 'tendcf_services.cf').read_bytes())\n"
        )
        with self.assertRaises(_DV.DeviceValidateError) as cm:
            _DV.run_converge(
                st,
                projection_out=proj,
                policy_symlink=pol_link,
                command=[sys.executable, "-I", "-S", "-c", incidental_script],
                allow_same_fs_anchor=True,
                timeout_seconds=10.0,
            )
        self.assertEqual(cm.exception.code, "unverified_policy_consumer")
        self.assertFalse(ran_flag.exists())

    def test_r28_h3_output_parent_replacement_between_lock_and_publication_refused(self) -> None:
        from unittest import mock

        st, _anc = self._init_consented_device("state_r28_h3")
        g1 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v1"], owner_key=self.owner_key)
        r1 = _cut_release(self.td / "r28_h3_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)
        out_dir = self.td / "r28_h3_out_dir"
        out_dir.mkdir(mode=0o700, exist_ok=True)
        out_dir_saved = self.td / "r28_h3_out_saved"
        out_dir_new = self.td / "r28_h3_out_new"
        out_dir_new.mkdir(mode=0o700, exist_ok=True)
        proj = out_dir / "host_specific.json"
        self._adopt_v1(st, rel_dir=r1, proj_out=proj)

        # Swap `out_dir` -> `out_dir_new` AFTER `_acquire_output_locks` acquires the lock and BEFORE publication!
        orig_open = _DV._open_approval_store
        swapped = [False]

        def _swap_out_parent(*args: Any, **kwargs: Any) -> Any:
            res = orig_open(*args, **kwargs)
            if not swapped[0]:
                swapped[0] = True
                out_dir.rename(out_dir_saved)
                out_dir_new.rename(out_dir)
            return res

        try:
            with mock.patch.object(_DV, "_open_approval_store", side_effect=_swap_out_parent):
                with self.assertRaises(_DV.DeviceValidateError) as cm:
                    _DV.run_converge(
                        st,
                        projection_out=proj,
                        command=[sys.executable, "-I", "-S", "-c", "pass"],
                        allow_same_fs_anchor=True,
                        timeout_seconds=10.0, verified_policy_env_contract=True,
                    )
            self.assertTrue(swapped[0])
            self.assertEqual(cm.exception.code, "output_parent_changed")
            # Nothing written into the replacement output directory!
            self.assertFalse((out_dir / "host_specific.json").exists())
        finally:
            if swapped[0]:
                out_dir.rename(out_dir_new)
                out_dir_saved.rename(out_dir)

    def test_r28_h4_preserved_nested_mount_in_old_generation_survives_next_activation_and_pruning(self) -> None:
        from unittest import mock

        st, _anc = self._init_consented_device("state_r28_h4")
        g1 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v1"], owner_key=self.owner_key)
        r1 = _cut_release(self.td / "r28_h4_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)
        g2 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v2"], owner_key=self.owner_key)
        r2 = _cut_release(self.td / "r28_h4_r2", kr=self.kr, release_version=2, policy_tar_bytes=self.pt, goal_bytes=g2)
        g3 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v3"], owner_key=self.owner_key)
        r3 = _cut_release(self.td / "r28_h4_r3", kr=self.kr, release_version=3, policy_tar_bytes=self.pt, goal_bytes=g3)
        proj = self.td / "r28_h4_proj.json"
        self._adopt_v1(st, rel_dir=r1, proj_out=proj)

        # Plant nested mounts inside BOTH an `.old-*` dir (swept by `_cleanup_stale_tmp_generations`) AND the v1
        # committed generation dir (pruned by `_prune_old_generations` on v3 activation)!
        old_tmp = st / "gen" / ".old-1-deadbeef-1234"
        mnt_old = old_tmp / "nested_old_mnt"
        mnt_old.mkdir(parents=True, mode=0o700, exist_ok=True)
        keep_old = mnt_old / "keep_old.txt"
        keep_old.write_bytes(b"survive-stale-sweep")
        (old_tmp / "regular.txt").write_bytes(b"sweep-me")

        v1_gen = [p for p in (st / "gen").iterdir() if p.name.startswith("1-")][0]
        mnt_v1 = v1_gen / "nested_v1_mnt"
        mnt_v1.mkdir(mode=0o700, exist_ok=True)
        keep_v1 = mnt_v1 / "keep_v1.txt"
        keep_v1.write_bytes(b"survive-gen-prune")

        protected_inos = {os.stat(os.fspath(mnt_old)).st_ino, os.stat(os.fspath(mnt_v1)).st_ino}

        def _fake_mnt(fd: int) -> int:
            return 555 if os.fstat(fd).st_ino in protected_inos else 111

        with mock.patch.object(_DV, "_read_linux_fd_mount_id", side_effect=_fake_mnt):
            # Activate v2 (triggers `_cleanup_stale_tmp_generations`), then v3 (triggers `_prune_old_generations` on v1)!
            t2 = NOW + datetime.timedelta(minutes=5)
            p2 = _DV.propose_release(st, release_source=r2, allow_same_fs_anchor=True, now=t2)
            rec2 = _sign_approval_record(
                self.owner_seed,
                {
                    "schema_version": 9,
                    "record_kind": "per-change",
                    "host": HOST_KEY,
                    "signer": self.owner_key,
                    "sig_alg": "ed25519",
                    "approval_seq": 2,
                    "verdict": "accept",
                    "ceremony_class": "ordinary",
                    "nonce": p2["nonce"],
                    "baseline_sha256": p2["baseline_sha256"],
                    "proposed_sha256": p2["proposed_sha256"],
                    "briefing_sha256": p2["briefing_sha256"],
                },
            )
            _DV.accept_release(st, release_source=r2, record_bytes=rec2, projection_out=proj, allow_same_fs_anchor=True, now=t2)

            t3 = NOW + datetime.timedelta(minutes=10)
            p3 = _DV.propose_release(st, release_source=r3, allow_same_fs_anchor=True, now=t3)
            rec3 = _sign_approval_record(
                self.owner_seed,
                {
                    "schema_version": 9,
                    "record_kind": "per-change",
                    "host": HOST_KEY,
                    "signer": self.owner_key,
                    "sig_alg": "ed25519",
                    "approval_seq": 3,
                    "verdict": "accept",
                    "ceremony_class": "ordinary",
                    "nonce": p3["nonce"],
                    "baseline_sha256": p3["baseline_sha256"],
                    "proposed_sha256": p3["proposed_sha256"],
                    "briefing_sha256": p3["briefing_sha256"],
                },
            )
            _DV.accept_release(st, release_source=r3, record_bytes=rec3, projection_out=proj, allow_same_fs_anchor=True, now=t3)

        # Both nested mount files MUST survive; sibling non-mounted file was cleaned!
        self.assertTrue(keep_old.exists())
        self.assertEqual(keep_old.read_bytes(), b"survive-stale-sweep")
        self.assertFalse((old_tmp / "regular.txt").exists())
        self.assertTrue(keep_v1.exists())
        self.assertEqual(keep_v1.read_bytes(), b"survive-gen-prune")

    def test_r28_h5_abrupt_wrapper_sigkill_preserves_private_inputs_until_surviving_child_exits(self) -> None:
        import signal

        state_a, _anc_a = self._init_consented_device("state_r28_h5_a")
        state_b, _anc_b = self._init_consented_device("state_r28_h5_b")
        g_a = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/svc-a", "--a-live"], owner_key=self.owner_key)
        g_b = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/svc-b", "--b-later"], owner_key=self.owner_key)
        r_a = _cut_release(self.td / "r28_h5_ra", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g_a)
        r_b = _cut_release(self.td / "r28_h5_rb", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g_b)
        shared_proj = self.td / "r28_h5_shared_proj.json"
        self._adopt_v1(state_a, rel_dir=r_a, proj_out=shared_proj)
        self._adopt_v1(state_b, rel_dir=r_b, proj_out=self.td / "r28_h5_init_b.json")

        child_pid_file = self.td / "r28_h5_child.pid"
        release_child_flag = self.td / "r28_h5_release_child"
        child_obs = self.td / "r28_h5_child_obs.json"
        child_script = (
            "import os, pathlib, time\n"
            f"pathlib.Path({str(child_pid_file)!r}).write_text(str(os.getpid()), encoding='ascii')\n"
            f"rel = pathlib.Path({str(release_child_flag)!r})\n"
            "end = time.monotonic() + 10.0\n"
            "while not rel.exists() and time.monotonic() < end:\n"
            "    time.sleep(0.02)\n"
            f"pathlib.Path({str(child_obs)!r}).write_bytes(pathlib.Path(os.environ['TENDCF_VERIFIED_PROJECTION_FILE']).read_bytes())\n"
        )
        env = dict(os.environ)
        env["TENDCF_ALLOW_SIMULATED_ANCHOR"] = "1"
        wrapper = subprocess.Popen(
            [
                sys.executable,
                "-I",
                "-S",
                "-W",
                "error",
                str(REPO / "tools" / "tendcf_validate.py"),
                "run",
                "--state-dir",
                str(state_a),
                "--projection-out",
                str(shared_proj),
                "--verified-policy-env",
                "--",
                sys.executable,
                "-I",
                "-S",
                "-c",
                child_script,
            ],
            env=env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        child_pid: int | None = None
        try:
            deadline = time.monotonic() + 5.0
            while not child_pid_file.exists() and time.monotonic() < deadline:
                time.sleep(0.02)
            self.assertTrue(child_pid_file.exists())
            child_pid = int(child_pid_file.read_text(encoding="ascii").strip())

            # Abruptly kill the wrapper with SIGKILL while child A continues running!
            os.kill(wrapper.pid, signal.SIGKILL)
            wrapper.wait(timeout=5.0)

            # Second publisher (state B) runs and overwrites `shared_proj`, yet surviving child A's private verified
            # projection MUST remain intact and unmixed until child A finishes!
            rc_b, rep_b = _DV.run_converge(
                state_b,
                projection_out=shared_proj,
                command=[sys.executable, "-I", "-S", "-c", "pass"],
                allow_same_fs_anchor=True,
                timeout_seconds=10.0, verified_policy_env_contract=True,
            )
            self.assertEqual(rc_b, 0)
            self.assertEqual(rep_b["status"], "ok")
            self.assertIn("--b-later", shared_proj.read_text(encoding="utf-8"))

            # Release surviving child A; confirm it observed strictly State A's verified projection!
            release_child_flag.write_text("go", encoding="ascii")
            deadline2 = time.monotonic() + 5.0
            exited = False
            while time.monotonic() < deadline2:
                try:
                    os.kill(child_pid, 0)
                    time.sleep(0.02)
                except ProcessLookupError:
                    exited = True
                    child_pid = None  # R29 L1: Drop PID immediately once exit is established!
                    break
            self.assertTrue(exited)
            self.assertIn("--a-live", child_obs.read_text(encoding="utf-8"))
            self.assertNotIn("--b-later", child_obs.read_text(encoding="utf-8"))
        finally:
            if wrapper.poll() is None:
                os.kill(wrapper.pid, signal.SIGKILL)
                wrapper.wait(timeout=5.0)
            if child_pid is not None:
                try:
                    os.kill(child_pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass

    def test_r28_m1_foreign_anchor_raising_native_store_rollback_error_yields_locked_skip(self) -> None:
        import contextlib

        self.assertIsNot(_AE.StoreRollbackError, _DV._AE.StoreRollbackError)
        st, _ = self._init_consented_device("state_r28_m1", with_anchor=False)
        g1 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v1"], owner_key=self.owner_key)
        r1 = _cut_release(self.td / "r28_m1_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)
        proj = self.td / "r28_m1_proj.json"

        class _NativeForeignContendedAnchor(_AE.InMemoryRollbackAnchor):
            supports_nonblocking_lock = True

            def __init__(self, initial: Any = None, *, busy: bool = False) -> None:
                super().__init__(initial)
                self.busy = busy

            @contextlib.contextmanager
            def try_locked(self):
                if self.busy:
                    # Raise NATIVE `_AE.StoreRollbackError`, NOT `_DV._AE.StoreRollbackError`!
                    raise _AE.StoreRollbackError("anchor_lock_timeout", "native foreign anchor busy")
                yield

        anc_init = _NativeForeignContendedAnchor(busy=False)
        prop1 = _DV.propose_release(st, release_source=r1, confirmed_domains=DEFAULT_DOMAINS, rollback_anchor=anc_init, now=NOW)
        rec1 = _sign_approval_record(
            self.owner_seed,
            {
                "schema_version": 9,
                "record_kind": "per-change",
                "host": HOST_KEY,
                "signer": self.owner_key,
                "sig_alg": "ed25519",
                "approval_seq": 1,
                "verdict": "accept",
                "ceremony_class": "baseline",
                "nonce": prop1["nonce"],
                "proposed_sha256": prop1["proposed_sha256"],
                "briefing_sha256": prop1["briefing_sha256"],
            },
        )
        _DV.accept_release(
            st,
            release_source=r1,
            record_bytes=rec1,
            projection_out=proj,
            confirmed_domains=DEFAULT_DOMAINS,
            rollback_anchor=anc_init,
            now=NOW,
        )
        busy_anc = _NativeForeignContendedAnchor(anc_init.read(), busy=True)
        rc, rep = _DV.run_converge(
            st,
            projection_out=proj,
            command=[sys.executable, "-I", "-S", "-c", "pass"],
            rollback_anchor=busy_anc, verified_policy_env_contract=True,
        )
        self.assertEqual(rc, 0)
        self.assertEqual(rep["status"], "locked_skip")

    def test_r28_m2_existing_output_lock_rejects_hardlink_and_unsafe_mode_without_chmod(self) -> None:
        st, _anc = self._init_consented_device("state_r28_m2")
        g1 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v1"], owner_key=self.owner_key)
        r1 = _cut_release(self.td / "r28_m2_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)
        out_dir = self.td / "r28_m2_out"
        out_dir.mkdir(mode=0o700, exist_ok=True)
        proj = out_dir / "host_specific.json"
        self._adopt_v1(st, rel_dir=r1, proj_out=proj)
        lock_file = out_dir / ".host_specific.json.tendcf-output.lock"

        # Subcase A: Pre-existing hard-linked lock file with mode 0o644 -> refused WITHOUT chmodding target!
        if lock_file.exists():
            lock_file.unlink()
        other_name = out_dir / "unrelated_0644.txt"
        other_name.write_bytes(b"unrelated")
        os.chmod(os.fspath(other_name), 0o644)
        os.link(os.fspath(other_name), os.fspath(lock_file))
        with self.assertRaises(_DV.DeviceValidateError) as cm_hl:
            _DV.run_converge(
                st,
                projection_out=proj,
                command=[sys.executable, "-I", "-S", "-c", "pass"],
                allow_same_fs_anchor=True, verified_policy_env_contract=True,
            )
        self.assertEqual(cm_hl.exception.code, "integrity_error")
        self.assertEqual(stat.S_IMODE(os.lstat(os.fspath(other_name)).st_mode), 0o644)

        # Subcase B: Single-link existing lock file with unsafe mode 0o644 -> refused WITHOUT chmodding!
        lock_file.unlink()
        lock_file.write_bytes(b"")
        os.chmod(os.fspath(lock_file), 0o644)
        with self.assertRaises(_DV.DeviceValidateError) as cm_mode:
            _DV.run_converge(
                st,
                projection_out=proj,
                command=[sys.executable, "-I", "-S", "-c", "pass"],
                allow_same_fs_anchor=True, verified_policy_env_contract=True,
            )
        self.assertEqual(cm_mode.exception.code, "integrity_error")
        self.assertEqual(stat.S_IMODE(os.lstat(os.fspath(lock_file)).st_mode), 0o644)

    def test_r28_m3_preexisting_0755_service_dir_retains_mode_under_privileged_staging(self) -> None:
        from unittest import mock

        st, _anc = self._init_consented_device("state_r28_m3")
        g1 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v1"], owner_key=self.owner_key)
        r1 = _cut_release(self.td / "r28_m3_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)
        out_dir = self.td / "r28_m3_out"
        out_dir.mkdir(mode=0o755, exist_ok=True)
        proj = out_dir / "host_specific.json"
        self._adopt_v1(st, rel_dir=r1, proj_out=proj)

        fake_tmp = self.td / "r28_m3_fake_tmp"
        fake_tmp.mkdir(mode=0o755, exist_ok=True)
        os.chmod(os.fspath(fake_tmp), 0o1777)
        fake_run = self.td / "r28_m3_fake_run"
        svc_dir = fake_run / "tendcf"
        svc_dir.mkdir(parents=True, mode=0o755, exist_ok=True)
        os.chmod(os.fspath(svc_dir), 0o755)

        orig_fstat = os.fstat
        orig_lstat = os.lstat
        orig_stat = os.stat
        my_uid = os.geteuid()
        fake_tmp_ino = orig_stat(os.fspath(fake_tmp)).st_ino

        def _root_st(st_res: os.stat_result) -> os.stat_result:
            vals = list(st_res)
            if vals[4] == my_uid:
                vals[4] = 0
            if stat.S_ISDIR(vals[0]) and st_res.st_ino != fake_tmp_ino:
                vals[0] = (vals[0] & ~0o022)
            return os.stat_result(vals)

        with (
            mock.patch.object(_DV, "_PRIVILEGED_RUN_STAGING_PARENTS", (fake_run,)),
            mock.patch.object(_DV.tempfile, "gettempdir", return_value=os.fspath(fake_tmp)),
            mock.patch.object(_DV.os, "geteuid", return_value=0),
            mock.patch.object(_DV.os, "fstat", side_effect=lambda fd: _root_st(orig_fstat(fd))),
            mock.patch.object(_DV.os, "lstat", side_effect=lambda *a, **kw: _root_st(orig_lstat(*a, **kw))),
            mock.patch.object(_DV.os, "stat", side_effect=lambda *a, **kw: _root_st(orig_stat(*a, **kw))),
            mock.patch.object(_DV._AE.os, "geteuid", return_value=0),
            mock.patch.object(_DV._AE.os, "fstat", side_effect=lambda fd: _root_st(orig_fstat(fd))),
            mock.patch.object(_DV._AE.os, "lstat", side_effect=lambda *a, **kw: _root_st(orig_lstat(*a, **kw))),
            mock.patch.object(_DV._AE.os, "stat", side_effect=lambda *a, **kw: _root_st(orig_stat(*a, **kw))),
        ):
            rc, rep = _DV.run_converge(
                st,
                projection_out=proj,
                command=[sys.executable, "-I", "-S", "-c", "pass"],
                allow_same_fs_anchor=True,
                timeout_seconds=10.0, verified_policy_env_contract=True,
            )
        self.assertEqual(rc, 0)
        self.assertEqual(rep["status"], "ok")
        # Pre-existing 0755 service directory MUST retain its mode untouched; dedicated child `.run-staging` is 0700!
        self.assertEqual(stat.S_IMODE(orig_lstat(os.fspath(svc_dir)).st_mode), 0o755)
        self.assertEqual(stat.S_IMODE(orig_lstat(os.fspath(svc_dir / ".run-staging")).st_mode), 0o700)

    def test_r28_m4_reserved_output_lock_filename_rejected_as_output_destination(self) -> None:
        st, _anc = self._init_consented_device("state_r28_m4")
        g1 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v1"], owner_key=self.owner_key)
        r1 = _cut_release(self.td / "r28_m4_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)
        out_dir = self.td / "r28_m4_out"
        out_dir.mkdir(mode=0o700, exist_ok=True)
        real_proj = out_dir / "host_specific.json"
        self._adopt_v1(st, rel_dir=r1, proj_out=real_proj)
        lock_path = out_dir / ".host_specific.json.tendcf-output.lock"
        lock_ino_before = os.lstat(os.fspath(lock_path)).st_ino

        # Attempting to publish to the reserved lock filename MUST be refused with `usage_error`!
        with self.assertRaises(_DV.DeviceValidateError) as cm_run:
            _DV.run_converge(
                st,
                projection_out=lock_path,
                command=[sys.executable, "-I", "-S", "-c", "pass"],
                allow_same_fs_anchor=True, verified_policy_env_contract=True,
            )
        self.assertEqual(cm_run.exception.code, "usage_error")
        with self.assertRaises(_DV.DeviceValidateError) as cm_pol:
            _DV.run_converge(
                st,
                projection_out=real_proj,
                policy_symlink=lock_path,
                verified_policy_env_contract=True,
                command=[sys.executable, "-I", "-S", "-c", "pass"],
                allow_same_fs_anchor=True,
            )
        self.assertEqual(cm_pol.exception.code, "usage_error")
        self.assertEqual(os.lstat(os.fspath(lock_path)).st_ino, lock_ino_before)

    def test_r28_m5_inconclusive_prepared_lookup_refuses_staging_into_preserved_dir(self) -> None:
        from unittest import mock

        st, _anc = self._init_consented_device("state_r28_m5")
        g1 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v1"], owner_key=self.owner_key)
        r1 = _cut_release(self.td / "r28_m5_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)
        g2 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v2"], owner_key=self.owner_key)
        r2 = _cut_release(self.td / "r28_m5_r2", kr=self.kr, release_version=2, policy_tar_bytes=self.pt, goal_bytes=g2)
        proj = self.td / "r28_m5_proj.json"
        self._adopt_v1(st, rel_dir=r1, proj_out=proj)

        t2 = NOW + datetime.timedelta(minutes=5)
        cfg = _DV._load_device_config(st)
        act_id = "act-r28-m5-eio"
        prep_name = f".prepared-{act_id}"
        prep_dir = st / "gen" / prep_name
        prep_dir.mkdir(parents=True, mode=0o700, exist_ok=True)
        (prep_dir / "preserved.txt").write_bytes(b"untouched")

        orig_lstat = os.lstat

        def _eio_on_prepared(path: Any, *args: Any, **kwargs: Any) -> Any:
            if path == prep_name:
                raise OSError(errno.EIO, "simulated inconclusive lstat on prepared dir")
            return orig_lstat(path, *args, **kwargs)

        with _DV._acquire_state_lock(st, nonblocking=False):
            vc = _DV._verify_release_under_lock(
                st,
                cfg_pre=cfg,
                release_dir=r2,
                revoked_versions=(),
                current_time=t2,
                enforce_push_only_consent=False,
            )
            with mock.patch.object(_DV.os, "lstat", side_effect=_eio_on_prepared):
                with self.assertRaises(_DV.DeviceValidateError) as cm_eio:
                    _DV._commit_verified_generation_locked(
                        st,
                        vc,
                        projection_out=proj,
                        policy_symlink=None,
                        current_time=t2,
                        actuation_id=act_id,
                    )
            self.assertEqual(cm_eio.exception.code, "integrity_error")
        self.assertTrue((prep_dir / "preserved.txt").exists())
        self.assertFalse((prep_dir / "goal.json").exists())

    def test_r29_h1_workdir_remount_after_publication_cannot_alter_production_child_cmdb(self) -> None:
        import threading

        st, _anc = self._init_consented_device("state_r29_h1")
        pt_v1 = _policy_tar(b"# r29-h1 verified policy\n")
        g1 = _goal_bytes(policy_tar_bytes=pt_v1, service_cmd=["/usr/bin/demo", "--v1-verified"], owner_key=self.owner_key)
        r1 = _cut_release(self.td / "r29_h1_r1", kr=self.kr, release_version=1, policy_tar_bytes=pt_v1, goal_bytes=g1)

        # Standard CFEngine workdir layout (`<workdir>/data/host_specific.json`, `<workdir>/inputs`).
        workdir = self.td / "r29_h1_cfengine_workdir"
        (workdir / "data").mkdir(parents=True, mode=0o700, exist_ok=True)
        proj = workdir / "data" / "host_specific.json"
        pol_link = workdir / "inputs"
        self._adopt_v1(st, rel_dir=r1, proj_out=proj, pol_link=pol_link)

        # Prepare a rogue replacement workdir with tampered CMDB (`--evil-cmdb`)!
        workdir_evil = self.td / "r29_h1_evil_workdir"
        workdir_saved = self.td / "r29_h1_saved_workdir"
        (workdir_evil / "data").mkdir(parents=True, mode=0o700, exist_ok=True)
        (workdir_evil / "data" / "host_specific.json").write_bytes(b'{"vars":{"svc":"--evil-cmdb"}}')

        ready = self.td / "r29_h1_ready"
        go = self.td / "r29_h1_go"
        obs_cmdb = self.td / "r29_h1_obs_cmdb.json"
        obs_pol = self.td / "r29_h1_obs_pol.bin"
        # Child mirrors production cf-agent (`--workdir <workdir> -f <workdir>/inputs/tendcf_services.cf`), reading
        # `$(sys.workdir)/data/host_specific.json` AFTER `workdir` has been remounted!
        child_script = (
            "import pathlib, sys, time\n"
            "wd = pathlib.Path(sys.argv[1])\n"
            "pol_file = pathlib.Path(sys.argv[2])\n"
            f"pathlib.Path({str(ready)!r}).write_text('1', encoding='ascii')\n"
            f"go = pathlib.Path({str(go)!r})\n"
            "end = time.monotonic() + 5.0\n"
            "while not go.exists() and time.monotonic() < end:\n"
            "    time.sleep(0.01)\n"
            f"pathlib.Path({str(obs_cmdb)!r}).write_bytes((wd / 'data' / 'host_specific.json').read_bytes())\n"
            f"pathlib.Path({str(obs_pol)!r}).write_bytes(pol_file.read_bytes())\n"
        )
        swapped = [False]

        def _remount_after_publish() -> None:
            end = time.monotonic() + 5.0
            while not ready.exists() and time.monotonic() < end:
                time.sleep(0.01)
            if ready.exists():
                workdir.rename(workdir_saved)
                workdir_evil.rename(workdir)
                swapped[0] = True
                go.write_text("1", encoding="ascii")

        th = threading.Thread(target=_remount_after_publish)
        th.start()
        try:
            rc, rep = _DV.run_converge(
                st,
                projection_out=proj,
                policy_symlink=pol_link,
                command=[
                    sys.executable,
                    "-I",
                    "-S",
                    "-c",
                    child_script,
                    str(workdir),
                    str(pol_link / "tendcf_services.cf"),
                ],
                allow_same_fs_anchor=True,
                timeout_seconds=10.0,
            )
            th.join(timeout=5.0)
            self.assertTrue(swapped[0])
            self.assertEqual(rc, 0)
            self.assertEqual(rep["status"], "ok")
            # Child MUST observe the verified v1 CMDB (matching reported digest) AND verified policy despite workdir remount!
            self.assertEqual(_TUF.sha256_hex(obs_cmdb.read_bytes()), rep["projection_sha256"])
            self.assertIn("--v1-verified", obs_cmdb.read_text(encoding="utf-8"))
            self.assertNotIn("--evil-cmdb", obs_cmdb.read_text(encoding="utf-8"))
            self.assertEqual(obs_pol.read_bytes(), b"# r29-h1 verified policy\n")
        finally:
            if swapped[0]:
                workdir.rename(workdir_evil)
                workdir_saved.rename(workdir)

    def test_r29_h2_baseline_reconcile_refuses_output_parent_replacement_and_inconclusive_reads(self) -> None:
        from unittest import mock

        st, _anc = self._init_consented_device("state_r29_h2")
        g1 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v1"], owner_key=self.owner_key)
        r1 = _cut_release(self.td / "r29_h2_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)
        g2 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v2"], owner_key=self.owner_key)
        r2 = _cut_release(self.td / "r29_h2_r2", kr=self.kr, release_version=2, policy_tar_bytes=self.pt, goal_bytes=g2)

        out_dir = self.td / "r29_h2_out"
        out_dir.mkdir(mode=0o700, exist_ok=True)
        proj = out_dir / "host_specific.json"
        pol_link = out_dir / "policy_link"
        self._adopt_v1(st, rel_dir=r1, proj_out=proj, pol_link=pol_link)
        baseline_proj_bytes = proj.read_bytes()

        # Interrupt v2 BEFORE activation so baseline remains active and `pending_actuation` is open.
        t2 = NOW + datetime.timedelta(minutes=5)
        p2 = _DV.propose_release(st, release_source=r2, allow_same_fs_anchor=True, now=t2)
        rec2 = _sign_approval_record(
            self.owner_seed,
            {
                "schema_version": 9,
                "record_kind": "per-change",
                "host": HOST_KEY,
                "signer": self.owner_key,
                "sig_alg": "ed25519",
                "approval_seq": 2,
                "verdict": "accept",
                "ceremony_class": p2["ceremony_class"],
                "nonce": p2["nonce"],
                "baseline_sha256": p2["baseline_sha256"],
                "proposed_sha256": p2["proposed_sha256"],
                "briefing_sha256": p2["briefing_sha256"],
            },
        )
        with self.assertRaises(RuntimeError):
            _DV.accept_release(
                st,
                release_source=r2,
                record_bytes=rec2,
                projection_out=proj,
                policy_symlink=pol_link,
                allow_same_fs_anchor=True,
                now=t2,
                before_apply_hook=lambda: (_ for _ in ()).throw(RuntimeError("abort before activation")),
            )

        # Subcase A: Locked `out_dir` has a DIVERGENT projection, while a replacement `out_dir_spoof` has matching
        # baseline bytes! Swap `out_dir` -> `out_dir_spoof` AFTER output locks are acquired -> MUST refuse and preserve pending!
        proj.write_bytes(b'{"divergent": true}')
        out_saved = self.td / "r29_h2_saved"
        out_spoof = self.td / "r29_h2_spoof"
        out_spoof.mkdir(mode=0o700, exist_ok=True)
        (out_spoof / "host_specific.json").write_bytes(baseline_proj_bytes)
        os.symlink(str(st.resolve() / "current" / "policy"), os.fspath(out_spoof / "policy_link"))

        orig_verify_cur = _DV.verify_current_generation
        swapped = [False]

        def _swap_after_lock(*args: Any, **kwargs: Any) -> Any:
            res = orig_verify_cur(*args, **kwargs)
            if not swapped[0]:
                swapped[0] = True
                out_dir.rename(out_saved)
                out_spoof.rename(out_dir)
            return res

        try:
            with mock.patch.object(_DV, "verify_current_generation", side_effect=_swap_after_lock):
                with self.assertRaises(_DV.DeviceValidateError) as cm_sw:
                    _DV.reconcile_device_actuation(st, applied="auto", allow_same_fs_anchor=True)
            self.assertTrue(swapped[0])
            self.assertEqual(cm_sw.exception.code, "output_parent_changed")
            self.assertIsNotNone(_DV.get_device_status(st, allow_same_fs_anchor=True, now=t2)["approval_store"]["pending_actuation_id"])
        finally:
            if swapped[0]:
                out_dir.rename(out_spoof)
                out_saved.rename(out_dir)

        # Subcase B: Inconclusive EIO reading locked `projection_out` preserves pending record (never treated as missing)!
        proj.write_bytes(baseline_proj_bytes)
        orig_read_at = _DV._AE._read_regular_file_at

        def _eio_proj(dfd: int, name: str, *args: Any, **kwargs: Any) -> bytes:
            if name == "host_specific.json":
                raise OSError(errno.EIO, "transient EIO reading projection_out")
            return orig_read_at(dfd, name, *args, **kwargs)

        with mock.patch.object(_DV._AE, "_read_regular_file_at", side_effect=_eio_proj):
            with self.assertRaises(_DV.DeviceValidateError) as cm_eio:
                _DV.reconcile_device_actuation(st, applied="auto", allow_same_fs_anchor=True)
        self.assertEqual(cm_eio.exception.code, "reconcile_ambiguous")
        self.assertIsNotNone(_DV.get_device_status(st, allow_same_fs_anchor=True, now=t2)["approval_store"]["pending_actuation_id"])

        # Once healthy and matching, baseline reconcile succeeds cleanly!
        rec_ok = _DV.reconcile_device_actuation(st, applied="auto", allow_same_fs_anchor=True)
        self.assertEqual(rec_ok["status"], "aborted")

    def test_r29_h3_activation_pinned_stage_and_gen_fds_detect_replacement_before_hwm_and_isolate_writes(self) -> None:
        from unittest import mock

        st, _anc = self._init_consented_device("state_r29_h3")
        g1 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v1"], owner_key=self.owner_key)
        r1 = _cut_release(self.td / "r29_h3_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)
        g2 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v2"], owner_key=self.owner_key)
        r2 = _cut_release(self.td / "r29_h3_r2", kr=self.kr, release_version=2, policy_tar_bytes=self.pt, goal_bytes=g2)
        proj = self.td / "r29_h3_proj.json"
        self._adopt_v1(st, rel_dir=r1, proj_out=proj)
        hwm_before = (st / "hwm.json").read_bytes()

        # Prepare a rogue replacement `gen_evil` containing a pre-existing `.prepared-act-r29-h3`!
        act_id = "act-r29-h3"
        gen_dir = st / "gen"
        gen_saved = self.td / "r29_h3_gen_saved"
        gen_evil = self.td / "r29_h3_gen_evil"
        (gen_evil / f".prepared-{act_id}").mkdir(parents=True, mode=0o700, exist_ok=True)
        os.chmod(os.fspath(gen_evil), 0o700)

        t2 = NOW + datetime.timedelta(minutes=5)
        cfg = _DV._load_device_config(st)
        orig_extract = _DV.extract_verified_policy_tar_bytes
        swapped = [False]

        def _swap_gen_mid_populate(*args: Any, **kwargs: Any) -> Any:
            if not swapped[0]:
                swapped[0] = True
                gen_dir.rename(gen_saved)
                gen_evil.rename(gen_dir)
            return orig_extract(*args, **kwargs)

        try:
            with _DV._acquire_state_lock(st, nonblocking=False):
                vc = _DV._verify_release_under_lock(
                    st,
                    cfg_pre=cfg,
                    release_dir=r2,
                    revoked_versions=(),
                    current_time=t2,
                    enforce_push_only_consent=False,
                )
                with mock.patch.object(_DV, "extract_verified_policy_tar_bytes", side_effect=_swap_gen_mid_populate):
                    with self.assertRaises(_DV.DeviceValidateError) as cm:
                        _DV._commit_verified_generation_locked(
                            st,
                            vc,
                            projection_out=proj,
                            policy_symlink=None,
                            current_time=t2,
                            actuation_id=act_id,
                        )
            self.assertTrue(swapped[0])
            self.assertEqual(cm.exception.code, "integrity_error")
            # ZERO partial release files were written into `gen_evil/.prepared-act-r29-h3`, and HWM did NOT advance!
            self.assertEqual(list((gen_dir / f".prepared-{act_id}").iterdir()), [])
            self.assertEqual((st / "hwm.json").read_bytes(), hwm_before)
        finally:
            if swapped[0]:
                gen_dir.rename(gen_evil)
                gen_saved.rename(gen_dir)

    def test_r29_h4_descriptor_closing_launcher_and_long_lived_descendant_preserve_safety_and_liveness(self) -> None:
        import signal

        state_a, _anc_a = self._init_consented_device("state_r29_h4_a")
        state_b, _anc_b = self._init_consented_device("state_r29_h4_b")
        g_a = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/svc-a", "--a-priv"], owner_key=self.owner_key)
        g_b = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/svc-b", "--b-pub"], owner_key=self.owner_key)
        r_a = _cut_release(self.td / "r29_h4_ra", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g_a)
        r_b = _cut_release(self.td / "r29_h4_rb", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g_b)
        shared_proj = self.td / "r29_h4_shared_proj.json"
        self._adopt_v1(state_a, rel_dir=r_a, proj_out=shared_proj)
        self._adopt_v1(state_b, rel_dir=r_b, proj_out=self.td / "r29_h4_init_b.json")

        # Subcase A: Descriptor-closing launcher spawns a worker reading its private verified projection; wrapper gets
        # SIGKILLed; State B publishes to `shared_proj`; surviving worker STILL observes State A's verified CMDB!
        worker_pid_file = self.td / "r29_h4_worker.pid"
        release_worker = self.td / "r29_h4_release_worker"
        worker_obs = self.td / "r29_h4_worker_obs.json"
        worker_code = (
            "import os, pathlib, time\n"
            f"pathlib.Path({str(worker_pid_file)!r}).write_text(str(os.getpid()), encoding='ascii')\n"
            f"rel = pathlib.Path({str(release_worker)!r})\n"
            "end = time.monotonic() + 10.0\n"
            "while not rel.exists() and time.monotonic() < end:\n"
            "    time.sleep(0.02)\n"
            f"pathlib.Path({str(worker_obs)!r}).write_bytes(pathlib.Path(os.environ['TENDCF_VERIFIED_PROJECTION_FILE']).read_bytes())\n"
        )
        # Launcher closes all inherited fds > 2 (`close_fds=True`) before execing worker!
        launcher_code = (
            "import subprocess, sys\n"
            f"p = subprocess.Popen([sys.executable, '-I', '-S', '-c', {worker_code!r}], close_fds=True)\n"
            "sys.exit(p.wait())\n"
        )
        env = dict(os.environ)
        env["TENDCF_ALLOW_SIMULATED_ANCHOR"] = "1"
        wrapper = subprocess.Popen(
            [
                sys.executable,
                "-I",
                "-S",
                "-W",
                "error",
                str(REPO / "tools" / "tendcf_validate.py"),
                "run",
                "--state-dir",
                str(state_a),
                "--projection-out",
                str(shared_proj),
                "--verified-policy-env",
                "--",
                sys.executable,
                "-I",
                "-S",
                "-c",
                launcher_code,
            ],
            env=env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        worker_pid: int | None = None
        try:
            end = time.monotonic() + 5.0
            while not worker_pid_file.exists() and time.monotonic() < end:
                time.sleep(0.02)
            self.assertTrue(worker_pid_file.exists())
            worker_pid = int(worker_pid_file.read_text(encoding="ascii").strip())
            os.kill(wrapper.pid, signal.SIGKILL)
            wrapper.wait(timeout=5.0)

            rc_b, rep_b = _DV.run_converge(
                state_b,
                projection_out=shared_proj,
                command=[sys.executable, "-I", "-S", "-c", "pass"],
                allow_same_fs_anchor=True,
                timeout_seconds=10.0, verified_policy_env_contract=True,
            )
            self.assertEqual(rc_b, 0)
            self.assertEqual(rep_b["status"], "ok")

            release_worker.write_text("1", encoding="ascii")
            end2 = time.monotonic() + 5.0
            exited = False
            while time.monotonic() < end2:
                try:
                    os.kill(worker_pid, 0)
                    time.sleep(0.02)
                except ProcessLookupError:
                    exited = True
                    worker_pid = None
                    break
            self.assertTrue(exited)
            self.assertIn("--a-priv", worker_obs.read_text(encoding="utf-8"))
            self.assertNotIn("--b-pub", worker_obs.read_text(encoding="utf-8"))
        finally:
            if wrapper.poll() is None:
                os.kill(wrapper.pid, signal.SIGKILL)
                wrapper.wait(timeout=5.0)
            if worker_pid is not None:
                try:
                    os.kill(worker_pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass

        # Subcase B: Long-lived detached descendant outlives direct child -> NEVER keeps subsequent runs in `locked_skip`!
        desc_stop = self.td / "r29_h4_desc_stop"
        desc_pid_file = self.td / "r29_h4_desc.pid"
        desc_code = (
            "import os, pathlib, time\n"
            f"pathlib.Path({str(desc_pid_file)!r}).write_text(str(os.getpid()), encoding='ascii')\n"
            f"stop = pathlib.Path({str(desc_stop)!r})\n"
            "end = time.monotonic() + 10.0\n"
            "while not stop.exists() and time.monotonic() < end:\n"
            "    time.sleep(0.02)\n"
        )
        spawn_desc_code = (
            "import subprocess, sys\n"
            f"subprocess.Popen([sys.executable, '-I', '-S', '-c', {desc_code!r}], start_new_session=True, close_fds=False)\n"
        )
        desc_pid: int | None = None
        try:
            rc_s1, rep_s1 = _DV.run_converge(
                state_a,
                projection_out=shared_proj,
                command=[sys.executable, "-I", "-S", "-c", spawn_desc_code],
                allow_same_fs_anchor=True,
                timeout_seconds=10.0, verified_policy_env_contract=True,
            )
            self.assertEqual(rc_s1, 0)
            self.assertEqual(rep_s1["status"], "ok")
            end3 = time.monotonic() + 5.0
            while not desc_pid_file.exists() and time.monotonic() < end3:
                time.sleep(0.02)
            self.assertTrue(desc_pid_file.exists())
            desc_pid = int(desc_pid_file.read_text(encoding="ascii").strip())
            # While the detached descendant is STILL ALIVE, the next ordinary run MUST succeed (NOT `locked_skip`)!
            os.kill(desc_pid, 0)
            rc_s2, rep_s2 = _DV.run_converge(
                state_b,
                projection_out=shared_proj,
                command=[sys.executable, "-I", "-S", "-c", "pass"],
                allow_same_fs_anchor=True,
                timeout_seconds=10.0, verified_policy_env_contract=True,
            )
            self.assertEqual(rc_s2, 0)
            self.assertEqual(rep_s2["status"], "ok")
            desc_stop.write_text("1", encoding="ascii")
            end4 = time.monotonic() + 5.0
            while time.monotonic() < end4:
                try:
                    os.kill(desc_pid, 0)
                    time.sleep(0.02)
                except ProcessLookupError:
                    desc_pid = None
                    break
        finally:
            desc_stop.write_text("1", encoding="ascii")
            if desc_pid is not None:
                try:
                    os.kill(desc_pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass

    def test_r29_m1_case_variant_reserved_output_lock_name_rejected(self) -> None:
        st, _anc = self._init_consented_device("state_r29_m1")
        g1 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v1"], owner_key=self.owner_key)
        r1 = _cut_release(self.td / "r29_m1_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)
        out_dir = self.td / "r29_m1_out"
        out_dir.mkdir(mode=0o700, exist_ok=True)
        proj = out_dir / "host_specific.json"
        self._adopt_v1(st, rel_dir=r1, proj_out=proj)

        for variant in (".host_specific.json.TENDCF-OUTPUT.LOCK", ".host_specific.json.Tendcf-Output.Lock"):
            with self.assertRaises(_DV.DeviceValidateError) as cm:
                _DV.run_converge(
                    st,
                    projection_out=out_dir / variant,
                    command=[sys.executable, "-I", "-S", "-c", "pass"],
                    allow_same_fs_anchor=True, verified_policy_env_contract=True,
                )
            self.assertEqual(cm.exception.code, "usage_error")

    def test_r29_m2_eager_foreign_anchor_lock_factory_timeout_yields_locked_skip(self) -> None:
        self.assertIsNot(_AE.StoreRollbackError, _DV._AE.StoreRollbackError)
        st, _ = self._init_consented_device("state_r29_m2", with_anchor=False)
        g1 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v1"], owner_key=self.owner_key)
        r1 = _cut_release(self.td / "r29_m2_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)
        proj = self.td / "r29_m2_proj.json"

        class _EagerForeignFactoryAnchor(_AE.InMemoryRollbackAnchor):
            supports_nonblocking_lock = True

            def __init__(self, initial: Any = None, *, busy: bool = False) -> None:
                super().__init__(initial)
                self.busy = busy

            def try_locked(self):  # Non-generator factory raising EAGERLY before returning a CM!
                import contextlib

                if self.busy:
                    raise _AE.StoreRollbackError("anchor_lock_timeout", "eager foreign factory contention")
                return contextlib.nullcontext()

        anc_init = _EagerForeignFactoryAnchor(busy=False)
        p1 = _DV.propose_release(st, release_source=r1, confirmed_domains=DEFAULT_DOMAINS, rollback_anchor=anc_init, now=NOW)
        rec1 = _sign_approval_record(
            self.owner_seed,
            {
                "schema_version": 9,
                "record_kind": "per-change",
                "host": HOST_KEY,
                "signer": self.owner_key,
                "sig_alg": "ed25519",
                "approval_seq": 1,
                "verdict": "accept",
                "ceremony_class": "baseline",
                "nonce": p1["nonce"],
                "proposed_sha256": p1["proposed_sha256"],
                "briefing_sha256": p1["briefing_sha256"],
            },
        )
        _DV.accept_release(
            st,
            release_source=r1,
            record_bytes=rec1,
            projection_out=proj,
            confirmed_domains=DEFAULT_DOMAINS,
            rollback_anchor=anc_init,
            now=NOW,
        )
        rc, rep = _DV.run_converge(
            st,
            projection_out=proj,
            command=[sys.executable, "-I", "-S", "-c", "pass"],
            rollback_anchor=_EagerForeignFactoryAnchor(anc_init.read(), busy=True), verified_policy_env_contract=True,
        )
        self.assertEqual(rc, 0)
        self.assertEqual(rep["status"], "locked_skip")

    def test_r29_m3_abandoned_run_staging_dir_preserved_while_orphan_alive_and_reclaimed_after_exit(self) -> None:
        import signal
        from unittest import mock

        state_a, _anc_a = self._init_consented_device("state_r29_m3_a")
        state_b, _anc_b = self._init_consented_device("state_r29_m3_b")
        g1 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v1"], owner_key=self.owner_key)
        r1 = _cut_release(self.td / "r29_m3_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)
        proj_a = self.td / "r29_m3_proj_a.json"
        proj_b = self.td / "r29_m3_proj_b.json"
        self._adopt_v1(state_a, rel_dir=r1, proj_out=proj_a)
        self._adopt_v1(state_b, rel_dir=r1, proj_out=proj_b)

        staging_root = self.td / "r29_m3_staging"
        staging_root.mkdir(mode=0o700, exist_ok=True)
        os.chmod(os.fspath(staging_root), 0o700)

        child_pid_file = self.td / "r29_m3_child.pid"
        child_wd_file = self.td / "r29_m3_child.wd"
        release_child = self.td / "r29_m3_release"
        child_code = (
            "import os, pathlib, time\n"
            f"pathlib.Path({str(child_wd_file)!r}).write_text(os.environ['TENDCF_VERIFIED_WORKDIR'], encoding='utf-8')\n"
            f"pathlib.Path({str(child_pid_file)!r}).write_text(str(os.getpid()), encoding='ascii')\n"
            f"rel = pathlib.Path({str(release_child)!r})\n"
            "end = time.monotonic() + 10.0\n"
            "while not rel.exists() and time.monotonic() < end:\n"
            "    time.sleep(0.02)\n"
        )
        env = dict(os.environ)
        env["TENDCF_ALLOW_SIMULATED_ANCHOR"] = "1"
        env["TENDCF_RUN_STAGING_ROOT"] = os.fspath(staging_root)
        wrapper = subprocess.Popen(
            [
                sys.executable,
                "-I",
                "-S",
                "-W",
                "error",
                str(REPO / "tools" / "tendcf_validate.py"),
                "run",
                "--state-dir",
                str(state_a),
                "--projection-out",
                str(proj_a),
                "--verified-policy-env",
                "--",
                sys.executable,
                "-I",
                "-S",
                "-c",
                child_code,
            ],
            env=env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        child_pid: int | None = None
        try:
            end = time.monotonic() + 5.0
            while not child_pid_file.exists() and time.monotonic() < end:
                time.sleep(0.02)
            self.assertTrue(child_pid_file.exists())
            child_pid = int(child_pid_file.read_text(encoding="ascii").strip())
            orphan_dir = Path(child_wd_file.read_text(encoding="utf-8"))
            self.assertTrue(orphan_dir.exists())

            # Wait briefly for wrapper to write `.tendcf-run-v2.json` with `child_pgid`, then SIGKILL wrapper!
            end_meta = time.monotonic() + 3.0
            while time.monotonic() < end_meta:
                try:
                    if json.loads((orphan_dir / ".tendcf-run-v2.json").read_text(encoding="utf-8")).get("child_pgid") == child_pid:
                        break
                except (OSError, ValueError):
                    pass
                time.sleep(0.01)
            os.kill(wrapper.pid, signal.SIGKILL)
            wrapper.wait(timeout=5.0)

            # 1. While orphan child A is STILL ALIVE, a new run MUST preserve `orphan_dir` intact!
            with mock.patch.dict(os.environ, {"TENDCF_RUN_STAGING_ROOT": os.fspath(staging_root)}, clear=False):
                rc1, _ = _DV.run_converge(
                    state_b,
                    projection_out=proj_b,
                    command=[sys.executable, "-I", "-S", "-c", "pass"],
                    allow_same_fs_anchor=True,
                    timeout_seconds=10.0, verified_policy_env_contract=True,
                )
            self.assertEqual(rc1, 0)
            self.assertTrue(orphan_dir.exists())

            # 2. Signal orphan child A to exit and confirm exit (dropping PID immediately — L1!).
            release_child.write_text("1", encoding="ascii")
            end2 = time.monotonic() + 5.0
            exited = False
            while time.monotonic() < end2:
                try:
                    os.kill(child_pid, 0)
                    time.sleep(0.02)
                except ProcessLookupError:
                    exited = True
                    child_pid = None
                    break
            self.assertTrue(exited)

            # 3. Next run reclaims the abandoned `orphan_dir`, leaving `staging_root` clean!
            with mock.patch.dict(os.environ, {"TENDCF_RUN_STAGING_ROOT": os.fspath(staging_root)}, clear=False):
                rc2, _ = _DV.run_converge(
                    state_b,
                    projection_out=proj_b,
                    command=[sys.executable, "-I", "-S", "-c", "pass"],
                    allow_same_fs_anchor=True,
                    timeout_seconds=10.0, verified_policy_env_contract=True,
                )
            self.assertEqual(rc2, 0)
            self.assertFalse(orphan_dir.exists())
            self.assertEqual(list(orphan_dir.parent.iterdir()), [])
        finally:
            if wrapper.poll() is None:
                os.kill(wrapper.pid, signal.SIGKILL)
                wrapper.wait(timeout=5.0)
            if child_pid is not None:
                try:
                    os.kill(child_pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass

    def test_r29_m4_upgrade_reconciles_pre_r28_pending_tx_with_reserved_lock_promised_output(self) -> None:
        from unittest import mock

        g1 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v1"], owner_key=self.owner_key)
        r1 = _cut_release(self.td / "r29_m4_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)
        g2 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v2"], owner_key=self.owner_key)
        r2 = _cut_release(self.td / "r29_m4_r2", kr=self.kr, release_version=2, policy_tar_bytes=self.pt, goal_bytes=g2)
        t2 = NOW + datetime.timedelta(minutes=5)

        # Subcase A: Pre-R28 pending transaction with a `.tendcf-output.lock` promised path on BASELINE ABORT branch ->
        # reconciles cleanly without stranding or writing to the reserved name!
        st_a, _anc_a = self._init_consented_device("state_r29_m4_abort")
        out_a = self.td / "r29_m4_out_a"
        out_a.mkdir(mode=0o700, exist_ok=True)
        legacy_reserved_a = out_a / ".legacy.tendcf-output.lock"
        self._adopt_v1(st_a, rel_dir=r1, proj_out=out_a / "normal.json")
        # Copy baseline projection bytes to legacy reserved path as existed in R27.
        legacy_reserved_a.write_bytes((out_a / "normal.json").read_bytes())
        os.chmod(os.fspath(legacy_reserved_a), 0o600)
        p_a = _DV.propose_release(st_a, release_source=r2, allow_same_fs_anchor=True, now=t2)
        rec_a = _sign_approval_record(
            self.owner_seed,
            {
                "schema_version": 9,
                "record_kind": "per-change",
                "host": HOST_KEY,
                "signer": self.owner_key,
                "sig_alg": "ed25519",
                "approval_seq": 2,
                "verdict": "accept",
                "ceremony_class": p_a["ceremony_class"],
                "nonce": p_a["nonce"],
                "baseline_sha256": p_a["baseline_sha256"],
                "proposed_sha256": p_a["proposed_sha256"],
                "briefing_sha256": p_a["briefing_sha256"],
            },
        )
        # Simulate R27 recording `promised_projection_out = legacy_reserved_a` BEFORE R28 upgrade!
        with mock.patch.object(_DV, "_is_reserved_output_lock_name", return_value=False):
            with self.assertRaises(RuntimeError):
                _DV.accept_release(
                    st_a,
                    release_source=r2,
                    record_bytes=rec_a,
                    projection_out=legacy_reserved_a,
                    allow_same_fs_anchor=True,
                    now=t2,
                    before_apply_hook=lambda: (_ for _ in ()).throw(RuntimeError("pre-upgrade abort")),
                )
        # After upgrade (normal `_is_reserved_output_lock_name` active!), plain baseline abort reconciles cleanly!
        aborted = _DV.reconcile_device_actuation(st_a, applied="auto", allow_same_fs_anchor=True)
        self.assertEqual(aborted["status"], "aborted")

        # Subcase B: Pre-R28 pending transaction with a `.tendcf-output.lock` promised path on APPLIED ROLL-FORWARD branch!
        st_b, _anc_b = self._init_consented_device("state_r29_m4_rf")
        out_b = self.td / "r29_m4_out_b"
        out_b.mkdir(mode=0o700, exist_ok=True)
        legacy_reserved_b = out_b / ".legacy.tendcf-output.lock"
        self._adopt_v1(st_b, rel_dir=r1, proj_out=out_b / "normal_b.json")
        legacy_reserved_b.write_bytes(b"live-lock-sentinel")
        os.chmod(os.fspath(legacy_reserved_b), 0o600)
        ino_before = os.lstat(os.fspath(legacy_reserved_b)).st_ino
        p_b = _DV.propose_release(st_b, release_source=r2, allow_same_fs_anchor=True, now=t2)
        rec_b = _sign_approval_record(
            self.owner_seed,
            {
                "schema_version": 9,
                "record_kind": "per-change",
                "host": HOST_KEY,
                "signer": self.owner_key,
                "sig_alg": "ed25519",
                "approval_seq": 2,
                "verdict": "accept",
                "ceremony_class": p_b["ceremony_class"],
                "nonce": p_b["nonce"],
                "baseline_sha256": p_b["baseline_sha256"],
                "proposed_sha256": p_b["proposed_sha256"],
                "briefing_sha256": p_b["briefing_sha256"],
            },
        )
        with mock.patch.object(_DV, "_is_reserved_output_lock_name", return_value=False):
            with self.assertRaises(RuntimeError):
                _DV.accept_release(
                    st_b,
                    release_source=r2,
                    record_bytes=rec_b,
                    projection_out=legacy_reserved_b,
                    allow_same_fs_anchor=True,
                    now=t2,
                    after_hwm_hook=lambda: (_ for _ in ()).throw(RuntimeError("pre-upgrade crash after HWM")),
                )
        # 1. Without a safe replacement `--projection-out`, refuses cleanly and preserves live lock inode!
        with self.assertRaises(_DV.DeviceValidateError) as cm_mig:
            _DV.reconcile_device_actuation(st_b, applied="auto", allow_same_fs_anchor=True)
        self.assertEqual(cm_mig.exception.code, "reserved_output_migration_required")
        self.assertEqual(os.lstat(os.fspath(legacy_reserved_b)).st_ino, ino_before)
        self.assertEqual(legacy_reserved_b.read_bytes(), b"live-lock-sentinel")

        # 2. With a safe replacement `--projection-out`, migrates cleanly to safe path without replacing lock inode!
        safe_migrated = out_b / "migrated_host_specific.json"
        promoted = _DV.reconcile_device_actuation(
            st_b,
            applied="auto",
            projection_out=safe_migrated,
            allow_same_fs_anchor=True,
        )
        self.assertEqual(promoted["status"], "promoted")
        self.assertIn("--v2", safe_migrated.read_text(encoding="utf-8"))
        self.assertEqual(os.lstat(os.fspath(legacy_reserved_b)).st_ino, ino_before)
        self.assertEqual(legacy_reserved_b.read_bytes(), b"live-lock-sentinel")

    def test_r30_h1_private_workdir_stages_trusted_cfengine_runtime_and_refuses_missing_cf_promises(self) -> None:
        from unittest import mock

        st, _anc = self._init_consented_device("state_r30_h1_unit")
        g1 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--r30-h1"], owner_key=self.owner_key)
        r1 = _cut_release(self.td / "r30_h1_u_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)

        orig_wd = self.td / "r30_h1_orig_wd"
        (orig_wd / "data").mkdir(parents=True, mode=0o700, exist_ok=True)
        (orig_wd / "ppkeys").mkdir(parents=True, mode=0o700, exist_ok=True)
        os.chmod(os.fspath(orig_wd / "ppkeys"), 0o700)
        (orig_wd / "ppkeys" / "localhost.priv").write_bytes(b"PRIVATE-KEY-BYTES")
        os.chmod(os.fspath(orig_wd / "ppkeys" / "localhost.priv"), 0o600)
        (orig_wd / "ppkeys" / "localhost.pub").write_bytes(b"PUBLIC-KEY-BYTES")
        os.chmod(os.fspath(orig_wd / "ppkeys" / "localhost.pub"), 0o600)
        proj = orig_wd / "data" / "host_specific.json"
        pol_link = orig_wd / "inputs"
        self._adopt_v1(st, rel_dir=r1, proj_out=proj, pol_link=pol_link)

        # Fake trusted bindir with executable cf-promises (0755) vs untrusted world-writable bindir (0777).
        trusted_bin = self.td / "r30_h1_trusted_bin"
        trusted_bin.mkdir(mode=0o755, exist_ok=True)
        fake_cfp = trusted_bin / "cf-promises"
        fake_cfp.write_text("#!/bin/sh\nexit 0\n", encoding="ascii")
        os.chmod(os.fspath(fake_cfp), 0o755)

        untrusted_bin = self.td / "r30_h1_untrusted_bin"
        untrusted_bin.mkdir(mode=0o755, exist_ok=True)
        os.chmod(os.fspath(untrusted_bin), 0o777)
        bad_cfp = untrusted_bin / "cf-promises"
        bad_cfp.write_text("#!/bin/sh\nexit 0\n", encoding="ascii")
        os.chmod(os.fspath(bad_cfp), 0o755)

        obs_json = self.td / "r30_h1_obs.json"
        inspect_script = (
            "import json, os, pathlib, sys\n"
            "wd = pathlib.Path(sys.argv[1])\n"
            "out = {\n"
            "  'has_cf_promises': (wd / 'bin' / 'cf-promises').exists(),\n"
            "  'cf_promises_real': os.path.realpath(wd / 'bin' / 'cf-promises') if (wd / 'bin' / 'cf-promises').exists() else None,\n"
            "  'priv_key': (wd / 'ppkeys' / 'localhost.priv').read_text(encoding='ascii'),\n"
            "  'pub_key': (wd / 'ppkeys' / 'localhost.pub').read_text(encoding='ascii'),\n"
            "  'has_state': (wd / 'state').is_dir(),\n"
            "  'has_tmp': (wd / 'tmp').is_dir(),\n"
            "}\n"
            f"pathlib.Path({str(obs_json)!r}).write_text(json.dumps(out), encoding='utf-8')\n"
        )
        with mock.patch.dict(os.environ, {"TENDCF_CFENGINE_BINDIR": os.fspath(trusted_bin)}, clear=False):
            rc, rep = _DV.run_converge(
                st,
                projection_out=proj,
                policy_symlink=pol_link,
                command=[sys.executable, "-I", "-S", "-c", inspect_script, str(orig_wd), str(pol_link / "tendcf_services.cf")],
                allow_same_fs_anchor=True,
                timeout_seconds=10.0,
            )
        self.assertEqual(rc, 0)
        self.assertEqual(rep["status"], "ok")
        obs = json.loads(obs_json.read_text(encoding="utf-8"))
        self.assertTrue(obs["has_cf_promises"])
        self.assertEqual(obs["cf_promises_real"], os.path.realpath(os.fspath(fake_cfp)))
        self.assertEqual(obs["priv_key"], "PRIVATE-KEY-BYTES")
        self.assertEqual(obs["pub_key"], "PUBLIC-KEY-BYTES")
        self.assertTrue(obs["has_state"])
        self.assertTrue(obs["has_tmp"])

        # Invoking cf-agent with NO trusted cf-promises MUST fail closed (`integrity_error`), never fall back to failsafe!
        with (
            mock.patch.dict(os.environ, {"TENDCF_CFENGINE_BINDIR": os.fspath(untrusted_bin)}, clear=False),
            self.assertRaises(_DV.DeviceValidateError) as cm_untrusted,
        ):
            _DV.run_converge(
                st,
                projection_out=proj,
                policy_symlink=pol_link,
                command=[str(untrusted_bin / "cf-agent"), "--workdir", str(orig_wd), "-K", "-f", str(pol_link / "tendcf_services.cf")],
                allow_same_fs_anchor=True,
                timeout_seconds=10.0,
            )
        self.assertEqual(cm_untrusted.exception.code, "integrity_error")

        with (
            mock.patch.dict(os.environ, {"TENDCF_CFENGINE_BINDIR": ""}, clear=False),
            mock.patch.object(_DV, "_find_trusted_cfengine_bins", return_value={}),
            self.assertRaises(_DV.DeviceValidateError) as cm_missing,
        ):
            _DV.run_converge(
                st,
                projection_out=proj,
                policy_symlink=pol_link,
                command=["/usr/sbin/cf-agent", "--workdir", str(orig_wd), "-K", "-f", str(pol_link / "tendcf_services.cf")],
                allow_same_fs_anchor=True,
                timeout_seconds=10.0,
            )
        self.assertEqual(cm_missing.exception.code, "integrity_error")

    def test_r30_h1_real_cf_agent_completes_approved_policy_with_private_workdir(self) -> None:
        env_bindir = os.environ.get("TENDCF_CFENGINE_BINDIR", "").strip()
        cf_agent = str(Path(env_bindir) / "cf-agent") if env_bindir else shutil.which("cf-agent")
        cf_promises = str(Path(env_bindir) / "cf-promises") if env_bindir else shutil.which("cf-promises")
        if os.environ.get("TENDCF_REQUIRE_REAL_CF_AGENT") == "1":
            self.assertTrue(cf_agent and Path(cf_agent).is_file(), f"TENDCF_REQUIRE_REAL_CF_AGENT=1 but cf-agent missing ({cf_agent!r})")
            self.assertTrue(cf_promises and Path(cf_promises).is_file(), f"TENDCF_REQUIRE_REAL_CF_AGENT=1 but cf-promises missing ({cf_promises!r})")
        elif not (cf_agent and Path(cf_agent).is_file() and cf_promises and Path(cf_promises).is_file()):
            self.skipTest("real cf-agent/cf-promises binary not installed in this environment")

        assert cf_agent is not None and cf_promises is not None
        st, _anc = self._init_consented_device("state_r30_h1_real_cf")
        marker_file = self.td / "r30_h1_cf_policy_completed.txt"
        # Real CFEngine policy that reads $(sys.workdir)/data/host_specific.json and writes a completion marker
        # containing the approved service argument — a failsafe fallback can NEVER create this marker!
        entry_cf = (
            'body common control\n'
            '{\n'
            '      bundlesequence => { "r30_real_cf_check" };\n'
            '}\n'
            'bundle agent r30_real_cf_check\n'
            '{\n'
            '  vars:\n'
            '      "doc" data => readjson("$(sys.workdir)/data/host_specific.json", 65536);\n'
            '      "cmd" string => format("%S", "doc");\n'
            '  commands:\n'
            f'      "/bin/sh -c \'printf \\"%s\\" \\"$1\\" > {os.fspath(marker_file)}\' _ \'$(sys.workdir)|$(cmd)\'"\n'
            '        contain => r30_in_shell;\n'
            '}\n'
            'body contain r30_in_shell\n'
            '{\n'
            '      useshell => "useshell";\n'
            '}\n'
        ).encode("utf-8")
        pt_real = _policy_tar(entry_cf)
        g1 = _goal_bytes(policy_tar_bytes=pt_real, service_cmd=["/usr/bin/demo", "--r30-real-cf-verified"], owner_key=self.owner_key)
        r1 = _cut_release(self.td / "r30_h1_real_r1", kr=self.kr, release_version=1, policy_tar_bytes=pt_real, goal_bytes=g1)

        # Standard CFEngine workdir layout (`<workdir>/data/host_specific.json`, `<workdir>/inputs`), intentionally
        # lacking `<workdir>/bin/cf-promises` and `<workdir>/ppkeys` so cf-agent relies on private staged runtime!
        orig_wd = self.td / "r30_h1_real_workdir"
        (orig_wd / "data").mkdir(parents=True, mode=0o700, exist_ok=True)
        proj = orig_wd / "data" / "host_specific.json"
        pol_link = orig_wd / "inputs"
        self._adopt_v1(st, rel_dir=r1, proj_out=proj, pol_link=pol_link)

        env = dict(os.environ)
        env["TENDCF_ALLOW_SIMULATED_ANCHOR"] = "1"
        env["TENDCF_CFENGINE_BINDIR"] = str(Path(cf_promises).parent)
        cli = subprocess.run(
            [
                sys.executable,
                "-I",
                "-S",
                "-W",
                "error",
                str(REPO / "tools" / "tendcf_validate.py"),
                "run",
                "--state-dir",
                str(st),
                "--projection-out",
                str(proj),
                "--policy-symlink",
                str(pol_link),
                "--",
                cf_agent,
                "--workdir",
                str(orig_wd),
                "-K",
                "-f",
                str(pol_link / "tendcf_services.cf"),
            ],
            env=env,
            capture_output=True,
            text=True,
            timeout=30.0,
            check=False,
        )
        self.assertEqual(cli.returncode, 0, f"real cf-agent run failed: stdout={cli.stdout!r} stderr={cli.stderr!r}")
        self.assertNotIn("failsafe", cli.stdout.lower())
        self.assertNotIn("failsafe", cli.stderr.lower())
        self.assertTrue(marker_file.is_file(), "real cf-agent did not execute approved policy completion marker")
        marker_text = marker_file.read_text(encoding="utf-8")
        observed_wd, _, observed_cmdb = marker_text.partition("|")
        self.assertNotEqual(os.path.realpath(observed_wd), os.path.realpath(os.fspath(orig_wd)))
        self.assertIn("--r30-real-cf-verified", observed_cmdb)

    def test_r30_h2_public_cli_run_without_policy_symlink_requires_verified_projection_binding(self) -> None:
        st, _anc = self._init_consented_device("state_r30_h2")
        g1 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--r30-h2"], owner_key=self.owner_key)
        r1 = _cut_release(self.td / "r30_h2_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)
        proj = self.td / "r30_h2_proj.json"
        self._adopt_v1(st, rel_dir=r1, proj_out=proj)

        env = dict(os.environ)
        env["TENDCF_ALLOW_SIMULATED_ANCHOR"] = "1"
        ran_flag = self.td / "r30_h2_unbound_ran"

        # 1. Public CLI `run` WITHOUT `--policy-symlink`, WITHOUT `--verified-policy-env`, and WITHOUT binding `proj`
        # in argv MUST refuse (`unverified_policy_consumer`) and NEVER execute the child!
        res_bad = subprocess.run(
            [
                sys.executable,
                "-I",
                "-S",
                "-W",
                "error",
                str(REPO / "tools" / "tendcf_validate.py"),
                "run",
                "--state-dir",
                str(st),
                "--projection-out",
                str(proj),
                "--",
                sys.executable,
                "-I",
                "-S",
                "-c",
                f"import pathlib; pathlib.Path({str(ran_flag)!r}).write_text('ran', encoding='ascii')",
            ],
            env=env,
            capture_output=True,
            text=True,
            timeout=15.0,
            check=False,
        )
        self.assertNotEqual(res_bad.returncode, 0)
        self.assertFalse(ran_flag.exists())
        self.assertIn("unverified_policy_consumer", res_bad.stderr + res_bad.stdout)

        # 2. Same public CLI WITHOUT `--policy-symlink` PASSING `proj` in argv binds & rewrites argv to private path!
        obs_path = self.td / "r30_h2_obs_path.txt"
        obs_bytes = self.td / "r30_h2_obs_bytes.json"
        res_argv = subprocess.run(
            [
                sys.executable,
                "-I",
                "-S",
                "-W",
                "error",
                str(REPO / "tools" / "tendcf_validate.py"),
                "run",
                "--state-dir",
                str(st),
                "--projection-out",
                str(proj),
                "--",
                sys.executable,
                "-I",
                "-S",
                "-c",
                (
                    "import pathlib, sys; "
                    f"pathlib.Path({str(obs_path)!r}).write_text(sys.argv[1], encoding='utf-8'); "
                    f"pathlib.Path({str(obs_bytes)!r}).write_bytes(pathlib.Path(sys.argv[1]).read_bytes())"
                ),
                str(proj),
            ],
            env=env,
            capture_output=True,
            text=True,
            timeout=15.0,
            check=False,
        )
        self.assertEqual(res_argv.returncode, 0, res_argv.stderr)
        self.assertNotEqual(os.path.realpath(obs_path.read_text(encoding="utf-8")), os.path.realpath(os.fspath(proj)))
        self.assertIn("--r30-h2", obs_bytes.read_text(encoding="utf-8"))

        # 3. Same public CLI WITHOUT `--policy-symlink` opting in explicitly via `--verified-policy-env` succeeds!
        res_env = subprocess.run(
            [
                sys.executable,
                "-I",
                "-S",
                "-W",
                "error",
                str(REPO / "tools" / "tendcf_validate.py"),
                "run",
                "--state-dir",
                str(st),
                "--projection-out",
                str(proj),
                "--verified-policy-env",
                "--",
                sys.executable,
                "-I",
                "-S",
                "-c",
                "import os, pathlib; assert pathlib.Path(os.environ['TENDCF_VERIFIED_PROJECTION_FILE']).is_file()",
            ],
            env=env,
            capture_output=True,
            text=True,
            timeout=15.0,
            check=False,
        )
        self.assertEqual(res_env.returncode, 0, res_env.stderr)

    def test_r30_h3_state_swap_after_hwm_and_after_gen_rename_pins_current_to_original_and_refuses_outputs(self) -> None:
        for cut_point in ("after_hwm", "after_gen_rename"):
            with self.subTest(cut_point=cut_point):
                st, _anc = self._init_consented_device(f"state_r30_h3_{cut_point}")
                g1 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v1"], owner_key=self.owner_key)
                r1 = _cut_release(self.td / f"r30_h3_{cut_point}_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)
                g2 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v2"], owner_key=self.owner_key)
                r2 = _cut_release(self.td / f"r30_h3_{cut_point}_r2", kr=self.kr, release_version=2, policy_tar_bytes=self.pt, goal_bytes=g2)
                proj = self.td / f"r30_h3_{cut_point}_proj.json"
                pol_link = self.td / f"r30_h3_{cut_point}_pol"
                self._adopt_v1(st, rel_dir=r1, proj_out=proj, pol_link=pol_link)
                proj_v1 = proj.read_bytes()

                st_saved = self.td / f"r30_h3_{cut_point}_saved"
                st_evil = self.td / f"r30_h3_{cut_point}_evil"
                st_evil.mkdir(mode=0o700, exist_ok=True)
                os.chmod(os.fspath(st_evil), 0o700)
                swapped = [False]

                def _swap_state() -> None:
                    if not swapped[0]:
                        swapped[0] = True
                        st.rename(st_saved)
                        st_evil.rename(st)

                t2 = NOW + datetime.timedelta(minutes=5)
                cfg = _DV._load_device_config(st)
                try:
                    with _DV._acquire_state_lock(st, nonblocking=False):
                        vc = _DV._verify_release_under_lock(
                            st,
                            cfg_pre=cfg,
                            release_dir=r2,
                            revoked_versions=(),
                            current_time=t2,
                            enforce_push_only_consent=False,
                        )
                        with self.assertRaises(_DV.DeviceValidateError) as cm:
                            _DV._commit_verified_generation_locked(
                                st,
                                vc,
                                projection_out=proj,
                                policy_symlink=pol_link,
                                current_time=t2,
                                actuation_id=f"act-r30-h3-{cut_point}",
                                after_hwm_hook=_swap_state if cut_point == "after_hwm" else None,
                                after_gen_rename_hook=_swap_state if cut_point == "after_gen_rename" else None,
                            )
                    self.assertTrue(swapped[0])
                    self.assertEqual(cm.exception.code, "integrity_error")
                    # Replacement volume (`st`) MUST receive ZERO writes (`current`, `hwm.json`, `gen/` absent)!
                    self.assertEqual(list(st.iterdir()), [])
                    # Original pinned volume (`st_saved`) stays internally consistent (HWM + gen + `current` all v2)!
                    self.assertEqual(os.readlink(os.fspath(st_saved / "current")), f"gen/{vc.gen_name}")
                    self.assertTrue((st_saved / "gen" / vc.gen_name / "goal.json").is_file())
                    # Durable outputs were NOT updated to v2 after identity divergence!
                    self.assertEqual(proj.read_bytes(), proj_v1)
                finally:
                    if swapped[0]:
                        st.rename(st_evil)
                        st_saved.rename(st)

    def test_r30_h4_stage_leaf_replacement_inside_same_gen_refuses_without_deleting_replacement(self) -> None:
        from unittest import mock

        st, _anc = self._init_consented_device("state_r30_h4")
        g1 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v1"], owner_key=self.owner_key)
        r1 = _cut_release(self.td / "r30_h4_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)
        g2 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v2"], owner_key=self.owner_key)
        r2 = _cut_release(self.td / "r30_h4_r2", kr=self.kr, release_version=2, policy_tar_bytes=self.pt, goal_bytes=g2)
        proj = self.td / "r30_h4_proj.json"
        self._adopt_v1(st, rel_dir=r1, proj_out=proj)
        hwm_before = (st / "hwm.json").read_bytes()

        act_id = "act-r30-h4"
        prep_name = f".prepared-{act_id}"
        stage_path = st / "gen" / prep_name
        stage_aside = self.td / "r30_h4_stage_aside"
        replacement_dir = self.td / "r30_h4_replacement"
        replacement_dir.mkdir(mode=0o700, exist_ok=True)
        (replacement_dir / "sentinel.txt").write_bytes(b"preserve-unfamiliar-entry")

        t2 = NOW + datetime.timedelta(minutes=5)
        cfg = _DV._load_device_config(st)
        orig_extract = _DV.extract_verified_policy_tar_bytes
        replaced = [False]

        def _replace_stage_leaf(*args: Any, **kwargs: Any) -> Any:
            res = orig_extract(*args, **kwargs)
            if not replaced[0]:
                replaced[0] = True
                stage_path.rename(stage_aside)
                replacement_dir.rename(stage_path)
            return res

        with _DV._acquire_state_lock(st, nonblocking=False):
            vc = _DV._verify_release_under_lock(
                st,
                cfg_pre=cfg,
                release_dir=r2,
                revoked_versions=(),
                current_time=t2,
                enforce_push_only_consent=False,
            )
            with mock.patch.object(_DV, "extract_verified_policy_tar_bytes", side_effect=_replace_stage_leaf):
                with self.assertRaises(_DV.DeviceValidateError) as cm:
                    _DV._commit_verified_generation_locked(
                        st,
                        vc,
                        projection_out=proj,
                        policy_symlink=None,
                        current_time=t2,
                        actuation_id=act_id,
                    )
        self.assertTrue(replaced[0])
        self.assertEqual(cm.exception.code, "integrity_error")
        self.assertEqual((st / "hwm.json").read_bytes(), hwm_before)
        # Replacement directory bearing `prepared_name` inside the SAME `gen` directory MUST NOT be deleted!
        self.assertTrue((stage_path / "sentinel.txt").is_file())
        self.assertEqual((stage_path / "sentinel.txt").read_bytes(), b"preserve-unfamiliar-entry")

    def test_r30_h5_ambiguous_launch_failed_meta_write_and_transient_read_error_preserve_staging(self) -> None:
        from unittest import mock

        staging_root = self.td / "r30_h5_staging"
        staging_root.mkdir(mode=0o700, exist_ok=True)
        os.chmod(os.fspath(staging_root), 0o700)
        ns_dir = _DV._ensure_versioned_run_staging_ns(staging_root)
        cur_boot = _DV._get_device_boot_epoch()

        # Subcase A: Ambiguous same-boot `launching` run (wrapper died right after Popen before child_pgid published)
        ambig_dir = ns_dir / "run-ambig-launching"
        ambig_dir.mkdir(mode=0o700)
        (ambig_dir / ".run.lock").write_bytes(b"")
        os.chmod(os.fspath(ambig_dir / ".run.lock"), 0o600)
        (ambig_dir / "keep.txt").write_bytes(b"still-in-use")
        (ambig_dir / _DV._RUN_STAGING_META_NAME).write_text(
            json.dumps(
                {
                    "schema_version": 2,
                    "kind": _DV._RUN_STAGING_META_KIND,
                    "state": "launching",
                    "wrapper_pid": 999999,
                    "child_pgid": None,
                    "boot_epoch": cur_boot,
                }
            ),
            encoding="utf-8",
        )
        os.chmod(os.fspath(ambig_dir / _DV._RUN_STAGING_META_NAME), 0o600)

        # Subcase B: Dead `running` run whose metadata encounters a transient EIO during collection -> MUST defer!
        eio_dir = ns_dir / "run-transient-eio"
        eio_dir.mkdir(mode=0o700)
        (eio_dir / ".run.lock").write_bytes(b"")
        os.chmod(os.fspath(eio_dir / ".run.lock"), 0o600)
        (eio_dir / "keep.txt").write_bytes(b"defer-on-eio")
        (eio_dir / _DV._RUN_STAGING_META_NAME).write_text(
            json.dumps(
                {
                    "schema_version": 2,
                    "kind": _DV._RUN_STAGING_META_KIND,
                    "state": "running",
                    "wrapper_pid": 999999,
                    "child_pgid": 999998,
                    "boot_epoch": cur_boot,
                }
            ),
            encoding="utf-8",
        )
        os.chmod(os.fspath(eio_dir / _DV._RUN_STAGING_META_NAME), 0o600)

        orig_read_at = _DV._AE._read_regular_file_at
        eio_ino = os.lstat(os.fspath(eio_dir)).st_ino

        def _eio_for_eio_dir(dfd: int, name: str, *args: Any, **kwargs: Any) -> bytes:
            if name == _DV._RUN_STAGING_META_NAME and os.fstat(dfd).st_ino == eio_ino:
                raise OSError(errno.EIO, "simulated transient metadata read error")
            return orig_read_at(dfd, name, *args, **kwargs)

        with mock.patch.object(_DV._AE, "_read_regular_file_at", side_effect=_eio_for_eio_dir):
            _DV._reclaim_abandoned_run_staging_dirs(ns_dir)
        # BOTH ambiguous same-boot `launching` AND transient-EIO dirs MUST be preserved!
        self.assertTrue((ambig_dir / "keep.txt").is_file())
        self.assertTrue((eio_dir / "keep.txt").is_file())

        # Subcase C: Failed post-launch metadata publication during real `run_converge` leaves `state="launching"`
        # on disk and preserves staging for a surviving worker on the same boot!
        st, _anc = self._init_consented_device("state_r30_h5")
        g1 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v1"], owner_key=self.owner_key)
        r1 = _cut_release(self.td / "r30_h5_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)
        proj = self.td / "r30_h5_proj.json"
        self._adopt_v1(st, rel_dir=r1, proj_out=proj)

        orig_atomic_write = _DV._atomic_write_file_strict
        meta_writes = [0]

        def _fail_second_meta_write(path: Path, data: bytes, *args: Any, **kwargs: Any) -> None:
            if path.name == _DV._RUN_STAGING_META_NAME:
                meta_writes[0] += 1
                if meta_writes[0] == 2:
                    raise OSError(errno.EIO, "simulated post-launch metadata write failure")
            return orig_atomic_write(path, data, *args, **kwargs)

        worker_stop = self.td / "r30_h5_stop"
        worker_wd_file = self.td / "r30_h5_wd.txt"
        worker_pid_file = self.td / "r30_h5_wpid.txt"
        worker_code = (
            "import os, pathlib, time\n"
            f"pathlib.Path({str(worker_wd_file)!r}).write_text(os.environ['TENDCF_VERIFIED_WORKDIR'], encoding='utf-8')\n"
            f"pathlib.Path({str(worker_pid_file)!r}).write_text(str(os.getpid()), encoding='ascii')\n"
            f"stop = pathlib.Path({str(worker_stop)!r})\n"
            "end = time.monotonic() + 10.0\n"
            "while not stop.exists() and time.monotonic() < end:\n"
            "    time.sleep(0.02)\n"
        )
        # Launcher spawns same-pgroup worker and exits immediately so staging is retained!
        launcher_code = (
            "import subprocess, sys\n"
            f"subprocess.Popen([sys.executable, '-I', '-S', '-c', {worker_code!r}])\n"
        )
        wpid: int | None = None
        try:
            with (
                mock.patch.dict(os.environ, {"TENDCF_RUN_STAGING_ROOT": os.fspath(staging_root)}, clear=False),
                mock.patch.object(_DV, "_atomic_write_file_strict", side_effect=_fail_second_meta_write),
            ):
                rc, rep = _DV.run_converge(
                    st,
                    projection_out=proj,
                    command=[sys.executable, "-I", "-S", "-c", launcher_code],
                    verified_policy_env_contract=True,
                    allow_same_fs_anchor=True,
                    timeout_seconds=10.0,
                )
            self.assertEqual(rc, 0)
            self.assertEqual(meta_writes[0], 2)
            end = time.monotonic() + 5.0
            while not worker_pid_file.exists() and time.monotonic() < end:
                time.sleep(0.02)
            wpid = int(worker_pid_file.read_text(encoding="ascii").strip())
            wdir = Path(worker_wd_file.read_text(encoding="utf-8"))
            self.assertEqual(json.loads((wdir / _DV._RUN_STAGING_META_NAME).read_text(encoding="utf-8"))["state"], "launching")
            # Collector on same boot preserves `wdir` even though `child_pgid` was never published!
            _DV._reclaim_abandoned_run_staging_dirs(ns_dir)
            self.assertTrue(wdir.is_dir())
            worker_stop.write_text("1", encoding="ascii")
            end2 = time.monotonic() + 5.0
            while time.monotonic() < end2:
                try:
                    os.kill(wpid, 0)
                    time.sleep(0.02)
                except ProcessLookupError:
                    wpid = None
                    break
            # Once a NEW boot arrives, ambiguous `launching` dirs from the old boot ARE reclaimed!
            with mock.patch.object(_DV, "_get_device_boot_epoch", return_value="next-boot-epoch-r30-h5"):
                _DV._reclaim_abandoned_run_staging_dirs(ns_dir)
            self.assertFalse(ambig_dir.exists())
            self.assertFalse(wdir.exists())
        finally:
            worker_stop.write_text("1", encoding="ascii")
            if wpid is not None:
                try:
                    os.kill(wpid, signal.SIGKILL)
                except ProcessLookupError:
                    pass

    def test_r30_h6_versioned_namespace_and_positive_registration_preserve_legacy_and_unregistered_dirs(self) -> None:
        from unittest import mock

        st, _anc = self._init_consented_device("state_r30_h6")
        g1 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v1"], owner_key=self.owner_key)
        r1 = _cut_release(self.td / "r30_h6_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)
        proj = self.td / "r30_h6_proj.json"
        self._adopt_v1(st, rel_dir=r1, proj_out=proj)

        staging_root = self.td / "r30_h6_shared_tmp"
        staging_root.mkdir(mode=0o700, exist_ok=True)
        os.chmod(os.fspath(staging_root), 0o700)
        old_ts = time.time() - 3600.0

        # 1. Legacy R28 lockless `tendcf-run-policy-*` directory with old mtime (>1h) -> MUST stay untouched!
        legacy_dir = staging_root / "tendcf-run-policy-legacy-r28"
        legacy_dir.mkdir(mode=0o700)
        (legacy_dir / "active_input.json").write_bytes(b"r28-worker-still-reading")
        os.utime(os.fspath(legacy_dir), (old_ts, old_ts))

        # 2. Inside v2 namespace: lockless `run-*` dir (old mtime) AND `.run.lock`-only dir without positive v2 metadata -> MUST stay untouched!
        ns_dir = _DV._ensure_versioned_run_staging_ns(staging_root)
        unreg_lockless = ns_dir / "run-unregistered-old"
        unreg_lockless.mkdir(mode=0o700)
        (unreg_lockless / "keep.txt").write_bytes(b"no-lock-no-meta")
        os.utime(os.fspath(unreg_lockless), (old_ts, old_ts))

        unreg_nometa = ns_dir / "run-lock-without-meta"
        unreg_nometa.mkdir(mode=0o700)
        (unreg_nometa / ".run.lock").write_bytes(b"")
        os.chmod(os.fspath(unreg_nometa / ".run.lock"), 0o600)
        (unreg_nometa / "keep.txt").write_bytes(b"no-meta")
        os.utime(os.fspath(unreg_nometa), (old_ts, old_ts))

        # 3. Positively registered dead v2 run dir -> MUST be reclaimed!
        dead_v2 = ns_dir / "run-dead-registered"
        dead_v2.mkdir(mode=0o700)
        (dead_v2 / ".run.lock").write_bytes(b"")
        os.chmod(os.fspath(dead_v2 / ".run.lock"), 0o600)
        (dead_v2 / _DV._RUN_STAGING_META_NAME).write_text(
            json.dumps(
                {
                    "schema_version": 2,
                    "kind": _DV._RUN_STAGING_META_KIND,
                    "state": "running",
                    "wrapper_pid": 999999,
                    "child_pgid": 999998,
                    "boot_epoch": "prior-boot-r30-h6",
                }
            ),
            encoding="utf-8",
        )
        os.chmod(os.fspath(dead_v2 / _DV._RUN_STAGING_META_NAME), 0o600)

        with mock.patch.dict(os.environ, {"TENDCF_RUN_STAGING_ROOT": os.fspath(staging_root)}, clear=False):
            rc, rep = _DV.run_converge(
                st,
                projection_out=proj,
                command=[sys.executable, "-I", "-S", "-c", "pass"],
                verified_policy_env_contract=True,
                allow_same_fs_anchor=True,
                timeout_seconds=10.0,
            )
        self.assertEqual(rc, 0)
        self.assertEqual(rep["status"], "ok")
        self.assertFalse(dead_v2.exists())
        self.assertTrue((legacy_dir / "active_input.json").is_file())
        self.assertTrue((unreg_lockless / "keep.txt").is_file())
        self.assertTrue((unreg_nometa / "keep.txt").is_file())

    def test_r30_m1_normal_wrapper_teardown_defers_removal_while_surviving_pgroup_worker_reads_inputs(self) -> None:
        from unittest import mock

        state_a, _anc_a = self._init_consented_device("state_r30_m1_a")
        state_b, _anc_b = self._init_consented_device("state_r30_m1_b")
        pt_a = _policy_tar(b"# r30-m1 policy A\n")
        g_a = _goal_bytes(policy_tar_bytes=pt_a, service_cmd=["/usr/bin/svc-a", "--m1-a-surviving"], owner_key=self.owner_key)
        g_b = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/svc-b", "--m1-b-overwrote"], owner_key=self.owner_key)
        r_a = _cut_release(self.td / "r30_m1_ra", kr=self.kr, release_version=1, policy_tar_bytes=pt_a, goal_bytes=g_a)
        r_b = _cut_release(self.td / "r30_m1_rb", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g_b)
        shared_proj = self.td / "r30_m1_shared_proj.json"
        self._adopt_v1(state_a, rel_dir=r_a, proj_out=shared_proj)
        self._adopt_v1(state_b, rel_dir=r_b, proj_out=self.td / "r30_m1_init_b.json")

        staging_root = self.td / "r30_m1_staging"
        staging_root.mkdir(mode=0o700, exist_ok=True)
        os.chmod(os.fspath(staging_root), 0o700)

        worker_pid_file = self.td / "r30_m1_wpid.txt"
        worker_wd_file = self.td / "r30_m1_wwd.txt"
        go_flag = self.td / "r30_m1_go"
        obs_proj = self.td / "r30_m1_obs_proj.json"
        obs_pol = self.td / "r30_m1_obs_pol.bin"
        worker_code = (
            "import os, pathlib, time\n"
            f"pathlib.Path({str(worker_wd_file)!r}).write_text(os.environ['TENDCF_VERIFIED_WORKDIR'], encoding='utf-8')\n"
            f"pathlib.Path({str(worker_pid_file)!r}).write_text(str(os.getpid()), encoding='ascii')\n"
            f"go = pathlib.Path({str(go_flag)!r})\n"
            "end = time.monotonic() + 10.0\n"
            "while not go.exists() and time.monotonic() < end:\n"
            "    time.sleep(0.02)\n"
            f"pathlib.Path({str(obs_proj)!r}).write_bytes(pathlib.Path(os.environ['TENDCF_VERIFIED_PROJECTION_FILE']).read_bytes())\n"
            f"pathlib.Path({str(obs_pol)!r}).write_bytes((pathlib.Path(os.environ['TENDCF_VERIFIED_POLICY_DIR']) / 'tendcf_services.cf').read_bytes())\n"
        )
        # Launcher starts worker in the SAME process group and exits 0 immediately!
        launcher_code = (
            "import subprocess, sys, time\n"
            f"subprocess.Popen([sys.executable, '-I', '-S', '-c', {worker_code!r}])\n"
            "time.sleep(0.05)\n"
        )
        worker_pid: int | None = None
        try:
            with mock.patch.dict(os.environ, {"TENDCF_RUN_STAGING_ROOT": os.fspath(staging_root)}, clear=False):
                rc_a, rep_a = _DV.run_converge(
                    state_a,
                    projection_out=shared_proj,
                    command=[sys.executable, "-I", "-S", "-c", launcher_code],
                    verified_policy_env_contract=True,
                    allow_same_fs_anchor=True,
                    timeout_seconds=10.0,
                )
            self.assertEqual(rc_a, 0)
            self.assertEqual(rep_a["status"], "ok")
            self.assertTrue(rep_a["staging_retained_for_surviving_pgroup"])

            end = time.monotonic() + 5.0
            while not worker_pid_file.exists() and time.monotonic() < end:
                time.sleep(0.02)
            worker_pid = int(worker_pid_file.read_text(encoding="ascii").strip())
            staged_dir = Path(worker_wd_file.read_text(encoding="utf-8"))
            self.assertTrue(staged_dir.is_dir())

            # A subsequent run on State B acquires output locks immediately (NO `locked_skip`) and overwrites `shared_proj`,
            # while STILL preserving `staged_dir` for the live surviving worker!
            with mock.patch.dict(os.environ, {"TENDCF_RUN_STAGING_ROOT": os.fspath(staging_root)}, clear=False):
                rc_b, rep_b = _DV.run_converge(
                    state_b,
                    projection_out=shared_proj,
                    command=[sys.executable, "-I", "-S", "-c", "pass"],
                    verified_policy_env_contract=True,
                    allow_same_fs_anchor=True,
                    timeout_seconds=10.0,
                )
            self.assertEqual(rc_b, 0)
            self.assertEqual(rep_b["status"], "ok")
            self.assertIn("--m1-b-overwrote", shared_proj.read_text(encoding="utf-8"))
            self.assertTrue(staged_dir.is_dir())

            # Now signal surviving worker to reopen its private projection & policy files -> MUST succeed!
            go_flag.write_text("1", encoding="ascii")
            end2 = time.monotonic() + 5.0
            exited = False
            while time.monotonic() < end2:
                try:
                    os.kill(worker_pid, 0)
                    time.sleep(0.02)
                except ProcessLookupError:
                    exited = True
                    worker_pid = None
                    break
            self.assertTrue(exited)
            self.assertIn("--m1-a-surviving", obs_proj.read_text(encoding="utf-8"))
            self.assertEqual(obs_pol.read_bytes(), b"# r30-m1 policy A\n")

            # After surviving worker exits, next run reclaims `staged_dir` cleanly!
            with mock.patch.dict(os.environ, {"TENDCF_RUN_STAGING_ROOT": os.fspath(staging_root)}, clear=False):
                rc_c, _ = _DV.run_converge(
                    state_b,
                    projection_out=shared_proj,
                    command=[sys.executable, "-I", "-S", "-c", "pass"],
                    verified_policy_env_contract=True,
                    allow_same_fs_anchor=True,
                    timeout_seconds=10.0,
                )
            self.assertEqual(rc_c, 0)
            self.assertFalse(staged_dir.exists())
        finally:
            go_flag.write_text("1", encoding="ascii")
            if worker_pid is not None:
                try:
                    os.kill(worker_pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass

    def test_r30_m2_first_adoption_abort_checks_promised_policy_symlink_via_locked_parent(self) -> None:
        from unittest import mock

        st, _anc = self._init_consented_device("state_r30_m2")
        g1 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v1"], owner_key=self.owner_key)
        r1 = _cut_release(self.td / "r30_m2_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)

        out_dir = self.td / "r30_m2_out"
        out_dir.mkdir(mode=0o700, exist_ok=True)
        pol_link = out_dir / "policy_link"

        # Interrupt FIRST adoption (uninitialized device!) with ONLY `policy_symlink` promised (no `projection_out`).
        p1 = _DV.propose_release(st, release_source=r1, confirmed_domains=DEFAULT_DOMAINS, allow_same_fs_anchor=True, now=NOW)
        rec1 = _sign_approval_record(
            self.owner_seed,
            {
                "schema_version": 9,
                "record_kind": "per-change",
                "host": HOST_KEY,
                "signer": self.owner_key,
                "sig_alg": "ed25519",
                "approval_seq": 1,
                "verdict": "accept",
                "ceremony_class": "baseline",
                "nonce": p1["nonce"],
                "proposed_sha256": p1["proposed_sha256"],
                "briefing_sha256": p1["briefing_sha256"],
            },
        )
        with self.assertRaises(RuntimeError):
            _DV.accept_release(
                st,
                release_source=r1,
                record_bytes=rec1,
                projection_out=None,
                policy_symlink=pol_link,
                confirmed_domains=DEFAULT_DOMAINS,
                allow_same_fs_anchor=True,
                now=NOW,
                before_apply_hook=lambda: (_ for _ in ()).throw(RuntimeError("abort first adoption")),
            )

        # Subcase A: Newly visible promised `policy_symlink` MUST refuse abort and preserve `pending_actuation`!
        os.symlink("/some/target", os.fspath(pol_link))
        with self.assertRaises(_DV.DeviceValidateError) as cm_vis:
            _DV.reconcile_device_actuation(st, applied="auto", allow_same_fs_anchor=True)
        self.assertEqual(cm_vis.exception.code, "reconcile_ambiguous")
        self.assertIsNotNone(_DV.get_device_status(st, allow_same_fs_anchor=True, now=NOW)["approval_store"]["pending_actuation_id"])
        pol_link.unlink()

        # Subcase B: Inconclusive EIO on `os.lstat` of `policy_symlink` preserves `pending_actuation`!
        orig_lstat = os.lstat

        def _eio_pol(path: Any, *args: Any, **kwargs: Any) -> Any:
            if path == "policy_link" and "dir_fd" in kwargs:
                raise OSError(errno.EIO, "transient EIO on policy_symlink")
            return orig_lstat(path, *args, **kwargs)

        with mock.patch.object(_DV.os, "lstat", side_effect=_eio_pol):
            with self.assertRaises(_DV.DeviceValidateError) as cm_eio:
                _DV.reconcile_device_actuation(st, applied="auto", allow_same_fs_anchor=True)
        self.assertEqual(cm_eio.exception.code, "reconcile_ambiguous")
        self.assertIsNotNone(_DV.get_device_status(st, allow_same_fs_anchor=True, now=NOW)["approval_store"]["pending_actuation_id"])

        # Subcase C: Replacing `out_dir` after output lock acquisition refuses (`output_parent_changed`) and preserves pending!
        out_saved = self.td / "r30_m2_saved"
        out_spoof = self.td / "r30_m2_spoof"
        out_spoof.mkdir(mode=0o700, exist_ok=True)
        orig_has_any = _DV._has_any_committed_generation
        swapped = [False]

        def _swap_pol_parent(*args: Any, **kwargs: Any) -> Any:
            if not swapped[0]:
                swapped[0] = True
                out_dir.rename(out_saved)
                out_spoof.rename(out_dir)
            return orig_has_any(*args, **kwargs)

        try:
            with mock.patch.object(_DV, "_has_any_committed_generation", side_effect=_swap_pol_parent):
                with self.assertRaises(_DV.DeviceValidateError) as cm_sw:
                    _DV.reconcile_device_actuation(st, applied="auto", allow_same_fs_anchor=True)
            self.assertTrue(swapped[0])
            self.assertEqual(cm_sw.exception.code, "output_parent_changed")
            self.assertIsNotNone(_DV.get_device_status(st, allow_same_fs_anchor=True, now=NOW)["approval_store"]["pending_actuation_id"])
        finally:
            if swapped[0]:
                out_dir.rename(out_spoof)
                out_saved.rename(out_dir)

        # Subcase D: Once parent is intact and `policy_symlink` is absent, first-adoption abort succeeds cleanly!
        aborted = _DV.reconcile_device_actuation(st, applied="auto", allow_same_fs_anchor=True)
        self.assertEqual(aborted["status"], "aborted")

    def test_r30_m3_unavailable_boot_epoch_neither_leaks_descriptors_nor_blocks_convergence(self) -> None:
        from unittest import mock

        st, _anc = self._init_consented_device("state_r30_m3")
        g1 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v1"], owner_key=self.owner_key)
        r1 = _cut_release(self.td / "r30_m3_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)
        proj = self.td / "r30_m3_proj.json"
        self._adopt_v1(st, rel_dir=r1, proj_out=proj)

        staging_root = self.td / "r30_m3_staging"
        staging_root.mkdir(mode=0o700, exist_ok=True)
        os.chmod(os.fspath(staging_root), 0o700)

        def _count_open_fds() -> int:
            for fd_dir in ("/dev/fd", "/proc/self/fd"):
                if os.path.isdir(fd_dir):
                    return len(os.listdir(fd_dir))
            return 0

        # Warm up once before measuring, then verify repeated calls with unavailable boot_epoch succeed with ZERO fd leaks!
        with (
            mock.patch.dict(os.environ, {"TENDCF_RUN_STAGING_ROOT": os.fspath(staging_root)}, clear=False),
            mock.patch.object(
                _DV,
                "_get_device_boot_epoch",
                side_effect=_DV.DeviceValidateError("no boot_id", code="boot_epoch_unavailable"),
            ),
        ):
            rc0, rep0 = _DV.run_converge(
                st,
                projection_out=proj,
                command=[sys.executable, "-I", "-S", "-c", "pass"],
                verified_policy_env_contract=True,
                allow_same_fs_anchor=True,
                timeout_seconds=10.0,
            )
            self.assertEqual(rc0, 0)
            self.assertEqual(rep0["status"], "ok")
            fds_before = _count_open_fds()
            for _ in range(3):
                rc_i, rep_i = _DV.run_converge(
                    st,
                    projection_out=proj,
                    command=[sys.executable, "-I", "-S", "-c", "pass"],
                    verified_policy_env_contract=True,
                    allow_same_fs_anchor=True,
                    timeout_seconds=10.0,
                )
                self.assertEqual(rc_i, 0)
                self.assertEqual(rep_i["status"], "ok")
            fds_after = _count_open_fds()
            self.assertLessEqual(fds_after, fds_before, f"fd leak detected: before={fds_before} after={fds_after}")

        # A staging entry created without a boot_epoch (`boot_epoch: None`) MUST be preserved conservatively!
        ns_dir = _DV._ensure_versioned_run_staging_ns(staging_root)
        noboot_dir = ns_dir / "run-no-boot-id"
        noboot_dir.mkdir(mode=0o700)
        (noboot_dir / ".run.lock").write_bytes(b"")
        os.chmod(os.fspath(noboot_dir / ".run.lock"), 0o600)
        (noboot_dir / "keep.txt").write_bytes(b"preserve-without-boot-epoch")
        (noboot_dir / _DV._RUN_STAGING_META_NAME).write_text(
            json.dumps(
                {
                    "schema_version": 2,
                    "kind": _DV._RUN_STAGING_META_KIND,
                    "state": "running",
                    "wrapper_pid": 999999,
                    "child_pgid": 999998,
                    "boot_epoch": None,
                }
            ),
            encoding="utf-8",
        )
        os.chmod(os.fspath(noboot_dir / _DV._RUN_STAGING_META_NAME), 0o600)
        _DV._reclaim_abandoned_run_staging_dirs(ns_dir)
        self.assertTrue((noboot_dir / "keep.txt").is_file())

    def test_r30_m4_legacy_reserved_name_baseline_abort_with_live_lock_sidecar(self) -> None:
        from unittest import mock

        st, _anc = self._init_consented_device("state_r30_m4")
        g1 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v1"], owner_key=self.owner_key)
        r1 = _cut_release(self.td / "r30_m4_r1", kr=self.kr, release_version=1, policy_tar_bytes=self.pt, goal_bytes=g1)
        g2 = _goal_bytes(policy_tar_bytes=self.pt, service_cmd=["/usr/bin/demo", "--v2"], owner_key=self.owner_key)
        r2 = _cut_release(self.td / "r30_m4_r2", kr=self.kr, release_version=2, policy_tar_bytes=self.pt, goal_bytes=g2)
        t2 = NOW + datetime.timedelta(minutes=5)

        out_dir = self.td / "r30_m4_out"
        out_dir.mkdir(mode=0o700, exist_ok=True)
        safe_proj = out_dir / "host_specific.json"
        self._adopt_v1(st, rel_dir=r1, proj_out=self.td / "r30_m4_other_init.json")
        baseline_bytes = (self.td / "r30_m4_other_init.json").read_bytes()

        # Pre-upgrade pending tx promised `.host_specific.json.tendcf-output.lock` with `prior_projection_existed=False`!
        legacy_reserved = out_dir / ".host_specific.json.tendcf-output.lock"
        self.assertFalse(legacy_reserved.exists())
        p2 = _DV.propose_release(st, release_source=r2, allow_same_fs_anchor=True, now=t2)
        rec2 = _sign_approval_record(
            self.owner_seed,
            {
                "schema_version": 9,
                "record_kind": "per-change",
                "host": HOST_KEY,
                "signer": self.owner_key,
                "sig_alg": "ed25519",
                "approval_seq": 2,
                "verdict": "accept",
                "ceremony_class": p2["ceremony_class"],
                "nonce": p2["nonce"],
                "baseline_sha256": p2["baseline_sha256"],
                "proposed_sha256": p2["proposed_sha256"],
                "briefing_sha256": p2["briefing_sha256"],
            },
        )
        with mock.patch.object(_DV, "_is_reserved_output_lock_name", return_value=False):
            with self.assertRaises(RuntimeError):
                _DV.accept_release(
                    st,
                    release_source=r2,
                    record_bytes=rec2,
                    projection_out=legacy_reserved,
                    allow_same_fs_anchor=True,
                    now=t2,
                    before_apply_hook=lambda: (_ for _ in ()).throw(RuntimeError("pre-upgrade baseline abort")),
                )

        # Now a post-upgrade publisher legitimately creates the 0-byte live lock sidecar at `legacy_reserved`!
        legacy_reserved.write_bytes(b"")
        os.chmod(os.fspath(legacy_reserved), 0o600)
        lock_ino_before = os.lstat(os.fspath(legacy_reserved)).st_ino

        # 1. Without a safe CLI replacement `--projection-out`, refuses cleanly with `reserved_output_migration_required`!
        with self.assertRaises(_DV.DeviceValidateError) as cm_req:
            _DV.reconcile_device_actuation(st, applied="auto", allow_same_fs_anchor=True)
        self.assertEqual(cm_req.exception.code, "reserved_output_migration_required")
        self.assertEqual(os.lstat(os.fspath(legacy_reserved)).st_ino, lock_ino_before)

        # 2. With a safe CLI replacement holding DIVERGENT bytes, STILL refuses (`reconcile_ambiguous`)!
        safe_proj.write_bytes(b'{"divergent": true}')
        with self.assertRaises(_DV.DeviceValidateError) as cm_div:
            _DV.reconcile_device_actuation(st, applied="auto", projection_out=safe_proj, allow_same_fs_anchor=True)
        self.assertEqual(cm_div.exception.code, "reconcile_ambiguous")
        self.assertEqual(os.lstat(os.fspath(legacy_reserved)).st_ino, lock_ino_before)

        # 3. With the authorized safe CLI replacement matching baseline, reconciles cleanly AND preserves live lock inode!
        safe_proj.write_bytes(baseline_bytes)
        aborted = _DV.reconcile_device_actuation(st, applied="auto", projection_out=safe_proj, allow_same_fs_anchor=True)
        self.assertEqual(aborted["status"], "aborted")
        self.assertEqual(os.lstat(os.fspath(legacy_reserved)).st_ino, lock_ino_before)
        self.assertEqual(legacy_reserved.read_bytes(), b"")


if __name__ == "__main__":
    unittest.main()
