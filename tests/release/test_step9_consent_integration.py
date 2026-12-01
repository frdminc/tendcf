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
    if include_supervision:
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
            _DV.verify_and_apply_release(st, release_source=r1, projection_out=proj_out, now=NOW)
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
            allow_same_fs_anchor=True,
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
        _DV.verify_and_apply_release(st, release_source=r1, projection_out=proj_out, now=NOW)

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
            _DV.verify_and_apply_release(st, release_source=r2, projection_out=proj_out, now=t3)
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
                allow_same_fs_anchor=True,
            )
        self.assertEqual(cm_rn.exception.code, "approval_store_lost")

        # Explicit owner recovery restores store with all standing grants voided!
        rn = _DV.issue_recovery_nonce_for_device(st, now=t3)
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
        _DV.verify_and_apply_release(st_op, release_source=r_op1, projection_out=proj_out, now=NOW)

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

        # M3: hold-complete BEFORE display confirmation fails!
        _, err_unconf = run_cli(
            "hold-complete", "--state-dir", str(st), "--release-dir", str(r2), "--projection-out", str(proj_out),
            "--now", t3_s, "--now-mono", "100.0", "--boot-epoch", "boot-1",
            expect_ok=False,
        )
        self.assertEqual(err_unconf["code"], "hold_display_unconfirmed")

        # Confirm display in boot-1 at mono=100.0.
        _, conf1 = run_cli(
            "hold-confirm", "--state-dir", str(st), "--release-dir", str(r2),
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


if __name__ == "__main__":
    unittest.main()
