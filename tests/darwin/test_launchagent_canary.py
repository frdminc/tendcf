#!/usr/bin/env python3
"""Hermetic pure-stdlib tests (`python3 -I -S -B -W error`) for deploy/darwin/state1-vm/launchagent_canary.py."""

from __future__ import annotations

import importlib.util
import io
import json
import os
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[2]
CANARY_PY = REPO_ROOT / "deploy" / "darwin" / "state1-vm" / "launchagent_canary.py"
ULA_PY = REPO_ROOT / "deploy" / "darwin" / "user_launchagent.py"
VAL_PY = REPO_ROOT / "tools" / "tendcf_validate.py"


def _load(name: str, path: Path):
    existing = sys.modules.get(name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


LC = _load("_test_launchagent_canary", CANARY_PY)
ULA = _load("_test_ula_for_canary", ULA_PY)
DV = _load("_test_dv_for_canary", VAL_PY)
VC = DV._get_v11_contract()


class TestLaunchAgentCanaryPackAndRecords(unittest.TestCase):
    def test_validator_tool_files_match_reviewed_sibling_manifest(self) -> None:
        self.assertEqual(set(LC.VALIDATOR_TOOL_FILES), set(ULA.REVIEWED_SIBLING_MANIFEST.keys()))

    def test_pack_builds_valid_releases_allowlist_and_host_signed_approval_roundtrip(self) -> None:
        if os.geteuid() == 0:
            self.skipTest("PilotAllowlist roundtrip requires a non-root effective user")
        with tempfile.TemporaryDirectory(prefix="tendcf-la-pack-") as td:
            root = Path(td)
            os.chmod(root, 0o700)
            fake_home = root / "home"
            fake_home.mkdir(mode=0o700)
            state_dir = root / "state"
            anchor_dir = root / "anchor"
            anchor_dir.mkdir(mode=0o700)
            anchor_file = anchor_dir / "rollback-anchor.json"

            import grp
            import pwd

            u = pwd.getpwuid(os.geteuid()).pw_name
            g = grp.getgrgid(os.getegid()).gr_name
            pack = LC.build_launchagent_canary_pack(guest_user=u, guest_group=g, guest_home=os.fspath(fake_home))

            # Pilot allowlist parses cleanly through real v11_contract.PilotAllowlist
            pa = VC.PilotAllowlist.from_doc(json.loads(pack.pilot_allowlist_bytes.decode("utf-8")))
            self.assertEqual(pa.host_id, LC.CANARY_HOST_ID)
            self.assertEqual(pa.owner_user, u)

            rel1_dir = root / "rel1"
            rel2_dir = root / "rel2"
            for rdir, raw_tar in ((rel1_dir, pack.rel1_tar_bytes), (rel2_dir, pack.rel2_tar_bytes)):
                rdir.mkdir(mode=0o700)
                with tarfile.open(fileobj=io.BytesIO(raw_tar), mode="r:") as tf:
                    tf.extractall(rdir, filter="data")

            with mock.patch.dict(os.environ), mock.patch.object(
                DV, "DEFAULT_ANCHOR_LOCATOR_FILE", Path("/nonexistent-la-test/rollback-anchor.path")
            ):
                for k in ("TENDCF_ROLLBACK_ANCHOR", "TENDCF_ANCHOR_LOCATOR_FILE", "TENDCF_ALLOW_SIMULATED_ANCHOR"):
                    os.environ.pop(k, None)
                DV.init_device_state(
                    state_dir,
                    bootstrap_root_bytes=pack.root_v1_bytes,
                    host_id=pack.host_id,
                    host_key=pack.host_key,
                    max_schema_version=11,
                    expected_supervisor="launchd",
                    bootstrap_owner_keys=(pack.owner_key,),
                    rollback_anchor_path=anchor_file,
                    disallow_standing_grants=True,
                    require_briefing_sha256=True,
                    require_complete_display=True,
                )
                prop1 = DV.propose_release(
                    state_dir,
                    release_source=rel1_dir,
                    confirmed_domains=("device-trust", LC.CANARY_DOMAIN),
                    allow_same_fs_anchor=True,
                )
                rec1 = LC.sign_baseline_approval_on_host(pack, prop1, seq=1)
                DV.accept_release(
                    state_dir,
                    release_source=rel1_dir,
                    record_bytes=rec1,
                    confirmed_domains=("device-trust", LC.CANARY_DOMAIN),
                    allow_same_fs_anchor=True,
                )
                app1 = DV.apply_v11_user_state(state_dir, allow_same_fs_anchor=True)
                self.assertEqual(app1["status"], "applied")
                dest = fake_home / LC.CANARY_REL_FILE
                self.assertEqual(dest.read_bytes(), LC.REL1_BYTES)

                # Release 2 read-only preview requires owner consent with zero persistence
                prev2 = DV.preview_release(state_dir, release_source=rel2_dir, allow_same_fs_anchor=True)
                self.assertEqual(prev2["status"], "previewed")
                self.assertTrue(prev2["requires_consent"])
                self.assertIsNone(prev2["nonce"])
                self.assertFalse(prev2["persisted"])
                self.assertTrue(prev2["preview_only"])

    def test_record_matchers_accept_scheduled_launchd_and_reject_manual_or_tampered_rows(self) -> None:
        base = {
            "label": LC.CANARY_LABEL,
            "trigger": "scheduled",
            "xpc_service_name_matches": True,
            "ppid_is_launchd": True,
            "pins_verified": True,
            "boot_epoch": "boot-1",
            "nonce_issued": False,
            "touch_id_prompted": False,
            "consent_method": "none",
        }
        pre_ok = {**base, "event": "no_committed_generation", "committed_generation_present": False, "actuated": False}
        self.assertIsNotNone(LC.find_pre_consent_scheduled_record([pre_ok], expected_boot_epoch="boot-1"))
        self.assertIsNone(LC.find_pre_consent_scheduled_record([{**pre_ok, "trigger": "manual"}], strict=False))
        self.assertIsNone(LC.find_pre_consent_scheduled_record([{**pre_ok, "ppid_is_launchd": False}], strict=False))
        self.assertIsNone(LC.find_pre_consent_scheduled_record([{**pre_ok, "actuated": True}], strict=False))
        # Strict mode rejects contradictory / failed-then-good rows and boot_epoch mismatches!
        with self.assertRaises(LC.LaunchAgentCanaryError):
            LC.find_pre_consent_scheduled_record([{**pre_ok, "actuated": True}, pre_ok], strict=True)
        with self.assertRaises(LC.LaunchAgentCanaryError):
            LC.find_pre_consent_scheduled_record([pre_ok], expected_boot_epoch="boot-other", strict=True)

        post_ok = {
            **base,
            "boot_epoch": "boot-2",
            "event": "apply_user",
            "mode": "apply-user",
            "status": "applied",
            "generation_id": "gen-0001",
            "actuated": True,
            "exit_code": 0,
            "committed_generation_present": True,
        }
        self.assertIsNotNone(
            LC.find_post_reboot_reconverge_record(
                [post_ok], pre_boot_epoch="boot-1", expected_boot_epoch="boot-2", expected_generation="gen-0001"
            )
        )
        self.assertIsNone(LC.find_post_reboot_reconverge_record([post_ok], pre_boot_epoch="boot-2", strict=False))
        post_ok_int = {**post_ok, "boot_epoch": 1797607607}
        self.assertIsNotNone(
            LC.find_post_reboot_reconverge_record(
                [post_ok_int], pre_boot_epoch=1797607581, expected_boot_epoch=1797607607, expected_generation="gen-0001"
            )
        )
        self.assertIsNone(LC.find_post_reboot_reconverge_record([post_ok_int], pre_boot_epoch=1797607607, strict=False))
        self.assertIsNone(LC.find_post_reboot_reconverge_record([{**post_ok, "boot_epoch": True}], pre_boot_epoch=1797607581, strict=False))
        self.assertIsNone(LC.find_post_reboot_reconverge_record([{**post_ok, "trigger": "manual"}], pre_boot_epoch="boot-1", strict=False))
        self.assertIsNone(LC.find_post_reboot_reconverge_record([{**post_ok, "xpc_service_name_matches": False}], pre_boot_epoch="boot-1", strict=False))
        self.assertIsNone(LC.find_post_reboot_reconverge_record([{**post_ok, "pins_verified": False}], pre_boot_epoch="boot-1", strict=False))
        self.assertIsNone(LC.find_post_reboot_reconverge_record([{**post_ok, "exit_code": 1}], pre_boot_epoch="boot-1", strict=False))
        # Strict mode rejects stale pre-reboot row, wrong generation, wrong boot_epoch, and failed-then-good!
        with self.assertRaises(LC.LaunchAgentCanaryError):
            LC.find_post_reboot_reconverge_record(
                [{**post_ok, "generation_id": "gen-stale"}], pre_boot_epoch="boot-1", expected_generation="gen-0001", strict=True
            )
        with self.assertRaises(LC.LaunchAgentCanaryError):
            LC.find_post_reboot_reconverge_record(
                [{**post_ok, "exit_code": 1}, post_ok], pre_boot_epoch="boot-1", expected_generation="gen-0001", strict=True
            )
        with self.assertRaises(LC.LaunchAgentCanaryError):
            LC.find_post_reboot_reconverge_record(
                [post_ok], pre_boot_epoch="boot-1", expected_boot_epoch="boot-3", strict=True
            )

        halt_ok = {
            **base,
            "boot_epoch": "boot-2",
            "event": "preview_halt_needs_owner",
            "mode": "preview",
            "halt_status": "needs-owner",
            "state_unchanged_verified": True,
            "exit_code": 0,
        }
        self.assertIsNotNone(LC.find_absent_owner_halt_record([post_ok, halt_ok], expected_boot_epoch="boot-2", expected_generation="gen-0001"))
        self.assertIsNone(LC.find_absent_owner_halt_record([{**halt_ok, "nonce_issued": True}], strict=False))
        self.assertIsNone(LC.find_absent_owner_halt_record([{**halt_ok, "state_unchanged_verified": False}], strict=False))
        self.assertIsNone(LC.find_absent_owner_halt_record([{**halt_ok, "touch_id_prompted": True}], strict=False))
        self.assertIsNone(LC.find_absent_owner_halt_record([{**halt_ok, "trigger": "manual"}], strict=False))
        # Strict mode rejects failed-then-good (earlier contract violation masked by later good tick) and stale boot_epoch!
        with self.assertRaises(LC.LaunchAgentCanaryError):
            LC.find_absent_owner_halt_record([{**halt_ok, "nonce_issued": True}, halt_ok], expected_boot_epoch="boot-2", strict=True)
        with self.assertRaises(LC.LaunchAgentCanaryError):
            LC.find_absent_owner_halt_record([halt_ok], expected_boot_epoch="boot-1", strict=True)

    def test_parse_sysctl_boottime(self) -> None:
        self.assertEqual(
            LC.parse_sysctl_boottime("{ sec = 1797607581, usec = 123456 } Fri Dec 18 15:26:21 2026\n"),
            1797607581,
        )
        for bad in ("", "sec = 0", "no-sec-here"):
            with self.assertRaises(LC.LaunchAgentCanaryError):
                LC.parse_sysctl_boottime(bad)


if __name__ == "__main__":
    unittest.main()
