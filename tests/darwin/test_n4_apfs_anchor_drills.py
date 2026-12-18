#!/usr/bin/env python3
"""Hermetic pure-stdlib tests (`python3 -I -S -B`) for deploy/darwin/n4_apfs_anchor_drills.py."""

from __future__ import annotations

import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[2]
DRILL_SCRIPT = REPO_ROOT / "deploy" / "darwin" / "n4_apfs_anchor_drills.py"


def _load_drills():
    spec = importlib.util.spec_from_file_location("n4_apfs_anchor_drills", DRILL_SCRIPT)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


N4 = _load_drills()


def _persistent_test_parent() -> Path:
    p = Path.home() / ".cache" / "tendcf-n4-test"
    p.mkdir(parents=True, exist_ok=True)
    os.chmod(p, 0o700)
    return p


class N4VolumePlanTests(unittest.TestCase):
    def test_plan_volume_renders_decimal_sizes_uuid_diff_and_tmutil_v(self) -> None:
        plan = N4.build_volume_plan(
            container="disk3",
            volume_name="TendcfAnchor",
            owner_user="alice",
            quota="256m",
            reserve="16m",
        )
        self.assertEqual(plan["mountpoint"], "/Volumes/TendcfAnchor")
        self.assertEqual(plan["anchor_dir"], "/Volumes/TendcfAnchor/tendcf-anchor")
        self.assertEqual(plan["quota_bytes"], 256_000_000)
        self.assertEqual(plan["reserve_bytes"], 16_000_000)
        joined = "\n".join(plan["bootstrap_commands"])
        self.assertIn("set -euo pipefail", joined)
        self.assertIn("test ! -e /Volumes/TendcfAnchor", joined)
        self.assertIn("BEFORE_PLIST=", joined)
        self.assertIn("AFTER_PLIST=", joined)
        self.assertIn('BEFORE_PLIST="$BEFORE_PLIST" AFTER_PLIST="$AFTER_PLIST" python3 -I -S -c', joined)
        self.assertIn("diskutil apfs addVolume disk3 APFS TendcfAnchor -reserve 16m -quota 256m", joined)
        self.assertIn("tmutil addexclusion -v", joined)
        self.assertNotIn("tmutil addexclusion -p", joined)
        self.assertIn(".metadata_never_index", joined)
        self.assertIn("chmod 0700", joined)
        self.assertNotIn("/tmp/", plan["drill_command"])
        self.assertNotIn("deleteVolume /Volumes/TendcfAnchor", plan["cleanup_note"])

    def test_plan_volume_decimal_boundary_and_rejects_bad_inputs(self) -> None:
        # 1000M == 1G in diskutil decimal SIZES (allowed)
        ok_plan = N4.build_volume_plan(
            container="disk3", volume_name="TendcfAnchor", owner_user="alice", quota="1G", reserve="1000M"
        )
        self.assertEqual(ok_plan["quota_bytes"], 1_000_000_000)
        self.assertEqual(ok_plan["reserve_bytes"], 1_000_000_000)

        for kw in (
            {"container": "disk3; rm -rf /", "volume_name": "TendcfAnchor", "owner_user": "alice"},
            {"container": "disk3\n", "volume_name": "TendcfAnchor", "owner_user": "alice"},
            {"container": "disk3", "volume_name": "../bad", "owner_user": "alice"},
            {"container": "disk3", "volume_name": "TendcfAnchor\n", "owner_user": "alice"},
            {"container": "disk3", "volume_name": "TendcfAnchor", "owner_user": "bad user"},
            {"container": "disk3", "volume_name": "TendcfAnchor", "owner_user": "alice\n"},
            {"container": "disk3", "volume_name": "TendcfAnchor", "owner_user": "alice", "quota": "bad"},
            {"container": "disk3", "volume_name": "TendcfAnchor", "owner_user": "alice", "reserve": "bad"},
            {"container": "disk3", "volume_name": "TendcfAnchor", "owner_user": "alice", "quota": "64m", "reserve": "128m"},
            {"container": "disk3", "volume_name": "TendcfAnchor", "owner_user": "alice", "quota": "1G", "reserve": "1001M"},
        ):
            with self.assertRaises(ValueError, msg=str(kw)):
                N4.build_volume_plan(**kw)

    def test_select_new_apfs_volume_rejects_mismatched_device_and_ambiguous_diff(self) -> None:
        before = {"Containers": [{"ContainerReference": "disk3", "Volumes": [{"APFSVolumeUUID": "OLD-UUID"}]}]}
        after = {
            "Containers": [
                {
                    "ContainerReference": "disk3",
                    "Volumes": [{"APFSVolumeUUID": "OLD-UUID"}, {"APFSVolumeUUID": "NEW-UUID"}],
                }
            ]
        }
        good_info = {
            "NEW-UUID": {
                "APFSContainerReference": "disk3",
                "Internal": True,
                "FilesystemType": "apfs",
                "VolumeName": "TendcfAnchor",
                "MountPoint": "/Volumes/TendcfAnchor",
            }
        }
        uid, mnt = N4.select_new_apfs_volume(
            before, after, expected_container="disk3", expected_name="TendcfAnchor", expected_mount="/Volumes/TendcfAnchor", info_by_uuid=good_info
        )
        self.assertEqual((uid, mnt), ("NEW-UUID", "/Volumes/TendcfAnchor"))

        # No new volume (occupied mount path by another existing volume)
        with self.assertRaises(RuntimeError):
            N4.select_new_apfs_volume(
                before, before, expected_container="disk3", expected_name="TendcfAnchor", expected_mount="/Volumes/TendcfAnchor", info_by_uuid=good_info
            )
        # Wrong container / external disk / wrong mount
        for patch in (
            {"APFSContainerReference": "disk4"},
            {"Internal": False},
            {"VolumeName": "OtherVol"},
            {"MountPoint": "/Volumes/OtherVol"},
        ):
            bad_info = {"NEW-UUID": {**good_info["NEW-UUID"], **patch}}
            with self.assertRaises(RuntimeError, msg=str(patch)):
                N4.select_new_apfs_volume(
                    before, after, expected_container="disk3", expected_name="TendcfAnchor", expected_mount="/Volumes/TendcfAnchor", info_by_uuid=bad_info
                )

    def test_cli_plan_volume_json_under_isolated_python(self) -> None:
        res = subprocess.run(
            [
                sys.executable,
                "-I",
                "-S",
                "-B",
                os.fspath(DRILL_SCRIPT),
                "plan-volume",
                "--container",
                "disk3",
                "--name",
                "TendcfAnchor",
                "--owner-user",
                "alice",
                "--json",
            ],
            capture_output=True,
            text=True,
            check=True,
        )
        doc = json.loads(res.stdout)
        self.assertEqual(doc["container"], "disk3")
        self.assertEqual(doc["volume_name"], "TendcfAnchor")


class N4SecurityAndHygieneTests(unittest.TestCase):
    def test_refuses_uid_zero_on_both_runtime_commands(self) -> None:
        with mock.patch.object(os, "geteuid", return_value=0):
            with self.assertRaises(RuntimeError) as cm1:
                N4.run_n4_drills(anchor_dir=Path("/nonexistent"))
            self.assertIn("unprivileged", str(cm1.exception))
            with self.assertRaises(RuntimeError) as cm2:
                N4.verify_post_reboot(Path("/nonexistent"))
            self.assertIn("unprivileged", str(cm2.exception))

    def test_refuses_symlinks_group_writable_parents_case_ephemeral_and_symlinked_local(self) -> None:
        with tempfile.TemporaryDirectory(prefix="tendcf-n4-paths-", dir=_persistent_test_parent()) as td:
            root = Path(td)
            os.chmod(root, 0o700)
            real_dir = root / "real"
            real_dir.mkdir(mode=0o700)
            link_dir = root / "link_dir"
            link_dir.symlink_to(real_dir)
            gw_dir = root / "group_writable"
            gw_dir.mkdir(mode=0o770)
            os.chmod(gw_dir, 0o770)
            gw_child = gw_dir / "child"
            gw_child.mkdir(mode=0o700)

            existing = real_dir / "existing.json"
            existing.write_bytes(b"{}")
            os.chmod(existing, 0o600)
            link_manifest = real_dir / "link.json"
            link_manifest.symlink_to(existing)

            # Symlink --anchor-dir, --state-parent, --keep-for-reboot parent, --manifest
            for fn in (
                lambda: N4.run_n4_drills(anchor_dir=link_dir, state_parent=real_dir, allow_same_fs_for_hermetic_test=True),
                lambda: N4.run_n4_drills(anchor_dir=real_dir, state_parent=link_dir, allow_same_fs_for_hermetic_test=True),
                lambda: N4.run_n4_drills(anchor_dir=real_dir, state_parent=real_dir, keep_for_reboot=link_dir / "new.json", allow_same_fs_for_hermetic_test=True),
                lambda: N4.verify_post_reboot(link_manifest),
            ):
                with self.assertRaises(RuntimeError) as cm:
                    fn()
                self.assertIn("symlink", str(cm.exception))

            # Group-writable ancestor refused
            with self.assertRaises(RuntimeError) as cm_gw:
                N4.run_n4_drills(anchor_dir=gw_child, state_parent=real_dir, allow_same_fs_for_hermetic_test=True)
            self.assertIn("group/world-writable", str(cm_gw.exception))

            # Existing file for --keep-for-reboot refused without overwriting
            with self.assertRaises(RuntimeError) as cm_ex:
                N4.run_n4_drills(
                    anchor_dir=real_dir, state_parent=real_dir, keep_for_reboot=existing, allow_same_fs_for_hermetic_test=True
                )
            self.assertIn("already exists", str(cm_ex.exception))
            self.assertEqual(existing.read_bytes(), b"{}")

            # Case-variant ephemeral path refused (/PRIVATE/TMP/...)
            with self.assertRaises(RuntimeError) as cm_eph:
                N4._check_not_ephemeral_manifest_path(Path("/PRIVATE/TMP/tendcf-n4-bad.json"))
            self.assertIn("ephemeral", str(cm_eph.exception))

            # Symlinked ~/.local refused BEFORE creating ~/.local/state!
            fake_home = root / "fake_home"
            fake_home.mkdir(mode=0o700)
            fake_target = root / "fake_target"
            fake_target.mkdir(mode=0o700)
            (fake_home / ".local").symlink_to(fake_target)
            fake_pw = mock.Mock(pw_dir=os.fspath(fake_home))
            with mock.patch.object(N4.pwd, "getpwuid", return_value=fake_pw):
                with self.assertRaises(RuntimeError) as cm_sl:
                    N4._ensure_safe_default_state_parent()
                self.assertIn("symlink", str(cm_sl.exception))
            self.assertFalse((fake_target / "state").exists())

    def test_darwin_volume_hygiene_fails_closed_on_missing_tool_nonzero_ambiguous_and_bad_marker(self) -> None:
        with tempfile.TemporaryDirectory(prefix="tendcf-n4-hyg-", dir=_persistent_test_parent()) as td:
            mnt = Path(td)
            anchor = mnt / "anchor"
            anchor.mkdir(mode=0o700)
            with mock.patch.object(N4.platform, "system", return_value="Darwin"), mock.patch.object(
                N4, "_resolve_darwin_backing", return_value=("/dev/disk3s8", mnt)
            ):
                with mock.patch.object(N4.shutil, "which", return_value=None):
                    with self.assertRaises(RuntimeError) as cm:
                        N4._check_darwin_volume_hygiene(anchor, require_pass=True)
                    self.assertIn("tmutil binary not found", str(cm.exception))

                fake_nz = subprocess.CompletedProcess(["tmutil"], 1, stdout="", stderr=f"[Excluded] {mnt}\n")
                with mock.patch.object(N4.shutil, "which", return_value="/usr/bin/tmutil"), mock.patch.object(
                    N4.subprocess, "run", return_value=fake_nz
                ):
                    with self.assertRaises(RuntimeError):
                        N4._check_darwin_volume_hygiene(anchor, require_pass=True)

                fake_ambig = subprocess.CompletedProcess(["tmutil"], 0, stdout="[Excluded] /Volumes/Other\n", stderr="")
                with mock.patch.object(N4.shutil, "which", return_value="/usr/bin/tmutil"), mock.patch.object(
                    N4.subprocess, "run", return_value=fake_ambig
                ):
                    with self.assertRaises(RuntimeError):
                        N4._check_darwin_volume_hygiene(anchor, require_pass=True)

                fake_ok = subprocess.CompletedProcess(["tmutil"], 0, stdout=f"[Excluded]    {mnt}\n", stderr="")
                with mock.patch.object(N4.shutil, "which", return_value="/usr/bin/tmutil"), mock.patch.object(
                    N4.subprocess, "run", return_value=fake_ok
                ):
                    with self.assertRaises(RuntimeError):
                        N4._check_darwin_volume_hygiene(anchor, require_pass=True)

                    target = mnt / "real-target"
                    target.write_bytes(b"")
                    (mnt / ".metadata_never_index").symlink_to(target)
                    with self.assertRaises(RuntimeError):
                        N4._check_darwin_volume_hygiene(anchor, require_pass=True)

                    (mnt / ".metadata_never_index").unlink()
                    (mnt / ".metadata_never_index").write_bytes(b"")
                    res = N4._check_darwin_volume_hygiene(anchor, require_pass=True)
                    self.assertTrue(res["tmutil_excluded"])
                    self.assertTrue(res["metadata_never_index_regular"])

    def test_inspect_darwin_apfs_volume_resolves_firmlink_and_apfs_data_role(self) -> None:
        import plistlib

        df_out = "Filesystem 512-blocks Used Available Capacity Mounted on\n/dev/disk3s5 100 50 50 50% /System/Volumes/Data\n"
        info_plist = plistlib.dumps(
            {
                "APFSContainerReference": "disk3",
                "DeviceIdentifier": "disk3s5",
                "FilesystemType": "apfs",
                "Internal": True,
                "MountPoint": "/System/Volumes/Data",
                "VolumeUUID": "00000000-0000-0000-0000-000000000001",
            }
        )
        apfs_list_plist = plistlib.dumps(
            {
                "Containers": [
                    {
                        "ContainerReference": "disk3",
                        "Volumes": [
                            {"APFSVolumeUUID": "00000000-0000-0000-0000-000000000001", "Roles": ["Data"]},
                        ],
                    }
                ]
            }
        )

        def _fake_run(argv, **kw):
            if argv[0].endswith("df"):
                return subprocess.CompletedProcess(argv, 0, stdout=df_out, stderr="")
            if argv[1] == "info":
                return subprocess.CompletedProcess(argv, 0, stdout=info_plist, stderr=b"")
            if argv[1] == "apfs":
                return subprocess.CompletedProcess(argv, 0, stdout=apfs_list_plist, stderr=b"")
            raise AssertionError(f"unexpected argv: {argv}")

        with mock.patch.object(N4.platform, "system", return_value="Darwin"), mock.patch.object(
            N4.shutil, "which", side_effect=lambda name: f"/bin/{name}"
        ), mock.patch.object(N4.os.path, "isfile", return_value=True), mock.patch.object(
            N4.subprocess, "run", side_effect=_fake_run
        ):
            res = N4._inspect_darwin_apfs_volume(Path("/Users/alice/.local/state"))
            self.assertTrue(res["is_apfs"])
            self.assertTrue(res["is_internal"])
            self.assertTrue(res["is_data_role"])
            self.assertEqual(len(res["identity_sha256"]), 64)


class N4DrillExecutionTests(unittest.TestCase):
    def test_same_filesystem_refused_in_production_mode(self) -> None:
        with tempfile.TemporaryDirectory(prefix="tendcf-n4-samefs-", dir=_persistent_test_parent()) as td:
            root = Path(td)
            os.chmod(root, 0o700)
            state_parent = root / "state-parent"
            anchor_dir = root / "anchor-dir"
            state_parent.mkdir(mode=0o700)
            anchor_dir.mkdir(mode=0o700)
            with self.assertRaises(RuntimeError) as cm:
                N4.run_n4_drills(anchor_dir=anchor_dir, state_parent=state_parent)
            self.assertIn("shares filesystem", str(cm.exception))

    def test_hermetic_confinement_extra_goal_entry_zero_calls_and_incomplete_apply(self) -> None:
        with tempfile.TemporaryDirectory(prefix="tendcf-n4-hermetic-", dir=_persistent_test_parent()) as td:
            root = Path(td)
            os.chmod(root, 0o700)
            state_parent = root / "state-parent"
            anchor_dir = root / "anchor-dir"
            manifest = root / "reboot-manifest.json"
            sentinel = root / "untouched-sentinel-dir"
            sentinel.mkdir(mode=0o700)
            (sentinel / "precious.txt").write_bytes(b"do-not-delete")
            state_parent.mkdir(mode=0o700)
            anchor_dir.mkdir(mode=0o700)

            rep = N4.run_n4_drills(
                anchor_dir=anchor_dir,
                state_parent=state_parent,
                keep_for_reboot=manifest,
                allow_same_fs_for_hermetic_test=True,
            )
            self.assertEqual(rep["status"], "pass")
            self.assertFalse(rep["valid_n4_evidence"])
            self.assertEqual(rep["checks"][4]["nonce_replay_code"], "unknown_or_consumed_nonce")
            self.assertEqual(rep["checks"][4]["seq_replay_code"], "stale_approval_seq")

            _s, _t, _a, dv = N4._load_validator_stack()

            # 1. Float schema_version 2.0 and bad hex digest refused before any doctor/apply
            raw_m = json.loads(manifest.read_text(encoding="utf-8"))
            for bad_patch in ({"schema_version": 2.0}, {"witness_sha256": "not-a-hex-digest"}):
                bm = root / f"bad-{list(bad_patch)[0]}.json"
                bm.write_bytes(json.dumps({**raw_m, **bad_patch}).encode("utf-8"))
                os.chmod(bm, 0o600)
                with mock.patch.object(dv, "doctor_device_state", side_effect=AssertionError("doctor called")), mock.patch.object(
                    dv, "apply_v11_user_state", side_effect=AssertionError("apply called")
                ):
                    with self.assertRaises(RuntimeError):
                        N4.verify_post_reboot(bm, cleanup=True)

            # 2. Tampered manifest pointing at sentinel -> refused BEFORE doctor or apply, sentinel untouched
            tampered_m = root / "tampered-sentinel.json"
            tampered_m.write_bytes(json.dumps({**raw_m, "work_anchor_sub": os.fspath(sentinel)}).encode("utf-8"))
            os.chmod(tampered_m, 0o600)
            with mock.patch.object(dv, "doctor_device_state", side_effect=AssertionError("doctor called")), mock.patch.object(
                dv, "apply_v11_user_state", side_effect=AssertionError("apply called")
            ):
                with self.assertRaises(RuntimeError) as cm_t:
                    N4.verify_post_reboot(tampered_m, cleanup=True)
                self.assertIn("marker", str(cm_t.exception))
            self.assertEqual((sentinel / "precious.txt").read_bytes(), b"do-not-delete")

            # 3. Extra symlink entry added to committed current/goal.json -> refused BEFORE doctor or apply!
            cur_goal_p = Path(raw_m["work_state_root"]) / "state" / "current" / "goal.json"
            orig_goal_bytes = cur_goal_p.read_bytes()
            mut_goal = json.loads(orig_goal_bytes)
            mut_goal["domains"]["dotfiles"]["entries"]["symlink"] = {
                "/tmp/evil-link": {"state": "present", "target": "/etc/passwd", "bundle": "dotfiles", "owner": "x", "group": "x", "conflict_policy": "refuse"}
            }
            cur_goal_p.write_bytes(json.dumps(mut_goal).encode("utf-8"))
            try:
                with mock.patch.object(dv, "doctor_device_state", side_effect=AssertionError("doctor called")), mock.patch.object(
                    dv, "apply_v11_user_state", side_effect=AssertionError("apply called")
                ):
                    with self.assertRaises(RuntimeError) as cm_g:
                        N4.verify_post_reboot(manifest, cleanup=False)
                    self.assertIn("Release 2 drill goal", str(cm_g.exception))
            finally:
                cur_goal_p.write_bytes(orig_goal_bytes)

            # 3b. Extra managed-links ledger row pointing outside drill -> refused BEFORE doctor or apply!
            ledger_p = Path(raw_m["work_state_root"]) / "state" / "managed-links.tsv"
            orig_ledger_bytes = ledger_p.read_bytes()
            ledger_p.write_bytes(
                orig_ledger_bytes
                + f"/tmp/unrelated-link\tdotfiles\ttree1\t{'a' * 64}\tfoo\t/tmp/store/foo\tuser\n".encode("utf-8")
            )
            try:
                with mock.patch.object(dv, "doctor_device_state", side_effect=AssertionError("doctor called")), mock.patch.object(
                    dv, "apply_v11_user_state", side_effect=AssertionError("apply called")
                ):
                    with self.assertRaises(RuntimeError) as cm_l:
                        N4.verify_post_reboot(manifest, cleanup=False)
                    self.assertIn("managed-links ledger", str(cm_l.exception))
            finally:
                ledger_p.write_bytes(orig_ledger_bytes)

            # 4. Incomplete apply-user MUST fail even when doctor is clean!
            with mock.patch.object(dv, "apply_v11_user_state", return_value={"status": "incomplete"}):
                with self.assertRaises(RuntimeError) as cm_inc:
                    N4.verify_post_reboot(manifest, cleanup=False)
                self.assertIn("incomplete", str(cm_inc.exception))

            # 5. Changed volume identity across reboot refused before doctor/apply!
            fake_apfs_m = root / "apfs-vol-mismatch.json"
            fake_apfs_m.write_bytes(
                json.dumps(
                    {
                        **raw_m,
                        "physical_apfs_verified": True,
                        "state_volume_id_sha256": "a" * 64,
                        "anchor_volume_id_sha256": "b" * 64,
                    }
                ).encode("utf-8")
            )
            os.chmod(fake_apfs_m, 0o600)
            with mock.patch.object(
                N4,
                "_verify_physical_apfs_pair",
                return_value={
                    "platform": N4.platform.system(),
                    "distinct_st_dev": True,
                    "physical_apfs_verified": True,
                    "state_volume_id_sha256": "a" * 64,
                    "anchor_volume_id_sha256": "c" * 64,  # different volume mounted at same path!
                    "volume_hygiene": {},
                },
            ), mock.patch.object(dv, "apply_v11_user_state", side_effect=AssertionError("apply called")):
                with self.assertRaises(RuntimeError) as cm_vol:
                    N4.verify_post_reboot(fake_apfs_m, cleanup=False)
                self.assertIn("anchor volume identity changed", str(cm_vol.exception))

            # 6. Simulated boot-session change + cleanup succeeds cleanly
            with mock.patch.object(N4, "_get_boot_session_id", return_value="simulated-new-boot-uuid"):
                post = N4.verify_post_reboot(manifest, cleanup=True)
            self.assertEqual(post["status"], "pass")
            self.assertTrue(post["reboot_verified"])
            self.assertFalse(post["valid_n4_evidence"])
            self.assertTrue(post["cleaned_up"])
            self.assertFalse(manifest.exists())

    def test_distinct_st_dev_same_session_cleanup_refused_preserving_fixture(self) -> None:
        with tempfile.TemporaryDirectory(prefix="tendcf-n4-prod-", dir=_persistent_test_parent()) as td:
            state_parent = Path(td)
            os.chmod(state_parent, 0o700)
            state_dev = os.stat(state_parent).st_dev
            other_parent: Path | None = None
            for cand in ("/dev/shm", f"/run/user/{os.getuid()}", "/var/tmp", "/tmp"):
                if os.path.isdir(cand) and os.access(cand, os.W_OK | os.X_OK) and os.stat(cand).st_dev != state_dev:
                    other_parent = Path(cand)
                    break
            if other_parent is None:
                self.skipTest("no second writable filesystem available for distinct-st_dev check")
            with tempfile.TemporaryDirectory(prefix="tendcf-n4-otherdev-", dir=other_parent) as td2:
                anchor_dir = Path(td2)
                os.chmod(anchor_dir, 0o700)
                manifest = state_parent / "prod-manifest.json"
                rep = N4.run_n4_drills(
                    anchor_dir=anchor_dir,
                    state_parent=state_parent,
                    keep_for_reboot=manifest,
                    allow_same_fs_for_hermetic_test=False,
                )
                self.assertEqual(rep["status"], "pass")
                self.assertFalse(rep["valid_n4_evidence"])
                self.assertEqual(rep["checks"][2]["code"], "rollback_anchor_same_domain")

                # Premature --cleanup in SAME boot session must refuse and preserve fixture!
                with self.assertRaises(RuntimeError) as cm_prem:
                    N4.verify_post_reboot(manifest, cleanup=True)
                self.assertIn("boot session UUID has not changed", str(cm_prem.exception))
                self.assertTrue(manifest.is_file())

                # After boot-session change, --cleanup succeeds cleanly (still valid_n4_evidence=False on non-Darwin)
                with mock.patch.object(N4, "_get_boot_session_id", return_value="linux-boot:new-session"):
                    post = N4.verify_post_reboot(manifest, cleanup=True)
                self.assertEqual(post["status"], "pass")
                self.assertTrue(post["reboot_verified"])
                self.assertFalse(post["valid_n4_evidence"])
                self.assertFalse(post["partial_physical_n4_evidence"])
                self.assertTrue(post["cleaned_up"])


if __name__ == "__main__":
    unittest.main()
