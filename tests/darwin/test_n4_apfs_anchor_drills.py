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


class N4VolumePlanTests(unittest.TestCase):
    def test_plan_volume_renders_fail_closed_admin_commands_with_tmutil_v(self) -> None:
        plan = N4.build_volume_plan(
            container="disk3",
            volume_name="TendcfAnchor",
            owner_user="alice",
            quota="256m",
            reserve="16m",
        )
        self.assertEqual(plan["mountpoint"], "/Volumes/TendcfAnchor")
        self.assertEqual(plan["anchor_dir"], "/Volumes/TendcfAnchor/tendcf-anchor")
        self.assertEqual(plan["quota_bytes"], 256 * 1024 * 1024)
        self.assertEqual(plan["reserve_bytes"], 16 * 1024 * 1024)
        joined = "\n".join(plan["bootstrap_commands"])
        self.assertIn("set -euo pipefail", joined)
        self.assertIn("test ! -e /Volumes/TendcfAnchor", joined)
        self.assertIn("diskutil apfs addVolume disk3 APFS TendcfAnchor -reserve 16m -quota 256m", joined)
        self.assertIn("tmutil addexclusion -v", joined)
        self.assertNotIn("tmutil addexclusion -p", joined)
        self.assertIn(".metadata_never_index", joined)
        self.assertIn("chmod 0700", joined)
        self.assertNotIn("/tmp/", plan["drill_command"])
        self.assertNotIn("deleteVolume /Volumes/TendcfAnchor", plan["cleanup_note"])

    def test_plan_volume_rejects_bad_identifiers_newlines_and_reserve_over_quota(self) -> None:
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
        ):
            with self.assertRaises(ValueError, msg=str(kw)):
                N4.build_volume_plan(**kw)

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

    def test_refuses_symlinks_and_existing_manifest_across_all_four_path_args(self) -> None:
        with tempfile.TemporaryDirectory(prefix="tendcf-n4-paths-") as td:
            root = Path(td)
            real_dir = root / "real"
            real_dir.mkdir(mode=0o700)
            link_dir = root / "link_dir"
            link_dir.symlink_to(real_dir)
            existing = real_dir / "existing.json"
            existing.write_bytes(b"{}")
            os.chmod(existing, 0o600)
            link_manifest = real_dir / "link.json"
            link_manifest.symlink_to(existing)

            # Symlink --anchor-dir
            with self.assertRaises(RuntimeError) as cm:
                N4.run_n4_drills(anchor_dir=link_dir, state_parent=real_dir, allow_same_fs_for_hermetic_test=True)
            self.assertIn("symlink", str(cm.exception))

            # Symlink --state-parent
            with self.assertRaises(RuntimeError) as cm:
                N4.run_n4_drills(anchor_dir=real_dir, state_parent=link_dir, allow_same_fs_for_hermetic_test=True)
            self.assertIn("symlink", str(cm.exception))

            # Existing file for --keep-for-reboot (must not overwrite!)
            with self.assertRaises(RuntimeError) as cm:
                N4.run_n4_drills(
                    anchor_dir=real_dir,
                    state_parent=real_dir,
                    keep_for_reboot=existing,
                    allow_same_fs_for_hermetic_test=True,
                )
            self.assertIn("already exists", str(cm.exception))
            self.assertEqual(existing.read_bytes(), b"{}")

            # Symlink parent for --keep-for-reboot
            with self.assertRaises(RuntimeError) as cm:
                N4.run_n4_drills(
                    anchor_dir=real_dir,
                    state_parent=real_dir,
                    keep_for_reboot=link_dir / "new.json",
                    allow_same_fs_for_hermetic_test=True,
                )
            self.assertIn("symlink", str(cm.exception))

            # Ephemeral /tmp path refused in production mode
            with self.assertRaises(RuntimeError) as cm:
                N4.run_n4_drills(
                    anchor_dir=real_dir,
                    state_parent=real_dir,
                    keep_for_reboot=Path("/tmp/tendcf-n4-bad-manifest.json"),
                    allow_same_fs_for_hermetic_test=False,
                )
            self.assertIn("ephemeral", str(cm.exception))

            # Symlink --manifest on verify_post_reboot
            with self.assertRaises(RuntimeError) as cm:
                N4.verify_post_reboot(link_manifest)
            self.assertIn("symlink", str(cm.exception))

    def test_darwin_volume_hygiene_fails_closed_on_missing_tool_nonzero_ambiguous_and_bad_marker(self) -> None:
        with tempfile.TemporaryDirectory(prefix="tendcf-n4-hyg-") as td:
            mnt = Path(td)
            anchor = mnt / "anchor"
            anchor.mkdir(mode=0o700)
            with mock.patch.object(N4.platform, "system", return_value="Darwin"), mock.patch.object(
                N4, "_find_mountpoint", return_value=mnt
            ):
                # Absent tmutil
                with mock.patch.object(N4.shutil, "which", return_value=None):
                    with self.assertRaises(RuntimeError) as cm:
                        N4._check_darwin_volume_hygiene(anchor, require_pass=True)
                    self.assertIn("tmutil binary not found", str(cm.exception))

                # Non-zero exit even with [Excluded] in stderr
                fake_nz = subprocess.CompletedProcess(["tmutil"], 1, stdout="", stderr=f"[Excluded] {mnt}\n")
                with mock.patch.object(N4.shutil, "which", return_value="/usr/bin/tmutil"), mock.patch.object(
                    N4.subprocess, "run", return_value=fake_nz
                ):
                    with self.assertRaises(RuntimeError):
                        N4._check_darwin_volume_hygiene(anchor, require_pass=True)

                # Ambiguous / wrong-path stdout
                fake_ambig = subprocess.CompletedProcess(["tmutil"], 0, stdout="[Excluded] /Volumes/Other\n", stderr="")
                with mock.patch.object(N4.shutil, "which", return_value="/usr/bin/tmutil"), mock.patch.object(
                    N4.subprocess, "run", return_value=fake_ambig
                ):
                    with self.assertRaises(RuntimeError):
                        N4._check_darwin_volume_hygiene(anchor, require_pass=True)

                # Valid tmutil stdout, missing .metadata_never_index
                fake_ok = subprocess.CompletedProcess(["tmutil"], 0, stdout=f"[Excluded]    {mnt}\n", stderr="")
                with mock.patch.object(N4.shutil, "which", return_value="/usr/bin/tmutil"), mock.patch.object(
                    N4.subprocess, "run", return_value=fake_ok
                ):
                    with self.assertRaises(RuntimeError) as cm:
                        N4._check_darwin_volume_hygiene(anchor, require_pass=True)
                    self.assertIn(".metadata_never_index", str(cm.exception))

                    # Symlink .metadata_never_index must also fail closed!
                    target = mnt / "real-target"
                    target.write_bytes(b"")
                    (mnt / ".metadata_never_index").symlink_to(target)
                    with self.assertRaises(RuntimeError):
                        N4._check_darwin_volume_hygiene(anchor, require_pass=True)

                    # Regular file .metadata_never_index passes
                    (mnt / ".metadata_never_index").unlink()
                    (mnt / ".metadata_never_index").write_bytes(b"")
                    res = N4._check_darwin_volume_hygiene(anchor, require_pass=True)
                    self.assertTrue(res["tmutil_excluded"])
                    self.assertTrue(res["metadata_never_index_regular"])


class N4DrillExecutionTests(unittest.TestCase):
    def test_same_filesystem_refused_in_production_mode(self) -> None:
        with tempfile.TemporaryDirectory(prefix="tendcf-n4-samefs-") as td:
            root = Path(td)
            state_parent = root / "state-parent"
            anchor_dir = root / "anchor-dir"
            state_parent.mkdir(mode=0o700)
            anchor_dir.mkdir(mode=0o700)
            with self.assertRaises(RuntimeError) as cm:
                N4.run_n4_drills(anchor_dir=anchor_dir, state_parent=state_parent)
            self.assertIn("shares filesystem", str(cm.exception))

    def test_hermetic_full_drill_suite_post_reboot_sentinel_isolation_and_incomplete_apply(self) -> None:
        with tempfile.TemporaryDirectory(prefix="tendcf-n4-hermetic-") as td:
            root = Path(td)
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
            self.assertFalse(rep["physical_apfs_verified"])
            self.assertEqual(len(rep["checks"]), 5)
            self.assertEqual(rep["checks"][4]["nonce_replay_code"], "unknown_or_consumed_nonce")
            self.assertEqual(rep["checks"][4]["seq_replay_code"], "stale_approval_seq")
            self.assertTrue(manifest.is_file())

            # Tampered manifest pointing at an unrelated sentinel directory MUST fail closed
            # BEFORE any apply or rmtree, leaving sentinel completely untouched!
            tampered = json.loads(manifest.read_text(encoding="utf-8"))
            tampered["work_anchor_sub"] = os.fspath(sentinel)
            bad_manifest = root / "tampered-manifest.json"
            bad_manifest.write_bytes(json.dumps(tampered).encode("utf-8"))
            os.chmod(bad_manifest, 0o600)
            with self.assertRaises(RuntimeError) as cm_tamper:
                N4.verify_post_reboot(bad_manifest, cleanup=True)
            self.assertIn("marker", str(cm_tamper.exception))
            self.assertEqual((sentinel / "precious.txt").read_bytes(), b"do-not-delete")

            # Incomplete apply-user MUST fail even when doctor is clean!
            _s, _t, _a, dv = N4._load_validator_stack()
            with mock.patch.object(dv, "apply_v11_user_state", return_value={"status": "incomplete"}):
                with self.assertRaises(RuntimeError) as cm_inc:
                    N4.verify_post_reboot(manifest, cleanup=False)
                self.assertIn("incomplete", str(cm_inc.exception))

            # Same-boot verification must report reboot_verified=False and valid_n4_evidence=False
            post_same = N4.verify_post_reboot(manifest, cleanup=False)
            self.assertEqual(post_same["status"], "pass")
            self.assertFalse(post_same["reboot_verified"])
            self.assertFalse(post_same["partial_physical_n4_evidence"])
            self.assertFalse(post_same["valid_n4_evidence"])

            # Simulated boot-id change still keeps valid_n4_evidence=False (hermetic/non-APFS) and cleans up safely
            with mock.patch.object(N4, "_get_boot_id", return_value="simulated-new-boot"):
                post = N4.verify_post_reboot(manifest, cleanup=True)
            self.assertEqual(post["status"], "pass")
            self.assertTrue(post["reboot_verified"])
            self.assertFalse(post["partial_physical_n4_evidence"])
            self.assertFalse(post["valid_n4_evidence"])
            self.assertTrue(post["cleaned_up"])
            self.assertFalse(manifest.exists())
            self.assertEqual((sentinel / "precious.txt").read_bytes(), b"do-not-delete")

    def test_distinct_st_dev_production_mode_on_non_darwin_never_claims_valid_n4_evidence(self) -> None:
        # Use a persistent directory under $HOME/.cache (outside /tmp) so --keep-for-reboot exercises production path guard
        base_parent = Path.home() / ".cache" / "tendcf-n4-test"
        base_parent.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(prefix="tendcf-n4-prod-", dir=base_parent) as td:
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
                self.assertFalse(rep["physical_apfs_verified"])
                self.assertEqual(rep["checks"][2]["code"], "rollback_anchor_same_domain")
                post = N4.verify_post_reboot(manifest, cleanup=True)
                self.assertEqual(post["status"], "pass")
                self.assertFalse(post["valid_n4_evidence"])
                self.assertFalse(post["partial_physical_n4_evidence"])
                self.assertTrue(post["cleaned_up"])


if __name__ == "__main__":
    unittest.main()
