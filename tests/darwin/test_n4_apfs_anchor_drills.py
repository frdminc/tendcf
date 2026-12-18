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
    def test_plan_volume_renders_exact_admin_commands(self) -> None:
        plan = N4.build_volume_plan(
            container="disk3",
            volume_name="TendcfAnchor",
            owner_user="alice",
            quota="256m",
        )
        self.assertEqual(plan["mountpoint"], "/Volumes/TendcfAnchor")
        self.assertEqual(plan["anchor_dir"], "/Volumes/TendcfAnchor/tendcf-anchor")
        joined = "\n".join(plan["bootstrap_commands"])
        self.assertIn("diskutil apfs addVolume disk3 APFS TendcfAnchor -quota 256m", joined)
        self.assertIn("tmutil addexclusion -p /Volumes/TendcfAnchor", joined)
        self.assertIn(".metadata_never_index", joined)
        self.assertIn("chmod 0700 /Volumes/TendcfAnchor/tendcf-anchor", joined)

    def test_plan_volume_rejects_bad_identifiers(self) -> None:
        with self.assertRaises(ValueError):
            N4.build_volume_plan(container="disk3; rm -rf /", volume_name="TendcfAnchor", owner_user="alice")
        with self.assertRaises(ValueError):
            N4.build_volume_plan(container="disk3", volume_name="../bad", owner_user="alice")
        with self.assertRaises(ValueError):
            N4.build_volume_plan(container="disk3", volume_name="TendcfAnchor", owner_user="bad user")
        with self.assertRaises(ValueError):
            N4.build_volume_plan(container="disk3", volume_name="TendcfAnchor", owner_user="alice", quota="bad")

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

    def test_hermetic_full_drill_suite_and_post_reboot_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory(prefix="tendcf-n4-hermetic-") as td:
            root = Path(td)
            state_parent = root / "state-parent"
            anchor_dir = root / "anchor-dir"
            manifest = root / "reboot-manifest.json"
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
            self.assertEqual(len(rep["checks"]), 5)
            self.assertTrue(manifest.is_file())

            # Post-reboot verification against preserved manifest
            post = N4.verify_post_reboot(manifest, cleanup=True)
            self.assertEqual(post["status"], "pass")
            self.assertTrue(post["cleaned_up"])
            self.assertFalse(manifest.exists())

    def test_distinct_st_dev_production_mode_when_available(self) -> None:
        with tempfile.TemporaryDirectory(prefix="tendcf-n4-prod-") as td:
            state_parent = Path(td)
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
                self.assertTrue(rep["valid_n4_evidence"])
                self.assertEqual(rep["checks"][2]["code"], "rollback_anchor_same_domain")
                post = N4.verify_post_reboot(manifest, cleanup=True)
                self.assertEqual(post["status"], "pass")
                self.assertTrue(post["valid_n4_evidence"])


if __name__ == "__main__":
    unittest.main()
