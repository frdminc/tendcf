"""Pure-stdlib unit tests (`python3 -I -S -W error`) for Schema v11 projection in tools/projector.py (issue #156)."""

from __future__ import annotations

import importlib.util
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any

REPO = Path(__file__).resolve().parents[2]


def _load(name: str, path: Path) -> Any:
    existing = sys.modules.get(name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


PROJ = _load("_tendcf_v11_test_projector", REPO / "tools" / "projector.py")


def _load_canonical_v11_goal() -> dict[str, Any]:
    return json.loads((REPO / "examples" / "v11" / "goal-file.json").read_text(encoding="utf-8"))


class TestV11Projector(unittest.TestCase):
    def _stage_maps_for_goal(self, goal: dict[str, Any]) -> tuple[dict[str, str], dict[str, str]]:
        blobs: dict[str, str] = {}
        trees: dict[str, str] = {}
        for dom_name, dom in goal["domains"].items():
            if dom_name == "device-trust":
                continue
            entries = dom.get("entries") or {}
            for fbody in (entries.get("file") or {}).values():
                if fbody.get("state") == "present":
                    bsha = fbody["content"]["blob"]["sha256"]
                    bhex = bsha.split(":", 1)[1]
                    blobs[bsha] = f"/Users/djbclark/.local/state/tendcf/blobs/sha256-{bhex}"
            for tbody in (entries.get("artifact-tree") or {}).values():
                tsha = tbody["sha256"]
                thex = tsha.split(":", 1)[1]
                trees[tsha] = f"/Users/djbclark/.local/state/tendcf/generations/sha256-{thex}"
        return blobs, trees

    def test_v11_projects_files_and_symlinks_n5_safely_and_omits_non_projecting_kinds(self) -> None:
        goal = _load_canonical_v11_goal()
        blobs, trees = self._stage_maps_for_goal(goal)
        raw = PROJ.project(
            goal,
            staged_blobs=blobs,
            staged_trees=trees,
            staged_root="/Users/djbclark/.local/state/tendcf",
        )

        # Zero sha256: or ed25519: trust-shaped literals anywhere in output (N-5 intact!)
        self.assertNotIn(b"sha256:", raw)
        self.assertNotIn(b"ed25519:", raw)

        # Passes v11 check_projection cleanly
        self.assertEqual(PROJ.check_projection(raw, schema_version=11), [])
        # v9 check_projection MUST refuse v11 containers (strict v9 backwards compatibility)
        self.assertTrue(PROJ.check_projection(raw, schema_version=9))

        doc = json.loads(raw)
        self.assertEqual(set(doc), {"vars"})
        v = doc["vars"]
        self.assertIn("tendcf_file", v)
        self.assertIn("tendcf_symlink", v)
        self.assertNotIn("tendcf_link_writer", v)
        self.assertNotIn("tendcf_artifact_tree", v)
        self.assertNotIn("device-trust", v)

        f_entry = v["tendcf_file"]["/Users/djbclark/.local/libexec/ade/mcp-lazy"]
        self.assertEqual(f_entry["state"], "present")
        self.assertEqual(f_entry["mode"], "0755")
        self.assertTrue(f_entry["source"].startswith("/Users/djbclark/.local/state/tendcf/blobs/sha256-"))

        sym_map = v["tendcf_symlink"]
        self.assertTrue([e for e in sym_map.values() if e.get("target_kind") == "tree"])
        self.assertTrue([e for e in sym_map.values() if e.get("target_kind") == "dev_path"])

    def test_v11_preserves_file_and_symlink_tombstones(self) -> None:
        goal = _load_canonical_v11_goal()
        goal["domains"]["dev-links"]["entries"]["file"] = {
            "/Users/djbclark/Documents/old.txt": {"state": "absent"}
        }
        goal["domains"]["dev-links"]["entries"]["symlink"]["/Users/djbclark/Documents/old-link"] = {
            "state": "absent"
        }
        blobs, trees = self._stage_maps_for_goal(goal)
        raw = PROJ.project(
            goal,
            staged_blobs=blobs,
            staged_trees=trees,
            staged_root="/Users/djbclark/.local/state/tendcf",
        )
        doc = json.loads(raw)
        self.assertEqual(doc["vars"]["tendcf_file"]["/Users/djbclark/Documents/old.txt"], {"state": "absent"})
        self.assertEqual(doc["vars"]["tendcf_symlink"]["/Users/djbclark/Documents/old-link"], {"state": "absent"})

    def test_v11_refuses_missing_mismatched_basename_or_escaping_staged_paths(self) -> None:
        goal = _load_canonical_v11_goal()
        blobs, trees = self._stage_maps_for_goal(goal)
        root = "/Users/djbclark/.local/state/tendcf"
        with self.assertRaises(PROJ.ProjectionRefused):
            PROJ.project(goal, staged_blobs={}, staged_trees=trees, staged_root=root)
        with self.assertRaises(PROJ.ProjectionRefused):
            PROJ.project(goal, staged_blobs=blobs, staged_trees={}, staged_root=root)

        # Fable N3: omitting staged_root MUST be refused on v11 staged entries!
        with self.assertRaises(PROJ.ProjectionRefused):
            PROJ.project(goal, staged_blobs=blobs, staged_trees=trees)

        # Fable L4: wrong basename (e.g. arbitrary local file /etc/passwd) MUST be refused!
        bad_blobs = {k: "/etc/passwd" for k in blobs}
        with self.assertRaises(PROJ.ProjectionRefused):
            PROJ.project(goal, staged_blobs=bad_blobs, staged_trees=trees, staged_root=root)
        bad_trees = {k: "/tmp/not-a-generation-dir" for k in trees}
        with self.assertRaises(PROJ.ProjectionRefused):
            PROJ.project(goal, staged_blobs=blobs, staged_trees=bad_trees, staged_root=root)

        # Fable L4: staged_root escape refused!
        with self.assertRaises(PROJ.ProjectionRefused):
            PROJ.project(goal, staged_blobs=blobs, staged_trees=trees, staged_root="/opt/tendcf/state")

        # Astra M3: distinct case-sensitive sibling staged_root MUST NOT be conflated for blobs OR trees!
        diff_case_root = "/Users/djbclark/.local/state/TENDCF"
        with self.assertRaises(PROJ.ProjectionRefused):
            PROJ.project(goal, staged_blobs=blobs, staged_trees=trees, staged_root=diff_case_root)
        diff_case_blobs = {k: v.replace("/state/tendcf/", "/state/TENDCF/") for k, v in blobs.items()}
        with self.assertRaises(PROJ.ProjectionRefused):
            PROJ.project(goal, staged_blobs=diff_case_blobs, staged_trees=trees, staged_root=root)
        diff_case_trees = {k: v.replace("/state/tendcf/", "/state/TENDCF/") for k, v in trees.items()}
        with self.assertRaises(PROJ.ProjectionRefused):
            PROJ.project(goal, staged_blobs=blobs, staged_trees=diff_case_trees, staged_root=root)

        # Fable N1: harmless non-digest `--pin=SHA256:abc` projects cleanly, while embedded 64-hex digest is refused in BOTH validator & projector!
        ok_svc_goal = _load_canonical_v11_goal()
        ok_svc_goal["domains"]["supervision"]["entries"]["service"] = {
            "org.tendcf.demo": {
                "bundle": "demo",
                "command": ["/usr/bin/env", "--pin=SHA256:abc"],
                "run_as": "djbclark",
                "state": "present",
                "unit": {"launchd": {"domain": "user-background", "keep_alive": False, "run_at_load": True}},
                "working_dir": "/",
            }
        }
        raw_ok = PROJ.project(ok_svc_goal, staged_blobs=blobs, staged_trees=trees, staged_root=root)
        self.assertEqual(PROJ.check_projection(raw_ok, schema_version=11), [])

        bad_svc_goal = _load_canonical_v11_goal()
        bad_svc_goal["domains"]["supervision"]["entries"]["service"] = {
            "org.tendcf.demo": {
                "bundle": "demo",
                "command": ["/usr/bin/env", "img@sha256:" + "ab" * 32],
                "run_as": "djbclark",
                "state": "present",
                "unit": {"launchd": {"domain": "user-background", "keep_alive": False, "run_at_load": True}},
                "working_dir": "/",
            }
        }
        with self.assertRaises(PROJ.ProjectionRefused):
            PROJ.project(bad_svc_goal, staged_blobs=blobs, staged_trees=trees, staged_root=root)

    def test_v11_check_projection_negative_cases(self) -> None:
        def _jcs(obj: Any) -> bytes:
            return PROJ._jcs_dumps(obj)

        # 1. Setuid mode 4755 refused (G-3)
        bad_mode = _jcs(
            {
                "vars": {
                    "tendcf_file": {
                        "/Users/alice/bin/tool": {
                            "bundle": "b",
                            "conflict_policy": "refuse",
                            "group": "staff",
                            "mode": "4755",
                            "owner": "alice",
                            "source": "/Users/alice/.local/state/tendcf/blobs/sha256-" + "11" * 32,
                            "state": "present",
                        }
                    }
                }
            }
        )
        self.assertTrue(PROJ.check_projection(bad_mode, schema_version=11))

        # 2. Unresolved Darwin alias refused
        for alias in (
            "/System/Volumes/Data/Users/alice/x",
            "/Volumes/Data/Users/alice/x",
            "/.vol/16777220/12345",
        ):
            bad_alias = _jcs({"vars": {"tendcf_file": {alias: {"state": "absent"}}}})
            self.assertTrue(PROJ.check_projection(bad_alias, schema_version=11), alias)

        # 3. Cross-container Darwin case-folded & canonical-casefold (Fable M3 U+0390 vs U+03AA+U+0301) duplicate refused
        for p1, p2 in (
            ("/Users/alice/Documents/Notes", "/Users/alice/Documents/notes"),
            ("/Users/alice/Documents/\u0390", "/Users/alice/Documents/\u03aa\u0301"),
        ):
            dup = _jcs(
                {
                    "vars": {
                        "tendcf_file": {p1: {"state": "absent"}},
                        "tendcf_symlink": {p2: {"state": "absent"}},
                    }
                }
            )
            self.assertTrue(PROJ.check_projection(dup, schema_version=11), (p1, p2))

        # 4. Cross-container proper-ancestor overlap refused
        anc = _jcs(
            {
                "vars": {
                    "tendcf_file": {"/Users/alice/Documents/dir/child": {"state": "absent"}},
                    "tendcf_symlink": {"/Users/alice/Documents/dir": {"state": "absent"}},
                }
            }
        )
        self.assertTrue(PROJ.check_projection(anc, schema_version=11))

        # 5. Unsafe Unicode outside UCD 14.0 safe repertoire refused
        bad_uni = _jcs({"vars": {"tendcf_file": {"/Users/alice/Documents/a\u200bb": {"state": "absent"}}}})
        self.assertTrue(PROJ.check_projection(bad_uni, schema_version=11))

        # 6. Astra M5: embedded sha256:/ed25519: inside a valid absolute staged path MUST be refused!
        for embedded in (
            "/Users/alice/blobs/sha256:" + "aa" * 32,
            "/Users/alice/keys/ed25519:" + "bb" * 32,
        ):
            bad_emb = _jcs(
                {
                    "vars": {
                        "tendcf_file": {
                            "/Users/alice/Documents/f": {
                                "bundle": "b",
                                "conflict_policy": "refuse",
                                "group": "staff",
                                "mode": "0644",
                                "owner": "alice",
                                "source": embedded,
                                "state": "present",
                            }
                        }
                    }
                }
            )
            self.assertTrue(PROJ.check_projection(bad_emb, schema_version=11), embedded)

        # 7. Astra L1 / Fable L1: unhashable list/dict enum values produce structured findings, NEVER TypeError!
        bad_unhash_file = _jcs(
            {
                "vars": {
                    "tendcf_file": {
                        "/Users/alice/Documents/f": {
                            "bundle": "b",
                            "conflict_policy": [],
                            "group": "staff",
                            "mode": "0644",
                            "owner": "alice",
                            "source": "/Users/alice/.local/state/tendcf/blobs/sha256-" + "11" * 32,
                            "state": "present",
                        }
                    }
                }
            }
        )
        self.assertTrue(PROJ.check_projection(bad_unhash_file, schema_version=11))

        bad_unhash_sym = _jcs(
            {
                "vars": {
                    "tendcf_symlink": {
                        "/Users/alice/Documents/s": {
                            "bundle": "b",
                            "conflict_policy": {},
                            "group": "staff",
                            "owner": "alice",
                            "state": "present",
                            "target": "/Users/alice/src/x",
                            "target_kind": [],
                        }
                    }
                }
            }
        )
        self.assertTrue(PROJ.check_projection(bad_unhash_sym, schema_version=11))

        # 8. Non-projecting containers refused
        for bad_c in ("tendcf_link_writer", "tendcf_artifact_tree"):
            bad_doc = _jcs({"vars": {bad_c: {"/Users/alice/x": {"state": "present"}}}})
            self.assertTrue(PROJ.check_projection(bad_doc, schema_version=11), bad_c)

    def test_standalone_v9_projector_works_without_v11_contract_and_v11_fails_closed(self) -> None:
        # Astra H1 + Fable H1: installed v9 layout ships projector.py alone without v11_contract.py!
        with tempfile.TemporaryDirectory() as td:
            alone_proj = Path(td) / "projector.py"
            shutil.copy2(REPO / "tools" / "projector.py", alone_proj)

            # v9 --check succeeds without v11_contract.py!
            r_v9_check = subprocess.run(
                [sys.executable, "-I", "-S", "-W", "error", str(alone_proj), "--check", str(REPO / "examples" / "host_specific.json")],
                capture_output=True,
                text=True,
            )
            self.assertEqual(r_v9_check.returncode, 0, r_v9_check.stderr)

            # v9 projection matches golden byte-for-byte without v11_contract.py!
            v9_goal_doc = json.loads((REPO / "examples" / "goal-file.json").read_text(encoding="utf-8"))
            v9_goal_doc["schema_version"] = 9
            v9_goal_path = Path(td) / "v9-goal.json"
            v9_goal_path.write_bytes(PROJ._jcs_dumps(v9_goal_doc))
            r_v9_proj = subprocess.run(
                [sys.executable, "-I", "-S", "-W", "error", str(alone_proj), str(v9_goal_path)],
                capture_output=True,
            )
            self.assertEqual(r_v9_proj.returncode, 0, r_v9_proj.stderr)
            self.assertEqual(r_v9_proj.stdout, (REPO / "examples" / "host_specific.json").read_bytes())

            # v11 projection fails closed cleanly when v11_contract.py is absent!
            r_v11_proj = subprocess.run(
                [sys.executable, "-I", "-S", "-W", "error", str(alone_proj), str(REPO / "examples" / "goal-file.json")],
                capture_output=True,
                text=True,
            )
            self.assertEqual(r_v11_proj.returncode, 1)
            self.assertIn("v11_contract.py", r_v11_proj.stderr)

            # v11 --check fails closed cleanly (exit 1, no unhandled traceback) when v11_contract.py is absent!
            r_v11_check = subprocess.run(
                [
                    sys.executable,
                    "-I",
                    "-S",
                    "-W",
                    "error",
                    str(alone_proj),
                    "--check",
                    "--schema-version",
                    "11",
                    str(REPO / "examples" / "host_specific.json"),
                ],
                capture_output=True,
                text=True,
            )
            self.assertEqual(r_v11_check.returncode, 1)
            self.assertIn("v11_contract.py", r_v11_check.stdout)

    def test_v9_golden_projection_unchanged(self) -> None:
        v9_goal = json.loads((REPO / "examples" / "goal-file.json").read_text(encoding="utf-8"))
        golden = (REPO / "examples" / "host_specific.json").read_bytes()
        self.assertEqual(PROJ.project(v9_goal), golden)


if __name__ == "__main__":
    unittest.main()
