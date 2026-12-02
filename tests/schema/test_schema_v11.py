"""Pure-stdlib unit tests for staged Schema v11 contract helpers (frdminc/tendcf#156)."""

from __future__ import annotations

import copy
import hashlib
import importlib.util
import json
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
SCRIPT = REPO_ROOT / "tools" / "schema_v11_lint.py"


def _load_v11():
    spec = importlib.util.spec_from_file_location("schema_v11_lint_test", SCRIPT)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules["schema_v11_lint_test"] = mod
    spec.loader.exec_module(mod)
    return mod


class SchemaV11HelpersTests(unittest.TestCase):
    def setUp(self) -> None:
        self.mod = _load_v11()

    def test_darwin_norm_key_folds_case_nfc_and_private_aliases(self) -> None:
        self.assertEqual(self.mod.darwin_norm_key("/etc/sudoers.d/tendcf"), "/private/etc/sudoers.d/tendcf")
        self.assertEqual(self.mod.darwin_norm_key("/ETC/Sudoers.d/TendCF"), "/private/etc/sudoers.d/tendcf")
        self.assertEqual(self.mod.darwin_norm_key("/var/root/.ssh"), "/private/var/root/.ssh")
        self.assertEqual(self.mod.darwin_norm_key("/tmp/foo"), "/private/tmp/foo")
        self.assertEqual(self.mod.darwin_norm_key("/etc2/foo"), "/etc2/foo")
        # NFD vs NFC fold to the same comparison key
        nfc = "/Users/djbclark/Documents/caf\u00e9"
        nfd = "/Users/djbclark/Documents/cafe\u0301"
        self.assertEqual(self.mod.darwin_norm_key(nfc), self.mod.darwin_norm_key(nfd))

    def test_privileged_paths_cover_d6_l2_h5_and_darwin_case_variants(self) -> None:
        for priv, owner in (
            ("/Users/djbclark/.claude/skills/steps", "djbclark"),
            ("/Users/djbclark/.CLAUDE/Skills/Steps", "djbclark"),
            ("/users/DJBCLARK/.claude/skills/steps", "djbclark"),
            ("/Users/djbclark/.agents/skills/loose", "djbclark"),
            ("/Users/djbclark/.gemini/skills/graft", "djbclark"),
            ("/Users/djbclark/.gemini/settings.json", "djbclark"),
            ("/Users/djbclark/.codex/config.toml", "djbclark"),
            ("/Users/djbclark/.claude/agents/reviewer.md", "djbclark"),
            ("/Users/djbclark/.claude/commands/steps.md", "djbclark"),
            ("/Users/djbclark/.claude/plugins/installed.json", "djbclark"),
            ("/Users/djbclark/.claude/CLAUDE.md", "djbclark"),
            ("/Users/djbclark/.claude/settings.json", "djbclark"),
            ("/Users/djbclark/.claude/settings.local.json", "djbclark"),
            ("/Users/djbclark/.claude.json", "djbclark"),
            ("/Users/djbclark/.claude/hooks/gate.py", "djbclark"),
            ("/Users/djbclark/.paseo/config.json", "djbclark"),
            ("/Users/djbclark/.paseo/plugins/ade-yolo", "djbclark"),
            ("/Users/djbclark/.local/bin/ade-update", "djbclark"),
            ("/Users/djbclark/.local/state/tendcf/baseline.json", "djbclark"),
            ("/Users/djbclark/.local/state/fiefd/generations", "djbclark"),
            ("/Users/djbclark/.ZSHRC", "djbclark"),
            ("/Users/djbclark/.zlogin", "djbclark"),
            ("/Users/djbclark/.zlogout", "djbclark"),
            ("/Users/djbclark/.bash_login", "djbclark"),
            ("/Users/djbclark/.config/fish/config.fish", "djbclark"),
            ("/Users/djbclark/.SSH/authorized_keys", "djbclark"),
            ("/Users/djbclark/library/launchagents/com.example.plist", "djbclark"),
            # Proper ancestors:
            ("/Users/djbclark/.claude", "djbclark"),
            ("/Users/djbclark/.local", "djbclark"),
            ("/Users/djbclark/.config", "djbclark"),
            ("/Users/djbclark", "djbclark"),
            ("/Users", "djbclark"),
            ("/home", "djbclark"),
            ("/private", "djbclark"),
            # H5: outside owner's home or owner == root is ALWAYS privileged:
            ("/etc/tendcf/rollback-anchor.path", "djbclark"),
            ("/private/etc/sudoers.d/tendcf", "root"),
            ("/Library/LaunchDaemons/org.tendcf.execd.plist", "root"),
            ("/Library/LaunchAgents/com.example.plist", "root"),
            ("/Applications/Evil.app", "djbclark"),
            ("/opt/homebrew/bin/x", "djbclark"),
            ("/usr/bin/sudo", "root"),
            ("/Users/djbclark/Documents/notes.txt", "root"),
            ("/Users/other/Documents/notes.txt", "djbclark"),
        ):
            self.assertTrue(
                self.mod.is_privileged_path(priv, owner=owner),
                f"expected privileged: {priv} (owner={owner})",
            )

        for ordinary in (
            "/Users/djbclark/.local/libexec/ade/mcp-lazy",
            "/Users/djbclark/.claude/helpers/graft-hooks.cjs",
            "/Users/djbclark/.config/tendcf-dev/scratch",
            "/Users/djbclark/Documents/notes.txt",
        ):
            self.assertFalse(
                self.mod.is_privileged_path(ordinary, owner="djbclark"),
                f"expected ordinary: {ordinary}",
            )

    def test_privileged_link_writer_key_catches_wildcards_case_and_home_roots(self) -> None:
        for priv_key in (
            "/Users/djbclark/.claude/skills/paseo*",
            "/Users/djbclark/.CLAUDE/skills/paseo*",
            "/Users/djbclark/.claude/sk*",
            "/Users/djbclark/.cl*",
            "/Users/djbclark/.Cl*",
            "/Users/djbclark/.local/bi*",
            "/Users/djbclark/.paseo*",
            "/Users/djbclark/.local/bin/brew",
            "/etc/foo*",
            "/private/e*",
            "/Users/dj*",
            "/U*",
            "/h*",
            "/p*",
            "/Library/foo*",
        ):
            self.assertTrue(
                self.mod.is_privileged_link_writer_key(priv_key),
                f"expected privileged link-writer key: {priv_key}",
            )

        for ord_key in (
            "/Users/djbclark/.config/foo*",
            "/Users/djbclark/.local/libexec/vendor*",
            "/Users/djbclark/Documents/tmp*",
        ):
            self.assertFalse(
                self.mod.is_privileged_link_writer_key(ord_key),
                f"expected ordinary link-writer key: {ord_key}",
            )

    def test_artifact_tree_privilege_propagation_g1_both_sides(self) -> None:
        base = json.loads((REPO_ROOT / "examples" / "v11" / "goal-file-baseline.json").read_text(encoding="utf-8"))
        # 1. Tree backing privileged .claude/skills/steps -> privileged
        diff = {
            "hunks": {
                "ade-capsule": {
                    "artifact-tree": {
                        "djbclark-ade": {
                            "old": {"state": "present"},
                            "new": {"state": "present", "sha256": "sha256:" + "99" * 32},
                        }
                    }
                }
            }
        }
        self.assertEqual(self.mod.derive_v11_ceremony_class(diff, base, base), "privileged")

        # 2. Tree referenced ONLY by ordinary non-privileged symlink -> ordinary
        ord_doc = {
            "domains": {
                "docs": {
                    "coverage": "comprehensive",
                    "entries": {
                        "artifact-tree": {"notes": {"state": "present"}},
                        "symlink": {
                            "/Users/djbclark/Documents/notes-link": {
                                "state": "present",
                                "owner": "djbclark",
                                "target": {"tree": "notes", "relpath": "readme.md"},
                            }
                        },
                    },
                }
            }
        }
        ord_diff = {"hunks": {"docs": {"artifact-tree": {"notes": {"old": {}, "new": {}}}}}}
        self.assertEqual(self.mod.derive_v11_ceremony_class(ord_diff, ord_doc, ord_doc), "ordinary")

        # 3. Tree newly referenced by a privileged symlink ONLY in proposed -> privileged
        prop_doc = {
            "domains": {
                "docs": {
                    "coverage": "comprehensive",
                    "entries": {
                        "artifact-tree": {"notes": {"state": "present"}},
                        "symlink": {
                            "/Users/djbclark/.CLAUDE/skills/notes": {
                                "state": "present",
                                "owner": "djbclark",
                                "target": {"tree": "notes", "relpath": "SKILL.md"},
                            }
                        },
                    },
                }
            }
        }
        self.assertEqual(self.mod.derive_v11_ceremony_class(ord_diff, ord_doc, prop_doc), "privileged")

    def test_cross_directory_link_writer_disjointness_and_case_folding(self) -> None:
        # Same-directory direct & Darwin case-variant F-1 match
        self.assertTrue(
            self.mod._link_writer_conflicts_with_managed_path(
                "/Users/djbclark/.claude/skills/paseo*",
                "/Users/djbclark/.claude/skills/Paseo-screen",
            )
        )
        # Cross-directory: link-writer matches ancestor of managed path
        self.assertTrue(
            self.mod._link_writer_conflicts_with_managed_path(
                "/Users/djbclark/.claude/sk*",
                "/Users/djbclark/.claude/skills/steps",
            )
        )
        # Cross-directory (Fable M1): link-writer nested inside managed symlink
        self.assertTrue(
            self.mod._link_writer_conflicts_with_managed_path(
                "/Users/djbclark/.claude/skills/steps/vendor*",
                "/Users/djbclark/.claude/skills/steps",
            )
        )
        # Non-conflicting sibling and different directory
        self.assertFalse(
            self.mod._link_writer_conflicts_with_managed_path(
                "/Users/djbclark/.claude/skills/paseo*",
                "/Users/djbclark/.claude/skills/steps",
            )
        )
        self.assertFalse(
            self.mod._link_writer_conflicts_with_managed_path(
                "/Users/djbclark/.claude/skills/paseo*",
                "/Users/djbclark/.agents/skills/paseo-help",
            )
        )
        # Two link-writers: same-dir case-variant overlap & cross-dir ancestor overlap
        self.assertTrue(
            self.mod._link_writers_conflict(
                "/Users/djbclark/.claude/skills/Pa*",
                "/Users/djbclark/.claude/skills/paseo-help*",
            )
        )
        self.assertTrue(
            self.mod._link_writers_conflict(
                "/Users/djbclark/app*",
                "/Users/djbclark/app/sub*",
            )
        )
        self.assertFalse(
            self.mod._link_writers_conflict(
                "/Users/djbclark/.claude/skills/paseo*",
                "/Users/djbclark/.claude/skills/vendor*",
            )
        )

    def test_overwrite_elevation_m7_and_r1_carveout_m5(self) -> None:
        base = json.loads((REPO_ROOT / "examples" / "v11" / "goal-file-baseline.json").read_text(encoding="utf-8"))
        ord_file = {"state": "present", "owner": "djbclark", "conflict_policy": "refuse"}
        ow_file = {"state": "present", "owner": "djbclark", "conflict_policy": "overwrite"}

        # Ordinary path with refuse -> ordinary & not R1 carved out
        self.assertEqual(
            self.mod.derive_v11_hunk_class(
                "ade-capsule", "file", "/Users/djbclark/Documents/notes.txt", None, ord_file, base, base
            ),
            "ordinary",
        )
        self.assertFalse(
            self.mod.is_v11_r1_carved_out(
                "ade-capsule", "file", "/Users/djbclark/Documents/notes.txt", None, ord_file, base, base
            )
        )
        # Fable M7: conflict_policy: overwrite elevates even ordinary path to privileged
        self.assertEqual(
            self.mod.derive_v11_hunk_class(
                "ade-capsule", "file", "/Users/djbclark/Documents/notes.txt", None, ow_file, base, base
            ),
            "privileged",
        )
        # Fable M5: privileged file and privileged artifact-tree content hunks are R1 carved out
        self.assertTrue(
            self.mod.is_v11_r1_carved_out(
                "ade-capsule", "file", "/Users/djbclark/Documents/notes.txt", None, ow_file, base, base
            )
        )
        self.assertTrue(
            self.mod.is_v11_r1_carved_out(
                "ade-capsule", "file", "/Users/djbclark/.claude/settings.json", None, ord_file, base, base
            )
        )
        self.assertTrue(
            self.mod.is_v11_r1_carved_out(
                "ade-capsule", "artifact-tree", "djbclark-ade", {}, {}, base, base
            )
        )
        self.assertTrue(
            self.mod.is_v11_r1_carved_out(
                "ade-capsule", "link-writer", "/Users/djbclark/.claude/skills/paseo*", {}, {}, base, base
            )
        )
        self.assertFalse(
            self.mod.is_v11_r1_carved_out(
                "ade-capsule", "link-writer", "/Users/djbclark/Documents/tmp*", {}, {}, base, base
            )
        )

    def test_apply_diff_pinning_and_refused_path_grammar(self) -> None:
        base = json.loads((REPO_ROOT / "examples" / "v11" / "goal-file-baseline.json").read_text(encoding="utf-8"))

        # Lying coverage_changes.old refused
        out: list = []
        res = self.mod._apply_diff_v11(
            base,
            {"coverage_changes": {"ade-capsule": {"old": "undeclared", "new": "not-yet-migrated"}}},
            "diff",
            out,
        )
        self.assertIsNone(res)
        self.assertTrue(any(f.rule == "family (apply)" for f in out))

        # Coverage change declaring an empty comprehensive domain refused
        out = []
        res = self.mod._apply_diff_v11(
            base,
            {"coverage_changes": {"empty-dom": {"old": "undeclared", "new": "comprehensive"}}},
            "diff",
            out,
        )
        self.assertIsNone(res)
        self.assertTrue(any("declares a domain no hunk populates" in f.message for f in out))

        # No-op hunk refused
        entry = base["domains"]["ade-capsule"]["entries"]["artifact-tree"]["djbclark-ade"]
        out = []
        res = self.mod._apply_diff_v11(
            base,
            {"hunks": {"ade-capsule": {"artifact-tree": {"djbclark-ade": {"old": entry, "new": entry}}}}},
            "diff",
            out,
        )
        self.assertIsNone(res)
        self.assertTrue(any("no-op" in f.message for f in out))

        # Refused paths must use hunks/<dom>/<kind>/<id>, coverage_changes/<dom>, or version_bump
        diff_hunk = {"hunks": {"ade-capsule": {"artifact-tree": {"djbclark-ade": {"old": entry}}}}}
        out = []
        self.mod._check_refused_paths_v11({"refused": ["hunks/ade-capsule/artifact-tree/djbclark-ade"]}, diff_hunk, out)
        self.assertEqual(out, [])

        out = []
        self.mod._check_refused_paths_v11({"refused": ["ade-capsule/artifact-tree/djbclark-ade"]}, diff_hunk, out)
        self.assertEqual(len(out), 1)
        self.assertEqual(out[0].rule, "family (refused)")

        out = []
        self.mod._check_refused_paths_v11({"refused": ["version_bump"]}, {"version_bump": {"old": 9, "new": 11}}, out)
        self.assertEqual(out, [])

    def test_version_bump_monotonic_v9_to_v11_accepted_and_bad_bumps_refused(self) -> None:
        if self.mod.rfc8785 is None:
            # Pure-stdlib python3 -I run: test derive_v11_ceremony_class only
            self.assertEqual(
                self.mod.derive_v11_ceremony_class({"version_bump": {"old": 9, "new": 11}}, {}, {}),
                "baseline",
            )
            return

        v9_base = json.loads((REPO_ROOT / "examples" / "goal-file-baseline.json").read_text(encoding="utf-8"))
        v11_prop = copy.deepcopy(v9_base)
        v11_prop["schema_version"] = 11
        b_raw = self.mod.rfc8785.dumps(v9_base)
        p_raw = self.mod.rfc8785.dumps(v11_prop)
        b_sha = "sha256:" + hashlib.sha256(b_raw).hexdigest()
        p_sha = "sha256:" + hashlib.sha256(p_raw).hexdigest()
        owner = next(
            k
            for k, v in v9_base["domains"]["device-trust"]["entries"]["advisor-key"].items()
            if v.get("state") == "present" and v.get("role") == "owner"
        )
        diff = {
            "schema_version": 11,
            "host": v9_base["host"],
            "baseline_sha256": b_sha,
            "proposed_sha256": p_sha,
            "version_bump": {"old": 9, "new": 11},
        }
        rec = {
            "host": v9_base["host"],
            "signer": owner,
            "baseline_sha256": b_sha,
            "proposed_sha256": p_sha,
            "ceremony_class": "baseline",
        }
        rej = {
            "host": v9_base["host"],
            "signer": owner,
            "baseline_sha256": b_sha,
            "proposed_sha256": p_sha,
            "ceremony_class": "baseline",
            "refused": ["version_bump"],
        }
        loaded = {
            "goal-file-baseline.json": v9_base,
            "goal-file.json": v11_prop,
            "goal-diff.json": diff,
            "approval-record.json": rec,
            "approval-record-reject.json": rej,
        }
        raw = {"goal-file-baseline.json": b_raw, "goal-file.json": p_raw}
        out: list = []
        self.mod.check_v11_family(loaded, raw, out)
        self.assertEqual(out, [])

        # Downgrade 11 -> 9 refused
        bad_loaded = copy.deepcopy(loaded)
        bad_loaded["goal-file-baseline.json"] = v11_prop
        bad_loaded["goal-file.json"] = v9_base
        bad_loaded["goal-diff.json"]["baseline_sha256"] = p_sha
        bad_loaded["goal-diff.json"]["proposed_sha256"] = b_sha
        bad_loaded["goal-diff.json"]["version_bump"] = {"old": 11, "new": 9}
        bad_loaded["approval-record.json"]["baseline_sha256"] = p_sha
        bad_loaded["approval-record.json"]["proposed_sha256"] = b_sha
        bad_loaded["approval-record-reject.json"]["baseline_sha256"] = p_sha
        bad_loaded["approval-record-reject.json"]["proposed_sha256"] = b_sha
        out = []
        self.mod.check_v11_family(bad_loaded, {"goal-file-baseline.json": p_raw, "goal-file.json": b_raw}, out)
        self.assertTrue(any(f.rule == "family (version-bump)" for f in out))


if __name__ == "__main__":
    unittest.main()
