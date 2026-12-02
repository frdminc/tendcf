"""Pure-stdlib unit tests for staged Schema v11 contract helpers (frdminc/tendcf#156)."""

from __future__ import annotations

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

    def test_privileged_paths_cover_all_d6_additions_and_ancestors(self) -> None:
        for priv in (
            "/Users/djbclark/.claude/skills/steps",
            "/Users/djbclark/.agents/skills/loose",
            "/Users/djbclark/.gemini/skills/graft",
            "/Users/djbclark/.claude/agents/reviewer.md",
            "/Users/djbclark/.claude/commands/steps.md",
            "/Users/djbclark/.paseo/config.json",
            "/Users/djbclark/.paseo/plugins/ade-yolo",
            "/Users/djbclark/.claude/settings.json",
            "/Users/djbclark/.claude/hooks/gate.py",
            "/Users/djbclark/.local/bin/ade-update",
            "/Users/djbclark/.local/state/tendcf/baseline.json",
            "/Users/djbclark/.local/state/fiefd/generations",
            # Ancestor substitution must also be privileged:
            "/Users/djbclark/.claude",
            "/Users/djbclark/.local",
            "/Users/djbclark/.config",
            "/Users/djbclark",
            "/etc/tendcf/rollback-anchor.path",
            "/Library/LaunchDaemons/org.tendcf.execd.plist",
        ):
            self.assertTrue(self.mod.is_privileged_path(priv), f"expected privileged: {priv}")

        for ordinary in (
            "/Users/djbclark/.local/libexec/ade/mcp-lazy",
            "/Users/djbclark/.claude/helpers/graft-hooks.cjs",
            "/Users/djbclark/.config/tendcf-dev/scratch",
            "/Users/djbclark/Documents/notes.txt",
        ):
            self.assertFalse(self.mod.is_privileged_path(ordinary), f"expected ordinary: {ordinary}")

    def test_privileged_link_writer_key_catches_prefix_and_ancestor_intersections(self) -> None:
        for priv_key in (
            "/Users/djbclark/.claude/skills/paseo*",
            "/Users/djbclark/.claude/sk*",
            "/Users/djbclark/.cl*",
            "/Users/djbclark/.local/bi*",
            "/Users/djbclark/.paseo*",
            "/Users/djbclark/.local/bin/brew",
            "/etc/foo*",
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
                            "/Users/djbclark/.claude/skills/notes": {
                                "state": "present",
                                "target": {"tree": "notes", "relpath": "SKILL.md"},
                            }
                        },
                    },
                }
            }
        }
        self.assertEqual(self.mod.derive_v11_ceremony_class(ord_diff, ord_doc, prop_doc), "privileged")

    def test_link_writer_overlap_and_match_f1(self) -> None:
        self.assertTrue(
            self.mod._link_writer_matches_path(
                "/Users/djbclark/.claude/skills/paseo*",
                "/Users/djbclark/.claude/skills/paseo-screen",
            )
        )
        self.assertFalse(
            self.mod._link_writer_matches_path(
                "/Users/djbclark/.claude/skills/paseo*",
                "/Users/djbclark/.claude/skills/steps",
            )
        )
        self.assertFalse(
            self.mod._link_writer_matches_path(
                "/Users/djbclark/.claude/skills/paseo*",
                "/Users/djbclark/.agents/skills/paseo-help",
            )
        )
        self.assertTrue(
            self.mod._link_writers_overlap(
                "/Users/djbclark/.claude/skills/paseo*",
                "/Users/djbclark/.claude/skills/paseo-help*",
            )
        )
        self.assertFalse(
            self.mod._link_writers_overlap(
                "/Users/djbclark/.claude/skills/paseo*",
                "/Users/djbclark/.claude/skills/vendor*",
            )
        )


if __name__ == "__main__":
    unittest.main()
