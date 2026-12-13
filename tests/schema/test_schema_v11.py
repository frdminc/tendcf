"""Pure-stdlib + schema-aware unit tests for staged Schema v11 contract helpers (frdminc/tendcf#156)."""

from __future__ import annotations

import copy
import hashlib
import importlib.util
import json
import sys
import tempfile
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

    def test_darwin_norm_key_folds_case_nfc_firmlink_and_private_aliases(self) -> None:
        self.assertEqual(self.mod.darwin_norm_key("/etc/sudoers.d/tendcf"), "/private/etc/sudoers.d/tendcf")
        self.assertEqual(self.mod.darwin_norm_key("/ETC/Sudoers.d/TendCF"), "/private/etc/sudoers.d/tendcf")
        self.assertEqual(self.mod.darwin_norm_key("/var/root/.ssh"), "/private/var/root/.ssh")
        self.assertEqual(self.mod.darwin_norm_key("/tmp/foo"), "/private/tmp/foo")
        self.assertEqual(self.mod.darwin_norm_key("/etc2/foo"), "/etc2/foo")
        # Darwin Data-volume firmlink stripping (Astra R2 H1 / Fable R2 L1)
        self.assertEqual(
            self.mod.darwin_norm_key("/System/Volumes/Data/Users/djbclark/.claude/skills"),
            "/users/djbclark/.claude/skills",
        )
        self.assertEqual(
            self.mod.darwin_norm_key("/System/Volumes/Data/etc/tendcf"),
            "/private/etc/tendcf",
        )
        self.assertTrue(self.mod._is_darwin_unresolved_alias("/System/Volumes/Data/Users/djbclark/x"))
        self.assertFalse(self.mod._is_darwin_unresolved_alias("/Users/djbclark/x"))
        # NFD vs NFC fold to the same comparison key
        nfc = "/Users/djbclark/Documents/caf\u00e9"
        nfd = "/Users/djbclark/Documents/cafe\u0301"
        self.assertEqual(self.mod.darwin_norm_key(nfc), self.mod.darwin_norm_key(nfd))

    def test_validator_state_paths_include_system_ancestors_home_roots_and_aliases(self) -> None:
        base = json.loads((REPO_ROOT / "examples" / "v11" / "goal-file-baseline.json").read_text(encoding="utf-8"))
        for vp in (
            "/opt/tendcf",
            "/opt/tendcf/baseline.json",
            "/opt",
            "/private/etc/tendcf",
            "/private/etc",
            "/private",
            "/etc",
            "/etc/tendcf/rollback-anchor.path",
            "/Users",
            "/home",
            "/Users/djbclark/.local/state/tendcf",
            "/System/Volumes/Data/Users",
            "/System/Volumes/Data/Users/djbclark/.local/state/tendcf/generations",
            "/System/Volumes/Data/opt",
            "/Volumes/Macintosh HD/opt/tendcf/bin/validator",
            "/.vol/16777234/18491/opt/tendcf",
        ):
            self.assertTrue(self.mod._is_validator_state_path(vp), f"expected validator state path: {vp}")
            self.assertTrue(
                self.mod.is_v11_r1_carved_out(
                    "ade-capsule", "symlink", vp, None, {"state": "present", "owner": "root"}, base, base
                ),
                f"expected R1 carve-out for symlink at {vp}",
            )
        for non_vp in (
            "/Users/djbclark/Documents/notes.txt",
            "/Users/djbclark/.local/libexec/ade/mcp-lazy",
            "/Applications/Foo.app",
        ):
            self.assertFalse(self.mod._is_validator_state_path(non_vp), f"unexpected validator state path: {non_vp}")

        # Fable R3 M1: unresolved Darwin alias prefixes
        for alias in (
            "/System/Volumes/Data/Users/djbclark/x",
            "/Volumes/Macintosh HD/opt/tendcf/bin/validator",
            "/.vol/16777234/18491/x",
        ):
            self.assertTrue(self.mod._is_darwin_unresolved_alias(alias), f"expected darwin alias: {alias}")

        # Astra R4 M1/L2, R5 M1/L2 + Fable R3 L2/R4 L2/R5 L1: pinned Unicode 14.0.0 safe-assigned repertoire
        # Refuses ALL Unicode 14.0 Cf controls (incl. U+0600, U+13430), invisible/spaces/fillers/VS, AND
        # post-14.0 codepoints whose NFC/casefold differ across Python 3.11 vs 3.14 (U+1FAE8, U+1C89, U+1C8A, U+105D2)!
        for bad_ch in (
            "\u00a0",  # NBSP
            "\u00ad",  # soft hyphen
            "\u034f",  # CGJ
            "\u0600",  # Arabic number sign (Cf, Astra R5 L2 / Fable R5 L1)
            "\u061c",  # Arabic letter mark
            "\u070f",  # Syriac abbreviation mark (Cf)
            "\u1680",  # Ogham space mark (Astra R4 L2)
            "\u17b4",  # Khmer inherent vowel (Fable R4 L2)
            "\u17b5",  # Khmer inherent vowel
            "\u180b",  # Mongolian free variation selector 1 (Astra R4 L2)
            "\u180e",  # MVS
            "\u180f",  # Mongolian free variation selector 4
            "\u2060",  # WJ
            "\u206a",  # inhibit symmetric swapping
            "\u2800",  # Braille pattern blank (Fable R4 L2)
            "\u3000",  # ideographic space
            "\u3164",  # Hangul filler
            "\ufe0f",  # variation selector 16
            "\U00013430",  # Egyptian hieroglyph vertical joiner (Cf, Astra R5 L2)
            "\U000e0020",  # tag space
            "\U0001fffe",  # astral noncharacter
            "\U0010ffff",  # astral noncharacter
            "\U0001fae8",  # Unicode 15.0 (outside UCD 14.0 pin)
            "\u1c89",  # Unicode 16.0 Cyrillic case pair (Astra R5 M1)
            "\u1c8a",  # Unicode 16.0 Cyrillic case pair (Astra R5 M1)
            "\U000105d2",  # Unicode 16.0 Garay NFC pair base (Astra R5 M1)
        ):
            self.assertIsNotNone(
                self.mod._find_unsafe_path_char(f"/Users/djbclark/Documents/a{bad_ch}b"),
                f"expected refusal for U+{ord(bad_ch):04X}",
            )
        # Valid Unicode 14.0 safe filenames pass identically across all Python versions
        for good_path in (
            "/Users/djbclark/Documents/caf\u00e9-notes.txt",
            "/Users/djbclark/Documents/\u4e2d\u6587-\U0001f600.txt",
        ):
            self.assertIsNone(self.mod._find_unsafe_path_char(good_path))

        # Astra R5 M1: _parse_no_dupes rejects U+105D2 + U+0307 via pinned repertoire BEFORE NFC
        if self.mod.rfc8785 is not None:
            raw_garay = self.mod.rfc8785.dumps({"p": "/Users/djbclark/Documents/\U000105d2\u0307"})
            parse_out: list = []
            self.mod._parse_no_dupes(raw_garay, "garay", parse_out)
            self.assertEqual([f.rule for f in parse_out], ["repertoire check"])

    def test_privileged_paths_cover_d6_l2_h5_ownerless_and_darwin_case_variants(self) -> None:
        # Ownerless fail-closed (Astra R2 H2 / Fable R2 M1)
        self.assertTrue(self.mod.is_privileged_path("/Users/djbclark/Documents/notes.txt", owner=None))
        self.assertTrue(self.mod.is_privileged_path("/Users/alice/Documents/thesis.txt"))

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

    def test_e9_seven_home_paths_are_privileged_exact_descendant_case_and_link_writer(self) -> None:
        """E9 (operator, 2026-12-13): seven more validator-held privileged home paths, schema stays v11."""
        floor = set(self.mod.HOME_PRIVILEGED_RELPATHS_FOLDED)
        e9 = (".config/gh", ".aws", ".npmrc", ".gnupg", ".cargo", "agents.md", "claude.md")
        for rel in e9:
            self.assertIn(rel, floor)

        for priv in (
            # exact entries
            "/Users/djbclark/.config/gh",
            "/Users/djbclark/.aws",
            "/Users/djbclark/.npmrc",
            "/Users/djbclark/.gnupg",
            "/Users/djbclark/.cargo",
            "/Users/djbclark/AGENTS.md",
            "/Users/djbclark/CLAUDE.md",
            # descendants of the directory entries
            "/Users/djbclark/.config/gh/hosts.yml",
            "/Users/djbclark/.aws/credentials",
            "/Users/djbclark/.gnupg/private-keys-v1.d/x.key",
            "/Users/djbclark/.cargo/bin/cargo",
            "/Users/djbclark/.cargo/config.toml",
            # case variants fold (canonical casefold on every platform)
            "/Users/djbclark/agents.md",
            "/Users/djbclark/Agents.md",
            "/Users/djbclark/claude.md",
            "/Users/djbclark/Claude.MD",
            "/Users/djbclark/.NPMRC",
            "/Users/DJBCLARK/.AWS/Credentials",
            "/Users/djbclark/.Config/GH/hosts.yml",
            "/Users/djbclark/.GnuPG/pubring.kbx",
            "/Users/djbclark/.CARGO/registry",
        ):
            self.assertTrue(self.mod.is_privileged_path(priv, owner="djbclark"), f"expected privileged: {priv}")
            self.assertTrue(
                self.mod.is_privileged_path(priv, owner="djbclark", pw_dir_resolver=lambda _o: "/Users/djbclark"),
                f"expected privileged (resolver): {priv}",
            )
        # The Linux home layout classifies the same way.
        for priv in ("/home/djbclark/.aws/config", "/home/djbclark/AGENTS.md", "/home/djbclark/.config/gh/config.yml"):
            self.assertTrue(self.mod.is_privileged_path(priv, owner="djbclark"), priv)

        # Look-alikes that are NOT the floor entries stay ordinary.
        for ordinary in (
            "/Users/djbclark/AGENTS.md.bak",
            "/Users/djbclark/CLAUDE.md.orig",
            "/Users/djbclark/.npmrc.d/x",
            "/Users/djbclark/.awsome/x",
            "/Users/djbclark/.cargo-cache/x",
            "/Users/djbclark/.gnupgx/x",
            "/Users/djbclark/.config/ghx/x",
            "/Users/djbclark/Documents/AGENTS.md",
            "/Users/djbclark/Documents/CLAUDE.md",
        ):
            self.assertFalse(self.mod.is_privileged_path(ordinary, owner="djbclark"), f"expected ordinary: {ordinary}")

        # link-writer exact keys and glob prefixes that can overlap an E9 path.
        for priv_key in (
            "/Users/djbclark/.aws",
            "/Users/djbclark/.aws/credentials",
            "/Users/djbclark/.config/gh/hosts.yml",
            "/Users/djbclark/AGENTS.md",
            "/Users/djbclark/agents.md",
            "/Users/djbclark/CLAUDE.md",
            "/Users/djbclark/.aw*",
            "/Users/djbclark/.AWS*",
            "/Users/djbclark/.npm*",
            "/Users/djbclark/.gnu*",
            "/Users/djbclark/.carg*",
            "/Users/djbclark/.config/g*",
            "/Users/djbclark/.config/gh*",
            "/Users/djbclark/AGE*",
            "/Users/djbclark/agents*",
            "/Users/djbclark/CLA*",
            "/Users/djbclark/claude.m*",
            "/Users/djbclark/.cargo/bi*",
            "/Users/djbclark/.aws/cred*",
        ):
            self.assertTrue(
                self.mod.is_privileged_link_writer_key(priv_key),
                f"expected privileged link-writer key: {priv_key}",
            )
        for ord_key in (
            "/Users/djbclark/.config/foo*",
            "/Users/djbclark/AGENTS.md.bak",
            "/Users/djbclark/Documents/AGE*",
            "/Users/djbclark/Documents/CLAUDE.md",
        ):
            self.assertFalse(
                self.mod.is_privileged_link_writer_key(ord_key),
                f"expected ordinary link-writer key: {ord_key}",
            )

    def test_first_adoption_vs_present_to_absent_tombstones_and_ownerless_link_writer(self) -> None:
        base = json.loads((REPO_ROOT / "examples" / "v11" / "goal-file-baseline.json").read_text(encoding="utf-8"))
        absent = {"state": "absent"}
        present_djb = {"state": "present", "owner": "djbclark", "conflict_policy": "refuse"}

        # First-adoption tombstone (None -> absent): NO owner -> fail closed to privileged!
        self.assertEqual(
            self.mod.derive_v11_hunk_class(
                "ade-capsule", "file", "/Users/alice/Documents/thesis.txt", None, absent, base, base
            ),
            "privileged",
        )
        self.assertEqual(
            self.mod.derive_v11_hunk_class(
                "ade-capsule", "symlink", "/Users/djbclark/Documents/legacy-link", None, absent, base, base
            ),
            "privileged",
        )
        # Present-to-absent transition inherits baseline owner -> ordinary inside own home, privileged outside!
        self.assertEqual(
            self.mod.derive_v11_hunk_class(
                "ade-capsule", "file", "/Users/djbclark/Documents/notes.txt", present_djb, absent, base, base
            ),
            "ordinary",
        )
        self.assertEqual(
            self.mod.derive_v11_hunk_class(
                "ade-capsule", "file", "/Users/alice/Documents/thesis.txt", present_djb, absent, base, base
            ),
            "privileged",
        )
        # Ownerless link-writer fails closed to privileged under H5
        self.assertEqual(
            self.mod.derive_v11_hunk_class(
                "ade-capsule", "link-writer", "/Users/djbclark/Documents/tmp*", None, {"writer": "third-party"}, base, base
            ),
            "privileged",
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
        self.assertTrue(
            self.mod._link_writer_conflicts_with_managed_path(
                "/Users/djbclark/.claude/skills/paseo*",
                "/Users/djbclark/.claude/skills/Paseo-screen",
            )
        )
        self.assertTrue(
            self.mod._link_writer_conflicts_with_managed_path(
                "/Users/djbclark/.claude/sk*",
                "/Users/djbclark/.claude/skills/steps",
            )
        )
        self.assertTrue(
            self.mod._link_writer_conflicts_with_managed_path(
                "/Users/djbclark/.claude/skills/steps/vendor*",
                "/Users/djbclark/.claude/skills/steps",
            )
        )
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
        self.assertEqual(
            self.mod.derive_v11_hunk_class(
                "ade-capsule", "file", "/Users/djbclark/Documents/notes.txt", None, ow_file, base, base
            ),
            "privileged",
        )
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
        self.assertTrue(
            self.mod.is_v11_r1_carved_out(
                "ade-capsule", "symlink", "/opt", None, {"state": "present", "owner": "root"}, base, base
            )
        )
        self.assertFalse(
            self.mod.is_v11_r1_carved_out(
                "ade-capsule", "link-writer", "/Users/djbclark/Documents/tmp*", {}, {}, base, base
            )
        )

    def test_apply_diff_pinning_and_refused_path_grammar(self) -> None:
        base = json.loads((REPO_ROOT / "examples" / "v11" / "goal-file-baseline.json").read_text(encoding="utf-8"))

        out: list = []
        res = self.mod._apply_diff_v11(
            base,
            {"coverage_changes": {"ade-capsule": {"old": "undeclared", "new": "not-yet-migrated"}}},
            "diff",
            out,
        )
        self.assertIsNone(res)
        self.assertTrue(any(f.rule == "family (apply)" for f in out))

        out = []
        res = self.mod._apply_diff_v11(
            base,
            {"coverage_changes": {"empty-dom": {"old": "undeclared", "new": "comprehensive"}}},
            "diff",
            out,
        )
        self.assertIsNone(res)
        self.assertTrue(any("declares a domain no hunk populates" in f.message for f in out))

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

    def test_positive_loader_v9_to_v11_migration_and_baseline_standing_grant(self) -> None:
        """Astra R2 M5 + Fable R3 M2: exercise positive loader (`validate_v11_example_set`) on v9->v11 migration."""
        if self.mod.rfc8785 is None or self.mod.Draft202012Validator is None:
            self.skipTest("requires jsonschema/rfc8785 (run via uv run --with ...)")

        schemas, v9_schemas, registry = self.mod.load_v11_schemas()
        v9_base = json.loads((REPO_ROOT / "examples" / "goal-file-baseline.json").read_text(encoding="utf-8"))
        v9_base["schema_version"] = 9
        # Add a covered-signer so the standing-application baseline grant fixture can sign cleanly
        advisor = v9_base["domains"]["device-trust"]["entries"]["advisor-key"]
        owner = next(k for k, v in advisor.items() if v.get("state") == "present" and v.get("role") == "owner")
        covered = next(
            (k for k, v in advisor.items() if v.get("state") == "present" and v.get("role") == "covered-signer"),
            None,
        )
        if covered is None:
            covered = "ed25519:" + "e5" * 32
            advisor[covered] = {"state": "present", "role": "covered-signer"}

        v11_prop = copy.deepcopy(v9_base)
        v11_prop["schema_version"] = 11
        b_raw = self.mod.rfc8785.dumps(v9_base)
        p_raw = self.mod.rfc8785.dumps(v11_prop)
        b_sha = "sha256:" + hashlib.sha256(b_raw).hexdigest()
        p_sha = "sha256:" + hashlib.sha256(p_raw).hexdigest()
        p_hex = hashlib.sha256(p_raw).hexdigest()

        diff = {
            "schema_version": 11,
            "host": v9_base["host"],
            "baseline_sha256": b_sha,
            "proposed_sha256": p_sha,
            "version_bump": {"old": 9, "new": 11},
        }
        rec = {
            "schema_version": 11,
            "record_kind": "per-change",
            "host": v9_base["host"],
            "signer": owner,
            "sig_alg": "ed25519",
            "signature": "sig-placeholder-mig",
            "approval_seq": 1,
            "nonce": "v11-mig-nonce-0123456789",
            "baseline_sha256": b_sha,
            "proposed_sha256": p_sha,
            "briefing_sha256": "sha256:" + "77" * 32,
            "ceremony_class": "baseline",
            "verdict": "accept",
        }
        rej = {
            "schema_version": 11,
            "record_kind": "per-change",
            "host": v9_base["host"],
            "signer": owner,
            "sig_alg": "ed25519",
            "signature": "sig-placeholder-mig-rej",
            "approval_seq": 1,
            "nonce": "v11-mig-nonce-0123456789",
            "baseline_sha256": b_sha,
            "proposed_sha256": p_sha,
            "ceremony_class": "baseline",
            "verdict": "reject",
            "refused": ["version_bump"],
        }
        enr = {
            "schema_version": 11,
            "record_kind": "standing-enrollment",
            "host": v9_base["host"],
            "signer": owner,
            "sig_alg": "ed25519",
            "signature": "sig-placeholder-enr",
            "grant_id": "grant-v11-baseline",
            "generation": 1,
            "grant_state": "active",
            "nonce": "v11-enr-nonce-0123456789",
            "mode": "standing-approval",
            "covered_signers": [covered],
            "class": "baseline",
            "developer_mode": False,
            "not_after": "2027-01-01T00:00:00Z",
        }
        app = {
            "schema_version": 11,
            "record_kind": "standing-application",
            "host": v9_base["host"],
            "signer": covered,
            "sig_alg": "ed25519",
            "signature": "sig-placeholder-app",
            "grant_id": "grant-v11-baseline",
            "generation": 1,
            "application_seq": 1,
            "enrollment_nonce": "v11-enr-nonce-0123456789",
            "baseline_sha256": b_sha,
            "proposed_sha256": p_sha,
            "ceremony_class": "baseline",
        }
        rev = {
            "schema_version": 11,
            "record_kind": "standing-enrollment",
            "host": v9_base["host"],
            "signer": owner,
            "sig_alg": "ed25519",
            "signature": "sig-placeholder-rev",
            "grant_id": "grant-v11-baseline",
            "generation": 2,
            "grant_state": "revoked",
        }
        tuf = json.loads((REPO_ROOT / "examples" / "v11" / "tuf-targets.json").read_text(encoding="utf-8"))
        jam = json.loads((REPO_ROOT / "examples" / "v11" / "job-a-manifest.json").read_text(encoding="utf-8"))
        policy_tuf = tuf["signed"]["targets"]["targets/policy-tree.tar"]
        policy_jam = jam["artifacts"]["targets/policy-tree.tar"]
        tuf["signed"]["targets"] = {
            "targets/policy-tree.tar": policy_tuf,
            "targets/host-mig.goal.json": {"hashes": {"sha256": p_hex}, "length": len(p_raw)},
        }
        jam["artifacts"] = {
            "targets/policy-tree.tar": policy_jam,
            "targets/host-mig.goal.json": {"sha256": p_sha, "length": len(p_raw)},
        }

        with tempfile.TemporaryDirectory() as td:
            tdir = Path(td)
            files = {
                "goal-file-baseline.json": b_raw,
                "goal-file.json": p_raw,
                "goal-diff.json": self.mod.rfc8785.dumps(diff),
                "approval-record.json": self.mod.rfc8785.dumps(rec),
                "approval-record-reject.json": self.mod.rfc8785.dumps(rej),
                "ordinary-goal-file-baseline.json": b_raw,
                "ordinary-goal-file.json": p_raw,
                "ordinary-goal-diff.json": self.mod.rfc8785.dumps(diff),
                "approval-enrollment.json": self.mod.rfc8785.dumps(enr),
                "approval-application.json": self.mod.rfc8785.dumps(app),
                "approval-revocation.json": self.mod.rfc8785.dumps(rev),
                "tuf-targets.json": self.mod.rfc8785.dumps(tuf),
                "job-a-manifest.json": self.mod.rfc8785.dumps(jam),
            }
            for fname, raw in files.items():
                (tdir / fname).write_bytes(raw)
            out: list = []
            self.mod.validate_v11_example_set(tdir, schemas, v9_schemas, registry, out, run_trust_probe=False)
            self.assertEqual(out, [], f"unexpected positive v9->v11 migration findings: {out}")

            # Non-baseline ("ordinary") standing grant covering the same version_bump MUST fail!
            enr_ord = copy.deepcopy(enr)
            enr_ord["class"] = "ordinary"
            app_ord = copy.deepcopy(app)
            app_ord["ceremony_class"] = "ordinary"
            (tdir / "approval-enrollment.json").write_bytes(self.mod.rfc8785.dumps(enr_ord))
            (tdir / "approval-application.json").write_bytes(self.mod.rfc8785.dumps(app_ord))
            out_ord: list = []
            self.mod.validate_v11_example_set(tdir, schemas, v9_schemas, registry, out_ord, run_trust_probe=False)
            self.assertTrue(any(f.rule == "family (ceremony)" for f in out_ord))

    def test_discriminator_rejects_unrelated_and_sibling_schema_errors_and_malformed_baseline(self) -> None:
        """Astra R2 M6 + R3 M2/L3 + Fable R2 L2/R3 M2: strict leaf discriminator rejects top-level AND sibling oneOf errors."""
        if self.mod.Draft202012Validator is None:
            self.skipTest("requires jsonschema (run via uv run --with ...)")
        schemas, v9_schemas, registry = self.mod.load_v11_schemas()
        goal_schema = schemas["goal-file.schema.json"]

        # Astra R3 L3: malformed non-dict JSON document (e.g. array) must not crash schema dispatch
        selected = self.mod._select_example_schema("goal-file-baseline.json", [], schemas, v9_schemas)
        self.assertIs(selected, goal_schema)

        # 1. Exact negative fixture 11 passes discriminator alone
        broken11 = json.loads(
            (REPO_ROOT / "examples" / "v11" / "broken" / "11-file-blob-too-large" / "goal-file.json").read_text(
                encoding="utf-8"
            )
        )
        want_claims = frozenset(
            {
                "path:/domains/ade-capsule/entries/file//Users/djbclark/.local/libexec/ade/mcp-lazy/content/blob/size_bytes",
                "maximum",
            }
        )
        cf_clean: list = []
        self.mod._validate_schema(broken11, goal_schema, "goal-file.schema.json", registry, "case11", cf_clean)
        self.assertEqual(len(cf_clean), 1)
        self.assertTrue(self.mod._check_broken_case_findings(cf_clean, "schema", want_claims))

        # 2. Inject unrelated top-level schema error (`host` bad pattern) -> discriminator MUST REJECT!
        broken11_double = copy.deepcopy(broken11)
        broken11_double["host"] = "not-a-valid-key"
        cf_double: list = []
        self.mod._validate_schema(broken11_double, goal_schema, "goal-file.schema.json", registry, "case11-double", cf_double)
        self.assertGreaterEqual(len(cf_double), 2)
        self.assertFalse(self.mod._check_broken_case_findings(cf_double, "schema", want_claims))

        # 3. Astra R3 M2: inject sibling-field error (`mode: "4755"`) inside the SAME `oneOf` file entry -> MUST REJECT!
        broken11_sibling = copy.deepcopy(broken11)
        broken11_sibling["domains"]["ade-capsule"]["entries"]["file"]["/Users/djbclark/.local/libexec/ade/mcp-lazy"]["mode"] = "4755"
        cf_sibling: list = []
        self.mod._validate_schema(broken11_sibling, goal_schema, "goal-file.schema.json", registry, "case11-sibling", cf_sibling)
        self.assertGreaterEqual(len(cf_sibling), 2)
        self.assertFalse(self.mod._check_broken_case_findings(cf_sibling, "schema", want_claims))

        # 4. Repairing the single intended violation clears all schema findings!
        repaired11 = copy.deepcopy(broken11)
        repaired11["domains"]["ade-capsule"]["entries"]["file"]["/Users/djbclark/.local/libexec/ade/mcp-lazy"]["content"][
            "blob"
        ]["size_bytes"] = 1024
        cf_repaired: list = []
        self.mod._validate_schema(repaired11, goal_schema, "goal-file.schema.json", registry, "case11-fixed", cf_repaired)
        self.assertEqual(cf_repaired, [])

        # 5. Fable R2 L2: U+00AD (soft hyphen), U+061C (Arabic letter mark), and astral noncharacters refused by schema
        base = json.loads((REPO_ROOT / "examples" / "v11" / "goal-file-baseline.json").read_text(encoding="utf-8"))
        for bad_ch in ("\u00ad", "\u061c", "\U0001fffe", "\U0010ffff"):
            probe = copy.deepcopy(base)
            probe["domains"]["ade-capsule"]["entries"]["file"][f"/Users/djbclark/Documents/a{bad_ch}b"] = {
                "state": "absent"
            }
            cf_bad: list = []
            self.mod._validate_schema(probe, goal_schema, "goal-file.schema.json", registry, "bad-char", cf_bad)
            self.assertTrue(cf_bad, f"expected refusal for U+{ord(bad_ch):04X}")

    def test_r1_carveout_includes_all_privileged_symlinks(self) -> None:
        empty = {"domains": {}}
        # 2026-12-02 /steps ruling: ALL privileged symlink hunks join the R1 standing-grant carve-out
        for path, old_e, new_e in (
            (
                "/Users/djbclark/.zshrc",
                None,
                {"state": "present", "owner": "djbclark", "conflict_policy": "refuse", "target": {"dev_path": "/Users/djbclark/src/zshrc"}},
            ),
            (
                "/Library/LaunchDaemons/com.example.plist",
                None,
                {"state": "present", "owner": "root", "conflict_policy": "refuse", "target": {"dev_path": "/opt/foo.plist"}},
            ),
            (
                "/Users/djbclark/Documents/link",
                None,
                {"state": "present", "owner": "djbclark", "conflict_policy": "overwrite", "target": {"dev_path": "/Users/djbclark/src/x"}},
            ),
            (
                "/Users/djbclark/Documents/tombstone",
                None,
                {"state": "absent"},
            ),
        ):
            self.assertTrue(
                self.mod.is_v11_r1_carved_out("dev-links", "symlink", path, old_e, new_e, empty, empty),
                f"expected privileged symlink R1 carve-out for {path}",
            )

        # Ordinary symlink inside owner's home with conflict_policy != overwrite is NOT R1-carved-out
        self.assertFalse(
            self.mod.is_v11_r1_carved_out(
                "dev-links",
                "symlink",
                "/Users/djbclark/Documents/readme-link",
                None,
                {"state": "present", "owner": "djbclark", "conflict_policy": "refuse", "target": {"dev_path": "/Users/djbclark/src/readme.md"}},
                empty,
                empty,
            )
        )

    def test_schema_vs_runtime_v11_contract_differential(self) -> None:
        # Astra R2 M2 + R3 M1/M3 + Fable R3 M1/L1/L2: verify JSON Schema v11 and pure-stdlib
        # v11_contract.validate_v11_goal_structure agree across positive canonical goals, trust rules,
        # null buckets, legacy bodies, per-supervisor unit-writer rules, working_dir cap, and top-level shape!
        if self.mod.Draft202012Validator is None:
            self.skipTest("requires jsonschema (run via uv run --with ...)")
        v11_spec = importlib.util.spec_from_file_location(
            "_tendcf_v11_contract_diff_test", REPO_ROOT / "tools" / "v11_contract.py"
        )
        assert v11_spec is not None and v11_spec.loader is not None
        v11c = importlib.util.module_from_spec(v11_spec)
        sys.modules["_tendcf_v11_contract_diff_test"] = v11c
        v11_spec.loader.exec_module(v11c)
        schemas, _, registry = self.mod.load_v11_schemas()
        goal_schema = schemas["goal-file.schema.json"]

        canon = json.loads((REPO_ROOT / "examples" / "v11" / "goal-file.json").read_text(encoding="utf-8"))
        canon_schema_errs: list = []
        self.mod._validate_schema(canon, goal_schema, "goal-file.schema.json", registry, "canon", canon_schema_errs)
        self.assertEqual(canon_schema_errs, [])
        self.assertEqual(v11c.validate_v11_goal_structure(canon), [])

        cases: list[tuple[str, dict]] = []

        # 1. local_yes_required=true with no present owner advisor-key
        c1 = copy.deepcopy(canon)
        c1["domains"]["device-trust"]["entries"]["advisor-key"] = {
            "ed25519:" + "cc" * 32: {"role": "covered-signer", "state": "present"}
        }
        cases.append(("local_yes_no_owner", c1))

        # 2. local_yes_required=true with advisor-key omitted completely
        c2 = copy.deepcopy(canon)
        del c2["domains"]["device-trust"]["entries"]["advisor-key"]
        cases.append(("local_yes_missing_advisor_key", c2))

        # 3. Explicit null on each device-trust bucket
        for b in ("policy-tree", "trust-policy", "agent", "supervisor", "advisor-key"):
            cn = copy.deepcopy(canon)
            cn["domains"]["device-trust"]["entries"][b] = None
            cases.append((f"null_trust_{b}", cn))

        # 4. Legacy interlock with state=absent or missing fields
        c_il_abs = copy.deepcopy(canon)
        c_il_abs["domains"]["supervision"]["entries"]["interlock"] = {"g1": {"state": "absent"}}
        cases.append(("interlock_absent", c_il_abs))

        c_il_min = copy.deepcopy(canon)
        c_il_min["domains"]["supervision"]["entries"]["interlock"] = {"g1": {"state": "present"}}
        cases.append(("interlock_incomplete", c_il_min))

        # 5. Legacy unit-package without writer (on systemd host)
        c_up = copy.deepcopy(canon)
        c_up["domains"]["device-trust"]["entries"]["supervisor"]["host"]["name"] = "systemd"
        for d in list(c_up["domains"]):
            if d not in ("device-trust", "supervision"):
                del c_up["domains"][d]
        c_up["domains"]["supervision"]["entries"] = {"unit-package": {"nginx": {"state": "present"}}}
        cases.append(("unit_package_missing_writer", c_up))

        # 6. Legacy unit-writer with invalid writer
        c_uw = copy.deepcopy(canon)
        c_uw["domains"]["supervision"]["entries"]["unit-writer"] = {
            "org.tendcf.demo": {"state": "present", "writer": "bogus"}
        }
        cases.append(("unit_writer_invalid", c_uw))

        # 7. Legacy service missing required fields / wrong unit flavour
        c_svc = copy.deepcopy(canon)
        c_svc["domains"]["supervision"]["entries"]["service"] = {
            "org.tendcf.demo": {"state": "present", "unit": {"systemd": {"enabled": True, "restart": "no", "wanted_by": "multi-user.target"}}}
        }
        cases.append(("service_incomplete_and_wrong_sup", c_svc))

        # 8. Top-level extra key / wrong schema_version / invalid host
        c_top = copy.deepcopy(canon)
        c_top["unexpected"] = True
        cases.append(("top_level_extra_key", c_top))

        c_host = copy.deepcopy(canon)
        c_host["host"] = "not-a-key"
        cases.append(("top_level_bad_host", c_host))

        c_sv = copy.deepcopy(canon)
        c_sv["schema_version"] = 9
        cases.append(("top_level_wrong_version", c_sv))

        # 9. Astra R3 M1 + Fable R3 L1/L2: per-supervisor unit-writer conditionals, working_dir > 1024, state entries=null!
        c_null_ent = copy.deepcopy(canon)
        c_null_ent["domains"]["supervision"]["entries"] = None
        cases.append(("state_domain_entries_null", c_null_ent))

        c_wd_long = copy.deepcopy(canon)
        c_wd_long["domains"]["supervision"]["entries"]["service"] = {
            "org.tendcf.demo": {
                "bundle": "demo",
                "command": ["/usr/bin/true"],
                "run_as": "djbclark",
                "state": "present",
                "unit": {"launchd": {"domain": "user-background", "keep_alive": False, "run_at_load": True}},
                "working_dir": "/" + "a" * 1025,
            }
        }
        cases.append(("service_working_dir_over_1024", c_wd_long))

        c_ld_pfx = copy.deepcopy(canon)
        c_ld_pfx["domains"]["supervision"]["entries"]["unit-writer"] = {
            "com.example.*": {"state": "present", "writer": "tendcf-install"}
        }
        cases.append(("launchd_prefix_forbids_tendcf_install", c_ld_pfx))

        c_ld_unit = copy.deepcopy(canon)
        c_ld_unit["domains"]["supervision"]["entries"]["unit-writer"] = {
            "getty@.service": {"state": "present", "writer": "cfengine"}
        }
        cases.append(("launchd_forbids_systemd_template_unit_key", c_ld_unit))

        def _non_launchd_base(sup: str) -> dict:
            d = copy.deepcopy(canon)
            d["domains"]["device-trust"]["entries"]["supervisor"]["host"]["name"] = sup
            for dom_k in list(d["domains"]):
                if dom_k not in ("device-trust", "supervision"):
                    del d["domains"][dom_k]
            return d

        c_sd_pfx = _non_launchd_base("systemd")
        c_sd_pfx["domains"]["supervision"]["entries"] = {
            "unit-writer": {"foo-*": {"state": "present", "writer": "third-party"}}
        }
        cases.append(("systemd_prefix_requires_cfengine", c_sd_pfx))

        c_sd_label = _non_launchd_base("systemd")
        c_sd_label["domains"]["supervision"]["entries"] = {
            "unit-writer": {"org.tendcf.execd": {"state": "present", "writer": "tendcf-install"}}
        }
        cases.append(("systemd_forbids_launchd_label", c_sd_label))

        c_ru_unit = _non_launchd_base("runit")
        c_ru_unit["domains"]["supervision"]["entries"] = {
            "unit-writer": {"ssh.service": {"state": "present", "writer": "cfengine"}}
        }
        cases.append(("runit_forbids_non_prefix_key", c_ru_unit))

        c_ru_inst = _non_launchd_base("runit")
        c_ru_inst["domains"]["supervision"]["entries"] = {
            "unit-writer": {"org.tendcf.*": {"state": "present", "writer": "tendcf-install"}}
        }
        cases.append(("runit_forbids_tendcf_install", c_ru_inst))

        for name, doc in cases:
            with self.subTest(case=name):
                s_errs: list = []
                self.mod._validate_schema(doc, goal_schema, "goal-file.schema.json", registry, name, s_errs)
                r_errs = v11c.validate_v11_goal_structure(doc)
                self.assertTrue(s_errs, f"expected JSON Schema rejection for {name}")
                self.assertTrue(r_errs, f"expected v11_contract rejection for {name}")


    def test_v9_and_v11_check_goal_file_cli_dispatch(self) -> None:
        """PR #161 H2: keyless Gate 3 `tools/schema_lint.py --check-goal-file` validates both v9 and v11 and refuses v10/v12/v11-kinds-in-v9."""
        if self.mod.rfc8785 is None or self.mod.Draft202012Validator is None:
            self.skipTest("requires jsonschema/rfc8785 (run via uv run --with ...)")
        import subprocess
        import tempfile

        lint_script = REPO_ROOT / "tools" / "schema_lint.py"
        with tempfile.TemporaryDirectory() as td:
            tdp = Path(td)
            # 1. Canonical v9 linux canary goal (exact historical v9 shape) -> PASS
            v9_doc = json.loads((REPO_ROOT / "deploy" / "linux" / "canary" / "goal-file.json").read_text(encoding="utf-8"))
            v9_doc["schema_version"] = 9
            v9_path = tdp / "linux-canary-v9.goal.json"
            v9_path.write_bytes(self.mod.rfc8785.dumps(v9_doc))

            # 2. v9 goal sneaking in v11 `file` kind -> REFUSED!
            v9_bad = copy.deepcopy(v9_doc)
            v9_bad["domains"]["supervision"]["entries"]["file"] = {"/Users/alice/x": {"state": "absent"}}
            v9_bad_path = tdp / "v9-with-file.goal.json"
            v9_bad_path.write_bytes(self.mod.rfc8785.dumps(v9_bad))

            # 3. Reserved v10 goal -> REFUSED!
            v10_doc = copy.deepcopy(v9_doc)
            v10_doc["schema_version"] = 10
            v10_path = tdp / "reserved-v10.goal.json"
            v10_path.write_bytes(self.mod.rfc8785.dumps(v10_doc))

            for ok_path in (
                v9_path,
                REPO_ROOT / "deploy" / "linux" / "canary" / "goal-file.json",
                REPO_ROOT / "examples" / "v11" / "goal-file.json",
            ):
                res = subprocess.run(
                    [sys.executable, "-I", str(lint_script), "--check-goal-file", str(ok_path)],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(res.returncode, 0, f"{ok_path}: {res.stdout}\n{res.stderr}")

            for bad_path in (v9_bad_path, v10_path):
                res = subprocess.run(
                    [sys.executable, "-I", str(lint_script), "--check-goal-file", str(bad_path)],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertNotEqual(res.returncode, 0, f"{bad_path} unexpectedly passed schema_lint --check-goal-file")

            # PR #161 R2 L1: relative `../common.schema.json#/$defs/contract_version` inside compat schema MUST be caught!
            lint_spec = importlib.util.spec_from_file_location("_live_schema_lint_l1", lint_script)
            assert lint_spec is not None and lint_spec.loader is not None
            lint_mod = importlib.util.module_from_spec(lint_spec)
            sys.modules["_live_schema_lint_l1"] = lint_mod
            lint_spec.loader.exec_module(lint_mod)
            lint_mod.findings.clear()
            bad_compat = {
                "$id": "https://github.com/frdminc/tendcf/schema/compat/goal-file-v9.schema.json",
                "properties": {"x": {"$ref": "../common.schema.json#/$defs/contract_version"}},
            }
            lint_mod.check_goal_file_forbidden_refs({"goal-file.schema.json": bad_compat})
            self.assertTrue(
                any("contract_version" in str(f) for f in lint_mod.findings),
                f"expected forbidden-ref finding for relative compat $ref, got {lint_mod.findings!r}",
            )
            lint_mod.findings.clear()


if __name__ == "__main__":
    unittest.main()
