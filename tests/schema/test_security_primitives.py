# SPDX-FileCopyrightText: 2026 Freedom Included / Daniel Joseph Barnhart Clark
# SPDX-License-Identifier: GPL-3.0-or-later
"""Pure-stdlib unit, parity, and mirror tests for tools/_security_primitives.py (#284).

Runs under `python3 -I -S -W error -m unittest` (zero third-party deps) as well
as `pytest`. Verifies:
  1. Byte-for-byte identity between `tools/_security_primitives.py` and
     `compiler/tendcf/_security_primitives.py` (plugin-layout.md §4 boundary).
  2. Exact behavioral and constant parity with `tools/v11_contract.py` (which
     stays self-contained inside the 6-file AST-pinned validator bundle).
  3. Exact contract behavior for every shared primitive (`rel_hits_home_floor`,
     `canonical_casefold`, `darwin_norm_key`, `is_exact_int`,
     `reject_json_constant`, `reject_duplicate_keys`,
     `has_c0_c1_surrogate_or_line_sep`, `canonical_sha256`, `load_sibling_tool`).
"""

from __future__ import annotations

import enum
import hashlib
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
TOOLS_SP = REPO_ROOT / "tools" / "_security_primitives.py"
COMPILER_SP = REPO_ROOT / "compiler" / "tendcf" / "_security_primitives.py"
V11_CONTRACT = REPO_ROOT / "tools" / "v11_contract.py"


def _load_module(mod_name: str, path: Path) -> Any:
    existing = sys.modules.get(mod_name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(mod_name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load {path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[mod_name] = mod
    try:
        spec.loader.exec_module(mod)
    except BaseException:
        sys.modules.pop(mod_name, None)
        raise
    return mod


SP = _load_module("_test_tendcf_security_primitives", TOOLS_SP)
V11C = _load_module("_test_tendcf_v11_contract", V11_CONTRACT)


class _CustomInt(int):
    pass


class _SampleIntEnum(enum.IntEnum):
    ONE = 1


class TestSecurityPrimitivesParity(unittest.TestCase):
    def test_compiler_mirror_is_byte_identical(self) -> None:
        self.assertTrue(TOOLS_SP.is_file() and not TOOLS_SP.is_symlink())
        self.assertTrue(COMPILER_SP.is_file() and not COMPILER_SP.is_symlink())
        self.assertEqual(TOOLS_SP.read_bytes(), COMPILER_SP.read_bytes())

    def test_isolated_stdlib_import(self) -> None:
        proc = subprocess.run(
            [
                sys.executable,
                "-I",
                "-S",
                "-W",
                "error",
                "-c",
                (
                    "import importlib.util, pathlib; "
                    f"p = pathlib.Path({str(TOOLS_SP)!r}); "
                    "s = importlib.util.spec_from_file_location('_sp', p); "
                    "m = importlib.util.module_from_spec(s); "
                    "s.loader.exec_module(m); "
                    "assert m.is_exact_int(7) and not m.is_exact_int(True)"
                ),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, f"stdout={proc.stdout!r} stderr={proc.stderr!r}")

    def test_home_floor_parity_with_v11_contract(self) -> None:
        self.assertEqual(SP.HOME_PRIVILEGED_RELPATHS_FOLDED, V11C.HOME_PRIVILEGED_RELPATHS_FOLDED)
        self.assertEqual(SP.DARWIN_DATA_VOLUME_PREFIX, V11C.DARWIN_DATA_VOLUME_PREFIX)
        samples = [
            "",
            ".ssh",
            ".ssh/authorized_keys",
            ".ssh-other",
            ".claude",
            ".claude/skills",
            ".claude/skills/foo",
            ".claude/other",
            ".claude2/skills",
            "library",
            "library/launchagents",
            "library/launchagents/com.example.plist",
            "library/preferences",
            ".config",
            ".config/git/config",
            ".config/fish/config.fish",
            ".config/mise/config.toml",
            ".local",
            ".local/bin/tool",
            ".local/state",
            ".local/state/tendcf/state.json",
            ".local/share/app",
            "agents.md",
            "claude.md",
            "docs/readme.md",
        ]
        for rel in samples:
            with self.subTest(rel=rel):
                self.assertEqual(SP.rel_hits_home_floor(rel), V11C._rel_hits_home_floor(rel))
        self.assertTrue(SP.rel_hits_home_floor(""))
        self.assertTrue(SP.rel_hits_home_floor(".ssh/id_ed25519"))
        self.assertTrue(SP.rel_hits_home_floor(".local"))
        self.assertFalse(SP.rel_hits_home_floor(".config/mise/config.toml"))
        self.assertFalse(SP.rel_hits_home_floor(".ssh-other/foo"))

    def test_canonical_casefold_and_darwin_norm_key_parity(self) -> None:
        texts = [
            "Hello/World",
            "\u0390",
            "\u03aa\u0301",
            "caf\u00e9",
            "cafe\u0301",
            "Stra\u00dfe",
            "STRASSE",
            "Library/LaunchAgents",
        ]
        for t in texts:
            with self.subTest(text=t):
                self.assertEqual(SP.canonical_casefold(t), V11C._canonical_casefold(t))
        # APFS equivalence closure check
        self.assertEqual(SP.canonical_casefold("\u0390"), SP.canonical_casefold("\u03aa\u0301"))

        paths = [
            "/etc",
            "/etc/hosts",
            "/etcetera/foo",
            "/var/log/system.log",
            "/tmp/work",
            "/System/Volumes/Data/etc/ssh/sshd_config",
            "/System/Volumes/Data/Users/Alice/Library/LaunchAgents",
            "/System/Volumes/Data",
            "/Users/Alice/cafe\u0301",
            "/Users/Alice/caf\u00e9",
            "/private/etc/hosts",
        ]
        for p in paths:
            with self.subTest(path=p):
                self.assertEqual(SP.darwin_norm_key(p), V11C.darwin_norm_key(p))
        self.assertEqual(
            SP.darwin_norm_key("/System/Volumes/Data/etc/hosts"),
            "/private/etc/hosts",
        )
        self.assertEqual(SP.darwin_norm_key("/etcetera"), "/etcetera")

    def test_is_exact_int(self) -> None:
        self.assertTrue(SP.is_exact_int(0))
        self.assertTrue(SP.is_exact_int(-1))
        self.assertTrue(SP.is_exact_int((1 << 53) - 1))
        self.assertFalse(SP.is_exact_int(True))
        self.assertFalse(SP.is_exact_int(False))
        self.assertFalse(SP.is_exact_int(1.0))
        self.assertFalse(SP.is_exact_int("1"))
        self.assertFalse(SP.is_exact_int(None))
        self.assertFalse(SP.is_exact_int(_CustomInt(5)))
        self.assertFalse(SP.is_exact_int(_SampleIntEnum.ONE))

    def test_reject_json_constant(self) -> None:
        for tok in ("NaN", "Infinity", "-Infinity"):
            with (
                self.subTest(tok=tok),
                self.assertRaisesRegex(ValueError, f"non-standard JSON constant {tok!r} is forbidden"),
            ):
                json.loads(f'{{"x": {tok}}}', parse_constant=SP.reject_json_constant)

    def test_reject_duplicate_keys(self) -> None:
        parsed = json.loads('{"a": 1, "b": {"c": 2}}', object_pairs_hook=SP.reject_duplicate_keys)
        self.assertEqual(parsed, {"a": 1, "b": {"c": 2}})
        with self.assertRaisesRegex(ValueError, "duplicate JSON key 'a'"):
            json.loads('{"a": 1, "a": 2}', object_pairs_hook=SP.reject_duplicate_keys)
        with self.assertRaisesRegex(ValueError, "duplicate JSON key 'k'"):
            json.loads('{"outer": {"k": 1, "k": 2}}', object_pairs_hook=SP.reject_duplicate_keys)

    def test_has_c0_c1_surrogate_or_line_sep(self) -> None:
        for bad in ("\x00", "\n", "\r", "\t", "\x1f", "\x7f", "\x80", "\x85", "\x9f", "\ud800", "\udfff", "\u2028", "\u2029"):
            with self.subTest(bad=repr(bad)):
                self.assertTrue(SP.has_c0_c1_surrogate_or_line_sep(f"ok{bad}ok"))
        for ok in ("", "hello world", "café", "日本語", "a/b-c_1.2"):
            with self.subTest(ok=repr(ok)):
                self.assertFalse(SP.has_c0_c1_surrogate_or_line_sep(ok))

    def test_canonical_sha256(self) -> None:
        doc = {"b": 1, "a": 2}

        def dumps(obj: Any) -> bytes:
            return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")

        expected = "sha256:" + hashlib.sha256(dumps(doc)).hexdigest()
        self.assertEqual(SP.canonical_sha256(doc, dumps), expected)

    def test_load_sibling_tool_guards(self) -> None:
        for bad_name in ("../x.py", "a/b.py", "a\\b.py", "", "foo-bar.py", "foo.txt"):
            with self.subTest(bad_name=bad_name), self.assertRaises(ValueError):
                SP.load_sibling_tool(TOOLS_SP, "_bad_mod", bad_name)

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            anchor = root / "anchor.py"
            anchor.write_text("# anchor\n", encoding="utf-8")
            real_sib = root / "real_sib.py"
            real_sib.write_text("VALUE = 42\n", encoding="utf-8")
            link_sib = root / "link_sib.py"
            os.symlink(real_sib, link_sib)

            mod = SP.load_sibling_tool(anchor, "_test_loaded_sib", "real_sib.py", use_cache=False, require_regular=True)
            try:
                self.assertEqual(mod.VALUE, 42)
            finally:
                sys.modules.pop("_test_loaded_sib", None)

            with self.assertRaises(RuntimeError):
                SP.load_sibling_tool(anchor, "_test_link_sib", "link_sib.py", use_cache=False, require_regular=True)
            self.assertNotIn("_test_link_sib", sys.modules)

            broken_sib = root / "broken_sib.py"
            broken_sib.write_text("raise RuntimeError('boom')\n", encoding="utf-8")
            with self.assertRaises(RuntimeError):
                SP.load_sibling_tool(anchor, "_test_broken_sib", "broken_sib.py", use_cache=False)
            self.assertNotIn("_test_broken_sib", sys.modules)


if __name__ == "__main__":
    unittest.main()
