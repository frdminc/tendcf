"""Pure-stdlib unit tests (`python3 -I -S -B -W error`) for `_get_v11_contract()` caching in `tools/tuf_release.py`."""

from __future__ import annotations

import importlib.util
import json
import shutil
import subprocess
import sys
import tempfile
import types
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

REPO = Path(__file__).resolve().parents[2]
TOOLS_DIR = REPO / "tools"


class TestTufReleaseContractCache(unittest.TestCase):
    def _load_fresh_tuf(self, module_name: str, path: Path | None = None) -> Any:
        target = path if path is not None else (TOOLS_DIR / "tuf_release.py")
        prior_v11 = sys.modules.get("_tendcf_v11_contract")
        had_v11 = "_tendcf_v11_contract" in sys.modules

        def _restore() -> None:
            sys.modules.pop(module_name, None)
            if had_v11:
                sys.modules["_tendcf_v11_contract"] = prior_v11  # type: ignore[assignment]
            else:
                sys.modules.pop("_tendcf_v11_contract", None)

        self.addCleanup(_restore)
        spec = importlib.util.spec_from_file_location(module_name, target)
        self.assertIsNotNone(spec)
        assert spec is not None and spec.loader is not None
        mod = importlib.util.module_from_spec(spec)
        sys.modules[module_name] = mod
        spec.loader.exec_module(mod)
        return mod

    def _load_example_v11_goal_and_targets(self, tuf_mod: Any) -> tuple[bytes, dict[str, Any], dict[str, Any]]:
        goal_raw = (REPO / "examples" / "v11" / "goal-file.json").read_bytes()
        goal_doc = json.loads(goal_raw)
        tuf_doc = json.loads((REPO / "examples" / "v11" / "tuf-targets.json").read_text(encoding="utf-8"))
        tmap = {
            tpath: tuf_mod.VerifiedTargetEntry(
                path=tpath,
                length=entry["length"],
                sha256=entry["hashes"]["sha256"],
            )
            for tpath, entry in tuf_doc["signed"]["targets"].items()
        }
        pin_hex = goal_doc["domains"]["device-trust"]["entries"]["policy-tree"]["tree"]["sha256"].split(":", 1)[1]
        tmap["targets/policy-tree.tar"] = tuf_mod.VerifiedTargetEntry(
            path="targets/policy-tree.tar",
            length=tmap["targets/policy-tree.tar"].length,
            sha256=pin_hex,
        )
        return goal_raw, goal_doc, tmap

    def test_cold_import_is_lazy_and_memoizes_single_load(self) -> None:
        tuf = self._load_fresh_tuf("_tendcf_test_tuf_cache_memo")
        self.assertIsNone(tuf._V11_CONTRACT_CACHE)

        with mock.patch.object(tuf, "_load_sibling_tool", wraps=tuf._load_sibling_tool) as wrapped_loader:
            first = tuf._get_v11_contract()
            self.assertIsNotNone(first)
            self.assertIs(tuf._V11_CONTRACT_CACHE, first)
            self.assertTrue(hasattr(first, "validate_v11_goal_structure"))
            for _ in range(10):
                self.assertIs(tuf._get_v11_contract(), first)
            wrapped_loader.assert_called_once_with("_tendcf_v11_contract", "v11_contract.py")

    def test_ignores_preexisting_decoy_in_sys_modules(self) -> None:
        tuf = self._load_fresh_tuf("_tendcf_test_tuf_cache_decoy")
        decoy = types.ModuleType("_tendcf_v11_contract")
        decoy.__file__ = "/nonexistent/decoy_v11_contract.py"
        sys.modules["_tendcf_v11_contract"] = decoy

        loaded = tuf._get_v11_contract()
        self.assertIsNot(loaded, decoy)
        self.assertEqual(Path(loaded.__file__).resolve(), (TOOLS_DIR / "v11_contract.py").resolve())
        self.assertIs(tuf._get_v11_contract(), loaded)

    def test_repeated_verify_v11_goal_targets_loads_and_compiles_once(self) -> None:
        tuf = self._load_fresh_tuf("_tendcf_test_tuf_cache_verify")
        goal_raw, goal_doc, tmap = self._load_example_v11_goal_and_targets(tuf)

        with mock.patch.object(tuf, "_load_sibling_tool", wraps=tuf._load_sibling_tool) as wrapped_loader:
            expected: tuple[str, ...] | None = None
            for _ in range(12):
                required = tuf.verify_v11_goal_targets(goal_doc, tmap, goal_raw=goal_raw)
                if expected is None:
                    expected = required
                self.assertEqual(required, expected)
            self.assertEqual(len(expected or ()), 2)
            wrapped_loader.assert_called_once_with("_tendcf_v11_contract", "v11_contract.py")

        # Also prove in a clean `-I -S -B` subprocess via CPython audit events that
        # `v11_contract.py` is compiled 0 times on import and strictly once across
        # repeated `verify_v11_goal_targets` invocations.
        probe = (
            "import importlib.util, json, pathlib, sys\n"
            "repo = pathlib.Path(sys.argv[1])\n"
            "v11_file = str((repo / 'tools' / 'v11_contract.py').resolve())\n"
            "compiles = []\n"
            "def hook(event, args):\n"
            "    if event == 'compile' and len(args) >= 2 and str(args[1]) == v11_file:\n"
            "        compiles.append(str(args[1]))\n"
            "sys.addaudithook(hook)\n"
            "spec = importlib.util.spec_from_file_location('_probe_tuf', repo / 'tools' / 'tuf_release.py')\n"
            "tuf = importlib.util.module_from_spec(spec)\n"
            "sys.modules['_probe_tuf'] = tuf\n"
            "spec.loader.exec_module(tuf)\n"
            "assert len(compiles) == 0, f'expected lazy import, got {compiles}'\n"
            "goal_raw = (repo / 'examples' / 'v11' / 'goal-file.json').read_bytes()\n"
            "goal_doc = json.loads(goal_raw)\n"
            "tuf_doc = json.loads((repo / 'examples' / 'v11' / 'tuf-targets.json').read_text(encoding='utf-8'))\n"
            "tmap = {\n"
            "    tp: tuf.VerifiedTargetEntry(path=tp, length=e['length'], sha256=e['hashes']['sha256'])\n"
            "    for tp, e in tuf_doc['signed']['targets'].items()\n"
            "}\n"
            "pin_hex = goal_doc['domains']['device-trust']['entries']['policy-tree']['tree']['sha256'].split(':', 1)[1]\n"
            "tmap['targets/policy-tree.tar'] = tuf.VerifiedTargetEntry(\n"
            "    path='targets/policy-tree.tar', length=tmap['targets/policy-tree.tar'].length, sha256=pin_hex\n"
            ")\n"
            "mods = [tuf._get_v11_contract() for _ in range(5)]\n"
            "for _ in range(15):\n"
            "    req = tuf.verify_v11_goal_targets(goal_doc, tmap, goal_raw=goal_raw)\n"
            "    assert len(req) == 2\n"
            "assert all(m is mods[0] for m in mods)\n"
            "assert len(compiles) == 1, f'expected 1 compile of v11_contract.py, got {len(compiles)}'\n"
            "print('AUDIT_COMPILE_ONCE_OK')\n"
        )
        res = subprocess.run(
            [sys.executable, "-I", "-S", "-B", "-W", "error", "-c", probe, str(REPO)],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(res.returncode, 0, f"stdout={res.stdout}\nstderr={res.stderr}")
        self.assertIn("AUDIT_COMPILE_ONCE_OK", res.stdout)

    def test_missing_v11_contract_fails_closed_without_poisoning_cache(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            bundle_dir = Path(td)
            for fname in ("tuf_release.py", "projector.py", "approval_enforce.py"):
                shutil.copy2(TOOLS_DIR / fname, bundle_dir / fname)

            probe = (
                "import importlib.util, json, pathlib, shutil, sys\n"
                "bdir = pathlib.Path(sys.argv[1])\n"
                "repo = pathlib.Path(sys.argv[2])\n"
                "spec = importlib.util.spec_from_file_location('_v9_tuf', bdir / 'tuf_release.py')\n"
                "tuf = importlib.util.module_from_spec(spec)\n"
                "sys.modules['_v9_tuf'] = tuf\n"
                "spec.loader.exec_module(tuf)\n"
                "assert tuf._V11_CONTRACT_CACHE is None\n"
                "goal_doc = json.loads((repo / 'examples' / 'v11' / 'goal-file.json').read_bytes())\n"
                "tmap = {'targets/policy-tree.tar': tuf.VerifiedTargetEntry(path='targets/policy-tree.tar', length=1, sha256='00' * 32)}\n"
                "try:\n"
                "    tuf.verify_v11_goal_targets(goal_doc, tmap)\n"
                "    raise SystemExit('expected TufReleaseError when v11_contract.py is absent')\n"
                "except tuf.TufReleaseError as exc:\n"
                "    assert 'v11_contract.py' in str(exc), exc\n"
                "assert tuf._V11_CONTRACT_CACHE is None\n"
                "assert '_tendcf_v11_contract' not in sys.modules\n"
                "shutil.copy2(repo / 'tools' / 'v11_contract.py', bdir / 'v11_contract.py')\n"
                "loaded = tuf._get_v11_contract()\n"
                "assert tuf._V11_CONTRACT_CACHE is loaded\n"
                "assert tuf._get_v11_contract() is loaded\n"
                "print('MISSING_V11_FAIL_CLOSED_OK')\n"
            )
            res = subprocess.run(
                [sys.executable, "-I", "-S", "-B", "-W", "error", "-c", probe, str(bundle_dir), str(REPO)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res.returncode, 0, f"stdout={res.stdout}\nstderr={res.stderr}")
            self.assertIn("MISSING_V11_FAIL_CLOSED_OK", res.stdout)


if __name__ == "__main__":
    unittest.main()
