"""Runs the issue #205 end-to-end handoff suite (`tests/release/test_issue205_verify_patch_handoff.py`) under the
compiler's pytest job, which has the third-party dependencies (`rfc8785`, `jsonschema`, `pyyaml`, `pytest`) that
the stdlib-only `python3 -I -S -m unittest discover -s tests/release` job lacks (it skips there)."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

_PATH = Path(__file__).resolve().parents[2] / "tests" / "release" / "test_issue205_verify_patch_handoff.py"
_NAME = "_i205_e2e_suite"
_spec = importlib.util.spec_from_file_location(_NAME, _PATH)
assert _spec is not None and _spec.loader is not None
_mod = importlib.util.module_from_spec(_spec)
sys.modules[_NAME] = _mod
_spec.loader.exec_module(_mod)

VerifyPatchHandoffTests = _mod.VerifyPatchHandoffTests
CliFlagTests = _mod.CliFlagTests
