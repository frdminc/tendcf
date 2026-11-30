"""Rebuild evidence (issue #137): same inputs, separate directories and caches.

Drives the scenarios of `scripts/rebuild_evidence.py` against the in-tree
compiler. Two attempts here are two directories on one machine: process and
filesystem isolation, not independent builders. The hosted comparison lives in
`.github/workflows/evidence-rebuild.yml`.

Cache hardening itself (owner, ACL, mount and race refusals) is covered by
`test_input_cache_and_lock_cli.py` and is not repeated here.
"""

from __future__ import annotations

import copy
import importlib.util
import sys
from pathlib import Path

import pytest

COMPILER = Path(__file__).resolve().parents[1]
_SPEC = importlib.util.spec_from_file_location(
    "rebuild_evidence", COMPILER / "scripts" / "rebuild_evidence.py"
)
assert _SPEC is not None and _SPEC.loader is not None
ev = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(ev)

# Written out here, not derived from the runner, so a changed expectation in the
# runner cannot silently change what this test accepts.
CORRUPTIONS = ("flipped-byte", "substituted-tree", "extra-file", "missing-file", "mode-change")
OBSERVED = {
    "cold.verify": "refused",
    "cold.compile": "refused",
    "cold.import-missing-origin": "refused",
    "baseline.compile": "accepted",
    "origin-gone.compile": "accepted",
    "origin-gone.reimport": "refused",
    **{f"{c}.compile": "refused" for c in CORRUPTIONS},
    **{f"{c}.import-missing-origin": "refused" for c in CORRUPTIONS},
    **{f"{c}.import-wrong-origin": "refused" for c in CORRUPTIONS},
    **{f"{c}.import-good-origin": "repaired" for c in CORRUPTIONS},
    **{f"{c}.compile-after": "accepted" for c in CORRUPTIONS},
    "symlinked-entry.compile": "refused",
    "symlinked-entry.import-good-origin": "refused",
    "symlinked-entry.compile-after": "refused",
    "lock-wrong-tree.compile": "refused",
    "lock-wrong-tree.import": "refused",
    "renamed-entry.compile": "refused",
    # Offline compile binds the tree digest only; the commit id is an import check.
    "lock-wrong-rev.import": "refused",
    "lock-wrong-rev.verify": "accepted",
    "lock-wrong-rev.compile": "accepted",
}


def _attempt(work: Path) -> "ev.Attempt":
    work.mkdir()
    att = ev.Attempt(work, COMPILER.parent, [sys.executable, "-B"], ev.isolated_env(work))
    att.example_compile()
    att.pinned_input_cases()
    return att


@pytest.fixture(scope="module")
def attempts(tmp_path_factory: pytest.TempPathFactory) -> list:
    root = tmp_path_factory.mktemp("evidence")
    return [_attempt(root / "attempt-1"), _attempt(root / "attempt-2")]


def test_two_isolated_attempts_agree_on_every_digest(attempts: list) -> None:
    first, second = attempts
    assert first.failures() == [] and second.failures() == []
    assert first.digests == second.digests
    assert all(first.digests.values())
    assert first.digests["foreign_tree"] == ev.EXPECTED_FOREIGN_TREE
    assert first.env["XDG_CACHE_HOME"] != second.env["XDG_CACHE_HOME"]
    # The pinned-input output is not the public example's output.
    assert first.digests["pinned_goal"] != first.digests["example_goal"]


def test_cache_outcomes_match_the_stated_table(attempts: list) -> None:
    for att in attempts:
        rows = {c["id"]: c for c in att.cases}
        assert {k: rows[k]["observed"] for k in OBSERVED} == OBSERVED
        for row in rows.values():
            if row["observed"] == "refused" and row["command"] != "check":
                assert row["reason_matched"] is True, row
                assert row["cache_changed"] is False and row["output_sha256"] is None, row


def test_control_a_refusal_for_the_wrong_reason_fails_the_attempt(tmp_path: Path) -> None:
    att = ev.Attempt(tmp_path, COMPILER.parent, [sys.executable, "-B"],
                     ev.isolated_env(tmp_path))
    row = att.case("control", "refused", ["lock", "verify", "--site", str(tmp_path / "none")],
                   cache=tmp_path / "cache", tree="0" * 40, reason=ev.MISMATCH)
    assert row["observed"] == "refused" and row["reason_matched"] is False
    assert att.failures() == ["control"]
    with pytest.raises(ValueError, match="a reason goes with"):
        att.case("no-reason", "refused", ["lock", "verify"], cache=tmp_path / "cache",
                 tree="0" * 40)


def test_classify_does_not_call_a_partial_failure_a_refusal() -> None:
    tree = "a" * 40
    old = {tree: "dir", f"{tree}/services.yml": "-:old"}
    new = {tree: "dir", f"{tree}/services.yml": "-:new"}
    kept = {**new, f".corrupt-{tree[:12]}-1": "dir"}
    assert ev.classify(0, False, old, kept, tree) == "repaired"
    assert ev.classify(1, False, old, old, tree) == "refused"
    assert ev.classify(1, True, old, old, tree).startswith("unexpected:")
    assert ev.classify(1, False, old, new, tree).startswith("unexpected:")
    # Overwritten in place with no quarantined copy is not reported as a repair.
    assert ev.classify(0, False, old, new, tree) == "accepted"


def _record(label: str, machine: str) -> dict:
    return {
        "schema": ev.RECORD_SCHEMA,
        "runner_sha256": "r",
        "pinned_rev": ev.PINNED_REV,
        "builder": {"label": label, "provider": "local", "system": "Linux", "machine": machine},
        "attempts": [{
            "attempt": 1, "outcome": "pass", "inputs": {"tree": "t"},
            "digests": {"pinned_goal": "g"},
            "cases": [{"id": "baseline.compile", "observed": "accepted"}],
        }],
    }


def test_compare_needs_two_distinct_builders_and_equal_digests() -> None:
    a, b = _record("a", "x86_64"), _record("b", "aarch64")
    assert ev.compare([a, b])["agreement"] is True
    assert ev.compare([a])["agreement"] is False
    twin = _record("b", "x86_64")  # a second label on the same machine
    assert ev.compare([a, twin])["agreement"] is False

    for mutate in (
        lambda r: r["attempts"][0]["digests"].update(pinned_goal="other"),
        lambda r: r["attempts"][0]["digests"].update(pinned_goal=None),
        lambda r: r["attempts"][0]["inputs"].update(tree="other"),
        lambda r: r["attempts"][0].update(outcome="fail"),
        lambda r: r["attempts"][0]["cases"][0].update(observed="refused"),
        lambda r: r.update(attempts=[]),
        lambda r: r.update(runner_sha256="other"),
    ):
        changed = copy.deepcopy(b)
        mutate(changed)
        assert ev.compare([a, changed])["agreement"] is False


def test_compare_separates_a_failed_probe_from_differing_output() -> None:
    """Regression for run 46336960638: one network probe failed, outputs matched."""
    a, b = _record("a", "x86_64"), _record("b", "aarch64")

    def fail(record: dict, case_id: str, message: str) -> dict:
        changed = copy.deepcopy(record)
        att = changed["attempts"][0]
        att.update(outcome="fail", failed_cases=[case_id])
        row = {"id": case_id, "command": "lock fetch", "observed": "refused", "message": message}
        if case_id.startswith("network."):
            att["cases"].append(row)
        else:
            att["cases"][0].update(row)
        return changed

    probe = "network.fetch-public-tendcf-pin"
    for message, kind in (
        ("ERROR: [Errno 39] Directory not empty: 'objects'", "unexpected-command-result"),
        ("ERROR: git fetch failed (exit 128): fatal: unable to access", "input-unavailable"),
    ):
        result = ev.compare([a, fail(b, probe, message)])
        assert result["agreement"] is False and result["outputs_agree"] is True
        assert [(f["case"], f["kind"]) for f in result["failures"]] == [(probe, kind)]

    # The same failed probe does not hide a real digest difference.
    differing = fail(b, probe, "git fetch failed")
    differing["attempts"][0]["digests"]["pinned_goal"] = "other"
    assert ev.compare([a, differing])["outputs_agree"] is False
    # A failed offline case is never "outputs agree".
    assert ev.compare([a, fail(b, "baseline.compile", "boom")])["outputs_agree"] is False
    assert ev.compare([a])["outputs_agree"] is False

