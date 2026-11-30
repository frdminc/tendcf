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
import os
import re
import subprocess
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
    "empty.verify": "refused",
    "empty.compile": "refused",
    "empty.import-missing-origin": "refused",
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
    old = {".": "dir", tree: "dir", f"{tree}/services.yml": "644:old"}
    new = {**old, f"{tree}/services.yml": "644:new"}

    def run(rc: int, output: str | None, after: dict, read_only: bool = False) -> str:
        return ev.classify(rc, output, old, after, tree, read_only=read_only)

    assert run(0, None, old) == "accepted"
    assert run(1, None, old) == "refused"
    assert run(1, "missing", old) == "refused"
    for result in (run(1, "present", old), run(1, "empty", old), run(1, None, new)):
        assert result.startswith("unexpected:failed-but-left-effects")


def test_repaired_requires_the_old_entry_kept_byte_for_byte() -> None:
    """F4: a quarantine name alone does not show the old bytes survived."""
    tree = "a" * 40
    quarantine = f".corrupt-{tree[:12]}-0123"
    old = {".": "dir", tree: "dir", f"{tree}/services.yml": "644:old"}
    new = {**old, f"{tree}/services.yml": "644:new"}
    kept = {**new, quarantine: "dir", f"{quarantine}/services.yml": "644:old"}

    def run(after: dict) -> str:
        return ev.classify(0, None, old, after, tree, read_only=False)

    assert run(kept) == "repaired"
    for after in (
        new,  # overwritten in place
        {**new, quarantine: "dir"},  # empty quarantine
        {**kept, f"{quarantine}/services.yml": "644:other"},
        {**kept, f"{quarantine}/services.yml": "755:old"},
        {**kept, f"{quarantine}/extra": "644:x"},
        {".": "dir"},  # deleted
    ):
        assert run(after).startswith("unexpected:old-entry-not-preserved"), after
    # A quarantine that was already there before the command is not evidence.
    stale = {**old, quarantine: "dir", f"{quarantine}/services.yml": "644:old"}
    assert ev.classify(0, None, stale, {**stale, **new}, tree,
                       read_only=False).startswith("unexpected:")


class _Scripted(ev.Attempt):
    """An attempt whose compiler command is replaced by `script(argv)`; git is real."""

    def __init__(self, work: Path, script) -> None:
        super().__init__(work, COMPILER.parent, [sys.executable, "-B"], ev.isolated_env(work))
        self.script = script

    def run(self, argv: list[str], *, cwd: Path | None = None) -> subprocess.CompletedProcess:
        if ev.CLI not in argv:
            return super().run(argv, cwd=cwd)
        rc, stderr = self.script(argv)
        return subprocess.CompletedProcess(argv, rc, "", stderr)


def _linked_cache(root: Path) -> tuple[Path, Path, str]:
    tree = "b" * 40
    real = root / "outside"
    real.mkdir()
    (real / "services.yml").write_text("original\n")
    cache = root / "cache"
    cache.mkdir()
    (cache / tree).symlink_to(real)
    return cache, real, tree


@pytest.mark.parametrize("damage", ["write", "delete", "add", "chmod", "none"])
def test_refusal_checks_the_far_side_of_a_symlinked_entry(tmp_path: Path, damage: str) -> None:
    """F2: a write through the link, outside the cache root, is not a clean refusal."""
    cache, real, tree = _linked_cache(tmp_path)

    def script(argv: list[str]) -> tuple[int, str]:
        target = real / "services.yml"
        if damage == "write":
            target.write_text("changed\n")
        elif damage == "delete":
            target.unlink()
        elif damage == "add":
            (real / "new").write_text("x")
        elif damage == "chmod":
            os.chmod(target, 0o700)
        return 2, "refusing"

    (tmp_path / "work").mkdir()
    att = _Scripted(tmp_path / "work", script)
    row = att.case("link", "refused", ["lock", "cache-input"], cache=cache, tree=tree,
                   reason="refusing")
    if damage == "none":
        assert row["observed"] == "refused" and att.failures() == []
    else:
        assert row["observed"].startswith("unexpected:") and att.failures() == ["link"]


def test_creating_a_missing_cache_directory_is_a_change(tmp_path: Path) -> None:
    """F3: a missing cache and an empty cache are different observations."""
    cache = tmp_path / "cache"
    missing = ev.snapshot(cache)
    cache.mkdir()
    assert missing == {} and ev.snapshot(cache) != missing
    cache.rmdir()
    work = tmp_path / "work"
    work.mkdir()
    att = _Scripted(work, lambda argv: (cache.mkdir(), (2, "no"))[1])
    row = att.case("cold", "refused", ["lock", "cache-input"], cache=cache, tree="c" * 40,
                   reason="no")
    assert row["observed"].startswith("unexpected:") and att.failures() == ["cold"]


def test_cold_and_empty_caches_are_both_exercised(attempts: list) -> None:
    """F3: the two refusals come from different states and say so."""
    att = attempts[0]
    rows = {c["id"]: c for c in att.cases}
    assert not (att.work / "cache-cold").exists()
    assert (att.work / "cache-empty").is_dir()
    assert "cannot open offline input cache directory" in rows["cold.compile"]["message"]
    assert "cannot open offline input cache directory" not in rows["empty.compile"]["message"]
    assert "not cached at" in rows["empty.compile"]["message"]
    assert rows["empty.cache-still-empty"]["observed"] == "true"
    assert rows["baseline.goal-omits-input-rev"]["observed"] == "true"  # F7


@pytest.mark.parametrize(
    ("case", "writes", "touches_cache", "observed"),
    [
        ("compile", "goal", False, "accepted"),
        ("compile", None, False, "unexpected:no-output"),
        ("compile", "", False, "unexpected:no-output"),
        ("compile", "goal", True, "unexpected:read-only-command-changed-cache"),
        ("lock verify", None, True, "unexpected:read-only-command-changed-cache"),
    ],
)
def test_accepted_needs_output_and_an_untouched_cache(
    tmp_path: Path, case: str, writes: str | None, touches_cache: bool, observed: str
) -> None:
    """F5: exit 0 alone is not acceptance."""
    cache = tmp_path / "cache"
    cache.mkdir()
    wants_output = case == "compile"

    def script(argv: list[str]) -> tuple[int, str]:
        if writes is not None:
            Path(argv[argv.index("-o") + 1]).write_text(writes)
        if touches_cache:
            (cache / "stray").write_text("x")
        return 0, ""

    work = tmp_path / "work"
    work.mkdir()
    att = _Scripted(work, script)
    row = att.case("c", "accepted", case.split(), cache=cache, tree="d" * 40,
                   output=work / "goal.json" if wants_output else None)
    assert row["observed"].startswith(observed)
    assert att.failures() == ([] if observed == "accepted" else ["c"])


def test_same_digest_check_cannot_pass_on_two_missing_digests(tmp_path: Path) -> None:
    att = _Scripted(tmp_path, lambda argv: (0, ""))
    att.check_same("none", None, None, "d")
    att.check_same("differ", "a", "b", "d")
    att.check_same("equal", "a", "a", "d")
    assert att.failures() == ["none", "differ"]


def test_a_reason_naming_another_path_does_not_match(tmp_path: Path) -> None:
    """F8: every fragment, including the path or id, must be in the message."""
    cache = tmp_path / "cache"
    att = _Scripted(tmp_path, lambda argv: (1, f"{ev.SYMLINK_WRITE} at /elsewhere/x"))
    row = att.case("other-path", "refused", ["lock", "cache-input"], cache=cache,
                   tree="e" * 40, reason=(ev.SYMLINK_WRITE, f"{cache}/{'e' * 40}"))
    assert row["reason_matched"] is False and att.failures() == ["other-path"]


@pytest.mark.parametrize("pin_error", [None, "ERROR: [Errno 39] Directory not empty: 'objects'",
                                       "ERROR: git fetch failed (exit 128): offline"])
def test_missing_origin_probe_needs_the_public_pin_in_the_same_attempt(
    tmp_path: Path, pin_error: str | None
) -> None:
    """F1/F8: a failed public fetch stays a failure and voids the missing-origin reading."""
    head_tree = subprocess.run(
        ["git", "-C", str(COMPILER.parent), "rev-parse", "HEAD^{tree}"],
        check=True, capture_output=True, text=True,
    ).stdout.strip()

    def script(argv: list[str]) -> tuple[int, str]:
        if "--namespace" in argv:
            return 2, (f"fetch pinned input '{ev.NAMESPACE}' ({ev.MISSING_ORIGIN} ref 'main'): "
                       "git fetch failed (exit 128)")
        if pin_error:
            return 2, pin_error
        (Path(argv[argv.index("--input-cache") + 1]) / head_tree).mkdir(parents=True)
        return 0, ""

    work = tmp_path / "work"
    work.mkdir()
    att = _Scripted(work, script)
    att.network_cases()
    expected = [] if pin_error is None else [
        "network.fetch-public-tendcf-pin", "network.public-pin-cached",
        "network.missing-origin-interpretable",
    ]
    assert att.failures() == expected


def test_workflow_checkouts_persist_no_credentials() -> None:
    """F9."""
    text = (COMPILER.parent / ".github/workflows/evidence-rebuild.yml").read_text()
    checkouts = [step for step in re.split(r"\n\s*- ", text)
                 if step.startswith("uses: actions/checkout@")]
    assert len(checkouts) == 2
    assert all("persist-credentials: false" in step for step in checkouts)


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
        lambda r: r.update(schema="tendcf-rebuild-evidence/1"),
    ):
        changed = copy.deepcopy(b)
        mutate(changed)
        assert ev.compare([a, changed])["agreement"] is False


def test_compare_reports_platforms_as_claims_not_machines() -> None:
    """F6: one Mac run natively and emulated looks like two platforms; say what is known."""
    native, emulated = _record("native", "arm64"), _record("emulated", "x86_64")
    hosted = _record("hosted", "aarch64")
    hosted["builder"]["provider"] = "github-hosted"
    result = ev.compare([native, emulated, hosted])
    assert result["distinct_reported_platforms"] == 3
    assert result["local_builders_without_provenance"] == ["native", "emulated"]
    assert result["more_than_one_reported_provider"] is True
    assert not {"distinct_machines", "providers", "more_than_one_provider"} & result.keys()
    assert "not verified" in result["note"]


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

