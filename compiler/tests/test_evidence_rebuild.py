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
import json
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
        rc, stderr, stdout = (*self.script(argv), "")[:3]
        return subprocess.CompletedProcess(argv, rc, stdout, stderr)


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


@pytest.mark.parametrize("pin_error", [None, "wrong-report", "wrote-cache",
                                       "ERROR: [Errno 39] Directory not empty: 'objects'",
                                       "ERROR: git fetch failed (exit 128): offline"])
def test_missing_origin_probe_needs_the_public_pin_in_the_same_attempt(
    tmp_path: Path, pin_error: str | None
) -> None:
    """F1/F8: a failed public fetch stays a failure and voids the missing-origin reading."""
    head, head_tree = subprocess.run(
        ["git", "-C", str(COMPILER.parent), "rev-parse", "HEAD", "HEAD^{tree}"],
        check=True, capture_output=True, text=True,
    ).stdout.split()

    def script(argv: list[str]) -> tuple:
        if "--namespace" in argv:
            return 2, (f"fetch pinned input '{ev.NAMESPACE}' ({ev.MISSING_ORIGIN} ref 'main'): "
                       "git fetch failed (exit 128)")
        if pin_error == "wrote-cache":
            (Path(argv[argv.index("--input-cache") + 1]) / "stray").mkdir(parents=True)
        elif pin_error and pin_error != "wrong-report":
            return 2, pin_error
        row = {"input_name": "tendcf", "rev": head, "tree": head_tree, "cached_dir": None}
        if pin_error == "wrong-report":
            row["rev"] = "0" * 40
        return 0, "", json.dumps({"ok": True, "fetched": [row]})

    work = tmp_path / "work"
    work.mkdir()
    att = _Scripted(work, script)
    att.network_cases()
    expected = {
        None: [],
        "wrong-report": ["network.public-pin-verified"],
        "wrote-cache": ["network.public-pin-verified"],
    }.get(pin_error, ["network.fetch-public-tendcf-pin", "network.public-pin-verified",
                      "network.missing-origin-interpretable"])
    assert att.failures() == expected


def test_workflow_checkouts_persist_no_credentials() -> None:
    """F9."""
    text = (COMPILER.parent / ".github/workflows/evidence-rebuild.yml").read_text()
    checkouts = [step for step in re.split(r"\n\s*- ", text)
                 if step.startswith("uses: actions/checkout@")]
    assert len(checkouts) == 2
    assert all("persist-credentials: false" in step for step in checkouts)


def test_workflow_actions_are_pinned_to_commits() -> None:
    """R1 M1."""
    text = (COMPILER.parent / ".github/workflows/evidence-rebuild.yml").read_text()
    uses = re.findall(r"uses: (\S+)", text)
    assert len(uses) == 5 and all(re.fullmatch(r"[\w./-]+@[0-9a-f]{40}", u) for u in uses)


ARCHIVE = COMPILER / "tests" / "evidence" / "rebuild-v2"


def _archived() -> list:
    names = ("record-local-macos.json", "hosted/record-ubuntu-24.04.json",
             "hosted/record-ubuntu-24.04-arm.json")
    return [json.loads((ARCHIVE / n).read_text()) for n in names]


def test_archived_records_pass_the_stricter_comparison() -> None:
    result = ev.compare(_archived())
    assert result["agreement"] is True, result["problems"]


def _drop_network(attempt: dict) -> None:
    attempt["cases"] = [c for c in attempt["cases"] if not c["id"].startswith("network.")]


def _set(case_id: str, **fields):
    return lambda attempt: next(c for c in attempt["cases"] if c["id"] == case_id).update(fields)


@pytest.mark.parametrize("damage", [
    _drop_network,
    lambda a: a["cases"].append(a["cases"][0]),
    lambda a: a["digests"].pop("site_lock"),
    _set("baseline.compile", exit=1),
    _set("baseline.compile", output_sha256="0" * 64),
    _set("baseline.verify", cache_changed=True),
    _set("cold.compile", exit=0),
    _set("network.fetch-public-tendcf-pin", cache_changed=True),
    _set("cold.verify", expected="accepted", observed="accepted", exit=0),
], ids=["no-network-rows", "repeated-case", "no-digest", "exit", "output", "read-only-write",
        "refused-exit-0", "pin-wrote", "expectation"])
def test_compare_rejects_incomplete_or_contradictory_records(damage) -> None:
    """R1 M2, M3, M4: every attempt damaged alike, so only the record checks can object."""
    records = _archived()
    for record in records:
        for attempt in record["attempts"]:
            damage(attempt)
    assert ev.compare(records)["agreement"] is False


@pytest.mark.parametrize("damage", [
    lambda r: r["attempts"].pop(),
    lambda r: r["attempts"][1].update(attempt=1),
    lambda r: r.update(network_probes=False),
], ids=["one-attempt", "repeated-attempt", "profile"])
def test_compare_rejects_incomplete_or_contradictory_studies(damage) -> None:
    """R1 M2."""
    records = _archived()
    for record in records:
        damage(record)
    assert ev.compare(records)["agreement"] is False


def _first(record: dict, case_id: str) -> dict:
    return next(c for c in record["attempts"][0]["cases"] if c["id"] == case_id)


def _each_attempt(records: list, change) -> None:
    for record in records:
        for attempt in record["attempts"]:
            change(attempt)


@pytest.mark.parametrize("damage", [
    lambda rs: (_first(rs[0], "cold.verify").update(command="check"),
                _first(rs[0], "cold.verify").pop("reason_matched")),
    lambda rs: _first(rs[0], "cold.verify").update(command="check"),
    lambda rs: _first(rs[0], "cold.verify").pop("reason_matched"),
    lambda rs: _first(rs[0], "cold.verify").pop("reason_expected"),
    lambda rs: _first(rs[0], "cold.compile").pop("output_sha256"),
    lambda rs: _first(rs[0], "baseline.verify").update(command="compile"),
    lambda rs: _first(rs[0], "cold.compile").pop("id"),
], ids=["refusal-as-check", "command", "reason-matched", "reason-expected", "no-output-key",
        "wrong-command", "no-id"])
def test_compare_rejects_one_damaged_row_in_one_record(damage) -> None:
    """R2 M2: a missing measurement is not a measured null."""
    records = _archived()
    damage(records)
    assert ev.compare(records)["agreement"] is False


@pytest.mark.parametrize("damage", [
    lambda rs: _each_attempt(rs, lambda a: a.pop("inputs")),
    *[lambda rs, k=k: _each_attempt(rs, lambda a: a["inputs"].pop(k))
      for k in ev.INPUT_KEYS],
    *[lambda rs, k=k: _each_attempt(rs, lambda a: a["inputs"]["subtrees"].pop(k))
      for k in ev.SUBTREES],
    *[lambda rs, k=k: _each_attempt(rs, lambda a: a["toolchain"].pop(k))
      for k in ev.TOOLCHAIN_KEYS],
    *[lambda rs, k=k: _each_attempt(rs, lambda a: a.pop(k))
      for k in ("source", "input_availability", "failed_cases")],
    *[lambda rs, k=k: [r.pop(k) for r in rs] for k in ("runner_sha256", "pinned_rev")],
    *[lambda rs, k=k: [r["builder"].pop(k) for r in rs] for k in ev.BUILDER_KEYS],
    *[lambda rs, k=k: [r["builder"]["ci"].pop(k) for r in rs if "ci" in r["builder"]]
      for k in ("GITHUB_SHA", "GITHUB_RUN_ID", "RUNNER_NAME")],
    lambda rs: [r.update(pinned_rev="0" * 40) for r in rs],
    lambda rs: rs[0]["attempts"][0]["inputs"].update(rev="0" * 40),
])
def test_compare_requires_input_and_builder_identity(damage) -> None:
    """R2 M1: removing identity from every record must not look like agreement."""
    records = _archived()
    damage(records)
    assert ev.compare(records)["agreement"] is False


def test_compare_accepts_an_explicitly_selected_revision() -> None:
    """R2 M1: the observed rev is held to the record's pin, not to the script's default."""
    records = _archived()
    for record in records:
        record["pinned_rev"] = "1" * 40
    _each_attempt(records, lambda a: a["inputs"].update(rev="1" * 40))
    result = ev.compare(records)
    assert result["agreement"] is True, result["problems"]


def test_workflow_expects_a_record_from_every_matrix_builder() -> None:
    """D1."""
    text = (COMPILER.parent / ".github/workflows/evidence-rebuild.yml").read_text()
    matrix = re.search(r"runner: \[([^\]]+)\]", text)
    assert matrix is not None
    runners = [r.strip() for r in matrix.group(1).split(",")]
    assert re.findall(r"--expect (\S+)", text) == [f"github-{r}" for r in runners]
    assert '--builder-label "github-${{ matrix.runner }}"' in text
    assert "shopt -s nullglob" in text


def _row(case_id: str, expected: str) -> dict:
    if expected == "true":
        return {"id": case_id, "command": "check", "expected": "true", "observed": "true"}
    compiles = case_id.endswith((".compile", ".project", ".compile-after"))
    output = None
    if compiles and expected == "accepted":
        output = {"example.compile": "eg", "example.project": "ep",
                  "baseline.project": "pp"}.get(case_id, "g")
    row = {"id": case_id, "command": ev.case_command(case_id, expected), "expected": expected,
           "observed": expected, "exit": 2 if expected == "refused" else 0,
           "cache_changed": expected == "repaired", "output_sha256": output}
    if expected == "refused":
        row.update(reason_matched=True, reason_expected=["why"])
    return row


def _record(label: str, machine: str) -> dict:
    digests = {"example_goal": "eg", "example_projection": "ep", "foreign_rev": "r",
               "foreign_tree": "t", "pinned_goal": "g", "pinned_projection": "pp",
               "site_lock": "l"}
    cases = [_row(i, e) for i, e in ev.case_inventory(True).items()]
    inputs = {"rev": ev.PINNED_REV, "tree": "t", "subtrees": dict.fromkeys(ev.SUBTREES, "s"),
              "uv_lock_sha256": "u", "example_site_sha256": {"site.nix": "n"}}
    return {
        "schema": ev.RECORD_SCHEMA,
        "runner_sha256": "r",
        "pinned_rev": ev.PINNED_REV,
        "network_probes": True,
        "builder": {"label": label, "provider": "local", "system": "Linux", "machine": machine},
        "attempts": [
            {"attempt": n, "outcome": "pass", "inputs": copy.deepcopy(inputs),
             "digests": dict(digests), "failed_cases": [], "cases": copy.deepcopy(cases),
             "toolchain": dict.fromkeys(ev.TOOLCHAIN_KEYS, "v"), "source": "src",
             "input_availability": "source revision retrieved"}
            for n in (1, 2)
        ],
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


def _fail(record: dict, case_id: str, message: str, observed: str = "refused",
          expected: str = "accepted") -> dict:
    """A copy of `record` with one failing case and an honest summary."""
    changed = copy.deepcopy(record)
    att = changed["attempts"][0]
    att.update(outcome="fail", failed_cases=[case_id])
    row = {"id": case_id, "command": "lock fetch", "expected": expected,
           "observed": observed, "message": message, "cache_changed": False,
           "exit": 0 if observed == "accepted" else 2, "output_sha256": None}
    next(c for c in att["cases"] if c["id"] == case_id).update(row)
    return changed


PIN = "network.fetch-public-tendcf-pin"


def test_compare_separates_a_failed_probe_from_differing_output() -> None:
    """Regression for run 46336960638: one network probe failed, outputs matched."""
    a, b = _record("a", "x86_64"), _record("b", "aarch64")
    for message, kind in (
        ("ERROR: [Errno 39] Directory not empty: 'objects'", "unexpected-command-result"),
        ("ERROR: git fetch failed (exit 128): fatal: unable to access", "fetch-error"),
    ):
        result = ev.compare([a, _fail(b, PIN, message)])
        assert result["agreement"] is False and result["outputs_agree"] is True
        assert result["commands_as_expected"] is False
        assert [(f["case"], f["kind"]) for f in result["failures"]] == [(PIN, kind)]
        assert result["failure_counts"] == {kind: 1}

    # The same failed probe does not hide a real digest difference.
    differing = _fail(b, PIN, "git fetch failed")
    differing["attempts"][0]["digests"]["pinned_goal"] = "other"
    assert ev.compare([a, differing])["outputs_agree"] is False
    # A failed offline case is never "outputs agree".
    assert ev.compare([a, _fail(b, "baseline.compile", "boom")])["outputs_agree"] is False
    assert ev.compare([a])["outputs_agree"] is False


def test_matching_outputs_do_not_hide_a_wrongly_accepted_fetch() -> None:
    """D2: command outcomes are reported apart from output agreement."""
    a, b = _record("a", "x86_64"), _record("b", "aarch64")
    probe = "network.fetch-missing-origin"
    accepted = _fail(b, probe, "", observed="accepted", expected="refused")
    result = ev.compare([a, accepted])
    assert result["outputs_agree"] is True
    assert result["agreement"] is False and result["commands_as_expected"] is False
    assert (result["network_failures"], result["other_failures"]) == (1, 0)
    assert result["network_outcomes"]["b#1"][probe] == "accepted"
    assert "not a pass" in result["note"]
    good = ev.compare([a, b])
    assert good["commands_as_expected"] is True and good["failures"] == []


@pytest.mark.parametrize("present", [[], ["a"], ["a", "b"]])
def test_compare_names_each_builder_without_a_record(present: list) -> None:
    """D1: including when no builder produced anything."""
    records = [_record(label, label) for label in present]
    result = ev.compare(records, expect=("a", "b"))
    missing = [label for label in ("a", "b") if label not in present]
    assert result["missing_records"] == missing
    assert [(f["where"], f["kind"]) for f in result["failures"]] == [
        (label, "missing-record") for label in missing]
    assert result["agreement"] is (not missing)
    assert result["outputs_agree"] is (not missing)
    assert result["commands_as_expected"] is (not missing)
    if not present:
        assert "no records" in result["problems"]


def test_compare_command_reports_absent_and_broken_files(
    tmp_path: Path, capsys: pytest.CaptureFixture
) -> None:
    """D1: an unmatched glob or a truncated file is named, not a traceback."""
    broken = tmp_path / "record-broken.json"
    broken.write_text("{")
    for argv in (["compare", "--expect", "a"],
                 ["compare", "--expect", "a", str(tmp_path / "record-*.json"), str(broken)]):
        assert ev.main(argv) == 1
        result = json.loads(capsys.readouterr().out)
        assert result["missing_records"] == ["a"] and "no records" in result["problems"]
    assert result["failure_counts"] == {"missing-record": 1, "unreadable-record": 2}


@pytest.mark.parametrize(
    ("row_update", "kind"),
    [
        ({"observed": "refused"}, "unexpected-command-result"),
        ({"expected": "refused", "observed": "refused", "reason_matched": False},
         "reason-mismatch"),
        ({"expected": "refused", "observed": "refused"}, "reason-mismatch"),
    ],
)
def test_compare_recomputes_failures_from_case_facts(row_update: dict, kind: str) -> None:
    """A record cannot call itself a pass over a failing row."""
    a, b = _record("a", "x86_64"), _record("b", "aarch64")
    for rec in (a, b):  # identical rows, so only the facts-versus-summary check can object
        rec["attempts"][0]["cases"][0].update(row_update)
    result = ev.compare([a, b])
    assert result["agreement"] is False and result["outputs_agree"] is False
    assert result["commands_as_expected"] is False
    assert {f["kind"] for f in result["failures"]} == {kind}
    assert sum("summary disagrees" in p for p in result["problems"]) == 2


def test_compare_flags_a_failure_summary_the_facts_do_not_support() -> None:
    a, b = _record("a", "x86_64"), _record("b", "aarch64")
    b["attempts"][0].update(outcome="fail", failed_cases=["baseline.compile"])
    result = ev.compare([a, b])
    assert result["agreement"] is False
    assert any("summary disagrees" in p for p in result["problems"])
