"""Slice 2: read-only nix-darwin target and plan (`tendcf darwin-target plan`).

Fixture bytes are the frozen spike flake (see data/darwin_target/README.md);
the evaluation records are hand-written from the facts the spike recorded.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import tempfile
from pathlib import Path

import pytest

from tendcf import darwin_target as dt
from tendcf.cli import main

DATA = Path(__file__).resolve().parent / "data" / "darwin_target" / "flake"
SPIKE_LOCK_SHA256 = "f59d8c849c55fd62b39f91c7300f0e20f7cd6140825c9fa19bb399cb57c2ca3e"
DARWIN_REV = "3e25052b70811deed83a9ac706827c04d653c9d0"
CLOSURE = "/nix/store/b6gvzjyb2pg0kjfwrjmg1vfhh54ad73z-darwin-system-26.11.20261001.3e25052"
SEL = dt.Selection("tendcf-darwin-spike", "aarch64-darwin", "tendcf-darwin-spike")


def git_tree_id(directory: Path) -> str:
    """Independent oracle: real git, not this module's hasher."""
    env = {**os.environ, "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_SYSTEM": os.devnull}
    scratch = Path(tempfile.mkdtemp(prefix="darwin-target-oracle-"))
    work = scratch / "tree"
    shutil.copytree(directory, work)
    for cmd in (["init", "-q"], ["add", "-A"]):
        subprocess.run(["git", "-C", str(work), *cmd], check=True, env=env, capture_output=True)
    out = subprocess.run(
        ["git", "-C", str(work), "write-tree"], check=True, env=env, capture_output=True, text=True
    )
    shutil.rmtree(scratch, ignore_errors=True)
    return out.stdout.strip()


def make_flake(tmp_path: Path, name: str = "flake", lock_edit=None) -> Path:
    d = tmp_path / name
    d.mkdir()
    shutil.copy(DATA / "flake.nix", d / "flake.nix")
    lock = (DATA / "flake.lock").read_bytes()
    if lock_edit is not None:
        data = json.loads(lock)
        lock_edit(data)
        lock = json.dumps(data, indent=2).encode()
    (d / "flake.lock").write_bytes(lock)
    return d


def target_for(flake_dir: Path, **over) -> dict:
    tree = git_tree_id(flake_dir)
    lock = hashlib.sha256((flake_dir / "flake.lock").read_bytes()).hexdigest()
    doc = {
        "target_format": 1,
        "target_id": "tendcf-darwin-spike",
        "system": "aarch64-darwin",
        "darwin_configuration": "tendcf-darwin-spike",
        "flake": {"source_tree": tree, "lock_sha256": lock},
    }
    doc.update(over)
    return doc


def evaluation_for(target: dict) -> dict:
    return {
        "evaluation_format": 1,
        "evaluator": {"nix_version": "2.35.6", "nix_darwin_rev": DARWIN_REV},
        "selected": {"darwin_configuration": target["darwin_configuration"], "host_platform": target["system"]},
        "flake": dict(target["flake"]),
        "mode": {"pure_eval": True, "lock_update": False},
        "system_closure": {"store_path": CLOSURE},
        "homebrew_on_activation": {"auto_update": False, "upgrade": False, "cleanup": "none"},
        "families": {
            "system.defaults": [
                {"path": ["dock", "autohide"], "value": True, "origin": ["/nix/store/x-source/flake.nix"]}
            ],
            "system.keyboard": [
                {"path": ["remapCapsLockToControl"], "value": True},
                {"path": ["enableKeyMapping"], "value": True},
                {
                    "path": ["userKeyMapping"],
                    "value": [
                        {"HIDKeyboardModifierMappingSrc": 30064771129, "HIDKeyboardModifierMappingDst": 30064771296}
                    ],
                },
            ],
            "launchd.agents": [
                {
                    "scope": "user-agent",
                    "attr": "tendcf-drift-probe",
                    "label": "org.tendcf.spike.drift-probe",
                    "program_arguments": ["/usr/bin/true"],
                    "run_at_load": False,
                }
            ],
            "homebrew.casks": [{"name": "rectangle"}],
        },
    }


def plan(tmp_path, target=None, evaluation=None, flake_dir=None, selection=SEL, writers=None):
    flake_dir = flake_dir or make_flake(tmp_path)
    target = target if target is not None else target_for(flake_dir)
    evaluation = evaluation if evaluation is not None else evaluation_for(target)
    return dt.build_plan(
        selection=selection,
        target_bytes=json.dumps(target).encode(),
        flake_dir=flake_dir,
        evaluation_bytes=json.dumps(evaluation).encode(),
        launchd_writers=writers,
    )


def codes(p) -> set[str]:
    return {d["code"] for d in p["diagnostics"]}


# --- happy path and determinism ------------------------------------------------


def test_preview_binds_source_lock_closure_and_is_not_an_approval(tmp_path):
    p = plan(tmp_path)
    assert p["status"] == "preview", p["diagnostics"]
    assert p["approval"] == "none" and p["running_state"] == "not-observed" and p["preview"] is True
    assert p["evaluation"]["provenance"] == "unattested-claim"
    assert p["flake"]["lock_sha256"] == SPIKE_LOCK_SHA256
    assert p["flake"]["source_tree"] == git_tree_id(DATA)  # real git agrees with the hasher
    assert p["binding"]["system_closure"] == CLOSURE
    assert {i["input"] for i in p["flake"]["inputs"]} == {"nix-darwin", "nixpkgs"}
    assert p["launchd_ownership"] == "not-checked"
    assert set(p["observation"].values()) == {"none"}


def test_same_inputs_same_binding_and_every_bound_input_moves_it(tmp_path):
    base = plan(tmp_path)["binding"]["binding_sha256"]
    assert plan(tmp_path / "again" if (tmp_path / "again").mkdir() is None else tmp_path)["binding"]["binding_sha256"] == base
    d = make_flake(tmp_path, "f2")
    t = target_for(d)

    def changed(mutate):
        e = evaluation_for(t)
        mutate(e)
        return plan(tmp_path, target=t, evaluation=e, flake_dir=d)["binding"]["binding_sha256"]

    assert changed(lambda e: e["system_closure"].update(store_path=CLOSURE.replace("b6gv", "c6gv"))) != base
    assert changed(lambda e: e["families"]["homebrew.casks"].append({"name": "alfred"})) != base
    assert changed(lambda e: e["families"]["system.defaults"][0].update(value=False)) != base
    # the evaluator's own claims are outside the digest; reorder is normalized away
    assert changed(lambda e: e["families"]["system.keyboard"].reverse()) == base
    assert changed(lambda e: e["evaluator"].update(nix_version="2.99.0")) == base


def test_effective_values_carry_type_and_origin(tmp_path):
    items = plan(tmp_path)["evaluation"]["summary"]["families"]
    dock = items["system.defaults"][0]
    assert (dock["path"], dock["type"], dock["value"]) == (["dock", "autohide"], "boolean", True)
    assert dock["origin"] == ["/nix/store/x-source/flake.nix"]
    assert [i["path"] for i in items["system.keyboard"]] == [
        ["enableKeyMapping"],
        ["remapCapsLockToControl"],
        ["userKeyMapping"],
    ]


# --- wrong or missing host, ambiguous selection ---------------------------------


@pytest.mark.parametrize(
    "selection,code",
    [
        (dt.Selection("other-host", "aarch64-darwin", "tendcf-darwin-spike"), "target-id-mismatch"),
        (dt.Selection("tendcf-darwin-spike", "x86_64-darwin", "tendcf-darwin-spike"), "system-mismatch"),
        (dt.Selection("tendcf-darwin-spike", "aarch64-darwin", "tendcf-darwin-alternate"), "configuration-mismatch"),
        (dt.Selection("tendcf-darwin-spike", "aarch64-darwin", "absent"), "configuration-mismatch"),
    ],
)
def test_selection_must_equal_the_target_document(tmp_path, selection, code):
    p = plan(tmp_path, selection=selection)
    assert p["status"] == "refused" and code in codes(p) and p["binding"] is None


@pytest.mark.parametrize("field,bad", [("target_id", ""), ("system", "linux"), ("darwin_configuration", "a.b")])
def test_malformed_selection_is_refused_before_any_comparison(tmp_path, field, bad):
    args = dict(target_id="tendcf-darwin-spike", system="aarch64-darwin", darwin_configuration="tendcf-darwin-spike")
    args[field] = bad
    with pytest.raises(dt.DarwinTargetError):
        plan(tmp_path, selection=dt.Selection(**args))


def test_evaluation_of_another_configuration_or_platform_is_refused(tmp_path):
    d = make_flake(tmp_path)
    t = target_for(d)
    e = evaluation_for(t)
    e["selected"]["darwin_configuration"] = "tendcf-darwin-alternate"
    assert "evaluation-configuration-mismatch" in codes(plan(tmp_path, t, e, d))
    e = evaluation_for(t)
    e["selected"]["host_platform"] = "x86_64-darwin"
    p = plan(tmp_path, t, e, d)
    assert "evaluation-platform-mismatch" in codes(p) and p["status"] == "refused"


def test_target_document_is_strict(tmp_path):
    d = make_flake(tmp_path)
    good_eval = evaluation_for(target_for(d))
    for bad in (
        {**target_for(d), "extra": 1},
        {k: v for k, v in target_for(d).items() if k != "system"},
        target_for(d, system="aarch64-linux"),
    ):
        with pytest.raises(dt.DarwinTargetError):
            plan(tmp_path, target=bad, evaluation=good_eval, flake_dir=d)
    with pytest.raises(dt.DarwinTargetError, match="duplicate JSON key"):
        dt.parse_target(b'{"target_format": 1, "target_format": 1}')


# --- stale pins ----------------------------------------------------------------


def test_changed_flake_bytes_make_both_pins_stale(tmp_path):
    d = make_flake(tmp_path)
    t = target_for(d)
    (d / "flake.nix").write_bytes((d / "flake.nix").read_bytes() + b"\n")
    assert "source-tree-stale" in codes(plan(tmp_path, t, flake_dir=d))
    d2 = make_flake(tmp_path, "f2")
    t2 = target_for(d2)
    (d2 / "flake.lock").write_bytes((d2 / "flake.lock").read_bytes().replace(b"nixpkgs", b"nixpkgz", 1))
    assert {"source-tree-stale", "lock-stale"} <= codes(plan(tmp_path, t2, flake_dir=d2))


def test_evaluation_made_on_other_source_lock_or_darwin_rev_is_stale(tmp_path):
    d = make_flake(tmp_path)
    t = target_for(d)
    e = evaluation_for(t)
    e["flake"] = {"source_tree": "0" * 40, "lock_sha256": "0" * 64}
    e["evaluator"]["nix_darwin_rev"] = "1" * 40
    assert {"evaluation-source-stale", "evaluation-lock-stale", "evaluation-nix-darwin-stale"} <= codes(
        plan(tmp_path, t, e, d)
    )


def test_unpinned_or_unreproducible_lock_inputs_are_diagnosed(tmp_path):
    def drop_narhash(data):
        del data["nodes"]["nixpkgs"]["locked"]["narHash"]

    def drop_rev(data):
        del data["nodes"]["nix-darwin"]["locked"]["rev"]

    def path_type(data):
        data["nodes"]["nixpkgs"]["locked"] = {"type": "path", "path": "/x", "narHash": data["nodes"]["nix-darwin"]["locked"]["narHash"]}

    for name, edit, code in (
        ("a", drop_narhash, "lock-unpinned-input"),
        ("b", drop_rev, "lock-unpinned-input"),
        ("c", path_type, "lock-unsupported-input-type"),
    ):
        d = make_flake(tmp_path, name, lock_edit=edit)
        assert code in codes(plan(tmp_path, flake_dir=d)), name
    d = make_flake(tmp_path, "d")
    (d / "flake.lock").unlink()
    t = target_for(make_flake(tmp_path, "d2"))
    assert "lock-missing" in codes(plan(tmp_path, t, flake_dir=d))


# --- typed families ------------------------------------------------------------


@pytest.mark.parametrize("family", dt.FAMILIES)
def test_each_required_family_must_be_present(tmp_path, family):
    d = make_flake(tmp_path)
    t = target_for(d)
    e = evaluation_for(t)
    del e["families"][family]
    p = plan(tmp_path, t, e, d)
    assert p["status"] == "refused" and "family-missing" in codes(p) and p["evaluation"]["summary"] is None


def test_empty_family_is_explicit_and_allowed(tmp_path):
    d = make_flake(tmp_path)
    t = target_for(d)
    e = evaluation_for(t)
    e["families"]["homebrew.casks"] = []
    assert plan(tmp_path, t, e, d)["status"] == "preview"


@pytest.mark.parametrize(
    "mutate,code",
    [
        (lambda f: f["system.keyboard"].append({"path": ["madeUp"], "value": True}), "unsupported-keyboard-option"),
        (lambda f: f["system.keyboard"].__setitem__(0, {"path": ["remapCapsLockToControl"], "value": "yes"}), "option-type-mismatch"),
        (lambda f: f["system.keyboard"].append({"path": ["userKeyMapping"], "value": [{"a": 1}]}), "duplicate-option"),
        (lambda f: f["system.defaults"].append({"path": ["dock", "autohide"], "value": False}), "duplicate-option"),
        (lambda f: f["system.defaults"].append({"path": ["dock", "x"], "value": None}), "evaluation-malformed"),
        (lambda f: f["system.defaults"].append({"path": [], "value": 1}), "evaluation-malformed"),
        (lambda f: f["system.defaults"].append({"path": ["a"], "value": 1.5, "type": "float"}), "evaluation-malformed"),
        (lambda f: f["launchd.agents"][0].update(run_at_load="no"), "option-type-mismatch"),
        (lambda f: f["launchd.agents"].append(dict(f["launchd.agents"][0], attr="other")), "duplicate-launchd-label"),
        (lambda f: f["homebrew.casks"].append({"name": "Not A Token"}), "evaluation-malformed"),
        (lambda f: f.update({"extra.family": []}), "evaluation-malformed"),
    ],
)
def test_typed_family_violations_are_refused(tmp_path, mutate, code):
    d = make_flake(tmp_path)
    t = target_for(d)
    e = evaluation_for(t)
    mutate(e["families"])
    p = plan(tmp_path, t, e, d)
    assert p["status"] == "refused" and code in codes(p) and p["binding"] is None


def test_bounds_and_floats(tmp_path):
    d = make_flake(tmp_path)
    t = target_for(d)
    e = evaluation_for(t)
    e["families"]["system.defaults"] = [{"path": ["k", str(i)], "value": 1} for i in range(dt.MAX_ITEMS["system.defaults"] + 1)]
    assert "evaluation-malformed" in codes(plan(tmp_path, t, e, d))
    e = evaluation_for(t)
    e["families"]["system.defaults"].append({"path": ["a", "b"], "value": 0.5})
    p = plan(tmp_path, t, e, d)
    assert p["status"] == "preview"
    with pytest.raises(dt.DarwinTargetError, match="non-finite"):
        dt.parse_json_object(b'{"a": NaN}', label="x")
    with pytest.raises(dt.DarwinTargetError, match="exceeds"):
        dt.parse_json_object(b" " * (dt.MAX_JSON_BYTES + 1), label="x")


def test_policy_refusals_keep_the_summary_for_review(tmp_path):
    d = make_flake(tmp_path)
    t = target_for(d)
    e = evaluation_for(t)
    e["mode"] = {"pure_eval": False, "lock_update": True}
    e["homebrew_on_activation"] = {"auto_update": True, "upgrade": False, "cleanup": "zap"}
    p = plan(tmp_path, t, e, d)
    assert p["status"] == "refused" and {"impure-evaluation", "homebrew-activation-not-inert"} <= codes(p)
    assert p["evaluation"]["summary"] is not None and p["binding"] is None


# --- launchd ownership ---------------------------------------------------------


def test_reserved_duplicate_and_cross_writer_labels(tmp_path):
    d = make_flake(tmp_path)
    t = target_for(d)
    e = evaluation_for(t)
    e["families"]["launchd.agents"][0]["label"] = "ORG.TENDCF.EXECD"
    assert "launchd-label-reserved" in codes(plan(tmp_path, t, e, d))
    e = evaluation_for(t)
    e["families"]["launchd.agents"].append(
        dict(e["families"]["launchd.agents"][0], scope="system-agent", attr="same-label")
    )
    assert "launchd-label-cross-scope" in codes(plan(tmp_path, t, e, d))
    ok = [("prefix", "org.tendcf.spike.", "nix-darwin")]
    p = plan(tmp_path, t, evaluation_for(t), d, writers=ok)
    assert p["status"] == "preview" and p["launchd_ownership"] == "checked"
    other = [("prefix", "org.tendcf.", "cfengine")]
    assert "launchd-writer-collision" in codes(plan(tmp_path, t, evaluation_for(t), d, writers=other))
    assert "launchd-label-unclaimed" in codes(plan(tmp_path, t, evaluation_for(t), d, writers=[("prefix", "x.", "mise")]))


# --- committed source tree rules -------------------------------------------------


def test_tree_hash_refuses_what_git_cannot_hold(tmp_path):
    for name, setup in (
        ("symlink", lambda d: (d / "link").symlink_to("flake.nix")),
        ("dotgit", lambda d: (d / ".git").mkdir() or (d / ".git" / "HEAD").write_text("x")),
        ("emptydir", lambda d: (d / "empty").mkdir()),
        ("fifo", lambda d: os.mkfifo(d / "pipe")),
    ):
        d = make_flake(tmp_path, name)
        setup(d)
        with pytest.raises(dt.DarwinTargetError):
            dt.hash_flake_tree(d, hash_len=40)
    d = make_flake(tmp_path, "linkroot")
    (tmp_path / "rootlink").symlink_to(d)
    with pytest.raises(dt.DarwinTargetError):
        dt.hash_flake_tree(tmp_path / "rootlink", hash_len=40)


def test_tree_hash_matches_git_for_nested_executable_and_sha256_tree(tmp_path):
    d = make_flake(tmp_path)
    (d / "modules").mkdir()
    (d / "modules" / "a.nix").write_text("{ }\n")
    script = d / "modules" / "run.sh"
    script.write_text("#!/bin/sh\n")
    script.chmod(0o755)
    assert dt.hash_flake_tree(d, hash_len=40).tree_id == git_tree_id(d)
    assert len(dt.hash_flake_tree(d, hash_len=64).tree_id) == 64


# --- the entry point never evaluates, fetches or writes ------------------------------


def test_plan_starts_no_process_and_writes_nothing(tmp_path, monkeypatch):
    d = make_flake(tmp_path)
    t = target_for(d)
    before = sorted(p.name for p in tmp_path.rglob("*"))

    def refuse(*a, **k):
        raise AssertionError("a process was started")

    for name in ("run", "Popen", "call", "check_call", "check_output"):
        monkeypatch.setattr(subprocess, name, refuse)
    monkeypatch.setattr(os, "system", refuse)
    monkeypatch.setenv("PATH", "")
    assert plan(tmp_path, t, flake_dir=d)["status"] == "preview"
    assert sorted(p.name for p in tmp_path.rglob("*")) == before


def test_modules_import_no_process_or_network_api():
    src = Path(dt.__file__).read_text() + (Path(dt.__file__).parent / "darwin_target_cli.py").read_text()
    for banned in ("subprocess", "socket", "urllib", "http.client", "requests", "os.system", "os.exec", "--impure"):
        assert banned not in src, banned


# --- CLI ---------------------------------------------------------------------------


def cli_files(tmp_path, **eval_edit):
    d = make_flake(tmp_path)
    t = target_for(d)
    e = evaluation_for(t)
    e.update(eval_edit)
    (tmp_path / "target.json").write_text(json.dumps(t))
    (tmp_path / "eval.json").write_text(json.dumps(e))
    base = ["darwin-target", "plan", "--target-id", "tendcf-darwin-spike", "--system", "aarch64-darwin",
            "--darwin-configuration", "tendcf-darwin-spike", "--target", str(tmp_path / "target.json"),
            "--flake-dir", str(d), "--evaluation", str(tmp_path / "eval.json")]
    return base


def test_cli_exit_codes_and_json(tmp_path, capsys):
    base = cli_files(tmp_path)
    assert main([*base, "--json"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["status"] == "preview" and out["binding"]["binding_sha256"]
    assert main(base) == 0
    text = capsys.readouterr().out
    assert "PREVIEW" in text and "not an approval" in text and CLOSURE in text
    wrong = list(base)
    wrong[wrong.index("--target-id") + 1] = "someone-else"
    assert main(wrong) == 1
    assert "target-id-mismatch" in capsys.readouterr().out
    missing = list(base)
    missing[missing.index("--evaluation") + 1] = str(tmp_path / "nope.json")
    assert main(missing) == 2
    assert "evaluation record" in capsys.readouterr().err


@pytest.mark.parametrize("flag", ["--target-id", "--system", "--darwin-configuration", "--target", "--flake-dir", "--evaluation"])
def test_cli_requires_every_selector_and_input(tmp_path, flag):
    base = cli_files(tmp_path)
    i = base.index(flag)
    with pytest.raises(SystemExit) as exc:
        main(base[:i] + base[i + 2 :])
    assert exc.value.code == 2


def test_cli_has_no_evaluate_fetch_or_update_flag():
    from tendcf.cli import build_parser

    parser = build_parser()
    sub = next(a for a in parser._actions if getattr(a, "choices", None) and "darwin-target" in a.choices)
    plan_parser = sub.choices["darwin-target"]._subparsers._group_actions[0].choices["plan"]
    flags = {s for a in plan_parser._actions for s in a.option_strings}
    assert not {f for f in flags if any(w in f for w in ("impure", "update", "fetch", "network", "activate", "switch", "eval-cmd"))}
    assert "--evaluation" in flags  # a file to read, not a command


def test_cli_launchd_writers_file(tmp_path, capsys):
    base = cli_files(tmp_path)
    writers = tmp_path / "launchd-writers.yml"
    writers.write_text(
        "contract_version: 2\ndomain:\n  description: test\nwriters:\n"
        "  - prefix: org.tendcf.spike.*\n    writer: nix-darwin\n"
        "  - label: org.tendcf.execd\n    writer: tendcf-install\n"
    )
    repo = Path(__file__).resolve().parents[2]
    assert main([*base, "--launchd-writers", str(writers), "--tendcf", str(repo), "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["launchd_ownership"] == "checked"
