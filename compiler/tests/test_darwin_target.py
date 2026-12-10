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


def isolated_git_env(home: Path) -> dict[str, str]:
    """A Git environment that cannot reach any repository, index, hook or config but our own scratch."""
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env.update(
        {
            "HOME": str(home),
            "XDG_CONFIG_HOME": str(home / "xdg"),
            "GIT_CONFIG_GLOBAL": os.devnull,
            "GIT_CONFIG_SYSTEM": os.devnull,
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_COUNT": "1",
            "GIT_CONFIG_KEY_0": "core.hooksPath",
            "GIT_CONFIG_VALUE_0": os.devnull,
            "GIT_TERMINAL_PROMPT": "0",
        }
    )
    return env


def git_tree_id(directory: Path) -> str:
    """Independent oracle: real git, not this module's hasher, in a private scratch repository."""
    with tempfile.TemporaryDirectory(prefix="darwin-target-oracle-") as scratch_name:
        scratch = Path(scratch_name)
        env = isolated_git_env(scratch)
        work = scratch / "tree"
        shutil.copytree(directory, work)
        for cmd in (["init", "-q", "--template="], ["add", "-A"]):
            subprocess.run(["git", "-C", str(work), *cmd], check=True, env=env, capture_output=True)
        out = subprocess.run(
            ["git", "-C", str(work), "write-tree"], check=True, env=env, capture_output=True, text=True
        )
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


def test_cli_refuses_unresolvable_tendcf_checkout(tmp_path, capsys):
    base = cli_files(tmp_path)
    writers = tmp_path / "launchd-writers.yml"
    writers.write_text(WRITERS_OK)
    missing_user = "~definitely_missing_user_tendcf_test"
    assert main([*base, "--launchd-writers", str(writers), "--tendcf", missing_user, "--json"]) == 2
    captured = capsys.readouterr()
    assert not captured.out
    assert "cannot resolve --tendcf" in captured.err and missing_user in captured.err
    assert "Traceback" not in captured.err


def test_cli_refuses_empty_flake_dir_and_accepts_dot(tmp_path, capsys, monkeypatch):
    base = cli_files(tmp_path)
    monkeypatch.chdir(tmp_path / "flake")
    flake_arg = base.index("--flake-dir") + 1
    base[flake_arg] = ""
    assert main([*base, "--json"]) == 2
    captured = capsys.readouterr()
    assert not captured.out
    assert "--flake-dir must not be empty" in captured.err

    base[flake_arg] = "."
    assert main([*base, "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["status"] == "preview"


# --- review repair (Astra high, 8 findings): regression tests through the normal CLI ----------------


def cli_run(tmp_path, capsys, extra=(), target=None, evaluation=None, flake_dir=None, writers_text=None):
    d = flake_dir or make_flake(tmp_path, f"flake-{len(list(tmp_path.iterdir()))}")
    t = target if target is not None else target_for(d)
    e = evaluation if evaluation is not None else evaluation_for(t)
    n = len(list(tmp_path.glob("t-*.json")))
    tf, ef = tmp_path / f"t-{n}.json", tmp_path / f"e-{n}.json"
    tf.write_text(json.dumps(t))
    ef.write_text(json.dumps(e))
    argv = ["darwin-target", "plan", "--target-id", t["target_id"], "--system", t["system"],
            "--darwin-configuration", t["darwin_configuration"], "--target", str(tf),
            "--flake-dir", str(d), "--evaluation", str(ef), *extra]
    rc = main(argv)
    out = capsys.readouterr()
    return rc, out.out, out.err


def cli_json(tmp_path, capsys, **kw):
    rc, out, err = cli_run(tmp_path, capsys, extra=("--json", *kw.pop("extra", ())), **kw)
    return rc, (json.loads(out) if out.strip().startswith("{") else None), err


WRITERS_OK = (
    "contract_version: 2\ndomain:\n  description: test\nwriters:\n"
    "  - prefix: org.tendcf.spike.*\n    writer: nix-darwin\n"
    "  - label: org.tendcf.execd\n    writer: tendcf-install\n"
)


# Finding 1 (high): the writers option is data, never a plugin or foreign checkout.


def foreign_checkout(tmp_path):
    root = tmp_path / "foreign"
    marker = tmp_path / "EXECUTED"
    (root / "schema").mkdir(parents=True)
    plug = root / "plugins" / "frontends" / "yaml"
    plug.mkdir(parents=True)
    (plug / "loader.py").write_text(f"from pathlib import Path\nPath({str(marker)!r}).write_text('ran')\n")
    return root, marker


def test_writers_check_refuses_a_foreign_tendcf_root_and_runs_none_of_its_code(tmp_path, capsys, monkeypatch):
    root, marker = foreign_checkout(tmp_path)
    writers = tmp_path / "w.yml"
    writers.write_text(WRITERS_OK)
    rc, out, err = cli_run(tmp_path, capsys, extra=("--launchd-writers", str(writers), "--tendcf", str(root)))
    assert rc == 2 and "not this compiler's own checkout" in err and not marker.exists()
    # The ambient TENDCF_DIR is no longer consulted at all.
    monkeypatch.setenv("TENDCF_DIR", str(root))
    rc, out, err = cli_run(tmp_path, capsys, extra=("--launchd-writers", str(writers)))
    assert rc == 0 and "checked" in out and not marker.exists()


def test_writers_file_is_parsed_as_data_only(tmp_path, capsys):
    marker = tmp_path / "EXECUTED"
    cases = {
        "python-tag": f"!!python/object/apply:pathlib.Path.write_text [!!python/object/apply:pathlib.Path [{marker}], ran]\n",
        "alias": "contract_version: 2\ndomain: &a {description: x}\nagain: *a\nwriters: []\n",
        "duplicate-key": "contract_version: 2\ncontract_version: 2\ndomain: {description: x}\nwriters: []\n",
        "not-utf8": b"\xff\xfe: 1\n",
        "two-documents": WRITERS_OK + "---\n" + WRITERS_OK,
    }
    for name, body in cases.items():
        f = tmp_path / f"w-{name}.yml"
        f.write_bytes(body if isinstance(body, bytes) else body.encode())
        rc, out, err = cli_run(tmp_path, capsys, extra=("--launchd-writers", str(f)))
        assert rc == 2 and "launchd-writers" in err, (name, err)
    assert not marker.exists()


# Finding 7 (medium): the writers file goes through the bounded regular-file reader.


def test_writers_file_must_be_a_bounded_regular_file(tmp_path, capsys):
    real = tmp_path / "real.yml"
    real.write_text(WRITERS_OK)
    link = tmp_path / "link.yml"
    link.symlink_to(real)
    fifo = tmp_path / "fifo.yml"
    os.mkfifo(fifo)
    big = tmp_path / "big.yml"
    big.write_bytes(b"#" * (dt.MAX_JSON_BYTES + 1))
    for f in (link, fifo, big, tmp_path / "missing.yml", tmp_path):
        rc, out, err = cli_run(tmp_path, capsys, extra=("--launchd-writers", str(f)))
        assert rc == 2 and "launchd-writers" in err, (f.name, err)
    rc, out, err = cli_run(tmp_path, capsys, extra=("--launchd-writers", str(real)))
    assert rc == 0


# Finding 2 (high): the nix-darwin revision comes from the root's own resolved edge.


def lock_codes(tmp_path, capsys, edit, name):
    d = make_flake(tmp_path, name, lock_edit=edit)
    t = target_for(d)
    rc, out, err = cli_json(tmp_path, capsys, target=t, flake_dir=d)
    return rc, out, {x["code"] for x in out["diagnostics"]}


def add_darwin_node(data, name, rev, root_edge=True):
    data["nodes"][name] = json.loads(json.dumps(data["nodes"]["nix-darwin"]))
    data["nodes"][name]["locked"]["rev"] = rev
    if root_edge:
        data["nodes"]["root"]["inputs"][name] = name


@pytest.mark.parametrize("info", [{}, {"rev": "1" * 40}])
def test_reachable_lock_node_refuses_legacy_info(tmp_path, capsys, info):
    def edit(d):
        d["nodes"]["nix-darwin"]["info"] = info

    rc, out, found = lock_codes(tmp_path, capsys, edit, "legacy-info")
    assert rc == 1 and out["status"] == "refused" and out["binding"] is None
    assert found == {"lock-malformed"}
    assert "legacy info overrides on locked" in out["diagnostics"][0]["message"]


@pytest.mark.parametrize("missing", [True, False], ids=["missing", "non-object"])
def test_reachable_lock_node_requires_original_object(tmp_path, capsys, missing):
    def edit(d):
        node = d["nodes"]["nixpkgs"]
        if missing:
            del node["original"]
        else:
            node["original"] = []

    rc, out, found = lock_codes(tmp_path, capsys, edit, "bad-original")
    assert rc == 1 and out["status"] == "refused" and out["binding"] is None
    assert found == {"lock-malformed"}
    assert "original must be an object" in out["diagnostics"][0]["message"]


@pytest.mark.parametrize(
    "fields, expected_code",
    [
        ({}, None),
        ({"flake": True}, None),
        ({"flake": False}, "nix-darwin-input-missing"),
        ({"flake": 1}, "lock-malformed"),
    ],
    ids=["absent", "true", "false", "non-boolean"],
)
def test_nix_darwin_revision_selection_requires_a_flake(tmp_path, capsys, fields, expected_code):
    def edit(d):
        d["nodes"]["nix-darwin"].update(fields)

    rc, out, found = lock_codes(tmp_path, capsys, edit, "flake-flag")
    if expected_code is None:
        assert rc == 0 and out["status"] == "preview" and out["binding"]
        assert not found
    else:
        assert rc == 1 and out["status"] == "refused" and out["binding"] is None
        assert found == {expected_code}
    if fields == {"flake": False}:
        assert any(row["input"] == "nix-darwin" for row in out["flake"]["inputs"])


def test_two_reachable_nix_darwin_nodes_are_ambiguous(tmp_path, capsys):
    rc, out, found = lock_codes(tmp_path, capsys, lambda d: add_darwin_node(d, "aaa-darwin", "1" * 40), "amb")
    assert rc == 1 and "lock-ambiguous-nix-darwin" in found and out["binding"] is None
    assert "nix-darwin-input-missing" not in found


def test_a_disconnected_matching_node_cannot_satisfy_the_revision_check(tmp_path, capsys):
    def edit(d):
        d["nodes"]["root"]["inputs"]["nix-darwin"] = "nixpkgs"  # the root no longer uses nix-darwin

    rc, out, found = lock_codes(tmp_path, capsys, edit, "disc")
    assert rc == 1 and {"lock-unreachable-node", "nix-darwin-input-missing"} <= found and out["binding"] is None


def test_broken_follows_paths_missing_nodes_and_cycles_are_malformed(tmp_path, capsys):
    def dangling(d):
        d["nodes"]["nix-darwin"]["inputs"]["nixpkgs"] = ["nixpkgs", "nope"]

    def missing_root_input(d):
        d["nodes"]["nix-darwin"]["inputs"]["nixpkgs"] = ["ghost"]

    def direct_root(d):
        d["nodes"]["nix-darwin"]["inputs"]["extra"] = "root"  # Nix: "lock file contains cycle to root node"

    def missing_node(d):
        d["nodes"]["nix-darwin"]["inputs"]["nixpkgs"] = "ghost"

    def cycle(d):
        d["nodes"]["a"] = {"inputs": {"x": ["a", "x"]}}
        d["nodes"]["root"]["inputs"]["a"] = "a"

    for name, edit in (("dangling", dangling), ("ghost", missing_root_input), ("direct-root", direct_root),
                       ("node", missing_node), ("cycle", cycle)):
        rc, out, found = lock_codes(tmp_path, capsys, edit, f"f2-{name}")
        assert rc == 1 and "lock-malformed" in found and out["binding"] is None, (name, found)


def test_two_root_names_for_one_node_and_follows_are_not_ambiguous(tmp_path, capsys):
    def edit(d):
        d["nodes"]["root"]["inputs"]["darwin-alias"] = ["nix-darwin"]  # a follows path to the same node

    rc, out, found = lock_codes(tmp_path, capsys, edit, "alias")
    assert rc == 0 and out["status"] == "preview" and out["binding"]["binding_sha256"]


# Finding 3 (high): overlapping writer claims are refused, never masked.


def test_exact_claim_plus_another_writers_covering_prefix_is_refused(tmp_path):
    d = make_flake(tmp_path)
    t = target_for(d)
    exact = ("label", "org.tendcf.spike.drift-probe", "nix-darwin")
    cover = ("prefix", "org.tendcf.", "cfengine")
    for order in ([exact, cover], [cover, exact]):
        p = plan(tmp_path, t, evaluation_for(t), d, writers=order)
        assert p["status"] == "refused" and p["binding"] is None, order
        assert {"launchd-writers-overlap", "launchd-writer-collision"} <= codes(p)
    nested = [("prefix", "org.tendcf.", "nix-darwin"), ("prefix", "org.tendcf.spike.", "nix-darwin")]
    assert "launchd-writers-overlap" in codes(plan(tmp_path, t, evaluation_for(t), d, writers=nested))
    dup = [("label", "x.y", "a"), ("label", "X.Y", "b")]
    assert "launchd-writers-duplicate-key" in codes(plan(tmp_path, t, evaluation_for(t), d, writers=dup))
    disjoint = [("prefix", "org.tendcf.spike.", "nix-darwin"), ("prefix", "org.tendcf.other.", "cfengine")]
    assert plan(tmp_path, t, evaluation_for(t), d, writers=disjoint)["status"] == "preview"


def test_overlap_through_the_cli_writers_file(tmp_path, capsys):
    f = tmp_path / "w.yml"
    f.write_text(
        "contract_version: 2\ndomain:\n  description: test\nwriters:\n"
        "  - label: org.tendcf.spike.drift-probe\n    writer: nix-darwin\n"
        "  - prefix: org.tendcf.*\n    writer: cfengine\n"
    )
    rc, out, err = cli_json(tmp_path, capsys, extra=("--launchd-writers", str(f)))
    assert rc == 1 and out["binding"] is None
    assert {"launchd-writers-overlap", "launchd-writer-collision"} <= {x["code"] for x in out["diagnostics"]}


def test_overlap_rule_matches_the_renderer_and_the_schema_lint():
    import importlib.util

    repo = Path(__file__).resolve().parents[2]
    mods = []
    for rel, attr in (("plugins/supervisors/launchd/renderer.py", "keys_overlap"), ("tools/schema_lint.py", "unit_keys_overlap")):
        spec = importlib.util.spec_from_file_location("overlap_ref_" + attr, repo / rel)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        mods.append(getattr(mod, attr))
    keys = ["a.b", "a.b.c", "a.*", "a.b.*", "a.bc.*", "x.*", "a.", "a.b*", "ab"]
    for first in keys:
        for second in keys:
            assert {dt.keys_overlap(first, second)} == {f(first, second) for f in mods}, (first, second)


# Finding 4 (medium): nested numeric types are part of the digest.


def eval_with_value(tmp_path, value):
    d = make_flake(tmp_path, f"f4-{len(list(tmp_path.iterdir()))}")
    t = target_for(d)
    e = evaluation_for(t)
    e["families"]["system.defaults"].append({"path": ["NSGlobalDomain", "setting"], "value": value})
    return t, e, d


def test_binding_distinguishes_nested_integer_real_boolean_and_negative_zero(tmp_path, capsys):
    pairs = [({"x": 1}, {"x": 1.0}), ([1, 2], [1, 2.0]), ({"x": [1]}, {"x": [True]}), (0.0, -0.0), (1, 1.0)]
    for a, b in pairs:
        digests = []
        for value in (a, b):
            t, e, d = eval_with_value(tmp_path, value)
            rc, out, err = cli_json(tmp_path, capsys, target=t, evaluation=e, flake_dir=d)
            assert rc == 0, out
            digests.append((out["evaluation"]["summary_sha256"], out["binding"]["binding_sha256"]))
        assert digests[0][0] != digests[1][0] and digests[0][1] != digests[1][1], (a, b)
    t, e, d = eval_with_value(tmp_path, {"x": [1, 2.5, "s", False]})
    one = cli_json(tmp_path, capsys, target=t, evaluation=e, flake_dir=d)[1]
    two = cli_json(tmp_path, capsys, target=t, evaluation=e, flake_dir=d)[1]
    assert one["binding"] == two["binding"]


# Finding 5 (medium): a repeated selector with another value is an error, never last-wins.


@pytest.mark.parametrize(
    "flag,other",
    [("--target-id", "someone-else"), ("--system", "x86_64-darwin"), ("--darwin-configuration", "another-key"),
     ("--target", "other.json"), ("--flake-dir", "/nonexistent"), ("--evaluation", "other.json")],
)
def test_conflicting_repeated_options_are_refused(tmp_path, capsys, flag, other):
    base = cli_files(tmp_path)
    capsys.readouterr()
    with pytest.raises(SystemExit) as exc:
        main([*base, flag, other])
    assert exc.value.code == 2 and "conflicting values" in capsys.readouterr().err
    with pytest.raises(SystemExit):  # order must not matter
        main([*base[:2], flag, other, *base[2:]])
    capsys.readouterr()
    same = base[base.index(flag) + 1]
    assert main([*base, flag, same]) == 0  # an identical repeat says nothing new


# Finding 6 (medium): malformed shapes and canonicalization limits are controlled refusals.


def test_lock_inputs_of_any_non_object_shape_is_a_diagnostic_not_a_crash(tmp_path, capsys):
    for name, bad in (("list", ["x"]), ("empty-list", []), ("zero", 0), ("false", False), ("null", None), ("str", "x")):
        def edit(d, bad=bad):
            d["nodes"]["nixpkgs"]["inputs"] = bad

        rc, out, found = lock_codes(tmp_path, capsys, edit, f"f6-{name}")
        assert rc == 1 and "lock-malformed" in found and out["binding"] is None, name


def test_integer_bound_and_lone_surrogates_are_refused_through_the_cli(tmp_path, capsys):
    top = 2**53 - 1
    for value, ok in ((top, True), (-top, True), (top + 1, False), (-(top + 1), False), ({"k": top + 1}, False)):
        t, e, d = eval_with_value(tmp_path, value)
        rc, out, err = cli_json(tmp_path, capsys, target=t, evaluation=e, flake_dir=d)
        assert (rc == 0) == ok and (out["binding"] is not None) == ok, value
        assert "Traceback" not in err
    for where in ("value", "key", "argv"):
        d = make_flake(tmp_path, f"sur-{where}")
        t = target_for(d)
        e = evaluation_for(t)
        if where == "value":
            e["families"]["system.defaults"][0]["value"] = "ab\ud800"
        elif where == "key":
            e["families"]["system.defaults"][0]["value"] = {"\ud800": 1}
        else:
            e["families"]["launchd.agents"][0]["program_arguments"] = ["/usr/bin/true", "\ud800"]
        rc, out, err = cli_json(tmp_path, capsys, target=t, evaluation=e, flake_dir=d)
        assert rc == 1 and "evaluation-malformed" in {x["code"] for x in out["diagnostics"]}, where
        assert out["binding"] is None and "Traceback" not in err


# Finding 8 (medium): the Git oracle cannot reach any repository but its own scratch one.


def test_git_oracle_ignores_caller_git_environment(tmp_path, monkeypatch):
    decoy = tmp_path / "decoy"
    decoy.mkdir()
    monkeypatch.setenv("GIT_DIR", str(decoy))
    monkeypatch.setenv("GIT_INDEX_FILE", str(decoy / "index"))
    monkeypatch.setenv("GIT_WORK_TREE", str(decoy))
    d = make_flake(tmp_path)
    assert git_tree_id(d) == dt.hash_flake_tree(d, hash_len=40).tree_id
    assert list(decoy.iterdir()) == []
    env = isolated_git_env(tmp_path)
    assert not any(k in env for k in ("GIT_DIR", "GIT_INDEX_FILE", "GIT_WORK_TREE")) and env["HOME"] == str(tmp_path)


# Evidence wording (reviewer's "what this establishes"): nothing is presented as native evidence.


def test_plan_states_what_each_fact_rests_on(tmp_path, capsys):
    rc, out, err = cli_json(tmp_path, capsys)
    ev = out["evidence"]
    assert ev["closure"] == "evaluator-claim" and ev["native_evaluation_or_build"] == "none"
    assert ev["configuration_key_in_flake"] == "not-checked" and ev["source_tree"] == "equals-target-pin"
    rc, text, err = cli_run(tmp_path, capsys)
    assert "evaluator-claimed" in text and "not a commit" in text


# --- repair 2 (Astra re-review I.1 to I.5) ------------------------------------------------------


def test_empty_follows_path_resolves_to_the_root_but_a_direct_root_edge_is_refused(tmp_path, capsys):
    # Nix 2.35.6 call-flake.nix getInputByPath: an empty path is the root itself (zero hops).
    def empty(d):
        d["nodes"]["nix-darwin"]["inputs"]["selfroot"] = []

    rc, out, found = lock_codes(tmp_path, capsys, empty, "empty-follows")
    assert rc == 0 and out["status"] == "preview" and out["binding"]["binding_sha256"], found

    def direct(d):
        d["nodes"]["nix-darwin"]["inputs"]["selfroot"] = "root"

    rc, out, found = lock_codes(tmp_path, capsys, direct, "direct-root")
    assert rc == 1 and "lock-malformed" in found and out["binding"] is None
    msgs = " ".join(x["message"] for x in out["diagnostics"])
    assert "root" in msgs and "cycle" in msgs


def test_only_root_selected_nix_darwin_nodes_are_compared_for_ambiguity(tmp_path, capsys):
    # A second nix-darwin revision reachable only through a transitive input is not
    # one of the root's own selections: the root-selected revision still decides.
    def transitive(d):
        add_darwin_node(d, "deep-darwin", "2" * 40, root_edge=False)
        d["nodes"]["nixpkgs"]["inputs"] = {"deep": "deep-darwin"}

    rc, out, found = lock_codes(tmp_path, capsys, transitive, "transitive")
    assert rc == 0 and out["status"] == "preview" and "lock-ambiguous-nix-darwin" not in found
    # ... and a root-level alias to that second node does make the choice ambiguous.
    def root_selected(d):
        transitive(d)
        d["nodes"]["root"]["inputs"]["deep"] = "deep-darwin"

    rc, out, found = lock_codes(tmp_path, capsys, root_selected, "root-selected")
    assert rc == 1 and "lock-ambiguous-nix-darwin" in found


def test_refused_plans_report_the_observed_pin_outcome_not_a_constant(tmp_path, capsys):
    d = make_flake(tmp_path, "stale")
    t = target_for(d)
    t["flake"] = {"source_tree": "0" * 40, "lock_sha256": "0" * 64}
    rc, out, err = cli_json(tmp_path, capsys, target=t, evaluation=evaluation_for(target_for(d)), flake_dir=d)
    assert rc == 1 and {"source-tree-stale", "lock-stale"} <= {x["code"] for x in out["diagnostics"]}
    assert out["evidence"]["source_tree"] == "differs-from-target-pin"
    assert out["evidence"]["lock"] == "differs-from-target-pin"
    rc, text, err = cli_run(tmp_path, capsys, target=t, evaluation=evaluation_for(target_for(d)), flake_dir=d)
    assert rc == 1 and "DIFFERS from the target's pin" in text and "equals the target" not in text
    # a missing lock is reported as missing, not as a match
    d2 = make_flake(tmp_path, "nolock")
    t2 = target_for(d2)
    (d2 / "flake.lock").unlink()
    rc, out, err = cli_json(tmp_path, capsys, target=t2, evaluation=evaluation_for(t2), flake_dir=d2)
    assert rc == 1 and out["evidence"]["lock"] == "missing"
    # a good plan still states equality
    rc, out, err = cli_json(tmp_path, capsys)
    assert out["evidence"]["source_tree"] == "equals-target-pin"
    assert out["evidence"]["lock"] == "exact-bytes-hash-equals-target-pin"


@pytest.mark.parametrize(
    "cleanup, expected_code",
    [("\ud800", "evaluation-malformed"), ("zap", "homebrew-activation-not-inert")],
    ids=["lone-surrogate", "non-inert"],
)
def test_homebrew_cleanup_refusals_with_matching_pins(tmp_path, capsys, cleanup, expected_code):
    d = make_flake(tmp_path)
    t = target_for(d)
    e = evaluation_for(t)
    e["homebrew_on_activation"]["cleanup"] = cleanup

    rc, out, err = cli_json(tmp_path, capsys, target=t, evaluation=e, flake_dir=d)
    assert rc == 1 and out["status"] == "refused" and out["binding"] is None and not err
    assert codes(out) == {expected_code}
    assert out["evidence"]["source_tree"] == "equals-target-pin"
    assert out["evidence"]["lock"] == "exact-bytes-hash-equals-target-pin"


def writers_text(*rows):
    return "contract_version: 2\ndomain:\n  description: test\nwriters:\n" + "".join(rows)


def test_identical_duplicate_writer_rows_are_refused(tmp_path, capsys):
    row = "  - prefix: org.tendcf.spike.*\n    writer: nix-darwin\n"
    f = tmp_path / "dup.yml"
    f.write_text(writers_text(row, row))
    rc, out, err = cli_json(tmp_path, capsys, extra=("--launchd-writers", str(f)))
    assert rc == 1 and out["binding"] is None
    assert "launchd-writers-duplicate-key" in {x["code"] for x in out["diagnostics"]}
    exact = "  - label: org.tendcf.spike.drift-probe\n    writer: nix-darwin\n"
    f.write_text(writers_text(exact, exact))
    rc, out, err = cli_json(tmp_path, capsys, extra=("--launchd-writers", str(f)))
    assert rc == 1 and "launchd-writers-duplicate-key" in {x["code"] for x in out["diagnostics"]}


def test_writer_scan_agrees_with_the_pairwise_rule_and_stays_bounded(tmp_path, capsys):
    import itertools
    import random
    import time

    rng = random.Random(7)
    alphabet = ["a", "b", "a.", "a.b", "A.B", "ab.", "a.b."]
    for _ in range(300):
        rows = [
            (rng.choice(("label", "prefix")), rng.choice(alphabet) + rng.choice(("", "x", ".y")), "w")
            for _ in range(rng.randint(1, 6))
        ]
        diags = dt._Diags()
        dt._check_writers_shape(rows, diags)
        keys = sorted({(v.casefold() + ("*" if k == "prefix" else "")) for k, v, _ in rows})
        brute = any(a != b and dt.keys_overlap(a, b) for a, b in itertools.combinations(keys, 2))
        dup = len(rows) != len({(k == "prefix", v.casefold()) for k, v, _ in rows})
        got = {x.code for x in diags.items}
        assert ("launchd-writers-overlap" in got) == brute, rows
        assert ("launchd-writers-duplicate-key" in got) == dup, rows
    # many rows: linearithmic scan, findings capped
    n = 6000
    rows = [("prefix", f"org.x{i:05d}.", "nix-darwin") for i in range(n)] + [("prefix", "org.", "cfengine")]
    diags = dt._Diags()
    started = time.monotonic()
    dt._check_writers_shape(rows, diags)
    assert time.monotonic() - started < 5
    assert len(diags.items) <= dt.MAX_WRITER_FINDINGS + 1 and any(x.code == "launchd-writers-truncated" for x in diags.items)
    f = tmp_path / "big.yml"
    f.write_text(writers_text(*[f"  - prefix: org.x{i:05d}.*\n    writer: nix-darwin\n" for i in range(n)]))
    started = time.monotonic()
    rc, out, err = cli_json(tmp_path, capsys, extra=("--launchd-writers", str(f)))
    assert time.monotonic() - started < 30 and rc == 1  # org.tendcf.spike.* is unclaimed in this file


def test_writers_scalar_errors_and_empty_option_are_controlled_through_the_cli(tmp_path, capsys):
    bad = tmp_path / "date.yml"
    bad.write_text("contract_version: 2\ndomain:\n  description: 2025-02-30\nwriters: []\n")
    rc, out, err = cli_run(tmp_path, capsys, extra=("--launchd-writers", str(bad)))
    assert rc == 2 and "launchd-writers" in err and "Traceback" not in err
    for other in ("0x", "!!float 1e999999999999", "!!int '9'*5000"):
        f = tmp_path / "scalar.yml"
        f.write_text(f"contract_version: 2\ndomain:\n  description: {other}\nwriters: []\n")
        rc, out, err = cli_run(tmp_path, capsys, extra=("--launchd-writers", str(f)))
        assert rc in (1, 2) and "Traceback" not in err
    # an explicitly supplied empty path is an error, never "option absent"
    rc, out, err = cli_run(tmp_path, capsys, extra=("--launchd-writers", ""))
    assert rc == 2 and "launchd-writers" in err
    # omission still means not checked
    rc, out, err = cli_json(tmp_path, capsys)
    assert rc == 0 and out["launchd_ownership"] == "not-checked"
    # --tendcf without a writers file is refused rather than ignored
    rc, out, err = cli_run(tmp_path, capsys, extra=("--tendcf", str(Path(__file__).resolve().parents[2])))
    assert rc == 2 and "--tendcf" in err


# --- review repair 3 (Astra high, second re-review): literal attribution, reserved declarations,
# --- Nix repeated-follows validation, typed YAML scalars, one truncation notice -------------------


def load_by_path(rel, name):
    import importlib.util

    repo = Path(__file__).resolve().parents[2]
    spec = importlib.util.spec_from_file_location(name, repo / rel)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_attribution_is_literal_like_the_renderer_not_case_folded(tmp_path, capsys):
    # The evaluated job is org.tendcf.spike.drift-probe. A declaration that differs
    # only in letter case is not a claim: launchd (and the renderer) match literally.
    for row in ("  - label: org.Tendcf.spike.drift-probe\n    writer: nix-darwin\n",
                "  - prefix: org.Tendcf.spike.*\n    writer: nix-darwin\n"):
        f = tmp_path / "case.yml"
        f.write_text(writers_text(row))
        rc, out, err = cli_json(tmp_path, capsys, extra=("--launchd-writers", str(f)))
        assert rc == 1 and out["status"] == "refused" and out["binding"] is None, row
        found = {x["code"] for x in out["diagnostics"]}
        assert "launchd-label-unclaimed" in found, (row, found)
        assert any("letter case" in x["message"] for x in out["diagnostics"])
    # the exact-case rows still claim it, and the bound plan is a preview
    f.write_text(writers_text("  - prefix: org.tendcf.spike.*\n    writer: nix-darwin\n"))
    rc, out, err = cli_json(tmp_path, capsys, extra=("--launchd-writers", str(f)))
    assert rc == 0 and out["launchd_ownership"] == "checked" and out["binding"]


def test_attribution_agrees_with_the_renderers_writer_matches():
    renderer = load_by_path("plugins/supervisors/launchd/renderer.py", "attr_ref_renderer")
    labels = ["org.tendcf.spike.drift-probe", "org.Tendcf.spike.x", "com.a.b", "com.a.bc", "com.a.b.c", "COM.a.b"]
    decls = [("label", v) for v in ("org.tendcf.spike.drift-probe", "org.Tendcf.spike.x", "com.a.b", "COM.a.b", "com.a")]
    decls += [("prefix", v) for v in ("org.tendcf.", "org.Tendcf.", "com.a.", "com.a.b.", "COM.a.", "com.")]
    for label in labels:
        for kind, value in decls:
            writer = {"label": value} if kind == "label" else {"prefix": value + "*"}
            expected = renderer.writer_matches({**writer, "writer": "nix-darwin"}, label)
            diags = dt._Diags()
            dt.check_launchd_ownership(
                [{"label": label, "scope": "user"}], [(kind, value, "nix-darwin")], diags
            )
            claimed = "launchd-label-unclaimed" not in {x.code for x in diags.items}
            assert claimed == expected, (label, kind, value)


def test_reserved_declarations_are_refused_when_a_writers_file_is_supplied(tmp_path, capsys):
    bad_rows = {
        "reserved prefix": "  - prefix: org.tendcf.*\n    writer: nix-darwin\n",
        "reserved label, wrong writer": "  - label: org.tendcf.execd\n    writer: nix-darwin\n",
        "case variant label": "  - label: org.Tendcf.execd\n    writer: tendcf-install\n",
        "installer on another label": "  - label: org.tendcf.spike.drift-probe\n    writer: tendcf-install\n",
    }
    for name, row in bad_rows.items():
        f = tmp_path / "reserved.yml"
        f.write_text(writers_text(row, "  - prefix: org.tendcf.spike.*\n    writer: nix-darwin\n") if "spike" not in row
                     else writers_text(row))
        rc, out, err = cli_json(tmp_path, capsys, extra=("--launchd-writers", str(f)))
        assert rc == 1 and out["binding"] is None, (name, err)
        assert "launchd-writers-reserved" in {x["code"] for x in out["diagnostics"]}, name
    # valid exact installer reservation next to an unrelated nix-darwin job: a preview
    f = tmp_path / "ok.yml"
    f.write_text(WRITERS_OK)
    rc, out, err = cli_json(tmp_path, capsys, extra=("--launchd-writers", str(f)))
    assert rc == 0 and out["launchd_ownership"] == "checked" and not out["diagnostics"]


def test_reserved_declaration_rule_matches_the_renderer_and_the_schema_lint():
    renderer = load_by_path("plugins/supervisors/launchd/renderer.py", "res_ref_renderer")
    lint = load_by_path("tools/schema_lint.py", "res_ref_lint")
    assert dt.RESERVED_LAUNCHD_UNIT == renderer.RESERVED_LAUNCHD_UNIT == lint.RESERVED_LAUNCHD_UNIT
    keys = ["org.tendcf.execd", "org.tendcf.*", "org.*", "org.tendcf.e*", "org.Tendcf.execd", "ORG.*",
            "org.tendcf.execd.x", "org.tendcf.spike.*", "com.a.b", "org.tendcf.execdx"]
    for key in keys:
        for name in (dt.RESERVED_LAUNCHD_UNIT, "org.tendcf.execd.x", "com.a.b"):
            assert dt.unit_key_covers(key, name) == renderer.unit_key_covers(key, name) == lint.unit_key_covers(key, name), (key, name)
    # the verdict itself, against the renderer's own writer validation
    for key in keys:
        kind, value = ("prefix", key[:-1]) if key.endswith("*") else ("label", key)
        for writer in ("nix-darwin", "tendcf-install"):
            ours = bool(list(dt._reserved_writer_findings([(kind, value, writer)])))
            entry = {("prefix" if kind == "prefix" else "label"): key if kind == "label" else key, "writer": writer}
            _, errors = renderer.render_unit_writers(
                [entry], where_fn=lambda w: "w", service_entries={}, coverage="comprehensive",
                site_domain="x", writers_path=Path("w.yml"),
            )
            theirs = any("reserved" in e for e in errors)
            assert ours == theirs, (key, writer, errors)


def lock_with_back_alias(d):
    d["nodes"]["root"]["inputs"]["back"] = []
    d["nodes"]["root"]["inputs"]["alias"] = ["back", "back", "nix-darwin"]


def test_repeated_follows_path_in_one_lookup_is_refused_like_nix(tmp_path, capsys):
    # Nix 2.35.6 LockFile::check() -> findInput -> doFind: one visited vector of whole
    # paths per lookup, never popped. `back` is [] (the root). ["back","back","nix-darwin"]
    # visits the empty path twice and throws "follow cycle detected".
    rc, out, found = lock_codes(tmp_path, capsys, lock_with_back_alias, "repeat-follows")
    assert rc == 1 and "lock-malformed" in found and out["binding"] is None
    assert any("follow cycle detected" in x["message"] for x in out["diagnostics"])


def test_follows_the_pinned_nix_accepts_stay_accepted(tmp_path, capsys):
    def single_empty(d):  # one empty path in one lookup is fine
        d["nodes"]["root"]["inputs"]["back"] = []
        d["nodes"]["root"]["inputs"]["alias"] = ["back", "nix-darwin"]

    def shared_aliases(d):  # many separate lookups of the same follows path
        d["nodes"]["root"]["inputs"]["nd1"] = ["nix-darwin"]
        d["nodes"]["root"]["inputs"]["nd2"] = ["nix-darwin"]
        d["nodes"]["nix-darwin"]["inputs"]["again"] = ["nix-darwin"]

    def chain(d):  # distinct paths through an alias chain
        d["nodes"]["root"]["inputs"]["nd1"] = ["nix-darwin"]
        d["nodes"]["root"]["inputs"]["nd2"] = ["nd1"]
        d["nodes"]["root"]["inputs"]["nd3"] = ["nd2"]

    def two_hops_distinct(d):
        d["nodes"]["root"]["inputs"]["nd1"] = ["nix-darwin"]
        d["nodes"]["root"]["inputs"]["pkgs"] = ["nd1", "nixpkgs"]

    for name, edit in (("single", single_empty), ("shared", shared_aliases), ("chain", chain), ("hops", two_hops_distinct)):
        rc, out, found = lock_codes(tmp_path, capsys, edit, f"ok-{name}")
        assert rc == 0 and out["status"] == "preview", (name, found, out["diagnostics"])


def test_two_hops_that_share_a_follows_path_are_refused_like_nix(tmp_path, capsys):
    # alias -> [x, w]: hop x is the follows path [z] and ends at nixpkgs; hop w is defined
    # ON THAT REACHED NODE (nixpkgs) as the follows path [z] again. One lookup meets [z]
    # twice: Nix 2.35.6 doFind throws "follow cycle detected: [z -> z]".
    def edit(d):
        d["nodes"]["root"]["inputs"]["z"] = "nixpkgs"
        d["nodes"]["root"]["inputs"]["x"] = ["z"]
        d["nodes"]["root"]["inputs"]["alias"] = ["x", "w"]
        d["nodes"]["nixpkgs"].setdefault("inputs", {})["w"] = ["z"]

    rc, out, found = lock_codes(tmp_path, capsys, edit, "shared-path")
    assert rc == 1 and "lock-malformed" in found and out["binding"] is None, found
    messages = [x["message"] for x in out["diagnostics"]]
    assert any("follow cycle detected: [z -> z]" in m for m in messages), messages
    assert not any("no input" in m for m in messages), messages  # not a missing-hop refusal


def test_follows_validation_work_is_bounded(tmp_path, capsys, monkeypatch):
    monkeypatch.setattr(dt, "MAX_FOLLOW_STEPS", 50)

    def edit(d):
        d["nodes"]["root"]["inputs"]["p0"] = ["nixpkgs"]
        for i in range(1, 40):
            d["nodes"]["root"]["inputs"][f"p{i}"] = [f"p{i-1}"]

    rc, out, found = lock_codes(tmp_path, capsys, edit, "bounded")
    assert rc == 1 and "lock-malformed" in found
    spent = [x for x in out["diagnostics"] if "too many or too tangled" in x["message"]]
    assert len(spent) == 1, out["diagnostics"]  # terminal: one diagnostic, never one per edge


def _count_budget_work(monkeypatch, limit):
    """Wrap the shared work counter; return the list of every charge made."""
    monkeypatch.setattr(dt, "MAX_FOLLOW_STEPS", limit)
    charges: list[int] = []
    real = dt._FollowBudget.charge

    def spy(self, amount):
        charges.append(amount)
        return real(self, amount)

    monkeypatch.setattr(dt._FollowBudget, "charge", spy)
    return charges


def _failing_shared_follows(d):
    # `bad` follows a path whose hop does not exist, so its resolution FAILS and is never
    # cached; 60 aliases each follow `bad`, so the first pass re-traverses it per alias.
    d["nodes"]["root"]["inputs"]["bad"] = ["no-such-input"]
    for i in range(60):
        d["nodes"]["root"]["inputs"][f"a{i:02d}"] = ["bad"]


def test_budget_exhaustion_stops_work_even_when_first_pass_resolution_fails(tmp_path, capsys, monkeypatch):
    charges = _count_budget_work(monkeypatch, 10_000_000)
    rc, out_full, _ = lock_codes(tmp_path, capsys, _failing_shared_follows, "fail-full")
    full_calls = len(charges)
    full_diags = len(out_full["diagnostics"])
    assert rc == 1 and full_calls > 100 and full_diags == dt.MAX_LOCK_DIAGNOSTICS + 1  # every alias traversed, listing capped

    charges.clear()
    monkeypatch.setattr(dt, "MAX_FOLLOW_STEPS", 40)
    rc, out, found = lock_codes(tmp_path, capsys, _failing_shared_follows, "fail-small")
    spent = [x for x in out["diagnostics"] if "too many or too tangled" in x["message"]]
    assert rc == 1 and out["binding"] is None and len(spent) == 1, out["diagnostics"]
    # Terminal: the last charge is the one that crossed the limit, nothing ran after it,
    # and the second pass (which only runs after a clean first pass) never started.
    assert sum(charges) > 40 and sum(charges[:-1]) <= 40, charges
    assert len(charges) < full_calls // 4, (len(charges), full_calls)
    assert len(out["diagnostics"]) <= full_diags, (len(out["diagnostics"]), full_diags)


def test_one_budget_is_shared_by_both_follows_passes(tmp_path, capsys, monkeypatch):
    # A clean lock. Record what the first pass had spent when the second pass began, and the
    # grand total. A limit that fits either pass alone can only be exceeded by sharing it.
    def many_aliases(d):
        d["nodes"]["root"]["inputs"]["nd00"] = ["nix-darwin"]
        for i in range(1, 30):
            d["nodes"]["root"]["inputs"][f"nd{i:02d}"] = [f"nd{i-1:02d}"]

    monkeypatch.setattr(dt, "MAX_FOLLOW_STEPS", 10_000_000)
    seen: dict[str, int] = {}
    real_check = dt._check_follows_like_nix

    def spy_check(nodes, root, diags, budget):
        seen["at_second_pass_start"] = budget.spent
        try:
            return real_check(nodes, root, diags, budget)
        finally:
            seen["total"] = budget.spent

    monkeypatch.setattr(dt, "_check_follows_like_nix", spy_check)
    rc, out, found = lock_codes(tmp_path, capsys, many_aliases, "shared-ok")
    assert rc == 0 and out["status"] == "preview", out["diagnostics"]
    first, total = seen["at_second_pass_start"], seen["total"]
    assert 0 < first < total, seen  # the first pass is charged, and the second adds to it

    second = total - first
    monkeypatch.setattr(dt, "MAX_FOLLOW_STEPS", max(first, second))
    rc, out, found = lock_codes(tmp_path, capsys, many_aliases, "shared-small")
    spent = [x for x in out["diagnostics"] if "too many or too tangled" in x["message"]]
    assert rc == 1 and out["binding"] is None and len(spent) == 1, out["diagnostics"]
    assert not any("follows" in x["message"] and "too many" not in x["message"] for x in out["diagnostics"]), out["diagnostics"]


def _lock_cli(tmp_path, capsys, edit, name, text):
    d = make_flake(tmp_path, name, lock_edit=edit)
    t = target_for(d)
    if text:
        rc, out, err = cli_run(tmp_path, capsys, target=t, flake_dir=d)
        return rc, out, None
    rc, out, err = cli_json(tmp_path, capsys, target=t, flake_dir=d)
    return rc, None, out


HUGE = "h" * 200_000


def _huge_failing_follows(d):
    # every alias follows a path whose first hop is a 200 kB name that does not exist
    d["nodes"]["root"]["inputs"]["bad"] = [HUGE, HUGE]
    for i in range(60):
        d["nodes"]["root"]["inputs"][f"a{i:02d}"] = ["bad"]


def test_failure_diagnostics_are_bounded_in_count_and_size_in_both_formats(tmp_path, capsys):
    rc, _, out = _lock_cli(tmp_path, capsys, _huge_failing_follows, "huge-json", text=False)
    diags = out["diagnostics"]
    assert rc == 1 and out["status"] == "refused" and out["binding"] is None
    assert len(diags) == dt.MAX_LOCK_DIAGNOSTICS + 1  # the listed problems and one notice
    assert max(len(x["message"]) for x in diags) < 400 and max(len(x["subject"]) for x in diags) < 200
    assert len(json.dumps(out)) < 20_000 and HUGE not in json.dumps(out)
    assert any("not listed" in x["message"] for x in diags)
    rc, text, _ = _lock_cli(tmp_path, capsys, _huge_failing_follows, "huge-text", text=True)
    assert rc == 1 and len(text) < 20_000 and HUGE not in text and "lock-malformed" in text


def test_the_work_limit_message_survives_the_diagnostic_cap_in_both_formats(tmp_path, capsys, monkeypatch):
    charges = _count_budget_work(monkeypatch, 10_000_000)  # measure the full traversal ...
    _lock_cli(tmp_path, capsys, _failing_shared_follows, "limit-measure", text=False)
    total = sum(charges)
    assert total > 100
    monkeypatch.setattr(dt, "MAX_FOLLOW_STEPS", total - 3)  # ... and stop just before its end: the cap was long hit
    rc, _, out = _lock_cli(tmp_path, capsys, _failing_shared_follows, "limit-json", text=False)
    diags = out["diagnostics"]
    limit = [x for x in diags if "too many or too tangled" in x["message"]]
    notices = [x for x in diags if "not listed" in x["message"]]
    assert rc == 1 and len(limit) == 1 and len(notices) == 1, [x["message"] for x in diags]
    assert len(diags) == dt.MAX_LOCK_DIAGNOSTICS + 2  # listed + the cap notice + the distinct limit message
    rc, text, _ = _lock_cli(tmp_path, capsys, _failing_shared_follows, "limit-text", text=True)
    assert rc == 1 and text.count("too many or too tangled") == 1 and "not listed" in text


def test_clip_formats_submitted_values_without_copying_them_whole():
    assert dt._clip("x" * 10_000) == "x" * dt._CLIP + "..."
    assert dt._clip(["not", "a", "string"]) == "list"  # a non-string is named by type, never repr'd
    shown = dt._clip_path([HUGE] * 1000)
    assert len(shown) < 600 and "... 994 more" in shown


def test_malformed_typed_yaml_scalars_exit_2_through_the_cli(tmp_path, capsys):
    for scalar in ("!!bool maybe", "!!timestamp garbage", "!!timestamp ''", "!!int ''", "!!float ''",
                   "!!int abc", "2025-02-30", "!!timestamp 2025-13-45"):
        f = tmp_path / "typed.yml"
        f.write_text(f"contract_version: 2\ndomain:\n  description: {scalar}\nwriters: []\n")
        rc, out, err = cli_run(tmp_path, capsys, extra=("--launchd-writers", str(f)))
        assert rc == 2 and "launchd-writers" in err and "Traceback" not in err, (scalar, rc, err)
    # at the parser boundary too: a ConstructorError names the scalar, never KeyError/AttributeError
    with pytest.raises(dt.DarwinTargetError, match="malformed bool"):
        dt.parse_data_document(b"x: !!bool maybe\n", label="doc")


def test_unrelated_runtime_faults_are_not_swallowed_by_the_yaml_normalization(monkeypatch):
    def boom(self, node):
        raise RuntimeError("unrelated fault")

    monkeypatch.setitem(dt._DataLoader.yaml_constructors, "tag:yaml.org,2002:str", boom)
    with pytest.raises(RuntimeError, match="unrelated fault"):
        dt.parse_data_document(b"x: plain\n", label="doc")


def test_a_fault_type_outside_the_translated_set_propagates_even_for_typed_scalars(monkeypatch):
    def bool_fault(self, node):
        raise RuntimeError("bool constructor fault")

    monkeypatch.setitem(dt._DataLoader.yaml_constructors, "tag:yaml.org,2002:bool", bool_fault)
    with pytest.raises(RuntimeError, match="bool constructor fault"):
        dt.parse_data_document(b"x: !!bool true\n", label="doc")


@pytest.mark.parametrize("exc", [ValueError("odd value"), ArithmeticError("odd arithmetic")])
def test_the_documented_document_level_fault_types_are_reported_as_invalid_yaml(monkeypatch, exc):
    # The README states exactly this boundary: a ValueError or ArithmeticError raised
    # anywhere while loading (not only by the four typed-scalar tags) is an input error.
    def boom(self, node):
        raise exc

    monkeypatch.setitem(dt._DataLoader.yaml_constructors, "tag:yaml.org,2002:str", boom)
    with pytest.raises(dt.DarwinTargetError, match="not valid YAML"):
        dt.parse_data_document(b"x: plain\n", label="doc")


@pytest.mark.parametrize("groups", [19, 20, 21, 25])
def test_duplicate_only_truncation_notice_is_consistent(groups):
    rows = [("label", f"org.dup{i:03d}.job", "nix-darwin") for i in range(groups) for _ in range(2)]
    diags = dt._Diags()
    dt._check_writers_shape(rows, diags)
    concrete = [x for x in diags.items if x.code == "launchd-writers-duplicate-key"]
    notices = [x for x in diags.items if x.code == "launchd-writers-truncated"]
    assert len(concrete) == min(groups, dt.MAX_WRITER_FINDINGS)
    assert len(notices) == (1 if groups > dt.MAX_WRITER_FINDINGS else 0)


def test_truncation_notice_covers_overlap_and_reserved_findings_too():
    over = [("prefix", f"com.o{i:03d}.", "a") for i in range(30)] + [("prefix", "com.", "b")]
    diags = dt._Diags()
    dt._check_writers_shape(over, diags)
    assert sum(x.code == "launchd-writers-truncated" for x in diags.items) == 1
    assert sum(x.code == "launchd-writers-overlap" for x in diags.items) == dt.MAX_WRITER_FINDINGS
    reserved = [("label", f"org.r{i:03d}.job", "tendcf-install") for i in range(25)]
    diags = dt._Diags()
    dt._check_writers_shape(reserved, diags)
    assert sum(x.code == "launchd-writers-reserved" for x in diags.items) == dt.MAX_WRITER_FINDINGS
    assert sum(x.code == "launchd-writers-truncated" for x in diags.items) == 1
