"""Slice 3: read-only drift observer. Drift (probe established a difference) is not
an observation error (probe could not establish state); neither is ever clean."""

from __future__ import annotations

import json
import os
import plistlib
import subprocess
from pathlib import Path

import pytest
from test_darwin_target import CLOSURE, evaluation_for, make_flake, plan, target_for

from tendcf import darwin_drift as dd
from tendcf import darwin_probes as pr
from tendcf.cli import main
from tendcf.darwin_target import DarwinTargetError

SRC, DST = 30064771129, 30064771296
HID = f"(\n    {{\n        HIDKeyboardModifierMappingDst = {DST};\n        HIDKeyboardModifierMappingSrc = {SRC};\n    }}\n)\n".encode()
UID = 501


def res(argv, out=b"", err=b"", rc=0, error=None):
    return pr.ProbeResult(tuple(argv), None if error else rc, out, err, error)


class Host:
    """A fake host: answers each allow-listed probe by its argv."""

    def __init__(self, **over):
        self.answers = {
            "read-type": (b"Type is boolean\n", b"", 0),
            "read": (b"1\n", b"", 0),
            "hidutil": (HID, b"", 0),
            "launchctl": (b"service = ...\n", b"", 0),
            "brew": (b"rectangle\nother\n", b"", 0),
        }
        for k, v in over.items():
            self.answers[k] = v
        self.calls = []

    def __call__(self, argv):
        self.calls.append(list(argv))
        key = argv[1] if argv[1] in ("read-type", "read") else os.path.basename(argv[0])
        out, err, rc = self.answers[key]
        if isinstance(out, str):
            return res(argv, error=out)
        return res(argv, out, err, rc)


@pytest.fixture
def world(tmp_path):
    d = make_flake(tmp_path)
    t = target_for(d)
    p = plan(tmp_path, t, evaluation_for(t), d)
    assert p["status"] == "preview"
    home = tmp_path / "home"
    agents = home / "Library" / "LaunchAgents"
    agents.mkdir(parents=True)
    (agents / "org.tendcf.spike.drift-probe.plist").write_bytes(
        plistlib.dumps({"Label": "org.tendcf.spike.drift-probe", "ProgramArguments": ["/usr/bin/true"], "RunAtLoad": False})
    )
    link = tmp_path / "current-system"
    link.symlink_to(CLOSURE)
    return dict(plan=p, home=home, link=str(link), tmp=tmp_path, target=t, flake=d)


def observe(w, host, **kw):
    return dd.observe_drift(w["plan"], uid=UID, home=w["home"], runner=host, euid=UID, generation_link=w["link"], **kw)


def statuses(r):
    return {i["id"]: (i["status"], i["reason"]) for i in [r["generation"], *(x for v in r["families"].values() for x in v)]}


def test_clean_only_when_every_probe_established_equal(world):
    r = observe(world, Host())
    s = statuses(r)
    assert r["state"] == "clean", s
    assert r["approval"] == "none" and r["preview_provenance"] == "unattested-claim"
    assert s["system.keyboard.enableKeyMapping"] == ("matching", "covered-by-userKeyMapping")
    assert s["launchd.agents:user-agent:org.tendcf.spike.drift-probe:registration"] == ("matching", "registered")


def test_drift_is_established_difference_per_family_and_independent_of_generation(world):
    host = Host(read=(b"0\n", b"", 0), brew=(b"other\n", b"", 0), hidutil=(b"(null)\n", b"", 0))
    r = observe(world, host)
    s = statuses(r)
    assert r["state"] == "drifted"
    assert s["generation"] == ("matching", "equal")  # same closure, drifted values
    assert s["system.defaults.dock.autohide"] == ("drifted", "value-differs")
    assert s["homebrew.casks.rectangle"] == ("drifted", "cask-missing")
    assert s["system.keyboard.userKeyMapping"] == ("drifted", "mapping-differs")
    Path(world["link"]).unlink()
    os.symlink("/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-darwin-system-x", world["link"])
    assert statuses(observe(world, Host()))["generation"] == ("drifted", "closure-differs")


def test_unset_is_drift_but_a_failed_probe_is_unverified_never_clean(world):
    unset = observe(world, Host(**{"read-type": (b"", b"The domain/default pair of (com.apple.dock, autohide) does not exist\n", 1)}))
    assert statuses(unset)["system.defaults.dock.autohide"] == ("drifted", "unset")
    for answers, key, reason in (
        ({"read-type": ("timeout", b"", 0)}, "system.defaults.dock.autohide", "probe-error:timeout"),
        ({"brew": ("executable-missing", b"", 0)}, "homebrew.casks.rectangle", "probe-error:executable-missing"),
        ({"hidutil": (b"garbage", b"", 0)}, "system.keyboard.userKeyMapping", "unparseable-output"),
        ({"read": (b"maybe\n", b"", 0)}, "system.defaults.dock.autohide", "unparseable-output"),
    ):
        r = observe(world, Host(**answers))
        assert statuses(r)[key] == ("unverified", reason) and r["state"] == "unverified", key


def test_gui_session_missing_vs_service_missing_vs_registered(world):
    k = "launchd.agents:user-agent:org.tendcf.spike.drift-probe:registration"
    no_gui = observe(world, Host(launchctl=(b"", b"Bad request.\nCould not find domain for user gui: 501\n", 113)))
    assert statuses(no_gui)[k] == ("unverified", "no-gui-session") and no_gui["state"] == "unverified"
    gone = observe(world, Host(launchctl=(b"", b"Could not find service \"x\" in domain for user gui: 501\n", 113)))
    assert statuses(gone)[k] == ("drifted", "not-registered")


def test_plist_content_missing_and_unparseable(world):
    p = world["home"] / "Library" / "LaunchAgents" / "org.tendcf.spike.drift-probe.plist"
    p.write_bytes(plistlib.dumps({"Label": "org.tendcf.spike.drift-probe", "ProgramArguments": ["/bin/other"], "RunAtLoad": True}))
    k = "launchd.agents:user-agent:org.tendcf.spike.drift-probe:plist"
    assert statuses(observe(world, Host()))[k] == ("drifted", "program-arguments-differ,run-at-load-differs")
    p.write_bytes(b"not a plist")
    assert statuses(observe(world, Host()))[k] == ("unverified", "unparseable-plist")
    p.unlink()
    assert statuses(observe(world, Host()))[k] == ("drifted", "plist-missing")


def test_wrong_identity_and_unsupported_mapping_are_unverified_with_reasons(world):
    host = Host()
    r = dd.observe_drift(world["plan"], uid=UID, home=world["home"], runner=host, euid=UID + 1, generation_link=world["link"])
    s = statuses(r)
    assert s["system.defaults.dock.autohide"] == ("unverified", "identity-mismatch") and r["state"] == "unverified"
    assert not any(c[0].endswith(("defaults", "hidutil")) for c in host.calls)  # no per-user probe ran
    t = world["target"]
    e = evaluation_for(t)
    e["families"]["system.defaults"].append({"path": ["finder", "ShowPathbar"], "value": True})
    p2 = plan(world["tmp"], t, e, world["flake"])
    r2 = dd.observe_drift(p2, uid=UID, home=world["home"], runner=Host(), euid=UID, generation_link=world["link"])
    assert statuses(r2)["system.defaults.finder.ShowPathbar"] == ("unverified", "unsupported-mapping")


def test_refused_plan_is_never_observed(world):
    bad = dict(world["plan"], status="refused", binding=None)
    with pytest.raises(DarwinTargetError, match="refused"):
        dd.observe_drift(bad, uid=UID, home=world["home"], runner=Host())


def test_report_carries_no_raw_probe_output_or_private_strings(world):
    t = world["target"]
    e = evaluation_for(t)
    e["families"]["system.defaults"].append({"path": ["dock", "wvous-secret"], "value": "OWNER-SECRET-TEXT"})
    p = plan(world["tmp"], t, e, world["flake"])
    host = Host(**{"read": (b"1\n", b"OWNER-SECRET-TEXT", 0)})
    text = dd.report_json(dd.observe_drift(p, uid=UID, home=world["home"], runner=host, euid=UID, generation_link=world["link"]))
    assert "OWNER-SECRET-TEXT" not in text and "stdout_sha256" in text


def test_probe_runner_allow_list_and_fixed_paths(tmp_path):
    assert pr.run_probe(["/bin/echo", "x"]).error == "not-allowed"
    assert pr.run_probe(["/usr/bin/hidutil", "property", "--set", "{}"]).error == "not-allowed"
    assert pr.run_probe(["defaults", "read", "a", "b"]).error == "not-allowed"
    assert pr.run_probe(["/usr/bin/defaults", "write", "a", "b", "1"]).error == "not-allowed"
    assert pr.run_probe(["/nonexistent/brew", "list", "--cask"]).error == "executable-missing"
    fake = tmp_path / "brew"
    fake.write_text("#!/bin/sh\nprintf \"$HOMEBREW_NO_AUTO_UPDATE rectangle\"\n")
    fake.chmod(0o755)
    out = pr.run_probe([str(fake), "list", "--cask"])
    assert out.ok and out.stdout == b"1 rectangle" and out.audit()["stdout_bytes"] == 11


def test_cli_exit_codes_distinguish_clean_drift_and_unverified(world, monkeypatch, capsys):
    t = world["tmp"]
    (t / "target.json").write_text(json.dumps(world["target"]))
    (t / "eval.json").write_text(json.dumps(evaluation_for(world["target"])))
    argv = ["darwin-target", "drift", "--target-id", "tendcf-darwin-spike", "--system", "aarch64-darwin",
            "--darwin-configuration", "tendcf-darwin-spike", "--target", str(t / "target.json"),
            "--flake-dir", str(world["flake"]), "--evaluation", str(t / "eval.json"),
            "--home", str(world["home"]), "--uid", str(os.geteuid()), "--json"]
    seen = {}

    def run(host):
        monkeypatch.setattr(dd, "run_probe", host)
        orig = dd.observe_drift

        def patched(plan_, **kw):
            return orig(plan_, **{**kw, "runner": host, "generation_link": world["link"]})

        monkeypatch.setattr("tendcf.darwin_target_cli.observe_drift", patched)
        code = main(argv)
        seen["out"] = json.loads(capsys.readouterr().out)
        return code

    assert run(Host()) == 0 and seen["out"]["state"] == "clean"
    assert run(Host(read=(b"0\n", b"", 0))) == 1 and seen["out"]["state"] == "drifted"
    assert run(Host(brew=("timeout", b"", 0))) == 3 and seen["out"]["state"] == "unverified"
    wrong = argv.copy()
    wrong[wrong.index("--target-id") + 1] = "someone-else"
    assert main(wrong) == 2  # refused plan: nothing observed
    assert "refused" in capsys.readouterr().err


def test_drift_has_no_apply_or_repair_surface():
    src = (Path(dd.__file__).parent / "darwin_probes.py").read_text()
    for banned in ("shell=True", "os.system", "write\"", "'write'", "bootstrap", "kickstart", "--impure"):
        assert banned not in src, banned
    assert {k[1] for k in pr.ALLOWED} <= {"read-type", "read", "print", "property", "list"}
