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
DATA = Path(__file__).resolve().parent / "data" / "darwin_drift"
HID = (DATA / "hidutil-mapped.txt").read_bytes()  # real macOS 27.2 VM stdout: 5 populated + 2 null records
CLEARED = (DATA / "hidutil-cleared.txt").read_bytes()  # same host after clearing: 5 "(\n)" + 2 null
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
    host = Host(read=(b"0\n", b"", 0), brew=(b"other\n", b"", 0), hidutil=(CLEARED, b"", 0))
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


def test_probe_runner_accepts_only_exact_fixed_read_only_shapes(tmp_path):
    H = pr.HIDUTIL
    for bad in (
        ["/bin/echo", "x"],
        ["defaults", "read", "a", "b"],
        ["/usr/bin/defaults", "write", "a", "b"],
        [H, "property", "--set", "{}"],
        [H, "property", "--get", "UserKeyMapping", "--set", "{\"UserKeyMapping\":[]}"],  # write hidden later
        [H, "property", "--matching", "{}", "--get", "UserKeyMapping"],
        [H, "property", "--get", "UserKeyMapping", "--set"],
        [H, "property", "--get", "OtherKey"],
        [str(tmp_path / "hidutil"), "property", "--get", "UserKeyMapping"],  # matching basename, wrong path
        [str(tmp_path / "defaults"), "read", "a", "b"],
        [str(tmp_path / "brew"), "list", "--cask"],
        ["/opt/homebrew/bin/brew", "list", "--cask", "--force"],
        ["/opt/homebrew/bin/brew", "install", "x"],
        [pr.LAUNCHCTL, "bootstrap", "gui/501", "/x"],
        [pr.LAUNCHCTL, "print", "gui/501/a b"],
    ):
        assert pr.run_probe(bad).error == "not-allowed", bad
    assert pr.probe_shape_ok([pr.DEFAULTS, "read-type", "com.apple.dock", "autohide"])
    assert pr.probe_shape_ok([H, "property", "--get", "UserKeyMapping"])
    assert pr.probe_shape_ok([pr.LAUNCHCTL, "print", "gui/501/org.tendcf.spike.drift-probe"])
    assert pr.probe_shape_ok(["/opt/homebrew/bin/brew", "list", "--cask"])


def script(tmp_path, body):
    f = tmp_path / "probe.sh"
    f.write_text("#!/bin/sh\n" + body + "\n")
    f.chmod(0o755)
    return str(f)


def test_bounded_capture_fixed_env_and_rejected_bytes_never_reach_digest(tmp_path):
    ok = pr.run_bounded([script(tmp_path, 'printf "$HOMEBREW_NO_AUTO_UPDATE rectangle"')])
    assert ok.ok and ok.stdout == b"1 rectangle" and ok.audit()["stdout_bytes"] == 11
    big = pr.run_bounded([script(tmp_path, f"head -c {pr.MAX_OUTPUT_BYTES * 8} /dev/zero")])  # no end marker
    assert big.error == "output-too-large" and big.stdout == b"" and big.stderr == b""
    a = big.audit()
    assert a["stdout_bytes"] == 0 and a["stdout_sha256"] == hashlib_empty()
    flood = pr.run_bounded([script(tmp_path, f"head -c {pr.MAX_OUTPUT_BYTES * 8} /dev/zero >&2")])
    assert flood.error == "output-too-large" and flood.audit()["stderr_bytes"] == 0
    slow = pr.run_bounded([script(tmp_path, "sleep 30")], timeout=0.5)
    assert slow.error == "timeout" and slow.stdout == b""
    chatty = pr.run_bounded([script(tmp_path, "while :; do printf x; sleep 0.05; done")], timeout=0.5)
    assert chatty.error == "timeout" and chatty.stdout == b""  # shared deadline, partial bytes dropped


def hidden_digest_free(text):
    return text


def hashlib_empty():
    import hashlib

    return hashlib.sha256(b"").hexdigest()


# --- hidutil table: the real VM captures and the contract around them ---------------


def key(r, rid="system.keyboard.userKeyMapping"):
    return next(i for i in r["families"]["system.keyboard"] if i["id"] == rid)


def with_hid(world, raw):
    return observe(world, Host(hidutil=(raw, b"", 0)))


def test_real_mapped_capture_five_agreeing_records_match_one_expected_pair(world):
    t = dd.parse_hidutil_table(HID)
    assert t.counts() == {"populated": 5, "empty": 0, "null": 2}
    item = key(with_hid(world, HID))
    assert (item["status"], item["reason"]) == ("matching", "equal")  # regression: was drifted (5 pairs vs 1)
    assert item["scope"] == "observed-registry-records" and item["records"]["populated"] == 5
    assert "not proof of a particular physical keyboard" in item["note"]
    assert with_hid(world, HID)["state"] == "clean"


def test_real_cleared_capture_is_a_valid_empty_mapping_not_unparseable(world):
    t = dd.parse_hidutil_table(CLEARED)
    assert t.counts() == {"populated": 0, "empty": 5, "null": 2}
    item = key(with_hid(world, CLEARED))
    assert (item["status"], item["reason"]) == ("drifted", "mapping-differs")  # regression: was unverified
    assert dd.parse_hidutil_table(b"RegistryID  Key                   Value\n77672c52000001   UserKeyMapping   (null)\n").null == 1


def test_expected_empty_mapping_matches_cleared_and_all_null_tables(world):
    t = world["target"]
    e = evaluation_for(t)
    e["families"]["system.keyboard"] = [{"path": ["userKeyMapping"], "value": []}]
    p = plan(world["tmp"], t, e, world["flake"])
    for raw in (CLEARED, b"RegistryID  Key                   Value\n77672c52000001   UserKeyMapping   (null)\n"):
        r = dd.observe_drift(p, uid=UID, home=world["home"], runner=Host(hidutil=(raw, b"", 0)), euid=UID, generation_link=world["link"])
        assert statuses(r)["system.keyboard.userKeyMapping"] == ("matching", "equal")
    r = dd.observe_drift(p, uid=UID, home=world["home"], runner=Host(), euid=UID, generation_link=world["link"])
    assert statuses(r)["system.keyboard.userKeyMapping"] == ("drifted", "mapping-differs")


def test_different_populated_pair_is_drift(world):
    other = HID.replace(b"30064771296", b"30064771113")
    assert (key(with_hid(world, other))["status"], key(with_hid(world, other))["reason"]) == ("drifted", "mapping-differs")


def test_heterogeneous_populated_records_are_never_collapsed_to_a_union(world):
    one_differs = HID.replace(b"30064771296", b"30064771113", 1)  # first record only
    item = key(with_hid(world, one_differs))
    assert (item["status"], item["reason"]) == ("unverified", "heterogeneous-records")
    assert with_hid(world, one_differs)["state"] == "unverified"
    mixed = HID.replace(b"{\n        HIDKeyboardModifierMappingDst = 30064771296;\n        HIDKeyboardModifierMappingSrc = 30064771129;\n    }\n", b"", 1)
    assert dd.parse_hidutil_table(mixed).empty == 1
    assert key(with_hid(world, mixed))["reason"] == "heterogeneous-records"  # populated plus explicit-empty


def test_empty_stdout_is_unknown_and_malformed_tables_are_refused(world):
    for raw in (b"", b"  \n\n"):
        item = key(with_hid(world, raw))
        assert (item["status"], item["reason"]) == ("unverified", "empty-output")
    head = b"RegistryID  Key                   Value\n"
    rec = b"100000319   UserKeyMapping   (null)\n"
    blk = (b"100000168   UserKeyMapping   (\n        {\n        HIDKeyboardModifierMappingDst = 1;\n"
           b"        HIDKeyboardModifierMappingSrc = 2;\n    }\n)\n")
    for raw in (
        head,  # no records
        rec,  # no header
        b"(null)\n",  # the old flat form
        b"(\n)\n",
        head + rec + rec,  # duplicate registry id
        head + rec.replace(b"UserKeyMapping", b"OtherKey"),
        head + b"zzzz   UserKeyMapping   (null)\n",
        head + rec + b"junk\n",
        head + blk[:-2],  # unterminated
        head + blk.replace(b"        HIDKeyboardModifierMappingSrc = 2;\n", b"        HIDKeyboardModifierMappingDst = 3;\n"),
        head + blk.replace(b"= 2;", b"= x;"),
        head + blk.replace(b"    }\n)", b"    },\n)"),
        head + blk.replace(b"(\n", b"(\n        extra\n", 1),
        head + rec.replace(b"\n", b"\r\n"),
        b"\xff\xfe",
    ):
        item = key(with_hid(world, raw))
        assert (item["status"], item["reason"]) == ("unverified", "unparseable-output"), raw
        assert with_hid(world, raw)["state"] == "unverified"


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
    for banned in ("shell=True", "os.system", "bootstrap", "kickstart", "--impure", "--set\""):
        assert banned not in src, banned


# --- brew needs HOME: the VM's probe-error:exit-1 ----------------------------------------


BREW_LAUNCHER = """#!/bin/sh
# the real launcher (lines 38-42): fail fast when HOME is unset
if [ -z "${HOME:-}" ]; then
  echo "Error: \\$HOME must be set to run brew." >&2
  exit 1
fi
[ "$HOMEBREW_NO_AUTO_UPDATE" = 1 ] && printf 'home=%s\\nrectangle\\n' "$HOME"
"""


@pytest.fixture
def fake_brew(tmp_path, monkeypatch):
    f = tmp_path / "brew"
    f.write_text(BREW_LAUNCHER)
    f.chmod(0o755)
    monkeypatch.setattr(pr, "BREW_PATHS", frozenset({str(f)}))
    monkeypatch.setattr(pr, "BREW_BY_SYSTEM", {"aarch64-darwin": str(f), "x86_64-darwin": str(f)})
    monkeypatch.setattr(dd, "BREW_BY_SYSTEM", pr.BREW_BY_SYSTEM)
    return str(f)


def test_launcher_precondition_is_what_failed_without_home(fake_brew):
    bare = pr.run_bounded([fake_brew, "list", "--cask"])  # the old strict env
    assert bare.returncode == 1 and b"HOME must be set" in bare.stderr and not bare.ok


def test_brew_listing_gets_the_account_database_home_and_stays_read_only(fake_brew, monkeypatch):
    monkeypatch.setenv("HOME", "/tmp/caller-controlled-evil")
    r = pr.run_probe([fake_brew, "list", "--cask"])
    import pwd

    real = pwd.getpwuid(os.geteuid()).pw_dir
    assert r.ok and r.stdout.decode().splitlines() == [f"home={real}", "rectangle"]
    assert "evil" not in r.stdout.decode()
    assert pr.run_probe([fake_brew, "list", "--cask", "--force"]).error == "not-allowed"
    assert "HOME" not in pr.PROBE_ENV  # the shared environment stays strict
    plain = pr.run_bounded([script_home()])
    assert plain.stdout == b"unset"  # every other probe still has no HOME


def script_home():
    import tempfile

    f = Path(tempfile.mkdtemp()) / "p.sh"
    f.write_text('#!/bin/sh\nprintf "${HOME-unset}"\n')
    f.chmod(0o755)
    return str(f)


@pytest.mark.parametrize("home", [None, "relative/dir", "/", "/no/such/dir-xyz", "/tmp/../tmp", "/etc/passwd"])
def test_undeterminable_home_is_unverified_and_brew_never_runs(fake_brew, monkeypatch, home):
    class Entry:
        pw_dir = home

    def lookup(_uid):
        if home is None:
            raise KeyError("no such uid")
        return Entry()

    monkeypatch.setattr(pr.pwd, "getpwuid", lookup)
    r = pr.run_probe([fake_brew, "list", "--cask"])
    assert r.error == "home-undetermined" and r.stdout == b"" and r.returncode is None
    items = dd._casks([{"name": "rectangle"}], pr.run_probe, "aarch64-darwin")
    assert (items[0]["status"], items[0]["reason"]) == ("unverified", "probe-error:home-undetermined")


def test_cask_observation_installed_and_absent_through_the_real_runner(fake_brew):
    got = dd._casks([{"name": "rectangle"}, {"name": "alfred"}], pr.run_probe, "aarch64-darwin")
    assert [(i["id"], i["status"]) for i in got] == [
        ("homebrew.casks.rectangle", "matching"),
        ("homebrew.casks.alfred", "drifted"),
    ]
    assert "evil" not in json.dumps(got) and "home=" not in json.dumps(got)  # HOME never echoed


@pytest.mark.parametrize(
    "flag,other",
    [("--target-id", "someone-else"), ("--system", "x86_64-darwin"), ("--darwin-configuration", "another-key"),
     ("--target", "other.json"), ("--flake-dir", "/nonexistent"), ("--evaluation", "other.json"),
     ("--home", "/nonexistent-home"), ("--uid", "0")],
)
def test_drift_refuses_conflicting_repeated_options_like_plan(world, monkeypatch, capsys, flag, other):
    """The drift subcommand shares the plan parser's rule: a repeat with another
    value is an error (exit 2), never last-wins; no probe may run."""
    t = world["tmp"]
    (t / "target.json").write_text(json.dumps(world["target"]))
    (t / "eval.json").write_text(json.dumps(evaluation_for(world["target"])))
    uid = os.geteuid()
    argv = ["darwin-target", "drift", "--target-id", "tendcf-darwin-spike", "--system", "aarch64-darwin",
            "--darwin-configuration", "tendcf-darwin-spike", "--target", str(t / "target.json"),
            "--flake-dir", str(world["flake"]), "--evaluation", str(t / "eval.json"),
            "--home", str(world["home"]), "--uid", str(uid), "--json"]

    def no_probe(*a, **k):
        raise AssertionError("a probe ran")

    monkeypatch.setattr(dd, "run_probe", no_probe)
    monkeypatch.setattr("tendcf.darwin_target_cli.observe_drift", no_probe)
    capsys.readouterr()
    if flag == "--uid" and str(uid) == other:
        other = "1"
    with pytest.raises(SystemExit) as exc:
        main([*argv, flag, other])
    assert exc.value.code == 2 and "conflicting values" in capsys.readouterr().err
    with pytest.raises(SystemExit):  # argument order must not matter
        main([*argv[:2], flag, other, *argv[2:]])
