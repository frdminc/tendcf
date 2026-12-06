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
def world(tmp_path, monkeypatch):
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
    monkeypatch.setattr(dd, "account_home", lambda uid: str(home))  # the account database, faked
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
    gone = observe(world, Host(launchctl=(b"", b'Could not find service "org.tendcf.spike.drift-probe" in domain for user gui: 501\n', 113)))
    assert statuses(gone)[k] == ("drifted", "not-registered")
    for blob in (b'Could not find service "x" in domain for user gui: 501\n',  # another label
                 b'Could not find service "org.tendcf.spike.drift-probe" in domain for user gui: 502\n',  # another uid
                 b'Operation not permitted. Could not find service "org.tendcf.spike.drift-probe"\n'):
        r = observe(world, Host(launchctl=(b"", blob, 113)))
        assert statuses(r)[k][0] == "unverified", blob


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
[ "$HOMEBREW_NO_AUTO_UPDATE" = 1 ] && printf 'home=%s\\n' "$HOME" >&2
printf 'rectangle\\n'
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
    r = pr.run_probe([fake_brew, "list", "--cask"], expected_uid=os.geteuid())
    import pwd

    real = pwd.getpwuid(os.geteuid()).pw_dir
    assert r.ok and r.stdout.decode().splitlines() == ["rectangle"] and r.stderr.decode().strip() == f"home={real}"
    assert "evil" not in r.stderr.decode()
    assert pr.run_probe([fake_brew, "list", "--cask", "--force"]).error == "not-allowed"
    assert "HOME" not in pr.PROBE_ENV  # the shared environment stays strict
    plain = pr.run_bounded([script_home()])
    assert plain.stdout == b"unset"  # every other probe still has no HOME


def mine(argv):
    return pr.run_probe(argv, expected_uid=os.geteuid())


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
    r = pr.run_probe([fake_brew, "list", "--cask"], expected_uid=os.geteuid())
    assert r.error == "home-undetermined" and r.stdout == b"" and r.returncode is None
    items = dd._casks([{"name": "rectangle"}], mine, "aarch64-darwin", identity_ok=True, euid=os.geteuid())
    assert (items[0]["status"], items[0]["reason"]) == ("unverified", "probe-error:home-undetermined")


def test_cask_observation_installed_and_absent_through_the_real_runner(fake_brew):
    got = dd._casks([{"name": "rectangle"}, {"name": "alfred"}], mine, "aarch64-darwin", identity_ok=True, euid=os.geteuid())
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


# --- Astra review of bc61d542, nine findings: fixtures and mocks only, no real probe on this Mac ----------

import time  # noqa: E402

PLIST_K = "launchd.agents:user-agent:org.tendcf.spike.drift-probe:plist"
REG_K = "launchd.agents:user-agent:org.tendcf.spike.drift-probe:registration"
LABEL = "org.tendcf.spike.drift-probe"


def agent_plist(world, **fields):
    data = {"Label": LABEL, "ProgramArguments": ["/usr/bin/true"], "RunAtLoad": False, **fields}
    path = world["home"] / "Library" / "LaunchAgents" / f"{LABEL}.plist"
    path.unlink(missing_ok=True)
    path.write_bytes(plistlib.dumps(data))
    return path


# 1. the account database decides the home
@pytest.mark.parametrize("bad", ["", "relative/home", "/Users/someone-else-valid"])
def test_home_must_equal_the_account_database_home(world, bad):
    host = Host()
    with pytest.raises(DarwinTargetError, match="account-database home"):
        dd.observe_drift(world["plan"], uid=UID, home=bad, runner=host, euid=UID, generation_link=world["link"])
    assert host.calls == []  # refused before any probe


def test_undetermined_account_home_leaves_user_agents_unverified_without_a_per_user_read(world, monkeypatch):
    monkeypatch.setattr(dd, "account_home", lambda uid: None)
    host = Host()
    r = observe(world, host)
    assert statuses(r)[PLIST_K] == ("unverified", "account-home-undetermined")
    assert statuses(r)[REG_K] == ("unverified", "account-home-undetermined")
    assert not any(c[0] == pr.LAUNCHCTL for c in host.calls) and r["identity"]["home"] == "undetermined"


def test_cli_refuses_empty_relative_and_foreign_homes(world, monkeypatch, capsys):
    t = world["tmp"]
    (t / "target.json").write_text(json.dumps(world["target"]))
    (t / "eval.json").write_text(json.dumps(evaluation_for(world["target"])))
    monkeypatch.setattr(dd, "run_probe", lambda *a, **k: (_ for _ in ()).throw(AssertionError("probe ran")))
    for bad in ("", "rel/home", str(t)):
        argv = ["darwin-target", "drift", "--target-id", "tendcf-darwin-spike", "--system", "aarch64-darwin",
                "--darwin-configuration", "tendcf-darwin-spike", "--target", str(t / "target.json"),
                "--flake-dir", str(world["flake"]), "--evaluation", str(t / "eval.json"),
                "--home", bad, "--uid", str(os.geteuid()), "--json"]
        assert main(argv) == 2 and "account-database home" in capsys.readouterr().err


# 2. Homebrew authority
def plan_with_casks(world, casks):
    e = evaluation_for(world["target"])
    e["families"]["homebrew.casks"] = casks
    return plan(world["tmp"], world["target"], e, world["flake"])


def test_brew_never_starts_without_a_managed_cask(world):
    host = Host()
    r = dd.observe_drift(plan_with_casks(world, []), uid=UID, home=world["home"], runner=host, euid=UID, generation_link=world["link"])
    assert not any("brew" in c[0] for c in host.calls) and r["families"]["homebrew.casks"] == []


def test_brew_never_starts_for_another_uid_or_for_root(world, monkeypatch):
    host = Host()
    r = dd.observe_drift(world["plan"], uid=UID, home=world["home"], runner=host, euid=UID + 1, generation_link=world["link"])
    assert not any("brew" in c[0] for c in host.calls)
    assert statuses(r)["homebrew.casks.rectangle"] == ("unverified", "identity-mismatch")
    monkeypatch.setattr(dd, "account_home", lambda uid: str(world["home"]))
    host = Host()
    r = dd.observe_drift(world["plan"], uid=0, home=world["home"], runner=host, euid=0, generation_link=world["link"])
    assert not any("brew" in c[0] for c in host.calls)
    assert statuses(r)["homebrew.casks.rectangle"] == ("unverified", "privileged-brew-refused")


def test_probe_level_guard_refuses_unspecified_wrong_and_untrusted_brew(fake_brew, tmp_path):
    assert pr.run_probe([fake_brew, "list", "--cask"]).error == "identity-refused"
    assert pr.run_probe([fake_brew, "list", "--cask"], expected_uid=os.geteuid() + 1).error == "identity-refused"
    assert pr.brew_executable_trusted(fake_brew, os.geteuid())
    if os.geteuid() != 0:
        assert not pr.brew_executable_trusted(fake_brew, os.geteuid() + 1)  # owned by neither root nor that uid
    os.chmod(fake_brew, 0o757)
    assert not pr.brew_executable_trusted(fake_brew, os.geteuid())  # world-writable launcher
    assert pr.run_probe([fake_brew, "list", "--cask"], expected_uid=os.geteuid()).error == "brew-untrusted-owner"


# 3. descriptor-backed bounded plist read under the store-link policy
def test_plist_read_is_capped_on_the_descriptor_and_never_by_pathname(world, monkeypatch):
    monkeypatch.setattr(dd, "MAX_PLIST_BYTES", 64)
    agent_plist(world, Padding="x" * 200)
    assert statuses(observe(world, Host()))[PLIST_K] == ("unverified", "probe-error:plist-too-large")
    src = Path(dd.__file__).read_text()
    assert "read_bytes" not in src and "os.stat(path" not in src
    r, w = os.pipe()
    os.write(w, b"x" * 11)
    os.close(w)
    assert dd._read_capped(r, 10) is None
    os.close(r)
    r, w = os.pipe()
    os.write(w, b"x" * 10)
    os.close(w)
    assert dd._read_capped(r, 10) == b"x" * 10
    os.close(r)


def test_plist_fifo_directory_and_foreign_links_are_unverified_not_read(world, tmp_path, monkeypatch):
    path = world["home"] / "Library" / "LaunchAgents" / f"{LABEL}.plist"
    path.unlink()
    os.mkfifo(path)
    assert statuses(observe(world, Host()))[PLIST_K] == ("unverified", "probe-error:plist-not-a-regular-file")
    path.unlink()
    outside = tmp_path / "outside.plist"
    outside.write_bytes(plistlib.dumps({"Label": LABEL}))
    path.symlink_to(outside)  # a link, but not into the store
    assert statuses(observe(world, Host()))[PLIST_K] == ("unverified", "probe-error:plist-link-not-in-store")
    path.unlink()
    path.symlink_to("../../relative.plist")
    assert statuses(observe(world, Host()))[PLIST_K][1] == "probe-error:plist-link-not-in-store"
    # a symlinked directory component is never followed
    path.unlink()
    agents = world["home"] / "Library" / "LaunchAgents"
    agents.rmdir()
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    (elsewhere / f"{LABEL}.plist").write_bytes(plistlib.dumps({"Label": LABEL}))
    agents.symlink_to(elsewhere)
    assert statuses(observe(world, Host()))[PLIST_K] == ("unverified", "probe-error:plist-path-not-plain")


def test_plist_store_link_is_followed_under_the_policy(world, tmp_path, monkeypatch):
    store = tmp_path / "store"
    entry = store / ("a" * 32 + "-launchd-agent")
    entry.mkdir(parents=True)
    monkeypatch.setattr(dd, "STORE_ROOT", str(store))
    real = entry / f"{LABEL}.plist"
    real.write_bytes(plistlib.dumps({"Label": LABEL, "ProgramArguments": ["/usr/bin/true"], "RunAtLoad": False}))
    path = world["home"] / "Library" / "LaunchAgents" / f"{LABEL}.plist"
    path.unlink()
    path.symlink_to(real)
    args = (str(world["home"]), ("Library", "LaunchAgents"), f"{LABEL}.plist")
    os.chmod(real, 0o644)
    assert dd._read_plist(*args, os.geteuid())[1] == ""  # owned by the intended user, immutable mode
    if os.geteuid() != 0:
        assert dd._read_plist(*args, os.geteuid() + 1)[1] == "probe-error:plist-store-file-owner-or-mode"  # foreign owner
    os.chmod(real, 0o666)  # a store file others can write is not immutable
    assert dd._read_plist(*args, os.geteuid())[1] == "probe-error:plist-store-file-owner-or-mode"


# 4. plist types and malformed XML
@pytest.mark.parametrize("bad", ["false", 0, "", None])
def test_run_at_load_present_but_not_a_boolean_is_type_drift(world, bad):
    if bad is None:
        pytest.skip("plist has no null")
    agent_plist(world, RunAtLoad=bad)
    assert statuses(observe(world, Host()))[PLIST_K] == ("drifted", "run-at-load-type-differs")


def test_absent_run_at_load_is_the_documented_false_default(world):
    path = agent_plist(world)
    path.write_bytes(plistlib.dumps({"Label": LABEL, "ProgramArguments": ["/usr/bin/true"]}))
    assert statuses(observe(world, Host()))[PLIST_K] == ("matching", "equal")


def test_recognized_but_truncated_xml_is_unverified_and_other_observations_survive(world):
    path = world["home"] / "Library" / "LaunchAgents" / f"{LABEL}.plist"
    path.write_bytes(b'<?xml version="1.0" encoding="UTF-8"?>\n<plist version="1.0"><dict><key>Label</key><str')
    r = observe(world, Host())
    assert statuses(r)[PLIST_K] == ("unverified", "unparseable-plist")
    assert statuses(r)[REG_K] == ("matching", "registered") and statuses(r)["homebrew.casks.rectangle"][0] == "matching"


# 5. typed preference and registration evidence
class FlippingHost(Host):
    def __call__(self, argv):
        if argv[1] == "read-type" and sum(c[1] == "read-type" for c in self.calls) == 1:
            self.calls.append(list(argv))
            return res(argv, b"Type is string\n")
        return super().__call__(argv)


def test_typed_preference_requires_recognized_stable_exact_evidence(world):
    k = "system.defaults.dock.autohide"
    assert statuses(observe(world, Host(**{"read-type": (b"Type is string\n", b"", 0)})))[k][1] == "type-differs"
    for out in (b"", b"Type is\n", b"Type is mystery\n", b"\xff", b"Type is boolean\nextra\n"):
        assert statuses(observe(world, Host(**{"read-type": (out, b"", 0)})))[k] == ("unverified", "unparseable-type-output"), out
    assert statuses(observe(world, FlippingHost()))[k] == ("unverified", "changed-during-read")
    msg = b"The domain/default pair of (com.apple.dock, autohide) does not exist\n"
    for err, rc in ((b"Permission denied; does not exist\n", 1), (msg.replace(b"autohide", b"other"), 1), (msg, 2), (msg + b"extra\n", 1)):
        assert statuses(observe(world, Host(**{"read-type": (b"", err, rc)})))[k][0] == "unverified", (err, rc)


# 6. Homebrew inventory grammar
@pytest.mark.parametrize("out", [b"home=/Users/x\n", b"rectangle\nhome=/x\n", b"rectangle\n\nother\n", b"rectangle\nrectangle\n",
                                 b"rectangle", b"rectangle\r\n", b"\xff\xfe\n", b"Warning: something\n"])
def test_malformed_successful_inventory_is_unverified_never_missing_or_installed(world, out):
    s = statuses(observe(world, Host(brew=(out, b"", 0))))
    assert s["homebrew.casks.rectangle"] == ("unverified", "malformed-inventory"), out


def test_valid_empty_inventory_is_a_real_absence(world):
    assert statuses(observe(world, Host(brew=(b"", b"", 0))))["homebrew.casks.rectangle"] == ("drifted", "cask-missing")


# 7. the probe's own process group
def alive(pid):
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    return True


def gone_within(pid, seconds=5.0):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if not alive(pid):
            return True
        time.sleep(0.05)
    return False


@pytest.mark.parametrize("body,kw,error", [
    ('sleep 60 &\necho $! > "$PIDF"\nwait', {"timeout": 0.6}, "timeout"),
    ('sleep 60 &\necho $! > "$PIDF"\nhead -c 600000 /dev/zero', {}, "output-too-large"),
    ('sleep 60 </dev/null >/dev/null 2>&1 &\necho $! > "$PIDF"\nexit 0', {}, None),  # leader exits, helper lingers
])
def test_helper_processes_of_the_probe_group_do_not_outlive_it(tmp_path, monkeypatch, body, kw, error):
    pidf = tmp_path / "helper.pid"
    monkeypatch.setitem(pr.PROBE_ENV, "PIDF", str(pidf))
    result = pr.run_bounded([script(tmp_path, body)], **kw)
    assert result.error == error
    pid = int(pidf.read_text())
    assert gone_within(pid), "the helper outlived the probe"


# 8. HID values beyond 2**53
def test_hid_value_above_the_json_safe_range_still_gives_a_complete_report(world):
    big = HID.replace(b"30064771296", b"9007199254740992")
    r = observe(world, Host(hidutil=(big, b"", 0)))
    item = key(r)
    assert (item["status"], item["reason"]) == ("drifted", "mapping-differs")
    assert "unrepresentable" not in dd.report_json(r)  # losslessly digested, not the defensive fallback
    json.loads(dd.report_json(r))
    top = HID.replace(b"30064771296", str(2**64 - 1).encode())
    assert key(observe(world, Host(hidutil=(top, b"", 0))))["reason"] == "mapping-differs"
    over = HID.replace(b"30064771296", str(2**64).encode())
    assert key(observe(world, Host(hidutil=(over, b"", 0))))["reason"] == "unparseable-output"


# 9. generation link text
def test_unrecognized_generation_link_text_is_hashed_not_copied(world):
    for text in ("/Users/private/secret-place", "relative/target", "/nix/store/short-darwin-system-x"):
        Path(world["link"]).unlink()
        os.symlink(text, world["link"])
        r = observe(world, Host())
        assert r["generation"]["status"] == "unverified" and r["generation"]["reason"] == "closure-link-unrecognized"
        assert "secret" not in json.dumps(r) and "relative/target" not in json.dumps(r)
        assert r["state"] == "unverified"


def test_system_profile_links_are_a_supported_explicit_layout(world, tmp_path, monkeypatch):
    prof = tmp_path / "profiles"
    prof.mkdir()
    monkeypatch.setattr(dd, "SYSTEM_PROFILE_DIR", str(prof))
    os.symlink(CLOSURE, prof / "system-3-link")
    os.symlink("system-3-link", prof / "system")
    for start in (str(prof / "system"), "system", str(prof / "system-3-link")):
        Path(world["link"]).unlink()
        os.symlink(start, world["link"])
        assert statuses(observe(world, Host()))["generation"] == ("matching", "equal"), start
    other = "/nix/store/" + "b" * 32 + "-darwin-system-other"
    (prof / "system-3-link").unlink()
    os.symlink(other, prof / "system-3-link")
    assert statuses(observe(world, Host()))["generation"] == ("drifted", "closure-differs")


def test_vm_result_matching_generation_and_plist_still_report_registration_drift(world):
    gone = b'Could not find service "' + LABEL.encode() + b'" in domain for user gui: 501\n'
    r = observe(world, Host(launchctl=(b"", gone, 113)))
    s = statuses(r)
    assert s["generation"] == ("matching", "equal") and s[PLIST_K] == ("matching", "equal")
    assert s[REG_K] == ("drifted", "not-registered") and r["state"] == "drifted"
    nogui = observe(world, Host(launchctl=(b"", b"Bad request.\nCould not find domain for user gui: 501\n", 113)))
    assert statuses(nogui)[REG_K] == ("unverified", "no-gui-session")
