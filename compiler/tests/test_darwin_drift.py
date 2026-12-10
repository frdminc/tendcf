"""Slice 3: read-only drift observer. Drift (probe established a difference) is not
an observation error (probe could not establish state); neither is ever clean."""

from __future__ import annotations

import base64
import functools
import io
import json
import os
import platform
import plistlib
import signal
import stat
import subprocess
import threading
from pathlib import Path
from types import SimpleNamespace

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
NATIVE_ABSENT_ERR = (DATA / "launchctl-print-absent.stderr").read_bytes()  # verbatim, from the intended guest
NATIVE_ABSENT_OUT = (DATA / "launchctl-print-absent.stdout").read_bytes()
NATIVE_ABSENT_EXIT = 113


def dock(value=True, **more):
    """What `defaults export com.apple.dock -` prints: one plist, every value typed."""
    return plistlib.dumps({"autohide": value, "orientation": "bottom", **more})


def res(argv, out=b"", err=b"", rc=0, error=None):
    return pr.ProbeResult(tuple(argv), None if error else rc, out, err, error)


class Host:
    """A fake host: answers each allow-listed probe by its argv."""

    def __init__(self, **over):
        self.answers = {
            "defaults": (dock(True), b"", 0),
            "hidutil": (HID, b"", 0),
            "launchctl": (b"service = ...\n", b"", 0),
            "brew": (b"rectangle\nother\n", b"", 0),
        }
        for k, v in over.items():
            self.answers[k] = v
        self.calls = []

    def __call__(self, argv):
        self.calls.append(list(argv))
        out, err, rc = self.answers[os.path.basename(argv[0])]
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
    host = Host(defaults=(dock(False), b"", 0), brew=(b"other\n", b"", 0), hidutil=(CLEARED, b"", 0))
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
    unset = observe(world, Host(defaults=(plistlib.dumps({"orientation": "left"}), b"", 0)))  # exported, key absent
    assert statuses(unset)["system.defaults.dock.autohide"] == ("drifted", "unset")
    for answers, key, reason in (
        ({"defaults": ("timeout", b"", 0)}, "system.defaults.dock.autohide", "probe-error:timeout"),
        ({"brew": ("executable-missing", b"", 0)}, "homebrew.casks.rectangle", "probe-error:executable-missing"),
        ({"hidutil": (b"garbage", b"", 0)}, "system.keyboard.userKeyMapping", "unparseable-output"),
        ({"defaults": (b"maybe", b"", 0)}, "system.defaults.dock.autohide", "unparseable-export"),
    ):
        r = observe(world, Host(**answers))
        assert statuses(r)[key] == ("unverified", reason) and r["state"] == "unverified", key


def test_gui_session_missing_vs_service_missing_vs_registered(world):
    k = "launchd.agents:user-agent:org.tendcf.spike.drift-probe:registration"
    no_gui = observe(world, Host(launchctl=(b"", b"Bad request.\nCould not find domain for user gui: 501\n", 113)))
    assert statuses(no_gui)[k] == ("unverified", "no-gui-session") and no_gui["state"] == "unverified"
    gone = observe(world, Host(launchctl=(NATIVE_ABSENT_OUT, NATIVE_ABSENT_ERR, NATIVE_ABSENT_EXIT)))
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
    host = Host(defaults=(dock(True), b"OWNER-SECRET-TEXT", 0))
    text = dd.report_json(dd.observe_drift(p, uid=UID, home=world["home"], runner=host, euid=UID, generation_link=world["link"]))
    assert "OWNER-SECRET-TEXT" not in text and "stdout_sha256" in text


def test_probe_runner_accepts_only_exact_fixed_read_only_shapes(tmp_path):
    H = pr.HIDUTIL
    for bad in (
        ["/bin/echo", "x"],
        ["defaults", "read", "a", "b"],
        [pr.DEFAULTS, "read", "a", "b"],  # the separate type and value reads are gone
        [pr.DEFAULTS, "read-type", "a", "b"],
        [pr.DEFAULTS, "export", "a", "/tmp/out.plist"],  # export to a file is a write
        [pr.DEFAULTS, "export", "a"],
        [pr.DEFAULTS, "export", "a", "-", "b"],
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
    assert pr.probe_shape_ok([pr.DEFAULTS, "export", "com.apple.dock", "-"])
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
    assert run(Host(defaults=(dock(False), b"", 0))) == 1 and seen["out"]["state"] == "drifted"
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


def lenient_lstat(*roots):
    """Directories above the test's tmp dir (a world-writable /tmp on Linux) are not what these
    tests are about: report them as plain 0755 directories owned by the caller."""
    ancestors = set()
    for root in roots:
        for r in (str(root), os.path.realpath(root)):
            parts = [p for p in r.split("/") if p]
            ancestors |= {"/" + "/".join(parts[:i]) for i in range(len(parts))}

    def fake(path):
        if path in ancestors:
            return os.stat_result((stat.S_IFDIR | 0o755, 0, 0, 1, os.geteuid(), 0, 0, 0, 0, 0))
        return os.lstat(path)

    return fake


@pytest.fixture
def fake_brew(tmp_path, monkeypatch):
    f = tmp_path / "brew"
    f.write_text(BREW_LAUNCHER)
    f.chmod(0o755)
    monkeypatch.setattr(pr, "BREW_PATHS", frozenset({str(f)}))
    monkeypatch.setattr(pr, "BREW_BY_SYSTEM", {"aarch64-darwin": str(f), "x86_64-darwin": str(f)})
    monkeypatch.setattr(pr, "MACHINE_BY_BREW", {str(f): platform.machine()})
    monkeypatch.setattr(dd, "BREW_BY_SYSTEM", pr.BREW_BY_SYSTEM)
    monkeypatch.setattr(
        pr, "brew_executable_trusted",
        functools.partial(pr.brew_executable_trusted, lstat=lenient_lstat(tmp_path)),
    )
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


@pytest.mark.parametrize("flag", ["--flake-dir", "--home"])
def test_cli_refuses_empty_paths_from_valid_flake_cwd(flag, world, monkeypatch, capsys):
    t = world["tmp"]
    target = t / "target.json"
    evaluation = t / "eval.json"
    target.write_text(json.dumps(world["target"]))
    evaluation.write_text(json.dumps(evaluation_for(world["target"])))
    monkeypatch.chdir(world["flake"])
    monkeypatch.setattr(dd, "account_home", lambda uid: None)
    monkeypatch.setattr(dd, "run_probe", lambda *a, **k: pytest.fail("probe ran"))
    argv = ["darwin-target", "drift", "--target-id", "tendcf-darwin-spike", "--system", "aarch64-darwin",
            "--darwin-configuration", "tendcf-darwin-spike", "--target", str(target),
            "--flake-dir", str(world["flake"]), "--evaluation", str(evaluation),
            "--home", str(world["home"]), "--uid", str(os.geteuid()), "--json"]
    argv[argv.index(flag) + 1] = ""

    assert main(argv) == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err == f"tendcf darwin-target drift: {flag} must not be empty\n"


def test_cli_refuses_relative_and_foreign_homes(world, monkeypatch, capsys):
    t = world["tmp"]
    (t / "target.json").write_text(json.dumps(world["target"]))
    (t / "eval.json").write_text(json.dumps(evaluation_for(world["target"])))
    monkeypatch.setattr(dd, "run_probe", lambda *a, **k: (_ for _ in ()).throw(AssertionError("probe ran")))
    for bad in ("rel/home", str(t)):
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


def test_brew_is_refused_on_a_host_of_the_other_machine_type(fake_brew, monkeypatch):
    other = "x86_64" if platform.machine() != "x86_64" else "arm64"
    monkeypatch.setattr(pr, "MACHINE_BY_BREW", {fake_brew: other})
    r = pr.run_probe([fake_brew, "list", "--cask"], expected_uid=os.geteuid())
    assert r.error == "architecture-mismatch" and r.returncode is None
    assert pr.MACHINE_BY_BREW is not None and set(pr.BREW_BY_SYSTEM) == {"aarch64-darwin", "x86_64-darwin"}


def fake_tree(entries):
    """lstat over a table {path: (kind, uid, gid, perm)}; realpath is the identity unless linked."""
    def lstat(path):
        if path not in entries:
            raise FileNotFoundError(path)
        kind, uid, gid, perm = entries[path]
        mode = {"d": stat.S_IFDIR, "f": stat.S_IFREG, "l": stat.S_IFLNK}[kind] | perm
        return os.stat_result((mode, 0, 0, 1, uid, gid, 0, 0, 0, 0))
    return lstat


HB = {  # a typical Apple-silicon Homebrew prefix owned by uid 501, group admin (80)
    "/": ("d", 0, 0, 0o755), "/opt": ("d", 0, 0, 0o755),
    "/opt/homebrew": ("d", 501, 80, 0o775), "/opt/homebrew/bin": ("d", 501, 80, 0o775),
    "/opt/homebrew/bin/brew": ("f", 501, 80, 0o755),
}


def trusted(entries, uid=501, path="/opt/homebrew/bin/brew", links=None):
    links = dict(links or {})

    def readlink(p):
        if p not in links:
            raise OSError(22, "not a link", p)
        return links[p]

    return pr.brew_executable_trusted(path, uid, lstat=fake_tree(entries), readlink=readlink)


def test_brew_ownership_rule_covers_every_component_of_the_launch_path():
    assert trusted(HB)  # owner uid, group admin may write
    assert not trusted(HB, uid=502)  # another unprivileged user's prefix: its owner could change the code
    for path, entry in (
        ("/opt", ("d", 502, 0, 0o755)),  # an ancestor owned by someone else
        ("/opt/homebrew", ("d", 501, 20, 0o775)),  # group-writable, but not the admin group
        ("/opt/homebrew/bin", ("d", 501, 80, 0o777)),  # world-writable parent
        ("/opt/homebrew/bin/brew", ("f", 501, 20, 0o775)),  # group-writable launcher, wrong group
        ("/opt/homebrew/bin/brew", ("d", 501, 80, 0o755)),  # not a regular file
    ):
        assert not trusted({**HB, path: entry}), path
    # the launcher is a symlink into the repository clone: the link and the real file are both checked
    linked = {**HB, "/opt/homebrew/bin/brew": ("l", 501, 80, 0o755), "/opt/homebrew/Homebrew": ("d", 501, 80, 0o755),
              "/opt/homebrew/Homebrew/bin": ("d", 501, 80, 0o755), "/opt/homebrew/Homebrew/bin/brew": ("f", 501, 80, 0o755)}
    real = "/opt/homebrew/Homebrew/bin/brew"
    links = {"/opt/homebrew/bin/brew": real}
    assert trusted(linked, links=links)
    assert not trusted({**linked, real: ("f", 502, 80, 0o755)}, links=links)  # the target owned by another user
    assert not trusted({**linked, "/opt/homebrew/Homebrew/bin": ("d", 502, 80, 0o755)}, links=links)
    assert not trusted({**linked, "/opt/homebrew/bin/brew": ("l", 502, 80, 0o755)}, links=links)  # the link itself
    assert not trusted({k: v for k, v in HB.items() if k != "/opt/homebrew/bin"})  # an unreadable component


def test_brew_walk_checks_every_link_and_directory_of_a_multi_hop_chain():
    """brew -> /opt/second/hop -> /opt/homebrew/Homebrew/bin/brew: `/opt/second` (a directory
    holding the middle link) and the middle link are in neither the requested path nor the final
    real path, so a prefix check of those two alone never saw them."""
    real = "/opt/homebrew/Homebrew/bin/brew"
    chain = {**HB, "/opt/homebrew/bin/brew": ("l", 501, 80, 0o755), "/opt/second": ("d", 501, 80, 0o755),
             "/opt/second/hop": ("l", 501, 80, 0o755), "/opt/homebrew/Homebrew": ("d", 501, 80, 0o755),
             "/opt/homebrew/Homebrew/bin": ("d", 501, 80, 0o755), real: ("f", 501, 80, 0o755)}
    links = {"/opt/homebrew/bin/brew": "/opt/second/hop", "/opt/second/hop": real}
    assert trusted(chain, links=links)
    assert not trusted({**chain, "/opt/second": ("d", 502, 0, 0o755)}, links=links)  # the intermediate directory
    assert not trusted({**chain, "/opt/second": ("d", 501, 80, 0o757)}, links=links)  # ... world-writable
    assert not trusted({**chain, "/opt/second/hop": ("l", 502, 80, 0o755)}, links=links)  # the intermediate link
    assert not trusted({**chain, "/opt/second/hop": ("d", 501, 80, 0o755)}, links=links)  # not a link, not a file


def test_brew_walk_covers_directory_links_relative_targets_and_dotdot():
    # a directory component that is itself a link into another tree: the target directory is checked
    tree = {**HB, "/opt/homebrew/bin": ("l", 501, 80, 0o755), "/srv": ("d", 0, 0, 0o755), "/srv/elsewhere": ("d", 501, 80, 0o755),
            "/srv/elsewhere/brew": ("f", 501, 80, 0o755)}
    links = {"/opt/homebrew/bin": "/srv/elsewhere"}
    assert trusted(tree, links=links)
    assert not trusted({**tree, "/srv/elsewhere": ("d", 502, 80, 0o755)}, links=links)
    assert not trusted({**tree, "/srv": ("d", 502, 0, 0o755)}, links=links)
    # a relative target is spliced in next to the link, and `..` pops an already-checked directory
    rel = {**HB, "/opt/homebrew/bin/brew": ("l", 501, 80, 0o755), "/opt/homebrew/Homebrew": ("d", 501, 80, 0o755),
           "/opt/homebrew/Homebrew/bin": ("d", 501, 80, 0o755), "/opt/homebrew/Homebrew/bin/brew": ("f", 501, 80, 0o755)}
    assert trusted(rel, links={"/opt/homebrew/bin/brew": "../Homebrew/bin/brew"})
    assert not trusted({**rel, "/opt/homebrew/Homebrew/bin": ("d", 502, 80, 0o755)}, links={"/opt/homebrew/bin/brew": "../Homebrew/bin/brew"})


def test_brew_walk_fails_closed_on_loops_long_chains_and_odd_targets():
    base = {**HB, "/opt/homebrew/bin/brew": ("l", 501, 80, 0o755)}
    assert not trusted(base, links={"/opt/homebrew/bin/brew": "/opt/homebrew/bin/brew"})  # a loop
    chain = {**HB, "/opt/homebrew/bin/brew": ("l", 501, 80, 0o755)}
    links = {"/opt/homebrew/bin/brew": "/opt/homebrew/bin/h0"}
    n = pr.MAX_LINK_HOPS + 2
    for i in range(n):
        chain[f"/opt/homebrew/bin/h{i}"] = ("l", 501, 80, 0o755)
        links[f"/opt/homebrew/bin/h{i}"] = f"/opt/homebrew/bin/h{i + 1}"
    chain[f"/opt/homebrew/bin/h{n}"] = ("f", 501, 80, 0o755)
    assert not trusted(chain, links=links)  # one hop more than the bound is refused, not trusted
    for target in ("", "/opt/homebrew/\x00bin/brew"):
        assert not trusted(base, links={"/opt/homebrew/bin/brew": target})
    assert not trusted(base, links={})  # unreadable link
    assert not trusted(HB, path="opt/homebrew/bin/brew")  # not absolute
    assert not trusted(HB, path="/opt/homebrew/bin")  # resolves to a directory, not a launcher
    assert not trusted({**HB, "/": ("d", 502, 0, 0o755)})  # an untrusted root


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


def make_store(tmp_path, monkeypatch, world, body=None):
    store = tmp_path / "store"
    entry = store / ("a" * 32 + "-launchd-agent")
    entry.mkdir(parents=True)
    monkeypatch.setattr(dd, "STORE_ROOT", str(store))
    real = entry / f"{LABEL}.plist"
    real.write_bytes(body or plistlib.dumps({"Label": LABEL, "ProgramArguments": ["/usr/bin/true"], "RunAtLoad": False}))
    os.chmod(real, 0o644)
    path = world["home"] / "Library" / "LaunchAgents" / f"{LABEL}.plist"
    path.unlink()
    path.symlink_to(real)
    return store, entry, real, (str(world["home"]), ("Library", "LaunchAgents"), f"{LABEL}.plist")


def test_plist_store_link_is_followed_under_the_policy(world, tmp_path, monkeypatch):
    store, entry, real, args = make_store(tmp_path, monkeypatch, world)
    assert dd._read_plist(*args, os.geteuid())[1] == ""  # owned by the intended user, immutable mode
    if os.geteuid() != 0:
        assert dd._read_plist(*args, os.geteuid() + 1) == (None, "probe-error:plist-store-dir-owner-or-mode")  # foreign owner
    os.chmod(real, 0o666)  # a store file others can write is not immutable
    assert dd._read_plist(*args, os.geteuid())[1] == "probe-error:plist-store-file-owner-or-mode"


def test_store_walk_refuses_a_symlinked_store_directory_and_a_writable_one(world, tmp_path, monkeypatch):
    store, entry, real, args = make_store(tmp_path, monkeypatch, world)
    # a sub-directory of the entry that is itself a symlink out of the store
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / f"{LABEL}.plist").write_bytes(plistlib.dumps({"Label": LABEL}))
    (entry / "Library").symlink_to(outside)
    link = world["home"] / "Library" / "LaunchAgents" / f"{LABEL}.plist"
    link.unlink()
    link.symlink_to(str(entry / "Library" / f"{LABEL}.plist"))
    assert dd._read_plist(*args, os.geteuid()) == (None, "probe-error:plist-store-path-not-plain")
    # a symlinked ENTRY directory directly under the store root is refused the same way
    link.unlink()
    (store / ("b" * 32 + "-evil")).symlink_to(outside)
    link.symlink_to(str(store / ("b" * 32 + "-evil") / f"{LABEL}.plist"))
    assert dd._read_plist(*args, os.geteuid()) == (None, "probe-error:plist-store-path-not-plain")
    # a group-writable store directory is not immutable
    link.unlink()
    link.symlink_to(str(entry / f"{LABEL}.plist"))
    os.chmod(entry, 0o775)
    assert dd._read_plist(*args, os.geteuid()) == (None, "probe-error:plist-store-dir-owner-or-mode")


def test_a_leaf_that_vanishes_after_the_inspection_is_unverified_never_missing(world, monkeypatch):
    real_open = os.open
    path = world["home"] / "Library" / "LaunchAgents" / f"{LABEL}.plist"

    def vanishing(name, flags, *a, **k):
        if name == path.name and flags & os.O_NONBLOCK:
            path.unlink()  # replaced between the stat and the open
        return real_open(name, flags, *a, **k)

    monkeypatch.setattr(dd.os, "open", vanishing)
    got = statuses(observe(world, Host()))[PLIST_K]
    assert got == ("unverified", "probe-error:plist-changed-during-read")


def test_a_dangling_store_link_is_unverified_not_a_definitive_missing_file(world, tmp_path, monkeypatch):
    store, entry, real, args = make_store(tmp_path, monkeypatch, world)
    real.unlink()
    assert dd._read_plist(*args, os.geteuid()) == (None, "probe-error:plist-link-target-missing")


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


BAD_DATE_PLIST = (
    b'<?xml version="1.0" encoding="UTF-8"?>\n<plist version="1.0"><dict><key>Label</key><string>' + LABEL.encode()
    + b'</string><key>When</key><date>not-a-date</date></dict></plist>'
)


def test_a_malformed_plist_date_is_unverified_and_never_aborts_the_report(world, monkeypatch):
    path = world["home"] / "Library" / "LaunchAgents" / f"{LABEL}.plist"
    path.write_bytes(BAD_DATE_PLIST)
    r = observe(world, Host())  # whatever the installed parser raises on this input
    assert statuses(r)[PLIST_K] == ("unverified", "unparseable-plist")
    assert statuses(r)[REG_K] == ("matching", "registered") and statuses(r)["homebrew.casks.rectangle"][0] == "matching"
    json.loads(dd.report_json(r))
    # and for every exception type the parser could raise, as CPython's date handler does (AttributeError)
    path.write_bytes(plistlib.dumps({"Label": LABEL}))
    for exc in (AttributeError("groupdict"), KeyError("x"), IndexError("y"), TypeError("z")):
        monkeypatch.setattr(dd.plistlib, "loads", lambda raw, e=exc, **kw: (_ for _ in ()).throw(e))
        r = observe(world, Host())
        assert statuses(r)[PLIST_K] == ("unverified", "unparseable-plist"), exc
        assert statuses(r)[REG_K][0] == "matching"
    # the same boundary guards the preference export
    r = observe(world, Host())
    assert statuses(r)["system.defaults.dock.autohide"] == ("unverified", "unparseable-export")


XML_HEAD = b'<?xml version="1.0" encoding="UTF-8"?>\n'
APPLE_XML_HEAD = (
    XML_HEAD + b'<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" '
    b'"http://www.apple.com/DTDs/PropertyList-1.0.dtd">\n'
)
LABEL_DICT = b"<dict><key>Label</key><string>" + LABEL.encode() + b"</string><key>ProgramArguments</key><array><string>/usr/bin/true</string></array><key>RunAtLoad</key><false/></dict>"
DOCK_DICT = b"<dict><key>autohide</key><true/><key>orientation</key><string>bottom</string></dict>"

# Each is accepted by CPython's lenient plist parser (a dict comes out) but is not a plist.
NOT_PLISTS = {
    "foreign-root": XML_HEAD + b"<not-a-plist>" + LABEL_DICT + b"</not-a-plist>",
    "foreign-wrapper": XML_HEAD + b"<plist>" + b"<wrapper>" + LABEL_DICT + b"</wrapper></plist>",
    "unknown-sibling": XML_HEAD + b"<plist>" + LABEL_DICT + b"<extra/></plist>",
    "two-values": XML_HEAD + b"<plist>" + LABEL_DICT + b"<string>x</string></plist>",
    "empty-plist": XML_HEAD + b"<plist></plist>",
    "unknown-element-in-dict": XML_HEAD + b"<plist><dict><junk/><key>Label</key><string>" + LABEL.encode() + b"</string></dict></plist>",
    "key-without-value": XML_HEAD + b"<plist><dict><key>Label</key></dict></plist>",
    "value-without-key": XML_HEAD + b"<plist><dict><string>x</string></dict></plist>",
    "two-keys-in-a-row": XML_HEAD + b"<plist><dict><key>a</key><key>b</key><string>x</string></dict></plist>",
    "duplicate-key": XML_HEAD + b"<plist><dict><key>Label</key><string>a</string><key>Label</key><string>b</string></dict></plist>",
    "stray-text-in-dict": XML_HEAD + b"<plist><dict>junk<key>Label</key><string>x</string></dict></plist>",
    "stray-text-in-plist": XML_HEAD + b"<plist>junk" + LABEL_DICT + b"</plist>",
    "child-inside-a-string": XML_HEAD + b"<plist><dict><key>Label</key><string>a<b>c</b></string></dict></plist>",
    "text-inside-true": XML_HEAD + b"<plist><dict><key>Label</key><true>x</true></dict></plist>",
    "entity-declaration": XML_HEAD + b'<!DOCTYPE plist [<!ENTITY e "x">]><plist>' + LABEL_DICT + b"</plist>",
    "two-roots": XML_HEAD + b"<plist>" + LABEL_DICT + b"</plist><plist>" + LABEL_DICT + b"</plist>",
    "agent-equal-but-false-holds-a-space": XML_HEAD + b"<plist>" + LABEL_DICT.replace(b"<false/>", b"<false> </false>") + b"</plist>",
    "agent-equal-but-false-has-an-attribute": XML_HEAD + b"<plist>" + LABEL_DICT.replace(b"<false/>", b'<false x="1"/>') + b"</plist>",
    "dock-equal-but-true-holds-a-space": XML_HEAD + b"<plist>" + DOCK_DICT.replace(b"<true/>", b"<true> </true>") + b"</plist>",
    "dock-equal-but-true-has-an-attribute": XML_HEAD + b"<plist>" + DOCK_DICT.replace(b"<true/>", b'<true x="1"/>') + b"</plist>",
    "agent-equal-but-false-holds-a-comment": XML_HEAD + b"<plist>" + LABEL_DICT.replace(b"<false/>", b"<false><!-- x --></false>") + b"</plist>",
    "agent-equal-but-false-holds-an-instruction": XML_HEAD + b"<plist>" + LABEL_DICT.replace(b"<false/>", b"<false><?x y?></false>") + b"</plist>",
    "dock-equal-but-true-holds-a-comment": XML_HEAD + b"<plist>" + DOCK_DICT.replace(b"<true/>", b"<true><!----></true>") + b"</plist>",
    "dock-equal-but-true-holds-an-instruction": XML_HEAD + b"<plist>" + DOCK_DICT.replace(b"<true/>", b"<true><?pi?></true>") + b"</plist>",
    "boolean-with-a-space": XML_HEAD + b"<plist><dict><key>RunAtLoad</key><true> </true></dict></plist>",
    "boolean-with-a-newline": XML_HEAD + b"<plist><dict><key>RunAtLoad</key><false>\n</false></dict></plist>",
    "boolean-with-an-attribute": XML_HEAD + b'<plist><dict><key>RunAtLoad</key><true x="1"/></dict></plist>',
    "string-with-an-attribute": XML_HEAD + b'<plist><dict><key>Label</key><string id="a">x</string></dict></plist>',
    "dict-with-an-attribute": XML_HEAD + b'<plist><dict a="1"><key>Label</key><string>x</string></dict></plist>',
    "plist-with-another-attribute": XML_HEAD + b'<plist foo="1"><dict/></plist>',
    "plist-with-another-version": XML_HEAD + b'<plist version="2.0"><dict/></plist>',
    "plist-with-version-and-more": XML_HEAD + b'<plist version="1.0" x="1"><dict/></plist>',
    "too-deep": XML_HEAD + b"<plist>" + b"<array>" * 200 + b"</array>" * 200 + b"</plist>",
}


def test_the_plist_shape_check_accepts_what_real_serializers_write_and_nothing_else():
    for value in ({"a": 1}, {"a": [1, 2.5, "x", b"y", True, False, {"b": None or "n"}]}, {}):
        assert dd._decode_plist(plistlib.dumps(value)) == value
        assert dd._decode_plist(plistlib.dumps(value, fmt=plistlib.FMT_BINARY)) == value
    assert dd._decode_plist(XML_HEAD + b"<plist version=\"1.0\">\n  " + DOCK_DICT + b"\n</plist>\n") == {"autohide": True, "orientation": "bottom"}
    # ordinary indentation between container children, and the empty-element spellings, stay valid
    spaced = XML_HEAD + b'<plist version="1.0">\n\t<dict>\n\t\t<key>RunAtLoad</key>\n\t\t<true/>\n\t\t<key>K</key>\n\t\t<false></false>\n\t\t<key>A</key>\n\t\t<array>\n\t\t\t<string>x</string>\n\t\t</array>\n\t</dict>\n</plist>\n'
    assert dd._decode_plist(spaced) == {"RunAtLoad": True, "K": False, "A": ["x"]}
    for name, raw in NOT_PLISTS.items():
        assert dd._decode_plist(raw) is None, name


@pytest.mark.parametrize("name", sorted(NOT_PLISTS))
def test_a_non_plist_is_unverified_for_the_agent_plist_and_the_preference_export(world, name):
    """CPython's plist parser skips elements it does not know: before the shape check a root of
    `not-a-plist` read as `matching/equal` (agent) and `drifted/unset` (preference)."""
    raw = NOT_PLISTS[name]
    path = world["home"] / "Library" / "LaunchAgents" / f"{LABEL}.plist"
    path.write_bytes(raw)
    r = observe(world, Host(defaults=(raw, b"", 0)))
    assert statuses(r)[PLIST_K] == ("unverified", "unparseable-plist"), name
    assert statuses(r)[DOCK_K] == ("unverified", "unparseable-export"), name
    assert r["state"] == "unverified"


def test_the_valid_controls_of_those_documents_stay_definitive(world):
    agent = XML_HEAD + b'<plist version="1.0">' + LABEL_DICT + b"</plist>"
    dock_doc = XML_HEAD + b'<plist version="1.0">' + DOCK_DICT + b"</plist>"
    (world["home"] / "Library" / "LaunchAgents" / f"{LABEL}.plist").write_bytes(agent)
    s = statuses(observe(world, Host(defaults=(dock_doc, b"", 0))))
    assert s[PLIST_K] == ("matching", "equal") and s[DOCK_K] == ("matching", "equal")


def test_valid_comments_instructions_and_indentation_stay_definitive_for_both_consumers(world):
    """Only the inside of an EMPTY boolean is closed to comments and instructions; they stay legal
    before the root, after it, between container children and in a dict's own whitespace."""
    def wrap(inner):
        return (XML_HEAD + b"<!-- lead --><?note pi?>\n<plist version=\"1.0\">\n  <!-- c1 -->\n" + inner + b"\n</plist>\n<!-- tail -->\n")

    agent_inner = LABEL_DICT.replace(b"<key>RunAtLoad", b"<!-- between -->\n\t<?pi k?>\n\t<key>RunAtLoad")
    dock_inner = DOCK_DICT.replace(b"<key>orientation", b"<!-- between -->\n\t<key>orientation")
    assert dd._decode_plist(wrap(agent_inner)) is not None and dd._decode_plist(wrap(dock_inner)) is not None
    (world["home"] / "Library" / "LaunchAgents" / f"{LABEL}.plist").write_bytes(wrap(agent_inner))
    s = statuses(observe(world, Host(defaults=(wrap(dock_inner), b"", 0))))
    assert s[PLIST_K] == ("matching", "equal") and s[DOCK_K] == ("matching", "equal")


@pytest.mark.parametrize("tag", [b"true", b"false"])
def test_empty_cdata_in_a_boolean_is_unverified_in_both_plist_consumers(world, tag):
    # Put the boolean in an extra key so each consumer would otherwise report an exact match.
    cdata = b"<key>Other</key><%s><![CDATA[]]></%s>" % (tag, tag)
    agent, dock_doc = (XML_HEAD + b"<plist>" + body.replace(b"</dict>", cdata + b"</dict>") + b"</plist>"
                       for body in (LABEL_DICT, DOCK_DICT))
    (world["home"] / "Library" / "LaunchAgents" / f"{LABEL}.plist").write_bytes(agent)
    s = statuses(observe(world, Host(defaults=(dock_doc, b"", 0))))
    assert s[PLIST_K] == ("unverified", "unparseable-plist")
    assert s[DOCK_K] == ("unverified", "unparseable-export")


@pytest.mark.parametrize(
    "before, after",
    [
        (b"<false/>", b"<false>&undef;</false>"),
        (b"<true/>", b"<true>&undef;</true>"),
        (b"</string>", b"&corrupt;</string>"),
        (b"</key>", b"&corrupt;</key>"),
        (b"<dict>", b"<dict><![CDATA[]]>"),
        (b"<dict>", b"<dict><![CDATA[   ]]>"),
        (b"<array>", b"<array><![CDATA[]]>"),
        (b'<plist version="1.0">', b'<plist version="1.0"><![CDATA[   ]]>'),
    ],
    ids=["false-entity", "true-entity", "string-entity", "key-entity",
         "dict-empty-cdata", "dict-space-cdata", "array-empty-cdata", "plist-space-cdata"],
)
def test_invalid_entities_and_container_cdata_are_unverified_for_both_consumers(world, before, after):
    # Supply each mutation point in both documents while preserving the observed values.
    extra = b"<key>ExtraTrue</key><true/><key>ExtraFalse</key><false/><key>ExtraArray</key><array></array>"

    def malformed(body):
        raw = APPLE_XML_HEAD + b'<plist version="1.0">' + body.replace(b"</dict>", extra + b"</dict>") + b"</plist>"
        assert before in raw
        return raw.replace(before, after, 1)

    (world["home"] / "Library" / "LaunchAgents" / f"{LABEL}.plist").write_bytes(malformed(LABEL_DICT))
    s = statuses(observe(world, Host(defaults=(malformed(DOCK_DICT), b"", 0))))
    assert s[PLIST_K] == ("unverified", "unparseable-plist")
    assert s[DOCK_K] == ("unverified", "unparseable-export")


def test_standard_xml_references_resolve_for_both_plist_consumers(world):
    refs = b"&amp;&lt;&gt;&quot;&apos;&#65;&#x42;"

    def with_references(body):
        extra = b"<key>Extra</key><string>" + refs + b"</string></dict>"
        raw = APPLE_XML_HEAD + b'<plist version="1.0">' + body.replace(b"</dict>", extra) + b"</plist>"
        assert dd._decode_plist(raw)["Extra"] == "&<>\"'AB"
        return raw

    (world["home"] / "Library" / "LaunchAgents" / f"{LABEL}.plist").write_bytes(with_references(LABEL_DICT))
    s = statuses(observe(world, Host(defaults=(with_references(DOCK_DICT), b"", 0))))
    assert s[PLIST_K] == ("matching", "equal")
    assert s[DOCK_K] == ("matching", "equal")


def test_cdata_in_plist_text_still_matches_in_both_consumers(world):
    agent = LABEL_DICT.replace(b"<string>/usr/bin/true</string>", b"<string><![CDATA[/usr/bin/true]]></string>")
    dock_doc = DOCK_DICT.replace(b"<key>autohide</key>", b"<key><![CDATA[autohide]]></key>")
    (world["home"] / "Library" / "LaunchAgents" / f"{LABEL}.plist").write_bytes(XML_HEAD + b"<plist>" + agent + b"</plist>")
    s = statuses(observe(world, Host(defaults=(XML_HEAD + b"<plist>" + dock_doc + b"</plist>", b"", 0))))
    assert s[PLIST_K] == ("matching", "equal")
    assert s[DOCK_K] == ("matching", "equal")


def test_the_lenient_parser_really_does_accept_the_documents_the_shape_check_refuses():
    """Anchors the regression: if CPython ever starts refusing these itself, the check is redundant,
    and this test says so rather than silently passing."""
    accepted = [n for n, raw in NOT_PLISTS.items() if _lenient(raw)]
    assert "foreign-root" in accepted and "unknown-sibling" in accepted and "foreign-wrapper" in accepted


def _lenient(raw):
    try:
        return plistlib.loads(raw)
    except Exception:  # noqa: BLE001
        return None


# 5. typed preference and registration evidence
DOCK_K = "system.defaults.dock.autohide"


def test_the_preference_is_one_typed_export_never_separate_type_and_value_reads(world):
    host = Host()
    r = observe(world, host)
    assert [c for c in host.calls if c[0] == pr.DEFAULTS] == [[pr.DEFAULTS, "export", "com.apple.dock", "-"]]
    assert statuses(r)[DOCK_K] == ("matching", "equal")
    # the sequence a three-read scheme certified as "stable boolean true" is simply not observable:
    # whatever one export says is the one answer, with its own type
    for value, want in ((plistlib.dumps({"autohide": "1"}), ("drifted", "type-differs")),
                        (plistlib.dumps({"autohide": 1}), ("drifted", "type-differs")),
                        (plistlib.dumps({"autohide": 1.0}), ("drifted", "type-differs")),
                        (plistlib.dumps({"autohide": False}), ("drifted", "value-differs")),
                        (plistlib.dumps({"autohide": True}), ("matching", "equal"))):
        assert statuses(observe(world, Host(defaults=(value, b"", 0))))[DOCK_K] == want, value


def test_preference_export_failures_and_oddities_are_unverified_never_unset_or_drift(world):
    for answer, reason in (
        ((b"", b"The domain/default pair of (com.apple.dock, autohide) does not exist\n", 1), "probe-error:exit-1"),
        ((b"", b"Permission denied\n", 1), "probe-error:exit-1"),
        (("timeout", b"", 0), "probe-error:timeout"),
        (("output-too-large", b"", 0), "probe-error:output-too-large"),
        ((b"", b"", 0), "unparseable-export"),
        ((b"not a plist", b"", 0), "unparseable-export"),
        ((plistlib.dumps(["autohide"]), b"", 0), "unparseable-export"),  # a plist, but not a domain dictionary
    ):
        r = observe(world, Host(defaults=answer))
        assert statuses(r)[DOCK_K] == ("unverified", reason), answer
        assert r["state"] == "unverified"
    # a successfully exported domain that lacks the key IS the established absence (also an empty domain)
    assert statuses(observe(world, Host(defaults=(plistlib.dumps({}), b"", 0))))[DOCK_K] == ("drifted", "unset")
    assert statuses(observe(world, Host(defaults=(plistlib.dumps({"autohide": b"x"}), b"", 0))))[DOCK_K] == ("drifted", "type-differs")


def test_the_defaults_probe_gets_a_larger_cap_than_other_probes(monkeypatch):
    """The native tools do not exist on Linux CI, so the availability gate is made deterministic for
    exactly these two synthetic paths; the cap selection after it is the code under test."""
    monkeypatch.setattr(pr, "_executable_available", lambda path: path in (pr.DEFAULTS, pr.HIDUTIL))
    seen = {}
    monkeypatch.setattr(pr, "run_bounded", lambda argv, **kw: seen.setdefault(argv[0], kw) or res(argv))
    pr.run_probe([pr.DEFAULTS, "export", "com.apple.dock", "-"])
    pr.run_probe([pr.HIDUTIL, "property", "--get", "UserKeyMapping"])
    assert seen[pr.DEFAULTS]["max_output"] == pr.EXPORT_MAX_OUTPUT_BYTES > pr.MAX_OUTPUT_BYTES
    assert "max_output" not in seen[pr.HIDUTIL]


def test_the_production_availability_gate_still_refuses_a_missing_executable(monkeypatch):
    """The fixture above replaces the gate for itself only; production still checks the file and
    never reaches the runner without one."""
    monkeypatch.setattr(pr, "run_bounded", lambda *a, **k: pytest.fail("ran a missing executable"))
    monkeypatch.setattr(pr.os.path, "isfile", lambda p: False)
    assert pr.run_probe([pr.DEFAULTS, "export", "com.apple.dock", "-"]).error == "executable-missing"
    monkeypatch.undo()
    monkeypatch.setattr(pr, "run_bounded", lambda *a, **k: pytest.fail("ran a non-executable file"))
    monkeypatch.setattr(pr.os.path, "isfile", lambda p: True)
    monkeypatch.setattr(pr.os, "access", lambda p, m: False)
    assert pr.run_probe([pr.HIDUTIL, "property", "--get", "UserKeyMapping"]).error == "executable-missing"


# 6. Homebrew inventory grammar
@pytest.mark.parametrize("out", [b"home=/Users/x\n", b"rectangle\nhome=/x\n", b"rectangle\n\nother\n", b"rectangle\nrectangle\n",
                                 b"rectangle", b"rectangle\r\n", b"\xff\xfe\n", b"Warning: something\n"])
def test_malformed_successful_inventory_is_unverified_never_missing_or_installed(world, out):
    s = statuses(observe(world, Host(brew=(out, b"", 0))))
    assert s["homebrew.casks.rectangle"] == ("unverified", "malformed-inventory"), out


def test_valid_empty_inventory_is_a_real_absence(world):
    assert statuses(observe(world, Host(brew=(b"", b"", 0))))["homebrew.casks.rectangle"] == ("drifted", "cask-missing")


# 7. the probe's own process group
def _sv_has_waitid():
    from tendcf import _probe_supervisor

    return _probe_supervisor.Host.has_waitid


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
    pytest.param('sleep 60 </dev/null >/dev/null 2>&1 &\necho $! > "$PIDF"\nexit 0', {}, None,  # leader exits, helper lingers
                 marks=pytest.mark.skipif(not _sv_has_waitid(), reason="no waitid(WNOWAIT): a normal exit is not swept")),
])
def test_helper_processes_of_the_probe_group_do_not_outlive_it(tmp_path, monkeypatch, body, kw, error):
    pidf = tmp_path / "helper.pid"
    monkeypatch.setitem(pr.PROBE_ENV, "PIDF", str(pidf))
    result = pr.run_bounded([script(tmp_path, body)], **kw)
    assert result.error == error
    pid = int(pidf.read_text())
    assert gone_within(pid), "the helper outlived the probe"


def _sv():
    from tendcf import _probe_supervisor as sv

    return sv


def test_an_inherited_ignored_sigchld_does_not_lose_the_probe_status(tmp_path):
    """SIG_IGN survives exec, and with it the kernel discards child status (ECHILD). The supervisor
    sets the disposition itself, so the exit status still arrives."""
    old = signal.signal(signal.SIGCHLD, signal.SIG_IGN)
    try:
        r = pr.run_bounded([script(tmp_path, "printf out; exit 3")])
        assert (r.returncode, r.stdout, r.error) == (3, b"out", None)
        signal.signal(signal.SIGCHLD, lambda *a: None)  # a handler is reset by exec, and is no obstacle either
        r = pr.run_bounded([script(tmp_path, "printf out; exit 0")])
        assert r.ok and r.stdout == b"out"
    finally:
        signal.signal(signal.SIGCHLD, old)


def test_the_supervisor_sets_sigchld_itself_whatever_it_inherits(tmp_path):
    """Deterministic on every kernel (macOS keeps the status under SIG_IGN, Linux discards it): the
    ignored disposition really is inherited by the supervisor process, and `main` resets it."""
    import json as _json
    import sys

    sv = _sv()
    harness = (
        "import importlib.util, json, signal, sys\n"
        "spec = importlib.util.spec_from_file_location('ps', sys.argv[1])\n"
        "m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)\n"
        "before = signal.getsignal(signal.SIGCHLD) == signal.SIG_IGN\n"
        "rc = m.main(['ps', '--status-fd', sys.argv[2]])\n"
        "print(json.dumps([before, signal.getsignal(signal.SIGCHLD) == signal.SIG_DFL, rc]))\n"
    )
    r_fd, w_fd = os.pipe()
    cfg_line = (_json.dumps({"argv": [script(tmp_path, "exit 0")], "env": {}, "deadline": time.monotonic() + 5, "max_output": 100}) + "\n").encode()
    old = signal.signal(signal.SIGCHLD, signal.SIG_IGN)
    try:
        done = subprocess.run([sys.executable, "-I", "-S", "-c", harness, sv.__file__, str(w_fd)], input=cfg_line,
                              capture_output=True, pass_fds=(w_fd,), timeout=60)
    finally:
        signal.signal(signal.SIGCHLD, old)
        os.close(w_fd)
    status = os.read(r_fd, 1 << 16)
    os.close(r_fd)
    assert _json.loads(done.stdout) == [True, True, 0], done.stderr
    assert _json.loads(status)["error"] is None and _json.loads(status)["rc"] == 0


def test_other_threads_of_the_observer_are_no_obstacle(tmp_path):
    """A thread the observer cannot count (a low-level one, or any other) cannot reach the probe:
    its parent is the supervisor, not this process."""
    import _thread

    stop = threading.Event()
    t = threading.Thread(target=stop.wait)
    t.start()
    low = _thread.allocate_lock()
    low.acquire()
    _thread.start_new_thread(low.acquire, ())
    try:
        r = pr.run_bounded([script(tmp_path, "printf out")])
        assert r.ok and r.stdout == b"out"
    finally:
        stop.set()
        t.join()
        low.release()


def _supervisor_stub(tmp_path, monkeypatch, body):
    f = tmp_path / "stub_supervisor.py"
    f.write_text(body)
    monkeypatch.setattr(pr, "_SUPERVISOR_SCRIPT", f)


@pytest.mark.parametrize("body,error", [
    ("import sys,os\nos.write(int(sys.argv[2]), b'not json\\n')\n", "supervisor-protocol"),
    ("import sys,os\nos.write(int(sys.argv[2]), b'{\"v\": 1}\\n')\n", "supervisor-protocol"),
    ("import sys,os\nos.write(int(sys.argv[2]), b'{\"v\":1,\"error\":null,\"rc\":0,\"out\":\"\",\"err\":\"\"}')\n", "supervisor-protocol"),  # no newline
    ("import sys,os\nl=b'{\"v\":1,\"error\":null,\"rc\":0,\"out\":\"\",\"err\":\"\"}\\n'\nos.write(int(sys.argv[2]), l+l)\n", "supervisor-protocol"),  # two records
    ("import sys,os\nos.write(int(sys.argv[2]), b'{\"v\":1,\"error\":null,\"rc\":true,\"out\":\"\",\"err\":\"\"}\\n')\n", "supervisor-protocol"),
    ("import sys,os\nos.write(int(sys.argv[2]), b'{\"v\":true,\"error\":null,\"rc\":0,\"out\":\"\",\"err\":\"\"}\\n')\n", "supervisor-protocol"),  # True == 1
    ("import sys,os\nos.write(int(sys.argv[2]), b'{\"v\":1.0,\"error\":null,\"rc\":0,\"out\":\"\",\"err\":\"\"}\\n')\n", "supervisor-protocol"),
    ("import sys,os\nos.write(int(sys.argv[2]), b'{\"v\":1,\"error\":[\"timeout\"],\"rc\":null,\"out\":\"\",\"err\":\"\"}\\n')\n", "supervisor-protocol"),  # unhashable
    ("import sys,os\nos.write(int(sys.argv[2]), b'{\"v\":1,\"error\":{\"a\":1},\"rc\":null,\"out\":\"\",\"err\":\"\"}\\n')\n", "supervisor-protocol"),
    ("import sys,os\nos.write(int(sys.argv[2]), b'{\"v\":1,\"error\":true,\"rc\":null,\"out\":\"\",\"err\":\"\"}\\n')\n", "supervisor-protocol"),
    ("import sys,os\nos.write(int(sys.argv[2]), b'{\"v\":1,\"error\":\"mystery\",\"rc\":null,\"out\":\"\",\"err\":\"\"}\\n')\n", "supervisor-protocol"),
    ("import sys,os\nos.write(int(sys.argv[2]), b'{\"v\":1,\"error\":\"timeout\",\"rc\":null,\"out\":\"eA==\",\"err\":\"\"}\\n')\n", "supervisor-protocol"),  # bytes with an error
    ("import sys,os\nos.write(int(sys.argv[2]), b'{\"v\":1,\"error\":null,\"rc\":0,\"out\":\"!!\",\"err\":\"\"}\\n')\n", "supervisor-protocol"),  # not base64
    ("import sys\nsys.exit(0)\n", "supervisor-failed"),  # exits without a status
    ("import sys,os\nos.write(int(sys.argv[2]), b'{\"v\":1,\"error\":\"reaped-elsewhere\",\"rc\":null,\"out\":\"\",\"err\":\"\"}\\n')\n", "reaped-elsewhere"),
])
def test_the_status_record_is_checked_and_a_bad_one_is_never_a_success(tmp_path, monkeypatch, body, error):
    _supervisor_stub(tmp_path, monkeypatch, body)
    r = pr.run_bounded(["/bin/true"])
    assert r.error == error and not r.ok and r.returncode is None and r.stdout == b""


def test_oversize_status_and_oversize_payload_are_refused(tmp_path, monkeypatch):
    _supervisor_stub(tmp_path, monkeypatch, "import sys,os\nos.write(int(sys.argv[2]), b'x' * 200000)\n")
    assert pr.run_bounded(["/bin/true"], max_output=1000).error == "supervisor-protocol"
    big = base64.b64encode(b"y" * 2000).decode()
    line = ('{"v":1,"error":null,"rc":0,"out":"%s","err":""}\\n' % big)
    _supervisor_stub(tmp_path, monkeypatch, "import sys,os\nos.write(int(sys.argv[2]), b'%s')\n" % line)
    assert pr.run_bounded(["/bin/true"], max_output=1000).error == "supervisor-protocol"  # more than the cap it was given


def test_a_supervisor_that_never_answers_is_a_timeout_and_nothing_is_signalled(tmp_path, monkeypatch):
    _supervisor_stub(tmp_path, monkeypatch, "import time\ntime.sleep(2)\n")
    monkeypatch.setattr(pr, "SUPERVISOR_GRACE_SECONDS", 0.3)
    monkeypatch.setattr(pr.os, "killpg", lambda *a: pytest.fail("the observer signalled a group"))
    monkeypatch.setattr(pr.os, "kill", lambda *a: pytest.fail("the observer signalled a process"))
    r = pr.run_bounded(["/bin/true"], timeout=0.2)
    assert r.error == "supervisor-timeout" and not r.ok


def _real_supervisor_after(tmp_path, monkeypatch, delay):
    """A supervisor that starts `delay` seconds late and is otherwise the real one."""
    real = str(pr._SUPERVISOR_SCRIPT)
    _supervisor_stub(tmp_path, monkeypatch, (
        "import importlib.util, sys, time\n"
        f"time.sleep({delay})\n"
        f"spec = importlib.util.spec_from_file_location('ps', {real!r})\n"
        "m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)\n"
        "sys.exit(m.main(sys.argv))\n"
    ))


def test_a_late_supervisor_start_runs_nothing_and_is_a_timeout(tmp_path, monkeypatch):
    """The deadline is fixed before the supervisor launches: one that reads its config after it starts no probe."""
    marker = tmp_path / "started"
    _real_supervisor_after(tmp_path, monkeypatch, 0.6)
    r = pr.run_bounded([script(tmp_path, f"touch {marker}")], timeout=0.2)
    assert r.error == "timeout" and not r.ok and r.stdout == b""
    assert not marker.exists(), "work started after the observer's deadline"


def test_an_on_time_supervisor_start_still_runs_the_probe(tmp_path, monkeypatch):
    _real_supervisor_after(tmp_path, monkeypatch, 0.1)
    r = pr.run_bounded([script(tmp_path, "printf ok")], timeout=60)
    assert (r.error, r.stdout) == (None, b"ok")


@pytest.mark.parametrize(
    "timeout", [True, False, None, "10", 0, -1, 60.5, 61, 10_000, float("nan"), float("inf"), float("-inf")],
)
def test_invalid_probe_timeout_is_refused_before_launch(monkeypatch, timeout):
    monkeypatch.setattr(pr.subprocess, "Popen", lambda *a, **k: pytest.fail("spawned with an invalid timeout"))
    r = pr.run_bounded(["/bin/true"], timeout=timeout)
    assert r.error == "bad-config" and r.returncode is None and r.stdout == r.stderr == b""


def _thread_start_failure(_thread):
    raise RuntimeError("can't start new thread")


def test_unavailable_reaper_returns_an_error_before_spawning_a_supervisor(monkeypatch):
    monkeypatch.setattr(pr, "_reaper_queue", None)
    monkeypatch.setattr(pr.threading.Thread, "start", _thread_start_failure)
    monkeypatch.setattr(pr.subprocess, "Popen", lambda *a, **k: pytest.fail("spawned without a collector"))
    r = pr.run_bounded(["/bin/true"])
    assert r.error == "supervisor-unavailable" and r.returncode is None and r.stdout == r.stderr == b""
    assert pr._reaper_queue is None


def test_a_late_supervisor_exit_is_collected_in_bounded_time_without_a_signal(tmp_path, monkeypatch):
    """The status is complete, then the supervisor lingers: the result stands, the observer does not
    wait for it, signals nothing, and a reaper thread collects the exit."""
    assert pr.run_bounded([script(tmp_path, "exit 0")]).ok  # start the collector before thread exhaustion
    monkeypatch.setattr(pr.threading.Thread, "start", _thread_start_failure)
    _supervisor_stub(tmp_path, monkeypatch, (
        "import sys, os, time\n"
        "os.write(int(sys.argv[2]), b'{\"v\":1,\"error\":null,\"rc\":0,\"out\":\"b2s=\",\"err\":\"\"}\\n')\n"
        "os.close(int(sys.argv[2]))\ntime.sleep(1.5)\n"
    ))
    monkeypatch.setattr(pr, "SUPERVISOR_EXIT_SECONDS", 0.2)
    monkeypatch.setattr(pr.os, "killpg", lambda *a: pytest.fail("the observer signalled a group"))
    monkeypatch.setattr(pr.os, "kill", lambda *a: pytest.fail("the observer signalled a process"))
    seen = []
    real_popen = pr.subprocess.Popen

    def spy(*a, **k):
        p = real_popen(*a, **k)
        seen.append(p)
        return p

    monkeypatch.setattr(pr.subprocess, "Popen", spy)
    t0 = time.monotonic()
    r = pr.run_bounded(["/bin/true"], timeout=10)
    assert (r.error, r.stdout) == (None, b"ok") and time.monotonic() - t0 < 1.2  # did not wait out the 1.5 s linger
    assert seen[0].returncode is None  # still running: not yet collectable
    end = time.monotonic() + 10
    while seen[0].returncode is None and time.monotonic() < end:
        time.sleep(0.05)
    assert seen[0].returncode == 0, "nobody collected the late supervisor"


def _open_fds():
    return len(os.listdir("/dev/fd"))


def test_descriptor_exhaustion_is_a_per_probe_unverified_error_and_leaks_nothing(world, monkeypatch):
    import errno

    monkeypatch.setattr(pr, "_executable_available", lambda path: True)
    real_pipe = os.pipe

    def emfile():
        raise OSError(errno.EMFILE, "Too many open files")

    monkeypatch.setattr(pr.os, "pipe", emfile)
    before = _open_fds()
    r = dd.observe_drift(world["plan"], uid=UID, home=world["home"], runner=pr.run_probe, euid=UID, generation_link=world["link"])
    s = statuses(r)
    for key in (DOCK_K, REG_K, "system.keyboard.userKeyMapping"):
        assert s[key] == ("unverified", "probe-error:supervisor-unavailable"), key
    assert r["state"] == "unverified" and _open_fds() == before
    monkeypatch.setattr(pr.os, "pipe", real_pipe)


@pytest.mark.parametrize("where", ["popen-emfile", "stdin-pipe-emfile", "select-fails"])
def test_a_failure_after_the_status_pipe_exists_closes_every_descriptor(tmp_path, monkeypatch, where):
    import errno

    before = _open_fds()
    if where == "select-fails":
        class Broken:
            def __init__(self, *a, **k):
                raise OSError(errno.EMFILE, "Too many open files")

        monkeypatch.setattr(pr.selectors, "DefaultSelector", Broken)
    else:
        real_popen = pr.subprocess.Popen

        def fail(*a, **k):
            if where == "stdin-pipe-emfile":
                # a launch that gets as far as opening its own descriptors before failing
                r, w = os.pipe()
                os.close(r)
                os.close(w)
            raise OSError(errno.EMFILE, "Too many open files")

        monkeypatch.setattr(pr.subprocess, "Popen", fail)
        assert real_popen
    r = pr.run_bounded(["/bin/true"], timeout=5)
    assert r.error == "supervisor-unavailable" and not r.ok and r.stdout == b""
    assert _open_fds() == before, "a descriptor leaked"


def test_status_selector_closes_immediately_when_registration_fails(monkeypatch):
    import errno

    selector_type = pr.selectors.DefaultSelector
    real_close = selector_type.close
    closed = []

    def close(selector):
        closed.append(selector)
        real_close(selector)

    def fail_registration(*a, **k):
        raise OSError(errno.ENOMEM, "cannot register status pipe")

    monkeypatch.setattr(selector_type, "register", fail_registration)
    monkeypatch.setattr(selector_type, "close", close)
    monkeypatch.setattr(pr.subprocess, "Popen", lambda *a, **k: SimpleNamespace(stdin=io.BytesIO(), poll=lambda: 0))
    before = _open_fds()
    r = pr.run_bounded(["/bin/true"])
    assert r.error == "supervisor-unavailable" and not r.ok
    assert len(closed) == 1 and _open_fds() == before


def test_a_supervisor_that_cannot_start_is_unverified_for_every_family(world, monkeypatch):
    """Deterministic on any host: the existence gate is replaced for the three native tools, so each
    synthetic probe reaches the supervisor launch and fails there, and every family it feeds says so."""
    monkeypatch.setattr(pr, "_executable_available", lambda path: True)

    def refuse(*a, **k):
        raise OSError("no supervisor")

    monkeypatch.setattr(pr.subprocess, "Popen", refuse)
    r = dd.observe_drift(world["plan"], uid=UID, home=world["home"], runner=pr.run_probe, euid=UID, generation_link=world["link"])
    s = statuses(r)
    for key in (DOCK_K, REG_K, "system.keyboard.userKeyMapping"):
        assert s[key] == ("unverified", "probe-error:supervisor-unavailable"), key
    assert s["homebrew.casks.rectangle"][0] == "unverified"  # refused before any launch (no expected uid)
    assert r["state"] == "unverified" and "registered" not in {v[1] for v in s.values()}
    monkeypatch.setattr(pr.sys, "executable", "")
    assert pr.run_probe([pr.HIDUTIL, "property", "--get", "UserKeyMapping"]).error == "supervisor-unavailable"


def test_a_lost_probe_status_is_never_registered(world, monkeypatch):
    """The CPython 3.12 hazard end to end: a launchctl probe whose status the supervisor reports lost
    must not read as exit 0 and so as "registered"."""
    monkeypatch.setattr(pr, "run_bounded", lambda argv, **kw: res(argv, error="reaped-elsewhere"))
    monkeypatch.setattr(pr, "_executable_available", lambda path: True)
    result = pr.run_probe([pr.LAUNCHCTL, "print", f"gui/{UID}/{LABEL}"])
    assert result.error == "reaped-elsewhere" and not result.ok
    assert dd._registration(result, UID, LABEL) == ("unverified", "probe-error:reaped-elsewhere")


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
    for text in ("/Users/private/secret-place", "relative/target", "/nix/store/short-darwin-system-x", "../escape", "a/../b"):
        Path(world["link"]).unlink()
        os.symlink(text, world["link"])
        r = observe(world, Host())
        assert r["generation"]["status"] == "unverified" and r["generation"]["reason"] == "closure-link-unrecognized"
        assert "secret" not in json.dumps(r) and "relative/target" not in json.dumps(r)
        assert r["state"] == "unverified"


def profile_world(world, tmp_path, monkeypatch):
    prof = tmp_path / "profiles"
    prof.mkdir()
    monkeypatch.setattr(dd, "SYSTEM_PROFILE_DIR", str(prof))
    return prof


def test_system_profile_links_are_a_supported_explicit_layout(world, tmp_path, monkeypatch):
    prof = profile_world(world, tmp_path, monkeypatch)
    os.symlink(CLOSURE, prof / "system-3-link")
    os.symlink("system-3-link", prof / "system")  # relative, resolved against the profile directory
    for start in (str(prof / "system"), str(prof / "system-3-link")):
        Path(world["link"]).unlink()
        os.symlink(start, world["link"])
        g = statuses(observe(world, Host()))["generation"]
        assert g == ("matching", "equal"), start
    other = "/nix/store/" + "b" * 32 + "-darwin-system-other"
    (prof / "system-3-link").unlink()
    os.symlink(other, prof / "system-3-link")
    assert statuses(observe(world, Host()))["generation"] == ("drifted", "closure-differs")


def test_a_relative_link_is_resolved_against_the_directory_of_the_link_that_names_it(world, tmp_path, monkeypatch):
    """`/run/current-system -> system` points at `/run/system`, never at the profile directory's."""
    prof = profile_world(world, tmp_path, monkeypatch)
    os.symlink(CLOSURE, prof / "system")  # a matching profile link exists ...
    Path(world["link"]).unlink()
    os.symlink("system", world["link"])  # ... but the bare name beside the generation link is another file
    r = observe(world, Host())
    assert r["generation"]["status"] == "unverified" and r["generation"]["reason"] == "closure-link-unrecognized"
    assert r["state"] == "unverified"
    # the same basename inside the profile directory (the link lives there) is the supported layout
    os.symlink("system", prof / "system-9-link")
    Path(world["link"]).unlink()
    os.symlink(str(prof / "system-9-link"), world["link"])
    assert statuses(observe(world, Host()))["generation"] == ("matching", "equal")


def test_a_generation_match_names_its_basis_as_link_text(world):
    g = observe(world, Host())["generation"]
    assert g["status"] == "matching" and g["basis"] == "link-text"  # spelling of the link, not a closure-exists proof


def test_native_launchctl_absence_fixture_is_drift_and_only_in_that_exact_form(world):
    """The verbatim guest capture (exit 113, empty stdout, two stderr lines) plus its neighbours."""
    assert NATIVE_ABSENT_ERR == b'Bad request.\nCould not find service "' + LABEL.encode() + b'" in domain for user gui: 501\n'
    gone = observe(world, Host(launchctl=(NATIVE_ABSENT_OUT, NATIVE_ABSENT_ERR, NATIVE_ABSENT_EXIT)))
    assert statuses(gone)[REG_K] == ("drifted", "not-registered") and gone["state"] == "drifted"
    ok = NATIVE_ABSENT_ERR
    variants = {
        "exit 1": (b"", ok, 1),
        "exit 0 failure": (b"", ok, 2),
        "single line (no Bad request)": (b"", ok.split(b"\n", 1)[1], 113),
        "lines reordered": (b"", b"\n".join(reversed(ok.rstrip(b"\n").split(b"\n"))) + b"\n", 113),
        "stdout not empty": (b"service = ...\n", ok, 113),
        "extra line": (b"", ok + b"extra\n", 113),
        "no trailing newline": (b"", ok.rstrip(b"\n"), 113),
        "another label": (b"", ok.replace(LABEL.encode(), b"x"), 113),
        "another uid": (b"", ok.replace(b"501", b"502"), 113),
        "permission": (b"", b"Bad request.\nOperation not permitted\n", 113),
        "substring only": (b"", b"Operation not permitted. " + ok, 113),
    }
    for name, answer in variants.items():
        r = observe(world, Host(launchctl=answer))
        assert statuses(r)[REG_K][0] == "unverified", name
        assert r["state"] == "unverified", name


def test_vm_result_matching_generation_and_plist_still_report_registration_drift(world):
    r = observe(world, Host(launchctl=(NATIVE_ABSENT_OUT, NATIVE_ABSENT_ERR, NATIVE_ABSENT_EXIT)))
    s = statuses(r)
    assert s["generation"] == ("matching", "equal") and s[PLIST_K] == ("matching", "equal")
    assert s[REG_K] == ("drifted", "not-registered") and r["state"] == "drifted"
    nogui = observe(world, Host(launchctl=(b"", b"Bad request.\nCould not find domain for user gui: 501\n", 113)))
    assert statuses(nogui)[REG_K] == ("unverified", "no-gui-session")
