"""Hermetic tests for `deploy/darwin/user_launchagent.py` (U2a pre-first-write inspector, U2b runner).

Pure stdlib, no `launchctl`, no macOS: the account home is patched to a scratch directory, `launchctl` is mocked, and
the validator is a synthetic stub (plus one smoke test against the real `tools/tendcf_validate.py` CLI shape).
All fixtures are synthetic. Run: `python3 -I -m unittest discover -s tests/darwin -v`.
"""

from __future__ import annotations

import contextlib
import hashlib
import io
import json
import os
import plistlib
import shutil
import stat
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path
from unittest import mock

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "deploy" / "darwin"))

import user_launchagent as ula  # noqa: E402

SIBLINGS = ("tuf_release.py", "projector.py", "approval_enforce.py", "v11_contract.py", "v11_device_stage4.py")
STUB = textwrap.dedent(
    '''\
    import json, os, sys
    if False:
        _load_sibling_tool("_a", "tuf_release.py")
        _load_sibling_tool("_b", "projector.py")
        _load_sibling_tool("_c", "approval_enforce.py")
        _load_sibling_tool("_d", "v11_contract.py")
        _load_sibling_tool("_e", "v11_device_stage4.py")
    here = os.path.dirname(os.path.abspath(__file__))
    with open(os.path.join(here, "stub_config.json")) as fh:
        cfg = json.load(fh)
    cmd = sys.argv[1]
    with open(cfg["log"], "a") as fh:
        fh.write(json.dumps({"argv": sys.argv[1:], "env": dict(os.environ), "isolated": sys.flags.isolated}) + "\\n")
    if cmd == "preview" and cfg.get("mutate_state"):
        state = sys.argv[sys.argv.index("--state-dir") + 1]
        with open(os.path.join(state, "approval-store-nonce"), "w") as fh:
            fh.write("x")
    out = cfg.get(cmd.replace("-", "_") + "_stdout")
    if out is not None:
        print(json.dumps(out))
    err = cfg.get(cmd.replace("-", "_") + "_stderr")
    if err is not None:
        print(json.dumps(err), file=sys.stderr)
    sys.exit(cfg.get(cmd.replace("-", "_") + "_rc", 0))
    '''
)
DEVICE_CONFIG = {
    "schema_version": 1,
    "host_id": "host-synthetic",
    "host_key": "ed25519:synthetic",
    "max_schema_version": 11,
    "created_at": "2026-01-01T00:00:00Z",
    "expected_supervisor": "launchd",
    "disallow_simulated_anchor": True,
    "disallow_standing_grants": True,
    "require_briefing_sha256": True,
    "require_complete_display": True,
}


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class Fixture:
    """A synthetic account home, state dir, stub validator bundle and a fake interpreter, all under one private root."""

    def __init__(self, tc: unittest.TestCase) -> None:
        self.base = os.path.realpath(tempfile.mkdtemp(prefix="ula-test-"))
        tc.addCleanup(shutil.rmtree, self.base, True)
        os.chmod(self.base, 0o700)
        self.home = self.mk("home")
        self.state = self.mk("home/state")
        self.vdir = self.mk("validator")
        self.bindir = self.mk("bin")
        self.pending = self.mk("home/pending-release")
        self.log = self.base + "/stub.log"
        self.record_dir = self.home + "/.local/state/tendcf/launchagent"
        self.validator = self.vdir + "/tendcf_validate.py"
        self.write(self.validator, STUB, 0o600)
        for name in SIBLINGS:
            self.write(self.vdir + "/" + name, "# sibling %s\n" % name, 0o600)
        self.config(apply_user_stdout={"status": "applied", "generation": "gen-1"})
        self.refreeze()
        self.python = self.bindir + "/python"
        self.write(self.python, '#!/bin/sh\nexec "%s" "$@"\n' % os.path.realpath(sys.executable), 0o700)
        self.write_device_config()
        self.patches = [
            mock.patch.object(ula, "_account_home", return_value=self.home),
            mock.patch.object(ula, "boot_epoch", return_value=1700000000),
        ]
        for p in self.patches:
            p.start()
            tc.addCleanup(p.stop)

    def mk(self, rel: str) -> str:
        path = self.base + "/" + rel
        os.makedirs(path, mode=0o700, exist_ok=True)
        os.chmod(path, 0o700)
        return path

    def write(self, path: str, text: str, mode: int) -> None:
        with open(path, "w") as fh:
            fh.write(text)
        os.chmod(path, mode)

    def config(self, **cfg: object) -> None:
        cfg["log"] = self.log
        self.write(self.vdir + "/stub_config.json", json.dumps(cfg), 0o600)

    def write_device_config(self, **overrides: object) -> None:
        doc = dict(DEVICE_CONFIG)
        doc.update(overrides)
        doc = {k: v for k, v in doc.items() if v is not None}
        self.write(self.state + "/device-config.json", json.dumps(doc), 0o600)

    def commit_generation(self) -> None:
        os.mkdir(self.state + "/gen", 0o700)
        os.mkdir(self.state + "/gen/g1", 0o700)
        os.symlink("gen/g1", self.state + "/current")
        self.write(self.state + "/hwm.json", "{}", 0o600)

    def refreeze(self) -> None:
        """Pin the validator bundle as it is now; later tampering must then be detected against these pins."""
        info = ula.validator_bundle(self.validator)
        self._pins = {"validator": info["validator_sha256"], "bundle": info["bundle_sha256"]}

    def pins(self) -> dict:
        return self._pins

    def job_argv(self, cmd: str, *extra: str) -> list:
        pins = self.pins()
        return [
            cmd,
            "--state-dir", self.state,
            "--validator-path", self.validator,
            "--expected-validator-sha256", pins["validator"],
            "--expected-bundle-sha256", pins["bundle"],
            "--python", self.python,
            *extra,
        ]  # fmt: skip

    def stub_calls(self) -> list:
        if not os.path.exists(self.log):
            return []
        with open(self.log) as fh:
            return [json.loads(line) for line in fh]

    def records(self) -> list:
        path = self.record_dir + "/" + ula.RECORD_FILE
        if not os.path.exists(path):
            return []
        with open(path) as fh:
            return [json.loads(line) for line in fh]

    def plist_path(self, label: str = ula.DEFAULT_LABEL) -> str:
        return "%s/Library/LaunchAgents/%s.plist" % (self.home, label)

    def tree_snapshot(self) -> dict:
        out = {}
        for root, dirs, files in os.walk(self.base):
            for n in dirs + files:
                p = os.path.join(root, n)
                st = os.lstat(p)
                digest = _sha(open(p, "rb").read()) if stat.S_ISREG(st.st_mode) else ""
                out[p] = (st.st_mode, st.st_size, st.st_mtime_ns, digest)
        return out


def run(argv: list) -> tuple:
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        rc = ula.main(argv)
    return rc, out.getvalue(), err.getvalue()


INTERPRETER_ADDED_ENV = {"LC_CTYPE", "PWD", "SHLVL", "_", "__CF_USER_TEXT_ENCODING"}


def assert_clean_env(tc: unittest.TestCase, env: dict, home: str) -> None:
    """The child received exactly PATH and HOME (ignoring variables the interpreter itself adds on startup)."""
    tc.assertEqual({k: v for k, v in env.items() if k not in INTERPRETER_ADDED_ENV}, {"PATH": "/usr/bin:/bin", "HOME": home})


def refusal_code(err: str) -> str:
    return json.loads(err.strip().splitlines()[-1])["code"]


class Base(unittest.TestCase):
    def setUp(self) -> None:
        self.fx = Fixture(self)

    def install(self, *extra: str) -> tuple:
        return run(self.fx.job_argv("install", *extra))

    def inspect(self, *extra: str) -> dict:
        rc, out, _err = run(["inspect", *extra])
        report = json.loads(out)
        self.assertEqual(rc, 0 if report["u2a_ready"] else 1)
        return report


class U2aInstallAndInspect(Base):
    def test_install_before_commit_then_inspect_ready(self) -> None:
        rc, out, err = self.install()
        self.assertEqual((rc, err), (0, ""), out)
        path = self.fx.plist_path()
        self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)
        raw = open(path, "rb").read()
        self.assertNotIn(b"TENDCF_ALLOW_SIMULATED_ANCHOR", raw)
        doc = plistlib.loads(raw)
        self.assertEqual(
            sorted(doc),
            ["EnvironmentVariables", "Label", "LimitLoadToSessionType", "ProgramArguments", "RunAtLoad", "StandardErrorPath", "StandardOutPath", "StartInterval"],
        )
        pins = self.fx.pins()
        self.assertEqual(doc["Label"], "org.tendcf.user-converge")
        self.assertEqual(doc["StartInterval"], 900)
        self.assertIs(doc["RunAtLoad"], True)
        self.assertEqual(doc["LimitLoadToSessionType"], "Aqua")
        self.assertEqual(doc["EnvironmentVariables"], {"PATH": "/usr/bin:/bin"})
        pa = doc["ProgramArguments"]
        self.assertEqual(pa[:2] + pa[2:3], [self.fx.python, "-I", "-S"])
        self.assertEqual(pa[4], "run-once")
        self.assertIn(pins["validator"], pa)
        self.assertIn(pins["bundle"], pa)
        self.assertTrue(doc["StandardOutPath"].startswith(self.fx.record_dir + "/"))
        self.assertEqual(stat.S_IMODE(os.stat(self.fx.record_dir).st_mode), 0o700)
        report = self.inspect()
        self.assertTrue(report["u2a_ready"], report["findings"])
        self.assertEqual(report["findings"], [])
        self.assertTrue(report["installed_job_consistent"])
        self.assertIs(report["committed_generation_present"], False)
        self.assertEqual(report["pins"], {n: True for n in ula.PIN_NAMES})
        self.assertEqual(report["validator"]["sha256"], pins["validator"])
        self.assertEqual(report["validator"]["bundle_sha256"], pins["bundle"])
        self.assertEqual(report["validator"]["siblings"], sorted(SIBLINGS))
        self.assertEqual(report["plist_sha256"], _sha(raw))
        self.assertEqual(report["environment_keys"], ["PATH"])
        self.assertIs(report["root_launchd"], False)
        self.assertIs(report["euid_nonroot"], True)
        recs = self.fx.records()
        self.assertEqual([r["event"] for r in recs], ["installed"])
        self.assertIs(recs[0]["committed_generation_present"], False)
        self.assertEqual(recs[0]["plist_sha256"], _sha(raw))
        self.assertEqual(stat.S_IMODE(os.stat(self.fx.record_dir + "/" + ula.RECORD_FILE).st_mode), 0o600)

    def test_inspect_is_read_only(self) -> None:
        self.install()
        before = self.fx.tree_snapshot()
        self.inspect()
        self.assertEqual(self.fx.tree_snapshot(), before)
        self.assertEqual(self.fx.stub_calls(), [])

    def test_inspect_reports_committed_generation_after_commit(self) -> None:
        self.install()
        self.fx.commit_generation()
        report = self.inspect()
        self.assertFalse(report["u2a_ready"])
        self.assertTrue(report["installed_job_consistent"])
        self.assertIs(report["committed_generation_present"], True)
        self.assertEqual([f["code"] for f in report["findings"]], ["committed_generation_present"])

    def test_root_refused_for_every_subcommand(self) -> None:
        argvs = [
            self.fx.job_argv("install"),
            self.fx.job_argv("render"),
            self.fx.job_argv("run-once"),
            ["inspect"],
            ["uninstall"],
            ["digest", "--validator-path", self.fx.validator],
        ]
        with mock.patch("os.geteuid", return_value=0):
            for argv in argvs:
                with self.subTest(cmd=argv[0]):
                    rc, _out, err = run(argv)
                    self.assertEqual((rc, refusal_code(err)), (1, "euid_root"))
        self.assertFalse(os.path.exists(self.fx.plist_path()))
        self.assertEqual(self.fx.records(), [])

    def test_each_missing_pin_refused_before_any_write(self) -> None:
        for pin in ula.PIN_NAMES:
            for override in (None, False, "true", 1):
                with self.subTest(pin=pin, value=override):
                    self.fx.write_device_config(**{pin: override})
                    rc, _out, err = self.install()
                    self.assertEqual(rc, 1)
                    self.assertIn("pin_%s_missing" % pin, err)
                    self.assertFalse(os.path.exists(self.fx.plist_path()))
                    self.assertEqual(self.fx.records(), [])
        self.fx.write_device_config(max_schema_version=9)
        self.assertIn("schema_version_below_11", self.install()[2])
        self.fx.write_device_config(expected_supervisor="systemd")
        self.assertIn("supervisor_mismatch", self.install()[2])

    def test_duplicate_key_and_symlinked_device_config_refused(self) -> None:
        dup = json.dumps(DEVICE_CONFIG).replace('"disallow_simulated_anchor": true', '"disallow_simulated_anchor": false, "disallow_simulated_anchor": true')
        self.assertIn("false, \"disallow_simulated_anchor\"", dup)
        self.fx.write(self.fx.state + "/device-config.json", dup, 0o600)
        rc, _out, err = self.install()
        self.assertEqual(rc, 1)
        self.assertIn("device_config_unreadable", err)
        os.unlink(self.fx.state + "/device-config.json")
        real = self.fx.base + "/real-config.json"
        self.fx.write(real, json.dumps(DEVICE_CONFIG), 0o600)
        os.symlink(real, self.fx.state + "/device-config.json")
        rc, _out, err = self.install()
        self.assertEqual(rc, 1)
        self.assertIn("device_config_unreadable", err)
        self.assertFalse(os.path.exists(self.fx.plist_path()))

    def test_foreign_owned_directories_and_files_refused(self) -> None:
        """Ancestor and file ownership is checked against the effective uid (simulate another user, not root)."""
        with mock.patch("os.geteuid", return_value=os.getuid() + 4242):
            with self.assertRaises(ula.LaunchAgentError) as dirs:
                ula._open_chain(self.fx.vdir, leaf_flags=ula._DIR_FLAGS, what="probe")
            self.assertEqual(dirs.exception.code, "path_unsafe")
            self.assertIn("owned by another user", str(dirs.exception))
        # A foreign-owned *file* under properly owned directories: only the leaf differs.
        real_fstat = os.fstat

        def fake_fstat(fd: int) -> os.stat_result:
            st = real_fstat(fd)
            if stat.S_ISREG(st.st_mode):
                return os.stat_result((st.st_mode, st.st_ino, st.st_dev, st.st_nlink, os.getuid() + 4242, st.st_gid, st.st_size, 0, 0, 0))
            return st

        with mock.patch("os.fstat", side_effect=fake_fstat):
            with self.assertRaises(ula.LaunchAgentError) as files:
                ula._read_regular(self.fx.validator, cap=ula.MAX_FILE_BYTES, what="probe")
            self.assertIn("owned by another user", str(files.exception))

    def test_failed_post_install_inspection_removes_the_plist(self) -> None:
        bad = {"findings": [{"code": "synthetic_failure", "detail": "x"}], "plist_sha256": "a" * 64}
        with mock.patch.object(ula, "inspect_job", return_value=bad):
            rc, _out, err = self.install()
        self.assertEqual((rc, refusal_code(err)), (1, "post_install_inspect_failed"))
        self.assertFalse(os.path.exists(self.fx.plist_path()))
        self.assertEqual(self.fx.records(), [])

    def test_group_accessible_state_dir_refused(self) -> None:
        os.chmod(self.fx.state, 0o750)
        rc, _out, err = self.install()
        self.assertEqual(rc, 1)
        self.assertIn("state_dir_unsafe", err)

    def test_committed_generation_refused_by_default(self) -> None:
        for marker in ("current", "hwm.json", "gen"):
            with self.subTest(marker=marker):
                shutil.rmtree(self.fx.state)
                os.mkdir(self.fx.state, 0o700)
                self.fx.write_device_config()
                if marker == "current":
                    os.symlink("gen/g1", self.fx.state + "/current")
                elif marker == "hwm.json":
                    self.fx.write(self.fx.state + "/hwm.json", "{}", 0o600)
                else:
                    os.makedirs(self.fx.state + "/gen/g1", mode=0o700)
                rc, _out, err = self.install()
                self.assertEqual((rc, refusal_code(err)), (1, "committed_generation_present"))
                self.assertFalse(os.path.exists(self.fx.plist_path()))

    def test_allow_committed_installs_but_inspect_stays_not_ready(self) -> None:
        self.fx.commit_generation()
        rc, _out, err = self.install("--allow-committed")
        self.assertEqual((rc, err), (0, ""))
        report = self.inspect()
        self.assertFalse(report["u2a_ready"])
        self.assertIs(report["committed_generation_present"], True)

    def test_symlinked_launchagents_dir_refused(self) -> None:
        real = self.fx.mk("elsewhere")
        os.makedirs(self.fx.home + "/Library", mode=0o700)
        os.symlink(real, self.fx.home + "/Library/LaunchAgents")
        rc, _out, err = self.install()
        self.assertEqual(rc, 1)
        self.assertIn(refusal_code(err), ("path_symlink", "path_unsafe"))
        self.assertEqual(os.listdir(real), [])

    def test_symlinked_plist_refused_and_not_followed(self) -> None:
        la = self.fx.home + "/Library/LaunchAgents"
        os.makedirs(la, mode=0o700)
        victim = self.fx.base + "/victim"
        self.fx.write(victim, "keep", 0o600)
        os.symlink(victim, self.fx.plist_path())
        rc, _out, err = self.install("--replace")
        self.assertEqual((rc, refusal_code(err)), (1, "plist_unsafe"))
        self.assertEqual(open(victim).read(), "keep")

    def test_group_world_writable_launchagents_dir_refused(self) -> None:
        la = self.fx.home + "/Library/LaunchAgents"
        os.makedirs(la, mode=0o700)
        os.chmod(la, 0o777)
        rc, _out, err = self.install()
        self.assertEqual((rc, refusal_code(err)), (1, "path_unsafe"))
        self.assertEqual(os.listdir(la), [])

    def test_world_writable_validator_parent_refused(self) -> None:
        os.chmod(self.fx.vdir, 0o777)
        rc, _out, err = self.install()
        self.assertEqual(rc, 1)
        self.assertIn("validator_unsafe", err)

    def test_group_writable_validator_file_and_symlinked_validator_refused(self) -> None:
        os.chmod(self.fx.validator, 0o660)
        self.assertIn("validator_unsafe", self.install()[2])
        os.chmod(self.fx.validator, 0o600)
        link = self.fx.vdir + "/link.py"
        os.symlink(self.fx.validator, link)
        argv = self.fx.job_argv("install")
        argv[argv.index("--validator-path") + 1] = link
        rc, _out, err = run(argv)
        self.assertEqual(rc, 1)
        self.assertIn("validator_unsafe", err)

    def test_mismatched_validator_digest_refused(self) -> None:
        argv = self.fx.job_argv("install")
        argv[argv.index("--expected-validator-sha256") + 1] = "0" * 64
        rc, _out, err = run(argv)
        self.assertEqual(rc, 1)
        self.assertIn("validator_digest_mismatch", err)
        self.assertFalse(os.path.exists(self.fx.plist_path()))

    def test_mismatched_sibling_bundle_digest_refused(self) -> None:
        argv = self.fx.job_argv("install")
        self.fx.write(self.fx.vdir + "/projector.py", "# tampered\n", 0o600)
        rc, _out, err = run(argv)
        self.assertEqual(rc, 1)
        self.assertIn("validator_bundle_digest_mismatch", err)

    def test_validator_naming_no_siblings_refused(self) -> None:
        self.fx.write(self.fx.validator, "print('x')\n", 0o600)
        rc, _out, err = run(self.fx.job_argv("install"))
        self.assertEqual(rc, 1)
        self.assertIn("validator_siblings_unresolved", err)

    def test_bad_labels_and_intervals_rejected(self) -> None:
        for label in ("Bad.Label", "a..b", "nodots", "x/y.z", " a.b", "a.b-", "a b.c", "-a.b", "a" * 130 + ".b", "a.-b", ""):
            with self.subTest(label=label):
                rc, _out, err = run(self.fx.job_argv("install", "--label=" + label))
                self.assertEqual(rc, 2)
                self.assertEqual(refusal_code(err), "label_invalid")
        for interval in ("59", "86401", "0", "-5"):
            with self.subTest(interval=interval):
                rc, _out, err = run(self.fx.job_argv("install", "--interval", interval))
                self.assertEqual((rc, refusal_code(err)), (2, "interval_invalid"))
        self.assertEqual(run(self.fx.job_argv("install", "--session-type", "System"))[0], 2)
        self.assertFalse(os.path.exists(self.fx.plist_path()))

    def test_existing_plist_requires_replace(self) -> None:
        self.install()
        rc, _out, err = self.install()
        self.assertEqual((rc, refusal_code(err)), (1, "plist_exists"))
        self.assertEqual(self.install("--replace")[0], 0)

    def test_session_type_and_mode_options(self) -> None:
        rc, _out, _err = self.install("--session-type", "Background", "--plist-mode", "644", "--interval", "60")
        self.assertEqual(rc, 0)
        self.assertEqual(stat.S_IMODE(os.stat(self.fx.plist_path()).st_mode), 0o644)
        doc = plistlib.loads(open(self.fx.plist_path(), "rb").read())
        self.assertEqual((doc["LimitLoadToSessionType"], doc["StartInterval"]), ("Background", 60))
        self.assertTrue(self.inspect()["u2a_ready"])
        self.assertEqual(self.install("--replace", "--plist-mode", "666")[0], 2)

    def test_render_writes_nothing(self) -> None:
        before = self.fx.tree_snapshot()
        rc, out, _err = run(self.fx.job_argv("render"))
        self.assertEqual(rc, 0)
        self.assertEqual(plistlib.loads(out.encode())["Label"], ula.DEFAULT_LABEL)
        self.assertEqual(self.fx.tree_snapshot(), before)

    def test_inspect_rejects_simulated_anchor_env_in_plist(self) -> None:
        self.install()
        path = self.fx.plist_path()
        doc = plistlib.loads(open(path, "rb").read())
        doc["EnvironmentVariables"]["TENDCF_ALLOW_SIMULATED_ANCHOR"] = "1"
        with open(path, "wb") as fh:
            fh.write(plistlib.dumps(doc, fmt=plistlib.FMT_XML, sort_keys=True))
        report = self.inspect()
        codes = {f["code"] for f in report["findings"]}
        self.assertFalse(report["u2a_ready"])
        self.assertFalse(report["installed_job_consistent"])
        self.assertTrue({"simulated_anchor_env_in_plist", "environment_not_minimal", "plist_not_canonical"} <= codes, codes)

    def test_inspect_rejects_extra_keys_and_arguments(self) -> None:
        self.install()
        path = self.fx.plist_path()
        original = plistlib.loads(open(path, "rb").read())
        for mutate in (
            lambda d: d.__setitem__("KeepAlive", True),
            lambda d: d.__setitem__("UserName", "root"),
            lambda d: d["ProgramArguments"].extend(["--bogus", "1"]),
            lambda d: d.__setitem__("StartInterval", 1),
        ):
            doc = plistlib.loads(plistlib.dumps(original))
            mutate(doc)
            with open(path, "wb") as fh:
                fh.write(plistlib.dumps(doc, fmt=plistlib.FMT_XML, sort_keys=True))
            self.assertFalse(self.inspect()["u2a_ready"])

    def test_inspect_detects_binary_swap_and_pin_removal_and_mode(self) -> None:
        self.install()
        self.fx.write(self.fx.validator, STUB + "\n# swapped\n", 0o600)
        codes = {f["code"] for f in self.inspect()["findings"]}
        self.assertIn("validator_digest_mismatch", codes)
        self.fx.write(self.fx.validator, STUB, 0o600)
        self.assertTrue(self.inspect()["u2a_ready"])
        self.fx.write_device_config(require_complete_display=None)
        self.assertIn("pin_require_complete_display_missing", {f["code"] for f in self.inspect()["findings"]})
        self.fx.write_device_config()
        os.chmod(self.fx.plist_path(), 0o666)
        self.assertIn("plist_unsafe", {f["code"] for f in self.inspect()["findings"]})

    def test_inspect_expected_digest_cross_checks(self) -> None:
        self.install()
        report = self.inspect("--expected-validator-sha256", "1" * 64)
        self.assertIn("expected_validator_digest_mismatch", {f["code"] for f in report["findings"]})
        pins = self.fx.pins()
        self.assertTrue(self.inspect("--expected-validator-sha256", pins["validator"], "--expected-bundle-sha256", pins["bundle"])["u2a_ready"])

    def test_inspect_flags_launchagents_dir_override(self) -> None:
        other = self.fx.mk("other-agents")
        self.fx.write(other + "/%s.plist" % ula.DEFAULT_LABEL, "junk", 0o600)
        rc, out, _err = run(["inspect", "--launchagents-dir", other])
        self.assertEqual(rc, 1)
        self.assertIn("launchagents_dir_override", {f["code"] for f in json.loads(out)["findings"]})

    def test_uninstall_removes_plist_only(self) -> None:
        self.install()
        state_before = sorted(os.listdir(self.fx.state))
        rc, out, _err = run(["uninstall"])
        self.assertEqual(rc, 0)
        self.assertFalse(os.path.exists(self.fx.plist_path()))
        self.assertEqual(sorted(os.listdir(self.fx.state)), state_before)
        self.assertIs(json.loads(out)["state_dir_touched"], False)
        self.assertEqual(json.loads(run(["uninstall"])[1])["status"], "absent")

    def test_bootstrap_only_on_darwin_and_only_when_asked(self) -> None:
        rc, _out, err = self.install("--bootstrap")
        self.assertEqual((rc, refusal_code(err)), (2, "not_darwin"))
        self.assertFalse(os.path.exists(self.fx.plist_path()))
        with mock.patch.object(ula, "_launchctl") as lc:
            self.assertEqual(self.install()[0], 0)
            lc.assert_not_called()
        with mock.patch.object(sys, "platform", "darwin"), mock.patch.object(ula, "_launchctl", return_value=0) as lc:
            rc, out, _err = self.install("--replace", "--bootstrap")
            self.assertEqual(rc, 0, out)
            lc.assert_called_once_with(["bootstrap", "gui/%d" % os.geteuid(), self.fx.plist_path()])
        self.assertEqual([r["event"] for r in self.fx.records()], ["installed", "installed", "bootstrapped"])

    def test_digest_subcommand_matches_pins(self) -> None:
        rc, out, _err = run(["digest", "--validator-path", self.fx.validator, "--python", self.fx.python])
        self.assertEqual(rc, 0)
        doc = json.loads(out)
        pins = self.fx.pins()
        self.assertEqual((doc["validator_sha256"], doc["bundle_sha256"]), (pins["validator"], pins["bundle"]))
        self.assertEqual(sorted(doc["siblings"]), sorted(SIBLINGS))


class IsolatedInterpreter(Base):
    def test_wrapper_runs_under_python_dash_I_dash_S(self) -> None:
        """launchd starts it as `python -I -S wrapper ...`: it must need no site-packages, no env and no cwd imports."""
        import subprocess

        wrapper = str(REPO / "deploy" / "darwin" / "user_launchagent.py")
        cmd = [os.path.realpath(sys.executable), "-I", "-S", wrapper, "digest", "--validator-path", self.fx.validator]
        proc = subprocess.run(cmd, capture_output=True, text=True, env={"PATH": "/usr/bin:/bin"}, cwd=self.fx.base, timeout=60)
        self.assertEqual((proc.returncode, proc.stderr), (0, ""))
        self.assertEqual(json.loads(proc.stdout)["validator_sha256"], self.fx.pins()["validator"])
        proc = subprocess.run(cmd[:4] + ["run-once", "--help"], capture_output=True, text=True, env={}, timeout=60)
        self.assertEqual(proc.returncode, 0)


class U2bRunOnce(Base):
    def setUp(self) -> None:
        super().setUp()
        self.assertEqual(self.install()[0], 0)

    def run_once(self, *extra: str, scheduled: bool = False) -> int:
        env = {"XPC_SERVICE_NAME": ula.DEFAULT_LABEL} if scheduled else {"XPC_SERVICE_NAME": "0"}
        with mock.patch.dict(os.environ, env), mock.patch("os.getppid", return_value=1 if scheduled else 4242):
            rc, _out, _err = run(self.fx.job_argv("run-once", *extra))
        return rc

    def last(self) -> dict:
        return self.fx.records()[-1]

    def test_no_committed_generation_never_actuates(self) -> None:
        self.assertEqual(self.run_once(scheduled=True), 0)
        self.assertEqual(self.fx.stub_calls(), [])
        rec = self.last()
        self.assertEqual(rec["event"], "no_committed_generation")
        self.assertEqual(
            (rec["actuated"], rec["nonce_issued"], rec["touch_id_prompted"], rec["consent_method"], rec["trigger"]),
            (False, False, False, "none", "scheduled"),
        )

    def test_committed_generation_calls_apply_user_with_stripped_env(self) -> None:
        self.fx.commit_generation()
        hostile = {
            "TENDCF_ALLOW_SIMULATED_ANCHOR": "1",
            "TENDCF_OWNER_KEY": "k",
            "TMPDIR": self.fx.state,
            "PYTHONPATH": "/nonexistent",
            "AWS_SECRET_ACCESS_KEY": "secret",
        }
        with mock.patch.dict(os.environ, hostile):
            self.assertEqual(self.run_once(scheduled=True), 0)
        calls = self.fx.stub_calls()
        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0]["argv"], ["apply-user", "--state-dir", self.fx.state])
        assert_clean_env(self, calls[0]["env"], self.fx.home)
        self.assertEqual(calls[0]["isolated"], 1)
        rec = self.last()
        self.assertEqual(rec["event"], "apply_user")
        self.assertEqual((rec["trigger"], rec["mode"], rec["exit_code"], rec["status"], rec["generation_id"]), ("scheduled", "apply-user", 0, "applied", "gen-1"))
        self.assertEqual((rec["nonce_issued"], rec["touch_id_prompted"], rec["consent_method"], rec["actuated"]), (False, False, "none", True))
        self.assertIs(rec["xpc_service_name_matches"], True)
        self.assertIs(rec["ppid_is_launchd"], True)
        self.assertEqual(rec["boot_epoch"], 1700000000)

    def test_manual_run_is_labelled_manual(self) -> None:
        self.fx.commit_generation()
        self.assertEqual(self.run_once(scheduled=False), 0)
        self.assertEqual(self.last()["trigger"], "manual")
        with mock.patch.dict(os.environ, {"XPC_SERVICE_NAME": ula.DEFAULT_LABEL}), mock.patch("os.getppid", return_value=999):
            run(self.fx.job_argv("run-once"))
        self.assertEqual(self.last()["trigger"], "manual")

    def test_apply_user_refusal_recorded_and_propagated(self) -> None:
        self.fx.commit_generation()
        self.fx.config(apply_user_stdout=None, apply_user_stderr={"status": "refused", "code": "no_active_generation", "error": "x" * 5000}, apply_user_rc=1)
        self.assertEqual(self.run_once(scheduled=True), 1)
        rec = self.last()
        self.assertEqual((rec["exit_code"], rec["status"], rec["refusal_code"], rec["actuated"]), (1, "refused", "no_active_generation", False))
        self.assertLessEqual(len(json.dumps(rec)), ula.MAX_RECORD_LINE_BYTES)
        self.assertNotIn("xxxx", json.dumps(rec))

    def test_pending_release_runs_preview_only_and_halts_needs_owner(self) -> None:
        self.assertEqual(self.install("--replace", "--pending-release-dir", self.fx.pending)[0], 0)
        self.fx.commit_generation()
        self.fx.config(
            apply_user_stdout={"status": "applied", "generation": "gen-1"},
            preview_stdout={"status": "previewed", "persisted": False, "preview_only": True, "nonce": None, "briefing_sha256": "ab" * 32, "briefing": {"big": "x"}, "diff": {}},
        )
        before = {k: v for k, v in self.fx.tree_snapshot().items() if k.startswith(self.fx.state)}
        with mock.patch.dict(os.environ, {"TENDCF_ALLOW_SIMULATED_ANCHOR": "1"}):
            self.assertEqual(self.run_once("--pending-release-dir", self.fx.pending, scheduled=True), 0)
        cmds = [c["argv"][0] for c in self.fx.stub_calls()]
        self.assertEqual(cmds, ["apply-user", "preview"])
        for forbidden in ("propose", "accept", "enroll", "hold-confirm", "recover"):
            self.assertNotIn(forbidden, cmds)
        preview = self.fx.stub_calls()[1]
        self.assertEqual(preview["argv"], ["preview", "--state-dir", self.fx.state, "--release-dir", self.fx.pending])
        assert_clean_env(self, preview["env"], self.fx.home)
        rec = self.last()
        self.assertEqual(rec["event"], "preview_halt_needs_owner")
        self.assertEqual(
            (rec["halt_status"], rec["nonce_issued"], rec["touch_id_prompted"], rec["consent_method"], rec["state_unchanged_verified"], rec["trigger"]),
            ("needs-owner", False, False, "none", True, "scheduled"),
        )
        self.assertEqual(rec["briefing_sha256"], "ab" * 32)
        self.assertNotIn("briefing\"", json.dumps(rec))
        after = {k: v for k, v in self.fx.tree_snapshot().items() if k.startswith(self.fx.state)}
        self.assertEqual(after, before)

    def test_preview_without_committed_generation_does_not_apply(self) -> None:
        self.fx.config(preview_stdout={"status": "previewed", "persisted": False, "preview_only": True, "nonce": None, "briefing_sha256": None})
        self.assertEqual(self.run_once("--pending-release-dir", self.fx.pending, scheduled=True), 0)
        self.assertEqual([c["argv"][0] for c in self.fx.stub_calls()], ["preview"])
        self.assertEqual([r["event"] for r in self.fx.records()][1:], ["no_committed_generation", "preview_halt_needs_owner"])

    def test_preview_nonce_or_state_mutation_is_a_contract_violation(self) -> None:
        good = {"status": "previewed", "persisted": False, "preview_only": True, "nonce": None, "briefing_sha256": None}
        cases = {
            "nonce": ({**good, "nonce": "n-123"}, False, True),
            "persisted": ({**good, "persisted": True}, False, False),
            "mutation": (good, True, False),
        }
        for name, (stdout, mutate, nonce_flag) in cases.items():
            with self.subTest(case=name):
                self.fx.config(preview_stdout=stdout, mutate_state=mutate)
                self.assertEqual(self.run_once("--pending-release-dir", self.fx.pending), 1)
                rec = self.last()
                self.assertEqual((rec["event"], rec["halt_status"], rec["nonce_issued"]), ("preview_contract_violation", "integrity", nonce_flag))
                if mutate:
                    self.assertIs(rec["state_unchanged_verified"], False)
                    os.unlink(self.fx.state + "/approval-store-nonce")

    def test_already_applied_preview_is_not_a_halt(self) -> None:
        self.fx.config(preview_stdout={"status": "already_applied", "persisted": False, "preview_only": True, "nonce": None})
        self.assertEqual(self.run_once("--pending-release-dir", self.fx.pending), 0)
        rec = self.last()
        self.assertEqual((rec["event"], rec["halt_status"], rec["status"]), ("preview_no_owner_action", None, "already_applied"))

    def test_preview_refusal_recorded(self) -> None:
        self.fx.config(preview_stderr={"status": "refused", "code": "integrity_error", "error": "private detail"}, preview_rc=1)
        self.assertEqual(self.run_once("--pending-release-dir", self.fx.pending), 1)
        rec = self.last()
        self.assertEqual((rec["event"], rec["refusal_code"], rec["nonce_issued"]), ("preview_refused", "integrity_error", False))
        self.assertNotIn("private detail", json.dumps(rec))

    def test_binary_digest_drift_refuses_before_spawn(self) -> None:
        self.fx.commit_generation()
        self.fx.write(self.fx.validator, STUB + "\n# drift\n", 0o600)
        self.assertEqual(self.run_once("--pending-release-dir", self.fx.pending, scheduled=True), 1)
        self.assertEqual(self.fx.stub_calls(), [])
        rec = self.last()
        self.assertEqual((rec["event"], rec["halt_status"], rec["actuated"], rec["nonce_issued"]), ("integrity_failure", "integrity", False, False))
        self.assertIn("validator_digest_mismatch", rec["finding_codes"])

    def test_sibling_drift_and_pin_removal_refuse_before_spawn(self) -> None:
        self.fx.commit_generation()
        self.fx.write(self.fx.vdir + "/v11_contract.py", "# drift\n", 0o600)
        self.assertEqual(self.run_once(), 1)
        self.assertIn("validator_bundle_digest_mismatch", self.last()["finding_codes"])
        self.fx.write(self.fx.vdir + "/v11_contract.py", "# sibling v11_contract.py\n", 0o600)
        self.fx.write_device_config(disallow_standing_grants=False)
        self.assertEqual(self.run_once(), 1)
        self.assertIn("pin_disallow_standing_grants_missing", self.last()["finding_codes"])
        self.assertEqual(self.fx.stub_calls(), [])

    def test_python_interpreter_digest_pin(self) -> None:
        self.fx.commit_generation()
        digest = _sha(open(self.fx.python, "rb").read())
        self.assertEqual(self.run_once("--expected-python-sha256", digest), 0)
        self.assertEqual(self.run_once("--expected-python-sha256", "2" * 64), 1)
        self.assertIn("python_digest_mismatch", self.last()["finding_codes"])

    def test_record_file_is_private_bounded_jsonl(self) -> None:
        self.fx.commit_generation()
        for _ in range(3):
            self.run_once()
        path = self.fx.record_dir + "/" + ula.RECORD_FILE
        self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)
        raw = open(path, "rb").read()
        self.assertEqual(len(raw.splitlines()), 4)
        for line in raw.splitlines():
            self.assertLessEqual(len(line), ula.MAX_RECORD_LINE_BYTES)
            self.assertEqual(json.loads(line)["schema"], ula.RECORD_SCHEMA)

    def test_symlinked_record_file_refused(self) -> None:
        target = self.fx.base + "/target"
        self.fx.write(target, "", 0o600)
        os.unlink(self.fx.record_dir + "/" + ula.RECORD_FILE)
        os.symlink(target, self.fx.record_dir + "/" + ula.RECORD_FILE)
        rc, _out, err = run(self.fx.job_argv("run-once"))
        self.assertEqual(rc, 1)
        self.assertEqual(refusal_code(err), "record_unwritable")
        self.assertEqual(open(target).read(), "")

    def test_record_dir_must_be_private(self) -> None:
        os.chmod(self.fx.record_dir, 0o755)
        rc, _out, err = run(self.fx.job_argv("run-once"))
        self.assertEqual((rc, refusal_code(err)), (1, "dir_not_private"))
        self.assertEqual(self.fx.stub_calls(), [])


class RealValidatorShape(unittest.TestCase):
    """The wrapper's argv shapes are accepted by the real `tendcf_validate.py` CLI (it refuses, but never as a usage error)."""

    def test_real_validator_cli_accepts_wrapper_invocations(self) -> None:
        fx = Fixture(self)
        for name in ("tendcf_validate.py",) + SIBLINGS:
            shutil.copyfile(str(REPO / "tools" / name), fx.vdir + "/" + name)
            os.chmod(fx.vdir + "/" + name, 0o600)
        fx.refreeze()
        info = ula.validator_bundle(fx.validator)
        self.assertEqual(sorted(info["siblings"]), sorted(SIBLINGS), "real validator sibling set changed: update the pin tests")
        self.assertEqual(run(fx.job_argv("install", "--pending-release-dir", fx.pending))[0], 0)
        fx.commit_generation()
        with mock.patch.dict(os.environ, {"XPC_SERVICE_NAME": "0"}):
            rc, _out, _err = run(fx.job_argv("run-once", "--pending-release-dir", fx.pending))
        self.assertEqual(rc, 1)
        recs = fx.records()
        apply_rec, preview_rec = recs[-2], recs[-1]
        self.assertEqual((apply_rec["event"], apply_rec["exit_code"]), ("apply_user", 1))
        self.assertEqual((preview_rec["event"], preview_rec["exit_code"]), ("preview_refused", 1))
        for rec in (apply_rec, preview_rec):
            self.assertNotIn(rec.get("refusal_code"), (None, "isolation_required", "usage_error"))
            self.assertFalse(rec["nonce_issued"])


if __name__ == "__main__":
    unittest.main()
