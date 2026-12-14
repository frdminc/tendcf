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
MANIFEST = ula.REVIEWED_SIBLING_MANIFEST
STUB_TEMPLATE = textwrap.dedent(
    '''\
    import json, os, sys
    if False:
        @@LOADS@@
        pass
    with open("@@CFG@@") as fh:
        cfg = json.load(fh)
    cmd = sys.argv[1]
    with open(cfg["log"], "a") as fh:
        fh.write(json.dumps({"argv": sys.argv[1:], "script": sys.argv[0], "env": dict(os.environ), "isolated": sys.flags.isolated,
                             "nobytecode": sys.flags.dont_write_bytecode,
                             "script_mode": os.stat(sys.argv[0]).st_mode & 0o777,
                             "dir_mode": os.stat(os.path.dirname(sys.argv[0])).st_mode & 0o777}) + "\\n")
    if cmd == "preview" and cfg.get("mutate_state"):
        state = sys.argv[sys.argv.index("--state-dir") + 1]
        with open(os.path.join(state, "approval-store-nonce"), "w") as fh:
            fh.write("x")
    if cmd == "preview" and cfg.get("create_lock"):
        lp = os.path.join(sys.argv[sys.argv.index("--state-dir") + 1], "lock")
        lfd = os.open(lp, os.O_CREAT | os.O_WRONLY, 0o600)
        os.fchmod(lfd, cfg.get("lock_mode", 0o600))
        os.close(lfd)
    if cmd == "preview" and cfg.get("mutate_path"):
        if cfg.get("mutate_mkdir"):
            os.mkdir(cfg["mutate_path"])
        else:
            with open(cfg["mutate_path"], "w") as fh:
                fh.write("x")
    if cfg.get("flood_bytes"):
        sys.stdout.write("x" * cfg["flood_bytes"])
        sys.stdout.flush()
    if cfg.get("sleep"):
        import time
        time.sleep(cfg["sleep"])
    out = cfg.get(cmd.replace("-", "_") + "_stdout")
    if out is not None:
        print(json.dumps(out))
    err = cfg.get(cmd.replace("-", "_") + "_stderr")
    if err is not None:
        print(json.dumps(err), file=sys.stderr)
    sys.exit(cfg.get(cmd.replace("-", "_") + "_rc", 0))
    '''
)
# Valid synthetic Ed25519 public keys (the base point and the point with y = 3); neither is small-order.
KEY_A = "ed25519:" + "58" + "66" * 31
KEY_B = "ed25519:" + "03" + "00" * 31
DEVICE_CONFIG = {
    "schema_version": 1,
    "host_id": "host-synthetic",
    "host_key": KEY_A,
    "max_schema_version": 11,
    "created_at": "2026-01-01T00:00:00Z",
    "expected_supervisor": "launchd",
    "disallow_simulated_anchor": True,
    "disallow_standing_grants": True,
    "require_briefing_sha256": True,
    "require_complete_display": True,
}


def canonical(doc: dict) -> bytes:
    return json.dumps(doc, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def module_text(name: str, *, wrap: bool = False) -> str:
    """Synthetic module whose literal loader calls are exactly its entry in the reviewed manifest."""
    calls = ['_load_sibling_tool("_m%d", "%s")' % (i, dep) for i, dep in enumerate(MANIFEST[name])]
    if wrap:
        return "\n".join(calls) or "pass"
    return "# synthetic %s\n" % name + "".join(c + "\n" for c in calls)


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
        self.stub_text = self.make_stub()
        self.write(self.validator, self.stub_text, 0o600)
        for name in SIBLINGS:
            self.write(self.vdir + "/" + name, module_text(name), 0o600)
        self.config(apply_user_stdout={"status": "applied", "generation": "gen-1"})
        self.refreeze()
        self.python = os.path.realpath(sys.executable)
        self.write_device_config()
        self.patches = [
            mock.patch.object(ula, "_account_home", return_value=self.home),
            mock.patch.object(ula, "boot_epoch", return_value=1700000000),
        ]
        for p in self.patches:
            p.start()
            tc.addCleanup(p.stop)

    def make_stub(self) -> str:
        loads = "\n    ".join(module_text("tendcf_validate.py", wrap=True).splitlines())
        return STUB_TEMPLATE.replace("@@LOADS@@", loads).replace("@@CFG@@", self.vdir + "/stub_config.json")

    def mk(self, rel: str) -> str:
        path = self.base + "/" + rel
        os.makedirs(path, mode=0o700, exist_ok=True)
        os.chmod(path, 0o700)
        return path

    def write(self, path: str, text: str, mode: int) -> None:
        self.write_bytes(path, text.encode("utf-8"), mode)

    def write_bytes(self, path: str, data: bytes, mode: int) -> None:
        with open(path, "wb") as fh:
            fh.write(data)
        os.chmod(path, mode)

    def config(self, **cfg: object) -> None:
        cfg["log"] = self.log
        self.write(self.vdir + "/stub_config.json", json.dumps(cfg), 0o600)

    def write_device_config(self, **overrides: object) -> None:
        doc = dict(DEVICE_CONFIG)
        doc.update(overrides)
        doc = {k: v for k, v in doc.items() if v is not None}
        self.write_bytes(self.state + "/device-config.json", canonical(doc), 0o600)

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
                digest = ""
                if stat.S_ISREG(st.st_mode):
                    with open(p, "rb") as fh:
                        digest = _sha(fh.read())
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
    tc.assertEqual(
        {k: v for k, v in env.items() if k not in INTERPRETER_ADDED_ENV},
        {"PATH": "/usr/bin:/bin", "HOME": home, "PYTHONDONTWRITEBYTECODE": "1"},
    )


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
        for msv in (9, 12, True):
            with self.subTest(max_schema_version=msv):
                self.fx.write_device_config(max_schema_version=msv)
                self.assertIn("max_schema_version_not_11", self.install()[2])
        for sup in ("systemd", None):
            with self.subTest(expected_supervisor=sup):
                self.fx.write_device_config(expected_supervisor=sup)
                self.assertIn("supervisor_mismatch", self.install()[2])
        self.assertFalse(os.path.exists(self.fx.plist_path()))

    def test_duplicate_key_and_symlinked_device_config_refused(self) -> None:
        dup = canonical(DEVICE_CONFIG).decode().replace('"disallow_simulated_anchor":true', '"disallow_simulated_anchor":false,"disallow_simulated_anchor":true')
        self.assertIn('false,"disallow_simulated_anchor"', dup)
        self.fx.write(self.fx.state + "/device-config.json", dup, 0o600)
        rc, _out, err = self.install()
        self.assertEqual(rc, 1)
        self.assertIn("device_config_invalid", err)
        os.unlink(self.fx.state + "/device-config.json")
        real = self.fx.base + "/real-config.json"
        self.fx.write_bytes(real, canonical(DEVICE_CONFIG), 0o600)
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
        linkdir = self.fx.mk("linkdir")
        link = linkdir + "/tendcf_validate.py"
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
        self.fx.write(self.fx.vdir + "/projector.py", module_text("projector.py") + "# tampered\n", 0o600)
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
        self.fx.write(self.fx.validator, self.fx.stub_text + "\n# swapped\n", 0o600)
        codes = {f["code"] for f in self.inspect()["findings"]}
        self.assertIn("validator_digest_mismatch", codes)
        self.fx.write(self.fx.validator, self.fx.stub_text, 0o600)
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
        with mock.patch.object(sys, "platform", "linux"), mock.patch.object(ula, "_launchctl") as lc:
            rc, _out, err = self.install("--bootstrap")
            self.assertEqual((rc, refusal_code(err)), (2, "not_darwin"))
            lc.assert_not_called()
        self.assertFalse(os.path.exists(self.fx.plist_path()))
        with mock.patch.object(ula, "_launchctl") as lc:
            self.assertEqual(self.install()[0], 0)
            lc.assert_not_called()
        with mock.patch.object(sys, "platform", "darwin"), mock.patch.object(ula, "_darwin_fd_acl_tags", return_value=None), mock.patch.object(
            ula, "_launchctl", return_value=0
        ) as lc:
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
        self.assertEqual((rec["event"], rec["refusal_code"], rec["nonce_issued"]), ("preview_refused", "integrity_error", None))
        self.assertNotIn("private detail", json.dumps(rec))

    def test_binary_digest_drift_refuses_before_spawn(self) -> None:
        self.fx.commit_generation()
        self.fx.write(self.fx.validator, self.fx.stub_text + "\n# drift\n", 0o600)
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
        self.fx.write(self.fx.vdir + "/v11_contract.py", module_text("v11_contract.py"), 0o600)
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
        self.assertEqual(refusal_code(err), "record_unsafe")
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



# ----------------------------------------------------------------------------------------------------------------------
# Round 2 regression tests.
# ----------------------------------------------------------------------------------------------------------------------


def import_real_validator():
    """The real `tools/tendcf_validate.py` module for parity tests, or `None` when it cannot be imported here."""
    import importlib.util

    path = REPO / "tools" / "tendcf_validate.py"
    try:
        name = "_real_tendcf_validate_for_parity"
        spec = importlib.util.spec_from_file_location(name, str(path))
        mod = importlib.util.module_from_spec(spec)
        sys.modules[name] = mod  # dataclasses resolves its owning module through sys.modules
        try:
            spec.loader.exec_module(mod)
        except BaseException:
            sys.modules.pop(name, None)
            raise
        return mod
    except Exception:  # noqa: BLE001 - parity is best-effort evidence; skip when the validator cannot load
        return None


class DeviceConfigParity(unittest.TestCase):
    def good(self, **over: object) -> bytes:
        doc = dict(DEVICE_CONFIG)
        doc.update(over)
        return canonical({k: v for k, v in doc.items() if v is not None})

    def corpus(self) -> list:
        g = self.good
        host = DEVICE_CONFIG["host_key"]
        return [
            ("valid", g()),
            ("valid_all_optional", g(bootstrap_owner_keys=[KEY_B], rollback_anchor_path="/a/b", generations_root="/g/r")),
            ("indent", json.dumps(DEVICE_CONFIG, sort_keys=True, indent=1).encode()),
            ("spaces", json.dumps(DEVICE_CONFIG, sort_keys=True).encode()),
            ("unsorted", json.dumps(DEVICE_CONFIG, separators=(",", ":")).encode()),
            ("trailing_newline", g() + b"\n"),
            ("nan", g(max_schema_version=11).replace(b"11", b"NaN")),
            ("dup", g().replace(b'"disallow_simulated_anchor":true', b'"disallow_simulated_anchor":true,"disallow_simulated_anchor":true')),
            ("unknown_key", g(extra_key=1)),
            ("missing_host_id", g(host_id=None)),
            ("bad_host_id", g(host_id="-bad")),
            ("dotdot_host_id", g(host_id="..")),
            ("long_host_id", g(host_id="a" * 129)),
            ("neutral_key", g(host_key="ed25519:01" + "00" * 31)),
            ("offcurve_key", g(host_key="ed25519:02" + "00" * 31)),
            ("short_key", g(host_key="ed25519:" + "ab" * 31)),
            ("upper_key", g(host_key="ed25519:" + "AB" * 32)),
            ("schema_12", g(max_schema_version=12)),
            ("schema_10", g(max_schema_version=10)),
            ("schema_9_no_display", g(max_schema_version=9, require_complete_display=None)),
            ("schema_bool", g(max_schema_version=True)),
            ("bad_supervisor", g(expected_supervisor="sysv")),
            ("systemd_supervisor", g(expected_supervisor="systemd")),
            ("no_supervisor", g(expected_supervisor=None)),
            ("boot_empty", g(bootstrap_owner_keys=[])),
            ("boot_is_host", g(bootstrap_owner_keys=[host])),
            ("boot_dup", g(bootstrap_owner_keys=[KEY_B, KEY_B])),
            ("boot_bad", g(bootstrap_owner_keys=["ed25519:zz"])),
            ("anchor_relative", g(rollback_anchor_path="rel/path")),
            ("anchor_nul", g(rollback_anchor_path="/a\u0000b")),
            ("gens_root_slash", g(generations_root="/")),
            ("gens_relative", g(generations_root="g")),
            ("flag_string", g(disallow_standing_grants="true")),
            ("flag_int", g(require_briefing_sha256=1)),
            ("created_bad_format", g(created_at="2026-01-01 00:00:00")),
            ("created_bad_month", g(created_at="2026-13-01T00:00:00Z")),
            ("created_feb30", g(created_at="2026-02-30T00:00:00Z")),
            ("schema_version_2", g(schema_version=2)),
            ("root_list", b"[]"),
            ("empty", b""),
            ("lone_surrogate", g(host_id="a").replace(b'"a"', b'"\\ud800"')),
        ]

    def test_wrapper_accepts_only_what_the_validator_accepts(self) -> None:
        real = import_real_validator()
        if real is None:
            self.skipTest("real validator cannot be imported in this environment")
        for name, raw in self.corpus():
            with self.subTest(case=name):
                try:
                    real.DeviceConfig.from_bytes(raw)
                    validator_ok = True
                except Exception:  # noqa: BLE001
                    validator_ok = False
                try:
                    ula.parse_device_config(raw)
                    wrapper_ok = True
                except ula.LaunchAgentError:
                    wrapper_ok = False
                if wrapper_ok:
                    self.assertTrue(validator_ok, "wrapper accepted what the validator refuses")
                if not validator_ok:
                    self.assertFalse(wrapper_ok)
                if validator_ok and not wrapper_ok:
                    self.fail("wrapper stricter than the validator for %s (allowed only for documented quirks)" % name)

    def test_expected_corpus_verdicts(self) -> None:
        accepted = {"valid", "valid_all_optional", "schema_9_no_display", "systemd_supervisor", "no_supervisor"}
        for name, raw in self.corpus():
            with self.subTest(case=name):
                try:
                    ula.parse_device_config(raw)
                    ok = True
                except ula.LaunchAgentError as exc:
                    self.assertEqual(exc.code, "device_config_invalid")
                    ok = False
                self.assertEqual(ok, name in accepted)

    def test_size_cap(self) -> None:
        with self.assertRaises(ula.LaunchAgentError):
            ula.parse_device_config(b" " * (ula.MAX_DEVICE_CONFIG_BYTES + 1))


class DeviceConfigPins(Base):
    def test_exact_schema_11_and_launchd_required_for_ready(self) -> None:
        self.assertEqual(self.install()[0], 0)
        for over, code in (
            ({"max_schema_version": 9, "require_complete_display": None}, "max_schema_version_not_11"),
            ({"max_schema_version": 12}, "max_schema_version_not_11"),
            ({"expected_supervisor": "systemd"}, "supervisor_mismatch"),
            ({"expected_supervisor": None}, "supervisor_mismatch"),
        ):
            with self.subTest(over=over):
                self.fx.write_device_config(**over)
                report = self.inspect()
                self.assertFalse(report["u2a_ready"])
                self.assertIn(code, {f["code"] for f in report["findings"]})
        self.fx.write_device_config(host_key="ed25519:" + "01" + "00" * 31)
        self.assertIn("device_config_invalid", {f["code"] for f in self.inspect()["findings"]})
        self.fx.write_device_config()
        self.assertTrue(self.inspect()["u2a_ready"])

    def test_non_canonical_device_config_is_not_ready(self) -> None:
        self.assertEqual(self.install()[0], 0)
        self.fx.write(self.fx.state + "/device-config.json", json.dumps(DEVICE_CONFIG, sort_keys=True), 0o600)
        self.assertIn("device_config_invalid", {f["code"] for f in self.inspect()["findings"]})

    def test_no_expected_supervisor_override_option_exists(self) -> None:
        rc, _out, _err = run(["inspect", "--expected-supervisor", "systemd"])
        self.assertEqual(rc, 2)
        self.assertNotIn("--expected-supervisor", ula.build_parser().format_help() + "".join(
            a.format_help() for sp in ula.build_parser()._subparsers._group_actions for a in sp.choices.values()))


class AclGuard(Base):
    def darwin(self, tags):
        return mock.patch.multiple(sys, platform="darwin"), mock.patch.object(ula, "_darwin_fd_acl_tags", side_effect=tags)

    def test_guard_semantics(self) -> None:
        fd = os.open(self.fx.base, ula._DIR_FLAGS)
        self.addCleanup(os.close, fd)
        with mock.patch.object(sys, "platform", "darwin"):
            with mock.patch.object(ula, "_darwin_fd_acl_tags", return_value=None):
                ula._acl_guard(fd, "x")
            with mock.patch.object(ula, "_darwin_fd_acl_tags", return_value=[ula._DARWIN_ACL_EXTENDED_DENY, ula._DARWIN_ACL_EXTENDED_DENY]):
                ula._acl_guard(fd, "x")
            for tags in ([ula._DARWIN_ACL_EXTENDED_ALLOW], [ula._DARWIN_ACL_EXTENDED_DENY, ula._DARWIN_ACL_EXTENDED_ALLOW], [7]):
                with mock.patch.object(ula, "_darwin_fd_acl_tags", return_value=tags):
                    with self.assertRaises(ula.LaunchAgentError) as cm:
                        ula._acl_guard(fd, "x")
                    self.assertEqual(cm.exception.code, "acl_unsafe")
            with mock.patch.object(ula, "_darwin_fd_acl_tags", side_effect=ula.LaunchAgentError("acl_probe_failed", "x")):
                with self.assertRaises(ula.LaunchAgentError) as cm:
                    ula._acl_guard(fd, "x")
                self.assertEqual(cm.exception.code, "acl_probe_failed")
        with mock.patch.object(ula, "_darwin_fd_acl_tags", side_effect=AssertionError("must not run off darwin")):
            ula._acl_guard(fd, "x")

    @unittest.skipIf(sys.platform == "darwin", "probe is exercised for real on darwin")
    def test_probe_fails_closed_without_the_darwin_acl_api(self) -> None:
        with self.assertRaises(ula.LaunchAgentError) as cm:
            ula._darwin_fd_acl_tags(0)
        self.assertEqual(cm.exception.code, "acl_probe_failed")

    def test_install_probes_every_held_object_and_refuses_an_allow_ace(self) -> None:
        kinds = []

        def spy(fd: int):
            kinds.append(stat.S_IFMT(os.fstat(fd).st_mode))
            return None

        with mock.patch.object(sys, "platform", "darwin"), mock.patch.object(ula, "_darwin_fd_acl_tags", side_effect=spy):
            self.assertEqual(self.install()[0], 0)
        self.assertGreaterEqual(kinds.count(stat.S_IFDIR), 10)
        self.assertGreaterEqual(kinds.count(stat.S_IFREG), 8)  # python, wrapper, validator tree, plist tmp, locks, records
        for target in (stat.S_IFDIR, stat.S_IFREG):
            with self.subTest(allow_on=oct(target)):
                self.assertEqual(self.install("--replace")[0], 0)
                os.unlink(self.fx.plist_path())
                before = self.fx.tree_snapshot()

                def evil(fd: int, target=target):
                    return [ula._DARWIN_ACL_EXTENDED_ALLOW] if stat.S_IFMT(os.fstat(fd).st_mode) == target else None

                with mock.patch.object(sys, "platform", "darwin"), mock.patch.object(ula, "_darwin_fd_acl_tags", side_effect=evil):
                    rc, _out, err = self.install()
                self.assertEqual((rc, refusal_code(err)), (1, "acl_unsafe"))
                self.assertFalse(os.path.exists(self.fx.plist_path()))
                self.assertEqual(self.fx.tree_snapshot(), before)

    def test_deny_only_acl_is_accepted_and_probe_failure_refuses_install(self) -> None:
        with mock.patch.object(sys, "platform", "darwin"), mock.patch.object(ula, "_darwin_fd_acl_tags", return_value=[ula._DARWIN_ACL_EXTENDED_DENY]):
            self.assertEqual(self.install()[0], 0)
            self.assertTrue(self.inspect()["u2a_ready"])
        os.unlink(self.fx.plist_path())
        boom = ula.LaunchAgentError("acl_probe_failed", "REFUSED: probe")
        with mock.patch.object(sys, "platform", "darwin"), mock.patch.object(ula, "_darwin_fd_acl_tags", side_effect=boom):
            rc, _out, err = self.install()
            self.assertEqual((rc, refusal_code(err)), (1, "acl_probe_failed"))
            report = self.inspect_raw()
        self.assertFalse(report["u2a_ready"])

    def inspect_raw(self) -> dict:
        return json.loads(run(["inspect"])[1])


class LoaderManifest(Base):
    def edges(self, src: str) -> frozenset:
        return ula.scan_loader_edges(textwrap.dedent(src).encode(), "m.py")

    def test_literal_edges_found_and_dead_text_ignored(self) -> None:
        self.assertEqual(
            self.edges(
                """
                # _load_sibling_tool("x", "comment_only.py")
                DOC = '_load_sibling_tool("x", "string_only.py")'
                def _load_sibling_tool(mod, filename):
                    p = Path(__file__).with_name(filename)
                    return importlib.util.spec_from_file_location(mod, p)
                a = _load_sibling_tool("_a", "tuf_release.py")
                b = x._load_sibling("_b", "projector.py")
                def own():
                    p = Path(__file__).with_name("v11_contract.py")
                    return importlib.util.spec_from_file_location("c", p)
                """
            ),
            frozenset({"tuf_release.py", "projector.py", "v11_contract.py"}),
        )
        self.assertEqual(self.edges('x = "xtuf_release.py"\n'), frozenset())

    def test_dynamic_and_unreviewed_loader_forms_refused(self) -> None:
        bad = [
            'name = "x.py"\n_load_sibling_tool("a", name)\n',
            '_load_sibling_tool("a", "x.py" + "y")\n',
            '_load_sibling_tool("a", "tuf_release.py", extra=1)\n',
            "import importlib\nimportlib.import_module(n)\n",
            "__import__(n)\n",
            "exec(src)\n",
            "eval(src)\n",
            "runpy.run_path(p)\n",
            "SourceFileLoader('a', p)\n",
            "Path(__file__).with_name(name)\n",
            "importlib.util.spec_from_file_location('a', p)\n",
            "def f(p):\n    return importlib.util.spec_from_file_location('a', p)\n",
            "def (:\n",
        ]
        for src in bad:
            with self.subTest(src=src):
                with self.assertRaises(ula.LaunchAgentError) as cm:
                    ula.scan_loader_edges(src.encode(), "m.py")
                self.assertEqual(cm.exception.code, "validator_siblings_unresolved")

    def test_graph_drift_refused_added_removed_unknown(self) -> None:
        def attempt(name: str, text: str) -> str:
            self.fx.write(self.fx.vdir + "/" + name, text, 0o600)
            rc, _out, err = self.install()
            self.assertEqual(rc, 1)
            return err

        # added edge in a sibling
        err = attempt("v11_contract.py", module_text("v11_contract.py") + '_load_sibling_tool("_z", "projector.py")\n')
        self.assertIn("validator_siblings_unresolved", err)
        self.fx.write(self.fx.vdir + "/v11_contract.py", module_text("v11_contract.py"), 0o600)
        # removed edge
        err = attempt("tuf_release.py", "# nothing\n")
        self.assertIn("validator_siblings_unresolved", err)
        self.fx.write(self.fx.vdir + "/tuf_release.py", module_text("tuf_release.py"), 0o600)
        # edge to a module outside the reviewed set
        err = attempt("tendcf_validate.py", self.fx.stub_text + '\n_load_sibling_tool("_e", "evil.py")\n')
        self.assertIn("validator_siblings_unresolved", err)
        # dynamic call in the entry script
        err = attempt("tendcf_validate.py", self.fx.stub_text + '\nn = "x.py"\n_load_sibling_tool("_e", n)\n')
        self.assertIn("validator_siblings_unresolved", err)
        # an edge the reviewed manifest expects is missing from the entry script
        err = attempt("tendcf_validate.py", self.fx.stub_text.replace('_load_sibling_tool("_m1", "projector.py")', "pass"))
        self.assertIn("validator_siblings_unresolved", err)
        self.assertFalse(os.path.exists(self.fx.plist_path()))

    def test_real_validator_tree_matches_the_reviewed_manifest(self) -> None:
        for name, deps in ula.REVIEWED_SIBLING_MANIFEST.items():
            with self.subTest(module=name):
                self.assertEqual(ula.scan_loader_edges((REPO / "tools" / name).read_bytes(), name), frozenset(deps))


class StagedExecution(Base):
    def setUp(self) -> None:
        super().setUp()
        self.assertEqual(self.install()[0], 0)
        self.fx.commit_generation()

    def run_once(self, *extra: str) -> int:
        with mock.patch.dict(os.environ, {"XPC_SERVICE_NAME": "0"}):
            return run(self.fx.job_argv("run-once", *extra))[0]

    def test_runs_staged_source_only_copy_with_dash_B_and_cleans_up(self) -> None:
        pycache = self.fx.vdir + "/__pycache__"
        os.mkdir(pycache)
        self.assertEqual(self.run_once(), 0)
        call = self.fx.stub_calls()[0]
        self.assertTrue(call["script"].startswith(self.fx.record_dir + "/stage-"), call["script"])
        self.assertTrue(call["script"].endswith("/tendcf_validate.py"))
        self.assertEqual((call["isolated"], call["nobytecode"]), (1, 1))
        self.assertEqual((call["script_mode"], call["dir_mode"]), (0o400, 0o700))
        self.assertEqual([n for n in os.listdir(self.fx.record_dir) if n.startswith("stage-")], [])
        self.assertEqual(os.listdir(pycache), [])
        self.assertFalse(os.path.exists(self.fx.record_dir + "/__pycache__"))

    def test_hash_then_swap_cannot_change_executed_bytes(self) -> None:
        real = ula._run_child
        seen = {}

        def swap_then_run(argv, env, timeout):
            seen["staged"] = Path(argv[argv.index("apply-user") - 1]).read_bytes()
            self.fx.write(self.fx.validator, "raise SystemExit(99)\n", 0o600)  # swapped after the pins were verified
            return real(argv, env, timeout)

        with mock.patch.object(ula, "_run_child", side_effect=swap_then_run):
            self.assertEqual(self.run_once(), 0)
        self.assertEqual(seen["staged"], self.fx.stub_text.encode())
        self.assertEqual(self.fx.stub_calls()[0]["argv"][0], "apply-user")

    def test_stale_stage_dirs_are_removed_and_concurrent_run_skips(self) -> None:
        stale = self.fx.record_dir + "/stage-" + "ab" * 8
        os.mkdir(stale, 0o700)
        self.fx.write(stale + "/tendcf_validate.py", "x", 0o400)
        self.assertEqual(self.run_once(), 0)
        self.assertFalse(os.path.exists(stale))
        dfd = os.open(self.fx.record_dir, ula._DIR_FLAGS)
        self.addCleanup(os.close, dfd)
        held = ula._flock_file(dfd, ula.RUN_LOCK, wait_seconds=None)
        self.addCleanup(os.close, held)
        calls_before = len(self.fx.stub_calls())
        self.assertEqual(self.run_once(), 0)
        self.assertEqual(len(self.fx.stub_calls()), calls_before)
        self.assertEqual(self.fx.records()[-1]["event"], "skipped_concurrent_run")


class PythonConsistency(Base):
    def test_python_must_be_the_running_interpreter_everywhere(self) -> None:
        other = self.fx.bindir + "/other-python"
        self.fx.write(other, "#!/bin/sh\n", 0o700)
        for cmd, extra in (("install", ()), ("render", ()), ("run-once", ())):
            with self.subTest(cmd=cmd):
                argv = self.fx.job_argv(cmd, *extra)
                argv[argv.index("--python") + 1] = other
                rc, _out, err = run(argv)
                self.assertEqual((rc, refusal_code(err)), (2, "python_mismatch"))
        rc, _out, err = run(["digest", "--validator-path", self.fx.validator, "--python", other])
        self.assertEqual((rc, refusal_code(err)), (2, "python_mismatch"))
        self.assertFalse(os.path.exists(self.fx.plist_path()))

    def test_symlinked_python_path_resolving_to_the_running_binary_is_pinned_as_resolved(self) -> None:
        link = self.fx.bindir + "/py-link"
        os.symlink(os.path.realpath(sys.executable), link)
        argv = self.fx.job_argv("install")
        argv[argv.index("--python") + 1] = link
        self.assertEqual(run(argv)[0], 0)
        pa = plistlib.loads(open(self.fx.plist_path(), "rb").read())["ProgramArguments"]
        self.assertEqual(pa[0], os.path.realpath(sys.executable))

    def test_trampoline_shim_refused(self) -> None:
        for shim in ("/usr/bin/python3", "/usr/bin/python"):
            with self.subTest(shim=shim), mock.patch.object(ula, "_resolved_running_python", return_value=shim):
                rc, _out, err = run(["digest", "--validator-path", self.fx.validator])
                self.assertEqual((rc, refusal_code(err)), (2, "python_shim"))
                argv = self.fx.job_argv("install")
                argv[argv.index("--python") + 1] = shim
                rc, _out, err = run(argv)
                self.assertEqual((rc, refusal_code(err)), (2, "python_shim"))
        self.assertFalse(os.path.exists(self.fx.plist_path()))

    def test_plist_program_arguments_run_with_the_python_pin(self) -> None:
        self.assertEqual(run(self.fx.job_argv("install", "--expected-python-sha256", _sha(open(self.fx.python, "rb").read())))[0], 0)
        pa = plistlib.loads(open(self.fx.plist_path(), "rb").read())["ProgramArguments"]
        self.assertEqual(pa[:3], [os.path.realpath(sys.executable), "-I", "-S"])
        self.assertIn("--expected-python-sha256", pa)
        self.assertEqual(pa[pa.index("--python") + 1], pa[0])
        self.fx.commit_generation()
        with mock.patch.dict(os.environ, {"XPC_SERVICE_NAME": ula.DEFAULT_LABEL}), mock.patch("os.getppid", return_value=1):
            rc, _out, err = run(pa[4:])
        self.assertEqual((rc, err), (0, ""))
        self.assertEqual(self.fx.records()[-1]["event"], "apply_user")
        wrong = list(pa)
        wrong[wrong.index("--expected-python-sha256") + 1] = "3" * 64
        self.assertEqual(run(wrong[4:])[0], 1)
        self.assertIn("python_digest_mismatch", self.fx.records()[-1]["finding_codes"])


class InspectHardening(Base):
    def setUp(self) -> None:
        super().setUp()
        self.assertEqual(self.install("--pending-release-dir", self.fx.pending)[0], 0)

    def codes(self, *extra: str) -> set:
        return {f["code"] for f in self.inspect(*extra)["findings"]}

    def test_empty_plist_is_unparseable_not_silently_skipped(self) -> None:
        open(self.fx.plist_path(), "wb").close()
        report = self.inspect()
        self.assertIn("plist_unparseable", {f["code"] for f in report["findings"]})
        self.assertFalse(report["u2a_ready"])
        self.assertFalse(report["installed_job_consistent"])

    def test_state_dir_must_be_exactly_0700(self) -> None:
        for mode in (0o500, 0o2700, 0o710, 0o755):
            with self.subTest(mode=oct(mode)):
                os.chmod(self.fx.state, mode)
                self.assertIn("state_dir_unsafe", self.codes())
        os.chmod(self.fx.state, 0o700)
        self.assertTrue(self.inspect()["u2a_ready"])

    def test_foreign_owned_plist_and_launchagents_dir(self) -> None:
        real_fstat = os.fstat

        def fake(fd: int) -> os.stat_result:
            st = real_fstat(fd)
            fake_uid = os.getuid() + 4242
            return os.stat_result((st.st_mode, st.st_ino, st.st_dev, st.st_nlink, fake_uid, st.st_gid, st.st_size, 0, 0, 0))

        with mock.patch("os.fstat", side_effect=fake):
            report = json.loads(run(["inspect"])[1])
        found = {f["code"] for f in report["findings"]}
        self.assertTrue({"plist_unsafe", "launchagents_dir_unsafe"} <= found, found)
        self.assertFalse(report["u2a_ready"])

    def test_root_owned_plist_is_not_accepted_as_the_users_own(self) -> None:
        real_fstat = os.fstat

        def fake(fd: int) -> os.stat_result:
            st = real_fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                return st
            return os.stat_result((st.st_mode, st.st_ino, st.st_dev, st.st_nlink, 0, st.st_gid, st.st_size, 0, 0, 0))

        with mock.patch("os.fstat", side_effect=fake):
            report = json.loads(run(["inspect"])[1])
        self.assertIn("plist_unsafe", {f["code"] for f in report["findings"]})
        self.assertFalse(report["u2a_ready"])

    def test_record_dir_must_stay_private_and_unlinked(self) -> None:
        rd = self.fx.record_dir
        os.chmod(rd, 0o755)
        self.assertIn("record_dir_unsafe", self.codes())
        os.chmod(rd, 0o700)
        self.assertTrue(self.inspect()["u2a_ready"])
        moved = rd + ".real"
        os.rename(rd, moved)
        os.symlink(moved, rd)
        self.assertIn("record_dir_unsafe", self.codes())
        os.unlink(rd)
        os.rename(moved, rd)
        victim = self.fx.base + "/victim.log"
        self.fx.write(victim, "keep", 0o600)
        os.symlink(victim, rd + "/launchd.out.log")
        self.assertIn("record_dir_unsafe", self.codes())
        os.unlink(rd + "/launchd.out.log")
        self.fx.write(rd + "/launchd.err.log", "", 0o666)
        self.assertIn("record_dir_unsafe", self.codes())
        self.assertEqual(open(victim).read(), "keep")

    def test_pending_release_dir_tampering_is_caught(self) -> None:
        os.chmod(self.fx.pending, 0o777)
        self.assertIn("pending_release_unsafe", self.codes())
        os.chmod(self.fx.pending, 0o700)
        self.assertTrue(self.inspect()["u2a_ready"])
        os.rmdir(self.fx.pending)
        self.assertIn("pending_release_unsafe", self.codes())
        real = self.fx.mk("elsewhere-release")
        os.symlink(real, self.fx.pending)
        self.assertIn("pending_release_unsafe", self.codes())

    def test_rollback_anchor_is_validated_and_reported(self) -> None:
        anchor_dir = self.fx.mk("anchors")
        anchor = anchor_dir + "/anchor.json"
        self.assertEqual(self.install("--replace", "--rollback-anchor", anchor)[0], 0)
        report = self.inspect()
        self.assertEqual(report["rollback_anchor"], anchor)
        self.assertEqual(report["pending_release_dir"], None)
        self.fx.write(anchor, "{}", 0o666)
        self.assertIn("rollback_anchor_unsafe", self.codes())
        os.unlink(anchor)
        os.symlink(self.fx.base + "/nowhere", anchor)
        self.assertIn("rollback_anchor_unsafe", self.codes())
        os.unlink(anchor)
        self.assertTrue(self.inspect()["u2a_ready"])  # not created yet: the validator owns first creation
        inside = self.fx.state + "/anchor.json"
        rc, _out, err = self.install("--replace", "--rollback-anchor", inside)
        self.assertEqual(rc, 1)
        self.assertIn("rollback_anchor_unsafe", err)

    def test_operator_retained_bindings(self) -> None:
        report = self.inspect()
        st = os.stat(self.fx.state)
        state_id = "%d:%d" % (st.st_dev, st.st_ino)
        self.assertTrue(self.inspect("--expected-plist-sha256", report["plist_sha256"], "--expected-state-id", state_id)["u2a_ready"])
        self.assertIn("expected_plist_digest_mismatch", self.codes("--expected-plist-sha256", "4" * 64))
        self.assertIn("expected_state_id_mismatch", self.codes("--expected-state-id", "1:1"))
        py = _sha(open(self.fx.python, "rb").read())
        self.assertTrue(self.inspect("--expected-python-sha256", py)["u2a_ready"])
        self.assertIn("expected_python_digest_mismatch", self.codes("--expected-python-sha256", "5" * 64))

    def test_plist_and_state_dir_are_each_opened_once(self) -> None:
        real_open = os.open
        names = []

        def spy(path, flags, *a, **kw):
            if isinstance(path, str):
                names.append(path)
            return real_open(path, flags, *a, **kw)

        with mock.patch("os.open", side_effect=spy):
            self.inspect()
        self.assertEqual(names.count(ula.DEFAULT_LABEL + ".plist"), 1)
        self.assertEqual(names.count("device-config.json"), 1)

    def test_unreadable_marker_listing_is_a_finding_not_a_crash(self) -> None:
        real = os.listdir

        def boom(arg=None):
            if isinstance(arg, int):
                raise OSError(5, "io")
            return real(arg)

        os.mkdir(self.fx.state + "/gen", 0o700)
        with mock.patch("os.listdir", side_effect=boom):
            report = self.inspect()
            self.assertIn("state_dir_unsafe", {f["code"] for f in report["findings"]})
            self.assertIs(report["committed_generation_present"], True)
            with self.assertRaises(ula.LaunchAgentError):
                ula.committed_markers(self.fx.state)
            rc, _out, err = self.install("--replace")
        self.assertEqual(rc, 1)
        self.assertIn("state_dir_unsafe", err)


class RecordWriterTests(Base):
    def writer(self) -> ula.RecordWriter:
        w = ula.RecordWriter(self.fx.record_dir, self.fx.home)
        self.addCleanup(w.close)
        return w

    def path(self) -> str:
        return self.fx.record_dir + "/" + ula.RECORD_FILE

    def test_fifo_record_file_refused_without_blocking(self) -> None:
        import signal

        w = self.writer()
        os.mkfifo(self.path(), 0o600)

        def alarm(*_a):
            raise AssertionError("open blocked on a FIFO")

        old = signal.signal(signal.SIGALRM, alarm)
        signal.alarm(10)
        try:
            with self.assertRaises(ula.LaunchAgentError) as cm:
                w.write({"a": 1})
        finally:
            signal.alarm(0)
            signal.signal(signal.SIGALRM, old)
        self.assertEqual(cm.exception.code, "record_unsafe")

    def test_unsafe_record_is_refused_before_any_rotation(self) -> None:
        w = self.writer()
        with mock.patch.object(ula, "RECORD_ROTATE_BYTES", 10):
            for name, prep in (
                ("mode", lambda: (self.fx.write(self.path(), "x" * 50, 0o644))),
                ("nlink", lambda: (self.fx.write(self.path(), "x" * 50, 0o600), os.link(self.path(), self.fx.base + "/hard"))),
            ):
                with self.subTest(case=name):
                    for n in os.listdir(self.fx.record_dir):
                        os.unlink(self.fx.record_dir + "/" + n)
                    if os.path.exists(self.fx.base + "/hard"):
                        os.unlink(self.fx.base + "/hard")
                    prep()
                    with self.assertRaises(ula.LaunchAgentError) as cm:
                        w.write({"a": 1})
                    self.assertEqual(cm.exception.code, "record_unsafe")
                    self.assertEqual([n for n in os.listdir(self.fx.record_dir) if n.startswith(ula.RECORD_FILE + ".")], [])
                    self.assertEqual(open(self.path()).read(), "x" * 50)

    def test_locked_rotation_is_collision_free_and_lossless(self) -> None:
        w = self.writer()
        with mock.patch.object(ula, "RECORD_ROTATE_BYTES", 300), mock.patch.object(ula.time, "strftime", return_value="20260101T000000Z"):
            for i in range(14):
                w.write({"i": i, "pad": "p" * 100})
        names = sorted(os.listdir(self.fx.record_dir))
        archives = [n for n in names if ula.ARCHIVE_RE.match(n)]
        self.assertGreaterEqual(len(archives), 4)
        self.assertEqual(len(set(archives)), len(archives))
        lines = []
        for n in archives + [ula.RECORD_FILE]:
            lines += open(self.fx.record_dir + "/" + n).read().splitlines()
        self.assertEqual(sorted(json.loads(x)["i"] for x in lines), list(range(14)))
        self.assertEqual(stat.S_IMODE(os.stat(self.path()).st_mode), 0o600)

    def test_rotation_name_collision_is_retried_not_clobbered(self) -> None:
        w = self.writer()
        w.write({"i": 0, "pad": "p" * 100})
        taken = self.fx.record_dir + "/%s.20260101T000000Z.%s" % (ula.RECORD_FILE, "00" * 4)
        self.fx.write(taken, "precious\n", 0o600)
        with mock.patch.object(ula, "RECORD_ROTATE_BYTES", 10), mock.patch.object(ula.time, "strftime", return_value="20260101T000000Z"), mock.patch.object(
            ula.os, "urandom", side_effect=[b"\x00" * 4, b"\x01" * 4]
        ):
            w.write({"i": 1})
        self.assertEqual(open(taken).read(), "precious\n")
        self.assertTrue(os.path.exists(self.fx.record_dir + "/%s.20260101T000000Z.%s" % (ula.RECORD_FILE, "01" * 4)))

    def test_rotation_fsyncs_the_directory(self) -> None:
        w = self.writer()
        w.write({"i": 0, "pad": "p" * 100})
        synced = []
        real = os.fsync

        def spy(fd):
            synced.append(stat.S_IFMT(os.fstat(fd).st_mode))
            return real(fd)

        with mock.patch.object(ula, "RECORD_ROTATE_BYTES", 10), mock.patch("os.fsync", side_effect=spy):
            w.write({"i": 1})
        self.assertIn(stat.S_IFDIR, synced)

    def test_oversized_tampered_record_is_rotated_to_a_fresh_file(self) -> None:
        w = self.writer()
        self.fx.write(self.path(), "z" * (ula.RECORD_ROTATE_BYTES + 1), 0o600)
        w.write({"i": 1})
        self.assertEqual(json.loads(open(self.path()).read())["i"], 1)
        self.assertEqual(len([n for n in os.listdir(self.fx.record_dir) if ula.ARCHIVE_RE.match(n)]), 1)

    def test_writes_wait_for_the_record_lock(self) -> None:
        w = self.writer()
        held = ula._flock_file(w.dir_fd, ula.RECORD_LOCK, wait_seconds=None)
        self.addCleanup(os.close, held)
        with mock.patch.object(ula, "LOCK_TIMEOUT_SECONDS", 0.2):
            with self.assertRaises(ula.LaunchAgentError) as cm:
                w.write({"a": 1})
        self.assertEqual(cm.exception.code, "lock_timeout")
        self.assertFalse(os.path.exists(self.path()))

    def test_concurrent_writers_never_interleave(self) -> None:
        import threading

        writers = [self.writer() for _ in range(4)]
        errors = []

        def work(w, base):
            try:
                for i in range(30):
                    w.write({"w": base, "i": i, "pad": "p" * 50})
            except Exception as exc:  # noqa: BLE001
                errors.append(exc)

        threads = [threading.Thread(target=work, args=(w, n)) for n, w in enumerate(writers)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(60)
        self.assertEqual(errors, [])
        recs = [json.loads(x) for x in open(self.path()).read().splitlines()]
        self.assertEqual(len(recs), 120)

    def test_record_dir_creation_never_follows_or_creates_outside_the_home(self) -> None:
        with self.assertRaises(ula.LaunchAgentError) as cm:
            ula.ensure_private_dir(self.fx.base + "/missing/deeper", create_below=self.fx.home, what="x")
        self.assertEqual(cm.exception.code, "path_missing")
        self.assertFalse(os.path.exists(self.fx.base + "/missing"))
        os.makedirs(self.fx.home + "/.local", mode=0o700)
        os.chmod(self.fx.home + "/.local", 0o777)
        with self.assertRaises(ula.LaunchAgentError) as cm:
            ula.RecordWriter(self.fx.record_dir, self.fx.home)
        self.assertEqual(cm.exception.code, "path_unsafe")


class PathPrimitives(Base):
    def test_split_abs_strictness(self) -> None:
        self.assertEqual(ula._split_abs("/", "x"), [])
        self.assertEqual(ula._split_abs("/a/b", "x"), ["a", "b"])
        for bad in ("/a/b/", "/a//b", "//a", "/a/./b", "/a/../b", "a/b", "", "/a\x00b", "/a/b//", "/a/."):
            with self.subTest(path=bad):
                with self.assertRaises(ula.LaunchAgentError) as cm:
                    ula._split_abs(bad, "x")
                self.assertEqual(cm.exception.code, "path_invalid")
        argv = self.fx.job_argv("render")
        argv[argv.index("--state-dir") + 1] = self.fx.state + "/"
        self.assertEqual(refusal_code(run(argv)[2]), "path_invalid")

    def test_execute_bit_check_for_non_root_users(self) -> None:
        def st(mode: int, uid: int, gid: int = 0) -> os.stat_result:
            return os.stat_result((stat.S_IFREG | mode, 1, 1, 1, uid, gid, 0, 0, 0, 0))

        me = os.geteuid()
        self.assertTrue(ula._user_can_execute(st(0o700, me)))
        self.assertFalse(ula._user_can_execute(st(0o600, me)))
        self.assertFalse(ula._user_can_execute(st(0o011 | 0o600, me)))  # owner bit absent: owner class governs
        self.assertTrue(ula._user_can_execute(st(0o601, me + 1)))
        self.assertFalse(ula._user_can_execute(st(0o700, me + 1, gid=2**30)))
        path = self.fx.base + "/noexec"
        self.fx.write(path, "x", 0o600)
        with self.assertRaises(ula.LaunchAgentError):
            ula._read_regular_st(path, cap=10, what="p", executable=True)

    def test_root_check_covers_real_uid(self) -> None:
        with mock.patch("os.getuid", return_value=0):
            rc, _out, err = run(["inspect"])
        self.assertEqual((rc, refusal_code(err)), (1, "euid_root"))


class AtomicPublication(Base):
    def test_checks_run_before_any_write(self) -> None:
        cases = [
            ("plist_mode", ["--plist-mode", "666"], 2),
            ("outside_home", ["--record-dir", self.fx.base + "/outside-record"], 1),
        ]
        before = self.fx.tree_snapshot()
        for name, extra, rc_expected in cases:
            with self.subTest(case=name):
                rc, _out, _err = self.install(*extra)
                self.assertEqual(rc, rc_expected)
                self.assertEqual(self.fx.tree_snapshot(), before)
        la = self.fx.home + "/Library/LaunchAgents"
        os.makedirs(la, mode=0o700)
        os.chmod(la, 0o777)
        before = self.fx.tree_snapshot()
        self.assertEqual(self.install()[0], 1)
        self.assertEqual(self.fx.tree_snapshot(), before)
        os.chmod(la, 0o700)
        self.fx.write(self.fx.plist_path(), "existing", 0o600)
        before = self.fx.tree_snapshot()
        self.assertEqual(refusal_code(self.install()[2]), "plist_exists")
        self.assertEqual(self.fx.tree_snapshot(), before)
        rc, _out, err = run(self.fx.job_argv("render", "--record-dir", self.fx.base + "/outside-record"))
        self.assertEqual((rc, refusal_code(err)), (1, "path_outside_home"))

    def test_short_writes_complete_and_zero_writes_fail_closed(self) -> None:
        real = os.write

        def short(fd, data):
            return real(fd, bytes(data)[:7])

        with mock.patch("os.write", side_effect=short):
            self.assertEqual(self.install()[0], 0)
        self.assertTrue(self.inspect()["u2a_ready"])
        os.unlink(self.fx.plist_path())
        with mock.patch("os.write", return_value=0):
            rc, _out, err = self.install()
        self.assertEqual((rc, refusal_code(err)), (1, "write_failed"))
        la = self.fx.home + "/Library/LaunchAgents"
        self.assertEqual(os.listdir(la), [])

    def test_failed_record_append_over_a_replaced_job_restores_the_prior_plist(self) -> None:
        self.assertEqual(self.install("--plist-mode", "644")[0], 0)
        prior = open(self.fx.plist_path(), "rb").read()
        prior_ino = os.stat(self.fx.plist_path()).st_ino
        with mock.patch.object(ula.RecordWriter, "write", side_effect=ula.LaunchAgentError("record_unwritable", "REFUSED: x")):
            rc, _out, err = self.install("--replace", "--interval", "300")
        self.assertEqual((rc, refusal_code(err)), (1, "record_unwritable"))
        self.assertEqual(open(self.fx.plist_path(), "rb").read(), prior)
        self.assertEqual(stat.S_IMODE(os.stat(self.fx.plist_path()).st_mode), 0o644)
        self.assertNotEqual(os.stat(self.fx.plist_path()).st_ino, 0)
        self.assertEqual([n for n in os.listdir(os.path.dirname(self.fx.plist_path())) if n.endswith(".tmp")], [])
        self.assertTrue(self.inspect()["u2a_ready"])
        del prior_ino

    def test_failed_inspection_over_a_replaced_job_restores_the_prior_plist(self) -> None:
        self.assertEqual(self.install()[0], 0)
        prior = open(self.fx.plist_path(), "rb").read()
        bad = {"findings": [{"code": "synthetic", "detail": "x"}], "plist_sha256": "a" * 64}
        with mock.patch.object(ula, "inspect_job", return_value=bad):
            rc, _out, err = self.install("--replace", "--interval", "300")
        self.assertEqual((rc, refusal_code(err)), (1, "post_install_inspect_failed"))
        self.assertEqual(open(self.fx.plist_path(), "rb").read(), prior)

    def test_rollback_never_clobbers_a_foreign_replacement(self) -> None:
        self.assertEqual(self.install()[0], 0)
        path = self.fx.plist_path()

        def intruder(*_a, **_k):
            tmp = path + ".intruder"
            self.fx.write(tmp, "foreign", 0o600)
            os.replace(tmp, path)
            return {"findings": [{"code": "synthetic", "detail": "x"}], "plist_sha256": "a" * 64}

        with mock.patch.object(ula, "inspect_job", side_effect=intruder):
            rc, _out, err = self.install("--replace", "--interval", "300")
        self.assertEqual((rc, refusal_code(err)), (1, "rollback_failed"))
        self.assertEqual(open(path).read(), "foreign")

    def test_concurrent_non_replace_install_does_not_clobber(self) -> None:
        real = ula._write_tmp
        path = self.fx.plist_path()

        def racing(dir_fd, filename, data, mode):
            out = real(dir_fd, filename, data, mode)
            self.fx.write(path, "competitor", 0o600)
            return out

        with mock.patch.object(ula, "_write_tmp", side_effect=racing):
            rc, _out, err = self.install()
        self.assertEqual((rc, refusal_code(err)), (1, "plist_exists"))
        self.assertEqual(open(path).read(), "competitor")
        self.assertEqual([n for n in os.listdir(os.path.dirname(path)) if n.endswith(".tmp")], [])
        self.assertEqual(self.fx.records(), [])

    def test_install_and_uninstall_are_serialized(self) -> None:
        self.assertEqual(self.install()[0], 0)
        with mock.patch.object(ula, "LOCK_TIMEOUT_SECONDS", 0.2):
            with ula._account_lock(self.fx.home, create=True):
                rc, _out, err = self.install("--replace")
                self.assertEqual((rc, refusal_code(err)), (1, "lock_timeout"))
                rc, _out, err = run(["uninstall"])
                self.assertEqual((rc, refusal_code(err)), (1, "lock_timeout"))
        self.assertTrue(os.path.exists(self.fx.plist_path()))
        self.assertEqual(run(["uninstall"])[0], 0)

    def test_bootstrap_never_with_a_directory_override(self) -> None:
        other = self.fx.mk("other-agents")
        with mock.patch.object(sys, "platform", "darwin"), mock.patch.object(ula, "_darwin_fd_acl_tags", return_value=None), mock.patch.object(
            ula, "_launchctl"
        ) as lc:
            rc, _out, err = self.install("--bootstrap", "--launchagents-dir", other)
        self.assertEqual((rc, refusal_code(err)), (2, "bootstrap_requires_default_dir"))
        lc.assert_not_called()
        self.assertEqual(os.listdir(other), [])

    def test_failed_bootstrap_reports_unknown_load_state(self) -> None:
        with mock.patch.object(sys, "platform", "darwin"), mock.patch.object(ula, "_darwin_fd_acl_tags", return_value=None), mock.patch.object(
            ula, "_launchctl", return_value=5
        ):
            rc, _out, err = self.install("--bootstrap")
        self.assertEqual((rc, refusal_code(err)), (1, "bootstrap_failed"))
        self.assertIn("UNKNOWN", err)
        self.assertTrue(os.path.exists(self.fx.plist_path()))
        rec = self.fx.records()[-1]
        self.assertEqual((rec["event"], rec["launchctl_exit_code"], rec["loaded_state"]), ("bootstrap_failed", 5, "unknown"))


class UninstallTests(Base):
    def darwin(self):
        stack = contextlib.ExitStack()
        stack.enter_context(mock.patch.object(sys, "platform", "darwin"))
        stack.enter_context(mock.patch.object(ula, "_darwin_fd_acl_tags", return_value=None))
        return stack

    def test_bootout_uses_the_installed_plists_session_type(self) -> None:
        for session, domain in (("Background", "user/%d"), ("Aqua", "gui/%d")):
            with self.subTest(session=session):
                self.assertEqual(self.install("--replace", "--session-type", session)[0], 0)
                with self.darwin(), mock.patch.object(ula, "_launchctl", return_value=0) as lc:
                    rc, out, _err = run(["uninstall", "--bootout"])
                self.assertEqual(rc, 0, out)
                lc.assert_called_once_with(["bootout", (domain % os.geteuid()) + "/" + ula.DEFAULT_LABEL])
                self.assertFalse(os.path.exists(self.fx.plist_path()))

    def test_bootout_needs_a_session_type_when_the_plist_is_unreadable_and_not_darwin_refuses(self) -> None:
        with mock.patch.object(sys, "platform", "linux"), mock.patch.object(ula, "_launchctl") as lc:
            rc, _out, err = run(["uninstall", "--bootout"])
            self.assertEqual((rc, refusal_code(err)), (2, "not_darwin"))
            lc.assert_not_called()
        with self.darwin(), mock.patch.object(ula, "_launchctl", return_value=0) as lc:
            rc, _out, err = run(["uninstall", "--bootout"])
            self.assertEqual((rc, refusal_code(err)), (2, "session_type_unknown"))
            lc.assert_not_called()
            rc, _out, _err = run(["uninstall", "--bootout", "--session-type", "Background"])
            self.assertEqual(rc, 0)
            lc.assert_called_once_with(["bootout", "user/%d/%s" % (os.geteuid(), ula.DEFAULT_LABEL)])

    def test_failed_bootout_leaves_the_plist(self) -> None:
        self.assertEqual(self.install()[0], 0)
        with self.darwin(), mock.patch.object(ula, "_launchctl", return_value=3):
            rc, _out, err = run(["uninstall", "--bootout"])
        self.assertEqual((rc, refusal_code(err)), (1, "bootout_failed"))
        self.assertTrue(os.path.exists(self.fx.plist_path()))

    def test_unsafe_directory_is_a_failure_never_absent(self) -> None:
        self.assertEqual(self.install()[0], 0)
        la = self.fx.home + "/Library/LaunchAgents"
        os.chmod(la, 0o777)
        rc, out, err = run(["uninstall"])
        self.assertEqual((rc, out, refusal_code(err)), (1, "", "path_unsafe"))
        self.assertTrue(os.path.exists(self.fx.plist_path()))
        os.chmod(la, 0o700)
        moved = la + ".real"
        os.rename(la, moved)
        os.symlink(moved, la)
        rc, out, err = run(["uninstall"])
        self.assertEqual((rc, out), (1, ""))
        self.assertIn(refusal_code(err), ("path_symlink", "path_unsafe"))
        self.assertTrue(os.path.exists(moved + "/" + ula.DEFAULT_LABEL + ".plist"))

    def test_genuinely_absent_is_reported_absent(self) -> None:
        rc, out, _err = run(["uninstall"])
        self.assertEqual((rc, json.loads(out)["status"]), (0, "absent"))
        os.makedirs(self.fx.home + "/Library/LaunchAgents", mode=0o700)
        rc, out, _err = run(["uninstall"])
        self.assertEqual((rc, json.loads(out)["status"]), (0, "absent"))

    def test_symlinked_plist_not_followed_and_unverified_removal_fails(self) -> None:
        la = self.fx.home + "/Library/LaunchAgents"
        os.makedirs(la, mode=0o700)
        victim = self.fx.base + "/victim"
        self.fx.write(victim, "keep", 0o600)
        os.symlink(victim, self.fx.plist_path())
        rc, _out, err = run(["uninstall"])
        self.assertEqual((rc, refusal_code(err)), (1, "plist_unsafe"))
        self.assertEqual(open(victim).read(), "keep")
        os.unlink(self.fx.plist_path())
        self.assertEqual(self.install()[0], 0)
        with mock.patch("os.unlink"):
            rc, _out, err = run(["uninstall"])
        self.assertEqual((rc, refusal_code(err)), (1, "plist_remove_unverified"))


class FailClosedPreview(Base):
    def setUp(self) -> None:
        super().setUp()
        self.assertEqual(self.install("--pending-release-dir", self.fx.pending)[0], 0)
        self.good = {"status": "previewed", "persisted": False, "preview_only": True, "nonce": None, "briefing_sha256": None}

    def go(self, **cfg: object) -> dict:
        self.fx.config(apply_user_stdout={"status": "applied", "generation": "gen-1"}, **cfg)
        with mock.patch.dict(os.environ, {"XPC_SERVICE_NAME": "0"}):
            rc = run(self.fx.job_argv("run-once", "--pending-release-dir", self.fx.pending))[0]
        rec = self.fx.records()[-1]
        rec["_rc"] = rc
        return rec

    def violation(self, rec: dict) -> None:
        self.assertEqual((rec["_rc"], rec["event"], rec["halt_status"]), (1, "preview_contract_violation", "integrity"), rec)

    def test_baseline_good_preview(self) -> None:
        rec = self.go(preview_stdout=self.good)
        self.assertEqual((rec["_rc"], rec["event"], rec["halt_status"]), (0, "preview_halt_needs_owner", "needs-owner"))

    def test_snapshot_none_is_a_violation_never_a_pass(self) -> None:
        with mock.patch.object(ula, "snapshot_state", return_value=None):
            rec = self.go(preview_stdout=self.good)
        self.violation(rec)
        self.assertIsNone(rec["state_unchanged_verified"])
        with mock.patch.object(ula, "snapshot_state", side_effect=[{}, None]):
            self.violation(self.go(preview_stdout=self.good))
        with mock.patch.object(ula, "snapshot_state", return_value=None):
            rec = self.go(preview_stderr={"status": "refused", "code": "x"}, preview_rc=1)
        self.violation(rec)

    def test_mutation_during_a_failed_or_unparseable_preview_is_a_violation(self) -> None:
        rec = self.go(preview_stderr={"status": "refused", "code": "integrity_error"}, preview_rc=1, mutate_state=True)
        self.violation(rec)
        self.assertIs(rec["state_unchanged_verified"], False)
        os.unlink(self.fx.state + "/approval-store-nonce")
        rec = self.go(preview_rc=3, mutate_state=True)
        self.violation(rec)
        os.unlink(self.fx.state + "/approval-store-nonce")
        rec = self.go(preview_stdout=self.good, preview_rc=0, mutate_state=True)
        self.violation(rec)
        os.unlink(self.fx.state + "/approval-store-nonce")

    def test_unexpected_status_missing_status_missing_nonce_key_all_violate(self) -> None:
        cases = {
            "unknown_status": {**self.good, "status": "weird"},
            "applied_status": {**self.good, "status": "applied"},
            "missing_status": {k: v for k, v in self.good.items() if k != "status"},
            "missing_nonce_key": {k: v for k, v in self.good.items() if k != "nonce"},
            "nonce_string": {**self.good, "nonce": "n"},
            "persisted_missing": {k: v for k, v in self.good.items() if k != "persisted"},
            "preview_only_false": {**self.good, "preview_only": False},
        }
        for name, doc in cases.items():
            with self.subTest(case=name):
                self.violation(self.go(preview_stdout=doc))
        rec = self.go(preview_stdout={k: v for k, v in self.good.items() if k != "nonce"})
        self.assertIsNone(rec["nonce_issued"])

    def test_no_action_statuses_are_not_halts(self) -> None:
        for status in ("already_applied", "metadata_refresh_only"):
            with self.subTest(status=status):
                rec = self.go(preview_stdout={**self.good, "status": status})
                self.assertEqual((rec["_rc"], rec["event"], rec["halt_status"]), (0, "preview_no_owner_action", None))

    def test_refusal_with_unchanged_state_is_a_plain_refusal(self) -> None:
        rec = self.go(preview_stderr={"status": "refused", "code": "integrity_error"}, preview_rc=1)
        self.assertEqual((rec["_rc"], rec["event"], rec["nonce_issued"]), (1, "preview_refused", None))

    def test_flock_file_creation_is_tolerated_but_other_lock_changes_are_not(self) -> None:
        rec = self.go(preview_stdout=self.good, create_lock=True)
        self.assertEqual((rec["_rc"], rec["event"], rec["state_unchanged_verified"]), (0, "preview_halt_needs_owner", True))
        os.unlink(self.fx.state + "/lock")
        rec = self.go(preview_stdout=self.good, create_lock=True, lock_mode=0o644)
        self.violation(rec)
        os.unlink(self.fx.state + "/lock")
        self.fx.write(self.fx.state + "/lock", "payload", 0o600)
        self.violation(self.go(preview_stdout=self.good, create_lock=False, mutate_state=True))

    def test_configured_generations_root_is_snapshotted(self) -> None:
        gens = self.fx.mk("gens")
        self.fx.write_device_config(generations_root=gens)
        self.assertEqual(self.go(preview_stdout=self.good)["_rc"], 0)
        self.violation(self.go(preview_stdout=self.good, mutate_path=gens + "/new-generation"))
        os.unlink(gens + "/new-generation")
        shutil.rmtree(gens)
        rec = self.go(preview_stdout=self.good)
        self.assertEqual(rec["_rc"], 0)
        self.violation(self.go(preview_stdout=self.good, mutate_path=gens, mutate_mkdir=True))

    def test_unsafe_pending_release_dir_halts_before_preview(self) -> None:
        os.chmod(self.fx.pending, 0o777)
        rec = self.go(preview_stdout=self.good)
        self.assertEqual(rec["_rc"], 1)
        self.assertEqual(rec["event"], "integrity_failure")
        self.assertIn("pending_release_unsafe", rec["finding_codes"])
        self.assertEqual(self.fx.stub_calls(), [])


class StepAContract(Base):
    def setUp(self) -> None:
        super().setUp()
        self.assertEqual(self.install()[0], 0)
        self.fx.commit_generation()

    def go(self, **cfg: object) -> tuple:
        self.fx.config(**cfg)
        with mock.patch.dict(os.environ, {"XPC_SERVICE_NAME": "0"}):
            rc = run(self.fx.job_argv("run-once"))[0]
        return rc, self.fx.records()[-1]

    def test_rc0_requires_parsed_applied_status_and_generation(self) -> None:
        cases = {
            "no_output": {},
            "incomplete": {"apply_user_stdout": {"status": "incomplete", "generation": "g"}},
            "unknown_status": {"apply_user_stdout": {"status": "weird", "generation": "g"}},
            "no_generation": {"apply_user_stdout": {"status": "applied"}},
            "missing_status": {"apply_user_stdout": {"generation": "g"}},
        }
        for name, cfg in cases.items():
            with self.subTest(case=name):
                rc, rec = self.go(**cfg)
                self.assertEqual((rc, rec["event"], rec["halt_status"]), (1, "apply_user_contract_violation", "integrity"))
        rc, rec = self.go(apply_user_stdout={"status": "applied", "generation": "gen-1"})
        self.assertEqual((rc, rec["event"]), (0, "apply_user"))

    def test_incomplete_with_nonzero_exit_is_recorded_as_actuated(self) -> None:
        rc, rec = self.go(apply_user_stdout={"status": "incomplete", "generation": "g"}, apply_user_rc=1)
        self.assertEqual((rc, rec["event"], rec["status"], rec["actuated"]), (1, "apply_user", "incomplete", True))


class ChildRunnerTests(Base):
    def setUp(self) -> None:
        super().setUp()
        self.assertEqual(self.install()[0], 0)
        self.fx.commit_generation()

    def go(self, *extra: str, **cfg: object) -> tuple:
        self.fx.config(apply_user_stdout={"status": "applied", "generation": "g"}, **cfg)
        with mock.patch.dict(os.environ, {"XPC_SERVICE_NAME": "0"}):
            rc = run(self.fx.job_argv("run-once", *extra))[0]
        return rc, self.fx.records()[-1]

    def test_timeout_kills_the_child_and_is_recorded(self) -> None:
        import time

        start = time.monotonic()
        rc, rec = self.go("--child-timeout", "1", sleep=60)
        self.assertLess(time.monotonic() - start, 30)
        self.assertEqual(rc, 1)
        self.assertIs(rec["timed_out"], True)
        self.assertNotEqual(rec["event"], "apply_user_success")

    def test_process_group_is_killed(self) -> None:
        import time

        pidfile = self.fx.base + "/grandchild.pid"
        code = (
            "import os, time\n"
            "pid = os.fork()\n"
            "if pid == 0:\n"
            "    open(%r, 'w').write(str(os.getpid()))\n"
            "    time.sleep(60)\n"
            "else:\n"
            "    time.sleep(60)\n"
        ) % pidfile
        start = time.monotonic()
        res = ula._run_child([sys.executable, "-I", "-S", "-c", code], {"PATH": "/usr/bin:/bin"}, 1.5)
        self.assertTrue(res["timed_out"])
        self.assertLess(time.monotonic() - start, 20)
        with open(pidfile) as fh:
            grandchild = int(fh.read())
        for _ in range(50):
            try:
                os.kill(grandchild, 0)
            except ProcessLookupError:
                break
            time.sleep(0.1)
        else:
            os.kill(grandchild, 9)
            self.fail("grandchild survived the timeout kill")

    def test_output_overflow_is_bounded_and_fails_closed(self) -> None:
        with mock.patch.object(ula, "MAX_CHILD_OUTPUT_BYTES", 1000):
            rc, rec = self.go(flood_bytes=50000)
        self.assertEqual(rc, 1)
        self.assertIs(rec["output_overflow"], True)
        self.assertNotEqual(rec["status"], "applied")
        self.assertFalse(hasattr(ula, "tempfile"))

    def test_child_timeout_must_be_finite_and_positive(self) -> None:
        for bad in ("nan", "inf", "-inf", "0", "-1", "abc"):
            with self.subTest(value=bad):
                rc, _out, err = run(self.fx.job_argv("run-once", "--child-timeout", bad))
                self.assertEqual(rc, 2)
                self.assertIn("usage:", err)  # rejected by the argument parser itself, before any work
        ns = ula.build_parser().parse_args(self.fx.job_argv("run-once"))
        ns.child_timeout = float("nan")
        with self.assertRaises(ula.LaunchAgentError) as cm:
            ula.cmd_run_once(ns)
        self.assertEqual(cm.exception.code, "child_timeout_invalid")


class SnapshotTests(unittest.TestCase):
    def setUp(self) -> None:
        outer = os.path.realpath(tempfile.mkdtemp(prefix="ula-snap-"))
        self.addCleanup(shutil.rmtree, outer, True)
        self.root = outer + "/root"
        os.mkdir(self.root, 0o700)

    def test_streams_with_an_incremental_cap(self) -> None:
        for i in range(6):
            open(self.root + "/f%d" % i, "w").close()
        self.assertIsNotNone(ula.snapshot_state([("s", self.root)]))
        with mock.patch.object(ula, "MAX_SNAPSHOT_ENTRIES", 3):
            self.assertIsNone(ula.snapshot_state([("s", self.root)]))

    def test_depth_cap_and_symlinks_not_followed(self) -> None:
        os.makedirs(self.root + "/a/b/c/d")
        with mock.patch.object(ula, "MAX_SNAPSHOT_DEPTH", 2):
            self.assertIsNone(ula.snapshot_state([("s", self.root)]))
        other = os.path.realpath(tempfile.mkdtemp(prefix="ula-snap-other-"))
        self.addCleanup(shutil.rmtree, other, True)
        open(other + "/inner", "w").close()
        os.symlink(other, self.root + "/link")
        snap = ula.snapshot_state([("s", self.root)])
        self.assertEqual(snap["s:link"], ("l", other))
        self.assertFalse(any(k.startswith("s:link/") for k in snap))
        os.unlink(self.root + "/link")
        os.symlink(self.root, self.root + "/link")
        self.assertNotEqual(ula.snapshot_state([("s", self.root)]), snap)

    def test_missing_extra_root_is_a_marker_and_missing_state_root_is_inconclusive(self) -> None:
        snap = ula.snapshot_state([("s", self.root), ("g", self.root + "/absent")])
        self.assertEqual(snap["g:"], ("absent",))
        self.assertIsNone(ula.snapshot_state([("s", self.root + "/absent")]))

    def test_content_and_metadata_changes_are_visible(self) -> None:
        open(self.root + "/f", "w").write("a")
        before = ula.snapshot_state([("s", self.root)])
        os.chmod(self.root + "/f", 0o644)
        self.assertNotEqual(ula.snapshot_state([("s", self.root)]), before)
        os.chmod(self.root + "/f", 0o600)
        open(self.root + "/f", "w").write("bb")
        self.assertNotEqual(ula.snapshot_state([("s", self.root)]), before)

if __name__ == "__main__":
    unittest.main()
