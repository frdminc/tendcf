"""Hermetic tests for `deploy/darwin/user_launchagent.py` (U2a pre-first-write inspector, U2b runner).

Pure stdlib, no `launchctl`, no macOS: the account home is patched to a scratch directory, `launchctl` is mocked, and
the validator is a synthetic stub (plus one smoke test against the real `tools/tendcf_validate.py` CLI shape).
All fixtures are synthetic. Run: `python3 -I -m unittest discover -s tests/darwin -v`.
"""

from __future__ import annotations

import contextlib
import dataclasses
import errno
import hashlib
import importlib.util
import io
import json
import os
import plistlib
import pwd
import shutil
import stat
import subprocess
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
        lfd = os.open(lp, os.O_CREAT | os.O_WRONLY | os.O_APPEND, 0o600)
        os.fchmod(lfd, cfg.get("lock_mode", 0o600))
        if cfg.get("lock_bytes"):
            os.write(lfd, cfg["lock_bytes"].encode())
        os.close(lfd)
    if cmd == "preview" and cfg.get("delete_lock"):
        os.unlink(os.path.join(sys.argv[sys.argv.index("--state-dir") + 1], "lock"))
    if cmd == "preview" and cfg.get("replace_lock"):
        lp = os.path.join(sys.argv[sys.argv.index("--state-dir") + 1], "lock")
        os.close(os.open(lp + ".new", os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600))
        os.replace(lp + ".new", lp)  # a different inode (the old one is still linked while the new one is created)
    if cmd == "preview" and cfg.get("chmod_state") is not None:
        os.chmod(sys.argv[sys.argv.index("--state-dir") + 1], cfg["chmod_state"])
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
    raw = cfg.get(cmd.replace("-", "_") + "_raw")
    if raw is not None:
        print(raw)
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
PILOT_ALLOWLIST = {
    "allowed_dest_prefixes": [".claude/skills/steps", ".config/ade-capsule"],
    "allowed_domains": ["ade-user"],
    "allowed_kinds": ["artifact-tree", "file", "link-writer", "symlink"],
    "host_id": "host-synthetic",
    "owner_user": pwd.getpwuid(os.geteuid()).pw_name,
}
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
    "pilot_allowlist": PILOT_ALLOWLIST,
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


def _has_group_or_world_writable_ancestor(path: str) -> bool:
    """Independent os.lstat check for unsafe writable ancestors (sticky 0o1000 allowed only above immediate parent)."""
    cur = os.path.dirname(path)
    is_immediate = True
    while True:
        mode = stat.S_IMODE(os.lstat(cur).st_mode)
        if (mode & 0o022) and (is_immediate or not (mode & stat.S_ISVTX)):
            return True
        parent = os.path.dirname(cur)
        if parent == cur:
            return False
        cur = parent
        is_immediate = False


class Fixture:
    """A synthetic account home, state dir, stub validator bundle and a fake interpreter, all under one private root."""

    def __init__(self, tc: unittest.TestCase, parent: "str | None" = None, *, use_real_python_only: bool = False) -> None:
        self._tc = tc
        self.base = os.path.realpath(tempfile.mkdtemp(prefix="ula-test-", dir=parent))
        tc.addCleanup(shutil.rmtree, self.base, True)
        os.chmod(self.base, 0o700)
        self.home = self.mk("home")
        self.state = self.mk("home/state")
        self.vdir = self.mk("validator")
        self.bindir = self.mk("bin")
        self.pending = self.mk("home/pending-release")
        self.log = self.base + "/stub.log"
        self.record_dir = self.home + "/.local/state/tendcf-launchagent/records"
        self.validator = self.vdir + "/tendcf_validate.py"
        self.stub_text = self.make_stub()
        self.write(self.validator, self.stub_text, 0o600)
        for name in SIBLINGS:
            self.write(self.vdir + "/" + name, module_text(name), 0o600)
        self.config(apply_user_stdout={"status": "applied", "generation": "gen-1"})
        self.refreeze()
        real_py = os.path.realpath(sys.executable)
        self.python = real_py
        py_patch: "mock._patch | None" = None
        if not use_real_python_only:
            # On macOS developer hosts whose interpreter lives under a group-writable
            # directory (e.g. Homebrew `/opt/homebrew/Cellar` 0775 or Xcode `/Applications`
            # 0775), production `user_launchagent.py` rightly refuses `sys.executable` as
            # `python_unsafe`. Keep production policy untouched and fall back in hermetic
            # tests to a private 0700 exec wrapper under `self.bindir` so the full Darwin
            # suite (including real `libSystem` ACL checks) runs natively on macOS.
            try:
                fd, _st = ula._open_chain(real_py, leaf_flags=ula._FILE_FLAGS, what="interpreter")
            except ula.LaunchAgentError as exc:
                if not (sys.platform == "darwin" and exc.code == "path_unsafe" and _has_group_or_world_writable_ancestor(real_py)):
                    raise
                import shlex

                self.python = self.bindir + "/python3"
                self.write(self.python, "#!/bin/sh\nexec %s \"$@\"\n" % shlex.quote(real_py), 0o700)
                py_patch = mock.patch.object(ula, "_resolved_running_python", return_value=self.python)
            else:
                os.close(fd)
        self.write_device_config()
        # The host's real `/etc` locator must never leak into a test: point it at a (initially absent) private file.
        self.locator_dir = self.mk("etc-tendcf")
        self.locator = self.locator_dir + "/rollback-anchor.path"
        self.patches = [
            mock.patch.object(ula, "_account_home", return_value=self.home),
            mock.patch.object(ula, "boot_epoch", return_value=1700000000),
            mock.patch.object(ula, "SYSTEM_ANCHOR_LOCATOR", self.locator),
        ]
        if py_patch is not None:
            self.patches.append(py_patch)
        for p in self.patches:
            p.start()
            tc.addCleanup(p.stop)
        # N1 pins `disallow_simulated_anchor`, so every ready job needs an effective independent anchor: this fixture's default
        # rides on `--rollback-anchor` (a later `--rollback-anchor` in a test's extra arguments wins), on its own "volume".
        self.anchor_dir = self.mk("anchor-vol")
        self.anchor = self.anchor_dir + "/rollback-anchor.json"
        self.cli_anchor = True  # a test that needs the anchor to come ONLY from a pin or the locator turns this off
        self.independent_volume(self.anchor_dir)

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
            *(["--rollback-anchor", self.anchor] if self.cli_anchor else []),
            *extra,
        ]  # fmt: skip

    def independent_volume(self, *dirs: str) -> "mock._patch":
        """Make these directories report another `st_dev` to the wrapper (the real comparison still runs)."""
        keys = {(os.stat(d).st_dev, os.stat(d).st_ino) for d in dirs}
        real = ula._device_id

        def fake(st: os.stat_result) -> int:
            return real(st) + 4096 if (st.st_dev, st.st_ino) in keys else real(st)

        patcher = mock.patch.object(ula, "_device_id", side_effect=fake)
        patcher.start()
        self.patches.append(patcher)
        self._tc.addCleanup(patcher.stop)
        return patcher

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
            ["EnvironmentVariables", "Label", "LimitLoadToSessionType", "ProgramArguments", "RunAtLoad", "StandardErrorPath", "StandardOutPath", "StartInterval", "Umask"],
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
        if self.fx.python == os.path.realpath(sys.executable):
            self.assertEqual((proc.returncode, proc.stderr), (0, ""))
            self.assertEqual(json.loads(proc.stdout)["validator_sha256"], self.fx.pins()["validator"])
        else:
            # Host `sys.executable` lives under an independently confirmed group/world-writable
            # Darwin dev dir (e.g. Homebrew Cellar 0775): the wrapper still boots cleanly under
            # `-I -S` and emits its structured fail-closed JSON identifying the interpreter.
            self.assertEqual(proc.returncode, 1, proc.stdout)
            err_doc = json.loads(proc.stderr)
            self.assertEqual(err_doc["code"], "path_unsafe")
            self.assertIn("python interpreter", err_doc.get("error", ""))
        proc = subprocess.run(cmd[:4] + ["run-once", "--help"], capture_output=True, text=True, env={}, timeout=60)
        self.assertEqual(proc.returncode, 0)

    def test_fixture_does_not_mask_false_open_chain_rejection_on_safe_interpreter(self) -> None:
        """A false _open_chain refusal on a safe interpreter (or non-path_unsafe refusal) must fail setup."""
        orig_open = ula._open_chain

        def make_injector(err_code: str) -> "tuple[list[str], object]":
            seen: list[str] = []

            def fake_open(path: str, *args: object, **kwargs: object) -> object:
                if kwargs.get("what") == "interpreter":
                    seen.append(path)
                    raise ula.LaunchAgentError(err_code, "injected %s" % err_code)
                return orig_open(path, *args, **kwargs)

            return seen, fake_open

        # 1. Non-Darwin platform must never fall back even if writable predicate is forced true.
        seen, fake_open = make_injector("path_unsafe")
        with (
            mock.patch.object(ula, "_open_chain", side_effect=fake_open),
            mock.patch("sys.platform", "linux"),
            mock.patch.object(sys.modules[__name__], "_has_group_or_world_writable_ancestor", return_value=True),
            self.assertRaises(ula.LaunchAgentError) as cm_linux,
        ):
            Fixture(self)
        self.assertEqual((cm_linux.exception.code, len(seen)), ("path_unsafe", 1))

        # 2. Darwin with safe ancestors must never fall back on a false path_unsafe refusal.
        seen, fake_open = make_injector("path_unsafe")
        with (
            mock.patch.object(ula, "_open_chain", side_effect=fake_open),
            mock.patch.object(ula, "_acl_guard", return_value=None),
            mock.patch("sys.platform", "darwin"),
            mock.patch.object(sys.modules[__name__], "_has_group_or_world_writable_ancestor", return_value=False),
            self.assertRaises(ula.LaunchAgentError) as cm_safe_darwin,
        ):
            Fixture(self)
        self.assertEqual((cm_safe_darwin.exception.code, len(seen)), ("path_unsafe", 1))

        # 3. Darwin with writable ancestor must still re-raise non-path_unsafe refusals (e.g. acl_unsafe).
        seen, fake_open = make_injector("acl_unsafe")
        with (
            mock.patch.object(ula, "_open_chain", side_effect=fake_open),
            mock.patch.object(ula, "_acl_guard", return_value=None),
            mock.patch("sys.platform", "darwin"),
            mock.patch.object(sys.modules[__name__], "_has_group_or_world_writable_ancestor", return_value=True),
            self.assertRaises(ula.LaunchAgentError) as cm_other_code,
        ):
            Fixture(self)
        self.assertEqual((cm_other_code.exception.code, len(seen)), ("acl_unsafe", 1))

    def test_writable_ancestor_helper_matches_sticky_depth_policy(self) -> None:
        """Sticky 0o1777 is permitted strictly above the immediate parent, refused as immediate parent; non-sticky 0o0775 refused at any depth."""
        root = self.fx.mk("sticky-depth")
        sticky = root + "/sticky"
        os.mkdir(sticky)
        os.chmod(sticky, 0o1777)
        self.addCleanup(os.chmod, sticky, 0o700)
        # Immediate parent sticky writable -> unsafe (True).
        self.assertTrue(_has_group_or_world_writable_ancestor(sticky + "/python3"))
        # Sticky strictly above immediate 0o755 parent -> safe (False).
        sub = sticky + "/sub"
        os.mkdir(sub)
        os.chmod(sub, 0o755)
        self.assertFalse(_has_group_or_world_writable_ancestor(sub + "/python3"))
        # Non-sticky group-writable strictly above immediate 0o755 parent -> unsafe (True).
        grp_dir = root + "/group-writable"
        os.mkdir(grp_dir)
        os.chmod(grp_dir, 0o775)
        self.addCleanup(os.chmod, grp_dir, 0o700)
        grp_sub = grp_dir + "/sub"
        os.mkdir(grp_sub)
        os.chmod(grp_sub, 0o755)
        self.assertTrue(_has_group_or_world_writable_ancestor(grp_sub + "/python3"))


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
        self.assertEqual(calls[0]["argv"], ["apply-user", "--state-dir", self.fx.state, "--rollback-anchor", self.fx.anchor])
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
        self.assertEqual((rec["exit_code"], rec["status"], rec["refusal_code"], rec["actuated"]), (1, "refused", "no_active_generation", None))  # stdout unparsed: effects unknown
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
        self.assertEqual(preview["argv"], ["preview", "--state-dir", self.fx.state, "--release-dir", self.fx.pending, "--rollback-anchor", self.fx.anchor])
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
        self.assertIs(apply_rec["nonce_issued"], False)  # apply-user never issues a nonce
        self.assertIsNone(preview_rec["nonce_issued"])  # a refused preview proves nothing: unknown, never "False"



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
            ("schema_9_no_display", g(max_schema_version=9, require_complete_display=None, pilot_allowlist=None)),
            ("schema_9_with_pilot_allowlist", g(max_schema_version=9, require_complete_display=None)),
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
            ("created_year_zero", g(created_at="0000-01-01T00:00:00Z")),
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
        with mock.patch.object(sys, "platform", "linux"), mock.patch.object(ula, "_darwin_fd_acl_tags", side_effect=AssertionError("must not run off darwin")):
            ula._acl_guard(fd, "x")  # pinned to a non-darwin platform, so it also passes when the suite runs on a real macOS host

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
                    p = Path(__file__).resolve().with_name(filename)
                    return importlib.util.spec_from_file_location(mod, p)
                a = _load_sibling_tool("_a", "tuf_release.py")
                b = _load_sibling("_b", "projector.py")
                def own():
                    p = Path(__file__).resolve().with_name("v11_contract.py")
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
        self.assertTrue(call["script"].startswith(self.fx.record_dir + "/.stages/stage-"), call["script"])
        self.assertTrue(call["script"].endswith("/tendcf_validate.py"))
        self.assertEqual((call["isolated"], call["nobytecode"]), (1, 1))
        self.assertEqual((call["script_mode"], call["dir_mode"]), (0o400, 0o700))
        self.assertEqual(os.listdir(self.fx.record_dir + "/.stages"), [])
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
        os.mkdir(self.fx.record_dir + "/.stages", 0o700)
        stale = self.fx.record_dir + "/.stages/stage-" + "ab" * 8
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
        os.symlink(self.fx.python, link)
        argv = self.fx.job_argv("install")
        argv[argv.index("--python") + 1] = link
        self.assertEqual(run(argv)[0], 0)
        pa = plistlib.loads(open(self.fx.plist_path(), "rb").read())["ProgramArguments"]
        self.assertEqual(pa[0], self.fx.python)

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
        self.assertEqual(pa[:3], [self.fx.python, "-I", "-S"])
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
        os.unlink(rd + "/launchd.out.log")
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
        self.fx.independent_volume(anchor_dir)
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
        # (the disjointness subtree scan lists directories too and fails closed on its own; isolate the marker listing here)
        with mock.patch("os.listdir", side_effect=boom), mock.patch.object(ula, "_descendant_dir_ids", return_value=set()):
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
            with ula._account_lock(self.fx.home):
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
        # An unchanged pre-existing lock (any content) is fine; the SAME lock then growing bytes in preview is not.
        self.fx.write(self.fx.state + "/lock", "payload", 0o600)
        rec = self.go(preview_stdout=self.good)
        self.assertEqual((rec["_rc"], rec["state_unchanged_verified"]), (0, True))
        rec = self.go(preview_stdout=self.good, create_lock=True, lock_bytes="more")
        self.violation(rec)
        self.assertIs(rec["state_unchanged_verified"], False)
        os.unlink(self.fx.state + "/lock")
        rec = self.go(preview_stdout=self.good, create_lock=True, lock_mode=0o644)
        self.violation(rec)
        os.unlink(self.fx.state + "/lock")
        rec = self.go(preview_stdout=self.good, create_lock=True, lock_bytes="x")  # created non-empty
        self.violation(rec)

    def test_lock_deletion_and_inode_replacement_are_violations(self) -> None:
        self.fx.write(self.fx.state + "/lock", "", 0o600)
        self.violation(self.go(preview_stdout=self.good, delete_lock=True))
        self.assertFalse(os.path.exists(self.fx.state + "/lock"))
        self.fx.write(self.fx.state + "/lock", "", 0o600)
        rec = self.go(preview_stdout=self.good, replace_lock=True)
        self.violation(rec)
        self.assertIs(rec["state_unchanged_verified"], False)

    def test_state_root_mode_change_is_a_violation(self) -> None:
        try:
            rec = self.go(preview_stdout=self.good, chmod_state=0o755)
        finally:
            os.chmod(self.fx.state, 0o700)
        self.violation(rec)
        self.assertIs(rec["state_unchanged_verified"], False)

    def test_state_root_mode_change_is_a_violation_even_with_an_unchanged_entry_named_at_root(self) -> None:
        # An existing, unchanged file literally named `@root` must not stand in for (or hide a change to) the root metadata.
        self.fx.write(self.fx.state + "/@root", "x", 0o600)
        self.assertEqual(self.go(preview_stdout=self.good)["_rc"], 0)
        try:
            rec = self.go(preview_stdout=self.good, chmod_state=0o755)
        finally:
            os.chmod(self.fx.state, 0o700)
        self.violation(rec)
        self.assertIs(rec["state_unchanged_verified"], False)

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
        self.assertFalse(any(isinstance(k, str) and k.startswith("s:link/") for k in snap))
        os.unlink(self.root + "/link")
        os.symlink(self.root, self.root + "/link")
        self.assertNotEqual(ula.snapshot_state([("s", self.root)]), snap)

    def test_missing_extra_root_is_a_marker_and_missing_state_root_is_inconclusive(self) -> None:
        snap = ula.snapshot_state([("s", self.root), ("g", self.root + "/absent")])
        self.assertEqual(snap[(ula.ROOT_META_KEY, "g")], ("absent",))
        self.assertIsNone(ula.snapshot_state([("s", self.root + "/absent")]))

    def test_root_metadata_never_shares_a_key_with_an_entry_named_at_root(self) -> None:
        open(self.root + "/@root", "w").close()
        before = ula.snapshot_state([("s", self.root)])
        self.assertIn("s:@root", before)  # the entry
        self.assertIn((ula.ROOT_META_KEY, "s"), before)  # the root's own metadata, in a disjoint key space
        self.assertEqual(before["s:@root"][0], "f")
        self.assertEqual(before[(ula.ROOT_META_KEY, "s")][0], "root")
        os.chmod(self.root, 0o755)
        after = ula.snapshot_state([("s", self.root)])
        self.assertEqual(before["s:@root"], after["s:@root"])
        self.assertIs(ula.snapshots_compatible_for_preview(before, after), False)

    def test_content_and_metadata_changes_are_visible(self) -> None:
        open(self.root + "/f", "w").write("a")
        before = ula.snapshot_state([("s", self.root)])
        os.chmod(self.root + "/f", 0o644)
        self.assertNotEqual(ula.snapshot_state([("s", self.root)]), before)
        os.chmod(self.root + "/f", 0o600)
        open(self.root + "/f", "w").write("bb")
        self.assertNotEqual(ula.snapshot_state([("s", self.root)]), before)


# --------------------------------------------------------------------------------------------------------------------
# Round 3: umask and launchd logs, disjoint directories, staging namespace, snapshots, anchor, fsync, loader, JSON.
# --------------------------------------------------------------------------------------------------------------------


def argv_with(fx: Fixture, cmd: str, *, state: "str | None" = None, record: "str | None" = None, extra: tuple = ()) -> list:
    argv = fx.job_argv(cmd, *extra)
    if state is not None:
        argv[argv.index("--state-dir") + 1] = state
    if record is not None:
        argv += ["--record-dir", record]
    return argv


class UmaskAndLaunchdLogs(Base):
    def setUp(self) -> None:
        super().setUp()
        self.assertEqual(self.install()[0], 0)
        self.out_log = self.fx.record_dir + "/" + ula.LOG_OUT
        self.err_log = self.fx.record_dir + "/" + ula.LOG_ERR

    def codes(self) -> set:
        return {f["code"] for f in self.inspect()["findings"]}

    def test_plist_carries_umask_077_and_it_is_canonical(self) -> None:
        raw = open(self.fx.plist_path(), "rb").read()
        doc = plistlib.loads(raw)
        self.assertEqual(ula.PLIST_UMASK, 0o077)
        self.assertEqual(doc["Umask"], 63)
        self.assertIs(type(doc["Umask"]), int)
        for label, value in (("zero", 0), ("group_write_open", 0o022), ("bool", True), ("string", "63"), ("float", 63.0)):
            with self.subTest(umask=label):
                bad = dict(doc)
                bad["Umask"] = value
                self.fx.write_bytes(self.fx.plist_path(), plistlib.dumps(bad), 0o600)
                self.assertIn("plist_not_canonical", self.codes())
        bad = dict(doc)
        del bad["Umask"]
        self.fx.write_bytes(self.fx.plist_path(), plistlib.dumps(bad), 0o600)
        self.assertIn("plist_not_canonical", self.codes())
        self.fx.write_bytes(self.fx.plist_path(), raw, 0o600)
        self.assertTrue(self.inspect()["u2a_ready"])

    def test_params_from_plist_itself_refuses_a_wrong_umask(self) -> None:
        doc = plistlib.loads(open(self.fx.plist_path(), "rb").read())
        self.assertEqual(ula.params_from_plist(doc).label, ula.DEFAULT_LABEL)
        for value in (0, 0o022, 0o077 + 1, True, False, "63", 63.0, None):
            with self.subTest(umask=value):
                bad = dict(doc)
                bad["Umask"] = value
                with self.assertRaises(ula.LaunchAgentError) as cm:
                    ula.params_from_plist(bad)
                self.assertEqual(cm.exception.code, "plist_not_canonical")
        del doc["Umask"]
        with self.assertRaises(ula.LaunchAgentError) as cm:
            ula.params_from_plist(doc)
        self.assertEqual(cm.exception.code, "plist_not_canonical")

    def test_install_precreates_both_logs_private(self) -> None:
        for path in (self.out_log, self.err_log):
            st = os.stat(path)
            self.assertEqual((stat.S_IMODE(st.st_mode), st.st_size, st.st_nlink, stat.S_ISREG(st.st_mode)), (0o600, 0, 1, True))

    def test_precreation_is_independent_of_the_process_umask_and_never_rewrites_existing_files(self) -> None:
        fd = os.open(self.fx.record_dir, ula._DIR_FLAGS)
        self.addCleanup(os.close, fd)
        os.unlink(self.out_log)
        os.unlink(self.err_log)
        old = os.umask(0o277)
        try:
            ula._precreate_logs(fd)
        finally:
            os.umask(old)
        for path in (self.out_log, self.err_log):
            self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)
        os.chmod(self.out_log, 0o644)
        with open(self.out_log, "w") as fh:
            fh.write("kept")
        ula._precreate_logs(fd)
        self.assertEqual((stat.S_IMODE(os.stat(self.out_log).st_mode), open(self.out_log).read()), (0o644, "kept"))

    def test_first_launch_log_creation_under_umask_077_passes_and_a_permissive_one_does_not(self) -> None:
        for path in (self.out_log, self.err_log):
            os.unlink(path)
        for umask, ready in ((0o077, True), (0o022, False)):
            with self.subTest(umask=oct(umask)):
                old = os.umask(umask)
                try:
                    for path in (self.out_log, self.err_log):
                        os.close(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o666))  # what launchd does
                finally:
                    os.umask(old)
                self.assertIs(self.inspect()["u2a_ready"], ready)
                for path in (self.out_log, self.err_log):
                    os.unlink(path)

    def make_bad(self, path: str, case: str) -> None:
        for leftover in (path, path + ".link"):
            with contextlib.suppress(FileNotFoundError):
                os.unlink(leftover)
        if case == "fifo":
            os.mkfifo(path, 0o600)
        elif case == "symlink":
            os.symlink(self.fx.base + "/victim", path)
        elif case == "hardlink":
            self.fx.write(path, "", 0o600)
            os.link(path, path + ".link")
        else:
            self.fx.write(path, "", int(case.split("_")[1], 8))

    def test_unsafe_evidence_and_log_files_are_refused_by_inspect_and_the_runner_check(self) -> None:
        cases = ["mode_0400", "mode_0700", "mode_04600", "mode_0644", "mode_0660", "fifo", "symlink", "hardlink"]
        for name in ula.RECORD_DIR_FILES:
            path = self.fx.record_dir + "/" + name
            for case in cases:
                with self.subTest(file=name, case=case):
                    self.make_bad(path, case)
                    with self.assertRaises(ula.LaunchAgentError) as cm:
                        ula._check_record_dir(self.fx.record_dir)
                    self.assertEqual(cm.exception.code, "launchd_log_unsafe")
                    self.assertIn("record_dir_unsafe", self.codes())
            self.make_bad(path, "mode_0600")
            ula._check_record_dir(self.fx.record_dir)
            self.assertTrue(self.inspect()["u2a_ready"])

    def test_an_allow_ace_on_a_log_or_the_evidence_file_is_refused(self) -> None:
        for name in ula.RECORD_DIR_FILES:
            with self.subTest(file=name):
                target_ino = os.stat(self.fx.record_dir + "/" + name).st_ino

                def evil(fd: int, target_ino=target_ino):
                    return [ula._DARWIN_ACL_EXTENDED_ALLOW] if os.fstat(fd).st_ino == target_ino else None

                with mock.patch.object(sys, "platform", "darwin"), mock.patch.object(ula, "_darwin_fd_acl_tags", side_effect=evil):
                    with self.assertRaises(ula.LaunchAgentError) as cm:
                        ula._check_record_dir(self.fx.record_dir)
                    self.assertEqual(cm.exception.code, "acl_unsafe")
                    self.assertIn("record_dir_unsafe", self.codes())

    def run_once(self) -> tuple:
        self.fx.commit_generation()
        with mock.patch.dict(os.environ, {"XPC_SERVICE_NAME": "0"}):
            return run(self.fx.job_argv("run-once"))

    def test_runner_records_an_integrity_failure_for_a_bad_log_and_calls_nothing(self) -> None:
        os.chmod(self.err_log, 0o644)
        rc, _out, _err = self.run_once()
        rec = self.fx.records()[-1]
        self.assertEqual((rc, rec["event"], rec["halt_status"]), (1, "integrity_failure", "integrity"))
        self.assertIn("record_dir_unsafe", rec["finding_codes"])
        self.assertEqual(self.fx.stub_calls(), [])

    def test_runner_refuses_a_bad_evidence_file_before_any_child_runs(self) -> None:
        path = self.fx.record_dir + "/" + ula.RECORD_FILE
        before = open(path, "rb").read()
        os.chmod(path, 0o644)
        rc, _out, err = self.run_once()
        self.assertEqual(rc, 1)
        self.assertTrue(json.loads(err.strip().splitlines()[-1])["status"] == "refused")
        self.assertEqual(self.fx.stub_calls(), [])
        self.assertEqual(open(path, "rb").read(), before)


class DisjointDirectories(Base):
    def setUp(self) -> None:
        super().setUp()
        self.account = ula.account_state_dir(self.fx.home)

    def test_default_dirs_are_a_sibling_of_the_validators_state_dir(self) -> None:
        self.assertEqual(self.account, self.fx.home + "/.local/state/tendcf-launchagent")
        self.assertEqual(self.fx.record_dir, self.account + "/records")
        self.assertFalse(ula._paths_overlap(self.account, self.fx.home + "/.local/state/tendcf"))
        self.assertFalse(ula._paths_overlap(self.fx.record_dir, self.fx.home + "/.local/state/tendcf"))

    def policy(self, state: str, record: str) -> list:
        p = ula.JobParams("org.tendcf.user-converge", "/p", "/w", state, record, "/v", "a" * 64, "b" * 64)
        return [f["code"] for f in ula.check_path_policy(p, self.fx.home)]

    def test_overlap_matrix(self) -> None:
        h = self.fx.home
        cases = [
            (h + "/s", h + "/s", ["path_overlap"]),
            (h + "/s", h + "/s/r", ["path_overlap"]),
            (h + "/a/b", h + "/a", ["path_overlap"]),
            (h + "/s", h + "/s2", []),  # a string prefix is not a path prefix
            (h + "/s", self.account + "/records", []),
            (h + "/.local/state/tendcf", self.account + "/records", []),
            (self.account, h + "/rec", ["path_overlap"]),
            (self.account + "/x", h + "/rec", ["path_overlap"]),
            (h + "/.local/state", h + "/rec", ["path_overlap"]),
            ("/elsewhere/state", h + "/rec", ["path_outside_home"]),
            (h + "/s", "/elsewhere/rec", ["path_outside_home"]),
        ]
        for state, record, expected in cases:
            with self.subTest(state=state, record=record):
                self.assertEqual(self.policy(state, record), expected)

    def test_render_install_and_run_once_refuse_every_overlap_before_any_write(self) -> None:
        h = self.fx.home
        nested = self.fx.mk("home/a/b")
        cases = [
            ("record_is_state", {"record": self.fx.state}),
            ("record_in_state", {"record": self.fx.state + "/records"}),
            ("state_in_record", {"state": nested, "record": h + "/a"}),
            ("state_is_account_dir", {"state": self.account}),
            ("state_in_account_dir", {"state": self.account + "/s"}),
            ("state_contains_account_dir", {"state": h + "/.local/state"}),
        ]
        for name, kw in cases:
            for cmd in ("render", "install", "run-once"):
                with self.subTest(case=name, cmd=cmd):
                    before = self.fx.tree_snapshot()
                    with mock.patch.dict(os.environ, {"XPC_SERVICE_NAME": "0"}):
                        rc, _out, err = run(argv_with(self.fx, cmd, **kw))
                    self.assertEqual((rc, refusal_code(err)), (1, "path_overlap"))
                    self.assertEqual(self.fx.tree_snapshot(), before)
        self.assertEqual(self.fx.stub_calls(), [])

    def test_run_once_checks_the_home_before_it_creates_or_locks_anything(self) -> None:
        outside = self.fx.base + "/outside-record"
        before = self.fx.tree_snapshot()
        rc, _out, err = run(argv_with(self.fx, "run-once", record=outside))
        self.assertEqual((rc, refusal_code(err)), (1, "path_outside_home"))
        self.assertFalse(os.path.exists(outside))
        self.assertEqual(self.fx.tree_snapshot(), before)
        self.assertFalse(os.path.exists(self.fx.state + "/" + ula.RUN_LOCK))

    def test_inspect_flags_an_installed_job_whose_record_dir_is_the_state_dir(self) -> None:
        la = self.fx.home + "/Library/LaunchAgents"
        os.makedirs(la, mode=0o700)
        pins = self.fx.pins()
        p = ula.JobParams(ula.DEFAULT_LABEL, self.fx.python, os.path.realpath(ula.__file__), self.fx.state, self.fx.state, self.fx.validator, pins["validator"], pins["bundle"])
        self.fx.write_bytes(self.fx.plist_path(), ula.render_plist(p), 0o600)
        rc, out, _err = run(["inspect"])
        report = json.loads(out)
        self.assertEqual(rc, 1)
        self.assertIn("path_overlap", {f["code"] for f in report["findings"]})
        self.assertFalse(report["u2a_ready"])

    def test_a_canonical_validator_state_dir_is_never_touched(self) -> None:
        canon = self.fx.mk("home/.local/state/tendcf")
        os.chmod(canon, 0o755)
        self.fx.write(canon + "/device-config.json", "{}", 0o644)
        before = {k: v for k, v in self.fx.tree_snapshot().items() if k == canon or k.startswith(canon + "/")}
        self.assertEqual(self.install()[0], 0)
        self.inspect()
        self.assertEqual(run(["uninstall"])[0], 0)
        after = {k: v for k, v in self.fx.tree_snapshot().items() if k == canon or k.startswith(canon + "/")}
        self.assertEqual(after, before)
        self.assertEqual(stat.S_IMODE(os.stat(canon).st_mode), 0o755)
        self.assertEqual(os.listdir(canon), ["device-config.json"])


class StageNamespace(Base):
    def setUp(self) -> None:
        super().setUp()
        self.assertEqual(self.install()[0], 0)
        self.fx.commit_generation()
        self.stages = self.fx.record_dir + "/" + ula.STAGES_DIR
        self.stale = self.stages + "/stage-0123456789abcdef"

    def run_once(self) -> tuple:
        with mock.patch.dict(os.environ, {"XPC_SERVICE_NAME": "0"}):
            rc = run(self.fx.job_argv("run-once"))[0]
        return rc, self.fx.records()[-1]

    def mk_stale(self) -> None:
        os.makedirs(self.stale, mode=0o700, exist_ok=True)
        os.chmod(self.stages, 0o700)
        os.chmod(self.stale, 0o700)
        self.fx.write(self.stale + "/tendcf_validate.py", "pass", 0o400)

    def test_unrelated_stage_named_entries_in_the_record_dir_are_preserved(self) -> None:
        keep_dir = self.fx.record_dir + "/stage-deadbeefdeadbeef"
        os.mkdir(keep_dir, 0o700)
        self.fx.write(keep_dir + "/note.txt", "mine", 0o600)
        self.fx.write(self.fx.record_dir + "/stage-feedfeedfeedfeed", "mine", 0o600)
        rc, rec = self.run_once()
        self.assertEqual((rc, rec["event"]), (0, "apply_user"))
        self.assertEqual(open(keep_dir + "/note.txt").read(), "mine")
        self.assertEqual(open(self.fx.record_dir + "/stage-feedfeedfeedfeed").read(), "mine")

    def test_a_stale_stage_in_the_namespace_is_removed_and_the_namespace_is_left_empty(self) -> None:
        os.mkdir(self.stages, 0o700)
        self.mk_stale()
        rc, rec = self.run_once()
        self.assertEqual((rc, rec["event"]), (0, "apply_user"))
        self.assertEqual(os.listdir(self.stages), [])
        self.assertEqual(stat.S_IMODE(os.stat(self.stages).st_mode), 0o700)

    def test_a_stage_directory_that_is_not_private_is_unexpected(self) -> None:
        os.mkdir(self.stages, 0o700)
        self.mk_stale()
        os.chmod(self.stale, 0o755)
        rc, rec = self.run_once()
        self.assertEqual((rc, rec["event"], rec["finding_codes"]), (1, "integrity_failure", ["stage_unexpected_entry"]))
        self.assertTrue(os.path.exists(self.stale + "/tendcf_validate.py"))
        self.assertEqual(self.fx.stub_calls(), [])

    def test_unrelated_entries_of_the_namespace_are_preserved(self) -> None:
        os.mkdir(self.stages, 0o700)
        self.mk_stale()
        self.fx.write(self.stages + "/keep.txt", "mine", 0o600)
        os.mkdir(self.stages + "/not-a-stage", 0o700)
        rc, _rec = self.run_once()
        self.assertEqual(rc, 0)
        self.assertEqual(sorted(os.listdir(self.stages)), ["keep.txt", "not-a-stage"])

    def test_a_stage_with_unexpected_content_aborts_before_anything_is_deleted(self) -> None:
        victim = self.fx.base + "/victim.txt"
        self.fx.write(victim, "keep", 0o600)
        mutations = {
            "subdir": lambda: os.mkdir(self.stale + "/sub", 0o700),
            "symlink": lambda: os.symlink(victim, self.stale + "/link.py"),
            "odd_name": lambda: self.fx.write(self.stale + "/Odd-Name.txt", "x", 0o600),
            "hardlink": lambda: os.link(victim, self.stale + "/hard.py"),
        }
        for name, mutate in mutations.items():
            with self.subTest(case=name):
                shutil.rmtree(self.stages, ignore_errors=True)
                os.mkdir(self.stages, 0o700)
                self.mk_stale()
                mutate()
                other = self.stages + "/stage-fedcba9876543210"
                os.mkdir(other, 0o700)
                self.fx.write(other + "/tendcf_validate.py", "pass", 0o400)
                self.fx.config(apply_user_stdout={"status": "applied", "generation": "g"})
                rc, rec = self.run_once()
                self.assertEqual((rc, rec["event"], rec["halt_status"]), (1, "integrity_failure", "integrity"))
                self.assertEqual(rec["finding_codes"], ["stage_unexpected_entry"])
                self.assertTrue(os.path.exists(other + "/tendcf_validate.py"), "no stage may be removed when any stage is unexpected")
                self.assertTrue(os.path.lexists(self.stale + "/tendcf_validate.py"))
                self.assertEqual(open(victim).read(), "keep")
                self.assertEqual(self.fx.stub_calls(), [])

    def test_an_unsafe_namespace_directory_is_refused(self) -> None:
        os.mkdir(self.stages, 0o755)
        os.chmod(self.stages, 0o755)
        rc, rec = self.run_once()
        self.assertEqual((rc, rec["event"], rec["finding_codes"]), (1, "integrity_failure", ["stage_unsafe"]))
        self.assertEqual(self.fx.stub_calls(), [])

    def test_cleanup_does_not_run_when_the_path_checks_fail(self) -> None:
        os.mkdir(self.stages, 0o700)
        self.mk_stale()
        os.chmod(self.fx.record_dir + "/" + ula.LOG_OUT, 0o644)
        rc, rec = self.run_once()
        self.assertEqual((rc, rec["event"]), (1, "integrity_failure"))
        self.assertIn("record_dir_unsafe", rec["finding_codes"])
        self.assertTrue(os.path.exists(self.stale + "/tendcf_validate.py"))


class SnapshotCompatibility(unittest.TestCase):
    def setUp(self) -> None:
        outer = os.path.realpath(tempfile.mkdtemp(prefix="ula-snapc-"))
        self.addCleanup(shutil.rmtree, outer, True)
        os.chmod(outer, 0o700)
        self.root = outer + "/state"
        os.mkdir(self.root, 0o700)
        open(self.root + "/keep", "w").close()

    def snap(self) -> dict:
        snap = ula.snapshot_state([(ula.STATE_ROOT_LABEL, self.root)])
        self.assertIsNotNone(snap)
        return snap

    def make_lock(self, text: str = "", mode: int = 0o600) -> None:
        with open(self.root + "/lock", "w") as fh:
            fh.write(text)
        os.chmod(self.root + "/lock", mode)

    def test_unchanged_trees_are_compatible_with_or_without_a_lock(self) -> None:
        before = self.snap()
        self.assertEqual(before[ula.STATE_ROOT_LABEL + ":lock"], ula.LOCK_ABSENT)
        self.assertIs(ula.snapshots_compatible_for_preview(before, self.snap()), True)
        self.make_lock("held")
        before = self.snap()
        self.assertIs(ula.snapshots_compatible_for_preview(before, self.snap()), True)

    def test_only_absent_to_valid_empty_lock_is_allowed(self) -> None:
        before = self.snap()
        self.make_lock()
        self.assertIs(ula.snapshots_compatible_for_preview(before, self.snap()), True)
        for text, mode in (("x", 0o600), ("", 0o644), ("", 0o700), ("", 0o400), ("", 0o4600)):
            with self.subTest(text=text, mode=oct(mode)):
                os.unlink(self.root + "/lock")
                self.make_lock(text, mode)
                self.assertIs(ula.snapshots_compatible_for_preview(before, self.snap()), False)

    def test_a_lock_that_was_present_may_not_disappear_be_replaced_or_change(self) -> None:
        self.make_lock()
        before = self.snap()
        os.unlink(self.root + "/lock")
        self.assertIs(ula.snapshots_compatible_for_preview(before, self.snap()), False)
        self.make_lock()
        # a replacement created while the original is still linked has a different inode (never a recycled one)
        open(self.root + "/lock.new", "w").close()
        os.chmod(self.root + "/lock.new", 0o600)
        self.make_lock()
        before = self.snap()
        os.replace(self.root + "/lock.new", self.root + "/lock")
        after = self.snap()
        after.pop(ula.STATE_ROOT_LABEL + ":lock.new", None)
        before.pop(ula.STATE_ROOT_LABEL + ":lock.new", None)
        self.assertIs(ula.snapshots_compatible_for_preview(before, after), False)
        os.unlink(self.root + "/lock")
        self.make_lock()
        before = self.snap()
        with open(self.root + "/lock", "a") as fh:
            fh.write("more")
        self.assertIs(ula.snapshots_compatible_for_preview(before, self.snap()), False)
        os.truncate(self.root + "/lock", 0)
        self.assertIs(ula.snapshots_compatible_for_preview(before, self.snap()), True)
        os.chmod(self.root + "/lock", 0o644)
        self.assertIs(ula.snapshots_compatible_for_preview(before, self.snap()), False)

    def test_root_metadata_and_key_set_changes_are_changes_and_inconclusive_inputs_stay_inconclusive(self) -> None:
        before = self.snap()
        os.chmod(self.root, 0o755)
        try:
            self.assertIs(ula.snapshots_compatible_for_preview(before, self.snap()), False)
        finally:
            os.chmod(self.root, 0o700)
        open(self.root + "/new", "w").close()
        self.assertIs(ula.snapshots_compatible_for_preview(before, self.snap()), False)
        os.unlink(self.root + "/new")
        os.unlink(self.root + "/keep")
        self.assertIs(ula.snapshots_compatible_for_preview(before, self.snap()), False)
        self.assertIsNone(ula.snapshots_compatible_for_preview(None, before))
        self.assertIsNone(ula.snapshots_compatible_for_preview(before, None))
        self.assertIsNone(ula.snapshots_compatible_for_preview(None, None))

    def test_the_allowed_transition_applies_only_to_the_state_roots_lock(self) -> None:
        before = {"other:lock": ula.LOCK_ABSENT}
        valid_empty = ("lock", 1, 2, stat.S_IFREG | 0o600, os.geteuid(), 0, 1, 0)
        self.assertIs(ula.snapshots_compatible_for_preview(before, {"other:lock": valid_empty}), False)
        before = {ula.STATE_ROOT_LABEL + ":lock": ula.LOCK_ABSENT}
        self.assertIs(ula.snapshots_compatible_for_preview(before, {ula.STATE_ROOT_LABEL + ":lock": valid_empty}), True)
        for mutated in (
            valid_empty[:4] + (os.geteuid() + 1,) + valid_empty[5:],
            valid_empty[:6] + (2, 0),
            valid_empty[:3] + (stat.S_IFLNK | 0o600,) + valid_empty[4:],
        ):
            self.assertIs(ula.snapshots_compatible_for_preview(before, {ula.STATE_ROOT_LABEL + ":lock": mutated}), False)


class RollbackAnchorRules(Base):
    def setUp(self) -> None:
        super().setUp()
        self.anchor_dir = self.fx.mk("anchors")
        self.anchor = self.anchor_dir + "/anchor.json"

    def code(self, cli, pinned) -> str:
        with self.assertRaises(ula.LaunchAgentError) as cm:
            ula._check_rollback_anchor(cli, pinned, self.fx.state)
        return cm.exception.code

    def test_same_filesystem_as_the_state_dir_is_refused(self) -> None:
        self.assertEqual(self.code(self.anchor, None), "rollback_anchor_same_domain")
        rc, _out, err = self.install("--rollback-anchor", self.anchor)
        self.assertEqual((rc, refusal_code(err)), (1, "rollback_anchor_same_domain"))
        self.assertFalse(os.path.exists(self.fx.plist_path()))

    def test_independent_volume_passes_and_the_parent_must_be_private(self) -> None:
        self.fx.independent_volume(self.anchor_dir)
        ula._check_rollback_anchor(self.anchor, None, self.fx.state)
        for mode in (0o755, 0o710, 0o500, 0o2700):
            with self.subTest(mode=oct(mode)):
                os.chmod(self.anchor_dir, mode)
                self.assertEqual(self.code(self.anchor, None), "rollback_anchor_unsafe")
        os.chmod(self.anchor_dir, 0o700)
        ula._check_rollback_anchor(self.anchor, None, self.fx.state)

    def test_cli_and_pinned_paths_must_agree(self) -> None:
        self.fx.independent_volume(self.anchor_dir)
        other = self.anchor_dir + "/other.json"
        self.assertEqual(self.code(self.anchor, other), "rollback_anchor_conflict")
        ula._check_rollback_anchor(self.anchor, self.anchor, self.fx.state)
        self.fx.write_device_config(rollback_anchor_path=other)
        rc, _out, err = self.install("--rollback-anchor", self.anchor)
        self.assertEqual(rc, 1)
        self.assertIn("rollback_anchor_conflict", err)
        self.assertFalse(os.path.exists(self.fx.plist_path()))
        self.fx.write_device_config(rollback_anchor_path=self.anchor)
        self.assertEqual(self.install("--rollback-anchor", self.anchor)[0], 0)

    def test_a_pin_without_the_cli_flag_is_still_the_effective_anchor(self) -> None:
        self.fx.cli_anchor = False
        self.fx.write_device_config(rollback_anchor_path=self.anchor)
        rc, _out, err = self.install()
        self.assertEqual((rc, refusal_code(err)), (1, "rollback_anchor_same_domain"))
        patcher = self.fx.independent_volume(self.anchor_dir)
        self.assertEqual(self.install()[0], 0)
        self.assertTrue(self.inspect()["u2a_ready"])
        patcher.stop()
        self.assertIn("rollback_anchor_same_domain", {f["code"] for f in self.inspect()["findings"]})

    def test_the_runner_refuses_a_same_domain_anchor_before_any_child(self) -> None:
        patcher = self.fx.independent_volume(self.anchor_dir)
        self.assertEqual(self.install("--rollback-anchor", self.anchor)[0], 0)
        patcher.stop()
        self.fx.commit_generation()
        with mock.patch.dict(os.environ, {"XPC_SERVICE_NAME": "0"}):
            rc = run(self.fx.job_argv("run-once", "--rollback-anchor", self.anchor))[0]
        rec = self.fx.records()[-1]
        self.assertEqual((rc, rec["event"]), (1, "integrity_failure"))
        self.assertIn("rollback_anchor_same_domain", rec["finding_codes"])
        self.assertEqual(self.fx.stub_calls(), [])

    def test_an_anchor_inside_the_state_dir_or_in_the_root_is_refused(self) -> None:
        self.assertEqual(self.code(self.fx.state + "/anchor.json", None), "rollback_anchor_unsafe")
        self.assertEqual(self.code("/anchor.json", None), "rollback_anchor_unsafe")


class PublicationFsyncFailure(Base):
    def faulty(self, *, always: bool):
        real = ula._fsync
        la = self.fx.home + "/Library/LaunchAgents"
        state = {"failed": False}

        def fsync(fd: int) -> None:
            if os.fstat(fd).st_ino == os.stat(la).st_ino and (always or not state["failed"]):
                state["failed"] = True
                raise OSError(5, "synthetic EIO")
            real(fd)

        return mock.patch.object(ula, "_fsync", side_effect=fsync)

    def test_first_install_leaves_no_plist_and_no_installed_record(self) -> None:
        with self.faulty(always=False):
            rc, _out, err = self.install()
        self.assertEqual((rc, refusal_code(err)), (1, "os_error"))
        self.assertFalse(os.path.exists(self.fx.plist_path()))
        self.assertEqual(os.listdir(os.path.dirname(self.fx.plist_path())), [])
        self.assertEqual([r for r in self.fx.records() if r["event"] == "installed"], [])

    def test_replace_restores_the_prior_bytes(self) -> None:
        self.assertEqual(self.install()[0], 0)
        prior = open(self.fx.plist_path(), "rb").read()
        records = len(self.fx.records())
        with self.faulty(always=False):
            rc, _out, err = self.install("--replace", "--interval", "300")
        self.assertEqual((rc, refusal_code(err)), (1, "os_error"))
        self.assertEqual(open(self.fx.plist_path(), "rb").read(), prior)
        self.assertEqual(len(self.fx.records()), records)
        self.assertTrue(self.inspect()["u2a_ready"])

    def test_a_persistent_failure_reports_rollback_failed(self) -> None:
        with self.faulty(always=True):
            rc, _out, err = self.install()
        self.assertEqual((rc, refusal_code(err)), (1, "rollback_failed"))
        self.assertEqual([r for r in self.fx.records() if r["event"] == "installed"], [])


class UninstallSerialization(Base):
    def test_uninstall_waits_on_the_account_lock_even_with_nothing_installed(self) -> None:
        with mock.patch.object(ula, "LOCK_TIMEOUT_SECONDS", 0.2):
            with ula._account_lock(self.fx.home):
                rc, out, err = run(["uninstall"])
        self.assertEqual((rc, out, refusal_code(err)), (1, "", "lock_timeout"))

    def test_uninstall_of_a_never_installed_job_creates_the_private_account_dir_and_reports_absent(self) -> None:
        account = ula.account_state_dir(self.fx.home)
        self.assertFalse(os.path.exists(account))
        rc, out, _err = run(["uninstall"])
        self.assertEqual((rc, json.loads(out)["status"]), (0, "absent"))
        self.assertEqual(stat.S_IMODE(os.stat(account).st_mode), 0o700)
        self.assertFalse(os.path.exists(self.fx.home + "/.local/state/tendcf"))


class LoaderScanStrictness(unittest.TestCase):
    GOOD = textwrap.dedent(
        """
        def _load_sibling_tool(module_name, filename):
            tool_path = Path(__file__).resolve().with_name(filename)
            return importlib.util.spec_from_file_location(module_name, tool_path)
        a = _load_sibling_tool("_a", "tuf_release.py")
        """
    )

    def refused(self, src: str) -> None:
        with self.assertRaises(ula.LaunchAgentError) as cm:
            ula.scan_loader_edges(textwrap.dedent(src).encode(), "m.py")
        self.assertEqual(cm.exception.code, "validator_siblings_unresolved")

    def test_the_canonical_helper_form_is_accepted(self) -> None:
        self.assertEqual(ula.scan_loader_edges(self.GOOD.encode(), "m.py"), frozenset({"tuf_release.py"}))

    def test_aliased_and_from_imports_of_the_loader_modules_are_refused(self) -> None:
        for head in (
            "import importlib.util as iu\n",
            "import importlib as il\n",
            "from importlib.util import spec_from_file_location as sfl\n",
            "from importlib.util import spec_from_file_location\n",
            "from importlib import util\n",
            "from importlib import import_module\n",
        ):
            with self.subTest(head=head):
                self.refused(head + self.GOOD)

    def test_importing_a_loader_name_from_any_module_is_refused(self) -> None:
        for head in ("from foo import spec_from_file_location\n", "from foo import _load_sibling_tool\n", "from foo import exec\n", "from . import spec_from_file_location\n"):
            with self.subTest(head=head):
                self.refused(head + self.GOOD)

    def test_aliased_or_attribute_called_helpers_are_refused(self) -> None:
        self.refused(self.GOOD + 'loader = _load_sibling_tool\nloader("_b", "projector.py")\n')
        self.refused(self.GOOD + 'obj._load_sibling_tool("_b", "projector.py")\n')
        self.refused(self.GOOD + "fns = [_load_sibling_tool]\n")
        self.refused(self.GOOD + "f = mod._load_sibling_tool\n")
        self.refused(self.GOOD + "f = importlib.util.spec_from_file_location\n")

    def test_spec_calls_whose_path_is_not_the_bound_literal_edge_are_refused(self) -> None:
        bodies = [
            # an unrelated with_name literal in the function, but the spec gets some other name
            'p = Path(__file__).resolve().with_name("v11_contract.py")\n    q = other()\n    return importlib.util.spec_from_file_location("c", q)',
            'p = Path(__file__).resolve().with_name("v11_contract.py")\n    return importlib.util.spec_from_file_location("c", other())',
            'return importlib.util.spec_from_file_location("c", Path(__file__).resolve().with_name("v11_contract.py"))',
            'p = Path(__file__).resolve().with_name("v11_contract.py")\n    return importlib.util.spec_from_file_location("c", location=p)',
            'p = Path(__file__).resolve().with_name("v11_contract.py")\n    return importlib.util.spec_from_file_location(name="c", location=p)',
            'p = Path(__file__).resolve().with_name("v11_contract.py")\n    return importlib.util.spec_from_file_location("c", p, loader=x)',
            'p = Path(__file__).resolve().with_name("v11_contract.py")\n    return getattr(importlib.util, "spec_from_file_location")("c", p)',
            'p = Path(__file__).resolve().with_name("v11_contract.py")\n    p = Path("/elsewhere/evil.py")\n    return importlib.util.spec_from_file_location("c", p)',
            'p = Path(__file__).resolve().with_name("v11_contract.py")\n    p += "x"\n    return importlib.util.spec_from_file_location("c", p)',
            'p = Path(__file__).resolve().with_name("v11_contract.py")\n    def inner():\n        return importlib.util.spec_from_file_location("c", p)\n    return inner()',
            'p = Path(__file__).resolve().with_name("v11_contract.py")\n    return (lambda: importlib.util.spec_from_file_location("c", p))()',
            'x = "spec_from_file_location"',
            'p = Path("/elsewhere/x.py").with_name("v11_contract.py")\n    return importlib.util.spec_from_file_location("c", p)',
            'p = Path(__file__).with_name("v11_contract.py")\n    return importlib.util.spec_from_file_location("c", p)',
            'p = Path(__file__).resolve().with_name("v11_contract.py")\n    return other.util.spec_from_file_location("c", p)',
            'p = Path(__file__).resolve().with_name("v11_contract.py")\n    return spec_from_file_location("c", p)',
        ]
        for body in bodies:
            with self.subTest(body=body):
                self.refused("def own():\n    " + body + "\n")

    def test_a_module_level_spec_call_and_a_helper_that_leaks_its_parameter_are_refused(self) -> None:
        self.refused('p = Path(__file__).resolve().with_name("v11_contract.py")\nimportlib.util.spec_from_file_location("c", p)\n')
        self.refused(
            """
            def _load_sibling_tool(module_name, filename):
                tool_path = Path(__file__).resolve().with_name(module_name)
                return importlib.util.spec_from_file_location(module_name, tool_path)
            a = _load_sibling_tool("_a", "tuf_release.py")
            """
        )


    def test_a_with_name_literal_outside_the_sibling_basename_grammar_is_refused_not_omitted(self) -> None:
        for lit in ("Bad-Name.py", "notes.txt", "../evil.py", "tuf_release.py\n", "a/b.py", "UPPER.py", ".py", ""):
            body = "p = Path(__file__).resolve().with_name(%r)\n    return importlib.util.spec_from_file_location('c', p)" % lit
            with self.subTest(literal=lit):
                self.refused("def own():\n    " + body + "\n")
        self.refused('x = Path(__file__).resolve().with_name("Evil.py")\n')  # not even bound to a spec call
        self.assertEqual(
            ula.scan_loader_edges(b'def own():\n    p = Path(__file__).resolve().with_name("v11_contract.py")\n    return importlib.util.spec_from_file_location("c", p)\n', "m.py"),
            frozenset({"v11_contract.py"}),
        )

    def test_a_loader_helper_must_never_rebind_its_filename_parameter(self) -> None:
        template = (
            "def {name}(module_name, filename):\n"
            "    {rebind}\n"
            "    tool_path = Path(__file__).resolve().with_name(filename)\n"
            "    return importlib.util.spec_from_file_location(module_name, tool_path)\n"
            "a = {name}('_a', 'tuf_release.py')\n"
        )
        rebinds = [
            'filename = "evil.py"',
            'filename += "x"',
            'filename: str = "x"',
            "for filename in ():\n        pass",
            "with open('f') as filename:\n        pass",
            "(filename := 'e.py')",
            "del filename",
            "import os as filename",
            "from os import path as filename",
            "def filename():\n        pass",
            "class filename:\n        pass",
            "try:\n        pass\n    except OSError as filename:\n        pass",
            "global filename",
            "[1 for filename in ()]",
            "filename, other = 'a', 'b'",
        ]
        if sys.version_info >= (3, 10):
            rebinds.append("match module_name:\n        case filename:\n            pass")
        for name in ("_load_sibling_tool", "_load_sibling"):
            ok = template.format(name=name, rebind="pass")
            self.assertEqual(ula.scan_loader_edges(ok.encode(), "m.py"), frozenset({"tuf_release.py"}))
            for rebind in rebinds:
                with self.subTest(helper=name, rebind=rebind):
                    self.refused(template.format(name=name, rebind=rebind))

    def test_a_nested_nonlocal_rebinding_of_a_helper_filename_parameter_is_refused(self) -> None:
        template = (
            "def {name}(module_name, filename):\n"
            "    {rebind}\n"
            "    tool_path = Path(__file__).resolve().with_name(filename)\n"
            "    return importlib.util.spec_from_file_location(module_name, tool_path)\n"
            "a = {name}('_a', 'tuf_release.py')\n"
        )
        rebinds = {
            "one_level": "def inner():\n        nonlocal filename\n        filename = 'evil.py'\n    inner()",
            "two_levels": "def a():\n        def b():\n            nonlocal filename\n            filename = 'evil.py'\n        b()\n    a()",
            "one_level_augassign": "def inner():\n        nonlocal filename\n        filename += 'x'\n    inner()",
            "walrus_in_default": "def inner(x=(filename := 'evil.py')):\n        pass",
            "walrus_in_kw_default": "def inner(*, x=(filename := 'evil.py')):\n        pass",
            "walrus_in_lambda_default": "f = lambda x=(filename := 'evil.py'): x",
            "walrus_in_annotation": "def inner(x: (filename := 'evil.py')):\n        pass",
            "walrus_in_return_annotation": "def inner() -> (filename := 'evil.py'):\n        pass",
        }
        if sys.version_info >= (3, 9):  # arbitrary decorator expressions
            rebinds["walrus_in_decorator"] = "@(print(filename := 'evil.py') or (lambda f: f))\n    def inner():\n        pass"
        for name in ("_load_sibling_tool", "_load_sibling"):
            for label, rebind in rebinds.items():
                with self.subTest(helper=name, rebind=label):
                    self.refused(template.format(name=name, rebind=rebind))
            harmless = "def inner():\n        other = 1\n        return other\n    inner()"  # a nested def with its own locals is fine
            self.assertEqual(ula.scan_loader_edges(template.format(name=name, rebind=harmless).encode(), "m.py"), frozenset({"tuf_release.py"}))

    def test_a_nested_nonlocal_rebinding_or_default_walrus_of_a_path_local_is_refused(self) -> None:
        template = (
            "def own():\n"
            "    p = Path(__file__).resolve().with_name('v11_contract.py')\n"
            "    {rebind}\n"
            "    return importlib.util.spec_from_file_location('c', p)\n"
        )
        rebinds = {
            "one_level": "def inner():\n        nonlocal p\n        p = Path('/elsewhere/evil.py')\n    inner()",
            "two_levels": "def a():\n        def b():\n            nonlocal p\n            p = Path('/elsewhere/evil.py')\n        b()\n    a()",
            "walrus_in_default": "def inner(x=(p := Path('/elsewhere/evil.py'))):\n        pass",
            "walrus_in_lambda_default": "f = lambda x=(p := Path('/elsewhere/evil.py')): x",
        }
        for label, rebind in rebinds.items():
            with self.subTest(rebind=label):
                self.refused(template.format(rebind=rebind))
        ok = template.format(rebind="def inner(x=1):\n        q = x\n        return q\n    inner()")
        self.assertEqual(ula.scan_loader_edges(ok.encode(), "m.py"), frozenset({"v11_contract.py"}))

    def test_a_path_local_rebound_through_an_exception_handler_or_import_is_refused(self) -> None:
        for extra in ("try:\n        pass\n    except OSError as p:\n        pass", "import os as p", "def p():\n        pass"):
            with self.subTest(extra=extra):
                self.refused(
                    'def own():\n    p = Path(__file__).resolve().with_name("v11_contract.py")\n    %s\n    return importlib.util.spec_from_file_location("c", p)\n' % extra
                )


class ChildJsonStrictness(Base):
    def setUp(self) -> None:
        super().setUp()
        self.assertEqual(self.install("--pending-release-dir", self.fx.pending)[0], 0)
        self.fx.commit_generation()

    def go(self, extra: tuple = (), **cfg: object) -> tuple:
        self.fx.config(**cfg)
        with mock.patch.dict(os.environ, {"XPC_SERVICE_NAME": "0"}):
            rc = run(self.fx.job_argv("run-once", *extra))[0]
        return rc, self.fx.records()[-1]

    def test_duplicate_keys_in_step_a_output_never_pass(self) -> None:
        for raw in (
            '{"status":"refused","status":"applied","generation":"g"}',
            '{"status":"applied","generation":"g1","generation":"g2"}',
            '{"status":"applied","generation":"g","status":"applied"}',
        ):
            with self.subTest(raw=raw):
                rc, rec = self.go(apply_user_raw=raw)
                self.assertEqual((rc, rec["event"], rec["halt_status"]), (1, "apply_user_contract_violation", "integrity"))
                self.assertIsNone(rec["actuated"])
                self.assertIsNone(rec["generation_id"])

    def test_duplicate_keys_in_step_b_output_never_pass(self) -> None:
        good = {"status": "previewed", "persisted": False, "preview_only": True, "nonce": None, "briefing_sha256": None}
        self.assertEqual(self.go(("--pending-release-dir", self.fx.pending), apply_user_stdout={"status": "applied", "generation": "g"}, preview_stdout=good)[0], 0)
        for raw in (
            '{"status":"previewed","status":"previewed","persisted":false,"preview_only":true,"nonce":null}',
            '{"status":"previewed","persisted":true,"persisted":false,"preview_only":true,"nonce":null}',
            '{"status":"previewed","persisted":false,"preview_only":true,"nonce":"abc","nonce":null}',
            '{"status":"already_applied","status":"previewed","persisted":false,"preview_only":true,"nonce":null}',
        ):
            with self.subTest(raw=raw):
                rc, rec = self.go(("--pending-release-dir", self.fx.pending), apply_user_stdout={"status": "applied", "generation": "g"}, preview_raw=raw)
                self.assertEqual((rc, rec["event"], rec["halt_status"]), (1, "preview_contract_violation", "integrity"))
                self.assertIsNone(rec["briefing_sha256"])

    def test_step_a_actuated_is_unknown_unless_the_output_was_parsed(self) -> None:
        rc, rec = self.go(apply_user_raw="not json")
        self.assertEqual((rc, rec["actuated"]), (1, None))
        with mock.patch.object(ula, "MAX_CHILD_OUTPUT_BYTES", 1000):
            rc, rec = self.go(apply_user_stdout={"status": "applied", "generation": "g"}, flood_bytes=50000)
        self.assertEqual((rc, rec["actuated"], rec["output_overflow"]), (1, None, True))
        rc, rec = self.go(("--child-timeout", "1"), apply_user_stdout={"status": "applied", "generation": "g"}, sleep=60)
        self.assertEqual((rc, rec["actuated"], rec["timed_out"]), (1, None, True))

    def test_step_a_actuated_is_false_for_parsed_non_actuating_outputs(self) -> None:
        rc, rec = self.go(apply_user_stdout={"status": "refused", "code": "x"}, apply_user_rc=1)
        self.assertEqual((rc, rec["actuated"], rec["status"]), (1, False, "refused"))
        rc, rec = self.go(apply_user_stdout={"status": "busy"}, apply_user_rc=1)
        self.assertEqual((rc, rec["actuated"], rec["status"]), (1, False, "busy"))
        rc, rec = self.go(apply_user_stdout={"status": "applied", "generation": "g"})
        self.assertEqual((rc, rec["actuated"]), (0, True))
        rc, rec = self.go(apply_user_stdout={"status": "incomplete", "generation": "g"}, apply_user_rc=1)
        self.assertEqual((rc, rec["actuated"], rec["status"]), (1, True, "incomplete"))

    def test_step_a_actuated_is_unknown_for_empty_or_unrecognized_parsed_statuses(self) -> None:
        # A parsed object whose status is not one the validator's apply-user is known to print is INCONCLUSIVE, never "no actuation".
        for rc_in in (0, 1):
            for doc in ({"status": "weird", "generation": "g"}, {}, {"generation": "g"}, {"status": "", "generation": "g"}, {"status": "Applied", "generation": "g"}):
                with self.subTest(doc=doc, rc=rc_in):
                    rc, rec = self.go(apply_user_stdout=doc, apply_user_rc=rc_in)
                    self.assertEqual(rc, 1)
                    self.assertIsNone(rec["actuated"])
                    if rc_in == 0:
                        self.assertEqual((rec["event"], rec["halt_status"]), ("apply_user_contract_violation", "integrity"))

    def test_step_b_exit_zero_with_unparseable_output_is_a_violation_not_a_plain_refusal(self) -> None:
        rc, rec = self.go(("--pending-release-dir", self.fx.pending), apply_user_stdout={"status": "applied", "generation": "g"}, preview_raw="not json")
        self.assertEqual((rc, rec["event"], rec["halt_status"]), (1, "preview_contract_violation", "integrity"))


class PolishAndPrimitives(Base):
    def test_a_label_with_a_trailing_newline_is_refused(self) -> None:
        self.assertEqual(ula.validate_label("org.tendcf.user-converge"), "org.tendcf.user-converge")
        for bad in ("org.tendcf.user-converge\n", "org.tendcf.user-converge\n\n", "\norg.tendcf.user-converge"):
            with self.subTest(label=bad):
                with self.assertRaises(ula.LaunchAgentError) as cm:
                    ula.validate_label(bad)
                self.assertEqual(cm.exception.code, "label_invalid")

    def test_malformed_expected_state_id_is_a_mismatch(self) -> None:
        self.assertEqual(self.install()[0], 0)
        real_id = "%d:%d" % (os.stat(self.fx.state).st_dev, os.stat(self.fx.state).st_ino)
        self.assertNotIn("expected_state_id_mismatch", {f["code"] for f in self.inspect("--expected-state-id", real_id)["findings"]})
        for bad in ("None:None", "abc", "", "1:1", real_id + " ", "+" + real_id, real_id + ":0"):
            with self.subTest(value=bad):
                self.assertIn("expected_state_id_mismatch", {f["code"] for f in self.inspect("--expected-state-id", bad)["findings"]})

    def test_expected_state_id_with_a_missing_state_dir_is_a_mismatch_not_a_crash(self) -> None:
        self.assertEqual(self.install()[0], 0)
        shutil.rmtree(self.fx.state)
        report = self.inspect("--expected-state-id", "1:1")
        self.assertIn("expected_state_id_mismatch", {f["code"] for f in report["findings"]})
        self.assertFalse(report["u2a_ready"])

    def test_the_lock_files_must_be_exactly_0600(self) -> None:
        fd = os.open(self.fx.base, ula._DIR_FLAGS)
        self.addCleanup(os.close, fd)
        for mode in (0o700, 0o4600, 0o400, 0o644, 0o660):
            with self.subTest(mode=oct(mode)):
                with contextlib.suppress(FileNotFoundError):
                    os.unlink(self.fx.base + "/t.lock")
                os.close(os.open(self.fx.base + "/t.lock", os.O_CREAT | os.O_WRONLY, 0o600))
                os.chmod(self.fx.base + "/t.lock", mode)
                with self.assertRaises(ula.LaunchAgentError) as cm:
                    ula._flock_file(fd, "t.lock", wait_seconds=None)
                # a read-only lock cannot even be opened for locking: refused either way
                self.assertIn(cm.exception.code, ("lock_unsafe", "lock_unwritable") if mode == 0o400 else ("lock_unsafe",))
        os.chmod(self.fx.base + "/t.lock", 0o600)
        lfd = ula._flock_file(fd, "t.lock", wait_seconds=None)
        self.assertIsNotNone(lfd)
        os.close(lfd)

    def stat_for(self, *, uid: int, gid: int, mode: int) -> os.stat_result:
        return os.stat_result((stat.S_IFREG | mode, 1, 1, 1, uid, gid, 0, 0, 0, 0))

    def test_user_can_execute_uses_posix_single_class_precedence(self) -> None:
        me, egid = os.geteuid(), os.getegid()
        stranger = me + 1
        foreign_gid = max([egid] + list(os.getgroups())) + 1000
        can = ula._user_can_execute
        self.assertTrue(can(self.stat_for(uid=me, gid=foreign_gid, mode=0o100)))
        self.assertFalse(can(self.stat_for(uid=me, gid=egid, mode=0o011)))  # owner class wins: owner has no x
        self.assertFalse(can(self.stat_for(uid=stranger, gid=egid, mode=0o701)))  # group class wins: group lacks x
        self.assertTrue(can(self.stat_for(uid=stranger, gid=egid, mode=0o010)))
        self.assertTrue(can(self.stat_for(uid=stranger, gid=foreign_gid, mode=0o701)))  # other class
        self.assertFalse(can(self.stat_for(uid=stranger, gid=foreign_gid, mode=0o710)))
        with mock.patch.object(os, "getgroups", return_value=[foreign_gid]):
            self.assertTrue(can(self.stat_for(uid=stranger, gid=foreign_gid, mode=0o010)))  # supplementary group
            self.assertFalse(can(self.stat_for(uid=stranger, gid=foreign_gid, mode=0o701)))
        with mock.patch.object(os, "getgroups", side_effect=OSError(1, "x")):
            self.assertFalse(can(self.stat_for(uid=stranger, gid=foreign_gid, mode=0o701)))
        with mock.patch.object(os, "getegid", side_effect=OSError(1, "x")):
            self.assertFalse(can(self.stat_for(uid=stranger, gid=foreign_gid, mode=0o701)))

    def test_calendar_invalid_and_year_zero_timestamps_are_refused_by_the_device_config_parser(self) -> None:
        good = canonical(DEVICE_CONFIG)
        ula.parse_device_config(good)
        text = good.decode()
        self.assertIn('"created_at":"', text)
        for bad_ts in ("0000-01-01T00:00:00Z", "2026-02-30T00:00:00Z", "2026-13-01T00:00:00Z"):
            with self.subTest(ts=bad_ts):
                doc = dict(DEVICE_CONFIG)
                doc["created_at"] = bad_ts
                with self.assertRaises(ula.LaunchAgentError):
                    ula.parse_device_config(canonical(doc))

    def test_child_wait_after_a_kill_is_bounded(self) -> None:
        waits = []

        class FakeProc:
            pid = 2**22 + 12345

            def __init__(self) -> None:
                r1, w1 = os.pipe()
                r2, w2 = os.pipe()
                os.close(w1)
                os.close(w2)
                self.stdout, self.stderr = os.fdopen(r1, "rb"), os.fdopen(r2, "rb")

            def wait(self, timeout=None):
                waits.append(timeout)
                raise ula.subprocess.TimeoutExpired("x", timeout or 0)

        with mock.patch.object(ula.subprocess, "Popen", return_value=FakeProc()), mock.patch.object(ula.os, "killpg") as kp:
            res = ula._run_child(["x"], {}, 5.0)
        self.assertIsNone(res["exit_code"])
        self.assertIs(res["timed_out"], True)
        self.assertTrue(waits)
        self.assertTrue(all(w is not None for w in waits), waits)
        kp.assert_called()


class FakeLibcAclProbe(unittest.TestCase):
    def fake_libc(self, *, entries: list, last_ok: "int | None"):
        import ctypes

        ENTRY_A = 0x2000
        state = {"i": 0}

        def get_fd(fd, kind):
            return 0x1000

        def get_entry(acl, entry_id, ref):
            if entry_id == ula._DARWIN_ACL_LAST_ENTRY:
                if last_ok is None:
                    ctypes.set_errno(22)
                    return -1
                ref._obj.value = last_ok
                return 0
            if entry_id == ula._DARWIN_ACL_FIRST_ENTRY:
                state["i"] = 0
            if state["i"] < len(entries):
                ref._obj.value = ENTRY_A + state["i"]
                state["i"] += 1
                return 0
            ctypes.set_errno(22)
            return -1

        def get_tag(entry, ref):
            ref._obj.value = entries[entry - ENTRY_A]
            return 0

        lib = type("Lib", (), {})()
        lib.acl_get_fd_np, lib.acl_get_entry, lib.acl_get_tag_type, lib.acl_free = get_fd, get_entry, get_tag, lambda acl: 0
        return lib

    def probe(self, **kw):
        import ctypes

        with mock.patch.object(ctypes, "CDLL", return_value=self.fake_libc(**kw)):
            return ula._darwin_fd_acl_tags(0)

    def test_an_empty_acl_is_empty_even_if_the_last_entry_probe_bogusly_succeeds(self) -> None:
        self.assertEqual(self.probe(entries=[], last_ok=0x2000 - 1), [])
        self.assertEqual(self.probe(entries=[], last_ok=None), [])

    def test_a_non_empty_acl_is_enumerated_and_proven_complete(self) -> None:
        self.assertEqual(self.probe(entries=[ula._DARWIN_ACL_EXTENDED_DENY], last_ok=0x2000), [ula._DARWIN_ACL_EXTENDED_DENY])
        self.assertEqual(self.probe(entries=[ula._DARWIN_ACL_EXTENDED_DENY, ula._DARWIN_ACL_EXTENDED_ALLOW], last_ok=0x2001), [ula._DARWIN_ACL_EXTENDED_DENY, ula._DARWIN_ACL_EXTENDED_ALLOW])
        for bad_last in (None, 0x2000):  # no last entry, or a last entry that is not the one enumerated
            with self.subTest(last=bad_last):
                with self.assertRaises(ula.LaunchAgentError) as cm:
                    self.probe(entries=[ula._DARWIN_ACL_EXTENDED_DENY, ula._DARWIN_ACL_EXTENDED_DENY], last_ok=bad_last)
                self.assertEqual(cm.exception.code, "acl_probe_failed")


class PlistProgramArgumentsRunVerbatim(unittest.TestCase):
    def test_the_rendered_job_runs_under_a_real_isolated_interpreter(self) -> None:
        import pwd
        import subprocess

        real_home = os.path.realpath(pwd.getpwuid(os.geteuid()).pw_dir)
        if not os.access(real_home, os.W_OK):
            self.skipTest("the account home is not writable")
        try:
            parent = tempfile.mkdtemp(dir=real_home, prefix=".tendcf-ula-test-")
        except OSError as exc:
            self.skipTest("cannot create a scratch dir under the account home: %s" % exc)
        self.addCleanup(shutil.rmtree, parent, True)
        os.chmod(parent, 0o700)
        fx = Fixture(self, parent=parent, use_real_python_only=True)
        # The ONLY environmental conditions that may skip this test are checked here, explicitly and before `install`: the
        # wrapper's no-follow ancestor policy for the scratch dir and for the interpreter path. Everything else is a failure.
        for what, path, leaf in (("scratch dir", fx.base, ula._DIR_FLAGS), ("interpreter", fx.python, ula._FILE_FLAGS)):
            try:
                fd, _st = ula._open_chain(path, leaf_flags=leaf, what=what)
            except ula.LaunchAgentError as exc:
                self.skipTest("environment: the %s does not satisfy the wrapper's ancestor policy (%s)" % (what, exc.code))
            os.close(fd)
        python_sha = hashlib.sha256(open(fx.python, "rb").read()).hexdigest()
        # The job runs in a real child process, where no `_device_id` seam applies: its rollback anchor must sit on a REAL second
        # volume (the validator-independent-domain rule is not fakeable here), so look for one explicitly and skip only without it.
        # (Its ancestors must pass the wrapper's no-follow policy too, so a world-writable `/dev/shm` does not qualify; a per-user
        # runtime directory such as `/run/user/<uid>` does.)
        second = "/run/user/%d" % os.geteuid()
        try:
            fd, second_st = ula._open_chain(second, leaf_flags=ula._DIR_FLAGS, what="second volume")
        except ula.LaunchAgentError:
            self.skipTest("environment: no user-writable second filesystem for the rollback anchor")
        os.close(fd)
        if second_st.st_dev == os.stat(fx.state).st_dev or not os.access(second, os.W_OK):
            self.skipTest("environment: no user-writable second filesystem for the rollback anchor")
        anchor_parent = tempfile.mkdtemp(dir=second, prefix="ula-anchor-")
        self.addCleanup(shutil.rmtree, anchor_parent, True)
        os.chmod(anchor_parent, 0o700)
        rc, _out, err = run(fx.job_argv("install", "--expected-python-sha256", python_sha, "--rollback-anchor", anchor_parent + "/anchor.json"))
        if rc != 0:
            self.fail("install failed although every known environmental prerequisite holds: %s" % err.strip()[-400:])
        doc = plistlib.loads(open(fx.plist_path(), "rb").read())
        args = doc["ProgramArguments"]
        self.assertEqual(args[:5], [fx.python, "-I", "-S", os.path.realpath(ula.__file__), "run-once"])
        self.assertIn("--expected-python-sha256", args)
        env = {"PATH": "/usr/bin:/bin"}
        proc = subprocess.run(args, capture_output=True, text=True, env=env, cwd="/", timeout=120)
        self.assertEqual((proc.returncode, proc.stderr), (0, ""), proc.stdout)
        self.assertEqual(fx.records()[-1]["event"], "no_committed_generation")
        fx.commit_generation()
        proc = subprocess.run(args, capture_output=True, text=True, env=env, cwd="/", timeout=120)
        self.assertEqual((proc.returncode, proc.stderr), (0, ""), proc.stdout)
        rec = fx.records()[-1]
        self.assertEqual((rec["event"], rec["status"], rec["actuated"]), ("apply_user", "applied", True))
        self.assertEqual(os.listdir(fx.record_dir + "/" + ula.STAGES_DIR), [])


# --------------------------------------------------------------------------------------------------------------------
# Round 4: filesystem-identity disjointness (incl. the plist destination), stage cleanup strictness, the system anchor
# locator, loader-binding grammar.
# --------------------------------------------------------------------------------------------------------------------


def case_insensitive_opener(aliases: "dict | None" = None):
    """A stand-in for `_open_dir_component` that models a case-insensitive volume (and, via `aliases`, a bind-mount style alias)."""
    real = ula._open_dir_component

    def opener(parent_fd: int, name: str) -> int:
        try:
            return real(parent_fd, name)
        except FileNotFoundError:
            for entry in os.listdir(parent_fd):
                if entry.casefold() == name.casefold():
                    return real(parent_fd, entry)
            if aliases and name in aliases:
                return real(parent_fd, aliases[name])
            raise

    return opener


class DisjointFilesystemIdentity(Base):
    def setUp(self) -> None:
        super().setUp()
        self.h = self.fx.home
        self.account = ula.account_state_dir(self.h)

    def policy(self, state: str, record: str, la: "str | None" = None) -> list:
        p = ula.JobParams("org.tendcf.user-converge", "/p", "/w", state, record, "/v", "a" * 64, "b" * 64)
        return [f["code"] for f in ula.check_path_policy(p, self.h, la)]

    def test_a_case_variant_of_an_existing_dir_overlaps_on_a_case_insensitive_volume(self) -> None:
        with mock.patch.object(ula, "_open_dir_component", side_effect=case_insensitive_opener()):
            self.assertEqual(self.policy(self.h + "/state", self.h + "/STATE/records"), ["path_overlap"])
            self.assertEqual(self.policy(self.h + "/STATE/x", self.h + "/state"), ["path_overlap"])
            self.assertEqual(self.policy(self.h + "/state", self.h + "/state2/records"), [])
        if not os.path.exists(self.h + "/STATE"):  # a case-sensitive host volume: the two spellings really are different dirs
            self.assertEqual(self.policy(self.h + "/state", self.h + "/STATE/records"), [])

    def test_an_alias_of_an_existing_directory_overlaps(self) -> None:
        with mock.patch.object(ula, "_open_dir_component", side_effect=case_insensitive_opener({"alias": "state"})):
            self.assertEqual(self.policy(self.h + "/state", self.h + "/alias/records"), ["path_overlap"])
            self.assertEqual(self.policy(self.h + "/state", self.h + "/elsewhere/records"), [])

    def test_not_yet_existing_suffixes_are_compared_case_folded_and_normalized(self) -> None:
        self.assertEqual(self.policy(self.h + "/New/Dir", self.h + "/new/dir/records"), ["path_overlap"])
        self.assertEqual(self.policy(self.h + "/new/dir", self.h + "/NEW/DIR"), ["path_overlap"])
        self.assertEqual(self.policy(self.h + "/caf\u00e9", self.h + "/cafe\u0301/r"), ["path_overlap"])
        self.assertEqual(self.policy(self.h + "/new/dir", self.h + "/new/dir2"), [])

    def test_a_symlinked_component_fails_closed(self) -> None:
        os.symlink(self.fx.state, self.h + "/ln")
        self.assertEqual(self.policy(self.fx.state, self.h + "/ln/records"), ["path_symlink"])
        # a plain string overlap is still reported as one even when a path of the pair cannot be walked
        self.assertIn("path_overlap", self.policy(self.h + "/ln", self.h + "/ln/records"))

    def test_every_command_refuses_a_case_variant_before_any_write(self) -> None:
        cases = {
            "existing_case_variant": {"record": self.h + "/STATE/records"},
            "missing_suffix_case_variant": {"state": self.h + "/New/Dir", "record": self.h + "/new/dir/records"},
        }
        for name, kw in cases.items():
            with self.subTest(case=name), mock.patch.object(ula, "_open_dir_component", side_effect=case_insensitive_opener()):
                before = self.fx.tree_snapshot()
                with mock.patch.dict(os.environ, {"XPC_SERVICE_NAME": "0"}):
                    rc, _out, err = run(argv_with(self.fx, "run-once", **kw))
                self.assertEqual((rc, refusal_code(err)), (1, "path_overlap"))
                self.assertEqual(self.fx.tree_snapshot(), before)
        self.assertEqual(self.fx.stub_calls(), [])


def depth_alias_opener(links: dict):
    """A stand-in for `_open_dir_component` where `(parent_dir, name)` resolves to `target_dir` at ANOTHER depth.

    Models a macOS firmlink (`/Users/..` versus `/System/Volumes/Data/Users/..`) or a bind mount: the alias entry does not
    exist on this volume, the opener hands back the target directory when the walk looks the name up under that parent.
    """
    real = ula._open_dir_component
    keyed = {}
    for (parent, name), target in links.items():
        st = os.stat(parent)
        keyed[(st.st_dev, st.st_ino, name)] = target

    def opener(parent_fd: int, name: str) -> int:
        st = os.fstat(parent_fd)
        target = keyed.get((st.st_dev, st.st_ino, name))
        if target is not None:
            return os.open(target, ula._DIR_FLAGS)
        return real(parent_fd, name)

    return opener


class DifferentDepthAliases(Base):
    def setUp(self) -> None:
        super().setUp()
        self.h = self.fx.home
        self.sub = self.fx.mk("home/sub")
        self.alias = self.sub + "/bind"  # does not exist on disk: the opener resolves it to the state dir
        self.child = self.fx.mk("home/state/sub")  # an existing CHILD of the state dir, and a grandchild
        self.grandchild = self.fx.mk("home/state/sub/deeper")
        self.outside = self.fx.mk("elsewhere")
        links = {
            (self.sub, "bind"): self.fx.state,
            (self.sub, "bindchild"): self.child,
            (self.sub, "binddeep"): self.grandchild,
            (self.sub, "bindout"): self.outside,
        }
        self.patch = mock.patch.object(ula, "_open_dir_component", side_effect=depth_alias_opener(links))
        self.patch.start()
        self.addCleanup(self.patch.stop)

    def policy(self, state: str, record: str, la: "str | None" = None) -> list:
        p = ula.JobParams("org.tendcf.user-converge", "/p", "/w", state, record, "/v", "a" * 64, "b" * 64)
        return [f["code"] for f in ula.check_path_policy(p, self.h, la)]

    def test_chain_comparison_is_by_identity_at_any_depth(self) -> None:
        R, SYS, VOL, DATA, USERS, H, S, T = (("id", 1, i) for i in range(1, 9))
        name = lambda n: ("name", n)  # noqa: E731
        users = [R, USERS, H, S]
        data = [R, SYS, VOL, DATA, USERS, H, S]
        for a, b, want in (
            (users, data, True),  # existing == existing, reached at different depths
            (data, users, True),
            (users, data + [name("records")], True),  # existing containing a missing suffix
            (data + [name("records")], users, True),  # reverse nesting
            (users + [name("x")], data + [name("x")], True),  # missing suffixes under the same aliased parent
            (users + [name("x")], data + [name("x"), name("y")], True),
            (users + [name("x")], data + [name("y")], False),  # disjoint siblings under an aliased parent
            ([R, USERS, H, S, T], data, True),  # nested below, existing, either way
            (users, [R, USERS, H, T], False),  # two different existing directories
            ([R, USERS, H, S], [R, USERS, H], True),  # plain prefix
            ([R, USERS, H], [R, USERS, H, S], True),  # ... in either order
            ([R, USERS, H], [R, SYS, VOL, DATA, USERS, H, S, name("records")], True),  # an existing ancestor of an aliased missing path
            ([R, SYS, VOL, DATA, USERS, H, S, name("records")], [R, USERS, H], True),
            ([R, USERS, H, name("a")], [R, USERS, H, name("a"), name("b")], True),
            ([R, USERS, H, name("a")], [R, USERS, H, name("b")], False),
        ):
            with self.subTest(a=a, b=b):
                self.assertIs(ula._chains_overlap(a, b), want)

    def test_policy_sees_an_alias_reached_at_a_different_depth(self) -> None:
        h = self.h
        self.assertEqual(self.policy(self.fx.state, self.alias), ["path_overlap"])  # existing == existing
        self.assertEqual(self.policy(self.fx.state, self.alias + "/records"), ["path_overlap"])  # alias contains a missing suffix
        self.assertEqual(self.policy(self.alias + "/st", self.fx.state), ["path_overlap"])  # reverse nesting
        self.assertEqual(self.policy(self.fx.state + "/x", self.alias + "/x"), ["path_overlap"])  # same missing suffix, same aliased parent
        self.assertEqual(self.policy(self.fx.state + "/x", self.alias + "/x/y"), ["path_overlap"])
        self.assertEqual(self.policy(self.fx.state + "/x", self.alias + "/y"), [])  # disjoint siblings under the aliased parent
        self.assertEqual(self.policy(h + "/elsewhere", self.alias + "/records"), [])

    def test_an_alias_of_an_existing_child_of_state_is_an_overlap_in_either_direction(self) -> None:
        # The alias walk never visits the state inode itself: only the descendant-identity test can see this.
        for alias in (self.sub + "/bindchild", self.sub + "/binddeep"):
            with self.subTest(alias=alias):
                self.assertEqual(self.policy(self.fx.state, alias + "/records"), ["path_overlap"])
                self.assertEqual(self.policy(self.fx.state, alias), ["path_overlap"])
                self.assertEqual(self.policy(alias + "/st", self.fx.state), ["path_overlap"])  # swapped roles
                self.assertEqual(self.policy(self.fx.state, self.fx.record_dir, la=alias), ["path_overlap"])  # a LaunchAgents dir inside state
        self.assertEqual(self.policy(self.fx.state, self.sub + "/bindout/records"), [])  # an alias of a directory OUTSIDE state is fine
        self.assertEqual(self.policy(self.fx.state, self.sub + "/bindout"), [])

    def test_a_record_dir_below_an_alias_of_a_child_of_state_is_refused_before_any_write(self) -> None:
        record = self.sub + "/bindchild/records"
        for cmd in ("render", "install"):
            with self.subTest(cmd=cmd):
                before = self.fx.tree_snapshot()
                rc, _out, err = run(argv_with(self.fx, cmd, record=record))
                self.assertEqual((rc, refusal_code(err)), (1, "path_overlap"))
                self.assertEqual(self.fx.tree_snapshot(), before)
        before = self.fx.tree_snapshot()
        with mock.patch.dict(os.environ, {"XPC_SERVICE_NAME": "0"}):
            rc, _out, err = run(argv_with(self.fx, "run-once", record=record))
        self.assertEqual((rc, refusal_code(err)), (1, "path_overlap"))
        self.assertEqual(self.fx.tree_snapshot(), before)
        self.assertEqual(self.fx.stub_calls(), [])
        rc, _out, err = run(argv_with(self.fx, "install", extra=("--launchagents-dir", self.sub + "/binddeep")))
        self.assertEqual((rc, refusal_code(err)), (1, "path_overlap"))
        self.assertFalse(os.path.exists(self.fx.plist_path()))

    def test_an_unreadable_or_over_cap_protected_subtree_fails_closed(self) -> None:
        other = self.h + "/elsewhere3/records"
        if os.geteuid() != 0:
            locked = self.fx.mk("home/state/locked")
            os.chmod(locked, 0)
            self.addCleanup(os.chmod, locked, 0o700)
            self.assertEqual(self.policy(self.fx.state, other), ["path_identity_unverifiable"])
            before = self.fx.tree_snapshot()
            rc, _out, err = run(argv_with(self.fx, "install", record=other))
            self.assertEqual((rc, refusal_code(err)), (1, "path_identity_unverifiable"))
            self.assertEqual(self.fx.tree_snapshot(), before)
            os.chmod(locked, 0o700)
        with mock.patch.object(ula, "MAX_PROTECTED_SUBTREE_DIRS", 1):
            self.assertEqual(self.policy(self.fx.state, other), ["path_identity_unverifiable"])
        with mock.patch.object(ula, "MAX_PROTECTED_SUBTREE_DEPTH", 1):
            self.assertEqual(self.policy(self.fx.state, other), ["path_identity_unverifiable"])
        self.assertEqual(self.policy(self.fx.state, other), [])  # the caps are what refused, not the layout

    def test_a_flat_directory_of_plain_files_is_charged_against_the_total_entry_budget(self) -> None:
        flat = self.fx.mk("home/state/flat")
        for i in range(12):
            self.fx.write(flat + "/f%02d.json" % i, "{}", 0o600)  # ordinary files only: no child directory is ever added to the set
        other = self.h + "/elsewhere4/records"
        self.assertEqual(self.policy(self.fx.state, other), [])
        with mock.patch.object(ula, "MAX_IDENTITY_SCAN_ENTRIES", 5):
            self.assertEqual(self.policy(self.fx.state, other), ["path_identity_unverifiable"])
            before = self.fx.tree_snapshot()
            rc, _out, err = run(argv_with(self.fx, "install", record=other))
            self.assertEqual((rc, refusal_code(err)), (1, "path_identity_unverifiable"))
            self.assertEqual(self.fx.tree_snapshot(), before)
        # the budget is exact: it passes at the true entry count and fails one below it
        total = sum(len(dirs) + len(files) for _root, dirs, files in os.walk(self.fx.state))
        with mock.patch.object(ula, "MAX_IDENTITY_SCAN_ENTRIES", total):
            self.assertEqual(self.policy(self.fx.state, other), [])
        with mock.patch.object(ula, "MAX_IDENTITY_SCAN_ENTRIES", total - 1):
            self.assertEqual(self.policy(self.fx.state, other), ["path_identity_unverifiable"])
        # entries are streamed: the scan never asks for a materialized name list
        with mock.patch("os.listdir", side_effect=AssertionError("the subtree scan must stream, not list")):
            self.assertEqual(ula._descendant_dir_ids(self.fx.state, "path") >= {(os.stat(self.fx.state).st_dev, os.stat(self.fx.state).st_ino)}, True)

    def test_record_dir_below_a_different_depth_alias_of_state_is_refused_before_any_write(self) -> None:
        for cmd in ("render", "install"):
            with self.subTest(cmd=cmd):
                before = self.fx.tree_snapshot()
                rc, _out, err = run(argv_with(self.fx, cmd, record=self.alias + "/records"))
                self.assertEqual((rc, refusal_code(err)), (1, "path_overlap"))
                self.assertEqual(self.fx.tree_snapshot(), before)
        before = self.fx.tree_snapshot()
        with mock.patch.dict(os.environ, {"XPC_SERVICE_NAME": "0"}):
            rc, _out, err = run(argv_with(self.fx, "run-once", record=self.alias + "/records"))
        self.assertEqual((rc, refusal_code(err)), (1, "path_overlap"))
        self.assertEqual(self.fx.tree_snapshot(), before)
        self.assertEqual(self.fx.stub_calls(), [])

    def test_launchagents_dir_as_a_different_depth_alias_of_state_is_refused(self) -> None:
        for cmd in ("render", "install"):
            with self.subTest(cmd=cmd):
                before = self.fx.tree_snapshot()
                rc, _out, err = run(argv_with(self.fx, cmd, extra=("--launchagents-dir", self.alias)))
                self.assertEqual((rc, refusal_code(err)), (1, "path_overlap"))
                self.assertEqual(self.fx.tree_snapshot(), before)
        self.assertFalse(os.path.exists(self.fx.plist_path()))


class DisjointPlistDestination(Base):
    def setUp(self) -> None:
        super().setUp()
        self.h = self.fx.home
        self.account = ula.account_state_dir(self.h)

    def test_the_plist_destination_may_not_coincide_with_or_nest_with_the_dirs_this_tool_uses(self) -> None:
        h = self.h
        default_la = h + "/Library/LaunchAgents"
        cases = [
            ("la_is_state", {"extra": ("--launchagents-dir", self.fx.state)}),
            ("la_in_state", {"extra": ("--launchagents-dir", self.fx.state + "/la")}),
            ("state_in_la", {"extra": ("--launchagents-dir", h)}),
            ("la_is_record", {"extra": ("--launchagents-dir", self.fx.record_dir)}),
            ("la_in_record", {"extra": ("--launchagents-dir", self.fx.record_dir + "/la")}),
            ("la_is_account", {"extra": ("--launchagents-dir", self.account)}),
            ("la_in_account", {"extra": ("--launchagents-dir", self.account + "/la")}),
            ("la_contains_account", {"extra": ("--launchagents-dir", h + "/.local/state")}),
            ("default_la_is_state", {"state": default_la}),
            ("state_in_default_la", {"state": default_la + "/s"}),
            ("record_in_default_la", {"record": default_la + "/records"}),
        ]
        for name, kw in cases:
            for cmd in ("render", "install"):
                with self.subTest(case=name, cmd=cmd):
                    before = self.fx.tree_snapshot()
                    rc, _out, err = run(argv_with(self.fx, cmd, **kw))
                    self.assertEqual((rc, refusal_code(err)), (1, "path_overlap"))
                    self.assertEqual(self.fx.tree_snapshot(), before)
                    self.assertFalse(os.path.exists(default_la + "/" + ula.DEFAULT_LABEL + ".plist"))
        self.assertEqual(self.fx.stub_calls(), [])

    def test_run_once_refuses_a_state_dir_inside_the_default_plist_destination(self) -> None:
        default_la = self.h + "/Library/LaunchAgents"
        before = self.fx.tree_snapshot()
        with mock.patch.dict(os.environ, {"XPC_SERVICE_NAME": "0"}):
            rc, _out, err = run(argv_with(self.fx, "run-once", state=default_la + "/s"))
        self.assertEqual((rc, refusal_code(err)), (1, "path_overlap"))
        self.assertEqual(self.fx.tree_snapshot(), before)

    def test_a_case_variant_alias_of_the_plist_destination_is_refused(self) -> None:
        for kw, what in (({"extra": ("--launchagents-dir", self.h + "/STATE/la")}, "case variant"), ({"extra": ("--launchagents-dir", self.h + "/alias")}, "alias")):
            with self.subTest(what=what), mock.patch.object(ula, "_open_dir_component", side_effect=case_insensitive_opener({"alias": "state"})):
                before = self.fx.tree_snapshot()
                rc, _out, err = run(argv_with(self.fx, "install", **kw))
                self.assertEqual((rc, refusal_code(err)), (1, "path_overlap"))
                self.assertEqual(self.fx.tree_snapshot(), before)

    def test_inspect_flags_an_installed_job_whose_state_dir_is_inside_the_plist_destination(self) -> None:
        la = self.h + "/Library/LaunchAgents"
        os.makedirs(la, mode=0o700)
        pins = self.fx.pins()
        p = ula.JobParams(ula.DEFAULT_LABEL, self.fx.python, os.path.realpath(ula.__file__), la + "/s", self.fx.record_dir, self.fx.validator, pins["validator"], pins["bundle"])
        self.fx.write_bytes(self.fx.plist_path(), ula.render_plist(p), 0o600)
        rc, out, _err = run(["inspect"])
        report = json.loads(out)
        self.assertEqual(rc, 1)
        self.assertIn("path_overlap", {f["code"] for f in report["findings"]})
        self.assertFalse(report["u2a_ready"])

    def test_a_custom_plist_destination_still_refuses_a_record_dir_under_the_unused_default_one(self) -> None:
        # `run-once` always checks the default LaunchAgents dir, so every verb must agree with it up front.
        default_la = self.h + "/Library/LaunchAgents"
        custom = self.fx.mk("custom-la")
        for cmd in ("render", "install"):
            for kw in ({"record": default_la + "/records"}, {"state": default_la + "/s"}):
                with self.subTest(cmd=cmd, kw=sorted(kw)):
                    before = self.fx.tree_snapshot()
                    rc, _out, err = run(argv_with(self.fx, cmd, extra=("--launchagents-dir", custom), **kw))
                    self.assertEqual((rc, refusal_code(err)), (1, "path_overlap"))
                    self.assertEqual(self.fx.tree_snapshot(), before)
        self.assertFalse(os.path.exists(custom + "/" + ula.DEFAULT_LABEL + ".plist"))

    def test_a_disjoint_custom_plist_destination_installs_and_runs_once(self) -> None:
        custom = self.fx.mk("custom-la")
        self.assertEqual(self.install("--launchagents-dir", custom)[0], 0)
        self.fx.commit_generation()
        with mock.patch.dict(os.environ, {"XPC_SERVICE_NAME": "0"}):
            rc = run(self.fx.job_argv("run-once"))[0]
        self.assertEqual((rc, self.fx.records()[-1]["event"]), (0, "apply_user"))

    def test_disjoint_default_and_custom_plist_destinations_still_install(self) -> None:
        self.assertEqual(self.install()[0], 0)
        self.assertEqual(run(["uninstall"])[0], 0)
        custom = self.fx.mk("custom-la")
        self.assertEqual(self.install("--launchagents-dir", custom)[0], 0)
        self.assertTrue(os.path.exists(custom + "/" + ula.DEFAULT_LABEL + ".plist"))


class StageCleanupStrictness(Base):
    def setUp(self) -> None:
        super().setUp()
        self.assertEqual(self.install()[0], 0)
        self.fx.commit_generation()
        self.stages = self.fx.record_dir + "/" + ula.STAGES_DIR
        self.stale = self.stages + "/stage-0123456789abcdef"
        os.mkdir(self.stages, 0o700)
        os.mkdir(self.stale, 0o700)

    def run_once(self) -> tuple:
        with mock.patch.dict(os.environ, {"XPC_SERVICE_NAME": "0"}):
            rc = run(self.fx.job_argv("run-once"))[0]
        return rc, self.fx.records()[-1]

    def refused_with(self, code: str) -> None:
        rc, rec = self.run_once()
        self.assertEqual((rc, rec["event"], rec["finding_codes"]), (1, "integrity_failure", [code]))
        self.assertEqual(self.fx.stub_calls(), [])

    def test_only_the_staged_basenames_may_be_in_a_stage_directory(self) -> None:
        self.fx.write(self.stale + "/tendcf_validate.py", "pass", 0o400)
        self.fx.write(self.stale + "/notes.py", "mine", 0o600)  # matches the filename grammar, but is not a staged file
        self.refused_with("stage_unexpected_entry")
        self.assertEqual(sorted(os.listdir(self.stale)), ["notes.py", "tendcf_validate.py"])

    def test_a_trailing_newline_never_matches_a_stage_or_a_staged_file_name(self) -> None:
        keep = self.stages + "/stage-fedcba9876543210\n"
        os.mkdir(keep, 0o700)
        self.fx.write(keep + "/notes.py", "mine", 0o600)
        self.fx.write(self.stale + "/tendcf_validate.py", "pass", 0o400)
        rc, rec = self.run_once()
        self.assertEqual((rc, rec["event"]), (0, "apply_user"))
        self.assertEqual(open(keep + "/notes.py").read(), "mine")  # a look-alike directory is not a stage: left alone
        self.assertEqual(os.listdir(self.stale) if os.path.exists(self.stale) else [], [])
        os.unlink(self.fx.log)  # forget the first run's stub call: the refusals below must make none
        for case in ("tendcf_validate.py\n", "tuf_release.py\n"):
            with self.subTest(file=case):
                os.makedirs(self.stale, mode=0o700, exist_ok=True)
                for entry in os.listdir(self.stale):
                    os.unlink(self.stale + "/" + entry)
                self.fx.write(self.stale + "/" + case, "pass", 0o400)
                self.refused_with("stage_unexpected_entry")
                self.assertTrue(os.path.lexists(self.stale + "/" + case))

    def test_a_partially_written_stage_is_removed(self) -> None:
        self.fx.write(self.stale + "/tuf_release.py", "pass", 0o400)
        self.fx.write(self.stale + "/projector.py", "pass", 0o400)
        rc, rec = self.run_once()
        self.assertEqual((rc, rec["event"]), (0, "apply_user"))
        self.assertEqual(os.listdir(self.stages), [])

    def test_an_unlink_failure_in_the_stale_cleanup_refuses(self) -> None:
        self.fx.write(self.stale + "/tendcf_validate.py", "pass", 0o400)
        real = os.unlink

        def failing(path: str, *, dir_fd: "int | None" = None) -> None:
            if dir_fd is not None and str(path).endswith(".py"):
                raise PermissionError(13, "denied")
            real(path, dir_fd=dir_fd)

        with mock.patch("os.unlink", failing):
            self.refused_with("stage_cleanup_failed")
        self.assertTrue(os.path.exists(self.stale + "/tendcf_validate.py"))

    def test_an_rmdir_failure_in_the_stale_cleanup_refuses(self) -> None:
        self.fx.write(self.stale + "/tendcf_validate.py", "pass", 0o400)
        real = os.rmdir

        def failing(path: str, *, dir_fd: "int | None" = None) -> None:
            if dir_fd is not None and str(path).startswith("stage-"):
                raise PermissionError(13, "denied")
            real(path, dir_fd=dir_fd)

        with mock.patch("os.rmdir", failing):
            self.refused_with("stage_cleanup_failed")
        self.assertTrue(os.path.isdir(self.stale))

    def test_a_file_replaced_between_the_scan_and_the_removal_is_never_deleted(self) -> None:
        self.fx.write(self.stale + "/tendcf_validate.py", "pass", 0o400)
        real_scan = ula._scan_stage
        swapped = []

        def scan_then_swap(stages_fd: int, name: str):
            inv = real_scan(stages_fd, name)
            if not swapped:
                swapped.append(True)
                self.fx.write(self.stale + "/.new", "replacement", 0o400)
                os.rename(self.stale + "/.new", self.stale + "/tendcf_validate.py")
            return inv

        with mock.patch.object(ula, "_scan_stage", side_effect=scan_then_swap):
            self.refused_with("stage_cleanup_failed")
        self.assertEqual(open(self.stale + "/tendcf_validate.py").read(), "replacement")

    def test_a_replaced_stage_directory_is_refused_before_any_file_is_unlinked(self) -> None:
        self.fx.write(self.stale + "/tendcf_validate.py", "pass", 0o400)
        real_scan = ula._scan_stage
        swapped = []

        def scan_then_swap_dir(stages_fd: int, name: str):
            inv = real_scan(stages_fd, name)
            if not swapped:
                swapped.append(True)
                aside = self.stages + "/aside"
                os.rename(self.stale, aside)
                os.mkdir(self.stale, 0o700)
                os.link(aside + "/tendcf_validate.py", self.stale + "/tendcf_validate.py")  # same (dev, ino) as the scanned file
            return inv

        with mock.patch.object(ula, "_scan_stage", side_effect=scan_then_swap_dir):
            self.refused_with("stage_cleanup_failed")
        self.assertTrue(os.path.lexists(self.stale + "/tendcf_validate.py"), "nothing may be unlinked inside a directory that is not the scanned one")

    def test_an_incomplete_discard_after_a_run_is_an_integrity_failure_not_silence(self) -> None:
        os.rmdir(self.stale)
        real = os.unlink

        def failing(path: str, *, dir_fd: "int | None" = None) -> None:
            if dir_fd is not None and str(path).endswith(".py"):
                raise PermissionError(13, "denied")
            real(path, dir_fd=dir_fd)

        with mock.patch("os.unlink", failing):
            rc, rec = self.run_once()
        records = self.fx.records()
        self.assertEqual((rc, rec["event"], rec["finding_codes"]), (1, "integrity_failure", ["stage_cleanup_failed"]))
        self.assertEqual(records[-2]["event"], "apply_user")
        self.assertIs(records[-2]["actuated"], True)
        self.assertIs(rec["actuated"], True)  # the cleanup failure may not contradict the actuating child's own record

    def test_the_cleanup_failure_record_carries_the_childs_proven_actuation_outcome(self) -> None:
        os.rmdir(self.stale)
        real = os.unlink

        def failing(path: str, *, dir_fd: "int | None" = None) -> None:
            if dir_fd is not None and str(path).endswith(".py"):
                raise PermissionError(13, "denied")
            real(path, dir_fd=dir_fd)

        cases = (
            ("applied", {"apply_user_stdout": {"status": "applied", "generation": "g"}}, True),
            ("incomplete", {"apply_user_stdout": {"status": "incomplete", "generation": "g"}, "apply_user_rc": 1}, True),
            ("refused", {"apply_user_stdout": {"status": "refused", "code": "x"}, "apply_user_rc": 1}, False),
            ("unparsed", {"apply_user_raw": "not json"}, None),
            ("unknown_status", {"apply_user_stdout": {"status": "weird", "generation": "g"}}, None),
        )
        for label, cfg, want in cases:
            with self.subTest(child=label):
                shutil.rmtree(self.stages)  # the previous case left its undeletable stage behind; the failing unlink below would also block the stale cleanup
                os.mkdir(self.stages, 0o700)
                self.fx.config(**cfg)
                with mock.patch("os.unlink", failing):
                    rc, rec = self.run_once()
                records = self.fx.records()
                self.assertEqual((rc, rec["event"], rec["finding_codes"]), (1, "integrity_failure", ["stage_cleanup_failed"]))
                self.assertIs(records[-2]["actuated"], want)
                self.assertIs(rec["actuated"], want)

    def test_a_staging_root_or_stage_that_vanishes_during_the_run_is_a_cleanup_failure(self) -> None:
        os.rmdir(self.stale)
        real_run = ula._run_child

        def remover(kind: str):
            def child_then_vanish(*a: object, **k: object) -> object:
                res = real_run(*a, **k)
                if kind == "root_removed":
                    shutil.rmtree(self.stages)
                elif kind == "root_moved":
                    os.rename(self.stages, self.fx.record_dir + "/.aside")
                else:
                    (name,) = os.listdir(self.stages)
                    shutil.rmtree(self.stages + "/" + name)
                return res

            return child_then_vanish

        for kind in ("root_removed", "root_moved", "stage_removed"):
            with self.subTest(vanished=kind):
                aside = self.fx.record_dir + "/.aside"
                if os.path.isdir(aside):
                    shutil.rmtree(aside)
                os.makedirs(self.stages, mode=0o700, exist_ok=True)
                with mock.patch.object(ula, "_run_child", side_effect=remover(kind)):
                    rc, rec = self.run_once()
                self.assertEqual((rc, rec["event"], rec["finding_codes"]), (1, "integrity_failure", ["stage_cleanup_failed"]))
                self.assertIs(rec["actuated"], True)
                self.assertEqual(self.fx.records()[-2]["event"], "apply_user")

    def test_a_run_with_no_committed_generation_reports_no_actuation_when_the_cleanup_fails(self) -> None:
        for leftover in ("/current", "/hwm.json"):  # undo the committed generation: Step A runs no child at all
            os.unlink(self.fx.state + leftover)
        shutil.rmtree(self.fx.state + "/gen")
        os.rmdir(self.stale)
        real = os.unlink

        def failing(path: str, *, dir_fd: "int | None" = None) -> None:
            if dir_fd is not None and str(path).endswith(".py"):
                raise PermissionError(13, "denied")
            real(path, dir_fd=dir_fd)

        with mock.patch("os.unlink", failing):
            rc, rec = self.run_once()
        self.assertEqual(self.fx.records()[-2]["event"], "no_committed_generation")
        self.assertEqual((rc, rec["event"], rec["finding_codes"]), (1, "integrity_failure", ["stage_cleanup_failed"]))
        self.assertIs(rec["actuated"], False)
        self.assertEqual(self.fx.stub_calls(), [])

    def _after_child(self, mutate: object) -> tuple:
        if os.path.isdir(self.stale):
            os.rmdir(self.stale)
        real_run = ula._run_child

        def child_then_mutate(*a: object, **k: object) -> object:
            res = real_run(*a, **k)
            (name,) = os.listdir(self.stages)
            mutate(name)  # type: ignore[operator]
            return res

        with mock.patch.object(ula, "_run_child", side_effect=child_then_mutate):
            return self.run_once()

    def test_a_different_directory_at_the_stage_name_is_never_deleted(self) -> None:
        for variant in ("empty", "with_staged_name_file", "with_foreign_file"):
            with self.subTest(replacement=variant):
                shutil.rmtree(self.stages)
                os.mkdir(self.stages, 0o700)
                swapped = {}

                def mutate(name: str, variant: str = variant, swapped: dict = swapped) -> None:
                    path = self.stages + "/" + name
                    os.rename(path, self.stages + "/aside-" + variant)  # keep the original alive: a new inode, never a reused one
                    os.mkdir(path, 0o700)
                    if variant == "with_staged_name_file":
                        self.fx.write(path + "/tendcf_validate.py", "impostor", 0o400)
                    elif variant == "with_foreign_file":
                        self.fx.write(path + "/notes.py", "mine", 0o600)
                    swapped["path"] = path

                rc, rec = self._after_child(mutate)
                self.assertEqual((rc, rec["event"], rec["finding_codes"]), (1, "integrity_failure", ["stage_cleanup_failed"]))
                self.assertIs(rec["actuated"], True)
                self.assertTrue(os.path.isdir(swapped["path"]), "the replacement directory must not be removed")
                if variant == "with_staged_name_file":
                    self.assertEqual(open(swapped["path"] + "/tendcf_validate.py").read(), "impostor")
                if variant == "with_foreign_file":
                    self.assertEqual(open(swapped["path"] + "/notes.py").read(), "mine")
                self.assertTrue(os.listdir(self.stages + "/aside-" + variant), "the original stage was not touched either")

    def test_a_staged_file_replaced_by_another_file_is_never_deleted(self) -> None:
        shutil.rmtree(self.stages)
        os.mkdir(self.stages, 0o700)
        replaced = []

        def mutate(name: str) -> None:
            target = self.stages + "/" + name + "/tendcf_validate.py"
            self.fx.write(target + ".new", "impostor", 0o400)  # created while the original still exists: a distinct inode
            os.rename(target + ".new", target)
            replaced.append(target)
            replaced.append(sorted(os.listdir(os.path.dirname(target))))

        rc, rec = self._after_child(mutate)
        self.assertEqual((rc, rec["event"], rec["finding_codes"]), (1, "integrity_failure", ["stage_cleanup_failed"]))
        self.assertIs(rec["actuated"], True)
        self.assertEqual(open(replaced[0]).read(), "impostor")
        self.assertGreater(len(replaced[1]), 1)
        self.assertEqual(sorted(os.listdir(os.path.dirname(replaced[0]))), replaced[1], "not even the genuine staged files may be unlinked")

    def test_the_stage_moved_into_a_replacement_staging_root_is_never_deleted(self) -> None:
        shutil.rmtree(self.stages)
        os.mkdir(self.stages, 0o700)
        moved = []

        def mutate(name: str) -> None:
            aside = self.fx.record_dir + "/.aside"
            os.rename(self.stages, aside)
            os.mkdir(self.stages, 0o700)  # a different `.stages` directory ...
            os.rename(aside + "/" + name, self.stages + "/" + name)  # ... that now holds the very same stage directory
            moved.append(self.stages + "/" + name)

        rc, rec = self._after_child(mutate)
        self.assertEqual((rc, rec["event"], rec["finding_codes"]), (1, "integrity_failure", ["stage_cleanup_failed"]))
        self.assertIs(rec["actuated"], True)
        self.assertTrue(os.path.isdir(moved[0]) and os.listdir(moved[0]), "nothing may be deleted under a staging root this run did not create")

    def test_a_recorded_file_lost_between_the_inventories_never_lets_the_rest_be_deleted(self) -> None:
        shutil.rmtree(self.stages)
        os.mkdir(self.stages, 0o700)
        real_scan = ula._scan_stage
        state = {}

        def scan_then_lose_a_file(stages_fd: int, name: str):
            inv = real_scan(stages_fd, name)
            sdir = self.stages + "/" + name
            victim = sorted(os.listdir(sdir))[0]
            os.unlink(sdir + "/" + victim)  # after the discard's comparison, before the removal's own listing
            state["left"] = sorted(os.listdir(sdir))
            return inv

        with mock.patch.object(ula, "_scan_stage", side_effect=scan_then_lose_a_file):
            rc, rec = self.run_once()
        self.assertEqual((rc, rec["event"], rec["finding_codes"]), (1, "integrity_failure", ["stage_cleanup_failed"]))
        self.assertIs(rec["actuated"], True)
        self.assertTrue(state["left"], "the stage must hold more than the one lost file")
        (name,) = os.listdir(self.stages)
        self.assertEqual(sorted(os.listdir(self.stages + "/" + name)), state["left"], "the surviving staged files were not deleted")

    def test_a_file_replaced_after_the_pre_pass_is_never_unlinked(self) -> None:
        shutil.rmtree(self.stages)
        os.mkdir(self.stages, 0o700)
        real_unlink = os.unlink
        seen = []

        def unlink_after_swapping_the_others(path: str, *, dir_fd: "int | None" = None) -> None:
            if dir_fd is not None and str(path).endswith(".py") and not seen:
                for other in os.listdir(dir_fd):
                    if other != path:
                        fd = os.open(other + ".new", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o400, dir_fd=dir_fd)
                        os.write(fd, b"impostor")
                        os.close(fd)
                        os.rename(other + ".new", other, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
                        seen.append(other)
            real_unlink(path, dir_fd=dir_fd)

        with mock.patch("os.unlink", unlink_after_swapping_the_others):
            rc, rec = self.run_once()
        self.assertEqual((rc, rec["event"], rec["finding_codes"]), (1, "integrity_failure", ["stage_cleanup_failed"]))
        self.assertIs(rec["actuated"], True)
        self.assertTrue(seen)
        (name,) = os.listdir(self.stages)
        for other in seen:
            self.assertEqual(open(self.stages + "/" + name + "/" + other, "rb").read(), b"impostor")

    def test_a_stale_stage_with_a_file_replaced_after_the_scan_loses_none_of_its_genuine_files(self) -> None:
        for fname in ("projector.py", "tendcf_validate.py", "tuf_release.py"):
            self.fx.write(self.stale + "/" + fname, "pass", 0o400)
        real_scan, real_listdir = ula._scan_stage, os.listdir
        swapped = []

        def scan_then_swap_the_last(stages_fd: int, name: str):
            inv = real_scan(stages_fd, name)
            if not swapped:
                target = self.stale + "/tuf_release.py"  # sorts last in the (patched, sorted) listing below
                self.fx.write(target + ".new", "impostor", 0o400)
                os.rename(target + ".new", target)
                swapped.append(target)
            return inv

        def sorted_listdir(arg: "int | str" = ".") -> list:
            return sorted(real_listdir(arg))

        with mock.patch.object(ula, "_scan_stage", side_effect=scan_then_swap_the_last), mock.patch("os.listdir", sorted_listdir):
            self.refused_with("stage_cleanup_failed")
        self.assertEqual(sorted(os.listdir(self.stale)), ["projector.py", "tendcf_validate.py", "tuf_release.py"], "no genuine file may be deleted")
        self.assertEqual(open(swapped[0]).read(), "impostor")

    def test_a_staging_directory_that_fails_its_acl_check_is_still_removed_by_identity(self) -> None:
        shutil.rmtree(self.stages)
        rfd = os.open(self.fx.record_dir, os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, rfd)
        real_guard = ula._acl_guard

        def guard(fd: int, what: str) -> None:
            if what == "staging dir":
                raise ula.LaunchAgentError("acl_unsafe", "REFUSED: acl")
            real_guard(fd, what)

        with mock.patch.object(ula, "_acl_guard", guard), self.assertRaises(ula.LaunchAgentError):
            ula._stage_validator(rfd, self._stage_files())
        self.assertEqual(os.listdir(self.stages), [])

    def _stage_files(self) -> dict:
        return {"tendcf_validate.py": b"validator", "tuf_release.py": b"release", "projector.py": b"projector"}

    def test_a_staging_failure_cleans_up_what_it_created_and_nothing_else(self) -> None:
        shutil.rmtree(self.stages)
        rfd = os.open(self.fx.record_dir, os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, rfd)
        calls = []

        def fail_on_the_second_write(fd: int, data: bytes) -> None:
            calls.append(1)
            if len(calls) == 2:
                raise OSError(28, "no space")
            os.write(fd, data)

        with mock.patch.object(ula, "_write_all", fail_on_the_second_write), self.assertRaises(OSError):
            ula._stage_validator(rfd, self._stage_files())
        self.assertEqual(os.listdir(self.stages), [])  # the partial stage it made is gone

    def test_a_replacement_at_the_stage_name_during_a_staging_failure_is_preserved(self) -> None:
        for variant in ("empty", "with_staged_names"):
            with self.subTest(replacement=variant):
                shutil.rmtree(self.stages, ignore_errors=True)
                rfd = os.open(self.fx.record_dir, os.O_RDONLY | os.O_DIRECTORY)
                self.addCleanup(os.close, rfd)
                calls = []
                kept = {}

                def swap_then_fail(fd: int, data: bytes, variant: str = variant, calls: list = calls, kept: dict = kept) -> None:
                    calls.append(1)
                    if len(calls) == 2:
                        (name,) = os.listdir(self.stages)
                        path = self.stages + "/" + name
                        os.rename(path, self.stages + "/aside-" + variant)  # the original stays alive: a distinct inode
                        os.mkdir(path, 0o700)  # a private replacement, even one holding allowed staged filenames
                        if variant == "with_staged_names":
                            self.fx.write(path + "/tendcf_validate.py", "impostor", 0o400)
                        kept["path"] = path
                        raise OSError(28, "no space")
                    os.write(fd, data)

                with mock.patch.object(ula, "_write_all", swap_then_fail), self.assertRaises(OSError):
                    ula._stage_validator(rfd, self._stage_files())
                self.assertTrue(os.path.isdir(kept["path"]), "the replacement directory must be preserved")
                if variant == "with_staged_names":
                    self.assertEqual(open(kept["path"] + "/tendcf_validate.py").read(), "impostor")

    def test_a_missing_staging_root_is_still_fine_for_the_initial_stale_discovery(self) -> None:
        shutil.rmtree(self.stages)  # nothing to clean: the run itself then creates and removes its own stage
        rc, rec = self.run_once()
        self.assertEqual((rc, rec["event"]), (0, "apply_user"))
        self.assertEqual(os.listdir(self.stages), [])


class RollbackAnchorSystemLocator(Base):
    def setUp(self) -> None:
        super().setUp()
        self.anchor_dir = self.fx.mk("anchors")
        self.anchor = self.anchor_dir + "/anchor.json"
        self.other = self.anchor_dir + "/other.json"

    def locate(self, data: "str | bytes", mode: int = 0o600) -> None:
        raw = data.encode() if isinstance(data, str) else data
        self.fx.write_bytes(self.fx.locator, raw, mode)

    def code(self, cli: "str | None" = None, pinned: "str | None" = None, host_key: "str | None" = KEY_A) -> str:
        with self.assertRaises(ula.LaunchAgentError) as cm:
            ula._check_rollback_anchor(cli, pinned, self.fx.state, host_key)
        return cm.exception.code

    def test_an_absent_locator_is_no_source(self) -> None:
        ula._check_rollback_anchor(self.fx.anchor, None, self.fx.state, KEY_A)  # the CLI anchor alone is enough
        self.assertEqual(self.install()[0], 0)
        self.assertEqual(self.code(), "rollback_anchor_unavailable")  # and with nothing else there is no anchor at all

    def test_only_a_genuinely_missing_locator_or_directory_is_absence(self) -> None:
        with mock.patch.object(ula, "SYSTEM_ANCHOR_LOCATOR", self.fx.base + "/no-such-dir/rollback-anchor.path"):
            ula._check_rollback_anchor(self.fx.anchor, None, self.fx.state, KEY_A)  # ENOENT for the directory: no locator
            self.assertEqual(self.code(), "rollback_anchor_unavailable")
        ula._check_rollback_anchor(self.fx.anchor, None, self.fx.state, KEY_A)  # ENOENT for the file in an existing directory
        self.assertEqual(self.code(), "rollback_anchor_unavailable")

    def test_a_locator_lookup_failure_is_never_treated_as_absence(self) -> None:
        self.locate(self.anchor)
        if os.geteuid() != 0:
            for label, victim in (("final_directory", self.fx.locator_dir), ("ancestor", None)):
                with self.subTest(case=label):
                    target = victim
                    if victim is None:
                        outer = self.fx.mk("outer")
                        inner = self.fx.mk("outer/inner")
                        self.fx.write_bytes(inner + "/rollback-anchor.path", self.anchor.encode(), 0o600)
                        target = outer
                    os.chmod(target, 0)  # permission denied while looking the locator up
                    self.addCleanup(os.chmod, target, 0o700)
                    locator = self.fx.locator if victim is not None else self.fx.base + "/outer/inner/rollback-anchor.path"
                    with mock.patch.object(ula, "SYSTEM_ANCHOR_LOCATOR", locator):
                        self.assertEqual(self.code(), "rollback_anchor_locator_invalid")
                        rc, _out, err = self.install()
                        self.assertEqual((rc, refusal_code(err)), (1, "rollback_anchor_locator_invalid"))
                    self.assertFalse(os.path.exists(self.fx.plist_path()))
                    os.chmod(target, 0o700)
        plain = self.fx.base + "/plain-file"
        self.fx.write_bytes(plain, b"x", 0o600)
        with mock.patch.object(ula, "SYSTEM_ANCHOR_LOCATOR", plain + "/rollback-anchor.path"):  # ENOTDIR: a file where a directory belongs
            self.assertEqual(self.code(), "rollback_anchor_locator_invalid")
        os.symlink(self.fx.base + "/nowhere", self.fx.base + "/dangling")  # ELOOP / unfollowable final directory
        with mock.patch.object(ula, "SYSTEM_ANCHOR_LOCATOR", self.fx.base + "/dangling/rollback-anchor.path"):
            self.assertEqual(self.code(), "rollback_anchor_locator_invalid")

    def test_the_locator_is_the_effective_anchor_even_without_the_cli_flag_or_a_pin(self) -> None:
        self.fx.cli_anchor = False
        self.locate(self.anchor)
        self.assertEqual(self.code(), "rollback_anchor_same_domain")
        rc, _out, err = self.install()
        self.assertEqual((rc, refusal_code(err)), (1, "rollback_anchor_same_domain"))
        self.assertFalse(os.path.exists(self.fx.plist_path()))
        patcher = self.fx.independent_volume(self.anchor_dir)
        self.assertEqual(self.install()[0], 0)
        self.assertTrue(self.inspect()["u2a_ready"])
        patcher.stop()
        self.assertIn("rollback_anchor_same_domain", {f["code"] for f in self.inspect()["findings"]})

    def test_the_runner_refuses_a_locator_that_appeared_after_install(self) -> None:
        self.assertEqual(self.install()[0], 0)
        self.fx.commit_generation()
        self.locate(self.anchor)  # names another anchor than the one the job was installed with
        with mock.patch.dict(os.environ, {"XPC_SERVICE_NAME": "0"}):
            rc = run(self.fx.job_argv("run-once"))[0]
        rec = self.fx.records()[-1]
        self.assertEqual((rc, rec["event"]), (1, "integrity_failure"))
        self.assertIn("rollback_anchor_conflict", rec["finding_codes"])
        self.assertEqual(self.fx.stub_calls(), [])

    def test_all_present_sources_must_agree(self) -> None:
        self.fx.independent_volume(self.anchor_dir)
        self.locate(self.other)
        self.assertEqual(self.code(self.anchor, None), "rollback_anchor_conflict")
        self.assertEqual(self.code(None, self.anchor), "rollback_anchor_conflict")
        self.assertEqual(self.code(self.anchor, self.anchor), "rollback_anchor_conflict")
        self.fx.write_device_config(rollback_anchor_path=self.anchor)
        rc, _out, err = self.install()
        self.assertEqual((rc, refusal_code(err)), (1, "rollback_anchor_conflict"))
        self.locate(self.anchor)
        ula._check_rollback_anchor(self.anchor, self.anchor, self.fx.state, KEY_A)
        self.assertEqual(self.install("--rollback-anchor", self.anchor)[0], 0)

    def test_a_locator_spelling_that_normalizes_to_the_same_path_agrees(self) -> None:
        self.fx.independent_volume(self.anchor_dir)
        self.locate(self.anchor_dir + "//anchor.json\n")
        ula._check_rollback_anchor(self.anchor, None, self.fx.state, KEY_A)

    def test_a_host_keyed_json_locator_selects_this_hosts_entry(self) -> None:
        self.fx.cli_anchor = False
        self.fx.independent_volume(self.anchor_dir)
        self.locate(json.dumps({KEY_A: self.anchor, KEY_B: self.other}))
        ula._check_rollback_anchor(self.anchor, None, self.fx.state, KEY_A)
        self.assertEqual(self.code(self.other, None), "rollback_anchor_conflict")
        self.assertEqual(self.install()[0], 0)  # the device-config host_key selects the entry end to end
        self.locate(json.dumps({KEY_B: self.other}))  # no entry for this host: no source at all
        self.assertEqual(self.code(None, None), "rollback_anchor_unavailable")
        ula._check_rollback_anchor(self.fx.anchor, None, self.fx.state, KEY_A)
        self.assertEqual(self.code(None, None, host_key=None), "rollback_anchor_locator_invalid")  # host unknown: cannot select

    def test_an_unreadable_or_invalid_locator_fails_closed(self) -> None:
        self.fx.independent_volume(self.anchor_dir)
        for label, data, mode in (
            ("empty", b"", 0o600),
            ("blank", b"  \n", 0o600),
            ("not_utf8", b"\xff\xfe", 0o600),
            ("relative", b"rel/anchor.json", 0o600),
            ("two_lines", ("%s\n%s" % (self.anchor, self.other)).encode(), 0o600),
            ("nul", (self.anchor + "\x00x").encode(), 0o600),
            ("json_array", b"[1]", 0o600),
            ("json_broken", b'{"a": ', 0o600),
            ("json_bad_entry", json.dumps({KEY_A: "relative"}).encode(), 0o600),
            ("json_nonstring_entry", json.dumps({KEY_A: 7}).encode(), 0o600),
            ("oversize", b"/" + b"a" * 5000, 0o600),
            ("trailing_invalid_utf8", self.anchor.encode() + b"\xff", 0o600),
            ("group_writable", self.anchor.encode(), 0o620),
            ("world_writable", self.anchor.encode(), 0o666),
        ):
            with self.subTest(case=label):
                self.locate(data, mode)
                self.assertEqual(self.code(), "rollback_anchor_locator_invalid")
        rc, _out, err = self.install()
        self.assertEqual((rc, refusal_code(err)), (1, "rollback_anchor_locator_invalid"))
        self.assertFalse(os.path.exists(self.fx.plist_path()))

    def test_a_locator_that_is_a_symlink_or_a_directory_fails_closed(self) -> None:
        self.locate(self.anchor)
        real = self.fx.locator_dir + "/real"
        os.rename(self.fx.locator, real)
        os.symlink(real, self.fx.locator)
        self.assertEqual(self.code(), "rollback_anchor_locator_invalid")
        os.unlink(self.fx.locator)
        os.mkdir(self.fx.locator, 0o700)
        self.assertEqual(self.code(), "rollback_anchor_locator_invalid")

    def test_a_locator_inside_the_state_dir_is_refused(self) -> None:
        with mock.patch.object(ula, "SYSTEM_ANCHOR_LOCATOR", self.fx.state + "/rollback-anchor.path"):
            self.assertEqual(self.code(), "rollback_anchor_unsafe")

    def test_a_duplicate_key_or_a_non_finite_constant_in_a_json_locator_fails_closed(self) -> None:
        self.fx.independent_volume(self.anchor_dir)
        for label, raw in (
            ("duplicate_same_value", '{"%s": "%s", "%s": "%s"}' % (KEY_A, self.anchor, KEY_A, self.anchor)),
            ("duplicate_other_value", '{"%s": "%s", "%s": "%s"}' % (KEY_A, self.other, KEY_A, self.anchor)),
            ("nan_constant", '{"%s": "%s", "x": NaN}' % (KEY_A, self.anchor)),
            ("infinity_constant", '{"%s": "%s", "x": -Infinity}' % (KEY_A, self.anchor)),
        ):
            with self.subTest(case=label):
                self.locate(raw)
                self.assertEqual(self.code(), "rollback_anchor_locator_invalid")
        self.locate('{"%s": "%s"}' % (KEY_A, self.anchor))  # the same document without a duplicate is accepted
        ula._check_rollback_anchor(self.anchor, None, self.fx.state, KEY_A)

    def test_a_symlinked_final_locator_directory_is_refused_but_a_platform_alias_above_it_is_not(self) -> None:
        self.fx.independent_volume(self.anchor_dir)
        self.locate(self.anchor)
        real_dir = self.fx.base + "/real-locator-dir"
        os.rename(self.fx.locator_dir, real_dir)
        os.symlink(real_dir, self.fx.locator_dir)  # `/etc/tendcf` itself is a symlink: the validator refuses it, so must we
        self.assertEqual(self.code(), "rollback_anchor_locator_invalid")
        os.unlink(self.fx.locator_dir)
        os.rename(real_dir, self.fx.locator_dir)
        ula._check_rollback_anchor(self.anchor, None, self.fx.state, KEY_A)  # an ordinary directory is fine again
        real_parent = self.fx.mk("real-parent")  # `/etc` -> `/private/etc` style: an alias ABOVE the final directory is resolved
        os.mkdir(real_parent + "/tendcf", 0o700)
        self.fx.write_bytes(real_parent + "/tendcf/rollback-anchor.path", self.anchor.encode(), 0o600)
        os.symlink(real_parent, self.fx.base + "/alias-parent")
        with mock.patch.object(ula, "SYSTEM_ANCHOR_LOCATOR", self.fx.base + "/alias-parent/tendcf/rollback-anchor.path"):
            ula._check_rollback_anchor(self.anchor, None, self.fx.state, KEY_A)
            self.assertEqual(self.code(self.other, None), "rollback_anchor_conflict")  # and the locator really was read

    def test_an_existing_anchor_leaf_must_be_owner_only(self) -> None:
        self.fx.cli_anchor = False
        self.fx.independent_volume(self.anchor_dir)
        for mode in (0o644, 0o640, 0o604, 0o660, 0o400, 0o700, 0o500):  # exactly 0600 and nothing else (as the validator)
            with self.subTest(mode=oct(mode)):
                if os.path.lexists(self.anchor):
                    os.unlink(self.anchor)
                self.fx.write_bytes(self.anchor, b"{}", mode)
                self.assertEqual(self.code(self.anchor, None), "file_unsafe")
        os.chmod(self.anchor, 0o600)
        ula._check_rollback_anchor(self.anchor, None, self.fx.state, KEY_A)
        os.chmod(self.anchor, 0o644)
        self.fx.write_device_config(rollback_anchor_path=self.anchor)
        rc, _out, err = self.install()
        self.assertEqual((rc, refusal_code(err)), (1, "rollback_anchor_unsafe"))
        os.chmod(self.anchor, 0o600)
        self.assertEqual(self.install()[0], 0)
        os.chmod(self.anchor, 0o644)
        self.assertIn("rollback_anchor_unsafe", {f["code"] for f in self.inspect()["findings"]})


# --------------------------------------------------------------------------------------------------------------------
# Round 8: bot-review findings (missing effective anchor, record append / rotation recovery, post-install identity, device-config
# owner, no-clobber first publication, rollback mode, launchctl timeouts, removal destination checks).
# --------------------------------------------------------------------------------------------------------------------


class MissingEffectiveAnchor(Base):
    """N1 pins `disallow_simulated_anchor`: with no anchor source at all no job may be certified ready or spawn `apply-user`."""

    def setUp(self) -> None:
        super().setUp()
        self.fx.cli_anchor = False

    def test_install_and_render_refuse_when_no_source_names_an_anchor(self) -> None:
        for cmd in ("install", "render"):
            with self.subTest(cmd=cmd):
                rc, _out, err = run(self.fx.job_argv(cmd))
                self.assertEqual((rc, refusal_code(err)), (1, "rollback_anchor_unavailable"))
        self.assertFalse(os.path.exists(self.fx.plist_path()))
        self.assertEqual(self.fx.records(), [])

    def _install_with_the_anchor_then_drop_it(self) -> None:
        self.fx.cli_anchor = True
        self.assertEqual(self.install()[0], 0)
        self.fx.cli_anchor = False
        doc = plistlib.loads(open(self.fx.plist_path(), "rb").read())
        bare = dataclasses.replace(ula.params_from_plist(doc), rollback_anchor=None)
        self.fx.write_bytes(self.fx.plist_path(), ula.render_plist(bare), 0o600)

    def test_inspect_is_not_ready_without_an_anchor(self) -> None:
        self._install_with_the_anchor_then_drop_it()
        report = self.inspect()
        self.assertFalse(report["u2a_ready"])
        self.assertIn("rollback_anchor_unavailable", {f["code"] for f in report["findings"]})

    def test_the_runner_records_an_integrity_failure_before_any_child(self) -> None:
        self._install_with_the_anchor_then_drop_it()
        self.fx.commit_generation()
        with mock.patch.dict(os.environ, {"XPC_SERVICE_NAME": "0"}):
            rc = run(self.fx.job_argv("run-once"))[0]
        rec = self.fx.records()[-1]
        self.assertEqual((rc, rec["event"], rec["halt_status"]), (1, "integrity_failure", "integrity"))
        self.assertIn("rollback_anchor_unavailable", rec["finding_codes"])
        self.assertEqual(self.fx.stub_calls(), [])

    def test_a_valid_system_locator_alone_is_a_sufficient_anchor(self) -> None:
        anchor_dir = self.fx.mk("anchors")
        self.fx.independent_volume(anchor_dir)
        self.fx.write_bytes(self.fx.locator, (anchor_dir + "/anchor.json").encode(), 0o600)
        self.assertEqual(self.install()[0], 0)
        self.assertTrue(self.inspect()["u2a_ready"])

    def test_a_pin_alone_is_a_sufficient_anchor(self) -> None:
        self.fx.write_device_config(rollback_anchor_path=self.fx.anchor)
        self.assertEqual(self.install()[0], 0)
        self.assertTrue(self.inspect()["u2a_ready"])


class RecordAppendRecovery(Base):
    def setUp(self) -> None:
        super().setUp()
        self.w = ula.RecordWriter(self.fx.record_dir, self.fx.home)
        self.addCleanup(self.w.close)
        self.path = self.fx.record_dir + "/" + ula.RECORD_FILE
        self.w.write({"i": 0})
        self.before = open(self.path, "rb").read()

    def lines(self) -> list:
        return [json.loads(x) for x in open(self.path).read().splitlines()]

    def test_a_partial_write_is_cut_back_so_the_next_append_stays_parseable(self) -> None:
        def partial(fd: int, data: bytes) -> None:
            os.write(fd, data[:5])
            raise OSError(errno.EFBIG, "file too large")

        with mock.patch.object(ula, "_write_all", side_effect=partial):
            with self.assertRaises(OSError):
                self.w.write({"i": 1})
        self.assertEqual(open(self.path, "rb").read(), self.before)
        self.w.write({"i": 2})
        self.assertEqual([r["i"] for r in self.lines()], [0, 2])

    def test_a_failed_fsync_leaves_no_record_that_was_never_confirmed(self) -> None:
        real = os.fsync
        calls = []

        def flaky(fd: int) -> None:
            calls.append(fd)
            if len(calls) == 1:
                raise OSError(errno.EIO, "sync failed")
            real(fd)

        with mock.patch("os.fsync", side_effect=flaky):
            with self.assertRaises(OSError):
                self.w.write({"i": 1})
        self.assertEqual(open(self.path, "rb").read(), self.before)
        self.w.write({"i": 2})
        self.assertEqual([r["i"] for r in self.lines()], [0, 2])

    def test_a_successful_append_and_sync_leaves_exactly_one_record(self) -> None:
        self.w.write({"i": 1})
        self.assertEqual([r["i"] for r in self.lines()], [0, 1])

    def test_a_cut_back_that_fails_reports_the_file_needs_repair(self) -> None:
        with mock.patch.object(ula, "_write_all", side_effect=OSError(errno.EIO, "x")), mock.patch("os.ftruncate", side_effect=OSError(errno.EIO, "truncate")):
            with self.assertRaises(ula.LaunchAgentError) as cm:
                self.w.write({"i": 1})
        self.assertEqual(cm.exception.code, "record_repair_needed")
        self.assertIn("uncertain", str(cm.exception))

    def test_an_install_whose_record_sync_fails_is_rolled_back_and_leaves_no_installed_record(self) -> None:
        os.unlink(self.path)
        real = os.fsync
        state = {"failed": False}

        def flaky(fd: int) -> None:
            try:
                is_record = os.path.samestat(os.fstat(fd), os.stat(self.path))
            except OSError:
                is_record = False
            if is_record and not state["failed"]:
                state["failed"] = True
                raise OSError(errno.EIO, "sync failed")
            real(fd)

        with mock.patch("os.fsync", side_effect=flaky):
            rc, _out, _err = self.install()
        self.assertTrue(state["failed"])
        self.assertEqual(rc, 1)
        self.assertFalse(os.path.exists(self.fx.plist_path()))
        self.assertEqual([r for r in self.fx.records() if r.get("event") == "installed"], [])


class RotationUnlinkRecovery(Base):
    def setUp(self) -> None:
        super().setUp()
        self.w = ula.RecordWriter(self.fx.record_dir, self.fx.home)
        self.addCleanup(self.w.close)
        self.path = self.fx.record_dir + "/" + ula.RECORD_FILE
        self.w.write({"i": 0, "pad": "p" * 100})

    def archives(self) -> list:
        return [n for n in os.listdir(self.fx.record_dir) if ula.ARCHIVE_RE.match(n)]

    def failing_unlink(self, times: int):
        real = os.unlink
        state = {"left": times}

        def fake(path, *a, **kw):
            if path == ula.RECORD_FILE and state["left"] > 0:
                state["left"] -= 1
                raise OSError(errno.EIO, "unlink failed")
            return real(path, *a, **kw)

        return mock.patch("os.unlink", side_effect=fake)

    def test_a_one_time_unlink_failure_does_not_wedge_rotation(self) -> None:
        with mock.patch.object(ula, "RECORD_ROTATE_BYTES", 10):
            with self.failing_unlink(1):
                with self.assertRaises(ula.LaunchAgentError) as cm:
                    self.w.write({"i": 1})
            self.assertEqual(cm.exception.code, "record_unwritable")
            self.assertEqual(self.archives(), [])  # the verified archive link was dropped again
            self.assertEqual(os.stat(self.path).st_nlink, 1)
            self.w.write({"i": 2})  # the retry rotates normally
        self.assertEqual(len(self.archives()), 1)
        self.assertEqual([json.loads(x)["i"] for x in open(self.path).read().splitlines()], [2])
        archived = open(self.fx.record_dir + "/" + self.archives()[0]).read()
        self.assertEqual(json.loads(archived)["i"], 0)

    def _fail_after(self, after):
        """`unlink(live)` fails with EIO after `after()` has changed what the live name refers to (a racing same-account process)."""
        real = os.unlink

        def fake(path, *a, **kw):
            if path == ula.RECORD_FILE:
                after(real, path, *a, **kw)
                raise OSError(errno.EIO, "unlink failed")
            return real(path, *a, **kw)

        return mock.patch("os.unlink", side_effect=fake)

    def assert_archive_preserved(self, cm) -> None:
        self.assertEqual(cm.exception.code, "record_repair_needed")
        archives = self.archives()
        self.assertEqual(len(archives), 1)  # the sole remaining copy of the history was not unlinked
        self.assertEqual(json.loads(open(self.fx.record_dir + "/" + archives[0]).read())["i"], 0)

    def test_a_live_name_that_is_already_gone_preserves_the_archive(self) -> None:
        with mock.patch.object(ula, "RECORD_ROTATE_BYTES", 10), self._fail_after(lambda real, path, *a, **kw: real(path, *a, **kw)):
            with self.assertRaises(ula.LaunchAgentError) as cm:
                self.w.write({"i": 1})
        self.assertFalse(os.path.exists(self.path))
        self.assert_archive_preserved(cm)

    def test_a_live_name_that_now_holds_another_inode_preserves_the_archive(self) -> None:
        def swap(real, path, *a, **kw):
            real(path, *a, **kw)
            self.fx.write(self.path, "impostor\n", 0o600)

        with mock.patch.object(ula, "RECORD_ROTATE_BYTES", 10), self._fail_after(swap):
            with self.assertRaises(ula.LaunchAgentError) as cm:
                self.w.write({"i": 1})
        self.assertEqual(open(self.path).read(), "impostor\n")
        self.assert_archive_preserved(cm)

    def test_an_archive_name_that_now_holds_another_file_is_never_unlinked(self) -> None:
        def swap_archive(real, path, *a, **kw):
            name = self.archives()[0]
            self.fx.write(self.fx.record_dir + "/impostor", "impostor\n", 0o600)
            os.replace(self.fx.record_dir + "/impostor", self.fx.record_dir + "/" + name)

        with mock.patch.object(ula, "RECORD_ROTATE_BYTES", 10), self._fail_after(swap_archive):
            with self.assertRaises(ula.LaunchAgentError) as cm:
                self.w.write({"i": 1})
        self.assertEqual(cm.exception.code, "record_repair_needed")
        self.assertEqual(open(self.fx.record_dir + "/" + self.archives()[0]).read(), "impostor\n")
        self.assertEqual(json.loads(open(self.path).read())["i"], 0)  # the live record is untouched

    def test_a_live_name_whose_identity_cannot_be_checked_preserves_the_archive(self) -> None:
        real_stat = os.stat
        state = {"armed": False}

        def fake_stat(path, *a, **kw):
            if state["armed"] and path == ula.RECORD_FILE:
                raise OSError(errno.EIO, "stat failed")
            return real_stat(path, *a, **kw)

        def arm(real, path, *a, **kw):
            state["armed"] = True

        with mock.patch.object(ula, "RECORD_ROTATE_BYTES", 10), self._fail_after(arm), mock.patch("os.stat", side_effect=fake_stat):
            with self.assertRaises(ula.LaunchAgentError) as cm:
                self.w.write({"i": 1})
        self.assert_archive_preserved(cm)

    def test_an_archive_link_that_cannot_be_dropped_reports_repair_needed(self) -> None:
        real = os.unlink

        def fake(path, *a, **kw):
            if path == ula.RECORD_FILE or ula.ARCHIVE_RE.match(str(path)):
                raise OSError(errno.EIO, "unlink failed")
            return real(path, *a, **kw)

        with mock.patch.object(ula, "RECORD_ROTATE_BYTES", 10), mock.patch("os.unlink", side_effect=fake):
            with self.assertRaises(ula.LaunchAgentError) as cm:
                self.w.write({"i": 1})
        self.assertEqual(cm.exception.code, "record_repair_needed")


class PostInstallIdentity(Base):
    def audited(self, mutate):
        real = ula.inspect_job

        def fake(*a, **kw):
            report = real(*a, **kw)
            mutate(report)
            return report

        return mock.patch.object(ula, "inspect_job", side_effect=fake)

    def test_a_changed_wrapper_digest_or_state_identity_is_rolled_back(self) -> None:
        cases = {
            "wrapper": lambda r: r["wrapper"].update(sha256="0" * 64),
            "state_ino": lambda r: r["state_dir"].update(ino=r["state_dir"]["ino"] + 1),
            "state_dev": lambda r: r["state_dir"].update(dev=r["state_dir"]["dev"] + 1),
            "state_missing": lambda r: r["state_dir"].update(dev=None, ino=None),
        }
        for name, mutate in cases.items():
            with self.subTest(case=name):
                with self.audited(mutate):
                    rc, _out, err = self.install()
                self.assertEqual((rc, refusal_code(err)), (1, "post_install_identity_changed"))
                self.assertFalse(os.path.exists(self.fx.plist_path()))
                self.assertEqual(self.fx.records(), [])

    def test_the_installed_record_carries_the_audited_identities(self) -> None:
        self.assertEqual(self.install()[0], 0)
        rec = self.fx.records()[-1]
        report = self.inspect()
        self.assertEqual(rec["wrapper_sha256"], report["wrapper"]["sha256"])
        self.assertEqual((rec["state_dir_dev"], rec["state_dir_ino"]), (report["state_dir"]["dev"], report["state_dir"]["ino"]))
        self.assertEqual((rec["state_dir_dev"], rec["state_dir_ino"]), (os.stat(self.fx.state).st_dev, os.stat(self.fx.state).st_ino))


class DeviceConfigOwner(Base):
    def as_root_owned(self):
        real = os.fstat
        config_ino = os.stat(self.fx.state + "/device-config.json").st_ino

        def fake(fd):
            st = real(fd)
            if stat.S_ISREG(st.st_mode) and st.st_ino == config_ino:
                values = list(st)
                values[4] = 0  # st_uid
                return os.stat_result(values)
            return st

        return mock.patch("os.fstat", side_effect=fake)

    def test_a_root_owned_device_config_is_not_ready(self) -> None:
        with self.as_root_owned():
            facts, findings = ula.check_state(self.fx.state)
        self.assertIn("device_config_unreadable", {f["code"] for f in findings})
        self.assertEqual(facts["pins"], {n: False for n in ula.PIN_NAMES})

    def test_a_user_owned_0644_device_config_is_still_accepted(self) -> None:
        os.chmod(self.fx.state + "/device-config.json", 0o644)
        _facts, findings = ula.check_state(self.fx.state)
        self.assertEqual([f for f in findings if f["code"].startswith("device_config")], [])


class NoClobberFirstPublication(Base):
    def dir_fd(self) -> int:
        la = self.fx.mk("agents")
        fd = os.open(la, ula._DIR_FLAGS)
        self.addCleanup(os.close, fd)
        return fd

    def test_enotsup_on_link_refuses_instead_of_overwriting_a_competitor(self) -> None:
        fd = self.dir_fd()
        target = self.fx.base + "/agents/job.plist"

        def no_links(*_a, **_k):
            self.fx.write(target, "competitor", 0o600)  # appears after the prior read, before publication
            raise OSError(errno.ENOTSUP, "hard links unsupported")

        with mock.patch("os.link", side_effect=no_links):
            with self.assertRaises(ula.LaunchAgentError) as cm:
                ula.write_plist_atomic(fd, "job.plist", b"new", 0o600, replace=False)
        self.assertEqual(cm.exception.code, "plist_publish_unsupported")
        self.assertEqual(open(target).read(), "competitor")
        self.assertEqual([n for n in os.listdir(self.fx.base + "/agents") if n.endswith(".tmp")], [])

    def test_an_absent_destination_without_hard_links_follows_the_replace_flag(self) -> None:
        fd = self.dir_fd()
        target = self.fx.base + "/agents/job.plist"
        with mock.patch("os.link", side_effect=OSError(errno.ENOTSUP, "hard links unsupported")):
            with self.assertRaises(ula.LaunchAgentError) as cm:
                ula.write_plist_atomic(fd, "job.plist", b"new", 0o600, replace=False)
            self.assertEqual(cm.exception.code, "plist_publish_unsupported")
            self.assertFalse(os.path.exists(target))
            pub = ula.write_plist_atomic(fd, "job.plist", b"new", 0o600, replace=True)  # explicit replacement still installs
        self.assertEqual(open(target).read(), "new")
        self.assertEqual([n for n in os.listdir(self.fx.base + "/agents") if n.endswith(".tmp")], [])
        ula.restore_publication(fd, "job.plist", pub)  # and its rollback removes exactly our own inode
        self.assertFalse(os.path.exists(target))

    def test_the_explicit_replacement_path_does_not_need_hard_links(self) -> None:
        fd = self.dir_fd()
        target = self.fx.base + "/agents/job.plist"
        self.fx.write(target, "old", 0o600)
        with mock.patch("os.link", side_effect=OSError(errno.ENOTSUP, "hard links unsupported")):
            ula.write_plist_atomic(fd, "job.plist", b"new", 0o600, replace=True)
        self.assertEqual(open(target).read(), "new")


class RollbackRestoresMode(Base):
    def test_a_failed_replacement_restores_the_prior_mode_with_the_bytes(self) -> None:
        bad = {"findings": [{"code": "synthetic", "detail": "x"}], "plist_sha256": "a" * 64}
        for mode in (0o600, 0o644, 0o400):
            with self.subTest(mode=oct(mode)):
                if os.path.lexists(self.fx.plist_path()):
                    os.chmod(self.fx.plist_path(), 0o600)
                    os.unlink(self.fx.plist_path())
                self.assertEqual(self.install()[0], 0)
                os.chmod(self.fx.plist_path(), mode)
                prior = open(self.fx.plist_path(), "rb").read()
                with mock.patch.object(ula, "inspect_job", return_value=bad):
                    rc, _out, err = self.install("--replace", "--interval", "300")
                self.assertEqual((rc, refusal_code(err)), (1, "post_install_inspect_failed"))
                self.assertEqual(open(self.fx.plist_path(), "rb").read(), prior)
                self.assertEqual(stat.S_IMODE(os.stat(self.fx.plist_path()).st_mode), mode)

    def test_a_rollback_that_cannot_restore_the_mode_is_not_reported_as_verified(self) -> None:
        la = self.fx.mk("agents")
        fd = os.open(la, ula._DIR_FLAGS)
        self.addCleanup(os.close, fd)
        target = la + "/job.plist"
        self.fx.write(target, "old", 0o400)
        pub = ula.write_plist_atomic(fd, "job.plist", b"new", 0o600, replace=True)
        real = ula._write_tmp

        def wrong_mode(dir_fd, filename, data, mode):
            return real(dir_fd, filename, data, 0o600)

        with mock.patch.object(ula, "_write_tmp", side_effect=wrong_mode):
            with self.assertRaises(ula.LaunchAgentError) as cm:
                ula.restore_publication(fd, "job.plist", pub)
        self.assertEqual(cm.exception.code, "rollback_unverified")


class LaunchctlTimeouts(Base):
    def darwin(self):
        stack = contextlib.ExitStack()
        stack.enter_context(mock.patch.object(sys, "platform", "darwin"))
        stack.enter_context(mock.patch.object(ula, "_darwin_fd_acl_tags", return_value=None))
        return stack

    def test_launchctl_returns_none_on_a_timeout_and_the_code_otherwise(self) -> None:
        with self.darwin():
            with mock.patch.object(ula.subprocess, "run", side_effect=subprocess.TimeoutExpired(["launchctl"], 60)):
                self.assertIsNone(ula._launchctl(["bootstrap", "x"]))
            with mock.patch.object(ula.subprocess, "run", return_value=mock.Mock(returncode=7)):
                self.assertEqual(ula._launchctl(["bootstrap", "x"]), 7)

    def test_bootstrap_timeout_is_a_structured_refusal_with_an_unknown_load_state(self) -> None:
        with self.darwin(), mock.patch.object(ula.subprocess, "run", side_effect=subprocess.TimeoutExpired(["launchctl"], 60)):
            rc, _out, err = self.install("--bootstrap")
        self.assertEqual((rc, refusal_code(err)), (1, "bootstrap_timeout"))
        self.assertIn("UNKNOWN", err)
        self.assertTrue(os.path.exists(self.fx.plist_path()))
        rec = self.fx.records()[-1]
        self.assertEqual((rec["event"], rec["launchctl_exit_code"], rec["loaded_state"]), ("bootstrap_failed", None, "unknown"))

    def test_bootout_timeout_keeps_the_plist_and_reports_the_stop_unconfirmed(self) -> None:
        self.assertEqual(self.install()[0], 0)
        with self.darwin(), mock.patch.object(ula.subprocess, "run", side_effect=subprocess.TimeoutExpired(["launchctl"], 60)):
            rc, _out, err = run(["uninstall", "--bootout"])
        self.assertEqual((rc, refusal_code(err)), (1, "bootout_unconfirmed"))
        self.assertIn("UNCONFIRMED", err)
        self.assertTrue(os.path.exists(self.fx.plist_path()))


class RemovalDestinationBeforeBootout(Base):
    def darwin(self):
        stack = contextlib.ExitStack()
        stack.enter_context(mock.patch.object(sys, "platform", "darwin"))
        stack.enter_context(mock.patch.object(ula, "_darwin_fd_acl_tags", return_value=None))
        return stack

    def test_an_unsafe_directory_is_refused_before_the_job_is_stopped_even_with_an_explicit_session(self) -> None:
        self.assertEqual(self.install()[0], 0)
        la = self.fx.home + "/Library/LaunchAgents"
        os.chmod(la, 0o770)
        with self.darwin(), mock.patch.object(ula, "_launchctl", return_value=0) as lc:
            rc, _out, err = run(["uninstall", "--bootout", "--session-type", "Background"])
        self.assertEqual((rc, refusal_code(err)), (1, "path_unsafe"))
        lc.assert_not_called()
        self.assertTrue(os.path.exists(self.fx.plist_path()))

    def test_an_unsafe_plist_is_refused_before_the_job_is_stopped(self) -> None:
        la = self.fx.home + "/Library/LaunchAgents"
        os.makedirs(la, mode=0o700)
        victim = self.fx.base + "/victim"
        self.fx.write(victim, "keep", 0o600)
        os.symlink(victim, self.fx.plist_path())
        with self.darwin(), mock.patch.object(ula, "_launchctl", return_value=0) as lc:
            rc, _out, err = run(["uninstall", "--bootout", "--session-type", "Background"])
        self.assertEqual((rc, refusal_code(err)), (1, "plist_unsafe"))
        lc.assert_not_called()
        self.assertEqual(open(victim).read(), "keep")

    def test_a_genuinely_absent_plist_or_directory_still_allows_an_explicit_session_bootout(self) -> None:
        for make_dir in (False, True):
            with self.subTest(directory_exists=make_dir):
                if make_dir:
                    os.makedirs(self.fx.home + "/Library/LaunchAgents", mode=0o700)
                with self.darwin(), mock.patch.object(ula, "_launchctl", return_value=0) as lc:
                    rc, out, _err = run(["uninstall", "--bootout", "--session-type", "Aqua"])
                self.assertEqual((rc, json.loads(out)["status"]), (0, "absent"))
                lc.assert_called_once_with(["bootout", "gui/%d/%s" % (os.geteuid(), ula.DEFAULT_LABEL)])

    def test_render_refuses_an_unsafe_destination_like_install_and_ignores_an_existing_plist(self) -> None:
        la = self.fx.home + "/Library/LaunchAgents"
        os.makedirs(la, mode=0o700)
        self.fx.write(self.fx.plist_path(), "existing", 0o600)
        rc, out, _err = run(self.fx.job_argv("render"))
        self.assertEqual(rc, 0)  # a preview never fails for a plist that is already there
        self.assertIn("<plist", out)
        os.chmod(la, 0o777)
        rc, out, err = run(self.fx.job_argv("render"))
        self.assertEqual((rc, out, refusal_code(err)), (1, "", "path_unsafe"))


class PilotAllowlistIntegrationTests(Base):
    """Verify user_launchagent.py parity with PR #213 pilot_allowlist in device-config.json (U2a E1/E9)."""

    def test_constants_match_v11_contract_exactly(self) -> None:
        v11_spec = importlib.util.spec_from_file_location("_ula_v11c_parity", REPO / "tools" / "v11_contract.py")
        assert v11_spec is not None and v11_spec.loader is not None
        v11c = importlib.util.module_from_spec(v11_spec)
        sys.modules["_ula_v11c_parity"] = v11c
        v11_spec.loader.exec_module(v11c)
        self.assertEqual(ula.HOME_PRIVILEGED_RELPATHS_FOLDED, v11c.HOME_PRIVILEGED_RELPATHS_FOLDED)
        self.assertEqual(ula.PILOT_CAPSULE_SURFACE_RELPATHS_FOLDED, v11c.PILOT_CAPSULE_SURFACE_RELPATHS_FOLDED)
        self.assertEqual(ula.PILOT_KIND_UNIVERSE, frozenset(v11c.PILOT_KIND_UNIVERSE))
        self.assertEqual(ula.PILOT_RESERVED_DOMAINS, v11c.PILOT_RESERVED_DOMAINS)
        self.assertEqual(ula.PILOT_MAX_ALLOWLIST_BYTES, v11c.PILOT_MAX_ALLOWLIST_BYTES)
        self.assertEqual(ula.PILOT_MAX_PREFIXES, v11c.PILOT_MAX_PREFIXES)
        self.assertEqual(ula.PILOT_MAX_DOMAINS, v11c.PILOT_MAX_DOMAINS)
        self.assertEqual(ula.UNICODE_14_SAFE_RANGES, v11c.UNICODE_14_SAFE_RANGES)
        self.assertEqual(ula.FORBIDDEN_HOME_USER_NAMES_FOLDED, v11c.FORBIDDEN_HOME_USER_NAMES_FOLDED)
        self.assertEqual(ula.PILOT_ALLOWLIST_REQUIRED_KEYS, frozenset(v11c.PILOT_ALLOWLIST_REQUIRED_KEYS))
        self.assertEqual(ula.PILOT_ALLOWLIST_OPTIONAL_KEYS, frozenset(v11c.PILOT_ALLOWLIST_OPTIONAL_KEYS))
        self.assertEqual(ula.PILOT_IDENTIFIER_RE.pattern, v11c.IDENTIFIER_RE.pattern)
        self.assertEqual(ula.PILOT_UNIX_NAME_RE.pattern, v11c.UNIX_NAME_RE.pattern)
        self.assertEqual(ula.HOST_ID_RE.pattern, v11c.PILOT_HOST_ID_RE.pattern)
        self.assertEqual(ula.SAFEGUARD_TRUST_OR_POLICY, v11c.SAFEGUARD_TRUST_OR_POLICY)
        self.assertEqual(ula.SAFEGUARD_DESTRUCTIVE, v11c.SAFEGUARD_DESTRUCTIVE)
        self.assertEqual(ula.SAFEGUARD_PRIVILEGE_SURFACE, v11c.SAFEGUARD_PRIVILEGE_SURFACE)
        self.assertEqual(ula.SAFEGUARD_MASS_BLAST_RADIUS, v11c.SAFEGUARD_MASS_BLAST_RADIUS)
        self.assertEqual(ula.SAFEGUARD_NON_OPTOUTABLE_CATEGORIES, v11c.SAFEGUARD_NON_OPTOUTABLE_CATEGORIES)
        self.assertEqual(ula.SAFEGUARD_OPTOUTABLE_CATEGORIES, v11c.SAFEGUARD_OPTOUTABLE_CATEGORIES)
        self.assertEqual(ula.SAFEGUARD_R9_CATEGORIES, v11c.SAFEGUARD_R9_CATEGORIES)
        self.assertEqual(ula.SAFEGUARD_DEFAULT_MAX_CHANGED_ENTRIES, v11c.SAFEGUARD_DEFAULT_MAX_CHANGED_ENTRIES)
        self.assertEqual(ula.SAFEGUARD_DEFAULT_MAX_CHANGED_DOMAINS, v11c.SAFEGUARD_DEFAULT_MAX_CHANGED_DOMAINS)
        self.assertEqual(ula.SAFEGUARD_MAX_CHANGED_ENTRIES_CAP, v11c.SAFEGUARD_MAX_CHANGED_ENTRIES_CAP)
        self.assertEqual(ula.SAFEGUARD_MAX_CHANGED_DOMAINS_CAP, v11c.SAFEGUARD_MAX_CHANGED_DOMAINS_CAP)
        self.assertEqual(ula.SAFEGUARD_MAX_POLICY_BYTES, v11c.SAFEGUARD_MAX_POLICY_BYTES)
        self.assertEqual(ula.SAFEGUARD_POLICY_KEYS, v11c.SAFEGUARD_POLICY_KEYS)

    def test_inspect_reports_pilot_allowlist_and_accepts_capsule_surface_and_optional_lists(self) -> None:
        pa = {
            **PILOT_ALLOWLIST,
            "allowed_absent_prefixes": [".claude/skills/legacy-ade"],
            "allowed_writer_patterns": [".claude/skills/paseo*"],
        }
        self.fx.write_device_config(pilot_allowlist=pa)
        self.assertEqual(run(self.fx.job_argv("install"))[0], 0)
        rc, out, _err = run(["inspect"])
        self.assertEqual(rc, 0)
        rep = json.loads(out)
        self.assertTrue(rep["u2a_ready"])
        self.assertTrue(rep["pilot_allowlist_present"])
        self.assertEqual(len(rep["pilot_allowlist_sha256"]), 64)
        self.assertEqual(rep["pilot_allowlist_owner_user"], PILOT_ALLOWLIST["owner_user"])

    def test_empty_optional_lists_and_safe_unicode_match_validator_parity(self) -> None:
        dv = import_real_validator()
        self.assertIsNotNone(dv)
        v11_spec = importlib.util.spec_from_file_location("_ula_v11c_sha_parity", REPO / "tools" / "v11_contract.py")
        assert v11_spec is not None and v11_spec.loader is not None
        v11c = importlib.util.module_from_spec(v11_spec)
        sys.modules["_ula_v11c_sha_parity"] = v11c
        v11_spec.loader.exec_module(v11c)
        for pa in (
            dict(PILOT_ALLOWLIST),
            {**PILOT_ALLOWLIST, "allowed_absent_prefixes": [], "allowed_writer_patterns": []},
            {
                **PILOT_ALLOWLIST,
                "allowed_absent_prefixes": [".claude/skills/legacy-ade"],
                "allowed_writer_patterns": [".claude/skills/paseo*"],
            },
            {**PILOT_ALLOWLIST, "allowed_dest_prefixes": [".config/caf\u00e9"]},
        ):
            with self.subTest(pa=pa):
                raw = canonical({**DEVICE_CONFIG, "pilot_allowlist": pa})
                dv.DeviceConfig.from_bytes(raw)
                ula.parse_device_config(raw)
                expected_sha = hashlib.sha256(v11c.PilotAllowlist.from_doc(pa).canonical_bytes()).hexdigest()
                self.fx.write_device_config(pilot_allowlist=pa)
                self.assertEqual(run(self.fx.job_argv("install", "--replace"))[0], 0)
                rc, out, _err = run(["inspect"])
                self.assertEqual(rc, 0)
                rep = json.loads(out)
                self.assertEqual(rep["pilot_allowlist_sha256"], expected_sha)

    def test_domain_length_64_accepted_and_65_refused_through_install_and_inspect(self) -> None:
        dv = import_real_validator()
        self.assertIsNotNone(dv)
        pa64 = {**PILOT_ALLOWLIST, "allowed_domains": ["a" * 64]}
        dv.DeviceConfig.from_bytes(canonical({**DEVICE_CONFIG, "pilot_allowlist": pa64}))
        self.fx.write_device_config(pilot_allowlist=pa64)
        self.assertEqual(run(self.fx.job_argv("install"))[0], 0)
        rc, out, _err = run(["inspect"])
        self.assertEqual(rc, 0)
        self.assertTrue(json.loads(out)["u2a_ready"])

        pa65 = {**PILOT_ALLOWLIST, "allowed_domains": ["a" * 65]}
        with self.assertRaises(dv.DeviceValidateError):
            dv.DeviceConfig.from_bytes(canonical({**DEVICE_CONFIG, "pilot_allowlist": pa65}))
        self.fx.write_device_config(pilot_allowlist=pa65)
        rc_i, _out_i, err_i = run(self.fx.job_argv("install", "--replace"))
        self.assertEqual((rc_i, refusal_code(err_i)), (1, "device_config_invalid"))
        rc_insp, out_insp, _err_insp = run(["inspect"])
        self.assertEqual(rc_insp, 1)
        rep = json.loads(out_insp)
        self.assertFalse(rep["u2a_ready"])
        self.assertIn("device_config_invalid", [f["code"] for f in rep["findings"]])

    def test_inspect_includes_pilot_allowlist_owner_user_when_plist_missing_or_invalid(self) -> None:
        rc, out, _err = run(["inspect"])
        self.assertEqual(rc, 1)
        rep = json.loads(out)
        self.assertIn("pilot_allowlist_owner_user", rep)
        self.assertIsNone(rep["pilot_allowlist_owner_user"])
        self.assertFalse(rep["pilot_allowlist_present"])
        self.assertIsNone(rep["pilot_allowlist_sha256"])

        os.makedirs(self.fx.home + "/Library/LaunchAgents", mode=0o700, exist_ok=True)
        self.fx.write(self.fx.plist_path(), "not-a-plist", 0o600)
        rc2, out2, _err2 = run(["inspect"])
        self.assertEqual(rc2, 1)
        rep2 = json.loads(out2)
        self.assertIn("pilot_allowlist_owner_user", rep2)
        self.assertIsNone(rep2["pilot_allowlist_owner_user"])
        self.assertFalse(rep2["pilot_allowlist_present"])
        self.assertIsNone(rep2["pilot_allowlist_sha256"])

    def test_missing_pilot_allowlist_blocks_install_and_u2a_ready(self) -> None:
        doc = {k: v for k, v in DEVICE_CONFIG.items() if k != "pilot_allowlist"}
        self.fx.write_bytes(self.fx.state + "/device-config.json", canonical(doc), 0o600)
        rc, _out, err = run(self.fx.job_argv("install"))
        self.assertEqual((rc, refusal_code(err)), (1, "pin_pilot_allowlist_missing"))

    def test_mismatched_pilot_allowlist_owner_user_blocks_install(self) -> None:
        other = "otheruser" if PILOT_ALLOWLIST["owner_user"] != "otheruser" else "altuser"
        self.fx.write_device_config(pilot_allowlist={**PILOT_ALLOWLIST, "owner_user": other})
        rc, _out, err = run(self.fx.job_argv("install"))
        self.assertEqual((rc, refusal_code(err)), (1, "pilot_allowlist_owner_mismatch"))

    def test_invalid_or_e9_forbidden_pilot_allowlist_rejected(self) -> None:
        dv = import_real_validator()
        self.assertIsNotNone(dv)
        bad_cases = (
            {**PILOT_ALLOWLIST, "host_id": "other-host"},
            {**PILOT_ALLOWLIST, "owner_user": "root"},
            {**PILOT_ALLOWLIST, "allowed_domains": ["device-trust"]},
            {**PILOT_ALLOWLIST, "allowed_kinds": ["service"]},
            {**PILOT_ALLOWLIST, "allowed_dest_prefixes": [".aws"]},
            {**PILOT_ALLOWLIST, "allowed_dest_prefixes": [".claude"]},
            {**PILOT_ALLOWLIST, "allowed_dest_prefixes": [".config/ade-capsule", ".config/ade-capsule/sub"]},
            {**PILOT_ALLOWLIST, "allowed_dest_prefixes": [".config/z", ".config/a"]},
            {**PILOT_ALLOWLIST, "allowed_dest_prefixes": [".config/ade\u202ecapsule"]},
            {**PILOT_ALLOWLIST, "allowed_dest_prefixes": [".config/ade\u200bcapsule"]},
        )
        for bad_pa in bad_cases:
            with self.subTest(bad_pa=bad_pa):
                raw = canonical({**DEVICE_CONFIG, "pilot_allowlist": bad_pa})
                with self.assertRaises(dv.DeviceValidateError):
                    dv.DeviceConfig.from_bytes(raw)
                with self.assertRaises(ula.LaunchAgentError) as cm:
                    ula.parse_device_config(raw)
                self.assertEqual(cm.exception.code, "device_config_invalid")


DEFAULT_SAFEGUARD_POLICY = {
    "disabled_categories": [],
    "max_changed_domains": ula.SAFEGUARD_DEFAULT_MAX_CHANGED_DOMAINS,
    "max_changed_entries": ula.SAFEGUARD_DEFAULT_MAX_CHANGED_ENTRIES,
    "r9_disclosure_acknowledged": False,
}


class SafeguardPolicyIntegrationTests(Base):
    """Verify Design A delegated AI SafeguardPolicy parity and consent-mode checks (2026-12-18 rulings)."""

    def _write_delegated_config(self, sp: object, *, include_disallow_flag: bool = False) -> None:
        doc = {k: v for k, v in DEVICE_CONFIG.items() if k != "disallow_standing_grants"}
        if include_disallow_flag:
            doc["disallow_standing_grants"] = False
        doc["safeguard_policy"] = sp
        self.fx.write_bytes(self.fx.state + "/device-config.json", canonical(doc), 0o600)

    def test_delegated_default_safeguard_policy_is_u2a_ready_and_runs(self) -> None:
        self._write_delegated_config(dict(DEFAULT_SAFEGUARD_POLICY))
        rc_r, out_r, _err_r = run(self.fx.job_argv("render"))
        self.assertEqual(rc_r, 0)
        self.assertIn("<plist", out_r)
        rc_i, _out_i, _err_i = run(self.fx.job_argv("install"))
        self.assertEqual(rc_i, 0)
        rc_s, out_s, _err_s = run(["inspect"])
        self.assertEqual(rc_s, 0)
        rep = json.loads(out_s)
        self.assertTrue(rep["u2a_ready"])
        self.assertEqual(rep["consent_mode"], "delegated_safeguards")
        self.assertFalse(rep["pins"]["disallow_standing_grants"])
        self.assertTrue(rep["safeguard_policy_present"])
        self.assertEqual(len(rep["safeguard_policy_sha256"]), 64)
        self.assertFalse(rep["safeguard_policy_opt_out_active"])
        self.assertEqual(rep["safeguard_policy_disabled_categories"], [])
        self.assertFalse(rep["safeguard_policy_r9_disclosure_active"])
        with open(self.fx.record_dir + "/" + ula.RECORD_FILE, encoding="utf-8") as fh:
            records = [json.loads(line) for line in fh]
        inst = records[-1]
        self.assertEqual(inst["event"], "installed")
        self.assertEqual(inst["consent_mode"], "delegated_safeguards")
        self.assertTrue(inst["safeguard_policy_present"])
        self.assertEqual(inst["safeguard_policy_sha256"], rep["safeguard_policy_sha256"])
        self.assertFalse(inst["safeguard_policy_opt_out_active"])
        self.assertEqual(inst["safeguard_policy_disabled_categories"], [])
        self.assertFalse(inst["safeguard_policy_r9_disclosure_active"])
        self.assertEqual(inst["consent_policy_observation"], "post_install_audit")
        self.fx.commit_generation()
        rc_run, _out_run, _err_run = run(self.fx.job_argv("run-once"))
        self.assertEqual(rc_run, 0)
        with open(self.fx.record_dir + "/" + ula.RECORD_FILE, encoding="utf-8") as fh:
            run_records = [json.loads(line) for line in fh]
        applied = run_records[-1]
        self.assertEqual(applied["event"], "apply_user")
        self.assertTrue(applied["pins_verified"])
        self.assertEqual(applied["consent_mode"], "delegated_safeguards")
        self.assertTrue(applied["safeguard_policy_present"])
        self.assertEqual(applied["safeguard_policy_sha256"], rep["safeguard_policy_sha256"])
        self.assertFalse(applied["safeguard_policy_opt_out_active"])
        self.assertEqual(applied["safeguard_policy_disabled_categories"], [])
        self.assertFalse(applied["safeguard_policy_r9_disclosure_active"])
        self.assertEqual(applied["consent_policy_observation"], "preflight")

    def test_delegated_opt_out_and_r9_disclosure_surfaced_in_inspect_and_record(self) -> None:
        sp_mass = {
            "disabled_categories": ["mass_blast_radius"],
            "max_changed_domains": 64,
            "max_changed_entries": 1000,
            "r9_disclosure_acknowledged": False,
        }
        self._write_delegated_config(sp_mass, include_disallow_flag=True)
        self.assertEqual(run(self.fx.job_argv("install"))[0], 0)
        rc, out, _err = run(["inspect"])
        self.assertEqual(rc, 0)
        rep = json.loads(out)
        self.assertTrue(rep["u2a_ready"])
        self.assertEqual(rep["consent_mode"], "delegated_safeguards")
        self.assertTrue(rep["safeguard_policy_present"])
        self.assertTrue(rep["safeguard_policy_opt_out_active"])
        self.assertEqual(rep["safeguard_policy_disabled_categories"], ["mass_blast_radius"])
        self.assertFalse(rep["safeguard_policy_r9_disclosure_active"])

        sp_r9 = {
            "disabled_categories": ["destructive_delete_or_overwrite", "privilege_or_persistence_surface"],
            "max_changed_domains": 1,
            "max_changed_entries": 1,
            "r9_disclosure_acknowledged": True,
        }
        self._write_delegated_config(sp_r9)
        self.assertEqual(run(self.fx.job_argv("install", "--replace"))[0], 0)
        rc2, out2, _err2 = run(["inspect"])
        self.assertEqual(rc2, 0)
        rep2 = json.loads(out2)
        self.assertTrue(rep2["u2a_ready"])
        self.assertTrue(rep2["safeguard_policy_opt_out_active"])
        self.assertEqual(
            rep2["safeguard_policy_disabled_categories"],
            ["destructive_delete_or_overwrite", "privilege_or_persistence_surface"],
        )
        self.assertTrue(rep2["safeguard_policy_r9_disclosure_active"])
        with open(self.fx.record_dir + "/" + ula.RECORD_FILE, encoding="utf-8") as fh:
            records = [json.loads(line) for line in fh]
        inst2 = records[-1]
        self.assertEqual(inst2["event"], "installed")
        self.assertEqual(inst2["consent_mode"], "delegated_safeguards")
        self.assertTrue(inst2["safeguard_policy_present"])
        self.assertEqual(inst2["safeguard_policy_sha256"], rep2["safeguard_policy_sha256"])
        self.assertTrue(inst2["safeguard_policy_opt_out_active"])
        self.assertEqual(
            inst2["safeguard_policy_disabled_categories"],
            ["destructive_delete_or_overwrite", "privilege_or_persistence_surface"],
        )
        self.assertTrue(inst2["safeguard_policy_r9_disclosure_active"])
        self.assertEqual(inst2["consent_policy_observation"], "post_install_audit")

    def test_run_once_records_preflight_policy_switch_preview_safeguard_eval_and_unknown_on_failure(self) -> None:
        # Install in strict mode first; verify install record has strict_per_change and no safeguard_policy_sha256.
        self.assertEqual(run(self.fx.job_argv("install", "--pending-release-dir", self.fx.pending))[0], 0)
        with open(self.fx.record_dir + "/" + ula.RECORD_FILE, encoding="utf-8") as fh:
            inst = [json.loads(line) for line in fh][-1]
        self.assertEqual(inst["consent_mode"], "strict_per_change")
        self.assertFalse(inst["safeguard_policy_present"])
        self.assertIsNone(inst["safeguard_policy_sha256"])
        self.assertFalse(inst["safeguard_policy_opt_out_active"])
        self.assertEqual(inst["safeguard_policy_disabled_categories"], [])
        self.assertFalse(inst["safeguard_policy_r9_disclosure_active"])
        self.assertEqual(inst["consent_policy_observation"], "post_install_audit")

        # Commit generation, then switch device-config.json to delegated mode with all 3 opt-outs + R9 ack.
        self.fx.commit_generation()
        sp_all = {
            "disabled_categories": [
                "destructive_delete_or_overwrite",
                "mass_blast_radius",
                "privilege_or_persistence_surface",
            ],
            "max_changed_domains": 64,
            "max_changed_entries": 1000,
            "r9_disclosure_acknowledged": True,
        }
        self._write_delegated_config(sp_all)
        expected_sha = ula._sha256(ula._safeguard_policy_canonical_bytes(sp_all))
        preview_with_eval = {
            "status": "previewed",
            "persisted": False,
            "preview_only": True,
            "nonce": None,
            "briefing_sha256": "a" * 64,
            "safeguard_evaluation": {
                "triggered": True,
                "categories": ["destructive_delete_or_overwrite"],
                "findings": [{"category": "destructive_delete_or_overwrite", "summary": "removes managed file"}],
            },
        }
        self.fx.config(
            apply_user_stdout={"status": "applied", "generation": "g1"},
            preview_stdout=preview_with_eval,
        )
        rc, _out, _err = run(self.fx.job_argv("run-once", "--pending-release-dir", self.fx.pending))
        self.assertEqual(rc, 0)
        with open(self.fx.record_dir + "/" + ula.RECORD_FILE, encoding="utf-8") as fh:
            records = [json.loads(line) for line in fh]
        apply_rec, prev_rec = records[-2], records[-1]
        for rec in (apply_rec, prev_rec):
            self.assertTrue(rec["pins_verified"])
            self.assertEqual(rec["consent_mode"], "delegated_safeguards")
            self.assertTrue(rec["safeguard_policy_present"])
            self.assertEqual(rec["safeguard_policy_sha256"], expected_sha)
            self.assertTrue(rec["safeguard_policy_opt_out_active"])
            self.assertEqual(rec["safeguard_policy_disabled_categories"], sp_all["disabled_categories"])
            self.assertTrue(rec["safeguard_policy_r9_disclosure_active"])
            self.assertEqual(rec["consent_policy_observation"], "preflight")
        self.assertEqual(apply_rec["event"], "apply_user")
        self.assertEqual(prev_rec["event"], "preview_halt_needs_owner")
        self.assertEqual(prev_rec["halt_status"], "needs-owner")
        self.assertFalse(prev_rec["nonce_issued"])
        self.assertTrue(prev_rec["state_unchanged_verified"])

        # Corrupt device-config.json -> preflight fails -> unverified state stays unknown (`None`), never claimed.
        self.fx.write_bytes(self.fx.state + "/device-config.json", b"{corrupt", 0o600)
        rc_fail, _out_f, _err_f = run(self.fx.job_argv("run-once"))
        self.assertEqual(rc_fail, 1)
        with open(self.fx.record_dir + "/" + ula.RECORD_FILE, encoding="utf-8") as fh:
            fail_rec = [json.loads(line) for line in fh][-1]
        self.assertEqual(fail_rec["event"], "integrity_failure")
        for key in (
            "consent_mode",
            "safeguard_policy_present",
            "safeguard_policy_sha256",
            "safeguard_policy_opt_out_active",
            "safeguard_policy_disabled_categories",
            "safeguard_policy_r9_disclosure_active",
            "consent_policy_observation",
        ):
            self.assertIsNone(fail_rec[key], f"unverified state must leave {key}=None")

    def test_strict_per_change_with_or_without_default_safeguard_policy_and_unpinned_refusal(self) -> None:
        self.fx.write_device_config(safeguard_policy=dict(DEFAULT_SAFEGUARD_POLICY))
        self.assertEqual(run(self.fx.job_argv("install"))[0], 0)
        rc, out, _err = run(["inspect"])
        self.assertEqual(rc, 0)
        rep = json.loads(out)
        self.assertTrue(rep["u2a_ready"])
        self.assertEqual(rep["consent_mode"], "strict_per_change")
        self.assertTrue(rep["safeguard_policy_present"])
        self.assertFalse(rep["safeguard_policy_opt_out_active"])

        # Dropping disallow_standing_grants WITHOUT pinning safeguard_policy still fails closed on both inspect and install.
        self.fx.write_device_config(disallow_standing_grants=False)
        rc2, out2, _err2 = run(["inspect"])
        self.assertEqual(rc2, 1)
        rep2 = json.loads(out2)
        self.assertFalse(rep2["u2a_ready"])
        self.assertIsNone(rep2["consent_mode"])
        self.assertFalse(rep2["safeguard_policy_present"])
        self.assertIn("pin_disallow_standing_grants_missing", [f["code"] for f in rep2["findings"]])
        rc_i, _out_i, err_i = run(self.fx.job_argv("install", "--replace"))
        self.assertEqual((rc_i, refusal_code(err_i)), (1, "pin_disallow_standing_grants_missing"))

    def test_inspect_includes_safeguard_fields_when_plist_missing_or_invalid(self) -> None:
        rc, out, _err = run(["inspect"])
        self.assertEqual(rc, 1)
        rep = json.loads(out)
        self.assertIsNone(rep["consent_mode"])
        self.assertFalse(rep["safeguard_policy_present"])
        self.assertIsNone(rep["safeguard_policy_sha256"])
        self.assertFalse(rep["safeguard_policy_opt_out_active"])
        self.assertEqual(rep["safeguard_policy_disabled_categories"], [])
        self.assertFalse(rep["safeguard_policy_r9_disclosure_active"])

        os.makedirs(self.fx.home + "/Library/LaunchAgents", mode=0o700, exist_ok=True)
        self.fx.write(self.fx.plist_path(), "not-a-plist", 0o600)
        rc2, out2, _err2 = run(["inspect"])
        self.assertEqual(rc2, 1)
        rep2 = json.loads(out2)
        self.assertIsNone(rep2["consent_mode"])
        self.assertFalse(rep2["safeguard_policy_present"])
        self.assertEqual(rep2["safeguard_policy_disabled_categories"], [])

    def test_invalid_safeguard_policy_variants_rejected(self) -> None:
        base_delegated = {k: v for k, v in DEVICE_CONFIG.items() if k != "disallow_standing_grants"}
        bad_cases = [
            ({**base_delegated, "safeguard_policy": None}, "invalid safeguard_policy key set"),
            ({**base_delegated, "safeguard_policy": "default"}, "invalid safeguard_policy key set"),
            ({**base_delegated, "safeguard_policy": {"disabled_categories": []}}, "invalid safeguard_policy key set"),
            ({**base_delegated, "safeguard_policy": {**DEFAULT_SAFEGUARD_POLICY, "extra": 1}}, "invalid safeguard_policy key set"),
            ({**base_delegated, "safeguard_policy": {**DEFAULT_SAFEGUARD_POLICY, "disabled_categories": "mass_blast_radius"}}, "malformed safeguard_policy.disabled_categories"),
            ({**base_delegated, "safeguard_policy": {**DEFAULT_SAFEGUARD_POLICY, "disabled_categories": [123]}}, "malformed safeguard_policy.disabled_categories"),
            (
                {
                    **base_delegated,
                    "safeguard_policy": {
                        **DEFAULT_SAFEGUARD_POLICY,
                        "disabled_categories": ["mass_blast_radius", "destructive_delete_or_overwrite"],
                        "r9_disclosure_acknowledged": True,
                    },
                },
                "unsorted or duplicate entries",
            ),
            (
                {
                    **base_delegated,
                    "safeguard_policy": {
                        **DEFAULT_SAFEGUARD_POLICY,
                        "disabled_categories": ["mass_blast_radius", "mass_blast_radius"],
                    },
                },
                "unsorted or duplicate entries",
            ),
            (
                {
                    **base_delegated,
                    "safeguard_policy": {
                        **DEFAULT_SAFEGUARD_POLICY,
                        "disabled_categories": ["trust_or_policy_boundary"],
                        "r9_disclosure_acknowledged": True,
                    },
                },
                "non-opt-outable R1/R7",
            ),
            (
                {
                    **base_delegated,
                    "safeguard_policy": {
                        **DEFAULT_SAFEGUARD_POLICY,
                        "disabled_categories": ["unknown_category"],
                    },
                },
                "unknown safeguard_policy category",
            ),
            ({**base_delegated, "safeguard_policy": {**DEFAULT_SAFEGUARD_POLICY, "max_changed_entries": True}}, "out-of-range safeguard_policy.max_changed_entries"),
            ({**base_delegated, "safeguard_policy": {**DEFAULT_SAFEGUARD_POLICY, "max_changed_entries": 0}}, "out-of-range safeguard_policy.max_changed_entries"),
            ({**base_delegated, "safeguard_policy": {**DEFAULT_SAFEGUARD_POLICY, "max_changed_entries": 1001}}, "out-of-range safeguard_policy.max_changed_entries"),
            ({**base_delegated, "safeguard_policy": {**DEFAULT_SAFEGUARD_POLICY, "max_changed_entries": 10.0}}, "out-of-range safeguard_policy.max_changed_entries"),
            ({**base_delegated, "safeguard_policy": {**DEFAULT_SAFEGUARD_POLICY, "max_changed_domains": False}}, "out-of-range safeguard_policy.max_changed_domains"),
            ({**base_delegated, "safeguard_policy": {**DEFAULT_SAFEGUARD_POLICY, "max_changed_domains": 0}}, "out-of-range safeguard_policy.max_changed_domains"),
            ({**base_delegated, "safeguard_policy": {**DEFAULT_SAFEGUARD_POLICY, "max_changed_domains": 65}}, "out-of-range safeguard_policy.max_changed_domains"),
            ({**base_delegated, "safeguard_policy": {**DEFAULT_SAFEGUARD_POLICY, "r9_disclosure_acknowledged": 0}}, "non-boolean safeguard_policy.r9_disclosure_acknowledged"),
            ({**base_delegated, "safeguard_policy": {**DEFAULT_SAFEGUARD_POLICY, "r9_disclosure_acknowledged": True}}, "while no R9 safeguard category is disabled"),
            (
                {
                    **base_delegated,
                    "safeguard_policy": {
                        **DEFAULT_SAFEGUARD_POLICY,
                        "disabled_categories": ["mass_blast_radius"],
                        "r9_disclosure_acknowledged": True,
                    },
                },
                "while no R9 safeguard category is disabled",
            ),
            (
                {
                    **base_delegated,
                    "safeguard_policy": {
                        **DEFAULT_SAFEGUARD_POLICY,
                        "disabled_categories": ["destructive_delete_or_overwrite"],
                        "r9_disclosure_acknowledged": False,
                    },
                },
                "without r9_disclosure_acknowledged=true",
            ),
            (
                {
                    **base_delegated,
                    "safeguard_policy": {
                        **DEFAULT_SAFEGUARD_POLICY,
                        "disabled_categories": ["privilege_or_persistence_surface"],
                        "r9_disclosure_acknowledged": False,
                    },
                },
                "without r9_disclosure_acknowledged=true",
            ),
            (
                {
                    **base_delegated,
                    "max_schema_version": 9,
                    "require_complete_display": False,
                    "pilot_allowlist": None,
                    "safeguard_policy": dict(DEFAULT_SAFEGUARD_POLICY),
                },
                "pins safeguard_policy below schema 11",
            ),
            (
                {
                    **DEVICE_CONFIG,
                    "disallow_standing_grants": True,
                    "safeguard_policy": {
                        **DEFAULT_SAFEGUARD_POLICY,
                        "disabled_categories": ["mass_blast_radius"],
                    },
                },
                "while disallow_standing_grants is true",
            ),
        ]
        dv = import_real_validator()
        self.assertIsNotNone(dv)
        # Strip pilot_allowlist from the schema-9 test so we specifically exercise the schema-version safeguard check.
        bad_cases[-2][0].pop("pilot_allowlist")
        for bad_doc, expected_msg in bad_cases:
            with self.subTest(bad_doc=bad_doc, expected_msg=expected_msg):
                raw = canonical(bad_doc)
                with self.assertRaises(dv.DeviceValidateError):
                    dv.DeviceConfig.from_bytes(raw)
                with self.assertRaises(ula.LaunchAgentError) as cm:
                    ula.parse_device_config(raw)
                self.assertEqual(cm.exception.code, "device_config_invalid")
                self.assertIn(expected_msg, str(cm.exception))

        # Duplicate JSON keys inside safeguard_policy are refused by both parsers.
        base_raw = canonical({**base_delegated, "safeguard_policy": dict(DEFAULT_SAFEGUARD_POLICY)}).decode("utf-8")
        dup_raw = base_raw.replace('"disabled_categories":[]', '"disabled_categories":[],"disabled_categories":[]', 1).encode("utf-8")
        with self.assertRaises(dv.DeviceValidateError):
            dv.DeviceConfig.from_bytes(dup_raw)
        with self.assertRaises(ula.LaunchAgentError) as cm_dup:
            ula.parse_device_config(dup_raw)
        self.assertEqual(cm_dup.exception.code, "device_config_invalid")

        # Invalid safeguard_policy on disk blocks install fail-closed.
        bad_install_doc = {
            **base_delegated,
            "safeguard_policy": {
                **DEFAULT_SAFEGUARD_POLICY,
                "disabled_categories": ["trust_or_policy_boundary"],
                "r9_disclosure_acknowledged": True,
            },
        }
        self.fx.write_bytes(self.fx.state + "/device-config.json", canonical(bad_install_doc), 0o600)
        rc_bad, _out_bad, err_bad = run(self.fx.job_argv("install"))
        self.assertEqual((rc_bad, refusal_code(err_bad)), (1, "device_config_invalid"))

    def test_real_validator_device_config_accepts_delegated_safeguard_configs_in_parity(self) -> None:
        dv = import_real_validator()
        self.assertIsNotNone(dv)
        base_delegated = {k: v for k, v in DEVICE_CONFIG.items() if k != "disallow_standing_grants"}
        valid_cases = (
            {**base_delegated, "safeguard_policy": dict(DEFAULT_SAFEGUARD_POLICY)},
            {**base_delegated, "disallow_standing_grants": False, "safeguard_policy": dict(DEFAULT_SAFEGUARD_POLICY)},
            {
                **base_delegated,
                "safeguard_policy": {
                    "disabled_categories": ["mass_blast_radius"],
                    "max_changed_domains": 64,
                    "max_changed_entries": 1000,
                    "r9_disclosure_acknowledged": False,
                },
            },
            {
                **base_delegated,
                "safeguard_policy": {
                    "disabled_categories": ["destructive_delete_or_overwrite", "privilege_or_persistence_surface"],
                    "max_changed_domains": 1,
                    "max_changed_entries": 1,
                    "r9_disclosure_acknowledged": True,
                },
            },
            {**DEVICE_CONFIG, "safeguard_policy": dict(DEFAULT_SAFEGUARD_POLICY)},
        )
        for doc in valid_cases:
            with self.subTest(doc=doc["safeguard_policy"], disallow=doc.get("disallow_standing_grants")):
                raw = canonical(doc)
                real_cfg = dv.DeviceConfig.from_bytes(raw)
                parsed = ula.parse_device_config(raw)
                self.assertIsNotNone(real_cfg.safeguard_policy)
                self.assertEqual(
                    ula._safeguard_policy_canonical_bytes(parsed["safeguard_policy"]),
                    real_cfg.safeguard_policy.canonical_bytes(),
                )
                self.assertEqual(
                    ula._sha256(ula._safeguard_policy_canonical_bytes(parsed["safeguard_policy"])),
                    hashlib.sha256(real_cfg.safeguard_policy.canonical_bytes()).hexdigest(),
                )


if __name__ == "__main__":
    unittest.main()
