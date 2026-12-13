"""Hermetic unit tests for tests/evidence/device/vm_obs2_reboot_interrupt.py (no VM, no tart, no network).

Exercises the real Step 9 validator (`tools/tendcf_validate.py`), real embedded guest observer
(`GUEST_OBS2_OBSERVE_PY`), and real crash-boundary runner (`GUEST_BLOCKED_ACCEPT_PY`) inside a
local temp directory with simulated Tart power-offs (`SIGKILL` + changing `boot_session_uuid`)
and simulated separate-disk `st_dev`.
"""

from __future__ import annotations

import datetime
import hashlib
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

REPO = Path(__file__).resolve().parents[2]
EVDIR = REPO / "tests" / "evidence" / "device"
VMDIR = REPO / "deploy" / "darwin" / "state1-vm"
for _p in (str(EVDIR), str(VMDIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import lib  # noqa: E402
import state1_vm as drv  # noqa: E402
import vm_obs2_reboot_interrupt as obs2_vm  # noqa: E402
import vmssh  # noqa: E402

_REAL_POPEN = subprocess.Popen


class FakeStep9Guest:
    """Hermetic guest backed by a local tempdir running real tools/tendcf_validate.py."""

    def __init__(
        self,
        root: Path,
        *,
        releases_dir: Path,
        misbehave: str | None = None,
    ) -> None:
        self.root = root
        self.work_root = root / "work"
        self.anchor_vol = root / "anchor_vol"
        self.etc_tendcf = root / "etc_tendcf"
        self.releases_dir = releases_dir
        self.tools_dir = REPO / "tools"
        self.work_root.mkdir(parents=True, mode=0o700, exist_ok=True)
        self.anchor_vol.mkdir(parents=True, mode=0o700, exist_ok=True)
        self.etc_tendcf.mkdir(parents=True, mode=0o755, exist_ok=True)
        self.locator_file = self.etc_tendcf / "rollback-anchor.path"
        self.misbehave = misbehave
        self.boot_counter = 1
        self.poweroff_count = 0
        self.running = True
        self.active_blocked_proc: subprocess.Popen[bytes] | None = None

    @property
    def boot_uuid(self) -> str:
        if self.misbehave == "same_boot_uuid":
            return "00000000-0000-4000-8000-000000000001"
        return f"00000000-0000-4000-8000-{self.boot_counter:012d}"

    def map_path(self, guest_path: str) -> str:
        if guest_path == obs2_vm.ANCHOR_LOCATOR_PATH:
            return str(self.locator_file)
        if guest_path.startswith(f"{obs2_vm.GUEST_WORK_ROOT}/stage/tools"):
            rel = guest_path[len(f"{obs2_vm.GUEST_WORK_ROOT}/stage/tools") :].lstrip("/")
            return str(self.tools_dir / rel) if rel else str(self.tools_dir)
        if guest_path.startswith(f"{obs2_vm.GUEST_WORK_ROOT}/stage/releases"):
            rel = guest_path[len(f"{obs2_vm.GUEST_WORK_ROOT}/stage/releases") :].lstrip("/")
            return str(self.releases_dir / rel) if rel else str(self.releases_dir)
        if guest_path.startswith(obs2_vm.GUEST_WORK_ROOT):
            rel = guest_path[len(obs2_vm.GUEST_WORK_ROOT) :].lstrip("/")
            return str(self.work_root / rel) if rel else str(self.work_root)
        if guest_path.startswith(obs2_vm.ANCHOR_VOLUME_MOUNT):
            rel = guest_path[len(obs2_vm.ANCHOR_VOLUME_MOUNT) :].lstrip("/")
            return str(self.anchor_vol / rel) if rel else str(self.anchor_vol)
        return guest_path

    def _validate_env(self) -> dict[str, str]:
        env = dict(os.environ)
        env["TENDCF_ALLOW_SIMULATED_ANCHOR"] = "1"
        env["TENDCF_ANCHOR_LOCATOR_FILE"] = str(self.locator_file)
        return env

    def handle_rssh(
        self, _ctx: object, _t: object, argv: list[str], *, input_bytes: bytes | None = None, **_kw: object
    ) -> drv.Result:
        cmd = argv[2:] if argv[:2] == ["sudo", "-n"] else list(argv)

        # sysctl kern.bootsessionuuid
        if cmd == ["/usr/sbin/sysctl", "-n", "kern.bootsessionuuid"]:
            return drv.Result(0, self.boot_uuid + "\n", "")

        # mount check after reboot
        if len(cmd) >= 6 and cmd[1:5] == ["-I", "-S", "-B", "-c"] and "ismount" in cmd[5]:
            return drv.Result(0, "", "")

        # fullsync tree helper
        if (
            len(cmd) >= 6
            and cmd[1:5] == ["-I", "-S", "-B", "-"]
            and input_bytes == obs2_vm.GUEST_FULLSYNC_TREE_PY.encode("utf-8")
        ):
            return drv.Result(0, "", "")

        # format anchor disk
        if (
            len(cmd) >= 6
            and cmd[1:5] == ["-I", "-S", "-B", "-"]
            and input_bytes == obs2_vm.GUEST_FORMAT_ANCHOR_DISK_PY.encode("utf-8")
        ):
            return drv.Result(
                0,
                json.dumps(
                    {
                        "formatted": True,
                        "device": "/dev/disk4",
                        "size": obs2_vm.ANCHOR_DISK_BYTES,
                        "mount": obs2_vm.ANCHOR_VOLUME_MOUNT,
                        "uid": 0,
                        "mode": "0o755",
                        "dev": 999,
                    }
                )
                + "\n",
                "",
            )

        # write_guest_file
        if len(cmd) >= 7 and cmd[1:5] == ["-I", "-S", "-B", "-c"] and cmd[5] == obs2_vm.GUEST_WRITE_FILE_PY:
            dest = Path(self.map_path(cmd[6]))
            mode = int(cmd[7], 8)
            assert input_bytes is not None
            data = input_bytes
            if cmd[6] == obs2_vm.ANCHOR_LOCATOR_PATH:
                raw_anchor = data.decode("utf-8").strip()
                data = (self.map_path(raw_anchor) + "\n").encode("utf-8")
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(data)
            os.chmod(dest, mode)
            return drv.Result(0, "", "")

        # read-only observer
        if (
            len(cmd) >= 11
            and cmd[1:5] == ["-I", "-S", "-B", "-"]
            and input_bytes == obs2_vm.GUEST_OBS2_OBSERVE_PY.encode("utf-8")
        ):
            mapped_args = [self.map_path(a) for a in cmd[5:11]]
            r = subprocess.run(
                [sys.executable, "-I", "-S", "-B", "-", *mapped_args],
                input=obs2_vm.GUEST_OBS2_OBSERVE_PY.encode("utf-8"),
                capture_output=True,
                timeout=30,
            )
            if r.returncode != 0:
                return drv.Result(r.returncode, r.stdout.decode(), r.stderr.decode())
            doc = json.loads(r.stdout.decode("utf-8"))
            doc["boot_session_uuid"] = self.boot_uuid
            sdev = doc["store"].get("state_dev")
            if self.misbehave == "same_fs":
                doc["store"]["anchor_dev"] = sdev
                doc["store"]["separate_filesystem"] = False
            elif isinstance(sdev, int):
                doc["store"]["anchor_dev"] = sdev + 1
                doc["store"]["separate_filesystem"] = True
            return drv.Result(0, json.dumps(doc, sort_keys=True) + "\n", "")

        # tendcf_validate.py CLI
        if len(cmd) >= 7 and cmd[0] == "/usr/bin/env" and cmd[1].startswith("TENDCF_CFENGINE_BINDIR="):
            py_idx = 2
            assert cmd[py_idx + 1 : py_idx + 4] == ["-I", "-S", "-B"]
            val_args = list(cmd[py_idx + 5 :])
            mapped_val: list[str] = []
            i = 0
            while i < len(val_args):
                tok = val_args[i]
                if tok == "--":
                    # Replace real cf-agent invocation with a verified-policy-env python reader
                    # that reads TENDCF_VERIFIED_PROJECTION_FILE and writes the shared marker.
                    marker_host = self.map_path(obs2_vm.SHARED_CF_MARKER_PATH)
                    mapped_val.extend(
                        [
                            "--verified-policy-env",
                            "--",
                            sys.executable,
                            "-I",
                            "-S",
                            "-B",
                            "-c",
                            (
                                "import fcntl, os, pathlib, sys; "
                                "p = os.environ['TENDCF_VERIFIED_PROJECTION_FILE']; "
                                "w = os.environ['TENDCF_VERIFIED_WORKDIR']; "
                                "gp = getattr(fcntl, 'F_GETPATH', None); "
                                "fd = os.open(w, os.O_RDONLY | os.O_DIRECTORY); "
                                "canon = os.fsdecode(fcntl.fcntl(fd, gp, b'\\x00'*1024).split(b'\\x00', 1)[0]) if gp is not None else os.path.realpath(w); "
                                "os.close(fd); "
                                "pathlib.Path(sys.argv[1]).write_text(canon + '|' + pathlib.Path(p).read_text())"
                            ),
                            marker_host,
                        ]
                    )
                    break
                mapped_val.append(self.map_path(tok))
                i += 1
            run_env = self._validate_env()
            if mapped_val and mapped_val[0] == "run" and "--projection-out" in mapped_val:
                proj_dir = Path(mapped_val[mapped_val.index("--projection-out") + 1]).parent
                st_root = proj_dir / ".tendcf-run-staging"
                st_root.mkdir(mode=0o700, exist_ok=True)
                run_env["TENDCF_RUN_STAGING_ROOT"] = str(st_root)
            r = subprocess.run(
                [sys.executable, "-I", "-S", "-B", str(self.tools_dir / "tendcf_validate.py"), *mapped_val],
                capture_output=True,
                text=True,
                env=run_env,
                timeout=60,
            )
            return drv.Result(r.returncode, r.stdout, r.stderr)

        # in-place state-dir rollback helper (identity-preserving)
        if len(cmd) >= 8 and cmd[1:5] == ["-I", "-S", "-B", "-c"] and cmd[5] == obs2_vm.GUEST_INPLACE_ROLLBACK_PY:
            r = subprocess.run(
                [sys.executable, "-I", "-S", "-B", "-c", obs2_vm.GUEST_INPLACE_ROLLBACK_PY,
                 self.map_path(cmd[6]), self.map_path(cmd[7]), *cmd[8:]],
                capture_output=True,
                text=True,
                timeout=60,
            )
            return drv.Result(r.returncode, r.stdout, r.stderr)

        # Basic filesystem helpers
        if cmd[:2] == ["/bin/mkdir", "-p"]:
            for p in cmd[2:]:
                Path(self.map_path(p)).mkdir(parents=True, exist_ok=True)
            return drv.Result(0, "", "")
        if cmd[:1] == ["/bin/chmod"]:
            mode = int(cmd[1], 8)
            for p in cmd[2:]:
                Path(self.map_path(p)).chmod(mode)
            return drv.Result(0, "", "")
        if cmd[:2] == ["/bin/rm", "-f"]:
            for p in cmd[2:]:
                mp = Path(self.map_path(p))
                if mp.exists() or mp.is_symlink():
                    mp.unlink()
            return drv.Result(0, "", "")
        if cmd[:2] == ["/bin/rm", "-rf"]:
            for p in cmd[2:]:
                mp = Path(self.map_path(p))
                if mp.exists() or mp.is_symlink():
                    if mp.is_dir() and not mp.is_symlink():
                        shutil.rmtree(mp)
                    else:
                        mp.unlink()
            return drv.Result(0, "", "")
        if cmd[:2] == ["/bin/test", "-f"]:
            return drv.Result(0 if Path(self.map_path(cmd[2])).is_file() else 1, "", "")
        if cmd[:2] == ["/bin/cp", "-pRP"]:
            src = Path(self.map_path(cmd[2]))
            dst = Path(self.map_path(cmd[3]))
            shutil.copytree(src, dst, symlinks=True)
            return drv.Result(0, "", "")
        if cmd[:2] == ["/usr/bin/tar", "-C"]:
            return drv.Result(0, "", "")
        if cmd[:2] == ["/usr/sbin/chown", "-R"]:
            return drv.Result(0, "", "")
        if len(cmd) >= 2 and cmd[0].endswith("tendcf-install.sh") and cmd[1] == "install":
            return drv.Result(0, "installed\n", "")
        if cmd == [f"{drv.TENDCF_PREFIX}/bin/cf-agent", "--version"]:
            pin = json.loads((REPO / "overlay" / "fork.json").read_bytes())["core"]["commit"]
            return drv.Result(0, f"CFEngine Core 3.27.0 ({pin[:12]})\n", "")
        if cmd == ["/usr/bin/sw_vers"]:
            return drv.Result(0, "ProductName:\tmacOS\nProductVersion:\t27.2\nBuildVersion:\t27D1\n", "")
        raise AssertionError(f"unexpected guest command: {argv!r}")

    def popen_blocked(
        self, ssh_cmd: list[str], *args: Any, **kwargs: Any
    ) -> subprocess.Popen[Any]:
        if not (isinstance(ssh_cmd, list) and ssh_cmd and Path(ssh_cmd[0]).name == "ssh"):
            return _REAL_POPEN(ssh_cmd, *args, **kwargs)
        # vmssh.ssh_argv places the remote shell-quoted command as the final arg.
        # Recover the 8 arguments passed to GUEST_BLOCKED_ACCEPT_PY.
        import shlex

        remote = shlex.split(ssh_cmd[-1])
        # remote = ["sudo", "-n", guest_python, "-I", "-S", "-B", "-", <8 args...>]
        dash_idx = remote.index("-")
        raw_args = remote[dash_idx + 1 :]
        assert len(raw_args) == 8, f"expected 8 blocked-accept args, got {raw_args!r}"
        mapped = [
            self.map_path(raw_args[0]),
            self.map_path(raw_args[1]),
            self.map_path(raw_args[2]),
            self.map_path(raw_args[3]),
            self.map_path(raw_args[4]),
            self.map_path(raw_args[5]),
            raw_args[6],  # boundary name
            self.map_path(raw_args[7]),
        ]
        proc = _REAL_POPEN(
            [sys.executable, "-I", "-S", "-B", "-", *mapped],
            stdin=kwargs.get("stdin"),
            stdout=kwargs.get("stdout"),
            stderr=kwargs.get("stderr"),
            env=self._validate_env(),
        )
        self.active_blocked_proc = proc
        return proc

    def simulate_poweroff(self) -> None:
        self.poweroff_count += 1
        self.running = False
        if self.active_blocked_proc is not None and self.active_blocked_proc.poll() is None:
            self.active_blocked_proc.kill()
            self.active_blocked_proc.wait(timeout=10)
        self.active_blocked_proc = None

    def simulate_boot(self) -> None:
        self.running = True
        self.boot_counter += 1


class _FakeVmProc:
    def wait(self, _timeout: float | None = None) -> int:
        return 0

    def kill(self) -> None:
        return None


class _FakeDiskVm:
    def __init__(self, name: str, guest: FakeStep9Guest) -> None:
        self.name = name
        self.guest = guest
        self.proc: Any = _FakeVmProc()
        self.starts = 0

    def start(self, *, limit: int = drv.VM_CAP) -> None:
        del limit
        self.starts += 1
        self.guest.simulate_boot()

    def ip(self, wait: int = 120) -> str:
        del wait
        return "192.168.64.55"


class _FakeRunner:
    def __init__(
        self,
        guest: FakeStep9Guest,
        *,
        golden: str = "state1-golden",
        leftover_clone: bool = False,
    ) -> None:
        self.guest = guest
        self.golden = golden
        self.leftover_clone = leftover_clone
        self.clones: dict[str, dict[str, Any]] = {}
        self.tart_starts: list[list[str]] = []
        self.commands: list[list[str]] = []

    def run(
        self, argv: list[str], *, input_bytes: bytes | None = None, timeout: int = 60, env: Any = None, **_kw: Any
    ) -> drv.Result:
        del input_bytes, timeout, env
        self.commands.append(list(argv))
        if argv == ["/bin/ps", "-axww", "-o", "comm="]:
            return drv.Result(0, "", "")
        if argv == ["tart", "--version"]:
            return drv.Result(0, "2.31.2\n", "")
        if argv[:2] == ["tart", "list"]:
            entries = [{"Name": self.golden, "Source": "local", "Running": False}]
            for name, st in self.clones.items():
                entries.append({"Name": name, "Source": "local", "Running": st["Running"]})
            return drv.Result(0, json.dumps(entries), "")
        if len(argv) >= 4 and argv[:2] == ["tart", "clone"]:
            self.clones[argv[3]] = {"Running": False}
            return drv.Result(0, "", "")
        if len(argv) >= 3 and argv[:2] == ["tart", "stop"]:
            clone = argv[-1]
            if clone in self.clones:
                self.clones[clone]["Running"] = False
            self.guest.simulate_poweroff()
            return drv.Result(0, "", "")
        if len(argv) >= 3 and argv[:2] == ["tart", "ip"]:
            return drv.Result(0, "192.168.64.55\n", "")
        if len(argv) >= 3 and argv[:2] == ["tart", "delete"]:
            clone = argv[-1]
            if not self.leftover_clone:
                self.clones.pop(clone, None)
            return drv.Result(0, "", "")
        raise AssertionError(f"unexpected runner command: {argv!r}")

    def start(self, argv: list[str], *, log_path: Path, env: Any = None) -> _FakeVmProc:
        del log_path, env
        self.tart_starts.append(list(argv))
        clone = argv[-1]
        if clone in self.clones:
            self.clones[clone]["Running"] = True
        self.guest.simulate_boot()
        return _FakeVmProc()


class TestVmObs2RebootInterrupt(unittest.TestCase):
    def _run_scenarios(self, *, misbehave: str | None = None) -> tuple[lib.Recorder, FakeStep9Guest]:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            releases_dir = root / "releases"
            rel_meta = obs2_vm.build_tuf_releases(
                releases_dir,
                marker_path=obs2_vm.SHARED_CF_MARKER_PATH,
                now=datetime.datetime.now(datetime.timezone.utc),
            )
            guest = FakeStep9Guest(root, releases_dir=releases_dir, misbehave=misbehave)
            runner = _FakeRunner(guest)
            runner.clones["tendcf-check-obs2-test"] = {"Running": True}
            ctx = drv.Ctx(state_dir=root / "drv-state", runner=runner)
            vm = _FakeDiskVm("tendcf-check-obs2-test", guest)
            rec = lib.Recorder("vm-obs2-unit", [EVDIR / "vm_obs2_reboot_interrupt.py"], {"test": True})
            kh = root / "known_hosts"
            kh.write_text("192.168.64.55 ssh-ed25519 AAAA\n", encoding="utf-8")
            key = root / "id_ed25519"
            key.write_text("dummy\n", encoding="utf-8")
            target = vmssh.Target("192.168.64.55", str(kh), identity=str(key), no_agent=True)

            host = obs2_vm.Obs2VmHost(
                rec,
                ctx,
                vm,  # type: ignore[arg-type]
                kh,
                key,
                target,
                guest_stage=f"{obs2_vm.GUEST_WORK_ROOT}/stage",
                rel_meta=rel_meta,
                cf_agent_is_pinned=True,
                popen_cls=guest.popen_blocked,
                sleep_fn=lambda _s: None,
            )

            with (
                mock.patch.object(drv, "rssh", side_effect=guest.handle_rssh),
                mock.patch.object(drv, "wait_for_ssh", return_value=None),
            ):
                obs2_vm.scenarios(rec, host)
            return rec, guest

    def test_all_eleven_scenarios_pass_against_real_step9_validator(self) -> None:
        rec, guest = self._run_scenarios()
        names = [s["name"] for s in rec.doc["scenarios"]]
        self.assertEqual(
            names,
            [
                "accept-control",
                "accept-poweroff-before-anchor",
                "accept-poweroff-before-apply",
                "accept-poweroff-after-hwm",
                "accept-poweroff-after-current-swap",
                "accept-poweroff-before-publish",
                "accept-poweroff-after-return",
                "refuse-poweroff-before-anchor",
                "refuse-poweroff-after-return",
                "separate-disk-rollback-detection-and-recovery",
                "in-place-state-dir-rollback-identity-preserved",
            ],
        )
        # 9 power-offs: Scenarios 2..9 (8 crash boundaries) + Scenario 10a (rollback reboot)
        self.assertEqual(guest.poweroff_count, 9)
        failed = [
            (s["name"], c)
            for s in rec.doc["scenarios"]
            for c in s["checks"]
            if not c["ok"]
        ]
        self.assertEqual(failed, [], f"unexpected failures: {failed!r}")

    def test_misbehave_unchanged_boot_uuid_is_caught(self) -> None:
        rec, _guest = self._run_scenarios(misbehave="same_boot_uuid")
        boot_checks = [
            c
            for s in rec.doc["scenarios"]
            for c in s["checks"]
            if "kern.bootsessionuuid" in c["check"]
        ]
        self.assertEqual(len(boot_checks), 9)
        self.assertTrue(all(not c["ok"] for c in boot_checks))

    def test_misbehave_same_filesystem_anchor_is_caught(self) -> None:
        rec, _guest = self._run_scenarios(misbehave="same_fs")
        failed = [
            c["check"]
            for s in rec.doc["scenarios"]
            for c in s["checks"]
            if not c["ok"]
        ]
        self.assertTrue(len(failed) >= 10, f"expected same-fs failures across scenarios, got {failed!r}")

    def test_run_vm_obs2_end_to_end_and_disk_flag_and_cleanup(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            state_dir = root / "state"
            state_dir.mkdir(mode=0o700)
            (state_dir / "known_hosts").write_text("192.168.64.55 ssh-ed25519 AAAA\n", encoding="utf-8")
            key = state_dir / "id_ed25519"
            key.write_text("dummy\n", encoding="utf-8")
            image_path = VMDIR / "image.json"
            tarball = root / "cfengine.tar.gz"
            tarball.write_bytes(b"fake-tarball")
            sha_file = root / "cfengine.tar.gz.sha256"
            digest = hashlib.sha256(b"fake-tarball").hexdigest()
            sha_file.write_text(f"{digest}  cfengine.tar.gz\n", encoding="utf-8")

            releases_dir = root / "unit-releases"
            obs2_vm.build_tuf_releases(
                releases_dir,
                marker_path=obs2_vm.SHARED_CF_MARKER_PATH,
                now=datetime.datetime.now(datetime.timezone.utc),
            )
            guest = FakeStep9Guest(root / "guest", releases_dir=releases_dir)
            runner = _FakeRunner(guest)
            ctx = drv.Ctx(state_dir=state_dir, runner=runner)
            out_path = root / "out" / "obs2.json"

            with (
                mock.patch.object(drv, "check_owner_refusal", return_value=(None, None)),
                mock.patch.object(drv, "golden_usable", return_value=key),
                mock.patch.object(drv, "stage_renderer_bundle", return_value="/tmp/inst-stage"),
                mock.patch.object(drv, "rssh", side_effect=guest.handle_rssh),
                mock.patch.object(drv, "wait_for_ssh", return_value=None),
                mock.patch.object(obs2_vm.subprocess, "Popen", side_effect=guest.popen_blocked),
                mock.patch.object(obs2_vm.time, "sleep", return_value=None),
            ):
                rc = obs2_vm.run_vm_obs2(
                    ctx=ctx,
                    image_path=image_path,
                    tarball=tarball,
                    sha256_path=sha_file,
                    artifact_run=None,
                    out_path=out_path,
                )

            self.assertEqual(rc, 0)
            self.assertTrue(out_path.is_file())
            doc = json.loads(out_path.read_text(encoding="utf-8"))
            self.assertEqual(doc["summary"]["failed"], 0)
            self.assertTrue(doc["vm_cleanup"]["removed"])
            self.assertIsNone(doc["vm_cleanup"]["error"])
            self.assertTrue(doc["cf_agent_is_pinned_build"])
            # Initial boot + 9 cold reboots = 10 tart run invocations, ALL with sync=full on root and anchor disk
            self.assertEqual(len(runner.tart_starts), 10)
            for argv in runner.tart_starts:
                self.assertEqual(argv[:4], ["tart", "run", "--no-graphics", "--root-disk-opts=sync=full"])
                self.assertTrue(
                    argv[4].startswith("--disk=") and argv[4].endswith(":sync=full"),
                    f"expected --disk=...:sync=full, got {argv!r}",
                )
            # Tempdirs cleaned up
            self.assertEqual(list(state_dir.glob("obs2-work-*")), [])

    def test_remove_vm_failure_in_finally_still_deletes_temp_trees(self) -> None:
        """PR #155 R2 L3: a `remove_vm` error during final cleanup must not skip `shutil.rmtree(work_tmpdir)`."""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            state_dir = root / "state"
            state_dir.mkdir(mode=0o700)
            (state_dir / "known_hosts").write_text("192.168.64.55 ssh-ed25519 AAAA\n", encoding="utf-8")
            key = state_dir / "id_ed25519"
            key.write_text("dummy\n", encoding="utf-8")
            image_path = VMDIR / "image.json"
            tarball = root / "cfengine.tar.gz"
            tarball.write_bytes(b"fake-tarball")
            sha_file = root / "cfengine.tar.gz.sha256"
            digest = hashlib.sha256(b"fake-tarball").hexdigest()
            sha_file.write_text(f"{digest}  cfengine.tar.gz\n", encoding="utf-8")

            releases_dir = root / "unit-releases"
            obs2_vm.build_tuf_releases(
                releases_dir,
                marker_path=obs2_vm.SHARED_CF_MARKER_PATH,
                now=datetime.datetime.now(datetime.timezone.utc),
            )
            guest = FakeStep9Guest(root / "guest", releases_dir=releases_dir)
            runner = _FakeRunner(guest)
            ctx = drv.Ctx(state_dir=state_dir, runner=runner)

            seen_work_dirs: list[Path] = []

            def _interrupted_scenarios(_rec: Any, _host: Any) -> None:
                # The work tree exists (anchor disk + releases) at the moment the run is interrupted.
                seen_work_dirs.extend(state_dir.glob("obs2-work-*"))
                raise drv.Interrupted()

            def _failing_remove_vm(_ctx: Any, _name: str, _proc: Any = None) -> str:
                raise RuntimeError("simulated tart delete failure")

            with (
                mock.patch.object(drv, "check_owner_refusal", return_value=(None, None)),
                mock.patch.object(drv, "golden_usable", return_value=key),
                mock.patch.object(drv, "stage_renderer_bundle", return_value="/tmp/inst-stage"),
                mock.patch.object(drv, "rssh", side_effect=guest.handle_rssh),
                mock.patch.object(drv, "wait_for_ssh", return_value=None),
                mock.patch.object(obs2_vm.subprocess, "Popen", side_effect=guest.popen_blocked),
                mock.patch.object(obs2_vm.time, "sleep", return_value=None),
                mock.patch.object(obs2_vm, "scenarios", side_effect=_interrupted_scenarios),
                mock.patch.object(drv, "remove_vm", side_effect=_failing_remove_vm),
                self.assertRaises(RuntimeError),
            ):
                obs2_vm.run_vm_obs2(
                    ctx=ctx,
                    image_path=image_path,
                    tarball=tarball,
                    sha256_path=sha_file,
                    artifact_run=None,
                    out_path=root / "out" / "obs2.json",
                )
            self.assertEqual(len(seen_work_dirs), 1, "work tree must have existed when the run was interrupted")
            self.assertEqual(list(state_dir.glob("obs2-work-*")), [], "remove_vm failure must not leak the work tree")
            self.assertEqual(list(state_dir.glob("obs2-artifact-*")), [])

    def test_leftover_clone_fails_vm_cleanup_check(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            state_dir = root / "state"
            state_dir.mkdir(mode=0o700)
            (state_dir / "known_hosts").write_text("192.168.64.55 ssh-ed25519 AAAA\n", encoding="utf-8")
            key = state_dir / "id_ed25519"
            key.write_text("dummy\n", encoding="utf-8")
            image_path = VMDIR / "image.json"
            tarball = root / "cfengine.tar.gz"
            tarball.write_bytes(b"fake-tarball")
            sha_file = root / "cfengine.tar.gz.sha256"
            digest = hashlib.sha256(b"fake-tarball").hexdigest()
            sha_file.write_text(f"{digest}  cfengine.tar.gz\n", encoding="utf-8")

            releases_dir = root / "unit-releases"
            obs2_vm.build_tuf_releases(
                releases_dir,
                marker_path=obs2_vm.SHARED_CF_MARKER_PATH,
                now=datetime.datetime.now(datetime.timezone.utc),
            )
            guest = FakeStep9Guest(root / "guest", releases_dir=releases_dir)
            runner = _FakeRunner(guest, leftover_clone=True)
            ctx = drv.Ctx(state_dir=state_dir, runner=runner)
            out_path = root / "out" / "obs2.json"

            with (
                mock.patch.object(drv, "check_owner_refusal", return_value=(None, None)),
                mock.patch.object(drv, "golden_usable", return_value=key),
                mock.patch.object(drv, "stage_renderer_bundle", return_value="/tmp/inst-stage"),
                mock.patch.object(drv, "rssh", side_effect=guest.handle_rssh),
                mock.patch.object(drv, "wait_for_ssh", return_value=None),
                mock.patch.object(obs2_vm.subprocess, "Popen", side_effect=guest.popen_blocked),
                mock.patch.object(obs2_vm.time, "sleep", return_value=None),
                mock.patch.object(obs2_vm, "scenarios", side_effect=lambda rec, _h: rec.scenario("stub", "unit")),
            ):
                rc = obs2_vm.run_vm_obs2(
                    ctx=ctx,
                    image_path=image_path,
                    tarball=tarball,
                    sha256_path=sha_file,
                    artifact_run=None,
                    out_path=out_path,
                )

            self.assertEqual(rc, 1)
            doc = json.loads(out_path.read_text(encoding="utf-8"))
            self.assertFalse(doc["vm_cleanup"]["removed"])
            self.assertIn("still listed after delete", doc["vm_cleanup"]["error"])

    def test_preflight_refusals_and_non_darwin_skip(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            image_path = VMDIR / "image.json"
            bad_doc = json.loads((VMDIR / "image.json").read_text(encoding="utf-8"))
            bad_doc["golden_name"] = f"{drv.CHECK_PREFIX}bad"
            bad_image = root / "bad-image.json"
            bad_image.write_text(json.dumps(bad_doc), encoding="utf-8")
            runner = _FakeRunner(FakeStep9Guest(root / "g", releases_dir=root))
            ctx = drv.Ctx(state_dir=root / "state", runner=runner)

            # Neither --artifact-run nor --tarball
            with self.assertRaises(drv.Refusal):
                obs2_vm.run_vm_obs2(
                    ctx=ctx, image_path=image_path, tarball=None, sha256_path=None, artifact_run=None, out_path=None
                )
            # Both --artifact-run and --tarball
            with self.assertRaises(drv.Refusal):
                obs2_vm.run_vm_obs2(
                    ctx=ctx,
                    image_path=image_path,
                    tarball=root / "x.tgz",
                    sha256_path=None,
                    artifact_run="12345",
                    out_path=None,
                )
            # --sha256 without --tarball
            with self.assertRaises(drv.Refusal):
                obs2_vm.run_vm_obs2(
                    ctx=ctx,
                    image_path=image_path,
                    tarball=None,
                    sha256_path=root / "x.sha",
                    artifact_run="12345",
                    out_path=None,
                )
            # Non-numeric --artifact-run
            with self.assertRaises(drv.Refusal):
                obs2_vm.run_vm_obs2(
                    ctx=ctx, image_path=image_path, tarball=None, sha256_path=None, artifact_run="123;rm", out_path=None
                )
            # golden_name under disposable prefix
            with self.assertRaises(drv.Refusal):
                obs2_vm.run_vm_obs2(
                    ctx=ctx, image_path=bad_image, tarball=None, sha256_path=None, artifact_run="12345", out_path=None
                )
            self.assertEqual(runner.commands, [])

            # Non-Darwin host skips cleanly with exit 3
            with mock.patch.object(obs2_vm.platform, "system", return_value="Linux"):
                self.assertEqual(obs2_vm.main(["--artifact-run", "12345"]), 3)

    def test_embedded_guest_scripts_compile_cleanly(self) -> None:
        for name in (
            "GUEST_OBS2_OBSERVE_PY",
            "GUEST_FORMAT_ANCHOR_DISK_PY",
            "GUEST_BLOCKED_ACCEPT_PY",
            "GUEST_WRITE_FILE_PY",
            "GUEST_FULLSYNC_TREE_PY",
            "GUEST_INPLACE_ROLLBACK_PY",
        ):
            src = getattr(obs2_vm, name)
            compile(src, f"<{name}>", "exec")

    def test_inplace_rollback_helper_never_walks_a_top_level_symlink_to_directory(self) -> None:
        """Round 2 (Astra M4): `os.walk(symlink_to_dir)` follows the root even with `followlinks=False`.

        A top-level symlink-to-directory planted in the snapshot must be copied as a link and `lchown`ed itself, never
        traversed: nothing outside the restored tree may be walked or chowned.
        """
        with tempfile.TemporaryDirectory(prefix="obs2-symwalk-") as td:
            root = Path(td)
            outside = root / "outside"
            outside.mkdir()
            (outside / "victim.txt").write_text("outside\n")
            (outside / "subdir").mkdir()
            (outside / "subdir" / "deep.txt").write_text("deep\n")
            snap = root / "snap"
            snap.mkdir()
            (snap / "real").mkdir()
            (snap / "real" / "inner.txt").write_text("inner\n")
            (snap / "plain.txt").write_text("plain\n")
            os.symlink(os.fspath(outside), os.fspath(snap / "escape"))
            dst = root / "dst"
            dst.mkdir()
            (dst / "stale.txt").write_text("stale\n")

            walked: list[str] = []
            chowned: list[str] = []
            real_walk = os.walk
            real_lchown = os.lchown

            def spy_walk(top, *a, **kw):
                walked.append(os.fspath(top))
                return real_walk(top, *a, **kw)

            def spy_lchown(path, uid, gid, *a, **kw):
                chowned.append(os.fspath(path))
                return real_lchown(path, uid, gid, *a, **kw)

            argv = ["-c", os.fspath(dst), os.fspath(snap)]
            with (
                mock.patch.object(sys, "argv", argv),
                mock.patch.object(os, "walk", side_effect=spy_walk),
                mock.patch.object(os, "lchown", side_effect=spy_lchown),
                mock.patch.object(sys, "stdout", new=io.StringIO()) as captured,
            ):
                exec(compile(obs2_vm.GUEST_INPLACE_ROLLBACK_PY, "<GUEST_INPLACE_ROLLBACK_PY>", "exec"), {"__name__": "__guest__"})
            info = json.loads(captured.getvalue().strip().splitlines()[-1])
            self.assertEqual(info["before"], info["after"], "in-place rollback must preserve the directory identity")

            self.assertNotIn(os.fspath(snap / "escape"), walked, "symlink-to-directory must not be an os.walk root")
            self.assertIn(os.fspath(snap / "real"), walked, "real directories are still walked")
            # `lchown` resolves INTERMEDIATE symlinks, so any chown path routed through `dst/escape/...` would reach
            # `outside/...`; the only permitted chown of that name is the link itself.
            for path in chowned:
                self.assertFalse(
                    path.startswith(os.fspath(dst / "escape") + os.sep),
                    f"lchown routed through the symlink-to-directory: {path}",
                )
            # The symlink itself was restored as a link (lchown'd, not followed) and nothing outside changed.
            self.assertTrue(os.path.islink(dst / "escape"))
            self.assertIn(os.fspath(dst / "escape"), chowned)
            self.assertEqual(sorted(p.name for p in outside.iterdir()), ["subdir", "victim.txt"])
            self.assertFalse((dst / "stale.txt").exists())
            self.assertEqual((dst / "real" / "inner.txt").read_text(), "inner\n")

    def test_durable_fsync_calls_f_fullfsync_on_darwin_and_propagates_eio(self) -> None:
        import errno as _errno
        import fcntl as _fcntl

        dv = lib.load_module("tendcf_vm_obs2_unit_dv", REPO / "tools" / "tendcf_validate.py")
        ae = lib.load_module("tendcf_vm_obs2_unit_ae", REPO / "tools" / "approval_enforce.py")
        tuf = lib.load_module("tendcf_vm_obs2_unit_tuf", REPO / "tools" / "tuf_release.py")

        fullsync_const = getattr(_fcntl, "F_FULLFSYNC", 51)
        for mod in (dv, ae, tuf):
            calls: list[tuple[str, int]] = []
            with (
                mock.patch.object(mod.fcntl, "F_FULLFSYNC", fullsync_const, create=True),
                mock.patch.object(mod.os, "fsync", side_effect=lambda fd, *, calls=calls: calls.append(("fsync", fd))),
                mock.patch.object(mod.fcntl, "fcntl", side_effect=lambda fd, op, *, calls=calls: calls.append(("fcntl", op))),
            ):
                mod._durable_fsync_fd(42)
            self.assertEqual(calls, [("fsync", 42), ("fcntl", fullsync_const)])

            # Unsupported errnos (ENOTSUP, EINVAL, ENOTTY) fall back cleanly after os.fsync
            for ok_err in (_errno.ENOTSUP, _errno.EINVAL, _errno.ENOTTY):
                with (
                    mock.patch.object(mod.fcntl, "F_FULLFSYNC", fullsync_const, create=True),
                    mock.patch.object(mod.os, "fsync", return_value=None),
                    mock.patch.object(mod.fcntl, "fcntl", side_effect=OSError(ok_err, "unsupported")),
                ):
                    mod._durable_fsync_fd(42)

            # Real I/O error (EIO) MUST propagate!
            with (
                mock.patch.object(mod.fcntl, "F_FULLFSYNC", fullsync_const, create=True),
                mock.patch.object(mod.os, "fsync", return_value=None),
                mock.patch.object(mod.fcntl, "fcntl", side_effect=OSError(_errno.EIO, "disk failure")),
                self.assertRaises(OSError),
            ):
                mod._durable_fsync_fd(42)


if __name__ == "__main__":
    unittest.main()
