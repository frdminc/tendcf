"""Hermetic unit tests for Schema v11 user-scope macOS canary VM checks (frdminc/tendcf#156 PR D).

Pure stdlib (`python3 -I -m unittest discover -s tests/darwin -v`), zero VM, zero `uv`.
Exercises every pre-reboot (`v1`-`v5`) and post-reboot (`v6`) assertion path in
`state1_vm.py check --v11-user-scope` plus `v11_canary_pack.py` packaging invariants.
"""

from __future__ import annotations

import hashlib
import io
import json
import shlex
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
VMDIR = REPO / "deploy" / "darwin" / "state1-vm"
if str(VMDIR) not in sys.path:
    sys.path.insert(0, str(VMDIR))

import state1_vm as drv
import v11_canary_pack as v11pack
from test_state1_vm import Base, FakeWorld


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class V11FakeWorld(FakeWorld):
    """Extends `FakeWorld` with a stateful non-root Schema v11 user-scope guest simulator."""

    def __init__(self, *, rel2_tree_hex: str, rel3_tree_hex: str) -> None:
        super().__init__()
        self.v11_stage_dir = "/var/tmp/tendcf-v11-stage.v11xyz"
        self.v11_stage_bundles: list[bytes] = []
        self.v11_stage_removed = False
        self.v11_sudo_calls: list[list[str]] = []
        self.rel2_tree_hex = rel2_tree_hex
        self.rel3_tree_hex = rel3_tree_hex

        self.v11_files: dict[str, bytes] = {}
        self.v11_modes: dict[str, str] = {}
        self.v11_symlinks: dict[str, str] = {}
        self.v11_dirs: set[str] = set()
        self.v11_active_rel = 0
        self.v11_inited = False

        # Fault-injection knobs for negative tests
        self.v11_o2_accept_missing = False
        self.v11_rel2_class = "privileged"
        self.v11_proj_leak = ""
        self.v11_doctor_mutates_ledger = False
        self.v11_post_reboot_doctor_fail = False
        self.v11_post_reboot_bad_mode = False

    def _ssh(self, argv, stdin, env):
        stdin_bytes = self._input_bytes
        remote = argv[-1]
        r = shlex.split(remote)

        # Track if any v11 validator / v11 stage path ever got called with sudo!
        if r and r[0] == "sudo" and any("tendcf_validate.py" in tok or "tendcf-v11" in tok for tok in r):
            self.v11_sudo_calls.append(r)

        if r == ["/bin/sh", "-c", drv.V11_STAGE_UPLOAD_SH]:
            assert stdin_bytes is not None
            self.v11_stage_bundles.append(stdin_bytes)
            return drv.Result(0, self.v11_stage_dir + "\n")

        if r[:3] == ["/bin/sh", "-c", drv.WRITE_GUEST_USER_FILE_SH] and len(r) == 5:
            path = r[4]
            assert stdin_bytes is not None
            self.v11_files[path] = stdin_bytes
            self.v11_modes.setdefault(path, "admin:staff 600")
            return drv.Result(0, "")

        if (
            len(r) >= 13
            and r[:2] == ["/bin/sh", "-c"]
            and "legacy-ade-target" in r[2]
        ):
            # Step v1 guest legacy fixture prep
            self.v11_symlinks[v11pack.CANARY_LEGACY_LINK] = "/var/tmp/legacy-ade-target"
            self.v11_symlinks[v11pack.CANARY_PASEO_LINK] = "/usr/bin/true"
            self.v11_dirs.add(f"{v11pack.CANARY_HOME}/.claude/skills")
            self.v11_dirs.add(v11pack.CANARY_DEV_SKILL_DIR)
            self.v11_files[f"{v11pack.CANARY_DEV_SKILL_DIR}/SKILL.md"] = b"# local dev skill\n"
            return drv.Result(0, "")

        if r[:3] == ["/bin/sh", "-c", '! test -e "$1/blobs" && ! test -e "$1/generations"'] and len(r) == 5:
            state = r[4]
            if f"{state}/blobs" in self.v11_dirs or f"{state}/generations" in self.v11_dirs:
                return drv.Result(1, "")
            return drv.Result(0, "")

        if r[:3] == ["/bin/sh", "-c", '! test -L "$1" && ! test -e "$1"'] and len(r) == 5:
            p = r[4]
            exists = p in self.v11_files or p in self.v11_symlinks or p in self.v11_dirs
            return drv.Result(1 if exists else 0, "")

        if r[:3] == ["/bin/sh", "-c", 'test -d "$1"'] and len(r) == 5:
            return drv.Result(0 if r[4] in self.v11_dirs else 1, "")

        if (
            r[:3] == ["/bin/sh", "-c", 'test -f "$1" && ! test -L "$1" && /usr/bin/stat -f "%Su:%Sg %Lp" "$1"']
            and len(r) == 5
        ):
            p = r[4]
            if p not in self.v11_files or p in self.v11_symlinks:
                return drv.Result(1, "")
            mode = self.v11_modes.get(p, "admin:staff 644")
            if self.rebooted and self.v11_post_reboot_bad_mode and p == v11pack.CANARY_FILE_PATH:
                mode = "admin:staff 644"
            return drv.Result(0, mode + "\n")

        if r[:3] == ["/usr/bin/shasum", "-a", "256"] and len(r) == 4:
            p = r[3]
            if p not in self.v11_files:
                return drv.Result(1, "", f"shasum: {p}: No such file or directory\n")
            return drv.Result(0, f"{_sha256_hex(self.v11_files[p])}  {p}\n")

        if r[:1] == ["/usr/bin/readlink"] and len(r) == 2:
            p = r[1]
            if p not in self.v11_symlinks:
                return drv.Result(1, "", f"readlink: {p}: Invalid argument\n")
            return drv.Result(0, self.v11_symlinks[p] + "\n")

        if r[:1] == ["/bin/cat"] and len(r) == 2:
            p = r[1]
            if p not in self.v11_files:
                return drv.Result(1, "", f"cat: {p}: No such file or directory\n")
            return drv.Result(0, self.v11_files[p].decode("utf-8"))

        if r[:2] == ["/bin/ln", "-s"] and len(r) == 4:
            self.v11_symlinks[r[3]] = r[2]
            return drv.Result(0, "")

        if r[:2] == ["/bin/rm", "-f"] and len(r) == 3:
            self.v11_files.pop(r[2], None)
            self.v11_symlinks.pop(r[2], None)
            return drv.Result(0, "")

        if r == ["/bin/rm", "-rf", self.v11_stage_dir]:
            self.v11_stage_removed = True
            return drv.Result(0, "")

        if (
            len(r) >= 9
            and r[:7] == [
                "/usr/bin/env",
                "TENDCF_ALLOW_SIMULATED_ANCHOR=1",
                drv.GUEST_PYTHON,
                "-I",
                "-S",
                "-W",
                "error",
            ]
            and r[7] == f"{self.v11_stage_dir}/tools/tendcf_validate.py"
        ):
            return self._v11_validator(r[8:])

        return super()._ssh(argv, stdin, env)

    def _v11_validator(self, args: list[str]) -> drv.Result:
        sub = args[0]
        state_dir = v11pack.CANARY_STATE_DIR
        ledger_path = f"{state_dir}/managed-links.tsv"

        if sub == "init":
            self.v11_inited = True
            self.v11_dirs.add(state_dir)
            return drv.Result(0, json.dumps({"status": "initialized"}))

        if sub == "propose":
            rel_dir = args[args.index("--release-dir") + 1]
            if rel_dir.endswith("/rel1"):
                return drv.Result(
                    0,
                    json.dumps(
                        {
                            "status": "proposed",
                            "ceremony_class": "baseline",
                            "nonce": "nonce-rel1",
                            "proposed_sha256": "sha256:" + "11" * 32,
                            "briefing_sha256": "sha256:" + "b1" * 32,
                            "briefing": {"schema_version": 11, "v11_briefing": {}},
                        }
                    ),
                )
            if rel_dir.endswith("/rel2"):
                return drv.Result(
                    0,
                    json.dumps(
                        {
                            "status": "proposed",
                            "ceremony_class": self.v11_rel2_class,
                            "nonce": "nonce-rel2",
                            "baseline_sha256": "sha256:" + "11" * 32,
                            "proposed_sha256": "sha256:" + "22" * 32,
                            "briefing_sha256": "sha256:" + "b2" * 32,
                            "briefing": {"schema_version": 11, "v11_briefing": {}},
                        }
                    ),
                )
            if rel_dir.endswith("/rel3"):
                return drv.Result(
                    0,
                    json.dumps(
                        {
                            "status": "proposed",
                            "ceremony_class": "privileged",
                            "nonce": "nonce-rel3",
                            "baseline_sha256": "sha256:" + "22" * 32,
                            "proposed_sha256": "sha256:" + "33" * 32,
                            "briefing_sha256": "sha256:" + "b3" * 32,
                            "briefing": {
                                "schema_version": 11,
                                "v11_briefing": {
                                    "file_diffs": {
                                        f"ade-user/{v11pack.CANARY_FILE_PATH}": (
                                            "--- old\n+++ new\n-echo mcp-lazy-v1\n+echo mcp-lazy-v2\n"
                                        )
                                    },
                                    "tree_diffs": {
                                        "ade-user/ade-skills": {
                                            "steps/SKILL.md": (
                                                "--- old\n+++ new\n-# steps skill v1\n+# steps skill v2\n"
                                            )
                                        }
                                    },
                                    "dev_path_warnings": [
                                        {"path": v11pack.CANARY_SKILL_DEV, "notice": "content not bound"}
                                    ],
                                    "sweep_removals": [
                                        {
                                            "path": v11pack.CANARY_SKILL_LOOSE,
                                            "notice": "will be removed (skipped if repointed)",
                                        }
                                    ],
                                },
                            },
                        }
                    ),
                )
            return drv.Result(1, "", json.dumps({"status": "refused", "code": "unknown_rel"}))

        if sub == "accept":
            rel_dir = args[args.index("--release-dir") + 1]
            rec_path = args[args.index("--record") + 1]
            rec = json.loads(self.v11_files[rec_path].decode("utf-8"))
            want_brief = {
                "rel1": "sha256:" + "b1" * 32,
                "rel2": "sha256:" + "b2" * 32,
                "rel3": "sha256:" + "b3" * 32,
            }[Path(rel_dir).name]
            if "briefing_sha256" not in rec:
                if not self.v11_o2_accept_missing:
                    return drv.Result(
                        1,
                        "",
                        json.dumps({"status": "refused", "code": "missing_briefing_sha256"}),
                    )
            elif rec["briefing_sha256"] != want_brief:
                return drv.Result(
                    1,
                    "",
                    json.dumps({"status": "refused", "code": "briefing_sha256_mismatch"}),
                )

            rel_num = int(Path(rel_dir).name[-1])
            self.v11_active_rel = rel_num
            self.v11_dirs.add(f"{state_dir}/blobs")
            self.v11_dirs.add(f"{state_dir}/generations")
            if rel_num == 2:
                self.v11_dirs.add(f"{state_dir}/generations/sha256-{self.rel2_tree_hex}")
            elif rel_num == 3:
                self.v11_dirs.add(f"{state_dir}/generations/sha256-{self.rel3_tree_hex}")

            if "--projection-out" in args:
                proj_path = args[args.index("--projection-out") + 1]
                proj_obj: dict[str, object] = {"host": "canary-mac", "services": {}}
                if self.v11_proj_leak:
                    proj_obj["leaked"] = self.v11_proj_leak
                self.v11_files[proj_path] = json.dumps(proj_obj).encode("utf-8")

            return drv.Result(0, json.dumps({"status": "applied", "release": rel_num}))

        if sub == "apply-user":
            if self.v11_active_rel == 1:
                self.v11_symlinks.pop(v11pack.CANARY_LEGACY_LINK, None)
                self.v11_files[ledger_path] = b""
                return drv.Result(0, json.dumps({"status": "applied", "swept_links": []}))
            if self.v11_active_rel == 2:
                self.v11_files[v11pack.CANARY_FILE_PATH] = v11pack.CANARY_FILE_V1_BYTES
                self.v11_modes[v11pack.CANARY_FILE_PATH] = "admin:staff 755"
                self.v11_symlinks[v11pack.CANARY_SKILL_STEPS] = (
                    f"{state_dir}/generations/sha256-{self.rel2_tree_hex}/steps"
                )
                self.v11_symlinks[v11pack.CANARY_SKILL_LOOSE] = (
                    f"{state_dir}/generations/sha256-{self.rel2_tree_hex}/loose"
                )
                self.v11_files[ledger_path] = (
                    f"{v11pack.CANARY_SKILL_STEPS}\tgen2\n{v11pack.CANARY_SKILL_LOOSE}\tgen2\n"
                ).encode("utf-8")
                return drv.Result(0, json.dumps({"status": "applied", "swept_links": []}))
            if self.v11_active_rel == 3:
                swept: list[str] = []
                if v11pack.CANARY_SKILL_LOOSE in self.v11_symlinks:
                    self.v11_symlinks.pop(v11pack.CANARY_SKILL_LOOSE, None)
                    swept.append(v11pack.CANARY_SKILL_LOOSE)
                self.v11_files[v11pack.CANARY_FILE_PATH] = v11pack.CANARY_FILE_V2_BYTES
                self.v11_modes[v11pack.CANARY_FILE_PATH] = "admin:staff 755"
                self.v11_symlinks[v11pack.CANARY_SKILL_STEPS] = (
                    f"{state_dir}/generations/sha256-{self.rel3_tree_hex}/steps"
                )
                self.v11_symlinks[v11pack.CANARY_SKILL_DEV] = v11pack.CANARY_DEV_SKILL_DIR
                self.v11_files[ledger_path] = f"{v11pack.CANARY_SKILL_STEPS}\tgen3\n".encode("utf-8")
                return drv.Result(0, json.dumps({"status": "applied", "swept_links": swept}))
            return drv.Result(1, "", json.dumps({"status": "refused", "code": "no_active_release"}))

        if sub == "doctor":
            if self.rebooted and self.v11_post_reboot_doctor_fail:
                return drv.Result(
                    1,
                    json.dumps(
                        {
                            "status": "findings",
                            "finding_count": 1,
                            "findings": [{"code": "content_mismatch", "path": v11pack.CANARY_FILE_PATH}],
                        }
                    ),
                )
            findings = []
            if self.v11_active_rel == 3:
                if self.v11_files.get(v11pack.CANARY_FILE_PATH) != v11pack.CANARY_FILE_V2_BYTES:
                    findings.append({"code": "content_mismatch", "path": v11pack.CANARY_FILE_PATH})
                if v11pack.CANARY_ROGUE_LINK in self.v11_symlinks:
                    findings.append({"code": "extra_managed_link", "path": v11pack.CANARY_ROGUE_LINK})
            if findings:
                if self.v11_doctor_mutates_ledger:
                    self.v11_files[ledger_path] = b"mutated!\n"
                return drv.Result(
                    1,
                    json.dumps({"status": "findings", "finding_count": len(findings), "findings": findings}),
                )
            return drv.Result(0, json.dumps({"status": "ok", "finding_count": 0, "findings": []}))

        return drv.Result(2, "", json.dumps({"status": "refused", "code": "unknown_subcommand"}))


def _make_fake_pack(tmpdir: Path) -> tuple[v11pack.V11CanaryPack, str, str]:
    workdir = tmpdir / "host-v11-pack"
    workdir.mkdir(mode=0o700)
    rel2_hex = "22" * 32
    rel3_hex = "33" * 32

    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for name, data in (
            ("tools/tendcf_validate.py", b"# fake\n"),
            ("root.json", b"{}"),
            ("releases/rel1/targets.json", b"{}"),
        ):
            ti = tarfile.TarInfo(name=name)
            ti.size = len(data)
            tf.addfile(ti, io.BytesIO(data))

    def _fake_sign(fields):
        rec = dict(fields)
        rec["signature"] = "ed25519-sig:" + "ab" * 64
        return json.dumps(rec, sort_keys=True).encode("utf-8")

    pack = v11pack.V11CanaryPack(
        workdir=workdir,
        host_id=v11pack.CANARY_HOST_ID,
        host_key="ed25519:" + "11" * 32,
        owner_key="ed25519:" + "aa" * 32,
        policy_sha256="sha256:" + "dd" * 32,
        rel1_confirmed_domains=("ade-user", "device-trust"),
        rel2_tree_sha256=f"sha256:{rel2_hex}",
        rel3_tree_sha256=f"sha256:{rel3_hex}",
        rel2_blob_sha256="sha256:" + "44" * 32,
        rel3_blob_sha256="sha256:" + "55" * 32,
        stage_tar_gz=buf.getvalue(),
        _sign_fn=_fake_sign,
    )
    return pack, rel2_hex, rel3_hex


class V11UserScopeCanaryTests(Base):
    def _run_v11_check(self, mutate_world=None, *, pack_error: str | None = None):
        pack, rel2_hex, rel3_hex = _make_fake_pack(self.tmp)
        self.world = V11FakeWorld(rel2_tree_hex=rel2_hex, rel3_tree_hex=rel3_hex)
        if mutate_world is not None:
            mutate_world(self.world)
        self.ctx = self.make_ctx(self.tmp / "state")
        self.make_golden()

        if pack_error is not None:
            def _fail_builder():
                raise v11pack.V11CanaryPackError(pack_error)
            self.ctx.v11_pack_builder = _fail_builder
        else:
            self.ctx.v11_pack_builder = lambda: pack

        rc, summary = self.run_cmd("check", "--v11-user-scope")
        return rc, summary, self.world, pack

    def test_v11_user_scope_happy_path_v1_through_v6_and_zero_sudo(self):
        rc, summary, world, pack = self._run_v11_check()
        self.assertEqual(rc, 0, json.dumps(summary, indent=2))
        self.assertTrue(summary["ok"])
        self.assertTrue(summary.get("v11_user_scope"))
        steps = self.steps(summary)
        for sid in ("v1", "v2", "v3", "v4", "v5", "v6", "10", "10a", "11"):
            self.assertIn(sid, steps)
            self.assertEqual(steps[sid]["status"], "pass", (sid, steps[sid]))
        self.assertEqual(world.v11_sudo_calls, [], "v11 user-scope steps must never invoke sudo")
        self.assertTrue(world.v11_stage_removed)
        self.assertFalse(pack.workdir.exists(), "host ephemeral keypack dir must be cleaned up")
        self.assertEqual(len(world.v11_stage_bundles), 1)
        with tarfile.open(fileobj=io.BytesIO(world.v11_stage_bundles[0]), mode="r:gz") as tf:
            names = tf.getnames()
            self.assertFalse(any(n.endswith(".pem") or "/keys/" in n for n in names))

    def test_v11_o2_missing_briefing_accepted_fails_v1_and_skips_v2_to_v6(self):
        rc, summary, _world, pack = self._run_v11_check(
            lambda w: setattr(w, "v11_o2_accept_missing", True)
        )
        self.assertEqual(rc, 1)
        steps = self.steps(summary)
        self.assertEqual(steps["v1"]["status"], "fail")
        for sid in ("v2", "v3", "v4", "v5", "v6"):
            self.assertEqual(steps[sid]["status"], "skip", sid)
        self.assertEqual(steps["11"]["status"], "pass")
        self.assertFalse(pack.workdir.exists())

    def test_v11_rel2_non_privileged_class_fails_v3_and_skips_v4_to_v6(self):
        rc, summary, _world, _pack = self._run_v11_check(
            lambda w: setattr(w, "v11_rel2_class", "ordinary")
        )
        self.assertEqual(rc, 1)
        steps = self.steps(summary)
        self.assertEqual(steps["v1"]["status"], "pass")
        self.assertEqual(steps["v2"]["status"], "pass")
        self.assertEqual(steps["v3"]["status"], "fail")
        for sid in ("v4", "v5", "v6"):
            self.assertEqual(steps[sid]["status"], "skip", sid)

    def test_v11_n5_projection_leak_fails_v3(self):
        rc, summary, _world, _pack = self._run_v11_check(
            lambda w: setattr(w, "v11_proj_leak", "sha256:" + "99" * 32)
        )
        self.assertEqual(rc, 1)
        steps = self.steps(summary)
        self.assertEqual(steps["v3"]["status"], "fail")
        self.assertIn("N-5", steps["v3"]["evidence"])

    def test_v11_readonly_doctor_mutation_fails_v5(self):
        rc, summary, _world, _pack = self._run_v11_check(
            lambda w: setattr(w, "v11_doctor_mutates_ledger", True)
        )
        self.assertEqual(rc, 1)
        steps = self.steps(summary)
        self.assertEqual(steps["v5"]["status"], "fail")
        self.assertIn("mutated managed-links.tsv", steps["v5"]["evidence"])
        self.assertEqual(steps["v6"]["status"], "skip")

    def test_v11_post_reboot_drift_fails_v6(self):
        rc, summary, _world, _pack = self._run_v11_check(
            lambda w: setattr(w, "v11_post_reboot_doctor_fail", True)
        )
        self.assertEqual(rc, 1)
        steps = self.steps(summary)
        for sid in ("v1", "v2", "v3", "v4", "v5"):
            self.assertEqual(steps[sid]["status"], "pass", sid)
        self.assertEqual(steps["v6"]["status"], "fail")

    def test_v11_post_reboot_mode_drift_fails_v6(self):
        rc, summary, _world, _pack = self._run_v11_check(
            lambda w: setattr(w, "v11_post_reboot_bad_mode", True)
        )
        self.assertEqual(rc, 1)
        steps = self.steps(summary)
        self.assertEqual(steps["v6"]["status"], "fail")
        self.assertIn("admin:staff 755", steps["v6"]["evidence"])

    def test_v11_reboot_failure_skips_v6(self):
        rc, summary, _world, _pack = self._run_v11_check(
            lambda w: setattr(w, "reboot_changes_uuid", False)
        )
        self.assertEqual(rc, 1)
        steps = self.steps(summary)
        self.assertEqual(steps["10"]["status"], "fail")
        self.assertEqual(steps["v6"]["status"], "skip")
        self.assertIn("step 10 failed", steps["v6"]["evidence"])

    def test_v11_pack_builder_error_refuses_before_cloning(self):
        rc, summary, world, _pack = self._run_v11_check(pack_error="simulated openssl missing")
        self.assertEqual(rc, 2)
        self.assertFalse(any("clone" in call[0] for call in world.calls))
        self.assertIn("simulated openssl missing", summary["steps"][0]["evidence"])

    def test_v11_policy_tar_deterministic_and_pack_rejects_pem_and_symlinks(self):
        t1 = v11pack.build_deterministic_policy_tar_bytes()
        t2 = v11pack.build_deterministic_policy_tar_bytes()
        self.assertEqual(t1, t2)
        with tarfile.open(fileobj=io.BytesIO(t1), mode="r:") as tf:
            members = tf.getmembers()
            self.assertTrue(len(members) > 0)
            for m in members:
                self.assertTrue(m.name.startswith("policy/"))
                self.assertEqual(m.mtime, 0)
                self.assertEqual(m.uid, 0)
                self.assertEqual(m.gid, 0)

        with tempfile.TemporaryDirectory() as td:
            rel_dir = Path(td) / "rel1"
            rel_dir.mkdir()
            (rel_dir / "leak.pem").write_text("PRIVATE", encoding="utf-8")
            with self.assertRaises(v11pack.V11CanaryPackError):
                v11pack._pack_stage_tar_gz(root_json_bytes=b"{}", release_dirs={"rel1": rel_dir})

        with tempfile.TemporaryDirectory() as td:
            rel_dir = Path(td) / "rel1"
            rel_dir.mkdir()
            (rel_dir / "sym").symlink_to("/etc/hosts")
            with self.assertRaises(v11pack.V11CanaryPackError):
                v11pack._pack_stage_tar_gz(root_json_bytes=b"{}", release_dirs={"rel1": rel_dir})

    def test_v11_guest_stage_regex_rejects_trailing_newline(self):
        good = "/var/tmp/tendcf-v11-stage.abc123"
        self.assertIsNotNone(drv.V11_GUEST_STAGE_RE.match(good))
        self.assertIsNone(drv.V11_GUEST_STAGE_RE.match(good + "\n"))


if __name__ == "__main__":
    unittest.main()
