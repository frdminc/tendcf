"""Hermetic unit tests for Schema v11 user-scope macOS canary VM checks (frdminc/tendcf#156 PR D).

Pure stdlib (`python3 -I -m unittest discover -s tests/darwin -v`), zero VM, zero `uv`.
Exercises every pre-reboot (`v1`-`v5`) and post-reboot (`v6`) assertion path in
`state1_vm.py check --v11-user-scope` plus `v11_canary_pack.py` packaging, signing,
timeout normalization, cleanup, and non-blocking FIFO safety invariants.
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import shlex
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest import mock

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

    def __init__(self, *, rel2_blob_hex: str, rel2_tree_hex: str, rel3_tree_hex: str) -> None:
        super().__init__()
        self.v11_stage_dir = "/var/tmp/tendcf-v11-stage.v11xyz"
        self.v11_stage_bundles: list[bytes] = []
        self.v11_stage_removed = False
        self.v11_sudo_calls: list[list[str]] = []
        self.rel2_blob_hex = rel2_blob_hex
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
        self.v11_proj_override: bytes | None = None
        self.v11_rel2_ledger_override: bytes | None = None
        self.v11_rel3_ledger_override: bytes | None = None
        self.v11_gen2_is_symlink = False
        self.v11_gen2_corrupt_bytes = False
        self.v11_doctor_mutates_ledger = False
        self.v11_doctor_mutates_anchor = False
        self.v11_doctor_mutates_mode = False
        self.v11_post_reboot_doctor_fail = False
        self.v11_post_reboot_bad_mode = False
        self.v11_stage_rm_fail = False

    def _ssh(self, argv, stdin, env):
        stdin_bytes = self._input_bytes
        remote = argv[-1]
        r = shlex.split(remote)

        if r and r[0] == "sudo" and any("tendcf_validate.py" in tok or "tendcf-v11" in tok for tok in r):
            self.v11_sudo_calls.append(r)

        if r == ["/bin/sh", "-c", drv.V11_STAGE_UPLOAD_SH]:
            assert stdin_bytes is not None
            self.v11_stage_bundles.append(stdin_bytes)
            self.v11_dirs.add(self.v11_stage_dir)
            return drv.Result(0, self.v11_stage_dir + "\n")

        if r[:3] == ["/bin/sh", "-c", drv.WRITE_GUEST_USER_FILE_SH] and len(r) == 5:
            path = r[4]
            assert stdin_bytes is not None
            self.v11_files[path] = stdin_bytes
            self.v11_modes.setdefault(path, "admin:staff 600")
            return drv.Result(0, "")

        if len(r) >= 13 and r[:2] == ["/bin/sh", "-c"] and "legacy-ade-target" in r[2]:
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

        if r[:3] == ["/bin/sh", "-c", 'test -d "$1" && ! test -L "$1"'] and len(r) == 5:
            p = r[4]
            is_real_dir = p in self.v11_dirs and p not in self.v11_symlinks
            return drv.Result(0 if is_real_dir else 1, "")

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
            if self.v11_stage_rm_fail:
                return drv.Result(1, "", "rm: permission denied\n")
            self.v11_stage_removed = True
            self.v11_dirs.discard(self.v11_stage_dir)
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
        anchor_path = v11pack.CANARY_ANCHOR_PATH

        if sub == "init":
            self.v11_inited = True
            self.v11_dirs.add(state_dir)
            self.v11_files[anchor_path] = b'{"epoch":1}\n'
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
            self.v11_symlinks[f"{state_dir}/current"] = f"gen/{rel_num}-rel{rel_num}"
            self.v11_files[anchor_path] = json.dumps({"epoch": 1, "seq": rel_num}).encode("utf-8")
            if rel_num == 2:
                gen2 = f"{state_dir}/generations/sha256-{self.rel2_tree_hex}"
                self.v11_dirs.add(gen2)
                self.v11_files[f"{gen2}/steps/SKILL.md"] = v11pack.CANARY_TREE_STEPS_V1
                self.v11_files[f"{gen2}/loose/SKILL.md"] = v11pack.CANARY_TREE_LOOSE_V1
                self.v11_modes[f"{gen2}/steps/SKILL.md"] = "admin:staff 444"
                self.v11_modes[f"{gen2}/loose/SKILL.md"] = "admin:staff 444"
            elif rel_num == 3:
                gen3 = f"{state_dir}/generations/sha256-{self.rel3_tree_hex}"
                self.v11_dirs.add(gen3)
                gen2 = f"{state_dir}/generations/sha256-{self.rel2_tree_hex}"
                if self.v11_gen2_is_symlink:
                    self.v11_symlinks[gen2] = gen3
                if self.v11_gen2_corrupt_bytes:
                    self.v11_files[f"{gen2}/steps/SKILL.md"] = b"# corrupted\n"

            if "--projection-out" in args:
                proj_path = args[args.index("--projection-out") + 1]
                if self.v11_proj_override is not None:
                    self.v11_files[proj_path] = self.v11_proj_override
                else:
                    proj_obj = {
                        "vars": {
                            "tendcf_file": {
                                v11pack.CANARY_FILE_PATH: {
                                    "bundle": "ade-capsule",
                                    "conflict_policy": "refuse",
                                    "group": v11pack.CANARY_GROUP,
                                    "mode": "0755",
                                    "owner": v11pack.CANARY_USER,
                                    "source": f"{state_dir}/blobs/sha256-{self.rel2_blob_hex}",
                                    "state": "present",
                                }
                            },
                            "tendcf_symlink": {
                                v11pack.CANARY_SKILL_LOOSE: {
                                    "bundle": "ade-capsule",
                                    "conflict_policy": "refuse",
                                    "group": v11pack.CANARY_GROUP,
                                    "owner": v11pack.CANARY_USER,
                                    "state": "present",
                                    "target": f"{state_dir}/generations/sha256-{self.rel2_tree_hex}/loose",
                                    "target_kind": "tree",
                                },
                                v11pack.CANARY_SKILL_STEPS: {
                                    "bundle": "ade-capsule",
                                    "conflict_policy": "refuse",
                                    "group": v11pack.CANARY_GROUP,
                                    "owner": v11pack.CANARY_USER,
                                    "state": "present",
                                    "target": f"{state_dir}/generations/sha256-{self.rel2_tree_hex}/steps",
                                    "target_kind": "tree",
                                },
                            },
                        }
                    }
                    self.v11_files[proj_path] = json.dumps(proj_obj, sort_keys=True).encode("utf-8")

            return drv.Result(0, json.dumps({"status": "applied", "release": rel_num}))

        if sub == "apply-user":
            if self.v11_active_rel == 1:
                self.v11_symlinks.pop(v11pack.CANARY_LEGACY_LINK, None)
                self.v11_files[ledger_path] = b"# managed-links v1\n"
                return drv.Result(0, json.dumps({"status": "applied", "swept_links": []}))
            if self.v11_active_rel == 2:
                self.v11_files[v11pack.CANARY_FILE_PATH] = v11pack.CANARY_FILE_V1_BYTES
                self.v11_modes[v11pack.CANARY_FILE_PATH] = "admin:staff 755"
                want_steps = f"{state_dir}/generations/sha256-{self.rel2_tree_hex}/steps"
                want_loose = f"{state_dir}/generations/sha256-{self.rel2_tree_hex}/loose"
                self.v11_symlinks[v11pack.CANARY_SKILL_STEPS] = want_steps
                self.v11_symlinks[v11pack.CANARY_SKILL_LOOSE] = want_loose
                if self.v11_rel2_ledger_override is not None:
                    self.v11_files[ledger_path] = self.v11_rel2_ledger_override
                else:
                    self.v11_files[ledger_path] = (
                        "# dest\tdomain\ttree_id\ttree_sha256\trelpath\texpected_target\towner\n"
                        f"{v11pack.CANARY_SKILL_LOOSE}\tade-user\tade-skills\tsha256:{self.rel2_tree_hex}\tloose\t{want_loose}\tadmin\n"
                        f"{v11pack.CANARY_SKILL_STEPS}\tade-user\tade-skills\tsha256:{self.rel2_tree_hex}\tsteps\t{want_steps}\tadmin\n"
                    ).encode("utf-8")
                return drv.Result(0, json.dumps({"status": "applied", "swept_links": []}))
            if self.v11_active_rel == 3:
                swept: list[str] = []
                if v11pack.CANARY_SKILL_LOOSE in self.v11_symlinks:
                    self.v11_symlinks.pop(v11pack.CANARY_SKILL_LOOSE, None)
                    swept.append(v11pack.CANARY_SKILL_LOOSE)
                self.v11_files[v11pack.CANARY_FILE_PATH] = v11pack.CANARY_FILE_V2_BYTES
                self.v11_modes[v11pack.CANARY_FILE_PATH] = "admin:staff 755"
                want_steps3 = f"{state_dir}/generations/sha256-{self.rel3_tree_hex}/steps"
                self.v11_symlinks[v11pack.CANARY_SKILL_STEPS] = want_steps3
                self.v11_symlinks[v11pack.CANARY_SKILL_DEV] = v11pack.CANARY_DEV_SKILL_DIR
                if self.v11_rel3_ledger_override is not None:
                    self.v11_files[ledger_path] = self.v11_rel3_ledger_override
                else:
                    self.v11_files[ledger_path] = (
                        "# dest\tdomain\ttree_id\ttree_sha256\trelpath\texpected_target\towner\n"
                        f"{v11pack.CANARY_SKILL_STEPS}\tade-user\tade-skills\tsha256:{self.rel3_tree_hex}\tsteps\t{want_steps3}\tadmin\n"
                    ).encode("utf-8")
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
                if self.v11_doctor_mutates_anchor:
                    self.v11_files[anchor_path] = b'{"epoch":999}\n'
                if self.v11_doctor_mutates_mode:
                    self.v11_modes[v11pack.CANARY_FILE_PATH] = "admin:staff 600"
                return drv.Result(
                    1,
                    json.dumps({"status": "findings", "finding_count": len(findings), "findings": findings}),
                )
            return drv.Result(0, json.dumps({"status": "ok", "finding_count": 0, "findings": []}))

        return drv.Result(2, "", json.dumps({"status": "refused", "code": "unknown_subcommand"}))


def _make_fake_pack(tmpdir: Path) -> tuple[v11pack.V11CanaryPack, str, str, str]:
    workdir = tmpdir / "host-v11-pack"
    workdir.mkdir(mode=0o700)
    rel2_blob_hex = "44" * 32
    rel2_hex = "22" * 32
    rel3_hex = "33" * 32

    rel1_dir = workdir / "rel1"
    rel1_dir.mkdir(mode=0o700)
    t_bytes = b'{"signed":{}}'
    (rel1_dir / "targets.json").write_bytes(t_bytes)
    stage_tar_gz = v11pack.pack_stage_tar_gz(
        root_json_bytes=b'{"signed":{"_type":"root"}}',
        release_specs={
            "rel1": v11pack.ReleasePackSpec(
                rel_dir=rel1_dir,
                expected_files={"targets.json": (len(t_bytes), _sha256_hex(t_bytes))},
            )
        },
        tools_dir=v11pack.TOOLS_DIR,
    )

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
        rel2_blob_sha256=f"sha256:{rel2_blob_hex}",
        rel3_blob_sha256="sha256:" + "55" * 32,
        stage_tar_gz=stage_tar_gz,
        _sign_fn=_fake_sign,
    )
    return pack, rel2_blob_hex, rel2_hex, rel3_hex


class V11UserScopeCanaryTests(Base):
    def _run_v11_check(self, mutate_world=None, *, pack_builder=None, pack_error: str | None = None):
        case_dir = Path(tempfile.mkdtemp(dir=self.tmp, prefix="case-"))
        pack, rel2_blob_hex, rel2_hex, rel3_hex = _make_fake_pack(case_dir)
        self.world = V11FakeWorld(
            rel2_blob_hex=rel2_blob_hex,
            rel2_tree_hex=rel2_hex,
            rel3_tree_hex=rel3_hex,
        )
        if mutate_world is not None:
            mutate_world(self.world)
        self.ctx = self.make_ctx(case_dir / "state")
        self.make_golden()

        if pack_builder is not None:
            self.ctx.v11_pack_builder = pack_builder
        elif pack_error is not None:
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
            for tool in v11pack.V11_DEVICE_TOOLS:
                self.assertIn(f"tools/{tool}", names)

    def test_v11_o2_missing_briefing_accepted_fails_v1_and_skips_v2_to_v6(self):
        rc, summary, _world, pack = self._run_v11_check(
            lambda w: setattr(w, "v11_o2_accept_missing", True)
        )
        self.assertEqual(rc, 1)
        steps = self.steps(summary)
        self.assertEqual(steps["v1"]["status"], "fail")
        self.assertIn("unexpectedly exited 0", steps["v1"]["evidence"])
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

    def test_v11_m3_projection_empty_extra_container_or_unicode_escaped_trust_literal_fails_v3(self):
        rel2_blob_hex = "44" * 32
        rel2_tree_hex = "22" * 32
        state_dir = v11pack.CANARY_STATE_DIR
        good_vars = json.dumps(
            {
                "tendcf_file": {
                    v11pack.CANARY_FILE_PATH: {
                        "bundle": "ade-capsule",
                        "conflict_policy": "refuse",
                        "group": v11pack.CANARY_GROUP,
                        "mode": "0755",
                        "owner": v11pack.CANARY_USER,
                        "source": f"{state_dir}/blobs/sha256-{rel2_blob_hex}",
                        "state": "present",
                    }
                },
                "tendcf_symlink": {
                    v11pack.CANARY_SKILL_LOOSE: {
                        "bundle": "ade-capsule",
                        "conflict_policy": "refuse",
                        "group": v11pack.CANARY_GROUP,
                        "owner": v11pack.CANARY_USER,
                        "state": "present",
                        "target": f"{state_dir}/generations/sha256-{rel2_tree_hex}/loose",
                        "target_kind": "tree",
                    },
                    v11pack.CANARY_SKILL_STEPS: {
                        "bundle": "ade-capsule",
                        "conflict_policy": "refuse",
                        "group": v11pack.CANARY_GROUP,
                        "owner": v11pack.CANARY_USER,
                        "state": "present",
                        "target": f"{state_dir}/generations/sha256-{rel2_tree_hex}/steps",
                        "target_kind": "tree",
                    },
                },
            },
            sort_keys=True,
        )
        dup_top = f'{{"vars":{{"shadow":"ignored"}},"vars":{good_vars}}}'.encode("utf-8")
        dup_nested = (
            '{"vars":{"tendcf_file":{'
            f'"{v11pack.CANARY_FILE_PATH}":{{"state":"absent"}},'
            f'"{v11pack.CANARY_FILE_PATH}":{{"state":"present"}}'
            '}}}'
        ).encode("utf-8")
        bad_payloads = (
            ("empty object", b"{}"),
            ("extra container", b'{"vars":{},"extra":1}'),
            ("unicode-escaped sha256", b'{"vars":{"k":"\\u0073ha256:0000"}}'),
            ("duplicate top-level vars", dup_top),
            ("duplicate nested key", dup_nested),
        )
        for label, payload in bad_payloads:
            with self.subTest(label):
                rc, summary, _world, _pack = self._run_v11_check(
                    lambda w, p=payload: setattr(w, "v11_proj_override", p)
                )
                self.assertEqual(rc, 1)
                steps = self.steps(summary)
                self.assertEqual(steps["v3"]["status"], "fail")
                self.assertIn("N-5", steps["v3"]["evidence"])

    def test_v11_m4_ledger_prefix_or_stale_digest_fails_v3_and_v4(self):
        # Prefix-extended destination that passes naive substring match must fail TSV check.
        bad_rel2 = (
            f"{v11pack.CANARY_SKILL_LOOSE}-extra\tade-user\tade-skills\tsha256:{'22' * 32}\tloose\t/x\tadmin\n"
            f"{v11pack.CANARY_SKILL_STEPS}\tade-user\tade-skills\tsha256:{'22' * 32}\tsteps\t/y\tadmin\n"
        ).encode("utf-8")
        rc, summary, _world, _pack = self._run_v11_check(
            lambda w: setattr(w, "v11_rel2_ledger_override", bad_rel2)
        )
        self.assertEqual(rc, 1)
        self.assertEqual(self.steps(summary)["v3"]["status"], "fail")
        self.assertIn("managed-links.tsv", self.steps(summary)["v3"]["evidence"])

        # Stale gen2 digest remaining on steps row after rel3 must fail v4.
        bad_rel3 = (
            f"{v11pack.CANARY_SKILL_STEPS}\tade-user\tade-skills\tsha256:{'22' * 32}\tsteps\t"
            f"{v11pack.CANARY_STATE_DIR}/generations/sha256-{'33' * 32}/steps\tadmin\n"
        ).encode("utf-8")
        rc3, summary3, _w3, _p3 = self._run_v11_check(
            lambda w: setattr(w, "v11_rel3_ledger_override", bad_rel3)
        )
        self.assertEqual(rc3, 1)
        self.assertEqual(self.steps(summary3)["v4"]["status"], "fail")
        self.assertIn("managed-links.tsv", self.steps(summary3)["v4"]["evidence"])

    def test_v11_m5_gen2_symlink_or_corrupt_bytes_fails_v4(self):
        for knob in ("v11_gen2_is_symlink", "v11_gen2_corrupt_bytes"):
            with self.subTest(knob):
                rc, summary, _world, _pack = self._run_v11_check(
                    lambda w, k=knob: setattr(w, k, True)
                )
                self.assertEqual(rc, 1)
                steps = self.steps(summary)
                self.assertEqual(steps["v4"]["status"], "fail")
                self.assertIn("H8 violation", steps["v4"]["evidence"])

    def test_v11_m6_readonly_doctor_mutation_of_ledger_anchor_or_mode_fails_v5(self):
        for knob in ("v11_doctor_mutates_ledger", "v11_doctor_mutates_anchor", "v11_doctor_mutates_mode"):
            with self.subTest(knob):
                rc, summary, _world, _pack = self._run_v11_check(
                    lambda w, k=knob: setattr(w, k, True)
                )
                self.assertEqual(rc, 1)
                steps = self.steps(summary)
                self.assertEqual(steps["v5"]["status"], "fail")
                self.assertIn("read-only doctor mutated", steps["v5"]["evidence"])
                self.assertEqual(steps["v6"]["status"], "skip")

    def test_v11_post_reboot_drift_mode_or_stage_cleanup_failure_fails_v6(self):
        for knob in ("v11_post_reboot_doctor_fail", "v11_post_reboot_bad_mode", "v11_stage_rm_fail"):
            with self.subTest(knob):
                rc, summary, _world, _pack = self._run_v11_check(
                    lambda w, k=knob: setattr(w, k, True)
                )
                self.assertEqual(rc, 1)
                steps = self.steps(summary)
                for sid in ("v1", "v2", "v3", "v4", "v5"):
                    self.assertEqual(steps[sid]["status"], "pass", (knob, sid))
                self.assertEqual(steps["v6"]["status"], "fail")

    def test_v11_reboot_failure_skips_v6(self):
        rc, summary, _world, _pack = self._run_v11_check(
            lambda w: setattr(w, "reboot_changes_uuid", False)
        )
        self.assertEqual(rc, 1)
        steps = self.steps(summary)
        self.assertEqual(steps["10"]["status"], "fail")
        self.assertEqual(steps["v6"]["status"], "skip")
        self.assertIn("step 10 failed", steps["v6"]["evidence"])

    def test_v11_m1_host_cleanup_failure_surfaces_and_still_deletes_vm(self):
        pack, rel2_blob_hex, rel2_hex, rel3_hex = _make_fake_pack(self.tmp)

        def _failing_cleanup():
            raise v11pack.V11CanaryPackError(
                f"failed to remove host ephemeral keypack dir {pack.workdir}: simulated EACCES"
            )

        pack.cleanup = _failing_cleanup  # type: ignore[method-assign]
        rc, summary, _world, _p = self._run_v11_check(pack_builder=lambda: pack)
        self.assertEqual(rc, 1)
        steps = self.steps(summary)
        self.assertEqual(steps["v11-cleanup"]["status"], "fail")
        self.assertIn(str(pack.workdir), steps["v11-cleanup"]["evidence"])
        self.assertEqual(steps["11"]["status"], "pass", "VM clone must still be deleted on keypack cleanup error")

    def test_v11_m2_timeout_produces_preflight_refusal_and_cleans_up_key_dir(self):
        # 1. Direct TimeoutExpired from pack_builder is normalized into exit 2 refusal before cloning.
        def _timeout_builder():
            raise subprocess.TimeoutExpired(cmd=["uv", "run"], timeout=180)

        rc, summary, world, _pack = self._run_v11_check(pack_builder=_timeout_builder)
        self.assertEqual(rc, 2)
        self.assertFalse(any("clone" in call[0] for call in world.calls))
        self.assertIn("timed out", summary["steps"][0]["evidence"])

        # 2. Real build_v11_canary_pack invokes compile_runner, reports timeout, and removes its key dir (L1).
        created_dirs: list[Path] = []
        compile_calls: list[str] = []
        orig_mkdtemp = tempfile.mkdtemp

        def _track_mkdtemp(*args, **kwargs):
            d = orig_mkdtemp(*args, **kwargs)
            if kwargs.get("prefix") == "tendcf-v11-canary-host-":
                created_dirs.append(Path(d))
            return d

        def _timeout_compile(**kwargs):
            compile_calls.append(kwargs["job_a_run_id"])
            raise subprocess.TimeoutExpired(cmd=["tendcf", "release", "compile-fleet"], timeout=180)

        with mock.patch.object(v11pack.tempfile, "mkdtemp", side_effect=_track_mkdtemp):
            with self.assertRaises(v11pack.V11CanaryPackError) as cm:
                v11pack.build_v11_canary_pack(compile_runner=_timeout_compile)
        self.assertEqual(compile_calls, ["canary-v11-rel1"])
        self.assertIn("timed out", str(cm.exception))
        self.assertEqual(len(created_dirs), 1)
        self.assertFalse(created_dirs[0].exists(), "ephemeral key workdir must be removed after timeout")

    def test_v11_r2_m1_interrupted_during_pack_build_records_residual_key_dir_and_exits_130(self):
        created_dirs: list[Path] = []
        orig_mkdtemp = tempfile.mkdtemp

        def _track_mkdtemp(*args, **kwargs):
            d = orig_mkdtemp(*args, **kwargs)
            if kwargs.get("prefix") == "tendcf-v11-canary-host-":
                created_dirs.append(Path(d))
            return d

        def _interrupt_compile(**kwargs):
            raise drv.Interrupted("SIGTERM")

        def _fail_remove(workdir: Path) -> None:
            raise v11pack.V11CanaryPackError(f"failed to remove host ephemeral keypack dir {workdir}: EACCES")

        try:
            with (
                mock.patch.object(v11pack.tempfile, "mkdtemp", side_effect=_track_mkdtemp),
                mock.patch.object(v11pack, "_remove_host_workdir", side_effect=_fail_remove),
            ):
                rc, summary, world, _pack = self._run_v11_check(
                    pack_builder=lambda: v11pack.build_v11_canary_pack(compile_runner=_interrupt_compile)
                )
            self.assertEqual(rc, 130)
            self.assertFalse(any("clone" in call[0] for call in world.calls))
            steps = self.steps(summary)
            self.assertEqual(steps["interrupted"]["status"], "fail")
            self.assertEqual(steps["v11-cleanup"]["status"], "fail")
            self.assertEqual(len(created_dirs), 1)
            self.assertIn(str(created_dirs[0]), steps["v11-cleanup"]["evidence"])
        finally:
            for d in created_dirs:
                if d.exists():
                    v11pack.shutil.rmtree(d, ignore_errors=True)

    def test_v11_h2_production_packer_allowlist_no_symlinks_and_private_key_bytes_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            tools_dir = root / "tools"
            tools_dir.mkdir()
            for tool in v11pack.V11_DEVICE_TOOLS:
                (tools_dir / tool).write_bytes(b"# pure stdlib tool\n")

            rel_dir = root / "rel1"
            (rel_dir / "targets").mkdir(parents=True)
            goal_bytes = b'{"schema_version":11}'
            (rel_dir / "targets" / "canary-mac.goal.json").write_bytes(goal_bytes)
            # Unexpected unsigned extra file (e.g. job-a-manifest.json or stray secret) MUST NOT be archived!
            (rel_dir / "job-a-manifest.json").write_bytes(b'{"unsigned":true}')
            (rel_dir / "stray-extra.txt").write_bytes(b"should not be packed")

            spec = v11pack.ReleasePackSpec(
                rel_dir=rel_dir,
                expected_files={
                    "targets/canary-mac.goal.json": (len(goal_bytes), _sha256_hex(goal_bytes))
                },
            )
            archive = v11pack.pack_stage_tar_gz(
                root_json_bytes=b'{"signed":{"_type":"root"}}',
                release_specs={"rel1": spec},
                tools_dir=tools_dir,
            )
            with tarfile.open(fileobj=io.BytesIO(archive), mode="r:gz") as tf:
                names = set(tf.getnames())
            self.assertIn("releases/rel1/targets/canary-mac.goal.json", names)
            self.assertNotIn("releases/rel1/job-a-manifest.json", names)
            self.assertNotIn("releases/rel1/stray-extra.txt", names)

            # Symlink tool must be rejected by O_NOFOLLOW.
            sym_tools = root / "tools-sym"
            sym_tools.mkdir()
            for tool in v11pack.V11_DEVICE_TOOLS[:-1]:
                (sym_tools / tool).write_bytes(b"# ok\n")
            (sym_tools / v11pack.V11_DEVICE_TOOLS[-1]).symlink_to(tools_dir / v11pack.V11_DEVICE_TOOLS[-1])
            with self.assertRaises(v11pack.V11CanaryPackError):
                v11pack.pack_stage_tar_gz(
                    root_json_bytes=b"{}",
                    release_specs={"rel1": spec},
                    tools_dir=sym_tools,
                )

            # Sanitized private-key PEM marker under innocuous filename must be rejected by byte scan (M4 scanner-safe).
            pem_like = (
                b"-----" + b"BEGIN " + b"PRIVATE" + b" KEY" + b"-----\n"
                b"TEST-FIXTURE-NOT-A-REAL-KEY\n"
                b"-----" + b"END " + b"PRIVATE" + b" KEY" + b"-----\n"
            )
            (rel_dir / "targets" / "innocuous.json").write_bytes(pem_like)
            bad_spec = v11pack.ReleasePackSpec(
                rel_dir=rel_dir,
                expected_files={
                    "targets/innocuous.json": (len(pem_like), _sha256_hex(pem_like))
                },
            )
            with self.assertRaises(v11pack.V11CanaryPackError):
                v11pack.pack_stage_tar_gz(
                    root_json_bytes=b"{}",
                    release_specs={"rel1": bad_spec},
                    tools_dir=tools_dir,
                )

            # Digest mismatch on allowlisted target must be rejected.
            tampered_spec = v11pack.ReleasePackSpec(
                rel_dir=rel_dir,
                expected_files={
                    "targets/canary-mac.goal.json": (len(goal_bytes), "0" * 64)
                },
            )
            with self.assertRaises(v11pack.V11CanaryPackError):
                v11pack.pack_stage_tar_gz(
                    root_json_bytes=b"{}",
                    release_specs={"rel1": tampered_spec},
                    tools_dir=tools_dir,
                )

    def test_v11_m7_policy_tar_deterministic_and_refuses_fifo_without_blocking(self):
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
            pdir = Path(td)
            (pdir / "promises.cf").write_text("# ok\n", encoding="utf-8")
            os.mkfifo(pdir / "stall.fifo")
            with self.assertRaises(v11pack.V11CanaryPackError):
                v11pack.build_deterministic_policy_tar_bytes(pdir)

        # R2 L2: verify regular policy file open passes O_NOFOLLOW | O_NONBLOCK and handles post-lstat FIFO swap without blocking.
        with tempfile.TemporaryDirectory() as td:
            pdir = Path(td)
            target = pdir / "promises.cf"
            target.write_text("# ok\n", encoding="utf-8")
            real_open = os.open
            file_open_flags: list[int] = []

            def _record_open(path, flags, *args, **kwargs):
                if path == "promises.cf" and "dir_fd" in kwargs:
                    file_open_flags.append(flags)
                return real_open(path, flags, *args, **kwargs)

            with mock.patch.object(v11pack.os, "open", side_effect=_record_open):
                v11pack.build_deterministic_policy_tar_bytes(pdir)
            self.assertEqual(len(file_open_flags), 1)
            self.assertTrue(file_open_flags[0] & os.O_NOFOLLOW)
            self.assertTrue(file_open_flags[0] & os.O_NONBLOCK)

            # Simulate concurrent replacement of promises.cf with a FIFO right between lstat and open.
            def _swap_to_fifo_open(path, flags, *args, **kwargs):
                if path == "promises.cf" and "dir_fd" in kwargs:
                    target.unlink()
                    os.mkfifo(target)
                return real_open(path, flags, *args, **kwargs)

            with mock.patch.object(v11pack.os, "open", side_effect=_swap_to_fifo_open):
                with self.assertRaises(v11pack.V11CanaryPackError) as cm:
                    v11pack.build_deterministic_policy_tar_bytes(pdir)
            self.assertIn("non-regular", str(cm.exception))

    def test_v11_guest_stage_regex_rejects_trailing_newline(self):
        good = "/var/tmp/tendcf-v11-stage.abc123"
        self.assertIsNotNone(drv.V11_GUEST_STAGE_RE.match(good))
        self.assertIsNone(drv.V11_GUEST_STAGE_RE.match(good + "\n"))


if __name__ == "__main__":
    unittest.main()
