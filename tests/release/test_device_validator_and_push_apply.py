"""Pure-stdlib isolated tests (`python3 -I -S -W error`) for Step 6f on-device TUF validator & push-apply."""

from __future__ import annotations

import datetime
import fcntl
import hashlib
import importlib.util
import io
import json
import os
import signal
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent.parent


def _load_mod(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


_TEST_SIGNER = _load_mod("_t6f_ed_signer", REPO / "tests" / "approval" / "_ed25519_test_signer.py")
_TUF = _load_mod("_t6f_tuf", REPO / "tools" / "tuf_release.py")
_DV = _load_mod("_t6f_dv", REPO / "tools" / "tendcf_validate.py")

NOW = datetime.datetime(2026, 11, 29, 20, 0, 0, tzinfo=datetime.timezone.utc)
HOST_A_KEY = "ed25519:" + "a" * 64
HOST_B_KEY = "ed25519:" + "b" * 64


def _mk_signer(seed_byte: int):
    seed = bytes([seed_byte] * 32)
    pub = _TEST_SIGNER.public_key_from_seed(seed)
    kid = "ed25519:" + pub.hex()
    return _TUF.CallbackSigner(kid, lambda msg, s=seed: _TEST_SIGNER.sign(s, msg)), kid


def _build_policy_tar_bytes(files: dict[str, tuple[int, bytes]]) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.USTAR_FORMAT) as tf:
        seen_dirs: set[str] = set()
        for rel in sorted(files.keys()):
            parts = rel.split("/")
            for i in range(1, len(parts)):
                drel = "/".join(parts[:i])
                if drel not in seen_dirs:
                    seen_dirs.add(drel)
                    di = tarfile.TarInfo(name=f"policy/{drel}")
                    di.type = tarfile.DIRTYPE
                    di.mode = 0o755
                    di.uid = 0
                    di.gid = 0
                    di.mtime = 0
                    tf.addfile(di)
            mode, data = files[rel]
            fi = tarfile.TarInfo(name=f"policy/{rel}")
            fi.type = tarfile.REGTYPE
            fi.mode = mode
            fi.uid = 0
            fi.gid = 0
            fi.mtime = 0
            fi.size = len(data)
            tf.addfile(fi, io.BytesIO(data))
    return buf.getvalue()


def _make_goal_bytes(
    *,
    host_key: str,
    policy_tar_bytes: bytes,
    service_cmd: list[str] | None = None,
    schema_version: int = 9,
    tier: str = "operator",
    local_yes_required: bool = False,
    supervisor: str = "systemd",
    advisor_keys: dict[str, dict[str, str]] | None = None,
    policy_sha_override: str | None = None,
) -> bytes:
    pt_sha = policy_sha_override or ("sha256:" + hashlib.sha256(policy_tar_bytes).hexdigest())
    dt_entries: dict[str, object] = {
        "agent": {
            "tendcf-agent": {
                "sha256": "sha256:" + "d" * 64,
                "state": "present",
                "version": "ops-v1.0.0",
            }
        },
        "policy-tree": {
            "tree": {
                "sha256": pt_sha,
                "state": "present",
            }
        },
        "supervisor": {
            "host": {
                "name": supervisor,
                "state": "present",
            }
        },
        "trust-policy": {
            "consent": {
                "local_yes_required": local_yes_required,
                "state": "present",
                "tier": tier,
            }
        },
    }
    if advisor_keys is not None:
        dt_entries["advisor-key"] = advisor_keys

    if supervisor == "nixos":
        supervision_dom: dict[str, object] = {"coverage": "deliberately-unmanaged"}
    else:
        unit_obj = (
            {"systemd": {"enabled": True, "restart": "on-failure", "wanted_by": "multi-user.target"}}
            if supervisor == "systemd"
            else {"launchd": {"domain": "system", "keep_alive": True, "run_at_load": True}}
        )
        supervision_dom = {
            "coverage": "comprehensive",
            "entries": {
                "service": {
                    "com.tendcf.demo.main": {
                        "bundle": "demo",
                        "command": service_cmd or ["/usr/bin/demo", "--serve"],
                        "run_as": "demo",
                        "state": "present",
                        "unit": unit_obj,
                        "working_dir": "/",
                    }
                }
            },
        }

    doc = {
        "domains": {
            "device-trust": {
                "coverage": "comprehensive",
                "entries": dt_entries,
            },
            "supervision": supervision_dom,
        },
        "host": host_key,
        "schema_version": schema_version,
    }
    return _TUF.jcs_bytes(doc)


def _base_custom(release_num: int) -> dict[str, object]:
    return {
        "release_number": release_num,
        "site_repo": "https://github.com/example/tendcf-private-home",
        "site_private_commit": "1" * 40,
        "site_private_tree": "2" * 40,
        "site_lock_sha256": "sha256:" + "3" * 64,
        "tendcf_rev": "4" * 40,
        "tendcf_tree": "5" * 40,
        "gate_tools_tendcf_rev": "4" * 40,
        "plugin_set": {
            "in_tree": [],
            "out_of_tree": [],
            "canonical_digest": "sha256:" + "6" * 64,
        },
        "signer_backend": "ci-env-secret",
        "signer_path": "job-b-ci",
        "break_glass": False,
        "job_a_run_id": f"gha-run-{release_num}",
        "job_b_prime_run_id": f"gha-bp-{release_num}",
        "ceremony_marker_id": None,
    }


def _make_tuf_keyring():
    r1, r1k = _mk_signer(11)
    r2, r2k = _mk_signer(12)
    r3, r3k = _mk_signer(13)
    ts, tsk = _mk_signer(21)
    sn, snk = _mk_signer(22)
    tg, tgk = _mk_signer(23)
    roles = {
        "root": _TUF.TufRoleSpec(keyids=(r1k, r2k, r3k), threshold=2),
        "timestamp": _TUF.TufRoleSpec(keyids=(tsk,), threshold=1),
        "snapshot": _TUF.TufRoleSpec(keyids=(snk,), threshold=1),
        "targets": _TUF.TufRoleSpec(keyids=(tgk,), threshold=1),
    }
    root_v1 = _TUF.build_root_metadata(
        version=1,
        expires=NOW + datetime.timedelta(days=365),
        roles=roles,
        signers=(r1, r2),
    )
    return {
        "root_signers": (r1, r2, r3),
        "root_keys": (r1k, r2k, r3k),
        "ts": ts,
        "sn": sn,
        "tg": tg,
        "roles": roles,
        "root_v1": root_v1,
    }


def _cut_release(
    release_dir: Path,
    *,
    kr: dict,
    trusted_root_bytes: bytes,
    release_version: int,
    policy_tar_bytes: bytes,
    host_goals: dict[str, bytes],
    previous_hwm=None,
    now: datetime.datetime = NOW,
):
    targets_dir = release_dir / "targets"
    targets_dir.mkdir(parents=True, exist_ok=True)
    _TUF.atomic_write_bytes(release_dir / "root.json", trusted_root_bytes, mode=0o644)
    _TUF.atomic_write_bytes(targets_dir / "policy-tree.tar", policy_tar_bytes, mode=0o644)
    target_digests: dict[str, tuple[int, str]] = {
        "targets/policy-tree.tar": (len(policy_tar_bytes), _TUF.sha256_hex(policy_tar_bytes)),
    }
    for host_id, gbytes in host_goals.items():
        _TUF.atomic_write_bytes(targets_dir / f"{host_id}.goal.json", gbytes, mode=0o644)
        target_digests[f"targets/{host_id}.goal.json"] = (len(gbytes), _TUF.sha256_hex(gbytes))
    return _TUF.build_and_sign_tuf_release(
        trusted_root_bytes=trusted_root_bytes,
        release_dir=release_dir,
        target_digests=target_digests,
        custom=_base_custom(release_version),
        release_version=release_version,
        targets_signers=(kr["tg"],),
        snapshot_signers=(kr["sn"],),
        timestamp_signers=(kr["ts"],),
        previous_hwm=previous_hwm,
        now=now,
    )


class DeviceValidatorAndPushApplyTests(unittest.TestCase):
    def test_end_to_end_init_push_apply_status_run_and_v2_upgrade(self) -> None:
        """Full Step 6f lifecycle: init -> push/bundle-host -> dry-run -> apply v1 -> status -> run -> apply v2 -> refresh."""
        kr = _make_tuf_keyring()
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            state_a = d / "state-a"
            proj_out = d / "data" / "host_specific.json"
            proj_out.parent.mkdir(parents=True)
            policy_link = d / "inputs-policy"

            # 1. Bootstrap device state for host-a
            init_rep = _DV.init_device_state(
                state_a,
                bootstrap_root_bytes=kr["root_v1"],
                host_id="host-a",
                host_key=HOST_A_KEY,
                expected_supervisor="systemd",
                now=NOW,
            )
            self.assertEqual(init_rep["status"], "initialized")
            self.assertEqual(stat.S_IMODE(os.lstat(state_a).st_mode), 0o700)
            self.assertEqual(stat.S_IMODE(os.lstat(state_a / "trusted-root.json").st_mode), 0o600)

            # Re-init must fail closed
            with self.assertRaises(_DV.DeviceValidateError) as cm_reinit:
                _DV.init_device_state(
                    state_a,
                    bootstrap_root_bytes=kr["root_v1"],
                    host_id="host-a",
                    host_key=HOST_A_KEY,
                    now=NOW,
                )
            self.assertEqual(cm_reinit.exception.code, "already_initialized")

            # 2. Cut multi-host release v1 (host-a + host-b)
            pol_v1 = _build_policy_tar_bytes(
                {
                    "promises.cf": (0o644, b"body common control { bundlesequence => { \"tendcf_services\" }; }\n"),
                    "bin/helper.sh": (0o755, b"#!/bin/sh\necho v1\n"),
                }
            )
            goal_a_v1 = _make_goal_bytes(host_key=HOST_A_KEY, policy_tar_bytes=pol_v1, service_cmd=["/usr/bin/demo", "v1"])
            goal_b_v1 = _make_goal_bytes(host_key=HOST_B_KEY, policy_tar_bytes=pol_v1, service_cmd=["/usr/bin/secret-b"])
            rel1_dir = d / "rel-1"
            v1 = _cut_release(
                rel1_dir,
                kr=kr,
                trusted_root_bytes=kr["root_v1"],
                release_version=1,
                policy_tar_bytes=pol_v1,
                host_goals={"host-a": goal_a_v1, "host-b": goal_b_v1},
                now=NOW,
            )

            # 3. Per-host bundle isolation proof: host-a bundle MUST NOT contain host-b.goal.json!
            bundle_a = _DV.bundle_host_release(rel1_dir, host_id="host-a")
            with tarfile.open(fileobj=io.BytesIO(bundle_a), mode="r:") as tf:
                names = set(tf.getnames())
            self.assertIn("targets/host-a.goal.json", names)
            self.assertIn("targets/policy-tree.tar", names)
            self.assertNotIn("targets/host-b.goal.json", names)

            # 4. Dry-run leaves zero persistent mutations
            dry_rep = _DV.verify_and_apply_release(
                state_a,
                release_source=bundle_a,
                is_bundle=True,
                dry_run=True,
                projection_out=proj_out,
                policy_symlink=policy_link,
                now=NOW,
            )
            self.assertEqual(dry_rep["status"], "dry_run")
            self.assertTrue(dry_rep["would_change"])
            self.assertFalse((state_a / "hwm.json").exists())
            self.assertFalse(os.path.lexists(state_a / "current"))
            self.assertFalse(proj_out.exists())

            # 5. Push via CLI subprocess transport (`push` -> `apply --bundle -`)
            rc_push, out_push, err_push = _DV.push_release_to_host(
                rel1_dir,
                host_id="host-a",
                transport_cmd=[
                    sys.executable,
                    "-I",
                    "-S",
                    str(REPO / "tools" / "tendcf_validate.py"),
                    "apply",
                    "--state-dir",
                    str(state_a),
                    "--bundle",
                    "-",
                    "--projection-out",
                    str(proj_out),
                    "--policy-symlink",
                    str(policy_link),
                    "--now",
                    _TUF.format_utc_timestamp(NOW),
                ],
            )
            self.assertEqual(rc_push, 0, f"push failed: stdout={out_push} stderr={err_push}")
            push_doc = json.loads(out_push)
            self.assertEqual(push_doc["status"], "applied")
            self.assertEqual(push_doc["new_version"], 1)
            self.assertEqual(stat.S_IMODE(os.lstat(proj_out).st_mode), 0o600)
            proj_data = json.loads(proj_out.read_text(encoding="utf-8"))
            self.assertEqual(proj_data["vars"]["tendcf_service"]["com.tendcf.demo.main"]["command"], ["/usr/bin/demo", "v1"])
            self.assertNotIn("device-trust", proj_out.read_text(encoding="utf-8"))
            self.assertEqual((policy_link / "bin" / "helper.sh").read_bytes(), b"#!/bin/sh\necho v1\n")
            self.assertEqual(stat.S_IMODE(os.lstat(policy_link / "bin" / "helper.sh").st_mode), 0o755)

            # 6. Status verifies integrity
            st_rep = _DV.get_device_status(state_a)
            self.assertTrue(st_rep["integrity_verified"])
            self.assertEqual(st_rep["high_water_mark"]["targets_version"], 1)

            # 7. Idempotent re-push reports unchanged
            re_rep = _DV.verify_and_apply_release(
                state_a,
                release_source=bundle_a,
                is_bundle=True,
                projection_out=proj_out,
                now=NOW + datetime.timedelta(minutes=5),
            )
            self.assertEqual(re_rep["status"], "unchanged")

            # 8. `run` convergence wrapper re-verifies, re-projects, and executes child
            marker_out = d / "ran.txt"
            rc_run, run_rep = _DV.run_converge(
                state_a,
                projection_out=proj_out,
                command=[
                    sys.executable,
                    "-I",
                    "-S",
                    "-c",
                    f"import pathlib; pathlib.Path({str(marker_out)!r}).write_bytes(pathlib.Path({str(proj_out)!r}).read_bytes())",
                ],
                timeout_seconds=15.0,
            )
            self.assertEqual(rc_run, 0)
            self.assertEqual(run_rep["status"], "ok")
            self.assertTrue(run_rep["complete"])
            self.assertEqual(marker_out.read_bytes(), proj_out.read_bytes())

            # 9. Cut release v2 with new policy + new service arg and apply
            pol_v2 = _build_policy_tar_bytes(
                {
                    "promises.cf": (0o644, b"body common control { bundlesequence => { \"tendcf_services\" }; }\n# v2\n"),
                    "bin/helper.sh": (0o755, b"#!/bin/sh\necho v2\n"),
                }
            )
            goal_a_v2 = _make_goal_bytes(host_key=HOST_A_KEY, policy_tar_bytes=pol_v2, service_cmd=["/usr/bin/demo", "v2"])
            rel2_dir = d / "rel-2"
            _cut_release(
                rel2_dir,
                kr=kr,
                trusted_root_bytes=kr["root_v1"],
                release_version=2,
                policy_tar_bytes=pol_v2,
                host_goals={"host-a": goal_a_v2},
                previous_hwm=v1.next_high_water_mark,
                now=NOW + datetime.timedelta(hours=1),
            )
            v2_rep = _DV.verify_and_apply_release(
                state_a,
                release_source=rel2_dir,
                projection_out=proj_out,
                policy_symlink=policy_link,
                now=NOW + datetime.timedelta(hours=1),
            )
            self.assertEqual(v2_rep["status"], "applied")
            self.assertEqual(v2_rep["old_version"], 1)
            self.assertEqual(v2_rep["new_version"], 2)
            self.assertTrue(v2_rep["goal_changed"])
            self.assertTrue(v2_rep["policy_changed"])
            self.assertEqual((policy_link / "bin" / "helper.sh").read_bytes(), b"#!/bin/sh\necho v2\n")

            # 10. Rollback to v1 MUST fail closed and leave v2 intact
            with self.assertRaises(_DV.DeviceValidateError) as cm_rb:
                _DV.verify_and_apply_release(
                    state_a,
                    release_source=rel1_dir,
                    projection_out=proj_out,
                    now=NOW + datetime.timedelta(hours=2),
                )
            self.assertEqual(cm_rb.exception.code, "tuf_error")
            self.assertEqual(_DV.get_device_status(state_a)["high_water_mark"]["targets_version"], 2)
            self.assertTrue(list((state_a / "rejects").glob("reject-*.json")))

    def test_security_refusals_host_ceiling_digest_consent_advisor_and_tuf_attacks(self) -> None:
        """Fail closed on cross-device replay, schema ceiling, policy-tree mismatch, consent gate, self-advisor, expiry, revocation."""
        kr = _make_tuf_keyring()
        pol = _build_policy_tar_bytes({"promises.cf": (0o644, b"# ok\n")})
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            state_a = d / "state-a"
            _DV.init_device_state(
                state_a,
                bootstrap_root_bytes=kr["root_v1"],
                host_id="host-a",
                host_key=HOST_A_KEY,
                max_schema_version=9,
                expected_supervisor="systemd",
                now=NOW,
            )

            # A. TC-11 cross-device replay: host-b key inside targets/host-a.goal.json
            rel_cross = d / "rel-cross"
            _cut_release(
                rel_cross,
                kr=kr,
                trusted_root_bytes=kr["root_v1"],
                release_version=1,
                policy_tar_bytes=pol,
                host_goals={"host-a": _make_goal_bytes(host_key=HOST_B_KEY, policy_tar_bytes=pol)},
                now=NOW,
            )
            with self.assertRaises(_DV.DeviceValidateError) as cm:
                _DV.verify_and_apply_release(state_a, release_source=rel_cross, now=NOW)
            self.assertEqual(cm.exception.code, "host_mismatch")

            # B. schema_version above ceiling -> distinct exit code 3 + version_above_ceiling
            rel_ceil = d / "rel-ceil"
            _cut_release(
                rel_ceil,
                kr=kr,
                trusted_root_bytes=kr["root_v1"],
                release_version=1,
                policy_tar_bytes=pol,
                host_goals={"host-a": _make_goal_bytes(host_key=HOST_A_KEY, policy_tar_bytes=pol, schema_version=10)},
                now=NOW,
            )
            with self.assertRaises(_DV.DeviceValidateError) as cm:
                _DV.verify_and_apply_release(state_a, release_source=rel_ceil, now=NOW)
            self.assertEqual(cm.exception.code, "version_above_ceiling")
            self.assertEqual(cm.exception.exit_code, _DV.EXIT_VERSION_ABOVE_CEILING)

            # C. Map §9.8 policy-tree digest mismatch
            rel_pt = d / "rel-pt-mismatch"
            _cut_release(
                rel_pt,
                kr=kr,
                trusted_root_bytes=kr["root_v1"],
                release_version=1,
                policy_tar_bytes=pol,
                host_goals={
                    "host-a": _make_goal_bytes(
                        host_key=HOST_A_KEY,
                        policy_tar_bytes=pol,
                        policy_sha_override="sha256:" + "0" * 64,
                    )
                },
                now=NOW,
            )
            with self.assertRaises(_DV.DeviceValidateError) as cm:
                _DV.verify_and_apply_release(state_a, release_source=rel_pt, now=NOW)
            self.assertEqual(cm.exception.code, "policy_digest_mismatch")

            # D. Consent gate: tier="consented" or local_yes_required=True refused on Step 6 push-only
            for slug, tier, lyr in (("consented", "consented", False), ("local_yes", "operator", True)):
                rel_c = d / f"rel-{slug}"
                _cut_release(
                    rel_c,
                    kr=kr,
                    trusted_root_bytes=kr["root_v1"],
                    release_version=1,
                    policy_tar_bytes=pol,
                    host_goals={
                        "host-a": _make_goal_bytes(
                            host_key=HOST_A_KEY,
                            policy_tar_bytes=pol,
                            tier=tier,
                            local_yes_required=lyr,
                        )
                    },
                    now=NOW,
                )
                with self.assertRaises(_DV.DeviceValidateError) as cm:
                    _DV.verify_and_apply_release(state_a, release_source=rel_c, now=NOW)
                self.assertEqual(cm.exception.code, "consent_required")

            # E. Device's own host key inside advisor-key refused
            rel_ak = d / "rel-self-advisor"
            _cut_release(
                rel_ak,
                kr=kr,
                trusted_root_bytes=kr["root_v1"],
                release_version=1,
                policy_tar_bytes=pol,
                host_goals={
                    "host-a": _make_goal_bytes(
                        host_key=HOST_A_KEY,
                        policy_tar_bytes=pol,
                        advisor_keys={HOST_A_KEY: {"role": "owner", "state": "present"}},
                    )
                },
                now=NOW,
            )
            with self.assertRaises(_DV.DeviceValidateError) as cm:
                _DV.verify_and_apply_release(state_a, release_source=rel_ak, now=NOW)
            self.assertEqual(cm.exception.code, "schema_invalid")

            # F. Expired timestamp & revoked version refused
            rel_ok = d / "rel-ok"
            _cut_release(
                rel_ok,
                kr=kr,
                trusted_root_bytes=kr["root_v1"],
                release_version=1,
                policy_tar_bytes=pol,
                host_goals={"host-a": _make_goal_bytes(host_key=HOST_A_KEY, policy_tar_bytes=pol)},
                now=NOW,
            )
            with self.assertRaises(_DV.DeviceValidateError) as cm_exp:
                _DV.verify_and_apply_release(
                    state_a,
                    release_source=rel_ok,
                    now=NOW + datetime.timedelta(hours=7),
                )
            self.assertEqual(cm_exp.exception.code, "tuf_error")

            with self.assertRaises(_DV.DeviceValidateError) as cm_rev:
                _DV.verify_and_apply_release(
                    state_a,
                    release_source=rel_ok,
                    revoked_versions=(1,),
                    now=NOW,
                )
            self.assertEqual(cm_rev.exception.code, "tuf_error")

            # Nothing was applied despite all rejections
            self.assertFalse((state_a / "hwm.json").exists())
            self.assertFalse(os.path.lexists(state_a / "current"))

    def test_unsafe_policy_tar_attacks_refused_even_when_tuf_signed(self) -> None:
        """Signed policy-tree.tar containing symlinks, hardlinks, traversal, absolute paths, setuid, duplicates, or empty fails closed."""
        kr = _make_tuf_keyring()

        def _tar_with(member: tarfile.TarInfo, payload: bytes = b"") -> bytes:
            buf = io.BytesIO()
            with tarfile.open(fileobj=buf, mode="w", format=tarfile.USTAR_FORMAT) as tf:
                ok = tarfile.TarInfo(name="policy/promises.cf")
                ok.type = tarfile.REGTYPE
                ok.mode = 0o644
                ok.size = 5
                tf.addfile(ok, io.BytesIO(b"# ok\n"))
                tf.addfile(member, io.BytesIO(payload) if member.type == tarfile.REGTYPE else None)
            return buf.getvalue()

        sym = tarfile.TarInfo(name="policy/evil_link")
        sym.type = tarfile.SYMTYPE
        sym.linkname = "/etc/passwd"

        hl = tarfile.TarInfo(name="policy/evil_hard")
        hl.type = tarfile.LNKTYPE
        hl.linkname = "policy/promises.cf"

        trav = tarfile.TarInfo(name="policy/../escape.cf")
        trav.type = tarfile.REGTYPE
        trav.mode = 0o644
        trav.size = 1

        abspath = tarfile.TarInfo(name="/etc/evil.cf")
        abspath.type = tarfile.REGTYPE
        abspath.mode = 0o644
        abspath.size = 1

        suid = tarfile.TarInfo(name="policy/suid.sh")
        suid.type = tarfile.REGTYPE
        suid.mode = 0o4755
        suid.size = 1

        dup = tarfile.TarInfo(name="policy/promises.cf")
        dup.type = tarfile.REGTYPE
        dup.mode = 0o644
        dup.size = 1

        bad_cases = (
            ("symlink", _tar_with(sym)),
            ("hardlink", _tar_with(hl)),
            ("traversal", _tar_with(trav, b"x")),
            ("abspath", _tar_with(abspath, b"x")),
            ("setuid", _tar_with(suid, b"x")),
            ("duplicate", _tar_with(dup, b"x")),
        )
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            state_a = d / "state-a"
            _DV.init_device_state(
                state_a,
                bootstrap_root_bytes=kr["root_v1"],
                host_id="host-a",
                host_key=HOST_A_KEY,
                now=NOW,
            )
            for slug, bad_tar in bad_cases:
                rdir = d / f"rel-{slug}"
                _cut_release(
                    rdir,
                    kr=kr,
                    trusted_root_bytes=kr["root_v1"],
                    release_version=1,
                    policy_tar_bytes=bad_tar,
                    host_goals={"host-a": _make_goal_bytes(host_key=HOST_A_KEY, policy_tar_bytes=bad_tar)},
                    now=NOW,
                )
                with self.assertRaises(_DV.DeviceValidateError, msg=f"case {slug} must fail closed") as cm:
                    _DV.verify_and_apply_release(state_a, release_source=rdir, now=NOW)
                self.assertEqual(cm.exception.code, "tar_unsafe", f"case {slug} wrong code: {cm.exception.code}")

    def test_root_rotation_and_timestamp_refresh_on_device(self) -> None:
        """Device verifies consecutive 2.root.json rotation, updates trusted-root.json, and accepts timestamp refresh."""
        kr = _make_tuf_keyring()
        pol = _build_policy_tar_bytes({"promises.cf": (0o644, b"# v1\n")})
        goal = _make_goal_bytes(host_key=HOST_A_KEY, policy_tar_bytes=pol)
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            state_a = d / "state-a"
            _DV.init_device_state(
                state_a,
                bootstrap_root_bytes=kr["root_v1"],
                host_id="host-a",
                host_key=HOST_A_KEY,
                now=NOW,
            )
            rel1 = d / "rel-1"
            v1 = _cut_release(
                rel1,
                kr=kr,
                trusted_root_bytes=kr["root_v1"],
                release_version=1,
                policy_tar_bytes=pol,
                host_goals={"host-a": goal},
                now=NOW,
            )
            _DV.verify_and_apply_release(state_a, release_source=rel1, now=NOW)

            # 1. Timestamp-only refresh (v1 -> v2) under root_v1
            pub_hwm = d / "pub-hwm.json"
            _TUF.save_high_water_mark(pub_hwm, v1.next_high_water_mark)
            _TUF.refresh_online_metadata(
                trusted_root_bytes=kr["root_v1"],
                release_dir=rel1,
                hwm_path=pub_hwm,
                timestamp_signers=(kr["ts"],),
                now=NOW + datetime.timedelta(hours=1),
            )
            ref1_rep = _DV.verify_and_apply_release(
                state_a,
                release_source=rel1,
                now=NOW + datetime.timedelta(hours=1),
            )
            self.assertEqual(ref1_rep["status"], "refreshed")
            self.assertFalse(ref1_rep["root_rotated"])
            self.assertEqual(ref1_rep["timestamp_version"], 2)

            # 2. Rotate root v1 -> v2 with new timestamp key ts2, signed by old root (r1, r2) + new root (r2, r3, r4)
            r4, r4k = _mk_signer(14)
            ts2, ts2k = _mk_signer(29)
            r1, r2, r3 = kr["root_signers"]
            _r1k, r2k, r3k = kr["root_keys"]
            roles_v2 = {
                "root": _TUF.TufRoleSpec(keyids=(r2k, r3k, r4k), threshold=2),
                "timestamp": _TUF.TufRoleSpec(keyids=(ts2k,), threshold=1),
                "snapshot": kr["roles"]["snapshot"],
                "targets": kr["roles"]["targets"],
            }
            root_v2 = _TUF.build_root_metadata(
                version=2,
                expires=NOW + datetime.timedelta(days=365),
                roles=roles_v2,
                signers=(r1, r2, r4),
            )
            snap_bytes = (rel1 / "snapshot.json").read_bytes()
            ts_v3_signed = {
                "_type": "timestamp",
                "spec_version": _TUF.TUF_SPEC_VERSION,
                "version": 3,
                "expires": _TUF.format_utc_timestamp(NOW + datetime.timedelta(hours=8)),
                "snapshot_meta": {
                    "version": 1,
                    "length": len(snap_bytes),
                    "hashes": {"sha256": _TUF.sha256_hex(snap_bytes)},
                },
            }
            ts_v3_bytes = _TUF.sign_tuf_metadata("timestamp", ts_v3_signed, (ts2,))
            _TUF.atomic_write_bytes(rel1 / "2.root.json", root_v2, mode=0o644)
            _TUF.atomic_write_bytes(rel1 / "timestamp.json", ts_v3_bytes, mode=0o644)

            ref2_rep = _DV.verify_and_apply_release(
                state_a,
                release_source=rel1,
                now=NOW + datetime.timedelta(hours=2),
            )
            self.assertEqual(ref2_rep["status"], "refreshed")
            self.assertTrue(ref2_rep["root_rotated"])
            self.assertEqual(ref2_rep["root_version"], 2)
            self.assertEqual(ref2_rep["timestamp_version"], 3)
            self.assertEqual(_DV.get_device_status(state_a)["root_version"], 2)

    def test_run_detects_tampering_skips_when_locked_and_kills_process_group_on_timeout(self) -> None:
        """`run` refuses tampered policy/goal, skips overlapping lock, and kills child+grandchild on timeout."""
        kr = _make_tuf_keyring()
        pol = _build_policy_tar_bytes({"promises.cf": (0o644, b"# clean\n")})
        goal = _make_goal_bytes(host_key=HOST_A_KEY, policy_tar_bytes=pol)
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            state_a = d / "state-a"
            proj_out = d / "host_specific.json"
            _DV.init_device_state(
                state_a,
                bootstrap_root_bytes=kr["root_v1"],
                host_id="host-a",
                host_key=HOST_A_KEY,
                now=NOW,
            )
            rel1 = d / "rel-1"
            _cut_release(
                rel1,
                kr=kr,
                trusted_root_bytes=kr["root_v1"],
                release_version=1,
                policy_tar_bytes=pol,
                host_goals={"host-a": goal},
                now=NOW,
            )
            _DV.verify_and_apply_release(state_a, release_source=rel1, projection_out=proj_out, now=NOW)

            # 1. Non-blocking lock skip when another holder owns <state_dir>/lock
            lock_fd = os.open(os.fspath(state_a / "lock"), os.O_RDWR)
            try:
                fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                rc_skip, rep_skip = _DV.run_converge(
                    state_a,
                    projection_out=proj_out,
                    command=[sys.executable, "-c", "raise SystemExit(99)"],
                )
                self.assertEqual(rc_skip, 0)
                self.assertEqual(rep_skip["status"], "locked_skip")
            finally:
                fcntl.flock(lock_fd, fcntl.LOCK_UN)
                os.close(lock_fd)

            # 2. Timeout kills child AND grandchild in the same process group
            gpid_file = d / "grandchild.pid"
            spawner = (
                "import pathlib, subprocess, sys, time\n"
                f"c = subprocess.Popen([sys.executable, '-I', '-S', '-c', 'import time; time.sleep(60)'])\n"
                f"pathlib.Path({str(gpid_file)!r}).write_text(str(c.pid), encoding='utf-8')\n"
                "time.sleep(60)\n"
            )
            rc_to, rep_to = _DV.run_converge(
                state_a,
                projection_out=proj_out,
                command=[sys.executable, "-I", "-S", "-c", spawner],
                timeout_seconds=1.5,
            )
            self.assertEqual(rc_to, _DV.EXIT_TIMEOUT)
            self.assertEqual(rep_to["status"], "timeout")
            self.assertFalse(rep_to["complete"])
            if gpid_file.exists():
                gpid = int(gpid_file.read_text(encoding="utf-8").strip())
                # Give kernel a brief moment to reap the signaled grandchild
                dead = False
                for _ in range(30):
                    try:
                        os.kill(gpid, 0)
                        time.sleep(0.05)
                    except ProcessLookupError:
                        dead = True
                        break
                self.assertTrue(dead, f"grandchild pid {gpid} survived process-group timeout kill")

            # 3. On-disk tampering of extracted policy file refuses launch!
            pol_file = state_a / "current-policy" / "promises.cf"
            pol_file.write_bytes(b"# EVIL TAMPER\n")
            ran_flag = d / "should-not-exist"
            with self.assertRaises(_DV.DeviceValidateError) as cm_tamper:
                _DV.run_converge(
                    state_a,
                    projection_out=proj_out,
                    command=[
                        sys.executable,
                        "-I",
                        "-S",
                        "-c",
                        f"import pathlib; pathlib.Path({str(ran_flag)!r}).write_text('x')",
                    ],
                )
            self.assertEqual(cm_tamper.exception.code, "integrity_error")
            self.assertFalse(ran_flag.exists())


if __name__ == "__main__":
    unittest.main()
