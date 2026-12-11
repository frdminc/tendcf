"""Pure-stdlib isolated tests (`python3 -I -S -W error`) for Step 6f on-device TUF validator & push-apply."""

from __future__ import annotations

import datetime
import errno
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
import unittest.mock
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
            with unittest.mock.patch.dict(os.environ, {"TENDCF_ALLOW_TEST_CLOCK": "1"}):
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
            self.assertFalse(os.path.lexists(state_a / "current-policy"))
            self.assertEqual(os.readlink(policy_link), str(state_a.resolve() / "current" / "policy"))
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
                    f"import pathlib, sys; pathlib.Path({str(marker_out)!r}).write_bytes(pathlib.Path(sys.argv[1]).read_bytes())",
                    str(proj_out),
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
            owner_ak = {"ed25519:" + "9" * 64: {"role": "owner", "state": "present"}}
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
                            advisor_keys=owner_ak if lyr else None,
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
                verified_policy_env_contract=True,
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
            pol_file = state_a / "current" / "policy" / "promises.cf"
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

    def test_crash_safe_root_rotation_recovery_and_hwm_loss_rollback_guard(self) -> None:
        """Crash between hwm.json and trusted-root.json recovers cleanly; deleting hwm.json blocks status/run/rollback."""
        kr = _make_tuf_keyring()
        pol = _build_policy_tar_bytes({"promises.cf": (0o644, b"# v1\n")})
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
            _v1 = _cut_release(
                rel1,
                kr=kr,
                trusted_root_bytes=kr["root_v1"],
                release_version=1,
                policy_tar_bytes=pol,
                host_goals={"host-a": goal},
                now=NOW,
            )
            _DV.verify_and_apply_release(state_a, release_source=rel1, projection_out=proj_out, now=NOW)

            # Build root_v2 rotating timestamp key to ts2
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
            ts_v2_signed = {
                "_type": "timestamp",
                "spec_version": _TUF.TUF_SPEC_VERSION,
                "version": 2,
                "expires": _TUF.format_utc_timestamp(NOW + datetime.timedelta(hours=8)),
                "snapshot_meta": {
                    "version": 1,
                    "length": len(snap_bytes),
                    "hashes": {"sha256": _TUF.sha256_hex(snap_bytes)},
                },
            }
            ts_v2_bytes = _TUF.sign_tuf_metadata("timestamp", ts_v2_signed, (ts2,))
            _TUF.atomic_write_bytes(rel1 / "2.root.json", root_v2, mode=0o644)
            _TUF.atomic_write_bytes(rel1 / "timestamp.json", ts_v2_bytes, mode=0o644)

            # Inject crash right when replacing trusted-root.json (after roots/2.root.json and hwm.json are saved!)
            orig_write = _DV._atomic_write_file_at_dfd

            def _crash_on_trusted_root(parent_dfd: int, fname: str, data: bytes, **kwargs):
                if fname == "trusted-root.json":
                    raise _DV.DeviceValidateError("simulated power loss before trusted-root swap", code="io_error")
                return orig_write(parent_dfd, fname, data, **kwargs)

            with unittest.mock.patch.object(_DV, "_atomic_write_file_at_dfd", side_effect=_crash_on_trusted_root):
                with self.assertRaises(_DV.DeviceValidateError) as cm_io:
                    _DV.verify_and_apply_release(state_a, release_source=rel1, now=NOW + datetime.timedelta(hours=1))
                self.assertEqual(cm_io.exception.code, "io_error")

            # After crash: hwm is at root v2, roots/2.root.json exists, trusted-root.json is still v1.
            # Status still verifies cleanly via roots/2.root.json, and retrying apply completes trusted-root swap!
            self.assertTrue((state_a / "roots" / "2.root.json").is_file())
            self.assertEqual(_DV.get_device_status(state_a)["root_version"], 2)
            # Remove 2.root.json from release_dir too so recovery proves saved roots/2.root.json suffices!
            (rel1 / "2.root.json").unlink()
            rec_rep = _DV.verify_and_apply_release(state_a, release_source=rel1, now=NOW + datetime.timedelta(hours=1))
            self.assertEqual(rec_rep["status"], "refreshed")
            self.assertTrue(rec_rep["root_rotated"])
            self.assertEqual((state_a / "trusted-root.json").read_bytes(), root_v2)

            # Now cut and apply v2 under root_v2 + ts2, then delete hwm.json -> must refuse status, run, AND v1 rollback!
            kr_v2 = {**kr, "ts": ts2}
            pol_v2 = _build_policy_tar_bytes({"promises.cf": (0o644, b"# v2\n")})
            goal_v2 = _make_goal_bytes(host_key=HOST_A_KEY, policy_tar_bytes=pol_v2, service_cmd=["/usr/bin/demo", "v2"])
            rel2 = d / "rel-2"
            hwm_before_v2 = _TUF.HighWaterMarkState.from_bytes((state_a / "hwm.json").read_bytes())
            _cut_release(
                rel2,
                kr=kr_v2,
                trusted_root_bytes=root_v2,
                release_version=2,
                policy_tar_bytes=pol_v2,
                host_goals={"host-a": goal_v2},
                previous_hwm=hwm_before_v2,
                now=NOW + datetime.timedelta(hours=2),
            )
            _DV.verify_and_apply_release(state_a, release_source=rel2, projection_out=proj_out, now=NOW + datetime.timedelta(hours=2))

            (state_a / "hwm.json").unlink()
            with self.assertRaises(_DV.DeviceValidateError) as cm_st:
                _DV.get_device_status(state_a)
            self.assertEqual(cm_st.exception.code, "integrity_error")
            with self.assertRaises(_DV.DeviceValidateError) as cm_run:
                _DV.run_converge(state_a, projection_out=proj_out, command=[sys.executable, "-I", "-S", "-c", "pass"])
            self.assertEqual(cm_run.exception.code, "integrity_error")
            with self.assertRaises(_DV.DeviceValidateError) as cm_rb:
                _DV.verify_and_apply_release(state_a, release_source=rel1, now=NOW + datetime.timedelta(hours=2))
            self.assertEqual(cm_rb.exception.code, "integrity_error")

    def test_cryptographic_generation_integrity_and_repair_path(self) -> None:
        """Coordinated goal.json + release-meta.json tamper fails signed targets.json check; hardlinks/bad modes fail; re-push repairs."""
        kr = _make_tuf_keyring()
        pol = _build_policy_tar_bytes({"promises.cf": (0o644, b"# ok\n")})
        goal = _make_goal_bytes(host_key=HOST_A_KEY, policy_tar_bytes=pol, service_cmd=["/usr/bin/demo", "good"])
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

            # 1. Coordinated tamper of BOTH goal.json AND release-meta.json (Astra H4)
            cur_dir = (state_a / "current").resolve()
            evil_goal = _make_goal_bytes(host_key=HOST_A_KEY, policy_tar_bytes=pol, service_cmd=["/usr/bin/evil"])
            _, evil_proj = _DV.validate_device_goal_file(
                evil_goal,
                expected_host_key=HOST_A_KEY,
                policy_tar_bytes=pol,
                max_schema_version=9,
            )
            meta_dict = json.loads((cur_dir / "release-meta.json").read_text(encoding="utf-8"))
            meta_dict["goal_sha256"] = _TUF.sha256_hex(evil_goal)
            meta_dict["projection_sha256"] = _TUF.sha256_hex(evil_proj)
            (cur_dir / "goal.json").write_bytes(evil_goal)
            (cur_dir / "release-meta.json").write_bytes(_TUF.jcs_bytes(meta_dict))

            with self.assertRaises(_DV.DeviceValidateError) as cm_h4:
                _DV.get_device_status(state_a)
            self.assertEqual(cm_h4.exception.code, "integrity_error")
            with self.assertRaises(_DV.DeviceValidateError) as cm_h4_run:
                _DV.run_converge(state_a, projection_out=proj_out, command=[sys.executable, "-I", "-S", "-c", "pass"])
            self.assertEqual(cm_h4_run.exception.code, "integrity_error")

            # 2. Re-pushing the valid signed release REPAIRS the damaged active generation cleanly (Astra M8 / Fable L5)!
            rep = _DV.verify_and_apply_release(state_a, release_source=rel1, projection_out=proj_out, now=NOW)
            self.assertEqual(rep["status"], "repaired")
            self.assertTrue(_DV.get_device_status(state_a)["integrity_verified"])

            # 3. Hard-link inside current/policy/ fails st_nlink==1 check (Astra M7)
            cur_dir = (state_a / "current").resolve()
            extra_link = d / "outside-hardlink"
            os.link(cur_dir / "policy" / "promises.cf", extra_link)
            with self.assertRaises(_DV.DeviceValidateError) as cm_hl:
                _DV.get_device_status(state_a)
            self.assertEqual(cm_hl.exception.code, "integrity_error")
            extra_link.unlink()

            # 4. Relaxed dir mode on current/policy/ fails mode 0o755 check (Astra M7), and re-push repairs it
            os.chmod(cur_dir / "policy", 0o775)
            with self.assertRaises(_DV.DeviceValidateError) as cm_dm:
                _DV.get_device_status(state_a)
            self.assertEqual(cm_dm.exception.code, "integrity_error")
            rep2 = _DV.verify_and_apply_release(state_a, release_source=rel1, projection_out=proj_out, now=NOW)
            self.assertEqual(rep2["status"], "repaired")
            self.assertEqual(stat.S_IMODE(os.lstat((state_a / "current" / "policy").resolve()).st_mode), 0o755)

    def test_v9_state_domain_schema_enforcement_and_ceiling_clamp(self) -> None:
        """Pure-stdlib v9 validator enforces state domains, supervisor allOf rules, and clamps max_schema_version <= 9."""
        kr = _make_tuf_keyring()
        pol = _build_policy_tar_bytes({"promises.cf": (0o644, b"# ok\n")})

        # Init refuses max_schema_version > SUPPORTED_GOAL_SCHEMA_VERSION (Fable L4)
        with tempfile.TemporaryDirectory() as td:
            with self.assertRaises(_DV.DeviceValidateError) as cm_ceil:
                _DV.init_device_state(
                    Path(td) / "state-bad-ceil",
                    bootstrap_root_bytes=kr["root_v1"],
                    host_id="host-a",
                    host_key=HOST_A_KEY,
                    max_schema_version=10,
                    now=NOW,
                )
            self.assertEqual(cm_ceil.exception.code, "usage_error")

        base_goal = json.loads(_make_goal_bytes(host_key=HOST_A_KEY, policy_tar_bytes=pol))

        # 1. Unknown state kind ('file') rejected
        bad_kind = json.loads(json.dumps(base_goal))
        bad_kind["domains"]["supervision"]["entries"]["file"] = {"/etc/motd": {"state": "present"}}
        with self.assertRaises(_DV.DeviceValidateError) as cm:
            _DV.validate_device_goal_file(_TUF.jcs_bytes(bad_kind), expected_host_key=HOST_A_KEY, policy_tar_bytes=pol, max_schema_version=9)
        self.assertEqual(cm.exception.code, "schema_invalid")

        # 2. deliberately-unmanaged domain with entries rejected
        bad_unm = json.loads(json.dumps(base_goal))
        bad_unm["domains"]["supervision"]["coverage"] = "deliberately-unmanaged"
        with self.assertRaises(_DV.DeviceValidateError) as cm:
            _DV.validate_device_goal_file(_TUF.jcs_bytes(bad_unm), expected_host_key=HOST_A_KEY, policy_tar_bytes=pol, max_schema_version=9)
        self.assertEqual(cm.exception.code, "schema_invalid")

        # 3. systemd host with launchd service unit rejected
        bad_flav = json.loads(json.dumps(base_goal))
        bad_flav["domains"]["supervision"]["entries"]["service"]["com.tendcf.demo.main"]["unit"] = {
            "launchd": {"domain": "system", "keep_alive": True, "run_at_load": True}
        }
        with self.assertRaises(_DV.DeviceValidateError) as cm:
            _DV.validate_device_goal_file(_TUF.jcs_bytes(bad_flav), expected_host_key=HOST_A_KEY, policy_tar_bytes=pol, max_schema_version=9)
        self.assertEqual(cm.exception.code, "schema_invalid")

        # 4. nixos host without supervision: deliberately-unmanaged rejected; nixos with supervision deliberately-unmanaged accepted!
        nix_ok = json.loads(_make_goal_bytes(host_key=HOST_A_KEY, policy_tar_bytes=pol, supervisor="nixos"))
        _DV.validate_device_goal_file(_TUF.jcs_bytes(nix_ok), expected_host_key=HOST_A_KEY, policy_tar_bytes=pol, max_schema_version=9)
        nix_missing_sup = json.loads(json.dumps(nix_ok))
        del nix_missing_sup["domains"]["supervision"]
        with self.assertRaises(_DV.DeviceValidateError) as cm:
            _DV.validate_device_goal_file(_TUF.jcs_bytes(nix_missing_sup), expected_host_key=HOST_A_KEY, policy_tar_bytes=pol, max_schema_version=9)
        self.assertEqual(cm.exception.code, "schema_invalid")

        # 5. Invalid agent.version release_stamp rejected
        bad_stamp = json.loads(json.dumps(base_goal))
        bad_stamp["domains"]["device-trust"]["entries"]["agent"]["tendcf-agent"]["version"] = "not a valid stamp!"
        with self.assertRaises(_DV.DeviceValidateError) as cm:
            _DV.validate_device_goal_file(_TUF.jcs_bytes(bad_stamp), expected_host_key=HOST_A_KEY, policy_tar_bytes=pol, max_schema_version=9)
        self.assertEqual(cm.exception.code, "schema_invalid")

        # 6. Ceiling > MAX_SUPPORTED_GOAL_SCHEMA_VERSION (11) in direct API call refuses schema_version=12
        # with version_above_ceiling (Fable L4), and reserved schema_version=10 is refused as schema_invalid.
        v12 = _make_goal_bytes(host_key=HOST_A_KEY, policy_tar_bytes=pol, schema_version=12)
        with self.assertRaises(_DV.DeviceValidateError) as cm:
            _DV.validate_device_goal_file(v12, expected_host_key=HOST_A_KEY, policy_tar_bytes=pol, max_schema_version=99)
        self.assertEqual(cm.exception.code, "version_above_ceiling")
        v10 = _make_goal_bytes(host_key=HOST_A_KEY, policy_tar_bytes=pol, schema_version=10)
        with self.assertRaises(_DV.DeviceValidateError) as cm:
            _DV.validate_device_goal_file(v10, expected_host_key=HOST_A_KEY, policy_tar_bytes=pol, max_schema_version=99)
        self.assertEqual(cm.exception.code, "schema_invalid")

    def test_tar_pax_headers_signed_size_cap_and_fsync_io_error(self) -> None:
        """PAX headers refused (Astra M4), signed oversized policy tar refused before read (Astra M5), fsync EIO fails closed (Astra M3)."""
        kr = _make_tuf_keyring()

        # 1. Tar with PAX extended headers refused (Astra M4)
        pax_buf = io.BytesIO()
        with tarfile.open(fileobj=pax_buf, mode="w", format=tarfile.PAX_FORMAT) as tf:
            ti = tarfile.TarInfo(name="policy/promises.cf")
            ti.type = tarfile.REGTYPE
            ti.mode = 0o644
            ti.size = 5
            ti.pax_headers = {"SCHILY.xattr.user.evil": "1"}
            tf.addfile(ti, io.BytesIO(b"# ok\n"))
        with self.assertRaises(_DV.DeviceValidateError) as cm_pax:
            _DV._parse_and_validate_policy_tar_bytes(pax_buf.getvalue())
        self.assertEqual(cm_pax.exception.code, "tar_unsafe")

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

            # 2. Signed targets.json declaring policy-tree.tar > 64 MiB refused BEFORE reading target bytes (Astra M5)
            rel_big = d / "rel-big"
            (rel_big / "targets").mkdir(parents=True)
            _TUF.atomic_write_bytes(rel_big / "root.json", kr["root_v1"], mode=0o644)
            pol = _build_policy_tar_bytes({"promises.cf": (0o644, b"# ok\n")})
            goal = _make_goal_bytes(host_key=HOST_A_KEY, policy_tar_bytes=pol)
            _TUF.atomic_write_bytes(rel_big / "targets" / "host-a.goal.json", goal, mode=0o644)
            # Deliberately do NOT write a 65 MiB policy-tree.tar file — metadata cap MUST reject before touching disk!
            tgt_big_bytes = _TUF.sign_tuf_metadata(
                "targets",
                {
                    "_type": "targets",
                    "spec_version": _TUF.TUF_SPEC_VERSION,
                    "version": 1,
                    "expires": _TUF.format_utc_timestamp(NOW + datetime.timedelta(days=30)),
                    "custom": _base_custom(1),
                    "targets": {
                        "targets/policy-tree.tar": {
                            "length": _DV.MAX_POLICY_TAR_TOTAL_BYTES + 1,
                            "hashes": {"sha256": "a" * 64},
                        },
                        "targets/host-a.goal.json": {
                            "length": len(goal),
                            "hashes": {"sha256": _TUF.sha256_hex(goal)},
                        },
                    },
                },
                (kr["tg"],),
            )
            snap_big_bytes = _TUF.sign_tuf_metadata(
                "snapshot",
                {
                    "_type": "snapshot",
                    "spec_version": _TUF.TUF_SPEC_VERSION,
                    "version": 1,
                    "expires": _TUF.format_utc_timestamp(NOW + datetime.timedelta(days=7)),
                    "meta": {
                        "targets.json": {
                            "version": 1,
                            "length": len(tgt_big_bytes),
                            "hashes": {"sha256": _TUF.sha256_hex(tgt_big_bytes)},
                        }
                    },
                },
                (kr["sn"],),
            )
            ts_big_bytes = _TUF.sign_tuf_metadata(
                "timestamp",
                {
                    "_type": "timestamp",
                    "spec_version": _TUF.TUF_SPEC_VERSION,
                    "version": 1,
                    "expires": _TUF.format_utc_timestamp(NOW + datetime.timedelta(hours=6)),
                    "snapshot_meta": {
                        "version": 1,
                        "length": len(snap_big_bytes),
                        "hashes": {"sha256": _TUF.sha256_hex(snap_big_bytes)},
                    },
                },
                (kr["ts"],),
            )
            _TUF.atomic_write_bytes(rel_big / "targets.json", tgt_big_bytes, mode=0o644)
            _TUF.atomic_write_bytes(rel_big / "snapshot.json", snap_big_bytes, mode=0o644)
            _TUF.atomic_write_bytes(rel_big / "timestamp.json", ts_big_bytes, mode=0o644)
            with self.assertRaises(_DV.DeviceValidateError) as cm_big:
                _DV.verify_and_apply_release(state_a, release_source=rel_big, now=NOW)
            self.assertEqual(cm_big.exception.code, "tar_unsafe")

            # 3. Strict fsync propagates EIO as io_error (Astra M3)
            rel_ok = d / "rel-ok"
            _cut_release(
                rel_ok,
                kr=kr,
                trusted_root_bytes=kr["root_v1"],
                release_version=1,
                policy_tar_bytes=pol,
                host_goals={"host-a": goal},
                now=NOW,
            )
            with unittest.mock.patch("os.fsync", side_effect=OSError(errno.EIO, "disk full / EIO")):
                with self.assertRaises(_DV.DeviceValidateError) as cm_eio:
                    _DV.verify_and_apply_release(state_a, release_source=rel_ok, now=NOW)
                self.assertEqual(cm_eio.exception.code, "io_error")

    def test_relative_state_dir_resumable_init_cli_gates_and_signal_cleanup(self) -> None:
        """Relative state_dir, resumable init, CLI --now/isolation gates, SIGINT-immune grandchild cleanup, and 128+sig."""
        kr = _make_tuf_keyring()
        pol = _build_policy_tar_bytes({"promises.cf": (0o644, b"# ok\n")})
        goal = _make_goal_bytes(host_key=HOST_A_KEY, policy_tar_bytes=pol)
        validator = str(REPO / "tools" / "tendcf_validate.py")

        with tempfile.TemporaryDirectory() as td:
            d = Path(td)

            # 1. CLI without -I -S refuses with isolation_required (Fable L7)
            r_noiso = subprocess.run(
                [sys.executable, validator, "status", "--state-dir", str(d / "nope")],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(r_noiso.returncode, _DV.EXIT_USAGE)
            self.assertEqual(json.loads(r_noiso.stderr)["code"], "isolation_required")

            # 2. CLI --now without TENDCF_ALLOW_TEST_CLOCK=1 refuses (Fable L3)
            root_file = d / "root.json"
            root_file.write_bytes(kr["root_v1"])
            env_clean = {k: v for k, v in os.environ.items() if k != "TENDCF_ALLOW_TEST_CLOCK"}
            r_now = subprocess.run(
                [
                    sys.executable, "-I", "-S", validator, "init",
                    "--state-dir", str(d / "st-now"),
                    "--bootstrap-root", str(root_file),
                    "--host-id", "host-a",
                    "--host-key", HOST_A_KEY,
                    "--now", _TUF.format_utc_timestamp(NOW),
                ],
                capture_output=True, text=True, check=False, env=env_clean,
            )
            self.assertEqual(r_now.returncode, _DV.EXIT_USAGE)
            self.assertEqual(json.loads(r_now.stderr)["code"], "usage_error")

            # 3. Interrupted init with matching trusted-root.json resumes cleanly; mismatched root refuses (Astra L1)
            st_res = d / "st-resume"
            st_res.mkdir(mode=0o700)
            (st_res / "trusted-root.json").write_bytes(kr["root_v1"])
            os.chmod(st_res / "trusted-root.json", 0o600)
            res_rep = _DV.init_device_state(
                st_res, bootstrap_root_bytes=kr["root_v1"], host_id="host-a", host_key=HOST_A_KEY, now=NOW
            )
            self.assertEqual(res_rep["status"], "initialized")

            st_diff = d / "st-diff-root"
            st_diff.mkdir(mode=0o700)
            (st_diff / "trusted-root.json").write_bytes(b'{"different":true}')
            os.chmod(st_diff / "trusted-root.json", 0o600)
            with self.assertRaises(_DV.DeviceValidateError) as cm_diff:
                _DV.init_device_state(
                    st_diff, bootstrap_root_bytes=kr["root_v1"], host_id="host-a", host_key=HOST_A_KEY, now=NOW
                )
            self.assertEqual(cm_diff.exception.code, "already_initialized")

            # 4. Relative state_dir resolves external policy_symlink to realpath(state_dir)/current/policy (Astra L2 / Fable L6)
            rel_dir = d / "rel-1"
            _cut_release(
                rel_dir,
                kr=kr,
                trusted_root_bytes=kr["root_v1"],
                release_version=1,
                policy_tar_bytes=pol,
                host_goals={"host-a": goal},
                now=NOW,
            )
            pol_link = d / "ext-policy-link"
            proj_out = d / "proj.json"
            old_cwd = os.getcwd()
            try:
                os.chdir(d)
                _DV.verify_and_apply_release(
                    Path("st-resume"),
                    release_source=rel_dir,
                    projection_out=proj_out,
                    policy_symlink=pol_link,
                    now=NOW,
                )
            finally:
                os.chdir(old_cwd)
            self.assertEqual(os.readlink(pol_link), str(st_res.resolve() / "current" / "policy"))
            self.assertEqual((pol_link / "promises.cf").read_bytes(), b"# ok\n")

            # 5. Child killed directly by SIGTERM returns 143, complete=False, AND kills surviving grandchild (Astra M4 / Fable L2)
            direct_gc_pid = d / "direct-sig-gc.pid"
            direct_leader = (
                "import os, pathlib, signal, subprocess, sys, time\n"
                "c = subprocess.Popen([sys.executable, '-I', '-S', '-c', 'import time; time.sleep(60)'])\n"
                f"pathlib.Path({str(direct_gc_pid)!r}).write_text(str(c.pid), encoding='utf-8')\n"
                "os.kill(os.getpid(), signal.SIGTERM)\n"
            )
            rc_sig, rep_sig = _DV.run_converge(
                st_res,
                projection_out=proj_out,
                command=[sys.executable, "-I", "-S", "-c", direct_leader],
                verified_policy_env_contract=True,
                timeout_seconds=10.0,
            )
            self.assertEqual(rc_sig, 128 + signal.SIGTERM)
            self.assertEqual(rep_sig["exit_code"], 128 + signal.SIGTERM)
            self.assertFalse(rep_sig["complete"])
            self.assertTrue(direct_gc_pid.exists())
            dgpid = int(direct_gc_pid.read_text(encoding="utf-8").strip())
            d_dead = False
            for _ in range(30):
                try:
                    os.kill(dgpid, 0)
                    time.sleep(0.05)
                except ProcessLookupError:
                    d_dead = True
                    break
            self.assertTrue(d_dead, f"grandchild {dgpid} survived leader direct SIGTERM death")

            # 6. Leader dies on SIGINT while grandchild ignores SIGINT -> group escalation kills grandchild (Astra M1 / Fable L1)
            gpid_file = d / "stubborn-gc.pid"
            stubborn_gc = "import signal, time; signal.signal(signal.SIGINT, signal.SIG_IGN); time.sleep(60)"
            leader_code = (
                "import pathlib, signal, subprocess, sys, time\n"
                f"c = subprocess.Popen([sys.executable, '-I', '-S', '-c', {stubborn_gc!r}])\n"
                f"pathlib.Path({str(gpid_file)!r}).write_text(str(c.pid), encoding='utf-8')\n"
                "signal.signal(signal.SIGINT, lambda *_: sys.exit(0))\n"
                "time.sleep(60)\n"
            )
            rc_esc, _ = _DV.run_converge(
                st_res,
                projection_out=proj_out,
                command=[sys.executable, "-I", "-S", "-c", leader_code],
                verified_policy_env_contract=True,
                timeout_seconds=1.0,
            )
            self.assertEqual(rc_esc, _DV.EXIT_TIMEOUT)
            self.assertTrue(gpid_file.exists())
            gpid = int(gpid_file.read_text(encoding="utf-8").strip())
            dead = False
            for _ in range(30):
                try:
                    os.kill(gpid, 0)
                    time.sleep(0.05)
                except ProcessLookupError:
                    dead = True
                    break
            self.assertTrue(dead, f"SIGINT-immune grandchild {gpid} survived process-group escalation")

    def test_r2_first_apply_faults_uncommitted_roots_and_incomplete_promotion(self) -> None:
        """Astra H1 / Fable N1 / Astra L1 / Astra M2 / Fable N2: first-apply HWM faults, incomplete status, root bounds."""
        kr = _make_tuf_keyring()
        pol = _build_policy_tar_bytes({"promises.cf": (0o644, b"# v1\n")})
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
            v1 = _cut_release(
                rel1,
                kr=kr,
                trusted_root_bytes=kr["root_v1"],
                release_version=1,
                policy_tar_bytes=pol,
                host_goals={"host-a": goal},
                now=NOW,
            )

            # 1. Crash AT first save_high_water_mark leaves NO committed gen dir -> status ok & retry succeeds (Astra H1 / Fable N1)
            with unittest.mock.patch.object(
                _DV,
                "_save_hwm_at_state_dfd",
                side_effect=_DV.DeviceValidateError("no space", code="io_error"),
            ):
                with self.assertRaises(_DV.DeviceValidateError) as cm_enospc:
                    _DV.verify_and_apply_release(state_a, release_source=rel1, projection_out=proj_out, now=NOW)
                self.assertEqual(cm_enospc.exception.code, "io_error")
            self.assertFalse((state_a / "hwm.json").exists())
            self.assertFalse(_DV._has_any_committed_generation(state_a))
            self.assertIsNone(_DV.get_device_status(state_a)["current_generation"])

            # 2. Crash AFTER first save_high_water_mark and BEFORE current symlink swap -> status refuses (Astra L1),
            #    advancing v2 refuses (Astra H4), and exact v1 redelivery recovers cleanly!
            orig_symlink = _DV._atomic_replace_symlink_at_dfd

            def _crash_on_current(parent_dfd: int, lname: str, target_str: str, **kwargs):
                if lname == "current":
                    raise _DV.DeviceValidateError("power loss before current swap", code="io_error")
                return orig_symlink(parent_dfd, lname, target_str, **kwargs)

            with unittest.mock.patch.object(_DV, "_atomic_replace_symlink_at_dfd", side_effect=_crash_on_current):
                with self.assertRaises(_DV.DeviceValidateError) as cm_cur:
                    _DV.verify_and_apply_release(state_a, release_source=rel1, projection_out=proj_out, now=NOW)
                self.assertEqual(cm_cur.exception.code, "io_error")

            self.assertTrue((state_a / "hwm.json").exists())
            self.assertFalse(os.path.lexists(state_a / "current"))
            with self.assertRaises(_DV.DeviceValidateError) as cm_inc:
                _DV.get_device_status(state_a)
            self.assertEqual(cm_inc.exception.code, "integrity_error")

            # Attempting to advance to v2 while promotion is incomplete must refuse
            rel2 = d / "rel-2"
            _cut_release(
                rel2,
                kr=kr,
                trusted_root_bytes=kr["root_v1"],
                release_version=2,
                policy_tar_bytes=pol,
                host_goals={"host-a": goal},
                previous_hwm=v1.next_high_water_mark,
                now=NOW + datetime.timedelta(hours=1),
            )
            with self.assertRaises(_DV.DeviceValidateError) as cm_adv:
                _DV.verify_and_apply_release(state_a, release_source=rel2, now=NOW + datetime.timedelta(hours=1))
            self.assertEqual(cm_adv.exception.code, "integrity_error")

            # Exact v1 redelivery finishes the interrupted first promotion cleanly!
            rec = _DV.verify_and_apply_release(state_a, release_source=rel1, projection_out=proj_out, now=NOW)
            self.assertEqual(rec["status"], "applied")
            self.assertTrue(_DV.get_device_status(state_a)["integrity_verified"])

            # 3. Root discovery enforces filename count & consecutiveness BEFORE reading any bodies (Astra M2)
            bad_roots_dir = d / "many-roots"
            bad_roots_dir.mkdir()
            for i in range(2, 2 + _DV.MAX_ROOT_ROTATION_STEPS + 1):
                (bad_roots_dir / f"{i}.root.json").write_bytes(b"not-even-read")
            with unittest.mock.patch.object(
                _DV._TUF, "read_file_in_dir_nofollow", side_effect=AssertionError("must reject before reading")
            ):
                with self.assertRaises(_DV.DeviceValidateError) as cm_many:
                    _DV._discover_root_updates(bad_roots_dir, current_root_version=1)
                self.assertEqual(cm_many.exception.code, "tuf_error")

            # 4. Uncommitted saved roots/2.root.json (above HWM root_version==1) does NOT block a re-cut 2.root.json (Fable N2)
            (state_a / "roots" / "2.root.json").write_bytes(b'{"stale":"uncommitted"}')
            os.chmod(state_a / "roots" / "2.root.json", 0o600)
            recut_dir = d / "recut-rel"
            recut_dir.mkdir()
            recut_bytes = b'{"recut":true}'
            (recut_dir / "2.root.json").write_bytes(recut_bytes)
            discovered = _DV._discover_root_updates(
                recut_dir,
                current_root_version=1,
                committed_root_version=1,
                saved_roots_dir=state_a / "roots",
            )
            self.assertEqual(discovered, (recut_bytes,))

    def test_r2_consented_baseline_downgrade_guard_large_custom_and_gen_pruning(self) -> None:
        """Astra H4 / Fable N3: consented baseline blocks operator advance (even if damaged); Astra M3: >256KiB custom; Fable L9: gen pruning."""
        kr = _make_tuf_keyring()
        pol = _build_policy_tar_bytes({"promises.cf": (0o644, b"# ok\n")})
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            # Part A: Authenticated consented baseline refuses advancing operator release (Astra H4 / Fable N3)
            state_c = d / "state-consented"
            _DV.init_device_state(
                state_c,
                bootstrap_root_bytes=kr["root_v1"],
                host_id="host-a",
                host_key=HOST_A_KEY,
                now=NOW,
            )
            consented_goal = _make_goal_bytes(
                host_key=HOST_A_KEY,
                policy_tar_bytes=pol,
                tier="consented",
                local_yes_required=True,
                advisor_keys={"ed25519:" + "9" * 64: {"role": "owner", "state": "present"}},
            )
            rel_c1 = d / "rel-c1"
            vc1 = _cut_release(
                rel_c1,
                kr=kr,
                trusted_root_bytes=kr["root_v1"],
                release_version=1,
                policy_tar_bytes=pol,
                host_goals={"host-a": consented_goal},
                now=NOW,
            )
            # Install the authenticated signed consented baseline (simulating Step 9 local approval)
            tgt_bytes = (rel_c1 / "targets.json").read_bytes()
            tgt_sha = _TUF.sha256_hex(tgt_bytes)
            _, proj_bytes = _DV.validate_device_goal_file(
                consented_goal,
                expected_host_key=HOST_A_KEY,
                policy_tar_bytes=pol,
                max_schema_version=9,
                enforce_push_only_consent=False,
            )
            gen_name = f"1-{tgt_sha[:16]}"
            gen_dir = state_c / "gen" / gen_name
            gen_dir.mkdir(mode=0o700)
            (gen_dir / "targets.json").write_bytes(tgt_bytes)
            (gen_dir / "goal.json").write_bytes(consented_goal)
            (gen_dir / "policy-tree.tar").write_bytes(pol)
            _DV.extract_verified_policy_tar_bytes(pol, gen_dir / "policy")
            gmeta = _DV.GenerationMeta(
                host_id="host-a",
                host_key=HOST_A_KEY,
                release_version=1,
                root_version=1,
                timestamp_version=1,
                snapshot_version=1,
                targets_sha256=tgt_sha,
                goal_sha256=_TUF.sha256_hex(consented_goal),
                policy_tar_sha256=_TUF.sha256_hex(pol),
                projection_sha256=_TUF.sha256_hex(proj_bytes),
                schema_version=9,
                applied_at=_TUF.format_utc_timestamp(NOW),
            )
            (gen_dir / "release-meta.json").write_bytes(_TUF.jcs_bytes(gmeta.to_persisted_dict()))
            for fn in ("targets.json", "goal.json", "policy-tree.tar", "release-meta.json"):
                os.chmod(gen_dir / fn, 0o600)
            _TUF.save_high_water_mark(state_c / "hwm.json", vc1.next_high_water_mark)
            _DV._atomic_replace_symlink(state_c / "current", f"gen/{gen_name}")

            # Advancing to an operator-tier v2 MUST fail with consent_required!
            op_goal_v2 = _make_goal_bytes(host_key=HOST_A_KEY, policy_tar_bytes=pol, tier="operator", local_yes_required=False)
            rel_c2 = d / "rel-c2"
            _cut_release(
                rel_c2,
                kr=kr,
                trusted_root_bytes=kr["root_v1"],
                release_version=2,
                policy_tar_bytes=pol,
                host_goals={"host-a": op_goal_v2},
                previous_hwm=vc1.next_high_water_mark,
                now=NOW + datetime.timedelta(hours=1),
            )
            with self.assertRaises(_DV.DeviceValidateError) as cm_dg:
                _DV.verify_and_apply_release(state_c, release_source=rel_c2, now=NOW + datetime.timedelta(hours=1))
            self.assertEqual(cm_dg.exception.code, "consent_required")

            # Even if on-disk current/policy is damaged, advancing to v2 MUST refuse with integrity_error!
            (gen_dir / "policy" / "promises.cf").write_bytes(b"# damaged\n")
            with self.assertRaises(_DV.DeviceValidateError) as cm_dmg_adv:
                _DV.verify_and_apply_release(state_c, release_source=rel_c2, now=NOW + datetime.timedelta(hours=1))
            self.assertEqual(cm_dmg_adv.exception.code, "integrity_error")

            # Part B: Large signed targets.custom (> 300 KiB) succeeds apply + status + pruning across v1->v2->v3 (Astra M3 / Fable L9)
            state_m3 = d / "state-m3"
            _DV.init_device_state(
                state_m3,
                bootstrap_root_bytes=kr["root_v1"],
                host_id="host-a",
                host_key=HOST_A_KEY,
                now=NOW,
            )
            big_custom = _base_custom(1)
            big_custom["plugin_set"] = {
                "in_tree": [f"plugin-{i:04d}-" + ("x" * 64) for i in range(4000)],
                "out_of_tree": [],
                "canonical_digest": "sha256:" + "6" * 64,
            }
            op_goal = _make_goal_bytes(host_key=HOST_A_KEY, policy_tar_bytes=pol)
            prev = None
            for ver in (1, 2, 3):
                rdir = d / f"rel-m3-{ver}"
                (rdir / "targets").mkdir(parents=True)
                _TUF.atomic_write_bytes(rdir / "root.json", kr["root_v1"], mode=0o644)
                _TUF.atomic_write_bytes(rdir / "targets" / "policy-tree.tar", pol, mode=0o644)
                _TUF.atomic_write_bytes(rdir / "targets" / "host-a.goal.json", op_goal, mode=0o644)
                c = dict(big_custom, release_number=ver, job_a_run_id=f"r-{ver}", job_b_prime_run_id=f"bp-{ver}")
                res = _TUF.build_and_sign_tuf_release(
                    trusted_root_bytes=kr["root_v1"],
                    release_dir=rdir,
                    target_digests={
                        "targets/policy-tree.tar": (len(pol), _TUF.sha256_hex(pol)),
                        "targets/host-a.goal.json": (len(op_goal), _TUF.sha256_hex(op_goal)),
                    },
                    custom=c,
                    release_version=ver,
                    targets_signers=(kr["tg"],),
                    snapshot_signers=(kr["sn"],),
                    timestamp_signers=(kr["ts"],),
                    previous_hwm=prev,
                    now=NOW + datetime.timedelta(minutes=ver),
                )
                prev = res.next_high_water_mark
                _DV.verify_and_apply_release(state_m3, release_source=rdir, now=NOW + datetime.timedelta(minutes=ver))

            st_m3 = _DV.get_device_status(state_m3)
            self.assertTrue(st_m3["integrity_verified"])
            self.assertEqual(len(st_m3["current_meta"]["custom"]["plugin_set"]["in_tree"]), 4000)
            rmeta_size = ((state_m3 / "current").resolve() / "release-meta.json").stat().st_size
            self.assertLess(rmeta_size, 4096)
            committed_gens = [n for n in os.listdir(state_m3 / "gen") if _DV.GEN_DIR_NAME_RE.match(n)]
            self.assertEqual(len(committed_gens), _DV.MAX_RETAINED_GENERATIONS)

    def test_r2_raw_tar_prescan_abs_path_parity_unhashable_enums_and_dir_walk(self) -> None:
        """Astra M1 (GNU/PAX raw pre-scan), M5 (abs_path /srv/cache.), L2 (unhashable JSON), H2/H3 (dir-fd walk & 01777 tmp)."""
        kr = _make_tuf_keyring()
        pol = _build_policy_tar_bytes({"promises.cf": (0o644, b"# ok\n")})

        # 1. Raw 512-byte ustar pre-scan rejects GNU longname ('L') BEFORE tarfile.open is ever invoked (Astra M1)
        gnu_buf = io.BytesIO()
        with tarfile.open(fileobj=gnu_buf, mode="w", format=tarfile.GNU_FORMAT) as tf:
            ti = tarfile.TarInfo(name="policy/" + ("a" * 140) + ".cf")
            ti.type = tarfile.REGTYPE
            ti.mode = 0o644
            ti.size = 4
            tf.addfile(ti, io.BytesIO(b"# x\n"))
        with unittest.mock.patch("tarfile.open", side_effect=AssertionError("tarfile.open must not run on GNU header")):
            with self.assertRaises(_DV.DeviceValidateError) as cm_gnu:
                _DV._parse_and_validate_policy_tar_bytes(gnu_buf.getvalue())
            self.assertEqual(cm_gnu.exception.code, "tar_unsafe")
            with tempfile.TemporaryDirectory() as td_gnu:
                with self.assertRaises(_DV.DeviceValidateError) as cm_gnu_b:
                    _DV._unpack_host_bundle_safely(gnu_buf.getvalue(), host_id="host-a", dest_dir=Path(td_gnu) / "b")
                self.assertEqual(cm_gnu_b.exception.code, "tar_unsafe")

        # 2. v9 abs_path parity: '/srv/cache.' and '/srv/.hidden' ACCEPTED; '/srv/.' and '/srv/..' REJECTED (Astra M5)
        for ok_wd in ("/srv/cache.", "/srv/.hidden", "/"):
            doc_ok = json.loads(_make_goal_bytes(host_key=HOST_A_KEY, policy_tar_bytes=pol))
            doc_ok["domains"]["supervision"]["entries"]["service"]["com.tendcf.demo.main"]["working_dir"] = ok_wd
            _DV.validate_device_goal_file(
                _TUF.jcs_bytes(doc_ok), expected_host_key=HOST_A_KEY, policy_tar_bytes=pol, max_schema_version=9
            )
        for bad_wd in ("/srv/.", "/srv/..", "/srv/../etc"):
            doc_bad = json.loads(_make_goal_bytes(host_key=HOST_A_KEY, policy_tar_bytes=pol))
            doc_bad["domains"]["supervision"]["entries"]["service"]["com.tendcf.demo.main"]["working_dir"] = bad_wd
            with self.assertRaises(_DV.DeviceValidateError) as cm_wd:
                _DV.validate_device_goal_file(
                    _TUF.jcs_bytes(doc_bad), expected_host_key=HOST_A_KEY, policy_tar_bytes=pol, max_schema_version=9
                )
            self.assertEqual(cm_wd.exception.code, "schema_invalid")

        # 3. Unhashable JSON values in enum fields return structured schema_invalid (never TypeError) (Astra L2)
        base = json.loads(_make_goal_bytes(host_key=HOST_A_KEY, policy_tar_bytes=pol))
        unhash_cases = []
        c1 = json.loads(json.dumps(base))
        c1["domains"]["device-trust"]["entries"]["trust-policy"]["consent"]["tier"] = ["operator"]
        unhash_cases.append(c1)
        c2 = json.loads(json.dumps(base))
        c2["domains"]["supervision"]["entries"]["service"]["com.tendcf.demo.main"]["unit"]["systemd"]["restart"] = {"a": 1}
        unhash_cases.append(c2)
        c3 = json.loads(json.dumps(base))
        c3["domains"]["supervision"]["entries"]["unit-writer"] = {"com.tendcf.*": {"state": "present", "writer": ["cfengine"]}}
        unhash_cases.append(c3)
        c4 = json.loads(json.dumps(base))
        c4["domains"]["supervision"]["coverage"] = ["comprehensive"]
        unhash_cases.append(c4)
        for bad_doc in unhash_cases:
            with self.assertRaises(_DV.DeviceValidateError) as cm_uh:
                _DV.validate_device_goal_file(
                    _TUF.jcs_bytes(bad_doc), expected_host_key=HOST_A_KEY, policy_tar_bytes=pol, max_schema_version=9
                )
            self.assertEqual(cm_uh.exception.code, "schema_invalid")

        # 4. Astra H2/H3: _open_dir_walk_fd rejects mutable ancestor under euid==0 BEFORE following intermediate symlink;
        #    and bundle unpack with check_privileged_ancestors=False works under a 0o1777 sticky temp parent!
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            sticky_tmp = d / "sticky-tmp"
            sticky_tmp.mkdir()
            os.chmod(sticky_tmp, 0o1777)
            leaf_bundle_dir = sticky_tmp / "leaf-0700"
            rel1 = d / "rel-1"
            _cut_release(
                rel1,
                kr=kr,
                trusted_root_bytes=kr["root_v1"],
                release_version=1,
                policy_tar_bytes=pol,
                host_goals={"host-a": _make_goal_bytes(host_key=HOST_A_KEY, policy_tar_bytes=pol)},
                now=NOW,
            )
            b_bytes = _DV.bundle_host_release(rel1, host_id="host-a")
            _DV._unpack_host_bundle_safely(
                b_bytes,
                host_id="host-a",
                dest_dir=leaf_bundle_dir,
                check_privileged_ancestors=False,
            )
            self.assertTrue((leaf_bundle_dir / "targets" / "host-a.goal.json").is_file())

            # Mutable 0o777 ancestor containing an intermediate symlink must fail closed when euid == 0
            mut_anc = d / "mutable"
            mut_anc.mkdir()
            os.chmod(mut_anc, 0o777)
            real_target = d / "real-target"
            real_target.mkdir()
            os.symlink(real_target, mut_anc / "hop")
            with unittest.mock.patch("os.geteuid", return_value=0):
                with self.assertRaises(_DV.DeviceValidateError) as cm_walk:
                    _DV._open_dir_walk_fd(
                        mut_anc / "hop",
                        label="external publication dir",
                        require_owned=False,
                        check_privileged_ancestors=True,
                        allow_final_symlink=True,
                    )
                self.assertEqual(cm_walk.exception.code, "integrity_error")

    def test_r3_mismatched_predecessor_tar_nul_posix_dotdot_staging_and_fable_lows(self) -> None:
        """Astra R3 (H1, M1, M2, M3) + Fable R3 (L1, L2, L3, L4, L5) regression suite."""
        kr = _make_tuf_keyring()
        pol = _build_policy_tar_bytes({"promises.cf": (0o644, b"# ok\n")})
        owner_ak = {"ed25519:" + "9" * 64: {"role": "owner", "state": "present"}}

        with tempfile.TemporaryDirectory() as td:
            d = Path(td)

            # 1. Astra H1: intact operator v1 in `current` while HWM pins consented v2 -> advancing to operator v3 MUST fail closed!
            st_h1 = d / "state-h1"
            _DV.init_device_state(
                st_h1, bootstrap_root_bytes=kr["root_v1"], host_id="host-a", host_key=HOST_A_KEY, now=NOW
            )
            op_v1 = _make_goal_bytes(host_key=HOST_A_KEY, policy_tar_bytes=pol, tier="operator", local_yes_required=False)
            rel1 = d / "rel-h1-1"
            v1 = _cut_release(
                rel1, kr=kr, trusted_root_bytes=kr["root_v1"], release_version=1,
                policy_tar_bytes=pol, host_goals={"host-a": op_v1}, now=NOW,
            )
            _DV.verify_and_apply_release(st_h1, release_source=rel1, now=NOW)
            # Simulate HWM advancing to consented v2 while `current` still points to intact operator v1
            con_v2 = _make_goal_bytes(
                host_key=HOST_A_KEY, policy_tar_bytes=pol, tier="consented", local_yes_required=True, advisor_keys=owner_ak
            )
            rel2 = d / "rel-h1-2"
            v2 = _cut_release(
                rel2, kr=kr, trusted_root_bytes=kr["root_v1"], release_version=2,
                policy_tar_bytes=pol, host_goals={"host-a": con_v2},
                previous_hwm=v1.next_high_water_mark, now=NOW + datetime.timedelta(hours=1),
            )
            _TUF.save_high_water_mark(st_h1 / "hwm.json", v2.next_high_water_mark)
            op_v3 = _make_goal_bytes(host_key=HOST_A_KEY, policy_tar_bytes=pol, tier="operator", local_yes_required=False)
            rel3 = d / "rel-h1-3"
            _cut_release(
                rel3, kr=kr, trusted_root_bytes=kr["root_v1"], release_version=3,
                policy_tar_bytes=pol, host_goals={"host-a": op_v3},
                previous_hwm=v2.next_high_water_mark, now=NOW + datetime.timedelta(hours=2),
            )
            with self.assertRaises(_DV.DeviceValidateError) as cm_h1:
                _DV.verify_and_apply_release(st_h1, release_source=rel3, now=NOW + datetime.timedelta(hours=2))
            self.assertEqual(cm_h1.exception.code, "integrity_error")

            # 2. Astra M1 + Fable L2: legacy NUL typeflag `policy/` smuggling GNU 'L' header rejected BEFORE tarfile.open!
            gnu_inner = io.BytesIO()
            with tarfile.open(fileobj=gnu_inner, mode="w", format=tarfile.GNU_FORMAT) as tf:
                ti = tarfile.TarInfo(name="policy/" + ("x" * 150) + ".cf")
                ti.type = tarfile.REGTYPE
                ti.mode = 0o644
                ti.size = 3
                tf.addfile(ti, io.BytesIO(b"#z\n"))
            smuggled_payload = gnu_inner.getvalue()
            # Build a raw 512-byte POSIX header with name="policy/", typeflag=NUL (0x00), size=len(smuggled_payload)
            hdr = bytearray(512)
            hdr[0:7] = b"policy/"
            hdr[100:108] = b"0000755\x00"
            hdr[108:116] = b"0000000\x00"
            hdr[116:124] = b"0000000\x00"
            hdr[124:136] = f"{len(smuggled_payload):011o}\x00".encode("ascii")
            hdr[136:148] = b"00000000000\x00"
            hdr[148:156] = b"        "
            hdr[156:157] = b"\x00"  # legacy AREGTYPE NUL!
            chk = sum(hdr)
            hdr[148:156] = f"{chk:06o}\x00 ".encode("ascii")
            pad_len = ((len(smuggled_payload) + 511) // 512) * 512 - len(smuggled_payload)
            nul_smuggle_tar = bytes(hdr) + smuggled_payload + (b"\x00" * pad_len) + (b"\x00" * 1024)
            with unittest.mock.patch("tarfile.open", side_effect=AssertionError("tarfile.open must not see NUL typeflag")):
                with self.assertRaises(_DV.DeviceValidateError) as cm_m1:
                    _DV._parse_and_validate_policy_tar_bytes(nul_smuggle_tar)
                self.assertEqual(cm_m1.exception.code, "tar_unsafe")

            # 3. Astra M2: POSIX `symlink/..` semantics preserved during dir-fd walk publication!
            real_sub = d / "real" / "sub"
            real_sub.mkdir(parents=True)
            alias_link = d / "alias"
            os.symlink(real_sub, alias_link)
            pub_path = alias_link / ".." / "host_specific.json"
            _DV._atomic_write_file_strict(pub_path, b'{"ok":true}', mode=0o600, check_parent_owner=False)
            # Consumer opening via the same POSIX path MUST see the published bytes (in d/real/host_specific.json, NOT d/host_specific.json!)
            self.assertEqual(pub_path.read_bytes(), b'{"ok":true}')
            self.assertTrue((d / "real" / "host_specific.json").is_file())
            self.assertFalse((d / "host_specific.json").exists())

            # 4. Astra M1/M2/M3 + Fable L4: bundle apply reclaims abandoned staging BEFORE mkdtemp/unpack while preserving
            #    live flocked staging dirs AND serializing registration with `.coord.lock`!
            st_stg = d / "state-stg"
            _DV.init_device_state(
                st_stg, bootstrap_root_bytes=kr["root_v1"], host_id="host-a", host_key=HOST_A_KEY, now=NOW
            )
            abandoned = st_stg / "staging" / "tendcf-apply-abandoned"
            abandoned.mkdir(mode=0o700)
            (abandoned / ".active.lock").write_bytes(b"")
            (abandoned / "junk.bin").write_bytes(b"stale")
            live = st_stg / "staging" / "tendcf-apply-live"
            live.mkdir(mode=0o700)
            live_lock_fd = os.open(os.fspath(live / ".active.lock"), os.O_CREAT | os.O_RDWR, 0o600)
            bundle1 = _DV.bundle_host_release(rel1, host_id="host-a")
            saw_reclaimed_before_mkdtemp = []
            orig_mkdtemp = tempfile.mkdtemp

            def _spy_mkdtemp(*args, **kwargs):
                # Astra M2: abandoned dir MUST already be freed BEFORE allocating the new staging dir!
                saw_reclaimed_before_mkdtemp.append(not abandoned.exists())
                return orig_mkdtemp(*args, **kwargs)

            try:
                fcntl.flock(live_lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                with unittest.mock.patch("tempfile.mkdtemp", side_effect=_spy_mkdtemp):
                    _DV.verify_and_apply_release(st_stg, release_source=bundle1, is_bundle=True, now=NOW)
                self.assertEqual(saw_reclaimed_before_mkdtemp, [True], "abandoned staging must be reclaimed before mkdtemp")
                self.assertFalse(abandoned.exists(), "abandoned staging dir must be reclaimed")
                self.assertTrue(live.exists(), "actively locked staging dir must be preserved")
            finally:
                fcntl.flock(live_lock_fd, fcntl.LOCK_UN)
                os.close(live_lock_fd)

            # Astra M1: verify `.coord.lock` serializes concurrent reclamation during registration (never deletes mid-register!)
            import threading

            coord_started = threading.Event()
            _release_coord = threading.Event()
            cleaner_finished = threading.Event()
            unregistered = st_stg / "staging" / "tendcf-apply-mid-register"

            def _run_cleaner():
                coord_started.wait(timeout=5.0)
                _DV._cleanup_abandoned_staging(st_stg / "staging", nonblocking=False, timeout_seconds=5.0)
                cleaner_finished.set()

            t_clean = threading.Thread(target=_run_cleaner, daemon=True)
            t_clean.start()
            mid_lock_fd = None
            try:
                with _DV._acquire_staging_coord_lock(st_stg / "staging"):
                    unregistered.mkdir(mode=0o700)
                    coord_started.set()
                    time.sleep(0.15)
                    # Cleaner MUST still be blocked waiting on `.coord.lock` while producer finishes locking!
                    self.assertFalse(cleaner_finished.is_set(), "cleaner bypassed .coord.lock during registration")
                    mid_lock_fd = os.open(os.fspath(unregistered / ".active.lock"), os.O_CREAT | os.O_RDWR, 0o600)
                    fcntl.flock(mid_lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                t_clean.join(timeout=5.0)
                self.assertTrue(cleaner_finished.is_set())
                self.assertTrue(unregistered.exists(), "newly registered locked staging dir must survive cleaner")
            finally:
                if mid_lock_fd is not None:
                    fcntl.flock(mid_lock_fd, fcntl.LOCK_UN)
                    os.close(mid_lock_fd)
                if unregistered.exists():
                    import shutil

                    shutil.rmtree(unregistered, ignore_errors=True)

            # 5. Fable L1: hostile unsigned JSON payloads in timestamp.json return structured tuf_error (no RecursionError/ValueError!)
            hostile_payloads = (
                b'{"a":' * 5000 + b"1" + b"}" * 5000,
                b'{"n":' + (b"9" * 5000) + b"}",
                b'{"n":1e999}',
                b'{"s":"\\ud800"}',
            )
            for idx, payload in enumerate(hostile_payloads):
                r_bad = d / f"rel-hostile-{idx}"
                r_bad.mkdir()
                (r_bad / "timestamp.json").write_bytes(payload)
                (r_bad / "snapshot.json").write_bytes(b"{}")
                (r_bad / "targets.json").write_bytes(b"{}")
                with self.assertRaises(_DV.DeviceValidateError, msg=f"hostile JSON #{idx}") as cm_l1:
                    _DV.verify_and_apply_release(st_stg, release_source=r_bad, now=NOW)
                self.assertEqual(cm_l1.exception.code, "tuf_error")

            # 6. Fable L3: local_yes_required=True without present owner advisor-key fails v9 schema even with enforce_push_only_consent=False
            lyr_no_owner = _make_goal_bytes(
                host_key=HOST_A_KEY, policy_tar_bytes=pol, tier="operator", local_yes_required=True, advisor_keys=None
            )
            with self.assertRaises(_DV.DeviceValidateError) as cm_l3:
                _DV.validate_device_goal_file(
                    lyr_no_owner,
                    expected_host_key=HOST_A_KEY,
                    policy_tar_bytes=pol,
                    max_schema_version=9,
                    enforce_push_only_consent=False,
                )
            self.assertEqual(cm_l3.exception.code, "schema_invalid")
            lyr_with_owner = _make_goal_bytes(
                host_key=HOST_A_KEY, policy_tar_bytes=pol, tier="operator", local_yes_required=True, advisor_keys=owner_ak
            )
            _DV.validate_device_goal_file(
                lyr_with_owner,
                expected_host_key=HOST_A_KEY,
                policy_tar_bytes=pol,
                max_schema_version=9,
                enforce_push_only_consent=False,
            )

            # Astra R5 M1: a held `.coord.lock` MUST NOT stall another directory `apply` or `run_converge`,
            # and a contending bundle `apply` MUST fail fast on `lock_timeout` instead of blocking indefinitely!
            proj_stg = d / "proj-stg.json"
            with _DV._acquire_staging_coord_lock(st_stg / "staging", nonblocking=False, timeout_seconds=5.0):
                t0 = time.monotonic()
                rep_nb = _DV.verify_and_apply_release(st_stg, release_source=rel1, projection_out=proj_stg, now=NOW)
                self.assertEqual(rep_nb["status"], "unchanged")
                self.assertLess(time.monotonic() - t0, 2.0, "apply stalled on held .coord.lock")

                rc_r5, _ = _DV.run_converge(
                    st_stg,
                    projection_out=proj_stg,
                    command=[sys.executable, "-I", "-S", "-c", "pass"],
                    verified_policy_env_contract=True,
                    timeout_seconds=5.0,
                )
                self.assertEqual(rc_r5, 0)

                t1 = time.monotonic()
                with self.assertRaises(_DV.DeviceValidateError) as cm_cto:
                    _DV.verify_and_apply_release(
                        st_stg, release_source=bundle1, is_bundle=True, lock_timeout=0.15, now=NOW
                    )
                self.assertEqual(cm_cto.exception.code, "lock_timeout")
                self.assertEqual(cm_cto.exception.exit_code, _DV.EXIT_LOCK_TIMEOUT)
                self.assertLess(time.monotonic() - t1, 2.0)

            # 7. Fable L5 + Astra R4/R5 L1/L2: get_device_status uses non-mutating O_NONBLOCK shared read lock:
            #    returns busy when locked, fails with integrity_error (WITHOUT creating lock) when missing,
            #    and fails immediately (never hangs) if lock is a FIFO!
            st_lfd = os.open(os.fspath(st_stg / "lock"), os.O_RDWR)
            try:
                fcntl.flock(st_lfd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                busy_rep = _DV.get_device_status(st_stg)
                self.assertEqual(busy_rep["status"], "busy")
                self.assertFalse(busy_rep["integrity_verified"])
            finally:
                fcntl.flock(st_lfd, fcntl.LOCK_UN)
                os.close(st_lfd)
            (st_stg / "lock").unlink()
            with self.assertRaises(_DV.DeviceValidateError) as cm_miss:
                _DV.get_device_status(st_stg)
            self.assertEqual(cm_miss.exception.code, "integrity_error")
            self.assertFalse((st_stg / "lock").exists(), "read-only status must not create missing lock file")
            os.mkfifo(os.fspath(st_stg / "lock"))
            try:
                t_fifo = time.monotonic()
                with self.assertRaises(_DV.DeviceValidateError) as cm_fifo:
                    _DV.get_device_status(st_stg)
                self.assertEqual(cm_fifo.exception.code, "integrity_error")
                self.assertLess(time.monotonic() - t_fifo, 2.0, "status hung on FIFO lock file")
            finally:
                (st_stg / "lock").unlink()

    def test_tuf_hwm_four_rollback_guards_and_no_hwm_control(self) -> None:
        """Independently verify all 4 TUF HWM rollback guards (root, timestamp, snapshot, targets < hwm) + no-HWM control."""
        kr = _make_tuf_keyring()
        pol = _build_policy_tar_bytes({"promises.cf": (0o644, b"# ok\n")})
        goal = _make_goal_bytes(host_key=HOST_A_KEY, policy_tar_bytes=pol)

        def _make_signed_meta(root_bytes: bytes, *, tgt_v: int, snap_v: int, ts_v: int) -> tuple[bytes, bytes, bytes]:
            tgt = _TUF.sign_tuf_metadata(
                "targets",
                {
                    "_type": "targets",
                    "spec_version": _TUF.TUF_SPEC_VERSION,
                    "version": tgt_v,
                    "expires": _TUF.format_utc_timestamp(NOW + datetime.timedelta(days=30)),
                    "custom": _base_custom(tgt_v),
                    "targets": {
                        "targets/policy-tree.tar": {"length": len(pol), "hashes": {"sha256": _TUF.sha256_hex(pol)}},
                        "targets/host-a.goal.json": {"length": len(goal), "hashes": {"sha256": _TUF.sha256_hex(goal)}},
                    },
                },
                (kr["tg"],),
            )
            snap = _TUF.sign_tuf_metadata(
                "snapshot",
                {
                    "_type": "snapshot",
                    "spec_version": _TUF.TUF_SPEC_VERSION,
                    "version": snap_v,
                    "expires": _TUF.format_utc_timestamp(NOW + datetime.timedelta(days=7)),
                    "meta": {
                        "targets.json": {"version": tgt_v, "length": len(tgt), "hashes": {"sha256": _TUF.sha256_hex(tgt)}}
                    },
                },
                (kr["sn"],),
            )
            ts = _TUF.sign_tuf_metadata(
                "timestamp",
                {
                    "_type": "timestamp",
                    "spec_version": _TUF.TUF_SPEC_VERSION,
                    "version": ts_v,
                    "expires": _TUF.format_utc_timestamp(NOW + datetime.timedelta(hours=6)),
                    "snapshot_meta": {"version": snap_v, "length": len(snap), "hashes": {"sha256": _TUF.sha256_hex(snap)}},
                },
                (kr["ts"],),
            )
            return ts, snap, tgt

        # Build a valid v2 root so we can test root_version rollback (v1 < hwm.root_version=2) cleanly
        r1, r2, _r3 = kr["root_signers"]
        root_v2 = _TUF.build_root_metadata(
            version=2,
            expires=NOW + datetime.timedelta(days=365),
            roles=kr["roles"],
            signers=(r1, r2),
        )
        ts_222, snap_222, tgt_222 = _make_signed_meta(root_v2, tgt_v=2, snap_v=2, ts_v=2)
        hwm_v2 = _TUF.HighWaterMarkState(
            root_version=2,
            root_sha256=_TUF.sha256_hex(root_v2),
            timestamp_version=2,
            timestamp_sha256=_TUF.sha256_hex(ts_222),
            snapshot_version=2,
            snapshot_sha256=_TUF.sha256_hex(snap_222),
            targets_version=2,
            targets_sha256=_TUF.sha256_hex(tgt_222),
        )
        hwm_root1_v2 = _TUF.HighWaterMarkState(
            root_version=1,
            root_sha256=_TUF.sha256_hex(kr["root_v1"]),
            timestamp_version=2,
            timestamp_sha256=_TUF.sha256_hex(ts_222),
            snapshot_version=2,
            snapshot_sha256=_TUF.sha256_hex(snap_222),
            targets_version=2,
            targets_sha256=_TUF.sha256_hex(tgt_222),
        )

        # 1. Root rollback guard: root v1 < hwm.root_version=2 (other 3 at v2)
        _TUF.verify_tuf_release(
            trusted_root_bytes=kr["root_v1"], timestamp_bytes=ts_222, snapshot_bytes=snap_222, targets_bytes=tgt_222,
            high_water_mark=None, now=NOW,
        )  # No-HWM control MUST pass!
        with self.assertRaises(_TUF.TufReleaseError) as cm_r:
            _TUF.verify_tuf_release(
                trusted_root_bytes=kr["root_v1"], timestamp_bytes=ts_222, snapshot_bytes=snap_222, targets_bytes=tgt_222,
                high_water_mark=hwm_v2, now=NOW,
            )
        self.assertIn("root rollback detected", str(cm_r.exception))

        # 2. Timestamp rollback guard: ts v1 < hwm.timestamp_version=2 (root=1, snap=2, targets=2)
        ts_1, snap_2, tgt_2 = _make_signed_meta(kr["root_v1"], tgt_v=2, snap_v=2, ts_v=1)
        _TUF.verify_tuf_release(
            trusted_root_bytes=kr["root_v1"], timestamp_bytes=ts_1, snapshot_bytes=snap_2, targets_bytes=tgt_2,
            high_water_mark=None, now=NOW,
        )  # No-HWM control MUST pass!
        with self.assertRaises(_TUF.TufReleaseError) as cm_ts:
            _TUF.verify_tuf_release(
                trusted_root_bytes=kr["root_v1"], timestamp_bytes=ts_1, snapshot_bytes=snap_2, targets_bytes=tgt_2,
                high_water_mark=hwm_root1_v2, now=NOW,
            )
        self.assertIn("timestamp rollback detected", str(cm_ts.exception))

        # 3. Snapshot rollback guard (Astra M3): advance enclosing timestamp to v3 (> hwm.ts=2) so
        #    verification passes timestamp checks and hits the exact snapshot rollback guard (snap v1 < hwm.snap=2)!
        ts_3s1, snap_1, tgt_2s1 = _make_signed_meta(kr["root_v1"], tgt_v=2, snap_v=1, ts_v=3)
        _TUF.verify_tuf_release(
            trusted_root_bytes=kr["root_v1"], timestamp_bytes=ts_3s1, snapshot_bytes=snap_1, targets_bytes=tgt_2s1,
            high_water_mark=None, now=NOW,
        )  # No-HWM control MUST pass!
        with self.assertRaises(_TUF.TufReleaseError) as cm_sn:
            _TUF.verify_tuf_release(
                trusted_root_bytes=kr["root_v1"], timestamp_bytes=ts_3s1, snapshot_bytes=snap_1, targets_bytes=tgt_2s1,
                high_water_mark=hwm_root1_v2, now=NOW,
            )
        self.assertIn("snapshot rollback detected", str(cm_sn.exception))

        # 4. Targets rollback guard (Astra M3): advance BOTH enclosing timestamp (v3) and snapshot (v3)
        #    above hwm=2 so verification hits the exact targets rollback guard (targets v1 < hwm.targets=2)!
        ts_3t1, snap_3t1, tgt_1 = _make_signed_meta(kr["root_v1"], tgt_v=1, snap_v=3, ts_v=3)
        _TUF.verify_tuf_release(
            trusted_root_bytes=kr["root_v1"], timestamp_bytes=ts_3t1, snapshot_bytes=snap_3t1, targets_bytes=tgt_1,
            high_water_mark=None, now=NOW,
        )  # No-HWM control MUST pass!
        with self.assertRaises(_TUF.TufReleaseError) as cm_tg:
            _TUF.verify_tuf_release(
                trusted_root_bytes=kr["root_v1"], timestamp_bytes=ts_3t1, snapshot_bytes=snap_3t1, targets_bytes=tgt_1,
                high_water_mark=hwm_root1_v2, now=NOW,
            )
        self.assertIn("release rollback detected", str(cm_tg.exception))


if __name__ == "__main__":
    unittest.main()
