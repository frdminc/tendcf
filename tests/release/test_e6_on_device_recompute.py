#!/usr/bin/env python3
"""E6 (U2a): end-to-end on-device independent baseline recomputation and authenticated-baseline refusal suite.

Pure Python 3 stdlib (`python3 -I -S -B -W error`), driving the real `tendcf_validate`, `approval_enforce`,
`tuf_release`, and `release_pipeline` modules with zero mocks of the code under test.

Verifies `docs/architecture/master-implementation-plan-2026-12-10.md` §3.1 row `E6`:
  1. The device independently recomputes `baseline_sha256`, `compute_authoritative_diff`, `ceremony_class`,
     and `briefing_sha256` from its own authenticated committed `current/goal.json` — ignoring any untrusted
     authoring claims placed in `targets.json` `custom` metadata.
  2. Coverage retreat and E9 privileged home-path additions are independently classified as `privileged` on the
     device even if authoring metadata claims `ordinary`, and an owner approval signed as `ordinary` is refused.
  3. An approval signed against a stale baseline (`rel1` after the device has committed `rel2`) is refused
     without mutating `current/`, `hwm.json`, or managed home files.
  4. A wrong signed release artifact (`proposed_sha256` mismatch) and a tampered TUF blob are refused fail-closed.
  5. `release_pipeline.load_authenticated_previous_release` + `derive_verify_patch_baseline` match the device's
     independently recomputed `baseline_sha256` on a valid prior release, and fail closed on missing durable HWM,
     stale HWM digest/version, or tampered prior goal bytes.
  6. Full 4-pin (`N1` + `E4` + `N2` + `N6`) distinct-`st_dev` execution verifies the same E6 invariants under
     production `disallow_simulated_anchor=True`.
"""

from __future__ import annotations

import copy
import datetime
import hashlib
import importlib.util
import json
import os
import pwd
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any

REPO = Path(__file__).resolve().parents[2]


def _load(name: str, path: Path) -> Any:
    existing = sys.modules.get(name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


_U1 = _load("_e6_u1_helpers", REPO / "tests" / "release" / "test_v11_u1_doctor_and_gates.py")
_RP = _load("_e6_release_pipeline", REPO / "tools" / "release_pipeline.py")

_H = _U1._H
_DV = _U1._DV
_TUF = _U1._TUF
_AE = _U1._AE
_SIGNER = _U1._SIGNER
_env = _U1._env
_snapshot = _U1._snapshot
_independent_tmp_parent = _U1._independent_tmp_parent
_per_change_record = _U1._per_change_record
NOW = _U1.NOW
HOST_ID = _U1.HOST_ID
HOST_KEY = _U1.HOST_KEY
OWNER_KEY = _U1.OWNER_KEY
SEED_OWNER = _U1.SEED_OWNER
CUR_USER = _U1.CUR_USER
CUR_GROUP = _U1.CUR_GROUP
DOMAINS = _U1.DOMAINS


def _write_signed_release(
    rel_dir: Path,
    *,
    kr: dict[str, Any],
    version: int,
    host_id: str,
    policy_tar_bytes: bytes,
    goal_doc: dict[str, Any],
    blobs: dict[str, bytes],
    extra_custom: dict[str, Any] | None = None,
) -> Path:
    """Write a complete signed Schema v11 TUF release directory, optionally with extra `targets.custom` fields."""
    (rel_dir / "targets").mkdir(parents=True, exist_ok=True)
    _TUF.atomic_write_bytes(rel_dir / "root.json", kr["root_v1"], mode=0o644)
    goal_bytes = _TUF.jcs_bytes(goal_doc)
    _TUF.atomic_write_bytes(rel_dir / "targets" / "policy-tree.tar", policy_tar_bytes, mode=0o644)
    _TUF.atomic_write_bytes(rel_dir / "targets" / f"{host_id}.goal.json", goal_bytes, mode=0o644)

    targets_map: dict[str, dict[str, Any]] = {
        "targets/policy-tree.tar": {
            "hashes": {"sha256": hashlib.sha256(policy_tar_bytes).hexdigest()},
            "length": len(policy_tar_bytes),
        },
        f"targets/{host_id}.goal.json": {
            "hashes": {"sha256": hashlib.sha256(goal_bytes).hexdigest()},
            "length": len(goal_bytes),
        },
    }
    if blobs:
        (rel_dir / "targets" / "blobs").mkdir(parents=True, exist_ok=True)
        for pref_sha, raw in blobs.items():
            bhex = pref_sha.split(":", 1)[1]
            _TUF.atomic_write_bytes(rel_dir / "targets" / "blobs" / f"sha256-{bhex}", raw, mode=0o644)
            targets_map[f"targets/blobs/sha256-{bhex}"] = {"hashes": {"sha256": bhex}, "length": len(raw)}

    custom: dict[str, Any] = {
        "release_number": version,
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
        "job_a_run_id": f"gha-run-{version}",
        "job_b_prime_run_id": f"gha-bp-{version}",
        "ceremony_marker_id": None,
    }
    if extra_custom:
        custom.update(extra_custom)

    tgt_signed = {
        "_type": "targets",
        "spec_version": _TUF.TUF_SPEC_VERSION,
        "version": version,
        "expires": _TUF.format_utc_timestamp(NOW + datetime.timedelta(days=30)),
        "custom": custom,
        "targets": targets_map,
    }
    tgt_bytes = _TUF.sign_tuf_metadata("targets", tgt_signed, [kr["targets_s"]])
    _TUF.atomic_write_bytes(rel_dir / "targets.json", tgt_bytes, mode=0o644)

    snap_signed = {
        "_type": "snapshot",
        "spec_version": _TUF.TUF_SPEC_VERSION,
        "version": version,
        "expires": _TUF.format_utc_timestamp(NOW + datetime.timedelta(days=14)),
        "meta": {
            "targets.json": {
                "version": version,
                "hashes": {"sha256": hashlib.sha256(tgt_bytes).hexdigest()},
                "length": len(tgt_bytes),
            }
        },
    }
    snap_bytes = _TUF.sign_tuf_metadata("snapshot", snap_signed, [kr["snapshot_s"]])
    _TUF.atomic_write_bytes(rel_dir / "snapshot.json", snap_bytes, mode=0o644)

    ts_signed = {
        "_type": "timestamp",
        "spec_version": _TUF.TUF_SPEC_VERSION,
        "version": version,
        "expires": _TUF.format_utc_timestamp(NOW + datetime.timedelta(days=2)),
        "snapshot_meta": {
            "version": version,
            "hashes": {"sha256": hashlib.sha256(snap_bytes).hexdigest()},
            "length": len(snap_bytes),
        },
    }
    ts_bytes = _TUF.sign_tuf_metadata("timestamp", ts_signed, [kr["timestamp_s"]])
    _TUF.atomic_write_bytes(rel_dir / "timestamp.json", ts_bytes, mode=0o644)
    return rel_dir


def _validated_home_tmp_parent() -> Path:
    """Return `$HOME/.cache` after verifying no symlink traversal, creating it 0700 only if absent."""
    home = Path(pwd.getpwuid(os.geteuid()).pw_dir)
    if home.is_symlink() or not home.is_dir():
        raise RuntimeError(f"unexpected home dir: {home}")
    cache = home / ".cache"
    try:
        st = os.lstat(cache)
    except FileNotFoundError:
        os.mkdir(cache, 0o700)
        st = os.lstat(cache)
    if not os.path.isdir(cache) or cache.is_symlink() or st.st_uid != os.geteuid():
        raise RuntimeError(f"unsafe cache parent: {cache}")
    return cache


def _build_file_goal(
    *,
    policy_tar: bytes,
    files: dict[str, bytes],
    dotfiles_coverage: str = "comprehensive",
    conflict_policy: str = "refuse",
) -> tuple[dict[str, Any], dict[str, bytes]]:
    file_entries: dict[str, Any] = {}
    blobs: dict[str, bytes] = {}
    for dest, raw in files.items():
        pref_sha = _H._sha256_pref(raw)
        blobs[pref_sha] = raw
        file_entries[dest] = {
            "state": "present",
            "bundle": "dotfiles",
            "owner": CUR_USER,
            "group": CUR_GROUP,
            "mode": "0644",
            "conflict_policy": conflict_policy,
            "content": {"blob": {"sha256": pref_sha, "size_bytes": len(raw)}},
        }
    goal = _H._build_v11_goal(policy_tar_bytes=policy_tar, files=file_entries)
    goal["domains"]["dotfiles"]["coverage"] = dotfiles_coverage
    return goal, blobs


class TestE6OnDeviceIndependentRecomputation(unittest.TestCase):
    def _bootstrap_device(
        self,
        root: Path,
        *,
        anchor_dir: Path,
        same_fs: bool,
        extra_flags: dict[str, bool] | None = None,
        conflict_policy: str = "refuse",
    ) -> dict[str, Any]:
        kr = _H._make_tuf_keyring()
        pol = _H._build_tar({"promises.cf": (0o644, b"# e6 policy v1\n")}, prefix="policy/")
        state = root / "state"
        home = root / "home"
        home.mkdir(mode=0o700)
        dest = home / "cfg.txt"
        anchor = anchor_dir / "rollback-anchor.json"
        flags: dict[str, bool] = {
            "disallow_standing_grants": True,
            "require_briefing_sha256": True,
            "require_complete_display": True,
        }
        if not same_fs:
            flags["disallow_simulated_anchor"] = True
        if extra_flags:
            flags.update(extra_flags)
        _DV.init_device_state(
            state,
            bootstrap_root_bytes=kr["root_v1"],
            host_id=HOST_ID,
            host_key=HOST_KEY,
            max_schema_version=11,
            expected_supervisor="launchd",
            bootstrap_owner_keys=(OWNER_KEY,),
            rollback_anchor_path=anchor,
            now=NOW,
            **flags,
        )
        sim_kw = {"allow_same_fs_anchor": True} if same_fs else {}
        g1, b1 = _build_file_goal(
            policy_tar=pol, files={os.fspath(dest): b"v1\n"}, conflict_policy=conflict_policy
        )
        rel1 = _write_signed_release(
            root / "rel1", kr=kr, version=1, host_id=HOST_ID, policy_tar_bytes=pol, goal_doc=g1, blobs=b1
        )
        prop1 = _DV.propose_release(state, release_source=rel1, confirmed_domains=DOMAINS, now=NOW, **sim_kw)
        _DV.accept_release(
            state,
            release_source=rel1,
            record_bytes=_per_change_record(prop1, seq=1, briefing=True, baseline=True),
            confirmed_domains=DOMAINS,
            now=NOW,
            **sim_kw,
        )
        res1 = _DV.apply_v11_user_state(state, now=NOW, **sim_kw)
        self.assertEqual(res1["status"], "applied")
        self.assertEqual(dest.read_bytes(), b"v1\n")
        return {
            "kr": kr,
            "pol": pol,
            "state": state,
            "home": home,
            "dest": dest,
            "anchor": anchor,
            "sim_kw": sim_kw,
            "g1": g1,
            "rel1": rel1,
            "g1_sha": _AE.canonical_sha256(g1),
        }

    def test_device_independently_recomputes_baseline_and_ignores_authoring_claims(self) -> None:
        with tempfile.TemporaryDirectory(prefix="tendcf-e6-recomp-", dir=_validated_home_tmp_parent()) as td:
            root = Path(td)
            os.chmod(root, 0o700)
            anchor_dir = root / "anchor"
            anchor_dir.mkdir(mode=0o700)
            with _env():
                dev = self._bootstrap_device(root, anchor_dir=anchor_dir, same_fs=True, conflict_policy="refuse")
                dest2 = dev["home"] / "cfg-ordinary-2.txt"
                g2, b2 = _build_file_goal(
                    policy_tar=dev["pol"],
                    files={os.fspath(dev["dest"]): b"v1\n", os.fspath(dest2): b"v2-ordinary\n"},
                    conflict_policy="refuse",
                )
                bogus_baseline = "sha256:" + "0" * 64
                # Defense-in-depth: TUF rejects untrusted authoring claims injected into `targets.json.custom`
                rel2_injected = _write_signed_release(
                    root / "rel2-injected",
                    kr=dev["kr"],
                    version=2,
                    host_id=HOST_ID,
                    policy_tar_bytes=dev["pol"],
                    goal_doc=g2,
                    blobs=b2,
                    extra_custom={
                        "authoring_baseline_sha256": bogus_baseline,
                        "authoring_ceremony_class": "baseline",
                    },
                )
                with self.assertRaises(_DV.DeviceValidateError) as cm_inj:
                    _DV.preview_release(dev["state"], release_source=rel2_injected, now=NOW, **dev["sim_kw"])
                self.assertEqual(cm_inj.exception.code, "tuf_error")

                # Valid signed release (plus an unreferenced decoy sidecar summary in the release dir)
                rel2 = _write_signed_release(
                    root / "rel2",
                    kr=dev["kr"],
                    version=2,
                    host_id=HOST_ID,
                    policy_tar_bytes=dev["pol"],
                    goal_doc=g2,
                    blobs=b2,
                )
                (rel2 / "authoring-diff-claim.json").write_text(
                    json.dumps({"baseline_sha256": bogus_baseline, "ceremony_class": "baseline"}),
                    encoding="utf-8",
                )

                # Read-only preview MUST compute exact committed baseline SHA-256 and make zero durable writes
                before_state = _snapshot(dev["state"])
                before_home = _snapshot(dev["home"])
                before_anchor = _snapshot(anchor_dir)
                prev2 = _DV.preview_release(dev["state"], release_source=rel2, now=NOW, **dev["sim_kw"])
                self.assertEqual(_snapshot(dev["state"]), before_state)
                self.assertEqual(_snapshot(dev["home"]), before_home)
                self.assertEqual(_snapshot(anchor_dir), before_anchor)

                expected_g2_sha = _AE.canonical_sha256(g2)
                self.assertEqual(prev2["baseline_sha256"], dev["g1_sha"])
                self.assertNotEqual(prev2["baseline_sha256"], bogus_baseline)
                self.assertEqual(prev2["proposed_sha256"], expected_g2_sha)
                self.assertEqual(prev2["ceremony_class"], "ordinary")
                self.assertTrue(prev2["briefing"]["v11_briefing"]["display_completeness"]["complete"])

                # Propose MUST independently match preview's baseline, proposed hash, ceremony class, and briefing hash
                prop2 = _DV.propose_release(dev["state"], release_source=rel2, now=NOW, **dev["sim_kw"])
                self.assertEqual(prop2["baseline_sha256"], dev["g1_sha"])
                self.assertEqual(prop2["proposed_sha256"], expected_g2_sha)
                self.assertEqual(prop2["ceremony_class"], "ordinary")
                self.assertEqual(prop2["briefing_sha256"], prev2["briefing_sha256"])

                # Accept + apply converges cleanly
                _DV.accept_release(
                    dev["state"],
                    release_source=rel2,
                    record_bytes=_per_change_record(prop2, seq=2, briefing=True),
                    now=NOW,
                    **dev["sim_kw"],
                )
                res2 = _DV.apply_v11_user_state(dev["state"], now=NOW, **dev["sim_kw"])
                self.assertEqual(res2["status"], "applied")
                self.assertEqual(dest2.read_bytes(), b"v2-ordinary\n")
                doc = _DV.doctor_device_state(dev["state"], now=NOW, **dev["sim_kw"])
                self.assertEqual((doc["status"], doc["halt_status"]), ("ok", None))

    def test_device_independently_recomputes_privileged_class_and_refuses_downgraded_approval(self) -> None:
        with tempfile.TemporaryDirectory(prefix="tendcf-e6-priv-", dir=_validated_home_tmp_parent()) as td:
            root = Path(td)
            os.chmod(root, 0o700)
            anchor_dir = root / "anchor"
            anchor_dir.mkdir(mode=0o700)
            with _env():
                dev = self._bootstrap_device(root, anchor_dir=anchor_dir, same_fs=True, conflict_policy="refuse")

                # Case A: Coverage-only retreat (`comprehensive` -> `not-yet-migrated`), keeping file bytes and
                # `conflict_policy="refuse"` unchanged so ONLY the coverage retreat triggers `privileged`.
                g2_retreat, b2_retreat = _build_file_goal(
                    policy_tar=dev["pol"],
                    files={os.fspath(dev["dest"]): b"v1\n"},
                    dotfiles_coverage="not-yet-migrated",
                    conflict_policy="refuse",
                )
                rel2_retreat = _write_signed_release(
                    root / "rel2-retreat",
                    kr=dev["kr"],
                    version=2,
                    host_id=HOST_ID,
                    policy_tar_bytes=dev["pol"],
                    goal_doc=g2_retreat,
                    blobs=b2_retreat,
                )
                prev_r = _DV.preview_release(dev["state"], release_source=rel2_retreat, now=NOW, **dev["sim_kw"])
                self.assertEqual(prev_r["ceremony_class"], "privileged")
                prop_r = _DV.propose_release(dev["state"], release_source=rel2_retreat, now=NOW, **dev["sim_kw"])
                self.assertEqual(prop_r["ceremony_class"], "privileged")

                # Owner approval forged/downgraded to `ordinary` MUST be refused with exact `ceremony_class_mismatch`!
                downgraded_prop = copy.deepcopy(prop_r)
                downgraded_prop["ceremony_class"] = "ordinary"
                before_home = _snapshot(dev["home"])
                before_cur = (dev["state"] / "current" / "goal.json").read_bytes()
                with self.assertRaises(_DV.DeviceValidateError) as cm:
                    _DV.accept_release(
                        dev["state"],
                        release_source=rel2_retreat,
                        record_bytes=_per_change_record(downgraded_prop, seq=2, briefing=True),
                        now=NOW,
                        **dev["sim_kw"],
                    )
                self.assertEqual(cm.exception.code, "ceremony_class_mismatch")
                self.assertEqual(_snapshot(dev["home"]), before_home)
                self.assertEqual((dev["state"] / "current" / "goal.json").read_bytes(), before_cur)

                # Signing with the device-recomputed `privileged` ceremony_class succeeds!
                prop_r2 = _DV.propose_release(dev["state"], release_source=rel2_retreat, now=NOW, **dev["sim_kw"])
                _DV.accept_release(
                    dev["state"],
                    release_source=rel2_retreat,
                    record_bytes=_per_change_record(prop_r2, seq=2, briefing=True),
                    now=NOW,
                    **dev["sim_kw"],
                )
                res_r = _DV.apply_v11_user_state(dev["state"], now=NOW, **dev["sim_kw"])
                self.assertEqual(res_r["status"], "applied")
                self.assertEqual(dev["dest"].read_bytes(), b"v1\n")

                # Case B: Compare an ordinary non-E9 file addition vs an E9 hook addition (BOTH `conflict_policy="refuse"`),
                # proving the E9 path alone elevates the ceremony class to `privileged`.
                ordinary_dest = dev["home"] / "ordinary-control.txt"
                g3_ord, b3_ord = _build_file_goal(
                    policy_tar=dev["pol"],
                    files={
                        os.fspath(dev["dest"]): b"v1\n",
                        os.fspath(ordinary_dest): b"plain\n",
                    },
                    dotfiles_coverage="not-yet-migrated",
                    conflict_policy="refuse",
                )
                rel3_ord = _write_signed_release(
                    root / "rel3-ord",
                    kr=dev["kr"],
                    version=3,
                    host_id=HOST_ID,
                    policy_tar_bytes=dev["pol"],
                    goal_doc=g3_ord,
                    blobs=b3_ord,
                )
                prev_ord = _DV.preview_release(dev["state"], release_source=rel3_ord, now=NOW, **dev["sim_kw"])
                self.assertEqual(prev_ord["ceremony_class"], "ordinary")

                real_home = Path(pwd.getpwuid(os.geteuid()).pw_dir)
                priv_dest = real_home / ".claude" / "hooks" / "tendcf-e6-never-written.sh"
                g3_e9, b3_e9 = _build_file_goal(
                    policy_tar=dev["pol"],
                    files={
                        os.fspath(dev["dest"]): b"v1\n",
                        os.fspath(priv_dest): b"#!/bin/sh\necho hi\n",
                    },
                    dotfiles_coverage="not-yet-migrated",
                    conflict_policy="refuse",
                )
                rel3_e9 = _write_signed_release(
                    root / "rel3-e9",
                    kr=dev["kr"],
                    version=3,
                    host_id=HOST_ID,
                    policy_tar_bytes=dev["pol"],
                    goal_doc=g3_e9,
                    blobs=b3_e9,
                )
                prev_e9 = _DV.preview_release(dev["state"], release_source=rel3_e9, now=NOW, **dev["sim_kw"])
                self.assertEqual(prev_e9["ceremony_class"], "privileged")
                self.assertFalse(priv_dest.exists())

    def test_stale_baseline_approval_refused_preserving_state_and_home(self) -> None:
        with tempfile.TemporaryDirectory(prefix="tendcf-e6-stale-") as td:
            root = Path(td)
            os.chmod(root, 0o700)
            anchor_dir = root / "anchor"
            anchor_dir.mkdir(mode=0o700)
            with _env():
                dev = self._bootstrap_device(root, anchor_dir=anchor_dir, same_fs=True, conflict_policy="refuse")

                # Advance device to Release 2 (new file under `conflict_policy="refuse"`)
                dest2 = dev["home"] / "cfg-stale-2.txt"
                g2, b2 = _build_file_goal(
                    policy_tar=dev["pol"],
                    files={os.fspath(dev["dest"]): b"v1\n", os.fspath(dest2): b"v2\n"},
                    conflict_policy="refuse",
                )
                rel2 = _write_signed_release(
                    root / "rel2", kr=dev["kr"], version=2, host_id=HOST_ID, policy_tar_bytes=dev["pol"], goal_doc=g2, blobs=b2
                )
                prop2 = _DV.propose_release(dev["state"], release_source=rel2, now=NOW, **dev["sim_kw"])
                _DV.accept_release(
                    dev["state"],
                    release_source=rel2,
                    record_bytes=_per_change_record(prop2, seq=2, briefing=True),
                    now=NOW,
                    **dev["sim_kw"],
                )
                self.assertEqual(_DV.apply_v11_user_state(dev["state"], now=NOW, **dev["sim_kw"])["status"], "applied")
                g2_sha = _AE.canonical_sha256(g2)

                # Prepare Release 3, propose on device (real baseline == g2_sha)
                dest3 = dev["home"] / "cfg-stale-3.txt"
                g3, b3 = _build_file_goal(
                    policy_tar=dev["pol"],
                    files={
                        os.fspath(dev["dest"]): b"v1\n",
                        os.fspath(dest2): b"v2\n",
                        os.fspath(dest3): b"v3\n",
                    },
                    conflict_policy="refuse",
                )
                rel3 = _write_signed_release(
                    root / "rel3", kr=dev["kr"], version=3, host_id=HOST_ID, policy_tar_bytes=dev["pol"], goal_doc=g3, blobs=b3
                )
                prop3 = _DV.propose_release(dev["state"], release_source=rel3, now=NOW, **dev["sim_kw"])
                self.assertEqual(prop3["baseline_sha256"], g2_sha)

                # Sign approval with STALE baseline_sha256 (rel1 instead of committed rel2)
                stale_prop = copy.deepcopy(prop3)
                stale_prop["baseline_sha256"] = dev["g1_sha"]
                before_home = _snapshot(dev["home"])
                before_cur = (dev["state"] / "current" / "goal.json").read_bytes()
                before_hwm = (dev["state"] / "hwm.json").read_bytes()

                with self.assertRaises(_DV.DeviceValidateError) as cm:
                    _DV.accept_release(
                        dev["state"],
                        release_source=rel3,
                        record_bytes=_per_change_record(stale_prop, seq=3, briefing=True),
                        now=NOW,
                        **dev["sim_kw"],
                    )
                self.assertEqual(cm.exception.code, "baseline_sha256_mismatch")
                self.assertEqual(_snapshot(dev["home"]), before_home)
                self.assertEqual((dev["state"] / "current" / "goal.json").read_bytes(), before_cur)
                self.assertEqual((dev["state"] / "hwm.json").read_bytes(), before_hwm)
                self.assertEqual(dest2.read_bytes(), b"v2\n")
                self.assertFalse(dest3.exists())

    def test_wrong_proposed_artifact_and_tampered_blob_refused(self) -> None:
        with tempfile.TemporaryDirectory(prefix="tendcf-e6-artifact-") as td:
            root = Path(td)
            os.chmod(root, 0o700)
            anchor_dir = root / "anchor"
            anchor_dir.mkdir(mode=0o700)
            with _env():
                dev = self._bootstrap_device(root, anchor_dir=anchor_dir, same_fs=True, conflict_policy="refuse")

                g2a, b2a = _build_file_goal(policy_tar=dev["pol"], files={os.fspath(dev["dest"]): b"v2-good\n"})
                rel2a = _write_signed_release(
                    root / "rel2a", kr=dev["kr"], version=2, host_id=HOST_ID, policy_tar_bytes=dev["pol"], goal_doc=g2a, blobs=b2a
                )
                g2b, b2b = _build_file_goal(policy_tar=dev["pol"], files={os.fspath(dev["dest"]): b"v2-evil\n"})
                rel2b = _write_signed_release(
                    root / "rel2b", kr=dev["kr"], version=2, host_id=HOST_ID, policy_tar_bytes=dev["pol"], goal_doc=g2b, blobs=b2b
                )

                # 1a. Wrong signed artifact substituted at accept -> refused on device-recomputed briefing_sha256!
                prop2a = _DV.propose_release(dev["state"], release_source=rel2a, now=NOW, **dev["sim_kw"])
                rec2a = _per_change_record(prop2a, seq=2, briefing=True)
                before_home = _snapshot(dev["home"])
                before_cur = (dev["state"] / "current" / "goal.json").read_bytes()
                with self.assertRaises(_DV.DeviceValidateError) as cm:
                    _DV.accept_release(
                        dev["state"], release_source=rel2b, record_bytes=rec2a, now=NOW, **dev["sim_kw"]
                    )
                self.assertEqual(cm.exception.code, "briefing_sha256_mismatch")
                self.assertEqual(_snapshot(dev["home"]), before_home)
                self.assertEqual((dev["state"] / "current" / "goal.json").read_bytes(), before_cur)

                # 1b. Even if briefing_sha256 matches rel2b, a mismatched proposed_sha256 is refused (`proposed_sha256_mismatch`)!
                prop2b = _DV.propose_release(dev["state"], release_source=rel2b, now=NOW, **dev["sim_kw"])
                wrong_proposed_prop = copy.deepcopy(prop2b)
                wrong_proposed_prop["proposed_sha256"] = prop2a["proposed_sha256"]
                with self.assertRaises(_DV.DeviceValidateError) as cm_prop:
                    _DV.accept_release(
                        dev["state"],
                        release_source=rel2b,
                        record_bytes=_per_change_record(wrong_proposed_prop, seq=2, briefing=True),
                        now=NOW,
                        **dev["sim_kw"],
                    )
                self.assertEqual(cm_prop.exception.code, "proposed_sha256_mismatch")
                self.assertEqual(_snapshot(dev["home"]), before_home)
                self.assertEqual((dev["state"] / "current" / "goal.json").read_bytes(), before_cur)

                # 2. Equal-length tampered blob inside signed TUF release -> preview, propose, and accept ALL fail
                # closed on SHA-256 digest verification (`blob_digest_mismatch`, never masked by a length mismatch)!
                blob_files = list((rel2a / "targets" / "blobs").iterdir())
                self.assertEqual(len(blob_files), 1)
                orig_blob = blob_files[0].read_bytes()
                tampered_blob = bytes([orig_blob[0] ^ 0x01]) + orig_blob[1:]
                self.assertEqual(len(tampered_blob), len(orig_blob))
                self.assertNotEqual(tampered_blob, orig_blob)
                blob_files[0].write_bytes(tampered_blob)
                before_state = _snapshot(dev["state"])
                with self.assertRaises(_DV.DeviceValidateError) as cm_prev:
                    _DV.preview_release(dev["state"], release_source=rel2a, now=NOW, **dev["sim_kw"])
                self.assertEqual(cm_prev.exception.code, "blob_digest_mismatch")
                self.assertEqual(_snapshot(dev["state"]), before_state)
                with self.assertRaises(_DV.DeviceValidateError) as cm_prop_b:
                    _DV.propose_release(dev["state"], release_source=rel2a, now=NOW, **dev["sim_kw"])
                self.assertEqual(cm_prop_b.exception.code, "blob_digest_mismatch")
                with self.assertRaises(_DV.DeviceValidateError) as cm_acc_b:
                    _DV.accept_release(
                        dev["state"], release_source=rel2a, record_bytes=rec2a, now=NOW, **dev["sim_kw"]
                    )
                self.assertEqual(cm_acc_b.exception.code, "blob_digest_mismatch")
                self.assertEqual(_snapshot(dev["home"]), before_home)
                self.assertEqual((dev["state"] / "current" / "goal.json").read_bytes(), before_cur)

    def test_missing_baseline_and_missing_briefing_on_noninitial_ordinary_record_refused(self) -> None:
        """Non-initial ordinary per-change approvals omitting baseline_sha256 or briefing_sha256 are each refused."""
        with tempfile.TemporaryDirectory(prefix="tendcf-e6-missing-", dir=_validated_home_tmp_parent()) as td:
            root = Path(td)
            os.chmod(root, 0o700)
            anchor_dir = root / "anchor"
            anchor_dir.mkdir(mode=0o700)
            with _env():
                dev = self._bootstrap_device(root, anchor_dir=anchor_dir, same_fs=True, conflict_policy="refuse")
                dest2 = dev["home"] / "ord-missing-check.txt"
                g2, b2 = _build_file_goal(
                    policy_tar=dev["pol"],
                    files={os.fspath(dev["dest"]): b"v1\n", os.fspath(dest2): b"v2-check\n"},
                    conflict_policy="refuse",
                )
                rel2 = _write_signed_release(
                    root / "rel2",
                    kr=dev["kr"],
                    version=2,
                    host_id=HOST_ID,
                    policy_tar_bytes=dev["pol"],
                    goal_doc=g2,
                    blobs=b2,
                )
                before_home = _snapshot(dev["home"])
                before_cur = (dev["state"] / "current" / "goal.json").read_bytes()
                before_hwm = (dev["state"] / "hwm.json").read_bytes()

                # 1. Omit baseline_sha256 on non-initial ordinary approval -> refused (`missing_baseline_sha256`)
                prop_no_base = _DV.propose_release(dev["state"], release_source=rel2, now=NOW, **dev["sim_kw"])
                self.assertEqual(prop_no_base["ceremony_class"], "ordinary")
                rec_no_base = _H._sign_approval_record(
                    {
                        "schema_version": 11,
                        "record_kind": "per-change",
                        "host": HOST_KEY,
                        "signer": OWNER_KEY,
                        "sig_alg": "ed25519",
                        "nonce": prop_no_base["nonce"],
                        "approval_seq": 2,
                        "proposed_sha256": prop_no_base["proposed_sha256"],
                        "briefing_sha256": prop_no_base["briefing_sha256"],
                        "verdict": "accept",
                        "ceremony_class": "ordinary",
                    },
                    SEED_OWNER,
                )
                with self.assertRaises(_DV.DeviceValidateError) as cm_base:
                    _DV.accept_release(
                        dev["state"],
                        release_source=rel2,
                        record_bytes=rec_no_base,
                        now=NOW,
                        **dev["sim_kw"],
                    )
                self.assertEqual(cm_base.exception.code, "missing_baseline_sha256")
                self.assertEqual(_snapshot(dev["home"]), before_home)
                self.assertEqual((dev["state"] / "current" / "goal.json").read_bytes(), before_cur)
                self.assertEqual((dev["state"] / "hwm.json").read_bytes(), before_hwm)

                # 2. Omit briefing_sha256 on non-initial ordinary approval under N2 pin -> refused (`missing_briefing_sha256`)
                prop_no_brief = _DV.propose_release(dev["state"], release_source=rel2, now=NOW, **dev["sim_kw"])
                self.assertEqual(prop_no_brief["ceremony_class"], "ordinary")
                with self.assertRaises(_DV.DeviceValidateError) as cm_brief:
                    _DV.accept_release(
                        dev["state"],
                        release_source=rel2,
                        record_bytes=_per_change_record(prop_no_brief, seq=2, briefing=False, baseline=False),
                        now=NOW,
                        **dev["sim_kw"],
                    )
                self.assertEqual(cm_brief.exception.code, "missing_briefing_sha256")
                self.assertEqual(_snapshot(dev["home"]), before_home)
                self.assertEqual((dev["state"] / "current" / "goal.json").read_bytes(), before_cur)
                self.assertEqual((dev["state"] / "hwm.json").read_bytes(), before_hwm)

    def test_pipeline_authenticated_previous_release_and_refusal_traces(self) -> None:
        """Job B `load_authenticated_previous_release` + `derive_verify_patch_baseline` match device baseline and fail closed."""
        with tempfile.TemporaryDirectory(prefix="tendcf-e6-pipe-", dir=_validated_home_tmp_parent()) as td:
            root = Path(td)
            os.chmod(root, 0o700)
            anchor_dir = root / "anchor"
            anchor_dir.mkdir(mode=0o700)
            with _env():
                dev = self._bootstrap_device(root, anchor_dir=anchor_dir, same_fs=True, conflict_policy="refuse")
                rel1 = dev["rel1"]
                kr = dev["kr"]

                ts_b = (rel1 / "timestamp.json").read_bytes()
                snap_b = (rel1 / "snapshot.json").read_bytes()
                tgt_b = (rel1 / "targets.json").read_bytes()
                good_hwm = _TUF.HighWaterMarkState(
                    root_version=1,
                    timestamp_version=1,
                    snapshot_version=1,
                    targets_version=1,
                    root_sha256=_TUF.sha256_hex(kr["root_v1"]),
                    timestamp_sha256=_TUF.sha256_hex(ts_b),
                    snapshot_sha256=_TUF.sha256_hex(snap_b),
                    targets_sha256=_TUF.sha256_hex(tgt_b),
                )

                # Valid authenticated prior release agrees byte-for-byte with a subsequent device preview's
                # independently recomputed `baseline_sha256` on that committed state!
                g2, b2 = _build_file_goal(
                    policy_tar=dev["pol"],
                    files={os.fspath(dev["dest"]): b"v1\n", os.fspath(dev["home"] / "next.txt"): b"v2\n"},
                    conflict_policy="refuse",
                )
                rel2 = _write_signed_release(
                    root / "rel2",
                    kr=kr,
                    version=2,
                    host_id=HOST_ID,
                    policy_tar_bytes=dev["pol"],
                    goal_doc=g2,
                    blobs=b2,
                )
                prev2 = _DV.preview_release(dev["state"], release_source=rel2, now=NOW, **dev["sim_kw"])

                auth_base = _RP.load_authenticated_previous_release(
                    rel1,
                    trusted_tuf_root_bytes=kr["root_v1"],
                    previous_release_version=1,
                    previous_hwm=good_hwm,
                    now=NOW,
                )
                identities, tree_id = _RP.derive_verify_patch_baseline(auth_base.verified_release)
                self.assertEqual(tree_id, "2" * 40)
                self.assertEqual(identities[HOST_ID]["host_key"], HOST_KEY)
                self.assertEqual(identities[HOST_ID]["sha256"], prev2["baseline_sha256"])

                # Refusal trace 1: missing durable HWM evidence -> refused
                with self.assertRaises(_RP.ReleasePipelineError) as cm_miss:
                    _RP.load_authenticated_previous_release(
                        rel1,
                        trusted_tuf_root_bytes=kr["root_v1"],
                        previous_release_version=1,
                        previous_hwm=None,
                        now=NOW,
                    )
                self.assertIn("previous-hwm", str(cm_miss.exception))

                # Refusal trace 2: stale / mismatched durable HWM targets digest -> refused with digest diagnostic
                stale_hwm = _TUF.HighWaterMarkState(
                    root_version=1,
                    timestamp_version=1,
                    snapshot_version=1,
                    targets_version=1,
                    root_sha256=_TUF.sha256_hex(kr["root_v1"]),
                    timestamp_sha256=_TUF.sha256_hex(ts_b),
                    snapshot_sha256=_TUF.sha256_hex(snap_b),
                    targets_sha256="f" * 64,
                )
                with self.assertRaises(_RP.ReleasePipelineError) as cm_digest:
                    _RP.load_authenticated_previous_release(
                        rel1,
                        trusted_tuf_root_bytes=kr["root_v1"],
                        previous_release_version=1,
                        previous_hwm=stale_hwm,
                        now=NOW,
                    )
                self.assertRegex(str(cm_digest.exception).lower(), r"targets.*(sha256|digest|hash|match|mismatch)")

                # Refusal trace 3: stale HWM version (claimed previous_release_version=2 vs HWM targets_version=1) -> refused
                stale_ver_hwm = _TUF.HighWaterMarkState(
                    root_version=1,
                    timestamp_version=2,
                    snapshot_version=2,
                    targets_version=2,
                    root_sha256=_TUF.sha256_hex(kr["root_v1"]),
                    timestamp_sha256=_TUF.sha256_hex(ts_b),
                    snapshot_sha256=_TUF.sha256_hex(snap_b),
                    targets_sha256=_TUF.sha256_hex(tgt_b),
                )
                with self.assertRaises(_RP.ReleasePipelineError) as cm_ver:
                    _RP.load_authenticated_previous_release(
                        rel1,
                        trusted_tuf_root_bytes=kr["root_v1"],
                        previous_release_version=1,
                        previous_hwm=stale_ver_hwm,
                        now=NOW,
                    )
                self.assertRegex(str(cm_ver.exception).lower(), r"version|rollback|downgrade|match|mismatch")

                # Refusal trace 4: equal-length tampered prior goal artifact -> refused on SHA-256 hash mismatch!
                goal_path = rel1 / "targets" / f"{HOST_ID}.goal.json"
                orig_goal = goal_path.read_bytes()
                self.assertIn(b'"dotfiles"', orig_goal)
                tampered_goal = orig_goal.replace(b'"dotfiles"', b'"dotfileX"', 1)
                self.assertEqual(len(tampered_goal), len(orig_goal))
                self.assertNotEqual(tampered_goal, orig_goal)
                goal_path.write_bytes(tampered_goal)
                try:
                    with self.assertRaises(_RP.ReleasePipelineError) as cm_goal:
                        _RP.load_authenticated_previous_release(
                            rel1,
                            trusted_tuf_root_bytes=kr["root_v1"],
                            previous_release_version=1,
                            previous_hwm=good_hwm,
                            now=NOW,
                        )
                    self.assertRegex(str(cm_goal.exception).lower(), r"sha-?256|digest|hash")
                finally:
                    goal_path.write_bytes(orig_goal)

    def test_four_pin_distinct_st_dev_e6_recomputation_and_stale_refusal(self) -> None:
        with tempfile.TemporaryDirectory(prefix="tendcf-e6-4pin-") as td:
            root = Path(td)
            os.chmod(root, 0o700)
            other_fs = _independent_tmp_parent(root)
            if other_fs is None:
                self.skipTest("no second writable filesystem available for N1 distinct-st_dev test")
            with tempfile.TemporaryDirectory(prefix="tendcf-e6-4pin-anc-", dir=other_fs) as anc_td:
                anchor_dir = Path(anc_td)
                os.chmod(anchor_dir, 0o700)
                with _env():
                    dev = self._bootstrap_device(root, anchor_dir=anchor_dir, same_fs=False, conflict_policy="refuse")
                    dest2 = dev["home"] / "cfg-4pin-2.txt"
                    g2, b2 = _build_file_goal(
                        policy_tar=dev["pol"],
                        files={os.fspath(dev["dest"]): b"v1\n", os.fspath(dest2): b"v2-4pin\n"},
                        conflict_policy="refuse",
                    )
                    rel2 = _write_signed_release(
                        root / "rel2",
                        kr=dev["kr"],
                        version=2,
                        host_id=HOST_ID,
                        policy_tar_bytes=dev["pol"],
                        goal_doc=g2,
                        blobs=b2,
                    )
                    prop2 = _DV.propose_release(dev["state"], release_source=rel2, now=NOW)
                    self.assertEqual(prop2["baseline_sha256"], dev["g1_sha"])

                    # Stale baseline refused under full 4-pin production config
                    bad_prop = copy.deepcopy(prop2)
                    bad_prop["baseline_sha256"] = "sha256:" + "a" * 64
                    with self.assertRaises(_DV.DeviceValidateError) as cm:
                        _DV.accept_release(
                            dev["state"],
                            release_source=rel2,
                            record_bytes=_per_change_record(bad_prop, seq=2, briefing=True),
                            now=NOW,
                        )
                    self.assertEqual(cm.exception.code, "baseline_sha256_mismatch")

                    # Genuine device-recomputed baseline commits cleanly under all 4 pins
                    prop2_ok = _DV.propose_release(dev["state"], release_source=rel2, now=NOW)
                    _DV.accept_release(
                        dev["state"],
                        release_source=rel2,
                        record_bytes=_per_change_record(prop2_ok, seq=2, briefing=True),
                        now=NOW,
                    )
                    self.assertEqual(_DV.apply_v11_user_state(dev["state"], now=NOW)["status"], "applied")
                    self.assertEqual(dest2.read_bytes(), b"v2-4pin\n")
                    doc = _DV.doctor_device_state(dev["state"], now=NOW)
                    self.assertEqual((doc["status"], doc["halt_status"]), ("ok", None))


if __name__ == "__main__":
    unittest.main()
