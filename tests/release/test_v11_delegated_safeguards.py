"""Hermetic pure-stdlib tests (`python3 -I -S -W error`) for Design A delegated AI decisions & default-on safeguards.

Covers the 2026-12-18 operator rulings (fiefd docs/06 §6 row 19 / PR #31):
  1. Device-pinned validator-enforced default-on plain-English `SafeguardPolicy` (4 categories, zero schema bump).
  2. Fail-closed `safeguard_halt_needs_owner` on `standing-application` with ZERO durable writes; ordinary AI
     `standing-application` auto-applies; direct owner `per-change` approval always overrides safeguard halts.
  3. Owner-signed governance (`safeguard-nonce` + `update-safeguards`) with mandatory `r9_disclosure_sha256`
     for destructive/privilege opt-outs, persistent `doctor` indicator validated against `schema/doctor-report.schema.json`,
     strict refusal of AI `covered-signer` self-opt-out (`owner_key_required`), and permanent non-opt-outable
     `trust_or_policy_boundary` floor (R1/R7).
"""

from __future__ import annotations

import contextlib
import datetime
import importlib.util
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


_U1 = _load("_u1_doctor_gates_mod", REPO / "tests" / "release" / "test_v11_u1_doctor_and_gates.py")
_H = _U1._H
_DV = _U1._DV
_TUF = _U1._TUF
_AE = _U1._AE
_SIGNER = _U1._SIGNER
_V11C = _DV._get_v11_contract()

NOW = _U1.NOW
HOST_ID = _U1.HOST_ID
HOST_KEY = _U1.HOST_KEY
OWNER_KEY = _U1.OWNER_KEY
SEED_OWNER = _U1.SEED_OWNER
DELEGATED_SIGNER = _U1.ADVISOR_KEY
SEED_ADVISOR = _U1.SEED_ADVISOR
CUR_USER = _U1.CUR_USER
CUR_GROUP = _U1.CUR_GROUP
DOMAINS = _U1.DOMAINS
SCHEMA_PATH = _U1.SCHEMA_PATH
VALIDATOR_PY = _U1.VALIDATOR_PY


def _sign_safeguard_update(doc: dict[str, Any], seed: bytes) -> bytes:
    unsigned = {k: v for k, v in doc.items() if k != "signature"}
    payload = _V11C.canonical_safeguard_update_payload(unsigned)
    sig_hex = _SIGNER.sign(seed, payload).hex()
    signed = {**unsigned, "signature": "ed25519-sig:" + sig_hex}
    return _TUF.jcs_bytes(signed)


def _enroll_ai_grant(dev: Any, *, grant_id: str = "ai-pilot-1") -> str:
    """Owner-authenticate a v11 `standing-enrollment` for `DELEGATED_SIGNER` (ordinary standing-approval mode)."""
    not_after = (NOW + datetime.timedelta(days=7)).strftime("%Y-%m-%dT%H:%M:%SZ")
    en = _DV.issue_enrollment_nonce_for_device(
        dev.state,
        grant_id=grant_id,
        mode="standing-approval",
        covered_signers=(DELEGATED_SIGNER,),
        grant_class="ordinary",
        developer_mode=False,
        ceremony_level="privileged",
        not_after=not_after,
        now=NOW,
        **dev._anc_kw(),
    )
    rec = {
        "schema_version": 11,
        "record_kind": "standing-enrollment",
        "host": HOST_KEY,
        "signer": OWNER_KEY,
        "sig_alg": "ed25519",
        "nonce": en["nonce"],
        "grant_id": grant_id,
        "grant_state": "active",
        "generation": 1,
        "mode": "standing-approval",
        "covered_signers": [DELEGATED_SIGNER],
        "class": "ordinary",
        "developer_mode": False,
        "not_after": not_after,
    }
    res = _DV.enroll_standing_grant(
        dev.state,
        record_bytes=_H._sign_approval_record(rec, SEED_OWNER),
        now=NOW,
        **dev._anc_kw(),
    )
    assert res["grant_state"] == "active", res
    return str(en["nonce"])


def _standing_app_record(
    *,
    enrollment_nonce: str,
    baseline_sha: str,
    proposed_sha: str,
    seq: int,
    grant_id: str = "ai-pilot-1",
    ceremony_class: str = "ordinary",
) -> bytes:
    rec = {
        "schema_version": 11,
        "record_kind": "standing-application",
        "host": HOST_KEY,
        "signer": DELEGATED_SIGNER,
        "sig_alg": "ed25519",
        "grant_id": grant_id,
        "generation": 1,
        "application_seq": seq,
        "enrollment_nonce": enrollment_nonce,
        "baseline_sha256": baseline_sha,
        "proposed_sha256": proposed_sha,
        "ceremony_class": ceremony_class,
    }
    return _H._sign_approval_record(rec, SEED_ADVISOR)


def _build_custom_release(
    dev: Any,
    rel_dir: Path,
    version: int,
    *,
    files: dict[str, dict[str, Any]],
    blobs: dict[str, bytes],
    extra_domains: dict[str, Any] | None = None,
) -> tuple[Path, dict[str, Any]]:
    goal = _H._build_v11_goal(policy_tar_bytes=dev.pol, files=files)
    goal["domains"]["device-trust"]["entries"]["advisor-key"][DELEGATED_SIGNER] = {
        "role": "covered-signer",
        "state": "present",
    }
    if extra_domains:
        for dname, dbody in extra_domains.items():
            goal["domains"][dname] = dbody
    _H._write_v11_release_dir(
        rel_dir,
        kr=dev.kr,
        version=version,
        host_id=HOST_ID,
        policy_tar_bytes=dev.pol,
        goal_doc=goal,
        blobs=blobs,
    )
    return rel_dir, goal


class TestSafeguardPolicyUnit(unittest.TestCase):
    def test_defaults_and_doctor_summary(self) -> None:
        pol = _V11C.SafeguardPolicy()
        self.assertFalse(pol.opt_out_active)
        self.assertFalse(pol.r9_disclosure_active)
        roundtrip = _V11C.SafeguardPolicy.from_json_bytes(pol.canonical_bytes())
        self.assertEqual(roundtrip, pol)
        summary = pol.doctor_summary()
        self.assertTrue(summary["enforced"])
        self.assertFalse(summary["opt_out_active"])
        self.assertEqual(summary["disabled_categories"], [])
        self.assertIn("enforced", summary["indicator"].lower())

    def test_trust_or_policy_boundary_is_permanently_non_optoutable(self) -> None:
        with self.assertRaises(_V11C.SafeguardPolicyError):
            _V11C.SafeguardPolicy(disabled_categories=(_V11C.SAFEGUARD_TRUST_OR_POLICY,))

    def test_r9_disclosure_enforcement(self) -> None:
        for cat in (_V11C.SAFEGUARD_DESTRUCTIVE, _V11C.SAFEGUARD_PRIVILEGE_SURFACE):
            with self.assertRaises(_V11C.SafeguardPolicyError):
                _V11C.SafeguardPolicy(disabled_categories=(cat,), r9_disclosure_acknowledged=False)
            pol = _V11C.SafeguardPolicy(disabled_categories=(cat,), r9_disclosure_acknowledged=True)
            self.assertTrue(pol.opt_out_active)
            self.assertTrue(pol.r9_disclosure_active)
            self.assertIn("SAFEGUARD OPT-OUT ACTIVE", pol.doctor_summary()["indicator"])
            self.assertIn("R9", pol.doctor_summary()["indicator"])
        # Non-R9 category (`mass_blast_radius`) must NOT set `r9_disclosure_acknowledged=True`.
        with self.assertRaises(_V11C.SafeguardPolicyError):
            _V11C.SafeguardPolicy(
                disabled_categories=(_V11C.SAFEGUARD_MASS_BLAST_RADIUS,),
                r9_disclosure_acknowledged=True,
            )
        pol_mbr = _V11C.SafeguardPolicy(
            disabled_categories=(_V11C.SAFEGUARD_MASS_BLAST_RADIUS,),
            r9_disclosure_acknowledged=False,
        )
        self.assertTrue(pol_mbr.opt_out_active)
        self.assertFalse(pol_mbr.r9_disclosure_active)

    def test_invalid_thresholds_and_json_rejected(self) -> None:
        for bad in (
            {"disabled_categories": [], "max_changed_entries": True, "max_changed_domains": 2, "r9_disclosure_acknowledged": False},
            {"disabled_categories": [], "max_changed_entries": 0, "max_changed_domains": 2, "r9_disclosure_acknowledged": False},
            {"disabled_categories": ["unknown_cat"], "max_changed_entries": 10, "max_changed_domains": 2, "r9_disclosure_acknowledged": False},
            {"disabled_categories": ["mass_blast_radius", "destructive_delete_or_overwrite"], "max_changed_entries": 10, "max_changed_domains": 2, "r9_disclosure_acknowledged": True},
        ):
            with self.assertRaises(_V11C.SafeguardPolicyError):
                _V11C.SafeguardPolicy.from_doc(bad)
        dup = b'{"disabled_categories":[],"disabled_categories":[],"max_changed_domains":2,"max_changed_entries":10,"r9_disclosure_acknowledged":false}'
        with self.assertRaises(_V11C.SafeguardPolicyError):
            _V11C.SafeguardPolicy.from_json_bytes(dup)

    def test_evaluate_safeguards_all_categories_and_permanent_floor(self) -> None:
        # 1. Ordinary safe single-file edit passes under defaults.
        safe_diff = {
            "hunks": {
                "dotfiles": {
                    "file": {
                        "/Users/alice/.config/demo/app.conf": {
                            "old": {"state": "present", "owner": "alice", "conflict_policy": "refuse"},
                            "new": {"state": "present", "owner": "alice", "conflict_policy": "refuse"},
                        }
                    }
                }
            }
        }
        ev_safe = _V11C.evaluate_safeguards(safe_diff, pw_dir_resolver=lambda u: f"/Users/{u}")
        self.assertTrue(ev_safe.delegated_auto_apply_allowed)
        self.assertEqual(ev_safe.blocking, ())

        # 2. Destructive removal + overwrite + coverage retreat blocked by default, suppressed when opted out.
        dest_diff = {
            "coverage_changes": {"dotfiles": {"old": "comprehensive", "new": "not-yet-migrated"}},
            "hunks": {
                "dotfiles": {
                    "file": {
                        "/Users/alice/.config/demo/a.conf": {
                            "old": {"state": "present", "owner": "alice", "conflict_policy": "refuse"},
                            "new": {"state": "absent"},
                        },
                        "/Users/alice/.config/demo/b.conf": {
                            "new": {"state": "present", "owner": "alice", "conflict_policy": "overwrite"},
                        },
                    }
                }
            },
        }
        ev_dest = _V11C.evaluate_safeguards(dest_diff, pw_dir_resolver=lambda u: f"/Users/{u}")
        self.assertFalse(ev_dest.delegated_auto_apply_allowed)
        self.assertEqual(
            {t.code for t in ev_dest.blocking},
            {"coverage_retreat", "entry_removal", "conflict_overwrite"},
        )
        opt_dest = _V11C.SafeguardPolicy(
            disabled_categories=(_V11C.SAFEGUARD_DESTRUCTIVE,),
            r9_disclosure_acknowledged=True,
        )
        ev_dest_sup = _V11C.evaluate_safeguards(dest_diff, policy=opt_dest, pw_dir_resolver=lambda u: f"/Users/{u}")
        self.assertTrue(ev_dest_sup.delegated_auto_apply_allowed)
        self.assertEqual(len(ev_dest_sup.suppressed), 3)

        # 3. Privileged surface (`~/.zshrc`, LaunchAgent) blocked by default, suppressed only with R9 opt-out.
        priv_diff = {
            "hunks": {
                "dotfiles": {
                    "file": {
                        "/Users/alice/.zshrc": {
                            "new": {"state": "present", "owner": "alice", "conflict_policy": "refuse"},
                        }
                    }
                }
            }
        }
        ev_priv = _V11C.evaluate_safeguards(priv_diff, pw_dir_resolver=lambda u: f"/Users/{u}")
        self.assertFalse(ev_priv.delegated_auto_apply_allowed)
        self.assertEqual(ev_priv.blocking[0].category, _V11C.SAFEGUARD_PRIVILEGE_SURFACE)

        # 4. Permanent floor: trust/policy boundary + validator state paths ALWAYS block even if ALL 3 opt-outs active
        #    AND even alongside >64 destructive hunks!
        all_optouts = _V11C.SafeguardPolicy(
            disabled_categories=tuple(sorted(_V11C.SAFEGUARD_OPTOUTABLE_CATEGORIES)),
            r9_disclosure_acknowledged=True,
        )
        floor_diff = {
            "version_bump": {"old": 11, "new": 12},
            "hunks": {
                "aaa-bulk": {
                    "file": {
                        f"/Users/alice/.config/demo/f{i}.conf": {"old": {"state": "present", "owner": "alice"}}
                        for i in range(70)
                    }
                },
                "device-trust": {
                    "advisor-key": {DELEGATED_SIGNER: {"new": {"role": "owner", "state": "present"}}},
                },
                "dotfiles": {
                    "file": {
                        "/var/lib/tendcf/device-config.json": {
                            "new": {"state": "present", "owner": "alice", "conflict_policy": "refuse"},
                        }
                    }
                },
            },
        }
        ev_floor = _V11C.evaluate_safeguards(
            floor_diff,
            policy=all_optouts,
            pw_dir_resolver=lambda u: f"/Users/{u}",
            extra_state_dirs=("/var/lib/tendcf",),
        )
        self.assertFalse(ev_floor.delegated_auto_apply_allowed)
        self.assertEqual(
            {t.code for t in ev_floor.blocking},
            {"schema_version_bump", "device_trust_change", "validator_state_path"},
        )
        self.assertTrue(all(t.category == _V11C.SAFEGUARD_TRUST_OR_POLICY for t in ev_floor.blocking))

        # N1 regression: even with ALL safeguards enabled and 70 earlier destructive hunks exceeding the
        # 64-trigger cap, `validator_state_path` (permanent floor) MUST remain in `blocking` and never be dropped!
        ev_floor_cap = _V11C.evaluate_safeguards(
            floor_diff,
            policy=_V11C.SafeguardPolicy(),
            pw_dir_resolver=lambda u: f"/Users/{u}",
            extra_state_dirs=("/var/lib/tendcf",),
        )
        self.assertFalse(ev_floor_cap.delegated_auto_apply_allowed)
        self.assertIn("validator_state_path", {t.code for t in ev_floor_cap.blocking})
        self.assertEqual(ev_floor_cap.blocking[0].category, _V11C.SAFEGUARD_TRUST_OR_POLICY)

    def test_r2_custom_limits_indicator_validator_state_lw_tree_and_truncation(self) -> None:
        # 1. Astra R1 #1 + CodeRabbit :2353 — custom limits with no disabled categories MUST NOT claim "All default safeguards enforced".
        custom_pol = _V11C.SafeguardPolicy(max_changed_entries=64, max_changed_domains=2)
        custom_sum = custom_pol.doctor_summary()
        self.assertNotEqual(custom_sum["indicator"], "All default safeguards enforced")
        self.assertIn("configured limits apply", custom_sum["indicator"])
        self.assertIn("max_changed_entries=64", custom_sum["indicator"])

        # 2. CodeRabbit :2641 — link-writer intersecting validator state and artifact-tree backing a validator-state
        # symlink MUST classify under permanent floor `trust_or_policy_boundary`, even when privilege safeguard is disabled!
        all_optouts = _V11C.SafeguardPolicy(
            disabled_categories=(
                _V11C.SAFEGUARD_DESTRUCTIVE,
                _V11C.SAFEGUARD_MASS_BLAST_RADIUS,
                _V11C.SAFEGUARD_PRIVILEGE_SURFACE,
            ),
            r9_disclosure_acknowledged=True,
        )
        base_goal = {
            "domains": {
                "dotfiles": {
                    "entries": {
                        "symlink": {
                            "/Users/alice/.local/state/tendcf/link": {
                                "state": "present",
                                "owner": "alice",
                                "target": {"tree": "skills-tree", "subpath": "a"},
                            }
                        }
                    }
                }
            }
        }
        lw_tree_diff = {
            "hunks": {
                "dotfiles": {
                    "link-writer": {
                        "/Users/alice/.local/state/tendcf/*": {
                            "new": {"state": "present", "owner": "alice"},
                        }
                    },
                    "artifact-tree": {
                        "skills-tree": {
                            "old": {"state": "present"},
                            "new": {"state": "present"},
                        }
                    },
                }
            }
        }
        ev_vs = _V11C.evaluate_safeguards(
            lw_tree_diff,
            policy=all_optouts,
            baseline_goal=base_goal,
            proposed_goal=base_goal,
            pw_dir_resolver=lambda u: f"/Users/{u}",
        )
        self.assertFalse(ev_vs.delegated_auto_apply_allowed)
        self.assertEqual(
            {t.code for t in ev_vs.blocking},
            {"validator_state_link_writer", "validator_state_artifact_tree"},
        )
        self.assertTrue(all(t.category == _V11C.SAFEGUARD_TRUST_OR_POLICY for t in ev_vs.blocking))

        # 3. CodeRabbit :2692 — 65 ordinary removals + 1 entry_count_exceeded = 66 total blocking triggers;
        # retained list caps at 64, total_blocking_count == 66, blocking_truncated is True, and halt summary reports (+61 more; detail list truncated).
        many_hunks = {
            f"/Users/alice/.config/demo/f{i:03d}.conf": {
                "old": {"state": "present", "owner": "alice", "conflict_policy": "refuse"},
                "new": {"state": "absent"},
            }
            for i in range(65)
        }
        ev_many = _V11C.evaluate_safeguards(
            {"hunks": {"dotfiles": {"file": many_hunks}}},
            policy=_V11C.SafeguardPolicy(),
            pw_dir_resolver=lambda u: f"/Users/{u}",
        )
        self.assertFalse(ev_many.delegated_auto_apply_allowed)
        self.assertEqual(len(ev_many.blocking), _V11C.SAFEGUARD_MAX_TRIGGERS)
        self.assertEqual(ev_many.total_blocking_count, 66)
        self.assertTrue(ev_many.blocking_truncated)
        summary_msg = _DV._format_safeguard_halt_summary(ev_many)
        self.assertIn("(+61 more; detail list truncated)", summary_msg)


class TestDelegatedSafeguardsEndToEnd(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="tendcf-delegated-sg-")
        self.root = Path(self._tmp.name)
        self.schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _make_dev(self, *, policy: Any | None = None, apply: bool = True, virtual_home_dest: bool = False) -> Any:
        eff_pol = policy if policy is not None else _V11C.SafeguardPolicy()
        anchor = self.root / ("vanchor" if virtual_home_dest else "anchor") / "witness.json"
        anchor.parent.mkdir(mode=0o700, exist_ok=True)
        if not virtual_home_dest:
            return _U1._Device(
                self.root,
                anchor=anchor,
                flags={"safeguard_policy": eff_pol, "require_briefing_sha256": True},
                same_fs=True,
                apply=apply,
            )
        # Hermetic ordinary home path (`/home/alice/app.conf`) that passes `_is_safe_user_home_dir` cleanly on
        # any runner (Linux, macOS, UID 0 CI) without touching the host's real `$HOME` or mocking `v11_contract`!
        kr = _H._make_tuf_keyring()
        pol = _H._build_tar({"promises.cf": (0o644, b"# policy v1\n")}, prefix="policy/")
        state = self.root / "vstate"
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
            safeguard_policy=eff_pol,
            require_briefing_sha256=True,
        )

        class _VDev:
            pass

        vdev = _VDev()
        vdev.root = self.root
        vdev.kr = kr
        vdev.pol = pol
        vdev.state = state
        vdev.anchor = anchor
        vdev.dest = Path("/home/alice/app.conf")
        vdev._anc_kw = lambda: {"allow_same_fs_anchor": True}

        def _rel(rel_dir: Path, ver: int, files: dict[str, dict[str, Any]], blobs: dict[str, bytes]) -> Path:
            goal = _H._build_v11_goal(policy_tar_bytes=pol, files=files)
            goal["domains"]["device-trust"]["entries"]["advisor-key"][DELEGATED_SIGNER] = {
                "role": "covered-signer",
                "state": "present",
            }
            _H._write_v11_release_dir(
                rel_dir,
                kr=kr,
                version=ver,
                host_id=HOST_ID,
                policy_tar_bytes=pol,
                goal_doc=goal,
                blobs=blobs,
            )
            return rel_dir

        vdev.build_rel = _rel
        c1 = b"line1\nline2\n"
        rel1 = _rel(
            self.root / "vrel1",
            1,
            {
                "/home/alice/app.conf": {
                    "state": "present",
                    "bundle": "dotfiles",
                    "owner": "alice",
                    "group": "alice",
                    "mode": "0644",
                    "conflict_policy": "refuse",
                    "content": {"blob": {"sha256": _H._sha256_pref(c1), "size_bytes": len(c1)}},
                }
            },
            {_H._sha256_pref(c1): c1},
        )
        prop1 = _DV.propose_release(state, release_source=rel1, confirmed_domains=DOMAINS, now=NOW, allow_same_fs_anchor=True)
        _DV.accept_release(
            state,
            release_source=rel1,
            record_bytes=_U1._per_change_record(prop1, seq=1, briefing=True, baseline=True),
            confirmed_domains=DOMAINS,
            now=NOW,
            allow_same_fs_anchor=True,
        )
        return vdev

    def test_ordinary_ai_applies_destructive_halts_zero_writes_and_owner_overrides(self) -> None:
        with _U1._env(), mock.patch.object(
            _DV,
            "_default_pw_dir_resolver",
            side_effect=lambda u: f"/home/{u}" if u == "alice" else None,
        ):
            dev = self._make_dev(virtual_home_dest=True)
            en_nonce = _enroll_ai_grant(dev)

            # 1. Ordinary AI standing-application SUCCEEDS automatically.
            c2 = b"line1\nline2\nai-ordinary-edit\n"
            rel2 = dev.build_rel(
                self.root / "vrel2",
                2,
                {
                    "/home/alice/app.conf": {
                        "state": "present",
                        "bundle": "dotfiles",
                        "owner": "alice",
                        "group": "alice",
                        "mode": "0644",
                        "conflict_policy": "refuse",
                        "content": {"blob": {"sha256": _H._sha256_pref(c2), "size_bytes": len(c2)}},
                    }
                },
                {_H._sha256_pref(c2): c2},
            )
            prev2 = _DV.preview_release(dev.state, release_source=rel2, now=NOW, **dev._anc_kw())
            self.assertTrue(prev2["safeguard_evaluation"]["delegated_auto_apply_allowed"])
            app2 = _standing_app_record(
                enrollment_nonce=en_nonce,
                baseline_sha=prev2["baseline_sha256"],
                proposed_sha=prev2["proposed_sha256"],
                seq=1,
            )
            acc2 = _DV.accept_release(
                dev.state,
                release_source=rel2,
                record_bytes=app2,
                now=NOW,
                **dev._anc_kw(),
            )
            self.assertEqual(acc2["status"], "applied")
            self.assertTrue(acc2["safeguard_evaluation"]["delegated_auto_apply_allowed"])

            # 2. Destructive AI standing-application (removing the managed file) HALTS with ZERO durable writes!
            rel3_dir = dev.build_rel(
                self.root / "vrel3-delete",
                3,
                {"/home/alice/app.conf": {"state": "absent"}},
                {},
            )
            prev3 = _DV.preview_release(dev.state, release_source=rel3_dir, now=NOW, **dev._anc_kw())
            self.assertFalse(prev3["safeguard_evaluation"]["delegated_auto_apply_allowed"])
            self.assertEqual(prev3["safeguard_evaluation"]["blocking"][0]["code"], "entry_removal")

            snap_before = _U1._snapshot(dev.state)
            app3 = _standing_app_record(
                enrollment_nonce=en_nonce,
                baseline_sha=prev3["baseline_sha256"],
                proposed_sha=prev3["proposed_sha256"],
                seq=2,
            )
            with self.assertRaises(_DV.DeviceValidateError) as ctx:
                _DV.accept_release(
                    dev.state,
                    release_source=rel3_dir,
                    record_bytes=app3,
                    now=NOW,
                    **dev._anc_kw(),
                )
            self.assertEqual(ctx.exception.code, "safeguard_halt_needs_owner")
            self.assertIn("Deletes or removes", str(ctx.exception))
            self.assertFalse(ctx.exception.details["safeguard_evaluation"]["delegated_auto_apply_allowed"])
            # Zero durable writes on halt (ignore only the ephemeral lock file created/checked by state lock).
            snap_after = _U1._snapshot(dev.state)
            snap_before.pop("lock", None)
            snap_after.pop("lock", None)
            self.assertEqual(snap_after, snap_before)

            # 2a. A forged-signature standing-application fails with `invalid_signature`, NOT `safeguard_halt_needs_owner`.
            forged_doc = json.loads(app3.decode("utf-8"))
            forged_doc["signature"] = "ed25519-sig:" + ("0" * 128)
            with self.assertRaises(_DV.DeviceValidateError) as ctx_forged:
                _DV.accept_release(
                    dev.state,
                    release_source=rel3_dir,
                    record_bytes=_TUF.jcs_bytes(forged_doc),
                    now=NOW,
                    **dev._anc_kw(),
                )
            self.assertEqual(ctx_forged.exception.code, "invalid_signature")

            # 3. Direct owner `per-change` approval overrides the safeguard halt cleanly!
            prop3 = _DV.propose_release(dev.state, release_source=rel3_dir, now=NOW, **dev._anc_kw())
            acc3 = _DV.accept_release(
                dev.state,
                release_source=rel3_dir,
                record_bytes=_U1._per_change_record(prop3, seq=2, briefing=True),
                now=NOW,
                **dev._anc_kw(),
            )
            self.assertEqual(acc3["status"], "applied")

    def test_mass_blast_radius_halts_ai_with_zero_writes(self) -> None:
        with _U1._env(), mock.patch.object(
            _DV,
            "_default_pw_dir_resolver",
            side_effect=lambda u: f"/home/{u}" if u == "alice" else None,
        ):
            pol = _V11C.SafeguardPolicy(max_changed_entries=1, max_changed_domains=2)
            dev = self._make_dev(policy=pol, virtual_home_dest=True)
            en_nonce = _enroll_ai_grant(dev)

            c1 = b"first\n"
            c2 = b"second\n"
            rel2_dir = dev.build_rel(
                self.root / "vrel2-bulk",
                2,
                {
                    "/home/alice/app.conf": {
                        "state": "present",
                        "bundle": "dotfiles",
                        "owner": "alice",
                        "group": "alice",
                        "mode": "0644",
                        "conflict_policy": "refuse",
                        "content": {"blob": {"sha256": _H._sha256_pref(c1), "size_bytes": len(c1)}},
                    },
                    "/home/alice/second.conf": {
                        "state": "present",
                        "bundle": "dotfiles",
                        "owner": "alice",
                        "group": "alice",
                        "mode": "0644",
                        "conflict_policy": "refuse",
                        "content": {"blob": {"sha256": _H._sha256_pref(c2), "size_bytes": len(c2)}},
                    },
                },
                {_H._sha256_pref(c1): c1, _H._sha256_pref(c2): c2},
            )
            prev2 = _DV.preview_release(dev.state, release_source=rel2_dir, now=NOW, **dev._anc_kw())
            self.assertFalse(prev2["safeguard_evaluation"]["delegated_auto_apply_allowed"])
            self.assertEqual(prev2["safeguard_evaluation"]["blocking"][0]["code"], "entry_count_exceeded")

            app2 = _standing_app_record(
                enrollment_nonce=en_nonce,
                baseline_sha=prev2["baseline_sha256"],
                proposed_sha=prev2["proposed_sha256"],
                seq=1,
            )
            with self.assertRaises(_DV.DeviceValidateError) as ctx:
                _DV.accept_release(dev.state, release_source=rel2_dir, record_bytes=app2, now=NOW, **dev._anc_kw())
            self.assertEqual(ctx.exception.code, "safeguard_halt_needs_owner")
            self.assertIn("limit: 1", str(ctx.exception))

    def test_hold_window_completion_reevaluates_tightened_safeguard_policy(self) -> None:
        with _U1._env(), mock.patch.object(
            _DV,
            "_default_pw_dir_resolver",
            side_effect=lambda u: f"/home/{u}" if u == "alice" else None,
        ):
            # Start with loose max_changed_entries=10 and a hold-window standing grant.
            dev = self._make_dev(policy=_V11C.SafeguardPolicy(max_changed_entries=10), virtual_home_dest=True)
            not_after = (NOW + datetime.timedelta(days=7)).strftime("%Y-%m-%dT%H:%M:%SZ")
            en = _DV.issue_enrollment_nonce_for_device(
                dev.state,
                grant_id="ai-hold-1",
                mode="hold-window",
                covered_signers=(DELEGATED_SIGNER,),
                grant_class="ordinary",
                developer_mode=False,
                ceremony_level="privileged",
                hold_seconds=30,
                not_after=not_after,
                now=NOW,
                **dev._anc_kw(),
            )
            en_rec = {
                "schema_version": 11,
                "record_kind": "standing-enrollment",
                "host": HOST_KEY,
                "signer": OWNER_KEY,
                "sig_alg": "ed25519",
                "nonce": en["nonce"],
                "grant_id": "ai-hold-1",
                "grant_state": "active",
                "generation": 1,
                "mode": "hold-window",
                "hold_seconds": 30,
                "covered_signers": [DELEGATED_SIGNER],
                "class": "ordinary",
                "developer_mode": False,
                "not_after": not_after,
            }
            _DV.enroll_standing_grant(
                dev.state,
                record_bytes=_H._sign_approval_record(en_rec, SEED_OWNER),
                now=NOW,
                **dev._anc_kw(),
            )

            # Queue a 2-entry hold-window change (allowed under max_changed_entries=10).
            c1, c2 = b"first\n", b"second\n"
            rel2_dir = dev.build_rel(
                self.root / "vrel2-hold",
                2,
                {
                    "/home/alice/app.conf": {
                        "state": "present",
                        "bundle": "dotfiles",
                        "owner": "alice",
                        "group": "alice",
                        "mode": "0644",
                        "conflict_policy": "refuse",
                        "content": {"blob": {"sha256": _H._sha256_pref(c1), "size_bytes": len(c1)}},
                    },
                    "/home/alice/second.conf": {
                        "state": "present",
                        "bundle": "dotfiles",
                        "owner": "alice",
                        "group": "alice",
                        "mode": "0644",
                        "conflict_policy": "refuse",
                        "content": {"blob": {"sha256": _H._sha256_pref(c2), "size_bytes": len(c2)}},
                    },
                },
                {_H._sha256_pref(c1): c1, _H._sha256_pref(c2): c2},
            )
            prev2 = _DV.preview_release(dev.state, release_source=rel2_dir, now=NOW, **dev._anc_kw())
            app2 = _standing_app_record(
                enrollment_nonce=en["nonce"],
                baseline_sha=prev2["baseline_sha256"],
                proposed_sha=prev2["proposed_sha256"],
                seq=1,
                grant_id="ai-hold-1",
            )
            held = _DV.accept_release(
                dev.state,
                release_source=rel2_dir,
                record_bytes=app2,
                display_confirmed=True,
                briefing_sha256=prev2["briefing_sha256"],
                now=NOW,
                now_mono=100.0,
                boot_epoch="boot-1",
                **dev._anc_kw(),
            )
            self.assertEqual(held["status"], "held")

            # Owner tightens SafeguardPolicy to max_changed_entries=1 BEFORE hold matures!
            sn = _DV.issue_safeguard_update_nonce(dev.state, now=NOW, **dev._anc_kw())
            tighten_rec = _sign_safeguard_update(
                {
                    "kind": _V11C.SAFEGUARD_UPDATE_KIND,
                    "host_id": HOST_ID,
                    "host": HOST_KEY,
                    "nonce": sn["nonce"],
                    "signer": OWNER_KEY,
                    "sig_alg": "ed25519",
                    "issued_at": NOW.strftime("%Y-%m-%dT%H:%M:%SZ"),
                    "safeguard_policy": {
                        "disabled_categories": [],
                        "max_changed_entries": 1,
                        "max_changed_domains": 2,
                        "r9_disclosure_acknowledged": False,
                    },
                },
                SEED_OWNER,
            )
            _DV.apply_safeguard_policy_update(dev.state, record_bytes=tighten_rec, now=NOW, **dev._anc_kw())

            # Hold completion MUST re-evaluate the tightened policy and halt with ZERO durable writes!
            snap_before = _U1._snapshot(dev.state)
            with self.assertRaises(_DV.DeviceValidateError) as ctx_hold:
                _DV.complete_hold_for_device(
                    dev.state,
                    release_source=rel2_dir,
                    hold_id=held["hold_id"],
                    now=NOW + datetime.timedelta(seconds=60),
                    now_mono=160.0,
                    boot_epoch="boot-1",
                    **dev._anc_kw(),
                )
            self.assertEqual(ctx_hold.exception.code, "safeguard_halt_needs_owner")
            self.assertEqual(ctx_hold.exception.details["safeguard_evaluation"]["blocking"][0]["code"], "entry_count_exceeded")
            snap_after = _U1._snapshot(dev.state)
            snap_before.pop("lock", None)
            snap_after.pop("lock", None)
            self.assertEqual(snap_after, snap_before)

    def test_f1_stale_prelock_config_cannot_write_quarantine_on_halt_accept_or_hold_complete(self) -> None:
        with _U1._env(), mock.patch.object(
            _DV,
            "_default_pw_dir_resolver",
            side_effect=lambda u: f"/home/{u}" if u == "alice" else None,
        ):
            # Device has SafeguardPolicy(max_changed_entries=1) on disk; simulate a stale pre-lock config
            # claiming `disallow_standing_grants=True, safeguard_policy=None` during `_staged_release_dir`!
            dev = self._make_dev(policy=_V11C.SafeguardPolicy(max_changed_entries=1), virtual_home_dest=True)
            en_nonce = _enroll_ai_grant(dev)

            c1, c2 = b"blob-alpha\n", b"blob-beta\n"
            rel2_dir = dev.build_rel(
                self.root / "vrel2-f1",
                2,
                {
                    "/home/alice/app.conf": {
                        "state": "present",
                        "bundle": "dotfiles",
                        "owner": "alice",
                        "group": "alice",
                        "mode": "0644",
                        "conflict_policy": "refuse",
                        "content": {"blob": {"sha256": _H._sha256_pref(c1), "size_bytes": len(c1)}},
                    },
                    "/home/alice/second.conf": {
                        "state": "present",
                        "bundle": "dotfiles",
                        "owner": "alice",
                        "group": "alice",
                        "mode": "0644",
                        "conflict_policy": "refuse",
                        "content": {"blob": {"sha256": _H._sha256_pref(c2), "size_bytes": len(c2)}},
                    },
                },
                {_H._sha256_pref(c1): c1, _H._sha256_pref(c2): c2},
            )
            prev2 = _DV.preview_release(dev.state, release_source=rel2_dir, now=NOW, **dev._anc_kw())
            app2 = _standing_app_record(
                enrollment_nonce=en_nonce,
                baseline_sha=prev2["baseline_sha256"],
                proposed_sha=prev2["proposed_sha256"],
                seq=1,
            )

            import contextlib as _cl
            import dataclasses as _dc

            real_staged = _DV._staged_release_dir
            stale_hits = [0]

            @_cl.contextmanager
            def _stale_staged(*a: Any, **kw: Any) -> Any:
                with real_staged(*a, **kw) as (cfg_pre, rdir, excl):
                    stale_hits[0] += 1
                    yield _dc.replace(cfg_pre, safeguard_policy=None, disallow_standing_grants=True), rdir, excl

            snap_before = _U1._snapshot(dev.state)
            with mock.patch.object(_DV, "_staged_release_dir", side_effect=_stale_staged):
                with self.assertRaises(_DV.DeviceValidateError) as ctx:
                    _DV.accept_release(
                        dev.state,
                        release_source=rel2_dir,
                        record_bytes=app2,
                        now=NOW,
                        **dev._anc_kw(),
                    )
            self.assertEqual(stale_hits[0], 1)
            self.assertEqual(ctx.exception.code, "safeguard_halt_needs_owner")
            snap_after = _U1._snapshot(dev.state)
            snap_before.pop("lock", None)
            snap_after.pop("lock", None)
            self.assertEqual(snap_after, snap_before)

            # Mirror the exact stale pre-lock config race on `complete_hold_for_device`:
            not_after = (NOW + datetime.timedelta(days=7)).strftime("%Y-%m-%dT%H:%M:%SZ")
            en_h = _DV.issue_enrollment_nonce_for_device(
                dev.state,
                grant_id="ai-f1-hold",
                mode="hold-window",
                covered_signers=(DELEGATED_SIGNER,),
                grant_class="ordinary",
                developer_mode=False,
                ceremony_level="privileged",
                hold_seconds=30,
                not_after=not_after,
                now=NOW,
                **dev._anc_kw(),
            )
            _DV.enroll_standing_grant(
                dev.state,
                record_bytes=_H._sign_approval_record(
                    {
                        "schema_version": 11,
                        "record_kind": "standing-enrollment",
                        "host": HOST_KEY,
                        "signer": OWNER_KEY,
                        "sig_alg": "ed25519",
                        "nonce": en_h["nonce"],
                        "grant_id": "ai-f1-hold",
                        "grant_state": "active",
                        "generation": 1,
                        "mode": "hold-window",
                        "hold_seconds": 30,
                        "covered_signers": [DELEGATED_SIGNER],
                        "class": "ordinary",
                        "developer_mode": False,
                        "not_after": not_after,
                    },
                    SEED_OWNER,
                ),
                now=NOW,
                **dev._anc_kw(),
            )
            # Temporarily loosen policy to queue the hold, then tighten back to max_changed_entries=1!
            sn_loosen = _DV.issue_safeguard_update_nonce(dev.state, now=NOW, **dev._anc_kw())
            _DV.apply_safeguard_policy_update(
                dev.state,
                record_bytes=_sign_safeguard_update(
                    {
                        "kind": _V11C.SAFEGUARD_UPDATE_KIND,
                        "host_id": HOST_ID,
                        "host": HOST_KEY,
                        "nonce": sn_loosen["nonce"],
                        "signer": OWNER_KEY,
                        "sig_alg": "ed25519",
                        "issued_at": NOW.strftime("%Y-%m-%dT%H:%M:%SZ"),
                        "safeguard_policy": _V11C.SafeguardPolicy(max_changed_entries=10).to_dict(),
                    },
                    SEED_OWNER,
                ),
                now=NOW,
                **dev._anc_kw(),
            )
            c3, c4 = b"hold-f1-a\n", b"hold-f1-b\n"
            rel3_dir = dev.build_rel(
                self.root / "vrel3-f1-hold",
                3,
                {
                    "/home/alice/app.conf": {
                        "state": "present",
                        "bundle": "dotfiles",
                        "owner": "alice",
                        "group": "alice",
                        "mode": "0644",
                        "conflict_policy": "refuse",
                        "content": {"blob": {"sha256": _H._sha256_pref(c3), "size_bytes": len(c3)}},
                    },
                    "/home/alice/third.conf": {
                        "state": "present",
                        "bundle": "dotfiles",
                        "owner": "alice",
                        "group": "alice",
                        "mode": "0644",
                        "conflict_policy": "refuse",
                        "content": {"blob": {"sha256": _H._sha256_pref(c4), "size_bytes": len(c4)}},
                    },
                },
                {_H._sha256_pref(c3): c3, _H._sha256_pref(c4): c4},
            )
            prev3 = _DV.preview_release(dev.state, release_source=rel3_dir, now=NOW, **dev._anc_kw())
            held3 = _DV.accept_release(
                dev.state,
                release_source=rel3_dir,
                record_bytes=_standing_app_record(
                    enrollment_nonce=en_h["nonce"],
                    baseline_sha=prev3["baseline_sha256"],
                    proposed_sha=prev3["proposed_sha256"],
                    seq=1,
                    grant_id="ai-f1-hold",
                ),
                display_confirmed=True,
                briefing_sha256=prev3["briefing_sha256"],
                now=NOW,
                now_mono=200.0,
                boot_epoch="boot-1",
                **dev._anc_kw(),
            )
            # Remove quarantine copy so any write during `complete_hold_for_device` is unmistakably detected.
            q_dir = dev.state / "quarantine"
            if q_dir.exists():
                import shutil as _shutil

                _shutil.rmtree(q_dir)
            sn_tight = _DV.issue_safeguard_update_nonce(dev.state, now=NOW, **dev._anc_kw())
            _DV.apply_safeguard_policy_update(
                dev.state,
                record_bytes=_sign_safeguard_update(
                    {
                        "kind": _V11C.SAFEGUARD_UPDATE_KIND,
                        "host_id": HOST_ID,
                        "host": HOST_KEY,
                        "nonce": sn_tight["nonce"],
                        "signer": OWNER_KEY,
                        "sig_alg": "ed25519",
                        "issued_at": NOW.strftime("%Y-%m-%dT%H:%M:%SZ"),
                        "safeguard_policy": _V11C.SafeguardPolicy(max_changed_entries=1).to_dict(),
                    },
                    SEED_OWNER,
                ),
                now=NOW,
                **dev._anc_kw(),
            )
            stale_hits[0] = 0
            snap_h_before = _U1._snapshot(dev.state)
            with mock.patch.object(_DV, "_staged_release_dir", side_effect=_stale_staged):
                with self.assertRaises(_DV.DeviceValidateError) as ctx_h:
                    _DV.complete_hold_for_device(
                        dev.state,
                        release_source=rel3_dir,
                        hold_id=held3["hold_id"],
                        now=NOW + datetime.timedelta(seconds=60),
                        now_mono=260.0,
                        boot_epoch="boot-1",
                        **dev._anc_kw(),
                    )
            self.assertEqual(stale_hits[0], 1)
            self.assertEqual(ctx_h.exception.code, "safeguard_halt_needs_owner")
            snap_h_after = _U1._snapshot(dev.state)
            snap_h_before.pop("lock", None)
            snap_h_after.pop("lock", None)
            self.assertEqual(snap_h_after, snap_h_before)

    def test_f2_unauthorized_signer_fails_signer_not_covered_and_logs_rejection_on_halting_release(self) -> None:
        with _U1._env(), mock.patch.object(
            _DV,
            "_default_pw_dir_resolver",
            side_effect=lambda u: f"/home/{u}" if u == "alice" else None,
        ):
            dev = self._make_dev(policy=_V11C.SafeguardPolicy(), virtual_home_dest=True)
            en_nonce = _enroll_ai_grant(dev)

            # Destructive release (would halt for an authorized AI signer).
            rel2_dir = dev.build_rel(
                self.root / "vrel2-f2-del",
                2,
                {"/home/alice/app.conf": {"state": "absent"}},
                {},
            )
            prev2 = _DV.preview_release(dev.state, release_source=rel2_dir, now=NOW, **dev._anc_kw())

            # Validly self-signed by a ROGUE non-covered key (not in grant's covered_signers!).
            rogue_seed = bytes([0x77] * 32)
            rogue_key = "ed25519:" + _SIGNER.public_key_from_seed(rogue_seed).hex()
            rogue_rec = _H._sign_approval_record(
                {
                    "schema_version": 11,
                    "record_kind": "standing-application",
                    "host": HOST_KEY,
                    "signer": rogue_key,
                    "sig_alg": "ed25519",
                    "grant_id": "ai-pilot-1",
                    "generation": 1,
                    "application_seq": 1,
                    "enrollment_nonce": en_nonce,
                    "baseline_sha256": prev2["baseline_sha256"],
                    "proposed_sha256": prev2["proposed_sha256"],
                    "ceremony_class": "ordinary",
                },
                rogue_seed,
            )
            with self.assertRaises(_DV.DeviceValidateError) as ctx:
                _DV.accept_release(
                    dev.state,
                    release_source=rel2_dir,
                    record_bytes=rogue_rec,
                    record_rejects=True,
                    now=NOW,
                    **dev._anc_kw(),
                )
            self.assertEqual(ctx.exception.code, "signer_not_covered")
            rejects_dir = dev.state / "rejects"
            self.assertTrue(rejects_dir.is_dir(), "unauthorized standing-application must write a rejects/ entry")
            self.assertTrue(any(rejects_dir.glob("reject-*.json")))

    def test_f3_unpinned_v11_device_enforces_default_safeguards_and_emits_doctor_indicator(self) -> None:
        with _U1._env(), mock.patch.object(
            _DV,
            "_default_pw_dir_resolver",
            side_effect=lambda u: f"/home/{u}" if u == "alice" else None,
        ):
            # Initialize a v11 device WITHOUT passing `safeguard_policy` at all (`disallow_standing_grants=False`).
            f3_root = self.root / "f3-real"
            f3_root.mkdir(mode=0o700)
            anchor = self.root / "f3-anchor" / "witness.json"
            anchor.parent.mkdir(mode=0o700, exist_ok=True)
            dev = _U1._Device(
                f3_root,
                anchor=anchor,
                flags={"require_briefing_sha256": True},
                same_fs=True,
                apply=True,
            )
            # `device-config.json` stays untouched (no `safeguard_policy` key serialized)...
            cfg_doc = json.loads((dev.state / "device-config.json").read_text(encoding="utf-8"))
            self.assertNotIn("safeguard_policy", cfg_doc)
            # ...yet `doctor` STILL surfaces the default-on safeguard indicator and validates against schema!
            doc = dev.doctor()
            self.assertEqual(doc["status"], "ok")
            self.assertEqual(_U1._schema_errors(self.schema, doc), [])
            self.assertTrue(doc["safeguard_policy"]["enforced"])
            self.assertFalse(doc["safeguard_policy"]["opt_out_active"])

            # And on an unpinned v11 device with an enrolled AI grant, a destructive standing-application HALTS!
            kr = _H._make_tuf_keyring()
            pol = _H._build_tar({"promises.cf": (0o644, b"# policy v1\n")}, prefix="policy/")
            state = self.root / "f3-vstate"
            vanchor = self.root / "f3-vanchor" / "witness.json"
            vanchor.parent.mkdir(mode=0o700, exist_ok=True)
            _DV.init_device_state(
                state,
                bootstrap_root_bytes=kr["root_v1"],
                host_id=HOST_ID,
                host_key=HOST_KEY,
                max_schema_version=11,
                expected_supervisor="launchd",
                bootstrap_owner_keys=(OWNER_KEY,),
                rollback_anchor_path=vanchor,
                now=NOW,
            )

            class _UnpinnedDev:
                pass

            udev = _UnpinnedDev()
            udev.state = state
            udev._anc_kw = lambda: {"allow_same_fs_anchor": True}

            def _mk_rel(name: str, ver: int, files: dict[str, Any], blobs: dict[str, bytes]) -> Path:
                rdir = self.root / name
                goal = _H._build_v11_goal(policy_tar_bytes=pol, files=files)
                goal["domains"]["device-trust"]["entries"]["advisor-key"][DELEGATED_SIGNER] = {
                    "role": "covered-signer",
                    "state": "present",
                }
                _H._write_v11_release_dir(
                    rdir, kr=kr, version=ver, host_id=HOST_ID, policy_tar_bytes=pol, goal_doc=goal, blobs=blobs
                )
                return rdir

            c1 = b"hello\n"
            r1 = _mk_rel(
                "f3-r1",
                1,
                {
                    "/home/alice/app.conf": {
                        "state": "present",
                        "bundle": "dotfiles",
                        "owner": "alice",
                        "group": "alice",
                        "mode": "0644",
                        "conflict_policy": "refuse",
                        "content": {"blob": {"sha256": _H._sha256_pref(c1), "size_bytes": len(c1)}},
                    }
                },
                {_H._sha256_pref(c1): c1},
            )
            p1 = _DV.propose_release(state, release_source=r1, confirmed_domains=DOMAINS, now=NOW, allow_same_fs_anchor=True)
            _DV.accept_release(
                state,
                release_source=r1,
                record_bytes=_U1._per_change_record(p1, seq=1, briefing=True, baseline=True),
                confirmed_domains=DOMAINS,
                now=NOW,
                allow_same_fs_anchor=True,
            )
            en_nonce = _enroll_ai_grant(udev)
            r2 = _mk_rel("f3-r2-del", 2, {"/home/alice/app.conf": {"state": "absent"}}, {})
            p2 = _DV.preview_release(state, release_source=r2, now=NOW, allow_same_fs_anchor=True)
            self.assertFalse(p2["safeguard_evaluation"]["delegated_auto_apply_allowed"])
            app2 = _standing_app_record(
                enrollment_nonce=en_nonce,
                baseline_sha=p2["baseline_sha256"],
                proposed_sha=p2["proposed_sha256"],
                seq=1,
            )
            with self.assertRaises(_DV.DeviceValidateError) as ctx_f3:
                _DV.accept_release(state, release_source=r2, record_bytes=app2, now=NOW, allow_same_fs_anchor=True)
            self.assertEqual(ctx_f3.exception.code, "safeguard_halt_needs_owner")

    def test_owner_signed_opt_out_doctor_indicator_and_floor_refusals(self) -> None:
        with _U1._env():
            dev = self._make_dev()
            _enroll_ai_grant(dev)

            nonce_rep = _DV.issue_safeguard_update_nonce(dev.state, now=NOW, **dev._anc_kw())
            nonce = nonce_rep["nonce"]
            self.assertEqual(nonce_rep["authorized_owners"], [OWNER_KEY])
            self.assertEqual(nonce_rep["r9_disclosure_sha256"], _V11C.SAFEGUARD_R9_DISCLOSURE_SHA256)

            opt_out_pol = {
                "disabled_categories": [_V11C.SAFEGUARD_DESTRUCTIVE],
                "max_changed_entries": 10,
                "max_changed_domains": 2,
                "r9_disclosure_acknowledged": True,
            }

            # 1. AI covered-signer self-opt-out is STRICTLY REFUSED (`owner_key_required`)!
            ai_upd = _sign_safeguard_update(
                {
                    "kind": _V11C.SAFEGUARD_UPDATE_KIND,
                    "host_id": HOST_ID,
                    "host": HOST_KEY,
                    "nonce": nonce,
                    "signer": DELEGATED_SIGNER,
                    "sig_alg": "ed25519",
                    "issued_at": NOW.strftime("%Y-%m-%dT%H:%M:%SZ"),
                    "safeguard_policy": opt_out_pol,
                    "r9_disclosure_sha256": _V11C.SAFEGUARD_R9_DISCLOSURE_SHA256,
                },
                SEED_ADVISOR,
            )
            with self.assertRaises(_DV.DeviceValidateError) as ctx_ai:
                _DV.apply_safeguard_policy_update(dev.state, record_bytes=ai_upd, now=NOW, **dev._anc_kw())
            self.assertEqual(ctx_ai.exception.code, "owner_key_required")

            # 2. Missing R9 disclosure hash is REFUSED (`r9_disclosure_required`).
            no_r9 = _sign_safeguard_update(
                {
                    "kind": _V11C.SAFEGUARD_UPDATE_KIND,
                    "host_id": HOST_ID,
                    "host": HOST_KEY,
                    "nonce": nonce,
                    "signer": OWNER_KEY,
                    "sig_alg": "ed25519",
                    "issued_at": NOW.strftime("%Y-%m-%dT%H:%M:%SZ"),
                    "safeguard_policy": opt_out_pol,
                },
                SEED_OWNER,
            )
            with self.assertRaises(_DV.DeviceValidateError) as ctx_r9:
                _DV.apply_safeguard_policy_update(dev.state, record_bytes=no_r9, now=NOW, **dev._anc_kw())
            self.assertEqual(ctx_r9.exception.code, "r9_disclosure_required")

            # 3. Attempting to disable `trust_or_policy_boundary` is REFUSED even when owner-signed!
            bad_floor = _sign_safeguard_update(
                {
                    "kind": _V11C.SAFEGUARD_UPDATE_KIND,
                    "host_id": HOST_ID,
                    "host": HOST_KEY,
                    "nonce": nonce,
                    "signer": OWNER_KEY,
                    "sig_alg": "ed25519",
                    "issued_at": NOW.strftime("%Y-%m-%dT%H:%M:%SZ"),
                    "safeguard_policy": {
                        "disabled_categories": [_V11C.SAFEGUARD_TRUST_OR_POLICY],
                        "max_changed_entries": 10,
                        "max_changed_domains": 2,
                        "r9_disclosure_acknowledged": False,
                    },
                },
                SEED_OWNER,
            )
            with self.assertRaises(_DV.DeviceValidateError) as ctx_fl:
                _DV.apply_safeguard_policy_update(dev.state, record_bytes=bad_floor, now=NOW, **dev._anc_kw())
            self.assertEqual(ctx_fl.exception.code, "invalid_safeguard_policy")

            # 4. Valid owner-signed opt-out with R9 disclosure SUCCEEDS and updates doctor indicator!
            owner_upd = _sign_safeguard_update(
                {
                    "kind": _V11C.SAFEGUARD_UPDATE_KIND,
                    "host_id": HOST_ID,
                    "host": HOST_KEY,
                    "nonce": nonce,
                    "signer": OWNER_KEY,
                    "sig_alg": "ed25519",
                    "issued_at": NOW.strftime("%Y-%m-%dT%H:%M:%SZ"),
                    "safeguard_policy": opt_out_pol,
                    "r9_disclosure_sha256": _V11C.SAFEGUARD_R9_DISCLOSURE_SHA256,
                },
                SEED_OWNER,
            )
            upd_res = _DV.apply_safeguard_policy_update(dev.state, record_bytes=owner_upd, now=NOW, **dev._anc_kw())
            self.assertEqual(upd_res["status"], "safeguard_policy_updated")
            self.assertTrue(upd_res["doctor_summary"]["opt_out_active"])

            # 5. Replaying the exact same owner-signed update fails (`nonce_unknown_or_expired`).
            with self.assertRaises(_DV.DeviceValidateError) as ctx_rep:
                _DV.apply_safeguard_policy_update(dev.state, record_bytes=owner_upd, now=NOW, **dev._anc_kw())
            self.assertEqual(ctx_rep.exception.code, "nonce_unknown_or_expired")

            # 6. `doctor` persistently reports SAFEGUARD OPT-OUT ACTIVE and passes JSON schema validation!
            doc_opt = dev.doctor()
            self.assertEqual(doc_opt["status"], "ok")
            self.assertEqual(_U1._schema_errors(self.schema, doc_opt), [])
            self.assertTrue(doc_opt["safeguard_policy"]["opt_out_active"])
            self.assertTrue(doc_opt["safeguard_policy"]["r9_disclosure_active"])
            self.assertEqual(doc_opt["safeguard_policy"]["disabled_categories"], [_V11C.SAFEGUARD_DESTRUCTIVE])
            self.assertIn("SAFEGUARD OPT-OUT ACTIVE", doc_opt["safeguard_policy"]["indicator"])

            # 7. Now verify on a virtual ordinary-home device that owner-signed opt-out of destructive safeguards lets
            #    an AI standing-application remove an ordinary file with the suppressed trigger recorded!
            with mock.patch.object(
                _DV,
                "_default_pw_dir_resolver",
                side_effect=lambda u: f"/home/{u}" if u == "alice" else None,
            ):
                vdev = self._make_dev(virtual_home_dest=True)
                v_en_nonce = _enroll_ai_grant(vdev)
                v_sg_nonce = _DV.issue_safeguard_update_nonce(vdev.state, now=NOW, **vdev._anc_kw())["nonce"]
                v_opt_rec = _sign_safeguard_update(
                    {
                        "kind": _V11C.SAFEGUARD_UPDATE_KIND,
                        "host_id": HOST_ID,
                        "host": HOST_KEY,
                        "nonce": v_sg_nonce,
                        "signer": OWNER_KEY,
                        "sig_alg": "ed25519",
                        "issued_at": NOW.strftime("%Y-%m-%dT%H:%M:%SZ"),
                        "safeguard_policy": opt_out_pol,
                        "r9_disclosure_sha256": _V11C.SAFEGUARD_R9_DISCLOSURE_SHA256,
                    },
                    SEED_OWNER,
                )
                _DV.apply_safeguard_policy_update(vdev.state, record_bytes=v_opt_rec, now=NOW, **vdev._anc_kw())
                rel2_dir = vdev.build_rel(
                    self.root / "vrel2-delete-after-optout",
                    2,
                    {"/home/alice/app.conf": {"state": "absent"}},
                    {},
                )
                prev2 = _DV.preview_release(vdev.state, release_source=rel2_dir, now=NOW, **vdev._anc_kw())
                self.assertTrue(prev2["safeguard_evaluation"]["delegated_auto_apply_allowed"])
                self.assertEqual(prev2["safeguard_evaluation"]["suppressed"][0]["code"], "entry_removal")

                app2 = _standing_app_record(
                    enrollment_nonce=v_en_nonce,
                    baseline_sha=prev2["baseline_sha256"],
                    proposed_sha=prev2["proposed_sha256"],
                    seq=1,
                )
                acc2 = _DV.accept_release(vdev.state, release_source=rel2_dir, record_bytes=app2, now=NOW, **vdev._anc_kw())
                self.assertEqual(acc2["status"], "applied")
                self.assertEqual(acc2["safeguard_evaluation"]["suppressed"][0]["code"], "entry_removal")

            # 8. Expired nonce is refused (>900s).
            n2 = _DV.issue_safeguard_update_nonce(dev.state, now=NOW, **dev._anc_kw())["nonce"]
            later = NOW + datetime.timedelta(seconds=901)
            re_enable = _sign_safeguard_update(
                {
                    "kind": _V11C.SAFEGUARD_UPDATE_KIND,
                    "host_id": HOST_ID,
                    "host": HOST_KEY,
                    "nonce": n2,
                    "signer": OWNER_KEY,
                    "sig_alg": "ed25519",
                    "issued_at": later.strftime("%Y-%m-%dT%H:%M:%SZ"),
                    "safeguard_policy": _V11C.SafeguardPolicy().to_dict(),
                },
                SEED_OWNER,
            )
            with self.assertRaises(_DV.DeviceValidateError) as ctx_exp:
                _DV.apply_safeguard_policy_update(dev.state, record_bytes=re_enable, now=later, **dev._anc_kw())
            self.assertEqual(ctx_exp.exception.code, "nonce_unknown_or_expired")

    def test_cli_init_safeguard_nonce_update_and_doctor_under_isolated_python(self) -> None:
        kr = _H._make_tuf_keyring()
        root_file = self.root / "root.json"
        root_file.write_bytes(kr["root_v1"])
        state = self.root / "cli-state"
        anchor = self.root / "cli-anchor" / "witness.json"
        anchor.parent.mkdir(mode=0o700)
        now_s = NOW.strftime("%Y-%m-%dT%H:%M:%SZ")
        env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "TENDCF_ALLOW_SIMULATED_ANCHOR": "1",
            "TENDCF_ALLOW_TEST_CLOCK": "1",
        }

        r_init = subprocess.run(
            [
                sys.executable,
                "-I",
                "-S",
                "-B",
                os.fspath(VALIDATOR_PY),
                "init",
                "--state-dir",
                os.fspath(state),
                "--bootstrap-root",
                os.fspath(root_file),
                "--host-id",
                HOST_ID,
                "--host-key",
                HOST_KEY,
                "--max-schema-version",
                "11",
                "--expected-supervisor",
                "launchd",
                "--bootstrap-owner-key",
                OWNER_KEY,
                "--rollback-anchor",
                os.fspath(anchor),
                "--enable-delegated-safeguards",
                "--now",
                now_s,
            ],
            capture_output=True,
            text=True,
            env=env,
            check=False,
        )
        self.assertEqual(r_init.returncode, 0, r_init.stderr)
        init_doc = json.loads(r_init.stdout)
        self.assertEqual(init_doc["safeguard_policy"], _V11C.SafeguardPolicy().to_dict())

        r_nonce = subprocess.run(
            [
                sys.executable,
                "-I",
                "-S",
                "-B",
                os.fspath(VALIDATOR_PY),
                "safeguard-nonce",
                "--state-dir",
                os.fspath(state),
                "--rollback-anchor",
                os.fspath(anchor),
                "--now",
                now_s,
            ],
            capture_output=True,
            text=True,
            env=env,
            check=False,
        )
        self.assertEqual(r_nonce.returncode, 0, r_nonce.stderr)
        n_doc = json.loads(r_nonce.stdout)
        rec_path = self.root / "sg-upd.json"
        rec_path.write_bytes(
            _sign_safeguard_update(
                {
                    "kind": _V11C.SAFEGUARD_UPDATE_KIND,
                    "host_id": HOST_ID,
                    "host": HOST_KEY,
                    "nonce": n_doc["nonce"],
                    "signer": OWNER_KEY,
                    "sig_alg": "ed25519",
                    "issued_at": now_s,
                    "safeguard_policy": {
                        "disabled_categories": [_V11C.SAFEGUARD_MASS_BLAST_RADIUS],
                        "max_changed_entries": 25,
                        "max_changed_domains": 4,
                        "r9_disclosure_acknowledged": False,
                    },
                },
                SEED_OWNER,
            )
        )
        r_upd = subprocess.run(
            [
                sys.executable,
                "-I",
                "-S",
                "-B",
                os.fspath(VALIDATOR_PY),
                "update-safeguards",
                "--state-dir",
                os.fspath(state),
                "--record",
                os.fspath(rec_path),
                "--rollback-anchor",
                os.fspath(anchor),
                "--now",
                now_s,
            ],
            capture_output=True,
            text=True,
            env=env,
            check=False,
        )
        self.assertEqual(r_upd.returncode, 0, r_upd.stderr)
        upd_doc = json.loads(r_upd.stdout)
        self.assertEqual(upd_doc["status"], "safeguard_policy_updated")
        self.assertEqual(upd_doc["safeguard_policy"]["max_changed_entries"], 25)
        self.assertTrue(upd_doc["doctor_summary"]["opt_out_active"])

    def test_r2_non_ascii_r9_lone_surrogate_host_id_and_busy_doctor(self) -> None:
        # CodeRabbit :14624 (non-ASCII R9 digest) & :14649 (lone-surrogate host_id) & :20116 (busy doctor explicit pin only)
        dev = self._make_dev()
        anchor_kw = dev._anc_kw()
        issued = _DV.issue_safeguard_update_nonce(dev.state, now=NOW, **anchor_kw)
        now_s = NOW.strftime("%Y-%m-%dT%H:%M:%SZ")

        # Non-ASCII r9_disclosure_sha256 raises DeviceValidateError(r9_disclosure_required), never TypeError.
        bad_r9_bytes = json.dumps(
            {
                "kind": _V11C.SAFEGUARD_UPDATE_KIND,
                "host_id": HOST_ID,
                "host": HOST_KEY,
                "nonce": issued["nonce"],
                "signer": OWNER_KEY,
                "sig_alg": "ed25519",
                "issued_at": now_s,
                "safeguard_policy": {
                    "disabled_categories": [_V11C.SAFEGUARD_DESTRUCTIVE],
                    "max_changed_entries": 10,
                    "max_changed_domains": 2,
                    "r9_disclosure_acknowledged": True,
                },
                "r9_disclosure_sha256": "\u00e9" * 64,
                "signature": "ed25519-sig:" + "00" * 64,
            },
            ensure_ascii=False,
        ).encode("utf-8")
        with self.assertRaises(_DV.DeviceValidateError) as ctx_r9:
            _DV.apply_safeguard_policy_update(dev.state, record_bytes=bad_r9_bytes, now=NOW, **anchor_kw)
        self.assertEqual(ctx_r9.exception.code, "r9_disclosure_required")

        # Lone-surrogate host_id (escaped in JSON) raises DeviceValidateError(malformed_record), never UnicodeEncodeError.
        surrogate_raw = (
            '{"kind":"safeguard-policy-update","host_id":"bad\\ud800host","host":"'
            + HOST_KEY
            + '","nonce":"'
            + issued["nonce"]
            + '","signer":"'
            + OWNER_KEY
            + '","sig_alg":"ed25519","issued_at":"'
            + now_s
            + '","safeguard_policy":{"disabled_categories":[],"max_changed_entries":10,"max_changed_domains":2,"r9_disclosure_acknowledged":false},"signature":"ed25519-sig:'
            + ("00" * 64)
            + '"}'
        ).encode("utf-8")
        with self.assertRaises(_DV.DeviceValidateError) as ctx_sur:
            _DV.apply_safeguard_policy_update(dev.state, record_bytes=surrogate_raw, now=NOW, **anchor_kw)
        self.assertEqual(ctx_sur.exception.code, "malformed_record")

        # Busy doctor on a pinned device keeps reporting the explicit pin, whereas an unpinned max_schema_version=11
        # device on the busy path (where active goal schema cannot be verified) omits safeguard_policy.
        with _DV._acquire_state_lock(dev.state, nonblocking=False, timeout_seconds=5.0):
            busy_pinned = _DV.doctor_device_state(dev.state, now=NOW, **anchor_kw)
        self.assertEqual(busy_pinned["status"], "busy")
        self.assertIn("safeguard_policy", busy_pinned)

        unpinned_root = self.root / "unpinned-busy"
        unpinned_root.mkdir(mode=0o700)
        unpinned_anchor = unpinned_root / "anchor" / "witness.json"
        unpinned_anchor.parent.mkdir(mode=0o700)
        dev_unpinned = _U1._Device(
            unpinned_root,
            anchor=unpinned_anchor,
            flags={"require_briefing_sha256": True},
            same_fs=True,
        )
        with _DV._acquire_state_lock(dev_unpinned.state, nonblocking=False, timeout_seconds=5.0):
            busy_unpinned = _DV.doctor_device_state(dev_unpinned.state, now=NOW, **dev_unpinned._anc_kw())
        self.assertEqual(busy_unpinned["status"], "busy")
        self.assertNotIn("safeguard_policy", busy_unpinned)

    def test_r2_covering_refusal_durable_expiry_and_zero_staging_or_output_lock_on_halt(self) -> None:
        # CodeRabbit :13845 (covering standing-refusal precedence), :14378 (durable expiry watermark),
        # and :13870 (abandoned staging & output lock sidecar untouched on safeguard halt).
        with mock.patch.object(_DV, "_default_pw_dir_resolver", lambda u: "/home/alice" if u == "alice" else None):
            dev = self._make_dev(virtual_home_dest=True)
            anchor_kw = dev._anc_kw()
            enonce = _enroll_ai_grant(dev)

            rel_dest_dir = dev.build_rel(
                self.root / "rel-dest-r2",
                2,
                {"/home/alice/app.conf": {"state": "absent"}},
                {},
            )
            prev_dest = _DV.preview_release(dev.state, release_source=rel_dest_dir, now=NOW, **anchor_kw)
            base_sha = prev_dest["baseline_sha256"]
            dest_sha = prev_dest["proposed_sha256"]

            # Seed abandoned staging + clean output dir before safeguard halt.
            staging_dir = dev.state / "staging"
            staging_dir.mkdir(mode=0o700, exist_ok=True)
            abandoned = staging_dir / "tendcf-apply-abandoned-r2"
            abandoned.mkdir(mode=0o700)
            (abandoned / "keep.txt").write_text("untouched", encoding="utf-8")
            out_dir = self.root / "r2-halt-out"
            out_dir.mkdir(mode=0o700)
            proj_out = out_dir / "projection.json"
            pol_link = out_dir / "policy.cf"

            app_rec = _standing_app_record(
                enrollment_nonce=enonce,
                baseline_sha=base_sha,
                proposed_sha=dest_sha,
                seq=1,
            )
            with self.assertRaises(_DV.DeviceValidateError) as ctx_halt:
                _DV.accept_release(
                    dev.state,
                    release_source=rel_dest_dir,
                    record_bytes=app_rec,
                    projection_out=proj_out,
                    policy_symlink=pol_link,
                    now=NOW,
                    **anchor_kw,
                )
            self.assertEqual(ctx_halt.exception.code, "safeguard_halt_needs_owner")
            # Zero durable filesystem changes: abandoned staging intact, zero output lock sidecars created!
            self.assertTrue((abandoned / "keep.txt").exists())
            self.assertEqual(os.listdir(out_dir), [])

            # Enroll a covering standing-refusal grant: must fail with `standing_refusal` (NOT safeguard_halt_needs_owner)
            # AND be logged in rejects/!
            not_after = (NOW + datetime.timedelta(days=7)).strftime("%Y-%m-%dT%H:%M:%SZ")
            en_ref = _DV.issue_enrollment_nonce_for_device(
                dev.state,
                grant_id="cover-refusal-1",
                mode="standing-refusal",
                covered_signers=(DELEGATED_SIGNER,),
                grant_class="ordinary",
                developer_mode=False,
                ceremony_level="privileged",
                not_after=not_after,
                now=NOW,
                **anchor_kw,
            )
            ref_rec = {
                "schema_version": 11,
                "record_kind": "standing-enrollment",
                "host": HOST_KEY,
                "signer": OWNER_KEY,
                "sig_alg": "ed25519",
                "nonce": en_ref["nonce"],
                "grant_id": "cover-refusal-1",
                "grant_state": "active",
                "generation": 1,
                "mode": "standing-refusal",
                "covered_signers": [DELEGATED_SIGNER],
                "class": "ordinary",
                "developer_mode": False,
                "not_after": not_after,
            }
            _DV.enroll_standing_grant(
                dev.state,
                record_bytes=_H._sign_approval_record(ref_rec, SEED_OWNER),
                now=NOW,
                **anchor_kw,
            )
            rejects_before = sorted((dev.state / "rejects").iterdir()) if (dev.state / "rejects").exists() else []
            with self.assertRaises(_DV.DeviceValidateError) as ctx_ref:
                _DV.accept_release(
                    dev.state,
                    release_source=rel_dest_dir,
                    record_bytes=app_rec,
                    projection_out=proj_out,
                    policy_symlink=pol_link,
                    now=NOW,
                    **anchor_kw,
                )
            self.assertEqual(ctx_ref.exception.code, "standing_refusal")
            rejects_after = sorted((dev.state / "rejects").iterdir())
            self.assertGreater(len(rejects_after), len(rejects_before))

            # Durable expiry watermark check: enroll a short-lived grant (`not_after = NOW + 1h`, well inside TUF
            # metadata freshness) and run at `NOW + 2h` after revoking the covering refusal; `grant_expired` MUST
            # fire BEFORE safeguards AND durably advance `last_seen_utc`!
            rev_rec = {
                "schema_version": 11,
                "record_kind": "standing-enrollment",
                "host": HOST_KEY,
                "signer": OWNER_KEY,
                "sig_alg": "ed25519",
                "grant_id": "cover-refusal-1",
                "grant_state": "revoked",
                "generation": 2,
            }
            _DV.enroll_standing_grant(
                dev.state,
                record_bytes=_H._sign_approval_record(rev_rec, SEED_OWNER),
                now=NOW,
                **anchor_kw,
            )
            short_not_after = (NOW + datetime.timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
            en_short = _DV.issue_enrollment_nonce_for_device(
                dev.state,
                grant_id="ai-short-1",
                mode="standing-approval",
                covered_signers=(DELEGATED_SIGNER,),
                grant_class="ordinary",
                developer_mode=False,
                ceremony_level="privileged",
                not_after=short_not_after,
                now=NOW,
                **anchor_kw,
            )
            short_rec = {
                "schema_version": 11,
                "record_kind": "standing-enrollment",
                "host": HOST_KEY,
                "signer": OWNER_KEY,
                "sig_alg": "ed25519",
                "nonce": en_short["nonce"],
                "grant_id": "ai-short-1",
                "grant_state": "active",
                "generation": 1,
                "mode": "standing-approval",
                "covered_signers": [DELEGATED_SIGNER],
                "class": "ordinary",
                "developer_mode": False,
                "not_after": short_not_after,
            }
            _DV.enroll_standing_grant(
                dev.state,
                record_bytes=_H._sign_approval_record(short_rec, SEED_OWNER),
                now=NOW,
                **anchor_kw,
            )
            app_short = _standing_app_record(
                enrollment_nonce=str(en_short["nonce"]),
                baseline_sha=base_sha,
                proposed_sha=dest_sha,
                seq=1,
                grant_id="ai-short-1",
            )
            past_expiry = NOW + datetime.timedelta(hours=2)
            with self.assertRaises(_DV.DeviceValidateError) as ctx_exp:
                _DV.accept_release(
                    dev.state,
                    release_source=rel_dest_dir,
                    record_bytes=app_short,
                    now=past_expiry,
                    **anchor_kw,
                )
            self.assertEqual(ctx_exp.exception.code, "grant_expired")
            snap_exp = _DV._open_approval_store(
                dev.state, _DV._load_device_config(dev.state), create_if_missing=False, **anchor_kw
            ).inspect_readonly(allow_voided=False, require_private=True)
            self.assertEqual(snap_exp["last_seen_utc"], past_expiry.strftime("%Y-%m-%dT%H:%M:%SZ"))

    def test_r3_init_refuses_unsigned_opt_outs_api_and_cli_without_creating_state(self) -> None:
        # Astra R2 #1: disabling any safeguard category requires an owner-signed `update-safeguards` record;
        # unsigned initial opt-outs MUST be refused at `init` (API and CLI) before any state creation, while
        # all-enabled policies (including custom limits) remain permitted.
        kr = _H._make_tuf_keyring()
        root_file = self.root / "r3-root.json"
        root_file.write_bytes(kr["root_v1"])
        api_state = self.root / "r3-api-optout-state"
        opt_out_pol = _V11C.SafeguardPolicy(
            disabled_categories=(_V11C.SAFEGUARD_DESTRUCTIVE,),
            r9_disclosure_acknowledged=True,
        )
        with self.assertRaises(_DV.DeviceValidateError) as ctx_api:
            _DV.init_device_state(
                api_state,
                bootstrap_root_bytes=kr["root_v1"],
                host_id=HOST_ID,
                host_key=HOST_KEY,
                max_schema_version=11,
                expected_supervisor="launchd",
                bootstrap_owner_keys=(OWNER_KEY,),
                safeguard_policy=opt_out_pol,
                now=NOW,
            )
        self.assertEqual(ctx_api.exception.code, "signed_opt_out_required")
        self.assertFalse(api_state.exists())

        env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "TENDCF_ALLOW_SIMULATED_ANCHOR": "1",
            "TENDCF_ALLOW_TEST_CLOCK": "1",
        }
        opt_pol_path = self.root / "opt-out-init.json"
        opt_pol_path.write_bytes(opt_out_pol.canonical_bytes())
        cli_state_bad = self.root / "r3-cli-optout-state"
        r_bad = subprocess.run(
            [
                sys.executable,
                "-I",
                "-S",
                "-B",
                os.fspath(VALIDATOR_PY),
                "init",
                "--state-dir",
                os.fspath(cli_state_bad),
                "--bootstrap-root",
                os.fspath(root_file),
                "--host-id",
                HOST_ID,
                "--host-key",
                HOST_KEY,
                "--max-schema-version",
                "11",
                "--expected-supervisor",
                "launchd",
                "--bootstrap-owner-key",
                OWNER_KEY,
                "--safeguard-policy",
                os.fspath(opt_pol_path),
                "--now",
                NOW.strftime("%Y-%m-%dT%H:%M:%SZ"),
            ],
            capture_output=True,
            text=True,
            env=env,
            check=False,
        )
        self.assertNotEqual(r_bad.returncode, 0)
        self.assertEqual(json.loads(r_bad.stderr)["code"], "signed_opt_out_required")
        self.assertFalse(cli_state_bad.exists())

        # All-enabled custom-limits policy at `init` succeeds.
        custom_ok_path = self.root / "custom-enabled-init.json"
        custom_ok_path.write_bytes(_V11C.SafeguardPolicy(max_changed_entries=24, max_changed_domains=3).canonical_bytes())
        cli_state_ok = self.root / "r3-cli-enabled-state"
        r_ok = subprocess.run(
            [
                sys.executable,
                "-I",
                "-S",
                "-B",
                os.fspath(VALIDATOR_PY),
                "init",
                "--state-dir",
                os.fspath(cli_state_ok),
                "--bootstrap-root",
                os.fspath(root_file),
                "--host-id",
                HOST_ID,
                "--host-key",
                HOST_KEY,
                "--max-schema-version",
                "11",
                "--expected-supervisor",
                "launchd",
                "--bootstrap-owner-key",
                OWNER_KEY,
                "--safeguard-policy",
                os.fspath(custom_ok_path),
                "--now",
                NOW.strftime("%Y-%m-%dT%H:%M:%SZ"),
            ],
            capture_output=True,
            text=True,
            env=env,
            check=False,
        )
        self.assertEqual(r_ok.returncode, 0, r_ok.stderr)
        self.assertEqual(json.loads(r_ok.stdout)["safeguard_policy"]["max_changed_entries"], 24)

    def test_r3_observed_expiry_preserved_on_safeguard_halt_for_accept_and_hold(self) -> None:
        # Astra R2 #2: when a second covering grant is observed expired during a safeguard halt,
        # `last_seen_utc` is durably recorded under a distinct canonical halt code while keeping
        # application_seq_mark, pending_holds, and pending_actuation untouched (blocking backward clock after restart).
        with mock.patch.object(_DV, "_default_pw_dir_resolver", lambda u: "/home/alice" if u == "alice" else None):
            # Part A: standing-application accept halt with second expired covering grant
            dev = self._make_dev(virtual_home_dest=True)
            anchor_kw = dev._anc_kw()
            enonce_live = _enroll_ai_grant(dev, grant_id="ai-live-r3")
            exp_na = (NOW + datetime.timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
            en_exp = _DV.issue_enrollment_nonce_for_device(
                dev.state,
                grant_id="ai-cover-exp",
                mode="standing-refusal",
                covered_signers=(DELEGATED_SIGNER,),
                grant_class="ordinary",
                developer_mode=False,
                ceremony_level="privileged",
                not_after=exp_na,
                now=NOW,
                **anchor_kw,
            )
            _DV.enroll_standing_grant(
                dev.state,
                record_bytes=_H._sign_approval_record(
                    {
                        "schema_version": 11,
                        "record_kind": "standing-enrollment",
                        "host": HOST_KEY,
                        "signer": OWNER_KEY,
                        "sig_alg": "ed25519",
                        "nonce": en_exp["nonce"],
                        "grant_id": "ai-cover-exp",
                        "grant_state": "active",
                        "generation": 1,
                        "mode": "standing-refusal",
                        "covered_signers": [DELEGATED_SIGNER],
                        "class": "ordinary",
                        "developer_mode": False,
                        "not_after": exp_na,
                    },
                    SEED_OWNER,
                ),
                now=NOW,
                **anchor_kw,
            )
            rel_del = dev.build_rel(self.root / "r3-del-obs", 2, {"/home/alice/app.conf": {"state": "absent"}}, {})
            prev_del = _DV.preview_release(dev.state, release_source=rel_del, now=NOW, **anchor_kw)
            app_live = _standing_app_record(
                enrollment_nonce=enonce_live,
                baseline_sha=prev_del["baseline_sha256"],
                proposed_sha=prev_del["proposed_sha256"],
                seq=1,
                grant_id="ai-live-r3",
            )
            t_obs = NOW + datetime.timedelta(hours=2)
            with self.assertRaises(_DV.DeviceValidateError) as ctx_obs:
                _DV.accept_release(
                    dev.state,
                    release_source=rel_del,
                    record_bytes=app_live,
                    now=t_obs,
                    **anchor_kw,
                )
            self.assertEqual(ctx_obs.exception.code, "safeguard_halt_needs_owner_expiry_recorded")
            self.assertTrue(ctx_obs.exception.details["observed_expiry_recorded"])
            snap_after = _DV._open_approval_store(
                dev.state, _DV._load_device_config(dev.state), create_if_missing=False, **anchor_kw
            ).inspect_readonly(allow_voided=False, require_private=True)
            self.assertEqual(snap_after["last_seen_utc"], t_obs.strftime("%Y-%m-%dT%H:%M:%SZ"))
            self.assertEqual(snap_after["grants"]["ai-live-r3"]["application_seq_mark"], 0)
            self.assertEqual(snap_after["pending_holds"], {})
            self.assertIsNone(snap_after["pending_actuation"])
            # Simulated restart with backward UTC clock inside the observed-expiry window MUST be refused!
            with self.assertRaises(_DV.DeviceValidateError) as ctx_rb:
                _DV.accept_release(
                    dev.state,
                    release_source=rel_del,
                    record_bytes=app_live,
                    now=NOW + datetime.timedelta(minutes=90),
                    **anchor_kw,
                )
            self.assertEqual(ctx_rb.exception.code, "utc_clock_rollback")

            # Part B: confirmed hold-window completion halt with second expired covering grant
            hold_sub = self.root / "r3-hold-obs"
            hold_sub.mkdir(mode=0o700)
            old_root = self.root
            self.root = hold_sub
            try:
                hdev = self._make_dev(
                    policy=_V11C.SafeguardPolicy(max_changed_entries=10),
                    virtual_home_dest=True,
                )
            finally:
                self.root = old_root
            hak = hdev._anc_kw()
            h_na = (NOW + datetime.timedelta(days=5)).strftime("%Y-%m-%dT%H:%M:%SZ")
            en_h = _DV.issue_enrollment_nonce_for_device(
                hdev.state,
                grant_id="ai-hold-live",
                mode="hold-window",
                hold_seconds=60,
                covered_signers=(DELEGATED_SIGNER,),
                grant_class="ordinary",
                developer_mode=False,
                ceremony_level="privileged",
                not_after=h_na,
                now=NOW,
                **hak,
            )
            _DV.enroll_standing_grant(
                hdev.state,
                record_bytes=_H._sign_approval_record(
                    {
                        "schema_version": 11,
                        "record_kind": "standing-enrollment",
                        "host": HOST_KEY,
                        "signer": OWNER_KEY,
                        "sig_alg": "ed25519",
                        "nonce": en_h["nonce"],
                        "grant_id": "ai-hold-live",
                        "grant_state": "active",
                        "generation": 1,
                        "mode": "hold-window",
                        "hold_seconds": 60,
                        "covered_signers": [DELEGATED_SIGNER],
                        "class": "ordinary",
                        "developer_mode": False,
                        "not_after": h_na,
                    },
                    SEED_OWNER,
                ),
                now=NOW,
                **hak,
            )
            # Build a 2-file ordinary change that passes initial max_changed_entries=10, open + confirm hold
            c_a, c_b = b"a-new\n", b"b-new\n"
            rel_h = hdev.build_rel(
                hold_sub / "rel-hold-2",
                2,
                {
                    "/home/alice/app.conf": {
                        "state": "present",
                        "bundle": "dotfiles",
                        "owner": "alice",
                        "group": "alice",
                        "mode": "0644",
                        "conflict_policy": "refuse",
                        "content": {"blob": {"sha256": _H._sha256_pref(c_a), "size_bytes": len(c_a)}},
                    },
                    "/home/alice/extra.conf": {
                        "state": "present",
                        "bundle": "dotfiles",
                        "owner": "alice",
                        "group": "alice",
                        "mode": "0644",
                        "conflict_policy": "refuse",
                        "content": {"blob": {"sha256": _H._sha256_pref(c_b), "size_bytes": len(c_b)}},
                    },
                },
                {_H._sha256_pref(c_a): c_a, _H._sha256_pref(c_b): c_b},
            )
            prev_h = _DV.preview_release(hdev.state, release_source=rel_h, now=NOW, **hak)
            app_h = _standing_app_record(
                enrollment_nonce=str(en_h["nonce"]),
                baseline_sha=prev_h["baseline_sha256"],
                proposed_sha=prev_h["proposed_sha256"],
                seq=1,
                grant_id="ai-hold-live",
            )
            held_res = _DV.accept_release(
                hdev.state,
                release_source=rel_h,
                record_bytes=app_h,
                display_confirmed=True,
                briefing_sha256=prev_h["briefing_sha256"],
                now=NOW,
                now_mono=100.0,
                boot_epoch="boot-r3",
                **hak,
            )
            self.assertEqual(held_res["decision"], "held")
            # Enroll second covering wait-for-user grant expiring at NOW + 1h, and tighten safeguards to max_changed_entries=1
            en_hc = _DV.issue_enrollment_nonce_for_device(
                hdev.state,
                grant_id="ai-hold-cover-exp",
                mode="wait-for-user",
                covered_signers=(DELEGATED_SIGNER,),
                grant_class="ordinary",
                developer_mode=False,
                ceremony_level="privileged",
                not_after=exp_na,
                now=NOW,
                **hak,
            )
            _DV.enroll_standing_grant(
                hdev.state,
                record_bytes=_H._sign_approval_record(
                    {
                        "schema_version": 11,
                        "record_kind": "standing-enrollment",
                        "host": HOST_KEY,
                        "signer": OWNER_KEY,
                        "sig_alg": "ed25519",
                        "nonce": en_hc["nonce"],
                        "grant_id": "ai-hold-cover-exp",
                        "grant_state": "active",
                        "generation": 1,
                        "mode": "wait-for-user",
                        "covered_signers": [DELEGATED_SIGNER],
                        "class": "ordinary",
                        "developer_mode": False,
                        "not_after": exp_na,
                    },
                    SEED_OWNER,
                ),
                now=NOW,
                **hak,
            )
            sg_n = _DV.issue_safeguard_update_nonce(hdev.state, now=NOW, **hak)["nonce"]
            _DV.apply_safeguard_policy_update(
                hdev.state,
                record_bytes=_sign_safeguard_update(
                    {
                        "kind": _V11C.SAFEGUARD_UPDATE_KIND,
                        "host_id": HOST_ID,
                        "host": HOST_KEY,
                        "nonce": sg_n,
                        "signer": OWNER_KEY,
                        "sig_alg": "ed25519",
                        "issued_at": NOW.strftime("%Y-%m-%dT%H:%M:%SZ"),
                        "safeguard_policy": _V11C.SafeguardPolicy(max_changed_entries=1).to_dict(),
                    },
                    SEED_OWNER,
                ),
                now=NOW,
                **hak,
            )
            with self.assertRaises(_DV.DeviceValidateError) as ctx_hobs:
                _DV.complete_hold_for_device(
                    hdev.state,
                    release_source=rel_h,
                    hold_id=held_res["hold_id"],
                    now=t_obs,
                    now_mono=500.0,
                    boot_epoch="boot-r3",
                    **hak,
                )
            self.assertEqual(ctx_hobs.exception.code, "safeguard_halt_needs_owner_expiry_recorded")
            snap_h = _DV._open_approval_store(
                hdev.state, _DV._load_device_config(hdev.state), create_if_missing=False, **hak
            ).inspect_readonly(allow_voided=False, require_private=True)
            self.assertEqual(snap_h["last_seen_utc"], t_obs.strftime("%Y-%m-%dT%H:%M:%SZ"))
            self.assertIn(prev_h["proposed_sha256"], snap_h["pending_holds"])
            self.assertIsNone(snap_h["pending_actuation"])
            with self.assertRaises(_DV.DeviceValidateError) as ctx_hrb:
                _DV.complete_hold_for_device(
                    hdev.state,
                    release_source=rel_h,
                    hold_id=held_res["hold_id"],
                    now=NOW + datetime.timedelta(minutes=90),
                    now_mono=600.0,
                    boot_epoch="boot-r3",
                    **hak,
                )
            self.assertEqual(ctx_hrb.exception.code, "utc_clock_rollback")

    def test_r3_clock_crossing_expiry_during_output_lock_wait_blocks_accept_and_hold(self) -> None:
        # Astra R2 #3: if UTC crosses grant expiry while waiting on output locks inside pre_commit_gate,
        # both `accept_release` and `complete_hold_for_device` MUST refuse BEFORE reservation/actuation
        # (and hold completion MUST prune the expired hold).
        with mock.patch.object(_DV, "_default_pw_dir_resolver", lambda u: "/home/alice" if u == "alice" else None):
            # Part A: standing-application accept
            dev = self._make_dev(virtual_home_dest=True)
            ak = dev._anc_kw()
            short_na = (NOW + datetime.timedelta(seconds=60)).strftime("%Y-%m-%dT%H:%M:%SZ")
            en_s = _DV.issue_enrollment_nonce_for_device(
                dev.state,
                grant_id="ai-wait-exp",
                mode="standing-approval",
                covered_signers=(DELEGATED_SIGNER,),
                grant_class="ordinary",
                developer_mode=False,
                ceremony_level="privileged",
                not_after=short_na,
                now=NOW,
                **ak,
            )
            _DV.enroll_standing_grant(
                dev.state,
                record_bytes=_H._sign_approval_record(
                    {
                        "schema_version": 11,
                        "record_kind": "standing-enrollment",
                        "host": HOST_KEY,
                        "signer": OWNER_KEY,
                        "sig_alg": "ed25519",
                        "nonce": en_s["nonce"],
                        "grant_id": "ai-wait-exp",
                        "grant_state": "active",
                        "generation": 1,
                        "mode": "standing-approval",
                        "covered_signers": [DELEGATED_SIGNER],
                        "class": "ordinary",
                        "developer_mode": False,
                        "not_after": short_na,
                    },
                    SEED_OWNER,
                ),
                now=NOW,
                **ak,
            )
            c_ok = b"updated-safe\n"
            rel_safe = dev.build_rel(
                self.root / "r3-wait-safe",
                2,
                {
                    "/home/alice/app.conf": {
                        "state": "present",
                        "bundle": "dotfiles",
                        "owner": "alice",
                        "group": "alice",
                        "mode": "0644",
                        "conflict_policy": "refuse",
                        "content": {"blob": {"sha256": _H._sha256_pref(c_ok), "size_bytes": len(c_ok)}},
                    }
                },
                {_H._sha256_pref(c_ok): c_ok},
            )
            prev_s = _DV.preview_release(dev.state, release_source=rel_safe, now=NOW, **ak)
            app_s = _standing_app_record(
                enrollment_nonce=str(en_s["nonce"]),
                baseline_sha=prev_s["baseline_sha256"],
                proposed_sha=prev_s["proposed_sha256"],
                seq=1,
                grant_id="ai-wait-exp",
            )
            cur_clock = [NOW + datetime.timedelta(seconds=30)]
            real_acquire = _DV._acquire_output_locks

            @contextlib.contextmanager
            def _advancing_output_locks(*args: Any, **kwargs: Any) -> Any:
                cur_clock[0] = NOW + datetime.timedelta(seconds=120)
                with real_acquire(*args, **kwargs) as val:
                    yield val

            with mock.patch.object(_DV, "_acquire_output_locks", side_effect=_advancing_output_locks):
                with self.assertRaises(_DV.DeviceValidateError) as ctx_w:
                    _DV.accept_release(
                        dev.state,
                        release_source=rel_safe,
                        record_bytes=app_s,
                        clock_fn=lambda: cur_clock[0],
                        **ak,
                    )
            self.assertEqual(ctx_w.exception.code, "grant_expired")
            snap_w = _DV._open_approval_store(
                dev.state, _DV._load_device_config(dev.state), create_if_missing=False, **ak
            ).inspect_readonly(allow_voided=False, require_private=True)
            self.assertEqual(snap_w["grants"]["ai-wait-exp"]["application_seq_mark"], 0)
            self.assertEqual(snap_w["last_seen_utc"], (NOW + datetime.timedelta(seconds=120)).strftime("%Y-%m-%dT%H:%M:%SZ"))

            # Part B: confirmed hold-window completion crossing expiry during output-lock wait
            hsub = self.root / "r3-hold-wait"
            hsub.mkdir(mode=0o700)
            old_root = self.root
            self.root = hsub
            try:
                hdev = self._make_dev(virtual_home_dest=True)
            finally:
                self.root = old_root
            hak = hdev._anc_kw()
            en_hw = _DV.issue_enrollment_nonce_for_device(
                hdev.state,
                grant_id="ai-hold-wait-exp",
                mode="hold-window",
                hold_seconds=10,
                covered_signers=(DELEGATED_SIGNER,),
                grant_class="ordinary",
                developer_mode=False,
                ceremony_level="privileged",
                not_after=short_na,
                now=NOW,
                **hak,
            )
            _DV.enroll_standing_grant(
                hdev.state,
                record_bytes=_H._sign_approval_record(
                    {
                        "schema_version": 11,
                        "record_kind": "standing-enrollment",
                        "host": HOST_KEY,
                        "signer": OWNER_KEY,
                        "sig_alg": "ed25519",
                        "nonce": en_hw["nonce"],
                        "grant_id": "ai-hold-wait-exp",
                        "grant_state": "active",
                        "generation": 1,
                        "mode": "hold-window",
                        "hold_seconds": 10,
                        "covered_signers": [DELEGATED_SIGNER],
                        "class": "ordinary",
                        "developer_mode": False,
                        "not_after": short_na,
                    },
                    SEED_OWNER,
                ),
                now=NOW,
                **hak,
            )
            rel_hs = hdev.build_rel(
                hsub / "rel-hw-safe",
                2,
                {
                    "/home/alice/app.conf": {
                        "state": "present",
                        "bundle": "dotfiles",
                        "owner": "alice",
                        "group": "alice",
                        "mode": "0644",
                        "conflict_policy": "refuse",
                        "content": {"blob": {"sha256": _H._sha256_pref(c_ok), "size_bytes": len(c_ok)}},
                    }
                },
                {_H._sha256_pref(c_ok): c_ok},
            )
            prev_hs = _DV.preview_release(hdev.state, release_source=rel_hs, now=NOW, **hak)
            app_hs = _standing_app_record(
                enrollment_nonce=str(en_hw["nonce"]),
                baseline_sha=prev_hs["baseline_sha256"],
                proposed_sha=prev_hs["proposed_sha256"],
                seq=1,
                grant_id="ai-hold-wait-exp",
            )
            held_w = _DV.accept_release(
                hdev.state,
                release_source=rel_hs,
                record_bytes=app_hs,
                display_confirmed=True,
                briefing_sha256=prev_hs["briefing_sha256"],
                now=NOW,
                now_mono=10.0,
                boot_epoch="boot-hw",
                **hak,
            )
            self.assertEqual(held_w["decision"], "held")
            cur_clock[0] = NOW + datetime.timedelta(seconds=30)
            with mock.patch.object(_DV, "_acquire_output_locks", side_effect=_advancing_output_locks):
                with self.assertRaises(_DV.DeviceValidateError) as ctx_hw:
                    _DV.complete_hold_for_device(
                        hdev.state,
                        release_source=rel_hs,
                        hold_id=held_w["hold_id"],
                        clock_fn=lambda: cur_clock[0],
                        now_mono=50.0,
                        boot_epoch="boot-hw",
                        **hak,
                    )
            self.assertEqual(ctx_hw.exception.code, "grant_expired_at_hold_apply")
            snap_hw = _DV._open_approval_store(
                hdev.state, _DV._load_device_config(hdev.state), create_if_missing=False, **hak
            ).inspect_readonly(allow_voided=False, require_private=True)
            self.assertNotIn(prev_hs["proposed_sha256"], snap_hw["pending_holds"])
            self.assertEqual(snap_hw["last_seen_utc"], (NOW + datetime.timedelta(seconds=120)).strftime("%Y-%m-%dT%H:%M:%SZ"))

    def test_r3_governance_checks_enrolled_directory_authority_and_duplicate_nonces(self) -> None:
        # Astra R2 #4 + §II.2: governance writes reconcile independent witness enrollment + caller directory
        # authority pin AND reject duplicate nonces in safeguard-nonces.json.
        dev = self._make_dev()
        ak = dev._anc_kw()

        # 1. Duplicate nonce values in safeguard-nonces.json are rejected with integrity_error.
        dup_n = "ab" * 32
        iso_now = NOW.strftime("%Y-%m-%dT%H:%M:%SZ")
        iso_exp = (NOW + datetime.timedelta(minutes=10)).strftime("%Y-%m-%dT%H:%M:%SZ")
        (dev.state / "safeguard-nonces.json").write_bytes(
            _TUF.jcs_bytes(
                {
                    "schema_version": 1,
                    "nonces": [
                        {"nonce": dup_n, "host_id": HOST_ID, "host_key": HOST_KEY, "issued_at": iso_now, "expires_at": iso_exp},
                        {"nonce": dup_n, "host_id": HOST_ID, "host_key": HOST_KEY, "issued_at": iso_now, "expires_at": iso_exp},
                    ],
                }
            )
        )
        os.chmod(dev.state / "safeguard-nonces.json", 0o600)
        with self.assertRaises(_DV.DeviceValidateError) as ctx_dup:
            _DV.issue_safeguard_update_nonce(dev.state, now=NOW, **ak)
        self.assertEqual(ctx_dup.exception.code, "integrity_error")
        (dev.state / "safeguard-nonces.json").unlink()

        # 2. Cloned / mismatched state directory pointing at the original enrolled rollback anchor MUST be refused!
        clone_state = self.root / "r3-clone-state"
        shutil.copytree(dev.state, clone_state, symlinks=True)
        os.chmod(clone_state, 0o700)
        with self.assertRaises(_DV.DeviceValidateError) as ctx_mm:
            _DV.issue_safeguard_update_nonce(clone_state, now=NOW, **ak)
        self.assertEqual(ctx_mm.exception.code, "anchor_authority_mismatch")
        self.assertFalse((clone_state / "safeguard-nonces.json").exists())

        # 3. Enrolled device with deleted local approval/ and approval-enrolled marker MUST be refused (not treated as fresh bootstrap)!
        shutil.rmtree(dev.state / "approval")
        for marker_name in ("approval-enrolled", "consent-enrolled.json"):
            mp = dev.state / marker_name
            if mp.exists():
                mp.unlink()
        with self.assertRaises(_DV.DeviceValidateError) as ctx_lost:
            _DV.issue_safeguard_update_nonce(dev.state, now=NOW, **ak)
        self.assertEqual(ctx_lost.exception.code, "approval_store_lost")
        self.assertFalse((dev.state / "safeguard-nonces.json").exists())

    def test_r3_standalone_v9_four_file_cli_init_and_preview_without_v11_contract(self) -> None:
        # Astra R2 #5: standalone 4-file v9 installation (omitting v11_contract.py) MUST run CLI `init` and
        # `preview` cleanly without raising `missing_v11_contract` when no v11 safeguard flags are passed.
        tools_dir = VALIDATOR_PY.parent
        v9_dir = self.root / "standalone-v9-tools"
        v9_dir.mkdir(mode=0o700)
        for fname in ("tendcf_validate.py", "tuf_release.py", "approval_enforce.py", "projector.py"):
            shutil.copy2(tools_dir / fname, v9_dir / fname)
        self.assertFalse((v9_dir / "v11_contract.py").exists())

        kr = _H._make_tuf_keyring()
        root_file = self.root / "v9-root.json"
        root_file.write_bytes(kr["root_v1"])
        v9_state = self.root / "v9-state"
        v9_anchor = self.root / "v9-anchor" / "witness.json"
        v9_anchor.parent.mkdir(mode=0o700)
        now_s = NOW.strftime("%Y-%m-%dT%H:%M:%SZ")
        env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "TENDCF_ALLOW_SIMULATED_ANCHOR": "1",
            "TENDCF_ALLOW_TEST_CLOCK": "1",
        }
        r_init = subprocess.run(
            [
                sys.executable,
                "-I",
                "-S",
                "-B",
                os.fspath(v9_dir / "tendcf_validate.py"),
                "init",
                "--state-dir",
                os.fspath(v9_state),
                "--bootstrap-root",
                os.fspath(root_file),
                "--host-id",
                HOST_ID,
                "--host-key",
                HOST_KEY,
                "--max-schema-version",
                "9",
                "--expected-supervisor",
                "launchd",
                "--bootstrap-owner-key",
                OWNER_KEY,
                "--rollback-anchor",
                os.fspath(v9_anchor),
                "--now",
                now_s,
            ],
            capture_output=True,
            text=True,
            env=env,
            check=False,
        )
        self.assertEqual(r_init.returncode, 0, f"stdout={r_init.stdout}\nstderr={r_init.stderr}")
        self.assertEqual(json.loads(r_init.stdout)["status"], "initialized")

        # Also verify standalone v9 `preview` dispatches cleanly without touching `v11_contract.py`
        # (even a minimal v9 release directory reaches TUF verification instead of failing `missing_v11_contract`).
        rel_v9 = self.root / "v9-rel"
        pol = _H._build_tar({"promises.cf": (0o644, b"# policy v1\n")}, prefix="policy/")
        goal_v9 = {
            "schema_version": 9,
            "host": HOST_KEY,
            "domains": {
                "device-trust": {
                    "coverage": "comprehensive",
                    "entries": {
                        "advisor-key": {OWNER_KEY: {"role": "owner", "state": "present"}},
                        "agent": {
                            "tendcf-agent": {
                                "sha256": "sha256:" + "d" * 64,
                                "state": "present",
                                "version": "ops-v1.0.0",
                            }
                        },
                        "policy-tree": {"tree": {"sha256": _H._sha256_pref(pol), "state": "present"}},
                        "supervisor": {"host": {"name": "launchd", "state": "present"}},
                        "trust-policy": {
                            "consent": {"local_yes_required": False, "state": "present", "tier": "operator"}
                        },
                    },
                }
            },
        }
        _H._write_v11_release_dir(
            rel_v9,
            kr=kr,
            version=1,
            host_id=HOST_ID,
            policy_tar_bytes=pol,
            goal_doc=goal_v9,
            blobs={},
        )
        r_prev = subprocess.run(
            [
                sys.executable,
                "-I",
                "-S",
                "-B",
                os.fspath(v9_dir / "tendcf_validate.py"),
                "preview",
                "--state-dir",
                os.fspath(v9_state),
                "--release-dir",
                os.fspath(rel_v9),
                "--rollback-anchor",
                os.fspath(v9_anchor),
                "--now",
                now_s,
            ],
            capture_output=True,
            text=True,
            env=env,
            check=False,
        )
        self.assertEqual(r_prev.returncode, 0, f"stdout={r_prev.stdout}\nstderr={r_prev.stderr}")
        self.assertEqual(json.loads(r_prev.stdout)["status"], "previewed")


if __name__ == "__main__":
    unittest.main()
