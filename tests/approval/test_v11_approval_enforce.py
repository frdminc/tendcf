"""Pure-stdlib unit tests (`python3 -I -S -W error`) for Schema v11 in tools/approval_enforce.py (issue #156)."""

from __future__ import annotations

import copy
import datetime
import hashlib
import importlib.util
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


AE = _load("_tendcf_v11_test_ae", REPO / "tools" / "approval_enforce.py")
V11C = _load("_tendcf_v11_contract", REPO / "tools" / "v11_contract.py")
SIGNER = _load("_tendcf_v11_test_signer", Path(__file__).resolve().with_name("_ed25519_test_signer.py"))

SEED_HOST = bytes([0x11] * 32)
SEED_OWNER = bytes([0x22] * 32)
SEED_COVERED = bytes([0x33] * 32)

KEY_HOST = "ed25519:" + SIGNER.public_key_from_seed(SEED_HOST).hex()
KEY_OWNER = "ed25519:" + SIGNER.public_key_from_seed(SEED_OWNER).hex()
KEY_COVERED = "ed25519:" + SIGNER.public_key_from_seed(SEED_COVERED).hex()

T0 = datetime.datetime(2026, 12, 2, 12, 0, 0, tzinfo=datetime.timezone.utc)
EXPIRES = "2027-06-01T00:00:00Z"
BRIEF_SHA = "sha256:" + hashlib.sha256(b"briefing-v11-bytes").hexdigest()
BLOB_SHA_A = "sha256:" + "aa" * 32
BLOB_SHA_B = "sha256:" + "bb" * 32
TREE_SHA_A = "sha256:" + "11" * 32
TREE_SHA_B = "sha256:" + "22" * 32


def _sign_record(rec: dict[str, Any], seed: bytes) -> bytes:
    body = {k: v for k, v in rec.items() if k != "signature"}
    payload = AE.jcs_dumps(body)
    sig_hex = SIGNER.sign(seed, payload).hex()
    full = dict(body)
    full["signature"] = "ed25519-sig:" + sig_hex
    return AE.jcs_dumps(full)


def _base_v11_goal(schema_version: int = 11, supervisor: str = "launchd") -> dict[str, Any]:
    return {
        "schema_version": schema_version,
        "host": KEY_HOST,
        "domains": {
            "device-trust": {
                "coverage": "comprehensive",
                "entries": {
                    "advisor-key": {
                        KEY_OWNER: {"role": "owner", "state": "present"},
                        KEY_COVERED: {"role": "covered-signer", "state": "present"},
                    },
                    "supervisor": {
                        "host": {"name": supervisor, "state": "present"},
                    },
                },
            },
            "docs": {
                "coverage": "comprehensive",
                "entries": {
                    "artifact-tree": {
                        "notes-tree": {
                            "file_count": 3,
                            "sha256": TREE_SHA_A,
                            "state": "present",
                            "total_bytes": 1024,
                        }
                    },
                    "file": {
                        "/Users/alice/Documents/notes.txt": {
                            "bundle": "user-docs",
                            "conflict_policy": "refuse",
                            "content": {"blob": {"sha256": BLOB_SHA_A, "size_bytes": 128}},
                            "group": "staff",
                            "mode": "0644",
                            "owner": "alice",
                            "state": "present",
                        }
                    },
                    "symlink": {
                        "/Users/alice/Documents/notes-link": {
                            "bundle": "user-docs",
                            "conflict_policy": "refuse",
                            "group": "staff",
                            "owner": "alice",
                            "state": "present",
                            "target": {"relpath": "readme.md", "tree": "notes-tree"},
                        }
                    },
                },
            },
        },
    }


def _fake_pw_dir(owner: str) -> str | None:
    return {"alice": "/Users/alice", "bob": "/Users/bob"}.get(owner)


class TestV11ApprovalEnforce(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp_path = Path(self._tmp.name)
        self.store_dir = self.tmp_path / "validator-state"
        self.anchor = AE.InMemoryRollbackAnchor()

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _make_enforcer(
        self,
        *,
        baseline: dict[str, Any] | None = None,
        pw_dir_resolver: Any = _fake_pw_dir,
        extra_state_dirs: tuple[str, ...] = (),
        store_dir: Path | None = None,
    ) -> AE.ApprovalEnforcer:
        sd = store_dir or self.store_dir
        store = AE.ReplayStore.provision(
            sd,
            KEY_HOST,
            anchor=self.anchor,
            baseline_goal=baseline,
        )
        return AE.ApprovalEnforcer(
            KEY_HOST,
            store,
            pw_dir_resolver=pw_dir_resolver,
            extra_state_dirs=extra_state_dirs,
        )

    def _enroll_standing(
        self,
        enforcer: AE.ApprovalEnforcer,
        *,
        grant_id: str,
        grant_class: str,
        schema_version: int = 11,
        now: datetime.datetime = T0,
    ) -> str:
        nonce = enforcer.issue_enrollment_nonce(
            grant_id=grant_id,
            mode="standing-approval",
            covered_signers=[KEY_COVERED],
            grant_class=grant_class,
            developer_mode=False,
            hold_seconds=None,
            not_after=EXPIRES,
            ceremony_level=grant_class,
            now_utc=now,
        )
        rec = {
            "schema_version": schema_version,
            "record_kind": "standing-enrollment",
            "host": KEY_HOST,
            "signer": KEY_OWNER,
            "sig_alg": "ed25519",
            "grant_id": grant_id,
            "generation": 1,
            "grant_state": "active",
            "nonce": nonce,
            "mode": "standing-approval",
            "covered_signers": [KEY_COVERED],
            "class": grant_class,
            "developer_mode": False,
            "not_after": EXPIRES,
        }
        res = enforcer.process_enrollment(_sign_record(rec, SEED_OWNER), now_utc=now)
        self.assertEqual(res.status, "accepted")
        return nonce

    def test_o2_briefing_sha256_required_and_verified_on_v11_first_adoption(self) -> None:
        enforcer = self._make_enforcer(baseline=None)
        goal = _base_v11_goal(11)
        prop_sha = AE.canonical_sha256(goal)
        nonce = enforcer.issue_per_change_nonce(
            proposed_sha256=prop_sha, ceremony_class="baseline", now_utc=T0
        )

        # Missing briefing_sha256 -> refused structurally (O-2)
        rec_no_brief = {
            "schema_version": 11,
            "record_kind": "per-change",
            "host": KEY_HOST,
            "signer": KEY_OWNER,
            "sig_alg": "ed25519",
            "proposed_sha256": prop_sha,
            "nonce": nonce,
            "approval_seq": 1,
            "verdict": "accept",
            "ceremony_class": "baseline",
        }
        with self.assertRaises(AE.MalformedRecordError) as ctx:
            enforcer.process_per_change(
                _sign_record(rec_no_brief, SEED_OWNER),
                proposed_goal=goal,
                now_utc=T0,
                bootstrap_owner_keys=[KEY_OWNER],
            )
        self.assertEqual(ctx.exception.code, "missing_briefing_sha256")

        # v9 record attempting to adopt a v11 goal to bypass O-2 -> refused!
        rec_v9 = dict(rec_no_brief, schema_version=9)
        with self.assertRaises(AE.ScopeError) as ctx_v9:
            enforcer.process_per_change(
                _sign_record(rec_v9, SEED_OWNER),
                proposed_goal=goal,
                now_utc=T0,
                bootstrap_owner_keys=[KEY_OWNER],
            )
        self.assertEqual(ctx_v9.exception.code, "schema_version_family_mismatch")

        # Wrong expected_briefing_sha256 -> refused!
        rec_ok = dict(rec_no_brief, briefing_sha256=BRIEF_SHA)
        with self.assertRaises(AE.ScopeError) as ctx_bm:
            enforcer.process_per_change(
                _sign_record(rec_ok, SEED_OWNER),
                proposed_goal=goal,
                now_utc=T0,
                bootstrap_owner_keys=[KEY_OWNER],
                expected_briefing_sha256="sha256:" + "ff" * 32,
            )
        self.assertEqual(ctx_bm.exception.code, "briefing_sha256_mismatch")

        # Matching briefing_sha256 -> applied!
        res = enforcer.process_per_change(
            _sign_record(rec_ok, SEED_OWNER),
            proposed_goal=goal,
            now_utc=T0,
            bootstrap_owner_keys=[KEY_OWNER],
            expected_briefing_sha256=BRIEF_SHA,
        )
        self.assertEqual(res.decision, "applied")
        self.assertEqual(enforcer.baseline_goal["schema_version"], 11)

    def test_v9_to_v11_monotonic_version_bump_and_cross_version_guards(self) -> None:
        v9_base = {
            "schema_version": 9,
            "host": KEY_HOST,
            "domains": {
                "device-trust": {
                    "coverage": "comprehensive",
                    "entries": {
                        "advisor-key": {
                            KEY_OWNER: {"role": "owner", "state": "present"},
                            KEY_COVERED: {"role": "covered-signer", "state": "present"},
                        },
                        "supervisor": {"host": {"name": "launchd", "state": "present"}},
                    },
                }
            },
        }
        v11_prop = copy.deepcopy(v9_base)
        v11_prop["schema_version"] = 11

        enforcer = self._make_enforcer(baseline=v9_base)
        base_sha = AE.canonical_sha256(v9_base)
        prop_sha = AE.canonical_sha256(v11_prop)
        nonce = enforcer.issue_per_change_nonce(
            proposed_sha256=prop_sha, ceremony_class="baseline", now_utc=T0
        )

        # v9 record cannot approve v9 -> v11 bump (would skip O-2 briefing_sha256!)
        rec_v9 = {
            "schema_version": 9,
            "record_kind": "per-change",
            "host": KEY_HOST,
            "signer": KEY_OWNER,
            "sig_alg": "ed25519",
            "baseline_sha256": base_sha,
            "proposed_sha256": prop_sha,
            "nonce": nonce,
            "approval_seq": 1,
            "verdict": "accept",
            "ceremony_class": "baseline",
        }
        with self.assertRaises(AE.ScopeError) as ctx:
            enforcer.process_per_change(
                _sign_record(rec_v9, SEED_OWNER), proposed_goal=v11_prop, now_utc=T0
            )
        self.assertEqual(ctx.exception.code, "schema_version_family_mismatch")

        # v11 record with briefing_sha256 succeeds!
        rec_v11 = dict(rec_v9, schema_version=11, briefing_sha256=BRIEF_SHA)
        res = enforcer.process_per_change(
            _sign_record(rec_v11, SEED_OWNER),
            proposed_goal=v11_prop,
            now_utc=T0,
            expected_briefing_sha256=BRIEF_SHA,
        )
        self.assertEqual(res.decision, "applied")
        self.assertEqual(enforcer.baseline_goal["schema_version"], 11)

    def test_ordinary_v11_file_and_symlink_standing_application_succeeds(self) -> None:
        base = _base_v11_goal(11)
        enforcer = self._make_enforcer(baseline=base)
        enonce = self._enroll_standing(enforcer, grant_id="grant-ord", grant_class="ordinary")

        prop = copy.deepcopy(base)
        prop["domains"]["docs"]["entries"]["file"]["/Users/alice/Documents/notes.txt"]["content"]["blob"] = {
            "sha256": BLOB_SHA_B,
            "size_bytes": 256,
        }
        prop["domains"]["docs"]["entries"]["symlink"]["/Users/alice/Documents/extra-link"] = {
            "bundle": "user-docs",
            "conflict_policy": "backup",
            "group": "staff",
            "owner": "alice",
            "state": "present",
            "target": {"relpath": "other.md", "tree": "notes-tree"},
        }
        app = {
            "schema_version": 11,
            "record_kind": "standing-application",
            "host": KEY_HOST,
            "signer": KEY_COVERED,
            "sig_alg": "ed25519",
            "grant_id": "grant-ord",
            "generation": 1,
            "application_seq": 1,
            "enrollment_nonce": enonce,
            "baseline_sha256": AE.canonical_sha256(base),
            "proposed_sha256": AE.canonical_sha256(prop),
            "ceremony_class": "ordinary",
        }
        res = enforcer.process_standing_application(
            _sign_record(app, SEED_COVERED), proposed_goal=prop, now_utc=T0
        )
        self.assertEqual(res.decision, "applied")

    def test_r1_carveout_blocks_all_privileged_v11_hunks_including_symlinks(self) -> None:
        base = _base_v11_goal(11)
        base["domains"]["dev-links"] = {
            "coverage": "not-yet-migrated",
            "entries": {
                "symlink": {
                    "/Users/alice/Documents/dev-readme": {
                        "bundle": "dev",
                        "conflict_policy": "refuse",
                        "group": "staff",
                        "owner": "alice",
                        "state": "present",
                        "target": {"dev_path": "/Users/alice/src/readme.md"},
                    }
                }
            },
        }
        enforcer = self._make_enforcer(baseline=base)
        enonce = self._enroll_standing(enforcer, grant_id="grant-priv", grant_class="privileged")

        def _try_priv_standing(mutator, label: str) -> None:
            prop = copy.deepcopy(base)
            mutator(prop)
            app = {
                "schema_version": 11,
                "record_kind": "standing-application",
                "host": KEY_HOST,
                "signer": KEY_COVERED,
                "sig_alg": "ed25519",
                "grant_id": "grant-priv",
                "generation": 1,
                "application_seq": 1,
                "enrollment_nonce": enonce,
                "baseline_sha256": AE.canonical_sha256(base),
                "proposed_sha256": AE.canonical_sha256(prop),
                "ceremony_class": "privileged",
            }
            with self.assertRaises(AE.ScopeError, msg=label) as ctx:
                enforcer.process_standing_application(
                    _sign_record(app, SEED_COVERED), proposed_goal=prop, now_utc=T0
                )
            self.assertEqual(ctx.exception.code, "carve_out_v11_r1", msg=label)

        # 1. Privileged file hunk (.claude/settings.json)
        _try_priv_standing(
            lambda g: g["domains"]["docs"]["entries"]["file"].__setitem__(
                "/Users/alice/.claude/settings.json",
                {
                    "bundle": "user-docs",
                    "conflict_policy": "refuse",
                    "content": {"blob": {"sha256": BLOB_SHA_B, "size_bytes": 16}},
                    "group": "staff",
                    "mode": "0600",
                    "owner": "alice",
                    "state": "present",
                },
            ),
            "privileged file",
        )

        # 2. Privileged symlink hunk (2026-12-02 /steps ruling: dev_path on .zshrc)
        _try_priv_standing(
            lambda g: g["domains"]["dev-links"]["entries"]["symlink"].__setitem__(
                "/Users/alice/.zshrc",
                {
                    "bundle": "dev",
                    "conflict_policy": "refuse",
                    "group": "staff",
                    "owner": "alice",
                    "state": "present",
                    "target": {"dev_path": "/Users/alice/src/zshrc"},
                },
            ),
            "privileged dev_path symlink .zshrc",
        )

        # 3. Privileged symlink outside owner home (/Library/LaunchDaemons/com.x.plist)
        _try_priv_standing(
            lambda g: g["domains"]["dev-links"]["entries"]["symlink"].__setitem__(
                "/Library/LaunchDaemons/com.example.plist",
                {
                    "bundle": "dev",
                    "conflict_policy": "refuse",
                    "group": "wheel",
                    "owner": "root",
                    "state": "present",
                    "target": {"dev_path": "/opt/example.plist"},
                },
            ),
            "privileged root symlink",
        )

        # 4. Ordinary path with conflict_policy=overwrite (M7 -> privileged -> R1 carve-out)
        _try_priv_standing(
            lambda g: g["domains"]["docs"]["entries"]["file"]["/Users/alice/Documents/notes.txt"].__setitem__(
                "conflict_policy", "overwrite"
            ),
            "overwrite file on ordinary path",
        )
        _try_priv_standing(
            lambda g: g["domains"]["dev-links"]["entries"]["symlink"]["/Users/alice/Documents/dev-readme"].__setitem__(
                "conflict_policy", "overwrite"
            ),
            "overwrite symlink on ordinary path",
        )

        # 5. Ownerless first-adoption symlink tombstone (H5 fail-closed -> privileged -> R1 carve-out)
        _try_priv_standing(
            lambda g: g["domains"]["dev-links"]["entries"]["symlink"].__setitem__(
                "/Users/alice/Documents/legacy-link", {"state": "absent"}
            ),
            "ownerless symlink tombstone",
        )

        # 6. Privileged link-writer key (.claude/skills/paseo* AND /Users/Shared/skills/* via pw_dir_resolver)
        _try_priv_standing(
            lambda g: g["domains"]["docs"]["entries"].setdefault("link-writer", {}).__setitem__(
                "/Users/alice/.claude/skills/paseo*", {"state": "present", "writer": "third-party"}
            ),
            "privileged link-writer .claude/skills",
        )
        _try_priv_standing(
            lambda g: g["domains"]["docs"]["entries"].setdefault("link-writer", {}).__setitem__(
                "/Users/Shared/skills/paseo*", {"state": "present", "writer": "third-party"}
            ),
            "privileged link-writer /Users/Shared",
        )

        # 7. G-1 artifact-tree propagation: adding privileged symlink + bumping tree
        def _mut_tree_priv(g: dict[str, Any]) -> None:
            g["domains"]["docs"]["entries"]["artifact-tree"]["notes-tree"]["sha256"] = TREE_SHA_B
            g["domains"]["docs"]["entries"]["symlink"]["/Users/alice/.CLAUDE/skills/x"] = {
                "bundle": "user-docs",
                "conflict_policy": "refuse",
                "group": "staff",
                "owner": "alice",
                "state": "present",
                "target": {"relpath": "SKILL.md", "tree": "notes-tree"},
            }

        _try_priv_standing(_mut_tree_priv, "G-1 privileged artifact-tree")

    def test_os_pw_dir_resolver_and_custom_store_dir_protection(self) -> None:
        # Real OS default_os_pw_dir_resolver rejects root and nonexistent users
        self.assertIsNone(V11C.default_os_pw_dir_resolver("root"))
        self.assertIsNone(V11C.default_os_pw_dir_resolver("nonexistent_user_zzz_99999"))

        # Path under /home/alice when alice's real pw_dir is /Users/alice -> privileged!
        self.assertTrue(
            V11C.is_privileged_path(
                "/home/alice/Documents/notes.txt", owner="alice", pw_dir_resolver=_fake_pw_dir
            )
        )
        # Path under /Users/Shared -> privileged!
        self.assertTrue(
            V11C.is_privileged_path(
                "/Users/Shared/notes.txt", owner="alice", pw_dir_resolver=_fake_pw_dir
            )
        )
        # Path inside alice's real pw_dir -> ordinary!
        self.assertFalse(
            V11C.is_privileged_path(
                "/Users/alice/Documents/notes.txt", owner="alice", pw_dir_resolver=_fake_pw_dir
            )
        )

        # Custom store_dir inside alice's home is automatically protected as validator state!
        custom_store_dir = self.tmp_path / "custom-tendcf-store"
        base = _base_v11_goal(11)
        enforcer = self._make_enforcer(
            baseline=base,
            pw_dir_resolver=lambda u: str(self.tmp_path) if u == "alice" else None,
            store_dir=custom_store_dir,
        )
        # Entry inside custom_store_dir derives privileged and hits R1 carve-out!
        prop = copy.deepcopy(base)
        store_target = str(custom_store_dir / "replay.json")
        prop["domains"]["docs"]["entries"]["file"][store_target] = {
            "bundle": "user-docs",
            "conflict_policy": "refuse",
            "content": {"blob": {"sha256": BLOB_SHA_B, "size_bytes": 16}},
            "group": "staff",
            "mode": "0600",
            "owner": "alice",
            "state": "present",
        }
        diff = AE.compute_authoritative_diff(base, prop, KEY_HOST)
        overall, _ = AE.analyze_diff_classes(
            diff,
            baseline_goal=base,
            proposed_goal=prop,
            pw_dir_resolver=enforcer._pw_dir_resolver,
            extra_state_dirs=enforcer._extra_state_dirs,
        )
        self.assertEqual(overall, "privileged")
        with self.assertRaises(AE.ScopeError) as ctx:
            AE.check_standing_carve_out(
                diff,
                baseline_goal=base,
                proposed_goal=prop,
                pw_dir_resolver=enforcer._pw_dir_resolver,
                extra_state_dirs=enforcer._extra_state_dirs,
            )
        self.assertEqual(ctx.exception.code, "carve_out_v11_r1")

    def test_per_change_reject_without_proposed_goal_derives_v11_g1_class(self) -> None:
        base = _base_v11_goal(11)
        # Put a privileged symlink referencing notes-tree in baseline
        base["domains"]["docs"]["entries"]["symlink"]["/Users/alice/.claude/skills/foo"] = {
            "bundle": "user-docs",
            "conflict_policy": "refuse",
            "group": "staff",
            "owner": "alice",
            "state": "present",
            "target": {"relpath": "SKILL.md", "tree": "notes-tree"},
        }
        enforcer = self._make_enforcer(baseline=base)
        prop = copy.deepcopy(base)
        prop["domains"]["docs"]["entries"]["artifact-tree"]["notes-tree"]["sha256"] = TREE_SHA_B
        diff = AE.compute_authoritative_diff(base, prop, KEY_HOST)
        prop_sha = AE.canonical_sha256(prop)

        # Reject asserting "ordinary" when G-1 derives "privileged" -> refused!
        nonce_ord = enforcer.issue_per_change_nonce(
            proposed_sha256=prop_sha, ceremony_class="ordinary", now_utc=T0
        )
        bad_rej = {
            "schema_version": 11,
            "record_kind": "per-change",
            "host": KEY_HOST,
            "signer": KEY_OWNER,
            "sig_alg": "ed25519",
            "baseline_sha256": AE.canonical_sha256(base),
            "proposed_sha256": prop_sha,
            "nonce": nonce_ord,
            "approval_seq": 1,
            "verdict": "reject",
            "refused": ["hunks/docs/artifact-tree/notes-tree"],
            "ceremony_class": "ordinary",
        }
        with self.assertRaises(AE.ScopeError) as ctx:
            enforcer.process_per_change(_sign_record(bad_rej, SEED_OWNER), diff=diff, now_utc=T0)
        self.assertEqual(ctx.exception.code, "ceremony_class_mismatch")

        # Reject asserting "privileged" without proposed_goal succeeds (no briefing_sha256 required on reject)
        nonce_priv = enforcer.issue_per_change_nonce(
            proposed_sha256=prop_sha, ceremony_class="privileged", now_utc=T0
        )
        ok_rej = dict(bad_rej, nonce=nonce_priv, ceremony_class="privileged")
        res = enforcer.process_per_change(_sign_record(ok_rej, SEED_OWNER), diff=diff, now_utc=T0)
        self.assertEqual(res.decision, "rejected")

    def test_analyze_diff_classes_v11_fails_closed_without_goals(self) -> None:
        base = _base_v11_goal(11)
        prop = copy.deepcopy(base)
        prop["domains"]["docs"]["entries"]["file"]["/Users/alice/Documents/notes.txt"]["mode"] = "0600"
        diff = AE.compute_authoritative_diff(base, prop, KEY_HOST)
        with self.assertRaises(AE.ScopeError) as ctx:
            AE.analyze_diff_classes(diff)
        self.assertEqual(ctx.exception.code, "missing_v11_goals_for_derivation")

    def test_validate_goal_file_basics_enforces_v11_structural_invariants(self) -> None:
        # 1. Non-launchd supervisor forbids v11 kinds
        bad_sup = _base_v11_goal(11, supervisor="systemd")
        with self.assertRaises(AE.MalformedRecordError) as ctx:
            AE.validate_goal_file_basics(bad_sup, KEY_HOST)
        self.assertEqual(ctx.exception.code, "v11_non_launchd_kind")

        # 2. dev_path forbidden in comprehensive domain
        bad_dev = _base_v11_goal(11)
        bad_dev["domains"]["docs"]["entries"]["symlink"]["/Users/alice/Documents/dev"] = {
            "bundle": "user-docs",
            "conflict_policy": "refuse",
            "group": "staff",
            "owner": "alice",
            "state": "present",
            "target": {"dev_path": "/Users/alice/src/x"},
        }
        with self.assertRaises(AE.MalformedRecordError) as ctx2:
            AE.validate_goal_file_basics(bad_dev, KEY_HOST)
        self.assertEqual(ctx2.exception.code, "comprehensive_dev_path")

        # 3. Unresolved Darwin alias rejected
        bad_alias = _base_v11_goal(11)
        bad_alias["domains"]["docs"]["entries"]["file"]["/Volumes/Data/Users/alice/x"] = {
            "state": "absent"
        }
        with self.assertRaises(AE.MalformedRecordError) as ctx3:
            AE.validate_goal_file_basics(bad_alias, KEY_HOST)
        self.assertEqual(ctx3.exception.code, "darwin_alias")


if __name__ == "__main__":
    unittest.main()
