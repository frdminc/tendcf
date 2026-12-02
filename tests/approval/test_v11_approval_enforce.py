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


def _full_trust_domain(supervisor: str = "launchd") -> dict[str, Any]:
    return {
        "coverage": "comprehensive",
        "entries": {
            "advisor-key": {
                KEY_OWNER: {"role": "owner", "state": "present"},
                KEY_COVERED: {"role": "covered-signer", "state": "present"},
            },
            "agent": {
                "tendcf-agent": {
                    "sha256": "sha256:" + "d4" * 32,
                    "state": "present",
                    "version": "ops-v1.0.0",
                }
            },
            "policy-tree": {
                "tree": {
                    "sha256": "sha256:" + "c3" * 32,
                    "state": "present",
                }
            },
            "supervisor": {
                "host": {"name": supervisor, "state": "present"},
            },
            "trust-policy": {
                "consent": {
                    "local_yes_required": True,
                    "state": "present",
                    "tier": "consented",
                }
            },
        },
    }


def _base_v11_goal(schema_version: int = 11, supervisor: str = "launchd") -> dict[str, Any]:
    return {
        "schema_version": schema_version,
        "host": KEY_HOST,
        "domains": {
            "device-trust": _full_trust_domain(supervisor=supervisor),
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


class _FakePasswd:
    def __init__(self, pw_name: str, pw_uid: int, pw_dir: str) -> None:
        self.pw_name = pw_name
        self.pw_uid = pw_uid
        self.pw_dir = pw_dir


class TestV11ApprovalEnforce(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.tmp_path = Path(self._tmp.name)
        self.store_dir = self.tmp_path / "validator-state"
        self.anchor = AE.InMemoryRollbackAnchor()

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
        mode: str = "standing-approval",
        hold_seconds: int | None = None,
        schema_version: int = 11,
        now: datetime.datetime = T0,
    ) -> str:
        nonce = enforcer.issue_enrollment_nonce(
            grant_id=grant_id,
            mode=mode,
            covered_signers=[KEY_COVERED],
            grant_class=grant_class,
            developer_mode=False,
            hold_seconds=hold_seconds,
            not_after=EXPIRES,
            ceremony_level=grant_class,
            now_utc=now,
        )
        rec: dict[str, Any] = {
            "schema_version": schema_version,
            "record_kind": "standing-enrollment",
            "host": KEY_HOST,
            "signer": KEY_OWNER,
            "sig_alg": "ed25519",
            "grant_id": grant_id,
            "generation": 1,
            "grant_state": "active",
            "nonce": nonce,
            "mode": mode,
            "covered_signers": [KEY_COVERED],
            "class": grant_class,
            "developer_mode": False,
            "not_after": EXPIRES,
        }
        if hold_seconds is not None:
            rec["hold_seconds"] = hold_seconds
        res = enforcer.process_enrollment(_sign_record(rec, SEED_OWNER), now_utc=now)
        self.assertEqual(res.status, "accepted")
        return nonce

    def test_o2_briefing_sha256_required_mandatory_expected_and_verified_on_v11_first_adoption(self) -> None:
        enforcer = self._make_enforcer(baseline=None)
        goal = _base_v11_goal(11)
        prop_sha = AE.canonical_sha256(goal)
        nonce = enforcer.issue_per_change_nonce(
            proposed_sha256=prop_sha, ceremony_class="baseline", now_utc=T0
        )

        # Missing briefing_sha256 in record -> refused structurally (O-2)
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
                expected_briefing_sha256=BRIEF_SHA,
            )
        self.assertEqual(ctx.exception.code, "missing_briefing_sha256")

        # Fable M2: omitting expected_briefing_sha256 (None) on v11 privileged/baseline accept MUST fail closed!
        rec_ok = dict(rec_no_brief, briefing_sha256=BRIEF_SHA)
        with self.assertRaises(AE.ScopeError) as ctx_opt:
            enforcer.process_per_change(
                _sign_record(rec_ok, SEED_OWNER),
                proposed_goal=goal,
                now_utc=T0,
                bootstrap_owner_keys=[KEY_OWNER],
            )
        self.assertEqual(ctx_opt.exception.code, "missing_expected_briefing_sha256")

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
        with self.assertRaises(AE.ScopeError) as ctx_bm:
            enforcer.process_per_change(
                _sign_record(rec_ok, SEED_OWNER),
                proposed_goal=goal,
                now_utc=T0,
                bootstrap_owner_keys=[KEY_OWNER],
                expected_briefing_sha256="sha256:" + "ff" * 32,
            )
        self.assertEqual(ctx_bm.exception.code, "briefing_sha256_mismatch")

        # Matching expected_briefing_sha256 -> applied!
        res = enforcer.process_per_change(
            _sign_record(rec_ok, SEED_OWNER),
            proposed_goal=goal,
            now_utc=T0,
            bootstrap_owner_keys=[KEY_OWNER],
            expected_briefing_sha256=BRIEF_SHA,
        )
        self.assertEqual(res.decision, "applied")
        self.assertEqual(enforcer.baseline_goal["schema_version"], 11)

    def test_v9_to_v11_monotonic_version_bump_and_dormant_v11_activation_refused(self) -> None:
        v9_base = {
            "schema_version": 9,
            "host": KEY_HOST,
            "domains": {"device-trust": _full_trust_domain("launchd")},
        }
        v11_prop = copy.deepcopy(v9_base)
        v11_prop["schema_version"] = 11

        enforcer = self._make_enforcer(baseline=v9_base)
        base_sha = AE.canonical_sha256(v9_base)
        prop_sha = AE.canonical_sha256(v11_prop)
        nonce = enforcer.issue_per_change_nonce(
            proposed_sha256=prop_sha, ceremony_class="baseline", now_utc=T0
        )

        # v9 record cannot approve v9 -> v11 bump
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

        # Fable M1: unsupported versions 10 and 12 are refused everywhere!
        for bad_sv in (10, 12):
            bad_goal = copy.deepcopy(v9_base)
            bad_goal["schema_version"] = bad_sv
            with self.assertRaises(AE.MalformedRecordError) as ctx_sv:
                AE.validate_goal_file_basics(bad_goal, KEY_HOST)
            self.assertEqual(ctx_sv.exception.code, "unsupported_goal_schema_version")

        # v11 record with expected_briefing_sha256 succeeds!
        rec_v11 = dict(rec_v9, schema_version=11, briefing_sha256=BRIEF_SHA)
        res = enforcer.process_per_change(
            _sign_record(rec_v11, SEED_OWNER),
            proposed_goal=v11_prop,
            now_utc=T0,
            expected_briefing_sha256=BRIEF_SHA,
        )
        self.assertEqual(res.decision, "applied")
        self.assertEqual(enforcer.baseline_goal["schema_version"], 11)

        # Astra H5: a pre-existing stored v9 baseline carrying dormant v11 entries CANNOT be
        # activated via standing version_bump (even with migrate_fn + device_trust_comparable=True)!
        # First confirm fresh provisioning itself rejects dormant v11 kinds in a v9 baseline:
        dormant_v9 = _base_v11_goal(9)
        dormant_v11 = _base_v11_goal(11)
        with self.assertRaises(AE.MalformedRecordError) as ctx_prov:
            AE.ReplayStore.provision(
                self.tmp_path / "dormant-store-rejected",
                KEY_HOST,
                anchor=AE.InMemoryRollbackAnchor(),
                baseline_goal=dormant_v9,
            )
        self.assertEqual(ctx_prov.exception.code, "v11_kind_in_v9_goal")
        # Simulate a legacy pre-upgrade store already holding dormant_v9 on disk:
        with mock.patch.object(AE, "validate_goal_file_basics", return_value=None):
            store2 = AE.ReplayStore.provision(
                self.tmp_path / "dormant-store",
                KEY_HOST,
                anchor=AE.InMemoryRollbackAnchor(),
                baseline_goal=dormant_v9,
            )
        enf2 = AE.ApprovalEnforcer(KEY_HOST, store2, pw_dir_resolver=_fake_pw_dir)
        enonce = self._enroll_standing(enf2, grant_id="base-mig", grant_class="baseline", schema_version=9)
        app = {
            "schema_version": 11,
            "record_kind": "standing-application",
            "host": KEY_HOST,
            "signer": KEY_COVERED,
            "sig_alg": "ed25519",
            "grant_id": "base-mig",
            "generation": 1,
            "application_seq": 1,
            "enrollment_nonce": enonce,
            "baseline_sha256": AE.canonical_sha256(dormant_v9),
            "proposed_sha256": AE.canonical_sha256(dormant_v11),
            "ceremony_class": "baseline",
        }
        with self.assertRaises((AE.MalformedRecordError, AE.ScopeError)) as ctx_dorm:
            enf2.process_standing_application(
                _sign_record(app, SEED_COVERED),
                proposed_goal=dormant_v11,
                now_utc=T0,
                migrate_fn=lambda d, v: {**copy.deepcopy(d), "schema_version": v},
                device_trust_comparable=True,
            )
        self.assertIn(ctx_dorm.exception.code, ("v11_kind_in_v9_goal", "migration_activates_v11_content"))
        # Direct check_standing_migration_invariants also blocks dormant v11 activation!
        with self.assertRaises(AE.ScopeError) as ctx_direct:
            AE.check_standing_migration_invariants(
                dormant_v9,
                dormant_v11,
                migrate_fn=lambda d, v: {**copy.deepcopy(d), "schema_version": v},
                device_trust_comparable=True,
            )
        self.assertEqual(ctx_direct.exception.code, "migration_activates_v11_content")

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
        _try_priv_standing(
            lambda g: g["domains"]["dev-links"]["entries"]["symlink"].__setitem__(
                "/Users/alice/Documents/legacy-link", {"state": "absent"}
            ),
            "ownerless symlink tombstone",
        )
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

    def test_os_pw_dir_resolver_hardening_system_accounts_nested_homes_and_extra_state_dirs(self) -> None:
        # Astra H3 + Fable H2: real OS resolver rejects root, daemon, _www, nobody, UID-0 alias, shared/overlapping homes
        for bad_user in ("root", "daemon", "_www", "nobody", "nonexistent_user_zzz_99999"):
            self.assertIsNone(V11C.default_os_pw_dir_resolver(bad_user), bad_user)
            self.assertTrue(
                V11C.is_privileged_path(
                    "/var/root/.vimrc", owner=bad_user, pw_dir_resolver=V11C.default_os_pw_dir_resolver
                ),
                bad_user,
            )

        # Mocked passwd DB with UID-0 alias, /Users/Shared owner, and overlapping homes -> all fail closed!
        fake_db = {
            "toor": _FakePasswd("toor", 0, "/Users/toor"),
            "shareduser": _FakePasswd("shareduser", 502, "/Users/Shared"),
            "svcacct": _FakePasswd("svcacct", 80, "/Users/svcacct"),
            "overlap1": _FakePasswd("overlap1", 503, "/Users/overlap1"),
            "overlap2": _FakePasswd("overlap2", 504, "/Users/overlap1/sub"),
            "cleanuser": _FakePasswd("cleanuser", 505, "/Users/cleanuser"),
        }
        with (
            mock.patch.object(V11C.pwd, "getpwnam", side_effect=lambda u: fake_db[u]),
            mock.patch.object(V11C.pwd, "getpwall", return_value=list(fake_db.values())),
        ):
            for rejected in ("toor", "shareduser", "svcacct", "overlap1", "overlap2"):
                self.assertIsNone(V11C.default_os_pw_dir_resolver(rejected), rejected)
            if sys.platform == "darwin":
                self.assertEqual(V11C.default_os_pw_dir_resolver("cleanuser"), "/Users/cleanuser")

        # Fable M4 part 1: even an injected resolver returning /Users or /Users/Shared fails closed!
        self.assertTrue(
            V11C.is_privileged_path(
                "/Users/victim/.zshrc", owner="evil", pw_dir_resolver=lambda _u: "/Users"
            )
        )
        self.assertTrue(
            V11C.is_privileged_path(
                "/Users/Shared/notes.txt", owner="shared", pw_dir_resolver=lambda _u: "/Users/Shared"
            )
        )

        # Astra H2 + Fable M4 + Fable N2: nested home `/Users/alice/nest` fails closed to privileged
        # even for injected resolvers, and `default_os_pw_dir_resolver` also refuses overlapping accounts!
        nested_resolver = lambda u: {"alice": "/Users/alice/nest", "victim": "/Users/victim", "nest": "/Users/victim/nest"}.get(u)
        for priv_lw in (
            "/Users/alice/nest/.zshrc",
            "/Users/alice/nest/.claude/skills/paseo*",
            "/Users/alice/nest/.cl*",
            "/Users/alice/nest/.local/bin/tool*",
            "/Users/alice/nest/Documents/notes*",
        ):
            self.assertTrue(
                V11C.is_privileged_link_writer_key(priv_lw, pw_dir_resolver=nested_resolver),
                f"expected nested home link-writer carved out: {priv_lw}",
            )
        self.assertTrue(
            V11C.is_privileged_path(
                "/Users/victim/nest/.zshrc", owner="nest", pw_dir_resolver=nested_resolver
            )
        )
        # Shipped default_os_pw_dir_resolver refuses victim when nest's home sits under /Users/victim/nest!
        overlap_pw = {
            "victim": _FakePasswd("victim", 501, "/Users/victim"),
            "nest": _FakePasswd("nest", 502, "/Users/victim/nest"),
        }
        with mock.patch.object(V11C.pwd, "getpwnam", side_effect=lambda u: overlap_pw[u]), mock.patch.object(
            V11C.pwd, "getpwall", return_value=list(overlap_pw.values())
        ):
            self.assertTrue(
                V11C.is_privileged_link_writer_key(
                    "/Users/victim/nest/.zshrc", pw_dir_resolver=V11C.default_os_pw_dir_resolver
                )
            )
            self.assertTrue(
                V11C.is_privileged_link_writer_key(
                    "/Users/victim/nest/.z*", pw_dir_resolver=V11C.default_os_pw_dir_resolver
                )
            )
        self.assertFalse(
            V11C.is_privileged_link_writer_key(
                "/Users/victim/Documents/notes*", pw_dir_resolver=nested_resolver
            )
        )

        # Custom extra_state_dirs inside alice's home is protected as validator state!
        base = _base_v11_goal(11)
        custom_sd = "/Users/alice/custom-tendcf-store"
        enforcer = self._make_enforcer(baseline=base, extra_state_dirs=(custom_sd,))
        prop = copy.deepcopy(base)
        prop["domains"]["docs"]["entries"]["file"][f"{custom_sd}/replay.json"] = {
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

    def test_wrong_family_revocation_and_hold_reject_perform_zero_writes(self) -> None:
        # Astra M2: wrong-family revocation and pending-hold override reject MUST fail BEFORE mutating state!
        base = _base_v11_goal(11)
        enforcer = self._make_enforcer(baseline=base)
        enonce = self._enroll_standing(
            enforcer, grant_id="hold-g", grant_class="ordinary", mode="hold-window", hold_seconds=300
        )
        prop = copy.deepcopy(base)
        prop["domains"]["docs"]["entries"]["file"]["/Users/alice/Documents/notes.txt"]["content"]["blob"] = {
            "sha256": BLOB_SHA_B,
            "size_bytes": 256,
        }
        app = {
            "schema_version": 11,
            "record_kind": "standing-application",
            "host": KEY_HOST,
            "signer": KEY_COVERED,
            "sig_alg": "ed25519",
            "grant_id": "hold-g",
            "generation": 1,
            "application_seq": 1,
            "enrollment_nonce": enonce,
            "baseline_sha256": AE.canonical_sha256(base),
            "proposed_sha256": AE.canonical_sha256(prop),
            "ceremony_class": "ordinary",
        }
        res_hold = enforcer.process_standing_application(
            _sign_record(app, SEED_COVERED),
            proposed_goal=prop,
            now_utc=T0,
            now_mono=10.0,
            boot_epoch="boot-1",
            display_confirmed=True,
        )
        self.assertEqual(res_hold.decision, "held")

        writes_before = enforcer.store.write_count

        # 1. Wrong-family (v9) revocation against v11 baseline -> refused, ZERO writes!
        bad_rev = {
            "schema_version": 9,
            "record_kind": "standing-enrollment",
            "host": KEY_HOST,
            "signer": KEY_OWNER,
            "sig_alg": "ed25519",
            "grant_id": "hold-g",
            "generation": 2,
            "grant_state": "revoked",
        }
        with self.assertRaises(AE.ScopeError) as ctx_rev:
            enforcer.process_enrollment(_sign_record(bad_rev, SEED_OWNER), now_utc=T0)
        self.assertEqual(ctx_rev.exception.code, "schema_version_family_mismatch")
        self.assertEqual(enforcer.store.write_count, writes_before)

        # 2. Wrong-family (v9) pending-hold override reject against v11 hold -> refused, ZERO writes!
        bad_hold_rej = {
            "schema_version": 9,
            "record_kind": "per-change",
            "host": KEY_HOST,
            "signer": KEY_OWNER,
            "sig_alg": "ed25519",
            "baseline_sha256": AE.canonical_sha256(base),
            "proposed_sha256": AE.canonical_sha256(prop),
            "nonce": "n" * 24,
            "approval_seq": 1,
            "verdict": "reject",
            "refused": ["hunks/docs/file//Users/alice/Documents/notes.txt"],
            "ceremony_class": "ordinary",
        }
        with self.assertRaises(AE.ScopeError) as ctx_hr:
            enforcer.process_per_change(_sign_record(bad_hold_rej, SEED_OWNER), now_utc=T0)
        self.assertEqual(ctx_hr.exception.code, "schema_version_family_mismatch")
        self.assertEqual(enforcer.store.write_count, writes_before)
        self.assertIn(AE.canonical_sha256(prop), enforcer.store.snapshot()["pending_holds"])

        # 3. Astra R2 M1: v9 baseline with a pending v11 migration hold!
        # An authenticated v9 reject MUST NOT cancel/override the v11 hold even if caller passes
        # an unrelated v9 proposed_goal or omits proposed_goal!
        base_v9 = {"schema_version": 9, "host": KEY_HOST, "domains": {"device-trust": _full_trust_domain()}}
        store_mig = AE.ReplayStore.provision(
            self.tmp_path / "mig-hold-store",
            KEY_HOST,
            anchor=AE.InMemoryRollbackAnchor(),
            baseline_goal=base_v9,
        )
        enf_mig = AE.ApprovalEnforcer(KEY_HOST, store_mig, pw_dir_resolver=_fake_pw_dir)
        enonce_mig = self._enroll_standing(
            enf_mig,
            grant_id="mig-hold-g",
            grant_class="baseline",
            mode="hold-window",
            hold_seconds=300,
            schema_version=9,
        )
        prop_v11 = copy.deepcopy(base_v9)
        prop_v11["schema_version"] = 11
        prop_v11_sha = AE.canonical_sha256(prop_v11)
        app_mig = {
            "schema_version": 11,
            "record_kind": "standing-application",
            "host": KEY_HOST,
            "signer": KEY_COVERED,
            "sig_alg": "ed25519",
            "grant_id": "mig-hold-g",
            "generation": 1,
            "application_seq": 1,
            "enrollment_nonce": enonce_mig,
            "baseline_sha256": AE.canonical_sha256(base_v9),
            "proposed_sha256": prop_v11_sha,
            "ceremony_class": "baseline",
        }
        res_mig_hold = enf_mig.process_standing_application(
            _sign_record(app_mig, SEED_COVERED),
            proposed_goal=prop_v11,
            now_utc=T0,
            now_mono=10.0,
            boot_epoch="boot-1",
            display_confirmed=True,
            migrate_fn=lambda d, v: {**copy.deepcopy(d), "schema_version": v},
            device_trust_comparable=True,
        )
        self.assertEqual(res_mig_hold.decision, "held")
        mig_writes = enf_mig.store.write_count

        bad_v9_mig_rej = {
            "schema_version": 9,
            "record_kind": "per-change",
            "host": KEY_HOST,
            "signer": KEY_OWNER,
            "sig_alg": "ed25519",
            "baseline_sha256": AE.canonical_sha256(base_v9),
            "proposed_sha256": prop_v11_sha,
            "nonce": "m" * 24,
            "approval_seq": 1,
            "verdict": "reject",
            "refused": ["version_bump"],
            "ceremony_class": "baseline",
        }
        # Supplying an unrelated v9 proposed_goal MUST fail with proposed_sha256_mismatch & zero writes!
        with self.assertRaises(AE.ScopeError) as ctx_unrel:
            enf_mig.process_per_change(_sign_record(bad_v9_mig_rej, SEED_OWNER), proposed_goal=base_v9, now_utc=T0)
        self.assertEqual(ctx_unrel.exception.code, "proposed_sha256_mismatch")
        self.assertEqual(enf_mig.store.write_count, mig_writes)
        self.assertIn(prop_v11_sha, enf_mig.store.snapshot()["pending_holds"])

        # Omitting proposed_goal with v9 record MUST fail via authoritative held_schema_version==11 & zero writes!
        with self.assertRaises(AE.ScopeError) as ctx_v9_none:
            enf_mig.process_per_change(_sign_record(bad_v9_mig_rej, SEED_OWNER), now_utc=T0)
        self.assertEqual(ctx_v9_none.exception.code, "schema_version_family_mismatch")
        self.assertEqual(enf_mig.store.write_count, mig_writes)
        self.assertIn(prop_v11_sha, enf_mig.store.snapshot()["pending_holds"])

        # Legacy hold missing proposed_schema_version on v9 baseline preserves the authenticated veto
        # in pending_legacy_vetoes until hash-bound bytes arrive AND (Astra R3 M2) MUST NEVER auto-complete!
        applied_on_legacy: list[dict[str, Any]] = []
        enf_mig._apply_callback = applied_on_legacy.append
        with enf_mig.store.locked():
            st_raw = enf_mig.store.load_verified_unlocked()
            st_raw["pending_holds"][prop_v11_sha].pop("proposed_schema_version", None)
            enf_mig.store.commit_unlocked(st_raw)
        with self.assertRaises(AE.MalformedRecordError) as ctx_ambig:
            enf_mig.process_per_change(_sign_record(bad_v9_mig_rej, SEED_OWNER), now_utc=T0)
        self.assertEqual(ctx_ambig.exception.code, "held_proposal_version_ambiguous")
        self.assertIn(prop_v11_sha, enf_mig.store.snapshot().get("pending_legacy_vetoes", {}))
        self.assertNotIn(prop_v11_sha, enf_mig.store.snapshot()["persisted_rejects"])

        # Wrong-family v9 veto vs actual v11 prop: completion discards the wrong-family veto AND
        # still fails closed with legacy_hold_requires_fresh_intake, ZERO actuation, pruning the hold!
        with self.assertRaises(AE.ScopeError) as ctx_comp:
            enf_mig.complete_hold_window(
                prop_v11_sha,
                proposed_goal=prop_v11,
                now_utc=T0 + datetime.timedelta(seconds=400),
                now_mono=410.0,
                boot_epoch="boot-1",
                migrate_fn=lambda d, v: {**copy.deepcopy(d), "schema_version": v},
                device_trust_comparable=True,
            )
        self.assertEqual(ctx_comp.exception.code, "legacy_hold_requires_fresh_intake")
        self.assertEqual(applied_on_legacy, [])
        self.assertNotIn(prop_v11_sha, enf_mig.store.snapshot()["pending_holds"])
        self.assertNotIn(prop_v11_sha, enf_mig.store.snapshot()["persisted_rejects"])

        # 4. Astra R4 M1: genuine pre-upgrade v9 hold (missing proposed_schema_version) + correct-family
        # hash-only v9 owner veto MUST survive pruning and block fresh standing intake for the same hash!
        base_v9_ord = {
            "schema_version": 9,
            "host": KEY_HOST,
            "domains": {
                "device-trust": _full_trust_domain(),
                "supervision": {"coverage": "not-yet-migrated"},
            },
        }
        prop_v9_ord = copy.deepcopy(base_v9_ord)
        prop_v9_ord["domains"]["supervision"]["entries"] = {
            "service": {
                "org.tendcf.demo": {
                    "bundle": "demo",
                    "command": ["/usr/bin/true"],
                    "run_as": "alice",
                    "state": "present",
                    "unit": {"launchd": {"domain": "user-background", "keep_alive": False, "run_at_load": True}},
                    "working_dir": "/",
                }
            }
        }
        prop_v9_sha = AE.canonical_sha256(prop_v9_ord)

        for mode_label in ("via_completion_then_fresh_intake", "via_pruned_hold_then_fresh_intake"):
            with self.subTest(legacy_v9_veto=mode_label):
                applied_v9: list[dict[str, Any]] = []
                store_v9 = AE.ReplayStore.provision(
                    self.tmp_path / f"legacy-v9-{mode_label}",
                    KEY_HOST,
                    anchor=AE.InMemoryRollbackAnchor(),
                    baseline_goal=base_v9_ord,
                )
                enf_v9 = AE.ApprovalEnforcer(
                    KEY_HOST, store_v9, apply_callback=applied_v9.append, pw_dir_resolver=_fake_pw_dir
                )
                enonce_v9 = self._enroll_standing(
                    enf_v9,
                    grant_id="v9-hold-g",
                    grant_class="ordinary",
                    mode="hold-window",
                    hold_seconds=300,
                    schema_version=9,
                )
                app_v9 = {
                    "schema_version": 9,
                    "record_kind": "standing-application",
                    "host": KEY_HOST,
                    "signer": KEY_COVERED,
                    "sig_alg": "ed25519",
                    "grant_id": "v9-hold-g",
                    "generation": 1,
                    "application_seq": 1,
                    "enrollment_nonce": enonce_v9,
                    "baseline_sha256": AE.canonical_sha256(base_v9_ord),
                    "proposed_sha256": prop_v9_sha,
                    "ceremony_class": "ordinary",
                }
                res_h = enf_v9.process_standing_application(
                    _sign_record(app_v9, SEED_COVERED),
                    proposed_goal=prop_v9_ord,
                    now_utc=T0,
                    now_mono=10.0,
                    boot_epoch="boot-1",
                    display_confirmed=True,
                )
                self.assertEqual(res_h.decision, "held")
                # Strip proposed_schema_version to simulate a genuine pre-upgrade v9 hold on disk!
                with enf_v9.store.locked():
                    st_v9 = enf_v9.store.load_verified_unlocked()
                    st_v9["pending_holds"][prop_v9_sha].pop("proposed_schema_version", None)
                    enf_v9.store.commit_unlocked(st_v9)

                # Owner issues correct-family, hash-only v9 reject (proposed_goal=None)
                v9_veto = {
                    "schema_version": 9,
                    "record_kind": "per-change",
                    "host": KEY_HOST,
                    "signer": KEY_OWNER,
                    "sig_alg": "ed25519",
                    "baseline_sha256": AE.canonical_sha256(base_v9_ord),
                    "proposed_sha256": prop_v9_sha,
                    "nonce": "v" * 24,
                    "approval_seq": 1,
                    "verdict": "reject",
                    "refused": ["hunks/supervision/service/org.tendcf.demo"],
                    "ceremony_class": "ordinary",
                }
                with self.assertRaises(AE.MalformedRecordError) as ctx_v9_amb:
                    enf_v9.process_per_change(_sign_record(v9_veto, SEED_OWNER), now_utc=T0)
                self.assertEqual(ctx_v9_amb.exception.code, "held_proposal_version_ambiguous")

                # Astra R5 L1: redelivering equivalent veto evidence performs ZERO writes and preserves original receipt!
                snap_after_first = enf_v9.store.snapshot()
                first_receipt = copy.deepcopy(snap_after_first["pending_legacy_vetoes"][prop_v9_sha]["v9"])
                writes_after_first = enf_v9.store.write_count
                gen_after_first = snap_after_first["store_generation"]
                with self.assertRaises(AE.MalformedRecordError) as ctx_v9_dup:
                    enf_v9.process_per_change(
                        _sign_record(v9_veto, SEED_OWNER), now_utc=T0 + datetime.timedelta(seconds=5)
                    )
                self.assertEqual(ctx_v9_dup.exception.code, "held_proposal_version_ambiguous")
                snap_after_dup = enf_v9.store.snapshot()
                self.assertEqual(enf_v9.store.write_count, writes_after_first)
                self.assertEqual(snap_after_dup["store_generation"], gen_after_first)
                self.assertEqual(snap_after_dup["pending_legacy_vetoes"][prop_v9_sha]["v9"], first_receipt)

                if mode_label == "via_completion_then_fresh_intake":
                    # Completion resolves hash-bound v9 proposal against preserved v9 veto -> persisted_reject_active!
                    with self.assertRaises(AE.ReplayError) as ctx_c:
                        enf_v9.complete_hold_window(
                            prop_v9_sha,
                            proposed_goal=prop_v9_ord,
                            now_utc=T0 + datetime.timedelta(seconds=400),
                            now_mono=410.0,
                            boot_epoch="boot-1",
                        )
                    self.assertEqual(ctx_c.exception.code, "persisted_reject_active")
                    self.assertNotIn(prop_v9_sha, enf_v9.store.snapshot()["pending_holds"])
                    self.assertIn(prop_v9_sha, enf_v9.store.snapshot()["persisted_rejects"])
                else:
                    # Simulate legacy hold pruned before any completion attempt; preserved veto still survives!
                    with enf_v9.store.locked():
                        st_pruned = enf_v9.store.load_verified_unlocked()
                        st_pruned["pending_holds"].pop(prop_v9_sha, None)
                        enf_v9.store.commit_unlocked(st_pruned)

                # Fresh standing application for the SAME v9 proposal hash MUST be blocked by the surviving veto!
                fresh_app = dict(app_v9, application_seq=2)
                with self.assertRaises(AE.ReplayError) as ctx_fresh:
                    enf_v9.process_standing_application(
                        _sign_record(fresh_app, SEED_COVERED),
                        proposed_goal=prop_v9_ord,
                        now_utc=T0 + datetime.timedelta(seconds=420),
                        now_mono=430.0,
                        boot_epoch="boot-1",
                        display_confirmed=True,
                    )
                self.assertEqual(ctx_fresh.exception.code, "persisted_reject_active")
                self.assertEqual(applied_v9, [])
                self.assertIn(prop_v9_sha, enf_v9.store.snapshot()["persisted_rejects"])

        # Re-insert a legacy hold (without completion) to also verify hash-bound v11 reject cancels cleanly!
        t_after = T0 + datetime.timedelta(seconds=410)
        res_mig_hold2 = enf_mig.process_standing_application(
            _sign_record(dict(app_mig, application_seq=2), SEED_COVERED),
            proposed_goal=prop_v11,
            now_utc=t_after,
            now_mono=420.0,
            boot_epoch="boot-1",
            display_confirmed=True,
            migrate_fn=lambda d, v: {**copy.deepcopy(d), "schema_version": v},
            device_trust_comparable=True,
        )
        self.assertEqual(res_mig_hold2.decision, "held")
        with enf_mig.store.locked():
            st_raw2 = enf_mig.store.load_verified_unlocked()
            st_raw2["pending_holds"][prop_v11_sha].pop("proposed_schema_version", None)
            enf_mig.store.commit_unlocked(st_raw2)
        ok_v11_mig_rej = dict(bad_v9_mig_rej, schema_version=11)
        res_ok_rej = enf_mig.process_per_change(
            _sign_record(ok_v11_mig_rej, SEED_OWNER),
            proposed_goal=prop_v11,
            now_utc=t_after + datetime.timedelta(seconds=10),
        )
        self.assertEqual(res_ok_rej.decision, "rejected")
        self.assertNotIn(prop_v11_sha, enf_mig.store.snapshot()["pending_holds"])

    def test_per_change_reject_without_proposed_goal_binds_diff_version_and_derives_g1(self) -> None:
        base = _base_v11_goal(11)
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

        # Astra M1 / Fable L2: forged diff claiming schema_version=9 on a v11 baseline MUST be refused!
        forged_v9_diff = dict(diff, schema_version=9)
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
        with self.assertRaises(AE.ScopeError) as ctx_v9d:
            enforcer.process_per_change(_sign_record(bad_rej, SEED_OWNER), diff=forged_v9_diff, now_utc=T0)
        self.assertEqual(ctx_v9d.exception.code, "diff_authoritative_mismatch")

        # Real v11 diff asserting "ordinary" when G-1 derives "privileged" -> refused!
        with self.assertRaises(AE.ScopeError) as ctx:
            enforcer.process_per_change(_sign_record(bad_rej, SEED_OWNER), diff=diff, now_utc=T0)
        self.assertEqual(ctx.exception.code, "ceremony_class_mismatch")

        # Real v11 diff asserting "privileged" without proposed_goal succeeds!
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

    def test_v11_structural_validation_canonical_casefold_and_unhashable_json_safety(self) -> None:
        # Fable R3 note: keep duplicated V11_USER_KINDS constant in lockstep with v11_contract!
        self.assertEqual(AE.V11_USER_KINDS, V11C.V11_USER_KINDS)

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
        bad_alias["domains"]["docs"]["entries"]["file"]["/Volumes/Data/Users/alice/x"] = {"state": "absent"}
        with self.assertRaises(AE.MalformedRecordError) as ctx3:
            AE.validate_goal_file_basics(bad_alias, KEY_HOST)
        self.assertEqual(ctx3.exception.code, "darwin_alias")

        # 4. Fable M3: U+0390 vs U+03AA + U+0301 collide under darwin_norm_key & validate_v11_goal_structure!
        self.assertEqual(
            V11C.darwin_norm_key("/Users/alice/Documents/\u0390"),
            V11C.darwin_norm_key("/Users/alice/Documents/\u03aa\u0301"),
        )
        dup_apfs = _base_v11_goal(11)
        dup_apfs["domains"]["docs"]["entries"]["file"]["/Users/alice/Documents/\u0390"] = {"state": "absent"}
        dup_apfs["domains"]["docs"]["entries"]["file"]["/Users/alice/Documents/\u03aa\u0301"] = {"state": "absent"}
        with self.assertRaises(AE.MalformedRecordError) as ctx4:
            AE.validate_goal_file_basics(dup_apfs, KEY_HOST)
        self.assertEqual(ctx4.exception.code, "duplicate_managed_path")

        # 5. Astra M3: missing required device-trust buckets refused!
        missing_trust = _base_v11_goal(11)
        del missing_trust["domains"]["device-trust"]["entries"]["policy-tree"]
        with self.assertRaises(AE.MalformedRecordError) as ctx5:
            AE.validate_goal_file_basics(missing_trust, KEY_HOST)
        self.assertEqual(ctx5.exception.code, "missing_trust_kinds")

        # 6. Astra L1 / Fable L1: unhashable JSON values (list/dict) produce structured errors, NEVER TypeError/AttributeError!
        bad_unhash = _base_v11_goal(11)
        bad_unhash["domains"]["docs"]["entries"]["file"]["/Users/alice/Documents/notes.txt"]["conflict_policy"] = []
        errs = V11C.validate_v11_goal_structure(bad_unhash)
        self.assertTrue(any(code == "invalid_conflict_policy" for code, _ in errs))

        bad_nested = {"domains": {"device-trust": []}}
        self.assertIsNone(V11C.extract_supervisor_name(bad_nested))
        errs2 = V11C.validate_v11_goal_structure(bad_nested)
        self.assertTrue(errs2)

        # 7. Astra R2 M2 + L1: local_yes_required->owner, null trust buckets, legacy body rules, top-level keys!
        no_owner = _base_v11_goal(11)
        no_owner["domains"]["device-trust"]["entries"]["advisor-key"] = {
            KEY_COVERED: {"role": "covered-signer", "state": "present"}
        }
        self.assertTrue(
            any(c == "missing_required_owner_key" for c, _ in V11C.validate_v11_goal_structure(no_owner))
        )

        for bucket in ("policy-tree", "trust-policy", "agent", "supervisor", "advisor-key"):
            null_b = _base_v11_goal(11)
            null_b["domains"]["device-trust"]["entries"][bucket] = None
            errs_n = V11C.validate_v11_goal_structure(null_b)
            self.assertTrue(errs_n, f"expected error for null device-trust/{bucket}")

        # Absent/incomplete interlock refused!
        bad_il = _base_v11_goal(11)
        bad_il["domains"]["supervision"] = {
            "coverage": "not-yet-migrated",
            "entries": {"interlock": {"g1": {"state": "absent"}}},
        }
        self.assertTrue(V11C.validate_v11_goal_structure(bad_il))

        # unit-package without writer refused!
        bad_up = _base_v11_goal(11, supervisor="systemd")
        del bad_up["domains"]["docs"]
        bad_up["domains"]["supervision"] = {
            "coverage": "not-yet-migrated",
            "entries": {"unit-package": {"nginx": {"state": "present"}}},
        }
        self.assertTrue(V11C.validate_v11_goal_structure(bad_up))

        # Extra top-level key / bad host / wrong version refused directly by validate_v11_goal_structure!
        bad_top = _base_v11_goal(11)
        bad_top["extra"] = 1
        self.assertTrue(
            any(c == "invalid_goal_top_level_keys" for c, _ in V11C.validate_v11_goal_structure(bad_top))
        )

    def test_legacy_four_file_v9_bundle_imports_and_runs_without_v11_contract(self) -> None:
        # Astra R2 M4: isolated 4-file v9 verifier bundle (without v11_contract.py) MUST still
        # import approval_enforce.py & tuf_release.py cleanly for v9, and fail closed on v11!
        import shutil
        import subprocess

        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            for name in ("tendcf_validate.py", "approval_enforce.py", "tuf_release.py", "projector.py"):
                shutil.copy2(REPO / "tools" / name, td_path / name)
            probe = (
                "import importlib.util, pathlib, sys\n"
                "td = pathlib.Path(sys.argv[1])\n"
                "def load(n, f):\n"
                "    s = importlib.util.spec_from_file_location(n, td / f)\n"
                "    m = importlib.util.module_from_spec(s); sys.modules[n] = m; s.loader.exec_module(m); return m\n"
                "ae = load('_p_ae', 'approval_enforce.py')\n"
                "tuf = load('_p_tuf', 'tuf_release.py')\n"
                "host = 'ed25519:' + '11'*32\n"
                "v9 = {'schema_version': 9, 'host': host, 'domains': {'device-trust': {'coverage': 'comprehensive', 'entries': {"
                "'agent': {'tendcf-agent': {'sha256': 'sha256:' + '22'*32, 'state': 'present', 'version': '0.1.0'}},"
                "'policy-tree': {'tree': {'sha256': 'sha256:' + '33'*32, 'state': 'present'}},"
                "'supervisor': {'host': {'name': 'launchd', 'state': 'present'}},"
                "'trust-policy': {'consent': {'local_yes_required': False, 'state': 'present', 'tier': 'operator'}}}}}}\n"
                "ae.validate_goal_file_basics(v9, host)\n"
                "v11 = dict(v9, schema_version=11)\n"
                "try:\n"
                "    ae.validate_goal_file_basics(v11, host)\n"
                "    raise SystemExit('expected missing_v11_contract')\n"
                "except ae.MalformedRecordError as e:\n"
                "    assert e.code == 'missing_v11_contract', e.code\n"
                "print('FOUR_FILE_V9_OK')\n"
            )
            r = subprocess.run(
                [sys.executable, "-I", "-S", "-W", "error", "-c", probe, str(td_path)],
                capture_output=True,
                text=True,
            )
            self.assertEqual(r.returncode, 0, f"stdout={r.stdout}\nstderr={r.stderr}")
            self.assertIn("FOUR_FILE_V9_OK", r.stdout)


if __name__ == "__main__":
    unittest.main()
