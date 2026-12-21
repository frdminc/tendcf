"""Hermetic pure-stdlib unit tests (`python3 -I -S -W error`) for Stage 9 peer pull (`tools/peer_pull.py`).

Covers:
  - D50 core invariant ("Delivery never authorizes"): zero approval/consent flags,
    zero HWM advancement, zero `host_specific.json` writes, strict disjointness
    between staging and live state, and orthogonality of transport allowlists vs TUF trust.
  - Full TUF content-check handshake (2-of-3 offline root, in-band N->N+1 root rotation,
    expiry at explicit `now_utc`, rollback/equivocation against read-only local floor,
    revocation, pinned `host_id`/`host_key`, `policy-tree.tar` pin, Schema v9 & v11 blobs/trees).
  - Multi-peer hostile-peer failover (unreachable, unlisted, fingerprint mismatch, tampered
    goal/blob, wrong host_id/host_key, expired timestamp, rolled-back/equivocated targets,
    forged signature, symlink/hardlink/FIFO, oversized payload, file-count cap, tar attacks).
  - All-peers-hostile fail-closed with zero live state mutation and zero leftover temp dirs.
  - L6 diagnostic sanitization (zero echoed peer payload/exception bytes).
  - Standalone CLI (`python3 -I -S tools/peer_pull.py pull|verify-bundle`).
"""

from __future__ import annotations

import concurrent.futures
import datetime
import hashlib
import importlib.util
import io
import json
import os
import stat
import subprocess
import sys
import tarfile
import tempfile
import threading
import unittest
from pathlib import Path
from typing import Any, Sequence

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


TUF = _load("_test_peer_pull_tuf", REPO / "tools" / "tuf_release.py")
PEER_PULL = _load("_test_peer_pull_mod", REPO / "tools" / "peer_pull.py")
ED_SIGNER = _load("_test_peer_pull_ed_signer", REPO / "tests" / "approval" / "_ed25519_test_signer.py")

NOW = datetime.datetime(2026, 12, 18, 12, 0, 0, tzinfo=datetime.timezone.utc)


def _fresh_ed25519() -> tuple[Any, str, bytes]:
    """Generate an ephemeral Ed25519 signer at runtime (zero static credential literals)."""
    seed_bytes = os.urandom(32)
    pub = ED_SIGNER.public_key_from_seed(seed_bytes)
    kid = "ed25519:" + pub.hex()
    signer = TUF.CallbackSigner(kid, lambda msg, s=seed_bytes: ED_SIGNER.sign(s, msg))
    return signer, kid, pub


def _default_custom(release_version: int, *, revoked_versions: list[int] | None = None) -> dict[str, Any]:
    out: dict[str, Any] = {
        "break_glass": False,
        "ceremony_marker_id": None,
        "gate_tools_tendcf_rev": "a" * 40,
        "job_a_run_id": f"gha-1000-{release_version}",
        "job_b_prime_run_id": f"gha-2000-{release_version}",
        "plugin_set": {"in_tree": ["launchd", "yaml"], "out_of_tree": []},
        "release_number": release_version,
        "signer_backend": "ci-env-secret",
        "signer_path": "job-b-ci",
        "site_lock_sha256": "sha256:" + "11" * 32,
        "site_private_commit": "2" * 40,
        "site_private_tree": "3" * 40,
        "site_repo": "https://example.invalid/site-private",
        "tendcf_rev": "a" * 40,
        "tendcf_tree": "b" * 40,
    }
    if revoked_versions is not None:
        out["revoked_versions"] = list(revoked_versions)
    return out


def _make_v11_goal(
    *,
    host_kid: str,
    owner_kid: str,
    policy_hex: str,
    blob_hex: str,
    blob_len: int,
    tree_hex: str,
    tree_len: int,
) -> dict[str, Any]:
    return {
        "schema_version": 11,
        "host": host_kid,
        "domains": {
            "device-trust": {
                "coverage": "comprehensive",
                "entries": {
                    "advisor-key": {
                        owner_kid: {"role": "owner", "state": "present"},
                    },
                    "agent": {
                        "tendcf-agent": {
                            "sha256": "sha256:" + "44" * 32,
                            "state": "present",
                            "version": "ops-v1.0.0",
                        }
                    },
                    "policy-tree": {
                        "tree": {
                            "sha256": f"sha256:{policy_hex}",
                            "state": "present",
                        }
                    },
                    "supervisor": {"host": {"name": "launchd", "state": "present"}},
                    "trust-policy": {
                        "consent": {
                            "local_yes_required": True,
                            "state": "present",
                            "tier": "consented",
                        }
                    },
                },
            },
            "ade": {
                "coverage": "comprehensive",
                "entries": {
                    "artifact-tree": {
                        "skills": {
                            "state": "present",
                            "sha256": f"sha256:{tree_hex}",
                            "file_count": 1,
                            "total_bytes": tree_len,
                        }
                    },
                    "file": {
                        "/Users/alice/Documents/tool.sh": {
                            "bundle": "ade-docs",
                            "conflict_policy": "refuse",
                            "content": {"blob": {"sha256": f"sha256:{blob_hex}", "size_bytes": blob_len}},
                            "group": "staff",
                            "mode": "0755",
                            "owner": "alice",
                            "state": "present",
                        }
                    },
                    "symlink": {
                        "/Users/alice/Documents/skill-link": {
                            "bundle": "ade-docs",
                            "conflict_policy": "refuse",
                            "group": "staff",
                            "owner": "alice",
                            "state": "present",
                            "target": {"relpath": "SKILL.md", "tree": "skills"},
                        }
                    },
                },
            },
        },
    }


def _make_v9_goal(*, host_kid: str, owner_kid: str, policy_hex: str) -> dict[str, Any]:
    return {
        "schema_version": 9,
        "host": host_kid,
        "domains": {
            "device-trust": {
                "coverage": "comprehensive",
                "entries": {
                    "advisor-key": {
                        owner_kid: {"role": "owner", "state": "present"},
                    },
                    "agent": {
                        "tendcf-agent": {
                            "sha256": "sha256:" + "44" * 32,
                            "state": "present",
                            "version": "ops-v1.0.0",
                        }
                    },
                    "policy-tree": {
                        "tree": {
                            "sha256": f"sha256:{policy_hex}",
                            "state": "present",
                        }
                    },
                    "supervisor": {"host": {"name": "launchd", "state": "present"}},
                    "trust-policy": {
                        "consent": {
                            "local_yes_required": True,
                            "state": "present",
                            "tier": "consented",
                        }
                    },
                },
            },
        },
    }


def _build_tar_from_dir(src_dir: Path, dst_tar: Path, *, include_root_bytes: bytes | None = None) -> None:
    entries: list[tuple[str, bytes]] = []
    if include_root_bytes is not None:
        entries.append(("root.json", include_root_bytes))
    for dirpath, _dirnames, filenames in os.walk(src_dir):
        for fname in filenames:
            full = Path(dirpath) / fname
            rel = full.relative_to(src_dir).as_posix()
            # Skip versioned targets/snapshot copies; keep canonical TUF bundle layout.
            if rel.endswith(".targets.json") or rel.endswith(".snapshot.json"):
                continue
            entries.append((rel, full.read_bytes()))
    entries.sort(key=lambda item: item[0])
    with tarfile.open(dst_tar, mode="w", format=tarfile.USTAR_FORMAT) as tf:
        for arcname, data in entries:
            info = tarfile.TarInfo(name=arcname)
            info.type = tarfile.REGTYPE
            info.mode = 0o644
            info.mtime = 0
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))


class _ReleaseFixtureMixin:
    """Helper mixin creating ephemeral TUF-signed release mirrors."""

    def _init_keys(self) -> None:
        # 2-of-3 offline root threshold + distinct online role signers.
        self.root_s1, self.root_id1, _ = _fresh_ed25519()
        self.root_s2, self.root_id2, _ = _fresh_ed25519()
        self.root_s3, self.root_id3, _ = _fresh_ed25519()
        self.tgt_s, self.tgt_id, _ = _fresh_ed25519()
        self.snap_s, self.snap_id, _ = _fresh_ed25519()
        self.ts_s, self.ts_id, _ = _fresh_ed25519()
        _, self.host_kid, _ = _fresh_ed25519()
        _, self.other_host_kid, _ = _fresh_ed25519()
        _, self.owner_kid, _ = _fresh_ed25519()
        self.host_id = "mac-workstation-1"

        self.root_v1_bytes = TUF.build_root_metadata(
            version=1,
            expires=NOW + datetime.timedelta(days=365),
            roles={
                "root": TUF.TufRoleSpec(keyids=(self.root_id1, self.root_id2, self.root_id3), threshold=2),
                "targets": TUF.TufRoleSpec(keyids=(self.tgt_id,), threshold=1),
                "snapshot": TUF.TufRoleSpec(keyids=(self.snap_id,), threshold=1),
                "timestamp": TUF.TufRoleSpec(keyids=(self.ts_id,), threshold=1),
            },
            signers=[self.root_s1, self.root_s2],
        )

    def _build_signed_mirror(
        self,
        mirror_dir: Path,
        *,
        release_version: int = 1,
        host_id: str | None = None,
        host_kid: str | None = None,
        schema_version: int = 11,
        blob_payload: bytes | None = None,
        tree_payload: bytes | None = None,
        policy_payload: bytes | None = None,
        previous_hwm: Any = None,
        now: datetime.datetime = NOW,
        timestamp_ttl_seconds: int = 6 * 3600,
        snapshot_ttl_seconds: int = 24 * 3600,
        targets_ttl_seconds: int = 7 * 24 * 3600,
        root_bytes: bytes | None = None,
        tgt_signers: Sequence[Any] | None = None,
        snap_signers: Sequence[Any] | None = None,
        ts_signers: Sequence[Any] | None = None,
        revoked_in_custom: list[int] | None = None,
    ) -> Any:
        mirror_dir.mkdir(parents=True, exist_ok=True)
        hid = host_id or self.host_id
        hkid = host_kid or self.host_kid
        pol_b = policy_payload if policy_payload is not None else f"policy-tree-v{release_version}".encode("utf-8")
        blob_b = blob_payload if blob_payload is not None else f"#!/bin/sh\necho release-{release_version}\n".encode("utf-8")
        tree_b = tree_payload if tree_payload is not None else f"artifact-tree-v{release_version}".encode("utf-8")

        pol_hex = hashlib.sha256(pol_b).hexdigest()
        blob_hex = hashlib.sha256(blob_b).hexdigest()
        tree_hex = hashlib.sha256(tree_b).hexdigest()

        if schema_version == 11:
            goal_doc = _make_v11_goal(
                host_kid=hkid,
                owner_kid=self.owner_kid,
                policy_hex=pol_hex,
                blob_hex=blob_hex,
                blob_len=len(blob_b),
                tree_hex=tree_hex,
                tree_len=len(tree_b),
            )
        else:
            goal_doc = _make_v9_goal(host_kid=hkid, owner_kid=self.owner_kid, policy_hex=pol_hex)
        goal_bytes = TUF.jcs_bytes(goal_doc)

        def _write(rel: str, data: bytes) -> tuple[int, str]:
            p = mirror_dir / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(data)
            return len(data), hashlib.sha256(data).hexdigest()

        digests: dict[str, tuple[int, str]] = {
            "targets/policy-tree.tar": _write("targets/policy-tree.tar", pol_b),
            f"targets/{hid}.goal.json": _write(f"targets/{hid}.goal.json", goal_bytes),
        }
        if schema_version == 11:
            digests[f"targets/blobs/sha256-{blob_hex}"] = _write(f"targets/blobs/sha256-{blob_hex}", blob_b)
            digests[f"targets/trees/sha256-{tree_hex}.tar"] = _write(f"targets/trees/sha256-{tree_hex}.tar", tree_b)

        return TUF.build_and_sign_tuf_release(
            trusted_root_bytes=root_bytes or self.root_v1_bytes,
            release_dir=mirror_dir,
            target_digests=digests,
            custom=_default_custom(release_version, revoked_versions=revoked_in_custom),
            release_version=release_version,
            targets_signers=tgt_signers or [self.tgt_s],
            snapshot_signers=snap_signers or [self.snap_s],
            timestamp_signers=ts_signers or [self.ts_s],
            previous_hwm=previous_hwm,
            targets_ttl_seconds=targets_ttl_seconds,
            snapshot_ttl_seconds=snapshot_ttl_seconds,
            timestamp_ttl_seconds=timestamp_ttl_seconds,
            now=now,
        )


class TestPeerPullHappyPathAndD50(unittest.TestCase, _ReleaseFixtureMixin):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.base = Path(self._tmp.name)
        self._init_keys()

    def test_single_peer_pull_stages_atomically_and_idempotent_repull_is_up_to_date(self) -> None:
        mirror = self.base / "peer-honest"
        self._build_signed_mirror(mirror, release_version=1)
        staging_dir = self.base / "staging"

        peer = PEER_PULL.DirectoryPeerSource("peer-alpha", mirror)
        res1 = PEER_PULL.pull_from_peers(
            [peer],
            trusted_root_bytes=self.root_v1_bytes,
            host_id=self.host_id,
            expected_host_key=self.host_kid,
            staging_dir=staging_dir,
            now_utc=NOW,
        )

        self.assertEqual(res1.status, "staged")
        self.assertTrue(res1.delivery_only)
        self.assertEqual(res1.peer_id, "peer-alpha")
        self.assertEqual(res1.release_version, 1)
        self.assertEqual(res1.root_version, 1)
        self.assertEqual(res1.snapshot_version, 1)
        self.assertEqual(res1.timestamp_version, 1)
        self.assertEqual(res1.host_key, self.host_kid)
        self.assertEqual(len(res1.required_content_targets), 2)
        self.assertIsNotNone(res1.staged_dir)
        self.assertIsNotNone(res1.receipt_path)
        staged_path = Path(res1.staged_dir)  # type: ignore[arg-type]

        # Enforce private permissions: 0o700 dirs, 0o600 files.
        self.assertEqual(stat.S_IMODE(os.lstat(staging_dir).st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(os.lstat(staged_path).st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(os.lstat(staged_path / "targets").st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(os.lstat(staged_path / "targets.json").st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(os.lstat(res1.receipt_path).st_mode), 0o600)  # type: ignore[arg-type]

        # Independent re-verification of staged candidate with tools/tuf_release.py passes!
        tuf_check = TUF.verify_tuf_release(
            trusted_root_bytes=self.root_v1_bytes,
            timestamp_bytes=(staged_path / "timestamp.json").read_bytes(),
            snapshot_bytes=(staged_path / "snapshot.json").read_bytes(),
            targets_bytes=(staged_path / "targets.json").read_bytes(),
            release_dir=staged_path,
            target_paths=sorted(res1.target_digests.keys()),
            now=NOW,
        )
        self.assertEqual(tuf_check.targets.version, 1)

        # D50: receipt NEVER sets any approval/consent/apply flag.
        receipt_doc = res1.to_dict()
        forbidden_fields = {
            "approved",
            "consent",
            "consent_granted",
            "approval_record",
            "standing_grant",
            "auto_apply",
            "authorized",
        }
        self.assertTrue(forbidden_fields.isdisjoint(receipt_doc.keys()))
        self.assertTrue(receipt_doc["delivery_only"])

        # Idempotent re-pull -> status == "up-to-date" without rewriting staged candidate!
        receipt_mtime_before = os.lstat(res1.receipt_path).st_mtime_ns  # type: ignore[arg-type]
        res2 = PEER_PULL.pull_from_peers(
            [peer],
            trusted_root_bytes=self.root_v1_bytes,
            host_id=self.host_id,
            expected_host_key=self.host_kid,
            staging_dir=staging_dir,
            now_utc=NOW,
        )
        self.assertEqual(res2.status, "up-to-date")
        self.assertEqual(res2.peer_id, "peer-alpha")
        self.assertEqual(res2.staged_dir, res1.staged_dir)
        self.assertEqual(os.lstat(res1.receipt_path).st_mtime_ns, receipt_mtime_before)  # type: ignore[arg-type]

        # If staged file is tampered on disk, next pull detects corruption and cleanly re-stages!
        goal_staged = staged_path / "targets" / f"{self.host_id}.goal.json"
        goal_staged.write_bytes(b"{}")
        res3 = PEER_PULL.pull_from_peers(
            [peer],
            trusted_root_bytes=self.root_v1_bytes,
            host_id=self.host_id,
            expected_host_key=self.host_kid,
            staging_dir=staging_dir,
            now_utc=NOW,
        )
        self.assertEqual(res3.status, "staged")
        self.assertNotEqual(res3.staged_dir, res1.staged_dir)
        # Old tampered candidate was pruned -> exactly 1 candidate dir remains, zero .tmp dirs!
        cand_entries = os.listdir(staging_dir / "candidates")
        self.assertEqual(len(cand_entries), 1)
        self.assertFalse(any(e.startswith(".tmp-") for e in cand_entries))

    def test_d50_never_advances_hwm_never_writes_host_specific_or_approvals(self) -> None:
        live_state = self.base / "live-state"
        live_state.mkdir(mode=0o700)
        staging_dir = self.base / "staging"

        # Seed committed v1 in live_state (read-only hwm.json + sentinel host_specific.json).
        m1 = self.base / "m1"
        v1 = self._build_signed_mirror(m1, release_version=1)
        hwm_path = live_state / "hwm.json"
        hwm_bytes_before = TUF.jcs_bytes(v1.next_high_water_mark.to_dict())
        hwm_path.write_bytes(hwm_bytes_before)
        host_spec_path = live_state / "host_specific.json"
        host_spec_before = b'{"committed_generation":1}'
        host_spec_path.write_bytes(host_spec_before)

        # Peer serves newer v2.
        m2 = self.base / "m2"
        self._build_signed_mirror(m2, release_version=2, previous_hwm=v1.next_high_water_mark)

        res = PEER_PULL.pull_from_peers(
            [PEER_PULL.DirectoryPeerSource("peer-v2", m2)],
            trusted_root_bytes=self.root_v1_bytes,
            host_id=self.host_id,
            expected_host_key=self.host_kid,
            staging_dir=staging_dir,
            hwm_path=hwm_path,
            now_utc=NOW,
        )
        self.assertEqual(res.status, "staged")
        self.assertEqual(res.release_version, 2)

        # Verify ZERO mutation of live_state: hwm.json unchanged, no lockfile, no host_specific change, no approvals!
        self.assertEqual(hwm_path.read_bytes(), hwm_bytes_before)
        self.assertEqual(host_spec_path.read_bytes(), host_spec_before)
        self.assertEqual(sorted(os.listdir(live_state)), ["host_specific.json", "hwm.json"])

        # Re-pulling v1 against v1 HWM returns up-to-date and does not write live_state.
        staging_dir_2 = self.base / "staging-empty"
        res_same = PEER_PULL.pull_from_peers(
            [PEER_PULL.DirectoryPeerSource("peer-v1", m1)],
            trusted_root_bytes=self.root_v1_bytes,
            host_id=self.host_id,
            expected_host_key=self.host_kid,
            staging_dir=staging_dir_2,
            hwm_path=hwm_path,
            now_utc=NOW,
        )
        self.assertEqual(res_same.status, "up-to-date")
        self.assertIsNone(res_same.staged_dir)
        self.assertFalse(staging_dir_2.exists())
        self.assertEqual(hwm_path.read_bytes(), hwm_bytes_before)

    def test_d50_refuses_staging_into_live_state_directory(self) -> None:
        live_state = self.base / "live-state"
        live_state.mkdir(mode=0o700)
        (live_state / "host_specific.json").write_bytes(b"{}")
        mirror = self.base / "mirror"
        self._build_signed_mirror(mirror, release_version=1)

        with self.assertRaises(PEER_PULL.PeerPolicyError):
            PEER_PULL.pull_from_peers(
                [PEER_PULL.DirectoryPeerSource("p1", mirror)],
                trusted_root_bytes=self.root_v1_bytes,
                host_id=self.host_id,
                staging_dir=live_state,
                now_utc=NOW,
            )

    def test_v9_goal_and_schema_ceiling_enforcement(self) -> None:
        m_v9 = self.base / "mirror-v9"
        self._build_signed_mirror(m_v9, release_version=1, schema_version=9)
        m_v11 = self.base / "mirror-v11"
        self._build_signed_mirror(m_v11, release_version=1, schema_version=11)

        # v9 succeeds under max_schema_version=9.
        res_v9 = PEER_PULL.pull_from_peers(
            [PEER_PULL.DirectoryPeerSource("p-v9", m_v9)],
            trusted_root_bytes=self.root_v1_bytes,
            host_id=self.host_id,
            expected_host_key=self.host_kid,
            staging_dir=self.base / "stage-v9",
            max_schema_version=9,
            now_utc=NOW,
        )
        self.assertEqual(res_v9.status, "staged")
        self.assertEqual(res_v9.required_content_targets, ())

        # v11 fails closed under max_schema_version=9.
        res_refused = PEER_PULL.pull_from_peers(
            [PEER_PULL.DirectoryPeerSource("p-v11", m_v11)],
            trusted_root_bytes=self.root_v1_bytes,
            host_id=self.host_id,
            expected_host_key=self.host_kid,
            staging_dir=self.base / "stage-v11-blocked",
            max_schema_version=9,
            now_utc=NOW,
        )
        self.assertEqual(res_refused.status, "failed")
        self.assertEqual(res_refused.attempts[0].code, "schema_version_above_ceiling")


class TestHostilePeerFailover(unittest.TestCase, _ReleaseFixtureMixin):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.base = Path(self._tmp.name)
        self._init_keys()
        self.honest_dir = self.base / "honest-peer"
        self.honest_v1 = self._build_signed_mirror(self.honest_dir, release_version=1)
        self.honest_fp = "sha256:" + hashlib.sha256(b"honest-transport-identity").hexdigest()

    def _assert_failover_to_honest(
        self,
        hostile_peer: Any,
        *,
        expected_code: str,
        policy: Any = None,
        local_floor: Any = None,
        honest_dir: Path | None = None,
        revoked_versions: Sequence[int] = (),
        expected_version: int = 1,
    ) -> Any:
        staging_dir = self.base / f"staging-{expected_code}-{os.urandom(3).hex()}"
        honest = PEER_PULL.DirectoryPeerSource(
            "peer-honest",
            honest_dir or self.honest_dir,
            transport_fingerprint=self.honest_fp,
        )
        res = PEER_PULL.pull_from_peers(
            [hostile_peer, honest],
            trusted_root_bytes=self.root_v1_bytes,
            host_id=self.host_id,
            expected_host_key=self.host_kid,
            staging_dir=staging_dir,
            local_floor=local_floor,
            policy=policy,
            revoked_versions=revoked_versions,
            now_utc=NOW,
        )
        self.assertEqual(res.status, "staged", f"expected failover staging for {expected_code}, got {res.attempts}")
        self.assertEqual(res.peer_id, "peer-honest")
        self.assertEqual(res.release_version, expected_version)
        self.assertEqual(len(res.attempts), 2)
        self.assertEqual(res.attempts[0].code, expected_code)
        self.assertEqual(res.attempts[1].outcome, "staged")
        # Zero leftover temp dirs.
        cand_names = os.listdir(staging_dir / "candidates")
        self.assertEqual(len(cand_names), 1)
        self.assertFalse(any(n.startswith(".tmp-") for n in cand_names))
        return res

    def test_failover_unreachable_peer(self) -> None:
        missing = PEER_PULL.DirectoryPeerSource("peer-missing", self.base / "does-not-exist")
        self._assert_failover_to_honest(missing, expected_code="peer_unreachable")

    def test_failover_unlisted_peer_and_fingerprint_mismatch(self) -> None:
        unlisted_dir = self.base / "unlisted"
        self._build_signed_mirror(unlisted_dir, release_version=1)
        policy = PEER_PULL.PeerPolicy(
            allowed_peer_ids=frozenset({"peer-honest"}),
            pinned_fingerprints={"peer-honest": self.honest_fp},
            require_allowlist=True,
            require_fingerprint=True,
        )
        unlisted = PEER_PULL.DirectoryPeerSource("peer-stranger", unlisted_dir, transport_fingerprint=self.honest_fp)
        self._assert_failover_to_honest(unlisted, expected_code="peer_not_allowed", policy=policy)

        # Allowed peer_id but wrong transport fingerprint!
        bad_fp = "sha256:" + hashlib.sha256(b"wrong-transport-identity").hexdigest()
        policy2 = PEER_PULL.PeerPolicy(
            allowed_peer_ids=frozenset({"peer-bad-fp", "peer-honest"}),
            pinned_fingerprints={"peer-bad-fp": self.honest_fp, "peer-honest": self.honest_fp},
            require_allowlist=True,
            require_fingerprint=True,
        )
        bad_fp_peer = PEER_PULL.DirectoryPeerSource("peer-bad-fp", unlisted_dir, transport_fingerprint=bad_fp)
        self._assert_failover_to_honest(bad_fp_peer, expected_code="peer_fingerprint_mismatch", policy=policy2)

    def test_failover_tampered_goal_bytes_and_tampered_blob(self) -> None:
        # 1. Tampered goal bytes (same length, flipped byte -> target_hash_mismatch).
        m_goal = self.base / "tampered-goal"
        self._build_signed_mirror(m_goal, release_version=1)
        gpath = m_goal / "targets" / f"{self.host_id}.goal.json"
        raw = bytearray(gpath.read_bytes())
        raw[-2] = ord(" ") if raw[-2] != ord(" ") else ord("}")
        gpath.write_bytes(bytes(raw))
        self._assert_failover_to_honest(
            PEER_PULL.DirectoryPeerSource("peer-tampered-goal", m_goal),
            expected_code="target_hash_mismatch",
        )

        # 2. Tampered v11 blob bytes.
        m_blob = self.base / "tampered-blob"
        self._build_signed_mirror(m_blob, release_version=1)
        blobs_dir = m_blob / "targets" / "blobs"
        blob_file = next(blobs_dir.iterdir())
        bdata = bytearray(blob_file.read_bytes())
        bdata[0] ^= 0x01
        blob_file.write_bytes(bytes(bdata))
        self._assert_failover_to_honest(
            PEER_PULL.DirectoryPeerSource("peer-tampered-blob", m_blob),
            expected_code="target_hash_mismatch",
        )

    def test_failover_wrong_host_id_and_wrong_host_key(self) -> None:
        # 1. Release built only for another host_id.
        m_other_id = self.base / "wrong-host-id"
        self._build_signed_mirror(m_other_id, release_version=1, host_id="other-device")
        self._assert_failover_to_honest(
            PEER_PULL.DirectoryPeerSource("peer-wrong-host-id", m_other_id),
            expected_code="host_target_missing",
        )

        # 2. Release has targets/<host_id>.goal.json, but goal.host carries another host's key!
        m_other_key = self.base / "wrong-host-key"
        self._build_signed_mirror(m_other_key, release_version=1, host_id=self.host_id, host_kid=self.other_host_kid)
        self._assert_failover_to_honest(
            PEER_PULL.DirectoryPeerSource("peer-wrong-host-key", m_other_key),
            expected_code="host_key_mismatch",
        )

    def test_failover_expired_timestamp(self) -> None:
        m_exp = self.base / "expired-ts"
        past = NOW - datetime.timedelta(hours=12)
        self._build_signed_mirror(m_exp, release_version=1, now=past, timestamp_ttl_seconds=3600)
        self._assert_failover_to_honest(
            PEER_PULL.DirectoryPeerSource("peer-expired", m_exp),
            expected_code="metadata_expired",
        )

    def test_failover_rolled_back_and_equivocated_targets(self) -> None:
        m_v2 = self.base / "v2"
        v2 = self._build_signed_mirror(m_v2, release_version=2, previous_hwm=self.honest_v1.next_high_water_mark)
        m_v3 = self.base / "v3"
        self._build_signed_mirror(m_v3, release_version=3, previous_hwm=v2.next_high_water_mark)

        floor_v2 = PEER_PULL.LocalStateFloor(hwm=v2.next_high_water_mark)
        # Hostile peer 1 serves stale v1 while floor is v2 -> rollback_detected -> failover to v3.
        self._assert_failover_to_honest(
            PEER_PULL.DirectoryPeerSource("peer-rollback", self.honest_dir),
            expected_code="rollback_detected",
            local_floor=floor_v2,
            honest_dir=m_v3,
            expected_version=3,
        )

        # Hostile peer 1 serves equivocated v2 (same version v2, different signed targets content).
        m_v2_alt = self.base / "v2-alt"
        self._build_signed_mirror(
            m_v2_alt,
            release_version=2,
            previous_hwm=self.honest_v1.next_high_water_mark,
            policy_payload=b"alternate-equivocated-policy-tree",
        )
        self._assert_failover_to_honest(
            PEER_PULL.DirectoryPeerSource("peer-equivocate", m_v2_alt),
            expected_code="equivocation_detected",
            local_floor=floor_v2,
            honest_dir=m_v3,
            expected_version=3,
        )

    def test_failover_forged_signature_even_when_peer_allowlisted(self) -> None:
        # Proves D50: passing transport PeerPolicy allowlist + fingerprint NEVER trusts forged TUF sig!
        rogue_ts, _, _ = _fresh_ed25519()
        m_forged = self.base / "forged-sig"
        self._build_signed_mirror(m_forged, release_version=1)
        # Re-sign timestamp.json with an unauthorized rogue Ed25519 key.
        ts_doc = json.loads((m_forged / "timestamp.json").read_text(encoding="utf-8"))
        forged_ts = TUF.sign_tuf_metadata("timestamp", ts_doc["signed"], [rogue_ts])
        (m_forged / "timestamp.json").write_bytes(forged_ts)

        forged_fp = "sha256:" + hashlib.sha256(b"allowed-but-hostile-transport").hexdigest()
        policy = PEER_PULL.PeerPolicy(
            allowed_peer_ids=frozenset({"peer-forged", "peer-honest"}),
            pinned_fingerprints={"peer-forged": forged_fp, "peer-honest": self.honest_fp},
            require_allowlist=True,
            require_fingerprint=True,
        )
        self._assert_failover_to_honest(
            PEER_PULL.DirectoryPeerSource("peer-forged", m_forged, transport_fingerprint=forged_fp),
            expected_code="signature_invalid",
            policy=policy,
        )

    def test_failover_symlink_hardlink_and_fifo_in_mirror(self) -> None:
        # 1. Symlink escape on goal file.
        m_sym = self.base / "symlink-escape"
        self._build_signed_mirror(m_sym, release_version=1)
        outside = self.base / "outside-file.json"
        outside.write_bytes((m_sym / "targets" / f"{self.host_id}.goal.json").read_bytes())
        gpath = m_sym / "targets" / f"{self.host_id}.goal.json"
        gpath.unlink()
        os.symlink(outside, gpath)
        self._assert_failover_to_honest(
            PEER_PULL.DirectoryPeerSource("peer-symlink", m_sym),
            expected_code="symlink_refused",
        )

        # 2. Hardlink on timestamp.json.
        m_hlink = self.base / "hardlink-mirror"
        self._build_signed_mirror(m_hlink, release_version=1)
        os.link(m_hlink / "timestamp.json", self.base / "hardlink-alias.json")
        self._assert_failover_to_honest(
            PEER_PULL.DirectoryPeerSource("peer-hardlink", m_hlink),
            expected_code="hardlink_refused",
        )

        # 3. FIFO at timestamp.json (must fail closed immediately without blocking!).
        m_fifo = self.base / "fifo-mirror"
        self._build_signed_mirror(m_fifo, release_version=1)
        (m_fifo / "timestamp.json").unlink()
        os.mkfifo(m_fifo / "timestamp.json")
        self._assert_failover_to_honest(
            PEER_PULL.DirectoryPeerSource("peer-fifo", m_fifo),
            expected_code="non_regular_file",
        )

    def test_failover_oversized_payload_and_file_count_cap(self) -> None:
        # Oversized payload on peer 1 (large blob exceeding max_bundle_bytes).
        m_big = self.base / "oversized"
        self._build_signed_mirror(m_big, release_version=1, blob_payload=b"X" * 40000)
        tight_policy = PEER_PULL.PeerPolicy(max_bundle_bytes=16384, max_files=32)
        self._assert_failover_to_honest(
            PEER_PULL.DirectoryPeerSource("peer-big", m_big),
            expected_code="bundle_size_cap_exceeded",
            policy=tight_policy,
        )

        # File-count cap: v11 bundle needs 7 files (3 meta + goal + policy + blob + tree),
        # while a v9 bundle needs only 5 files! Cap at max_files=6 rejects v11 and accepts v9!
        m_v9 = self.base / "small-v9"
        self._build_signed_mirror(m_v9, release_version=1, schema_version=9)
        tight_files_policy = PEER_PULL.PeerPolicy(max_files=6)
        self._assert_failover_to_honest(
            PEER_PULL.DirectoryPeerSource("peer-too-many-files", self.honest_dir),
            expected_code="file_count_cap_exceeded",
            policy=tight_files_policy,
            honest_dir=m_v9,
        )

    def test_failover_revoked_version(self) -> None:
        m_v2 = self.base / "v2-unrevoked"
        self._build_signed_mirror(m_v2, release_version=2, previous_hwm=self.honest_v1.next_high_water_mark)
        self._assert_failover_to_honest(
            PEER_PULL.DirectoryPeerSource("peer-revoked-v1", self.honest_dir),
            expected_code="version_revoked",
            honest_dir=m_v2,
            revoked_versions=(1,),
            expected_version=2,
        )

    def test_lagging_up_to_date_peer_advances_from_fresher_peer_or_falls_back(self) -> None:
        m_v2 = self.base / "v2-fresh"
        self._build_signed_mirror(m_v2, release_version=2, previous_hwm=self.honest_v1.next_high_water_mark)
        floor_v1 = PEER_PULL.LocalStateFloor(hwm=self.honest_v1.next_high_water_mark)

        # Peer 1 is valid up-to-date (v1), Peer 2 has newer v2 -> stages v2!
        res = PEER_PULL.pull_from_peers(
            [
                PEER_PULL.DirectoryPeerSource("peer-lagging", self.honest_dir),
                PEER_PULL.DirectoryPeerSource("peer-fresh", m_v2),
            ],
            trusted_root_bytes=self.root_v1_bytes,
            host_id=self.host_id,
            expected_host_key=self.host_kid,
            staging_dir=self.base / "stage-advance",
            local_floor=floor_v1,
            now_utc=NOW,
        )
        self.assertEqual(res.status, "staged")
        self.assertEqual(res.peer_id, "peer-fresh")
        self.assertEqual(res.release_version, 2)
        self.assertEqual(res.attempts[0].outcome, "up-to-date")
        self.assertEqual(res.attempts[1].outcome, "staged")

        # Peer 1 is valid up-to-date (v1), Peer 2 is unreachable -> returns up-to-date from Peer 1!
        res2 = PEER_PULL.pull_from_peers(
            [
                PEER_PULL.DirectoryPeerSource("peer-lagging", self.honest_dir),
                PEER_PULL.DirectoryPeerSource("peer-down", self.base / "missing-dir"),
            ],
            trusted_root_bytes=self.root_v1_bytes,
            host_id=self.host_id,
            expected_host_key=self.host_kid,
            staging_dir=self.base / "stage-fallback-utd",
            local_floor=floor_v1,
            now_utc=NOW,
        )
        self.assertEqual(res2.status, "up-to-date")
        self.assertEqual(res2.peer_id, "peer-lagging")
        self.assertEqual(len(res2.attempts), 2)
        self.assertEqual(res2.attempts[1].code, "peer_unreachable")

    def test_all_peers_hostile_fails_closed_with_zero_state_mutation_and_zero_temp_dirs(self) -> None:
        m_exp = self.base / "all-exp"
        self._build_signed_mirror(m_exp, release_version=1, now=NOW - datetime.timedelta(days=2), timestamp_ttl_seconds=3600)
        m_wrong = self.base / "all-wrong"
        self._build_signed_mirror(
            m_wrong,
            release_version=2,
            previous_hwm=self.honest_v1.next_high_water_mark,
            host_id="wrong-host",
        )

        stage_parent = self.base / "clean-parent"
        stage_parent.mkdir(mode=0o700)
        staging_dir = stage_parent / "staging"
        live_dir = self.base / "live-untouched"
        live_dir.mkdir(mode=0o700)
        hwm_path = live_dir / "hwm.json"
        hwm_orig = TUF.jcs_bytes(self.honest_v1.next_high_water_mark.to_dict())
        hwm_path.write_bytes(hwm_orig)

        res = PEER_PULL.pull_from_peers(
            [
                PEER_PULL.DirectoryPeerSource("p1-missing", self.base / "nope"),
                PEER_PULL.DirectoryPeerSource("p2-expired", m_exp),
                PEER_PULL.DirectoryPeerSource("p3-wrong-host", m_wrong),
            ],
            trusted_root_bytes=self.root_v1_bytes,
            host_id=self.host_id,
            expected_host_key=self.host_kid,
            staging_dir=staging_dir,
            hwm_path=hwm_path,
            now_utc=NOW,
        )
        self.assertEqual(res.status, "failed")
        self.assertIsNone(res.peer_id)
        self.assertIsNone(res.staged_dir)
        self.assertIsNone(res.receipt_path)
        self.assertEqual([a.code for a in res.attempts], ["peer_unreachable", "metadata_expired", "host_target_missing"])
        # Zero staging dir created, zero temp dirs left in stage_parent, live hwm.json byte-identical!
        self.assertFalse(staging_dir.exists())
        self.assertEqual(os.listdir(stage_parent), [])
        self.assertEqual(hwm_path.read_bytes(), hwm_orig)
        self.assertEqual(os.listdir(live_dir), ["hwm.json"])


class TestRootRotationTarAndL6Sanitization(unittest.TestCase, _ReleaseFixtureMixin):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.base = Path(self._tmp.name)
        self._init_keys()

    def test_in_band_root_rotation_succeeds_and_unanchored_rotation_rejected(self) -> None:
        new_r1, new_rid1, _ = _fresh_ed25519()
        new_r2, new_rid2, _ = _fresh_ed25519()
        new_tgt, new_tgt_id, _ = _fresh_ed25519()
        new_snap, new_snap_id, _ = _fresh_ed25519()
        new_ts, new_ts_id, _ = _fresh_ed25519()

        roles_v2 = {
            "root": TUF.TufRoleSpec(keyids=(new_rid1, new_rid2), threshold=2),
            "targets": TUF.TufRoleSpec(keyids=(new_tgt_id,), threshold=1),
            "snapshot": TUF.TufRoleSpec(keyids=(new_snap_id,), threshold=1),
            "timestamp": TUF.TufRoleSpec(keyids=(new_ts_id,), threshold=1),
        }
        # Valid v2 root signed by threshold of BOTH v1 (root_s1, root_s2) AND v2 (new_r1, new_r2).
        root_v2_valid = TUF.build_root_metadata(
            version=2,
            expires=NOW + datetime.timedelta(days=365),
            roles=roles_v2,
            signers=[self.root_s1, self.root_s2, new_r1, new_r2],
        )
        # Invalid v2 root signed ONLY by v2 keys (missing v1 root threshold!).
        root_v2_unanchored = TUF.build_root_metadata(
            version=2,
            expires=NOW + datetime.timedelta(days=365),
            roles=roles_v2,
            signers=[new_r1, new_r2],
        )

        m_good = self.base / "rot-good"
        self._build_signed_mirror(
            m_good,
            release_version=1,
            root_bytes=root_v2_valid,
            tgt_signers=[new_tgt],
            snap_signers=[new_snap],
            ts_signers=[new_ts],
        )
        (m_good / "2.root.json").write_bytes(root_v2_valid)

        m_bad = self.base / "rot-bad"
        self._build_signed_mirror(
            m_bad,
            release_version=1,
            root_bytes=root_v2_unanchored,
            tgt_signers=[new_tgt],
            snap_signers=[new_snap],
            ts_signers=[new_ts],
        )
        (m_bad / "2.root.json").write_bytes(root_v2_unanchored)

        res = PEER_PULL.pull_from_peers(
            [
                PEER_PULL.DirectoryPeerSource("peer-bad-rot", m_bad),
                PEER_PULL.DirectoryPeerSource("peer-good-rot", m_good),
            ],
            trusted_root_bytes=self.root_v1_bytes,
            host_id=self.host_id,
            expected_host_key=self.host_kid,
            staging_dir=self.base / "stage-rot",
            now_utc=NOW,
        )
        self.assertEqual(res.status, "staged")
        self.assertEqual(res.peer_id, "peer-good-rot")
        self.assertEqual(res.root_version, 2)
        self.assertEqual(res.attempts[0].code, "signature_invalid")
        self.assertTrue((Path(res.staged_dir) / "2.root.json").is_file())  # type: ignore[arg-type]

    def test_tar_bundle_peer_source_valid_and_hostile_archives(self) -> None:
        mirror = self.base / "tar-src"
        self._build_signed_mirror(mirror, release_version=1)
        good_tar = self.base / "good.tar"
        _build_tar_from_dir(mirror, good_tar, include_root_bytes=self.root_v1_bytes)

        # Hostile tar 1: symlink entry.
        sym_tar = self.base / "symlink.tar"
        with tarfile.open(sym_tar, mode="w", format=tarfile.USTAR_FORMAT) as tf:
            info = tarfile.TarInfo(name="timestamp.json")
            info.type = tarfile.SYMTYPE
            info.linkname = "/etc/passwd"
            tf.addfile(info)

        # Hostile tar 2: path traversal entry.
        trav_tar = self.base / "traversal.tar"
        with tarfile.open(trav_tar, mode="w", format=tarfile.USTAR_FORMAT) as tf:
            payload = b"{}"
            info = tarfile.TarInfo(name="../escape.json")
            info.type = tarfile.REGTYPE
            info.size = len(payload)
            tf.addfile(info, io.BytesIO(payload))

        # Hostile tar 3: duplicate member.
        dup_tar = self.base / "dup.tar"
        with tarfile.open(dup_tar, mode="w", format=tarfile.USTAR_FORMAT) as tf:
            for _ in range(2):
                payload = b"{}"
                info = tarfile.TarInfo(name="timestamp.json")
                info.type = tarfile.REGTYPE
                info.size = len(payload)
                tf.addfile(info, io.BytesIO(payload))

        res = PEER_PULL.pull_from_peers(
            [
                PEER_PULL.TarBundlePeerSource("tar-sym", sym_tar),
                PEER_PULL.TarBundlePeerSource("tar-trav", trav_tar),
                PEER_PULL.TarBundlePeerSource("tar-dup", dup_tar),
                PEER_PULL.TarBundlePeerSource("tar-good", good_tar),
            ],
            trusted_root_bytes=self.root_v1_bytes,
            host_id=self.host_id,
            expected_host_key=self.host_kid,
            staging_dir=self.base / "stage-tar",
            now_utc=NOW,
        )
        self.assertEqual(res.status, "staged")
        self.assertEqual(res.peer_id, "tar-good")
        self.assertEqual(
            [a.code for a in res.attempts[:3]],
            ["symlink_refused", "unsafe_path", "tar_unsafe"],
        )

    def test_l6_sanitized_diagnostics_never_echo_untrusted_peer_bytes(self) -> None:
        sentinel = "SENTINEL_UNTRUSTED_BODY_MARKER_847291"

        class _MaliciousPayloadPeer:
            @property
            def peer_id(self) -> str:
                return "peer-l6-probe"

            @property
            def transport_fingerprint(self) -> str | None:
                return None

            def list_root_updates(self) -> Sequence[str]:
                return ()

            def fetch_file(self, rel_path: str, *, max_bytes: int) -> bytes:
                # Return hostile JSON embedding sentinel in an unexpected key name!
                return json.dumps({sentinel: "bad"}).encode("utf-8")

        class _MaliciousErrorPeer:
            @property
            def peer_id(self) -> str:
                return "peer-l6-exc"

            @property
            def transport_fingerprint(self) -> str | None:
                return None

            def list_root_updates(self) -> Sequence[str]:
                raise RuntimeError(f"internal leak {sentinel} /private/home/user")

            def fetch_file(self, rel_path: str, *, max_bytes: int) -> bytes:
                return b""

        res = PEER_PULL.pull_from_peers(
            [_MaliciousPayloadPeer(), _MaliciousErrorPeer()],
            trusted_root_bytes=self.root_v1_bytes,
            host_id=self.host_id,
            staging_dir=self.base / "stage-l6",
            now_utc=NOW,
        )
        self.assertEqual(res.status, "failed")
        serialized = json.dumps(res.to_dict(), sort_keys=True)
        self.assertNotIn(sentinel, serialized)
        self.assertNotIn("/private/home/user", serialized)

    def test_duplicate_keyid_policy_pin_mismatch_pax_tar_and_numeric_floor(self) -> None:
        mirror = self.base / "extra-honest"
        self._build_signed_mirror(mirror, release_version=2)

        # 1. Duplicate keyid in signatures list (double-counting attack -> signature_invalid).
        m_dup_sig = self.base / "dup-sig"
        self._build_signed_mirror(m_dup_sig, release_version=2)
        ts_doc = json.loads((m_dup_sig / "timestamp.json").read_text(encoding="utf-8"))
        ts_doc["signatures"] = [ts_doc["signatures"][0], dict(ts_doc["signatures"][0])]
        (m_dup_sig / "timestamp.json").write_bytes(TUF.jcs_bytes(ts_doc))

        # 2. Policy-tree digest mismatch between signed policy-tree.tar and goal device-trust pin.
        m_bad_pin = self.base / "bad-pin"
        m_bad_pin.mkdir(parents=True)
        pol_b = b"policy-bytes-actual"
        wrong_pin_hex = hashlib.sha256(b"different-policy-bytes").hexdigest()
        goal_bad_pin = _make_v9_goal(host_kid=self.host_kid, owner_kid=self.owner_kid, policy_hex=wrong_pin_hex)
        goal_bad_bytes = TUF.jcs_bytes(goal_bad_pin)
        (m_bad_pin / "targets").mkdir()
        (m_bad_pin / "targets" / "policy-tree.tar").write_bytes(pol_b)
        (m_bad_pin / "targets" / f"{self.host_id}.goal.json").write_bytes(goal_bad_bytes)
        TUF.build_and_sign_tuf_release(
            trusted_root_bytes=self.root_v1_bytes,
            release_dir=m_bad_pin,
            target_digests={
                "targets/policy-tree.tar": (len(pol_b), hashlib.sha256(pol_b).hexdigest()),
                f"targets/{self.host_id}.goal.json": (len(goal_bad_bytes), hashlib.sha256(goal_bad_bytes).hexdigest()),
            },
            custom=_default_custom(2),
            release_version=2,
            targets_signers=[self.tgt_s],
            snapshot_signers=[self.snap_s],
            timestamp_signers=[self.ts_s],
            now=NOW,
        )

        # 3. PAX extended header tar archive refused (tar_unsafe).
        pax_tar = self.base / "pax.tar"
        with tarfile.open(pax_tar, mode="w", format=tarfile.PAX_FORMAT) as tf:
            payload = b"{}"
            info = tarfile.TarInfo(name="timestamp.json")
            info.type = tarfile.REGTYPE
            info.size = len(payload)
            info.pax_headers = {"comment": "forbidden-pax"}
            tf.addfile(info, io.BytesIO(payload))

        # Failover across all 3 hostile peers to honest mirror!
        res = PEER_PULL.pull_from_peers(
            [
                PEER_PULL.DirectoryPeerSource("p-dup-sig", m_dup_sig),
                PEER_PULL.DirectoryPeerSource("p-bad-pin", m_bad_pin),
                PEER_PULL.TarBundlePeerSource("p-pax", pax_tar),
                PEER_PULL.DirectoryPeerSource("p-honest", mirror),
            ],
            trusted_root_bytes=self.root_v1_bytes,
            host_id=self.host_id,
            expected_host_key=self.host_kid,
            staging_dir=self.base / "stage-extra",
            now_utc=NOW,
        )
        self.assertEqual(res.status, "staged")
        self.assertEqual(res.peer_id, "p-honest")
        self.assertEqual(
            [a.code for a in res.attempts[:3]],
            ["signature_invalid", "policy_tree_pin_mismatch", "tar_unsafe"],
        )

        # 4. Explicit numeric min_release_version floor rejects v2 when floor is v3, and require_advance rejects v2 at floor v2.
        res_rb = PEER_PULL.pull_from_peers(
            [PEER_PULL.DirectoryPeerSource("p-v2", mirror)],
            trusted_root_bytes=self.root_v1_bytes,
            host_id=self.host_id,
            staging_dir=self.base / "stage-floor-3",
            local_floor=PEER_PULL.LocalStateFloor(min_release_version=3),
            now_utc=NOW,
        )
        self.assertEqual(res_rb.status, "failed")
        self.assertEqual(res_rb.attempts[0].code, "rollback_detected")

        res_eq = PEER_PULL.pull_from_peers(
            [PEER_PULL.DirectoryPeerSource("p-v2", mirror)],
            trusted_root_bytes=self.root_v1_bytes,
            host_id=self.host_id,
            staging_dir=self.base / "stage-floor-2-adv",
            local_floor=PEER_PULL.LocalStateFloor(min_release_version=2),
            require_advance=True,
            now_utc=NOW,
        )
        self.assertEqual(res_eq.status, "failed")
        self.assertEqual(res_eq.attempts[0].code, "rollback_detected")

    def test_naive_now_utc_refused(self) -> None:
        mirror = self.base / "m-naive"
        self._build_signed_mirror(mirror, release_version=1)
        naive_dt = datetime.datetime(2026, 12, 18, 12, 0, 0)
        with self.assertRaises(PEER_PULL.PeerPolicyError):
            PEER_PULL.pull_from_peers(
                [PEER_PULL.DirectoryPeerSource("p1", mirror)],
                trusted_root_bytes=self.root_v1_bytes,
                host_id=self.host_id,
                staging_dir=self.base / "stage-naive",
                now_utc=naive_dt,
            )


class TestPeerPullCLI(unittest.TestCase, _ReleaseFixtureMixin):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.base = Path(self._tmp.name)
        self._init_keys()
        self.root_path = self.base / "trusted-root.json"
        self.root_path.write_bytes(self.root_v1_bytes)

    def _run_cli(self, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, "-I", "-S", "-B", "-W", "error", str(REPO / "tools" / "peer_pull.py"), *args],
            capture_output=True,
            text=True,
            check=False,
        )

    def test_cli_pull_failover_idempotent_and_verify_bundle(self) -> None:
        bad_dir = self.base / "cli-bad"
        self._build_signed_mirror(bad_dir, release_version=1, host_id="wrong-host")
        good_dir = self.base / "cli-good"
        self._build_signed_mirror(good_dir, release_version=1)
        good_tar = self.base / "cli-good.tar"
        _build_tar_from_dir(good_dir, good_tar)
        staging_dir = self.base / "cli-staging"
        now_str = TUF.format_utc_timestamp(NOW)

        # 1. verify-bundle on directory and .tar (read-only).
        for bundle_path in (good_dir, good_tar):
            vb = self._run_cli(
                "verify-bundle",
                "--host-id",
                self.host_id,
                "--host-key",
                self.host_kid,
                "--root",
                str(self.root_path),
                "--bundle",
                str(bundle_path),
                "--now",
                now_str,
                "--json",
            )
            self.assertEqual(vb.returncode, 0, vb.stderr)
            doc = json.loads(vb.stdout)
            self.assertTrue(doc["ok"])
            self.assertTrue(doc["delivery_only"])
            self.assertEqual(doc["release_version"], 1)

        # 2. verify-bundle on wrong-host directory fails closed with exit 1.
        vb_bad = self._run_cli(
            "verify-bundle",
            "--host-id",
            self.host_id,
            "--root",
            str(self.root_path),
            "--bundle",
            str(bad_dir),
            "--now",
            now_str,
        )
        self.assertEqual(vb_bad.returncode, 1)
        self.assertIn("host_target_missing", vb_bad.stderr)

        # 3. pull with hostile peer 1 + honest peer 2 -> stages from peer 2 (exit 0).
        fp = "sha256:" + hashlib.sha256(b"cli-peer-2").hexdigest()
        p1 = self._run_cli(
            "pull",
            "--host-id",
            self.host_id,
            "--host-key",
            self.host_kid,
            "--root",
            str(self.root_path),
            "--staging-dir",
            str(staging_dir),
            "--peer",
            f"p1-bad={bad_dir}",
            "--peer",
            f"p2-good@{fp}={good_tar}",
            "--allow-peer",
            "p1-bad",
            "--allow-peer",
            "p2-good",
            "--pin-peer",
            f"p2-good={fp}",
            "--require-allowlist",
            "--now",
            now_str,
            "--json",
        )
        self.assertEqual(p1.returncode, 0, p1.stderr)
        r1 = json.loads(p1.stdout)
        self.assertEqual(r1["status"], "staged")
        self.assertTrue(r1["delivery_only"])
        self.assertEqual(r1["peer_id"], "p2-good")
        self.assertEqual(r1["attempts"][0]["code"], "host_target_missing")

        # 4. Second pull is idempotent up-to-date (exit 0).
        p2 = self._run_cli(
            "pull",
            "--host-id",
            self.host_id,
            "--host-key",
            self.host_kid,
            "--root",
            str(self.root_path),
            "--staging-dir",
            str(staging_dir),
            "--peer",
            f"p2-good@{fp}={good_tar}",
            "--allow-peer",
            "p2-good",
            "--pin-peer",
            f"p2-good={fp}",
            "--require-allowlist",
            "--now",
            now_str,
            "--json",
        )
        self.assertEqual(p2.returncode, 0, p2.stderr)
        r2 = json.loads(p2.stdout)
        self.assertEqual(r2["status"], "up-to-date")

        # 5. All-hostile pull returns exit 1 and status == "failed".
        p_fail = self._run_cli(
            "pull",
            "--host-id",
            self.host_id,
            "--root",
            str(self.root_path),
            "--staging-dir",
            str(self.base / "cli-stage-fail"),
            "--peer",
            f"p1-bad={bad_dir}",
            "--now",
            now_str,
            "--json",
        )
        self.assertEqual(p_fail.returncode, 1)
        r_fail = json.loads(p_fail.stdout)
        self.assertEqual(r_fail["status"], "failed")
        self.assertFalse((self.base / "cli-stage-fail").exists())


class TestMetadataRefreshAndStagingConcurrency(unittest.TestCase, _ReleaseFixtureMixin):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.base = Path(self._tmp.name)
        self._init_keys()

    def test_online_metadata_refresh_stages_when_targets_match_committed_floor(self) -> None:
        # Build v1 mirror and seed device committed read-only HWM at v1.
        m_v1 = self.base / "mirror-v1"
        v1 = self._build_signed_mirror(m_v1, release_version=1, now=NOW)
        m_refreshed = self.base / "mirror-refreshed"
        self._build_signed_mirror(m_refreshed, release_version=1, now=NOW)
        # Ensure m_refreshed starts byte-identical to m_v1.
        for fname in ("timestamp.json", "snapshot.json", "targets.json"):
            (m_refreshed / fname).write_bytes((m_v1 / fname).read_bytes())

        live_state = self.base / "live-state"
        live_state.mkdir(mode=0o700)
        device_hwm_path = live_state / "hwm.json"
        hwm_v1_bytes = TUF.jcs_bytes(v1.next_high_water_mark.to_dict())
        device_hwm_path.write_bytes(hwm_v1_bytes)

        # Publisher refreshes ONLY timestamp.json (v1 -> v2; snapshot & targets stay v1).
        pub_hwm_path = self.base / "pub-hwm.json"
        pub_hwm_path.write_bytes(hwm_v1_bytes)
        t_refresh1 = NOW + datetime.timedelta(hours=4)
        ref1 = TUF.refresh_online_metadata(
            trusted_root_bytes=self.root_v1_bytes,
            release_dir=m_refreshed,
            hwm_path=pub_hwm_path,
            timestamp_signers=[self.ts_s],
            now=t_refresh1,
        )
        self.assertEqual(ref1.targets.version, 1)
        self.assertEqual(ref1.snapshot_version, 1)
        self.assertEqual(ref1.timestamp_version, 2)

        staging_dir = self.base / "staging-refresh"
        res_ts = PEER_PULL.pull_from_peers(
            [PEER_PULL.DirectoryPeerSource("peer-refresh", m_refreshed)],
            trusted_root_bytes=self.root_v1_bytes,
            host_id=self.host_id,
            expected_host_key=self.host_kid,
            staging_dir=staging_dir,
            hwm_path=device_hwm_path,
            now_utc=t_refresh1,
        )
        self.assertEqual(res_ts.status, "staged")
        self.assertIsNotNone(res_ts.staged_dir)
        self.assertTrue(res_ts.delivery_only)
        self.assertEqual(res_ts.release_version, 1)
        self.assertEqual(res_ts.root_version, 1)
        self.assertEqual(res_ts.snapshot_version, 1)
        self.assertEqual(res_ts.timestamp_version, 2)
        # D50: durable HWM on device remains completely untouched (validator owns HWM advancement).
        self.assertEqual(device_hwm_path.read_bytes(), hwm_v1_bytes)
        self.assertEqual(os.listdir(live_state), ["hwm.json"])

        # Independent TUF verification of staged metadata refresh passes against v1 floor!
        staged_ts_path = Path(res_ts.staged_dir)  # type: ignore[arg-type]
        checked_ts = TUF.verify_tuf_release(
            trusted_root_bytes=self.root_v1_bytes,
            timestamp_bytes=(staged_ts_path / "timestamp.json").read_bytes(),
            snapshot_bytes=(staged_ts_path / "snapshot.json").read_bytes(),
            targets_bytes=(staged_ts_path / "targets.json").read_bytes(),
            release_dir=staged_ts_path,
            target_paths=sorted(res_ts.target_digests.keys()),
            high_water_mark=v1.next_high_water_mark,
            now=t_refresh1,
        )
        self.assertEqual(checked_ts.timestamp_version, 2)
        self.assertEqual(checked_ts.targets.version, 1)

        # Idempotent re-pull of the same refreshed candidate returns up-to-date pointing at staged_dir.
        res_ts_again = PEER_PULL.pull_from_peers(
            [PEER_PULL.DirectoryPeerSource("peer-refresh", m_refreshed)],
            trusted_root_bytes=self.root_v1_bytes,
            host_id=self.host_id,
            expected_host_key=self.host_kid,
            staging_dir=staging_dir,
            hwm_path=device_hwm_path,
            now_utc=t_refresh1,
        )
        self.assertEqual(res_ts_again.status, "up-to-date")
        self.assertEqual(res_ts_again.staged_dir, res_ts.staged_dir)
        self.assertEqual(res_ts_again.timestamp_version, 2)

        # Now publisher refreshes BOTH snapshot (v1 -> v2) and timestamp (v2 -> v3) while targets stay v1.
        t_refresh2 = NOW + datetime.timedelta(hours=5)
        ref2 = TUF.refresh_online_metadata(
            trusted_root_bytes=self.root_v1_bytes,
            release_dir=m_refreshed,
            hwm_path=pub_hwm_path,
            timestamp_signers=[self.ts_s],
            snapshot_signers=[self.snap_s],
            now=t_refresh2,
        )
        self.assertEqual(ref2.targets.version, 1)
        self.assertEqual(ref2.snapshot_version, 2)
        self.assertEqual(ref2.timestamp_version, 3)

        res_snap = PEER_PULL.pull_from_peers(
            [PEER_PULL.DirectoryPeerSource("peer-refresh", m_refreshed)],
            trusted_root_bytes=self.root_v1_bytes,
            host_id=self.host_id,
            expected_host_key=self.host_kid,
            staging_dir=staging_dir,
            hwm_path=device_hwm_path,
            now_utc=t_refresh2,
        )
        self.assertEqual(res_snap.status, "staged")
        self.assertEqual(res_snap.release_version, 1)
        self.assertEqual(res_snap.snapshot_version, 2)
        self.assertEqual(res_snap.timestamp_version, 3)
        self.assertEqual(device_hwm_path.read_bytes(), hwm_v1_bytes)
        cand_entries = os.listdir(staging_dir / "candidates")
        self.assertEqual(len(cand_entries), 1)
        self.assertFalse(any(e.startswith(".tmp-") for e in cand_entries))

        # Multi-peer: Peer 1 matches committed v1 floor, Peer 2 carries refreshed metadata -> stages Peer 2!
        res_multi = PEER_PULL.pull_from_peers(
            [
                PEER_PULL.DirectoryPeerSource("peer-committed-v1", m_v1),
                PEER_PULL.DirectoryPeerSource("peer-refreshed-v1", m_refreshed),
            ],
            trusted_root_bytes=self.root_v1_bytes,
            host_id=self.host_id,
            expected_host_key=self.host_kid,
            staging_dir=self.base / "staging-multi-refresh",
            hwm_path=device_hwm_path,
            now_utc=t_refresh2,
        )
        self.assertEqual(res_multi.status, "staged")
        self.assertEqual(res_multi.peer_id, "peer-refreshed-v1")
        self.assertEqual(res_multi.timestamp_version, 3)
        self.assertEqual(res_multi.attempts[0].outcome, "up-to-date")
        self.assertEqual(res_multi.attempts[1].outcome, "staged")

        # Once durable HWM catches up to ref2, re-pulling into an unused staging dir is up-to-date (no write).
        ref2_state_dir = self.base / "live-state-ref2"
        ref2_state_dir.mkdir(mode=0o700)
        hwm_ref2_path = ref2_state_dir / "hwm-ref2.json"
        hwm_ref2_path.write_bytes(TUF.jcs_bytes(ref2.next_high_water_mark.to_dict()))
        unused_stage = self.base / "staging-unused-after-commit"
        res_caught_up = PEER_PULL.pull_from_peers(
            [PEER_PULL.DirectoryPeerSource("peer-refreshed-v1", m_refreshed)],
            trusted_root_bytes=self.root_v1_bytes,
            host_id=self.host_id,
            expected_host_key=self.host_kid,
            staging_dir=unused_stage,
            hwm_path=hwm_ref2_path,
            now_utc=t_refresh2,
        )
        self.assertEqual(res_caught_up.status, "up-to-date")
        self.assertIsNone(res_caught_up.staged_dir)
        self.assertFalse(unused_stage.exists())

    def test_root_rotation_with_unchanged_targets_stages_against_committed_floor(self) -> None:
        m_rot = self.base / "mirror-root-rot"
        v1 = self._build_signed_mirror(m_rot, release_version=1, now=NOW)
        rot_state_dir = self.base / "live-state-root-rot"
        rot_state_dir.mkdir(mode=0o700)
        hwm_v1_path = rot_state_dir / "device-hwm-v1.json"
        hwm_v1_bytes = TUF.jcs_bytes(v1.next_high_water_mark.to_dict())
        hwm_v1_path.write_bytes(hwm_v1_bytes)

        # Rotate offline root keys (v1 -> v2) while keeping online keys and targets/snapshot/timestamp unchanged!
        new_r1, new_rid1, _ = _fresh_ed25519()
        new_r2, new_rid2, _ = _fresh_ed25519()
        root_v2 = TUF.build_root_metadata(
            version=2,
            expires=NOW + datetime.timedelta(days=365),
            roles={
                "root": TUF.TufRoleSpec(keyids=(new_rid1, new_rid2), threshold=2),
                "targets": TUF.TufRoleSpec(keyids=(self.tgt_id,), threshold=1),
                "snapshot": TUF.TufRoleSpec(keyids=(self.snap_id,), threshold=1),
                "timestamp": TUF.TufRoleSpec(keyids=(self.ts_id,), threshold=1),
            },
            signers=[self.root_s1, self.root_s2, new_r1, new_r2],
        )
        (m_rot / "2.root.json").write_bytes(root_v2)

        staging_dir = self.base / "staging-root-rot"
        res = PEER_PULL.pull_from_peers(
            [PEER_PULL.DirectoryPeerSource("peer-root-rot", m_rot)],
            trusted_root_bytes=self.root_v1_bytes,
            host_id=self.host_id,
            expected_host_key=self.host_kid,
            staging_dir=staging_dir,
            hwm_path=hwm_v1_path,
            now_utc=NOW,
        )
        self.assertEqual(res.status, "staged")
        self.assertIsNotNone(res.staged_dir)
        self.assertEqual(res.root_version, 2)
        self.assertEqual(res.release_version, 1)
        self.assertEqual(res.snapshot_version, 1)
        self.assertEqual(res.timestamp_version, 1)
        staged_path = Path(res.staged_dir)  # type: ignore[arg-type]
        self.assertTrue((staged_path / "2.root.json").is_file())
        self.assertEqual(hwm_v1_path.read_bytes(), hwm_v1_bytes)

        checked = TUF.verify_tuf_release(
            trusted_root_bytes=self.root_v1_bytes,
            timestamp_bytes=(staged_path / "timestamp.json").read_bytes(),
            snapshot_bytes=(staged_path / "snapshot.json").read_bytes(),
            targets_bytes=(staged_path / "targets.json").read_bytes(),
            release_dir=staged_path,
            target_paths=sorted(res.target_digests.keys()),
            root_updates=[(staged_path / "2.root.json").read_bytes()],
            high_water_mark=v1.next_high_water_mark,
            now=NOW,
        )
        self.assertEqual(checked.root.version, 2)

        # Re-pull of the same rotated candidate is idempotent up-to-date.
        res_again = PEER_PULL.pull_from_peers(
            [PEER_PULL.DirectoryPeerSource("peer-root-rot", m_rot)],
            trusted_root_bytes=self.root_v1_bytes,
            host_id=self.host_id,
            expected_host_key=self.host_kid,
            staging_dir=staging_dir,
            hwm_path=hwm_v1_path,
            now_utc=NOW,
        )
        self.assertEqual(res_again.status, "up-to-date")
        self.assertEqual(res_again.staged_dir, res.staged_dir)

    def test_concurrent_pulls_serialized_across_self_check_promotion_and_pruning(self) -> None:
        m_v1 = self.base / "conc-v1"
        v1 = self._build_signed_mirror(m_v1, release_version=1, now=NOW)
        m_v2 = self.base / "conc-v2"
        self._build_signed_mirror(m_v2, release_version=2, previous_hwm=v1.next_high_water_mark, now=NOW)

        # Case 1: Two concurrent pulls of the SAME release sharing a staging_dir.
        # Pause Pull 1 at its staged candidate self-check; verify Pull 2 blocks on the staging lock
        # instead of deleting Pull 1's active `.tmp-stage-*` directory.
        staging_same = self.base / "staging-conc-same"
        orig_verify = PEER_PULL._TUF.verify_tuf_release
        entered_self_check = threading.Event()
        release_self_check = threading.Event()
        paused_tmp_dirs: list[Path] = []
        hook_lock = threading.Lock()
        did_pause = False

        def _pausing_verify(*args: Any, **kwargs: Any) -> Any:
            nonlocal did_pause
            rel_dir = kwargs.get("release_dir")
            should_pause = False
            if rel_dir is not None:
                with hook_lock:
                    if not did_pause:
                        did_pause = True
                        should_pause = True
                        paused_tmp_dirs.append(Path(rel_dir))
            if should_pause:
                entered_self_check.set()
                release_self_check.wait(timeout=10.0)
            return orig_verify(*args, **kwargs)

        def _worker(tag: str, mirror: Path, target_stage: Path) -> Any:
            return PEER_PULL.pull_from_peers(
                [PEER_PULL.DirectoryPeerSource(f"peer-{tag}", mirror)],
                trusted_root_bytes=self.root_v1_bytes,
                host_id=self.host_id,
                expected_host_key=self.host_kid,
                staging_dir=target_stage,
                now_utc=NOW,
            )

        PEER_PULL._TUF.verify_tuf_release = _pausing_verify
        try:
            with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
                f1 = pool.submit(_worker, "p1", m_v1, staging_same)
                self.assertTrue(entered_self_check.wait(timeout=10.0), "Pull 1 did not reach staged self-check")

                f2 = pool.submit(_worker, "p2", m_v1, staging_same)
                # Pull 2 must block on the staging flock while Pull 1 holds the lock at its self-check.
                _done, not_done = concurrent.futures.wait([f2], timeout=0.25)
                self.assertIn(f2, not_done, "Pull 2 completed while Pull 1 still held staging lock")
                self.assertEqual(len(paused_tmp_dirs), 1)
                self.assertTrue(paused_tmp_dirs[0].is_dir(), "Pull 1 active .tmp-stage-* dir was deleted concurrently")

                release_self_check.set()
                res_p1 = f1.result(timeout=10.0)
                res_p2 = f2.result(timeout=10.0)
        finally:
            release_self_check.set()
            PEER_PULL._TUF.verify_tuf_release = orig_verify

        self.assertEqual(res_p1.status, "staged")
        self.assertEqual(res_p2.status, "up-to-date")
        self.assertEqual(res_p2.staged_dir, res_p1.staged_dir)
        self.assertEqual(stat.S_IMODE(os.lstat(staging_same / PEER_PULL.STAGING_LOCK_NAME).st_mode), 0o600)
        cand_same = os.listdir(staging_same / "candidates")
        self.assertEqual(len(cand_same), 1)
        self.assertFalse(any(e.startswith(".tmp-") for e in cand_same))

        # Case 2: Concurrent pulls of DIFFERENT releases (v1 paused at self-check, v2 racing).
        staging_diff = self.base / "staging-conc-diff"
        entered_self_check = threading.Event()
        release_self_check = threading.Event()
        paused_tmp_dirs = []
        did_pause = False

        PEER_PULL._TUF.verify_tuf_release = _pausing_verify
        try:
            with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
                f1 = pool.submit(_worker, "v1", m_v1, staging_diff)
                self.assertTrue(entered_self_check.wait(timeout=10.0), "v1 pull did not reach staged self-check")

                f2 = pool.submit(_worker, "v2", m_v2, staging_diff)
                _done, not_done = concurrent.futures.wait([f2], timeout=0.25)
                self.assertIn(f2, not_done, "v2 pull bypassed staging lock while v1 was in self-check")
                self.assertTrue(paused_tmp_dirs[0].is_dir())

                release_self_check.set()
                res_v1 = f1.result(timeout=10.0)
                res_v2 = f2.result(timeout=10.0)
        finally:
            release_self_check.set()
            PEER_PULL._TUF.verify_tuf_release = orig_verify

        self.assertEqual(res_v1.status, "staged")
        self.assertEqual(res_v2.status, "staged")
        self.assertEqual(res_v2.release_version, 2)
        receipt_final = json.loads((staging_diff / PEER_PULL.CANDIDATE_RECEIPT_NAME).read_text(encoding="utf-8"))
        self.assertEqual(receipt_final["release_version"], 2)
        final_latest = (staging_diff / PEER_PULL.LATEST_LINK_NAME).resolve()
        self.assertEqual(final_latest, Path(res_v2.staged_dir).resolve())
        cand_diff = os.listdir(staging_diff / "candidates")
        self.assertEqual(len(cand_diff), 1)
        self.assertFalse(any(e.startswith(".tmp-") for e in cand_diff))

    def test_concurrent_cli_subprocesses_and_symlink_lock_refusal(self) -> None:
        mirror = self.base / "proc-mirror"
        self._build_signed_mirror(mirror, release_version=1, now=NOW)
        root_path = self.base / "trusted-root.json"
        root_path.write_bytes(self.root_v1_bytes)
        staging_dir = self.base / "proc-shared-staging"
        now_str = TUF.format_utc_timestamp(NOW)

        cmd = [
            sys.executable,
            "-I",
            "-S",
            "-B",
            "-W",
            "error",
            str(REPO / "tools" / "peer_pull.py"),
            "pull",
            "--host-id",
            self.host_id,
            "--host-key",
            self.host_kid,
            "--root",
            str(root_path),
            "--staging-dir",
            str(staging_dir),
            "--peer",
            f"peer-shared={mirror}",
            "--now",
            now_str,
            "--json",
        ]
        p1 = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        p2 = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        out1, err1 = p1.communicate(timeout=30)
        out2, err2 = p2.communicate(timeout=30)
        self.assertEqual(p1.returncode, 0, err1)
        self.assertEqual(p2.returncode, 0, err2)

        r1 = json.loads(out1)
        r2 = json.loads(out2)
        self.assertEqual({r1["status"], r2["status"]}, {"staged", "up-to-date"})
        self.assertEqual(r1["staged_dir"], r2["staged_dir"])
        cand_entries = os.listdir(staging_dir / "candidates")
        self.assertEqual(len(cand_entries), 1)
        self.assertFalse(any(e.startswith(".tmp-") for e in cand_entries))

        # Symlink planted at staging_dir/.staging.lock must fail closed with staging_error!
        sym_stage = self.base / "symlink-lock-stage"
        sym_stage.mkdir(mode=0o700)
        outside_target = self.base / "outside-victim.txt"
        outside_target.write_bytes(b"untouched")
        os.symlink(outside_target, sym_stage / PEER_PULL.STAGING_LOCK_NAME)
        with self.assertRaises(PEER_PULL.PeerPullError) as ctx:
            PEER_PULL.pull_from_peers(
                [PEER_PULL.DirectoryPeerSource("peer-sym-lock", mirror)],
                trusted_root_bytes=self.root_v1_bytes,
                host_id=self.host_id,
                expected_host_key=self.host_kid,
                staging_dir=sym_stage,
                now_utc=NOW,
            )
        self.assertEqual(ctx.exception.code, "staging_error")
        self.assertEqual(outside_target.read_bytes(), b"untouched")

    def test_r1_f1_f2_f3_monotonic_staging_bidirectional_overlap_and_ustar_prescan(self) -> None:
        # F1(a): Stage v3 first, then pull from a lagging valid v2 peer -> MUST NOT regress or prune v3!
        m_v2 = self.base / "f1-mirror-v2"
        m_v3 = self.base / "f1-mirror-v3"
        v2_res = self._build_signed_mirror(m_v2, release_version=2, now=NOW)
        self._build_signed_mirror(m_v3, release_version=3, now=NOW)
        staging = self.base / "f1-monotonic-staging"

        res3 = PEER_PULL.pull_from_peers(
            [PEER_PULL.DirectoryPeerSource("peer-v3", m_v3)],
            trusted_root_bytes=self.root_v1_bytes,
            host_id=self.host_id,
            expected_host_key=self.host_kid,
            staging_dir=staging,
            now_utc=NOW,
        )
        self.assertEqual(res3.status, "staged")
        self.assertEqual(res3.release_version, 3)
        v3_dir = Path(res3.staged_dir)
        self.assertTrue(v3_dir.is_dir())

        res_reg = PEER_PULL.pull_from_peers(
            [PEER_PULL.DirectoryPeerSource("peer-v2-lagging", m_v2)],
            trusted_root_bytes=self.root_v1_bytes,
            host_id=self.host_id,
            expected_host_key=self.host_kid,
            staging_dir=staging,
            now_utc=NOW,
        )
        self.assertEqual(res_reg.status, "failed")
        self.assertEqual(res_reg.attempts[-1].code, "rollback_detected")
        # Staged v3 candidate and latest symlink MUST remain completely intact!
        self.assertTrue(v3_dir.is_dir())
        self.assertEqual((staging / PEER_PULL.LATEST_LINK_NAME).resolve(), v3_dir.resolve())
        receipt = json.loads((staging / PEER_PULL.CANDIDATE_RECEIPT_NAME).read_text(encoding="utf-8"))
        self.assertEqual(receipt["release_version"], 3)

        # F1(b): Peers ordered [v2, v3] -> MUST pick and stage v3 (fresher peer wins)!
        staging_multi = self.base / "f1-highest-peer-staging"
        res_hi = PEER_PULL.pull_from_peers(
            [
                PEER_PULL.DirectoryPeerSource("peer-v2-first", m_v2),
                PEER_PULL.DirectoryPeerSource("peer-v3-second", m_v3),
            ],
            trusted_root_bytes=self.root_v1_bytes,
            host_id=self.host_id,
            expected_host_key=self.host_kid,
            staging_dir=staging_multi,
            now_utc=NOW,
        )
        self.assertEqual(res_hi.status, "staged")
        self.assertEqual(res_hi.release_version, 3)
        self.assertEqual(res_hi.peer_id, "peer-v3-second")

        # F2: Bidirectional overlap — staging nested inside live state_dir (<state_dir>/peer-staging)
        # MUST be refused via BOTH hwm_path= AND local_floor=LocalStateFloor.from_hwm_path(...)!
        state_dir = self.base / "f2-live-state"
        state_dir.mkdir(mode=0o700)
        hwm_file = state_dir / "hwm.json"
        hwm_file.write_bytes(TUF.jcs_bytes(v2_res.next_high_water_mark.to_dict()))
        nested_staging = state_dir / "peer-staging"
        with self.assertRaises(PEER_PULL.PeerPolicyError):
            PEER_PULL.pull_from_peers(
                [PEER_PULL.DirectoryPeerSource("peer-v2", m_v2)],
                trusted_root_bytes=self.root_v1_bytes,
                host_id=self.host_id,
                expected_host_key=self.host_kid,
                staging_dir=nested_staging,
                hwm_path=hwm_file,
                now_utc=NOW,
            )
        floor_with_path = PEER_PULL.LocalStateFloor.from_hwm_path(hwm_file)
        with self.assertRaises(PEER_PULL.PeerPolicyError):
            PEER_PULL.pull_from_peers(
                [PEER_PULL.DirectoryPeerSource("peer-v2", m_v2)],
                trusted_root_bytes=self.root_v1_bytes,
                host_id=self.host_id,
                expected_host_key=self.host_kid,
                staging_dir=nested_staging,
                local_floor=floor_with_path,
                now_utc=NOW,
            )

        # F3: Raw USTAR pre-scan refuses GNU `L` longname header as `tar_unsafe` before tarfile sees it!
        gnu_tar = self.base / "f3-gnu-longname.tar"
        long_name = "targets/" + ("a" * 120) + ".bin"
        with tarfile.open(gnu_tar, mode="w", format=tarfile.GNU_FORMAT) as tf:
            ti = tarfile.TarInfo(name=long_name)
            payload = b"hello"
            ti.size = len(payload)
            tf.addfile(ti, io.BytesIO(payload))
        src_gnu = PEER_PULL.TarBundlePeerSource("peer-gnu-l", gnu_tar)
        with self.assertRaises(PEER_PULL.PeerPullError) as ctx_f3:
            src_gnu.list_root_updates()
        self.assertEqual(ctx_f3.exception.code, "tar_unsafe")

    def test_r2_n1_root_version_monotonic_floor_selection_and_private_ancestors(self) -> None:
        # Build a valid root v1 -> v2 rotation that replaces online signing keys.
        new_r1, new_r1_k, _ = _fresh_ed25519()
        new_r2, new_r2_k, _ = _fresh_ed25519()
        new_tgt, new_tgt_k, _ = _fresh_ed25519()
        new_snap, new_snap_k, _ = _fresh_ed25519()
        new_ts, new_ts_k, _ = _fresh_ed25519()
        roles_v2 = {
            "root": TUF.TufRoleSpec(keyids=(new_r1_k, new_r2_k), threshold=2),
            "targets": TUF.TufRoleSpec(keyids=(new_tgt_k,), threshold=1),
            "snapshot": TUF.TufRoleSpec(keyids=(new_snap_k,), threshold=1),
            "timestamp": TUF.TufRoleSpec(keyids=(new_ts_k,), threshold=1),
        }
        root_v2 = TUF.build_root_metadata(
            version=2,
            expires=NOW + datetime.timedelta(days=365),
            roles=roles_v2,
            signers=[self.root_s1, self.root_s2, new_r1, new_r2],
        )

        # Mirror A: targets v3 under rotated root v2.
        m_rot_v3 = self.base / "r2n1-rot-v3"
        self._build_signed_mirror(
            m_rot_v3,
            release_version=3,
            root_bytes=root_v2,
            tgt_signers=[new_tgt],
            snap_signers=[new_snap],
            ts_signers=[new_ts],
            now=NOW,
        )
        (m_rot_v3 / "2.root.json").write_bytes(root_v2)

        # Mirror B: higher targets v4 still signed under old root v1 (compromised old online key scenario).
        m_old_v4 = self.base / "r2n1-old-v4"
        self._build_signed_mirror(m_old_v4, release_version=4, now=NOW)

        # 1. Stage v3/root2 first; subsequent pull of v4/root1 MUST be refused as rollback_detected
        #    and MUST NOT overwrite or prune the root-v2 staged candidate.
        staging = self.base / "r2n1-staging"
        res_rot = PEER_PULL.pull_from_peers(
            [PEER_PULL.DirectoryPeerSource("peer-rot-v3", m_rot_v3)],
            trusted_root_bytes=self.root_v1_bytes,
            host_id=self.host_id,
            expected_host_key=self.host_kid,
            staging_dir=staging,
            now_utc=NOW,
        )
        self.assertEqual(res_rot.status, "staged")
        self.assertEqual(res_rot.root_version, 2)
        self.assertEqual(res_rot.release_version, 3)
        rot_dir = Path(res_rot.staged_dir)
        self.assertTrue((rot_dir / "2.root.json").is_file())

        res_reg = PEER_PULL.pull_from_peers(
            [PEER_PULL.DirectoryPeerSource("peer-old-v4", m_old_v4)],
            trusted_root_bytes=self.root_v1_bytes,
            host_id=self.host_id,
            expected_host_key=self.host_kid,
            staging_dir=staging,
            now_utc=NOW,
        )
        self.assertEqual(res_reg.status, "failed")
        self.assertEqual(res_reg.attempts[-1].code, "rollback_detected")
        self.assertTrue(rot_dir.is_dir())
        self.assertEqual((staging / PEER_PULL.LATEST_LINK_NAME).resolve(), rot_dir.resolve())
        receipt = json.loads((staging / PEER_PULL.CANDIDATE_RECEIPT_NAME).read_text(encoding="utf-8"))
        self.assertEqual(receipt["root_version"], 2)
        self.assertEqual(receipt["release_version"], 3)

        # 2. Mixed one-pull [v4/root1, v3/root2] -> MUST select v3/root2 (root rotation outranks old-root targets).
        staging_mix = self.base / "r2n1-mixed-staging"
        res_mix = PEER_PULL.pull_from_peers(
            [
                PEER_PULL.DirectoryPeerSource("peer-old-v4", m_old_v4),
                PEER_PULL.DirectoryPeerSource("peer-rot-v3", m_rot_v3),
            ],
            trusted_root_bytes=self.root_v1_bytes,
            host_id=self.host_id,
            expected_host_key=self.host_kid,
            staging_dir=staging_mix,
            now_utc=NOW,
        )
        self.assertEqual(res_mix.status, "staged")
        self.assertEqual(res_mix.peer_id, "peer-rot-v3")
        self.assertEqual(res_mix.root_version, 2)
        self.assertEqual(res_mix.release_version, 3)

        # 3. R2-L1: Creating nested staging directory under umask 000 must set 0o700 on every new ancestor.
        nested_staging = self.base / "r2l1-um0" / "a" / "b" / "staging"
        old_umask = os.umask(0)
        try:
            res_um = PEER_PULL.pull_from_peers(
                [PEER_PULL.DirectoryPeerSource("peer-old-v4", m_old_v4)],
                trusted_root_bytes=self.root_v1_bytes,
                host_id=self.host_id,
                expected_host_key=self.host_kid,
                staging_dir=nested_staging,
                now_utc=NOW,
            )
        finally:
            os.umask(old_umask)
        self.assertEqual(res_um.status, "staged")
        for created in (
            self.base / "r2l1-um0",
            self.base / "r2l1-um0" / "a",
            self.base / "r2l1-um0" / "a" / "b",
            nested_staging,
        ):
            self.assertEqual(stat.S_IMODE(os.lstat(created).st_mode), 0o700, msg=str(created))

    def test_s1_r1_f1_f2_corrupt_missing_receipt_and_no_hwm_equivocation(self) -> None:
        # F1: Corrupt or missing pull-receipt.json while `latest` and candidate exist MUST fail closed
        # with `staging_error` and MUST NOT allow a lagging peer to overwrite or prune v3.
        m_v2 = self.base / "s1f1-v2"
        m_v3 = self.base / "s1f1-v3"
        self._build_signed_mirror(m_v2, release_version=2, now=NOW)
        self._build_signed_mirror(m_v3, release_version=3, now=NOW)
        staging = self.base / "s1f1-staging"

        res3 = PEER_PULL.pull_from_peers(
            [PEER_PULL.DirectoryPeerSource("peer-v3", m_v3)],
            trusted_root_bytes=self.root_v1_bytes,
            host_id=self.host_id,
            expected_host_key=self.host_kid,
            staging_dir=staging,
            now_utc=NOW,
        )
        self.assertEqual(res3.status, "staged")
        v3_dir = Path(res3.staged_dir)
        receipt_file = staging / PEER_PULL.CANDIDATE_RECEIPT_NAME
        saved_receipt = receipt_file.read_bytes()

        # F1(a): Non-canonical / corrupt pull-receipt.json -> fail closed, v3 intact!
        receipt_file.write_bytes(b"{  \"corrupt\": true }\n")
        with self.assertRaises(PEER_PULL.PeerPullError) as ctx_corrupt:
            PEER_PULL.pull_from_peers(
                [PEER_PULL.DirectoryPeerSource("peer-v2", m_v2)],
                trusted_root_bytes=self.root_v1_bytes,
                host_id=self.host_id,
                expected_host_key=self.host_kid,
                staging_dir=staging,
                now_utc=NOW,
            )
        self.assertEqual(ctx_corrupt.exception.code, "staging_error")
        self.assertTrue(v3_dir.is_dir())
        self.assertEqual((staging / PEER_PULL.LATEST_LINK_NAME).resolve(), v3_dir.resolve())

        # F1(b): Deleted pull-receipt.json while `latest` remains -> fail closed, v3 intact!
        receipt_file.unlink()
        with self.assertRaises(PEER_PULL.PeerPullError) as ctx_missing:
            PEER_PULL.pull_from_peers(
                [PEER_PULL.DirectoryPeerSource("peer-v2", m_v2)],
                trusted_root_bytes=self.root_v1_bytes,
                host_id=self.host_id,
                expected_host_key=self.host_kid,
                staging_dir=staging,
                now_utc=NOW,
            )
        self.assertEqual(ctx_missing.exception.code, "staging_error")
        self.assertTrue(v3_dir.is_dir())
        self.assertEqual((staging / PEER_PULL.LATEST_LINK_NAME).resolve(), v3_dir.resolve())
        receipt_file.write_bytes(saved_receipt)

        # F2: Without any committed HWM, a second validly signed v1 bundle with different content/digest
        # MUST be refused as `equivocation_detected` and MUST NOT replace or prune the staged v1!
        m_eq_a = self.base / "s1f2-eq-a"
        m_eq_b = self.base / "s1f2-eq-b"
        self._build_signed_mirror(m_eq_a, release_version=1, blob_payload=b"payload-A", now=NOW)
        self._build_signed_mirror(m_eq_b, release_version=1, blob_payload=b"payload-B", now=NOW)
        staging_eq = self.base / "s1f2-eq-staging"

        res_a = PEER_PULL.pull_from_peers(
            [PEER_PULL.DirectoryPeerSource("peer-a", m_eq_a)],
            trusted_root_bytes=self.root_v1_bytes,
            host_id=self.host_id,
            expected_host_key=self.host_kid,
            staging_dir=staging_eq,
            now_utc=NOW,
        )
        self.assertEqual(res_a.status, "staged")
        cand_a_dir = Path(res_a.staged_dir)

        res_b = PEER_PULL.pull_from_peers(
            [PEER_PULL.DirectoryPeerSource("peer-b", m_eq_b)],
            trusted_root_bytes=self.root_v1_bytes,
            host_id=self.host_id,
            expected_host_key=self.host_kid,
            staging_dir=staging_eq,
            now_utc=NOW,
        )
        self.assertEqual(res_b.status, "failed")
        self.assertEqual(res_b.attempts[-1].code, "equivocation_detected")
        self.assertTrue(cand_a_dir.is_dir())
        self.assertEqual((staging_eq / PEER_PULL.LATEST_LINK_NAME).resolve(), cand_a_dir.resolve())


if __name__ == "__main__":
    unittest.main()
