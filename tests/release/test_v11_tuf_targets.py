"""Pure-stdlib unit tests (`python3 -I -S -W error`) for Schema v11 content-addressed TUF targets (issue #156)."""

from __future__ import annotations

import datetime
import hashlib
import importlib.util
import json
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


TUF = _load("_tendcf_v11_test_tuf", REPO / "tools" / "tuf_release.py")
SIGNER = _load("_tendcf_v11_test_tuf_signer", REPO / "tests" / "approval" / "_ed25519_test_signer.py")

NOW = datetime.datetime(2026, 12, 2, 12, 0, 0, tzinfo=datetime.timezone.utc)


def _mk_signer(seed_byte: int):
    seed = bytes([seed_byte] * 32)
    pub = SIGNER.public_key_from_seed(seed)
    kid = "ed25519:" + pub.hex()
    return TUF.CallbackSigner(kid, lambda msg, s=seed: SIGNER.sign(s, msg)), kid, pub


class TestV11TufTargets(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.rel_dir = Path(self._tmp.name)
        self.root_s, self.root_id, self.root_pub = _mk_signer(0x01)
        self.tgt_s, self.tgt_id, self.tgt_pub = _mk_signer(0x02)
        self.snap_s, self.snap_id, self.snap_pub = _mk_signer(0x03)
        self.ts_s, self.ts_id, self.ts_pub = _mk_signer(0x04)
        self.root_bytes = TUF.build_root_metadata(
            version=1,
            expires=NOW + datetime.timedelta(days=365),
            roles={
                "root": TUF.TufRoleSpec(keyids=(self.root_id,), threshold=1),
                "targets": TUF.TufRoleSpec(keyids=(self.tgt_id,), threshold=1),
                "snapshot": TUF.TufRoleSpec(keyids=(self.snap_id,), threshold=1),
                "timestamp": TUF.TufRoleSpec(keyids=(self.ts_id,), threshold=1),
            },
            signers=[self.root_s],
        )
        self.custom = {
            "break_glass": False,
            "ceremony_marker_id": None,
            "gate_tools_tendcf_rev": "a" * 40,
            "job_a_run_id": "gha-10001-1",
            "job_b_prime_run_id": "gha-10002-1",
            "plugin_set": {"in_tree": ["launchd", "yaml"], "out_of_tree": []},
            "release_number": 1,
            "signer_backend": "ci-env-secret",
            "signer_path": "job-b-ci",
            "site_lock_sha256": "sha256:" + "ab" * 32,
            "site_private_commit": "1" * 40,
            "site_private_tree": "2" * 40,
            "site_repo": "https://github.com/example/tendcf-private-home",
            "tendcf_rev": "a" * 40,
            "tendcf_tree": "b" * 40,
        }

    def _write_target(self, rel_path: str, data: bytes) -> tuple[int, str]:
        p = self.rel_dir / rel_path
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)
        return len(data), hashlib.sha256(data).hexdigest()

    def test_build_and_verify_v11_blobs_including_zero_byte_and_trees(self) -> None:
        policy_bytes = b"policy-tree-tar-bytes"
        empty_blob = b""
        file_blob = b"#!/bin/sh\necho hi\n"
        tree_tar = b"deterministic-tree-tar-payload"

        empty_hex = hashlib.sha256(empty_blob).hexdigest()
        file_hex = hashlib.sha256(file_blob).hexdigest()
        tree_hex = hashlib.sha256(tree_tar).hexdigest()

        goal_doc = {
            "schema_version": 11,
            "host": "ed25519:" + "aa" * 32,
            "domains": {
                "device-trust": {"coverage": "comprehensive", "entries": {}},
                "ade": {
                    "coverage": "comprehensive",
                    "entries": {
                        "artifact-tree": {
                            "skills": {
                                "state": "present",
                                "sha256": f"sha256:{tree_hex}",
                                "file_count": 2,
                                "total_bytes": len(tree_tar),
                            }
                        },
                        "file": {
                            "/Users/alice/Documents/empty": {
                                "state": "present",
                                "content": {"blob": {"sha256": f"sha256:{empty_hex}", "size_bytes": 0}},
                            },
                            "/Users/alice/Documents/script": {
                                "state": "present",
                                "content": {"blob": {"sha256": f"sha256:{file_hex}", "size_bytes": len(file_blob)}},
                            },
                            "/Users/alice/Documents/removed": {"state": "absent"},
                        },
                    },
                },
            },
        }
        goal_bytes = TUF.jcs_bytes(goal_doc)

        blob_empty_key = f"targets/blobs/sha256-{empty_hex}"
        blob_file_key = f"targets/blobs/sha256-{file_hex}"
        tree_key = f"targets/trees/sha256-{tree_hex}.tar"

        digests = {
            "targets/policy-tree.tar": self._write_target("targets/policy-tree.tar", policy_bytes),
            "targets/mac1.goal.json": self._write_target("targets/mac1.goal.json", goal_bytes),
            blob_empty_key: self._write_target(blob_empty_key, empty_blob),
            blob_file_key: self._write_target(blob_file_key, file_blob),
            tree_key: self._write_target(tree_key, tree_tar),
        }

        verified = TUF.build_and_sign_tuf_release(
            trusted_root_bytes=self.root_bytes,
            release_dir=self.rel_dir,
            target_digests=digests,
            custom=self.custom,
            release_version=1,
            targets_signers=[self.tgt_s],
            snapshot_signers=[self.snap_s],
            timestamp_signers=[self.ts_s],
            now=NOW,
        )
        self.assertEqual(verified.targets.targets[blob_empty_key].length, 0)
        self.assertEqual(verified.targets.targets[tree_key].length, len(tree_tar))

        required = TUF.verify_v11_goal_targets(goal_doc, verified.targets, goal_raw=goal_bytes)
        self.assertEqual(required, tuple(sorted([blob_empty_key, blob_file_key, tree_key])))

    def test_refuses_content_addressed_digest_mismatch_and_length_bounds(self) -> None:
        good_hex = "11" * 32
        wrong_hex = "22" * 32

        # Path hex != hashes.sha256 for blob and tree
        with self.assertRaises(TUF.TufReleaseError):
            TUF._validate_target_entry_bounds(f"targets/blobs/sha256-{good_hex}", 10, wrong_hex)
        with self.assertRaises(TUF.TufReleaseError):
            TUF._validate_target_entry_bounds(f"targets/trees/sha256-{good_hex}.tar", 10, wrong_hex)

        # Length bounds: blob 0..16 MiB, tree 1..512 MiB
        self.assertEqual(TUF._validate_target_entry_bounds(f"targets/blobs/sha256-{good_hex}", 0, good_hex), (0, good_hex))
        self.assertEqual(
            TUF._validate_target_entry_bounds(f"targets/blobs/sha256-{good_hex}", TUF.MAX_V11_BLOB_BYTES, good_hex),
            (TUF.MAX_V11_BLOB_BYTES, good_hex),
        )
        with self.assertRaises(TUF.TufReleaseError):
            TUF._validate_target_entry_bounds(f"targets/blobs/sha256-{good_hex}", TUF.MAX_V11_BLOB_BYTES + 1, good_hex)

        with self.assertRaises(TUF.TufReleaseError):
            TUF._validate_target_entry_bounds(f"targets/trees/sha256-{good_hex}.tar", 0, good_hex)
        self.assertEqual(
            TUF._validate_target_entry_bounds(f"targets/trees/sha256-{good_hex}.tar", TUF.MAX_V11_TREE_BYTES, good_hex),
            (TUF.MAX_V11_TREE_BYTES, good_hex),
        )
        with self.assertRaises(TUF.TufReleaseError):
            TUF._validate_target_entry_bounds(
                f"targets/trees/sha256-{good_hex}.tar", TUF.MAX_V11_TREE_BYTES + 1, good_hex
            )

        # Invalid target path shapes refused
        for bad_path in (
            "targets/blobs/not-a-sha",
            "targets/blobs/sha256-" + "AA" * 32,
            "targets/trees/sha256-" + good_hex,
            "targets/blobs/../policy-tree.tar",
        ):
            with self.assertRaises(TUF.TufReleaseError, msg=bad_path):
                TUF._validate_target_entry_bounds(bad_path, 1, good_hex)

    def test_verify_v11_goal_targets_catches_missing_and_mismatched_entries(self) -> None:
        goal_path = REPO / "examples" / "v11" / "goal-file.json"
        goal_raw = goal_path.read_bytes()
        goal_doc = json.loads(goal_raw)
        tuf_doc = json.loads((REPO / "examples" / "v11" / "tuf-targets.json").read_text(encoding="utf-8"))
        tmap = {
            tpath: TUF.VerifiedTargetEntry(path=tpath, length=entry["length"], sha256=entry["hashes"]["sha256"])
            for tpath, entry in tuf_doc["signed"]["targets"].items()
        }

        # Canonical v11 example passes!
        req = TUF.verify_v11_goal_targets(goal_doc, tmap, goal_raw=goal_raw)
        self.assertEqual(len(req), 2)

        # Missing policy-tree.tar refused
        no_policy = {k: v for k, v in tmap.items() if k != "targets/policy-tree.tar"}
        with self.assertRaises(TUF.TufReleaseError):
            TUF.verify_v11_goal_targets(goal_doc, no_policy, goal_raw=goal_raw)

        # Wrong goal_raw refused
        with self.assertRaises(TUF.TufReleaseError):
            TUF.verify_v11_goal_targets(goal_doc, tmap, goal_raw=b"{}")

        # Missing blob target refused
        no_blob = {k: v for k, v in tmap.items() if not k.startswith("targets/blobs/")}
        with self.assertRaises(TUF.TufReleaseError):
            TUF.verify_v11_goal_targets(goal_doc, no_blob)

        # Mismatched blob length refused
        bad_len = dict(tmap)
        for k, v in list(bad_len.items()):
            if k.startswith("targets/blobs/"):
                bad_len[k] = TUF.VerifiedTargetEntry(path=k, length=v.length + 1, sha256=v.sha256)
        with self.assertRaises(TUF.TufReleaseError):
            TUF.verify_v11_goal_targets(goal_doc, bad_len)

        # Missing tree target refused
        no_tree = {k: v for k, v in tmap.items() if not k.startswith("targets/trees/")}
        with self.assertRaises(TUF.TufReleaseError):
            TUF.verify_v11_goal_targets(goal_doc, no_tree)


if __name__ == "__main__":
    unittest.main()
