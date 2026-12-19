"""Hermetic contract and fault tests for tools/audit_spool_shipper.py (Phase 2 Stage 7).

Runs under isolated pure-stdlib `python3 -I -S -m unittest discover -s tests/audit -p "test_audit_spool_shipper.py" -v`
with zero third-party dependencies.

Covers:
  1. Full offline disconnect -> buffer multiple batches -> reconnect -> ship ->
     receive -> `tools/audit_index.py` rebuild/join equivalence (single-device
     and multi-device fleet, plus `audit_log.verify_local_against_sink`).
  2. Deterministic batch packaging (`batch_id`, `device_id`, `seq_start`,
     `seq_end`, `entries_sha256`, `entries`), size/entry bounds, and private
     `0o600` atomic `shipper_state.json` checkpoints.
  3. Idempotent duplicate and overlapping reconnect batch replays (zero
     duplicate archive lines, zero duplicate SQLite rows).
  4. Interrupted transport mid-ship, dropped-ack retry, and bogus-ack refusal
     (checkpoint never advances on transport failure; retry resumes cleanly).
  5. Fail-closed refusal with zero partial archive or SQLite writes on tampered
     payload/hash, broken hash chain (shipper-side before shipping a single byte
     and receiver-side), equivocating replay, sequence gap, and mismatched
     device/source identity.
  6. Fail-closed security boundary: symlinked spool/log/state/dropbox/archive,
     dangling symlinks, path traversal (`..`), hardlinks, unsafe file modes,
     and overlapping `index_db` paths.
  7. End-to-end CLI (`ship`, `receive`, `status`) under `python3 -I -S`.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
AUDIT_LOG_TOOL = REPO_ROOT / "tools" / "audit_log.py"
AUDIT_INDEX_TOOL = REPO_ROOT / "tools" / "audit_index.py"
SHIPPER_TOOL = REPO_ROOT / "tools" / "audit_spool_shipper.py"


def _load_module(name: str, path: Path) -> Any:
    existing = sys.modules.get(name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


audit_log = _load_module("_tendcf_test_audit_log_for_shipper", AUDIT_LOG_TOOL)
audit_index = _load_module("_tendcf_test_audit_index_for_shipper", AUDIT_INDEX_TOOL)
shipper_mod = _load_module("_tendcf_test_audit_spool_shipper", SHIPPER_TOOL)

H_REL_1 = "sha256:" + "1" * 64
H_GOAL_1 = "sha256:" + "2" * 64
H_PROJ_1 = "sha256:" + "3" * 64
H_REL_2 = "sha256:" + "4" * 64
H_GOAL_2 = "sha256:" + "5" * 64
H_PROJ_2 = "sha256:" + "6" * 64
H_DEC_1 = "sha256:" + "a" * 64
H_DEC_2 = "sha256:" + "b" * 64
OWNER_KEY = "ed25519:" + "c" * 64


def _append_sample_release_cycle(
    spool: Any,
    *,
    release: str,
    rel_h: str,
    goal_h: str,
    proj_h: str,
    dec_h: str,
    ts_prefix: str,
    start_mono: int = 1000,
) -> list[dict[str, Any]]:
    """Append 4 canonical audit events representing one release+consent+promise+heartbeat cycle."""
    events: list[dict[str, Any]] = []
    events.append(
        spool.append(
            "release_decision",
            {
                "release": release,
                "release_sha256": rel_h,
                "goal_sha256": goal_h,
                "projection_sha256": proj_h,
                "verdict": "pass",
                "validator_version": "0.1.0",
            },
            ts=f"{ts_prefix}01.000000Z",
            mono_ms=start_mono,
        )
    )
    events.append(
        spool.append(
            "consent_decision",
            {
                "verdict": "accept",
                "key_id": OWNER_KEY,
                "decided_at": f"{ts_prefix}02.000000Z",
                "decision_sha256": dec_h,
                "ceremony_class": "ordinary",
            },
            ts=f"{ts_prefix}02.000000Z",
            mono_ms=start_mono + 100,
        )
    )
    events.append(
        spool.append(
            "promise_outcome",
            {
                "release": release,
                "domain": "packages",
                "bundle": "base-tools",
                "entry": "pkg/curl",
                "mode": "enforce",
                "outcome": "repaired",
            },
            ts=f"{ts_prefix}03.000000Z",
            mono_ms=start_mono + 200,
        )
    )
    events.append(
        spool.append(
            "heartbeat",
            {
                "running_release": release,
                "goal_sha256": goal_h,
                "projection_sha256": proj_h,
                "converged": True,
                "unshipped_count": 0,
            },
            ts=f"{ts_prefix}04.000000Z",
            mono_ms=start_mono + 300,
        )
    )
    return events


class AuditSpoolShipperTestBase(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="tendcf_shipper_test_")
        self.root = Path(self._tmp.name)
        os.chmod(self.root, 0o700)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _mk_private_dir(self, name: str) -> Path:
        d = self.root / name
        d.mkdir(mode=0o700, parents=True, exist_ok=True)
        os.chmod(d, 0o700)
        return d

    def _make_spool(self, name: str, *, host: str = "mac-studio", src: str = "tendcf") -> Any:
        return audit_log.AuditSpool(self.root / name, host=host, src=src, boot_id="boot-test-1")


class TestOfflineDisconnectReconnectAndIndexEquivalence(AuditSpoolShipperTestBase):
    def test_offline_buffer_multi_batch_reconnect_and_audit_index_rebuild_equivalence(self) -> None:
        """Full offline disconnect -> multi-batch backlog -> reconnect -> ship -> receive -> rebuild equivalence."""
        spool = self._make_spool("spool-mac", host="mac-studio")
        dropbox = self._mk_private_dir("dropbox")
        archive = self._mk_private_dir("archive")
        idx_dir = self._mk_private_dir("idx")
        live_db = idx_dir / "fleet-live.sqlite3"
        rebuilt_db = idx_dir / "fleet-rebuilt.sqlite3"

        # Phase 1: Online — emit 4 events, ship in batches of 2, receive into archive + SQLite.
        _append_sample_release_cycle(
            spool,
            release="2026-12-18.1",
            rel_h=H_REL_1,
            goal_h=H_GOAL_1,
            proj_h=H_PROJ_1,
            dec_h=H_DEC_1,
            ts_prefix="2026-12-18T10:00:",
            start_mono=1000,
        )

        transport = shipper_mod.LocalArchiveTransport(dropbox)
        shipper = shipper_mod.SpoolShipper(
            spool.spool_dir, transport, device_id="mac-studio", max_batch_entries=2
        )
        run1 = shipper.ship()
        self.assertTrue(run1.ok)
        self.assertEqual(run1.batches_sent, 2)
        self.assertEqual(run1.entries_shipped, 4)
        self.assertEqual(run1.remaining_entries, 0)
        self.assertEqual(run1.last_shipped_seq, 4)

        # Verify shipper_state.json permissions are strictly 0o600.
        st_state = os.lstat(shipper.state_path)
        self.assertEqual(stat.S_IMODE(st_state.st_mode), 0o600)

        receiver = shipper_mod.ArchiveReceiver(archive, index_db=live_db, index_scope="fleet")
        drain1 = receiver.drain_dropbox(dropbox, delete_processed=True)
        self.assertTrue(drain1.ok)
        self.assertEqual(drain1.batches_processed, 2)
        self.assertEqual(drain1.accepted, 4)
        self.assertEqual(drain1.duplicates, 0)
        self.assertEqual(list(dropbox.glob("*.batch.json")), [])

        # Phase 2: Offline disconnect — buffer 8 more events locally across 2 cycles.
        _append_sample_release_cycle(
            spool,
            release="2026-12-18.2",
            rel_h=H_REL_2,
            goal_h=H_GOAL_2,
            proj_h=H_PROJ_2,
            dec_h=H_DEC_2,
            ts_prefix="2026-12-18T11:00:",
            start_mono=5000,
        )
        for i in range(4):
            spool.append(
                "promise_outcome",
                {
                    "release": "2026-12-18.2",
                    "domain": "services",
                    "bundle": "edge",
                    "entry": f"svc/worker-{i}",
                    "mode": "enforce",
                    "outcome": "success",
                },
                ts=f"2026-12-18T11:01:0{i}.000000Z",
                mono_ms=6000 + i * 10,
            )

        status_offline = shipper.status()
        self.assertEqual(status_offline["spool_tip_seq"], 12)
        self.assertEqual(status_offline["last_shipped_seq"], 4)
        self.assertEqual(status_offline["pending_entries"], 8)

        # Phase 3: Reconnect — ship backlog with max_batch_entries=3 (3 batches: 3 + 3 + 2).
        shipper_reconnect = shipper_mod.SpoolShipper(
            spool.spool_dir, transport, device_id="mac-studio", max_batch_entries=3
        )
        run2 = shipper_reconnect.ship()
        self.assertTrue(run2.ok)
        self.assertEqual(run2.batches_sent, 3)
        self.assertEqual(run2.entries_shipped, 8)
        self.assertEqual(run2.remaining_entries, 0)
        self.assertEqual(run2.last_shipped_seq, 12)

        drain2 = receiver.drain_dropbox(dropbox, delete_processed=True)
        self.assertTrue(drain2.ok)
        self.assertEqual(drain2.batches_processed, 3)
        self.assertEqual(drain2.accepted, 8)
        self.assertEqual(drain2.duplicates, 0)

        # Second ship with nothing pending is a clean no-op.
        run3 = shipper_reconnect.ship()
        self.assertTrue(run3.ok)
        self.assertEqual(run3.batches_sent, 0)
        self.assertEqual(run3.entries_shipped, 0)
        self.assertEqual(run3.last_shipped_seq, 12)

        # Phase 4: Verify audit_log forensic check passes against the committed archive!
        verify_report = audit_log.verify_local_against_sink(
            spool.log_path,
            receiver.stream_dir_for("mac-studio", "tendcf"),
            expected_host="mac-studio",
            expected_src="tendcf",
        )
        self.assertTrue(verify_report.ok, f"verify findings: {verify_report.findings}")
        self.assertEqual(verify_report.local_count, 12)
        self.assertEqual(verify_report.sink_count, 12)

        # Phase 5: Rebuild a fresh SQLite index from scratch via audit_index.rebuild()
        # and prove 100% canonical snapshot and join equivalence!
        rebuild_res = audit_index.rebuild(rebuilt_db, scope="fleet", sink_roots=[archive])
        self.assertEqual(rebuild_res.streams_processed, 1)
        self.assertEqual(rebuild_res.total_events, 12)

        with audit_index.AuditIndex(live_db, scope="fleet", create=False, read_only=True) as live_idx:
            live_snap = live_idx.export_canonical_snapshot()
            live_joins = live_idx.query_release_joins(host="mac-studio")
        with audit_index.AuditIndex(rebuilt_db, scope="fleet", create=False, read_only=True) as reb_idx:
            reb_snap = reb_idx.export_canonical_snapshot()
            reb_joins = reb_idx.query_release_joins(host="mac-studio")

        self.assertEqual(live_snap, reb_snap)
        self.assertEqual(live_joins, reb_joins)
        self.assertEqual(len(live_joins), 2)
        self.assertEqual(live_joins[0]["release"], "2026-12-18.1")
        self.assertEqual(live_joins[0]["promise_summary"]["total"], 1)
        self.assertEqual(live_joins[1]["release"], "2026-12-18.2")
        self.assertEqual(live_joins[1]["promise_summary"]["total"], 5)

    def test_multi_device_fleet_shipping_and_rebuild_equivalence(self) -> None:
        """Two independent devices ship out-of-order to the same fleet archive & SQLite index."""
        spool_a = self._make_spool("spool-a", host="host-alpha")
        spool_b = self._make_spool("spool-b", host="host-beta")
        dropbox = self._mk_private_dir("dropbox")
        archive = self._mk_private_dir("archive")
        idx_dir = self._mk_private_dir("idx")
        live_db = idx_dir / "fleet.sqlite3"
        rebuilt_db = idx_dir / "fleet-rebuilt.sqlite3"

        _append_sample_release_cycle(
            spool_a,
            release="2026-12-18.1",
            rel_h=H_REL_1,
            goal_h=H_GOAL_1,
            proj_h=H_PROJ_1,
            dec_h=H_DEC_1,
            ts_prefix="2026-12-18T12:00:",
        )
        _append_sample_release_cycle(
            spool_b,
            release="2026-12-18.1",
            rel_h=H_REL_2,
            goal_h=H_GOAL_2,
            proj_h=H_PROJ_2,
            dec_h=H_DEC_2,
            ts_prefix="2026-12-18T12:05:",
        )

        transport = shipper_mod.LocalArchiveTransport(dropbox)
        # Ship beta before alpha to verify multi-host out-of-order arrival.
        res_b = shipper_mod.SpoolShipper(spool_b.spool_dir, transport, max_batch_entries=2).ship()
        res_a = shipper_mod.SpoolShipper(spool_a.spool_dir, transport, max_batch_entries=2).ship()
        self.assertTrue(res_a.ok and res_b.ok)

        receiver = shipper_mod.ArchiveReceiver(archive, index_db=live_db, index_scope="fleet")
        drain = receiver.drain_dropbox(dropbox, delete_processed=True)
        self.assertEqual(drain.batches_processed, 4)
        self.assertEqual(drain.accepted, 8)

        audit_index.rebuild(rebuilt_db, scope="fleet", sink_roots=[archive])
        with audit_index.AuditIndex(live_db, scope="fleet", create=False, read_only=True) as live_idx:
            snap_live = live_idx.export_canonical_snapshot()
        with audit_index.AuditIndex(rebuilt_db, scope="fleet", create=False, read_only=True) as reb_idx:
            snap_reb = reb_idx.export_canonical_snapshot()
        self.assertEqual(snap_live, snap_reb)
        self.assertEqual(len(snap_live["fleet_status"]), 2)


class TestDeterministicBatchingAndSizeBounds(AuditSpoolShipperTestBase):
    def test_batch_envelope_determinism_and_byte_bounds(self) -> None:
        spool = self._make_spool("spool-det", host="det-host")
        for i in range(6):
            spool.append(
                "heartbeat",
                {
                    "running_release": "2026-12-18.1",
                    "goal_sha256": H_GOAL_1,
                    "projection_sha256": H_PROJ_1,
                    "converged": True,
                    "unshipped_count": 6 - i,
                },
                ts=f"2026-12-18T13:00:0{i}.000000Z",
                mono_ms=100 + i,
            )

        records, dev, src = shipper_mod.load_verified_spool_entries(spool.spool_dir)
        self.assertEqual((dev, src), ("det-host", "tendcf"))
        entries = [r for r, _ in records[:3]]

        env1 = shipper_mod.build_batch_envelope(entries, device_id="det-host")
        # Rebuild with reversed dict key insertion order to verify JCS determinism.
        entries_reordered = [{k: e[k] for k in reversed(list(e.keys()))} for e in entries]
        env2 = shipper_mod.build_batch_envelope(entries_reordered, device_id="det-host")
        self.assertEqual(env1.entries_sha256, env2.entries_sha256)
        self.assertEqual(env1.batch_id, env2.batch_id)
        self.assertEqual(env1.to_bytes(), env2.to_bytes())
        self.assertEqual(env1.canonical_filename(), env2.canonical_filename())

        # Size-bounded splitting: each heartbeat line is ~561 bytes; cap at 700 bytes => 1 entry/batch.
        captured: list[Any] = []

        def _capture_transport(env: Any) -> dict[str, Any]:
            captured.append(env)
            return {
                "ok": True,
                "device_id": env.device_id,
                "src": env.src,
                "batch_id": env.batch_id,
                "acked_seq": env.seq_end,
                "acked_entry_hash": env.entries[-1]["h"],
                "accepted": len(env.entries),
                "duplicates": 0,
            }

        shipper = shipper_mod.SpoolShipper(
            spool.spool_dir,
            _capture_transport,
            max_batch_entries=100,
            max_batch_bytes=700,
        )
        res = shipper.ship()
        self.assertTrue(res.ok)
        self.assertGreaterEqual(len(captured), 3)
        self.assertEqual(sum(len(e.entries) for e in captured), 6)
        for env in captured:
            self.assertLessEqual(len(env.entries), 2)
            batch_line_bytes = sum(len(audit_log.jcs_dumps(e)) + 1 for e in env.entries)
            self.assertLessEqual(batch_line_bytes, 700)

        # Multi-entry packing under byte cap: 2 records (~1122 bytes) fit in 1200 bytes; 3rd spills.
        captured_pack: list[Any] = []

        def _capture_pack(env: Any) -> dict[str, Any]:
            captured_pack.append(env)
            return {
                "ok": True,
                "device_id": env.device_id,
                "src": env.src,
                "batch_id": env.batch_id,
                "acked_seq": env.seq_end,
                "acked_entry_hash": env.entries[-1]["h"],
                "accepted": len(env.entries),
                "duplicates": 0,
            }

        pack_state = self._mk_private_dir("pack-state")
        res_pack = shipper_mod.SpoolShipper(
            spool.spool_dir,
            _capture_pack,
            state_dir=pack_state,
            max_batch_entries=100,
            max_batch_bytes=1200,
        ).ship()
        self.assertTrue(res_pack.ok)
        self.assertEqual(len(captured_pack), 3)
        for env in captured_pack:
            self.assertEqual(len(env.entries), 2)
            self.assertLessEqual(sum(len(audit_log.jcs_dumps(e)) + 1 for e in env.entries), 1200)

    def test_oversized_single_record_enforces_max_batch_bytes_fail_closed(self) -> None:
        """A single record exceeding max_batch_bytes must fail closed before calling transport."""
        spool = self._make_spool("spool-oversize", host="bound-host")
        spool.append(
            "heartbeat",
            {
                "running_release": "2026-12-18.1",
                "goal_sha256": H_GOAL_1,
                "projection_sha256": H_PROJ_1,
                "converged": True,
                "unshipped_count": 1,
            },
            ts="2026-12-18T13:10:00.000000Z",
            mono_ms=10,
        )
        # Second record is significantly larger (release_decision carries 3 SHA-256 digests).
        spool.append(
            "release_decision",
            {
                "release": "2026-12-18.1",
                "release_sha256": H_REL_1,
                "goal_sha256": H_GOAL_1,
                "projection_sha256": H_PROJ_1,
                "verdict": "pass",
                "validator_version": "0.1.0",
            },
            ts="2026-12-18T13:10:01.000000Z",
            mono_ms=20,
        )
        spool.append(
            "heartbeat",
            {
                "running_release": "2026-12-18.1",
                "goal_sha256": H_GOAL_1,
                "projection_sha256": H_PROJ_1,
                "converged": True,
                "unshipped_count": 0,
            },
            ts="2026-12-18T13:10:02.000000Z",
            mono_ms=30,
        )

        records, _, _ = shipper_mod.load_verified_spool_entries(spool.spool_dir)
        line1_bytes = len(records[0][1]) + 1
        line2_bytes = len(records[1][1]) + 1
        self.assertGreater(line1_bytes, shipper_mod.MIN_BATCH_BYTES)
        self.assertGreater(line2_bytes, line1_bytes)

        # Case 1: max_batch_bytes=256 (MIN_BATCH_BYTES) rejects the first record before transport!
        calls: list[Any] = []

        def _recording_transport(env: Any) -> dict[str, Any]:
            calls.append(env)
            return {
                "ok": True,
                "device_id": env.device_id,
                "src": env.src,
                "batch_id": env.batch_id,
                "acked_seq": env.seq_end,
                "acked_entry_hash": env.entries[-1]["h"],
                "accepted": len(env.entries),
                "duplicates": 0,
            }

        state_min = self._mk_private_dir("state-min")
        shipper_min = shipper_mod.SpoolShipper(
            spool.spool_dir,
            _recording_transport,
            state_dir=state_min,
            max_batch_bytes=shipper_mod.MIN_BATCH_BYTES,
        )
        with self.assertRaisesRegex(
            shipper_mod.SpoolVerificationError,
            r"seq 1 .* exceeds max_batch_bytes",
        ):
            shipper_min.ship()
        self.assertEqual(calls, [])
        self.assertFalse(shipper_min.state_path.exists())

        # Case 2: Exact boundary (line1_bytes - 1) fails closed before calling transport.
        state_minus1 = self._mk_private_dir("state-minus1")
        shipper_minus1 = shipper_mod.SpoolShipper(
            spool.spool_dir,
            _recording_transport,
            state_dir=state_minus1,
            max_batch_bytes=line1_bytes - 1,
        )
        with self.assertRaisesRegex(
            shipper_mod.SpoolVerificationError,
            r"seq 1 .* exceeds max_batch_bytes",
        ):
            shipper_minus1.ship()
        self.assertEqual(calls, [])
        self.assertFalse(shipper_minus1.state_path.exists())

        # Case 3: Exact boundary (line1_bytes) ships seq 1 cleanly, then fails closed BEFORE
        # calling transport for oversized seq 2; raising max_batch_bytes resumes from seq 2.
        state_mixed = self._mk_private_dir("state-mixed")
        shipper_mixed = shipper_mod.SpoolShipper(
            spool.spool_dir,
            _recording_transport,
            state_dir=state_mixed,
            max_batch_bytes=line1_bytes,
        )
        with self.assertRaisesRegex(
            shipper_mod.SpoolVerificationError,
            r"seq 2 .* exceeds max_batch_bytes",
        ):
            shipper_mixed.ship()
        self.assertEqual(len(calls), 1)
        self.assertEqual((calls[0].seq_start, calls[0].seq_end), (1, 1))
        saved = json.loads(shipper_mixed.state_path.read_text(encoding="utf-8"))
        self.assertEqual(saved["last_shipped_seq"], 1)

        # Resume with max_batch_bytes=line2_bytes -> ships seq 2 and seq 3 cleanly!
        res_resume = shipper_mod.SpoolShipper(
            spool.spool_dir,
            _recording_transport,
            state_dir=state_mixed,
            max_batch_bytes=line2_bytes,
        ).ship()
        self.assertTrue(res_resume.ok)
        self.assertEqual(res_resume.last_shipped_seq, 3)
        self.assertEqual(res_resume.entries_shipped, 2)
        for env in calls:
            self.assertLessEqual(
                sum(len(audit_log.jcs_dumps(e)) + 1 for e in env.entries),
                line2_bytes,
            )


class TestIdempotentReplayAndInterruptedTransport(AuditSpoolShipperTestBase):
    def test_idempotent_duplicate_and_overlapping_batch_replay(self) -> None:
        spool = self._make_spool("spool-dup", host="replay-host")
        for i in range(6):
            spool.append(
                "heartbeat",
                {
                    "running_release": "2026-12-18.1",
                    "goal_sha256": H_GOAL_1,
                    "projection_sha256": H_PROJ_1,
                    "converged": True,
                },
                ts=f"2026-12-18T14:00:0{i}.000000Z",
                mono_ms=200 + i,
            )
        records, _, _ = shipper_mod.load_verified_spool_entries(spool.spool_dir)
        all_entries = [r for r, _ in records]

        archive = self._mk_private_dir("archive")
        idx_dir = self._mk_private_dir("idx")
        db_path = idx_dir / "fleet.sqlite3"
        receiver = shipper_mod.ArchiveReceiver(archive, index_db=db_path, index_scope="fleet")

        batch_1_3 = shipper_mod.build_batch_envelope(all_entries[0:3], device_id="replay-host")
        r1 = receiver.receive_batch(batch_1_3, receive_ts="2026-12-18T14:05:00.000000Z")
        self.assertEqual((r1.accepted, r1.duplicates, r1.last_seq), (3, 0, 3))
        self.assertEqual((r1.index_inserted, r1.index_duplicates), (3, 0))

        day_file = Path(r1.archive_stream_dir) / "2026-12-18.jsonl"
        bytes_after_r1 = day_file.read_bytes()

        # Exact duplicate replay of seq 1..3 -> zero new writes, zero SQLite duplicates!
        r_dup = receiver.receive_batch(batch_1_3, receive_ts="2026-12-18T14:06:00.000000Z")
        self.assertEqual((r_dup.accepted, r_dup.duplicates, r_dup.last_seq), (0, 3, 3))
        self.assertEqual((r_dup.index_inserted, r_dup.index_duplicates), (0, 3))
        self.assertEqual(day_file.read_bytes(), bytes_after_r1)

        # Overlapping replay seq 2..6 -> skips 2..3 (2 dups), commits ONLY 4..6 (3 accepted)!
        batch_2_6 = shipper_mod.build_batch_envelope(all_entries[1:6], device_id="replay-host")
        r_ov = receiver.receive_batch(batch_2_6, receive_ts="2026-12-18T14:07:00.000000Z")
        self.assertEqual((r_ov.accepted, r_ov.duplicates, r_ov.last_seq), (3, 2, 6))
        self.assertEqual((r_ov.index_inserted, r_ov.index_duplicates), (3, 3))

        lines = day_file.read_bytes().splitlines()
        self.assertEqual(len(lines), 6)
        seqs = [json.loads(line)["seq"] for line in lines]
        self.assertEqual(seqs, [1, 2, 3, 4, 5, 6])

        with audit_index.AuditIndex(db_path, scope="fleet", create=False, read_only=True) as idx:
            fleet_st = idx.query_fleet_status()
        self.assertEqual(fleet_st[0]["event_count"], 6)

    def test_interrupted_transport_mid_ship_and_dropped_ack_recovery(self) -> None:
        spool = self._make_spool("spool-net", host="laptop-1")
        for i in range(6):
            spool.append(
                "heartbeat",
                {
                    "running_release": "2026-12-18.1",
                    "goal_sha256": H_GOAL_1,
                    "projection_sha256": H_PROJ_1,
                    "converged": True,
                },
                ts=f"2026-12-18T15:00:0{i}.000000Z",
                mono_ms=300 + i,
            )
        archive = self._mk_private_dir("archive")
        receiver = shipper_mod.ArchiveReceiver(archive)

        # Scenario A: Transport fails BEFORE delivery on batch 2.
        calls = {"n": 0}

        def _flaky_transport(env: Any) -> Any:
            calls["n"] += 1
            if calls["n"] == 2:
                raise shipper_mod.BatchTransportError("simulated link drop mid-ship")
            if calls["n"] == 3:
                # Scenario B: Batch 2 reaches receiver, THEN ack is dropped on the wire!
                receiver.receive_batch(env)
                raise shipper_mod.BatchTransportError("simulated dropped ack after commit")
            return receiver.receive_batch(env).to_ack()

        shipper = shipper_mod.SpoolShipper(
            spool.spool_dir, _flaky_transport, max_batch_entries=2
        )

        # Attempt 1: batch 1 (seq 1..2) succeeds; batch 2 fails before delivery.
        r1 = shipper.ship()
        self.assertFalse(r1.ok)
        self.assertIn("simulated link drop", r1.error or "")
        self.assertEqual(r1.batches_sent, 1)
        self.assertEqual(r1.last_shipped_seq, 2)
        self.assertEqual(r1.remaining_entries, 4)
        saved_1 = json.loads(shipper.state_path.read_text(encoding="utf-8"))
        self.assertEqual(saved_1["last_shipped_seq"], 2)

        # Attempt 2: batch 2 (seq 3..4) commits on archive, then drops ack -> checkpoint stays at 2!
        r2 = shipper.ship()
        self.assertFalse(r2.ok)
        self.assertIn("dropped ack", r2.error or "")
        self.assertEqual(r2.last_shipped_seq, 2)
        self.assertEqual(r2.remaining_entries, 4)
        saved_2 = json.loads(shipper.state_path.read_text(encoding="utf-8"))
        self.assertEqual(saved_2["last_shipped_seq"], 2)

        # Attempt 3: reconnect! Batch 2 replays idempotently (2 dups) and batch 3 (seq 5..6) commits.
        r3 = shipper.ship()
        self.assertTrue(r3.ok)
        self.assertEqual(r3.batches_sent, 2)
        self.assertEqual(r3.entries_shipped, 2)
        self.assertEqual(r3.duplicates, 2)
        self.assertEqual(r3.remaining_entries, 0)
        self.assertEqual(r3.last_shipped_seq, 6)

        st_arch = shipper_mod.inspect_archive_status(archive)
        self.assertEqual(st_arch["streams"][0]["last_seq"], 6)
        self.assertEqual(st_arch["streams"][0]["event_count"], 6)

    def test_forged_or_regressed_ack_does_not_advance_checkpoint(self) -> None:
        spool = self._make_spool("spool-badack", host="host-ack")
        spool.append(
            "heartbeat",
            {
                "running_release": "2026-12-18.1",
                "goal_sha256": H_GOAL_1,
                "projection_sha256": H_PROJ_1,
                "converged": True,
            },
            ts="2026-12-18T15:10:00.000000Z",
            mono_ms=1,
        )

        def _bad_hash_transport(env: Any) -> dict[str, Any]:
            return {
                "ok": True,
                "device_id": env.device_id,
                "src": env.src,
                "batch_id": env.batch_id,
                "acked_seq": env.seq_end,
                "acked_entry_hash": "sha256:" + "f" * 64,
                "accepted": 1,
                "duplicates": 0,
            }

        shipper = shipper_mod.SpoolShipper(spool.spool_dir, _bad_hash_transport)
        res = shipper.ship()
        self.assertFalse(res.ok)
        self.assertEqual(res.last_shipped_seq, 0)
        self.assertFalse(shipper.state_path.exists())


class TestFailClosedTamperGapChainAndDeviceChecks(AuditSpoolShipperTestBase):
    def _build_three_entries(self, host: str = "mac-1") -> tuple[Any, list[dict[str, Any]]]:
        spool = self._make_spool(f"spool-{host}", host=host)
        for i in range(3):
            spool.append(
                "heartbeat",
                {
                    "running_release": "2026-12-18.1",
                    "goal_sha256": H_GOAL_1,
                    "projection_sha256": H_PROJ_1,
                    "converged": True,
                    "unshipped_count": i,
                },
                ts=f"2026-12-18T16:00:0{i}.000000Z",
                mono_ms=10 + i,
            )
        records, _, _ = shipper_mod.load_verified_spool_entries(spool.spool_dir)
        return spool, [r for r, _ in records]

    def test_tampered_batch_payload_and_hash_refused_with_zero_writes(self) -> None:
        _, entries = self._build_three_entries("mac-tamper")
        archive = self._mk_private_dir("archive")
        idx_dir = self._mk_private_dir("idx")
        db_path = idx_dir / "fleet.sqlite3"
        receiver = shipper_mod.ArchiveReceiver(archive, index_db=db_path)

        env = shipper_mod.build_batch_envelope(entries, device_id="mac-tamper")

        # Case 1: Tamper payload field without updating entries_sha256 / entry h.
        raw_good = env.to_bytes()
        tampered = json.loads(raw_good.decode("utf-8"))
        tampered["entries"][1]["data"]["converged"] = False
        self.assertNotEqual(audit_log.jcs_dumps(tampered) + b"\n", raw_good)
        with self.assertRaisesRegex(shipper_mod.SpoolVerificationError, r"audit_log verification"):
            receiver.receive_batch(tampered)

        # Case 2: Tamper entries_sha256 directly on an independent pristine envelope.
        bad_sha = json.loads(raw_good.decode("utf-8"))
        bad_sha["entries_sha256"] = "sha256:" + "0" * 64
        self.assertNotEqual(bad_sha["entries_sha256"], env.entries_sha256)
        with self.assertRaisesRegex(shipper_mod.SpoolVerificationError, r"entries_sha256 mismatch"):
            receiver.receive_batch(bad_sha)

        # Case 3: Tamper batch_id directly on an independent pristine envelope.
        bad_bid = json.loads(raw_good.decode("utf-8"))
        bad_bid["batch_id"] = "sha256:" + "e" * 64
        self.assertNotEqual(bad_bid["batch_id"], env.batch_id)
        with self.assertRaisesRegex(shipper_mod.SpoolVerificationError, r"batch_id mismatch"):
            receiver.receive_batch(bad_bid)

        # Case 4: Extra field and duplicate JSON key on independent pristine envelopes.
        extra_field = json.loads(raw_good.decode("utf-8"))
        extra_field["injected"] = "nope"
        with self.assertRaisesRegex(shipper_mod.SpoolVerificationError, r"disallowed extra field"):
            receiver.receive_batch(extra_field)

        raw_dup = raw_good.replace(b'"v":1}', b'"v":1,"v":1}', 1)
        self.assertNotEqual(raw_dup, raw_good)
        with self.assertRaisesRegex(shipper_mod.SpoolVerificationError, r"duplicate"):
            receiver.receive_batch(raw_dup)

        # Zero archive directories or SQLite files created!
        self.assertEqual(list(archive.iterdir()), [])
        self.assertFalse(db_path.exists())

    def test_broken_chain_refused_before_shipping_single_byte_and_on_receiver(self) -> None:
        spool, entries = self._build_three_entries("mac-chain")
        archive = self._mk_private_dir("archive")
        idx_dir = self._mk_private_dir("idx")
        db_path = idx_dir / "fleet.sqlite3"

        # Part A: Corrupt entry #2's prev hash on disk in local spool -> shipper MUST NOT call transport!
        lines = spool.log_path.read_bytes().splitlines()
        corrupt_rec = json.loads(lines[1])
        corrupt_rec["prev"] = "sha256:" + "9" * 64
        # Even if attacker recomputes self-hash h, chain prev != entry[0].h!
        unsigned = {k: v for k, v in corrupt_rec.items() if k != "h"}
        corrupt_rec["h"] = audit_log.compute_envelope_hash(unsigned)
        lines[1] = audit_log.jcs_dumps(corrupt_rec)
        spool.log_path.write_bytes(b"\n".join(lines) + b"\n")

        transport_calls = {"count": 0}

        def _never_called(env: Any) -> dict[str, Any]:
            transport_calls["count"] += 1
            return {}

        shipper = shipper_mod.SpoolShipper(spool.spool_dir, _never_called, max_batch_entries=1)
        with self.assertRaises(shipper_mod.SpoolVerificationError):
            shipper.ship()
        # Even though batch 1 (seq 1) was valid, full-spool verification runs BEFORE shipping a single byte!
        self.assertEqual(transport_calls["count"], 0)
        self.assertFalse(shipper.state_path.exists())

        # Part B: Receiver refuses broken prev link at boundary with committed archive tip.
        receiver = shipper_mod.ArchiveReceiver(archive, index_db=db_path)
        good_b1 = shipper_mod.build_batch_envelope(entries[0:1], device_id="mac-chain")
        receiver.receive_batch(good_b1)

        # Forge a self-consistent seq=2 linking from a bogus prev hash (not entries[0]["h"]).
        forged_seq2 = audit_log.build_envelope(
            host="mac-chain",
            src="tendcf",
            boot_id="boot-fork",
            seq=2,
            prev="sha256:" + "d" * 64,
            event_type="heartbeat",
            data={
                "running_release": "2026-12-18.1",
                "goal_sha256": H_GOAL_1,
                "projection_sha256": H_PROJ_1,
                "converged": False,
            },
            ts="2026-12-18T16:05:00.000000Z",
            mono_ms=99,
        )
        forged_batch = shipper_mod.build_batch_envelope([forged_seq2], device_id="mac-chain")
        with self.assertRaises(shipper_mod.SpoolVerificationError):
            receiver.receive_batch(forged_batch)

        # Archive and SQLite still have ONLY seq=1!
        st = shipper_mod.inspect_archive_status(archive)
        self.assertEqual(st["streams"][0]["last_seq"], 1)
        with audit_index.AuditIndex(db_path, scope="fleet", create=False, read_only=True) as idx:
            self.assertEqual(idx.query_fleet_status()[0]["last_seq"], 1)

    def test_equivocating_replay_refused_fail_closed(self) -> None:
        _, entries = self._build_three_entries("mac-fork")
        archive = self._mk_private_dir("archive")
        receiver = shipper_mod.ArchiveReceiver(archive)
        receiver.receive_batch(shipper_mod.build_batch_envelope(entries[0:2], device_id="mac-fork"))

        # Craft an alternate valid seq=2 linking from entries[0]["h"] with different data!
        alt_seq2 = audit_log.build_envelope(
            host="mac-fork",
            src="tendcf",
            boot_id="boot-alt",
            seq=2,
            prev=entries[0]["h"],
            event_type="heartbeat",
            data={
                "running_release": "2026-12-18.9",
                "goal_sha256": H_GOAL_2,
                "projection_sha256": H_PROJ_2,
                "converged": False,
            },
            ts="2026-12-18T16:09:00.000000Z",
            mono_ms=55,
        )
        fork_batch = shipper_mod.build_batch_envelope([entries[0], alt_seq2], device_id="mac-fork")
        with self.assertRaises(shipper_mod.SpoolVerificationError):
            receiver.receive_batch(fork_batch)

        st = shipper_mod.inspect_archive_status(archive)
        self.assertEqual(st["streams"][0]["last_h"], entries[1]["h"])

    def test_sequence_gap_refused_with_zero_writes(self) -> None:
        _, entries = self._build_three_entries("mac-gap")
        archive = self._mk_private_dir("archive")
        idx_dir = self._mk_private_dir("idx")
        db_path = idx_dir / "fleet.sqlite3"
        receiver = shipper_mod.ArchiveReceiver(archive, index_db=db_path)

        # Gap on empty archive (starts at seq 2 instead of 1) -> zero dirs/files created!
        batch_2_3 = shipper_mod.build_batch_envelope(entries[1:3], device_id="mac-gap")
        with self.assertRaises(shipper_mod.SpoolVerificationError):
            receiver.receive_batch(batch_2_3)
        self.assertEqual(list(archive.iterdir()), [])
        self.assertFalse(db_path.exists())

        # Commit seq 1, then send seq 3 (skipping seq 2) -> refused!
        receiver.receive_batch(shipper_mod.build_batch_envelope(entries[0:1], device_id="mac-gap"))
        batch_3 = shipper_mod.build_batch_envelope(entries[2:3], device_id="mac-gap")
        with self.assertRaises(shipper_mod.SpoolVerificationError):
            receiver.receive_batch(batch_3)
        st = shipper_mod.inspect_archive_status(archive)
        self.assertEqual(st["streams"][0]["last_seq"], 1)

    def test_mismatched_device_id_refused_with_zero_writes(self) -> None:
        _, entries = self._build_three_entries("rogue-host")
        archive = self._mk_private_dir("archive")
        receiver = shipper_mod.ArchiveReceiver(archive, expected_device_id="expected-host")

        batch = shipper_mod.build_batch_envelope(entries, device_id="rogue-host")
        with self.assertRaises(shipper_mod.SpoolVerificationError):
            receiver.receive_batch(batch)
        self.assertEqual(list(archive.iterdir()), [])

        # Also reject batch claiming expected-host while carrying entries from rogue-host.
        spoofed = batch.to_dict()
        spoofed["device_id"] = "expected-host"
        spoofed["batch_id"] = shipper_mod.compute_batch_id(
            v=1,
            device_id="expected-host",
            src="tendcf",
            seq_start=1,
            seq_end=3,
            entries_sha256=spoofed["entries_sha256"],
        )
        with self.assertRaises(shipper_mod.SpoolVerificationError):
            receiver.receive_batch(spoofed)
        self.assertEqual(list(archive.iterdir()), [])


class TestSymlinkTraversalAndFileSecurity(AuditSpoolShipperTestBase):
    def test_symlinked_spool_audit_jsonl_refused_before_shipping(self) -> None:
        real_spool = self._make_spool("real-spool", host="sym-host")
        real_spool.append(
            "heartbeat",
            {
                "running_release": "2026-12-18.1",
                "goal_sha256": H_GOAL_1,
                "projection_sha256": H_PROJ_1,
                "converged": True,
            },
            ts="2026-12-18T17:00:00.000000Z",
            mono_ms=1,
        )

        # Case 1: Symlinked audit.jsonl inside a real private directory.
        fake_dir = self._mk_private_dir("fake-spool")
        os.symlink(real_spool.log_path, fake_dir / "audit.jsonl")

        called = {"n": 0}
        shipper = shipper_mod.SpoolShipper(
            fake_dir, lambda _env: (called.__setitem__("n", called["n"] + 1) or {})
        )
        with self.assertRaises(shipper_mod.SpoolSecurityError):
            shipper.ship()
        self.assertEqual(called["n"], 0)

        # Case 2: Symlinked spool_dir itself.
        sym_spool_dir = self.root / "sym-spool-dir"
        os.symlink(real_spool.spool_dir, sym_spool_dir)
        shipper2 = shipper_mod.SpoolShipper(sym_spool_dir, lambda _env: {})
        with self.assertRaises(shipper_mod.SpoolSecurityError):
            shipper2.ship()

        # Case 3: Dangling symlink state_dir refused.
        dangling_state = self.root / "dangling-state"
        os.symlink(self.root / "nonexistent-target", dangling_state)
        shipper3 = shipper_mod.SpoolShipper(
            real_spool.spool_dir, lambda _env: {}, state_dir=dangling_state
        )
        with self.assertRaises(shipper_mod.SpoolSecurityError):
            shipper3.status()

        # Case 4: Symlinked shipper_state.json refused.
        state_dir = self._mk_private_dir("sym-state-dir")
        dummy_target = self.root / "dummy.json"
        dummy_target.write_text("{}\n", encoding="utf-8")
        os.chmod(dummy_target, 0o600)
        os.symlink(dummy_target, state_dir / "shipper_state.json")
        shipper4 = shipper_mod.SpoolShipper(
            real_spool.spool_dir, lambda _env: {}, state_dir=state_dir
        )
        with self.assertRaises(shipper_mod.SpoolSecurityError):
            shipper4.ship()

        # Case 5: Hardlinked shipper_state.json refused.
        hl_dir = self._mk_private_dir("hl-state-dir")
        state_obj = shipper_mod.ShipperState(
            v=1,
            device_id="sym-host",
            src="tendcf",
            last_shipped_seq=0,
            last_shipped_entry_hash=shipper_mod.GENESIS_HASH,
        )
        st_file = hl_dir / "shipper_state.json"
        st_file.write_bytes(audit_log.jcs_dumps(state_obj.to_dict()) + b"\n")
        os.chmod(st_file, 0o600)
        os.link(st_file, hl_dir / "extra-hardlink.json")
        shipper5 = shipper_mod.SpoolShipper(
            real_spool.spool_dir, lambda _env: {}, state_dir=hl_dir
        )
        with self.assertRaises(shipper_mod.SpoolSecurityError):
            shipper5.ship()

    def test_symlinked_dropbox_archive_and_path_traversal_refused(self) -> None:
        spool = self._make_spool("spool-sec", host="sec-host")
        spool.append(
            "heartbeat",
            {
                "running_release": "2026-12-18.1",
                "goal_sha256": H_GOAL_1,
                "projection_sha256": H_PROJ_1,
                "converged": True,
            },
            ts="2026-12-18T17:10:00.000000Z",
            mono_ms=1,
        )
        records, _, _ = shipper_mod.load_verified_spool_entries(spool.spool_dir)
        env = shipper_mod.build_batch_envelope([records[0][0]], device_id="sec-host")

        # Symlinked batch file inside dropbox -> drain_dropbox refuses!
        dropbox = self._mk_private_dir("dropbox-sym")
        outside = self.root / "outside.batch.json"
        outside.write_bytes(env.to_bytes())
        os.chmod(outside, 0o600)
        os.symlink(outside, dropbox / env.canonical_filename())

        archive = self._mk_private_dir("archive-sec")
        receiver = shipper_mod.ArchiveReceiver(archive)
        with self.assertRaises(shipper_mod.SpoolSecurityError):
            receiver.drain_dropbox(dropbox)

        # Symlinked device directory in archive -> receive_batch refuses!
        decoy_dir = self._mk_private_dir("decoy")
        os.symlink(decoy_dir, archive / "sec-host")
        with self.assertRaises(shipper_mod.SpoolSecurityError):
            receiver.receive_batch(env)

        # Path traversal '..' refused!
        with self.assertRaises(shipper_mod.SpoolSecurityError):
            shipper_mod.SpoolShipper(
                Path(f"{spool.spool_dir}/../spool-sec"), lambda _e: {}
            )

        # Overlapping index_db inside archive_root refused!
        archive2 = self._mk_private_dir("archive-overlap")
        with self.assertRaises(shipper_mod.SpoolSecurityError):
            shipper_mod.ArchiveReceiver(archive2, index_db=archive2 / "fleet.sqlite3")


class TestCLISubcommandsIsolated(AuditSpoolShipperTestBase):
    def _run_cli(self, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, "-I", "-S", "-B", str(SHIPPER_TOOL), *args],
            capture_output=True,
            text=True,
            check=False,
            timeout=30,
        )

    def test_cli_ship_receive_status_end_to_end(self) -> None:
        spool = self._make_spool("cli-spool", host="cli-host")
        _append_sample_release_cycle(
            spool,
            release="2026-12-18.1",
            rel_h=H_REL_1,
            goal_h=H_GOAL_1,
            proj_h=H_PROJ_1,
            dec_h=H_DEC_1,
            ts_prefix="2026-12-18T18:00:",
        )
        dropbox = self._mk_private_dir("cli-dropbox")
        archive = self._mk_private_dir("cli-archive")
        idx_dir = self._mk_private_dir("cli-idx")
        db_path = idx_dir / "fleet.sqlite3"

        # 1. Read-only status BEFORE shipping (must NOT create shipper_state.json or lock file).
        p_st0 = self._run_cli("status", "--spool-dir", str(spool.spool_dir))
        self.assertEqual(p_st0.returncode, 0, p_st0.stderr)
        st0 = json.loads(p_st0.stdout)
        self.assertEqual(st0["spool"]["spool_tip_seq"], 4)
        self.assertEqual(st0["spool"]["last_shipped_seq"], 0)
        self.assertEqual(st0["spool"]["pending_entries"], 4)
        self.assertFalse((spool.spool_dir / "shipper_state.json").exists())
        self.assertFalse((spool.spool_dir / ".shipper.lock").exists())

        # 2. CLI `ship --dropbox` in batches of 2.
        p_ship = self._run_cli(
            "ship",
            "--spool-dir",
            str(spool.spool_dir),
            "--dropbox",
            str(dropbox),
            "--max-batch-entries",
            "2",
        )
        self.assertEqual(p_ship.returncode, 0, p_ship.stderr)
        ship_out = json.loads(p_ship.stdout)
        self.assertTrue(ship_out["ok"])
        self.assertEqual(ship_out["batches_sent"], 2)
        self.assertEqual(ship_out["entries_shipped"], 4)
        self.assertEqual(ship_out["last_shipped_seq"], 4)

        # 3. CLI `receive --dropbox --index-db --delete-processed`.
        p_recv = self._run_cli(
            "receive",
            "--archive-dir",
            str(archive),
            "--dropbox",
            str(dropbox),
            "--index-db",
            str(db_path),
            "--delete-processed",
        )
        self.assertEqual(p_recv.returncode, 0, p_recv.stderr)
        recv_out = json.loads(p_recv.stdout)
        self.assertTrue(recv_out["ok"])
        self.assertEqual(recv_out["batches_processed"], 2)
        self.assertEqual(recv_out["accepted"], 4)
        self.assertTrue(all(r["indexed"] for r in recv_out["results"]))

        # 4. CLI `status --spool-dir --archive-dir`.
        p_st1 = self._run_cli(
            "status",
            "--spool-dir",
            str(spool.spool_dir),
            "--archive-dir",
            str(archive),
        )
        self.assertEqual(p_st1.returncode, 0, p_st1.stderr)
        st1 = json.loads(p_st1.stdout)
        self.assertEqual(st1["spool"]["pending_entries"], 0)
        self.assertEqual(st1["archive"]["stream_count"], 1)
        self.assertEqual(st1["archive"]["streams"][0]["last_seq"], 4)

        # 5. CLI `receive --batch-file` refuses tampered batch with exit code 2.
        tampered_file = self.root / "tampered.batch.json"
        tampered_file.write_text(
            json.dumps({"v": 1, "device_id": "cli-host", "src": "tendcf", "seq_start": 5, "seq_end": 5, "entries_sha256": "sha256:" + "0" * 64, "batch_id": "sha256:" + "0" * 64, "entries": []}),
            encoding="utf-8",
        )
        p_bad = self._run_cli(
            "receive",
            "--archive-dir",
            str(archive),
            "--batch-file",
            str(tampered_file),
        )
        self.assertEqual(p_bad.returncode, 2)

        # 6. Direct CLI `ship --archive-dir --index-db` after appending one more event.
        spool.append(
            "heartbeat",
            {
                "running_release": "2026-12-18.1",
                "goal_sha256": H_GOAL_1,
                "projection_sha256": H_PROJ_1,
                "converged": True,
            },
            ts="2026-12-18T18:05:00.000000Z",
            mono_ms=9999,
        )
        p_direct = self._run_cli(
            "ship",
            "--spool-dir",
            str(spool.spool_dir),
            "--archive-dir",
            str(archive),
            "--index-db",
            str(db_path),
        )
        self.assertEqual(p_direct.returncode, 0, p_direct.stderr)
        direct_out = json.loads(p_direct.stdout)
        self.assertTrue(direct_out["ok"])
        self.assertEqual(direct_out["last_shipped_seq"], 5)
        self.assertEqual(direct_out["entries_shipped"], 1)

        with audit_index.AuditIndex(db_path, scope="fleet", create=False, read_only=True) as idx:
            self.assertEqual(idx.query_fleet_status()[0]["last_seq"], 5)

    def test_extra_edge_cases_device_scope_direct_dropbox_truncation_and_permissions(self) -> None:
        # 1. Empty spool ships cleanly as no-op.
        empty_spool = self._mk_private_dir("empty-spool")
        dropbox = self._mk_private_dir("edge-dropbox")
        archive = self._mk_private_dir("edge-archive")
        idx_dir = self._mk_private_dir("edge-idx")
        dev_db = idx_dir / "device.sqlite3"

        empty_res = shipper_mod.SpoolShipper(
            empty_spool, shipper_mod.LocalArchiveTransport(dropbox), device_id="edge-host"
        ).ship()
        self.assertTrue(empty_res.ok)
        self.assertEqual(empty_res.batches_sent, 0)

        # 2. LocalArchiveTransport with attached device-scoped ArchiveReceiver commits immediately.
        spool = self._make_spool("edge-spool", host="edge-host")
        _append_sample_release_cycle(
            spool,
            release="2026-12-18.1",
            rel_h=H_REL_1,
            goal_h=H_GOAL_1,
            proj_h=H_PROJ_1,
            dec_h=H_DEC_1,
            ts_prefix="2026-12-18T19:00:",
        )
        receiver = shipper_mod.ArchiveReceiver(
            archive,
            expected_device_id="edge-host",
            expected_src="tendcf",
            index_db=dev_db,
            index_scope="device",
        )
        transport = shipper_mod.LocalArchiveTransport(dropbox, receiver=receiver)
        shipper = shipper_mod.SpoolShipper(
            spool.spool_dir, transport, device_id="edge-host", max_batch_entries=2
        )
        run = shipper.ship()
        self.assertTrue(run.ok)
        self.assertEqual(run.batches_sent, 2)
        self.assertEqual(run.last_shipped_seq, 4)

        with audit_index.AuditIndex(
            dev_db, scope="device", host="edge-host", src="tendcf", create=False, read_only=True
        ) as idx:
            self.assertEqual(idx.query_fleet_status()[0]["last_seq"], 4)

        # 3. Unsafe 0o644 permissions on shipper_state.json -> SpoolSecurityError!
        os.chmod(shipper.state_path, 0o644)
        with self.assertRaises(shipper_mod.SpoolSecurityError):
            shipper.status()
        os.chmod(shipper.state_path, 0o600)

        # 4. Local spool truncated below shipper_state.json checkpoint -> SpoolVerificationError!
        lines = spool.log_path.read_bytes().splitlines()
        spool.log_path.write_bytes(b"\n".join(lines[:2]) + b"\n")
        # Remove cursor.json so truncation is caught specifically against shipper_state.json too.
        spool.cursor_path.unlink()
        with self.assertRaises(shipper_mod.SpoolVerificationError):
            shipper.ship()

    def test_cli_ship_rejects_oversized_record_under_max_batch_bytes(self) -> None:
        spool = self._make_spool("cli-oversize", host="cli-bound")
        spool.append(
            "heartbeat",
            {
                "running_release": "2026-12-18.1",
                "goal_sha256": H_GOAL_1,
                "projection_sha256": H_PROJ_1,
                "converged": True,
            },
            ts="2026-12-18T19:30:00.000000Z",
            mono_ms=1,
        )
        dropbox = self._mk_private_dir("cli-oversize-drop")
        proc = self._run_cli(
            "ship",
            "--spool-dir",
            str(spool.spool_dir),
            "--dropbox",
            str(dropbox),
            "--max-batch-bytes",
            str(shipper_mod.MIN_BATCH_BYTES),
        )
        self.assertEqual(proc.returncode, 2)
        self.assertIn("exceeds max_batch_bytes", proc.stderr)
        self.assertEqual(list(dropbox.iterdir()), [])
        self.assertFalse((spool.spool_dir / shipper_mod.SHIPPER_STATE_FILENAME).exists())


class TestArchivePartialAppendCrashRecovery(AuditSpoolShipperTestBase):
    def _make_five_events(self, name: str, *, host: str) -> tuple[Any, list[dict[str, Any]], list[bytes]]:
        spool = self._make_spool(name, host=host)
        for i in range(5):
            spool.append(
                "heartbeat",
                {
                    "running_release": "2026-12-18.1",
                    "goal_sha256": H_GOAL_1,
                    "projection_sha256": H_PROJ_1,
                    "converged": True,
                    "unshipped_count": 5 - i,
                },
                ts=f"2026-12-18T20:00:0{i}.000000Z",
                mono_ms=100 + i * 10,
            )
        records, _, _ = shipper_mod.load_verified_spool_entries(spool.spool_dir)
        return spool, [r for r, _ in records], [raw for _, raw in records]

    def test_recover_interrupted_archive_append_and_index_rebuild_equivalence(self) -> None:
        """Interrupted archive append (complete seq 1 + partial seq 2) recovers cleanly on retry."""
        spool, entries, canons = self._make_five_events("spool-crash", host="crash-host")
        archive = self._mk_private_dir("archive-crash")
        idx_dir = self._mk_private_dir("idx-crash")
        live_db = idx_dir / "fleet-live.sqlite3"
        rebuilt_db = idx_dir / "fleet-rebuilt.sqlite3"

        # Simulate a crash partway through appending batch seq 1..3 on day 2026-12-18:
        # seq 1 was written completely with '\n', followed by an unterminated fragment of seq 2,
        # and state.json was never written yet.
        stream_dir = archive / "crash-host" / "tendcf"
        stream_dir.mkdir(mode=0o700, parents=True)
        os.chmod(archive / "crash-host", 0o700)
        os.chmod(stream_dir, 0o700)
        day_file = stream_dir / "2026-12-18.jsonl"
        partial_tail = canons[1][:120]
        day_file.write_bytes(canons[0] + b"\n" + partial_tail)
        os.chmod(day_file, 0o600)

        # Read-only inspect_archive_status MUST fail closed BEFORE recovery and NOT mutate archive.
        with self.assertRaises(shipper_mod.SpoolVerificationError):
            shipper_mod.inspect_archive_status(archive)
        self.assertFalse((stream_dir / "quarantine.jsonl").exists())
        self.assertFalse((stream_dir / audit_log.RECOVERED_PARTIALS_DIR).exists())
        self.assertEqual(day_file.read_bytes(), canons[0] + b"\n" + partial_tail)

        # Retry shipping seq 1..3 via SpoolShipper -> ArchiveReceiver (with SQLite index attached).
        receiver = shipper_mod.ArchiveReceiver(archive, index_db=live_db, index_scope="fleet")
        shipper = shipper_mod.SpoolShipper(
            spool.spool_dir,
            lambda env: receiver.receive_batch(env, receive_ts="2026-12-18T20:05:00.000000Z").to_ack(),
            device_id="crash-host",
            max_batch_entries=3,
        )
        run = shipper.ship()
        self.assertTrue(run.ok, f"retry after interrupted append failed: {run.error}")
        self.assertEqual(run.batches_sent, 2)
        # Batch 1 (seq 1..3): seq 1 already committed (1 dup), seq 2..3 accepted (2);
        # Batch 2 (seq 4..5): 2 accepted -> total 4 accepted, 1 dup, tip seq 5.
        self.assertEqual(run.entries_shipped, 4)
        self.assertEqual(run.duplicates, 1)
        self.assertEqual(run.last_shipped_seq, 5)

        # Verify witnessed recovery artifacts: atomic pin in recovered_partials/ and quarantine witness.
        pin_dir = stream_dir / audit_log.RECOVERED_PARTIALS_DIR
        self.assertEqual(sorted(p.name for p in pin_dir.iterdir()), ["2026-12-18.jsonl.2.json"])
        pin_path = pin_dir / "2026-12-18.jsonl.2.json"
        self.assertEqual(stat.S_IMODE(os.lstat(pin_path).st_mode), 0o600)
        pin_obj = json.loads(pin_path.read_text(encoding="utf-8"))
        self.assertEqual(
            pin_obj,
            {
                "file": "2026-12-18.jsonl",
                "line": 2,
                "raw_sha256": f"sha256:{hashlib.sha256(partial_tail).hexdigest()}",
                "raw_len": len(partial_tail),
            },
        )
        q_path = stream_dir / "quarantine.jsonl"
        self.assertEqual(stat.S_IMODE(os.lstat(q_path).st_mode), 0o600)
        q_lines = [json.loads(ln) for ln in q_path.read_text(encoding="utf-8").splitlines()]
        self.assertEqual(len(q_lines), 1)
        self.assertEqual(q_lines[0]["reason"], "sink_partial_write_recovered")
        self.assertEqual(q_lines[0]["expected_seq"], 2)
        self.assertEqual(q_lines[0]["expected_prev"], entries[0]["h"])
        self.assertEqual(q_lines[0]["raw_sha256"], pin_obj["raw_sha256"])
        self.assertEqual(q_lines[0]["raw_len"], len(partial_tail))

        # state.json does NOT embed recovered_partials and records tip seq 5.
        st_json = json.loads((stream_dir / "state.json").read_text(encoding="utf-8"))
        self.assertNotIn("recovered_partials", st_json)
        self.assertEqual(st_json["last_seq"], 5)

        # Read-only inspect_archive_status now verifies the pinned partial and succeeds!
        arch_st = shipper_mod.inspect_archive_status(archive)
        self.assertEqual(arch_st["stream_count"], 1)
        self.assertEqual(arch_st["streams"][0]["last_seq"], 5)
        self.assertEqual(arch_st["streams"][0]["event_count"], 5)

        # audit_index.rebuild() matches live SQLite snapshot 100%, with quarantine_count == 1!
        rebuild_res = audit_index.rebuild(rebuilt_db, scope="fleet", sink_roots=[archive])
        self.assertEqual(rebuild_res.total_events, 5)
        with audit_index.AuditIndex(live_db, scope="fleet", create=False, read_only=True) as live_idx:
            live_snap = live_idx.export_canonical_snapshot()
            live_fleet = live_idx.query_fleet_status()
        with audit_index.AuditIndex(rebuilt_db, scope="fleet", create=False, read_only=True) as reb_idx:
            reb_snap = reb_idx.export_canonical_snapshot()
        self.assertEqual(live_snap, reb_snap)
        self.assertEqual(live_fleet[0]["last_seq"], 5)
        self.assertEqual(live_fleet[0]["quarantine_count"], 1)

    def test_recover_genesis_partial_and_crash_before_newline_seal(self) -> None:
        """Recover both a line-1 genesis partial and a crash between pin write and newline seal."""
        # Part A: Interrupted write on line 1 (0 complete records, partial seq 1 only).
        _, entries_a, canons_a = self._make_five_events("spool-gen", host="gen-host")
        archive_a = self._mk_private_dir("archive-gen")
        stream_a = archive_a / "gen-host" / "tendcf"
        stream_a.mkdir(mode=0o700, parents=True)
        os.chmod(archive_a / "gen-host", 0o700)
        os.chmod(stream_a, 0o700)
        day_a = stream_a / "2026-12-18.jsonl"
        partial_gen = canons_a[0][:85]
        day_a.write_bytes(partial_gen)
        os.chmod(day_a, 0o600)

        receiver_a = shipper_mod.ArchiveReceiver(archive_a)
        batch_a = shipper_mod.build_batch_envelope(entries_a[:2], device_id="gen-host")
        res_a = receiver_a.receive_batch(batch_a, receive_ts="2026-12-18T20:10:00.000000Z")
        self.assertEqual((res_a.accepted, res_a.duplicates, res_a.last_seq), (2, 0, 2))
        self.assertEqual(
            sorted(p.name for p in (stream_a / audit_log.RECOVERED_PARTIALS_DIR).iterdir()),
            ["2026-12-18.jsonl.1.json"],
        )
        q_a = json.loads((stream_a / "quarantine.jsonl").read_text(encoding="utf-8").strip())
        self.assertEqual(q_a["expected_seq"], 1)
        self.assertEqual(q_a["expected_prev"], shipper_mod.GENESIS_HASH)

        # Part B: Crash right AFTER atomic pin write, BEFORE '\n' seal on daily file.
        _, entries_b, canons_b = self._make_five_events("spool-midpin", host="midpin-host")
        archive_b = self._mk_private_dir("archive-midpin")
        receiver_b = shipper_mod.ArchiveReceiver(archive_b)
        receiver_b.receive_batch(
            shipper_mod.build_batch_envelope(entries_b[:1], device_id="midpin-host"),
            receive_ts="2026-12-18T20:20:00.000000Z",
        )
        stream_b = receiver_b.stream_dir_for("midpin-host", "tendcf")
        day_b = stream_b / "2026-12-18.jsonl"
        with open(day_b, "ab") as fh:
            fh.write(canons_b[1][:110])

        orig_append = shipper_mod._append_bytes_private_durable_in_dir
        orig_write_json = shipper_mod.audit_log._write_json_atomic_in_dir
        call_order: list[str] = []

        def _spy_write_json(dfd: int, name: str, payload: Any, mode: int = 0o600) -> None:
            call_order.append(f"atomic:{name}")
            orig_write_json(dfd, name, payload, mode=mode)

        def _crash_on_seal(dfd: int, name: str, payload: bytes, mode: int = 0o600) -> None:
            call_order.append(f"append:{name}:{len(payload)}")
            if name == "2026-12-18.jsonl" and payload == b"\n":
                raise OSError("simulated power loss before newline seal")
            orig_append(dfd, name, payload, mode=mode)

        shipper_mod.audit_log._write_json_atomic_in_dir = _spy_write_json
        shipper_mod._append_bytes_private_durable_in_dir = _crash_on_seal
        batch_b = shipper_mod.build_batch_envelope(entries_b[:3], device_id="midpin-host")
        try:
            with self.assertRaises(OSError):
                receiver_b.receive_batch(batch_b, receive_ts="2026-12-18T20:21:00.000000Z")
            self.assertLess(
                call_order.index("atomic:2026-12-18.jsonl.2.json"),
                call_order.index("append:2026-12-18.jsonl:1"),
            )
        finally:
            shipper_mod.audit_log._write_json_atomic_in_dir = orig_write_json
            shipper_mod._append_bytes_private_durable_in_dir = orig_append

        # Retry completes '\n' seal without duplicating pin or quarantine witness, and commits seq 2..3!
        res_b = receiver_b.receive_batch(batch_b, receive_ts="2026-12-18T20:22:00.000000Z")
        self.assertEqual((res_b.accepted, res_b.duplicates, res_b.last_seq), (2, 1, 3))
        q_lines_b = (stream_b / "quarantine.jsonl").read_text(encoding="utf-8").splitlines()
        self.assertEqual(len(q_lines_b), 1)
        self.assertEqual(
            sorted(p.name for p in (stream_b / audit_log.RECOVERED_PARTIALS_DIR).iterdir()),
            ["2026-12-18.jsonl.2.json"],
        )

    def test_tampered_recovered_partial_refused_and_fail_on_quarantine_opt_in(self) -> None:
        """Tampering with a pinned partial line fails closed; fail_on_quarantine=True blocks indexing."""
        _, entries, canons = self._make_five_events("spool-tamp", host="tamp-host")
        archive = self._mk_private_dir("archive-tamp")
        idx_dir = self._mk_private_dir("idx-tamp")
        strict_db = idx_dir / "strict.sqlite3"

        receiver = shipper_mod.ArchiveReceiver(archive)
        receiver.receive_batch(
            shipper_mod.build_batch_envelope(entries[:1], device_id="tamp-host"),
            receive_ts="2026-12-18T20:30:00.000000Z",
        )
        stream_dir = receiver.stream_dir_for("tamp-host", "tendcf")
        day_file = stream_dir / "2026-12-18.jsonl"
        with open(day_file, "ab") as fh:
            fh.write(canons[1][:95])

        # Recover cleanly and commit seq 2.
        receiver.receive_batch(
            shipper_mod.build_batch_envelope(entries[:2], device_id="tamp-host"),
            receive_ts="2026-12-18T20:31:00.000000Z",
        )

        # Opt-in fail_on_quarantine=True still fails closed on SQLite index handoff.
        strict_receiver = shipper_mod.ArchiveReceiver(
            archive, index_db=strict_db, index_scope="fleet", fail_on_quarantine=True
        )
        with self.assertRaisesRegex(
            shipper_mod.SpoolVerificationError,
            r"quarantined record",
        ):
            strict_receiver.receive_batch(
                shipper_mod.build_batch_envelope(entries[2:3], device_id="tamp-host"),
                receive_ts="2026-12-18T20:32:00.000000Z",
            )

        # Tamper with the sealed recovered partial line (line 2) -> both receive and status fail closed!
        raw_lines = day_file.read_bytes().splitlines(keepends=True)
        raw_lines[1] = b'{"tampered_partial":true}\n'
        day_file.write_bytes(b"".join(raw_lines))
        with self.assertRaises(shipper_mod.SpoolVerificationError):
            receiver.receive_batch(
                shipper_mod.build_batch_envelope(entries[3:4], device_id="tamp-host"),
                receive_ts="2026-12-18T20:33:00.000000Z",
            )
        with self.assertRaises(shipper_mod.SpoolVerificationError):
            shipper_mod.inspect_archive_status(archive)


class TestRound2HardeningRegressions(AuditSpoolShipperTestBase):
    """Regression suite covering PR #243 R1 P1/P2 durability, ordering, ACK, security, cursor, and index checks."""

    def _make_events(self, name: str, host: str, count: int = 3) -> tuple[Any, list[dict[str, Any]], list[bytes]]:
        spool = self._make_spool(name, host=host)
        for idx in range(count):
            spool.append(
                "heartbeat",
                {
                    "running_release": "2026-12-18.1",
                    "goal_sha256": H_GOAL_1,
                    "projection_sha256": H_PROJ_1,
                    "converged": True,
                    "unshipped_count": idx,
                },
                ts=f"2026-12-18T21:00:{idx:02d}.000000Z",
                mono_ms=100 + idx,
            )
        records, _, _ = shipper_mod.load_verified_spool_entries(spool.spool_dir)
        return spool, [r for r, _ in records], [c for _, c in records]

    def test_retry_restores_data_and_dir_durability_after_fsync_failure(self) -> None:
        spool, entries, _ = self._make_events("spool-dur", host="dur-host", count=3)
        dropbox = self._mk_private_dir("dropbox-dur")
        archive = self._mk_private_dir("archive-dur")
        receiver = shipper_mod.ArchiveReceiver(archive)

        # Build batch 1 (seq 1..2).
        batch1 = shipper_mod.build_batch_envelope(entries[:2], device_id="dur-host")
        # Simulate prior crash: daily file has complete seq 1..2 on disk, but fsync failed
        # before state.json was written.
        orig_fsync_file = shipper_mod._fsync_regular_file_in_dir
        orig_fsync_dir = shipper_mod.audit_log._fsync_dir_fd
        orig_os_fsync = shipper_mod.os.fsync

        # Inject fsync failure on regular-file fsync ONLY (not directory creation) during
        # initial receive_batch write of 2026-12-18.jsonl.
        def _fail_first_fsync(fd: int) -> None:
            if stat.S_ISREG(os.fstat(fd).st_mode):
                raise OSError("simulated fsync EIO on daily log")
            orig_os_fsync(fd)

        shipper_mod.os.fsync = _fail_first_fsync
        try:
            with self.assertRaises(OSError):
                receiver.receive_batch(batch1, receive_ts="2026-12-18T21:10:00.000000Z")
        finally:
            shipper_mod.os.fsync = orig_os_fsync

        stream_dir = receiver.stream_dir_for("dur-host", "tendcf")
        self.assertTrue((stream_dir / "2026-12-18.jsonl").is_file())
        self.assertFalse((stream_dir / "state.json").exists())

        # Put batch1 in dropbox; draining while recovered-file fsync still fails MUST keep
        # state.json unwritten AND dropbox file intact!
        shipper_mod.LocalArchiveTransport(dropbox).send_batch(batch1)
        batch_file = dropbox / batch1.canonical_filename()
        self.assertTrue(batch_file.is_file())

        def _fail_rec_fsync(dfd: int, name: str, *, require_private: bool = True) -> None:
            raise OSError("simulated recovered daily fsync failure")

        shipper_mod._fsync_regular_file_in_dir = _fail_rec_fsync
        try:
            with self.assertRaises(OSError):
                receiver.drain_dropbox(dropbox, delete_processed=True)
            self.assertFalse((stream_dir / "state.json").exists())
            self.assertTrue(batch_file.is_file())
        finally:
            shipper_mod._fsync_regular_file_in_dir = orig_fsync_file

        # Once fsync succeeds, an all-duplicate retry on another day MUST fsync 2026-12-18.jsonl
        # AND dir_fd BEFORE persisting state.json and removing dropbox file.
        events: list[str] = []

        def _spy_fsync_file(dfd: int, name: str, *, require_private: bool = True) -> None:
            events.append(f"fsync_file:{name}")
            orig_fsync_file(dfd, name, require_private=require_private)

        def _spy_fsync_dir(dfd: int) -> None:
            events.append("fsync_dir")
            orig_fsync_dir(dfd)

        orig_write_json = shipper_mod.audit_log._write_json_atomic_in_dir

        def _spy_write_json(dfd: int, name: str, payload: Any, mode: int = 0o600) -> None:
            events.append(f"write_json:{name}")
            orig_write_json(dfd, name, payload, mode=mode)

        shipper_mod._fsync_regular_file_in_dir = _spy_fsync_file
        shipper_mod.audit_log._fsync_dir_fd = _spy_fsync_dir
        shipper_mod.audit_log._write_json_atomic_in_dir = _spy_write_json
        try:
            drain = receiver.drain_dropbox(
                dropbox, delete_processed=True, receive_ts="2026-12-19T01:00:00.000000Z"
            )
            self.assertTrue(drain.ok)
            self.assertEqual((drain.accepted, drain.duplicates), (0, 2))
            self.assertLess(
                events.index("fsync_file:2026-12-18.jsonl"),
                events.index("write_json:state.json"),
            )
            self.assertLess(
                events.index("fsync_dir"),
                events.index("write_json:state.json"),
            )
        finally:
            shipper_mod._fsync_regular_file_in_dir = orig_fsync_file
            shipper_mod.audit_log._fsync_dir_fd = orig_fsync_dir
            shipper_mod.audit_log._write_json_atomic_in_dir = orig_write_json

        self.assertTrue((stream_dir / "state.json").is_file())
        self.assertFalse(batch_file.exists())

        # Dropbox retry durability: existing matching file must fsync file + dir before ACK.
        dropbox2 = self._mk_private_dir("dropbox-dur2")
        transport2 = shipper_mod.LocalArchiveTransport(dropbox2)
        shipper2 = shipper_mod.SpoolShipper(
            spool.spool_dir, transport2, state_dir=self._mk_private_dir("state-dur2"), max_batch_entries=2
        )
        # First write leaves file in place while dir fsync fails.
        fail_dir_once = {"fail": True}

        def _fail_dir_fsync(dfd: int) -> None:
            if fail_dir_once["fail"]:
                raise OSError("simulated dropbox dir fsync EIO")
            orig_fsync_dir(dfd)

        shipper_mod.audit_log._fsync_dir_fd = _fail_dir_fsync
        try:
            res_fail = shipper2.ship()
            self.assertFalse(res_fail.ok)
            self.assertFalse(shipper2.state_path.exists())
            self.assertTrue((dropbox2 / batch1.canonical_filename()).is_file())
            # Second attempt while dir fsync STILL fails must STILL not advance cursor!
            res_fail2 = shipper2.ship()
            self.assertFalse(res_fail2.ok)
            self.assertFalse(shipper2.state_path.exists())

            # Once dir fsync recovers, retry fsyncs existing file + dir and advances cursor.
            fail_dir_once["fail"] = False
            drop_events: list[str] = []

            def _spy_drop_file(dfd: int, name: str, *, require_private: bool = True) -> None:
                drop_events.append(f"file:{name}")
                orig_fsync_file(dfd, name, require_private=require_private)

            def _spy_drop_dir(dfd: int) -> None:
                drop_events.append("dir")
                orig_fsync_dir(dfd)

            shipper_mod._fsync_regular_file_in_dir = _spy_drop_file
            shipper_mod.audit_log._fsync_dir_fd = _spy_drop_dir
            res_ok = shipper2.ship()
            self.assertTrue(res_ok.ok)
            self.assertEqual(res_ok.last_shipped_seq, 3)
            self.assertIn(f"file:{batch1.canonical_filename()}", drop_events)
            self.assertIn("dir", drop_events)
        finally:
            shipper_mod._fsync_regular_file_in_dir = orig_fsync_file
            shipper_mod.audit_log._fsync_dir_fd = orig_fsync_dir

    def test_regressing_receive_date_refused_with_and_without_index(self) -> None:
        _, entries, _ = self._make_events("spool-day", host="day-host", count=2)
        b1 = shipper_mod.build_batch_envelope(entries[:1], device_id="day-host")
        b2 = shipper_mod.build_batch_envelope(entries[1:2], device_id="day-host")

        for use_index in (False, True):
            archive = self._mk_private_dir(f"archive-day-{use_index}")
            db_path = self._mk_private_dir(f"idx-day-{use_index}") / "fleet.sqlite3" if use_index else None
            receiver = shipper_mod.ArchiveReceiver(archive, index_db=db_path)
            r1 = receiver.receive_batch(b1, receive_ts="2026-12-19T12:00:00.000000Z")
            self.assertEqual(r1.last_seq, 1)

            with self.assertRaisesRegex(shipper_mod.SpoolVerificationError, r"regresses before latest archive day"):
                receiver.receive_batch(b2, receive_ts="2026-12-18T12:00:00.000000Z")

            stream_dir = receiver.stream_dir_for("day-host", "tendcf")
            self.assertFalse((stream_dir / "2026-12-18.jsonl").exists())
            st = shipper_mod.inspect_archive_status(archive)
            self.assertEqual(st["streams"][0]["last_seq"], 1)
            if db_path is not None:
                rebuilt_db = self._mk_private_dir(f"idx-day-reb-{use_index}") / "rebuilt.sqlite3"
                audit_index.rebuild(rebuilt_db, scope="fleet", sink_roots=[archive])
                with audit_index.AuditIndex(rebuilt_db, scope="fleet", create=False) as idx:
                    self.assertEqual(idx.query_fleet_status()[0]["last_seq"], 1)

    def test_strict_ack_validation_preserves_existing_checkpoint_and_ahead_tip(self) -> None:
        spool, entries, _ = self._make_events("spool-ack-strict", host="ack-host", count=3)
        state_dir = self._mk_private_dir("state-ack-strict")

        # Ship seq 1 cleanly first to create a valid persisted checkpoint.
        def _ok_first(env: Any) -> shipper_mod.BatchAck:
            return shipper_mod.BatchAck(
                ok=True,
                device_id=env.device_id,
                src=env.src,
                batch_id=env.batch_id,
                acked_seq=env.seq_end,
                acked_entry_hash=env.entries[-1]["h"],
                accepted=len(env.entries),
                duplicates=0,
            )

        s1 = shipper_mod.SpoolShipper(
            spool.spool_dir, _ok_first, state_dir=state_dir, max_batch_entries=1, max_batches=1
        )
        r1 = s1.ship()
        self.assertEqual(r1.last_shipped_seq, 1)
        orig_state_bytes = s1.state_path.read_bytes()

        bad_acks: list[Any] = [
            # Malformed typed BatchAck: truthy string ok + boolean acked_seq.
            lambda env: shipper_mod.BatchAck(
                ok="false",  # type: ignore[arg-type]
                device_id=env.device_id,
                src=env.src,
                batch_id=env.batch_id,
                acked_seq=True,  # type: ignore[arg-type]
                acked_entry_hash=entries[0]["h"],
                accepted=len(env.entries),
                duplicates=0,
            ),
            # Short ACK: acked_seq < seq_end.
            lambda env: shipper_mod.BatchAck(
                ok=True,
                device_id=env.device_id,
                src=env.src,
                batch_id=env.batch_id,
                acked_seq=env.seq_end - 1,
                acked_entry_hash=entries[env.seq_end - 2]["h"],
                accepted=len(env.entries),
                duplicates=0,
            ),
            # Rejected receiver ACK.
            lambda env: {
                "ok": False,
                "device_id": env.device_id,
                "src": env.src,
                "batch_id": env.batch_id,
                "acked_seq": 1,
                "acked_entry_hash": entries[0]["h"],
                "accepted": 0,
                "duplicates": 0,
                "error": "receiver rejected",
            },
            # Mapping missing src.
            lambda env: {
                "ok": True,
                "device_id": env.device_id,
                "batch_id": env.batch_id,
                "acked_seq": env.seq_end,
                "acked_entry_hash": env.entries[-1]["h"],
                "accepted": len(env.entries),
                "duplicates": 0,
            },
            # Mapping missing batch_id.
            lambda env: {
                "ok": True,
                "device_id": env.device_id,
                "src": env.src,
                "acked_seq": env.seq_end,
                "acked_entry_hash": env.entries[-1]["h"],
                "accepted": len(env.entries),
                "duplicates": 0,
            },
            # Conflicting totals: 1 submitted entry reporting accepted=5.
            lambda env: {
                "ok": True,
                "device_id": env.device_id,
                "src": env.src,
                "batch_id": env.batch_id,
                "acked_seq": env.seq_end,
                "acked_entry_hash": env.entries[-1]["h"],
                "accepted": 5,
                "duplicates": 0,
            },
            # Ahead-of-batch tip falsely claiming accepted > 0.
            lambda env: shipper_mod.BatchAck(
                ok=True,
                device_id=env.device_id,
                src=env.src,
                batch_id=env.batch_id,
                acked_seq=3,
                acked_entry_hash=entries[2]["h"],
                accepted=1,
                duplicates=0,
            ),
        ]
        for bad_fn in bad_acks:
            s_bad = shipper_mod.SpoolShipper(
                spool.spool_dir, bad_fn, state_dir=state_dir, max_batch_entries=1, max_batches=1
            )
            res = s_bad.ship()
            self.assertFalse(res.ok)
            self.assertEqual(res.last_shipped_seq, 1)
            self.assertEqual(s_bad.state_path.read_bytes(), orig_state_bytes)

        # Legitimate ahead-of-batch archive tip (all submitted entries duplicate, tip at seq 3) succeeds.
        def _ahead_tip(env: Any) -> shipper_mod.BatchAck:
            return shipper_mod.BatchAck(
                ok=True,
                device_id=env.device_id,
                src=env.src,
                batch_id=env.batch_id,
                acked_seq=3,
                acked_entry_hash=entries[2]["h"],
                accepted=0,
                duplicates=len(env.entries),
            )

        s_ahead = shipper_mod.SpoolShipper(
            spool.spool_dir, _ahead_tip, state_dir=state_dir, max_batch_entries=1
        )
        res_ahead = s_ahead.ship()
        self.assertTrue(res_ahead.ok)
        self.assertEqual(res_ahead.last_shipped_seq, 3)
        self.assertEqual(res_ahead.duplicates, 1)

    def test_private_descriptor_checks_refuse_hardlinks_and_unsafe_modes_without_mutation(self) -> None:
        spool, entries, _ = self._make_events("spool-priv", host="priv-host", count=2)
        archive = self._mk_private_dir("archive-priv")
        receiver = shipper_mod.ArchiveReceiver(archive)
        receiver.receive_batch(
            shipper_mod.build_batch_envelope(entries[:1], device_id="priv-host"),
            receive_ts="2026-12-18T21:20:00.000000Z",
        )
        stream_dir = receiver.stream_dir_for("priv-host", "tendcf")
        day_file = stream_dir / "2026-12-18.jsonl"
        b2 = shipper_mod.build_batch_envelope(entries[1:2], device_id="priv-host")

        # 1. Hardlinked daily .jsonl -> refused with zero mutation and unchanged mode at both names.
        other_dir = self._mk_private_dir("hardlink-obs")
        day_link = other_dir / "observed-day.jsonl"
        os.link(day_file, day_link)
        orig_day_bytes = day_link.read_bytes()
        orig_day_mode = stat.S_IMODE(os.lstat(day_link).st_mode)
        with self.assertRaises(shipper_mod.SpoolSecurityError):
            receiver.receive_batch(b2, receive_ts="2026-12-18T21:21:00.000000Z")
        self.assertEqual(day_link.read_bytes(), orig_day_bytes)
        self.assertEqual(stat.S_IMODE(os.lstat(day_link).st_mode), orig_day_mode)
        os.unlink(day_link)

        # 2. Unsafe/executable mode (0o700 and 0o644) on daily .jsonl -> refused without chmod or write.
        for bad_mode in (0o700, 0o644):
            os.chmod(day_file, bad_mode)
            with self.assertRaises(shipper_mod.SpoolSecurityError):
                receiver.receive_batch(b2, receive_ts="2026-12-18T21:21:00.000000Z")
            self.assertEqual(day_file.read_bytes(), orig_day_bytes)
            self.assertEqual(stat.S_IMODE(os.lstat(day_file).st_mode), bad_mode)
        os.chmod(day_file, 0o600)

        # 3. Hardlinked .sink.lock -> refused without fchmod or mutation.
        lock_file = stream_dir / ".sink.lock"
        lock_link = other_dir / "observed.lock"
        os.link(lock_file, lock_link)
        os.chmod(lock_file, 0o644)
        with self.assertRaises(shipper_mod.SpoolSecurityError):
            receiver.receive_batch(b2, receive_ts="2026-12-18T21:21:00.000000Z")
        self.assertEqual(stat.S_IMODE(os.lstat(lock_link).st_mode), 0o644)
        os.unlink(lock_link)
        os.chmod(lock_file, 0o600)

        # 4. Unsafe mode on spool cursor.json -> refused before shipping.
        cursor_path = spool.spool_dir / "cursor.json"
        os.chmod(cursor_path, 0o644)
        calls = {"n": 0}
        shipper = shipper_mod.SpoolShipper(
            spool.spool_dir, lambda _env: calls.__setitem__("n", calls["n"] + 1) or {}
        )
        with self.assertRaises(shipper_mod.SpoolSecurityError):
            shipper.ship()
        self.assertEqual(calls["n"], 0)
        os.chmod(cursor_path, 0o600)

        # 5. Default receive_batch_file enforces private permissions.
        b_dir = self._mk_private_dir("batch-priv")
        b_path = b_dir / "b2.batch.json"
        b_path.write_bytes(b2.to_bytes())
        os.chmod(b_path, 0o644)
        with self.assertRaises(shipper_mod.SpoolSecurityError):
            receiver.receive_batch_file(b_path, receive_ts="2026-12-18T21:22:00.000000Z")

    def test_spool_cursor_positions_and_malformed_jsonl_refused_zero_transport_calls(self) -> None:
        spool, entries, canons = self._make_events("spool-cur", host="cur-host", count=2)
        cursor_path = spool.spool_dir / "cursor.json"
        orig_cursor = json.loads(cursor_path.read_text(encoding="utf-8"))
        line1_len = len(canons[0]) + 1
        line2_end = line1_len + len(canons[1]) + 1

        calls = {"n": 0}

        def _never_called(env: Any) -> dict[str, Any]:
            calls["n"] += 1
            return {}

        shipper = shipper_mod.SpoolShipper(spool.spool_dir, _never_called)

        bad_cursors = [
            {**orig_cursor, "local_offset": True},
            {**orig_cursor, "local_offset": line2_end - 1},
            {
                **orig_cursor,
                "acked_seq": 1,
                "acked_h": "sha256:" + "a" * 64,
                "acked_offset": line1_len,
            },
            {
                **orig_cursor,
                "acked_seq": 1,
                "acked_h": entries[0]["h"],
                "acked_offset": line1_len - 1,
            },
        ]
        for bc in bad_cursors:
            cursor_path.write_text(json.dumps(bc) + "\n", encoding="utf-8")
            os.chmod(cursor_path, 0o600)
            with self.assertRaises(shipper_mod.SpoolVerificationError):
                shipper.ship()
        self.assertEqual(calls["n"], 0)

        # Empty spool with bad cursor metadata (local_seq=0, local_offset=5) also fails closed.
        empty_spool = self._mk_private_dir("spool-empty-badcur")
        bad_empty_cur = {
            "host": "cur-host",
            "src": "tendcf",
            "local_seq": 0,
            "local_h": shipper_mod.GENESIS_HASH,
            "local_offset": 5,
            "acked_seq": 0,
            "acked_h": shipper_mod.GENESIS_HASH,
            "acked_offset": 0,
        }
        (empty_spool / "cursor.json").write_text(json.dumps(bad_empty_cur) + "\n", encoding="utf-8")
        os.chmod(empty_spool / "cursor.json", 0o600)
        with self.assertRaises(shipper_mod.SpoolVerificationError):
            shipper_mod.SpoolShipper(empty_spool, _never_called).ship()
        self.assertEqual(calls["n"], 0)

        # Malformed local JSONL cases (dup keys, NaN, Infinity, control byte, bool int, oversized, unterminated).
        good_line = canons[0]
        malformed_payloads = [
            good_line.replace(b'"v":1}', b'"v":1,"v":1}') + b"\n",
            b'{"v":NaN}\n',
            b'{"v":Infinity}\n',
            good_line + b"\r\n",
            good_line.replace(b'"seq":1', b'"seq":true') + b"\n",
            (b"{" + b'"a":"' + b"x" * (audit_log.MAX_LINE_BYTES + 10) + b'"}\n'),
            good_line,  # unterminated
        ]
        for idx_m, raw_bad in enumerate(malformed_payloads):
            bad_spool = self._mk_private_dir(f"spool-badjsonl-{idx_m}")
            log_p = bad_spool / "audit.jsonl"
            log_p.write_bytes(raw_bad)
            os.chmod(log_p, 0o600)
            with self.assertRaises(shipper_mod.SpoolVerificationError):
                shipper_mod.SpoolShipper(bad_spool, _never_called).ship()
        self.assertEqual(calls["n"], 0)

    def test_partial_recovery_before_pin_torn_quarantine_and_oversized_tail(self) -> None:
        _, entries, canons = self._make_events("spool-rec2", host="rec2-host", count=3)
        archive = self._mk_private_dir("archive-rec2")
        receiver = shipper_mod.ArchiveReceiver(archive)
        receiver.receive_batch(
            shipper_mod.build_batch_envelope(entries[:1], device_id="rec2-host"),
            receive_ts="2026-12-18T21:30:00.000000Z",
        )
        stream_dir = receiver.stream_dir_for("rec2-host", "tendcf")
        day_file = stream_dir / "2026-12-18.jsonl"
        with open(day_file, "ab") as fh:
            fh.write(canons[1][:90])

        # 1. Crash AFTER durable quarantine witness append, BEFORE pin creation.
        orig_write_json = shipper_mod.audit_log._write_json_atomic_in_dir

        def _crash_on_pin(dfd: int, name: str, payload: Any, mode: int = 0o600) -> None:
            if name == "2026-12-18.jsonl.2.json":
                raise OSError("simulated crash before pin creation")
            orig_write_json(dfd, name, payload, mode=mode)

        shipper_mod.audit_log._write_json_atomic_in_dir = _crash_on_pin
        b_all = shipper_mod.build_batch_envelope(entries[:3], device_id="rec2-host")
        try:
            with self.assertRaises(OSError):
                receiver.receive_batch(b_all, receive_ts="2026-12-18T21:31:00.000000Z")
        finally:
            shipper_mod.audit_log._write_json_atomic_in_dir = orig_write_json

        self.assertEqual(len((stream_dir / "quarantine.jsonl").read_text(encoding="utf-8").splitlines()), 1)

        # Retry reconciles pending witness without duplicating it!
        res = receiver.receive_batch(b_all, receive_ts="2026-12-18T21:32:00.000000Z")
        self.assertEqual((res.accepted, res.duplicates, res.last_seq), (2, 1, 3))
        self.assertEqual(len((stream_dir / "quarantine.jsonl").read_text(encoding="utf-8").splitlines()), 1)

        # 2. Torn witness line in quarantine.jsonl is sealed with '\n' before appending new witness.
        archive_q = self._mk_private_dir("archive-tornq")
        recv_q = shipper_mod.ArchiveReceiver(archive_q)
        recv_q.receive_batch(
            shipper_mod.build_batch_envelope(entries[:1], device_id="rec2-host"),
            receive_ts="2026-12-18T21:33:00.000000Z",
        )
        sd_q = recv_q.stream_dir_for("rec2-host", "tendcf")
        q_file = sd_q / "quarantine.jsonl"
        q_file.write_bytes(b'{"torn_witness":')
        os.chmod(q_file, 0o600)
        with open(sd_q / "2026-12-18.jsonl", "ab") as fh:
            fh.write(canons[1][:75])
        recv_q.receive_batch(
            shipper_mod.build_batch_envelope(entries[:2], device_id="rec2-host"),
            receive_ts="2026-12-18T21:34:00.000000Z",
        )
        q_lines = q_file.read_bytes().splitlines()
        self.assertEqual(len(q_lines), 2)
        parsed_new_witness = json.loads(q_lines[1].decode("utf-8"))
        self.assertEqual(parsed_new_witness["reason"], "sink_partial_write_recovered")

        # 3. Unterminated 65,537-byte (MAX_LINE_BYTES + 1) tail is refused BEFORE sealing.
        archive_big = self._mk_private_dir("archive-bigtail")
        recv_big = shipper_mod.ArchiveReceiver(archive_big)
        recv_big.receive_batch(
            shipper_mod.build_batch_envelope(entries[:1], device_id="rec2-host"),
            receive_ts="2026-12-18T21:35:00.000000Z",
        )
        sd_big = recv_big.stream_dir_for("rec2-host", "tendcf")
        day_big = sd_big / "2026-12-18.jsonl"
        with open(day_big, "ab") as fh:
            fh.write(b"x" * (audit_log.MAX_LINE_BYTES + 1))
        size_before = day_big.stat().st_size
        with self.assertRaisesRegex(shipper_mod.SpoolVerificationError, r"exceeds MAX_LINE_BYTES"):
            recv_big.receive_batch(
                shipper_mod.build_batch_envelope(entries[:2], device_id="rec2-host"),
                receive_ts="2026-12-18T21:36:00.000000Z",
            )
        self.assertEqual(day_big.stat().st_size, size_before)
        self.assertFalse((sd_big / "quarantine.jsonl").exists())

    def test_index_db_under_spool_dir_refused_before_any_archive_delivery(self) -> None:
        spool, _, _ = self._make_events("spool-idx-sep", host="sep-host", count=2)
        archive = self._mk_private_dir("archive-idx-sep")
        bad_idx = spool.spool_dir / "nested.sqlite3"

        # API path: SpoolShipper rejects receiver whose index_db overlaps spool_dir BEFORE delivery.
        receiver = shipper_mod.ArchiveReceiver(archive, index_db=bad_idx)
        with self.assertRaises(shipper_mod.SpoolSecurityError):
            shipper_mod.SpoolShipper(spool.spool_dir, receiver.as_transport())
        self.assertEqual(list(archive.iterdir()), [])
        self.assertFalse(bad_idx.exists())

        # CLI path: `ship --archive-dir ... --index-db <spool>/nested.sqlite3` fails with zero writes.
        proc = subprocess.run(
            [
                sys.executable,
                "-I",
                "-S",
                "-B",
                str(SHIPPER_TOOL),
                "ship",
                "--spool-dir",
                str(spool.spool_dir),
                "--archive-dir",
                str(archive),
                "--index-db",
                str(bad_idx),
            ],
            capture_output=True,
            text=True,
            check=False,
            timeout=30,
        )
        self.assertEqual(proc.returncode, 2)
        self.assertEqual(list(archive.iterdir()), [])
        self.assertFalse(bad_idx.exists())

    def test_recovery_retry_durability_for_witness_pin_dir_and_duplicate_state_dir(self) -> None:
        _, entries, canons = self._make_events("spool-r3dur", host="r3dur-host", count=2)
        b1 = shipper_mod.build_batch_envelope(entries[:1], device_id="r3dur-host")
        b_both = shipper_mod.build_batch_envelope(entries[:2], device_id="r3dur-host")

        orig_fsync = shipper_mod.os.fsync
        orig_fsync_dir = shipper_mod.audit_log._fsync_dir_fd

        # (a) Persistent fsync failure on quarantine.jsonl prevents ACK & queue deletion until cleared.
        arch_q = self._mk_private_dir("arch-r3q")
        drop_q = self._mk_private_dir("drop-r3q")
        recv_q = shipper_mod.ArchiveReceiver(arch_q)
        recv_q.receive_batch(b1, receive_ts="2026-12-18T22:00:00.000000Z")
        sd_q = recv_q.stream_dir_for("r3dur-host", "tendcf")
        with open(sd_q / "2026-12-18.jsonl", "ab") as fh:
            fh.write(canons[1][:80])
        shipper_mod.LocalArchiveTransport(drop_q).send_batch(b_both)
        q_batch_file = drop_q / b_both.canonical_filename()

        q_ino_box: dict[str, int | None] = {"ino": None}

        def _fail_q_fsync(fd: int) -> None:
            st = os.fstat(fd)
            if stat.S_ISREG(st.st_mode):
                try:
                    q_st = os.lstat(sd_q / "quarantine.jsonl")
                    q_ino_box["ino"] = q_st.st_ino
                except FileNotFoundError:
                    pass
                if q_ino_box["ino"] is not None and st.st_ino == q_ino_box["ino"]:
                    raise OSError("persistent quarantine.jsonl fsync EIO")
            orig_fsync(fd)

        shipper_mod.os.fsync = _fail_q_fsync
        try:
            with self.assertRaises(OSError):
                recv_q.drain_dropbox(drop_q, delete_processed=True, receive_ts="2026-12-18T22:01:00.000000Z")
            self.assertTrue(q_batch_file.is_file())
            # Retry with fault STILL active MUST still fail and keep queue intact!
            with self.assertRaises(OSError):
                recv_q.drain_dropbox(drop_q, delete_processed=True, receive_ts="2026-12-18T22:02:00.000000Z")
            self.assertTrue(q_batch_file.is_file())
        finally:
            shipper_mod.os.fsync = orig_fsync

        res_q = recv_q.drain_dropbox(drop_q, delete_processed=True, receive_ts="2026-12-18T22:03:00.000000Z")
        self.assertTrue(res_q.ok)
        self.assertFalse(q_batch_file.exists())
        self.assertEqual(len((sd_q / "quarantine.jsonl").read_bytes().splitlines()), 1)

        # (b) Persistent fsync failure on recovered_partials/ dir after pin rename prevents sealing/ACK.
        arch_p = self._mk_private_dir("arch-r3p")
        drop_p = self._mk_private_dir("drop-r3p")
        recv_p = shipper_mod.ArchiveReceiver(arch_p)
        recv_p.receive_batch(b1, receive_ts="2026-12-18T22:10:00.000000Z")
        sd_p = recv_p.stream_dir_for("r3dur-host", "tendcf")
        with open(sd_p / "2026-12-18.jsonl", "ab") as fh:
            fh.write(canons[1][:85])
        shipper_mod.LocalArchiveTransport(drop_p).send_batch(b_both)
        p_batch_file = drop_p / b_both.canonical_filename()

        def _fail_rp_dir_fsync(dfd: int) -> None:
            st = os.fstat(dfd)
            rp_dir = sd_p / audit_log.RECOVERED_PARTIALS_DIR
            if rp_dir.is_dir():
                rp_st = os.lstat(rp_dir)
                if (st.st_dev, st.st_ino) == (rp_st.st_dev, rp_st.st_ino):
                    raise OSError("persistent recovered_partials dir fsync EIO")
            orig_fsync_dir(dfd)

        shipper_mod.audit_log._fsync_dir_fd = _fail_rp_dir_fsync
        try:
            with self.assertRaises(OSError):
                recv_p.drain_dropbox(drop_p, delete_processed=True, receive_ts="2026-12-18T22:11:00.000000Z")
            self.assertTrue(p_batch_file.is_file())
            self.assertFalse((sd_p / "2026-12-18.jsonl").read_bytes().endswith(b"\n"))
            # Retry with fault STILL active MUST still refuse to seal or delete dropbox batch!
            with self.assertRaises(OSError):
                recv_p.drain_dropbox(drop_p, delete_processed=True, receive_ts="2026-12-18T22:12:00.000000Z")
            self.assertTrue(p_batch_file.is_file())
            self.assertFalse((sd_p / "2026-12-18.jsonl").read_bytes().endswith(b"\n"))
        finally:
            shipper_mod.audit_log._fsync_dir_fd = orig_fsync_dir

        res_p = recv_p.drain_dropbox(drop_p, delete_processed=True, receive_ts="2026-12-18T22:13:00.000000Z")
        self.assertTrue(res_p.ok)
        self.assertFalse(p_batch_file.exists())

        # (c) Persistent stream dir fsync failure after state.json rename prevents duplicate ACK/deletion.
        arch_s = self._mk_private_dir("arch-r3s")
        drop_s = self._mk_private_dir("drop-r3s")
        recv_s = shipper_mod.ArchiveReceiver(arch_s)
        shipper_mod.LocalArchiveTransport(drop_s).send_batch(b1)
        s_batch_file = drop_s / b1.canonical_filename()

        stream_dir_s = recv_s.stream_dir_for("r3dur-host", "tendcf")

        def _fail_stream_dir_after_state(dfd: int) -> None:
            st = os.fstat(dfd)
            if (stream_dir_s / "state.json").is_file():
                sd_st = os.lstat(stream_dir_s)
                if (st.st_dev, st.st_ino) == (sd_st.st_dev, sd_st.st_ino):
                    raise OSError("persistent stream dir fsync EIO after state rename")
            orig_fsync_dir(dfd)

        shipper_mod.audit_log._fsync_dir_fd = _fail_stream_dir_after_state
        try:
            with self.assertRaises(OSError):
                recv_s.drain_dropbox(drop_s, delete_processed=True, receive_ts="2026-12-18T22:20:00.000000Z")
            self.assertTrue((stream_dir_s / "state.json").is_file())
            self.assertTrue(s_batch_file.is_file())
            # All-duplicate retry while stream dir fsync STILL fails must NOT ACK or delete queue!
            with self.assertRaises(OSError):
                recv_s.drain_dropbox(drop_s, delete_processed=True, receive_ts="2026-12-18T22:21:00.000000Z")
            self.assertTrue(s_batch_file.is_file())
        finally:
            shipper_mod.audit_log._fsync_dir_fd = orig_fsync_dir

        res_s = recv_s.drain_dropbox(drop_s, delete_processed=True, receive_ts="2026-12-18T22:22:00.000000Z")
        self.assertTrue(res_s.ok)
        self.assertEqual((res_s.accepted, res_s.duplicates), (0, 1))
        self.assertFalse(s_batch_file.exists())

    def test_complete_witness_missing_only_lf_counted_once(self) -> None:
        _, entries, canons = self._make_events("spool-lf", host="lf-host", count=2)
        archive = self._mk_private_dir("archive-lf")
        idx_db = self._mk_private_dir("idx-lf") / "fleet.sqlite3"
        receiver = shipper_mod.ArchiveReceiver(archive, index_db=idx_db)
        receiver.receive_batch(
            shipper_mod.build_batch_envelope(entries[:1], device_id="lf-host"),
            receive_ts="2026-12-18T22:30:00.000000Z",
        )
        sd = receiver.stream_dir_for("lf-host", "tendcf")
        partial_tail = canons[1][:92]
        with open(sd / "2026-12-18.jsonl", "ab") as fh:
            fh.write(partial_tail)

        # Write a COMPLETE valid quarantine witness missing ONLY its trailing '\n'.
        complete_witness_no_lf = shipper_mod._build_archive_quarantine_line(
            received_at="2026-12-18T22:30:30.000000Z",
            device_id="lf-host",
            src="tendcf",
            reason="sink_partial_write_recovered",
            expected_seq=2,
            expected_prev=entries[0]["h"],
            raw_line=partial_tail,
        ).rstrip(b"\n")
        q_file = sd / "quarantine.jsonl"
        q_file.write_bytes(complete_witness_no_lf)
        os.chmod(q_file, 0o600)

        res = receiver.receive_batch(
            shipper_mod.build_batch_envelope(entries[:2], device_id="lf-host"),
            receive_ts="2026-12-18T22:31:00.000000Z",
        )
        self.assertEqual((res.accepted, res.duplicates, res.last_seq), (1, 1, 2))
        q_raw = q_file.read_bytes()
        self.assertTrue(q_raw.endswith(b"\n"))
        self.assertEqual(len(q_raw.splitlines()), 1)
        with audit_index.AuditIndex(idx_db, scope="fleet", create=False) as idx:
            status_rows = idx.query_fleet_status()
            self.assertEqual(status_rows[0]["quarantine_count"], 1)

    def test_drain_dropbox_direct_api_rejects_index_db_and_sidecar_overlap(self) -> None:
        _, entries, _ = self._make_events("spool-dropidx", host="dropidx-host", count=2)
        archive = self._mk_private_dir("archive-dropidx")
        drop = self._mk_private_dir("drop-dropidx")
        b1 = shipper_mod.build_batch_envelope(entries[:2], device_id="dropidx-host")
        shipper_mod.LocalArchiveTransport(drop).send_batch(b1)
        batch_file = drop / b1.canonical_filename()

        # Direct API: index_db inside dropbox_dir -> refused BEFORE discovery or deletion.
        recv_in_drop = shipper_mod.ArchiveReceiver(archive, index_db=drop / "index.sqlite3")
        with self.assertRaises(shipper_mod.SpoolSecurityError):
            recv_in_drop.drain_dropbox(drop, delete_processed=True)
        self.assertTrue(batch_file.is_file())
        self.assertEqual(list(archive.iterdir()), [])
        self.assertFalse((drop / "index.sqlite3").exists())

        # Sidecar overlap: dropbox directory path matches index_db's -wal sidecar path.
        sidecar_parent = self._mk_private_dir("sidecar-parent")
        idx_base = sidecar_parent / "fleet.sqlite3"
        drop_wal = sidecar_parent / "fleet.sqlite3-wal"
        drop_wal.mkdir(mode=0o700)
        shipper_mod.LocalArchiveTransport(drop_wal).send_batch(b1)
        recv_wal = shipper_mod.ArchiveReceiver(archive, index_db=idx_base)
        with self.assertRaises(shipper_mod.SpoolSecurityError):
            recv_wal.drain_dropbox(drop_wal, delete_processed=True)
        self.assertTrue((drop_wal / b1.canonical_filename()).is_file())
        self.assertEqual(list(archive.iterdir()), [])
        self.assertFalse(idx_base.exists())


if __name__ == "__main__":
    unittest.main()
