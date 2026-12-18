"""Hermetic contract and fault tests for tools/audit_index.py (issue #219).

Runs under isolated stdlib-only `python3 -I -S -m unittest discover -s tests/audit -v`
with zero third-party dependencies.

Directly proves issue #219 acceptance criteria:
  1. Authenticated release-identity event joins across `release_decision`,
     `consent_decision` (via verified `approval-record` cryptographic digest
     witnesses, zero `schema/` bump), `promise_outcome`, `heartbeat`, and
     optional `domain_coverage` / `device_convergence` report rows.
  2. Non-authority of mutable prose (`approval_record.refused`, `audit-envelope`
     `message`, unchained `report-row` `promise_outcome`), cross-host isolation,
     unwitnessed consent honesty, non-pass execution flagging, and release-stamp
     equivocation detection.
  3. Offline spool disconnect/reconnect, out-of-order multi-device fleet
     ingestion, idempotent duplicate replay, and full DB delete-and-rebuild
     query-equivalence (JSONL as sole durable authority).
  4. Fail-closed refusal with zero partial/tainted rows persisted on tampered
     payload, broken `prev`-hash chain, sequence gap, truncated/corrupt JSONL,
     non-canonical JCS, mismatched device/stream identity, fork/equivocation,
     stream truncation, sink state mismatch/quarantine, and symlink targets.
  5. End-to-end CLI execution under `python3 -I -S`.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
AUDIT_LOG_TOOL = REPO_ROOT / "tools" / "audit_log.py"
AUDIT_INDEX_TOOL = REPO_ROOT / "tools" / "audit_index.py"


def _load_module(name: str, path: Path) -> Any:
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


audit_log = _load_module("_tendcf_test_audit_log_for_index", AUDIT_LOG_TOOL)
audit_index = _load_module("_tendcf_test_audit_index", AUDIT_INDEX_TOOL)

H_REL_1 = "sha256:" + "1" * 64
H_GOAL_1 = "sha256:" + "2" * 64
H_PROJ_1 = "sha256:" + "3" * 64

H_REL_2 = "sha256:" + "4" * 64
H_GOAL_2 = "sha256:" + "5" * 64
H_PROJ_2 = "sha256:" + "6" * 64

H_REL_3 = "sha256:" + "7" * 64
H_GOAL_3 = "sha256:" + "8" * 64
H_PROJ_3 = "sha256:" + "9" * 64

HOST_KEY_MAC = "ed25519:" + "a" * 64
HOST_KEY_PHONE = "ed25519:" + "b" * 64
OWNER_KEY = "ed25519:" + "c" * 64
COVERED_SIGNER_KEY = "ed25519:" + "d" * 64


def _make_per_change_approval(
    *,
    target_key: str = HOST_KEY_MAC,
    signer: str = OWNER_KEY,
    proposed_sha256: str = H_GOAL_1,
    baseline_sha256: str | None = None,
    verdict: str = "accept",
    ceremony_class: str = "privileged",
    approval_seq: int = 1,
    refused: list[str] | None = None,
) -> tuple[dict[str, Any], str]:
    rec: dict[str, Any] = {
        "schema_version": 11,
        "record_kind": "per-change",
        "host": target_key,
        "signer": signer,
        "sig_alg": "ed25519",
        "proposed_sha256": proposed_sha256,
        "nonce": "nonce-0123456789abcdef0123456789",
        "approval_seq": approval_seq,
        "verdict": verdict,
        "ceremony_class": ceremony_class,
        "signature": "sig-placeholder-base64url",
    }
    if baseline_sha256 is not None:
        rec["baseline_sha256"] = baseline_sha256
    if refused is not None:
        rec["refused"] = refused
    digest = "sha256:" + hashlib.sha256(audit_log.jcs_dumps(rec)).hexdigest()
    return rec, digest


def _make_standing_application(
    *,
    target_key: str = HOST_KEY_MAC,
    signer: str = COVERED_SIGNER_KEY,
    baseline_sha256: str = H_GOAL_1,
    proposed_sha256: str = H_GOAL_2,
    ceremony_class: str = "ordinary",
    grant_id: str = "auto-ordinary-1",
    application_seq: int = 1,
) -> tuple[dict[str, Any], str]:
    rec: dict[str, Any] = {
        "schema_version": 11,
        "record_kind": "standing-application",
        "host": target_key,
        "signer": signer,
        "sig_alg": "ed25519",
        "baseline_sha256": baseline_sha256,
        "proposed_sha256": proposed_sha256,
        "ceremony_class": ceremony_class,
        "grant_id": grant_id,
        "generation": 1,
        "enrollment_nonce": "enr-nonce-0123456789abcdef0123456789",
        "application_seq": application_seq,
        "signature": "sig-placeholder-standing",
    }
    digest = "sha256:" + hashlib.sha256(audit_log.jcs_dumps(rec)).hexdigest()
    return rec, digest


def _write_chain(
    path: Path,
    *,
    host: str,
    events: list[tuple[str, dict[str, Any], str, int]],
    src: str = "tendcf",
    boot_id: str = "boot-test-1",
) -> list[dict[str, Any]]:
    envelopes: list[dict[str, Any]] = []
    prev = audit_log.GENESIS_PREV
    lines: list[bytes] = []
    for idx, (etype, data, ts, mono_ms) in enumerate(events, start=1):
        env = audit_log.build_envelope(
            host=host,
            src=src,
            boot_id=boot_id,
            seq=idx,
            prev=prev,
            event_type=etype,
            data=data,
            ts=ts,
            mono_ms=mono_ms,
        )
        envelopes.append(env)
        lines.append(audit_log.jcs_dumps(env) + b"\n")
        prev = env["h"]
    path.write_bytes(b"".join(lines))
    return envelopes


def _count_rows(db_path: Path, table: str) -> int:
    conn = sqlite3.connect(str(db_path))
    try:
        return int(conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0])
    finally:
        conn.close()


class TestAuthenticatedReleaseIdentityJoins(unittest.TestCase):
    def test_end_to_end_three_way_join_with_report_rows_and_standing_grant(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            approval1, dec_sha1 = _make_per_change_approval(
                proposed_sha256=H_GOAL_1,
                verdict="accept",
                ceremony_class="privileged",
                approval_seq=1,
            )
            standing2, dec_sha2 = _make_standing_application(
                baseline_sha256=H_GOAL_1,
                proposed_sha256=H_GOAL_2,
                ceremony_class="ordinary",
                grant_id="ci-ordinary",
                application_seq=1,
            )
            jsonl = root / "mac.jsonl"
            _write_chain(
                jsonl,
                host="mac",
                events=[
                    (
                        "release_decision",
                        {
                            "release": "release-1.0.0",
                            "release_sha256": H_REL_1,
                            "goal_sha256": H_GOAL_1,
                            "projection_sha256": H_PROJ_1,
                            "verdict": "pass",
                            "validator_version": "ops-v1.0.0",
                        },
                        "2026-12-10T10:00:01Z",
                        1000,
                    ),
                    (
                        "consent_decision",
                        {
                            "verdict": "accept",
                            "key_id": OWNER_KEY,
                            "decided_at": "2026-12-10T10:00:01Z",
                            "decision_sha256": dec_sha1,
                            "ceremony_class": "privileged",
                        },
                        "2026-12-10T10:00:02Z",
                        2000,
                    ),
                    (
                        "promise_outcome",
                        {
                            "release": "release-1.0.0",
                            "domain": "macos-launchd-services",
                            "bundle": "edge-http",
                            "entry": "com.example.caddy",
                            "mode": "enforce",
                            "outcome": "repaired",
                        },
                        "2026-12-10T10:00:03Z",
                        3000,
                    ),
                    (
                        "promise_outcome",
                        {
                            "release": "release-1.0.0",
                            "domain": "macos-launchd-services",
                            "bundle": "fleet-vpn",
                            "entry": "com.example.vpn",
                            "mode": "enforce",
                            "outcome": "n-a",
                            "blocked_by_interlock": "vpn-auth-ready",
                        },
                        "2026-12-10T10:00:04Z",
                        4000,
                    ),
                    (
                        "heartbeat",
                        {
                            "running_release": "release-1.0.0",
                            "goal_sha256": H_GOAL_1,
                            "projection_sha256": H_PROJ_1,
                            "converged": True,
                            "unshipped_count": 0,
                        },
                        "2026-12-10T10:00:05Z",
                        5000,
                    ),
                    (
                        "release_decision",
                        {
                            "release": "release-1.1.0",
                            "release_sha256": H_REL_2,
                            "goal_sha256": H_GOAL_2,
                            "projection_sha256": H_PROJ_2,
                            "verdict": "pass",
                        },
                        "2026-12-10T11:00:01Z",
                        6000,
                    ),
                    (
                        "consent_decision",
                        {
                            "verdict": "accept",
                            "key_id": COVERED_SIGNER_KEY,
                            "decided_at": "2026-12-10T11:00:01Z",
                            "decision_sha256": dec_sha2,
                            "ceremony_class": "ordinary",
                            "grant_id": "ci-ordinary",
                        },
                        "2026-12-10T11:00:02Z",
                        7000,
                    ),
                    (
                        "promise_outcome",
                        {
                            "release": "release-1.1.0",
                            "domain": "macos-launchd-services",
                            "bundle": "edge-http",
                            "entry": "com.example.caddy",
                            "mode": "enforce",
                            "outcome": "success",
                        },
                        "2026-12-10T11:00:03Z",
                        8000,
                    ),
                ],
            )

            report_rows_path = root / "report_rows.jsonl"
            report_rows_path.write_text(
                "\n".join(
                    [
                        json.dumps(
                            {
                                "row_type": "domain_coverage",
                                "device": "mac",
                                "recorded_at": "2026-12-10T10:00:05-05:00",
                                "release": "release-1.0.0",
                                "domain": "macos-launchd-services",
                                "managed": 5,
                                "not_yet_migrated": 12,
                                "deliberately_unmanaged": 2,
                                "extra_scan": "complete",
                                "extra_entries": 1,
                                "two_writers": 0,
                                "unmet_absence": 0,
                            }
                        ),
                        json.dumps(
                            {
                                "row_type": "device_convergence",
                                "device": "mac",
                                "recorded_at": "2026-12-10T10:00:06Z",
                                "release": "release-1.0.0",
                                "converged_release": "release-1.0.0",
                                "converged_at": "2026-12-10T10:00:05Z",
                                "complete": True,
                                "schema_ceiling": 11,
                                "validator_version": "ops-v1.0.0",
                            }
                        ),
                    ]
                )
                + "\n",
                encoding="utf-8",
            )

            db_path = root / "device.sqlite3"
            with audit_index.AuditIndex(db_path, scope="device", host="mac") as idx:
                res = idx.ingest_jsonl_file(jsonl)
                self.assertEqual(res.inserted, 8)
                self.assertEqual(res.duplicates, 0)

                # Before witnesses are indexed, consent MUST be honestly marked unwitnessed.
                pre_joins = idx.query_release_joins(host="mac")
                self.assertEqual(len(pre_joins), 2)
                self.assertEqual(pre_joins[0]["consent_status"], "unwitnessed")
                self.assertEqual(pre_joins[0]["consent_decisions"], [])
                unlinked_pre = idx.query_unlinked_events(host="mac")
                self.assertEqual(len(unlinked_pre["unwitnessed_consent_decisions"]), 2)

                # Ingest cryptographic approval-record witnesses and report rows.
                w1 = idx.ingest_approval_record(approval1, host="mac")
                w2 = idx.ingest_approval_record(standing2, host="mac")
                self.assertEqual((w1.inserted, w2.inserted), (1, 1))
                rr = idx.ingest_report_rows_file(report_rows_path)
                self.assertEqual((rr.inserted, rr.domain_coverage_count, rr.device_convergence_count), (2, 1, 1))

                joins = idx.query_release_joins(host="mac")
                self.assertEqual(len(joins), 2)

                j1 = joins[0]
                self.assertEqual(j1["release"], "release-1.0.0")
                self.assertEqual(j1["goal_sha256"], H_GOAL_1)
                self.assertFalse(j1["release_digest_conflict"])
                self.assertEqual(j1["consent_status"], "accepted")
                self.assertEqual(len(j1["consent_decisions"]), 1)
                self.assertEqual(j1["consent_decisions"][0]["decision_sha256"], dec_sha1)
                self.assertEqual(j1["consent_decisions"][0]["link_mode"], "cryptographic_witness")
                self.assertEqual(j1["promise_summary"]["total"], 2)
                self.assertEqual(j1["promise_summary"]["by_outcome"], {"n-a": 1, "repaired": 1})
                self.assertEqual(j1["promise_summary"]["blocked_by_interlock_count"], 1)
                self.assertTrue(j1["latest_heartbeat"]["converged"])
                self.assertEqual(len(j1["domain_coverage"]), 1)
                self.assertEqual(j1["domain_coverage"][0]["not_yet_migrated"], 12)
                self.assertEqual(j1["domain_coverage"][0]["deliberately_unmanaged"], 2)
                self.assertEqual(j1["device_convergence"]["schema_ceiling"], 11)

                j2 = joins[1]
                self.assertEqual(j2["release"], "release-1.1.0")
                self.assertEqual(j2["consent_status"], "accepted")
                self.assertEqual(j2["consent_decisions"][0]["record_kind"], "standing-application")
                self.assertEqual(j2["consent_decisions"][0]["grant_id"], "ci-ordinary")
                self.assertEqual(j2["promise_summary"]["total"], 1)

                p_joins = idx.query_promise_joins(host="mac")
                self.assertEqual(len(p_joins), 3)
                self.assertTrue(all(p["link_status"] == "linked_pass" for p in p_joins))
                self.assertTrue(all(p["consent_status"] == "accepted" for p in p_joins))

                unlinked_post = idx.query_unlinked_events(host="mac")
                self.assertEqual(unlinked_post["unlinked_promise_outcomes"], [])
                self.assertEqual(unlinked_post["unwitnessed_consent_decisions"], [])
                self.assertEqual(unlinked_post["ambiguous_release_stamps"], [])

    def test_mutable_prose_cannot_spoof_joins(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            # Approval record is a REJECT for H_GOAL_2, but its `refused` prose mentions
            # release-1.0.0 and H_GOAL_1 verbatim. It MUST NOT join to release-1.0.0!
            spoof_approval, spoof_sha = _make_per_change_approval(
                proposed_sha256=H_GOAL_2,
                verdict="reject",
                ceremony_class="ordinary",
                approval_seq=1,
                refused=[f"release-1.0.0 {H_GOAL_1} accept"],
            )
            jsonl = root / "mac.jsonl"
            _write_chain(
                jsonl,
                host="mac",
                events=[
                    (
                        "release_decision",
                        {
                            "release": "release-1.0.0",
                            "release_sha256": H_REL_1,
                            "goal_sha256": H_GOAL_1,
                            "projection_sha256": H_PROJ_1,
                            "verdict": "pass",
                        },
                        "2026-12-10T10:00:01Z",
                        100,
                    ),
                    (
                        "consent_decision",
                        {
                            "verdict": "reject",
                            "key_id": OWNER_KEY,
                            "decided_at": "2026-12-10T10:00:01Z",
                            "decision_sha256": spoof_sha,
                            "ceremony_class": "ordinary",
                        },
                        "2026-12-10T10:00:02Z",
                        200,
                    ),
                    (
                        "promise_outcome",
                        {
                            "release": "release-1.0.0",
                            "domain": "linux-systemd-services",
                            "bundle": "edge",
                            "entry": "caddy.service",
                            "mode": "enforce",
                            "outcome": "success",
                        },
                        "2026-12-10T10:00:03Z",
                        300,
                    ),
                ],
            )
            db_path = root / "idx.sqlite3"
            with audit_index.AuditIndex(db_path, scope="fleet") as idx:
                idx.ingest_jsonl_file(jsonl)
                idx.ingest_approval_record(spoof_approval, host="mac")

                joins = idx.query_release_joins(host="mac", release="release-1.0.0")
                self.assertEqual(len(joins), 1)
                self.assertEqual(joins[0]["consent_status"], "unwitnessed")
                self.assertEqual(joins[0]["consent_decisions"], [])

                # Unchained report-row `promise_outcome` carrying mutable `message` prose is refused.
                bad_rr = root / "bad_report_rows.jsonl"
                bad_rr.write_text(
                    json.dumps(
                        {
                            "row_type": "promise_outcome",
                            "device": "mac",
                            "recorded_at": "2026-12-10T10:00:04Z",
                            "release": "release-1.0.0",
                            "domain": "linux-systemd-services",
                            "bundle": "edge",
                            "entry": "fake.service",
                            "mode": "enforce",
                            "outcome": "repaired",
                            "message": f"spoofed goal_sha256={H_GOAL_1}",
                        }
                    )
                    + "\n",
                    encoding="utf-8",
                )
                with self.assertRaises(audit_index.IndexVerificationError):
                    idx.ingest_report_rows_file(bad_rr)
                self.assertEqual(len(idx.query_promise_joins(host="mac")), 1)

                # Audit envelope carrying forbidden `message` key is rejected fail-closed.
                bad_env_file = root / "bad_env.jsonl"
                raw_env = {
                    "v": 1,
                    "src": "tendcf",
                    "host": "other",
                    "boot_id": "boot-1",
                    "seq": 1,
                    "ts": "2026-12-10T10:00:01Z",
                    "mono_ms": 1,
                    "prev": audit_log.GENESIS_PREV,
                    "type": "promise_outcome",
                    "data": {
                        "release": "release-1.0.0",
                        "domain": "linux-systemd-services",
                        "bundle": "edge",
                        "entry": "caddy.service",
                        "mode": "enforce",
                        "outcome": "success",
                        "message": "prose smuggling attempt",
                    },
                }
                raw_env["h"] = audit_log.compute_envelope_hash(raw_env)
                bad_env_file.write_bytes(audit_log.jcs_dumps(raw_env) + b"\n")
                with self.assertRaises(audit_index.IndexVerificationError):
                    idx.ingest_jsonl_file(bad_env_file)
                self.assertEqual(_count_rows(db_path, "audit_events"), 3)

    def test_cross_host_isolation_and_anomalies(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            approval_a, sha_a = _make_per_change_approval(
                target_key=HOST_KEY_MAC, proposed_sha256=H_GOAL_1, verdict="accept"
            )
            # Host A has a pass release_decision for release-1.0.0, PLUS an equivocated
            # second release_decision reusing release-1.0.0 with different digests,
            # PLUS a refused release-2.0.0 that still emits a promise_outcome.
            log_a = root / "host-a.jsonl"
            _write_chain(
                log_a,
                host="host-a",
                events=[
                    (
                        "release_decision",
                        {
                            "release": "release-1.0.0",
                            "release_sha256": H_REL_1,
                            "goal_sha256": H_GOAL_1,
                            "projection_sha256": H_PROJ_1,
                            "verdict": "pass",
                        },
                        "2026-12-10T10:00:01Z",
                        100,
                    ),
                    (
                        "consent_decision",
                        {
                            "verdict": "accept",
                            "key_id": OWNER_KEY,
                            "decided_at": "2026-12-10T10:00:01Z",
                            "decision_sha256": sha_a,
                            "ceremony_class": "privileged",
                        },
                        "2026-12-10T10:00:02Z",
                        200,
                    ),
                    (
                        "release_decision",
                        {
                            "release": "release-1.0.0",
                            "release_sha256": H_REL_2,
                            "goal_sha256": H_GOAL_2,
                            "projection_sha256": H_PROJ_2,
                            "verdict": "pass",
                        },
                        "2026-12-10T10:00:03Z",
                        300,
                    ),
                    (
                        "promise_outcome",
                        {
                            "release": "release-1.0.0",
                            "domain": "linux-systemd-services",
                            "bundle": "edge",
                            "entry": "svc1.service",
                            "mode": "enforce",
                            "outcome": "repaired",
                        },
                        "2026-12-10T10:00:04Z",
                        400,
                    ),
                    (
                        "release_decision",
                        {
                            "release": "release-2.0.0",
                            "release_sha256": H_REL_3,
                            "goal_sha256": H_GOAL_3,
                            "projection_sha256": H_PROJ_3,
                            "verdict": "refused",
                        },
                        "2026-12-10T10:00:05Z",
                        500,
                    ),
                    (
                        "promise_outcome",
                        {
                            "release": "release-2.0.0",
                            "domain": "linux-systemd-services",
                            "bundle": "edge",
                            "entry": "svc2.service",
                            "mode": "enforce",
                            "outcome": "repaired",
                        },
                        "2026-12-10T10:00:06Z",
                        600,
                    ),
                ],
            )
            # Host B emits a promise_outcome for release-1.0.0 WITHOUT any release_decision on host-b!
            log_b = root / "host-b.jsonl"
            _write_chain(
                log_b,
                host="host-b",
                events=[
                    (
                        "promise_outcome",
                        {
                            "release": "release-1.0.0",
                            "domain": "android-termux-services",
                            "bundle": "edge",
                            "entry": "agent",
                            "mode": "audit",
                            "outcome": "compliant",
                        },
                        "2026-12-10T10:00:10Z",
                        100,
                    ),
                ],
            )

            db_path = root / "fleet.sqlite3"
            with audit_index.AuditIndex(db_path, scope="fleet") as idx:
                idx.ingest_jsonl_file(log_a)
                idx.ingest_jsonl_file(log_b)
                idx.ingest_approval_record(approval_a, host="host-a")

                p_b = idx.query_promise_joins(host="host-b")
                self.assertEqual(len(p_b), 1)
                self.assertEqual(p_b[0]["link_status"], "unlinked_no_release_decision")
                self.assertIsNone(p_b[0]["release_decision"])
                self.assertEqual(p_b[0]["consent_decisions"], [])

                p_a = idx.query_promise_joins(host="host-a")
                self.assertEqual(len(p_a), 2)
                self.assertEqual(p_a[0]["link_status"], "linked_pass_ambiguous_stamp")
                self.assertTrue(p_a[0]["release_decision"]["release_digest_conflict"])
                self.assertEqual(p_a[0]["release_decision"]["goal_sha256"], H_GOAL_2)
                self.assertEqual(p_a[1]["link_status"], "linked_non_pass")
                self.assertEqual(p_a[1]["release_decision"]["verdict"], "refused")

                unlinked = idx.query_unlinked_events()
                self.assertEqual(len(unlinked["ambiguous_release_stamps"]), 1)
                self.assertEqual(unlinked["ambiguous_release_stamps"][0]["host"], "host-a")
                self.assertEqual(len(unlinked["unlinked_promise_outcomes"]), 2)

    def test_witness_order_commutativity_and_mismatch_refusal(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            approval, dec_sha = _make_per_change_approval(
                proposed_sha256=H_GOAL_1, verdict="accept", ceremony_class="privileged"
            )
            log_p = root / "mac.jsonl"
            _write_chain(
                log_p,
                host="mac",
                events=[
                    (
                        "release_decision",
                        {
                            "release": "release-1.0.0",
                            "release_sha256": H_REL_1,
                            "goal_sha256": H_GOAL_1,
                            "projection_sha256": H_PROJ_1,
                            "verdict": "pass",
                        },
                        "2026-12-10T10:00:01Z",
                        100,
                    ),
                    (
                        "consent_decision",
                        {
                            "verdict": "accept",
                            "key_id": OWNER_KEY,
                            "decided_at": "2026-12-10T10:00:01Z",
                            "decision_sha256": dec_sha,
                            "ceremony_class": "privileged",
                        },
                        "2026-12-10T10:00:02Z",
                        200,
                    ),
                ],
            )
            # Witness first, then JSONL -> must match JSONL first, then witness.
            db1 = root / "db1.sqlite3"
            db2 = root / "db2.sqlite3"
            with audit_index.AuditIndex(db1, scope="fleet") as i1:
                i1.ingest_approval_record(approval, host="mac")
                i1.ingest_jsonl_file(log_p)
                snap1 = i1.export_canonical_snapshot()
            with audit_index.AuditIndex(db2, scope="fleet") as i2:
                i2.ingest_jsonl_file(log_p)
                i2.ingest_approval_record(approval, host="mac")
                snap2 = i2.export_canonical_snapshot()
            self.assertEqual(snap1, snap2)

            # Mismatched consent_decision verdict against stored witness MUST fail closed.
            bad_log = root / "bad_mac.jsonl"
            _write_chain(
                bad_log,
                host="mac",
                events=[
                    (
                        "consent_decision",
                        {
                            "verdict": "reject",  # disagrees with approval verdict="accept"
                            "key_id": OWNER_KEY,
                            "decided_at": "2026-12-10T10:00:01Z",
                            "decision_sha256": dec_sha,
                            "ceremony_class": "privileged",
                        },
                        "2026-12-10T10:00:02Z",
                        200,
                    ),
                ],
            )
            db3 = root / "db3.sqlite3"
            with audit_index.AuditIndex(db3, scope="fleet") as i3:
                i3.ingest_approval_record(approval, host="mac")
                with self.assertRaises(audit_index.IndexVerificationError):
                    i3.ingest_jsonl_file(bad_log)
                self.assertEqual(_count_rows(db3, "audit_events"), 0)

    def test_multi_consent_reject_then_accept_and_withdraw(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            rej, rej_sha = _make_per_change_approval(
                proposed_sha256=H_GOAL_1, verdict="reject", ceremony_class="ordinary", approval_seq=1
            )
            acc, acc_sha = _make_per_change_approval(
                proposed_sha256=H_GOAL_1, verdict="accept", ceremony_class="ordinary", approval_seq=2
            )
            wd, wd_sha = _make_per_change_approval(
                proposed_sha256=H_GOAL_1, verdict="withdraw", ceremony_class="ordinary", approval_seq=3
            )
            log_p = root / "mac.jsonl"
            _write_chain(
                log_p,
                host="mac",
                events=[
                    (
                        "release_decision",
                        {
                            "release": "release-1.0.0",
                            "release_sha256": H_REL_1,
                            "goal_sha256": H_GOAL_1,
                            "projection_sha256": H_PROJ_1,
                            "verdict": "pass",
                        },
                        "2026-12-10T10:00:01Z",
                        100,
                    ),
                    (
                        "consent_decision",
                        {
                            "verdict": "reject",
                            "key_id": OWNER_KEY,
                            "decided_at": "2026-12-10T10:00:01Z",
                            "decision_sha256": rej_sha,
                            "ceremony_class": "ordinary",
                        },
                        "2026-12-10T10:00:02Z",
                        200,
                    ),
                    (
                        "consent_decision",
                        {
                            "verdict": "accept",
                            "key_id": OWNER_KEY,
                            "decided_at": "2026-12-10T10:00:03Z",
                            "decision_sha256": acc_sha,
                            "ceremony_class": "ordinary",
                        },
                        "2026-12-10T10:00:04Z",
                        300,
                    ),
                    (
                        "consent_decision",
                        {
                            "verdict": "withdraw",
                            "key_id": OWNER_KEY,
                            "decided_at": "2026-12-10T10:00:05Z",
                            "decision_sha256": wd_sha,
                            "ceremony_class": "ordinary",
                        },
                        "2026-12-10T10:00:06Z",
                        400,
                    ),
                ],
            )
            db = root / "db.sqlite3"
            with audit_index.AuditIndex(db, scope="device", host="mac") as idx:
                idx.ingest_jsonl_file(log_p)
                idx.ingest_approval_record(rej, host="mac")
                idx.ingest_approval_record(acc, host="mac")
                self.assertEqual(idx.query_release_joins()[0]["consent_status"], "accepted")
                idx.ingest_approval_record(wd, host="mac")
                j = idx.query_release_joins()[0]
                self.assertEqual(j["consent_status"], "withdrawn")
                self.assertEqual([c["verdict"] for c in j["consent_decisions"]], ["reject", "accept", "withdraw"])

    def test_report_row_extra_scan_conditional_contract(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            # `incomplete` scan MUST NOT carry extra_entries/two_writers/unmet_absence.
            bad_incomplete = root / "bad_incomplete.jsonl"
            bad_incomplete.write_text(
                json.dumps(
                    {
                        "row_type": "domain_coverage",
                        "device": "mac",
                        "recorded_at": "2026-12-10T10:00:00Z",
                        "release": "release-1.0.0",
                        "domain": "macos-launchd-services",
                        "managed": 1,
                        "not_yet_migrated": 2,
                        "deliberately_unmanaged": 0,
                        "extra_scan": "incomplete",
                        "extra_entries": 0,
                    }
                )
                + "\n",
                encoding="utf-8",
            )
            good_incomplete = root / "good_incomplete.jsonl"
            good_incomplete.write_text(
                json.dumps(
                    {
                        "row_type": "domain_coverage",
                        "device": "mac",
                        "recorded_at": "2026-12-10T10:00:00Z",
                        "release": "release-1.0.0",
                        "domain": "macos-launchd-services",
                        "managed": 1,
                        "not_yet_migrated": 2,
                        "deliberately_unmanaged": 0,
                        "extra_scan": "incomplete",
                    }
                )
                + "\n",
                encoding="utf-8",
            )
            db = root / "db.sqlite3"
            with audit_index.AuditIndex(db, scope="device", host="mac") as idx:
                with self.assertRaises(audit_index.IndexVerificationError):
                    idx.ingest_report_rows_file(bad_incomplete)
                self.assertEqual(_count_rows(db, "domain_coverage_rows"), 0)
                r1 = idx.ingest_report_rows_file(good_incomplete)
                self.assertEqual((r1.inserted, r1.duplicates), (1, 0))
                # Idempotent duplicate ingest
                r2 = idx.ingest_report_rows_file(good_incomplete)
                self.assertEqual((r2.inserted, r2.duplicates), (0, 1))


class TestSpoolReconnectFleetAndRebuild(unittest.TestCase):
    def test_offline_spool_disconnect_reconnect_idempotent_replay_and_delete_rebuild(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            sink_root = root / "sink"
            mac_spool = audit_log.AuditSpool(root / "spool-mac", host="mac", src="tendcf", boot_id="boot-mac-1")
            phone_spool = audit_log.AuditSpool(root / "spool-phone", host="phone", src="tendcf", boot_id="boot-phone-1")

            approval_mac, sha_mac = _make_per_change_approval(
                target_key=HOST_KEY_MAC, proposed_sha256=H_GOAL_1, verdict="accept"
            )
            approval_phone, sha_phone = _make_per_change_approval(
                target_key=HOST_KEY_PHONE, proposed_sha256=H_GOAL_1, verdict="accept"
            )
            mac_witness_file = root / "mac_approval.json"
            phone_witness_file = root / "phone_approval.json"
            mac_witness_file.write_bytes(audit_log.jcs_dumps(approval_mac) + b"\n")
            phone_witness_file.write_bytes(audit_log.jcs_dumps(approval_phone) + b"\n")

            online = True

            def make_transport(host: str, day_ts: str):
                def _send(batch: bytes) -> dict:
                    if not online:
                        raise audit_log.TransportError("offline")
                    return audit_log.run_forced_command(
                        sink_root=sink_root,
                        expected_host=host,
                        expected_src="tendcf",
                        stdin_bytes=batch,
                        original_command="audit-append tendcf",
                        receive_ts=day_ts,
                    )

                return _send

            # Phase 1: phone ships first (out-of-order multi-device arrival before mac!)
            phone_spool.append(
                "release_decision",
                {
                    "release": "release-1.0.0",
                    "release_sha256": H_REL_1,
                    "goal_sha256": H_GOAL_1,
                    "projection_sha256": H_PROJ_1,
                    "verdict": "pass",
                },
                ts="2026-12-10T09:00:01Z",
                mono_ms=100,
            )
            phone_spool.append(
                "consent_decision",
                {
                    "verdict": "accept",
                    "key_id": OWNER_KEY,
                    "decided_at": "2026-12-10T09:00:01Z",
                    "decision_sha256": sha_phone,
                    "ceremony_class": "privileged",
                },
                ts="2026-12-10T09:00:02Z",
                mono_ms=200,
            )
            ship_p1 = audit_log.AuditShipper(phone_spool, make_transport("phone", "2026-12-10T09:05:00Z")).ship()
            self.assertTrue(ship_p1.ok)

            # Mac ships initial 2 events while online.
            mac_spool.append(
                "release_decision",
                {
                    "release": "release-1.0.0",
                    "release_sha256": H_REL_1,
                    "goal_sha256": H_GOAL_1,
                    "projection_sha256": H_PROJ_1,
                    "verdict": "pass",
                },
                ts="2026-12-10T10:00:01Z",
                mono_ms=100,
            )
            mac_spool.append(
                "consent_decision",
                {
                    "verdict": "accept",
                    "key_id": OWNER_KEY,
                    "decided_at": "2026-12-10T10:00:01Z",
                    "decision_sha256": sha_mac,
                    "ceremony_class": "privileged",
                },
                ts="2026-12-10T10:00:02Z",
                mono_ms=200,
            )
            ship_m1 = audit_log.AuditShipper(mac_spool, make_transport("mac", "2026-12-10T10:05:00Z")).ship()
            self.assertTrue(ship_m1.ok)

            fleet_db = root / "fleet.sqlite3"
            dev_db = root / "mac-device.sqlite3"

            with audit_index.AuditIndex(fleet_db, scope="fleet") as fidx:
                # Ingest phone first, then mac.
                r_p1 = fidx.ingest_sink_stream(sink_root / "phone" / "tendcf")
                r_m1 = fidx.ingest_sink_stream(sink_root / "mac" / "tendcf")
                self.assertEqual((r_p1.inserted, r_m1.inserted), (2, 2))

                # Duplicate replay of overlapping spools MUST be 100% idempotent.
                r_dup = fidx.ingest_sink_root(sink_root)
                self.assertEqual((r_dup.inserted, r_dup.duplicates), (0, 4))

            with audit_index.AuditIndex(dev_db, scope="device", host="mac") as didx:
                d1 = didx.ingest_spool(mac_spool.spool_dir)
                self.assertEqual((d1.inserted, d1.duplicates), (2, 0))
                d1_dup = didx.ingest_spool(mac_spool.spool_dir)
                self.assertEqual((d1_dup.inserted, d1_dup.duplicates), (0, 2))

            # Phase 2: Disconnect! Both devices keep appending offline.
            online = False
            mac_spool.append(
                "promise_outcome",
                {
                    "release": "release-1.0.0",
                    "domain": "macos-launchd-services",
                    "bundle": "edge-http",
                    "entry": "com.example.caddy",
                    "mode": "enforce",
                    "outcome": "repaired",
                },
                ts="2026-12-10T11:00:01Z",
                mono_ms=300,
            )
            mac_spool.append(
                "heartbeat",
                {
                    "running_release": "release-1.0.0",
                    "goal_sha256": H_GOAL_1,
                    "projection_sha256": H_PROJ_1,
                    "converged": True,
                    "unshipped_count": 2,
                },
                ts="2026-12-10T11:00:02Z",
                mono_ms=400,
            )
            phone_spool.append(
                "promise_outcome",
                {
                    "release": "release-1.0.0",
                    "domain": "android-termux-services",
                    "bundle": "edge-http",
                    "entry": "tendcf-agent",
                    "mode": "audit",
                    "outcome": "compliant",
                },
                ts="2026-12-10T11:30:01Z",
                mono_ms=300,
            )
            # Shipping fails cleanly while offline without losing local records.
            self.assertFalse(
                audit_log.AuditShipper(mac_spool, make_transport("mac", "2026-12-10T11:05:00Z")).ship().ok
            )

            # Phase 3: Reconnect on next day (multi-day sink files!) and drain spools.
            online = True
            self.assertTrue(
                audit_log.AuditShipper(mac_spool, make_transport("mac", "2026-12-11T08:00:00Z")).ship().ok
            )
            self.assertTrue(
                audit_log.AuditShipper(phone_spool, make_transport("phone", "2026-12-11T08:05:00Z")).ship().ok
            )

            with audit_index.AuditIndex(fleet_db, scope="fleet") as fidx:
                f_inc = fidx.ingest_sink_root(sink_root)
                self.assertEqual((f_inc.streams_processed, f_inc.inserted, f_inc.duplicates), (2, 3, 4))
                fidx.ingest_approval_records_file(mac_witness_file, host="mac")
                fidx.ingest_approval_records_file(phone_witness_file, host="phone")
                # Duplicate witness ingest is idempotent.
                w_dup = fidx.ingest_approval_records_file(mac_witness_file, host="mac")
                self.assertEqual((w_dup[0].inserted, w_dup[0].duplicates), (0, 1))
                inc_fleet_snap = fidx.export_canonical_snapshot()

            with audit_index.AuditIndex(dev_db, scope="device", host="mac") as didx:
                d_inc = didx.ingest_spool(mac_spool.spool_dir)
                self.assertEqual((d_inc.inserted, d_inc.duplicates), (2, 2))
                didx.ingest_approval_records_file(mac_witness_file, host="mac")
                inc_dev_snap = didx.export_canonical_snapshot()

            # Phase 4: Full DB delete-and-rebuild equivalence (BOTH fleet and per-device)!
            for p in (
                fleet_db,
                Path(f"{fleet_db}-wal"),
                Path(f"{fleet_db}-shm"),
                dev_db,
                Path(f"{dev_db}-wal"),
                Path(f"{dev_db}-shm"),
            ):
                if p.exists():
                    p.unlink()

            reb_fleet = audit_index.rebuild(
                fleet_db,
                scope="fleet",
                sink_roots=[sink_root],
                approval_record_files=[
                    ("mac", "tendcf", mac_witness_file),
                    ("phone", "tendcf", phone_witness_file),
                ],
            )
            self.assertEqual((reb_fleet.streams_processed, reb_fleet.total_events, reb_fleet.witnesses_loaded), (2, 7, 2))
            with audit_index.AuditIndex(fleet_db, scope="fleet") as fidx:
                reb_fleet_snap = fidx.export_canonical_snapshot()
            self.assertEqual(inc_fleet_snap, reb_fleet_snap)

            reb_dev = audit_index.rebuild(
                dev_db,
                scope="device",
                host="mac",
                spool_dirs=[mac_spool.spool_dir],
                approval_record_files=[("mac", "tendcf", mac_witness_file)],
            )
            self.assertEqual((reb_dev.streams_processed, reb_dev.total_events, reb_dev.witnesses_loaded), (1, 4, 1))
            with audit_index.AuditIndex(dev_db, scope="device", host="mac") as didx:
                reb_dev_snap = didx.export_canonical_snapshot()
            self.assertEqual(inc_dev_snap, reb_dev_snap)

    def test_rebuild_failure_leaves_existing_healthy_db_untouched(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            good = root / "good.jsonl"
            _write_chain(
                good,
                host="mac",
                events=[
                    (
                        "heartbeat",
                        {
                            "running_release": "release-1.0.0",
                            "goal_sha256": H_GOAL_1,
                            "projection_sha256": H_PROJ_1,
                            "converged": True,
                        },
                        "2026-12-10T10:00:01Z",
                        100,
                    )
                ],
            )
            bad = root / "bad.jsonl"
            bad.write_bytes(b'{"broken": true\n')

            db = root / "idx.sqlite3"
            audit_index.rebuild(db, scope="fleet", jsonl_files=[good])
            with audit_index.AuditIndex(db, scope="fleet") as idx:
                before = idx.export_canonical_snapshot()

            with self.assertRaises(audit_index.IndexVerificationError):
                audit_index.rebuild(db, scope="fleet", jsonl_files=[good, bad])

            with audit_index.AuditIndex(db, scope="fleet") as idx:
                after = idx.export_canonical_snapshot()
            self.assertEqual(before, after)
            leftover_tmps = [p for p in root.iterdir() if ".rebuild." in p.name]
            self.assertEqual(leftover_tmps, [])


class TestFailClosedFaultsAndSecurity(unittest.TestCase):
    def _sample_events(self) -> list[tuple[str, dict[str, Any], str, int]]:
        return [
            (
                "release_decision",
                {
                    "release": "release-1.0.0",
                    "release_sha256": H_REL_1,
                    "goal_sha256": H_GOAL_1,
                    "projection_sha256": H_PROJ_1,
                    "verdict": "pass",
                },
                "2026-12-10T10:00:01Z",
                100,
            ),
            (
                "promise_outcome",
                {
                    "release": "release-1.0.0",
                    "domain": "linux-systemd-services",
                    "bundle": "edge",
                    "entry": "caddy.service",
                    "mode": "enforce",
                    "outcome": "repaired",
                },
                "2026-12-10T10:00:02Z",
                200,
            ),
            (
                "heartbeat",
                {
                    "running_release": "release-1.0.0",
                    "goal_sha256": H_GOAL_1,
                    "projection_sha256": H_PROJ_1,
                    "converged": True,
                },
                "2026-12-10T10:00:03Z",
                300,
            ),
        ]

    def test_tampered_payload_refused_with_zero_partial_rows(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            p = root / "mac.jsonl"
            _write_chain(p, host="mac", events=self._sample_events())
            lines = p.read_bytes().splitlines(keepends=True)
            # Tamper line 3 payload without recomputing `h`.
            tampered = lines[2].replace(b'"converged":true', b'"converged":false')
            p.write_bytes(lines[0] + lines[1] + tampered)

            db = root / "idx.sqlite3"
            with audit_index.AuditIndex(db, scope="fleet") as idx:
                with self.assertRaises(audit_index.IndexVerificationError):
                    idx.ingest_jsonl_file(p)
            self.assertEqual(_count_rows(db, "audit_events"), 0)
            self.assertEqual(_count_rows(db, "release_decisions"), 0)
            self.assertEqual(_count_rows(db, "streams"), 0)

    def test_broken_prev_hash_chain_refused_with_zero_partial_rows(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            p = root / "mac.jsonl"
            envs = _write_chain(p, host="mac", events=self._sample_events())
            # Modify line 2 AND recompute line 2's self-hash `h`, leaving line 3's `prev` stale.
            e2 = dict(envs[1])
            e2["data"] = dict(e2["data"], outcome="error")
            e2_unsigned = {k: v for k, v in e2.items() if k != "h"}
            e2["h"] = audit_log.compute_envelope_hash(e2_unsigned)
            p.write_bytes(
                audit_log.jcs_dumps(envs[0])
                + b"\n"
                + audit_log.jcs_dumps(e2)
                + b"\n"
                + audit_log.jcs_dumps(envs[2])
                + b"\n"
            )
            db = root / "idx.sqlite3"
            with audit_index.AuditIndex(db, scope="fleet") as idx:
                with self.assertRaises(audit_index.IndexVerificationError):
                    idx.ingest_jsonl_file(p)
            self.assertEqual(_count_rows(db, "audit_events"), 0)

    def test_truncated_and_corrupt_jsonl_refused_with_zero_partial_rows(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            p_trunc = root / "trunc.jsonl"
            _write_chain(p_trunc, host="mac", events=self._sample_events())
            raw = p_trunc.read_bytes()
            # Truncate mid-line on line 3 (no trailing newline).
            p_trunc.write_bytes(raw[:-25])

            db = root / "idx.sqlite3"
            with audit_index.AuditIndex(db, scope="fleet") as idx:
                with self.assertRaises(audit_index.IndexVerificationError):
                    idx.ingest_jsonl_file(p_trunc)
            self.assertEqual(_count_rows(db, "audit_events"), 0)

            p_corrupt = root / "corrupt.jsonl"
            lines = raw.splitlines(keepends=True)
            p_corrupt.write_bytes(lines[0] + b"{not-valid-json}\n")
            with audit_index.AuditIndex(db, scope="fleet") as idx:
                with self.assertRaises(audit_index.IndexVerificationError):
                    idx.ingest_jsonl_file(p_corrupt)
            self.assertEqual(_count_rows(db, "audit_events"), 0)

    def test_non_canonical_jcs_and_midstream_host_change_refused(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            p = root / "noncanon.jsonl"
            envs = _write_chain(p, host="mac", events=self._sample_events()[:1])
            # Valid JSON and valid hash, but pretty-spaced non-canonical wire bytes.
            p.write_bytes(json.dumps(envs[0], sort_keys=True, indent=None).encode("utf-8") + b"\n")
            db = root / "idx.sqlite3"
            with audit_index.AuditIndex(db, scope="fleet") as idx:
                with self.assertRaises(audit_index.IndexVerificationError):
                    idx.ingest_jsonl_file(p)
            self.assertEqual(_count_rows(db, "audit_events"), 0)

            # Mid-stream host identity switch (even with valid self-hash and prev chain).
            e1 = envs[0]
            e2 = audit_log.build_envelope(
                host="phone",
                src="tendcf",
                boot_id="boot-1",
                seq=2,
                prev=e1["h"],
                event_type="heartbeat",
                data={
                    "running_release": "release-1.0.0",
                    "goal_sha256": H_GOAL_1,
                    "projection_sha256": H_PROJ_1,
                    "converged": True,
                },
                ts="2026-12-10T10:00:02Z",
                mono_ms=200,
            )
            p_mix = root / "mixed_host.jsonl"
            p_mix.write_bytes(audit_log.jcs_dumps(e1) + b"\n" + audit_log.jcs_dumps(e2) + b"\n")
            with audit_index.AuditIndex(db, scope="fleet") as idx:
                with self.assertRaises(audit_index.IndexVerificationError):
                    idx.ingest_jsonl_file(p_mix)
            self.assertEqual(_count_rows(db, "audit_events"), 0)

    def test_device_scope_refuses_foreign_host_and_scope_mismatch(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            p_phone = root / "phone.jsonl"
            _write_chain(p_phone, host="phone", events=self._sample_events()[:1])

            db = root / "mac.sqlite3"
            with audit_index.AuditIndex(db, scope="device", host="mac") as idx:
                with self.assertRaises((audit_index.IndexScopeError, audit_index.IndexVerificationError)):
                    idx.ingest_jsonl_file(p_phone)
            self.assertEqual(_count_rows(db, "audit_events"), 0)

            # Reopening a device-scoped DB as fleet or another host MUST fail closed.
            with self.assertRaises(audit_index.IndexScopeError):
                audit_index.AuditIndex(db, scope="fleet")
            with self.assertRaises(audit_index.IndexScopeError):
                audit_index.AuditIndex(db, scope="device", host="phone")

    def test_incremental_fork_and_truncation_refused_preserving_prior_state(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            orig = root / "orig.jsonl"
            events = self._sample_events()
            _write_chain(orig, host="mac", events=events)

            db = root / "idx.sqlite3"
            with audit_index.AuditIndex(db, scope="device", host="mac") as idx:
                idx.ingest_jsonl_file(orig)
                before = idx.export_canonical_snapshot()

                # Forked chain: valid self-consistent chain 1..3, but seq 2 differs!
                forked_events = list(events)
                forked_events[1] = (
                    "promise_outcome",
                    dict(events[1][1], outcome="error"),
                    events[1][2],
                    events[1][3],
                )
                forked = root / "forked.jsonl"
                _write_chain(forked, host="mac", events=forked_events)
                with self.assertRaises(audit_index.IndexConflictError):
                    idx.ingest_jsonl_file(forked)

                # Truncated stream: only seq 1..2 when 1..3 is already indexed!
                trunc = root / "truncated.jsonl"
                _write_chain(trunc, host="mac", events=events[:2])
                with self.assertRaises(audit_index.IndexConflictError):
                    idx.ingest_jsonl_file(trunc)

                self.assertEqual(idx.export_canonical_snapshot(), before)

    def test_sink_quarantine_tracking_and_fail_on_quarantine(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            sink_root = root / "sink"
            sink = audit_log.AuditSink(sink_root, expected_host="mac", expected_src="tendcf")
            good_env = audit_log.build_envelope(
                host="mac",
                src="tendcf",
                boot_id="boot-1",
                seq=1,
                prev=audit_log.GENESIS_PREV,
                event_type="heartbeat",
                data={
                    "running_release": "release-1.0.0",
                    "goal_sha256": H_GOAL_1,
                    "projection_sha256": H_PROJ_1,
                    "converged": True,
                },
                ts="2026-12-10T10:00:01Z",
                mono_ms=100,
            )
            # Ingest 1 valid line + 1 invalid line (which gets quarantined by sink).
            res = sink.ingest_batch(
                audit_log.jcs_dumps(good_env) + b"\n" + b'{"garbage":1}\n',
                receive_ts="2026-12-10T10:05:00Z",
            )
            self.assertEqual((res.accepted, res.quarantined), (1, 1))

            db_strict = root / "strict.sqlite3"
            with audit_index.AuditIndex(db_strict, scope="fleet") as idx:
                with self.assertRaises(audit_index.IndexVerificationError):
                    idx.ingest_sink_stream(sink.stream_dir, fail_on_quarantine=True)
            self.assertEqual(_count_rows(db_strict, "audit_events"), 0)

            db_default = root / "default.sqlite3"
            with audit_index.AuditIndex(db_default, scope="fleet") as idx:
                ing = idx.ingest_sink_stream(sink.stream_dir)
                self.assertEqual((ing.inserted, ing.quarantine_count), (1, 1))
                st = idx.query_fleet_status(host="mac")
                self.assertEqual(st[0]["quarantine_count"], 1)

    def test_symlink_jsonl_and_symlink_db_refused(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            real = root / "real.jsonl"
            _write_chain(real, host="mac", events=self._sample_events()[:1])
            link = root / "link.jsonl"
            os.symlink(real, link)

            db = root / "idx.sqlite3"
            with audit_index.AuditIndex(db, scope="fleet") as idx:
                with self.assertRaises(audit_index.IndexFileSecurityError):
                    idx.ingest_jsonl_file(link)

            real_db = root / "target.sqlite3"
            real_db.write_bytes(b"")
            link_db = root / "link.sqlite3"
            os.symlink(real_db, link_db)
            with self.assertRaises(audit_index.IndexFileSecurityError):
                audit_index.AuditIndex(link_db, scope="fleet")

    def test_sequence_gap_and_spool_cursor_mismatch_refused_with_zero_partial_rows(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            # Sequence gap: delete line 2 (seq=2), leaving seq=1 followed by seq=3.
            p_gap = root / "gap.jsonl"
            _write_chain(p_gap, host="mac", events=self._sample_events())
            lines = p_gap.read_bytes().splitlines(keepends=True)
            p_gap.write_bytes(lines[0] + lines[2])

            db = root / "idx.sqlite3"
            with audit_index.AuditIndex(db, scope="fleet") as idx:
                with self.assertRaises(audit_index.IndexVerificationError):
                    idx.ingest_jsonl_file(p_gap)
            self.assertEqual(_count_rows(db, "audit_events"), 0)

            # AuditSpool cursor.json expects local_seq=2 while audit.jsonl was truncated to 1 line.
            spool = audit_log.AuditSpool(root / "spool", host="mac", src="tendcf", boot_id="boot-1")
            for etype, data, ts, mono in self._sample_events()[:2]:
                spool.append(etype, data, ts=ts, mono_ms=mono)
            sp_lines = spool.log_path.read_bytes().splitlines(keepends=True)
            spool.log_path.write_bytes(sp_lines[0])
            with audit_index.AuditIndex(db, scope="fleet") as idx:
                with self.assertRaises(audit_index.IndexVerificationError):
                    idx.ingest_spool(spool.spool_dir)
            self.assertEqual(_count_rows(db, "audit_events"), 0)

    def test_fleet_sink_root_atomic_refusal_when_one_host_is_corrupt(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            sink_root = root / "sink"
            sink_a = audit_log.AuditSink(sink_root, expected_host="host-a", expected_src="tendcf")
            sink_b = audit_log.AuditSink(sink_root, expected_host="host-b", expected_src="tendcf")

            p_a = root / "a.jsonl"
            _write_chain(p_a, host="host-a", events=self._sample_events())
            p_b = root / "b.jsonl"
            _write_chain(p_b, host="host-b", events=self._sample_events())

            self.assertEqual(
                sink_a.ingest_batch(p_a.read_bytes(), receive_ts="2026-12-10T10:05:00Z").accepted,
                3,
            )
            self.assertEqual(
                sink_b.ingest_batch(p_b.read_bytes(), receive_ts="2026-12-10T10:05:00Z").accepted,
                3,
            )
            # Corrupt host-b's committed daily file (truncate its last line) so state.json disagrees.
            b_day = sink_b.stream_dir / "2026-12-10.jsonl"
            b_lines = b_day.read_bytes().splitlines(keepends=True)
            b_day.write_bytes(b_lines[0] + b_lines[1])

            db = root / "fleet.sqlite3"
            with audit_index.AuditIndex(db, scope="fleet") as idx:
                with self.assertRaises(audit_index.IndexVerificationError):
                    idx.ingest_sink_root(sink_root)
            # Zero partial rows from valid host-a OR corrupt host-b!
            self.assertEqual(_count_rows(db, "audit_events"), 0)
            self.assertEqual(_count_rows(db, "streams"), 0)

    def test_rebuild_refuses_while_open_connection_holds_shared_lock(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            p = root / "mac.jsonl"
            _write_chain(p, host="mac", events=self._sample_events()[:1])
            p2 = root / "mac2.jsonl"
            _write_chain(p2, host="mac", events=self._sample_events()[:2])
            db = root / "idx.sqlite3"

            with audit_index.AuditIndex(db, scope="device", host="mac") as open_idx:
                open_idx.ingest_jsonl_file(p)
                # Another concurrent AuditIndex connection can still open (LOCK_SH is shared).
                with audit_index.AuditIndex(db, scope="device", host="mac") as reader_idx:
                    self.assertEqual(reader_idx.query_fleet_status()[0]["last_seq"], 1)
                # Rebuilding while `open_idx` is still open MUST fail closed with IndexConflictError.
                with self.assertRaises(audit_index.IndexConflictError):
                    audit_index.rebuild(db, scope="device", host="mac", jsonl_files=[p2])
                # No leftover rebuild temp or lock files.
                self.assertEqual([f for f in root.iterdir() if ".rebuild." in f.name], [])
                # Subsequent ingestion on `open_idx` still writes to the real DB at `db`.
                res = open_idx.ingest_jsonl_file(p2)
                self.assertEqual(res.inserted, 1)

            # A fresh connection sees the committed row (inode was never swapped out from under open_idx).
            with audit_index.AuditIndex(db, scope="device", host="mac") as fresh:
                self.assertEqual(fresh.query_fleet_status()[0]["last_seq"], 2)

            # Once all connections are closed, rebuild succeeds cleanly.
            reb = audit_index.rebuild(db, scope="device", host="mac", jsonl_files=[p2])
            self.assertEqual(reb.total_events, 2)
            self.assertEqual([f for f in root.iterdir() if ".rebuild." in f.name], [])

    def test_report_row_timestamps_order_chronologically_across_fractional_and_offsets(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            log_p = root / "mac.jsonl"
            _write_chain(log_p, host="mac", events=self._sample_events()[:1])

            rr_path = root / "mixed_ts.jsonl"
            rr_path.write_text(
                "\n".join(
                    [
                        # Older whole-second Z timestamp (lexically 'Z' > '.' would wrongly beat .500Z!)
                        json.dumps(
                            {
                                "row_type": "device_convergence",
                                "device": "mac",
                                "recorded_at": "2026-12-18T00:00:00Z",
                                "release": "release-1.0.0",
                                "converged_release": "release-1.0.0",
                                "converged_at": "2026-12-18T00:00:00Z",
                                "complete": False,
                                "schema_ceiling": 10,
                            }
                        ),
                        # Newer fractional-second Z timestamp (+500ms)
                        json.dumps(
                            {
                                "row_type": "device_convergence",
                                "device": "mac",
                                "recorded_at": "2026-12-18T00:00:00.500Z",
                                "release": "release-1.0.0",
                                "converged_release": "release-1.0.0",
                                "converged_at": "2026-12-18T00:00:00.500Z",
                                "complete": True,
                                "schema_ceiling": 11,
                            }
                        ),
                        # Domain coverage: older Z vs newer offset timestamp (-05:00 -> 04:00:00Z)
                        json.dumps(
                            {
                                "row_type": "domain_coverage",
                                "device": "mac",
                                "recorded_at": "2026-12-18T03:00:00Z",
                                "release": "release-1.0.0",
                                "domain": "macos-launchd-services",
                                "managed": 2,
                                "not_yet_migrated": 10,
                                "deliberately_unmanaged": 1,
                                "extra_scan": "incomplete",
                            }
                        ),
                        json.dumps(
                            {
                                "row_type": "domain_coverage",
                                "device": "mac",
                                "recorded_at": "2026-12-17T23:00:00-05:00",
                                "release": "release-1.0.0",
                                "domain": "macos-launchd-services",
                                "managed": 5,
                                "not_yet_migrated": 7,
                                "deliberately_unmanaged": 1,
                                "extra_scan": "complete",
                                "extra_entries": 0,
                                "two_writers": 0,
                                "unmet_absence": 0,
                            }
                        ),
                    ]
                )
                + "\n",
                encoding="utf-8",
            )

            db = root / "idx.sqlite3"
            with audit_index.AuditIndex(db, scope="device", host="mac") as idx:
                idx.ingest_jsonl_file(log_p)
                idx.ingest_report_rows_file(rr_path)

                joins = idx.query_release_joins(host="mac")
                self.assertEqual(len(joins), 1)
                conv = joins[0]["device_convergence"]
                self.assertEqual(conv["recorded_at"], "2026-12-18T00:00:00.500Z")
                self.assertTrue(conv["complete"])
                self.assertEqual(conv["schema_ceiling"], 11)

                cov = joins[0]["domain_coverage"]
                self.assertEqual(len(cov), 1)
                self.assertEqual(cov[0]["recorded_at"], "2026-12-17T23:00:00-05:00")
                self.assertEqual(cov[0]["managed"], 5)
                self.assertEqual(cov[0]["extra_scan"], "complete")

                st = idx.query_fleet_status(host="mac")
                self.assertEqual(st[0]["latest_device_convergence"]["recorded_at"], "2026-12-18T00:00:00.500Z")
                self.assertTrue(st[0]["latest_device_convergence"]["complete"])


class TestIsolatedCLI(unittest.TestCase):
    def test_cli_ingest_query_status_rebuild_under_python_I_S(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            approval, dec_sha = _make_per_change_approval(
                proposed_sha256=H_GOAL_1, verdict="accept", ceremony_class="privileged"
            )
            approval_path = root / "approval.json"
            approval_path.write_bytes(audit_log.jcs_dumps(approval) + b"\n")

            jsonl_path = root / "mac.jsonl"
            _write_chain(
                jsonl_path,
                host="mac",
                events=[
                    (
                        "release_decision",
                        {
                            "release": "release-1.0.0",
                            "release_sha256": H_REL_1,
                            "goal_sha256": H_GOAL_1,
                            "projection_sha256": H_PROJ_1,
                            "verdict": "pass",
                        },
                        "2026-12-10T10:00:01Z",
                        100,
                    ),
                    (
                        "consent_decision",
                        {
                            "verdict": "accept",
                            "key_id": OWNER_KEY,
                            "decided_at": "2026-12-10T10:00:01Z",
                            "decision_sha256": dec_sha,
                            "ceremony_class": "privileged",
                        },
                        "2026-12-10T10:00:02Z",
                        200,
                    ),
                    (
                        "promise_outcome",
                        {
                            "release": "release-1.0.0",
                            "domain": "macos-launchd-services",
                            "bundle": "edge-http",
                            "entry": "com.example.caddy",
                            "mode": "enforce",
                            "outcome": "repaired",
                        },
                        "2026-12-10T10:00:03Z",
                        300,
                    ),
                ],
            )

            db_path = root / "cli.sqlite3"
            cmd_base = [sys.executable, "-I", "-S", str(AUDIT_INDEX_TOOL)]

            p_ing = subprocess.run(
                [
                    *cmd_base,
                    "ingest",
                    "--db",
                    str(db_path),
                    "--scope",
                    "device",
                    "--host",
                    "mac",
                    "--jsonl",
                    str(jsonl_path),
                    "--approval-records",
                    str(approval_path),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(p_ing.returncode, 0, msg=p_ing.stderr)
            ing_out = json.loads(p_ing.stdout)
            self.assertTrue(ing_out["ok"])
            self.assertEqual(ing_out["streams"][0]["inserted"], 3)

            p_jq = subprocess.run(
                [
                    *cmd_base,
                    "query-joins",
                    "--db",
                    str(db_path),
                    "--scope",
                    "device",
                    "--pinned-host",
                    "mac",
                    "--mode",
                    "release",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(p_jq.returncode, 0, msg=p_jq.stderr)
            joins = json.loads(p_jq.stdout)
            self.assertEqual(len(joins), 1)
            self.assertEqual(joins[0]["consent_status"], "accepted")
            self.assertEqual(joins[0]["promise_summary"]["total"], 1)

            p_st = subprocess.run(
                [
                    *cmd_base,
                    "status",
                    "--db",
                    str(db_path),
                    "--scope",
                    "device",
                    "--pinned-host",
                    "mac",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(p_st.returncode, 0, msg=p_st.stderr)
            status = json.loads(p_st.stdout)
            self.assertEqual(status[0]["last_seq"], 3)

            # Delete and rebuild via CLI.
            db_path.unlink()
            p_reb = subprocess.run(
                [
                    *cmd_base,
                    "rebuild",
                    "--db",
                    str(db_path),
                    "--scope",
                    "device",
                    "--host",
                    "mac",
                    "--jsonl",
                    str(jsonl_path),
                    "--approval-records",
                    str(approval_path),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(p_reb.returncode, 0, msg=p_reb.stderr)
            reb_out = json.loads(p_reb.stdout)
            self.assertTrue(reb_out["ok"])
            self.assertEqual(reb_out["total_events"], 3)
            self.assertEqual(reb_out["witnesses_loaded"], 1)

            p_jq2 = subprocess.run(
                [
                    *cmd_base,
                    "query-joins",
                    "--db",
                    str(db_path),
                    "--scope",
                    "device",
                    "--pinned-host",
                    "mac",
                    "--mode",
                    "release",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(p_jq2.returncode, 0, msg=p_jq2.stderr)
            self.assertEqual(json.loads(p_jq2.stdout), joins)

            # Tampered JSONL exits non-zero.
            bad_jsonl = root / "bad.jsonl"
            bad_jsonl.write_bytes(b'{"v":1,"bad":true}\n')
            p_bad = subprocess.run(
                [*cmd_base, "ingest", "--db", str(root / "bad.sqlite3"), "--jsonl", str(bad_jsonl)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(p_bad.returncode, 0)
            self.assertIn("audit-index: error:", p_bad.stderr)


if __name__ == "__main__":
    unittest.main()
