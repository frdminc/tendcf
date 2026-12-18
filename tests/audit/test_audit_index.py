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
import stat
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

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
H_BRIEF_1 = "sha256:" + "e" * 64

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
    briefing_sha256: str | None = None,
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
    if briefing_sha256 is not None:
        rec["briefing_sha256"] = briefing_sha256
    elif verdict == "accept" and ceremony_class in ("privileged", "baseline"):
        rec["briefing_sha256"] = H_BRIEF_1
    if refused is not None:
        rec["refused"] = refused
    elif verdict == "reject":
        rec["refused"] = ["services/edge"]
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

                # Ingest schema-validated approval-record digest witnesses and report rows.
                w1 = idx.ingest_approval_record(approval1, host="mac", expected_target_key_id=HOST_KEY_MAC)
                w2 = idx.ingest_approval_record(standing2, host="mac", expected_target_key_id=HOST_KEY_MAC)
                self.assertEqual((w1.inserted, w2.inserted), (1, 1))
                self.assertTrue(w1.target_key_bound)
                self.assertFalse(w1.signature_verified)
                rr = idx.ingest_report_rows_file(report_rows_path)
                self.assertEqual((rr.inserted, rr.domain_coverage_count, rr.device_convergence_count), (2, 1, 1))

                joins = idx.query_release_joins(host="mac")
                self.assertEqual(len(joins), 2)

                j1 = joins[0]
                self.assertEqual(j1["release"], "release-1.0.0")
                self.assertEqual(j1["goal_sha256"], H_GOAL_1)
                self.assertFalse(j1["release_digest_conflict"])
                self.assertEqual(j1["consent_status"], "accepted")
                self.assertEqual(j1["consent_verification"], "digest_correlated_target_bound")
                self.assertEqual(len(j1["consent_decisions"]), 1)
                self.assertEqual(j1["consent_decisions"][0]["decision_sha256"], dec_sha1)
                self.assertEqual(j1["consent_decisions"][0]["link_mode"], "digest_witness")
                self.assertTrue(j1["consent_decisions"][0]["digest_correlated"])
                self.assertTrue(j1["consent_decisions"][0]["schema_validated"])
                self.assertTrue(j1["consent_decisions"][0]["target_key_bound"])
                self.assertFalse(j1["consent_decisions"][0]["signature_verified"])
                self.assertEqual(j1["consent_decisions"][0]["briefing_sha256"], H_BRIEF_1)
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


class TestR2ReviewRegressions(unittest.TestCase):
    """Regression suite covering all 10 Codex Astra R1 findings on PR #223."""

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
        ]

    # Finding #1 (P1): Rebuild refusing overlaps with authoritative archives and unrelated files.
    def test_rebuild_refuses_destination_overlap_and_unrelated_files_preserving_bytes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            jsonl = root / "mac.jsonl"
            _write_chain(jsonl, host="mac", events=self._sample_events())
            orig_jsonl_bytes = jsonl.read_bytes()

            # 1a. Direct overlap: db_path == jsonl input.
            with self.assertRaises(audit_index.IndexFileSecurityError):
                audit_index.rebuild(jsonl, scope="fleet", jsonl_files=[jsonl])
            self.assertEqual(jsonl.read_bytes(), orig_jsonl_bytes)
            self.assertFalse((root / f".{jsonl.name}.lock").exists())

            # 1b. Sidecar overlap: input file equals `<db>-wal`.
            wal_input = root / "idx.sqlite3-wal"
            _write_chain(wal_input, host="mac", events=self._sample_events())
            orig_wal_bytes = wal_input.read_bytes()
            with self.assertRaises(audit_index.IndexFileSecurityError):
                audit_index.rebuild(root / "idx.sqlite3", scope="fleet", jsonl_files=[wal_input])
            self.assertEqual(wal_input.read_bytes(), orig_wal_bytes)
            self.assertFalse((root / "idx.sqlite3").exists())

            # 1c. Indirect spool directory overlap (audit.jsonl and any file inside spool dir).
            spool = audit_log.AuditSpool(root / "spool-mac", host="mac", src="tendcf", boot_id="boot-1")
            spool.append(
                "heartbeat",
                {
                    "running_release": "release-1.0.0",
                    "goal_sha256": H_GOAL_1,
                    "projection_sha256": H_PROJ_1,
                    "converged": True,
                },
                ts="2026-12-10T10:00:01Z",
                mono_ms=100,
            )
            orig_spool_log = spool.log_path.read_bytes()
            orig_spool_cursor = spool.cursor_path.read_bytes()
            with self.assertRaises(audit_index.IndexFileSecurityError):
                audit_index.rebuild(spool.log_path, scope="device", host="mac", spool_dirs=[spool.spool_dir])
            with self.assertRaises(audit_index.IndexFileSecurityError):
                audit_index.rebuild(spool.spool_dir / "index.sqlite3", scope="device", host="mac", spool_dirs=[spool.spool_dir])
            self.assertEqual(spool.log_path.read_bytes(), orig_spool_log)
            self.assertEqual(spool.cursor_path.read_bytes(), orig_spool_cursor)
            self.assertFalse((spool.spool_dir / "index.sqlite3").exists())

            # 1d. Indirect sink_root / sink_stream_dir overlap (discovered day file & sibling inside sink).
            sink_root = root / "sink"
            sink = audit_log.AuditSink(sink_root, expected_host="mac", expected_src="tendcf")
            sink.ingest_batch(orig_jsonl_bytes, receive_ts="2026-12-10T10:05:00Z")
            day_file = sink.stream_dir / "2026-12-10.jsonl"
            orig_day_bytes = day_file.read_bytes()
            with self.assertRaises(audit_index.IndexFileSecurityError):
                audit_index.rebuild(day_file, scope="fleet", sink_roots=[sink_root])
            with self.assertRaises(audit_index.IndexFileSecurityError):
                audit_index.rebuild(sink.stream_dir / "fleet.sqlite3", scope="fleet", sink_stream_dirs=[sink.stream_dir])
            self.assertEqual(day_file.read_bytes(), orig_day_bytes)
            self.assertFalse((sink.stream_dir / "fleet.sqlite3").exists())

            # 1e. Unrelated non-SQLite regular file at destination must be preserved byte-for-byte.
            unrelated_txt = root / "notes.txt"
            unrelated_txt.write_bytes(b"precious unrelated data\n")
            os.chmod(unrelated_txt, 0o600)
            with self.assertRaises(audit_index.IndexFileSecurityError):
                audit_index.rebuild(unrelated_txt, scope="fleet", jsonl_files=[jsonl])
            self.assertEqual(unrelated_txt.read_bytes(), b"precious unrelated data\n")
            self.assertFalse((root / ".notes.txt.lock").exists())

            # 1f. Unrelated SQLite database lacking `index_meta` must be preserved byte-for-byte.
            other_db = root / "other_app.sqlite3"
            oc = sqlite3.connect(str(other_db))
            oc.execute("CREATE TABLE notes (body TEXT)")
            oc.execute("INSERT INTO notes VALUES ('keep me')")
            oc.commit()
            oc.close()
            os.chmod(other_db, 0o600)
            orig_other_db = other_db.read_bytes()
            with self.assertRaises(audit_index.IndexFileSecurityError):
                audit_index.rebuild(other_db, scope="fleet", jsonl_files=[jsonl])
            self.assertEqual(other_db.read_bytes(), orig_other_db)

            # 1g. Rebuild with zero input sources is refused.
            with self.assertRaises(audit_index.IndexVerificationError):
                audit_index.rebuild(root / "empty.sqlite3", scope="fleet")
            self.assertFalse((root / "empty.sqlite3").exists())

    # Finding #2 (P1): Strict v11 approval-record schema enforcement & honest digest vs signature/target binding.
    def test_approval_witness_strict_v11_contract_and_negative_cases_both_orders(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)

            valid_priv, _ = _make_per_change_approval(
                proposed_sha256=H_GOAL_1,
                verdict="accept",
                ceremony_class="privileged",
                briefing_sha256=H_BRIEF_1,
            )
            valid_stand, _ = _make_standing_application(
                baseline_sha256=H_GOAL_1,
                proposed_sha256=H_GOAL_2,
                ceremony_class="ordinary",
                grant_id="auto-1",
            )

            invalid_cases: list[tuple[str, dict[str, Any], str, str, str | None]] = [
                # Privileged accept missing mandatory O-2 briefing_sha256
                (
                    "priv_missing_briefing",
                    {k: v for k, v in valid_priv.items() if k != "briefing_sha256"},
                    "accept",
                    "privileged",
                    None,
                ),
                # Baseline accept missing mandatory O-2 briefing_sha256
                (
                    "baseline_missing_briefing",
                    {k: v for k, v in dict(valid_priv, ceremony_class="baseline").items() if k != "briefing_sha256"},
                    "accept",
                    "baseline",
                    None,
                ),
                # Missing schema_version
                (
                    "missing_schema_version",
                    {k: v for k, v in valid_priv.items() if k != "schema_version"},
                    "accept",
                    "privileged",
                    None,
                ),
                # Wrong schema_version
                (
                    "wrong_schema_version",
                    dict(valid_priv, schema_version=9),
                    "accept",
                    "privileged",
                    None,
                ),
                # Missing signature
                (
                    "missing_signature",
                    {k: v for k, v in valid_priv.items() if k != "signature"},
                    "accept",
                    "privileged",
                    None,
                ),
                # Wrong sig_alg
                (
                    "wrong_sig_alg",
                    dict(valid_priv, sig_alg="rsa"),
                    "accept",
                    "privileged",
                    None,
                ),
                # Disallowed extra property (additionalProperties: false)
                (
                    "extra_field",
                    dict(valid_priv, extra_note="not-allowed"),
                    "accept",
                    "privileged",
                    None,
                ),
                # Reject without mandatory `refused` array
                (
                    "reject_without_refused",
                    {k: v for k, v in dict(valid_priv, verdict="reject", ceremony_class="ordinary").items() if k != "briefing_sha256"},
                    "reject",
                    "ordinary",
                    None,
                ),
                # Accept with forbidden `refused` array
                (
                    "accept_with_refused",
                    dict(valid_priv, refused=["services/edge"]),
                    "accept",
                    "privileged",
                    None,
                ),
                # Device's own host key as signer
                (
                    "self_signed_by_host",
                    dict(valid_priv, signer=HOST_KEY_MAC),
                    "accept",
                    "privileged",
                    None,
                ),
                # Standing application missing baseline_sha256
                (
                    "standing_missing_baseline",
                    {k: v for k, v in valid_stand.items() if k != "baseline_sha256"},
                    "accept",
                    "ordinary",
                    "auto-1",
                ),
                # Standing application missing generation
                (
                    "standing_missing_generation",
                    {k: v for k, v in valid_stand.items() if k != "generation"},
                    "accept",
                    "ordinary",
                    "auto-1",
                ),
                # Standing application missing enrollment_nonce
                (
                    "standing_missing_enrollment_nonce",
                    {k: v for k, v in valid_stand.items() if k != "enrollment_nonce"},
                    "accept",
                    "ordinary",
                    "auto-1",
                ),
                # Standing application missing application_seq
                (
                    "standing_missing_application_seq",
                    {k: v for k, v in valid_stand.items() if k != "application_seq"},
                    "accept",
                    "ordinary",
                    "auto-1",
                ),
            ]

            for label, bad_rec, cd_verdict, cd_class, cd_grant in invalid_cases:
                with self.subTest(case=label):
                    # Compute the REAL JCS SHA-256 of the invalid record so the envelope digest matches!
                    bad_digest = "sha256:" + hashlib.sha256(audit_log.jcs_dumps(bad_rec)).hexdigest()
                    signer_id = bad_rec.get("signer", OWNER_KEY)
                    cd_data: dict[str, Any] = {
                        "verdict": cd_verdict,
                        "key_id": signer_id,
                        "decided_at": "2026-12-10T10:00:01Z",
                        "decision_sha256": bad_digest,
                        "ceremony_class": cd_class,
                    }
                    if cd_grant is not None:
                        cd_data["grant_id"] = cd_grant
                    goal_hash = bad_rec["proposed_sha256"]
                    jsonl = root / f"{label}.jsonl"
                    _write_chain(
                        jsonl,
                        host="mac",
                        events=[
                            (
                                "release_decision",
                                {
                                    "release": "release-1.0.0",
                                    "release_sha256": H_REL_1,
                                    "goal_sha256": goal_hash,
                                    "projection_sha256": H_PROJ_1,
                                    "verdict": "pass",
                                },
                                "2026-12-10T10:00:01Z",
                                100,
                            ),
                            ("consent_decision", cd_data, "2026-12-10T10:00:02Z", 200),
                        ],
                    )

                    # Arrival order 1: witness BEFORE JSONL.
                    db_a = root / f"{label}_a.sqlite3"
                    with audit_index.AuditIndex(db_a, scope="device", host="mac") as ia:
                        with self.assertRaises(audit_index.IndexVerificationError):
                            ia.ingest_approval_record(bad_rec, host="mac")
                        ia.ingest_jsonl_file(jsonl)
                        self.assertEqual(ia.query_release_joins()[0]["consent_status"], "unwitnessed")
                        self.assertEqual(ia.query_release_joins()[0]["consent_verification"], "unwitnessed")

                    # Arrival order 2: JSONL BEFORE witness.
                    db_b = root / f"{label}_b.sqlite3"
                    with audit_index.AuditIndex(db_b, scope="device", host="mac") as ib:
                        ib.ingest_jsonl_file(jsonl)
                        with self.assertRaises(audit_index.IndexVerificationError):
                            ib.ingest_approval_record(bad_rec, host="mac")
                        self.assertEqual(ib.query_release_joins()[0]["consent_status"], "unwitnessed")
                        self.assertEqual(ib.query_release_joins()[0]["consent_verification"], "unwitnessed")

            # Target key binding distinction: unbound vs bound (Python API, rebuild, and CLI --host-key-id).
            valid_priv_sha = "sha256:" + hashlib.sha256(audit_log.jcs_dumps(valid_priv)).hexdigest()
            good_jsonl = root / "good.jsonl"
            _write_chain(
                good_jsonl,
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
                            "decision_sha256": valid_priv_sha,
                            "ceremony_class": "privileged",
                        },
                        "2026-12-10T10:00:02Z",
                        200,
                    ),
                ],
            )
            wit_file = root / "valid_priv.json"
            wit_file.write_bytes(audit_log.jcs_dumps(valid_priv) + b"\n")

            db_unbound = root / "unbound.sqlite3"
            with audit_index.AuditIndex(db_unbound, scope="device", host="mac") as idx:
                idx.ingest_jsonl_file(good_jsonl)
                w_un = idx.ingest_approval_record(valid_priv, host="mac")
                self.assertFalse(w_un.target_key_bound)
                self.assertFalse(w_un.signature_verified)
                j_un = idx.query_release_joins()[0]
                self.assertEqual(j_un["consent_verification"], "digest_correlated_target_unbound")
                self.assertFalse(j_un["consent_decisions"][0]["target_key_bound"])
                self.assertFalse(j_un["consent_decisions"][0]["signature_verified"])
                self.assertEqual(j_un["consent_decisions"][0]["link_mode"], "digest_witness")

                # Wrong target key fails closed.
                with self.assertRaises(audit_index.IndexVerificationError):
                    idx.ingest_approval_record(valid_priv, host="mac", expected_target_key_id=HOST_KEY_PHONE)

                # Matching target key upgrades target_key_bound idempotently.
                w_b = idx.ingest_approval_record(valid_priv, host="mac", expected_target_key_id=HOST_KEY_MAC)
                self.assertEqual((w_b.inserted, w_b.duplicates), (0, 1))
                self.assertTrue(w_b.target_key_bound)
                self.assertEqual(idx.query_release_joins()[0]["consent_verification"], "digest_correlated_target_bound")

            # CLI rebuild with --host-key-id binds target key (and rejects wrong key).
            cmd_base = [sys.executable, "-I", "-S", str(AUDIT_INDEX_TOOL)]
            db_cli_bound = root / "cli_bound.sqlite3"
            p_ok = subprocess.run(
                [
                    *cmd_base,
                    "rebuild",
                    "--db",
                    str(db_cli_bound),
                    "--scope",
                    "device",
                    "--host",
                    "mac",
                    "--jsonl",
                    str(good_jsonl),
                    "--approval-records",
                    str(wit_file),
                    "--host-key-id",
                    f"mac={HOST_KEY_MAC}",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(p_ok.returncode, 0, msg=p_ok.stderr)
            with audit_index.AuditIndex(db_cli_bound, scope="device", host="mac", create=False, read_only=True) as idx:
                self.assertEqual(idx.query_release_joins()[0]["consent_verification"], "digest_correlated_target_bound")

            p_wrong_key = subprocess.run(
                [
                    *cmd_base,
                    "rebuild",
                    "--db",
                    str(root / "cli_wrong.sqlite3"),
                    "--scope",
                    "device",
                    "--host",
                    "mac",
                    "--jsonl",
                    str(good_jsonl),
                    "--approval-records",
                    str(wit_file),
                    "--host-key-id",
                    f"mac={HOST_KEY_PHONE}",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(p_wrong_key.returncode, 0)
            self.assertIn("audit-index: error:", p_wrong_key.stderr)

    # Finding #3 (P1): Rebuild serializes with writers from before source capture (no lost update).
    def test_rebuild_serializes_with_concurrent_writer_and_concurrent_rebuild(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            prefix_log = root / "prefix.jsonl"
            ext_log = root / "extended.jsonl"
            _write_chain(prefix_log, host="mac", events=self._sample_events()[:1])
            _write_chain(ext_log, host="mac", events=self._sample_events())
            db = root / "idx.sqlite3"
            audit_index.rebuild(db, scope="device", host="mac", jsonl_files=[prefix_log])

            entered_build = threading.Event()
            release_rebuild = threading.Event()
            writer_started = threading.Event()
            writer_finished = threading.Event()
            writer_error: list[BaseException] = []

            def _writer_thread() -> None:
                writer_started.set()
                try:
                    with audit_index.AuditIndex(db, scope="device", host="mac") as widx:
                        widx.ingest_jsonl_file(ext_log)
                except BaseException as exc:  # noqa: BLE001  Capture worker failures for the parent test.
                    writer_error.append(exc)
                finally:
                    writer_finished.set()

            def _hook(stage: str) -> None:
                if stage == "after_build":
                    entered_build.set()
                    self.assertTrue(release_rebuild.wait(timeout=5.0))

            t_reb_err: list[BaseException] = []

            def _reb_thread() -> None:
                try:
                    audit_index.rebuild(
                        db,
                        scope="device",
                        host="mac",
                        jsonl_files=[prefix_log],
                        _publication_hook=_hook,
                    )
                except BaseException as exc:  # noqa: BLE001  Capture worker failures for the parent test.
                    t_reb_err.append(exc)

            t_reb = threading.Thread(target=_reb_thread)
            t_reb.start()
            self.assertTrue(entered_build.wait(timeout=5.0))

            # Concurrent second rebuild must fail immediately with IndexConflictError.
            with self.assertRaises(audit_index.IndexConflictError):
                audit_index.rebuild(db, scope="device", host="mac", jsonl_files=[ext_log])

            # Concurrent normal writer must block on LOCK_SH (cannot sneak commit-and-close mid-rebuild).
            t_writer = threading.Thread(target=_writer_thread)
            t_writer.start()
            self.assertTrue(writer_started.wait(timeout=5.0))
            self.assertFalse(writer_finished.wait(timeout=0.15))

            # Allow rebuild to publish and release LOCK_EX; writer then proceeds on the newly published DB!
            release_rebuild.set()
            t_reb.join(timeout=5.0)
            t_writer.join(timeout=5.0)
            self.assertEqual(t_reb_err, [])
            self.assertEqual(writer_error, [])
            self.assertTrue(writer_finished.is_set())

            with audit_index.AuditIndex(db, scope="device", host="mac", create=False, read_only=True) as chk:
                # Completed writer update was serialized AFTER rebuild publication and NOT discarded!
                self.assertEqual(chk.query_fleet_status()[0]["last_seq"], 2)

    # Finding #4 (P2): Atomic retirement of previous journal generation & interruption recovery.
    def test_rebuild_retires_previous_journals_and_survives_interruption_at_each_step(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            p1 = root / "v1.jsonl"
            p2 = root / "v2.jsonl"
            _write_chain(p1, host="mac", events=self._sample_events()[:1])
            _write_chain(p2, host="mac", events=self._sample_events())

            def _make_wal_db_with_stale_sidecars(db_path: Path) -> None:
                with audit_index.AuditIndex(db_path, scope="device", host="mac", journal_mode="WAL") as idx:
                    idx.ingest_jsonl_file(p1)
                # Leave a simulated stale private `-journal` and `-wal` sidecar beside the DB.
                for suffix in ("-wal", "-shm", "-journal"):
                    sc = Path(f"{db_path}{suffix}")
                    if not sc.exists():
                        sc.write_bytes(b"stale-sidecar-bytes")
                        os.chmod(sc, 0o600)

            # 4a. Interruption after temp build, before retiring old journals -> old DB untouched & readable.
            db_a = root / "int_a.sqlite3"
            _make_wal_db_with_stale_sidecars(db_a)
            with self.assertRaises(RuntimeError):
                audit_index.rebuild(
                    db_a,
                    scope="device",
                    host="mac",
                    jsonl_files=[p2],
                    _publication_hook=lambda st: (_ for _ in ()).throw(RuntimeError("crash")) if st == "after_build" else None,
                )
            with audit_index.AuditIndex(db_a, scope="device", host="mac", create=False) as idx:
                self.assertEqual(idx.query_fleet_status()[0]["last_seq"], 1)

            # 4b. Interruption after retiring old journals, before os.replace -> old DB clean & zero sidecars.
            db_b = root / "int_b.sqlite3"
            _make_wal_db_with_stale_sidecars(db_b)
            with self.assertRaises(RuntimeError):
                audit_index.rebuild(
                    db_b,
                    scope="device",
                    host="mac",
                    jsonl_files=[p2],
                    _publication_hook=lambda st: (_ for _ in ()).throw(RuntimeError("crash")) if st == "after_retire_journals" else None,
                )
            for suffix in ("-wal", "-shm", "-journal"):
                self.assertFalse(Path(f"{db_b}{suffix}").exists())
            with audit_index.AuditIndex(db_b, scope="device", host="mac", create=False, read_only=True) as idx:
                self.assertEqual(idx.query_fleet_status()[0]["last_seq"], 1)

            # 4c. Interruption after os.replace, before dir fsync -> new DB clean & zero stale sidecars!
            db_c = root / "int_c.sqlite3"
            _make_wal_db_with_stale_sidecars(db_c)
            with self.assertRaises(RuntimeError):
                audit_index.rebuild(
                    db_c,
                    scope="device",
                    host="mac",
                    jsonl_files=[p2],
                    _publication_hook=lambda st: (_ for _ in ()).throw(RuntimeError("crash")) if st == "after_replace" else None,
                )
            for suffix in ("-wal", "-shm", "-journal"):
                self.assertFalse(Path(f"{db_c}{suffix}").exists())
            with audit_index.AuditIndex(db_c, scope="device", host="mac", create=False, read_only=True) as idx:
                self.assertEqual(idx.query_fleet_status()[0]["last_seq"], 2)

            # 4d. Normal rebuild without pre-deleting WAL/SHM/journal retires them cleanly.
            db_d = root / "clean_d.sqlite3"
            _make_wal_db_with_stale_sidecars(db_d)
            audit_index.rebuild(db_d, scope="device", host="mac", jsonl_files=[p2])
            for suffix in ("-wal", "-shm", "-journal"):
                self.assertFalse(Path(f"{db_d}{suffix}").exists())
            with audit_index.AuditIndex(db_d, scope="device", host="mac", create=False, read_only=True) as idx:
                self.assertEqual(idx.query_fleet_status()[0]["last_seq"], 2)

    # Finding #5 (P2): Private storage (0700 parent, 0600 files, st_nlink==1, no swallowed chmod, swap check).
    def test_private_storage_permissions_hardlinks_and_path_swap_detection(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            p = root / "mac.jsonl"
            _write_chain(p, host="mac", events=self._sample_events()[:1])

            # 5a. Permissive parent dir (0755) refused.
            pub_dir = root / "public_dir"
            pub_dir.mkdir(mode=0o755)
            os.chmod(pub_dir, 0o755)
            with self.assertRaises(audit_index.IndexFileSecurityError):
                audit_index.AuditIndex(pub_dir / "idx.sqlite3", scope="fleet")

            # 5b. Newly created DB, lock, and WAL/SHM sidecars are strictly 0600.
            priv_dir = root / "priv_dir"
            priv_dir.mkdir(mode=0o700)
            os.chmod(priv_dir, 0o700)
            db = priv_dir / "idx.sqlite3"
            with audit_index.AuditIndex(db, scope="device", host="mac", journal_mode="WAL") as idx:
                idx.ingest_jsonl_file(p)
                self.assertEqual(stat.S_IMODE(os.lstat(db).st_mode), 0o600)
                self.assertEqual(stat.S_IMODE(os.lstat(priv_dir / ".idx.sqlite3.lock").st_mode), 0o600)
                for suffix in ("-wal", "-shm"):
                    sc = Path(f"{db}{suffix}")
                    if sc.exists():
                        self.assertEqual(stat.S_IMODE(os.lstat(sc).st_mode), 0o600)

            # 5c. Permissive existing DB (0644) refused.
            os.chmod(db, 0o644)
            with self.assertRaises(audit_index.IndexFileSecurityError):
                audit_index.AuditIndex(db, scope="device", host="mac", create=False)
            os.chmod(db, 0o600)

            # 5d. Permissive existing lock file (0644) refused.
            lock_f = priv_dir / ".idx.sqlite3.lock"
            os.chmod(lock_f, 0o644)
            with self.assertRaises(audit_index.IndexFileSecurityError):
                audit_index.AuditIndex(db, scope="device", host="mac", create=False)
            os.chmod(lock_f, 0o600)

            # 5e. Permissive existing sidecar (0644) refused.
            wal_sc = Path(f"{db}-wal")
            wal_sc.write_bytes(b"")
            os.chmod(wal_sc, 0o644)
            with self.assertRaises(audit_index.IndexFileSecurityError):
                audit_index.AuditIndex(db, scope="device", host="mac", create=False)
            wal_sc.unlink()

            # 5f. Hardlinked DB (st_nlink > 1) refused.
            hardlink = priv_dir / "hardlink.sqlite3"
            os.link(db, hardlink)
            try:
                with self.assertRaises(audit_index.IndexFileSecurityError):
                    audit_index.AuditIndex(db, scope="device", host="mac", create=False)
            finally:
                hardlink.unlink()

            # 5g. fchmod error is NOT swallowed when creating a new DB.
            with mock.patch.object(os, "fchmod", side_effect=PermissionError("denied")):
                with self.assertRaises(audit_index.IndexFileSecurityError):
                    audit_index.AuditIndex(priv_dir / "chmod_fail.sqlite3", scope="fleet")
            self.assertFalse((priv_dir / "chmod_fail.sqlite3").exists())

            # 5h. Path swap between pre-open stat and sqlite3.connect is caught.
            alt_db = priv_dir / "alt.sqlite3"
            with audit_index.AuditIndex(alt_db, scope="device", host="mac") as idx:
                idx.ingest_jsonl_file(p)
            real_connect = sqlite3.connect

            def _swapping_connect(database: str, *args: Any, **kwargs: Any) -> sqlite3.Connection:
                if db.name in str(database):
                    os.replace(alt_db, db)
                return real_connect(database, *args, **kwargs)

            with mock.patch.object(sqlite3, "connect", side_effect=_swapping_connect):
                with self.assertRaises(audit_index.IndexFileSecurityError):
                    audit_index.AuditIndex(db, scope="device", host="mac", create=False, read_only=True)

    # Finding #6 (P2): Queries & status execute against one consistent SQLite read snapshot.
    def test_queries_and_status_use_consistent_single_snapshot(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ev1 = self._sample_events()
            ev2 = [
                *ev1,
                (
                    "release_decision",
                    {
                        "release": "release-1.0.0",
                        "release_sha256": H_REL_2,
                        "goal_sha256": H_GOAL_2,
                        "projection_sha256": H_PROJ_2,
                        "verdict": "pass",
                    },
                    "2026-12-10T10:01:01Z",
                    300,
                ),
                (
                    "promise_outcome",
                    {
                        "release": "release-1.0.0",
                        "domain": "linux-systemd-services",
                        "bundle": "edge",
                        "entry": "nginx.service",
                        "mode": "enforce",
                        "outcome": "repaired",
                    },
                    "2026-12-10T10:01:02Z",
                    400,
                ),
            ]
            p1 = root / "p1.jsonl"
            p2 = root / "p2.jsonl"
            _write_chain(p1, host="mac", events=ev1)
            _write_chain(p2, host="mac", events=ev2)

            db = root / "wal.sqlite3"
            with audit_index.AuditIndex(db, scope="device", host="mac", journal_mode="WAL") as writer:
                writer.ingest_jsonl_file(p1)
                with audit_index.AuditIndex(db, scope="device", host="mac", create=False, read_only=True) as reader:
                    # Interleave writer commit right after reader executes its first SELECT inside query_release_joins!
                    committed = False
                    orig_conflicts = reader._conflicting_release_stamps

                    def _interleaved_conflicts() -> set[tuple[str, str, str]]:
                        nonlocal committed
                        if not committed:
                            writer.ingest_jsonl_file(p2)
                            committed = True
                        return orig_conflicts()

                    with mock.patch.object(reader, "_conflicting_release_stamps", side_effect=_interleaved_conflicts):
                        joins = reader.query_release_joins()
                    # Reader MUST see the exact pre-commit snapshot (1 release with 1 promise, NOT mixed with seq 4)!
                    self.assertTrue(committed)
                    self.assertEqual(len(joins), 1)
                    self.assertEqual(joins[0]["release_seq"], 1)
                    self.assertEqual(len(joins[0]["promise_outcomes"]), 1)
                    self.assertEqual(joins[0]["promise_outcomes"][0]["entry"], "caddy.service")
                    self.assertFalse(joins[0]["release_digest_conflict"])

                    # Subsequent fresh read transaction sees the committed update cleanly.
                    joins_after = reader.query_release_joins()
                    self.assertEqual(len(joins_after), 2)
                    self.assertEqual(joins_after[0]["promise_summary"]["total"], 1)
                    self.assertEqual(joins_after[1]["promise_summary"]["total"], 1)

            # Same consistency check for query_fleet_status (last_seq vs latest_release_decision).
            db2 = root / "wal2.sqlite3"
            with audit_index.AuditIndex(db2, scope="device", host="mac", journal_mode="WAL") as writer:
                writer.ingest_jsonl_file(p1)
                with audit_index.AuditIndex(db2, scope="device", host="mac", create=False, read_only=True) as reader:
                    # Trigger a commit right after the first SELECT (FROM streams) executes.
                    did_commit = False
                    orig_conn = reader._conn
                    assert orig_conn is not None

                    class _InterleavingConnProxy:
                        def __init__(self, inner: sqlite3.Connection) -> None:
                            self._inner = inner

                        def execute(self, sql: str, *args: Any, **kwargs: Any) -> sqlite3.Cursor:
                            nonlocal did_commit
                            if not did_commit and "FROM release_decisions" in sql:
                                writer.ingest_jsonl_file(p2)
                                did_commit = True
                            return self._inner.execute(sql, *args, **kwargs)

                        def __getattr__(self, name: str) -> Any:
                            return getattr(self._inner, name)

                    reader._conn = _InterleavingConnProxy(orig_conn)  # type: ignore[assignment]
                    try:
                        st = reader.query_fleet_status()
                    finally:
                        reader._conn = orig_conn
                    self.assertTrue(did_commit)
                    self.assertEqual(st[0]["last_seq"], 2)
                    self.assertEqual(st[0]["latest_release_decision"]["seq"], 1)
                    self.assertLessEqual(st[0]["latest_release_decision"]["seq"], st[0]["last_seq"])

    # Finding #7 (P2): Empty, truncated, damaged, or mismatched existing DBs refused without mutation.
    def test_damaged_empty_or_mismatched_db_refused_preserving_bytes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            p = root / "mac.jsonl"
            _write_chain(p, host="mac", events=self._sample_events())

            # 7a. Non-existent DB with create=False creates neither DB nor lock file.
            missing = root / "does_not_exist.sqlite3"
            with self.assertRaises(audit_index.IndexVerificationError):
                audit_index.AuditIndex(missing, scope="fleet", create=False, read_only=True)
            self.assertFalse(missing.exists())
            self.assertFalse((root / f".{missing.name}.lock").exists())

            # 7b. Existing 0-byte file refused on BOTH create=False and create=True, staying 0 bytes.
            zero_db = root / "zero.sqlite3"
            zero_db.write_bytes(b"")
            os.chmod(zero_db, 0o600)
            for create_flag in (False, True):
                with self.assertRaises(audit_index.IndexVerificationError):
                    audit_index.AuditIndex(zero_db, scope="fleet", create=create_flag)
                self.assertEqual(zero_db.read_bytes(), b"")

            def _make_base_db(name: str) -> Path:
                path = root / name
                with audit_index.AuditIndex(path, scope="device", host="mac", journal_mode="DELETE") as idx:
                    idx.ingest_jsonl_file(p)
                return path

            # 7c. Truncated SQLite DB refused preserving bytes.
            trunc_db = _make_base_db("trunc.sqlite3")
            trunc_bytes = trunc_db.read_bytes()[:1024]
            trunc_db.write_bytes(trunc_bytes)
            with self.assertRaises(audit_index.IndexVerificationError):
                audit_index.AuditIndex(trunc_db, scope="device", host="mac", create=False)
            self.assertEqual(trunc_db.read_bytes(), trunc_bytes)

            # 7d. Missing index_meta table refused preserving bytes.
            no_meta_db = _make_base_db("no_meta.sqlite3")
            c = sqlite3.connect(str(no_meta_db))
            c.execute("DROP TABLE index_meta")
            c.commit()
            c.close()
            before_no_meta = no_meta_db.read_bytes()
            with self.assertRaises(audit_index.IndexVerificationError):
                audit_index.AuditIndex(no_meta_db, scope="device", host="mac", create=True)
            self.assertEqual(no_meta_db.read_bytes(), before_no_meta)

            # 7e. Missing projection table (`promise_outcomes`) refused preserving bytes.
            no_proj_db = _make_base_db("no_proj.sqlite3")
            c = sqlite3.connect(str(no_proj_db))
            c.execute("DROP TABLE promise_outcomes")
            c.commit()
            c.close()
            before_no_proj = no_proj_db.read_bytes()
            with self.assertRaises(audit_index.IndexVerificationError):
                audit_index.AuditIndex(no_proj_db, scope="device", host="mac", create=True)
            self.assertEqual(no_proj_db.read_bytes(), before_no_proj)

            # 7f. Unsupported schema_version refused preserving bytes.
            bad_ver_db = _make_base_db("bad_ver.sqlite3")
            c = sqlite3.connect(str(bad_ver_db))
            c.execute("UPDATE index_meta SET value = '999' WHERE key = 'schema_version'")
            c.commit()
            c.close()
            before_bad_ver = bad_ver_db.read_bytes()
            with self.assertRaises(audit_index.IndexScopeError):
                audit_index.AuditIndex(bad_ver_db, scope="device", host="mac", create=False)
            self.assertEqual(bad_ver_db.read_bytes(), before_bad_ver)

            # 7g. Scope / pin mismatch refused preserving bytes.
            mismatch_db = _make_base_db("mismatch.sqlite3")
            before_mm = mismatch_db.read_bytes()
            with self.assertRaises(audit_index.IndexScopeError):
                audit_index.AuditIndex(mismatch_db, scope="device", host="phone", create=False)
            self.assertEqual(mismatch_db.read_bytes(), before_mm)

    # Finding #8 (P2): Complete spool/sink metadata checks (even at seq=0 / missing log) & quarantine-only streams.
    def test_spool_cursor_and_sink_state_full_metadata_and_quarantine_only_streams(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            db = root / "idx.sqlite3"

            # 8a. Spool cursor with missing log + boolean local_seq or bad zero hash MUST fail.
            bad_spools = [
                (
                    "bool_local_seq_no_log",
                    {
                        "host": "mac",
                        "src": "tendcf",
                        "local_seq": True,
                        "local_h": audit_log.GENESIS_PREV,
                        "acked_seq": 0,
                        "acked_h": audit_log.GENESIS_PREV,
                    },
                ),
                (
                    "bad_zero_local_h_no_log",
                    {
                        "host": "mac",
                        "src": "tendcf",
                        "local_seq": 0,
                        "local_h": H_REL_1,
                        "acked_seq": 0,
                        "acked_h": audit_log.GENESIS_PREV,
                    },
                ),
                (
                    "bad_zero_acked_h_no_log",
                    {
                        "host": "mac",
                        "src": "tendcf",
                        "local_seq": 0,
                        "local_h": audit_log.GENESIS_PREV,
                        "acked_seq": 0,
                        "acked_h": H_REL_1,
                    },
                ),
                (
                    "nonzero_offset_at_zero_seq",
                    {
                        "host": "mac",
                        "src": "tendcf",
                        "local_seq": 0,
                        "local_h": audit_log.GENESIS_PREV,
                        "local_offset": 12,
                        "acked_seq": 0,
                        "acked_h": audit_log.GENESIS_PREV,
                        "acked_offset": 0,
                    },
                ),
            ]
            with audit_index.AuditIndex(db, scope="fleet") as idx:
                for name, cur_obj in bad_spools:
                    sdir = root / name
                    sdir.mkdir()
                    (sdir / "cursor.json").write_bytes(audit_log.jcs_dumps(cur_obj) + b"\n")
                    with self.assertRaises(audit_index.IndexVerificationError, msg=name):
                        idx.ingest_spool(sdir)

                # 8b. Sink state.json with last_seq=0 & non-genesis hash or boolean last_seq MUST fail.
                for sname, st_obj in (
                    (
                        "sink_bad_zero_hash",
                        {"host": "mac", "src": "tendcf", "last_seq": 0, "last_h": H_REL_1},
                    ),
                    (
                        "sink_bool_seq",
                        {"host": "mac", "src": "tendcf", "last_seq": False, "last_h": audit_log.GENESIS_PREV},
                    ),
                ):
                    ssdir = root / sname
                    ssdir.mkdir()
                    (ssdir / "state.json").write_bytes(audit_log.jcs_dumps(st_obj) + b"\n")
                    with self.assertRaises(audit_index.IndexVerificationError, msg=sname):
                        idx.ingest_sink_stream(ssdir)

                # 8c. All-quarantined sink batch (0 verified events, 2 quarantined) is persisted & surfaced!
                sink_root = root / "sink_q"
                sink = audit_log.AuditSink(sink_root, expected_host="qhost", expected_src="tendcf")
                qres = sink.ingest_batch(
                    b'{"bad":1}\n{"bad":2}\n',
                    receive_ts="2026-12-10T10:05:00Z",
                )
                self.assertEqual((qres.accepted, qres.quarantined), (0, 2))

                f_res = idx.ingest_sink_root(sink_root)
                self.assertEqual(f_res.streams_processed, 1)
                self.assertEqual(f_res.streams[0].quarantine_count, 2)
                self.assertEqual(f_res.streams[0].total_verified, 0)

                st = idx.query_fleet_status(host="qhost")
                self.assertEqual(len(st), 1)
                self.assertEqual(st[0]["quarantine_count"], 2)
                self.assertEqual(st[0]["event_count"], 0)
                self.assertEqual(st[0]["last_seq"], 0)
                self.assertIsNone(st[0]["tip_h"])
                inc_snap = idx.export_canonical_snapshot()

            # Rebuild preserves quarantine-only stream identically!
            db_reb = root / "idx_reb.sqlite3"
            r_res = audit_index.rebuild(db_reb, scope="fleet", sink_roots=[sink_root])
            self.assertEqual(r_res.streams_processed, 1)
            with audit_index.AuditIndex(db_reb, scope="fleet", create=False, read_only=True) as ridx:
                self.assertEqual(ridx.export_canonical_snapshot(), inc_snap)

            # When valid events later arrive on that quarantine-only stream, first_seq updates 0 -> 1.
            good_p = root / "qhost_good.jsonl"
            _write_chain(good_p, host="qhost", events=self._sample_events()[:1])
            sink.ingest_batch(good_p.read_bytes(), receive_ts="2026-12-10T10:06:00Z")
            with audit_index.AuditIndex(db, scope="fleet") as idx:
                idx.ingest_sink_root(sink_root)
                st2 = idx.query_fleet_status(host="qhost")
                self.assertEqual(st2[0]["first_seq"], 1)
                self.assertEqual(st2[0]["last_seq"], 1)
                self.assertEqual(st2[0]["quarantine_count"], 2)

    # Finding #9 (P2): Multi-batch bounded streaming, SQL status counts, pagination, & concurrent spool append.
    def test_streaming_multi_batch_pagination_sql_status_and_concurrent_spool_append(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            # Generate > STREAM_CHUNK_SIZE (320 events across 2 hosts) to exercise multi-chunk staging.
            sink_root = root / "sink"
            for h_name in ("host-a", "host-b"):
                events: list[tuple[str, dict[str, Any], str, int]] = [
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
                        10,
                    ),
                ]
                for i in range(1, 305):
                    events.append(
                        (
                            "promise_outcome",
                            {
                                "release": "release-1.0.0" if i <= 300 else "release-unlinked",
                                "domain": "linux-systemd-services",
                                "bundle": "edge",
                                "entry": f"svc-{i:03d}.service",
                                "mode": "enforce",
                                "outcome": "success",
                            },
                            f"2026-12-10T10:{(i // 60):02d}:{(i % 60):02d}Z",
                            10 + i,
                        )
                    )
                p_h = root / f"{h_name}.jsonl"
                _write_chain(p_h, host=h_name, events=events)
                sink = audit_log.AuditSink(sink_root, expected_host=h_name, expected_src="tendcf")
                res = sink.ingest_batch(p_h.read_bytes(), receive_ts="2026-12-10T11:00:00Z")
                self.assertEqual(res.accepted, 305)

            db = root / "fleet.sqlite3"
            with audit_index.AuditIndex(db, scope="fleet") as idx:
                fres = idx.ingest_sink_root(sink_root)
                self.assertEqual((fres.streams_processed, fres.inserted), (2, 610))

                # SQL-aggregated status counts match exact unlinked query results.
                st_all = idx.query_fleet_status()
                self.assertEqual(len(st_all), 2)
                for row in st_all:
                    self.assertEqual(row["event_count"], 305)
                    self.assertEqual(row["unlinked_promise_count"], 4)

                # Pagination across status, promise_joins, release_joins, and unlinked_events.
                st_p1 = idx.query_fleet_status(limit=1, offset=0)
                st_p2 = idx.query_fleet_status(limit=1, offset=1)
                self.assertEqual([st_p1[0]["host"], st_p2[0]["host"]], ["host-a", "host-b"])

                po_page = idx.query_promise_joins(host="host-a", limit=5, offset=10)
                self.assertEqual(len(po_page), 5)
                self.assertEqual(po_page[0]["entry"], "svc-011.service")
                self.assertEqual(po_page[-1]["entry"], "svc-015.service")

                unl_page = idx.query_unlinked_events(host="host-a", limit=2, offset=1)
                self.assertEqual(len(unl_page["unlinked_promise_outcomes"]), 2)
                self.assertEqual(unl_page["unlinked_promise_outcomes"][0]["entry"], "svc-302.service")

            # CLI --limit / --offset pagination.
            cmd_base = [sys.executable, "-I", "-S", str(AUDIT_INDEX_TOOL)]
            p_cli = subprocess.run(
                [*cmd_base, "status", "--db", str(db), "--limit", "1", "--offset", "1"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(p_cli.returncode, 0, msg=p_cli.stderr)
            self.assertEqual([r["host"] for r in json.loads(p_cli.stdout)], ["host-b"])

            # Short shared spool lock: concurrent AuditSpool.append succeeds IMMEDIATELY during verification!
            spool = audit_log.AuditSpool(root / "spool-conc", host="mac", src="tendcf", boot_id="boot-1")
            spool.append(
                "heartbeat",
                {
                    "running_release": "release-1.0.0",
                    "goal_sha256": H_GOAL_1,
                    "projection_sha256": H_PROJ_1,
                    "converged": True,
                },
                ts="2026-12-10T10:00:01Z",
                mono_ms=100,
            )
            append_done = threading.Event()
            append_err: list[BaseException] = []

            def _concurrent_append_during_verify() -> None:
                # Runs AFTER `.spool.lock` has been released and BEFORE streaming verification finishes.
                def _do_append() -> None:
                    try:
                        spool.append(
                            "heartbeat",
                            {
                                "running_release": "release-1.0.0",
                                "goal_sha256": H_GOAL_1,
                                "projection_sha256": H_PROJ_1,
                                "converged": True,
                            },
                            ts="2026-12-10T10:00:02Z",
                            mono_ms=200,
                        )
                    except BaseException as exc:  # noqa: BLE001  Capture worker failures for the parent test.
                        append_err.append(exc)
                    finally:
                        append_done.set()

                t = threading.Thread(target=_do_append)
                t.start()
                # Must finish immediately without blocking on `.spool.lock`!
                self.assertTrue(append_done.wait(timeout=3.0))
                t.join(timeout=3.0)

            dev_db = root / "dev_conc.sqlite3"
            with audit_index.AuditIndex(dev_db, scope="device", host="mac") as didx:
                r1 = didx.ingest_spool(
                    spool.spool_dir, _after_lock_release_hook=_concurrent_append_during_verify
                )
                self.assertEqual(append_err, [])
                self.assertEqual(r1.inserted, 1)
                # Next ingest picks up the concurrently appended seq 2 cleanly.
                r2 = didx.ingest_spool(spool.spool_dir)
                self.assertEqual((r2.inserted, r2.duplicates, r2.last_seq), (1, 1, 2))

    # Finding #10 (P3): CLI filter validation & parser exception normalization (TypeError / OverflowError).
    def test_cli_filter_validation_and_exception_normalization(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            p = root / "mac.jsonl"
            _write_chain(p, host="mac", events=self._sample_events())
            db = root / "idx.sqlite3"
            audit_index.rebuild(db, scope="fleet", jsonl_files=[p])

            cmd_base = [sys.executable, "-I", "-S", str(AUDIT_INDEX_TOOL)]

            # Unsupported filter combinations MUST exit non-zero with concise stderr.
            bad_cli_invocations = [
                ["query-joins", "--db", str(db), "--mode", "unlinked", "--release", "release-1.0.0"],
                ["query-joins", "--db", str(db), "--mode", "release", "--domain", "linux-systemd-services"],
                ["query-joins", "--db", str(db), "--mode", "release", "--outcome", "repaired"],
                ["query-joins", "--db", str(db), "--mode", "promise", "--verdict", "pass"],
                ["query-joins", "--db", str(db), "--mode", "promise", "--goal-sha256", H_GOAL_1],
                ["status", "--db", str(db), "--limit", "-1"],
                ["status", "--db", str(db), "--offset", "-5"],
                ["rebuild", "--db", str(root / "no_inputs.sqlite3")],
            ]
            for extra_args in bad_cli_invocations:
                with self.subTest(args=extra_args):
                    proc = subprocess.run(
                        [*cmd_base, *extra_args],
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                    self.assertNotEqual(proc.returncode, 0)
                    self.assertIn("audit-index: error:", proc.stderr)
                    self.assertNotIn("Traceback", proc.stderr)

            # Non-hashable record_kind -> IndexVerificationError (not TypeError), clean CLI exit.
            bad_kind_file = root / "bad_kind.json"
            bad_kind_file.write_text(
                json.dumps({"schema_version": 11, "record_kind": ["not", "hashable"]}) + "\n",
                encoding="utf-8",
            )
            with audit_index.AuditIndex(db, scope="fleet") as idx:
                with self.assertRaises(audit_index.IndexVerificationError):
                    idx.ingest_approval_records_file(bad_kind_file, host="mac")
            p_kind = subprocess.run(
                [
                    *cmd_base,
                    "ingest",
                    "--db",
                    str(db),
                    "--host",
                    "mac",
                    "--approval-records",
                    str(bad_kind_file),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(p_kind.returncode, 0)
            self.assertIn("audit-index: error:", p_kind.stderr)
            self.assertNotIn("Traceback", p_kind.stderr)

            # Out-of-range offset timestamp -> IndexVerificationError (not OverflowError), clean CLI exit.
            overflow_rr = root / "overflow_rr.jsonl"
            overflow_rr.write_text(
                json.dumps(
                    {
                        "row_type": "device_convergence",
                        "device": "mac",
                        "recorded_at": "0001-01-01T00:00:00+05:00",
                        "release": "release-1.0.0",
                        "converged_release": "release-1.0.0",
                        "converged_at": "2026-12-10T10:00:00Z",
                        "complete": True,
                        "schema_ceiling": 11,
                    }
                )
                + "\n",
                encoding="utf-8",
            )
            with audit_index.AuditIndex(db, scope="fleet") as idx:
                with self.assertRaises(audit_index.IndexVerificationError):
                    idx.ingest_report_rows_file(overflow_rr)
            p_ovf = subprocess.run(
                [*cmd_base, "ingest", "--db", str(db), "--report-rows", str(overflow_rr)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(p_ovf.returncode, 0)
            self.assertIn("audit-index: error:", p_ovf.stderr)
            self.assertNotIn("Traceback", p_ovf.stderr)


if __name__ == "__main__":
    unittest.main()
