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
import shutil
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

            # Delete (DB + any WAL/SHM/journal sidecars) and rebuild via CLI.
            for p in (
                db_path,
                Path(f"{db_path}-wal"),
                Path(f"{db_path}-shm"),
                Path(f"{db_path}-journal"),
            ):
                if p.exists():
                    p.unlink()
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

            # 1h. Absent DB with pre-existing private orphan `-journal` / `-wal` files MUST be refused
            #     without unlinking or modifying a single byte (R2 Finding #1).
            absent_db = root / "absent_idx.sqlite3"
            orphan_journal = Path(f"{absent_db}-journal")
            orphan_journal.write_bytes(b"precious private notes in -journal\n")
            os.chmod(orphan_journal, 0o600)
            with self.assertRaises(audit_index.IndexFileSecurityError):
                audit_index.rebuild(absent_db, scope="fleet", jsonl_files=[jsonl])
            self.assertEqual(orphan_journal.read_bytes(), b"precious private notes in -journal\n")
            self.assertFalse(absent_db.exists())
            self.assertFalse((root / f".{absent_db.name}.lock").exists())

            orphan_wal = Path(f"{absent_db}-wal")
            orphan_wal.write_bytes(b"precious private notes in -wal\n")
            os.chmod(orphan_wal, 0o600)
            with self.assertRaises(audit_index.IndexFileSecurityError):
                audit_index.rebuild(absent_db, scope="fleet", jsonl_files=[jsonl])
            self.assertEqual(orphan_journal.read_bytes(), b"precious private notes in -journal\n")
            self.assertEqual(orphan_wal.read_bytes(), b"precious private notes in -wal\n")
            self.assertFalse(absent_db.exists())

            # 1i. Unrelated SQLite DB with a dummy `index_meta(scope, schema_version)` table MUST be
            #     refused preserving exact bytes (positive audit-index identification required).
            dummy_meta_db = root / "dummy_meta.sqlite3"
            dc = sqlite3.connect(str(dummy_meta_db))
            dc.execute("CREATE TABLE index_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
            dc.executemany(
                "INSERT INTO index_meta (key, value) VALUES (?, ?)",
                [
                    ("schema_version", "1"),
                    ("scope", "fleet"),
                    ("pinned_host", ""),
                    ("pinned_src", ""),
                ],
            )
            dc.execute("CREATE TABLE user_secrets (note TEXT)")
            dc.execute("INSERT INTO user_secrets VALUES ('do not delete')")
            dc.commit()
            dc.close()
            os.chmod(dummy_meta_db, 0o600)
            orig_dummy_bytes = dummy_meta_db.read_bytes()
            with self.assertRaises(audit_index.IndexFileSecurityError):
                audit_index.rebuild(dummy_meta_db, scope="fleet", jsonl_files=[jsonl])
            self.assertEqual(dummy_meta_db.read_bytes(), orig_dummy_bytes)

            # Even with all 11 table names present, inconsistent metadata (fleet + non-empty pin) is refused.
            bad_pin_db = root / "bad_pin_meta.sqlite3"
            with audit_index.AuditIndex(bad_pin_db, scope="fleet", journal_mode="DELETE") as bidx:
                bidx.ingest_jsonl_file(jsonl)
            bc = sqlite3.connect(str(bad_pin_db))
            bc.execute("UPDATE index_meta SET value = 'mac' WHERE key = 'pinned_host'")
            bc.commit()
            bc.close()
            orig_bad_pin = bad_pin_db.read_bytes()
            with self.assertRaises(audit_index.IndexFileSecurityError):
                audit_index.rebuild(bad_pin_db, scope="fleet", jsonl_files=[jsonl])
            self.assertEqual(bad_pin_db.read_bytes(), orig_bad_pin)

            # 1j. R3 Finding R1-1: WAL-shadowed unrelated committed DB (stale checkpointed main has
            #     audit tables, uncheckpointed WAL drops all audit tables and commits `notes(42)`).
            #     Rebuild MUST inspect the latest committed view, fail closed, and preserve main/WAL/SHM!
            wal_shadow_src = root / "wal_shadow_src.sqlite3"
            with audit_index.AuditIndex(wal_shadow_src, scope="fleet", journal_mode="WAL") as sidx:
                sidx.ingest_jsonl_file(jsonl)
            wconn = sqlite3.connect(str(wal_shadow_src), isolation_level=None)
            try:
                wconn.execute("PRAGMA journal_mode = WAL")
                wconn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
                wconn.execute("PRAGMA foreign_keys = OFF")
                wconn.execute("BEGIN IMMEDIATE")
                for tbl in sorted(audit_index.REQUIRED_TABLES):
                    wconn.execute(f"DROP TABLE {tbl}")
                wconn.execute("CREATE TABLE notes (val INTEGER NOT NULL)")
                wconn.execute("INSERT INTO notes (val) VALUES (42)")
                wconn.execute("COMMIT")
                # Copy quiescent main/WAL/SHM before close so WAL stays uncheckpointed.
                wal_shadow_dst = root / "wal_shadow_target.sqlite3"
                for suffix in ("", "-wal", "-shm"):
                    src_f = Path(f"{wal_shadow_src}{suffix}")
                    self.assertTrue(src_f.exists(), msg=f"expected {src_f} to exist before close")
                    dst_f = Path(f"{wal_shadow_dst}{suffix}")
                    shutil.copy2(src_f, dst_f)
                    os.chmod(dst_f, 0o600)
            finally:
                wconn.close()

            # Confirm a normal read-only SQLite open sees ONLY `notes(42)`.
            ro_chk = sqlite3.connect(wal_shadow_dst.as_uri() + "?mode=ro", uri=True)
            try:
                ro_tables = [
                    r[0]
                    for r in ro_chk.execute(
                        "SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name"
                    ).fetchall()
                ]
                self.assertEqual(ro_tables, ["notes"])
                self.assertEqual(ro_chk.execute("SELECT val FROM notes").fetchall(), [(42,)])
            finally:
                ro_chk.close()

            before_shadow = {
                suffix: Path(f"{wal_shadow_dst}{suffix}").read_bytes()
                for suffix in ("", "-wal", "-shm")
            }
            with self.assertRaises(audit_index.IndexFileSecurityError):
                audit_index.rebuild(wal_shadow_dst, scope="fleet", jsonl_files=[jsonl])
            for suffix, expected_bytes in before_shadow.items():
                self.assertEqual(
                    Path(f"{wal_shadow_dst}{suffix}").read_bytes(),
                    expected_bytes,
                    msg=f"rebuild mutated wal-shadowed target{suffix}",
                )
            self.assertFalse((root / f".{wal_shadow_dst.name}.lock").exists())

            # 1k. R3 Finding R1-1: Hot rollback `-journal` rolling back uncommitted audit schema to
            #     unrelated committed `notes(99)` MUST fail closed preserving main and `-journal`.
            jrn_src = root / "hot_jrn_src.sqlite3"
            jconn = sqlite3.connect(str(jrn_src), isolation_level=None)
            try:
                jconn.execute("PRAGMA journal_mode = DELETE")
                jconn.execute("PRAGMA cache_size = 1")
                jconn.execute("CREATE TABLE notes (val INTEGER NOT NULL, pad TEXT NOT NULL)")
                jconn.executemany(
                    "INSERT INTO notes (val, pad) VALUES (?, ?)",
                    [(i, "x" * 2048) for i in range(40)],
                )
                jconn.execute("BEGIN IMMEDIATE")
                jconn.execute("DROP TABLE notes")
                for stmt in audit_index._SCHEMA_SQL.split(";"):
                    s = stmt.strip()
                    if s:
                        jconn.execute(s)
                jconn.executemany(
                    "INSERT INTO index_meta (key, value) VALUES (?, ?)",
                    [
                        ("schema_version", "1"),
                        ("scope", "fleet"),
                        ("pinned_host", ""),
                        ("pinned_src", ""),
                    ],
                )
                # Force dirty pages to spill into main file while rollback journal stays hot.
                jconn.executemany(
                    "INSERT INTO domain_coverage_rows VALUES (?, ?, ?, ?, ?, 1, 0, 0, 'not-run', NULL, NULL, NULL, ?)",
                    [
                        ("mac", "r1", "2026-12-10T00:00:00Z", "2026-12-10T00:00:00.000000000Z", f"d{i}", f"sha256:{i:064x}")
                        for i in range(40)
                    ],
                )
                jrn_dst = root / "hot_jrn_target.sqlite3"
                self.assertTrue(Path(f"{jrn_src}-journal").exists())
                for suffix in ("", "-journal"):
                    shutil.copy2(f"{jrn_src}{suffix}", f"{jrn_dst}{suffix}")
                    os.chmod(f"{jrn_dst}{suffix}", 0o600)
                jconn.execute("ROLLBACK")
            finally:
                jconn.close()
            before_jrn = {
                suffix: Path(f"{jrn_dst}{suffix}").read_bytes() for suffix in ("", "-journal")
            }
            with self.assertRaises(audit_index.IndexFileSecurityError):
                audit_index.rebuild(jrn_dst, scope="fleet", jsonl_files=[jsonl])
            for suffix, expected_bytes in before_jrn.items():
                self.assertEqual(Path(f"{jrn_dst}{suffix}").read_bytes(), expected_bytes)
            self.assertFalse((root / f".{jrn_dst.name}.lock").exists())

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

                    def _interleaved_conflicts(*args: Any, **kwargs: Any) -> set[tuple[str, str, str]]:
                        nonlocal committed
                        if not committed:
                            writer.ingest_jsonl_file(p2)
                            committed = True
                        return orig_conflicts(*args, **kwargs)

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
                ["status", "--db", str(db), "--scope", "fleet", "--pinned-host", "mac"],
                ["status", "--db", str(db), "--pinned-host", "mac"],
                ["status", "--db", str(db), "--scope", "fleet", "--pinned-src", "tendcf"],
                ["query-joins", "--db", str(db), "--scope", "fleet", "--pinned-host", "mac"],
                ["query-joins", "--db", str(db), "--pinned-host", "mac"],
                ["query-joins", "--db", str(db), "--scope", "fleet", "--pinned-src", "tendcf"],
                ["query-joins", "--db", str(db), "--mode", "promise", "--outcome-limit", "5"],
                ["query-joins", "--db", str(db), "--mode", "unlinked", "--outcome-limit", "5"],
                ["query-joins", "--db", str(db), "--mode", "release", "--outcome-limit", "-1"],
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
                    self.assertEqual(proc.stdout, "")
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

    # R2 Finding #2 (P2 · R1-4): Failed/busy WAL checkpoint aborts BEFORE sidecar unlink, preserving WAL commits.
    def test_rebuild_aborts_before_sidecar_unlink_on_busy_or_failed_wal_checkpoint(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            p1 = root / "v1.jsonl"
            p2 = root / "v2.jsonl"
            _write_chain(p1, host="mac", events=self._sample_events()[:1])
            _write_chain(p2, host="mac", events=self._sample_events())

            def _make_db_with_real_uncheckpointed_wal(
                db_path: Path, *, keep_reader_open: bool
            ) -> sqlite3.Connection | None:
                # 1. Create WAL DB with seq 1 cleanly checkpointed in main file.
                with audit_index.AuditIndex(db_path, scope="device", host="mac", journal_mode="WAL") as idx:
                    idx.ingest_jsonl_file(p1)
                # 2. Hold an active raw SQLite read transaction pinning the WAL snapshot at seq 1.
                pinner = sqlite3.connect(str(db_path), isolation_level=None)
                pinner.execute("BEGIN DEFERRED")
                self.assertEqual(pinner.execute("SELECT MAX(seq) FROM audit_events").fetchone()[0], 1)
                # 3. Commit seq 2 via AuditIndex while pinner blocks WAL truncation/checkpointing!
                with audit_index.AuditIndex(db_path, scope="device", host="mac", journal_mode="WAL") as idx:
                    res = idx.ingest_jsonl_file(p2)
                    self.assertEqual((res.inserted, res.last_seq), (1, 2))
                wal_file = Path(f"{db_path}-wal")
                self.assertTrue(wal_file.exists() and wal_file.stat().st_size > 0)
                # Confirm seq 2 is genuinely ONLY in `-wal` (not yet in the main DB file!).
                imm = sqlite3.connect(db_path.as_uri() + "?mode=ro&immutable=1", uri=True)
                try:
                    self.assertEqual(imm.execute("SELECT MAX(seq) FROM audit_events").fetchone()[0], 1)
                finally:
                    imm.close()
                if keep_reader_open:
                    return pinner
                # Snapshot the exact crash-like `(db, -wal, -shm)` files while pinner still holds snapshot.
                snap_db = root / f"snap_{db_path.name}"
                for suffix in ("", "-wal", "-shm"):
                    src_f = Path(f"{db_path}{suffix}")
                    if src_f.exists():
                        dst_f = Path(f"{snap_db}{suffix}")
                        dst_f.write_bytes(src_f.read_bytes())
                        os.chmod(dst_f, 0o600)
                pinner.close()
                # Copy crash snapshot back onto db_path (zero open connections, real uncheckpointed WAL!).
                for suffix in ("", "-wal", "-shm"):
                    dst_f = Path(f"{db_path}{suffix}")
                    src_f = Path(f"{snap_db}{suffix}")
                    if src_f.exists():
                        dst_f.write_bytes(src_f.read_bytes())
                        os.chmod(dst_f, 0o600)
                        src_f.unlink()
                return None

            # 2a. Real concurrent raw SQLite reader causes `PRAGMA wal_checkpoint(TRUNCATE)` busy=1 -> abort!
            db_busy = root / "busy.sqlite3"
            pinner = _make_db_with_real_uncheckpointed_wal(db_busy, keep_reader_open=True)
            assert pinner is not None
            try:
                wal_before = Path(f"{db_busy}-wal").read_bytes()
                with mock.patch.object(audit_index, "_RETIRE_BUSY_TIMEOUT_MS", 100):
                    with self.assertRaises(audit_index.IndexConflictError):
                        audit_index.rebuild(db_busy, scope="device", host="mac", jsonl_files=[p1])
                # Sidecar MUST still exist intact; rebuild aborted BEFORE manual unlink!
                self.assertTrue(Path(f"{db_busy}-wal").exists())
                self.assertEqual(Path(f"{db_busy}-wal").read_bytes(), wal_before)
            finally:
                pinner.close()
            # Reopening old generation recovers ALL committed WAL rows (seq 2 intact)!
            with audit_index.AuditIndex(db_busy, scope="device", host="mac", create=False, read_only=True) as chk:
                self.assertEqual(chk.query_fleet_status()[0]["last_seq"], 2)

            # 2b. Simulated sqlite3.DatabaseError during checkpoint MUST NOT be swallowed or delete `-wal`.
            db_err = root / "dberr.sqlite3"
            _make_db_with_real_uncheckpointed_wal(db_err, keep_reader_open=False)
            wal_err_before = Path(f"{db_err}-wal").read_bytes()
            real_connect = sqlite3.connect

            class _FailingCheckpointConn:
                def __init__(self, inner: sqlite3.Connection) -> None:
                    self._inner = inner

                def execute(self, sql: str, *args: Any, **kwargs: Any) -> Any:
                    if "wal_checkpoint" in sql:
                        raise sqlite3.DatabaseError("simulated WAL recovery I/O error")
                    return self._inner.execute(sql, *args, **kwargs)

                def close(self) -> None:
                    self._inner.close()

                def __getattr__(self, name: str) -> Any:
                    return getattr(self._inner, name)

            def _inject_dberr_connect(database: str, *args: Any, **kwargs: Any) -> Any:
                conn = real_connect(database, *args, **kwargs)
                if db_err.name in str(database) and "mode=rw" in str(database):
                    return _FailingCheckpointConn(conn)
                return conn

            with mock.patch.object(sqlite3, "connect", side_effect=_inject_dberr_connect):
                with self.assertRaises(audit_index.IndexVerificationError):
                    audit_index.rebuild(db_err, scope="device", host="mac", jsonl_files=[p1])
            self.assertTrue(Path(f"{db_err}-wal").exists())
            self.assertEqual(Path(f"{db_err}-wal").read_bytes(), wal_err_before)
            with audit_index.AuditIndex(db_err, scope="device", host="mac", create=False, read_only=True) as chk:
                self.assertEqual(chk.query_fleet_status()[0]["last_seq"], 2)

            # 2c. Simulated `PRAGMA journal_mode = DELETE` returning "wal" (failed detach) aborts before unlink.
            db_nodetach = root / "nodetach.sqlite3"
            _make_db_with_real_uncheckpointed_wal(db_nodetach, keep_reader_open=False)

            class _NonDetachingConn:
                def __init__(self, inner: sqlite3.Connection) -> None:
                    self._inner = inner

                def execute(self, sql: str, *args: Any, **kwargs: Any) -> Any:
                    if "journal_mode = DELETE" in sql:
                        return self._inner.execute("SELECT 'wal'")
                    return self._inner.execute(sql, *args, **kwargs)

                def close(self) -> None:
                    self._inner.close()

                def __getattr__(self, name: str) -> Any:
                    return getattr(self._inner, name)

            def _inject_nodetach_connect(database: str, *args: Any, **kwargs: Any) -> Any:
                conn = real_connect(database, *args, **kwargs)
                if db_nodetach.name in str(database) and "mode=rw" in str(database):
                    return _NonDetachingConn(conn)
                return conn

            with (
                mock.patch.object(sqlite3, "connect", side_effect=_inject_nodetach_connect),
                mock.patch.object(
                    audit_index,
                    "_unlink_verified_private_sidecars_in_dir",
                    wraps=audit_index._unlink_verified_private_sidecars_in_dir,
                ) as unlink_spy,
            ):
                with self.assertRaises(audit_index.IndexConflictError):
                    audit_index.rebuild(db_nodetach, scope="device", host="mac", jsonl_files=[p1])
                self.assertTrue(
                    all(c.args[1] != db_nodetach.name for c in unlink_spy.call_args_list),
                    msg=f"unexpected sidecar unlink on destination: {unlink_spy.call_args_list}",
                )
            # Manual sidecar unlink did NOT run; old DB generation was NOT replaced and stays intact!
            with audit_index.AuditIndex(db_nodetach, scope="device", host="mac", create=False, read_only=True) as chk:
                self.assertEqual(chk.query_fleet_status()[0]["last_seq"], 2)

            # 2d. Crash-snapshot DB with real uncheckpointed WAL commits interrupted after_retire_journals:
            #     WAL commits are checkpointed cleanly into old main DB before `-wal` is retired!
            db_int = root / "real_wal_int.sqlite3"
            _make_db_with_real_uncheckpointed_wal(db_int, keep_reader_open=False)
            with self.assertRaises(RuntimeError):
                audit_index.rebuild(
                    db_int,
                    scope="device",
                    host="mac",
                    jsonl_files=[p1],
                    _publication_hook=lambda st: (_ for _ in ()).throw(RuntimeError("crash"))
                    if st == "after_retire_journals"
                    else None,
                )
            for suffix in ("-wal", "-shm", "-journal"):
                self.assertFalse(Path(f"{db_int}{suffix}").exists())
            with audit_index.AuditIndex(db_int, scope="device", host="mac", create=False, read_only=True) as chk:
                self.assertEqual(chk.query_fleet_status()[0]["last_seq"], 2)

    # R2 Finding #3 (P2 · R1-5): Staging and publication leaf swaps refused without corrupting destination.
    def test_staging_and_publication_leaf_swaps_refused_preserving_destination(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            p1 = root / "v1.jsonl"
            p2 = root / "v2.jsonl"
            _write_chain(p1, host="mac", events=self._sample_events()[:1])
            _write_chain(p2, host="mac", events=self._sample_events())

            # 3a. Swap staging DB leaf between exclusive create and sqlite3.connect during live ingest.
            db_stage = root / "stage_swap.sqlite3"
            with audit_index.AuditIndex(db_stage, scope="device", host="mac") as idx:
                idx.ingest_jsonl_file(p1)
                decoy_stage = root / "decoy_stage.sqlite3"
                decoy_stage.write_bytes(b"")
                os.chmod(decoy_stage, 0o600)
                swapped_stage_path: list[Path] = []
                real_connect = sqlite3.connect

                def _swap_stage_connect(database: str, *args: Any, **kwargs: Any) -> sqlite3.Connection:
                    db_s = str(database)
                    if ".stage." in db_s:
                        # Extract path from file:// URI before '?'.
                        raw_p = Path(db_s.split("?", 1)[0].removeprefix("file://"))
                        os.replace(decoy_stage, raw_p)
                        swapped_stage_path.append(raw_p)
                    return real_connect(database, *args, **kwargs)

                with mock.patch.object(sqlite3, "connect", side_effect=_swap_stage_connect):
                    with self.assertRaises(audit_index.IndexFileSecurityError):
                        idx.ingest_jsonl_file(p2)

                # Live DB still has only seq 1, and swapped decoy leaf was NOT unlinked by cleanup!
                self.assertEqual(idx.query_fleet_status()[0]["last_seq"], 1)
                self.assertEqual(len(swapped_stage_path), 1)
                self.assertTrue(swapped_stage_path[0].exists())
                swapped_stage_path[0].unlink()

            # 3b. Swap rebuild staging temp file inside `after_build` hook -> refused, destination intact!
            db_pub_tmp = root / "pub_tmp_swap.sqlite3"
            audit_index.rebuild(db_pub_tmp, scope="device", host="mac", jsonl_files=[p1])
            orig_st = os.lstat(db_pub_tmp)
            decoy_pub = root / "decoy_pub.sqlite3"
            audit_index.rebuild(decoy_pub, scope="device", host="mac", jsonl_files=[p2])
            decoy_st = os.lstat(decoy_pub)
            swapped_tmp: list[Path] = []

            def _swap_tmp_hook(stage: str) -> None:
                if stage == "after_build":
                    tmps = [f for f in root.iterdir() if f.name.startswith(f".{db_pub_tmp.name}.rebuild.")]
                    self.assertEqual(len(tmps), 1)
                    os.replace(decoy_pub, tmps[0])
                    swapped_tmp.append(tmps[0])

            with self.assertRaises(audit_index.IndexFileSecurityError):
                audit_index.rebuild(
                    db_pub_tmp,
                    scope="device",
                    host="mac",
                    jsonl_files=[p2],
                    _publication_hook=_swap_tmp_hook,
                )
            cur_st = os.lstat(db_pub_tmp)
            self.assertEqual((cur_st.st_dev, cur_st.st_ino), (orig_st.st_dev, orig_st.st_ino))
            with audit_index.AuditIndex(db_pub_tmp, scope="device", host="mac", create=False, read_only=True) as chk:
                self.assertEqual(chk.query_fleet_status()[0]["last_seq"], 1)
            # Cleanup MUST NOT unlink the swapped decoy whose inode didn't match tmp_db_id.
            self.assertEqual(len(swapped_tmp), 1)
            self.assertTrue(swapped_tmp[0].exists())
            self.assertEqual(
                (os.lstat(swapped_tmp[0]).st_dev, os.lstat(swapped_tmp[0]).st_ino),
                (decoy_st.st_dev, decoy_st.st_ino),
            )
            swapped_tmp[0].unlink()

            # 3c. Swap destination leaf inside `after_build` hook -> refused, swapped destination preserved!
            db_pub_dst = root / "pub_dst_swap.sqlite3"
            audit_index.rebuild(db_pub_dst, scope="device", host="mac", jsonl_files=[p1])
            alt_dst = root / "alt_dst.sqlite3"
            audit_index.rebuild(alt_dst, scope="device", host="mac", jsonl_files=[p2])
            alt_st = os.lstat(alt_dst)

            def _swap_dst_hook(stage: str) -> None:
                if stage == "after_build":
                    os.replace(alt_dst, db_pub_dst)

            with self.assertRaises(audit_index.IndexFileSecurityError):
                audit_index.rebuild(
                    db_pub_dst,
                    scope="device",
                    host="mac",
                    jsonl_files=[p1],
                    _publication_hook=_swap_dst_hook,
                )
            dst_after = os.lstat(db_pub_dst)
            self.assertEqual((dst_after.st_dev, dst_after.st_ino), (alt_st.st_dev, alt_st.st_ino))
            with audit_index.AuditIndex(db_pub_dst, scope="device", host="mac", create=False, read_only=True) as chk:
                self.assertEqual(chk.query_fleet_status()[0]["last_seq"], 2)

            # 3d. Absent destination suddenly appears during `after_build` -> refused preserving new file!
            db_new_race = root / "new_race.sqlite3"

            def _appear_dst_hook(stage: str) -> None:
                if stage == "after_build":
                    db_new_race.write_bytes(b"unexpected-concurrent-file\n")
                    os.chmod(db_new_race, 0o600)

            with self.assertRaises(audit_index.IndexFileSecurityError):
                audit_index.rebuild(
                    db_new_race,
                    scope="device",
                    host="mac",
                    jsonl_files=[p1],
                    _publication_hook=_appear_dst_hook,
                )
            self.assertEqual(db_new_race.read_bytes(), b"unexpected-concurrent-file\n")

            # 3e. R3 Finding R1-5: Unlink-and-recreate staging leaf inside `after_build` with literal
            #     `b"wrong"` (mode 0600) MUST NOT recycle the pinned inode, MUST fail closed, and MUST
            #     preserve both the original destination and the recreated file!
            db_recycle = root / "pub_recycle.sqlite3"
            audit_index.rebuild(db_recycle, scope="device", host="mac", jsonl_files=[p1])
            orig_recycle_st = os.lstat(db_recycle)
            orig_recycle_bytes = db_recycle.read_bytes()
            recreated_paths: list[Path] = []

            def _unlink_recreate_tmp_hook(stage: str) -> None:
                if stage == "after_build":
                    tmps = [f for f in root.iterdir() if f.name.startswith(f".{db_recycle.name}.rebuild.")]
                    self.assertEqual(len(tmps), 1)
                    target_tmp = tmps[0]
                    target_tmp.unlink()
                    target_tmp.write_bytes(b"wrong")
                    os.chmod(target_tmp, 0o600)
                    recreated_paths.append(target_tmp)

            with self.assertRaises(audit_index.IndexFileSecurityError):
                audit_index.rebuild(
                    db_recycle,
                    scope="device",
                    host="mac",
                    jsonl_files=[p2],
                    _publication_hook=_unlink_recreate_tmp_hook,
                )
            cur_recycle_st = os.lstat(db_recycle)
            self.assertEqual(
                (cur_recycle_st.st_dev, cur_recycle_st.st_ino),
                (orig_recycle_st.st_dev, orig_recycle_st.st_ino),
            )
            self.assertEqual(db_recycle.read_bytes(), orig_recycle_bytes)
            with audit_index.AuditIndex(db_recycle, scope="device", host="mac", create=False, read_only=True) as chk:
                self.assertEqual(chk.query_fleet_status()[0]["last_seq"], 1)
            self.assertEqual(len(recreated_paths), 1)
            self.assertTrue(recreated_paths[0].exists())
            self.assertEqual(recreated_paths[0].read_bytes(), b"wrong")
            recreated_paths[0].unlink()

            # 3f. R3 Finding R1-5: Distinct-inode swap of rebuild staging leaf alongside an unrelated
            #     private `-journal` file MUST fail closed AND preserve BOTH decoy and its `-journal`!
            db_decoy_jrn = root / "pub_decoy_jrn.sqlite3"
            audit_index.rebuild(db_decoy_jrn, scope="device", host="mac", jsonl_files=[p1])
            decoy_jrn_src = root / "decoy_with_jrn.sqlite3"
            decoy_jrn_src.write_bytes(b"decoy-main-bytes\n")
            os.chmod(decoy_jrn_src, 0o600)
            swapped_with_jrn: list[Path] = []

            def _swap_tmp_and_add_journal_hook(stage: str) -> None:
                if stage == "after_build":
                    tmps = [f for f in root.iterdir() if f.name.startswith(f".{db_decoy_jrn.name}.rebuild.")]
                    self.assertEqual(len(tmps), 1)
                    os.replace(decoy_jrn_src, tmps[0])
                    decoy_jrn_file = Path(f"{tmps[0]}-journal")
                    decoy_jrn_file.write_bytes(b"unrelated-private-decoy-journal\n")
                    os.chmod(decoy_jrn_file, 0o600)
                    swapped_with_jrn.append(tmps[0])

            with self.assertRaises(audit_index.IndexFileSecurityError):
                audit_index.rebuild(
                    db_decoy_jrn,
                    scope="device",
                    host="mac",
                    jsonl_files=[p2],
                    _publication_hook=_swap_tmp_and_add_journal_hook,
                )
            self.assertEqual(len(swapped_with_jrn), 1)
            self.assertTrue(swapped_with_jrn[0].exists())
            self.assertEqual(swapped_with_jrn[0].read_bytes(), b"decoy-main-bytes\n")
            decoy_jrn_after = Path(f"{swapped_with_jrn[0]}-journal")
            self.assertTrue(decoy_jrn_after.exists())
            self.assertEqual(decoy_jrn_after.read_bytes(), b"unrelated-private-decoy-journal\n")
            decoy_jrn_after.unlink()
            swapped_with_jrn[0].unlink()

            # 3g. R3 Finding R1-5: Same lost-identity sidecar preservation in live `_private_staging_db`.
            db_live_jrn = root / "live_stage_decoy_jrn.sqlite3"
            with audit_index.AuditIndex(db_live_jrn, scope="device", host="mac") as idx:
                idx.ingest_jsonl_file(p1)
                live_decoy = root / "live_decoy_stage.sqlite3"
                live_decoy.write_bytes(b"live-decoy-bytes\n")
                os.chmod(live_decoy, 0o600)
                swapped_live: list[Path] = []
                real_connect_live = sqlite3.connect

                def _swap_live_stage_with_journal(database: str, *args: Any, **kwargs: Any) -> sqlite3.Connection:
                    db_s = str(database)
                    if ".stage." in db_s:
                        raw_p = Path(db_s.split("?", 1)[0].removeprefix("file://"))
                        os.replace(live_decoy, raw_p)
                        live_jrn = Path(f"{raw_p}-journal")
                        live_jrn.write_bytes(b"unrelated-live-stage-journal\n")
                        os.chmod(live_jrn, 0o600)
                        swapped_live.append(raw_p)
                    return real_connect_live(database, *args, **kwargs)

                with mock.patch.object(sqlite3, "connect", side_effect=_swap_live_stage_with_journal):
                    with self.assertRaises(audit_index.IndexFileSecurityError):
                        idx.ingest_jsonl_file(p2)

                self.assertEqual(len(swapped_live), 1)
                self.assertTrue(swapped_live[0].exists())
                self.assertEqual(swapped_live[0].read_bytes(), b"live-decoy-bytes\n")
                live_jrn_after = Path(f"{swapped_live[0]}-journal")
                self.assertTrue(live_jrn_after.exists())
                self.assertEqual(live_jrn_after.read_bytes(), b"unrelated-live-stage-journal\n")
                live_jrn_after.unlink()
                swapped_live[0].unlink()

    # R2 Finding #4 (P2 · New): Zero file descriptor leak across repeated staging/ingest/rebuild cycles.
    def test_no_file_descriptor_leak_across_repeated_ingest_and_rebuild_cycles(self) -> None:
        def _count_open_fds() -> int:
            for fd_dir in ("/proc/self/fd", "/dev/fd"):
                if os.path.isdir(fd_dir):
                    return len(os.listdir(fd_dir))
            probe = os.dup(0)
            os.close(probe)
            return probe

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            p = root / "mac.jsonl"
            _write_chain(p, host="mac", events=self._sample_events())
            rr = root / "report.jsonl"
            rr.write_text(
                json.dumps(
                    {
                        "row_type": "device_convergence",
                        "device": "mac",
                        "recorded_at": "2026-12-10T10:00:05Z",
                        "release": "release-1.0.0",
                        "converged_release": "release-1.0.0",
                        "converged_at": "2026-12-10T10:00:05Z",
                        "complete": True,
                        "schema_ceiling": 11,
                    }
                )
                + "\n",
                encoding="utf-8",
            )
            db = root / "fd_check.sqlite3"

            # Warm up 1 cycle to stabilize any lazy runtime state.
            with audit_index.AuditIndex(db, scope="device", host="mac") as idx:
                idx.ingest_jsonl_file(p)
                idx.ingest_report_rows_file(rr)
            audit_index.rebuild(db, scope="device", host="mac", jsonl_files=[p], report_row_files=[rr])

            baseline = _count_open_fds()
            for i in range(20):
                with audit_index.AuditIndex(db, scope="device", host="mac") as idx:
                    idx.ingest_jsonl_file(p)
                    idx.ingest_report_rows_file(rr)
                audit_index.rebuild(db, scope="device", host="mac", jsonl_files=[p], report_row_files=[rr])
                # Also exercise brand-new DB exclusive creation & deletion.
                fresh = root / f"fresh_{i}.sqlite3"
                with audit_index.AuditIndex(fresh, scope="device", host="mac") as fidx:
                    fidx.ingest_jsonl_file(p)
                fresh.unlink()
                for suffix in ("-wal", "-shm", "-journal"):
                    sc = Path(f"{fresh}{suffix}")
                    if sc.exists():
                        sc.unlink()

            after = _count_open_fds()
            self.assertEqual(after, baseline, msg=f"FD count grew from {baseline} to {after} across 20 cycles")

    # R2 Finding #5 (P2 · R1-7): Missing projection rows with intact tables detected on open, replay, and query.
    def test_missing_projection_row_detected_on_open_replay_and_query(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            p = root / "mac.jsonl"
            _write_chain(p, host="mac", events=self._sample_events())

            # 5a. Delete a `promise_outcomes` row with all tables & `audit_events` intact -> open refuses!
            db_open = root / "missing_proj_open.sqlite3"
            with audit_index.AuditIndex(db_open, scope="device", host="mac", journal_mode="DELETE") as idx:
                idx.ingest_jsonl_file(p)
            c = sqlite3.connect(str(db_open))
            c.execute("DELETE FROM promise_outcomes WHERE host = 'mac' AND seq = 2")
            c.commit()
            c.close()
            before_bytes = db_open.read_bytes()
            for ro_flag, cr_flag in ((True, False), (False, False), (False, True)):
                with self.assertRaises(audit_index.IndexVerificationError) as ctx:
                    audit_index.AuditIndex(
                        db_open, scope="device", host="mac", create=cr_flag, read_only=ro_flag
                    )
                self.assertIn("rebuild required", str(ctx.exception))
            self.assertEqual(db_open.read_bytes(), before_bytes)

            # 5b. Tamper projection row while AuditIndex is ALREADY open -> duplicate replay detects it!
            db_replay = root / "missing_proj_replay.sqlite3"
            with audit_index.AuditIndex(db_replay, scope="device", host="mac", journal_mode="WAL") as idx:
                idx.ingest_jsonl_file(p)
                c2 = sqlite3.connect(str(db_replay))
                c2.execute("DELETE FROM promise_outcomes WHERE host = 'mac' AND seq = 2")
                c2.commit()
                c2.close()
                with self.assertRaises(audit_index.IndexVerificationError) as ctx:
                    idx.ingest_jsonl_file(p)
                self.assertIn("rebuild required", str(ctx.exception))

            # 5c. Tamper projection row while read-only AuditIndex is ALREADY open -> query detects via data_version!
            db_query = root / "missing_proj_query.sqlite3"
            with audit_index.AuditIndex(db_query, scope="device", host="mac", journal_mode="WAL") as widx:
                widx.ingest_jsonl_file(p)
            with audit_index.AuditIndex(
                db_query, scope="device", host="mac", create=False, read_only=True
            ) as reader:
                self.assertEqual(reader.query_release_joins()[0]["promise_summary"]["total"], 1)
                c3 = sqlite3.connect(str(db_query))
                c3.execute("DELETE FROM promise_outcomes WHERE host = 'mac' AND seq = 2")
                c3.commit()
                c3.close()
                with self.assertRaises(audit_index.IndexVerificationError) as ctx:
                    reader.query_release_joins()
                self.assertIn("rebuild required", str(ctx.exception))

            # 5d. Rebuild cleanly repairs the damaged audit index and restores full queryability!
            audit_index.rebuild(db_open, scope="device", host="mac", jsonl_files=[p])
            with audit_index.AuditIndex(
                db_open, scope="device", host="mac", create=False, read_only=True
            ) as fixed:
                self.assertEqual(fixed.query_release_joins()[0]["promise_summary"]["total"], 1)

            # 5e. R3 Finding R1-7: Same-key, same-`h` projection payload drift (`outcome` mutated
            #     from `"repaired"` to `"error"` via another WAL connection while leaving `h` & keys
            #     intact) MUST be detected by: (a) open reader on next query, (b) open writer on
            #     duplicate replay, and (c) fresh reopen!
            db_drift = root / "payload_drift.sqlite3"
            with audit_index.AuditIndex(db_drift, scope="device", host="mac", journal_mode="WAL") as widx:
                widx.ingest_jsonl_file(p)
                with audit_index.AuditIndex(
                    db_drift, scope="device", host="mac", create=False, read_only=True
                ) as reader:
                    self.assertEqual(
                        reader.query_promise_joins()[0]["outcome"],
                        "repaired",
                    )
                    # External WAL writer mutates ONLY `promise_outcomes.outcome`, leaving `h` intact.
                    tc = sqlite3.connect(str(db_drift))
                    tc.execute(
                        "UPDATE promise_outcomes SET outcome = 'error' WHERE host = 'mac' AND seq = 2"
                    )
                    tc.commit()
                    tc.close()

                    # (a) Open reader detects drift on next query via PRAGMA data_version.
                    with self.assertRaises(audit_index.IndexVerificationError) as ctx_r:
                        reader.query_promise_joins()
                    self.assertIn("rebuild required", str(ctx_r.exception))

                # (b) Duplicate replay rejects as rebuild-required integrity error (never accepts as duplicate).
                with self.assertRaises(audit_index.IndexVerificationError) as ctx_w:
                    widx.ingest_jsonl_file(p)
                self.assertIn("rebuild required", str(ctx_w.exception))

            # (c) Fresh reopen (both read-only and read-write) fails closed requiring rebuild.
            for ro_flag, cr_flag in ((True, False), (False, False), (False, True)):
                with self.assertRaises(audit_index.IndexVerificationError) as ctx_o:
                    audit_index.AuditIndex(
                        db_drift, scope="device", host="mac", create=cr_flag, read_only=ro_flag
                    )
                self.assertIn("rebuild required", str(ctx_o.exception))

            # Nullable column drift (NULL -> non-NULL) is also caught on reopen & replay.
            tc_null = sqlite3.connect(str(db_drift))
            tc_null.execute(
                "UPDATE promise_outcomes SET outcome = 'repaired', blocked_by_interlock = 'tampered' "
                "WHERE host = 'mac' AND seq = 2"
            )
            tc_null.commit()
            tc_null.close()
            with self.assertRaises(audit_index.IndexVerificationError) as ctx_n:
                audit_index.AuditIndex(db_drift, scope="device", host="mac", create=False, read_only=True)
            self.assertIn("rebuild required", str(ctx_n.exception))

            # Rebuild cleanly repairs the drifted projection table.
            audit_index.rebuild(db_drift, scope="device", host="mac", jsonl_files=[p])
            with audit_index.AuditIndex(
                db_drift, scope="device", host="mac", create=False, read_only=True
            ) as fixed_drift:
                self.assertEqual(fixed_drift.query_promise_joins()[0]["outcome"], "repaired")

    # R2 Finding #6 (P2 · R1-9): Bounded conflict pagination, nested outcome cap, & unlocked sink pin verification.
    def test_bounded_conflict_pagination_nested_outcome_limit_and_unlocked_sink_pins(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            # Build a 5-host fleet where each host has 3 conflicting release stamps (15 total conflicts)
            # plus host-01 has a release with 20 promise_outcome rows.
            jsonl_paths: list[Path] = []
            for h_idx in range(1, 6):
                h_name = f"host-{h_idx:02d}"
                evs: list[tuple[str, dict[str, Any], str, int]] = []
                mono = 10
                for c_idx in range(1, 4):
                    rel_name = f"release-conf-{c_idx}"
                    evs.append(
                        (
                            "release_decision",
                            {
                                "release": rel_name,
                                "release_sha256": f"sha256:{h_idx:02d}{c_idx:02d}" + "a" * 60,
                                "goal_sha256": H_GOAL_1,
                                "projection_sha256": H_PROJ_1,
                                "verdict": "pass",
                            },
                            f"2026-12-10T10:{c_idx:02d}:01Z",
                            mono,
                        )
                    )
                    mono += 10
                    evs.append(
                        (
                            "release_decision",
                            {
                                "release": rel_name,
                                "release_sha256": f"sha256:{h_idx:02d}{c_idx:02d}" + "b" * 60,
                                "goal_sha256": H_GOAL_2,
                                "projection_sha256": H_PROJ_2,
                                "verdict": "pass",
                            },
                            f"2026-12-10T10:{c_idx:02d}:02Z",
                            mono,
                        )
                    )
                    mono += 10
                if h_idx == 1:
                    evs.append(
                        (
                            "release_decision",
                            {
                                "release": "release-many",
                                "release_sha256": H_REL_1,
                                "goal_sha256": H_GOAL_1,
                                "projection_sha256": H_PROJ_1,
                                "verdict": "pass",
                            },
                            "2026-12-10T11:00:00Z",
                            mono,
                        )
                    )
                    mono += 10
                    for po_i in range(1, 21):
                        evs.append(
                            (
                                "promise_outcome",
                                {
                                    "release": "release-many",
                                    "domain": "linux-systemd-services",
                                    "bundle": "edge",
                                    "entry": f"unit-{po_i:02d}.service",
                                    "mode": "enforce",
                                    "outcome": "repaired" if po_i % 2 == 0 else "success",
                                },
                                f"2026-12-10T11:00:{po_i:02d}Z",
                                mono,
                            )
                        )
                        mono += 10
                jp = root / f"{h_name}.jsonl"
                _write_chain(jp, host=h_name, events=evs)
                jsonl_paths.append(jp)

            db = root / "fleet_bounds.sqlite3"
            audit_index.rebuild(db, scope="fleet", jsonl_files=jsonl_paths)

            with audit_index.AuditIndex(db, scope="fleet", create=False, read_only=True) as idx:
                # 6a. Single-host page only checks conflicts for keys on that page (never fleet-wide scan).
                seen_keys: list[set[tuple[str, str, str]] | None] = []
                orig_conflicts = idx._conflicting_release_stamps

                def _spy_conflicts(*args: Any, **kwargs: Any) -> set[tuple[str, str, str]]:
                    seen_keys.append(set(kwargs["keys"]) if kwargs.get("keys") is not None else None)
                    return orig_conflicts(*args, **kwargs)

                with mock.patch.object(idx, "_conflicting_release_stamps", side_effect=_spy_conflicts):
                    page_h3 = idx.query_release_joins(host="host-03", limit=1, offset=0)
                self.assertEqual(len(page_h3), 1)
                self.assertTrue(page_h3[0]["release_digest_conflict"])
                self.assertEqual(seen_keys, [{("host-03", "tendcf", "release-conf-1")}])

                # 6b. SQL-filtered and SQL-paginated `ambiguous_release_stamps` across 5 hosts (15 conflicts).
                unl_h3 = idx.query_unlinked_events(host="host-03", limit=2, offset=1)
                self.assertEqual(
                    [(c["host"], c["release"]) for c in unl_h3["ambiguous_release_stamps"]],
                    [("host-03", "release-conf-2"), ("host-03", "release-conf-3")],
                )
                unl_fleet_page = idx.query_unlinked_events(limit=3, offset=4)
                self.assertEqual(
                    [(c["host"], c["release"]) for c in unl_fleet_page["ambiguous_release_stamps"]],
                    [
                        ("host-02", "release-conf-2"),
                        ("host-02", "release-conf-3"),
                        ("host-03", "release-conf-1"),
                    ],
                )

                # 6c. Bounded nested outcome history per release with exact SQL promise_summary.
                rel_cap = idx.query_release_joins(host="host-01", release="release-many", outcome_limit=5)
                self.assertEqual(len(rel_cap), 1)
                self.assertEqual(len(rel_cap[0]["promise_outcomes"]), 5)
                self.assertTrue(rel_cap[0]["promise_outcomes_truncated"])
                self.assertEqual(rel_cap[0]["promise_outcomes_limit"], 5)
                self.assertEqual(rel_cap[0]["promise_summary"]["total"], 20)
                self.assertEqual(rel_cap[0]["promise_summary"]["by_outcome"], {"repaired": 10, "success": 10})

                rel_zero = idx.query_release_joins(host="host-01", release="release-many", outcome_limit=0)
                self.assertEqual(rel_zero[0]["promise_outcomes"], [])
                self.assertTrue(rel_zero[0]["promise_outcomes_truncated"])
                self.assertEqual(rel_zero[0]["promise_summary"]["total"], 20)

                rel_full = idx.query_release_joins(host="host-01", release="release-many", outcome_limit=20)
                self.assertEqual(len(rel_full[0]["promise_outcomes"]), 20)
                self.assertFalse(rel_full[0]["promise_outcomes_truncated"])

            # CLI `--outcome-limit` works on `--mode release`.
            cmd_base = [sys.executable, "-I", "-S", str(AUDIT_INDEX_TOOL)]
            p_lim = subprocess.run(
                [
                    *cmd_base,
                    "query-joins",
                    "--db",
                    str(db),
                    "--mode",
                    "release",
                    "--host",
                    "host-01",
                    "--release",
                    "release-many",
                    "--outcome-limit",
                    "4",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(p_lim.returncode, 0, msg=p_lim.stderr)
            cli_rel = json.loads(p_lim.stdout)
            self.assertEqual(len(cli_rel[0]["promise_outcomes"]), 4)
            self.assertTrue(cli_rel[0]["promise_outcomes_truncated"])
            self.assertEqual(cli_rel[0]["promise_summary"]["total"], 20)

            # 6d. Sink `recovered_partials/` pin validation runs AFTER `.sink.lock` release (concurrent ingest unblocked).
            sink_root = root / "sink_pins"
            sink = audit_log.AuditSink(sink_root, expected_host="mac", expected_src="tendcf")
            ev_day1 = root / "day1.jsonl"
            ev_day2 = root / "day2.jsonl"
            _write_chain(ev_day1, host="mac", events=self._sample_events()[:1])
            _write_chain(ev_day2, host="mac", events=self._sample_events())
            day1_line = ev_day1.read_bytes()
            day2_only_line = ev_day2.read_bytes().splitlines(keepends=True)[1]

            # Ingest seq 1 on day 1, then simulate a crash-truncated partial tail on day 1 so
            # AuditSink creates a real `recovered_partials/` pin file on the next ingest!
            r_d1 = sink.ingest_batch(day1_line, receive_ts="2026-12-10T10:00:00Z")
            self.assertEqual(r_d1.accepted, 1)
            day1_file = sink.stream_dir / "2026-12-10.jsonl"
            with open(day1_file, "ab") as fh:
                fh.write(b'{"partial_crash_tail": true')  # no trailing newline!
            # Next ingest recovers the partial line, writes a pin file in recovered_partials/, and appends seq 2 on day 2.
            r_d2 = sink.ingest_batch(day2_only_line, receive_ts="2026-12-11T10:00:00Z")
            self.assertEqual(r_d2.accepted, 1)
            rp_dir = sink.stream_dir / audit_log.RECOVERED_PARTIALS_DIR
            self.assertTrue(rp_dir.is_dir() and len(list(rp_dir.iterdir())) >= 1)

            # Prove `.sink.lock` is released BEFORE pin validation & streaming by running a concurrent sink ingest!
            ev_day3 = root / "day3.jsonl"
            _write_chain(
                ev_day3,
                host="mac",
                events=[
                    *self._sample_events(),
                    (
                        "heartbeat",
                        {
                            "running_release": "release-1.0.0",
                            "goal_sha256": H_GOAL_1,
                            "projection_sha256": H_PROJ_1,
                            "converged": True,
                        },
                        "2026-12-12T10:00:03Z",
                        300,
                    ),
                ],
            )
            day3_only_line = ev_day3.read_bytes().splitlines(keepends=True)[2]
            sink_append_done = threading.Event()
            sink_append_err: list[BaseException] = []

            def _concurrent_sink_ingest() -> None:
                def _worker() -> None:
                    try:
                        sink.ingest_batch(day3_only_line, receive_ts="2026-12-12T10:00:00Z")
                    except BaseException as exc:  # noqa: BLE001  Capture worker failures for the parent test.
                        sink_append_err.append(exc)
                    finally:
                        sink_append_done.set()

                t = threading.Thread(target=_worker)
                t.start()
                self.assertTrue(sink_append_done.wait(timeout=3.0))
                t.join(timeout=3.0)

            sink_db = root / "sink_pins.sqlite3"
            with audit_index.AuditIndex(sink_db, scope="device", host="mac") as sidx:
                ing1 = sidx.ingest_sink_stream(
                    sink.stream_dir, _after_lock_release_hook=_concurrent_sink_ingest
                )
                self.assertEqual(sink_append_err, [])
                self.assertEqual((ing1.inserted, ing1.last_seq), (2, 2))
                # Second ingest picks up seq 3 appended concurrently on day 3.
                ing2 = sidx.ingest_sink_stream(sink.stream_dir)
                self.assertEqual((ing2.inserted, ing2.duplicates, ing2.last_seq), (1, 2, 3))

            # Tampering with a recovered_partials pin file is still detected fail-closed!
            pin_file = next(rp_dir.iterdir())
            pin_file.write_bytes(b'{"corrupt": true}\n')
            with audit_index.AuditIndex(root / "sink_pins_bad.sqlite3", scope="device", host="mac") as bidx:
                with self.assertRaises(audit_index.IndexVerificationError):
                    bidx.ingest_sink_stream(sink.stream_dir)

    # R3 Finding R1-9: Bounded conflict digests, bounded linked consents (full-history status), and SQL latest coverage.
    def test_r3_bounded_conflict_digests_linked_consents_and_sql_latest_coverage(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)

            # 1. 300 distinct digest triples on one ambiguous release stamp.
            ambig_events: list[tuple[str, dict[str, Any], str, int]] = []
            for i in range(300):
                ambig_events.append(
                    (
                        "release_decision",
                        {
                            "release": "release-ambig-300",
                            "release_sha256": f"sha256:{i:064x}",
                            "goal_sha256": H_GOAL_1,
                            "projection_sha256": H_PROJ_1,
                            "verdict": "pass",
                        },
                        f"2026-12-10T10:{i // 60:02d}:{i % 60:02d}Z",
                        (i + 1) * 10,
                    )
                )
            p_ambig = root / "ambig300.jsonl"
            _write_chain(p_ambig, host="mac", events=ambig_events)
            db_ambig = root / "ambig300.sqlite3"
            audit_index.rebuild(db_ambig, scope="device", host="mac", jsonl_files=[p_ambig])

            with audit_index.AuditIndex(db_ambig, scope="device", host="mac", create=False, read_only=True) as idx:
                unl_default = idx.query_unlinked_events(limit=1)
                self.assertEqual(len(unl_default["ambiguous_release_stamps"]), 1)
                st0 = unl_default["ambiguous_release_stamps"][0]
                self.assertEqual(len(st0["distinct_digests"]), audit_index.DEFAULT_MAX_CONFLICT_DIGESTS)
                self.assertEqual(st0["total_distinct_digests"], 300)
                self.assertTrue(st0["digests_truncated"])
                self.assertEqual(st0["distinct_digests_limit"], audit_index.DEFAULT_MAX_CONFLICT_DIGESTS)

                unl_10 = idx.query_unlinked_events(limit=1, conflict_digest_limit=10)
                st10 = unl_10["ambiguous_release_stamps"][0]
                self.assertEqual(len(st10["distinct_digests"]), 10)
                self.assertEqual(st10["total_distinct_digests"], 300)
                self.assertTrue(st10["digests_truncated"])
                self.assertEqual(st10["distinct_digests_limit"], 10)

                unl_zero = idx.query_unlinked_events(limit=1, conflict_digest_limit=0)
                st0_zero = unl_zero["ambiguous_release_stamps"][0]
                self.assertEqual(st0_zero["distinct_digests"], [])
                self.assertEqual(st0_zero["total_distinct_digests"], 300)
                self.assertTrue(st0_zero["digests_truncated"])

                snap = idx.export_canonical_snapshot()
                st_full = snap["unlinked"]["ambiguous_release_stamps"][0]
                self.assertEqual(len(st_full["distinct_digests"]), 300)
                self.assertEqual(st_full["total_distinct_digests"], 300)
                self.assertFalse(st_full["digests_truncated"])

            # CLI `--conflict-digest-limit` works on `--mode unlinked` and fails closed on other modes.
            cmd_base = [sys.executable, "-I", "-S", str(AUDIT_INDEX_TOOL)]
            p_cli_cdl = subprocess.run(
                [
                    *cmd_base,
                    "query-joins",
                    "--db",
                    str(db_ambig),
                    "--scope",
                    "device",
                    "--pinned-host",
                    "mac",
                    "--mode",
                    "unlinked",
                    "--limit",
                    "1",
                    "--conflict-digest-limit",
                    "7",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(p_cli_cdl.returncode, 0, msg=p_cli_cdl.stderr)
            cli_unl = json.loads(p_cli_cdl.stdout)
            self.assertEqual(len(cli_unl["ambiguous_release_stamps"][0]["distinct_digests"]), 7)
            self.assertEqual(cli_unl["ambiguous_release_stamps"][0]["total_distinct_digests"], 300)
            self.assertTrue(cli_unl["ambiguous_release_stamps"][0]["digests_truncated"])

            for bad_mode in ("release", "promise"):
                p_bad = subprocess.run(
                    [
                        *cmd_base,
                        "query-joins",
                        "--db",
                        str(db_ambig),
                        "--scope",
                        "device",
                        "--pinned-host",
                        "mac",
                        "--mode",
                        bad_mode,
                        "--conflict-digest-limit",
                        "7",
                    ],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertNotEqual(p_bad.returncode, 0)
                self.assertEqual(p_bad.stdout, "")

            # 2. 80 linked witnessed consents where #1..79 are target-bound `accept` and #80 is
            #    target-unbound `withdraw`, plus 50 historical `domain_coverage` revisions across 2 domains.
            consent_events: list[tuple[str, dict[str, Any], str, int]] = [
                (
                    "release_decision",
                    {
                        "release": "release-consents",
                        "release_sha256": H_REL_1,
                        "goal_sha256": H_GOAL_1,
                        "projection_sha256": H_PROJ_1,
                        "verdict": "pass",
                    },
                    "2026-12-10T10:00:00Z",
                    10,
                ),
                (
                    "promise_outcome",
                    {
                        "release": "release-consents",
                        "domain": "linux-systemd-services",
                        "bundle": "edge",
                        "entry": "caddy.service",
                        "mode": "enforce",
                        "outcome": "repaired",
                    },
                    "2026-12-10T10:00:01Z",
                    20,
                ),
            ]
            bound_witnesses: list[dict[str, Any]] = []
            unbound_witnesses: list[dict[str, Any]] = []
            for idx_c in range(1, 81):
                is_last = idx_c == 80
                verdict = "withdraw" if is_last else "accept"
                rec, dec_sha = _make_per_change_approval(
                    proposed_sha256=H_GOAL_1,
                    verdict=verdict,
                    ceremony_class="ordinary",
                    approval_seq=idx_c,
                )
                if is_last:
                    unbound_witnesses.append(rec)
                else:
                    bound_witnesses.append(rec)
                ts_c = f"2026-12-10T10:{(idx_c + 1) // 60:02d}:{(idx_c + 1) % 60:02d}Z"
                consent_events.append(
                    (
                        "consent_decision",
                        {
                            "verdict": verdict,
                            "key_id": OWNER_KEY,
                            "decided_at": ts_c,
                            "decision_sha256": dec_sha,
                            "ceremony_class": "ordinary",
                        },
                        ts_c,
                        20 + idx_c * 10,
                    )
                )

            p_cons = root / "consents80.jsonl"
            _write_chain(p_cons, host="mac", events=consent_events)
            w_bound_file = root / "witnesses_bound.jsonl"
            w_bound_file.write_text(
                "".join(json.dumps(r, sort_keys=True) + "\n" for r in bound_witnesses),
                encoding="utf-8",
            )
            w_unbound_file = root / "witnesses_unbound.jsonl"
            w_unbound_file.write_text(
                "".join(json.dumps(r, sort_keys=True) + "\n" for r in unbound_witnesses),
                encoding="utf-8",
            )

            cov_rows_file = root / "coverage_50.jsonl"
            cov_lines: list[str] = []
            for rev in range(1, 26):
                for dom in ("linux-systemd-services", "packages"):
                    cov_lines.append(
                        json.dumps(
                            {
                                "row_type": "domain_coverage",
                                "device": "mac",
                                "recorded_at": f"2026-12-10T11:00:{rev:02d}Z",
                                "release": "release-consents",
                                "domain": dom,
                                "managed": rev,
                                "not_yet_migrated": 25 - rev,
                                "deliberately_unmanaged": 1,
                                "extra_scan": "complete",
                                "extra_entries": 0,
                                "two_writers": 0,
                                "unmet_absence": 0,
                            },
                            sort_keys=True,
                        )
                        + "\n"
                    )
            cov_rows_file.write_text("".join(cov_lines), encoding="utf-8")

            db_cons = root / "consents_cov.sqlite3"
            with audit_index.AuditIndex(db_cons, scope="device", host="mac") as cidx:
                cidx.ingest_jsonl_file(p_cons)
                cidx.ingest_approval_records_file(
                    w_bound_file, host="mac", src="tendcf", expected_target_key_id=HOST_KEY_MAC
                )
                cidx.ingest_approval_records_file(
                    w_unbound_file, host="mac", src="tendcf", expected_target_key_id=None
                )
                cidx.ingest_report_rows_file(cov_rows_file)

            with audit_index.AuditIndex(db_cons, scope="device", host="mac", create=False, read_only=True) as ridx:
                # Default consent cap (64) preserves full-history status (`withdrawn`, target_unbound) from #80!
                rj_def = ridx.query_release_joins(host="mac", release="release-consents")[0]
                self.assertEqual(len(rj_def["consent_decisions"]), audit_index.DEFAULT_MAX_CONSENTS_PER_RELEASE)
                self.assertEqual(rj_def["consent_count"], 80)
                self.assertTrue(rj_def["consents_truncated"])
                self.assertEqual(rj_def["consent_decisions_limit"], audit_index.DEFAULT_MAX_CONSENTS_PER_RELEASE)
                self.assertEqual(rj_def["consent_status"], "withdrawn")
                self.assertEqual(rj_def["consent_verification"], "digest_correlated_target_unbound")

                # Custom cap (5) and zero cap (0) also preserve full-history status!
                rj_5 = ridx.query_release_joins(host="mac", release="release-consents", consent_limit=5)[0]
                self.assertEqual(len(rj_5["consent_decisions"]), 5)
                self.assertEqual(rj_5["consent_count"], 80)
                self.assertTrue(rj_5["consents_truncated"])
                self.assertEqual(rj_5["consent_status"], "withdrawn")
                self.assertEqual(rj_5["consent_verification"], "digest_correlated_target_unbound")

                rj_0 = ridx.query_release_joins(host="mac", release="release-consents", consent_limit=0)[0]
                self.assertEqual(rj_0["consent_decisions"], [])
                self.assertEqual(rj_0["consent_count"], 80)
                self.assertTrue(rj_0["consents_truncated"])
                self.assertEqual(rj_0["consent_status"], "withdrawn")
                self.assertEqual(rj_0["consent_verification"], "digest_correlated_target_unbound")

                # Promise joins also cap linked consents with accurate count and full-history status.
                pj_5 = ridx.query_promise_joins(host="mac", release="release-consents", consent_limit=5)[0]
                self.assertEqual(len(pj_5["consent_decisions"]), 5)
                self.assertEqual(pj_5["consent_count"], 80)
                self.assertTrue(pj_5["consents_truncated"])
                self.assertEqual(pj_5["consent_status"], "withdrawn")
                self.assertEqual(pj_5["consent_verification"], "digest_correlated_target_unbound")

                # `export_canonical_snapshot()` keeps all 80 consents untruncated.
                full_snap = ridx.export_canonical_snapshot()
                self.assertEqual(len(full_snap["release_joins"][0]["consent_decisions"]), 80)
                self.assertEqual(full_snap["release_joins"][0]["consent_count"], 80)
                self.assertFalse(full_snap["release_joins"][0]["consents_truncated"])

                # Multi-revision domain coverage: SQL window query returns ONLY the 2 latest rows (never 50)!
                self.assertEqual(
                    [(c["domain"], c["managed"], c["recorded_at"]) for c in rj_def["domain_coverage"]],
                    [
                        ("linux-systemd-services", 25, "2026-12-10T11:00:25Z"),
                        ("packages", 25, "2026-12-10T11:00:25Z"),
                    ],
                )
                assert ridx._conn is not None
                raw_sql_rows = ridx._conn.execute(
                    """
                    SELECT domain, managed
                    FROM (
                        SELECT domain, managed,
                               ROW_NUMBER() OVER (
                                   PARTITION BY domain
                                   ORDER BY recorded_at_utc DESC, row_sha256 DESC
                               ) AS rn
                        FROM domain_coverage_rows
                        WHERE host = ? AND release = ?
                    )
                    WHERE rn = 1
                    ORDER BY domain ASC
                    """,
                    ("mac", "release-consents"),
                ).fetchall()
                self.assertEqual(len(raw_sql_rows), 2)
                self.assertEqual(
                    ridx._conn.execute("SELECT COUNT(*) FROM domain_coverage_rows").fetchone()[0], 50
                )

            # CLI `--consent-limit` works on `--mode release`.
            p_cli_cl = subprocess.run(
                [
                    *cmd_base,
                    "query-joins",
                    "--db",
                    str(db_cons),
                    "--scope",
                    "device",
                    "--pinned-host",
                    "mac",
                    "--mode",
                    "release",
                    "--release",
                    "release-consents",
                    "--consent-limit",
                    "6",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(p_cli_cl.returncode, 0, msg=p_cli_cl.stderr)
            cli_cons = json.loads(p_cli_cl.stdout)
            self.assertEqual(len(cli_cons[0]["consent_decisions"]), 6)
            self.assertEqual(cli_cons[0]["consent_count"], 80)
            self.assertTrue(cli_cons[0]["consents_truncated"])
            self.assertEqual(cli_cons[0]["consent_status"], "withdrawn")
            self.assertEqual(cli_cons[0]["consent_verification"], "digest_correlated_target_unbound")

    def test_r4_in_place_external_schema_mutation_and_intact_leaf_foreign_journal_preserved(self) -> None:
        """PR #223 Astra R4 regressions:
        1. P1 R1-1: external non-cooperating writer mutating the existing destination DB in-place
           (same inode) during `after_build` to `notes(42)` must be refused before retiring
           journals or replacing, preserving `notes(42)` intact.
        2. P1 R1-5: unrelated `0600` `-journal` dropped beside an INTACT staging/rebuild leaf
           must never be treated as owned or deleted on failure in either `_private_staging_db`
           or `rebuild()`, and must refuse publication if present at `after_build`.
        """
        with tempfile.TemporaryDirectory(prefix="tendcf-audit-r4-") as td:
            root = Path(td)
            os.chmod(root, 0o700)
            src_log = root / "events.jsonl"
            _write_chain(
                src_log,
                host="mac",
                events=[
                    (
                        "release_decision",
                        {
                            "release": "rel-r4",
                            "release_sha256": H_REL_1,
                            "goal_sha256": H_GOAL_1,
                            "projection_sha256": H_PROJ_1,
                            "verdict": "pass",
                        },
                        "2026-12-10T10:00:00Z",
                        10,
                    )
                ],
            )

            # 1. P1 R1-1: External writer ignores advisory lock and commits schema change to
            #    notes(42) on the SAME inode during `after_build`.
            db_mut = root / "mutated.sqlite"
            audit_index.rebuild(db_mut, scope="device", host="mac", jsonl_files=[src_log])
            st_before = os.lstat(db_mut)

            def _mutate_dest_in_place(stage: str) -> None:
                if stage != "after_build":
                    return
                ext = sqlite3.connect(str(db_mut), isolation_level=None)
                try:
                    ext.execute("PRAGMA foreign_keys = OFF")
                    tables = [
                        r[0]
                        for r in ext.execute(
                            "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"
                        ).fetchall()
                    ]
                    for tname in tables:
                        ext.execute(f'DROP TABLE "{tname}"')
                    ext.execute("CREATE TABLE notes (val INTEGER NOT NULL)")
                    ext.execute("INSERT INTO notes (val) VALUES (42)")
                finally:
                    ext.close()

            with self.assertRaises(audit_index.IndexFileSecurityError):
                audit_index.rebuild(
                    db_mut,
                    scope="device",
                    host="mac",
                    jsonl_files=[src_log],
                    _publication_hook=_mutate_dest_in_place,
                )

            st_after = os.lstat(db_mut)
            self.assertEqual((st_after.st_dev, st_after.st_ino), (st_before.st_dev, st_before.st_ino))
            verify_conn = sqlite3.connect(db_mut.as_uri() + "?mode=ro", uri=True)
            try:
                rows = verify_conn.execute("SELECT val FROM notes").fetchall()
                self.assertEqual(rows, [(42,)])
            finally:
                verify_conn.close()

            # 2a. P1 R1-5 (live `_private_staging_db`): intact staging leaf + unrelated `0600`
            #     `-journal` + raised source error -> leaf removed, unrelated `-journal` preserved!
            stage_dir = root / "stage_only"
            stage_dir.mkdir(mode=0o700)
            foreign_journal_path: Path | None = None
            sentinel = b"UNRELATED-FOREIGN-JOURNAL-BYTES-LIVE"
            with self.assertRaisesRegex(RuntimeError, "simulated-source-error"):
                with audit_index._private_staging_db(
                    stage_dir, "r4live", "CREATE TABLE t (x INTEGER)"
                ):
                    leaves = [p for p in stage_dir.iterdir() if p.name.startswith(".r4live.stage.")]
                    self.assertEqual(len(leaves), 1)
                    foreign_journal_path = stage_dir / f"{leaves[0].name}-journal"
                    foreign_journal_path.write_bytes(sentinel)
                    os.chmod(foreign_journal_path, 0o600)
                    raise RuntimeError("simulated-source-error")
            assert foreign_journal_path is not None
            self.assertTrue(foreign_journal_path.exists())
            self.assertEqual(foreign_journal_path.read_bytes(), sentinel)
            remaining = [p.name for p in stage_dir.iterdir()]
            self.assertEqual(remaining, [foreign_journal_path.name])

            # 2b. P1 R1-5 (`rebuild()` source error): intact temp leaf + unrelated `0600`
            #     `-journal` + second missing source file -> temp leaf removed, `-journal` preserved!
            reb_err_dir = root / "reb_err"
            reb_err_dir.mkdir(mode=0o700)
            db_reb_err = reb_err_dir / "idx.sqlite"
            audit_index.rebuild(db_reb_err, scope="device", host="mac", jsonl_files=[src_log])
            missing_log = root / "does-not-exist.jsonl"
            sentinel_reb = b"UNRELATED-FOREIGN-JOURNAL-BYTES-REBUILD-ERR"
            created_reb_journal: list[Path] = []
            orig_ingest = audit_index.AuditIndex.ingest_jsonl_file

            def _inject_journal_then_ingest(self_idx: Any, path: Path) -> Any:
                if path == missing_log:
                    jpath = self_idx.db_path.parent / f"{self_idx.db_path.name}-journal"
                    jpath.write_bytes(sentinel_reb)
                    os.chmod(jpath, 0o600)
                    created_reb_journal.append(jpath)
                return orig_ingest(self_idx, path)

            audit_index.AuditIndex.ingest_jsonl_file = _inject_journal_then_ingest  # type: ignore[method-assign]
            try:
                with self.assertRaises(audit_index.IndexFileSecurityError):
                    audit_index.rebuild(
                        db_reb_err,
                        scope="device",
                        host="mac",
                        jsonl_files=[src_log, missing_log],
                    )
            finally:
                audit_index.AuditIndex.ingest_jsonl_file = orig_ingest  # type: ignore[method-assign]

            self.assertEqual(len(created_reb_journal), 1)
            self.assertTrue(created_reb_journal[0].exists())
            self.assertEqual(created_reb_journal[0].read_bytes(), sentinel_reb)
            # No stray rebuild temp leaf remains.
            self.assertEqual(
                [p for p in reb_err_dir.iterdir() if ".rebuild." in p.name and not p.name.endswith("-journal")],
                [],
            )

            # 2c. P1 R1-5 (`rebuild()` after_build): intact temp leaf + unrelated `0600` `-journal`
            #     must refuse publication and preserve both destination and foreign `-journal`.
            reb_pub_dir = root / "reb_pub"
            reb_pub_dir.mkdir(mode=0o700)
            db_reb_pub = reb_pub_dir / "idx.sqlite"
            audit_index.rebuild(db_reb_pub, scope="device", host="mac", jsonl_files=[src_log])
            sentinel_pub = b"UNRELATED-FOREIGN-JOURNAL-BYTES-REBUILD-PUB"
            pub_journal: list[Path] = []

            def _drop_journal_at_after_build(stage: str) -> None:
                if stage != "after_build":
                    return
                temps = [
                    p
                    for p in reb_pub_dir.iterdir()
                    if p.name.startswith(".idx.sqlite.rebuild.") and not p.name.endswith("-journal")
                ]
                self.assertEqual(len(temps), 1)
                jp = reb_pub_dir / f"{temps[0].name}-journal"
                jp.write_bytes(sentinel_pub)
                os.chmod(jp, 0o600)
                pub_journal.append(jp)

            with self.assertRaises(audit_index.IndexFileSecurityError):
                audit_index.rebuild(
                    db_reb_pub,
                    scope="device",
                    host="mac",
                    jsonl_files=[src_log],
                    _publication_hook=_drop_journal_at_after_build,
                )
            self.assertEqual(len(pub_journal), 1)
            self.assertTrue(pub_journal[0].exists())
            self.assertEqual(pub_journal[0].read_bytes(), sentinel_pub)
            with audit_index.AuditIndex(db_reb_pub, scope="device", host="mac", create=False, read_only=True) as ridx:
                self.assertEqual(ridx.query_release_joins()[0]["release"], "rel-r4")

    def test_r5_post_retirement_sidecars_probe_temp_swap_and_constructor_journal_refusal(self) -> None:
        """R5 regressions: post-retirement dest sidecars (existing & absent), temp swap during final probe, and constructor foreign -journal checks + cleanup."""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            os.chmod(root, 0o700)
            src_log = root / "events.jsonl"
            _write_chain(
                src_log,
                host="mac",
                events=[
                    (
                        "release_decision",
                        {
                            "release": "rel-r5",
                            "release_sha256": H_REL_1,
                            "goal_sha256": H_GOAL_1,
                            "projection_sha256": H_PROJ_1,
                            "verdict": "pass",
                        },
                        "2026-12-10T10:00:00Z",
                        10,
                    )
                ],
            )

            # 1a. R1-1 (existing dest): external writer commits valid `device` WAL at after_retire_journals
            #     and exits before the final probe. Rebuilding to `fleet` must refuse so SQLite never replays
            #     the stale `device` WAL over a newly published `fleet` main DB.
            dir_wal = root / "post_retire_wal"
            dir_wal.mkdir(mode=0o700)
            db_wal = dir_wal / "idx.sqlite"
            audit_index.rebuild(db_wal, scope="device", host="mac", jsonl_files=[src_log])

            def _external_wal_writer(stage: str) -> None:
                if stage != "after_retire_journals":
                    return
                wal_path = Path(f"{db_wal}-wal")
                ext = sqlite3.connect(str(db_wal), isolation_level=None)
                try:
                    ext.execute("PRAGMA journal_mode = WAL")
                    ext.execute("PRAGMA wal_autocheckpoint = 0")
                    ext.execute("BEGIN IMMEDIATE")
                    # Mutate the page and restore 'device' so SQLite writes a real multi-KB WAL frame.
                    ext.execute("UPDATE index_meta SET value = 'fleet' WHERE key = 'scope'")
                    ext.execute("UPDATE index_meta SET value = 'device' WHERE key = 'scope'")
                    ext.execute("COMMIT")
                    wal_bytes = wal_path.read_bytes()
                    self.assertGreaterEqual(len(wal_bytes), 4096)
                finally:
                    ext.close()
                # Preserve the real WAL frame bytes if clean last-close auto-checkpointed them.
                if not wal_path.exists() or wal_path.stat().st_size == 0:
                    wal_path.write_bytes(wal_bytes)
                    os.chmod(wal_path, 0o600)

            with self.assertRaises(audit_index.IndexFileSecurityError):
                audit_index.rebuild(
                    db_wal,
                    scope="fleet",
                    jsonl_files=[src_log],
                    _publication_hook=_external_wal_writer,
                )
            self.assertTrue(Path(f"{db_wal}-wal").exists())
            self.assertGreaterEqual(Path(f"{db_wal}-wal").stat().st_size, 4096)
            with audit_index.AuditIndex(db_wal, scope="device", host="mac", create=False, read_only=True) as chk:
                self.assertEqual(chk.scope, "device")

            # 1b. R1-1 (absent dest): sidecar planted at after_retire_journals beside an absent destination
            #     must be refused before os.replace, leaving destination absent and sidecar untouched.
            dir_abs = root / "post_retire_absent"
            dir_abs.mkdir(mode=0o700)
            db_abs = dir_abs / "new.sqlite"
            abs_wal = Path(f"{db_abs}-wal")
            abs_wal_sentinel = b"FOREIGN-DEST-WAL-ABSENT"

            def _plant_absent_dest_wal(stage: str) -> None:
                if stage == "after_retire_journals":
                    abs_wal.write_bytes(abs_wal_sentinel)
                    os.chmod(abs_wal, 0o600)

            with self.assertRaises(audit_index.IndexFileSecurityError):
                audit_index.rebuild(
                    db_abs,
                    scope="fleet",
                    jsonl_files=[src_log],
                    _publication_hook=_plant_absent_dest_wal,
                )
            self.assertFalse(db_abs.exists())
            self.assertTrue(abs_wal.exists())
            self.assertEqual(abs_wal.read_bytes(), abs_wal_sentinel)

            # 2. Publication regression: swapping the temp leaf during the final destination probe
            #    must refuse before os.replace, never publish UNRELATED bytes, and leave the decoy untouched.
            dir_swap = root / "swap_during_probe"
            dir_swap.mkdir(mode=0o700)
            db_swap = dir_swap / "idx.sqlite"
            audit_index.rebuild(db_swap, scope="device", host="mac", jsonl_files=[src_log])
            orig_bytes = db_swap.read_bytes()
            swapped_decoy_paths: list[Path] = []
            probe_calls = 0
            orig_probe = audit_index._check_existing_replaceable_audit_index_in_dir

            def _swap_temp_on_final_probe(dir_fd: int, abs_db: Path, *, keep_pin_fd: bool) -> Any:
                nonlocal probe_calls
                probe_calls += 1
                res = orig_probe(dir_fd, abs_db, keep_pin_fd=keep_pin_fd)
                # Call 1 = pre-lock check, Call 2 = initial exclusive check, Call 3 = journal retire, Call 4 = final pre-replace probe.
                if not keep_pin_fd and probe_calls >= 4:
                    temps = [
                        p
                        for p in dir_swap.iterdir()
                        if p.name.startswith(".idx.sqlite.rebuild.") and not p.name.endswith("-journal")
                    ]
                    self.assertEqual(len(temps), 1)
                    decoy = dir_swap / "decoy.tmp"
                    decoy.write_bytes(b"UNRELATED")
                    os.chmod(decoy, 0o600)
                    os.replace(decoy, temps[0])
                    swapped_decoy_paths.append(temps[0])
                return res

            with mock.patch.object(
                audit_index,
                "_check_existing_replaceable_audit_index_in_dir",
                side_effect=_swap_temp_on_final_probe,
            ):
                with self.assertRaises(audit_index.IndexFileSecurityError):
                    audit_index.rebuild(db_swap, scope="fleet", jsonl_files=[src_log])

            self.assertEqual(len(swapped_decoy_paths), 1)
            self.assertEqual(db_swap.read_bytes(), orig_bytes)
            self.assertTrue(swapped_decoy_paths[0].exists())
            self.assertEqual(swapped_decoy_paths[0].read_bytes(), b"UNRELATED")

            # 3a. R1-5 (before sqlite3.connect): foreign 0600 -journal planted immediately after
            #     temp leaf creation must be refused, preserved byte-for-byte, and temp leaf cleaned up.
            dir_jopen = root / "journal_before_open"
            dir_jopen.mkdir(mode=0o700)
            db_jopen = dir_jopen / "idx.sqlite"
            jopen_sentinel = b"FOREIGN-0600-JOURNAL-BEFORE-OPEN"
            jopen_paths: list[Path] = []
            orig_create = audit_index._create_exclusive_private_file_pinned_in_dir

            def _plant_after_create(dir_fd: int, name: str, *, mode: int = 0o600) -> tuple[int, os.stat_result]:
                res = orig_create(dir_fd, name, mode=mode)
                if ".rebuild." in name:
                    jp = dir_jopen / f"{name}-journal"
                    jp.write_bytes(jopen_sentinel)
                    os.chmod(jp, 0o600)
                    jopen_paths.append(jp)
                return res

            with mock.patch.object(
                audit_index,
                "_create_exclusive_private_file_pinned_in_dir",
                side_effect=_plant_after_create,
            ):
                with self.assertRaises(audit_index.IndexFileSecurityError):
                    audit_index.rebuild(db_jopen, scope="fleet", jsonl_files=[src_log])

            self.assertEqual(len(jopen_paths), 1)
            self.assertTrue(jopen_paths[0].exists())
            self.assertEqual(jopen_paths[0].read_bytes(), jopen_sentinel)
            self.assertEqual(
                [p for p in dir_jopen.iterdir() if ".rebuild." in p.name and not p.name.endswith("-journal")],
                [],
            )

            # 3b. R1-5 (before DDL): foreign 0600 -journal planted right before _initialize_new_db
            #     must be refused, preserved byte-for-byte, and pinned temp leaf cleaned up.
            dir_jddl = root / "journal_before_ddl"
            dir_jddl.mkdir(mode=0o700)
            db_jddl = dir_jddl / "idx.sqlite"
            jddl_sentinel = b"FOREIGN-0600-JOURNAL-BEFORE-DDL"
            jddl_paths: list[Path] = []
            orig_init_new = audit_index.AuditIndex._initialize_new_db

            def _plant_before_ddl(self_idx: Any) -> None:
                jp = self_idx.db_path.parent / f"{self_idx.db_path.name}-journal"
                jp.write_bytes(jddl_sentinel)
                os.chmod(jp, 0o600)
                jddl_paths.append(jp)
                orig_init_new(self_idx)

            audit_index.AuditIndex._initialize_new_db = _plant_before_ddl  # type: ignore[method-assign]
            try:
                with self.assertRaises(audit_index.IndexFileSecurityError):
                    audit_index.rebuild(db_jddl, scope="fleet", jsonl_files=[src_log])
            finally:
                audit_index.AuditIndex._initialize_new_db = orig_init_new  # type: ignore[method-assign]

            self.assertEqual(len(jddl_paths), 1)
            self.assertTrue(jddl_paths[0].exists())
            self.assertEqual(jddl_paths[0].read_bytes(), jddl_sentinel)
            self.assertEqual(
                [p for p in dir_jddl.iterdir() if ".rebuild." in p.name and not p.name.endswith("-journal")],
                [],
            )

            # 3c. R1-5 (between DDL and BEGIN IMMEDIATE): foreign 0600 -journal planted after
            #     executescript and before BEGIN IMMEDIATE must be refused, preserved byte-for-byte,
            #     and pinned temp leaf cleaned up.
            dir_jbegin = root / "journal_before_begin"
            dir_jbegin.mkdir(mode=0o700)
            db_jbegin = dir_jbegin / "idx.sqlite"
            jbegin_sentinel = b"FOREIGN-0600-JOURNAL-BEFORE-BEGIN"
            jbegin_paths: list[Path] = []
            check_calls = 0
            orig_refuse_j = audit_index.AuditIndex._refuse_unexpected_sidecars_on_new_db

            def _plant_before_begin(self_idx: Any) -> None:
                nonlocal check_calls
                check_calls += 1
                if check_calls == 2:
                    jp = self_idx.db_path.parent / f"{self_idx.db_path.name}-journal"
                    jp.write_bytes(jbegin_sentinel)
                    os.chmod(jp, 0o600)
                    jbegin_paths.append(jp)
                orig_refuse_j(self_idx)

            audit_index.AuditIndex._refuse_unexpected_sidecars_on_new_db = _plant_before_begin  # type: ignore[method-assign]
            try:
                with self.assertRaises(audit_index.IndexFileSecurityError):
                    audit_index.rebuild(db_jbegin, scope="fleet", jsonl_files=[src_log])
            finally:
                audit_index.AuditIndex._refuse_unexpected_sidecars_on_new_db = orig_refuse_j  # type: ignore[method-assign]

            self.assertEqual(len(jbegin_paths), 1)
            self.assertTrue(jbegin_paths[0].exists())
            self.assertEqual(jbegin_paths[0].read_bytes(), jbegin_sentinel)
            self.assertEqual(
                [p for p in dir_jbegin.iterdir() if ".rebuild." in p.name and not p.name.endswith("-journal")],
                [],
            )

            # 3d. R6 ordinary constructor guard: both WAL and DELETE new-DB constructors must refuse
            #     foreign 0600 -wal, -shm, and -journal files planted on entry to _initialize_new_db
            #     (preserving the foreign file byte-for-byte and cleaning up the newly created DB leaf).
            for jmode in ("WAL", "DELETE"):
                for suffix in ("-wal", "-shm", "-journal"):
                    sub = root / f"ord_{jmode.lower()}_{suffix.lstrip('-')}"
                    sub.mkdir(mode=0o700)
                    db_ord = sub / "idx.sqlite"
                    sentinel_ord = f"FOREIGN-0600-{jmode}{suffix}".encode("ascii")
                    planted: list[Path] = []
                    orig_init_ord = audit_index.AuditIndex._initialize_new_db

                    def _plant_on_init_entry(
                        self_idx: Any,
                        *,
                        _suffix: str = suffix,
                        _sent: bytes = sentinel_ord,
                        _planted: list[Path] = planted,
                        _orig: Any = orig_init_ord,
                    ) -> None:
                        sp = self_idx.db_path.parent / f"{self_idx.db_path.name}{_suffix}"
                        sp.write_bytes(_sent)
                        os.chmod(sp, 0o600)
                        _planted.append(sp)
                        _orig(self_idx)

                    audit_index.AuditIndex._initialize_new_db = _plant_on_init_entry  # type: ignore[method-assign]
                    try:
                        with self.assertRaises(audit_index.IndexFileSecurityError):
                            audit_index.AuditIndex(db_ord, scope="fleet", journal_mode=jmode, create=True)
                    finally:
                        audit_index.AuditIndex._initialize_new_db = orig_init_ord  # type: ignore[method-assign]

                    self.assertEqual(len(planted), 1)
                    self.assertTrue(planted[0].exists())
                    self.assertEqual(planted[0].read_bytes(), sentinel_ord)
                    self.assertFalse(db_ord.exists())


if __name__ == "__main__":
    unittest.main()
