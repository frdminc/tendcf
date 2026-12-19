"""Hermetic pure-stdlib tests for tools/monitor_views.py (Phase 3 Stage 9).

Runs cleanly under isolated stdlib-only:
    python3 -I -S -m unittest discover -s tests/audit -p "test_monitor_views.py" -v

Builds real verified Stage 7 SQLite indexes via `tools/audit_log.py` and
`tools/audit_index.py` across multiple synthetic devices and verifies:
  1. All five Stage 9 diagnostic views (`fleet_convergence_status`,
     `failing_and_blocked_promises`, `coverage_burndown`,
     `consent_and_refusal_trail`, `fleet_health_summary`) plus Paper 4
     Semantic Spacetime 5-value display halt classification.
  2. Strict read-only invariant: works against `0o444` databases (both WAL and
     DELETE journal modes) inside `0o555` directories with identical sha256,
     mtime, and zero created sidecars; sees live WAL commits when a writer is
     active; rejects writes via `?mode=ro` + `PRAGMA query_only = ON`.
  3. Domain invariants: `D16(c)` (`blocked_by_interlock` never counted as a
     promise error), `R3d` (`extra_scan != 'complete'` strictly preserves `NULL`
     vs `0` at row and aggregate levels), zero prose/secret leakage.
  4. Fail-closed error handling with typed `MonitorError` on missing,
     unreadable, symlinked (leaf/ancestor/sidecar), non-regular, empty,
     non-SQLite, corrupt, schema-version-mismatched, or R3d-violating DBs.
  5. Deterministic `python3 -I -S` CLI output for all 5 subcommands in both
     `json` and `table` formats.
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
MONITOR_TOOL = REPO_ROOT / "tools" / "monitor_views.py"


def _load_module(name: str, path: Path) -> Any:
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


audit_log = _load_module("_tendcf_test_audit_log_for_monitor", AUDIT_LOG_TOOL)
audit_index = _load_module("_tendcf_test_audit_index_for_monitor", AUDIT_INDEX_TOOL)
monitor_views = _load_module("_tendcf_test_monitor_views", MONITOR_TOOL)

H_REL_1 = "sha256:" + "1" * 64
H_GOAL_1 = "sha256:" + "2" * 64
H_PROJ_1 = "sha256:" + "3" * 64

H_REL_2 = "sha256:" + "4" * 64
H_GOAL_2 = "sha256:" + "5" * 64
H_PROJ_2 = "sha256:" + "6" * 64

H_REL_3 = "sha256:" + "7" * 64
H_GOAL_3 = "sha256:" + "8" * 64
H_PROJ_3 = "sha256:" + "9" * 64

H_REL_4 = "sha256:" + "a" * 64
H_GOAL_4 = "sha256:" + "b" * 64
H_PROJ_4 = "sha256:" + "c" * 64

H_REL_5 = "sha256:" + "d" * 64
H_GOAL_5 = "sha256:" + "e" * 64
H_PROJ_5 = "sha256:" + "f" * 64

H_BRIEF = "sha256:" + "0" * 63 + "1"

HOST_KEY_MAC = "ed25519:" + "a" * 64
HOST_KEY_PHONE = "ed25519:" + "b" * 64
HOST_KEY_EDGE = "ed25519:" + "c" * 64
OWNER_KEY = "ed25519:" + "d" * 64
COVERED_SIGNER = "ed25519:" + "e" * 64

NOW_UTC = "2026-12-18T15:00:00Z"


def _file_sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _make_per_change_approval(
    *,
    target_key: str,
    proposed_sha256: str,
    verdict: str = "accept",
    ceremony_class: str = "privileged",
    approval_seq: int = 1,
    signer: str = OWNER_KEY,
    refused: list[str] | None = None,
) -> tuple[dict[str, Any], str]:
    rec: dict[str, Any] = {
        "schema_version": 11,
        "record_kind": "per-change",
        "host": target_key,
        "signer": signer,
        "sig_alg": "ed25519",
        "proposed_sha256": proposed_sha256,
        "nonce": f"nonce-monitor-test-{approval_seq:04d}-abcdef012345",
        "approval_seq": approval_seq,
        "verdict": verdict,
        "ceremony_class": ceremony_class,
        "signature": f"sig-monitor-placeholder-{approval_seq}",
    }
    if verdict == "accept" and ceremony_class in ("privileged", "baseline"):
        rec["briefing_sha256"] = H_BRIEF
    if refused is not None:
        rec["refused"] = refused
    elif verdict == "reject":
        rec["refused"] = ["SECRET_REFUSED_PROSE_SHOULD_NEVER_LEAK"]
    digest = "sha256:" + hashlib.sha256(audit_log.jcs_dumps(rec)).hexdigest()
    return rec, digest


def _write_chain(
    path: Path,
    *,
    host: str,
    events: list[tuple[str, dict[str, Any], str, int]],
    src: str = "tendcf",
    boot_id: str = "boot-monitor-1",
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


def _write_jsonl_rows(path: Path, rows: list[dict[str, Any]]) -> None:
    path.write_bytes(b"".join(audit_log.jcs_dumps(r) + b"\n" for r in rows))


def _build_fleet_fixture(root: Path, *, journal_mode: str = "WAL") -> Path:
    """Build a realistic multi-device Stage 7 SQLite index exercising all Stage 9 views."""
    db_dir = root / "index"
    db_dir.mkdir(mode=0o700)
    db_path = db_dir / "fleet.sqlite"

    # Approval records (v11 witnesses)
    app_mac_accept, dec_mac_accept = _make_per_change_approval(
        target_key=HOST_KEY_MAC,
        proposed_sha256=H_GOAL_1,
        verdict="accept",
        ceremony_class="privileged",
        approval_seq=1,
    )
    app_phone_reject, dec_phone_reject = _make_per_change_approval(
        target_key=HOST_KEY_PHONE,
        proposed_sha256=H_GOAL_2,
        verdict="reject",
        ceremony_class="privileged",
        approval_seq=2,
        refused=["PROSE_SENSITIVE_HUNK_MARKER_XYZ"],
    )
    app_phone_accept_for_revoke, dec_phone_accept_for_revoke = _make_per_change_approval(
        target_key=HOST_KEY_PHONE,
        proposed_sha256=H_GOAL_3,
        verdict="accept",
        ceremony_class="ordinary",
        approval_seq=3,
    )
    app_phone_withdraw, dec_phone_withdraw = _make_per_change_approval(
        target_key=HOST_KEY_PHONE,
        proposed_sha256=H_GOAL_3,
        verdict="withdraw",
        ceremony_class="ordinary",
        approval_seq=4,
    )

    # 1. mac-workstation: healthy, converged on target release 2026-12-18-002
    mac_jsonl = root / "mac.jsonl"
    _write_chain(
        mac_jsonl,
        host="mac-workstation",
        events=[
            (
                "consent_decision",
                {
                    "verdict": "accept",
                    "key_id": OWNER_KEY,
                    "decided_at": "2026-12-18T14:40:00Z",
                    "decision_sha256": dec_mac_accept,
                    "ceremony_class": "privileged",
                },
                "2026-12-18T14:40:01Z",
                1000,
            ),
            (
                "release_decision",
                {
                    "release": "2026-12-18-002",
                    "release_sha256": H_REL_1,
                    "goal_sha256": H_GOAL_1,
                    "projection_sha256": H_PROJ_1,
                    "verdict": "pass",
                    "validator_version": "2026-12-18-001",
                },
                "2026-12-18T14:41:00Z",
                2000,
            ),
            (
                "promise_outcome",
                {
                    "release": "2026-12-18-002",
                    "domain": "services",
                    "bundle": "core-daemons",
                    "entry": "com.example.sync",
                    "mode": "enforce",
                    "outcome": "success",
                },
                "2026-12-18T14:42:00Z",
                3000,
            ),
            (
                "promise_outcome",
                {
                    "release": "2026-12-18-002",
                    "domain": "packages",
                    "bundle": "base-cli",
                    "entry": "git",
                    "mode": "audit",
                    "outcome": "compliant",
                },
                "2026-12-18T14:42:10Z",
                3100,
            ),
            (
                "heartbeat",
                {
                    "running_release": "2026-12-18-002",
                    "goal_sha256": H_GOAL_1,
                    "projection_sha256": H_PROJ_1,
                    "converged": True,
                    "unshipped_count": 0,
                },
                "2026-12-18T14:45:00Z",
                4000,
            ),
        ],
    )

    # 2. phone-pixel: incomplete convergence, interlock-blocked + error + noncompliant,
    #    refused release, held (fail) release, and revoked (accept -> withdraw) release
    phone_jsonl = root / "phone.jsonl"
    _write_chain(
        phone_jsonl,
        host="phone-pixel",
        events=[
            # Refused release with witnessed reject
            (
                "consent_decision",
                {
                    "verdict": "reject",
                    "key_id": OWNER_KEY,
                    "decided_at": "2026-12-18T13:00:00Z",
                    "decision_sha256": dec_phone_reject,
                    "ceremony_class": "privileged",
                },
                "2026-12-18T13:00:01Z",
                1000,
            ),
            (
                "release_decision",
                {
                    "release": "2026-12-18-001",
                    "release_sha256": H_REL_2,
                    "goal_sha256": H_GOAL_2,
                    "projection_sha256": H_PROJ_2,
                    "verdict": "refused",
                },
                "2026-12-18T13:00:05Z",
                1100,
            ),
            # Held (validator fail) release
            (
                "release_decision",
                {
                    "release": "2026-12-18-001b",
                    "release_sha256": H_REL_4,
                    "goal_sha256": H_GOAL_4,
                    "projection_sha256": H_PROJ_4,
                    "verdict": "fail",
                },
                "2026-12-18T13:10:00Z",
                1200,
            ),
            # Revoked release (accept then withdraw)
            (
                "consent_decision",
                {
                    "verdict": "accept",
                    "key_id": OWNER_KEY,
                    "decided_at": "2026-12-18T13:20:00Z",
                    "decision_sha256": dec_phone_accept_for_revoke,
                    "ceremony_class": "ordinary",
                },
                "2026-12-18T13:20:01Z",
                1300,
            ),
            (
                "consent_decision",
                {
                    "verdict": "withdraw",
                    "key_id": OWNER_KEY,
                    "decided_at": "2026-12-18T13:25:00Z",
                    "decision_sha256": dec_phone_withdraw,
                    "ceremony_class": "ordinary",
                },
                "2026-12-18T13:25:01Z",
                1400,
            ),
            (
                "release_decision",
                {
                    "release": "2026-12-18-002",
                    "release_sha256": H_REL_3,
                    "goal_sha256": H_GOAL_3,
                    "projection_sha256": H_PROJ_3,
                    "verdict": "refused",
                },
                "2026-12-18T13:26:00Z",
                1500,
            ),
            # Passing release for promise tests
            (
                "release_decision",
                {
                    "release": "2026-12-18-002-run",
                    "release_sha256": H_REL_5,
                    "goal_sha256": H_GOAL_5,
                    "projection_sha256": H_PROJ_5,
                    "verdict": "pass",
                },
                "2026-12-18T14:00:00Z",
                2000,
            ),
            # Interlock-blocked promises (D16(c): NEVER counted as errors!)
            (
                "promise_outcome",
                {
                    "release": "2026-12-18-002-run",
                    "domain": "firewall",
                    "bundle": "vpn-lockdown",
                    "entry": "wg0-killswitch",
                    "mode": "enforce",
                    "outcome": "n-a",
                    "blocked_by_interlock": "vpn-authenticated",
                },
                "2026-12-18T14:01:00Z",
                2100,
            ),
            (
                "promise_outcome",
                {
                    "release": "2026-12-18-002-run",
                    "domain": "firewall",
                    "bundle": "vpn-lockdown",
                    "entry": "dns-strict",
                    "mode": "enforce",
                    "outcome": "n-a",
                    "blocked_by_interlock": "vpn-authenticated",
                },
                "2026-12-18T14:01:05Z",
                2200,
            ),
            # Even if outcome=='error' when blocked_by_interlock is set, D16(c) says not an error!
            (
                "promise_outcome",
                {
                    "release": "2026-12-18-002-run",
                    "domain": "firewall",
                    "bundle": "vpn-lockdown",
                    "entry": "egress-drop",
                    "mode": "enforce",
                    "outcome": "error",
                    "blocked_by_interlock": "vpn-authenticated",
                },
                "2026-12-18T14:01:10Z",
                2300,
            ),
            # Real unblocked error
            (
                "promise_outcome",
                {
                    "release": "2026-12-18-002-run",
                    "domain": "services",
                    "bundle": "shizuku-bridge",
                    "entry": "shizuku.service",
                    "mode": "enforce",
                    "outcome": "error",
                },
                "2026-12-18T14:02:00Z",
                2400,
            ),
            # Real unblocked audit noncompliant
            (
                "promise_outcome",
                {
                    "release": "2026-12-18-002-run",
                    "domain": "packages",
                    "bundle": "android-apks",
                    "entry": "org.example.app",
                    "mode": "audit",
                    "outcome": "noncompliant",
                },
                "2026-12-18T14:03:00Z",
                2500,
            ),
            # Unblocked n-a (not failing and not blocked -> must be excluded from failing/blocked view)
            (
                "promise_outcome",
                {
                    "release": "2026-12-18-002-run",
                    "domain": "services",
                    "bundle": "optional-skip",
                    "entry": "unused.unit",
                    "mode": "enforce",
                    "outcome": "n-a",
                },
                "2026-12-18T14:03:30Z",
                2600,
            ),
        ],
    )

    # 3. linux-edge: stale release + stale age + pending_unconsented pass + unwitnessed reject
    edge_jsonl = root / "edge.jsonl"
    unwit_digest = "sha256:" + "9" * 63 + "0"
    _write_chain(
        edge_jsonl,
        host="linux-edge",
        events=[
            (
                "release_decision",
                {
                    "release": "2026-12-10-001",
                    "release_sha256": H_REL_1,
                    "goal_sha256": H_GOAL_5,
                    "projection_sha256": H_PROJ_1,
                    "verdict": "pass",
                },
                "2026-12-10T10:00:00Z",
                1000,
            ),
            (
                "consent_decision",
                {
                    "verdict": "reject",
                    "key_id": OWNER_KEY,
                    "decided_at": "2026-12-10T10:05:00Z",
                    "decision_sha256": unwit_digest,
                    "ceremony_class": "ordinary",
                },
                "2026-12-10T10:05:01Z",
                1100,
            ),
            (
                "heartbeat",
                {
                    "running_release": "2026-12-10-001",
                    "goal_sha256": H_GOAL_5,
                    "projection_sha256": H_PROJ_1,
                    "converged": True,
                    "unshipped_count": 3,
                },
                "2026-12-10T10:10:00Z",
                1200,
            ),
        ],
    )

    # 4. tablet-new: stream + heartbeat only, NO device_convergence_rows yet
    tablet_jsonl = root / "tablet.jsonl"
    _write_chain(
        tablet_jsonl,
        host="tablet-new",
        events=[
            (
                "heartbeat",
                {
                    "running_release": "2026-12-18-002",
                    "goal_sha256": H_GOAL_1,
                    "projection_sha256": H_PROJ_1,
                    "converged": False,
                    "unshipped_count": 1,
                },
                "2026-12-18T14:55:00Z",
                500,
            ),
        ],
    )

    # Report rows (domain_coverage + device_convergence)
    report_rows_path = root / "report_rows.jsonl"
    _write_jsonl_rows(
        report_rows_path,
        [
            # Historical mac-workstation services row (must be superseded by newer row below)
            {
                "row_type": "domain_coverage",
                "device": "mac-workstation",
                "recorded_at": "2026-12-17T10:00:00Z",
                "release": "2026-12-17-001",
                "domain": "services",
                "managed": 4,
                "not_yet_migrated": 10,
                "deliberately_unmanaged": 2,
                "extra_scan": "complete",
                "extra_entries": 9,
                "two_writers": 4,
                "unmet_absence": 3,
            },
            # Latest mac-workstation services row (complete scan with genuine 0 unmet_absence)
            {
                "row_type": "domain_coverage",
                "device": "mac-workstation",
                "recorded_at": "2026-12-18T14:46:00Z",
                "release": "2026-12-18-002",
                "domain": "services",
                "managed": 12,
                "not_yet_migrated": 3,
                "deliberately_unmanaged": 2,
                "extra_scan": "complete",
                "extra_entries": 2,
                "two_writers": 1,
                "unmet_absence": 0,
            },
            # phone-pixel services row (incomplete scan -> NULL counters per R3d)
            {
                "row_type": "domain_coverage",
                "device": "phone-pixel",
                "recorded_at": "2026-12-18T14:05:00Z",
                "release": "2026-12-18-002-run",
                "domain": "services",
                "managed": 5,
                "not_yet_migrated": 7,
                "deliberately_unmanaged": 1,
                "extra_scan": "incomplete",
            },
            # linux-edge packages row (not-run scan -> NULL counters per R3d)
            {
                "row_type": "domain_coverage",
                "device": "linux-edge",
                "recorded_at": "2026-12-10T10:15:00Z",
                "release": "2026-12-10-001",
                "domain": "packages",
                "managed": 20,
                "not_yet_migrated": 5,
                "deliberately_unmanaged": 4,
                "extra_scan": "not-run",
            },
            # Historical mac-workstation convergence (older -> superseded)
            {
                "row_type": "device_convergence",
                "device": "mac-workstation",
                "recorded_at": "2026-12-17T10:00:00Z",
                "release": "2026-12-17-001",
                "converged_release": "2026-12-17-001",
                "converged_at": "2026-12-17T09:59:00Z",
                "complete": True,
                "schema_ceiling": 10,
                "validator_version": "2026-12-17-001",
            },
            # Latest mac-workstation convergence (converged, fresh age = 900s)
            {
                "row_type": "device_convergence",
                "device": "mac-workstation",
                "recorded_at": "2026-12-18T14:46:00Z",
                "release": "2026-12-18-002",
                "converged_release": "2026-12-18-002",
                "converged_at": "2026-12-18T14:45:00Z",
                "complete": True,
                "schema_ceiling": 11,
                "validator_version": "2026-12-18-001",
            },
            # Latest phone-pixel convergence (complete=False -> incomplete)
            {
                "row_type": "device_convergence",
                "device": "phone-pixel",
                "recorded_at": "2026-12-18T14:06:00Z",
                "release": "2026-12-18-002-run",
                "converged_release": "2026-12-18-002-run",
                "converged_at": "2026-12-18T14:05:00Z",
                "complete": False,
                "schema_ceiling": 11,
                "validator_version": "2026-12-18-001",
            },
            # Latest linux-edge convergence (older release & old age, timezone offset tested too)
            {
                "row_type": "device_convergence",
                "device": "linux-edge",
                "recorded_at": "2026-12-10T12:15:00+02:00",
                "release": "2026-12-10-001",
                "converged_release": "2026-12-10-001",
                "converged_at": "2026-12-10T12:10:00+02:00",
                "complete": True,
                "schema_ceiling": 10,
                "validator_version": "2026-12-10-001",
            },
        ],
    )

    with audit_index.AuditIndex(db_path, scope="fleet", journal_mode=journal_mode) as idx:
        idx.ingest_jsonl_file(mac_jsonl)
        idx.ingest_jsonl_file(phone_jsonl)
        idx.ingest_jsonl_file(edge_jsonl)
        idx.ingest_jsonl_file(tablet_jsonl)
        idx.ingest_approval_record(
            app_mac_accept,
            host="mac-workstation",
            src="tendcf",
            expected_target_key_id=HOST_KEY_MAC,
        )
        idx.ingest_approval_record(
            app_phone_reject,
            host="phone-pixel",
            src="tendcf",
            expected_target_key_id=HOST_KEY_PHONE,
        )
        idx.ingest_approval_record(
            app_phone_accept_for_revoke,
            host="phone-pixel",
            src="tendcf",
            expected_target_key_id=HOST_KEY_PHONE,
        )
        idx.ingest_approval_record(
            app_phone_withdraw,
            host="phone-pixel",
            src="tendcf",
            expected_target_key_id=HOST_KEY_PHONE,
        )
        idx.ingest_report_rows_file(report_rows_path)

    return db_path


class TestStage9MonitorViews(unittest.TestCase):
    def test_fleet_convergence_status_and_lag_classification(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db_path = _build_fleet_fixture(Path(td))
            res = monitor_views.fleet_convergence_status(
                db_path,
                now_utc=NOW_UTC,
                lag_threshold_seconds=3600,
                target_release="2026-12-18-002",
            )
            self.assertEqual(res["view"], "fleet_convergence_status")
            self.assertEqual(res["total_devices"], 4)
            self.assertEqual(res["min_schema_ceiling"], 10)
            self.assertEqual(res["max_schema_ceiling"], 11)
            by_dev = {d["device"]: d for d in res["devices"]}
            self.assertEqual(
                list(by_dev.keys()),
                ["linux-edge", "mac-workstation", "phone-pixel", "tablet-new"],
            )

            mac = by_dev["mac-workstation"]
            self.assertEqual(mac["converged_release"], "2026-12-18-002")
            self.assertTrue(mac["complete"])
            self.assertEqual(mac["schema_ceiling"], 11)
            self.assertEqual(mac["convergence_age_seconds"], 900)
            self.assertFalse(mac["is_lagging"])
            self.assertEqual(mac["lag_status"], "converged")
            self.assertEqual(mac["lag_reasons"], [])

            phone = by_dev["phone-pixel"]
            self.assertFalse(phone["complete"])
            self.assertTrue(phone["is_lagging"])
            self.assertEqual(phone["lag_status"], "incomplete")
            self.assertIn("incomplete", phone["lag_reasons"])
            self.assertIn("stale_release", phone["lag_reasons"])

            edge = by_dev["linux-edge"]
            self.assertTrue(edge["complete"])
            self.assertEqual(edge["schema_ceiling"], 10)
            self.assertEqual(edge["converged_release"], "2026-12-10-001")
            # 2026-12-10T12:10:00+02:00 == 2026-12-10T10:10:00Z -> 8d 4h 50m = 708600s
            self.assertEqual(edge["convergence_age_seconds"], 708600)
            self.assertTrue(edge["is_lagging"])
            self.assertEqual(edge["lag_status"], "stale_release")
            self.assertEqual(edge["lag_reasons"], ["stale_release", "stale_age"])

            # Without target_release, linux-edge classifies as stale_age
            res_no_target = monitor_views.fleet_convergence_status(
                db_path,
                now_utc=NOW_UTC,
                lag_threshold_seconds=3600,
                device="linux-edge",
            )
            self.assertEqual(res_no_target["devices"][0]["lag_status"], "stale_age")
            self.assertEqual(res_no_target["devices"][0]["lag_reasons"], ["stale_age"])

            tablet = by_dev["tablet-new"]
            self.assertIsNone(tablet["converged_release"])
            self.assertIsNone(tablet["complete"])
            self.assertIsNone(tablet["schema_ceiling"])
            self.assertTrue(tablet["is_lagging"])
            self.assertEqual(tablet["lag_status"], "no_convergence_report")

            # Clock skew when now_utc is earlier than mac's converged_at (hold (a): never silently healthy)
            res_skew = monitor_views.fleet_convergence_status(
                db_path,
                now_utc="2026-12-18T14:40:00Z",
                device="mac-workstation",
            )
            mac_skew = res_skew["devices"][0]
            self.assertEqual(mac_skew["convergence_age_seconds"], -300)
            self.assertTrue(mac_skew["clock_skew"])
            self.assertEqual(mac_skew["lag_status"], "clock_skew")
            self.assertEqual(mac_skew["lag_reasons"], ["clock_skew"])
            self.assertTrue(mac_skew["is_lagging"])
            self.assertEqual(res_skew["counts"]["lagging"], 1)
            self.assertEqual(res_skew["counts"]["clock_skew"], 1)

    def test_failing_and_blocked_promises_never_conflates_interlock_with_error(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db_path = _build_fleet_fixture(Path(td))
            res = monitor_views.failing_and_blocked_promises(db_path)

            # Healthy success/compliant and unblocked n-a MUST NOT appear
            groups = {
                (g["device"], g["domain"], g["bundle"], g["outcome"]): g
                for g in res["groups"]
            }
            self.assertEqual(len(groups), 4)
            self.assertNotIn(("mac-workstation", "services", "core-daemons", "success"), groups)
            self.assertNotIn(("mac-workstation", "packages", "base-cli", "compliant"), groups)
            self.assertNotIn(("phone-pixel", "services", "optional-skip", "n-a"), groups)

            # D16(c): interlock-blocked n-a group -> 0 errors, 2 blocked
            blk_na = groups[("phone-pixel", "firewall", "vpn-lockdown", "n-a")]
            self.assertEqual(blk_na["category"], "blocked_by_interlock")
            self.assertEqual(blk_na["error_count"], 0)
            self.assertEqual(blk_na["unkept_count"], 0)
            self.assertEqual(blk_na["blocked_by_interlock_count"], 2)
            self.assertEqual(blk_na["interlocks"], ["vpn-authenticated"])

            # D16(c): even when outcome=='error' with blocked_by_interlock set -> 0 errors!
            blk_err = groups[("phone-pixel", "firewall", "vpn-lockdown", "error")]
            self.assertEqual(blk_err["category"], "blocked_by_interlock")
            self.assertEqual(blk_err["error_count"], 0)
            self.assertEqual(blk_err["unkept_count"], 0)
            self.assertEqual(blk_err["blocked_by_interlock_count"], 1)

            # Unblocked real error -> 1 error, 0 blocked
            real_err = groups[("phone-pixel", "services", "shizuku-bridge", "error")]
            self.assertEqual(real_err["category"], "error")
            self.assertEqual(real_err["error_count"], 1)
            self.assertEqual(real_err["blocked_by_interlock_count"], 0)

            # Unblocked audit noncompliant -> 1 noncompliant, 0 errors, 0 blocked
            real_nc = groups[("phone-pixel", "packages", "android-apks", "noncompliant")]
            self.assertEqual(real_nc["category"], "noncompliant")
            self.assertEqual(real_nc["error_count"], 0)
            self.assertEqual(real_nc["noncompliant_count"], 1)
            self.assertEqual(real_nc["unkept_count"], 1)
            self.assertEqual(real_nc["blocked_by_interlock_count"], 0)

            # Fleet totals strictly separate unkept from blocked_by_interlock
            self.assertEqual(
                res["totals"],
                {
                    "total_matching_events": 5,
                    "error_count": 1,
                    "noncompliant_count": 1,
                    "unkept_count": 2,
                    "blocked_by_interlock_count": 3,
                },
            )

    def test_coverage_burndown_strictly_preserves_null_vs_zero_per_r3d(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db_path = _build_fleet_fixture(Path(td))
            res = monitor_views.coverage_burndown(db_path)

            # Only latest row per (device, domain) returned (historical mac row excluded)
            self.assertEqual(res["total_pairs"], 3)
            by_key = {(r["device"], r["domain"]): r for r in res["rows"]}

            # Complete scan preserves exact integers including genuine 0
            mac_svc = by_key[("mac-workstation", "services")]
            self.assertEqual(mac_svc["release"], "2026-12-18-002")
            self.assertEqual(mac_svc["managed"], 12)
            self.assertEqual(mac_svc["not_yet_migrated"], 3)
            self.assertEqual(mac_svc["deliberately_unmanaged"], 2)
            self.assertEqual(mac_svc["managed_ratio"], 0.8)  # 12 / (12 + 3), excludes deliberately_unmanaged
            self.assertEqual(mac_svc["extra_scan"], "complete")
            self.assertEqual(mac_svc["extra_entries"], 2)
            self.assertEqual(mac_svc["two_writers"], 1)
            self.assertEqual(mac_svc["unmet_absence"], 0)
            self.assertIsNotNone(mac_svc["unmet_absence"])

            # Incomplete scan MUST strictly preserve None (NULL), never 0
            phone_svc = by_key[("phone-pixel", "services")]
            self.assertEqual(phone_svc["extra_scan"], "incomplete")
            self.assertIsNone(phone_svc["extra_entries"])
            self.assertIsNone(phone_svc["two_writers"])
            self.assertIsNone(phone_svc["unmet_absence"])

            # Not-run scan MUST strictly preserve None (NULL), never 0
            edge_pkg = by_key[("linux-edge", "packages")]
            self.assertEqual(edge_pkg["extra_scan"], "not-run")
            self.assertIsNone(edge_pkg["extra_entries"])
            self.assertIsNone(edge_pkg["two_writers"])
            self.assertIsNone(edge_pkg["unmet_absence"])

            # R3d aggregate: mixed complete/incomplete/not-run MUST NOT fabricate totals or 0
            tot = res["totals"]
            self.assertEqual(tot["managed"], 37)
            self.assertEqual(tot["not_yet_migrated"], 15)
            self.assertEqual(tot["deliberately_unmanaged"], 7)
            self.assertEqual(tot["extra_scan_counts"], {"complete": 1, "incomplete": 1, "not-run": 1})
            self.assertFalse(tot["all_scans_complete"])
            self.assertIsNone(tot["extra_entries"])
            self.assertIsNone(tot["two_writers"])
            self.assertIsNone(tot["unmet_absence"])

            # Scoped to mac-workstation where ALL scans are complete -> exact integer totals!
            mac_only = monitor_views.coverage_burndown(db_path, device="mac-workstation")
            self.assertTrue(mac_only["totals"]["all_scans_complete"])
            self.assertEqual(mac_only["totals"]["extra_entries"], 2)
            self.assertEqual(mac_only["totals"]["two_writers"], 1)
            self.assertEqual(mac_only["totals"]["unmet_absence"], 0)

    def test_consent_and_refusal_trail_and_no_prose_leakage(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db_path = _build_fleet_fixture(Path(td))
            res = monitor_views.consent_and_refusal_trail(db_path)

            counts = res["counts"]
            self.assertEqual(counts["total_releases"], 6)
            self.assertEqual(counts["consented"], 1)
            self.assertEqual(counts["refused"], 1)
            self.assertEqual(counts["held"], 1)
            self.assertEqual(counts["revoked"], 1)
            self.assertEqual(counts["pending_unconsented"], 2)
            self.assertEqual(counts["unwitnessed_consents"], 1)
            self.assertEqual(counts["unwitnessed_rejects"], 1)

            by_rel = {(r["device"], r["release"]): r for r in res["releases"]}
            self.assertEqual(by_rel[("mac-workstation", "2026-12-18-002")]["trail_status"], "consented")
            self.assertEqual(
                by_rel[("mac-workstation", "2026-12-18-002")]["consent_verification"],
                "digest_correlated_target_bound",
            )
            self.assertFalse(by_rel[("mac-workstation", "2026-12-18-002")]["signature_verified"])

            self.assertEqual(by_rel[("phone-pixel", "2026-12-18-001")]["trail_status"], "refused")
            self.assertEqual(by_rel[("phone-pixel", "2026-12-18-001b")]["trail_status"], "held")
            revoked = by_rel[("phone-pixel", "2026-12-18-002")]
            self.assertEqual(revoked["trail_status"], "revoked")
            self.assertEqual(revoked["consent_count"], 2)
            self.assertEqual(revoked["latest_consent_verdict"], "withdraw")

            pending_edge = by_rel[("linux-edge", "2026-12-10-001")]
            self.assertEqual(pending_edge["trail_status"], "pending_unconsented")
            self.assertEqual(pending_edge["consent_verification"], "unwitnessed")

            # Unwitnessed consent surfaces honestly without fabricated joins
            self.assertEqual(len(res["unwitnessed_consents"]), 1)
            self.assertEqual(res["unwitnessed_consents"][0]["device"], "linux-edge")
            self.assertEqual(res["unwitnessed_consents"][0]["verdict"], "reject")

            # Actionable filter excludes consented releases
            actionable = monitor_views.consent_and_refusal_trail(db_path, include_consented=False)
            self.assertEqual(actionable["returned_releases"], 5)
            self.assertTrue(all(r["trail_status"] != "consented" for r in actionable["releases"]))

            # Zero prose leakage (approval_record.refused text never enters monitor output)
            serialized = monitor_views.format_json(res)
            self.assertNotIn("PROSE_SENSITIVE_HUNK_MARKER_XYZ", serialized)
            self.assertNotIn("SECRET_REFUSED_PROSE_SHOULD_NEVER_LEAK", serialized)

    def test_fleet_health_summary_and_semantic_spacetime_halt_classes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            db_path = _build_fleet_fixture(root)
            summary = monitor_views.fleet_health_summary(
                db_path,
                now_utc=NOW_UTC,
                lag_threshold_seconds=3600,
                target_release="2026-12-18-002",
                item_limit=2,
            )
            self.assertEqual(summary["view"], "fleet_health_summary")
            self.assertTrue(summary["monitor_read_only"])
            self.assertEqual(summary["index"]["index_scope"], "fleet")
            self.assertEqual(summary["index"]["index_schema_version"], "1")
            # Has held release + stale_release -> needs-release (higher priority than needs-owner)
            self.assertEqual(summary["display_halt_class"], "needs-release")
            self.assertIn(summary["display_halt_class"], monitor_views.VALID_HALT_CLASSES)

            # Bounded item_limit works while preserving exact totals
            self.assertEqual(summary["fleet_convergence"]["total_devices"], 4)
            self.assertEqual(len(summary["fleet_convergence"]["devices"]), 2)
            self.assertTrue(summary["fleet_convergence"]["truncated"])
            self.assertEqual(summary["promises"]["totals"]["error_count"], 1)
            self.assertEqual(summary["promises"]["totals"]["blocked_by_interlock_count"], 3)

            # Single-device view for mac-workstation: complete scan has two_writers=1, extra_entries=2
            # so multi-writer skew surfaces as needs-owner (never silently healthy)
            mac_summary = monitor_views.fleet_health_summary(
                db_path,
                now_utc=NOW_UTC,
                lag_threshold_seconds=3600,
                target_release="2026-12-18-002",
                device="mac-workstation",
            )
            self.assertEqual(mac_summary["display_halt_class"], "needs-owner")

            # Verify integrity halt class on equivocated release stamp
            equiv_dir = root / "equiv"
            equiv_dir.mkdir(mode=0o700)
            equiv_db = equiv_dir / "equiv.sqlite"
            equiv_jsonl = root / "equiv.jsonl"
            _write_chain(
                equiv_jsonl,
                host="equiv-host",
                events=[
                    (
                        "release_decision",
                        {
                            "release": "2026-12-18-009",
                            "release_sha256": H_REL_1,
                            "goal_sha256": H_GOAL_1,
                            "projection_sha256": H_PROJ_1,
                            "verdict": "pass",
                        },
                        "2026-12-18T14:00:00Z",
                        1000,
                    ),
                    (
                        "release_decision",
                        {
                            "release": "2026-12-18-009",
                            "release_sha256": H_REL_2,
                            "goal_sha256": H_GOAL_2,
                            "projection_sha256": H_PROJ_2,
                            "verdict": "pass",
                        },
                        "2026-12-18T14:01:00Z",
                        1100,
                    ),
                ],
            )
            with audit_index.AuditIndex(
                equiv_db, scope="device", host="equiv-host", src="tendcf"
            ) as idx:
                idx.ingest_jsonl_file(equiv_jsonl)
            equiv_sum = monitor_views.fleet_health_summary(equiv_db, now_utc=NOW_UTC)
            self.assertEqual(equiv_sum["index"]["index_scope"], "device")
            self.assertEqual(equiv_sum["index"]["pinned_host"], "equiv-host")
            self.assertEqual(equiv_sum["consent_and_refusals"]["ambiguous_release_stamp_count"], 1)
            self.assertEqual(equiv_sum["display_halt_class"], "integrity")

    def test_strict_readonly_0444_db_in_0555_dir_wal_and_delete(self) -> None:
        for jm in ("WAL", "DELETE"):
            with self.subTest(journal_mode=jm), tempfile.TemporaryDirectory() as td:
                root = Path(td)
                db_path = _build_fleet_fixture(root, journal_mode=jm)
                db_dir = db_path.parent

                before_files = sorted(p.name for p in db_dir.iterdir())
                before_sha = _file_sha256(db_path)
                before_mtime = os.lstat(db_path).st_mtime_ns

                os.chmod(db_path, 0o444)
                os.chmod(db_dir, 0o555)
                try:
                    with monitor_views.MonitorViews(db_path) as mon:
                        summary = mon.fleet_health_summary(now_utc=NOW_UTC)
                        conv = mon.fleet_convergence_status(now_utc=NOW_UTC)
                        prom = mon.failing_and_blocked_promises()
                        cov = mon.coverage_burndown()
                        cons = mon.consent_and_refusal_trail()

                        self.assertEqual(summary["fleet_convergence"]["total_devices"], 4)
                        self.assertEqual(conv["total_devices"], 4)
                        self.assertEqual(prom["totals"]["error_count"], 1)
                        self.assertEqual(cov["total_pairs"], 3)
                        self.assertEqual(cons["counts"]["total_releases"], 6)

                        # Direct write attempt must fail under query_only + mode=ro
                        assert mon._conn is not None
                        with self.assertRaises(sqlite3.OperationalError):
                            mon._conn.execute("DELETE FROM streams")

                    # Also run CLI under python3 -I -S against the 0o444/0o555 DB
                    proc = subprocess.run(
                        [
                            sys.executable,
                            "-I",
                            "-S",
                            str(MONITOR_TOOL),
                            "--db",
                            str(db_path),
                            "summary",
                            "--now-utc",
                            NOW_UTC,
                            "--format",
                            "json",
                        ],
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                    self.assertEqual(proc.returncode, 0, msg=proc.stderr)
                    parsed = json.loads(proc.stdout)
                    self.assertEqual(parsed["fleet_convergence"]["total_devices"], 4)

                    after_files = sorted(p.name for p in db_dir.iterdir())
                    after_sha = _file_sha256(db_path)
                    after_mtime = os.lstat(db_path).st_mtime_ns
                    self.assertEqual(after_files, before_files)
                    self.assertEqual(after_sha, before_sha)
                    self.assertEqual(after_mtime, before_mtime)
                finally:
                    os.chmod(db_dir, 0o700)
                    os.chmod(db_path, 0o600)

    def test_writable_wal_dir_creates_zero_sidecars_and_live_wal_writer_is_readable(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            db_path = _build_fleet_fixture(root, journal_mode="WAL")
            db_dir = db_path.parent

            # Cleanly closed WAL DB in writable 0o700 dir: MonitorViews creates ZERO sidecars!
            before_files = sorted(p.name for p in db_dir.iterdir())
            before_sha = _file_sha256(db_path)
            before_mtime = os.lstat(db_path).st_mtime_ns
            with monitor_views.MonitorViews(db_path) as mon:
                self.assertTrue(mon.is_immutable_mode)
                self.assertEqual(mon.fleet_convergence_status(now_utc=NOW_UTC)["total_devices"], 4)
            self.assertEqual(sorted(p.name for p in db_dir.iterdir()), before_files)
            self.assertEqual(_file_sha256(db_path), before_sha)
            self.assertEqual(os.lstat(db_path).st_mtime_ns, before_mtime)

            # Live WAL writer open with newly committed device: MonitorViews reads live WAL!
            extra_jsonl = root / "live_host.jsonl"
            _write_chain(
                extra_jsonl,
                host="live-wal-host",
                events=[
                    (
                        "heartbeat",
                        {
                            "running_release": "2026-12-18-002",
                            "goal_sha256": H_GOAL_1,
                            "projection_sha256": H_PROJ_1,
                            "converged": True,
                            "unshipped_count": 0,
                        },
                        "2026-12-18T14:58:00Z",
                        100,
                    )
                ],
            )
            with audit_index.AuditIndex(db_path, scope="fleet", journal_mode="WAL") as idx:
                idx.ingest_jsonl_file(extra_jsonl)
                with monitor_views.MonitorViews(db_path) as mon:
                    self.assertFalse(mon.is_immutable_mode)
                    conv = mon.fleet_convergence_status(now_utc=NOW_UTC)
                    self.assertEqual(conv["total_devices"], 5)
                    self.assertIn("live-wal-host", [d["device"] for d in conv["devices"]])

    def test_concurrent_mutation_under_immutable_mode_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            db_path = _build_fleet_fixture(root, journal_mode="WAL")
            with monitor_views.MonitorViews(db_path) as mon:
                self.assertTrue(mon.is_immutable_mode)
                # Simulate a writer appearing while immutable reader is held open
                wal_sidecar = db_path.parent / (db_path.name + "-wal")
                wal_sidecar.write_bytes(b"")
                try:
                    with self.assertRaises(monitor_views.MonitorCorruptionError):
                        mon.fleet_convergence_status(now_utc=NOW_UTC)
                finally:
                    wal_sidecar.unlink()

    def test_fail_closed_on_missing_symlink_corrupt_schema_and_r3d_violations(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            db_path = _build_fleet_fixture(root)

            # 1. Missing DB
            with self.assertRaises(monitor_views.MonitorPathError):
                monitor_views.MonitorViews(root / "does-not-exist.sqlite")

            # 2. Symlinked DB leaf
            sym_db = root / "link.sqlite"
            sym_db.symlink_to(db_path)
            with self.assertRaises(monitor_views.MonitorPathError):
                monitor_views.MonitorViews(sym_db)

            # 3. Symlinked ancestor directory
            sym_dir = root / "linkdir"
            sym_dir.symlink_to(db_path.parent)
            with self.assertRaises(monitor_views.MonitorPathError):
                monitor_views.MonitorViews(sym_dir / db_path.name)

            # 4. Symlinked -wal sidecar
            decoy = root / "decoy.wal"
            decoy.write_bytes(b"x")
            wal_sym = db_path.parent / (db_path.name + "-wal")
            wal_sym.symlink_to(decoy)
            try:
                with self.assertRaises(monitor_views.MonitorPathError):
                    monitor_views.MonitorViews(db_path)
            finally:
                wal_sym.unlink()

            # 5. Directory passed as DB
            with self.assertRaises(monitor_views.MonitorPathError):
                monitor_views.MonitorViews(db_path.parent)

            # 6. Empty 0-byte file
            empty_db = root / "empty.sqlite"
            empty_db.write_bytes(b"")
            with self.assertRaises(monitor_views.MonitorCorruptionError):
                monitor_views.MonitorViews(empty_db)

            # 7. Non-SQLite garbage file
            garbage_db = root / "garbage.sqlite"
            garbage_db.write_bytes(b"not a sqlite database at all" * 10)
            with self.assertRaises(monitor_views.MonitorCorruptionError):
                monitor_views.MonitorViews(garbage_db)

            # 8. Truncated / corrupt SQLite DB
            corrupt_db = root / "corrupt.sqlite"
            raw = bytearray(db_path.read_bytes())
            # Corrupt interior B-tree page while keeping 100-byte header intact
            for i in range(4096, min(len(raw), 8192)):
                raw[i] = 0xFF
            corrupt_db.write_bytes(bytes(raw))
            with self.assertRaises(monitor_views.MonitorCorruptionError):
                monitor_views.MonitorViews(corrupt_db)

            # 9. Unrelated SQLite DB (missing index_meta)
            unrelated_db = root / "unrelated.sqlite"
            c = sqlite3.connect(str(unrelated_db))
            c.execute("CREATE TABLE foo (id INT)")
            c.commit()
            c.close()
            with self.assertRaises(monitor_views.MonitorSchemaError):
                monitor_views.MonitorViews(unrelated_db)

            # 10. Schema-version mismatch
            bad_ver_db = root / "bad_ver.sqlite"
            bad_ver_db.write_bytes(db_path.read_bytes())
            c = sqlite3.connect(str(bad_ver_db))
            c.execute("UPDATE index_meta SET value = '99' WHERE key = 'schema_version'")
            c.commit()
            c.close()
            with self.assertRaises(monitor_views.MonitorSchemaError):
                monitor_views.MonitorViews(bad_ver_db)

            # 11. Missing required table
            missing_tbl_db = root / "missing_tbl.sqlite"
            missing_tbl_db.write_bytes(db_path.read_bytes())
            c = sqlite3.connect(str(missing_tbl_db))
            c.execute("DROP TABLE promise_outcomes")
            c.commit()
            c.close()
            with self.assertRaises(monitor_views.MonitorSchemaError):
                monitor_views.MonitorViews(missing_tbl_db)

            # 12. R3d violation in domain_coverage_rows (incomplete scan carrying fabricated 0)
            bad_r3d_db = root / "bad_r3d.sqlite"
            bad_r3d_db.write_bytes(db_path.read_bytes())
            c = sqlite3.connect(str(bad_r3d_db))
            c.execute(
                "UPDATE domain_coverage_rows SET extra_entries = 0 WHERE extra_scan = 'incomplete'"
            )
            c.commit()
            c.close()
            with self.assertRaises(monitor_views.MonitorCorruptionError):
                monitor_views.MonitorViews(bad_r3d_db)

            # 13. Unreadable DB file (0o000) when non-root
            if os.geteuid() != 0:
                unreadable_db = root / "unreadable.sqlite"
                unreadable_db.write_bytes(db_path.read_bytes())
                os.chmod(unreadable_db, 0o000)
                try:
                    with self.assertRaises(monitor_views.MonitorPathError):
                        monitor_views.MonitorViews(unreadable_db)
                finally:
                    os.chmod(unreadable_db, 0o600)

            # 14. Invalid caller inputs
            with monitor_views.MonitorViews(db_path) as mon:
                with self.assertRaises(monitor_views.MonitorInputError):
                    mon.fleet_convergence_status(now_utc="not-a-timestamp")
                with self.assertRaises(monitor_views.MonitorInputError):
                    mon.fleet_convergence_status(now_utc=NOW_UTC, lag_threshold_seconds=-1)
                with self.assertRaises(monitor_views.MonitorInputError):
                    mon.fleet_convergence_status(now_utc=NOW_UTC, limit=True)  # type: ignore[arg-type]

    def test_cli_all_subcommands_deterministic_json_and_table_under_isolated_python(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            db_path = _build_fleet_fixture(root)

            commands: list[tuple[str, list[str]]] = [
                ("summary", ["summary", "--now-utc", NOW_UTC, "--target-release", "2026-12-18-002"]),
                ("convergence", ["convergence", "--now-utc", NOW_UTC, "--target-release", "2026-12-18-002"]),
                ("promises", ["promises"]),
                ("coverage", ["coverage"]),
                ("consent", ["consent"]),
            ]

            for name, sub_argv in commands:
                for fmt in ("json", "table"):
                    with self.subTest(command=name, fmt=fmt):
                        cmd = [
                            sys.executable,
                            "-I",
                            "-S",
                            str(MONITOR_TOOL),
                            "--db",
                            str(db_path),
                            *sub_argv,
                            "--format",
                            fmt,
                        ]
                        run1 = subprocess.run(cmd, capture_output=True, text=True, check=False)
                        run2 = subprocess.run(cmd, capture_output=True, text=True, check=False)
                        self.assertEqual(run1.returncode, 0, msg=run1.stderr)
                        self.assertEqual(run2.returncode, 0, msg=run2.stderr)
                        # Strict byte-for-byte determinism
                        self.assertEqual(run1.stdout, run2.stdout)
                        if fmt == "json":
                            parsed = json.loads(run1.stdout)
                            self.assertIsInstance(parsed, dict)
                            if name == "coverage":
                                rows_by_dev = {r["device"]: r for r in parsed["rows"]}
                                self.assertIsNone(rows_by_dev["phone-pixel"]["extra_entries"])
                                self.assertEqual(rows_by_dev["mac-workstation"]["unmet_absence"], 0)
                        else:
                            self.assertTrue(len(run1.stdout.strip().splitlines()) >= 3)
                            if name == "coverage":
                                # Table output prints NULL explicitly for incomplete/not-run scans
                                self.assertIn("NULL", run1.stdout)
                                self.assertIn("incomplete", run1.stdout)

            # Fail-closed CLI exit code 1 on missing DB
            bad = subprocess.run(
                [
                    sys.executable,
                    "-I",
                    "-S",
                    str(MONITOR_TOOL),
                    "--db",
                    str(root / "missing.sqlite"),
                    "summary",
                    "--format",
                    "json",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(bad.returncode, 1)
            self.assertIn("MonitorPathError", bad.stderr)

    def test_empty_stage7_index_all_views_and_standalone_sql_definitions(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db_dir = Path(td) / "empty_idx"
            db_dir.mkdir(mode=0o700)
            db_path = db_dir / "empty.sqlite"
            with audit_index.AuditIndex(db_path, scope="fleet"):
                pass

            with monitor_views.MonitorViews(db_path) as mon:
                conv = mon.fleet_convergence_status(now_utc=NOW_UTC)
                self.assertEqual(conv["total_devices"], 0)
                self.assertEqual(conv["devices"], [])
                self.assertIsNone(conv["min_schema_ceiling"])

                prom = mon.failing_and_blocked_promises()
                self.assertEqual(prom["total_groups"], 0)
                self.assertEqual(prom["totals"]["error_count"], 0)
                self.assertEqual(prom["totals"]["blocked_by_interlock_count"], 0)

                cov = mon.coverage_burndown()
                self.assertEqual(cov["total_pairs"], 0)
                self.assertFalse(cov["totals"]["all_scans_complete"])
                self.assertIsNone(cov["totals"]["extra_entries"])
                self.assertIsNone(cov["totals"]["two_writers"])
                self.assertIsNone(cov["totals"]["unmet_absence"])

                cons = mon.consent_and_refusal_trail()
                self.assertEqual(cons["counts"]["total_releases"], 0)

                summ = mon.fleet_health_summary(now_utc=NOW_UTC)
                self.assertIsNone(summ["display_halt_class"])
                self.assertIn("(no rows)", monitor_views.format_table("convergence", conv))
                self.assertIn("(no rows)", monitor_views.format_table("promises", prom))
                self.assertIn("(no rows)", monitor_views.format_table("coverage", cov))
                self.assertIn("(no rows)", monitor_views.format_table("consent", cons))
                self.assertIn("healthy", monitor_views.format_table("summary", summ))

                # Every plain-SQL view in DIAGNOSTIC_VIEW_SQL executes directly under query_only=ON
                assert mon._conn is not None
                for view_name, sql in monitor_views.DIAGNOSTIC_VIEW_SQL.items():
                    with self.subTest(sql_view=view_name):
                        rows = mon._conn.execute(sql).fetchall()
                        self.assertEqual(rows, [])

    def test_pagination_and_filters_preserve_exact_totals(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db_path = _build_fleet_fixture(Path(td))
            with monitor_views.MonitorViews(db_path) as mon:
                # fleet_convergence_status pagination preserves fleet-wide counts
                c_page = mon.fleet_convergence_status(
                    now_utc=NOW_UTC, target_release="2026-12-18-002", limit=2, offset=1
                )
                self.assertEqual(c_page["total_devices"], 4)
                self.assertEqual(c_page["returned_devices"], 2)
                self.assertTrue(c_page["truncated"])
                self.assertEqual(c_page["counts"]["converged"], 1)
                self.assertEqual(c_page["counts"]["lagging"], 3)
                self.assertEqual(
                    [d["device"] for d in c_page["devices"]],
                    ["mac-workstation", "phone-pixel"],
                )

                # failing_and_blocked_promises pagination & filters
                p_page = mon.failing_and_blocked_promises(limit=2, offset=1)
                self.assertEqual(p_page["total_groups"], 4)
                self.assertEqual(p_page["returned_groups"], 2)
                self.assertTrue(p_page["truncated"])
                self.assertEqual(p_page["totals"]["error_count"], 1)
                self.assertEqual(p_page["totals"]["blocked_by_interlock_count"], 3)

                p_fw = mon.failing_and_blocked_promises(domain="firewall", bundle="vpn-lockdown")
                self.assertEqual(p_fw["total_groups"], 2)
                self.assertEqual(p_fw["totals"]["error_count"], 0)
                self.assertEqual(p_fw["totals"]["blocked_by_interlock_count"], 3)

                # coverage_burndown pagination preserves aggregate totals
                cov_page = mon.coverage_burndown(limit=1, offset=1)
                self.assertEqual(cov_page["total_pairs"], 3)
                self.assertEqual(cov_page["returned_pairs"], 1)
                self.assertTrue(cov_page["truncated"])
                self.assertEqual(cov_page["totals"]["managed"], 37)

                # consent_and_refusal_trail pagination preserves aggregate counts
                cons_page = mon.consent_and_refusal_trail(limit=2, offset=2)
                self.assertEqual(cons_page["counts"]["total_releases"], 6)
                self.assertEqual(cons_page["returned_releases"], 2)
                self.assertTrue(cons_page["releases_truncated"])

    def test_remaining_semantic_spacetime_halt_classes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)

            # 1. self-clearing: healthy device except unshipped_count > 0
            d1 = root / "sc"
            d1.mkdir(mode=0o700)
            db1 = d1 / "sc.sqlite"
            j1 = root / "sc.jsonl"
            r1 = root / "sc_rep.jsonl"
            app1, dec1 = _make_per_change_approval(
                target_key=HOST_KEY_MAC,
                proposed_sha256=H_GOAL_1,
                verdict="accept",
                ceremony_class="ordinary",
                approval_seq=10,
            )
            _write_chain(
                j1,
                host="sc-host",
                events=[
                    (
                        "consent_decision",
                        {
                            "verdict": "accept",
                            "key_id": OWNER_KEY,
                            "decided_at": "2026-12-18T14:40:00Z",
                            "decision_sha256": dec1,
                            "ceremony_class": "ordinary",
                        },
                        "2026-12-18T14:40:01Z",
                        100,
                    ),
                    (
                        "release_decision",
                        {
                            "release": "2026-12-18-002",
                            "release_sha256": H_REL_1,
                            "goal_sha256": H_GOAL_1,
                            "projection_sha256": H_PROJ_1,
                            "verdict": "pass",
                        },
                        "2026-12-18T14:41:00Z",
                        200,
                    ),
                    (
                        "heartbeat",
                        {
                            "running_release": "2026-12-18-002",
                            "goal_sha256": H_GOAL_1,
                            "projection_sha256": H_PROJ_1,
                            "converged": True,
                            "unshipped_count": 2,
                        },
                        "2026-12-18T14:45:00Z",
                        300,
                    ),
                ],
            )
            _write_jsonl_rows(
                r1,
                [
                    {
                        "row_type": "device_convergence",
                        "device": "sc-host",
                        "recorded_at": "2026-12-18T14:46:00Z",
                        "release": "2026-12-18-002",
                        "converged_release": "2026-12-18-002",
                        "converged_at": "2026-12-18T14:45:00Z",
                        "complete": True,
                        "schema_ceiling": 11,
                    }
                ],
            )
            with audit_index.AuditIndex(db1, scope="fleet") as idx:
                idx.ingest_jsonl_file(j1)
                idx.ingest_approval_record(app1, host="sc-host", src="tendcf")
                idx.ingest_report_rows_file(r1)
            self.assertEqual(
                monitor_views.fleet_health_summary(db1, now_utc=NOW_UTC)["display_halt_class"],
                "self-clearing",
            )

            # 2. needs-reconverge: consented device with stale convergence age
            self.assertEqual(
                monitor_views.fleet_health_summary(
                    db1, now_utc="2026-12-19T14:45:00Z", lag_threshold_seconds=3600
                )["display_halt_class"],
                "needs-reconverge",
            )

            # 3. needs-owner: pending unconsented pass release
            d2 = root / "no"
            d2.mkdir(mode=0o700)
            db2 = d2 / "no.sqlite"
            j2 = root / "no.jsonl"
            _write_chain(
                j2,
                host="owner-host",
                events=[
                    (
                        "release_decision",
                        {
                            "release": "2026-12-18-002",
                            "release_sha256": H_REL_1,
                            "goal_sha256": H_GOAL_1,
                            "projection_sha256": H_PROJ_1,
                            "verdict": "pass",
                        },
                        "2026-12-18T14:41:00Z",
                        200,
                    ),
                ],
            )
            with audit_index.AuditIndex(db2, scope="fleet") as idx:
                idx.ingest_jsonl_file(j2)
            self.assertEqual(
                monitor_views.fleet_health_summary(db2, now_utc=NOW_UTC)["display_halt_class"],
                "needs-owner",
            )

    def test_wal_without_shm_creates_zero_sidecars_in_writable_and_readonly_dirs(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            base_db = _build_fleet_fixture(root, journal_mode="WAL")

            # 1. Writable 0o700 dir with empty 0-byte `-wal` and NO `-shm`:
            #    must create ZERO `-shm` files and leave DB + `-wal` byte/mtime-identical.
            empty_wal_dir = root / "empty_wal"
            empty_wal_dir.mkdir(mode=0o700)
            empty_wal_db = empty_wal_dir / "fleet.sqlite"
            empty_wal_db.write_bytes(base_db.read_bytes())
            empty_wal_file = empty_wal_dir / "fleet.sqlite-wal"
            empty_wal_file.write_bytes(b"")

            before_files = sorted(p.name for p in empty_wal_dir.iterdir())
            before_db_sha = _file_sha256(empty_wal_db)
            before_db_mtime = os.lstat(empty_wal_db).st_mtime_ns
            before_wal_mtime = os.lstat(empty_wal_file).st_mtime_ns

            snap_path_ref: Path | None = None
            with monitor_views.MonitorViews(empty_wal_db) as mon:
                self.assertTrue(mon.is_snapshot_mode)
                self.assertFalse(mon.is_immutable_mode)
                assert mon._snapshot_dir is not None
                snap_path_ref = Path(mon._snapshot_dir.name)
                self.assertTrue(snap_path_ref.is_dir())
                conv = mon.fleet_convergence_status(now_utc=NOW_UTC)
                self.assertEqual(conv["total_devices"], 4)
                assert mon._conn is not None
                with self.assertRaises(sqlite3.OperationalError):
                    mon._conn.execute("DELETE FROM streams")

            assert snap_path_ref is not None
            self.assertFalse(snap_path_ref.exists())
            self.assertEqual(sorted(p.name for p in empty_wal_dir.iterdir()), before_files)
            self.assertEqual(_file_sha256(empty_wal_db), before_db_sha)
            self.assertEqual(os.lstat(empty_wal_db).st_mtime_ns, before_db_mtime)
            self.assertEqual(os.lstat(empty_wal_file).st_mtime_ns, before_wal_mtime)

            # 2. Non-empty `-wal` with committed uncheckpointed data and NO `-shm`:
            #    capture committed WAL bytes while live writer holds them uncheckpointed.
            extra_jsonl = root / "wal_only_host.jsonl"
            _write_chain(
                extra_jsonl,
                host="wal-only-host",
                events=[
                    (
                        "heartbeat",
                        {
                            "running_release": "2026-12-18-002",
                            "goal_sha256": H_GOAL_1,
                            "projection_sha256": H_PROJ_1,
                            "converged": True,
                            "unshipped_count": 0,
                        },
                        "2026-12-18T14:59:00Z",
                        100,
                    )
                ],
            )
            with audit_index.AuditIndex(base_db, scope="fleet", journal_mode="WAL") as idx:
                assert idx._conn is not None
                idx._conn.execute("PRAGMA wal_autocheckpoint = 0")
                idx.ingest_jsonl_file(extra_jsonl)
                src_db_bytes = base_db.read_bytes()
                src_wal_bytes = (base_db.parent / (base_db.name + "-wal")).read_bytes()
                src_shm_bytes = (base_db.parent / (base_db.name + "-shm")).read_bytes()
            self.assertGreater(len(src_wal_bytes), 0)

            ro_wal_dir = root / "ro_wal"
            ro_wal_dir.mkdir(mode=0o700)
            ro_wal_db = ro_wal_dir / "fleet.sqlite"
            ro_wal_file = ro_wal_dir / "fleet.sqlite-wal"
            ro_wal_db.write_bytes(src_db_bytes)
            ro_wal_file.write_bytes(src_wal_bytes)

            before_ro_files = sorted(p.name for p in ro_wal_dir.iterdir())
            before_ro_db_sha = _file_sha256(ro_wal_db)
            before_ro_wal_sha = _file_sha256(ro_wal_file)
            before_ro_db_mtime = os.lstat(ro_wal_db).st_mtime_ns
            before_ro_wal_mtime = os.lstat(ro_wal_file).st_mtime_ns

            # 2a. Writable dir with committed `-wal` and no `-shm`: sees committed WAL device, creates ZERO `-shm`.
            with monitor_views.MonitorViews(ro_wal_db) as mon:
                self.assertTrue(mon.is_snapshot_mode)
                conv = mon.fleet_convergence_status(now_utc=NOW_UTC)
                self.assertEqual(conv["total_devices"], 5)
                self.assertIn("wal-only-host", [d["device"] for d in conv["devices"]])
            self.assertEqual(sorted(p.name for p in ro_wal_dir.iterdir()), before_ro_files)
            self.assertEqual(_file_sha256(ro_wal_db), before_ro_db_sha)
            self.assertEqual(_file_sha256(ro_wal_file), before_ro_wal_sha)
            self.assertEqual(os.lstat(ro_wal_db).st_mtime_ns, before_ro_db_mtime)
            self.assertEqual(os.lstat(ro_wal_file).st_mtime_ns, before_ro_wal_mtime)

            # 2b. Read-only 0o555 dir with 0o444 DB + 0o444 `-wal` and NO `-shm`:
            #     succeeds cleanly, sees committed WAL device, creates ZERO files, works via CLI.
            os.chmod(ro_wal_db, 0o444)
            os.chmod(ro_wal_file, 0o444)
            os.chmod(ro_wal_dir, 0o555)
            try:
                with monitor_views.MonitorViews(ro_wal_db) as mon:
                    self.assertTrue(mon.is_snapshot_mode)
                    conv = mon.fleet_convergence_status(now_utc=NOW_UTC)
                    self.assertEqual(conv["total_devices"], 5)
                    self.assertIn("wal-only-host", [d["device"] for d in conv["devices"]])

                proc = subprocess.run(
                    [
                        sys.executable,
                        "-I",
                        "-S",
                        str(MONITOR_TOOL),
                        "--db",
                        str(ro_wal_db),
                        "convergence",
                        "--now-utc",
                        NOW_UTC,
                        "--format",
                        "json",
                    ],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(proc.returncode, 0, msg=proc.stderr)
                parsed = json.loads(proc.stdout)
                self.assertEqual(parsed["total_devices"], 5)
                self.assertIn("wal-only-host", [d["device"] for d in parsed["devices"]])

                self.assertEqual(sorted(p.name for p in ro_wal_dir.iterdir()), before_ro_files)
                self.assertEqual(_file_sha256(ro_wal_db), before_ro_db_sha)
                self.assertEqual(_file_sha256(ro_wal_file), before_ro_wal_sha)
                self.assertEqual(os.lstat(ro_wal_db).st_mtime_ns, before_ro_db_mtime)
                self.assertEqual(os.lstat(ro_wal_file).st_mtime_ns, before_ro_wal_mtime)
            finally:
                os.chmod(ro_wal_dir, 0o700)
                os.chmod(ro_wal_db, 0o600)
                os.chmod(ro_wal_file, 0o600)

            # 3. Orphan `-shm` without `-wal` in writable dir: must create ZERO `-wal` and never mutate `-shm`.
            orphan_shm_dir = root / "orphan_shm"
            orphan_shm_dir.mkdir(mode=0o700)
            orphan_shm_db = orphan_shm_dir / "fleet.sqlite"
            orphan_shm_file = orphan_shm_dir / "fleet.sqlite-shm"
            orphan_shm_db.write_bytes(src_db_bytes)
            orphan_shm_file.write_bytes(src_shm_bytes)
            before_orphan_files = sorted(p.name for p in orphan_shm_dir.iterdir())
            before_orphan_shm_sha = _file_sha256(orphan_shm_file)
            before_orphan_shm_mtime = os.lstat(orphan_shm_file).st_mtime_ns

            with monitor_views.MonitorViews(orphan_shm_db) as mon:
                self.assertTrue(mon.is_snapshot_mode)
                self.assertEqual(mon.fleet_convergence_status(now_utc=NOW_UTC)["total_devices"], 4)
            self.assertEqual(sorted(p.name for p in orphan_shm_dir.iterdir()), before_orphan_files)
            self.assertEqual(_file_sha256(orphan_shm_file), before_orphan_shm_sha)
            self.assertEqual(os.lstat(orphan_shm_file).st_mtime_ns, before_orphan_shm_mtime)

            # 4. Empty 0-byte `-shm` alongside `-wal` in writable dir: must NOT extend/mutate `-shm`.
            zero_shm_dir = root / "zero_shm"
            zero_shm_dir.mkdir(mode=0o700)
            zero_shm_db = zero_shm_dir / "fleet.sqlite"
            zero_shm_wal = zero_shm_dir / "fleet.sqlite-wal"
            zero_shm_file = zero_shm_dir / "fleet.sqlite-shm"
            zero_shm_db.write_bytes(src_db_bytes)
            zero_shm_wal.write_bytes(src_wal_bytes)
            zero_shm_file.write_bytes(b"")
            before_zero_mtime = os.lstat(zero_shm_file).st_mtime_ns

            with monitor_views.MonitorViews(zero_shm_db) as mon:
                self.assertTrue(mon.is_snapshot_mode)
                self.assertEqual(mon.fleet_convergence_status(now_utc=NOW_UTC)["total_devices"], 5)
            self.assertEqual(os.lstat(zero_shm_file).st_size, 0)
            self.assertEqual(os.lstat(zero_shm_file).st_mtime_ns, before_zero_mtime)

    def test_mixed_fractional_and_whole_second_utc_timestamps_sort_chronologically(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            db_dir = root / "ts_idx"
            db_dir.mkdir(mode=0o700)
            db_path = db_dir / "ts.sqlite"

            # Device 1 (primary stream): whole-second `...Z` followed by later fractional `...123456Z` / `...5Z`
            dev1_main = root / "dev1_main.jsonl"
            _write_chain(
                dev1_main,
                host="ts-host",
                src="tendcf",
                events=[
                    (
                        "release_decision",
                        {
                            "release": "2026-12-18-001",
                            "release_sha256": H_REL_1,
                            "goal_sha256": H_GOAL_1,
                            "projection_sha256": H_PROJ_1,
                            "verdict": "pass",
                        },
                        "2026-12-18T14:00:00Z",
                        100,
                    ),
                    (
                        "release_decision",
                        {
                            "release": "2026-12-18-002",
                            "release_sha256": H_REL_2,
                            "goal_sha256": H_GOAL_2,
                            "projection_sha256": H_PROJ_2,
                            "verdict": "pass",
                        },
                        "2026-12-18T14:00:00.123456Z",
                        200,
                    ),
                    (
                        "promise_outcome",
                        {
                            "release": "2026-12-18-002",
                            "domain": "services",
                            "bundle": "sync-svc",
                            "entry": "sync.unit",
                            "mode": "enforce",
                            "outcome": "error",
                        },
                        "2026-12-18T14:00:00Z",
                        300,
                    ),
                    (
                        "promise_outcome",
                        {
                            "release": "2026-12-18-002",
                            "domain": "services",
                            "bundle": "sync-svc",
                            "entry": "sync.unit",
                            "mode": "enforce",
                            "outcome": "error",
                        },
                        "2026-12-18T14:00:00.5Z",
                        400,
                    ),
                    (
                        "heartbeat",
                        {
                            "running_release": "2026-12-18-001",
                            "goal_sha256": H_GOAL_1,
                            "projection_sha256": H_PROJ_1,
                            "converged": False,
                            "unshipped_count": 10,
                        },
                        "2026-12-18T14:00:00Z",
                        500,
                    ),
                    (
                        "heartbeat",
                        {
                            "running_release": "2026-12-18-002",
                            "goal_sha256": H_GOAL_2,
                            "projection_sha256": H_PROJ_2,
                            "converged": True,
                            "unshipped_count": 0,
                        },
                        "2026-12-18T14:00:00.5Z",
                        600,
                    ),
                ],
            )

            # Device 1 (second stream) ending at whole-second `...Z` while main stream ended at `...5Z`
            dev1_aux = root / "dev1_aux.jsonl"
            _write_chain(
                dev1_aux,
                host="ts-host",
                src="tendcf-shipper",
                events=[
                    (
                        "lifecycle",
                        {
                            "action": "install",
                            "release": "2026-12-18-001",
                        },
                        "2026-12-18T14:00:00Z",
                        100,
                    ),
                ],
            )

            # Device 2: varying fractional precisions (`...5Z` vs `...500001Z` vs `...500001009Z`)
            dev2_jsonl = root / "dev2.jsonl"
            _write_chain(
                dev2_jsonl,
                host="ts-prec-host",
                src="tendcf",
                events=[
                    (
                        "release_decision",
                        {
                            "release": "2026-12-18-001",
                            "release_sha256": H_REL_1,
                            "goal_sha256": H_GOAL_1,
                            "projection_sha256": H_PROJ_1,
                            "verdict": "pass",
                        },
                        "2026-12-18T14:00:00.5Z",
                        100,
                    ),
                    (
                        "release_decision",
                        {
                            "release": "2026-12-18-002",
                            "release_sha256": H_REL_2,
                            "goal_sha256": H_GOAL_2,
                            "projection_sha256": H_PROJ_2,
                            "verdict": "pass",
                        },
                        "2026-12-18T14:00:00.500001Z",
                        200,
                    ),
                    (
                        "heartbeat",
                        {
                            "running_release": "2026-12-18-001",
                            "goal_sha256": H_GOAL_1,
                            "projection_sha256": H_PROJ_1,
                            "converged": False,
                            "unshipped_count": 7,
                        },
                        "2026-12-18T14:00:00.5Z",
                        300,
                    ),
                    (
                        "heartbeat",
                        {
                            "running_release": "2026-12-18-002",
                            "goal_sha256": H_GOAL_2,
                            "projection_sha256": H_PROJ_2,
                            "converged": True,
                            "unshipped_count": 0,
                        },
                        "2026-12-18T14:00:00.500001009Z",
                        400,
                    ),
                ],
            )

            with audit_index.AuditIndex(db_path, scope="fleet") as idx:
                idx.ingest_jsonl_file(dev1_main)
                idx.ingest_jsonl_file(dev1_aux)
                idx.ingest_jsonl_file(dev2_jsonl)

            with monitor_views.MonitorViews(db_path) as mon:
                conv = mon.fleet_convergence_status(now_utc=NOW_UTC)
                by_dev = {d["device"]: d for d in conv["devices"]}

                d1 = by_dev["ts-host"]
                self.assertEqual(d1["heartbeat_release"], "2026-12-18-002")
                self.assertEqual(d1["heartbeat_ts"], "2026-12-18T14:00:00.5Z")
                self.assertTrue(d1["heartbeat_converged"])
                self.assertEqual(d1["unshipped_count"], 0)
                self.assertEqual(d1["latest_pass_release"], "2026-12-18-002")
                self.assertEqual(d1["latest_pass_ts"], "2026-12-18T14:00:00.123456Z")
                self.assertEqual(d1["last_event_ts"], "2026-12-18T14:00:00.5Z")

                d2 = by_dev["ts-prec-host"]
                self.assertEqual(d2["heartbeat_release"], "2026-12-18-002")
                self.assertEqual(d2["heartbeat_ts"], "2026-12-18T14:00:00.500001009Z")
                self.assertTrue(d2["heartbeat_converged"])
                self.assertEqual(d2["unshipped_count"], 0)
                self.assertEqual(d2["latest_pass_release"], "2026-12-18-002")
                self.assertEqual(d2["latest_pass_ts"], "2026-12-18T14:00:00.500001Z")

                prom = mon.failing_and_blocked_promises(device="ts-host")
                self.assertEqual(prom["total_groups"], 1)
                grp = prom["groups"][0]
                self.assertEqual(grp["first_seen_at"], "2026-12-18T14:00:00Z")
                self.assertEqual(grp["last_seen_at"], "2026-12-18T14:00:00.5Z")

                summ = mon.fleet_health_summary(now_utc=NOW_UTC)
                self.assertEqual(summ["streams"]["unshipped_events_total"], 0)

                # Standalone plain-SQL views produce identical chronological results
                assert mon._conn is not None
                raw_prom = mon._conn.execute(
                    monitor_views.DIAGNOSTIC_VIEW_SQL["failing_and_blocked_promises"]
                ).fetchall()
                self.assertEqual(len(raw_prom), 1)
                self.assertEqual(raw_prom[0]["first_seen_at"], "2026-12-18T14:00:00Z")
                self.assertEqual(raw_prom[0]["last_seen_at"], "2026-12-18T14:00:00.5Z")

    def test_clock_skew_future_converged_at_is_lagging_and_never_healthy(self) -> None:
        """Future-dated converged_at/recorded_at must mark the device lagging and non-healthy (hold (a))."""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            db_path = root / "skew.sqlite"
            jsonl = root / "skew.jsonl"
            app_accept, dec_digest = _make_per_change_approval(
                target_key=HOST_KEY_MAC,
                proposed_sha256=H_GOAL_2,
                verdict="accept",
                ceremony_class="privileged",
                approval_seq=1,
            )
            _write_chain(
                jsonl,
                host="future-host",
                events=[
                    (
                        "consent_decision",
                        {
                            "verdict": "accept",
                            "key_id": OWNER_KEY,
                            "decided_at": "2026-12-18T14:05:00Z",
                            "decision_sha256": dec_digest,
                            "ceremony_class": "privileged",
                        },
                        "2026-12-18T14:05:01Z",
                        100,
                    ),
                    (
                        "release_decision",
                        {
                            "release": "2026-12-18-002",
                            "release_sha256": H_REL_2,
                            "goal_sha256": H_GOAL_2,
                            "projection_sha256": H_PROJ_2,
                            "verdict": "pass",
                        },
                        "2026-12-18T14:06:00Z",
                        200,
                    ),
                ],
            )
            rep_rows = root / "future_rows.jsonl"
            _write_jsonl_rows(
                rep_rows,
                [
                    {
                        "row_type": "domain_coverage",
                        "device": "future-host",
                        "recorded_at": "2099-01-01T00:00:00Z",
                        "release": "2026-12-18-002",
                        "domain": "services",
                        "managed": 5,
                        "not_yet_migrated": 0,
                        "deliberately_unmanaged": 0,
                        "extra_scan": "complete",
                        "extra_entries": 0,
                        "two_writers": 0,
                        "unmet_absence": 0,
                    },
                    {
                        "row_type": "device_convergence",
                        "device": "future-host",
                        "recorded_at": "2099-01-01T00:00:00Z",
                        "release": "2026-12-18-002",
                        "converged_release": "2026-12-18-002",
                        "converged_at": "2099-01-01T00:00:00Z",
                        "complete": True,
                        "schema_ceiling": 11,
                        "validator_version": "2026-12-18-001",
                    },
                ],
            )
            with audit_index.AuditIndex(db_path, scope="fleet") as idx:
                idx.ingest_jsonl_file(jsonl)
                idx.ingest_approval_record(
                    app_accept,
                    host="future-host",
                    src="tendcf",
                    expected_target_key_id=HOST_KEY_MAC,
                )
                idx.ingest_report_rows_file(rep_rows)

            summary = monitor_views.fleet_health_summary(
                db_path,
                now_utc="2027-06-01T00:00:00Z",
                lag_threshold_seconds=3600,
                target_release="2026-12-18-002",
            )
            dev = summary["fleet_convergence"]["devices"][0]
            self.assertTrue(dev["clock_skew"])
            self.assertTrue(dev["is_lagging"])
            self.assertEqual(dev["lag_status"], "clock_skew")
            self.assertEqual(dev["lag_reasons"], ["clock_skew"])
            self.assertLess(dev["convergence_age_seconds"], 0)
            self.assertEqual(summary["fleet_convergence"]["counts"]["lagging"], 1)
            self.assertEqual(summary["fleet_convergence"]["counts"]["clock_skew"], 1)
            self.assertEqual(summary["fleet_convergence"]["counts"]["converged"], 0)
            self.assertEqual(summary["display_halt_class"], "needs-reconverge")
            table = monitor_views.format_table("summary", summary)
            self.assertIn("needs-reconverge", table)
            self.assertNotIn("healthy", table)

    def test_complete_scan_drift_counters_and_clean_host_halt_classes(self) -> None:
        """Complete-scan two_writers/extra_entries/unmet_absence > 0 never report healthy; clean host does."""
        cases: list[tuple[str, int, int, int, str | None]] = [
            ("clean-zero", 0, 0, 0, None),
            ("extra-entries", 2, 0, 0, "needs-reconverge"),
            ("unmet-absence", 0, 0, 1, "needs-reconverge"),
            ("two-writers", 0, 1, 0, "needs-owner"),
        ]
        for label, extra_entries, two_writers, unmet_absence, expected_halt in cases:
            with self.subTest(case=label), tempfile.TemporaryDirectory() as td:
                root = Path(td)
                db_path = root / f"{label}.sqlite"
                jsonl = root / f"{label}.jsonl"
                app_accept, dec_digest = _make_per_change_approval(
                    target_key=HOST_KEY_MAC,
                    proposed_sha256=H_GOAL_2,
                    verdict="accept",
                    ceremony_class="privileged",
                    approval_seq=1,
                )
                _write_chain(
                    jsonl,
                    host="clean-host",
                    events=[
                        (
                            "consent_decision",
                            {
                                "verdict": "accept",
                                "key_id": OWNER_KEY,
                                "decided_at": "2026-12-18T14:05:00Z",
                                "decision_sha256": dec_digest,
                                "ceremony_class": "privileged",
                            },
                            "2026-12-18T14:05:01Z",
                            100,
                        ),
                        (
                            "release_decision",
                            {
                                "release": "2026-12-18-002",
                                "release_sha256": H_REL_2,
                                "goal_sha256": H_GOAL_2,
                                "projection_sha256": H_PROJ_2,
                                "verdict": "pass",
                            },
                            "2026-12-18T14:06:00Z",
                            200,
                        ),
                    ],
                )
                rep_rows = root / "rep_rows.jsonl"
                _write_jsonl_rows(
                    rep_rows,
                    [
                        {
                            "row_type": "domain_coverage",
                            "device": "clean-host",
                            "recorded_at": "2026-12-18T14:46:00Z",
                            "release": "2026-12-18-002",
                            "domain": "services",
                            "managed": 10,
                            "not_yet_migrated": 0,
                            "deliberately_unmanaged": 0,
                            "extra_scan": "complete",
                            "extra_entries": extra_entries,
                            "two_writers": two_writers,
                            "unmet_absence": unmet_absence,
                        },
                        {
                            "row_type": "device_convergence",
                            "device": "clean-host",
                            "recorded_at": "2026-12-18T14:46:00Z",
                            "release": "2026-12-18-002",
                            "converged_release": "2026-12-18-002",
                            "converged_at": "2026-12-18T14:45:00Z",
                            "complete": True,
                            "schema_ceiling": 11,
                            "validator_version": "2026-12-18-001",
                        },
                    ],
                )
                with audit_index.AuditIndex(db_path, scope="fleet") as idx:
                    idx.ingest_jsonl_file(jsonl)
                    idx.ingest_approval_record(
                        app_accept,
                        host="clean-host",
                        src="tendcf",
                        expected_target_key_id=HOST_KEY_MAC,
                    )
                    idx.ingest_report_rows_file(rep_rows)

                summary = monitor_views.fleet_health_summary(
                    db_path,
                    now_utc=NOW_UTC,
                    lag_threshold_seconds=3600,
                    target_release="2026-12-18-002",
                )
                self.assertEqual(summary["display_halt_class"], expected_halt)

    def test_table_formatter_escapes_terminal_control_characters_in_tampered_db(self) -> None:
        """Tampered DB rows containing ANSI/OSC/C1/BiDi controls never emit raw control chars in table output."""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            db_path = _build_fleet_fixture(root)
            conn = sqlite3.connect(str(db_path))
            try:
                conn.execute(
                    "UPDATE promise_outcomes SET bundle = ? WHERE host = ? AND outcome = ?",
                    ("x\x1b]0;PWNED\x07\x9b31m\r\n\u202ey", "phone-pixel", "error"),
                )
                conn.commit()
            finally:
                conn.close()

            data = monitor_views.failing_and_blocked_promises(db_path)
            rendered = monitor_views.format_table("promises", data)
            for forbidden in ("\x1b", "\x07", "\x9b", "\r", "\u202e"):
                self.assertNotIn(forbidden, rendered)
            self.assertIn("\\x1b]0;PWNED\\x07\\x9b31m\\x0d\\x0a\\u202ey", rendered)


if __name__ == "__main__":
    unittest.main()
